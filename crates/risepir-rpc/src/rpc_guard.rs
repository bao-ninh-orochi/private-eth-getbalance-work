//! The browser-facing guard on the local JSON-RPC port (ADR-0067, #73).
//!
//! The JSON-RPC listener (`rpc::router`) is a **loopback service that a
//! visited web page can still reach**: a page may `fetch()` `127.0.0.1:8545`,
//! and DNS rebinding makes it same-origin. A `text/plain` POST needs no CORS
//! preflight, so before this guard a hostile page could drive balance lookups
//! (and, with `--proxy-upstream`, relay arbitrary RPC). This module is one
//! outermost axum middleware, run **before the body is read**, that refuses
//! such callers. Every refusal is a bare status with a fixed text: nothing
//! the caller sent (`Host`, `Origin`, `Content-Type`) is ever reflected.
//!
//! Checks, in this order (the precedent is go-ethereum's `--http.vhosts`,
//! `--http.corsdomain` and its 403/415 answers):
//!
//! 1. **Host** (anti-rebinding). From the `Host` header, or the URI authority
//!    (HTTP/2 has no `Host`). Missing is `400`. The port is ignored. Allowed:
//!    `localhost` (any case), any IP literal (`127.0.0.1`, `[::1]`, ...; a
//!    rebinding attack has a *name* to forge and cannot produce an IP-literal
//!    `Host`, and this keeps `--bind 0.0.0.0` + `http://<server-ip>:8545`
//!    working), and the names given with `--allow-host`. Anything else is `403`.
//! 2. **Origin**. Absent passes (a non-browser caller). Present is allowed
//!    only if it is exactly one of the `--allow-origin` values, or its scheme
//!    is a browser-extension scheme (set by the browser, unforgeable by a web
//!    page; MetaMask's custom-network flow arrives as `chrome-extension://...`).
//!    Everything else, including `null`, is `403`.
//! 3. **Content-Type**. The media type (parameters ignored) must be
//!    `application/json`, case-insensitively; missing or other is `415`. A
//!    cross-site page cannot send `application/json` without a CORS
//!    preflight, which this listener answers only for `--allow-origin`.
//!
//! CORS headers are emitted **only** when `--allow-origin` is non-empty, and
//! then only for exactly those origins (`tower_http::cors::CorsLayer`, inside
//! the guard so a refused request never carries one). With no allowed origin
//! the listener never sends a CORS header, so a page could not read a
//! response even if a check were bypassed.
//!
//! The PIR port is deliberately not guarded: it is public by design and the
//! browser client is same-origin to it.

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::net::IpAddr;
use std::sync::Arc;

/// Origin schemes set by the browser for extension contexts. A web page
/// cannot forge these; an installed extension can already do anything on
/// `localhost` (ADR-0067).
const EXTENSION_SCHEMES: [&str; 3] = [
    "chrome-extension://",
    "moz-extension://",
    "safari-web-extension://",
];

/// Operator-supplied additions to the loopback-only default. `Default` is
/// the safe posture: no extra host names, no web origins.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RpcGuard {
    /// Extra `Host` names (no port) to admit, from `--allow-host`.
    pub allow_hosts: Vec<String>,
    /// Exact web origins (`scheme://host[:port]`) to admit and to answer CORS
    /// preflight for, from `--allow-origin`.
    pub allow_origins: Vec<String>,
}

impl RpcGuard {
    /// Adds one `--allow-host` name. A bare host name: no port, no path.
    pub fn add_allow_host(&mut self, name: &str) -> Result<(), String> {
        if name.is_empty() || name.contains(['/', ':', '@', ' ']) {
            return Err("expected a bare host name (no scheme, port or path)".to_string());
        }
        self.allow_hosts.push(name.to_ascii_lowercase());
        Ok(())
    }

    /// Adds one `--allow-origin` value, exactly as a browser serialises an
    /// origin: `scheme://host[:port]`, no trailing slash or path.
    pub fn add_allow_origin(&mut self, origin: &str) -> Result<(), String> {
        let valid = origin.split_once("://").is_some_and(|(scheme, rest)| {
            !scheme.is_empty() && !rest.is_empty() && !rest.contains(['/', '@', ' ', '?', '#'])
        }) && axum::http::HeaderValue::from_str(origin).is_ok();
        if !valid {
            return Err(
                "expected an origin like http://localhost:3000 (scheme://host[:port], no path or \
                 trailing slash)"
                    .to_string(),
            );
        }
        self.allow_origins.push(origin.to_string());
        Ok(())
    }

    fn host_allowed(&self, raw_host: &str) -> bool {
        let Some(name) = host_name(raw_host) else {
            return false;
        };
        name.parse::<IpAddr>().is_ok()
            || name.eq_ignore_ascii_case("localhost")
            || self
                .allow_hosts
                .iter()
                .any(|h| name.eq_ignore_ascii_case(h))
    }

    fn origin_allowed(&self, origin: &str) -> bool {
        self.allow_origins.iter().any(|o| o == origin)
            || EXTENSION_SCHEMES.iter().any(|s| origin.starts_with(s))
    }
}

/// The host name of a `Host` value with its port removed, or `None` if the
/// value is not `name`, `name:port`, `[v6]` or `[v6]:port`. An IPv6 literal is
/// returned without its brackets.
fn host_name(raw: &str) -> Option<&str> {
    let port_ok = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    if let Some(rest) = raw.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        return (after.is_empty() || after.strip_prefix(':').is_some_and(port_ok)).then_some(inner);
    }
    let name = match raw.split_once(':') {
        None => raw,
        Some((n, p)) if port_ok(p) => n,
        Some(_) => return None,
    };
    (!name.is_empty()).then_some(name)
}

/// The request's authority: the `Host` header, else the URI authority
/// (HTTP/2). `None` when neither is present or the header is not text.
fn request_host(headers: &HeaderMap, uri: &axum::http::Uri) -> Option<String> {
    match headers.get(header::HOST) {
        Some(v) => v.to_str().ok().map(str::to_string),
        None => uri.authority().map(|a| a.as_str().to_string()),
    }
}

fn is_json_media_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
}

/// The outermost middleware: see the module docs. Applied by
/// [`crate::rpc::router`].
pub(crate) async fn guard(
    State(guard): State<Arc<RpcGuard>>,
    req: Request,
    next: Next,
) -> Response {
    let Some(host) = request_host(req.headers(), req.uri()) else {
        return (StatusCode::BAD_REQUEST, "bad request").into_response();
    };
    if !guard.host_allowed(&host) {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }

    let mut origins = req.headers().get_all(header::ORIGIN).iter();
    if let Some(origin) = origins.next() {
        let ok = origins.next().is_none() && origin.to_str().is_ok_and(|o| guard.origin_allowed(o));
        if !ok {
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        }
    }

    // A CORS preflight carries no body and no Content-Type; the inner
    // `CorsLayer` answers it (or, with no allowed origins, the router refuses
    // the method).
    if req.method() != Method::OPTIONS {
        let json = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(is_json_media_type);
        if !json {
            return (StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported media type").into_response();
        }
    }

    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_name_strips_ports_and_brackets() {
        assert_eq!(host_name("localhost"), Some("localhost"));
        assert_eq!(host_name("localhost:8545"), Some("localhost"));
        assert_eq!(host_name("127.0.0.1:8545"), Some("127.0.0.1"));
        assert_eq!(host_name("[::1]"), Some("::1"));
        assert_eq!(host_name("[::1]:8545"), Some("::1"));
        assert_eq!(host_name(""), None);
        assert_eq!(host_name(":8545"), None);
        assert_eq!(host_name("localhost:"), None);
        assert_eq!(host_name("localhost:80a"), None);
        assert_eq!(host_name("::1"), None, "bare IPv6 is not a valid Host");
        assert_eq!(host_name("[::1"), None);
        assert_eq!(host_name("[::1]x"), None);
    }

    #[test]
    fn host_policy() {
        let mut g = RpcGuard::default();
        for ok in [
            "localhost",
            "LocalHost:8545",
            "127.0.0.1",
            "127.0.0.1:8545",
            "10.1.2.3:8545",
            "[::1]:8545",
            "[2001:db8::1]",
        ] {
            assert!(g.host_allowed(ok), "{ok}");
        }
        for bad in [
            "evil.example",
            "evil.example:8545",
            "127.0.0.1.evil.example",
            "localhost.evil.example",
            "user@127.0.0.1",
            "",
        ] {
            assert!(!g.host_allowed(bad), "{bad}");
        }
        g.add_allow_host("RPC.Example").unwrap();
        assert!(g.host_allowed("rpc.example:8545"));
        assert!(!g.host_allowed("evil.rpc.example"));
    }

    #[test]
    fn origin_policy() {
        let mut g = RpcGuard::default();
        assert!(!g.origin_allowed("https://evil.example"));
        assert!(!g.origin_allowed("null"));
        assert!(!g.origin_allowed("http://localhost:3000"));
        assert!(g.origin_allowed("chrome-extension://abcdef"));
        assert!(g.origin_allowed("moz-extension://1234-5678"));
        assert!(g.origin_allowed("safari-web-extension://x"));
        g.add_allow_origin("http://localhost:3000").unwrap();
        assert!(g.origin_allowed("http://localhost:3000"));
        assert!(!g.origin_allowed("http://localhost:3001"));
        assert!(!g.origin_allowed("http://localhost:3000.evil.example"));
    }

    #[test]
    fn flag_values_are_validated() {
        let mut g = RpcGuard::default();
        for bad in ["", "host:80", "a/b", "user@h", "http://h"] {
            assert!(g.add_allow_host(bad).is_err(), "{bad}");
        }
        for bad in [
            "",
            "null",
            "localhost",
            "http://h/",
            "http://h/x",
            "://h",
            "http://",
        ] {
            assert!(g.add_allow_origin(bad).is_err(), "{bad}");
        }
        assert!(g.add_allow_origin("https://app.example").is_ok());
        assert!(g.add_allow_origin("http://127.0.0.1:3000").is_ok());
    }

    #[test]
    fn content_type_matching() {
        assert!(is_json_media_type("application/json"));
        assert!(is_json_media_type("Application/JSON; charset=utf-8"));
        assert!(is_json_media_type("application/json ;charset=utf-8"));
        assert!(!is_json_media_type("text/plain"));
        assert!(!is_json_media_type("application/jsonx"));
        assert!(!is_json_media_type("application/x-www-form-urlencoded"));
        assert!(!is_json_media_type(""));
    }
}
