//! Stage 0.4 Part C: end-to-end integration test. Stands up the whole
//! stack in-process on ephemeral ports — the mock chain, the PIR HTTP
//! server, the background block-follow loop, and the JSON-RPC front end,
//! all via [`risepir_rpc::demo::spawn`] (the exact same code path
//! `src/main.rs` runs) — lets a few blocks apply, then drives it with real
//! JSON-RPC requests over real HTTP (not `tower::oneshot`): the same path
//! an external tool like `cast` exercises.

use std::time::Duration;

use serde_json::{json, Value};

use risepir_rpc::demo::{self, DemoConfig};

/// A deterministic, distinctive chain id (never Ethereum mainnet's `1`,
/// so a passing `eth_chainId`/`net_version` assertion actually proves this
/// test's own `--chain-id`-equivalent config plumbing works, rather than
/// coincidentally matching some hardcoded default elsewhere).
const TEST_CHAIN_ID: u64 = 1337;

fn test_config() -> DemoConfig {
    DemoConfig {
        rpc_port: 0, // OS-assigned ephemeral port
        pir_port: 0, // OS-assigned ephemeral port
        chain_id: TEST_CHAIN_ID,
        proxy_upstream: None,
        // A fast follow cadence keeps this test quick; deployment
        // geometry (num_genesis_keys / changes_per_block / seed / ring
        // capacity) stays at `DemoConfig::default()`'s Stage-0.4-brief
        // values, so this test exercises the exact same deployment shape
        // `main.rs` runs, not a scaled-down approximation of it.
        block_interval: Duration::from_millis(15),
        ..DemoConfig::default()
    }
}

/// POSTs one JSON-RPC 2.0 request to `base` and returns the parsed
/// response body.
async fn rpc(http: &reqwest::Client, base: &str, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let resp = http
        .post(base)
        .json(&body)
        .send()
        .await
        .expect("HTTP request failed");
    assert_eq!(
        resp.status(),
        200,
        "every JSON-RPC round trip must be HTTP 200 (errors live in the body)"
    );
    resp.json::<Value>()
        .await
        .expect("response was not valid JSON")
}

/// Polls `eth_blockNumber` until it reports at least `target` (parsed from
/// its `0x`-hex result), or panics after a generous timeout — deterministic
/// synchronization with the background follow loop instead of a blind sleep.
async fn wait_for_block(http: &reqwest::Client, base: &str, target: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let resp = rpc(http, base, "eth_blockNumber", json!([])).await;
        let hex = resp["result"]
            .as_str()
            .expect("eth_blockNumber result must be a string");
        let head = u64::from_str_radix(hex.trim_start_matches("0x"), 16)
            .expect("eth_blockNumber result must be 0x-hex");
        if head >= target {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for block {target}; last observed head was {head}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn end_to_end_json_rpc() {
    let handle = demo::spawn(test_config()).await;
    let base = format!("http://{}/", handle.rpc_addr);
    let http = reqwest::Client::new();

    // Let a few blocks apply before querying, so the private-lookup path
    // (which syncs the client's pending delta forward against the PIR
    // server's actual head) is meaningfully exercised, not just answering
    // against genesis.
    wait_for_block(&http, &base, 3).await;

    // ── eth_getBalance: every seeded demo account returns its known
    // balance, as a minimal-digit 0x-hex quantity. ──────────────────────
    for (addr, balance) in &handle.demo_accounts {
        let addr_hex = format!(
            "0x{}",
            addr.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let resp = rpc(&http, &base, "eth_getBalance", json!([addr_hex, "latest"])).await;
        let expected = format!("0x{balance:x}");
        assert_eq!(
            resp["result"],
            json!(expected),
            "demo account {addr_hex} must return its known balance; full response: {resp}"
        );
        assert!(
            resp.get("error").is_none(),
            "a successful call must not carry an error object: {resp}"
        );
        assert_eq!(resp["jsonrpc"], json!("2.0"));
        assert_eq!(resp["id"], json!(1));
    }

    // ── eth_getBalance: a never-seeded random address returns "0x0" —
    // never an error, never a nonzero value (ADR-0015: absence == zero). ──
    let random_addr = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let resp = rpc(
        &http,
        &base,
        "eth_getBalance",
        json!([random_addr, "latest"]),
    )
    .await;
    assert_eq!(
        resp["result"],
        json!("0x0"),
        "a never-seeded address must return 0x0; full response: {resp}"
    );

    // ── eth_chainId / net_version / eth_blockNumber: sane, and reflect
    // this deployment's actual configured chain id. ─────────────────────
    let chain_id_resp = rpc(&http, &base, "eth_chainId", json!([])).await;
    assert_eq!(
        chain_id_resp["result"],
        json!(format!("0x{TEST_CHAIN_ID:x}"))
    );

    let net_version_resp = rpc(&http, &base, "net_version", json!([])).await;
    assert_eq!(net_version_resp["result"], json!(TEST_CHAIN_ID.to_string()));

    let block_number_resp = rpc(&http, &base, "eth_blockNumber", json!([])).await;
    let head_hex = block_number_resp["result"]
        .as_str()
        .expect("eth_blockNumber result must be a string");
    assert!(
        head_hex.starts_with("0x"),
        "eth_blockNumber must be 0x-prefixed: {head_hex}"
    );
    let head = u64::from_str_radix(&head_hex[2..], 16).expect("eth_blockNumber must be valid hex");
    assert!(
        head >= 3,
        "head must have advanced at least as far as wait_for_block already confirmed, got {head}"
    );

    // ── An unknown method with no proxy configured must be denied,
    // never silently ignored and never forwarded anywhere. ──────────────
    let denied_resp = rpc(
        &http,
        &base,
        "eth_sendTransaction",
        json!([{"from": random_addr}]),
    )
    .await;
    assert!(
        denied_resp.get("result").is_none(),
        "a denied method must never carry a result: {denied_resp}"
    );
    assert_eq!(
        denied_resp["error"]["code"],
        json!(-32601),
        "denied method must be JSON-RPC -32601: {denied_resp}"
    );
    let message = denied_resp["error"]["message"]
        .as_str()
        .expect("error message must be a string");
    assert!(
        message.contains("denied by default"),
        "denial message should explain the deny-by-default posture, got: {message}"
    );

    // ── Malformed JSON must never panic / 500 — always a clean JSON-RPC
    // error, HTTP 200. ────────────────────────────────────────────────
    let raw = http
        .post(&base)
        .header("content-type", "application/json")
        .body("{ this is not valid json")
        .send()
        .await
        .expect("HTTP request failed");
    assert_eq!(
        raw.status(),
        200,
        "even a parse failure must be a clean 200-wrapped JSON-RPC error, not 500"
    );
    let malformed_body: Value = raw
        .json()
        .await
        .expect("even the error response must be valid JSON");
    assert_eq!(malformed_body["error"]["code"], json!(-32700));
}

/// ADR-0054: when the PIR server has raised an integrity halt it answers
/// `503 halted: ...` on every data route, and the JSON-RPC front end — which
/// calls `/head` before anything else — must surface that as a clear
/// JSON-RPC error. Never a balance (the store behind it may be wrong), and
/// never a bare "internal error".
#[tokio::test]
async fn json_rpc_returns_an_error_not_a_balance_when_the_pir_server_is_halted() {
    use risepir_http::HaltKind;

    let handle = demo::spawn(test_config()).await;
    let base = format!("http://{}/", handle.rpc_addr);
    let http = reqwest::Client::new();
    wait_for_block(&http, &base, 2).await;

    let (addr, balance) = handle.demo_accounts[0];
    let addr_hex = format!(
        "0x{}",
        addr.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );

    // Healthy: the same call returns the known balance.
    let ok = rpc(&http, &base, "eth_getBalance", json!([addr_hex, "latest"])).await;
    assert_eq!(ok["result"], json!(format!("0x{balance:x}")), "{ok}");

    handle
        .node
        .halt(HaltKind::Reconcile, "reconcile MISMATCH at block 2");

    for (method, params) in [
        ("eth_getBalance", json!([addr_hex, "latest"])),
        ("eth_blockNumber", json!([])),
    ] {
        let resp = rpc(&http, &base, method, params).await;
        assert!(
            resp.get("result").is_none(),
            "{method} must not answer while halted: {resp}"
        );
        assert_eq!(resp["error"]["code"], json!(-32000), "{resp}");
        let message = resp["error"]["message"].as_str().unwrap();
        assert!(message.starts_with("server halted:"), "{method}: {message}");
        assert!(
            message.contains("reconcile at block"),
            "{method}: {message}"
        );
        // The operator-facing reason must not leak into a public answer.
        assert!(!message.contains("MISMATCH"), "{method}: {message}");
    }

    // Local answers that carry no store data are unaffected.
    let chain_id = rpc(&http, &base, "eth_chainId", json!([])).await;
    assert_eq!(chain_id["result"], json!(format!("0x{TEST_CHAIN_ID:x}")));
}

// ── #73 / ADR-0067: the local port refuses cross-site and rebinding callers,
// and the proxy never echoes its upstream URL. ─────────────────────────────

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use risepir_rpc::rpc::RpcGuard;

const CHAIN_ID_BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#;

async fn guarded(guard: RpcGuard) -> (String, demo::DemoHandle) {
    let handle = demo::spawn(DemoConfig {
        rpc_guard: guard,
        ..test_config()
    })
    .await;
    (format!("http://{}/", handle.rpc_addr), handle)
}

/// POSTs `body` with exactly the given headers (no implicit `Content-Type`).
async fn send_with(
    base: &str,
    content_type: Option<&str>,
    headers: &[(&str, &str)],
    body: &str,
) -> reqwest::Response {
    let mut req = reqwest::Client::new().post(base).body(body.to_string());
    if let Some(ct) = content_type {
        req = req.header("content-type", ct);
    }
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    req.send().await.expect("HTTP request failed")
}

fn no_cors_headers(resp: &reqwest::Response) {
    let leaked: Vec<_> = resp
        .headers()
        .keys()
        .filter(|k| k.as_str().starts_with("access-control-"))
        .collect();
    assert!(leaked.is_empty(), "no CORS header may be sent: {leaked:?}");
}

async fn assert_chain_id_ok(resp: reqwest::Response, what: &str) {
    assert_eq!(resp.status(), 200, "{what}");
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["result"], json!(format!("0x{TEST_CHAIN_ID:x}")), "{what}");
}

#[tokio::test]
async fn rejects_text_plain_post() {
    let (base, _h) = guarded(RpcGuard::default()).await;
    for ct in [
        Some("text/plain"),
        Some("text/plain;charset=UTF-8"),
        Some("application/x-www-form-urlencoded"),
        Some("multipart/form-data; boundary=x"),
        Some("application/jsonx"),
        None,
    ] {
        let resp = send_with(&base, ct, &[], CHAIN_ID_BODY).await;
        assert_eq!(resp.status(), 415, "content-type {ct:?}");
        no_cors_headers(&resp);
        let body = resp.text().await.unwrap();
        assert!(
            !body.contains("eth_chainId") && !body.contains("0x539"),
            "{body}"
        );
    }
}

#[tokio::test]
async fn accepts_json_with_charset_param() {
    let (base, _h) = guarded(RpcGuard::default()).await;
    for ct in [
        "application/json; charset=utf-8",
        "Application/JSON",
        "application/json ;charset=UTF-8",
    ] {
        let resp = send_with(&base, Some(ct), &[], CHAIN_ID_BODY).await;
        assert_chain_id_ok(resp, ct).await;
    }
}

#[tokio::test]
async fn rejects_foreign_host_header() {
    let (base, _h) = guarded(RpcGuard::default()).await;
    for host in [
        "evil.example",
        "evil.example:8545",
        "127.0.0.1.evil.example",
        "localhost.evil.example:8545",
    ] {
        let resp = send_with(
            &base,
            Some("application/json"),
            &[("host", host)],
            CHAIN_ID_BODY,
        )
        .await;
        assert_eq!(resp.status(), 403, "host {host}");
        no_cors_headers(&resp);
        let body = resp.text().await.unwrap();
        assert!(
            !body.contains("evil"),
            "the Host value must not be reflected: {body}"
        );
    }
}

#[tokio::test]
async fn accepts_localhost_127_and_ipv6_hosts() {
    let (base, _h) = guarded(RpcGuard::default()).await;
    for host in [
        "localhost:8545",
        "LOCALHOST",
        "127.0.0.1:8545",
        "[::1]:8545",
        "[::1]",
    ] {
        let resp = send_with(
            &base,
            Some("application/json"),
            &[("host", host)],
            CHAIN_ID_BODY,
        )
        .await;
        assert_chain_id_ok(resp, host).await;
    }
}

/// The deployment shape `--bind 0.0.0.0` + `http://<server-ip>:8545`: an IP
/// literal is admitted whatever it is, because a rebinding attack can only
/// forge a name.
#[tokio::test]
async fn accepts_ip_literal_when_bound_wide() {
    let (base, _h) = guarded(RpcGuard::default()).await;
    for host in ["192.168.1.50:8545", "203.0.113.7", "[2001:db8::1]:8545"] {
        let resp = send_with(
            &base,
            Some("application/json"),
            &[("host", host)],
            CHAIN_ID_BODY,
        )
        .await;
        assert_chain_id_ok(resp, host).await;
    }
}

#[tokio::test]
async fn allow_host_flag_admits_named_host() {
    let mut guard = RpcGuard::default();
    guard.add_allow_host("rpc.example").unwrap();
    let (base, _h) = guarded(guard).await;
    for host in ["rpc.example", "RPC.example:8545"] {
        let resp = send_with(
            &base,
            Some("application/json"),
            &[("host", host)],
            CHAIN_ID_BODY,
        )
        .await;
        assert_chain_id_ok(resp, host).await;
    }
    for host in ["evil.example", "x.rpc.example", "rpc.example.evil.example"] {
        let resp = send_with(
            &base,
            Some("application/json"),
            &[("host", host)],
            CHAIN_ID_BODY,
        )
        .await;
        assert_eq!(resp.status(), 403, "{host}");
    }
}

#[tokio::test]
async fn rejects_web_origin_by_default() {
    let (base, _h) = guarded(RpcGuard::default()).await;
    for origin in [
        "https://evil.example",
        "http://localhost:3000",
        "http://127.0.0.1:8545",
        "null",
    ] {
        let resp = send_with(
            &base,
            Some("application/json"),
            &[("origin", origin)],
            CHAIN_ID_BODY,
        )
        .await;
        assert_eq!(resp.status(), 403, "origin {origin}");
        no_cors_headers(&resp);
        let body = resp.text().await.unwrap();
        assert!(
            !body.contains("evil"),
            "the Origin value must not be reflected: {body}"
        );
    }
    // A preflight gets no CORS answer either.
    let pre = reqwest::Client::new()
        .request(reqwest::Method::OPTIONS, &base)
        .header("origin", "https://evil.example")
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "content-type")
        .send()
        .await
        .unwrap();
    assert_eq!(pre.status(), 403);
    no_cors_headers(&pre);
}

#[tokio::test]
async fn accepts_no_origin() {
    let (base, _h) = guarded(RpcGuard::default()).await;
    let resp = send_with(&base, Some("application/json"), &[], CHAIN_ID_BODY).await;
    assert_chain_id_ok(resp, "no Origin header").await;
}

/// MetaMask's custom-network flow: the browser stamps the extension's own
/// origin on its background-page requests. Unverified against a real MetaMask
/// (ADR-0067: the operator should test).
#[tokio::test]
async fn accepts_extension_origin() {
    let (base, _h) = guarded(RpcGuard::default()).await;
    for origin in [
        "chrome-extension://nkbihfbeogaeaoehlefnkodbefgpgknn",
        "moz-extension://6f3a1c1e-0000-4000-8000-000000000000",
        "safari-web-extension://abc",
    ] {
        let resp = send_with(
            &base,
            Some("application/json"),
            &[("origin", origin)],
            CHAIN_ID_BODY,
        )
        .await;
        no_cors_headers(&resp);
        assert_chain_id_ok(resp, origin).await;
    }
}

#[tokio::test]
async fn allow_origin_flag_admits_listed_origin_and_preflights() {
    let mut guard = RpcGuard::default();
    guard.add_allow_origin("http://localhost:3000").unwrap();
    let (base, _h) = guarded(guard).await;
    let client = reqwest::Client::new();

    // The listed origin: preflight is answered for exactly it.
    let pre = client
        .request(reqwest::Method::OPTIONS, &base)
        .header("origin", "http://localhost:3000")
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "content-type")
        .send()
        .await
        .unwrap();
    assert!(pre.status().is_success(), "preflight: {}", pre.status());
    assert_eq!(
        pre.headers()["access-control-allow-origin"],
        "http://localhost:3000"
    );
    assert!(pre.headers()["access-control-allow-methods"]
        .to_str()
        .unwrap()
        .contains("POST"));
    assert!(pre.headers()["access-control-allow-headers"]
        .to_str()
        .unwrap()
        .to_ascii_lowercase()
        .contains("content-type"));

    // ... and the real request carries the header so the page can read it.
    let resp = send_with(
        &base,
        Some("application/json"),
        &[("origin", "http://localhost:3000")],
        CHAIN_ID_BODY,
    )
    .await;
    assert_eq!(
        resp.headers()["access-control-allow-origin"],
        "http://localhost:3000"
    );
    assert_chain_id_ok(resp, "listed origin").await;

    // Any other web origin is still refused, with no CORS answer.
    for origin in ["https://evil.example", "http://localhost:3001", "null"] {
        let resp = send_with(
            &base,
            Some("application/json"),
            &[("origin", origin)],
            CHAIN_ID_BODY,
        )
        .await;
        assert_eq!(resp.status(), 403, "{origin}");
        no_cors_headers(&resp);
        let pre = client
            .request(reqwest::Method::OPTIONS, &base)
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .send()
            .await
            .unwrap();
        assert_eq!(pre.status(), 403, "preflight {origin}");
        no_cors_headers(&pre);
    }
    // text/plain is refused even from the listed origin.
    let resp = send_with(
        &base,
        Some("text/plain"),
        &[("origin", "http://localhost:3000")],
        CHAIN_ID_BODY,
    )
    .await;
    assert_eq!(resp.status(), 415);
}

// ── --proxy-upstream ────────────────────────────────────────────────────

/// An upstream stub: answers every POST with `reply` and counts the hits.
async fn stub_upstream(reply: axum::response::Response) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let reply = Arc::new(std::sync::Mutex::new(Some(reply)));
    let app = axum::Router::new().fallback({
        let hits = hits.clone();
        move || {
            let hits = hits.clone();
            let reply = reply.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                // Hand the prepared reply out once; later hits get a stock one.
                reply.lock().unwrap().take().unwrap_or_else(|| {
                    axum::response::IntoResponse::into_response(r#"{"result":"0x1"}"#)
                })
            }
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}/"), hits)
}

async fn proxied(upstream: &str) -> (String, demo::DemoHandle) {
    let handle = demo::spawn(DemoConfig {
        proxy_upstream: Some(upstream.to_string()),
        ..test_config()
    })
    .await;
    (format!("http://{}/", handle.rpc_addr), handle)
}

fn rpc_body(method: &str) -> String {
    json!({"jsonrpc":"2.0","id":7,"method":method,"params":[]}).to_string()
}

#[tokio::test]
async fn proxy_error_never_contains_upstream_url() {
    // Port 1 refuses the connection; the URL carries a key-like path.
    let (base, _h) = proxied("http://127.0.0.1:1/secret-key").await;
    let resp = send_with(
        &base,
        Some("application/json"),
        &[],
        &rpc_body("eth_gasPrice"),
    )
    .await;
    assert_eq!(resp.status(), 502);
    let body = resp.text().await.unwrap();
    assert!(!body.contains("secret-key"), "leaked the key: {body}");
    assert!(!body.contains("127.0.0.1:1"), "leaked the upstream: {body}");
    assert_eq!(body, "proxy_upstream request failed");
}

#[tokio::test]
async fn proxy_does_not_follow_redirects() {
    let (second, second_hits) =
        stub_upstream(axum::response::IntoResponse::into_response("second")).await;
    let redirect = axum::response::Response::builder()
        .status(307)
        .header("location", &second)
        .body(axum::body::Body::empty())
        .unwrap();
    let (first, first_hits) = stub_upstream(redirect).await;
    let (base, _h) = proxied(&first).await;

    let resp = send_with(
        &base,
        Some("application/json"),
        &[],
        &rpc_body("eth_gasPrice"),
    )
    .await;
    assert_eq!(resp.status(), 502);
    let body = resp.text().await.unwrap();
    assert!(!body.contains("127.0.0.1"), "leaked an address: {body}");
    assert_eq!(first_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        second_hits.load(Ordering::SeqCst),
        0,
        "the redirect target must never be contacted"
    );
}

#[tokio::test]
async fn proxy_refuses_signing_methods() {
    let (upstream, hits) = stub_upstream(axum::response::IntoResponse::into_response(
        r#"{"jsonrpc":"2.0","id":7,"result":"0xabc"}"#,
    ))
    .await;
    let (base, _h) = proxied(&upstream).await;
    for method in [
        "eth_sendTransaction",
        "eth_sign",
        "eth_signTransaction",
        "eth_signTypedData",
        "eth_signTypedData_v4",
        "eth_accounts",
        "eth_coinbase",
        "personal_unlockAccount",
        "admin_peers",
        "debug_traceCall",
    ] {
        let resp = send_with(&base, Some("application/json"), &[], &rpc_body(method)).await;
        assert_eq!(resp.status(), 200, "{method}");
        let v: Value = resp.json().await.unwrap();
        assert_eq!(v["error"]["code"], json!(-32601), "{method}: {v}");
        assert_eq!(v["id"], json!(7));
        assert!(v.get("result").is_none(), "{method}: {v}");
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a refused method must never reach the upstream"
    );

    // An ordinary wallet method is still forwarded, verbatim.
    let resp = send_with(
        &base,
        Some("application/json"),
        &[],
        &rpc_body("eth_gasPrice"),
    )
    .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.text().await.unwrap(),
        r#"{"jsonrpc":"2.0","id":7,"result":"0xabc"}"#
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

/// A body over the 8 MiB cap is refused whether the upstream declares its
/// length (refused unread) or streams with none (cut by the running count).
#[tokio::test]
async fn proxy_caps_upstream_response_body() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const OVER: usize = 8 * 1024 * 1024 + 1;

    // Declared Content-Length.
    let (declared, _) = stub_upstream(axum::response::IntoResponse::into_response(vec![
        b'x';
        OVER
    ]))
    .await;
    let (base, _h) = proxied(&declared).await;
    let resp = send_with(
        &base,
        Some("application/json"),
        &[],
        &rpc_body("eth_gasPrice"),
    )
    .await;
    assert_eq!(resp.status(), 502);
    assert_eq!(
        resp.text().await.unwrap(),
        "proxy_upstream response too large"
    );

    // No Content-Length: a raw HTTP/1.1 reply that is read until close.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        // Drain the request (headers, then the declared body).
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let (head_end, want) = loop {
            let n = s.read(&mut chunk).await.unwrap();
            assert!(n > 0, "client closed early");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..p]).to_ascii_lowercase();
                let len = head
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                break (p + 4, len);
            }
        };
        while buf.len() < head_end + want {
            let n = s.read(&mut chunk).await.unwrap();
            buf.extend_from_slice(&chunk[..n]);
        }
        s.write_all(
            b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-type: application/json\r\n\r\n",
        )
        .await
        .unwrap();
        let _ = s.write_all(&vec![b'x'; OVER + 1024]).await;
        let _ = s.shutdown().await;
    });
    let (base, _h2) = proxied(&format!("http://{addr}/")).await;
    let resp = send_with(
        &base,
        Some("application/json"),
        &[],
        &rpc_body("eth_gasPrice"),
    )
    .await;
    assert_eq!(resp.status(), 502);
    assert_eq!(
        resp.text().await.unwrap(),
        "proxy_upstream response too large"
    );
}
