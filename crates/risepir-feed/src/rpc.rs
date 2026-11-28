//! [`RpcFeed`] — the real-mainnet [`crate::Feed`] counterpart: one
//! [`BlockUpdate`] per finalized block from a public JSON-RPC endpoint
//! (`docs/sync.md`; ADR-0007: follow `finalized`, ADR-0018: withdrawals
//! ride `BlockUpdate::credits`).
//!
//! # Where each piece of a block's balance changes comes from
//!
//! - **Transaction effects** — `debug_traceBlockByNumber(N,
//!   prestateTracer, diffMode)`: per transaction, `post` holds the *new*
//!   values of every field that changed, `pre` the old. The rules this
//!   module applies (unit-tested on canned fixtures below, and checked
//!   live against a second provider's `eth_getBalance` by the `--ignored`
//!   tests):
//!   - account in `post` **with** a `balance` field → that hex quantity is
//!     the account's post-transaction balance;
//!   - account in `post` **without** a `balance` field (e.g. only nonce or
//!     storage changed) → balance untouched by this tx — leave whatever an
//!     earlier tx (or nothing) established;
//!   - account in `pre` but **absent from `post` entirely** → destroyed
//!     (self-destruct) → balance `0`. This rule trusts the tracer's omission,
//!     so such addresses are reported separately
//!     ([`TraceChanges::zeroed_by_absence`]) and the follow loop confirms
//!     each against an independent reference before applying the block
//!     (ADR-0061);
//!   - later transactions override earlier ones (last-write-wins per
//!     address across the block).
//! - **Beacon withdrawals (EIP-4895)** — *not* visible to any tracer;
//!   merged from the block body's `withdrawals[]`, each `amount` a hex
//!   **gwei** quantity → `× 10⁹` wei, emitted as relative
//!   [`BlockUpdate::credits`] that `apply_block` resolves against the
//!   store's own verified prior (ADR-0018).
//!
//! # Block binding (ADR-0058)
//!
//! Body and trace are bound to height `n` and to each other before either
//! is used — see [`validate_block_binding`]. That catches an inconsistent
//! or partial feed; it cannot catch one that lies consistently in both,
//! which only an independent operator can (the reconcile loop).
//!
//! # Trust posture
//!
//! The feed endpoint is trusted for *data* (it is the balance oracle by
//! construction) but never for *shape*: every hex quantity, every field
//! access is checked, and anything malformed is a loud [`FeedError`],
//! never a guessed value. Cross-provider reconciliation (`docs/sync.md`;
//! the binary's follow loop) is what bounds a lying/buggy endpoint: store
//! values are periodically diffed against an independent provider's
//! `eth_getBalance` at the same height, and any mismatch halts serving.

use std::collections::{BTreeMap, BTreeSet};

use risepir_proto::{keccak256, Balance, BlockUpdate};
use serde_json::{json, Value};

use crate::FeedError;

/// Wei per gwei — withdrawal `amount`s are gwei on the wire (EIP-4895).
const WEI_PER_GWEI: u128 = 1_000_000_000;

/// First Ethereum mainnet block that carries a `withdrawals` list: the
/// Shanghai/Capella activation (EIP-4895), block 17,034,870 (2023-04-12).
/// From here on a block body without `withdrawals` is malformed, not
/// "pre-Shanghai" — the feed supports mainnet only (`expected_chain_id`
/// is 1), so one constant is enough.
pub const SHANGHAI_BLOCK: u64 = 17_034_870;

/// A 20-byte Ethereum address (pre-keccak — [`BlockUpdate`] carries the
/// hashed form; reconciliation needs the raw address to ask a reference
/// RPC about it).
pub type Address = [u8; 20];

/// Minimal async JSON-RPC 2.0 client over `reqwest` — one POST per call,
/// no batching, no retries (the follow loop's own cadence is the retry:
/// re-asking for the same finalized block is idempotent).
pub struct RpcClient {
    url: String,
    http: reqwest::Client,
    /// Test-only: forces one [`Limits`] for every method, in place of
    /// [`limits_for`].
    #[cfg(test)]
    limits_override: Option<Limits>,
}

/// The per-request transport bounds of one JSON-RPC call (ADR-0057): a
/// hard cap on the response body and a deadline on the whole exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Limits {
    /// Largest response body accepted, in bytes.
    max_body: usize,
    /// Deadline from sending the request to the last body byte.
    total: std::time::Duration,
}

/// The method whose result is the heavy one (ADR-0024's 7.2 MB block).
const TRACE_METHOD: &str = "debug_traceBlockByNumber";

/// Trace bodies above this are logged with their size: evidence for
/// tuning [`limits_for`] if a real block ever approaches the cap.
const TRACE_SIZE_LOG_THRESHOLD: usize = 10_000_000;

/// Largest non-2xx body read. Only the head matters — the status, plus the
/// `{"code","message"}` of a refusal, feed the depth-refusal classifier.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Per-method bounds (ADR-0057). Generous on purpose: a cap or deadline
/// that is too low wedges the follow loop on that block for good (it may
/// never skip one), while one that is too high only loosens the memory
/// bound. The heaviest block on record is 7.2 MB (ADR-0024).
fn limits_for(method: &str) -> Limits {
    use std::time::Duration;
    match method {
        TRACE_METHOD => Limits {
            max_body: 128 * 1024 * 1024,
            total: Duration::from_secs(120),
        },
        "eth_getBlockByNumber" => Limits {
            max_body: 32 * 1024 * 1024,
            total: Duration::from_secs(60),
        },
        _ => Limits {
            max_body: 256 * 1024,
            total: Duration::from_secs(15),
        },
    }
}

/// What this client identifies itself as. **Load-bearing, not cosmetic:**
/// `reqwest` sends no `User-Agent` at all by default, and Cloudflare-fronted
/// public RPC endpoints reject that outright — `eth.merkle.io` answers a
/// UA-less POST with a `403` HTML challenge page while answering the
/// identical request with any UA set. Diagnosing that costs an afternoon,
/// because every hand-check with `curl` (which always sends one) succeeds
/// and only the application sees the 403.
const USER_AGENT: &str = concat!("risepir-rpc/", env!("CARGO_PKG_VERSION"));

/// How long to wait for a TCP+TLS connection to the endpoint.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long the endpoint may send **nothing at all** before the call is
/// abandoned (ADR-0035).
///
/// This is the server-side half of the same defect that wedged the browser
/// page: "no retries — the follow loop's own cadence is the retry" (above)
/// is only true for a call that *returns*. Without these two bounds a
/// half-open socket to the feed — the far side gone without a FIN, which
/// is ordinary behaviour for a public endpoint behind a load balancer —
/// left `finalized()` or `block_update()` awaiting forever, and the follow
/// loop with it: no error, so no retry, no `critical`, no log line. The
/// server would simply stop following the chain while continuing to answer
/// `/setup` and `/answer` from a frozen head, and the only outward sign
/// would be the front end's own "stalled at block N" (`web/app.js`) 15
/// minutes later.
///
/// It bounds *silence*, not total duration — the total duration is bounded
/// separately, per method, by [`limits_for`] (ADR-0057: an endpoint that
/// trickles one byte a minute is never silent for 60 s yet never finishes).
/// A legitimately slow `trace_block` on an archive endpoint is still not cut
/// off mid-answer: its total deadline is orders of magnitude above any
/// observed latency. 60 s rather than the Rust PIR client's 30 s
/// (`READ_STALL_TIMEOUT`, crates/risepir-http/src/client.rs) because these
/// are heavy archive calls against a keyless public endpoint, and a false
/// timeout here is cheap anyway: the loop re-asks for the same finalized
/// block, which is idempotent by construction.
const READ_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

impl RpcClient {
    /// A client for `url`. No I/O yet.
    ///
    /// # Panics
    ///
    /// If the HTTP client cannot be built — only possible from a broken
    /// TLS backend, which is a deployment-environment failure rather than
    /// anything this crate can recover from.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            http: reqwest::Client::builder()
                .user_agent(USER_AGENT)
                .connect_timeout(CONNECT_TIMEOUT)
                .read_timeout(READ_STALL_TIMEOUT)
                .build()
                .expect("reqwest client with a static user-agent"),
            #[cfg(test)]
            limits_override: None,
        }
    }

    /// [`Self::new`] with one [`Limits`] forced for every method.
    #[cfg(test)]
    fn with_limits(url: impl Into<String>, limits: Limits) -> Self {
        Self {
            limits_override: Some(limits),
            ..Self::new(url)
        }
    }

    fn limits_for_call(&self, method: &str) -> Limits {
        #[cfg(test)]
        if let Some(l) = self.limits_override {
            return l;
        }
        limits_for(method)
    }

    /// The endpoint URL this client talks to.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// One JSON-RPC call. `Ok` is the `result` member; a transport failure,
    /// non-2xx status, JSON-RPC `error` member, or missing `result` is a
    /// [`FeedError::Rpc`] — except one that looks like the endpoint
    /// refusing to serve state at this depth/height, which is a
    /// [`FeedError::DepthRefused`] instead (ADR-0036; see that variant's
    /// docs for the classification heuristic and why misclassifying it is
    /// safe). A transport failure (no response received at all) is never
    /// classified either way — there is no status or body to classify.
    pub async fn call(&self, method: &str, params: Value) -> Result<Value, FeedError> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let rpc_err = |detail: String| FeedError::Rpc {
            method: method.to_string(),
            detail,
        };
        // Picks `DepthRefused` over the plain `Rpc` above whenever the
        // heuristic matches — same `method`, same `detail` text either way,
        // so this changes nothing a caller sees via `Display`, only which
        // variant `is_depth_refusal()` reports.
        let classified_err = |status: u16, code: Option<i64>, message: &str, detail: String| {
            if looks_like_depth_refusal(status, code, message) {
                FeedError::DepthRefused {
                    method: method.to_string(),
                    detail,
                }
            } else {
                FeedError::Rpc {
                    method: method.to_string(),
                    detail,
                }
            }
        };

        let limits = self.limits_for_call(method);
        let resp = self
            .http
            .post(&self.url)
            .timeout(limits.total)
            .json(&body)
            .send()
            .await
            .map_err(|e| rpc_err(io_detail("transport", e, limits.total)))?;
        let status = resp.status();
        if !status.is_success() {
            // Best-effort and bounded: the status is already known, so a
            // failing or oversized body only costs the body-based half of
            // the classification. Publicnode's own archive-depth refusal is
            // a bare `{"code":...,"message":...}` body on a `403`, which
            // `extract_json_rpc_code_message` reads directly; the `403`
            // alone is already sufficient for `looks_like_depth_refusal`
            // even when a *different* endpoint's non-2xx body is not JSON
            // at all.
            let bytes = read_error_head(resp).await;
            let (code, message) = extract_json_rpc_code_message(&bytes);
            let detail = format!(
                "HTTP {status}: {}",
                String::from_utf8_lossy(&bytes[..bytes.len().min(200)])
            );
            return Err(classified_err(status.as_u16(), code, &message, detail));
        }
        let bytes = read_capped(resp, limits.max_body)
            .await
            .map_err(|e| match e {
                BodyError::TooLarge => rpc_err(format!(
                    "response exceeded {} bytes (ADR-0057 cap for {method})",
                    limits.max_body
                )),
                BodyError::Read(e) => rpc_err(io_detail("body read", e, limits.total)),
            })?;
        if method == TRACE_METHOD && bytes.len() > TRACE_SIZE_LOG_THRESHOLD {
            eprintln!(
                "risepir-feed: {method} body from {} was {} bytes (cap {})",
                self.url,
                bytes.len(),
                limits.max_body
            );
        }
        let mut envelope: Value =
            serde_json::from_slice(&bytes).map_err(|e| rpc_err(format!("invalid JSON: {e}")))?;
        if let Some(err) = envelope.get("error") {
            // The shape a full (non-archive) node uses for its classic
            // "missing trie node" / "pruned" refusal: a `200` carrying a
            // JSON-RPC `error` member rather than a non-2xx status.
            let code = err.get("code").and_then(Value::as_i64);
            let message = err.get("message").and_then(Value::as_str).unwrap_or("");
            let detail = format!("JSON-RPC error: {err}");
            return Err(classified_err(status.as_u16(), code, message, detail));
        }
        match envelope.get_mut("result") {
            Some(r) => Ok(r.take()),
            None => Err(rpc_err("response has neither result nor error".to_string())),
        }
    }

    /// `eth_getBalance(addr, block)` — used by reconciliation (against a
    /// *different* provider than the feed's own) and by the bootstrap-seam
    /// check. Errors are loud; a reconciler must never treat "could not
    /// fetch" as "matched".
    pub async fn balance_at(&self, addr: &Address, block: u64) -> Result<Balance, FeedError> {
        Ok(self.balance_at_raw(addr, block).await?.0)
    }

    /// [`Self::balance_at`], also handing back the provider's **raw**
    /// `result` string exactly as it arrived — not re-rendered from the
    /// parsed value.
    ///
    /// # Why the raw string is worth keeping
    ///
    /// The crate's own `parse_hex_u128` normalises:
    /// `"0x0de0b6b3a7640000"`,
    /// `"0xDE0B6B3A7640000"` and `"0xde0b6b3a7640000"` all parse to the
    /// same `u128`, so a comparison made *after* parsing can only ever
    /// test the number. A caller checking that this service is
    /// byte-for-byte substitutable for a public RPC needs the other
    /// half — that the string on the wire is the same string too — and
    /// once the value is parsed that evidence is gone. So it is returned
    /// alongside rather than reconstructed.
    ///
    /// # Errors
    ///
    /// Exactly [`Self::balance_at`]'s.
    pub async fn balance_at_raw(
        &self,
        addr: &Address,
        block: u64,
    ) -> Result<(Balance, String), FeedError> {
        let addr_hex = format!("0x{}", hex(addr));
        let result = self
            .call("eth_getBalance", json!([addr_hex, format!("0x{block:x}")]))
            .await?;
        let s = result
            .as_str()
            .ok_or_else(|| parse_err("eth_getBalance", "result is not a string"))?;
        let value = parse_hex_u128(s).map_err(|e| parse_err("eth_getBalance", &e))?;
        Ok((value, s.to_string()))
    }

    /// `eth_getBlockByNumber(n, true)` parsed for the checkpoint
    /// cross-check (ADR-0060): `Ok(None)` when the provider answers `null`
    /// (it does not have block `n` — lagging, or pruned), `Err` when it
    /// cannot be asked or its answer is malformed. Neither is a verdict on
    /// the feed; the caller treats both as "the reference did not answer".
    /// Bounded like every `eth_getBlockByNumber` call (32 MiB, 60 s,
    /// ADR-0057).
    pub async fn block_full(&self, n: u64) -> Result<Option<ReferenceBlock>, FeedError> {
        let block = self
            .call("eth_getBlockByNumber", json!([format!("0x{n:x}"), true]))
            .await?;
        if block.is_null() {
            return Ok(None);
        }
        parse_reference_block(n, &block).map(Some)
    }
}

/// Why a bounded body read stopped.
enum BodyError {
    /// The declared or streamed size passed the cap.
    TooLarge,
    /// The transport failed (including the total deadline firing).
    Read(reqwest::Error),
}

/// Streamed body accumulation with a hard byte cap (ADR-0057): refuses a
/// declared `Content-Length` over `max_len` before reading anything, then
/// streams chunk by chunk so a body with no (or a lying) length is cut at
/// the cap rather than buffered whole.
async fn read_capped(mut resp: reqwest::Response, max_len: usize) -> Result<Vec<u8>, BodyError> {
    if resp.content_length().is_some_and(|n| n > max_len as u64) {
        return Err(BodyError::TooLarge);
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(BodyError::Read)? {
        if out.len().saturating_add(chunk.len()) > max_len {
            return Err(BodyError::TooLarge);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// The first [`MAX_ERROR_BODY_BYTES`] of a non-2xx body. Never fails: the
/// body only refines a classification the status already made, so a read
/// error or an oversized body just ends the read early with what arrived.
async fn read_error_head(mut resp: reqwest::Response) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < MAX_ERROR_BODY_BYTES {
        match resp.chunk().await {
            Ok(Some(chunk)) => out.extend_from_slice(&chunk),
            Ok(None) | Err(_) => break,
        }
    }
    out.truncate(MAX_ERROR_BODY_BYTES);
    out
}

/// Error text for a failed send or body read; a timeout names the total
/// deadline so an operator can tell it from a refused connection. The
/// endpoint URL is stripped from the error text: `--feed-url` values can
/// carry an API key and this string reaches the operator log (ADR-0067).
fn io_detail(what: &str, e: reqwest::Error, total: std::time::Duration) -> String {
    let e = e.without_url();
    if e.is_timeout() {
        format!(
            "{what}: timed out (total deadline {}s, idle {}s): {e}",
            total.as_secs_f32(),
            READ_STALL_TIMEOUT.as_secs()
        )
    } else {
        format!("{what}: {e}")
    }
}

/// One configured endpoint plus whether its `eth_chainId` has been
/// confirmed to match the deployment's chain.
///
/// A fallback that was unreachable at startup stays in the list
/// *unverified*; it is re-checked before its data is ever accepted (see
/// [`RpcFeed::ensure_chain_verified`]), so "temporarily down" never
/// becomes "silently trusted".
struct Endpoint {
    rpc: RpcClient,
    chain_verified: std::sync::atomic::AtomicBool,
}

/// The real-mainnet feed: follows `finalized` over an ordered list of
/// JSON-RPC endpoints that serve `debug_traceBlockByNumber` with the
/// prestate tracer (verified live: dRPC's keyless `https://eth.drpc.org`
/// does, with `https://eth.merkle.io` behind it for the blocks dRPC's
/// free plan refuses).
///
/// Not an implementation of the synchronous [`crate::Feed`] trait — this
/// type is async through and through; the binary's follow loop drives it
/// directly. The one seam shared with every other producer is the
/// [`BlockUpdate`] it emits.
pub struct RpcFeed {
    /// Ordered endpoints: `endpoints[0]` is the primary, the rest are
    /// fallbacks tried in order. Never empty.
    endpoints: Vec<Endpoint>,
    chain_id: u64,
}

impl RpcFeed {
    /// Connect-and-verify a single endpoint. Equivalent to
    /// [`Self::new_multi`] with a one-element list.
    pub async fn new(url: impl Into<String>, expected_chain_id: u64) -> Result<Self, FeedError> {
        Self::new_multi(vec![url.into()], expected_chain_id).await
    }

    /// Connect-and-verify an **ordered** endpoint list: `urls[0]` is the
    /// primary, the rest are fallbacks tried in order whenever a call on
    /// an earlier one fails.
    ///
    /// # Why fallbacks exist
    ///
    /// A single endpoint is a single point of *permanent* failure, not
    /// just a slow one. Keyless public providers refuse individual blocks
    /// on plan limits — dRPC answers `debug_traceBlockByNumber` for most
    /// blocks in ~1 s but returns `HTTP 408 "Request timeout on the free
    /// plan"` for occasional heavy ones, deterministically, however many
    /// times it is asked. The follow loop must never skip a block (a
    /// skipped block is a wrong balance), so it retries forever — and a
    /// deployment following mainnet wedges permanently on the first such
    /// block. Observed live on 2026-07-26: the complete-set deployment
    /// stopped at block 25,613,828 and stayed there through 55 identical
    /// retries. A second endpoint that *does* serve that block clears it
    /// in one call.
    ///
    /// Fallbacks are consulted per call, in order, and the primary is
    /// always tried first — so a rate-limited-but-permissive endpoint is
    /// a perfectly good fallback: it is asked only for the rare block the
    /// primary refuses.
    ///
    /// # Startup strictness, and why it differs by position
    ///
    /// A **chain-id mismatch is always fatal**, wherever it appears: an
    /// endpoint serving another chain's blocks would corrupt the database,
    /// and that is a misconfiguration no retry fixes.
    ///
    /// An endpoint being merely *unreachable* is treated by position:
    ///
    /// - **primary** — fatal, unchanged: a deployment that cannot reach
    ///   its feed is dead on arrival.
    /// - **fallback** — a warning. It stays in the list, unverified, and
    ///   its chain id is checked before its data is ever used. Killing a
    ///   deployment because a *backup* endpoint had a bad minute would
    ///   make the fallback mechanism worse than no fallback at all —
    ///   which is exactly what happened on 2026-07-26, when a transient
    ///   `403` from the fallback aborted startup on a server holding a
    ///   36 GB state file it had spent 33 minutes building.
    ///
    /// # Errors
    ///
    /// [`FeedError::Internal`] if `urls` is empty;
    /// [`FeedError::ChainIdMismatch`] if any endpoint reports the wrong
    /// chain; whatever the primary's `eth_chainId` failed with, if it did.
    pub async fn new_multi(urls: Vec<String>, expected_chain_id: u64) -> Result<Self, FeedError> {
        if urls.is_empty() {
            return Err(FeedError::Internal(
                "feed needs at least one endpoint URL".to_string(),
            ));
        }
        let mut endpoints = Vec::with_capacity(urls.len());
        for (i, url) in urls.into_iter().enumerate() {
            let rpc = RpcClient::new(url);
            let verified = match verify_chain(&rpc, expected_chain_id).await {
                Ok(()) => true,
                // Wrong chain: fatal at any position.
                Err(e @ FeedError::ChainIdMismatch { .. }) => return Err(e),
                // Unreachable primary: fatal, as before.
                Err(e) if i == 0 => return Err(e),
                // Unreachable fallback: keep it, unverified.
                Err(e) => {
                    eprintln!(
                        "risepir-feed: WARNING: fallback feed endpoint {} did not verify at startup ({e}); \
                         keeping it in the chain — its chain id will be re-checked before any of its data is used",
                        rpc.url()
                    );
                    false
                }
            };
            endpoints.push(Endpoint {
                rpc,
                chain_verified: std::sync::atomic::AtomicBool::new(verified),
            });
        }
        Ok(Self {
            endpoints,
            chain_id: expected_chain_id,
        })
    }

    /// Confirms `ep`'s chain id if startup could not. Cheap after the
    /// first success (one relaxed atomic load).
    async fn ensure_chain_verified(&self, ep: &Endpoint) -> Result<(), FeedError> {
        use std::sync::atomic::Ordering;
        if ep.chain_verified.load(Ordering::Relaxed) {
            return Ok(());
        }
        verify_chain(&ep.rpc, self.chain_id).await?;
        ep.chain_verified.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// The verified chain id this feed was constructed against.
    pub const fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// The **primary** JSON-RPC client (for ad-hoc calls like the
    /// bootstrap-seam `eth_getBalance`).
    pub fn rpc(&self) -> &RpcClient {
        &self.endpoints[0].rpc
    }

    /// Every configured endpoint URL, primary first — what the deployment
    /// logs at startup so the operator can see the actual fallback order.
    pub fn urls(&self) -> Vec<&str> {
        self.endpoints.iter().map(|e| e.rpc.url()).collect()
    }

    /// Current `finalized` block number (ADR-0007). Tries each endpoint
    /// in order; see [`Self::new_multi`].
    pub async fn finalized(&self) -> Result<u64, FeedError> {
        let mut failures = Vec::new();
        for ep in &self.endpoints {
            if let Err(e) = self.ensure_chain_verified(ep).await {
                failures.push(format!("{}: unverified ({e})", ep.rpc.url()));
                continue;
            }
            match Self::finalized_on(&ep.rpc).await {
                Ok(n) => return Ok(n),
                Err(e) => failures.push(format!("{}: {e}", ep.rpc.url())),
            }
        }
        Err(all_failed("eth_getBlockByNumber(finalized)", &failures))
    }

    async fn finalized_on(rpc: &RpcClient) -> Result<u64, FeedError> {
        let block = rpc
            .call("eth_getBlockByNumber", json!(["finalized", false]))
            .await?;
        let num = block
            .get("number")
            .and_then(Value::as_str)
            .ok_or_else(|| parse_err("eth_getBlockByNumber(finalized)", "missing number"))?;
        let num =
            parse_hex_u128(num).map_err(|e| parse_err("eth_getBlockByNumber(finalized)", &e))?;
        u64::try_from(num).map_err(|_| {
            parse_err(
                "eth_getBlockByNumber(finalized)",
                "block number does not fit u64",
            )
        })
    }

    /// One finalized block's complete [`BlockUpdate`]: traced transaction
    /// effects as absolute `changes`, EIP-4895 withdrawals as relative
    /// `credits`, keys already `keccak256`-hashed (ADR-0008). The raw
    /// (pre-hash) addresses ride alongside in [`FetchedBlock`] — the
    /// reconciliation loop needs them to ask a reference RPC, and a
    /// partial-mode deployment needs the credit recipients to filter
    /// credits it cannot honestly resolve (no complete prior).
    ///
    /// Tries each configured endpoint in order (see [`Self::new_multi`]);
    /// the returned error names every endpoint and why each declined, so
    /// a genuinely unavailable block is distinguishable from one provider
    /// having a bad day.
    pub async fn block_update(&self, n: u64) -> Result<FetchedBlock, FeedError> {
        let mut failures = Vec::new();
        for ep in &self.endpoints {
            if let Err(e) = self.ensure_chain_verified(ep).await {
                failures.push(format!("{}: unverified ({e})", ep.rpc.url()));
                continue;
            }
            match Self::block_update_on(&ep.rpc, n).await {
                Ok(b) => return Ok(b),
                Err(e) => failures.push(format!("{}: {e}", ep.rpc.url())),
            }
        }
        Err(all_failed(&format!("block_update({n})"), &failures))
    }

    async fn block_update_on(rpc: &RpcClient, n: u64) -> Result<FetchedBlock, FeedError> {
        let hex_n = format!("0x{n:x}");

        let block = rpc
            .call("eth_getBlockByNumber", json!([hex_n.clone(), false]))
            .await?;
        if block.is_null() {
            return Err(FeedError::Rpc {
                method: "eth_getBlockByNumber".to_string(),
                detail: format!("block {n} not available on this endpoint"),
            });
        }

        let trace = rpc
            .call(
                "debug_traceBlockByNumber",
                json!([hex_n, {"tracer": "prestateTracer", "tracerConfig": {"diffMode": true}}]),
            )
            .await?;
        // Bind body and trace to block `n` and to each other before
        // either is used (ADR-0058): a failure here is an ordinary feed
        // failure, so the endpoint chain moves on to the next provider.
        let binding = validate_block_binding(n, &block, &trace)?;
        let credited = credits_from_block(n, &block)?;
        let TraceChanges {
            changes: changed,
            zeroed_by_absence: zeroed,
        } = changes_from_trace(&trace)?;

        let changes = changed.iter().map(|(a, b)| (keccak256(a), *b)).collect();
        let credits = credited.iter().map(|(a, b)| (keccak256(a), *b)).collect();
        Ok(FetchedBlock {
            update: BlockUpdate {
                block: n,
                changes,
                credits,
            },
            changed,
            zeroed,
            credited,
            hash: binding.hash,
            parent_hash: binding.parent_hash,
            tx_hashes: binding.tx_hashes,
        })
    }
}

/// What [`RpcFeed::block_update`] hands back: the hashed-key
/// [`BlockUpdate`] the server consumes, plus the raw-address views the
/// deployment's own loops need (reconciliation sampling, partial-mode
/// credit filtering). `changed`/`credited` are exactly the pre-hash
/// counterparts of `update.changes`/`update.credits`, index-aligned.
pub struct FetchedBlock {
    /// The server-facing update (keys `keccak256`-hashed, ADR-0008).
    pub update: BlockUpdate,
    /// Raw `(address, post-block balance)` per tx-changed account.
    pub changed: Vec<(Address, Balance)>,
    /// The addresses in `changed` whose final value is `0` **only because**
    /// the trace listed them in `pre` and omitted them from `post` (the
    /// absence rule, see [`TraceChanges::zeroed_by_absence`]). The follow
    /// loop confirms each against an independent reference before applying
    /// the block (ADR-0061).
    pub zeroed: Vec<Address>,
    /// Raw `(address, amount_wei)` per withdrawal, block order, duplicates
    /// kept.
    pub credited: Vec<(Address, Balance)>,
    /// The block's own hash, as the feed's block body claims it. Checked
    /// only for shape here; the follow loop links it to the next block's
    /// `parent_hash` (ADR-0058).
    pub hash: [u8; 32],
    /// The parent hash the block body claims (shape-checked, as `hash`).
    pub parent_hash: [u8; 32],
    /// The body's transaction hashes, in block order. With `hash`,
    /// `parent_hash`, `credited` (the withdrawals, in order) and the senders
    /// implied by `changed`, this is what the reference cross-check compares
    /// at a checkpoint (ADR-0060).
    pub tx_hashes: Vec<[u8; 32]>,
}

/// What [`validate_block_binding`] extracts from a body it accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockBinding {
    /// The block's own `hash`.
    pub hash: [u8; 32],
    /// The block's `parentHash`.
    pub parent_hash: [u8; 32],
    /// The body's transaction hashes, in order (each shape-checked).
    pub tx_hashes: Vec<[u8; 32]>,
}

/// Checks that the `eth_getBlockByNumber(n, false)` body and the
/// `debug_traceBlockByNumber(n)` result both describe block `n` and agree
/// with each other (ADR-0058), without any I/O:
///
/// 1. the body's `number` is `n` (not another block's body);
/// 2. the trace has exactly one entry per transaction in the body, and
///    where an entry carries `txHash` it equals the body's hash at that
///    index (case-insensitive; an absent `txHash` is tolerated, the length
///    check is not) — this is what rejects "no changes" for a non-empty
///    block;
/// 3. `withdrawals` is present from [`SHANGHAI_BLOCK`] on;
/// 4. `hash` and `parentHash` are well-formed 32-byte hex.
///
/// It does **not** prove the body is the canonical block `n` — a feed
/// that lies consistently in body and trace passes; see ADR-0058.
pub fn validate_block_binding(
    n: u64,
    block: &Value,
    trace: &Value,
) -> Result<BlockBinding, FeedError> {
    const M: &str = "eth_getBlockByNumber";
    let rpc_err = |detail: String| FeedError::Rpc {
        method: M.to_string(),
        detail,
    };

    let number = block
        .get("number")
        .and_then(Value::as_str)
        .ok_or_else(|| parse_err(M, "missing number"))?;
    let number = parse_hex_u128(number).map_err(|e| parse_err(M, &e))?;
    if number != u128::from(n) {
        return Err(rpc_err(format!(
            "block body is for height {number}, asked for {n}"
        )));
    }

    let txs = block
        .get("transactions")
        .and_then(Value::as_array)
        .ok_or_else(|| parse_err(M, "missing transactions array"))?;
    let traced = trace
        .as_array()
        .ok_or_else(|| parse_err("debug_traceBlockByNumber", "result is not an array"))?;
    if traced.len() != txs.len() {
        return Err(rpc_err(format!(
            "block {n} has {} transaction(s) but the trace has {} entr{}",
            txs.len(),
            traced.len(),
            if traced.len() == 1 { "y" } else { "ies" }
        )));
    }
    let mut tx_hashes = Vec::with_capacity(txs.len());
    for (i, tx) in txs.iter().enumerate() {
        let s = tx
            .as_str()
            .ok_or_else(|| parse_err(M, &format!("transactions[{i}] is not a hash string")))?;
        tx_hashes.push(parse_hash32(s).ok_or_else(|| {
            parse_err(
                M,
                &format!("transactions[{i}] is not 0x + 64 hex digits: {s:.80?}"),
            )
        })?);
    }
    for (i, (tx, entry)) in txs.iter().zip(traced).enumerate() {
        let Some(claimed) = entry.get("txHash") else {
            continue; // not every tracer emits it; the length check above still applies
        };
        let body_hash = tx
            .as_str()
            .ok_or_else(|| parse_err(M, &format!("transactions[{i}] is not a hash string")))?;
        let same = claimed
            .as_str()
            .is_some_and(|c| c.eq_ignore_ascii_case(body_hash));
        if !same {
            return Err(rpc_err(format!(
                "trace entry {i} is for transaction {claimed}, block {n} has {body_hash} there"
            )));
        }
    }

    require_withdrawals(n, block)?;

    Ok(BlockBinding {
        hash: block_hash_field(block, "hash")?,
        parent_hash: block_hash_field(block, "parentHash")?,
        tx_hashes,
    })
}

/// A 32-byte hash member of a block body, length-checked before decoding.
fn block_hash_field(block: &Value, name: &str) -> Result<[u8; 32], FeedError> {
    const M: &str = "eth_getBlockByNumber";
    let s = block
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| parse_err(M, &format!("missing {name}")))?;
    parse_hash32(s)
        .ok_or_else(|| parse_err(M, &format!("{name} is not 0x + 64 hex digits: {s:.80?}")))
}

/// What an independent operator's `eth_getBlockByNumber(n, true)` says about
/// block `n` — exactly the fields the checkpoint cross-check compares with
/// the feed's body (ADR-0060). Parsed by [`parse_reference_block`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceBlock {
    /// The body's own `number` (the cross-check requires it to be the height
    /// that was asked for).
    pub number: u64,
    /// The block's `hash`.
    pub hash: [u8; 32],
    /// The block's `parentHash`.
    pub parent_hash: [u8; 32],
    /// `transactions[].hash`, in block order.
    pub tx_hashes: Vec<[u8; 32]>,
    /// `transactions[].from`, index-aligned with `tx_hashes`.
    pub senders: Vec<Address>,
    /// `(address, amount_wei)` per withdrawal, in block order — the same
    /// reading of the body as [`credits_from_block`].
    pub withdrawals: Vec<(Address, Balance)>,
}

/// Parses an `eth_getBlockByNumber(n, true)` result into a
/// [`ReferenceBlock`]. Every field the cross-check relies on must be present
/// and well-formed (hash lengths are checked before decoding); anything else
/// is an error, which the caller treats as "the reference did not answer"
/// — never as a verdict on the feed. `n` is the height that was asked for;
/// it only decides whether a `withdrawals` list is mandatory
/// ([`SHANGHAI_BLOCK`]) — whether the body's own `number` equals `n` is the
/// cross-check's business.
pub fn parse_reference_block(n: u64, block: &Value) -> Result<ReferenceBlock, FeedError> {
    const M: &str = "eth_getBlockByNumber";
    let number = block
        .get("number")
        .and_then(Value::as_str)
        .ok_or_else(|| parse_err(M, "missing number"))?;
    let number = parse_hex_u128(number).map_err(|e| parse_err(M, &e))?;
    let number =
        u64::try_from(number).map_err(|_| parse_err(M, "block number does not fit u64"))?;

    let txs = block
        .get("transactions")
        .and_then(Value::as_array)
        .ok_or_else(|| parse_err(M, "missing transactions array"))?;
    let mut tx_hashes = Vec::with_capacity(txs.len());
    let mut senders = Vec::with_capacity(txs.len());
    for (i, tx) in txs.iter().enumerate() {
        let field = |name: &str| {
            tx.get(name).and_then(Value::as_str).ok_or_else(|| {
                parse_err(
                    M,
                    &format!("transactions[{i}] has no {name} (is it a full transaction object?)"),
                )
            })
        };
        let h = field("hash")?;
        tx_hashes.push(parse_hash32(h).ok_or_else(|| {
            parse_err(
                M,
                &format!("transactions[{i}].hash is not 0x + 64 hex digits: {h:.80?}"),
            )
        })?);
        let f = field("from")?;
        senders.push(parse_address(f).ok_or_else(|| {
            parse_err(
                M,
                &format!("transactions[{i}].from is not 0x + 40 hex digits: {f:.80?}"),
            )
        })?);
    }

    Ok(ReferenceBlock {
        number,
        hash: block_hash_field(block, "hash")?,
        parent_hash: block_hash_field(block, "parentHash")?,
        tx_hashes,
        senders,
        withdrawals: credits_from_block(n, block)?,
    })
}

/// From [`SHANGHAI_BLOCK`] on, a body without `withdrawals` is an error:
/// treating it as "no withdrawals" would let a feed drop every credit of
/// the block unnoticed (ADR-0058).
fn require_withdrawals(n: u64, block: &Value) -> Result<(), FeedError> {
    if n >= SHANGHAI_BLOCK && block.get("withdrawals").is_none() {
        return Err(parse_err(
            "eth_getBlockByNumber",
            &format!(
                "block {n} is post-Shanghai (>= {SHANGHAI_BLOCK}) but has no withdrawals field"
            ),
        ));
    }
    Ok(())
}

// ─── Pure parsers (unit-tested on canned fixtures; no I/O) ──────────────

/// What [`changes_from_trace`] extracts from a block's trace.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TraceChanges {
    /// `(address, post-block balance)` per address whose balance any
    /// transaction changed, deterministic order, one entry per address (last
    /// transaction wins).
    pub changes: Vec<(Address, Balance)>,
    /// The subset of [`Self::changes`] whose **final** value for the block
    /// came from the absence rule (in `pre`, absent from `post` ⇒ destroyed ⇒
    /// `0`) rather than from an explicit post balance. Decided after the
    /// last-write-wins merge: an explicit post balance in a later transaction
    /// removes the address. These are the zeros that trust the tracer's
    /// omission, which the follow loop confirms against an independent
    /// reference before applying (ADR-0061).
    pub zeroed_by_absence: Vec<Address>,
}

/// Applies the diffMode rules (module docs) to a
/// `debug_traceBlockByNumber` result: the changed `(address, post-block
/// balance)` pairs (deterministic order, one entry per address, last
/// transaction wins) and which of them were zeroed by the absence rule
/// ([`TraceChanges`]).
pub fn changes_from_trace(trace: &Value) -> Result<TraceChanges, FeedError> {
    let txs = trace
        .as_array()
        .ok_or_else(|| parse_err("debug_traceBlockByNumber", "result is not an array"))?;

    let mut map: BTreeMap<Address, Balance> = BTreeMap::new();
    // Addresses whose current `map` value was set by the absence rule; an
    // explicit later balance takes the address back out (last write wins).
    let mut zeroed: BTreeSet<Address> = BTreeSet::new();
    for (i, tx) in txs.iter().enumerate() {
        let ctx = |what: &str| format!("tx[{i}]: {what}");
        let result = tx
            .get("result")
            .ok_or_else(|| parse_err("debug_traceBlockByNumber", &ctx("missing result")))?;
        if let Some(err) = result.get("error").and_then(Value::as_str) {
            // A tracer-level failure for one tx means the block's change
            // set is unknowable — never "skip and hope".
            return Err(parse_err(
                "debug_traceBlockByNumber",
                &ctx(&format!("tracer error: {err}")),
            ));
        }
        let pre = result
            .get("pre")
            .and_then(Value::as_object)
            .ok_or_else(|| parse_err("debug_traceBlockByNumber", &ctx("missing pre object")))?;
        let post = result
            .get("post")
            .and_then(Value::as_object)
            .ok_or_else(|| parse_err("debug_traceBlockByNumber", &ctx("missing post object")))?;

        for (addr_str, acct) in post {
            let addr = parse_address(addr_str)
                .ok_or_else(|| parse_err("debug_traceBlockByNumber", &ctx("bad post address")))?;
            match acct.get("balance") {
                Some(b) => {
                    let b = b.as_str().ok_or_else(|| {
                        parse_err(
                            "debug_traceBlockByNumber",
                            &ctx("post balance not a string"),
                        )
                    })?;
                    let wei = parse_hex_u128(b)
                        .map_err(|e| parse_err("debug_traceBlockByNumber", &ctx(&e)))?;
                    map.insert(addr, wei);
                    zeroed.remove(&addr);
                }
                None => { /* balance untouched by this tx */ }
            }
        }
        for (addr_str, _) in pre {
            if !post.contains_key(addr_str) {
                // In pre, absent from post: destroyed this tx.
                let addr = parse_address(addr_str).ok_or_else(|| {
                    parse_err("debug_traceBlockByNumber", &ctx("bad pre address"))
                })?;
                map.insert(addr, 0);
                zeroed.insert(addr);
            }
        }
    }
    Ok(TraceChanges {
        changes: map.into_iter().collect(),
        zeroed_by_absence: zeroed.into_iter().collect(),
    })
}

/// Extracts EIP-4895 withdrawal credits from a block body:
/// `(recipient, amount_wei)` per entry, in block order, duplicates kept
/// (they accumulate in `apply_block`). Blocks before [`SHANGHAI_BLOCK`]
/// (no `withdrawals` field) yield an empty list; from `SHANGHAI_BLOCK` on
/// a missing `withdrawals` is an error, never "none".
pub fn credits_from_block(n: u64, block: &Value) -> Result<Vec<(Address, Balance)>, FeedError> {
    require_withdrawals(n, block)?;
    let Some(withdrawals) = block.get("withdrawals") else {
        return Ok(Vec::new());
    };
    let withdrawals = withdrawals
        .as_array()
        .ok_or_else(|| parse_err("eth_getBlockByNumber", "withdrawals is not an array"))?;

    let mut out = Vec::with_capacity(withdrawals.len());
    for (i, w) in withdrawals.iter().enumerate() {
        let ctx = |what: &str| format!("withdrawals[{i}]: {what}");
        let addr = w
            .get("address")
            .and_then(Value::as_str)
            .and_then(parse_address_str)
            .ok_or_else(|| parse_err("eth_getBlockByNumber", &ctx("bad address")))?;
        let gwei = w
            .get("amount")
            .and_then(Value::as_str)
            .ok_or_else(|| parse_err("eth_getBlockByNumber", &ctx("missing amount")))?;
        let gwei = parse_hex_u128(gwei).map_err(|e| parse_err("eth_getBlockByNumber", &ctx(&e)))?;
        let wei = gwei
            .checked_mul(WEI_PER_GWEI)
            .ok_or_else(|| parse_err("eth_getBlockByNumber", &ctx("amount overflows wei")))?;
        // amount == 0 never occurs in real blocks but would be a harmless
        // no-op credit; kept rather than special-cased.
        out.push((addr, wei));
    }
    Ok(out)
}

// ─── small helpers ──────────────────────────────────────────────────────

/// Heuristic: does `(status, code, message)` look like the endpoint
/// refusing to serve state at the requested depth, rather than an ordinary
/// transport hiccup or a plain rate limit? See [`FeedError::DepthRefused`]'s
/// docs for why misclassifying here is safe — it only ever changes request
/// volume and log lines, never whether a mismatch is detected.
///
/// - `status == 403` alone is sufficient — publicnode's live archive-depth
///   refusal is exactly this (`HTTP 403 {"code":-32602,"message":"Archive
///   requests require a personal token..."}`), independent of whether the
///   body parsed at all.
/// - Otherwise, the JSON-RPC error `code` must be `-32602` or `-32000`
///   *and* `message` must contain (case-insensitively) one of a handful of
///   known archive/pruning phrases. A plain `-32000` with an unrelated
///   message (e.g. "execution reverted") does not qualify, and neither does
///   a rate limit under a different code (e.g. `429`/`-32005`).
fn looks_like_depth_refusal(status: u16, code: Option<i64>, message: &str) -> bool {
    if status == 403 {
        return true;
    }
    if code == Some(-32602) || code == Some(-32000) {
        const NEEDLES: [&str; 5] = [
            "archive",
            "missing trie node",
            "state is not available",
            "state unavailable",
            "pruned",
        ];
        let lower = message.to_ascii_lowercase();
        return NEEDLES.iter().any(|needle| lower.contains(needle));
    }
    false
}

/// Best-effort `(code, message)` extraction from a JSON-RPC-flavoured error
/// body, for feeding [`looks_like_depth_refusal`]. Tries the standard
/// envelope's `error` object first (`{"error":{"code":...,"message":...}}`),
/// then a bare `{"code":...,"message":...}` with no envelope at all — what
/// publicnode's `403` archive-depth response actually is, on the wire.
/// Returns `(None, String::new())` for anything that is not JSON or has
/// neither shape: this only ever feeds a heuristic, never changes whether
/// the call is reported as an error, so silently giving up is the right
/// failure mode rather than propagating a second error about the error.
fn extract_json_rpc_code_message(bytes: &[u8]) -> (Option<i64>, String) {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return (None, String::new());
    };
    let obj = value.get("error").unwrap_or(&value);
    let code = obj.get("code").and_then(Value::as_i64);
    let message = obj
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    (code, message)
}

fn parse_err(method: &str, detail: &str) -> FeedError {
    FeedError::Parse {
        context: method.to_string(),
        detail: detail.to_string(),
    }
}

/// `eth_chainId` on `rpc`, checked against `expected`. Separated out
/// because it runs both at startup and lazily, before an endpoint that
/// could not be checked at startup is first trusted.
async fn verify_chain(rpc: &RpcClient, expected: u64) -> Result<(), FeedError> {
    let got = rpc.call("eth_chainId", json!([])).await?;
    let got = got
        .as_str()
        .ok_or_else(|| parse_err("eth_chainId", "result is not a string"))
        .and_then(|s| parse_hex_u128(s).map_err(|e| parse_err("eth_chainId", &e)))?;
    let got = u64::try_from(got).map_err(|_| parse_err("eth_chainId", "does not fit u64"))?;
    if got != expected {
        return Err(FeedError::ChainIdMismatch { expected, got });
    }
    Ok(())
}

/// Every configured endpoint declined the same call. Names each one and
/// its reason: with fallbacks configured, "the block did not load" is
/// almost always *one* provider's plan limit rather than the block being
/// unavailable, and the operator cannot tell which without the list.
fn all_failed(method: &str, failures: &[String]) -> FeedError {
    FeedError::Rpc {
        method: method.to_string(),
        detail: format!(
            "all {} endpoint(s) failed — {}",
            failures.len(),
            failures.join(" | ")
        ),
    }
}

/// `0x`-prefixed hex quantity → `u128`. Rejects empty digits, overflow,
/// and anything not `0x…` — never guesses.
fn parse_hex_u128(s: &str) -> Result<u128, String> {
    let digits = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| format!("expected 0x-hex quantity, got {s:?}"))?;
    if digits.is_empty() {
        return Err(format!("empty hex quantity: {s:?}"));
    }
    u128::from_str_radix(digits, 16).map_err(|_| format!("hex quantity does not fit u128: {s:?}"))
}

fn parse_address_str(s: &str) -> Option<Address> {
    parse_address(s)
}

/// `0x` + exactly 40 hex digits (either case).
fn parse_address(s: &str) -> Option<Address> {
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    if hex.len() != 40 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 20];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// `0x` + exactly 64 hex digits (either case) → 32 bytes. The length is
/// checked before anything is decoded.
fn parse_hash32(s: &str) -> Option<[u8; 32]> {
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(byte: u8) -> Address {
        [byte; 20]
    }
    fn a_hex(byte: u8) -> String {
        format!("0x{}", hex(&a(byte)))
    }

    // ── endpoint list handling ─────────────────────────────────────────

    /// An empty endpoint list is a configuration error, caught before any
    /// I/O — `clients[0]` is indexed unconditionally elsewhere, so an
    /// empty `RpcFeed` must be unconstructible rather than a latent panic.
    #[tokio::test]
    async fn new_multi_rejects_an_empty_endpoint_list() {
        match RpcFeed::new_multi(vec![], 1).await {
            Err(FeedError::Internal(msg)) => {
                assert!(msg.contains("at least one"), "unhelpful message: {msg}");
            }
            Err(other) => panic!("expected Internal, got {other:?}"),
            Ok(_) => panic!("an empty endpoint list must not construct an RpcFeed"),
        }
    }

    /// The client must identify itself. Cloudflare-fronted public RPC
    /// endpoints reject a `User-Agent`-less POST with a 403 HTML page,
    /// and `reqwest` sends none unless told to — so an empty UA silently
    /// removes a fallback from service while `curl` checks keep passing.
    #[test]
    fn rpc_client_sends_a_user_agent() {
        assert!(
            USER_AGENT.starts_with("risepir-rpc/"),
            "unexpected UA: {USER_AGENT}"
        );
        assert!(
            USER_AGENT.len() > "risepir-rpc/".len(),
            "UA must carry a version, got {USER_AGENT}"
        );
    }

    /// `all_failed` must name every endpoint that declined and its
    /// reason: with a fallback chain, "the block did not load" is usually
    /// one provider's plan limit, and the operator cannot tell which
    /// without the per-endpoint detail.
    #[test]
    fn all_failed_names_every_endpoint_and_reason() {
        let e = all_failed(
            "block_update(25613828)",
            &[
                "https://eth.drpc.org: HTTP 408 free plan".to_string(),
                "https://eth.merkle.io: HTTP 429".to_string(),
            ],
        );
        let FeedError::Rpc { method, detail } = e else {
            panic!("expected Rpc")
        };
        assert_eq!(method, "block_update(25613828)");
        assert!(detail.contains("all 2 endpoint(s) failed"), "{detail}");
        assert!(detail.contains("eth.drpc.org"), "{detail}");
        assert!(detail.contains("eth.merkle.io"), "{detail}");
        assert!(detail.contains("408"), "{detail}");
    }

    // ── changes_from_trace: the diffMode rules, one by one ─────────────

    #[test]
    fn post_balance_is_taken_pre_only_is_destroyed_no_balance_is_skipped() {
        let trace = serde_json::json!([
            {"txHash": "0x01", "result": {
                "pre": {
                    a_hex(0x11): {"balance": "0x64", "nonce": 1},        // balance changes
                    a_hex(0x22): {"balance": "0x0a"},                     // destroyed (absent from post)
                    a_hex(0x33): {"storage": {"0x0": "0x1"}},             // storage-only change
                },
                "post": {
                    a_hex(0x11): {"balance": "0xc8", "nonce": 2},
                    a_hex(0x33): {"storage": {"0x0": "0x2"}},             // no balance field -> skip
                    a_hex(0x44): {"balance": "0x01"},                     // created with funds
                }
            }}
        ]);
        let changes = changes_from_trace(&trace).unwrap().changes;
        assert_eq!(
            changes,
            vec![(a(0x11), 0xc8), (a(0x22), 0), (a(0x44), 1)],
            "0x33's storage-only change must not fabricate a balance entry"
        );
    }

    #[test]
    fn later_tx_wins_across_the_block() {
        let trace = serde_json::json!([
            {"result": {"pre": {a_hex(0x11): {"balance": "0x64"}}, "post": {a_hex(0x11): {"balance": "0x65"}}}},
            {"result": {"pre": {a_hex(0x11): {"balance": "0x65"}}, "post": {a_hex(0x11): {"balance": "0x70"}}}},
        ]);
        assert_eq!(
            changes_from_trace(&trace).unwrap().changes,
            vec![(a(0x11), 0x70)]
        );
    }

    #[test]
    fn destroyed_then_recreated_later_tx_wins() {
        let trace = serde_json::json!([
            // tx0 destroys 0x11
            {"result": {"pre": {a_hex(0x11): {"balance": "0x64"}}, "post": {}}},
            // tx1 recreates it with 5 wei
            {"result": {"pre": {}, "post": {a_hex(0x11): {"balance": "0x05"}}}},
        ]);
        assert_eq!(
            changes_from_trace(&trace).unwrap().changes,
            vec![(a(0x11), 5)]
        );
    }

    /// ADR-0061: only the absence rule puts an address in `zeroed_by_absence`.
    /// An explicit `post.balance == "0x0"` is a zero the tracer *stated*, so
    /// it is not in the set; an address absent from `post` is.
    #[test]
    fn zeroed_set_contains_only_absence_zeros() {
        let trace = serde_json::json!([
            {"result": {
                "pre": {
                    a_hex(0x11): {"balance": "0x64"},   // emptied, stated explicitly
                    a_hex(0x22): {"balance": "0x0a"},   // absent from post
                    a_hex(0x33): {"balance": "0x07"},   // unchanged balance, nonce only
                },
                "post": {
                    a_hex(0x11): {"balance": "0x0"},
                    a_hex(0x33): {"nonce": 2},
                }
            }}
        ]);
        let t = changes_from_trace(&trace).unwrap();
        assert_eq!(t.changes, vec![(a(0x11), 0), (a(0x22), 0)]);
        assert_eq!(t.zeroed_by_absence, vec![a(0x22)]);
    }

    /// The set is decided after the last-write-wins merge: an address zeroed
    /// by absence in one transaction and given an explicit balance in a later
    /// one is no longer a zero-by-absence (the explicit value is the final
    /// one), and the reverse order puts it back.
    #[test]
    fn zeroed_then_recreated_later_tx_is_removed_from_zeroed() {
        let destroyed =
            serde_json::json!({"result": {"pre": {a_hex(0x11): {"balance": "0x64"}}, "post": {}}});
        let recreated =
            serde_json::json!({"result": {"pre": {}, "post": {a_hex(0x11): {"balance": "0x05"}}}});
        let t = changes_from_trace(&serde_json::json!([destroyed, recreated])).unwrap();
        assert_eq!(t.changes, vec![(a(0x11), 5)]);
        assert!(t.zeroed_by_absence.is_empty(), "{:?}", t.zeroed_by_absence);

        // Reverse order: the absence zero is the last write.
        let t = changes_from_trace(&serde_json::json!([recreated, destroyed])).unwrap();
        assert_eq!(t.changes, vec![(a(0x11), 0)]);
        assert_eq!(t.zeroed_by_absence, vec![a(0x11)]);

        // An explicit zero after the absence zero is also "stated".
        let explicit_zero =
            serde_json::json!({"result": {"pre": {}, "post": {a_hex(0x11): {"balance": "0x0"}}}});
        let t = changes_from_trace(&serde_json::json!([destroyed, explicit_zero])).unwrap();
        assert_eq!(t.changes, vec![(a(0x11), 0)]);
        assert!(t.zeroed_by_absence.is_empty());
    }

    /// The real post-Cancun (EIP-6780) shape: a CREATE2 deploys to an address
    /// that already held 100 wei, the init code `SELFDESTRUCT`s in the same
    /// transaction (the only case in which it still deletes the account) and
    /// sends the funds to a beneficiary. The sender pays gas and the
    /// beneficiary is credited, both with explicit post balances; the deleted
    /// contract is in `pre` and absent from `post`.
    #[test]
    fn post_cancun_same_tx_create_and_destroy_at_a_prefunded_address() {
        let (sender, contract, beneficiary) = (0x11, 0x22, 0x33);
        let trace = serde_json::json!([
            {"txHash": "0x01", "result": {
                "pre": {
                    a_hex(sender): {"balance": "0x2710", "nonce": 7},
                    a_hex(contract): {"balance": "0x64"},
                    a_hex(beneficiary): {"balance": "0x01"},
                },
                "post": {
                    a_hex(sender): {"balance": "0x2000", "nonce": 8},
                    a_hex(beneficiary): {"balance": "0x65"},
                }
            }}
        ]);
        let t = changes_from_trace(&trace).unwrap();
        assert_eq!(
            t.changes,
            vec![
                (a(sender), 0x2000),
                (a(contract), 0),
                (a(beneficiary), 0x65)
            ]
        );
        assert_eq!(t.zeroed_by_absence, vec![a(contract)]);
    }

    #[test]
    fn nonce_only_change_after_balance_change_keeps_earlier_balance() {
        let trace = serde_json::json!([
            {"result": {"pre": {a_hex(0x11): {"balance": "0x64"}}, "post": {a_hex(0x11): {"balance": "0x99"}}}},
            // later tx touches 0x11's nonce only — balance stays 0x99
            {"result": {"pre": {a_hex(0x11): {"nonce": 5}}, "post": {a_hex(0x11): {"nonce": 6}}}},
        ]);
        assert_eq!(
            changes_from_trace(&trace).unwrap().changes,
            vec![(a(0x11), 0x99)]
        );
    }

    #[test]
    fn empty_block_yields_no_changes() {
        assert_eq!(
            changes_from_trace(&serde_json::json!([])).unwrap(),
            TraceChanges::default()
        );
    }

    #[test]
    fn tracer_error_for_one_tx_fails_the_block() {
        let trace = serde_json::json!([
            {"result": {"pre": {}, "post": {}}},
            {"result": {"error": "execution timeout"}},
        ]);
        let err = changes_from_trace(&trace).unwrap_err();
        assert!(matches!(err, FeedError::Parse { .. }), "{err}");
    }

    #[test]
    fn malformed_balance_or_address_fails_loudly() {
        for bad in [
            serde_json::json!([{"result": {"pre": {}, "post": {a_hex(0x11): {"balance": "123"}}}}]), // no 0x
            serde_json::json!([{"result": {"pre": {}, "post": {a_hex(0x11): {"balance": 123}}}}]), // not a string
            serde_json::json!([{"result": {"pre": {}, "post": {"0x1234": {"balance": "0x1"}}}}]), // short addr
            serde_json::json!([{"result": {"post": {}}}]), // missing pre
            serde_json::json!("not an array"),
        ] {
            assert!(
                changes_from_trace(&bad).is_err(),
                "accepted malformed trace: {bad}"
            );
        }
    }

    // ── credits_from_block ──────────────────────────────────────────────

    #[test]
    fn withdrawals_convert_gwei_to_wei_and_keep_duplicates_in_order() {
        let block = serde_json::json!({
            "number": "0x1",
            "withdrawals": [
                {"address": a_hex(0x11), "amount": "0x2fadbb68"},
                {"address": a_hex(0x11), "amount": "0x1"},
                {"address": a_hex(0x22), "amount": "0x0"},
            ]
        });
        let credits = credits_from_block(1, &block).unwrap();
        assert_eq!(
            credits,
            vec![
                (a(0x11), 0x2fadbb68u128 * 1_000_000_000),
                (a(0x11), 1_000_000_000),
                (a(0x22), 0),
            ]
        );
    }

    #[test]
    fn pre_shanghai_block_without_withdrawals_is_empty() {
        assert_eq!(
            credits_from_block(1, &serde_json::json!({"number": "0x1"})).unwrap(),
            vec![]
        );
        assert_eq!(
            credits_from_block(SHANGHAI_BLOCK - 1, &serde_json::json!({})).unwrap(),
            vec![],
            "the last pre-Shanghai block has no withdrawals field"
        );
    }

    #[test]
    fn post_shanghai_block_without_withdrawals_is_rejected() {
        for n in [SHANGHAI_BLOCK, SHANGHAI_BLOCK + 1, 25_000_000] {
            let err = credits_from_block(n, &serde_json::json!({"number": "0x1"})).unwrap_err();
            assert!(err.to_string().contains("withdrawals"), "{err}");
        }
        // An explicitly empty list is a real (rare) post-Shanghai block.
        assert_eq!(
            credits_from_block(SHANGHAI_BLOCK, &serde_json::json!({"withdrawals": []})).unwrap(),
            vec![]
        );
    }

    #[test]
    fn malformed_withdrawals_fail_loudly() {
        for bad in [
            serde_json::json!({"withdrawals": [{"address": a_hex(0x11)}]}), // no amount
            serde_json::json!({"withdrawals": [{"address": "0xzz", "amount": "0x1"}]}), // bad addr
            serde_json::json!({"withdrawals": [{"address": a_hex(0x11), "amount": "1"}]}), // no 0x
            serde_json::json!({"withdrawals": "nope"}),
        ] {
            assert!(
                credits_from_block(1, &bad).is_err(),
                "accepted malformed block: {bad}"
            );
        }
    }

    // ── validate_block_binding (ADR-0058) ──────────────────────────────

    const H1: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
    const H2: &str = "0x2222222222222222222222222222222222222222222222222222222222222222";
    const TX_A: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TX_B: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// A realistic `eth_getBlockByNumber(n, false)` body for a
    /// pre-Shanghai height (no `withdrawals`), carrying `txs`.
    fn body(n: u64, txs: &[&str]) -> Value {
        serde_json::json!({
            "number": format!("0x{n:x}"),
            "hash": H1,
            "parentHash": H2,
            "transactions": txs,
        })
    }

    /// One trace entry per tx hash, each with an empty-but-valid diff.
    fn trace_for(txs: &[&str]) -> Value {
        Value::Array(
            txs.iter()
                .map(|t| serde_json::json!({"txHash": t, "result": {"pre": {}, "post": {}}}))
                .collect(),
        )
    }

    #[test]
    fn well_formed_block_binds_and_returns_both_hashes() {
        let txs = [TX_A, TX_B];
        let b = validate_block_binding(100, &body(100, &txs), &trace_for(&txs)).unwrap();
        assert_eq!(b.hash, [0x11; 32]);
        assert_eq!(b.parent_hash, [0x22; 32]);
        assert_eq!(b.tx_hashes, vec![[0xaa; 32], [0xbb; 32]]);
    }

    #[test]
    fn malformed_transaction_hash_in_body_is_rejected() {
        for bad in [
            serde_json::json!(["0xaaaa"]),
            serde_json::json!([7]),
            serde_json::json!([{"hash": TX_A}]),
        ] {
            let mut b = body(100, &[TX_A]);
            b["transactions"] = bad.clone();
            assert!(
                validate_block_binding(100, &b, &trace_for(&[TX_A])).is_err(),
                "accepted transactions = {bad}"
            );
        }
    }

    #[test]
    fn wrong_block_number_in_body_is_rejected() {
        let txs = [TX_A];
        let err = validate_block_binding(100, &body(101, &txs), &trace_for(&txs)).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("height 101") && msg.contains("asked for 100"),
            "{msg}"
        );
        // Missing / malformed number is also refused.
        let mut b = body(100, &txs);
        b.as_object_mut().unwrap().remove("number");
        assert!(validate_block_binding(100, &b, &trace_for(&txs)).is_err());
        b["number"] = serde_json::json!("100");
        assert!(validate_block_binding(100, &b, &trace_for(&txs)).is_err());
    }

    #[test]
    fn trace_shorter_than_tx_count_is_rejected() {
        let txs = [TX_A, TX_B];
        let err = validate_block_binding(100, &body(100, &txs), &trace_for(&txs[..1])).unwrap_err();
        assert!(err.to_string().contains("2 transaction(s)"), "{err}");
    }

    #[test]
    fn trace_longer_than_tx_count_is_rejected() {
        let txs = [TX_A];
        let err =
            validate_block_binding(100, &body(100, &txs), &trace_for(&[TX_A, TX_B])).unwrap_err();
        assert!(err.to_string().contains("the trace has 2"), "{err}");
    }

    /// The exact attack of issue #61: a provider answers "no changes" for
    /// a block that has transactions.
    #[test]
    fn empty_trace_for_nonempty_block_is_rejected() {
        let txs = [TX_A, TX_B];
        let err =
            validate_block_binding(100, &body(100, &txs), &serde_json::json!([])).unwrap_err();
        assert!(matches!(err, FeedError::Rpc { .. }), "{err}");
        // ... while an empty trace for an empty block is the normal case.
        assert!(validate_block_binding(100, &body(100, &[]), &serde_json::json!([])).is_ok());
    }

    #[test]
    fn mismatched_txhash_at_index_is_rejected() {
        let swapped = trace_for(&[TX_B, TX_A]);
        let err = validate_block_binding(100, &body(100, &[TX_A, TX_B]), &swapped).unwrap_err();
        assert!(err.to_string().contains("trace entry 0"), "{err}");
        // A non-string txHash is a mismatch, not a skip.
        let bad = serde_json::json!([{"txHash": 7, "result": {"pre": {}, "post": {}}}]);
        assert!(validate_block_binding(100, &body(100, &[TX_A]), &bad).is_err());
    }

    #[test]
    fn txhash_comparison_ignores_hex_case() {
        let upper = format!("0x{}", "AA".repeat(32));
        let b = validate_block_binding(100, &body(100, &[TX_A]), &trace_for(&[upper.as_str()]));
        assert!(b.is_ok(), "{b:?}");
    }

    #[test]
    fn missing_txhash_is_tolerated() {
        let trace = serde_json::json!([
            {"result": {"pre": {}, "post": {}}},
            {"result": {"pre": {}, "post": {}}},
        ]);
        assert!(validate_block_binding(100, &body(100, &[TX_A, TX_B]), &trace).is_ok());
        // ... but the length check still applies without txHash.
        assert!(validate_block_binding(100, &body(100, &[TX_A, TX_B, TX_A]), &trace).is_err());
    }

    #[test]
    fn post_shanghai_binding_requires_withdrawals_at_the_boundary() {
        let txs = [TX_A];
        let mut last_pre = body(SHANGHAI_BLOCK - 1, &txs);
        assert!(
            validate_block_binding(SHANGHAI_BLOCK - 1, &last_pre, &trace_for(&txs)).is_ok(),
            "17_034_869 is pre-Shanghai: no withdrawals field is fine"
        );
        let first_post = body(SHANGHAI_BLOCK, &txs);
        let err =
            validate_block_binding(SHANGHAI_BLOCK, &first_post, &trace_for(&txs)).unwrap_err();
        assert!(err.to_string().contains("withdrawals"), "{err}");
        let mut with = first_post;
        with["withdrawals"] = serde_json::json!([]);
        assert!(validate_block_binding(SHANGHAI_BLOCK, &with, &trace_for(&txs)).is_ok());
        // A stray withdrawals field pre-Shanghai is not an error here.
        last_pre["withdrawals"] = serde_json::json!([]);
        assert!(validate_block_binding(SHANGHAI_BLOCK - 1, &last_pre, &trace_for(&txs)).is_ok());
    }

    #[test]
    fn malformed_hash_length_is_rejected() {
        let txs = [TX_A];
        let cases = [
            "0x1111",                                                              // short
            "0x11111111111111111111111111111111111111111111111111111111111111111", // 65 digits
            "1111111111111111111111111111111111111111111111111111111111111111",    // no 0x
            "0xzz11111111111111111111111111111111111111111111111111111111111111",  // non-hex
        ];
        for field in ["hash", "parentHash"] {
            for bad in cases {
                let mut b = body(100, &txs);
                b[field] = serde_json::json!(bad);
                assert!(
                    validate_block_binding(100, &b, &trace_for(&txs)).is_err(),
                    "accepted {field} = {bad}"
                );
            }
            let mut b = body(100, &txs);
            b.as_object_mut().unwrap().remove(field);
            assert!(validate_block_binding(100, &b, &trace_for(&txs)).is_err());
            b[field] = serde_json::json!(7);
            assert!(validate_block_binding(100, &b, &trace_for(&txs)).is_err());
        }
    }

    // ── parse_reference_block (ADR-0060) ───────────────────────────────

    /// A realistic `eth_getBlockByNumber(n, true)` body: full transaction
    /// objects (only the members the parser reads), post-Shanghai.
    fn reference_body(n: u64) -> Value {
        serde_json::json!({
            "number": format!("0x{n:x}"),
            "hash": H1,
            "parentHash": H2,
            "transactions": [
                {"hash": TX_A, "from": a_hex(0x01), "nonce": "0x1"},
                {"hash": TX_B, "from": a_hex(0x02), "nonce": "0x7"},
            ],
            "withdrawals": [
                {"index": "0x1", "validatorIndex": "0x2", "address": a_hex(0x03), "amount": "0x5"},
            ],
        })
    }

    #[test]
    fn reference_block_parses_every_compared_field() {
        let n = SHANGHAI_BLOCK + 10;
        let r = parse_reference_block(n, &reference_body(n)).unwrap();
        assert_eq!(r.number, n);
        assert_eq!(r.hash, [0x11; 32]);
        assert_eq!(r.parent_hash, [0x22; 32]);
        assert_eq!(r.tx_hashes, vec![[0xaa; 32], [0xbb; 32]]);
        assert_eq!(r.senders, vec![a(0x01), a(0x02)]);
        assert_eq!(r.withdrawals, vec![(a(0x03), 5 * WEI_PER_GWEI)]);
    }

    #[test]
    fn malformed_reference_block_is_an_error_not_a_verdict() {
        let n = SHANGHAI_BLOCK + 10;
        let long = format!("0x{}", "11".repeat(33));
        let mut cases: Vec<(&str, Value)> = Vec::new();
        let mut case = |what: &'static str, f: &dyn Fn(&mut Value)| {
            let mut b = reference_body(n);
            f(&mut b);
            cases.push((what, b));
        };
        case("missing number", &|b| {
            b.as_object_mut().unwrap().remove("number");
        });
        case("number without 0x", &|b| {
            b["number"] = serde_json::json!("12")
        });
        case("short hash", &|b| b["hash"] = serde_json::json!("0x1111"));
        case("65-digit parentHash", &|b| {
            b["parentHash"] = serde_json::json!(long.clone())
        });
        case("missing hash", &|b| {
            b.as_object_mut().unwrap().remove("hash");
        });
        case("missing transactions", &|b| {
            b.as_object_mut().unwrap().remove("transactions");
        });
        case("transactions as bare hashes", &|b| {
            b["transactions"] = serde_json::json!([TX_A, TX_B])
        });
        case("tx without from", &|b| {
            b["transactions"][1].as_object_mut().unwrap().remove("from");
        });
        case("tx with a short from", &|b| {
            b["transactions"][0]["from"] = serde_json::json!("0x1234")
        });
        case("tx with a bad hash", &|b| {
            b["transactions"][0]["hash"] = serde_json::json!("0xzz")
        });
        case("post-Shanghai without withdrawals", &|b| {
            b.as_object_mut().unwrap().remove("withdrawals");
        });
        case("withdrawal without amount", &|b| {
            b["withdrawals"][0]
                .as_object_mut()
                .unwrap()
                .remove("amount");
        });
        for (what, b) in cases {
            assert!(
                parse_reference_block(n, &b).is_err(),
                "accepted a reference block with: {what}"
            );
        }
        // Pre-Shanghai, a missing withdrawals list is fine (empty).
        let mut pre = reference_body(100);
        pre.as_object_mut().unwrap().remove("withdrawals");
        assert!(parse_reference_block(100, &pre)
            .unwrap()
            .withdrawals
            .is_empty());
    }

    // ── hex parsing ─────────────────────────────────────────────────────

    #[test]
    fn hex_u128_rejects_garbage_and_accepts_bounds() {
        assert_eq!(parse_hex_u128("0x0").unwrap(), 0);
        assert_eq!(
            parse_hex_u128("0xffffffffffffffffffffffffffffffff").unwrap(),
            u128::MAX
        );
        for bad in ["", "0x", "12", "0xg", "0x100000000000000000000000000000000"] {
            assert!(parse_hex_u128(bad).is_err(), "accepted {bad:?}");
        }
    }

    // ── depth-refusal classification (ADR-0036) ─────────────────────────

    /// The exact publicnode wire response this classifier exists for:
    /// `HTTP 403 {"code":-32602,"message":"Archive requests require a
    /// personal token..."}`. Status alone is sufficient, and the embedded
    /// code/message (once extracted) agree independently.
    #[test]
    fn publicnode_archive_refusal_classifies_as_depth_refusal() {
        let body = br#"{"code":-32602,"message":"Archive requests require a personal token..."}"#;
        let (code, message) = extract_json_rpc_code_message(body);
        assert_eq!(code, Some(-32602));
        assert!(message.contains("Archive requests require a personal token"));
        assert!(looks_like_depth_refusal(403, code, &message));
        // The HTTP status alone is sufficient -- even a body that failed to
        // parse at all must still classify as a depth refusal on a 403.
        assert!(looks_like_depth_refusal(403, None, ""));
    }

    /// A full node's classic "missing trie node" / "pruned" errors ride a
    /// `200` with a JSON-RPC `error` member in the wild (Geth et al.), not a
    /// `403` -- the code+message branch must catch these too.
    #[test]
    fn full_node_pruning_errors_classify_without_a_403() {
        assert!(looks_like_depth_refusal(
            200,
            Some(-32000),
            "missing trie node abcd1234 (archive node needed?)"
        ));
        assert!(looks_like_depth_refusal(
            200,
            Some(-32000),
            "PRUNED: state not retained for this block"
        ));
        assert!(looks_like_depth_refusal(
            200,
            Some(-32602),
            "state is not available for the requested block"
        ));
    }

    /// A transport failure never reaches the classifier at all (no HTTP
    /// response exists to classify) -- it is built directly as a plain
    /// `Rpc`, and must never be misreported as a depth refusal.
    #[test]
    fn transport_error_is_not_a_depth_refusal() {
        let err = FeedError::Rpc {
            method: "eth_getBalance".to_string(),
            detail: "transport: error sending request".to_string(),
        };
        assert!(!err.is_depth_refusal());
    }

    /// A rate limit must not classify as a depth refusal, whether it
    /// surfaces as a `429` or as a `200` with an unrelated JSON-RPC code --
    /// a different failure mode with a different fix (backoff, not "stop
    /// asking this depth").
    #[test]
    fn rate_limit_is_not_a_depth_refusal() {
        assert!(!looks_like_depth_refusal(429, None, "Too Many Requests"));
        assert!(!looks_like_depth_refusal(
            429,
            Some(-32005),
            "limit exceeded, please retry later"
        ));
        assert!(!looks_like_depth_refusal(
            200,
            Some(-32005),
            "rate limit exceeded"
        ));
    }

    /// The right message with the wrong code, or no code at all, must not
    /// classify -- the rule is a conjunction, not just a keyword search.
    #[test]
    fn keyword_without_the_right_code_does_not_classify() {
        assert!(!looks_like_depth_refusal(
            200,
            Some(-32601),
            "archive node required"
        ));
        assert!(!looks_like_depth_refusal(
            200,
            None,
            "archive node required"
        ));
    }

    /// The right code with an unrelated message must not classify either --
    /// `-32000` alone covers a lot of ordinary JSON-RPC errors (e.g. a
    /// reverted call), not just depth refusals.
    #[test]
    fn right_code_without_a_keyword_does_not_classify() {
        assert!(!looks_like_depth_refusal(
            200,
            Some(-32000),
            "execution reverted"
        ));
    }

    /// `extract_json_rpc_code_message` must also read the standard envelope
    /// shape (`{"error":{"code":...,"message":...}}`), not just the bare
    /// shape publicnode's `403` uses.
    #[test]
    fn extract_reads_the_standard_envelope_shape_too() {
        let body = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"missing trie node xyz"}}"#;
        let (code, message) = extract_json_rpc_code_message(body);
        assert_eq!(code, Some(-32000));
        assert!(message.contains("missing trie node"));
    }

    /// Malformed/non-JSON bodies degrade to "nothing extracted" rather than
    /// panicking or erroring -- this only ever feeds a heuristic.
    #[test]
    fn extract_degrades_quietly_on_non_json() {
        assert_eq!(
            extract_json_rpc_code_message(b"not json at all"),
            (None, String::new())
        );
    }
}

/// Walks back from `finalized`, trying up to `max_lookback` additional
/// blocks behind it, and returns the newest one whose transaction count
/// (as reported by `tx_count`) is nonzero.
///
/// Exists so the live conformance gate below can never fail merely
/// because `finalized` itself landed on a genuine zero-transaction block
/// (issue #6: mainnet block 25,891,190 — `gasUsed 0x0`, 16 withdrawals,
/// zero transactions — is real; dRPC and merkle.io both correctly
/// returned `"result": []` for it). The walk is bounded so an unbroken
/// run of empty blocks, or a bug in `tx_count`, fails loudly with
/// [`FeedError::Rpc`] rather than looping forever or silently accepting
/// an empty block once the bound is exhausted.
///
/// Test-only: only the live, `--ignored` gate calls this for real (with
/// `tx_count` fetching `eth_getBlockByNumber(n, false).transactions.len()`
/// over the network); `block_selection_tests` below pins its behaviour —
/// skip-empty, pick-first-nonempty, bound-enforced — with no network at
/// all.
#[cfg(test)]
async fn pick_nonempty_block<F, Fut>(
    finalized: u64,
    max_lookback: u64,
    mut tx_count: F,
) -> Result<u64, FeedError>
where
    F: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = Result<usize, FeedError>>,
{
    for offset in 0..=max_lookback {
        let Some(n) = finalized.checked_sub(offset) else {
            break;
        };
        if tx_count(n).await? > 0 {
            return Ok(n);
        }
    }
    Err(FeedError::Rpc {
        method: "eth_getBlockByNumber".to_string(),
        detail: format!(
            "no block with >=1 transaction found within {max_lookback} block(s) back from finalized {finalized}"
        ),
    })
}

/// No-network unit tests for [`pick_nonempty_block`] (ONR-008 regression
/// coverage for issue #6). Each feeds it a synthetic, in-memory
/// `tx_count` closure — no RPC, no `#[ignore]`, runs on every
/// `cargo test`.
#[cfg(test)]
mod block_selection_tests {
    use super::*;

    /// An empty finalized block must be skipped, not accepted — the exact
    /// defect issue #6 reports (finalized sat on a real zero-tx block).
    #[tokio::test]
    async fn skips_an_empty_finalized_block() {
        let counts = [0usize, 3usize];
        let n = pick_nonempty_block(100, 8, |block: u64| {
            let c = counts[(100 - block) as usize];
            async move { Ok(c) }
        })
        .await
        .expect("a non-empty block within the walk");
        assert_eq!(n, 99, "must walk back past the empty finalized block");
    }

    /// Among several candidates, the newest non-empty one is chosen — the
    /// walk must stop at the first hit, not keep going further back.
    #[tokio::test]
    async fn chooses_the_first_nonempty_block() {
        let counts = [0usize, 0usize, 5usize, 7usize];
        let n = pick_nonempty_block(100, 8, |block: u64| {
            let c = counts[(100 - block) as usize];
            async move { Ok(c) }
        })
        .await
        .expect("a non-empty block within the walk");
        assert_eq!(n, 98, "must stop at the first (newest) non-empty block");
    }

    /// An unbroken run of empty blocks longer than `max_lookback` must
    /// fail loudly rather than walk indefinitely or accept an empty block
    /// once the bound is exhausted.
    #[tokio::test]
    async fn enforces_the_lookback_bound() {
        let err = pick_nonempty_block(100, 4, |_block: u64| async move { Ok(0usize) })
            .await
            .expect_err("an unbroken run of empty blocks must exhaust the bound");
        assert!(
            matches!(err, FeedError::Rpc { .. }),
            "expected FeedError::Rpc, got {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains('4') && msg.contains("100"),
            "error should name the bound and the finalized block it started from: {msg}"
        );
    }
}

/// Transport bounds (ADR-0057, #62): each test runs the real `RpcClient`
/// against a local stub server that misbehaves in one way. Every call is
/// wrapped in a test-level timeout so a regression fails the test instead
/// of hanging the suite.
#[cfg(test)]
mod transport_limit_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// Longest any test waits for a call that should already have failed.
    const TEST_GUARD: Duration = Duration::from_secs(20);

    /// Serves every connection with `handler` (after draining the request).
    async fn spawn_stub<F, Fut>(handler: F) -> String
    where
        F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    drain_request(&mut sock).await;
                    handler(sock).await;
                });
            }
        });
        url
    }

    /// Reads one HTTP request (headers plus `Content-Length` body).
    async fn drain_request(sock: &mut TcpStream) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let Ok(n) = sock.read(&mut tmp).await else {
                return;
            };
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&tmp[..n]);
            let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let want = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if buf.len() >= end + 4 + want {
                return;
            }
        }
    }

    fn chunk(data: &[u8]) -> Vec<u8> {
        let mut out = format!("{:x}\r\n", data.len()).into_bytes();
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
        out
    }

    /// `limits` applied to every method by the client under test.
    fn client(url: &str, max_body: usize, total: Duration) -> RpcClient {
        RpcClient::with_limits(url, Limits { max_body, total })
    }

    async fn guarded(c: &RpcClient, method: &str) -> Result<Value, FeedError> {
        tokio::time::timeout(TEST_GUARD, c.call(method, json!([])))
            .await
            .expect("call hung past the test guard: the transport bound did not fire")
    }

    #[test]
    fn limits_for_pins_the_adr_0057_numbers() {
        let mib = 1024 * 1024;
        let secs = Duration::from_secs;
        assert_eq!(
            limits_for("debug_traceBlockByNumber"),
            Limits {
                max_body: 128 * mib,
                total: secs(120)
            }
        );
        assert_eq!(
            limits_for("eth_getBlockByNumber"),
            Limits {
                max_body: 32 * mib,
                total: secs(60)
            }
        );
        for m in ["eth_getBalance", "eth_chainId", "anything_else"] {
            assert_eq!(
                limits_for(m),
                Limits {
                    max_body: 256 * 1024,
                    total: secs(15)
                }
            );
        }
    }

    /// One byte every 50 ms never trips the 60 s idle `read_timeout`; only
    /// the total deadline can end it.
    #[tokio::test]
    async fn slow_trickle_is_cut_by_total_timeout() {
        let url = spawn_stub(|mut s| async move {
            let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
            if s.write_all(head).await.is_err() {
                return;
            }
            loop {
                if s.write_all(&chunk(b" ")).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        let c = client(&url, 1 << 20, Duration::from_millis(600));
        let t0 = Instant::now();
        let err = guarded(&c, "eth_chainId").await.expect_err("must be cut");
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "took {:?}",
            t0.elapsed()
        );
        let msg = err.to_string();
        assert!(msg.contains("timed out"), "unexpected error: {msg}");
        assert!(!err.is_depth_refusal());
    }

    /// An endless chunked body is cut at the cap, with the distinct error,
    /// and the client hangs up so the server stops sending.
    #[tokio::test]
    async fn endless_body_is_cut_at_the_cap() {
        const CAP: usize = 1 << 20;
        let sent = Arc::new(AtomicUsize::new(0));
        let stopped = Arc::new(AtomicBool::new(false));
        let (sent_s, stopped_s) = (Arc::clone(&sent), Arc::clone(&stopped));
        let url = spawn_stub(move |mut s| {
            let (sent, stopped) = (Arc::clone(&sent_s), Arc::clone(&stopped_s));
            async move {
                let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
                if s.write_all(head).await.is_err() {
                    stopped.store(true, Ordering::SeqCst);
                    return;
                }
                let block = chunk(&vec![b' '; 64 * 1024]);
                loop {
                    if s.write_all(&block).await.is_err() {
                        stopped.store(true, Ordering::SeqCst);
                        return;
                    }
                    sent.fetch_add(block.len(), Ordering::SeqCst);
                }
            }
        })
        .await;
        let c = client(&url, CAP, Duration::from_secs(15));
        let err = guarded(&c, "eth_chainId").await.expect_err("must be cut");
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("response exceeded {CAP} bytes")),
            "unexpected error: {msg}"
        );
        // The client dropped the connection: the server's writes fail soon
        // after (bounded by kernel socket buffers, not by the body).
        let t0 = Instant::now();
        while !stopped.load(Ordering::SeqCst) {
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "server never saw the hang-up"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            sent.load(Ordering::SeqCst) < CAP + 32 * 1024 * 1024,
            "server kept sending: {} bytes",
            sent.load(Ordering::SeqCst)
        );
    }

    /// A declared `Content-Length` over the cap is refused from the headers
    /// alone: the stub never sends a body byte, so reading would hang.
    #[tokio::test]
    async fn declared_content_length_over_cap_is_refused_before_reading() {
        let url = spawn_stub(|mut s| async move {
            let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10000000\r\n\r\n";
            let _ = s.write_all(head).await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        })
        .await;
        let c = client(&url, 1024, Duration::from_secs(15));
        let t0 = Instant::now();
        let err = guarded(&c, "eth_chainId")
            .await
            .expect_err("must be refused");
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "took {:?}",
            t0.elapsed()
        );
        assert!(
            err.to_string().contains("response exceeded 1024 bytes"),
            "unexpected error: {err}"
        );
    }

    /// A non-2xx body is read only up to 64 KiB (the stub's is endless) and
    /// the status still classifies the refusal.
    #[tokio::test]
    async fn non_2xx_body_is_capped_and_still_classifies_depth_refusal() {
        let url = spawn_stub(|mut s| async move {
            let head = b"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n";
            if s.write_all(head).await.is_err() {
                return;
            }
            let mut first =
                br#"{"code":-32602,"message":"Archive requests require a personal token"}"#
                    .to_vec();
            first.resize(64 * 1024, b' ');
            let block = chunk(&first);
            while s.write_all(&block).await.is_ok() {}
        })
        .await;
        // Default limits: the real per-method path, not the override.
        let c = RpcClient::new(&url);
        let err = guarded(&c, "eth_getBalance")
            .await
            .expect_err("403 is an error");
        assert!(err.is_depth_refusal(), "must stay classified: {err}");
        assert!(err.to_string().contains("HTTP 403"), "unexpected: {err}");
    }

    /// A 7.2 MB trace (ADR-0024's heaviest block) passes under the real
    /// per-method cap: guards against an accidentally tiny limit.
    #[tokio::test]
    async fn legit_7mb_trace_is_accepted() {
        let url = spawn_stub(|mut s| async move {
            let entry = format!("\"{}\"", "a".repeat(1000));
            let n = 7_200;
            let mut body = String::from(r#"{"jsonrpc":"2.0","id":1,"result":["#);
            for i in 0..n {
                if i > 0 {
                    body.push(',');
                }
                body.push_str(&entry);
            }
            body.push_str("]}");
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(body.as_bytes()).await;
        })
        .await;
        let c = RpcClient::new(&url);
        let result = guarded(&c, "debug_traceBlockByNumber")
            .await
            .expect("a 7.2 MB trace must be accepted");
        assert_eq!(result.as_array().map(Vec::len), Some(7_200));
    }
}

/// Live-network tests: run explicitly with
/// `cargo test -p risepir-feed --release -- --ignored`. They talk to
/// public keyless endpoints (dRPC for traces, publicnode for the
/// independent balance check) and assert this module's diffMode reading
/// of a real finalized block reproduces a second provider's
/// `eth_getBalance` exactly — the strongest offline-unavailable evidence
/// that the parsing rules above are the chain's own semantics.
#[cfg(test)]
mod live_tests {
    use super::*;

    const FEED_URL: &str = "https://eth.drpc.org";
    const CONFIRM_URL: &str = "https://ethereum-rpc.publicnode.com";

    #[tokio::test]
    #[ignore = "live network: dRPC + publicnode"]
    async fn live_block_update_matches_independent_provider() {
        let feed = RpcFeed::new(FEED_URL, 1)
            .await
            .expect("connect + chain id 1");
        let confirm = RpcClient::new(CONFIRM_URL);

        // Issue #6: `finalized` itself can land on a genuine
        // zero-transaction block (observed live: 25,891,190, `gasUsed
        // 0x0`, 16 withdrawals) -- walk back, bounded, to the newest
        // block that actually has a transaction to check, rather than
        // asserting a false universal ("no mainnet block is ever empty").
        const MAX_EMPTY_BLOCK_LOOKBACK: u64 = 64;
        let finalized = feed.finalized().await.expect("finalized");
        let n = pick_nonempty_block(finalized, MAX_EMPTY_BLOCK_LOOKBACK, |candidate| {
            let rpc = feed.rpc();
            async move {
                let block = rpc
                    .call(
                        "eth_getBlockByNumber",
                        json!([format!("0x{candidate:x}"), false]),
                    )
                    .await?;
                let txs = block
                    .get("transactions")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        parse_err("eth_getBlockByNumber", "missing transactions array")
                    })?;
                Ok(txs.len())
            }
        })
        .await
        .unwrap_or_else(|e| {
            panic!(
                "no block with a transaction found within {MAX_EMPTY_BLOCK_LOOKBACK} blocks of finalized {finalized}: {e}"
            )
        });
        if n != finalized {
            println!(
                "finalized block {finalized} has zero transactions; walked back to block {n} instead"
            );
        }

        let FetchedBlock {
            update,
            changed: raw_changes,
            hash,
            parent_hash,
            ..
        } = feed.block_update(n).await.expect("block_update");
        assert_eq!(update.block, n);

        // ADR-0058: the block identity the feed reports must be the one an
        // independent operator reports for the same height.
        let reference_block = confirm
            .call("eth_getBlockByNumber", json!([format!("0x{n:x}"), false]))
            .await
            .expect("confirm block body");
        let ref_field = |name: &str| {
            parse_hash32(
                reference_block
                    .get(name)
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| panic!("{CONFIRM_URL} block {n} has no {name}")),
            )
            .unwrap_or_else(|| panic!("{CONFIRM_URL} block {n}: malformed {name}"))
        };
        assert_eq!(
            hash,
            ref_field("hash"),
            "block {n} hash disagrees with {CONFIRM_URL}"
        );
        assert_eq!(
            parent_hash,
            ref_field("parentHash"),
            "block {n} parentHash disagrees with {CONFIRM_URL}"
        );
        assert!(
            !update.changes.is_empty(),
            "block {n} was chosen for having >=1 transaction, and a block with >=1 \
             transaction always has >=1 balance change (every transaction's sender \
             pays gas, even on revert)"
        );

        // The load-bearing check: our post-block balances, recomputed from
        // the trace, must equal what an INDEPENDENT provider says the
        // balance was at exactly block n. Withdrawal recipients are
        // excluded — their post-block balance additionally includes
        // credits the trace cannot see (that is ADR-0018's whole point).
        let withdrawal_recipients: std::collections::HashSet<Address> = {
            let block = feed
                .rpc()
                .call("eth_getBlockByNumber", json!([format!("0x{n:x}"), false]))
                .await
                .expect("block body");
            credits_from_block(n, &block)
                .expect("credits")
                .into_iter()
                .map(|(a, _)| a)
                .collect()
        };

        let mut checked = 0usize;
        for (addr, our_balance) in raw_changes.iter().take(24) {
            if withdrawal_recipients.contains(addr) {
                continue;
            }
            let reference = confirm
                .balance_at(addr, n)
                .await
                .expect("confirm balance_at");
            assert_eq!(
                *our_balance,
                reference,
                "trace-derived balance for 0x{} at block {n} disagrees with {CONFIRM_URL}",
                hex(addr)
            );
            checked += 1;
        }
        assert!(
            checked >= 5,
            "too few non-withdrawal addresses sampled ({checked}) to be meaningful"
        );
        println!(
            "live conformance: {checked} addresses byte-exact vs independent provider at block {n}"
        );
    }

    #[tokio::test]
    #[ignore = "live network: dRPC"]
    async fn live_chain_id_mismatch_rejected() {
        let err = match RpcFeed::new(FEED_URL, 11155111).await {
            Ok(_) => {
                panic!("a mainnet endpoint must be rejected when Sepolia's chain id is expected")
            }
            Err(e) => e,
        };
        assert!(
            matches!(
                err,
                FeedError::ChainIdMismatch {
                    expected: 11155111,
                    got: 1
                }
            ),
            "{err}"
        );
    }
}
