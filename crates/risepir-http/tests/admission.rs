//! Admission control on the PIR port (#74, ADR-0068).
//!
//! What is pinned here, in the order the issue lists the three hazards:
//!
//! - `POST /answer`: a scan runs on a blocking thread under a small running
//!   cap, behind a bounded queue (`503` + `Retry-After` past it), is skipped
//!   if its client left while it was queued, and returns exactly the bytes a
//!   direct `RisePirServer::answer` produces; its body limit is derived from
//!   the geometry.
//! - `GET /sync`: coalescing and encoding run off the store's lock, the last
//!   few encoded responses are memoized, and the `409` checks run before the
//!   cache is consulted.
//! - `GET /setup`: encoded buffers alive at once are counted — including one
//!   pinned only by a `Range` slice — and a regeneration past the bound is a
//!   `503`.
//!
//! The slow-scan and slow-coalesce hooks are the `#[doc(hidden)]`
//! `NodeState::test_*` methods; nothing in the binaries calls them.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, Request, Response, StatusCode};
use tower::ServiceExt;

use ikpir_common::{SimpleConfig, SimplePirBackend};
use risepir_client::RisePirClient;
use risepir_feed::{Feed, MockConfig, MockFeed};
use risepir_http::{wire, NodeState, ANSWER_MAX_QUEUED, ANSWER_MAX_RUNNING};
use risepir_proto::{keccak256, Backend, Geometry, ValueCodec};
use risepir_server::{DeltaRing, RisePirServer};
use segmented_cuckoo::{Segmented2aryCuckooKVStore, Segmented2aryScheme};

const ARITY: u32 = 2;
const BUCKET_SIZE: u32 = 4;
const FINGERPRINT_BITS: u32 = 32;
const LWE_DIM: u32 = 256;

fn codec() -> ValueCodec {
    ValueCodec {
        key_tag_bits: 32,
        balance_bits: 96,
        checksum_bits: 16,
    }
}

fn build_node(ring_capacity: usize) -> (Arc<NodeState>, MockFeed) {
    let cfg = MockConfig {
        seed: 0xA11C_E999_0BAD_F00D,
        num_genesis_keys: 500,
        changes_per_block: 20,
        inserts_per_block: 5,
        deletes_per_block: 5,
    };
    let feed = MockFeed::new(cfg.clone());
    let value_codec = codec();
    let geom = Geometry::for_accounts(
        cfg.num_genesis_keys,
        ARITY,
        BUCKET_SIZE,
        FINGERPRINT_BITS,
        &value_codec,
        Backend::Simple,
    )
    .expect("geometry");
    let mut store = Segmented2aryCuckooKVStore::new(
        geom.num_buckets,
        geom.bucket_size,
        geom.fingerprint_bits,
        geom.value_bits,
        geom.plaintext_bits,
    )
    .expect("store");
    for (addr, bal) in feed.snapshot() {
        let v = value_codec.encode(&addr, bal).expect("encode genesis");
        store.insert(addr, &v).expect("insert genesis");
    }
    let server: RisePirServer<Segmented2aryScheme, SimplePirBackend> =
        RisePirServer::new(store, SimpleConfig::with_lwe_dim(LWE_DIM), value_codec, 0);
    let state = Arc::new(NodeState::new(server, DeltaRing::new(ring_capacity), true));
    (state, feed)
}

async fn apply_blocks(state: &Arc<NodeState>, feed: &mut MockFeed, n: usize) {
    for _ in 0..n {
        let upd = feed.next_block().expect("feed").expect("next block");
        state.apply_block(&upd).await.expect("apply_block");
    }
}

async fn send(app: &axum::Router, req: Request<Body>) -> Response<Body> {
    app.clone().oneshot(req).await.unwrap()
}

fn plain_get(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

async fn get(app: &axum::Router, uri: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
    let resp = send(app, plain_get(uri)).await;
    let (parts, body) = resp.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.unwrap().to_vec();
    (parts.status, parts.headers, bytes)
}

fn answer_request(epoch: &str, body: Vec<u8>) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(format!("/answer?epoch={epoch}"))
        .body(Body::from(body))
        .unwrap()
}

/// A valid query bundle for this deployment (what a real client would send).
async fn valid_query_body(app: &axum::Router) -> Vec<u8> {
    let (status, _, body) = get(app, "/setup").await;
    assert_eq!(status, StatusCode::OK);
    let bundle = wire::decode_setup(&body).expect("decode_setup");
    let mut client: RisePirClient<SimplePirBackend> = RisePirClient::from_setup(bundle, codec());
    let (queries, _ctx) = client.build_query(&keccak256(&[0x11u8; 20]));
    wire::encode_query_bundle(&queries)
}

/// One sample, by exact name-and-labels prefix, e.g. `risepir_answer_running`
/// or `risepir_overload_refusals_total{route="answer"}`.
async fn metric(app: &axum::Router, series: &str) -> u64 {
    let (status, _, body) = get(app, "/metrics").await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(body).unwrap();
    text.lines()
        .find_map(|l| {
            let rest = l.strip_prefix(series)?;
            rest.strip_prefix(' ')?.trim().parse::<u64>().ok()
        })
        .unwrap_or_else(|| panic!("series {series} not in /metrics:\n{text}"))
}

/// Polls `/metrics` until `series == want`, bounded.
async fn wait_for_metric(app: &axum::Router, series: &str, want: u64) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let v = metric(app, series).await;
        if v == want {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{series} never reached {want} (last {v})"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

// ── /answer ─────────────────────────────────────────────────────────────

/// With the runtime shrunk to two workers, eight concurrent slow scans must
/// not stop `/head` from answering: the scans run on blocking threads, not on
/// the workers. (Before #74 the scan ran inline on a worker, so two scans
/// pinned both workers and `/head` waited behind all eight.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answer_runs_off_the_runtime_workers() {
    let (state, _feed) = build_node(64);
    let app = NodeState::router(state.clone());
    let epoch = state.epoch().to_string();
    let body = valid_query_body(&app).await;
    state.test_set_scan_delay(Duration::from_millis(800));

    let answers: Vec<_> = (0..8)
        .map(|_| {
            let (app, epoch, body) = (app.clone(), epoch.clone(), body.clone());
            tokio::spawn(async move { send(&app, answer_request(&epoch, body)).await.status() })
        })
        .collect();
    // A plain thread sleep: the runtime's timer is driven by a worker, which
    // is exactly the thing a scan that blocks a worker would stall.
    std::thread::sleep(Duration::from_millis(150));

    // Issued from a spawned task so it needs a runtime worker, like a real
    // connection would.
    let probe_app = app.clone();
    let t0 = Instant::now();
    let head = tokio::spawn(async move { get(&probe_app, "/head").await.0 })
        .await
        .unwrap();
    let waited = t0.elapsed();
    assert_eq!(head, StatusCode::OK);
    assert!(
        waited < Duration::from_millis(400),
        "/head waited {waited:?} behind answers: scans are blocking the runtime workers"
    );

    for a in answers {
        assert_eq!(a.await.unwrap(), StatusCode::OK, "queued answers complete");
    }
}

/// 2 running + 16 queued fill the system; the next request is refused `503`
/// with `Retry-After`, counted per route, and everything admitted completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answer_overload_returns_503_with_retry_after() {
    let (state, _feed) = build_node(64);
    let app = NodeState::router(state.clone());
    let epoch = state.epoch().to_string();
    let body = valid_query_body(&app).await;
    state.test_set_scan_delay(Duration::from_millis(400));

    let admitted: Vec<_> = (0..ANSWER_MAX_RUNNING + ANSWER_MAX_QUEUED)
        .map(|_| {
            let (app, epoch, body) = (app.clone(), epoch.clone(), body.clone());
            tokio::spawn(async move { send(&app, answer_request(&epoch, body)).await.status() })
        })
        .collect();
    wait_for_metric(&app, "risepir_answer_running", ANSWER_MAX_RUNNING as u64).await;
    wait_for_metric(&app, "risepir_answer_queued", ANSWER_MAX_QUEUED as u64).await;

    let resp = send(&app, answer_request(&epoch, body.clone())).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp.headers().get(header::RETRY_AFTER).unwrap(), "2");
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );

    // Malformed bodies are rejected before they can take a queue place, even
    // now that the queue is full.
    let resp = send(&app, answer_request(&epoch, b"garbage".to_vec())).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    assert_eq!(
        metric(&app, "risepir_overload_refusals_total{route=\"answer\"}").await,
        1
    );
    assert_eq!(
        metric(
            &app,
            "risepir_request_errors_total{route=\"answer\",class=\"Overloaded\"}"
        )
        .await,
        1
    );

    for a in admitted {
        assert_eq!(
            a.await.unwrap(),
            StatusCode::OK,
            "every admitted answer is served"
        );
    }
    assert_eq!(metric(&app, "risepir_answer_running").await, 0);
    assert_eq!(metric(&app, "risepir_answer_queued").await, 0);
}

/// A request whose client leaves while it waits for a slot is never scanned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abandoned_queued_answer_is_not_scanned() {
    let (state, _feed) = build_node(64);
    let app = NodeState::router(state.clone());
    let epoch = state.epoch().to_string();
    let body = valid_query_body(&app).await;
    state.test_set_scan_delay(Duration::from_millis(500));

    let running: Vec<_> = (0..ANSWER_MAX_RUNNING)
        .map(|_| {
            let (app, epoch, body) = (app.clone(), epoch.clone(), body.clone());
            tokio::spawn(async move { send(&app, answer_request(&epoch, body)).await.status() })
        })
        .collect();
    wait_for_metric(&app, "risepir_answer_running", ANSWER_MAX_RUNNING as u64).await;

    let (a2, e2, b2) = (app.clone(), epoch.clone(), body.clone());
    let queued = tokio::spawn(async move { send(&a2, answer_request(&e2, b2)).await.status() });
    wait_for_metric(&app, "risepir_answer_queued", 1).await;

    // The client goes away: the handler future is dropped while queued.
    queued.abort();
    assert!(queued.await.unwrap_err().is_cancelled());
    wait_for_metric(&app, "risepir_answer_queued", 0).await;

    for r in running {
        assert_eq!(r.await.unwrap(), StatusCode::OK);
    }
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(
        state.test_scans_started(),
        ANSWER_MAX_RUNNING,
        "the abandoned request must not have been scanned"
    );
}

/// The bytes through the admission path are exactly what a direct
/// `RisePirServer::answer` encodes.
#[tokio::test]
async fn answer_bytes_unchanged() {
    let (state, _feed) = build_node(64);
    let app = NodeState::router(state.clone());
    let epoch = state.epoch().to_string();

    let (status, _, setup) = get(&app, "/setup").await;
    assert_eq!(status, StatusCode::OK);
    let bundle = wire::decode_setup(&setup).unwrap();
    let mut client: RisePirClient<SimplePirBackend> = RisePirClient::from_setup(bundle, codec());
    let (queries, _ctx) = client.build_query(&keccak256(&[0x11u8; 20]));

    let direct = state
        .with_server(|s| s.answer(&queries).expect("direct answer"))
        .await;
    let expected = wire::encode_response_bundle(&direct.0, direct.1);

    let resp = send(
        &app,
        answer_request(&epoch, wire::encode_query_bundle(&queries)),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-risepir-quarantine").unwrap(), "0");
    let got = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(got.as_ref(), expected.as_slice());
}

/// `/answer`'s body limit is the exact query-bundle length plus 4 KiB,
/// derived from the geometry: a body just over it is `413` (long before the
/// 8 MiB default), one at it reaches the decoder (`400` for junk).
#[tokio::test]
async fn answer_body_limit_is_derived_from_the_geometry() {
    let (state, _feed) = build_node(64);
    let app = NodeState::router(state.clone());
    let epoch = state.epoch().to_string();
    let valid = valid_query_body(&app).await;

    let (_, _, setup) = get(&app, "/setup").await;
    let bundle = wire::decode_setup(&setup).unwrap();
    let lens: Vec<u32> = bundle
        .backend_params
        .iter()
        .map(|p| p.reshape_rows)
        .collect();
    assert_eq!(valid.len(), wire::query_bundle_len(&lens));
    let limit = valid.len() + 4096;

    let resp = send(&app, answer_request(&epoch, vec![0u8; limit])).await;
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "at the limit: decoded, not 413"
    );
    let resp = send(&app, answer_request(&epoch, vec![0u8; limit + 1])).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let resp = send(&app, answer_request(&epoch, vec![0u8; 1024 * 1024])).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let resp = send(&app, answer_request(&epoch, valid)).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

// ── /sync ───────────────────────────────────────────────────────────────

/// A repeated `(from, to)` is served from the memo, byte-identically, with no
/// second coalesce; the memo holds four; and once `from` has left the ring
/// the request is `409` even though its encoding is still cached.
#[tokio::test]
async fn sync_cache_hit_returns_identical_bytes_and_409_still_fires_when_from_evicted() {
    let (state, mut feed) = build_node(8);
    let app = NodeState::router(state.clone());
    let epoch = state.epoch().to_string();
    apply_blocks(&state, &mut feed, 6).await;

    let uri = |from: u64, to: u64| format!("/sync?from={from}&to={to}&epoch={epoch}");

    let (s1, _, b1) = get(&app, &uri(1, 6)).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(state.test_coalesces_started(), 1);
    let (s2, h2, b2) = get(&app, &uri(1, 6)).await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(b2, b1, "a memoized response is byte-identical");
    assert_eq!(h2.get("x-risepir-quarantine").unwrap(), "0");
    assert_eq!(
        state.test_coalesces_started(),
        1,
        "the second request must be a cache hit"
    );

    // Four distinct keys fill the memo; a fifth evicts the least recently
    // used.
    for (from, to) in [(2, 6), (3, 6), (4, 6)] {
        assert_eq!(get(&app, &uri(from, to)).await.0, StatusCode::OK);
    }
    assert_eq!(state.test_coalesces_started(), 4);
    assert_eq!(get(&app, &uri(1, 6)).await.2, b1);
    assert_eq!(state.test_coalesces_started(), 4, "(1,6) is still memoized");
    assert_eq!(get(&app, &uri(5, 6)).await.0, StatusCode::OK);
    assert_eq!(state.test_coalesces_started(), 5);
    assert_eq!(get(&app, &uri(2, 6)).await.0, StatusCode::OK);
    assert_eq!(
        state.test_coalesces_started(),
        6,
        "(2,6) was the least recently used and was evicted"
    );

    // Push blocks 1..=6 out of the 8-block ring: (1,6) is still cached, and
    // still 409.
    apply_blocks(&state, &mut feed, 8).await;
    let (status, _, _) = get(&app, &uri(1, 6)).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "the retention check runs before the cache is consulted"
    );
    // Ahead of the head and empty ranges stay refused too.
    assert_eq!(get(&app, &uri(6, 100)).await.0, StatusCode::CONFLICT);
    assert_eq!(get(&app, &uri(9, 9)).await.0, StatusCode::CONFLICT);
}

/// While a (slow) coalesce runs, the store's write lock is free: an
/// `apply_block` completes well inside the coalesce delay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_does_not_hold_the_read_lock_while_coalescing() {
    let (state, mut feed) = build_node(16);
    let app = NodeState::router(state.clone());
    let epoch = state.epoch().to_string();
    apply_blocks(&state, &mut feed, 5).await;
    state.test_set_coalesce_delay(Duration::from_millis(1200));

    let (a, e) = (app.clone(), epoch.clone());
    let sync =
        tokio::spawn(async move { get(&a, &format!("/sync?from=0&to=5&epoch={e}")).await.0 });
    let deadline = Instant::now() + Duration::from_secs(5);
    while state.test_coalesces_started() == 0 {
        assert!(Instant::now() < deadline, "coalesce never started");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let upd = feed.next_block().unwrap().unwrap();
    tokio::time::timeout(Duration::from_millis(600), state.apply_block(&upd))
        .await
        .expect("apply_block must not wait for a sync's coalesce")
        .expect("apply_block");

    assert_eq!(sync.await.unwrap(), StatusCode::OK);
}

// ── /setup ──────────────────────────────────────────────────────────────

/// One streaming connection per generation, across forced regenerations: the
/// fourth regeneration is a `503`, and the live-generation gauge never goes
/// past three.
#[tokio::test]
async fn setup_generations_are_bounded() {
    // Ring of 8 ⇒ the cache goes stale one block past its pin (8/8 = 1).
    let (state, mut feed) = build_node(8);
    let app = NodeState::router(state.clone());
    let mut pinned: Vec<Response<Body>> = Vec::new();

    for generation in 1..=3usize {
        let resp = send(&app, plain_get("/setup")).await;
        assert_eq!(resp.status(), StatusCode::OK, "generation {generation}");
        pinned.push(resp); // a reader that has not read a byte
        assert_eq!(state.live_setup_generations(), generation);
        assert_eq!(state.setup_generation(), generation);
        apply_blocks(&state, &mut feed, 2).await;
    }

    let resp = send(&app, plain_get("/setup")).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp.headers().get(header::RETRY_AFTER).unwrap(), "300");
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert!(resp.headers().get("x-risepir-quarantine").is_none());
    assert_eq!(
        state.live_setup_generations(),
        3,
        "no fourth buffer was encoded"
    );
    assert_eq!(state.setup_generation(), 3);
    assert_eq!(metric(&app, "risepir_setup_live_generations").await, 3);
    assert_eq!(
        metric(&app, "risepir_overload_refusals_total{route=\"setup\"}").await,
        1
    );

    // /head and the rest of the data plane are unaffected.
    assert_eq!(get(&app, "/head").await.0, StatusCode::OK);

    // A reader finishing frees a generation; the next request regenerates.
    let first = pinned.remove(0);
    let first_bytes = to_bytes(first.into_body(), usize::MAX).await.unwrap();
    assert!(!first_bytes.is_empty());
    drop(first_bytes);
    assert_eq!(state.live_setup_generations(), 2);
    let resp = send(&app, plain_get("/setup")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(state.live_setup_generations(), 3);
    assert_eq!(state.setup_generation(), 4);
    pinned.push(resp);
}

/// A `206` slice is a view of the whole allocation, so a tiny range held by a
/// client that never drains pins the entire generation, and is counted.
#[tokio::test]
async fn range_slice_pins_whole_buffer_counts_as_live() {
    let (state, mut feed) = build_node(8);
    let app = NodeState::router(state.clone());

    let etag = format!("\"setup-{}-0\"", state.epoch());
    let resp = send(
        &app,
        Request::builder()
            .uri("/setup")
            .header(header::RANGE, "bytes=0-9")
            .header(header::IF_RANGE, etag)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(state.live_setup_generations(), 1);

    // Move the cache on; the 10-byte slice keeps generation 1 alive.
    apply_blocks(&state, &mut feed, 2).await;
    let (status, _, _) = get(&app, "/setup").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state.setup_generation(), 2);
    assert_eq!(
        state.live_setup_generations(),
        2,
        "the slice still pins generation 1's whole buffer"
    );

    let slice = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(slice.len(), 10);
    drop(slice);
    assert_eq!(state.live_setup_generations(), 1, "dropped with its slice");
}

/// The admission gauges and the per-route refusal counter exist from the
/// first scrape, at rest.
#[tokio::test]
async fn admission_metrics_are_present_at_rest() {
    let (state, _feed) = build_node(8);
    let app = NodeState::router(state);
    assert_eq!(metric(&app, "risepir_answer_running").await, 0);
    assert_eq!(metric(&app, "risepir_answer_queued").await, 0);
    assert_eq!(metric(&app, "risepir_sync_running").await, 0);
    assert_eq!(metric(&app, "risepir_setup_live_generations").await, 0);
    assert_eq!(
        metric(&app, "risepir_overload_refusals_total{route=\"answer\"}").await,
        0
    );
    assert_eq!(
        metric(&app, "risepir_overload_refusals_total{route=\"setup\"}").await,
        0
    );
}
