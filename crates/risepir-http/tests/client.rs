//! Real-socket integration test for [`risepir_http::PirHttpClient`]
//! (Stage 0.4 Part A): unlike `tests/http.rs` (which drives the router
//! in-process via `tower::oneshot`, no real network), this binds an actual
//! ephemeral TCP port, serves [`NodeState::router`] on it, and drives
//! every `PirHttpClient` method over genuine HTTP — the exact path
//! `risepir-rpc`'s JSON-RPC front end depends on.

use std::sync::Arc;

use ikpir_common::backend::simple::SimpleParams;
use ikpir_common::{SimpleConfig, SimplePirBackend};
use risepir_client::{Lookup, RisePirClient};
use risepir_feed::{Feed, MockConfig, MockFeed};
use risepir_http::{NodeState, PirHttpClient};
use risepir_proto::{Backend, Geometry, ValueCodec};
use risepir_server::{DeltaRing, RisePirServer};
use segmented_cuckoo::{Segmented2aryCuckooKVStore, Segmented2aryScheme};

const ARITY: u32 = 2;
const BUCKET_SIZE: u32 = 4;
const FINGERPRINT_BITS: u32 = 32;
// The deployed dimension: `PirHttpClient::setup` refuses any bundle below the
// client policy's LWE floor (ADR-0062), which is this default.
const LWE_DIM: u32 = SimpleParams::DEFAULT_LWE_DIM;

fn codec() -> ValueCodec {
    ValueCodec {
        key_tag_bits: 32,
        balance_bits: 96,
        checksum_bits: 16,
    }
}

/// Same shape as `tests/http.rs`'s own `build_node`, plus actually binding
/// and serving on a real (ephemeral) TCP port and returning the base URL a
/// [`PirHttpClient`] can reach it at.
async fn spawn_node() -> (String, MockFeed) {
    let (base, feed, _state) = spawn_node_with_state().await;
    (base, feed)
}

/// [`spawn_node`], also handing back the [`NodeState`] being served, for a
/// test that drives the node's own state (e.g. raises an integrity halt).
async fn spawn_node_with_state() -> (String, MockFeed, Arc<NodeState>) {
    let cfg = MockConfig {
        seed: 0xC0FF_EE00_1234_5678,
        num_genesis_keys: 1_500,
        changes_per_block: 30,
        inserts_per_block: 8,
        deletes_per_block: 8,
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
    let state = Arc::new(NodeState::new(server, DeltaRing::new(300), true));
    let router = NodeState::router(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("axum::serve");
    });

    (format!("http://{addr}"), feed, state)
}

/// `setup`/`head`/`answer` round trip over a real socket: bootstrap a
/// `RisePirClient` from `PirHttpClient::setup`, confirm `head() == 0`
/// before any block, then complete one full private lookup for a genesis
/// address via `PirHttpClient::answer` and check it matches ground truth.
#[tokio::test]
async fn setup_head_and_answer_round_trip_over_real_http() {
    let (base, feed) = spawn_node().await;
    let pir = PirHttpClient::new(&base);

    let bundle = pir.setup().await.expect("GET /setup");
    assert_eq!(bundle.params.arity(), ARITY as usize);
    assert_eq!(bundle.block, 0);
    let reshape_row_width_per_seg: Vec<u32> = bundle
        .backend_params
        .iter()
        .map(|sp| sp.reshape_row_width)
        .collect();
    let arity = bundle.params.arity();
    let epoch = risepir_http::wire::lineage_epoch(&bundle.backend_params);

    assert_eq!(
        pir.head().await.expect("GET /head"),
        0,
        "no blocks applied yet"
    );

    let mut client: RisePirClient<SimplePirBackend> = RisePirClient::from_setup(bundle, codec());
    let addr = MockFeed::address_for(0); // a real genesis address
    let (queries, ctx) = client.build_query(&addr);

    let (responses, at_block) = pir
        .answer(&queries, &epoch, &reshape_row_width_per_seg, arity)
        .await
        .expect("POST /answer");
    assert_eq!(at_block, 0);
    let result = client
        .finish(&addr, &ctx, responses, at_block)
        .expect("finish");
    assert_eq!(result, Lookup::Found(feed.balance_of(&addr)));
}

/// `sync` over a real socket: apply a handful of blocks directly against
/// the server's underlying `NodeState` (mirroring the still-out-of-scope
/// block-following driver), then pull the coalesced delta over HTTP via
/// `PirHttpClient::sync`, ingest it into a freshly-bootstrapped client, and
/// confirm a post-genesis private lookup matches ground truth — proving
/// `sync`'s `plaintext_bits`/`arity` decode plumbing is wired correctly
/// end to end, not just unit-tested against synthetic bytes.
#[tokio::test]
async fn sync_pulls_a_real_delta_over_http() {
    // A second, independent node — this test drives its own block stream
    // directly against a `NodeState`, so it needs a handle to that state,
    // which `spawn_node` deliberately does not return (the point of this
    // test file is the `PirHttpClient` surface, not `NodeState` itself —
    // `tests/http.rs` already covers driving `apply_block` in depth). So
    // this test builds its own small node inline instead of reusing
    // `spawn_node`, keeping a `state` handle to advance blocks with.
    let cfg = MockConfig {
        seed: 0xFEED_1234_5678_9ABC,
        num_genesis_keys: 800,
        changes_per_block: 20,
        inserts_per_block: 5,
        deletes_per_block: 5,
    };
    let mut feed = MockFeed::new(cfg.clone());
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
    let state = Arc::new(NodeState::new(server, DeltaRing::new(300), true));
    let router = NodeState::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("axum::serve");
    });
    let base = format!("http://{addr}");
    let pir = PirHttpClient::new(&base);

    let bundle = pir.setup().await.expect("GET /setup");
    let plaintext_bits = bundle.params.plaintext_bits;
    let arity = bundle.params.arity();
    let reshape_row_width_per_seg: Vec<u32> = bundle
        .backend_params
        .iter()
        .map(|sp| sp.reshape_row_width)
        .collect();
    let epoch = risepir_http::wire::lineage_epoch(&bundle.backend_params);
    let mut client: RisePirClient<SimplePirBackend> = RisePirClient::from_setup(bundle, codec());

    for _ in 0..10 {
        let upd = feed
            .next_block()
            .expect("feed")
            .expect("mock always has a next block");
        state.apply_block(&upd).await.expect("apply_block");
    }
    let head = pir.head().await.expect("GET /head");
    assert_eq!(head, 10);

    let delta = pir
        .sync(0, head, &epoch, plaintext_bits, arity as u32)
        .await
        .expect("GET /sync")
        .expect("sync must be Some: within the retention window");
    client.ingest_delta(&delta).expect("ingest_delta");

    // A live post-genesis address: query it privately and check it agrees
    // with the mock's exact ground truth.
    let live_addr = *feed.live_keys().first().expect("at least one live key");
    let (queries, ctx) = client.build_query(&live_addr);
    let (responses, at_block) = pir
        .answer(&queries, &epoch, &reshape_row_width_per_seg, arity)
        .await
        .expect("POST /answer");
    let result = client
        .finish(&live_addr, &ctx, responses, at_block)
        .expect("finish");
    assert_eq!(result, Lookup::Found(feed.balance_of(&live_addr)));

    // Out-of-window sync (from a block older than genesis's own history
    // could ever retain, i.e. asking for a range this ring never held)
    // must map to `Ok(None)`, never an `Err` or a fabricated delta — the
    // ring here has capacity 300 and only 10 blocks have ever been
    // pushed, so `to=200` (beyond the current head) exercises the
    // "requested range outside the retained window" 409 path.
    let out_of_window = pir
        .sync(0, 200, &epoch, plaintext_bits, arity as u32)
        .await
        .expect("GET /sync (out of window)");
    assert_eq!(
        out_of_window, None,
        "409 must map to Ok(None), never Err or a fabricated delta"
    );

    // A wrong lineage token is the *other* 409 (ADR-0033): same
    // `Ok(None)` mapping — the caller's recovery (a fresh /setup) is
    // identical, and a fabricated delta would be exactly the
    // cross-lineage wrong-answer channel the gate exists to close.
    let wrong_epoch = pir
        .sync(0, head, "0000000000000000", plaintext_bits, arity as u32)
        .await
        .expect("GET /sync (wrong epoch)");
    assert_eq!(
        wrong_epoch, None,
        "an epoch mismatch must map to Ok(None), never a delta"
    );
}

/// `PirHttpClient::head`/`setup`/`answer` against a server that returns a
/// non-2xx status (a malformed `/answer` body triggers the server's own
/// `400 Bad Request`) must surface as `ClientError::Status`, never a panic
/// and never silently treated as success. The epoch must be the real one:
/// the lineage gate runs *before* body validation, so a wrong token would
/// exercise the 409 path instead of the 400 this test pins.
#[tokio::test]
async fn non_200_status_surfaces_as_client_error() {
    let (base, _feed) = spawn_node().await;
    let pir = PirHttpClient::new(&base);
    let bundle = pir.setup().await.expect("GET /setup");
    let epoch = risepir_http::wire::lineage_epoch(&bundle.backend_params);

    let err = pir
        .answer(&[], &epoch, &[], 0)
        .await
        .expect_err("an empty query bundle mismatches this deployment's arity and must 400");
    match err {
        risepir_http::ClientError::Status { status, .. } => assert_eq!(status, 400),
        other => panic!("expected ClientError::Status, got {other:?}"),
    }

    // With a stale-lineage token the same call is refused at the gate —
    // `409`, before any body validation (ADR-0033).
    let err = pir
        .answer(&[], "0000000000000000", &[], 0)
        .await
        .expect_err("a wrong epoch must 409 at the lineage gate");
    match err {
        risepir_http::ClientError::Status { status, .. } => assert_eq!(status, 409),
        other => panic!("expected ClientError::Status(409), got {other:?}"),
    }
}

/// ADR-0054: a halted server answers `503 halted: <kind> at block <n>`, and
/// every client call surfaces it as `ClientError::Status` carrying that
/// status and body (so a caller's error message says why) — never a panic,
/// never an empty/zero success.
#[tokio::test]
async fn halted_server_surfaces_as_a_status_error_carrying_the_body() {
    use risepir_http::{ClientError, HaltKind};

    let (base, _feed, state) = spawn_node_with_state().await;
    let pir = PirHttpClient::new(&base);
    let bundle = pir.setup().await.expect("GET /setup before the halt");
    let epoch = risepir_http::wire::lineage_epoch(&bundle.backend_params);

    state.halt(HaltKind::Reconcile, "reconcile MISMATCH at block 0");

    fn assert_halted<T: std::fmt::Debug>(what: &str, r: Result<T, ClientError>) {
        match r {
            Err(e @ ClientError::Status { .. }) => {
                let ClientError::Status { status, body } = &e else {
                    unreachable!()
                };
                assert_eq!(*status, 503, "{what}");
                assert_eq!(body, "halted: reconcile at block 0", "{what}");
                // The rendered error is what the JSON-RPC front end and the
                // CLI show: it must carry both.
                let text = e.to_string();
                assert!(
                    text.contains("503") && text.contains("halted: reconcile"),
                    "{what}: {text}"
                );
            }
            other => panic!("{what}: expected ClientError::Status(503), got {other:?}"),
        }
    }

    assert_halted("head", pir.head().await);
    assert_halted("setup", pir.setup().await.map(|_| ()));
    assert_halted("recent", pir.recent().await);
    assert_halted("sync", pir.sync(0, 1, &epoch, 32, 2).await);
    assert_halted("answer", pir.answer(&[], &epoch, &[], 0).await);
    // `/mode` stays up: it is a constant, not store state.
    assert!(pir.mode().await.expect("GET /mode while halted"));
}

/// ADR-0062: a server that supplies a bundle weaker than the client's LWE
/// floor is refused by `PirHttpClient::setup`, and the refusal comes from the
/// parameter header alone — the stub serves *only* that header (a truncated
/// body), so an error naming the dimension, not the truncation, proves the
/// policy ran before the hint was read.
#[tokio::test]
async fn setup_refuses_a_weak_bundle_before_reading_the_hint() {
    use axum::routing::get;
    use risepir_http::{wire, ClientError};

    const WEAK_LWE_DIM: u32 = 512;
    let geom = Geometry::for_accounts(
        300,
        ARITY,
        BUCKET_SIZE,
        FINGERPRINT_BITS,
        &codec(),
        Backend::Simple,
    )
    .expect("geometry");
    let store = Segmented2aryCuckooKVStore::new(
        geom.num_buckets,
        geom.bucket_size,
        geom.fingerprint_bits,
        geom.value_bits,
        geom.plaintext_bits,
    )
    .expect("store");
    let server: RisePirServer<Segmented2aryScheme, SimplePirBackend> =
        RisePirServer::new(store, SimpleConfig::with_lwe_dim(WEAK_LWE_DIM), codec(), 0);
    let full = wire::encode_setup(&server.setup());
    // magic + scheme + 5 u32 + block u64 = 33, then 52 bytes per segment.
    let header_only = full[..33 + 52 * ARITY as usize].to_vec();

    // Sanity: the same server is well-formed to the structural decoder.
    assert!(wire::decode_setup(&full).is_ok());

    let router = axum::Router::new().route(
        "/setup",
        get(move || {
            let body = header_only.clone();
            async move { body }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("axum::serve");
    });

    let err = PirHttpClient::new(format!("http://{addr}"))
        .setup()
        .await
        .map(|_| ())
        .expect_err("a weak bundle must be refused");
    match err {
        ClientError::Wire(msg) => assert!(
            msg.contains("LWE dimension 512") && msg.contains("client policy"),
            "expected a policy refusal naming the dimension, got: {msg}"
        ),
        other => panic!("expected ClientError::Wire, got {other:?}"),
    }
}

/// `/sync` must answer for the block that was asked for: a delta for another
/// block would become the client's new head (a huge one would brick the
/// session), so `PirHttpClient::sync` rejects it (ADR-0062, D1).
#[tokio::test]
async fn sync_rejects_delta_for_wrong_block() {
    use axum::routing::get;
    use risepir_http::ClientError;
    use risepir_proto::{codec as delta_codec, BlockDelta};

    const PB: u32 = 8;
    // The stub ignores the query string and always serves a delta for block 9.
    let delta = BlockDelta {
        block: 9,
        per_segment: vec![vec![(1, vec![(2, 3i64)])]; ARITY as usize],
    };
    let body = delta_codec::encode_block_delta(&delta, PB);
    let router = axum::Router::new().route(
        "/sync",
        get(move || {
            let body = body.clone();
            async move { body }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("axum::serve");
    });
    let client = PirHttpClient::new(format!("http://{addr}"));

    for to in [5u64, 10, u64::MAX] {
        let err = client
            .sync(0, to, "0000000000000000", PB, ARITY)
            .await
            .map(|_| ())
            .expect_err("a delta for the wrong block must be refused");
        assert!(
            matches!(&err, ClientError::Wire(m) if m.contains("block 9") && m.contains("was requested")),
            "to={to}: {err:?}"
        );
    }

    // Asked for exactly what it served, it is accepted.
    let got = client
        .sync(0, 9, "0000000000000000", PB, ARITY)
        .await
        .expect("sync")
        .expect("200, not 409");
    assert_eq!(got.block, 9);
}
