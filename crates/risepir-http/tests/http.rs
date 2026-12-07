//! In-process HTTP endpoint tests (`tower::ServiceExt::oneshot` — no real
//! network) for the RisePIR HTTP transport (`docs/plan.md` §3.4, Stage 0.3).
//!
//! (a) endpoint round-trips: `/setup`, `/head`, `POST /answer`.
//! (b) a malformed `POST /answer` body must return `400`, never panic.
//! (c) end to end: drive `NodeState::apply_block` for a MockFeed run, sync
//!     a real [`RisePirClient`] over HTTP, and diff its private answers
//!     against the mock's exact ground truth across live / deleted /
//!     never-existed addresses — mirroring `risepir-feed`'s own
//!     `mock_pipeline_matches_ground_truth_across_all_categories`, but with
//!     every PIR call now round-tripped through this crate's wire codec and
//!     axum handlers instead of calling `RisePirServer` in-process directly.

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use ikpir_common::{SimpleConfig, SimplePirBackend};
use risepir_client::{Lookup, RisePirClient};
use risepir_feed::{Feed, MockConfig, MockFeed};
use risepir_http::{wire, HaltKind, NodeState, StopKind};
use risepir_proto::{AddressHash, Backend, BlockDelta, Geometry, ValueCodec};
use risepir_server::{DeltaRing, RisePirServer};
use segmented_cuckoo::{Segmented2aryCuckooKVStore, Segmented2aryScheme};

const ARITY: u32 = 2;
const BUCKET_SIZE: u32 = 4;
const FINGERPRINT_BITS: u32 = 32;
const LWE_DIM: u32 = 512;

fn codec() -> ValueCodec {
    ValueCodec {
        key_tag_bits: 32,
        balance_bits: 96,
        checksum_bits: 16,
    }
}

/// Builds a small `NodeState` from a `MockFeed` genesis population, per
/// this crate's test spec: ~2000 genesis keys, `lwe_dim` 512, arity 2,
/// `bucket_size` 4, `ValueCodec{32,96,16}`, geometry via
/// `Geometry::for_accounts`. Returns the state (wrapped for the router) and
/// the still-live `MockFeed` so callers can keep driving blocks and querying
/// ground truth.
fn build_node() -> (Arc<NodeState>, MockFeed) {
    let cfg = MockConfig {
        seed: 0xA11C_E999_0BAD_F00D,
        num_genesis_keys: 2_000,
        changes_per_block: 40,
        inserts_per_block: 10,
        deletes_per_block: 10, // == inserts ⇒ live-set size invariant ⇒ no TableFull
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
    (state, feed)
}

async fn get(app: &axum::Router, uri: &str) -> (StatusCode, Vec<u8>) {
    let resp = app
        .clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, body)
}

async fn post_answer(app: &axum::Router, epoch: &str, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/answer?epoch={epoch}"))
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let body = to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, body)
}

/// Builds a real, well-formed `POST /answer` request against `app` (the
/// same query-building steps `setup_head_and_answer_round_trip` uses) and
/// returns the full response — headers included, unlike [`post_answer`]
/// above, which discards them.
async fn answer_response(state: &Arc<NodeState>, app: &axum::Router) -> axum::response::Response {
    let bundle = state.with_server(|s| s.setup()).await;
    let epoch = wire::lineage_epoch(&bundle.backend_params);
    let mut client: RisePirClient<SimplePirBackend> = RisePirClient::from_setup(bundle, codec());
    let addr = MockFeed::address_for(0);
    let (queries, _ctx) = client.build_query(&addr);
    let query_bytes = wire::encode_query_bundle(&queries);

    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/answer?epoch={epoch}"))
                .body(Body::from(query_bytes))
                .unwrap(),
        )
        .await
        .unwrap()
}

/// `--answer-timing-header` off (the default `build_node` leaves it):
/// neither `x-risepir-answer-compute-ns` nor `x-risepir-answer-handler-ns`
/// appears on an otherwise-successful `/answer` response.
#[tokio::test]
async fn answer_timing_headers_absent_when_flag_is_off() {
    let (state, _feed) = build_node();
    let app = NodeState::router(state.clone());

    let resp = answer_response(&state, &app).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("x-risepir-answer-compute-ns").is_none());
    assert!(resp.headers().get("x-risepir-answer-handler-ns").is_none());
}

/// `--answer-timing-header` on: both headers are present, parse as plain
/// decimal nanosecond counts, and satisfy `compute-ns <= handler-ns` —
/// provably true by construction (the handler's own clock starts before,
/// and stops after, the narrower compute-only clock it contains), not
/// merely "usually true" — see `crate::node`'s `answer` handler docs.
#[tokio::test]
async fn answer_timing_headers_present_and_plausible_when_flag_is_on() {
    let (state, _feed) = build_node();
    state.set_answer_timing_header(true);
    let app = NodeState::router(state.clone());

    let resp = answer_response(&state, &app).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let compute_ns: u64 = resp
        .headers()
        .get("x-risepir-answer-compute-ns")
        .expect("compute-ns header must be present when the flag is on")
        .to_str()
        .expect("header value must be plain ASCII")
        .parse()
        .expect("header value must be a plain decimal nanosecond count");
    let handler_ns: u64 = resp
        .headers()
        .get("x-risepir-answer-handler-ns")
        .expect("handler-ns header must be present when the flag is on")
        .to_str()
        .expect("header value must be plain ASCII")
        .parse()
        .expect("header value must be a plain decimal nanosecond count");

    assert!(
        compute_ns <= handler_ns,
        "compute-ns ({compute_ns}) must never exceed handler-ns ({handler_ns}): the handler's \
         own clock strictly contains the compute-only clock's span"
    );
}

// ── (a) endpoint round-trips ────────────────────────────────────────────

#[tokio::test]
async fn setup_head_and_answer_round_trip() {
    let (state, _feed) = build_node();
    let app = NodeState::router(state);

    // GET /setup -> decode_setup
    let (status, body) = get(&app, "/setup").await;
    assert_eq!(status, StatusCode::OK);
    let bundle = wire::decode_setup(&body).expect("decode_setup");
    assert_eq!(bundle.params.arity(), ARITY as usize);
    assert_eq!(bundle.backend_params.len(), ARITY as usize);
    assert_eq!(bundle.hints.len(), ARITY as usize);
    let expected_len_per_seg: Vec<u32> = bundle
        .backend_params
        .iter()
        .map(|sp| sp.reshape_row_width)
        .collect();
    let epoch = wire::lineage_epoch(&bundle.backend_params);

    // GET /head -> parse an 8-byte LE u64
    let (status, body) = get(&app, "/head").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.len(), 8);
    let head = u64::from_le_bytes(body.as_slice().try_into().unwrap());
    assert_eq!(head, 0, "no blocks applied yet");

    // POST /answer with an encoded query bundle -> decode_response_bundle
    let mut client: RisePirClient<SimplePirBackend> = RisePirClient::from_setup(bundle, codec());
    let addr = MockFeed::address_for(0); // a real genesis address
    let (queries, _ctx) = client.build_query(&addr);
    let query_bytes = wire::encode_query_bundle(&queries);

    let (status, body) = post_answer(&app, &epoch, query_bytes).await;
    assert_eq!(status, StatusCode::OK);
    let (responses, at_block) =
        wire::decode_response_bundle(&body, &expected_len_per_seg, ARITY as usize)
            .expect("decode_response_bundle");
    assert_eq!(responses.len(), ARITY as usize);
    assert_eq!(at_block, 0);
}

#[tokio::test]
async fn healthz_reports_ok_and_head() {
    let (state, _feed) = build_node();
    let app = NodeState::router(state);

    let (status, body) = get(&app, "/healthz").await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(body).expect("healthz body must be UTF-8 text");
    // The compatibility guarantee (ADR-0027): the first line stays exactly
    // `ok <head>`, byte for byte, regardless of whatever else the body now
    // carries — any existing prefix/line probe must keep working unmodified.
    assert_eq!(text.lines().next(), Some("ok 0"), "fresh node: head is 0");
}

/// `/healthz`'s reconcile fields must be present — not omitted — even for a
/// deployment that never configured reconciliation (this test's `build_node`
/// never calls `set_reconcile_configured`, exactly like `risepir-rpc demo`).
/// An absent field would read as "healthy" to a monitor that does not know
/// better; `reconcile_configured=0` says so explicitly instead. Every line
/// after the first must parse cleanly as `key=value`.
#[tokio::test]
async fn healthz_reconcile_fields_present_and_explicit_when_unconfigured() {
    let (state, _feed) = build_node();
    let app = NodeState::router(state);

    let (status, body) = get(&app, "/healthz").await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(body).expect("healthz body must be UTF-8 text");
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("ok 0"));

    let fields: std::collections::HashMap<&str, &str> = lines
        .map(|line| {
            line.split_once('=')
                .unwrap_or_else(|| panic!("line {line:?} is not a key=value pair"))
        })
        .collect();
    assert_eq!(
        fields.get("reconcile_configured"),
        Some(&"0"),
        "never configured ⇒ must say so explicitly"
    );
    assert_eq!(fields.get("reconcile_halted"), Some(&"0"));
    assert_eq!(fields.get("reconcile_consecutive_dark"), Some(&"0"));
    assert_eq!(fields.get("reconcile_checkpoints_total"), Some(&"0"));
    assert_eq!(fields.get("reconcile_comparisons_total"), Some(&"0"));
    // Present (not omitted), even though nothing has ever run.
    assert!(fields.contains_key("reconcile_last_checkpoint_block"));
    assert!(fields.contains_key("reconcile_last_checkpoint_unix"));
    assert!(fields.contains_key("reconcile_last_success_block"));
    assert!(fields.contains_key("reconcile_last_success_unix"));
}

/// The failure mode this crate's half of ADR-0027 exists to fix: a
/// checkpoint where every comparison attempt fails must be recorded as
/// dark (never as a success) and increment the consecutive-dark counter;
/// an interleaved *empty* checkpoint (no candidate accounts) must leave
/// that counter unchanged rather than resetting or incrementing it; and a
/// subsequent successful comparison must clear the streak and record the
/// last-success block/timestamp. Exercises
/// `NodeState::record_reconcile_checkpoint` directly — the same method the
/// `risepir-rpc` follow loop calls — with no network involved, then checks
/// `/healthz` reflects it.
#[tokio::test]
async fn healthz_reflects_recorded_reconcile_checkpoints() {
    let (state, _feed) = build_node();
    let app = NodeState::router(state.clone());

    state.set_reconcile_configured(true);

    // Two dark checkpoints in a row: attempted-and-failed, not success.
    let h1 = state.record_reconcile_checkpoint(10, 0, true, false);
    assert_eq!(h1.consecutive_dark, 1);
    assert_eq!(
        h1.last_success_block, 0,
        "a dark checkpoint must never be reported as a success"
    );
    assert_eq!(h1.last_success_unix, 0);

    let h2 = state.record_reconcile_checkpoint(20, 0, true, false);
    assert_eq!(
        h2.consecutive_dark, 2,
        "consecutive dark checkpoints must accumulate"
    );

    // An empty block (no candidates) must leave the dark streak exactly as
    // it was — neither reset nor incremented.
    let h3 = state.record_reconcile_checkpoint(25, 0, false, false);
    assert_eq!(
        h3.consecutive_dark, 2,
        "an empty checkpoint must leave consecutive_dark unchanged"
    );
    assert_eq!(
        h3.checkpoints_total, 3,
        "an empty checkpoint still counts as a checkpoint that ran"
    );

    // A successful comparison clears the streak and records the success.
    let h4 = state.record_reconcile_checkpoint(30, 3, false, false);
    assert_eq!(
        h4.consecutive_dark, 0,
        "a successful checkpoint must clear the dark streak"
    );
    assert_eq!(h4.last_success_block, 30);
    assert!(
        h4.last_success_unix > 0,
        "a real wall-clock timestamp must be recorded"
    );
    assert_eq!(h4.comparisons_total, 3);
    assert_eq!(h4.checkpoints_total, 4);
    assert_eq!(
        h4.deferred_total, 0,
        "none of these checkpoints were deferred"
    );

    let (status, body) = get(&app, "/healthz").await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(body).unwrap();
    assert!(text.starts_with("ok 0\n"));
    assert!(text.contains("reconcile_configured=1"));
    assert!(text.contains("reconcile_consecutive_dark=0"));
    assert!(text.contains("reconcile_last_success_block=30"));
    assert!(text.contains("reconcile_checkpoints_total=4"));
    assert!(text.contains("reconcile_comparisons_total=3"));
    // ADR-0036 additions: appended after `reconcile_halted`, present and
    // zero (nothing here ever deferred or drained a reservoir).
    assert!(text.contains("reconcile_deferred_total=0"));
    assert!(text.contains("reconcile_reservoir_checks_total=0"));
    assert!(text.contains("reconcile_reservoir_len=0"));
}

/// A deferred checkpoint (ADR-0036 §3) must count toward
/// `consecutive_dark` exactly like a dark one, and must bump
/// `deferred_total` — the distinguishing field between "attempted and
/// failed" and "skipped by policy".
#[tokio::test]
async fn healthz_reflects_a_deferred_checkpoint_like_a_dark_one() {
    let (state, _feed) = build_node();
    state.set_reconcile_configured(true);

    let h = state.record_reconcile_checkpoint(100, 0, true, true);
    assert_eq!(
        h.consecutive_dark, 1,
        "a deferred checkpoint counts toward the dark streak"
    );
    assert_eq!(h.deferred_total, 1);

    let h2 = state.record_reconcile_checkpoint(130, 0, true, true);
    assert_eq!(h2.consecutive_dark, 2);
    assert_eq!(h2.deferred_total, 2);
}

/// `consecutive_deferred` records *what kind* of darkness the current streak
/// is, so `risepir-rpc`'s escalation can name catch-up lag rather than blame
/// a reference provider it never contacted. It moves alongside
/// `consecutive_dark`, never instead of it: the streak and its escalation
/// cadence belong to ADR-0036 and are deliberately unchanged.
///
/// `deferred_total` cannot answer this — being cumulative, it says a
/// deferral happened at some point, not that the streak now being escalated
/// on is made of them.
#[tokio::test]
async fn consecutive_deferred_distinguishes_catch_up_lag_from_a_dead_provider() {
    let (state, _feed) = build_node();
    state.set_reconcile_configured(true);

    let d1 = state.record_reconcile_checkpoint(40, 0, true, true);
    assert_eq!(d1.consecutive_dark, 1, "a deferral is still darkness");
    assert_eq!(d1.consecutive_deferred, 1);

    let d2 = state.record_reconcile_checkpoint(50, 0, true, true);
    assert_eq!(d2.consecutive_dark, 2);
    assert_eq!(
        d2.consecutive_deferred, d2.consecutive_dark,
        "an all-deferred streak is what tells the escalation this is catch-up lag"
    );

    // One attempted-and-failed checkpoint breaks the all-deferred run without
    // breaking the dark one: the cause is now mixed, and the escalation must
    // stop claiming pure lag.
    let d3 = state.record_reconcile_checkpoint(60, 0, true, false);
    assert_eq!(
        d3.consecutive_dark, 3,
        "a failed fetch extends the dark streak"
    );
    assert_eq!(
        d3.consecutive_deferred, 0,
        "a real attempt must clear the all-deferred claim, or the escalation would keep \
         blaming lag while the provider is genuinely failing"
    );

    // A completed comparison clears both.
    let d4 = state.record_reconcile_checkpoint(70, 2, false, false);
    assert_eq!(d4.consecutive_dark, 0);
    assert_eq!(d4.consecutive_deferred, 0);
    assert_eq!(
        d4.deferred_total, 2,
        "the cumulative deferral count is unaffected by streak resets"
    );
}

/// The reservoir gauge/counter setters are plain field writes surfaced on
/// `/healthz` — exercised directly since `risepir-rpc`'s follow loop (the
/// only real caller) is out of this crate's reach.
#[tokio::test]
async fn healthz_reflects_reservoir_gauge_and_counter() {
    let (state, _feed) = build_node();
    let app = NodeState::router(state.clone());
    state.set_reconcile_configured(true);

    state.set_reservoir_len(5);
    state.record_reservoir_check();
    state.record_reservoir_check();

    let (status, body) = get(&app, "/healthz").await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(body).unwrap();
    assert!(text.contains("reconcile_reservoir_len=5"));
    assert!(text.contains("reconcile_reservoir_checks_total=2"));
}

/// A value mismatch halts the follow loop, and `/healthz` says so with a
/// `503` (ADR-0053; it used to stay `200`): the first line names the
/// reason, and `reconcile_halted=1` is still in the body.
#[tokio::test]
async fn healthz_reports_halted_after_a_mismatch() {
    let (state, _feed) = build_node();
    let app = NodeState::router(state.clone());

    state.halt(HaltKind::Reconcile, "reconcile MISMATCH at block 0");

    let (status, body) = get(&app, "/healthz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let text = String::from_utf8(body).unwrap();
    assert!(text.starts_with("unhealthy reconcile_halted 0\n"), "{text}");
    assert!(text.contains("reconcile_halted=1"));
    // ADR-0054: the integrity halt is reported on its own lines too, with
    // the operator-facing reason (which the data routes' `503` never carry).
    assert!(text.contains("\nintegrity_halted=1\n"), "{text}");
    assert!(text.contains("\nintegrity_halt_kind=reconcile\n"), "{text}");
    assert!(text.contains("\nintegrity_halt_block=0\n"), "{text}");
    assert!(
        text.contains("\nintegrity_halt_reason=reconcile MISMATCH at block 0\n"),
        "{text}"
    );
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A mainnet-shaped node: follow configured and just ticked/polled/applied,
/// so every follow check passes until a test breaks one.
fn follow_node() -> (Arc<NodeState>, axum::Router) {
    let (state, _feed) = build_node();
    state.set_follow_configured(true);
    state.set_reconcile_configured(true);
    let now = now_unix();
    state.record_follow_tick(now);
    state.record_follow_poll(now);
    state.record_follow_apply(now);
    let app = NodeState::router(state.clone());
    (state, app)
}

async fn healthz_text(app: &axum::Router) -> (StatusCode, String) {
    let (status, body) = get(app, "/healthz").await;
    (status, String::from_utf8(body).unwrap())
}

/// The healthy `200`'s first line is byte-for-byte what it always was
/// (`docs/deploy.md` guarantees it), for a follow deployment and for a bare
/// one, and every pre-existing line keeps its place ahead of the new ones.
#[tokio::test]
async fn healthz_ok_first_line_unchanged() {
    let (_state, app) = follow_node();
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(text.lines().next().unwrap(), "ok 0");
    let keys: Vec<&str> = text
        .lines()
        .skip(1)
        .map(|l| l.split('=').next().unwrap())
        .collect();
    assert_eq!(
        keys,
        [
            "reconcile_configured",
            "reconcile_last_checkpoint_block",
            "reconcile_last_checkpoint_unix",
            "reconcile_last_success_block",
            "reconcile_last_success_unix",
            "reconcile_comparisons_total",
            "reconcile_checkpoints_total",
            "reconcile_consecutive_dark",
            "reconcile_halted",
            "reconcile_deferred_total",
            "reconcile_reservoir_checks_total",
            "reconcile_reservoir_len",
            "snapshot_audit",
            "follow_configured",
            "follow_alive",
            "follow_last_tick_unix",
            "follow_last_poll_unix",
            "follow_last_apply_unix",
            "follow_exit_kind",
            "follow_exit_reason",
            "degraded",
            "integrity_halted",
            "integrity_halt_kind",
            "integrity_halt_block",
            "integrity_halt_unix",
            "integrity_halt_reason",
            "quarantined_keys",
        ]
    );
    assert!(text.contains("follow_configured=1\n"));
    assert!(text.contains("follow_alive=1\n"));
    assert!(text.contains("follow_exit_kind=none\n"));
    assert!(text.contains("follow_exit_reason=none\n"));
    assert!(text.contains("degraded=none\n"));
    assert!(text.contains("integrity_halted=0\n"));
    assert!(text.contains("integrity_halt_kind=none\n"));
}

#[tokio::test]
async fn healthz_503_when_follow_stopped_dead() {
    let (state, app) = follow_node();
    state.record_follow_stop(
        risepir_http::StopKind::Dead,
        "apply_block(7) failed: table is full",
    );
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
    assert!(
        text.starts_with("unhealthy follow_stopped_dead,follow_not_alive 0\n"),
        "{text}"
    );
    assert!(text.contains("follow_exit_kind=dead\n"));
    assert!(text.contains("follow_exit_reason=apply_block(7) failed: table is full\n"));
    assert!(text.contains("follow_alive=0\n"));
}

#[tokio::test]
async fn healthz_503_when_follow_stopped_integrity() {
    let (state, app) = follow_node();
    state.record_follow_stop(risepir_http::StopKind::Integrity, "reconcile mismatch");
    // A second report (the supervisor noticing the task ended) must not
    // overwrite the loop's own, more specific stop.
    state.record_follow_stop(
        risepir_http::StopKind::Dead,
        "follow loop returned unexpectedly",
    );
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
    assert!(
        text.starts_with(
            "unhealthy integrity_halted,follow_stopped_integrity,follow_not_alive 0\n"
        ),
        "{text}"
    );
    assert!(text.contains("follow_exit_kind=integrity\n"));
    assert!(text.contains("follow_exit_reason=reconcile mismatch\n"));
}

/// A reason with a newline in it must not be able to forge a line.
#[tokio::test]
async fn healthz_exit_reason_cannot_inject_a_line() {
    let (state, app) = follow_node();
    state.record_follow_stop(risepir_http::StopKind::Dead, "boom\nfollow_alive=1");
    let (_, text) = healthz_text(&app).await;
    assert!(
        text.contains("follow_exit_reason=boom follow_alive=1\n"),
        "{text}"
    );
    assert_eq!(text.matches("follow_alive=").count(), 2); // the real one + inside the reason
    assert!(text.contains("\nfollow_alive=0\n"));
}

/// A follow task that is no longer alive is reported as such, whatever
/// else is wrong: `follow_alive=0` in the body and `follow_not_alive` in
/// the reasons.
#[tokio::test]
async fn healthz_503_when_follow_task_not_alive() {
    let (state, app) = follow_node();
    state.record_follow_stop(risepir_http::StopKind::Dead, "x");
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(text.contains("follow_not_alive"), "{text}");
    assert!(text.contains("follow_alive=0\n"));
    let v = state.health_verdict(now_unix(), 0);
    assert!(v.unhealthy.contains(&"follow_not_alive"));
}

#[tokio::test]
async fn healthz_503_when_apply_stalled_behind_finalized() {
    let (state, app) = follow_node();
    // Behind finalized, and the last apply was 901 s ago.
    state.set_finalized(50);
    state.record_follow_apply(now_unix() - 901);
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
    assert!(text.starts_with("unhealthy apply_stalled 0\n"), "{text}");

    // Boundary: exactly at the stall window it is still healthy, and a
    // catch-up that keeps applying is healthy however far behind it is.
    let now = now_unix();
    state.record_follow_apply(now - 900);
    assert!(state.health_verdict(now, 0).healthy());
    state.record_follow_apply(now);
    state.set_finalized(10_000_000);
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::OK, "catch-up must not page: {text}");
}

#[tokio::test]
async fn healthz_503_when_finalized_poll_stale() {
    let (state, app) = follow_node();
    // Caught up (head 0 == finalized 0) and the last poll was 901 s ago.
    state.record_follow_poll(now_unix() - 901);
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{text}");
    assert!(
        text.starts_with("unhealthy finalized_poll_stale 0\n"),
        "{text}"
    );

    // A stale poll does not matter while a catch-up is applying (the
    // replay applies for hours without polling again).
    let now = now_unix();
    state.set_finalized(1_000);
    state.record_follow_apply(now);
    assert!(state.health_verdict(now, 0).healthy());
}

/// A fresh process that has not polled or applied anything yet is measured
/// from its own start, so it is not born unhealthy, and becomes unhealthy
/// if nothing ever lands.
#[tokio::test]
async fn healthz_fresh_process_is_measured_from_its_start() {
    let (state, _feed) = build_node();
    state.set_follow_configured(true);
    let now = now_unix();
    assert!(state.health_verdict(now, 0).healthy());
    let v = state.health_verdict(now + 901, 0);
    assert_eq!(v.unhealthy, vec!["finalized_poll_stale"]);
}

#[tokio::test]
async fn healthz_200_degraded_on_dark_streak() {
    let (state, app) = follow_node();
    let threshold = risepir_http::DARK_ESCALATION_THRESHOLD;
    for i in 0..threshold - 1 {
        state.record_reconcile_checkpoint(i, 0, true, false);
    }
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("degraded=none\n"), "below threshold: {text}");

    state.record_reconcile_checkpoint(99, 0, true, false);
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(text.lines().next().unwrap(), "ok 0");
    assert!(text.contains("degraded=reconcile_dark\n"), "{text}");

    // A streak made only of catch-up deferrals is named for what it is.
    let (state, app) = follow_node();
    for i in 0..threshold {
        state.record_reconcile_checkpoint(i, 0, true, true);
    }
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("degraded=reconcile_catchup\n"), "{text}");
}

/// ADR-0060: a run of `null` reference-block answers is `degraded=
/// reference_behind` (still `200`); a completed cross-check clears it.
#[tokio::test]
async fn healthz_200_degraded_when_the_reference_is_behind() {
    use risepir_http::{BlockCheckResult, REFERENCE_BEHIND_THRESHOLD};
    let (state, app) = follow_node();
    for _ in 0..REFERENCE_BEHIND_THRESHOLD - 1 {
        state.record_block_check(BlockCheckResult::ReferenceNull);
    }
    let (_, text) = healthz_text(&app).await;
    assert!(text.contains("degraded=none\n"), "below threshold: {text}");

    state.record_block_check(BlockCheckResult::ReferenceNull);
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("degraded=reference_behind\n"), "{text}");

    state.record_block_check(BlockCheckResult::Verified);
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("degraded=none\n"), "cleared: {text}");

    // Failures (not nulls) never read as "reference_behind"; they surface
    // as `crosscheck_dark` only at the long dark threshold.
    for _ in 0..risepir_http::DARK_ESCALATION_THRESHOLD {
        state.record_block_check(BlockCheckResult::Failed);
    }
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("degraded=crosscheck_dark\n"), "{text}");
}

#[tokio::test]
async fn healthz_200_degraded_on_broken_journal_and_reconcile_off() {
    let (state, _feed) = build_node();
    state.set_follow_configured(true); // reconcile never configured
    state.record_follow_poll(now_unix());
    state.record_journal_status(3, true);
    let app = NodeState::router(state.clone());
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(
        text.contains("degraded=reconcile_not_configured,journal_broken\n"),
        "{text}"
    );
}

/// Mock/demo never configure a follow loop: every follow check is skipped
/// however stale the (never-set) timestamps look, so `risepir-rpc mock`
/// stays `200` for the browser gate.
#[tokio::test]
async fn healthz_skips_follow_checks_when_unconfigured() {
    let (state, _feed) = build_node();
    let app = NodeState::router(state.clone());
    state.set_finalized(1_000); // behind, with no apply ever recorded
    let far_future = now_unix() + 10 * risepir_http::FOLLOW_STALL_SECS;
    assert!(state.health_verdict(far_future, 0).healthy());
    let (status, text) = healthz_text(&app).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(text.lines().next().unwrap(), "ok 0");
    assert!(text.contains("follow_configured=0\n"));
    assert!(text.contains("follow_alive=0\n"));
    assert!(
        text.contains("degraded=none\n"),
        "mock is not degraded: {text}"
    );
}

/// The post-bootstrap snapshot audit's one-line summary (ADR-0040): absent
/// by default (`"unknown"` — a deployment that never ran the audit, same
/// as this test's `build_node`, must say so explicitly rather than omit
/// the line), and reflects whatever `risepir_rpc::snapshot_audit` last set
/// once it has run. This crate owns only the storage/display of the line,
/// never its arithmetic — `set_snapshot_audit_line` accepts any string.
#[tokio::test]
async fn healthz_reports_snapshot_audit_unknown_by_default_then_whatever_is_set() {
    let (state, _feed) = build_node();
    let app = NodeState::router(state.clone());

    let (status, body) = get(&app, "/healthz").await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(body).unwrap();
    assert!(text.contains("snapshot_audit=unknown"), "{text}");
    assert_eq!(state.snapshot_audit_line(), "unknown");

    state.set_snapshot_audit_line(
        "checked=512 disagreed=3 block=1 rate=0.59% ci=[0.16%,1.46%]".to_string(),
    );
    let (status, body) = get(&app, "/healthz").await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(body).unwrap();
    assert!(
        text.contains("snapshot_audit=checked=512 disagreed=3 block=1 rate=0.59% ci=[0.16%,1.46%]"),
        "{text}"
    );
}

#[tokio::test]
async fn setup_concurrency_cap_is_invisible_to_sequential_clients() {
    // The `/setup` route carries a small concurrency cap (bandwidth-
    // exhaustion mitigation, threat model §3). Sequential fetches — the
    // honest-client pattern — must be entirely unaffected by it.
    let (state, _feed) = build_node();
    let app = NodeState::router(state);

    for _ in 0..3 {
        let (status, body) = get(&app, "/setup").await;
        assert_eq!(status, StatusCode::OK);
        wire::decode_setup(&body).expect("decode_setup");
    }
}

// ── (a2) apply_block duration instrumentation (docs/numbers.md §7) ─────

#[tokio::test]
async fn apply_block_returns_a_populated_patch_duration() {
    let (state, mut feed) = build_node();

    let upd = feed
        .next_block()
        .expect("feed")
        .expect("mock always has a next block");
    let (delta, duration) = state.apply_block(&upd).await.expect("apply_block");

    // `docs/numbers.md` §7's missing complete-set patch-time row depends
    // on this being a real, taken measurement of the inner
    // `RisePirServer::apply_block` call (see that method's own docs) —
    // never a placeholder default — so a block that does real store/hint
    // work must report back a nonzero duration.
    assert!(
        duration.as_nanos() > 0,
        "apply_block must return a populated (nonzero) duration"
    );

    // The other half of the same return value, pinned here so the two
    // cannot drift apart: the delta handed back is this block's own, which
    // is what the follow loop appends to the state journal (ADR-0026)
    // instead of re-deriving it.
    assert_eq!(
        delta.block, upd.block,
        "apply_block must return the delta for the block it applied"
    );
}

// ── (b) malformed body -> 400, never a panic ────────────────────────────

#[tokio::test]
async fn malformed_answer_body_returns_400_never_panics() {
    let (state, _feed) = build_node();
    // The real epoch, so every malformed body reaches the *decoder* —
    // the lineage gate runs first, and a wrong token would turn every
    // case below into the same 409 without exercising decode at all.
    let epoch = state.epoch().to_string();
    let app = NodeState::router(state);

    let mut prng: u64 = 0x1357_9BDF_2468_ACE0;
    let mut next_byte = move || {
        prng ^= prng << 13;
        prng ^= prng >> 7;
        prng ^= prng << 17;
        (prng % 256) as u8
    };

    for len in [0usize, 1, 2, 3, 7, 16, 63, 128, 500, 4096] {
        let bytes: Vec<u8> = (0..len).map(|_| next_byte()).collect();
        let (status, _body) = post_answer(&app, &epoch, bytes).await;
        // If a handler ever panicked mid-request, `oneshot` (no separate
        // task boundary) would propagate that panic straight through this
        // `.await` and fail the test with an obvious "panicked at" message
        // — so reaching this assertion at all is itself part of the "no
        // panic" proof, not just the status check.
        assert_eq!(status, StatusCode::BAD_REQUEST, "len={len}");
    }
}

// ── (c) end to end over HTTP ─────────────────────────────────────────────

enum Category {
    Live,
    Deleted,
    Never,
}

#[tokio::test]
async fn end_to_end_matches_ground_truth() {
    let (state, mut feed) = build_node();
    let app = NodeState::router(state.clone());

    // GET /setup -> RisePirClient::from_setup
    let (status, body) = get(&app, "/setup").await;
    assert_eq!(status, StatusCode::OK);
    let bundle = wire::decode_setup(&body).expect("decode_setup");
    let params = bundle.params;
    let arity = params.arity();
    let reshape_rows_per_seg: Vec<u32> = bundle
        .backend_params
        .iter()
        .map(|sp| sp.reshape_rows)
        .collect();
    let reshape_row_width_per_seg: Vec<u32> = bundle
        .backend_params
        .iter()
        .map(|sp| sp.reshape_row_width)
        .collect();
    let epoch = wire::lineage_epoch(&bundle.backend_params);
    let mut client: RisePirClient<SimplePirBackend> = RisePirClient::from_setup(bundle, codec());

    // Drive node.apply_block for ~20 mock blocks, tracking every address
    // that went to zero (a real delete, ADR-0015) along the way.
    let mut deleted: Vec<AddressHash> = Vec::new();
    for _ in 0..20 {
        let upd = feed
            .next_block()
            .expect("feed")
            .expect("mock always has a next block");
        for (addr, bal) in &upd.changes {
            if *bal == 0 {
                deleted.push(*addr);
            }
        }
        state.apply_block(&upd).await.expect("apply_block");
    }

    // GET /head, then GET /sync?from=0&to=head -> decode -> ingest_delta
    let (status, body) = get(&app, "/head").await;
    assert_eq!(status, StatusCode::OK);
    let head = u64::from_le_bytes(body.as_slice().try_into().unwrap());
    assert_eq!(head, 20);

    let (status, body) = get(&app, &format!("/sync?from=0&to={head}&epoch={epoch}")).await;
    assert_eq!(status, StatusCode::OK);
    let delta =
        risepir_proto::codec::decode_block_delta(&body, params.plaintext_bits, arity as u32)
            .expect("decode_block_delta");
    client.ingest_delta(&delta).expect("ingest_delta");

    // Build the category samples (after the block-driving loop, so
    // `feed.live_keys()` reflects the post-run live set).
    let mut samples: Vec<(AddressHash, Category)> = Vec::new();
    samples.extend(
        feed.live_keys()
            .iter()
            .take(6)
            .map(|a| (*a, Category::Live)),
    );
    samples.extend(deleted.iter().take(6).map(|a| (*a, Category::Deleted)));
    samples.extend((0..6u64).map(|i| (MockFeed::address_for(50_000_000 + i), Category::Never)));
    assert!(
        !deleted.is_empty(),
        "sanity: the run must have produced at least one delete"
    );

    for (addr, category) in &samples {
        let (queries, ctx) = client.build_query(addr);
        let query_bytes = wire::encode_query_bundle(&queries);
        let (status, body) = post_answer(&app, &epoch, query_bytes).await;
        assert_eq!(status, StatusCode::OK, "addr {addr:?}");
        let (responses, at_block) =
            wire::decode_response_bundle(&body, &reshape_row_width_per_seg, arity)
                .expect("decode_response_bundle");
        assert_eq!(responses.len(), reshape_rows_per_seg.len());
        let result = client
            .finish(addr, &ctx, responses, at_block)
            .expect("finish");

        let expected = feed.balance_of(addr);
        match category {
            // Deleted must be exactly NotFound (a real slot removal, not
            // merely "coincidentally decodes to a zero-looking balance") —
            // mirrors risepir-feed's pipeline test's own load-bearing check.
            Category::Deleted => assert_eq!(
                result,
                Lookup::NotFound,
                "deleted addr {addr:?} must be exactly NotFound"
            ),
            Category::Never => assert_eq!(
                result,
                Lookup::NotFound,
                "never-existed addr {addr:?} must be NotFound"
            ),
            Category::Live => {
                assert_ne!(
                    expected, 0,
                    "sanity: a live key has a nonzero ground-truth balance"
                );
                match result {
                    Lookup::Found(b) => {
                        assert_eq!(b, expected, "live addr {addr:?} balance mismatch")
                    }
                    other => panic!(
                        "live addr {addr:?} resolved to {other:?}, expected Found({expected})"
                    ),
                }
            }
        }
    }
}

// ── seed_history (ADR-0026: journal-restore replay tail) ───────────────

/// `NodeState::seed_history` is what a `--journal-restore` startup uses to
/// make the just-replayed tail immediately servable, without waiting for
/// the follow loop to re-derive that same history one live block at a
/// time. A freshly built node has no delta history at all (`GET /head`
/// is 0); seeding synthetic deltas for blocks 1..=3 must make `GET
/// /delta/{block}` serve each one individually and `GET /sync` coalesce
/// a range spanning them — exactly the contract `apply_block` itself
/// gives, but driven from `seed_history` instead.
#[tokio::test]
async fn seed_history_makes_seeded_blocks_immediately_servable() {
    let (state, _feed) = build_node();
    let app = NodeState::router(state.clone());

    let (status, body) = get(&app, "/setup").await;
    assert_eq!(status, StatusCode::OK);
    let bundle = wire::decode_setup(&body).expect("decode_setup");
    let plaintext_bits = bundle.params.plaintext_bits;

    // Synthetic deltas, shaped like real ones but not derived from any
    // actual apply_block call — seed_history's contract does not care
    // where they came from, only that they are contiguous and <= head.
    let deltas: Vec<BlockDelta> = (1u64..=3)
        .map(|b| BlockDelta {
            block: b,
            // One entry per segment — ARITY (2) of them, matching
            // `build_node()`'s real geometry, or `decode_block_delta`
            // below (which decodes against the real server's arity) would
            // reject this synthetic delta as a shape mismatch.
            per_segment: vec![vec![(0, vec![(0, b as i64)])], vec![]],
        })
        .collect();
    state.seed_history(deltas.clone()).await;

    let epoch = state.epoch().to_string();
    for d in &deltas {
        let (status, body) = get(&app, &format!("/delta/{}?epoch={epoch}", d.block)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "seeded block {} must be servable",
            d.block
        );
        let decoded = risepir_proto::codec::decode_block_delta(&body, plaintext_bits, ARITY)
            .expect("decode_block_delta");
        assert_eq!(
            &decoded, d,
            "seeded block {} must round-trip byte-exact",
            d.block
        );
    }

    let (status, body) = get(&app, &format!("/sync?from=0&to=3&epoch={epoch}")).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a seeded range must be servable via /sync"
    );
    let coalesced = risepir_proto::codec::decode_block_delta(&body, plaintext_bits, ARITY)
        .expect("decode_block_delta");
    assert_eq!(
        coalesced,
        BlockDelta::coalesce(&deltas).expect("contiguous by construction")
    );
}

// ── ADR-0054: fail closed on an integrity halt ─────────────────────────

/// Every route that serves store-derived data, as a `(method, uri)` for a
/// node whose lineage epoch is `epoch`. `/delta/{block}` is deliberately
/// asked for a block the ring does retain once blocks have been applied
/// (here: none yet, so a *healthy* node answers 404 — the halted one must
/// answer 503 before it even looks).
fn data_routes(epoch: &str) -> Vec<(&'static str, String)> {
    vec![
        ("POST", format!("/answer?epoch={epoch}")),
        ("GET", format!("/sync?from=0&to=1&epoch={epoch}")),
        ("GET", format!("/delta/1?epoch={epoch}")),
        ("GET", "/setup".to_string()),
        ("GET", "/head".to_string()),
        ("GET", "/recent".to_string()),
    ]
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

/// A halted node answers nothing derived from the store: every data route
/// is `503` with `retry-after: 3600`, `cache-control: no-store` and the
/// short `halted: <kind> at block <n>` body (no reason text), while
/// `/healthz` (503, with the reason), `/mode` and `/metrics` stay up.
#[tokio::test]
async fn halted_node_refuses_data_routes_with_503() {
    let (state, _feed) = build_node();
    let app = NodeState::router(state.clone());
    let epoch = state.epoch().to_string();

    // Sanity: before the halt these routes are served (so the 503s below
    // are the halt's doing, not a malformed request).
    let (st, _, _) = call(&app, "GET", "/head").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = get(&app, "/setup").await;
    assert_eq!(st, StatusCode::OK);
    let resp = answer_response(&state, &app).await;
    assert_eq!(resp.status(), StatusCode::OK);

    assert!(state.halt(
        HaltKind::Integrity,
        "verified read failed: secret detail that must not leak"
    ));
    assert!(state.is_halted());

    for (method, uri) in data_routes(&epoch) {
        let (status, headers, body) = call(&app, method, &uri).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{method} {uri}");
        assert_eq!(
            headers.get("retry-after").map(|v| v.to_str().unwrap()),
            Some("3600"),
            "{method} {uri}"
        );
        assert_eq!(
            headers.get("cache-control").map(|v| v.to_str().unwrap()),
            Some("no-store"),
            "{method} {uri}"
        );
        assert_eq!(body, "halted: integrity at block 0", "{method} {uri}");
    }
    // A real, well-formed answer request is refused too, not just the
    // empty-bodied probes above.
    let resp = answer_response(&state, &app).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    // HEAD /setup (axum derives it from the GET handler) as well.
    let (status, _, _) = call(&app, "HEAD", "/setup").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // What stays up.
    let (status, body) = get(&app, "/mode").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, vec![1u8]);
    let (status, body) = get(&app, "/metrics").await;
    assert_eq!(status, StatusCode::OK);
    let metrics = String::from_utf8(body).unwrap();
    assert!(
        metrics.contains("risepir_integrity_halted 1\n"),
        "{metrics}"
    );
    // The refusals are classed, so they are visible in the error metrics.
    assert!(
        metrics.contains("risepir_request_errors_total{route=\"answer\",class=\"Halted\"}"),
        "{metrics}"
    );
    assert!(
        metrics.contains("risepir_request_errors_total{route=\"setup\",class=\"Halted\"}"),
        "{metrics}"
    );
    let (status, body) = get(&app, "/healthz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let text = String::from_utf8(body).unwrap();
    assert!(text.starts_with("unhealthy integrity_halted 0\n"), "{text}");
    assert!(text.contains("\nintegrity_halted=1\n"), "{text}");
    assert!(text.contains("\nintegrity_halt_kind=integrity\n"), "{text}");
    assert!(
        text.contains(
            "integrity_halt_reason=verified read failed: secret detail that must not leak"
        ),
        "{text}"
    );
}

/// The halt records the head the node was at, so the `503` body says which
/// block is suspect.
#[tokio::test]
async fn halt_records_the_head_block() {
    let (state, mut feed) = build_node();
    let app = NodeState::router(state.clone());
    for _ in 0..3 {
        let update = feed.next_block().unwrap().unwrap();
        state.apply_block(&update).await.unwrap();
    }
    state.halt(HaltKind::Reconcile, "mismatch");
    let (status, _, body) = call(&app, "GET", "/head").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, "halted: reconcile at block 3");
    assert_eq!(state.halt_info().unwrap().block, 3);
}

/// The first halt wins: a later report (the supervisor noticing the task
/// ended, a second reconcile failure) never overwrites the specific cause,
/// and reports that it did not raise the halt.
#[tokio::test]
async fn halt_is_idempotent_and_first_wins() {
    let (state, _feed) = build_node();
    assert!(!state.is_halted());
    assert!(state.halt_info().is_none());
    assert!(state.halt(HaltKind::Reconcile, "first"));
    assert!(!state.halt(HaltKind::Integrity, "second"));
    let info = state.halt_info().unwrap();
    assert_eq!(info.kind, HaltKind::Reconcile);
    assert_eq!(info.reason, "first");
    // `record_follow_stop(Integrity)` after a reconcile halt keeps it too.
    state.record_follow_stop(StopKind::Integrity, "follow stop");
    assert_eq!(state.halt_info().unwrap().reason, "first");
    // The reconcile gauge is set by a reconcile halt only.
    assert!(state.reconcile_health().halted);
}

/// A non-reconcile integrity stop halts too, without claiming the reconcile
/// check failed.
#[tokio::test]
async fn integrity_follow_stop_halts_answering_but_not_the_reconcile_gauge() {
    let (state, _feed) = build_node();
    let app = NodeState::router(state.clone());
    state.record_follow_stop(StopKind::Integrity, "follow task panicked");
    assert!(state.is_halted());
    assert!(!state.reconcile_health().halted);
    let (status, _, body) = call(&app, "GET", "/head").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, "halted: integrity at block 0");
}

/// A `Dead` follow stop leaves the store consistent (stale, never wrong):
/// every data route keeps answering, and only `/healthz` goes `503`.
#[tokio::test]
async fn dead_follow_stop_does_not_refuse_data_routes() {
    let (state, _feed) = build_node();
    let app = NodeState::router(state.clone());
    state.record_follow_stop(StopKind::Dead, "apply_block(7) failed: table is full");
    assert!(!state.is_halted());
    for (path, ok) in [("/head", true), ("/setup", true), ("/recent", true)] {
        let (status, _) = get(&app, path).await;
        assert_eq!(status == StatusCode::OK, ok, "{path}");
    }
    let resp = answer_response(&state, &app).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let (status, _) = get(&app, "/healthz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}
