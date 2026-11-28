//! `GET /quarantine`, the `x-risepir-quarantine` header and
//! `PirHttpClient`'s handling of them (ADR-0056, #54 tier 2), over a real
//! socket.
//!
//! A quarantined key is one the server could not place in the filter or tell
//! apart from another. Its PIR read is meaningless — `NotFound` (`0x0` in
//! complete mode), *another account's balance*, or a failed checksum — so the
//! public list is the only thing standing between a client and a silently
//! wrong answer. These tests pin the list's wire format, that every route a
//! client uses advertises its size, that the client refreshes on a change and
//! refuses a hostile server, and that the alias hazard is real end to end.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use ikpir_common::{SimpleConfig, SimplePirBackend};
use risepir_client::{Lookup, RisePirClient};
use risepir_http::wire::ClientPolicy;
use risepir_http::wire::{self, HEADER_QUARANTINE};
use risepir_http::{ClientError, HaltKind, NodeState, PirHttpClient};
use risepir_proto::{AddressHash, Backend, BlockUpdate, Geometry, ValueCodec, QUARANTINE_CAP};
use risepir_server::{DeltaRing, Quarantine, RisePirServer};
use segmented_cuckoo::{CuckooParams, Segmented2aryCuckooKVStore, Segmented2aryScheme};

type Server = RisePirServer<Segmented2aryScheme, SimplePirBackend>;

/// A short fingerprint and no `key_tag`: an identity alias is then a pair
/// sharing a candidate set and an 8-bit fingerprint — found by a few
/// thousand hashes instead of the 2^44.5 the deployed 32+32 bits cost.
const FP_BITS: u32 = 8;

fn codec() -> ValueCodec {
    ValueCodec {
        key_tag_bits: 0,
        balance_bits: 96,
        checksum_bits: 16,
    }
}

/// The deployed policy, widened to this file's deliberately weak geometry
/// (8-bit fingerprints, no `key_tag`) — the one thing these tests need from
/// the client that the deployed policy refuses. The LWE floor is untouched.
fn weak_geometry_policy() -> ClientPolicy {
    ClientPolicy {
        min_fingerprint_bits: FP_BITS,
        value_codec: codec(),
        ..ClientPolicy::deployed()
    }
}

fn new_server() -> Server {
    let codec = codec();
    let geom = Geometry::for_accounts(300, 2, 4, FP_BITS, &codec, Backend::Simple).unwrap();
    let store = Segmented2aryCuckooKVStore::new(
        geom.num_buckets,
        geom.bucket_size,
        geom.fingerprint_bits,
        geom.value_bits,
        geom.plaintext_bits,
    )
    .unwrap();
    // The deployed dimension (`SimpleConfig::default()`): the client policy
    // refuses a smaller one (ADR-0062).
    RisePirServer::new(store, SimpleConfig::default(), codec, 0)
}

fn addr(i: u64) -> AddressHash {
    let mut a = [0u8; 32];
    a[..8].copy_from_slice(&i.to_le_bytes());
    a
}

fn key(i: u8) -> AddressHash {
    [i; 32]
}

/// First two keys with one identity (fingerprint + candidate buckets).
fn alias_pair(params: &CuckooParams) -> (AddressHash, AddressHash) {
    let arity = params.arity();
    let mut seen: HashMap<(u64, Vec<u32>), u64> = HashMap::new();
    for i in 0u64..5_000_000 {
        let (fp, idx) = params.candidate_buckets(&addr(i));
        let id = (fp, idx[..arity].to_vec());
        if let Some(&j) = seen.get(&id) {
            return (addr(j), addr(i));
        }
        seen.insert(id, i);
    }
    panic!("no alias found");
}

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{a}")
}

async fn serve_node(server: Server) -> (String, Arc<NodeState>) {
    let state = Arc::new(NodeState::new(server, DeltaRing::new(64), true));
    let base = serve(NodeState::router(state.clone())).await;
    (base, state)
}

fn quarantined(keys: &[AddressHash]) -> Server {
    let mut s = new_server();
    s.set_quarantine(Quarantine::from_keys(keys.iter().copied()).unwrap());
    s
}

async fn get_raw(url: &str) -> reqwest::Response {
    reqwest::get(url).await.unwrap()
}

fn header_of(resp: &reqwest::Response) -> Option<String> {
    resp.headers()
        .get(HEADER_QUARANTINE)
        .map(|v| v.to_str().unwrap().to_string())
}

/// The endpoint's exact format: `count:u32-le ‖ count × 32B`, octet-stream,
/// insertion-ordered, `no-cache`, and the header equals the count.
#[tokio::test]
async fn quarantine_endpoint_format_and_header() {
    let keys = [key(3), key(1), key(2)];
    let (base, _state) = serve_node(quarantined(&keys)).await;
    let resp = get_raw(&format!("{base}/quarantine")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()[header::CONTENT_TYPE],
        "application/octet-stream"
    );
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-cache");
    assert_eq!(header_of(&resp).as_deref(), Some("3"));
    let body = resp.bytes().await.unwrap();
    assert_eq!(body.len(), 4 + 32 * 3);
    assert_eq!(&body[..4], &3u32.to_le_bytes());
    assert_eq!(&body[4..36], &key(3));
    assert_eq!(&body[36..68], &key(1));
    assert_eq!(&body[68..100], &key(2));
    assert_eq!(
        risepir_proto::decode_quarantine(&body).unwrap(),
        keys.to_vec()
    );

    // An empty set is the 4-byte zero count.
    let (base0, _s) = serve_node(new_server()).await;
    let resp = get_raw(&format!("{base0}/quarantine")).await;
    assert_eq!(header_of(&resp).as_deref(), Some("0"));
    assert_eq!(resp.bytes().await.unwrap().as_ref(), &[0, 0, 0, 0]);
}

/// Every route a client uses to stay in sync advertises the count.
#[tokio::test]
async fn setup_head_sync_and_answer_carry_the_quarantine_header() {
    let (base, state) = serve_node(quarantined(&[key(1), key(2)])).await;
    state
        .apply_block(&BlockUpdate {
            block: 1,
            changes: vec![(addr(1), 5)],
            credits: vec![],
        })
        .await
        .unwrap();

    for path in ["/head", "/setup"] {
        let resp = get_raw(&format!("{base}{path}")).await;
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        assert_eq!(header_of(&resp).as_deref(), Some("2"), "{path}");
    }
    // A 304 revalidation of /setup carries it too.
    let etag = get_raw(&format!("{base}/setup")).await.headers()[header::ETAG].clone();
    let resp = reqwest::Client::new()
        .get(format!("{base}/setup"))
        .header(header::IF_NONE_MATCH, etag)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(header_of(&resp).as_deref(), Some("2"));

    let epoch = state.epoch().to_string();
    let resp = get_raw(&format!("{base}/sync?from=0&to=1&epoch={epoch}")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(header_of(&resp).as_deref(), Some("2"), "/sync");

    // /answer: build a real query from the served setup.
    let bundle = PirHttpClient::new(&base)
        .with_policy(weak_geometry_policy())
        .setup()
        .await
        .unwrap();
    let mut client: RisePirClient<SimplePirBackend> = RisePirClient::from_setup(bundle, codec());
    let (queries, _ctx) = client.build_query(&addr(1));
    let resp = reqwest::Client::new()
        .post(format!("{base}/answer?epoch={epoch}"))
        .body(wire::encode_query_bundle(&queries))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(header_of(&resp).as_deref(), Some("2"), "/answer");
}

/// A halted deployment refuses `/quarantine` like every other data route.
#[tokio::test]
async fn quarantine_endpoint_is_refused_while_halted() {
    let (base, state) = serve_node(quarantined(&[key(1)])).await;
    state.halt(HaltKind::Reconcile, "reconcile MISMATCH at block 0");
    let resp = get_raw(&format!("{base}/quarantine")).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let err = PirHttpClient::new(&base).quarantine().await.unwrap_err();
    assert!(
        matches!(err, ClientError::Status { status: 503, .. }),
        "{err}"
    );
}

/// `/healthz` reports `degraded=quarantine` (still `200`) and `/metrics` the
/// gauge — and neither is there for an empty set.
#[tokio::test]
async fn healthz_degrades_and_metrics_count_the_quarantine() {
    let (base, _s) = serve_node(quarantined(&[key(1), key(2)])).await;
    let resp = get_raw(&format!("{base}/healthz")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let text = resp.text().await.unwrap();
    assert!(text.contains("degraded=quarantine\n"), "{text}");
    assert!(text.contains("quarantined_keys=2\n"), "{text}");
    let metrics = get_raw(&format!("{base}/metrics"))
        .await
        .text()
        .await
        .unwrap();
    assert!(
        metrics.lines().any(|l| l == "risepir_quarantined_keys 2"),
        "{metrics}"
    );

    let (base0, _s0) = serve_node(new_server()).await;
    let text = get_raw(&format!("{base0}/healthz"))
        .await
        .text()
        .await
        .unwrap();
    assert!(!text.contains("quarantine\n"), "{text}");
    assert!(text.contains("quarantined_keys=0\n"));
    let metrics = get_raw(&format!("{base0}/metrics"))
        .await
        .text()
        .await
        .unwrap();
    assert!(metrics.lines().any(|l| l == "risepir_quarantined_keys 0"));
}

/// The client learns the list from `setup`, and refreshes it — only — when a
/// later response's count differs.
#[tokio::test]
async fn client_fetches_with_setup_and_refreshes_on_a_changed_count() {
    let (base, state) = serve_node(quarantined(&[key(1)])).await;
    let pir = PirHttpClient::new(&base).with_policy(weak_geometry_policy());
    assert!(!pir.is_quarantined(&key(1)), "nothing learned yet");
    pir.setup().await.unwrap();
    assert!(pir.is_quarantined(&key(1)));
    assert!(!pir.is_quarantined(&key(9)));
    assert_eq!(pir.quarantine_len(), 1);

    // The server quarantines another key (a later block). `/head` advertises
    // 2, the client refetches before returning.
    {
        // An alias pair in one block quarantines both keys.
        let params = state.with_server(|s| s.params()).await;
        let (a, b) = alias_pair(&params);
        state
            .apply_block(&BlockUpdate {
                block: 1,
                changes: vec![(a, 10), (b, 20)],
                credits: vec![],
            })
            .await
            .unwrap();
        pir.head().await.unwrap();
        assert!(pir.is_quarantined(&a) && pir.is_quarantined(&b));
        assert!(pir.is_quarantined(&key(1)), "the earlier entry is kept");
        assert_eq!(pir.quarantine_len(), 3);
    }
}

/// **The alias hazard, end to end.** Two keys with one identity share a slot.
/// The server quarantines both; a private read of the second *decodes to the
/// first's balance* — a plausible wrong number — and only the published list
/// stands between the client and returning it.
#[tokio::test]
async fn alias_quarantine_reads_error_not_other_accounts_balance() {
    let server = new_server();
    let (a, b) = alias_pair(&server.params());
    let (base, state) = serve_node(server).await;
    state
        .apply_block(&BlockUpdate {
            block: 1,
            changes: vec![(a, 1_111), (b, 2_222)],
            credits: vec![],
        })
        .await
        .unwrap();

    let pir = PirHttpClient::new(&base).with_policy(weak_geometry_policy());
    let bundle = pir.setup().await.unwrap();
    let reshape: Vec<u32> = bundle
        .backend_params
        .iter()
        .map(|sp| sp.reshape_row_width)
        .collect();
    let arity = bundle.params.arity();
    let epoch = wire::lineage_epoch(&bundle.backend_params);
    let mut client: RisePirClient<SimplePirBackend> = RisePirClient::from_setup(bundle, codec());

    let (queries, ctx) = client.build_query(&b);
    let (resp, at_block) = pir.answer(&queries, &epoch, &reshape, arity).await.unwrap();
    let raw = client.finish(&b, &ctx, resp, at_block).unwrap();
    assert_eq!(
        raw,
        Lookup::Found(1_111),
        "the hazard: b's read returns a's balance, not b's 2222"
    );
    assert!(
        pir.is_quarantined(&b),
        "b is on the list, so a caller errors"
    );
    assert!(pir.is_quarantined(&a));
}

// ─── a hostile server ────────────────────────────────────────────────────

/// A server whose `/head` advertises `advertised` and whose `/quarantine`
/// serves `body`, counting the `/quarantine` fetches.
async fn hostile(advertised: &'static str, body: Vec<u8>) -> (String, Arc<AtomicUsize>) {
    let fetches = Arc::new(AtomicUsize::new(0));
    let counter = fetches.clone();
    let router = Router::new()
        .route(
            "/head",
            get(move || async move {
                let mut r = Response::new(Body::from(vec![0u8; 8]));
                r.headers_mut()
                    .insert(HEADER_QUARANTINE, HeaderValue::from_static(advertised));
                r
            }),
        )
        .route(
            "/quarantine",
            get(move || {
                let body = body.clone();
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, body).into_response()
                }
            }),
        );
    (serve(router).await, fetches)
}

fn body_for(keys: usize) -> Vec<u8> {
    risepir_proto::encode_quarantine(&(0..keys).map(|i| key(i as u8)).collect::<Vec<_>>())
}

/// A hostile server cannot make the client hold more than the cap, accept a
/// body whose length lies, or advertise a count it does not serve.
#[tokio::test]
async fn client_rejects_an_oversized_or_malformed_quarantine_body() {
    // (a) a count above the cap, with only the 4 count bytes.
    let (base, _) = hostile("1", ((QUARANTINE_CAP as u32 + 1).to_le_bytes()).to_vec()).await;
    let e = PirHttpClient::new(&base).head().await.unwrap_err();
    assert!(matches!(e, ClientError::Wire(_)), "{e}");

    // (b) a body of the cap-exceeding size: refused at the transport bound,
    // never buffered whole.
    let (base, _) = hostile("1", vec![0u8; 8 << 20]).await;
    let e = PirHttpClient::new(&base).head().await.unwrap_err();
    assert!(matches!(e, ClientError::Wire(_)), "{e}");

    // (c) a count that does not match the length.
    let mut body = body_for(2);
    body.truncate(body.len() - 5);
    let (base, _) = hostile("2", body).await;
    assert!(matches!(
        PirHttpClient::new(&base).head().await.unwrap_err(),
        ClientError::Wire(_)
    ));

    // (d) the header advertises more keys than the body serves.
    let (base, _) = hostile("5", body_for(2)).await;
    assert!(matches!(
        PirHttpClient::new(&base).head().await.unwrap_err(),
        ClientError::Wire(_)
    ));

    // (e) a header above the cap or not a number is refused before any fetch.
    let (base, fetches) = hostile("1025", body_for(1)).await;
    assert!(PirHttpClient::new(&base).head().await.is_err());
    let (base2, fetches2) = hostile("lots", body_for(1)).await;
    assert!(PirHttpClient::new(&base2).head().await.is_err());
    assert_eq!(fetches.load(Ordering::SeqCst), 0);
    assert_eq!(fetches2.load(Ordering::SeqCst), 0);

    // (f) a well-formed full list at the cap is accepted.
    let body =
        risepir_proto::encode_quarantine(&(0..QUARANTINE_CAP as u64).map(addr).collect::<Vec<_>>());
    let (base, fetches) = hostile("1024", body).await;
    let pir = PirHttpClient::new(&base);
    pir.head().await.unwrap();
    assert_eq!(pir.quarantine_len(), QUARANTINE_CAP);
    // The count did not change, so a second response does not refetch.
    pir.head().await.unwrap();
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
}
