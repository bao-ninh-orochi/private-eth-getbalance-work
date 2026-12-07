//! #54 tier 2 (ADR-0056): the JSON-RPC front end must return an **error** for
//! a quarantined account — never a balance, never `0x0` — for every decode
//! outcome. A quarantined key's PIR read is `NotFound` (which complete mode
//! turns into `0x0`) when the key was never placed, or *another account's
//! balance* when it is an identity alias of one that was.

use std::collections::HashMap;
use std::sync::Arc;

use ikpir_common::{SimpleConfig, SimplePirBackend};
use risepir_http::wire::ClientPolicy;
use risepir_http::{NodeState, PirHttpClient};
use risepir_proto::{keccak256, Backend, BlockUpdate, Geometry, ValueCodec};
use risepir_rpc::{PrivateEth, RpcError};
use risepir_server::{DeltaRing, Quarantine, RisePirServer};
use segmented_cuckoo::{CuckooParams, Segmented2aryCuckooKVStore, Segmented2aryScheme};
use serde_json::{json, Value};

type Server = RisePirServer<Segmented2aryScheme, SimplePirBackend>;

/// A short fingerprint and no `key_tag`, so an identity alias is findable in
/// a few thousand hashes (the deployed 32+32 bits cost 2^44.5).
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

fn addr20(i: u64) -> [u8; 20] {
    let mut a = [0u8; 20];
    a[..8].copy_from_slice(&i.to_le_bytes());
    a
}

/// First two addresses whose key hashes share an identity.
fn alias_pair(params: &CuckooParams) -> ([u8; 20], [u8; 20]) {
    let arity = params.arity();
    let mut seen: HashMap<(u64, Vec<u32>), u64> = HashMap::new();
    for i in 0u64..5_000_000 {
        let (fp, idx) = params.candidate_buckets(&keccak256(&addr20(i)));
        let id = (fp, idx[..arity].to_vec());
        if let Some(&j) = seen.get(&id) {
            return (addr20(j), addr20(i));
        }
        seen.insert(id, i);
    }
    panic!("no alias found");
}

async fn front_end(node: Arc<NodeState>) -> (Arc<PrivateEth>, String) {
    let router = NodeState::router(node);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    let base = format!("http://{a}");
    let pir = PirHttpClient::new(&base).with_policy(weak_geometry_policy());
    let bundle = pir.setup().await.unwrap();
    let eth = Arc::new(PrivateEth::from_setup(
        pir,
        bundle,
        codec(),
        true, // complete: NotFound is 0x0 — exactly the hazard
        1337,
        None,
    ));
    (eth, base)
}

fn hex(a: &[u8; 20]) -> String {
    format!(
        "0x{}",
        a.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

/// **`quarantined_key_reads_as_error_not_zero`** — complete mode, the
/// `NotFound` path. The key was never placed (a full table), so the PIR read
/// is `NotFound`, which complete mode would turn into `0x0`: a silently wrong
/// balance for an account that exists on chain.
#[tokio::test]
async fn quarantined_key_reads_as_error_not_zero() {
    let unplaced = addr20(7);
    let held = addr20(8);
    let ordinary_absent = addr20(9);
    let mut server = new_server();
    server.set_quarantine(Quarantine::from_keys([keccak256(&unplaced)]).unwrap());
    let node = Arc::new(NodeState::new(server, DeltaRing::new(64), true));
    node.apply_block(&BlockUpdate {
        block: 1,
        changes: vec![(keccak256(&held), 4_242)],
        credits: vec![],
    })
    .await
    .unwrap();
    let (eth, _base) = front_end(node).await;

    // The control: an ordinary absent account really is 0x0 in complete mode.
    assert_eq!(eth.get_balance(ordinary_absent).await.unwrap(), 0);
    assert_eq!(eth.get_balance(held).await.unwrap(), 4_242);

    // The quarantined one is an error, not 0.
    let err = eth.get_balance(unplaced).await.unwrap_err();
    assert!(matches!(err, RpcError::Quarantined), "got {err:?}");
    assert_eq!(
        err.to_string(),
        "balance unavailable: the server has quarantined this account"
    );

    // And as the JSON-RPC front end surfaces it.
    let rpc = risepir_rpc::rpc::router(eth, risepir_rpc::rpc::RpcGuard::default());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, rpc).await.unwrap() });
    let resp: Value = reqwest::Client::new()
        .post(format!("http://{a}/"))
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":[hex(&unplaced),"latest"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(resp.get("result").is_none(), "must not answer: {resp}");
    assert_eq!(resp["error"]["code"], json!(-32000));
    assert!(
        resp["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("balance unavailable: the server has quarantined this account"),
        "{resp}"
    );
}

/// **`alias_quarantine_reads_error_not_other_accounts_balance`** — the
/// `Found` path. Two aliases share a slot; the second's PIR read decodes to
/// the *first's* balance. Both are quarantined, so both are errors.
#[tokio::test]
async fn alias_quarantine_reads_error_not_other_accounts_balance() {
    let server = new_server();
    let (a, b) = alias_pair(&server.params());
    let node = Arc::new(NodeState::new(server, DeltaRing::new(64), true));
    node.apply_block(&BlockUpdate {
        block: 1,
        changes: vec![(keccak256(&a), 1_111), (keccak256(&b), 2_222)],
        credits: vec![],
    })
    .await
    .unwrap();
    assert_eq!(node.quarantine_count(), 2);
    let (eth, _base) = front_end(node).await;
    for who in [a, b] {
        let err = eth.get_balance(who).await.unwrap_err();
        assert!(
            matches!(err, RpcError::Quarantined),
            "a quarantined alias must error, never return a balance: got {err:?}"
        );
    }
}

/// The check follows the list as the server grows it: a key quarantined by a
/// later block is refused from the next read on, with no re-bootstrap.
#[tokio::test]
async fn a_key_quarantined_after_bootstrap_is_refused_on_the_next_read() {
    let server = new_server();
    let (a, b) = alias_pair(&server.params());
    let node = Arc::new(NodeState::new(server, DeltaRing::new(64), true));
    let (eth, _base) = front_end(node.clone()).await;
    assert_eq!(eth.get_balance(a).await.unwrap(), 0, "fine before");
    node.apply_block(&BlockUpdate {
        block: 1,
        changes: vec![(keccak256(&a), 1_111), (keccak256(&b), 2_222)],
        credits: vec![],
    })
    .await
    .unwrap();
    let err = eth.get_balance(b).await.unwrap_err();
    assert!(matches!(err, RpcError::Quarantined), "got {err:?}");
    // An unrelated account is unaffected.
    assert_eq!(eth.get_balance(addr20(99_999)).await.unwrap(), 0);
}
