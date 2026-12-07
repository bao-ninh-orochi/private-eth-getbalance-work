//! #60 (ADR-0064): a response that fails the noise-margin self-check is a
//! JSON-RPC **error** — never a balance and never `0x0`.
//!
//! The way in is the same one a poisoned cache offers: a client whose hint
//! is wrong decodes every response to a uniform residual. Before the check
//! such a read fell through the fingerprint scan as `NotFound`, which
//! complete mode reports as `0x0` for an account that may hold funds.

use std::sync::Arc;

use ikpir_common::{SimpleConfig, SimplePirBackend};
use risepir_http::wire::ClientPolicy;
use risepir_http::{NodeState, PirHttpClient};
use risepir_proto::{keccak256, Backend, BlockUpdate, Geometry, ValueCodec};
use risepir_rpc::{PrivateEth, RpcError};
use risepir_server::{DeltaRing, RisePirServer};
use segmented_cuckoo::{Segmented2aryCuckooKVStore, Segmented2aryScheme};
use serde_json::{json, Value};

type Server = RisePirServer<Segmented2aryScheme, SimplePirBackend>;

/// Same deliberately small geometry the quarantine tests use: the LWE
/// dimension stays at the deployed value (the client policy refuses less).
const FP_BITS: u32 = 8;

fn codec() -> ValueCodec {
    ValueCodec {
        key_tag_bits: 0,
        balance_bits: 96,
        checksum_bits: 16,
    }
}

fn policy() -> ClientPolicy {
    ClientPolicy {
        min_fingerprint_bits: FP_BITS,
        value_codec: codec(),
        ..ClientPolicy::deployed()
    }
}

fn addr20(i: u64) -> [u8; 20] {
    let mut a = [0u8; 20];
    a[..8].copy_from_slice(&i.to_le_bytes());
    a
}

fn hex(a: &[u8; 20]) -> String {
    format!(
        "0x{}",
        a.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

/// A front end over a node holding `addr20(1) = 4_242`; `poison` corrupts
/// every word of every segment's hint in the bundle the client bootstraps
/// from.
async fn front_end(poison: bool) -> Arc<PrivateEth> {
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
    let server: Server = RisePirServer::new(store, SimpleConfig::default(), codec, 0);
    let node = Arc::new(NodeState::new(server, DeltaRing::new(64), true));
    node.apply_block(&BlockUpdate {
        block: 1,
        changes: vec![(keccak256(&addr20(1)), 4_242)],
        credits: vec![],
    })
    .await
    .unwrap();

    let router = NodeState::router(node);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    let pir = PirHttpClient::new(format!("http://{a}")).with_policy(policy());
    let mut bundle = pir.setup().await.unwrap();
    if poison {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for hint in &mut bundle.hints {
            for w in &mut hint.data {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *w = w.wrapping_add(x as u32);
            }
        }
    }
    Arc::new(PrivateEth::from_setup(pir, bundle, codec, true, 1337, None))
}

async fn json_rpc_get_balance(eth: Arc<PrivateEth>, who: &[u8; 20]) -> Value {
    let rpc = risepir_rpc::rpc::router(eth, risepir_rpc::rpc::RpcGuard::default());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, rpc).await.unwrap() });
    reqwest::Client::new()
        .post(format!("http://{a}/"))
        .json(
            &json!({"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":[hex(who),"latest"]}),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// The honest control: the same node, an unpoisoned client.
#[tokio::test]
async fn an_honest_client_still_reads_present_and_absent_accounts() {
    let eth = front_end(false).await;
    assert_eq!(eth.get_balance(addr20(1)).await.unwrap(), 4_242);
    assert_eq!(eth.get_balance(addr20(2)).await.unwrap(), 0);
}

/// A wrong hint is `RpcError::IntegrityFailed` for a present AND an absent
/// account, and the JSON-RPC front end carries the -32000 message.
#[tokio::test]
async fn a_failed_self_check_is_a_json_rpc_error_not_a_result() {
    let eth = front_end(true).await;
    for who in [addr20(1), addr20(2)] {
        let err = eth.get_balance(who).await.unwrap_err();
        assert!(matches!(err, RpcError::IntegrityFailed), "got {err:?}");
    }

    for who in [addr20(1), addr20(2)] {
        let resp = json_rpc_get_balance(eth.clone(), &who).await;
        assert!(resp.get("result").is_none(), "must not answer: {resp}");
        assert_eq!(resp["error"]["code"], json!(-32000), "{resp}");
        assert_eq!(
            resp["error"]["message"],
            json!(
                "response failed the integrity self-check (possible corruption or tampering); \
                 refusing to answer. If this persists, restart the client to fetch a fresh hint."
            ),
            "{resp}"
        );
    }
}
