//! #54 / ADR-0055, end to end. A key whose own entry sits behind a foreign
//! fingerprint-colliding slot ("shadowed") is written slot-addressed by the
//! server. Everything downstream must see an ordinary mutation:
//!
//! - a real `RisePirClient`, fed only the per-block deltas, must read both
//!   colliding keys correctly through the private path after every block;
//! - the journal (ADR-0026) and a state save must reproduce cells,
//!   `num_items` and hints bit-exactly through the real restore path.

use std::collections::HashMap;

use ikpir_common::backend::simple::SimpleParams;
use ikpir_common::pir_params::simple_max_plaintext_bits;
use ikpir_common::{SimpleConfig, SimplePirBackend};
use risepir_client::{Lookup, RisePirClient};
use risepir_http::wire;
use risepir_proto::{AddressHash, BlockUpdate, ValueCodec};
use risepir_rpc::journal::{journal_path_for, JournalWriter, ScanStop};
use risepir_rpc::state::{self, Server};
use segmented_cuckoo::{CuckooParams, Segmented2aryCuckooKVStore};

fn codec() -> ValueCodec {
    ValueCodec {
        key_tag_bits: 32,
        balance_bits: 96,
        checksum_bits: 16,
    }
}

fn small_server() -> Server {
    let codec = codec();
    let num_buckets = 2 * 64;
    let pb = simple_max_plaintext_bits(
        2,
        num_buckets / 2,
        4,
        32,
        codec.value_bits(),
        SimpleParams::DEFAULT_SIGMA,
    );
    let store =
        Segmented2aryCuckooKVStore::new(num_buckets, 4, 32, codec.value_bits(), pb).unwrap();
    Server::new(store, SimpleConfig::with_lwe_dim(256), codec, 0)
}

fn addr(i: u64) -> AddressHash {
    let mut a = [0u8; 32];
    a[..8].copy_from_slice(&i.to_le_bytes());
    a
}

/// First two addresses (by enumeration) sharing the 32-bit fingerprint and
/// the first candidate bucket — the same candidate set, so the later-inserted
/// one is shadowed behind the earlier.
fn colliding_pair(params: &CuckooParams) -> (AddressHash, AddressHash) {
    let mut seen: HashMap<(u64, u32), u64> = HashMap::new();
    for i in 0u64..30_000_000 {
        let a = addr(i);
        let (fp, idx) = params.candidate_buckets(&a);
        if let Some(&j) = seen.get(&(fp, idx[0])) {
            return (addr(j), a);
        }
        seen.insert((fp, idx[0]), i);
    }
    panic!("no collision found");
}

fn private_lookup(
    client: &mut RisePirClient<SimplePirBackend>,
    server: &Server,
    key: &AddressHash,
) -> Lookup {
    let (queries, ctx) = client.build_query(key);
    let (resp, at_block) = server.answer(&queries).expect("answer");
    client.finish(key, &ctx, resp, at_block).expect("finish")
}

fn upd(block: u64, changes: Vec<(AddressHash, u128)>) -> BlockUpdate {
    BlockUpdate {
        block,
        changes,
        credits: vec![],
    }
}

#[test]
fn shadowed_writes_are_visible_to_clients_and_survive_journal_replay() {
    let base_path = std::env::temp_dir().join(format!(
        "risepir-shadowed-test-{}-base.bin",
        std::process::id()
    ));
    let mut server = small_server();
    let (b, a) = colliding_pair(&server.params()); // `a` is inserted second ⇒ shadowed
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();
    let journal_path = journal_path_for(&base_path);
    let mut writer = JournalWriter::create(
        &journal_path,
        report.digest,
        0,
        server.params().plaintext_bits,
        None,
    )
    .unwrap();
    let mut client: RisePirClient<SimplePirBackend> =
        RisePirClient::from_setup(server.setup(), codec());

    // (block, changes, expected (A, B), expected num_items)
    #[allow(clippy::type_complexity)]
    let script: Vec<(Vec<(AddressHash, u128)>, Option<u128>, Option<u128>, u64)> = vec![
        (vec![(b, 7_000)], None, Some(7_000), 1),
        (vec![(a, 9_000)], Some(9_000), Some(7_000), 2), // A lands behind B
        (vec![(a, 1)], Some(1), Some(7_000), 2),         // shadowed update
        (vec![(a, 0)], None, Some(7_000), 1),            // shadowed delete
        (vec![(a, 55)], Some(55), Some(7_000), 2),       // shadowed again
        (vec![(a, 56), (a, 0), (a, 57)], Some(57), Some(7_000), 2),
        (vec![(b, 8_000), (a, 58)], Some(58), Some(8_000), 2),
        (vec![(a, 0), (b, 0)], None, None, 0),
    ];
    for (i, (changes, want_a, want_b, want_items)) in script.iter().enumerate() {
        let block = i as u64 + 1;
        let delta = server
            .apply_block(&upd(block, changes.clone()))
            .unwrap_or_else(|e| panic!("block {block} must apply, got {e}"));
        client.ingest_delta(&delta).expect("ingest_delta");
        writer.append(&delta, server.num_items()).unwrap();
        assert_eq!(server.num_items(), *want_items, "block {block}: num_items");
        for (k, want, name) in [(&a, want_a, "A"), (&b, want_b, "B")] {
            let got = private_lookup(&mut client, &server, k);
            match want {
                Some(v) => assert_eq!(got, Lookup::Found(*v), "block {block}: private {name}"),
                None => assert_eq!(got, Lookup::NotFound, "block {block}: private {name}"),
            }
            assert_eq!(
                &server.balance_of(k).unwrap(),
                want,
                "block {block}: {name}"
            );
        }
    }
    drop(writer);

    // Restore through the real path (state file + journal replay).
    let restored = state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    )
    .unwrap();
    assert_eq!(restored.replayed, script.len() as u64);
    assert!(matches!(restored.scan_stop, Some(ScanStop::Eof)));
    let rs = restored.loaded.server;
    assert_eq!(rs.block(), server.block());
    assert_eq!(rs.num_items(), server.num_items());
    assert_eq!(rs.cells(), server.cells(), "cells must be byte-exact");
    assert_eq!(
        wire::encode_setup(&rs.setup()),
        wire::encode_setup(&server.setup()),
        "hints/params/block must be byte-exact"
    );

    // A state save of the live server reloads to the same thing.
    let saved = std::env::temp_dir().join(format!(
        "risepir-shadowed-test-{}-saved.bin",
        std::process::id()
    ));
    state::save(&server, &codec(), true, &saved, None).unwrap();
    let reloaded = state::load(&saved, SimpleConfig::with_lwe_dim(256), &codec(), None).unwrap();
    assert_eq!(reloaded.server.num_items(), server.num_items());
    assert_eq!(reloaded.server.cells(), server.cells());

    for p in [&base_path, &journal_path, &saved] {
        let _ = std::fs::remove_file(p);
    }
}
