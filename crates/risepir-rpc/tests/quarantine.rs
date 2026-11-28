//! The persisted quarantine set (ADR-0056, `crate::quarantine`), end to end
//! through the real saver, journal and restore path:
//!
//! - the sidecar is written before the journal record of a block that added
//!   entries, and by every base save, so it is never older than base+journal;
//! - a restart (base + journal replay + sidecar) reproduces the quarantine
//!   set, so a quarantined key is still refused after the process is gone;
//! - the saver's halt gate covers the sidecar like every other write;
//! - a malformed sidecar is an error, never an empty set.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ikpir_common::backend::simple::SimpleParams;
use ikpir_common::pir_params::simple_max_plaintext_bits;
use ikpir_common::SimpleConfig;
use risepir_http::{HaltKind, NodeState};
use risepir_proto::{AddressHash, BlockUpdate, ValueCodec};
use risepir_rpc::autosave::{SaveOutcome, StateSaver};
use risepir_rpc::journal::journal_path_for;
use risepir_rpc::quarantine as sidecar;
use risepir_rpc::state::{self, Server};
use risepir_server::DeltaRing;
use segmented_cuckoo::Segmented2aryCuckooKVStore;

fn codec() -> ValueCodec {
    ValueCodec {
        key_tag_bits: 32,
        balance_bits: 96,
        checksum_bits: 16,
    }
}

const NUM_BUCKETS: u32 = 2 * 8;

fn plaintext_bits() -> u32 {
    simple_max_plaintext_bits(
        2,
        NUM_BUCKETS / 2,
        4,
        32,
        codec().value_bits(),
        SimpleParams::DEFAULT_SIGMA,
    )
}

/// A 64-slot table whose inserts never kick (`max_kicks = 0`), so a handful
/// of blocks of fresh keys deterministically hits `TableFull`.
fn tiny_server() -> Server {
    let codec = codec();
    let mut store =
        Segmented2aryCuckooKVStore::new(NUM_BUCKETS, 4, 32, codec.value_bits(), plaintext_bits())
            .unwrap();
    store.set_max_kicks(0);
    Server::new(store, SimpleConfig::with_lwe_dim(256), codec, 0)
}

fn tmp(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "risepir-quarantine-it-{}-{name}",
        std::process::id()
    ))
}

fn addr(i: u64) -> AddressHash {
    let mut a = [0u8; 32];
    a[..8].copy_from_slice(&i.to_le_bytes());
    a
}

fn fresh_keys_block(block: u64) -> BlockUpdate {
    BlockUpdate {
        block,
        changes: (0..16)
            .map(|j| (addr(block * 100 + j), 1_000 + u128::from(j)))
            .collect(),
        credits: vec![],
    }
}

fn saver(path: &Path) -> StateSaver {
    StateSaver::new(
        path.to_path_buf(),
        codec(),
        true,
        Duration::from_secs(3600),
        None,
        plaintext_bits(),
        None,
        None,
    )
}

fn cleanup(path: &Path) {
    for p in [
        path.to_path_buf(),
        journal_path_for(path),
        sidecar::path_for(path),
        path.with_extension("lock"),
        path.with_extension("tmp"),
    ] {
        let _ = std::fs::remove_file(p);
    }
}

/// **#54 tier 2.** Drive blocks until the table overflows; persist the
/// sidecar before each journal append exactly as the follow loop does; then
/// restart through base + journal replay + sidecar and require the same
/// quarantine set, and the replayed cells byte-equal to the live ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quarantine_survives_restart_and_journal_replay() {
    let path = tmp("restart.bin");
    cleanup(&path);
    let node = Arc::new(NodeState::new(tiny_server(), DeltaRing::new(64), true));
    let saver = saver(&path);

    // Base save (block 0) opens the journal.
    assert!(matches!(
        saver.save_now(&node, "bootstrap").await.unwrap(),
        SaveOutcome::Saved { block: 0, .. }
    ));
    assert!(
        !sidecar::path_for(&path).exists(),
        "an empty quarantine writes no sidecar"
    );

    let mut added_blocks = 0;
    for block in 1..=12 {
        let outcome = node
            .apply_block_reporting(&fresh_keys_block(block))
            .await
            .expect("a full table must not reject a block");
        if !outcome.quarantine_added.is_empty() {
            added_blocks += 1;
            // The follow loop's order: sidecar first, then the journal.
            saver.persist_quarantine(&node).await;
            let on_disk = sidecar::load(&sidecar::path_for(&path), None).unwrap();
            let live = node.quarantined_keys().await;
            assert_eq!(
                on_disk.keys(),
                live.as_slice(),
                "block {block}: the sidecar must already hold every entry before the journal record"
            );
        }
        let n_items = node.with_server(|s| s.num_items()).await;
        saver.append_delta(&node, &outcome.delta, n_items).await;
    }
    assert!(added_blocks > 0, "fixture: the table must overflow");
    let live = node.quarantined_keys().await;
    assert!(!live.is_empty());

    // Restart: base + journal replay, then the sidecar.
    let restored = state::load_with_journal_restore(
        &path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    )
    .unwrap();
    assert_eq!(
        restored.replayed, 12,
        "every block replays from the journal"
    );
    let mut server = restored.loaded.server;
    assert!(
        server.quarantine().is_empty(),
        "the journal carries cells, not keys: only the sidecar can restore the set"
    );
    server.set_quarantine(sidecar::load(&sidecar::path_for(&path), None).unwrap());
    assert_eq!(server.quarantine().keys(), live.as_slice());
    for k in &live {
        assert!(server.is_quarantined(k));
    }
    let want_cells = node.with_server(|s| s.cells().to_vec()).await;
    assert_eq!(
        server.cells(),
        want_cells.as_slice(),
        "cells replay byte-exactly"
    );
    // The unplaced keys have no slot; they must be quarantined, not zero.
    for k in &live {
        assert_eq!(server.balance_of(k).unwrap(), None);
    }

    cleanup(&path);
}

/// Every base save writes the sidecar first, so a base file never exists
/// without the set that goes with it — even if the follow loop never called
/// `persist_quarantine` (a shutdown save racing the last block).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_base_save_writes_the_sidecar_first() {
    let path = tmp("basesave.bin");
    cleanup(&path);
    let node = Arc::new(NodeState::new(tiny_server(), DeltaRing::new(64), true));
    let saver = saver(&path);
    for block in 1..=12 {
        node.apply_block(&fresh_keys_block(block)).await.unwrap();
    }
    let live = node.quarantined_keys().await;
    assert!(!live.is_empty(), "fixture: the table must overflow");
    assert!(!sidecar::path_for(&path).exists());
    saver.save_now(&node, "shutdown").await.unwrap();
    assert_eq!(
        sidecar::load(&sidecar::path_for(&path), None)
            .unwrap()
            .keys(),
        live.as_slice()
    );
    cleanup(&path);
}

/// The saver's halt gate covers the sidecar: once the node has halted, the
/// set on disk stays whatever was last saved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_sidecar_write_while_halted() {
    let path = tmp("halted.bin");
    cleanup(&path);
    let node = Arc::new(NodeState::new(tiny_server(), DeltaRing::new(64), true));
    let saver = saver(&path);
    for block in 1..=12 {
        node.apply_block(&fresh_keys_block(block)).await.unwrap();
    }
    assert!(node.quarantine_count() > 0);
    node.halt(HaltKind::Reconcile, "reconcile MISMATCH at block 12");
    saver.persist_quarantine(&node).await;
    assert!(
        !sidecar::path_for(&path).exists(),
        "a halted node must not write the sidecar"
    );
    assert_eq!(
        saver.save_now(&node, "shutdown").await.unwrap(),
        SaveOutcome::Halted
    );
    assert!(!sidecar::path_for(&path).exists());
    cleanup(&path);
}

/// A malformed sidecar is an error naming the file, never an empty set, and
/// `.quarantine` is a reserved `--state` suffix.
#[test]
fn a_malformed_sidecar_refuses_and_the_suffix_is_reserved() {
    let path = tmp("malformed.bin");
    cleanup(&path);
    let sc = sidecar::path_for(&path);
    for bad in [
        b"".to_vec(),
        b"RPQ\x01".to_vec(),
        b"RPQ\x01\x02\x00\x00\x00".to_vec(), // count 2, no keys
        b"XXXX\x00\x00\x00\x00".to_vec(),
    ] {
        std::fs::write(&sc, &bad).unwrap();
        let err = sidecar::load(&sc, None).expect_err("must refuse, not return an empty set");
        assert!(err.contains("malformed"), "{err}");
    }
    let _ = std::fs::remove_file(&sc);

    let reserved = tmp("oops.quarantine");
    assert!(state::acquire_state_path(&reserved).is_err());
    assert!(!reserved.exists());
}
