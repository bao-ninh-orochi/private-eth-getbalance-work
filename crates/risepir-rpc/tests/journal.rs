//! Integration tests for the sidecar delta journal (ADR-0026). The
//! load-bearing one is `journal_replay_matches_live_apply`: replay through
//! the real restore code path (`risepir_rpc::state::load_with_journal_restore`)
//! must reproduce live `apply_block` bit-exactly — cells, encoded setup
//! (hints + params + block), item count, and individual balances,
//! including a deleted account and a credited one. The rest pin the two
//! failure classes ADR-0026 requires: pre-apply validation failures
//! (torn tail, mid-file corruption, base mismatch, height gap, oversized
//! length) must all *stop and use the good prefix*, never error the whole
//! load or skip past the bad point.

use std::collections::HashMap;
use std::path::PathBuf;

use ikpir_common::backend::simple::SimpleParams;
use ikpir_common::pir_params::simple_max_plaintext_bits;
use ikpir_common::SimpleConfig;
use risepir_http::{wire, NodeState};
use risepir_proto::{keccak256, BlockDelta, BlockUpdate, SegmentRowDeltas, ValueCodec};
use risepir_rpc::journal::{journal_path_for, JournalError, JournalWriter, ScanStop};
use risepir_rpc::state::{self, LoadedState, RestoreError, Server};
use risepir_server::DeltaRing;
use segmented_cuckoo::Segmented2aryCuckooKVStore;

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

fn tmp(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "risepir-journal-test-{}-{name}",
        std::process::id()
    ))
}

/// A distinct, out-of-band address the regular per-block changes/credits
/// below can never touch (they only ever address `[idx; 20]` for
/// `idx < 40`; `0xEE` = 238 is well outside that range), so the
/// created-then-deleted test below never depends on modular-arithmetic
/// luck to avoid being accidentally re-created by later blocks.
const DELETE_TARGET: [u8; 20] = [0xEE; 20];

/// Deterministic per-block update over a 40-address universe (mirrors
/// `tests/autosave.rs`'s `update_for`): six absolute changes plus one
/// withdrawal credit, all nonzero. Block 1 additionally creates
/// [`DELETE_TARGET`]; block 7 deletes it — a real `(addr, 0)` delete, so
/// `num_items` moves both directions, not just up.
fn update_for(b: u64) -> BlockUpdate {
    let mut changes = Vec::with_capacity(7);
    for i in 0..6u64 {
        let idx = ((b * 7 + i * 13) % 40) as u8;
        changes.push((
            keccak256(&[idx; 20]),
            1_000_000u128 + b as u128 * 1_000 + i as u128,
        ));
    }
    if b == 1 {
        changes.push((keccak256(&DELETE_TARGET), 42_000_000_000u128));
    } else if b == 7 {
        changes.push((keccak256(&DELETE_TARGET), 0u128));
    }
    let credits = vec![(keccak256(&[(b % 40) as u8; 20]), 7u128)];
    BlockUpdate {
        block: b,
        changes,
        credits,
    }
}

/// **THE test.** Build a base server, save it (capturing the digest), and
/// run two independent evolutions from that same base:
///
/// - **L** (live): `NodeState::apply_block` for blocks `1..=N`, appending
///   each returned delta + the post-block item count through a real
///   [`JournalWriter`].
/// - **R** (restored): `state::load_with_journal_restore` — the real
///   restore code path — replaying that same journal onto the same base.
///
/// R must match L byte-exact: cells, encoded setup (hints + params +
/// block), `num_items()`, and individual balances — including the
/// deleted [`DELETE_TARGET`] (must read back `None`) and the last
/// credited address.
#[tokio::test]
async fn journal_replay_matches_live_apply() {
    const N: u64 = 30;
    let base_path = tmp("replay-base.bin");
    let server = small_server();
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();

    let node = NodeState::new(server, DeltaRing::new(64), true);
    let plaintext_bits = node.with_server(|s| s.params().plaintext_bits).await;
    let journal_path = journal_path_for(&base_path);
    let mut writer =
        JournalWriter::create(&journal_path, report.digest, 0, plaintext_bits, None).unwrap();
    for b in 1..=N {
        let (delta, _) = node.apply_block(&update_for(b)).await.unwrap();
        let n_items = node.with_server(|s| s.num_items()).await;
        writer.append(&delta, n_items).unwrap();
    }
    drop(writer);

    let (live_cells, live_setup, live_block, live_num_items) = node
        .with_server(|s| {
            (
                s.cells().to_vec(),
                wire::encode_setup(&s.setup()),
                s.block(),
                s.num_items(),
            )
        })
        .await;

    let restored = state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    )
    .unwrap();
    assert_eq!(restored.replayed, N);
    assert_eq!(restored.base_block, 0);
    assert_eq!(
        restored.tail_deltas.len(),
        N as usize,
        "ring capacity 64 >= N, so every delta survives as tail"
    );
    assert!(matches!(restored.scan_stop, Some(ScanStop::Eof)));

    let LoadedState {
        server: restored_server,
        complete,
        ..
    } = restored.loaded;
    assert!(complete);
    assert_eq!(restored_server.block(), live_block);
    assert_eq!(restored_server.block(), N);
    assert_eq!(restored_server.num_items(), live_num_items);
    assert_eq!(
        restored_server.cells(),
        &live_cells[..],
        "cells must be byte-exact"
    );
    assert_eq!(
        wire::encode_setup(&restored_server.setup()),
        live_setup,
        "hints/params/block must be byte-exact"
    );

    let deleted_addr = keccak256(&DELETE_TARGET);
    assert_eq!(
        restored_server.balance_of(&deleted_addr).unwrap(),
        None,
        "deleted account must read back None"
    );
    assert_eq!(
        node.balance_of(&deleted_addr).await.unwrap(),
        None,
        "sanity: L must also show it deleted"
    );

    let credited_addr = keccak256(&[(N % 40) as u8; 20]);
    let expected = node.balance_of(&credited_addr).await.unwrap();
    assert!(
        expected.is_some(),
        "sanity: the credited address must actually be tracked"
    );
    assert_eq!(
        restored_server.balance_of(&credited_addr).unwrap(),
        expected,
        "credited account must agree"
    );

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// #57: a rejected block is rolled back through raw slot writes that never
/// touch the store's own item counter, so `num_items()` has to be corrected
/// by the server. It is persisted in the state file and in every journal
/// record, so it must be *exact* through a save and through a journal
/// replay — checked here against an independently maintained model of the
/// account set, with poisoned blocks (insert + delete + update, then an
/// unencodable balance) interleaved between the good ones.
#[tokio::test]
async fn rejected_block_keeps_num_items_exact_through_save_and_replay() {
    const N: u64 = 12;
    let base_path = tmp("rejected-base.bin");
    let saved_path = tmp("rejected-saved.bin");
    let server = small_server();
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();

    let node = NodeState::new(server, DeltaRing::new(64), true);
    let plaintext_bits = node.with_server(|s| s.params().plaintext_bits).await;
    let journal_path = journal_path_for(&base_path);
    let mut writer =
        JournalWriter::create(&journal_path, report.digest, 0, plaintext_bits, None).unwrap();

    let mut model: HashMap<[u8; 32], u128> = HashMap::new();
    let mut rejected = 0;
    for b in 1..=N {
        let good = update_for(b);
        if b >= 2 && b % 2 == 0 {
            // Poison: the real changes (inserts/updates/the b==7-style
            // delete), a fresh insert, a delete of a live account, then an
            // unencodable balance.
            let mut bad = good.clone();
            bad.changes.push((keccak256(&[0xAA; 20]), 5_000u128));
            bad.changes.push((keccak256(&DELETE_TARGET), 0u128));
            bad.changes.push((keccak256(&[0xBB; 20]), 1u128 << 96));
            let before = node
                .with_server(|s| (s.num_items(), s.cells().to_vec()))
                .await;
            node.apply_block(&bad).await.unwrap_err();
            let after = node
                .with_server(|s| (s.num_items(), s.cells().to_vec()))
                .await;
            assert_eq!(
                before.0, after.0,
                "block {b}: num_items must survive the undo"
            );
            assert!(
                before.1 == after.1,
                "block {b}: cells must survive the undo"
            );
            rejected += 1;
        }
        let (delta, _) = node.apply_block(&good).await.unwrap();
        for (k, v) in &good.changes {
            if *v == 0 {
                model.remove(k);
            } else {
                model.insert(*k, *v);
            }
        }
        for (k, v) in &good.credits {
            *model.entry(*k).or_default() += v;
        }
        let n_items = node.with_server(|s| s.num_items()).await;
        assert_eq!(
            n_items,
            model.len() as u64,
            "block {b}: live num_items vs model"
        );
        writer.append(&delta, n_items).unwrap();
    }
    drop(writer);
    assert!(rejected >= 5, "the test must actually exercise rejection");

    // Save path: the live (rolled-back-and-continued) server's num_items.
    node.with_server(|s| state::save(s, &codec(), true, &saved_path, None).unwrap())
        .await;
    let reloaded =
        state::load(&saved_path, SimpleConfig::with_lwe_dim(256), &codec(), None).unwrap();
    assert_eq!(reloaded.server.num_items(), model.len() as u64);

    // Journal path: replay onto the genesis base.
    let restored = state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    )
    .unwrap();
    assert_eq!(restored.replayed, N);
    assert_eq!(restored.loaded.server.num_items(), model.len() as u64);

    for p in [&base_path, &saved_path, &journal_path] {
        std::fs::remove_file(p).unwrap();
    }
}

/// **The recovery drill** — the in-process analogue of the live drill run
/// against the GCP deployment once ADR-0037 ships (`--journal-restore`
/// default on): a full save lands *mid-run*, at a nonzero height with
/// real content already in it — unlike `journal_replay_matches_live_apply`
/// above, whose base is an empty save at genesis — so "resumes at the
/// last *applied* block, not the last *saved* one" is a real, visible
/// distinction here rather than one that happens to hold trivially at
/// `base_block == 0`. More blocks are then applied and journaled — never
/// folded into a second full save — before an ungraceful kill. The
/// restart (`state::load_with_journal_restore`, exactly the
/// `--journal-restore`-on code path) is handed only the two files left on
/// disk — it never touches the live `NodeState` below, which stands in
/// for the process that held it having been killed outright — and its
/// result must match a reference built by applying every block,
/// start to finish, with no restart in between.
#[tokio::test]
async fn recovery_drill_after_a_save_and_a_crash_restores_to_the_last_applied_block() {
    const BEFORE_SAVE: u64 = 12; // >= 7, so DELETE_TARGET's create (block 1) and delete (block 7) both land pre-save
    const AFTER_SAVE: u64 = 18; // live only in the journal — never folded into a second full save
    let last_applied = BEFORE_SAVE + AFTER_SAVE;
    let base_path = tmp("recovery-drill-base.bin");

    // Phase 1: real content, pre-save — a deployment that has been
    // running a while before its most recent full save, not one saved
    // empty at genesis.
    let mut server = small_server();
    for b in 1..=BEFORE_SAVE {
        server.apply_block(&update_for(b)).unwrap();
    }
    assert_eq!(
        server.block(),
        BEFORE_SAVE,
        "sanity: phase 1 landed exactly where expected"
    );

    // The full save: what a --journal-restore restart's *base* will be.
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();

    // Phase 2: hand the post-save server to a live NodeState and keep
    // applying — recorded ONLY in the journal from here on, exactly the
    // "journal has records past the save" setup this drill needs.
    let node = NodeState::new(server, DeltaRing::new(64), true);
    let plaintext_bits = node.with_server(|s| s.params().plaintext_bits).await;
    let journal_path = journal_path_for(&base_path);
    let mut writer = JournalWriter::create(
        &journal_path,
        report.digest,
        BEFORE_SAVE,
        plaintext_bits,
        None,
    )
    .unwrap();
    for b in (BEFORE_SAVE + 1)..=last_applied {
        let (delta, _) = node.apply_block(&update_for(b)).await.unwrap();
        let n_items = node.with_server(|s| s.num_items()).await;
        writer.append(&delta, n_items).unwrap();
    }
    drop(writer);

    // The reference: what "applying every block, start to finish, with no
    // restart" produced. Captured now, from the still-live `node` — the
    // restore call below never consults `node`, only the two files it
    // just wrote to disk.
    let (live_cells, live_setup, live_block, live_num_items) = node
        .with_server(|s| {
            (
                s.cells().to_vec(),
                wire::encode_setup(&s.setup()),
                s.block(),
                s.num_items(),
            )
        })
        .await;
    assert_eq!(
        live_block, last_applied,
        "sanity: the reference really did apply every block"
    );

    // The restart: the exact --journal-restore-on code path, against
    // nothing but the base file + journal left on disk.
    let restored = state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    )
    .unwrap();
    assert_eq!(
        restored.replayed, AFTER_SAVE,
        "every post-save block must have replayed"
    );
    assert_eq!(
        restored.base_block, BEFORE_SAVE,
        "sanity: the base really was saved mid-run, not at genesis"
    );
    assert!(matches!(restored.scan_stop, Some(ScanStop::Eof)));

    // The assertion this whole PR exists for: the restored head is the
    // LAST APPLIED block, never the last SAVED one — and the two must
    // actually differ, or this drill would prove nothing.
    assert_ne!(
        last_applied, restored.base_block,
        "sanity: last applied and last saved must differ"
    );
    let restored_server = restored.loaded.server;
    assert_eq!(
        restored_server.block(),
        last_applied,
        "must resume at the last APPLIED block, not the last SAVED one"
    );

    // Byte-exact match against the uninterrupted reference.
    assert!(restored.loaded.complete);
    assert_eq!(restored_server.num_items(), live_num_items);
    assert_eq!(
        restored_server.cells(),
        &live_cells[..],
        "cells must be byte-exact"
    );
    assert_eq!(
        wire::encode_setup(&restored_server.setup()),
        live_setup,
        "hints/params/block must be byte-exact"
    );

    // Spot-check individual balances on both sides of the save: the
    // target created in phase 1 and deleted before the save (must stay
    // deleted, never resurrected by replay), and the address credited by
    // the very last replayed block (exercises the journal path itself).
    let deleted_addr = keccak256(&DELETE_TARGET);
    assert_eq!(
        restored_server.balance_of(&deleted_addr).unwrap(),
        None,
        "deleted account must read back None"
    );
    assert_eq!(
        node.balance_of(&deleted_addr).await.unwrap(),
        None,
        "sanity: the live reference agrees"
    );

    let credited_addr = keccak256(&[(last_applied % 40) as u8; 20]);
    let expected_credited = node.balance_of(&credited_addr).await.unwrap();
    assert!(
        expected_credited.is_some(),
        "sanity: the last block's credited address must be tracked"
    );
    assert_eq!(
        restored_server.balance_of(&credited_addr).unwrap(),
        expected_credited,
        "credited account must agree"
    );

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// A torn tail (file cut mid-record) must restore to the last good
/// height, not error the whole load or silently skip past the tear; then
/// `adopt` + further appends must produce a journal that restores
/// cleanly again from that point.
#[tokio::test]
async fn torn_tail_restores_to_last_good_height_then_recovers() {
    let base_path = tmp("torn-base.bin");
    let server = small_server();
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();
    let node = NodeState::new(server, DeltaRing::new(64), true);
    let plaintext_bits = node.with_server(|s| s.params().plaintext_bits).await;
    let journal_path = journal_path_for(&base_path);

    let mut writer =
        JournalWriter::create(&journal_path, report.digest, 0, plaintext_bits, None).unwrap();
    for b in 1..=5u64 {
        let (delta, _) = node.apply_block(&update_for(b)).await.unwrap();
        let n_items = node.with_server(|s| s.num_items()).await;
        writer.append(&delta, n_items).unwrap();
    }
    drop(writer);

    let mut bytes = std::fs::read(&journal_path).unwrap();
    bytes.truncate(bytes.len() - 4); // cut into the last record
    std::fs::write(&journal_path, &bytes).unwrap();

    let restored = state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    )
    .unwrap();
    assert_eq!(restored.replayed, 4, "the torn 5th record must not be used");
    assert_eq!(restored.loaded.server.block(), 4);
    assert!(matches!(restored.scan_stop, Some(ScanStop::Invalid { .. })));
    let (end_offset, end_height) = restored
        .adopt_at
        .expect("a torn tail must still be adopt-eligible up to its good prefix");
    assert_eq!(end_height, 4);

    let mut writer2 =
        JournalWriter::adopt(&journal_path, plaintext_bits, end_offset, end_height, None).unwrap();
    let mut resumed_server = restored.loaded.server;
    for b in 5..=8u64 {
        let delta = resumed_server.apply_block(&update_for(b)).unwrap();
        writer2.append(&delta, resumed_server.num_items()).unwrap();
    }
    drop(writer2);

    let restored2 = state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    )
    .unwrap();
    assert_eq!(
        restored2.replayed, 8,
        "adopt + further appends must restore cleanly again"
    );
    assert_eq!(restored2.loaded.server.block(), 8);
    assert!(matches!(restored2.scan_stop, Some(ScanStop::Eof)));

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// A bit flip inside a later record must stop replay exactly there:
/// heights after the flip are absent from the restored server, never
/// skipped-and-continued.
#[tokio::test]
async fn mid_file_corruption_stops_replay_there() {
    let base_path = tmp("corrupt-base.bin");
    let server = small_server();
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();
    let node = NodeState::new(server, DeltaRing::new(64), true);
    let plaintext_bits = node.with_server(|s| s.params().plaintext_bits).await;
    let journal_path = journal_path_for(&base_path);

    let mut writer =
        JournalWriter::create(&journal_path, report.digest, 0, plaintext_bits, None).unwrap();
    for b in 1..=6u64 {
        let (delta, _) = node.apply_block(&update_for(b)).await.unwrap();
        let n_items = node.with_server(|s| s.num_items()).await;
        writer.append(&delta, n_items).unwrap();
    }
    drop(writer);

    let mut bytes = std::fs::read(&journal_path).unwrap();
    let flip_at = bytes.len() - 15; // inside one of the later records
    bytes[flip_at] ^= 0x01;
    std::fs::write(&journal_path, &bytes).unwrap();

    let restored = state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    )
    .unwrap();
    assert!(
        restored.replayed < 6,
        "the corruption must have stopped replay before all 6 records"
    );
    assert!(
        restored.replayed >= 1,
        "records before the flip must still have been used"
    );
    assert_eq!(
        restored.loaded.server.block(),
        restored.replayed,
        "base_block is 0, so block == records replayed"
    );
    assert!(matches!(restored.scan_stop, Some(ScanStop::Invalid { .. })));

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// A journal whose header names a *different* base must be refused
/// entirely: replay falls back to exactly the plain base load (zero
/// records), never partially trusting bytes that belong to someone
/// else's history.
#[tokio::test]
async fn base_mismatch_falls_back_to_plain_load() {
    let base_path = tmp("mismatch-base.bin");
    let server = small_server();
    let plaintext_bits = server.params().plaintext_bits;
    let _report = state::save(&server, &codec(), true, &base_path, None).unwrap();
    let journal_path = journal_path_for(&base_path);

    // A journal bound to a wholly different digest/height.
    JournalWriter::create(
        &journal_path,
        0xDEAD_BEEF_0000_0001,
        999,
        plaintext_bits,
        None,
    )
    .unwrap();

    let restored = state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    )
    .unwrap();
    assert_eq!(restored.replayed, 0);
    assert_eq!(restored.tail_deltas.len(), 0);
    assert!(restored.adopt_at.is_none());
    assert!(
        restored.scan_stop.is_none(),
        "a mismatched journal must never even be consulted"
    );
    assert_eq!(restored.loaded.server.block(), 0);

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// A height gap must never be written in the first place — continuity is
/// enforced at `append` time, and nothing after the gap is ever
/// persisted, so a restore from that journal only ever sees the
/// contiguous prefix.
#[tokio::test]
async fn gap_is_refused_at_append_time_and_replay_stops_at_the_prefix() {
    let base_path = tmp("gap-base.bin");
    let server = small_server();
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();
    let node = NodeState::new(server, DeltaRing::new(64), true);
    let plaintext_bits = node.with_server(|s| s.params().plaintext_bits).await;
    let journal_path = journal_path_for(&base_path);

    let mut writer =
        JournalWriter::create(&journal_path, report.digest, 0, plaintext_bits, None).unwrap();
    let (d1, _) = node.apply_block(&update_for(1)).await.unwrap();
    let n1 = node.with_server(|s| s.num_items()).await;
    writer.append(&d1, n1).unwrap();

    // Skip block 2 entirely; attempt to jump straight to block 3's delta.
    let (_d2, _) = node.apply_block(&update_for(2)).await.unwrap();
    let (d3, _) = node.apply_block(&update_for(3)).await.unwrap();
    let n3 = node.with_server(|s| s.num_items()).await;
    match writer.append(&d3, n3) {
        Err(JournalError::Gap {
            expected: 2,
            found: 3,
        }) => {}
        other => panic!("expected append to refuse the gap, got {other:?}"),
    }
    drop(writer);

    let restored = state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    )
    .unwrap();
    assert_eq!(
        restored.replayed, 1,
        "only block 1 was ever actually written to disk"
    );
    assert_eq!(restored.loaded.server.block(), 1);
    assert!(
        matches!(restored.scan_stop, Some(ScanStop::Eof)),
        "a short-but-clean file, not a torn one"
    );

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// The mainnet-side plumbing for seeding the ring after a restore: a
/// small `ring_capacity` caps `tail_deltas` to the most recent entries,
/// oldest first — the shape `NodeState::seed_history` expects (that
/// method's own HTTP-level coverage lives in risepir-http's test suite;
/// this confirms the tail this crate hands it is correctly bounded and
/// ordered).
#[tokio::test]
async fn restore_caps_and_orders_the_tail_deltas() {
    let base_path = tmp("tail-base.bin");
    let server = small_server();
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();
    let node = NodeState::new(server, DeltaRing::new(64), true);
    let plaintext_bits = node.with_server(|s| s.params().plaintext_bits).await;
    let journal_path = journal_path_for(&base_path);

    let mut writer =
        JournalWriter::create(&journal_path, report.digest, 0, plaintext_bits, None).unwrap();
    for b in 1..=10u64 {
        let (delta, _) = node.apply_block(&update_for(b)).await.unwrap();
        let n_items = node.with_server(|s| s.num_items()).await;
        writer.append(&delta, n_items).unwrap();
    }
    drop(writer);

    let ring_capacity = 4;
    let restored = state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        ring_capacity,
        None,
    )
    .unwrap();
    assert_eq!(restored.replayed, 10);
    assert_eq!(restored.tail_deltas.len(), ring_capacity);
    let heights: Vec<u64> = restored.tail_deltas.iter().map(|d| d.block).collect();
    assert_eq!(
        heights,
        vec![7, 8, 9, 10],
        "tail must be the most recent ring_capacity blocks, oldest first"
    );

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// The apply-time failure class, end to end (ADR-0026 rule 3): a record
/// that passes **every** pre-apply check — real writer, valid framing and
/// checksum, contiguous height, decodable payload with `|Δ| < p` — but
/// whose delta drives a cell outside `[0, 2^plaintext_bits)` when applied
/// to *this* base must surface as [`RestoreError::ApplyFailure`], never
/// as a stop-and-use-the-prefix fallback: by the time the violation is
/// detectable the in-memory cells are torn mid-block, and the caller
/// (`mainnet.rs`) refuses to serve at all (`die()`). Distinct from every
/// pre-apply test above, which all *recover*; this one must *refuse*.
#[tokio::test]
async fn semantically_wrong_record_is_an_apply_failure_not_a_fallback() {
    let base_path = tmp("applyfail-base.bin");
    let server = small_server();
    let plaintext_bits = server.params().plaintext_bits;
    assert_eq!(
        server.cells()[0],
        0,
        "precondition: a fresh store's first cell is empty (zero)"
    );
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();
    let journal_path = journal_path_for(&base_path);

    // Largest negative delta the wire codec itself accepts (|Δ| < p):
    // applied to a zero cell it lands at -(p-1) < 0 — decode-clean,
    // apply-impossible against this base.
    let poison = -((1i64 << plaintext_bits) - 1);
    let mut writer =
        JournalWriter::create(&journal_path, report.digest, 0, plaintext_bits, None).unwrap();
    writer
        .append(
            &BlockDelta {
                block: 1,
                per_segment: vec![vec![(0, vec![(0, poison)])], vec![]],
            },
            1,
        )
        .unwrap();
    drop(writer);

    match state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    ) {
        Err(RestoreError::ApplyFailure(msg)) => {
            assert!(
                msg.contains("violates"),
                "the message must name the bound violation, got: {msg}"
            );
        }
        Err(other) => panic!("expected ApplyFailure, got a different error: {other}"),
        Ok(restored) => panic!(
            "a semantically wrong record must never load; got a server at block {}",
            restored.loaded.server.block()
        ),
    }

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// A record declaring `len = u32::MAX` must be a clean stop through the
/// full restore path, never an OOM or panic (the fuzz target exercises
/// this at the reader level directly across arbitrary bytes; this
/// confirms the integration path degrades the same way).
#[tokio::test]
async fn oversized_record_length_is_a_clean_stop_not_an_oom() {
    let base_path = tmp("oversize-base.bin");
    let server = small_server();
    let plaintext_bits = server.params().plaintext_bits;
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();
    let journal_path = journal_path_for(&base_path);

    JournalWriter::create(&journal_path, report.digest, 0, plaintext_bits, None).unwrap();
    let mut bytes = std::fs::read(&journal_path).unwrap();
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    std::fs::write(&journal_path, &bytes).unwrap();

    let restored = state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    )
    .unwrap();
    assert_eq!(restored.replayed, 0);
    assert!(matches!(restored.scan_stop, Some(ScanStop::Invalid { .. })));
    assert_eq!(restored.loaded.server.block(), 0);

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// The digest-matches-but-base-block-doesn't cross-check (review
/// follow-up to ADR-0026): unreachable today short of a writer bug —
/// digest and block always travel together in one `SaveReport` — but the
/// failure mode of that future bug would be replaying deltas onto a base
/// that already contains them (silent wrong balances), so the loader
/// refuses the journal loudly instead of trusting the pairing.
#[tokio::test]
async fn matching_digest_but_wrong_base_block_is_refused() {
    let base_path = tmp("wrongbase-base.bin");
    let server = small_server();
    let plaintext_bits = server.params().plaintext_bits;
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();
    let journal_path = journal_path_for(&base_path);

    // The REAL digest, the wrong height: only the new cross-check can
    // tell this journal apart from a healthy one.
    let mut writer =
        JournalWriter::create(&journal_path, report.digest, 5, plaintext_bits, None).unwrap();
    writer
        .append(
            &BlockDelta {
                block: 6,
                per_segment: vec![vec![(0, vec![(0, 1)])], vec![]],
            },
            1,
        )
        .unwrap();
    drop(writer);

    let restored = state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    )
    .unwrap();
    assert_eq!(
        restored.replayed, 0,
        "a wrong-base-block journal must not be replayed"
    );
    assert_eq!(
        restored.loaded.server.block(),
        0,
        "the base loads untouched"
    );
    assert!(
        restored.scan_stop.is_none(),
        "the journal must not even be consulted"
    );

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// A checksum-valid record whose cell offset walks past its row's end —
/// craftable only by a buggy writer, since the codec has no `row_width`
/// to check against — must fail the apply loudly, never silently edit a
/// *neighbouring row's* cell (a wrong-balance channel, not a crash).
#[tokio::test]
async fn row_straddling_offset_is_an_apply_failure() {
    let base_path = tmp("straddle-base.bin");
    let server = small_server();
    let params = server.params();
    let plaintext_bits = params.plaintext_bits;
    let row_width = params.bucket_size * params.cells_per_slot();
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();
    let journal_path = journal_path_for(&base_path);

    let mut writer =
        JournalWriter::create(&journal_path, report.digest, 0, plaintext_bits, None).unwrap();
    writer
        .append(
            &BlockDelta {
                block: 1,
                // Offset exactly == row_width: one past this row's last
                // cell, i.e. the *next row's first cell* — in bounds for
                // the segment slice, out of bounds for the row.
                per_segment: vec![vec![(0, vec![(row_width as u16, 1)])], vec![]],
            },
            1,
        )
        .unwrap();
    drop(writer);

    match state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    ) {
        Err(RestoreError::ApplyFailure(msg)) => {
            assert!(
                msg.contains("neighbouring row"),
                "the message must name the hazard, got: {msg}"
            );
        }
        Err(other) => panic!("expected ApplyFailure, got: {other}"),
        Ok(restored) => panic!(
            "a row-straddling record must never load; got a server at block {}",
            restored.loaded.server.block()
        ),
    }

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// Writes a one-record journal (block 1, `delta`) onto a fresh base and
/// returns `(base_path, journal_path)`.
fn base_with_one_record(name: &str, per_segment: Vec<SegmentRowDeltas>) -> (PathBuf, PathBuf) {
    let base_path = tmp(name);
    let server = small_server();
    let params = server.params();
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();
    let journal_path = journal_path_for(&base_path);
    let mut writer =
        JournalWriter::create(&journal_path, report.digest, 0, params.plaintext_bits, None)
            .unwrap();
    writer
        .append(
            &BlockDelta {
                block: 1,
                per_segment,
            },
            1,
        )
        .unwrap();
    drop(writer);
    (base_path, journal_path)
}

/// Fuzz finding (`journal_replay`, #78): a checksum-valid record carrying a
/// row index `>= segment_size` with **zero** cell edits was never
/// bounds-checked (the old bound came implicitly from `slice.get_mut(idx)`,
/// which an edit-free row never reaches), so it passed `apply_delta_in_place`
/// and then reached the pinned IKPIR `apply_patch_entry_level`, whose
/// `debug_assert!(row < n_rows)` panicked (and which in release builds would
/// have seeded `GET /delta` with an out-of-range row). It must be a clean
/// `ApplyFailure` instead, exactly like the row-with-edits case.
#[tokio::test]
async fn out_of_range_row_without_edits_is_an_apply_failure() {
    let seg = small_server().params().segment_size() as u32;
    let (base_path, journal_path) =
        base_with_one_record("emptyrow-oob-base.bin", vec![vec![(seg, vec![])], vec![]]);

    match state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    ) {
        Err(RestoreError::ApplyFailure(msg)) => {
            assert!(msg.contains("row"), "{msg}");
        }
        Err(other) => panic!("expected ApplyFailure, got: {other}"),
        Ok(restored) => panic!(
            "an out-of-range empty row must never load; got a server at block {}",
            restored.loaded.server.block()
        ),
    }

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// The same row index *with* edits was already rejected (implicitly); pin
/// that it still is, now through the explicit bound.
#[tokio::test]
async fn out_of_range_row_with_edits_is_an_apply_failure() {
    let seg = small_server().params().segment_size() as u32;
    let (base_path, journal_path) = base_with_one_record(
        "editrow-oob-base.bin",
        vec![vec![(seg, vec![(0, 1)])], vec![]],
    );

    match state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    ) {
        Err(RestoreError::ApplyFailure(msg)) => {
            assert!(msg.contains("row"), "{msg}");
        }
        Err(other) => panic!("expected ApplyFailure, got: {other}"),
        Ok(_) => panic!("an out-of-range row with edits must never load"),
    }

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// No false rejection: an *in-range* row with no edits (the last valid row
/// and the first) still replays cleanly and leaves the cells untouched.
#[tokio::test]
async fn in_range_row_without_edits_still_replays() {
    let seg = small_server().params().segment_size() as u32;
    let (base_path, journal_path) = base_with_one_record(
        "emptyrow-ok-base.bin",
        vec![vec![(0, vec![]), (seg - 1, vec![])], vec![]],
    );

    let restored = state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    )
    .unwrap();
    assert_eq!(restored.replayed, 1);
    assert_eq!(restored.loaded.server.block(), 1);
    assert!(restored.loaded.server.cells().iter().all(|&c| c == 0));

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// A record's `num_items_after` is covered only by the unkeyed record
/// checksum, so it is as attacker-chosen as the rest of the file: one above
/// the base's slot count (here 128 buckets x 4 slots) is an apply failure,
/// never an item count the store could not hold.
#[tokio::test]
async fn num_items_after_above_capacity_is_an_apply_failure() {
    let base_path = tmp("numitems-base.bin");
    let server = small_server();
    let plaintext_bits = server.params().plaintext_bits;
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();
    let journal_path = journal_path_for(&base_path);

    let mut writer =
        JournalWriter::create(&journal_path, report.digest, 0, plaintext_bits, None).unwrap();
    writer
        .append(
            &BlockDelta {
                block: 1,
                per_segment: vec![vec![(0, vec![(0, 1)])], vec![]],
            },
            128 * 4 + 1,
        )
        .unwrap();
    drop(writer);

    match state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    ) {
        Err(RestoreError::ApplyFailure(msg)) => {
            assert!(msg.contains("slots"), "{msg}");
        }
        Err(other) => panic!("expected ApplyFailure, got: {other}"),
        Ok(_) => panic!("a record claiming more items than slots must not load"),
    }

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}

/// A header at `base_block = u64::MAX` (valid, unkeyed checksum; the real
/// base digest) is a journal that cannot be read: the restore path ignores
/// it and loads the base alone, instead of overflowing.
#[tokio::test]
async fn journal_header_at_u64_max_base_block_is_ignored() {
    let base_path = tmp("maxbase-base.bin");
    let server = small_server();
    let report = state::save(&server, &codec(), true, &base_path, None).unwrap();
    let journal_path = journal_path_for(&base_path);

    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"RPJL1");
    bytes.extend_from_slice(&report.digest.to_le_bytes());
    bytes.extend_from_slice(&u64::MAX.to_le_bytes());
    let mut hasher = xxhash_rust::xxh3::Xxh3::new();
    hasher.update(&bytes);
    bytes.extend_from_slice(&hasher.digest().to_le_bytes());
    std::fs::write(&journal_path, &bytes).unwrap();

    let restored = state::load_with_journal_restore(
        &base_path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        64,
        None,
    )
    .unwrap();
    assert_eq!(restored.replayed, 0);
    assert!(
        restored.adopt_at.is_none(),
        "the journal must not be adopted"
    );
    assert_eq!(restored.loaded.server.block(), 0);

    std::fs::remove_file(&base_path).unwrap();
    std::fs::remove_file(&journal_path).unwrap();
}
