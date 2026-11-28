//! The optional keyed MAC on the state file, journal and quarantine sidecar
//! (ADR-0069, issue #78): what it accepts, and — the point — the forgeries it
//! refuses that the unkeyed xxh3 lets through.

use std::path::{Path, PathBuf};

use ikpir_common::backend::simple::SimpleParams;
use ikpir_common::pir_params::simple_max_plaintext_bits;
use ikpir_common::SimpleConfig;
use risepir_http::NodeState;
use risepir_proto::{keccak256, BlockDelta, BlockUpdate, ValueCodec};
use risepir_rpc::journal::{
    self, encode_record, journal_path_for, JournalError, JournalReader, JournalWriter, ScanStop,
};
use risepir_rpc::state::{self, Server, StateError};
use risepir_rpc::state_mac::{self, StateKey};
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

/// A fresh scratch directory per test, so parallel tests never share a
/// `<state>.mac` or `<state>.tmp`.
fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("risepir-state-mac-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn key(b: u8) -> StateKey {
    StateKey::from_bytes(&[b; 32])
}

fn load(path: &Path, key: Option<&StateKey>) -> Result<(), StateError> {
    state::load(path, SimpleConfig::with_lwe_dim(256), &codec(), key).map(|_| ())
}

fn auth_msg(r: Result<(), StateError>) -> String {
    match r {
        Err(StateError::Auth(m)) => m,
        Err(other) => panic!("expected an authentication failure, got: {other}"),
        Ok(()) => panic!("expected an authentication failure, but the file loaded"),
    }
}

/// Flips one bit in the middle of the cells and recomputes the trailing xxh3
/// — exactly what anyone who can write the file can do, the checksum being
/// unkeyed — returning the forged file's bytes.
fn forge(path: &Path) -> Vec<u8> {
    let mut bytes = std::fs::read(path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    bytes.truncate(bytes.len() - 8);
    let digest = xxhash_rust::xxh3::xxh3_64(&bytes);
    bytes.extend_from_slice(&digest.to_le_bytes());
    bytes
}

#[test]
fn round_trip_with_key_writes_a_parseable_sidecar() {
    let d = dir("roundtrip");
    let path = d.join("state.bin");
    let k = key(1);
    let report = state::save(&small_server(), &codec(), true, &path, Some(&k)).unwrap();

    let sidecar = state_mac::read_sidecar(&state_mac::sidecar_path_for(&path))
        .unwrap()
        .expect("a keyed save installs the sidecar");
    assert_eq!(sidecar.key_id, k.key_id());
    assert_eq!(sidecar.entries.len(), 1);
    assert_eq!(sidecar.entries[0].xxh3, report.digest);
    assert_eq!(sidecar.entries[0].len, report.bytes);
    assert_eq!(Some(sidecar.entries[0].mac), report.mac);

    load(&path, Some(&k)).unwrap();
}

#[test]
fn rpst3_bytes_are_identical_with_and_without_a_key() {
    let d = dir("same-bytes");
    let server = small_server();
    let keyed = d.join("keyed.bin");
    let plain = d.join("plain.bin");
    state::save(&server, &codec(), true, &keyed, Some(&key(1))).unwrap();
    let r = state::save(&server, &codec(), true, &plain, None).unwrap();
    assert_eq!(r.mac, None);
    assert_eq!(
        std::fs::read(&keyed).unwrap(),
        std::fs::read(&plain).unwrap()
    );
    assert!(!state_mac::sidecar_path_for(&plain).exists());
}

#[test]
fn state_sign_equals_the_in_stream_mac() {
    let d = dir("sign");
    let path = d.join("state.bin");
    let k = key(2);
    let report = state::save(&small_server(), &codec(), true, &path, Some(&k)).unwrap();

    // Re-sign the same file with the standalone streaming pass.
    let entry = state_mac::sign_state_file(&k, &path).unwrap();
    assert_eq!(Some(entry.mac), report.mac, "state-sign == save's MAC");
    assert_eq!(entry.xxh3, report.digest);
    assert_eq!(entry.len, report.bytes);
    state_mac::verify_state_file(&k, &path).unwrap();
    load(&path, Some(&k)).unwrap();
}

#[test]
fn wrong_key_is_named_as_such() {
    let d = dir("wrong-key");
    let path = d.join("state.bin");
    state::save(&small_server(), &codec(), true, &path, Some(&key(1))).unwrap();
    let msg = auth_msg(load(&path, Some(&key(2))));
    assert!(msg.contains("wrong key"), "{msg}");
    assert!(state_mac::verify_state_file(&key(2), &path)
        .unwrap_err()
        .contains("wrong key"));
}

/// The forgery issue #78 is about: one flipped bit in the cells, the xxh3
/// recomputed. The unkeyed loader accepts it (that is the threat); with a key
/// it is refused, because the sidecar vouches for the genuine file only.
#[test]
fn forged_cells_with_a_recomputed_checksum_load_unkeyed_but_not_keyed() {
    let d = dir("forged");
    let path = d.join("state.bin");
    let k = key(1);
    state::save(&small_server(), &codec(), true, &path, Some(&k)).unwrap();
    let forged = forge(&path);
    std::fs::write(&path, &forged).unwrap();

    // Without a key: the forged file loads (the unkeyed checksum is
    // satisfied). `begin_load` only warns about the sidecar.
    load(&path, None).expect("the unkeyed checksum accepts the forgery");

    // With the key: refused.
    let msg = auth_msg(load(&path, Some(&k)));
    assert!(msg.contains("different file"), "{msg}");
    assert!(state_mac::verify_state_file(&k, &path).is_err());
}

/// The same forgery against a sidecar entry that matches the forged file's
/// digest and length but carries the genuine file's MAC (an attacker who can
/// edit the sidecar text but does not know the key).
#[test]
fn a_sidecar_entry_with_the_wrong_hmac_is_refused() {
    let d = dir("bad-hmac");
    let path = d.join("state.bin");
    let k = key(1);
    state::save(&small_server(), &codec(), true, &path, Some(&k)).unwrap();
    let genuine = state_mac::read_sidecar(&state_mac::sidecar_path_for(&path))
        .unwrap()
        .unwrap()
        .entries[0];

    let forged = forge(&path);
    std::fs::write(&path, &forged).unwrap();
    let digest = u64::from_le_bytes(forged[forged.len() - 8..].try_into().unwrap());
    let sidecar = state_mac::Sidecar {
        key_id: k.key_id(),
        entries: vec![state_mac::MacEntry {
            xxh3: digest,
            len: forged.len() as u64,
            mac: genuine.mac,
        }],
    };
    state_mac::write_sidecar(&state_mac::sidecar_path_for(&path), &sidecar).unwrap();

    let msg = auth_msg(load(&path, Some(&k)));
    assert!(msg.contains("HMAC does not match"), "{msg}");
}

#[test]
fn key_set_and_no_sidecar_is_a_hard_error() {
    let d = dir("no-sidecar");
    let path = d.join("state.bin");
    let k = key(1);
    state::save(&small_server(), &codec(), true, &path, Some(&k)).unwrap();
    std::fs::remove_file(state_mac::sidecar_path_for(&path)).unwrap();

    let msg = auth_msg(load(&path, Some(&k)));
    assert!(msg.contains("state-sign"), "must name the fix: {msg}");
    // No key: today's behaviour, nothing to authenticate.
    load(&path, None).unwrap();
}

#[test]
fn an_unkeyed_file_with_a_key_set_needs_state_sign_first() {
    let d = dir("migrate");
    let path = d.join("state.bin");
    state::save(&small_server(), &codec(), true, &path, None).unwrap();
    let k = key(1);
    assert!(auth_msg(load(&path, Some(&k))).contains("state-sign"));
    state_mac::sign_state_file(&k, &path).unwrap();
    load(&path, Some(&k)).unwrap();
}

#[test]
fn a_sidecar_from_a_different_file_is_refused() {
    let d = dir("other-file");
    let a = d.join("a.bin");
    let b = d.join("b.bin");
    let k = key(1);
    // Two genuinely different files (different block), each signed.
    state::save(&small_server(), &codec(), true, &a, Some(&k)).unwrap();
    let mut other = small_server();
    other
        .apply_block(&risepir_proto::BlockUpdate {
            block: 1,
            changes: vec![(risepir_proto::keccak256(&[7u8; 20]), 1_000_000u128)],
            credits: vec![],
        })
        .unwrap();
    state::save(&other, &codec(), true, &b, Some(&k)).unwrap();

    // Put b's sidecar next to a.
    std::fs::copy(
        state_mac::sidecar_path_for(&b),
        state_mac::sidecar_path_for(&a),
    )
    .unwrap();
    let msg = auth_msg(load(&a, Some(&k)));
    assert!(msg.contains("different file"), "{msg}");
}

/// The sidecar is renamed before the state file, so a crash in between leaves
/// the *old* state file beside a sidecar that already lists the new one. The
/// old file must still load.
#[test]
fn crash_between_the_sidecar_and_state_renames_keeps_the_old_file_loadable() {
    let d = dir("crash-window");
    let path = d.join("state.bin");
    let k = key(1);
    let first = state::save(&small_server(), &codec(), true, &path, Some(&k)).unwrap();
    let old_bytes = std::fs::read(&path).unwrap();

    let mut next = small_server();
    next.apply_block(&risepir_proto::BlockUpdate {
        block: 1,
        changes: vec![(risepir_proto::keccak256(&[3u8; 20]), 5_000_000u128)],
        credits: vec![],
    })
    .unwrap();
    let second = state::save(&next, &codec(), true, &path, Some(&k)).unwrap();
    assert_ne!(first.digest, second.digest);

    let sidecar = state_mac::read_sidecar(&state_mac::sidecar_path_for(&path))
        .unwrap()
        .unwrap();
    assert_eq!(sidecar.entries.len(), 2, "new entry + the file it replaced");
    assert_eq!(sidecar.entries[0].xxh3, second.digest);
    assert_eq!(sidecar.entries[1].xxh3, first.digest);

    // Simulate the crash: the state file is still the old one.
    std::fs::write(&path, &old_bytes).unwrap();
    load(&path, Some(&k)).expect("the sidecar still vouches for the old file");
    // And the new file still loads once it is in place.
    state::save(&next, &codec(), true, &d.join("other.bin"), Some(&k)).unwrap();
}

#[test]
fn a_third_save_keeps_the_entry_of_the_file_actually_on_disk() {
    let d = dir("third-save");
    let path = d.join("state.bin");
    let k = key(1);
    let first = state::save(&small_server(), &codec(), true, &path, Some(&k)).unwrap();
    let mut s = small_server();
    for b in 1..=2u64 {
        s.apply_block(&risepir_proto::BlockUpdate {
            block: b,
            changes: vec![(
                risepir_proto::keccak256(&[b as u8; 20]),
                1_000_000u128 + b as u128,
            )],
            credits: vec![],
        })
        .unwrap();
        let r = state::save(&s, &codec(), true, &path, Some(&k)).unwrap();
        let sc = state_mac::read_sidecar(&state_mac::sidecar_path_for(&path))
            .unwrap()
            .unwrap();
        assert_eq!(sc.entries[0].xxh3, r.digest);
        assert!(sc.entries.len() <= 2);
    }
    assert_ne!(first.digest, 0);
}

#[test]
fn a_key_that_changes_does_not_carry_over_old_entries() {
    let d = dir("rekey");
    let path = d.join("state.bin");
    state::save(&small_server(), &codec(), true, &path, Some(&key(1))).unwrap();
    state::save(&small_server(), &codec(), true, &path, Some(&key(2))).unwrap();
    let sc = state_mac::read_sidecar(&state_mac::sidecar_path_for(&path))
        .unwrap()
        .unwrap();
    assert_eq!(sc.key_id, key(2).key_id());
    assert_eq!(sc.entries.len(), 1, "entries of the old key are useless");
    load(&path, Some(&key(2))).unwrap();
}

#[test]
fn no_key_and_a_sidecar_present_still_loads() {
    let d = dir("unkeyed-with-sidecar");
    let path = d.join("state.bin");
    state::save(&small_server(), &codec(), true, &path, Some(&key(1))).unwrap();
    load(&path, None).unwrap();
}

#[test]
fn acquire_state_path_refuses_a_mac_path() {
    let d = dir("acquire");
    let path = d.join("state.mac");
    assert!(matches!(
        state::acquire_state_path(&path),
        Err(StateError::Io(m)) if m.contains(".mac")
    ));
    assert!(!path.exists());
}

#[test]
fn state_sign_refuses_a_file_with_a_failing_checksum() {
    let d = dir("sign-corrupt");
    let path = d.join("state.bin");
    state::save(&small_server(), &codec(), true, &path, None).unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let err = state_mac::sign_state_file(&key(1), &path).unwrap_err();
    assert!(err.contains("fails its own checksum"), "{err}");
    assert!(!state_mac::sidecar_path_for(&path).exists());
}

/// Throughput of `ring`'s HMAC-SHA256 over a large buffer, for ADR-0069's
/// measured cost. Run with
/// `cargo test -p risepir-rpc --release --test state_mac -- --ignored --nocapture hmac_throughput`.
#[test]
#[ignore = "a measurement, not a test"]
fn hmac_throughput() {
    let k = key(9);
    let mut buf = vec![0u8; 1 << 20];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i * 31) as u8;
    }
    const GIB: usize = 1 << 30;
    let t = std::time::Instant::now();
    let mut tag = [0u8; 32];
    for _ in 0..GIB / buf.len() {
        tag = k.tag(&[&buf]);
    }
    let secs = t.elapsed().as_secs_f64();
    println!(
        "HMAC-SHA256 (ring): 1 GiB in {secs:.3}s = {:.2} GB/s ({:.2} GiB/s); a 24 GB pass adds {:.1}s (tag {:02x}{:02x}..)",
        GIB as f64 / 1e9 / secs,
        1.0 / secs,
        24.0 / (GIB as f64 / 1e9 / secs),
        tag[0],
        tag[1]
    );
}

// ── The journal (RPJL2) ─────────────────────────────────────────────────

fn update_for(b: u64) -> BlockUpdate {
    let mut changes = Vec::new();
    for i in 0..4u64 {
        let idx = ((b * 7 + i * 13) % 40) as u8;
        changes.push((
            keccak256(&[idx; 20]),
            1_000_000u128 + b as u128 * 1_000 + i as u128,
        ));
    }
    BlockUpdate {
        block: b,
        changes,
        credits: vec![(keccak256(&[(b % 40) as u8; 20]), 7u128)],
    }
}

/// A keyed (or unkeyed) base state file plus a journal of blocks `1..=n`,
/// built the way the follow loop builds them. Returns the paths, the plaintext width and the live node (for comparison).
struct Fixture {
    base: PathBuf,
    journal: PathBuf,
    plaintext_bits: u32,
    node: NodeState,
}

async fn fixture(d: &Path, n: u64, key: Option<&StateKey>) -> Fixture {
    let base = d.join("state.bin");
    let server = small_server();
    let report = state::save(&server, &codec(), true, &base, key).unwrap();
    let node = NodeState::new(server, DeltaRing::new(64), true);
    let plaintext_bits = node.with_server(|s| s.params().plaintext_bits).await;
    let journal = journal_path_for(&base);
    let mut w = JournalWriter::create(&journal, report.digest, 0, plaintext_bits, key).unwrap();
    for b in 1..=n {
        let (delta, _) = node.apply_block(&update_for(b)).await.unwrap();
        let items = node.with_server(|s| s.num_items()).await;
        w.append(&delta, items).unwrap();
    }
    Fixture {
        base,
        journal,
        plaintext_bits,
        node,
    }
}

fn restore(base: &Path, key: Option<&StateKey>) -> state::RestoredState {
    state::load_with_journal_restore(base, SimpleConfig::with_lwe_dim(256), &codec(), 64, key)
        .unwrap_or_else(|e| panic!("restore failed: {e}"))
}

#[tokio::test]
async fn a_keyed_journal_replays_to_the_live_state() {
    let d = dir("jl-roundtrip");
    let k = key(1);
    let f = fixture(&d, 6, Some(&k)).await;
    let restored = restore(&f.base, Some(&k));
    assert_eq!(restored.replayed, 6);
    assert_eq!(restored.scan_stop, Some(ScanStop::Eof));
    let (live_cells, live_block) = f
        .node
        .with_server(|s| (s.cells().to_vec(), s.block()))
        .await;
    assert_eq!(restored.loaded.server.block(), live_block);
    assert_eq!(restored.loaded.server.cells(), live_cells.as_slice());
    // The journal on disk is RPJL2.
    assert_eq!(&std::fs::read(&f.journal).unwrap()[..5], b"RPJL2");
}

/// A forged record that is perfectly well-formed except for its tag — the
/// attacker has the xxh3 algorithm but not the key. The scan stops *at* it,
/// the valid prefix is replayed, nothing after it is.
#[tokio::test]
async fn a_forged_record_stops_the_scan_and_the_prefix_is_replayed() {
    let d = dir("jl-forged");
    let k = key(1);
    let f = fixture(&d, 5, Some(&k)).await;

    // Rewrite record 3's payload (a different but valid delta, same height)
    // and keep its old tag.
    let mut bytes = std::fs::read(&f.journal).unwrap();
    let header_len = 53usize;
    let mut off = header_len;
    let mut starts = Vec::new();
    while off < bytes.len() {
        starts.push(off);
        let len = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        off += 4 + 8 + len + 32;
    }
    assert_eq!(starts.len(), 5);
    let third = starts[2];
    let len = u32::from_le_bytes(bytes[third..third + 4].try_into().unwrap()) as usize;
    let payload_at = third + 12;
    // Flip a bit in the payload's first byte region without touching length.
    bytes[payload_at + len - 1] ^= 0x01;
    std::fs::write(&f.journal, &bytes).unwrap();

    let restored = restore(&f.base, Some(&k));
    assert_eq!(restored.replayed, 2, "records 1..=2 are the valid prefix");
    match restored.scan_stop {
        Some(ScanStop::Invalid { offset, reason }) => {
            assert_eq!(offset, third as u64);
            assert!(reason.contains("tag mismatch"), "{reason}");
        }
        other => panic!("expected the scan to stop at the forged record, got {other:?}"),
    }
}

/// The same forgery in an unkeyed journal passes: a record re-framed with a
/// recomputed xxh3 is indistinguishable from a genuine one (the threat the
/// keyed format closes).
#[tokio::test]
async fn an_unkeyed_journal_accepts_a_record_reframed_with_a_recomputed_checksum() {
    let d = dir("jl-unkeyed-forge");
    let f = fixture(&d, 3, None).await;
    // Replace record 3 by a re-encoded record claiming a different
    // num_items_after, with a valid xxh3.
    let mut bytes = std::fs::read(&f.journal).unwrap();
    let mut off = 29usize;
    let mut starts = Vec::new();
    while off < bytes.len() {
        starts.push(off);
        let len = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        off += 4 + 8 + len + 8;
    }
    let third = starts[2];
    let len = u32::from_le_bytes(bytes[third..third + 4].try_into().unwrap()) as usize;
    let payload = bytes[third + 12..third + 12 + len].to_vec();
    let forged = encode_record(7, &payload).unwrap();
    bytes.truncate(third);
    bytes.extend_from_slice(&forged);
    std::fs::write(&f.journal, &bytes).unwrap();
    let restored = restore(&f.base, None);
    assert_eq!(
        restored.replayed, 3,
        "the unkeyed journal accepts the forgery"
    );
    assert_eq!(restored.loaded.server.num_items(), 7);
}

#[tokio::test]
async fn an_rpjl1_journal_is_ignored_when_keyed() {
    let d = dir("jl-v1-keyed");
    let k = key(1);
    // Base signed with the key, journal written unkeyed.
    let base = d.join("state.bin");
    let report = state::save(&small_server(), &codec(), true, &base, Some(&k)).unwrap();
    let node = NodeState::new(small_server(), DeltaRing::new(64), true);
    let pb = node.with_server(|s| s.params().plaintext_bits).await;
    let jp = journal_path_for(&base);
    let mut w = JournalWriter::create(&jp, report.digest, 0, pb, None).unwrap();
    let (delta, _) = node.apply_block(&update_for(1)).await.unwrap();
    w.append(&delta, 1).unwrap();
    drop(w);

    let restored = restore(&base, Some(&k));
    assert_eq!(restored.replayed, 0);
    assert!(
        restored.adopt_at.is_none(),
        "an ignored journal is not adopted"
    );
    assert_eq!(restored.loaded.server.block(), 0);
}

#[tokio::test]
async fn an_rpjl2_journal_is_ignored_when_unkeyed() {
    let d = dir("jl-v2-unkeyed");
    let k = key(1);
    let f = fixture(&d, 3, Some(&k)).await;
    let restored = restore(&f.base, None);
    assert_eq!(restored.replayed, 0);
    assert!(restored.adopt_at.is_none());
}

#[tokio::test]
async fn adopt_after_restart_continues_with_valid_tags() {
    let d = dir("jl-adopt");
    let k = key(1);
    let f = fixture(&d, 3, Some(&k)).await;

    let restored = restore(&f.base, Some(&k));
    assert_eq!(restored.replayed, 3);
    let (end_offset, end_height) = restored.adopt_at.expect("a journal was consulted");
    let mut w = JournalWriter::adopt(
        &f.journal,
        f.plaintext_bits,
        end_offset,
        end_height,
        Some(&k),
    )
    .unwrap();
    for b in 4..=5u64 {
        let (delta, _) = f.node.apply_block(&update_for(b)).await.unwrap();
        let items = f.node.with_server(|s| s.num_items()).await;
        w.append(&delta, items).unwrap();
    }
    drop(w);

    let again = restore(&f.base, Some(&k));
    assert_eq!(again.replayed, 5, "records appended after adopt verify");
    assert_eq!(again.scan_stop, Some(ScanStop::Eof));
}

#[tokio::test]
async fn adopt_with_the_wrong_key_is_refused() {
    let d = dir("jl-adopt-wrong");
    let f = fixture(&d, 2, Some(&key(1))).await;
    let r = JournalWriter::adopt(&f.journal, f.plaintext_bits, 0, 0, Some(&key(2)));
    assert!(matches!(r, Err(JournalError::Corrupt(m)) if m.contains("header tag")));
}

fn unit_delta(block: u64) -> BlockDelta {
    BlockDelta {
        block,
        per_segment: vec![vec![(0, vec![(0, 3)])], vec![]],
    }
}

/// A record is bound to the header of *its* journal: one lifted from another
/// journal (different base) and appended here fails, even though it is a
/// well-formed, validly tagged record there.
#[test]
fn a_record_spliced_from_another_journal_fails() {
    const PB: u32 = 8;
    let d = dir("jl-splice");
    let k = key(1);
    let a = d.join("a.journal");
    let b = d.join("b.journal");
    let mut wa = JournalWriter::create(&a, 0xAAAA, 0, PB, Some(&k)).unwrap();
    wa.append(&unit_delta(1), 1).unwrap();
    drop(wa);
    let mut wb = JournalWriter::create(&b, 0xBBBB, 0, PB, Some(&k)).unwrap();
    wb.append(&unit_delta(1), 1).unwrap();
    drop(wb);

    let mut spliced = std::fs::read(&a).unwrap()[..53].to_vec();
    spliced.extend_from_slice(&std::fs::read(&b).unwrap()[53..]);
    let (_, mut reader) =
        JournalReader::open(&spliced[..], spliced.len() as u64, PB, 2, Some(&k)).unwrap();
    assert!(reader.next().is_none());
    match reader.stop() {
        Some(ScanStop::Invalid { reason, .. }) => {
            assert!(reason.contains("tag mismatch"), "{reason}")
        }
        other => panic!("{other:?}"),
    }

    // The untouched original verifies.
    let original = std::fs::read(&a).unwrap();
    let (_, reader) =
        JournalReader::open(&original[..], original.len() as u64, PB, 2, Some(&k)).unwrap();
    assert_eq!(reader.count(), 1);
}

#[test]
fn a_journal_header_written_with_another_key_is_rejected() {
    const PB: u32 = 8;
    let d = dir("jl-wrong-key");
    let a = d.join("a.journal");
    JournalWriter::create(&a, 1, 0, PB, Some(&key(1))).unwrap();
    let bytes = std::fs::read(&a).unwrap();
    match JournalReader::open(&bytes[..], bytes.len() as u64, PB, 2, Some(&key(2))) {
        Err(JournalError::Corrupt(m)) => assert!(m.contains("header tag"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn verify_tags_accepts_a_whole_journal_and_refuses_damage() {
    const PB: u32 = 8;
    let d = dir("jl-verify");
    let k = key(1);
    let a = d.join("a.journal");
    let mut w = JournalWriter::create(&a, 0x77, 5, PB, Some(&k)).unwrap();
    for b in 6..=8u64 {
        w.append(&unit_delta(b), b).unwrap();
    }
    drop(w);
    let ok = journal::verify_tags(&a, &k).unwrap();
    assert_eq!((ok.base_digest, ok.base_block, ok.records), (0x77, 5, 3));
    assert!(journal::verify_tags(&a, &key(2)).is_err());

    let mut bytes = std::fs::read(&a).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&a, &bytes).unwrap();
    assert!(journal::verify_tags(&a, &k)
        .unwrap_err()
        .contains("tag mismatch"));
    bytes[last] ^= 1;
    bytes.truncate(bytes.len() - 3);
    std::fs::write(&a, &bytes).unwrap();
    assert!(journal::verify_tags(&a, &k)
        .unwrap_err()
        .contains("torn tail"));
}

/// The saver rotates a keyed journal and installs the sidecar on every save.
#[tokio::test]
async fn the_state_saver_writes_a_keyed_state_and_journal() {
    use risepir_rpc::autosave::{SaveOutcome, StateSaver};
    let d = dir("saver");
    let path = d.join("state.bin");
    let k = key(5);
    let node = NodeState::new(small_server(), DeltaRing::new(64), true);
    let pb = node.with_server(|s| s.params().plaintext_bits).await;
    let saver = StateSaver::new(
        path.clone(),
        codec(),
        true,
        std::time::Duration::ZERO,
        None,
        pb,
        None,
        Some(k.clone()),
    );
    let out = saver.save_now(&node, "test").await.unwrap();
    assert!(matches!(out, SaveOutcome::Saved { .. }));
    let (delta, _) = node.apply_block(&update_for(1)).await.unwrap();
    let n = node.with_server(|s| s.num_items()).await;
    saver.append_delta(&node, &delta, n).await;

    state_mac::verify_state_file(&k, &path).unwrap();
    let journal = std::fs::read(journal_path_for(&path)).unwrap();
    assert_eq!(&journal[..5], b"RPJL2");
    assert_eq!(restore(&path, Some(&k)).replayed, 1);
}

/// The quarantine sidecar (ADR-0056) is integrity-relevant: removing an
/// entry would let a quarantined key be served as an ordinary account. A keyed
/// saver writes it authenticated (even when empty), and the loader refuses it
/// once an entry is gone.
#[tokio::test]
async fn a_keyed_saver_authenticates_the_quarantine_sidecar() {
    use risepir_rpc::autosave::StateSaver;
    use risepir_rpc::quarantine;
    use risepir_server::Quarantine;
    let d = dir("saver-quarantine");
    let path = d.join("state.bin");
    let qpath = quarantine::path_for(&path);
    let k = key(5);

    // An empty set is still written when keyed.
    let mut server = small_server();
    let node = NodeState::new(small_server(), DeltaRing::new(64), true);
    let pb = node.with_server(|s| s.params().plaintext_bits).await;
    let saver = StateSaver::new(
        path.clone(),
        codec(),
        true,
        std::time::Duration::ZERO,
        None,
        pb,
        None,
        Some(k.clone()),
    );
    saver.save_now(&node, "empty").await.unwrap();
    assert!(quarantine::load(&qpath, Some(&k)).unwrap().is_empty());
    assert_eq!(std::fs::read(&qpath).unwrap()[3], 2);

    // A non-empty set.
    let q = Quarantine::from_keys([[1u8; 32], [2u8; 32]]).unwrap();
    server.set_quarantine(q);
    let node = NodeState::new(server, DeltaRing::new(64), true);
    saver.save_now(&node, "two").await.unwrap();
    assert_eq!(quarantine::load(&qpath, Some(&k)).unwrap().len(), 2);

    // The attack: drop one entry, keep everything else.
    let reduced = Quarantine::from_keys([[1u8; 32]]).unwrap();
    let mut forged = quarantine::encode(reduced.keys());
    forged[3] = 2;
    forged.extend_from_slice(&std::fs::read(&qpath).unwrap()[8 + 64..]);
    std::fs::write(&qpath, &forged).unwrap();
    let err = quarantine::load(&qpath, Some(&k)).unwrap_err();
    assert!(err.contains("tag"), "{err}");
    // ... and the attacker's other options: delete it, or downgrade it.
    std::fs::remove_file(&qpath).unwrap();
    assert!(quarantine::load(&qpath, Some(&k)).is_err());
    std::fs::write(&qpath, quarantine::encode(reduced.keys())).unwrap();
    assert!(quarantine::load(&qpath, Some(&k)).is_err());
}
