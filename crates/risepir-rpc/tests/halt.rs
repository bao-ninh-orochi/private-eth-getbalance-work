//! The persisted integrity-halt marker (ADR-0054, `crate::halt`): its file
//! format, the startup decision (refuse / clear-stale / proceed — decided
//! by a pure function so the exit-78 policy is testable without exiting),
//! and the guarantee that a marker write failure still leaves the in-memory
//! halt standing.

use std::path::PathBuf;
use std::sync::Arc;

use ikpir_common::backend::simple::SimpleParams;
use ikpir_common::pir_params::simple_max_plaintext_bits;
use ikpir_common::SimpleConfig;
use risepir_http::{HaltKind, NodeState};
use risepir_proto::ValueCodec;
use risepir_rpc::halt::{
    check_startup, marker_path_for, persist_halt, read_marker, write_marker, HaltMarker,
    StartupCheck, EXIT_HALTED, MARKER_VERSION,
};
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

/// A fresh, empty scratch directory per test.
fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("risepir-halt-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn marker() -> HaltMarker {
    HaltMarker {
        version: MARKER_VERSION,
        kind: "reconcile".to_string(),
        reason: "reconcile MISMATCH at block 7".to_string(),
        block: 7,
        unix: 1_700_000_000,
    }
}

#[test]
fn marker_path_is_a_sibling_distinct_from_the_other_sidecars() {
    let state = PathBuf::from("/var/lib/risepir/state.bin");
    let m = marker_path_for(&state);
    assert_eq!(m, PathBuf::from("/var/lib/risepir/state.halted"));
    for other in ["journal", "tmp", "lock", "audit"] {
        assert_ne!(m, state.with_extension(other));
    }
}

/// `.halted` is reserved like the other sibling suffixes: a `--state` path
/// ending in it would have its marker overwrite the state file.
#[test]
fn a_state_path_ending_in_halted_is_refused() {
    let dir = scratch("reserved");
    let path = dir.join("oops.halted");
    assert!(state::acquire_state_path(&path).is_err());
    assert!(!path.exists());
}

#[test]
fn marker_round_trips_and_leaves_no_tmp_behind() {
    let dir = scratch("roundtrip");
    let path = dir.join("state.halted");
    write_marker(&path, &marker()).unwrap();
    assert_eq!(read_marker(&path).unwrap(), marker());

    // One JSON object with exactly the documented fields.
    let text = std::fs::read_to_string(&path).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["block", "kind", "reason", "unix", "version"]);

    // Atomic write: staged through `<marker>.tmp`, renamed away — and not
    // through `<state>.tmp`, which is the state file's own staging name.
    assert!(!dir.join("state.halted.tmp").exists());
    assert!(!dir.join("state.tmp").exists());

    // Overwriting is fine (an idempotent re-persist).
    let mut other = marker();
    other.block = 8;
    write_marker(&path, &other).unwrap();
    assert_eq!(read_marker(&path).unwrap().block, 8);
}

#[test]
fn read_marker_rejects_garbage() {
    let dir = scratch("garbage");
    let path = dir.join("state.halted");
    std::fs::write(&path, b"not json").unwrap();
    assert!(read_marker(&path).is_err());
    assert!(read_marker(&dir.join("missing.halted")).is_err());
}

/// A marker beside an existing state file refuses the start, and the message
/// carries the marker's content and the recovery steps.
#[test]
fn startup_refuses_on_marker_with_state() {
    let dir = scratch("refuse");
    let state_path = dir.join("state.bin");
    std::fs::write(&state_path, b"a state file").unwrap();
    write_marker(&marker_path_for(&state_path), &marker()).unwrap();

    match check_startup(&state_path) {
        StartupCheck::Refuse(msg) => {
            assert!(msg.contains("refusing to start"), "{msg}");
            assert!(msg.contains("kind=reconcile"), "{msg}");
            assert!(msg.contains("block=7"), "{msg}");
            assert!(msg.contains("reconcile MISMATCH at block 7"), "{msg}");
            assert!(msg.contains("delete"), "{msg}");
            assert!(msg.contains(&EXIT_HALTED.to_string()), "{msg}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(EXIT_HALTED, 78);
    // Deciding must not have touched either file.
    assert!(state_path.exists());
    assert!(marker_path_for(&state_path).exists());
}

/// An unreadable marker still refuses: not being able to read it is not
/// evidence the halt was resolved.
#[test]
fn startup_refuses_on_a_corrupt_marker_with_state() {
    let dir = scratch("corrupt");
    let state_path = dir.join("state.bin");
    std::fs::write(&state_path, b"a state file").unwrap();
    std::fs::write(marker_path_for(&state_path), b"\xff\xfe garbage").unwrap();
    match check_startup(&state_path) {
        StartupCheck::Refuse(msg) => assert!(msg.contains("could not be read"), "{msg}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The operator deleted the state file to re-bootstrap: the marker is stale.
#[test]
fn marker_without_state_is_cleared() {
    let dir = scratch("stale");
    let state_path = dir.join("state.bin");
    write_marker(&marker_path_for(&state_path), &marker()).unwrap();
    assert_eq!(check_startup(&state_path), StartupCheck::ClearStale);

    // `enforce_at_startup` applies it: marker removed, no exit.
    risepir_rpc::halt::enforce_at_startup(&state_path);
    assert!(!marker_path_for(&state_path).exists());
    assert_eq!(check_startup(&state_path), StartupCheck::Proceed);
}

#[test]
fn no_marker_proceeds_with_or_without_a_state_file() {
    let dir = scratch("proceed");
    let state_path = dir.join("state.bin");
    assert_eq!(check_startup(&state_path), StartupCheck::Proceed);
    std::fs::write(&state_path, b"a state file").unwrap();
    assert_eq!(check_startup(&state_path), StartupCheck::Proceed);
    risepir_rpc::halt::enforce_at_startup(&state_path); // must not exit
}

/// `persist_halt` writes the node's recorded halt; nothing when there is no
/// halt or no marker path.
#[tokio::test]
async fn persist_halt_writes_the_nodes_halt() {
    let dir = scratch("persist");
    let path = dir.join("state.halted");
    let node = NodeState::new(small_server(), DeltaRing::new(8), true);

    persist_halt(&node, Some(&path)); // no halt raised yet
    assert!(!path.exists());

    node.halt(HaltKind::Integrity, "follow task panicked");
    persist_halt(&node, None); // no --state
    assert!(!path.exists());

    persist_halt(&node, Some(&path));
    let m = read_marker(&path).unwrap();
    assert_eq!(m.version, MARKER_VERSION);
    assert_eq!(m.kind, "integrity");
    assert_eq!(m.reason, "follow task panicked");
    assert_eq!(m.block, 0);
    assert!(m.unix > 1_600_000_000);
}

/// A marker that cannot be written (here: the directory is gone) is logged
/// and otherwise ignored — the in-memory halt stands, so the data routes
/// still refuse.
#[tokio::test]
async fn marker_write_failure_still_halts_in_memory() {
    let node = Arc::new(NodeState::new(small_server(), DeltaRing::new(8), true));
    node.halt(HaltKind::Reconcile, "mismatch");
    let unwritable = std::env::temp_dir()
        .join(format!("risepir-halt-{}-no-such-dir", std::process::id()))
        .join("deeper")
        .join("state.halted");
    persist_halt(&node, Some(&unwritable)); // must not panic
    assert!(!unwritable.exists());
    assert!(node.is_halted());
    assert_eq!(node.halt_info().unwrap().kind, HaltKind::Reconcile);
}

/// The same on a read-only directory (unix), the more realistic failure.
#[cfg(unix)]
#[tokio::test]
async fn marker_write_failure_on_a_read_only_dir_still_halts_in_memory() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("readonly");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    // Running as root bypasses directory permissions; skip rather than lie.
    if std::fs::File::create(dir.join("probe")).is_ok() {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let node = NodeState::new(small_server(), DeltaRing::new(8), true);
    node.halt(HaltKind::Integrity, "x");
    let path = dir.join("state.halted");
    persist_halt(&node, Some(&path));
    assert!(!path.exists());
    assert!(node.is_halted());
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
}
