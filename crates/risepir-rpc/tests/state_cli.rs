//! `--state-key-file`, `state-sign` and `state-verify` (ADR-0069), driven
//! through the real binary.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use ikpir_common::backend::simple::SimpleParams;
use ikpir_common::pir_params::simple_max_plaintext_bits;
use ikpir_common::SimpleConfig;
use risepir_proto::ValueCodec;
use risepir_rpc::journal::{journal_path_for, JournalWriter};
use risepir_rpc::state::{self, Server};
use risepir_rpc::state_mac::StateKey;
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

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("risepir-state-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_key(dir: &Path, name: &str, hex: &str, mode: u32) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, format!("{hex}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let _ = mode;
    p
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_risepir-rpc"))
        .args(args)
        .env_remove("RISEPIR_STATE_KEY_FILE")
        .output()
        .unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn sign_then_verify_then_a_keyed_load_succeeds() {
    let d = dir("sign-verify");
    let path = d.join("state.bin");
    state::save(&small_server(), &codec(), true, &path, None).unwrap();
    let key = write_key(&d, "k", &"ab".repeat(32), 0o400);
    let (s, k) = (path.to_str().unwrap(), key.to_str().unwrap());

    // Verifying before signing fails and names the missing sidecar.
    let o = run(&["state-verify", "--state", s, "--state-key-file", k]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));

    let o = run(&["state-sign", "--state", s, "--state-key-file", k]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(String::from_utf8_lossy(&o.stdout).contains("signed"));

    let o = run(&["state-verify", "--state", s, "--state-key-file", k]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));

    let parsed = StateKey::from_file(&key).unwrap();
    state::load(
        &path,
        SimpleConfig::with_lwe_dim(256),
        &codec(),
        Some(&parsed),
    )
    .unwrap();

    // A different key: a clear failure, never an OK.
    let other = write_key(&d, "k2", &"cd".repeat(32), 0o400);
    let o = run(&[
        "state-verify",
        "--state",
        s,
        "--state-key-file",
        other.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("wrong key"), "{}", stderr(&o));
}

#[test]
fn state_verify_checks_the_journal_and_its_binding() {
    let d = dir("verify-journal");
    let path = d.join("state.bin");
    let key = write_key(&d, "k", &"11".repeat(32), 0o600);
    let parsed = StateKey::from_file(&key).unwrap();
    let report = state::save(&small_server(), &codec(), true, &path, Some(&parsed)).unwrap();
    risepir_rpc::quarantine::write(
        &risepir_rpc::quarantine::path_for(&path),
        &risepir_server::Quarantine::new(),
        Some(&parsed),
    )
    .unwrap();
    let jp = journal_path_for(&path);
    JournalWriter::create(&jp, report.digest, 0, 8, Some(&parsed)).unwrap();
    let (s, k) = (path.to_str().unwrap(), key.to_str().unwrap());

    let o = run(&[
        "state-verify",
        "--state",
        s,
        "--state-key-file",
        k,
        "--journal",
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));

    // A journal bound to some other base is refused.
    JournalWriter::create(&jp, report.digest ^ 1, 0, 8, Some(&parsed)).unwrap();
    let o = run(&[
        "state-verify",
        "--state",
        s,
        "--state-key-file",
        k,
        "--journal",
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        stderr(&o).contains("different state file"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn state_sign_refuses_while_a_server_holds_the_state_path() {
    let d = dir("sign-locked");
    let path = d.join("state.bin");
    state::save(&small_server(), &codec(), true, &path, None).unwrap();
    let key = write_key(&d, "k", &"22".repeat(32), 0o400);
    let _held = state::acquire_state_path(&path).unwrap();
    let o = run(&[
        "state-sign",
        "--state",
        path.to_str().unwrap(),
        "--state-key-file",
        key.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("already holds"), "{}", stderr(&o));
}

#[cfg(unix)]
#[test]
fn a_group_or_world_accessible_key_file_is_refused() {
    let d = dir("key-mode");
    let key = write_key(&d, "k", &"33".repeat(32), 0o644);
    let o = run(&[
        "mainnet",
        "--partial",
        "--state-key-file",
        key.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        stderr(&o).contains("must not be accessible"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn a_key_file_of_the_wrong_length_is_refused() {
    let d = dir("key-len");
    let key = write_key(&d, "k", &"44".repeat(31), 0o400);
    let o = run(&[
        "mainnet",
        "--partial",
        "--state-key-file",
        key.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("64 hex characters"), "{}", stderr(&o));

    // The environment variable is read the same way.
    let o = Command::new(env!("CARGO_BIN_EXE_risepir-rpc"))
        .args([
            "time-setup",
            "--state",
            d.join("none.bin").to_str().unwrap(),
        ])
        .env("RISEPIR_STATE_KEY_FILE", &key)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("64 hex characters"), "{}", stderr(&o));
}

#[test]
fn a_key_is_not_accepted_on_the_command_line() {
    // A 64-hex value in place of a path is just a path that does not exist:
    // there is no flag that takes key material.
    let hex = "55".repeat(32);
    let o = run(&["mainnet", "--partial", "--state-key", &hex]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("unknown argument"), "{}", stderr(&o));
    let o = run(&["mainnet", "--partial", "--state-key-file", &hex]);
    assert_eq!(o.status.code(), Some(2));
}
