//! The persisted quarantine set — `<state>.quarantine` (ADR-0056, issue #54
//! tier 2).
//!
//! The server quarantines keys it cannot place or identify
//! ([`risepir_server::Quarantine`]). The set lives in memory, so it must
//! survive a restart: the journal replays *cell deltas*, which carry no keys,
//! so nothing else can rebuild it. A restart that lost it would serve a
//! quarantined key as an ordinary account — `0x0` for one that was never
//! placed, another account's balance for an alias.
//!
//! # Ordering
//!
//! The sidecar is **never older than the base file plus the journal**:
//! [`crate::autosave::StateSaver`] writes it (atomically, fsynced) *before*
//! it appends the journal record of any block that added entries, and before
//! every base save. It may therefore hold entries for a block that never made
//! it into the journal; those are harmless — the follow loop re-applies the
//! block and the key is skipped as already quarantined (fail closed).
//!
//! # Format
//!
//! ```text
//! "RPQ" ‖ version:u8 (= 1) ‖ count:u32-le ‖ count × 32-byte address hash
//! ```
//!
//! Loading is strict: an unknown magic/version, a count over
//! [`risepir_server::QUARANTINE_CAP`], a length that is not exactly
//! `8 + 32·count`, or a repeated key **refuses to start** with a clear error.
//! A sidecar that cannot be trusted is never silently dropped — dropping
//! entries re-opens the wrong-answer window this file exists to close.
//!
//! # Authentication (ADR-0069)
//!
//! The sidecar is integrity-relevant: deleting an entry would let a
//! quarantined key be served as an ordinary account (`0x0` for one that was
//! never placed). With a state key configured it is written as **version 2**,
//! the same body followed by a 32-byte HMAC-SHA256 tag over the domain prefix
//! `"risepir-quarantine-v1\0"` and every preceding byte (the magic and the
//! version included, so a v2 file cannot be downgraded to v1):
//!
//! ```text
//! "RPQ" ‖ version:u8 (= 2) ‖ count:u32-le ‖ count × 32-byte address hash ‖ tag:[u8;32]
//! ```
//!
//! With a key, loading refuses a v1 file, a v2 file whose tag does not
//! verify, and an **absent** file — a keyed deployment writes the sidecar on
//! every base save, even when the set is empty, precisely so that "absent"
//! cannot be an attacker's way to an empty set. `state-sign` tags an existing
//! sidecar (or writes an empty tagged one). Without a key v1 is written and
//! read exactly as before, and a v2 file's body is read with a warning that
//! its tag was not checked. A rollback to an older genuine tagged sidecar is
//! not prevented, the same non-goal as for the state file (ADR-0069).
//!
//! # Lifecycle
//!
//! Absent = empty. Removed together with the stale `.halted` marker when the
//! state file is gone ([`clear_stale`]): a re-bootstrap recomputes the set
//! through the verified ingest. Writes are gated on the integrity halt like
//! every other write ([`crate::autosave::StateSaver`]).

use std::io::Write;
use std::path::{Path, PathBuf};

use risepir_proto::AddressHash;
use risepir_server::{Quarantine, QUARANTINE_CAP};

use crate::state_mac::StateKey;

const MAGIC: [u8; 3] = *b"RPQ";
const VERSION: u8 = 1;
/// The authenticated format (module docs): the v1 body plus a trailing tag.
const VERSION_KEYED: u8 = 2;
const HEADER_LEN: usize = 8;
const TAG_LEN: usize = 32;
/// Domain separation: a tag from the state file or the journal never verifies
/// here.
const DOMAIN: &[u8] = b"risepir-quarantine-v1\0";

/// `<state>.quarantine`. Reserved in [`crate::state::acquire_state_path`]'s
/// sibling-suffix check.
pub fn path_for(state_path: &Path) -> PathBuf {
    state_path.with_extension("quarantine")
}

/// Encodes `keys` in the sidecar format.
pub fn encode(keys: &[AddressHash]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + 32 * keys.len());
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&(keys.len() as u32).to_le_bytes());
    for k in keys {
        out.extend_from_slice(k);
    }
    out
}

/// Encodes `keys` in the authenticated (version 2) format.
pub fn encode_keyed(keys: &[AddressHash], key: &StateKey) -> Vec<u8> {
    let mut out = encode(keys);
    out[3] = VERSION_KEYED;
    let tag = key.tag(&[DOMAIN, &out]);
    out.extend_from_slice(&tag);
    out
}

/// Decodes a sidecar body, strictly (module docs). With a `key` only a
/// version-2 file whose tag verifies is accepted; without one both versions
/// are read, and a v2 tag is not checked.
pub fn decode(bytes: &[u8], key: Option<&StateKey>) -> Result<Quarantine, String> {
    if bytes.len() < HEADER_LEN {
        return Err(format!(
            "{} bytes is shorter than the {HEADER_LEN}-byte header",
            bytes.len()
        ));
    }
    if bytes[..3] != MAGIC {
        return Err("bad magic (not a quarantine sidecar)".to_string());
    }
    let version = bytes[3];
    if version != VERSION && version != VERSION_KEYED {
        return Err(format!(
            "unsupported version {version} (this build reads {VERSION} and {VERSION_KEYED})"
        ));
    }
    if key.is_some() && version != VERSION_KEYED {
        return Err(
            "this sidecar is the unauthenticated version 1 but a state key is configured; if it \
             is yours, authenticate it once with `risepir-rpc state-sign`"
                .to_string(),
        );
    }
    let count = u64::from(u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]));
    if count > QUARANTINE_CAP as u64 {
        return Err(format!("count {count} exceeds the cap of {QUARANTINE_CAP}"));
    }
    let body_len = HEADER_LEN as u64 + 32 * count;
    let expected = body_len
        + if version == VERSION_KEYED {
            TAG_LEN as u64
        } else {
            0
        };
    if bytes.len() as u64 != expected {
        return Err(format!(
            "{} bytes but the count {count} implies {expected}",
            bytes.len()
        ));
    }
    let body = &bytes[..body_len as usize];
    if let Some(key) = key {
        let mut tag = [0u8; 32];
        tag.copy_from_slice(&bytes[body_len as usize..]);
        if !key.verify(&[DOMAIN, body], &tag) {
            return Err(
                "the HMAC tag does not match: the sidecar was modified (an entry removed?) or \
                 written with another key"
                    .to_string(),
            );
        }
    }
    let keys: Vec<AddressHash> = body[HEADER_LEN..]
        .chunks_exact(32)
        .map(|c| {
            let mut k = [0u8; 32];
            k.copy_from_slice(c);
            k
        })
        .collect();
    let q = Quarantine::from_keys(keys.iter().copied()).map_err(|e| e.to_string())?;
    if q.len() != keys.len() {
        return Err("a key is listed more than once".to_string());
    }
    Ok(q)
}

/// Reads the sidecar at `path`: absent = empty *without a key*; unreadable or
/// malformed = `Err` with a message naming the file (the caller refuses to
/// start). With a `key`, absent is an `Err` too (module docs, "Authentication").
pub fn load(path: &Path, key: Option<&StateKey>) -> Result<Quarantine, String> {
    match std::fs::read(path) {
        Ok(bytes) => {
            if key.is_none() && bytes.get(3) == Some(&VERSION_KEYED) {
                logln!(
                    "risepir-rpc: WARNING: {} is an authenticated sidecar but no --state-key-file is \
                     configured; its tag is NOT checked",
                    path.display()
                );
            }
            decode(&bytes, key)
                .map_err(|e| format!("{} is malformed or unauthenticated: {e}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if key.is_some() {
                Err(format!(
                    "{} does not exist, and with a state key configured an absent quarantine \
                     sidecar cannot be told from a deleted one. If this deployment has no \
                     quarantined keys, authenticate the set once with `risepir-rpc state-sign`",
                    path.display()
                ))
            } else {
                Ok(Quarantine::new())
            }
        }
        Err(e) => Err(format!("could not read {}: {e}", path.display())),
    }
}

/// Writes `q` to `path` atomically and durably: `<path>.tmp` + fsync + rename
/// + directory fsync — the discipline of the state file and the halt marker.
///
/// With a `key` the sidecar is written in the authenticated format, **even
/// when the set is empty** (callers skip the write for an empty set only
/// without a key).
pub fn write(path: &Path, q: &Quarantine, key: Option<&StateKey>) -> std::io::Result<()> {
    let body = match key {
        Some(k) => encode_keyed(q.keys(), k),
        None => encode(q.keys()),
    };
    let tmp = crate::halt::tmp_sibling(path);
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    crate::state::fsync_parent_dir(path);
    Ok(())
}

/// Removes a stale sidecar: one with no state file beside it is the
/// operator's re-bootstrap (the ingest recomputes the set), the same rule as
/// the `.halted` marker. Exits the process if the file cannot be removed —
/// leaving it would let the bootstrap start on a set from another lineage.
pub fn clear_stale(state_path: &Path) {
    let sidecar = path_for(state_path);
    if state_path.exists() || !sidecar.exists() {
        return;
    }
    match std::fs::remove_file(&sidecar) {
        Ok(()) => logln!(
            "risepir-rpc mainnet: removed the stale quarantine sidecar {} (the state file {} is gone \
             — a re-bootstrap recomputes the quarantine set during ingest)",
            sidecar.display(),
            state_path.display()
        ),
        Err(e) => {
            logln!(
                "risepir-rpc mainnet: fatal: could not remove the stale quarantine sidecar {}: {e}",
                sidecar.display()
            );
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(i: u8) -> AddressHash {
        [i; 32]
    }

    fn scratch(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("risepir-quarantine-{}-{name}", std::process::id()))
    }

    #[test]
    fn round_trips_and_preserves_order() {
        let q = Quarantine::from_keys([key(3), key(1), key(2)]).unwrap();
        let back = decode(&encode(q.keys()), None).unwrap();
        assert_eq!(back.keys(), &[key(3), key(1), key(2)]);
        assert!(decode(&encode(&[]), None).unwrap().is_empty());
    }

    #[test]
    fn malformed_sidecars_are_rejected_never_truncated() {
        let good = encode(&[key(1), key(2)]);
        assert!(decode(&good, None).is_ok());
        assert!(decode(&[], None).is_err(), "empty");
        assert!(decode(&good[..good.len() - 1], None).is_err(), "short body");
        let mut long = good.clone();
        long.push(0);
        assert!(decode(&long, None).is_err(), "trailing byte");
        let mut bad_magic = good.clone();
        bad_magic[0] = b'X';
        assert!(decode(&bad_magic, None).is_err(), "bad magic");
        let mut bad_ver = good.clone();
        bad_ver[3] = 3;
        assert!(decode(&bad_ver, None).unwrap_err().contains("version"));
        let mut huge = good.clone();
        huge[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode(&huge, None).unwrap_err().contains("cap"));
        assert!(
            decode(&encode(&[key(7), key(7)]), None)
                .unwrap_err()
                .contains("more than once"),
            "a repeated key"
        );
    }

    #[test]
    fn write_then_load_and_absent_is_empty() {
        let path = scratch("rw.quarantine");
        let _ = std::fs::remove_file(&path);
        assert!(load(&path, None).unwrap().is_empty(), "absent = empty");
        let q = Quarantine::from_keys([key(9), key(4)]).unwrap();
        write(&path, &q, None).unwrap();
        assert_eq!(load(&path, None).unwrap().keys(), q.keys());
        // Overwrite atomically with a larger set.
        let q2 = Quarantine::from_keys([key(9), key(4), key(5)]).unwrap();
        write(&path, &q2, None).unwrap();
        assert_eq!(load(&path, None).unwrap().keys(), q2.keys());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_malformed_file_refuses_load_with_its_path() {
        let path = scratch("bad.quarantine");
        std::fs::write(&path, b"garbage").unwrap();
        let err = load(&path, None).unwrap_err();
        assert!(
            err.contains("bad.quarantine") && err.contains("malformed"),
            "{err}"
        );
        std::fs::remove_file(&path).unwrap();
    }

    fn skey(b: u8) -> StateKey {
        StateKey::from_bytes(&[b; 32])
    }

    #[test]
    fn keyed_round_trip_and_every_tamper_is_refused() {
        let k = skey(1);
        let good = encode_keyed(&[key(1), key(2), key(3)], &k);
        assert_eq!(good[3], 2, "version 2");
        assert_eq!(
            decode(&good, Some(&k)).unwrap().keys(),
            &[key(1), key(2), key(3)]
        );
        // Without a key the body is still readable (the tag is not checked).
        assert_eq!(decode(&good, None).unwrap().len(), 3);
        assert!(decode(&encode_keyed(&[], &k), Some(&k)).unwrap().is_empty());

        // Another key.
        assert!(decode(&good, Some(&skey(2))).unwrap_err().contains("tag"));
        // An entry removed and the count patched: the attack the tag exists for.
        let mut shorter = encode(&[key(1), key(2)]);
        shorter[3] = 2;
        shorter.extend_from_slice(&good[good.len() - 32..]);
        assert!(decode(&shorter, Some(&k)).unwrap_err().contains("tag"));
        // An entry removed with the old tag kept and the length left alone.
        let mut cut = good.clone();
        cut.drain(8..40);
        assert!(decode(&cut, Some(&k)).is_err());
        // A flipped bit anywhere in the body or the tag.
        for i in [0usize, 3, 5, 9, good.len() - 1] {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(decode(&bad, Some(&k)).is_err(), "flip at {i}");
        }
        // Downgrade to v1 (tag stripped, version rewritten): refused with a key.
        let v1 = encode(&[key(1), key(2), key(3)]);
        assert!(decode(&v1, Some(&k)).unwrap_err().contains("state-sign"));
    }

    #[test]
    fn with_a_key_an_absent_sidecar_is_an_error_and_an_empty_set_is_written() {
        let k = skey(1);
        let path = scratch("keyed-absent.quarantine");
        let _ = std::fs::remove_file(&path);
        assert!(load(&path, Some(&k)).unwrap_err().contains("state-sign"));
        assert!(load(&path, None).unwrap().is_empty());
        write(&path, &Quarantine::new(), Some(&k)).unwrap();
        assert!(load(&path, Some(&k)).unwrap().is_empty());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn path_for_replaces_the_extension() {
        assert_eq!(
            path_for(Path::new("/var/lib/risepir/state.bin")),
            PathBuf::from("/var/lib/risepir/state.quarantine")
        );
    }
}
