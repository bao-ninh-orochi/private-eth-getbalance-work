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

const MAGIC: [u8; 3] = *b"RPQ";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 8;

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

/// Decodes a sidecar body, strictly (module docs).
pub fn decode(bytes: &[u8]) -> Result<Quarantine, String> {
    if bytes.len() < HEADER_LEN {
        return Err(format!(
            "{} bytes is shorter than the {HEADER_LEN}-byte header",
            bytes.len()
        ));
    }
    if bytes[..3] != MAGIC {
        return Err("bad magic (not a quarantine sidecar)".to_string());
    }
    if bytes[3] != VERSION {
        return Err(format!(
            "unsupported version {} (this build reads {VERSION})",
            bytes[3]
        ));
    }
    let count = u64::from(u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]));
    if count > QUARANTINE_CAP as u64 {
        return Err(format!("count {count} exceeds the cap of {QUARANTINE_CAP}"));
    }
    let expected = HEADER_LEN as u64 + 32 * count;
    if bytes.len() as u64 != expected {
        return Err(format!(
            "{} bytes but the count {count} implies {expected}",
            bytes.len()
        ));
    }
    let keys: Vec<AddressHash> = bytes[HEADER_LEN..]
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

/// Reads the sidecar at `path`: absent = empty; unreadable or malformed =
/// `Err` with a message naming the file (the caller refuses to start).
pub fn load(path: &Path) -> Result<Quarantine, String> {
    match std::fs::read(path) {
        Ok(bytes) => decode(&bytes).map_err(|e| format!("{} is malformed: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Quarantine::new()),
        Err(e) => Err(format!("could not read {}: {e}", path.display())),
    }
}

/// Writes `q` to `path` atomically and durably: `<path>.tmp` + fsync + rename
/// + directory fsync — the discipline of the state file and the halt marker.
pub fn write(path: &Path, q: &Quarantine) -> std::io::Result<()> {
    let body = encode(q.keys());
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
        let back = decode(&encode(q.keys())).unwrap();
        assert_eq!(back.keys(), &[key(3), key(1), key(2)]);
        assert!(decode(&encode(&[])).unwrap().is_empty());
    }

    #[test]
    fn malformed_sidecars_are_rejected_never_truncated() {
        let good = encode(&[key(1), key(2)]);
        assert!(decode(&good).is_ok());
        assert!(decode(&[]).is_err(), "empty");
        assert!(decode(&good[..good.len() - 1]).is_err(), "short body");
        let mut long = good.clone();
        long.push(0);
        assert!(decode(&long).is_err(), "trailing byte");
        let mut bad_magic = good.clone();
        bad_magic[0] = b'X';
        assert!(decode(&bad_magic).is_err(), "bad magic");
        let mut bad_ver = good.clone();
        bad_ver[3] = 2;
        assert!(decode(&bad_ver).unwrap_err().contains("version"));
        let mut huge = good.clone();
        huge[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode(&huge).unwrap_err().contains("cap"));
        assert!(
            decode(&encode(&[key(7), key(7)]))
                .unwrap_err()
                .contains("more than once"),
            "a repeated key"
        );
    }

    #[test]
    fn write_then_load_and_absent_is_empty() {
        let path = scratch("rw.quarantine");
        let _ = std::fs::remove_file(&path);
        assert!(load(&path).unwrap().is_empty(), "absent = empty");
        let q = Quarantine::from_keys([key(9), key(4)]).unwrap();
        write(&path, &q).unwrap();
        assert_eq!(load(&path).unwrap().keys(), q.keys());
        // Overwrite atomically with a larger set.
        let q2 = Quarantine::from_keys([key(9), key(4), key(5)]).unwrap();
        write(&path, &q2).unwrap();
        assert_eq!(load(&path).unwrap().keys(), q2.keys());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_malformed_file_refuses_load_with_its_path() {
        let path = scratch("bad.quarantine");
        std::fs::write(&path, b"garbage").unwrap();
        let err = load(&path).unwrap_err();
        assert!(
            err.contains("bad.quarantine") && err.contains("malformed"),
            "{err}"
        );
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
