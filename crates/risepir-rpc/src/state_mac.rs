//! Optional keyed MAC for the persisted state (ADR-0069, issue #78).
//!
//! The state file, its journal and the quarantine sidecar are checked on load
//! by an *unkeyed* xxh3, which catches a disk or a torn write but not a file
//! somebody forged: whoever can write the file can recompute the checksum.
//! With a 32-byte secret configured (`--state-key-file`) every one of them
//! also carries an HMAC-SHA256 tag that only the key holder can produce, and a
//! file without a valid tag is refused instead of loaded. Without a key
//! nothing changes: the formats, the checks and the behaviour are exactly the
//! unkeyed ones.
//!
//! # What lives where
//!
//! - **State file** (`RPST3`, unchanged bytes): a detached sidecar
//!   `<state>.mac` (this module). The HMAC is over every byte of the state
//!   file including its trailing xxh3, computed in the same streamed pass that
//!   already computes the xxh3 (`state::save` / `state::load`), so no second
//!   read of the ~24 GB file. A detached sidecar keeps the live file loadable
//!   as it is and keeps rollback to an older binary free.
//! - **Journal**: `RPJL2` per-record tags ([`crate::journal`]).
//! - **Quarantine sidecar**: a version-2 body with a trailing tag
//!   ([`crate::quarantine`]).
//!
//! # `<state>.mac` format
//!
//! ```text
//! RPMAC1
//! key_id <16 hex>                                     first 8 bytes of HMAC(K, "risepir-key-id-v1")
//! entry  <xxh3 of file, 16 hex> <file length> <64 hex HMAC>
//! entry  ...                                          older entries, newest first
//! ```
//!
//! The extra entry exists for the crash window in [`crate::state::save`]: the
//! sidecar is renamed *before* the state file, so for an instant it lists a
//! file that is not yet on disk, and it therefore also lists the file that
//! still is. The loader picks the entry whose digest and length equal the
//! file's, then compares the HMAC in constant time.
//!
//! The `key_id` is not secret and not authenticated; it only lets an error say
//! "wrong key" instead of "tampered".

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use ring::hmac;

/// Domain separation prefix of the state-file MAC. Distinct from the
/// journal's and the quarantine sidecar's, so a tag from one can never verify
/// as another.
const STATE_DOMAIN: &[u8] = b"risepir-state-v1\0";
const KEY_ID_DOMAIN: &[u8] = b"risepir-key-id-v1";
const CMP_DOMAIN: &[u8] = b"risepir-tag-compare-v1\0";
const MAGIC_LINE: &str = "RPMAC1";
/// The sidecar is a few hundred bytes; anything bigger is refused unread.
const MAX_SIDECAR_BYTES: u64 = 4096;
/// Newest-first entries kept: the file on disk plus the one being installed.
const MAX_ENTRIES: usize = 4;

/// A state-authentication key. Holds only the derived `ring` HMAC key and its
/// public identifier — never the raw bytes.
#[derive(Clone)]
pub struct StateKey {
    key: hmac::Key,
    key_id: [u8; 8],
}

impl std::fmt::Debug for StateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StateKey(key_id {})", hex(&self.key_id))
    }
}

impl StateKey {
    /// Wraps 32 raw key bytes.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let key = hmac::Key::new(hmac::HMAC_SHA256, bytes);
        let id = hmac::sign(&key, KEY_ID_DOMAIN);
        let mut key_id = [0u8; 8];
        key_id.copy_from_slice(&id.as_ref()[..8]);
        Self { key, key_id }
    }

    /// Parses the key file's text: exactly 64 hex characters, with at most
    /// one trailing newline (`\n` or `\r\n`).
    pub fn from_hex(text: &str) -> Result<Self, String> {
        let t = text
            .strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(text);
        if t.len() != 64 {
            return Err(format!(
                "the key must be exactly 64 hex characters (32 bytes), got {} characters",
                t.len()
            ));
        }
        let mut bytes = [0u8; 32];
        for (i, pair) in t.as_bytes().chunks_exact(2).enumerate() {
            let hi = hex_val(pair[0]).ok_or("the key contains a non-hex character")?;
            let lo = hex_val(pair[1]).ok_or("the key contains a non-hex character")?;
            bytes[i] = hi << 4 | lo;
        }
        let key = Self::from_bytes(&bytes);
        bytes.fill(0);
        Ok(key)
    }

    /// Reads a key file: 64 hex characters, and on Unix owner-only
    /// permissions (`mode & 0o077 == 0`, as ssh insists on for private keys).
    /// The mode is read from the file the path resolves to, so a symlink to a
    /// world-readable file is refused too.
    ///
    /// The key is never accepted on the command line (it would show in `ps`
    /// and shell history); this is the only way to supply one.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("state key file {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "state key file {} is not a regular file",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(format!(
                    "state key file {} has mode {mode:03o}: it must not be accessible by group or \
                     others (chmod 400 {})",
                    path.display(),
                    path.display()
                ));
            }
        }
        // Bounded read: a key file is 65 bytes, so never size anything from
        // an arbitrary file.
        let mut text = String::new();
        File::open(path)
            .and_then(|f| f.take(1024).read_to_string(&mut text))
            .map_err(|e| format!("state key file {}: {e}", path.display()))?;
        let key =
            Self::from_hex(&text).map_err(|e| format!("state key file {}: {e}", path.display()))?;
        // Best effort: the temporary text held the key.
        text.clear();
        Ok(key)
    }

    /// The public identifier stored in the sidecar.
    pub fn key_id(&self) -> [u8; 8] {
        self.key_id
    }

    /// HMAC-SHA256 over the concatenation of `parts`.
    pub fn tag(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut ctx = hmac::Context::with_key(&self.key);
        for p in parts {
            ctx.update(p);
        }
        finish(ctx)
    }

    /// Constant-time check of `expected` against the HMAC over `parts`.
    pub fn verify(&self, parts: &[&[u8]], expected: &[u8; 32]) -> bool {
        self.ct_eq(&self.tag(parts), expected)
    }

    /// Constant-time equality of two tags. `ring` 0.17.14 deprecates its
    /// bare `constant_time::verify_slices_are_equal`, so this goes through
    /// [`hmac::verify`], whose tag comparison is constant-time: `a` is
    /// compared to `b` by checking `HMAC(K, domain ‖ a)` against
    /// `HMAC(K, domain ‖ b)` (the double-HMAC comparison — the bytes ring
    /// compares are outputs of a keyed PRF, so the comparison reveals
    /// nothing even where it is not constant-time).
    pub(crate) fn ct_eq(&self, a: &[u8; 32], b: &[u8; 32]) -> bool {
        let tag_b = self.tag(&[CMP_DOMAIN, b]);
        let mut msg = Vec::with_capacity(CMP_DOMAIN.len() + 32);
        msg.extend_from_slice(CMP_DOMAIN);
        msg.extend_from_slice(a);
        hmac::verify(&self.key, &msg, &tag_b).is_ok()
    }

    /// A fresh streaming context already fed the state-file domain prefix.
    pub(crate) fn state_context(&self) -> hmac::Context {
        let mut ctx = hmac::Context::with_key(&self.key);
        ctx.update(STATE_DOMAIN);
        ctx
    }
}

/// Finalizes a streaming context into the 32-byte tag.
pub(crate) fn finish(ctx: hmac::Context) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.sign().as_ref());
    out
}

/// One file the sidecar vouches for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacEntry {
    /// The state file's trailing whole-file xxh3 digest.
    pub xxh3: u64,
    /// The state file's length in bytes.
    pub len: u64,
    /// HMAC-SHA256 over the domain prefix and every byte of the file.
    pub mac: [u8; 32],
}

/// A parsed `<state>.mac`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sidecar {
    /// The identifier of the key that wrote it.
    pub key_id: [u8; 8],
    /// Newest first.
    pub entries: Vec<MacEntry>,
}

/// `<state>.mac`. Reserved in [`crate::state::acquire_state_path`]'s
/// sibling-suffix check, like the other derived siblings.
pub fn sidecar_path_for(state_path: &Path) -> PathBuf {
    state_path.with_extension("mac")
}

/// `<path>` with a literal `.tmp` appended — never `with_extension`, which
/// would turn `foo.mac` into `foo.tmp`, the state file's own staging name.
fn tmp_sibling(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}

impl Sidecar {
    /// Serializes to the text format in the module docs.
    pub fn encode(&self) -> String {
        let mut out = format!("{MAGIC_LINE}\nkey_id {}\n", hex(&self.key_id));
        for e in &self.entries {
            out.push_str(&format!(
                "entry {:016x} {} {}\n",
                e.xxh3,
                e.len,
                hex(&e.mac)
            ));
        }
        out
    }

    /// Strict parse: anything other than the exact format is an error.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        if lines.next() != Some(MAGIC_LINE) {
            return Err(format!("not a {MAGIC_LINE} file"));
        }
        let key_id_line = lines.next().ok_or("missing key_id line")?;
        let key_id_hex = key_id_line
            .strip_prefix("key_id ")
            .ok_or("malformed key_id line")?;
        let key_id: [u8; 8] = unhex(key_id_hex).ok_or("malformed key_id")?;
        let mut entries = Vec::new();
        for line in lines {
            let rest = line.strip_prefix("entry ").ok_or("malformed entry line")?;
            let mut f = rest.split(' ');
            let (Some(x), Some(l), Some(m), None) = (f.next(), f.next(), f.next(), f.next()) else {
                return Err("malformed entry line".to_string());
            };
            if x.len() != 16 {
                return Err("malformed entry digest".to_string());
            }
            entries.push(MacEntry {
                xxh3: u64::from_str_radix(x, 16).map_err(|_| "malformed entry digest")?,
                len: l.parse().map_err(|_| "malformed entry length")?,
                mac: unhex(m).ok_or("malformed entry MAC")?,
            });
            if entries.len() > MAX_ENTRIES {
                return Err(format!("more than {MAX_ENTRIES} entries"));
            }
        }
        if entries.is_empty() {
            return Err("no entries".to_string());
        }
        Ok(Self { key_id, entries })
    }
}

/// Reads the sidecar at `path`: `Ok(None)` if there is none, `Err` if it is
/// unreadable or malformed (never silently treated as absent).
pub fn read_sidecar(path: &Path) -> Result<Option<Sidecar>, String> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("could not read {}: {e}", path.display())),
    };
    let mut text = String::new();
    file.take(MAX_SIDECAR_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    if text.len() as u64 > MAX_SIDECAR_BYTES {
        return Err(format!(
            "{} is larger than {MAX_SIDECAR_BYTES} bytes",
            path.display()
        ));
    }
    Sidecar::parse(&text)
        .map(Some)
        .map_err(|e| format!("{} is malformed: {e}", path.display()))
}

/// Writes the sidecar atomically and durably (`<path>.tmp` + fsync + rename +
/// directory fsync).
pub fn write_sidecar(path: &Path, sidecar: &Sidecar) -> std::io::Result<()> {
    let tmp = tmp_sibling(path);
    {
        let mut f = File::create(&tmp)?;
        f.write_all(sidecar.encode().as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    crate::state::fsync_parent_dir(path);
    Ok(())
}

/// The sidecar to install for a save about to produce `new`: the new entry,
/// plus — for the crash window between the two renames — the entry of the
/// state file *currently on disk*, when the existing sidecar (written with
/// this same key) vouches for it. Found by the file's own trailer and length,
/// not by position, so it stays right after an earlier crashed save.
pub(crate) fn sidecar_for_save(
    key: &StateKey,
    state_path: &Path,
    sidecar_path: &Path,
    new: MacEntry,
) -> Sidecar {
    let mut entries = vec![new];
    if let Ok(Some(existing)) = read_sidecar(sidecar_path) {
        if existing.key_id == key.key_id {
            if let Some((xxh3, len)) = trailer_and_len(state_path) {
                if let Some(cur) = existing
                    .entries
                    .iter()
                    .find(|e| e.xxh3 == xxh3 && e.len == len)
                {
                    if *cur != new {
                        entries.push(*cur);
                    }
                }
            }
        }
    }
    Sidecar {
        key_id: key.key_id,
        entries,
    }
}

/// The last 8 bytes of `path` (a state file's trailing digest) and its
/// length, or `None` if it cannot be read.
fn trailer_and_len(path: &Path) -> Option<(u64, u64)> {
    use std::io::{Seek, SeekFrom};
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len < 8 {
        return None;
    }
    f.seek(SeekFrom::Start(len - 8)).ok()?;
    let mut t = [0u8; 8];
    f.read_exact(&mut t).ok()?;
    Some((u64::from_le_bytes(t), len))
}

/// Why a load was not authenticated, as the message the caller reports.
/// Checks a freshly computed `(digest, len, mac)` against the sidecar.
pub(crate) fn check_entry(
    key: &StateKey,
    sidecar: &Sidecar,
    digest: u64,
    len: u64,
    mac: &[u8; 32],
) -> Result<(), String> {
    check_key_id(key, sidecar)?;
    let Some(entry) = sidecar
        .entries
        .iter()
        .find(|e| e.xxh3 == digest && e.len == len)
    else {
        return Err(format!(
            "the MAC sidecar authenticates a different file (this file: xxh3 {digest:016x}, {len} \
             bytes): it is a stale copy, a foreign or modified file, or the save that wrote it \
             crashed between the sidecar and the state-file renames. If you trust this exact file, \
             run `risepir-rpc state-sign` on it"
        ));
    };
    if key.ct_eq(&entry.mac, mac) {
        Ok(())
    } else {
        Err(
            "the HMAC does not match: the file was modified after it was signed (the checksum \
             inside it may have been recomputed to hide that)"
                .to_string(),
        )
    }
}

/// "Wrong key" versus "tampered": the sidecar names the key that wrote it.
pub(crate) fn check_key_id(key: &StateKey, sidecar: &Sidecar) -> Result<(), String> {
    if sidecar.key_id != key.key_id {
        return Err(format!(
            "wrong key: the MAC sidecar was written with key_id {}, the configured key is {}",
            hex(&sidecar.key_id),
            hex(&key.key_id)
        ));
    }
    Ok(())
}

/// What one streaming pass over a state file produced.
pub struct FileMac {
    /// Total length of the file.
    pub len: u64,
    /// The trailing 8 bytes, read as the file's digest.
    pub stored_xxh3: u64,
    /// xxh3 of everything but the trailing 8 bytes.
    pub computed_xxh3: u64,
    /// HMAC over the domain prefix and every byte.
    pub mac: [u8; 32],
}

impl FileMac {
    /// This file as a sidecar entry.
    pub fn entry(&self) -> MacEntry {
        MacEntry {
            xxh3: self.stored_xxh3,
            len: self.len,
            mac: self.mac,
        }
    }
}

/// One plain streaming pass over `path`: HMAC over every byte and the xxh3 of
/// all but the last 8, with no parsing — what `state-sign` and `state-verify`
/// run, in about one disk read.
pub fn stream_file(key: &StateKey, path: &Path) -> Result<FileMac, String> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let len = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if len < 8 {
        return Err(format!(
            "{} is {len} bytes, too short to be a state file",
            path.display()
        ));
    }
    let body = len - 8;
    let mut ctx = key.state_context();
    let mut xxh = xxhash_rust::xxh3::Xxh3::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut read = 0u64;
    let mut trailer = [0u8; 8];
    while read < len {
        let want = (len - read).min(buf.len() as u64) as usize;
        f.read_exact(&mut buf[..want])
            .map_err(|e| format!("{}: {e}", path.display()))?;
        ctx.update(&buf[..want]);
        // The xxh3 covers offsets [0, body); the last 8 bytes are the digest.
        let in_body = body.saturating_sub(read).min(want as u64) as usize;
        xxh.update(&buf[..in_body]);
        if in_body < want {
            let tail = &buf[in_body..want];
            let off = (read + in_body as u64 - body) as usize;
            trailer[off..off + tail.len()].copy_from_slice(tail);
        }
        read += want as u64;
    }
    Ok(FileMac {
        len,
        stored_xxh3: u64::from_le_bytes(trailer),
        computed_xxh3: xxh.digest(),
        mac: finish(ctx),
    })
}

/// `state-sign`: streams `state`, refuses a file whose own checksum fails,
/// and installs `<state>.mac` vouching for it (replacing any previous one).
pub fn sign_state_file(key: &StateKey, state: &Path) -> Result<MacEntry, String> {
    let fm = stream_file(key, state)?;
    if fm.stored_xxh3 != fm.computed_xxh3 {
        return Err(format!(
            "{} fails its own checksum (stored {:016x}, computed {:016x}): it is corrupt, so it \
             will not be signed",
            state.display(),
            fm.stored_xxh3,
            fm.computed_xxh3
        ));
    }
    let entry = fm.entry();
    let sidecar = Sidecar {
        key_id: key.key_id,
        entries: vec![entry],
    };
    write_sidecar(&sidecar_path_for(state), &sidecar)
        .map_err(|e| format!("writing {}: {e}", sidecar_path_for(state).display()))?;
    Ok(entry)
}

/// `state-verify`: streams `state` and checks it against `<state>.mac`.
/// Returns the verified entry.
pub fn verify_state_file(key: &StateKey, state: &Path) -> Result<MacEntry, String> {
    let sidecar_path = sidecar_path_for(state);
    let Some(sidecar) = read_sidecar(&sidecar_path)? else {
        return Err(format!(
            "{} does not exist: this file has no MAC sidecar",
            sidecar_path.display()
        ));
    };
    check_key_id(key, &sidecar)?;
    let fm = stream_file(key, state)?;
    if fm.stored_xxh3 != fm.computed_xxh3 {
        return Err(format!(
            "{} fails its own checksum (stored {:016x}, computed {:016x}): it is corrupt",
            state.display(),
            fm.stored_xxh3,
            fm.computed_xxh3
        ));
    }
    check_entry(key, &sidecar, fm.stored_xxh3, fm.len, &fm.mac)?;
    Ok(fm.entry())
}

/// What `state-sign` produced, for the operator's log.
pub struct SignReport {
    /// The state file's entry in the sidecar.
    pub entry: MacEntry,
    /// How many quarantined keys the authenticated quarantine sidecar holds.
    pub quarantined: usize,
}

/// `state-sign`: authenticates the whole persisted set under `key` — the
/// state file (`<state>.mac`) and the quarantine sidecar (re-written
/// authenticated, or created empty if the deployment has none). The journal is
/// not signed: it is a replay-avoidance prefix, and the next save writes an
/// `RPJL2` one (an old `RPJL1` journal is ignored with a warning when keyed).
///
/// The operator vouches for these files. Claims the state path's lock first,
/// so it refuses to run while a server holds it.
pub fn sign_all(key: &StateKey, state: &Path) -> Result<SignReport, String> {
    let _lock = crate::state::acquire_state_path(state).map_err(|e| e.to_string())?;
    let entry = sign_state_file(key, state)?;
    let qpath = crate::quarantine::path_for(state);
    let existing = match std::fs::read(&qpath) {
        Ok(bytes) => crate::quarantine::decode(&bytes, None)
            .map_err(|e| format!("{} is malformed: {e}", qpath.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => risepir_server::Quarantine::new(),
        Err(e) => return Err(format!("could not read {}: {e}", qpath.display())),
    };
    crate::quarantine::write(&qpath, &existing, Some(key))
        .map_err(|e| format!("writing {}: {e}", qpath.display()))?;
    Ok(SignReport {
        entry,
        quarantined: existing.len(),
    })
}

/// What `state-verify` checked.
pub struct VerifyReport {
    /// The state file's verified entry.
    pub entry: MacEntry,
    /// Quarantined keys in the verified sidecar.
    pub quarantined: usize,
    /// With `--journal`: the verified journal, if one exists.
    pub journal: Option<crate::journal::TagsVerified>,
}

/// `state-verify`: the destination host's check after a transfer. Streams the
/// state file against `<state>.mac`, verifies the quarantine sidecar's tag
/// and — with `journal` — every tag of `<state>.journal`, which must also be
/// bound to this very state file. No parsing; about one read of the file.
pub fn verify_all(key: &StateKey, state: &Path, journal: bool) -> Result<VerifyReport, String> {
    let entry = verify_state_file(key, state)?;
    let qpath = crate::quarantine::path_for(state);
    let quarantined = crate::quarantine::load(&qpath, Some(key))?.len();
    let journal = if journal {
        let jpath = crate::journal::journal_path_for(state);
        if jpath.exists() {
            let v = crate::journal::verify_tags(&jpath, key)?;
            if v.base_digest != entry.xxh3 {
                return Err(format!(
                    "{} is bound to a different state file (its base digest is {:016x}, this \
                     file's is {:016x})",
                    jpath.display(),
                    v.base_digest,
                    entry.xxh3
                ));
            }
            Some(v)
        } else {
            None
        }
    } else {
        None
    };
    Ok(VerifyReport {
        entry,
        quarantined,
        journal,
    })
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
        out[i] = hex_val(pair[0])? << 4 | hex_val(pair[1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("risepir-statemac-{}-{name}", std::process::id()))
    }

    fn key(b: u8) -> StateKey {
        StateKey::from_bytes(&[b; 32])
    }

    #[test]
    fn sidecar_round_trips_and_parse_is_strict() {
        let sc = Sidecar {
            key_id: key(1).key_id(),
            entries: vec![
                MacEntry {
                    xxh3: 0xdead_beef,
                    len: 99,
                    mac: [7; 32],
                },
                MacEntry {
                    xxh3: 1,
                    len: 2,
                    mac: [9; 32],
                },
            ],
        };
        assert_eq!(Sidecar::parse(&sc.encode()).unwrap(), sc);
        for bad in [
            "",
            "RPMAC2\n",
            "RPMAC1\n",
            "RPMAC1\nkey_id zz\n",
            &format!("RPMAC1\nkey_id {}\n", hex(&sc.key_id)),
            &format!("{}entry 1 2 3\n", sc.encode()),
            &format!("{}garbage\n", sc.encode()),
        ] {
            assert!(Sidecar::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn key_file_must_be_64_hex_and_owner_only() {
        let hexkey = "ab".repeat(32);
        let path = scratch("key");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, format!("{hexkey}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = StateKey::from_file(&path).unwrap_err();
            assert!(err.contains("must not be accessible"), "{err}");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
            assert!(StateKey::from_file(&path).is_err(), "group-readable");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        }
        let k = StateKey::from_file(&path).unwrap();
        assert_eq!(k.key_id(), StateKey::from_hex(&hexkey).unwrap().key_id());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        for (bad, why) in [
            (hexkey[..62].to_string(), "short"),
            (format!("{hexkey}00"), "long"),
            ("zz".repeat(32), "non-hex"),
            (format!("{hexkey}\n\n"), "two newlines"),
            (String::new(), "empty"),
        ] {
            std::fs::write(&path, &bad).unwrap();
            assert!(StateKey::from_file(&path).is_err(), "{why}");
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn different_keys_have_different_ids_and_tags() {
        assert_ne!(key(1).key_id(), key(2).key_id());
        assert_ne!(key(1).tag(&[b"x"]), key(2).tag(&[b"x"]));
        assert_eq!(
            key(1).tag(&[b"ab"]),
            key(1).tag(&[b"a", b"b"]),
            "parts concatenate"
        );
        assert!(key(1).verify(&[b"x"], &key(1).tag(&[b"x"])));
        assert!(!key(1).verify(&[b"y"], &key(1).tag(&[b"x"])));
    }

    #[test]
    fn stream_file_matches_the_state_framing() {
        let path = scratch("stream.bin");
        let body: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        let digest = xxhash_rust::xxh3::xxh3_64(&body);
        let mut file = body.clone();
        file.extend_from_slice(&digest.to_le_bytes());
        std::fs::write(&path, &file).unwrap();
        let k = key(3);
        let fm = stream_file(&k, &path).unwrap();
        assert_eq!(fm.len, file.len() as u64);
        assert_eq!(fm.stored_xxh3, digest);
        assert_eq!(fm.computed_xxh3, digest);
        assert_eq!(fm.mac, k.tag(&[STATE_DOMAIN, &file]));
        std::fs::remove_file(&path).unwrap();
    }
}
