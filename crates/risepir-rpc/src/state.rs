//! Server state persistence: one file holding everything
//! [`RisePirServer::from_parts`] needs to reassemble a mainnet deployment
//! after a restart — cells, per-segment `A` params + hints, block, item
//! count, codec widths, and whether the account set is *complete*
//! (snapshot-bootstrapped) or *partial* (`docs/deploy.md`).
//!
//! # Format (all integers little-endian)
//!
//! ```text
//! magic  b"RPST3"
//! u8     complete            (1 = complete nonzero set; 0 = partial)
//! u32×3  key_tag_bits, balance_bits, checksum_bits
//! u64    num_items
//! u64    setup_len,  then setup_len bytes   (risepir_http::wire::encode_setup)
//! u64    cells_len,  then cells_len × u32   (the store's flat cell array)
//! u64    xxh3-64 of every preceding byte    (v2 only)
//! ```
//!
//! The setup section reuses the HTTP transport's own `GET /setup` codec —
//! one codec, one set of length-validation rules, no second serializer to
//! drift. Writes go to `<path>.tmp` then rename, so a crash mid-save
//! never truncates the previous good state.
//!
//! # Why the trailing checksum (v2)
//!
//! v1's structural checks (magic, codec widths, geometry-exact cell
//! count, trailing-bytes probe, store reconstruction) catch truncation
//! and format drift, but **not a bit flip inside the cells**: a flipped
//! bit in a slot's *fingerprint* region makes the candidate-bucket scan
//! miss and the account silently reads `0x0` — the exact failure class
//! the repo's first rule forbids, delivered by a disk. The whole-file
//! xxh3 turns any storage-layer corruption into a loud
//! [`StateError::Corrupt`] at load.
//!
//! Legacy `RPST1`/`RPST2` files **no longer load**. They used to (with a
//! stderr warning) so existing deployments upgraded on their next save,
//! but the primitive's item hash has since moved `xxh3_64` -> `xxh3_128`,
//! which re-places every key while leaving the entire header byte-identical
//! — so an old file is not stale, it is *wrong*, in the one way no cheaper
//! check can see. The format version carries that lineage now: see the
//! magic match in `parse_raw`.
//!
//! # Authentication (ADR-0069)
//!
//! The trailing xxh3 is unkeyed: it catches a disk, not a forger (whoever can
//! write the file recomputes it). With a [`StateKey`] the same streaming pass
//! also computes an HMAC-SHA256 over every byte, which `load_raw` checks
//! against the detached sidecar `<path>.mac` ([`crate::state_mac`]) before a
//! single parsed value is used. The `RPST3` bytes are identical with or
//! without a key. The full policy matrix is on `load_raw` (and in ADR-0069).
//!
//! # Scale note
//!
//! At mainnet-complete scale the cells section is ~10 GB; save/load are
//! streamed through fixed 64 Ki-cell chunks, never materialising a second
//! byte-copy of the array.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use ikpir_common::{HintPatchMode, IncrementalPirBackend, IndexPirBackend, SimplePirBackend};
use risepir_http::wire;
use risepir_proto::{Backend, BlockDelta, Geometry, ValueCodec};
use risepir_server::{RisePirServer, SetupBundle};
use segmented_cuckoo::{CuckooParams, Segmented2aryCuckooKVStore, Segmented2aryScheme};

use crate::journal::{self, JournalReader, ScanStop};
use crate::state_mac::{self, StateKey};

const MAGIC_V1: &[u8; 5] = b"RPST1";
/// Superseded by [`MAGIC`] when the pinned primitive's item hash changed
/// from `xxh3_64` to `xxh3_128` — see [`parse_raw`]'s magic match for why
/// that has to invalidate every previously written file.
const MAGIC_V2: &[u8; 5] = b"RPST2";
const MAGIC: &[u8; 5] = b"RPST3";
/// Cells per streamed chunk (256 KiB of bytes at 4 B/cell).
const CHUNK_CELLS: usize = 64 * 1024;

/// The concrete server type this deployment persists.
pub type Server = RisePirServer<Segmented2aryScheme, SimplePirBackend>;

/// Arity of the concrete store type [`Server`] is compiled against
/// (`Segmented2aryScheme` / `Segmented2aryCuckooKVStore`, ADR-0034). There
/// is no associated const to read this off `Server` itself —
/// `IndexScheme::arity` is an instance method, and the scheme types carry a
/// `segment_size` field rather than a compile-time arity — so this is a
/// hand-kept mirror, pinned against a real instance of the compiled store
/// type by `store_arity_matches_the_compiled_store_type` in the tests
/// below. [`parse_raw`] compares a loaded state file's own geometry
/// against this *by name*, milliseconds after the header decodes, rather
/// than letting a mismatch surface only after the full cells array (~36 GB
/// at the complete mainnet set) has already been read and allocated, or
/// only as [`assemble`]'s `from_cells` rejection deep inside store
/// reconstruction — both of which are also true, but too late and too easy
/// to misread as disk corruption rather than a stale binary/state pairing.
const STORE_ARITY: usize = 2;

/// Everything [`load`] returns: the reassembled server plus the
/// completeness marker the JSON-RPC front end's `NotFound` policy is
/// keyed on (complete ⇒ `0x0`; partial ⇒ error — `docs/plan.md`
/// ADR-0015 only licenses `0x0`-by-absence for a *complete* set).
pub struct LoadedState {
    /// The reassembled server, bit-identical `A`/hints to the run that
    /// saved it.
    pub server: Server,
    /// Whether the persisted set was complete (snapshot-bootstrapped).
    pub complete: bool,
    /// The file's trailing whole-file xxh3 digest. Every file this binary
    /// accepts carries one: the checksum became mandatory when `RPST1`
    /// (its only optional case) stopped loading at the `xxh3_128` switch.
    /// A delta
    /// journal (`docs/adr/README.md` ADR-0026) binds itself to this
    /// digest, so `None` here means any journal sitting beside this file
    /// is unusable until the next save upgrades it to `RPST2`.
    pub digest: u64,
}

/// Errors from [`save`] / [`load`]. Strings carry enough context to
/// diagnose a bad file without a debugger; a state file that fails *any*
/// check is rejected outright — restarting from a corrupt state and
/// serving from it would be a wrong answer waiting to happen.
#[derive(Debug)]
pub enum StateError {
    /// File open/read/write/rename failure.
    Io(String),
    /// The file is not a well-formed `RPST1` state file, or its contents
    /// failed a consistency check (codec mismatch, cell-count mismatch,
    /// store reconstruction rejection).
    Corrupt(String),
    /// A key is configured (`--state-key-file`, ADR-0069) and the file is
    /// not authenticated by it: no MAC sidecar, a sidecar written with
    /// another key, or an HMAC that does not match. Never downgraded to a
    /// warning — an attacker who can edit the file can also delete the
    /// sidecar.
    Auth(String),
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(m) => write!(f, "state file I/O: {m}"),
            Self::Corrupt(m) => write!(f, "state file rejected: {m}"),
            Self::Auth(m) => write!(f, "state file authentication failed: {m}"),
        }
    }
}

impl std::error::Error for StateError {}

fn io_err(e: impl std::fmt::Display) -> StateError {
    StateError::Io(e.to_string())
}

/// `Write` adapter that folds every byte written through it into an xxh3
/// state, so [`save`] computes the trailing checksum in the same streamed
/// pass that writes the file (never a second copy of the ~10 GB cells).
/// Also counts bytes, so [`save`] can report the file size it produced
/// without a second `stat`.
struct HashingWriter<W: Write> {
    inner: W,
    hasher: xxhash_rust::xxh3::Xxh3,
    /// The keyed MAC (ADR-0069), fed the same bytes in the same pass when a
    /// key is configured.
    mac: Option<ring::hmac::Context>,
    written: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        if let Some(m) = self.mac.as_mut() {
            m.update(&buf[..n]);
        }
        self.written += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// `Read` twin of [`HashingWriter`]: everything read through it is folded
/// into the hash, so [`load`] verifies in its single streamed pass. The
/// trailing checksum itself is read via [`Self::read_unhashed`] so it is
/// excluded from its own coverage.
struct HashingReader<R: Read> {
    inner: R,
    hasher: xxhash_rust::xxh3::Xxh3,
    /// The keyed MAC (ADR-0069), fed every byte — the trailing digest
    /// included — in the same pass when a key is configured.
    mac: Option<ring::hmac::Context>,
    /// Bytes consumed so far, hashed or not — what [`parse_raw`] subtracts
    /// from the file's real length to bound every in-file size field by
    /// the bytes that are actually left.
    consumed: u64,
}

impl<R: Read> HashingReader<R> {
    fn read_unhashed(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        self.inner.read_exact(buf)?;
        if let Some(m) = self.mac.as_mut() {
            m.update(buf);
        }
        self.consumed += buf.len() as u64;
        Ok(())
    }

    /// Bytes of the input not yet consumed, given its real total length.
    fn remaining(&self, total_len: u64) -> u64 {
        total_len.saturating_sub(self.consumed)
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        if let Some(m) = self.mac.as_mut() {
            m.update(&buf[..n]);
        }
        self.consumed += n as u64;
        Ok(n)
    }
}

/// What [`save`] produced: the file's total byte size and its trailing
/// `RPST2` checksum. The checksum is what
/// [`crate::journal::JournalWriter::create`] binds a fresh journal to at
/// rotation (`docs/adr/README.md` ADR-0026), so a journal can never
/// silently extend the wrong base file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveReport {
    /// Total byte size of the file written.
    pub bytes: u64,
    /// The trailing whole-file xxh3 digest [`save`] computed while
    /// streaming the write — identical to what a subsequent [`load`]
    /// would verify.
    pub digest: u64,
    /// The HMAC-SHA256 over the whole file, computed in the same pass, when
    /// a key was supplied (ADR-0069); `None` without one.
    pub mac: Option<[u8; 32]>,
}

/// Serialize `server` (+ the completeness marker) to `path`, atomically
/// (`<path>.tmp` + rename, with the data fsynced *before* the rename so a
/// power cut cannot replace the previous good file with one whose bytes
/// never reached the disk). Always writes the current (`RPST3`,
/// checksummed) format.
///
/// With a `key` (ADR-0069) the HMAC is computed in this same streamed pass,
/// and `<path>.mac` is installed **before** the state file is renamed into
/// place: it lists the new file and the one currently on disk, so a crash
/// between the two renames leaves a state file the sidecar still vouches for.
/// The `RPST3` bytes are identical with or without a key.
pub fn save(
    server: &Server,
    codec: &ValueCodec,
    complete: bool,
    path: &Path,
    key: Option<&StateKey>,
) -> Result<SaveReport, StateError> {
    let tmp = path.with_extension("tmp");
    let (total, digest, mac) = {
        let file = File::create(&tmp).map_err(io_err)?;
        let mut w = HashingWriter {
            inner: BufWriter::new(file),
            hasher: xxhash_rust::xxh3::Xxh3::new(),
            mac: key.map(StateKey::state_context),
            written: 0,
        };

        w.write_all(MAGIC).map_err(io_err)?;
        w.write_all(&[u8::from(complete)]).map_err(io_err)?;
        for width in [codec.key_tag_bits, codec.balance_bits, codec.checksum_bits] {
            w.write_all(&width.to_le_bytes()).map_err(io_err)?;
        }
        w.write_all(&server.num_items().to_le_bytes())
            .map_err(io_err)?;

        let setup_bytes = wire::encode_setup(&server.setup());
        w.write_all(&(setup_bytes.len() as u64).to_le_bytes())
            .map_err(io_err)?;
        w.write_all(&setup_bytes).map_err(io_err)?;

        // Borrowed, never `snapshot_cells()`: at the complete mainnet set
        // the cell array is ~35 GB, so copying it here would double peak
        // RSS at exactly the moment the process is already at its largest.
        let cells = server.cells();
        w.write_all(&(cells.len() as u64).to_le_bytes())
            .map_err(io_err)?;
        let mut chunk = Vec::with_capacity(CHUNK_CELLS * 4);
        for block in cells.chunks(CHUNK_CELLS) {
            chunk.clear();
            for c in block {
                chunk.extend_from_slice(&c.to_le_bytes());
            }
            w.write_all(&chunk).map_err(io_err)?;
        }

        // Trailing checksum of everything above — written raw to the
        // inner writer (it must not fold into itself).
        let digest = w.hasher.digest();
        w.inner.write_all(&digest.to_le_bytes()).map_err(io_err)?;
        // ... but the MAC covers the digest bytes too.
        let mac = w.mac.take().map(|mut ctx| {
            ctx.update(&digest.to_le_bytes());
            state_mac::finish(ctx)
        });
        // Flush + fsync before the rename: rename is the commit point, and
        // committing data the disk has not durably accepted would let a
        // power cut destroy the *previous* good state file too. (A plain
        // process kill never needed this — the page cache survives it —
        // but the autosave path renames dozens of times a day, so the
        // rename-before-data window is no longer a once-per-deployment
        // lottery ticket.)
        let file = w.inner.into_inner().map_err(io_err)?;
        file.sync_all().map_err(io_err)?;
        (w.written + 8, digest, mac)
    };
    if let (Some(key), Some(mac)) = (key, mac) {
        // The sidecar first (module docs of `state_mac`): a crash after this
        // rename and before the state rename leaves the old state file, which
        // the sidecar still lists.
        let sidecar_path = state_mac::sidecar_path_for(path);
        let sidecar = state_mac::sidecar_for_save(
            key,
            path,
            &sidecar_path,
            state_mac::MacEntry {
                xxh3: digest,
                len: total,
                mac,
            },
        );
        state_mac::write_sidecar(&sidecar_path, &sidecar)
            .map_err(|e| StateError::Io(format!("writing {}: {e}", sidecar_path.display())))?;
    }
    std::fs::rename(&tmp, path).map_err(io_err)?;
    fsync_parent_dir(path);
    Ok(SaveReport {
        bytes: total,
        digest,
        mac,
    })
}

/// Best-effort fsync of `path`'s parent directory, for after a rename:
/// the data fsync above makes the *file* durable, but the rename itself
/// lives in the directory, and a power cut before the directory entry
/// reaches disk rolls back to the previous save. Best-effort — an error
/// (some filesystems refuse `fsync` on a directory handle) costs exactly
/// that already-documented staleness window, never correctness, and must
/// not turn every save into a failure on such a filesystem.
pub(crate) fn fsync_parent_dir(path: &Path) {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return;
    };
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
}

/// Claims `path` as this process's `--state` path, for the process
/// lifetime. Two guards, both against operator accidents rather than
/// attackers:
///
/// 1. **Sibling-suffix self-collisions.** This module derives sibling
///    paths via `with_extension` — `.journal` (rotation), `.tmp` (save
///    staging), `.lock` (this function) — and `crate::snapshot_audit`
///    derives a fourth, `.audit` (the post-bootstrap snapshot audit
///    sidecar, ADR-0040), and `crate::halt` a fifth, `.halted` (the
///    integrity-halt marker, ADR-0054), and `crate::quarantine` a sixth,
///    `.quarantine` (the quarantined-keys sidecar, ADR-0056) — so a `--state` path *already* ending in one of
///    those derives a sibling equal to itself: rotation would rename a
///    header-only journal **over the state file just saved**, a save
///    would stage into its own target, the lock's `File::create` would
///    truncate the state file outright, and an audit write would replace
///    it with a few lines of `key=value` text. Absurd inputs, one refusal
///    for the family.
///
/// 2. **A second process on the same path.** Both would stage into the
///    same `<path>.tmp` and interleave writes; whichever renames last
///    installs a torn file. The trailing checksum catches that loudly at
///    the *next* load — but only after the good file was already
///    destroyed. An advisory `try_lock` on a `<path>.lock` sidecar makes
///    the second process fail fast at startup instead. The returned
///    `File` is the lock: hold it for as long as the path is in use
///    (dropping it releases the claim).
///
/// The lock file itself stays behind (empty) after exit — advisory locks
/// die with the process, so a stale file is harmless and never blocks a
/// restart.
pub fn acquire_state_path(path: &Path) -> Result<File, StateError> {
    // Every sibling this module (or `crate::snapshot_audit`) derives via
    // `with_extension` collides with the state path itself when the path
    // already carries that extension: `.journal` (rotation would rename a
    // header-only journal over the state file), `.tmp` (the save would
    // stage *into* its own target, voiding the previous-good-file
    // atomicity), `.lock` (the `File::create` below would truncate the
    // state file), `.audit` (the snapshot-audit sidecar, ADR-0040, would
    // overwrite the state file with a few lines of text), `.halted` (the
    // integrity-halt marker, ADR-0054, would overwrite it with a JSON
    // line), `.quarantine` (the quarantine sidecar, ADR-0056, would
    // overwrite it with a short binary list), `.mac` (the keyed-MAC sidecar,
    // ADR-0069, would overwrite it with a few lines of text). One check
    // covers the whole family.
    for reserved in [
        "journal",
        "tmp",
        "lock",
        "audit",
        "halted",
        "quarantine",
        "mac",
    ] {
        if path.extension().and_then(|e| e.to_str()) == Some(reserved) {
            return Err(StateError::Io(format!(
                "--state {} ends in .{reserved}, which this server derives as a sibling file's \
                 suffix for that same path — the two would collide and destroy the state file; \
                 pick any other extension (.bin is conventional)",
                path.display()
            )));
        }
    }
    let lock_path = path.with_extension("lock");
    let lock = File::create(&lock_path).map_err(io_err)?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(e) => Err(StateError::Io(format!(
            "another process already holds {} ({e}) — two writers on one --state path would \
             interleave writes into the same {}.tmp and destroy the good state file; stop the \
             other process first (is a tmux session still running it?)",
            lock_path.display(),
            path.display()
        ))),
    }
}

/// The raw materials behind a loaded state file, from *before* store
/// reconstruction — what [`replay_journal_onto`] needs to mutate (cells,
/// hints, `num_items`, `block`) prior to the store/server being built from
/// them. `#[doc(hidden)] pub` only so the fuzz harness (`fuzz/harness/`) can
/// build one and drive [`replay_journal_onto`] directly (the crate is
/// `publish = false`, and [`load_bytes`] is already `pub` for the same
/// reason); nothing else outside this crate should depend on a state file's
/// insides this raw — [`load`] / [`load_bytes`] still return the fully
/// assembled [`LoadedState`] they always have.
#[doc(hidden)]
pub struct RawState {
    pub cells: Vec<u32>,
    pub setup: SetupBundle<SimplePirBackend>,
    pub num_items: u64,
    pub complete: bool,
    pub digest: u64,
    /// The file's total length, as read.
    pub file_len: u64,
    /// The HMAC over the file's bytes, when [`parse_raw`] was given a key —
    /// not yet checked against any sidecar.
    pub mac: Option<[u8; 32]>,
}

/// Read a state file back into a running server. `config` must be the
/// same backend config the deployment always uses (it only matters for a
/// later `full_rebuild`); `codec` must match the widths recorded in the
/// file — a mismatch means the operator changed the value encoding
/// between runs, which silently breaks every stored slot, so it is
/// rejected loudly instead.
///
/// With a `key` (ADR-0069) the file must also be authenticated by its
/// `<path>.mac` sidecar (policy matrix: ADR-0069).
pub fn load(
    path: &Path,
    config: ikpir_common::SimpleConfig,
    codec: &ValueCodec,
    key: Option<&StateKey>,
) -> Result<LoadedState, StateError> {
    let raw = load_raw(path, codec, key)?;
    assemble(raw, config, *codec)
}

/// [`load`] over an in-memory byte slice — what the state-file fuzz
/// target drives, and handy in tests. Identical validation to [`load`].
pub fn load_bytes(
    bytes: &[u8],
    config: ikpir_common::SimpleConfig,
    codec: &ValueCodec,
) -> Result<LoadedState, StateError> {
    let raw = parse_raw(bytes, bytes.len() as u64, codec, None)?;
    assemble(raw, config, *codec)
}

/// [`load_bytes`]' twin that stops short of store reconstruction, over an
/// in-memory slice: how the journal-replay fuzz harness builds its
/// [`RawState`] without touching the file system. Identical validation to
/// [`load`]; `#[doc(hidden)]` for the same reason as [`RawState`].
#[doc(hidden)]
pub fn load_raw_bytes(bytes: &[u8], codec: &ValueCodec) -> Result<RawState, StateError> {
    parse_raw(bytes, bytes.len() as u64, codec, None)
}

/// Crate-visible twin of [`load`] that stops short of store
/// reconstruction — the entry point [`load_with_journal_restore`] uses so
/// it can mutate the raw cells/hints before any store exists.
///
/// The authentication policy (ADR-0069), in full:
///
/// | key | sidecar | outcome |
/// |---|---|---|
/// | no  | no  | today's behaviour: the xxh3 only |
/// | no  | yes | loads, with a warning that authenticity was not checked |
/// | yes | no  | **error** — never silently accepted, deleting the sidecar must not downgrade the check |
/// | yes | yes, matching | loads |
/// | yes | yes, other key / no entry for this file / wrong HMAC | **error**, saying which |
///
/// The sidecar's key id is checked before the (long) read, so a wrong key
/// fails in milliseconds; the HMAC is checked as soon as the streaming pass
/// ends, before the caller can use a single parsed byte.
pub(crate) fn load_raw(
    path: &Path,
    codec: &ValueCodec,
    key: Option<&StateKey>,
) -> Result<RawState, StateError> {
    let sidecar = begin_load(path, key)?;
    let file = File::open(path).map_err(io_err)?;
    let total_len = file.metadata().map_err(io_err)?.len();
    let raw = parse_raw(BufReader::new(file), total_len, codec, key)?;
    if let (Some(key), Some(sidecar)) = (key, sidecar.as_ref()) {
        let mac = raw
            .mac
            .as_ref()
            .expect("parse_raw computes the MAC whenever it is given a key");
        state_mac::check_entry(key, sidecar, raw.digest, raw.file_len, mac)
            .map_err(StateError::Auth)?;
    }
    Ok(raw)
}

/// The policy's pre-read half: with a key, the sidecar must exist and name
/// this key; without one, a sidecar's mere presence is a warning.
fn begin_load(
    path: &Path,
    key: Option<&StateKey>,
) -> Result<Option<state_mac::Sidecar>, StateError> {
    let sidecar_path = state_mac::sidecar_path_for(path);
    let Some(key) = key else {
        if sidecar_path.exists() {
            logln!(
                "risepir-rpc: WARNING: {} exists but no --state-key-file is configured; the state \
                 file's authenticity is NOT checked",
                sidecar_path.display()
            );
        }
        return Ok(None);
    };
    let Some(sidecar) = state_mac::read_sidecar(&sidecar_path).map_err(StateError::Auth)? else {
        return Err(StateError::Auth(format!(
            "a state key is configured but {} does not exist, so this file cannot be \
             authenticated. If the file is yours, authenticate it once with `risepir-rpc \
             state-sign --state {} --state-key-file <key>` (with the server stopped); if you did \
             not expect this, the sidecar may have been deleted to disable the check",
            sidecar_path.display(),
            path.display()
        )));
    };
    state_mac::check_key_id(key, &sidecar).map_err(StateError::Auth)?;
    Ok(Some(sidecar))
}

/// Rejects a state file whose stored geometry is not the one this binary
/// would build (ADR-0042).
///
/// [`parse_raw`] already refuses a mismatched **arity** ([`STORE_ARITY`],
/// ADR-0034) and a mismatched **[`ValueCodec`]** field-by-field from the
/// header. This closes the rest: `bucket_size`, `fingerprint_bits` and
/// `plaintext_bits` all ride in the file's own setup bundle, and until this
/// check existed they were only validated for self-consistency against
/// `cells_len` — so a file written at one `(bucket_size, f, pb)` loaded
/// happily into a binary compiled for another.
///
/// That is **not** a wrong-answer bug: the store, `GET /setup` and every
/// client all take the geometry from the file, so the deployment stays
/// internally consistent. It is a *silent wrong operating point* — the same
/// class as ADR-0034's arity trap and the partial-state-file trap, and the
/// exact mode by which a geometry decision can be believed-deployed and not
/// be. Erroring is fine; silence is not.
///
/// Two things this deliberately does not do:
///
/// - **It does not pin `num_buckets`.** That legitimately varies with
///   `--partial-capacity`, so the expected geometry is derived *at the
///   file's own* `num_buckets` — the guard asks "would this binary have
///   built this geometry at this size?", not "is this the deployment size?".
/// - **It does not hardcode `plaintext_bits`.** The expectation comes from
///   [`Geometry::for_num_buckets`], the same selector
///   `Geometry::for_accounts` uses on the bootstrap path, so if the pinned
///   primitive ever retunes that selector this guard tracks it instead of
///   going stale. That is the case worth guarding against: a `pb` that
///   moves under a binary nobody edited.
fn check_geometry_lineage(params: &CuckooParams, codec: &ValueCodec) -> Result<(), StateError> {
    let expected = Geometry::for_num_buckets(
        params.num_buckets,
        STORE_ARITY as u32,
        crate::mainnet::BUCKET_SIZE,
        crate::mainnet::FINGERPRINT_BITS,
        codec,
        Backend::Simple,
    )
    .map_err(|e| {
        StateError::Corrupt(format!(
            "state file declares num_buckets {}, which is not a geometry this binary can \
             describe: {e}",
            params.num_buckets
        ))
    })?;

    if params.bucket_size == expected.bucket_size
        && params.fingerprint_bits == expected.fingerprint_bits
        && params.plaintext_bits == expected.plaintext_bits
    {
        return Ok(());
    }
    Err(StateError::Corrupt(format!(
        "state file geometry is (bucket_size {}, fingerprint_bits {}, plaintext_bits {}) but \
         this binary derives (bucket_size {}, fingerprint_bits {}, plaintext_bits {}) at that \
         file's own num_buckets ({}) — this is not disk corruption, it is an intact state file \
         from a previous geometry lineage (ADR-0042); move the --state file aside and \
         re-bootstrap from a fresh snapshot (do not restore from backup, the file itself is fine)",
        params.bucket_size,
        params.fingerprint_bits,
        params.plaintext_bits,
        expected.bucket_size,
        expected.fingerprint_bits,
        expected.plaintext_bits,
        params.num_buckets,
    )))
}

/// Ceiling on a persisted `lwe_dim`. A parameter, not a count, so there is
/// no file-derived bound to compare it with; `2^16` is 50x the deployed 1275
/// and 128x the largest the tests use. `lwe_dim` is deliberately **not**
/// compared with the runtime `SimpleConfig`: `time-setup` loads with the
/// default config whatever the file was written with, and the file's value
/// is the authoritative one.
const MAX_LWE_DIM: u32 = 1 << 16;

fn alloc_err(bytes: usize, what: &str) -> StateError {
    StateError::Io(format!("cannot allocate {bytes} bytes for the {what}"))
}

/// Reads exactly `len` bytes into a fresh `Vec`, reserving with
/// `try_reserve_exact` and filling chunk by chunk, so an allocation the
/// allocator refuses is a [`StateError`] rather than an abort and every
/// byte is written once. `len` must already be bounded by the caller.
fn read_exact_bytes(r: &mut impl Read, len: usize, what: &str) -> Result<Vec<u8>, StateError> {
    let mut v: Vec<u8> = Vec::new();
    v.try_reserve_exact(len).map_err(|_| alloc_err(len, what))?;
    let mut chunk = [0u8; 64 * 1024];
    while v.len() < len {
        let take = (len - v.len()).min(chunk.len());
        r.read_exact(&mut chunk[..take]).map_err(io_err)?;
        v.extend_from_slice(&chunk[..take]);
    }
    Ok(v)
}

/// Cross-checks the store parameters the setup section carries against the
/// codec and the file's own item count, before anything is sized from them:
/// `value_bits` must be the codec's (otherwise `Server::from_parts` panics
/// on a byte-width mismatch, or — at an equal byte width — silently changes
/// `cells_per_slot`), `num_buckets` must be the power of two `from_cells`
/// requires (it is otherwise first checked *after* the cells are read), and
/// `num_items` cannot exceed the number of slots.
///
/// Runs after [`check_geometry_lineage`], which has already pinned
/// `bucket_size`, `fingerprint_bits` and `plaintext_bits`, so
/// `cells_per_slot` below cannot divide by zero or overflow.
fn check_store_params(
    params: &CuckooParams,
    codec: &ValueCodec,
    num_items: u64,
) -> Result<(), StateError> {
    if params.value_bits != codec.value_bits() {
        return Err(StateError::Corrupt(format!(
            "state file declares value_bits {} but the configured codec encodes {} bits",
            params.value_bits,
            codec.value_bits()
        )));
    }
    if params.num_buckets < 2 || !params.num_buckets.is_power_of_two() {
        return Err(StateError::Corrupt(format!(
            "state file declares num_buckets {}, which is not a power of two >= 2",
            params.num_buckets
        )));
    }
    let slots = u64::from(params.num_buckets) * u64::from(params.bucket_size);
    if num_items > slots {
        return Err(StateError::Corrupt(format!(
            "state file declares {num_items} items but its geometry has only {slots} slots"
        )));
    }
    Ok(())
}

/// Re-derives every per-segment backend parameter from the file's own
/// geometry and requires the stored one to be equal: `n_rows`, `row_width`,
/// the per-segment `plaintext_bits`, and the reshape `(k, R, C)`. Until this
/// existed the setup section was trusted as written, and
/// `Server::from_parts` sizes the public matrix `A` (`R x lwe_dim` cells)
/// straight from it, so a self-consistent-looking file could request
/// terabytes after its checksum passed. With the reshape equal to the
/// derived one, `R` is bounded by the geometry, and since the hint
/// (`lwe_dim x C` words, already tied to the file's real length by
/// `decode_setup`) is about as large as `A`, `A` is bounded by the file too.
///
/// `lwe_dim` gets a hard ceiling ([`MAX_LWE_DIM`]); `sigma` is already
/// validated finite and positive by `decode_setup`.
///
/// The reshape is the checked [`risepir_proto::try_reshape_dims`], pinned
/// against the pinned primitive's own `server_setup` output by
/// `reshape_rederivation_matches_server_setup`.
fn check_backend_params(
    params: &CuckooParams,
    backend: &[ikpir_common::backend::simple::SimpleServerParams],
) -> Result<(), StateError> {
    let bad = |segment: usize, field: &str, found: u64, expected: u64| {
        StateError::Corrupt(format!(
            "state file backend params, segment {segment}: {field} is {found} but the file's own              geometry implies {expected}"
        ))
    };
    if backend.len() != params.arity() {
        return Err(StateError::Corrupt(format!(
            "state file has {} backend segments for an arity-{} geometry",
            backend.len(),
            params.arity()
        )));
    }
    let n_rows = params.segment_size();
    let row_width = params
        .bucket_size
        .checked_mul(params.cells_per_slot())
        .ok_or_else(|| StateError::Corrupt("the geometry's row width overflows u32".to_string()))?;
    let (k, reshape_rows, reshape_row_width) = risepir_proto::try_reshape_dims(n_rows, row_width)
        .ok_or_else(|| {
        StateError::Corrupt(format!(
            "the geometry ({n_rows} rows of {row_width} cells) has no valid reshape"
        ))
    })?;
    for (j, sp) in backend.iter().enumerate() {
        for (field, found, expected) in [
            ("n_rows", sp.n_rows, n_rows),
            ("row_width", sp.row_width, row_width),
            (
                "plaintext_bits",
                sp.params.plaintext_bits,
                params.plaintext_bits,
            ),
            ("k", sp.k, k),
            ("reshape_rows", sp.reshape_rows, reshape_rows),
            ("reshape_row_width", sp.reshape_row_width, reshape_row_width),
        ] {
            if found != expected {
                return Err(bad(j, field, u64::from(found), u64::from(expected)));
            }
        }
        if sp.params.lwe_dim > MAX_LWE_DIM {
            return Err(StateError::Corrupt(format!(
                "state file backend params, segment {j}: lwe_dim {} exceeds the ceiling of                  {MAX_LWE_DIM}",
                sp.params.lwe_dim
            )));
        }
    }
    Ok(())
}

/// The single decode path behind [`load`] / [`load_bytes`] / [`load_raw`].
/// `total_len` is the input's real size, used to bound every
/// header-declared length *before* it sizes an allocation — a corrupt or
/// hostile file must produce a clean [`StateError`], never an OOM (the
/// repo's validate-every-length rule applies to state files too, not just
/// the network). Also rejects a state file of the wrong arity lineage (see
/// [`STORE_ARITY`]) or of any other mismatched geometry (see
/// [`check_geometry_lineage`]) right after the header decodes, before the
/// cells section is even read, let alone allocated. Stops short of store
/// reconstruction — see [`RawState`] and [`assemble`].
///
/// With a `key` it folds the HMAC into the same single pass and returns it in
/// [`RawState::mac`]; matching it to a sidecar is the caller's job
/// ([`load_raw`]).
fn parse_raw(
    reader: impl Read,
    total_len: u64,
    codec: &ValueCodec,
    key: Option<&StateKey>,
) -> Result<RawState, StateError> {
    let mut r = HashingReader {
        inner: reader,
        hasher: xxhash_rust::xxh3::Xxh3::new(),
        mac: key.map(StateKey::state_context),
        consumed: 0,
    };

    let mut magic = [0u8; 5];
    r.read_exact(&mut magic).map_err(io_err)?;
    match &magic {
        m if m == MAGIC => {}
        // The one geometry-invisible invalidation. When the primitive's item
        // hash moved `xxh3_64` -> `xxh3_128` (IKPIR `0f3b99b`), the primary
        // bucket index and the fingerprint started coming from a *different*
        // digest, so every key now lands somewhere else. Nothing in the
        // header changes: arity, `ValueCodec`, `bucket_size`,
        // `fingerprint_bits`, `plaintext_bits` and `num_buckets` are all
        // byte-identical across the switch, so neither `STORE_ARITY` nor
        // `check_geometry_lineage` can see it — and an old file would load
        // clean and then miss on every lookup, answering `0x0` for accounts
        // that exist (a complete set treats absence as zero, ADR-0015). That
        // is the silent wrong answer this repo forbids outright, so the file
        // format's own version is what has to carry the lineage: `RPST3` is
        // written only by `xxh3_128` builds, and `RPST1`/`RPST2` are refused
        // here, before a single cell is read.
        m if m == MAGIC_V1 || m == MAGIC_V2 => {
            let version = if m == MAGIC_V1 { "RPST1" } else { "RPST2" };
            return Err(StateError::Corrupt(format!(
                "state file is {version}, written before the primitive's item hash changed from \
                 xxh3_64 to xxh3_128 — every key hashes to a different bucket now, so these cells \
                 no longer describe a filter this binary can read, and loading them would miss on \
                 every lookup (answering 0x0 for accounts that exist). This is not disk \
                 corruption, and the geometry is unchanged, which is exactly why nothing cheaper \
                 catches it; move the --state file aside and re-bootstrap from a fresh snapshot \
                 (do not restore from backup, the file itself is fine)"
            )));
        }
        _ => {
            return Err(StateError::Corrupt(
                "bad magic (not an RPST1/RPST2/RPST3 state file)".to_string(),
            ));
        }
    };
    let mut flag = [0u8; 1];
    r.read_exact(&mut flag).map_err(io_err)?;
    let complete = match flag[0] {
        0 => false,
        1 => true,
        other => {
            return Err(StateError::Corrupt(format!(
                "bad completeness flag {other}"
            )))
        }
    };

    let mut widths = [0u32; 3];
    for w in &mut widths {
        *w = read_u32(&mut r)?;
    }
    let file_codec = ValueCodec {
        key_tag_bits: widths[0],
        balance_bits: widths[1],
        checksum_bits: widths[2],
    };
    if file_codec != *codec {
        return Err(StateError::Corrupt(format!(
            "value codec mismatch: file has key_tag/balance/checksum = {}/{}/{} bits, \
             deployment configured {}/{}/{}",
            widths[0],
            widths[1],
            widths[2],
            codec.key_tag_bits,
            codec.balance_bits,
            codec.checksum_bits
        )));
    }

    let num_items = read_u64(&mut r)?;

    let setup_len = read_u64(&mut r)?;
    // Bound by the bytes the file still has before allocating: a header
    // claiming more than what is left — the setup bytes, the `cells_len`
    // field (8) and the trailing checksum (8) must all still fit — is
    // corruption, not an allocation.
    let after_setup_len = r.remaining(total_len);
    if setup_len > after_setup_len.saturating_sub(16) {
        return Err(StateError::Corrupt(format!(
            "setup_len {setup_len} exceeds the file's remaining size ({after_setup_len} bytes \
             left, 16 of them reserved for the cells_len field and the checksum)"
        )));
    }
    let setup_len = usize::try_from(setup_len)
        .map_err(|_| StateError::Corrupt("setup_len overflow".to_string()))?;
    let setup_bytes = read_exact_bytes(&mut r, setup_len, "setup section")?;
    let setup = wire::decode_setup(&setup_bytes)
        .map_err(|e| StateError::Corrupt(format!("setup section: {e}")))?;
    let params = setup.params;
    if params.arity() != STORE_ARITY {
        return Err(StateError::Corrupt(format!(
            "state file geometry is arity {} but this binary is compiled for arity {STORE_ARITY} \
             (ADR-0034) — this is not disk corruption, it is an intact state file from a previous \
             geometry lineage; move the --state file aside and re-bootstrap from a fresh snapshot \
             (do not restore from backup, the file itself is fine)",
            params.arity(),
        )));
    }
    check_geometry_lineage(&params, codec)?;
    check_store_params(&params, codec, num_items)?;
    check_backend_params(&params, &setup.backend_params)?;

    let cells_len = read_u64(&mut r)?;
    // Both sides of a geometry-versus-`cells_len` comparison come from the
    // file, so on their own they prove nothing about how much memory the
    // file may ask for. The real bound is the file's own length: the
    // cells, then the 8-byte checksum, are exactly what is left — and that
    // equality is also what makes a short or over-long tail a rejection
    // *before* the cell array is allocated, not an `UnexpectedEof` after.
    let tail = r.remaining(total_len);
    let implied_tail = cells_len.checked_mul(4).and_then(|c| c.checked_add(8));
    if implied_tail != Some(tail) {
        return Err(StateError::Corrupt(format!(
            "cells_len {cells_len} implies a tail of cells plus the 8-byte checksum of {} bytes, \
             but the file has {tail} bytes left",
            implied_tail.map_or_else(|| "more than u64::MAX".to_string(), |n| n.to_string())
        )));
    }
    let expected = u64::from(params.num_buckets)
        .checked_mul(u64::from(params.bucket_size))
        .and_then(|v| v.checked_mul(u64::from(params.cells_per_slot())))
        .ok_or_else(|| {
            StateError::Corrupt("the geometry's cell count overflows u64".to_string())
        })?;
    if cells_len != expected {
        return Err(StateError::Corrupt(format!(
            "cells_len {cells_len} does not match the setup section's geometry ({expected} cells)"
        )));
    }
    let cells_len = usize::try_from(cells_len)
        .map_err(|_| StateError::Corrupt("cells_len overflow".to_string()))?;
    // `try_reserve_exact`, so an allocator that cannot satisfy a legitimate
    // but oversized file is a `StateError`, never a process abort; the
    // length is already bounded by the file's own size.
    let mut cells: Vec<u32> = Vec::new();
    cells
        .try_reserve_exact(cells_len)
        .map_err(|_| alloc_err(cells_len.saturating_mul(4), "cell array"))?;
    let mut buf = vec![0u8; CHUNK_CELLS * 4];
    while cells.len() < cells_len {
        let take = (cells_len - cells.len()).min(CHUNK_CELLS);
        let bytes = &mut buf[..take * 4];
        r.read_exact(bytes).map_err(io_err)?;
        cells.extend(
            bytes
                .chunks_exact(4)
                .map(|four| u32::from_le_bytes([four[0], four[1], four[2], four[3]])),
        );
    }

    // The whole-file xxh3 covers every byte read so far. Read the stored
    // digest *unhashed* (it cannot cover itself) and compare.
    //
    // Unconditional since `RPST1`/`RPST2` stopped loading (see the magic
    // match): every file this binary accepts carries the checksum.
    let digest = {
        let computed = r.hasher.digest();
        let mut stored = [0u8; 8];
        r.read_unhashed(&mut stored).map_err(io_err)?;
        let stored = u64::from_le_bytes(stored);
        if computed != stored {
            return Err(StateError::Corrupt(format!(
                "whole-file checksum mismatch (stored {stored:#018x}, computed {computed:#018x}) — \
                 the file is corrupt; restore from backup or re-bootstrap"
            )));
        }
        computed
    };

    let mac = r.mac.take().map(state_mac::finish);

    // Anything after the cells (+ v2 checksum) is corruption, same
    // posture as the wire codecs' TrailingBytes.
    let mut probe = [0u8; 1];
    match r.read(&mut probe) {
        Ok(0) => {}
        Ok(_) => {
            return Err(StateError::Corrupt(
                "trailing bytes after cells section".to_string(),
            ))
        }
        Err(e) => return Err(io_err(e)),
    }

    Ok(RawState {
        cells,
        setup,
        num_items,
        complete,
        digest,
        file_len: total_len,
        mac,
    })
}

/// Assembles a [`LoadedState`] from [`RawState`]'s parts: reconstructs the
/// store via `Segmented2aryCuckooKVStore::from_cells` and the server via
/// [`Server::from_parts`]. Shared by the plain load path ([`load_from`])
/// and the journal-restore path ([`load_with_journal_restore`]), which
/// mutates `cells` / `setup.hints` / `num_items` / `setup.block` in place
/// before calling this.
///
/// `from_cells` itself also rejects a `scheme_kind` that does not match
/// `Segmented2aryScheme` (`InvalidParams("scheme_kind mismatch: ...")`,
/// which would surface here as `StateError::Corrupt("store reconstruction:
/// ...")`) — but by the time either caller reaches this function,
/// [`parse_raw`]'s [`STORE_ARITY`] check has already refused a mismatched
/// state file, in milliseconds and before the cells array was even
/// allocated. This is defense in depth, not the primary guard (ADR-0034).
pub(crate) fn assemble(
    raw: RawState,
    config: ikpir_common::SimpleConfig,
    codec: ValueCodec,
) -> Result<LoadedState, StateError> {
    let store = Segmented2aryCuckooKVStore::from_cells(raw.cells, raw.setup.params, raw.num_items)
        .map_err(|e| StateError::Corrupt(format!("store reconstruction: {e:?}")))?;
    let server = Server::from_parts(
        store,
        config,
        codec,
        raw.setup.backend_params,
        raw.setup.hints,
        raw.setup.block,
    );
    Ok(LoadedState {
        server,
        complete: raw.complete,
        digest: raw.digest,
    })
}

/// Errors from [`load_with_journal_restore`] — distinguishes the two
/// failure classes `docs/adr/README.md` ADR-0026 requires.
#[derive(Debug)]
pub enum RestoreError {
    /// The base state file itself failed to load — identical to a plain
    /// [`load`] failure; the journal was never reached.
    State(StateError),
    /// Every *pre-apply* check on a journal record passed (it decoded
    /// cleanly, its checksum matched, its height was contiguous) but
    /// actually **applying** it — the `0 <= cell + delta < p` bound, or a
    /// geometry mismatch this base's segments cannot even index — failed.
    /// Deliberately not treated as "stop and use the good prefix": the
    /// in-memory cells this replay was mutating are now torn mid-block,
    /// and there is no good prefix to fall back to from inside this
    /// function. The caller (`mainnet.rs`) runs this before serving
    /// starts, so refusing to proceed at all is the honest response —
    /// never serve from it (ADR-0026 rule 3).
    ApplyFailure(String),
}

impl std::fmt::Display for RestoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // `State` can originate either from the base file itself
            // (before the journal is even opened — `--no-journal-restore`
            // would hit the identical failure) or from `assemble`
            // *after* a structurally-valid journal has been replayed onto
            // it (where `--no-journal-restore` genuinely is the fix,
            // ADR-0037). This function cannot tell those apart from here,
            // but naming the flag costs an operator nothing in the first
            // case (the same error recurs, now unambiguously pointing at
            // the base file) and fixes the second, so it is named either
            // way.
            Self::State(e) => write!(
                f,
                "{e} — if this happened while --journal-restore was replaying the journal onto the \
                 base, restart with --no-journal-restore to load the base state file alone, without \
                 the journal, and confirm whether the base file or the journal is at fault"
            ),
            Self::ApplyFailure(m) => write!(
                f,
                "journal replay apply-time failure: {m} — the journal is the suspect, not the base \
                 file; restart with --no-journal-restore to load the base state file alone (the \
                 journal is left on disk, untouched, for inspection)"
            ),
        }
    }
}

impl std::error::Error for RestoreError {}

impl From<StateError> for RestoreError {
    fn from(e: StateError) -> Self {
        Self::State(e)
    }
}

/// What a successful [`load_with_journal_restore`] produced, beyond the
/// assembled [`LoadedState`] itself.
pub struct RestoredState {
    /// The assembled server: at the journal's final replayed height, or
    /// the base's own height if nothing was replayed.
    pub loaded: LoadedState,
    /// How many journal records were successfully replayed (`0` if there
    /// was no journal, it did not match this base, or its header was
    /// corrupt — all of which degrade gracefully to the base alone).
    pub replayed: u64,
    /// The base height *before* replay — for the startup log line's
    /// "(base was B)".
    pub base_block: u64,
    /// The most recent replayed deltas, oldest first, capped at the
    /// caller's `ring_capacity` — exactly what
    /// [`risepir_http::NodeState::seed_history`] needs so `GET /delta` and
    /// `GET /sync` cover the replayed tail immediately.
    pub tail_deltas: Vec<BlockDelta>,
    /// `Some((valid_end_offset, last_valid_height))` a fresh
    /// [`crate::journal::JournalWriter::adopt`] call should resume from —
    /// `None` when no journal was actually consulted (nothing to adopt;
    /// the next save's rotation starts a fresh one).
    pub adopt_at: Option<(u64, u64)>,
    /// Why the journal scan stopped, if a journal was consulted at all.
    pub scan_stop: Option<ScanStop>,
    /// Wall-clock time spent actually replaying records onto the raw
    /// cells/hints (ADR-0037) — deliberately excludes both the base
    /// file's own read (`load_raw`, above; often the dominant cost at the
    /// complete mainnet set, and this change does nothing to shrink it)
    /// and the final store-assembly step, so the number the startup log's
    /// "journal replayed ... in Ns" line reports is never inflated by
    /// costs the journal itself has no bearing on. `Duration::ZERO` when
    /// no journal was consulted (mirrors [`Self::replayed`] being `0` in
    /// that case).
    pub replay_elapsed: Duration,
}

/// Applies one block's per-segment cell deltas directly to a flat cell
/// array, enforcing `0 <= cell + delta < p` per cell (`p = 2^plaintext_bits`)
/// — the same bound `docs/adr/README.md` ADR-0005 licenses for the wire
/// codec, checked here because replay mutates cells directly rather than
/// going through the store's own key-addressed ops.
fn apply_delta_in_place(
    cells: &mut [u32],
    params: &CuckooParams,
    delta: &BlockDelta,
) -> Result<(), String> {
    let segment_size = params.segment_size();
    let row_width = params.bucket_size * params.cells_per_slot();
    let seg_cells = segment_size as usize * row_width as usize;
    let modulus: i64 = 1i64 << params.plaintext_bits;

    for (j, seg_deltas) in delta.per_segment.iter().enumerate() {
        if seg_deltas.is_empty() {
            continue;
        }
        let start = j * seg_cells;
        let end = start + seg_cells;
        let Some(slice) = cells.get_mut(start..end) else {
            return Err(format!(
                "segment {j} is out of bounds for this base's geometry"
            ));
        };
        for (row, edits) in seg_deltas {
            // Bound the row itself, before looking at its edits. The
            // per-cell `get_mut` below only bounds a row that has at least
            // one edit, so an edit-free out-of-range row would otherwise
            // pass here and reach the hint patch (`server_patch_hint`),
            // which asserts `row < n_rows` (a panic in debug builds, an
            // out-of-range row in the replayed `tail_deltas` that seed
            // `GET /delta` in release builds). The record checksum is
            // unkeyed, so the row index is as attacker-chosen as any
            // other field.
            if *row >= segment_size {
                return Err(format!(
                    "row {row} >= segment size {segment_size} in segment {j}"
                ));
            }
            let row_base = *row as usize * row_width as usize;
            for (offset, cell_delta) in edits {
                // The segment-slice bound below cannot catch an offset
                // that walks past this row's end but stays inside the
                // segment — that would silently edit a *neighbouring
                // row's* cell, which is a wrong-balance channel, not a
                // crash. Only checksum-valid records from a buggy writer
                // could carry one (the codec has no row_width to check
                // against), which is exactly why replay re-checks it
                // here instead of trusting writer-side invariants.
                if u32::from(*offset) >= row_width {
                    return Err(format!(
                        "cell offset {offset} >= row width {row_width} in segment {j} row {row} — \
                         this record would edit a neighbouring row"
                    ));
                }
                let idx = row_base + *offset as usize;
                let Some(cell) = slice.get_mut(idx) else {
                    return Err(format!(
                        "cell index {idx} is out of bounds within segment {j}"
                    ));
                };
                let updated = i64::from(*cell) + *cell_delta;
                if updated < 0 || updated >= modulus {
                    return Err(format!(
                        "applying delta {cell_delta} to a cell valued {cell} in segment {j} row {row} \
                         violates 0 <= cell < 2^{} — the in-memory state is now torn mid-block",
                        params.plaintext_bits
                    ));
                }
                *cell = updated as u32;
            }
        }
    }
    Ok(())
}

/// What [`replay_journal_onto`] produced.
#[doc(hidden)]
pub struct Replayed {
    /// How many records were applied.
    pub replayed: u64,
    /// The most recent applied deltas, oldest first, capped at the caller's
    /// `ring_capacity`.
    pub tail: Vec<BlockDelta>,
    /// Wall-clock time spent applying records (ADR-0037) — excludes the
    /// one-off expansion of the per-segment hint material that precedes it,
    /// exactly as the timer it replaced did.
    pub elapsed: Duration,
}

/// Applies every valid record `reader` yields onto `raw`'s cells, hints,
/// item count and block, in order — the replay loop of
/// [`load_with_journal_restore`], carved out so the journal-replay fuzz
/// target can drive it on a tiny real [`RawState`] (`#[doc(hidden)] pub` for
/// that reason alone; production code reaches it only through
/// [`load_with_journal_restore`]).
///
/// The caller has already matched the journal header against `raw`
/// (`base_digest` and `base_block`); this function trusts nothing else a
/// record carries: `num_items_after` is bounded by the slot count, and every
/// cell edit is bounds- and range-checked by [`apply_delta_in_place`].
///
/// # Errors
///
/// [`RestoreError::ApplyFailure`] on a record that passed the reader's
/// pre-apply checks but cannot be applied — `raw` is then torn mid-block
/// and must not be used.
#[doc(hidden)]
pub fn replay_journal_onto<R: Read>(
    raw: &mut RawState,
    reader: &mut JournalReader<R>,
    ring_capacity: usize,
) -> Result<Replayed, RestoreError> {
    let material: Vec<_> = raw
        .setup
        .backend_params
        .iter()
        .map(SimplePirBackend::expand_hint_material)
        .collect();

    let mut tail: std::collections::VecDeque<BlockDelta> = std::collections::VecDeque::new();
    let mut replayed = 0u64;
    // Timed separately from the base file's read and from store assembly
    // (ADR-0037): this is specifically what the startup log's "journal
    // replayed ... in Ns" line reports, so that number is never inflated by
    // the (usually much larger, at the complete mainnet set) cost of reading
    // the base file — a cost this feature does nothing to reduce.
    let replay_started = Instant::now();

    // The record checksum is unkeyed, so `num_items_after` is as
    // attacker-chosen as the rest of the record; no store holds more items
    // than slots.
    let slots = u64::from(raw.setup.params.num_buckets) * u64::from(raw.setup.params.bucket_size);

    for rec in reader.by_ref() {
        if rec.num_items_after > slots {
            return Err(RestoreError::ApplyFailure(format!(
                "block {} claims {} items but the base's geometry has only {slots} slots",
                rec.delta.block, rec.num_items_after
            )));
        }
        apply_delta_in_place(&mut raw.cells, &raw.setup.params, &rec.delta)
            .map_err(RestoreError::ApplyFailure)?;
        for (j, seg_deltas) in rec.delta.per_segment.iter().enumerate() {
            if !seg_deltas.is_empty() {
                SimplePirBackend::server_patch_hint(
                    &raw.setup.backend_params[j],
                    &material[j],
                    &mut raw.setup.hints[j],
                    seg_deltas,
                    HintPatchMode::EntryLevel,
                );
            }
        }
        raw.num_items = rec.num_items_after;
        raw.setup.block = rec.delta.block;
        replayed += 1;
        tail.push_back(rec.delta);
        while tail.len() > ring_capacity {
            tail.pop_front();
        }
    }
    Ok(Replayed {
        replayed,
        tail: tail.into_iter().collect(),
        elapsed: replay_started.elapsed(),
    })
}

/// Loads `path` and, if its journal (`crate::journal::journal_path_for(path)`)
/// exists and its header matches this base's digest, replays every valid
/// record onto the raw cells/hints *before* the store is constructed —
/// the `--journal-restore` path (`docs/adr/README.md` ADR-0026). A
/// missing/non-matching/header-corrupt journal, or a legacy (digest-less)
/// base file, degrades to exactly [`load`]'s result (`replayed: 0`,
/// `tail_deltas` empty, `adopt_at: None`) — restoring is opportunistic,
/// never a hard requirement of loading successfully.
///
/// # Errors
///
/// [`RestoreError::State`] wraps any plain load failure (identical to
/// calling [`load`] directly — the journal is never reached).
/// [`RestoreError::ApplyFailure`] if a record that passed every pre-apply
/// check (decode, checksum, height continuity) then failed to actually
/// apply — see that variant's docs; this is the one failure this function
/// cannot itself recover from, by design.
pub fn load_with_journal_restore(
    path: &Path,
    config: ikpir_common::SimpleConfig,
    codec: &ValueCodec,
    ring_capacity: usize,
    key: Option<&StateKey>,
) -> Result<RestoredState, RestoreError> {
    let mut raw = load_raw(path, codec, key)?;
    let base_block = raw.setup.block;
    let journal_path = journal::journal_path_for(path);

    let plaintext_bits = raw.setup.params.plaintext_bits;
    let arity = raw.setup.params.arity() as u32;
    // Collapses every "nothing to replay" case (missing journal, corrupt
    // header, or a header that names a different base) into one `None` —
    // all handled identically below. The base is always digest-bearing
    // now: the digest-less case was `RPST1`, which stopped loading at the
    // `xxh3_128` switch.
    let opened = (|| {
        let file = File::open(&journal_path).ok()?;
        let total_len = file.metadata().ok()?.len();
        let (header, reader) = match JournalReader::open(
            BufReader::new(file),
            total_len,
            plaintext_bits,
            arity,
            key,
        ) {
            Ok(pair) => pair,
            Err(e @ journal::JournalError::FormatMismatch(_)) => {
                logln!("risepir-rpc: WARNING: {}: {e}", journal_path.display());
                return None;
            }
            Err(_) => return None,
        };
        if header.base_digest != raw.digest {
            return None;
        }
        // Belt to the digest's braces, on the one field replay continuity
        // is actually seeded from: `header.base_block` (the reader expects
        // records from `base_block + 1`). Digest and block always come
        // from one `SaveReport` today, so a mismatch here is unreachable
        // short of a future writer bug — but that future bug's failure
        // mode would be replaying deltas onto a base that already
        // contains them, i.e. silently wrong balances, the exact class
        // ADR-0026 exists to contain. One comparison converts it to
        // "journal ignored, loudly".
        if header.base_block != base_block {
            logln!(
                "risepir-rpc: WARNING: journal {} matches this base's digest but names base block {} \
                 while the state file is at block {base_block} — refusing to replay it (writer bug?); \
                 delete the journal to silence this",
                journal_path.display(),
                header.base_block
            );
            return None;
        }
        Some(reader)
    })();

    let Some(mut reader) = opened else {
        let loaded = assemble(raw, config, *codec)?;
        return Ok(RestoredState {
            loaded,
            replayed: 0,
            base_block,
            tail_deltas: Vec::new(),
            adopt_at: None,
            scan_stop: None,
            replay_elapsed: Duration::ZERO,
        });
    };

    let Replayed {
        replayed,
        tail,
        elapsed: replay_elapsed,
    } = replay_journal_onto(&mut raw, &mut reader, ring_capacity)?;

    let scan_stop = reader.stop().cloned();
    let adopt_at = Some((reader.valid_end_offset(), reader.last_valid_height()));
    let loaded = assemble(raw, config, *codec)?;
    Ok(RestoredState {
        loaded,
        replayed,
        base_block,
        tail_deltas: tail,
        adopt_at,
        scan_stop,
        replay_elapsed,
    })
}

fn read_u32(r: &mut impl Read) -> Result<u32, StateError> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b).map_err(io_err)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64(r: &mut impl Read) -> Result<u64, StateError> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).map_err(io_err)?;
    Ok(u64::from_le_bytes(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ikpir_common::backend::simple::SimpleParams;
    use ikpir_common::pir_params::simple_max_plaintext_bits;
    use ikpir_common::{IndexPirBackend, SimpleConfig};
    use risepir_proto::keccak256;
    use risepir_proto::BlockUpdate;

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

    fn tmp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("risepir-state-{}-{name}", std::process::id()))
    }

    /// Round trip: save a populated, block-advanced server; load it; the
    /// hints, A-params, block, item count, completeness, and answers to a
    /// verified read must all survive bit-exactly — and the reloaded
    /// server must keep applying blocks from where it left off.
    #[test]
    fn round_trip_preserves_everything_and_keeps_running() {
        let mut server = small_server();
        let addrs: Vec<_> = (0u8..50).map(|i| keccak256(&[i; 20])).collect();
        server
            .apply_block(&BlockUpdate {
                block: 7,
                changes: addrs
                    .iter()
                    .enumerate()
                    .map(|(i, a)| (*a, 1_000u128 + i as u128))
                    .collect(),
                credits: vec![(addrs[0], 5u128)],
            })
            .unwrap();

        let before = server.setup();
        let path = tmp("roundtrip.bin");
        save(&server, &codec(), true, &path, None).unwrap();
        let LoadedState {
            server: mut reloaded,
            complete,
            ..
        } = load(&path, SimpleConfig::with_lwe_dim(256), &codec(), None).unwrap();
        std::fs::remove_file(&path).unwrap();

        assert!(complete);
        assert_eq!(reloaded.block(), 7);
        assert_eq!(reloaded.num_items(), 50);
        let after = reloaded.setup();
        for (j, (b, a)) in before.hints.iter().zip(&after.hints).enumerate() {
            assert_eq!(
                b.data, a.data,
                "segment {j}: hint bytes must survive the round trip"
            );
        }
        for (j, (b, a)) in before
            .backend_params
            .iter()
            .zip(&after.backend_params)
            .enumerate()
        {
            // A is expanded deterministically from ServerParams; equal
            // expanded material ⇒ equal A. (SimpleServerParams has no
            // PartialEq; the expanded hint material is the observable.)
            let mb = SimplePirBackend::expand_hint_material(b);
            let ma = SimplePirBackend::expand_hint_material(a);
            assert_eq!(mb.a, ma.a, "segment {j}: A must survive the round trip");
        }
        assert_eq!(reloaded.balance_of(&addrs[0]).unwrap(), Some(1_005));
        assert_eq!(reloaded.balance_of(&addrs[49]).unwrap(), Some(1_049));

        // Still a working server: apply another block on top.
        reloaded
            .apply_block(&BlockUpdate {
                block: 8,
                changes: vec![(addrs[1], 0u128)],
                credits: vec![],
            })
            .unwrap();
        assert_eq!(reloaded.balance_of(&addrs[1]).unwrap(), None);
    }

    #[test]
    fn partial_flag_survives() {
        let server = small_server();
        let path = tmp("partial.bin");
        save(&server, &codec(), false, &path, None).unwrap();
        let loaded = load(&path, SimpleConfig::with_lwe_dim(256), &codec(), None).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(!loaded.complete);
    }

    /// The failure class RPST2 exists for: a single flipped bit deep in
    /// the cells section passes every *structural* check (geometry-exact
    /// count, trailing probe, store reconstruction) — under v1 it loaded
    /// "successfully" and could silently read a colliding account as
    /// `0x0`. The whole-file checksum must reject it loudly instead.
    #[test]
    fn mid_cells_bit_flip_rejected_by_checksum() {
        let server = small_server();
        let path = tmp("bitflip.bin");
        save(&server, &codec(), true, &path, None).unwrap();

        let mut bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let mid = bytes.len() / 2; // well inside the cells section
        bytes[mid] ^= 0x01;
        match load_bytes(&bytes, SimpleConfig::with_lwe_dim(256), &codec()) {
            Err(StateError::Corrupt(msg)) => {
                assert!(msg.contains("checksum"), "unexpected rejection: {msg}")
            }
            Err(other) => panic!("bit flip must be a checksum rejection, got {other}"),
            Ok(_) => panic!("bit flip must not load"),
        }
    }

    /// Legacy `RPST1` and `RPST2` files are **refused**, by name.
    ///
    /// This test used to assert the opposite — that a legacy file still
    /// loads, so a deployment upgraded on its next save instead of
    /// re-bootstrapping. That was right while the only difference was the
    /// trailing checksum. It stopped being right when the pinned
    /// primitive's item hash moved `xxh3_64` -> `xxh3_128`: every key now
    /// hashes to a different bucket, so an old file's cells describe a
    /// filter this binary cannot read, and *nothing in the header says so*
    /// — arity, codec, `bucket_size`, `fingerprint_bits`, `plaintext_bits`
    /// and `num_buckets` all match. Loading one would miss on every lookup
    /// and answer `0x0` for accounts that exist.
    ///
    /// Both fixtures are byte-valid at their own version (the `RPST2` one
    /// is a real saved file, untouched apart from its magic; the `RPST1`
    /// one additionally has the 8-byte trailer stripped, which *is* the v1
    /// format), so what rejects them is the version, not their shape.
    #[test]
    fn legacy_rpst1_and_rpst2_are_refused_by_name() {
        let mut server = small_server();
        let addr = keccak256(&[9u8; 20]);
        server
            .apply_block(&BlockUpdate {
                block: 3,
                changes: vec![(addr, 777u128)],
                credits: vec![],
            })
            .unwrap();
        let path = tmp("legacy.bin");
        save(&server, &codec(), false, &path, None).unwrap();
        let v3 = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        // Sanity: the file we are about to downgrade loads as written.
        load_bytes(&v3, SimpleConfig::with_lwe_dim(256), &codec())
            .expect("the current-format fixture must load, or this test proves nothing");

        let mut v1 = v3.clone();
        v1.truncate(v1.len() - 8);
        v1[..5].copy_from_slice(MAGIC_V1);
        let mut v2 = v3.clone();
        v2[..5].copy_from_slice(MAGIC_V2);

        for (version, bytes) in [("RPST1", v1), ("RPST2", v2)] {
            match load_bytes(&bytes, SimpleConfig::with_lwe_dim(256), &codec()) {
                Err(StateError::Corrupt(msg)) => {
                    assert!(
                        msg.contains(version),
                        "must name the version it found: {msg}"
                    );
                    assert!(msg.contains("xxh3_128"), "must name the cause: {msg}");
                    assert!(msg.contains("re-bootstrap"), "must name the fix: {msg}");
                    assert!(
                        msg.contains("do not restore from backup"),
                        "the file is intact, not corrupt — must not steer to a backup: {msg}"
                    );
                    assert!(
                        !msg.contains("checksum mismatch"),
                        "must be refused for its lineage, not misreported as corruption: {msg}"
                    );
                }
                Err(StateError::Io(msg) | StateError::Auth(msg)) => {
                    panic!("{version} must be rejected as Corrupt, not Io: {msg}")
                }
                Ok(_) => {
                    panic!("a {version} state file predates the xxh3_128 switch and must not load")
                }
            }
        }
    }

    /// A header that declares more setup bytes than the file holds must be
    /// a clean rejection *before* any allocation is sized from it.
    #[test]
    fn oversized_setup_len_rejected_without_allocation() {
        let server = small_server();
        let path = tmp("oversize.bin");
        save(&server, &codec(), true, &path, None).unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        // setup_len lives right after magic(5)+flag(1)+widths(12)+num_items(8).
        let off = 5 + 1 + 12 + 8;
        bytes[off..off + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        match load_bytes(&bytes, SimpleConfig::with_lwe_dim(256), &codec()) {
            Err(StateError::Corrupt(msg)) => {
                assert!(msg.contains("exceeds"), "unexpected rejection: {msg}")
            }
            Err(other) => panic!("oversized setup_len must be rejected, got {other}"),
            Ok(_) => panic!("oversized setup_len must not load"),
        }
    }

    #[test]
    fn codec_mismatch_and_corruption_rejected() {
        let server = small_server();
        let path = tmp("reject.bin");
        save(&server, &codec(), true, &path, None).unwrap();

        let wrong = ValueCodec {
            key_tag_bits: 16,
            ..codec()
        };
        assert!(matches!(
            load(&path, SimpleConfig::with_lwe_dim(256), &wrong, None),
            Err(StateError::Corrupt(_))
        ));

        // Truncated file: cut the last 100 bytes.
        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &bytes[..bytes.len() - 100]).unwrap();
        assert!(load(&path, SimpleConfig::with_lwe_dim(256), &codec(), None).is_err());

        // Bad magic.
        let mut bad = bytes.clone();
        bad[0] ^= 0xFF;
        std::fs::write(&path, &bad).unwrap();
        assert!(matches!(
            load(&path, SimpleConfig::with_lwe_dim(256), &codec(), None),
            Err(StateError::Corrupt(_))
        ));

        // Trailing garbage.
        let mut long = bytes;
        long.push(0);
        std::fs::write(&path, &long).unwrap();
        assert!(matches!(
            load(&path, SimpleConfig::with_lwe_dim(256), &codec(), None),
            Err(StateError::Corrupt(_))
        ));

        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn acquire_state_path_refuses_sibling_suffixed_paths() {
        for reserved in [
            "journal",
            "tmp",
            "lock",
            "audit",
            "halted",
            "quarantine",
            "mac",
        ] {
            let path = std::env::temp_dir().join(format!(
                "risepir-state-{}-selfclobber.{reserved}",
                std::process::id()
            ));
            match acquire_state_path(&path) {
                Err(StateError::Io(msg) | StateError::Auth(msg)) => {
                    assert!(
                        msg.contains(&format!(".{reserved}")),
                        "must name the collision: {msg}"
                    )
                }
                other => panic!("a .{reserved} --state path must be refused, got {other:?}"),
            }
            assert!(
                !path.exists(),
                "the refusal must not have created (or truncated) anything at the path"
            );
        }
    }

    #[test]
    fn acquire_state_path_locks_out_a_second_claimant() {
        let path =
            std::env::temp_dir().join(format!("risepir-state-{}-locked.bin", std::process::id()));
        let lock_path = path.with_extension("lock");

        let held = acquire_state_path(&path).expect("first claim succeeds");
        // flock is per open file description, so a second `File::create` +
        // `try_lock` from this same process conflicts exactly like a
        // second process would.
        match acquire_state_path(&path) {
            Err(StateError::Io(msg) | StateError::Auth(msg)) => {
                assert!(
                    msg.contains("another process"),
                    "must explain the conflict: {msg}"
                );
            }
            other => panic!("a second claim on a held path must fail, got {other:?}"),
        }

        // Dropping the guard releases the claim; a fresh claim succeeds.
        drop(held);
        let _re = acquire_state_path(&path).expect("a released path can be re-claimed");

        std::fs::remove_file(&lock_path).unwrap();
    }

    /// [`STORE_ARITY`] pinned against the real compiled store type: builds
    /// an actual `Segmented2aryCuckooKVStore` (the store [`Server`] is
    /// compiled against) and checks its own reported arity matches the
    /// hand-kept mirror [`parse_raw`]'s check compares against — so a
    /// future arity change that updates `Server`'s scheme but forgets to
    /// update `STORE_ARITY` fails here immediately, not silently.
    #[test]
    fn store_arity_matches_the_compiled_store_type() {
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
        assert_eq!(store.params().arity(), STORE_ARITY);
    }

    /// A state file whose header names `SchemeKind::Segmented3ary` — the
    /// arity this binary was compiled against *before* ADR-0034 — must be
    /// rejected, and rejected *by name*: the cells section built below is
    /// sized exactly to this (otherwise well-formed) 3-ary geometry and the
    /// trailing checksum is computed correctly over it, so if the arity
    /// check in `parse_raw` did not exist, this file would load
    /// successfully (structurally, it is not corrupt at all — it is just
    /// the previous geometry lineage). Built by hand-assembling a
    /// `SetupBundle` (mirroring `risepir_http::wire`'s own test fixtures)
    /// rather than through a real 3-ary `Server`, because this crate's
    /// `Server` alias is now pinned to `Segmented2aryScheme`.
    #[test]
    fn wrong_arity_state_file_rejected_by_name_not_by_shape() {
        use ikpir_common::backend::simple::{SimpleHint, SimpleServerParams};
        use segmented_cuckoo::SchemeKind;

        let arity = 3usize;
        let lwe_dim = 4u32;
        let reshape_row_width = 6u32;
        let params = CuckooParams {
            scheme_kind: SchemeKind::Segmented3ary,
            num_buckets: 96,
            bucket_size: 4,
            fingerprint_bits: 32,
            value_bits: 96,
            plaintext_bits: 8,
        };
        assert_eq!(
            params.arity(),
            arity,
            "sanity: this fixture must actually be 3-ary"
        );

        let backend_params: Vec<SimpleServerParams> = (0..arity)
            .map(|i| SimpleServerParams {
                params: SimpleParams::new(lwe_dim, 8, SimpleParams::DEFAULT_SIGMA, [i as u8; 16]),
                n_rows: 10,
                row_width: 3,
                k: 2,
                reshape_rows: 5,
                reshape_row_width,
            })
            .collect();
        let hints: Vec<SimpleHint> = (0..arity)
            .map(|i| SimpleHint {
                data: (0..lwe_dim * reshape_row_width)
                    .map(|j| (i as u32) * 1_000 + j)
                    .collect(),
            })
            .collect();
        let setup_bytes = wire::encode_setup(&SetupBundle {
            params,
            backend_params,
            hints,
            block: 0,
        });

        let cells_len = params.num_buckets as usize
            * params.bucket_size as usize
            * params.cells_per_slot() as usize;
        let cells = vec![0u32; cells_len];

        // key_tag(32) + balance(64) + checksum(0) = 96, matching
        // `params.value_bits` above.
        let three_ary_codec = ValueCodec {
            key_tag_bits: 32,
            balance_bits: 64,
            checksum_bits: 0,
        };
        assert_eq!(three_ary_codec.value_bits(), params.value_bits);

        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.push(1); // complete
        for w in [
            three_ary_codec.key_tag_bits,
            three_ary_codec.balance_bits,
            three_ary_codec.checksum_bits,
        ] {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        bytes.extend_from_slice(&0u64.to_le_bytes()); // num_items
        bytes.extend_from_slice(&(setup_bytes.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&setup_bytes);
        bytes.extend_from_slice(&(cells.len() as u64).to_le_bytes());
        for c in &cells {
            bytes.extend_from_slice(&c.to_le_bytes());
        }
        let mut hasher = xxhash_rust::xxh3::Xxh3::new();
        hasher.update(&bytes);
        bytes.extend_from_slice(&hasher.digest().to_le_bytes());

        match load_bytes(&bytes, SimpleConfig::with_lwe_dim(256), &three_ary_codec) {
            Err(StateError::Corrupt(msg)) => {
                assert!(msg.contains("arity"), "must name the arity mismatch: {msg}");
                assert!(msg.contains("re-bootstrap"), "must name the fix: {msg}");
                // Must explicitly steer *away* from "restore from backup" —
                // the advice the checksum-mismatch error above gives, and
                // the wrong one here: this file is not corrupt.
                assert!(
                    msg.contains("do not restore from backup"),
                    "must say not to restore from backup (the file itself is intact): {msg}"
                );
                assert!(
                    !msg.contains("store reconstruction"),
                    "must be rejected by the explicit STORE_ARITY check, not upstream's from_cells \
                     fallback (which would prove the check ran too late): {msg}"
                );
            }
            Err(StateError::Io(msg) | StateError::Auth(msg)) => {
                panic!("a state file from a different arity lineage must be rejected as Corrupt, not Io: {msg}")
            }
            // `LoadedState` has no `Debug` impl (not needed anywhere else),
            // so the success case is just named directly rather than
            // formatted.
            Ok(_) => {
                panic!("a state file from a different arity lineage must not load successfully")
            }
        }
    }

    // ── ADR-0042: the geometry-lineage guard ────────────────────────────

    /// Builds a structurally valid RPST2 state file at an arbitrary
    /// [`CuckooParams`] — cells sized to that geometry, whole-file checksum
    /// correct — so anything that rejects it is rejecting the *geometry*,
    /// never the shape. (`wrong_arity_state_file_rejected_by_name_not_by_shape`
    /// above hand-assembles its own because it must also fake a 3-ary
    /// `SchemeKind` this crate's `Server` alias can no longer produce.)
    fn state_bytes_at(params: CuckooParams, codec: &ValueCodec) -> Vec<u8> {
        assert_eq!(
            codec.value_bits(),
            params.value_bits,
            "fixture: codec must match params"
        );
        seal(codec, &Parts::consistent(params))
    }

    /// Every field a state file carries, so a test can break exactly one.
    /// [`Parts::consistent`] derives the backend params from the geometry
    /// the way `server_setup` does (`n_rows = num_buckets / arity`,
    /// `row_width = bucket_size * cells_per_slot`, the reshape from
    /// `try_reshape_dims`), so an unmodified fixture is accepted by the
    /// loader and a modified one is rejected for the modification alone.
    struct Parts {
        params: CuckooParams,
        backend: Vec<ikpir_common::backend::simple::SimpleServerParams>,
        num_items: u64,
        block: u64,
    }

    impl Parts {
        fn consistent(params: CuckooParams) -> Self {
            let arity = params.arity();
            let n_rows = params.segment_size();
            let row_width = params.bucket_size * params.cells_per_slot();
            let (k, reshape_rows, reshape_row_width) =
                risepir_proto::try_reshape_dims(n_rows, row_width).expect("fixture reshape");
            let backend = (0..arity)
                .map(|i| ikpir_common::backend::simple::SimpleServerParams {
                    params: SimpleParams::new(
                        4,
                        params.plaintext_bits,
                        SimpleParams::DEFAULT_SIGMA,
                        [i as u8; 16],
                    ),
                    n_rows,
                    row_width,
                    k,
                    reshape_rows,
                    reshape_row_width,
                })
                .collect();
            Self {
                params,
                backend,
                num_items: 0,
                block: 0,
            }
        }

        fn cells_len(&self) -> u64 {
            u64::from(self.params.num_buckets)
                * u64::from(self.params.bucket_size)
                * u64::from(self.params.cells_per_slot())
        }
    }

    /// Serializes `parts` as a sealed (correct whole-file xxh3) state file.
    /// The hints are sized `lwe_dim * reshape_row_width` from whatever the
    /// backend params say — the one cross-field relation `decode_setup`
    /// itself enforces — so a hostile backend param reaches the loader's
    /// own checks instead of dying in the wire decoder.
    fn seal(codec: &ValueCodec, parts: &Parts) -> Vec<u8> {
        use ikpir_common::backend::simple::SimpleHint;

        let hints: Vec<SimpleHint> = parts
            .backend
            .iter()
            .enumerate()
            .map(|(i, sp)| SimpleHint {
                data: (0..u64::from(sp.params.lwe_dim) * u64::from(sp.reshape_row_width))
                    .map(|j| (i as u32) * 1_000 + j as u32)
                    .collect(),
            })
            .collect();
        let setup_bytes = wire::encode_setup(&SetupBundle {
            params: parts.params,
            backend_params: parts.backend.clone(),
            hints,
            block: parts.block,
        });
        let mut bytes = header(codec, parts.num_items, &setup_bytes);
        bytes.extend_from_slice(&parts.cells_len().to_le_bytes());
        // Zero cells, then 8 placeholder bytes that `reseal` overwrites.
        bytes.resize(bytes.len() + parts.cells_len() as usize * 4 + 8, 0);
        reseal(&mut bytes);
        bytes
    }

    /// Everything up to (not including) the `cells_len` field.
    fn header(codec: &ValueCodec, num_items: u64, setup_bytes: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.push(1); // complete
        for w in [codec.key_tag_bits, codec.balance_bits, codec.checksum_bits] {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        bytes.extend_from_slice(&num_items.to_le_bytes());
        bytes.extend_from_slice(&(setup_bytes.len() as u64).to_le_bytes());
        bytes.extend_from_slice(setup_bytes);
        bytes
    }

    /// Replaces the trailing 8 bytes with the xxh3 of everything before
    /// them — what anyone who can write the file can do, the checksum being
    /// unkeyed.
    fn reseal(bytes: &mut Vec<u8>) {
        bytes.truncate(bytes.len() - 8);
        let mut hasher = xxhash_rust::xxh3::Xxh3::new();
        hasher.update(bytes);
        bytes.extend_from_slice(&hasher.digest().to_le_bytes());
    }

    fn load_err(bytes: &[u8]) -> StateError {
        match load_bytes(bytes, SimpleConfig::with_lwe_dim(256), &codec()) {
            Err(e) => e,
            Ok(_) => panic!("the file must not load"),
        }
    }

    fn corrupt_msg(bytes: &[u8]) -> String {
        match load_err(bytes) {
            StateError::Corrupt(m) => m,
            other => panic!("must be a Corrupt rejection, got {other}"),
        }
    }

    /// [`CuckooParams`] for the geometry *this binary* builds at
    /// `num_buckets` — derived, never hand-written, so these fixtures track
    /// the selector instead of pinning a number that could go stale.
    fn deployed_params_at(num_buckets: u32, codec: &ValueCodec) -> CuckooParams {
        let geom = Geometry::for_num_buckets(
            num_buckets,
            STORE_ARITY as u32,
            crate::mainnet::BUCKET_SIZE,
            crate::mainnet::FINGERPRINT_BITS,
            codec,
            Backend::Simple,
        )
        .expect("fixture geometry must be derivable");
        CuckooParams {
            scheme_kind: segmented_cuckoo::SchemeKind::Segmented2ary,
            num_buckets: geom.num_buckets,
            bucket_size: geom.bucket_size,
            fingerprint_bits: geom.fingerprint_bits,
            value_bits: geom.value_bits,
            plaintext_bits: geom.plaintext_bits,
        }
    }

    /// Positive control. Without it the two rejection tests below would
    /// still pass if the guard rejected *everything*.
    #[test]
    fn matching_geometry_passes_the_lineage_guard() {
        let codec = codec();
        assert!(check_geometry_lineage(&deployed_params_at(128, &codec), &codec).is_ok());
    }

    /// `--partial-capacity` moves `num_buckets`, so the guard derives its
    /// expectation at the *file's own* size rather than pinning the
    /// deployment's. Pinning it would refuse every partial-mode state file.
    #[test]
    fn lineage_guard_does_not_pin_num_buckets() {
        let codec = codec();
        for num_buckets in [64u32, 128, 4096, 1 << 20] {
            assert!(
                check_geometry_lineage(&deployed_params_at(num_buckets, &codec), &codec).is_ok(),
                "num_buckets {num_buckets} is a legitimate --partial-capacity size"
            );
        }
    }

    /// A state file from a `fingerprint_bits = 64` lineage — the upgrade
    /// ADR-0042 considered and rejected — must be refused *by name*. The
    /// fixture is well-formed at its own geometry, so without the guard it
    /// would load and the server would serve the previous operating point
    /// while every constant in this binary said otherwise.
    #[test]
    fn wrong_fingerprint_bits_state_file_rejected_by_name() {
        let codec = codec();
        let geom = Geometry::for_num_buckets(
            128,
            STORE_ARITY as u32,
            crate::mainnet::BUCKET_SIZE,
            64,
            &codec,
            Backend::Simple,
        )
        .unwrap();
        assert_ne!(
            geom.fingerprint_bits,
            crate::mainnet::FINGERPRINT_BITS,
            "sanity: this fixture must actually differ from what this binary builds"
        );
        let params = CuckooParams {
            scheme_kind: segmented_cuckoo::SchemeKind::Segmented2ary,
            num_buckets: geom.num_buckets,
            bucket_size: geom.bucket_size,
            fingerprint_bits: geom.fingerprint_bits,
            value_bits: geom.value_bits,
            plaintext_bits: geom.plaintext_bits,
        };
        let bytes = state_bytes_at(params, &codec);

        match load_bytes(&bytes, SimpleConfig::with_lwe_dim(256), &codec) {
            Err(StateError::Corrupt(msg)) => {
                assert!(
                    msg.contains("fingerprint_bits"),
                    "must name the mismatched field: {msg}"
                );
                assert!(msg.contains("re-bootstrap"), "must name the fix: {msg}");
                assert!(
                    msg.contains("do not restore from backup"),
                    "the file is intact, not corrupt — must not steer to a backup restore: {msg}"
                );
                assert!(
                    !msg.contains("store reconstruction"),
                    "must be rejected by the explicit guard, not by upstream's from_cells fallback \
                     (which would prove the check ran after the cells were read): {msg}"
                );
            }
            Err(StateError::Io(msg) | StateError::Auth(msg)) => {
                panic!("must be rejected as Corrupt, not Io: {msg}")
            }
            Ok(_) => panic!("a state file from a different fingerprint lineage must not load"),
        }
    }

    /// The sharper case, and the reason the guard derives rather than
    /// hardcodes: nobody edits this binary, but the pinned primitive's
    /// `plaintext_bits` selector retunes, so the geometry it derives today
    /// differs from the one the file was written at. No compiler can see
    /// that drift; this guard can.
    #[test]
    fn wrong_plaintext_bits_state_file_rejected_by_name() {
        let codec = codec();
        let mut params = deployed_params_at(128, &codec);
        params.plaintext_bits += 1;
        let bytes = state_bytes_at(params, &codec);

        match load_bytes(&bytes, SimpleConfig::with_lwe_dim(256), &codec) {
            Err(StateError::Corrupt(msg)) => {
                assert!(
                    msg.contains("plaintext_bits"),
                    "must name the mismatched field: {msg}"
                );
                assert!(msg.contains("re-bootstrap"), "must name the fix: {msg}");
                assert!(
                    !msg.contains("store reconstruction"),
                    "must be rejected before the cells section is read: {msg}"
                );
            }
            Err(StateError::Io(msg) | StateError::Auth(msg)) => {
                panic!("must be rejected as Corrupt, not Io: {msg}")
            }
            Ok(_) => panic!("a state file from a different plaintext_bits lineage must not load"),
        }
    }

    // ── #78: the loader bounds every in-file count and cross-checks params ──

    fn parts_at(num_buckets: u32) -> Parts {
        Parts::consistent(deployed_params_at(num_buckets, &codec()))
    }

    /// Positive control for everything below: without it a loader that
    /// rejected every file would pass every rejection test.
    #[test]
    fn consistent_fixture_loads_at_several_sizes() {
        for num_buckets in [4u32, 64, 128, 1024, 4096] {
            let mut parts = parts_at(num_buckets);
            parts.num_items = u64::from(num_buckets); // well under the slot count
            parts.block = 17;
            let bytes = seal(&codec(), &parts);
            let loaded = load_bytes(&bytes, SimpleConfig::with_lwe_dim(256), &codec())
                .unwrap_or_else(|e| panic!("num_buckets {num_buckets} must load: {e}"));
            assert_eq!(loaded.server.num_items(), u64::from(num_buckets));
            assert_eq!(loaded.server.setup().block, 17);
        }
    }

    /// `num_items` equal to the slot count is the legal maximum.
    #[test]
    fn num_items_equal_to_slot_count_loads() {
        let mut parts = parts_at(128);
        parts.num_items = 128 * u64::from(parts.params.bucket_size);
        let bytes = seal(&codec(), &parts);
        assert!(load_bytes(&bytes, SimpleConfig::with_lwe_dim(256), &codec()).is_ok());
    }

    /// The cells section must be exactly what is left of the file: a file
    /// that ends early, runs long, or claims a length that overflows is a
    /// `Corrupt` naming the tail, decided before the cell array is sized.
    #[test]
    fn cells_len_not_matching_remaining_bytes_is_rejected() {
        let good = seal(&codec(), &parts_at(128));
        assert!(load_bytes(&good, SimpleConfig::with_lwe_dim(256), &codec()).is_ok());

        // Four cells short, `cells_len` intact.
        let mut short = good.clone();
        short.drain(short.len() - 8 - 16..short.len() - 8);
        reseal(&mut short);
        let m = corrupt_msg(&short);
        assert!(m.contains("implies a tail"), "{m}");

        // Four bytes of trailing junk after the checksum.
        let mut long = good.clone();
        long.extend_from_slice(&[0u8; 4]);
        let m = corrupt_msg(&long);
        assert!(m.contains("implies a tail"), "{m}");

        // `cells_len` so large that `cells_len * 4` overflows u64.
        let parts = parts_at(128);
        let setup_len =
            u64::from_le_bytes(good[5 + 1 + 12 + 8..5 + 1 + 12 + 16].try_into().unwrap());
        let off = 5 + 1 + 12 + 16 + setup_len as usize;
        assert_eq!(
            u64::from_le_bytes(good[off..off + 8].try_into().unwrap()),
            parts.cells_len()
        );
        let mut huge = good.clone();
        huge[off..off + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        reseal(&mut huge);
        let m = corrupt_msg(&huge);
        assert!(m.contains("implies a tail"), "{m}");
    }

    /// A setup length that fits the file but leaves no room for the
    /// `cells_len` field and checksum is refused on the remaining-bytes
    /// bound, not the total.
    #[test]
    fn setup_len_is_bounded_by_the_remaining_bytes() {
        let good = seal(&codec(), &parts_at(128));
        let off = 5 + 1 + 12 + 8;
        let mut bad = good.clone();
        // Claims every byte after the length field, i.e. more than the 16
        // that must stay for `cells_len` and the checksum.
        let claim = (good.len() - off - 8) as u64;
        bad[off..off + 8].copy_from_slice(&claim.to_le_bytes());
        let m = corrupt_msg(&bad);
        assert!(m.contains("exceeds the file's remaining size"), "{m}");
    }

    /// Every backend parameter that the geometry determines is checked
    /// against the geometry. Each case is otherwise a perfectly valid,
    /// correctly checksummed file.
    #[test]
    fn hostile_backend_params_are_rejected_by_field() {
        type Mutation = fn(&mut ikpir_common::backend::simple::SimpleServerParams);
        let cases: [(&str, Mutation); 7] = [
            ("n_rows", |sp| sp.n_rows += 1),
            ("row_width", |sp| sp.row_width += 1),
            ("k", |sp| sp.k += 1),
            ("reshape_rows", |sp| sp.reshape_rows += 1),
            ("reshape_row_width", |sp| sp.reshape_row_width += 1),
            ("plaintext_bits", |sp| {
                sp.params = SimpleParams::new(
                    sp.params.lwe_dim,
                    sp.params.plaintext_bits - 1,
                    SimpleParams::DEFAULT_SIGMA,
                    sp.params.seed,
                )
            }),
            ("lwe_dim", |sp| {
                sp.params = SimpleParams::new(
                    MAX_LWE_DIM + 1,
                    sp.params.plaintext_bits,
                    SimpleParams::DEFAULT_SIGMA,
                    sp.params.seed,
                )
            }),
        ];
        for segment in 0..2 {
            for (field, mutate) in cases {
                let mut parts = parts_at(128);
                mutate(&mut parts.backend[segment]);
                let m = corrupt_msg(&seal(&codec(), &parts));
                assert!(
                    m.contains(field) && m.contains(&format!("segment {segment}")),
                    "segment {segment}, {field}: {m}"
                );
            }
        }
    }

    /// The attack the cross-check exists for: a valid-looking small file
    /// whose setup section asks for an `R x lwe_dim` matrix of 2^27 cells
    /// (512 MiB) with a zero-length hint. Must be a `Corrupt` before
    /// `Server::from_parts` is reached (`tests/state_alloc.rs` proves the
    /// allocation side of this).
    #[test]
    fn huge_reshape_and_lwe_dim_are_rejected_before_expanding_a() {
        let mut parts = parts_at(128);
        for sp in &mut parts.backend {
            sp.params = SimpleParams::new(
                1 << 14,
                sp.params.plaintext_bits,
                SimpleParams::DEFAULT_SIGMA,
                sp.params.seed,
            );
            sp.reshape_rows = 1 << 13;
            sp.reshape_row_width = 0; // a zero-length hint satisfies decode_setup
        }
        let m = corrupt_msg(&seal(&codec(), &parts));
        assert!(m.contains("backend params"), "{m}");
    }

    /// `value_bits` in the setup section must be the codec's: an 8-bit
    /// difference used to reach an `assert_eq!` in `Server::from_parts`
    /// (a panic), a 1-bit one passed and changed `cells_per_slot`.
    #[test]
    fn value_bits_mismatch_in_params_is_rejected_not_panicked() {
        for delta in [1u32, 8] {
            let mut parts = parts_at(128);
            parts.params.value_bits += delta;
            let m = corrupt_msg(&seal(&codec(), &parts));
            assert!(m.contains("value_bits"), "delta {delta}: {m}");
        }
    }

    #[test]
    fn num_items_above_slot_count_is_rejected() {
        let mut parts = parts_at(128);
        parts.num_items = 128 * u64::from(parts.params.bucket_size) + 1;
        let m = corrupt_msg(&seal(&codec(), &parts));
        assert!(m.contains("only") && m.contains("slots"), "{m}");
        parts.num_items = u64::MAX;
        assert!(corrupt_msg(&seal(&codec(), &parts)).contains("slots"));
    }

    /// `from_cells` also requires a power of two, but only after the whole
    /// cell array has been read; the loader says so before the cells.
    #[test]
    fn non_power_of_two_num_buckets_is_rejected_before_cells() {
        for num_buckets in [6u32, 96] {
            let geom = Geometry::for_num_buckets(
                num_buckets,
                STORE_ARITY as u32,
                crate::mainnet::BUCKET_SIZE,
                crate::mainnet::FINGERPRINT_BITS,
                &codec(),
                Backend::Simple,
            );
            let Ok(geom) = geom else { continue };
            let params = CuckooParams {
                scheme_kind: segmented_cuckoo::SchemeKind::Segmented2ary,
                num_buckets,
                bucket_size: geom.bucket_size,
                fingerprint_bits: geom.fingerprint_bits,
                value_bits: geom.value_bits,
                plaintext_bits: geom.plaintext_bits,
            };
            let m = corrupt_msg(&seal(&codec(), &Parts::consistent(params)));
            assert!(m.contains("power of two"), "num_buckets {num_buckets}: {m}");
        }
    }

    /// The local re-derivation is only as good as its agreement with what
    /// the pinned primitive's `server_setup` actually produces. A real
    /// server's setup must pass `check_backend_params` and equal the
    /// re-derived reshape field by field, at several geometries, so drift
    /// in a future IKPIR tag fails here instead of rejecting a good file
    /// at startup.
    #[test]
    fn reshape_rederivation_matches_server_setup() {
        for num_buckets in [4u32, 64, 256, 4096, 1 << 14] {
            let codec = codec();
            let params = deployed_params_at(num_buckets, &codec);
            let store = Segmented2aryCuckooKVStore::new(
                num_buckets,
                params.bucket_size,
                params.fingerprint_bits,
                params.value_bits,
                params.plaintext_bits,
            )
            .unwrap();
            let server = Server::new(store, SimpleConfig::with_lwe_dim(32), codec, 0);
            let setup = server.setup();
            check_backend_params(&setup.params, &setup.backend_params)
                .unwrap_or_else(|e| panic!("num_buckets {num_buckets}: real setup rejected: {e}"));
            let row_width = params.bucket_size * params.cells_per_slot();
            let expected = risepir_proto::try_reshape_dims(num_buckets / 2, row_width).unwrap();
            for sp in &setup.backend_params {
                assert_eq!(sp.n_rows, num_buckets / 2);
                assert_eq!(sp.row_width, row_width);
                assert_eq!((sp.k, sp.reshape_rows, sp.reshape_row_width), expected);
            }
        }
    }

    /// The live deployment's shape, computed arithmetically (no 24 GB
    /// allocation): 2^26 buckets at the deployed codec, `row_width` 88,
    /// `(k, R, C) = (617, 54_384, 54_296)`, `lwe_dim` 1275. The structural
    /// checks must accept it.
    #[test]
    fn deployed_shape_passes_the_backend_param_check() {
        let codec = ValueCodec {
            key_tag_bits: 32,
            balance_bits: 96,
            checksum_bits: 16,
        };
        let params = deployed_params_at(1 << 26, &codec);
        assert_eq!(params.bucket_size * params.cells_per_slot(), 88);
        let backend: Vec<_> = (0..2)
            .map(|i| ikpir_common::backend::simple::SimpleServerParams {
                params: SimpleParams::new(
                    1275,
                    params.plaintext_bits,
                    SimpleParams::DEFAULT_SIGMA,
                    [i as u8; 16],
                ),
                n_rows: 1 << 25,
                row_width: 88,
                k: 617,
                reshape_rows: 54_384,
                reshape_row_width: 54_296,
            })
            .collect();
        check_geometry_lineage(&params, &codec).unwrap();
        check_store_params(&params, &codec, 207_700_000).unwrap();
        check_backend_params(&params, &backend).unwrap();
    }
}
