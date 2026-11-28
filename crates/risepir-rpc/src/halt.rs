//! The persisted integrity-halt marker (ADR-0054, issue #56).
//!
//! An integrity halt ([`risepir_http::NodeState::halt`]) means state the
//! follow loop already applied may be wrong. In memory it stops the data
//! routes answering and stops [`crate::autosave::StateSaver`] writing. This
//! module is the part that survives the process: a small `<state>.halted`
//! sidecar, so a restart — a spot interruption is routine on the live
//! deployment — cannot silently resume following on top of the suspect
//! store.
//!
//! The recovery it enforces is the one `docs/deploy.md` §4 already
//! documents, now mechanical: **delete the state file and restart**
//! (re-bootstrap). Starting with the marker beside an existing state file
//! exits with [`EXIT_HALTED`]; `ops/systemd/risepir.service` lists that
//! code under `RestartPreventExitStatus`, so systemd does not spin on the
//! same refusal. A marker with no state file
//! beside it is the operator having deleted the file to re-bootstrap: it is
//! stale, cleared, and the bootstrap proceeds. An operator who has
//! investigated and decided the halt was spurious may delete the marker
//! alone — an explicit act, which is the point.
//!
//! # File format
//!
//! One JSON object, written atomically (`<marker>.tmp` + fsync + rename +
//! directory fsync, the same discipline as the state file):
//!
//! ```text
//! {"version":1,"kind":"reconcile","reason":"…","block":25000000,"unix":1700000000}
//! ```
//!
//! `kind` is [`risepir_http::HaltKind::as_str`]; `reason` is operator-facing
//! text (one line, capped); `block` is the applied head when the halt was
//! raised; `unix` is when. A marker that exists but cannot be parsed still
//! refuses the start — an unreadable marker is not evidence the halt was
//! resolved.

use std::io::Write;
use std::path::{Path, PathBuf};

use risepir_http::{HaltInfo, NodeState};
use serde::{Deserialize, Serialize};

/// The process exit status for "refusing to start: a halt marker sits
/// beside the state file" — `EX_CONFIG` (`sysexits.h`). Listed in
/// `RestartPreventExitStatus=` in `ops/systemd/risepir.service`.
pub const EXIT_HALTED: i32 = 78;

/// The marker format version.
pub const MARKER_VERSION: u32 = 1;

/// What the marker file holds. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaltMarker {
    /// [`MARKER_VERSION`].
    pub version: u32,
    /// [`risepir_http::HaltKind::as_str`].
    pub kind: String,
    /// One-line, capped cause.
    pub reason: String,
    /// The applied head block when the halt was raised.
    pub block: u64,
    /// Unix seconds when the halt was raised.
    pub unix: u64,
}

impl From<&HaltInfo> for HaltMarker {
    fn from(i: &HaltInfo) -> Self {
        Self {
            version: MARKER_VERSION,
            kind: i.kind.as_str().to_string(),
            reason: i.reason.clone(),
            block: i.block,
            unix: i.unix,
        }
    }
}

/// `<state>.halted` — the marker's path for a given `--state` path.
/// Reserved in [`crate::state::acquire_state_path`]'s sibling-suffix check,
/// the same way `.journal`/`.tmp`/`.lock`/`.audit` are.
pub fn marker_path_for(state_path: &Path) -> PathBuf {
    state_path.with_extension("halted")
}

/// `<path>` with a literal `.tmp` appended: a distinct staging name from the
/// state file's own `<state>.tmp` (which `with_extension("tmp")` on the
/// marker path would collide with).
pub(crate) fn tmp_sibling(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}

/// Writes `marker` to `path` atomically and durably.
pub fn write_marker(path: &Path, marker: &HaltMarker) -> std::io::Result<()> {
    let mut body = serde_json::to_vec(marker).map_err(std::io::Error::other)?;
    body.push(b'\n');
    let tmp = tmp_sibling(path);
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    crate::state::fsync_parent_dir(path);
    Ok(())
}

/// Reads and parses the marker at `path`.
pub fn read_marker(path: &Path) -> Result<HaltMarker, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| format!("not a valid halt marker: {e}"))
}

/// Persists `node`'s integrity halt to `marker_path` (a no-op when the
/// process has no `--state`, or no halt has been raised). A write failure is
/// logged `CRITICAL` and otherwise ignored: the in-memory halt stands — the
/// data routes still answer `503` and the saver still refuses to write —
/// only the restart protection is lost, and the log says so.
pub fn persist_halt(node: &NodeState, marker_path: Option<&Path>) {
    let (Some(path), Some(info)) = (marker_path, node.halt_info()) else {
        return;
    };
    match write_marker(path, &HaltMarker::from(&info)) {
        Ok(()) => crate::mainnet::critical(&format!(
            "integrity halt ({}) at block {} recorded in {}: this deployment will refuse to start \
             while that file sits beside the state file; recover by deleting the state file and \
             re-bootstrapping (docs/deploy.md §4)",
            info.kind.as_str(),
            info.block,
            path.display()
        )),
        Err(e) => crate::mainnet::critical(&format!(
            "could not write the halt marker {} ({e}): the in-memory halt still stands (the data \
             routes answer 503 and no state is written), but a restart will NOT be refused — do \
             not restart this process on top of the existing state file; re-bootstrap instead",
            path.display()
        )),
    }
}

/// What [`check_startup`] decided.
#[derive(Debug, PartialEq, Eq)]
pub enum StartupCheck {
    /// No marker: start normally.
    Proceed,
    /// A marker with no state file beside it: the operator deleted the
    /// state file to re-bootstrap. The marker is stale — the caller removes
    /// it and proceeds with the bootstrap.
    ClearStale,
    /// A marker beside an existing state file: refuse to start. Carries the
    /// message to print (the marker's content and the recovery steps); the
    /// caller exits with [`EXIT_HALTED`].
    Refuse(String),
}

/// The startup decision for `state_path`, pure apart from reading the two
/// paths — which is what makes the exit-78 policy testable without
/// exiting.
pub fn check_startup(state_path: &Path) -> StartupCheck {
    let marker_path = marker_path_for(state_path);
    if !marker_path.exists() {
        return StartupCheck::Proceed;
    }
    if !state_path.exists() {
        return StartupCheck::ClearStale;
    }
    let what = match read_marker(&marker_path) {
        Ok(m) => format!(
            "kind={} block={} unix={} reason={}",
            m.kind, m.block, m.unix, m.reason
        ),
        Err(e) => format!("(the marker could not be read: {e})"),
    };
    StartupCheck::Refuse(format!(
        "refusing to start: {marker} exists beside the state file {state}.\n\
         \x20 A previous run halted on an integrity failure — {what}\n\
         \x20 The state file (and its journal) may hold state that is wrong, so following on top of it\n\
         \x20 could serve a wrong balance. Recovery (docs/deploy.md §4):\n\
         \x20   1. investigate the halt (the logs and GET /healthz of the previous run);\n\
         \x20   2. delete {state} (this marker is then cleared automatically at the next start)\n\
         \x20      and start again to re-bootstrap from a snapshot;\n\
         \x20   3. or, only if you have established the halt was spurious, delete {marker} alone.\n\
         \x20 Exiting with status {code} (systemd: RestartPreventExitStatus={code}).",
        marker = marker_path.display(),
        state = state_path.display(),
        code = EXIT_HALTED,
    ))
}

/// [`check_startup`] with its consequences applied, for
/// `mainnet::spawn`: prints and exits [`EXIT_HALTED`] on a refusal, removes
/// a stale marker, returns otherwise.
pub fn enforce_at_startup(state_path: &Path) {
    match check_startup(state_path) {
        StartupCheck::Proceed => {}
        StartupCheck::ClearStale => {
            let marker = marker_path_for(state_path);
            match std::fs::remove_file(&marker) {
                Ok(()) => logln!(
                    "risepir-rpc mainnet: removed the stale halt marker {} (the state file {} is \
                     gone — this is a re-bootstrap after an integrity halt)",
                    marker.display(),
                    state_path.display()
                ),
                Err(e) => {
                    logln!(
                        "risepir-rpc mainnet: fatal: could not remove the stale halt marker {}: {e}",
                        marker.display()
                    );
                    std::process::exit(1);
                }
            }
        }
        StartupCheck::Refuse(msg) => {
            logln!("risepir-rpc mainnet: CRITICAL: {msg}");
            std::process::exit(EXIT_HALTED);
        }
    }
}
