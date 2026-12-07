//! axum HTTP server exposing the RisePIR endpoints
//! (`docs/plan.md` §3.4, ADR-0006) over a [`tokio::sync::RwLock`]-guarded
//! [`RisePirServer`] (ADR-0010: the concrete server type is
//! auto-`Send + Sync`, so the lock gives concurrent readers on the hot
//! `/answer` path).

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, RawQuery, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
// This file holds both kinds of mutex, on purpose, and the distinction is
// load-bearing enough to be visible at every use site rather than inferred
// from an import list. Bare `Mutex` is `std`'s, for critical sections that
// are a few field accesses with no `.await` in them (`reconcile`);
// `AsyncMutex` is tokio's, for a guard that *is* held across an await
// point (`setup_cache`, which awaits `inner.read()` inside it). Getting
// these the wrong way round is either a needlessly async lock or a
// blocking one held across a yield — the second stalls the executor.
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, RwLock, Semaphore};
use tower_http::timeout::TimeoutLayer;

use ikpir_common::backend::simple::SimpleServerParams;
use ikpir_common::SimplePirBackend;
use risepir_proto::{codec, BlockDelta, BlockUpdate};
use risepir_server::{BlockApplyReport, DeltaRing, RisePirServer, ServerError};
use segmented_cuckoo::Segmented2aryScheme;

use crate::wire;

/// Maximum accepted `POST /answer` body size, in bytes. Generous but
/// finite — bounds request-buffering memory before any wire decoding even
/// starts (`docs/plan.md`'s "malformed/hostile bytes" hazard applies to
/// the transport layer too, not just the codec: an attacker should not be
/// able to force an unbounded read just by sending a very long body).
///
/// This is the router's *default* ceiling. `POST /answer`, the only route
/// that reads a body, overrides it with a limit derived from the deployment's
/// geometry (`answer_body_limit`, #74): the exact query-bundle length plus
/// [`ANSWER_BODY_SLACK_BYTES`], ~0.44 MiB at the deployed geometry.
pub const MAX_ANSWER_BODY_BYTES: usize = 8 * 1024 * 1024; // 8 MiB

/// Headroom, in bytes, on top of the exact encoded query-bundle length in
/// `POST /answer`'s body limit (`answer_body_limit`). The body is checked
/// for its exact length by [`wire::decode_query_bundle`]; the limit only
/// bounds what is buffered before that check, so it need not be tight.
pub const ANSWER_BODY_SLACK_BYTES: usize = 4 * 1024;

/// How many `POST /answer` scans may run at once (#74, ADR-0068). A scan is
/// a memory-bandwidth-bound pass over the whole store (~23.6 GB at the
/// deployed geometry, ~0.4-0.6 s), so a second concurrent scan adds almost
/// no throughput and more than that only starves everything else.
pub const ANSWER_MAX_RUNNING: usize = 2;

/// How many `POST /answer` requests may wait for a running slot (#74,
/// ADR-0068). A request that finds the queue full is refused `503` at once.
/// 16 waiters at ~0.5 s per scan on two slots is a worst-case wait of about
/// 4-8 s, under [`REQUEST_TIMEOUT`].
pub const ANSWER_MAX_QUEUED: usize = 16;

/// `Retry-After` (seconds) on an `/answer` overload `503`.
const ANSWER_RETRY_AFTER_SECS: &str = "2";

/// How many `GET /sync` coalesce-and-encode jobs may run at once (#74,
/// ADR-0068). Separate from the `/answer` budget so a sync flood cannot
/// starve answers or the other way round.
pub const SYNC_MAX_RUNNING: usize = 2;

/// How many encoded `/sync` responses are memoized, keyed by `(from, to)`
/// (#74, ADR-0068). Four ~6.5 MB entries at most at the deployed ring size.
pub const SYNC_CACHE_CAPACITY: usize = 4;

/// How many encoded `/setup` buffers may be alive at once — the current
/// cache entry plus whatever slow readers still pin from older generations
/// (#74, ADR-0068). Past this, a request that needs a regeneration is
/// refused `503` instead of encoding another ~553 MB buffer.
pub const MAX_LIVE_SETUP_GENERATIONS: usize = 3;

/// `Retry-After` (seconds) on a `/setup` generation-bound `503`.
const SETUP_RETRY_AFTER_SECS: &str = "300";

/// Per-request service timeout. Bounds both a slow-trickled request body
/// and a handler stuck behind the write lock; expiry is a clean `408`,
/// never a hung connection held open indefinitely (threat model §3). The
/// response *body* transfer is not under this clock — every response here
/// is fully materialized (or, for `/setup`, refcount-cloned from
/// [`NodeState`]'s cache — ADR-0028) before it is sent, so a slow download
/// only occupies a socket, not a handler. That is still true of a `/setup`
/// cache *regeneration*, the one handler on this router that now does
/// nontrivial work: encoding a fresh bundle is bounded, in-memory work that
/// finishes long before this clock could matter. It is the multi-minute
/// wire transfer to a slow client — measured 7m46s for the real
/// complete-mainnet bundle — that never touches this timeout at all, on
/// purpose, because it happens entirely after the handler has returned.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How many recently-touched addresses `GET /recent` retains
/// ([`NodeState::note_recent`]). Small on purpose: this is a "here is
/// something you can actually ask about" affordance for the browser front
/// end in a partial deployment, not a chain index.
pub const RECENT_CAPACITY: usize = 128;

/// Response header carrying [`NodeState::epoch`] (the hint-lineage token,
/// [`wire::lineage_epoch`], ADR-0033) on `GET /setup` and `GET /head`.
/// Clients echo the value back as the `?epoch=` query param on `/sync`,
/// `/answer`, and `/delta/{block}`.
pub const HEADER_EPOCH: &str = "x-risepir-epoch";

/// Response header carrying the deployment mode (`"0"` partial / `"1"`
/// complete) on `GET /setup` — the same flag `GET /mode` serves as a body
/// byte, duplicated onto the setup response so a client can read the
/// mode and the bundle from one atomic response instead of racing two
/// requests against a server restart (ADR-0033; the race is the mixed
/// `strict_not_found`/hint pair ADR-0029's notes accept).
pub const HEADER_MODE: &str = "x-risepir-mode";

/// Response header carrying [`NodeState::quarantine_count`] — how many keys
/// the server has quarantined (ADR-0056) — on `/answer`, `/head`, `/setup`
/// and `/sync`. A client compares it with the size of the list it holds and
/// refetches `GET /quarantine` when they differ; the count only grows within
/// a process, so there is no race to reason about. Same-origin by design
/// (no CORS anywhere in this server), so no `Access-Control-Expose-Headers`.
pub const HEADER_QUARANTINE: &str = crate::wire::HEADER_QUARANTINE;

/// Point-in-time snapshot of the cross-provider reconciliation check's own
/// health — what `GET /healthz` reports (see that handler's doc comment for
/// the wire format) and what the follow loop in `risepir-rpc` updates after
/// every checkpoint via [`NodeState::record_reconcile_checkpoint`].
///
/// # Why this exists
///
/// The integrity backstop (`docs/threat-model.md` §6) is *sampled*
/// cross-provider comparison, not prevention, and it can itself go dark: on
/// 2026-07-26 it ran with zero completed comparisons for ~2 hours during a
/// catch-up (the independent provider refuses archive-depth fetches), and
/// nothing surfaced it — not `/healthz`, not `/mode`, not the startup
/// banner. The old code's summary line was gated on `checked > 0`, so a
/// checkpoint that compared several accounts and found them exact was
/// indistinguishable, to any monitor, from a checkpoint where every fetch
/// failed: both logged nothing and both left the caller reporting success.
/// This type exists so that distinction is observable instead of inferred
/// (ADR-0027).
#[derive(Clone, Copy, Debug, Default)]
pub struct ReconcileHealth {
    /// Whether reconciliation runs at all (`reconcile_every > 0`). `false`
    /// for any deployment that never calls
    /// [`NodeState::set_reconcile_configured`] — mock/demo included — and
    /// deliberately not inferred from any other field: an unconfigured
    /// deployment must read as "not configured", never silently as
    /// "healthy" just because every counter happens to be zero.
    pub configured: bool,
    /// Block number of the most recent checkpoint attempted (dark, empty,
    /// or successful) — `0` if none has run yet this process.
    pub last_checkpoint_block: u64,
    /// Unix timestamp (seconds) of the most recent checkpoint attempted —
    /// `0` if none has run yet this process.
    pub last_checkpoint_unix: u64,
    /// Block number of the most recent checkpoint with at least one
    /// completed comparison — `0` if none has ever succeeded this process.
    pub last_success_block: u64,
    /// Unix timestamp (seconds) of the most recent checkpoint with at least
    /// one completed comparison — `0` if none has ever succeeded this
    /// process.
    pub last_success_unix: u64,
    /// Total individual account comparisons completed, summed across every
    /// checkpoint this process has run.
    pub comparisons_total: u64,
    /// Total checkpoints attempted (dark, empty, or successful) this
    /// process.
    pub checkpoints_total: u64,
    /// Consecutive checkpoints that attempted at least one comparison and
    /// had *every* attempt fail. A checkpoint with no candidate accounts at
    /// all (an empty block — nothing was there to check) leaves this
    /// unchanged rather than incrementing it; any checkpoint with at least
    /// one completed comparison resets it to `0`. See
    /// [`NodeState::record_reconcile_checkpoint`].
    pub consecutive_dark: u64,
    /// Whether a reconcile mismatch (or a verified-read error during
    /// reconcile) has halted this deployment. Set by [`NodeState::halt`]
    /// with [`HaltKind::Reconcile`] — the one source of truth for a halt —
    /// and it means more than "nothing new is applied": the already-applied
    /// block may be wrong, so since ADR-0054 the data routes answer `503`
    /// ([`NodeState::is_halted`]) rather than serve it. Narrower than
    /// [`NodeState::is_halted`], which also covers the non-reconcile
    /// integrity stops; this flag stays `reconcile_halted` on `/healthz`
    /// and `risepir_reconcile_halted` on `/metrics`.
    pub halted: bool,
    /// Total checkpoints that were **deferred** (ADR-0036 §3) — skipped
    /// fetching entirely because the block being applied was more than
    /// `RECENT_DEPTH_BLOCKS` behind `finalized`. These also count toward
    /// `consecutive_dark`; this field exists purely so a deferred
    /// checkpoint is distinguishable, in hindsight, from one that actually
    /// attempted and failed.
    pub deferred_total: u64,
    /// How many of the *current* [`Self::consecutive_dark`] streak were
    /// deferrals rather than failed fetches. Reset to `0` by any checkpoint
    /// that actually attempted a comparison, exactly as `consecutive_dark`
    /// is, so `consecutive_deferred == consecutive_dark` means "this entire
    /// dark streak is catch-up lag, and no request has been sent to the
    /// reference provider at all".
    ///
    /// [`Self::deferred_total`] cannot answer that: it is cumulative, so it
    /// says a deferral happened *at some point*, not that the streak
    /// currently being escalated on is made of them. The distinction is the
    /// difference between "the provider is down" and "we are too far behind
    /// to ask it yet" — same darkness, same escalation cadence (ADR-0036
    /// wants both loud), opposite causes and opposite remedies.
    pub consecutive_deferred: u64,
    /// Total deferred-reservoir addresses successfully verified (ADR-0036
    /// §4) — the same "completed comparison" convention `comparisons_total`
    /// uses, counted separately since these are backfilled candidates from
    /// an earlier blind checkpoint rather than the current one's own.
    pub reservoir_checks_total: u64,
    /// Current size of the deferred-reservoir backfill queue (ADR-0036
    /// §4) — a gauge, not a counter: it grows as blind checkpoints queue
    /// candidates and shrinks as later checkpoints drain them.
    pub reservoir_len: u64,
    /// Checkpoints whose reference-block cross-check completed and passed
    /// (ADR-0060), summed across this process.
    pub block_checks_total: u64,
    /// Consecutive checkpoints whose reference-block cross-check could not
    /// complete — the reference answered `null` or the fetch/parse failed.
    /// Reset by a completed one. A reference that serves balances but not
    /// blocks would otherwise leave the whole cross-check silently off.
    pub block_check_dark: u64,
    /// Of the current [`Self::block_check_dark`] streak's kind: consecutive
    /// checkpoints where the reference answered `null` for a block at or
    /// below the feed's finalized height (it is lagging, or the feed lies
    /// about `finalized`). Reset by any non-`null` answer.
    pub reference_behind: u64,
}

/// What the follow loop tells [`NodeState::record_zeroed`] about balances the
/// feed set to `0` only by omission (ADR-0061). Every field is a count to add
/// to the matching `GET /metrics` counter; nothing here names an address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZeroedTally {
    /// Zeroed-by-absence addresses in blocks the loop applied
    /// (`risepir_feed_zeroed_by_absence_total`): the real frequency of the
    /// rule.
    pub seen: u64,
    /// Of those, confirmed `0` (or the credit-only value) by the reference,
    /// before the apply or later from the priority queue
    /// (`risepir_feed_zeroed_confirmed_total`).
    pub confirmed: u64,
    /// Blocks held back because the reference contradicted the feed's zero,
    /// counted per attempt (`risepir_feed_zeroed_contradicted_total`).
    pub contradicted: u64,
    /// Applied without a confirmation (reference unavailable, too far behind,
    /// or past the per-block cap) and queued for the next checkpoint
    /// (`risepir_feed_zeroed_unconfirmed_total`).
    pub unconfirmed: u64,
}

/// How one checkpoint's reference-block cross-check ended, short of a
/// mismatch (a mismatch halts and is never recorded here) — what
/// [`NodeState::record_block_check`] takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockCheckResult {
    /// Every compared field matched (possibly after one re-fetch).
    Verified,
    /// The reference answered `null` for the block.
    ReferenceNull,
    /// The reference could not be asked, timed out, or answered malformed.
    Failed,
}

/// How long, in seconds, the follow loop may go without applying a block
/// while the head is behind `finalized` — or, once caught up, without a
/// successful `finalized` poll — before `GET /healthz` reports `503`
/// (ADR-0053). 900 s is comfortably above the 2-3 minute state saves the
/// follow loop runs inline (`docs/deploy.md`), so a save never trips it, and
/// far above the ~12 s block cadence, so a healthy loop never gets near it.
/// Deliberately *not* a lag measure: a legitimate catch-up (hours behind
/// `finalized`, applying a block per second or so) keeps refreshing the
/// apply timestamp and must never page.
pub const FOLLOW_STALL_SECS: u64 = 900;

/// Consecutive reconcile dark/deferred checkpoints at which the reconcile
/// backstop is reported as degraded (`GET /healthz`'s `degraded=` line) and
/// at which the follow loop logs its escalation (`risepir-rpc`'s
/// `DARK_ESCALATION_THRESHOLD` is this constant) — one number, so the log
/// line and the health line can never disagree about when the streak became
/// worth an operator's attention.
pub const DARK_ESCALATION_THRESHOLD: u64 = 20;

/// Consecutive checkpoints at which the *reference* answering `null` for a
/// block the feed calls finalized is reported (`degraded=reference_behind` on
/// `GET /healthz` and a `DEGRADED` log line, ADR-0060). Small on purpose: a
/// finalized block is ~13 minutes old, so a healthy reference has it, and a
/// run of nulls means a lagging reference or a feed lying about `finalized`
/// — worth a look, never a halt (ADR-0027).
pub const REFERENCE_BEHIND_THRESHOLD: u64 = 5;

/// Longest `follow_exit_reason` `GET /healthz` echoes, in characters.
const MAX_EXIT_REASON_CHARS: usize = 300;

/// Why the follow loop stopped, as far as the store's consistency goes
/// (ADR-0053). The distinction decides how loud the stop must be: a `Dead`
/// loop leaves a store that is consistent at its head (stale, never wrong);
/// an `Integrity` stop means state the loop already applied may be wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopKind {
    /// Already-applied state may be wrong: a reconcile mismatch, a
    /// verified-read error in the loop, a corrupt stored value, a block
    /// number inconsistency in the prefetcher, or a panicked follow task
    /// (the store's state is then unknown). Recovery is a re-bootstrap.
    Integrity,
    /// The store is known to be consistent at its head, but nothing more
    /// will be applied: any `apply_block` error (the apply is
    /// all-or-nothing, so it left the store untouched), or a feed that can
    /// no longer be followed. The deployment keeps answering, stale.
    Dead,
}

impl StopKind {
    /// The `follow_exit_kind=` value `GET /healthz` reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Integrity => "integrity",
            Self::Dead => "dead",
        }
    }
}

/// Which check raised an integrity halt ([`NodeState::halt`], ADR-0054).
/// A fixed, closed set — the token is public (it is in the `503` body of
/// every refused data route), so it is never free text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HaltKind {
    /// The cross-provider reconcile check disagreed with the store, or a
    /// verified read inside it failed.
    Reconcile,
    /// Any other integrity stop ([`StopKind::Integrity`]): a corrupt stored
    /// value, a prefetch block-number inconsistency, a verified-read error
    /// while filtering credits or corrections, or a panicked follow task.
    Integrity,
}

impl HaltKind {
    /// The token in the `503` body and in the persisted halt marker.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reconcile => "reconcile",
            Self::Integrity => "integrity",
        }
    }
}

/// What an integrity halt recorded ([`NodeState::halt`]): why, at which
/// head block, and when. The first halt wins; this is what the `503` body,
/// `GET /healthz` and the persisted `<state>.halted` marker report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaltInfo {
    /// Which check raised the halt.
    pub kind: HaltKind,
    /// The specific cause, collapsed to one line and capped (it can echo a
    /// provider's or a store's error text). Operator-facing only: it is in
    /// the marker and `/healthz`, never in a data route's `503` body.
    pub reason: String,
    /// The applied head block when the halt was raised.
    pub block: u64,
    /// Unix seconds when the halt was raised.
    pub unix: u64,
}

/// The follow loop's liveness record (ADR-0053) — everything `GET /healthz`
/// and `GET /metrics` need to tell "following" from "stopped" or "wedged".
/// All timestamps are unix seconds, `0` = never recorded this process.
#[derive(Debug)]
struct FollowHealth {
    /// Whether this deployment runs a follow loop at all (`mainnet`; never
    /// mock/demo). Set once at startup, before serving begins — the same
    /// shape as [`ReconcileHealth::configured`].
    configured: std::sync::atomic::AtomicBool,
    /// `true` from [`NodeState::set_follow_configured`] until the loop is
    /// recorded as stopped.
    alive: std::sync::atomic::AtomicBool,
    /// Top of every loop iteration, retries included.
    last_tick_unix: AtomicU64,
    /// After every successful block apply.
    last_apply_unix: AtomicU64,
    /// After every successful `finalized` poll.
    last_poll_unix: AtomicU64,
    /// Process start, the baseline for the two staleness checks until the
    /// first apply/poll lands, so a fresh process is not born unhealthy.
    started_unix: u64,
    /// Why and how the loop stopped; the first recorded stop wins.
    exit: Mutex<Option<(StopKind, String)>>,
}

/// What `GET /healthz` concluded ([`NodeState::health_verdict`]): the reason
/// names behind a `503` (`unhealthy`) and behind a `200` that an operator
/// should still look at (`degraded`). Both are fixed `&'static str` tokens,
/// never free text, so they are safe in a first line and a metric.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HealthVerdict {
    /// Reasons the deployment is unhealthy; empty = `200`.
    pub unhealthy: Vec<&'static str>,
    /// Reasons to look, without failing the probe.
    pub degraded: Vec<&'static str>,
}

impl HealthVerdict {
    /// `true` iff `GET /healthz` returns `200`.
    pub fn healthy(&self) -> bool {
        self.unhealthy.is_empty()
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// This process's resident set size, in bytes — `risepir_process_rss_bytes`
/// (ADR-0039's follow-on). Linux only: parses the `VmRSS:` line of
/// `/proc/self/status`, which the kernel already reports in kibibytes
/// (`kB` in that file is actually 1024 bytes, a long-standing `/proc`
/// naming quirk) — no page-size assumption needed, unlike
/// `/proc/self/statm`'s page-count fields. `0` on any read/parse failure
/// and on every non-Linux target: this is a best-effort operational
/// gauge, never something `GET /metrics` should fail or block over.
/// Plain file I/O, no `unsafe` `sysconf` FFI call (every crate here
/// forbids `unsafe_code`) and no new dependency for something this small
/// — the same "hand-roll it" precedent ADR-0039 itself sets.
#[cfg(target_os = "linux")]
fn process_rss_bytes() -> u64 {
    let Ok(contents) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    let Some(line) = contents.lines().find(|l| l.starts_with("VmRSS:")) else {
        return 0;
    };
    // `VmRSS:` <whitespace> <kB count> <whitespace> `kB` — the count is
    // always the line's second whitespace-separated field.
    line.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
        .map(|kib| kib.saturating_mul(1024))
        .unwrap_or(0)
}

#[cfg(not(target_os = "linux"))]
fn process_rss_bytes() -> u64 {
    0
}

/// Everything the lock guards: the PIR server, its sliding delta-ring
/// window, and a bounded per-block delta index for immutable
/// `GET /delta/{block}` lookups. `per_block` exists because [`DeltaRing`]
/// only answers coalesced *ranges* (`range(from, to)`), not "give me
/// exactly block N's own delta" — ADR-0006 wants deltas served as
/// immutable per-block objects, so this index keeps the individual
/// per-block bytes retrievable, capped to exactly the ring's own retention
/// window (see [`NodeState::apply_block`]).
struct Inner {
    server: RisePirServer<Segmented2aryScheme, SimplePirBackend>,
    ring: DeltaRing,
    per_block: BTreeMap<u64, BlockDelta>,
}

/// One fully wire-encoded `GET /setup` response, cached by the block its
/// [`risepir_server::SetupBundle`] was pinned at (ADR-0028). `bytes` is
/// exactly what [`wire::encode_setup`] produced — cloning it (`bytes::Bytes`,
/// re-exported as [`axum::body::Bytes`]) is a refcount bump, never a copy,
/// which is what makes handing every concurrent `/setup` caller its own
/// clone O(1) in the number of callers instead of O(N) in encoded bytes.
/// (Per *generation*: a slow reader keeps its generation's buffer alive after
/// the cache has moved on, so the live total is O(live generations), which
/// [`MAX_LIVE_SETUP_GENERATIONS`] bounds — [`SetupBuf`].)
struct CachedSetup {
    /// The block this bundle was pinned at when it was encoded — compared
    /// against the server's *current* head to decide whether the bytes are
    /// still safe to serve (see [`NodeState::setup_bytes`]).
    block: u64,
    /// The full `GET /setup` response body.
    bytes: Bytes,
}

/// The owner behind a cached `/setup` response's [`Bytes`]: the encoded
/// buffer plus a gauge of how many such buffers are alive. The gauge goes up
/// when one is built and down when its last [`Bytes`] handle — the cache
/// entry, a streaming response, or a `Range` slice of either, since a slice
/// keeps the whole allocation — is dropped. That makes it the number of
/// ~553 MB buffers actually resident, which is what
/// [`MAX_LIVE_SETUP_GENERATIONS`] has to bound (#74).
struct SetupBuf {
    buf: Vec<u8>,
    live: Arc<AtomicUsize>,
}

impl SetupBuf {
    fn new(buf: Vec<u8>, live: Arc<AtomicUsize>) -> Self {
        live.fetch_add(1, Ordering::SeqCst);
        Self { buf, live }
    }
}

impl AsRef<[u8]> for SetupBuf {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for SetupBuf {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

/// [`NodeState::setup_bytes`] needed a regeneration while
/// [`MAX_LIVE_SETUP_GENERATIONS`] encoded buffers were already alive.
struct SetupBusy;

/// Instrumentation for the admission-control tests (#74): a delay injected
/// into the `/answer` scan and the `/sync` coalesce, and counters of how many
/// of each actually started. All zero by default and settable only through
/// the `#[doc(hidden)]` `NodeState::test_*` methods, which nothing in this
/// workspace but the tests calls — no CLI flag, no environment variable.
#[derive(Default)]
struct TestHooks {
    scan_delay_ms: AtomicU64,
    coalesce_delay_ms: AtomicU64,
    scans_started: AtomicUsize,
    coalesces_started: AtomicUsize,
}

/// Sets its flag when dropped. The `/answer` handler holds one across the
/// scan: if the client goes away (or the request timeout fires) the handler
/// future is dropped, the flag is set, and a scan that has not yet started is
/// skipped instead of burning the store's bandwidth for nobody.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Shared server state behind `Arc` (ADR-0010).
pub struct NodeState {
    inner: RwLock<Inner>,
    /// Whether the served set is the *complete* nonzero-balance universe.
    /// Served to clients via `GET /mode` because the `NotFound` policy
    /// hangs on it (complete ⇒ absence is exactly `0x0`, ADR-0015;
    /// partial ⇒ absence is *unknown* and must error) — a remote front
    /// end guessing this flag would be a silent-wrong-answer bug.
    complete: bool,
    /// Per-segment SimplePIR reshape geometry (`reshape_rows` /
    /// `reshape_row_width`), cached once at construction.
    ///
    /// `RisePirServer` exposes no lighter-weight accessor than
    /// [`RisePirServer::setup`], which also clones every segment's *hint*
    /// (potentially tens of MB) — far too expensive to pay on every
    /// `/answer` request just to learn a handful of `u32` reshape
    /// dimensions. Those dimensions never change across
    /// [`RisePirServer::apply_block`] calls (only a `full_rebuild`, which
    /// this server never performs, would change them), so paying the
    /// `.setup()` cost once here and keeping only the cheap
    /// `backend_params` — never the hints — is sound.
    ///
    /// This is what lets [`wire::decode_query_bundle`] /
    /// [`wire::decode_response_bundle`] bound each segment's `Vec<u32>` to
    /// its *exact* expected length instead of merely "however many 4-byte
    /// groups fit the body" — see those functions' docs for the
    /// out-of-bounds server/client panic that exactness closes.
    backend_params: Vec<SimpleServerParams>,
    /// Recently-touched **addresses** (not key hashes), newest last, for
    /// `GET /recent`.
    ///
    /// # Why this exists, and why it costs no privacy
    ///
    /// A partial deployment (ADR-0015/0017) only knows accounts touched
    /// since it bootstrapped, so a visitor typing an arbitrary address
    /// gets an honest "not in the tracked set" error and learns nothing
    /// about the system. This gives the front end a handful of addresses
    /// that *are* in the set, so the demo can demonstrate something.
    ///
    /// It leaks nothing: these are addresses from recent blocks, which is
    /// public chain data anyone can read from any node, and it is served
    /// to everyone identically. Crucially it does not weaken the PIR
    /// property — fetching the list is a separate, address-free request,
    /// and the server still cannot tell which entry (if any) the visitor
    /// then queried. That distinction is stated on the page rather than
    /// left for the reader to work out.
    ///
    /// Separate lock from `inner`: it is written by the block-follow
    /// driver and read by `/recent`, neither of which should ever wait on
    /// the PIR server's own lock.
    recent: RwLock<VecDeque<[u8; 20]>>,

    /// Cross-provider reconciliation health — see [`ReconcileHealth`].
    ///
    /// Same reasoning as `recent`'s own lock, one step further: a
    /// `std::sync::Mutex` rather than the async `tokio::sync::RwLock`
    /// `recent` uses, because every critical section here is a handful of
    /// field writes/reads with no `.await` inside it (tokio's own guidance
    /// is that a `std` mutex held only that briefly is the right tool, not
    /// the async one). Written by the follow loop in `risepir-rpc` after
    /// every checkpoint; read by `GET /healthz`. Never inside `inner`'s
    /// lock — a `/healthz` probe must not queue behind `/answer` traffic
    /// just to report a handful of counters.
    reconcile: Mutex<ReconcileHealth>,

    /// The one-line post-bootstrap snapshot-audit summary `GET /healthz`
    /// reports (ADR-0040) — `"unknown"` until
    /// [`Self::set_snapshot_audit_line`] is called (a deployment that
    /// never ran the audit, or has not finished it yet). Owned entirely by
    /// `risepir-rpc`'s mainnet module: this crate neither computes nor
    /// interprets the numbers, it only stores and displays whatever
    /// pre-formatted line it is given, the same "ADR-0027 rejected a
    /// second endpoint/format for a handful of counters" reasoning applied
    /// one level further — the Wilson-interval arithmetic lives with the
    /// feature that owns it, not with the HTTP transport. Same `std::sync`
    /// mutex reasoning as `reconcile` above: every access is a plain
    /// string read/write with no `.await` inside it.
    snapshot_audit: Mutex<String>,

    /// The shared `GET /setup` response cache (ADR-0028) — `None` until the
    /// first `/setup` request populates it. A **separate** lock from
    /// `inner`, same reasoning as `recent` above, with one addition: lock
    /// *order* matters here, because regenerating the cache needs both
    /// locks at once. [`Self::setup_bytes`] always takes `setup_cache`
    /// first and `inner` second, and nothing in this crate ever acquires
    /// them the other way round — reversing that order on some future
    /// caller would be a deadlock waiting to happen.
    ///
    /// A mutex, not another `RwLock`: every caller that finds the cache
    /// stale must serialize behind whichever caller is already
    /// regenerating it (two concurrent regenerations would just waste a
    /// second 553.82 MB encode — was 830.73 MB before ADR-0034), so there
    /// is no useful read/write distinction
    /// to preserve the way there is for `inner`. And tokio's rather than
    /// `std`'s — unlike `reconcile` above, this guard is held across an
    /// `.await` (the `inner.read()` inside [`Self::setup_bytes`]), which a
    /// blocking mutex must never be.
    setup_cache: AsyncMutex<Option<CachedSetup>>,

    /// Running `/answer` scans (#74, ADR-0068): [`ANSWER_MAX_RUNNING`]
    /// permits. A scan holds one for its whole duration, on a blocking
    /// thread, even if its client has gone.
    answer_slots: Arc<Semaphore>,
    /// Waiting `/answer` requests: [`ANSWER_MAX_QUEUED`] permits, held from
    /// admission until a running slot is won. No permit ⇒ `503`.
    answer_queue: Arc<Semaphore>,
    /// Running `/sync` coalesce-and-encode jobs ([`SYNC_MAX_RUNNING`]).
    sync_slots: Arc<Semaphore>,
    /// The most recent encoded `/sync` responses, `(from, to)` → bytes,
    /// oldest first ([`SYNC_CACHE_CAPACITY`]). A key is immutable — the ring
    /// only ever appends, and an entry is made only for a range the ring
    /// fully covered — so eviction is the only invalidation. `std` mutex:
    /// a few pointer moves, no `.await` inside.
    sync_cache: Mutex<VecDeque<((u64, u64), Bytes)>>,
    /// Encoded `/setup` buffers currently alive ([`SetupBuf`]).
    live_setup_generations: Arc<AtomicUsize>,
    /// Test-only instrumentation ([`TestHooks`]).
    test_hooks: TestHooks,

    /// How many times [`Self::setup_bytes`] has actually (re)encoded a
    /// bundle, as opposed to serving an existing cache hit. Test-only
    /// instrumentation (see [`Self::setup_generation`]); nothing in this
    /// crate's own request handling reads it.
    setup_generation: AtomicUsize,

    /// This deployment's hint-lineage identity
    /// ([`wire::lineage_epoch`], ADR-0033), fixed at construction: a pure
    /// function of the per-segment LWE seeds (random per bootstrap,
    /// persisted in the state file), so it is stable across restarts of
    /// the *same* lineage and differs across re-bootstraps.
    ///
    /// `GET /sync`, `POST /answer`, and `GET /delta/{block}` all require
    /// the caller to present this value and refuse to serve across a
    /// mismatch. Without that check, a client holding a hint from a
    /// *previous* bootstrap could catch a `200` from `/sync` whenever
    /// this process's replay head passes within ring range of the
    /// client's pinned block — and mismatched-lineage deltas applied to
    /// that hint make the fingerprint scan miss, which a complete-mode
    /// client maps to `0x0`: a silently wrong balance, the one absolutely
    /// forbidden failure. Layouts genuinely differ per bootstrap
    /// (`segmented_cuckoo` picks slots and eviction victims via
    /// `rand::rng()`), so this is a real, reachable path, not
    /// belt-and-braces.
    epoch: String,

    /// When this `NodeState` was constructed — `GET /metrics`'s
    /// `risepir_process_uptime_seconds` (ADR-0039) is `started.elapsed()`.
    /// An `Instant`, not a wall-clock timestamp: it cannot go backwards
    /// under a clock adjustment, which a subtraction against
    /// `SystemTime::now()` could.
    started: Instant,

    /// Aggregate request/error counters and the answer-latency histogram
    /// ([`crate::metrics::Counters`], ADR-0039) — a `std::sync::Mutex`,
    /// the same precedent `reconcile` above sets: every critical section
    /// here is a handful of map/counter updates with no `.await` inside
    /// it. Deliberately outside `inner`: a `/metrics` scrape must never
    /// queue behind `/answer` traffic, and `/answer` must never queue
    /// behind a scrape.
    counters: Mutex<crate::metrics::Counters>,

    /// Most recent `finalized` height the follow loop (`risepir-rpc`'s
    /// `mainnet.rs`) observed — `0` until its first successful poll, and
    /// always `0` for a deployment with no follow loop (mock/demo). This
    /// is the number ADR-0039 exists for: the 2026-07-28 report that took
    /// 35 minutes of SSH plus hand-rolled `curl` loops to diagnose would
    /// have been one glance at `risepir_finalized_block` /
    /// `risepir_block_lag` against `risepir_head_block`. An `AtomicU64`
    /// rather than a `Mutex`: one counter with no invariant to hold
    /// jointly with any other field.
    finalized: AtomicU64,

    /// Most recent state-save / delta-journal outcome the follow loop has
    /// observed ([`crate::metrics::SaveState`], ADR-0039) — same
    /// `std::sync::Mutex` reasoning as `counters` above. `risepir-rpc`'s
    /// `StateSaver` lives in a crate that depends on this one, never the
    /// reverse, so it cannot be named here directly; the follow loop
    /// translates its own `SaveOutcome`/journal state into these plain
    /// fields via [`Self::record_save_outcome`] and friends.
    save_state: Mutex<crate::metrics::SaveState>,

    /// Whether `POST /answer` should carry the `x-risepir-answer-*-ns`
    /// timing headers (`--answer-timing-header`, off by default) — set
    /// once at startup via [`Self::set_answer_timing_header`], the same
    /// "only the deployment's own startup flags know this" shape
    /// [`Self::set_reconcile_configured`] already established. An
    /// `AtomicBool` rather than a plain field: read on every `/answer`
    /// request, so it must not require locking anything the request path
    /// doesn't already need.
    answer_timing_header: std::sync::atomic::AtomicBool,

    /// The follow loop's liveness record (ADR-0053): heartbeat timestamps
    /// the loop publishes, plus why it stopped if it did. Drives
    /// `GET /healthz`'s status code and `GET /metrics`' `risepir_follow_*`
    /// / `risepir_healthy` gauges.
    follow: FollowHealth,

    /// The integrity-halt fast path (ADR-0054): checked first thing in
    /// every data route, so a halted deployment stops answering with one
    /// atomic load and no lock. Set only by [`Self::halt`], after
    /// `halt_info` is filled in, and never cleared — recovery is a
    /// re-bootstrap, i.e. a new process.
    halted: std::sync::atomic::AtomicBool,
    /// The recorded halt; the first one wins ([`Self::halt`]). A `std`
    /// mutex for the same reason as `reconcile`: a few field accesses, no
    /// `.await` inside.
    halt_info: Mutex<Option<HaltInfo>>,
    /// The applied head block, mirrored out of `inner` at construction and
    /// after every successful apply, so [`Self::halt`] (synchronous,
    /// callable from anywhere) can record a block without taking the async
    /// lock. Informational only — never read to make a serving decision.
    head_block: AtomicU64,
    /// How many keys the server has quarantined (ADR-0056), mirrored out of
    /// `inner` at construction and under the write lock after every apply,
    /// so every response can carry `x-risepir-quarantine` and
    /// [`Self::health_verdict`] can report `degraded=quarantine` without
    /// taking the async lock. Monotone within a process (rollback truncates
    /// only inside a failed apply, before this is updated).
    quarantine_count: AtomicUsize,
}

/// Everything [`NodeState::apply_block_reporting`] learns about one
/// block's apply — the delta, its classification/timing report, and the
/// two measurements only this layer can add (lock-wait time and encoded
/// delta size). No address or balance anywhere in it.
#[derive(Clone, Debug)]
pub struct BlockApplyOutcome {
    /// The [`BlockDelta`] this block produced.
    pub delta: BlockDelta,
    /// Mutation-kind counts and per-stage timings — see
    /// [`BlockApplyReport`].
    pub report: BlockApplyReport,
    /// B8: wall-clock time of the inner
    /// `RisePirServer::apply_block_reporting` call alone (lock already
    /// held; see [`NodeState::apply_block_reporting`]'s docs).
    pub apply_duration: Duration,
    /// Time spent queued for `NodeState`'s write lock before this call's
    /// own `apply_duration` began.
    pub lock_wait: Duration,
    /// B9: `delta.encoded_len()` — see
    /// [`NodeState::apply_block_reporting`]'s docs.
    pub delta_bytes: u64,
    /// The keys this block newly quarantined (ADR-0056), in insertion
    /// order — the follow loop logs each `CRITICAL` and persists the set
    /// before journaling the block. Public chain data.
    pub quarantine_added: Vec<risepir_proto::AddressHash>,
}

impl NodeState {
    /// Wrap a freshly-built [`RisePirServer`] plus an (initially empty)
    /// [`DeltaRing`] for HTTP serving. The per-block delta index starts
    /// empty and grows as [`Self::apply_block`] is called. `complete`
    /// declares whether the served set is the complete nonzero-balance
    /// universe — see the field's docs; a mock deployment's synthetic
    /// universe is complete by construction.
    pub fn new(
        server: RisePirServer<Segmented2aryScheme, SimplePirBackend>,
        ring: DeltaRing,
        complete: bool,
    ) -> Self {
        // One-time cost, paid once at startup — see the field's docs.
        let backend_params = server.setup().backend_params;
        let epoch = wire::lineage_epoch(&backend_params);
        let head_block = AtomicU64::new(server.block());
        let quarantine_count = AtomicUsize::new(server.quarantine().len());
        Self {
            inner: RwLock::new(Inner {
                server,
                ring,
                per_block: BTreeMap::new(),
            }),
            backend_params,
            complete,
            recent: RwLock::new(VecDeque::new()),
            reconcile: Mutex::new(ReconcileHealth::default()),
            snapshot_audit: Mutex::new("unknown".to_string()),
            setup_cache: AsyncMutex::new(None),
            answer_slots: Arc::new(Semaphore::new(ANSWER_MAX_RUNNING)),
            answer_queue: Arc::new(Semaphore::new(ANSWER_MAX_QUEUED)),
            sync_slots: Arc::new(Semaphore::new(SYNC_MAX_RUNNING)),
            sync_cache: Mutex::new(VecDeque::with_capacity(SYNC_CACHE_CAPACITY)),
            live_setup_generations: Arc::new(AtomicUsize::new(0)),
            test_hooks: TestHooks::default(),
            setup_generation: AtomicUsize::new(0),
            epoch,
            started: Instant::now(),
            counters: Mutex::new(crate::metrics::Counters::new()),
            finalized: AtomicU64::new(0),
            save_state: Mutex::new(crate::metrics::SaveState::new()),
            answer_timing_header: std::sync::atomic::AtomicBool::new(false),
            follow: FollowHealth {
                configured: std::sync::atomic::AtomicBool::new(false),
                alive: std::sync::atomic::AtomicBool::new(false),
                last_tick_unix: AtomicU64::new(0),
                last_apply_unix: AtomicU64::new(0),
                last_poll_unix: AtomicU64::new(0),
                started_unix: unix_now(),
                exit: Mutex::new(None),
            },
            halted: std::sync::atomic::AtomicBool::new(false),
            halt_info: Mutex::new(None),
            head_block,
            quarantine_count,
        }
    }

    /// Number of quarantined keys (ADR-0056) — what `x-risepir-quarantine`
    /// carries on `/answer`, `/head`, `/setup` and `/sync`.
    pub fn quarantine_count(&self) -> usize {
        self.quarantine_count.load(Ordering::Acquire)
    }

    /// The current quarantine list, insertion-ordered, copied under the read
    /// lock.
    pub async fn quarantined_keys(&self) -> Vec<risepir_proto::AddressHash> {
        self.inner.read().await.server.quarantine().keys().to_vec()
    }

    /// Whether `key` is quarantined (ADR-0056) — the reconcile and
    /// hard-refresh paths never compare such a key.
    pub async fn is_quarantined(&self, key: &risepir_proto::AddressHash) -> bool {
        self.inner.read().await.server.is_quarantined(key)
    }

    /// This deployment's hint-lineage epoch — see the field's docs and
    /// ADR-0033. Fixed for the process lifetime.
    pub fn epoch(&self) -> &str {
        &self.epoch
    }

    /// Record addresses this deployment now tracks, for `GET /recent` —
    /// see the field's docs. Newest win; the buffer is capped at
    /// [`RECENT_CAPACITY`] and duplicates are collapsed so a repeatedly
    /// active account cannot crowd the list out.
    ///
    /// Called by the block-follow driver with the block's own touched
    /// addresses (`risepir-rpc`'s mainnet loop), or once at startup with a
    /// fixed set (the mock demo). Never exposed over HTTP: nothing a
    /// client sends can put an address in this list.
    pub async fn note_recent(&self, addrs: impl IntoIterator<Item = [u8; 20]>) {
        let mut recent = self.recent.write().await;
        for addr in addrs {
            if let Some(pos) = recent.iter().position(|a| *a == addr) {
                recent.remove(pos);
            }
            recent.push_back(addr);
            while recent.len() > RECENT_CAPACITY {
                recent.pop_front();
            }
        }
    }

    /// Declare whether this deployment reconciles at all
    /// (`reconcile_every > 0`). Called once at startup — before the PIR
    /// listener starts accepting requests, so `GET /healthz` never has a
    /// window where it could observe a stale "not configured" for a
    /// deployment that actually does reconcile.
    ///
    /// A mock/demo deployment (`risepir-rpc demo`) never calls this, which
    /// is the honest state: it never reconciles, and `/healthz` must say so
    /// explicitly (`reconcile_configured=0`) rather than have the field
    /// silently absent — an absent field reads as "healthy" to a monitor
    /// that does not know better, exactly the failure this type exists to
    /// close (ADR-0027).
    pub fn set_reconcile_configured(&self, configured: bool) {
        self.reconcile_lock().configured = configured;
    }

    /// Record one reconciliation checkpoint's outcome — called by the
    /// follow loop in `risepir-rpc` after every `reconcile_every`-th block
    /// — and return the freshly updated snapshot, so the caller can decide
    /// whether to escalate without a second lock acquisition.
    ///
    /// `checked` is the number of comparisons that actually completed this
    /// checkpoint; `dark` is whether at least one comparison was attempted
    /// and *every* attempt failed; `deferred` is whether this checkpoint
    /// skipped fetching entirely because the block was too far behind
    /// `finalized` (ADR-0036 §3). **A checkpoint with no candidate accounts
    /// at all must pass `checked = 0, dark = false, deferred = false`** —
    /// that is what leaves [`ReconcileHealth::consecutive_dark`] unchanged
    /// rather than incrementing it. Conflating "nothing to check" with
    /// "checked and every attempt failed" was the root cause of the
    /// 2026-07-26 blind spot this type exists to close — see the struct's
    /// docs. `deferred` bumps [`ReconcileHealth::deferred_total`] and, like
    /// `dark`, counts toward `consecutive_dark` — a deferred checkpoint is
    /// blind by policy rather than by a failed attempt, but it is exactly
    /// as blind, and ADR-0027's escalation must treat it that way.
    ///
    /// Any checkpoint with `checked > 0` resets `consecutive_dark` to `0`
    /// and advances `last_success_block`/`last_success_unix`, regardless of
    /// `dark`/`deferred` (they are mutually exclusive with `checked > 0` in
    /// practice, but `checked > 0` wins if a caller ever passed both).
    pub fn record_reconcile_checkpoint(
        &self,
        block: u64,
        checked: usize,
        dark: bool,
        deferred: bool,
    ) -> ReconcileHealth {
        let now = unix_now();
        let mut h = self.reconcile_lock();
        h.last_checkpoint_block = block;
        h.last_checkpoint_unix = now;
        h.checkpoints_total += 1;
        h.comparisons_total += checked as u64;
        if deferred {
            h.deferred_total += 1;
        }
        if checked > 0 {
            h.last_success_block = block;
            h.last_success_unix = now;
            h.consecutive_dark = 0;
            h.consecutive_deferred = 0;
        } else if dark || deferred {
            h.consecutive_dark += 1;
            // Tracked alongside, not instead: the streak and its escalation
            // cadence are unchanged (ADR-0036 wants a deferral to page on
            // the same schedule a failed fetch does). This only records
            // *what kind* of darkness the streak is made of, so the
            // escalation can name the right cause. A failed fetch breaks
            // the all-deferred run without breaking the dark one.
            if deferred {
                h.consecutive_deferred += 1;
            } else {
                h.consecutive_deferred = 0;
            }
        }
        // else: an empty-block checkpoint — `consecutive_dark` is left
        // exactly as it was; see the field's docs.
        *h
    }

    /// Record one checkpoint's reference-block cross-check outcome
    /// ([`BlockCheckResult`], ADR-0060) and return the updated snapshot.
    /// A checkpoint that never asked (deferred while catching up) records
    /// nothing.
    pub fn record_block_check(&self, result: BlockCheckResult) -> ReconcileHealth {
        let mut h = self.reconcile_lock();
        match result {
            BlockCheckResult::Verified => {
                h.block_checks_total += 1;
                h.block_check_dark = 0;
                h.reference_behind = 0;
            }
            BlockCheckResult::ReferenceNull => {
                h.block_check_dark += 1;
                h.reference_behind += 1;
            }
            BlockCheckResult::Failed => {
                h.block_check_dark += 1;
                h.reference_behind = 0;
            }
        }
        *h
    }

    /// Record one deferred-reservoir address successfully verified
    /// (ADR-0036 §4) — the same "completed comparison" convention
    /// [`ReconcileHealth::comparisons_total`] uses, counted separately into
    /// [`ReconcileHealth::reservoir_checks_total`] since these are
    /// backfilled candidates from an earlier blind checkpoint rather than
    /// the current one's own.
    pub fn record_reservoir_check(&self) {
        self.reconcile_lock().reservoir_checks_total += 1;
    }

    /// Adds `t` to the `risepir_feed_zeroed_*` counters (ADR-0061).
    pub fn record_zeroed(&self, t: ZeroedTally) {
        let mut c = self.counters_lock();
        c.zeroed.seen += t.seen;
        c.zeroed.confirmed += t.confirmed;
        c.zeroed.contradicted += t.contradicted;
        c.zeroed.unconfirmed += t.unconfirmed;
    }

    /// Sets the `risepir_feed_zeroed_priority_queue_len` gauge: addresses
    /// applied as zero without a confirmation that still await the next
    /// checkpoint (ADR-0061).
    pub fn set_zeroed_priority_len(&self, len: u64) {
        self.counters_lock().zeroed_priority_len = len;
    }

    /// Update the deferred-reservoir size gauge
    /// ([`ReconcileHealth::reservoir_len`]) — called by the follow loop in
    /// `risepir-rpc` whenever it changes (a blind checkpoint enqueues
    /// candidates, a non-deferred one drains them).
    pub fn set_reservoir_len(&self, len: u64) {
        self.reconcile_lock().reservoir_len = len;
    }

    /// Raises the integrity halt (ADR-0054): from here on every data route
    /// answers `503` ([`Self::is_halted`]), because state the follow loop
    /// already applied may be wrong — a reconcile mismatch, a corrupt
    /// stored value, an unknowable store after a panic. The single source
    /// of truth: [`Self::record_follow_stop`] with
    /// [`StopKind::Integrity`] ends here too, and a
    /// [`HaltKind::Reconcile`] halt additionally sets
    /// [`ReconcileHealth::halted`] for the `risepir_reconcile_halted`
    /// gauge.
    ///
    /// Idempotent, first wins: returns `true` iff this call raised the
    /// halt, `false` if one was already recorded (its kind, reason and
    /// block are kept — a later report can never overwrite the specific
    /// cause). The block recorded is the head as of the last applied block.
    /// This crate holds no state path, so persisting the halt
    /// (`<state>.halted`) is the caller's job, from [`Self::halt_info`].
    pub fn halt(&self, kind: HaltKind, reason: &str) -> bool {
        let first = {
            let mut info = self.halt_info.lock().unwrap_or_else(|e| e.into_inner());
            if info.is_some() {
                false
            } else {
                *info = Some(HaltInfo {
                    kind,
                    reason: one_line(reason),
                    block: self.head_block.load(Ordering::Relaxed),
                    unix: unix_now(),
                });
                true
            }
        };
        if kind == HaltKind::Reconcile {
            // Independent of who got there first: this gauge reports that
            // the reconcile check itself failed.
            self.reconcile_lock().halted = true;
        }
        // After the info is in place, so a handler that sees the flag can
        // always read what it says.
        self.halted.store(true, Ordering::Release);
        first
    }

    /// Whether an integrity halt has been raised ([`Self::halt`]) — the
    /// check every data route makes before touching the store.
    pub fn is_halted(&self) -> bool {
        self.halted.load(Ordering::Acquire)
    }

    /// The recorded integrity halt, if any.
    pub fn halt_info(&self) -> Option<HaltInfo> {
        self.halt_info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Snapshot of the current reconciliation health — what `GET /healthz`
    /// reports.
    pub fn reconcile_health(&self) -> ReconcileHealth {
        *self.reconcile_lock()
    }

    /// Locks `reconcile`, recovering the inner value on poison rather than
    /// panicking. Every critical section behind this lock is a handful of
    /// infallible field updates, so poisoning is not expected in practice —
    /// but `GET /healthz` is a liveness probe, and a probe handler must
    /// never itself panic (this crate's panic-free discipline applies here
    /// too, not just to adversarial wire input): best-effort stale-but-safe
    /// counters beat failing the request.
    fn reconcile_lock(&self) -> std::sync::MutexGuard<'_, ReconcileHealth> {
        self.reconcile.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ─── ADR-0039: metrics-publishing setters ──────────────────────────
    //
    // Every method in this section exists because *something outside this
    // crate* — almost always `risepir-rpc`'s follow loop — is the only
    // thing that ever learns the value in question, exactly the shape
    // `set_reconcile_configured` / `record_reconcile_checkpoint` above
    // already established for reconcile health. None of these are on any
    // hot path: they are called once per poll/save/append, never per
    // `/answer`.

    /// Records the follow loop's most recently polled `finalized` height —
    /// see the field's own docs for why this is the number that matters
    /// most. `Ordering::Relaxed` both ways: this is a monitoring gauge,
    /// never a value anything in this crate reads back to make a serving
    /// decision, so there is no ordering to preserve with any other field.
    pub fn set_finalized(&self, finalized: u64) {
        self.finalized.store(finalized, Ordering::Relaxed);
    }

    /// The most recent value [`Self::set_finalized`] recorded.
    fn finalized(&self) -> u64 {
        self.finalized.load(Ordering::Relaxed)
    }

    // ─── ADR-0053: follow-loop liveness ────────────────────────────────
    //
    // Timestamps are passed in by the caller (the follow loop's own clock
    // reading, as `record_save_outcome` does), so tests can pin them.

    /// Declares that this deployment runs a follow loop, and that it is
    /// alive as of now — called once at startup, before serving begins and
    /// just before the loop is spawned (mirroring
    /// [`Self::set_reconcile_configured`]). Mock/demo never call it, which
    /// is what makes `GET /healthz` skip every follow check for them.
    pub fn set_follow_configured(&self, configured: bool) {
        self.follow.configured.store(configured, Ordering::Relaxed);
        self.follow.alive.store(configured, Ordering::Relaxed);
    }

    /// The follow loop is at the top of an iteration (retries included).
    pub fn record_follow_tick(&self, unix_now: u64) {
        self.follow
            .last_tick_unix
            .store(unix_now, Ordering::Relaxed);
    }

    /// The follow loop just applied a block.
    pub fn record_follow_apply(&self, unix_now: u64) {
        self.follow
            .last_apply_unix
            .store(unix_now, Ordering::Relaxed);
    }

    /// The follow loop just completed a successful `finalized` poll.
    pub fn record_follow_poll(&self, unix_now: u64) {
        self.follow
            .last_poll_unix
            .store(unix_now, Ordering::Relaxed);
    }

    /// Records that the follow loop has stopped, why, and what that means
    /// for the store ([`StopKind`]); clears `follow_alive`. The first stop
    /// recorded wins, so a later report (the supervisor noticing the task
    /// ended) can never overwrite the loop's own, more specific reason.
    ///
    /// A [`StopKind::Integrity`] stop also raises the integrity halt
    /// ([`Self::halt`], [`HaltKind::Integrity`]): the already-applied state
    /// may be wrong, so the data routes stop answering. A
    /// [`StopKind::Dead`] stop does not — the store is consistent at its
    /// head, merely stale, and keeps answering (`/healthz` still goes
    /// `503`).
    pub fn record_follow_stop(&self, kind: StopKind, reason: &str) {
        let mut exit = self.follow.exit.lock().unwrap_or_else(|e| e.into_inner());
        if exit.is_none() {
            *exit = Some((kind, reason.to_string()));
        }
        drop(exit);
        self.follow.alive.store(false, Ordering::Relaxed);
        if kind == StopKind::Integrity {
            self.halt(HaltKind::Integrity, reason);
        }
    }

    /// The recorded follow stop, if any.
    pub fn follow_exit(&self) -> Option<(StopKind, String)> {
        self.follow
            .exit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// `GET /healthz`'s verdict at wall-clock `now` (unix seconds) for a
    /// server whose applied head is `head` (ADR-0053). Pure apart from
    /// reading this state, so a test can pin every input.
    ///
    /// Unhealthy (`503`): an integrity halt (`reconcile_halted` for a
    /// reconcile mismatch, `integrity_halted` for any other); a recorded follow stop
    /// of either kind; a configured follow loop that is not alive; a
    /// configured loop that is behind `finalized` and has applied nothing
    /// for [`FOLLOW_STALL_SECS`]; a configured loop that has caught up to
    /// the last `finalized` it saw and has not completed a poll for
    /// [`FOLLOW_STALL_SECS`]. The poll check is judged only when caught up
    /// because a catch-up replay applies blocks for hours without polling
    /// again — there the apply check is the one that speaks. Both checks
    /// measure from process start until the first apply/poll lands.
    ///
    /// Degraded (still `200`): a reconcile dark/deferred streak at
    /// [`DARK_ESCALATION_THRESHOLD`], a run of [`REFERENCE_BEHIND_THRESHOLD`]
    /// `null` reference blocks or a long streak of cross-checks that could not
    /// complete (ADR-0060), a broken journal, a non-empty
    /// quarantine set (ADR-0056), a follow
    /// deployment with reconcile switched off. Follow checks are skipped
    /// wholesale when no loop is configured (mock/demo).
    pub fn health_verdict(&self, now: u64, head: u64) -> HealthVerdict {
        let mut v = HealthVerdict::default();
        let rh = self.reconcile_health();
        if rh.halted {
            v.unhealthy.push("reconcile_halted");
        } else if self.is_halted() {
            v.unhealthy.push("integrity_halted");
        }
        let configured = self.follow.configured.load(Ordering::Relaxed);
        if let Some((kind, _)) = self.follow_exit() {
            v.unhealthy.push(match kind {
                StopKind::Integrity => "follow_stopped_integrity",
                StopKind::Dead => "follow_stopped_dead",
            });
        }
        if configured {
            let finalized = self.finalized();
            let since = |t: u64| {
                let base = if t == 0 { self.follow.started_unix } else { t };
                now.saturating_sub(base)
            };
            if !self.follow.alive.load(Ordering::Relaxed) {
                v.unhealthy.push("follow_not_alive");
            }
            if head < finalized {
                if since(self.follow.last_apply_unix.load(Ordering::Relaxed)) > FOLLOW_STALL_SECS {
                    v.unhealthy.push("apply_stalled");
                }
            } else if since(self.follow.last_poll_unix.load(Ordering::Relaxed)) > FOLLOW_STALL_SECS
            {
                v.unhealthy.push("finalized_poll_stale");
            }
            if !rh.configured {
                v.degraded.push("reconcile_not_configured");
            }
        }
        if rh.consecutive_dark >= DARK_ESCALATION_THRESHOLD {
            // A streak made only of deferrals is catch-up lag, not a
            // provider problem — the same split the follow loop's log makes.
            v.degraded
                .push(if rh.consecutive_deferred >= rh.consecutive_dark {
                    "reconcile_catchup"
                } else {
                    "reconcile_dark"
                });
        }
        // ADR-0060: the reference-block cross-check is off or the reference
        // is behind the feed's finalized height. Never unhealthy.
        if rh.reference_behind >= REFERENCE_BEHIND_THRESHOLD {
            v.degraded.push("reference_behind");
        } else if rh.block_check_dark >= DARK_ESCALATION_THRESHOLD {
            v.degraded.push("crosscheck_dark");
        }
        if self.save_lock().journal_broken {
            v.degraded.push("journal_broken");
        }
        // Keys the server cannot place or identify (ADR-0056): still `200`
        // — following continues — but an operator-visible capacity/attack
        // signal, and clients refuse to answer for those keys.
        if self.quarantine_count() > 0 {
            v.degraded.push("quarantine");
        }
        v
    }

    /// Turns the `POST /answer` `x-risepir-answer-*-ns` timing headers on
    /// or off (`--answer-timing-header`, off by default) — called once at
    /// startup by `mainnet`/`mock`, mirroring [`Self::set_reconcile_configured`]'s
    /// identical "a deployment-wide startup flag, set before serving
    /// begins" shape. See the `answer` handler for what the two headers
    /// carry and why both are safe to expose (ADR-0039's timing-side-channel
    /// analysis).
    pub fn set_answer_timing_header(&self, enabled: bool) {
        self.answer_timing_header.store(enabled, Ordering::Relaxed);
    }

    /// Whether [`Self::set_answer_timing_header`] turned the `/answer`
    /// timing headers on. `Ordering::Relaxed`: a plain on/off flag read
    /// once per request, with no other field's ordering to preserve.
    fn answer_timing_header(&self) -> bool {
        self.answer_timing_header.load(Ordering::Relaxed)
    }

    /// Declares whether this deployment persists state at all (`--state`
    /// was given) — called once at startup, mirroring
    /// [`Self::set_reconcile_configured`]'s identical reasoning: an
    /// absent `--state` must read as "not configured" on `GET /metrics`,
    /// never silently as "configured, and simply has not saved yet".
    pub fn set_state_saving_configured(&self, configured: bool) {
        self.save_lock().configured = configured;
    }

    /// Records one *completed* state save (`SaveOutcome::Saved` in
    /// `risepir-rpc`'s `autosave.rs`) — `unix_now` is the caller's own
    /// clock reading (this crate has no reason to read the wall clock a
    /// second time for what is purely a reported timestamp) and
    /// `duration`/`bytes` describe that save. Outcomes that did not write
    /// a file (`Unchanged`/`NotDue`/`Busy`) are not reported here — there
    /// is nothing new to say about the *last* save in those cases.
    pub fn record_save_outcome(&self, unix_now: u64, duration: Duration, bytes: u64) {
        let mut s = self.save_lock();
        s.last_save_unix = unix_now;
        s.last_save_duration_secs = duration.as_secs_f64();
        s.last_save_bytes = bytes;
    }

    /// Records one failed save attempt (`StateSaver::save_with` returned
    /// `Err`) — bumps `risepir_state_save_failures_total` only; the save
    /// path's own `eprintln!` remains the operator-facing detail (see
    /// `docs/threat-model.md` on why a formatted error message never
    /// belongs in a metric label).
    pub fn record_save_failure(&self) {
        self.save_lock().save_failures_total += 1;
    }

    /// Records the current delta journal's depth and health — see
    /// `crate::metrics::SaveState`'s field docs for exactly what
    /// `records_since_save` counts (this process's own running total,
    /// not the on-disk journal's full depth at a resumed restart).
    pub fn record_journal_status(&self, records_since_save: u64, broken: bool) {
        let mut s = self.save_lock();
        s.journal_records_since_save = records_since_save;
        s.journal_broken = broken;
    }

    /// Locks `save_state`, recovering the inner value on poison rather
    /// than panicking — same reasoning as [`Self::reconcile_lock`]: every
    /// critical section behind this lock is a handful of infallible field
    /// updates, and `GET /metrics` must never itself panic.
    fn save_lock(&self) -> std::sync::MutexGuard<'_, crate::metrics::SaveState> {
        self.save_state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Locks `counters`, recovering the inner value on poison — same
    /// reasoning as [`Self::reconcile_lock`].
    fn counters_lock(&self) -> std::sync::MutexGuard<'_, crate::metrics::Counters> {
        self.counters.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Bumps `risepir_requests_total{route,outcome}` — called by
    /// [`track_metrics`] after every request this router serves. `route`
    /// and `outcome` are always `&'static str`s chosen by this crate's own
    /// code (see `crate::metrics`' privacy docs), never derived from
    /// request content.
    fn bump_request(&self, route: &'static str, outcome: &'static str) {
        *self
            .counters_lock()
            .requests
            .entry((route, outcome))
            .or_insert(0) += 1;
    }

    /// Bumps `risepir_request_errors_total{route,class}` — `class` is
    /// always an error **variant name**
    /// ([`ServerError::metric_class`]/[`crate::wire::WireError::metric_class`]/[`ErrorClass`]),
    /// never a formatted message.
    fn bump_error(&self, route: &'static str, class: &'static str) {
        *self
            .counters_lock()
            .request_errors
            .entry((route, class))
            .or_insert(0) += 1;
    }

    /// Folds one `/answer` computation's duration into the
    /// `risepir_answer_duration_seconds` histogram. See the `answer`
    /// handler for exactly what is (and is not) under this clock.
    fn observe_answer_duration(&self, d: Duration) {
        self.counters_lock().answer_duration.observe(d);
    }

    /// Bumps `risepir_overload_refusals_total{route}` — a request refused
    /// `503` by admission control (#74). `route` is a literal this crate
    /// chose, like every other label.
    fn bump_overload(&self, route: &'static str) {
        *self
            .counters_lock()
            .overload_refusals
            .entry(route)
            .or_insert(0) += 1;
    }

    /// `/answer` scans running right now (`risepir_answer_running`).
    fn answer_running(&self) -> usize {
        ANSWER_MAX_RUNNING.saturating_sub(self.answer_slots.available_permits())
    }

    /// `/answer` requests waiting for a running slot
    /// (`risepir_answer_queued`).
    fn answer_queued(&self) -> usize {
        ANSWER_MAX_QUEUED.saturating_sub(self.answer_queue.available_permits())
    }

    /// `/sync` coalesce-and-encode jobs running right now
    /// (`risepir_sync_running`).
    fn sync_running(&self) -> usize {
        SYNC_MAX_RUNNING.saturating_sub(self.sync_slots.available_permits())
    }

    /// Encoded `/setup` buffers currently alive
    /// (`risepir_setup_live_generations`) — see [`SetupBuf`].
    #[doc(hidden)]
    pub fn live_setup_generations(&self) -> usize {
        self.live_setup_generations.load(Ordering::SeqCst)
    }

    fn sync_cache_lock(&self) -> std::sync::MutexGuard<'_, VecDeque<((u64, u64), Bytes)>> {
        self.sync_cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The memoized encoded `/sync` response for `(from, to)`, if any, moved
    /// to the newest position.
    fn sync_cache_get(&self, key: (u64, u64)) -> Option<Bytes> {
        let mut cache = self.sync_cache_lock();
        let pos = cache.iter().position(|(k, _)| *k == key)?;
        let entry = cache.remove(pos)?;
        let bytes = entry.1.clone();
        cache.push_back(entry);
        Some(bytes)
    }

    fn sync_cache_put(&self, key: (u64, u64), bytes: Bytes) {
        let mut cache = self.sync_cache_lock();
        if cache.iter().any(|(k, _)| *k == key) {
            return;
        }
        while cache.len() >= SYNC_CACHE_CAPACITY {
            cache.pop_front();
        }
        cache.push_back((key, bytes));
    }

    /// Test hook: make every `/answer` scan sleep `d` (holding the read lock
    /// and a running slot) before it starts, to stand in for a slow scan.
    #[doc(hidden)]
    pub fn test_set_scan_delay(&self, d: Duration) {
        self.test_hooks
            .scan_delay_ms
            .store(d.as_millis() as u64, Ordering::SeqCst);
    }

    /// Test hook: make every `/sync` coalesce sleep `d` (holding a sync slot,
    /// and — the property under test — no lock) before it starts.
    #[doc(hidden)]
    pub fn test_set_coalesce_delay(&self, d: Duration) {
        self.test_hooks
            .coalesce_delay_ms
            .store(d.as_millis() as u64, Ordering::SeqCst);
    }

    /// Test hook: how many `/answer` scans have actually started.
    #[doc(hidden)]
    pub fn test_scans_started(&self) -> usize {
        self.test_hooks.scans_started.load(Ordering::SeqCst)
    }

    /// Test hook: how many `/sync` coalesces have actually started.
    #[doc(hidden)]
    pub fn test_coalesces_started(&self) -> usize {
        self.test_hooks.coalesces_started.load(Ordering::SeqCst)
    }

    /// `(cumulative /answer computations served, cumulative seconds spent
    /// computing them)` this process has observed so far — the same
    /// counter and running sum the `risepir_answer_duration_seconds`
    /// histogram already keeps (`GET /metrics`, ADR-0039), read back for a
    /// second purpose: the `risepir-rpc` follow loop calls this once per
    /// applied block and diffs consecutive readings to record
    /// `answers_since_prev_block`/`answer_compute_ms_since_prev_block` in
    /// the per-block CSV — a cheap interference indicator (how much
    /// concurrent `/answer` traffic happened while this block was being
    /// applied). `O(1)`: one lock acquisition, two field reads — as cheap
    /// as any other `GET /metrics` field, safe to call every block.
    pub fn answer_compute_totals(&self) -> (u64, f64) {
        let hist = &self.counters_lock().answer_duration;
        (hist.count(), hist.sum_seconds())
    }

    /// Folds one applied block's [`BlockApplyReport`] into the cumulative
    /// `GET /metrics` series ADR-0039's follow-on adds: per-kind store
    /// operation counters (`risepir_store_operations_total` — insert/
    /// update/delete calls, not `segmented_cuckoo::SlotMutation`s), the
    /// apply-time sum/count pair a scraper needs to compute a mean
    /// (`risepir_block_apply_seconds_total`/`risepir_block_apply_total`),
    /// and the cumulative delta-byte counter
    /// (`risepir_block_delta_bytes_total`). Called once per applied block,
    /// from [`Self::apply_block_reporting`] — never on the `/answer` path,
    /// and never touches `inner`'s lock (already released by the time this
    /// runs).
    fn record_block_apply_metrics(
        &self,
        report: &BlockApplyReport,
        apply_duration: Duration,
        delta_bytes: u64,
    ) {
        let mut counters = self.counters_lock();
        *counters.store_operations.entry("insert").or_insert(0) += report.inserts;
        *counters.store_operations.entry("update").or_insert(0) += report.updates;
        *counters.store_operations.entry("delete").or_insert(0) += report.deletes;
        counters.block_apply_seconds_total += apply_duration.as_secs_f64();
        counters.block_apply_total += 1;
        counters.block_delta_bytes_total += delta_bytes;
    }

    /// Size, in bytes, of the currently cached `GET /setup` response —
    /// `0` if nothing has been encoded yet this process. Unlike
    /// [`Self::setup_bytes`], this **never regenerates** the cache:
    /// `GET /metrics` must stay cheap regardless of scrape frequency, and
    /// forcing a 553.82 MB re-encode (the deployed complete-mainnet
    /// geometry; was 830.73 MB before ADR-0034) as a side effect of a
    /// monitoring scrape would be exactly backwards.
    async fn cached_setup_bytes(&self) -> u64 {
        let cache = self.setup_cache.lock().await;
        cache.as_ref().map(|c| c.bytes.len() as u64).unwrap_or(0)
    }

    /// Renders `GET /metrics`'s full response body (ADR-0039;
    /// `crate::metrics` has the format and the privacy discipline every
    /// field here must satisfy). Gathers each piece under whatever lock
    /// it actually lives behind — `inner`'s read lock only long enough to
    /// read three plain values (mirroring `GET /healthz`/`GET /head`'s own
    /// discipline), never all the locks at once — then renders outside
    /// every lock.
    pub async fn render_metrics(&self) -> String {
        let (head_block, store_items, store_capacity, store_cells_bytes, hint_bytes) = {
            let inner = self.inner.read().await;
            let items = inner.server.num_items();
            let params = inner.server.params();
            let capacity = u64::from(params.num_buckets) * u64::from(params.bucket_size);
            // Both cheap: `cells()` is a borrow (no clone, no encode) and
            // `hint_bytes()` sums each segment's own recorded length
            // (`O(arity)`) — neither touches the `/setup` cache or clones
            // a hint, unlike `Self::setup_bytes`/`RisePirServer::setup`.
            let cells_bytes = inner.server.cells().len() as u64 * 4;
            let hints_bytes = inner.server.hint_bytes();
            (
                inner.server.block(),
                items,
                capacity,
                cells_bytes,
                hints_bytes,
            )
        };
        let counters = self.counters_lock().clone();
        let snapshot = crate::metrics::Snapshot {
            version: env!("CARGO_PKG_VERSION"),
            epoch: self.epoch.clone(),
            complete: self.complete,
            uptime_seconds: self.started.elapsed().as_secs_f64(),
            head_block,
            finalized_block: self.finalized(),
            store_items,
            store_capacity,
            store_cells_bytes,
            hint_bytes,
            process_rss_bytes: process_rss_bytes(),
            setup_bytes: self.cached_setup_bytes().await,
            setup_regenerations: self.setup_generation() as u64,
            setup_live_generations: self.live_setup_generations() as u64,
            answer_running: self.answer_running() as u64,
            answer_queued: self.answer_queued() as u64,
            sync_running: self.sync_running() as u64,
            overload_refusals: counters.overload_refusals,
            reconcile: self.reconcile_health(),
            integrity_halted: self.is_halted(),
            quarantined_keys: self.quarantine_count() as u64,
            follow: crate::metrics::FollowSnapshot {
                configured: self.follow.configured.load(Ordering::Relaxed),
                alive: self.follow.alive.load(Ordering::Relaxed),
                last_apply_unix: self.follow.last_apply_unix.load(Ordering::Relaxed),
                last_poll_unix: self.follow.last_poll_unix.load(Ordering::Relaxed),
                healthy: self.health_verdict(unix_now(), head_block).healthy(),
            },
            save: *self.save_lock(),
            requests: counters.requests,
            request_errors: counters.request_errors,
            answer_duration: counters.answer_duration,
            store_operations: counters.store_operations,
            block_apply_seconds_total: counters.block_apply_seconds_total,
            block_apply_total: counters.block_apply_total,
            block_delta_bytes_total: counters.block_delta_bytes_total,
            zeroed: counters.zeroed,
            zeroed_priority_len: counters.zeroed_priority_len,
        };
        crate::metrics::render(&snapshot)
    }

    /// Sets the one-line post-bootstrap snapshot-audit summary `GET
    /// /healthz` reports (ADR-0040) — called at most once or twice per
    /// process lifetime (a sidecar loaded at startup, and/or a fresh audit
    /// completing some minutes later), by whichever bootstrap path
    /// computed or loaded it (`risepir-rpc`'s mainnet module). Deployments
    /// that never call this (mock/demo, or a deployment that never enabled
    /// the audit) keep the default `"unknown"` line — never omitted, the
    /// same reasoning `reconcile_configured` already applies: an absent
    /// field reads as "healthy" to a monitor that does not know better.
    pub fn set_snapshot_audit_line(&self, line: String) {
        *self
            .snapshot_audit
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = line;
    }

    /// The current one-line snapshot-audit summary (`"unknown"` until/
    /// unless [`Self::set_snapshot_audit_line`] has been called).
    pub fn snapshot_audit_line(&self) -> String {
        self.snapshot_audit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Apply one block: the sole writer path. Applies to the server,
    /// pushes the resulting delta to the ring, and indexes it by block
    /// number — all under a single write-lock acquisition, so (per
    /// ADR-0010) `apply_block` and any concurrent `/answer` are atomic
    /// with respect to each other. Not exposed over HTTP: the
    /// block-following driver (outside this crate's Stage-0.3 scope) calls
    /// this directly.
    ///
    /// After indexing, evicts every `per_block` entry older than the
    /// ring's own new [`DeltaRing::oldest`] — keeping `per_block`'s
    /// retention exactly in sync with the ring's, with no separate
    /// capacity constant to drift out of agreement.
    ///
    /// # Returns
    ///
    /// `(delta, patch_time)` — both of this method's two callers-worth of
    /// information, because the follow loop needs each for a different
    /// reason and neither can cheaply re-derive the other.
    ///
    /// `delta` is the [`BlockDelta`] this block produced (one extra clone
    /// of the small delta beyond what the ring/`per_block` bookkeeping
    /// already needed) — the caller (`risepir-rpc`'s mainnet follow loop)
    /// hands it straight to the state-journal appender
    /// (`docs/adr/README.md` ADR-0026) without having to re-derive it.
    ///
    /// `patch_time` is the wall-clock time of the inner
    /// `RisePirServer::apply_block` call *and nothing else* — timing
    /// starts after the write lock on `self.inner` is already held, so
    /// lock-*wait* time (queueing behind whatever held the lock before
    /// this call got it) is deliberately excluded. This distinction is the
    /// whole point of the measurement: at the complete mainnet set a slow
    /// concurrent `/answer` can hold the *read* lock long enough to
    /// dominate a naive "time this whole method from entry" measurement,
    /// which would then be reporting queueing delay under someone else's
    /// name rather than the hint-patch cost itself. The ring-push and
    /// `per_block`-index bookkeeping after the timed call are cheap by
    /// comparison and deliberately excluded too. This is the per-block
    /// patch time `docs/numbers.md` §2/§6/§7 discusses, measured here on
    /// the real deployment rather than a bench harness.
    ///
    /// # Errors
    ///
    /// Whatever `RisePirServer::apply_block` returns — see
    /// [`ServerError`]. On `Err`, nothing is pushed to the ring or
    /// `per_block` (matching that method's own "no partial delta leaks"
    /// guarantee), and neither a delta nor a duration is returned — there
    /// was no patch to journal and nothing meaningful to time.
    ///
    /// [`Self::apply_block_reporting`] is the canonical implementation —
    /// it does everything documented above, under the identical single
    /// write-lock acquisition, plus measures lock-wait time and a
    /// [`risepir_server::BlockApplyReport`]. This method is a thin
    /// wrapper whose *outputs* are unchanged from before that method
    /// existed — same `(delta, patch_time)` pair, same `Result`/error
    /// conditions, same ring/`per_block` bookkeeping — for the many
    /// existing callers (tests, the mock deployment) that only ever
    /// wanted that pair. Its *internal cost* is not byte-for-byte
    /// identical: the call it delegates to also classifies every change
    /// and credit, measures `lock_wait`, and computes `delta_bytes`
    /// (outside the write lock — see [`Self::apply_block_reporting`]'s
    /// own docs) before this wrapper discards everything but the two
    /// fields it returns.
    pub async fn apply_block(
        &self,
        update: &BlockUpdate,
    ) -> Result<(BlockDelta, Duration), ServerError> {
        let outcome = self.apply_block_reporting(update).await?;
        Ok((outcome.delta, outcome.apply_duration))
    }

    /// [`Self::apply_block`], additionally measuring write-lock wait time
    /// and returning the full [`BlockApplyOutcome`] — B7 (mutation
    /// counts), B8 (apply time), and B9 (delta bytes) for a measurement
    /// campaign, in one call. `risepir-rpc`'s mainnet follow loop is the
    /// one production caller; every other existing caller stays on
    /// [`Self::apply_block`] (see that method's docs).
    ///
    /// # `lock_wait`
    ///
    /// Measured from immediately before `self.inner.write().await` to the
    /// moment the guard is actually acquired — i.e. exactly the time this
    /// call spent queued behind whatever else (another `apply_block`
    /// call, or a slow concurrent reader under tokio's write-preferring
    /// `RwLock`) held or was ahead of it for the lock. This is the
    /// complement of `apply_duration` below: together they show whether a
    /// slow block was slow to *apply* or merely slow to *start*.
    ///
    /// # `apply_duration`
    ///
    /// B8: the wall-clock time of the inner `RisePirServer::apply_block_reporting`
    /// call *and nothing else* — timing starts only after the write lock
    /// is already held, so `lock_wait` above is never double-counted into
    /// it. By construction this equals `report.store_dur + report.fold_dur
    /// + report.patch_dur` plus a tiny residual (the classification
    /// bookkeeping between those three stages) — see
    /// `RisePirServer::apply_block_reporting`'s own docs.
    ///
    /// # `delta_bytes`
    ///
    /// B9: `delta.encoded_len()` — the exact byte length
    /// `risepir_proto::codec::encode_block_delta` would produce for this
    /// block's delta (the same bytes served at `GET /delta/{block}` and
    /// folded into `/sync`, and appended to the on-disk journal),
    /// computed without allocating or actually encoding — see
    /// [`BlockDelta::encoded_len`]. Computed once, after both the timed
    /// apply call *and* `self.inner`'s write lock have been released (it
    /// depends only on the already-cloned `delta`), so it is never
    /// itself timed, never holds up a concurrent reader or the next
    /// writer, and never doubles as a second encode of anything the
    /// ring/journal/`/delta` path also encodes.
    pub async fn apply_block_reporting(
        &self,
        update: &BlockUpdate,
    ) -> Result<BlockApplyOutcome, ServerError> {
        let wait_t0 = Instant::now();
        let mut inner = self.inner.write().await;
        let lock_wait = wait_t0.elapsed();

        let q_before = inner.server.quarantine().len();
        let t0 = Instant::now();
        let (delta, report) = inner.server.apply_block_reporting(update)?;
        let apply_duration = t0.elapsed();
        self.head_block
            .store(inner.server.block(), Ordering::Relaxed);
        let quarantine_added = inner.server.quarantine().keys()[q_before..].to_vec();
        self.quarantine_count
            .store(inner.server.quarantine().len(), Ordering::Release);

        inner.ring.push(delta.clone());
        inner.per_block.insert(delta.block, delta.clone());
        if let Some(oldest) = inner.ring.oldest() {
            let stale: Vec<u64> = inner.per_block.range(..oldest).map(|(b, _)| *b).collect();
            for b in stale {
                inner.per_block.remove(&b);
            }
        }
        drop(inner);

        // Computed outside the write lock: `encoded_len()` is cheap (no
        // allocation) but there is no reason to make any other writer, or
        // a concurrent `/answer` reader, queue behind it when it has no
        // dependency on `inner` at all beyond the already-cloned `delta`.
        let delta_bytes = delta.encoded_len() as u64;

        self.record_block_apply_metrics(&report, apply_duration, delta_bytes);

        Ok(BlockApplyOutcome {
            delta,
            report,
            apply_duration,
            lock_wait,
            delta_bytes,
            quarantine_added,
        })
    }

    /// Seeds the ring / per-block delta index from a journal-restore
    /// replay (`docs/adr/README.md` ADR-0026), so `GET /delta/{block}`
    /// and `GET /sync` cover the replayed tail immediately instead of
    /// waiting for the follow loop to re-derive that history one live
    /// block at a time.
    ///
    /// # Contract — restore-mode only
    ///
    /// `deltas` must already be in ascending block order and must all be
    /// `<=` the server's current head — which holds by construction for a
    /// journal-restore caller, since these are exactly the deltas that
    /// were just replayed *into* that same head
    /// (`crate::state::load_with_journal_restore`'s `tail_deltas`).
    /// Calling this with deltas ahead of the head, out of order, or with a
    /// gap would desynchronize the ring from the server it is meant to
    /// describe; nothing here re-validates that, since the one caller this
    /// method exists for cannot violate it.
    pub async fn seed_history(&self, deltas: Vec<BlockDelta>) {
        let mut inner = self.inner.write().await;
        for delta in deltas {
            inner.ring.push(delta.clone());
            inner.per_block.insert(delta.block, delta);
        }
        if let Some(oldest) = inner.ring.oldest() {
            let stale: Vec<u64> = inner.per_block.range(..oldest).map(|(b, _)| *b).collect();
            for b in stale {
                inner.per_block.remove(&b);
            }
        }
    }

    /// Verified read of the balance currently stored for `key`
    /// ([`RisePirServer::balance_of`]), under the read lock — what the
    /// reconciliation loop diffs against an independent reference RPC
    /// (`docs/sync.md`).
    pub async fn balance_of(
        &self,
        key: &risepir_proto::AddressHash,
    ) -> Result<Option<risepir_proto::Balance>, ServerError> {
        self.inner.read().await.server.balance_of(key)
    }

    /// Run `f` over the wrapped server under the read lock — the escape
    /// hatch state persistence uses to snapshot cells/setup/num_items
    /// atomically with respect to the block-follow writer, without this
    /// crate having to know any state-file format.
    pub async fn with_server<R>(
        &self,
        f: impl FnOnce(&RisePirServer<Segmented2aryScheme, SimplePirBackend>) -> R,
    ) -> R {
        f(&self.inner.read().await.server)
    }

    /// The current `GET /setup` response: a cache hit if what is stored is
    /// still safe to serve, a fresh encode otherwise (ADR-0028). Returns
    /// the shared [`Bytes`] (cloning it is a refcount bump, never a copy)
    /// together with the block it is pinned at, so the caller can build an
    /// `ETag` without re-decoding the body.
    ///
    /// # The freshness rule
    ///
    /// A bundle pinned at block `B` is only safe to serve while a client
    /// that bootstraps from it can still catch up via
    /// `GET /sync?from=B&to=<head>` — which needs every block in
    /// `B+1..=head` retained in the ring (see [`DeltaRing::range`]). This
    /// reuses the cached bytes only while
    /// `server.block() - cached.block <= ring.capacity() / 8`.
    ///
    /// An **eighth** of the ring, revised down from the half this shipped
    /// with: the budget a client needs is not measured in blocks but in
    /// the *time* to download the hint (830.73 MB when this was sized,
    /// ~8 minutes measured end to end; 553.82 MB today, ADR-0034),
    /// and how many blocks that costs depends on how fast the server is
    /// advancing. Half the ring priced it at steady state (~5 blocks/min:
    /// 300 blocks ≈ 1 h of margin — plenty) — but the moment that
    /// actually matters is a catch-up replay (~50 blocks/min, ADR-0029's
    /// own motivating case), where a half-window-stale bundle leaves only
    /// ~6 minutes of window against that 8-minute download: the freshly
    /// bootstrapped client stalls *again*, at the hint's size per attempt
    /// (553.82 MB today, was 830.73 MB before ADR-0034). At an
    /// eighth (75 blocks on the deployed 600-block ring), the served
    /// bundle is at most ~90 s stale even at replay speed, leaving ~10.5
    /// minutes of window there (~1 h 45 min at steady state), and the
    /// encode still amortizes over ~15 min of steady-state chain time
    /// rather than regenerating on every block (~10 s CPU per encode at
    /// the complete set — ~1% of steady-state wall time, ~11% during a
    /// replay, both acceptable for making the replay case actually
    /// converge).
    ///
    /// # Locking
    ///
    /// Takes `setup_cache` **then** `inner`, never the other order — see
    /// that field's docs. Holds `setup_cache` for the whole call,
    /// including a stale/absent cache's full regeneration: this is
    /// double-checked locking applied to a single mutex rather than a
    /// fast/slow pair of locks. A second caller that arrives while a
    /// regeneration is already in flight simply waits its turn on
    /// `setup_cache`; once it gets in, its own freshness check finds the
    /// bundle the first caller just produced and returns immediately
    /// instead of encoding a second time. Concurrent `/setup` callers
    /// blocking behind one encode is the intended trade — they then all
    /// get the fresh bytes rather than each paying their own 553.82 MB
    /// clone plus encode (was 830.73 MB before ADR-0034).
    ///
    /// # Bounded generations (#74, ADR-0068)
    ///
    /// A regeneration replaces the cache entry, but a connection still
    /// streaming the old one keeps its buffer alive until the last byte is
    /// written, and nothing times that out in-process — so what is alive is
    /// *O(live generations)*, not O(1). When a regeneration is due and
    /// [`MAX_LIVE_SETUP_GENERATIONS`] buffers are already alive, this returns
    /// [`SetupBusy`] (the handler answers `503` + `Retry-After`) instead of
    /// encoding another one, so resident memory is structurally bounded
    /// whatever the edge in front of it is configured to do. The stale cache
    /// entry is released *before* the check and the encode: it can never be
    /// served again, and freeing it first keeps the peak to the live
    /// generations plus the one being built.
    async fn setup_bytes(&self) -> Result<(Bytes, u64), SetupBusy> {
        let mut cache = self.setup_cache.lock().await;

        let inner = self.inner.read().await;
        let head = inner.server.block();
        // An eighth of the ring, not half — see the freshness-rule docs
        // above for the replay-speed arithmetic that revised this down.
        let fresh_window = inner.ring.capacity() as u64 / 8;

        if let Some(cached) = cache.as_ref() {
            if head.saturating_sub(cached.block) <= fresh_window {
                let bytes = cached.bytes.clone();
                let block = cached.block;
                drop(inner);
                return Ok((bytes, block));
            }
        }

        // Absent or stale: regenerate now, still holding both locks — see
        // this method's docs for why that is the intended trade rather
        // than a bug. First release the stale entry and check the bound.
        drop(cache.take());
        if self.live_setup_generations.load(Ordering::SeqCst) >= MAX_LIVE_SETUP_GENERATIONS {
            drop(inner);
            return Err(SetupBusy);
        }
        let bundle = inner.server.setup();
        drop(inner);
        let bytes = Bytes::from_owner(SetupBuf::new(
            wire::encode_setup(&bundle),
            self.live_setup_generations.clone(),
        ));
        let block = bundle.block;
        self.setup_generation.fetch_add(1, Ordering::SeqCst);
        *cache = Some(CachedSetup {
            block,
            bytes: bytes.clone(),
        });
        Ok((bytes, block))
    }

    /// How many times [`Self::setup_bytes`] has actually (re)encoded a
    /// bundle rather than served an existing cache hit. Originally
    /// test-only instrumentation (letting a test assert "the encode ran
    /// exactly once" directly instead of inferring it from timing) and
    /// now also `GET /metrics`'s `risepir_setup_regenerations_total`
    /// (ADR-0039, [`Self::render_metrics`]) — the same counter, read by a
    /// second caller. `#[doc(hidden)]` and not part of this crate's public
    /// *documented* contract: kept `pub` only because integration tests
    /// under `tests/` compile against this crate's public API like any
    /// other dependent.
    #[doc(hidden)]
    pub fn setup_generation(&self) -> usize {
        self.setup_generation.load(Ordering::SeqCst)
    }

    /// Build the axum [`Router`] exposing every RisePIR HTTP endpoint over
    /// `state`. All routes are read-side (`/answer` takes the state's read
    /// lock, never the write lock) — [`Self::apply_block`] is driven
    /// directly by the caller, not through this router.
    pub fn router(state: Arc<NodeState>) -> Router {
        Self::router_with_web(state, None)
    }

    /// [`Self::router`] plus, optionally, the browser front end's static
    /// assets on the *same origin* (ADR-0019) — which is what lets the
    /// page reach `/setup`, `/answer` and `/sync` with no CORS, no mixed
    /// content, and a `connect-src 'self'` CSP. See [`crate::web`].
    pub fn router_with_web(state: Arc<NodeState>, web: Option<crate::web::WebAssets>) -> Router {
        // `/answer`'s body limit comes from the geometry, once, here — never
        // a hardcoded size (#74; CLAUDE.md: never hardcode geometry).
        let answer_limit = answer_body_limit(&state.backend_params);
        let api = Router::new()
            .route(
                "/answer",
                post(answer).layer(DefaultBodyLimit::max(answer_limit)),
            )
            .route("/delta/{block}", get(delta_by_block))
            .route("/sync", get(sync))
            // No concurrency cap on this route (ADR-0028 — a
            // `tower::limit::ConcurrencyLimitLayer` used to sit here,
            // `SETUP_MAX_CONCURRENT = 2`). Removed rather than tuned, for
            // two measured reasons:
            // (1) it never bounded what its doc comment claimed. tower's
            //     `ConcurrencyLimit` holds its permit in the *response
            //     future* (tower-0.5.3's `limit/concurrency/future.rs`),
            //     and this handler always returns a fully-materialized
            //     body, so the permit is released the instant the handler
            //     returns — before a single byte reaches a slow client,
            //     not after the last one does. Measured: 20 throttled
            //     readers already mid-transfer did not stop a 21st request
            //     from completing with the full body.
            // (2) the hazard it was meant to bound — many concurrent
            //     553.82 MB response buffers alive at once (was 830.73 MB
            //     before ADR-0034) — does not scale with caller count:
            //     every `/setup` caller of one generation gets a refcounted
            //     clone of one shared, cached encode
            //     (`NodeState::setup_bytes`). It does scale with the number
            //     of *live generations* — a reader that stalls across a
            //     regeneration pins its generation's buffer — so live
            //     memory is O(live generations), bounded by
            //     `MAX_LIVE_SETUP_GENERATIONS` (#74, ADR-0068): at the
            //     bound a regeneration is refused `503`, not encoded.
            // Bandwidth exhaustion from many legitimate-*looking* `/setup`
            // fetches is still a real concern for a public deployment;
            // that defense belongs to the reverse proxy already in front
            // of this server (Caddy, `docs/deploy.md` §3.7, whose `write`
            // timeout also bounds how long a stalled reader pins a
            // generation) or a CDN (roadmap C3/C5) — a layer that can
            // meter bytes actually on the wire, which an in-process
            // limiter on a fully-materialized-body handler never could.
            // Do not re-add a cap that holds its permit across the
            // transfer instead of just the handler: that reintroduces
            // exactly this ceiling (ADR-0068 repeats the argument).
            .route("/setup", get(setup))
            .route("/head", get(head))
            .route("/mode", get(mode))
            .route("/recent", get(recent))
            .route("/quarantine", get(quarantine))
            .route("/healthz", get(healthz))
            .route("/metrics", get(metrics))
            // These two bound the *API* routes only: a body limit and a
            // request timeout are about `/answer`'s attacker-controlled
            // blob, not about handing back a preloaded static file. The
            // limit here is the default ceiling for every other route
            // (none of which reads a body); `/answer` carries its own,
            // tighter one, set on the route above and so applied after
            // this layer.
            .layer(DefaultBodyLimit::max(MAX_ANSWER_BODY_BYTES))
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                REQUEST_TIMEOUT,
            ))
            .with_state(state.clone());

        // The web assets are attached *before* the metrics layer goes on,
        // and that ordering is the whole point. `Router::layer` wraps only
        // the routes registered up to that moment — a route added
        // afterwards is not wrapped, silently. Attaching the front end
        // after the layer (as this did until 2026-07-29) left all eight of
        // `crate::web::MANIFEST`'s routes — `/`, `/status`, `client.wasm`
        // and the rest — serving real traffic while incrementing nothing,
        // which made `route_label`'s own `"index"`/`"asset"`/`"status"`
        // arms unreachable and left `/status`'s request table reporting
        // zero page loads for the very page being read. Measured against
        // the live deployment 2026-07-29: 200s on `/`, `/status`,
        // `/status.css` and `/status.js` moved no counter at all.
        let routed = match web {
            Some(assets) => assets.attach(api),
            None => api,
        };

        // Outermost (added last): wraps the body-limit/timeout layers and
        // the static assets alike, so a 413/408 and a page load both count
        // against `risepir_requests_total` (ADR-0039) — see
        // `track_metrics`'s docs for why route classification here is a
        // fixed literal match on the request path rather than
        // `axum::extract::MatchedPath`.
        routed.layer(middleware::from_fn_with_state(state, track_metrics))
    }
}

// ─── handlers ──────────────────────────────────────────────────────────
//
// Every handler is panic-free on adversarial input: wire decode errors and
// query-processing errors both map to a clean `400 Bad Request` with the
// error's `Display` text, never a 500 or a panic.

/// Response header names for the optional per-request answer-timing
/// instrumentation (`--answer-timing-header`, ADR-0039's follow-on) — see
/// the comment inside the `answer` handler, just above where these
/// headers are inserted, for what each carries and why both are safe to
/// expose.
const ANSWER_COMPUTE_NS_HEADER: HeaderName = HeaderName::from_static("x-risepir-answer-compute-ns");
const ANSWER_HANDLER_NS_HEADER: HeaderName = HeaderName::from_static("x-risepir-answer-handler-ns");

/// `POST /answer?epoch=<lineage>`: decode the query bundle, answer at the
/// server's current head, encode the response bundle. Read lock only.
///
/// The epoch gate ([`epoch_gate`], ADR-0033) runs before any decode: a
/// response computed by this lineage but decoded against another
/// lineage's hint is garbage, and if the client's `pending_head` happens
/// to already equal this server's head (reachable while a re-bootstrapped
/// server replays past the client's pinned block), nothing later in the
/// client's pipeline forces the `/sync` that would catch the mismatch —
/// the garbage decodes straight to a fingerprint miss, which complete
/// mode maps to `0x0`.
///
/// # Admission control (#74, ADR-0068)
///
/// The scan is the one expensive thing a cheap request can trigger — a full
/// pass over the store — and it used to run inline on a tokio worker with no
/// cap, so a handful of well-formed junk queries stalled the whole runtime
/// and an abandoned request still finished its scan. Now:
///
/// 1. The cheap refusals (halted, epoch gate) and the decode of the query
///    bundle — which rejects malformed bodies — happen first, under a read
///    lock held only for the geometry read, *before* the request is queued:
///    garbage never takes a queue place.
/// 2. A queue permit ([`ANSWER_MAX_QUEUED`]) is taken without waiting; none
///    free is `503` with `Retry-After`, never a wrong answer.
/// 3. A running slot ([`ANSWER_MAX_RUNNING`]) is awaited (the request
///    timeout still bounds the wait), and the scan runs on a blocking
///    thread, taking the store's read lock only once it holds the slot. The
///    slot is released when the scan ends, not when the handler does.
/// 4. If the handler future is dropped before the scan starts (client gone,
///    timeout), a flag set by a drop guard makes the blocking job skip it.
///
/// The response bytes are exactly what the inline path produced.
async fn answer(
    State(state): State<Arc<NodeState>>,
    RawQuery(raw): RawQuery,
    body: Bytes,
) -> Response {
    // First line of the handler, i.e. immediately after axum has finished
    // receiving the request body into `body` — the start of
    // `x-risepir-answer-handler-ns` below.
    let handler_t0 = Instant::now();
    if let Some(refusal) = halted_refusal(&state) {
        return refusal;
    }
    let timing_enabled = state.answer_timing_header();

    if let Some(refusal) = epoch_gate(&state, raw.as_deref()) {
        return refusal;
    }
    // The geometry is fixed for the process lifetime (`inner.server` is
    // never replaced — the only write paths are `apply_block*` and
    // `seed_history`), so decoding against it before a slot is won is sound;
    // `RisePirServer::answer` re-checks the query count under the lock
    // regardless.
    let params = state.inner.read().await.server.params();
    let expected_len_per_seg: Vec<u32> = state
        .backend_params
        .iter()
        .map(|sp| sp.reshape_rows)
        .collect();

    let queries = match wire::decode_query_bundle(&body, &params, &expected_len_per_seg) {
        Ok(q) => q,
        Err(e) => return bad_request(&e, e.metric_class()),
    };
    drop(body);

    let Ok(queue_permit) = state.answer_queue.clone().try_acquire_owned() else {
        return overloaded(
            &state,
            "answer",
            ANSWER_RETRY_AFTER_SECS,
            "answer queue is full; retry shortly",
        );
    };
    let Ok(run_permit) = state.answer_slots.clone().acquire_owned().await else {
        // The semaphore is never closed; refuse rather than panic if that
        // ever changes.
        return overloaded(
            &state,
            "answer",
            ANSWER_RETRY_AFTER_SECS,
            "answer queue is full; retry shortly",
        );
    };
    drop(queue_permit);

    let cancelled = Arc::new(AtomicBool::new(false));
    let _cancel_on_drop = CancelOnDrop(cancelled.clone());
    let job_state = state.clone();
    let job = tokio::task::spawn_blocking(move || {
        // Held until the scan is over, even if the handler is dropped
        // meanwhile: the cap is on running scans, not on live handlers.
        let _slot: OwnedSemaphorePermit = run_permit;
        if cancelled.load(Ordering::Acquire) {
            return None;
        }
        // Only now, with a slot held, contend for the store's lock. A
        // pending `apply_block` write makes this wait; the wait costs a
        // blocking thread, not a runtime worker.
        let inner = job_state.inner.blocking_read();
        if cancelled.load(Ordering::Acquire) {
            return None;
        }
        job_state
            .test_hooks
            .scans_started
            .fetch_add(1, Ordering::SeqCst);
        let delay_ms = job_state.test_hooks.scan_delay_ms.load(Ordering::SeqCst);
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
        // Timed around `inner.server.answer(&queries)` **only** — not the
        // lock acquisition above, not the wire decode/encode (ADR-0039).
        // `NodeState::apply_block` sets the identical precedent for the same
        // reason: lock-*wait* time attributed to "answer latency" would be
        // someone else's cost (whatever held the lock before this request
        // got it) recorded under this request's name. See
        // `docs/adr/README.md` ADR-0039's timing-side-channel analysis for
        // why this histogram cannot leak the queried bucket:
        // `RisePirServer::answer` folds over `cells[start..start +
        // seg_cells]` for every segment unconditionally, regardless of query
        // content, so the wall-clock cost measured here is a function of
        // this deployment's geometry alone, never of the query.
        let t0 = Instant::now();
        let result = inner.server.answer(&queries);
        let compute = t0.elapsed();
        // Read under the read lock, so the count is the one this very
        // answer was computed at (ADR-0056).
        let quarantined = job_state.quarantine_count();
        Some((result, compute, quarantined))
    });

    let (answer_result, compute_ns, quarantined) = match job.await {
        Ok(Some(done)) => done,
        // Cancelled before it ran: nobody is waiting for this response.
        Ok(None) => {
            return classed(
                StatusCode::SERVICE_UNAVAILABLE,
                "request abandoned",
                "Cancelled",
            )
        }
        Err(_) => {
            return classed(
                StatusCode::INTERNAL_SERVER_ERROR,
                "answer failed",
                "Internal",
            )
        }
    };
    state.observe_answer_duration(compute_ns);

    let (responses, head) = match answer_result {
        Ok(r) => r,
        Err(e) => return bad_request(&e, e.metric_class()),
    };

    let mut resp = with_quarantine_header(
        octet_response(
            StatusCode::OK,
            wire::encode_response_bundle(&responses, head),
        ),
        quarantined,
    );

    // `--answer-timing-header` (off by default): two headers naming
    // exactly what the histogram above observes (`compute-ns`) and the
    // whole handler's own wall-clock span (`handler-ns`, decode + queue
    // wait + lock wait + compute + encode — everything from `handler_t0` to
    // here). Both are safe to expose for the identical reason the
    // histogram itself is (ADR-0039's timing-side-channel analysis,
    // referenced above): `RisePirServer::answer` folds over the *entire*
    // segment slice for every query unconditionally, so neither duration
    // varies with which account was asked about — they are
    // data-independent by construction, not merely by policy. Present
    // only on this success path (an error response has no well-defined
    // "compute" duration to report) and only when the flag is on; when it
    // is off, neither header is inserted and nothing else about this
    // response changes. (`handler-ns` now includes time queued behind other
    // scans: it is a function of load, never of the query.)
    if timing_enabled {
        let handler_ns = handler_t0.elapsed();
        let h = resp.headers_mut();
        if let Ok(v) = HeaderValue::from_str(&compute_ns.as_nanos().to_string()) {
            h.insert(ANSWER_COMPUTE_NS_HEADER, v);
        }
        if let Ok(v) = HeaderValue::from_str(&handler_ns.as_nanos().to_string()) {
            h.insert(ANSWER_HANDLER_NS_HEADER, v);
        }
    }

    resp
}

/// `GET /delta/{block}?epoch=<lineage>`: the immutable per-block delta,
/// cacheable forever (ADR-0006), or `404` if this block has aged out of
/// (or never entered) the retention window — or if the presented `epoch`
/// is not this deployment's lineage (missing counts as not matching).
///
/// The epoch lives in the *URL* here, deliberately, and the refusal is a
/// `404` rather than `/sync`-style `409`: this endpoint's contract is
/// `Cache-Control: immutable`, which is only sound if a given URL can
/// never serve two different byte strings. Block numbers repeat across
/// re-bootstraps with different deltas; `(epoch, block)` does not. An
/// old-lineage URL is thus permanently "no such delta" — exactly what an
/// immutable cache may remember forever (ADR-0033). Read lock only.
async fn delta_by_block(
    State(state): State<Arc<NodeState>>,
    Path(block): Path<u64>,
    RawQuery(raw): RawQuery,
) -> Response {
    if let Some(refusal) = halted_refusal(&state) {
        return refusal;
    }
    if parse_epoch_param(raw.as_deref()) != Some(state.epoch.as_str()) {
        return classed(
            StatusCode::NOT_FOUND,
            "no delta at that (epoch, block); re-derive URLs from a fresh /setup's x-risepir-epoch",
            "EpochMismatch",
        );
    }
    let inner = state.inner.read().await;
    let plaintext_bits = inner.server.params().plaintext_bits;
    let Some(delta) = inner.per_block.get(&block).cloned() else {
        drop(inner);
        return classed(
            StatusCode::NOT_FOUND,
            "no delta retained for that block",
            "NotRetained",
        );
    };
    drop(inner);

    let bytes = codec::encode_block_delta(&delta, plaintext_bits);
    let mut resp = octet_response(StatusCode::OK, bytes);
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    resp
}

/// `GET /sync?from=<u64>&to=<u64>&epoch=<lineage>`: the coalesced delta
/// for `(from, to]`, or `409 Conflict` if any part of that range has aged
/// out of the retention window **or** the presented `epoch` is not this
/// deployment's lineage (missing counts as not-this-lineage; see
/// [`epoch_gate`], ADR-0033 — a delta from one bootstrap applied to
/// another bootstrap's hint decodes to garbage, and in complete mode
/// garbage can surface as a silent `0x0`). Either way the client must
/// resync from `/setup`. Unparseable query params are rejected with
/// `400`, never treated as `0`/silently ignored. The read lock is held only
/// for the retention check; coalescing and encoding run off it, on a bounded
/// blocking pool, with the last few encoded responses memoized (#74).
async fn sync(State(state): State<Arc<NodeState>>, RawQuery(raw): RawQuery) -> Response {
    let resp = sync_inner(&state, raw).await;
    if resp.status() == StatusCode::OK {
        with_quarantine_header(resp, state.quarantine_count())
    } else {
        resp
    }
}

async fn sync_inner(state: &Arc<NodeState>, raw: Option<String>) -> Response {
    if let Some(refusal) = halted_refusal(state) {
        return refusal;
    }
    if let Some(refusal) = epoch_gate(state, raw.as_deref()) {
        return refusal;
    }
    let Some((from, to)) = raw.as_deref().and_then(parse_sync_query) else {
        return classed(
            StatusCode::BAD_REQUEST,
            "expected query params ?from=<u64>&to=<u64>",
            "BadQuery",
        );
    };

    // Under the read lock: only the retention/completeness check and the
    // collection of the range's shared per-block deltas (pointer copies).
    // The coalesce and the encode — the expensive part — happen after the
    // lock is gone (#74, ADR-0068), so a maximal range no longer holds up
    // `apply_block`'s write lock, and through it every new reader.
    let (plaintext_bits, selected) = {
        let inner = state.inner.read().await;
        (
            inner.server.params().plaintext_bits,
            inner.ring.select(from, to),
        )
    };
    let out_of_window = || {
        classed(
            StatusCode::CONFLICT,
            "requested range is outside the retained delta window; a full resync via /setup is required",
            "OutOfWindow",
        )
    };
    // The 409 check has run; only a range the ring fully covers reaches the
    // cache, so a hit can never turn a 409 into a 200.
    let Some(selected) = selected else {
        return out_of_window();
    };
    let key = (from, to);
    if let Some(bytes) = state.sync_cache_get(key) {
        return octet_response(StatusCode::OK, bytes);
    }

    let Ok(slot) = state.sync_slots.clone().acquire_owned().await else {
        return overloaded(
            state,
            "sync",
            ANSWER_RETRY_AFTER_SECS,
            "sync is busy; retry shortly",
        );
    };
    let job_state = state.clone();
    let job = tokio::task::spawn_blocking(move || {
        let _slot: OwnedSemaphorePermit = slot;
        // A request that waited behind an identical one finds its result
        // here instead of coalescing again: a bootstrap herd all asking
        // `(setup block, head)` costs one coalesce.
        if let Some(bytes) = job_state.sync_cache_get(key) {
            return Some(bytes);
        }
        job_state
            .test_hooks
            .coalesces_started
            .fetch_add(1, Ordering::SeqCst);
        let delay_ms = job_state
            .test_hooks
            .coalesce_delay_ms
            .load(Ordering::SeqCst);
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
        let refs: Vec<&BlockDelta> = selected.iter().map(|d| d.as_ref()).collect();
        let delta = BlockDelta::coalesce_refs(&refs).ok()?;
        let bytes = Bytes::from(codec::encode_block_delta(&delta, plaintext_bits));
        job_state.sync_cache_put(key, bytes.clone());
        Some(bytes)
    });
    match job.await {
        Ok(Some(bytes)) => octet_response(StatusCode::OK, bytes),
        Ok(None) => out_of_window(),
        Err(_) => classed(StatusCode::INTERNAL_SERVER_ERROR, "sync failed", "Internal"),
    }
}

/// `GET /setup`: the full [`risepir_server::SetupBundle`] a fresh client
/// bootstraps from — served from a shared, refcounted cache rather than
/// re-cloned and re-encoded per request (ADR-0028; see
/// [`NodeState::setup_bytes`] for the cache/freshness mechanics).
///
/// Sets `ETag: "setup-<epoch>-<block>"`, `Cache-Control: no-cache`
/// (always revalidate, *not* "never store"), and `Accept-Ranges: bytes`
/// on every response. An `If-None-Match` that names the bundle currently
/// being served gets `304 Not Modified` with no body instead. The `304`
/// path is correct *by construction*: it is checked against the exact
/// block [`NodeState::setup_bytes`] just decided is still safe to serve,
/// which is exactly a block the ring can still bridge forward — there is
/// no second, separately-maintained "is this still valid" check to drift
/// out of sync with the one that already gates the `200` path. The
/// lineage epoch in the validator is what makes that argument hold across
/// a server *restart* too: block numbers repeat across re-bootstraps, so a
/// block-only validator could `304`-revalidate another lineage's bundle
/// whenever the heights coincided (ADR-0033); `(epoch, block)` cannot
/// collide across lineages.
///
/// Also sets `x-risepir-epoch` (the lineage token clients echo back to
/// `/sync` and `/answer` — though a client can equally re-derive it from
/// the bundle itself, [`wire::lineage_epoch`]) and `x-risepir-mode` (`"0"`
/// partial / `"1"` complete). Serving the mode *on* the setup response
/// means a client can take both from one atomic response instead of
/// racing a separate `GET /mode` against a server restart — the
/// mixed-pair window ADR-0029 accepted is closed by reading the header
/// (ADR-0033).
///
/// `If-None-Match` is attacker-controlled request input: parsed defensively
/// by [`if_none_match_hits`], never indexed blindly and never a panic on
/// malformed bytes.
///
/// # Range requests: resuming an interrupted download (ADR-0038)
///
/// A single-range `Range: bytes=<first>-[<last>]` request gets a `206
/// Partial Content` slice of the *same cached bytes* [`NodeState::setup_bytes`]
/// just decided are safe to serve — `bytes::Bytes::slice` is a refcounted
/// view, so this is O(1), never a copy of a potentially ~554 MB body.
///
/// **`If-Range` is required, and must name the *exact* `ETag` this
/// response is about to send.** This is stricter than RFC 7233 permits (a
/// bare `Range` with no `If-Range` is normally honoured unconditionally),
/// and that is deliberate, not an oversight: [`NodeState::setup_bytes`]
/// regenerates the cached bundle as the head advances (ADR-0028), and two
/// regenerations under the *same* epoch are two *different* byte strings
/// (the hint reflects every block patched in up to whichever block it is
/// pinned at, and the epoch alone does not change across a regeneration —
/// only the block does). A range computed against one regeneration's byte
/// offsets, served by mistake against a later one, would silently splice
/// two unrelated bundles into a single corrupt hint — bytes that decode to
/// garbage, which a complete-mode client can surface as a wrong `0x0`
/// (exactly the class of bug ADR-0033's epoch gate exists to prevent one
/// layer up, and the same failure mode ADR-0028's `304` validator already
/// had to fold the epoch into for the same reason). Requiring `If-Range`
/// to match the *current* `ETag` — which already encodes both the epoch
/// and the pinned block — makes a stale-regeneration range request fail
/// closed onto the always-safe full body instead of a spliced one. An
/// absent or mismatched `If-Range` therefore serves the ordinary full
/// `200`, exactly as if no `Range` header were present at all.
///
/// A well-formed range that is out of bounds (`first >= total`) is the one
/// case that *is* an error: `416 Range Not Satisfiable` with
/// `Content-Range: bytes */<total>` (RFC 7233 §4.4). Multi-range
/// (`bytes=0-1,2-3`, this server never emits a `multipart/byteranges`
/// body) and suffix-range (`bytes=-500`) requests are unsupported and, like
/// any other unparseable `Range` value, degrade to the full `200` — see
/// [`parse_range`] for the exhaustive parsing rules and
/// [`RangeOutcome`] for what each case means. Nothing here ever panics on
/// attacker-controlled `Range`/`If-Range` bytes.
///
/// axum 0.8 derives `HEAD /setup` from this same handler by stripping the
/// body afterward, so a `HEAD` request carrying a `Range` header reaches
/// every branch below exactly like a `GET` does — nothing in this function
/// is method-specific, and a test pins that a `HEAD` gets the right status
/// and headers with (as always for `HEAD`) no body.
async fn setup(State(state): State<Arc<NodeState>>, headers: HeaderMap) -> Response {
    let resp = setup_inner(&state, headers).await;
    // 200, 206 and 304 all describe the bundle; a refusal or a 416 does not.
    if matches!(
        resp.status(),
        StatusCode::OK | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
    ) {
        with_quarantine_header(resp, state.quarantine_count())
    } else {
        resp
    }
}

async fn setup_inner(state: &Arc<NodeState>, headers: HeaderMap) -> Response {
    if let Some(refusal) = halted_refusal(state) {
        return refusal;
    }
    let (bytes, block) = match state.setup_bytes().await {
        Ok(x) => x,
        Err(SetupBusy) => {
            return overloaded(
                state,
                "setup",
                SETUP_RETRY_AFTER_SECS,
                "setup is busy: too many bundle generations are still being downloaded; retry later",
            );
        }
    };
    let etag = format!("\"setup-{}-{block}\"", state.epoch);
    // Epoch is 16 lowercase-hex chars and `block` plain ASCII decimal
    // digits, so this can never contain a byte a `HeaderValue` rejects.
    let etag_header = HeaderValue::from_str(&etag)
        .expect("etag: ascii hex, digits and hyphens only, always a valid header value");
    let epoch_header = HeaderValue::from_str(&state.epoch)
        .expect("epoch: ascii hex only, always a valid header value");
    let mode_header = HeaderValue::from_static(if state.complete { "1" } else { "0" });

    if let Some(inm) = headers.get(header::IF_NONE_MATCH) {
        if if_none_match_hits(inm, &etag) {
            let mut resp = StatusCode::NOT_MODIFIED.into_response();
            let h = resp.headers_mut();
            h.insert(header::ETAG, etag_header);
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            h.insert(HEADER_EPOCH, epoch_header);
            h.insert(HEADER_MODE, mode_header);
            return resp;
        }
    }

    let total = bytes.len() as u64;

    // Range/resume (ADR-0038) — only ever consulted once `If-Range` has
    // proven this request is talking about the *exact* bundle above, never
    // on `If-Range`'s absence or mismatch (see this fn's doc comment for
    // why that gate is mandatory rather than a nicety).
    if let Some(range_header) = headers.get(header::RANGE) {
        let if_range_matches = headers
            .get(header::IF_RANGE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == etag);
        if if_range_matches {
            if let Ok(raw) = range_header.to_str() {
                match parse_range(raw, total) {
                    RangeOutcome::Satisfiable { first, last } => {
                        let slice = bytes.slice(first as usize..=last as usize);
                        let mut resp = octet_response(StatusCode::PARTIAL_CONTENT, slice);
                        let h = resp.headers_mut();
                        h.insert(
                            header::CONTENT_RANGE,
                            HeaderValue::from_str(&format!("bytes {first}-{last}/{total}"))
                                .expect("first/last/total: plain ASCII decimal digits, always a valid header value"),
                        );
                        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                        h.insert(header::ETAG, etag_header);
                        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
                        h.insert(HEADER_EPOCH, epoch_header);
                        h.insert(HEADER_MODE, mode_header);
                        return resp;
                    }
                    RangeOutcome::Unsatisfiable => {
                        let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                        let h = resp.headers_mut();
                        h.insert(
                            header::CONTENT_RANGE,
                            HeaderValue::from_str(&format!("bytes */{total}")).expect(
                                "total: plain ASCII decimal digits, always a valid header value",
                            ),
                        );
                        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                        return resp;
                    }
                    // Multi-range, a suffix range, or anything else this
                    // parser does not recognise: fall through to the full
                    // `200` below, exactly as if `Range` were absent.
                    RangeOutcome::Unsupported => {}
                }
            }
            // A `Range` value that fails to decode as UTF-8 also falls
            // through to the full `200` below — never a panic.
        }
    }

    let mut resp = octet_response(StatusCode::OK, bytes);
    let h = resp.headers_mut();
    h.insert(header::ETAG, etag_header);
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(HEADER_EPOCH, epoch_header);
    h.insert(HEADER_MODE, mode_header);
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    resp
}

/// `GET /head`: the server's current block, as an 8-byte little-endian
/// `u64` body, plus `x-risepir-epoch` and `x-risepir-mode` headers — a
/// cheap way for a long-lived client to notice a lineage change on its
/// next poll instead of on its next `/sync` `409` (informational;
/// `/sync`/`/answer` remain the enforcement points, ADR-0033).
///
/// `x-risepir-mode` is new here (ADR-0038): a persistent hint cache needs
/// the *(epoch, mode)* pair before it can even decide whether a cached
/// bundle applies, and asking for it here is far cheaper than a `/setup`
/// request, which can pay `NodeState::setup_bytes`'s cache-regeneration
/// cost (~10 s CPU at the complete set). Both headers are read from the
/// same `NodeState` `/setup` already reads them from, so the pair still
/// cannot straddle a restart the way two *separate* requests could — this
/// preserves exactly the property ADR-0033 introduced the header for in
/// the first place (there, putting mode *on* `/setup`'s own response
/// closed the race between a freestanding `GET /mode` and a concurrent
/// re-bootstrap; here, the same atomicity argument applies to `/head`
/// instead of `/setup`, and for the same reason). Read lock only.
async fn head(State(state): State<Arc<NodeState>>) -> Response {
    if let Some(refusal) = halted_refusal(&state) {
        return refusal;
    }
    let inner = state.inner.read().await;
    let h = inner.server.block();
    let quarantined = state.quarantine_count();
    drop(inner);
    let mut resp = with_quarantine_header(
        octet_response(StatusCode::OK, h.to_le_bytes().to_vec()),
        quarantined,
    );
    let hdrs = resp.headers_mut();
    hdrs.insert(
        HEADER_EPOCH,
        HeaderValue::from_str(state.epoch())
            .expect("epoch: ascii hex only, always a valid header value"),
    );
    hdrs.insert(
        HEADER_MODE,
        HeaderValue::from_static(if state.complete { "1" } else { "0" }),
    );
    resp
}

/// `GET /mode`: one byte — `1` if this deployment serves the *complete*
/// nonzero-balance set, `0` if partial. A remote front end keys its
/// `NotFound` policy on this (never guessed; see [`NodeState::new`]).
/// No lock needed: the flag is fixed at construction.
async fn mode(State(state): State<Arc<NodeState>>) -> Response {
    octet_response(StatusCode::OK, vec![u8::from(state.complete)])
}

/// `GET /quarantine`: the keys this server has quarantined (ADR-0056, #54
/// tier 2) as `count:u32-le ‖ count × 32-byte address hash`
/// (`risepir_proto::encode_quarantine`), at most
/// [`risepir_proto::QUARANTINE_CAP`] of them.
///
/// A quarantined key is one the server could not place in the filter or
/// tell apart from another: its read decodes to `NotFound` (`0x0` in
/// complete mode), to *another account's* balance (an alias), or to a failed
/// checksum — so a client must check this list **after** decoding and fail
/// loudly for any listed key, whatever the decode said. The set is public
/// chain data (address hashes), identical for every caller and fetched
/// wholesale, so serving it carries no per-query information. Refused with
/// `503` while the deployment is integrity-halted, like every data route;
/// `Cache-Control: no-cache` because the list grows. Read lock only.
async fn quarantine(State(state): State<Arc<NodeState>>) -> Response {
    if let Some(refusal) = halted_refusal(&state) {
        return refusal;
    }
    let inner = state.inner.read().await;
    let body = inner.server.quarantine().encode();
    let count = inner.server.quarantine().len();
    drop(inner);
    let mut resp = with_quarantine_header(octet_response(StatusCode::OK, body), count);
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

/// `GET /recent`: up to [`RECENT_CAPACITY`] recently-touched addresses,
/// newest first, as `count:u32-le ‖ count × 20 bytes` — the same binary
/// discipline as every other response here, and trivially parsed by the
/// front end.
///
/// Public chain data, identical for every caller, and separate from any
/// query: see [`NodeState`]'s `recent` field for why serving it does not
/// weaken the PIR property.
async fn recent(State(state): State<Arc<NodeState>>) -> Response {
    if let Some(refusal) = halted_refusal(&state) {
        return refusal;
    }
    let recent = state.recent.read().await;
    let mut body = Vec::with_capacity(4 + recent.len() * 20);
    body.extend_from_slice(&(recent.len() as u32).to_le_bytes());
    for addr in recent.iter().rev() {
        body.extend_from_slice(addr);
    }
    drop(recent);
    let mut resp = octet_response(StatusCode::OK, body);
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// `GET /healthz`: liveness + readiness, plus the reconcile check's own
/// health (ADR-0027), the post-bootstrap snapshot audit's one-line summary
/// (ADR-0040) and the follow loop's liveness (ADR-0053), as plain text with
/// one value/line per line. A tri-state verdict:
///
/// - **`200`, first line `ok <head-block>`** — healthy. A `degraded=` line
///   may still name something worth a look (a long reconcile dark streak, a
///   broken journal, reconcile switched off on a follow deployment, a
///   non-empty quarantine set).
/// - **`503`, first line `unhealthy <reason>[,<reason>…] <head-block>`** —
///   an integrity halt is raised (`reconcile_halted` / `integrity_halted`;
///   the data routes are answering `503` too, ADR-0054), the follow loop has stopped (either
///   [`StopKind`]), is not alive, has applied nothing for
///   [`FOLLOW_STALL_SECS`] while behind `finalized`, or (caught up) has not
///   polled `finalized` for that long, or the request timed out behind a
///   stuck writer. See [`NodeState::health_verdict`].
///
/// ```text
/// ok <head-block>
/// reconcile_configured=<0|1>
/// reconcile_last_checkpoint_block=<u64>
/// reconcile_last_checkpoint_unix=<u64>
/// reconcile_last_success_block=<u64>
/// reconcile_last_success_unix=<u64>
/// reconcile_comparisons_total=<u64>
/// reconcile_checkpoints_total=<u64>
/// reconcile_consecutive_dark=<u64>
/// reconcile_halted=<0|1>
/// reconcile_deferred_total=<u64>
/// reconcile_reservoir_checks_total=<u64>
/// reconcile_reservoir_len=<u64>
/// snapshot_audit=<"unknown" | "checked=.. disagreed=.. block=.. rate=.. ci=[..,..]">
/// follow_configured=<0|1>
/// follow_alive=<0|1>
/// follow_last_tick_unix=<u64>
/// follow_last_poll_unix=<u64>
/// follow_last_apply_unix=<u64>
/// follow_exit_kind=<none|integrity|dead>
/// follow_exit_reason=<none|text>
/// degraded=<none|reason[,reason…]>
/// integrity_halted=<0|1>
/// integrity_halt_kind=<none|reconcile|integrity>
/// integrity_halt_block=<u64>
/// integrity_halt_unix=<u64>
/// integrity_halt_reason=<none|text>
/// quarantined_keys=<u64>
/// ```
///
/// The `reconcile_*` and `snapshot_audit` lines are ADR-0027/0036/0040
/// additions and unchanged; the six `follow_*` lines and `degraded` are
/// ADR-0053's, appended after them; the five `integrity_halt*` lines are
/// ADR-0054's, appended after those (the halt's reason is operator-facing
/// text and lives only here and in the `<state>.halted` marker, never in a
/// data route's `503` body); `quarantined_keys` is ADR-0056's, appended last —
/// when non-zero `degraded` also names `quarantine`, still `200`.
///
/// `snapshot_audit`'s *value* packs several numbers into itself rather than
/// getting one line per number: this crate does not know (and should not
/// need to know) what a Wilson interval is; it only stores and displays
/// whatever pre-formatted line `risepir_rpc::snapshot_audit` hands it
/// ([`NodeState::set_snapshot_audit_line`]), and keeping that to one line is
/// the explicit contract between the two.
///
/// # Compatibility guarantee
///
/// For a healthy deployment the **first line is, byte for byte, exactly what
/// it always was: `ok <head-block>` and nothing else on that line**, and
/// every existing line keeps its place. Any monitor that reads only the
/// first line of a `200` keeps working unmodified; one that keys on the
/// status code now also learns about a stopped follow loop. A field is
/// always present, never omitted — a deployment with no follow loop
/// (mock/demo) still emits every `follow_*` line, with `follow_configured=0`
/// and every follow check skipped, so `risepir-rpc mock` stays `200`. This
/// stays plain text (not JSON) deliberately — `/healthz` was already this
/// crate's one text-format exception to the binary-everywhere-else rule
/// (`docs/plan.md` ADR-0006), and a handful of counters does not earn a
/// second format.
///
/// Taking the read lock for the head number is deliberate: a server wedged
/// behind a stuck writer fails this probe via the request timeout instead
/// of reporting healthy while unable to answer. Deliberately **not**
/// lag-based: a legitimate catch-up (hours behind `finalized`) is healthy as
/// long as blocks keep applying; lag is a `GET /metrics` alert
/// (`risepir_block_lag`), not a page.
async fn healthz(State(state): State<Arc<NodeState>>) -> Response {
    let inner = state.inner.read().await;
    let h = inner.server.block();
    drop(inner);
    let rh = state.reconcile_health();
    let verdict = state.health_verdict(unix_now(), h);
    let (exit_kind, exit_reason) = match state.follow_exit() {
        Some((kind, reason)) => (kind.as_str(), one_line(&reason)),
        None => ("none", "none".to_string()),
    };
    let (halt_kind, halt_block, halt_unix, halt_reason) = match state.halt_info() {
        Some(i) => (i.kind.as_str(), i.block, i.unix, one_line(&i.reason)),
        None => ("none", 0, 0, "none".to_string()),
    };
    let first = if verdict.healthy() {
        format!("ok {h}")
    } else {
        format!("unhealthy {} {h}", verdict.unhealthy.join(","))
    };
    let degraded = if verdict.degraded.is_empty() {
        "none".to_string()
    } else {
        verdict.degraded.join(",")
    };
    let body = format!(
        "{first}\n\
         reconcile_configured={}\n\
         reconcile_last_checkpoint_block={}\n\
         reconcile_last_checkpoint_unix={}\n\
         reconcile_last_success_block={}\n\
         reconcile_last_success_unix={}\n\
         reconcile_comparisons_total={}\n\
         reconcile_checkpoints_total={}\n\
         reconcile_consecutive_dark={}\n\
         reconcile_halted={}\n\
         reconcile_deferred_total={}\n\
         reconcile_reservoir_checks_total={}\n\
         reconcile_reservoir_len={}\n\
         snapshot_audit={}\n\
         follow_configured={}\n\
         follow_alive={}\n\
         follow_last_tick_unix={}\n\
         follow_last_poll_unix={}\n\
         follow_last_apply_unix={}\n\
         follow_exit_kind={exit_kind}\n\
         follow_exit_reason={exit_reason}\n\
         degraded={degraded}\n\
         integrity_halted={}\n\
         integrity_halt_kind={halt_kind}\n\
         integrity_halt_block={halt_block}\n\
         integrity_halt_unix={halt_unix}\n\
         integrity_halt_reason={halt_reason}\n\
         quarantined_keys={}\n",
        u8::from(rh.configured),
        rh.last_checkpoint_block,
        rh.last_checkpoint_unix,
        rh.last_success_block,
        rh.last_success_unix,
        rh.comparisons_total,
        rh.checkpoints_total,
        rh.consecutive_dark,
        u8::from(rh.halted),
        rh.deferred_total,
        rh.reservoir_checks_total,
        rh.reservoir_len,
        state.snapshot_audit_line(),
        u8::from(state.follow.configured.load(Ordering::Relaxed)),
        u8::from(state.follow.alive.load(Ordering::Relaxed)),
        state.follow.last_tick_unix.load(Ordering::Relaxed),
        state.follow.last_poll_unix.load(Ordering::Relaxed),
        state.follow.last_apply_unix.load(Ordering::Relaxed),
        u8::from(state.is_halted()),
        state.quarantine_count(),
    );
    let status = if verdict.healthy() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, body).into_response()
}

/// `reason` collapsed to one line and capped, so a multi-line error cannot
/// forge an extra `key=value` line in `GET /healthz`.
fn one_line(reason: &str) -> String {
    reason
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_EXIT_REASON_CHARS)
        .collect()
}

/// `GET /metrics`: aggregate operational counters in Prometheus text
/// exposition format (ADR-0039) — see [`crate::metrics`] for the format
/// and the privacy discipline every field must satisfy (aggregate only,
/// never per-query — nothing here can carry an address, a bucket index, or
/// a query/response ciphertext). Additive next to `GET /healthz`, which is
/// unchanged; this is not a replacement for it.
///
/// Cheap regardless of scrape frequency: the store-occupancy read takes
/// `inner`'s read lock only long enough to read three plain values (the
/// same discipline `GET /healthz`/`GET /head` already use), and reading the
/// cached `/setup` size never *forces* a regeneration
/// ([`NodeState::render_metrics`]).
async fn metrics(State(state): State<Arc<NodeState>>) -> Response {
    let body = state.render_metrics().await;
    let mut resp = (StatusCode::OK, body).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Server-internal tag carrying the `WireError`/`ServerError` variant name
/// (or a fixed diagnostic reason — [`classed`]) a handler decoded, read
/// back by [`track_metrics`] to label
/// `risepir_request_errors_total{route,class}` (ADR-0039). Lives in
/// [`axum::http::Extensions`], which is server-side-only bookkeeping on
/// the in-memory [`Response`] value — **never serialized onto the wire**,
/// so this adds no header, no body byte, and no observable behavior
/// change for any caller.
#[derive(Clone, Copy)]
struct ErrorClass(&'static str);

/// Route-name classification for `risepir_requests_total`/
/// `risepir_request_errors_total` (ADR-0039): a fixed, closed mapping from
/// the literal request path to a label, so the label set can never grow
/// from an attacker-chosen path — anything unrecognised falls to
/// `"unmatched"`, never the raw path itself (which would let a client
/// inflate this metric's cardinality just by requesting distinct garbage
/// URLs).
fn route_label(path: &str) -> &'static str {
    match path {
        "/answer" => "answer",
        "/sync" => "sync",
        "/setup" => "setup",
        "/head" => "head",
        "/mode" => "mode",
        "/recent" => "recent",
        "/quarantine" => "quarantine",
        "/healthz" => "healthz",
        "/metrics" => "metrics",
        "/status" => "status",
        "/" => "index",
        _ if path.starts_with("/delta/") => "delta",
        _ if path == "/status.js"
            || path == "/status.css"
            || path == "/app.js"
            || path == "/pir.js"
            || path == "/style.css"
            || path == "/client.wasm"
            || path == "/fonts/raleway.woff2"
            || path == "/fonts/raleway-italic.woff2"
            || path == "/fonts/jetbrains-mono.woff2" =>
        {
            "asset"
        }
        _ => "unmatched",
    }
}

/// Records `risepir_requests_total{route,outcome}` (and, on an error
/// response, `risepir_request_errors_total{route,class}`) for every
/// request this router serves — applied once, globally
/// ([`NodeState::router_with_web`]), rather than threaded through every
/// handler body, so instrumenting a future route costs nothing here.
///
/// Route names come from [`route_label`], a fixed literal match on
/// `req.uri().path()` — deliberately **not**
/// `axum::extract::MatchedPath`. That extractor's availability depends on
/// exactly how and when axum's router populates request extensions
/// relative to wherever a `tower::Layer` is attached, which is the kind of
/// framework-internal detail this module should not have to get right for
/// something as simple as "which of ten known routes was this". A hand-
/// maintained match is one line to extend when a new route is added, and
/// its correctness is checked directly by this crate's own tests rather
/// than inferred from axum's behavior.
///
/// `outcome` is `"ok"` for any non-4xx/5xx status, `"error"` otherwise.
/// The `class` half of an error is *not* decided here: this middleware
/// only ever sees the final [`Response`], never the `WireError`/
/// `ServerError` value a handler decoded — see [`ErrorClass`] and the
/// handlers that insert it into `Response::extensions_mut()`. A response
/// with no such extension (a status this crate emits directly, like a
/// generic timeout from [`tower_http::timeout::TimeoutLayer`]) is
/// recorded as `class="Unclassified"` rather than dropped, so
/// `risepir_requests_total{outcome="error"}` and the sum of
/// `risepir_request_errors_total` for that route never silently disagree.
async fn track_metrics(State(state): State<Arc<NodeState>>, req: Request, next: Next) -> Response {
    let route = route_label(req.uri().path());
    let resp = next.run(req).await;
    let outcome = if resp.status().is_client_error() || resp.status().is_server_error() {
        "error"
    } else {
        "ok"
    };
    state.bump_request(route, outcome);
    if outcome == "error" {
        let class = resp
            .extensions()
            .get::<ErrorClass>()
            .map(|c| c.0)
            .unwrap_or("Unclassified");
        state.bump_error(route, class);
    }
    resp
}

// ─── small helpers ────────────────────────────────────────────────────

/// Stamps `x-risepir-quarantine: <count>` (ADR-0056) onto `resp`.
fn with_quarantine_header(mut resp: Response, count: usize) -> Response {
    resp.headers_mut().insert(
        HeaderName::from_static(HEADER_QUARANTINE),
        HeaderValue::from_str(&count.to_string())
            .expect("a decimal count is always a valid header value"),
    );
    resp
}

/// Builds a `200`-or-caller-chosen-`status` response with an explicit
/// `application/octet-stream` content type — every successful response
/// this crate returns is raw binary, never text or JSON. Generic over
/// anything axum already knows how to turn into a body: `Vec<u8>` for most
/// handlers, [`Bytes`] for `/setup` (ADR-0028) — so the cached, refcounted
/// bytes reach the client without an extra copy back into an owned `Vec`.
fn octet_response(status: StatusCode, body: impl IntoResponse) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp
}

/// Whether the (attacker-controlled) raw `If-None-Match` header value `raw`
/// matches `etag` — the standard comma-separated-list / `*` wildcard forms
/// (RFC 9110 §13.1.2), tolerating an optional leading weak-validator `W/`
/// prefix on any listed tag (this server only ever emits strong ETags
/// itself, but a client or intermediary echoing one back with `W/`
/// prepended should still be recognised rather than silently miss the
/// match and pay for a full re-download).
///
/// Never panics or indexes blindly: a header value that is not valid UTF-8
/// (`to_str` failing) simply does not match — malformed input degrades to
/// "serve the full `200` body", the always-safe default, never a crash.
fn if_none_match_hits(raw: &HeaderValue, etag: &str) -> bool {
    let Ok(raw) = raw.to_str() else { return false };
    raw.split(',').any(|tok| {
        let tok = tok.trim();
        tok == "*" || tok == etag || tok.strip_prefix("W/").map(str::trim) == Some(etag)
    })
}

/// `POST /answer`'s body limit for a deployment with these per-segment
/// geometries: the exact encoded query-bundle length
/// ([`wire::query_bundle_len`]) plus [`ANSWER_BODY_SLACK_BYTES`]. Computed
/// once at router construction from the live geometry, never hardcoded.
fn answer_body_limit(backend_params: &[SimpleServerParams]) -> usize {
    let lens: Vec<u32> = backend_params.iter().map(|sp| sp.reshape_rows).collect();
    wire::query_bundle_len(&lens).saturating_add(ANSWER_BODY_SLACK_BYTES)
}

/// A `503` from admission control (#74): `Retry-After` and
/// `Cache-Control: no-store`, tagged `class="Overloaded"` for
/// `risepir_request_errors_total` and counted per route in
/// `risepir_overload_refusals_total`. The refusal is an error, never a
/// degraded answer.
fn overloaded(
    state: &NodeState,
    route: &'static str,
    retry_after: &'static str,
    msg: &'static str,
) -> Response {
    state.bump_overload(route);
    let mut resp = classed(StatusCode::SERVICE_UNAVAILABLE, msg, "Overloaded");
    let h = resp.headers_mut();
    h.insert(header::RETRY_AFTER, HeaderValue::from_static(retry_after));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// How long a halted deployment tells clients to wait before retrying, in
/// seconds (`Retry-After` on the `503`). An integrity halt does not clear
/// by itself — recovery is an operator re-bootstrap, which takes hours — so
/// this is deliberately long: it keeps well-behaved clients from hammering
/// a deployment that cannot answer.
const HALT_RETRY_AFTER_SECS: &str = "3600";

/// The integrity-halt gate (ADR-0054), called first thing in every handler
/// that serves store-derived data (`/answer`, `/sync`, `/delta/{block}`,
/// `/setup`, `/head`, `/recent`): `None` while the deployment is sound, or
/// the `503` every one of them answers once [`NodeState::halt`] has been
/// raised. One atomic load on the healthy path.
///
/// The body is `halted: <kind> at block <n>` — fixed tokens and a number,
/// no reason text (that can echo provider/store error strings and lives in
/// `/healthz` and the marker, for the operator). `Retry-After` and
/// `Cache-Control: no-store` keep a client or an intermediary from
/// retrying aggressively or caching the refusal. Tagged
/// `class="Halted"` for `risepir_request_errors_total`.
///
/// `/healthz`, `/mode`, `/metrics` and the static web assets are exempt on
/// purpose: the operator and the status page must still be able to see why
/// the deployment stopped (`/mode` is a constant, derived from no store
/// state).
fn halted_refusal(state: &NodeState) -> Option<Response> {
    if !state.is_halted() {
        return None;
    }
    let (kind, block) = match state.halt_info() {
        Some(info) => (info.kind.as_str(), info.block),
        // Unreachable: the flag is stored after the info. A defensive,
        // still-honest body rather than a panic.
        None => ("integrity", 0),
    };
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        format!("halted: {kind} at block {block}"),
    )
        .into_response();
    let h = resp.headers_mut();
    h.insert(
        header::RETRY_AFTER,
        HeaderValue::from_static(HALT_RETRY_AFTER_SECS),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.extensions_mut().insert(ErrorClass("Halted"));
    Some(resp)
}

/// `400 Bad Request` with `err`'s `Display` text as the body — the uniform
/// mapping every decode/processing error in this crate's handlers goes
/// through, so a caller always gets a legible reason rather than an opaque
/// status code. Also tags the response with `class` (an [`ErrorClass`],
/// server-internal only — see that type's docs) for
/// `risepir_request_errors_total` (ADR-0039): callers pass
/// `err.metric_class()` (a fixed, closed-set variant name — see
/// [`crate::wire::WireError::metric_class`] /
/// [`risepir_server::ServerError::metric_class`]), never `err`'s own
/// `Display` text, which can embed attacker-supplied lengths/offsets.
fn bad_request(err: impl std::fmt::Display, class: &'static str) -> Response {
    let mut resp = (StatusCode::BAD_REQUEST, err.to_string()).into_response();
    resp.extensions_mut().insert(ErrorClass(class));
    resp
}

/// Builds a `status` response carrying a fixed diagnostic message, tagged
/// with `class` for `risepir_request_errors_total` (ADR-0039) — the
/// uniform helper for this crate's non-`WireError`/`ServerError` refusals
/// (epoch mismatches, out-of-window syncs, ...). `msg` and `class` are
/// always `&'static str` literals this crate wrote, never text derived
/// from a request — see [`ErrorClass`]'s docs.
fn classed(status: StatusCode, msg: &'static str, class: &'static str) -> Response {
    let mut resp = (status, msg).into_response();
    resp.extensions_mut().insert(ErrorClass(class));
    resp
}

/// Extracts `epoch=<value>` out of a raw query string (order-independent,
/// other params ignored). `None` when the param is absent — the caller
/// decides what absence means; it is never defaulted.
fn parse_epoch_param(raw: Option<&str>) -> Option<&str> {
    raw?.split('&').find_map(|pair| {
        let (key, val) = pair.split_once('=')?;
        (key == "epoch").then_some(val)
    })
}

/// The lineage gate (ADR-0033) shared by `/sync` and `/answer`: `None`
/// when the request's `epoch` query param matches this deployment's, or
/// `Some(409)` with a distinct message for a missing vs a mismatched
/// value. Both cases mean the same thing to a client — the bundle it
/// bootstrapped from is not the lineage this server serves (or it never
/// learned one), and the only sound recovery is a fresh `/setup` — which
/// is exactly what every client already does on `409` (the CLI
/// re-bootstraps, ADR-0029; the browser surfaces "reload the page").
///
/// The comparison is over attacker-controlled input, but both sides are
/// plain `str`s and the epoch is not a secret (it is served openly in
/// `/setup`'s `ETag` and `x-risepir-epoch`) — nothing here needs
/// constant-time discipline.
fn epoch_gate(state: &NodeState, raw_query: Option<&str>) -> Option<Response> {
    match parse_epoch_param(raw_query) {
        Some(presented) if presented == state.epoch => None,
        Some(_) => Some(classed(
            StatusCode::CONFLICT,
            "epoch mismatch: this server was re-bootstrapped onto a different hint lineage \
             since your /setup; a full resync via /setup is required",
            "EpochMismatch",
        )),
        None => Some(classed(
            StatusCode::CONFLICT,
            "missing epoch: this endpoint requires the ?epoch= lineage token from /setup \
             (x-risepir-epoch); a full resync via /setup is required",
            "EpochMissing",
        )),
    }
}

/// What [`parse_range`] decided about a `Range` request header, against a
/// resource of some known `total` byte length.
///
/// Only a single `bytes=<first>-[<last>]` range is ever honoured — see
/// [`setup`]'s doc comment for why a mandatory, matching `If-Range` gates
/// this parser being consulted at all, and this type's own variants for
/// what everything else degrades to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangeOutcome {
    /// No usable single-range request: a suffix range (`bytes=-500`), a
    /// multi-range request (`bytes=0-1,2-3`), or anything that fails to
    /// parse as `bytes=<u64>-[<u64>]` (including an integer too large for
    /// `u64`, or a `last-byte-pos` before `first-byte-pos`). The caller
    /// must serve the ordinary full response, exactly as if `Range` were
    /// absent — never a panic, never a guess at what the client meant.
    Unsupported,
    /// `first-byte-pos` is at or past `total` — RFC 7233 §4.4: not
    /// satisfiable regardless of `last-byte-pos`. The caller answers `416`.
    Unsatisfiable,
    /// A satisfiable, inclusive byte range within `0..=total-1`. `last`
    /// already has an absent or over-long `last-byte-pos` clamped down to
    /// `total - 1` (RFC 7233 §2.1: "the byte range is interpreted as the
    /// remainder of the representation"), so the caller can slice
    /// `first..=last` directly with no further bounds-checking.
    Satisfiable {
        /// First byte of the range, inclusive; always `< total`.
        first: u64,
        /// Last byte of the range, inclusive; always `>= first` and
        /// `< total`.
        last: u64,
    },
}

/// Parses a `Range: bytes=<first>-[<last>]` request header (RFC 7233 §2.1)
/// against a resource of `total` bytes. Never panics on any input —
/// `Range` is attacker-controlled request data like every other header
/// this crate reads off the wire, and a parser this small earns exhaustive
/// unit tests rather than a general-purpose crate dependency: this file's
/// other hand-rolled header/query parsers ([`if_none_match_hits`],
/// [`parse_epoch_param`], [`parse_sync_query`]) all take the same
/// approach.
///
/// Deliberately narrower than the RFC allows, in two ways, both of which
/// degrade to [`RangeOutcome::Unsupported`] rather than an error: a
/// suffix-length range (`bytes=-500`, "the last N bytes") is not
/// implemented, and a multi-range request (`bytes=0-1,2-3`) is not
/// implemented (this server never emits a `multipart/byteranges` body).
/// Both are safe to leave unsupported because the caller's fallback is
/// simply the ordinary full `200` — a client that asked for a range it
/// cannot get here still gets a correct, complete bundle, just not a
/// partial one.
fn parse_range(raw: &str, total: u64) -> RangeOutcome {
    let Some(spec) = raw.strip_prefix("bytes=") else {
        return RangeOutcome::Unsupported;
    };
    if spec.contains(',') {
        return RangeOutcome::Unsupported;
    }
    let Some((first_s, last_s)) = spec.split_once('-') else {
        return RangeOutcome::Unsupported;
    };
    if first_s.is_empty() {
        // A suffix range (`bytes=-500`) — unsupported, see the doc comment.
        return RangeOutcome::Unsupported;
    }
    let Ok(first) = first_s.parse::<u64>() else {
        return RangeOutcome::Unsupported;
    };
    if first >= total {
        return RangeOutcome::Unsatisfiable;
    }
    let last = if last_s.is_empty() {
        total - 1
    } else {
        match last_s.parse::<u64>() {
            // An over-long `last-byte-pos` folds down to the end of the
            // representation (RFC 7233 §2.1) rather than being rejected.
            Ok(l) if l >= first => l.min(total - 1),
            // `last < first` is a syntactically invalid byte-range-spec
            // (RFC 7233 §2.1: "MUST be ignored"); anything that fails to
            // parse as a plain `u64` (including a value too large to fit
            // one) is simply not a range this parser understands. Both
            // degrade to the same safe fallback as every other malformed
            // case here.
            _ => return RangeOutcome::Unsupported,
        }
    };
    RangeOutcome::Satisfiable { first, last }
}

/// Parses `from=<u64>&to=<u64>` (order-independent, extra/unknown params
/// ignored) out of a raw query string. `None` for anything that doesn't
/// cleanly parse both — the caller maps that to `400`, never guessing a
/// default.
fn parse_sync_query(q: &str) -> Option<(u64, u64)> {
    let mut from: Option<u64> = None;
    let mut to: Option<u64> = None;
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, val) = pair.split_once('=')?;
        match key {
            "from" => from = val.parse::<u64>().ok(),
            "to" => to = val.parse::<u64>().ok(),
            _ => {}
        }
    }
    match (from, to) {
        (Some(f), Some(t)) => Some((f, t)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sync_query_accepts_both_orders() {
        assert_eq!(parse_sync_query("from=1&to=5"), Some((1, 5)));
        assert_eq!(parse_sync_query("to=5&from=1"), Some((1, 5)));
    }

    #[test]
    fn parse_sync_query_ignores_unknown_params() {
        assert_eq!(
            parse_sync_query("foo=bar&from=1&to=5&baz=qux"),
            Some((1, 5))
        );
    }

    #[test]
    fn parse_sync_query_rejects_missing_or_malformed() {
        assert_eq!(parse_sync_query(""), None);
        assert_eq!(parse_sync_query("from=1"), None);
        assert_eq!(parse_sync_query("to=5"), None);
        assert_eq!(parse_sync_query("from=abc&to=5"), None);
        assert_eq!(parse_sync_query("from=1&to=-5"), None);
        assert_eq!(parse_sync_query("garbage"), None);
    }

    #[test]
    fn parse_range_open_ended_reaches_the_true_end() {
        assert_eq!(
            parse_range("bytes=0-", 1000),
            RangeOutcome::Satisfiable {
                first: 0,
                last: 999
            }
        );
        assert_eq!(
            parse_range("bytes=500-", 1000),
            RangeOutcome::Satisfiable {
                first: 500,
                last: 999
            }
        );
    }

    #[test]
    fn parse_range_explicit_bounds() {
        assert_eq!(
            parse_range("bytes=100-199", 1000),
            RangeOutcome::Satisfiable {
                first: 100,
                last: 199
            }
        );
        assert_eq!(
            parse_range("bytes=0-0", 1000),
            RangeOutcome::Satisfiable { first: 0, last: 0 },
            "a single byte"
        );
    }

    #[test]
    fn parse_range_over_long_last_clamps_to_total_minus_one() {
        // RFC 7233 §2.1: an over-long last-byte-pos folds down to the end
        // of the representation rather than being rejected.
        assert_eq!(
            parse_range("bytes=100-999999999999", 1000),
            RangeOutcome::Satisfiable {
                first: 100,
                last: 999
            }
        );
    }

    #[test]
    fn parse_range_suffix_is_unsupported() {
        // "last N bytes" — deliberately not implemented; see the doc
        // comment. Must degrade to the safe fallback, never guess N.
        assert_eq!(parse_range("bytes=-500", 1000), RangeOutcome::Unsupported);
        assert_eq!(parse_range("bytes=-0", 1000), RangeOutcome::Unsupported);
    }

    #[test]
    fn parse_range_malformed_is_unsupported_never_panics() {
        assert_eq!(parse_range("bytes=abc", 1000), RangeOutcome::Unsupported);
        assert_eq!(parse_range("bytes=", 1000), RangeOutcome::Unsupported);
        assert_eq!(parse_range("", 1000), RangeOutcome::Unsupported);
        assert_eq!(parse_range("garbage", 1000), RangeOutcome::Unsupported);
        assert_eq!(
            parse_range("bytes=100", 1000),
            RangeOutcome::Unsupported,
            "no hyphen at all"
        );
        assert_eq!(
            parse_range("Bytes=0-9", 1000),
            RangeOutcome::Unsupported,
            "unit token is case-sensitive here"
        );
    }

    #[test]
    fn parse_range_last_before_first_is_unsupported() {
        assert_eq!(parse_range("bytes=5-1", 1000), RangeOutcome::Unsupported);
    }

    #[test]
    fn parse_range_multi_range_is_unsupported() {
        assert_eq!(
            parse_range("bytes=0-99,200-299", 1000),
            RangeOutcome::Unsupported
        );
        assert_eq!(
            parse_range("bytes=0-,", 1000),
            RangeOutcome::Unsupported,
            "a trailing comma is still multi-range shaped"
        );
    }

    #[test]
    fn parse_range_huge_numbers_never_panic_or_wrap() {
        // Larger than u64::MAX by a wide margin, on either side of the
        // hyphen — must not panic and must not silently wrap.
        assert_eq!(
            parse_range("bytes=99999999999999999999999999-", 1000),
            RangeOutcome::Unsupported
        );
        assert_eq!(
            parse_range("bytes=0-99999999999999999999999999", 1000),
            RangeOutcome::Unsupported
        );
        assert_eq!(
            parse_range(
                "bytes=99999999999999999999999999-99999999999999999999999999",
                1000
            ),
            RangeOutcome::Unsupported
        );
    }

    #[test]
    fn parse_range_first_at_or_past_total_is_unsatisfiable() {
        assert_eq!(
            parse_range("bytes=1000-", 1000),
            RangeOutcome::Unsatisfiable,
            "first == total"
        );
        assert_eq!(
            parse_range("bytes=5000-", 1000),
            RangeOutcome::Unsatisfiable,
            "first > total"
        );
        assert_eq!(
            parse_range("bytes=0-", 0),
            RangeOutcome::Unsatisfiable,
            "an empty resource is never satisfiable"
        );
    }

    #[test]
    fn parse_epoch_param_extracts_only_the_epoch_key() {
        assert_eq!(
            parse_epoch_param(Some("from=1&to=5&epoch=00ff00ff00ff00ff")),
            Some("00ff00ff00ff00ff")
        );
        assert_eq!(parse_epoch_param(Some("epoch=abc&from=1")), Some("abc"));
        assert_eq!(
            parse_epoch_param(Some("epoch=")),
            Some(""),
            "an empty value is presented, not absent — it will simply mismatch"
        );
        assert_eq!(parse_epoch_param(Some("from=1&to=5")), None);
        assert_eq!(
            parse_epoch_param(Some("EPOCH=abc")),
            None,
            "case-sensitive, like every other param here"
        );
        assert_eq!(parse_epoch_param(Some("garbage")), None);
        assert_eq!(parse_epoch_param(None), None);
    }
}
