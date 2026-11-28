//! The real-mainnet deployment (Stage 1): bootstrap from a snapshot /
//! state file / empty-partial, follow `finalized` through
//! [`risepir_feed::rpc::RpcFeed`], reconcile against an independent
//! provider, and serve the same private JSON-RPC front end the demo does
//! — at real LWE parameters (`SimpleConfig::default()`, `lwe_dim` 1275).
//!
//! # The three bootstrap sources, in precedence order
//!
//! 1. **State file** (`--state`, file exists): reassembled via
//!    [`crate::state::load`] — bit-identical `A`/hints to the run that
//!    saved it, so previously bootstrapped PIR clients stay valid; the
//!    follow loop replays `saved_block+1 ..= finalized` through the feed.
//! 2. **Snapshot** (`--snapshot`, BigQuery balances export): streamed
//!    into a fresh store (ADR-0016), geometry sized from
//!    `--snapshot-accounts` (the `bq` gate's count) or a counting
//!    pre-pass; the set is **complete**, so `NotFound ⇒ 0x0` is exact
//!    (ADR-0015).
//! 3. **Partial** (`--partial`, no snapshot): starts *empty* at the
//!    current finalized block and tracks only accounts the chain touches
//!    from then on. Honesty rules differ (`docs/deploy.md`):
//!    - `NotFound` is answered with a JSON-RPC **error**, never `0x0` —
//!      absence only means zero for a complete set;
//!    - withdrawal credits to *untracked* recipients are **skipped** (the
//!      store has no true prior to add to; crediting `0 + amount` would
//!      fabricate a balance). Recipients stay untracked — and therefore
//!      erroring, never wrong — until a transaction touches them.
//!
//! # Never-wrong-answer posture of the follow loop
//!
//! - Transient RPC failures retry forever (same finalized block —
//!   idempotent); the server keeps serving its last applied block,
//!   labelled, meanwhile.
//! - Block *fetches* may run ahead of the applier (ADR-0047,
//!   `--prefetch`, the `prefetch` module) — nothing else does. The applier
//!   still asks for exactly `last + 1` and gets that block or an error,
//!   so blocks are applied in strictly increasing order, exactly once
//!   each, with the same retry on failure; the lookahead is clipped to
//!   the `finalized` head, which cannot reorg (ADR-0007). At the default
//!   `--prefetch 1` there is no lookahead at all.
//! - Any [`risepir_server::ServerError`] from `apply_block`, and any
//!   reconciliation **value mismatch**, permanently stops the follow loop
//!   with a `CRITICAL` log, and `GET /healthz` turns `503` (ADR-0053). Every
//!   stop goes through `stop_following` and is classed [`risepir_http::StopKind`]:
//!   *dead* — the store is consistent at its head (an `apply_block` failure
//!   is all-or-nothing, so it changed nothing) and keeps answering, stale —
//!   or *integrity* — state already applied may be wrong (a reconcile
//!   mismatch or verified-read error, a corrupt stored value, a prefetch
//!   block-number inconsistency, a panicked follow task), so a
//!   re-bootstrap is required, and the deployment **fails closed**
//!   (ADR-0054): the data routes answer `503`, nothing is saved again, a
//!   `<state>.halted` marker ([`crate::halt`]) is written, and the next
//!   start refuses (exit 78) while that marker sits beside the state file.
//!   A reconcile mismatch is re-checked once before it counts. A supervisor records a panic or an
//!   unexpected return too: the loop can never just end. Reconciliation
//!   *fetch* failures merely skip that sample (an unreachable reference
//!   provider must not take the service down; only evidence of drift may).
//! - The reconcile check's own health is now observable rather than
//!   inferred (ADR-0027): every checkpoint is classified as empty (no
//!   candidate accounts — nothing to check), successful (≥1 comparison
//!   completed), **dark** (≥1 attempted, all failed), or, since ADR-0036,
//!   **deferred** (still more than `RECENT_DEPTH_BLOCKS` behind the
//!   finalized head — no fetch even attempted, because a catch-up replay
//!   is exactly when the independent provider is known to refuse
//!   archive-depth reads). All of this is recorded into
//!   [`risepir_http::NodeState`]'s [`risepir_http::ReconcileHealth`], which
//!   `GET /healthz` reports. A deferred checkpoint counts as dark for
//!   escalation purposes: a prolonged dark-or-deferred streak is logged as
//!   `DEGRADED` (after `DARK_ESCALATION_THRESHOLD` consecutive checkpoints;
//!   a streak of pure catch-up deferrals gets one `INFO` line instead) and
//!   reported as `degraded=` on `GET /healthz`, but **never halts** — only a
//!   value mismatch does that. `CRITICAL` is reserved for what stops
//!   following, stops answering, or detects corruption. Halting because a
//!   *third-party* reference provider is unreachable would convert someone
//!   else's outage into this deployment's outage while preventing exactly
//!   zero wrong answers (the feed — and therefore what gets served — is
//!   untouched by whether the reconcile provider answers). Every
//!   checkpoint also bounds its own request volume to at most
//!   `samples.saturating_mul(2)` fetch attempts (ADR-0036 §1) rather than
//!   walking the whole candidate list, and every candidate a blind
//!   checkpoint could not verify is queued in a bounded reservoir and
//!   drained a couple at a time once checkpoints resume normally (ADR-0036
//!   §4) — deferring verification rather than skipping it outright.
//! - Which blocks and which accounts a checkpoint compares is **unpredictable
//!   to the feed provider** (ADR-0059, #55): every applied block independently
//!   runs a checkpoint with probability `1/reconcile_every` from a
//!   process-private CSPRNG, the accounts are a uniform draw (not the lowest
//!   addresses) of the deduplicated touched set, and in complete mode one
//!   withdrawal recipient is always drawn as well. Sampling bounds a feed that
//!   corrupts *many* accounts; it does not catch a single-account, single-block
//!   lie with any useful probability (`docs/threat-model.md` §6).
//! - Each checkpoint also **cross-checks the whole block against the
//!   reference** (ADR-0060, #55/#61): one `eth_getBlockByNumber(n, true)`
//!   whose hash, parent hash, ordered transaction hashes and withdrawals must
//!   equal the feed's and whose every sender must be in the feed's `changed`
//!   set. A mismatch is re-fetched once and then halts like a value mismatch;
//!   a `null` or failed reference answer is dark, never a halt.
//! - A balance the feed sets to `0` only because the trace omitted the
//!   account from `post` (ADR-0061, #77) is confirmed against the reference
//!   **before** the block is applied (`confirm_zeroed`). A contradicted zero
//!   holds the block back (re-fetched; the third contradiction at one height
//!   stops following as *dead*, since nothing wrong was applied). A reference
//!   that is unavailable or too far behind does not stall following: the block
//!   is applied and the address is queued for the next checkpoint, which
//!   confirms it before its ordinary candidates and halts on a mismatch.

use std::collections::{HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ikpir_common::SimpleConfig;
use rand::rngs::StdRng;
use rand::seq::{index, IndexedRandom, SliceRandom};
use rand::{Rng, SeedableRng};
use risepir_feed::rpc::{Address, FetchedBlock, ReferenceBlock, RpcClient, RpcFeed};
use risepir_feed::snapshot;
use risepir_feed::FeedError;
use risepir_http::{
    BlockApplyOutcome, BlockCheckResult, HaltKind, NodeState, PirHttpClient, ReconcileHealth,
    StopKind, ZeroedTally, REFERENCE_BEHIND_THRESHOLD,
};
use risepir_proto::{keccak256, Backend, Balance, BlockDelta, Geometry, ValueCodec};
use risepir_server::{
    ingest_insert, DeltaRing, IngestOutcome, Quarantine, RisePirServer, ServerError,
};
use segmented_cuckoo::Segmented2aryCuckooKVStore;

use crate::autosave::{SaveOutcome, StateSaver};
use crate::block_metrics_csv::{self, BlockMetricsRow};
use crate::hard_refresh::{self, CorrectionQueue};
use crate::journal::{self, JournalWriter, ScanStop};
use crate::prefetch::BlockPrefetch;
use crate::private_eth::PrivateEth;
use crate::snapshot_audit::{self, ReservoirSampler};
use crate::snapshot_rewind;
use crate::state;
use crate::state_mac::StateKey;

/// SCF geometry for the mainnet deployment — arity 2, `bucket_size` 4,
/// 32-bit fp, `key_tag(32) ‖ balance(96) ‖ checksum(16)` (ADR-0034; the
/// measured numbers table this used to match, `docs/numbers.md`, was arity
/// 3 before that retune).
const ARITY: u32 = 2;
/// `pub(crate)` for `crate::state`'s load-time geometry guard (ADR-0042),
/// which validates a state file's stored geometry against the one *this
/// binary* would build — and this is that geometry. The guard shares these
/// constants rather than keeping its own copy, because a guard checking
/// against a private mirror would happily pass a state file the bootstrap
/// path would never have written. (`ARITY` stays private: `state.rs` pins
/// arity separately against the compiled store *type*, via `STORE_ARITY`.)
pub(crate) const BUCKET_SIZE: u32 = 4;
/// See [`BUCKET_SIZE`] for why this is `pub(crate)`.
pub(crate) const FINGERPRINT_BITS: u32 = 32;

/// Poll cadence for `finalized` (it advances in ~32-block bursts every
/// ~6.4 min; polling faster than block time buys nothing).
const POLL_INTERVAL: Duration = Duration::from_secs(6);
/// Pause between retries after a transient feed error.
const RETRY_INTERVAL: Duration = Duration::from_secs(3);

/// How many consecutive times block `n` may fail to link to the block
/// applied before it (ADR-0058) before following stops as an integrity
/// failure. Fewer would let one flaky provider that answered a stale or
/// forked body halt a healthy deployment; more would only repeat the
/// same disagreement.
const LINK_MAX_STRIKES: u32 = 3;

/// What the follow loop does with a fetched block, given the hash of the
/// block it applied last (ADR-0058).
#[derive(Debug, PartialEq, Eq)]
enum LinkResult {
    /// Apply it: it names the last applied block as its parent, or there
    /// is no previous hash in memory to compare against.
    Link,
    /// Do not apply it; fetch the same height again. Carries the
    /// consecutive-mismatch count including this one.
    Retry(u32),
    /// Do not apply it, and stop: the same height has failed to link
    /// [`LINK_MAX_STRIKES`] times, so either it or the block already
    /// applied is not canonical and only the reference could say which.
    Integrity(u32),
}

/// The pure decision behind the parent-hash link check. `last_hash` is the
/// `hash` of the last block this loop applied — `None` for the first block
/// after a (re)start, which is therefore **unchecked** here (the
/// checkpoint's reference cross-check is what authenticates it). `strikes`
/// is how many times this same height has already failed to link.
fn check_link(last_hash: Option<[u8; 32]>, fetched: &FetchedBlock, strikes: u32) -> LinkResult {
    match last_hash {
        Some(h) if fetched.parent_hash != h => {
            let strikes = strikes + 1;
            if strikes >= LINK_MAX_STRIKES {
                LinkResult::Integrity(strikes)
            } else {
                LinkResult::Retry(strikes)
            }
        }
        _ => LinkResult::Link,
    }
}

/// After how many **consecutive dark** reconcile checkpoints (`reconcile`
/// attempted ≥1 comparison and every attempt failed) to escalate to a
/// `DEGRADED` log line (ADR-0053; formerly `CRITICAL`) — without halting
/// the follow loop; see the module docs and ADR-0027 for why only a value
/// mismatch halts.
///
/// Calibrated when the cadence was fixed at one checkpoint per 30 blocks
/// (30 × 12 s = **6 min** of chain time, so `20` consecutive dark checkpoints
/// were ~2 h, matching the ~2-hour completely-dark catch-up this repo hit on
/// 2026-07-26, `docs/deploy.md` §5.3 — the incident this constant exists to
/// make loud). Since ADR-0059 a checkpoint runs on average once per
/// `reconcile_every` blocks, and the default is 8: one per ~96 s of chain
/// time on average, so `20` consecutive dark checkpoints are now ~32 min on
/// average (and vary run to run). The threshold is a count of checkpoints and
/// was left alone; an operator who wants the old ~2 h wall-clock window can
/// raise it in `risepir-http`.
///
/// That `~2 h` is **chain** time, and only equals wall-clock while the
/// deployment is following the head. A catch-up replay applies blocks far
/// faster than 12 s apart (~1 s/block, measured), so the same 20
/// checkpoints arrive in roughly a tenth of the wall-clock time. That is
/// intended — the 2026-07-26 incident this constant is calibrated against
/// *was* a catch-up — but it means an operator watching a re-bootstrap sees
/// the first escalation within minutes, not hours. [`maybe_escalate`] is
/// what keeps that legible, by naming catch-up lag as the cause instead of
/// blaming the reference provider.
const DARK_ESCALATION_THRESHOLD: u64 = risepir_http::DARK_ESCALATION_THRESHOLD;

/// How far behind `finalized` the block currently being applied may be
/// before a reconcile checkpoint **defers** instead of attempting any
/// fetch (ADR-0036 §3): during a catch-up replay the independent provider
/// (publicnode's keyless tier) refuses every archive-depth read anyway —
/// measured on the live box on 2026-07-28: 154,010 log lines and ~130,000
/// useless HTTP requests over 432 checkpoints, every single one dark.
/// `64` sits comfortably above a normal live-following lag (a healthy
/// follow loop is within a handful of blocks of `finalized`) and
/// comfortably below the depth publicnode has ever been observed to
/// serve, so a deployment that is merely a little behind still reconciles
/// normally — only a genuine catch-up replay defers.
const RECENT_DEPTH_BLOCKS: u64 = 64;

/// Capacity of the deferred-reservoir backfill queue (ADR-0036 §4): the
/// bounded memory of addresses seen as reconcile candidates during a blind
/// (dark or deferred) checkpoint, verified later once checkpoints run
/// normally again. Sized to comfortably outlast a single
/// [`DARK_ESCALATION_THRESHOLD`]-checkpoint dark streak without needing to
/// remember *everything* a multi-hour catch-up touches — that was never
/// the goal; the reservoir is a bounded best-effort backfill of the
/// safety net, not a second complete audit log.
const DEFERRED_RESERVOIR_CAP: usize = 256;

/// How many deferred-reservoir addresses a single (non-deferred)
/// checkpoint drains, on top of its own normal candidates. Deliberately
/// small: draining is a steady background trickle across many checkpoints
/// once the provider is reachable again, not a burst that would recreate
/// the very request storm ADR-0036 exists to stop.
const RESERVOIR_DRAIN_PER_CHECKPOINT: usize = 2;

/// How many zeroed-by-absence addresses one block's pre-apply gate confirms
/// against the reference (ADR-0061). The set is tiny (a few per day on
/// mainnet, EIP-6780), so this is a safety bound against a feed that lists
/// thousands, not a working limit. Beyond it, this many are chosen uniformly
/// and the rest go to the priority queue.
const ZEROED_CONFIRM_CAP: usize = 32;

/// Attempts (first try included) to fetch one zeroed address's reference
/// balance before the reference counts as unavailable for it (ADR-0061).
const ZEROED_CONFIRM_ATTEMPTS: u32 = 3;

/// How many times in a row block `n` may be held back because the reference
/// contradicts the feed's zero before following stops ([`StopKind::Dead`],
/// ADR-0061) — the same patience as [`LINK_MAX_STRIKES`].
const ZEROED_MAX_STRIKES: u32 = 3;

/// Wall-clock budget for one block's pre-apply confirmations (ADR-0061),
/// checked between addresses, so a slow reference cannot stall following for
/// `ZEROED_CONFIRM_CAP` full request timeouts. Addresses not reached in time
/// are applied and queued like any other unconfirmed zero.
const ZEROED_GATE_DEADLINE: Duration = Duration::from_secs(30);

/// Capacity of the priority queue of zeros applied without a confirmation
/// (ADR-0061). When full, the **oldest** entry is dropped (with a `DEGRADED`
/// log): unlike the deferred reservoir, a newer unconfirmed zero is no less
/// worth checking than an older one, and a store that has since moved on from
/// an old zero is no longer wrong by it.
const PRIORITY_QUEUE_CAP: usize = 1024;

/// How many priority-queue addresses one (non-deferred) checkpoint confirms,
/// before its ordinary candidates (ADR-0061).
const PRIORITY_DRAIN_PER_CHECKPOINT: usize = ZEROED_CONFIRM_CAP;

/// Wall-clock budget for one reconcile checkpoint's reference fetches
/// (ADR-0057). Reconcile runs inline on the follow loop, so a slow or
/// trickling reference provider would otherwise stall following (and
/// autosave) for up to `2 × samples` requests plus the reservoir drain. The
/// deadline is checked **between** attempts, never by cancelling the
/// checkpoint future: [`reconcile`] mutates the [`DeferredReservoir`] across
/// awaits, so a cancelled drain would silently lose popped addresses. Worst
/// case inline stall is this budget plus one request (each capped by the
/// feed client's own per-request total timeout).
const RECONCILE_CHECKPOINT_DEADLINE: Duration = Duration::from_secs(60);

/// Hard ceiling on `--prefetch` (ADR-0047): how many block fetches the
/// follow loop may have in flight at once.
///
/// A bound on someone else's keyless endpoint, not on this box: the feed
/// providers this deployment depends on (dRPC, merkle.io — ADR-0024) are
/// free tiers being asked for ~7 MB `debug_traceBlockByNumber` results,
/// and a deployment that opened an unbounded number of parallel
/// connections to them would be rate-limited into exactly the wedge the
/// fallback chain exists to prevent. It also bounds peak memory: each
/// in-flight fetch holds one block's raw JSON response and its parsed
/// form. 32 is far above the useful range (the catch-up bottleneck is
/// ~1–2 s per call against a ~4 ms apply, so single-digit depths already
/// saturate the applier) and is a refusal threshold, not a recommendation.
pub const MAX_PREFETCH: usize = 32;

/// How often the follow loop logs a patch-time summary, in blocks — never
/// per block, which at this deployment's ~12 s block time would be a log
/// line every 12 s forever. 300 blocks is roughly one hour at that
/// cadence: coarse enough that `~/server-complete.log` does not fill up
/// over a multi-day run, fine enough to see within-day drift in the one
/// number `docs/numbers.md` §7 says nobody has measured yet — per-block
/// patch time at the complete mainnet set.
const PATCH_STATS_LOG_INTERVAL_BLOCKS: u64 = 300;

pub(crate) fn value_codec() -> ValueCodec {
    ValueCodec {
        key_tag_bits: 32,
        balance_bits: 96,
        checksum_bits: 16,
    }
}

/// Knobs for [`spawn`]. Defaults are the free-tier deployment
/// `docs/deploy.md` describes.
#[derive(Clone, Debug)]
pub struct MainnetConfig {
    /// Address both listeners bind. Default loopback; `0.0.0.0` exposes
    /// them on all interfaces (remote deployment — see `docs/deploy.md`'s
    /// exposure guidance before doing this).
    pub bind: Ipv4Addr,
    /// JSON-RPC listen port (`0` = ephemeral).
    pub rpc_port: u16,
    /// PIR HTTP listen port (`0` = ephemeral).
    pub pir_port: u16,
    /// Feed endpoints, in priority order — each must serve
    /// `debug_traceBlockByNumber` + `prestateTracer`. dRPC's keyless
    /// endpoint does.
    ///
    /// More than one is strongly recommended for a long-running
    /// deployment: public providers refuse *individual* heavy blocks on
    /// plan limits, deterministically, and since the follow loop may
    /// never skip a block it would otherwise wedge there forever
    /// (`RpcFeed::new_multi`). Later entries are consulted only when
    /// earlier ones fail, so a rate-limited endpoint is a fine fallback.
    pub feed_urls: Vec<String>,
    /// Independent reconciliation endpoint (recent-window `eth_getBalance`
    /// is enough). Should be a *different operator* than `feed_url`, so a
    /// lying/buggy feed is actually caught.
    pub confirm_url: String,
    /// Snapshot shards (`address,eth_balance` CSV / CSV.gz), in order.
    pub snapshot: Vec<PathBuf>,
    /// The block the snapshot's balances are exact at (from the `bq`
    /// gate). Required with `snapshot`.
    pub snapshot_block: Option<u64>,
    /// Nonzero-account count (from the `bq` gate) — sizes the geometry.
    /// Omitted ⇒ a counting pre-pass over the shards.
    pub snapshot_accounts: Option<u64>,
    /// State file: loaded at startup if it exists; written after a
    /// snapshot bootstrap, every [`Self::save_interval_secs`] while
    /// following (ADR-0025), and on Ctrl-C.
    pub state: Option<PathBuf>,
    /// Seconds between periodic state saves (`--save-interval`), measured
    /// from the previous save's completion; `0` disables the periodic
    /// trigger (bootstrap and Ctrl-C saves still happen). Only meaningful
    /// with [`Self::state`]. See ADR-0025 for why the save runs inside
    /// the follow loop rather than on its own timer task.
    ///
    /// The *default* (when no explicit `--save-interval` is given) is
    /// coupled to [`Self::journal_restore`] (ADR-0037): **21600** (6 h)
    /// when restore is on, since the journal then bounds how much a
    /// crash costs to replay and the full save's only remaining job is
    /// capping journal length; **1800** (30 min, ADR-0025's original
    /// value) when restore is off, since the full save is then the only
    /// thing bounding replay. An explicit `--save-interval` always wins
    /// over either default — see [`Self::save_interval_explicit`].
    pub save_interval_secs: u64,
    /// Whether [`Self::save_interval_secs`] came from an explicit
    /// `--save-interval` on the command line, as opposed to being
    /// defaulted from [`Self::journal_restore`] (ADR-0037). Purely
    /// informational — lets the startup summary (`main.rs`) print
    /// "you asked for this" versus "this followed from your
    /// `--journal-restore` setting" — and has no effect on behavior.
    pub save_interval_explicit: bool,
    /// `--journal-restore` / `--no-journal-restore` (default **on**,
    /// ADR-0037 — flips ADR-0026's original opt-in-behind-a-soak default
    /// now that the soak evidence has held up): when a `--state` file and
    /// its `.journal` sidecar both exist and the journal's header matches
    /// the file's digest, replay the journal onto the loaded state before
    /// serving starts, resuming above the base file's own height instead
    /// of at it. `--journal-restore` itself is kept as an accepted bare
    /// flag — a no-op now that it is the default — for scripts that
    /// already pass it and for operators who want to say so explicitly;
    /// `--no-journal-restore` is the new off switch. Off, the journal is
    /// only *scanned* (report-only — `docs/adr/README.md` ADR-0026)
    /// rather than replayed.
    pub journal_restore: bool,
    /// Bootstrap empty at the current finalized block (see module docs).
    pub partial: bool,
    /// Geometry capacity for `--partial` (accounts). ~600 distinct
    /// touched accounts/block ⇒ the default covers multiple days.
    pub partial_capacity: u64,
    /// Opt-in proxy for non-private methods (ADR-0012).
    pub proxy_upstream: Option<String>,
    /// `--allow-host` / `--allow-origin` for the JSON-RPC port (ADR-0067).
    pub rpc_guard: crate::rpc::RpcGuard,
    /// `--prefetch <k>` (ADR-0047): how many block updates the follow
    /// loop may fetch **concurrently** while it applies them in strictly
    /// increasing block order. `1` (the default) reproduces the
    /// pre-ADR-0047 **call sequence and retry semantics** — one fetch
    /// issued and awaited per applied block, retried the same way on
    /// failure. One observable does change, at every depth, and it is a
    /// containment rather than a regression: the fetch runs in a spawned
    /// task, so a panic inside it is caught and retried every
    /// `RETRY_INTERVAL` with a loud log line, where before it unwound out
    /// of the follow loop and stopped it. Capped at [`MAX_PREFETCH`].
    ///
    /// This only ever buys catch-up speed: a replay is bottlenecked on
    /// the feed (~1–2 s per `debug_traceBlockByNumber`) against a ~4 ms
    /// apply, so overlapping the fetches is the whole difference between
    /// a 13-hour and a ~2-hour replay of 52,000 blocks. While *caught
    /// up*, `finalized` is at most a block or two ahead, so the lookahead
    /// naturally degenerates to 0–1 and this changes nothing.
    pub prefetch: usize,
    /// Reconcile on average once per N applied blocks: each block
    /// independently runs a checkpoint with probability `1/N` (ADR-0059).
    /// `1` = every block; `0` disables (not recommended).
    pub reconcile_every: u64,
    /// Addresses drawn uniformly from the touched set per checkpoint (plus
    /// one withdrawal recipient in complete mode).
    pub reconcile_samples: usize,
    /// Delta-ring retention, blocks.
    pub ring_capacity: usize,
    /// Override the LWE dimension (tests only — `None` means the real
    /// `SimpleConfig::default()`, `lwe_dim` 1275 / sigma 6.4).
    pub lwe_dim: Option<u32>,
    /// Serve the browser front end (ADR-0019) from this directory, on the
    /// PIR port's own origin. `None` leaves the deployment headless — the
    /// PIR transport and `cast`/MetaMask still work exactly as before.
    pub web_dir: Option<PathBuf>,
    /// `--hard-refresh <file>` (ADR-0040): a newline-delimited address
    /// list to quorum-verify against [`Self::refresh_urls`] and correct in
    /// the store wherever every configured provider agrees on a value
    /// that differs from what is currently stored. `None` (the default)
    /// disables the feature entirely — no file is read, no background
    /// task runs. See `crate::hard_refresh` for the whole mechanism.
    pub hard_refresh: Option<PathBuf>,
    /// Independent balance-reference providers `--hard-refresh` and the
    /// post-bootstrap snapshot audit (`Self::snapshot_audit_samples`)
    /// both quorum-check against (ADR-0040) — **every** configured URL
    /// must agree for a value to be trusted; disagreement or a fetch
    /// error is always "skip", never "guess". At least 2 *distinct* URLs
    /// are required whenever either feature actually runs
    /// ([`hard_refresh::validate_refresh_urls`]); the built-in default
    /// pair is two different operators from the ones this deployment
    /// already uses for the feed and for `reconcile`.
    pub refresh_urls: Vec<String>,
    /// `--snapshot-rewind <N>` (ADR-0040): when bootstrapping from
    /// `--snapshot`, treat the snapshot as exact at `snapshot_block - N`
    /// instead of exactly at `snapshot_block`, so the ordinary catch-up
    /// replay re-derives every account the extra `N` blocks touch from
    /// the chain's own absolute post-state — the measured mitigation for
    /// `docs/deploy.md` §2.1's "the snapshot is not exact at its own
    /// boundary" finding. Default **2000**; `0` disables. See
    /// `crate::snapshot_rewind` for what this does and, just as
    /// importantly, does not fix.
    pub snapshot_rewind: u64,
    /// `--snapshot-audit-samples <N>` (ADR-0040): during snapshot ingest,
    /// reservoir-sample this many `(address, ingested-balance)` pairs
    /// (streaming, one pass, never a second read of the shards) and, once
    /// PIR setup finishes, verify each against [`Self::refresh_urls`]'
    /// quorum at `--snapshot-block` — the mechanism that stops the
    /// boundary-error finding from silently reappearing in a *future*
    /// export undetected. Default **512**; `0` disables. Only meaningful
    /// with `--snapshot` (a `--state`/`--partial` bootstrap does not
    /// ingest anything to sample from). See `crate::snapshot_audit`.
    pub snapshot_audit_samples: usize,
    /// `--block-metrics-csv <path>` (a measurement-campaign aid, off by
    /// default): append one row per successfully applied block to this
    /// CSV file — see `crate::block_metrics_csv` for the exact columns.
    /// `None` runs the follow loop exactly as before, with no extra I/O
    /// or bookkeeping.
    pub block_metrics_csv: Option<PathBuf>,
    /// `--answer-timing-header` (off by default): when set, `POST
    /// /answer` carries the `x-risepir-answer-compute-ns`/
    /// `x-risepir-answer-handler-ns` response headers — see
    /// `risepir_http::node`'s `answer` handler for exactly what each
    /// carries and ADR-0039's timing-side-channel analysis for why both
    /// are safe to expose. Off leaves every response byte-identical to
    /// before this flag existed.
    pub answer_timing_header: bool,
    /// The state-authentication key (`--state-key-file`, ADR-0069): when set,
    /// the state file, journal and quarantine sidecar are authenticated by
    /// HMAC-SHA256 and a file that is not is refused at startup. `None` keeps
    /// the unkeyed behaviour exactly.
    pub state_key: Option<StateKey>,
}

impl Default for MainnetConfig {
    fn default() -> Self {
        Self {
            bind: Ipv4Addr::LOCALHOST,
            rpc_port: 8545,
            pir_port: 8645,
            // Ordered: dRPC serves nearly every block in ~1 s but refuses
            // occasional heavy ones on its free plan; merkle.io serves
            // those (it rate-limits under sustained load, which does not
            // matter for the ~1-in-600 blocks it is actually asked for).
            feed_urls: vec![
                "https://eth.drpc.org".to_string(),
                "https://eth.merkle.io".to_string(),
            ],
            confirm_url: "https://ethereum-rpc.publicnode.com".to_string(),
            snapshot: Vec::new(),
            snapshot_block: None,
            snapshot_accounts: None,
            state: None,
            // 6 h: with journal_restore on by default (ADR-0037), the
            // journal — not the full save — bounds replay after an
            // ungraceful kill, so the full save only needs to cap journal
            // length and its own write volume. `main.rs`'s parser
            // re-derives this pairing after every flag is read (so it
            // resolves correctly whichever order `--save-interval` and
            // `--journal-restore`/`--no-journal-restore` appear in); this
            // literal only matters to a caller that builds a
            // `MainnetConfig` directly, bypassing the CLI parser.
            save_interval_secs: 21_600,
            save_interval_explicit: false,
            journal_restore: true,
            partial: false,
            partial_capacity: 4_000_000,
            proxy_upstream: None,
            rpc_guard: crate::rpc::RpcGuard::default(),
            // 1 = the pre-ADR-0047 loop's call sequence and retry
            // semantics (see `MainnetConfig::prefetch`). Prefetching is
            // opt-in: it is a catch-up accelerator, and the default
            // deployment posture is "following the head", where it does
            // nothing. An operator facing a long replay asks for it.
            prefetch: 1,
            // ADR-0059: a mean interval, not a fixed one. 8 / 2 (+1
            // withdrawal recipient in complete mode) costs ~0.375-0.5
            // reference requests per block, against ~0.27-0.33 before.
            reconcile_every: 8,
            reconcile_samples: 2,
            ring_capacity: 600,
            lwe_dim: None,
            web_dir: None,
            hard_refresh: None,
            // Two different operators from the feed (dRPC/merkle) and the
            // reconcile check (publicnode) — genuine independence, not
            // just a distinct URL string (ADR-0040).
            refresh_urls: vec![
                "https://gateway.tenderly.co/public/mainnet".to_string(),
                "https://eth-mainnet.public.blastapi.io".to_string(),
            ],
            snapshot_rewind: 2_000,
            snapshot_audit_samples: 512,
            block_metrics_csv: None,
            answer_timing_header: false,
            state_key: None,
        }
    }
}

/// What [`spawn`] hands back to `main` (and to tests).
pub struct MainnetHandle {
    /// Bound JSON-RPC address.
    pub rpc_addr: SocketAddr,
    /// Bound PIR HTTP address.
    pub pir_addr: SocketAddr,
    /// Whether this deployment serves a complete nonzero set
    /// (`NotFound ⇒ 0x0`) or a partial one (`NotFound ⇒ error`).
    pub complete: bool,
    /// The block the server was serving when `spawn` returned.
    pub head_at_start: u64,
    /// Shared node state — `main` uses it for the Ctrl-C state save.
    pub node: Arc<NodeState>,
    /// The state saver, when `--state` was given — `main`'s Ctrl-C path
    /// saves through it so the shutdown save serializes with any
    /// in-flight autosave (two concurrent writers to `<path>.tmp` would
    /// interleave into garbage and rename it over the good file).
    pub saver: Option<Arc<StateSaver>>,
    /// Whether the browser front end is being served (ADR-0019).
    pub web_served: bool,
}

/// Fatal deployment-configuration error: print and exit. Everything this
/// wraps happens before serving starts, so exiting is the honest move —
/// there is no traffic to keep alive.
fn die(msg: impl std::fmt::Display) -> ! {
    logln!("risepir-rpc mainnet: fatal: {msg}");
    std::process::exit(1);
}

/// One-line, printed-once-per-startup summary of what the journal has
/// actually bought since the base save (ADR-0037): its own size on disk
/// against the base state file's, so the write-amplification saving this
/// whole change trades on is measurable directly from the log rather than
/// merely asserted in a doc. Called from both the `--journal-restore`
/// ON and OFF bootstrap arms, whenever a base-matching journal was found
/// at all (neither arm calls this for "no usable journal"). Never a
/// per-block log — this fires exactly once, at startup.
///
/// Silently does nothing if either file's size cannot be `stat`ed: by the
/// time either caller reaches this point, both files are already known to
/// exist and have already been read/parsed successfully, so a `stat`
/// failure here would be an extraordinary race (e.g. deleted out from
/// under the process between then and now) — not worth a fatal error over
/// a diagnostic log line.
fn report_journal_savings(state_path: &Path, journal_path: &Path, record_count: u64) {
    let (Ok(state_meta), Ok(journal_meta)) = (
        std::fs::metadata(state_path),
        std::fs::metadata(journal_path),
    ) else {
        return;
    };
    logln!(
        "risepir-rpc mainnet: journal: {record_count} record(s), {} bytes since the base save (base \
         state file is {} bytes) — restoring costs the replay, not the rewrite",
        journal_meta.len(),
        state_meta.len(),
    );
}

/// What a fresh `--snapshot` bootstrap needs later, once `node` exists, to
/// run the post-bootstrap snapshot audit (ADR-0040, `crate::snapshot_audit`)
/// as a background task. `None` from every other bootstrap arm (a
/// `--state`/`--partial` bootstrap does not ingest anything to sample
/// from) and `None` from the snapshot arm too when
/// `--snapshot-audit-samples 0` disabled it or the reservoir happened to
/// sample nothing.
struct PendingAudit {
    /// Up to `--snapshot-audit-samples` `(address, ingested-balance)`
    /// pairs, reservoir-sampled during ingest.
    sample: Vec<([u8; 20], risepir_proto::Balance)>,
    /// The snapshot's own declared exact-at block (`--snapshot-block`) —
    /// the height the audit verifies against, which is deliberately *not*
    /// the same as the server's actual genesis when `--snapshot-rewind`
    /// moved that earlier (the audit is checking the snapshot's own
    /// claim, not whatever replay window the server additionally re-runs).
    snapshot_block: u64,
    /// Total nonzero rows the snapshot ingested — the population size the
    /// audit's measured rate is extrapolated over in the report line.
    total_ingested: u64,
    /// The reservoir sampler's seed (logged at sampling time; carried
    /// through so the persisted sidecar records it too).
    seed: u64,
}

/// What the bootstrap arm ("state file > snapshot > partial") produces,
/// beyond the server itself — the extra plumbing state-save/journal
/// wiring needs (ADR-0025 / ADR-0026).
struct Bootstrap {
    /// The reassembled or freshly built server.
    server: state::Server,
    /// Whether it serves the complete nonzero-balance set.
    complete: bool,
    /// Height actually persisted at `cfg.state`'s path right now, if any
    /// — seeds [`StateSaver`]'s skip-if-unchanged check (ADR-0025).
    /// Distinct from the in-memory server's own height whenever
    /// `--journal-restore` replayed the file forward without yet
    /// re-saving it: the file on disk still holds the *base* height.
    on_disk_height: Option<u64>,
    /// The journal appender to hand [`StateSaver::new`], if one is
    /// already safe to resume this run (ADR-0026) — an adopted restart,
    /// or a fresh one created right after a snapshot bootstrap's first
    /// save. `None` is entirely normal (e.g. partial bootstrap, or a
    /// restart with `--journal-restore` off and the journal ahead of the
    /// base) — the next successful save's rotation starts one.
    initial_journal: Option<JournalWriter>,
    /// Deltas a `--journal-restore` replay produced, to seed the fresh
    /// [`NodeState`]'s delta index with ([`NodeState::seed_history`]) —
    /// empty whenever nothing was replayed.
    tail_deltas: Vec<BlockDelta>,
    /// What the post-bootstrap snapshot audit needs to run, if this was a
    /// fresh `--snapshot` bootstrap with sampling enabled — see
    /// [`PendingAudit`].
    pending_audit: Option<PendingAudit>,
    /// The quarantine set to install on `server` before it serves
    /// (ADR-0056): the sidecar for a state-file restart, what the verified
    /// ingest quarantined for a snapshot bootstrap, `None` for a partial
    /// bootstrap (nothing to carry).
    quarantine: Option<Quarantine>,
}

/// Build and spawn the whole mainnet stack. Returns once the PIR
/// transport, JSON-RPC front end, and follow loop are all running.
pub async fn spawn(cfg: MainnetConfig) -> MainnetHandle {
    let codec = value_codec();
    let backend_config = match cfg.lwe_dim {
        Some(d) => SimpleConfig::with_lwe_dim(d),
        None => SimpleConfig::default(),
    };

    // The feed connects first: a mainnet deployment that cannot reach its
    // feed is dead on arrival, and the chain-id check must reject a
    // wrong-network endpoint before any state is touched (chain id 1).
    let feed = match RpcFeed::new_multi(cfg.feed_urls.clone(), 1).await {
        Ok(f) => f,
        Err(e) => die(format!("feed {}: {e}", cfg.feed_urls.join(", "))),
    };
    logln!(
        "risepir-rpc mainnet: feed endpoints (in order): {}",
        feed.urls().join(" -> ")
    );

    // Claim the --state path for this process's lifetime before anything
    // reads or writes it: refuses a `.journal`-suffixed path (whose
    // sidecar would collide with the state file itself) and holds an
    // advisory lock so a double-started server fails fast here instead
    // of two writers interleaving into the same `<path>.tmp` and
    // destroying the good multi-GB file — 36 GB at the live `(arity 3,
    // bucket_size 4)` deployment today, ≈24 GB once re-bootstrapped to the
    // deployed `(arity 2, bucket_size 4)` geometry (ADR-0034)
    // (`state::acquire_state_path`).
    let _state_lock = cfg.state.as_ref().map(|path| {
        state::acquire_state_path(path)
            .unwrap_or_else(|e| die(format!("--state {}: {e}", path.display())))
    });

    // ADR-0054: a previous run's integrity halt is persisted beside the
    // state file as `<state>.halted`. Start on top of that state file and
    // this process would resume following a store that may be wrong — so
    // refuse (exit 78, which the systemd unit does not restart on). Checked
    // *after* the lock above, so two racing starts cannot both clear it, and
    // before anything reads the state file.
    if let Some(path) = &cfg.state {
        crate::halt::enforce_at_startup(path);
        // Same rule for the quarantine sidecar (ADR-0056): no state file
        // beside it means a re-bootstrap, which recomputes the set.
        crate::quarantine::clear_stale(path);
    }

    // `--hard-refresh` (ADR-0040) is validated here, before any bootstrap
    // work — a `--snapshot` bootstrap can cost 16+ minutes, and a
    // misconfigured `--refresh-url` is a configuration mistake that should
    // fail in milliseconds, not after paying for an entire ingest + PIR
    // setup first (`crate::snapshot_audit`'s own analogous check, inside
    // the snapshot-ingest arm below, cannot be hoisted here — it needs to
    // know whether this run is actually ingesting a snapshot at all, which
    // is only decided inside that arm).
    if cfg.hard_refresh.is_some() {
        if let Err(e) = hard_refresh::validate_refresh_urls(&cfg.refresh_urls) {
            logln!("risepir-rpc mainnet: fatal: --hard-refresh requires valid --refresh-url config: {e}");
            std::process::exit(2);
        }
    }

    // ── Bootstrap: state file > snapshot > partial ─────────────────────
    let bootstrap: Bootstrap = if let Some(path) = cfg.state.as_ref().filter(|p| p.exists()) {
        if !cfg.snapshot.is_empty() {
            logln!(
                "risepir-rpc mainnet: note: state file {} exists; --snapshot is ignored \
                 (delete the state file to re-bootstrap from the snapshot)",
                path.display()
            );
        }
        let journal_path = journal::journal_path_for(path);

        // The quarantine sidecar (ADR-0056), loaded *before* the multi-GB
        // state load so a malformed one fails in milliseconds. A file that
        // cannot be trusted is never silently dropped: that would serve a
        // quarantined key as an ordinary account.
        let quarantine_path = crate::quarantine::path_for(path);
        let restored_quarantine = crate::quarantine::load(&quarantine_path, cfg.state_key.as_ref()).unwrap_or_else(|e| {
            die(format!(
                "refusing to start: {e}. The quarantine sidecar lists keys this deployment must not \
                 answer for; do not delete it to get past this unless you intend to re-bootstrap \
                 (delete the state file too)"
            ))
        });
        if !restored_quarantine.is_empty() {
            critical(&format!(
                "{} quarantined key(s) restored from {} — GET /quarantine serves them and clients \
                 refuse to answer for them",
                restored_quarantine.len(),
                quarantine_path.display()
            ));
        }

        if cfg.journal_restore {
            // ── --journal-restore ON (default since ADR-0037): replay
            // onto raw parts before the store is built, so the fresh
            // server starts at the journal's height instead of the base
            // file's own. ──
            logln!(
                "risepir-rpc mainnet: loading state (--journal-restore) from {} ...",
                path.display()
            );
            let started = std::time::Instant::now();
            let restored = state::load_with_journal_restore(
                path,
                backend_config.clone(),
                &codec,
                cfg.ring_capacity,
                cfg.state_key.as_ref(),
            )
            .unwrap_or_else(|e| {
                die(format!(
                    "loading {} with journal restore: {e}",
                    path.display()
                ))
            });
            let state::RestoredState {
                loaded:
                    state::LoadedState {
                        server, complete, ..
                    },
                replayed,
                base_block,
                tail_deltas,
                adopt_at,
                scan_stop,
                replay_elapsed,
            } = restored;
            let plaintext_bits = server.params().plaintext_bits;

            logln!(
                "risepir-rpc mainnet: state loaded in {:.1}s — block {}, {} accounts, {}",
                started.elapsed().as_secs_f64(),
                server.block(),
                server.num_items(),
                if complete {
                    "complete set"
                } else {
                    "PARTIAL set"
                },
            );
            if let Some(ScanStop::Invalid { offset, reason }) = &scan_stop {
                logln!(
                    "risepir-rpc mainnet: WARNING: journal replay stopped at byte {offset} ({reason}) — \
                     the follow loop will fetch the remainder over the network"
                );
            }
            if replayed > 0 {
                // `replay_elapsed` (ADR-0037), not `started.elapsed()`:
                // the latter also includes the base file's own read,
                // which at the complete mainnet set is the dominant cost
                // and one this feature does not shrink — conflating the
                // two would inflate what "replay" appears to cost.
                logln!(
                    "risepir-rpc mainnet: journal replayed: {replayed} block(s) in {:.3}s — resuming at block {} (base was {base_block})",
                    replay_elapsed.as_secs_f64(),
                    server.block(),
                );
            } else if adopt_at.is_some() {
                logln!(
                    "risepir-rpc mainnet: journal matched the base but had nothing new to replay"
                );
            } else {
                logln!("risepir-rpc mainnet: no usable journal found; serving from the base state file alone");
            }

            let initial_journal = adopt_at.and_then(|(end_offset, end_height)| {
                match JournalWriter::adopt(
                    &journal_path,
                    plaintext_bits,
                    end_offset,
                    end_height,
                    cfg.state_key.as_ref(),
                ) {
                    Ok(w) => Some(w),
                    Err(e) => {
                        logln!("risepir-rpc mainnet: WARNING: could not adopt the journal for continued appending: {e}");
                        None
                    }
                }
            });
            // Measurable, not asserted (ADR-0037): one line, only when a
            // base-matching journal actually existed to measure.
            if adopt_at.is_some() {
                report_journal_savings(path, &journal_path, replayed);
            }

            Bootstrap {
                server,
                complete,
                on_disk_height: Some(base_block),
                initial_journal,
                tail_deltas,
                pending_audit: None,
                quarantine: Some(restored_quarantine),
            }
        } else {
            // ── --journal-restore OFF (--no-journal-restore; ADR-0037
            // flipped the default to ON): load the base exactly as
            // before, but scan the journal read-only and report what it
            // would have done — the original ADR-0026 soak signal, still
            // available for an operator who wants to opt back out. ──
            logln!(
                "risepir-rpc mainnet: loading state from {} ...",
                path.display()
            );
            let started = std::time::Instant::now();
            let state::LoadedState {
                server,
                complete,
                digest,
            } = state::load(path, backend_config.clone(), &codec, cfg.state_key.as_ref())
                .unwrap_or_else(|e| die(format!("loading {}: {e}", path.display())));
            logln!(
                "risepir-rpc mainnet: state loaded in {:.1}s — block {}, {} accounts, {}",
                started.elapsed().as_secs_f64(),
                server.block(),
                server.num_items(),
                if complete {
                    "complete set"
                } else {
                    "PARTIAL set"
                },
            );

            let plaintext_bits = server.params().plaintext_bits;
            let arity = server.params().arity() as u32;
            let b = server.block();
            // Every loadable state file carries a digest now — the
            // digest-less case was `RPST1`, which stopped loading at the
            // `xxh3_128` switch — so the old "journal present but this base
            // has no digest to bind it to" arm is gone rather than left
            // unreachable. It could not fire, and if it somehow did its
            // advice ("ignoring it until the next save upgrades the state
            // file") would now be wrong: an RPST1 file never gets a next
            // save, because it is refused at load.
            let initial_journal = match journal::scan_report_only(
                &journal_path,
                digest,
                plaintext_bits,
                arity,
                cfg.state_key.as_ref(),
            ) {
                Ok(Some(report)) => {
                    // This whole branch only runs with journal-restore
                    // OFF, which since ADR-0037 means the operator
                    // passed --no-journal-restore explicitly (it is no
                    // longer reachable by omission) — so the remedy is
                    // "drop that flag", not "pass --journal-restore"
                    // (a no-op now that it is the default).
                    match &report.stop {
                        ScanStop::Eof => logln!(
                            "risepir-rpc mainnet: journal intact: {} records to block {} (drop \
                             --no-journal-restore to use it)",
                            report.count, report.end_height
                        ),
                        ScanStop::Invalid { offset, reason } => logln!(
                            "risepir-rpc mainnet: journal corrupt at byte {offset} ({reason}); usable prefix: \
                             {} records to block {} (drop --no-journal-restore to use it)",
                            report.count, report.end_height
                        ),
                    }
                    // Measurable, not asserted (ADR-0037): one line,
                    // regardless of whether this journal is ahead of
                    // or matches the loaded base — either way its
                    // on-disk size against the base file's is real,
                    // reportable evidence.
                    report_journal_savings(path, &journal_path, report.count);
                    // Adopt ONLY if the journal exactly matches this
                    // base and ends at height B — i.e. it was never
                    // ahead. Ahead means appending now would gap
                    // (the next real append is B+1, which the
                    // journal already has a record for); leave that
                    // file untouched (it is someone's recovery data)
                    // and let the next save's rotation start fresh.
                    if report.end_height == b {
                        match JournalWriter::adopt(
                            &journal_path,
                            plaintext_bits,
                            report.end_offset,
                            report.end_height,
                            cfg.state_key.as_ref(),
                        ) {
                            Ok(w) => Some(w),
                            Err(e) => {
                                logln!(
                                    "risepir-rpc mainnet: WARNING: could not adopt journal: {e}"
                                );
                                None
                            }
                        }
                    } else {
                        logln!(
                            "risepir-rpc mainnet: journal is ahead of the loaded base (block {b}) — leaving it \
                             untouched; journaling starts fresh at the next save"
                        );
                        None
                    }
                }
                Ok(None) => {
                    // Absent is the normal quiet case; present-but-
                    // unusable (corrupt header, or bound to a
                    // different save — e.g. a crash landed between a
                    // base save and its journal rotation) deserves a
                    // line: silently ignoring a file the operator may
                    // be counting on is how soak evidence gets lost.
                    if journal_path.exists() {
                        logln!(
                            "risepir-rpc mainnet: journal present but unusable for this base (corrupt \
                             header, or bound to a different save) — ignoring it; the next save starts \
                             a fresh one"
                        );
                    }
                    None
                }
                Err(e) => {
                    logln!(
                        "risepir-rpc mainnet: WARNING: could not scan journal {}: {e}",
                        journal_path.display()
                    );
                    None
                }
            };

            Bootstrap {
                server,
                complete,
                on_disk_height: Some(b),
                initial_journal,
                tail_deltas: Vec::new(),
                pending_audit: None,
                quarantine: Some(restored_quarantine),
            }
        }
    } else if !cfg.snapshot.is_empty() {
        let snapshot_block = cfg.snapshot_block.unwrap_or_else(|| {
            die("--snapshot requires --snapshot-block (the block the snapshot is exact at)")
        });

        // The post-bootstrap snapshot audit (ADR-0040) needs at least 2
        // distinct reference providers whenever it will actually sample
        // anything — checked up front, before spending any time on ingest,
        // the same posture `die()` already takes for every other
        // deployment-configuration mistake caught before serving starts.
        if cfg.snapshot_audit_samples > 0 {
            if let Err(e) = hard_refresh::validate_refresh_urls(&cfg.refresh_urls) {
                logln!("risepir-rpc mainnet: fatal: --snapshot-audit-samples requires valid --refresh-url config: {e}");
                std::process::exit(2);
            }
        }

        // --snapshot-rewind (ADR-0040): the genesis the server actually
        // starts at may be earlier than the snapshot's own declared exact
        // block — see `crate::snapshot_rewind`'s docs for what this
        // narrows and, just as importantly, what it does not fix.
        let effective_genesis =
            snapshot_rewind::rewound_genesis(snapshot_block, cfg.snapshot_rewind)
                .unwrap_or_else(|e| die(e));
        if cfg.snapshot_rewind > 0 {
            logln!(
                "risepir-rpc mainnet: --snapshot-rewind {}: treating the snapshot as exact at block {} \
                 instead of the declared {snapshot_block} — the catch-up replay will re-derive every \
                 account the extra {} block(s) touch from the chain's own absolute post-state before \
                 reaching the declared block (~{} extra second(s) of replay at ~1 s/block). This narrows \
                 the boundary error (docs/adr/README.md ADR-0040) but does not close it, and it does not \
                 fix relative withdrawal credits inside the window — --hard-refresh is the remedy for those.",
                cfg.snapshot_rewind, effective_genesis, cfg.snapshot_rewind, cfg.snapshot_rewind,
            );
        }

        let accounts = match cfg.snapshot_accounts {
            Some(n) => n,
            None => {
                logln!("risepir-rpc mainnet: counting snapshot rows (pass --snapshot-accounts to skip) ...");
                match snapshot::count_rows(&cfg.snapshot) {
                    Ok(n) => n,
                    Err(e) => die(e),
                }
            }
        };
        let geom = Geometry::for_accounts(
            accounts.max(1_000),
            ARITY,
            BUCKET_SIZE,
            FINGERPRINT_BITS,
            &codec,
            Backend::Simple,
        )
        .unwrap_or_else(|e| die(format!("geometry for {accounts} accounts: {e}")));
        let sizes = geom.sizes(Backend::Simple, accounts);
        logln!(
            "risepir-rpc mainnet: geometry for {accounts} accounts: {} buckets, server DB {:.2} GB, load {:.3}",
            geom.num_buckets,
            sizes.server_db as f64 / 1e9,
            sizes.load_factor,
        );
        let mut store = Segmented2aryCuckooKVStore::new(
            geom.num_buckets,
            geom.bucket_size,
            geom.fingerprint_bits,
            geom.value_bits,
            geom.plaintext_bits,
        )
        .unwrap_or_else(|e| die(format!("store construction: {e:?}")));

        // Post-bootstrap snapshot audit (ADR-0040): a streaming reservoir
        // over the very rows being ingested, so sampling costs one pass,
        // never a second read of a ~200M-row export. Seeded so the
        // sample is reproducible after the fact from the logged seed;
        // `capacity == 0` (`--snapshot-audit-samples 0`) makes every
        // `observe` call a permanent no-op.
        let audit_seed = snapshot_audit::random_seed();
        let mut reservoir = ReservoirSampler::new(cfg.snapshot_audit_samples, audit_seed);
        if cfg.snapshot_audit_samples > 0 {
            logln!(
                "risepir-rpc mainnet: snapshot audit: reservoir-sampling up to {} address(es) during ingest \
                 (seed={audit_seed})",
                cfg.snapshot_audit_samples
            );
        }

        logln!(
            "risepir-rpc mainnet: ingesting snapshot ({} shard(s)) ...",
            cfg.snapshot.len()
        );
        let started = std::time::Instant::now();
        let mut ingested = 0u64;
        // Rows the store cannot place (a grind-forced `TableFull`) or tell
        // apart from an earlier row (an identity alias) are quarantined, not
        // fatal (ADR-0056): an attacker must not be able to block a
        // re-bootstrap. Bounded by the cap — past it the ingest does stop.
        let mut ingest_quarantine = Quarantine::new();
        let stats = snapshot::ingest(&cfg.snapshot, |addr20, key, balance| {
            let outcome = ingest_insert(&mut store, &codec, &key, balance, &mut ingest_quarantine)
                .map_err(|e| e.to_string())?;
            if outcome == IngestOutcome::Quarantined {
                critical(&format!(
                    "snapshot ingest quarantined 0x{} (cannot be placed or told apart from an \
                     earlier row): clients will refuse to answer for it ({} quarantined so far)",
                    hex20(&addr20),
                    ingest_quarantine.len()
                ));
                return Ok(());
            }
            reservoir.observe(addr20, balance);
            ingested += 1;
            if ingested.is_multiple_of(5_000_000) {
                logln!(
                    "risepir-rpc mainnet:   {ingested} accounts in {:.0}s ...",
                    started.elapsed().as_secs_f64()
                );
            }
            Ok(())
        })
        .unwrap_or_else(|e| die(e));
        logln!(
            "risepir-rpc mainnet: snapshot ingested in {:.0}s — {} rows, {} nonzero, {} zero skipped, max balance {} wei",
            started.elapsed().as_secs_f64(),
            stats.rows,
            stats.nonzero,
            stats.zero_skipped,
            stats.max_balance,
        );

        logln!("risepir-rpc mainnet: running PIR setup (one-time preprocessing) ...");
        let started = std::time::Instant::now();
        // effective_genesis, not snapshot_block: with --snapshot-rewind
        // active the server's *actual* starting height is earlier than
        // the snapshot's declared block, and every log line / persisted
        // height below must reflect what the server truly holds, not the
        // nominal declaration (the audit, further down, is the one place
        // that deliberately keeps using the nominal `snapshot_block`).
        let mut server =
            RisePirServer::new(store, backend_config.clone(), codec, effective_genesis);
        server.set_quarantine(ingest_quarantine);
        logln!(
            "risepir-rpc mainnet: setup done in {:.1}s at block {}",
            started.elapsed().as_secs_f64(),
            server.block(),
        );

        let mut on_disk_height = None;
        let mut initial_journal = None;
        if let Some(path) = &cfg.state {
            logln!(
                "risepir-rpc mainnet: saving state to {} ...",
                path.display()
            );
            let started = std::time::Instant::now();
            // The quarantine sidecar goes down *before* the base file, so a
            // base never exists without its set (`crate::quarantine`).
            let sidecar = if server.quarantine().is_empty() && cfg.state_key.is_none() {
                Ok(())
            } else {
                crate::quarantine::write(
                    &crate::quarantine::path_for(path),
                    server.quarantine(),
                    cfg.state_key.as_ref(),
                )
            };
            let saved = match sidecar {
                Ok(()) => state::save(&server, &codec, true, path, cfg.state_key.as_ref()),
                Err(e) => Err(state::StateError::Io(format!(
                    "writing the quarantine sidecar: {e}"
                ))),
            };
            match saved {
                Ok(state::SaveReport { bytes, digest, .. }) => {
                    logln!(
                        "risepir-rpc mainnet: state saved: block {}, {:.2} GB in {:.1}s",
                        server.block(),
                        bytes as f64 / 1e9,
                        started.elapsed().as_secs_f64(),
                    );
                    on_disk_height = Some(server.block());
                    // The very first journal for this deployment: bound
                    // to the save that just landed, so the follow loop's
                    // next append (server.block() + 1) is contiguous
                    // from the start.
                    let journal_path = journal::journal_path_for(path);
                    match JournalWriter::create(
                        &journal_path,
                        digest,
                        server.block(),
                        server.params().plaintext_bits,
                        cfg.state_key.as_ref(),
                    ) {
                        Ok(w) => initial_journal = Some(w),
                        Err(e) => logln!("risepir-rpc mainnet: WARNING: could not create the initial journal: {e}"),
                    }
                }
                // Non-fatal: the server is correct in memory; only restart
                // speed is lost. Say so and continue.
                Err(e) => logln!(
                    "risepir-rpc mainnet: WARNING: state save failed ({e}); continuing without"
                ),
            }
        }

        // Post-bootstrap snapshot audit (ADR-0040): hand off the
        // reservoir's finished sample (if any) to be verified once `node`
        // exists, later in `spawn`. Verifies against the snapshot's own
        // *declared* block, not `effective_genesis` — the audit is
        // checking whether the export's claim at its own boundary held
        // up, independent of whatever extra replay window the server
        // additionally re-runs.
        let sample = reservoir.into_sample();
        let pending_audit = if sample.is_empty() {
            None
        } else {
            Some(PendingAudit {
                sample,
                snapshot_block,
                total_ingested: stats.nonzero,
                seed: audit_seed,
            })
        };

        Bootstrap {
            server,
            complete: true,
            on_disk_height,
            initial_journal,
            tail_deltas: Vec::new(),
            pending_audit,
            quarantine: None,
        }
    } else if cfg.partial {
        let fin = match feed.finalized().await {
            Ok(f) => f,
            Err(e) => die(format!("fetching finalized block: {e}")),
        };
        let geom = Geometry::for_accounts(
            cfg.partial_capacity,
            ARITY,
            BUCKET_SIZE,
            FINGERPRINT_BITS,
            &codec,
            Backend::Simple,
        )
        .unwrap_or_else(|e| die(format!("geometry: {e}")));
        let store = Segmented2aryCuckooKVStore::new(
            geom.num_buckets,
            geom.bucket_size,
            geom.fingerprint_bits,
            geom.value_bits,
            geom.plaintext_bits,
        )
        .unwrap_or_else(|e| die(format!("store construction: {e:?}")));
        logln!(
            "risepir-rpc mainnet: PARTIAL bootstrap at finalized block {fin} — empty set, capacity {} accounts.",
            cfg.partial_capacity
        );
        logln!(
            "risepir-rpc mainnet: partial mode serves only accounts touched from here on; everything else ERRORS (never 0x0)."
        );
        Bootstrap {
            server: RisePirServer::new(store, backend_config.clone(), codec, fin),
            complete: false,
            on_disk_height: None,
            initial_journal: None,
            tail_deltas: Vec::new(),
            pending_audit: None,
            quarantine: None,
        }
    } else {
        die("need a data source: --snapshot <csv[.gz]> --snapshot-block <N> (complete), or --state <file> (restart), or --partial (demo)");
    };

    let Bootstrap {
        mut server,
        complete,
        on_disk_height,
        initial_journal,
        tail_deltas,
        pending_audit,
        quarantine,
    } = bootstrap;
    if let Some(q) = quarantine {
        server.set_quarantine(q);
    }
    let head_at_start = server.block();
    let plaintext_bits = server.params().plaintext_bits;
    let node = Arc::new(NodeState::new(
        server,
        DeltaRing::new(cfg.ring_capacity),
        complete,
    ));
    if !tail_deltas.is_empty() {
        // Restore-mode only (module docs, `NodeState::seed_history`):
        // these are exactly the deltas just replayed into this same
        // head, so `GET /delta`/`GET /sync` cover them immediately
        // instead of waiting for the follow loop to re-derive that
        // history one live block at a time.
        node.seed_history(tail_deltas).await;
    }

    // ── State autosave (ADR-0025) + delta journal (ADR-0026) ───────────
    // One saver per `--state` path, shared between the follow loop (the
    // periodic trigger) and main's Ctrl-C path (the final save) so the
    // two can never write `<path>.tmp` concurrently; it also owns the
    // current journal appender end to end (rotation on every successful
    // save, appends from the follow loop).
    let saver = cfg.state.as_ref().map(|path| {
        Arc::new(StateSaver::new(
            path.clone(),
            codec,
            complete,
            Duration::from_secs(cfg.save_interval_secs),
            on_disk_height,
            plaintext_bits,
            initial_journal,
            cfg.state_key.clone(),
        ))
    });
    if let Some(path) = &cfg.state {
        // Whatever a state-file-exists restart already reported above
        // (journal intact / corrupt / ahead / nothing to report) stands;
        // this is the one summary line every bootstrap path prints.
        logln!(
            "risepir-rpc mainnet: journal: writing to {} (--journal-restore {})",
            journal::journal_path_for(path).display(),
            if cfg.journal_restore { "ON" } else { "OFF" }
        );
    }

    // Set before anything starts serving, same reasoning as the reconcile
    // line right below (ADR-0039): `GET /metrics`'s
    // `risepir_state_save_configured` must never read as "configured" for
    // a deployment that was never given `--state`, nor "not configured"
    // for one that was but simply has not saved yet.
    node.set_state_saving_configured(cfg.state.is_some());

    // `--answer-timing-header`: same "set once, before any traffic is
    // possible" reasoning as the setters around it.
    node.set_answer_timing_header(cfg.answer_timing_header);

    // ── Hard-refresh (ADR-0040) + snapshot audit (ADR-0040) ─────────────
    // Both run as background tasks, never awaited here: neither may block
    // serving or following (see `crate::hard_refresh`'s and
    // `crate::snapshot_audit`'s module docs for exactly why that is safe
    // — briefly, neither ever touches the PIR server's write lock).

    // A restart that only *loads* a state file (no fresh ingest this run)
    // has nothing new to sample, but the last snapshot audit's finding
    // should not silently vanish from `/healthz` just because the process
    // restarted. Reading this unconditionally on `cfg.state.is_some()` is
    // safe even on a fresh `--snapshot` bootstrap that reuses an old path:
    // if no sidecar exists yet (the ordinary case), this is a no-op, and
    // if a *stale* one from a previous lineage happens to exist, it is
    // overwritten within minutes by the fresh audit spawned below.
    if let Some(path) = &cfg.state {
        if let snapshot_audit::AuditSidecar::Known(record) =
            snapshot_audit::read_sidecar(&snapshot_audit::sidecar_path(path))
        {
            node.set_snapshot_audit_line(snapshot_audit::healthz_value(&record));
        }
    }

    // Always constructed (cheap, and empty by default) so the follow loop
    // has exactly one thing to drain from, whether or not --hard-refresh
    // is configured — see `FollowConfig::corrections`.
    let corrections = Arc::new(CorrectionQueue::new());

    if let Some(path) = &cfg.hard_refresh {
        // --refresh-url was already validated at the very top of `spawn`
        // (before any bootstrap work), so this is wiring, not validation:
        // hard-refresh is not specific to a fresh snapshot ingest — it is
        // equally meaningful against a `--state`-restarted server, which
        // is why this lives here rather than inside any one bootstrap arm.
        logln!(
            "risepir-rpc mainnet: hard-refresh: {} configured; checking will run in the background \
             (never blocks serving or following)",
            path.display()
        );
        tokio::spawn(hard_refresh::run(
            node.clone(),
            corrections.clone(),
            path.clone(),
            cfg.refresh_urls.clone(),
        ));
    }

    if let Some(audit) = pending_audit {
        tokio::spawn(snapshot_audit::verify(
            node.clone(),
            audit.sample,
            audit.snapshot_block,
            cfg.refresh_urls.clone(),
            audit.total_ingested,
            audit.seed,
            cfg.state.clone(),
        ));
    }

    // Set before anything starts serving (see the method's docs): a probe
    // must never observe a transient "not configured" for a deployment
    // that actually does reconcile.
    node.set_reconcile_configured(cfg.reconcile_every > 0);
    // Same reasoning, ADR-0053: `GET /healthz` must never observe a window
    // where a follow deployment looks like one with no follow loop to check.
    node.set_follow_configured(true);
    if cfg.reconcile_every > 0 {
        logln!(
            "risepir-rpc mainnet: reconcile: a checkpoint on average once per {} block(s) (each block \
             independently, unpredictably), {} random sample(s) per checkpoint (+1 withdrawal recipient on a \
             complete set) against {} — GET /healthz reports this check's own health (reconcile_* \
             fields, ADR-0027, ADR-0059)",
            cfg.reconcile_every, cfg.reconcile_samples, cfg.confirm_url
        );
    } else {
        logln!(
            "risepir-rpc mainnet: reconcile: DISABLED (--reconcile-every 0) — no cross-provider integrity \
             check will run; GET /healthz reports reconcile_configured=0"
        );
    }

    // ── PIR HTTP transport ─────────────────────────────────────────────
    // Loaded before binding anything: a missing or unreadable asset is a
    // startup failure, not a 404 the first visitor discovers.
    let web_assets = match &cfg.web_dir {
        Some(dir) => match risepir_http::WebAssets::load(dir) {
            Ok(assets) => Some(assets),
            Err(e) => die(format!("--web {}: {e}", dir.display())),
        },
        None => None,
    };
    let web_served = web_assets.is_some();

    let pir_listener = tokio::net::TcpListener::bind((cfg.bind, cfg.pir_port))
        .await
        .unwrap_or_else(|e| die(format!("bind PIR port {}: {e}", cfg.pir_port)));
    let pir_addr = pir_listener.local_addr().expect("PIR local_addr");
    tokio::spawn({
        let router = NodeState::router_with_web(node.clone(), web_assets);
        async move {
            if let Err(e) = axum::serve(pir_listener, router).await {
                // A dead listener with a live process is a silent outage;
                // die loudly and let the supervisor restart the unit.
                logln!("risepir-rpc mainnet: fatal: PIR listener crashed: {e}");
                std::process::exit(1);
            }
        }
    });

    // ── Follow loop ────────────────────────────────────────────────────
    // `--block-metrics-csv` (off by default): opened here, before the
    // loop starts, so a bad path fails fast at startup rather than after
    // the first block — the same "configuration mistakes fail in
    // milliseconds" reasoning `--hard-refresh`'s validation above uses.
    let block_metrics_csv = cfg.block_metrics_csv.as_ref().map(|path| {
        block_metrics_csv::BlockMetricsCsvWriter::open(path)
            .unwrap_or_else(|e| die(format!("--block-metrics-csv {}: {e}", path.display())))
    });
    // One line, always, naming the depth actually in force — an operator
    // reading a catch-up log must be able to tell whether the flag they
    // passed took effect without inferring it from fetch timings.
    if cfg.prefetch > 1 {
        logln!(
            "risepir-rpc mainnet: block prefetch: up to {} block(s) fetched concurrently, \
             applied strictly in block order, never past finalized (--prefetch, ADR-0047)",
            cfg.prefetch
        );
    } else {
        logln!(
            "risepir-rpc mainnet: block prefetch: off (--prefetch 1) — one block fetched at a time; \
             raise it to speed up a long catch-up replay (ADR-0047)"
        );
    }
    spawn_supervised_follow(
        node.clone(),
        saver.clone(),
        follow_loop(
            feed,
            RpcClient::new(cfg.confirm_url.clone()),
            node.clone(),
            FollowConfig {
                complete,
                reconcile_every: cfg.reconcile_every,
                reconcile_samples: cfg.reconcile_samples,
                start_at: head_at_start,
                saver: saver.clone(),
                corrections: corrections.clone(),
                block_metrics_csv,
                prefetch: cfg.prefetch,
            },
        ),
    );

    // ── JSON-RPC front end (one in-process rewind client, ADR-0010) ───
    // Loopback even when bound to 0.0.0.0 — see demo.rs's identical note.
    let pir_client = PirHttpClient::new(crate::front::local_url(cfg.bind, pir_addr.port()));
    let setup_bundle = pir_client
        .setup()
        .await
        .unwrap_or_else(|e| die(format!("GET /setup from our own PIR transport: {e}")));

    let private_eth = Arc::new(PrivateEth::from_setup(
        pir_client,
        setup_bundle,
        codec,
        complete,
        1,
        cfg.proxy_upstream.clone(),
    ));

    let rpc_listener = tokio::net::TcpListener::bind((cfg.bind, cfg.rpc_port))
        .await
        .unwrap_or_else(|e| die(format!("bind JSON-RPC port {}: {e}", cfg.rpc_port)));
    let rpc_addr = rpc_listener.local_addr().expect("RPC local_addr");
    tokio::spawn({
        let router = crate::rpc::router(private_eth, cfg.rpc_guard.clone());
        async move {
            if let Err(e) = axum::serve(rpc_listener, router).await {
                logln!("risepir-rpc mainnet: fatal: JSON-RPC listener crashed: {e}");
                std::process::exit(1);
            }
        }
    });

    MainnetHandle {
        web_served,
        rpc_addr,
        pir_addr,
        complete,
        head_at_start,
        node,
        saver,
    }
}

struct FollowConfig {
    complete: bool,
    reconcile_every: u64,
    reconcile_samples: usize,
    start_at: u64,
    saver: Option<Arc<StateSaver>>,
    /// Hard-refresh corrections (ADR-0040) waiting to ride a block's
    /// `changes` — always a live queue (possibly permanently empty when
    /// `--hard-refresh` was never set), so the follow loop can drain it
    /// unconditionally rather than branching on an `Option` every block.
    corrections: Arc<CorrectionQueue>,
    /// `--block-metrics-csv`'s open writer, if the flag was given — see
    /// `crate::block_metrics_csv`.
    block_metrics_csv: Option<block_metrics_csv::BlockMetricsCsvWriter>,
    /// Block-fetch lookahead depth (ADR-0047) — see
    /// [`MainnetConfig::prefetch`]. `1` is the pre-ADR-0047 loop's call
    /// sequence and retry semantics.
    prefetch: usize,
}

/// Pure aggregation of [`NodeState::apply_block`]'s measured hint-patch
/// duration — see that method's docs for exactly what it measures (lock-
/// *wait* time is deliberately excluded) — plus the same block's mutation
/// count, over a window of blocks. Free of `RpcFeed`/any network type, so
/// the follow loop's summary-logging arithmetic is unit-testable without a
/// live feed.
#[derive(Clone, Copy, Debug, Default)]
struct PatchStats {
    count: u64,
    total: Duration,
    min: Option<Duration>,
    max: Option<Duration>,
    /// Sum of `K` (mutations/block — `update.changes.len() +
    /// update.credits.len()`, the same "mutations/block" quantity
    /// `crates/xtask/src/bench.rs` sweeps over) across every block folded
    /// in. Carried alongside the duration because patch time is a
    /// function of `K` (`docs/numbers.md` §2) — a mean patch time without
    /// it is uninterpretable.
    total_k: u64,
}

impl PatchStats {
    /// Folds in one block's measured patch duration and mutation count.
    fn record(&mut self, duration: Duration, k: usize) {
        self.count += 1;
        self.total += duration;
        self.min = Some(self.min.map_or(duration, |m| m.min(duration)));
        self.max = Some(self.max.map_or(duration, |m| m.max(duration)));
        self.total_k += k as u64;
    }

    /// Mean patch time, in milliseconds, over every block folded in so far
    /// — `0.0` on an empty window (the follow loop never logs one; kept
    /// total rather than partial regardless, so it stays meaningful on
    /// its own in a test).
    fn mean_ms(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            self.total.as_secs_f64() * 1000.0 / self.count as f64
        }
    }

    /// Mean mutations/block (`K`) over the same window.
    fn mean_k(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            self.total_k as f64 / self.count as f64
        }
    }
}

/// Logs one patch-time summary line, in this crate's `logln!` style —
/// see [`PATCH_STATS_LOG_INTERVAL_BLOCKS`] for the cadence. The caller
/// resets the accumulator immediately after.
fn log_patch_stats(through_block: u64, stats: &PatchStats) {
    logln!(
        "risepir-rpc mainnet: patch stats over last {count} block(s) (through block {through_block}): \
         mean {mean:.4} ms, min {min:.4} ms, max {max:.4} ms, mean K {mean_k:.1} mutations/block",
        count = stats.count,
        mean = stats.mean_ms(),
        min = stats.min.unwrap_or_default().as_secs_f64() * 1000.0,
        max = stats.max.unwrap_or_default().as_secs_f64() * 1000.0,
        mean_k = stats.mean_k(),
    );
}

/// Runs one [`StateSaver::maybe_save`] tick and publishes the outcome into
/// `node` for `GET /metrics` (ADR-0039, `NodeState::record_save_outcome`/
/// `record_save_failure`) — the follow loop is the only thing that ever
/// calls this, so it is also the only thing that can publish it;
/// `NodeState` holds no reference back to the saver (`risepir-http`
/// cannot depend on `risepir-rpc`, the reverse of this crate's own
/// dependency direction).
///
/// Timing wraps the whole `maybe_save` call rather than reaching inside
/// it: for `Saved`, that *is* the save duration (the interesting case, and
/// the only one this method reports a duration for); for
/// `Unchanged`/`NotDue`/`Busy` it is just a lock check, cheap enough that
/// timing it costs nothing and there is no duration to publish for those
/// anyway. A tick that finds the node halted (`SaveOutcome::Halted`,
/// ADR-0054) writes nothing and publishes nothing. It is the saver that
/// enforces that, not the follow loop's exit: the loop stopping does not stop
/// the shutdown save, which would otherwise persist the store that just
/// failed its integrity check. All of `maybe_save`'s own retry/skip/logging
/// semantics are
/// unchanged — this only adds the publish step around it.
async fn record_save_tick(saver: &StateSaver, node: &NodeState) {
    let t0 = std::time::Instant::now();
    let outcome = saver.maybe_save(node).await;
    let elapsed = t0.elapsed();
    match outcome {
        Ok(SaveOutcome::Saved { bytes, .. }) => {
            node.record_save_outcome(unix_now(), elapsed, bytes)
        }
        Ok(
            SaveOutcome::Unchanged { .. }
            | SaveOutcome::NotDue
            | SaveOutcome::Busy
            | SaveOutcome::Halted,
        ) => {}
        Err(_) => node.record_save_failure(),
    }
}

/// The single way the follow loop stops (ADR-0053): logs the `CRITICAL`,
/// records `kind` and `msg` on the node (so `GET /healthz` turns `503` and
/// says why) and clears `follow_alive`. The caller then returns from the
/// loop. `msg` is the specific cause; the consequence ("what state is the
/// store in") is added here, per [`StopKind`], so the five call sites cannot
/// each word it differently — or, as the old messages did for a reconcile
/// mismatch, claim that serving stays at a last *good* block when the block
/// that failed the check is the one already applied.
///
/// For [`StopKind::Integrity`] it also raises the integrity halt on the node
/// (via [`NodeState::record_follow_stop`], ADR-0054: the data routes answer
/// `503` and the saver stops writing) and persists the `<state>.halted`
/// marker through `saver` so a restart refuses to resume on the suspect
/// state. `saver` is `None` for a deployment with no `--state` (nothing to
/// protect on disk) and in tests.
async fn stop_following(node: &NodeState, saver: Option<&StateSaver>, kind: StopKind, msg: &str) {
    let consequence = match kind {
        StopKind::Dead => {
            let head = node.with_server(|s| s.block()).await;
            format!(
                "following has stopped; the store is consistent at block {head} (the failed step \
                 changed nothing) and keeps answering there, increasingly stale, until the process \
                 is restarted"
            )
        }
        StopKind::Integrity => "following has stopped and the state already applied may be wrong; \
             this deployment now answers 503 on every data route, writes no further state, and \
             will refuse to restart on the existing state file — a re-bootstrap is required \
             (delete the state file and restart)"
            .to_string(),
    };
    critical(&format!(
        "follow loop stopped ({}): {msg} — {consequence}; GET /healthz now returns 503",
        kind.as_str()
    ));
    node.record_follow_stop(kind, msg);
    if kind == StopKind::Integrity {
        crate::halt::persist_halt(node, saver.map(StateSaver::halt_marker_path));
    }
}

/// What an `apply_block` error means for the store. [`ServerError`]'s
/// `apply_block` is all-or-nothing (it rolls back every partial effect), so
/// a rejected block leaves the store consistent at its previous head
/// ([`StopKind::Dead`]) — **except** [`ServerError::CorruptStoredValue`],
/// which is the store reporting that a cell it already held fails its own
/// checksum: that state was applied earlier and is wrong
/// ([`StopKind::Integrity`]).
fn classify_apply_error(e: &ServerError) -> StopKind {
    match e {
        ServerError::CorruptStoredValue => StopKind::Integrity,
        // The quarantine is full (ADR-0056): too many keys cannot be placed
        // or identified. The block was rolled back, so the store is
        // consistent; following stops until an operator looks.
        ServerError::QuarantineFull => StopKind::Dead,
        _ => StopKind::Dead,
    }
}

/// Spawns `follow` and a supervisor that watches it (ADR-0053). The follow
/// task's `JoinHandle` used to be dropped, so a panic — or any path that
/// simply returned — ended following with nothing recorded anywhere.
fn spawn_supervised_follow<F>(node: Arc<NodeState>, saver: Option<Arc<StateSaver>>, follow: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let handle = tokio::spawn(follow);
    tokio::spawn(supervise_follow(node, saver, handle));
}

/// Awaits the follow task and records how it ended, if [`stop_following`]
/// has not already. A normal return without a recorded reason is a bug in
/// the loop, reported as [`StopKind::Dead`]; a panic is [`StopKind::Integrity`],
/// because it can land anywhere — mid-apply included — so the store's state
/// is unknown. A cancelled task (runtime shutdown) is not a fault. The
/// process is deliberately **not** exited: staying up keeps `GET /healthz`
/// and `GET /metrics` readable, and a restart loop would repeat the
/// state load (77 min on the deployed host) for nothing.
async fn supervise_follow(
    node: Arc<NodeState>,
    saver: Option<Arc<StateSaver>>,
    handle: tokio::task::JoinHandle<()>,
) {
    match handle.await {
        Ok(()) => {
            if node.follow_exit().is_none() {
                stop_following(
                    &node,
                    saver.as_deref(),
                    StopKind::Dead,
                    "follow loop returned unexpectedly",
                )
                .await;
            }
        }
        Err(e) if e.is_panic() => {
            stop_following(
                &node,
                saver.as_deref(),
                StopKind::Integrity,
                "follow task panicked",
            )
            .await;
        }
        Err(_) => {} // cancelled at shutdown
    }
}

/// The forever loop: poll `finalized`, apply each new block exactly once,
/// reconcile on cadence. See the module docs for the failure posture.
///
/// Every way out of this loop goes through [`stop_following`], which records
/// why and what it means for the store ([`StopKind`]); the loop is spawned
/// by [`spawn_supervised_follow`], which catches the one way out that cannot
/// (a panic). It never just ends (ADR-0053).
///
/// This task is also where periodic state saves run (ADR-0025): it is
/// `NodeState`'s **only** writer, so a save executed here between blocks
/// can never have a writer queued behind its read guard — which is what
/// keeps `/answer` flowing for the whole save (tokio's fair `RwLock`
/// parks new readers behind any queued writer). The trigger sits at the
/// top of both loop bodies so it fires in every phase — caught-up
/// polling, catch-up replay, and the fetch-retry loop a refused block
/// causes (ADR-0024) — and always *after* the previous iteration's
/// reconcile, so a state that just failed reconciliation is never the
/// one being persisted (the loop exits before the next trigger).
async fn follow_loop(
    feed: RpcFeed,
    confirm: RpcClient,
    node: Arc<NodeState>,
    mut cfg: FollowConfig,
) {
    let feed = Arc::new(feed);
    // The block fetches, and only the fetches, may run ahead (ADR-0047).
    // Everything below — apply, journal, reconcile, autosave, and the
    // `--block-metrics-csv` row — still runs on this task, one block at a
    // time, in block order. At `cfg.prefetch == 1` this issues exactly the
    // calls, in the same order and with the same retries, that the loop
    // issued before it existed; see the `prefetch` module.
    let mut prefetch = BlockPrefetch::new(Arc::clone(&feed), cfg.prefetch);
    let mut last = cfg.start_at;
    let mut patch_stats = PatchStats::default();
    // Persists across every checkpoint for the life of the loop (ADR-0036
    // §4) — addresses queued here during a blind checkpoint are verified
    // later, a couple at a time, once checkpoints run normally again.
    let mut reservoir = DeferredReservoir::default();
    // Seeds every reconcile choice (ADR-0059): one ChaCha12 stream from the
    // OS, private to this process, created once. `StdRng` is `Send`, so it
    // can live across the `.await`s below (`rand::rng()` could not).
    let mut rng = StdRng::from_os_rng();
    // Cumulative `/answer` compute count/seconds as of the *previous*
    // applied block — `None` until this run has actually applied one
    // (the CSV's `answers_since_prev_block`/
    // `answer_compute_ms_since_prev_block` render empty for that first
    // row: its "since" window would otherwise start at loop entry, not
    // at a genuine previous applied block, which is a different quantity
    // — see `BlockMetricsRow`'s own docs). Read unconditionally (cheap,
    // see `NodeState::answer_compute_totals`'s own docs) regardless of
    // whether `--block-metrics-csv` is set.
    let mut prev_answer_totals: Option<(u64, f64)> = None;
    // Hash of the last block this run applied (ADR-0058). Starts `None`
    // and is lost on restart, so the first block after a (re)start is not
    // linked to anything. `link_strikes` is `(height, consecutive
    // mismatches at that height)`.
    let mut last_hash: Option<[u8; 32]> = None;
    let mut link_strikes: (u64, u32) = (0, 0);
    // `(height, consecutive times the reference contradicted the feed's
    // zero-by-absence at that height)`, like `link_strikes` (ADR-0061).
    let mut zeroed_strikes: (u64, u32) = (0, 0);
    loop {
        // Heartbeat (ADR-0053), first thing in every iteration — retries
        // included — so `GET /healthz` can tell a loop that is waiting on a
        // flaky provider from one that has stopped.
        node.record_follow_tick(unix_now());
        if let Some(saver) = &cfg.saver {
            // Outcome/error ignored by this loop's own control flow (the
            // saver logs, and a failed save must not stop following — it
            // costs restart speed, never correctness; the next interval
            // retries); `record_save_tick` still publishes it for
            // `GET /metrics` (ADR-0039).
            record_save_tick(saver, &node).await;
        }

        let finalized = match feed.finalized().await {
            Ok(f) => f,
            Err(e) => {
                logln!("risepir-rpc mainnet: follow: finalized poll failed ({e}); retrying");
                tokio::time::sleep(RETRY_INTERVAL).await;
                continue;
            }
        };
        // The one glance ADR-0039 exists for: `risepir_finalized_block`
        // and `risepir_block_lag` against `risepir_head_block` on
        // `GET /metrics`, published from the only place that ever learns
        // this value.
        node.set_finalized(finalized);
        node.record_follow_poll(unix_now());
        // The prefetch window is clipped to this head, so a lookahead
        // fetch can never run past the block this loop is following
        // (ADR-0047). That clip is also what makes prefetching safe at
        // all: `finalized` cannot reorg (ADR-0007), so a block fetched
        // ahead of time can never turn out to be the wrong block.
        prefetch.set_head(finalized);

        while last < finalized {
            node.record_follow_tick(unix_now());
            if let Some(saver) = &cfg.saver {
                record_save_tick(saver, &node).await;
            }

            let n = last + 1;
            // Timed around the fetch call only, restarted fresh on every
            // retry (the `continue` below re-enters this loop body) — so a
            // written CSV row's `feed_fetch_ms` is always the *successful*
            // attempt's own duration, never inflated by earlier refusals.
            //
            // Since ADR-0047 the call being timed is the applier's await
            // on block `n`'s prefetch handle, not necessarily a network
            // round trip: at `--prefetch 1` the fetch is issued and
            // awaited here, so this is the round trip as before, but at
            // `--prefetch k > 1` a block the lookahead already finished
            // resolves immediately and the column reads ~0. That is the
            // intended reading — `feed_fetch_ms` is *how long the applier
            // waited for the block*, which is the quantity the block
            // budget needs, not how long the provider took. See
            // `BlockMetricsRow::feed_fetch_ms`.
            let fetch_t0 = std::time::Instant::now();
            // Always block `n`, never whichever prefetched block happened
            // to finish first: a failure here retries the same `n` (the
            // same `block_update(n)` call, down the same endpoint chain),
            // and every later block already in flight simply waits. A
            // skipped block is a wrong balance.
            let fetched = match prefetch.fetch(n).await {
                Ok(f) => f,
                Err(e) => {
                    logln!("risepir-rpc mainnet: follow: block {n} fetch failed ({e}); retrying");
                    tokio::time::sleep(RETRY_INTERVAL).await;
                    continue; // same n, idempotent
                }
            };
            let feed_fetch_ms = fetch_t0.elapsed().as_secs_f64() * 1000.0;
            // Never apply a block that does not link to the one before it
            // (ADR-0058). `prefetch.fetch(n)` has already cleared block
            // `n`'s slot, so the `continue` re-issues `block_update(n)`
            // from the top of the endpoint chain: a mixed-endpoint or
            // reorged-view mismatch heals on the retry.
            let strikes = if link_strikes.0 == n {
                link_strikes.1
            } else {
                0
            };
            match check_link(last_hash, &fetched, strikes) {
                LinkResult::Link => {}
                LinkResult::Retry(k) => {
                    link_strikes = (n, k);
                    logln!(
                        "risepir-rpc mainnet: follow: block {n} does not link to block {last}: \
                         parentHash 0x{} != applied hash 0x{} (mismatch {k} of {LINK_MAX_STRIKES}); \
                         refetching",
                        hex32(&fetched.parent_hash),
                        hex32(&last_hash.unwrap_or_default()),
                    );
                    tokio::time::sleep(RETRY_INTERVAL).await;
                    continue; // same n, fresh fetch
                }
                LinkResult::Integrity(k) => {
                    stop_following(
                        &node,
                        cfg.saver.as_deref(),
                        StopKind::Integrity,
                        &format!(
                            "block {n} failed to link to the applied block {last} {k} times in a row \
                             (parentHash 0x{} != applied hash 0x{}): block {last} or block {n} is not \
                             canonical and the follow loop cannot tell which",
                            hex32(&fetched.parent_hash),
                            hex32(&last_hash.unwrap_or_default()),
                        ),
                    )
                    .await;
                    return;
                }
            }
            let FetchedBlock {
                mut update,
                changed,
                zeroed,
                credited,
                hash: fetched_hash,
                parent_hash: fetched_parent_hash,
                tx_hashes,
            } = fetched;
            // Defence in depth, not a fix: `BlockPrefetch::fetch(n)`
            // returns block `n`'s own task or nothing, so this cannot
            // diverge today. It is here because the cost of being wrong
            // is the one failure this repo does not tolerate — applying
            // block m's absolute post-state as if it were block n's
            // would be a silently wrong balance for every account the
            // two blocks disagree on, and nothing downstream re-checks
            // the number. A CRITICAL stop is the correct response to a
            // scheduler that has lost track of which block it is on
            // (the prefetcher passes a feed's payload through
            // unmodified — `prefetch::tests::a_mislabelled_block_is_
            // passed_through_for_the_caller_to_reject`).
            if update.block != n {
                stop_following(
                    &node,
                    cfg.saver.as_deref(),
                    StopKind::Integrity,
                    &format!(
                        "prefetch returned block {} while applying block {n}",
                        update.block
                    ),
                )
                .await;
                return;
            }

            // A zero the feed inferred from absence is confirmed against the
            // independent reference *before* the block is applied (ADR-0061):
            // a wrong zero served even briefly is the forbidden outcome. A
            // contradicted block is never applied; it is re-fetched (a
            // different backend may trace it correctly), and the third
            // contradiction at the same height stops following. The store is
            // untouched by a held-back block, so that stop is `Dead`, not
            // `Integrity`.
            if !zeroed.is_empty() {
                let lag = finalized.saturating_sub(n);
                match confirm_zeroed(
                    &confirm,
                    n,
                    lag,
                    &zeroed,
                    &credited,
                    &mut rng,
                    &mut reservoir,
                )
                .await
                {
                    ZeroedGate::Apply(tally) => {
                        node.record_zeroed(tally);
                        node.set_zeroed_priority_len(reservoir.priority_len() as u64);
                    }
                    ZeroedGate::Contradicted {
                        addr,
                        expected,
                        reference,
                    } => {
                        node.record_zeroed(ZeroedTally {
                            contradicted: 1,
                            ..ZeroedTally::default()
                        });
                        node.set_zeroed_priority_len(reservoir.priority_len() as u64);
                        let strike = zeroed_strike(&mut zeroed_strikes, n);
                        let what = format!(
                            "block {n}: the feed zeroed 0x{} by omission (in the trace's pre, absent from \
                             post) but the independent reference says {reference} wei there, expected \
                             {expected} wei",
                            hex20(&addr)
                        );
                        match strike {
                            ZeroedStrike::Dead(k) => {
                                stop_following(
                                    &node,
                                    cfg.saver.as_deref(),
                                    StopKind::Dead,
                                    &format!(
                                        "{what} ({k} times in a row); block {n} was not applied, so the \
                                         store holds no wrong value, but no endpoint in the feed chain \
                                         traces it consistently with the reference"
                                    ),
                                )
                                .await;
                                return;
                            }
                            ZeroedStrike::Retry(k) => logln!(
                                "risepir-rpc mainnet: follow: {what} (contradiction {k} of \
                                 {ZEROED_MAX_STRIKES}); block not applied, refetching"
                            ),
                        }
                        tokio::time::sleep(RETRY_INTERVAL).await;
                        continue; // same n, fresh fetch
                    }
                }
            }

            // Partial mode cannot honestly resolve a credit for an
            // account it has no prior for — see the module docs.
            if !cfg.complete && !update.credits.is_empty() {
                let changed_keys: HashSet<_> = update.changes.iter().map(|(k, _)| *k).collect();
                let mut kept = Vec::with_capacity(update.credits.len());
                for (key, amount) in update.credits.drain(..) {
                    let tracked = changed_keys.contains(&key)
                        || match node.balance_of(&key).await {
                            Ok(v) => v.is_some(),
                            Err(e) => {
                                stop_following(
                                    &node,
                                    cfg.saver.as_deref(),
                                    StopKind::Integrity,
                                    &format!("verified read during credit filtering failed: {e}"),
                                )
                                .await;
                                return;
                            }
                        };
                    if tracked {
                        kept.push((key, amount));
                    }
                }
                update.credits = kept;
            }

            // Hard-refresh corrections (ADR-0040): drained FIFO, capped at
            // MAX_CORRECTIONS_PER_BLOCK. A correction set larger than that
            // cap can sit queued across several blocks, so every drained
            // correction is re-checked against the store's *live* balance
            // (`filter_stale_corrections`) immediately before use and
            // dropped if an ordinary feed-applied block has since moved
            // that account on — never overwrite fresher, correct on-chain
            // data with a stale corrected value. Survivors are placed
            // FIRST so the feed's own changes for *this* block — appended
            // after, and last-entry-for-a-key-wins per
            // `BlockUpdate::changes`'s own documented contract — always
            // take precedence over a correction for the same account.
            // Draining an empty queue (the common case when
            // `--hard-refresh` was never set) is a cheap no-op, so this
            // runs unconditionally every block rather than behind an
            // `Option` check.
            let drained = cfg
                .corrections
                .drain_up_to(hard_refresh::MAX_CORRECTIONS_PER_BLOCK);
            if !drained.is_empty() {
                let (still_valid, stale) = match hard_refresh::filter_stale_corrections(
                    &node, drained,
                )
                .await
                {
                    Ok(result) => result,
                    Err(e) => {
                        stop_following(
                                &node,
                                cfg.saver.as_deref(),
                                StopKind::Integrity,
                                &format!(
                                    "verified read while re-checking hard-refresh corrections failed: {e}"
                                ),
                            )
                            .await;
                        return;
                    }
                };
                if stale > 0 {
                    logln!(
                        "risepir-rpc mainnet: hard-refresh: {stale} correction(s) dropped as stale in block {n} \
                         (the account changed since the check; the feed's own value wins)"
                    );
                }
                if !still_valid.is_empty() {
                    let still_queued = cfg.corrections.len();
                    logln!(
                        "risepir-rpc mainnet: hard-refresh: applying {} correction(s) in block {n} \
                         ({still_queued} still queued)",
                        still_valid.len()
                    );
                    update.changes = hard_refresh::prepend_corrections(
                        still_valid,
                        std::mem::take(&mut update.changes),
                    );
                }
            }

            let outcome = match node.apply_block_reporting(&update).await {
                Ok(o) => o,
                Err(e) => {
                    stop_following(
                        &node,
                        cfg.saver.as_deref(),
                        classify_apply_error(&e),
                        &format!("apply_block({n}) failed: {e}"),
                    )
                    .await;
                    return;
                }
            };
            node.record_follow_apply(unix_now());
            let BlockApplyOutcome {
                delta,
                report,
                apply_duration: patch_duration,
                lock_wait,
                delta_bytes,
                quarantine_added,
            } = outcome;
            last = n;
            last_hash = Some(fetched_hash);
            link_strikes = (0, 0);
            zeroed_strikes = (0, 0);
            // Keys the apply could not place or identify (ADR-0056): the
            // block applied without them. Every insertion is an
            // operator-visible attack/capacity signal.
            for key in &quarantine_added {
                critical(&format!(
                    "block {n} quarantined key 0x{} (unplaceable: table full, or an identity alias): \
                     chain-following continues; clients refuse to answer for this key \
                     (GET /quarantine, /healthz degraded=quarantine)",
                    hex32(key)
                ));
            }
            // Taken immediately once the apply itself has returned —
            // before the journal append below, which is real (awaited)
            // I/O and would otherwise push this timestamp later than
            // "when the block finished applying" actually was.
            let applied_at_unix_ms = unix_now_ms();

            // Delta journal (ADR-0026): one append per applied block,
            // outside any lock this loop holds (it holds none here).
            if let Some(saver) = &cfg.saver {
                // Before the journal record of a block that added entries:
                // the sidecar must never be older than base + journal.
                if !quarantine_added.is_empty() {
                    saver.persist_quarantine(&node).await;
                }
                let n_items = node.with_server(|s| s.num_items()).await;
                saver.append_delta(&node, &delta, n_items).await;
                // `GET /metrics`'s `risepir_journal_records_since_save` /
                // `risepir_journal_broken` (ADR-0039) — published every
                // block rather than only at rotation, so the gauge tracks
                // between saves too, not just at their boundaries.
                let js = saver.journal_status().await;
                node.record_journal_status(js.records_since_save, js.broken);
            }

            // Per-block patch-time instrumentation (docs/numbers.md §7):
            // `K` mirrors the bench harness's own "mutations/block" —
            // every absolute change plus every (already-filtered, above)
            // withdrawal credit actually applied to the store. Accumulate
            // rather than log every block — see
            // `PATCH_STATS_LOG_INTERVAL_BLOCKS`.
            //
            // Deliberately *after* the journal append and outside its
            // `if let`: the measurement is of the hint patch, which
            // happened either way, so it must not become conditional on a
            // journal being configured.
            patch_stats.record(patch_duration, update.changes.len() + update.credits.len());
            if n.is_multiple_of(PATCH_STATS_LOG_INTERVAL_BLOCKS) {
                log_patch_stats(n, &patch_stats);
                patch_stats = PatchStats::default();
            }

            // `--block-metrics-csv` (a measurement-campaign aid, off by
            // default): one row per applied block. `answers_since_prev_block`/
            // `answer_compute_ms_since_prev_block` diff this block's
            // cumulative `/answer` totals against the previous *applied*
            // block's — an interference indicator — and are `None` (an
            // empty CSV field, never `0`) on the first block this run
            // applies, since that row's window would otherwise start at
            // loop entry rather than at a genuine previous applied block
            // (`BlockMetricsRow`'s own docs). Read unconditionally (cheap,
            // see `NodeState::answer_compute_totals`'s own docs) so
            // `prev_answer_totals` stays correct even on a run that only
            // starts writing the CSV partway through (which cannot happen
            // today, but costs nothing to keep correct regardless). A
            // write failure is logged and otherwise ignored — this is
            // measurement instrumentation, never a reason to stop
            // following or serving.
            let (answer_count, answer_seconds) = node.answer_compute_totals();
            let (answers_since_prev_block, answer_compute_ms_since_prev_block) =
                match prev_answer_totals {
                    Some((prev_count, prev_seconds)) => (
                        Some(answer_count.saturating_sub(prev_count)),
                        Some((answer_seconds - prev_seconds).max(0.0) * 1000.0),
                    ),
                    None => (None, None),
                };
            if let Some(csv) = cfg.block_metrics_csv.as_mut() {
                if let Err(e) = csv.write_row(BlockMetricsRow {
                    block: n,
                    applied_at_unix_ms,
                    changes: report.changes,
                    credits: report.credits,
                    inserts: report.inserts,
                    updates: report.updates,
                    deletes: report.deletes,
                    noop_deletes: report.noop_deletes,
                    touched_cells: report.touched_cells,
                    store_ms: report.store_dur.as_secs_f64() * 1000.0,
                    fold_ms: report.fold_dur.as_secs_f64() * 1000.0,
                    patch_ms: report.patch_dur.as_secs_f64() * 1000.0,
                    apply_ms: patch_duration.as_secs_f64() * 1000.0,
                    lock_wait_ms: lock_wait.as_secs_f64() * 1000.0,
                    delta_bytes,
                    answers_since_prev_block,
                    answer_compute_ms_since_prev_block,
                    feed_fetch_ms,
                    finalized_block: finalized,
                }) {
                    logln!(
                        "risepir-rpc mainnet: --block-metrics-csv: write failed (block {n}): {e}"
                    );
                }
            }
            prev_answer_totals = Some((answer_count, answer_seconds));

            // Feed `GET /recent` (ADR-0019). Only *after* a successful
            // apply: an address is offered to the front end as queryable
            // exactly when the deployment actually holds it, never before.
            // These are the block's own touched addresses — public chain
            // data, and the same list for every caller.
            node.note_recent(changed.iter().map(|(addr, _)| *addr))
                .await;

            if checkpoint_due(&mut rng, cfg.reconcile_every) {
                // Free: `finalized` and `n` (the block just applied) are
                // both already in hand, so this adds no new trust
                // dependency (ADR-0036 §3).
                let lag = finalized.saturating_sub(n);
                let outcome = reconcile(
                    &confirm,
                    &node,
                    n,
                    lag,
                    &FeedBlock {
                        hash: fetched_hash,
                        parent_hash: fetched_parent_hash,
                        tx_hashes: &tx_hashes,
                        changed: &changed,
                        credited: &credited,
                    },
                    cfg.complete,
                    cfg.reconcile_samples,
                    cfg.reconcile_every,
                    &mut rng,
                    &mut reservoir,
                )
                .await;
                if let ReconcileOutcome::Halted(msg) = outcome {
                    // `reconcile()` already marked the health record halted;
                    // the funnel logs the CRITICAL and records the stop.
                    stop_following(&node, cfg.saver.as_deref(), StopKind::Integrity, &msg).await;
                    return;
                }
            }
        }

        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Whether this applied block runs a reconcile checkpoint (ADR-0059): an
/// independent Bernoulli trial with probability `1 / every`, so *which*
/// blocks are checked is unpredictable to anyone without the process-private
/// seed — unlike the old `n % every == 0`, which named the checked blocks in
/// advance. `0` never (reconcile disabled); `1` always, without consuming
/// randomness. Not conditioned on `lag`: a trial that hits during a catch-up
/// is *deferred* by [`reconcile`] (ADR-0036), which is what feeds the
/// deferred reservoir and the catch-up health fields.
fn checkpoint_due<R: Rng + ?Sized>(rng: &mut R, every: u64) -> bool {
    match every {
        0 => false,
        1 => true,
        n => rng.random_range(0..n) == 0,
    }
}

/// `addrs` without duplicates, keeping first occurrences in order. (The
/// `Vec::dedup` this replaces removed only *adjacent* duplicates, so an
/// address in both `changed` and `credited` was usually kept twice and spent
/// two of the checkpoint's samples on one account — #55.)
fn dedup_addresses(addrs: impl IntoIterator<Item = Address>) -> Vec<Address> {
    let mut seen = HashSet::new();
    addrs.into_iter().filter(|a| seen.insert(*a)).collect()
}

/// Choose which accounts one checkpoint asks the reference about (ADR-0059).
///
/// `pool` is the deduplicated, non-quarantined touched set (`changed`, plus
/// `credited` in complete mode); `credited` is the deduplicated,
/// non-quarantined withdrawal recipients — **empty in partial mode**, where
/// credits to untracked recipients are skipped and so are never sampled.
///
/// Returns `(ordered, want)`. The first `want` entries are the checkpoint's
/// samples: `min(samples, pool.len())` addresses drawn uniformly without
/// replacement from `pool` (no dependence on address order), then, if
/// `credited` has a recipient not already drawn, one more drawn uniformly from
/// those (the withdrawal stratum: ~16 recipients against ~300 changed
/// accounts, so a uniform draw over the union would reach them ~5% of the
/// time). The rest of `ordered` are uniformly drawn fallbacks, up to
/// `2 × want` entries in all, which [`sample_reference`] walks only when a
/// fetch fails — the old attempt budget (ADR-0036 §1), unchanged.
fn pick_samples<R: Rng + ?Sized>(
    rng: &mut R,
    pool: &[Address],
    credited: &[Address],
    samples: usize,
) -> (Vec<Address>, usize) {
    // Enough random distinct indices for the largest possible budget.
    let draw = pool.len().min(samples.saturating_add(1).saturating_mul(2));
    let mut idx = index::sample(rng, pool.len(), draw).into_vec();
    // `sample` does not promise a uniformly random order.
    idx.shuffle(rng);
    let k = samples.min(pool.len());
    let mut ordered: Vec<Address> = idx[..k].iter().map(|&i| pool[i]).collect();
    let taken: HashSet<Address> = ordered.iter().copied().collect();
    let remaining: Vec<Address> = credited
        .iter()
        .copied()
        .filter(|a| !taken.contains(a))
        .collect();
    let stratum = remaining.choose(rng).copied();
    ordered.extend(stratum);
    let want = ordered.len();
    ordered.extend(
        idx[k..]
            .iter()
            .map(|&i| pool[i])
            .filter(|a| Some(*a) != stratum),
    );
    ordered.truncate(want.saturating_mul(2));
    (ordered, want)
}

/// The reconcile loop's view of "ask an independent source for the balance
/// of `addr` at block `n`" — implemented by [`RpcClient`] for real traffic
/// and by an in-memory stub in `tests`, which is what makes the
/// attempt-budget logic in [`sample_reference`] unit-testable with no
/// network at all. A local trait over a foreign type (`RpcClient` lives in
/// `risepir_feed`) — allowed under Rust's orphan rules, and the
/// lowest-churn way to make this one seam swappable without touching
/// `RpcClient` itself or any of its other callers.
///
/// Declared as an explicit `-> impl Future<...> + Send` rather than
/// sugared `async fn` purely so the returned future is provably `Send` —
/// required because `reconcile` is always awaited from inside
/// `follow_loop`, which `tokio::spawn` needs to be `Send`. Implementations
/// are free to use ordinary `async fn` syntax; the compiler checks the
/// desugared future against this bound.
trait ConfirmSource: Sync {
    /// `eth_getBalance(addr, block)` against the independent provider.
    fn balance_at(
        &self,
        addr: &Address,
        block: u64,
    ) -> impl std::future::Future<Output = Result<Balance, FeedError>> + Send;

    /// `eth_getBlockByNumber(n, true)` against the independent provider,
    /// parsed (ADR-0060): `Ok(None)` is the provider's `null`, `Err` a failed
    /// or malformed answer. Neither is ever a verdict on the feed.
    fn block_full(
        &self,
        n: u64,
    ) -> impl std::future::Future<Output = Result<Option<ReferenceBlock>, FeedError>> + Send;
}

impl ConfirmSource for RpcClient {
    async fn balance_at(&self, addr: &Address, block: u64) -> Result<Balance, FeedError> {
        RpcClient::balance_at(self, addr, block).await
    }

    async fn block_full(&self, n: u64) -> Result<Option<ReferenceBlock>, FeedError> {
        RpcClient::block_full(self, n).await
    }
}

/// What the feed claims about the checkpointed block — the left-hand side of
/// the reference cross-check (ADR-0060). Borrowed from the [`FetchedBlock`]
/// the follow loop already holds; `credited` is the **full** withdrawal list
/// (the partial-mode credit filter only ever touches the server-facing
/// update, never this).
struct FeedBlock<'a> {
    hash: [u8; 32],
    parent_hash: [u8; 32],
    tx_hashes: &'a [[u8; 32]],
    changed: &'a [(Address, Balance)],
    credited: &'a [(Address, Balance)],
}

/// First index where two sequences differ, as `"index i"` or, when one is a
/// strict prefix of the other, `"length"`.
fn first_difference<T: PartialEq>(a: &[T], b: &[T]) -> String {
    match a.iter().zip(b).position(|(x, y)| x != y) {
        Some(i) => format!("first difference at index {i}"),
        None => "one is a prefix of the other".to_string(),
    }
}

/// The pure cross-check (ADR-0060): the feed's block against the
/// reference's, no I/O. `Err` names the **first** failed check precisely
/// (`number`, `hash`, `parentHash`, `transactions`, `withdrawals`,
/// `sender completeness`) — it is what the operator reads in the halt
/// reason.
///
/// Sender completeness: every transaction's sender pays gas (post-London a
/// transaction's effective gas price is at least the base fee, which is
/// positive), so its balance changes in its own transaction and it must
/// appear in `changed`. Only *presence* is compared, never the value (a
/// later transaction in the block may move it again).
fn cross_check_block(n: u64, feed: &FeedBlock<'_>, r: &ReferenceBlock) -> Result<(), String> {
    if r.number != n {
        return Err(format!(
            "number: the reference's block body is for height {}, asked for {n}",
            r.number
        ));
    }
    if r.hash != feed.hash {
        return Err(format!(
            "hash: feed says 0x{}, reference says 0x{}",
            hex32(&feed.hash),
            hex32(&r.hash)
        ));
    }
    if r.parent_hash != feed.parent_hash {
        return Err(format!(
            "parentHash: feed says 0x{}, reference says 0x{}",
            hex32(&feed.parent_hash),
            hex32(&r.parent_hash)
        ));
    }
    if r.tx_hashes != feed.tx_hashes {
        return Err(format!(
            "transactions: feed lists {} transaction(s), reference {} ({})",
            feed.tx_hashes.len(),
            r.tx_hashes.len(),
            first_difference(feed.tx_hashes, &r.tx_hashes)
        ));
    }
    if r.withdrawals != feed.credited {
        return Err(format!(
            "withdrawals: feed lists {} withdrawal(s), reference {} ({})",
            feed.credited.len(),
            r.withdrawals.len(),
            first_difference(feed.credited, &r.withdrawals)
        ));
    }
    let touched: HashSet<&Address> = feed.changed.iter().map(|(a, _)| a).collect();
    for (i, from) in r.senders.iter().enumerate() {
        if !touched.contains(from) {
            return Err(format!(
                "sender completeness: transaction {i} (0x{}) is sent by 0x{}, which is absent from \
                 the feed's {} changed account(s)",
                hex32(&r.tx_hashes[i]),
                hex20(from),
                feed.changed.len()
            ));
        }
    }
    Ok(())
}

/// One checkpoint's reference-block cross-check (ADR-0060). `Ok` is how it
/// ended short of a mismatch; `Err(reason)` is a confirmed mismatch — the
/// integrity halt has **already been raised** on `node` ([`NodeState::halt`],
/// as a value mismatch does) and the caller returns
/// [`ReconcileOutcome::Halted`].
///
/// The first fetch is bounded by `deadline` (the checkpoint's, ADR-0057): a
/// reference that is `null`, errors, is malformed, or is too slow is
/// *dark* — it says nothing about the feed and never halts. A mismatch is
/// re-fetched **once** (the discipline of ADR-0054): if the re-fetched block
/// agrees with the feed it is logged `DEGRADED` and counts as verified;
/// anything else — still different, `null`, or a failed fetch — halts, since
/// a mismatch that cannot be cleared stays a mismatch. The re-fetch is not
/// cut by `deadline` (it may already have passed on a slow first answer);
/// the client's own 60 s / 32 MiB bound still applies, and it happens only
/// on a mismatch.
async fn crosscheck_block<C: ConfirmSource>(
    confirm: &C,
    node: &Arc<NodeState>,
    n: u64,
    feed: &FeedBlock<'_>,
    deadline: tokio::time::Instant,
) -> Result<BlockCheckResult, String> {
    let first = match tokio::time::timeout_at(deadline, confirm.block_full(n)).await {
        Ok(r) => r,
        Err(_) => Err(FeedError::Rpc {
            method: "eth_getBlockByNumber".to_string(),
            detail: format!(
                "no answer within the checkpoint deadline ({}s)",
                RECONCILE_CHECKPOINT_DEADLINE.as_secs()
            ),
        }),
    };
    let detail = match first {
        Ok(Some(r)) => match cross_check_block(n, feed, &r) {
            Ok(()) => return Ok(BlockCheckResult::Verified),
            Err(detail) => detail,
        },
        Ok(None) => return Ok(BlockCheckResult::ReferenceNull),
        Err(e) => {
            logln!(
                "risepir-rpc mainnet: reconcile: block cross-check fetch at {n} failed ({e}); not verified"
            );
            return Ok(BlockCheckResult::Failed);
        }
    };
    let outcome = match confirm.block_full(n).await {
        Ok(Some(r2)) => match cross_check_block(n, feed, &r2) {
            Ok(()) => {
                degraded(&format!(
                    "reconcile at block {n}: a block cross-check mismatch ({detail}) cleared on \
                     re-fetch — treated as a transient reference disagreement, not a halt; if this \
                     repeats, investigate the reference provider"
                ));
                return Ok(BlockCheckResult::Verified);
            }
            Err(d2) => format!("persisted on re-fetch ({d2})"),
        },
        Ok(None) => "the re-fetch returned null, so the mismatch could not be cleared".to_string(),
        Err(e) => format!("the re-fetch failed ({e}), so the mismatch could not be cleared"),
    };
    let msg = format!(
        "reconcile BLOCK MISMATCH at block {n} against the independent provider: {detail}; {outcome}"
    );
    node.halt(HaltKind::Reconcile, &msg);
    Err(msg)
}

/// Logs one checkpoint's cross-check outcome and escalates a long
/// not-verified streak (ADR-0060). Never `CRITICAL`, never a halt.
fn note_block_check(
    health: &ReconcileHealth,
    result: BlockCheckResult,
    n: u64,
    feed: &FeedBlock<'_>,
) {
    match result {
        BlockCheckResult::Verified => logln!(
            "risepir-rpc mainnet: reconcile at block {n}: block cross-check ok vs independent provider \
             ({} transaction(s), {} withdrawal(s), every sender present)",
            feed.tx_hashes.len(),
            feed.credited.len()
        ),
        BlockCheckResult::ReferenceNull => {
            logln!(
                "risepir-rpc mainnet: reconcile: WARNING: block {n}: the independent provider has no \
                 such block (null) although the feed calls it finalized; block not cross-checked \
                 ({} in a row)",
                health.reference_behind
            );
            if health.reference_behind >= REFERENCE_BEHIND_THRESHOLD
                && health
                    .reference_behind
                    .is_multiple_of(REFERENCE_BEHIND_THRESHOLD)
            {
                degraded(&format!(
                    "the independent provider has answered null for {} consecutive checkpointed \
                     blocks the feed calls finalized (last: {n}) — either the reference is lagging or \
                     the feed's `finalized` is wrong; the blocks are unverified; following continues",
                    health.reference_behind
                ));
            }
        }
        BlockCheckResult::Failed => {
            if should_escalate(health.block_check_dark) {
                degraded(&format!(
                    "the reference-block cross-check has not completed for {} consecutive checkpoints \
                     (last: {n}) — the independent provider's block fetches fail or are malformed; \
                     blocks are unverified; following continues",
                    health.block_check_dark
                ));
            }
        }
    }
}

/// One sampled address's comparison outcome against the independent
/// provider — the atom [`classify_checkpoint`] reduces over. A value
/// *mismatch* never becomes a `SampleResult`: [`reconcile`] returns
/// [`ReconcileOutcome::Halted`] the instant it sees one, before the rest of
/// the sample set is even classified — a mismatch is always CRITICAL,
/// independent of how the remaining samples would otherwise classify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SampleResult {
    /// The independent provider answered and its balance matched ours.
    Matched,
    /// The independent-provider fetch itself failed (timeout, rate limit,
    /// a refused archive-depth read, ...) — not a mismatch, just no answer.
    FetchFailed,
}

/// What one reconciliation checkpoint amounted to, decided purely from its
/// preconditions and sample outcomes — no network inside this function,
/// which is what makes it unit-testable with no live dependency. This
/// classification is the core of ADR-0027 (extended by ADR-0036 with
/// `Deferred`): the old code's `if checked > 0` shortcut could not tell
/// "this block touched nothing worth sampling" apart from "every fetch
/// failed" — both are `checked == 0` — which is exactly the blind spot
/// `docs/deploy.md` records for the 2026-07-26 catch-up (685 checkpoints,
/// the independent provider refusing every archive-depth fetch, zero log
/// lines, the old `reconcile` still returning `true`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckpointOutcome {
    /// The block had no candidate accounts to sample at all — nothing was
    /// there to check, which is not evidence of anything failing.
    Empty,
    /// At least one comparison completed and every completed comparison
    /// matched (a mismatch would already have short-circuited `reconcile`
    /// before classification ever runs).
    Success {
        /// Comparisons completed this checkpoint.
        checked: usize,
    },
    /// At least one comparison was attempted and *all* of them failed to
    /// fetch from the independent provider.
    Dark {
        /// Fetches attempted (== failed, by construction of this variant).
        attempted: usize,
    },
    /// The block being applied is more than [`RECENT_DEPTH_BLOCKS`] behind
    /// `finalized` — a catch-up replay, exactly when the independent
    /// provider is known to refuse archive-depth reads (ADR-0036 §3). No
    /// fetch was even attempted; this is a blind checkpoint *by policy*
    /// rather than by discovering the hard way that every attempt fails.
    Deferred {
        /// How far behind `finalized` the applied block was.
        lag: u64,
    },
}

/// Classify a checkpoint from its preconditions and sample outcomes.
///
/// `lag` is checked **first**: if it exceeds [`RECENT_DEPTH_BLOCKS`], the
/// checkpoint is [`CheckpointOutcome::Deferred`] regardless of `candidates`
/// or `results` — by contract, [`reconcile`] never attempts a fetch at all
/// once it sees this, so `results` is always empty in practice on this
/// path, but the classifier itself does not depend on that being true.
///
/// Otherwise, `candidates` is the number of accounts the block actually
/// touched (before the `samples` cap), passed *separately* from
/// `results.len()` so "no candidates" (an empty block) and "candidates
/// present but none attempted" are never conflated even in principle — see
/// [`CheckpointOutcome::Empty`]'s docs. In practice `results` is only ever
/// empty here because `candidates` was zero: a positive sample cap always
/// attempts at least one candidate when one exists.
fn classify_checkpoint(candidates: usize, results: &[SampleResult], lag: u64) -> CheckpointOutcome {
    if lag > RECENT_DEPTH_BLOCKS {
        return CheckpointOutcome::Deferred { lag };
    }
    if candidates == 0 {
        return CheckpointOutcome::Empty;
    }
    let checked = results
        .iter()
        .filter(|r| **r == SampleResult::Matched)
        .count();
    if checked > 0 {
        CheckpointOutcome::Success { checked }
    } else {
        CheckpointOutcome::Dark {
            attempted: results.len(),
        }
    }
}

/// Whether `consecutive_dark` just crossed a multiple of
/// [`DARK_ESCALATION_THRESHOLD`] — `true` at exactly the threshold, twice
/// it, three times it, ... so a prolonged outage keeps re-paging the
/// operator rather than paging once and going quiet, but no single
/// checkpoint between multiples re-fires the same line (do not spam a log
/// line every ~6 min forever).
fn should_escalate(consecutive_dark: u64) -> bool {
    consecutive_dark > 0 && consecutive_dark.is_multiple_of(DARK_ESCALATION_THRESHOLD)
}

/// What one [`reconcile`] call amounted to. The follow loop only ever
/// stops on `Halted` — everything else, including a fully dark or deferred
/// checkpoint, lets following continue; see the module docs and ADR-0027 /
/// ADR-0036 for why.
enum ReconcileOutcome {
    /// Following continues. The checkpoint's classification has already
    /// been recorded into `node`'s [`risepir_http::ReconcileHealth`] and
    /// logged — including, if applicable, a `DEGRADED` line for a
    /// prolonged dark-or-deferred streak.
    Continued,
    /// A value mismatch (one that survived its re-check, ADR-0054) or a
    /// verified-read error, from a normal candidate or from draining the
    /// deferred reservoir (ADR-0036 §4) — both halt through the exact same
    /// path. `reconcile` has already raised the integrity halt on the node
    /// ([`NodeState::halt`]); the follow loop must stop via
    /// [`stop_following`], logging the carried cause and persisting the
    /// halt marker.
    Halted(String),
}

/// Bounded FIFO of addresses seen as reconcile candidates during a blind
/// (dark or deferred) checkpoint — the backfill queue ADR-0036 §4 exists
/// for. Pure data structure, no network/`NodeState` dependency, which is
/// what makes its cap/dedup/drain behavior unit-testable directly.
///
/// A store-vs-provider comparison at the **current** checkpoint's block is
/// valid whenever it runs, regardless of which earlier block first made an
/// address a candidate — so draining this queue against today's height is
/// exactly as sound a check as a normal candidate, not a weaker one. That
/// is the whole argument for why this defers verification rather than
/// skipping it.
#[derive(Debug, Default)]
struct DeferredReservoir {
    addrs: VecDeque<Address>,
    /// Zeros applied without a confirmation (ADR-0061), oldest first. Kept
    /// apart from `addrs` because it is consumed *before* ordinary
    /// candidates, is bounded by its own cap, and evicts the oldest entry
    /// when full where `addrs` keeps its oldest.
    priority: VecDeque<Address>,
}

impl DeferredReservoir {
    /// Insert every address in `candidates` not already queued, up to
    /// [`DEFERRED_RESERVOIR_CAP`]. Once full, further inserts are silently
    /// dropped — existing entries are kept rather than evicted, so a
    /// prolonged blind spell does not thrash the queue by repeatedly
    /// discarding the oldest not-yet-verified address to make room for a
    /// newer one (that would never let the backlog actually drain).
    fn insert_many(&mut self, candidates: impl IntoIterator<Item = Address>) {
        for addr in candidates {
            if self.addrs.len() >= DEFERRED_RESERVOIR_CAP {
                break;
            }
            if !self.addrs.contains(&addr) {
                self.addrs.push_back(addr);
            }
        }
    }

    /// Pop up to `n` addresses from the front (oldest queued first) for the
    /// caller to attempt verifying now. Returns fewer than `n` if the
    /// reservoir does not hold that many.
    fn pop_front_up_to(&mut self, n: usize) -> Vec<Address> {
        let mut out = Vec::with_capacity(n.min(self.addrs.len()));
        for _ in 0..n {
            match self.addrs.pop_front() {
                Some(addr) => out.push(addr),
                None => break,
            }
        }
        out
    }

    /// Put an address whose drain attempt failed to *fetch* back at the
    /// **end** of the queue: a transient failure defers it again rather
    /// than losing it outright — "defer verification, don't skip it"
    /// applies just as much to a reservoir drain as to the original
    /// checkpoint. Bounded by the same cap as [`Self::insert_many`];
    /// dropped only if the reservoir is somehow already full, which cannot
    /// happen from this call alone (it only ever follows a pop of this
    /// same address) but is kept as a defensive bound rather than assumed.
    fn requeue(&mut self, addr: Address) {
        if self.addrs.len() < DEFERRED_RESERVOIR_CAP {
            self.addrs.push_back(addr);
        }
    }

    /// Queue zeros the feed inferred from absence that were applied without a
    /// reference confirmation (ADR-0061), for the next non-deferred
    /// checkpoint to confirm before its ordinary candidates. Already-queued
    /// addresses are not queued twice. At [`PRIORITY_QUEUE_CAP`] the oldest
    /// entry is dropped to make room; returns how many were dropped so the
    /// caller can log it.
    fn push_priority(&mut self, addrs: impl IntoIterator<Item = Address>) -> usize {
        let mut dropped = 0;
        for addr in addrs {
            if self.priority.contains(&addr) {
                continue;
            }
            if self.priority.len() >= PRIORITY_QUEUE_CAP {
                self.priority.pop_front();
                dropped += 1;
            }
            self.priority.push_back(addr);
        }
        dropped
    }

    /// Pop the oldest priority address, if any.
    fn pop_priority(&mut self) -> Option<Address> {
        self.priority.pop_front()
    }

    /// Put a priority address whose confirmation could not be fetched back at
    /// the **end** (nothing popped is lost). Bounded like
    /// [`Self::push_priority`].
    fn requeue_priority(&mut self, addr: Address) {
        if self.priority.len() < PRIORITY_QUEUE_CAP {
            self.priority.push_back(addr);
        }
    }

    /// Priority-queue size — `risepir_feed_zeroed_priority_queue_len`.
    fn priority_len(&self) -> usize {
        self.priority.len()
    }

    /// Current reservoir size — surfaced via `GET /healthz`
    /// (`reconcile_reservoir_len`, ADR-0036 §4).
    fn len(&self) -> usize {
        self.addrs.len()
    }

    fn is_empty(&self) -> bool {
        self.addrs.is_empty()
    }
}

/// What the pre-apply gate decided for one block's zeros-by-absence
/// (ADR-0061).
#[derive(Debug, PartialEq, Eq)]
enum ZeroedGate {
    /// Apply the block. Every zeroed address was confirmed or has been pushed
    /// onto the priority queue; the tally says which.
    Apply(ZeroedTally),
    /// Do not apply: the reference contradicts the feed's zero for `addr`
    /// (it says `reference` wei where the block's own withdrawals imply
    /// `expected`).
    Contradicted {
        addr: Address,
        expected: Balance,
        reference: Balance,
    },
}

/// What the follow loop does after the reference contradicted block `n`'s
/// zero (ADR-0061).
#[derive(Debug, PartialEq, Eq)]
enum ZeroedStrike {
    /// Re-fetch `n` (a different backend may trace it correctly); carries the
    /// consecutive-contradiction count including this one.
    Retry(u32),
    /// Stop following as [`StopKind::Dead`]: `n` was contradicted
    /// [`ZEROED_MAX_STRIKES`] times in a row, and nothing was applied.
    Dead(u32),
}

/// Counts a contradiction of block `n` in `strikes` (`(height, consecutive
/// contradictions at that height)`; a different height starts over).
fn zeroed_strike(strikes: &mut (u64, u32), n: u64) -> ZeroedStrike {
    let k = if strikes.0 == n { strikes.1 + 1 } else { 1 };
    *strikes = (n, k);
    if k >= ZEROED_MAX_STRIKES {
        ZeroedStrike::Dead(k)
    } else {
        ZeroedStrike::Retry(k)
    }
}

/// One reference balance, up to [`ZEROED_CONFIRM_ATTEMPTS`] tries with the
/// hard-refresh jittered backoff between them; a depth refusal is not retried.
async fn reference_balance_with_retry<C: ConfirmSource>(
    confirm: &C,
    addr: &Address,
    n: u64,
) -> Result<Balance, FeedError> {
    let mut attempt = 1;
    loop {
        match confirm.balance_at(addr, n).await {
            Ok(b) => return Ok(b),
            Err(e) if e.is_depth_refusal() || attempt >= ZEROED_CONFIRM_ATTEMPTS => return Err(e),
            Err(_) => {
                tokio::time::sleep(hard_refresh::backoff_delay(attempt, addr)).await;
                attempt += 1;
            }
        }
    }
}

/// The pre-apply gate for a block's zeros-by-absence (ADR-0061), run before
/// `apply_block`: a trace that lists an account in `pre` and omits it from
/// `post` yields a balance of `0` only on the tracer's say-so.
///
/// Up to [`ZEROED_CONFIRM_CAP`] of `zeroed` (chosen uniformly with `rng` when
/// there are more) are confirmed against the reference at block `n`, within
/// [`ZEROED_GATE_DEADLINE`]. The expected value is `0` plus the account's
/// withdrawals in this block (`credited`), which the trace cannot see and the
/// reference's post-state includes.
///
/// - A reference value equal to the expectation confirms the address.
/// - **A different value contradicts the feed: [`ZeroedGate::Contradicted`]**,
///   nothing queued, the block must not be applied.
/// - A reference that cannot answer (error, still failing after
///   [`ZEROED_CONFIRM_ATTEMPTS`], past the deadline) or is too far behind
///   (`lag` > [`RECENT_DEPTH_BLOCKS`], where the keyless reference refuses
///   archive reads, ADR-0036) does **not** stall following (ADR-0027): the
///   rest of the chosen addresses skip straight to unconfirmed, and every
///   unconfirmed address (those, plus any beyond the cap) is pushed onto the
///   reservoir's priority queue for the next non-deferred checkpoint
///   ([`reconcile`]). The queue is pushed only when the block is applied.
async fn confirm_zeroed<C: ConfirmSource>(
    confirm: &C,
    n: u64,
    lag: u64,
    zeroed: &[Address],
    credited: &[(Address, Balance)],
    rng: &mut (impl Rng + Send),
    reservoir: &mut DeferredReservoir,
) -> ZeroedGate {
    let mut tally = ZeroedTally {
        seen: zeroed.len() as u64,
        ..ZeroedTally::default()
    };
    // Which addresses to confirm now; the rest are queued.
    let mut chosen: Vec<Address> = Vec::new();
    let mut unconfirmed: Vec<(Address, String)> = Vec::new();
    if zeroed.len() > ZEROED_CONFIRM_CAP {
        let mut idx = index::sample(rng, zeroed.len(), ZEROED_CONFIRM_CAP).into_vec();
        idx.sort_unstable();
        let picked: HashSet<usize> = idx.iter().copied().collect();
        for (i, a) in zeroed.iter().enumerate() {
            if picked.contains(&i) {
                chosen.push(*a);
            } else {
                unconfirmed.push((
                    *a,
                    format!("beyond the per-block cap of {ZEROED_CONFIRM_CAP}"),
                ));
            }
        }
    } else {
        chosen.extend_from_slice(zeroed);
    }

    let deadline = tokio::time::Instant::now() + ZEROED_GATE_DEADLINE;
    let mut unavailable: Option<String> = (lag > RECENT_DEPTH_BLOCKS).then(|| {
        format!(
            "{lag} block(s) behind the finalized head, deeper than the reference serves without a token"
        )
    });
    for addr in chosen {
        if unavailable.is_none() && tokio::time::Instant::now() >= deadline {
            unavailable = Some(format!(
                "the {}s confirmation budget ran out",
                ZEROED_GATE_DEADLINE.as_secs()
            ));
        }
        if let Some(why) = &unavailable {
            unconfirmed.push((addr, format!("reference unavailable: {why}")));
            continue;
        }
        let expected = credited
            .iter()
            .filter(|(a, _)| *a == addr)
            .fold(Balance::default(), |acc, (_, w)| acc.saturating_add(*w));
        match reference_balance_with_retry(confirm, &addr, n).await {
            Ok(reference) if reference == expected => {
                tally.confirmed += 1;
                logln!(
                    "risepir-rpc mainnet: INFO: feed: block {n}: 0x{} zeroed by absence, confirmed \
                     {expected} wei by the reference",
                    hex20(&addr)
                );
            }
            Ok(reference) => {
                logln!(
                    "risepir-rpc mainnet: INFO: feed: block {n}: 0x{} zeroed by absence, CONTRADICTED \
                     (reference says {reference} wei, expected {expected})",
                    hex20(&addr)
                );
                return ZeroedGate::Contradicted {
                    addr,
                    expected,
                    reference,
                };
            }
            Err(e) => {
                unavailable = Some(format!("fetch failed ({e})"));
                unconfirmed.push((addr, format!("reference unavailable: fetch failed ({e})")));
            }
        }
    }

    for (addr, why) in &unconfirmed {
        logln!(
            "risepir-rpc mainnet: INFO: feed: block {n}: 0x{} zeroed by absence, UNCONFIRMED ({why}); \
             applied, queued for the next checkpoint",
            hex20(addr)
        );
    }
    tally.unconfirmed = unconfirmed.len() as u64;
    let dropped = reservoir.push_priority(unconfirmed.into_iter().map(|(a, _)| a));
    if dropped > 0 {
        degraded(&format!(
            "the zero-by-absence priority queue is full ({PRIORITY_QUEUE_CAP}): dropped the {dropped} \
             oldest unconfirmed address(es) at block {n}; they will not be checked"
        ));
    }
    ZeroedGate::Apply(tally)
}

/// Attempt reference-balance fetches for `candidates` in order, stopping
/// once either `samples` fetches have **succeeded** or `budget` fetches
/// have been **attempted** — whichever comes first (ADR-0036 §1) — or
/// `deadline` has passed (ADR-0057; checked between attempts, so an
/// in-flight fetch is never cancelled). Returns
/// every attempted outcome, in the order attempted, index-aligned with
/// `candidates`' own prefix.
///
/// Deliberately fetch-only: it never compares a fetched balance against
/// this deployment's own store, so it has no [`risepir_http::NodeState`]
/// dependency and is unit-testable against a stub [`ConfirmSource`] with no
/// network and no PIR server at all. Splitting fetch from compare is sound
/// here specifically because a *mismatch* always halts the whole checkpoint
/// immediately (see [`reconcile`]'s docs) — so "fetched successfully" and
/// "compared and matched" are the same count for as long as the checkpoint
/// keeps running at all; the only way they would ever diverge is a
/// mismatch, which ends the checkpoint on the spot regardless of how many
/// candidates remain unattempted.
async fn sample_reference<C: ConfirmSource>(
    confirm: &C,
    block: u64,
    candidates: &[Address],
    samples: usize,
    budget: usize,
    deadline: tokio::time::Instant,
) -> Vec<Result<Balance, FeedError>> {
    let mut succeeded = 0usize;
    let mut outcomes = Vec::new();
    for addr in candidates {
        if succeeded >= samples
            || outcomes.len() >= budget
            || tokio::time::Instant::now() >= deadline
        {
            break;
        }
        let outcome = confirm.balance_at(addr, block).await;
        if outcome.is_ok() {
            succeeded += 1;
        }
        outcomes.push(outcome);
    }
    outcomes
}

/// Truncates per-sample fetch-failure logging to the first
/// [`Self::VERBATIM_CAP`] lines per checkpoint, folding every failure past
/// that into a single trailing count (ADR-0036 §5) — with (1) and (3)
/// already bounding a checkpoint to ≤16 fetch attempts, this bounds the
/// *log lines* further still, without losing the information that failures
/// happened or how many.
struct FailureLogger {
    logged: usize,
    suppressed: usize,
}

impl FailureLogger {
    /// How many individual fetch-failure lines a single checkpoint prints
    /// verbatim before folding the rest into one summary line.
    const VERBATIM_CAP: usize = 2;

    fn new() -> Self {
        Self {
            logged: 0,
            suppressed: 0,
        }
    }

    /// Record one fetch failure; prints it verbatim for the first
    /// [`Self::VERBATIM_CAP`] calls this checkpoint, silently counts it
    /// otherwise.
    fn log(&mut self, addr: &Address, block: u64, err: &FeedError) {
        if self.logged < Self::VERBATIM_CAP {
            logln!(
                "risepir-rpc mainnet: reconcile: fetch for 0x{} at {block} failed ({err}); skipping sample",
                hex20(addr)
            );
            self.logged += 1;
        } else {
            self.suppressed += 1;
        }
    }

    /// Print the trailing "...and N more" summary, if anything was
    /// suppressed. Call once, after every fetch this checkpoint has already
    /// been logged.
    fn finish(&self) {
        if self.suppressed > 0 {
            logln!(
                "risepir-rpc mainnet: reconcile: ... and {} more fetch failure(s) this checkpoint",
                self.suppressed
            );
        }
    }
}

/// One candidate's fetch-succeeded comparison against this deployment's own
/// store: [`CompareOutcome::Matched`], or [`CompareOutcome::Halted`] after
/// already raising the integrity halt ([`NodeState::halt`], ADR-0054) for a
/// verified-read error or a value mismatch that survived its re-check —
/// shared by `reconcile`'s normal-candidate loop and its reservoir drain so
/// both halt through the exact same path.
enum CompareOutcome {
    Matched,
    /// The cause, for the follow loop's `CRITICAL` ([`stop_following`]).
    Halted(String),
}

/// Where a compared address came from; changes only the halt message's
/// wording — the halt behaviour is identical for all three.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CompareOrigin {
    /// A normal candidate of this checkpoint.
    Sample,
    /// An entry of the deferred reservoir (ADR-0036 §4).
    Reservoir,
    /// A zero the feed inferred from absence that was applied unconfirmed
    /// (ADR-0061).
    Zeroed,
}

/// Runs one [`CompareOutcome`] comparison. `origin` only changes
/// the halt message's wording (naming that the address came from the
/// deferred reservoir, ADR-0036 §4, or the zero-by-absence priority queue,
/// ADR-0061) — the halt behavior and the message's
/// shape are otherwise identical to a normal candidate's.
///
/// **A mismatch is re-confirmed before it halts** (ADR-0054). A confirmed
/// mismatch now stops the deployment answering until it is re-bootstrapped
/// (hours), so one disagreeing observation — a provider glitch, a load
/// balancer serving a lagging node — is not enough. On a mismatch this
/// fetches the reference value once more and re-reads ours: if the two now
/// agree, that is logged `DEGRADED` and the sample counts as matched;
/// otherwise (still different, or the re-check itself failed — a mismatch
/// that cannot be cleared stays a mismatch) it halts. One re-check, not a
/// retry loop: the point is to filter a transient, not to out-wait a real
/// divergence.
async fn compare_one<C: ConfirmSource>(
    confirm: &C,
    node: &Arc<NodeState>,
    addr: &Address,
    n: u64,
    reference: Balance,
    origin: CompareOrigin,
) -> CompareOutcome {
    let key = keccak256(addr);
    // Quarantined after it was queued (a deferred-reservoir entry): never
    // compared (ADR-0056).
    if node.is_quarantined(&key).await {
        return CompareOutcome::Matched;
    }
    let ours = match node.balance_of(&key).await {
        Ok(v) => v.unwrap_or(0),
        Err(e) => {
            let suffix = match origin {
                CompareOrigin::Sample => "",
                CompareOrigin::Reservoir => {
                    " (this address was a deferred-reservoir entry, ADR-0036 §4)"
                }
                CompareOrigin::Zeroed => {
                    " (this address was a zero-by-absence awaiting confirmation, ADR-0061)"
                }
            };
            let msg = format!("verified read during reconcile failed: {e}{suffix}");
            node.halt(HaltKind::Reconcile, &msg);
            return CompareOutcome::Halted(msg);
        }
    };
    if ours != reference {
        let recheck = confirm.balance_at(addr, n).await;
        let ours_again = node.balance_of(&key).await;
        let detail = match (&recheck, &ours_again) {
            (Ok(r2), Ok(o2)) if o2.unwrap_or(0) == *r2 => {
                degraded(&format!(
                    "reconcile at block {n} for 0x{}: a mismatch (store {ours} wei, independent provider \
                     {reference} wei) cleared on re-check (both now {r2} wei) — treated as a transient \
                     provider disagreement, not a halt; if this repeats, investigate the reference provider",
                    hex20(addr)
                ));
                return CompareOutcome::Matched;
            }
            (Ok(r2), Ok(o2)) => format!(
                "persisted on re-check (store {} wei, provider {r2} wei)",
                o2.unwrap_or(0)
            ),
            (Err(e), _) => {
                format!("the re-check fetch failed ({e}), so the mismatch could not be cleared")
            }
            (_, Err(e)) => format!("the re-check read of our own store failed ({e})"),
        };
        let suffix = match origin {
            CompareOrigin::Sample => "",
            CompareOrigin::Reservoir => {
                " — this address was a deferred-reservoir entry (ADR-0036 §4), verified at the current checkpoint's block"
            }
            CompareOrigin::Zeroed => {
                " — this address was zeroed by omission in the feed's trace and applied without a confirmation (ADR-0061), verified at the current checkpoint's block"
            }
        };
        let msg = format!(
            "reconcile MISMATCH at block {n} for 0x{}: store says {ours} wei, independent provider says {reference} wei{suffix}; {detail}",
            hex20(addr)
        );
        node.halt(HaltKind::Reconcile, &msg);
        return CompareOutcome::Halted(msg);
    }
    CompareOutcome::Matched
}

/// Human-readable "time since the last successful reconcile comparison",
/// shared by the dark and deferred log lines (ADR-0036) — both need
/// exactly the same "how stale is the backstop" framing.
fn since_last_success(health: &ReconcileHealth) -> String {
    if health.last_success_unix == 0 {
        "no successful comparison yet this run".to_string()
    } else {
        let elapsed = unix_now().saturating_sub(health.last_success_unix);
        format!(
            "{} since the last one, at block {}",
            format_duration_secs(elapsed),
            health.last_success_block
        )
    }
}

/// Reports a long reconcile dark/deferred streak once `health.consecutive_dark`
/// crosses a [`DARK_ESCALATION_THRESHOLD`] multiple ([`should_escalate`]) —
/// shared by the dark and deferred paths (ADR-0036): a deferred checkpoint
/// counts toward the same streak.
///
/// Never `CRITICAL` (ADR-0053): the backstop being dark does not stop
/// following or answering, so it is a [`degraded`] line — and `GET
/// /healthz` carries the same fact as `degraded=reconcile_dark` /
/// `reconcile_catchup`. A streak made *only* of deferrals is the expected
/// shape of every deep catch-up (the live log once held 295 `CRITICAL`
/// lines of it, which is how a real one gets missed): that gets a single
/// informational line when the streak first reaches the threshold and is
/// not repeated.
fn maybe_escalate(health: &ReconcileHealth, reconcile_every: u64) {
    if !should_escalate(health.consecutive_dark) {
        return;
    }
    let blocks_dark = health.consecutive_dark.saturating_mul(reconcile_every);
    if health.consecutive_deferred >= health.consecutive_dark {
        // A deferred checkpoint never sends a request (see the `Deferred`
        // branch in `reconcile_at`), so blaming the reference provider for
        // a run of them would be simply false.
        if health.consecutive_dark == DARK_ESCALATION_THRESHOLD {
            logln!(
                "risepir-rpc mainnet: INFO: reconcile: catch-up: the last {} checkpoint(s) (~{blocks_dark} blocks) \
                 were all DEFERRED, not failed — this deployment is further behind the finalized head than the \
                 keyless reference provider serves, so no request has been sent to it. This is the expected \
                 shape of a deep catch-up (a re-bootstrap, or a long outage) and clears by itself once the \
                 replay reaches the provider's window; the ingest path is unverified until then. Not repeated.",
                health.consecutive_dark
            );
        }
        return;
    }
    let cause = if health.consecutive_deferred > 0 {
        "that streak mixes deferred checkpoints (too far behind the reference provider to ask) with \
         attempted-and-failed ones, so both catch-up lag and a provider problem are in play"
    } else {
        "every checkpoint in that streak attempted at least one comparison and every attempt failed \
         — the independent reconcile provider appears unavailable"
    };
    degraded(&format!(
        "the reconcile integrity backstop has been dark for {} checkpoint(s) (~{blocks_dark} blocks) — \
         no cross-provider comparison has succeeded since block {} — {cause}; following continues \
         regardless (a third-party outage must not become this deployment's outage), but the ingest \
         path is running unverified until this clears",
        health.consecutive_dark, health.last_success_block
    ));
}

/// First cross-check block `n` against the reference's own copy of it
/// ([`crosscheck_block`], ADR-0060): a confirmed mismatch halts before any
/// sampling, a `null`/failed/slow reference is dark and sampling goes on.
/// Then diff a random sample of block `n`'s own touched accounts against the
/// independent provider at height `n` ([`pick_samples`], ADR-0059: `samples`
/// uniform draws from the deduplicated touched set, plus one withdrawal
/// recipient in complete mode), classify the checkpoint
/// ([`classify_checkpoint`]), record it into `node`'s reconcile health
/// ([`risepir_http::NodeState::record_reconcile_checkpoint`]), and log it —
/// every checkpoint, including a dark or deferred one.
///
/// `lag` is `finalized - n` at the moment this block was applied (free —
/// the follow loop already has both). When `lag` exceeds
/// [`RECENT_DEPTH_BLOCKS`] this checkpoint **defers**: no fetch is
/// attempted at all, because that lag means a catch-up replay is under
/// way, which is exactly when the independent provider is known to refuse
/// archive-depth reads (ADR-0036 §3) — attempting anyway is exactly the
/// request storm this ADR exists to stop. A deferred checkpoint is
/// recorded and escalates exactly like a dark one ([`classify_checkpoint`]);
/// its candidates are queued into `reservoir` instead of being fetched, and
/// are verified later (ADR-0036 §4) once checkpoints are no longer
/// deferred.
///
/// Otherwise, up to twice the number of picked samples are attempted
/// ([`sample_reference`], ADR-0036 §1) — bounding a fully-failing
/// checkpoint's request volume without needing the whole ~300-address
/// candidate list to be walked first; a failed fetch is replaced by the next
/// uniformly drawn fallback. A fetch failure is not evidence of
/// anything wrong with *this* deployment; it only marks that sample
/// [`SampleResult::FetchFailed`] (logged verbatim at most
/// [`FailureLogger::VERBATIM_CAP`] times, ADR-0036 §5). A value
/// **mismatch** returns [`ReconcileOutcome::Halted`] — the follow loop stops
/// (an integrity stop: the applied state may be wrong) and logs it
/// `CRITICAL` — whether the mismatch came from a normal candidate or from
/// draining `reservoir`. Everything else, including a checkpoint that is
/// *entirely* dark or deferred, returns [`ReconcileOutcome::Continued`]:
/// see the module docs for why halting on a third party's unavailability is
/// the wrong trade. A prolonged dark-or-deferred streak instead escalates
/// to a `DEGRADED` log at [`DARK_ESCALATION_THRESHOLD`] — loud, but not
/// fatal.
///
/// `reservoir` persists across calls (owned by the follow loop): every
/// blind (dark or deferred) checkpoint's candidates are queued into it
/// (bounded, ADR-0036 §4), and every non-deferred checkpoint additionally
/// drains up to [`RESERVOIR_DRAIN_PER_CHECKPOINT`] of its oldest entries,
/// verified at *this* checkpoint's block `n` — a store-vs-provider
/// comparison is valid at whatever height it actually runs, independent of
/// which earlier block first made the address a candidate.
#[allow(clippy::too_many_arguments)]
async fn reconcile<C: ConfirmSource>(
    confirm: &C,
    node: &Arc<NodeState>,
    n: u64,
    lag: u64,
    block: &FeedBlock<'_>,
    complete: bool,
    samples: usize,
    reconcile_every: u64,
    rng: &mut (impl Rng + Send),
    reservoir: &mut DeferredReservoir,
) -> ReconcileOutcome {
    let (changed, credited_all) = (block.changed, block.credited);
    // Tx-changed accounts are exact in both modes; credited recipients
    // are only guaranteed tracked in complete mode (in partial mode the
    // withdrawal stratum is empty too).
    let credited: &[(Address, Balance)] = if complete { credited_all } else { &[] };
    let union = dedup_addresses(changed.iter().chain(credited.iter()).map(|(a, _)| *a));
    // A quarantined key has no trustworthy slot (ADR-0056): the store would
    // read `0` for an unplaced key and another account's balance for an
    // alias, so comparing it against the reference would halt a healthy
    // deployment. Never sampled.
    let mut candidates = Vec::with_capacity(union.len());
    let mut kept: HashSet<Address> = HashSet::with_capacity(union.len());
    for a in union {
        if !node.is_quarantined(&keccak256(&a)).await {
            kept.insert(a);
            candidates.push(a);
        }
    }
    let credited_pool = dedup_addresses(
        credited
            .iter()
            .map(|(a, _)| *a)
            .filter(|a| kept.contains(a)),
    );
    let candidate_count = candidates.len();

    // Deferred: decided from `lag` alone, via the same pure classifier the
    // non-deferred path uses below — no fetch is attempted on this branch.
    if let CheckpointOutcome::Deferred { lag } = classify_checkpoint(candidate_count, &[], lag) {
        reservoir.insert_many(candidates);
        node.set_reservoir_len(reservoir.len() as u64);

        let health = node.record_reconcile_checkpoint(n, 0, true, true);
        let since_success = since_last_success(&health);
        logln!(
            "risepir-rpc mainnet: reconcile: block {n}: deferred — {lag} block(s) behind the finalized head, \
             deeper than the independent provider serves without a token (dark checkpoint #{} in a row); {since_success}",
            health.consecutive_dark
        );
        maybe_escalate(&health, reconcile_every);
        return ReconcileOutcome::Continued;
    }

    // The whole-block cross-check comes first (ADR-0060): it is the one
    // deterministic check, and it counts against the checkpoint's deadline.
    let deadline = tokio::time::Instant::now() + RECONCILE_CHECKPOINT_DEADLINE;
    match crosscheck_block(confirm, node, n, block, deadline).await {
        Err(msg) => return ReconcileOutcome::Halted(msg),
        Ok(result) => {
            let health = node.record_block_check(result);
            note_block_check(&health, result, n, block);
        }
    }

    // Zeros applied without a reference confirmation come first (ADR-0061):
    // they are the likeliest wrong values in the store, and each is compared
    // at *this* block, which is as sound as at the block that zeroed it (a
    // later correct value simply matches). One unreachable reference ends
    // the drain rather than burning a timeout per address.
    for _ in 0..PRIORITY_DRAIN_PER_CHECKPOINT {
        let Some(addr) = reservoir.pop_priority() else {
            break;
        };
        if tokio::time::Instant::now() >= deadline {
            logln!(
                "risepir-rpc mainnet: reconcile: block {n}: checkpoint deadline ({}s) reached; \
                 deferring the rest of the zero-by-absence confirmations",
                RECONCILE_CHECKPOINT_DEADLINE.as_secs()
            );
            reservoir.requeue_priority(addr);
            break;
        }
        match confirm.balance_at(&addr, n).await {
            Err(e) => {
                logln!(
                    "risepir-rpc mainnet: reconcile: zero-by-absence confirmation for 0x{} at {n} \
                     failed ({e}); requeued",
                    hex20(&addr)
                );
                reservoir.requeue_priority(addr);
                break;
            }
            Ok(reference) => {
                match compare_one(confirm, node, &addr, n, reference, CompareOrigin::Zeroed).await {
                    CompareOutcome::Matched => node.record_zeroed(ZeroedTally {
                        confirmed: 1,
                        ..ZeroedTally::default()
                    }),
                    CompareOutcome::Halted(msg) => {
                        node.record_zeroed(ZeroedTally {
                            contradicted: 1,
                            ..ZeroedTally::default()
                        });
                        node.set_zeroed_priority_len(reservoir.priority_len() as u64);
                        return ReconcileOutcome::Halted(msg);
                    }
                }
            }
        }
    }
    node.set_zeroed_priority_len(reservoir.priority_len() as u64);

    let (picked, want) = pick_samples(rng, &candidates, &credited_pool, samples);
    let budget = want.saturating_mul(2);
    let outcomes = sample_reference(confirm, n, &picked, want, budget, deadline).await;

    let mut failures = FailureLogger::new();
    let mut results: Vec<SampleResult> = Vec::with_capacity(outcomes.len());
    for (addr, outcome) in picked.iter().zip(outcomes.iter()) {
        match outcome {
            Err(e) => {
                failures.log(addr, n, e);
                results.push(SampleResult::FetchFailed);
            }
            Ok(reference) => {
                match compare_one(confirm, node, addr, n, *reference, CompareOrigin::Sample).await {
                    CompareOutcome::Matched => results.push(SampleResult::Matched),
                    CompareOutcome::Halted(msg) => {
                        failures.finish();
                        return ReconcileOutcome::Halted(msg);
                    }
                }
            }
        }
    }
    failures.finish();

    let outcome = classify_checkpoint(candidate_count, &results, lag);
    let (record_checked, dark) = match outcome {
        CheckpointOutcome::Empty => (0, false),
        CheckpointOutcome::Success { checked } => (checked, false),
        CheckpointOutcome::Dark { .. } => (0, true),
        CheckpointOutcome::Deferred { .. } => {
            unreachable!("lag <= RECENT_DEPTH_BLOCKS was already established above")
        }
    };
    let health = node.record_reconcile_checkpoint(n, record_checked, dark, false);

    match outcome {
        CheckpointOutcome::Empty => {
            logln!("risepir-rpc mainnet: reconcile at block {n}: no candidate accounts to check (empty block)");
        }
        CheckpointOutcome::Success { checked } => {
            logln!("risepir-rpc mainnet: reconcile at block {n}: {checked} account(s) exact vs independent provider");
        }
        CheckpointOutcome::Dark { attempted } => {
            let since_success = since_last_success(&health);
            logln!(
                "risepir-rpc mainnet: reconcile: WARNING: block {n}: {attempted} fetch(es) attempted against the \
                 independent provider, {attempted} failed (dark checkpoint #{} in a row); {since_success}",
                health.consecutive_dark
            );
            maybe_escalate(&health, reconcile_every);
        }
        CheckpointOutcome::Deferred { .. } => {
            unreachable!("lag <= RECENT_DEPTH_BLOCKS was already established above")
        }
    }

    // Drain the deferred reservoir (ADR-0036 §4): this checkpoint ran
    // normally (not deferred), so a couple of backlog addresses from an
    // earlier blind spell get a chance to verify at *this* block's height.
    let had_entries = !reservoir.is_empty();
    let mut deadline_logged = false;
    for addr in reservoir.pop_front_up_to(RESERVOIR_DRAIN_PER_CHECKPOINT) {
        // Past the checkpoint deadline (ADR-0057): put the address back
        // untouched instead of fetching — nothing popped is ever lost.
        if tokio::time::Instant::now() >= deadline {
            if !deadline_logged {
                logln!(
                    "risepir-rpc mainnet: reconcile: block {n}: checkpoint deadline ({}s) reached; \
                     deferring the rest of the reservoir drain",
                    RECONCILE_CHECKPOINT_DEADLINE.as_secs()
                );
                deadline_logged = true;
            }
            reservoir.requeue(addr);
            continue;
        }
        match confirm.balance_at(&addr, n).await {
            Err(e) => {
                logln!(
                    "risepir-rpc mainnet: reconcile: deferred-reservoir fetch for 0x{} at {n} failed ({e}); requeued",
                    hex20(&addr)
                );
                reservoir.requeue(addr);
            }
            Ok(reference) => {
                match compare_one(confirm, node, &addr, n, reference, CompareOrigin::Reservoir)
                    .await
                {
                    CompareOutcome::Matched => node.record_reservoir_check(),
                    CompareOutcome::Halted(msg) => {
                        node.set_reservoir_len(reservoir.len() as u64);
                        return ReconcileOutcome::Halted(msg);
                    }
                }
            }
        }
    }
    node.set_reservoir_len(reservoir.len() as u64);
    if had_entries && reservoir.is_empty() {
        logln!(
            "risepir-rpc mainnet: reconcile: deferred reservoir drained to empty — every address queued during a \
             blind checkpoint has now been verified"
        );
    }

    ReconcileOutcome::Continued
}

/// `Hh`/`Mm`/`Ss`-style duration for log lines — this module's only
/// consumer is the dark-checkpoint warning above.
fn format_duration_secs(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// [`unix_now`], in milliseconds — `--block-metrics-csv`'s
/// `applied_at_unix_ms` column, the only caller that needs sub-second
/// resolution.
fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// `CRITICAL` is reserved for what stops following, stops answering, or
/// detects corruption — a log alert on it must be (nearly) false-positive
/// free (ADR-0053).
pub(crate) fn critical(msg: &str) {
    logln!("risepir-rpc mainnet: CRITICAL: {msg}");
}

/// `DEGRADED`: following and answering continue, but a safety net is
/// down or a dependency is unhealthy — worth an operator's attention, not a
/// page. The same facts appear in `GET /healthz`'s `degraded=` line.
fn degraded(msg: &str) {
    logln!("risepir-rpc mainnet: DEGRADED: {msg}");
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex20(bytes: &[u8; 20]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    //! Pure, network-free tests for the reconcile checkpoint's own
    //! classification and escalation logic (ADR-0027) — no `RpcClient`, no
    //! `NodeState`, no tokio runtime: just the decision functions
    //! `reconcile` itself delegates to. This is deliberately the shape
    //! `docs/deploy.md`'s "silently unavailable" incident calls for: the
    //! bug was in the *classification*, and classification is exactly what
    //! is exercised here without needing a live network dependency in
    //! `cargo test`.
    use super::*;

    /// The client policy checks a setup bundle's `value_bits` against its own
    /// codec (ADR-0062). The deployed server codec must be that same codec,
    /// or every honest bundle would be refused.
    #[test]
    fn value_codec_is_the_client_policys_codec() {
        assert_eq!(
            value_codec(),
            risepir_http::wire::ClientPolicy::deployed().value_codec
        );
    }

    // ── classify_checkpoint ──────────────────────────────────────────────

    /// The failure mode this whole change exists to catch: every attempted
    /// comparison failed. Must classify as `Dark`, never `Success` — the
    /// old `if checked > 0` gate silently treated this the same as "nothing
    /// to check".
    #[test]
    fn all_fetches_failed_classifies_as_dark_not_success() {
        let results = [
            SampleResult::FetchFailed,
            SampleResult::FetchFailed,
            SampleResult::FetchFailed,
        ];
        let outcome = classify_checkpoint(3, &results, 0);
        assert_eq!(outcome, CheckpointOutcome::Dark { attempted: 3 });
    }

    /// A block with no candidate accounts at all (nothing touched worth
    /// sampling) must classify as `Empty`, never `Dark` — an empty block is
    /// not evidence that anything failed.
    #[test]
    fn no_candidates_classifies_as_empty() {
        let outcome = classify_checkpoint(0, &[], 0);
        assert_eq!(outcome, CheckpointOutcome::Empty);
    }

    /// `Empty` is decided from the candidate count, not from whether any
    /// `results` happen to be present — a checkpoint that genuinely had
    /// zero candidates can never produce a non-empty `results` slice in
    /// practice, but the function must not accidentally key off
    /// `results.is_empty()` instead of `candidates == 0` (that would make
    /// "candidates present but a misconfigured zero sample cap attempted
    /// none" silently read as `Empty` too — still not `Dark`, but for the
    /// wrong reason. Pin the actual contract: candidate count decides.
    #[test]
    fn empty_classification_is_keyed_on_candidate_count() {
        assert_eq!(
            classify_checkpoint(0, &[SampleResult::Matched], 0),
            CheckpointOutcome::Empty
        );
    }

    /// At least one completed comparison, even amid failures, is `Success`
    /// — a mismatch (which never becomes a `SampleResult`) would already
    /// have short-circuited `reconcile` before classification runs, so any
    /// `Matched` here is trustworthy.
    #[test]
    fn one_match_among_failures_is_success_with_exact_count() {
        let results = [
            SampleResult::FetchFailed,
            SampleResult::Matched,
            SampleResult::FetchFailed,
            SampleResult::Matched,
        ];
        let outcome = classify_checkpoint(4, &results, 0);
        assert_eq!(outcome, CheckpointOutcome::Success { checked: 2 });
    }

    // ── classify_checkpoint: Deferred (ADR-0036 §3) ─────────────────────

    /// Lag beyond `RECENT_DEPTH_BLOCKS` classifies as `Deferred`,
    /// regardless of candidates/results — `reconcile` never attempts a
    /// fetch once it sees this, so `results` is always empty in practice,
    /// but the classifier itself must not depend on that being true: even
    /// a `Matched` result present must not override `Deferred`.
    #[test]
    fn lag_beyond_recent_depth_classifies_as_deferred_regardless_of_results() {
        let lag = RECENT_DEPTH_BLOCKS + 1;
        assert_eq!(
            classify_checkpoint(5, &[], lag),
            CheckpointOutcome::Deferred { lag }
        );
        assert_eq!(
            classify_checkpoint(5, &[SampleResult::Matched], lag),
            CheckpointOutcome::Deferred { lag },
            "deferred must take priority over any results that happen to be present"
        );
    }

    /// Lag exactly at the threshold is NOT deferred (only strictly beyond
    /// it) — pins the boundary rather than leaving `>` vs `>=` ambiguous.
    #[test]
    fn lag_exactly_at_threshold_is_not_deferred() {
        assert_eq!(
            classify_checkpoint(0, &[], RECENT_DEPTH_BLOCKS),
            CheckpointOutcome::Empty
        );
        assert_eq!(
            classify_checkpoint(3, &[SampleResult::Matched], RECENT_DEPTH_BLOCKS),
            CheckpointOutcome::Success { checked: 1 }
        );
    }

    /// Zero lag (fully caught up) behaves exactly as pre-ADR-0036 — the
    /// default/common case must be unaffected by the new parameter.
    #[test]
    fn zero_lag_is_never_deferred() {
        assert_eq!(classify_checkpoint(0, &[], 0), CheckpointOutcome::Empty);
    }

    // ── should_escalate ──────────────────────────────────────────────────

    /// No escalation below the threshold, ever.
    #[test]
    fn escalation_does_not_fire_before_threshold() {
        for n in 0..DARK_ESCALATION_THRESHOLD {
            assert!(
                !should_escalate(n),
                "must not escalate at consecutive_dark={n}"
            );
        }
    }

    /// Fires at exactly the threshold.
    #[test]
    fn escalation_fires_at_threshold() {
        assert!(should_escalate(DARK_ESCALATION_THRESHOLD));
    }

    /// Re-fires at every further multiple (the operator keeps getting
    /// paged through a prolonged outage) but not on the checkpoints in
    /// between — a single log line at the threshold and then silence
    /// forever would under-alert; one every checkpoint would spam.
    #[test]
    fn escalation_repeats_periodically_not_on_every_checkpoint() {
        assert!(should_escalate(2 * DARK_ESCALATION_THRESHOLD));
        assert!(should_escalate(3 * DARK_ESCALATION_THRESHOLD));
        for offset in 1..DARK_ESCALATION_THRESHOLD {
            assert!(
                !should_escalate(DARK_ESCALATION_THRESHOLD + offset),
                "must not re-fire at consecutive_dark={}",
                DARK_ESCALATION_THRESHOLD + offset
            );
        }
    }

    // `PatchStats` is deliberately free of `RpcFeed`/any network type (see
    // its own docs), so every test here is pure arithmetic — no live feed,
    // no network, no tokio runtime required.

    #[test]
    fn patch_stats_default_is_an_empty_window() {
        let stats = PatchStats::default();
        assert_eq!(stats.count, 0);
        assert_eq!(stats.min, None);
        assert_eq!(stats.max, None);
        assert_eq!(stats.mean_ms(), 0.0);
        assert_eq!(stats.mean_k(), 0.0);
    }

    #[test]
    fn patch_stats_aggregates_count_mean_min_max_and_k() {
        let mut stats = PatchStats::default();
        stats.record(Duration::from_millis(10), 100);
        stats.record(Duration::from_millis(30), 200);
        stats.record(Duration::from_millis(20), 300);

        assert_eq!(stats.count, 3);
        assert_eq!(stats.min, Some(Duration::from_millis(10)));
        assert_eq!(stats.max, Some(Duration::from_millis(30)));
        // mean = (10 + 30 + 20) / 3 = 20 ms
        assert!(
            (stats.mean_ms() - 20.0).abs() < 1e-9,
            "mean_ms = {}",
            stats.mean_ms()
        );
        // mean K = (100 + 200 + 300) / 3 = 200
        assert!(
            (stats.mean_k() - 200.0).abs() < 1e-9,
            "mean_k = {}",
            stats.mean_k()
        );
    }

    #[test]
    fn patch_stats_single_sample_has_matching_min_max_and_mean() {
        let mut stats = PatchStats::default();
        stats.record(Duration::from_micros(500), 42);

        assert_eq!(stats.count, 1);
        assert_eq!(stats.min, Some(Duration::from_micros(500)));
        assert_eq!(stats.max, Some(Duration::from_micros(500)));
        assert!((stats.mean_ms() - 0.5).abs() < 1e-9);
        assert!((stats.mean_k() - 42.0).abs() < 1e-9);
    }

    #[test]
    fn log_patch_stats_does_not_panic_on_a_populated_or_empty_window() {
        // Nothing here inspects the printed line itself (the arithmetic it
        // prints is exactly what the aggregation tests above already
        // check); this just proves the formatting call is safe to make,
        // including on the `count == 0` case the follow loop never
        // actually reaches but this function should not choke on either.
        let mut stats = PatchStats::default();
        log_patch_stats(0, &stats);
        stats.record(Duration::from_millis(7), 12);
        log_patch_stats(300, &stats);
    }

    // ── ADR-0036: attempt budget, deferral, reservoir ───────────────────
    //
    // Everything below is exercised without a network or a live `NodeState`
    // — [`ConfirmSource`] is what makes that possible: `sample_reference`
    // only ever needs *some* implementation, and a stub costs nothing.

    /// Distinct, deterministic test addresses — `Address` is `[u8; 20]`, so
    /// a plain-repeated byte only gives 256 distinct values, not enough to
    /// exceed [`DEFERRED_RESERVOIR_CAP`]; encode `i` into the low bytes
    /// instead.
    fn addr_for(i: u32) -> Address {
        let mut a = [0u8; 20];
        a[..4].copy_from_slice(&i.to_le_bytes());
        a
    }

    /// A feed block with no transactions and zeroed hashes: for the tests
    /// that exercise sampling, where the reference's block is `null` and the
    /// cross-check is dark.
    fn plain_block<'a>(
        changed: &'a [(Address, Balance)],
        credited: &'a [(Address, Balance)],
    ) -> FeedBlock<'a> {
        FeedBlock {
            hash: [0; 32],
            parent_hash: [0; 32],
            tx_hashes: &[],
            changed,
            credited,
        }
    }

    /// A deadline that never matters to the test using it.
    fn far_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + Duration::from_secs(3600)
    }

    struct AlwaysFails;
    impl ConfirmSource for AlwaysFails {
        async fn block_full(&self, _n: u64) -> Result<Option<ReferenceBlock>, FeedError> {
            Ok(None)
        }
        async fn balance_at(&self, _addr: &Address, _block: u64) -> Result<Balance, FeedError> {
            Err(FeedError::Rpc {
                method: "eth_getBalance".to_string(),
                detail: "stub: always fails".to_string(),
            })
        }
    }

    struct AlwaysSucceeds;
    impl ConfirmSource for AlwaysSucceeds {
        async fn block_full(&self, _n: u64) -> Result<Option<ReferenceBlock>, FeedError> {
            Ok(None)
        }
        async fn balance_at(&self, _addr: &Address, _block: u64) -> Result<Balance, FeedError> {
            Ok(0)
        }
    }

    /// The exact behavior ADR-0036 §1 exists for: a confirm provider that
    /// always fails must stop at the attempt **budget**, never walk the
    /// whole candidate list. Pre-ADR-0036, this would have produced 300
    /// attempts (one `logln!` and one HTTP request each); afterward,
    /// exactly `budget` (16 at the real default `samples = 8`).
    #[tokio::test]
    async fn attempt_budget_bounds_requests_when_every_fetch_fails() {
        let candidates: Vec<Address> = (0..300u32).map(addr_for).collect();
        let samples = 8usize;
        let budget = samples.saturating_mul(2);
        let outcomes = sample_reference(
            &AlwaysFails,
            1,
            &candidates,
            samples,
            budget,
            far_deadline(),
        )
        .await;
        assert_eq!(
            outcomes.len(),
            budget,
            "must stop at the attempt budget ({budget}), not exhaust all {} candidates",
            candidates.len()
        );
        assert!(outcomes.iter().all(Result::is_err));
    }

    /// The other stopping condition: when fetches succeed, sampling stops
    /// once `samples` of them have, well before the (larger) budget.
    #[tokio::test]
    async fn attempt_budget_stops_at_samples_when_fetches_succeed() {
        let candidates: Vec<Address> = (0..300u32).map(addr_for).collect();
        let samples = 8usize;
        let budget = samples.saturating_mul(2);
        let outcomes = sample_reference(
            &AlwaysSucceeds,
            1,
            &candidates,
            samples,
            budget,
            far_deadline(),
        )
        .await;
        assert_eq!(
            outcomes.len(),
            samples,
            "must stop once `samples` fetches have succeeded"
        );
        assert!(outcomes.iter().all(Result::is_ok));
    }

    /// A slow reference provider must not stall the follow loop: once the
    /// checkpoint deadline passes, sampling stops between attempts even
    /// though neither `samples` nor `budget` is reached (ADR-0057, #62).
    /// Paused tokio time makes each stub fetch cost exactly 20 virtual
    /// seconds, so a 50 s deadline admits attempts at t=0, 20, 40 and stops
    /// before the one at t=60.
    #[tokio::test(start_paused = true)]
    async fn sample_reference_stops_at_deadline() {
        struct Slow;
        impl ConfirmSource for Slow {
            async fn block_full(&self, _n: u64) -> Result<Option<ReferenceBlock>, FeedError> {
                Ok(None)
            }
            async fn balance_at(&self, _addr: &Address, _block: u64) -> Result<Balance, FeedError> {
                tokio::time::sleep(Duration::from_secs(20)).await;
                Err(FeedError::Rpc {
                    method: "eth_getBalance".to_string(),
                    detail: "stub: slow failure".to_string(),
                })
            }
        }
        let candidates: Vec<Address> = (0..300u32).map(addr_for).collect();
        let started = tokio::time::Instant::now();
        let deadline = started + Duration::from_secs(50);
        let outcomes = sample_reference(&Slow, 1, &candidates, 8, 16, deadline).await;
        assert_eq!(
            outcomes.len(),
            3,
            "must stop between attempts once the deadline passes, well under the budget of 16"
        );
        assert_eq!(
            started.elapsed(),
            Duration::from_secs(60),
            "an in-flight attempt is finished, never cancelled"
        );
    }

    /// Fewer candidates than either bound: sampling stops when candidates
    /// run out, attempting neither `samples` successes nor the full budget.
    #[tokio::test]
    async fn attempt_budget_stops_early_when_candidates_run_out() {
        let candidates: Vec<Address> = (0..3u32).map(addr_for).collect();
        let outcomes = sample_reference(&AlwaysFails, 1, &candidates, 8, 16, far_deadline()).await;
        assert_eq!(outcomes.len(), 3);
    }

    // ── DeferredReservoir (ADR-0036 §4) ─────────────────────────────────

    #[test]
    fn reservoir_caps_at_capacity_and_keeps_the_earliest_entries() {
        let mut r = DeferredReservoir::default();
        let addrs: Vec<Address> = (0..(DEFERRED_RESERVOIR_CAP as u32 + 50))
            .map(addr_for)
            .collect();
        r.insert_many(addrs.iter().copied());
        assert_eq!(
            r.len(),
            DEFERRED_RESERVOIR_CAP,
            "must not grow past the cap"
        );
        // The FIRST entries are kept, not the last -- no eviction/thrash of
        // already-queued (older) addresses to make room for newer ones.
        assert_eq!(r.pop_front_up_to(1), vec![addr_for(0)]);
    }

    #[test]
    fn reservoir_dedups_on_insert() {
        let mut r = DeferredReservoir::default();
        r.insert_many([addr_for(1), addr_for(1), addr_for(2)]);
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn reservoir_pop_front_is_fifo_and_bounded_by_whats_available() {
        let mut r = DeferredReservoir::default();
        r.insert_many([addr_for(1), addr_for(2), addr_for(3)]);
        assert_eq!(r.pop_front_up_to(2), vec![addr_for(1), addr_for(2)]);
        assert_eq!(r.len(), 1);
        // Asking for more than what remains returns only what's there,
        // rather than panicking or padding.
        assert_eq!(r.pop_front_up_to(5), vec![addr_for(3)]);
        assert!(r.is_empty());
    }

    /// A drain attempt whose fetch fails is requeued at the **end** —
    /// deferred again, not lost ("defer verification, don't skip it"
    /// applies to a reservoir drain too).
    #[test]
    fn reservoir_requeue_puts_the_address_back_at_the_end() {
        let mut r = DeferredReservoir::default();
        r.insert_many([addr_for(1), addr_for(2)]);
        let popped = r.pop_front_up_to(1);
        assert_eq!(popped, vec![addr_for(1)]);
        r.requeue(popped[0]);
        assert_eq!(r.pop_front_up_to(2), vec![addr_for(2), addr_for(1)]);
    }

    // ── FailureLogger (ADR-0036 §5) ──────────────────────────────────────

    /// Counting behavior only (the printed lines themselves are exactly
    /// what the module docs describe and are not worth capturing stderr
    /// to re-verify): the first `VERBATIM_CAP` calls are not suppressed,
    /// everything past that is.
    #[test]
    fn failure_logger_suppresses_past_the_verbatim_cap() {
        let addr = addr_for(0);
        let err = FeedError::Rpc {
            method: "eth_getBalance".to_string(),
            detail: "stub".to_string(),
        };
        let mut logger = FailureLogger::new();
        assert_eq!(
            FailureLogger::VERBATIM_CAP,
            2,
            "test assumes the documented default of 2"
        );
        for _ in 0..5 {
            logger.log(&addr, 1, &err);
        }
        assert_eq!(logger.logged, 2);
        assert_eq!(logger.suppressed, 3);
        logger.finish(); // must not panic; nothing to assert on stderr itself
    }

    #[test]
    fn failure_logger_reports_nothing_suppressed_under_the_cap() {
        let addr = addr_for(0);
        let err = FeedError::Rpc {
            method: "eth_getBalance".to_string(),
            detail: "stub".to_string(),
        };
        let mut logger = FailureLogger::new();
        logger.log(&addr, 1, &err);
        assert_eq!(logger.logged, 1);
        assert_eq!(logger.suppressed, 0);
    }

    // ── ADR-0053: stop funnel, classification, supervisor ───────────────

    /// A tiny real `NodeState` at block `head` holding one account, enough
    /// for `stop_following` (reads the head), `reconcile` (a verified
    /// read) and the supervisor tests.
    async fn tiny_node(head: u64, addr: Address, balance: Balance) -> Arc<NodeState> {
        use ikpir_common::backend::simple::SimpleParams;
        use ikpir_common::pir_params::simple_max_plaintext_bits;
        use ikpir_common::SimplePirBackend;
        use risepir_proto::BlockUpdate;
        use segmented_cuckoo::Segmented2aryScheme;

        let codec = ValueCodec {
            key_tag_bits: 32,
            balance_bits: 96,
            checksum_bits: 16,
        };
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
        let server: RisePirServer<Segmented2aryScheme, SimplePirBackend> =
            RisePirServer::new(store, SimpleConfig::with_lwe_dim(256), codec, 0);
        let node = Arc::new(NodeState::new(server, DeltaRing::new(64), true));
        node.apply_block(&BlockUpdate {
            block: head,
            changes: vec![(keccak256(&addr), balance)],
            credits: vec![],
        })
        .await
        .unwrap();
        node.set_follow_configured(true);
        node
    }

    /// [`tiny_node`] whose server already quarantines `quarantined`.
    async fn tiny_node_quarantining(
        head: u64,
        addr: Address,
        balance: Balance,
        quarantined: Address,
    ) -> Arc<NodeState> {
        use ikpir_common::backend::simple::SimpleParams;
        use ikpir_common::pir_params::simple_max_plaintext_bits;
        use ikpir_common::SimplePirBackend;
        use risepir_proto::BlockUpdate;
        use segmented_cuckoo::Segmented2aryScheme;

        let codec = ValueCodec {
            key_tag_bits: 32,
            balance_bits: 96,
            checksum_bits: 16,
        };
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
        let mut server: RisePirServer<Segmented2aryScheme, SimplePirBackend> =
            RisePirServer::new(store, SimpleConfig::with_lwe_dim(256), codec, 0);
        server.set_quarantine(Quarantine::from_keys([keccak256(&quarantined)]).unwrap());
        let node = Arc::new(NodeState::new(server, DeltaRing::new(64), true));
        node.apply_block(&BlockUpdate {
            block: head,
            changes: vec![(keccak256(&addr), balance)],
            credits: vec![],
        })
        .await
        .unwrap();
        node.set_follow_configured(true);
        node
    }

    /// The classification every `apply_block` stop site relies on: only a
    /// corrupt *stored* value is an integrity stop; every other rejection
    /// left the store untouched (the apply is all-or-nothing, #57), so the
    /// store is consistent at head and the stop is merely `Dead`.
    #[test]
    fn apply_errors_classify_dead_unless_the_stored_state_is_corrupt() {
        use risepir_server::ServerError as E;
        assert_eq!(
            classify_apply_error(&E::CorruptStoredValue),
            StopKind::Integrity
        );
        for e in [
            E::TableFull,
            E::QuarantineFull,
            E::NonMonotonicBlock {
                current: 2,
                attempted: 1,
            },
            E::FingerprintAmbiguity { shadowed: true },
            E::FingerprintAmbiguity { shadowed: false },
            E::Store("x".to_string()),
        ] {
            assert_eq!(classify_apply_error(&e), StopKind::Dead, "{e}");
        }
    }

    // ── parent-hash linkage (ADR-0058) ──────────────────────────────────

    fn fetched_with_parent(parent: u8) -> FetchedBlock {
        FetchedBlock {
            update: risepir_proto::BlockUpdate {
                block: 2,
                changes: Vec::new(),
                credits: Vec::new(),
            },
            changed: Vec::new(),
            zeroed: Vec::new(),
            credited: Vec::new(),
            hash: [0xee; 32],
            parent_hash: [parent; 32],
            tx_hashes: Vec::new(),
        }
    }

    #[test]
    fn first_block_after_start_is_not_linked_to_anything() {
        assert_eq!(
            check_link(None, &fetched_with_parent(0x99), 0),
            LinkResult::Link
        );
    }

    #[test]
    fn matching_parent_hash_links() {
        assert_eq!(
            check_link(Some([0x11; 32]), &fetched_with_parent(0x11), 0),
            LinkResult::Link
        );
        // Strikes from an earlier attempt do not matter once it links.
        assert_eq!(
            check_link(Some([0x11; 32]), &fetched_with_parent(0x11), 2),
            LinkResult::Link
        );
    }

    #[test]
    fn mismatching_parent_hash_is_retried_and_counted() {
        assert_eq!(
            check_link(Some([0x11; 32]), &fetched_with_parent(0x22), 0),
            LinkResult::Retry(1)
        );
        assert_eq!(
            check_link(Some([0x11; 32]), &fetched_with_parent(0x22), 1),
            LinkResult::Retry(2)
        );
    }

    #[test]
    fn three_consecutive_mismatches_end_in_an_integrity_stop() {
        let f = fetched_with_parent(0x22);
        let mut strikes = 0;
        let mut results = Vec::new();
        for _ in 0..LINK_MAX_STRIKES {
            let r = check_link(Some([0x11; 32]), &f, strikes);
            if let LinkResult::Retry(k) = r {
                strikes = k;
            }
            results.push(r);
        }
        assert_eq!(
            results,
            vec![
                LinkResult::Retry(1),
                LinkResult::Retry(2),
                LinkResult::Integrity(3)
            ]
        );
    }

    #[tokio::test]
    async fn stop_following_records_the_kind_and_reason_and_clears_alive() {
        let node = tiny_node(5, addr_for(1), 10).await;
        assert!(node.health_verdict(unix_now(), 5).healthy());

        stop_following(
            &node,
            None,
            StopKind::Dead,
            "apply_block(6) failed: table is full",
        )
        .await;
        assert_eq!(
            node.follow_exit(),
            Some((
                StopKind::Dead,
                "apply_block(6) failed: table is full".to_string()
            ))
        );
        let v = node.health_verdict(unix_now(), 5);
        assert_eq!(v.unhealthy, vec!["follow_stopped_dead", "follow_not_alive"]);

        // The first stop wins: a later, vaguer report cannot replace it.
        stop_following(&node, None, StopKind::Integrity, "later").await;
        assert_eq!(node.follow_exit().unwrap().0, StopKind::Dead);

        let node = tiny_node(5, addr_for(1), 10).await;
        stop_following(&node, None, StopKind::Integrity, "reconcile MISMATCH").await;
        assert_eq!(node.follow_exit().unwrap().0, StopKind::Integrity);
        assert!(node
            .health_verdict(unix_now(), 5)
            .unhealthy
            .contains(&"follow_stopped_integrity"));
    }

    /// The reconcile stop site (`return ReconcileOutcome::Halted(..)` →
    /// `stop_following(Integrity, ..)`): a store value that disagrees with
    /// the independent provider halts, carries a message that names the
    /// block and both values, and marks the reconcile health record; an
    /// agreeing one continues.
    #[tokio::test]
    async fn reconcile_mismatch_halts_with_a_cause_and_a_match_continues() {
        struct Reference(Balance);
        impl ConfirmSource for Reference {
            async fn block_full(&self, _n: u64) -> Result<Option<ReferenceBlock>, FeedError> {
                Ok(None)
            }
            async fn balance_at(&self, _a: &Address, _b: u64) -> Result<Balance, FeedError> {
                Ok(self.0)
            }
        }
        let addr = addr_for(7);
        let node = tiny_node(3, addr, 100).await;
        let changed = [(addr, 100u128)];
        let mut reservoir = DeferredReservoir::default();

        let ok = reconcile(
            &Reference(100),
            &node,
            3,
            0,
            &plain_block(&changed, &[]),
            true,
            8,
            1,
            &mut StdRng::seed_from_u64(1),
            &mut reservoir,
        )
        .await;
        assert!(matches!(ok, ReconcileOutcome::Continued));
        assert!(!node.reconcile_health().halted);

        let bad = reconcile(
            &Reference(999),
            &node,
            3,
            0,
            &plain_block(&changed, &[]),
            true,
            8,
            1,
            &mut StdRng::seed_from_u64(1),
            &mut reservoir,
        )
        .await;
        match bad {
            ReconcileOutcome::Halted(msg) => {
                assert!(msg.contains("MISMATCH at block 3"), "{msg}");
                assert!(msg.contains("store says 100 wei") && msg.contains("says 999 wei"));
                assert!(!msg.contains("serving stays"), "{msg}");
                assert!(msg.contains("persisted on re-check"), "{msg}");
            }
            ReconcileOutcome::Continued => panic!("a mismatch must halt"),
        }
        assert!(node.reconcile_health().halted);
        // ADR-0054: the same call raised the integrity halt — one source of
        // truth — with the specific cause and the head block.
        assert!(node.is_halted());
        let info = node.halt_info().unwrap();
        assert_eq!(info.kind, HaltKind::Reconcile);
        assert!(
            info.reason.contains("MISMATCH at block 3"),
            "{}",
            info.reason
        );
        assert_eq!(info.block, 3);
    }

    /// A stub reference that answers from a script, one value per call
    /// (`Err` = a failed fetch), and counts its calls.
    struct Scripted {
        answers: std::sync::Mutex<std::collections::VecDeque<Result<Balance, ()>>>,
        calls: std::sync::atomic::AtomicUsize,
    }
    impl Scripted {
        fn new(answers: impl IntoIterator<Item = Result<Balance, ()>>) -> Self {
            Self {
                answers: std::sync::Mutex::new(answers.into_iter().collect()),
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }
        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }
    impl ConfirmSource for Scripted {
        async fn block_full(&self, _n: u64) -> Result<Option<ReferenceBlock>, FeedError> {
            Ok(None)
        }
        async fn balance_at(&self, _a: &Address, _b: u64) -> Result<Balance, FeedError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match self.answers.lock().unwrap().pop_front() {
                Some(Ok(v)) => Ok(v),
                _ => Err(FeedError::Rpc {
                    method: "eth_getBalance".to_string(),
                    detail: "stub: scripted failure".to_string(),
                }),
            }
        }
    }

    async fn reconcile_one(
        confirm: &Scripted,
        node: &Arc<NodeState>,
        addr: Address,
    ) -> ReconcileOutcome {
        let mut reservoir = DeferredReservoir::default();
        reconcile(
            confirm,
            node,
            3,
            0,
            &plain_block(&[(addr, 100u128)], &[]),
            true,
            8,
            1,
            &mut StdRng::seed_from_u64(1),
            &mut reservoir,
        )
        .await
    }

    /// ADR-0054 (R-A §3.3): a mismatch that clears on the re-check — the
    /// provider disagreed once, then agreed with our store — is a DEGRADED
    /// line, not a halt: the deployment keeps answering and following.
    #[tokio::test]
    async fn a_transient_mismatch_that_clears_on_recheck_does_not_halt() {
        let addr = addr_for(7);
        let node = tiny_node(3, addr, 100).await;
        // First fetch: 999 (disagrees). Re-check fetch: 100 (agrees).
        let confirm = Scripted::new([Ok(999), Ok(100)]);
        let out = reconcile_one(&confirm, &node, addr).await;
        assert!(matches!(out, ReconcileOutcome::Continued));
        assert_eq!(confirm.calls(), 2, "exactly one re-check fetch");
        assert!(!node.is_halted());
        assert!(!node.reconcile_health().halted);
        assert!(node.halt_info().is_none());
        // It counted as a completed comparison, not a dark checkpoint.
        assert_eq!(node.reconcile_health().comparisons_total, 1);
    }

    /// A mismatch that persists on the re-check halts (and only after the
    /// re-check — two fetches, not one, not a retry loop).
    #[tokio::test]
    async fn a_persistent_mismatch_halts_after_one_recheck() {
        let addr = addr_for(7);
        let node = tiny_node(3, addr, 100).await;
        let confirm = Scripted::new([Ok(999), Ok(999), Ok(100), Ok(100)]);
        match reconcile_one(&confirm, &node, addr).await {
            ReconcileOutcome::Halted(msg) => {
                assert!(msg.contains("persisted on re-check"), "{msg}");
                assert!(msg.contains("provider 999 wei"), "{msg}");
            }
            ReconcileOutcome::Continued => panic!("a persistent mismatch must halt"),
        }
        assert_eq!(confirm.calls(), 2, "one re-check, no retry loop");
        assert!(node.is_halted());
        assert!(node.reconcile_health().halted);
    }

    /// A mismatch whose re-check fetch *fails* cannot be cleared, so it
    /// halts (fail closed: one disagreeing observation stands).
    #[tokio::test]
    async fn a_mismatch_whose_recheck_fetch_fails_halts() {
        let addr = addr_for(7);
        let node = tiny_node(3, addr, 100).await;
        let confirm = Scripted::new([Ok(999), Err(())]);
        match reconcile_one(&confirm, &node, addr).await {
            ReconcileOutcome::Halted(msg) => {
                assert!(msg.contains("re-check fetch failed"), "{msg}");
            }
            ReconcileOutcome::Continued => panic!("an unclearable mismatch must halt"),
        }
        assert!(node.is_halted());
    }

    /// A matching sample never triggers a re-check fetch (no extra provider
    /// load on the happy path).
    #[tokio::test]
    async fn a_matching_sample_makes_no_recheck_fetch() {
        let addr = addr_for(7);
        let node = tiny_node(3, addr, 100).await;
        let confirm = Scripted::new([Ok(100)]);
        assert!(matches!(
            reconcile_one(&confirm, &node, addr).await,
            ReconcileOutcome::Continued
        ));
        assert_eq!(confirm.calls(), 1);
    }

    /// **#54 tier 2 (ADR-0056).** A quarantined key has no trustworthy slot
    /// (an unplaced key reads `0`, an alias reads another account's
    /// balance), so comparing it against the reference would halt a healthy
    /// deployment. It is never sampled: no fetch, no comparison, no halt —
    /// while the same disagreement for an ordinary key still halts.
    #[tokio::test]
    async fn reconcile_skips_quarantined_key() {
        let held = addr_for(7);
        let quarantined = addr_for(9);
        let node = tiny_node_quarantining(3, held, 100, quarantined).await;

        // The reference says the quarantined account holds 12345 wei; our
        // store (no slot for it) reads 0. Skipped: no fetch, no halt.
        let confirm = Scripted::new([Ok(12_345), Ok(12_345)]);
        let out = reconcile_one(&confirm, &node, quarantined).await;
        assert!(matches!(out, ReconcileOutcome::Continued), "got a halt");
        assert_eq!(confirm.calls(), 0, "a quarantined key is never sampled");
        assert!(!node.is_halted());

        // Control: the identical disagreement for a key that is NOT
        // quarantined is a real mismatch and halts.
        let other = addr_for(11);
        let confirm = Scripted::new([Ok(12_345), Ok(12_345)]);
        let out = reconcile_one(&confirm, &node, other).await;
        assert!(matches!(out, ReconcileOutcome::Halted(_)));
    }

    // ── ADR-0059 (#55): unpredictable sampling ──────────────────────────

    /// A reference that answers `0` for everything (the stores in these
    /// tests hold none of the sampled addresses, which read as `0`) and
    /// records which addresses it was asked about, in order.
    struct Recording {
        seen: std::sync::Mutex<Vec<Address>>,
    }
    impl Recording {
        fn new() -> Self {
            Self {
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }
        fn seen(&self) -> Vec<Address> {
            self.seen.lock().unwrap().clone()
        }
    }
    impl ConfirmSource for Recording {
        async fn block_full(&self, _n: u64) -> Result<Option<ReferenceBlock>, FeedError> {
            Ok(None)
        }
        async fn balance_at(&self, a: &Address, _b: u64) -> Result<Balance, FeedError> {
            self.seen.lock().unwrap().push(*a);
            Ok(0)
        }
    }

    /// One checkpoint at block 3 against a recording reference, seeded.
    async fn checkpoint_seen(
        node: &Arc<NodeState>,
        changed: &[Address],
        credited: &[Address],
        complete: bool,
        samples: usize,
        seed: u64,
    ) -> Vec<Address> {
        let confirm = Recording::new();
        let to_pairs = |v: &[Address]| v.iter().map(|a| (*a, 0u128)).collect::<Vec<_>>();
        let mut reservoir = DeferredReservoir::default();
        let out = reconcile(
            &confirm,
            node,
            3,
            0,
            &plain_block(&to_pairs(changed), &to_pairs(credited)),
            complete,
            samples,
            8,
            &mut StdRng::seed_from_u64(seed),
            &mut reservoir,
        )
        .await;
        assert!(matches!(out, ReconcileOutcome::Continued));
        confirm.seen()
    }

    /// The old selection took the lowest addresses of the (sorted) touched
    /// set; the draw is now uniform over it. 300 sorted candidates, 2 draws
    /// per checkpoint, 10,000 checkpoints from a fixed seed: each index is
    /// expected `10_000 * 2 / 300 = 66.7` times with sigma
    /// `sqrt(10_000 * (2/300) * (1 - 2/300)) = 8.1`. The bound below is 5
    /// sigma (a deterministic seed makes this a fixed outcome, not a flaky
    /// one; the margin only guards against a future seed/algorithm change).
    /// The old first-`k` behaviour gives index 0 and 1 a count of 10,000 and
    /// everything else 0, so it fails by orders of magnitude.
    #[test]
    fn uniform_sampling_is_not_address_ordered() {
        let pool: Vec<Address> = (0..300u32).map(addr_for).collect();
        let mut rng = StdRng::seed_from_u64(0x55_0001);
        let (draws, samples) = (10_000usize, 2usize);
        let mut counts = vec![0usize; pool.len()];
        for _ in 0..draws {
            let (ordered, want) = pick_samples(&mut rng, &pool, &[], samples);
            assert_eq!(want, samples);
            for a in &ordered[..want] {
                counts[pool.iter().position(|p| p == a).unwrap()] += 1;
            }
        }
        let p = samples as f64 / pool.len() as f64;
        let mean = draws as f64 * p;
        let sigma = (draws as f64 * p * (1.0 - p)).sqrt();
        for (i, c) in counts.iter().enumerate() {
            assert!(
                (*c as f64 - mean).abs() < 5.0 * sigma,
                "index {i} drawn {c} times; expected {mean:.1} +/- {:.1}",
                5.0 * sigma
            );
        }
        assert_eq!(counts.iter().sum::<usize>(), draws * samples);
    }

    /// `checkpoint_due` fires with probability `1/every`: 100,000 seeded
    /// blocks land within 5 sigma of `100_000 / every` (sigma 104.6 at
    /// `every = 8`); `1` fires on every block and `0` never fires.
    #[test]
    fn checkpoint_probability_matches_reconcile_every() {
        let mut rng = StdRng::seed_from_u64(0x55_0002);
        let blocks = 100_000u64;
        for every in [2u64, 8, 30] {
            let hits = (0..blocks)
                .filter(|_| checkpoint_due(&mut rng, every))
                .count() as f64;
            let p = 1.0 / every as f64;
            let mean = blocks as f64 * p;
            let sigma = (blocks as f64 * p * (1.0 - p)).sqrt();
            assert!(
                (hits - mean).abs() < 5.0 * sigma,
                "every={every}: {hits} checkpoints, expected {mean:.0} +/- {:.0}",
                5.0 * sigma
            );
        }
        assert!(
            (0..blocks).all(|_| checkpoint_due(&mut rng, 1)),
            "N=1: every block"
        );
        assert!(
            !(0..blocks).any(|_| checkpoint_due(&mut rng, 0)),
            "N=0: never"
        );
    }

    /// The checked blocks are not a function of the height: consecutive
    /// hits are not spaced `every` apart.
    #[test]
    fn checkpoint_blocks_are_not_a_fixed_cadence() {
        let mut rng = StdRng::seed_from_u64(0x55_0003);
        let hits: Vec<u64> = (1..=2_000u64)
            .filter(|_| checkpoint_due(&mut rng, 8))
            .collect();
        let gaps: HashSet<u64> = hits.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(gaps.len() > 4, "gaps {gaps:?} look periodic");
    }

    fn pool_with_credits() -> (Vec<Address>, Vec<Address>) {
        // 300 touched accounts, 16 of which are also withdrawal recipients
        // (spread through the sorted order, not clustered at the front).
        let pool: Vec<Address> = (0..300u32).map(addr_for).collect();
        let credited: Vec<Address> = (0..16usize).map(|i| pool[i * 18 + 5]).collect();
        (pool, credited)
    }

    /// Complete mode: every checkpoint carries exactly one withdrawal
    /// recipient beyond its `samples` draws — over many seeds, with the
    /// recipient never a duplicate of a drawn account.
    #[test]
    fn withdrawal_stratum_is_always_sampled_in_complete_mode() {
        let (pool, credited) = pool_with_credits();
        for seed in 0..2_000u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let (ordered, want) = pick_samples(&mut rng, &pool, &credited, 2);
            assert_eq!(want, 3, "2 uniform draws + 1 withdrawal recipient");
            let primary = &ordered[..want];
            assert_eq!(
                primary.iter().collect::<HashSet<_>>().len(),
                want,
                "distinct"
            );
            assert!(
                primary.iter().any(|a| credited.contains(a)),
                "seed {seed}: no withdrawal recipient among {primary:?}"
            );
            assert!(
                credited.contains(&primary[2]),
                "the stratum draw is a credited address"
            );
        }
    }

    /// Partial mode never samples a withdrawal recipient: `reconcile` hands
    /// the picker an empty `credited` pool, so `want == samples` and no
    /// credited-only address is ever fetched.
    #[tokio::test]
    async fn withdrawal_stratum_is_never_sampled_in_partial_mode() {
        let (pool, _) = pool_with_credits();
        let mut rng = StdRng::seed_from_u64(7);
        let (_, want) = pick_samples(&mut rng, &pool, &[], 2);
        assert_eq!(want, 2);

        // End to end through `reconcile`: recipients disjoint from `changed`
        // (a partial store would not track them), partial mode, many seeds.
        let node = tiny_node(3, addr_for(1_000_000), 100).await;
        let changed: Vec<Address> = (0..50u32).map(addr_for).collect();
        let credited: Vec<Address> = (500..516u32).map(addr_for).collect();
        for seed in 0..100u64 {
            let seen = checkpoint_seen(&node, &changed, &credited, false, 2, seed).await;
            assert_eq!(seen.len(), 2, "partial mode: exactly `samples` fetches");
            assert!(seen.iter().all(|a| !credited.contains(a)), "seed {seed}");
        }
        // Control: the same inputs in complete mode do sample a recipient.
        for seed in 0..100u64 {
            let seen = checkpoint_seen(&node, &changed, &credited, true, 2, seed).await;
            assert_eq!(seen.len(), 3);
            assert!(seen.iter().any(|a| credited.contains(a)), "seed {seed}");
        }
    }

    /// An address in both `changed` and `credited` is one candidate. The old
    /// adjacent-only `Vec::dedup` kept `[A, B, A]` as three, so the checkpoint
    /// fetched `A` twice; now it fetches `A` and `B` once each.
    #[tokio::test]
    async fn duplicate_address_in_changed_and_credited_counts_once() {
        assert_eq!(
            dedup_addresses([addr_for(1), addr_for(2), addr_for(1), addr_for(1)]),
            vec![addr_for(1), addr_for(2)]
        );
        let node = tiny_node(3, addr_for(1_000_000), 100).await;
        let (a, b) = (addr_for(1), addr_for(2));
        let seen = checkpoint_seen(&node, &[a, b], &[a], true, 3, 11).await;
        assert_eq!(
            seen.len(),
            2,
            "two distinct accounts, one fetch each: {seen:?}"
        );
        assert_eq!(seen.iter().collect::<HashSet<_>>().len(), 2);
    }

    /// A quarantined key is never drawn, from either list, whatever the
    /// seed (ADR-0056); the ordinary keys around it still are.
    #[tokio::test]
    async fn quarantined_key_is_never_selected() {
        let held = addr_for(1_000_000);
        let quarantined = addr_for(9);
        let node = tiny_node_quarantining(3, held, 100, quarantined).await;
        let changed = [addr_for(1), quarantined, addr_for(2), addr_for(3)];
        let credited = [quarantined];
        for seed in 0..200u64 {
            let seen = checkpoint_seen(&node, &changed, &credited, true, 8, seed).await;
            assert!(!seen.contains(&quarantined), "seed {seed}: {seen:?}");
            assert_eq!(seen.len(), 3, "the three ordinary accounts are all sampled");
        }
    }

    /// The picked list is `want` primaries followed by distinct fallbacks
    /// (for fetch failures), `2 * want` long at most, with no repeats.
    #[test]
    fn pick_samples_orders_primary_then_distinct_fallbacks() {
        let (pool, credited) = pool_with_credits();
        let mut rng = StdRng::seed_from_u64(3);
        let (ordered, want) = pick_samples(&mut rng, &pool, &credited, 2);
        assert_eq!((want, ordered.len()), (3, 6));
        assert_eq!(ordered.iter().collect::<HashSet<_>>().len(), ordered.len());
        // Fewer candidates than samples: take them all, no more.
        let small: Vec<Address> = (0..2u32).map(addr_for).collect();
        let (ordered, want) = pick_samples(&mut rng, &small, &[], 8);
        assert_eq!((want, ordered.len()), (2, 2));
        // Nothing to pick from.
        assert_eq!(pick_samples(&mut rng, &[], &[], 8), (vec![], 0));
    }

    fn halt_test_saver(name: &str) -> (Arc<StateSaver>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "risepir-mainnet-halt-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.bin");
        let saver = StateSaver::new(
            path.clone(),
            ValueCodec {
                key_tag_bits: 32,
                balance_bits: 96,
                checksum_bits: 16,
            },
            true,
            Duration::from_secs(3600),
            None,
            16,
            None,
            None,
        );
        (Arc::new(saver), path)
    }

    /// The funnel: an Integrity stop halts the node and writes the marker
    /// (kind, reason, block); a Dead stop does neither.
    #[tokio::test]
    async fn stop_following_persists_a_marker_for_integrity_only() {
        let (saver, path) = halt_test_saver("funnel");
        let marker_path = crate::halt::marker_path_for(&path);

        let node = tiny_node(5, addr_for(1), 10).await;
        stop_following(
            &node,
            Some(&saver),
            StopKind::Dead,
            "apply_block(6) failed: table is full",
        )
        .await;
        assert!(!node.is_halted(), "a Dead stop keeps answering");
        assert!(!marker_path.exists(), "a Dead stop persists nothing");

        let node = tiny_node(5, addr_for(1), 10).await;
        stop_following(&node, Some(&saver), StopKind::Integrity, "boom").await;
        assert!(node.is_halted());
        let m = crate::halt::read_marker(&marker_path).unwrap();
        assert_eq!(m.kind, "integrity");
        assert_eq!(m.reason, "boom");
        assert_eq!(m.block, 5);
        assert_eq!(
            crate::halt::check_startup(&path),
            crate::halt::StartupCheck::ClearStale,
            "no state file beside it, so a start would only clear the marker"
        );
        std::fs::write(&path, b"state").unwrap();
        assert!(matches!(
            crate::halt::check_startup(&path),
            crate::halt::StartupCheck::Refuse(_)
        ));
    }

    /// A reconcile halt reaches the marker with its own kind and cause: the
    /// halt `compare_one` raised wins over the funnel's generic one.
    #[tokio::test]
    async fn a_reconcile_halt_persists_its_own_kind_and_cause() {
        let (saver, path) = halt_test_saver("reconcile-marker");
        let addr = addr_for(7);
        let node = tiny_node(3, addr, 100).await;
        let confirm = Scripted::new([Ok(999), Ok(999)]);
        let ReconcileOutcome::Halted(msg) = reconcile_one(&confirm, &node, addr).await else {
            panic!("must halt");
        };
        stop_following(&node, Some(&saver), StopKind::Integrity, &msg).await;
        let m = crate::halt::read_marker(&crate::halt::marker_path_for(&path)).unwrap();
        assert_eq!(m.kind, "reconcile");
        assert!(m.reason.contains("MISMATCH at block 3"), "{}", m.reason);
        assert_eq!(m.block, 3);
    }

    /// A panicking follow task ends in an integrity halt *with* a marker,
    /// through the supervisor.
    #[tokio::test]
    async fn a_panicking_follow_task_halts_and_persists_a_marker() {
        let (saver, path) = halt_test_saver("panic-marker");
        let node = tiny_node(1, addr_for(1), 1).await;
        let handle = tokio::spawn(async { panic!("boom") });
        supervise_follow(node.clone(), Some(saver), handle).await;
        assert!(node.is_halted());
        let m = crate::halt::read_marker(&crate::halt::marker_path_for(&path)).unwrap();
        assert_eq!(m.reason, "follow task panicked");
    }

    /// A panicking follow future ends as an *integrity* stop with
    /// `follow_alive` cleared — a panic can land mid-apply, so the store's
    /// state is unknown. Exercises the production `spawn_supervised_follow`.
    #[tokio::test]
    async fn a_panicking_follow_task_is_recorded_as_an_integrity_stop() {
        let node = tiny_node(1, addr_for(1), 1).await;
        let handle = tokio::spawn(async { panic!("boom") });
        supervise_follow(node.clone(), None, handle).await;
        assert_eq!(
            node.follow_exit(),
            Some((StopKind::Integrity, "follow task panicked".to_string()))
        );
        assert!(!node.health_verdict(unix_now(), 1).healthy());

        // Same, through the spawning entry point (the supervisor is its
        // own task there, so wait for it to land).
        let node = tiny_node(1, addr_for(1), 1).await;
        spawn_supervised_follow(node.clone(), None, async { panic!("boom") });
        for _ in 0..200 {
            if node.follow_exit().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(node.follow_exit().unwrap().0, StopKind::Integrity);
    }

    /// A follow future that simply returns, with nothing recorded, is a bug
    /// the supervisor must surface as `Dead`; one that already recorded its
    /// own stop keeps that more specific reason; a cancelled task (shutdown)
    /// records nothing.
    #[tokio::test]
    async fn supervisor_reports_an_unexpected_return_but_keeps_a_recorded_reason() {
        let node = tiny_node(1, addr_for(1), 1).await;
        let handle = tokio::spawn(async {});
        supervise_follow(node.clone(), None, handle).await;
        assert_eq!(
            node.follow_exit(),
            Some((
                StopKind::Dead,
                "follow loop returned unexpectedly".to_string()
            ))
        );

        let node = tiny_node(1, addr_for(1), 1).await;
        let n2 = node.clone();
        let handle = tokio::spawn(async move {
            stop_following(&n2, None, StopKind::Integrity, "specific").await;
        });
        supervise_follow(node.clone(), None, handle).await;
        assert_eq!(
            node.follow_exit(),
            Some((StopKind::Integrity, "specific".to_string()))
        );

        let node = tiny_node(1, addr_for(1), 1).await;
        let handle = tokio::spawn(std::future::pending::<()>());
        handle.abort();
        supervise_follow(node.clone(), None, handle).await;
        assert_eq!(node.follow_exit(), None);
        assert!(node.health_verdict(unix_now(), 1).healthy());
    }

    // ── ADR-0060 (#55/#61): reference-block cross-check ─────────────────

    /// An honest checkpointed block, owned, so a test can mutate either side.
    #[derive(Clone)]
    struct Fx {
        hash: [u8; 32],
        parent_hash: [u8; 32],
        tx_hashes: Vec<[u8; 32]>,
        changed: Vec<(Address, Balance)>,
        credited: Vec<(Address, Balance)>,
    }

    impl Fx {
        /// Two transactions from `addr_for(1)` / `addr_for(2)` (one touched
        /// account besides: `addr_for(3)`), one 5-gwei withdrawal to
        /// `addr_for(4)` — at height 3, the tiny test node's head.
        fn honest() -> Self {
            Self {
                hash: [0x11; 32],
                parent_hash: [0x22; 32],
                tx_hashes: vec![[0xa1; 32], [0xa2; 32]],
                changed: vec![
                    (addr_for(1), 10),
                    (addr_for(2), 20),
                    (addr_for(3), 30),
                    (addr_for(4), 40),
                ],
                credited: vec![(addr_for(4), 5_000_000_000)],
            }
        }
        fn view(&self) -> FeedBlock<'_> {
            FeedBlock {
                hash: self.hash,
                parent_hash: self.parent_hash,
                tx_hashes: &self.tx_hashes,
                changed: &self.changed,
                credited: &self.credited,
            }
        }
        /// What an honest reference says about the same block.
        fn reference(&self) -> ReferenceBlock {
            ReferenceBlock {
                number: 3,
                hash: self.hash,
                parent_hash: self.parent_hash,
                tx_hashes: self.tx_hashes.clone(),
                senders: vec![addr_for(1), addr_for(2)],
                withdrawals: self.credited.clone(),
            }
        }
    }

    /// A reference whose `block_full` answers from a script, one entry per
    /// call (`Ok(None)` = `null`, `Err` = a failed fetch; exhausted = a
    /// failed fetch), counting calls. Balance fetches always fail, so a
    /// checkpoint's sampling is dark and the cross-check is all that speaks.
    struct BlockScript {
        blocks: std::sync::Mutex<VecDeque<Result<Option<ReferenceBlock>, ()>>>,
        calls: std::sync::atomic::AtomicUsize,
    }
    impl BlockScript {
        fn new(blocks: impl IntoIterator<Item = Result<Option<ReferenceBlock>, ()>>) -> Self {
            Self {
                blocks: std::sync::Mutex::new(blocks.into_iter().collect()),
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }
        fn always(block: ReferenceBlock) -> Self {
            Self::new(std::iter::repeat_n(Ok(Some(block)), 8))
        }
        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }
    impl ConfirmSource for BlockScript {
        async fn balance_at(&self, _a: &Address, _b: u64) -> Result<Balance, FeedError> {
            Err(FeedError::Rpc {
                method: "eth_getBalance".to_string(),
                detail: "stub: no balances".to_string(),
            })
        }
        async fn block_full(&self, _n: u64) -> Result<Option<ReferenceBlock>, FeedError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match self.blocks.lock().unwrap().pop_front() {
                Some(Ok(b)) => Ok(b),
                _ => Err(FeedError::Rpc {
                    method: "eth_getBlockByNumber".to_string(),
                    detail: "stub: scripted failure".to_string(),
                }),
            }
        }
    }

    /// One checkpoint at block 3 of `fx` against `confirm`.
    async fn checkpoint_of(
        confirm: &BlockScript,
        node: &Arc<NodeState>,
        fx: &Fx,
    ) -> ReconcileOutcome {
        let mut reservoir = DeferredReservoir::default();
        reconcile(
            confirm,
            node,
            3,
            0,
            &fx.view(),
            true,
            8,
            1,
            &mut StdRng::seed_from_u64(1),
            &mut reservoir,
        )
        .await
    }

    /// Asserts a checkpoint halted on the block cross-check, with the
    /// failed check named; returns the reason.
    fn assert_halted_on(out: ReconcileOutcome, node: &Arc<NodeState>, check: &str) -> String {
        match out {
            ReconcileOutcome::Halted(msg) => {
                assert!(msg.contains("BLOCK MISMATCH at block 3"), "{msg}");
                assert!(msg.contains(check), "expected `{check}` in: {msg}");
                // Through the same path a value mismatch takes.
                assert!(node.is_halted());
                assert!(node.reconcile_health().halted);
                let info = node.halt_info().unwrap();
                assert_eq!(info.kind, HaltKind::Reconcile);
                assert!(info.reason.contains(check), "{}", info.reason);
                msg
            }
            ReconcileOutcome::Continued => panic!("a `{check}` mismatch must halt"),
        }
    }

    #[tokio::test]
    async fn crosscheck_passes_on_matching_block() {
        let fx = Fx::honest();
        let node = tiny_node(3, addr_for(1), 10).await;
        let confirm = BlockScript::always(fx.reference());
        let out = checkpoint_of(&confirm, &node, &fx).await;
        assert!(matches!(out, ReconcileOutcome::Continued));
        assert_eq!(confirm.calls(), 1, "one block request per checkpoint");
        assert!(!node.is_halted());
        let h = node.reconcile_health();
        assert_eq!((h.block_checks_total, h.block_check_dark), (1, 0));
    }

    /// Only presence is compared for senders: a sender whose balance in
    /// `changed` is whatever a later transaction left it at passes.
    #[test]
    fn sender_presence_not_value_is_what_is_compared() {
        let mut fx = Fx::honest();
        fx.changed[0].1 = 0;
        assert_eq!(cross_check_block(3, &fx.view(), &fx.reference()), Ok(()));
    }

    #[tokio::test]
    async fn crosscheck_halts_on_hash_mismatch() {
        let fx = Fx::honest();
        let node = tiny_node(3, addr_for(1), 10).await;
        let mut bad = fx.reference();
        bad.hash = [0x99; 32];
        let confirm = BlockScript::always(bad);
        let out = checkpoint_of(&confirm, &node, &fx).await;
        let msg = assert_halted_on(out, &node, "hash: feed says 0x1111");
        assert!(msg.contains("persisted on re-fetch"), "{msg}");
        assert_eq!(confirm.calls(), 2, "one re-fetch, no retry loop");
    }

    #[tokio::test]
    async fn crosscheck_halts_on_parent_hash_mismatch() {
        let fx = Fx::honest();
        let node = tiny_node(3, addr_for(1), 10).await;
        let mut bad = fx.reference();
        bad.parent_hash = [0x99; 32];
        let out = checkpoint_of(&BlockScript::always(bad), &node, &fx).await;
        assert_halted_on(out, &node, "parentHash: feed says 0x2222");
    }

    #[tokio::test]
    async fn crosscheck_halts_on_a_reference_body_for_another_height() {
        let fx = Fx::honest();
        let node = tiny_node(3, addr_for(1), 10).await;
        let mut bad = fx.reference();
        bad.number = 4;
        let out = checkpoint_of(&BlockScript::always(bad), &node, &fx).await;
        assert_halted_on(
            out,
            &node,
            "number: the reference's block body is for height 4",
        );
    }

    #[tokio::test]
    async fn crosscheck_halts_on_tx_list_mismatch() {
        // Reordered.
        let fx = Fx::honest();
        let node = tiny_node(3, addr_for(1), 10).await;
        let mut reordered = fx.reference();
        reordered.tx_hashes.reverse();
        let out = checkpoint_of(&BlockScript::always(reordered), &node, &fx).await;
        let msg = assert_halted_on(out, &node, "transactions: feed lists 2");
        assert!(msg.contains("first difference at index 0"), "{msg}");

        // The feed dropped the last transaction.
        let mut fx = Fx::honest();
        let reference = fx.reference();
        fx.tx_hashes.pop();
        let node = tiny_node(3, addr_for(1), 10).await;
        let out = checkpoint_of(&BlockScript::always(reference), &node, &fx).await;
        let msg = assert_halted_on(
            out,
            &node,
            "transactions: feed lists 1 transaction(s), reference 2",
        );
        assert!(msg.contains("prefix"), "{msg}");
    }

    #[tokio::test]
    async fn crosscheck_halts_on_withdrawals_mismatch() {
        // The feed dropped the withdrawal.
        let mut fx = Fx::honest();
        let reference = fx.reference();
        fx.credited.clear();
        let node = tiny_node(3, addr_for(1), 10).await;
        let out = checkpoint_of(&BlockScript::always(reference), &node, &fx).await;
        assert_halted_on(out, &node, "withdrawals: feed lists 0");

        // The feed altered an amount.
        let mut fx = Fx::honest();
        let reference = fx.reference();
        fx.credited[0].1 += 1_000_000_000;
        let node = tiny_node(3, addr_for(1), 10).await;
        let out = checkpoint_of(&BlockScript::always(reference), &node, &fx).await;
        assert_halted_on(
            out,
            &node,
            "withdrawals: feed lists 1 withdrawal(s), reference 1",
        );

        // The feed invented one.
        let mut fx = Fx::honest();
        let reference = fx.reference();
        fx.credited.push((addr_for(9), 7));
        let node = tiny_node(3, addr_for(1), 10).await;
        let out = checkpoint_of(&BlockScript::always(reference), &node, &fx).await;
        assert_halted_on(out, &node, "withdrawals: feed lists 2");
    }

    /// The #55 omission attack: the feed's `changed` set simply lacks an
    /// account the block's transactions touched, so no sample can ever land
    /// on it. The reference names the sender; the checkpoint halts.
    #[tokio::test]
    async fn feed_omitting_a_sender_is_halted() {
        let mut fx = Fx::honest();
        let reference = fx.reference();
        fx.changed.retain(|(a, _)| *a != addr_for(2));
        let node = tiny_node(3, addr_for(1), 10).await;
        let out = checkpoint_of(&BlockScript::always(reference), &node, &fx).await;
        let msg = assert_halted_on(out, &node, "sender completeness: transaction 1");
        assert!(msg.contains(&hex20(&addr_for(2))), "{msg}");
    }

    /// ADR-0054's discipline for the block check: a mismatch the re-fetch
    /// clears is `DEGRADED`, not a halt.
    #[tokio::test]
    async fn transient_reference_mismatch_cleared_by_refetch_does_not_halt() {
        let fx = Fx::honest();
        let node = tiny_node(3, addr_for(1), 10).await;
        let mut bad = fx.reference();
        bad.tx_hashes.pop();
        bad.senders.pop();
        let confirm = BlockScript::new([Ok(Some(bad)), Ok(Some(fx.reference()))]);
        let out = checkpoint_of(&confirm, &node, &fx).await;
        assert!(matches!(out, ReconcileOutcome::Continued));
        assert_eq!(confirm.calls(), 2);
        assert!(!node.is_halted());
        assert_eq!(node.reconcile_health().block_checks_total, 1);
    }

    /// A mismatch that cannot be cleared stays a mismatch, as for values:
    /// the re-fetch returning `null` or failing halts.
    #[tokio::test]
    async fn crosscheck_mismatch_with_unclearable_refetch_halts() {
        for second in [Ok(None), Err(())] {
            let fx = Fx::honest();
            let node = tiny_node(3, addr_for(1), 10).await;
            let mut bad = fx.reference();
            bad.hash = [0x99; 32];
            let confirm = BlockScript::new([Ok(Some(bad)), second]);
            let out = checkpoint_of(&confirm, &node, &fx).await;
            let msg = assert_halted_on(out, &node, "hash: feed says");
            assert!(msg.contains("could not be cleared"), "{msg}");
        }
    }

    /// A reference that does not answer says nothing about the feed: `null`
    /// and a failed fetch are dark, never a halt, and make no re-fetch.
    #[tokio::test]
    async fn reference_null_or_error_is_dark_not_halt() {
        for answer in [Ok(None), Err(())] {
            let fx = Fx::honest();
            let node = tiny_node(3, addr_for(1), 10).await;
            let confirm = BlockScript::new([answer]);
            let out = checkpoint_of(&confirm, &node, &fx).await;
            assert!(matches!(out, ReconcileOutcome::Continued));
            assert_eq!(confirm.calls(), 1, "no re-fetch without a mismatch");
            assert!(!node.is_halted());
            let h = node.reconcile_health();
            assert_eq!((h.block_checks_total, h.block_check_dark), (0, 1));
        }
    }

    /// Over the checkpoint deadline is dark too: paused time makes the stub
    /// reference take 120 virtual seconds against the 60 s deadline.
    #[tokio::test(start_paused = true)]
    async fn reference_over_deadline_is_dark_not_halt() {
        struct Slow;
        impl ConfirmSource for Slow {
            async fn balance_at(&self, _a: &Address, _b: u64) -> Result<Balance, FeedError> {
                Ok(0)
            }
            async fn block_full(&self, _n: u64) -> Result<Option<ReferenceBlock>, FeedError> {
                tokio::time::sleep(Duration::from_secs(120)).await;
                Ok(Some(Fx::honest().reference()))
            }
        }
        let fx = Fx::honest();
        let node = tiny_node(3, addr_for(1), 10).await;
        let mut reservoir = DeferredReservoir::default();
        let out = reconcile(
            &Slow,
            &node,
            3,
            0,
            &fx.view(),
            true,
            8,
            1,
            &mut StdRng::seed_from_u64(1),
            &mut reservoir,
        )
        .await;
        assert!(matches!(out, ReconcileOutcome::Continued));
        assert!(!node.is_halted());
        assert_eq!(node.reconcile_health().block_check_dark, 1);
    }

    /// R-B §3.3 item 8: a run of `null`s for blocks the feed calls
    /// finalized degrades `/healthz` at the threshold; one completed
    /// cross-check clears it; never a halt.
    #[tokio::test]
    async fn reference_behind_counter_degrades_after_threshold() {
        let fx = Fx::honest();
        let node = tiny_node(3, addr_for(1), 10).await;
        for k in 1..=REFERENCE_BEHIND_THRESHOLD {
            let confirm = BlockScript::new([Ok(None)]);
            let out = checkpoint_of(&confirm, &node, &fx).await;
            assert!(matches!(out, ReconcileOutcome::Continued));
            let degraded = node
                .health_verdict(unix_now(), 3)
                .degraded
                .contains(&"reference_behind");
            assert_eq!(
                degraded,
                k >= REFERENCE_BEHIND_THRESHOLD,
                "after {k} null(s)"
            );
        }
        assert_eq!(
            node.reconcile_health().reference_behind,
            REFERENCE_BEHIND_THRESHOLD
        );
        assert!(!node.is_halted());

        let confirm = BlockScript::always(fx.reference());
        checkpoint_of(&confirm, &node, &fx).await;
        assert_eq!(node.reconcile_health().reference_behind, 0);
        assert!(!node
            .health_verdict(unix_now(), 3)
            .degraded
            .contains(&"reference_behind"));
    }

    /// A deferred (catch-up) checkpoint asks the reference nothing.
    #[tokio::test]
    async fn deferred_checkpoint_makes_no_block_request() {
        let fx = Fx::honest();
        let node = tiny_node(3, addr_for(1), 10).await;
        let confirm = BlockScript::always(fx.reference());
        let mut reservoir = DeferredReservoir::default();
        let out = reconcile(
            &confirm,
            &node,
            3,
            RECENT_DEPTH_BLOCKS + 1,
            &fx.view(),
            true,
            8,
            1,
            &mut StdRng::seed_from_u64(1),
            &mut reservoir,
        )
        .await;
        assert!(matches!(out, ReconcileOutcome::Continued));
        assert_eq!(confirm.calls(), 0);
    }

    /// The cross-check compares the FULL withdrawal list even in partial
    /// mode, where sampling's own credited set is empty.
    #[tokio::test]
    async fn partial_mode_still_compares_the_full_withdrawal_list() {
        let mut fx = Fx::honest();
        let reference = fx.reference();
        fx.credited.clear();
        let node = tiny_node(3, addr_for(1), 10).await;
        let mut reservoir = DeferredReservoir::default();
        let out = reconcile(
            &BlockScript::always(reference),
            &node,
            3,
            0,
            &fx.view(),
            false,
            8,
            1,
            &mut StdRng::seed_from_u64(1),
            &mut reservoir,
        )
        .await;
        assert_halted_on(out, &node, "withdrawals: feed lists 0");
    }

    // ── live gate (ADR-0060) ────────────────────────────────────────────

    /// **The false-positive gate.** For recent finalized mainnet blocks, the
    /// feed's block (dRPC, as `RpcFeed` builds it) must pass the full
    /// cross-check against the reference's (publicnode) — hash, parent hash,
    /// transactions, withdrawals and sender completeness. A failure here
    /// would be a false positive in production, and a false positive is an
    /// outage until re-bootstrap. Read-only, sequential, ~20 blocks:
    /// `cargo test -p risepir-rpc --release -- --ignored live_crosscheck`.
    #[tokio::test]
    #[ignore = "live network: dRPC + publicnode"]
    async fn live_crosscheck_passes_on_honest_blocks() {
        const BLOCKS: u64 = 20;
        let feed = RpcFeed::new("https://eth.drpc.org", 1)
            .await
            .expect("connect + chain id 1");
        let reference = RpcClient::new("https://ethereum-rpc.publicnode.com");
        let finalized = feed.finalized().await.expect("finalized");
        let (mut passed, mut failures) = (0u64, Vec::new());
        let (mut txs, mut credited) = (0usize, 0usize);
        for n in (finalized - BLOCKS + 1)..=finalized {
            let fetched = feed.block_update(n).await.expect("feed block_update");
            let r = reference
                .block_full(n)
                .await
                .expect("reference block_full")
                .unwrap_or_else(|| {
                    panic!("the reference has no block {n} (finalized {finalized})")
                });
            let view = FeedBlock {
                hash: fetched.hash,
                parent_hash: fetched.parent_hash,
                tx_hashes: &fetched.tx_hashes,
                changed: &fetched.changed,
                credited: &fetched.credited,
            };
            txs += fetched.tx_hashes.len();
            credited += fetched.credited.len();
            match cross_check_block(n, &view, &r) {
                Ok(()) => passed += 1,
                Err(why) => failures.push(format!("block {n}: {why}")),
            }
        }
        println!(
            "live cross-check: {passed}/{BLOCKS} honest blocks passed ({txs} transactions, \
             {credited} withdrawals) up to finalized {finalized}"
        );
        assert!(failures.is_empty(), "FALSE POSITIVES: {failures:#?}");
    }

    // ── ADR-0061 (#77): a zero inferred from absence needs confirmation ─

    /// A reference whose `eth_getBalance` answers `default` for every
    /// address except those in `overrides`, counting calls (`Err(())` = a
    /// failed fetch). `block_full` is always `null`.
    struct ZeroRef {
        default: Result<Balance, ()>,
        overrides: std::collections::HashMap<Address, Balance>,
        calls: std::sync::atomic::AtomicUsize,
    }
    impl ZeroRef {
        fn answering(default: Result<Balance, ()>) -> Self {
            Self {
                default,
                overrides: std::collections::HashMap::new(),
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }
        fn with(mut self, addr: Address, balance: Balance) -> Self {
            self.overrides.insert(addr, balance);
            self
        }
        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }
    impl ConfirmSource for ZeroRef {
        async fn block_full(&self, _n: u64) -> Result<Option<ReferenceBlock>, FeedError> {
            Ok(None)
        }
        async fn balance_at(&self, a: &Address, _b: u64) -> Result<Balance, FeedError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match (self.overrides.get(a), &self.default) {
                (Some(v), _) => Ok(*v),
                (None, Ok(v)) => Ok(*v),
                (None, Err(())) => Err(FeedError::Rpc {
                    method: "eth_getBalance".to_string(),
                    detail: "stub: reference unavailable".to_string(),
                }),
            }
        }
    }

    fn tally(seen: u64, confirmed: u64, contradicted: u64, unconfirmed: u64) -> ZeroedTally {
        ZeroedTally {
            seen,
            confirmed,
            contradicted,
            unconfirmed,
        }
    }

    async fn gate(
        confirm: &ZeroRef,
        lag: u64,
        zeroed: &[Address],
        credited: &[(Address, Balance)],
        reservoir: &mut DeferredReservoir,
    ) -> ZeroedGate {
        confirm_zeroed(
            confirm,
            7,
            lag,
            zeroed,
            credited,
            &mut StdRng::seed_from_u64(1),
            reservoir,
        )
        .await
    }

    /// Reference says `0`: the block is applied, nothing is queued.
    #[tokio::test(start_paused = true)]
    async fn zeroed_gate_applies_when_the_reference_confirms_zero() {
        let confirm = ZeroRef::answering(Ok(0));
        let mut r = DeferredReservoir::default();
        let out = gate(&confirm, 0, &[addr_for(1), addr_for(2)], &[], &mut r).await;
        assert_eq!(out, ZeroedGate::Apply(tally(2, 2, 0, 0)));
        assert_eq!(confirm.calls(), 2);
        assert_eq!(r.priority_len(), 0);
    }

    /// Reference says non-zero: the feed's zero is contradicted, the block
    /// must not be applied, and nothing is queued (the block never applies).
    /// This is the wrong-zero-served-even-briefly case.
    #[tokio::test(start_paused = true)]
    async fn zeroed_gate_does_not_apply_when_the_reference_contradicts() {
        let confirm = ZeroRef::answering(Ok(0)).with(addr_for(2), 777);
        let mut r = DeferredReservoir::default();
        let out = gate(&confirm, 0, &[addr_for(1), addr_for(2)], &[], &mut r).await;
        assert_eq!(
            out,
            ZeroedGate::Contradicted {
                addr: addr_for(2),
                expected: 0,
                reference: 777
            }
        );
        assert_eq!(r.priority_len(), 0, "a held-back block queues nothing");
    }

    /// The trace cannot see withdrawals, but the reference's post-state
    /// includes them: a zeroed address that also received a withdrawal is
    /// expected to hold exactly the credited amount, not `0`.
    #[tokio::test(start_paused = true)]
    async fn zeroed_gate_expects_the_blocks_withdrawals_on_top_of_zero() {
        let a = addr_for(1);
        let credited = [(a, 5), (addr_for(9), 1), (a, 6)];
        let mut r = DeferredReservoir::default();
        let ok = ZeroRef::answering(Ok(0)).with(a, 11);
        assert_eq!(
            gate(&ok, 0, &[a], &credited, &mut r).await,
            ZeroedGate::Apply(tally(1, 1, 0, 0))
        );
        let bad = ZeroRef::answering(Ok(0));
        assert_eq!(
            gate(&bad, 0, &[a], &credited, &mut r).await,
            ZeroedGate::Contradicted {
                addr: a,
                expected: 11,
                reference: 0
            }
        );
    }

    /// Reference unavailable: following is not stalled (ADR-0027) — the block
    /// applies, the address is queued, and a dark reference is asked once
    /// per block (3 attempts for the first address), not once per address.
    #[tokio::test(start_paused = true)]
    async fn zeroed_gate_applies_and_queues_when_the_reference_errors() {
        let confirm = ZeroRef::answering(Err(()));
        let mut r = DeferredReservoir::default();
        let out = gate(&confirm, 0, &[addr_for(1), addr_for(2)], &[], &mut r).await;
        assert_eq!(out, ZeroedGate::Apply(tally(2, 0, 0, 2)));
        assert_eq!(confirm.calls() as u32, ZEROED_CONFIRM_ATTEMPTS);
        assert_eq!(r.priority_len(), 2);
        assert_eq!(r.pop_priority(), Some(addr_for(1)), "oldest first");
    }

    /// Catch-up (lag beyond the recent-depth bound): the keyless reference
    /// refuses archive reads, so no request is made; apply and queue.
    #[tokio::test(start_paused = true)]
    async fn zeroed_gate_does_not_ask_the_reference_during_catch_up() {
        let confirm = ZeroRef::answering(Ok(999));
        let mut r = DeferredReservoir::default();
        let out = gate(
            &confirm,
            RECENT_DEPTH_BLOCKS + 1,
            &[addr_for(1)],
            &[],
            &mut r,
        )
        .await;
        assert_eq!(out, ZeroedGate::Apply(tally(1, 0, 0, 1)));
        assert_eq!(confirm.calls(), 0);
        assert_eq!(r.priority_len(), 1);
        // At the bound itself the reference is still asked.
        let confirm = ZeroRef::answering(Ok(0));
        let out = gate(&confirm, RECENT_DEPTH_BLOCKS, &[addr_for(1)], &[], &mut r).await;
        assert_eq!(out, ZeroedGate::Apply(tally(1, 1, 0, 0)));
    }

    /// More than the cap: exactly `ZEROED_CONFIRM_CAP` distinct addresses are
    /// confirmed, every other one is queued, none is lost or doubled.
    #[tokio::test(start_paused = true)]
    async fn zeroed_gate_confirms_the_cap_and_queues_the_rest() {
        let zeroed: Vec<Address> = (1..=40).map(addr_for).collect();
        let confirm = ZeroRef::answering(Ok(0));
        let mut r = DeferredReservoir::default();
        let out = gate(&confirm, 0, &zeroed, &[], &mut r).await;
        assert_eq!(
            out,
            ZeroedGate::Apply(tally(40, ZEROED_CONFIRM_CAP as u64, 0, 8))
        );
        assert_eq!(confirm.calls(), ZEROED_CONFIRM_CAP);
        assert_eq!(r.priority_len(), 8);
        let queued: HashSet<Address> = std::iter::from_fn(|| r.pop_priority()).collect();
        assert_eq!(queued.len(), 8);
        assert!(queued.iter().all(|a| zeroed.contains(a)));
    }

    /// A contradiction among the capped addresses still holds the block back.
    #[tokio::test(start_paused = true)]
    async fn zeroed_gate_contradiction_wins_over_an_unavailable_tail() {
        let confirm = ZeroRef::answering(Ok(0)).with(addr_for(1), 3);
        let mut r = DeferredReservoir::default();
        let out = gate(&confirm, 0, &[addr_for(1), addr_for(2)], &[], &mut r).await;
        assert!(matches!(out, ZeroedGate::Contradicted { .. }), "{out:?}");
    }

    /// The priority queue is bounded: past the cap the OLDEST entry goes, the
    /// count is reported, and a duplicate is not queued twice.
    #[test]
    fn priority_queue_is_bounded_and_drops_the_oldest() {
        let mut r = DeferredReservoir::default();
        let all: Vec<Address> = (0..PRIORITY_QUEUE_CAP as u32 + 6).map(addr_for).collect();
        assert_eq!(r.push_priority(all.iter().copied()), 6);
        assert_eq!(r.priority_len(), PRIORITY_QUEUE_CAP);
        assert_eq!(r.pop_priority(), Some(all[6]), "the 6 oldest were dropped");
        // A queued address is not queued twice; room was made by the pop.
        assert_eq!(r.push_priority([all[7]]), 0);
        assert_eq!(r.priority_len(), PRIORITY_QUEUE_CAP - 1);
        // Independent of the deferred reservoir's own queue.
        assert_eq!(r.len(), 0);
    }

    /// Three contradictions of the same height stop following; another
    /// height starts the count over.
    #[test]
    fn zeroed_strikes_count_per_height_and_the_third_is_dead() {
        let mut s = (0, 0);
        assert_eq!(zeroed_strike(&mut s, 10), ZeroedStrike::Retry(1));
        assert_eq!(zeroed_strike(&mut s, 10), ZeroedStrike::Retry(2));
        assert_eq!(zeroed_strike(&mut s, 11), ZeroedStrike::Retry(1));
        assert_eq!(zeroed_strike(&mut s, 11), ZeroedStrike::Retry(2));
        assert_eq!(zeroed_strike(&mut s, 11), ZeroedStrike::Dead(3));
    }

    /// The Dead classification itself: three contradictions, then the stop
    /// funnel, leave the store untouched and unhalted — a `Dead` stop, not an
    /// `Integrity` one (nothing wrong was applied).
    #[tokio::test(start_paused = true)]
    async fn three_contradictions_stop_following_as_dead_with_the_store_untouched() {
        let held = addr_for(7);
        let node = tiny_node(6, held, 100).await;
        let confirm = ZeroRef::answering(Ok(0)).with(addr_for(1), 5);
        let mut r = DeferredReservoir::default();
        let mut strikes = (0, 0);
        let mut last = None;
        for _ in 0..ZEROED_MAX_STRIKES {
            let out = gate(&confirm, 0, &[addr_for(1)], &[], &mut r).await;
            assert!(matches!(out, ZeroedGate::Contradicted { .. }));
            last = Some(zeroed_strike(&mut strikes, 7));
        }
        assert_eq!(last, Some(ZeroedStrike::Dead(ZEROED_MAX_STRIKES)));
        stop_following(&node, None, StopKind::Dead, "block 7: contradicted").await;
        assert_eq!(node.follow_exit().unwrap().0, StopKind::Dead);
        assert!(!node.is_halted(), "nothing wrong was applied");
        assert_eq!(
            node.with_server(|s| s.block()).await,
            6,
            "block 7 not applied"
        );
        assert_eq!(node.balance_of(&keccak256(&held)).await.unwrap(), Some(100));
    }

    /// One checkpoint at block 3 of a block that touched only `held`
    /// (balance 100), with `priority` already queued.
    async fn checkpoint_with_priority(
        confirm: &ZeroRef,
        node: &Arc<NodeState>,
        held: Address,
        priority: &[Address],
        lag: u64,
        reservoir: &mut DeferredReservoir,
    ) -> ReconcileOutcome {
        reservoir.push_priority(priority.iter().copied());
        reconcile(
            confirm,
            node,
            3,
            lag,
            &plain_block(&[(held, 100u128)], &[]),
            true,
            8,
            1,
            &mut StdRng::seed_from_u64(1),
            reservoir,
        )
        .await
    }

    /// The next non-deferred checkpoint confirms queued zeros BEFORE its
    /// ordinary candidates: here the reference contradicts the queued zero, so
    /// the checkpoint halts (after the usual one re-check) without ever
    /// fetching the ordinary candidate.
    #[tokio::test(start_paused = true)]
    async fn a_queued_zero_contradicted_at_the_checkpoint_halts_before_ordinary_samples() {
        let (held, zeroed) = (addr_for(7), addr_for(1));
        let node = tiny_node(3, held, 100).await;
        let confirm = ZeroRef::answering(Ok(100)).with(zeroed, 999);
        let mut r = DeferredReservoir::default();
        match checkpoint_with_priority(&confirm, &node, held, &[zeroed], 0, &mut r).await {
            ReconcileOutcome::Halted(msg) => {
                assert!(msg.contains("persisted on re-check"), "{msg}");
                assert!(msg.contains("zeroed by omission"), "{msg}");
                assert!(msg.contains("provider says 999 wei"), "{msg}");
            }
            ReconcileOutcome::Continued => panic!("a contradicted queued zero must halt"),
        }
        assert_eq!(
            confirm.calls(),
            2,
            "the queued address, then its re-check; nothing else"
        );
        assert!(node.is_halted());
        assert_eq!(node.halt_info().unwrap().kind, HaltKind::Reconcile);
    }

    /// A queued zero the reference confirms leaves the queue and is counted;
    /// the ordinary sample still runs afterwards.
    #[tokio::test(start_paused = true)]
    async fn a_queued_zero_confirmed_at_the_checkpoint_is_drained_and_counted() {
        let (held, zeroed) = (addr_for(7), addr_for(1));
        let node = tiny_node(3, held, 100).await;
        let confirm = ZeroRef::answering(Ok(100)).with(zeroed, 0);
        let mut r = DeferredReservoir::default();
        let out = checkpoint_with_priority(&confirm, &node, held, &[zeroed], 0, &mut r).await;
        assert!(matches!(out, ReconcileOutcome::Continued));
        assert_eq!(r.priority_len(), 0);
        assert_eq!(
            confirm.calls(),
            2,
            "the queued zero, then the ordinary sample"
        );
        let metrics = node.render_metrics().await;
        assert!(
            metrics.contains("risepir_feed_zeroed_confirmed_total 1\n"),
            "{metrics}"
        );
        assert!(
            metrics.contains("risepir_feed_zeroed_priority_queue_len 0\n"),
            "{metrics}"
        );
    }

    /// An unreachable reference keeps the zero queued (nothing popped is
    /// lost) and does not halt; a deferred (catch-up) checkpoint does not
    /// consume the queue at all.
    #[tokio::test(start_paused = true)]
    async fn a_queued_zero_survives_an_unavailable_reference_and_a_deferred_checkpoint() {
        let (held, zeroed) = (addr_for(7), addr_for(1));
        let node = tiny_node(3, held, 100).await;
        let mut r = DeferredReservoir::default();

        let dark = ZeroRef::answering(Err(()));
        let out = checkpoint_with_priority(&dark, &node, held, &[zeroed], 0, &mut r).await;
        assert!(matches!(out, ReconcileOutcome::Continued));
        assert_eq!(r.priority_len(), 1, "requeued, not lost");
        assert!(!node.is_halted());

        let live = ZeroRef::answering(Ok(999));
        let out =
            checkpoint_with_priority(&live, &node, held, &[], RECENT_DEPTH_BLOCKS + 1, &mut r)
                .await;
        assert!(matches!(out, ReconcileOutcome::Continued));
        assert_eq!(live.calls(), 0, "a deferred checkpoint asks nothing");
        assert_eq!(r.priority_len(), 1);
    }

    /// One checkpoint drains at most `PRIORITY_DRAIN_PER_CHECKPOINT`.
    #[tokio::test(start_paused = true)]
    async fn a_checkpoint_drains_at_most_its_priority_budget() {
        let held = addr_for(7);
        let node = tiny_node(3, held, 100).await;
        let queued: Vec<Address> = (100..140).map(addr_for).collect();
        let confirm = ZeroRef::answering(Ok(0)).with(held, 100);
        let mut r = DeferredReservoir::default();
        let out = checkpoint_with_priority(&confirm, &node, held, &queued, 0, &mut r).await;
        assert!(matches!(out, ReconcileOutcome::Continued));
        assert_eq!(r.priority_len(), 40 - PRIORITY_DRAIN_PER_CHECKPOINT);
    }

    /// **The frequency measurement and false-positive gate for ADR-0061.**
    /// Over the most recent finalized mainnet blocks, counts how many
    /// accounts the feed's trace zeroes by absence, and requires that the
    /// independent reference (publicnode) contradicts none of them (a
    /// contradiction here would be either a real tracer bug or a false
    /// positive that holds a block back in production). A zero the reference
    /// is too far behind its head to serve is reported as unconfirmed. Read-only,
    /// sequential: `cargo test -p risepir-rpc --release -- --ignored
    /// live_zeroed_by_absence_scan --nocapture`. The window defaults to 50
    /// blocks; `ZEROED_SCAN_BLOCKS` overrides it.
    #[tokio::test]
    #[ignore = "live network: dRPC + publicnode"]
    async fn live_zeroed_by_absence_scan() {
        let blocks: u64 = std::env::var("ZEROED_SCAN_BLOCKS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(50);
        let feed = RpcFeed::new("https://eth.drpc.org", 1)
            .await
            .expect("connect + chain id 1");
        let reference = RpcClient::new("https://ethereum-rpc.publicnode.com");
        let finalized = feed.finalized().await.expect("finalized");
        let mut rng = StdRng::seed_from_u64(1);
        let mut reservoir = DeferredReservoir::default();
        // Phase 1 (slow: one trace per block): collect every block's zeroed
        // set. Phase 2 confirms newest first, because the keyless reference
        // serves state only ~100 blocks behind its head; older blocks come
        // back as depth refusals, i.e. `unconfirmed`, never a contradiction.
        let mut found = Vec::new();
        for n in (finalized - blocks + 1)..=finalized {
            let fetched = feed.block_update(n).await.expect("feed block_update");
            if !fetched.zeroed.is_empty() {
                found.push((n, fetched.zeroed, fetched.credited));
            }
        }
        let blocks_with = found.len();
        let zeroed_total: usize = found.iter().map(|(_, z, _)| z.len()).sum();
        let (mut confirmed, mut unconfirmed) = (0, 0);
        let mut contradicted = Vec::new();
        for (n, zeroed, credited) in found.iter().rev() {
            match confirm_zeroed(
                &reference,
                *n,
                0,
                zeroed,
                credited,
                &mut rng,
                &mut reservoir,
            )
            .await
            {
                ZeroedGate::Apply(t) => {
                    confirmed += t.confirmed;
                    unconfirmed += t.unconfirmed;
                }
                ZeroedGate::Contradicted {
                    addr,
                    expected,
                    reference,
                } => contradicted.push(format!(
                    "block {n}: 0x{} expected {expected}, reference {reference}",
                    hex20(&addr)
                )),
            }
        }
        println!(
            "live zeroed-by-absence scan: {zeroed_total} zeroed address(es) in {blocks_with} of {blocks} \
             block(s) ({}..={finalized}); {confirmed} confirmed, {unconfirmed} unconfirmed, {} contradicted",
            finalized - blocks + 1,
            contradicted.len()
        );
        assert!(contradicted.is_empty(), "CONTRADICTED: {contradicted:#?}");
    }
}
