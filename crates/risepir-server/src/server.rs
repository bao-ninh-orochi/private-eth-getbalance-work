//! [`RisePirServer`] — batched server over the public
//! `segmented_cuckoo` / `ikpir_common` primitives (`docs/plan.md` §3.2,
//! ADR-0001).
//!
//! # Why not `IkpirServer`
//!
//! `ikpir_server::IkpirServer::{insert,update,delete}` each call a
//! private `commit_mutations()` that drains the mutation log, folds it,
//! patches the hint, and bumps the epoch — **per call**. A 300-change
//! block would therefore cost 300 folds, 300 hint patches, and 300
//! epochs, when this design needs exactly one of each per Ethereum block
//! (`docs/plan.md` §3.4: "epoch = block"). There is no batched entry
//! point upstream, and the folding step (`hint_patch::fold_mutations_into_row_deltas`)
//! is crate-private, so this module reimplements it
//! ([`crate::fold::fold_mutations_into_row_deltas`]) over
//! `segmented_cuckoo`'s public types and drives the same per-segment
//! setup/answer/patch plumbing `IkpirServer` uses, minus the
//! per-mutation epoch bump and minus the query-side epoch check (see
//! [`RisePirServer::answer`]). Measured 2.1–2.3× faster
//! (`docs/verification.md` Correction 3) — a deliberate, measured
//! decision, not a shortcut.

use std::collections::{hash_map::Entry, HashMap};
use std::time::{Duration, Instant};

use ikpir_common::{BackendWireSize, HintPatchMode, IncrementalPirBackend, IndexPirBackend};
use segmented_cuckoo::{
    CuckooError, CuckooKVStore, CuckooParams, IndexScheme, SchemeMeta, SlotMutation,
};

use risepir_proto::{AddressHash, Balance, BlockDelta, BlockUpdate, SegmentRowDeltas, ValueCodec};

use crate::error::ServerError;
use crate::fold::fold_mutations_into_row_deltas;
use crate::quarantine::Quarantine;
use crate::verified::{self, Located};

/// Snapshot of a [`RisePirServer`]'s full preprocessing state, e.g. for
/// bootstrapping a fresh client or for tests that need to inspect hints
/// directly.
///
/// Mirrors `ikpir_common::wire::ServerSetupBundle` in shape, with `epoch`
/// renamed to [`Self::block`] — this design has no separate epoch
/// counter; the block number **is** the epoch (`docs/plan.md` §3.4).
pub struct SetupBundle<B: IndexPirBackend> {
    /// Geometry of the underlying SCF KV store.
    pub params: CuckooParams,
    /// One [`IndexPirBackend::ServerParams`] per segment; length equals
    /// `params.arity()`.
    pub backend_params: Vec<B::ServerParams>,
    /// One [`IndexPirBackend::Hint`] per segment; length equals
    /// `params.arity()`.
    pub hints: Vec<B::Hint>,
    /// The block this snapshot was taken at.
    pub block: u64,
}

// Manual `Clone` (rather than `#[derive(Clone)]`) so this bundle is
// `Clone` whenever `B::ServerParams` / `B::Hint` are — which the trait
// already guarantees (`IndexPirBackend::ServerParams: Clone`,
// `IndexPirBackend::Hint: Clone`) — without also demanding `B: Clone`,
// which `#[derive(Clone)]` would incorrectly require here since `B`
// itself never appears as a stored field, only through its associated
// types. `ikpir_common::wire::HintDeltaBundle` takes the same manual
// approach for the same reason.
impl<B: IndexPirBackend> Clone for SetupBundle<B> {
    fn clone(&self) -> Self {
        Self {
            params: self.params,
            backend_params: self.backend_params.clone(),
            hints: self.hints.clone(),
            block: self.block,
        }
    }
}

/// What one call to [`RisePirServer::apply_change`] actually did to the
/// store — the classification [`RisePirServer::apply_block_reporting`]
/// tallies into [`BlockApplyReport`]. Not [`ServerError`]: this is the
/// *success* outcome, one variant per store op (or lack of one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChangeKind {
    /// `Located::Absent` + nonzero balance ⇒ [`CuckooKVStore::insert`].
    Insert,
    /// `Located::Own` + nonzero balance ⇒ [`CuckooKVStore::update`] (or,
    /// for a shadowed key, the equivalent slot-addressed write).
    Update,
    /// `Located::Own` + zero balance ⇒ [`CuckooKVStore::delete`] (or, for
    /// a shadowed key, the equivalent slot-addressed write).
    Delete,
    /// `Located::Absent` + zero balance ⇒ no store op at all (ADR-0017's
    /// load-bearing no-op arm — see [`RisePirServer::apply_change`]).
    NoopDelete,
    /// The key is quarantined (ADR-0056): it was already, or this change
    /// just quarantined it (`TableFull`, an identity alias,
    /// `DuplicateTag`). No store write happened for it.
    Quarantined,
}

/// The identity a key is stored and looked up under: its SCF fingerprint,
/// its value `key_tag`, and its candidate buckets (masked to the arity).
/// Two *distinct* keys with equal identity are indistinguishable to the
/// store and to every client (an alias).
type Identity = (u64, u64, [u32; 4]);

/// One block's working state: the ordered mutation log (the fold's input on
/// success, the undo log on failure — #57), the identities already touched
/// in this block (within-block alias detection, ADR-0056), and where the
/// quarantine stood when the block began (rollback truncates back to it).
struct BlockCtx {
    log: Vec<SlotMutation>,
    identities: HashMap<Identity, AddressHash>,
    quarantine_start: usize,
}

/// Per-block measurement report [`RisePirServer::apply_block_reporting`]
/// returns alongside the [`BlockDelta`] — everything a measurement
/// campaign needs about *this one block's* apply cost, with nothing
/// address- or balance-shaped in it (every field is a count or a
/// [`Duration`]).
///
/// # Invariants
///
/// - `inserts + updates + deletes` equals the number of store operations
///   this block actually performed (`CuckooKVStore::insert`/`update`/
///   `delete` calls) — `noop_deletes` is deliberately excluded, since a
///   no-op delete (ADR-0017: a zero-balance change for an address the
///   store never held) performs no store mutation at all.
/// - `changes + credits` equals `inserts + updates + deletes +
///   noop_deletes + quarantined`: every entry of `BlockUpdate::changes` and
///   `BlockUpdate::credits` resolves to exactly one `ChangeKind`.
/// - `touched_cells` is the number of `(row, offset)` delta entries across
///   every segment's [`SegmentRowDeltas`] in the returned [`BlockDelta`]
///   — i.e. exactly the size of what a client rewinding through this
///   block's delta will ingest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockApplyReport {
    /// Store `insert`s this block performed.
    pub inserts: u64,
    /// Store `update`s this block performed.
    pub updates: u64,
    /// Store `delete`s this block performed.
    pub deletes: u64,
    /// Zero-balance changes for an address the store never held — ADR-0017's
    /// load-bearing no-op arm; not a store operation.
    pub noop_deletes: u64,
    /// Changes and credits skipped because their key is quarantined
    /// (ADR-0056) — already, or newly by this very change.
    pub quarantined: u64,
    /// Keys this block *added* to the quarantine set (a subset of the keys
    /// behind `quarantined`; an alias pair adds two).
    pub quarantine_added: u64,
    /// `update.changes.len()` — absolute balance changes carried by this
    /// block, before classification.
    pub changes: u64,
    /// `update.credits.len()` — EIP-4895 withdrawal credits carried by
    /// this block. Each one is additionally counted, by the store op it
    /// produced, in `inserts`/`updates`/`deletes`/`noop_deletes` above.
    pub credits: u64,
    /// Sum, over every segment, of the number of `(row, offset)` delta
    /// entries in the returned [`BlockDelta`] — the size of what clients
    /// will ingest to stay in sync with this block.
    pub touched_cells: u64,
    /// Wall-clock time of stage (i): the loop applying every change and
    /// credit through `RisePirServer::apply_change` (store reads/writes
    /// plus the per-change `drain_mutations` that builds the block's undo
    /// log — no lock acquisition).
    pub store_dur: Duration,
    /// Wall-clock time of stage (ii): the internal row-delta fold
    /// (`fold_mutations_into_row_deltas`) over the block's mutation log.
    pub fold_dur: Duration,
    /// Wall-clock time of stage (iii): every touched segment's
    /// `IncrementalPirBackend::server_patch_hint` call.
    pub patch_dur: Duration,
}

/// Batched RisePIR server: one epoch and one delta bundle per Ethereum
/// block, generic over the SCF scheme `S` and PIR backend `B` (this
/// project's chosen backend is `SimplePirBackend` — RisePIR-S,
/// `docs/verification.md` Correction 5 — but nothing here hardcodes it).
///
/// # Invariant this type maintains (when every call succeeds)
///
/// `hints[j] == A_j · D_j` for every segment `j`, where `D_j` is
/// segment `j`'s current flat cell array (`store.as_cells()`) and `A_j`
/// is that segment's public LWE matrix. [`RisePirServer::answer`] reads
/// `D_j` directly and is only meaningful to a client whose own hint
/// tracks this same invariant (possibly patched forward via the
/// [`BlockDelta`] stream rather than by holding a live server
/// connection). It holds after every call, successful or not:
/// [`RisePirServer::apply_block`] is all-or-nothing, so a rejected block
/// leaves the cells exactly as they were.
pub struct RisePirServer<S: IndexScheme + SchemeMeta, B: IncrementalPirBackend> {
    store: CuckooKVStore<S>,
    params: CuckooParams,
    /// Persisted so [`Self::full_rebuild`] can re-derive hints of the
    /// same dimensions without the caller re-supplying the config. Not
    /// listed in the task brief's struct sketch, but required for
    /// `full_rebuild(&mut self)` to take no arguments — see this crate's
    /// top-level report for why this field had to be added.
    backend_config: B::Config,
    backend_params: Vec<B::ServerParams>,
    material: Vec<B::HintMaterial>,
    hints: Vec<B::Hint>,
    /// Our epoch **is** the block number (`docs/plan.md` §3.4) — there is
    /// no separate counter.
    block: u64,
    value_codec: ValueCodec,
    /// Signed correction to the store's own item counter. Rolling back a
    /// rejected block replays the mutation log in reverse through
    /// `CuckooKVStore::apply_mutation`, a raw slot write that does **not**
    /// touch the store's private `num_items`; this field carries the net
    /// inserts-minus-deletes of every undone log so [`Self::num_items`]
    /// stays exact (it is persisted in the state file and every journal
    /// record). It also carries the `-1` of every slot-addressed delete
    /// (ADR-0055): that write goes through `apply_mutation` too, so the
    /// store's counter never sees it; rollback's accounting
    /// (`new_fp != 0` vs `old_fp != 0` per undone mutation) reverses it
    /// exactly like an upstream delete. Zero at construction and after
    /// [`Self::from_parts`].
    items_adjust: i64,
    /// Keys the server cannot place or identify (ADR-0056, #54 tier 2):
    /// skipped by every later write, published to clients, persisted by
    /// the caller beside the state file. Not part of the cells or hints.
    quarantine: Quarantine,
    /// Test-only: route every `Own` write through the slot-addressed path
    /// (normally taken only for shadowed keys), so the differential test
    /// can compare it against the upstream key-addressed path.
    #[cfg(test)]
    force_slot_addressed: bool,
}

impl<S: IndexScheme + SchemeMeta, B: IncrementalPirBackend> RisePirServer<S, B> {
    /// Build a server from a populated `CuckooKVStore` (the state as of
    /// `genesis_block`), a backend config, and the value codec every
    /// balance will be encoded/decoded through.
    ///
    /// Mirrors `IkpirServer::new`: runs `B::server_setup` once per
    /// segment over the store's current cells, then enables the store's
    /// mutation log and drains it once (clearing any mutations the
    /// caller's own genesis population left buffered, so the first
    /// [`Self::apply_block`] starts from an empty log).
    ///
    /// # Panics
    ///
    /// If `value_codec`'s encoded width (`⌈(balance_bits + checksum_bits)
    /// / 8⌉` bytes) does not match `store.value_size_in_bytes()`. This is
    /// a deployment configuration bug — the two must be sized
    /// consistently by whoever builds the geometry — not a condition
    /// arising from any input this crate later accepts, so a loud panic
    /// at construction is preferable to a confusing store-rejected-write
    /// error deep inside the first [`Self::apply_block`] call.
    pub fn new(
        mut store: CuckooKVStore<S>,
        config: B::Config,
        value_codec: ValueCodec,
        genesis_block: u64,
    ) -> Self {
        let expected_value_bytes = (value_codec.value_bits() as usize).div_ceil(8);
        let store_value_bytes = store.value_size_in_bytes();
        assert_eq!(
            expected_value_bytes, store_value_bytes,
            "RisePirServer::new: value_codec encodes to {expected_value_bytes} bytes but the \
             store is configured for {store_value_bytes}-byte values — value_codec's \
             value_bits() (key_tag_bits + balance_bits + checksum_bits) and the \
             store/geometry's value_bits must agree"
        );

        let params = store.params();
        let arity = params.arity();
        let segment_size = params.segment_size();
        let row_width = params.bucket_size * params.cells_per_slot();
        let pb = params.plaintext_bits;
        let seg_cells = segment_size as usize * row_width as usize;

        let mut backend_params = Vec::with_capacity(arity);
        let mut material = Vec::with_capacity(arity);
        let mut hints = Vec::with_capacity(arity);
        {
            let cells = store.as_cells();
            for j in 0..arity {
                let start = j * seg_cells;
                let (sp, mat, h) = B::server_setup(
                    &config,
                    &cells[start..start + seg_cells],
                    segment_size,
                    row_width,
                    pb,
                );
                backend_params.push(sp);
                material.push(mat);
                hints.push(h);
            }
        }

        store.enable_mutation_log();
        let _ = store.drain_mutations();

        Self {
            store,
            params,
            backend_config: config,
            backend_params,
            material,
            hints,
            block: genesis_block,
            value_codec,
            items_adjust: 0,
            quarantine: Quarantine::new(),
            #[cfg(test)]
            force_slot_addressed: false,
        }
    }

    /// Reassemble a server from persisted parts — the restart path
    /// (`docs/deploy.md`): a store rebuilt via `from_cells`, plus the
    /// exact `backend_params` and `hints` a previous run's
    /// [`Self::setup`] snapshot carried. **No `server_setup` runs**: `A`
    /// stays bit-identical to the persisted deployment, so clients
    /// bootstrapped before the restart keep decoding correctly, and
    /// startup cost is I/O, not a full preprocessing pass.
    ///
    /// `material` is re-expanded deterministically from each segment's
    /// params ([`IndexPirBackend::expand_hint_material`] — determinism is
    /// part of that trait's documented contract).
    ///
    /// # Panics
    ///
    /// Same value-width consistency panic as [`Self::new`], plus a panic
    /// if `backend_params` / `hints` lengths do not equal the store's
    /// arity — both are corrupt-state-file / configuration failures at
    /// construction time, not live-input conditions.
    pub fn from_parts(
        mut store: CuckooKVStore<S>,
        config: B::Config,
        value_codec: ValueCodec,
        backend_params: Vec<B::ServerParams>,
        hints: Vec<B::Hint>,
        block: u64,
    ) -> Self {
        let expected_value_bytes = (value_codec.value_bits() as usize).div_ceil(8);
        let store_value_bytes = store.value_size_in_bytes();
        assert_eq!(
            expected_value_bytes, store_value_bytes,
            "RisePirServer::from_parts: value_codec encodes to {expected_value_bytes} bytes but \
             the store is configured for {store_value_bytes}-byte values"
        );
        let params = store.params();
        let arity = params.arity();
        assert_eq!(
            backend_params.len(),
            arity,
            "RisePirServer::from_parts: {} backend_params for arity {arity}",
            backend_params.len()
        );
        assert_eq!(
            hints.len(),
            arity,
            "RisePirServer::from_parts: {} hints for arity {arity}",
            hints.len()
        );

        let material: Vec<B::HintMaterial> =
            backend_params.iter().map(B::expand_hint_material).collect();

        store.enable_mutation_log();
        let _ = store.drain_mutations();

        Self {
            store,
            params,
            backend_config: config,
            backend_params,
            material,
            hints,
            block,
            value_codec,
            items_adjust: 0,
            quarantine: Quarantine::new(),
            #[cfg(test)]
            force_slot_addressed: false,
        }
    }

    /// The quarantine set (ADR-0056): keys this server cannot place or
    /// identify. Empty at construction; the restart path restores it with
    /// [`Self::set_quarantine`] from the sidecar the caller persisted.
    pub fn quarantine(&self) -> &Quarantine {
        &self.quarantine
    }

    /// Whether `key` is quarantined. A quarantined key has no trustworthy
    /// slot: [`Self::balance_of`] must not be compared for it.
    pub fn is_quarantined(&self, key: &AddressHash) -> bool {
        self.quarantine.contains(key)
    }

    /// Installs a quarantine set — the restart path (the sidecar) and the
    /// bootstrap ingest (`ingest_row`'s quarantined rows). Replaces the
    /// current set.
    pub fn set_quarantine(&mut self, quarantine: Quarantine) {
        self.quarantine = quarantine;
    }

    /// A copy of the store's flat cell array — together with
    /// [`Self::setup`], [`Self::num_items`], and the value codec, exactly
    /// what a state file must persist for [`Self::from_parts`] to
    /// reassemble this server.
    ///
    /// At the complete mainnet set this array is ~23.6 GB at the deployed
    /// `(arity 2, bucket_size 4)` geometry (ADR-0034; ~35 GB at the previous
    /// `(arity 3, bucket_size 4)` geometry — the lineage the live
    /// deployment ran until its 2026-07-27 re-bootstrap onto `(arity 2,
    /// bucket_size 4)`, ADR-0034/`docs/deploy.md` §5.4), so a caller that
    /// only *reads* the cells (state serialization, above all) must use
    /// [`Self::cells`] instead — see that method.
    pub fn snapshot_cells(&self) -> Vec<u32> {
        self.store.snapshot_cells()
    }

    /// The store's flat cell array, borrowed — the read-only twin of
    /// [`Self::snapshot_cells`], with identical contents.
    ///
    /// # Why this exists
    ///
    /// The cell array is the whole PIR database: `num_buckets *
    /// bucket_size * cells_per_slot` `u32`s — at the complete mainnet set,
    /// **204,714,034 accounts on 2026-09-03** (the count moves with the
    /// chain; the geometry — **67,108,864 buckets**, **23.62 GB** of cells
    /// — has not moved since ADR-0034). It was **35.4 GB** at 100,663,296
    /// buckets under the previous `(arity 3, bucket_size 4)` geometry — the
    /// lineage the live deployment ran until its 2026-07-27 re-bootstrap
    /// onto `(arity 2, bucket_size 4)` (`docs/deploy.md` §5.4).
    /// `snapshot_cells` allocates a second one, so any caller that copies
    /// merely to read — as state serialization did — doubles the
    /// process's peak RSS (to ~47 GB at the current geometry, ~73 GB at
    /// the previous one) and decides what machine the deployment needs.
    /// Streaming from this borrow keeps a state save allocation-free.
    pub fn cells(&self) -> &[u32] {
        self.store.as_cells()
    }

    /// Number of `(address, balance)` entries currently stored.
    ///
    /// Exact across a rejected block: [`Self::apply_block`]'s rollback
    /// corrects the store's counter via `items_adjust`.
    pub fn num_items(&self) -> u64 {
        self.store
            .num_items()
            .checked_add_signed(self.items_adjust)
            .expect("item counter + rollback adjustment is the true count, never negative or > u64")
    }

    /// Sum, over every segment, of that segment's hint size in bytes
    /// (`BackendWireSize::hint_byte_size`) — `risepir_hint_bytes`
    /// (ADR-0039) and `time-setup`'s `hint_bytes` field (C13). `O(arity)`:
    /// reads each hint's own length, never clones or encodes one — unlike
    /// [`Self::setup`], which clones every hint, this is cheap enough to
    /// call on every `GET /metrics` scrape.
    pub fn hint_bytes(&self) -> u64
    where
        B: BackendWireSize,
    {
        self.hints.iter().map(|h| B::hint_byte_size(h) as u64).sum()
    }

    /// Every segment's `ServerParams`, borrowed — length equals
    /// `params().arity()`. Cheap (a slice borrow, no clone): unlike
    /// [`Self::setup`], which clones every hint *and* every params entry
    /// just to answer questions that only need the params half (e.g.
    /// `time-setup`'s `lwe_dim` field), this touches nothing hint-sized.
    pub fn backend_params(&self) -> &[B::ServerParams] {
        &self.backend_params
    }

    /// Undo every store write of a rejected block and return `err` — the
    /// single exit path every [`Self::apply_block`] failure funnels
    /// through (#57).
    ///
    /// `log` is the block's mutations in exact commit order (one drain of
    /// the store's log after every change). Replaying it **in reverse**
    /// with old/new swapped restores every touched slot byte-for-byte —
    /// including two writes to one slot and kick chains, because each slot
    /// write was logged in the order it happened. Hints, [`Self::block`]
    /// and the delta ring are only ever touched after the apply loop, so
    /// they need no undo. `items_adjust` absorbs the net insert/delete
    /// count of the undone log, since `apply_mutation` leaves the store's
    /// own counter alone.
    fn rollback(&mut self, ctx: BlockCtx, err: ServerError) -> ServerError {
        // The block's quarantine additions are part of its undoable effect.
        self.quarantine.truncate(ctx.quarantine_start);
        let mut log = ctx.log;
        // A failing store call emits nothing today (a `TableFull` kick
        // chain is rolled back inside `insert`), but anything it did
        // buffer is part of the block and must be undone too.
        log.extend(self.store.drain_mutations());
        let mut net: i64 = 0;
        for m in log.into_iter().rev() {
            net += i64::from(m.new_fingerprint != 0) - i64::from(m.old_fingerprint != 0);
            self.store.apply_mutation(&SlotMutation {
                bucket: m.bucket,
                slot: m.slot,
                old_fingerprint: m.new_fingerprint,
                new_fingerprint: m.old_fingerprint,
                old_value_cells: m.new_value_cells,
                new_value_cells: m.old_value_cells,
            });
        }
        // `net` is bounded by the log length, which is far below i64::MAX.
        self.items_adjust = self
            .items_adjust
            .checked_sub(net)
            .expect("rollback adjustment cannot overflow i64");
        // Belt and braces: `apply_mutation` is unlogged, but never let a
        // stray entry leak into a later block's delta.
        let _ = self.store.drain_mutations();
        err
    }

    /// Apply one `(address, absolute balance)` mutation through the
    /// verified-scan dispatch (ADR-0017; see [`Self::apply_block_reporting`]'s
    /// "per-change handling"), reporting which [`ChangeKind`] it performed.
    /// Leaves the store's mutation log for the caller to drain — on failure
    /// the caller funnels every error through [`Self::rollback`].
    ///
    /// A **shadowed** own entry (a foreign fp-colliding slot precedes it in
    /// probe order) cannot go through the store's fp-only first-match
    /// `update`/`delete`; it is written slot-addressed instead (ADR-0055):
    /// the [`SlotMutation`] is built from the located `(bucket, slot)`,
    /// applied with `CuckooKVStore::apply_mutation`, and pushed straight
    /// into `log` (the block's ordered undo/delta log) — apply_mutation does
    /// not log, and the store's own buffer is drained into `log` first so
    /// commit order is preserved. Every other path is the upstream call.
    fn apply_change(
        &mut self,
        addr: &AddressHash,
        balance: Balance,
        ctx: &mut BlockCtx,
    ) -> Result<ChangeKind, ServerError> {
        // Quarantined (ADR-0056): no trustworthy slot, so no write, and a
        // credit's prior is unknown.
        if self.quarantine.contains(addr) {
            return Ok(ChangeKind::Quarantined);
        }
        // Within-block alias detection: two *different* keys with one
        // identity resolve to the same slot, so the second write would
        // silently overwrite the first. Quarantine both and skip it.
        // (Aliases split across blocks are undetectable without a map of
        // every key — see `docs/threat-model.md` §7.)
        match ctx.identities.entry(self.identity(addr)) {
            Entry::Vacant(v) => {
                v.insert(*addr);
            }
            Entry::Occupied(o) if o.get() != addr => {
                let first = *o.get();
                self.quarantine.insert(first)?;
                self.quarantine.insert(*addr)?;
                return Ok(ChangeKind::Quarantined);
            }
            Entry::Occupied(_) => {}
        }
        let log = &mut ctx.log;
        let located = verified::locate(&self.store, &self.value_codec, addr);

        if balance == 0 {
            // Delete-on-zero (ADR-0015): the database holds only *nonzero*
            // balances — a lookup that misses answers `0x0` by absence —
            // so zero is a **deletion**, never a stored zero.
            return match located {
                Located::Own {
                    bucket,
                    slot,
                    shadowed,
                    ..
                } if self.slot_addressed(shadowed) => {
                    self.write_slot(bucket, slot, None, log);
                    Ok(ChangeKind::Delete)
                }
                Located::Own { .. } => match self.store.delete(addr) {
                    Ok(()) => Ok(ChangeKind::Delete),
                    // `locate` just proved the first fp-match is ours, so
                    // `delete` cannot miss; surfaced defensively.
                    Err(e) => Err(ServerError::Store(format!(
                        "delete failed after verified locate said Own: {e:?}"
                    ))),
                },
                // The load-bearing arm: absent means NO-OP even when
                // foreign fp-matches exist — upstream's fp-only delete
                // would have destroyed one of them.
                Located::Absent { .. } => Ok(ChangeKind::NoopDelete),
                Located::DuplicateTag => self.quarantine_key(addr),
                Located::Corrupt => Err(ServerError::CorruptStoredValue),
            };
        }

        let encoded = self
            .value_codec
            .encode(addr, balance)
            .map_err(ServerError::Encode)?;

        match located {
            Located::Own {
                bucket,
                slot,
                shadowed,
                ..
            } if self.slot_addressed(shadowed) => {
                self.write_slot(bucket, slot, Some(&encoded), log);
                Ok(ChangeKind::Update)
            }
            Located::Own { .. } => match self.store.update(addr, &encoded) {
                Ok(()) => Ok(ChangeKind::Update),
                Err(e) => Err(ServerError::Store(format!(
                    "update failed after verified locate said Own: {e:?}"
                ))),
            },
            Located::Absent { .. } => match self.store.insert(addr, &encoded) {
                Ok(()) => Ok(ChangeKind::Insert),
                // No slot for it (a grind can force this): quarantine, keep
                // following. `insert` buffers nothing on failure.
                Err(CuckooError::TableFull) => self.quarantine_key(addr),
                Err(CuckooError::InvalidParams(msg)) => Err(ServerError::Store(msg)),
                Err(CuckooError::NotFound) => Err(ServerError::Store(
                    "CuckooKVStore::insert returned NotFound, which its documented \
                     contract says cannot happen"
                        .to_string(),
                )),
            },
            Located::DuplicateTag => self.quarantine_key(addr),
            Located::Corrupt => Err(ServerError::CorruptStoredValue),
        }
    }

    /// `addr`'s [`Identity`].
    fn identity(&self, addr: &AddressHash) -> Identity {
        let (fp, idx) = self.params.candidate_buckets(addr);
        let mut buckets = [0u32; 4];
        let arity = self.params.arity();
        buckets[..arity].copy_from_slice(&idx[..arity]);
        (fp, self.value_codec.key_tag(addr), buckets)
    }

    /// Adds `addr` to the quarantine and reports the change as skipped.
    fn quarantine_key(&mut self, addr: &AddressHash) -> Result<ChangeKind, ServerError> {
        self.quarantine.insert(*addr)?;
        Ok(ChangeKind::Quarantined)
    }

    /// Whether an `Own` write goes through [`Self::write_slot`]: always for
    /// a shadowed key, and (test builds only) for every key when the
    /// differential test forces it.
    #[cfg(not(test))]
    fn slot_addressed(&self, shadowed: bool) -> bool {
        shadowed
    }

    #[cfg(test)]
    fn slot_addressed(&self, shadowed: bool) -> bool {
        shadowed || self.force_slot_addressed
    }

    /// Slot-addressed write of the occupied slot `(bucket, slot)` found by
    /// `verified::locate` (ADR-0055): `Some(value)` rewrites its value
    /// cells, `None` empties it (fp `0`, zeroed value cells) and takes one
    /// off [`Self::num_items`] through `items_adjust`.
    ///
    /// The mutation is applied through `CuckooKVStore::apply_mutation` and
    /// appended to `log` **after** whatever the store itself has buffered,
    /// so `log` stays in exact commit order for the fold, the delta, the
    /// journal and [`Self::rollback`]. Same bytes as the upstream
    /// `update`/`delete` would have written had they targeted this slot.
    fn write_slot(
        &mut self,
        bucket: u32,
        slot: u32,
        new_value: Option<&[u8]>,
        log: &mut Vec<SlotMutation>,
    ) {
        log.extend(self.store.drain_mutations());
        let m = verified::slot_mutation(&self.store, bucket, slot, new_value);
        self.store.apply_mutation(&m);
        if m.new_fingerprint == 0 {
            // The store's counter is not touched by `apply_mutation`.
            self.items_adjust = self
                .items_adjust
                .checked_sub(1)
                .expect("item adjustment cannot overflow i64");
        }
        log.push(m);
    }

    /// Verified read of the balance currently stored for `addr` —
    /// `Ok(None)` if absent, and an error (never a guess) on fingerprint
    /// ambiguity or a checksum-corrupt slot. This is the read the
    /// reconciliation loop compares against a reference RPC
    /// (`docs/sync.md`), and the one place the feed's withdrawal handling
    /// resolves prior values through (ADR-0016: the store is the
    /// authority; `CuckooKVStore::get`'s fp-only first-match is exactly
    /// what this method exists to avoid).
    pub fn balance_of(&self, addr: &AddressHash) -> Result<Option<Balance>, ServerError> {
        match verified::get(&self.store, &self.value_codec, addr) {
            Ok(v) => Ok(v),
            Err(Located::Corrupt) => Err(ServerError::CorruptStoredValue),
            Err(_) => Err(ServerError::FingerprintAmbiguity { shadowed: false }),
        }
    }

    /// Applies one block's worth of balance changes as **one** epoch,
    /// all-or-nothing: one fold of the block's mutation log into sparse
    /// per-segment row deltas, and one
    /// [`IncrementalPirBackend::server_patch_hint`] call per touched
    /// segment — regardless of how many changes the block carries. This
    /// is the batching `IkpirServer` cannot do; see the module docs.
    ///
    /// # Per-change handling — every write is *verified* first (ADR-0017)
    ///
    /// The store's own key-addressed ops match on the 32-bit fingerprint
    /// alone, first match in probe order — which is how a `(addr, 0)` for
    /// an *absent* account (routinely emitted by a live feed for accounts
    /// a block touches without their balance leaving zero) could destroy
    /// a fingerprint-colliding *foreign* account's entry. So each change
    /// first runs `crate::verified::locate` — the server-side twin of
    /// the client's joint fp + `key_tag` mask — and only then acts:
    ///
    /// For each `(address_hash, balance)` in `update.changes`, in order:
    /// 0. **`balance == 0` ⇒ delete** (`docs/plan.md` ADR-0015): only if
    ///    `locate` proves the key's own entry is the first fp-match
    ///    (`Own`, not shadowed) is [`CuckooKVStore::delete`] called (a
    ///    shadowed own entry is emptied in place instead, step 2);
    ///    `Absent` — even with foreign fp-matches present, exactly the
    ///    case upstream would have mis-deleted — is a **no-op** (an
    ///    absent account already answers `0x0`).
    /// 1. Otherwise [`risepir_proto::ValueCodec::encode`] — hard-fails
    ///    rather than truncating an overflowing balance (ADR-0009).
    /// 2. `Own` ⇒ [`CuckooKVStore::update`] when the entry is the first
    ///    fp-match (provably hits our slot). When a foreign fp-colliding
    ///    slot precedes it in probe order (*shadowed*), the located slot is
    ///    written directly instead — `CuckooKVStore::apply_mutation` on a
    ///    [`SlotMutation`] built from it, logged in commit order — so the
    ///    foreign entry is never touched and the delta, ring, journal and
    ///    rollback see an ordinary mutation (ADR-0055). `Absent` ⇒
    ///    [`CuckooKVStore::insert`] (writes only empty slots, cannot
    ///    corrupt anyone; kick-budget exhaustion quarantines the key,
    ///    step 4, rather than erroring).
    /// 3. `DuplicateTag` ⇒ [`ServerError::FingerprintAmbiguity`] and
    ///    `Corrupt` ⇒ [`ServerError::CorruptStoredValue`] — the block is
    ///    rejected loudly; there is no safe write in those states.
    ///    **`DuplicateTag` is quarantined instead** (ADR-0056, step 4).
    /// 4. **Quarantine (ADR-0056, #54 tier 2).** A key the server cannot
    ///    place or identify never stops the block: `insert` hitting
    ///    `TableFull`, `locate` reporting `DuplicateTag`, or a second
    ///    *different* key in the same block with the same identity (fp,
    ///    `key_tag`, candidate buckets — an alias, whose write would
    ///    silently overwrite the first's slot; both keys are quarantined)
    ///    adds the key to [`Self::quarantine`] and skips it
    ///    (`ChangeKind::Quarantined`, counted in
    ///    [`BlockApplyReport::quarantined`]). Every later change or credit
    ///    for a quarantined key is skipped too. A block that would push the
    ///    set past [`crate::QUARANTINE_CAP`] is rejected with
    ///    [`ServerError::QuarantineFull`]. Aliases split across *blocks* are
    ///    not detected (that needs a map of every key); see
    ///    `docs/threat-model.md` §7.
    ///
    /// Duplicate addresses within one block are allowed, matching
    /// [`BlockUpdate`]'s own documented contract: each occurrence is
    /// applied in order, so the **last** occurrence's balance is the one
    /// left in the store (an `insert` followed by one or more `update`s
    /// to the same brand-new address ends up with exactly one occupied
    /// slot, not one per occurrence).
    ///
    /// # Withdrawal credits
    ///
    /// After every entry of `update.changes`, each `(address_hash,
    /// amount)` in `update.credits` is applied as `stored (or 0 if
    /// absent) + amount` via the same verified read/write path
    /// ([`BlockUpdate::credits`]'s docs explain why credits are relative
    /// while changes are absolute). Credits to the same address
    /// accumulate in order; `checked_add` overflow rejects the block
    /// (never wraps).
    ///
    /// # Atomicity: a rejected block changes nothing (ADR-0052)
    ///
    /// **This is a transaction.** If any change or credit fails — an
    /// unencodable balance, a credit overflow,
    /// [`ServerError::QuarantineFull`], a corrupt stored value —
    /// every store write the block already made is undone before this
    /// method returns:
    ///
    /// - the block's mutations are collected, in exact commit order, in a
    ///   block-local undo log (one drain of the store's mutation log after
    ///   every change and credit);
    /// - on failure that log is replayed **in reverse**, old and new
    ///   swapped, through `CuckooKVStore::apply_mutation`, so every touched
    ///   slot (kick chains and repeated writes to one slot included) is
    ///   restored byte-for-byte; the store's item counter, which that raw
    ///   write does not touch, is corrected through an internal adjustment,
    ///   so [`Self::num_items`] stays exact;
    /// - the quarantine additions the block made are truncated away, so a
    ///   retry sees the same set;
    /// - no hint is patched, [`Self::block`] does not advance, and no
    ///   [`BlockDelta`] is built — those only happen after the whole loop
    ///   succeeded, so they never need undoing;
    /// - the original error is returned.
    ///
    /// The `hints[j] == A_j · D_j` invariant [`Self::answer`] depends on
    /// therefore holds after every call, `Ok` or `Err`, and the failed
    /// block's partial writes are never folded into a later block's delta.
    /// On success the mutations and their order are exactly what the
    /// pre-undo-log code produced, so the returned [`BlockDelta`] is
    /// bit-identical. Callers that share the server (`NodeState`) must hold
    /// the write lock across the whole call so no reader can observe the
    /// intermediate state; it exists only inside this method.
    ///
    /// A **panic** inside the store loop is not caught and not rolled back;
    /// treating a panicked apply as fatal is the caller's job.
    ///
    /// # Errors
    ///
    /// See [`ServerError`]. [`ServerError::NonMonotonicBlock`] if
    /// `update.block` is not strictly greater than [`Self::block`]
    /// (checked before touching the store, so always side-effect-free).
    ///
    /// # Measurement report
    ///
    /// [`Self::apply_block_reporting`] is the canonical implementation —
    /// it does everything documented above, plus classifies every change
    /// and credit into a [`BlockApplyReport`] and times the three stages
    /// (store mutation, fold, hint patch) with [`Instant`]. This method is
    /// a thin wrapper that discards the report. Its *outputs* are
    /// unchanged from before that method existed — same [`BlockDelta`],
    /// same `Result`/error conditions for every input, same store/hint
    /// mutations — but its *internal cost* is not byte-for-byte identical:
    /// every call now also increments the classification counters and
    /// sums `touched_cells` inside the timed region, and builds (then
    /// discards) one [`BlockApplyReport`]. That extra work is real, if
    /// negligible next to the store/fold/patch stages it rides alongside
    /// — see [`Self::apply_block_reporting`]'s own docs for exactly what
    /// it costs.
    pub fn apply_block(&mut self, update: &BlockUpdate) -> Result<BlockDelta, ServerError> {
        self.apply_block_reporting(update)
            .map(|(delta, _report)| delta)
    }

    /// [`Self::apply_block`], additionally returning a [`BlockApplyReport`]
    /// — mutation-kind counts and per-stage timings for a measurement
    /// campaign (B7/B8: mutations per block split insert/update/delete,
    /// and server time to apply one block). See [`Self::apply_block`]'s
    /// docs for the full behavioral contract (per-change handling,
    /// withdrawal credits, the all-or-nothing rollback, and error
    /// conditions) — this method's *behavior* is identical; only the
    /// return type differs.
    ///
    /// # Timed regions — exactly three, nothing else inside them
    ///
    /// 1. **`store_dur`**: the loop applying every entry of
    ///    `update.changes` through `Self::apply_change`, then every entry
    ///    of `update.credits` (its verified prior-value read, overflow
    ///    check, and `Self::apply_change` call), plus the `drain_mutations`
    ///    after each change that builds the block's undo log. No lock
    ///    acquisition — this method never acquires a lock itself
    ///    (the caller, `NodeState::apply_block_reporting`, holds
    ///    `RisePirServer` behind one).
    /// 2. **`fold_dur`**: the internal row-delta fold
    ///    (`fold_mutations_into_row_deltas`) over the block's mutation log —
    ///    nothing else.
    /// 3. **`patch_dur`**: every touched segment's
    ///    `IncrementalPirBackend::server_patch_hint` call — nothing else.
    ///    In particular, encoding the returned [`BlockDelta`] (e.g. via
    ///    `risepir_proto::codec::encode_block_delta`) never happens inside
    ///    this method at all, timed or not — callers encode it themselves,
    ///    outside any of this method's timers.
    ///
    /// `report.store_dur + report.fold_dur + report.patch_dur` is slightly
    /// less than this whole call's own wall-clock time (the classification
    /// bookkeeping between stages, and the final [`BlockDelta`]
    /// construction, are real but negligible) — the same "sum of stages
    /// plus a tiny residual" relationship `risepir_http::node`'s docs
    /// already describe for `NodeState::apply_block`'s outer timer against
    /// these three.
    pub fn apply_block_reporting(
        &mut self,
        update: &BlockUpdate,
    ) -> Result<(BlockDelta, BlockApplyReport), ServerError> {
        if update.block <= self.block {
            return Err(ServerError::NonMonotonicBlock {
                current: self.block,
                attempted: update.block,
            });
        }

        let mut inserts = 0u64;
        let mut updates = 0u64;
        let mut deletes = 0u64;
        let mut noop_deletes = 0u64;
        let mut quarantined = 0u64;

        // The block's mutations in exact commit order: the input to the
        // hint fold on success, the undo log on failure (#57) — plus the
        // quarantine bookkeeping that is part of the same transaction.
        let mut ctx = BlockCtx {
            log: Vec::new(),
            identities: HashMap::new(),
            quarantine_start: self.quarantine.len(),
        };

        let store_t0 = Instant::now();
        for (addr, balance) in &update.changes {
            match self.apply_change(addr, *balance, &mut ctx) {
                Ok(kind) => {
                    ctx.log.extend(self.store.drain_mutations());
                    match kind {
                        ChangeKind::Insert => inserts += 1,
                        ChangeKind::Update => updates += 1,
                        ChangeKind::Delete => deletes += 1,
                        ChangeKind::NoopDelete => noop_deletes += 1,
                        ChangeKind::Quarantined => quarantined += 1,
                    }
                }
                Err(e) => return Err(self.rollback(ctx, e)),
            }
        }

        // Withdrawal credits (EIP-4895): relative amounts, applied after
        // every absolute change — see [`Self::apply_block`]'s docs and
        // `BlockUpdate::credits`. Each resolves against the store's own
        // verified read (the authoritative prior value, ADR-0016), so a
        // fingerprint-colliding foreign entry can neither be misread as
        // the prior nor be overwritten by the credited write. Counted by
        // the store op it produces, into the same four counters above —
        // a credit is just a change whose new balance this loop computes
        // rather than receives directly.
        for (addr, amount) in &update.credits {
            // A quarantined key's prior is unknown: skip the credit
            // (ADR-0056). Checked before the read, which for an alias would
            // return the *other* key's balance.
            if self.quarantine.contains(addr) {
                quarantined += 1;
                continue;
            }
            let prior = match verified::get(&self.store, &self.value_codec, addr) {
                Ok(Some(b)) => b,
                Ok(None) => 0,
                Err(Located::Corrupt) => {
                    return Err(self.rollback(ctx, ServerError::CorruptStoredValue))
                }
                // Two slots carry this key's identity: unplaceable, not a
                // reason to stop following.
                Err(_) => match self.quarantine_key(addr) {
                    Ok(_) => {
                        quarantined += 1;
                        continue;
                    }
                    Err(e) => return Err(self.rollback(ctx, e)),
                },
            };
            let Some(credited) = prior.checked_add(*amount) else {
                return Err(self.rollback(
                    ctx,
                    ServerError::Encode(risepir_proto::ValueError::BalanceOverflow),
                ));
            };
            match self.apply_change(addr, credited, &mut ctx) {
                Ok(kind) => {
                    ctx.log.extend(self.store.drain_mutations());
                    match kind {
                        ChangeKind::Insert => inserts += 1,
                        ChangeKind::Update => updates += 1,
                        ChangeKind::Delete => deletes += 1,
                        ChangeKind::NoopDelete => noop_deletes += 1,
                        ChangeKind::Quarantined => quarantined += 1,
                    }
                }
                Err(e) => return Err(self.rollback(ctx, e)),
            }
        }
        let store_dur = store_t0.elapsed();

        // Whole block succeeded: ONE fold of the block's ordered log, ONE
        // patch per touched segment — the batching `IkpirServer` cannot do.
        let fold_t0 = Instant::now();
        let row_deltas: Vec<SegmentRowDeltas> =
            fold_mutations_into_row_deltas(&ctx.log, &self.params);
        let fold_dur = fold_t0.elapsed();

        // Sum of `(row, offset)` delta entries across every segment — the
        // size of what a client rewinding through this block's delta will
        // ingest (B9's per-block numerator). Cheap (a handful of `Vec::len`
        // reads), and deliberately outside every timed stage: it is not
        // itself one of the three stages this report measures.
        let touched_cells: u64 = row_deltas
            .iter()
            .map(|seg| {
                seg.iter()
                    .map(|(_row, cells)| cells.len() as u64)
                    .sum::<u64>()
            })
            .sum();

        let patch_t0 = Instant::now();
        for (j, deltas) in row_deltas.iter().enumerate() {
            if !deltas.is_empty() {
                // EntryLevel: Θ(n) per touched cell, independent of the
                // database size — the realization that keeps per-block
                // patch cost from growing with the store
                // (`docs/verification.md` Correction 4). RowLevel would
                // still be *correct* (both realizations produce
                // bit-identical hints) but pays Θ(n·ω) per touched row.
                B::server_patch_hint(
                    &self.backend_params[j],
                    &self.material[j],
                    &mut self.hints[j],
                    deltas,
                    HintPatchMode::EntryLevel,
                );
            }
        }
        let patch_dur = patch_t0.elapsed();

        self.block = update.block;
        let delta = BlockDelta {
            block: self.block,
            per_segment: row_deltas,
        };
        let report = BlockApplyReport {
            inserts,
            updates,
            deletes,
            noop_deletes,
            quarantined,
            quarantine_added: (self.quarantine.len() - ctx.quarantine_start) as u64,
            changes: update.changes.len() as u64,
            credits: update.credits.len() as u64,
            touched_cells,
            store_dur,
            fold_dur,
            patch_dur,
        };
        Ok((delta, report))
    }

    /// Answer a per-segment PIR query bundle at the server's current
    /// head.
    ///
    /// # Purpose
    ///
    /// Server hot path: runs `B::server_answer` once per segment over
    /// `self.store.as_cells()` and returns the per-segment responses
    /// together with [`Self::block`] — the response names the epoch it
    /// was computed at (`docs/plan.md` §3.4), rather than the caller
    /// having to have already agreed on one.
    ///
    /// # Deliberately does not check a client epoch
    ///
    /// Unlike `IkpirServer::answer` (which hard-rejects
    /// `q.epoch != self.epoch` with `StaleEpoch`), this method takes no
    /// epoch/block argument from the caller at all — a PIR query depends
    /// only on the deployment's geometry and LWE dimension, never on the
    /// database contents, so answering at the server's head is always
    /// sound no matter how old the query's *construction* is. The client
    /// is responsible for rewinding the response against the coalesced
    /// delta stream back to whatever block it actually holds a hint for
    /// (`docs/plan.md` §3.3) — that mechanism, not a query-time epoch
    /// check, is what keeps this sound.
    ///
    /// # Errors
    ///
    /// [`ServerError::MalformedQuery`] if `queries.len()` does not equal
    /// `params.arity()`. Checked before any segment is touched.
    ///
    /// # Complexity
    ///
    /// `O(arity × n_rows × row_width × lwe_dim)`.
    pub fn answer(&self, queries: &[B::Query]) -> Result<(Vec<B::Response>, u64), ServerError> {
        let arity = self.params.arity();
        if queries.len() != arity {
            return Err(ServerError::MalformedQuery {
                expected: arity,
                got: queries.len(),
            });
        }

        let segment_size = self.params.segment_size();
        let row_width = self.params.bucket_size * self.params.cells_per_slot();
        let seg_cells = segment_size as usize * row_width as usize;
        let cells = self.store.as_cells();

        let mut responses = Vec::with_capacity(arity);
        for (j, query) in queries.iter().enumerate() {
            let start = j * seg_cells;
            let r = B::server_answer(
                &self.backend_params[j],
                &cells[start..start + seg_cells],
                segment_size,
                row_width,
                query,
            );
            responses.push(r);
        }
        Ok((responses, self.block))
    }

    /// Snapshot the full preprocessing state — clones of `params`,
    /// `backend_params`, `hints`, and the current [`Self::block`].
    ///
    /// # Complexity
    ///
    /// `O(arity)` shallow-to-deep clones of `Vec<B::ServerParams>` /
    /// `Vec<B::Hint>` (deep exactly as much as the backend types'
    /// `Clone` impls are).
    pub fn setup(&self) -> SetupBundle<B> {
        SetupBundle {
            params: self.params,
            backend_params: self.backend_params.clone(),
            hints: self.hints.clone(),
            block: self.block,
        }
    }

    /// Recompute every per-segment hint from scratch over the store's
    /// *current* cells, using the config captured at construction time.
    ///
    /// # Purpose
    ///
    /// The measured §1 denominator (full rebuild time vs. per-block patch
    /// time, `docs/plan.md` §2). It is **not** the repair for a failed
    /// [`Self::apply_block`]: that method is all-or-nothing (ADR-0052), so
    /// a rejected block leaves cells and hints consistent and there is
    /// nothing to repair.
    ///
    /// # What this does not do
    ///
    /// Does **not** change [`Self::block`] — a full rebuild resyncs PIR
    /// state to whatever the cells currently contain. It also does not grow the store's geometry: recovering from
    /// `TableFull` by growing `num_buckets` requires a *new*
    /// `RisePirServer` built over a larger store from authoritative
    /// `(address, balance)` state (the cuckoo store never retains keys,
    /// so this crate cannot do that rebuild from its own internal state
    /// alone) — `full_rebuild` only ever re-derives hints for the
    /// **existing** geometry.
    ///
    /// # Do not wire this into a *serving* process without invalidation
    ///
    /// `risepir-http`'s `NodeState` snapshots `backend_params` once at
    /// construction (its `/answer` length checks depend on them) and
    /// caches one encoded `/setup` whose freshness check is
    /// block-distance only — and a rebuild changes hints *without*
    /// moving the block. Nothing invalidates either today, which is
    /// sound only because nothing in a serving process calls this
    /// (`NodeState::with_server` is read-only). If a future recovery
    /// path runs `full_rebuild` inside a live server, it must also
    /// re-derive `NodeState`'s caches, or `/answer` decodes with stale
    /// reshape geometry and `/setup` serves pre-rebuild bytes — garbage
    /// decodes, which complete mode can surface as a wrong `0x0`.
    /// (Lineage epochs — ADR-0033 — deliberately do *not* change across
    /// a rebuild: seeds persist, and same-lineage deltas remain valid.)
    ///
    /// # Memory
    ///
    /// Allocates one new `ServerParams`/`HintMaterial`/`Hint` set per
    /// segment — accumulated in local vectors — while the *previous* set
    /// stays live in `self.backend_params` / `self.material` /
    /// `self.hints` until every segment has been rebuilt and the three
    /// fields are overwritten in one shot at the end. So peak usage is
    /// roughly **two** hint+material sets at once — hundreds of MB at
    /// deployment scale — never the ~35 GB cell array itself:
    /// `self.store.as_cells()` is borrowed below, exactly as [`Self::new`]
    /// and [`Self::answer`] already do, never copied. Building the new
    /// set before swapping is deliberate, not an oversight: it is what
    /// keeps the old, still-answerable state intact for every segment
    /// right up until this method has proven it can replace all of them,
    /// rather than leaving `self` holding a half-old-half-new `hints`
    /// array if something below were to panic partway through arity.
    ///
    /// # Complexity
    ///
    /// Same as [`Self::new`]: `O(arity × n_rows × lwe_dim × row_width)`.
    pub fn full_rebuild(&mut self) {
        let arity = self.params.arity();
        let segment_size = self.params.segment_size();
        let row_width = self.params.bucket_size * self.params.cells_per_slot();
        let pb = self.params.plaintext_bits;
        let seg_cells = segment_size as usize * row_width as usize;
        // Borrowed, not copied: `self.store` is only *read* below, and the
        // writes further down target the disjoint fields
        // `self.backend_params` / `self.material` / `self.hints` — the
        // borrow checker already permits disjoint field borrows of the
        // same `self`, so there was never a real conflict here to
        // snapshot around. A copy is not an option at this crate's
        // deployment scale either way: `self.store.as_cells()` is the
        // whole PIR database — 23.62 GB at the complete mainnet set's
        // deployed `(arity 2, bucket_size 4)` geometry, ADR-0034 (was
        // 35.4 GB at the previous `(arity 3, bucket_size 4)` geometry —
        // see [`Self::cells`]) — so a `.to_vec()` here would hold the
        // original and the copy live simultaneously, taking peak RSS from
        // ~24.7 GB to ~47 GB today (was ~38 GB to ~73 GB pre-ADR-0034) and
        // turning this method's own documented repair path for a failed
        // [`Self::apply_block`] into the very OOM it exists to recover
        // from.
        let cells: &[u32] = self.store.as_cells();

        let mut backend_params = Vec::with_capacity(arity);
        let mut material = Vec::with_capacity(arity);
        let mut hints = Vec::with_capacity(arity);
        for j in 0..arity {
            let start = j * seg_cells;
            let (sp, mat, h) = B::server_setup(
                &self.backend_config,
                &cells[start..start + seg_cells],
                segment_size,
                row_width,
                pb,
            );
            backend_params.push(sp);
            material.push(mat);
            hints.push(h);
        }
        self.backend_params = backend_params;
        self.material = material;
        self.hints = hints;
        let _ = self.store.drain_mutations();
    }

    /// The server's current block. Our epoch **is** the block number
    /// (`docs/plan.md` §3.4) — strictly monotone across
    /// [`Self::apply_block`] calls that return `Ok`.
    pub const fn block(&self) -> u64 {
        self.block
    }

    /// SCF geometry parameters of the wrapped store.
    pub const fn params(&self) -> CuckooParams {
        self.params
    }
}

// ─── Send + Sync static assertion ───────────────────────────────────────────
//
// `docs/plan.md` ADR-0010: the concrete backend/scheme types are
// auto-`Send + Sync` (every field of `RisePirServer` is: the store,
// `CuckooParams`, `B::Config`/`ServerParams`/`HintMaterial`/`Hint` for
// `SimplePirBackend` are all plain owned data with no interior
// mutability or non-`Send`/`Sync` primitives), so `RwLock<RisePirServer>`
// gives concurrent readers on the hot `answer` path. This is checked at
// compile time regardless of whether `cfg(test)` code runs, but is also
// exercised as an explicit `#[test]` below per this crate's spec so it
// shows up by name in `cargo test` output.
#[cfg(test)]
const fn assert_send<T: Send>() {}
#[cfg(test)]
const fn assert_sync<T: Sync>() {}

#[cfg(test)]
mod tests {
    use super::*;
    use ikpir_common::backend::simple::{SimpleParams, SimpleQuery};
    use ikpir_common::pir_params::simple_max_plaintext_bits;
    use ikpir_common::{SimpleConfig, SimplePirBackend};
    use risepir_proto::geometry::Geometry;
    use risepir_proto::{AddressHash, Balance, ValueError};
    use segmented_cuckoo::{Segmented2aryCuckooKVStore, Segmented2aryScheme};

    // ── Shared small test geometry (per this crate's spec: small enough
    // that the whole suite is fast) ──────────────────────────────────────
    const ARITY: u32 = 2;
    const NUM_BUCKETS: u32 = 2 * 1024;
    const BUCKET_SIZE: u32 = 4;
    const FINGERPRINT_BITS: u32 = 32;
    const KEY_TAG_BITS: u32 = 32;
    const BALANCE_BITS: u32 = 96;
    const CHECKSUM_BITS: u32 = 16;
    const LWE_DIM: u32 = 512;

    /// `plaintext_bits` is *derived* from `risepir_proto`/`ikpir_common`'s
    /// own noise-bound analysis, never hardcoded — matching this crate's
    /// own rule and `risepir-proto`'s established pattern of pinning a
    /// `Geometry` via a struct literal with a computed `plaintext_bits`
    /// (see `risepir_proto::geometry`'s own pinning tests).
    ///
    /// `simple_max_plaintext_bits` does not take `lwe_dim` as an
    /// argument at all (SimplePIR's noise bound depends on `sigma` and
    /// the reshaped row count, not the LWE dimension — see
    /// `ikpir_common::pir_params`'s module docs) so this is exactly as
    /// valid for our `lwe_dim = 512` test config as it would be for the
    /// default 1275.
    fn geometry() -> Geometry {
        let value_bits = KEY_TAG_BITS + BALANCE_BITS + CHECKSUM_BITS;
        let segment_rows = NUM_BUCKETS / ARITY;
        let plaintext_bits = simple_max_plaintext_bits(
            ARITY,
            segment_rows,
            BUCKET_SIZE,
            FINGERPRINT_BITS,
            value_bits,
            SimpleParams::DEFAULT_SIGMA,
        );
        Geometry {
            arity: ARITY,
            num_buckets: NUM_BUCKETS,
            bucket_size: BUCKET_SIZE,
            fingerprint_bits: FINGERPRINT_BITS,
            value_bits,
            plaintext_bits,
        }
    }

    fn value_codec() -> ValueCodec {
        ValueCodec {
            key_tag_bits: KEY_TAG_BITS,
            balance_bits: BALANCE_BITS,
            checksum_bits: CHECKSUM_BITS,
        }
    }

    fn config() -> SimpleConfig {
        SimpleConfig {
            lwe_dim: LWE_DIM,
            ..Default::default()
        }
    }

    fn empty_store(geom: &Geometry) -> Segmented2aryCuckooKVStore {
        Segmented2aryCuckooKVStore::new(
            geom.num_buckets,
            geom.bucket_size,
            geom.fingerprint_bits,
            geom.value_bits,
            geom.plaintext_bits,
        )
        .unwrap()
    }

    fn server(geom: &Geometry) -> RisePirServer<Segmented2aryScheme, SimplePirBackend> {
        RisePirServer::new(empty_store(geom), config(), value_codec(), 0)
    }

    /// Deterministic distinct address for index `i` (LE bytes of `i` in
    /// the low 8 bytes, zero-padded) — the exact bytes don't matter, only
    /// that distinct `i` give distinct 32-byte keys.
    fn addr(i: u64) -> AddressHash {
        let mut a = [0u8; 32];
        a[..8].copy_from_slice(&i.to_le_bytes());
        a
    }

    /// Small dependency-free deterministic PRNG (xorshift64*) so tests
    /// don't need a `rand` dev-dependency just to generate varied test
    /// balances — mirrors the style `risepir-proto`'s own fuzz tests use.
    struct Xorshift64(u64);
    impl Xorshift64 {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    // ── 1. epoch_is_block ───────────────────────────────────────────────

    /// Applying 3 blocks of 100 changes each must produce exactly 3
    /// `BlockDelta`s, each with `.block` matching what was passed, and
    /// each non-empty (100 fresh addresses per block guarantees every
    /// block actually touches cells).
    #[test]
    fn epoch_is_block() {
        let geom = geometry();
        let mut s = server(&geom);
        let mut deltas = Vec::new();

        for block in 1u64..=3 {
            let changes: Vec<(AddressHash, Balance)> = (0..100u64)
                .map(|i| {
                    (
                        addr(block * 1_000 + i),
                        1_000_000_000_000_000_000u128 + u128::from(block * 1_000 + i),
                    )
                })
                .collect();
            let delta = s
                .apply_block(&BlockUpdate {
                    block,
                    changes,
                    credits: vec![],
                })
                .unwrap();
            assert_eq!(delta.block, block);
            assert!(
                delta.per_segment.iter().any(|seg| !seg.is_empty()),
                "block {block}'s delta must be non-empty"
            );
            deltas.push(delta);
        }

        assert_eq!(
            deltas.len(),
            3,
            "exactly 3 BlockDeltas for 3 apply_block calls"
        );
        assert_eq!(s.block(), 3);
    }

    // ── 2. batched_equals_per_mutation ──────────────────────────────────

    /// The decisive equivalence: batching must change cost, not
    /// semantics.
    ///
    /// Two claims, both load-bearing, checked separately because they
    /// need different fixtures to be *meaningful* (see the "why not a
    /// direct hint comparison" note below):
    ///
    /// 1. **Delta content is batching-invariant**, checked against a real
    ///    `ikpir_server::IkpirServer` — an external, independently
    ///    implemented oracle for this crate's [`crate::fold`]
    ///    reimplementation. The same N mutations, folded either one at a
    ///    time (as `IkpirServer::update` does via its own private
    ///    `fold_mutations_into_row_deltas`) or in a single batch (as
    ///    [`RisePirServer::apply_block`] does via this crate's
    ///    reimplementation of the same algorithm), must produce the
    ///    identical sparse `(row, offset, delta)` transcript once
    ///    coalesced with [`BlockDelta::coalesce`].
    /// 2. **Hint-patch linearity**: patching a hint once with the
    ///    *summed* deltas must produce the bit-identical hint to patching
    ///    it N times with the individual deltas, given the same starting
    ///    hint and the same public matrix `A`.
    ///
    /// # Why this test does not compare `IkpirServer`'s hint bytes
    /// directly against `RisePirServer`'s
    ///
    /// `IndexPirBackend::server_setup` samples a fresh random seed for
    /// `A` on every call (`SimplePirBackend::server_setup` calls
    /// `rand::rng().fill_bytes(..)` with no way to inject a fixed seed
    /// through the public API, and there is no public constructor for
    /// either `IkpirServer` or `RisePirServer` that accepts a
    /// pre-built `(ServerParams, Hint)` pair instead of calling
    /// `server_setup` itself). So an independently-constructed
    /// `IkpirServer` and `RisePirServer` — even from byte-identical
    /// starting stores and configs — end up with *different* `A`
    /// matrices and therefore *different* hint bytes, by construction,
    /// regardless of whether either implementation is correct. Directly
    /// asserting `ikpir.setup().hints[j].data == risepir.setup().hints[j].data`
    /// would not test batching semantics at all — it would just test
    /// whether two independent random samples happened to collide, which
    /// they will not. **This is a real, reported constraint of the
    /// upstream public API, not a shortcut taken in this test:** see this
    /// crate's delivery report.
    ///
    /// So claim 2 is instead checked *within* `RisePirServer`'s own
    /// randomness: replay the same N mutations one at a time against a
    /// clone of its own genesis store, patching a clone of its own
    /// genesis hint using its own seed (deterministically re-expanded via
    /// `IndexPirBackend::expand_hint_material`, whose determinism is part
    /// of the trait's documented contract), and compare against
    /// `RisePirServer`'s actual post-`apply_block` hint. That isolates
    /// "batched patch == sequential patch" from "did `server_setup`'s RNG
    /// happen to agree" — the latter is not a claim this design makes or
    /// needs.
    #[test]
    fn batched_equals_per_mutation() {
        let geom = geometry();
        let cfg = config();
        let codec = value_codec();

        // Common genesis: every subsequent change below is an `update`
        // (never an `insert`), so no cuckoo kick is ever triggered —
        // `CuckooKVStore::update` consults no RNG at all — which is what
        // lets every store clone built from this same genesis evolve
        // identically no matter which high-level type drives it.
        const N: u64 = 100;
        let mut genesis_store = empty_store(&geom);
        for i in 0..N {
            let v = codec
                .encode(&addr(i), 1_000_000_000_000_000_000u128 + u128::from(i))
                .unwrap();
            genesis_store.insert(addr(i), &v).unwrap();
        }
        let cells0 = genesis_store.snapshot_cells();
        let params0 = genesis_store.params();
        let n0 = genesis_store.num_items();

        let changes: Vec<(AddressHash, Balance)> = (0..N)
            .map(|i| (addr(i), 9_000_000_000_000_000_000u128 + u128::from(i) * 7))
            .collect();

        // ── Claim 1: delta content, against a real IkpirServer oracle. ──
        let ikpir_store =
            Segmented2aryCuckooKVStore::from_cells(cells0.clone(), params0, n0).unwrap();
        let mut ikpir: ikpir_server::IkpirServer<Segmented2aryScheme, SimplePirBackend> =
            ikpir_server::IkpirServer::new(ikpir_store, cfg.clone());

        let mut per_mutation_deltas = Vec::with_capacity(changes.len());
        for (a, bal) in &changes {
            let v = codec.encode(a, *bal).unwrap();
            let bundle = ikpir
                .update(a, &v)
                .expect("every address was pre-inserted into genesis");
            per_mutation_deltas.push(BlockDelta {
                block: bundle.epoch,
                per_segment: bundle.per_segment_row_deltas,
            });
        }
        let ikpir_coalesced = BlockDelta::coalesce(&per_mutation_deltas).unwrap();

        let risepir_store =
            Segmented2aryCuckooKVStore::from_cells(cells0.clone(), params0, n0).unwrap();
        let mut risepir: RisePirServer<Segmented2aryScheme, SimplePirBackend> =
            RisePirServer::new(risepir_store, cfg.clone(), codec, 0);
        let genesis_bundle = risepir.setup();

        let n = changes.len() as u64;
        let risepir_delta = risepir
            .apply_block(&BlockUpdate {
                block: n,
                changes: changes.clone(),
                credits: vec![],
            })
            .unwrap();

        assert!(
            risepir_delta.per_segment.iter().any(|seg| !seg.is_empty()),
            "sanity: the compared delta must be non-empty, or the equality check below is vacuous"
        );
        assert_eq!(
            ikpir_coalesced.per_segment, risepir_delta.per_segment,
            "batched fold must produce the identical sparse delta transcript as N per-mutation folds \
             — if this differs, either this crate's `fold` reimplementation or `apply_block`'s \
             per-change plumbing has diverged from upstream's semantics"
        );
        assert_eq!(ikpir_coalesced.block, risepir_delta.block);

        // ── Claim 2: hint-patch linearity, within RisePirServer's own
        // randomness (see the doc comment above for why not cross-system). ──
        let final_bundle = risepir.setup();

        let mut replay_store = Segmented2aryCuckooKVStore::from_cells(cells0, params0, n0).unwrap();
        replay_store.enable_mutation_log();
        let _ = replay_store.drain_mutations();

        let material: Vec<_> = genesis_bundle
            .backend_params
            .iter()
            .map(SimplePirBackend::expand_hint_material)
            .collect();
        let mut replay_hints = genesis_bundle.hints.clone();

        for (a, bal) in &changes {
            let v = value_codec().encode(a, *bal).unwrap();
            replay_store.update(a, &v).unwrap();
            let muts = replay_store.drain_mutations();
            let row_deltas = fold_mutations_into_row_deltas(&muts, &params0);
            for (j, deltas) in row_deltas.iter().enumerate() {
                if !deltas.is_empty() {
                    SimplePirBackend::server_patch_hint(
                        &genesis_bundle.backend_params[j],
                        &material[j],
                        &mut replay_hints[j],
                        deltas,
                        HintPatchMode::EntryLevel,
                    );
                }
            }
        }

        assert!(
            replay_hints
                .iter()
                .zip(&genesis_bundle.hints)
                .any(|(patched, genesis)| patched.data != genesis.data),
            "sanity: at least one segment's hint must actually change from genesis, or the \
             bit-identity check below is vacuous"
        );
        for (j, (replayed, final_hint)) in replay_hints.iter().zip(&final_bundle.hints).enumerate()
        {
            assert_eq!(
                replayed.data, final_hint.data,
                "segment {j}: one batched patch must be bit-identical to N sequential patches \
                 over the same starting hint and the same A"
            );
        }
    }

    // ── Extra: failure drains the log so nothing leaks into the next
    // block (the precedent `apply_block`'s docs cite: `IkpirServer`'s own
    // `mutation_log_drained_on_failure` test). Not one of this crate's 7
    // named required tests, but directly exercises the "at minimum,
    // drain the mutation log so no partial deltas leak" requirement. ──

    /// A block that fails partway through (here: one change succeeds,
    /// the next overflows) must be undone completely (#57) and must not let
    /// the successful prefix's mutation leak into a *later* block's delta. Verified by comparing the next
    /// successful block's delta against an oracle server that only ever
    /// saw that later block's own change — if the prefix leaked, the two
    /// deltas would differ (the real server's would additionally contain
    /// the leaked address's row).
    #[test]
    fn apply_block_failure_drains_log_so_no_leak_into_next_block() {
        let geom = geometry();
        let codec = value_codec();
        let cfg = config();

        let mut genesis_store = empty_store(&geom);
        genesis_store
            .insert(addr(0), &codec.encode(&addr(0), 1_000u128).unwrap())
            .unwrap();
        genesis_store
            .insert(addr(1), &codec.encode(&addr(1), 2_000u128).unwrap())
            .unwrap();
        let cells0 = genesis_store.snapshot_cells();
        let params0 = genesis_store.params();
        let n0 = genesis_store.num_items();

        let mut s: RisePirServer<Segmented2aryScheme, SimplePirBackend> = RisePirServer::new(
            Segmented2aryCuckooKVStore::from_cells(cells0.clone(), params0, n0).unwrap(),
            cfg.clone(),
            codec,
            0,
        );

        // Block 1: addr(0)'s update succeeds first (reaching the store's
        // cells), then addr(999)'s balance overflows — the whole block
        // is rejected.
        let overflow = 1u128 << BALANCE_BITS;
        let pre_hints = s.setup().hints;
        let err = s
            .apply_block(&BlockUpdate {
                block: 1,
                changes: vec![(addr(0), 5_000u128), (addr(999), overflow)],
                credits: vec![],
            })
            .unwrap_err();
        assert_eq!(err, ServerError::Encode(ValueError::BalanceOverflow));
        assert_eq!(
            s.block(),
            0,
            "failed block 1 must not advance the block counter"
        );
        // #57: the rejected block is undone, not merely un-logged — the
        // update to addr(0) that reached the store must be rolled back, so
        // the cells still match the (untouched) hints.
        assert!(
            s.cells() == &cells0[..],
            "failed block 1 must leave the cells exactly as they were"
        );
        assert!(s.setup().hints == pre_hints, "hints must be untouched");
        assert_eq!(s.num_items(), n0);
        assert_eq!(s.balance_of(&addr(0)).unwrap(), Some(1_000));
        assert_eq!(s.balance_of(&addr(1)).unwrap(), Some(2_000));

        // Block 2: only addr(1) changes.
        let delta2 = s
            .apply_block(&BlockUpdate {
                block: 2,
                changes: vec![(addr(1), 6_000u128)],
                credits: vec![],
            })
            .unwrap();

        // Oracle: a server that only ever saw the original genesis (no
        // addr(0) tampering) and this one addr(1) change. addr(1)'s fold
        // output depends only on its own old→new transition, which is
        // identical in both scenarios, so an honest implementation's
        // `delta2` must match this exactly.
        let mut oracle: RisePirServer<Segmented2aryScheme, SimplePirBackend> = RisePirServer::new(
            Segmented2aryCuckooKVStore::from_cells(cells0, params0, n0).unwrap(),
            cfg,
            value_codec(),
            0,
        );
        let oracle_delta = oracle
            .apply_block(&BlockUpdate {
                block: 1,
                changes: vec![(addr(1), 6_000u128)],
                credits: vec![],
            })
            .unwrap();

        assert_eq!(
            delta2.per_segment, oracle_delta.per_segment,
            "block 2's delta must reflect only addr(1)'s change — not a leaked copy of \
             addr(0)'s change from the failed block 1"
        );
    }

    // ── 3. balance_overflow_is_rejected ─────────────────────────────────

    /// A balance `>= 2^balance_bits` must return `Err` and never
    /// truncate; the server's block must not advance.
    #[test]
    fn balance_overflow_is_rejected() {
        let geom = geometry();
        let mut s = server(&geom);
        let overflow_balance: Balance = 1u128 << BALANCE_BITS;
        let update = BlockUpdate {
            block: 1,
            changes: vec![(addr(0), overflow_balance)],
            credits: vec![],
        };

        let err = s.apply_block(&update).unwrap_err();
        assert_eq!(err, ServerError::Encode(ValueError::BalanceOverflow));
        assert_eq!(
            s.block(),
            0,
            "a rejected block must not advance the server's block"
        );

        // The boundary value itself must still succeed, proving this
        // isn't an off-by-one rejecting valid balances too.
        let ok_update = BlockUpdate {
            block: 1,
            changes: vec![(addr(0), overflow_balance - 1)],
            credits: vec![],
        };
        assert!(s.apply_block(&ok_update).is_ok());
    }

    // ── delete-on-zero (ADR-0015) ───────────────────────────────────────

    /// A `balance == 0` change for a key that was never inserted must be a
    /// no-op: `Ok`, an empty delta, and the block still advances — never an
    /// error. An absent account already answers `0x0` by absence, so
    /// "setting it to zero" changes nothing.
    #[test]
    fn delete_absent_key_is_noop() {
        let geom = geometry();
        let mut s = server(&geom);
        let delta = s
            .apply_block(&BlockUpdate {
                block: 1,
                changes: vec![(addr(99_999), 0)],
                credits: vec![],
            })
            .unwrap();
        assert!(
            delta.per_segment.iter().all(|seg| seg.is_empty()),
            "a no-op delete must produce an empty delta"
        );
        assert_eq!(
            s.block(),
            1,
            "even a no-op block advances the block counter"
        );
    }

    /// `balance == 0` deletes a present key. Insert K, delete it, then
    /// delete it again: the first delete changes cells; the second is a
    /// no-op (K is already gone), proving the first actually *removed* K
    /// rather than storing a zero value. (The full client-level proof that
    /// a deleted key reads back as `NotFound` — which distinguishes a real
    /// delete from an update-to-zero — lives in `risepir-feed`'s `pipeline`
    /// integration test, which has a client; this crate cannot.)
    #[test]
    fn delete_on_zero_removes_key() {
        let geom = geometry();
        let mut s = server(&geom);
        let k = addr(7);

        s.apply_block(&BlockUpdate {
            block: 1,
            changes: vec![(k, 5_000_000_000_000_000_000u128)],
            credits: vec![],
        })
        .unwrap();

        let d2 = s
            .apply_block(&BlockUpdate {
                block: 2,
                changes: vec![(k, 0)],
                credits: vec![],
            })
            .unwrap();
        assert!(
            d2.per_segment.iter().any(|seg| !seg.is_empty()),
            "deleting a present key must change cells"
        );

        let d3 = s
            .apply_block(&BlockUpdate {
                block: 3,
                changes: vec![(k, 0)],
                credits: vec![],
            })
            .unwrap();
        assert!(
            d3.per_segment.iter().all(|seg| seg.is_empty()),
            "re-deleting an already-absent key must be a no-op (empty delta)"
        );
        assert_eq!(s.block(), 3);
    }

    // ── apply_block_reporting: classification + touched_cells (B7/B9) ────

    /// A block mixing every [`ChangeKind`] — an insert, an update, a
    /// delete, and a no-op delete (a zero-balance change for a key that
    /// was never present) — classifies each correctly, and the two
    /// invariants [`BlockApplyReport`]'s own docs state both hold:
    /// `inserts + updates + deletes` equals the actual number of store
    /// operations (checked against `balance_of` reads of the resulting
    /// store, not merely re-derived from the same counters), and
    /// `changes + credits` equals the sum of all four counters.
    #[test]
    fn apply_block_reporting_classifies_every_change_kind() {
        let geom = geometry();
        let mut s = server(&geom);

        // Genesis: addr(1), addr(2), addr(3) inserted.
        let (_delta, report1) = s
            .apply_block_reporting(&BlockUpdate {
                block: 1,
                changes: vec![
                    (addr(1), 1_000u128),
                    (addr(2), 2_000u128),
                    (addr(3), 3_000u128),
                ],
                credits: vec![],
            })
            .unwrap();
        assert_eq!(report1.inserts, 3, "three fresh addresses: three inserts");
        assert_eq!(report1.updates, 0);
        assert_eq!(report1.deletes, 0);
        assert_eq!(report1.noop_deletes, 0);
        assert_eq!(report1.changes, 3, "update.changes.len()");
        assert_eq!(report1.credits, 0, "update.credits.len()");

        // Block 2: addr(1) -> update; addr(2) -> delete; addr(4) -> no-op
        // delete (never present); addr(5) -> insert; addr(3) -> credited
        // (resolves to an update, since addr(3) already exists).
        let (delta2, report2) = s
            .apply_block_reporting(&BlockUpdate {
                block: 2,
                changes: vec![
                    (addr(1), 1_500u128),
                    (addr(2), 0u128),
                    (addr(4), 0u128),
                    (addr(5), 5_000u128),
                ],
                credits: vec![(addr(3), 300u128)],
            })
            .unwrap();

        assert_eq!(report2.inserts, 1, "addr(5) is fresh: one insert");
        assert_eq!(
            report2.updates, 2,
            "addr(1) (a change) and addr(3) (a credit) both resolve to updates"
        );
        assert_eq!(report2.deletes, 1, "addr(2) had a balance: one delete");
        assert_eq!(
            report2.noop_deletes, 1,
            "addr(4) was never present: a no-op delete"
        );
        assert_eq!(report2.changes, 4, "update.changes.len()");
        assert_eq!(report2.credits, 1, "update.credits.len()");

        // Invariant 1 (BlockApplyReport's own docs): inserts+updates+deletes
        // equals the number of actual store operations — verified here
        // against the resulting store contents, not just re-summed from
        // the same counters.
        assert_eq!(report2.inserts + report2.updates + report2.deletes, 4);
        assert_eq!(s.balance_of(&addr(1)).unwrap(), Some(1_500), "updated");
        assert_eq!(s.balance_of(&addr(2)).unwrap(), None, "deleted");
        assert_eq!(s.balance_of(&addr(4)).unwrap(), None, "never present");
        assert_eq!(s.balance_of(&addr(5)).unwrap(), Some(5_000), "inserted");
        assert_eq!(
            s.balance_of(&addr(3)).unwrap(),
            Some(3_300),
            "credited: 3_000 prior + 300"
        );

        // Invariant 2: every change/credit resolves to exactly one
        // ChangeKind, so the four counters sum to changes + credits.
        assert_eq!(
            report2.inserts + report2.updates + report2.deletes + report2.noop_deletes,
            report2.changes + report2.credits
        );

        // touched_cells (B9's per-block numerator) equals the sum of
        // `(row, offset)` delta entries actually present in the returned
        // BlockDelta — computed independently from the public delta
        // shape, not from `report`'s own bookkeeping.
        let counted_from_delta: u64 = delta2
            .per_segment
            .iter()
            .map(|seg| {
                seg.iter()
                    .map(|(_row, cells)| cells.len() as u64)
                    .sum::<u64>()
            })
            .sum();
        assert_eq!(report2.touched_cells, counted_from_delta);
        assert!(
            report2.touched_cells > 0,
            "this block touched real cells; touched_cells must not be trivially zero"
        );
    }

    // ── 4. delta_ring_window ─────────────────────────────────────────────

    /// A range fully inside the retention window returns the coalesced
    /// delta; a range reaching outside it returns `None`.
    #[test]
    fn delta_ring_window() {
        use crate::delta_ring::DeltaRing;

        let geom = geometry();
        let mut s = server(&geom);
        let mut ring = DeltaRing::new(5);
        let mut deltas = Vec::new();

        for block in 1u64..=8 {
            let changes = vec![(
                addr(block),
                42_000_000_000_000_000_000u128 + u128::from(block),
            )];
            let d = s
                .apply_block(&BlockUpdate {
                    block,
                    changes,
                    credits: vec![],
                })
                .unwrap();
            ring.push(d.clone());
            deltas.push(d);
        }

        // Capacity 5 retains the last 5 pushes: blocks 4..=8.
        assert_eq!(ring.oldest(), Some(4));
        assert_eq!(ring.head(), Some(8));

        // Inside window: range(4, 8) == coalesce(blocks 5..=8).
        let expected = BlockDelta::coalesce(&deltas[4..8]).unwrap();
        assert_eq!(ring.range(4, 8), Some(expected));

        // Outside window: block 1's worth of history (needed to bridge
        // from_block=0) has already been evicted.
        assert_eq!(ring.range(0, 8), None);
    }

    // ── 5. coalesced_delta_is_magnitude_bounded ─────────────────────────

    /// Over 200 blocks of churn, every coalesced delta cell must satisfy
    /// `|Δ| < 2^plaintext_bits` — the invariant that licenses the compact
    /// varint/zigzag wire codec (`docs/verification.md`,
    /// "coalesced deltas are magnitude-bounded").
    #[test]
    fn coalesced_delta_is_magnitude_bounded() {
        let geom = geometry();
        let mut s = server(&geom);
        let pool: Vec<AddressHash> = (0..64u64).map(addr).collect();
        let mut rng = Xorshift64(0xDEAD_BEEF_CAFE_F00D);

        let mut deltas = Vec::new();
        for block in 1u64..=200u64 {
            let changes: Vec<(AddressHash, Balance)> = (0..10)
                .map(|_| {
                    let idx = (rng.next() % pool.len() as u64) as usize;
                    let balance = u128::from(rng.next()) % (1u128 << BALANCE_BITS);
                    (pool[idx], balance)
                })
                .collect();
            let d = s
                .apply_block(&BlockUpdate {
                    block,
                    changes,
                    credits: vec![],
                })
                .unwrap();
            deltas.push(d);
        }

        let bound: u64 = 1u64 << geom.plaintext_bits;
        let check_bounded = |d: &BlockDelta| {
            for seg in &d.per_segment {
                for (_, cells) in seg {
                    for (_, delta) in cells {
                        assert!(
                            delta.unsigned_abs() < bound,
                            "|delta|={} exceeds bound 2^{}={bound}",
                            delta.unsigned_abs(),
                            geom.plaintext_bits
                        );
                    }
                }
            }
        };

        // The full 200-block coalesce is the headline check...
        check_bounded(&BlockDelta::coalesce(&deltas).unwrap());
        // ...plus a couple of sub-windows for extra coverage of the
        // telescoping property at different spans.
        check_bounded(&BlockDelta::coalesce(&deltas[0..50]).unwrap());
        check_bounded(&BlockDelta::coalesce(&deltas[100..200]).unwrap());
    }

    // ── 6. answer_does_not_require_client_epoch ─────────────────────────

    /// A query built against an old server state must still be answered
    /// `Ok` after the server has advanced many blocks — contrast
    /// `IkpirServer::answer`, which would return `StaleEpoch` in the
    /// analogous situation.
    #[test]
    fn answer_does_not_require_client_epoch() {
        let geom = geometry();
        let mut s = server(&geom);

        let bundle = s.setup();
        let mut states: Vec<_> = bundle
            .backend_params
            .iter()
            .zip(&bundle.hints)
            .map(|(p, h)| SimplePirBackend::client_setup(p, h))
            .collect();
        let queries: Vec<SimpleQuery> = states
            .iter_mut()
            .map(|st| SimplePirBackend::client_query(st, 0))
            .collect();

        for block in 1u64..=50 {
            let changes = vec![(
                addr(block),
                7_000_000_000_000_000_000u128 + u128::from(block),
            )];
            s.apply_block(&BlockUpdate {
                block,
                changes,
                credits: vec![],
            })
            .unwrap();
        }

        let (responses, answered_at) = s
            .answer(&queries)
            .expect("answer must succeed regardless of how stale the query's construction is");
        assert_eq!(responses.len(), geom.arity as usize);
        assert_eq!(
            answered_at, 50,
            "the response must name the server's actual head"
        );
    }

    // ── 7. malformed_query_rejected ─────────────────────────────────────

    /// Wrong segment count must produce a clean `Err`, never a panic.
    #[test]
    fn malformed_query_rejected() {
        let geom = geometry();
        let s = server(&geom);

        let empty: Vec<SimpleQuery> = Vec::new();
        assert_eq!(
            s.answer(&empty).unwrap_err(),
            ServerError::MalformedQuery {
                expected: geom.arity as usize,
                got: 0
            }
        );

        // Also check a too-many-segments query, built from real (valid)
        // queries duplicated, to rule out an off-by-one that only
        // catches "too few".
        let bundle = s.setup();
        let mut states: Vec<_> = bundle
            .backend_params
            .iter()
            .zip(&bundle.hints)
            .map(|(p, h)| SimplePirBackend::client_setup(p, h))
            .collect();
        let mut too_many: Vec<SimpleQuery> = states
            .iter_mut()
            .map(|st| SimplePirBackend::client_query(st, 0))
            .collect();
        too_many.push(too_many[0].clone());
        assert_eq!(
            s.answer(&too_many).unwrap_err(),
            ServerError::MalformedQuery {
                expected: geom.arity as usize,
                got: geom.arity as usize + 1
            }
        );
    }

    // ── compile-time Send + Sync assertion ──────────────────────────────

    /// `docs/plan.md` ADR-0010: the concrete types are auto-`Send + Sync`,
    /// so `RwLock<RisePirServer<..>>` must compile and work across
    /// threads. The assertions themselves run at compile time (a `const
    /// fn` bounded by `T: Send` cannot even be named if `T` is not
    /// `Send`); this is a `#[test]` so it is discoverable and reported by
    /// name in `cargo test` output, per this crate's spec.
    #[test]
    fn risepir_server_is_send_and_sync() {
        assert_send::<RisePirServer<Segmented2aryScheme, SimplePirBackend>>();
        assert_sync::<RisePirServer<Segmented2aryScheme, SimplePirBackend>>();
    }
}

#[cfg(test)]
mod verified_apply_tests {
    //! End-to-end `apply_block` behavior under engineered fingerprint
    //! collisions (ADR-0017) and withdrawal credits — the server-level
    //! counterpart of `crate::verified`'s store-level tests.

    use super::*;
    use crate::quarantine::QUARANTINE_CAP;
    use ikpir_common::backend::simple::SimpleParams;
    use ikpir_common::pir_params::simple_max_plaintext_bits;
    use ikpir_common::{IndexPirBackend, SimpleConfig, SimplePirBackend};
    use risepir_proto::{AddressHash, Balance, ValueError};
    use segmented_cuckoo::{CuckooParams, Segmented2aryCuckooKVStore, Segmented2aryScheme};
    use std::collections::HashMap;

    const NUM_BUCKETS: u32 = 2 * 8; // tiny: keeps the birthday search ~2^18
    const BUCKET_SIZE: u32 = 4;
    const FP_BITS: u32 = 32;
    const BALANCE_BITS: u32 = 96;

    fn codec() -> ValueCodec {
        ValueCodec {
            key_tag_bits: 32,
            balance_bits: BALANCE_BITS,
            checksum_bits: 16,
        }
    }

    fn tiny_server() -> RisePirServer<Segmented2aryScheme, SimplePirBackend> {
        server_with(codec())
    }

    fn server_with(codec: ValueCodec) -> RisePirServer<Segmented2aryScheme, SimplePirBackend> {
        let pb = simple_max_plaintext_bits(
            2,
            NUM_BUCKETS / 2,
            BUCKET_SIZE,
            FP_BITS,
            codec.value_bits(),
            SimpleParams::DEFAULT_SIGMA,
        );
        let store = Segmented2aryCuckooKVStore::new(
            NUM_BUCKETS,
            BUCKET_SIZE,
            FP_BITS,
            codec.value_bits(),
            pb,
        )
        .unwrap();
        RisePirServer::new(store, SimpleConfig::with_lwe_dim(256), codec, 0)
    }

    fn addr(i: u64) -> AddressHash {
        let mut a = [0u8; 32];
        a[..8].copy_from_slice(&i.to_le_bytes());
        a
    }

    /// Same deterministic search as `verified::tests::colliding_pair`.
    fn colliding_pair(params: &CuckooParams) -> (AddressHash, AddressHash) {
        let mut seen: HashMap<(u64, u32), u64> = HashMap::new();
        for i in 0u64..30_000_000 {
            let a = addr(i);
            let (fp, idx) = params.candidate_buckets(&a);
            if let Some(&j) = seen.get(&(fp, idx[0])) {
                return (addr(j), a);
            }
            seen.insert((fp, idx[0]), i);
        }
        panic!("no (fingerprint, first-bucket) collision found in 30M keys");
    }

    fn block(n: u64, changes: Vec<(AddressHash, Balance)>) -> BlockUpdate {
        BlockUpdate {
            block: n,
            changes,
            credits: vec![],
        }
    }

    /// The regression ADR-0017 exists for: a `(A, 0)` change for an
    /// *absent* A whose fingerprint collides with a present foreign B must
    /// be a no-op — never a delete of B's entry (which is what the store's
    /// own fp-only `delete` does; pinned in `verified`'s tests).
    #[test]
    fn zero_change_for_absent_colliding_key_is_noop() {
        let mut s = tiny_server();
        let (a, b) = colliding_pair(&s.params());
        let b_balance: Balance = 42_000_000_000_000_000_000u128;

        s.apply_block(&block(1, vec![(b, b_balance)])).unwrap();
        let delta = s.apply_block(&block(2, vec![(a, 0)])).unwrap();

        assert!(
            delta.per_segment.iter().all(|seg| seg.is_empty()),
            "the (A, 0) no-op must produce an empty delta"
        );
        assert_eq!(s.block(), 2, "the no-op block still advances the head");
        assert_eq!(
            s.balance_of(&b).unwrap(),
            Some(b_balance),
            "B's entry must survive a zero-change for its fp-colliding absent neighbour"
        );
        assert_eq!(s.balance_of(&a).unwrap(), None);
    }

    /// The slot range `(bucket, slot)` covers in the flat cell array.
    fn slot_range(s: &TinyServer, bucket: u32, slot: u32) -> std::ops::Range<usize> {
        s.params().slot_cell_range(bucket, slot)
    }

    /// Where `k`'s own entry sits, and whether it is shadowed.
    fn own_slot(s: &TinyServer, k: &AddressHash) -> (u32, u32, bool) {
        match verified::locate(&s.store, &s.value_codec, k) {
            Located::Own {
                bucket,
                slot,
                shadowed,
                ..
            } => (bucket, slot, shadowed),
            other => panic!("expected Own, got {other:?}"),
        }
    }

    /// **#54 (ADR-0055).** Both colliding keys coexist (insert only writes
    /// empty slots); a write to the *shadowed* one used to be refused with
    /// `FingerprintAmbiguity` (a cheap, attacker-forced halt). It now goes
    /// to the key's own slot, byte-for-byte what the store's `update` /
    /// `delete` would write there, and never touches the foreign neighbour.
    #[test]
    fn shadowed_write_updates_own_slot_and_leaves_foreign_untouched() {
        let mut s = tiny_server();
        let (a, b) = colliding_pair(&s.params());
        let (b0, a0) = (7_000_000_000u128, 9_999_999_999u128);

        s.apply_block(&block(1, vec![(b, b0)])).unwrap();
        s.apply_block(&block(2, vec![(a, a0)])).unwrap();
        let (bk, a_slot, a_shadowed) = own_slot(&s, &a);
        let (bk_b, b_slot, b_shadowed) = own_slot(&s, &b);
        assert!(a_shadowed && !b_shadowed, "fixture: A behind B");
        assert_eq!(bk, bk_b, "same bucket by construction");
        let a_range = slot_range(&s, bk, a_slot);
        let b_range = slot_range(&s, bk, b_slot);
        assert_eq!(s.num_items(), 2);
        assert_hints_match_cells(&s, "fixture");

        // ── update the shadowed A ──
        let before = s.cells().to_vec();
        let delta = s.apply_block(&block(3, vec![(a, 1u128)])).unwrap();
        assert_eq!(s.block(), 3);
        assert_eq!(s.balance_of(&a).unwrap(), Some(1));
        assert_eq!(s.balance_of(&b).unwrap(), Some(b0), "B unchanged");
        assert_eq!(s.num_items(), 2);
        let after = s.cells().to_vec();
        for (i, (x, y)) in before.iter().zip(&after).enumerate() {
            if !a_range.contains(&i) {
                assert_eq!(x, y, "cell {i} outside A's slot must not move");
            }
        }
        assert!(
            before[b_range.clone()] == after[b_range.clone()],
            "B's slot is byte-identical"
        );
        // A's slot is exactly an encode of the new balance under A's fp.
        let (fp_a, _) = s.params().candidate_buckets(&a);
        let (slot_fp, bytes) =
            segmented_cuckoo::unpack_slot_cells(&s.params(), &after[a_range.clone()]);
        assert_eq!(slot_fp, fp_a, "update keeps the fingerprint");
        assert_eq!(bytes, codec().encode(&a, 1).unwrap());
        // The delta is non-empty, confined to A's bucket row, and the hint
        // still equals A·D (so the delta was exactly the cell difference).
        let rows: Vec<u32> = delta
            .per_segment
            .iter()
            .flat_map(|seg| seg.iter().map(|(row, _)| *row))
            .collect();
        assert_eq!(rows.len(), 1, "one slot ⇒ one touched row");
        assert_hints_match_cells(&s, "after shadowed update");

        // ── delete the shadowed A ──
        let before = s.cells().to_vec();
        s.apply_block(&block(4, vec![(a, 0)])).unwrap();
        assert_eq!(s.balance_of(&a).unwrap(), None, "A is gone");
        assert_eq!(s.balance_of(&b).unwrap(), Some(b0), "B intact");
        assert_eq!(
            s.num_items(),
            1,
            "num_items exact after slot-addressed delete"
        );
        let after = s.cells().to_vec();
        assert!(
            after[a_range.clone()].iter().all(|&c| c == 0),
            "a freed slot is all-zero (PIR matvec requires it)"
        );
        assert!(before[b_range.clone()] == after[b_range.clone()]);
        assert_hints_match_cells(&s, "after shadowed delete");

        // A can come back (first empty slot) and is shadowed again; a no-op
        // delete of the already-absent A touches nothing.
        s.apply_block(&block(5, vec![(a, 0)])).unwrap();
        s.apply_block(&block(6, vec![(a, 55u128)])).unwrap();
        assert_eq!(s.balance_of(&a).unwrap(), Some(55));
        assert_eq!(s.num_items(), 2);
        assert!(own_slot(&s, &a).2);
        // And the foreign B (Own, not shadowed) still takes the upstream path.
        s.apply_block(&block(7, vec![(b, 0)])).unwrap();
        assert_eq!(s.balance_of(&b).unwrap(), None);
        assert_eq!(s.balance_of(&a).unwrap(), Some(55));
        assert_eq!(s.num_items(), 1);
        assert_hints_match_cells(&s, "end");
    }

    /// The #54 attack at tiny geometry: an adversary who controls two
    /// colliding keys funds one, funds the other, then touches one again —
    /// three one-wei-class blocks that halted the follower. Both orders
    /// (the shadowed key touched, the shadowing key touched) must apply
    /// cleanly with the right balances, including in-block repeats, a
    /// delete-then-reinsert and a credit to the shadowed key.
    #[test]
    fn grinding_a_colliding_pair_cannot_halt_apply() {
        for a_first in [true, false] {
            let mut s = tiny_server();
            let (x, y) = colliding_pair(&s.params());
            let (first, second) = if a_first { (x, y) } else { (y, x) };
            // `second` is inserted behind `first` ⇒ `second` is shadowed.
            s.apply_block(&block(1, vec![(first, 1)])).unwrap();
            s.apply_block(&block(2, vec![(second, 1)])).unwrap();
            assert!(own_slot(&s, &second).2, "fixture: second is shadowed");

            // Touch the shadowed key again (the block that used to halt).
            s.apply_block(&block(3, vec![(second, 2)])).unwrap();
            assert_eq!(s.balance_of(&second).unwrap(), Some(2));
            assert_eq!(s.balance_of(&first).unwrap(), Some(1));

            // Repeats, delete + reinsert, mixed with the foreign key, and a
            // credit to the shadowed key, all in one block.
            s.apply_block(&BlockUpdate {
                block: 4,
                changes: vec![
                    (second, 3),
                    (second, 0),
                    (second, 4),
                    (first, 10),
                    (second, 0),
                    (second, 5),
                ],
                credits: vec![(second, 100)],
            })
            .unwrap();
            assert_eq!(s.balance_of(&second).unwrap(), Some(105));
            assert_eq!(s.balance_of(&first).unwrap(), Some(10));
            assert_eq!(s.num_items(), 2);

            // A zero-change for the shadowed key, then back again.
            s.apply_block(&block(5, vec![(second, 0)])).unwrap();
            assert_eq!(s.balance_of(&second).unwrap(), None);
            assert_eq!(s.num_items(), 1);
            s.apply_block(&block(6, vec![(second, 9), (first, 0)]))
                .unwrap();
            assert_eq!(s.balance_of(&second).unwrap(), Some(9));
            assert_eq!(s.balance_of(&first).unwrap(), None);
            assert_eq!(s.num_items(), 1);
            assert_hints_match_cells(&s, "grind");
        }
    }

    /// Differential: on keys that do NOT collide, the slot-addressed write
    /// path (forced) must be indistinguishable from the upstream
    /// key-addressed path — same cells, same per-block delta, same
    /// `num_items` — over random inserts, updates, deletes and credits.
    #[test]
    fn slot_addressed_path_equals_upstream_path_on_plain_keys() {
        let mut rng = Rng(0x54A7_D1FF_0000_0001);
        let mut up = tiny_server();
        let mut slot = tiny_server();
        slot.force_slot_addressed = true;
        let mut slot_writes = 0;
        for round in 0..80u64 {
            let mut changes = Vec::new();
            let mut credits = Vec::new();
            for _ in 0..1 + (rng.next() % 6) as usize {
                let k = addr(rng.next() % 20);
                match rng.next() % 4 {
                    0 => changes.push((k, 0)),
                    1 => credits.push((k, u128::from(rng.next() % 1_000))),
                    _ => changes.push((k, 1 + u128::from(rng.next() % 1_000_000))),
                }
            }
            let upd = BlockUpdate {
                block: round + 1,
                changes,
                credits,
            };
            let (d1, r1) = up.apply_block_reporting(&upd).unwrap();
            let (d2, r2) = slot.apply_block_reporting(&upd).unwrap();
            assert_eq!(d1.per_segment, d2.per_segment, "round {round}: delta");
            assert!(up.cells() == slot.cells(), "round {round}: cells");
            assert_eq!(up.num_items(), slot.num_items(), "round {round}: num_items");
            assert_eq!(r1.updates + r1.deletes, r2.updates + r2.deletes);
            slot_writes += r2.updates + r2.deletes;
        }
        assert!(slot_writes > 30, "the loop must exercise the slot path");
        assert_hints_match_cells(&slot, "slot path hints");
    }

    /// Rollback composes with slot-addressed writes: a block whose prefix
    /// holds slot-addressed updates and a slot-addressed delete (which
    /// takes one off `items_adjust`) and then fails must restore cells,
    /// hints and `num_items` exactly, and the next block must equal an
    /// oracle that never saw it.
    #[test]
    fn rollback_of_slot_addressed_writes_restores_cells_and_num_items() {
        let (a, b) = colliding_pair(&tiny_server().params());
        let overflow = 1u128 << BALANCE_BITS;
        let mk_shadow = || {
            let mut s = tiny_server();
            s.apply_block(&block(1, vec![(addr(1), 100), (b, 7_000)]))
                .unwrap();
            s.apply_block(&block(2, vec![(a, 9_000)])).unwrap();
            s
        };
        assert!(own_slot(&mk_shadow(), &a).2, "fixture: A shadowed");
        let next = block(3, vec![(addr(1), 111), (a, 3), (b, 0)]);
        let watched = [addr(1), a, b];

        // delete A (slot-addressed), then fail.
        assert_atomic_rejection(
            mk_shadow,
            &block(
                3,
                vec![(addr(1), 150), (a, 0), (addr(2), 5), (addr(9), overflow)],
            ),
            &ServerError::Encode(ValueError::BalanceOverflow),
            &next,
            &watched,
            "slot-addressed delete then overflow",
        );
        // update A, delete A, re-insert A (all in one slot), then fail.
        assert_atomic_rejection(
            mk_shadow,
            &block(3, vec![(a, 1), (a, 0), (a, 2), (b, 0), (addr(9), overflow)]),
            &ServerError::Encode(ValueError::BalanceOverflow),
            &next,
            &watched,
            "slot-addressed update+delete+insert then overflow",
        );
        // a credit that ends in a slot-addressed write, then overflow.
        assert_atomic_rejection(
            mk_shadow,
            &BlockUpdate {
                block: 3,
                changes: vec![(a, 0)],
                credits: vec![(a, 5), (a, overflow - 1)],
            },
            &ServerError::Encode(ValueError::BalanceOverflow),
            &next,
            &watched,
            "slot-addressed credit then overflow",
        );
    }

    // ── #57: apply_block is all-or-nothing ──────────────────────────────

    type TinyServer = RisePirServer<Segmented2aryScheme, SimplePirBackend>;

    /// Everything a rejected block must leave byte-identical.
    struct PreImage {
        cells: Vec<u32>,
        hints: Vec<<SimplePirBackend as IndexPirBackend>::Hint>,
        block: u64,
        num_items: u64,
    }

    impl PreImage {
        fn of(s: &TinyServer) -> Self {
            Self {
                cells: s.cells().to_vec(),
                hints: s.setup().hints,
                block: s.block(),
                num_items: s.num_items(),
            }
        }

        fn assert_untouched(&self, s: &mut TinyServer, what: &str) {
            assert!(
                s.cells() == &self.cells[..],
                "{what}: cells must be restored"
            );
            assert!(
                s.setup().hints == self.hints,
                "{what}: hints must be untouched"
            );
            assert_eq!(s.block(), self.block, "{what}: block must not advance");
            assert_eq!(
                s.num_items(),
                self.num_items,
                "{what}: num_items must be exact after the undo"
            );
            assert!(
                s.store.drain_mutations().is_empty(),
                "{what}: no mutation may be left buffered"
            );
            assert_hints_match_cells(s, what);
        }
    }

    /// The invariant `hints[j] == A_j · D_j`, checked end to end: a client
    /// built from the server's current hints must decode every row of
    /// every segment to exactly the server's current cells.
    fn assert_hints_match_cells(s: &TinyServer, what: &str) {
        let bundle = s.setup();
        let mut states: Vec<_> = bundle
            .backend_params
            .iter()
            .zip(&bundle.hints)
            .map(|(p, h)| SimplePirBackend::client_setup(p, h))
            .collect();
        let params = s.params();
        let segment_size = params.segment_size() as usize;
        let row_width = (params.bucket_size * params.cells_per_slot()) as usize;
        for row in 0..segment_size {
            let qs: Vec<_> = states
                .iter_mut()
                .map(|st| SimplePirBackend::client_query(st, row as u32))
                .collect();
            let (resp, _) = s.answer(&qs).unwrap();
            for (j, (st, r)) in states.iter().zip(&resp).enumerate() {
                let start = (j * segment_size + row) * row_width;
                assert!(
                    SimplePirBackend::client_decode(st, r) == s.cells()[start..start + row_width],
                    "{what}: hint of segment {j} no longer matches its cells at row {row}"
                );
            }
        }
    }

    /// Run `bad` against a server built by `mk`, require exactly `expect`,
    /// require full restoration, then require the NEXT valid block to
    /// behave exactly as on an oracle that never saw `bad`.
    fn assert_atomic_rejection(
        mk: impl Fn() -> TinyServer,
        bad: &BlockUpdate,
        expect: &ServerError,
        next: &BlockUpdate,
        watched: &[AddressHash],
        what: &str,
    ) {
        let mut s = mk();
        let mut oracle = mk();
        let pre = PreImage::of(&s);
        let pre_balances: Vec<_> = watched.iter().map(|k| s.balance_of(k).unwrap()).collect();

        let err = s.apply_block(bad).unwrap_err();
        assert_eq!(&err, expect, "{what}: wrong error");
        pre.assert_untouched(&mut s, what);
        for (k, want) in watched.iter().zip(&pre_balances) {
            assert_eq!(
                &s.balance_of(k).unwrap(),
                want,
                "{what}: a prefix key's balance must be its pre-block value"
            );
        }

        let d = s.apply_block(next).unwrap();
        let od = oracle.apply_block(next).unwrap();
        assert_eq!(
            d.per_segment, od.per_segment,
            "{what}: the next block's delta must equal the oracle's"
        );
        assert!(
            s.cells() == oracle.cells(),
            "{what}: cells diverged from oracle"
        );
        assert_eq!(
            s.num_items(),
            oracle.num_items(),
            "{what}: num_items diverged"
        );
        assert_eq!(s.block(), oracle.block());
        for k in watched {
            assert_eq!(s.balance_of(k).unwrap(), oracle.balance_of(k).unwrap());
        }
    }

    /// Small deterministic PRNG (xorshift64*), as in the sibling test module.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// A tiny server with `max_kicks = 0` (inserts only ever place into an
    /// empty slot of a candidate bucket), filled until some key `f` has
    /// BOTH candidate buckets full (so inserting it must hit `TableFull`)
    /// while some other key `p` still has a free candidate slot (so it
    /// inserts fine). Returns `(server, existing, p, f)`. Deterministic.
    fn full_table() -> (TinyServer, AddressHash, AddressHash, AddressHash) {
        let mut s = tiny_server();
        s.store.set_max_kicks(0);
        let params = s.params();
        let bs = BUCKET_SIZE as usize;
        let arity = params.arity();
        let pool: Vec<AddressHash> = (100_000..103_000u64).map(addr).collect();
        let mut existing = None;
        let mut blk = 0u64;
        for i in 0..400u64 {
            let mut occ: HashMap<u32, usize> = HashMap::new();
            for o in s.store.iter_occupied_slots() {
                *occ.entry(o.bucket).or_default() += 1;
            }
            let full = |k: &AddressHash| {
                let (_, idx) = params.candidate_buckets(k);
                idx[..arity]
                    .iter()
                    .all(|b| occ.get(b).copied().unwrap_or(0) >= bs)
            };
            let has_room = |k: &AddressHash| {
                let (_, idx) = params.candidate_buckets(k);
                idx[..arity]
                    .iter()
                    .any(|b| occ.get(b).copied().unwrap_or(0) < bs)
            };
            let f = pool.iter().find(|k| full(k)).copied();
            let p = pool.iter().find(|k| has_room(k)).copied();
            if let (Some(f), Some(p), Some(e)) = (f, p, existing) {
                return (s, e, p, f);
            }
            blk += 1;
            let k = addr(i);
            // A fill key that finds both buckets full is quarantined (the
            // block still applies, ADR-0056): it is no use as `existing`.
            s.apply_block(&block(blk, vec![(k, 1_000 + u128::from(i))]))
                .unwrap();
            if !s.is_quarantined(&k) {
                existing.get_or_insert(k);
            }
        }
        panic!("could not engineer a full-bucket key");
    }

    /// **The #57 regression.** A change in the middle of a block fails after
    /// earlier changes (insert, update, delete) already reached the store:
    /// the whole block must be undone — cells, hints, block, num_items,
    /// every prefix key's balance — and the next valid block must be
    /// indistinguishable from one applied to a server that never saw the
    /// failed block.
    #[test]
    fn apply_block_is_atomic_on_midblock_failure() {
        let (k1, k2, k3, k4, k5, k6) = (addr(1), addr(2), addr(3), addr(4), addr(5), addr(6));
        let watched = [k1, k2, k3, k4, k5, k6];
        let overflow = 1u128 << BALANCE_BITS;
        // update k1, delete k3, insert k5 — all succeed before the poison.
        let prefix = vec![(k1, 150u128), (k3, 0u128), (k5, 500u128)];
        let next = block(2, vec![(k1, 111u128), (k2, 0u128), (k6, 600u128)]);
        let overflow_err = ServerError::Encode(ValueError::BalanceOverflow);

        let mk_basic = || {
            let mut s = tiny_server();
            s.apply_block(&block(
                1,
                vec![(k1, 100u128), (k2, 200u128), (k3, 300u128), (k4, 400u128)],
            ))
            .unwrap();
            s
        };

        // (a) an unencodable balance after the prefix.
        let mut changes = prefix.clone();
        changes.push((k6, overflow));
        assert_atomic_rejection(
            mk_basic,
            &block(2, changes),
            &overflow_err,
            &next,
            &watched,
            "BalanceOverflow change",
        );

        // (b) a credit overflow after a credit that already wrote.
        assert_atomic_rejection(
            mk_basic,
            &BlockUpdate {
                block: 2,
                changes: prefix.clone(),
                credits: vec![(k2, 7u128), (k2, overflow - 1)],
            },
            &overflow_err,
            &next,
            &watched,
            "credit overflow",
        );

        // (c) QuarantineFull on a quarantining insert (TableFull, ADR-0056)
        // after an update and an insert landed: the quarantine set is
        // already at its cap, so the block is rejected and rolled back.
        let (_, existing, p, f) = full_table();
        let mk_full = || {
            let mut s = full_table().0;
            let filler = (0..QUARANTINE_CAP as u64 - s.quarantine().len() as u64)
                .map(|i| addr(5_000_000 + i));
            let mut keys = s.quarantine().keys().to_vec();
            keys.extend(filler);
            s.set_quarantine(Quarantine::from_keys(keys).unwrap());
            assert_eq!(s.quarantine().len(), QUARANTINE_CAP);
            s
        };
        let mut probe = mk_full();
        assert_eq!(
            probe
                .apply_block(&block(900, vec![(f, 5u128)]))
                .unwrap_err(),
            ServerError::QuarantineFull,
            "fixture: f must hit TableFull and then the quarantine cap"
        );
        assert_atomic_rejection(
            mk_full,
            &block(900, vec![(existing, 4_242u128), (p, 7_000u128), (f, 5u128)]),
            &ServerError::QuarantineFull,
            &block(901, vec![(existing, 777u128)]),
            &[existing, p, f],
            "QuarantineFull",
        );

        // (d) a failure after slot-addressed writes to a Shadowed key
        // (created by earlier blocks): they must be undone with the rest.
        let (a, b) = colliding_pair(&tiny_server().params());
        let mk_shadow = || {
            let mut s = mk_basic();
            s.apply_block(&block(2, vec![(b, 7_000u128)])).unwrap();
            s.apply_block(&block(3, vec![(a, 9_000u128)])).unwrap();
            s
        };
        let mut changes = prefix.clone();
        changes.push((a, 1u128));
        changes.push((a, 0u128));
        changes.push((k6, overflow));
        let bad = block(4, changes);
        let next = block(4, vec![(k1, 111u128), (k2, 0u128), (k6, 600u128)]);
        assert_atomic_rejection(
            mk_shadow,
            &bad,
            &overflow_err,
            &next,
            &[k1, k2, k3, k4, k5, k6, a, b],
            "Shadowed (slot-addressed) then overflow",
        );
    }

    /// `NonMonotonicBlock` is checked before any store access: no write,
    /// nothing buffered, nothing to undo.
    #[test]
    fn non_monotonic_block_is_side_effect_free() {
        let mut s = tiny_server();
        s.apply_block(&block(1, vec![(addr(1), 100u128), (addr(2), 200u128)]))
            .unwrap();
        let pre = PreImage::of(&s);
        let err = s
            .apply_block(&block(1, vec![(addr(1), 999u128), (addr(3), 5u128)]))
            .unwrap_err();
        assert_eq!(
            err,
            ServerError::NonMonotonicBlock {
                current: 1,
                attempted: 1
            }
        );
        pre.assert_untouched(&mut s, "NonMonotonicBlock");
        assert_eq!(s.balance_of(&addr(1)).unwrap(), Some(100));
        assert_eq!(s.balance_of(&addr(3)).unwrap(), None);
    }

    /// Deterministic property loop: random blocks (set / delete / credit
    /// over a small keyspace), a third of them poisoned with an
    /// unencodable tail. The server must stay cell-for-cell, item-for-item
    /// equal to an oracle that is only ever fed the blocks that succeed.
    #[test]
    fn apply_block_atomic_property_vs_oracle() {
        let mut rng = Rng(0x57A7_0C10_B10C_0001);
        let mut s = tiny_server();
        let mut oracle = tiny_server();
        let overflow = 1u128 << BALANCE_BITS;
        let mut rejected = 0;
        for round in 0..60u64 {
            let n_ops = 1 + (rng.next() % 6) as usize;
            let mut changes = Vec::new();
            let mut credits = Vec::new();
            for _ in 0..n_ops {
                let k = addr(rng.next() % 24);
                match rng.next() % 4 {
                    0 => changes.push((k, 0)),
                    1 => credits.push((k, u128::from(rng.next() % 1_000))),
                    _ => changes.push((k, 1 + u128::from(rng.next() % 1_000_000))),
                }
            }
            let good = BlockUpdate {
                block: round + 1,
                changes,
                credits,
            };
            if rng.next().is_multiple_of(3) {
                let mut bad = good.clone();
                if rng.next().is_multiple_of(2) {
                    bad.changes.push((addr(rng.next() % 24), overflow));
                } else {
                    bad.credits.push((addr(rng.next() % 24), u128::MAX));
                }
                let pre = PreImage::of(&s);
                assert!(
                    s.apply_block(&bad).is_err(),
                    "round {round}: poison must reject"
                );
                pre.assert_untouched(&mut s, &format!("round {round}"));
                rejected += 1;
            }
            let d = s.apply_block(&good).unwrap();
            let od = oracle.apply_block(&good).unwrap();
            assert_eq!(d.per_segment, od.per_segment, "round {round}: delta");
            assert!(s.cells() == oracle.cells(), "round {round}: cells");
            assert_eq!(
                s.num_items(),
                oracle.num_items(),
                "round {round}: num_items"
            );
        }
        assert!(rejected > 5, "the loop must actually exercise rejection");
    }

    /// Withdrawal credits: relative amounts, resolved against the store's
    /// verified prior *after* the block's absolute changes; duplicates
    /// accumulate; a fresh recipient starts from zero.
    #[test]
    fn credits_apply_after_changes_and_accumulate() {
        let mut s = tiny_server();
        let (k1, k2) = (addr(1), addr(2));

        // Fresh recipient: two credits in one block accumulate from 0.
        s.apply_block(&BlockUpdate {
            block: 1,
            changes: vec![(k1, 100u128)],
            credits: vec![(k2, 50u128), (k2, 25u128)],
        })
        .unwrap();
        assert_eq!(s.balance_of(&k1).unwrap(), Some(100));
        assert_eq!(s.balance_of(&k2).unwrap(), Some(75));

        // Credit stacks on top of the same block's absolute change.
        s.apply_block(&BlockUpdate {
            block: 2,
            changes: vec![(k1, 200u128)],
            credits: vec![(k1, 5u128)],
        })
        .unwrap();
        assert_eq!(s.balance_of(&k1).unwrap(), Some(205));
    }

    /// A credit that would overflow `balance_bits` (or `u128` itself)
    /// rejects the whole block — never wraps, never truncates — and the
    /// prior state survives.
    #[test]
    fn credit_overflow_rejects_block() {
        let mut s = tiny_server();
        let k = addr(1);
        s.apply_block(&block(1, vec![(k, 205u128)])).unwrap();

        // 205 + (2^96 - 1) >= 2^96: encode-level BalanceOverflow.
        let err = s
            .apply_block(&BlockUpdate {
                block: 2,
                changes: vec![],
                credits: vec![(k, (1u128 << BALANCE_BITS) - 1)],
            })
            .unwrap_err();
        assert_eq!(err, ServerError::Encode(ValueError::BalanceOverflow));

        // 205 + u128::MAX overflows u128 itself: checked_add-level.
        let err = s
            .apply_block(&BlockUpdate {
                block: 2,
                changes: vec![],
                credits: vec![(k, u128::MAX)],
            })
            .unwrap_err();
        assert_eq!(err, ServerError::Encode(ValueError::BalanceOverflow));

        assert_eq!(s.block(), 1);
        assert_eq!(
            s.balance_of(&k).unwrap(),
            Some(205),
            "prior state survives the rejects"
        );
    }

    // ── #54 tier 2: quarantine (ADR-0056) ───────────────────────────────

    /// A codec with no `key_tag` (`key_tag_bits == 0`): every key trivially
    /// satisfies the tag check, so an *identity alias* is just a pair
    /// sharing candidate buckets and fingerprint — findable by a small
    /// birthday search instead of the 2^44.5 the real 32-bit tag costs.
    fn alias_codec() -> ValueCodec {
        ValueCodec {
            key_tag_bits: 0,
            balance_bits: BALANCE_BITS,
            checksum_bits: 16,
        }
    }

    /// First two distinct keys with equal [`Identity`] under `s`.
    fn alias_pair(s: &TinyServer) -> (AddressHash, AddressHash) {
        let mut seen: HashMap<Identity, u64> = HashMap::new();
        for i in 0u64..30_000_000 {
            let a = addr(i);
            let id = s.identity(&a);
            if let Some(&j) = seen.get(&id) {
                return (addr(j), a);
            }
            seen.insert(id, i);
        }
        panic!("no identity alias found in 30M keys");
    }

    /// `s` with `quarantine` already holding `n` filler keys.
    fn fill_quarantine(s: &mut TinyServer, n: usize) {
        let mut keys = s.quarantine().keys().to_vec();
        keys.extend((0..n as u64).map(|i| addr(9_000_000 + i)));
        s.set_quarantine(Quarantine::from_keys(keys).unwrap());
    }

    /// **#54 tier 2.** A key whose candidate buckets are full used to make
    /// `apply_block` return `TableFull`, stopping the follow loop for good
    /// (forceable by a grind). It is quarantined now: the block applies, the
    /// other changes land, and the key has no slot.
    #[test]
    fn table_full_quarantines_key_and_block_applies() {
        let (mut s, existing, p, f) = full_table();
        let before = s.num_items();
        let q_before = s.quarantine().len();
        let (_delta, report) = s
            .apply_block_reporting(&block(
                900,
                vec![(existing, 4_242u128), (p, 7_000u128), (f, 5u128)],
            ))
            .expect("a TableFull key must not reject the block");
        assert_eq!(s.block(), 900, "the head advanced");
        assert!(s.is_quarantined(&f), "f was quarantined");
        assert_eq!(s.quarantine().len(), q_before + 1);
        assert_eq!(report.quarantined, 1);
        assert_eq!(report.quarantine_added, 1);
        assert_eq!(
            report.changes,
            report.inserts
                + report.updates
                + report.deletes
                + report.noop_deletes
                + report.quarantined
        );
        assert_eq!(s.balance_of(&existing).unwrap(), Some(4_242));
        assert_eq!(s.balance_of(&p).unwrap(), Some(7_000));
        assert_eq!(s.balance_of(&f).unwrap(), None, "f has no slot");
        assert_eq!(s.num_items(), before + 1, "only p was inserted");
    }

    /// Every later change and credit for a quarantined key is skipped, and
    /// counted; the rest of the block applies.
    #[test]
    fn quarantined_key_later_changes_and_credits_are_skipped() {
        let (mut s, existing, _p, f) = full_table();
        s.apply_block(&block(900, vec![(f, 5u128)])).unwrap();
        assert!(s.is_quarantined(&f));
        let items = s.num_items();
        let (_d, report) = s
            .apply_block_reporting(&BlockUpdate {
                block: 901,
                changes: vec![(f, 77u128), (f, 0u128), (existing, 31u128)],
                credits: vec![(f, 9u128)],
            })
            .unwrap();
        assert_eq!(report.quarantined, 3, "two changes and one credit skipped");
        assert_eq!(report.quarantine_added, 0);
        assert_eq!(report.updates, 1);
        assert_eq!(s.balance_of(&existing).unwrap(), Some(31));
        assert_eq!(s.balance_of(&f).unwrap(), None, "still no slot");
        assert_eq!(s.num_items(), items);
    }

    /// The quarantine additions of a rejected block are part of its undoable
    /// effect: the set is truncated back, so a retry sees the same state.
    #[test]
    fn rollback_removes_same_block_quarantine_addition() {
        let (mut s, existing, _p, f) = full_table();
        let q_before = s.quarantine().keys().to_vec();
        let head0 = s.block();
        let overflow = 1u128 << BALANCE_BITS;
        // f is quarantined first, then the block fails on an overflow.
        let err = s
            .apply_block(&block(
                900,
                vec![(existing, 4_242u128), (f, 5u128), (addr(7), overflow)],
            ))
            .unwrap_err();
        assert_eq!(err, ServerError::Encode(ValueError::BalanceOverflow));
        assert_eq!(s.quarantine().keys(), q_before.as_slice());
        assert!(!s.is_quarantined(&f), "the addition was rolled back");
        assert_eq!(s.block(), head0, "head unchanged by the failed block");
        // The retry without the poison re-quarantines it, exactly once.
        s.apply_block(&block(900, vec![(f, 5u128)])).unwrap();
        assert!(s.is_quarantined(&f));
        assert_eq!(s.quarantine().len(), q_before.len() + 1);
    }

    /// Past the cap the block is rejected (rolled back), so the follow loop
    /// stops as `Dead` with the store consistent.
    #[test]
    fn quarantine_cap_rejects_the_block_and_leaves_the_store_untouched() {
        let (mut s, existing, _p, f) = full_table();
        let n = QUARANTINE_CAP - s.quarantine().len();
        fill_quarantine(&mut s, n);
        assert_eq!(s.quarantine().len(), QUARANTINE_CAP);
        let items = s.num_items();
        let head0 = s.block();
        let err = s
            .apply_block(&block(900, vec![(existing, 4_242u128), (f, 5u128)]))
            .unwrap_err();
        assert_eq!(err, ServerError::QuarantineFull);
        assert_eq!(s.quarantine().len(), QUARANTINE_CAP);
        assert_eq!(s.num_items(), items);
        assert_ne!(s.balance_of(&existing).unwrap(), Some(4_242));
        assert_eq!(s.block(), head0);
    }

    /// **Within-block alias detection.** Two different keys with one identity
    /// resolve to the same slot; the second write would silently overwrite
    /// the first. Both are quarantined and the second write is skipped.
    #[test]
    fn alias_within_block_quarantines_both() {
        let mut s = server_with(alias_codec());
        let (a, b) = alias_pair(&s);
        let (ba, bb) = (1_111u128, 2_222u128);
        let (_d, report) = s
            .apply_block_reporting(&block(1, vec![(a, ba), (b, bb), (addr(3), 33u128)]))
            .expect("an alias pair must not reject the block");
        assert!(s.is_quarantined(&a) && s.is_quarantined(&b));
        assert_eq!(report.quarantine_added, 2);
        assert_eq!(report.quarantined, 1, "only b's change was skipped");
        assert_eq!(report.inserts, 2, "a and the innocent key were inserted");
        assert_eq!(s.balance_of(&addr(3)).unwrap(), Some(33));
        // The slot holds a's value, never b's overwrite.
        assert_eq!(s.balance_of(&a).unwrap(), Some(ba));
        // Later writes to either are skipped.
        let (_d, r2) = s
            .apply_block_reporting(&block(2, vec![(a, 5u128), (b, 6u128)]))
            .unwrap();
        assert_eq!(r2.quarantined, 2);
        assert_eq!(s.balance_of(&a).unwrap(), Some(ba), "not overwritten");
    }

    /// The same alias pair split across a credit and a change is still one
    /// identity within the block.
    #[test]
    fn alias_within_block_is_caught_through_a_credit_too() {
        let mut s = server_with(alias_codec());
        let (a, b) = alias_pair(&s);
        s.apply_block(&BlockUpdate {
            block: 1,
            changes: vec![(a, 10u128)],
            credits: vec![(b, 5u128)],
        })
        .unwrap();
        assert!(s.is_quarantined(&a) && s.is_quarantined(&b));
        assert_eq!(s.balance_of(&a).unwrap(), Some(10), "credit did not land");
    }

    /// An alias pair is a *normal* pair in different blocks only if the
    /// first block's key is untouched: a key re-touched alone is fine.
    /// Distinct non-alias keys sharing a bucket are never quarantined.
    #[test]
    fn honest_keys_are_never_quarantined() {
        let mut s = tiny_server();
        let changes: Vec<_> = (0..24u64)
            .map(|i| (addr(i), 1_000 + u128::from(i)))
            .collect();
        s.apply_block(&block(1, changes.clone())).unwrap();
        s.apply_block(&block(2, changes)).unwrap();
        assert!(s.quarantine().is_empty());
    }

    /// `DuplicateTag` at apply time (two slots with one identity — reachable
    /// from an old bootstrap that raw-inserted an alias) quarantines the key
    /// instead of rejecting the block.
    #[test]
    fn duplicate_tag_quarantines_instead_of_rejecting() {
        let codec = alias_codec();
        let mut s = server_with(codec);
        let (a, b) = alias_pair(&s);
        // Plant both aliases raw, as the old ingest did.
        let mut store = {
            let params = s.params();
            Segmented2aryCuckooKVStore::new(
                NUM_BUCKETS,
                BUCKET_SIZE,
                FP_BITS,
                codec.value_bits(),
                params.plaintext_bits,
            )
            .unwrap()
        };
        store.insert(a, &codec.encode(&a, 10).unwrap()).unwrap();
        store.insert(b, &codec.encode(&b, 20).unwrap()).unwrap();
        s = RisePirServer::new(store, SimpleConfig::with_lwe_dim(256), codec, 0);
        assert!(matches!(
            verified::locate(&s.store, &s.value_codec, &a),
            Located::DuplicateTag
        ));
        let (_d, report) = s
            .apply_block_reporting(&BlockUpdate {
                block: 1,
                changes: vec![(a, 99u128), (addr(500), 1u128)],
                credits: vec![(b, 1u128)],
            })
            .expect("DuplicateTag must quarantine, not reject");
        assert!(s.is_quarantined(&a) && s.is_quarantined(&b));
        assert_eq!(report.quarantined, 2);
        assert_eq!(s.balance_of(&addr(500)).unwrap(), Some(1));
    }

    /// The bootstrap ingest quarantines rows it cannot place or identify
    /// instead of dying, bounded by the cap.
    #[test]
    fn ingest_quarantines_instead_of_dying() {
        use crate::{ingest_insert, IngestOutcome};
        let codec = alias_codec();
        let probe = server_with(codec);
        let (a, b) = alias_pair(&probe);
        let params = probe.params();
        let mut store = Segmented2aryCuckooKVStore::new(
            NUM_BUCKETS,
            BUCKET_SIZE,
            FP_BITS,
            codec.value_bits(),
            params.plaintext_bits,
        )
        .unwrap();
        store.set_max_kicks(0);
        let mut q = Quarantine::new();

        // An alias row: the first is placed, the second quarantined; the
        // first stays readable, the second never overwrites it.
        assert_eq!(
            ingest_insert(&mut store, &codec, &a, 10, &mut q),
            Ok(IngestOutcome::Inserted)
        );
        assert_eq!(
            ingest_insert(&mut store, &codec, &b, 20, &mut q),
            Ok(IngestOutcome::Quarantined)
        );
        assert!(q.contains(&b) && !q.contains(&a));
        assert_eq!(verified::get(&store, &codec, &a), Ok(Some(10)));

        // Fill the tiny table until rows stop fitting: TableFull rows are
        // quarantined, never an error.
        let mut inserted = 0u64;
        for i in 100..600u64 {
            match ingest_insert(&mut store, &codec, &addr(i), 1_000 + u128::from(i), &mut q) {
                Ok(IngestOutcome::Inserted) => inserted += 1,
                Ok(IngestOutcome::Quarantined) => {}
                Err(e) => panic!("ingest must not die: {e}"),
            }
        }
        assert!(
            inserted > 0 && q.len() > 2,
            "the table filled and rows were quarantined"
        );

        // Past the cap the ingest does stop, loudly.
        let mut full =
            Quarantine::from_keys((0..QUARANTINE_CAP as u64).map(|i| addr(8_000_000 + i))).unwrap();
        let mut hit = None;
        for i in 5_000..60_000u64 {
            if let Err(e) = ingest_insert(&mut store, &codec, &addr(i), 1, &mut full) {
                hit = Some(e);
                break;
            }
        }
        assert_eq!(hit, Some(ServerError::QuarantineFull));
    }
}
