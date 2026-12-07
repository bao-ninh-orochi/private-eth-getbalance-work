//! [`RisePirClient`] — the response-rewind client (`docs/plan.md` §3.3,
//! ADR-0003). See the crate docs for the rewind steps in full.

use ikpir_common::{HintPatchMode, IncrementalPirBackend, IndexPirBackend, PrecomputingPirBackend};
use risepir_proto::{AddressHash, BlockDelta, Lookup, ValueCodec};
use risepir_server::SetupBundle;
use segmented_cuckoo::{unpack_slot_cells, CuckooParams};

use crate::delta::{DeltaBounds, PendingDelta};
use crate::error::ClientError;
use crate::rewind::ResponseRewind;
use crate::timing::{FinishObserver, FinishPhase, NoFinishObserver};

/// Client-held bridge between [`RisePirClient::build_query`] and
/// [`RisePirClient::finish`].
///
/// Carries the exact per-segment queries [`RisePirClient::build_query`]
/// built — needed for the rewind's step 2, which depends on the query's
/// own LWE randomness and so cannot be recomputed from the key alone —
/// and the rows they targeted (cheap to recompute from the key; cached
/// here only so `finish` need not re-hash, and cross-checked there
/// against a fresh hash of `key` — see
/// [`ClientError::KeyContextMismatch`]).
pub struct QueryCtx<B: IndexPirBackend> {
    queries: Vec<B::Query>,
    rows: Vec<u32>,
}

/// The response-rewind RisePIR client.
///
/// Pins `(A, H₀, block₀)` at [`Self::from_setup`] and never needs to
/// catch up to the server's head: [`Self::finish`] corrects a response
/// answered at the server's current block against a rolling public
/// delta (`docs/plan.md` §3.3, ADR-0003). Hint patching
/// ([`Self::collect_garbage`]) is garbage collection, not
/// synchronisation — safe to run on any cadence, or never.
///
/// # The rewind, in order (see [`Self::finish`])
///
/// ```text
/// 1. resp  ← server.answer(q)              // answered at the server's head E'
/// 2. resp -= qᵀ·ΔD[block₀ → E']            // → BIT-EXACT the response a block₀ server would give
/// 3. cells ← B::client_decode(state, resp) // → the bucket AS OF block₀   (decodes vs the STALE hint)
///    // …and the same decode at resp ± Δ/4 must agree, else Err(NoiseMarginExceeded) (ADR-0064)
/// 4. cells += ΔD[row]                      // → the bucket AS OF E'    ***BEFORE STEP 5***
/// 5. scan cells for fp(key) ∧ key_tag(key), jointly per slot (ADR-0009)
/// ```
///
/// **Step 4 must precede step 5.** If step 5 (the fingerprint scan) ran
/// on the still-pinned bucket, a key inserted or kicked after `block₀`
/// would have no matching fingerprint there yet, and the scan would
/// silently report [`Lookup::NotFound`] for an account that demonstrably
/// exists — the silent-wrong-answer bug `docs/verification.md`
/// reproduces and pins with a dedicated regression test
/// (`created_during_run`). [`Self::finish`] performs steps 2 through 5 in
/// exactly this order; it is not configurable.
///
/// # What this type does *not* decide
///
/// [`Lookup::NotFound`] is returned as-is, never converted to a balance
/// of zero — that policy (correct only for a *complete* nonzero-balance
/// database, ADR-0015) belongs to the caller, not this crate.
///
/// # Concurrency
///
/// The concrete backend types are auto-`Send` (`docs/plan.md` ADR-0010;
/// pinned by this crate's `send_sync` test), so `Mutex<RisePirClient<B>>`
/// is the intended way to share one client across threads — queries are
/// strictly serialised behind the mutex, matching the single-in-flight
/// contract each segment's `B::ClientState` already imposes (a second
/// [`Self::build_query`] before the matching [`Self::finish`] discards
/// the first query's secret).
pub struct RisePirClient<B: IncrementalPirBackend> {
    params: CuckooParams,
    states: Vec<B::ClientState>,
    pinned_block: u64,
    delta: PendingDelta,
    value_codec: ValueCodec,
    /// Cap on distinct pending cells (`MAX_PENDING_DELTA_CELLS`; a field only
    /// so a test can lower it).
    max_pending_cells: usize,
}

impl<B: IncrementalPirBackend> RisePirClient<B> {
    /// Bootstrap a fresh client from a server's setup bundle.
    ///
    /// Builds one `B::ClientState` per segment via
    /// [`IndexPirBackend::client_setup`] and pins the hint at
    /// `bundle.block` — the client never needs to advance this until
    /// [`Self::collect_garbage`] is explicitly called.
    ///
    /// # Panics
    ///
    /// Debug builds assert `bundle.backend_params.len()` and
    /// `bundle.hints.len()` both equal `bundle.params.arity()` — a
    /// deployment-construction invariant [`risepir_server::RisePirServer::setup`]
    /// already guarantees, not a condition arising from any input this
    /// crate accepts from elsewhere.
    pub fn from_setup(bundle: SetupBundle<B>, value_codec: ValueCodec) -> Self {
        let SetupBundle {
            params,
            backend_params,
            hints,
            block: pinned_block,
        } = bundle;
        let arity = params.arity();
        debug_assert_eq!(backend_params.len(), arity);
        debug_assert_eq!(hints.len(), arity);

        // Hints are consumed *by value*, one segment at a time, so each
        // bundle hint is freed the moment `client_setup` has cloned it
        // into its `ClientState` — instead of the whole bundle's hint set
        // staying live until every segment was built. At the complete
        // mainnet set that is the difference between holding ~2 full hint
        // sets plus one segment at the peak of this loop and holding ~3
        // full sets: hundreds of MB of transient peak, and in the wasm
        // client (whose linear memory never shrinks) hundreds of MB of
        // *permanent* tab footprint (ADR-0032's browser peak estimate is
        // derived from exactly this sequence — change one, revisit the
        // other).
        let states: Vec<B::ClientState> = backend_params
            .iter()
            .zip(hints)
            .map(|(p, h)| B::client_setup(p, &h))
            .collect();

        Self {
            params,
            states,
            pinned_block,
            delta: PendingDelta::new(arity, pinned_block),
            value_codec,
            max_pending_cells: risepir_proto::MAX_PENDING_DELTA_CELLS,
        }
    }

    /// Fold one more block's delta (or a caller-pre-coalesced span of
    /// several) into the client's rolling `ΔD`.
    ///
    /// Arbitrary gaps between *calls* are fine — the client never has to
    /// ingest every block promptly, and a single call may carry a
    /// coalesced span of many blocks at once (`docs/plan.md` §3.4's
    /// `sync`). What is rejected is a delta that does not extend the
    /// accumulator strictly forward (stale, duplicate, or
    /// out-of-order) — see [`ClientError::NonContiguousDelta`].
    ///
    /// # Errors
    ///
    /// See [`ClientError::NonContiguousDelta`] /
    /// [`ClientError::SegmentCountMismatch`] /
    /// [`ClientError::DeltaRow`] / [`ClientError::DeltaOffset`] /
    /// [`ClientError::DeltaCells`] / [`ClientError::DeltaOverflow`] —
    /// `PendingDelta::ingest` performs every check, all of them before the
    /// first write: a rejected delta leaves the accumulator exactly as it was.
    /// [`ClientError::DeltaCells`] means the host must re-bootstrap.
    pub fn ingest_delta(&mut self, d: &BlockDelta) -> Result<(), ClientError> {
        // The bounds come from this client's own geometry, never from the
        // delta. `row_width` is `bucket_size * cells_per_slot` (the server's
        // row layout); a product that does not fit `u32` is no row width
        // any server has, so it falls back to 0 and rejects every offset.
        let bounds = DeltaBounds {
            segment_size: self.params.segment_size(),
            row_width: self
                .params
                .bucket_size
                .checked_mul(self.params.cells_per_slot())
                .unwrap_or(0),
            max_cells: self.max_pending_cells,
        };
        self.delta.ingest(d, &bounds)
    }

    /// Fold the *entire* currently-pending `ΔD` into every segment's
    /// hint via [`IncrementalPirBackend::client_patch_state`], and
    /// advance [`Self::pinned_block`] to `upto`.
    ///
    /// # Why `upto` must equal the pending delta's current head
    ///
    /// `PendingDelta` keeps only the *summed* effect since the pinned
    /// block, not the individual per-block deltas that produced it (see
    /// that type's docs) — so there is no way to fold only part of it
    /// while leaving a correct remainder pinned at some intermediate
    /// block. Folding the whole sum makes the hint correct exactly as of
    /// the pending delta's head; if `upto` were anything else,
    /// [`Self::pinned_block`] and the hint would disagree, which is
    /// exactly the kind of drift this crate exists to prevent. Passing
    /// the wrong `upto` therefore errors loudly rather than silently
    /// garbage-collecting to the wrong block.
    ///
    /// A no-op (`Ok(())`, nothing patched) when nothing is pending, i.e.
    /// `upto == self.pinned_block()`.
    ///
    /// # Errors
    ///
    /// [`ClientError::GcTargetMismatch`] if `upto` is not exactly the
    /// pending delta's current head.
    pub fn collect_garbage(&mut self, upto: u64) -> Result<(), ClientError> {
        let pending_head = self.delta.head();
        if upto != pending_head {
            return Err(ClientError::GcTargetMismatch {
                pending_head,
                requested: upto,
            });
        }
        if upto == self.pinned_block {
            return Ok(()); // nothing pending
        }
        for (j, state) in self.states.iter_mut().enumerate() {
            let row_deltas = self.delta.as_row_deltas(j);
            if !row_deltas.is_empty() {
                B::client_patch_state(state, &row_deltas, HintPatchMode::EntryLevel);
            }
        }
        self.pinned_block = upto;
        self.delta = PendingDelta::new(self.states.len(), upto);
        Ok(())
    }

    /// The block the client's hint is currently pinned at.
    pub const fn pinned_block(&self) -> u64 {
        self.pinned_block
    }

    /// Number of nonzero `(segment, row, offset)` cells currently pending
    /// in `ΔD` — drops (typically to `0`) after [`Self::collect_garbage`].
    pub fn delta_cells(&self) -> usize {
        self.delta.cells()
    }
}

impl<B: IncrementalPirBackend + PrecomputingPirBackend> RisePirClient<B>
where
    B::Query: Clone,
{
    /// Build a per-segment PIR query for `key`.
    ///
    /// Re-derives the SCF candidate buckets locally
    /// ([`CuckooParams::candidate_buckets`]) — no privacy cost, this
    /// geometry is public. Returns the query bundle to send to the
    /// server alongside a [`QueryCtx`] the client retains locally and
    /// later passes to [`Self::finish`].
    ///
    /// # Constraints
    ///
    /// **Single in-flight query per segment.** Each call overwrites the
    /// per-segment `B::ClientState`'s in-flight slot; calling this again
    /// for a different key before [`Self::finish`]-ing the first
    /// discards the first query's secret and that first `finish` will
    /// decode garbage. This matches the upstream backends' own
    /// documented contract.
    ///
    /// # The decode-side matvec happens here, not in `finish`
    ///
    /// Each segment's `c = sᵀ·H` is computed now
    /// ([`PrecomputingPirBackend::client_precompute_decodes`]) so that
    /// [`Self::finish`]'s three decodes (the noise-margin self-check,
    /// ADR-0064) are `O(C)` each instead of three matvecs. The total work
    /// per lookup is the same single matvec as before; it has moved to
    /// before the request is sent. A query that is built and never finished
    /// (cancelled, failed transport) has therefore paid it for nothing.
    pub fn build_query(&mut self, key: &AddressHash) -> (Vec<B::Query>, QueryCtx<B>) {
        let (_fp, indices) = self.params.candidate_buckets(key);
        let arity = self.params.arity();
        let segment_size = self.params.segment_size();
        // `indices[j] % segment_size` below divides by it. A client built from
        // a setup bundle that passed `ClientPolicy` cannot have 0 (the policy
        // requires `num_buckets > 0`); this pins the invariant for any other
        // constructor.
        debug_assert!(segment_size > 0, "build_query: segment_size is 0");

        let mut to_send = Vec::with_capacity(arity);
        let mut ctx_queries = Vec::with_capacity(arity);
        let mut rows = Vec::with_capacity(arity);
        // `indices` is a fixed `[u32; 4]` with only the first `arity`
        // entries meaningful — the `0..arity` bound is load-bearing.
        #[allow(clippy::needless_range_loop)]
        for j in 0..arity {
            let row = indices[j] % segment_size;
            let q = B::client_query(&mut self.states[j], row);
            // Attach `c = sᵀ·H` to the slot just put in flight. Kept exact
            // across `collect_garbage` by `client_patch_state`'s contract.
            B::client_precompute_decodes(&mut self.states[j]);
            ctx_queries.push(q.clone());
            to_send.push(q);
            rows.push(row);
        }
        let ctx = QueryCtx {
            queries: ctx_queries,
            rows,
        };
        (to_send, ctx)
    }
}

impl<B: IncrementalPirBackend + ResponseRewind> RisePirClient<B> {
    /// Complete a lookup: steps 2-5 of the rewind (`docs/plan.md` §3.3),
    /// in the one order that is correct.
    ///
    /// # Arguments
    ///
    /// - `key`      — the same key passed to the matching
    ///   [`Self::build_query`].
    /// - `ctx`      — the [`QueryCtx`] that call returned.
    /// - `resp`     — the per-segment responses from `server.answer(q)`.
    /// - `at_block` — the block the server reports it answered at (the
    ///   second element of `RisePirServer::answer`'s return value).
    ///
    /// # Why `at_block` must equal the pending delta's head
    ///
    /// Step 2 needs `ΔD[block₀ → E']` — the *entire* accumulated delta
    /// from the pinned block up to the block the response was actually
    /// computed at. `PendingDelta` only ever holds that entire sum up
    /// to its own head; if the response were answered at some other
    /// block, the correction this client can compute would be for the
    /// wrong span, silently producing a wrong balance instead of the
    /// bit-exact identity the rewind relies on. Rather than guess, this
    /// is rejected — `docs/plan.md` §3.6: "client behind / server
    /// stalled → label the block; report stalled; never guess." A
    /// caller that keeps [`Self::ingest_delta`] current with the same
    /// server before calling `finish` will always satisfy this.
    ///
    /// # Why the fp / `key_tag` mask must be joint, per slot (ADR-0009)
    ///
    /// Step 5 selects a slot into the accumulator only when **both**
    /// `fp == fp(key)` **and** `key_tag == value_codec.key_tag(key)` hold
    /// for that *same* slot — never fp first, with `key_tag` checked only
    /// afterward on whatever got selected. The store's own fingerprint is
    /// just 32 bits, so a *different* key can collide on `fp(key)` in one
    /// candidate slot while `key`'s real entry sits in another candidate
    /// slot (same segment or a different one). Selecting on `fp` alone
    /// would OR that colliding slot's unrelated value bytes into the
    /// accumulator too — even though its `key_tag` would eventually fail
    /// a *separate* check, by then its bytes are already mixed with the
    /// real entry's, and the combined garbage decodes to neither: a
    /// present account could silently come back [`Lookup::NotFound`]
    /// (`0x0`) instead of its real balance — a ~2⁻²⁸ silent-wrong-answer,
    /// exactly the failure mode `docs/plan.md`'s invariant forbids.
    /// Masking jointly means a colliding slot's mask is all-zero, so it
    /// contributes nothing to the accumulator no matter what its bytes
    /// are.
    ///
    /// # Errors
    ///
    /// [`ClientError::MalformedResponse`] if `resp.len()` (or `ctx`'s
    /// internal lengths) does not match this deployment's arity.
    /// [`ClientError::ResponseBlockMismatch`] if `at_block` is not
    /// exactly the pending delta's current head.
    /// [`ClientError::NoiseMarginExceeded`] if a segment's decode fails the
    /// noise-margin self-check (ADR-0064): the response was corrupted or
    /// tampered with, or does not match this client's hint. Without it that
    /// read would fall through the scan as [`Lookup::NotFound`].
    /// [`ClientError::KeyContextMismatch`] if `ctx`'s recorded rows don't
    /// match what `key` hashes to (a caller bug — mismatched `(key,
    /// ctx)` pair). [`ClientError::CellOutOfRange`] if, after step 4, a
    /// corrected cell falls outside `[0, 2^plaintext_bits)` — the free
    /// integrity check the coalesced-delta magnitude bound licenses
    /// (`docs/verification.md`); never returned for honestly-produced
    /// data.
    pub fn finish(
        &self,
        key: &AddressHash,
        ctx: &QueryCtx<B>,
        resp: Vec<B::Response>,
        at_block: u64,
    ) -> Result<Lookup, ClientError> {
        self.finish_observed(key, ctx, resp, at_block, &mut NoFinishObserver)
    }

    /// [`Self::finish`], with a [`FinishObserver`] notified at each of
    /// ADR-0003's rewind-step boundaries (see [`crate::timing`]).
    ///
    /// Behaviourally identical to [`Self::finish`] — same steps, same
    /// order, same errors, same constant-time scan. The observer only
    /// ever *reads* a clock; it can neither reorder nor skip a step, and
    /// its marks sit outside the per-slot scan loop so the scan stays
    /// data-independent (see [`crate::timing`]'s module docs).
    ///
    /// # Errors
    ///
    /// Exactly [`Self::finish`]'s.
    pub fn finish_observed<O: FinishObserver>(
        &self,
        key: &AddressHash,
        ctx: &QueryCtx<B>,
        mut resp: Vec<B::Response>,
        at_block: u64,
        obs: &mut O,
    ) -> Result<Lookup, ClientError> {
        let arity = self.params.arity();
        if resp.len() != arity || ctx.queries.len() != arity || ctx.rows.len() != arity {
            return Err(ClientError::MalformedResponse {
                expected: arity,
                found: resp.len(),
            });
        }
        let pending_head = self.delta.head();
        if at_block != pending_head {
            return Err(ClientError::ResponseBlockMismatch {
                pending_head,
                response_block: at_block,
            });
        }

        let (fp, indices) = self.params.candidate_buckets(key);
        let segment_size = self.params.segment_size();
        // `indices` is a fixed `[u32; 4]`; only the first `arity` entries
        // are meaningful, so the `0..arity` bound is load-bearing.
        #[allow(clippy::needless_range_loop)]
        for j in 0..arity {
            if ctx.rows[j] != indices[j] % segment_size {
                return Err(ClientError::KeyContextMismatch);
            }
        }

        let bucket_size = self.params.bucket_size as usize;
        let cps = self.params.cells_per_slot() as usize;
        let value_size = self.params.value_size_in_bytes();
        let plaintext_bound: i64 = 1i64 << self.params.plaintext_bits;

        // Computed once: every candidate slot in every segment is checked
        // against this same `key_tag` (see "Why the fp / key_tag mask must
        // be joint" above).
        let key_tag = self.value_codec.key_tag(key);
        let mut acc = vec![0u8; value_size];
        let mut found_mask: u64 = 0;

        // `j` addresses four parallel per-segment structures; the indexed
        // form keeps them visibly in lockstep.
        #[allow(clippy::needless_range_loop)]
        for j in 0..arity {
            obs.mark(FinishPhase::SegmentStart);
            // Step 2: resp -= qᵀ·ΔD[block₀ → E'], this segment's whole delta.
            B::rewind_response(
                &self.states[j],
                &ctx.queries[j],
                &mut resp[j],
                self.delta.segment(j),
            )
            .map_err(|e| ClientError::CellOutOfRange {
                segment: j,
                row: e.row,
                offset: e.offset,
            })?;
            obs.mark(FinishPhase::Rewind);

            // Step 3: decode against the STALE (pinned) hint — the bucket AS OF
            // block₀ — and confirm the decode sits well inside the rounding
            // margin (ADR-0064), so a corrupted read is an error and not a
            // `NotFound` out of the scan below.
            let mut cells: Vec<u32> = self.decode_within_margin(j, &resp[j])?;
            obs.mark(FinishPhase::Decode);

            // Step 4: cells += ΔD[row] — the bucket AS OF E'. MUST precede step 5.
            let row = ctx.rows[j];
            for (offset, cell_delta) in self.delta.row(j, row) {
                let idx = offset as usize;
                if idx >= cells.len() {
                    return Err(ClientError::CellOutOfRange {
                        segment: j,
                        row,
                        offset,
                    });
                }
                let corrected = i64::from(cells[idx]) + cell_delta;
                if corrected < 0 || corrected >= plaintext_bound {
                    return Err(ClientError::CellOutOfRange {
                        segment: j,
                        row,
                        offset,
                    });
                }
                cells[idx] = corrected as u32;
            }
            obs.mark(FinishPhase::DeltaApply);

            // Step 5 (this segment's share): scan for fp(key) AND
            // key_tag(key), side-channel hardened exactly as
            // `IkpirClient::decode` is — a branchless OR-masked select
            // over every candidate slot, independent of where (if
            // anywhere) the match is. The two checks are ANDed into one
            // JOINT per-slot mask before selecting — see "Why the fp /
            // key_tag mask must be joint" on this method's docs; this is
            // NOT the same as selecting on fp alone and checking key_tag
            // afterward on whatever got selected.
            for s in 0..bucket_size {
                let slot = &cells[s * cps..(s + 1) * cps];
                let (decoded_fp, value_bytes) = unpack_slot_cells(&self.params, slot);
                let mask = ct_eq_u64_mask(decoded_fp, fp)
                    & ct_eq_u64_mask(self.value_codec.extract_key_tag(&value_bytes), key_tag);
                let mask8 = (mask & 0xFF) as u8;
                for (a, v) in acc.iter_mut().zip(value_bytes.iter()) {
                    *a |= mask8 & *v;
                }
                found_mask |= mask;
            }
            obs.mark(FinishPhase::Scan);
        }

        if found_mask == 0 {
            return Ok(Lookup::NotFound);
        }
        Ok(self.value_codec.decode(key, &acc))
    }
}

impl<B: IncrementalPirBackend + ResponseRewind> RisePirClient<B> {
    /// Step 3 plus the noise-margin self-check (ADR-0064): decode segment
    /// `j`'s (already rewound) response, and require the same cells when
    /// every word is shifted by `+Δ/4` and by `−Δ/4`.
    ///
    /// With rounding residual `e` per cell, the cell is unchanged under both
    /// shifts iff `−Δ/4 ≤ e < Δ/4`. Honest LWE noise is a few `σ_eff`, far
    /// inside that window (ADR-0064 gives the measured margin); a corrupted
    /// response, or one decoded against a wrong hint, has a residual
    /// uniform over `(−Δ/2, Δ/2]` and fails this per cell with probability
    /// 1/2, so the odds that a whole queried row slips through fall as
    /// `2^-row_width`.
    ///
    /// Not detectable here: a shift by an exact multiple of `Δ`, which adds
    /// no noise. That residual is documented, not hidden (ADR-0064).
    ///
    /// The extra decodes are `O(C)` each because [`Self::build_query`]
    /// precomputed `c = sᵀ·H`.
    fn decode_within_margin(&self, j: usize, resp: &B::Response) -> Result<Vec<u32>, ClientError> {
        let state = &self.states[j];
        let cells = B::client_decode(state, resp);
        let t = margin_offset(self.params.plaintext_bits);
        for offset in [t, t.wrapping_neg()] {
            let shifted = B::offset_response(resp, offset);
            if B::client_decode(state, &shifted) != cells {
                return Err(ClientError::NoiseMarginExceeded { segment: j });
            }
        }
        Ok(cells)
    }
}

/// The self-check's window half-width `Δ/4 = 2^(30 − pb)` (`Δ = 2^(32 − pb)`).
/// `pb` is at most 14 for SimplePIR and 30 or less for any backend this
/// client accepts; the saturating subtraction only keeps the function total.
const fn margin_offset(plaintext_bits: u32) -> u32 {
    1u32 << 30u32.saturating_sub(plaintext_bits)
}

/// Branchless `u64` equality mask: `0xFFFF_FFFF_FFFF_FFFF` if `a == b`,
/// else `0`. Same trick `IkpirClient::decode` uses, so the scan stays
/// side-channel hardened in exactly the same way.
///
/// One helper covers both halves of [`RisePirClient::finish`]'s per-slot
/// test, so the fingerprint check and the `key_tag` check are ANDed into
/// one joint mask (see that method's docs) without ever materialising an
/// intermediate branch on either alone. Until the fingerprint widened to
/// `u64` upstream this needed a `u32` twin and a widening cast on the
/// fingerprint side; both are gone, and the two checks now meet at the
/// same width by construction rather than by conversion.
#[inline]
const fn ct_eq_u64_mask(a: u64, b: u64) -> u64 {
    let x = a ^ b;
    ((x | x.wrapping_neg()) >> 63).wrapping_sub(1)
}

// ─── Send + Sync static assertion ───────────────────────────────────────────

#[cfg(test)]
const fn assert_send<T: Send>() {}

#[cfg(test)]
mod tests {
    use super::*;
    use ikpir_common::backend::frodo::FrodoPirBackend;
    use ikpir_common::backend::simple::{SimpleParams, SimplePirBackend, SimpleResponse};
    use ikpir_common::pir_params::{frodo_max_plaintext_bits, simple_max_plaintext_bits};
    use ikpir_common::{FrodoConfig, SimpleConfig};
    use risepir_proto::geometry::Geometry;
    use risepir_proto::{Balance, BlockUpdate};
    use risepir_server::RisePirServer;
    use segmented_cuckoo::{Segmented2aryCuckooKVStore, Segmented2aryScheme};
    use std::collections::HashMap;
    use std::sync::Mutex;

    // ── Shared small test geometry, per this crate's spec ───────────────
    const ARITY: u32 = 2;
    const NUM_BUCKETS: u32 = 2 * 1024;
    const BUCKET_SIZE: u32 = 4;
    const FINGERPRINT_BITS: u32 = 32;
    const KEY_TAG_BITS: u32 = 32;
    const BALANCE_BITS: u32 = 96;
    const CHECKSUM_BITS: u32 = 16;
    const LWE_DIM: u32 = 512;

    fn value_codec() -> ValueCodec {
        ValueCodec {
            key_tag_bits: KEY_TAG_BITS,
            balance_bits: BALANCE_BITS,
            checksum_bits: CHECKSUM_BITS,
        }
    }

    /// Deterministic distinct address for index `i` — mirrors
    /// `risepir-server`'s own test helper.
    fn addr(i: u64) -> AddressHash {
        let mut a = [0u8; 32];
        a[..8].copy_from_slice(&i.to_le_bytes());
        a
    }

    /// Small dependency-free deterministic PRNG (xorshift64*), mirroring
    /// `risepir-server`'s own test helper.
    struct Xorshift64(u64);
    impl Xorshift64 {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// Per-backend test setup: derived `plaintext_bits` (each backend's
    /// noise bound differs) and a small `lwe_dim` config for test speed.
    trait BackendTestSetup: IncrementalPirBackend + ResponseRewind + PrecomputingPirBackend {
        fn plaintext_bits(segment_rows: u32) -> u32;
        fn small_config() -> Self::Config;
    }

    impl BackendTestSetup for SimplePirBackend {
        fn plaintext_bits(segment_rows: u32) -> u32 {
            simple_max_plaintext_bits(
                ARITY,
                segment_rows,
                BUCKET_SIZE,
                FINGERPRINT_BITS,
                KEY_TAG_BITS + BALANCE_BITS + CHECKSUM_BITS,
                SimpleParams::DEFAULT_SIGMA,
            )
        }
        fn small_config() -> SimpleConfig {
            SimpleConfig::with_lwe_dim(LWE_DIM)
        }
    }

    impl BackendTestSetup for FrodoPirBackend {
        fn plaintext_bits(segment_rows: u32) -> u32 {
            frodo_max_plaintext_bits(
                ARITY,
                segment_rows,
                BUCKET_SIZE,
                FINGERPRINT_BITS,
                KEY_TAG_BITS + BALANCE_BITS + CHECKSUM_BITS,
            )
        }
        fn small_config() -> FrodoConfig {
            FrodoConfig::with_lwe_dim(LWE_DIM)
        }
    }

    fn geometry<B: BackendTestSetup>() -> Geometry {
        let segment_rows = NUM_BUCKETS / ARITY;
        let plaintext_bits = B::plaintext_bits(segment_rows);
        Geometry {
            arity: ARITY,
            num_buckets: NUM_BUCKETS,
            bucket_size: BUCKET_SIZE,
            fingerprint_bits: FINGERPRINT_BITS,
            value_bits: KEY_TAG_BITS + BALANCE_BITS + CHECKSUM_BITS,
            plaintext_bits,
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

    fn server<B: BackendTestSetup>(geom: &Geometry) -> RisePirServer<Segmented2aryScheme, B> {
        RisePirServer::new(empty_store(geom), B::small_config(), value_codec(), 0)
    }

    /// Test-only re-implementation of `finish`'s steps 2-5 (without the
    /// ADR-0064 noise-margin gate, which these controls do not exercise), with knobs to
    /// selectively skip step 4 (the ordering trap, test 2) or inject
    /// corruption into a decoded value cell (test 6). Mirrors `finish`'s
    /// JOINT fp + `key_tag` per-slot select (ADR-0009) using an ordinary
    /// `&&` rather than the branchless bit-mask trick — side-channel
    /// hardening is `finish`-only and irrelevant to what these negative
    /// controls check.
    fn finish_raw<B: BackendTestSetup>(
        client: &RisePirClient<B>,
        key: &AddressHash,
        ctx: &QueryCtx<B>,
        mut resp: Vec<B::Response>,
        apply_step4: bool,
        corrupt: Option<fn(&mut [u32])>,
    ) -> Lookup {
        let arity = client.params.arity();
        let (fp, _indices) = client.params.candidate_buckets(key);
        let key_tag = client.value_codec.key_tag(key);
        let bucket_size = client.params.bucket_size as usize;
        let cps = client.params.cells_per_slot() as usize;
        let value_size = client.params.value_size_in_bytes();

        let mut acc = vec![0u8; value_size];
        let mut found = false;

        // `j` addresses four parallel per-segment structures; the indexed
        // form keeps them visibly in lockstep.
        #[allow(clippy::needless_range_loop)]
        for j in 0..arity {
            B::rewind_response(
                &client.states[j],
                &ctx.queries[j],
                &mut resp[j],
                client.delta.segment(j),
            )
            .expect("test deltas are in range");
            let mut cells: Vec<u32> = B::client_decode(&client.states[j], &resp[j]);

            if apply_step4 {
                let row = ctx.rows[j];
                for (offset, delta) in client.delta.row(j, row) {
                    let idx = offset as usize;
                    cells[idx] = (i64::from(cells[idx]) + delta) as u32;
                }
            }

            for s in 0..bucket_size {
                let slot = &mut cells[s * cps..(s + 1) * cps];
                let (decoded_fp, value_bytes) = unpack_slot_cells(&client.params, slot);
                if decoded_fp == fp && client.value_codec.extract_key_tag(&value_bytes) == key_tag {
                    if let Some(f) = corrupt {
                        f(slot);
                    }
                    let (_, value_bytes) = unpack_slot_cells(&client.params, slot);
                    for (a, v) in acc.iter_mut().zip(value_bytes.iter()) {
                        *a = *v;
                    }
                    found = true;
                }
            }
        }

        if !found {
            return Lookup::NotFound;
        }
        client.value_codec.decode(key, &acc)
    }

    // ── 1. created_during_run (parameterised over both backends) ────────

    fn created_during_run_generic<B>()
    where
        B: BackendTestSetup,
        B::Query: Clone,
    {
        let geom = geometry::<B>();
        let mut srv: RisePirServer<Segmented2aryScheme, B> = server::<B>(&geom);

        let genesis: Vec<(AddressHash, Balance)> = (0..50u64)
            .map(|i| (addr(i), 10_000u128 + u128::from(i)))
            .collect();
        srv.apply_block(&BlockUpdate {
            block: 1,
            changes: genesis,
            credits: vec![],
        })
        .unwrap();

        let mut client: RisePirClient<B> = RisePirClient::from_setup(srv.setup(), value_codec());
        assert_eq!(client.pinned_block(), 1);

        const TARGET_BLOCK: u64 = 150;
        let target = addr(10_000_000);
        let target_balance: Balance = 123_456_789_000_000_000_000u128;

        let mut next_id = 1_000u64;
        for block in 2u64..=320 {
            let mut changes: Vec<(AddressHash, Balance)> = (0..8)
                .map(|_| {
                    next_id += 1;
                    (addr(next_id), u128::from(next_id) * 1_000_000_000_000u128)
                })
                .collect();
            if block == TARGET_BLOCK {
                changes.push((target, target_balance));
            }
            let delta = srv
                .apply_block(&BlockUpdate {
                    block,
                    changes,
                    credits: vec![],
                })
                .unwrap();
            client.ingest_delta(&delta).unwrap();
        }
        assert!(
            srv.block() >= 300,
            "server must have advanced >= 300 blocks"
        );
        assert_eq!(
            client.pinned_block(),
            1,
            "hint must remain pinned at genesis; no GC happened"
        );

        let (queries, ctx) = client.build_query(&target);
        let (resp, at_block) = srv.answer(&queries).unwrap();
        let result = client.finish(&target, &ctx, resp, at_block).unwrap();
        assert_eq!(
            result,
            Lookup::Found(target_balance),
            "account created after the pin must resolve to its correct balance"
        );
    }

    #[test]
    fn created_during_run_simple() {
        created_during_run_generic::<SimplePirBackend>();
    }

    #[test]
    fn created_during_run_frodo() {
        created_during_run_generic::<FrodoPirBackend>();
    }

    // ── 2. ordering_trap_is_real ─────────────────────────────────────────

    #[test]
    fn ordering_trap_is_real() {
        let geom = geometry::<SimplePirBackend>();
        let mut srv: RisePirServer<Segmented2aryScheme, SimplePirBackend> =
            server::<SimplePirBackend>(&geom);
        srv.apply_block(&BlockUpdate {
            block: 1,
            changes: vec![(addr(0), 10_000u128)],
            credits: vec![],
        })
        .unwrap();

        let mut client: RisePirClient<SimplePirBackend> =
            RisePirClient::from_setup(srv.setup(), value_codec());

        let target = addr(777);
        let target_balance: Balance = 9_999_000_000_000_000_000u128;
        let delta = srv
            .apply_block(&BlockUpdate {
                block: 2,
                changes: vec![(target, target_balance)],
                credits: vec![],
            })
            .unwrap();
        client.ingest_delta(&delta).unwrap();

        let (queries, ctx) = client.build_query(&target);

        // Negative control: steps 1-3 then scan WITHOUT step 4.
        let (resp1, at_block1) = srv.answer(&queries).unwrap();
        assert_eq!(at_block1, 2);
        let without_step4 = finish_raw(&client, &target, &ctx, resp1, false, None);
        assert_eq!(
            without_step4,
            Lookup::NotFound,
            "THE ORDERING TRAP DID NOT REPRODUCE: scanning before applying ΔD[row] still found \
             the post-pin account. This is a finding, not a passing test — the negative control \
             is not exercising what it claims to; investigate before trusting `finish`'s step \
             ordering."
        );

        // Positive: the real `finish` (which applies step 4, in order) must find it.
        let (resp2, at_block2) = srv.answer(&queries).unwrap();
        assert_eq!(
            at_block2, at_block1,
            "server head must not have moved between the two answers"
        );
        let corrected = client.finish(&target, &ctx, resp2, at_block2).unwrap();
        assert_eq!(corrected, Lookup::Found(target_balance));
    }

    // ── 3. stale_hint_never_patched (parameterised over both backends) ──

    fn stale_hint_never_patched_generic<B>()
    where
        B: BackendTestSetup,
        B::Query: Clone,
    {
        let geom = geometry::<B>();
        let mut srv: RisePirServer<Segmented2aryScheme, B> = server::<B>(&geom);

        let genesis: Vec<(AddressHash, Balance)> = (0..100u64)
            .map(|i| (addr(i), 1_000u128 + u128::from(i)))
            .collect();
        srv.apply_block(&BlockUpdate {
            block: 1,
            changes: genesis.clone(),
            credits: vec![],
        })
        .unwrap();

        let mut client: RisePirClient<B> = RisePirClient::from_setup(srv.setup(), value_codec());

        let mut truth: HashMap<AddressHash, Balance> = genesis.into_iter().collect();

        // 7 pre-existing accounts updated partway through; 7 brand-new
        // accounts created after the pin; 6 pre-existing, untouched
        // accounts. 7 + 7 + 6 = 20.
        let updated: Vec<AddressHash> = (0..7u64).map(addr).collect();
        let created: Vec<AddressHash> = (0..7u64).map(|i| addr(100_000 + i)).collect();
        let untouched: Vec<AddressHash> = (50..56u64).map(addr).collect();

        let mut next_new_id = 200_000u64;
        for block in 2u64..=500 {
            let mut changes: Vec<(AddressHash, Balance)> = Vec::new();

            // A little unrelated churn every block so the delta stream is
            // realistic, not just two isolated events.
            next_new_id += 1;
            let churn_balance = u128::from(next_new_id);
            changes.push((addr(next_new_id), churn_balance));
            truth.insert(addr(next_new_id), churn_balance);

            if block == 100 {
                for (k, a) in updated.iter().enumerate() {
                    let new_balance = 9_000_000u128 + k as u128;
                    changes.push((*a, new_balance));
                    truth.insert(*a, new_balance);
                }
            }
            if block == 250 {
                for (k, a) in created.iter().enumerate() {
                    let new_balance = 5_000_000_000u128 + k as u128;
                    changes.push((*a, new_balance));
                    truth.insert(*a, new_balance);
                }
            }

            let delta = srv
                .apply_block(&BlockUpdate {
                    block,
                    changes,
                    credits: vec![],
                })
                .unwrap();
            client.ingest_delta(&delta).unwrap();
        }
        assert_eq!(client.pinned_block(), 1, "never GC'd");
        assert_eq!(srv.block(), 500);

        let mut queried: Vec<AddressHash> = Vec::new();
        queried.extend(updated.iter().copied());
        queried.extend(created.iter().copied());
        queried.extend(untouched.iter().copied());
        assert_eq!(queried.len(), 20);

        for key in &queried {
            let (queries, ctx) = client.build_query(key);
            let (resp, at_block) = srv.answer(&queries).unwrap();
            let result = client.finish(key, &ctx, resp, at_block).unwrap();
            let expected = *truth.get(key).expect("truth must have every queried key");
            assert_eq!(result, Lookup::Found(expected), "key {key:?} mismatch");
        }
    }

    #[test]
    fn stale_hint_never_patched_simple() {
        stale_hint_never_patched_generic::<SimplePirBackend>();
    }

    #[test]
    fn stale_hint_never_patched_frodo() {
        stale_hint_never_patched_generic::<FrodoPirBackend>();
    }

    // ── 4. gc_then_query_agrees ──────────────────────────────────────────

    #[test]
    fn gc_then_query_agrees() {
        let geom = geometry::<SimplePirBackend>();
        let mut srv: RisePirServer<Segmented2aryScheme, SimplePirBackend> =
            server::<SimplePirBackend>(&geom);

        let genesis: Vec<(AddressHash, Balance)> = (0..30u64)
            .map(|i| (addr(i), 1_000u128 + u128::from(i)))
            .collect();
        srv.apply_block(&BlockUpdate {
            block: 1,
            changes: genesis,
            credits: vec![],
        })
        .unwrap();
        let mut client: RisePirClient<SimplePirBackend> =
            RisePirClient::from_setup(srv.setup(), value_codec());

        let mut rng = Xorshift64(0x1234_5678_9ABC_DEF0);
        for block in 2u64..=80 {
            let changes: Vec<(AddressHash, Balance)> = (0..5)
                .map(|_| {
                    let i = rng.next() % 30;
                    (addr(i), u128::from(rng.next() % (1u64 << 40)))
                })
                .collect();
            let delta = srv
                .apply_block(&BlockUpdate {
                    block,
                    changes,
                    credits: vec![],
                })
                .unwrap();
            client.ingest_delta(&delta).unwrap();
        }

        let cells_before_gc = client.delta_cells();
        assert!(
            cells_before_gc > 0,
            "sanity: there must be something pending to GC"
        );

        let keys: Vec<AddressHash> = (0..30u64).map(addr).collect();
        let mut before: Vec<Lookup> = Vec::new();
        for key in &keys {
            let (queries, ctx) = client.build_query(key);
            let (resp, at_block) = srv.answer(&queries).unwrap();
            before.push(client.finish(key, &ctx, resp, at_block).unwrap());
        }

        let head = srv.block();
        client.collect_garbage(head).unwrap();
        assert_eq!(client.pinned_block(), head);
        assert!(
            client.delta_cells() < cells_before_gc,
            "delta_cells() must drop after collect_garbage"
        );
        assert_eq!(
            client.delta_cells(),
            0,
            "the whole pending delta was folded in; nothing should remain"
        );

        let mut after: Vec<Lookup> = Vec::new();
        for key in &keys {
            let (queries, ctx) = client.build_query(key);
            let (resp, at_block) = srv.answer(&queries).unwrap();
            after.push(client.finish(key, &ctx, resp, at_block).unwrap());
        }

        assert_eq!(
            before, after,
            "queries before/after collect_garbage must agree"
        );
    }

    // ── 5. never_existed_is_not_found ────────────────────────────────────

    #[test]
    fn never_existed_is_not_found() {
        let geom = geometry::<SimplePirBackend>();
        let mut srv: RisePirServer<Segmented2aryScheme, SimplePirBackend> =
            server::<SimplePirBackend>(&geom);
        let genesis: Vec<(AddressHash, Balance)> = (0..500u64)
            .map(|i| (addr(i), 1_000u128 + u128::from(i)))
            .collect();
        srv.apply_block(&BlockUpdate {
            block: 1,
            changes: genesis,
            credits: vec![],
        })
        .unwrap();

        let mut client: RisePirClient<SimplePirBackend> =
            RisePirClient::from_setup(srv.setup(), value_codec());

        let mut rng = Xorshift64(0xFEED_FACE_0BAD_F00D);
        for _ in 0..25 {
            let mut random_addr = [0u8; 32];
            for chunk in random_addr.chunks_mut(8) {
                chunk.copy_from_slice(&rng.next().to_le_bytes());
            }
            let (queries, ctx) = client.build_query(&random_addr);
            let (resp, at_block) = srv.answer(&queries).unwrap();
            let result = client.finish(&random_addr, &ctx, resp, at_block).unwrap();
            assert_eq!(
                result,
                Lookup::NotFound,
                "random address {random_addr:?} must not be found"
            );
        }
    }

    // ── #57: a rejected block must not corrupt what clients decode ───────

    /// A block whose later change fails after earlier ones reached the
    /// store is rejected. A client that has ingested every *accepted*
    /// delta must still decode the prefix keys to their OLD balances —
    /// the server's cells and the hints every client holds must agree.
    #[test]
    fn rejected_block_does_not_corrupt_client_decode() {
        let geom = geometry::<SimplePirBackend>();
        let mut srv: RisePirServer<Segmented2aryScheme, SimplePirBackend> =
            server::<SimplePirBackend>(&geom);
        let genesis: Vec<(AddressHash, Balance)> = (0..40u64)
            .map(|i| (addr(i), 10_000u128 + u128::from(i)))
            .collect();
        srv.apply_block(&BlockUpdate {
            block: 1,
            changes: genesis,
            credits: vec![],
        })
        .unwrap();
        let mut client: RisePirClient<SimplePirBackend> =
            RisePirClient::from_setup(srv.setup(), value_codec());

        // update 3, delete 4, insert a new one — then an unencodable balance.
        let err = srv
            .apply_block(&BlockUpdate {
                block: 2,
                changes: vec![
                    (addr(3), 99_999u128),
                    (addr(4), 0u128),
                    (addr(5_000), 77_777u128),
                    (addr(6), 1u128 << BALANCE_BITS),
                ],
                credits: vec![],
            })
            .unwrap_err();
        assert!(
            matches!(err, risepir_server::ServerError::Encode(_)),
            "got {err:?}"
        );
        assert_eq!(srv.block(), 1);

        for (key, want) in [
            (addr(3), Lookup::Found(10_003)),
            (addr(4), Lookup::Found(10_004)),
            (addr(5_000), Lookup::NotFound),
            (addr(6), Lookup::Found(10_006)),
        ] {
            let (queries, ctx) = client.build_query(&key);
            let (resp, at_block) = srv.answer(&queries).unwrap();
            assert_eq!(
                client.finish(&key, &ctx, resp, at_block).unwrap(),
                want,
                "key {key:?} must read back its pre-block value"
            );
        }

        // The chain continues: the next accepted block applies cleanly and
        // the client follows it through the delta stream.
        let delta = srv
            .apply_block(&BlockUpdate {
                block: 2,
                changes: vec![(addr(3), 123u128)],
                credits: vec![],
            })
            .unwrap();
        client.ingest_delta(&delta).unwrap();
        let key = addr(3);
        let (queries, ctx) = client.build_query(&key);
        let (resp, at_block) = srv.answer(&queries).unwrap();
        assert_eq!(
            client.finish(&key, &ctx, resp, at_block).unwrap(),
            Lookup::Found(123)
        );
    }

    // ── 6. checksum_catches_corruption ───────────────────────────────────

    #[test]
    fn checksum_catches_corruption() {
        let geom = geometry::<SimplePirBackend>();
        let mut srv: RisePirServer<Segmented2aryScheme, SimplePirBackend> =
            server::<SimplePirBackend>(&geom);
        let target = addr(555);
        let target_balance: Balance = 7_000_000_000_000_000_000u128;
        srv.apply_block(&BlockUpdate {
            block: 1,
            changes: vec![(target, target_balance)],
            credits: vec![],
        })
        .unwrap();

        let mut client: RisePirClient<SimplePirBackend> =
            RisePirClient::from_setup(srv.setup(), value_codec());

        let (queries, ctx) = client.build_query(&target);

        // Sanity: the uncorrupted pipeline must find the correct balance first.
        let (resp_check, at_block_check) = srv.answer(&queries).unwrap();
        let sane = client
            .finish(&target, &ctx, resp_check, at_block_check)
            .unwrap();
        assert_eq!(sane, Lookup::Found(target_balance));

        // Corrupt exactly one value-region cell (never the fingerprint, and
        // — now that the value layout is key_tag ‖ balance ‖ checksum,
        // ADR-0009 — never the key_tag either, which sits at the *low* end
        // of the value bits, closest to the fingerprint) of the matching
        // slot, post-decode/post-step-4, pre-scan. The slot's *last* cell
        // is always deep in the checksum region for this geometry
        // (value_bits=144 spans multiple cells at any pb <= 14, and
        // checksum occupies only the top 16 bits, so the boundary cell
        // shared with the fingerprint or key_tag, if any, is never the
        // last one).
        let corrupt_last_cell: fn(&mut [u32]) = |slot| {
            let last = slot.len() - 1;
            slot[last] ^= 1;
        };
        let (resp, _at_block) = srv.answer(&queries).unwrap();
        let corrupted = finish_raw(&client, &target, &ctx, resp, true, Some(corrupt_last_cell));
        assert_eq!(
            corrupted,
            Lookup::DecodeFailed,
            "a corrupted value cell must be caught by the checksum, never returned as a number"
        );
    }

    // ── 6b. hostile delta coordinates ───────────────────────────────────

    /// Bounds that admit any `(row, offset)`: lets a test put a hostile cell
    /// into the accumulator the way a bug in `ingest_delta`'s own checks
    /// would, to prove `finish` still refuses it.
    fn unchecked_bounds() -> DeltaBounds {
        DeltaBounds {
            segment_size: u32::MAX,
            row_width: u32::from(u16::MAX) + 1,
            max_cells: usize::MAX,
        }
    }

    /// Defence in depth: even if a hostile cell got past `ingest_delta`
    /// (here it is injected past its checks), `finish` returns an error. Before
    /// the rewind was bounds-checked each of these indexed out of range and
    /// panicked (a wasm trap in the browser) and an `offset >= row_width`
    /// silently rewound a neighbouring bucket's column.
    #[test]
    fn finish_rejects_out_of_range_delta_coordinates() {
        let geom = geometry::<SimplePirBackend>();
        let sizes = geom.sizes(risepir_proto::Backend::Simple, 0);
        let mut srv: RisePirServer<Segmented2aryScheme, SimplePirBackend> =
            server::<SimplePirBackend>(&geom);
        srv.apply_block(&BlockUpdate {
            block: 1,
            changes: vec![(addr(1), 5u128)],
            credits: vec![],
        })
        .unwrap();
        let key = addr(1);

        let cases: [(&str, u32, u16); 3] = [
            ("row past n_rows", u32::MAX - 1, 0),
            ("offset past row_width", 0, sizes.row_width as u16),
            ("offset far past row_width", 0, u16::MAX),
        ];
        for (name, row, off) in cases {
            let mut client: RisePirClient<SimplePirBackend> =
                RisePirClient::from_setup(srv.setup(), value_codec());
            let hostile = BlockDelta {
                block: 2,
                per_segment: vec![vec![(row, vec![(off, 1i64)])]; ARITY as usize],
            };
            client.delta.ingest(&hostile, &unchecked_bounds()).unwrap();
            let (queries, ctx) = client.build_query(&key);
            let (resp, _) = srv.answer(&queries).unwrap();
            let err = client.finish(&key, &ctx, resp, 2).unwrap_err();
            assert!(
                matches!(err, ClientError::CellOutOfRange { .. }),
                "{name}: got {err:?}"
            );
        }
    }

    // ── 6c. delta ingestion bounds (#59, ADR-0062) ──────────────────────

    /// A fresh client over a one-block server, plus that deployment's
    /// `(segment_size, row_width)` as the client derives them.
    fn bounds_fixture() -> (RisePirClient<SimplePirBackend>, u32, u32) {
        let geom = geometry::<SimplePirBackend>();
        let sizes = geom.sizes(risepir_proto::Backend::Simple, 0);
        let mut srv: RisePirServer<Segmented2aryScheme, SimplePirBackend> =
            server::<SimplePirBackend>(&geom);
        srv.apply_block(&BlockUpdate {
            block: 1,
            changes: vec![(addr(1), 5u128)],
            credits: vec![],
        })
        .unwrap();
        let client = RisePirClient::from_setup(srv.setup(), value_codec());
        (client, sizes.segment_rows, sizes.row_width)
    }

    fn delta_at(block: u64, row: u32, off: u16) -> BlockDelta {
        BlockDelta {
            block,
            per_segment: vec![vec![(row, vec![(off, 1i64)])]; ARITY as usize],
        }
    }

    #[test]
    fn ingest_delta_rejects_out_of_range_row() {
        let (mut client, n_rows, _) = bounds_fixture();
        for row in [n_rows, n_rows + 1, u32::MAX] {
            let err = client.ingest_delta(&delta_at(2, row, 0)).unwrap_err();
            assert!(
                matches!(err, ClientError::DeltaRow { .. }),
                "row {row}: {err:?}"
            );
        }
        // The last in-range row is accepted, and nothing above changed state.
        assert_eq!(client.delta_cells(), 0);
        client.ingest_delta(&delta_at(2, n_rows - 1, 0)).unwrap();
        assert_eq!(client.delta_cells(), ARITY as usize);
    }

    /// `off == row_width` used to be accepted and silently rewound the
    /// neighbouring bucket's column: a wrong answer, not an error.
    #[test]
    fn ingest_delta_rejects_out_of_range_offset() {
        let (mut client, _, row_width) = bounds_fixture();
        for off in [row_width as u16, row_width as u16 + 1, u16::MAX] {
            let err = client.ingest_delta(&delta_at(2, 0, off)).unwrap_err();
            assert!(
                matches!(err, ClientError::DeltaOffset { .. }),
                "off {off}: {err:?}"
            );
        }
        assert_eq!(client.delta_cells(), 0);
        client
            .ingest_delta(&delta_at(2, 0, row_width as u16 - 1))
            .unwrap();
    }

    /// A bad cell anywhere in the delta leaves no trace of the good ones
    /// before it, and the head does not move.
    #[test]
    fn ingest_delta_is_all_or_nothing() {
        let (mut client, n_rows, row_width) = bounds_fixture();
        client.ingest_delta(&delta_at(2, 3, 1)).unwrap();
        let before = (client.delta_cells(), client.delta.head());

        // Valid cells first, a bad one last (segment 1).
        let mut bad = delta_at(3, 4, 2);
        bad.per_segment[1].push((n_rows, vec![(0, 1)]));
        assert!(matches!(
            client.ingest_delta(&bad).unwrap_err(),
            ClientError::DeltaRow { .. }
        ));
        assert_eq!((client.delta_cells(), client.delta.head()), before);

        let mut bad = delta_at(3, 4, 2);
        bad.per_segment[1][0].1.push((row_width as u16, 1));
        assert!(matches!(
            client.ingest_delta(&bad).unwrap_err(),
            ClientError::DeltaOffset { .. }
        ));
        assert_eq!((client.delta_cells(), client.delta.head()), before);

        // An i64 overflow midway: the first cell is new, the second overflows
        // the existing (3, 1) cell.
        client
            .delta
            .ingest(
                &BlockDelta {
                    block: 3,
                    per_segment: vec![vec![(3, vec![(1, i64::MAX - 1)])]; ARITY as usize],
                },
                &unchecked_bounds(),
            )
            .unwrap();
        let before = (client.delta_cells(), client.delta.head());
        let overflow = BlockDelta {
            block: 4,
            per_segment: vec![
                vec![
                    (0, vec![(0, 7)]),   // new cell, applied first
                    (3, vec![(1, 100)]), // overflows i64
                ];
                ARITY as usize
            ],
        };
        assert_eq!(
            client.ingest_delta(&overflow).unwrap_err(),
            ClientError::DeltaOverflow
        );
        assert_eq!((client.delta_cells(), client.delta.head()), before);
        // The surviving state is the pre-delta state, bit for bit.
        assert_eq!(client.delta.segment(0).get(&(3, 1)), Some(&(i64::MAX)));
        assert_eq!(client.delta.segment(0).get(&(0, 0)), None);
    }

    #[test]
    fn ingest_delta_caps_cells() {
        let (mut client, _, _) = bounds_fixture();
        client.max_pending_cells = 5;
        // Two cells per call across two segments: 4 cells, under the cap of 5.
        client.ingest_delta(&delta_at(2, 0, 0)).unwrap();
        client.ingest_delta(&delta_at(3, 1, 0)).unwrap();
        assert_eq!(client.delta_cells(), 4);

        // Two new cells would make 6 > 5: rejected and rolled back.
        let err = client.ingest_delta(&delta_at(4, 2, 0)).unwrap_err();
        assert_eq!(err, ClientError::DeltaCells { limit: 5 });
        assert_eq!((client.delta_cells(), client.delta.head()), (4, 3));

        // Updating existing cells does not grow the map, so it still works.
        client.ingest_delta(&delta_at(4, 0, 0)).unwrap();
        assert_eq!(client.delta_cells(), 4);

        // A single delta listing more entries than the cap is refused whole.
        let big = BlockDelta {
            block: 5,
            per_segment: vec![vec![(0, (0..6u16).map(|o| (o, 1i64)).collect())]; ARITY as usize],
        };
        assert_eq!(
            client.ingest_delta(&big).unwrap_err(),
            ClientError::DeltaCells { limit: 5 }
        );
        assert_eq!(client.delta.head(), 4);
    }

    // ── #60: the noise-margin self-check (ADR-0064) ─────────────────────

    /// A server holding accounts `addr(base..base + accounts)` and a client
    /// pinned at it. The balance of `addr(i)` is `1_000 + i`.
    fn margin_fixture<B>(
        base: u64,
        accounts: u64,
    ) -> (RisePirServer<Segmented2aryScheme, B>, RisePirClient<B>)
    where
        B: BackendTestSetup,
        B::Query: Clone,
    {
        let geom = geometry::<B>();
        let mut srv: RisePirServer<Segmented2aryScheme, B> = server::<B>(&geom);
        srv.apply_block(&BlockUpdate {
            block: 1,
            changes: (base..base + accounts)
                .map(|i| (addr(i), 1_000u128 + u128::from(i)))
                .collect(),
            credits: vec![],
        })
        .unwrap();
        let client = RisePirClient::from_setup(srv.setup(), value_codec());
        (srv, client)
    }

    /// `Δ = 2^(32 - pb)` for a fixture's client.
    fn delta_q<B: IncrementalPirBackend>(client: &RisePirClient<B>) -> u32 {
        1u32 << (32 - client.params.plaintext_bits)
    }

    /// Replace every word of every segment's response with itself plus a
    /// pseudo-random full-range value: the rounding residual becomes
    /// uniform, as for garbled or bit-flipped bytes.
    fn garble(resp: &mut [SimpleResponse], rng: &mut Xorshift64) {
        for r in resp {
            for w in &mut r.a {
                *w = w.wrapping_add(rng.next() as u32);
            }
        }
    }

    /// Before ADR-0064 this read `Ok(NotFound)` for an absent key (`0x0` in
    /// complete mode) and `Ok(NotFound)` — or worse — for a present one.
    #[test]
    fn unstructured_corruption_is_an_error_not_not_found() {
        let (srv, mut client) = margin_fixture::<SimplePirBackend>(0, 60);
        let mut rng = Xorshift64(0x60_C0FF_EE60_C0FF);
        for (name, key) in [("present", addr(7)), ("absent", addr(9_000_001))] {
            let (queries, ctx) = client.build_query(&key);
            let (mut resp, at_block) = srv.answer(&queries).unwrap();
            garble(&mut resp, &mut rng);
            let got = client.finish(&key, &ctx, resp, at_block);
            assert!(
                matches!(got, Err(ClientError::NoiseMarginExceeded { .. })),
                "{name} key, garbled response: expected NoiseMarginExceeded, got {got:?}"
            );
        }
        // Control: the same key, uncorrupted, still reads correctly.
        let key = addr(7);
        let (queries, ctx) = client.build_query(&key);
        let (resp, at_block) = srv.answer(&queries).unwrap();
        assert_eq!(
            client.finish(&key, &ctx, resp, at_block).unwrap(),
            Lookup::Found(1_007)
        );
    }

    /// A response off by a *constant* `Δ/3` on every word still rounds to
    /// the honest cells, but it is outside the `±Δ/4` window: refused.
    /// Pins the window as a number, not just prose.
    #[test]
    fn a_residual_outside_the_window_is_refused_inside_it_is_not() {
        let (srv, mut client) = margin_fixture::<SimplePirBackend>(0, 60);
        let delta = delta_q(&client);
        let key = addr(11);
        for (shift, ok) in [
            (delta / 8, true),
            (delta / 4 - delta / 64, true),
            (delta / 3, false),
            (delta - delta / 3, false), // -Δ/3
        ] {
            let (queries, ctx) = client.build_query(&key);
            let (mut resp, at_block) = srv.answer(&queries).unwrap();
            for r in &mut resp {
                for w in &mut r.a {
                    *w = w.wrapping_add(shift);
                }
            }
            let got = client.finish(&key, &ctx, resp, at_block);
            if ok {
                assert_eq!(got, Ok(Lookup::Found(1_011)), "shift {shift}");
            } else {
                assert!(
                    matches!(got, Err(ClientError::NoiseMarginExceeded { .. })),
                    "shift {shift}: {got:?}"
                );
            }
        }
    }

    /// The statistical false-reject check: honest lookups, present and
    /// absent, across several independent databases, never trip the gate.
    fn honest_decodes_never_trip_the_margin_generic<B>()
    where
        B: BackendTestSetup,
        B::Query: Clone,
    {
        let mut lookups = 0usize;
        for seed in 0..5u64 {
            let base = seed * 10_000;
            let (srv, mut client) = margin_fixture::<B>(base, 120);
            for i in 0..60u64 {
                for (key, want) in [
                    (addr(base + i), Lookup::Found(1_000 + u128::from(base + i))),
                    (addr(base + 5_000_000 + i), Lookup::NotFound),
                ] {
                    let (queries, ctx) = client.build_query(&key);
                    let (resp, at_block) = srv.answer(&queries).unwrap();
                    assert_eq!(
                        client.finish(&key, &ctx, resp, at_block),
                        Ok(want),
                        "seed {seed} key {i}: an honest lookup tripped the self-check"
                    );
                    lookups += 1;
                }
            }
        }
        assert!(lookups >= 500, "only {lookups} lookups");
    }

    #[test]
    fn honest_decodes_never_trip_the_margin() {
        honest_decodes_never_trip_the_margin_generic::<SimplePirBackend>();
    }

    #[test]
    fn honest_decodes_never_trip_the_margin_frodo() {
        honest_decodes_never_trip_the_margin_generic::<FrodoPirBackend>();
    }

    /// THE DOCUMENTED RESIDUAL (ADR-0064). A shift by an exact multiple of
    /// `Δ` on the fingerprint cell of every slot (the layout is public, so
    /// no knowledge of the queried row is needed) adds no noise at all: the
    /// response is *exactly* the honest response of a database whose
    /// fingerprints differ. Nothing can tell it from a genuinely absent key
    /// without authenticating the database, so a PRESENT account reads
    /// `NotFound` (`0x0` in complete mode). This test pins that the gate
    /// does not (and cannot) catch it — a future change that makes it
    /// "pass" for the wrong reason must be a deliberate one.
    #[test]
    fn aligned_shift_is_the_documented_residual() {
        let (srv, mut client) = margin_fixture::<SimplePirBackend>(0, 60);
        let delta = delta_q(&client);
        let cps = client.params.cells_per_slot() as usize;
        let row_width = client.params.bucket_size as usize * cps;
        let key = addr(21);

        let (queries, ctx) = client.build_query(&key);
        let (resp, at_block) = srv.answer(&queries).unwrap();
        assert_eq!(
            client.finish(&key, &ctx, resp, at_block).unwrap(),
            Lookup::Found(1_021),
            "control"
        );

        let (queries, ctx) = client.build_query(&key);
        let (mut resp, at_block) = srv.answer(&queries).unwrap();
        for r in &mut resp {
            // Every row-group, every slot: +Δ on the first (fingerprint) cell.
            for slot_start in (0..r.a.len()).step_by(cps) {
                debug_assert_eq!(slot_start % row_width % cps, 0);
                r.a[slot_start] = r.a[slot_start].wrapping_add(delta);
            }
        }
        assert_eq!(
            client.finish(&key, &ctx, resp, at_block),
            Ok(Lookup::NotFound),
            "an aligned shift forces NotFound and is not detectable"
        );
    }

    /// A client whose hint is wrong (a corrupted or poisoned cache, a
    /// wrong-lineage bundle) decodes every response to a uniform residual:
    /// an error, where it used to read `NotFound`.
    #[test]
    fn wrong_hint_is_an_error() {
        let (srv, mut client) = margin_fixture::<SimplePirBackend>(0, 60);
        let mut rng = Xorshift64(0x4155_AA55_0BAD_CAFE);
        for state in &mut client.states {
            for w in &mut state.hint.data {
                *w = w.wrapping_add(rng.next() as u32);
            }
        }
        for (name, key) in [("present", addr(3)), ("absent", addr(9_000_003))] {
            let (queries, ctx) = client.build_query(&key);
            let (resp, at_block) = srv.answer(&queries).unwrap();
            let got = client.finish(&key, &ctx, resp, at_block);
            assert!(
                matches!(got, Err(ClientError::NoiseMarginExceeded { .. })),
                "{name} key against a wrong hint: {got:?}"
            );
        }
    }

    /// Cost probe (not a gate): the decode-side cost of the self-check at the
    /// DEPLOYED per-segment geometry (n = 1275, pb = 8, R = 54,384,
    /// C = 54,296), built directly from the backend so no 12 GB database is
    /// needed — decode timing does not depend on the data. Run with
    /// `cargo test -p risepir-client --release --lib decode_cost_probe -- --ignored --nocapture`.
    #[test]
    #[ignore = "timing probe: ~1 GB of RAM and tens of seconds"]
    fn decode_cost_probe() {
        use ikpir_common::backend::simple::{SimpleHint, SimpleServerParams};
        use ikpir_common::PrecomputingPirBackend;
        use std::time::Instant;

        type B = SimplePirBackend;
        let params = SimpleServerParams {
            params: SimpleParams::new(1275, 8, SimpleParams::DEFAULT_SIGMA, [7u8; 16]),
            n_rows: 54_384 * 617,
            row_width: 88,
            k: 617,
            reshape_rows: 54_384,
            reshape_row_width: 54_296,
        };
        let width = params.reshape_row_width as usize;
        let mut rng = Xorshift64(0xDEC0_DE00);
        let data: Vec<u32> = (0..1275 * width).map(|_| rng.next() as u32).collect();
        let t = Instant::now();
        let mut state = B::client_setup(&params, &SimpleHint { data });
        eprintln!("client_setup (expand A)      {:>9.2?}", t.elapsed());
        let resp = SimpleResponse {
            a: (0..width).map(|_| rng.next() as u32).collect(),
        };

        // Today's finish: one decode, matvec inside.
        B::client_query(&mut state, 12_345);
        let t = Instant::now();
        let _ = B::client_decode(&state, &resp);
        let full = t.elapsed();
        eprintln!("decode, no precompute        {full:>9.2?}   (today's finish)");

        // Precompute path: c = sᵀH once, then each decode is O(C).
        B::client_precompute_queries(&mut state, 1);
        let t = Instant::now();
        B::client_precompute_decodes(&mut state);
        eprintln!("precompute c (in build_query){:>9.2?}", t.elapsed());
        B::client_query(&mut state, 12_345);
        B::client_precompute_decodes(&mut state);
        let t = Instant::now();
        let _ = B::client_decode(&state, &resp);
        eprintln!("decode, c precomputed        {:>9.2?}", t.elapsed());

        // The self-check as `finish` runs it: one decode plus two shifted ones.
        let off = margin_offset(8);
        let t = Instant::now();
        let base = B::client_decode(&state, &resp);
        for o in [off, off.wrapping_neg()] {
            let _ = B::client_decode(&state, &B::offset_response(&resp, o)) == base;
        }
        eprintln!(
            "3 decodes, c precomputed     {:>9.2?}   (finish with ADR-0064)",
            t.elapsed()
        );
        eprintln!(
            "3 decodes, no precompute     {:>9.2?}   (3 x today's)",
            full * 3
        );
    }

    /// Largest `|e| / Δ` over the queried slice of an honest response — the
    /// rounding residual's worst cell — recovered through the public decode
    /// only: the largest symmetric shift `t` that leaves every cell
    /// unchanged is `Δ/2 − max|e|`.
    fn max_residual_ratio<B: BackendTestSetup>(
        client: &RisePirClient<B>,
        j: usize,
        resp: &B::Response,
    ) -> f64 {
        let state = &client.states[j];
        let base = B::client_decode(state, resp);
        let delta = 1u64 << (32 - client.params.plaintext_bits);
        let survives = |t: u64| {
            let t = t as u32;
            [t, t.wrapping_neg()]
                .into_iter()
                .all(|o| B::client_decode(state, &B::offset_response(resp, o)) == base)
        };
        let (mut lo, mut hi) = (0u64, delta / 2);
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if survives(mid) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        0.5 - lo as f64 / delta as f64
    }

    /// Margin probe (not a gate): how much of the `Δ/4` window honest noise
    /// uses, at this crate's test geometry (real backend) and at the
    /// deployed parameters (Monte Carlo of `e = Σ_R e_R · D[R, col]` — the
    /// actual noise term — since a real 12 GB database is out of reach).
    /// `cargo test -p risepir-client --release --lib noise_margin_probe -- --ignored --nocapture`.
    #[test]
    #[ignore = "measurement probe: tens of seconds in release"]
    fn noise_margin_probe() {
        // (a) Real backend at the test geometry.
        let (srv, mut client) = margin_fixture::<SimplePirBackend>(0, 120);
        let pb = client.params.plaintext_bits;
        let (mut worst, mut sum, mut n) = (0f64, 0f64, 0usize);
        for i in 0..400u64 {
            let key = addr(if i % 2 == 0 { i } else { 5_000_000 + i });
            let (queries, ctx) = client.build_query(&key);
            let (resp, _) = srv.answer(&queries).unwrap();
            for (j, r) in resp.iter().enumerate() {
                let ratio = max_residual_ratio(&client, j, r);
                worst = worst.max(ratio);
                sum += ratio;
                n += 1;
            }
            drop(ctx);
        }
        eprintln!(
            "test geometry (pb={pb}, n_rows/seg={}, lwe=512): max|e|/Δ over {n} slices: \
             worst {worst:.4}, mean-of-slice-max {:.4}  (window is 0.25)",
            NUM_BUCKETS / ARITY,
            sum / n as f64
        );

        // (b) Monte Carlo of the noise term at R = 54,384, pb = 8, an 88-cell
        // slice. σ = 6.4 is the deployed point; σ = 17.4 is the TIGHTEST
        // point `simple_max_plaintext_bits` can pick (Δ/2 = 8.1 · σ_worst,
        // the bottom of its [8.1, 32) range), to show the window holds there.
        const R: usize = 54_384;
        const SLICE: usize = 88;
        const TRIALS: usize = 400;
        let p = 256u32;
        let delta = f64::from(1u32 << 24);
        let mut rng = Xorshift64(0xD1CE_0060_5EED);
        let unit = |r: &mut Xorshift64| ((r.next() >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
        for (label, sigma) in [("deployed σ=6.4", 6.4f64), ("tightest σ=17.4", 17.4)] {
            let (mut max_e, mut sq, mut cells, mut outside) = (0f64, 0f64, 0f64, 0usize);
            for _ in 0..TRIALS {
                let e: Vec<i64> = (0..R)
                    .map(|_| {
                        let (u1, u2) = (unit(&mut rng), unit(&mut rng));
                        ((-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos() * sigma)
                            .round() as i64
                    })
                    .collect();
                for _ in 0..SLICE {
                    let v: i64 = e
                        .iter()
                        .map(|&x| x * i64::from((rng.next() % u64::from(p)) as u32))
                        .sum();
                    let v = (v as f64).abs();
                    max_e = max_e.max(v);
                    sq += v * v;
                    cells += 1.0;
                    outside += usize::from(v >= delta / 4.0);
                }
            }
            let sigma_typ = (sq / cells).sqrt();
            let sigma_worst = sigma * (R as f64).sqrt() * f64::from(p - 1);
            eprintln!(
                "{label} (pb=8, R={R}): {cells} cells, sigma_eff(uniform D) = {sigma_typ:.0}, \
                 sigma_eff(worst D) = {sigma_worst:.0}, max|e|/Δ = {:.4}, cells outside Δ/4: \
                 {outside}; Δ/4 = {:.1} sigma_typ = {:.1} sigma_worst",
                max_e / delta,
                delta / 4.0 / sigma_typ,
                delta / 4.0 / sigma_worst
            );
        }
    }

    // ── 7. send_sync ─────────────────────────────────────────────────────

    #[test]
    fn send_sync() {
        assert_send::<Mutex<RisePirClient<SimplePirBackend>>>();
    }

    // ── 8. false_positive_rate_is_negligible ─────────────────────────────

    /// ADR-0009's core empirical claim, at a deliberately adversarial
    /// geometry: even when the store's OWN fingerprint is weakened to just
    /// `WEAK_FP_BITS = 8` (valid for arity 2 / bucket_size 4, whose own
    /// minimum is 4 bits, per `Segmented2aryCuckooKVStore`'s docs) — far
    /// below the deployment default of 32, specifically so that fp-only
    /// collisions on nonexistent keys are *common*, not a rare event this
    /// test could vacuously fail to observe — requiring the value's
    /// 32-bit `key_tag` to ALSO match still drives the combined
    /// false-positive rate down to the `WEAK_FP_BITS + KEY_TAG_BITS` =
    /// 40-bit-effective level (2⁻⁶⁰ at the deployment default of
    /// `fp=32/key_tag=32`): zero false `Found` / `DecodeFailed` results
    /// across 100,000 negative queries.
    ///
    /// # Why this operates below `RisePirClient`, directly on the store
    ///
    /// The false-positive-resistance claim is about the fp + `key_tag`
    /// *scan* itself (`ValueCodec`/`CuckooParams::candidate_buckets`), not
    /// about anything PIR/LWE-specific — so this queries
    /// `CuckooKVStore::as_cells()` directly (unpacking each negative
    /// query's candidate slots exactly as `RisePirClient::finish` would,
    /// minus the PIR round trip) rather than driving 100,000 real queries
    /// through a `RisePirServer`/`RisePirClient` pair, which would be far
    /// too slow for a unit test. [`never_existed_is_not_found`] already
    /// covers a small end-to-end slice for full-pipeline fidelity.
    ///
    /// # The non-vacuity control
    ///
    /// A test that always trivially passes (e.g. because collisions never
    /// actually happen at this sample size) would prove nothing. So this
    /// also counts how many candidate slots matched on the *weak 8-bit fp
    /// alone* (ignoring `key_tag` entirely — i.e. what a fp-only cuckoo
    /// filter would have accepted) and asserts that count is `> 0`:
    /// confirmation that real fp collisions occurred among the 100,000
    /// negative queries, and that `key_tag` is doing genuine work to
    /// reject every one of them, not merely that none happened to arise.
    #[test]
    fn false_positive_rate_is_negligible() {
        const WEAK_FP_BITS: u32 = 8;
        const NUM_QUERIES: u64 = 100_000;
        // Comfortably disjoint from the inserted id range (below).
        const QUERY_ID_BASE: u64 = 50_000_000;

        let codec = ValueCodec {
            key_tag_bits: KEY_TAG_BITS,
            balance_bits: BALANCE_BITS,
            checksum_bits: CHECKSUM_BITS,
        };
        let value_bits = codec.value_bits();
        let segment_rows = NUM_BUCKETS / ARITY;
        let plaintext_bits = simple_max_plaintext_bits(
            ARITY,
            segment_rows,
            BUCKET_SIZE,
            WEAK_FP_BITS,
            value_bits,
            SimpleParams::DEFAULT_SIGMA,
        );
        let mut store: Segmented2aryCuckooKVStore = Segmented2aryCuckooKVStore::new(
            NUM_BUCKETS,
            BUCKET_SIZE,
            WEAK_FP_BITS,
            value_bits,
            plaintext_bits,
        )
        .unwrap();

        // ~60% load: a genuinely full store (so candidate buckets are
        // densely occupied, maximising the chance of an fp collision)
        // without courting `TableFull` flakiness from the weak 8-bit fp
        // increasing cuckoo-kick pressure.
        let total_slots = u64::from(NUM_BUCKETS) * u64::from(BUCKET_SIZE);
        let num_keys = total_slots * 6 / 10;
        for i in 0..num_keys {
            let a = addr(i);
            let balance: Balance = 1_000_000_000_000_000_000u128 + u128::from(i);
            let v = codec.encode(&a, balance).unwrap();
            store.insert(a, &v).unwrap();
        }

        let params = store.params();
        let cells = store.as_cells();
        let bucket_size = params.bucket_size as usize;

        let mut found_count: u64 = 0;
        let mut decode_failed_count: u64 = 0;
        let mut fp_only_collisions: u64 = 0;

        for q in 0..NUM_QUERIES {
            let key = addr(QUERY_ID_BASE + q);
            let (fp, indices) = params.candidate_buckets(&key);
            let key_tag = codec.key_tag(&key);

            // `indices` is a fixed `[u32; 4]`; only the first `arity`
            // entries are meaningful, so the bound is load-bearing.
            #[allow(clippy::needless_range_loop)]
            for j in 0..params.arity() {
                let bucket = indices[j];
                for s in 0..bucket_size {
                    let slot = &cells[params.slot_cell_range(bucket, s as u32)];
                    let (decoded_fp, value_bytes) = unpack_slot_cells(&params, slot);
                    if decoded_fp != fp {
                        continue;
                    }
                    // A fp-only cuckoo filter would have accepted this
                    // slot as a match — the non-vacuity control.
                    fp_only_collisions += 1;
                    if codec.extract_key_tag(&value_bytes) != key_tag {
                        continue; // key_tag rejects it — correctly NotFound.
                    }
                    match codec.decode(&key, &value_bytes) {
                        Lookup::Found(_) => found_count += 1,
                        Lookup::DecodeFailed => decode_failed_count += 1,
                        Lookup::NotFound => {}
                    }
                }
            }
        }

        assert_eq!(
            found_count, 0,
            "a nonexistent address must never resolve Found — the 64-bit-effective (here \
             40-bit, WEAK_FP_BITS + KEY_TAG_BITS) fingerprint must have rejected every \
             fp-colliding slot via key_tag"
        );
        assert_eq!(
            decode_failed_count, 0,
            "a nonexistent address must never resolve DecodeFailed either — decode is only \
             reached once key_tag already agrees, and there is no LWE noise in this scan-level \
             test to corrupt a checksum"
        );
        assert!(
            fp_only_collisions > 0,
            "non-vacuity control failed: with fingerprint_bits={WEAK_FP_BITS}, {NUM_QUERIES} \
             negative queries across arity={}*bucket_size={bucket_size} candidate slots must \
             have produced at least one raw fp-only collision, or this test isn't exercising \
             the key_tag-vs-fp-only distinction it claims to",
            params.arity()
        );
    }
}
