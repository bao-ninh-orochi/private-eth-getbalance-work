//! [`ResponseRewind`] — the per-backend response arithmetic: the index
//! mapping for the rewind's step 2 (`resp -= qᵀ·ΔD`) and the uniform offset
//! the noise-margin self-check (ADR-0064) decodes at.
//!
//! # Purpose
//!
//! Copied verbatim from the upstream crate's own
//! `ikpir-client/tests/response_rewind.rs` (`rewind_frodo` /
//! `rewind_simple`) — not re-derived. This trait, not upstream, is where
//! the mapping lives: the *policy* this design needs (raw bucket cells
//! before the fingerprint scan, an arbitrary coalesced delta) belongs to
//! this deployment, per `docs/plan.md` §3.2 / ADR-0001.
//!
//! # The mapping
//!
//! - **Frodo** (no reshape): `resp.a[off] -= q.b[row] * d`.
//! - **Simple** (reshape): `big_r = row / k`; `big_c = (row % k) *
//!   row_width + off`; `resp.a[big_c] -= q.b[big_r] * d`, where `k` /
//!   `row_width` are the segment's `SimpleServerParams` reshape
//!   parameters (read off `SimpleClientState::params`, a public field —
//!   no separate parameter needs to be threaded through).
//! - `d as u32` truncating an `i64` to its low 32 bits **is** the correct
//!   reduction mod 2³² — do not "fix" it (matches upstream's own `as u32`
//!   cast on a two's-complement `i64`).

use std::collections::BTreeMap;

use ikpir_common::backend::frodo::{FrodoClientState, FrodoPirBackend, FrodoQuery, FrodoResponse};
use ikpir_common::backend::simple::{
    SimpleClientState, SimplePirBackend, SimpleQuery, SimpleResponse,
};
use ikpir_common::IndexPirBackend;

/// A delta cell `(row, offset)` that does not fit the segment's geometry, so
/// applying it would index outside the query or response (or, for an `offset`
/// past `row_width`, land in a *neighbouring* bucket's column — a wrong answer
/// rather than a crash). Honest deltas never produce it; a hostile or
/// corrupted one must be a clean error, never a panic (a wasm trap kills the
/// page) and never a silent mis-rewind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RewindOutOfRange {
    /// The offending delta row (within the segment).
    pub row: u32,
    /// The offending cell offset within the row.
    pub offset: u16,
}

/// Per-backend response-rewind index mapping (step 2 of `docs/plan.md`
/// §3.3): `resp -= qᵀ·Δ`, where `Δ` is one PIR segment's accumulated
/// `(row, cell_offset) → delta` map.
///
/// Implemented in this crate for both shipped backends — see the module
/// docs for why the mapping lives here and not upstream.
///
/// It also carries [`Self::offset_response`], the one other thing that needs
/// the concrete response type: the generic `Self::Response` cannot be
/// shifted, and the noise-margin self-check (ADR-0064) must decode shifted
/// copies using only each backend's public `client_decode`.
pub trait ResponseRewind: IndexPirBackend {
    /// Subtract `qᵀ·Δ` (mod 2³²) from `resp` in place, for one segment.
    ///
    /// `state` is that segment's [`ClientState`](IndexPirBackend::ClientState) —
    /// threaded through (rather than a bare `ServerParams`) purely so
    /// backends that need reshape parameters (SimplePIR) can read them
    /// off the state's own public `params` field; Frodo's impl ignores
    /// it.
    ///
    /// # Errors
    ///
    /// [`RewindOutOfRange`] if any `(row, offset)` in `deltas` falls outside
    /// the segment's geometry. Every index is bounds-checked; `resp` may be
    /// partially rewound on `Err` and must then be discarded.
    fn rewind_response(
        state: &Self::ClientState,
        query: &Self::Query,
        resp: &mut Self::Response,
        deltas: &BTreeMap<(u32, u16), i64>,
    ) -> Result<(), RewindOutOfRange>;

    /// `resp` with `offset` added (mod 2³²) to **every** word.
    ///
    /// Decoding computes `round(word − c)` per cell, so adding `t` moves each
    /// cell's rounding residual `e` to `e + t`; the rounded cell is unchanged
    /// iff `e + t` still lies in `[−Δ/2, Δ/2)`. The noise-margin self-check
    /// uses this at `±Δ/4` (ADR-0064). The offset is applied to the whole
    /// response, not only the queried slice, which is harmless: decoding
    /// reads only that slice.
    fn offset_response(resp: &Self::Response, offset: u32) -> Self::Response;
}

impl ResponseRewind for FrodoPirBackend {
    fn rewind_response(
        _state: &FrodoClientState,
        query: &FrodoQuery,
        resp: &mut FrodoResponse,
        deltas: &BTreeMap<(u32, u16), i64>,
    ) -> Result<(), RewindOutOfRange> {
        for (&(row, off), &d) in deltas {
            let bad = RewindOutOfRange { row, offset: off };
            let q = *query.b.get(row as usize).ok_or(bad)?;
            // `as u32` keeps the low 32 bits — exactly reduction mod 2³²
            // for a two's-complement i64, negatives included.
            let cell = resp.a.get_mut(off as usize).ok_or(bad)?;
            *cell = cell.wrapping_sub(q.wrapping_mul(d as u32));
        }
        Ok(())
    }

    fn offset_response(resp: &FrodoResponse, offset: u32) -> FrodoResponse {
        FrodoResponse {
            a: resp.a.iter().map(|w| w.wrapping_add(offset)).collect(),
        }
    }
}

impl ResponseRewind for SimplePirBackend {
    fn rewind_response(
        state: &SimpleClientState,
        query: &SimpleQuery,
        resp: &mut SimpleResponse,
        deltas: &BTreeMap<(u32, u16), i64>,
    ) -> Result<(), RewindOutOfRange> {
        let k = state.params.k;
        let row_width = state.params.row_width;
        for (&(row, off), &d) in deltas {
            let bad = RewindOutOfRange { row, offset: off };
            // An `off` at or past `row_width` would land in the next
            // `row % k` group's columns: a silent wrong answer, not a crash.
            if u32::from(off) >= row_width {
                return Err(bad);
            }
            let big_r = row.checked_div(k).ok_or(bad)? as usize;
            let big_c = row
                .checked_rem(k)
                .and_then(|g| g.checked_mul(row_width))
                .and_then(|base| base.checked_add(u32::from(off)))
                .ok_or(bad)? as usize;
            let q = *query.b.get(big_r).ok_or(bad)?;
            let cell = resp.a.get_mut(big_c).ok_or(bad)?;
            *cell = cell.wrapping_sub(q.wrapping_mul(d as u32));
        }
        Ok(())
    }
    fn offset_response(resp: &SimpleResponse, offset: u32) -> SimpleResponse {
        SimpleResponse {
            a: resp.a.iter().map(|w| w.wrapping_add(offset)).collect(),
        }
    }
}
