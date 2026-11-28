//! [`ClientError`] — errors returned by [`crate::RisePirClient`].

use std::fmt;

/// Errors returned by [`crate::RisePirClient`] methods.
///
/// Every variant exists so a caller-side or pipeline problem fails as a
/// clean `Err` rather than ever silently returning a wrong balance — the
/// invariant `docs/plan.md` puts above everything else. [`crate::RisePirClient::finish`]
/// itself distinguishes "found", "not found", and "decode failed" via
/// [`crate::Lookup`]; `ClientError` is reserved for calls that cannot even
/// attempt an honest answer (malformed input, an out-of-sync delta, or an
/// internal consistency check firing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// [`crate::RisePirClient::ingest_delta`] was given a delta that does
    /// not strictly extend the client's current pending-delta head
    /// forward. Covers a stale or duplicate delta (`d.block <=` the
    /// current head) — the only shape of "does not extend the chain
    /// forward" this type can detect, since a
    /// [`risepir_proto::BlockDelta`] carries no "from" block. An honest
    /// caller may therefore jump the head forward by any amount (a
    /// single block, or a pre-coalesced many-block span fetched via a
    /// future `sync`-style call) but must never go backwards or repeat a
    /// block already folded in.
    NonContiguousDelta {
        /// The pending delta's current head block.
        current_head: u64,
        /// The block number the rejected delta carried.
        found: u64,
    },
    /// A delta's segment count did not match this deployment's arity.
    SegmentCountMismatch {
        /// Expected segment count (the deployment's arity).
        expected: usize,
        /// Segment count the delta actually carried.
        found: usize,
    },
    /// A per-cell running sum in the pending delta overflowed `i64`. Not
    /// reachable with real PIR cell deltas (bounded by the plaintext
    /// modulus, `< 2^31`), but checked rather than assumed — mirrors
    /// [`risepir_proto::CoalesceError::Overflow`].
    DeltaOverflow,
    /// A delta carried a row at or past the segment's row count. Honest
    /// deltas never do; rejected before anything is applied (ADR-0062,
    /// "Delta and transport bounds").
    DeltaRow {
        /// Segment the offending row was in.
        segment: usize,
        /// The offending row.
        row: u32,
        /// Rows per segment (the exclusive bound).
        segment_size: u32,
    },
    /// A delta carried a cell offset at or past the row width. Applying it
    /// would have landed in a neighbouring bucket's column (a wrong answer,
    /// not a crash). Rejected before anything is applied.
    DeltaOffset {
        /// Segment the offending cell was in.
        segment: usize,
        /// Row the offending cell was in.
        row: u32,
        /// The offending offset.
        offset: u16,
        /// Cells per row (the exclusive bound).
        row_width: u32,
    },
    /// The pending delta would hold more distinct cells than the client
    /// agrees to (`risepir_proto::MAX_PENDING_DELTA_CELLS`), or a single delta
    /// listed more than that. Not recoverable by retrying: the host must
    /// re-bootstrap from a fresh `/setup`, as for a stalled sync.
    DeltaCells {
        /// The cell cap that was exceeded.
        limit: usize,
    },
    /// [`crate::RisePirClient::collect_garbage`] was asked to garbage
    /// collect up to a block other than exactly the pending delta's
    /// current head. Partial garbage collection is not supported by this
    /// type's flat rolling-sum representation of `ΔD` — see that
    /// method's docs for why.
    GcTargetMismatch {
        /// The pending delta's current head — the only block
        /// `collect_garbage` can currently target.
        pending_head: u64,
        /// The block number actually requested.
        requested: u64,
    },
    /// [`crate::RisePirClient::finish`] was given a response bundle whose
    /// per-segment length does not match this deployment's arity (or,
    /// defensively, a [`crate::QueryCtx`] whose internal lengths don't).
    MalformedResponse {
        /// Expected segment count (the deployment's arity).
        expected: usize,
        /// Segment count actually supplied.
        found: usize,
    },
    /// [`crate::RisePirClient::finish`] was called with `at_block`
    /// different from the pending delta's current head — the response
    /// was computed at a block the client's own `ΔD` does not (yet, or
    /// any longer) exactly cover, so the rewind cannot be performed
    /// bit-exactly. Never guessed; see `docs/plan.md` §3.6 ("client
    /// behind / server stalled → label the block; report stalled; never
    /// guess").
    ResponseBlockMismatch {
        /// The pending delta's current head.
        pending_head: u64,
        /// The block the response claimed to be answered at.
        response_block: u64,
    },
    /// [`crate::RisePirClient::finish`] was given a `key` whose
    /// candidate-bucket rows don't match the [`crate::QueryCtx`] it was
    /// paired with. Always a caller bug — pairing the `key` and `ctx`
    /// from the same [`crate::RisePirClient::build_query`] call never
    /// triggers this; catches accidentally swapped `(key, ctx)` pairs
    /// before they can apply a delta correction to the wrong row.
    KeyContextMismatch,
    /// After applying the pending delta to a decoded bucket cell (step 4
    /// of the rewind), the corrected value fell outside
    /// `[0, 2^plaintext_bits)`. This is the free integrity check
    /// `docs/verification.md` licenses from the telescoping bound on
    /// coalesced deltas; firing indicates a pipeline bug (a corrupted or
    /// mis-attributed delta, a geometry mismatch), never legitimate
    /// data. This crate fails loudly here rather than ever returning a
    /// number derived from an out-of-range cell.
    CellOutOfRange {
        /// Segment index the offending cell was in.
        segment: usize,
        /// Row (within the segment) the offending cell was in.
        row: u32,
        /// Cell offset within the row.
        offset: u16,
    },
    /// The noise-margin self-check failed for a segment: the response, once
    /// rewound, does not decode to the same cells when shifted by `±Δ/4`
    /// (ADR-0064). An honest response carries only small LWE noise, so it
    /// decodes identically at all three offsets; a corrupted or tampered
    /// response, or one decoded against a wrong hint, leaves a rounding
    /// residual that is uniform over `(-Δ/2, Δ/2]` and fails with
    /// probability 1/2 per cell. Raised *instead of* letting that read fall
    /// through the fingerprint scan as `NotFound` (`0x0` in complete mode).
    /// A `Δ`-aligned shift is not detectable this way — see ADR-0064.
    NoiseMarginExceeded {
        /// Segment whose decode failed the check.
        segment: usize,
    },
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonContiguousDelta { current_head, found } => write!(
                f,
                "non-contiguous delta: pending head is {current_head}, delta claims block {found}"
            ),
            Self::SegmentCountMismatch { expected, found } => {
                write!(f, "segment count mismatch: expected {expected}, found {found}")
            }
            Self::DeltaOverflow => write!(f, "pending delta accumulator overflowed i64"),
            Self::DeltaRow { segment, row, segment_size } => write!(
                f,
                "delta row {row} in segment {segment} is outside the segment's {segment_size} rows"
            ),
            Self::DeltaOffset { segment, row, offset, row_width } => write!(
                f,
                "delta offset {offset} at segment {segment} row {row} is outside the {row_width}-cell row"
            ),
            Self::DeltaCells { limit } => write!(
                f,
                "pending delta would exceed {limit} cells; re-bootstrap from a fresh setup"
            ),
            Self::GcTargetMismatch { pending_head, requested } => write!(
                f,
                "collect_garbage target mismatch: pending delta head is {pending_head}, requested {requested}"
            ),
            Self::MalformedResponse { expected, found } => {
                write!(f, "malformed response: expected {expected} segments, found {found}")
            }
            Self::ResponseBlockMismatch { pending_head, response_block } => write!(
                f,
                "response answered at block {response_block} but pending delta covers up to {pending_head}"
            ),
            Self::KeyContextMismatch => {
                write!(f, "key does not match the query context it was paired with")
            }
            Self::CellOutOfRange { segment, row, offset } => write!(
                f,
                "corrected cell out of range at segment {segment} row {row} offset {offset}"
            ),
            Self::NoiseMarginExceeded { segment } => write!(
                f,
                "response failed the noise-margin self-check at segment {segment} (corrupted, \
                 tampered, or decoded against a mismatched hint); refusing to answer"
            ),
        }
    }
}

impl std::error::Error for ClientError {}
