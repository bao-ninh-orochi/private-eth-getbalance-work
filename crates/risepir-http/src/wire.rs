//! SimplePIR-concrete binary wire codec for the HTTP transport
//! (`docs/plan.md` §3.4, ADR-0006).
//!
//! # Purpose
//!
//! `risepir_proto::codec` already lays a wire format over the
//! backend-agnostic `BlockDelta`/`Vec<u32>` payloads (`ikpir_common::wire`
//! ships no serialization *by design* — deployments layer their own). This
//! module is the analogous layer for the three bundles this HTTP transport
//! adds on top: the server's full `SetupBundle<SimplePirBackend>`, a
//! per-segment `SimpleQuery` bundle, and a per-segment `SimpleResponse`
//! bundle (plus the epoch it was answered at).
//!
//! # Untrusted-input discipline
//!
//! `POST /answer`'s body is attacker-controlled, multi-hundred-KB-scale
//! input. Every length or count read from the wire in this module is
//! validated against the number of bytes actually remaining in the input
//! *before* it is used to size a `Vec` allocation — mirroring
//! `risepir_proto::codec`'s own discipline (see that module's docs) and,
//! for the dynamic-length `Vec<u32>` payloads, reusing its
//! [`risepir_proto::codec::read_u32s`] primitive directly rather than
//! re-deriving the same bound-checking logic here.
//!
//! Malformed, truncated, or adversarial input always produces a clean
//! [`WireError`], never a panic and never an attempted large allocation.
//!
//! # One step further than an upper bound: exact per-segment lengths
//!
//! [`decode_query_bundle`] and [`decode_response_bundle`] don't just cap
//! each segment's `Vec<u32>` length at *some* ceiling — they require it to
//! match the deployment's geometry **exactly**. This is not a style choice:
//! `ikpir_common::backend::simple::SimplePirBackend::server_answer`
//! (reached from `RisePirServer::answer`, which this crate's `/answer`
//! handler feeds a decoded query bundle straight into) slices
//! `query.b[..full]` and indexes `query.b[full]` unconditionally — the only
//! guard is a `debug_assert_eq!(query.b.len(), params.reshape_rows)`,
//! compiled out in release builds. A query segment shorter than
//! `reshape_rows` would therefore make the *server* panic on an
//! out-of-bounds index, not return a clean error — exactly the failure
//! mode this whole module exists to prevent. The same reasoning applies to
//! a response segment's length against `reshape_row_width` (consumed by
//! `client_decode`) and a setup bundle's per-segment hint length against
//! `lwe_dim * reshape_row_width` (consumed by the matvec kernel that reads
//! a hint). So every one of those three checks compares with `==`, not
//! `<=`, after bounding the read with `read_u32s`'s own upper bound.

use ikpir_common::backend::simple::{
    SimpleHint, SimpleParams, SimpleQuery, SimpleResponse, SimpleServerParams,
};
use ikpir_common::SimplePirBackend;
use risepir_proto::codec::{self, CodecError};
use risepir_proto::{Backend, GeomError, Geometry, ValueCodec};
use risepir_server::SetupBundle;
use segmented_cuckoo::{CuckooParams, SchemeKind};

const SETUP_MAGIC: [u8; 4] = *b"RPS1";
const QUERY_MAGIC: [u8; 4] = *b"RPQ1";
const RESPONSE_MAGIC: [u8; 4] = *b"RPR1";

/// Response header carrying the number of quarantined keys (ADR-0056) on
/// `/answer`, `/head`, `/setup` and `/sync`. Lives here, not in `node`, so the
/// native client and the browser client's host share the exact name.
pub const HEADER_QUARANTINE: &str = "x-risepir-quarantine";

/// Errors from every `decode_*` function in this module.
///
/// Every variant exists so a malformed, truncated, or adversarial byte
/// stream produces a clean `Err` — never a panic, an OOM, or (worst of
/// all) a value that decodes "successfully" into something a downstream
/// PIR call cannot safely index (see the module docs' "exact per-segment
/// lengths" section).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Input was shorter than the 4-byte magic, or the magic bytes present
    /// did not match the expected message type.
    BadMagic,
    /// Input ended before a fixed-size field could be fully read.
    UnexpectedEof,
    /// The scheme byte was not `2`, `3`, or `4` (the only arities
    /// [`segmented_cuckoo::SchemeKind`] has).
    BadScheme(u8),
    /// A declared segment count did not match the expected arity.
    ArityMismatch {
        /// Arity the caller expected.
        expected: usize,
        /// Segment count the message actually declared.
        found: usize,
    },
    /// A segment's `Vec<u32>` payload (a query, response, or hint) decoded
    /// to a length shorter than this deployment's geometry requires. See
    /// the module docs' "exact per-segment lengths" section for why this
    /// is checked at all, rather than merely bounding from above.
    SegmentLengthMismatch {
        /// Which segment (0-indexed).
        segment: usize,
        /// Exact length required.
        expected: u64,
        /// Length actually decoded.
        found: usize,
    },
    /// A setup bundle segment's `lwe_dim` / `plaintext_bits` / `sigma`
    /// would make [`ikpir_common::backend::simple::SimpleParams::new`]
    /// panic (it asserts `lwe_dim > 0`, `plaintext_bits` in `1..=31`, and
    /// `sigma` finite and positive). Checked here first so a decoder fed
    /// attacker-controlled bytes always returns `Err` instead of hitting
    /// that assertion.
    InvalidSimpleParams {
        /// Which segment (0-indexed).
        segment: usize,
    },
    /// A structurally valid setup bundle that a client's [`ClientPolicy`]
    /// refuses — only ever returned by [`decode_setup_checked`] (never by
    /// the structural [`decode_setup`]). Not a malformed message: the
    /// server is asking this client to run with parameters weaker than it
    /// will accept, or with a geometry that does not match the one derived
    /// from the bundle's own shape (ADR-0062).
    PolicyViolation(PolicyViolation),
    /// Bytes remained in the input after a complete, well-formed message
    /// was parsed. Treated as corruption rather than silently ignored.
    TrailingBytes,
    /// A wrapped error from [`risepir_proto::codec`], surfaced while
    /// decoding one of this module's embedded `Vec<u32>` payloads (a
    /// query, response, or hint).
    Codec(CodecError),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadMagic => write!(f, "bad magic: not a recognised RisePIR HTTP wire message"),
            Self::UnexpectedEof => write!(f, "unexpected end of input"),
            Self::BadScheme(b) => write!(f, "bad scheme byte: {b} (expected 2, 3, or 4)"),
            Self::ArityMismatch { expected, found } => {
                write!(
                    f,
                    "arity mismatch: expected {expected} segments, found {found}"
                )
            }
            Self::SegmentLengthMismatch {
                segment,
                expected,
                found,
            } => write!(
                f,
                "segment {segment}: expected exactly {expected} u32 cells, found {found}"
            ),
            Self::InvalidSimpleParams { segment } => write!(
                f,
                "segment {segment}: lwe_dim/plaintext_bits/sigma out of range for SimplePIR"
            ),
            Self::PolicyViolation(v) => write!(f, "setup refused by the client policy: {v}"),
            Self::TrailingBytes => write!(f, "trailing bytes after a complete message"),
            Self::Codec(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for WireError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            _ => None,
        }
    }
}

impl From<CodecError> for WireError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

impl WireError {
    /// This variant's name, and *only* its name — never a formatted
    /// message. This module's `Display` impl above routinely embeds
    /// attacker-influenced values (a declared segment length, a scheme
    /// byte); a variant name is a closed set fixed by this enum's own
    /// definition, which is what makes it safe to expose as a Prometheus
    /// label value (`risepir_request_errors_total{class=…}`, `crate::node`'s
    /// `/metrics`, ADR-0039) regardless of what bytes produced the error.
    /// An exhaustive match (no wildcard arm), so a future new variant
    /// cannot be added without this being updated too.
    pub fn metric_class(&self) -> &'static str {
        match self {
            Self::BadMagic => "BadMagic",
            Self::UnexpectedEof => "UnexpectedEof",
            Self::BadScheme(_) => "BadScheme",
            Self::ArityMismatch { .. } => "ArityMismatch",
            Self::SegmentLengthMismatch { .. } => "SegmentLengthMismatch",
            Self::InvalidSimpleParams { .. } => "InvalidSimpleParams",
            Self::PolicyViolation(_) => "PolicyViolation",
            Self::TrailingBytes => "TrailingBytes",
            Self::Codec(_) => "Codec",
        }
    }
}

// ─── fixed-size field readers ────────────────────────────────────────────
//
// Every read here is bounds-checked via `slice::get`, which returns `None`
// (turned into `Err`) rather than panicking on an out-of-range index — the
// same "check before touch" discipline `risepir_proto::codec` uses. Because
// each reads a small, fixed number of bytes, none of these can themselves
// be steered into a large allocation; the only dynamically-sized reads in
// this module go through `risepir_proto::codec::read_u32s`, which carries
// its own remaining-bytes bound.

fn expect_magic(bytes: &[u8], magic: &[u8; 4]) -> Result<usize, WireError> {
    if bytes.len() < 4 || bytes[0..4] != *magic {
        return Err(WireError::BadMagic);
    }
    Ok(4)
}

fn read_u8(bytes: &[u8], pos: &mut usize) -> Result<u8, WireError> {
    let b = *bytes.get(*pos).ok_or(WireError::UnexpectedEof)?;
    *pos += 1;
    Ok(b)
}

fn read_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, WireError> {
    let end = pos.checked_add(4).ok_or(WireError::UnexpectedEof)?;
    let chunk: [u8; 4] = bytes
        .get(*pos..end)
        .ok_or(WireError::UnexpectedEof)?
        .try_into()
        .expect("slice of length 4");
    *pos = end;
    Ok(u32::from_le_bytes(chunk))
}

fn read_u64(bytes: &[u8], pos: &mut usize) -> Result<u64, WireError> {
    let end = pos.checked_add(8).ok_or(WireError::UnexpectedEof)?;
    let chunk: [u8; 8] = bytes
        .get(*pos..end)
        .ok_or(WireError::UnexpectedEof)?
        .try_into()
        .expect("slice of length 8");
    *pos = end;
    Ok(u64::from_le_bytes(chunk))
}

fn read_f64(bytes: &[u8], pos: &mut usize) -> Result<f64, WireError> {
    let end = pos.checked_add(8).ok_or(WireError::UnexpectedEof)?;
    let chunk: [u8; 8] = bytes
        .get(*pos..end)
        .ok_or(WireError::UnexpectedEof)?
        .try_into()
        .expect("slice of length 8");
    *pos = end;
    Ok(f64::from_le_bytes(chunk))
}

fn read_seed(bytes: &[u8], pos: &mut usize) -> Result<[u8; 16], WireError> {
    let end = pos.checked_add(16).ok_or(WireError::UnexpectedEof)?;
    let chunk: [u8; 16] = bytes
        .get(*pos..end)
        .ok_or(WireError::UnexpectedEof)?
        .try_into()
        .expect("slice of length 16");
    *pos = end;
    Ok(chunk)
}

/// `u32 * u32` widened to `u64` (always exact — the product of two `u32`s
/// never overflows `u64`) and then saturated down to `usize`, for use as a
/// [`codec::read_u32s`] ceiling. Saturating rather than erroring is sound
/// here: `read_u32s` *also* bounds every read by the bytes actually
/// remaining in the input, so a saturated (i.e. effectively unbounded)
/// `max_len` never itself allows an oversized allocation — it only widens
/// the ceiling to "however many bytes are actually present", which is
/// already the correct bound.
fn mul_u32_saturating_usize(a: u32, b: u32) -> usize {
    usize::try_from(u64::from(a) * u64::from(b)).unwrap_or(usize::MAX)
}

// ─── Lineage epoch ───────────────────────────────────────────────────────

/// Sixteen lowercase-hex characters identifying the *hint lineage* these
/// [`SimpleServerParams`] belong to (ADR-0033): the first 8 bytes of
/// `keccak256` over every segment's LWE seed and reshape dimensions, in
/// segment order.
///
/// # Why this is a lineage identity
///
/// `SimplePirBackend::server_setup` samples a fresh random 16-byte seed
/// per segment on every bootstrap (there is no way to inject one —
/// `docs/verification.md`), and the seeds are persisted in the state file
/// and survive both restarts and `RisePirServer::full_rebuild`. So two
/// server processes share all their seeds exactly when they descend from
/// the same bootstrap — which is also exactly when their SCF cell layouts
/// agree (the layout is nondeterministic per bootstrap: `segmented_cuckoo`
/// picks slots and eviction victims via `rand::rng()`) and their deltas
/// are therefore interchangeable. The reshape dimensions are folded in so
/// that any future change that re-derives geometry without re-seeding
/// still changes the epoch.
///
/// # Who calls this
///
/// Both sides, from the same bytes: the server once at
/// `NodeState::new` (from the params it will serve in `GET /setup`), and
/// every client from the params it decoded out of that same bundle. The
/// two can only agree, or the client's copy of the bundle is not the one
/// this server serves — which is precisely what `/sync` and `/answer` use
/// the epoch to detect (ADR-0033).
pub fn lineage_epoch(params: &[SimpleServerParams]) -> String {
    let mut material = Vec::with_capacity(params.len() * (16 + 4 * 4));
    for sp in params {
        material.extend_from_slice(&sp.params.seed);
        material.extend_from_slice(&sp.n_rows.to_le_bytes());
        material.extend_from_slice(&sp.row_width.to_le_bytes());
        material.extend_from_slice(&sp.reshape_rows.to_le_bytes());
        material.extend_from_slice(&sp.reshape_row_width.to_le_bytes());
    }
    let digest = risepir_proto::keccak256_bytes(&material);
    let mut out = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write;
        write!(out, "{byte:02x}").expect("writing hex to a String cannot fail");
    }
    out
}

// ─── Client policy (ADR-0062) ────────────────────────────────────────────

/// What a client is willing to run with, checked against a server-supplied
/// setup bundle by [`decode_setup_checked`] (ADR-0062).
///
/// The bundle carries the only two privacy knobs — the LWE dimension `n` and
/// the error width `sigma` — plus every dimension the client later sizes an
/// allocation or an index from. All of it is chosen by the server, which the
/// threat model does not trust for privacy or resource-safety, so a client
/// must not accept it on faith: a bundle with a near-zero `sigma` or a tiny
/// `n` lets the server solve for the client's secret and read which account
/// was queried while every balance still decodes correctly, and a bundle with
/// an absurd `reshape_rows` makes the client allocate terabytes.
///
/// The security bounds are a **floor**, not a pin: an honest operator who
/// raises `n` or `sigma` keeps working, a downgrade needs a client release
/// and an ADR. The constants are literals here and deliberately *not*
/// `SimpleParams::DEFAULT_*`: a pinned-dependency bump that lowers the
/// default must not silently lower the floor (see the
/// `policy_floor_does_not_exceed_ikpir_defaults` test, which flags drift in
/// the safe direction). There is no flag, feature or environment variable
/// that weakens a policy — a check with an escape hatch is the thing an
/// attacker or a sloppy deploy flips.
///
/// `q = 2^32` is not a field: it is baked into the pinned primitive's `u32`
/// wrapping arithmetic and is not carried on the wire. If the primitive ever
/// makes `q` variable, the wire must carry it and this floor must cover it.
#[derive(Clone, Copy, Debug)]
pub struct ClientPolicy {
    /// Smallest LWE dimension accepted.
    pub min_lwe_dim: u32,
    /// Largest LWE dimension accepted (cost-DoS ceiling).
    pub max_lwe_dim: u32,
    /// Smallest error width `sigma` accepted.
    pub min_sigma: f64,
    /// Largest error width accepted. Also what keeps the pinned plaintext-
    /// bits selector total: at `sigma <= 64` `pb = 1` satisfies its noise
    /// bound for every accepted geometry.
    pub max_sigma: f64,
    /// Smallest fingerprint width accepted (ADR-0042: at 32 bits the
    /// `key_tag` is the entire false-positive margin; never go below).
    pub min_fingerprint_bits: u32,
    /// Largest bucket size accepted.
    pub max_bucket_size: u32,
    /// Largest total bucket count accepted.
    pub max_num_buckets: u32,
    /// Largest `sum over segments (hint + A)` in bytes the client agrees to
    /// hold resident.
    pub max_footprint_bytes: u64,
    /// The value encoding this deployment uses. A protocol constant, not
    /// something a server gets to choose: the bundle's `value_bits` must
    /// equal this codec's.
    pub value_codec: ValueCodec,
}

impl ClientPolicy {
    /// `SimpleParams::DEFAULT_LWE_DIM` as deployed. A literal on purpose.
    pub const MIN_LWE_DIM: u32 = 1275;
    /// See [`Self::max_lwe_dim`].
    pub const MAX_LWE_DIM: u32 = 4096;
    /// `SimpleParams::DEFAULT_SIGMA` as deployed. A literal on purpose.
    pub const MIN_SIGMA: f64 = 6.4;
    /// See [`Self::max_sigma`].
    pub const MAX_SIGMA: f64 = 64.0;
    /// See [`Self::min_fingerprint_bits`].
    pub const MIN_FINGERPRINT_BITS: u32 = 32;
    /// Deployed bucket size is 4.
    pub const MAX_BUCKET_SIZE: u32 = 16;
    /// `2^28`; the deployment uses `2^26`.
    pub const MAX_NUM_BUCKETS: u32 = 1 << 28;
    /// `2^31` bytes (2 GiB) of `sum over segments (hint + A)`.
    ///
    /// Derivation (ADR-0062): the deployed complete-mainnet bundle is two
    /// segments of `n = 1275`, `R = 54,384`, `C = 54,296`, i.e. `(1275 * C +
    /// R * 1275) * 4 = 554.3 MB` of hint plus `A` per segment, 1.11 GB in
    /// total. The ceiling is `2^31` B = 2.15 GB, about 3.9x one deployed
    /// segment and 1.9x the deployed total (the hint grows like `sqrt(N)`,
    /// so that admits about 3.7x the accounts). The binding constraint is the
    /// browser: wasm32 addresses 4 GiB and the page's init peak is about
    /// `ESTIMATED_PEAK_MULTIPLE = 3` x the hint (`web/pir.js`); near the ceiling
    /// the reshape is near-square, so the hint is about half the footprint
    /// and the peak about 3 GiB, which leaves about 1 GiB for the rest of the
    /// page.
    pub const MAX_FOOTPRINT_BYTES: u64 = 1 << 31;

    /// The deployed policy: the single definition every client uses.
    pub const fn deployed() -> Self {
        Self {
            min_lwe_dim: Self::MIN_LWE_DIM,
            max_lwe_dim: Self::MAX_LWE_DIM,
            min_sigma: Self::MIN_SIGMA,
            max_sigma: Self::MAX_SIGMA,
            min_fingerprint_bits: Self::MIN_FINGERPRINT_BITS,
            max_bucket_size: Self::MAX_BUCKET_SIZE,
            max_num_buckets: Self::MAX_NUM_BUCKETS,
            max_footprint_bytes: Self::MAX_FOOTPRINT_BYTES,
            value_codec: ValueCodec {
                key_tag_bits: 32,
                balance_bits: 96,
                checksum_bits: 16,
            },
        }
    }

    /// The most bytes a `GET /setup` body can legitimately have under this
    /// policy: the hints are at most the whole footprint, plus the
    /// fixed-size header (33 bytes + 52 per segment) and the hint length
    /// prefixes — under 1 KiB; 4 KiB of slack. Lets a transport cut a
    /// hostile stream at the policy's own ceiling instead of a looser
    /// hardcoded constant.
    pub const fn max_setup_body_bytes(&self) -> u64 {
        self.max_footprint_bytes.saturating_add(4096)
    }
}

/// Why a [`ClientPolicy`] refused a setup bundle. A closed set, so
/// [`WireError::metric_class`] can name it without echoing server bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyViolation {
    /// `num_buckets` is zero, not a multiple of the arity, not of the
    /// arity's power-of-two shape, or above the ceiling.
    NumBuckets(u32),
    /// `bucket_size` is zero or above the ceiling.
    BucketSize(u32),
    /// `fingerprint_bits` is below the floor or above 64.
    FingerprintBits(u32),
    /// `value_bits` differs from this client's value codec.
    ValueBits {
        /// What the bundle declared.
        found: u32,
        /// What the client's codec has.
        expected: u32,
    },
    /// `plaintext_bits` is outside `1..=derived maximum`, or the segment
    /// copy differs from the `CuckooParams` copy.
    PlaintextBits {
        /// What the bundle declared (for a copy mismatch, the segment's).
        found: u32,
        /// The derived maximum at the bundle's own `sigma` (0 when the
        /// failure is a copy mismatch).
        max: u32,
    },
    /// A segment's `lwe_dim`, `sigma` or `plaintext_bits` differs from
    /// segment 0's. Every segment is checked, not just the first.
    SegmentNotUniform {
        /// Which segment (0-indexed).
        segment: usize,
    },
    /// A segment's `n_rows`, `row_width` or reshape `(k, R, C)` differs from
    /// the geometry derived from the bundle's `CuckooParams`.
    SegmentGeometry {
        /// Which segment (0-indexed).
        segment: usize,
    },
    /// The LWE dimension is outside `min..=max`: below the floor the server
    /// could recover the client's secret; above the ceiling it is a cost
    /// attack.
    LweDim {
        /// What the bundle declared.
        found: u32,
        /// The policy floor.
        min: u32,
        /// The policy ceiling.
        max: u32,
    },
    /// The error width is outside `min..=max` (or not finite). The `f64`s
    /// are carried as bits so this type stays `Eq`.
    Sigma {
        /// `f64::to_bits` of what the bundle declared.
        found_bits: u64,
        /// `f64::to_bits` of the policy floor.
        min_bits: u64,
        /// `f64::to_bits` of the policy ceiling.
        max_bits: u64,
    },
    /// The geometry the bundle describes cannot be derived (a derived size
    /// overflows, or the shape is malformed in a way not covered above).
    Geometry,
    /// `sum over segments (hint + A)` exceeds the policy ceiling.
    ResourceCeiling {
        /// The footprint the bundle would cost, in bytes.
        footprint: u128,
        /// The policy ceiling, in bytes.
        max: u64,
    },
}

impl std::fmt::Display for PolicyViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NumBuckets(n) => write!(f, "num_buckets {n} is not an acceptable bucket count"),
            Self::BucketSize(b) => write!(f, "bucket_size {b} is out of range"),
            Self::FingerprintBits(b) => write!(f, "fingerprint_bits {b} is out of range"),
            Self::ValueBits { found, expected } => {
                write!(f, "value_bits {found} differs from this client's {expected}")
            }
            Self::PlaintextBits { found, max } => write!(
                f,
                "plaintext_bits {found} is not acceptable (derived maximum {max})"
            ),
            Self::SegmentNotUniform { segment } => write!(
                f,
                "segment {segment}: lwe_dim/sigma/plaintext_bits differ from segment 0"
            ),
            Self::SegmentGeometry { segment } => write!(
                f,
                "segment {segment}: dimensions differ from the geometry derived from the cuckoo parameters"
            ),
            Self::LweDim { found, min, max } => write!(
                f,
                "LWE dimension {found} is outside the accepted range {min}..={max}: a weaker \
                 dimension would let the server learn which account is queried"
            ),
            Self::Sigma {
                found_bits,
                min_bits,
                max_bits,
            } => write!(
                f,
                "sigma {} is outside the accepted range {}..={}: a smaller error width would \
                 let the server learn which account is queried",
                f64::from_bits(*found_bits),
                f64::from_bits(*min_bits),
                f64::from_bits(*max_bits)
            ),
            Self::Geometry => write!(f, "the advertised geometry cannot be derived"),
            Self::ResourceCeiling { footprint, max } => write!(
                f,
                "the bundle needs {footprint} bytes of hint and public matrix, above the {max}-byte ceiling"
            ),
        }
    }
}

impl From<GeomError> for PolicyViolation {
    fn from(_: GeomError) -> Self {
        Self::Geometry
    }
}

/// Checks a decoded set of per-segment parameters against `policy`, **before**
/// anything is sized from them. Pure arithmetic on the already-read numbers —
/// no allocation proportional to them, no panic on any input — so it is safe
/// to run on a hostile bundle, and [`decode_setup_checked`] runs it before
/// reading a single hint word.
///
/// The checks, in order (ADR-0062):
///
/// 1. the cuckoo shape: bucket count and bucket size within range and of the
///    shape the stores construct;
/// 2. field widths: fingerprint floor, `value_bits` equal to the client
///    codec's, `plaintext_bits` in `1..=31`;
/// 3. every segment agrees with segment 0 on `lwe_dim`, `sigma` (bitwise) and
///    `plaintext_bits`, and `plaintext_bits` equals the `CuckooParams` copy;
/// 4. the LWE floor and ceilings (privacy);
/// 5. `plaintext_bits` no larger than the pinned noise analysis allows at the
///    bundle's own `sigma` (a larger one decodes wrongly, as silent zeros);
/// 6. every segment's `n_rows`, `row_width` and `(k, R, C)` equal the
///    geometry derived from the cuckoo parameters — geometry is derived, never
///    taken from the server;
/// 7. the total hint-plus-`A` footprint under the resource ceiling.
///
/// The hint length (`lwe_dim * C`, exact) stays with the hint reader.
///
/// # Errors
///
/// The first [`PolicyViolation`] found.
pub fn validate_setup(
    params: &CuckooParams,
    backend: &[SimpleServerParams],
    policy: &ClientPolicy,
) -> Result<(), PolicyViolation> {
    let arity = params.arity();
    let arity_u32 = arity as u32; // 2..=4 by `SchemeKind`

    // 1. Cuckoo shape. Mirrors `Geometry::for_num_buckets` and the store
    // constructors: a power of two for arity 2/4, `3 * 2^t` for arity 3.
    let nb = params.num_buckets;
    let shape_ok = nb != 0
        && nb <= policy.max_num_buckets
        && nb.is_multiple_of(arity_u32)
        && if arity == 3 {
            (nb / 3).is_power_of_two()
        } else {
            nb.is_power_of_two()
        };
    if !shape_ok {
        return Err(PolicyViolation::NumBuckets(nb));
    }
    if params.bucket_size == 0 || params.bucket_size > policy.max_bucket_size {
        return Err(PolicyViolation::BucketSize(params.bucket_size));
    }

    // 2. Field widths.
    if params.fingerprint_bits < policy.min_fingerprint_bits || params.fingerprint_bits > 64 {
        return Err(PolicyViolation::FingerprintBits(params.fingerprint_bits));
    }
    let expected_value_bits = policy.value_codec.value_bits();
    if params.value_bits != expected_value_bits {
        return Err(PolicyViolation::ValueBits {
            found: params.value_bits,
            expected: expected_value_bits,
        });
    }
    if !(1..=31).contains(&params.plaintext_bits) {
        return Err(PolicyViolation::PlaintextBits {
            found: params.plaintext_bits,
            max: 0,
        });
    }

    // 3. Segment uniformity (every segment, bitwise on sigma).
    let Some(first) = backend.first() else {
        return Err(PolicyViolation::Geometry);
    };
    if backend.len() != arity {
        return Err(PolicyViolation::Geometry);
    }
    for (segment, sp) in backend.iter().enumerate() {
        if sp.params.lwe_dim != first.params.lwe_dim
            || sp.params.sigma.to_bits() != first.params.sigma.to_bits()
            || sp.params.plaintext_bits != first.params.plaintext_bits
        {
            return Err(PolicyViolation::SegmentNotUniform { segment });
        }
        if sp.params.plaintext_bits != params.plaintext_bits {
            return Err(PolicyViolation::PlaintextBits {
                found: sp.params.plaintext_bits,
                max: 0,
            });
        }
    }

    // 4. LWE floor and ceilings. `!(x >= min && x <= max)` rejects NaN too.
    let lwe_dim = first.params.lwe_dim;
    if !(policy.min_lwe_dim..=policy.max_lwe_dim).contains(&lwe_dim) {
        return Err(PolicyViolation::LweDim {
            found: lwe_dim,
            min: policy.min_lwe_dim,
            max: policy.max_lwe_dim,
        });
    }
    let sigma = first.params.sigma;
    if !(sigma >= policy.min_sigma && sigma <= policy.max_sigma) {
        return Err(PolicyViolation::Sigma {
            found_bits: sigma.to_bits(),
            min_bits: policy.min_sigma.to_bits(),
            max_bits: policy.max_sigma.to_bits(),
        });
    }

    // 5. `plaintext_bits` against the noise analysis at the bundle's own
    // sigma. Every input is range-checked above, so the selector cannot
    // panic (see `Geometry::try_simple_max_plaintext_bits`).
    let max_pb = Geometry::try_simple_max_plaintext_bits(
        nb,
        arity_u32,
        params.bucket_size,
        params.fingerprint_bits,
        params.value_bits,
        sigma,
    )?;
    if params.plaintext_bits > max_pb {
        return Err(PolicyViolation::PlaintextBits {
            found: params.plaintext_bits,
            max: max_pb,
        });
    }

    // 6. Geometry is derived from the cuckoo parameters, never taken from
    // the server: recompute and compare.
    let geometry = Geometry {
        arity: arity_u32,
        num_buckets: nb,
        bucket_size: params.bucket_size,
        fingerprint_bits: params.fingerprint_bits,
        value_bits: params.value_bits,
        plaintext_bits: params.plaintext_bits,
    };
    let sizes = geometry.try_sizes(Backend::Simple, 0)?;
    let mut footprint: u128 = 0;
    for (segment, sp) in backend.iter().enumerate() {
        if sp.n_rows != sizes.segment_rows
            || sp.row_width != sizes.row_width
            || sp.k != sizes.k
            || sp.reshape_rows != sizes.reshape_rows
            || sp.reshape_row_width != sizes.reshape_row_width
        {
            return Err(PolicyViolation::SegmentGeometry { segment });
        }
        // 7. hint = lwe_dim * C words; A = R * lwe_dim words.
        let words = u128::from(sp.params.lwe_dim)
            * (u128::from(sp.reshape_row_width) + u128::from(sp.reshape_rows));
        footprint += words * 4;
    }
    if footprint > u128::from(policy.max_footprint_bytes) {
        return Err(PolicyViolation::ResourceCeiling {
            footprint,
            max: policy.max_footprint_bytes,
        });
    }
    Ok(())
}

// ─── SetupBundle ─────────────────────────────────────────────────────────

/// Encodes a full [`SetupBundle<SimplePirBackend>`] — everything a fresh
/// client needs from [`GET /setup`](crate::node): the SCF geometry, the
/// current block, and per segment a [`SimpleServerParams`] plus its
/// [`SimpleHint`]. The public matrix `A` is *not* included — a client
/// re-expands it from `SimpleParams::seed` in `client_setup`
/// (`ikpir_common::backend::simple`'s own module docs), so there is
/// nothing to carry beyond the seed already inside `SimpleServerParams`.
///
/// # Layout
///
/// `magic("RPS1") ‖ scheme:u8(=arity) ‖ num_buckets:u32 ‖ bucket_size:u32 ‖
/// fingerprint_bits:u32 ‖ value_bits:u32 ‖ plaintext_bits:u32 ‖ block:u64 ‖`
/// then, per segment (`arity` of them): `lwe_dim:u32 ‖ plaintext_bits:u32 ‖
/// sigma:f64(8 LE bytes) ‖ seed:[u8;16] ‖ n_rows:u32 ‖ row_width:u32 ‖ k:u32
/// ‖ reshape_rows:u32 ‖ reshape_row_width:u32`, then, per segment again: the
/// hint as a [`codec::encode_u32s`]-framed `Vec<u32>`.
pub fn encode_setup(bundle: &SetupBundle<SimplePirBackend>) -> Vec<u8> {
    let arity = bundle.params.arity();
    debug_assert_eq!(
        bundle.backend_params.len(),
        arity,
        "encode_setup: backend_params.len() != params.arity()"
    );
    debug_assert_eq!(
        bundle.hints.len(),
        arity,
        "encode_setup: hints.len() != params.arity()"
    );
    assert!(
        arity <= u8::MAX as usize,
        "encode_setup: arity {arity} does not fit the u8 scheme byte"
    );

    // Pre-size by measuring the bundle (see `setup_encoded_len`'s
    // docs) instead of growing `out` by repeated `extend_from_slice`: at
    // the deployed complete-mainnet scale a single segment's hint is
    // ~277 MB, and `Vec`'s doubling growth would otherwise copy hundreds
    // of MB per reallocation while transiently holding both the old and
    // new buffers alive at once (ADR-0028, motivated by the `/setup`
    // response cache this crate now keeps — this sizing fix pays off on
    // every cache regeneration, not just once).
    let capacity = setup_encoded_len(bundle);
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(&SETUP_MAGIC);
    out.push(arity as u8);
    out.extend_from_slice(&bundle.params.num_buckets.to_le_bytes());
    out.extend_from_slice(&bundle.params.bucket_size.to_le_bytes());
    out.extend_from_slice(&bundle.params.fingerprint_bits.to_le_bytes());
    out.extend_from_slice(&bundle.params.value_bits.to_le_bytes());
    out.extend_from_slice(&bundle.params.plaintext_bits.to_le_bytes());
    out.extend_from_slice(&bundle.block.to_le_bytes());

    for sp in &bundle.backend_params {
        out.extend_from_slice(&sp.params.lwe_dim.to_le_bytes());
        out.extend_from_slice(&sp.params.plaintext_bits.to_le_bytes());
        out.extend_from_slice(&sp.params.sigma.to_le_bytes());
        out.extend_from_slice(&sp.params.seed);
        out.extend_from_slice(&sp.n_rows.to_le_bytes());
        out.extend_from_slice(&sp.row_width.to_le_bytes());
        out.extend_from_slice(&sp.k.to_le_bytes());
        out.extend_from_slice(&sp.reshape_rows.to_le_bytes());
        out.extend_from_slice(&sp.reshape_row_width.to_le_bytes());
    }
    for hint in &bundle.hints {
        out.extend_from_slice(&codec::encode_u32s(&hint.data));
    }
    debug_assert_eq!(
        out.len(),
        capacity,
        "encode_setup: final length drifted from setup_encoded_len's up-front computation — \
         the two walk the same fields and must stay in step"
    );
    out
}

/// Exact byte length [`encode_setup`] will produce for `bundle`, derived
/// field by field from the bundle itself and never from a hardcoded
/// constant. This is what lets [`encode_setup`] `Vec::with_capacity` the
/// exact final size instead of paying doubling-growth reallocation (see
/// that function's docs).
///
/// The per-segment hint contribution is measured from `hint.data.len()`
/// rather than derived from `lwe_dim * reshape_row_width`. Those two agree
/// for every bundle a server actually produces — it is the same invariant
/// [`decode_setup`] enforces on the way in — but deriving the *encoder's*
/// buffer size from the geometry would quietly make `encode_setup` a
/// validity check on its input, and it is not one: this crate's own
/// decoder tests legitimately encode hand-built bundles whose hints do not
/// match their geometry, precisely so the decoder can be seen to reject
/// them. Measuring what will actually be written keeps the reservation
/// exact for every input, and leaves rejecting a malformed bundle where it
/// belongs — in [`decode_setup`].
fn setup_encoded_len(bundle: &SetupBundle<SimplePirBackend>) -> usize {
    // magic(4) + scheme:u8(1) + num_buckets/bucket_size/fingerprint_bits/
    // value_bits/plaintext_bits: 5 × u32 (20) + block:u64(8) = 33.
    let mut total: u64 = 33;
    // Per segment: lwe_dim:u32(4) + plaintext_bits:u32(4) + sigma:f64(8) +
    // seed:[u8;16](16) + n_rows:u32(4) + row_width:u32(4) + k:u32(4) +
    // reshape_rows:u32(4) + reshape_row_width:u32(4) = 52, all fixed-width.
    total += 52 * bundle.backend_params.len() as u64;
    for hint in &bundle.hints {
        let hint_len = hint.data.len() as u64;
        total += uvarint_len(hint_len) as u64 + hint_len * 4;
    }
    usize::try_from(total).expect("setup_encoded_len: encoded length overflows usize")
}

/// Byte length of [`codec::encode_u32s`]'s LEB128 element-count prefix for
/// `value` elements. Mirrors `risepir_proto::codec`'s own private
/// `uvarint_len` — not exported from that crate, and this module already
/// keeps its own fixed-size field readers (`read_u32`/`read_u64`/… above)
/// separate from that module's internals for the same reason, so
/// reimplementing this five-line function locally keeps the change
/// contained to this crate instead of widening a sibling crate's public
/// surface for one caller.
fn uvarint_len(mut value: u64) -> usize {
    let mut n = 1;
    while value >= 0x80 {
        value >>= 7;
        n += 1;
    }
    n
}

/// Inverse of [`encode_setup`].
///
/// # Errors
///
/// [`WireError::BadMagic`] / [`WireError::UnexpectedEof`] /
/// [`WireError::BadScheme`] / [`WireError::TrailingBytes`] as documented on
/// [`WireError`]. [`WireError::InvalidSimpleParams`] if a segment's
/// `lwe_dim` / `plaintext_bits` / `sigma` would panic inside
/// [`SimpleParams::new`] (checked *before* that constructor is called — see
/// the module docs). [`WireError::SegmentLengthMismatch`] if a segment's
/// decoded hint length is not exactly `lwe_dim * reshape_row_width` (see
/// the module docs' "exact per-segment lengths" section).
///
/// Never panics, regardless of input content: every count is validated
/// against the remaining input length (and, for the `Vec<u32>` payloads,
/// against the deployment geometry) before it is used to size an
/// allocation.
pub fn decode_setup(bytes: &[u8]) -> Result<SetupBundle<SimplePirBackend>, WireError> {
    decode_setup_impl(bytes, None)
}

/// [`decode_setup`], plus [`validate_setup`] against `policy` — the decoder
/// every **client** of a server-supplied bundle must use (ADR-0062).
///
/// The policy runs after the per-segment parameter loop and **before** any
/// hint word is read or allocated, so a hostile bundle is refused with a
/// ~300-byte read and no allocation proportional to anything it declared.
/// [`decode_setup`] stays the structural decoder for server-side tests, the
/// state-file loader and fuzzing, which have no policy to apply.
///
/// # Errors
///
/// Everything [`decode_setup`] returns, plus [`WireError::PolicyViolation`].
pub fn decode_setup_checked(
    bytes: &[u8],
    policy: &ClientPolicy,
) -> Result<SetupBundle<SimplePirBackend>, WireError> {
    decode_setup_impl(bytes, Some(policy))
}

fn decode_setup_impl(
    bytes: &[u8],
    policy: Option<&ClientPolicy>,
) -> Result<SetupBundle<SimplePirBackend>, WireError> {
    let mut pos = expect_magic(bytes, &SETUP_MAGIC)?;

    let scheme_byte = read_u8(bytes, &mut pos)?;
    let (scheme_kind, arity) = match scheme_byte {
        2 => (SchemeKind::Segmented2ary, 2usize),
        3 => (SchemeKind::Segmented3ary, 3usize),
        4 => (SchemeKind::Segmented4ary, 4usize),
        other => return Err(WireError::BadScheme(other)),
    };

    let num_buckets = read_u32(bytes, &mut pos)?;
    let bucket_size = read_u32(bytes, &mut pos)?;
    let fingerprint_bits = read_u32(bytes, &mut pos)?;
    let value_bits = read_u32(bytes, &mut pos)?;
    let plaintext_bits = read_u32(bytes, &mut pos)?;
    let params = CuckooParams {
        scheme_kind,
        num_buckets,
        bucket_size,
        fingerprint_bits,
        value_bits,
        plaintext_bits,
    };

    let block = read_u64(bytes, &mut pos)?;

    let mut backend_params: Vec<SimpleServerParams> = Vec::with_capacity(arity);
    for segment in 0..arity {
        let lwe_dim = read_u32(bytes, &mut pos)?;
        let seg_plaintext_bits = read_u32(bytes, &mut pos)?;
        let sigma = read_f64(bytes, &mut pos)?;
        let seed = read_seed(bytes, &mut pos)?;
        let n_rows = read_u32(bytes, &mut pos)?;
        let row_width = read_u32(bytes, &mut pos)?;
        let k = read_u32(bytes, &mut pos)?;
        let reshape_rows = read_u32(bytes, &mut pos)?;
        let reshape_row_width = read_u32(bytes, &mut pos)?;

        // `SimpleParams::new` (below) `assert!`s exactly these three
        // preconditions and panics if they fail — unacceptable for a
        // decoder fed attacker-controlled bytes, so they are checked here
        // first and turned into a clean `Err` (see `WireError::InvalidSimpleParams`).
        if lwe_dim == 0
            || !(1..=31).contains(&seg_plaintext_bits)
            || !(sigma > 0.0 && sigma.is_finite())
        {
            return Err(WireError::InvalidSimpleParams { segment });
        }

        backend_params.push(SimpleServerParams {
            params: SimpleParams::new(lwe_dim, seg_plaintext_bits, sigma, seed),
            n_rows,
            row_width,
            k,
            reshape_rows,
            reshape_row_width,
        });
    }

    if let Some(policy) = policy {
        validate_setup(&params, &backend_params, policy).map_err(WireError::PolicyViolation)?;
    }

    let mut hints: Vec<SimpleHint> = Vec::with_capacity(arity);
    for (segment, sp) in backend_params.iter().enumerate() {
        // `SimpleHint::data` is `lwe_dim x reshape_row_width` row-major
        // (that type's own docs) — an *exact* length, not merely an upper
        // bound: a mis-sized hint later drives an out-of-bounds slice
        // inside the shared matvec kernel, whose only guard is a
        // `debug_assert!` compiled out in release (see the module docs).
        let expected_len: u64 = u64::from(sp.params.lwe_dim) * u64::from(sp.reshape_row_width);
        let max_len = mul_u32_saturating_usize(sp.params.lwe_dim, sp.reshape_row_width);
        let data = codec::read_u32s(bytes, &mut pos, max_len)?;
        if data.len() as u64 != expected_len {
            return Err(WireError::SegmentLengthMismatch {
                segment,
                expected: expected_len,
                found: data.len(),
            });
        }
        hints.push(SimpleHint { data });
    }

    if pos != bytes.len() {
        return Err(WireError::TrailingBytes);
    }

    Ok(SetupBundle {
        params,
        backend_params,
        hints,
        block,
    })
}

// ─── query bundle ────────────────────────────────────────────────────────

/// Encodes a per-segment [`SimpleQuery`] bundle — the `POST /answer` body.
///
/// # Layout
///
/// `magic("RPQ1") ‖ arity:u8` then, per segment: `b` as a
/// [`codec::encode_u32s`]-framed `Vec<u32>`.
///
/// # Panics
///
/// If `queries.len() > 255` (the wire arity byte is `u8`-width; real
/// deployments use arity 2, 3, or 4, so this indicates a caller bug, not
/// adversarial input — this function runs on locally-constructed data,
/// never directly on untrusted bytes, mirroring
/// `risepir_proto::codec::encode_block_delta`'s identical precedent).
pub fn encode_query_bundle(queries: &[SimpleQuery]) -> Vec<u8> {
    assert!(
        queries.len() <= u8::MAX as usize,
        "encode_query_bundle: {} segments does not fit the u8 arity byte",
        queries.len()
    );
    let mut out = Vec::new();
    out.extend_from_slice(&QUERY_MAGIC);
    out.push(queries.len() as u8);
    for q in queries {
        out.extend_from_slice(&codec::encode_u32s(&q.b));
    }
    out
}

/// Inverse of [`encode_query_bundle`] — what the server decodes from
/// `POST /answer`'s body.
///
/// `params.arity()` is the expected segment count. `expected_len_per_seg`
/// is the *exact* required length of each segment's `b` vector — i.e. that
/// segment's `reshape_rows` (`SimpleServerParams::reshape_rows`), one per
/// segment, in segment order. `CuckooParams` alone does not carry the
/// SimplePIR reshape geometry (only `SimpleServerParams` does — the
/// reshape is a backend-internal concept, not an SCF one), so the caller —
/// which holds the `SetupBundle`/`SimpleServerParams` this deployment was
/// built from — passes it in explicitly.
///
/// # Errors
///
/// [`WireError::BadMagic`] / [`WireError::UnexpectedEof`] /
/// [`WireError::TrailingBytes`] as documented on [`WireError`].
/// [`WireError::ArityMismatch`] if the wire's declared segment count does
/// not match `params.arity()`, or if `expected_len_per_seg.len()` does not
/// (a caller-contract violation, not adversarial input, but still returned
/// as `Err` rather than risking an out-of-range index below).
/// [`WireError::SegmentLengthMismatch`] if a segment's decoded `b.len()` is
/// not exactly `expected_len_per_seg[segment]` — see the module docs'
/// "exact per-segment lengths" section for why this must be exact, not
/// merely an upper bound.
///
/// Never panics, regardless of input content.
pub fn decode_query_bundle(
    bytes: &[u8],
    params: &CuckooParams,
    expected_len_per_seg: &[u32],
) -> Result<Vec<SimpleQuery>, WireError> {
    let mut pos = expect_magic(bytes, &QUERY_MAGIC)?;

    let arity_byte = read_u8(bytes, &mut pos)?;
    let arity = arity_byte as usize;
    let expected_arity = params.arity();
    if arity != expected_arity {
        return Err(WireError::ArityMismatch {
            expected: expected_arity,
            found: arity,
        });
    }
    if expected_len_per_seg.len() != expected_arity {
        return Err(WireError::ArityMismatch {
            expected: expected_arity,
            found: expected_len_per_seg.len(),
        });
    }

    let mut queries = Vec::with_capacity(arity);
    for (segment, &expected_len) in expected_len_per_seg.iter().enumerate() {
        let max_len = expected_len as usize;
        let b = codec::read_u32s(bytes, &mut pos, max_len)?;
        if b.len() != max_len {
            return Err(WireError::SegmentLengthMismatch {
                segment,
                expected: u64::from(expected_len),
                found: b.len(),
            });
        }
        queries.push(SimpleQuery { b });
    }

    if pos != bytes.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok(queries)
}

// ─── response bundle ─────────────────────────────────────────────────────

/// Encodes a per-segment [`SimpleResponse`] bundle plus the block the
/// server answered at — `docs/plan.md` §3.4: "the response names the
/// epoch". This is the `POST /answer` HTTP response body.
///
/// # Layout
///
/// `magic("RPR1") ‖ arity:u8 ‖ head:u64` then, per segment: `a` as a
/// [`codec::encode_u32s`]-framed `Vec<u32>`.
///
/// # Panics
///
/// If `responses.len() > 255` — see [`encode_query_bundle`]'s identical
/// precedent; this function runs on locally-constructed data, never
/// directly on untrusted bytes.
pub fn encode_response_bundle(responses: &[SimpleResponse], head: u64) -> Vec<u8> {
    assert!(
        responses.len() <= u8::MAX as usize,
        "encode_response_bundle: {} segments does not fit the u8 arity byte",
        responses.len()
    );
    let mut out = Vec::new();
    out.extend_from_slice(&RESPONSE_MAGIC);
    out.push(responses.len() as u8);
    out.extend_from_slice(&head.to_le_bytes());
    for r in responses {
        out.extend_from_slice(&codec::encode_u32s(&r.a));
    }
    out
}

/// The exact byte length of a `POST /answer` response whose per-segment
/// vectors have lengths `len_per_seg` (each segment's `reshape_row_width`):
/// `4 + 1 + 8` header bytes plus, per segment, the LEB128 length prefix and
/// `4 * len` payload bytes. [`decode_response_bundle`] accepts only this
/// length, so it is also the tightest body cap a transport can apply (ADR-0062).
/// Saturates rather than overflowing.
pub fn response_bundle_len(len_per_seg: &[u32]) -> usize {
    len_per_seg.iter().fold(4 + 1 + 8, |acc, &len| {
        let prefix_bits = (u32::BITS - len.leading_zeros()).max(1);
        let prefix = prefix_bits.div_ceil(7) as usize;
        acc.saturating_add(prefix)
            .saturating_add((len as usize).saturating_mul(4))
    })
}

/// The exact byte length of a `POST /answer` request body whose per-segment
/// query vectors have lengths `len_per_seg` (each segment's `reshape_rows`):
/// `4 + 1` header bytes (magic, arity) plus, per segment, the LEB128 length
/// prefix and `4 * len` payload bytes. [`decode_query_bundle`] accepts only
/// this length, so the server derives `/answer`'s body limit from it (#74)
/// instead of hardcoding a size. Saturates rather than overflowing.
pub fn query_bundle_len(len_per_seg: &[u32]) -> usize {
    len_per_seg.iter().fold(4 + 1, |acc, &len| {
        let prefix_bits = (u32::BITS - len.leading_zeros()).max(1);
        let prefix = prefix_bits.div_ceil(7) as usize;
        acc.saturating_add(prefix)
            .saturating_add((len as usize).saturating_mul(4))
    })
}

/// Inverse of [`encode_response_bundle`] — what a client decodes from
/// `POST /answer`'s response.
///
/// `expected_len_per_seg` is the *exact* required length of each segment's
/// `a` vector — i.e. that segment's `reshape_row_width`
/// (`SimpleServerParams::reshape_row_width`), one per segment, in segment
/// order (the same shape of geometry `decode_query_bundle` needs, and for
/// the same reason: not carried by `CuckooParams` alone). `arity` is the
/// expected segment count.
///
/// # Errors
///
/// [`WireError::BadMagic`] / [`WireError::UnexpectedEof`] /
/// [`WireError::TrailingBytes`] as documented on [`WireError`].
/// [`WireError::ArityMismatch`] if the wire's declared segment count does
/// not match `arity`, or if `expected_len_per_seg.len()` does not.
/// [`WireError::SegmentLengthMismatch`] if a segment's decoded `a.len()` is
/// not exactly `expected_len_per_seg[segment]` — see the module docs'
/// "exact per-segment lengths" section: `client_decode` slices its
/// argument unconditionally on this assumption.
///
/// Never panics, regardless of input content.
pub fn decode_response_bundle(
    bytes: &[u8],
    expected_len_per_seg: &[u32],
    arity: usize,
) -> Result<(Vec<SimpleResponse>, u64), WireError> {
    let mut pos = expect_magic(bytes, &RESPONSE_MAGIC)?;

    let arity_byte = read_u8(bytes, &mut pos)?;
    let found_arity = arity_byte as usize;
    if found_arity != arity {
        return Err(WireError::ArityMismatch {
            expected: arity,
            found: found_arity,
        });
    }
    if expected_len_per_seg.len() != arity {
        return Err(WireError::ArityMismatch {
            expected: arity,
            found: expected_len_per_seg.len(),
        });
    }

    let head = read_u64(bytes, &mut pos)?;

    let mut responses = Vec::with_capacity(arity);
    for (segment, &expected_len) in expected_len_per_seg.iter().enumerate() {
        let max_len = expected_len as usize;
        let a = codec::read_u32s(bytes, &mut pos, max_len)?;
        if a.len() != max_len {
            return Err(WireError::SegmentLengthMismatch {
                segment,
                expected: u64::from(expected_len),
                found: a.len(),
            });
        }
        responses.push(SimpleResponse { a });
    }

    if pos != bytes.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok((responses, head))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── dependency-free deterministic PRNG, mirroring the pattern already
    // established in `risepir_proto::codec`'s and `risepir-server`'s own
    // test modules ──────────────────────────────────────────────────────

    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn random_bytes(state: &mut u64, len: usize) -> Vec<u8> {
        (0..len).map(|_| (xorshift(state) % 256) as u8).collect()
    }

    // ── fixtures ─────────────────────────────────────────────────────────

    fn sample_cuckoo_params() -> CuckooParams {
        CuckooParams {
            scheme_kind: SchemeKind::Segmented3ary,
            num_buckets: 96,
            bucket_size: 4,
            fingerprint_bits: 32,
            value_bits: 96,
            plaintext_bits: 8,
        }
    }

    fn sample_setup_bundle() -> SetupBundle<SimplePirBackend> {
        let arity = 3usize;
        let lwe_dim = 4u32;
        let reshape_row_width = 6u32;
        let backend_params: Vec<SimpleServerParams> = (0..arity)
            .map(|i| SimpleServerParams {
                params: SimpleParams::new(lwe_dim, 8, 6.4, [i as u8; 16]),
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
        SetupBundle {
            params: sample_cuckoo_params(),
            backend_params,
            hints,
            block: 42,
        }
    }

    fn sample_queries() -> Vec<SimpleQuery> {
        vec![
            SimpleQuery {
                b: vec![1, 2, 3, 4, 5],
            },
            SimpleQuery {
                b: vec![6, 7, 8, 9, 10],
            },
            SimpleQuery {
                b: vec![11, 12, 13, 14, 15],
            },
        ]
    }

    fn sample_responses() -> Vec<SimpleResponse> {
        vec![
            SimpleResponse {
                a: vec![100, 200, 300],
            },
            SimpleResponse {
                a: vec![400, 500, 600],
            },
            SimpleResponse {
                a: vec![700, 800, 900],
            },
        ]
    }

    // ── round trips ──────────────────────────────────────────────────────

    #[test]
    fn setup_round_trip() {
        let bundle = sample_setup_bundle();
        let bytes = encode_setup(&bundle);
        let decoded = decode_setup(&bytes).unwrap();

        assert_eq!(decoded.params, bundle.params);
        assert_eq!(decoded.block, bundle.block);
        assert_eq!(decoded.backend_params.len(), bundle.backend_params.len());
        for (d, o) in decoded.backend_params.iter().zip(&bundle.backend_params) {
            assert_eq!(d.params.lwe_dim, o.params.lwe_dim);
            assert_eq!(d.params.plaintext_bits, o.params.plaintext_bits);
            assert_eq!(d.params.sigma, o.params.sigma);
            assert_eq!(d.params.seed, o.params.seed);
            assert_eq!(d.n_rows, o.n_rows);
            assert_eq!(d.row_width, o.row_width);
            assert_eq!(d.k, o.k);
            assert_eq!(d.reshape_rows, o.reshape_rows);
            assert_eq!(d.reshape_row_width, o.reshape_row_width);
        }
        assert_eq!(decoded.hints, bundle.hints);
    }

    #[test]
    fn query_bundle_round_trip() {
        let queries = sample_queries();
        let params = sample_cuckoo_params();
        let expected_len_per_seg: Vec<u32> = queries.iter().map(|q| q.b.len() as u32).collect();

        let bytes = encode_query_bundle(&queries);
        let decoded = decode_query_bundle(&bytes, &params, &expected_len_per_seg).unwrap();

        assert_eq!(decoded.len(), queries.len());
        for (d, o) in decoded.iter().zip(&queries) {
            assert_eq!(d.b, o.b);
        }
    }

    /// `response_bundle_len` is the exact encoded length, across every LEB128
    /// prefix width (the transport caps `/answer` at it).
    #[test]
    fn response_bundle_len_matches_the_encoding() {
        for len in [0usize, 1, 127, 128, 16_383, 16_384, 54_296] {
            let responses = vec![
                SimpleResponse { a: vec![7; len] },
                SimpleResponse { a: vec![9; 3] },
            ];
            let lens = [len as u32, 3];
            assert_eq!(
                response_bundle_len(&lens),
                encode_response_bundle(&responses, 1).len(),
                "len {len}"
            );
        }
        assert_eq!(
            response_bundle_len(&[u32::MAX]),
            13 + 5 + 4 * u32::MAX as usize
        );
    }

    /// `query_bundle_len` is the exact encoded length, across every LEB128
    /// prefix width (`/answer`'s body limit is derived from it, #74).
    #[test]
    fn query_bundle_len_matches_the_encoding() {
        for len in [0usize, 1, 127, 128, 16_383, 16_384, 54_296] {
            let queries = vec![
                SimpleQuery { b: vec![7; len] },
                SimpleQuery { b: vec![9; 3] },
            ];
            let lens = [len as u32, 3];
            assert_eq!(
                query_bundle_len(&lens),
                encode_query_bundle(&queries).len(),
                "len {len}"
            );
        }
    }

    #[test]
    fn response_bundle_round_trip() {
        let responses = sample_responses();
        let expected_len_per_seg: Vec<u32> = responses.iter().map(|r| r.a.len() as u32).collect();
        let head = 12_345u64;

        let bytes = encode_response_bundle(&responses, head);
        let (decoded, decoded_head) =
            decode_response_bundle(&bytes, &expected_len_per_seg, responses.len()).unwrap();

        assert_eq!(decoded_head, head);
        assert_eq!(decoded.len(), responses.len());
        for (d, o) in decoded.iter().zip(&responses) {
            assert_eq!(d.a, o.a);
        }
    }

    // ── targeted rejections ────────────────────────────────────────────

    // `SetupBundle<SimplePirBackend>` is an upstream type this crate must
    // not modify, and it derives neither `Debug` nor `PartialEq` (its own
    // `B` type parameter has no reason to require either) — so
    // `decode_setup`'s negative tests go through this helper, which
    // discards the `Ok` payload via `.map(|_| ())` before calling
    // `.unwrap_err()`, so only `WireError` (which *does* derive both) ever
    // needs to satisfy `Result::unwrap_err`'s `T: Debug` bound.
    fn expect_setup_err(bytes: &[u8]) -> WireError {
        decode_setup(bytes).map(|_| ()).unwrap_err()
    }

    #[test]
    fn decode_setup_rejects_bad_magic() {
        let mut bytes = encode_setup(&sample_setup_bundle());
        bytes[0] ^= 0xff;
        assert_eq!(expect_setup_err(&bytes), WireError::BadMagic);
    }

    #[test]
    fn decode_setup_rejects_short_input() {
        assert_eq!(expect_setup_err(&[]), WireError::BadMagic);
        assert_eq!(expect_setup_err(b"RPS1"), WireError::UnexpectedEof);
    }

    #[test]
    fn decode_setup_rejects_bad_scheme_byte() {
        let mut bytes = encode_setup(&sample_setup_bundle());
        bytes[4] = 9; // not 2, 3, or 4
        assert_eq!(expect_setup_err(&bytes), WireError::BadScheme(9));
    }

    #[test]
    fn decode_setup_rejects_trailing_bytes() {
        let mut bytes = encode_setup(&sample_setup_bundle());
        bytes.push(0);
        assert_eq!(expect_setup_err(&bytes), WireError::TrailingBytes);
    }

    #[test]
    fn decode_setup_rejects_truncated() {
        let bytes = encode_setup(&sample_setup_bundle());
        for cut in [0, 1, 4, 5, 10, bytes.len() - 1] {
            assert!(
                decode_setup(&bytes[..cut]).is_err(),
                "cut={cut} must be rejected"
            );
        }
    }

    #[test]
    fn decode_setup_rejects_invalid_simple_params() {
        // Corrupt the first segment's lwe_dim (byte offset 25, right after
        // the 4-byte magic + 1 scheme byte + 20 bytes of CuckooParams+block)
        // to 0, which `SimpleParams::new` would otherwise panic on.
        let mut bytes = encode_setup(&sample_setup_bundle());
        let lwe_dim_offset = 4 + 1 + 5 * 4 + 8; // magic + scheme + 5 u32s + block u64
        bytes[lwe_dim_offset..lwe_dim_offset + 4].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            expect_setup_err(&bytes),
            WireError::InvalidSimpleParams { segment: 0 }
        );
    }

    #[test]
    fn decode_setup_rejects_short_hint() {
        // Build a bundle by hand with a too-short hint on segment 0 (2
        // cells instead of the 4*6=24 the geometry below requires).
        let params = SimpleServerParams {
            params: SimpleParams::new(4, 8, 6.4, [0u8; 16]),
            n_rows: 10,
            row_width: 3,
            k: 2,
            reshape_rows: 5,
            reshape_row_width: 6,
        };
        let bundle = SetupBundle::<SimplePirBackend> {
            params: sample_cuckoo_params(),
            backend_params: vec![params.clone(), params.clone(), params],
            hints: vec![
                SimpleHint { data: vec![1, 2] }, // short: should be 24
                SimpleHint { data: vec![0; 24] },
                SimpleHint { data: vec![0; 24] },
            ],
            block: 0,
        };
        let bytes = encode_setup(&bundle);
        assert_eq!(
            expect_setup_err(&bytes),
            WireError::SegmentLengthMismatch {
                segment: 0,
                expected: 24,
                found: 2
            }
        );
    }

    #[test]
    fn decode_query_bundle_rejects_arity_mismatch() {
        let queries = sample_queries();
        let bytes = encode_query_bundle(&queries);
        let params = CuckooParams {
            scheme_kind: SchemeKind::Segmented4ary, // arity 4, but the wire declares 3
            ..sample_cuckoo_params()
        };
        let expected_len_per_seg = vec![5u32; 4];
        assert_eq!(
            decode_query_bundle(&bytes, &params, &expected_len_per_seg).unwrap_err(),
            WireError::ArityMismatch {
                expected: 4,
                found: 3
            }
        );
    }

    /// The load-bearing security check this module adds beyond a mere
    /// upper bound (see the module docs): a query segment shorter than the
    /// deployment's `reshape_rows` must be rejected here, not allowed
    /// through to `RisePirServer::answer`, which would index it
    /// out-of-bounds and panic.
    #[test]
    fn decode_query_bundle_rejects_too_short_segment() {
        let short_queries = vec![
            SimpleQuery { b: vec![1, 2] }, // only 2, geometry below expects 5
            SimpleQuery {
                b: vec![6, 7, 8, 9, 10],
            },
            SimpleQuery {
                b: vec![11, 12, 13, 14, 15],
            },
        ];
        let bytes = encode_query_bundle(&short_queries);
        let params = sample_cuckoo_params();
        let expected_len_per_seg = vec![5u32, 5, 5];
        assert_eq!(
            decode_query_bundle(&bytes, &params, &expected_len_per_seg).unwrap_err(),
            WireError::SegmentLengthMismatch {
                segment: 0,
                expected: 5,
                found: 2
            }
        );
    }

    #[test]
    fn decode_query_bundle_rejects_trailing_bytes() {
        let mut bytes = encode_query_bundle(&sample_queries());
        bytes.push(0xAB);
        let params = sample_cuckoo_params();
        let expected_len_per_seg = vec![5u32, 5, 5];
        assert_eq!(
            decode_query_bundle(&bytes, &params, &expected_len_per_seg).unwrap_err(),
            WireError::TrailingBytes
        );
    }

    #[test]
    fn decode_response_bundle_rejects_arity_mismatch() {
        let responses = sample_responses();
        let bytes = encode_response_bundle(&responses, 7);
        let expected_len_per_seg = vec![3u32; 4];
        assert_eq!(
            decode_response_bundle(&bytes, &expected_len_per_seg, 4).unwrap_err(),
            WireError::ArityMismatch {
                expected: 4,
                found: 3
            }
        );
    }

    /// Same load-bearing check as `decode_query_bundle_rejects_too_short_segment`,
    /// for the client-side response decode: `client_decode` slices its
    /// argument on the assumption `a.len() == reshape_row_width`.
    #[test]
    fn decode_response_bundle_rejects_too_short_segment() {
        let short_responses = vec![
            SimpleResponse { a: vec![100] }, // only 1, geometry below expects 3
            SimpleResponse {
                a: vec![400, 500, 600],
            },
            SimpleResponse {
                a: vec![700, 800, 900],
            },
        ];
        let bytes = encode_response_bundle(&short_responses, 99);
        let expected_len_per_seg = vec![3u32, 3, 3];
        assert_eq!(
            decode_response_bundle(&bytes, &expected_len_per_seg, 3).unwrap_err(),
            WireError::SegmentLengthMismatch {
                segment: 0,
                expected: 3,
                found: 1
            }
        );
    }

    #[test]
    fn decode_response_bundle_rejects_trailing_bytes() {
        let mut bytes = encode_response_bundle(&sample_responses(), 1);
        bytes.push(0xCD);
        let expected_len_per_seg = vec![3u32, 3, 3];
        assert_eq!(
            decode_response_bundle(&bytes, &expected_len_per_seg, 3).unwrap_err(),
            WireError::TrailingBytes
        );
    }

    // ── panic-safety fuzzing: random bytes, truncations, bit flips ─────
    //
    // Exactly the three-pronged approach `risepir_proto::codec`'s own
    // `fuzz_no_panic_on_random_bytes` /
    // `fuzz_no_panic_on_truncated_and_corrupted_valid_encodings` use,
    // applied to every decoder in this module.

    #[test]
    fn fuzz_decode_setup_no_panic() {
        use std::panic;
        let mut state: u64 = 0x1234_5678_9ABC_DEF1;
        for len in 0..300usize {
            let bytes = random_bytes(&mut state, len);
            let result = panic::catch_unwind(|| decode_setup(&bytes));
            assert!(result.is_ok(), "panicked on random input of length {len}");
        }

        let valid = encode_setup(&sample_setup_bundle());
        for cut in 0..=valid.len() {
            let prefix = valid[..cut].to_vec();
            let result = panic::catch_unwind(|| decode_setup(&prefix));
            assert!(result.is_ok(), "panicked truncating to length {cut}");
        }
        for byte_idx in 0..valid.len() {
            for bit in 0..8u8 {
                let mut corrupted = valid.clone();
                corrupted[byte_idx] ^= 1 << bit;
                let result = panic::catch_unwind(|| decode_setup(&corrupted));
                assert!(
                    result.is_ok(),
                    "panicked corrupting byte {byte_idx} bit {bit}"
                );
            }
        }
    }

    #[test]
    fn fuzz_decode_query_bundle_no_panic() {
        use std::panic;
        let params = sample_cuckoo_params();
        let expected_len_per_seg = vec![5u32, 5, 5];

        let mut state: u64 = 0x0BAD_F00D_CAFE_BABE;
        for len in 0..300usize {
            let bytes = random_bytes(&mut state, len);
            let result =
                panic::catch_unwind(|| decode_query_bundle(&bytes, &params, &expected_len_per_seg));
            assert!(result.is_ok(), "panicked on random input of length {len}");
        }

        let valid = encode_query_bundle(&sample_queries());
        for cut in 0..=valid.len() {
            let prefix = valid[..cut].to_vec();
            let result = panic::catch_unwind(|| {
                decode_query_bundle(&prefix, &params, &expected_len_per_seg)
            });
            assert!(result.is_ok(), "panicked truncating to length {cut}");
        }
        for byte_idx in 0..valid.len() {
            for bit in 0..8u8 {
                let mut corrupted = valid.clone();
                corrupted[byte_idx] ^= 1 << bit;
                let result = panic::catch_unwind(|| {
                    decode_query_bundle(&corrupted, &params, &expected_len_per_seg)
                });
                assert!(
                    result.is_ok(),
                    "panicked corrupting byte {byte_idx} bit {bit}"
                );
            }
        }
    }

    #[test]
    fn fuzz_decode_response_bundle_no_panic() {
        use std::panic;
        let expected_len_per_seg = vec![3u32, 3, 3];

        let mut state: u64 = 0x5EED_F00D_1234_5678;
        for len in 0..300usize {
            let bytes = random_bytes(&mut state, len);
            let result =
                panic::catch_unwind(|| decode_response_bundle(&bytes, &expected_len_per_seg, 3));
            assert!(result.is_ok(), "panicked on random input of length {len}");
        }

        let valid = encode_response_bundle(&sample_responses(), 555);
        for cut in 0..=valid.len() {
            let prefix = valid[..cut].to_vec();
            let result =
                panic::catch_unwind(|| decode_response_bundle(&prefix, &expected_len_per_seg, 3));
            assert!(result.is_ok(), "panicked truncating to length {cut}");
        }
        for byte_idx in 0..valid.len() {
            for bit in 0..8u8 {
                let mut corrupted = valid.clone();
                corrupted[byte_idx] ^= 1 << bit;
                let result = panic::catch_unwind(|| {
                    decode_response_bundle(&corrupted, &expected_len_per_seg, 3)
                });
                assert!(
                    result.is_ok(),
                    "panicked corrupting byte {byte_idx} bit {bit}"
                );
            }
        }
    }

    // ── client policy (ADR-0062) ───────────────────────────────────────
    //
    // Never call `RisePirClient::from_setup` (or anything that sizes an
    // allocation) on a hostile bundle here: before the policy existed such a
    // bundle aborted the whole test process on an unrecoverable allocation
    // failure. Every hostile case asserts on `decode_setup_checked` /
    // `validate_setup` returning `Err` instead.

    use ikpir_common::backend::simple::SimpleParams as Sp;
    use risepir_proto::try_reshape_dims;

    /// A self-consistent, policy-clean bundle (arity 2, bucket 4, fp 32,
    /// value codec 144 bits), its geometry derived exactly as a client
    /// derives it. `pb` is the maximum the noise analysis allows at `sigma`.
    /// Hints are honest when small enough to be cheap, empty otherwise
    /// (`encode_setup` does not check them, and the policy runs before the
    /// hint is read).
    fn policy_bundle(lwe_dim: u32, sigma: f64, num_buckets: u32) -> SetupBundle<SimplePirBackend> {
        let policy = ClientPolicy::deployed();
        let (arity, bucket_size, fp) = (2u32, 4u32, 32u32);
        let vb = policy.value_codec.value_bits();
        let pb =
            Geometry::try_simple_max_plaintext_bits(num_buckets, arity, bucket_size, fp, vb, sigma)
                .unwrap();
        let geometry = Geometry {
            arity,
            num_buckets,
            bucket_size,
            fingerprint_bits: fp,
            value_bits: vb,
            plaintext_bits: pb,
        };
        let sizes = geometry.try_sizes(Backend::Simple, 0).unwrap();
        let sp = SimpleServerParams {
            params: Sp::new(lwe_dim, pb, sigma, [7u8; 16]),
            n_rows: sizes.segment_rows,
            row_width: sizes.row_width,
            k: sizes.k,
            reshape_rows: sizes.reshape_rows,
            reshape_row_width: sizes.reshape_row_width,
        };
        let hint_words = u64::from(lwe_dim) * u64::from(sizes.reshape_row_width);
        let hint = || SimpleHint {
            data: if hint_words <= 4_000_000 {
                vec![0u32; hint_words as usize]
            } else {
                Vec::new()
            },
        };
        SetupBundle {
            params: CuckooParams {
                scheme_kind: SchemeKind::Segmented2ary,
                num_buckets,
                bucket_size,
                fingerprint_bits: fp,
                value_bits: vb,
                plaintext_bits: pb,
            },
            backend_params: vec![sp.clone(), sp],
            hints: vec![hint(), hint()],
            block: 1,
        }
    }

    fn checked_err(bundle: &SetupBundle<SimplePirBackend>) -> WireError {
        decode_setup_checked(&encode_setup(bundle), &ClientPolicy::deployed())
            .map(|_| ())
            .unwrap_err()
    }

    fn violation(bundle: &SetupBundle<SimplePirBackend>) -> PolicyViolation {
        match checked_err(bundle) {
            WireError::PolicyViolation(v) => v,
            other => panic!("expected a PolicyViolation, got {other:?}"),
        }
    }

    /// Replaces segment `i`'s `lwe_dim` and `sigma`, keeping its
    /// `plaintext_bits` (the constructor asserts on invalid fields, so only
    /// call with values `decode_setup` itself would accept).
    fn set_seg_params(b: &mut SetupBundle<SimplePirBackend>, i: usize, lwe_dim: u32, sigma: f64) {
        let pb = b.backend_params[i].params.plaintext_bits;
        b.backend_params[i].params = Sp::new(lwe_dim, pb, sigma, [7u8; 16]);
    }

    #[test]
    fn decode_setup_checked_accepts_deployed_params() {
        let bundle = policy_bundle(1275, 6.4, 1 << 12);
        let decoded =
            decode_setup_checked(&encode_setup(&bundle), &ClientPolicy::deployed()).unwrap();
        assert_eq!(decoded.params, bundle.params);
        assert_eq!(decoded.hints, bundle.hints);
        assert_eq!(decoded.backend_params[0].params.lwe_dim, 1275);
        assert_eq!(decoded.backend_params[0].params.sigma, 6.4);
    }

    #[test]
    fn decode_setup_checked_accepts_stronger_params() {
        let bundle = policy_bundle(1536, 8.0, 1 << 12);
        let decoded =
            decode_setup_checked(&encode_setup(&bundle), &ClientPolicy::deployed()).unwrap();
        assert_eq!(decoded.backend_params[0].params.lwe_dim, 1536);
        assert_eq!(decoded.backend_params[0].params.sigma, 8.0);
        // pb was recomputed at sigma = 8, not copied from the default.
        let at_default = policy_bundle(1275, 6.4, 1 << 12).params.plaintext_bits;
        assert!(decoded.params.plaintext_bits <= at_default);
    }

    /// The deployed complete-mainnet geometry (2^26 buckets, arity 2, bucket 4,
    /// n = 1275, sigma = 6.4) passes `validate_setup` — a validator that
    /// rejects the real deployment would break every user the moment it ships.
    /// Parameters only: the hint is 277 MB per segment and not needed to
    /// exercise the policy.
    #[test]
    fn validate_setup_accepts_deployed_mainnet_geometry() {
        let bundle = policy_bundle(1275, 6.4, 1 << 26);
        validate_setup(
            &bundle.params,
            &bundle.backend_params,
            &ClientPolicy::deployed(),
        )
        .unwrap();
        let sp = &bundle.backend_params[0];
        // The deployed plaintext width, derived rather than assumed.
        assert_eq!(bundle.params.plaintext_bits, 8);
        assert_eq!(
            (
                sp.n_rows,
                sp.row_width,
                sp.k,
                sp.reshape_rows,
                sp.reshape_row_width
            ),
            (1 << 25, 88, 617, 54_384, 54_296)
        );
    }

    /// The floor is the deployed parameter set and must never silently rise
    /// above what the pinned primitive defaults to (that would refuse the
    /// stock server) — but equally must not follow it down (it is a literal).
    /// This flags drift in the safe direction.
    #[test]
    fn policy_floor_does_not_exceed_ikpir_defaults() {
        const { assert!(ClientPolicy::MIN_LWE_DIM <= Sp::DEFAULT_LWE_DIM) };
        const { assert!(ClientPolicy::MIN_SIGMA <= Sp::DEFAULT_SIGMA) };
        // And the ceilings admit the defaults.
        const { assert!(Sp::DEFAULT_LWE_DIM <= ClientPolicy::MAX_LWE_DIM) };
        const { assert!(Sp::DEFAULT_SIGMA <= ClientPolicy::MAX_SIGMA) };
    }

    #[test]
    fn decode_setup_checked_rejects_tiny_sigma() {
        let mut b = policy_bundle(1275, 6.4, 1 << 12);
        for i in 0..2 {
            set_seg_params(&mut b, i, 1275, 1e-300);
        }
        assert!(matches!(violation(&b), PolicyViolation::Sigma { .. }));
        // The structural decoder still accepts it: only the client policy
        // stands between a hostile server and this bundle.
        assert!(decode_setup(&encode_setup(&b)).is_ok());
    }

    #[test]
    fn decode_setup_checked_rejects_low_lwe_dim() {
        for n in [1u32, 512, 1274] {
            let mut b = policy_bundle(1275, 6.4, 1 << 12);
            for i in 0..2 {
                set_seg_params(&mut b, i, n, 6.4);
            }
            assert!(
                matches!(violation(&b), PolicyViolation::LweDim { found, .. } if found == n),
                "n = {n}"
            );
        }
    }

    #[test]
    fn decode_setup_checked_rejects_sigma_above_ceiling_and_huge_sigma_without_panic() {
        // 1e300 would panic `simple_max_plaintext_bits` if it reached it.
        for sigma in [64.0 + 1e-9, 65.0, 1e300, f64::MAX] {
            let mut b = policy_bundle(1275, 6.4, 1 << 12);
            for i in 0..2 {
                set_seg_params(&mut b, i, 1275, sigma);
            }
            assert!(
                matches!(violation(&b), PolicyViolation::Sigma { .. }),
                "sigma = {sigma}"
            );
        }
    }

    #[test]
    fn decode_setup_checked_rejects_lwe_dim_above_ceiling() {
        let mut b = policy_bundle(1275, 6.4, 1 << 12);
        for i in 0..2 {
            set_seg_params(&mut b, i, 4097, 6.4);
        }
        assert!(matches!(violation(&b), PolicyViolation::LweDim { .. }));
    }

    /// Every segment is checked, not just the first: an honest segment 0 must
    /// not launder a weak segment 1.
    #[test]
    fn decode_setup_checked_rejects_mixed_segments() {
        let cases: [(u32, f64); 3] = [(1275, 1e-300), (512, 6.4), (1276, 6.4)];
        for (n, sigma) in cases {
            let mut b = policy_bundle(1275, 6.4, 1 << 12);
            set_seg_params(&mut b, 1, n, sigma);
            assert_eq!(
                violation(&b),
                PolicyViolation::SegmentNotUniform { segment: 1 },
                "segment 1 = ({n}, {sigma})"
            );
        }
        // Segment 0 weak, segment 1 honest: also refused.
        let mut b = policy_bundle(1275, 6.4, 1 << 12);
        set_seg_params(&mut b, 0, 512, 6.4);
        assert!(matches!(
            violation(&b),
            PolicyViolation::SegmentNotUniform { .. } | PolicyViolation::LweDim { .. }
        ));
    }

    /// One row per geometry check G1, G2, G4: each mutation of an otherwise
    /// clean bundle must be refused, with no panic and no allocation sized
    /// from the hostile number (the bundle's hints are never reached).
    #[test]
    fn decode_setup_checked_rejects_hostile_shapes_and_geometry() {
        type Mutation = fn(&mut SetupBundle<SimplePirBackend>);
        type Expect = fn(&PolicyViolation) -> bool;
        let cases: Vec<(&str, Mutation, Expect)> = vec![
            (
                "reshape_rows = u32::MAX with reshape_row_width = 1",
                |b| {
                    for sp in &mut b.backend_params {
                        sp.reshape_rows = u32::MAX;
                        sp.reshape_row_width = 1;
                    }
                },
                |v| matches!(v, PolicyViolation::SegmentGeometry { .. }),
            ),
            (
                "k = 0",
                |b| b.backend_params[0].k = 0,
                |v| matches!(v, PolicyViolation::SegmentGeometry { segment: 0 }),
            ),
            (
                "n_rows wrong",
                |b| b.backend_params[1].n_rows += 1,
                |v| matches!(v, PolicyViolation::SegmentGeometry { segment: 1 }),
            ),
            (
                "row_width wrong",
                |b| b.backend_params[0].row_width -= 1,
                |v| matches!(v, PolicyViolation::SegmentGeometry { segment: 0 }),
            ),
            (
                "reshape_row_width != k * row_width",
                |b| b.backend_params[0].reshape_row_width += 1,
                |v| matches!(v, PolicyViolation::SegmentGeometry { segment: 0 }),
            ),
            (
                "num_buckets = 0",
                |b| b.params.num_buckets = 0,
                |v| matches!(v, PolicyViolation::NumBuckets(0)),
            ),
            (
                "num_buckets not a power of two",
                |b| b.params.num_buckets = 3000,
                |v| matches!(v, PolicyViolation::NumBuckets(3000)),
            ),
            (
                "num_buckets above the ceiling",
                |b| b.params.num_buckets = 1 << 29,
                |v| matches!(v, PolicyViolation::NumBuckets(_)),
            ),
            (
                "bucket_size = 0",
                |b| b.params.bucket_size = 0,
                |v| matches!(v, PolicyViolation::BucketSize(0)),
            ),
            (
                "bucket_size above the ceiling",
                |b| b.params.bucket_size = 17,
                |v| matches!(v, PolicyViolation::BucketSize(17)),
            ),
            (
                "fingerprint_bits below the floor",
                |b| b.params.fingerprint_bits = 31,
                |v| matches!(v, PolicyViolation::FingerprintBits(31)),
            ),
            (
                "fingerprint_bits above 64",
                |b| b.params.fingerprint_bits = 65,
                |v| matches!(v, PolicyViolation::FingerprintBits(65)),
            ),
            (
                "value_bits = 8 (would index past the unpacked value)",
                |b| b.params.value_bits = 8,
                |v| matches!(v, PolicyViolation::ValueBits { found: 8, .. }),
            ),
            (
                "CuckooParams.plaintext_bits = 0",
                |b| b.params.plaintext_bits = 0,
                |v| matches!(v, PolicyViolation::PlaintextBits { found: 0, .. }),
            ),
            (
                "CuckooParams.plaintext_bits = 32",
                |b| b.params.plaintext_bits = 32,
                |v| matches!(v, PolicyViolation::PlaintextBits { found: 32, .. }),
            ),
            (
                "segment plaintext_bits != CuckooParams.plaintext_bits",
                |b| {
                    for sp in &mut b.backend_params {
                        sp.params.plaintext_bits = 7;
                    }
                },
                |v| matches!(v, PolicyViolation::PlaintextBits { found: 7, .. }),
            ),
            (
                "plaintext_bits above the derived maximum",
                |b| {
                    b.params.plaintext_bits = 31;
                    for sp in &mut b.backend_params {
                        sp.params.plaintext_bits = 31;
                    }
                },
                |v| matches!(v, PolicyViolation::PlaintextBits { found: 31, max } if *max < 31),
            ),
        ];
        for (name, mutate, expect) in cases {
            let mut b = policy_bundle(1275, 6.4, 1 << 12);
            mutate(&mut b);
            let v = violation(&b);
            assert!(expect(&v), "{name}: got {v:?}");
        }
    }

    #[test]
    fn decode_setup_checked_rejects_footprint_over_ceiling() {
        // Deployed 2^26 buckets at the dimension ceiling: (n * (C + R)) * 4
        // summed over both segments is ~3.5 GB, above the 2 GiB ceiling.
        let b = policy_bundle(4096, 6.4, 1 << 26);
        assert!(matches!(
            violation(&b),
            PolicyViolation::ResourceCeiling { footprint, max }
                if footprint > u128::from(max)
        ));
        // And just under it passes validation at the deployed dimension.
        let ok = policy_bundle(1536, 6.4, 1 << 26);
        validate_setup(&ok.params, &ok.backend_params, &ClientPolicy::deployed()).unwrap();
    }

    /// The policy runs before any hint word is read: a bundle cut off right
    /// after the segment parameters is refused for its weak parameters, not
    /// for being truncated.
    #[test]
    fn decode_setup_checked_refuses_before_reading_the_hint() {
        let mut b = policy_bundle(1275, 6.4, 1 << 12);
        for i in 0..2 {
            set_seg_params(&mut b, i, 512, 6.4);
        }
        let full = encode_setup(&b);
        let header_only = &full[..33 + 52 * 2];
        assert!(matches!(
            decode_setup_checked(header_only, &ClientPolicy::deployed())
                .map(|_| ())
                .unwrap_err(),
            WireError::PolicyViolation(PolicyViolation::LweDim { found: 512, .. })
        ));
        // The structural decoder, with no policy, reaches the hint and
        // reports the truncation instead.
        assert!(matches!(
            decode_setup(header_only).map(|_| ()).unwrap_err(),
            WireError::Codec(_) | WireError::UnexpectedEof
        ));
    }

    #[test]
    fn policy_violation_is_a_closed_metric_class() {
        let e = WireError::PolicyViolation(PolicyViolation::Geometry);
        assert_eq!(e.metric_class(), "PolicyViolation");
        // Display names the bound, not just "invalid".
        let msg = WireError::PolicyViolation(PolicyViolation::Sigma {
            found_bits: 1e-300f64.to_bits(),
            min_bits: 6.4f64.to_bits(),
            max_bits: 64.0f64.to_bits(),
        })
        .to_string();
        assert!(msg.contains("6.4"), "{msg}");
    }

    /// `Geometry::try_simple_max_plaintext_bits` is total over everything the
    /// policy lets through: at every ceiling `pb = 1` still satisfies the
    /// noise bound, so the upstream selector's `expect` cannot fire.
    #[test]
    fn max_plaintext_bits_selector_is_total_at_policy_ceilings() {
        let p = ClientPolicy::deployed();
        let vb = p.value_codec.value_bits();
        for (arity, nb) in [
            (2u32, p.max_num_buckets),
            (3, 3 << 26),
            (4, p.max_num_buckets),
        ] {
            for bucket_size in [1u32, p.max_bucket_size] {
                for fp in [p.min_fingerprint_bits, 64] {
                    let pb = Geometry::try_simple_max_plaintext_bits(
                        nb,
                        arity,
                        bucket_size,
                        fp,
                        vb,
                        p.max_sigma,
                    )
                    .unwrap();
                    assert!(pb >= 1, "arity {arity} bucket {bucket_size} fp {fp}");
                }
            }
        }
    }

    /// `try_reshape_dims` agrees with the geometry the policy compares to.
    #[test]
    fn try_reshape_dims_matches_deployed_reshape() {
        assert_eq!(try_reshape_dims(1 << 25, 88), Some((617, 54_384, 54_296)));
        assert_eq!(try_reshape_dims(0, 88), None);
        assert_eq!(try_reshape_dims(1 << 25, 0), None);
    }

    #[test]
    fn fuzz_decode_setup_checked_no_panic() {
        use std::panic;
        let policy = ClientPolicy::deployed();
        let valid = encode_setup(&policy_bundle(1275, 6.4, 1 << 10));
        for byte_idx in 0..(33 + 52 * 2) {
            for bit in 0..8u8 {
                let mut corrupted = valid.clone();
                corrupted[byte_idx] ^= 1 << bit;
                let result = panic::catch_unwind(|| decode_setup_checked(&corrupted, &policy));
                assert!(
                    result.is_ok(),
                    "panicked corrupting byte {byte_idx} bit {bit}"
                );
            }
        }
    }
}
