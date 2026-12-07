//! [`ServerError`] — errors returned by [`crate::RisePirServer`].

use std::fmt;

use risepir_proto::ValueError;

/// Errors returned by [`crate::RisePirServer`] methods.
///
/// Every variant is designed so that ingest-time or query-time problems
/// come back as a clean `Err` rather than a panic, an OOM, or — worst of
/// all under `docs/plan.md`'s "never return a wrong answer" invariant — a
/// plausible-looking wrong balance.
///
/// An `Err` from [`crate::RisePirServer::apply_block`] — including the ones
/// that fire partway through a block (`BalanceOverflow`/`InvalidWidth` via
/// [`Self::Encode`], [`Self::QuarantineFull`], [`Self::CorruptStoredValue`]) — means the whole call was a no-op: the
/// block is all-or-nothing (ADR-0052), and a rejected block leaves the
/// store, hints and block counter exactly as they were.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerError {
    /// A balance failed to encode via [`risepir_proto::ValueCodec::encode`]:
    /// either it does not fit in the configured `balance_bits`
    /// ([`ValueError::BalanceOverflow`] — the balance is never truncated,
    /// `docs/plan.md` ADR-0009), or the codec's own widths are
    /// unrepresentable ([`ValueError::InvalidWidth`] — a deployment
    /// configuration bug, since [`crate::RisePirServer::new`] already
    /// checks the codec's byte width against the store's on
    /// construction; reaching this at `apply_block` time would mean the
    /// codec was mutated after construction, which nothing in this
    /// crate's public API allows).
    Encode(ValueError),
    /// The cuckoo store's kick budget was exhausted while placing a new
    /// key (`key` not present under any of the `arity` candidate
    /// buckets). **No longer returned by [`crate::RisePirServer::apply_block`]**
    /// (ADR-0056, #54): the key is quarantined and the block applies; the
    /// variant remains for the error type's stability and for
    /// [`crate::RisePirServer::full_rebuild`]-era callers. See [`crate::RisePirServer::apply_block`] and
    /// [`crate::RisePirServer::full_rebuild`] for recovery — the same
    /// recovery `IkpirServer::insert`'s `TableFull` documents: rebuild at
    /// a larger `num_buckets` from authoritative `(address, balance)`
    /// state, since the cuckoo store itself does not retain keys. Note
    /// that in the *deployed* topology this recovery means a process
    /// re-bootstrap, not an in-place `full_rebuild` call — see that
    /// method's "do not wire this into a serving process" warning for
    /// the `NodeState` caches an in-place rebuild would silently
    /// invalidate.
    TableFull,
    /// [`crate::RisePirServer::apply_block`] was called with
    /// `update.block` not strictly greater than the server's current
    /// block ([`crate::RisePirServer::block`]). Checked *before* any
    /// store mutation is attempted, so this variant alone never requires
    /// any recovery — the store and hints are left exactly as they were.
    NonMonotonicBlock {
        /// The server's current block at the time of the call.
        current: u64,
        /// The block number that was rejected.
        attempted: u64,
    },
    /// [`crate::RisePirServer::answer`] was called with the wrong number
    /// of per-segment queries for this deployment's arity. Validated
    /// before any segment is touched.
    MalformedQuery {
        /// Expected query count (the deployment's arity).
        expected: usize,
        /// Actual query count supplied.
        got: usize,
    },
    /// The verified candidate-bucket scan (ADR-0017,
    /// `crate::verified`) found an ambiguity it cannot resolve to one slot.
    ///
    /// `shadowed: false` — more than one slot matches both the fingerprint
    /// and the `key_tag` (an old bootstrap's raw insert of an
    /// *identity-collision pair*: two keys with the same candidate set,
    /// fingerprint and `key_tag`). **No longer produced by
    /// [`crate::RisePirServer::apply_block`]** (ADR-0056, #54 tier 2): the
    /// key is quarantined and the block applies. [`crate::RisePirServer::balance_of`]
    /// still returns it, because it cannot name one slot.
    ///
    /// `shadowed: true` is **no longer produced** (ADR-0055, #54). A key
    /// whose own entry sits behind a foreign fingerprint-colliding slot is
    /// not ambiguous — the client and `locate` already identify it by
    /// fingerprint *and* `key_tag` — and its writes are now addressed to the
    /// located slot, not delegated to the store's fp-only first-match ops.
    /// The variant stays so the error type and its match sites do not change.
    ///
    /// The odds are *not* "~2⁻⁶⁰, years apart": that holds for random keys
    /// only. Account addresses are attacker-chosen (sending 1 wei to a
    /// 20-byte string needs no private key), so a grinding adversary pays a
    /// birthday search on the class, not 2⁶⁰: ~2²⁸·⁵ hashes for a pair that
    /// shares a candidate set and fingerprint (the old halt, now harmless),
    /// 2⁵⁷ to collide with a chosen victim, ~2⁴⁴·⁵ for an identity-collision
    /// pair (this error, still reachable by an adversary who grinds that
    /// far; it fails closed). See `docs/threat-model.md` §7.
    FingerprintAmbiguity {
        /// `true`: the key's own entry exists but is preceded by a
        /// foreign fp-match. `false`: two slots matched fp + `key_tag`.
        shadowed: bool,
    },
    /// A verified read (`crate::verified`) found this key's entry (fp and
    /// `key_tag` both match) but its balance failed the value checksum —
    /// the store's own cells are corrupt. Serving must stop and the
    /// operator re-bootstrap; continuing would risk the exact
    /// silently-wrong-balance the checksum exists to catch.
    CorruptStoredValue,
    /// The store rejected a write for a reason other than `TableFull` /
    /// `NotFound`. In practice this means
    /// [`segmented_cuckoo::CuckooError::InvalidParams`] — a value-length
    /// mismatch between `value_codec` and the store's configured
    /// `value_bits` — surfaced defensively; [`crate::RisePirServer::new`]
    /// already asserts the two agree at construction time, so this
    /// should not be reachable in practice. Also used for the (equally
    /// unreachable per the store's own documented contract, but checked
    /// rather than assumed) cases of `update` returning `TableFull` or
    /// `insert` returning `NotFound`.
    Store(String),
    /// A block would add a key to the quarantine set
    /// ([`crate::Quarantine`], ADR-0056) beyond [`crate::QUARANTINE_CAP`].
    /// An attacker (or a systemic fault) is producing unplaceable keys faster
    /// than any honest chain would; the block is rolled back, so the store is
    /// consistent at its previous head, and following stops. Raise the cap
    /// only with the operator's eyes on the quarantine list.
    QuarantineFull,
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encode(e) => write!(f, "balance encode failed: {e}"),
            Self::TableFull => write!(f, "table is full: cuckoo kicking budget exhausted"),
            Self::NonMonotonicBlock { current, attempted } => write!(
                f,
                "block must be strictly increasing: server is at {current}, got {attempted}"
            ),
            Self::MalformedQuery { expected, got } => {
                write!(
                    f,
                    "malformed query: expected {expected} segments, got {got}"
                )
            }
            // Not produced since ADR-0055; kept for the unchanged error type.
            Self::FingerprintAmbiguity { shadowed: true } => write!(
                f,
                "fingerprint ambiguity: the key's entry is shadowed by a foreign \
                 fingerprint-colliding slot earlier in probe order (no longer a write \
                 error: shadowed keys are written slot-addressed, ADR-0055)"
            ),
            Self::FingerprintAmbiguity { shadowed: false } => write!(
                f,
                "fingerprint ambiguity: more than one slot matches this key's fingerprint \
                 AND key_tag; refusing to guess which is authoritative (re-bootstrap from \
                 the snapshot source)"
            ),
            Self::CorruptStoredValue => write!(
                f,
                "stored value corrupt: a slot matching this key's fingerprint and key_tag \
                 failed its balance checksum; refusing to serve from a corrupt store \
                 (re-bootstrap from the snapshot source)"
            ),
            Self::Store(msg) => write!(f, "store rejected write: {msg}"),
            Self::QuarantineFull => write!(
                f,
                "quarantine full: this block would quarantine more than {} unplaceable keys",
                crate::QUARANTINE_CAP
            ),
        }
    }
}

impl std::error::Error for ServerError {}

impl ServerError {
    /// This variant's name, and *only* its name — never a formatted
    /// message. A message can embed attacker-influenced data (a query
    /// count, a block number); a variant name is a closed set fixed by
    /// this enum's own definition, which is what makes it safe to expose
    /// as a Prometheus label value (`risepir_request_errors_total{class=…}`,
    /// `risepir-http`'s `/metrics`, ADR-0039) regardless of what input
    /// produced the error. Kept next to the enum it classifies rather than
    /// in the metrics crate, so a future new variant cannot be added here
    /// without this match being updated too (an exhaustive match, no
    /// wildcard arm).
    pub fn metric_class(&self) -> &'static str {
        match self {
            Self::Encode(_) => "Encode",
            Self::TableFull => "TableFull",
            Self::NonMonotonicBlock { .. } => "NonMonotonicBlock",
            Self::MalformedQuery { .. } => "MalformedQuery",
            Self::FingerprintAmbiguity { .. } => "FingerprintAmbiguity",
            Self::CorruptStoredValue => "CorruptStoredValue",
            Self::Store(_) => "Store",
            Self::QuarantineFull => "QuarantineFull",
        }
    }
}
