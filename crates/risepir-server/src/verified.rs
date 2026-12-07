//! Verified (fp **and** `key_tag`) candidate-bucket scans over a
//! `CuckooKVStore` — the server-side twin of the client's joint-mask scan
//! (ADR-0009), closing the fp-only-collision wrong-answer class in the
//! store's key-addressed write path (ADR-0017).
//!
//! # The hazard this module exists for
//!
//! `CuckooKVStore::{get, update, delete}` match a slot on the **32-bit
//! positioning fingerprint alone, first match in probe order wins**
//! (candidate buckets in order `0..arity`, slots ascending within each
//! bucket — pinned by this module's collision tests against the real
//! store). The live
//! feed routinely emits `(addr, 0)` for accounts that are *not* in the
//! store (an account touched by a block while its balance stays zero), and
//! `apply_block` maps balance `0` to a delete. With fp-only matching, such
//! a delete has a ~`arity · bucket_size · 2⁻³²` chance of hitting a
//! *foreign* account's slot that merely collides on the fingerprint —
//! silently destroying that account's entry, which then reads back as
//! `0x0`: a silent wrong answer, roughly once a year at mainnet change
//! rates. The same class affects `update` (overwriting a colliding
//! foreign entry) and `get` (reading one).
//!
//! # What this module does about it
//!
//! [`locate`] re-derives the candidate buckets and scans **every** slot in
//! them, classifying the key's presence using the same 64-bit-effective
//! joint test the client uses — SCF fingerprint *and* the value's embedded
//! `key_tag` — and, crucially, reporting *where* the key's own entry sits
//! relative to upstream's first-fp-match probe order:
//!
//! - [`Located::Own`]: the key's own entry (fp **and** `key_tag`), with its
//!   `(bucket, slot)`. If `shadowed` is `false` the entry is itself the
//!   first fp-match, so the store's key-addressed `update`/`delete` act on
//!   exactly that slot — safe to call. If `shadowed` is `true` a foreign
//!   fp-colliding slot precedes it in probe order, so the key-addressed ops
//!   would hit the foreign entry; the caller writes the located slot
//!   **directly** instead ([`slot_mutation`] + `CuckooKVStore::apply_mutation`,
//!   ADR-0055, #54). Reads never care about the flag.
//! - [`Located::Absent`]: no slot carries this key's fp+tag. A delete must
//!   become a **no-op** (upstream `delete` would have destroyed whatever
//!   foreign slot fp-matched!), and an update falls through to `insert`
//!   (which only ever writes *empty* slots and so cannot corrupt anyone).
//! - [`Located::DuplicateTag`]: two slots match fp *and* tag (an old
//!   bootstrap's raw insert of a ground identity-collision pair — ~2^44.5
//!   work for an adversary who controls both keys). Structurally
//!   ambiguous: the apply path **quarantines** the key (ADR-0056) instead of
//!   writing; a bare read returns the error.
//! - [`Located::Corrupt`]: the key's entry was found but its balance
//!   failed the value checksum — the cells themselves are damaged; fail
//!   loudly, never serve from a store known to be corrupt.
//!
//! # Why the identity is not widened
//!
//! The client's joint mask and [`locate`] already use the same identity —
//! the candidate set, the 32-bit fp and the `key_tag` — so a shadowed key
//! is *already* unambiguous to both. The defect #54 fixed was only that the
//! write was delegated to the store's fp-only first-match ops; `locate` knew
//! the own slot and discarded it. Writing that slot directly removes the
//! failure without touching the wire format or the cell layout.
//!
//! # Cost
//!
//! One extra `O(arity · bucket_size · cells_per_slot)` cell scan per
//! mutation — the same order as the probe the store op itself performs;
//! immeasurable next to the per-block hint patch.

use risepir_proto::{AddressHash, Balance, Lookup, ValueCodec};
use segmented_cuckoo::{
    unpack_slot_cells, CuckooKVStore, CuckooParams, IndexScheme, SchemeMeta, SlotMutation,
};

/// Outcome of a verified candidate-bucket scan for one key. See the
/// module docs for what each variant obliges the caller to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Located {
    /// The key's own entry (fp **and** `key_tag` match), balance decoded
    /// clean, at `(bucket, slot)`.
    Own {
        /// The decoded balance.
        balance: Balance,
        /// Bucket holding the entry.
        bucket: u32,
        /// Slot within `bucket`.
        slot: u32,
        /// `true` iff a foreign fp-colliding slot precedes this one in
        /// upstream probe order, so the store's key-addressed `update`/
        /// `delete` would act on that foreign slot instead. `false`: the
        /// entry is the first fp-match and those ops hit exactly this slot.
        shadowed: bool,
    },
    /// No slot in the candidate set carries this key's fp+tag.
    /// `foreign_fp_matches` counts slots that fp-match anyway — each one
    /// is a slot upstream's key-addressed ops would have wrongly acted on.
    Absent {
        /// Number of fp-matching slots belonging to *other* keys.
        foreign_fp_matches: u32,
    },
    /// More than one slot matched fp **and** tag.
    DuplicateTag,
    /// The key's entry was found (fp+tag) but its balance failed the
    /// checksum decode — the store's cells are corrupt.
    Corrupt,
}

/// Scan every slot of `key`'s candidate buckets and classify its presence.
///
/// Probe order mirrors `CuckooKVStore::{get, update, delete}` exactly:
/// candidate buckets in `candidate_buckets` order (`0..arity`), slots
/// ascending within each bucket, and "first fp-match" means the first slot
/// in that order whose fingerprint equals the key's — pinned against the
/// real store by this module's collision tests.
pub(crate) fn locate<S: IndexScheme + SchemeMeta>(
    store: &CuckooKVStore<S>,
    codec: &ValueCodec,
    key: &AddressHash,
) -> Located {
    let params = store.params();
    let (fp, indices) = params.candidate_buckets(key);
    let arity = params.arity();
    let bucket_size = params.bucket_size;
    let cells = store.as_cells();
    let tag = codec.key_tag(key);

    let mut foreign_fp_matches = 0u32;
    let mut foreign_seen_before_ours = false;
    let mut ours: Option<(Lookup, u32, u32)> = None;

    for &bucket in indices.iter().take(arity) {
        for slot in 0..bucket_size {
            let range = params.slot_cell_range(bucket, slot);
            let (slot_fp, value_bytes) = unpack_slot_cells(&params, &cells[range]);
            if slot_fp != fp {
                continue; // empty (fp 0) or unrelated occupant
            }
            if codec.extract_key_tag(&value_bytes) == tag {
                if ours.is_some() {
                    return Located::DuplicateTag;
                }
                if foreign_fp_matches > 0 {
                    foreign_seen_before_ours = true;
                }
                ours = Some((codec.decode(key, &value_bytes), bucket, slot));
            } else {
                foreign_fp_matches += 1;
            }
        }
    }

    match ours {
        None => Located::Absent { foreign_fp_matches },
        Some((Lookup::Found(balance), bucket, slot)) => Located::Own {
            balance,
            bucket,
            slot,
            shadowed: foreign_seen_before_ours,
        },
        // `decode` returning `NotFound` here is impossible (the tag just
        // matched); fold it into `Corrupt` rather than trusting that
        // reasoning with a panic on live data.
        Some((Lookup::NotFound | Lookup::DecodeFailed, ..)) => Located::Corrupt,
    }
}

/// Verified read: the balance stored for `key`, or `None` if absent —
/// never a colliding foreign entry's bytes (which is what
/// `CuckooKVStore::get`'s fp-only first-match can return).
///
/// Probe *position* is irrelevant for a pure read, so a shadowed own entry
/// reads exactly like an unshadowed one: only existence and uniqueness of
/// the fp+tag match matter.
///
/// # Errors
///
/// The [`Located`] ambiguity/corruption variant the caller must treat as
/// fatal ([`Located::DuplicateTag`] / [`Located::Corrupt`]); never
/// [`Located::Own`] / [`Located::Absent`].
pub(crate) fn get<S: IndexScheme + SchemeMeta>(
    store: &CuckooKVStore<S>,
    codec: &ValueCodec,
    key: &AddressHash,
) -> Result<Option<Balance>, Located> {
    match locate(store, codec, key) {
        Located::Own { balance, .. } => Ok(Some(balance)),
        Located::Absent { .. } => Ok(None),
        err @ (Located::DuplicateTag | Located::Corrupt) => Err(err),
    }
}

/// Pack `bytes` (little-endian value bytes, as `ValueCodec::encode` emits)
/// into the store's value cells: cell `i` holds bits
/// `[i·pb, i·pb + n)` of the byte stream, `n = min(pb, value_bits − i·pb)`
/// — the layout `segmented_cuckoo::pack_slot_cells` documents and the
/// store's private `pack_value_bytes_to_cells` produces. Bits past the end
/// of `bytes` read as zero.
pub(crate) fn value_bytes_to_cells(params: &CuckooParams, bytes: &[u8]) -> Box<[u32]> {
    let pb = params.plaintext_bits;
    let vb = params.value_bits;
    (0..params.value_size_in_cells())
        .map(|i| {
            let start = i * pb;
            let n = (vb - start).min(pb);
            (0..n).fold(0u32, |cell, j| {
                let bit = start + j;
                let byte = bytes.get((bit / 8) as usize).copied().unwrap_or(0);
                cell | (u32::from((byte >> (bit % 8)) & 1) << j)
            })
        })
        .collect()
}

/// Build the [`SlotMutation`] that rewrites the **occupied** slot
/// `(bucket, slot)` in place: `Some(new_value)` keeps the fingerprint and
/// replaces the value (what the store's `update` would log); `None` empties
/// the slot — fingerprint `0` **and zeroed value cells**, as the store's
/// `delete` does (PIR matvec needs freed slots all-zero).
///
/// The old fingerprint and value cells are read from the store's current
/// cells, so the mutation is exactly what the fold, the rollback and the
/// hint patch need. The caller applies it with
/// `CuckooKVStore::apply_mutation` and logs it.
pub(crate) fn slot_mutation<S: IndexScheme + SchemeMeta>(
    store: &CuckooKVStore<S>,
    bucket: u32,
    slot: u32,
    new_value: Option<&[u8]>,
) -> SlotMutation {
    let params = store.params();
    let range = params.slot_cell_range(bucket, slot);
    let (old_fingerprint, old_bytes) = unpack_slot_cells(&params, &store.as_cells()[range]);
    let old_value_cells = value_bytes_to_cells(&params, &old_bytes);
    let (new_fingerprint, new_value_cells) = match new_value {
        Some(bytes) => (old_fingerprint, value_bytes_to_cells(&params, bytes)),
        None => (
            0,
            vec![0u32; params.value_size_in_cells() as usize].into_boxed_slice(),
        ),
    };
    SlotMutation {
        bucket,
        slot,
        old_fingerprint,
        new_fingerprint,
        old_value_cells,
        new_value_cells,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ikpir_common::backend::simple::SimpleParams;
    use ikpir_common::pir_params::simple_max_plaintext_bits;
    use segmented_cuckoo::{CuckooParams, Segmented2aryCuckooKVStore};
    use std::collections::HashMap;

    // Tiny store so the birthday search below only needs ~2^17.7 keys:
    // colliding on (32-bit fp, first candidate bucket) is a 2^35 space at
    // segment_size 8.
    const NUM_BUCKETS: u32 = 2 * 8;
    const BUCKET_SIZE: u32 = 4;
    const FP_BITS: u32 = 32;

    fn codec() -> ValueCodec {
        ValueCodec {
            key_tag_bits: 32,
            balance_bits: 96,
            checksum_bits: 16,
        }
    }

    fn store() -> Segmented2aryCuckooKVStore {
        let value_bits = codec().value_bits();
        let pb = simple_max_plaintext_bits(
            2,
            NUM_BUCKETS / 2,
            BUCKET_SIZE,
            FP_BITS,
            value_bits,
            SimpleParams::DEFAULT_SIGMA,
        );
        Segmented2aryCuckooKVStore::new(NUM_BUCKETS, BUCKET_SIZE, FP_BITS, value_bits, pb).unwrap()
    }

    fn addr(i: u64) -> AddressHash {
        let mut a = [0u8; 32];
        a[..8].copy_from_slice(&i.to_le_bytes());
        a
    }

    /// Deterministic birthday search: the first two distinct addresses
    /// (by the `addr(i)` enumeration) that collide on **both** the 32-bit
    /// SCF fingerprint and their first candidate bucket. Returned in
    /// enumeration order, so every test that calls this gets the same
    /// pair — the collision scenario is pinned, not sampled.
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
        panic!("no (fingerprint, first-bucket) collision found in 30M keys — should be ~2^18");
    }

    /// The hazard is real at the store level, and the verified scan closes
    /// it. With only B present: upstream `get(A)` returns **B's** value
    /// bytes (fp-only first match), and upstream `delete(A)` **destroys
    /// B's entry** — while `verified::get(A)` correctly answers `None` and
    /// `locate(A)` reports `Absent` with one foreign fp-match.
    #[test]
    fn upstream_fp_only_ops_corrupt_a_colliding_foreign_entry_verified_ops_do_not() {
        let codec = codec();
        let mut st = store();
        let params = st.params();
        let (a, b) = colliding_pair(&params);
        let (fp_a, idx_a) = params.candidate_buckets(&a);
        let (fp_b, idx_b) = params.candidate_buckets(&b);
        assert_eq!(fp_a, fp_b, "search invariant: same fingerprint");
        assert_eq!(
            idx_a[0], idx_b[0],
            "search invariant: same first candidate bucket"
        );
        assert_ne!(a, b);

        let b_balance: Balance = 42_000_000_000_000_000_000u128;
        st.insert(b, &codec.encode(&b, b_balance).unwrap()).unwrap();

        // Upstream get(A): fp-only first match returns B's bytes — the
        // misread the value-side key_tag exists to catch.
        let raw = st.get(a).expect("upstream get(A) fp-matches B's slot");
        assert_eq!(
            codec.decode(&a, &raw),
            risepir_proto::Lookup::NotFound,
            "B's bytes must not decode as A's (key_tag catches the misread)"
        );

        // Verified read/locate: A is absent, with exactly one foreign match.
        assert_eq!(get(&st, &codec, &a), Ok(None));
        assert_eq!(
            locate(&st, &codec, &a),
            Located::Absent {
                foreign_fp_matches: 1
            }
        );
        assert_eq!(get(&st, &codec, &b), Ok(Some(b_balance)));

        // Upstream delete(A) — what apply_block used to do on (A, 0) —
        // destroys B's entry.
        st.delete(a).expect("upstream delete(A) hits B's slot");
        assert_eq!(
            get(&st, &codec, &b),
            Ok(None),
            "pinned hazard: fp-only delete of absent A destroyed B's entry"
        );
    }

    /// Probe-position classification: with B first in probe order and A's
    /// own entry behind it, `locate(A)` must say `shadowed` (key-addressed
    /// writes unsafe) while `locate(B)` stays `Own`, and the verified read
    /// still disambiguates both balances correctly.
    #[test]
    fn locate_classifies_own_shadowed_and_reads_disambiguate() {
        let codec = codec();
        let mut st = store();
        let params = st.params();
        let (a, b) = colliding_pair(&params);

        let b_balance: Balance = 7_000_000_000u128;
        let a_balance: Balance = 9_999_999_999u128;
        // Empty store: B lands in the shared first bucket, slot 0; A's
        // insert then takes slot 1 of the same bucket (first empty slot,
        // ascending — the upstream placement order this module mirrors).
        st.insert(b, &codec.encode(&b, b_balance).unwrap()).unwrap();
        st.insert(a, &codec.encode(&a, a_balance).unwrap()).unwrap();

        // Probe order: shared first bucket, B in slot 0, A in slot 1.
        let Located::Own {
            balance: lb,
            bucket: bb,
            slot: bs,
            shadowed: b_shadowed,
        } = locate(&st, &codec, &b)
        else {
            panic!("B must be Own")
        };
        assert_eq!((lb, bs, b_shadowed), (b_balance, 0, false));
        let Located::Own {
            balance: la,
            bucket: ab,
            slot: asl,
            shadowed: a_shadowed,
        } = locate(&st, &codec, &a)
        else {
            panic!("A must be Own (shadowed)")
        };
        assert_eq!((la, asl, a_shadowed), (a_balance, 1, true));
        assert_eq!(ab, bb, "same bucket by construction");

        // Reads are position-independent: both resolve correctly.
        assert_eq!(get(&st, &codec, &a), Ok(Some(a_balance)));
        assert_eq!(get(&st, &codec, &b), Ok(Some(b_balance)));

        // Delete B (safe: Own) — A un-shadows and becomes Own.
        st.delete(b).unwrap();
        assert!(matches!(
            locate(&st, &codec, &a),
            Located::Own { balance, slot: 1, shadowed: false, .. } if balance == a_balance
        ));
        assert_eq!(get(&st, &codec, &b), Ok(None));
    }

    /// Non-colliding keys: locate/get behave as plain presence checks.
    #[test]
    fn locate_and_get_on_plain_keys() {
        let codec = codec();
        let mut st = store();
        let k = addr(1);
        assert_eq!(
            locate(&st, &codec, &k),
            Located::Absent {
                foreign_fp_matches: 0
            }
        );
        assert_eq!(get(&st, &codec, &k), Ok(None));

        st.insert(k, &codec.encode(&k, 5u128).unwrap()).unwrap();
        assert!(matches!(
            locate(&st, &codec, &k),
            Located::Own {
                balance: 5,
                shadowed: false,
                ..
            }
        ));
        assert_eq!(get(&st, &codec, &k), Ok(Some(5)));
    }

    /// Deterministic bytes (xorshift) so the packing tests need no rand.
    fn bytes_of(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// `value_bytes_to_cells` against the store's own public layout and its
    /// real `insert`, over geometries with byte-aligned and unaligned value
    /// widths and several cell widths (`pb`): (1) `pack_slot_cells` ∘
    /// `unpack_slot_cells` round-trips the bytes it produced; (2) it equals
    /// the value cells a real `insert` logged; (3) `slot_mutation` reads the
    /// old cells and builds the new ones exactly as the store's own
    /// `update` and `delete` log them.
    #[test]
    fn value_bytes_to_cells_matches_the_stores_own_packing() {
        use segmented_cuckoo::pack_slot_cells;
        for (pb, value_bits) in [
            (8u32, 144u32),
            (9, 144),
            (10, 144),
            (8, 21),
            (7, 21),
            (11, 37),
        ] {
            let mut st =
                Segmented2aryCuckooKVStore::new(NUM_BUCKETS, BUCKET_SIZE, FP_BITS, value_bits, pb)
                    .unwrap_or_else(|e| panic!("pb={pb} vb={value_bits}: {e:?}"));
            st.enable_mutation_log();
            let params = st.params();
            let vbytes = params.value_size_in_bytes();
            let mask_top = |mut v: Vec<u8>| {
                if value_bits % 8 != 0 {
                    *v.last_mut().unwrap() &= (1u8 << (value_bits % 8)) - 1;
                }
                v
            };
            for seed in 1..40u64 {
                let bytes = mask_top(bytes_of(seed, vbytes));
                let cells = value_bytes_to_cells(&params, &bytes);
                assert_eq!(cells.len(), params.value_size_in_cells() as usize);
                for (i, c) in cells.iter().enumerate() {
                    let n = (value_bits - i as u32 * pb).min(pb);
                    assert!(u64::from(*c) < (1u64 << n), "cell {i} exceeds {n} bits");
                }
                // (1) pack/unpack round trip.
                let mut out = vec![0u32; params.cells_per_slot() as usize];
                pack_slot_cells(
                    &params,
                    0xABCD_1234 & ((1 << FP_BITS) - 1),
                    &cells,
                    &mut out,
                );
                let (fp, back) = unpack_slot_cells(&params, &out);
                assert_eq!(fp, 0xABCD_1234 & ((1 << FP_BITS) - 1));
                assert_eq!(back, bytes, "pb={pb} vb={value_bits} seed={seed}");
            }

            // (2) against cells a real insert/update/delete produced.
            let key = addr(7);
            let b1 = mask_top(bytes_of(99, vbytes));
            let b2 = mask_top(bytes_of(100, vbytes));
            st.insert(key, &b1).unwrap();
            let ins = st.drain_mutations();
            assert_eq!(ins.len(), 1);
            assert_eq!(*ins[0].new_value_cells, *value_bytes_to_cells(&params, &b1));

            // (3) slot_mutation == the store's own update / delete log.
            let (bucket, slot) = (ins[0].bucket, ins[0].slot);
            let mine = slot_mutation(&st, bucket, slot, Some(&b2));
            st.update(key, &b2).unwrap();
            assert_eq!(
                vec![mine],
                st.drain_mutations(),
                "update, pb={pb} vb={value_bits}"
            );
            let mine = slot_mutation(&st, bucket, slot, None);
            st.delete(key).unwrap();
            assert_eq!(
                vec![mine],
                st.drain_mutations(),
                "delete, pb={pb} vb={value_bits}"
            );
        }
    }
}
