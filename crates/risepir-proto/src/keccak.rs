//! `keccak256` — the SCF key (`docs/plan.md` ADR-0008: "free (the SCF
//! hashes the key anyway), the client computes it itself, and it matches
//! reth's hashed state").

use crate::types::AddressHash;
use tiny_keccak::{Hasher, Keccak};

/// The one place the `tiny-keccak` 2 `Hasher` API is driven.
/// `Keccak::v256()` is Ethereum's actual Keccak (the pre-NIST padding —
/// delimiter `0x01`, *not* SHA3's `0x06`, which is `Sha3::v256()`);
/// verified against `cast keccak` for the empty input, `b"abc"` and a
/// 20-byte address (see the tests below; this crate has no other way to
/// pull in a reference vector without a second crypto dependency).
fn keccak256_raw(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

/// `keccak256(address)`, Ethereum's actual Keccak (the pre-NIST padding —
/// delimiter `0x01`, *not* SHA3's `0x06`), via `tiny-keccak`'s
/// `Keccak::v256()`.
pub fn keccak256(addr20: &[u8; 20]) -> AddressHash {
    keccak256_raw(addr20)
}

/// [`keccak256`] over arbitrary bytes — same hash, without the
/// address-shaped `[u8; 20]` narrowing above (that narrowing is
/// deliberate for the SCF key path; this variant exists for
/// non-address material, e.g. the hint-lineage epoch
/// `risepir-http::wire::lineage_epoch` derives from the per-segment LWE
/// seeds, ADR-0033). Lives here so `tiny-keccak` stays this workspace's
/// one keccak dependency, in this one crate.
pub fn keccak256_bytes(data: &[u8]) -> [u8; 32] {
    keccak256_raw(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// `keccak256("")` — the single most load-bearing Ethereum constant to
    /// get right (it is, among other things, `EXTCODEHASH` of every
    /// non-contract account). The expected value below was cross-checked
    /// byte-for-byte against `cast keccak 0x` (Foundry) during development,
    /// not typed from memory.
    #[test]
    fn matches_known_empty_input_vector() {
        // Calls the private `Keccak::v256()` helper on the true empty
        // slice directly — the reference vector every Keccak implementation
        // publishes — rather than through this module's `&[u8; 20]`-typed
        // wrapper, which has no 0-length input to give it.
        let got = keccak256_raw(&[]);
        assert_eq!(
            hex(&got),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
            "keccak256(\"\") mismatch — this constant is EXTCODEHASH of every EOA"
        );
    }

    /// Distinct addresses must hash to distinct keys (collision would be
    /// catastrophic — sanity only, not a security proof).
    #[test]
    fn distinct_addresses_hash_distinctly() {
        let a = keccak256(&[0x11; 20]);
        let b = keccak256(&[0x22; 20]);
        assert_ne!(a, b);
    }

    /// `keccak256("abc")` — the other standard Keccak vector. Cross-checked
    /// against `cast keccak abc` (Foundry), not typed from memory.
    #[test]
    fn matches_known_abc_vector() {
        assert_eq!(
            hex(&keccak256_bytes(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
            "keccak256(\"abc\") mismatch"
        );
    }

    /// A 20-byte address vector pins that the `&[u8; 20] -> &[u8]` coercion
    /// this module relies on adds no length prefix or padding. The constant
    /// was cross-checked against
    /// `cast keccak 0x4242424242424242424242424242424242424242` (Foundry),
    /// an implementation independent of `tiny-keccak`.
    #[test]
    fn matches_known_address_vector() {
        let addr = [0x42u8; 20];
        let want = "352a47fc6863b89a6b51890ef3c1550d560886c027141d2058ba1e2d4c66d99a";
        assert_eq!(hex(&keccak256(&addr)), want);
        assert_eq!(keccak256(&addr), keccak256_bytes(&addr));
    }
}
