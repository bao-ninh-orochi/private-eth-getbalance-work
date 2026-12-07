//! The public quarantine list's wire format (ADR-0056, issue #54).
//!
//! A *quarantined* key is an account the server could not place in the
//! filter (`TableFull`) or could not tell apart from another (an identity
//! alias: same candidate buckets, fingerprint and `key_tag`). The server
//! keeps following the chain without it and **publishes the set**, so every
//! client can refuse to answer for those keys instead of reading `0x0` or
//! another account's balance. The set is public chain data (address hashes),
//! identical for every client and fetched wholesale, so it carries no
//! per-query information.
//!
//! ```text
//! GET /quarantine  ->  count:u32-le ‖ count × 32-byte address hash
//! ```
//!
//! Both sides bound it: `count <= QUARANTINE_CAP` and the body is exactly
//! `4 + 32·count` bytes, checked **before** anything is allocated — a hostile
//! server must not be able to make a client allocate more than
//! `4 + 32·QUARANTINE_CAP` bytes' worth of keys.

use crate::types::AddressHash;

/// The most keys a server quarantines, and the most a client accepts.
/// Beyond it the server stops following (`ServerError::QuarantineFull`)
/// rather than let an attacker grow the list without bound.
pub const QUARANTINE_CAP: usize = 1024;

/// Why a quarantine body was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineError {
    /// Fewer than the 4 count bytes.
    Truncated,
    /// The declared count exceeds [`QUARANTINE_CAP`].
    CountExceedsCap {
        /// The declared count.
        count: u64,
    },
    /// The body is not exactly `4 + 32·count` bytes.
    LengthMismatch {
        /// `4 + 32·count`.
        expected: u64,
        /// The body's actual length.
        got: u64,
    },
}

impl std::fmt::Display for QuarantineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => write!(f, "quarantine body shorter than its 4-byte count"),
            Self::CountExceedsCap { count } => write!(
                f,
                "quarantine count {count} exceeds the cap of {QUARANTINE_CAP}"
            ),
            Self::LengthMismatch { expected, got } => write!(
                f,
                "quarantine body is {got} bytes but its count implies {expected}"
            ),
        }
    }
}

impl std::error::Error for QuarantineError {}

/// Encodes `keys` as `count:u32-le ‖ count × 32B`.
///
/// # Panics
///
/// If `keys.len()` exceeds [`QUARANTINE_CAP`] — the server's own cap makes
/// that unreachable.
pub fn encode_quarantine(keys: &[AddressHash]) -> Vec<u8> {
    assert!(
        keys.len() <= QUARANTINE_CAP,
        "a quarantine list never exceeds QUARANTINE_CAP"
    );
    let mut out = Vec::with_capacity(4 + 32 * keys.len());
    out.extend_from_slice(&(keys.len() as u32).to_le_bytes());
    for k in keys {
        out.extend_from_slice(k);
    }
    out
}

/// Decodes a body produced by [`encode_quarantine`]. Validates the count and
/// the exact length before allocating; never panics.
pub fn decode_quarantine(bytes: &[u8]) -> Result<Vec<AddressHash>, QuarantineError> {
    let Some(head) = bytes.first_chunk::<4>() else {
        return Err(QuarantineError::Truncated);
    };
    let count = u64::from(u32::from_le_bytes(*head));
    if count > QUARANTINE_CAP as u64 {
        return Err(QuarantineError::CountExceedsCap { count });
    }
    let expected = 4 + 32 * count;
    if bytes.len() as u64 != expected {
        return Err(QuarantineError::LengthMismatch {
            expected,
            got: bytes.len() as u64,
        });
    }
    Ok(bytes[4..]
        .chunks_exact(32)
        .map(|c| {
            let mut k = [0u8; 32];
            k.copy_from_slice(c);
            k
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(i: u8) -> AddressHash {
        [i; 32]
    }

    #[test]
    fn round_trips_empty_and_full() {
        assert!(decode_quarantine(&encode_quarantine(&[]))
            .unwrap()
            .is_empty());
        let keys: Vec<_> = (0..QUARANTINE_CAP).map(|i| key(i as u8)).collect();
        let bytes = encode_quarantine(&keys);
        assert_eq!(bytes.len(), 4 + 32 * QUARANTINE_CAP);
        assert_eq!(decode_quarantine(&bytes).unwrap(), keys);
    }

    #[test]
    fn rejects_truncated_oversized_and_mismatched_bodies() {
        assert_eq!(decode_quarantine(&[]), Err(QuarantineError::Truncated));
        assert_eq!(
            decode_quarantine(&[1, 0, 0]),
            Err(QuarantineError::Truncated)
        );
        // A hostile count must be rejected before any allocation.
        assert_eq!(
            decode_quarantine(&u32::MAX.to_le_bytes()),
            Err(QuarantineError::CountExceedsCap {
                count: u64::from(u32::MAX)
            })
        );
        let over = (QUARANTINE_CAP as u32 + 1).to_le_bytes();
        assert!(matches!(
            decode_quarantine(&over),
            Err(QuarantineError::CountExceedsCap { .. })
        ));
        // Short and long bodies.
        let mut body = encode_quarantine(&[key(1), key(2)]);
        body.pop();
        assert!(matches!(
            decode_quarantine(&body),
            Err(QuarantineError::LengthMismatch { .. })
        ));
        body.extend_from_slice(&[0, 0]);
        assert!(matches!(
            decode_quarantine(&body),
            Err(QuarantineError::LengthMismatch { .. })
        ));
    }
}
