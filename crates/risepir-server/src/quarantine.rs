//! The server's quarantine set (ADR-0056, issue #54 tier 2).
//!
//! Keys the server cannot place in the store (`TableFull` on insert) or
//! cannot tell apart from another key (an identity alias — same candidate
//! buckets, fingerprint and `key_tag`) are *quarantined*: the follow loop
//! keeps going without them, every later change, credit or write for them is
//! skipped, and the set is published (`GET /quarantine`) so a client refuses
//! to answer for them. See `docs/threat-model.md` §7.
//!
//! Insertion-ordered so a block's additions can be undone by truncation
//! ([`Quarantine::truncate`]): a rejected block's quarantine additions are
//! part of its undoable effect, exactly like its store writes (ADR-0052).

use std::collections::HashSet;

use risepir_proto::AddressHash;

pub use risepir_proto::QUARANTINE_CAP;

use crate::ServerError;

/// An insertion-ordered, capped set of quarantined address hashes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Quarantine {
    order: Vec<AddressHash>,
    set: HashSet<AddressHash>,
}

impl Quarantine {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a set from persisted keys (the sidecar), preserving order and
    /// dropping repeats.
    ///
    /// # Errors
    ///
    /// [`ServerError::QuarantineFull`] if there are more than
    /// [`QUARANTINE_CAP`] distinct keys.
    pub fn from_keys(keys: impl IntoIterator<Item = AddressHash>) -> Result<Self, ServerError> {
        let mut q = Self::new();
        for k in keys {
            q.insert(k)?;
        }
        Ok(q)
    }

    /// Whether `key` is quarantined.
    pub fn contains(&self, key: &AddressHash) -> bool {
        self.set.contains(key)
    }

    /// Number of quarantined keys.
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// Whether nothing is quarantined.
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// The keys in insertion order.
    pub fn keys(&self) -> &[AddressHash] {
        &self.order
    }

    /// Adds `key`; returns whether it was new.
    ///
    /// # Errors
    ///
    /// [`ServerError::QuarantineFull`] if `key` is new and the set already
    /// holds [`QUARANTINE_CAP`] keys. Nothing is added.
    pub(crate) fn insert(&mut self, key: AddressHash) -> Result<bool, ServerError> {
        if self.set.contains(&key) {
            return Ok(false);
        }
        if self.order.len() >= QUARANTINE_CAP {
            return Err(ServerError::QuarantineFull);
        }
        self.set.insert(key);
        self.order.push(key);
        Ok(true)
    }

    /// Drops every key added after the first `len` — the rollback of one
    /// rejected block's additions.
    pub(crate) fn truncate(&mut self, len: usize) {
        for k in self.order.drain(len.min(self.order.len())..) {
            self.set.remove(&k);
        }
    }

    /// The wire body `GET /quarantine` serves.
    pub fn encode(&self) -> Vec<u8> {
        risepir_proto::encode_quarantine(&self.order)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(i: u8) -> AddressHash {
        [i; 32]
    }

    #[test]
    fn insert_dedups_caps_and_truncates_in_order() {
        let mut q = Quarantine::new();
        assert!(q.insert(key(1)).unwrap());
        assert!(!q.insert(key(1)).unwrap(), "a repeat is not a new entry");
        assert!(q.insert(key(2)).unwrap());
        assert!(q.insert(key(3)).unwrap());
        assert_eq!(q.keys(), &[key(1), key(2), key(3)]);
        q.truncate(1);
        assert_eq!(q.keys(), &[key(1)]);
        assert!(!q.contains(&key(2)) && q.contains(&key(1)));
        // Truncating past the end is a no-op.
        q.truncate(99);
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn the_cap_refuses_a_new_key_but_not_a_repeat() {
        let mut q = Quarantine::new();
        for i in 0..QUARANTINE_CAP {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&(i as u64).to_le_bytes());
            q.insert(k).unwrap();
        }
        assert_eq!(q.insert(key(0xff)), Err(ServerError::QuarantineFull));
        assert_eq!(q.len(), QUARANTINE_CAP);
        let first = q.keys()[0];
        assert_eq!(q.insert(first), Ok(false));
    }
}
