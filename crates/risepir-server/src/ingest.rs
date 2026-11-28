//! Bootstrap ingest through the verified path (ADR-0056, issue #54).
//!
//! The snapshot ingest used to call the store's raw `insert` per row and
//! `die` on any error. Raw `insert` writes an *identity alias* of an
//! earlier row into a second slot (a later `DuplicateTag`), and a
//! grind-forced `TableFull` killed the bootstrap — so an attacker who could
//! make the chain hold such keys could block a re-bootstrap forever.
//! [`ingest_insert`] runs each row through the same `locate` scan the apply
//! path uses: a row that cannot be placed or identified is **quarantined**
//! (bounded by [`crate::QUARANTINE_CAP`]) instead.
//!
//! An alias row is detected because `locate` finds the *earlier* row's slot
//! as its own. The earlier key is not recorded as quarantined — its slot
//! still holds its own balance, so reads of it stay correct; only the later
//! key, whose read would return the other's balance, is withheld.

use risepir_proto::{AddressHash, Balance, ValueCodec};
use segmented_cuckoo::{CuckooError, CuckooKVStore, IndexScheme, SchemeMeta};

use crate::verified::{self, Located};
use crate::{Quarantine, ServerError};

/// What [`ingest_insert`] did with one row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngestOutcome {
    /// The row was placed in the store.
    Inserted,
    /// The row was added to (or already was in) the quarantine set; the
    /// store is unchanged.
    Quarantined,
}

/// Inserts `(key, balance)` into a store being bootstrapped, or quarantines
/// the key if it cannot be placed (`TableFull`) or identified (an alias of
/// an earlier row, `DuplicateTag`).
///
/// # Errors
///
/// [`ServerError::Encode`] for an unencodable balance;
/// [`ServerError::QuarantineFull`] when the key would exceed the cap;
/// [`ServerError::CorruptStoredValue`] / [`ServerError::Store`] for a store
/// fault. The store is unchanged on every error.
pub fn ingest_insert<S: IndexScheme + SchemeMeta>(
    store: &mut CuckooKVStore<S>,
    codec: &ValueCodec,
    key: &AddressHash,
    balance: Balance,
    quarantine: &mut Quarantine,
) -> Result<IngestOutcome, ServerError> {
    if quarantine.contains(key) {
        return Ok(IngestOutcome::Quarantined);
    }
    let encoded = codec.encode(key, balance).map_err(ServerError::Encode)?;
    match verified::locate(store, codec, key) {
        Located::Absent { .. } => match store.insert(key, &encoded) {
            Ok(()) => Ok(IngestOutcome::Inserted),
            Err(CuckooError::TableFull) => {
                quarantine.insert(*key)?;
                Ok(IngestOutcome::Quarantined)
            }
            Err(e) => Err(ServerError::Store(format!("{e:?}"))),
        },
        // Same fp + key_tag as an existing slot: an alias (or a repeated
        // row). Writing would silently overwrite or duplicate that slot.
        Located::Own { .. } | Located::DuplicateTag => {
            quarantine.insert(*key)?;
            Ok(IngestOutcome::Quarantined)
        }
        Located::Corrupt => Err(ServerError::CorruptStoredValue),
    }
}
