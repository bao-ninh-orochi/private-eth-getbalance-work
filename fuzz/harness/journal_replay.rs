//! Journal replay under adversarial records: the code that applies
//! untrusted deltas onto the live cell array and the hint,
//! `replay_journal_onto` (and, inside it, `apply_delta_in_place` and
//! `server_patch_hint`), driven on a tiny real [`RawState`] (#78).
//!
//! The journal is built by the real encoders around a header that matches
//! the base, so the reader hands every record to the replay loop, as it does
//! when an operator-supplied journal sits beside a matching state file. The
//! fuzz bytes steer *what the records say*, as structured deltas rather than
//! opaque payload bytes (the payload codec is `journal_scan`'s and
//! `proto_block_delta`'s job):
//!
//! ```text
//! record*  :=  flags:u8 ‖ num_items_after:u8 ‖ per segment { rows:u8 ‖ rows × row }
//! row      :=  row:u8 ‖ cells:u8 ‖ cells × (offset:u8 ‖ delta:i16)
//! ```
//!
//! Every index is reduced modulo "one past the legal maximum", so legal and
//! out-of-range values (a row past the segment, an offset past the row, a
//! delta that takes a cell below 0 or to `2^plaintext_bits`, an item count
//! above the slot count) all occur. `flags & 1` makes a record skip a height.
//!
//! Oracle: no panic; and on `Ok` every cell is still below
//! `2^plaintext_bits`, the item count is at most the slot count, the block is
//! the base's plus the records applied, the hint shapes are unchanged, and
//! the tail respects the ring capacity.

use risepir_rpc::journal::{encode_header, encode_record, JournalReader};
use risepir_rpc::state::{load_raw_bytes, replay_journal_onto, RestoreError};

use super::fixture::{self, Cur};

const MAX_RECORDS: usize = 8;
const RING: usize = 3;

pub fn run(data: &[u8]) {
    let _ = replay(data);
}

/// [`run`], reporting how many records were replayed (`Err` is an
/// apply-time refusal) — what the seed test pins.
pub fn replay(data: &[u8]) -> Result<u64, RestoreError> {
    static FILE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let file = FILE.get_or_init(fixture::fixture_state_file);
    // A fresh parse per input: the replay mutates it.
    let mut raw = load_raw_bytes(file, &fixture::codec()).expect("the fixture state file loads");

    let params = raw.setup.params;
    let plaintext_bits = params.plaintext_bits;
    let arity = params.arity();
    let segment_size = u64::from(params.segment_size());
    let row_width = u64::from(params.bucket_size * params.cells_per_slot());
    let slots = u64::from(params.num_buckets) * u64::from(params.bucket_size);
    let modulus = 1i64 << plaintext_bits;
    let base_block = raw.setup.block;
    let hint_shape: Vec<usize> = raw.setup.hints.iter().map(|h| h.data.len()).collect();

    let mut journal = encode_header(raw.digest, base_block).to_vec();
    let mut cur = Cur(data);
    let mut height = base_block;
    let mut framed = 0u64;
    'records: for _ in 0..MAX_RECORDS {
        let (Some(flags), Some(items)) = (cur.u8(), cur.u8()) else {
            break;
        };
        height += if flags & 1 == 0 { 1 } else { 2 };
        let num_items_after = u64::from(items) % (slots + 2);
        let mut per_segment = Vec::with_capacity(arity);
        for _ in 0..arity {
            let Some(rows) = cur.u8() else { break 'records };
            let mut seg = Vec::new();
            for _ in 0..rows % 3 {
                let (Some(row), Some(cells)) = (cur.u8(), cur.u8()) else {
                    break 'records;
                };
                let mut edits = Vec::new();
                for _ in 0..cells % 4 {
                    let (Some(offset), Some(delta)) = (cur.u8(), cur.u16()) else {
                        break 'records;
                    };
                    edits.push((
                        (u64::from(offset) % (row_width + 1)) as u16,
                        i64::from(delta as i16) % modulus,
                    ));
                }
                seg.push((((u64::from(row)) % (segment_size + 1)) as u32, edits));
            }
            per_segment.push(seg);
        }
        let delta = risepir_proto::BlockDelta {
            block: height,
            per_segment,
        };
        let payload = risepir_proto::codec::encode_block_delta(&delta, plaintext_bits);
        journal.extend_from_slice(&encode_record(num_items_after, &payload).expect("small"));
        framed += 1;
    }

    let (_, mut reader) = JournalReader::open(
        journal.as_slice(),
        journal.len() as u64,
        plaintext_bits,
        arity as u32,
        None,
    )
    .expect("the harness header is well formed");

    match replay_journal_onto(&mut raw, &mut reader, RING) {
        Ok(done) => {
            assert!(done.replayed <= framed);
            assert!(done.tail.len() <= RING && done.tail.len() as u64 <= done.replayed);
            assert_eq!(raw.setup.block, base_block + done.replayed);
            assert!(raw.num_items <= slots, "item count exceeds the slot count");
            assert!(
                raw.cells.iter().all(|&c| i64::from(c) < modulus),
                "a replayed cell left [0, 2^plaintext_bits)"
            );
            assert_eq!(raw.cells.len() as u64, fixture::cells_len(&params));
            let after: Vec<usize> = raw.setup.hints.iter().map(|h| h.data.len()).collect();
            assert_eq!(after, hint_shape, "replay changed a hint's shape");
            Ok(done.replayed)
        }
        Err(RestoreError::ApplyFailure(m)) => Err(RestoreError::ApplyFailure(m)),
        Err(other) => panic!("replay may only fail with ApplyFailure, got {other}"),
    }
}
