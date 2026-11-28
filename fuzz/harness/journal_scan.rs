//! `RPJL1` delta-journal reader under adversarial bytes (ADR-0026). A
//! corrupt, truncated, or hostile journal must never panic or OOM; the
//! reader must *stop* — never error the whole read — at the first invalid
//! record and say why, streaming one record at a time.
//!
//! Both checksums are unkeyed but unguessable by a fuzzer (2^-64 each), so
//! raw bytes never got past the header, let alone to the record decoder or
//! the height-continuity check (#78). The first input byte selects a mode:
//!
//! - **raw** (bit 0 clear): the rest is the journal as given;
//! - **framed** (bit 0 set): the rest is parsed as
//!   `base_digest:u64 ‖ base_block selector ‖ records…`, each record
//!   `num_items_after:u64 ‖ len:u16 ‖ len payload bytes`, and the harness
//!   builds the journal with the real encoders
//!   ([`risepir_rpc::journal::encode_header`] / [`encode_record`]), so both
//!   checksums are right and the payload bytes reach the delta decoder
//!   as-is. Leftover bytes become a torn tail.
//!
//! `base_block` selector: 1 gives `u64::MAX`, 2 gives `u64::MAX - 1`, 3 reads
//! a `u64`, anything else gives `0` — the first record must then carry block
//! `1`, which is what the seeds do.
//!
//! [`encode_record`]: risepir_rpc::journal::encode_record

use risepir_rpc::journal::{encode_header, encode_record, JournalReader, ScanStop};

use super::fixture::Cur;

/// Fixed geometry constants: the journal format does not carry
/// `plaintext_bits`/arity itself (the caller supplies them from the base's
/// own setup), so any fixed valid pair exercises the decoder's hostile-input
/// handling as thoroughly as a real deployment's would. `PLAINTEXT_BITS`
/// matches the seeds.
pub const PLAINTEXT_BITS: u32 = 8;
pub const ARITY: u32 = 2;
/// At most this many framed records per input.
const MAX_RECORDS: usize = 8;

/// The journal `data` frames in framed mode.
pub fn frame(data: &[u8]) -> Vec<u8> {
    let mut cur = Cur(data);
    let base_digest = cur.u64().unwrap_or(0);
    let base_block = match cur.u8().unwrap_or(0) & 3 {
        1 => u64::MAX,
        2 => u64::MAX - 1,
        3 => cur.u64().unwrap_or(0),
        _ => 0,
    };
    let mut journal = encode_header(base_digest, base_block).to_vec();
    for _ in 0..MAX_RECORDS {
        let mut probe = Cur(cur.0);
        let (Some(num_items_after), Some(len)) = (probe.u64(), probe.u16()) else {
            break;
        };
        let Some(payload) = probe.take(usize::from(len)) else {
            break;
        };
        cur.0 = probe.0;
        journal.extend_from_slice(
            &encode_record(num_items_after, payload).expect("a u16-sized payload fits"),
        );
    }
    // Whatever is left is a torn tail.
    journal.extend_from_slice(cur.rest());
    journal
}

pub fn run(data: &[u8]) {
    scan(data);
}

/// [`run`], reporting how many records were valid and why the scan stopped
/// (`None` if the header was refused) — what the seed test pins.
pub fn scan(data: &[u8]) -> Option<(u64, ScanStop)> {
    let [mode, rest @ ..] = data else { return None };
    let framed;
    let journal: &[u8] = if mode & 1 == 0 {
        rest
    } else {
        framed = frame(rest);
        &framed
    };

    let Ok((header, mut reader)) =
        JournalReader::open(journal, journal.len() as u64, PLAINTEXT_BITS, ARITY)
    else {
        return None;
    };
    // Drain the whole scan, one record at a time, until it stops (clean EOF
    // or the first invalid record — never a panic or an unbounded
    // allocation either way), checking the invariants the reader documents.
    let mut prev_end = reader.valid_end_offset();
    let mut prev_height = reader.last_valid_height();
    assert_eq!(prev_height, header.base_block);
    let mut records = 0u64;
    for rec in reader.by_ref() {
        records += 1;
        assert!(rec.end_offset > prev_end, "records advance the offset");
        assert!(
            rec.end_offset <= journal.len() as u64,
            "a record ends inside the file"
        );
        assert_eq!(rec.delta.block, prev_height + 1, "heights are contiguous");
        prev_end = rec.end_offset;
        prev_height = rec.delta.block;
    }
    assert_eq!(reader.valid_end_offset(), prev_end);
    assert_eq!(reader.last_valid_height(), prev_height);
    let stop = reader
        .stop()
        .cloned()
        .expect("stop() is populated once iteration has ended");
    match &stop {
        ScanStop::Eof => assert_eq!(
            prev_end,
            journal.len() as u64,
            "a clean EOF consumed the whole file"
        ),
        ScanStop::Invalid { offset, .. } => assert_eq!(*offset, prev_end),
    }
    Some((records, stop))
}
