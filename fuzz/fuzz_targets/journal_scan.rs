//! `RPJL1` delta-journal reader under adversarial bytes, raw and framed with
//! the real encoders — see `harness/journal_scan.rs`.

#![no_main]

#[path = "../harness/mod.rs"]
mod harness;

libfuzzer_sys::fuzz_target!(|data: &[u8]| harness::journal_scan::run(data));
