//! Journal replay onto a tiny real state under adversarial records — see
//! `harness/journal_replay.rs`.

#![no_main]

#[path = "../harness/mod.rs"]
mod harness;

libfuzzer_sys::fuzz_target!(|data: &[u8]| harness::journal_replay::run(data));
