//! `RPST3` state-file loader under adversarial bytes, in raw and sealed
//! (checksum-correct) modes — see `harness/state_load.rs`.

#![no_main]

#[path = "../harness/mod.rs"]
mod harness;

libfuzzer_sys::fuzz_target!(|data: &[u8]| harness::state_load::run(data));
