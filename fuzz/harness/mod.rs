//! The core of every fuzz target that needs more than a decoder call, as
//! plain functions over `&[u8]` (#78).
//!
//! Each `fuzz/fuzz_targets/<name>.rs` is a one-line `fuzz_target!` around
//! `harness::<name>::run`, and `crates/risepir-rpc/tests/fuzz_seeds.rs`
//! includes this very file (`#[path]`) to run the same `run` functions over
//! the committed seed corpus (`fuzz/seeds/`) in a plain `cargo test`, so the
//! seeds and the harnesses cannot rot without nightly or `cargo-fuzz`.
//!
//! The harnesses use only dependencies `fuzz/Cargo.toml` and
//! `risepir-rpc` both have, and no `libfuzzer_sys` item, for that reason.
#![allow(dead_code)]

pub mod fixture;
pub mod journal_replay;
pub mod journal_scan;
pub mod state_load;
