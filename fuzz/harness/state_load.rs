//! `RPST3` state-file loader (and the by-name refusal of legacy
//! `RPST1`/`RPST2`) under adversarial bytes.
//!
//! The whole-file checksum is unkeyed, but a *fuzzer* cannot satisfy it: a
//! mutated file passes it with probability 2^-64, so everything after it
//! (`assemble`, `from_cells`, `Server::from_parts`, `expand_hint_material`)
//! was unreachable (#78). The first input byte therefore selects a mode:
//!
//! - **raw** (bit 0 clear): the rest is the file as given, so truncation,
//!   trailer and checksum handling stay covered;
//! - **sealed** (bit 0 set): the rest is the file *minus* its trailing
//!   checksum, and the harness appends the correct xxh3 itself, so the
//!   parser behind the checksum is what the fuzzer is actually mutating.
//!   This changes nothing in production: the same `load_bytes` runs, on a
//!   file anyone able to write it could equally have produced.
//!
//! Oracle: no panic and no abort on any input (libFuzzer's RSS limit turns
//! an oversized allocation into a crash); and a file that does load carries
//! the digest of its own bytes and exactly the cell count its geometry
//! implies.

use risepir_rpc::state::load_bytes;

use super::fixture;

pub fn run(data: &[u8]) {
    let [mode, rest @ ..] = data else { return };
    let sealed;
    let file: &[u8] = if mode & 1 == 0 {
        rest
    } else {
        sealed = fixture::seal(rest);
        &sealed
    };

    let config = ikpir_common::SimpleConfig::with_lwe_dim(256);
    if let Ok(loaded) = load_bytes(file, config, &fixture::codec()) {
        let digest = xxhash_rust::xxh3::xxh3_64(&file[..file.len() - 8]);
        assert_eq!(loaded.digest, digest, "digest is the xxh3 of the file body");
        let params = loaded.server.setup().params;
        assert_eq!(
            loaded.server.cells().len() as u64,
            fixture::cells_len(&params),
            "cell count is what the geometry implies"
        );
    }
}
