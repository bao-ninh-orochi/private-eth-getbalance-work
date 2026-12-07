//! A tiny, deterministic, structurally valid `RPST3` state file, and the
//! helpers the harnesses and the seed generator share.
//!
//! Deterministic on purpose: no RNG, so the committed seeds regenerate
//! byte-for-byte and `fuzz_seeds.rs` can check they are current. The
//! construction mirrors `state.rs`'s own test fixture (backend params
//! re-derived from the geometry the way `server_setup` does), at the
//! smallest legal size and `lwe_dim = 4`, so a whole file is a few KB.

use ikpir_common::backend::simple::{SimpleHint, SimpleParams, SimpleServerParams};
use risepir_http::wire;
use risepir_proto::{Backend, Geometry, ValueCodec};
use risepir_server::SetupBundle;
use segmented_cuckoo::{CuckooParams, SchemeKind};

/// Smallest legal bucket count: a power of two `>= 2`, and one segment row
/// per bucket-pair (arity 2).
pub const SMALL_BUCKETS: u32 = 4;
/// Tiny LWE dimension: the hint is `LWE_DIM x reshape_row_width` words.
pub const LWE_DIM: u32 = 4;

pub fn codec() -> ValueCodec {
    ValueCodec {
        key_tag_bits: 32,
        balance_bits: 96,
        checksum_bits: 16,
    }
}

/// The geometry this binary derives at `num_buckets` (never hand-written, so
/// it tracks the selector). Bucket size and fingerprint width are the
/// deployment's, as in `fuzz/fuzz_targets/proto_block_delta.rs`.
pub fn params_at(num_buckets: u32) -> CuckooParams {
    let geom = Geometry::for_num_buckets(num_buckets, 2, 4, 32, &codec(), Backend::Simple)
        .expect("fixture geometry must be derivable");
    CuckooParams {
        scheme_kind: SchemeKind::Segmented2ary,
        num_buckets: geom.num_buckets,
        bucket_size: geom.bucket_size,
        fingerprint_bits: geom.fingerprint_bits,
        value_bits: geom.value_bits,
        plaintext_bits: geom.plaintext_bits,
    }
}

pub fn cells_len(params: &CuckooParams) -> u64 {
    u64::from(params.num_buckets)
        * u64::from(params.bucket_size)
        * u64::from(params.cells_per_slot())
}

/// A deterministic non-trivial cell pattern, every cell `< 2^plaintext_bits`
/// (so a replayed delta can move it in both directions).
pub fn pattern_cells(params: &CuckooParams) -> Vec<u32> {
    let p = 1u64 << params.plaintext_bits;
    (0..cells_len(params))
        .map(|i| ((i * 37 + 11) % p) as u32)
        .collect()
}

/// The setup bundle a consistent state file carries.
pub fn setup_bundle(
    params: CuckooParams,
    block: u64,
) -> SetupBundle<ikpir_common::SimplePirBackend> {
    let n_rows = params.segment_size();
    let row_width = params.bucket_size * params.cells_per_slot();
    let (k, reshape_rows, reshape_row_width) =
        risepir_proto::try_reshape_dims(n_rows, row_width).expect("fixture reshape");
    let backend_params: Vec<SimpleServerParams> = (0..params.arity())
        .map(|i| SimpleServerParams {
            params: SimpleParams::new(
                LWE_DIM,
                params.plaintext_bits,
                SimpleParams::DEFAULT_SIGMA,
                [i as u8; 16],
            ),
            n_rows,
            row_width,
            k,
            reshape_rows,
            reshape_row_width,
        })
        .collect();
    let hints = backend_params
        .iter()
        .enumerate()
        .map(|(i, sp)| SimpleHint {
            data: (0..u64::from(sp.params.lwe_dim) * u64::from(sp.reshape_row_width))
                .map(|j| (i as u32) * 1_000 + j as u32)
                .collect(),
        })
        .collect();
    SetupBundle {
        params,
        backend_params,
        hints,
        block,
    }
}

/// A state file *without* its trailing whole-file checksum — the "body" the
/// sealed fuzz mode mutates. `cells_len_claim` is written into the
/// `cells_len` field as given (a seed that disagrees with `cells.len()` sits
/// right beside the loader's tail check).
pub fn state_body(
    complete: bool,
    num_items: u64,
    block: u64,
    params: CuckooParams,
    cells: &[u32],
    cells_len_claim: u64,
) -> Vec<u8> {
    let c = codec();
    let setup = wire::encode_setup(&setup_bundle(params, block));
    let mut out = Vec::new();
    out.extend_from_slice(b"RPST3");
    out.push(u8::from(complete));
    for w in [c.key_tag_bits, c.balance_bits, c.checksum_bits] {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out.extend_from_slice(&num_items.to_le_bytes());
    out.extend_from_slice(&(setup.len() as u64).to_le_bytes());
    out.extend_from_slice(&setup);
    out.extend_from_slice(&cells_len_claim.to_le_bytes());
    for cell in cells {
        out.extend_from_slice(&cell.to_le_bytes());
    }
    out
}

/// `body` followed by its xxh3-64 — what anyone able to write the file can
/// produce, the checksum being unkeyed.
pub fn seal(body: &[u8]) -> Vec<u8> {
    let mut out = body.to_vec();
    out.extend_from_slice(&xxhash_rust::xxh3::xxh3_64(body).to_le_bytes());
    out
}

/// The complete, sealed fixture state file `journal_replay` loads each run.
pub fn fixture_state_file() -> Vec<u8> {
    let params = params_at(SMALL_BUCKETS);
    let cells = pattern_cells(&params);
    seal(&state_body(
        true,
        3,
        100,
        params,
        &cells,
        cells_len(&params),
    ))
}

/// A cursor that hands out fuzz bytes and reports exhaustion as `None`, so a
/// harness decides what a short input means instead of padding with zeros.
pub struct Cur<'a>(pub &'a [u8]);

impl<'a> Cur<'a> {
    pub fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    /// Everything not yet consumed.
    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
}
