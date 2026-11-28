//! #78: the state-file loader must reject a hostile file *before* sizing any
//! allocation from a count the file itself declares.
//!
//! Two hand-built files, both with a correct whole-file checksum where one is
//! needed (the checksum is an unkeyed xxh3, so anyone who can write the file
//! can produce it):
//!
//! 1. a geometry-consistent header with `num_buckets = 2^23` that simply
//!    stops after the `cells_len` field. Unpatched, the loader asked the
//!    allocator for `cells_len * 4` bytes (about 2.4 GB here, about 0.9 TB at
//!    `num_buckets = 2^31`, where the process aborts) before it noticed the
//!    file was a few hundred KB long;
//! 2. a small, valid-looking file whose setup section declares `reshape_rows`
//!    and `lwe_dim` that make `Server::from_parts` expand a 2^27-cell public
//!    matrix `A` from a zero-length hint.
//!
//! Why one integration binary with a lock: `alloc_tracker`'s recording flag
//! and maximum are process-wide statics, and this binary's tests run on
//! parallel threads, so each test holds `RECORDING` for its measured window.

use std::sync::Mutex;

use alloc_tracker::{max_single_alloc, start_recording, stop_recording, TrackingAllocator};
use ikpir_common::backend::simple::{SimpleHint, SimpleParams, SimpleServerParams};
use ikpir_common::SimpleConfig;
use risepir_http::wire;
use risepir_proto::{try_reshape_dims, Backend, Geometry, ValueCodec};
use risepir_rpc::state::{self, StateError};
use risepir_server::SetupBundle;
use segmented_cuckoo::{CuckooParams, SchemeKind};

#[global_allocator]
static GLOBAL: TrackingAllocator = TrackingAllocator;

static RECORDING: Mutex<()> = Mutex::new(());

/// No single allocation the loader makes for these files may reach this.
const LIMIT: usize = 1 << 20;

fn codec() -> ValueCodec {
    ValueCodec {
        key_tag_bits: 32,
        balance_bits: 96,
        checksum_bits: 16,
    }
}

/// The deployed geometry at `num_buckets` (derived, never hand-written).
fn params_at(num_buckets: u32) -> CuckooParams {
    let g = Geometry::for_num_buckets(num_buckets, 2, 4, 32, &codec(), Backend::Simple).unwrap();
    CuckooParams {
        scheme_kind: SchemeKind::Segmented2ary,
        num_buckets: g.num_buckets,
        bucket_size: g.bucket_size,
        fingerprint_bits: g.fingerprint_bits,
        value_bits: g.value_bits,
        plaintext_bits: g.plaintext_bits,
    }
}

/// Backend params consistent with `params`, at `lwe_dim`.
fn backend_for(params: &CuckooParams, lwe_dim: u32) -> Vec<SimpleServerParams> {
    let n_rows = params.num_buckets / 2;
    let row_width = params.bucket_size * params.cells_per_slot();
    let (k, reshape_rows, reshape_row_width) = try_reshape_dims(n_rows, row_width).unwrap();
    (0..2)
        .map(|i| SimpleServerParams {
            params: SimpleParams::new(
                lwe_dim,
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
        .collect()
}

/// Everything up to and including the `cells_len` field.
fn header_through_cells_len(params: CuckooParams, backend: Vec<SimpleServerParams>) -> Vec<u8> {
    let hints = backend
        .iter()
        .map(|sp| SimpleHint {
            data: vec![0; sp.params.lwe_dim as usize * sp.reshape_row_width as usize],
        })
        .collect();
    let setup = wire::encode_setup(&SetupBundle {
        params,
        backend_params: backend,
        hints,
        block: 0,
    });
    let c = codec();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"RPST3");
    bytes.push(1);
    for w in [c.key_tag_bits, c.balance_bits, c.checksum_bits] {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    bytes.extend_from_slice(&0u64.to_le_bytes()); // num_items
    bytes.extend_from_slice(&(setup.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&setup);
    let cells_len = u64::from(params.num_buckets)
        * u64::from(params.bucket_size)
        * u64::from(params.cells_per_slot());
    bytes.extend_from_slice(&cells_len.to_le_bytes());
    bytes
}

fn measured_load(bytes: &[u8]) -> (Result<(), StateError>, usize) {
    let _guard = RECORDING.lock().unwrap_or_else(|e| e.into_inner());
    start_recording();
    let result = state::load_bytes(bytes, SimpleConfig::with_lwe_dim(256), &codec()).map(|_| ());
    stop_recording();
    (result, max_single_alloc())
}

#[test]
fn tiny_file_with_huge_consistent_num_buckets_is_rejected_before_allocating() {
    let params = params_at(1 << 23);
    let head = header_through_cells_len(params, backend_for(&params, 1));
    assert!(head.len() < 1 << 20, "the crafted file is small");

    // Stopping right after `cells_len` is caught by the setup-length bound
    // (no room is left for the checksum); with eight bytes standing in for
    // a checksum the file reaches the cells-length check itself.
    for (extra, expected) in [(0usize, "remaining size"), (8, "implies a tail")] {
        let mut bytes = head.clone();
        bytes.resize(bytes.len() + extra, 0);
        let (result, biggest) = measured_load(&bytes);
        match result {
            Err(StateError::Corrupt(msg)) => assert!(msg.contains(expected), "{msg}"),
            Err(other) => panic!("must be a Corrupt rejection, got {other}"),
            Ok(()) => panic!("a file that stops after cells_len must not load"),
        }
        assert!(
            biggest < LIMIT,
            "the loader made a {biggest}-byte allocation for a {}-byte file",
            bytes.len()
        );
    }
}

#[test]
fn hostile_backend_params_are_rejected_before_a_is_allocated() {
    let params = params_at(128);
    let mut backend = backend_for(&params, 1);
    for sp in &mut backend {
        sp.params = SimpleParams::new(
            1 << 14,
            params.plaintext_bits,
            SimpleParams::DEFAULT_SIGMA,
            sp.params.seed,
        );
        sp.reshape_rows = 1 << 13;
        sp.reshape_row_width = 0; // zero-length hint: nothing ties R x lwe_dim to the file
    }
    let mut bytes = header_through_cells_len(params, backend);
    let cells = 128 * 4 * params.cells_per_slot() as usize;
    bytes.resize(bytes.len() + cells * 4 + 8, 0);
    let n = bytes.len();
    let digest = xxhash_rust::xxh3::xxh3_64(&bytes[..n - 8]);
    bytes[n - 8..].copy_from_slice(&digest.to_le_bytes());

    let (result, biggest) = measured_load(&bytes);
    match result {
        Err(StateError::Corrupt(msg)) => assert!(msg.contains("backend params"), "{msg}"),
        Err(other) => panic!("must be a Corrupt rejection, got {other}"),
        Ok(()) => panic!("a file whose params ask for a 512 MiB matrix must not load"),
    }
    assert!(
        biggest < LIMIT,
        "the loader made a {biggest}-byte allocation for a {}-byte file",
        bytes.len()
    );
}
