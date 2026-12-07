//! `BlockDelta` decoder under adversarial bytes: `GET /delta/{block}` and
//! `GET /sync` responses are fetched by every client from a server it does
//! not have to trust (threat model §4.2), and the delta stream is the
//! payload a hostile CDN or on-path attacker would tamper with.
//!
//! The first two input bytes steer `plaintext_bits` (1..=31, the range
//! `Geometry` can produce) and arity (2..=4, the real `SchemeKind`
//! arities), so the `|Δ| < p` wire bound is exercised at every plaintext
//! width, not one.
//!
//! Second property (ADR-0062, #59): a delta the codec accepts is then
//! offered to a real `RisePirClient` over a small deployment. `ingest_delta`
//! must never panic; it accepts exactly the deltas whose every row is below
//! the segment size and every offset below the row width (an out-of-range
//! one is an error that changes nothing); and an accepted delta must fold
//! into the hint (`collect_garbage`) without panicking.

#![no_main]

use std::sync::OnceLock;

use ikpir_common::{SimpleConfig, SimplePirBackend};
use libfuzzer_sys::fuzz_target;
use risepir_client::RisePirClient;
use risepir_proto::codec::{decode_block_delta, encode_block_delta};
use risepir_proto::{Backend, BlockDelta, Geometry, ValueCodec};
use risepir_server::{RisePirServer, SetupBundle};
use segmented_cuckoo::{Segmented2aryCuckooKVStore, Segmented2aryScheme};

const ARITY: u32 = 2;
/// Small: the property is dimension-independent and a client is rebuilt per
/// input.
const LWE_DIM: u32 = 64;

fn value_codec() -> ValueCodec {
    ValueCodec {
        key_tag_bits: 32,
        balance_bits: 96,
        checksum_bits: 16,
    }
}

type Server = RisePirServer<Segmented2aryScheme, SimplePirBackend>;

fn server() -> &'static (Server, u32, u32, u32) {
    static S: OnceLock<(Server, u32, u32, u32)> = OnceLock::new();
    S.get_or_init(|| {
        let codec = value_codec();
        let geom =
            Geometry::for_accounts(200, ARITY, 4, 32, &codec, Backend::Simple).expect("geometry");
        let store = Segmented2aryCuckooKVStore::new(
            geom.num_buckets,
            geom.bucket_size,
            geom.fingerprint_bits,
            geom.value_bits,
            geom.plaintext_bits,
        )
        .expect("store");
        let srv = RisePirServer::new(store, SimpleConfig::with_lwe_dim(LWE_DIM), codec, 0);
        let p = srv.params();
        let (segment_size, row_width, pb) = (
            p.segment_size(),
            p.bucket_size * p.cells_per_slot(),
            p.plaintext_bits,
        );
        (srv, segment_size, row_width, pb)
    })
}

fn in_bounds(d: &BlockDelta, segment_size: u32, row_width: u32) -> bool {
    d.per_segment.iter().all(|rows| {
        rows.iter().all(|(row, cells)| {
            *row < segment_size && cells.iter().all(|(off, _)| u32::from(*off) < row_width)
        })
    })
}

fuzz_target!(|data: &[u8]| {
    let [b0, b1, rest @ ..] = data else { return };
    let plaintext_bits = u32::from(b0 % 31) + 1;
    let arity = u32::from(b1 % 3) + 2;

    if let Ok(delta) = decode_block_delta(rest, plaintext_bits, arity) {
        let canonical = encode_block_delta(&delta, plaintext_bits);
        let again = decode_block_delta(&canonical, plaintext_bits, arity)
            .expect("canonical encoding must decode");
        assert_eq!(
            encode_block_delta(&again, plaintext_bits),
            canonical,
            "decode/encode must be idempotent"
        );
    }

    // The ingest half: the deployment's own arity and plaintext width.
    let (srv, segment_size, row_width, pb) = server();
    let Ok(delta) = decode_block_delta(data, *pb, ARITY) else {
        return;
    };
    let bundle: SetupBundle<SimplePirBackend> = srv.setup();
    let mut client = RisePirClient::from_setup(bundle, value_codec());
    let result = client.ingest_delta(&delta);
    if in_bounds(&delta, *segment_size, *row_width) {
        if delta.block > client.pinned_block() {
            result.expect("an in-bounds delta for a later block must ingest");
            client
                .collect_garbage(delta.block)
                .expect("folding the accepted delta into the hint");
        }
    } else {
        assert!(result.is_err(), "an out-of-range delta must be rejected");
        assert_eq!(
            client.delta_cells(),
            0,
            "a rejected delta must change nothing"
        );
    }
});
