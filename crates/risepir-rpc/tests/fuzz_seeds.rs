//! The committed fuzz seed corpus (`fuzz/seeds/<target>/`, #78): how it is
//! generated, that it is current, and that every seed runs through its
//! target's harness without panicking, in a plain `cargo test` (no nightly,
//! no `cargo-fuzz`).
//!
//! Regenerate after changing a wire/file format or a harness's input layout:
//!
//! ```text
//! cargo test -p risepir-rpc --test fuzz_seeds -- --ignored regenerate_seeds
//! ```
//!
//! The generator is deterministic (no RNG anywhere: the state fixture's `A`
//! seeds and hints are fixed), so it reproduces the committed bytes exactly
//! and `committed_seeds_are_current` fails, naming the file, the moment an
//! encoder drifts from what is checked in.
//!
//! The harnesses are the very files the fuzz targets compile
//! (`fuzz/harness/`), included by path, so this test and the nightly job
//! exercise the same code.

#[path = "../../../fuzz/harness/mod.rs"]
mod harness;

use std::path::{Path, PathBuf};

use harness::fixture::{self, SMALL_BUCKETS};
use ikpir_common::backend::simple::{SimpleQuery, SimpleResponse};
use risepir_http::wire;
use risepir_proto::codec::encode_block_delta;
use risepir_proto::{Backend, BlockDelta, Geometry};
use risepir_rpc::journal::{encode_header, encode_record, ScanStop};
use risepir_rpc::state::{load_bytes, RestoreError};

fn seeds_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds")
}

/// One generated seed: `(target, file name, bytes)`.
type Seed = (&'static str, &'static str, Vec<u8>);

// ── state_load ──────────────────────────────────────────────────────────

/// `[mode] ‖ body`: mode 1 = sealed (the harness appends the checksum).
fn sealed(body: Vec<u8>) -> Vec<u8> {
    [&[1u8][..], &body].concat()
}

fn state_seeds() -> Vec<Seed> {
    let params = fixture::params_at(SMALL_BUCKETS);
    let zeros = vec![0u32; fixture::cells_len(&params) as usize];
    let pattern = fixture::pattern_cells(&params);
    let len = fixture::cells_len(&params);

    let big = fixture::params_at(1 << 10);
    let big_cells = vec![0u32; 16];

    vec![
        (
            "state_load",
            "sealed-complete-empty",
            sealed(fixture::state_body(true, 0, 0, params, &zeros, len)),
        ),
        (
            "state_load",
            "sealed-partial",
            sealed(fixture::state_body(false, 0, 0, params, &zeros, len)),
        ),
        (
            "state_load",
            "sealed-with-items",
            sealed(fixture::state_body(true, 3, 100, params, &pattern, len)),
        ),
        // Right beside the allocation bound: a header that declares a large
        // geometry (and the cell count it implies) over a file with 16 cells.
        (
            "state_load",
            "sealed-large-geometry-short-cells",
            sealed(fixture::state_body(
                true,
                0,
                0,
                big,
                &big_cells,
                fixture::cells_len(&big),
            )),
        ),
        // Raw mode: the whole file, checksum included.
        (
            "state_load",
            "raw-complete",
            [
                &[0u8][..],
                &fixture::seal(&fixture::state_body(true, 3, 100, params, &pattern, len)),
            ]
            .concat(),
        ),
    ]
}

// ── journal_scan ────────────────────────────────────────────────────────

const SCAN_PB: u32 = harness::journal_scan::PLAINTEXT_BITS;

fn scan_delta(block: u64, magnitude: i64) -> Vec<u8> {
    encode_block_delta(
        &BlockDelta {
            block,
            per_segment: vec![vec![(0, vec![(0, magnitude), (3, -magnitude)])], vec![]],
        },
        SCAN_PB,
    )
}

/// A raw journal: header at `(digest, base_block)` then `n` records.
fn scan_raw_journal(n: u64) -> Vec<u8> {
    let mut j = encode_header(0xD1CE, 0).to_vec();
    for b in 1..=n {
        j.extend_from_slice(&encode_record(10 + b, &scan_delta(b, b as i64)).unwrap());
    }
    [&[0u8][..], &j].concat()
}

/// The framed layout of `journal_scan`: `1 ‖ digest ‖ selector ‖ records`.
fn scan_framed(n: u64) -> Vec<u8> {
    let mut v = vec![1u8];
    v.extend_from_slice(&0xD1CEu64.to_le_bytes());
    v.push(0); // base_block = 0
    for b in 1..=n {
        let payload = scan_delta(b, b as i64);
        v.extend_from_slice(&(10 + b).to_le_bytes());
        v.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        v.extend_from_slice(&payload);
    }
    v
}

fn scan_seeds() -> Vec<Seed> {
    vec![
        (
            "journal_scan",
            "raw-empty",
            [&[0u8][..], &encode_header(0xD1CE, 0)].concat(),
        ),
        ("journal_scan", "raw-one-record", scan_raw_journal(1)),
        ("journal_scan", "raw-three-records", scan_raw_journal(3)),
        ("journal_scan", "framed-one-record", scan_framed(1)),
        ("journal_scan", "framed-three-records", scan_framed(3)),
        // Mode 3 = framed + keyed (RPJL2, ADR-0069): the same records through
        // the keyed encoders, so the fuzzer starts past the header tag.
        ("journal_scan", "keyed-framed-three-records", {
            let mut v = scan_framed(3);
            v[0] = 3;
            v
        }),
    ]
}

// ── journal_replay ──────────────────────────────────────────────────────

/// One `journal_replay` record: flags, items, then per segment
/// `rows × (row, [(offset, delta)])`.
type Row<'a> = (u8, &'a [(u8, i16)]);

fn replay_record(flags: u8, items: u8, segments: [&[Row]; 2]) -> Vec<u8> {
    let mut v = vec![flags, items];
    for rows in segments {
        v.push(rows.len() as u8);
        for (row, cells) in rows {
            v.push(*row);
            v.push(cells.len() as u8);
            for (offset, delta) in *cells {
                v.push(*offset);
                v.extend_from_slice(&delta.to_le_bytes());
            }
        }
    }
    v
}

fn replay_seeds() -> Vec<Seed> {
    let one = replay_record(0, 3, [&[(0, &[(0, 5), (1, 1)])], &[]]);
    let two = [
        replay_record(0, 4, [&[(0, &[(2, 7)])], &[(1, &[(0, 2)])]]),
        replay_record(0, 5, [&[(1, &[(0, 1), (4, 3)])], &[(0, &[(1, 1)])]]),
    ]
    .concat();
    // A negative edit then a skipped height: the second record is not
    // contiguous, so the reader stops after the first.
    let gap = [
        replay_record(0, 3, [&[(0, &[(0, -2)])], &[]]),
        replay_record(1, 3, [&[(0, &[(0, 1)])], &[]]),
    ]
    .concat();
    // Rows 0..=2 and offsets up to the row width: with `segment_size` 2 the
    // row 2 is one past the segment, so the record is refused at apply time.
    let out_of_range = replay_record(0, 3, [&[(2, &[(0, 1)])], &[]]);
    // The same row with no cell edits at all: the first input the fuzzer
    // found a panic on (the replay checked a row's edits, never the row
    // itself, so an edit-free out-of-range row slipped through).
    let empty_out_of_range = replay_record(0, 0, [&[(2, &[])], &[]]);

    vec![
        ("journal_replay", "one-record", one),
        ("journal_replay", "two-records", two),
        ("journal_replay", "height-gap", gap),
        ("journal_replay", "out-of-range-row", out_of_range),
        (
            "journal_replay",
            "empty-out-of-range-row",
            empty_out_of_range,
        ),
    ]
}

// ── the wire / proto targets ────────────────────────────────────────────

fn wire_seeds() -> Vec<Seed> {
    let params = fixture::params_at(SMALL_BUCKETS);
    let setup = wire::encode_setup(&fixture::setup_bundle(params, 7));

    // `wire_query` / `wire_response` take their expected per-segment lengths
    // from the first bytes (`byte % 64 + 1`): lengths 4, 5 (and 2, 3, 4).
    let queries = [
        SimpleQuery {
            b: (0..4).collect(),
        },
        SimpleQuery {
            b: (0..5).collect(),
        },
    ];
    let query = [&[3u8, 4][..], &wire::encode_query_bundle(&queries)].concat();
    let responses: Vec<SimpleResponse> = (2u32..=4)
        .map(|n| SimpleResponse {
            a: (0..n).collect(),
        })
        .collect();
    let response = [
        &[1u8, 2, 3][..],
        &wire::encode_response_bundle(&responses, 9),
    ]
    .concat();

    // `proto_block_delta` steers `plaintext_bits` / arity from two prefix
    // bytes for the codec half (byte 0 = pb - 1 = 7, byte 1 = arity - 2 = 0);
    // the ingest half decodes the whole input against the deployment's own
    // geometry, so it needs the bare encoding, at that geometry's width.
    let delta = |pb: u32, block: u64| {
        encode_block_delta(
            &BlockDelta {
                block,
                per_segment: vec![vec![(0, vec![(0, 1)])], vec![]],
            },
            pb,
        )
    };
    let deployed_pb = Geometry::for_accounts(200, 2, 4, 32, &fixture::codec(), Backend::Simple)
        .expect("the fuzz deployment's geometry")
        .plaintext_bits;

    vec![
        ("wire_setup", "fixture-setup", setup),
        ("wire_query", "two-segments", query),
        ("wire_response", "three-segments", response),
        (
            "proto_block_delta",
            "codec-half",
            [&[7u8, 0][..], &delta(8, 5)].concat(),
        ),
        ("proto_block_delta", "ingest-half", delta(deployed_pb, 1)),
    ]
}

fn all_seeds() -> Vec<Seed> {
    [state_seeds(), scan_seeds(), replay_seeds(), wire_seeds()].concat()
}

// ── the tests ───────────────────────────────────────────────────────────

/// Rewrites `fuzz/seeds/` from the generator above.
#[test]
#[ignore = "writes fuzz/seeds/; run explicitly to regenerate"]
fn regenerate_seeds() {
    for (target, name, bytes) in all_seeds() {
        let dir = seeds_dir().join(target);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(name), bytes).unwrap();
    }
}

/// The committed seeds are exactly what the generator produces — and
/// nothing else is in there — so a format change that makes them stale fails
/// here, with the fix named, instead of silently feeding the fuzzer inputs
/// the decoders now reject at byte 0.
#[test]
fn committed_seeds_are_current() {
    let mut expected: Vec<PathBuf> = Vec::new();
    for (target, name, bytes) in all_seeds() {
        let path = seeds_dir().join(target).join(name);
        let on_disk = std::fs::read(&path).unwrap_or_else(|_| {
            panic!(
                "missing seed {}: run `cargo test -p risepir-rpc --test fuzz_seeds -- --ignored \
                 regenerate_seeds`",
                path.display()
            )
        });
        assert_eq!(
            on_disk,
            bytes,
            "seed {} is stale: regenerate with `cargo test -p risepir-rpc --test fuzz_seeds -- \
             --ignored regenerate_seeds`",
            path.display()
        );
        expected.push(path);
    }
    for entry in std::fs::read_dir(seeds_dir()).unwrap() {
        let dir = entry.unwrap().path();
        for f in std::fs::read_dir(&dir).unwrap() {
            let f = f.unwrap().path();
            assert!(
                expected
                    .iter()
                    .any(|e| e.canonicalize().ok() == f.canonicalize().ok()),
                "unexpected file {} in the seed corpus (the generator does not produce it)",
                f.display()
            );
        }
    }
}

fn committed(target: &str) -> Vec<(PathBuf, Vec<u8>)> {
    let mut v: Vec<_> = std::fs::read_dir(seeds_dir().join(target))
        .unwrap_or_else(|e| panic!("seed directory for {target}: {e}"))
        .map(|f| {
            let p = f.unwrap().path();
            let bytes = std::fs::read(&p).unwrap();
            (p, bytes)
        })
        .collect();
    v.sort();
    assert!(!v.is_empty(), "no seeds for {target}");
    v
}

fn name_of(p: &Path) -> String {
    p.file_name().unwrap().to_string_lossy().into_owned()
}

/// Every state seed runs through the harness, and the seeds do what they are
/// for: the sealed ones get *past* the checksum (they load, or are refused by
/// a check behind it — never `whole-file checksum mismatch`).
#[test]
fn state_seeds_reach_past_the_checksum() {
    for (path, bytes) in committed("state_load") {
        harness::state_load::run(&bytes);
        let [mode, rest @ ..] = bytes.as_slice() else {
            panic!("empty seed")
        };
        let file = if mode & 1 == 1 {
            fixture::seal(rest)
        } else {
            rest.to_vec()
        };
        let out = load_bytes(
            &file,
            ikpir_common::SimpleConfig::with_lwe_dim(256),
            &fixture::codec(),
        );
        match (name_of(&path).as_str(), out) {
            ("sealed-large-geometry-short-cells", Err(e)) => {
                let m = e.to_string();
                assert!(m.contains("cells_len"), "refused at the tail check: {m}");
            }
            ("sealed-large-geometry-short-cells", Ok(_)) => {
                panic!("a 16-cell file cannot hold a 1024-bucket geometry")
            }
            (name, Ok(loaded)) => {
                assert_eq!(
                    loaded.complete,
                    name != "sealed-partial",
                    "{name}: completeness flag"
                );
            }
            (name, Err(e)) => panic!("seed {name} must load: {e}"),
        }
    }
}

#[test]
fn journal_scan_seeds_reach_the_records() {
    for (path, bytes) in committed("journal_scan") {
        harness::journal_scan::run(&bytes);
        let (records, stop) = harness::journal_scan::scan(&bytes)
            .unwrap_or_else(|| panic!("{}: the header is refused", path.display()));
        let want = match name_of(&path).as_str() {
            "raw-empty" => 0,
            "raw-one-record" | "framed-one-record" => 1,
            "raw-three-records" | "framed-three-records" | "keyed-framed-three-records" => 3,
            other => panic!("unexpected seed {other}"),
        };
        assert_eq!(records, want, "{}", path.display());
        assert_eq!(stop, ScanStop::Eof, "{}", path.display());
    }
}

#[test]
fn journal_replay_seeds_apply() {
    for (path, bytes) in committed("journal_replay") {
        harness::journal_replay::run(&bytes);
        let got = harness::journal_replay::replay(&bytes);
        match (name_of(&path).as_str(), got) {
            ("one-record", Ok(n)) => assert_eq!(n, 1),
            ("two-records", Ok(n)) => assert_eq!(n, 2),
            // The reader stops at the height gap: one record applied, the
            // other never reached, and that is a clean stop, not an error.
            ("height-gap", Ok(n)) => assert_eq!(n, 1),
            // Both are refused by the row bound, before any edit is looked
            // at; the empty one is the regression for the fuzzer's crash.
            ("out-of-range-row" | "empty-out-of-range-row", Err(RestoreError::ApplyFailure(m))) => {
                assert_eq!(m, "row 2 >= segment size 2 in segment 0")
            }
            (name, other) => panic!("seed {name}: unexpected outcome {other:?}"),
        }
    }
}

/// The wire / proto seeds still decode with their real decoders (so an
/// encoder change cannot leave them rejected at byte 0), and run through the
/// same steering the targets apply.
#[test]
fn wire_and_proto_seeds_decode() {
    use segmented_cuckoo::CuckooParams;

    for (_, bytes) in committed("wire_setup") {
        wire::decode_setup(&bytes).expect("the setup seed decodes");
    }
    for (_, bytes) in committed("wire_query") {
        let [l0, l1, rest @ ..] = bytes.as_slice() else {
            panic!("short seed")
        };
        let lens = [u32::from(l0 % 64) + 1, u32::from(l1 % 64) + 1];
        let params: CuckooParams = fixture::params_at(SMALL_BUCKETS);
        // Same shape as the target's own params (arity 2).
        wire::decode_query_bundle(rest, &params, &lens).expect("the query seed decodes");
    }
    for (_, bytes) in committed("wire_response") {
        let [l0, l1, l2, rest @ ..] = bytes.as_slice() else {
            panic!("short seed")
        };
        let lens = [
            u32::from(l0 % 64) + 1,
            u32::from(l1 % 64) + 1,
            u32::from(l2 % 64) + 1,
        ];
        wire::decode_response_bundle(rest, &lens, 3).expect("the response seed decodes");
    }
    for (path, bytes) in committed("proto_block_delta") {
        let decoded = match name_of(&path).as_str() {
            "codec-half" => {
                let [b0, b1, rest @ ..] = bytes.as_slice() else {
                    panic!("short seed")
                };
                risepir_proto::codec::decode_block_delta(
                    rest,
                    u32::from(b0 % 31) + 1,
                    u32::from(b1 % 3) + 2,
                )
            }
            _ => {
                let pb = Geometry::for_accounts(200, 2, 4, 32, &fixture::codec(), Backend::Simple)
                    .unwrap()
                    .plaintext_bits;
                risepir_proto::codec::decode_block_delta(&bytes, pb, 2)
            }
        };
        decoded.expect("the delta seed decodes");
    }
}
