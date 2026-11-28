//! The browser client's ABI, driven natively against a real
//! [`RisePirServer`] over the *real* wire bytes — the same
//! `encode_setup` / `encode_response_bundle` / `encode_block_delta`
//! output the HTTP transport serves.
//!
//! # Why these tests are native rather than in a browser
//!
//! The wasm build and the native build are the same source over the same
//! `risepir-client`; what differs is the target's threading and entropy,
//! not the protocol. So the *protocol* invariants — the rewind ordering,
//! the never-`0x0`-in-partial-mode rule, the wire-length checks, the
//! single-in-flight contract — are pinned here, where they run on every
//! `cargo test --workspace` with no toolchain beyond cargo. What can only
//! be checked in a real wasm host — that the entropy import is actually
//! reached, and that the module loads and answers at all — is pinned by
//! `web/test/e2e.mjs`, which drives this same ABI through
//! `WebAssembly.instantiate` against a running server.

use ikpir_common::backend::simple::SimpleParams;
use ikpir_common::{SimpleConfig, SimplePirBackend};
use risepir_http::wire;
use risepir_proto::{codec, keccak256, Backend, BlockUpdate, Geometry, ValueCodec};
use risepir_server::{RisePirServer, SetupBundle};
use risepir_wasm::abi::*;
use risepir_wasm::{
    STATUS_DECODE_FAILED, STATUS_ERROR, STATUS_FOUND, STATUS_QUARANTINED, STATUS_UNTRACKED,
    STATUS_ZERO,
};
use segmented_cuckoo::{Segmented2aryCuckooKVStore, Segmented2aryScheme};

const ARITY: u32 = 2;
const BUCKET_SIZE: u32 = 4;
const FINGERPRINT_BITS: u32 = 32;
/// Small enough to keep the whole suite quick; the geometry, codecs, and
/// rewind logic under test are dimension-independent.
// The deployed dimension: `risepir_init` refuses any bundle below the client
// policy's LWE floor (ADR-0062), which is this default.
const LWE_DIM: u32 = SimpleParams::DEFAULT_LWE_DIM;
const ACCOUNTS: u64 = 1_500;

fn value_codec() -> ValueCodec {
    ValueCodec {
        key_tag_bits: 32,
        balance_bits: 96,
        checksum_bits: 16,
    }
}

/// Deterministic 20-byte address number `i`, and its wei balance.
fn account(i: u64) -> ([u8; 20], u128) {
    let mut addr = [0u8; 20];
    addr[..8].copy_from_slice(&i.to_le_bytes());
    addr[19] = 0xA5;
    // Wei-scale and spread across the 96-bit balance field.
    let balance = 1_000_000_000_000_000u128 + u128::from(i) * 7_919_000_000_000u128;
    (addr, balance)
}

type Server = RisePirServer<Segmented2aryScheme, SimplePirBackend>;

/// A server holding [`ACCOUNTS`] deterministic accounts at block 0.
fn build_server() -> Server {
    let codec = value_codec();
    let geom = Geometry::for_accounts(
        ACCOUNTS,
        ARITY,
        BUCKET_SIZE,
        FINGERPRINT_BITS,
        &codec,
        Backend::Simple,
    )
    .expect("geometry");
    let mut store = Segmented2aryCuckooKVStore::new(
        geom.num_buckets,
        geom.bucket_size,
        geom.fingerprint_bits,
        geom.value_bits,
        geom.plaintext_bits,
    )
    .expect("store");
    for i in 0..ACCOUNTS {
        let (addr, balance) = account(i);
        let key = keccak256(&addr);
        let v = codec.encode(&key, balance).expect("encode");
        store.insert(key, &v).expect("insert");
    }
    RisePirServer::new(store, SimpleConfig::with_lwe_dim(LWE_DIM), codec, 0)
}

fn setup_bytes(server: &Server) -> Vec<u8> {
    let bundle: SetupBundle<SimplePirBackend> = server.setup();
    wire::encode_setup(&bundle)
}

/// Bring the ABI up against `server`, in the deployment mode `complete`.
fn init(server: &Server, complete: bool) {
    let mode = [u8::from(complete)];
    let n = put_input(&mode);
    assert_eq!(risepir_set_mode(n), 0, "set_mode: {}", last_error());
    let setup = setup_bytes(server);
    let n = put_input(&setup);
    assert_eq!(risepir_init(n), 0, "init: {}", last_error());
}

/// The server side of one `POST /answer`, over the real wire codec.
fn answer_over_wire(server: &Server, query_body: &[u8]) -> Vec<u8> {
    let params = server.params();
    let backend_params = server.setup().backend_params;
    let expected: Vec<u32> = backend_params.iter().map(|sp| sp.reshape_rows).collect();
    let queries = wire::decode_query_bundle(query_body, &params, &expected)
        .expect("server decodes our query");
    let (responses, head) = server.answer(&queries).expect("server answers");
    wire::encode_response_bundle(&responses, head)
}

/// One full lookup through the ABI, syncing exactly as a host must.
/// Returns `(status, balance_bytes)`.
fn lookup(server: &Server, addr: &[u8; 20]) -> (i32, Vec<u8>) {
    let n = put_input(addr);
    let qlen = risepir_query(n);
    assert!(qlen > 0, "query: {}", last_error());
    let query_body = output();
    assert_eq!(query_body.len(), qlen as usize);

    let response_body = answer_over_wire(server, &query_body);
    let n = put_input(&response_body);
    let at_block = risepir_answer(n);
    assert!(at_block >= 0, "answer: {}", last_error());

    let status = risepir_finish();
    (status, output())
}

fn balance_of(bytes: &[u8]) -> u128 {
    u128::from_le_bytes(bytes.try_into().expect("16-byte balance"))
}

// ─── the happy path ────────────────────────────────────────────────────

#[test]
fn lookup_returns_the_exact_balance() {
    let server = build_server();
    init(&server, true);

    for i in [0u64, 1, 7, 999, ACCOUNTS - 1] {
        let (addr, expected) = account(i);
        let (status, out) = lookup(&server, &addr);
        assert_eq!(status, STATUS_FOUND, "account {i}: {}", last_error());
        assert_eq!(balance_of(&out), expected, "account {i} balance");
    }
}

#[test]
fn absent_account_is_zero_for_a_complete_set() {
    let server = build_server();
    init(&server, true);

    let mut addr = [0u8; 20];
    addr[0] = 0xDE;
    addr[1] = 0xAD;
    let (status, out) = lookup(&server, &addr);
    assert_eq!(status, STATUS_ZERO, "{}", last_error());
    assert!(out.is_empty(), "a zero answer carries no balance bytes");
}

/// The rule that outranks everything: in a partial deployment, absence is
/// *unknown*, not zero. The flag comes from the server's `GET /mode` body
/// and there is no client-side default (ADR-0015/0017).
#[test]
fn absent_account_is_untracked_for_a_partial_set() {
    let server = build_server();
    init(&server, false);

    let mut addr = [0u8; 20];
    addr[0] = 0xDE;
    addr[1] = 0xAD;
    let (status, _) = lookup(&server, &addr);
    assert_eq!(status, STATUS_UNTRACKED, "{}", last_error());
    assert_ne!(
        status, STATUS_ZERO,
        "partial mode must never answer 0x0 for an untracked account"
    );
}

// ─── the rewind ────────────────────────────────────────────────────────

/// `docs/plan.md` §3.3: a client pinned at block₀ answering against a
/// server at a later head must fold the public delta in first. The ABI
/// refuses to finish before that — and the refusal is recoverable, so the
/// host syncs and completes the *same* lookup rather than starting over.
#[test]
fn finish_refuses_until_the_delta_is_synced_then_succeeds() {
    let mut server = build_server();
    init(&server, true);

    // Move the server forward one block, changing an account we then read.
    let (addr, _) = account(42);
    let key = keccak256(&addr);
    let new_balance = 424_242_424_242_424_242u128;
    let delta = server
        .apply_block(&BlockUpdate {
            block: 1,
            changes: vec![(key, new_balance)],
            credits: Vec::new(),
        })
        .expect("apply_block");

    // Query without syncing: the answer arrives stamped at block 1 while
    // the client's delta still reaches only block 0.
    let n = put_input(&addr);
    assert!(risepir_query(n) > 0, "query: {}", last_error());
    let query_body = output();
    let response_body = answer_over_wire(&server, &query_body);
    let n = put_input(&response_body);
    assert_eq!(risepir_answer(n), 1, "answer should be stamped at block 1");

    assert_eq!(
        risepir_finish(),
        STATUS_ERROR,
        "finish must refuse to guess the span"
    );
    let err = last_error();
    assert!(
        err.contains("answered at block 1"),
        "error should name the block: {err}"
    );
    assert!(err.contains("sync"), "error should say what to do: {err}");

    // Sync, then finish the same in-flight lookup.
    let delta_bytes = codec::encode_block_delta(&delta, server.params().plaintext_bits);
    let n = put_input(&delta_bytes);
    assert_eq!(risepir_ingest(n), 1, "ingest: {}", last_error());

    let status = risepir_finish();
    assert_eq!(status, STATUS_FOUND, "{}", last_error());
    assert_eq!(
        balance_of(&output()),
        new_balance,
        "must be the post-block balance"
    );
}

/// The step-4-before-step-5 trap, through the ABI: an account that did not
/// exist when the hint was pinned must still be found, not reported as
/// `0x0`.
#[test]
fn account_created_after_the_pin_is_found() {
    let mut server = build_server();
    init(&server, true);

    let mut addr = [0u8; 20];
    addr[0] = 0x5E;
    addr[1] = 0x77;
    let key = keccak256(&addr);
    let balance = 987_654_321_000_000_000u128;

    let delta = server
        .apply_block(&BlockUpdate {
            block: 1,
            changes: vec![(key, balance)],
            credits: Vec::new(),
        })
        .expect("apply_block");
    let delta_bytes = codec::encode_block_delta(&delta, server.params().plaintext_bits);
    let n = put_input(&delta_bytes);
    assert_eq!(risepir_ingest(n), 1, "ingest: {}", last_error());

    let (status, out) = lookup(&server, &addr);
    assert_eq!(status, STATUS_FOUND, "{}", last_error());
    assert_eq!(balance_of(&out), balance);
}

// ─── the entropy property ──────────────────────────────────────────────

/// Two queries for the *same* address must not produce the same bytes.
/// Equal bytes would mean the LWE secret was reused (or fixed), which is
/// exactly how a server would learn which bucket was asked for — the one
/// failure that still returns correct balances while destroying the
/// privacy claim, so it is asserted rather than assumed.
#[test]
fn repeated_queries_for_one_address_differ() {
    let server = build_server();
    init(&server, true);
    let (addr, _) = account(11);

    let (_, _) = lookup(&server, &addr);
    let n = put_input(&addr);
    assert!(risepir_query(n) > 0, "{}", last_error());
    let first = output();

    // Finish it so the in-flight slot is free, then ask again.
    let response_body = answer_over_wire(&server, &first);
    let n = put_input(&response_body);
    assert!(risepir_answer(n) >= 0);
    assert_eq!(risepir_finish(), STATUS_FOUND);

    let n = put_input(&addr);
    assert!(risepir_query(n) > 0, "{}", last_error());
    let second = output();

    assert_eq!(first.len(), second.len(), "same geometry, so same length");
    assert_ne!(
        first, second,
        "a repeated query must carry fresh randomness"
    );
}

// ─── refusing bad input ────────────────────────────────────────────────

#[test]
fn mode_byte_must_be_exactly_zero_or_one() {
    for body in [vec![], vec![2u8], vec![0u8, 1], vec![255]] {
        let n = put_input(&body);
        assert_eq!(
            risepir_set_mode(n),
            STATUS_ERROR,
            "accepted mode body {body:?}"
        );
        assert!(last_error().contains("/mode"), "{}", last_error());
    }
}

#[test]
fn setup_must_precede_use_and_mode_must_precede_setup() {
    // Nothing loaded at all.
    let n = put_input(&[0u8; 20]);
    assert_eq!(risepir_query(n), i64::from(STATUS_ERROR));
    assert!(last_error().contains("not initialised"), "{}", last_error());

    // Setup without mode: refused rather than defaulted.
    let server = build_server();
    let setup = setup_bytes(&server);
    let n = put_input(&setup);
    assert_eq!(risepir_init(n), STATUS_ERROR);
    assert!(last_error().contains("/mode"), "{}", last_error());
}

/// Truncated, corrupt, and empty setup bodies are the realistic failure
/// for a ~50 MB download. Every one must be a clean error.
#[test]
fn malformed_setup_is_rejected_without_panicking() {
    let server = build_server();
    let good = setup_bytes(&server);

    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"not a setup bundle at all".to_vec(),
        good[..good.len() / 2].to_vec(),
        good[..4].to_vec(),
        {
            let mut flipped = good.clone();
            flipped[0] ^= 0xFF;
            flipped
        },
        {
            let mut extra = good.clone();
            extra.push(0);
            extra
        },
    ];

    for (i, body) in cases.iter().enumerate() {
        let n = put_input(&[1u8]);
        assert_eq!(risepir_set_mode(n), 0);
        let n = put_input(body);
        assert_eq!(risepir_init(n), STATUS_ERROR, "case {i} was accepted");
        assert!(!last_error().is_empty(), "case {i} gave no reason");
    }
}

/// ADR-0062: the browser client refuses a bundle whose LWE parameters are
/// weaker than its floor. The balances such a bundle decodes are correct, so
/// nothing but this check tells the user their queries are no longer private.
#[test]
fn weak_sigma_setup_is_rejected_by_init() {
    let server = build_server();
    let mut bundle: SetupBundle<SimplePirBackend> = server.setup();
    for sp in &mut bundle.backend_params {
        let p = &sp.params;
        sp.params = SimpleParams::new(p.lwe_dim, p.plaintext_bits, 1e-300, p.seed);
    }
    let weak = wire::encode_setup(&bundle);
    // The structural decoder accepts it; only the client policy refuses.
    assert!(wire::decode_setup(&weak).is_ok());

    let n = put_input(&[1u8]);
    assert_eq!(risepir_set_mode(n), 0);
    let n = put_input(&weak);
    assert_eq!(risepir_init(n), STATUS_ERROR);
    let err = last_error();
    assert!(err.contains("sigma") && err.contains("policy"), "{err}");
}

#[test]
fn low_lwe_dim_setup_is_rejected_by_init() {
    let server = build_server();
    let mut bundle: SetupBundle<SimplePirBackend> = server.setup();
    for sp in &mut bundle.backend_params {
        let p = &sp.params;
        sp.params = SimpleParams::new(512, p.plaintext_bits, p.sigma, p.seed);
    }
    let n = put_input(&[1u8]);
    assert_eq!(risepir_set_mode(n), 0);
    let n = put_input(&wire::encode_setup(&bundle));
    assert_eq!(risepir_init(n), STATUS_ERROR);
    assert!(last_error().contains("LWE dimension"), "{}", last_error());
}

/// A few-hundred-byte bundle that, before the policy, made the client
/// allocate `reshape_rows * lwe_dim` words (terabytes, a wasm trap) or divide
/// by zero. Each must be a clean `risepir_init` error — and the call returning
/// at all is the no-abort, no-panic half of the assertion.
#[test]
fn hostile_geometry_setup_is_rejected_by_init() {
    type Mutation = fn(&mut SetupBundle<SimplePirBackend>);
    let cases: [(&str, Mutation); 4] = [
        ("huge reshape_rows, one-column hint", |b| {
            for sp in &mut b.backend_params {
                sp.reshape_rows = u32::MAX;
                sp.reshape_row_width = 1;
            }
        }),
        ("k = 0", |b| b.backend_params[0].k = 0),
        ("num_buckets = 0", |b| b.params.num_buckets = 0),
        ("value_bits = 8", |b| b.params.value_bits = 8),
    ];
    for (name, mutate) in cases {
        let server = build_server();
        let mut bundle: SetupBundle<SimplePirBackend> = server.setup();
        mutate(&mut bundle);
        let n = put_input(&[1u8]);
        assert_eq!(risepir_set_mode(n), 0);
        let n = put_input(&wire::encode_setup(&bundle));
        assert_eq!(risepir_init(n), STATUS_ERROR, "{name} was accepted");
        assert!(last_error().contains("policy"), "{name}: {}", last_error());
    }
}

#[test]
fn malformed_answer_and_delta_bodies_are_rejected() {
    let server = build_server();
    init(&server, true);
    let (addr, _) = account(3);

    let n = put_input(&addr);
    assert!(risepir_query(n) > 0);
    let good = answer_over_wire(&server, &output());

    for body in [
        Vec::new(),
        b"garbage".to_vec(),
        good[..good.len() - 1].to_vec(),
    ] {
        let n = put_input(&body);
        assert_eq!(
            risepir_answer(n),
            i64::from(STATUS_ERROR),
            "accepted {} bytes",
            body.len()
        );
        assert!(!last_error().is_empty());
    }

    for body in [Vec::new(), b"garbage".to_vec(), vec![0u8; 3]] {
        let n = put_input(&body);
        assert_eq!(risepir_ingest(n), i64::from(STATUS_ERROR));
        assert!(!last_error().is_empty());
    }
}

#[test]
fn address_must_be_twenty_bytes() {
    let server = build_server();
    init(&server, true);

    for len in [0usize, 19, 21, 32] {
        let n = put_input(&vec![7u8; len]);
        assert_eq!(
            risepir_query(n),
            i64::from(STATUS_ERROR),
            "accepted a {len}-byte address"
        );
        assert!(last_error().contains("20 bytes"), "{}", last_error());
    }
}

/// The backend keeps one in-flight slot per segment; a second query before
/// the first is finished would discard the first's secret and decode it
/// into garbage. Refused loudly instead.
#[test]
fn a_second_query_before_finishing_is_refused() {
    let server = build_server();
    init(&server, true);
    let (addr, expected) = account(5);

    let n = put_input(&addr);
    assert!(risepir_query(n) > 0);
    let first_query = output();

    let (other, _) = account(6);
    let n = put_input(&other);
    assert_eq!(risepir_query(n), i64::from(STATUS_ERROR));
    assert!(
        last_error().contains("already in flight"),
        "{}",
        last_error()
    );

    // The first lookup is untouched and still completes correctly.
    let response_body = answer_over_wire(&server, &first_query);
    let n = put_input(&response_body);
    assert!(risepir_answer(n) >= 0);
    assert_eq!(risepir_finish(), STATUS_FOUND, "{}", last_error());
    assert_eq!(balance_of(&output()), expected);
}

/// The wedge (#81): the host's lookup failed after `risepir_query` — here a
/// garbage `/answer` body — and without an explicit cancel the slot stays
/// set, so every later lookup is refused until reload. `risepir_cancel` is
/// the host's way out; the next full lookup then succeeds.
#[test]
fn a_failed_answer_does_not_wedge_the_session() {
    let server = build_server();
    init(&server, true);
    let (addr, expected) = account(11);

    let n = put_input(&addr);
    assert!(risepir_query(n) > 0, "{}", last_error());
    let n = put_input(&[0xAB; 64]);
    assert_eq!(risepir_answer(n), -1, "garbage must be rejected");

    // Not auto-cleared: the guard still refuses a second query...
    let n = put_input(&addr);
    assert_eq!(risepir_query(n), i64::from(STATUS_ERROR));
    assert!(
        last_error().contains("already in flight"),
        "{}",
        last_error()
    );

    // ...until the host says the lookup is dead.
    assert_eq!(risepir_cancel(), 0, "{}", last_error());
    let (status, bytes) = lookup(&server, &addr);
    assert_eq!(status, STATUS_FOUND, "{}", last_error());
    assert_eq!(balance_of(&bytes), expected);
}

/// Cancel is safe to call blindly from a host's failure path: with nothing
/// in flight, twice in a row, and it leaves the session usable.
#[test]
fn cancel_is_idempotent_and_needs_no_query() {
    // No session yet: a clean error, not a panic.
    assert_eq!(risepir_cancel(), STATUS_ERROR);
    assert!(last_error().contains("not initialised"), "{}", last_error());

    let server = build_server();
    init(&server, true);
    assert_eq!(risepir_cancel(), 0, "{}", last_error());
    assert_eq!(risepir_cancel(), 0, "{}", last_error());
    assert_eq!(last_error(), "", "success clears the error slot");

    // After a real query, cancelling twice is still fine, and the slot is gone.
    let (addr, expected) = account(3);
    let n = put_input(&addr);
    assert!(risepir_query(n) > 0);
    assert_eq!(risepir_cancel(), 0);
    assert_eq!(risepir_cancel(), 0);
    assert_eq!(risepir_finish(), STATUS_ERROR);
    assert!(
        last_error().contains("no query in flight"),
        "{}",
        last_error()
    );

    let (status, bytes) = lookup(&server, &addr);
    assert_eq!(status, STATUS_FOUND, "{}", last_error());
    assert_eq!(balance_of(&bytes), expected);
}

/// A host that fails to sync after `SyncRequired` abandons the lookup; the
/// next one, once the delta is in, runs from scratch and sees the new block.
#[test]
fn cancel_after_sync_required_allows_a_fresh_query() {
    let mut server = build_server();
    init(&server, true);
    let (addr, _) = account(42);
    let key = keccak256(&addr);
    let new_balance = 777_000_777u128;
    let delta = server
        .apply_block(&BlockUpdate {
            block: 1,
            changes: vec![(key, new_balance)],
            credits: Vec::new(),
        })
        .expect("apply_block");

    let n = put_input(&addr);
    assert!(risepir_query(n) > 0, "{}", last_error());
    let response_body = answer_over_wire(&server, &output());
    let n = put_input(&response_body);
    assert_eq!(risepir_answer(n), 1);
    assert_eq!(risepir_finish(), STATUS_ERROR);
    assert!(last_error().contains("sync"), "{}", last_error());

    // The sync itself failed host-side: give the lookup up.
    assert_eq!(risepir_cancel(), 0, "{}", last_error());

    // Later, with the delta in, a fresh lookup completes at the new block.
    let delta_bytes = codec::encode_block_delta(&delta, server.params().plaintext_bits);
    let n = put_input(&delta_bytes);
    assert_eq!(risepir_ingest(n), 1, "ingest: {}", last_error());
    let (status, bytes) = lookup(&server, &addr);
    assert_eq!(status, STATUS_FOUND, "{}", last_error());
    assert_eq!(balance_of(&bytes), new_balance);
}

#[test]
fn finish_without_a_query_is_refused() {
    let server = build_server();
    init(&server, true);
    assert_eq!(risepir_finish(), STATUS_ERROR);
    assert!(
        last_error().contains("no query in flight"),
        "{}",
        last_error()
    );
}

/// Corruption of a response must never produce a *wrong number*.
///
/// Note carefully what is and is not claimed here, because an earlier
/// version of this test claimed the wrong thing. SimplePIR decoding is
/// noise-tolerant by construction: a small perturbation is absorbed by the
/// rounding and the balance comes back **correct**. That is a feature, not
/// a failure — and most single-byte flips do not even land on the queried
/// account's own slot among the bucket's cells. What must never happen is
/// `STATUS_FOUND` carrying a balance that is not the true one. Past the
/// noise threshold, the value checksum (`docs/plan.md` §3.5) or the
/// fp ∧ `key_tag` mask has to catch it.
///
/// So the assertion is exactly the project's rule — erroring is fine,
/// `0x0` from a complete set is fine, a silently wrong balance is total
/// failure — checked over both regimes: single-byte flips (which should
/// mostly be absorbed, and correct when they are) and gross corruption of
/// the whole payload (which must be caught).
///
/// Since ADR-0064 "caught" has a stronger meaning for the second regime:
/// unstructured corruption leaves a uniform rounding residual, which the
/// noise-margin self-check turns into `STATUS_ERROR` — it no longer falls
/// through the fingerprint scan as `STATUS_ZERO` (a silent `0x0`). The
/// test asserts that (`caught_as_error > 0`), not only the safety property.
#[test]
fn a_corrupted_response_never_becomes_a_wrong_balance() {
    let server = build_server();
    init(&server, true);
    let (addr, expected) = account(23);

    /// Header bytes before the first segment's payload: magic(4) +
    /// arity(1) + head(8). Corrupting past this hits payload framing and
    /// data rather than the magic.
    const HEADER: usize = 13;

    // Runs one lookup whose response bytes are mangled by `mangle`, and
    // returns `Some(balance)` if the ABI reported FOUND.
    let caught_as_error = std::cell::Cell::new(0usize);
    let run = |mangle: &dyn Fn(&mut Vec<u8>)| -> Option<u128> {
        let n = put_input(&addr);
        assert!(risepir_query(n) > 0, "{}", last_error());
        let clean = answer_over_wire(&server, &output());
        let mut body = clean.clone();
        mangle(&mut body);

        let n = put_input(&body);
        if risepir_answer(n) < 0 {
            // Rejected at the wire boundary (mangled length prefix). The
            // in-flight query is still open — the host abandons it, as
            // `pir.js` does, so the next iteration starts from a known state.
            assert_eq!(risepir_cancel(), 0, "{}", last_error());
            return None;
        }
        match risepir_finish() {
            STATUS_FOUND => Some(balance_of(&output())),
            STATUS_ERROR => {
                if last_error().contains("noise-margin") {
                    caught_as_error.set(caught_as_error.get() + 1);
                }
                None
            }
            STATUS_DECODE_FAILED | STATUS_ZERO => None,
            other => panic!("unexpected status {other}"),
        }
    };

    // Regime 1: single-byte flips. Whenever one still decodes, it must
    // decode to the *right* balance.
    let mut absorbed = 0usize;
    for (num, den) in [(1u64, 4u64), (1, 3), (1, 2), (2, 3), (3, 4)] {
        for mask in [0x01u8, 0x40, 0x80, 0xFF] {
            let got = run(&move |body: &mut Vec<u8>| {
                let idx = (body.len() as u64 * num / den) as usize;
                body[idx] ^= mask;
            });
            if let Some(balance) = got {
                assert_eq!(
                    balance, expected,
                    "a single-byte flip (mask {mask:#04x}) produced a WRONG balance"
                );
                absorbed += 1;
            }
        }
    }
    assert!(
        absorbed > 0,
        "every single-byte flip was rejected; the noise-tolerance regime went unexercised"
    );

    // Regime 2: gross corruption, well past any noise budget. This must
    // never come back as a number — and if it somehow does, that number
    // must still be the true balance.
    //
    // Only each segment's payload words are mangled. The LEB128 length
    // prefix in front of them has to survive: corrupting it is rejected at
    // the wire boundary and never reaches `finish`, which is how this regime
    // went unexercised before ADR-0064's assertion below existed.
    let payload_ranges = |body: &[u8]| -> Vec<std::ops::Range<usize>> {
        let mut pos = HEADER;
        let mut out = Vec::new();
        for _ in 0..ARITY {
            let (mut len, mut shift) = (0usize, 0u32);
            loop {
                let b = body[pos];
                pos += 1;
                len |= usize::from(b & 0x7F) << shift;
                shift += 7;
                if b & 0x80 == 0 {
                    break;
                }
            }
            out.push(pos..pos + 4 * len);
            pos += 4 * len;
        }
        out
    };
    //
    // The XOR masks 0x80 and 0xC0 flip only high bits, which move a cell by a
    // multiple of the plaintext scale or by less than the margin: they are
    // allowed to read as `STATUS_ZERO` (the documented Δ-aligned residual,
    // ADR-0064) as well as to error. The pseudo-random garbling is not
    // structured and must error.
    let mut caught = 0usize;
    for mask in [
        0x80u8, 0xC0, 0xFF, 0x00, /* 0x00: pseudo-random garbling */
    ] {
        let got = run(&move |body: &mut Vec<u8>| {
            let mut xorshift = 0x9E37_79B9_7F4A_7C15u64;
            for r in payload_ranges(body) {
                for b in &mut body[r] {
                    if mask == 0 {
                        xorshift ^= xorshift << 13;
                        xorshift ^= xorshift >> 7;
                        xorshift ^= xorshift << 17;
                        *b = xorshift as u8;
                    } else {
                        *b ^= mask;
                    }
                }
            }
        });
        match got {
            None => caught += 1,
            Some(balance) => assert_eq!(
                balance, expected,
                "wholesale corruption (mask {mask:#04x}) produced a WRONG balance"
            ),
        }
    }
    assert!(
        caught > 0,
        "wholesale corruption was never caught; the integrity checks went unexercised"
    );
    assert!(
        caught_as_error.get() > 0,
        "no corrupted response was reported as a noise-margin error; unstructured \
         corruption is falling through the scan again (ADR-0064)"
    );
}

// ── lineage epoch (ADR-0033) ───────────────────────────────────────────

/// `risepir_epoch` must hand the host exactly the token
/// `wire::lineage_epoch` derives from the served bundle — the value the
/// server's `/sync`/`/answer` gate compares against, so any disagreement
/// here would wedge every browser lookup behind spurious 409s.
#[test]
fn epoch_matches_the_wire_derivation_and_needs_a_session() {
    // Before init: an error, not a made-up token.
    assert_eq!(
        risepir_epoch(),
        i64::from(STATUS_ERROR),
        "no session ⇒ no epoch"
    );

    let server = build_server();
    init(&server, true);

    let n = risepir_epoch();
    assert!(n > 0, "epoch: {}", last_error());
    let epoch = String::from_utf8(output()).expect("epoch is ASCII hex");
    assert_eq!(epoch.len(), 16, "16 lowercase-hex chars");
    assert!(epoch
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    assert_eq!(
        epoch,
        wire::lineage_epoch(&server.setup().backend_params),
        "host-visible epoch must equal the derivation from the same bundle"
    );
}

/// `risepir_set_mode_byte` (the buffer-free header path, ADR-0033):
/// accepts exactly 0/1 — never defaults a garbled flag — and satisfies
/// `risepir_init`'s mode requirement just like `risepir_set_mode`.
#[test]
fn set_mode_byte_validates_and_initialises() {
    assert_eq!(risepir_set_mode_byte(2), STATUS_ERROR, "2 is not a mode");
    assert_eq!(risepir_set_mode_byte(u32::MAX), STATUS_ERROR);

    let server = build_server();
    assert_eq!(
        risepir_set_mode_byte(0),
        0,
        "set_mode_byte(0): {}",
        last_error()
    );
    let setup = setup_bytes(&server);
    let n = put_input(&setup);
    assert_eq!(
        risepir_init(n),
        0,
        "init after set_mode_byte: {}",
        last_error()
    );
    assert_eq!(risepir_complete(), 0, "mode 0 = partial must stick");
}

// ── quarantine (ADR-0056, #54 tier 2) ──────────────────────────────────

/// Hands the ABI a `GET /quarantine` body listing `keys`.
fn set_quarantine(keys: &[[u8; 32]]) -> i64 {
    let n = put_input(&risepir_proto::encode_quarantine(keys));
    risepir_quarantine_set(n)
}

/// **`quarantined_key_reads_as_error_not_zero`**, wasm session. A quarantined
/// key's PIR read is `NotFound` (a complete set would call that `0x0`) when
/// the key was never placed, or another account's balance for an alias. The
/// session must answer `QUARANTINED` — for every outcome the read decoded to.
#[test]
fn quarantined_key_reads_as_error_not_zero() {
    let server = build_server();
    init(&server, true);
    let (absent, _) = account(ACCOUNTS + 10); // never inserted
    let (present, balance) = account(41);

    // Control, nothing quarantined: absent is ZERO, present is FOUND.
    assert_eq!(lookup(&server, &absent).0, STATUS_ZERO);
    let (status, out) = lookup(&server, &present);
    assert_eq!((status, balance_of(&out)), (STATUS_FOUND, balance));

    // Quarantine both (and an unrelated key).
    assert_eq!(
        set_quarantine(&[keccak256(&absent), keccak256(&present), [9u8; 32]]),
        3
    );
    assert_eq!(risepir_quarantine_count(), 3);

    // NotFound path: a complete set would have said 0x0.
    assert_eq!(
        lookup(&server, &absent).0,
        STATUS_QUARANTINED,
        "a quarantined never-placed key must not read as 0x0"
    );
    // Found path: the true balance is irrelevant — for an alias this number
    // would be the *other* account's.
    let (status, out) = lookup(&server, &present);
    assert_eq!(
        status, STATUS_QUARANTINED,
        "a quarantined key never reads as a balance"
    );
    assert!(out.is_empty(), "no balance bytes accompany QUARANTINED");

    // An account that is not listed is unaffected.
    let (other, other_balance) = account(42);
    let (status, out) = lookup(&server, &other);
    assert_eq!((status, balance_of(&out)), (STATUS_FOUND, other_balance));
}

/// Even a read corrupted into a decode failure (or any other outcome) is
/// `QUARANTINED`, never a number: the check follows the decode, whatever it
/// said. And a partial deployment's `UNTRACKED` is also overridden.
#[test]
fn quarantine_overrides_every_decode_outcome() {
    let server = build_server();
    init(&server, true);
    let (addr, _) = account(23);
    assert_eq!(set_quarantine(&[keccak256(&addr)]), 1);
    const HEADER: usize = 13;
    for mask in [0x80u8, 0xC0, 0xFF] {
        let n = put_input(&addr);
        assert!(risepir_query(n) > 0, "{}", last_error());
        let clean = answer_over_wire(&server, &output());
        let mut body = clean.clone();
        for b in body.iter_mut().skip(HEADER) {
            *b ^= mask;
        }
        let n = put_input(&body);
        if risepir_answer(n) < 0 {
            // Rejected at the wire boundary: close the query out cleanly.
            let n = put_input(&clean);
            assert!(risepir_answer(n) >= 0, "{}", last_error());
        }
        let status = risepir_finish();
        assert!(
            status == STATUS_QUARANTINED || status == STATUS_ERROR,
            "mask {mask:#04x}: a quarantined key resolved to status {status}"
        );
    }

    // Partial mode: an absent quarantined key is QUARANTINED, not UNTRACKED.
    let (absent, _) = account(ACCOUNTS + 10);
    init(&server, false);
    assert_eq!(set_quarantine(&[keccak256(&absent)]), 1);
    assert_eq!(lookup(&server, &absent).0, STATUS_QUARANTINED);
}

/// A hostile server cannot make the page hold more than the cap or a body
/// whose length lies; the previous list survives a rejected one.
#[test]
fn malformed_or_oversized_quarantine_bodies_are_rejected() {
    // No session yet.
    let n = put_input(&risepir_proto::encode_quarantine(&[]));
    assert!(risepir_quarantine_set(n) < 0, "needs a session");

    let server = build_server();
    init(&server, true);
    assert_eq!(set_quarantine(&[[1u8; 32], [2u8; 32]]), 2);

    // A count above the cap, with only the 4 count bytes.
    let n = put_input(&(risepir_proto::QUARANTINE_CAP as u32 + 1).to_le_bytes());
    assert!(risepir_quarantine_set(n) < 0);
    assert!(last_error().contains("cap"), "{}", last_error());
    // A count that does not match the length (truncated, and with a spare byte).
    let mut body = risepir_proto::encode_quarantine(&[[3u8; 32], [4u8; 32]]);
    body.pop();
    let n = put_input(&body);
    assert!(risepir_quarantine_set(n) < 0);
    body.extend_from_slice(&[0, 0]);
    let n = put_input(&body);
    assert!(risepir_quarantine_set(n) < 0);
    let n = put_input(&u32::MAX.to_le_bytes());
    assert!(
        risepir_quarantine_set(n) < 0,
        "a hostile count is refused before any allocation"
    );

    assert_eq!(
        risepir_quarantine_count(),
        2,
        "a rejected body keeps the previous list"
    );
}

/// `finish` refuses while the answer advertised more quarantined keys than
/// the session holds, and succeeds once the host has fetched them — the
/// check does not rest on the host remembering to refetch.
#[test]
fn finish_refuses_while_the_quarantine_list_is_stale() {
    let server = build_server();
    init(&server, true);
    let (addr, balance) = account(5);

    let n = put_input(&addr);
    assert!(risepir_query(n) > 0);
    let response = answer_over_wire(&server, &output());
    let n = put_input(&response);
    assert!(risepir_answer(n) >= 0);

    // The answer's header said 2; the session holds 0.
    assert_eq!(risepir_quarantine_advertise(2), 0);
    assert_eq!(risepir_finish(), STATUS_ERROR);
    assert!(
        last_error().contains("quarantine stale"),
        "{}",
        last_error()
    );

    // Recoverable: fetch, set, finish again against the same answer.
    assert_eq!(set_quarantine(&[[7u8; 32], [8u8; 32]]), 2);
    assert_eq!(risepir_finish(), STATUS_FOUND, "{}", last_error());
    assert_eq!(balance_of(&output()), balance);

    // A count above the cap is refused outright.
    assert_eq!(
        risepir_quarantine_advertise(risepir_proto::QUARANTINE_CAP as u32 + 1),
        STATUS_ERROR
    );
}

// ─── delta bounds (#59, ADR-0062) ──────────────────────────────────────

/// One block's real delta from `server`, plus its wire bytes.
fn one_block_delta(server: &mut Server) -> (risepir_proto::BlockDelta, Vec<u8>) {
    let (addr, _) = account(3);
    let delta = server
        .apply_block(&BlockUpdate {
            block: 1,
            changes: vec![(keccak256(&addr), 123_456_789u128)],
            credits: Vec::new(),
        })
        .expect("apply_block");
    let bytes = codec::encode_block_delta(&delta, server.params().plaintext_bits);
    (delta, bytes)
}

/// A delta for a block other than the one requested is refused and leaves the
/// pending head alone; the right `to` then succeeds.
#[test]
fn ingest_to_rejects_a_delta_for_the_wrong_block() {
    let mut server = build_server();
    init(&server, true);
    let before = risepir_pending_head();
    let (_, bytes) = one_block_delta(&mut server);

    for wrong in [0u64, 2, u64::MAX] {
        let n = put_input(&bytes);
        assert_eq!(risepir_ingest_to(n, wrong), i64::from(STATUS_ERROR));
        let err = last_error();
        assert!(
            err.contains("block 1") && err.contains("requested"),
            "{err}"
        );
        assert_eq!(
            risepir_pending_head(),
            before,
            "head moved on a rejected delta"
        );
    }

    let n = put_input(&bytes);
    assert_eq!(risepir_ingest_to(n, 1), 1, "ingest_to: {}", last_error());
    assert_eq!(risepir_pending_head(), 1);
}

/// Out-of-range rows and offsets through the wasm path are errors, not
/// panics (a panic is a wasm trap that kills the page), and change nothing.
#[test]
fn ingest_rejects_out_of_range_delta_cells() {
    let mut server = build_server();
    init(&server, true);
    let params = server.params();
    let segment_size = params.segment_size();
    let row_width = params.bucket_size * params.cells_per_slot();
    let before = (risepir_pending_head(), risepir_delta_cells());
    let arity = ARITY as usize;

    let cases: [(&str, u32, u16); 4] = [
        ("row == segment_size", segment_size, 0),
        ("row u32::MAX", u32::MAX, 0),
        ("offset == row_width", 0, row_width as u16),
        ("offset u16::MAX", 0, u16::MAX),
    ];
    for (name, row, off) in cases {
        let delta = risepir_proto::BlockDelta {
            block: 1,
            per_segment: vec![vec![(row, vec![(off, 1i64)])]; arity],
        };
        let bytes = codec::encode_block_delta(&delta, params.plaintext_bits);
        // Both entry points: the old one and the checked one.
        let n = put_input(&bytes);
        assert_eq!(risepir_ingest(n), i64::from(STATUS_ERROR), "{name}");
        assert!(!last_error().is_empty(), "{name}");
        let n = put_input(&bytes);
        assert_eq!(risepir_ingest_to(n, 1), i64::from(STATUS_ERROR), "{name}");
        assert_eq!(
            (risepir_pending_head(), risepir_delta_cells()),
            before,
            "{name}: state changed"
        );
    }

    // The same session still ingests an honest delta afterwards.
    let (_, bytes) = one_block_delta(&mut server);
    let n = put_input(&bytes);
    assert_eq!(risepir_ingest_to(n, 1), 1, "{}", last_error());
}

/// `risepir_answer_len` is exactly the length of a real `/answer` body, so a
/// host that caps its read there never truncates an honest response.
#[test]
fn answer_len_is_the_exact_response_length() {
    let server = build_server();
    init(&server, true);
    let (addr, _) = account(5);
    let n = put_input(&addr);
    assert!(risepir_query(n) > 0);
    let response = answer_over_wire(&server, &output());
    assert_eq!(risepir_answer_len(), response.len());
}
