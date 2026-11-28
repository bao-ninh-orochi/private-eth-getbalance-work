//! `GET /setup` response decoder under adversarial bytes.
//!
//! Oracle, both halves of the repo's input rule:
//! 1. no panic, no unbounded allocation, on any input (the decoder's
//!    documented contract);
//! 2. anything that *does* decode re-encodes canonically: decode ∘ encode
//!    is the identity on canonical bytes. (Raw input byte-identity is
//!    deliberately not asserted — `read_uvarint` accepts non-minimal
//!    varints, so adversarial input is not always canonical.)
//!
//! The client-side decoder, `decode_setup_checked` (ADR-0062), is held to the
//! same no-panic contract, plus two more properties: it accepts a subset of
//! what the structural decoder accepts, and anything it accepts really does
//! satisfy the policy floor it enforces.

#![no_main]

use libfuzzer_sys::fuzz_target;
use risepir_http::wire::{decode_setup, decode_setup_checked, encode_setup, ClientPolicy};

fuzz_target!(|data: &[u8]| {
    if let Ok(bundle) = decode_setup(data) {
        let canonical = encode_setup(&bundle);
        let again = decode_setup(&canonical).expect("canonical encoding must decode");
        assert_eq!(encode_setup(&again), canonical, "decode/encode must be idempotent");
    }

    let policy = ClientPolicy::deployed();
    if let Ok(bundle) = decode_setup_checked(data, &policy) {
        assert!(
            decode_setup(data).is_ok(),
            "the policy decoder must accept a subset of the structural decoder"
        );
        for sp in &bundle.backend_params {
            assert!(sp.params.lwe_dim >= policy.min_lwe_dim, "LWE floor");
            assert!(sp.params.sigma >= policy.min_sigma, "sigma floor");
            assert!(sp.params.sigma <= policy.max_sigma, "sigma ceiling");
        }
        let canonical = encode_setup(&bundle);
        assert!(
            decode_setup_checked(&canonical, &policy).is_ok(),
            "canonical encoding of an accepted bundle must be accepted"
        );
    }
});
