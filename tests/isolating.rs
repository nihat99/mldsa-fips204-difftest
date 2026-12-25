use mldsa_fips204_difftest::backends::{Backend, keygen_from_seed, sign_deterministic, verify};
use mldsa_fips204_difftest::mutations::{MutationKind, apply_mutation, can_isolate_hint_order};
use mldsa_fips204_difftest::params::ParamSet;
use mldsa_fips204_difftest::vectors::{
    load_acvp_suite, load_wycheproof_suite, verify_acvp_suite, verify_wycheproof_suite,
};
use std::path::Path;

/// Reorders or repeats hint indices that are already in a valid signature, so that a lenient
/// decoder reconstructs the exact same hint bitvector and recomputes the exact same `c_tilde`.
///
/// Adapted from the MIT-licensed test contributed by @eigmax in issue #1.
#[test]
fn isolating_hint_mutations() {
    let mut accepted = vec![];
    for param in ParamSet::ALL {
        let spec = param.spec();
        let xi = [0x33u8; 32];
        let kp = keygen_from_seed(Backend::Fips204, param, &xi);
        let sig = sign_deterministic(Backend::Fips204, param, &xi, b"m", b"").unwrap();
        assert!(can_isolate_hint_order(param, &sig));

        let h = spec.c_tilde_len + spec.z_len;
        let y = h + spec.omega;
        let first = sig[y] as usize;
        let used = sig[y + spec.k - 1] as usize;
        assert!(
            first >= 2 && used < spec.omega,
            "{param}: first={first} used={used}"
        );

        let swapped = apply_mutation(
            param,
            MutationKind::HintDescendingIndexInPoly,
            &kp.pk,
            b"m",
            b"",
            &sig,
        );
        let repeated = apply_mutation(
            param,
            MutationKind::HintDuplicateIndexInPoly,
            &kp.pk,
            b"m",
            b"",
            &sig,
        );
        let trailing = apply_mutation(
            param,
            MutationKind::HintNonZeroTrailingPadding,
            &kp.pk,
            b"m",
            b"",
            &sig,
        );

        for backend in [Backend::RustCryptoMlDsa, Backend::Fips204] {
            assert!(verify(backend, param, &kp.pk, b"m", b"", &sig).is_valid());
            for (name, m) in [
                ("swapped", &swapped),
                ("repeated", &repeated),
                ("trailing_padding", &trailing),
            ] {
                if verify(backend, param, &m.pk, &m.msg, &m.ctx, &m.sig).is_valid() {
                    accepted.push(format!("{param} {name} {}", backend.name()));
                }
            }
        }
    }
    assert!(accepted.is_empty(), "accepted: {accepted:#?}");
}

/// Verifies official C2SP/Wycheproof isolating ML-DSA vectors across all three parameter sets,
/// including `InfinityNormViolation` (exact `+(gamma1 - beta)` and `-(gamma1 - beta)` boundaries
/// where `c_tilde` still matches if the `||z||_inf < gamma1 - beta` check is omitted),
/// `InvalidHintsEncoding` (reverse order, repeated index, non-zero padding, backward limits,
/// `omega + 1` overflow), and `MissingReduction` NTT edge cases.
#[test]
fn wycheproof_isolating_norm_and_hint_vectors_pass() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/wycheproof_isolating_vectors.json");
    let suite = load_wycheproof_suite(&path)
        .expect("committed wycheproof_isolating_vectors.json must load");
    assert_eq!(suite.number_of_tests, 43);
    let report = verify_wycheproof_suite(&suite);
    assert!(
        report.is_clean(),
        "Wycheproof isolating vector discrepancies: {:#?}",
        report.discrepancies
    );
    assert_eq!(report.adversarial_checks, 43);
}

/// Verifies independent NIST ACVP-Server FIPS 204 test vectors (keyGen, deterministic sigGen,
/// and sigVer) against both backends independently of each other.
#[test]
fn nist_acvp_independent_conformance_vectors_pass() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/nist_acvp_vectors.json");
    let suite = load_acvp_suite(&path).expect("committed nist_acvp_vectors.json must load");
    assert_eq!(suite.key_gen.len(), 9);
    assert_eq!(suite.sig_gen.len(), 9);
    assert_eq!(suite.sig_ver.len(), 18);

    let report = verify_acvp_suite(&suite);
    assert!(
        report.is_clean(),
        "NIST ACVP conformance discrepancies: {:#?}",
        report.discrepancies
    );
    assert_eq!(report.keygen_checks, 9);
    assert_eq!(report.sign_checks, 9);
    assert_eq!(report.adversarial_checks, 18);
}
