use mldsa_fips204_difftest::backends::{
    Backend, VerifyOutcome, keygen_from_seed, sign_deterministic, verify,
};
use mldsa_fips204_difftest::mutations::{MutationKind, apply_mutation};
use mldsa_fips204_difftest::params::ParamSet;
use mldsa_fips204_difftest::vectors::{generate_default_suite, load_suite, verify_suite};
use std::path::Path;

#[test]
fn in_memory_wycheproof_adversarial_suite_passes_with_zero_discrepancies() {
    let suite = generate_default_suite();
    // 3 parameter sets * (3 valid + 29 mutations + 1 cross-param + 1 wrong-keypair) = 102 vectors
    assert_eq!(suite.number_of_tests, 102);
    let report = verify_suite(&suite);
    assert!(
        report.is_clean(),
        "adversarial discrepancies detected: {:#?}",
        report.discrepancies
    );
    assert_eq!(report.adversarial_checks, 102);
}

#[test]
fn committed_json_adversarial_vectors_match_and_pass() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/adversarial_vectors.json");
    let suite =
        load_suite(&path).expect("committed vectors/adversarial_vectors.json must load cleanly");
    assert_eq!(suite.number_of_tests, 102);
    let report = verify_suite(&suite);
    assert!(
        report.is_clean(),
        "committed JSON vector discrepancies: {:#?}",
        report.discrepancies
    );
    assert_eq!(report.adversarial_checks, 102);
}

#[test]
fn hint_canonicality_malleability_rejected_by_both_backends() {
    let xi = [0x33u8; 32];
    let msg = b"consensus block header";
    let ctx = b"validator-sig";

    let hint_mutations = [
        MutationKind::HintNonZeroTrailingPadding,
        MutationKind::HintExcessWeightOmegaPlusOne,
        MutationKind::HintExcessWeightMaxByte,
        MutationKind::HintNonMonotonicCumulativeCounts,
        MutationKind::HintDuplicateIndexInPoly,
        MutationKind::HintDescendingIndexInPoly,
    ];

    for param in ParamSet::ALL {
        let kp = keygen_from_seed(Backend::RustCryptoMlDsa, param, &xi);
        let sig = sign_deterministic(Backend::RustCryptoMlDsa, param, &xi, msg, ctx).unwrap();
        for kind in hint_mutations {
            let m = apply_mutation(param, kind, &kp.pk, msg, ctx, &sig);
            let rc = verify(
                Backend::RustCryptoMlDsa,
                param,
                &m.pk,
                &m.msg,
                &m.ctx,
                &m.sig,
            );
            let fp = verify(Backend::Fips204, param, &m.pk, &m.msg, &m.ctx, &m.sig);
            assert_ne!(
                rc,
                VerifyOutcome::Valid,
                "{param} {kind:?} must fail in ml-dsa"
            );
            assert_ne!(
                fp,
                VerifyOutcome::Valid,
                "{param} {kind:?} must fail in fips204"
            );
        }
    }
}

#[test]
fn z_infinity_norm_exact_boundaries_rejected_by_both_backends() {
    let xi = [0x77u8; 32];
    let msg = b"z-norm boundary test";
    let ctx = b"";

    let z_mutations = [
        MutationKind::ZCoeffExactPositiveBound,
        MutationKind::ZCoeffExactNegativeBound,
        MutationKind::ZCoeffMaxPositiveGamma1,
        MutationKind::ZCoeffMaxNegative,
    ];

    for param in ParamSet::ALL {
        let kp = keygen_from_seed(Backend::Fips204, param, &xi);
        let sig = sign_deterministic(Backend::Fips204, param, &xi, msg, ctx).unwrap();
        for kind in z_mutations {
            let m = apply_mutation(param, kind, &kp.pk, msg, ctx, &sig);
            let rc = verify(
                Backend::RustCryptoMlDsa,
                param,
                &m.pk,
                &m.msg,
                &m.ctx,
                &m.sig,
            );
            let fp = verify(Backend::Fips204, param, &m.pk, &m.msg, &m.ctx, &m.sig);
            assert_ne!(
                rc,
                VerifyOutcome::Valid,
                "{param} {kind:?} must fail in ml-dsa"
            );
            assert_ne!(
                fp,
                VerifyOutcome::Valid,
                "{param} {kind:?} must fail in fips204"
            );
        }
    }
}
