use mldsa_fips204_difftest::backends::{Backend, verify};
use mldsa_fips204_difftest::differential::{
    DiffReport, check_keygen, check_sign_and_cross_verify, check_verify_agreement,
    run_fuzz_campaign,
};
use mldsa_fips204_difftest::params::ParamSet;

#[test]
fn deterministic_keygen_byte_identical_all_param_sets() {
    let mut report = DiffReport::default();
    let seeds: [[u8; 32]; 4] = [
        [0x00; 32],
        [0xFF; 32],
        [0x42; 32],
        core::array::from_fn(|i| i as u8),
    ];

    for param in ParamSet::ALL {
        for xi in &seeds {
            let pk = check_keygen(param, xi, &mut report);
            assert_eq!(pk.len(), param.spec().pk_len);
        }
    }

    assert!(
        report.is_clean(),
        "keygen discrepancies detected: {:#?}",
        report.discrepancies
    );
    assert_eq!(report.keygen_checks, 12);
}

#[test]
fn deterministic_sign_and_cross_verify_all_param_sets() {
    let mut report = DiffReport::default();
    let xi: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
    let messages: [&[u8]; 3] = [b"", b"a", b"post-quantum validator block header #123456"];
    let contexts: [&[u8]; 3] = [b"", b"ctx-v1", &[0x5Cu8; 255]];

    for param in ParamSet::ALL {
        let pk = check_keygen(param, &xi, &mut report);
        for msg in messages {
            for ctx in contexts {
                let sig = check_sign_and_cross_verify(param, &xi, &pk, msg, ctx, &mut report);
                assert!(sig.is_some(), "valid context signing must succeed");
            }
        }
    }

    assert!(
        report.is_clean(),
        "signing/cross-verify discrepancies: {:#?}",
        report.discrepancies
    );
    assert_eq!(report.sign_checks, 27);
    assert_eq!(report.cross_verify_checks, 108);
}

#[test]
fn context_length_over_255_rejected_by_both_backends() {
    let mut report = DiffReport::default();
    let xi = [0x99u8; 32];
    let msg = b"context boundary check";
    let valid_ctx = [0xABu8; 255];
    let invalid_ctx_256 = [0xABu8; 256];
    let invalid_ctx_512 = [0xABu8; 512];

    for param in ParamSet::ALL {
        let pk = check_keygen(param, &xi, &mut report);
        let valid_sig = check_sign_and_cross_verify(param, &xi, &pk, msg, &valid_ctx, &mut report)
            .expect("255-byte context must succeed");

        // Both backends must reject signing with ctx.len() > 255.
        assert!(
            check_sign_and_cross_verify(param, &xi, &pk, msg, &invalid_ctx_256, &mut report)
                .is_none()
        );
        assert!(
            check_sign_and_cross_verify(param, &xi, &pk, msg, &invalid_ctx_512, &mut report)
                .is_none()
        );

        // Both backends must reject verifying with ctx.len() > 255.
        check_verify_agreement(
            param,
            "verify_ctx_256",
            &pk,
            msg,
            &invalid_ctx_256,
            &valid_sig,
            Some(false),
            &mut report,
        );
        assert!(
            !verify(
                Backend::RustCryptoMlDsa,
                param,
                &pk,
                msg,
                &invalid_ctx_512,
                &valid_sig
            )
            .is_valid()
        );
        assert!(
            !verify(
                Backend::Fips204,
                param,
                &pk,
                msg,
                &invalid_ctx_512,
                &valid_sig
            )
            .is_valid()
        );
    }

    assert!(
        report.is_clean(),
        "context boundary discrepancies: {:#?}",
        report.discrepancies
    );
}

#[test]
fn randomized_differential_fuzz_smoke_30_rounds() {
    let report = run_fuzz_campaign(&ParamSet::ALL, 30, 0xCAFE_BABE_2026);
    assert!(
        report.is_clean(),
        "fuzz discrepancies detected: {:#?}",
        report.discrepancies
    );
    assert_eq!(report.keygen_checks, 30);
}
