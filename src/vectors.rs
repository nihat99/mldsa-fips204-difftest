use crate::backends::{Backend, keygen_from_seed, sign_deterministic, sign_deterministic_from_sk};
use crate::differential::{DiffReport, Discrepancy, check_verify_agreement};
use crate::mutations::{MutationKind, apply_mutation, can_isolate_hint_order};
use crate::params::ParamSet;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Wycheproof-style top-level JSON test vector suite for FIPS 204 ML-DSA.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VectorSuite {
    pub algorithm: String,
    pub schema: String,
    pub number_of_tests: usize,
    pub test_groups: Vec<TestGroup>,
}

/// A group of test vectors sharing a parameter set and default public key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestGroup {
    pub parameter_set: ParamSet,
    pub seed_hex: String,
    pub public_key_hex: String,
    pub tests: Vec<TestVector>,
}

/// Individual Wycheproof-style test vector.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestVector {
    pub tc_id: usize,
    pub category: String,
    pub comment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub override_public_key_hex: Option<String>,
    pub message_hex: String,
    pub ctx_hex: String,
    pub sig_hex: String,
    pub expected_valid: bool,
    pub flags: Vec<String>,
}

/// Upstream C2SP/Wycheproof isolating vector subset (verbatim tests with upstream attribution).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WycheproofSuite {
    pub source: String,
    pub repository: String,
    pub commit: String,
    pub license: String,
    pub number_of_tests: usize,
    pub test_groups: Vec<WycheproofGroup>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WycheproofGroup {
    pub parameter_set: ParamSet,
    pub source_file: String,
    pub tests: Vec<WycheproofTest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WycheproofTest {
    pub upstream_tc_id: usize,
    pub comment: String,
    pub public_key_hex: String,
    pub message_hex: String,
    pub ctx_hex: String,
    pub sig_hex: String,
    pub expected_valid: bool,
    pub flags: Vec<String>,
}

/// Independent NIST ACVP-Server FIPS 204 conformance vectors (keyGen, sigGen, sigVer).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NistAcvpSuite {
    pub source: String,
    pub repository: String,
    pub commit: String,
    pub license: String,
    pub key_gen: Vec<AcvpKeyGenVector>,
    pub sig_gen: Vec<AcvpSigGenVector>,
    pub sig_ver: Vec<AcvpSigVerVector>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcvpKeyGenVector {
    pub parameter_set: ParamSet,
    pub tg_id: usize,
    pub tc_id: usize,
    pub seed_hex: String,
    pub expected_pk_hex: String,
    pub expected_sk_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcvpSigGenVector {
    pub parameter_set: ParamSet,
    pub tg_id: usize,
    pub tc_id: usize,
    pub sk_hex: String,
    pub message_hex: String,
    pub ctx_hex: String,
    pub expected_sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcvpSigVerVector {
    pub parameter_set: ParamSet,
    pub tg_id: usize,
    pub tc_id: usize,
    pub pk_hex: String,
    pub message_hex: String,
    pub ctx_hex: String,
    pub sig_hex: String,
    pub expected_valid: bool,
}

/// Build the complete deterministic adversarial vector suite
/// covering ML-DSA-44, ML-DSA-65, and ML-DSA-87.
pub fn generate_default_suite() -> VectorSuite {
    let mut test_groups = Vec::new();
    let mut tc_id = 1usize;

    for (idx, param) in ParamSet::ALL.into_iter().enumerate() {
        let mut xi = [0u8; 32];
        for (i, b) in xi.iter_mut().enumerate() {
            *b = ((idx as u8).wrapping_add(1))
                .wrapping_mul(0x11)
                .wrapping_add(i as u8);
        }
        let kp = keygen_from_seed(Backend::RustCryptoMlDsa, param, &xi);
        let msg =
            format!("mldsa-fips204-difftest canonical baseline message ({param})").into_bytes();
        let ctx = b"consensus-domain-v1".to_vec();
        let sig = sign_deterministic(Backend::RustCryptoMlDsa, param, &xi, &msg, &ctx)
            .expect("baseline deterministic signing must succeed");

        assert!(
            can_isolate_hint_order(param, &sig),
            "baseline signature for {param} must have >= 2 hints in a polynomial and used < omega so hint-order mutations isolate the check"
        );

        let mut tests = Vec::new();

        // 1. Valid baseline with non-empty context.
        tests.push(TestVector {
            tc_id,
            category: "valid_baseline".into(),
            comment: "Valid deterministic signature with standard context string".into(),
            override_public_key_hex: None,
            message_hex: hex::encode(&msg),
            ctx_hex: hex::encode(&ctx),
            sig_hex: hex::encode(&sig),
            expected_valid: true,
            flags: vec!["Valid".into()],
        });
        tc_id += 1;

        // 2. Valid baseline with empty context & empty message.
        let sig_empty = sign_deterministic(Backend::RustCryptoMlDsa, param, &xi, b"", b"")
            .expect("empty msg/ctx signing must succeed");
        tests.push(TestVector {
            tc_id,
            category: "valid_baseline".into(),
            comment: "Valid deterministic signature with empty message and empty context".into(),
            override_public_key_hex: None,
            message_hex: String::new(),
            ctx_hex: String::new(),
            sig_hex: hex::encode(&sig_empty),
            expected_valid: true,
            flags: vec!["Valid".into(), "EmptyMessage".into(), "EmptyContext".into()],
        });
        tc_id += 1;

        // 3. Valid baseline with max-length 255-byte context.
        let max_ctx = vec![0xA5u8; 255];
        let sig_max_ctx = sign_deterministic(Backend::RustCryptoMlDsa, param, &xi, &msg, &max_ctx)
            .expect("255-byte context signing must succeed");
        tests.push(TestVector {
            tc_id,
            category: "valid_baseline".into(),
            comment: "Valid deterministic signature with max-length 255-byte context".into(),
            override_public_key_hex: None,
            message_hex: hex::encode(&msg),
            ctx_hex: hex::encode(&max_ctx),
            sig_hex: hex::encode(&sig_max_ctx),
            expected_valid: true,
            flags: vec!["Valid".into(), "MaxContextLength255".into()],
        });
        tc_id += 1;

        // 4. All 29 surgical adversarial mutations.
        for kind in MutationKind::ALL {
            let mutated = apply_mutation(param, kind, &kp.pk, &msg, &ctx, &sig);
            let override_pk = if mutated.pk != kp.pk {
                Some(hex::encode(&mutated.pk))
            } else {
                None
            };
            tests.push(TestVector {
                tc_id,
                category: kind.category().into(),
                comment: kind.description().into(),
                override_public_key_hex: override_pk,
                message_hex: hex::encode(&mutated.msg),
                ctx_hex: hex::encode(&mutated.ctx),
                sig_hex: hex::encode(&mutated.sig),
                expected_valid: false,
                flags: vec![format!("{kind:?}")],
            });
            tc_id += 1;
        }

        // 5. Cross-parameter-set signature mismatch (sig from another ML-DSA level).
        let other_param = param.other();
        let other_sig = sign_deterministic(Backend::RustCryptoMlDsa, other_param, &xi, &msg, &ctx)
            .expect("other parameter set signing must succeed");
        tests.push(TestVector {
            tc_id,
            category: "cross_parameter_set".into(),
            comment: format!(
                "Signature generated under {other_param} verified against {param} public key"
            ),
            override_public_key_hex: None,
            message_hex: hex::encode(&msg),
            ctx_hex: hex::encode(&ctx),
            sig_hex: hex::encode(&other_sig),
            expected_valid: false,
            flags: vec!["SwappedParameterSet".into()],
        });
        tc_id += 1;

        // 6. Wrong public key (valid keypair from a different seed).
        let mut other_xi = xi;
        other_xi[0] ^= 0xFF;
        let other_kp = keygen_from_seed(Backend::RustCryptoMlDsa, param, &other_xi);
        tests.push(TestVector {
            tc_id,
            category: "public_key_mutation".into(),
            comment: "Valid signature verified under a different valid keypair".into(),
            override_public_key_hex: Some(hex::encode(&other_kp.pk)),
            message_hex: hex::encode(&msg),
            ctx_hex: hex::encode(&ctx),
            sig_hex: hex::encode(&sig),
            expected_valid: false,
            flags: vec!["WrongKeypair".into()],
        });
        tc_id += 1;

        test_groups.push(TestGroup {
            parameter_set: param,
            seed_hex: hex::encode(xi),
            public_key_hex: hex::encode(&kp.pk),
            tests,
        });
    }

    let number_of_tests = test_groups.iter().map(|g| g.tests.len()).sum();
    VectorSuite {
        algorithm: "ML-DSA (FIPS 204)".into(),
        schema: "mldsa_wycheproof_verify_v1".into(),
        number_of_tests,
        test_groups,
    }
}

/// Verify every vector in a VectorSuite against both backends and record any discrepancies.
pub fn verify_suite(suite: &VectorSuite) -> DiffReport {
    let mut report = DiffReport::default();
    for group in &suite.test_groups {
        let default_pk =
            hex::decode(&group.public_key_hex).expect("valid hex in test group publicKeyHex");
        for tv in &group.tests {
            let pk = match &tv.override_public_key_hex {
                Some(h) => hex::decode(h).expect("valid hex in overridePublicKeyHex"),
                None => default_pk.clone(),
            };
            let msg = hex::decode(&tv.message_hex).expect("valid hex in messageHex");
            let ctx = hex::decode(&tv.ctx_hex).expect("valid hex in ctxHex");
            let sig = hex::decode(&tv.sig_hex).expect("valid hex in sigHex");

            check_verify_agreement(
                group.parameter_set,
                &format!("tc_{}_{}", tv.tc_id, tv.category),
                &pk,
                &msg,
                &ctx,
                &sig,
                Some(tv.expected_valid),
                &mut report,
            );
        }
    }
    report
}

/// Verify every vector in a C2SP/Wycheproof isolating vector suite against both backends.
pub fn verify_wycheproof_suite(suite: &WycheproofSuite) -> DiffReport {
    let mut report = DiffReport::default();
    for group in &suite.test_groups {
        for tv in &group.tests {
            let pk = hex::decode(&tv.public_key_hex).expect("valid hex in publicKeyHex");
            let msg = hex::decode(&tv.message_hex).expect("valid hex in messageHex");
            let ctx = hex::decode(&tv.ctx_hex).expect("valid hex in ctxHex");
            let sig = hex::decode(&tv.sig_hex).expect("valid hex in sigHex");

            check_verify_agreement(
                group.parameter_set,
                &format!(
                    "wycheproof_{}_tc_{}",
                    group.parameter_set, tv.upstream_tc_id
                ),
                &pk,
                &msg,
                &ctx,
                &sig,
                Some(tv.expected_valid),
                &mut report,
            );
        }
    }
    report
}

/// Verify independent NIST ACVP FIPS 204 keyGen, deterministic sigGen, and sigVer vectors
/// against both backends independently against NIST's expected outputs.
pub fn verify_acvp_suite(suite: &NistAcvpSuite) -> DiffReport {
    let mut report = DiffReport::default();

    for v in &suite.key_gen {
        let seed_vec = hex::decode(&v.seed_hex).expect("valid hex in seedHex");
        let seed: [u8; 32] = seed_vec
            .try_into()
            .expect("NIST ACVP keyGen seed must be 32 bytes");
        let exp_pk = hex::decode(&v.expected_pk_hex).expect("valid hex in expectedPkHex");
        let exp_sk = hex::decode(&v.expected_sk_hex).expect("valid hex in expectedSkHex");

        report.keygen_checks += 1;
        for backend in [Backend::RustCryptoMlDsa, Backend::Fips204] {
            let kp = keygen_from_seed(backend, v.parameter_set, &seed);
            if kp.pk != exp_pk {
                report.discrepancies.push(Discrepancy {
                    param: v.parameter_set,
                    check: format!("acvp_keygen_pk_tg{}_tc{}", v.tg_id, v.tc_id),
                    detail: format!("{} pk does not match NIST ACVP expected pk", backend.name()),
                });
            }
            if kp.sk != exp_sk {
                report.discrepancies.push(Discrepancy {
                    param: v.parameter_set,
                    check: format!("acvp_keygen_sk_tg{}_tc{}", v.tg_id, v.tc_id),
                    detail: format!("{} sk does not match NIST ACVP expected sk", backend.name()),
                });
            }
        }
    }

    for v in &suite.sig_gen {
        let sk = hex::decode(&v.sk_hex).expect("valid hex in skHex");
        let msg = hex::decode(&v.message_hex).expect("valid hex in messageHex");
        let ctx = hex::decode(&v.ctx_hex).expect("valid hex in ctxHex");
        let exp_sig = hex::decode(&v.expected_sig_hex).expect("valid hex in expectedSigHex");

        report.sign_checks += 1;
        for backend in [Backend::RustCryptoMlDsa, Backend::Fips204] {
            match sign_deterministic_from_sk(backend, v.parameter_set, &sk, &msg, &ctx) {
                Ok(sig) if sig == exp_sig => {}
                Ok(_) => report.discrepancies.push(Discrepancy {
                    param: v.parameter_set,
                    check: format!("acvp_siggen_tg{}_tc{}", v.tg_id, v.tc_id),
                    detail: format!(
                        "{} signature does not match NIST ACVP expected signature",
                        backend.name()
                    ),
                }),
                Err(err) => report.discrepancies.push(Discrepancy {
                    param: v.parameter_set,
                    check: format!("acvp_siggen_err_tg{}_tc{}", v.tg_id, v.tc_id),
                    detail: format!("{} signing error: {err}", backend.name()),
                }),
            }
        }
    }

    for v in &suite.sig_ver {
        let pk = hex::decode(&v.pk_hex).expect("valid hex in pkHex");
        let msg = hex::decode(&v.message_hex).expect("valid hex in messageHex");
        let ctx = hex::decode(&v.ctx_hex).expect("valid hex in ctxHex");
        let sig = hex::decode(&v.sig_hex).expect("valid hex in sigHex");

        check_verify_agreement(
            v.parameter_set,
            &format!("acvp_sigver_tg{}_tc{}", v.tg_id, v.tc_id),
            &pk,
            &msg,
            &ctx,
            &sig,
            Some(v.expected_valid),
            &mut report,
        );
    }

    report
}

/// Load a VectorSuite from a JSON file on disk.
pub fn load_suite(path: &Path) -> Result<VectorSuite, String> {
    let data = std::fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    serde_json::from_str(&data).map_err(|e| format!("json parse error: {e}"))
}

/// Save a VectorSuite to a JSON file on disk.
pub fn save_suite(suite: &VectorSuite, path: &Path) -> Result<(), String> {
    let json =
        serde_json::to_string_pretty(suite).map_err(|e| format!("json serialize error: {e}"))?;
    std::fs::write(path, json).map_err(|e| format!("write error: {e}"))
}

/// Load a C2SP/Wycheproof isolating vector suite from a JSON file on disk.
pub fn load_wycheproof_suite(path: &Path) -> Result<WycheproofSuite, String> {
    let data = std::fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    serde_json::from_str(&data).map_err(|e| format!("json parse error: {e}"))
}

/// Load an independent NIST ACVP vector suite from a JSON file on disk.
pub fn load_acvp_suite(path: &Path) -> Result<NistAcvpSuite, String> {
    let data = std::fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    serde_json::from_str(&data).map_err(|e| format!("json parse error: {e}"))
}
