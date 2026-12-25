use crate::backends::{Backend, VerifyOutcome, keygen_from_seed, sign_deterministic, verify};
use crate::mutations::{MutationKind, apply_mutation};
use crate::params::ParamSet;
use rand::Rng;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use serde::{Deserialize, Serialize};

/// A consensus-splitting or byte-level discrepancy detected between backends.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Discrepancy {
    pub param: ParamSet,
    pub check: String,
    pub detail: String,
}

/// Aggregate report from a differential testing or fuzzing run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiffReport {
    pub keygen_checks: usize,
    pub sign_checks: usize,
    pub cross_verify_checks: usize,
    pub adversarial_checks: usize,
    pub discrepancies: Vec<Discrepancy>,
}

impl DiffReport {
    pub fn is_clean(&self) -> bool {
        self.discrepancies.is_empty()
    }

    pub fn total_checks(&self) -> usize {
        self.keygen_checks + self.sign_checks + self.cross_verify_checks + self.adversarial_checks
    }

    pub fn merge(&mut self, other: DiffReport) {
        self.keygen_checks += other.keygen_checks;
        self.sign_checks += other.sign_checks;
        self.cross_verify_checks += other.cross_verify_checks;
        self.adversarial_checks += other.adversarial_checks;
        self.discrepancies.extend(other.discrepancies);
    }
}

/// Compare deterministic keygen from 32-byte seed xi across both backends.
/// Returns canonical pk bytes if both agree, or records a discrepancy.
pub fn check_keygen(param: ParamSet, xi: &[u8; 32], report: &mut DiffReport) -> Vec<u8> {
    report.keygen_checks += 1;
    let rc = keygen_from_seed(Backend::RustCryptoMlDsa, param, xi);
    let fp = keygen_from_seed(Backend::Fips204, param, xi);
    let spec = param.spec();

    if rc.pk.len() != spec.pk_len || fp.pk.len() != spec.pk_len {
        report.discrepancies.push(Discrepancy {
            param,
            check: "keygen_pk_len".into(),
            detail: format!(
                "expected pk_len={}, ml-dsa={}, fips204={}",
                spec.pk_len,
                rc.pk.len(),
                fp.pk.len()
            ),
        });
    }
    if rc.sk.len() != spec.sk_len || fp.sk.len() != spec.sk_len {
        report.discrepancies.push(Discrepancy {
            param,
            check: "keygen_sk_len".into(),
            detail: format!(
                "expected sk_len={}, ml-dsa={}, fips204={}",
                spec.sk_len,
                rc.sk.len(),
                fp.sk.len()
            ),
        });
    }
    if rc.pk != fp.pk {
        report.discrepancies.push(Discrepancy {
            param,
            check: "keygen_pk_bytes".into(),
            detail: format!("public key mismatch for xi={}", hex::encode(xi)),
        });
    }
    if rc.sk != fp.sk {
        report.discrepancies.push(Discrepancy {
            param,
            check: "keygen_sk_bytes".into(),
            detail: format!("secret key mismatch for xi={}", hex::encode(xi)),
        });
    }
    rc.pk
}

/// Compare deterministic signing (rnd = 0^32) and cross-verification across both backends.
pub fn check_sign_and_cross_verify(
    param: ParamSet,
    xi: &[u8; 32],
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    report: &mut DiffReport,
) -> Option<Vec<u8>> {
    report.sign_checks += 1;
    let rc_sig = sign_deterministic(Backend::RustCryptoMlDsa, param, xi, msg, ctx);
    let fp_sig = sign_deterministic(Backend::Fips204, param, xi, msg, ctx);

    match (rc_sig, fp_sig) {
        (Ok(s_rc), Ok(s_fp)) => {
            if ctx.len() > 255 {
                report.discrepancies.push(Discrepancy {
                    param,
                    check: "sign_ctx_len_gt_255".into(),
                    detail: format!("both backends accepted ctx.len()={} > 255", ctx.len()),
                });
            }
            if s_rc != s_fp {
                report.discrepancies.push(Discrepancy {
                    param,
                    check: "sign_deterministic_bytes".into(),
                    detail: format!(
                        "deterministic signature mismatch for xi={}, msg_len={}, ctx_len={}",
                        hex::encode(xi),
                        msg.len(),
                        ctx.len()
                    ),
                });
            }

            // Cross-verification: ml-dsa sig verified by fips204, fips204 sig verified by ml-dsa.
            report.cross_verify_checks += 4;
            let v_rc_on_rc = verify(Backend::RustCryptoMlDsa, param, pk, msg, ctx, &s_rc);
            let v_fp_on_rc = verify(Backend::Fips204, param, pk, msg, ctx, &s_rc);
            let v_rc_on_fp = verify(Backend::RustCryptoMlDsa, param, pk, msg, ctx, &s_fp);
            let v_fp_on_fp = verify(Backend::Fips204, param, pk, msg, ctx, &s_fp);

            for (label, outcome) in [
                ("ml-dsa verify(ml-dsa sig)", v_rc_on_rc),
                ("fips204 verify(ml-dsa sig)", v_fp_on_rc),
                ("ml-dsa verify(fips204 sig)", v_rc_on_fp),
                ("fips204 verify(fips204 sig)", v_fp_on_fp),
            ] {
                if !outcome.is_valid() {
                    report.discrepancies.push(Discrepancy {
                        param,
                        check: "cross_verify_valid".into(),
                        detail: format!("{label} returned {outcome:?} on valid signature"),
                    });
                }
            }
            Some(s_rc)
        }
        (Err(_), Err(_)) => {
            if ctx.len() <= 255 {
                report.discrepancies.push(Discrepancy {
                    param,
                    check: "sign_unexpected_err".into(),
                    detail: format!("both backends errored on valid ctx.len()={}", ctx.len()),
                });
            }
            None
        }
        (rc_res, fp_res) => {
            report.discrepancies.push(Discrepancy {
                param,
                check: "sign_result_divergence".into(),
                detail: format!(
                    "ml-dsa ok={}, fips204 ok={} for ctx_len={}",
                    rc_res.is_ok(),
                    fp_res.is_ok(),
                    ctx.len()
                ),
            });
            None
        }
    }
}

/// Compare verification boolean agreement across both backends on an arbitrary (pk, msg, ctx, sig).
#[allow(clippy::too_many_arguments)]
pub fn check_verify_agreement(
    param: ParamSet,
    label: &str,
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
    expected_valid: Option<bool>,
    report: &mut DiffReport,
) -> (VerifyOutcome, VerifyOutcome) {
    report.adversarial_checks += 1;
    let rc = verify(Backend::RustCryptoMlDsa, param, pk, msg, ctx, sig);
    let fp = verify(Backend::Fips204, param, pk, msg, ctx, sig);

    if rc.is_valid() != fp.is_valid() {
        report.discrepancies.push(Discrepancy {
            param,
            check: format!("consensus_split:{label}"),
            detail: format!("ml-dsa={rc:?} vs fips204={fp:?}"),
        });
    }

    if let Some(expected) = expected_valid
        && (rc.is_valid() != expected || fp.is_valid() != expected)
    {
        report.discrepancies.push(Discrepancy {
            param,
            check: format!("expected_validity_mismatch:{label}"),
            detail: format!("expected valid={expected}, got ml-dsa={rc:?}, fips204={fp:?}"),
        });
    }

    (rc, fp)
}

/// Run randomized differential fuzzing across the chosen parameter sets.
///
/// Each iteration generates a fresh 32-byte seed, random message, random context (including
/// boundary lengths 0, 255, and >255), checks byte-identical keygen & deterministic signing,
/// cross-verifies signatures, and applies random surgical & raw byte-level mutations.
pub fn run_fuzz_campaign(params: &[ParamSet], iterations: usize, master_seed: u64) -> DiffReport {
    let mut rng = ChaCha20Rng::seed_from_u64(master_seed);
    let mut report = DiffReport::default();

    for iter in 0..iterations {
        let param = params[iter % params.len()];
        let mut xi = [0u8; 32];
        rng.fill(&mut xi);

        let msg_len = match iter % 5 {
            0 => 0,
            1 => 1,
            2 => 32,
            3 => rng.random_range(1..256),
            _ => rng.random_range(256..2048),
        };
        let mut msg = vec![0u8; msg_len];
        rng.fill(msg.as_mut_slice());

        // Include empty ctx, random ctx, max-length 255 ctx, and invalid 256+ ctx.
        let ctx_len = match iter % 10 {
            0 => 0,
            1 => 255,
            2 => 256,
            _ => rng.random_range(1..64),
        };
        let mut ctx = vec![0u8; ctx_len];
        rng.fill(ctx.as_mut_slice());

        let pk = check_keygen(param, &xi, &mut report);
        let Some(sig) = check_sign_and_cross_verify(param, &xi, &pk, &msg, &ctx, &mut report)
        else {
            // Expected when ctx_len > 255.
            continue;
        };

        // Apply one surgical FIPS 204 mutation per iteration.
        let mutation = MutationKind::ALL[iter % MutationKind::ALL.len()];
        let mutated = apply_mutation(param, mutation, &pk, &msg, &ctx, &sig);
        check_verify_agreement(
            param,
            &format!("fuzz_iter_{iter}_{mutation:?}"),
            &mutated.pk,
            &mutated.msg,
            &mutated.ctx,
            &mutated.sig,
            Some(false),
            &mut report,
        );

        // Apply an unstructured random bit-flip in the signature.
        let mut raw_mut_sig = sig.clone();
        let byte_idx = rng.random_range(0..raw_mut_sig.len());
        let bit_mask = 1u8 << rng.random_range(0..8);
        raw_mut_sig[byte_idx] ^= bit_mask;
        check_verify_agreement(
            param,
            &format!("fuzz_iter_{iter}_raw_sig_bitflip_{byte_idx}"),
            &pk,
            &msg,
            &ctx,
            &raw_mut_sig,
            None,
            &mut report,
        );
    }

    report
}
