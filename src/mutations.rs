use crate::params::ParamSet;

/// Surgical FIPS 204 adversarial mutation kinds targeting canonicality, bounds, and malleability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationKind {
    // --- Hint vector h (FIPS 204 Algorithm 21, HintBitUnpack) ---
    HintNonZeroTrailingPadding,
    HintExcessWeightOmegaPlusOne,
    HintExcessWeightMaxByte,
    HintNonMonotonicCumulativeCounts,
    HintDuplicateIndexInPoly,
    HintDescendingIndexInPoly,
    HintAllFf,
    HintZeroed,

    // --- Response vector z (FIPS 204 Algorithm 17 / ||z||_inf < gamma1 - beta) ---
    ZCoeffExactPositiveBound,
    ZCoeffExactNegativeBound,
    ZCoeffMaxPositiveGamma1,
    ZCoeffMaxNegative,
    ZSingleBitFlip,

    // --- Challenge hash c_tilde ---
    CTildeBitFlipFirst,
    CTildeBitFlipLast,
    CTildeZeroed,

    // --- Public key mutations ---
    PkBitFlipRho,
    PkBitFlipT1,
    PkTruncated,
    PkExtended,
    PkAllZero,
    PkAllFf,

    // --- Length & domain-separation mutations ---
    SigTruncated,
    SigExtended,
    SigEmpty,
    WrongMessageBitFlip,
    WrongMessageAppendedZero,
    WrongContext,
    ContextTooLong256,
}

impl MutationKind {
    pub const ALL: [MutationKind; 29] = [
        MutationKind::HintNonZeroTrailingPadding,
        MutationKind::HintExcessWeightOmegaPlusOne,
        MutationKind::HintExcessWeightMaxByte,
        MutationKind::HintNonMonotonicCumulativeCounts,
        MutationKind::HintDuplicateIndexInPoly,
        MutationKind::HintDescendingIndexInPoly,
        MutationKind::HintAllFf,
        MutationKind::HintZeroed,
        MutationKind::ZCoeffExactPositiveBound,
        MutationKind::ZCoeffExactNegativeBound,
        MutationKind::ZCoeffMaxPositiveGamma1,
        MutationKind::ZCoeffMaxNegative,
        MutationKind::ZSingleBitFlip,
        MutationKind::CTildeBitFlipFirst,
        MutationKind::CTildeBitFlipLast,
        MutationKind::CTildeZeroed,
        MutationKind::PkBitFlipRho,
        MutationKind::PkBitFlipT1,
        MutationKind::PkTruncated,
        MutationKind::PkExtended,
        MutationKind::PkAllZero,
        MutationKind::PkAllFf,
        MutationKind::SigTruncated,
        MutationKind::SigExtended,
        MutationKind::SigEmpty,
        MutationKind::WrongMessageBitFlip,
        MutationKind::WrongMessageAppendedZero,
        MutationKind::WrongContext,
        MutationKind::ContextTooLong256,
    ];

    pub const fn category(self) -> &'static str {
        match self {
            MutationKind::HintNonZeroTrailingPadding
            | MutationKind::HintExcessWeightOmegaPlusOne
            | MutationKind::HintExcessWeightMaxByte
            | MutationKind::HintNonMonotonicCumulativeCounts
            | MutationKind::HintDuplicateIndexInPoly
            | MutationKind::HintDescendingIndexInPoly
            | MutationKind::HintAllFf
            | MutationKind::HintZeroed => "hint_canonicality",

            MutationKind::ZCoeffExactPositiveBound
            | MutationKind::ZCoeffExactNegativeBound
            | MutationKind::ZCoeffMaxPositiveGamma1
            | MutationKind::ZCoeffMaxNegative
            | MutationKind::ZSingleBitFlip => "z_norm_bound",

            MutationKind::CTildeBitFlipFirst
            | MutationKind::CTildeBitFlipLast
            | MutationKind::CTildeZeroed => "c_tilde_integrity",

            MutationKind::PkBitFlipRho
            | MutationKind::PkBitFlipT1
            | MutationKind::PkTruncated
            | MutationKind::PkExtended
            | MutationKind::PkAllZero
            | MutationKind::PkAllFf => "public_key_mutation",

            MutationKind::SigTruncated | MutationKind::SigExtended | MutationKind::SigEmpty => {
                "signature_length"
            }

            MutationKind::WrongMessageBitFlip
            | MutationKind::WrongMessageAppendedZero
            | MutationKind::WrongContext
            | MutationKind::ContextTooLong256 => "domain_and_context",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            MutationKind::HintNonZeroTrailingPadding => {
                "Non-zero trailing padding byte in hint vector h[y[k-1]..omega] (classic malleability / consensus-split bug)"
            }
            MutationKind::HintExcessWeightOmegaPlusOne => {
                "Hint cumulative count y[k-1] = omega + 1 (exceeds max weight omega)"
            }
            MutationKind::HintExcessWeightMaxByte => {
                "Hint cumulative count y[k-1] = 255 (exceeds max weight omega)"
            }
            MutationKind::HintNonMonotonicCumulativeCounts => {
                "Hint cumulative counts non-monotonic: y[0] > y[1]"
            }
            MutationKind::HintDuplicateIndexInPoly => {
                "Duplicate hint index within polynomial 0 (violates strict monotonicity)"
            }
            MutationKind::HintDescendingIndexInPoly => {
                "Descending hint indices [20, 10] within polynomial 0 (violates strict monotonicity)"
            }
            MutationKind::HintAllFf => "Hint section overwritten with 0xFF bytes",
            MutationKind::HintZeroed => "Hint section completely zeroed out",
            MutationKind::ZCoeffExactPositiveBound => {
                "z[0][0] set to +(gamma1 - beta) (exact invalid positive infinity-norm boundary)"
            }
            MutationKind::ZCoeffExactNegativeBound => {
                "z[0][0] set to -(gamma1 - beta) (exact invalid negative infinity-norm boundary)"
            }
            MutationKind::ZCoeffMaxPositiveGamma1 => {
                "z[0][0] set to +gamma1 (encoded as 0; violates ||z||_inf < gamma1 - beta)"
            }
            MutationKind::ZCoeffMaxNegative => {
                "z[0][0] set to -(gamma1 - 1) (encoded as 2*gamma1 - 1; violates ||z||_inf < gamma1 - beta)"
            }
            MutationKind::ZSingleBitFlip => "Single bit flip inside packed response vector z",
            MutationKind::CTildeBitFlipFirst => {
                "Single bit flip in first byte of challenge hash c_tilde"
            }
            MutationKind::CTildeBitFlipLast => {
                "Single bit flip in last byte of challenge hash c_tilde"
            }
            MutationKind::CTildeZeroed => "Challenge hash c_tilde completely zeroed",
            MutationKind::PkBitFlipRho => "Single bit flip in public key seed rho (bytes 0..32)",
            MutationKind::PkBitFlipT1 => "Single bit flip in public key t1 polynomial encoding",
            MutationKind::PkTruncated => "Public key truncated by 1 byte",
            MutationKind::PkExtended => "Public key extended by 1 trailing byte",
            MutationKind::PkAllZero => "All-zero public key",
            MutationKind::PkAllFf => "All-0xFF public key",
            MutationKind::SigTruncated => "Signature truncated by 1 byte",
            MutationKind::SigExtended => "Signature extended by 1 trailing byte",
            MutationKind::SigEmpty => "Empty (0-byte) signature",
            MutationKind::WrongMessageBitFlip => "Single bit flip in signed message",
            MutationKind::WrongMessageAppendedZero => "Extra 0x00 byte appended to signed message",
            MutationKind::WrongContext => "Different context string used during verification",
            MutationKind::ContextTooLong256 => {
                "256-byte context string (FIPS 204 requires rejecting |ctx| > 255)"
            }
        }
    }
}

/// Mutated verification inputs produced from a valid baseline tuple.
#[derive(Debug, Clone)]
pub struct MutatedCase {
    pub kind: MutationKind,
    pub pk: Vec<u8>,
    pub msg: Vec<u8>,
    pub ctx: Vec<u8>,
    pub sig: Vec<u8>,
}

/// Overwrite coefficient 0 of polynomial 0 in the packed z vector with raw unsigned encoded_val.
///
/// Per FIPS 204 Algorithm 17 (BitPack for z):
/// - ML-DSA-44 uses 18-bit little-endian packed coefficients representing gamma1 - z_i.
/// - ML-DSA-65 and ML-DSA-87 use 20-bit little-endian packed coefficients representing gamma1 - z_i.
pub fn set_z0_coeff0_encoded(param: ParamSet, sig: &mut [u8], encoded_val: u32) {
    let spec = param.spec();
    let z_start = spec.c_tilde_len;
    match spec.gamma1_bits {
        18 => {
            let v = encoded_val & ((1 << 18) - 1);
            sig[z_start] = (v & 0xFF) as u8;
            sig[z_start + 1] = ((v >> 8) & 0xFF) as u8;
            sig[z_start + 2] = (sig[z_start + 2] & 0xFC) | (((v >> 16) & 0x03) as u8);
        }
        20 => {
            let v = encoded_val & ((1 << 20) - 1);
            sig[z_start] = (v & 0xFF) as u8;
            sig[z_start + 1] = ((v >> 8) & 0xFF) as u8;
            sig[z_start + 2] = (sig[z_start + 2] & 0xF0) | (((v >> 16) & 0x0F) as u8);
        }
        other => unreachable!("unsupported FIPS 204 gamma1 bit-width: {other}"),
    }
}

/// Apply a surgical FIPS 204 mutation to a valid (pk, msg, ctx, sig) tuple.
pub fn apply_mutation(
    param: ParamSet,
    kind: MutationKind,
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> MutatedCase {
    let spec = param.spec();
    let mut out_pk = pk.to_vec();
    let mut out_msg = msg.to_vec();
    let mut out_ctx = ctx.to_vec();
    let mut out_sig = sig.to_vec();

    let h_start = spec.c_tilde_len + spec.z_len;
    let y_start = h_start + spec.omega;

    match kind {
        MutationKind::HintNonZeroTrailingPadding => {
            let used = out_sig[y_start + spec.k - 1] as usize;
            if used < spec.omega {
                out_sig[h_start + spec.omega - 1] = 0x01;
            } else {
                out_sig[y_start + spec.k - 1] = (spec.omega - 1) as u8;
                out_sig[h_start + spec.omega - 1] = 0x42;
            }
        }
        MutationKind::HintExcessWeightOmegaPlusOne => {
            out_sig[y_start + spec.k - 1] = (spec.omega + 1) as u8;
        }
        MutationKind::HintExcessWeightMaxByte => {
            out_sig[y_start + spec.k - 1] = 0xFF;
        }
        MutationKind::HintNonMonotonicCumulativeCounts => {
            out_sig[h_start] = 1;
            out_sig[h_start + 1] = 2;
            out_sig[h_start + 2] = 3;
            out_sig[y_start] = 3;
            out_sig[y_start + 1] = 1;
        }
        MutationKind::HintDuplicateIndexInPoly => {
            for b in &mut out_sig[h_start..h_start + spec.omega] {
                *b = 0;
            }
            out_sig[h_start] = 10;
            out_sig[h_start + 1] = 10;
            for i in 0..spec.k {
                out_sig[y_start + i] = 2;
            }
        }
        MutationKind::HintDescendingIndexInPoly => {
            for b in &mut out_sig[h_start..h_start + spec.omega] {
                *b = 0;
            }
            out_sig[h_start] = 20;
            out_sig[h_start + 1] = 10;
            for i in 0..spec.k {
                out_sig[y_start + i] = 2;
            }
        }
        MutationKind::HintAllFf => {
            for b in &mut out_sig[h_start..spec.sig_len] {
                *b = 0xFF;
            }
        }
        MutationKind::HintZeroed => {
            for b in &mut out_sig[h_start..spec.sig_len] {
                *b = 0x00;
            }
        }
        MutationKind::ZCoeffExactPositiveBound => {
            set_z0_coeff0_encoded(param, &mut out_sig, spec.beta);
        }
        MutationKind::ZCoeffExactNegativeBound => {
            set_z0_coeff0_encoded(param, &mut out_sig, 2 * spec.gamma1 - spec.beta);
        }
        MutationKind::ZCoeffMaxPositiveGamma1 => {
            set_z0_coeff0_encoded(param, &mut out_sig, 0);
        }
        MutationKind::ZCoeffMaxNegative => {
            set_z0_coeff0_encoded(param, &mut out_sig, 2 * spec.gamma1 - 1);
        }
        MutationKind::ZSingleBitFlip => {
            out_sig[spec.c_tilde_len + 17] ^= 0x04;
        }
        MutationKind::CTildeBitFlipFirst => {
            out_sig[0] ^= 0x01;
        }
        MutationKind::CTildeBitFlipLast => {
            out_sig[spec.c_tilde_len - 1] ^= 0x80;
        }
        MutationKind::CTildeZeroed => {
            for b in &mut out_sig[0..spec.c_tilde_len] {
                *b = 0x00;
            }
        }
        MutationKind::PkBitFlipRho => {
            out_pk[0] ^= 0x01;
        }
        MutationKind::PkBitFlipT1 => {
            out_pk[32] ^= 0x01;
        }
        MutationKind::PkTruncated => {
            out_pk.pop();
        }
        MutationKind::PkExtended => {
            out_pk.push(0x00);
        }
        MutationKind::PkAllZero => {
            out_pk.fill(0x00);
        }
        MutationKind::PkAllFf => {
            out_pk.fill(0xFF);
        }
        MutationKind::SigTruncated => {
            out_sig.pop();
        }
        MutationKind::SigExtended => {
            out_sig.push(0x00);
        }
        MutationKind::SigEmpty => {
            out_sig.clear();
        }
        MutationKind::WrongMessageBitFlip => {
            if out_msg.is_empty() {
                out_msg.push(0x01);
            } else {
                out_msg[0] ^= 0x01;
            }
        }
        MutationKind::WrongMessageAppendedZero => {
            out_msg.push(0x00);
        }
        MutationKind::WrongContext => {
            if out_ctx.is_empty() {
                out_ctx.push(0x00);
            } else {
                out_ctx[0] ^= 0xFF;
            }
        }
        MutationKind::ContextTooLong256 => {
            out_ctx = vec![0x42u8; 256];
        }
    }

    MutatedCase {
        kind,
        pk: out_pk,
        msg: out_msg,
        ctx: out_ctx,
        sig: out_sig,
    }
}
