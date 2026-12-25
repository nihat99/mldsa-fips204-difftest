use crate::params::ParamSet;
use fips204::traits::{
    KeyGen as FipsKeyGen, SerDes, Signer as FipsSigner, Verifier as FipsVerifier,
};
use ml_dsa::{
    ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature,
    SigningKey, VerifyingKey,
};

/// Identifier for each independent Rust FIPS 204 implementation under test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// RustCrypto ml-dsa crate.
    RustCryptoMlDsa,
    /// Independent fips204 crate.
    Fips204,
}

impl Backend {
    pub const fn name(self) -> &'static str {
        match self {
            Backend::RustCryptoMlDsa => "ml-dsa (RustCrypto)",
            Backend::Fips204 => "fips204",
        }
    }
}

/// Raw FIPS 204 keypair bytes (pk and expanded sk).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeypairBytes {
    pub pk: Vec<u8>,
    pub sk: Vec<u8>,
}

/// Result of verifying a signature against raw public key and signature bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// Signature was accepted as valid.
    Valid,
    /// Public key bytes were rejected during decoding/length validation.
    InvalidPublicKey,
    /// Signature bytes were rejected during decoding/length validation.
    InvalidSignatureEncoding,
    /// Decoding succeeded, but cryptographic verification rejected the signature.
    Rejected,
}

impl VerifyOutcome {
    pub const fn is_valid(self) -> bool {
        matches!(self, VerifyOutcome::Valid)
    }
}

fn rc_keygen<P: MlDsaParams>(xi: &[u8; 32]) -> KeypairBytes {
    let seed = ml_dsa::Seed::from(*xi);
    let sk = SigningKey::<P>::from_seed(&seed);
    let expanded = sk.expanded_key();
    let pk = expanded.verifying_key().encode();
    // Intentionally compare the full FIPS 204 expanded secret-key encoding against fips204.
    #[allow(deprecated)]
    let sk_bytes = expanded.to_expanded();
    KeypairBytes {
        pk: pk.as_slice().to_vec(),
        sk: sk_bytes.as_slice().to_vec(),
    }
}

fn rc_sign_deterministic<P: MlDsaParams>(
    xi: &[u8; 32],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, String> {
    let seed = ml_dsa::Seed::from(*xi);
    let sk = SigningKey::<P>::from_seed(&seed);
    let sig = sk
        .expanded_key()
        .sign_deterministic(msg, ctx)
        .map_err(|e| format!("{e}"))?;
    Ok(sig.encode().as_slice().to_vec())
}

fn rc_sign_deterministic_from_sk<P: MlDsaParams>(
    sk_bytes: &[u8],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, String> {
    let enc_sk = ExpandedSigningKeyBytes::<P>::try_from(sk_bytes)
        .map_err(|_| format!("invalid secret key length: {}", sk_bytes.len()))?;
    // Required to verify NIST ACVP ML-DSA-sigGen-FIPS204 vectors, which supply expanded sk bytes.
    #[allow(deprecated)]
    let expanded = ExpandedSigningKey::<P>::from_expanded(&enc_sk);
    let sig = expanded
        .sign_deterministic(msg, ctx)
        .map_err(|e| format!("{e}"))?;
    Ok(sig.encode().as_slice().to_vec())
}

fn rc_verify<P: MlDsaParams>(
    pk_bytes: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8],
) -> VerifyOutcome {
    let Ok(enc_pk) = ml_dsa::EncodedVerifyingKey::<P>::try_from(pk_bytes) else {
        return VerifyOutcome::InvalidPublicKey;
    };
    let vk = VerifyingKey::<P>::decode(&enc_pk);

    let Ok(enc_sig) = ml_dsa::EncodedSignature::<P>::try_from(sig_bytes) else {
        return VerifyOutcome::InvalidSignatureEncoding;
    };
    let Some(sig) = Signature::<P>::decode(&enc_sig) else {
        return VerifyOutcome::InvalidSignatureEncoding;
    };

    if vk.verify_with_context(msg, ctx, &sig) {
        VerifyOutcome::Valid
    } else {
        VerifyOutcome::Rejected
    }
}

fn fips_keygen(param: ParamSet, xi: &[u8; 32]) -> KeypairBytes {
    match param {
        ParamSet::MlDsa44 => {
            let (pk, sk) = fips204::ml_dsa_44::KG::keygen_from_seed(xi);
            KeypairBytes {
                pk: pk.into_bytes().to_vec(),
                sk: sk.into_bytes().to_vec(),
            }
        }
        ParamSet::MlDsa65 => {
            let (pk, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(xi);
            KeypairBytes {
                pk: pk.into_bytes().to_vec(),
                sk: sk.into_bytes().to_vec(),
            }
        }
        ParamSet::MlDsa87 => {
            let (pk, sk) = fips204::ml_dsa_87::KG::keygen_from_seed(xi);
            KeypairBytes {
                pk: pk.into_bytes().to_vec(),
                sk: sk.into_bytes().to_vec(),
            }
        }
    }
}

fn fips_sign_deterministic(
    param: ParamSet,
    xi: &[u8; 32],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, String> {
    let rnd = [0u8; 32];
    match param {
        ParamSet::MlDsa44 => {
            let (_pk, sk) = fips204::ml_dsa_44::KG::keygen_from_seed(xi);
            sk.try_sign_with_seed(&rnd, msg, ctx)
                .map(|s| s.to_vec())
                .map_err(|e| e.to_string())
        }
        ParamSet::MlDsa65 => {
            let (_pk, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(xi);
            sk.try_sign_with_seed(&rnd, msg, ctx)
                .map(|s| s.to_vec())
                .map_err(|e| e.to_string())
        }
        ParamSet::MlDsa87 => {
            let (_pk, sk) = fips204::ml_dsa_87::KG::keygen_from_seed(xi);
            sk.try_sign_with_seed(&rnd, msg, ctx)
                .map(|s| s.to_vec())
                .map_err(|e| e.to_string())
        }
    }
}

fn fips_sign_deterministic_from_sk(
    param: ParamSet,
    sk_bytes: &[u8],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, String> {
    let rnd = [0u8; 32];
    match param {
        ParamSet::MlDsa44 => {
            let arr: [u8; fips204::ml_dsa_44::SK_LEN] = sk_bytes
                .try_into()
                .map_err(|_| format!("invalid sk length: {}", sk_bytes.len()))?;
            let sk =
                fips204::ml_dsa_44::PrivateKey::try_from_bytes(arr).map_err(|e| e.to_string())?;
            sk.try_sign_with_seed(&rnd, msg, ctx)
                .map(|s| s.to_vec())
                .map_err(|e| e.to_string())
        }
        ParamSet::MlDsa65 => {
            let arr: [u8; fips204::ml_dsa_65::SK_LEN] = sk_bytes
                .try_into()
                .map_err(|_| format!("invalid sk length: {}", sk_bytes.len()))?;
            let sk =
                fips204::ml_dsa_65::PrivateKey::try_from_bytes(arr).map_err(|e| e.to_string())?;
            sk.try_sign_with_seed(&rnd, msg, ctx)
                .map(|s| s.to_vec())
                .map_err(|e| e.to_string())
        }
        ParamSet::MlDsa87 => {
            let arr: [u8; fips204::ml_dsa_87::SK_LEN] = sk_bytes
                .try_into()
                .map_err(|_| format!("invalid sk length: {}", sk_bytes.len()))?;
            let sk =
                fips204::ml_dsa_87::PrivateKey::try_from_bytes(arr).map_err(|e| e.to_string())?;
            sk.try_sign_with_seed(&rnd, msg, ctx)
                .map(|s| s.to_vec())
                .map_err(|e| e.to_string())
        }
    }
}

fn fips_verify(
    param: ParamSet,
    pk_bytes: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8],
) -> VerifyOutcome {
    match param {
        ParamSet::MlDsa44 => {
            let Ok(pk_arr): Result<[u8; fips204::ml_dsa_44::PK_LEN], _> = pk_bytes.try_into()
            else {
                return VerifyOutcome::InvalidPublicKey;
            };
            let Ok(pk) = fips204::ml_dsa_44::PublicKey::try_from_bytes(pk_arr) else {
                return VerifyOutcome::InvalidPublicKey;
            };
            let Ok(sig_arr): Result<[u8; fips204::ml_dsa_44::SIG_LEN], _> = sig_bytes.try_into()
            else {
                return VerifyOutcome::InvalidSignatureEncoding;
            };
            if pk.verify(msg, &sig_arr, ctx) {
                VerifyOutcome::Valid
            } else {
                VerifyOutcome::Rejected
            }
        }
        ParamSet::MlDsa65 => {
            let Ok(pk_arr): Result<[u8; fips204::ml_dsa_65::PK_LEN], _> = pk_bytes.try_into()
            else {
                return VerifyOutcome::InvalidPublicKey;
            };
            let Ok(pk) = fips204::ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
                return VerifyOutcome::InvalidPublicKey;
            };
            let Ok(sig_arr): Result<[u8; fips204::ml_dsa_65::SIG_LEN], _> = sig_bytes.try_into()
            else {
                return VerifyOutcome::InvalidSignatureEncoding;
            };
            if pk.verify(msg, &sig_arr, ctx) {
                VerifyOutcome::Valid
            } else {
                VerifyOutcome::Rejected
            }
        }
        ParamSet::MlDsa87 => {
            let Ok(pk_arr): Result<[u8; fips204::ml_dsa_87::PK_LEN], _> = pk_bytes.try_into()
            else {
                return VerifyOutcome::InvalidPublicKey;
            };
            let Ok(pk) = fips204::ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else {
                return VerifyOutcome::InvalidPublicKey;
            };
            let Ok(sig_arr): Result<[u8; fips204::ml_dsa_87::SIG_LEN], _> = sig_bytes.try_into()
            else {
                return VerifyOutcome::InvalidSignatureEncoding;
            };
            if pk.verify(msg, &sig_arr, ctx) {
                VerifyOutcome::Valid
            } else {
                VerifyOutcome::Rejected
            }
        }
    }
}

/// Run deterministic FIPS 204 ML-DSA.KeyGen_internal(xi) on the selected backend.
pub fn keygen_from_seed(backend: Backend, param: ParamSet, xi: &[u8; 32]) -> KeypairBytes {
    match backend {
        Backend::RustCryptoMlDsa => match param {
            ParamSet::MlDsa44 => rc_keygen::<MlDsa44>(xi),
            ParamSet::MlDsa65 => rc_keygen::<MlDsa65>(xi),
            ParamSet::MlDsa87 => rc_keygen::<MlDsa87>(xi),
        },
        Backend::Fips204 => fips_keygen(param, xi),
    }
}

/// Run deterministic FIPS 204 ML-DSA.Sign(sk, M, ctx) with rnd = 0^32 on the selected backend.
pub fn sign_deterministic(
    backend: Backend,
    param: ParamSet,
    xi: &[u8; 32],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, String> {
    match backend {
        Backend::RustCryptoMlDsa => match param {
            ParamSet::MlDsa44 => rc_sign_deterministic::<MlDsa44>(xi, msg, ctx),
            ParamSet::MlDsa65 => rc_sign_deterministic::<MlDsa65>(xi, msg, ctx),
            ParamSet::MlDsa87 => rc_sign_deterministic::<MlDsa87>(xi, msg, ctx),
        },
        Backend::Fips204 => fips_sign_deterministic(param, xi, msg, ctx),
    }
}

/// Run deterministic FIPS 204 ML-DSA.Sign(sk, M, ctx) with rnd = 0^32 from an expanded secret key.
pub fn sign_deterministic_from_sk(
    backend: Backend,
    param: ParamSet,
    sk_bytes: &[u8],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, String> {
    match backend {
        Backend::RustCryptoMlDsa => match param {
            ParamSet::MlDsa44 => rc_sign_deterministic_from_sk::<MlDsa44>(sk_bytes, msg, ctx),
            ParamSet::MlDsa65 => rc_sign_deterministic_from_sk::<MlDsa65>(sk_bytes, msg, ctx),
            ParamSet::MlDsa87 => rc_sign_deterministic_from_sk::<MlDsa87>(sk_bytes, msg, ctx),
        },
        Backend::Fips204 => fips_sign_deterministic_from_sk(param, sk_bytes, msg, ctx),
    }
}

/// Run FIPS 204 ML-DSA.Verify(pk, M, sigma, ctx) on raw public key and signature bytes.
pub fn verify(
    backend: Backend,
    param: ParamSet,
    pk_bytes: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8],
) -> VerifyOutcome {
    match backend {
        Backend::RustCryptoMlDsa => match param {
            ParamSet::MlDsa44 => rc_verify::<MlDsa44>(pk_bytes, msg, ctx, sig_bytes),
            ParamSet::MlDsa65 => rc_verify::<MlDsa65>(pk_bytes, msg, ctx, sig_bytes),
            ParamSet::MlDsa87 => rc_verify::<MlDsa87>(pk_bytes, msg, ctx, sig_bytes),
        },
        Backend::Fips204 => fips_verify(param, pk_bytes, msg, ctx, sig_bytes),
    }
}
