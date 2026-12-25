use serde::{Deserialize, Serialize};
use std::fmt;

/// FIPS 204 ML-DSA parameter sets (NIST FIPS 204, Table 1 & Table 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ParamSet {
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
}

/// Exact FIPS 204 byte-layout and algebraic parameters for a given parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParamSpec {
    pub name: &'static str,
    pub k: usize,
    pub l: usize,
    pub eta: usize,
    pub tau: usize,
    pub beta: u32,
    pub gamma1: u32,
    pub gamma1_bits: usize,
    pub omega: usize,
    pub lambda_bytes: usize,
    pub pk_len: usize,
    pub sk_len: usize,
    pub sig_len: usize,
    pub c_tilde_len: usize,
    pub z_len: usize,
    pub hint_len: usize,
}

impl ParamSet {
    /// All three FIPS 204 parameter sets in ascending security order.
    pub const ALL: [ParamSet; 3] = [ParamSet::MlDsa44, ParamSet::MlDsa65, ParamSet::MlDsa87];

    /// Return exact FIPS 204 structural constants for this parameter set.
    pub const fn spec(self) -> ParamSpec {
        match self {
            ParamSet::MlDsa44 => ParamSpec {
                name: "ML-DSA-44",
                k: 4,
                l: 4,
                eta: 2,
                tau: 39,
                beta: 78,
                gamma1: 1 << 17,
                gamma1_bits: 18,
                omega: 80,
                lambda_bytes: 32,
                pk_len: 1312,
                sk_len: 2560,
                sig_len: 2420,
                c_tilde_len: 32,
                z_len: 2304,
                hint_len: 84,
            },
            ParamSet::MlDsa65 => ParamSpec {
                name: "ML-DSA-65",
                k: 6,
                l: 5,
                eta: 4,
                tau: 49,
                beta: 196,
                gamma1: 1 << 19,
                gamma1_bits: 20,
                omega: 55,
                lambda_bytes: 48,
                pk_len: 1952,
                sk_len: 4032,
                sig_len: 3309,
                c_tilde_len: 48,
                z_len: 3200,
                hint_len: 61,
            },
            ParamSet::MlDsa87 => ParamSpec {
                name: "ML-DSA-87",
                k: 8,
                l: 7,
                eta: 2,
                tau: 60,
                beta: 120,
                gamma1: 1 << 19,
                gamma1_bits: 20,
                omega: 75,
                lambda_bytes: 64,
                pk_len: 2592,
                sk_len: 4896,
                sig_len: 4627,
                c_tilde_len: 64,
                z_len: 4480,
                hint_len: 83,
            },
        }
    }

    /// Byte range of c_tilde inside a canonical signature.
    pub const fn c_tilde_range(self) -> std::ops::Range<usize> {
        0..self.spec().c_tilde_len
    }

    /// Byte range of packed z vector inside a canonical signature.
    pub const fn z_range(self) -> std::ops::Range<usize> {
        let s = self.spec();
        s.c_tilde_len..(s.c_tilde_len + s.z_len)
    }

    /// Byte range of packed hint vector h inside a canonical signature.
    pub const fn hint_range(self) -> std::ops::Range<usize> {
        let s = self.spec();
        (s.c_tilde_len + s.z_len)..s.sig_len
    }

    /// Return a different parameter set for cross-parameter mismatch tests.
    pub const fn other(self) -> ParamSet {
        match self {
            ParamSet::MlDsa44 => ParamSet::MlDsa65,
            ParamSet::MlDsa65 => ParamSet::MlDsa87,
            ParamSet::MlDsa87 => ParamSet::MlDsa44,
        }
    }
}

impl fmt::Display for ParamSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.spec().name)
    }
}
