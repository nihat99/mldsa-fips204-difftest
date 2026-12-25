//! Cross-implementation differential tester and Wycheproof-style adversarial test vector suite
//! for NIST FIPS 204 (ML-DSA-44, ML-DSA-65, ML-DSA-87).
//!
//! Compares two independent pure-Rust implementations:
//! - RustCrypto `ml-dsa`
//! - `fips204`
//!
//! Any divergence in key derivation, deterministic signing, hint canonicality, `z` norm bounds,
//! or context-string validation is flagged immediately as a potential consensus-splitting bug.

pub mod backends;
pub mod differential;
pub mod mutations;
pub mod params;
pub mod vectors;
