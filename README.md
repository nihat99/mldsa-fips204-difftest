# mldsa-fips204-difftest

Cross-implementation differential tester, randomized fuzzer, and Wycheproof-style adversarial test vector suite for **NIST FIPS 204 (ML-DSA-44, ML-DSA-65, ML-DSA-87)** in Rust.

Compares two independent pure-Rust FIPS 204 implementations head-to-head:
- **[`ml-dsa`](https://crates.io/crates/ml-dsa)** (RustCrypto, `0.1.1`)
- **[`fips204`](https://crates.io/crates/fips204)** (Integrity Chain / pure-Rust FIPS 204, `0.5.2`)

## Why ML-DSA Canonicality Matters for Consensus Engines

Modern post-quantum L1s, validator networks, and Rust consensus frameworks adopting ML-DSA for validator attestations and transaction signatures face a class of **consensus-splitting and signature-malleability bugs** that do not appear in happy-path unit tests:

1. **Hint Vector Encoding (`HintBitUnpack`, FIPS 204 Algorithm 21)**
   - In FIPS 204, the hint section `h` has fixed length `omega + k` bytes: `omega` index bytes followed by `k` cumulative polynomial offsets `y[0..k]`.
   - Every unused trailing byte `h[y[k-1]..omega]` **must be `0x00`**. A verifier that stops reading at `y[k-1]` without zero-checking the tail accepts malleable signatures, allowing an adversary to split a network between strict and lenient nodes.
   - Similarly, cumulative offsets must satisfy `0 <= y[0] <= ... <= y[k-1] <= omega`, and indices within each polynomial must be **strictly increasing** (no duplicates, no out-of-order pairs).
2. **Response Vector Infinity-Norm Bounds (`||z||_inf < gamma1 - beta`)**
   - Coefficients of `z` are bit-packed as `gamma1 - z_i` (18-bit packed for ML-DSA-44; 20-bit packed for ML-DSA-65/87).
   - Off-by-one boundary checks at `z_i = +(gamma1 - beta)` or `z_i = -(gamma1 - beta)`, or accepting `z_i = +gamma1` (raw encoded `0`), violate FIPS 204 verification soundness and can diverge across implementations.
3. **Domain Separation & Context String Length (`|ctx| <= 255`)**
   - FIPS 204 mandates rejecting any context string longer than 255 bytes in both `ML-DSA.Sign` and `ML-DSA.Verify`. Silently truncating `ctx.len() as u8` is a classic cross-implementation divergence bug.

`mldsa-fips204-difftest` asserts **exact byte-level equality** on deterministic key derivation and deterministic signing, **bidirectional cross-verification**, and **strict rejection agreement** across 102 structured Wycheproof-style adversarial vectors plus randomized fuzzing.

## What Is Tested

| Suite | Coverage |
|---|---|
| **Deterministic KeyGen** | Identical 32-byte seed `xi` -> byte-identical `pk` and expanded `sk` across ML-DSA-44, ML-DSA-65, and ML-DSA-87 |
| **Deterministic Signing & Cross-Verify** | `rnd = 0^32` -> byte-identical signatures across both crates; `ml-dsa` verifies `fips204` signatures and vice versa |
| **Context Boundaries** | Empty context (`0` B), non-empty context, max-length context (`255` B), and mandatory rejection of `256+` B contexts |
| **Wycheproof-Style Adversarial Suite** | 102 committed JSON vectors (`vectors/adversarial_vectors.json`) across all 3 parameter sets covering 29 surgical mutation classes + swapped parameter sets + wrong keypairs |
| **Randomized Differential Fuzzer** | CLI campaign generating random seeds, messages, contexts, surgical FIPS 204 mutations, and raw signature bit-flips; exits non-zero on any discrepancy |

### Adversarial Mutation Matrix (All 3 Parameter Sets)

- **Hint canonicality (8 classes):** non-zero trailing padding byte, excess weight `omega + 1`, excess weight `255`, non-monotonic cumulative counts `y[0] > y[1]`, duplicate hint index within a polynomial, descending hint indices, all-`0xFF` hint bytes, zeroed hint bytes.
- **`z` infinity-norm bounds (5 classes):** exact positive boundary `+(gamma1 - beta)`, exact negative boundary `-(gamma1 - beta)`, max positive `+gamma1`, max negative `-(gamma1 - 1)`, single bit-flip in packed `z`.
- **Challenge hash `c_tilde` (3 classes):** first-byte bit-flip, last-byte bit-flip, zeroed `c_tilde`.
- **Public key mutations (7 classes):** `rho` bit-flip, `t1` bit-flip, truncated `pk`, extended `pk`, all-zero `pk`, all-`0xFF` `pk`, valid keypair from different seed.
- **Signature length & domain separation (8 classes):** truncated sig, extended sig, empty sig, message bit-flip, appended zero byte, wrong context, 256-byte context, swapped parameter-set signature.

## Usage

### Run the Deterministic & Adversarial Test Suite

```bash
cargo test
```

### Run the Differential Fuzzer CLI

```bash
# Run 500 randomized differential rounds across ML-DSA-44, ML-DSA-65, and ML-DSA-87
cargo run --release -- --iterations 500

# Verify the committed Wycheproof-style JSON suite + 500 randomized rounds
cargo run --release -- --verify-vectors vectors/adversarial_vectors.json --iterations 500

# Emit machine-readable JSON discrepancy report (exits non-zero on any mismatch)
cargo run --release -- --iterations 200 --seed 42 --json

# Restrict to a single parameter set (44, 65, or 87)
cargo run --release -- --param 65 --iterations 250
```

### Regenerate the Committed Wycheproof-Style Vector Suite

```bash
cargo run --release -- --generate-vectors vectors/adversarial_vectors.json
```

## Repository Layout

```text
.
├── .github/workflows/ci.yml           # fmt, clippy (-D warnings), cargo test, CLI fuzz campaign
├── src/
│   ├── backends.rs                    # Unified wrappers for ml-dsa (RustCrypto) and fips204
│   ├── differential.rs                # Byte-level differential checks & randomized fuzz runner
│   ├── lib.rs                         # Library entry point
│   ├── main.rs                        # CLI binary
│   ├── mutations.rs                   # Surgical FIPS 204 bit-level adversarial mutators
│   ├── params.rs                      # Exact FIPS 204 Table 1/2 structural constants
│   └── vectors.rs                     # Wycheproof-style JSON schema, generator, and verifier
├── tests/
│   ├── adversarial_tests.rs           # 102 Wycheproof-style vectors + targeted hint/z assertions
│   └── differential_tests.rs          # Deterministic keygen, signing, cross-verify, ctx bounds, fuzz smoke
└── vectors/
    └── adversarial_vectors.json       # Committed Wycheproof-style JSON suite (102 vectors)
```

## License

MIT — see [LICENSE](LICENSE).
