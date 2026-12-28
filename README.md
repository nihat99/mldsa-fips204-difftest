# mldsa-fips204-difftest

Cross-implementation differential tester, randomized fuzzer, and conformance/adversarial vector suite for **NIST FIPS 204 (ML-DSA-44, ML-DSA-65, ML-DSA-87)** in Rust.

Compares two independent pure-Rust FIPS 204 implementations head-to-head and verifies both against independent upstream test vectors (**NIST ACVP** and **C2SP/Wycheproof**):
- **[`ml-dsa`](https://crates.io/crates/ml-dsa)** (RustCrypto, locked to `0.1.3` in `Cargo.lock`)
- **[`fips204`](https://crates.io/crates/fips204)** (Integrity Chain / pure-Rust FIPS 204, locked to `0.5.2` in `Cargo.lock`)

`mldsa-fips204-difftest` is listed in [AppliedPQC/awesome-pqc](https://github.com/AppliedPQC/awesome-pqc#test-vectors-and-conformance) under **Test vectors and conformance**.

## Why ML-DSA Canonicality Matters for Consensus Engines

Modern post-quantum L1s, validator networks, and Rust consensus frameworks adopting ML-DSA for validator attestations and transaction signatures face **consensus-splitting and signature-malleability bugs** that happy-path unit tests miss:

1. **Hint Vector Encoding (`HintBitUnpack`, FIPS 204 Algorithm 21)**
   - In FIPS 204, the hint section `h` has fixed length `omega + k` bytes: `omega` index bytes followed by `k` cumulative polynomial offsets `y[0..k]`.
   - Every unused trailing byte `h[y[k-1]..omega]` **must be `0x00`**.
   - Cumulative offsets must satisfy `0 <= y[0] <= ... <= y[k-1] <= omega`, and indices within each polynomial must be **strictly increasing** (no duplicates, no swapped/out-of-order pairs).
   - Accepting a reordered or duplicated hint index, or non-zero trailing padding, allows malleable encodings of the exact same valid signature to split strict vs. lenient verifiers.
2. **Response Vector Infinity-Norm Bounds (`||z||_inf < gamma1 - beta`)**
   - Coefficients of `z` are bit-packed as `gamma1 - z_i` (18-bit packed for ML-DSA-44; 20-bit packed for ML-DSA-65/87).
   - Overwriting a coefficient of `z` in an existing signature also changes `w'_1` and `c_tilde`, so it does **not** isolate the `||z||_inf < gamma1 - beta` check on its own. Isolating that check requires signatures whose recomputed `c_tilde` still matches while `||z||_inf >= gamma1 - beta`, covered here via committed upstream **C2SP/Wycheproof** `InfinityNormViolation` vectors (including exact `+(gamma1 - beta)` and `-(gamma1 - beta)` boundaries across all three parameter sets).
3. **Domain Separation & Context String Length (`|ctx| <= 255`)**
   - FIPS 204 mandates rejecting any context string longer than 255 bytes in both `ML-DSA.Sign` and `ML-DSA.Verify`.

## What Is Tested

| Suite | Coverage |
|---|---|
| **Independent NIST ACVP Vectors** | 36 verbatim vectors (`vectors/nist_acvp_vectors.json`) from [`usnistgov/ACVP-Server`](https://github.com/usnistgov/ACVP-Server) (`3adf0837732e`): 9 `ML-DSA-keyGen-FIPS204`, 9 deterministic external pure `ML-DSA-sigGen-FIPS204`, and 18 `ML-DSA-sigVer-FIPS204` vectors across ML-DSA-44/65/87, checking both crates against independent NIST expected outputs |
| **Upstream C2SP/Wycheproof Isolating Suite** | 43 verbatim vectors (`vectors/wycheproof_isolating_vectors.json`) from [`C2SP/wycheproof`](https://github.com/C2SP/wycheproof) (`cb2308fa39a7`, Apache-2.0): isolating `InfinityNormViolation` vectors (including exact `+(gamma1 - beta)` and `-(gamma1 - beta)` boundaries), `InvalidHintsEncoding` (reverse order, repeated hint, non-zero padding, backward limits, `omega + 1` overflow), and ML-DSA-87 `MissingReduction` NTT edge cases |
| **In-Place Isolating Hint Suite** | `tests/isolating.rs` + `src/mutations.rs`: swaps and repeats existing hint indices in place (`HintDescendingIndexInPoly`, `HintDuplicateIndexInPoly`) and sets non-zero trailing padding (`HintNonZeroTrailingPadding`) while keeping the decoded hint bitvector and `c_tilde` identical |
| **Differential Adversarial Suite** | 102 committed vectors (`vectors/adversarial_vectors.json`) across all 3 parameter sets covering 29 surgical mutations (3 check-isolating hint mutations + 26 structural/decoding/domain mutations) + swapped parameter sets + wrong keypairs |
| **Deterministic KeyGen, Sign & Randomized Fuzzer** | Byte-identical `pk`, `sk`, and deterministic signatures (`rnd = 0^32`), bidirectional cross-verification, `0`/`255`/`256` context boundaries, and seeded CLI fuzzing |

## Mutation-Testing Verification

Verified by removing one check at a time from vendored copies of `ml-dsa` (`0.1.3`) and `fips204` (`0.5.2`) and running `cargo test --test adversarial_tests --test isolating`:

| Check removed | Crates changed | Caught? | Caught by |
|---|---|---|---|
| `\|\|z\|\|_inf < gamma1 - beta` in verification | both | **yes** | `wycheproof_isolating_norm_and_hint_vectors_pass` |
| `\|\|z\|\|_inf < gamma1 - beta` in verification | `fips204` only | **yes** | `wycheproof_isolating_norm_and_hint_vectors_pass` |
| `\|\|z\|\|_inf < gamma1 - beta` in verification | `ml-dsa` only | **yes** | `wycheproof_isolating_norm_and_hint_vectors_pass` |
| hint indices strictly increasing | both | **yes** | `adversarial_tests` & `isolating_hint_mutations` & Wycheproof |
| hint indices strictly increasing | `fips204` only | **yes** | `adversarial_tests` & `isolating_hint_mutations` & Wycheproof |
| unused hint bytes are zero | both | **yes** | `adversarial_tests` & `isolating_hint_mutations` & Wycheproof |

### Mutation Matrix Distinction (`src/mutations.rs`)

- **Check-isolating mutations (only the targeted check fails; `c_tilde` still matches on a lenient verifier):**
  - `HintNonZeroTrailingPadding` — sets a non-zero byte in `h[y[k-1]..omega]`.
  - `HintDescendingIndexInPoly` — swaps two adjacent existing hint indices in place within a polynomial.
  - `HintDuplicateIndexInPoly` — repeats an existing hint index in place and shifts cumulative counts `y[p..k]` (requires `used < omega`).
  - Plus the upstream **C2SP/Wycheproof** `InfinityNormViolation` vectors in `vectors/wycheproof_isolating_vectors.json` for `||z||_inf < gamma1 - beta`.
- **Structural / differential mutations (test decoding, bounds handling, and rejection agreement across backends; also alter `c_tilde` or length):**
  - Hint structure (5 classes): `omega + 1`, `255`, non-monotonic `y[0] > y[1]`, all-`0xFF`, zeroed hints.
  - `z` structural mutations (5 classes): overwriting `z[0][0]` with `+(gamma1 - beta)`, `-(gamma1 - beta)`, `+gamma1`, `-(gamma1 - 1)`, or flipping a packed bit.
  - `c_tilde` integrity (3 classes), public key mutations (7 classes), signature length & domain separation (8 classes).

## Usage

### Run the Full Conformance, Isolating & Differential Test Suite

```bash
cargo test --all-targets
```

### Run the Differential Fuzzer & Vector Verifier CLI

```bash
# Verify all three committed vector suites (adversarial + C2SP/Wycheproof + NIST ACVP) + 500 fuzz rounds
cargo run --release -- \
  --verify-vectors vectors/adversarial_vectors.json \
  --verify-wycheproof vectors/wycheproof_isolating_vectors.json \
  --verify-acvp vectors/nist_acvp_vectors.json \
  --iterations 500

# Emit machine-readable JSON discrepancy report (exits non-zero on any mismatch)
cargo run --release -- --iterations 200 --seed 42 --json

# Restrict fuzzing to a single parameter set (44, 65, or 87)
cargo run --release -- --param 65 --iterations 250
```

### Regenerate the Self-Generated Differential Adversarial Suite

```bash
cargo run --release -- --generate-vectors vectors/adversarial_vectors.json
```

## Repository Layout

```text
.
├── .github/workflows/ci.yml                 # fmt, clippy (-D warnings), cargo test, CLI conformance & fuzz run
├── Cargo.lock                               # Committed lockfile pinning ml-dsa 0.1.3 and fips204 0.5.2
├── src/
│   ├── backends.rs                          # Unified wrappers for ml-dsa (RustCrypto) and fips204
│   ├── differential.rs                      # Byte-level differential checks & randomized fuzz runner
│   ├── lib.rs                               # Library entry point
│   ├── main.rs                              # CLI binary
│   ├── mutations.rs                         # In-place isolating hint mutators & structural FIPS 204 mutators
│   ├── params.rs                            # Exact FIPS 204 Table 1/2 structural constants
│   └── vectors.rs                           # Loaders & verifiers for adversarial, Wycheproof, and NIST ACVP JSON suites
├── tests/
│   ├── adversarial_tests.rs                 # 102 differential adversarial vectors + targeted hint/z assertions
│   ├── differential_tests.rs                # Deterministic keygen, signing, cross-verify, ctx bounds, fuzz smoke
│   └── isolating.rs                         # Check-isolating hint tests + C2SP/Wycheproof + NIST ACVP conformance tests
└── vectors/
    ├── adversarial_vectors.json             # 102 differential adversarial vectors (regenerable)
    ├── nist_acvp_vectors.json               # 36 verbatim NIST ACVP FIPS 204 vectors (keyGen, sigGen, sigVer)
    └── wycheproof_isolating_vectors.json    # 43 verbatim C2SP/Wycheproof isolating ML-DSA vectors (Apache-2.0)
```

## Third-Party Test Vectors & Attribution

- `vectors/wycheproof_isolating_vectors.json`: verbatim subset from [C2SP/wycheproof](https://github.com/C2SP/wycheproof) (`cb2308fa39a7451e03405ef4796d62dc9924d82d`), licensed under **Apache-2.0**.
- `vectors/nist_acvp_vectors.json`: verbatim subset from [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) (`3adf0837732eab0f801b387692b2db2166687208`), NIST public domain (U.S. Government work).
- `tests/isolating.rs` (`isolating_hint_mutations`): adapted from the MIT-licensed test contributed by `@eigmax` in [#1](https://github.com/nihat99/mldsa-fips204-difftest/issues/1).

## License

MIT — see [LICENSE](LICENSE).
