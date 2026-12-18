# Changelog

## 0.1.0

The first release of this fork of dojoengine/stark-vrf (upstream `f0a6d10`).
The Rust crate `stark-vrf` and the Cairo package `stark_vrf` implement the versioned suite
`ECVRF-STARK-POSEIDON-SSWU-V1`, specified in `docs/SPEC.md`. They run the same checks in the
same order, and give every input the same output or the same error.

**Every proof and output changes:** 0.1.0's are unrelated to upstream's, and coincide with them
only with negligible probability, so upgrade the prover and the verifier together, and tag
stored outputs with the version that made them. A key keeps its public key. An external review of the suite is pending: a
change to the construction after it would be a new suite version, with new outputs.

### The suite

- **Domain separation:** the suite string `ECVRF-STARK-POSEIDON-SSWU-V1` and four
  domain-separation tags, one felt at the head of each hash (encode to curve, the nonce, the
  challenge and the output).
- **The nonce is bound to the key and to H:** `k = Hash(DST_NONCE, x, H.x, H.y)`, rejected
  outside `[1, n)`.
- **Canonical proofs:** `s` must be below the group order n, and only the canonical square-root
  hint verifies, so no one without the key can turn a valid proof into another one.
- **No public proof-to-hash:** the output, beta, comes only from `prove` and `verify`.
- **One result in both languages:** the Rust verifier now gives the Cairo verifier's result on
  every input. It compares the challenge as a full felt, as Cairo did, where the earlier Rust
  verifier rejected a recomputed challenge at or above n. Both still reject U or V at the
  identity, as before.

### Cairo: breaking changes

- `verify` returns `Result<felt252, Error>` with five errors, `InvalidPublicKey`,
  `InvalidPoint`, `InvalidScalar`, `InvalidHint` and `ProofVerificationError`, from checks in a
  fixed order, and never panics. `PointAtInfinity` is removed.
- There is no `try_verify` (this fork had one before the suite): `verify` no longer panics.
- `proof_to_hash` is no longer public: use the beta that `verify` returns.
- `hash_to_curve` returns `Err(InvalidHint)` instead of panicking, and checks the public key
  first (`Err(InvalidPublicKey)`).
- `math::sqrt_ratio` and the re-export of `felt252_div` are removed.
- The input parameter is renamed `alpha` in `verify` (it was `seed`) and in `hash_to_curve` (it
  was `a`), which matters only to callers that pass it by name.

### Rust: breaking changes

- A new API, for the Stark curve only: `SecretKey` (`generate`, `from_bytes_be`, `public_key`,
  `prove`), `verify`, which returns beta, `enable_dit`, and the crate's own `Felt`, `Point` and
  `Proof`, laid out as the Cairo verifier's, the hint included.
- Removed: `ECVRF`, `StarkVRF`, `ScalarValue!`, `generate_public_key`,
  `hash_to_sqrt_ratio_hint`, `proof_to_hash`, and every arkworks type.
- The errors: the five verifier errors above, and `InvalidSecretKey`, `NonceOutOfRange` and
  `SelfCheckFailed`.
- `SecretKey` computes its public key once. `prove` takes no public key, and checks its proof
  before it returns it.

### Rust: a constant-time prover

- Key construction and `prove` are designed to run in constant time in the key, the nonce and
  alpha's value: the crate's own field, Poseidon, curve and map arithmetic, with masks instead
  of branches; a Montgomery ladder of fixed length over a blinded scalar, with complete
  addition formulas and randomized projective coordinates; Fermat inversion; wiping; no heap
  allocation; and PSTATE.DIT on aarch64 CPUs that have FEAT_DIT.
- arkworks and starknet-crypto are now only the tests' oracles: by default, the published crate
  depends on `rand_core` and `zeroize` alone.
- A CI check of the release assembly (no conditional branch beyond reviewed budgets, on x86_64
  and aarch64) is part of CI's `ci-ok` gate; dudect timing tests run weekly, as advisory
  checks. The remaining risks are listed in the README's "Side channels" section.

### Rust: the `starknet-types-core` feature

- Optional, off by default: `From` conversions both ways between the crate's `Felt` and
  starknet-types-core 0.2's, the felt of starknet-rs, for public values. There is none for
  `SecretKey`.

### Verification

- `vectors/ecvrf-v1.json`: 17 map, 100 proof, 100 rejection and 41 function-level vectors, and
  the digests of 64 and 10,000 proofs. A Python reference implementation, written from the
  specification alone (`tools/reference/`), writes them. Rust reproduces every value, and
  Cairo every value it computes and each rejection's exact error. The unversioned
  construction's vectors (`vectors/ecvrf.json`) are removed.
- A differential corpus: 256 proofs of the Rust prover, with 64 mutated variants each, on which
  the Rust verifier, the Cairo verifier and the reference give the same result; weekly, the
  corpus of a fresh seed.
- Mutation testing: cargo-mutants on each pull request's Rust changes, and on the whole crate
  weekly; curated mutations of the Cairo verifier.

### Gas

Cairo, in cairo-test's estimates with Scarb 2.22.0, against this fork's optimized verifier of
the unversioned construction in the same tests (itself 38% to 46% below upstream's in L2 gas;
see `README.md`):

- `verify`: 60,301, 64,762 and 72,593 for alpha of 1, 3 and 6 felts, 3,442 to 10,582 less
  than before.
- `hash_to_curve`: 26,084 for alpha of 3 felts, 5,290 less than before, though it now checks
  the key.

### Packages

- Version 0.1.0 of both (upstream: the crate 0.1.0, the Cairo package 0.1.1).
- NOTICE attributes a compile-time assertion technique (static_assertions).
- The crate's 107 optimized Poseidon round constants are derived from the round keys of
  `docs/SPEC.md`, section 3.1, by `tools/poseidon_constants.py`, which CI runs to check them.
- The crate's package leaves out the repository's tooling configuration, and the Cairo
  package leaves out the Rust crate and the development tools.

### Before the suite

The fixes and hardening that preceded the suite, among them the Rust hasher's field encoding,
which made upstream's Rust proofs fail in Cairo, are listed under "Changes from upstream" in
`README.md`.
