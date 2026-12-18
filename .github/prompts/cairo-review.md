# Cairo verifier review

Review the Starknet verifier for `ECVRF-STARK-POSEIDON-SSWU-V1`. Use `docs/SPEC.md` as the source of truth. Section 20 describes the incompatible upstream construction.

## How to review

- Establish the PR's intent from its description, `README.md` and the code. Compare behavior at the merge base and head, and record each finding's Origin (Introduced, Exposed or Pre-existing) with the evidence.
- Your diff command is scoped to your files; run the unscoped `git diff` before making PR-wide claims, and read unchanged code the change depends on.
- This is a library other contracts depend on: soundness first, then API and behavior compatibility for existing callers, then gas and CASM size. Prefer the smallest coherent fix.
- Use the installed Scarb version from `.tool-versions` to check test results and gas estimates. CI's gas guard is `.gas-snapshot`, checked by `.github/scripts/gas-snapshot.sh` at that Scarb version only: the estimates of the `gas_*` tests (`src/test_suite/test_gas.cairo`; each makes one call, most on a new `ECVRFImpl::new(pk)`, except `gas_setup`, the setup alone and their baseline) and of the README vector's test (`tests::ecvrf_verify`).
- Do not make unrelated pre-existing issues merge requirements; report them only when CRITICAL, as Pre-existing and Follow-up.

## Focus areas

1. **First error wins.** Trace §12 in order. Reject an invalid key, invalid Gamma, `s >= n`, then a bad hint with `InvalidPublicKey`, `InvalidPoint`, `InvalidScalar`, then `InvalidHint`, respectively. Identity U or V and a mismatched challenge give `ProofVerificationError`. Both `verify` and `hash_to_curve` must return errors without panicking.
2. **Canonical hint.** Check both SSWU branches with A = 1, Z = 19, and the exceptional u = 0 case. Require the square relation and `sgn0(y) == sgn0(u)` on the resulting point. Reject the opposite hint sign. Check the key before the hint in `hash_to_curve`.
3. **Transcript.** Check the four suite-specific DST felts in §4. The verifier hashes with `DST_H2C`, `DST_CHALLENGE` and `DST_BETA`. Only the prover uses `DST_NONCE`. Match the field order, full-felt challenge and `poseidon_hash_span` padding. There is no trailing separator.
4. **Curve and API.** Validate both points, negate points for subtraction, and check the identity from `finalize_nz`. Preserve the five-felt proof layout, public signatures and error variants. Return beta only after verification succeeds.
5. **Evidence.** Compare outputs and exact errors with Rust, `tools/reference/` and the V1 vectors. Check the differential corpus, both alpha parities, empty inputs and multiple simultaneous errors. Measure gas and CASM size when relevant and explain any snapshot change.
