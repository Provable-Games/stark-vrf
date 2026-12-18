# Rust prover review

Review the Rust prover and verifier for `ECVRF-STARK-POSEIDON-SSWU-V1` against `docs/SPEC.md`. Production arithmetic lives in `rust/src/ct/`. The tests use arkworks and starknet-crypto as independent oracles.

## How to review

- Establish the PR's intent from its description, `README.md` and the code. Compare behavior at the merge base and head, and record each finding's Origin (Introduced, Exposed or Pre-existing) with the evidence.
- Your diff command is scoped to your files; run the unscoped `git diff` before making PR-wide claims, and read unchanged code the change depends on.
- Correctness and secret safety come first, then compatibility with the Cairo verifier and existing callers, then performance. Prefer the smallest coherent fix.
- In `rust/`, use `cargo test --locked --lib <filter>` for targeted tests. Add `--features starknet-types-core` for the optional felt conversions. CI runs the full suite.
- Do not make unrelated pre-existing issues merge requirements; report them only when CRITICAL, as Pre-existing and Follow-up.

## Focus areas

1. **Transcript and encodings.** Compare canonical felt bytes and the five-felt proof with Cairo and the V1 vectors. Check all four DSTs, field order and Poseidon padding (§§3–10). There is no trailing separator. Derive the nonce from `DST_NONCE, x, H.x, H.y` and reject values outside `[1, n)`. Compare the full challenge felt even when scalar multiplication reduces it modulo n.
2. **Verification.** Check public key, Gamma, `s < n`, canonical hint, nonidentity U and V, then challenge. Require the same first error and beta as Cairo and the Python reference (§§12–14), including the SSWU exceptional case. Malformed proofs must return errors without panicking.
3. **Proving.** Check that the key derives its own public key and blinding never changes a result. Before release, `prove` must verify the proof and compare beta. Verify error precedence and wiping on both failure paths. A valid proof alone cannot establish correct nonce derivation.
4. **Secret handling.** Apply §16.6 and the rules in `rust/src/ct/mod.rs`. Preserve the fixed 384-bit blinded ladder, masked selection, secret-independent control flow and memory access, and `DitGuard` restoration. Keep populated secret holders in place, wipe named temporaries, and check for accidental copies or formatting of secrets.
5. **Evidence.** For arithmetic changes, compare with the test oracles. Check `.github/scripts/ct-asm-check.sh` on x86_64 and AArch64 for changes to the core. Justify every branch budget against the assembly. Distinguish timing measurements from guarantees. Check that API and error changes are documented and tested.
