> Provable Games copy of [dojoengine/stark-vrf](https://github.com/dojoengine/stark-vrf) at [`f0a6d10`](https://github.com/dojoengine/stark-vrf/commit/f0a6d102c680ce02c482299b23ca710e8d54f2f6). Upstream's history is kept unchanged; Provable Games' changes land on top through pull requests.

# Stark VRF

This repository implements a verifiable random function (VRF) in the shape of
[RFC 9381](https://datatracker.ietf.org/doc/html/rfc9381)'s ECVRF, on the Stark curve with the
Poseidon hash, for efficient verification on Starknet.

It contains two parts:

* A Rust crate, `stark-vrf` (in `rust/`), that makes proofs and the square-root hints the
  Cairo verifier needs, and verifies proofs.
* A Cairo package, `stark_vrf`, that verifies proofs on Starknet.

The first release, 0.1.0, will implement the versioned suite `ECVRF-STARK-POSEIDON-SSWU-V1`,
specified in [docs/SPEC.md](docs/SPEC.md), which changes every proof and output. In this
repository, the Rust crate (the usage below) and the Cairo verifier (see
[Verification in Cairo](#verification-in-cairo)) already implement the suite; the sections that
don't say otherwise still describe the unversioned construction.

## Changes from upstream

* **Toolchain:** Rust 1.100.1, and the Rust dependencies updated within their existing version
  requirements (arkworks stays 0.5). The crate declares `license = "MIT"` and its package
  includes LICENSE and NOTICE. Both packages' metadata point at this repository.
* **A zero nonce is an error:** `prove` returns `ScalarOutOfRange` instead of a proof that no
  verifier accepts.
* **More wiping** of the prover's secret temporaries (see
  [Side channels](#side-channels-rust-prover)).
* **Cofactor 1 is enforced:** `ECVRF::new` fails to build for a curve whose cofactor isn't 1.
* **More tests:** a `try_verify` no-panic sweep in Cairo, property tests of `prove` and
  `verify` in Rust, the square-root hint at u = 0, and gas tests with a committed snapshot.
* **CI:** one workflow with a single check to require (`ci-ok`), `cargo deny`, and Dependabot.
* **Rust proofs verify in Cairo again.** From upstream's `fe2ff71`, the Rust hasher encoded
  field elements from arkworks' internal Montgomery form, so Cairo rejected Rust's proofs, and
  the encoding was many-to-one. It now hashes their integer values.
* **Cross-implementation test vectors** (`vectors/ecvrf.json`), checked by the Rust and Cairo
  test suites and by CI.
* **A cheaper Cairo `verify`**: 38% to 46% less L2 gas (see [Gas](#gas)), with the same
  results, errors and panics as upstream, checked against a test-only copy of the upstream
  verifier.
* **`try_verify` in Cairo**, which returns an error where `verify` panics.
* **The Rust prover's secret handling**: a fixed-sequence ladder for scalar multiplications
  by secrets, and a `SecretKey` type that is wiped on drop.
* **Validation in Rust** of keys, points and felts, which returns errors instead of panicking.
* **Build hygiene**: `cairo-version` in `Scarb.toml`, and no redeclared corelib extern.

### Compatibility

* **Upstream's Rust proofs:** proofs made by upstream's Rust crate from `fe2ff71` to
  `f0a6d10` used the broken encoding, so the Cairo verifier rejected them. Before `fe2ff71`, the
  same crate version used a correct encoding: the README vector from then is the unversioned construction's example
  (`sk = 190`, `seed = [42]`). The Cairo example below is the suite's, for the same key and
  alpha, and differs from it.

## Usage

### Proof generation (Rust)

The example's RNG needs these dependencies; any `rand_core` 0.10 `CryptoRng` will do:

```toml
[dependencies]
stark-vrf = { git = "https://github.com/Provable-Games/stark-vrf" }
getrandom = { version = "0.4", features = ["sys_rng"] }
rand_core = "0.10"
```

```rust
use stark_vrf::{Felt, Point, Proof, SecretKey};

fn prove() -> stark_vrf::Result<(Point, Proof, Felt)> {
    // Any cryptographically secure RNG (`rand_core::CryptoRng`); here the operating
    // system's, through getrandom.
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    // Or `SecretKey::from_bytes_be(&bytes, &mut rng)?` for a key x in [1, n). The key is
    // wiped when dropped, can't be cloned or printed, and computes its public key once.
    let secret_key = SecretKey::generate(&mut rng);
    let public_key = secret_key.public_key();

    // alpha is a sequence of felts. The RNG only blinds the computation: the proof and
    // beta depend on the key and alpha alone.
    let alpha = [Felt::from(42u64)];
    let (proof, beta) = secret_key.prove(&alpha, &mut rng)?;
    // Publish the public key and the proof (with alpha); beta is the VRF output.
    Ok((public_key, proof, beta))
}
```

`prove` returns the proof and its output, beta, after checking that the proof verifies.
The proof carries its `sqrt_ratio_hint`, the square root the Cairo verifier would otherwise
compute; only the canonical one verifies. The prover's side-channel requirements and
countermeasures are in the specification, section 16.6.

### Verification and the output (Rust)

```rust
use stark_vrf::{verify, Felt, Point, Proof};

// The verifier has the public key, alpha and the proof.
fn output(public_key: &Point, alpha: &[Felt], proof: &Proof) -> stark_vrf::Result<Felt> {
    verify(public_key, alpha, proof)
}
```

`verify` returns beta, the same felt that `prove` returned, or the first check that failed,
in this order, as the suite's Cairo verifier does: `InvalidPublicKey` (the key is not a point of the
curve), `InvalidPoint` (gamma is not), `InvalidScalar` (`s` is not below the group order),
`InvalidHint` (the hint is not the canonical square root), `ProofVerificationError` (the
proof doesn't verify). It never panics. There is no `proof_to_hash`: beta comes only from
`prove` and `verify`.

[`Felt`](rust/src/felt.rs) holds a field element as its canonical 32 big-endian bytes, below
the Stark prime; it converts to other felt types (for example `starknet-types-core`'s) through
`to_bytes_be` and `from_bytes_be`, and parses and prints hex (`Felt::from_hex`, `Display`).

### Verification in Cairo

The Cairo verifier implements the suite `ECVRF-STARK-POSEIDON-SSWU-V1` (`docs/SPEC.md`), as the
Rust crate in this repository does: it accepts the Rust prover's proofs.

```cairo
use stark_vrf::ecvrf::{ECVRFImpl, Point, Proof};

// the specification's example (docs/SPEC.md, section 18: x = 190, alpha = [42])
fn proof_from_oracle() -> Proof {
    Proof {
        gamma: Point {
            x: 0x3b811fc848e66e3161e0e845c7d88f7c8d86d6440d08c31d90c799221458dfa,
            y: 0x328cf878dd06adad55f0fe2e4e7affe8942206b49d474e3ebf4173dc5929ed4,
        },
        c: 0x480e9b7a7a56de1d6281d5f1cbfa52c85ad69a8a561be9af200b2fe612225f0,
        s: 0x77f5f38f0d79888a438e4a5bc066951db13b80474d5d5c3be126d606792f0d1,
        sqrt_ratio_hint: 0x588c8a5780970dc18076002669372cbfbe882d07c87cba4e9ec493cdb3e755d,
    }
}

#[test]
fn ecvrf_verify() {
    // verifiers must ensure the public key hasn't changed
    let pk = Point {
        x: 0x5733e5c2c8030bc06888747525b1a1f0242ca770c9387b58a4529df0ca55499,
        y: 0x6b7ce8fb100a0098b060cd12d79449da00f1540e9176034ecb362f3605905ed,
    };
    let ecvrf = ECVRFImpl::new(pk);

    // 👇 proof verification
    let actual_beta = ecvrf.verify(proof_from_oracle(), [42].span()).unwrap();

    let expected_beta = 0x42ee9d8816dea04135cf504ea15e91c4112729171b62278c185a63d3d861f64;
    assert_eq!(expected_beta, actual_beta);
}
```

`verify` never panics. It runs the checks of `docs/SPEC.md`, section 12, in this order, and
the first that fails decides the error:

| Step | Check | Error |
| --- | --- | --- |
| 1 | The public key is a point of the curve | `Error::InvalidPublicKey` |
| 2 | Gamma is a point of the curve | `Error::InvalidPoint` |
| 3 | s is below the group order n | `Error::InvalidScalar` |
| 4 | The `sqrt_ratio_hint` is the canonical hint for the key and alpha (this computes H) | `Error::InvalidHint` |
| 5 | U = s * G - c * pk is not the identity | `Error::ProofVerificationError` |
| 6 | V = s * H - c * gamma is not the identity | `Error::ProofVerificationError` |
| 7 | The challenge c equals the hash of `DST_CHALLENGE`, pk, H, gamma, U and V, as felts | `Error::ProofVerificationError` |

If every check passes, it returns `Ok(beta)`. A proof for another alpha almost always fails at
step 4.

## Security notes

These notes describe the unversioned construction. The Rust crate and the Cairo verifier in this
repository implement `ECVRF-STARK-POSEIDON-SSWU-V1`: for them, see
`docs/SPEC.md`, sections 13 (canonical proofs: the hint is unique and `s` must be below n, so a
third party can't turn a valid proof into another; the key holder can still make many, one
per nonce, all with the same beta, so key on alpha or beta, never on proof bytes) and 16
(security notes), and the check order above.

* **Proofs are malleable, outputs are not.** Several encodings of a proof verify to the same
  beta: the key holder can make any number of `(c, s)` pairs for the same gamma; and in Cairo,
  anyone can negate the `sqrt_ratio_hint`, and `s + n` also verifies when `s < p - n`
  (probability about 2^-124.8 for an honest proof). Beta is unique for a key and seed, since
  gamma is checked to be `sk * H`. Don't use proof bytes as identifiers, nullifiers or replay
  keys: key on the seed or on beta.
* **`proof_to_hash` verifies nothing.** In Cairo and in Rust it hashes gamma, which can be any
  point (Cairo doesn't even check that it is on the curve), so a rejected proof can still give
  the right value: trust it as the VRF output only after verification accepts the same proof.
  In Cairo, use the beta that `verify` or `try_verify` returned; in Rust, call `proof_to_hash`
  after `verify` returned `Ok(())`.
* **The nonce is not bound to the public key or H.** The prover's nonce is
  `k = Poseidon(SWU(sk).x, SWU(sk).y, seed...)`, without a domain tag. This is safe only
  because `prove` checks that the `ECVRF`'s public key is `sk * G` (`InvalidSecretKey`
  otherwise): with two public keys for one nonce, the two proofs would reveal
  `sk = (s1 - s2) / (c1 - c2)`. Keep that check if you change the prover. RFC 9381
  (section 5.4.2.2) derives the nonce from a secret-derived prefix and H instead, with no
  domain tag.
* **The nonce is never 0.** `prove` returns `ScalarOutOfRange` when the nonce hash is 0
  (probability about 2^-251), as it does for a hash at or above n.
* **No suite string or domain-separation tag.** The hashes are
  `u = Poseidon(pk.x, pk.y, 1, seed...)` for hash-to-curve,
  `c = Poseidon(2, pk, H, gamma, U, V, 0)` for the challenge and
  `beta = Poseidon(3, gamma, 0)`, instead of RFC 9381's suite string and front and back
  bytes. The tags 1, 2 and 3 and the fixed lengths of the challenge and beta inputs keep the
  three hashes apart: an input of one equals an input of another only for a public key whose x
  is 2 or 3. Outputs are not interchangeable with any RFC 9381 suite. The challenge is a full
  Poseidon output rather than RFC 9381's 128 bits, and beta is a felt.
* **Hash-to-curve** is RFC 9380's simplified SWU `map_to_curve` with Z = 19, applied once to
  the Poseidon output (the `encode_to_curve` shape RFC 9381 uses). A wrong hint can't change
  H: Z is a non-residue, so only one branch can fit, and its two roots give the same point.
* **Cofactor 1 only.** The Rust `ECVRF` is generic over the curve, but correct only for a curve
  with cofactor 1, as the Stark curve has: H is the map's point with no cofactor clearing, and
  `proof_to_hash` hashes gamma itself, where RFC 9381 hashes cofactor * gamma. `ECVRF::new`
  asserts at compile time that the cofactor is exactly `[1]`, so any other fails
  `cargo build` (but not `cargo check`).

**Planned before the suite, done in this repository.** The README listed four limitations for
a future, versioned release: the prover's field arithmetic wasn't fully constant time; the nonce wasn't
bound to H or to a domain tag; there was no suite string or domain-separation tag; and proofs
were malleable. The suite `ECVRF-STARK-POSEIDON-SSWU-V1` (`docs/SPEC.md`) addresses all four,
and the Rust crate and the Cairo verifier in this repository implement it (for the prover, see
[Side channels](#side-channels-rust-prover)).

## Side channels (Rust prover)

`SecretKey::generate`, `SecretKey::from_bytes_be` and `prove` are written to run in constant
time in the key, the nonce and alpha's value (alpha's length is public), as `docs/SPEC.md`,
section 16.6, requires; the crate's documentation (Side channels) lists the assumptions this
rests on:

* **The arithmetic is the crate's own** (`rust/src/ct/`): the base field and the scalar field
  in Montgomery form, with masked final subtractions and comparisons; inversion by Fermat's
  little theorem; RFC 9380's `sqrt_ratio` with fixed loops; the map and the hint's sign
  choice with masked selects; Poseidon over secret inputs. No arkworks or starknet-crypto code
  runs.
* **Scalar multiplications by the key and the nonce** are a Montgomery ladder of fixed length
  over the blinded scalar `k + r * n`, with `r` a fresh odd random 128-bit integer (384 steps),
  with complete addition formulas (Renes, Costello and Batina 2016), masked swaps, and
  randomized projective coordinates for the input point.
* **Only public outcomes branch:** an invalid key (`from_bytes_be`), a nonce out of range, a
  failed self-check, and in `generate` a draw that reduces to 0 mod n, which is drawn again
  (probability about 2^-251 per draw with a working RNG; after four such draws in a row, it
  panics). Loops run over public lengths only, such as alpha's. The self-check runs
  every check of `verify` as masks; `verify` itself runs the same code.
* **Wiping:** `SecretKey` and the internal holders of secrets (the secret scalars, the
  blinding values, the nonce's hasher) are wiped when dropped, with volatile writes, and so
  are the secret values the prover names (the nonce, u, H, the hint, U and V, and the
  self-check's values); a proof that fails its self-check, and its beta, are wiped before the
  error returns. The arithmetic's own intermediate values are not (see below).
  `rust/src/ct/mod.rs` states these rules. Key construction, `prove` and `verify` make no heap
  allocation (a test counts them).
* **Arm's data-independent timing,** beyond section 16.6's requirements: on aarch64, key
  construction and `prove` set PSTATE.DIT for their duration, on CPUs with FEAT_DIT, and then
  restore it.

How it is checked here:

* **The assembly:** `.github/scripts/ct-asm-check.sh` builds the constant-time code (through
  `rust/ct-tests`, which compiles `rust/src/ct/` as it is) in the release profile with one
  codegen unit, for x86_64 and aarch64 Linux, and reads its assembly. Every function reachable
  from the probes (key construction, `prove`, the ladders, the field operations, Poseidon and
  the map) whose assembly is in the build may have no conditional branch beyond a reviewed
  budget (loop counters, and a few on public values) and no indirect call; `memcpy`, the one
  call out of the build it allows, is not checked. Each ladder must keep its loop branch, a
  control that branches must be found, and on aarch64 the DIT switches must surround the work
  they guard. CI's `ct-asm` job runs it, on x86_64 and on an Arm runner.
* **Timing:** dudect (`.github/scripts/dudect.sh`, weekly and advisory, on x86_64 and Arm
  runners): Welch's t-test between a fixed and a random class of inputs, for key
  construction, `prove` (by key and by alpha) and the map, with arkworks' variable-time code
  as the positive control.
* **Tests:** `compile_fail` doctests (the key can't be cloned, copied or printed), wiping on
  drop, the allocation count, a self-check that catches injected faults, and outputs that
  don't depend on the RNG.

What remains:

* **`black_box` is best effort.** The masks rely on `core::hint::black_box` to keep LLVM from
  turning them back into branches, which Rust documents as best effort. The assembly check
  fails on any conditional branch beyond its reviewed budgets, in the build it checks; a
  data-dependent branch that took the place of a budgeted one (a loop counter's) would pass.
* **One build is checked.** The assembly check reads one configuration: Rust 1.100.1, the
  release profile, one codegen unit, no LTO, and the baseline x86_64 and aarch64 Linux
  targets. A consumer's build (another compiler, optimization level or `target-cpu`, or LTO,
  which can inline this crate into its callers) makes other machine code, which nothing here
  checks. The check reads branches and calls only, not memory addresses (the code indexes no
  memory by a secret) or instruction timing.
* **Timing on hardware is unverified.**
* **DIT on aarch64:** Arm guarantees that data-processing instructions' timing doesn't depend
  on their data only with PSTATE.DIT set, on CPUs with FEAT_DIT. The crate sets it only during
  key construction and `prove`; `enable_dit()` sets it for the whole calling thread, for a
  caller that also handles the key's bytes. The switch has been checked in the assembly only,
  not run on a CPU that has FEAT_DIT. Without it, constant time on Arm rests on how the core
  is built.
* **Wiping is best effort.** It covers the variables and buffers the code keeps secrets in.
  The arithmetic's intermediate values (a field operation's limbs, a point addition's or a
  Poseidon round's sums, a ladder step, the map's intermediates) and the copies the compiler
  makes on its own, in registers and stack spill slots, stay until overwritten; moving a
  `SecretKey` leaves its old bytes behind (box it to keep it in one place); and the caller's
  copies of the key's bytes are the caller's to wipe.
* **The RNG only blinds.** A broken RNG, even one that returns only zeros, costs the blinding,
  not correctness: outputs never depend on it, and `prove` never loops on it.
  `SecretKey::generate` draws the key itself from the RNG, which must then be cryptographically
  secure.

Before you expose the prover's timing to an attacker who can time many proofs from one key
(for example through a public proving service), measure it on your own hardware and build.

The published crate's dependencies are `rand_core` and `zeroize`. `rust/deny.toml` ignores two
advisories, both against test oracles only (the crate's dev-dependencies):
`RUSTSEC-2026-0387` (crypto-bigint, through starknet-crypto, whose code that uses it the tests
never call) and `RUSTSEC-2024-0436` (paste, unmaintained, through ark-ff).

## Test vectors

`vectors/ecvrf-v1.json` holds the test vectors of the suite `ECVRF-STARK-POSEIDON-SSWU-V1`
(`docs/SPEC.md`, section 18), written and checked by the reference implementation in
`tools/reference/`. Both implementations are checked against them:

* `rust/src/vectors.rs` checks that the Rust prover and verifier reproduce every value,
  intermediates included, and each rejection vector's exact error.
* `tools/render_cairo_vectors.py` renders them as `src/test_suite/vectors_v1.cairo` (CI checks
  that the rendering is current), and `src/test_suite/test_vectors_v1.cairo` checks every value
  the Cairo verifier computes, and every rejection's exact error.

After a change to the JSON, run `python3 -I tools/render_cairo_vectors.py`. The unversioned
construction's vectors, `vectors/ecvrf.json`, are in this repository's history before the suite.

## Gas

L2 gas per call of the Cairo verifier, measured with an snforge benchmark that isn't part of
this repository: snforge 0.65.0 and Scarb 2.22.0, release profile, one call through a contract
dispatcher (so each figure includes the contract call itself). It was measured during this copy's
development, and holds for the unversioned verifier as it stood before the suite, which changed
only by an inlined helper (every cairo-test estimate unchanged). For this suite's verifier, see `docs/SPEC.md`, section 19
(cairo-test estimates; `verify` costs 3,442 to 10,582 less than the unversioned verifier's for alpha of 1
to 6 felts, and `hash_to_curve` 5,290 less for 3 felts).

| Call | Upstream `f0a6d10` | This copy | Change |
| --- | ---: | ---: | ---: |
| `verify`, alpha of 1 felt | 131,203 | 71,463 | −45.5% |
| `verify`, alpha of 3 felts | 137,804 | 79,344 | −42.4% |
| `verify`, alpha of 6 felts | 146,575 | 90,895 | −38.0% |
| `proof_to_hash` | 17,283 | 9,843 | −43.0% |
| `hash_to_curve`, alpha of 3 felts | 51,994 | 36,694 | −29.4% |

The repository's own gas check is the snapshot of cairo-test's estimates (see
[Development](#development)), which are not L2 gas.

## Development

Toolchains:

* Scarb 2.22.0 (`.tool-versions`). `Scarb.toml` declares 2.12.2 as the oldest supported
  compiler (`cairo-version`), and CI builds and tests with it too.
* Rust 1.100.1 (`rust/rust-toolchain.toml`). The crate declares no minimum Rust version.

What CI runs:

```sh
# Cairo, at the repository root
scarb fmt --check && scarb build
bash .github/scripts/gas-snapshot.sh   # scarb test, then the gas snapshot

# Rust, in rust/
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
bash ../.github/scripts/cargo-test-ignored.sh differential::differential_corpus   # it is current
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps

# Dependencies, at the repository root (cargo-deny 0.22.3), of the crate and of rust/ct-tests
cargo deny --manifest-path rust/Cargo.toml --locked check advisories licenses bans sources
cargo deny --config rust/deny.toml --manifest-path rust/ct-tests/Cargo.toml --locked check advisories licenses bans sources

# The reference implementation and its vectors, at the repository root (tools/reference/)
python3 -I tools/reference/check.py
python3 -I tools/reference/make_vectors.py --check
python3 -I tools/render_cairo_vectors.py --check   # the Cairo tests' rendering of them
python3 -I tools/reference/check_differential.py   # the differential corpus

# Constant time, at the repository root: the release assembly (x86_64, and aarch64 cross-
# compiled or native), and the lints of rust/ct-tests
bash .github/scripts/ct-asm-check.sh
bash .github/scripts/ct-asm-check.sh aarch64-unknown-linux-gnu
(cd rust/ct-tests && cargo fmt --all --check && cargo clippy --all-targets --locked -- -D warnings)

# Mutation testing of the lines of rust/ a change touches (cargo-mutants 27.1.0)
bash .github/scripts/mutants.sh diff origin/main
```

The Cairo tests are in `src/test_suite/`: the suite's vectors (`vectors/ecvrf-v1.json`,
rendered as `vectors_v1.cairo` by `tools/render_cairo_vectors.py`), the differential corpus
(`differential.cairo`), the verifier's own checks and a no-panic sweep of `verify`, and the gas
tests. The Rust tests are in `rust/src/` (`tests.rs`, `vectors.rs`, `differential.rs` and each
module's own).

**Differential corpus.** `rust/src/differential.rs` makes, from a seed, 256 proofs of the Rust
prover, each with 64 mutated variants (every field of the key and the proof changed, pairs of
failing checks, the key holder's proof with U = V = O, ...), with the Rust verifier's result for
each. It is committed as `tools/differential/corpus.json` and as its Cairo rendering,
`src/test_suite/differential.cairo`; the Cairo verifier and the reference
(`tools/reference/check_differential.py`) must give every variant the same result, by error
variant. After a change to the Rust verifier's results, or to the generator, rewrite both
files with `STARK_VRF_DIFFERENTIAL_WRITE=1 bash .github/scripts/cargo-test-ignored.sh
differential::differential_corpus`, and review the diff.

**Gas snapshot.** `.gas-snapshot` holds cairo-test's gas estimates for the `gas_*` tests
(`src/test_suite/test_gas.cairo`) and for the specification's example (`tests::ecvrf_verify`).
Each `gas_*` test but `gas_setup` makes one call (`verify` on a new `ECVRFImpl::new(pk)`, for
a valid proof or for each of its rejections; `hash_to_curve`; or the map at u = 0) and checks
its result. `gas_setup` only builds the inputs: it is the baseline, so a test's estimate minus
`gas_setup`'s is the cost of its call and check, with `ECVRFImpl::new` where the test uses
it. CI compares them at the Scarb version in `.tool-versions` only, since estimates differ
between compilers. After an intended change, update the snapshot with
`bash .github/scripts/gas-snapshot.sh --update`.

**CI** (`.github/workflows/ci.yml`) runs on pull requests (when one is opened, reopened or
pushed to, and when its title, body or base is edited), on pushes to `main`, weekly (so that a
new advisory against an unchanged `rust/Cargo.lock` shows up) and on demand. GitHub starts no
`pull_request` run while the PR has a merge conflict, or for an edit made with a workflow's
`GITHUB_TOKEN`. Every run runs all its jobs: `cairo`, `floor` (Scarb 2.12.2: build and test),
`rust`, `deny`, `reference`, `ct-asm` (on x86_64 and on an Arm runner, which also runs the
Rust tests on aarch64; its CPU has no FEAT_DIT, so the DIT test runs only its path for a CPU
without it) and `mutants`, as above, and `ci-ok`, which passes only if all of them
succeeded. `main`'s ruleset should require `ci-ok` and require branches to be up to date before
merging, since a PR's run isn't repeated when another PR merges into `main`.

**Weekly checks**, also on demand (Actions, "Run workflow"), outside `ci-ok`, each a script
that runs the same way locally:

* `.github/workflows/weekly.yml`: dudect (`.github/scripts/dudect.sh`, advisory: the timing
  tests of the secret key, alpha and the map, an A/A run and positive controls, on x86_64 and
  aarch64; a constant-time class with |t| > 4.5 warns and with |t| > 10 fails, a positive
  control must exceed 10, and an A/A run is informational (its |t| never warns or fails); a
  crop whose times are one value in both classes is an "equal crop", reported without a t,
  and a test with no crop that isn't equal (undefined, in every kind), or a control that
  doesn't show, fails; the table is in the run's summary), every
  cargo-mutants mutant (`mutants.sh full`), and the differential corpus for a fresh random seed
  (`differential-fresh.sh [SEED]`, which prints the seed).
* `.github/workflows/cairo-mutations.yml`: `python3 -I tools/cairo-mutations/run.py`, each
  curated mutation of the Cairo verifier must fail `scarb test`; also on the PRs that change
  the Cairo package or the runner, when they are opened or pushed to, and, in
  `cairo-mutations-base.yml`, when such a PR's base changes (a workflow of its own, so that
  the skipped runs of title and body edits never stand in front of a push's result).
* `ci.yml`'s weekly run adds the digests of 10,000 proofs: `python3 -I tools/reference/check.py
  --full` and `bash .github/scripts/cargo-test-ignored.sh vectors::digest_of_10000_proofs
  --release`.

**Dependabot** (`.github/dependabot.yml`) proposes updates weekly, as one grouped pull request
for the GitHub Actions, one for the crate's Cargo dependencies and one for `rust/ct-tests`'s,
except semver-major updates of `ark-*`. arkworks is only the tests' oracle, in both crates, so
such a bump changes the oracle code in both, and is made by hand, in both at once.

**Before publishing a package**, check its contents. `rust/LICENSE`, `rust/NOTICE` and
`rust/vectors/ecvrf-v1.json` are symlinks to the root files, which cargo packages as their full
contents only in a checkout where git created the symlinks (not with `core.symlinks=false`):
check them in the `.crate` that `cargo package --locked` writes, and run `cargo test --locked`
in it. For the Cairo package, check that the archive
from `scarb package` has NOTICE beside LICENSE.
