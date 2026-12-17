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
specified in [docs/SPEC.md](docs/SPEC.md), which changes every proof and output. The
unversioned construction, which the rest of this README describes, does not implement it.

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
  same crate version used a correct encoding: the README vector from then is the one below.

## Usage

### Proof generation (Rust)

```rust
use stark_vrf::{error::Result, Proof, ScalarValue, SecretKey, StarkCurve, StarkVRF};

fn it_generates_proof() -> Result<Proof<StarkCurve>> {
    // The key is wiped from memory when dropped, and has no Debug or Clone.
    let secret_key = SecretKey::from_scalar(ScalarValue!("190"))?;
    let ecvrf = StarkVRF::new(secret_key.public_key())?;

    let seed = &[ScalarValue!("42")];
    ecvrf.prove(&secret_key, seed)
}
```

See [Side channels](#side-channels-rust-prover) before running the prover where its timing
can be observed.

### Hints for fast verification

Verification needs a square root in the base field, which is expensive in Cairo. The prover
supplies it instead, as the `sqrt_ratio_hint`, and Cairo only checks it by squaring:

```rust
let sqrt_ratio_hint = ecvrf.hash_to_sqrt_ratio_hint(seed);
```

Either square root works: Cairo normalizes the sign.

### Verification and the output (Rust)

```rust
ecvrf.verify(&proof, seed)?;
let random_word = ecvrf.proof_to_hash(&proof)?;
```

Rust's `verify` returns `Result<()>`, not the output: call `proof_to_hash` on the same proof,
and only after `verify` returned `Ok(())`, since `proof_to_hash` verifies nothing (see
[Security notes](#security-notes)).

`ECVRF::new` rejects an invalid public key (`InvalidPublicKey`). `verify` then returns, in
this order: `InvalidPoint` if gamma is the identity or not a point of the curve's prime-order
group, then if U or V is the identity; `ScalarOutOfRange` if the recomputed challenge is at or
above the curve order n; and `ProofVerificationError` if it doesn't equal c.

### Verification in Cairo

```cairo
use stark_vrf::ecvrf::{ECVRFImpl, Point, Proof};

// sample output obtained from Rust code (README vector: sk = 190, seed = [42])
fn proof_from_oracle() -> Proof {
    Proof {
        gamma: Point {
            x: 1506339363762384048749124975867331702319430609263271304275332020910807468800,
            y: 36259598506905210600179635686591002688831785399437338349196739602416217657,
        },
        c: 2613903846701008054856365693011070443633034612733309583190565217827378733393,
        s: 1867682679224997956048283066055885717352683300581532690215097247223135564277,
        sqrt_ratio_hint: 2921944847064913001096235045564630676660517332237551444115611698074403533689,
    }
}

#[test]
fn ecvrf_verify() {
    // verifiers must ensure the public key hasn't changed
    let pk = Point {
        x: 2465182048640915825114623967805639036884813714770257338089158027381626459289,
        y: 3038635738014387716559859267483610492356329532552881764846792983975787300333,
    };
    let ecvrf = ECVRFImpl::new(pk);

    // 👇 proof verification
    let actual_beta = ecvrf.verify(proof_from_oracle(), [42].span()).unwrap();

    let expected_beta = 1749760720107131022781690892024891617311129198096286233628341005792224087740;
    assert_eq!(expected_beta, actual_beta);
}
```

`verify` and `try_verify` run the same checks, in this order, and the first that fails
decides the result:

| Step | Check | `verify` | `try_verify` |
| --- | --- | --- | --- |
| 1 | The public key is on the curve | `Err(Error::PointAtInfinity)` | `Err(Error::PointAtInfinity)` |
| 2 | The `sqrt_ratio_hint` fits the key and seed (this computes H) | **panics** with `Option::unwrap failed.` | `Err(Error::ProofVerificationError)` |
| 3 | U = s * G - c * pk is not the identity | `Err(Error::PointAtInfinity)` | `Err(Error::PointAtInfinity)` |
| 4 | Gamma is on the curve | `Err(Error::PointAtInfinity)` | `Err(Error::PointAtInfinity)` |
| 5 | V = s * H - c * gamma is not the identity | `Err(Error::PointAtInfinity)` | `Err(Error::PointAtInfinity)` |
| 6 | The challenge c equals the hash of pk, H, gamma, U and V, as felts | `Err(Error::ProofVerificationError)` | `Err(Error::ProofVerificationError)` |

If every check passes, both return `Ok(beta)`. So, for a valid public key, an invalid gamma
gives `PointAtInfinity` only when the hint fits: with a hint that doesn't, `verify` panics and
`try_verify` returns `ProofVerificationError`. A proof for another seed almost always fails at
step 2.

`verify` keeps upstream's panic because existing callers rely on it. Use `try_verify` when one
bad proof must not revert the whole transaction, for example when checking several proofs.

## Security notes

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

**Planned.** A future, versioned release, which will change proofs and outputs, is planned to
address four limitations: the prover's field arithmetic isn't fully constant time (see
[Side channels](#side-channels-rust-prover)); the nonce isn't bound to H (as in RFC 9381) or to
a domain tag (an addition of this project's own); there is no suite string or
domain-separation tag; and proofs are malleable.

## Side channels (Rust prover)

`prove` handles the secret key and the nonce as follows:

- Every scalar multiplication by the secret key or the nonce (`sk * G`, `sk * H`, `k * G`,
  `k * H`) is a Montgomery ladder over all 252 bits of the scalar, with complete addition
  formulas and constant-time conditional swaps: the sequence of group operations is the same
  for every scalar. (The ladder returns early, without the final inversion, when the result is
  the identity, which never happens here: the key and the nonce are in [1, n), and G and H are
  not the identity.) arkworks' own multiplication skips leading zero bits and adds
  conditionally, which leaks the nonce's bit length (the Minerva class of attacks, where a
  lattice attack recovers the key from many timed proofs).
- Results are converted to affine coordinates by Fermat inversion, not arkworks' binary
  extended Euclid.
- `SecretKey` has no `Debug`, `Display`, `Clone` or serialization, and is wiped on drop.
  The nonce, the input and the bits of its hash, the integer converted to it, and the
  ladder's state are wiped after use. Poseidon absorbs its inputs one by one, without a heap
  buffer.
- `map_to_curve(sk)`, which the nonce derivation needs and which is not constant time, runs
  once per `SecretKey`, not once per proof.

This is **not a constant-time implementation**, and these leaks remain:

- The field arithmetic is arkworks' (`ark-ff`): Montgomery multiplication and `into_bigint`
  end with a data-dependent conditional subtraction, and `k + c * sk` is computed with it.
- Poseidon over the secret nonce key (starknet-crypto) is not constant time.
- `SecretKey::from_scalar` runs the variable-time `map_to_curve(sk)` once.
- There is no scalar blinding and no randomized projective coordinates: the prover is
  deterministic and takes no randomness.
- Wiping is best effort. These stay in memory:
  - starknet-crypto's `Felt`s, which can't be wiped in this build (starknet-types-core's
    `secret-felt` feature is off): the nonce key's coordinates as felts, the Poseidon sponge's
    state and buffer, and the hash it returns;
  - the integer that `into_bigint` returns when a field element is converted to a felt (its
    bytes are wiped);
  - copies made by value: the integer `hash_private` returns, the copy `from_bigint` takes, and
    the nonce as an `Option<ScalarField>` before it is wrapped;
  - copies inside arkworks, lambdaworks (`to_bits_le`) and Poseidon, and any copy of the key
    the caller made before building the `SecretKey`.

So do not let an attacker time many proofs from one key (for example a public proving
service) without further protection.

`cargo deny` (see [Development](#development)) ignores `RUSTSEC-2026-0387` (crypto-bigint:
secret-dependent branches in operations meant to be constant time): starknet-crypto uses
crypto-bigint only in its RFC 6979 nonce generator, which this crate never calls.

## Test vectors

`vectors/ecvrf-v1.json` holds the test vectors of the suite `ECVRF-STARK-POSEIDON-SSWU-V1`
(`docs/SPEC.md`, section 18), written and checked by the reference implementation in
`tools/reference/`; the rest of this section is about `vectors/ecvrf.json`, the unversioned construction's vectors.

`vectors/ecvrf.json` has 16 proof vectors (both SSWU branches, alphas of 0 to 31 felts), each
with its secret key, so other implementations can check their prover too, and three
`map_to_curve` vectors (an input u and its point, with no key), including the exceptional
u = 0.

* `rust/tests/vectors.rs` checks that the prover reproduces every value of the proof vectors,
  that arkworks' map gives the `map_to_curve` vectors' points (and that each of their hints
  squares to the right value), and that `src/test_suite/vectors.cairo` is the rendering of the
  prover's live outputs and of the JSON's `map_to_curve` vectors.
* A unit test in `rust/src/ecvrf.rs` checks that the prover's hint function gives exactly the
  `map_to_curve` vectors' hints, from a copy of them (`MAP_TO_CURVE`): the crate's package
  can't read the JSON.
* `src/test_suite/test_vectors.cairo` checks that the Cairo verifier accepts each proof vector
  with either square root as the hint, and that its map gives the `map_to_curve` vectors.
* CI runs all of them, in its `rust` and `cairo` jobs, so a change on either side that breaks
  agreement fails.

After an intended change to the prover's outputs:

1. Update the expected values in `vectors/ecvrf.json`, and review each change. For the proof
   vectors, `cargo test --locked --test vectors` (in `rust/`) fails on the first value that
   differs, and prints the prover's new one. A changed `map_to_curve` hint shows only in
   `cargo test --locked --lib` (the unit test above): update it in the JSON and in
   `MAP_TO_CURVE` both.
2. Regenerate the Cairo rendering: `UPDATE_VECTORS=1 cargo test --locked --test vectors` in
   `rust/`, then `scarb fmt` at the repository root.
3. Run `cargo test --locked` and `scarb test` again, without `UPDATE_VECTORS`.

## Gas

L2 gas per call of the Cairo verifier, measured with an snforge benchmark that isn't part of
this repository: snforge 0.65.0 and Scarb 2.22.0, release profile, one call through a contract
dispatcher (so each figure includes the contract call itself). It was measured during this copy's
development; since then the verifier has changed only by an inlined helper, which left every
cairo-test estimate unchanged.

| Call | Upstream `f0a6d10` | This copy | Change |
| --- | ---: | ---: | ---: |
| `verify`, alpha of 1 felt | 131,203 | 71,463 | −45.5% |
| `verify`, alpha of 3 felts | 137,804 | 79,344 | −42.4% |
| `verify`, alpha of 6 felts | 146,575 | 90,895 | −38.0% |
| `proof_to_hash` | 17,283 | 9,843 | −43.0% |
| `hash_to_curve`, alpha of 3 felts | 51,994 | 36,694 | −29.4% |

For a valid proof with an alpha of 3 felts, `try_verify` measured the same as `verify`
(79,344). The repository's own gas check is the snapshot of cairo-test's estimates (see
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
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps

# Dependencies, at the repository root (cargo-deny 0.22.3)
cargo deny --manifest-path rust/Cargo.toml --locked check advisories licenses bans sources

# The reference implementation and its vectors, at the repository root (tools/reference/)
python3 -I tools/reference/check.py
python3 -I tools/reference/make_vectors.py --check
python3 -I tools/reference/check_unversioned.py
```

The Cairo tests are in `src/test_suite/`: the vectors, `try_verify`, a differential test of the
verifier against a test-only copy of the upstream `f0a6d10` verifier (`reference.cairo`), and
the gas tests. The Rust tests are in `rust/src/` and `rust/tests/`.

**Gas snapshot.** `.gas-snapshot` holds cairo-test's gas estimates for the `gas_*` tests
(`src/test_suite/test_gas.cairo`) and for the README vector's test (`tests::ecvrf_verify`).
Each `gas_*` test but `gas_setup` makes one call (`verify`, `try_verify`, `proof_to_hash` or
`hash_to_curve`; the first three on a new `ECVRFImpl::new(pk)`) and checks its result.
`gas_setup` only builds the inputs: it is the baseline, so a test's estimate minus
`gas_setup`'s is the cost of its call and check, with `ECVRFImpl::new` where the test uses
it. CI compares them at the Scarb version in `.tool-versions` only, since estimates differ
between compilers. After an intended change, update the snapshot with
`bash .github/scripts/gas-snapshot.sh --update`.

**CI** (`.github/workflows/ci.yml`) runs on pull requests (when one is opened, reopened or
pushed to, and when its title, body or base is edited), on pushes to `main`, weekly (so that a
new advisory against an unchanged `rust/Cargo.lock` shows up) and on demand. GitHub starts no
`pull_request` run while the PR has a merge conflict, or for an edit made with a workflow's
`GITHUB_TOKEN`. Every run runs all its jobs: `cairo`, `floor` (Scarb 2.12.2: build and test),
`rust`, `deny` and `reference`, as above, and `ci-ok`, which passes only if all five
succeeded. `main`'s ruleset should require `ci-ok` and require branches to be up to date before
merging, since a PR's run isn't repeated when another PR merges into `main`.

**Dependabot** (`.github/dependabot.yml`) proposes updates weekly, as one grouped pull request
for the GitHub Actions and one for the Cargo dependencies, except semver-major updates of
`ark-*`: arkworks' types are in the crate's public API, so such a bump is a deliberate change.

**Before publishing a package**, check its license files. `rust/LICENSE` and `rust/NOTICE` are
symlinks to the root files, which cargo packages as their full texts only in a checkout where
git created the symlinks (not with `core.symlinks=false`): check the LICENSE and NOTICE in the
`.crate` that `cargo package --locked` writes. For the Cairo package, check that the archive
from `scarb package` has NOTICE beside LICENSE.
