> Provable Games copy of [dojoengine/stark-vrf](https://github.com/dojoengine/stark-vrf) at [`f0a6d10`](https://github.com/dojoengine/stark-vrf/commit/f0a6d102c680ce02c482299b23ca710e8d54f2f6). Upstream's history is kept unchanged; Provable Games' changes land on top through pull requests.

# Stark VRF

This repository implements a verifiable random function (VRF) in the shape of
[RFC 9381](https://datatracker.ietf.org/doc/html/rfc9381)'s ECVRF, on the Stark curve with the
Poseidon hash, for efficient verification on Starknet.

It contains two parts:

* A Rust crate, `stark-vrf` (in `rust/`), that makes proofs and the square-root hints the
  Cairo verifier needs, and verifies proofs.
* A Cairo package, `stark_vrf`, that verifies proofs on Starknet.

## Changes from upstream

This copy fixes and hardens dojoengine/stark-vrf `f0a6d10`:

* **Rust proofs verify in Cairo again.** Since `fe2ff71` the Rust hasher encoded field
  elements from arkworks' internal Montgomery form, so every Rust proof was rejected by Cairo,
  and the encoding was many-to-one. The crate's proofs differ from upstream's.
* **Cross-implementation test vectors** (`vectors/ecvrf.json`), checked by the Rust and Cairo
  test suites and by CI.
* **A cheaper Cairo `verify`**: 38% to 45% less L2 gas (alphas of 6 down to 1 felt; 137,804
  to 79,344 for 3 felts), with the same results, errors and panics as upstream, checked
  against a copy of the upstream verifier.
* **`try_verify` in Cairo**, which returns an error where `verify` panics.
* **The Rust prover's secret handling**: a fixed-sequence ladder for scalar multiplications
  by secrets, a `SecretKey` type that is wiped on drop, and validation of
  keys, points and felts that returns errors instead of panicking.
* **Build hygiene**: `cairo-version` in `Scarb.toml` and no redeclared corelib extern.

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

`proof_to_hash` does not verify anything: call it only on a proof `verify` accepted (see
[Security notes](#security-notes)).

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

`verify` and `try_verify` return the same results, with one difference:

| Input | `verify` | `try_verify` |
| --- | --- | --- |
| A valid proof | `Ok(beta)` | `Ok(beta)` |
| An invalid public key or gamma, or U or V the identity | `Err(Error::PointAtInfinity)` | `Err(Error::PointAtInfinity)` |
| A proof that doesn't verify | `Err(Error::ProofVerificationError)` | `Err(Error::ProofVerificationError)` |
| A `sqrt_ratio_hint` that doesn't fit the key and seed, which includes most proofs for another seed | **panics** with `Option::unwrap failed.` | `Err(Error::ProofVerificationError)` |

`verify` keeps upstream's panic because existing callers rely on it. Use `try_verify` when one
bad proof must not revert the whole transaction, for example when checking several proofs.

## Security notes

* **Proofs are malleable, outputs are not**. Several encodings of a proof verify to
  the same beta: anyone can negate the `sqrt_ratio_hint`; the key holder can make any number
  of `(c, s)` pairs for the same gamma; and `s + n` also verifies when `s < p - n`
  (probability about 2^-124.8 for an honest proof). Beta is unique for a key and seed, since
  gamma is checked to be `sk * H`. Don't use proof bytes as identifiers, nullifiers or
  replay keys: key on the seed or on beta.
* **`proof_to_hash` verifies nothing**. In Cairo and in Rust it hashes gamma, which
  can be any point (Cairo doesn't even check it is on the curve). Its value is random only
  after `verify` or `try_verify` accepted the same proof, whose result is that same beta:
  use that result.
* **The nonce is not bound to the public key or H**. The prover's nonce is
  `k = Poseidon(SWU(sk).x, SWU(sk).y, seed...)`, without a domain tag. This is safe only
  because `prove` checks that the `ECVRF`'s public key is `sk * G`: with two public keys for
  one nonce, the two proofs would reveal `sk = (s1 - s2) / (c1 - c2)`. Keep that check if you
  change the prover. A future, versioned release should derive k from a tag, a secret prefix
  and H, as RFC 9381 section 5.4.2 does.
* **No suite string or domain-separation tag**. The hashes are
  `u = Poseidon(pk.x, pk.y, 1, seed...)` for hash-to-curve,
  `c = Poseidon(2, pk, H, gamma, U, V, 0)` for the challenge and
  `beta = Poseidon(3, gamma, 0)`, instead of RFC 9381's suite string and front and back
  bytes. The tags 1, 2 and 3, their positions and the fixed lengths keep the three hashes
  apart, so this is not exploitable, but outputs are not interchangeable with any RFC 9381
  suite. The challenge is a full 251-bit felt rather than RFC 9381's 128 bits, and beta is a
  felt. Adding a versioned suite tag would change every proof and output.
* **Hash-to-curve** is RFC 9380's simplified SWU `map_to_curve` with Z = 19, applied once to
  the Poseidon output (the `encode_to_curve` shape RFC 9381 uses). A wrong hint can't change
  H: Z is a non-residue, so only one branch can fit, and its two roots give the same point.

## Side channels (Rust prover)

`prove` handles the secret key and the nonce as follows:

- Every scalar multiplication by the secret key or the nonce (`sk * G`, `sk * H`, `k * G`,
  `k * H`) is a Montgomery ladder over all 252 bits of the scalar, with complete addition
  formulas and constant-time conditional swaps: the sequence of group operations does not
  depend on the scalar. arkworks' own multiplication skips leading zero bits and adds
  conditionally, which leaks the nonce's bit length (the Minerva class of attacks, where a
  lattice attack recovers the key from many timed proofs).
- Results are converted to affine coordinates by Fermat inversion, not arkworks' binary
  extended Euclid.
- `SecretKey` has no `Debug`, `Display`, `Clone` or serialization, and is wiped on drop. The
  nonce, the nonce hash's input and the ladder's state are wiped after use, and Poseidon
  absorbs its inputs one by one, without a heap buffer.
- `map_to_curve(sk)`, which the nonce derivation needs and which is not constant time, runs
  once per `SecretKey`, not once per proof.

This is **not a constant-time implementation**, and these leaks remain:

- The field arithmetic is arkworks' (`ark-ff`): Montgomery multiplication and `into_bigint`
  end with a data-dependent conditional subtraction, and `k + c * sk` is computed with it.
- Poseidon over the secret nonce key (starknet-crypto) is not constant time, and its state is
  not wiped.
- `SecretKey::from_scalar` runs the variable-time `map_to_curve(sk)` once.
- There is no scalar blinding and no randomized projective coordinates: the prover is
  deterministic and takes no randomness.
- Wiping is best effort: temporaries inside arkworks and starknet-crypto, and copies the
  caller made before building the `SecretKey`, are out of its reach.

So do not let an attacker time many proofs from one key (for example a public proving
service) without further protection.

## Test vectors

`vectors/ecvrf.json` has 16 vectors (both SSWU branches, alphas of 0 to 31 felts) and three
`map_to_curve` vectors, including the exceptional u = 0. Each has the secret key, so other
implementations can check their prover too.

* `rust/tests/vectors.rs` checks that the prover reproduces every value, and that
  `src/test_suite/vectors.cairo` is the rendering of its live outputs.
* `src/test_suite/test_vectors.cairo` checks that the Cairo verifier accepts each of them,
  with either square root as the hint.
* The `Vectors` CI workflow runs both, so a change on either side that breaks agreement
  fails.

After an intended change to the prover, regenerate the Cairo file with
`UPDATE_VECTORS=1 cargo test --test vectors` in `rust/`, then run `scarb fmt`.

## Development

Toolchains: Scarb 2.22.0 (`.tool-versions`; `Scarb.toml` declares 2.12.2 as the oldest
supported compiler, and CI checks it) and Rust 1.99.1 (`rust/rust-toolchain.toml`).

```sh
scarb fmt --check && scarb build && scarb test                      # Cairo
cd rust && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

The Cairo tests are in `src/test_suite/`: the vectors, `try_verify`, and a differential test of
the optimized verifier against a test-only copy of the upstream `f0a6d10` verifier
(`reference.cairo`).
