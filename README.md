> Provable Games copy of [dojoengine/stark-vrf](https://github.com/dojoengine/stark-vrf) at [`f0a6d10`](https://github.com/dojoengine/stark-vrf/commit/f0a6d102c680ce02c482299b23ca710e8d54f2f6). Upstream's history is kept unchanged; Provable Games' changes land on top through pull requests.

# Stark VRF

This repository implements a verifiable random function (VRF) in the shape of
[RFC 9381](https://datatracker.ietf.org/doc/html/rfc9381)'s ECVRF, on the Stark curve with the
Poseidon hash, for efficient verification on Starknet: the versioned suite
`ECVRF-STARK-POSEIDON-SSWU-V1`, specified in [docs/SPEC.md](docs/SPEC.md).

It contains two parts:

* A Rust crate, `stark-vrf` (in `rust/`), that makes proofs, with a prover designed to run in
  constant time (see [Side channels](#side-channels-rust-prover) for what that rests on), and
  verifies them.
* A Cairo package, `stark_vrf`, that verifies proofs on Starknet.

Both are version 0.1.0, this repository's first release. They run the same checks in the same
order, so they give every input the same result: the same output, or the same error. Their
proofs and outputs are unrelated to upstream's, and coincide with them only with negligible
probability (see [Compatibility](#compatibility)).

## Security and Audits

**Stark VRF is experimental. It has not been professionally audited, and no audit is planned.**

The implementation includes extensive correctness and side-channel testing, including
cross-language test vectors, assembly checks and timing tests. The Rust prover’s constant-time
behavior depends on the [compiler and hardware assumptions](#side-channels-rust-prover).

Use Stark VRF at your own risk. The [MIT License](LICENSE) provides the software as is,
without warranty.

## Changes from upstream

### The suite

The suite `ECVRF-STARK-POSEIDON-SSWU-V1` ([docs/SPEC.md](docs/SPEC.md)), which addresses four
limitations of the unversioned construction, the one upstream implements. Every proof and
output changes (see [Compatibility](#compatibility)).

* **Domain separation:** a suite string, `ECVRF-STARK-POSEIDON-SSWU-V1`, and four
  domain-separation tags (DSTs), one felt at the head of each hash: encode to curve, the
  nonce, the challenge and the output (the specification, section 4). The unversioned
  construction had no suite string, and kept its hashes apart with the small tags 1, 2 and 3.
* **The nonce is bound to the key and to H:** `k = Hash(DST_NONCE, x, H.x, H.y)`, rejected
  outside `[1, n)` (section 8). It used to depend on neither the public key nor H, and only
  a check in `prove` kept a wrong public key from revealing the secret key.
* **Canonical proofs:** `s` must be below the group order n, and only the canonical
  square-root hint verifies (its sign rule is in section 6.3), so a third party can no longer
  turn a valid proof into another one (section 13).
* **Typed errors, and no panics:** Cairo's and Rust's `verify` return the output or one of
  the same five errors, from the same checks in the same order (sections 12 and 14). Cairo's
  `verify` no longer panics on a bad hint, so `try_verify` is removed.
* **No public proof-to-hash:** the output, beta, comes only from `prove` and `verify`.
  `proof_to_hash` used to hash a gamma that nothing had checked.
* **A constant-time prover:** the crate's own arithmetic (the two fields, Poseidon, the curve
  and the map), with blinded scalar multiplications, masks instead of branches and wiping
  (section 16.6), and, beyond what the specification requires, Arm's data-independent timing
  (see [Side channels](#side-channels-rust-prover)). It replaces arkworks and starknet-crypto,
  which are now only the tests' oracles: by default, the published crate depends on
  `rand_core` and `zeroize` alone.
* **The cached public key:** `SecretKey` computes `Y = x G` once, when it is made. `prove`
  takes no public key, so a mismatched one can't be passed.
* **A new Rust API** (section 15.2), for the Stark curve only: `SecretKey`, `verify`, and the
  crate's own `Felt`, `Point` and `Proof`, laid out as the Cairo verifier's. No arkworks type
  is in it.
* **A specification, a reference implementation and new vectors:** `docs/SPEC.md`; a Python
  implementation written from it alone (`tools/reference/`); and `vectors/ecvrf-v1.json`,
  which the reference writes and both implementations reproduce. The unversioned
  construction's vectors are removed.
* **More checks:** a differential corpus of Rust proofs and their mutated variants, on which
  Rust, Cairo and the reference must agree; mutation testing of the Rust crate and of the
  Cairo verifier; an assembly check of the constant-time code; dudect timing tests (see
  [Development](#development)).
* Cairo verification used **48.3% less estimated gas than upstream** across the 16
  [benchmark cases](#gas).

### Before the suite

Fixes, hardening and maintenance of the unversioned construction:
* **Toolchain:** Rust 1.100.1, and the Rust dependencies updated within their existing version
  requirements (arkworks stays 0.5). The crate declares `license = "MIT"` and its package
  includes LICENSE and NOTICE. Both packages' metadata point at this repository.
* **A zero nonce is an error:** `prove` returns `ScalarOutOfRange` instead of a proof that no
  verifier accepts.
* **More wiping** of the prover's secret temporaries.
* **Cofactor 1 is enforced:** `ECVRF::new` fails to build for a curve whose cofactor isn't 1.
* **More tests:** a `try_verify` no-panic sweep in Cairo, property tests of `prove` and
  `verify` in Rust, the square-root hint at u = 0, and gas tests with a committed snapshot.
* **CI:** one workflow with a single check to require (`ci-ok`), `cargo deny`, and Dependabot.
* **Rust proofs verify in Cairo again.** From upstream's `fe2ff71`, the Rust hasher encoded
  field elements from arkworks' internal Montgomery form, so Cairo rejected Rust's proofs, and
  the encoding was many-to-one. It now hashes their integer values.
* **Cross-implementation test vectors** (`vectors/ecvrf.json`), checked by the Rust and Cairo
  test suites and by CI.
* **`try_verify` in Cairo**, which returned an error where `verify` panicked (removed with the
  suite, whose `verify` doesn't panic).
* **The Rust prover's secret handling**: a fixed-sequence ladder for scalar multiplications
  by secrets, and a `SecretKey` type that is wiped on drop.
* **Validation in Rust** of keys, points and felts, which returns errors instead of panicking.
* **Build hygiene**: `cairo-version` in `Scarb.toml`, and no redeclared corelib extern.

### Compatibility

* **0.1.0 and upstream are incompatible: their proofs and outputs are unrelated.** Every value
  changes: u, H, the hint, gamma, the nonce, c, s and beta (`docs/SPEC.md`, section 20). A
  proof of one verifies under the other only by chance, with negligible probability, and the
  outputs coincide only with negligible probability too, so a beta alone doesn't tell which
  version made it: tag stored outputs with the version. A key keeps its public key, `Y = x G`.
  Upgrade the prover and the verifier together.
* **The Cairo API changes:**
  * `verify` still returns `Result<felt252, Error>`, with five variants: `InvalidPublicKey`,
    `InvalidPoint`, `InvalidScalar` and `InvalidHint` are new; `ProofVerificationError` stays,
    and now also covers U or V at the identity; `PointAtInfinity` is removed. Where it
    used to panic on a bad hint, `verify` returns `Err(InvalidHint)` if the checks before it pass,
    and otherwise the error of the first that fails (see
    [the checks](#the-checks-in-cairo-and-in-rust)).
  * There is no `try_verify` (this fork had one before the suite): `verify` no longer panics.
  * `proof_to_hash` is no longer public: use the beta that `verify` returns.
  * `hash_to_curve` returns `Err(InvalidHint)` where it panicked, and checks the key first
    (`Err(InvalidPublicKey)`).
  * `math::sqrt_ratio` and the re-export of `felt252_div` in `ecvrf` are removed.
  * The input parameter is now `alpha` in both functions: `verify`'s was `seed`, and
    `hash_to_curve`'s was `a`. Only callers that pass it by name need the new name.
* **The Rust API changes:** the crate is for the Stark curve only, with felts at the boundary
  (`docs/SPEC.md`, section 15.2). `ECVRF`, `StarkVRF`, `ScalarValue!`, `generate_public_key`,
  `hash_to_sqrt_ratio_hint`, `proof_to_hash` and the arkworks types are gone.
  `SecretKey::generate` or `SecretKey::from_bytes_be` makes a key, `SecretKey::prove` a proof
  and its beta, and `verify` returns beta. `Felt` is the crate's own type, the proof carries
  its hint, and the errors are those of section 14.
* **Upstream's Rust proofs:** proofs made by upstream's Rust crate from `fe2ff71` to
  `f0a6d10` used the broken encoding, so the Cairo verifier rejected them. Before `fe2ff71`, the
  same crate version used a correct encoding: the README vector from then is the unversioned construction's example
  (`sk = 190`, `seed = [42]`). The Cairo example below is the suite's, for the same key and
  alpha, and differs from it.

## Usage

### Rust

```toml
[dependencies]
stark-vrf = { git = "https://github.com/Provable-Games/stark-vrf", tag = "v0.1.0" }
# for the example's RNG
getrandom = { version = "0.4", features = ["sys_rng"] }
rand_core = "0.10"
```

```rust
use stark_vrf::{verify, Felt, SecretKey};

fn main() -> Result<(), stark_vrf::Error> {
    // Any cryptographically secure RNG (`rand_core::CryptoRng`); here the operating
    // system's, through getrandom 0.4 with its `sys_rng` feature.
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let key = SecretKey::generate(&mut rng);
    let alpha = [Felt::from(42u64)];
    let (proof, beta) = key.prove(&alpha, &mut rng)?;
    assert_eq!(verify(&key.public_key(), &alpha, &proof)?, beta);
    Ok(())
}
```

* **`SecretKey`** holds the secret key `x`, an integer in `[1, n)`, and its public key `Y`,
  computed once, when the key is made.
  * `SecretKey::generate(rng)` draws a new key. `rng` must be cryptographically secure.
  * `SecretKey::from_bytes_be(&bytes, rng)` takes 32 big-endian bytes, and returns
    `InvalidSecretKey` unless they are an integer in `[1, n)`.
    For a persistent key, provision a uniformly sampled scalar in that range through your
    key manager, load it with this constructor, and wipe the input buffer after use.
    `generate` has no key export API.
  * `public_key()` returns `Y`.
  * `prove(&alpha, rng)` returns the proof and its output, beta, after checking that the
    proof verifies (`SelfCheckFailed` otherwise, which only a fault causes). With probability
    about 2^-124.8 per input it returns `NonceOutOfRange`, and then does so on every call for
    that key and alpha, since the nonce is deterministic. `verify` doesn't check how a nonce
    was made (the specification, section 8): a proof with another nonce would still verify.
  * The key can't be cloned, copied or printed (its `Debug` prints `SecretKey(..)`), and is
    wiped when dropped.
* **The RNG only blinds** in `from_bytes_be` and `prove`: the proof and beta depend on the key
  and alpha alone, whatever it returns.
* **`verify(&public_key, &alpha, &proof)`** returns beta, the felt that `prove` returned, or the
  error of the first check that fails, in the order of the table below. It never panics.
* **[`Felt`](https://github.com/Provable-Games/stark-vrf/blob/v0.1.0/rust/src/felt.rs)**
  holds a field element as its canonical 32 big-endian bytes, below the Stark prime:
  `from_bytes_be` (`None` at or above it), `to_bytes_be`, `from_hex`, `Display`, `From<u64>`
  and `From<u128>`. It converts to other felt types through its bytes, and to and from
  `starknet-types-core`'s with `From`, with the feature of that name (see
  [below](#the-starknet-types-core-feature)).
* **`Point`** has two public `Felt` fields, `x` and `y`. **`Proof`** has four public fields:
  `gamma`, a `Point`, then `c`, `s` and `sqrt_ratio_hint`, three `Felt`s; five felts in all,
  in the layout of the Cairo verifier's `Point` and `Proof`. The hint is the square root the
  Cairo verifier would otherwise compute; only the canonical one verifies.
* **`enable_dit()`** sets Arm's data-independent timing (PSTATE.DIT) on the calling thread and
  leaves it set, and returns whether it did: `false` on other architectures and on Arm CPUs
  without FEAT_DIT, where it changes nothing (see
  [Side channels](#side-channels-rust-prover)).

On an x86_64 VM (Intel Xeon, KVM), one thread: `prove` takes about 1.2 ms, `verify` 0.45 ms
and a key 0.15 ms (`cargo run --release --bin timing` in `rust/ct-tests`).

#### The `starknet-types-core` feature

An optional feature, off by default, for code that already uses starknet-rs: `Felt` converts
to and from [starknet-types-core](https://crates.io/crates/starknet-types-core)'s `Felt`, the
felt type of starknet-rs, with `From`, both ways.

```toml
[dependencies]
stark-vrf = { git = "https://github.com/Provable-Games/stark-vrf", tag = "v0.1.0", features = ["starknet-types-core"] }
# for the example's import (code that uses starknet-rs may already have it)
starknet-types-core = { version = "0.2", default-features = false }
```

```rust
use starknet_types_core::felt::Felt as StarknetFelt;

// `key` and `rng` as above, `calldata: &[StarknetFelt]`: alpha from starknet-rs felts, and
// beta back to one
let alpha: Vec<stark_vrf::Felt> = calldata.iter().map(|&f| f.into()).collect();
let (proof, beta) = key.prove(&alpha, &mut rng)?;
let beta: StarknetFelt = beta.into();
```

* **Exact, and infallible:** both types give a field element as its canonical 32 big-endian
  bytes, below the Stark prime, so the conversions copy those bytes, keep the element, and
  never fail. `Point` and `Proof` convert field by field. A starknet-types-core felt in reduced
  form (from its byte, hex or integer constructors) comes back equal after a round trip; one
  made unreduced with `Felt::from_raw` comes back as the same element, reduced, which its `==`
  doesn't equate with the original.
* **starknet-types-core 0.2** (at least 0.2.4), without its default features: the series that
  starknet-rs uses (starknet-core 0.16, starknet-crypto 0.8). A felt of starknet-types-core 0.3
  or 1.0 is another type, which converts through its bytes instead.
* **Why optional:** by default the crate depends on `rand_core` and `zeroize` alone, with no
  arithmetic library next to the code that handles the secret key. starknet-types-core brings
  lambdaworks' field arithmetic, which isn't constant time, and its dependencies; the feature
  adds them only for the code that already has them. The prover and the verifier don't use
  it either way.
* **No conversion for `SecretKey`:** starknet-types-core's `Felt` is `Copy`, isn't wiped when
  dropped, and its arithmetic isn't constant time, so a key held in one would leave copies in
  memory and could leak through timing. A key comes in only as 32 bytes, through
  `SecretKey::from_bytes_be`. The conversions are for public values (alpha, beta, public keys,
  proofs): starknet-types-core doesn't promise that its byte conversions run in constant time.

### Cairo

```toml
[dependencies]
stark_vrf = { git = "https://github.com/Provable-Games/stark-vrf", tag = "v0.1.0" }

# for `scarb test`, which the example below uses: a dependency's dev-dependencies
# don't carry over to its consumers
[dev-dependencies]
cairo_test = "2.12.2"
```

The package supports Cairo 2.12.2 and later (`cairo-version` in `Scarb.toml`). The example is a
test: in your package's `src/lib.cairo`, put it in a `#[cfg(test)] mod tests { ... }`.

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

`hash_to_curve(pk, alpha, sqrt_ratio_hint)` (in `stark_vrf::ecvrf`) returns the point H of
`verify`'s step 4, as `Result<EcPoint, Error>`: it runs steps 1 and 4, in that order.

### The checks, in Cairo and in Rust

`verify` never panics. It runs the checks of `docs/SPEC.md`, section 12, in this order, and the
first that fails decides the error:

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
step 4. `verify` checks that the public key is a point of the curve, not that it is the key
the application expects: keep it, and compare it, as the example's comment says.

## Security notes

The analysis is in `docs/SPEC.md`, sections 13 and 16. In short:

* **Use a dedicated VRF key.** Never reuse a Starknet ECDSA signing key or a key from
  another protocol. The suite's domain separators only separate its own hashes.
* **Proofs are canonical, except to the key holder.** The verifier accepts only `s < n` and
  the canonical hint, and checks gamma, both points and the challenge, so no one without the
  key can turn a valid proof into another valid one (section 13). The key holder can make any
  number of valid proofs for one key and alpha, one per nonce, all with the same gamma and
  beta; an honest prover is deterministic and always makes the same one. Key on alpha or on
  beta, never on proof bytes (as identifiers, nullifiers or replay keys).
* **The nonce is bound to the key and to H:** `k = Hash(DST_NONCE, x, H.x, H.y)`. Two keys
  never share the nonce's input, and, barring a Poseidon collision, one key repeats a nonce
  only for the same H; the same H gives the same gamma, c and s, so nothing leaks (section
  16.2). `SecretKey` derives its own public
  key, so `prove` can't be given a wrong one; with the unversioned construction's nonce, a
  wrong one would have revealed the key.
* **Domain separation:** the suite string `ECVRF-STARK-POSEIDON-SSWU-V1` and a tag byte make
  the four DSTs, one at the head of each of the suite's hashes (section 4), so no input of one
  hash is an input of another. An application that hashes its own data with Poseidon under a
  tag of its own must make sure that the tag, as a felt, differs from the four DSTs (section
  16.1).
* **No public proof-to-hash:** beta comes only from `verify`, once every check passed, and from
  `prove`. Use only that beta.
* **What the key holder can still do** (sections 13 and 16):
  * make many valid proofs for one input (above), but never a second beta;
  * choose a key badly: pseudorandomness holds for a key drawn uniformly from `[1, n)`;
    `SecretKey::generate` draws one statistically close to that, with a bias below 2^-260
    (section 7); a chosen key such as `x = 1`, for which
    gamma = H, may give none (section 16.3);
  * learn every output first, and withhold a proof: a VRF makes beta unique and verifiable,
    not hidden from the key holder.
* **Repeated inputs give repeated outputs.** Beta is deterministic: under one key, the same
  alpha gives the same beta, so outputs reveal repeated inputs, and anyone with the public key
  and a proof can test guesses of alpha (section 16.4). An application that needs a new value
  for each request must give each request a new alpha.
* **Hash to curve** is RFC 9380's simplified SWU map with Z = 19, applied once (an
  `encode_to_curve`, which is not uniform on the curve, as in RFC 9381's
  `ECVRF-P256-SHA256-SSWU`). The hint can't change H: it only chooses between two roots, and
  only the canonical one is accepted (section 6.3).
* **Fault detection is partial.** `prove` checks the proof and beta before releasing them.
  Verification cannot check how the prover derived the nonce. A fault that changes the
  nonce consistently can produce a valid proof and put the secret key at risk. If physical
  faults are in scope, use additional protections (section 16.5).
* **The Stark curve only:** the suite relies on its cofactor of 1 (H and gamma are never
  multiplied by a cofactor), and the crate is no longer generic over curves.

## Side channels (Rust prover)

`SecretKey::generate`, `SecretKey::from_bytes_be` and `prove` are written to run in constant
time in the key, the nonce and alpha's value (alpha's length is public), as `docs/SPEC.md`,
section 16.6, requires:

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
  error returns. The arithmetic's own intermediate values are not (see the residual risks).
  `rust/src/ct/mod.rs` states these rules. Key construction, `prove` and `verify` make no heap
  allocation (a test counts them).
* **Arm's data-independent timing,** beyond section 16.6's requirements: on aarch64, key
  construction and `prove` set PSTATE.DIT for their duration, on CPUs with FEAT_DIT, and then
  restore it.

How it is checked:

* **The assembly** (CI's `ct-asm` job, part of the `ci-ok` gate):
  `.github/scripts/ct-asm-check.sh` builds the constant-time code (through `rust/ct-tests`,
  which compiles `rust/src/ct/` as it is) in the release profile with one codegen unit, for
  x86_64 and aarch64 Linux, and reads its assembly. Every function reachable from the probes
  (key construction, `prove`, the ladders, the field operations, Poseidon and the map) may
  have no conditional branch beyond a reviewed budget (loop counters, and a few on public
  values), no integer division, and no indirect call or jump, with one exception: on x86_64, a
  call or jump through the GOT, either through a GOT entry in memory or through a register just
  loaded from one, counts as a direct one to the symbol named. A call out of the assembly read
  may go only to the C library's `memcpy`, by any of these forms, and `memcpy`'s own code is
  not checked. Each ladder must keep its loop branch, and a
  control that branches must be found. On aarch64, the wrappers that set DIT around key
  construction and `prove` branch on feature detection, so they are checked apart, not held
  to a budget: each must call its guarded work between the switches, and nothing else but
  the switches, a read of PSTATE.DIT and std's run-time detection of FEAT_DIT, whose code is
  not checked; and each switch must write PSTATE.DIT once.
* **dudect** (`.github/scripts/dudect.sh`, weekly and advisory, on x86_64 and Arm runners):
  Welch's t-test between a fixed and a random class of inputs, for key construction, `prove`
  (by key and by alpha) and the map. For those classes, |t| above 4.5 warns and above 10
  fails; A/A runs show the noise floor and are informational, and arkworks' variable-time code
  is the positive control, which must exceed 10.
  See the [Weekly runs](https://github.com/Provable-Games/stark-vrf/actions/workflows/weekly.yml)
  for the commit, runner, sample scale and results of each measurement. The Arm timer
  uses the virtual counter.
* **Tests:** `compile_fail` doctests (the key can't be cloned, copied or printed), wiping on
  drop, the allocation count, the specific fault cases in `rust/src/tests.rs`, and outputs that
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
  checks. The check reads branches, calls, integer division and the DIT switches, not memory
  addresses (the code indexes no memory by a secret) or the timing of other instructions, and
  not the code of `memcpy`, which comes from the C library.
* **Timing depends on the hardware and build.** A noisy shared runner can hide small
  differences. Run the timing tests on the hardware and build you plan to deploy.
* **DIT on aarch64:** Arm guarantees that data-processing instructions' timing doesn't depend
  on their data only with PSTATE.DIT set, on CPUs with FEAT_DIT. The crate sets it only during
  key construction and `prove`; `enable_dit()` sets it for the whole calling thread, for a
  caller that also handles the key's bytes. On CI's Arm runner (`ubuntu-24.04-arm`, a
  Neoverse-N2 in the runs so far), `/proc/cpuinfo` doesn't list `dit`, so the switch has been
  checked in the assembly only, not run on a CPU that has FEAT_DIT. Without it, constant time
  on Arm rests on how the core is built.
* **Wiping is best effort.** It covers the variables and buffers the code keeps secrets in.
  The arithmetic's intermediate values (a field operation's limbs, a point addition's or a
  Poseidon round's sums, a ladder step, the map's intermediates) and the copies the compiler
  makes on its own, in registers and stack spill slots, stay until overwritten; moving a `SecretKey` leaves its old bytes behind (box it to keep it in one
  place); and the caller's copies of the key's bytes are the caller's to wipe.
* **The RNG only blinds.** A broken RNG, even one that returns only zeros, costs the blinding,
  not correctness: outputs never depend on it, and `prove` never loops on it.
  `SecretKey::generate` draws the key itself from the RNG, which must then be cryptographically
  secure.

Before you expose the prover's timing to an attacker who can time many proofs from one key
(for example through a public proving service), measure it on your own hardware and build.

The published crate's dependencies are `rand_core` and `zeroize` (and starknet-types-core
with the optional feature of that name). `rust/deny.toml` ignores two
advisories, both against test oracles only (the crate's dev-dependencies, and the dudect
control of `rust/ct-tests`, which is never published): `RUSTSEC-2026-0387` (crypto-bigint,
through starknet-crypto, whose code that uses it the tests never call) and `RUSTSEC-2024-0436`
(paste, unmaintained, through ark-ff).

## Test vectors

`vectors/ecvrf-v1.json` holds the suite's test vectors (`docs/SPEC.md`, section 18):

* 17 `map_to_curve` vectors: u, H, the branch, the canonical hint and its negation;
* 100 proof vectors, with every intermediate value of `prove` (Y, u, H, the hint, gamma, k,
  U, V, c, s and beta);
* 100 rejection vectors, each with the exact error `verify` returns, some failing several
  checks at once to pin the order;
* 41 function-level vectors, which test single functions at cases that `prove` produces only
  with negligible probability (a nonce hash or a challenge at or above `n`, about 2^-125 each;
  both are valid inputs of these functions, sections 8 and 9) or that a whole proof can't
  isolate: the nonce's range check, `s` with `c >= n`, U and V where one product is the
  identity, and the challenge comparison;
* two digests of proofs from a fixed, SHA-256-derived sequence of keys and alphas, each folded
  into one felt: of 64 proofs, `0x4b090dd0b5828bd5bda5abdb934428594fc033e10fabea5e6ee297a66c0fe46`,
  and of 10,000, `0x1a49989f90cf484594346d04d1fe6819d98517f438d8e0e15ccea71513be2c9`.

The reference implementation in `tools/reference/` writes them: Python, standard library only,
written from `docs/SPEC.md` and RFC 9380 and RFC 9381 alone, without reading the Rust or Cairo
code. It is a test oracle, slow and not constant time: never use it with a real key. Each
implementation is checked against the vectors:

* **The reference:** `python3 -I tools/reference/check.py` recomputes every value from its
  inputs (with `--full`, the 10,000-proof digest too, in about 2 minutes), and
  `make_vectors.py --check` checks that the file is what it writes.
* **Rust:** `rust/src/vectors.rs` reproduces every value, intermediates included, each
  rejection's exact error and the 64-proof digest; the 10,000-proof digest is an ignored test,
  `vectors::digest_of_10000_proofs`, for a release build.
* **Cairo:** `tools/render_cairo_vectors.py` renders the JSON as
  `src/test_suite/vectors_v1.cairo` (CI checks that the rendering is current), and
  `src/test_suite/test_vectors_v1.cairo` checks every value the verifier computes and each
  rejection's exact error.

After a change to the JSON, run `python3 -I tools/render_cairo_vectors.py`. After a change to
the suite (a new suite version), follow `tools/reference/README.md`. The unversioned
construction's vectors, `vectors/ecvrf.json`, are in this repository's history before the suite.

## Gas

V1 used **48.3% less estimated gas** than [upstream at `f0a6d10`](https://github.com/dojoengine/stark-vrf/tree/f0a6d102c680ce02c482299b23ca710e8d54f2f6)
across 16 successful verifications. The percentage compares total gas for the same set of
messages. Savings ranged from 42.8% to 51.2% depending on message length.

| Message length | Cases | Upstream gas per call | V1 gas per call | Savings |
| --- | ---: | ---: | ---: | ---: |
| 0 felts | 1 | 119,052 | 59,210 | 50.3% |
| 1 felt | 2 | 123,483 | 60,301 | 51.2% |
| 2 felts | 2 | 125,653 | 63,671 | 49.3% |
| 3 felts | 4 | 130,084 | 64,762 | 50.2% |
| 6 felts | 4 | 138,855 | 72,593 | 47.7% |
| 7 felts | 1 | 143,286 | 73,684 | 48.6% |
| 16 felts | 1 | 171,860 | 94,898 | 44.8% |
| 31 felts | 1 | 222,498 | 127,216 | 42.8% |

Both verifiers ran under Scarb and Cairo 2.22.0 with the same public keys and messages from
[the 16 test vectors](https://github.com/Provable-Games/stark-vrf/blob/b21946c8c3acf0c40d47a52ac273e61ac74ffb7f/vectors/ecvrf.json).
Each protocol requires its own proof and expected output. The V1 Python reference generated
the matching V1 cases.

Each `cairo-test` estimate includes constructing the verifier, calling `verify` and checking
the result, with input setup subtracted. These figures measure verifier work only. Actual
Starknet transaction fees also depend on contract overhead and network pricing.

### V1 verification paths

The committed `.gas-snapshot` tracks V1 with the same setup subtraction. For a three-felt
message, `hash_to_curve` costs 26,084 gas. The following estimates show the cost of
`verify` up to each exit.

| `verify` returns | Gas |
| --- | ---: |
| `InvalidPublicKey` (step 1) | 6,040 |
| `InvalidPoint` (step 2) | 7,120 |
| `InvalidScalar` (step 3) | 8,340 |
| `InvalidHint` (step 4) | 32,494 |
| `ProofVerificationError`, U = O (step 5) | 44,544 |
| `ProofVerificationError`, V = O (step 6) | 55,804 |
| `ProofVerificationError`, c != c' (step 7) | 63,680 |
| `Ok(beta)` | 64,762 |

The map alone, at its exceptional input u = 0, costs 13,680.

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
# the same with the starknet-types-core feature, the library alone first
cargo clippy --locked --features starknet-types-core -- -D warnings
cargo clippy --all-targets --locked --features starknet-types-core -- -D warnings
cargo test --locked --features starknet-types-core
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --features starknet-types-core

# Dependencies, at the repository root (cargo-deny 0.22.3), of the crate and of rust/ct-tests
cargo deny --manifest-path rust/Cargo.toml --locked check advisories licenses bans sources
cargo deny --manifest-path rust/Cargo.toml --features starknet-types-core --locked check advisories bans sources
cargo deny --manifest-path rust/Cargo.toml --features starknet-types-core --exclude-dev --locked check licenses
cargo deny --config rust/deny.toml --manifest-path rust/ct-tests/Cargo.toml --locked check advisories licenses bans sources

# The reference implementation and its vectors, at the repository root (tools/reference/)
python3 -I tools/reference/check.py
python3 -I tools/reference/make_vectors.py --check
python3 -I tools/render_cairo_vectors.py --check   # the Cairo tests' rendering of them
python3 -I tools/reference/check_differential.py   # the differential corpus
python3 -I tools/poseidon_constants.py --check     # the Rust Poseidon's round constants

# Constant time, at the repository root: the release assembly (x86_64, and aarch64 cross-
# compiled or native), the lints of rust/ct-tests, and dudect's self-test (no timing)
bash .github/scripts/ct-asm-check.sh
(cd rust && rustup target add aarch64-unknown-linux-gnu)  # once for cross-compilation
bash .github/scripts/ct-asm-check.sh aarch64-unknown-linux-gnu
(cd rust/ct-tests && cargo fmt --all --check && cargo clippy --all-targets --locked -- -D warnings)
(cd rust/ct-tests && cargo run --locked --release --bin dudect -- --self-test)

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
without it), `mutants-plan` and `mutants`. The mutation plan uses eight round-robin shards
for changes adding at least 500 lines under `rust/src/` and one otherwise. Each shard runs
two workers with incremental builds. The diff and exclusion rules stay the same at either
size. `ci-ok` requires every job and every shard to succeed. The ruleset for `main` should
require `ci-ok` and an up-to-date branch because merging another PR does not rerun this one.

**Weekly checks**, also on demand (Actions, "Run workflow"), outside the `ci-ok` of pull
requests and pushes, each a script that runs the same way locally:

* `.github/workflows/weekly.yml`: dudect (`.github/scripts/dudect.sh`, advisory: the timing
  tests of the secret key, alpha and the map, an A/A run and positive controls, on x86_64 and
  aarch64; a constant-time class with |t| > 4.5 warns and with |t| > 10 fails, a positive
  control must exceed 10, and an A/A run is informational (its |t| never warns or fails); a
  crop whose times are one value in both classes is an "equal crop", reported without a t,
  and a test with no crop that isn't equal (undefined, in every kind), or a control that
  doesn't show, fails; but classes each constant at a different value give an infinite |t|,
  a leak, which takes precedence over undefined; the table is in the run's summary), every
  Rust mutation (`mutants.sh full` uses the `mutants` profile in `rust/Cargo.toml`,
  dev at opt-level 1 without debug info). To reproduce the weekly run locally, use
  `CARGO_INCREMENTAL=1 CARGO_MUTANTS_JOBS=2 bash .github/scripts/mutants.sh full`.
  The script sets both Cargo's target and build directories relative to each worker's
  copy of `rust/`. The workflow also checks the differential corpus with a fresh random
  seed (`differential-fresh.sh [SEED]`, which prints the seed).
* `.github/workflows/cairo-mutations.yml`: `python3 -I tools/cairo-mutations/run.py`, each
  curated mutation of the Cairo verifier must fail `scarb test`; also on the PRs that change
  the Cairo package or the runner, when they are opened or pushed to, and, in
  `cairo-mutations-base.yml`, when such a PR's base changes (a workflow of its own, so that
  the skipped runs of title and body edits never stand in front of a push's result).
* `ci.yml`'s weekly and manual runs add the digests of 10,000 proofs, as steps of its
  `reference` and `rust` jobs, so on those runs they are part of `ci-ok`:
  `python3 -I tools/reference/check.py --full` and
  `bash .github/scripts/cargo-test-ignored.sh vectors::digest_of_10000_proofs --release`.

**Automated reviews.** Eligible pull requests come from a branch in this repository,
are ready for review, and have an author GitHub reports as a `MEMBER` or `OWNER` of
Provable Games. Dependabot PRs are excluded.

* `google-review.yml` adds the `google-review` label for Gemini on eligible PRs to `main`
  when opened, reopened or marked ready. It runs from the default branch.
* `pr-review.yml` routes changes using `.github/review-agents.json` and the V1 prompts in
  `.github/prompts/`. The pinned organization workflow currently skips Claude and Codex
  because this repository is itself a fork. A successful routing step alone gives no
  review verdict. The shared workflow needs to compare head and base repository IDs
  before this repository can pin the fix.

Neither review workflow contributes to `ci-ok`.

**Dependabot** (`.github/dependabot.yml`) proposes updates weekly, as one grouped pull request
for the GitHub Actions, one for the crate's Cargo dependencies and one for `rust/ct-tests`'s,
except semver-major updates of `ark-*` and of `starknet-types-core`. arkworks is only the tests'
oracle, in both crates, so such a bump changes the oracle code in both, and is made by hand, in
both at once. The `starknet-types-core` feature converts to the felt of starknet-rs, which uses
0.2: a major version is another type, so that bump follows starknet-rs, by hand.

**Before publishing a package**, review the license basis in NOTICE. Upstream's MIT
declaration is in the Cairo manifest. Confirm its scope for the Rust crate.

Check both archives. `rust/LICENSE`, `rust/NOTICE` and
`rust/vectors/ecvrf-v1.json` are symlinks to the root files, which cargo packages as their full
contents only in a checkout where git created the symlinks (not with `core.symlinks=false`):
check them in the `.crate` that `cargo package --locked` writes, and run `cargo test --locked`
in it. Check that the crate includes its README and excludes `.cargo/`, `deny.toml`,
`rust-toolchain.toml` and the separate `ct-tests/` package. Unpacking the crate should
leave the consumer's toolchain selection intact. The Cairo package leaves out
`rust/` and `tools/` (`.scarbignore`), and adds NOTICE and CHANGELOG.md through `include` in
`Scarb.toml`: check that the archive from `scarb package` has NOTICE beside LICENSE.
