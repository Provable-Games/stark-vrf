# ECVRF-STARK-POSEIDON-SSWU-V1: suite specification

**Status:** the normative definition of the suite `ECVRF-STARK-POSEIDON-SSWU-V1`, which stark-vrf 0.1.0 implements: its Rust prover and verifier reproduce every value of the vectors of section 18, and its Cairo verifier every value it computes (the secret key, the nonce and the prover-only function vectors are beyond a verifier). The unversioned construction is not this suite. A change to the construction would require a new suite version (section 4, rule 3).

- **What it is:** the cryptographic definition of stark-vrf 0.1.0: its Rust prover and verifier and its Cairo verifier.
- **Audience:** reviewers who know RFC 9381 (ECVRF) and RFC 9380 (hashing to curves). It is self-contained: an implementer should need only this text, the two RFCs, and the definition of Starknet's Poseidon in section 3.

**Sources:**
- Section numbers were checked against Internet-Drafts on the CFRG GitHub, not against the published RFC text:
  - **RFC 9381:** against `draft-irtf-cfrg-vrf-15`, its final draft. Numbers in its "Security Considerations" are given as in draft-15.
  - **RFC 9380:** derived from the heading order of the unnumbered working copy of `draft-irtf-cfrg-hash-to-curve`. They may differ from the RFC's.
- The values in this document were first computed with a prototype, which is not part of this repository. It reproduces every value of the unversioned construction's test vectors (`vectors/ecvrf.json`, in this repository before the suite), so its Poseidon, curve and map are right.
  - **Normative:** the parameters of section 2, the check values of section 3 and the DSTs of section 4.
  - **Examples:** those of sections 6.3 and 18 are entries of the normative vectors, `vectors/ecvrf-v1.json`, which the reference implementation (section 18) writes and stark-vrf 0.1.0 reproduces (its Cairo verifier, the values it computes).
  - **Informative:** the figures of section 19, measured on the Cairo verifier of stark-vrf 0.1.0, except those it marks as the prototype's.

**Contents:**

1. Notation
2. Curve and parameters
3. Poseidon
4. Suite string and domain-separation tags
5. Encodings
6. Hash to curve, and the hint
7. Keys
8. Nonce
9. Challenge
10. Proof to hash
11. Prove
12. Verify, with the exact check order
13. Canonical proofs and malleability
14. Error taxonomy
15. Interfaces
16. Security notes
17. Comparison with RFC 9381
18. Test vectors and the reference implementation
19. Gas
20. Changes from the unversioned construction
21. Open points for review

---

## 1. Notation

| Symbol | Meaning |
| --- | --- |
| `p` | The base field's prime, `2^251 + 17 * 2^192 + 1` |
| felt | An element of `F_p`, always written and compared as its canonical integer in `[0, p)` |
| `n` | The prime order of the curve group |
| `O` | The point at infinity |
| `a mod b` | The remainder in `[0, b)` |
| `sgn0(v)` | `v mod 2`, for a felt `v` (RFC 9380, section 4.1, for `m = 1`) |
| `short_string(s)` | The big-endian integer of the ASCII bytes of `s`; below `2^248 < p` when `s` has at most 31 bytes (a Cairo short string) |
| `Hash(m_0, ..., m_{L-1})` | Starknet's Poseidon hash of `L >= 0` felts (section 3) |
| `x`, `Y` | The secret key (an integer in `[1, n)`) and the public key `Y = x * G` |
| `alpha` | The VRF input: a sequence of `L >= 0` felts |

---

## 2. Curve and parameters

The Stark curve, the curve of Starknet's `ec_op` builtin and its ECDSA.

| Parameter | Value |
| --- | --- |
| `p` | `0x800000000000011000000000000000000000000000000000000000000000001` |
| `E` | `y^2 = x^3 + A * x + B` over `F_p` |
| `A` | `1` |
| `B` | `0x6f21413efbe40de150e596d72f7a8c5609ad26c15c915c1f4cdfcb99cee9e89` (decimal `3141592653589793238462643383279502884197169399375105820974944592307816406665`) |
| `G.x` | `874739451078007766457464989774322083649278607533249481151382481072868806602` |
| `G.y` | `152666792071518830868575557812948353041420400780739481342941381225525861407` |
| `n` | `0x800000000000010ffffffffffffffffb781126dcae7b2321e66a241adc64d2f` (decimal `3618502788666131213697322783095070105526743751716087489154079457884512865583`) |
| Cofactor | 1: `#E(F_p) = n`, prime |
| `Z` (simplified SWU) | `19` |

**Facts the construction relies on** (each checked with a script):

- **`p` and `n` are prime.**
- **`n < p < 2n`,** and `p - n = 0x487eed9235184dcde1995dbe5239b2d2`, about `2^126.18`. So a uniformly random felt is at or above `n` with probability about `2^-124.8`.
- **No point has `y = 0`:** `x^3 + x + B` has no root in `F_p`, so there is no point of order 2.
  - Hence, for every point `P != O`, exactly one of `P` and `-P` has an even `y`.
  - Hence, for every `y != 0`, `sgn0(y) != sgn0(-y)`, since `p` is odd.
- **`Z = 19` meets the four criteria of RFC 9380, section 6.6.2,** and it is the first value that the `find_z_sswu` script of RFC 9380, Appendix H.2, returns for this curve.
- **`-1/Z` is a non-square,** so `Z^2 * u^4 + Z * u^2 = 0` only at `u = 0`: that is the map's only exceptional input.
- **`p - 1 = 2^192 * (2^59 + 17)`:** the 2-adicity of `p - 1` is 192, so a square root needs a Tonelli-Shanks loop. RFC 9380's `sqrt_ratio` (Appendix F.2.1.1), which the prover uses, has `c1 = 192`, so its loop runs `c1 - 1 = 191` times.

**Security level:** about 125 bits, from Pollard's rho on a group of order about `2^251`.

---

## 3. Poseidon

`Hash` is Starknet's Poseidon: StarkWare's Hades permutation with a sponge of rate 2 and capacity 1. The same function is:
- Cairo's `poseidon_hash_span`;
- starknet-crypto's `poseidon_hash_many`;
- cairo-lang's `poseidon_hash_many`.

### 3.1 The permutation

**The permutation** `pi` on `(s_0, s_1, s_2)` in `F_p^3` runs 91 rounds, `r = 0, ..., 90`. Each round does three steps:

1. **Add the round key:** `s_j = s_j + K[r][j]`, for `j = 0, 1, 2`.
2. **S-box:** the S-box is `v -> v^3`.
   - In a full round (`r < 4` or `r >= 87`), it is applied to all three elements.
   - In a partial round (the other 83), it is applied to `s_2` only.
3. **Mix:** `(s_0, s_1, s_2) = (3*s_0 + s_1 + s_2, s_0 - s_1 + s_2, s_0 + s_1 - 2*s_2)`.

**Round keys:** `K[r][j] = int(SHA-256("Hades" || decimal(3r + j))) mod p`.
- The SHA-256 input is ASCII: for example, `"Hades0"`.
- The digest is read as a big-endian integer.
- This is the definition in cairo-lang's `poseidon_utils.py`.

**Check values:**

| Value | Expected |
| --- | --- |
| `K[0][0]` | `2950795762459345168613727575620414179244544320470208355568817838579231751791` |
| `pi(9, 11, 2)` | `(0x510f3a3faf4084e3b1e95fd44c30746271b48723f7ea9c8be6a9b6b5408e7e6,`<br>`0x4f511749bd4101266904288021211333fb0a514cb15381af087462fa46e6bd9,`<br>`0x186f6dd1a6e79cb1b66d505574c349272cd35c07c223351a0990410798bb9d8)` |
| `Hash(1, 2, 3, 4, 5, 6)` | `0xf50993f0797e4cc05734a47daeb214fde2d444ef6619a7c1f7c8e0924feb0b` |

### 3.2 The hash

`Hash(m_0, ..., m_{L-1})`:

```
s = (0, 0, 0)
for i in 0, 2, 4, ... while i + 1 < L:
    s = pi(s_0 + m_i, s_1 + m_{i+1}, s_2)
if L is odd:  s = pi(s_0 + m_{L-1}, s_1 + 1, s_2)
else:         s = pi(s_0 + 1,       s_1,     s_2)
return s_0
```

**Properties:**
- **Padding:** this absorbs `m || 1 || 0*`, padded to an even length. The padding is injective over felt sequences of every length, `L = 0` included, so distinct sequences are distinct sponge inputs.
- **Cost:** a hash of `L` felts takes `floor(L/2) + 1` permutations.

---

## 4. Suite string and domain-separation tags

```
SUITE_STRING  = "ECVRF-STARK-POSEIDON-SSWU-V1"          (28 ASCII bytes)
DST(t)        = short_string(SUITE_STRING || byte(t))   (29 bytes, big-endian)

DST_H2C       = DST(0x01) = 0x45435652462d535441524b2d504f534549444f4e2d535357552d563101
DST_CHALLENGE = DST(0x02) = 0x45435652462d535441524b2d504f534549444f4e2d535357552d563102
DST_BETA      = DST(0x03) = 0x45435652462d535441524b2d504f534549444f4e2d535357552d563103
DST_NONCE     = DST(0x04) = 0x45435652462d535441524b2d504f534549444f4e2d535357552d563104
```

**What a DST is:** each DST is RFC 9381's `suite_string || domain_separator_front`, packed into one felt.
- **The separator bytes** `0x01`, `0x02` and `0x03` are the ones RFC 9381 uses for encode-to-curve, the challenge and proof-to-hash. RFC 9381 uses `0x01` in its try-and-increment encoding (section 5.4.1.1); its hash-to-curve encoding, which its SSWU suite uses, has a DST instead (section 5.4.1.2).
- **`0x04` is new,** for the nonce. RFC 9381's nonce hash has no separator.

**Rules:**
1. **Every hash input** of this suite is a sequence of felts whose first element is one of the four DSTs, and no other.
2. **There is no back separator** (RFC 9381's trailing `0x00`). Section 16.1 explains why none is needed.
3. **Versioning.** `SUITE_STRING` ends in `-V<n>`. Any change to any of these increments `<n>`, and so changes all four DSTs:
   - an input layout;
   - a DST;
   - the hash, the curve or the map;
   - the nonce derivation;
   - the canonicality rules;
   - the verifier's accept set.

   A change to the error taxonomy or the check order changes no proof or output, and so needs no new suite version. It still needs a library release and new rejection vectors, since those vectors pin both (section 18).

---

## 5. Encodings

| Object | Encoding |
| --- | --- |
| Felt | Its canonical integer in `[0, p)` (Cairo `felt252`) |
| Point `P != O` | Its affine coordinates `(P.x, P.y)`, two felts, `x` first, uncompressed. `O` has no encoding |
| Valid point | A pair `(x, y)` with `y^2 = x^3 + x + B`. With cofactor 1, every such point other than `O` generates the group |
| Scalar `s` (in a proof) | A felt whose integer value is below `n` (canonical; see section 13) |
| Challenge `c` | Any felt. It multiplies points by its integer value, which is `c mod n` in effect |
| `alpha` | `L >= 0` felts. Callers with byte strings must map them to felts injectively themselves (for example, 31-byte chunks and the length); this suite defines no such map |
| Secret key `x` | An integer in `[1, n)` |
| Proof `pi` | Five felts, in this order: `Gamma.x, Gamma.y, c, s, sqrt_ratio_hint`. This is the serialization of the Cairo `Proof` struct |
| Output `beta` | One felt |

In every hash, a point contributes `x` and then `y`.

---

## 6. Hash to curve, and the hint

### 6.1 Hash to field

```
u = Hash(DST_H2C, Y.x, Y.y, alpha_0, ..., alpha_{L-1})
```

**Inputs:**
- **The salt is `Y`,** as RFC 9381's suites set `encode_to_curve_salt = PK_string`.
- **No `expand_message`:** the Poseidon output is already an element of `F_p`, with no reduction bias.

### 6.2 The map

`H = map_to_curve(u)` is RFC 9380's simplified SWU (section 6.6.2), with `A = 1` and `Z = 19`.
- **Structure:** one map, no cofactor clearing (the cofactor is 1). It is the shape of RFC 9381's `ECVRF_encode_to_curve_h2c_suite` with a nonuniform (`_NU_`) encoding.
- **What follows** is RFC 9380's straight-line form (Appendix F.2), rewritten for `A = 1`. It names the ratio whose square root the hint supplies.

```
map_parts(u):
  tv1 = Z * u^2
  tv2 = tv1^2 + tv1
  tv3 = B * (tv2 + 1)                 # x1 = tv3 / tv4
  tv4 = Z      if tv2 == 0            # the exceptional case, only at u = 0
        -tv2   otherwise
  D   = tv4^3                         # never 0
  N   = (tv3^2 + tv4^2) * tv3 + B * tv4^3    # g(x1) = N / D, never 0
  return (tv1, tv3, tv4, N, D)
```

**For the prover** (with `sqrt_ratio` of RFC 9380, Appendix F.2.1.1, for `Z = 19`):

```
map_to_curve_with_hint(u):
  (tv1, tv3, tv4, N, D) = map_parts(u)
  (gx1_square, y1) = sqrt_ratio(N, D)          # y1^2 = N/D, or Z*N/D; either root
  y    = y1           if gx1_square else  tv1 * u * y1
  xnum = tv3          if gx1_square else  tv1 * tv3
  hint = y1           if sgn0(y) == sgn0(u) else  -y1
  y    = y            if sgn0(y) == sgn0(u) else  -y
  return ((xnum / tv4, y), hint)
```

**The point equals RFC 9380's `map_to_curve_simple_swu(u)`,** step for step: steps 23 and 24 there are the last sign fix here.

**For the verifier**, which has no square root:

```
map_to_curve_checked(u, h):                     # h = the proof's sqrt_ratio_hint
  (tv1, tv3, tv4, N, D) = map_parts(u)
  if   h^2 * D == N:       (xnum, y) = (tv3,       h)
  elif h^2 * D == Z * N:   (xnum, y) = (tv1 * tv3, tv1 * u * h)
  else:                    fail
  if sgn0(y) != sgn0(u):   fail                 # the canonical-hint rule
  return (xnum / tv4, y)
```

### 6.3 The canonical hint

**`map_to_curve_checked(u, h)` succeeds for exactly one `h`,** the `hint` that `map_to_curve_with_hint(u)` returns, and then it returns `map_to_curve(u)`. The reasons:

1. **`N != 0` and `D != 0`,** and `Z` is a non-square. So `N/D` and `Z * N/D` are not both squares, and exactly one branch's equation has solutions: the two values `+-h0`.
2. **Within that branch, `y` is `h` or `tv1 * u * h`.** Both are linear in `h` and never 0:
   - in the second branch, `u != 0`, since at `u = 0` the first branch holds (RFC 9380's criterion 4 on `Z`);
   - so `+-h0` give `+-y0`, which have opposite `sgn0`.
3. **So exactly one of them passes the `sgn0(y) == sgn0(u)` check:** that one is the canonical hint.
4. **No other value of `h` can change the point.** `u` is computed by the verifier, and the hint only selects between `+-y0`.

So the hint is advice that saves the verifier a square root. It never changes `H`.

- **In the first branch** (`gx1_square`), the canonical hint is `H.y` itself.
- **In the second,** it is `H.y / (tv1 * u)`.

**Example values** (entries of `map_to_curve` in `vectors/ecvrf-v1.json`):

| `u` | `H.x` | `H.y` | `gx1_square` | canonical hint |
| --- | --- | --- | --- | --- |
| `0` | `0x5d95446aef10e3447a04b4eb1a822555ed337ef3ac448378ac86908185d273` | `0x24bb3d5004149f2aed90d719d5fb11bf941d9f4311d2565701e63b9657e4e1c` | true | `0x24bb3d5004149f2aed90d719d5fb11bf941d9f4311d2565701e63b9657e4e1c` |
| `1` | `0x5af9b1dcf4ae09e95483ece31dee41cc2e10aa82dc954b78878be6345a4b3f9` | `0x12e962bf3340164452af6d6e36e0f4421c8c9005d2b8ec8caff5b03332f26c5` | false | `0x7a422d9e4610d9c1e9678c7f105cae8a3765b6bcf024ae225a1a6796e7bbead` |
| `p - 1` | (as for `u = 1`) | `0x6d169d40ccbfeacbad509291c91f0bbde3736ffa2d471373500a4fcccd0d93c` | false | `0x7a422d9e4610d9c1e9678c7f105cae8a3765b6bcf024ae225a1a6796e7bbead` |

---

## 7. Keys

**Key generation:** `x` is uniform in `[1, n)`. For example, take 64 uniform bytes as a big-endian integer, reduce it mod `n`, and reject 0; the bias is below `2^-260`. Then `Y = x * G`.

**Key separation.** Use a dedicated secret key for this VRF suite. Never reuse it for Starknet ECDSA or any other protocol. Section 4 separates hashes within the suite and makes no guarantee about other protocols.

**Key validation** (by the verifier, on every call): `Y` must be a valid point (section 5).
- This is RFC 9381's `ECVRF_validate_key` (section 5.4.5) with cofactor 1: the identity can't be encoded, and every other point is valid.
- So the verifier always runs with `validate_key = TRUE`.

**The verifier must take `E`, `G` and the suite from this document,** never from the prover (RFC 9381, "Security Considerations", key generation).

---

## 8. Nonce

```
k_int = Hash(DST_NONCE, x, H.x, H.y)
if k_int == 0 or k_int >= n:  prove fails with NonceOutOfRange
k = k_int
```

**Why this shape:**
- **The structure** is RFC 9381, section 5.4.2.2's `Hash(secret || h_string)`: a secret, then `H`.
- **The secret is `x` itself,** rather than a prefix hashed from a seed. RFC 9381's P-256 suites also derive the nonce from the private scalar directly: their RFC 6979 nonce (section 5.4.2.1) feeds `x` into the initialization of its HMAC-DRBG (RFC 6979, section 3.2). Here the secret key is the scalar, and there is no seed.
- **`DST_NONCE` separates this hash** from the other three, and from any other Poseidon use of `x`.
- **Rejection, not reduction:** `k` is exactly uniform on `[1, n)`. A rejection happens with probability about `2^-124.8`, so in practice never, and then the deterministic `prove` fails for that input. (The key holder could still make a proof that verifies with another nonce; see section 13.)
- **`k = 0` is refused:** it would make `U = V = O`, which the verifier rejects.

**Why it is safe:** see section 16.2. In brief, `k` depends on `H`, and `H` depends on `Y` and `alpha`. Two proofs by one key share a nonce only if they share `H` (barring a Poseidon collision): with one `Y`, the two proofs then have the same `Gamma`, `c` and `s` (only the hint, which depends on `u`, can differ), so nothing leaks; with two values of `Y` for one `x` (a prover given a wrong public key), finding such an `H` takes about `2^125` work. Two different keys never share the nonce's input, which contains `x`. Before this suite, the nonce ignored `Y`, and only the prover's `Y == x * G` check prevented the nonce-reuse leak.

---

## 9. Challenge

```
c = Hash(DST_CHALLENGE, Y.x, Y.y, H.x, H.y, Gamma.x, Gamma.y, U.x, U.y, V.x, V.y)
```

**`c` is the full felt:** it is neither truncated (RFC 9381 truncates to `cLen = 16` bytes) nor reduced.
- **When it multiplies a point,** its integer value is used, which acts as `c mod n`.
- **The verifier compares `c` with the recomputed hash as felts.** So `c + n` (or any other alias) never verifies.
- **`c >= n` is valid** (probability about `2^-124.8`). The prover then computes `s` with `c mod n`.

---

## 10. Proof to hash

```
beta = Hash(DST_BETA, Gamma.x, Gamma.y)
```

**Gamma itself, not `cofactor * Gamma`:** the cofactor is 1.

**`beta` is defined only on a proof that verified.** The libraries don't expose proof-to-hash on its own:
- verify returns `beta`;
- prove returns `beta` with the proof.

A party that has checked a proof elsewhere can compute `beta` from this definition.

---

## 11. Prove

```
ECVRF_prove(x, alpha):                         # Y = x * G, computed once with the key
  1.  u      = Hash(DST_H2C, Y.x, Y.y, alpha...)
  2.  (H, hint) = map_to_curve_with_hint(u)                       # 6.2, 6.3
  3.  Gamma  = x * H
  4.  k_int  = Hash(DST_NONCE, x, H.x, H.y)
      if k_int == 0 or k_int >= n: fail NonceOutOfRange           # 8
      k = k_int
  5.  U = k * G;  V = k * H
  6.  c      = Hash(DST_CHALLENGE, Y.x, Y.y, H.x, H.y, Gamma.x, Gamma.y, U.x, U.y, V.x, V.y)
  7.  s      = (k + c * x) mod n                                  # c as an integer in [0, p)
  8.  beta   = Hash(DST_BETA, Gamma.x, Gamma.y)
  9.  pi     = (Gamma, c, s, hint)
  10. if ECVRF_verify(Y, alpha, pi) != Ok(beta): fail SelfCheckFailed
  11. return (pi, beta)
```

**Step 10 is required in this library** (RECOMMENDED for other implementations). It checks proof validity and output consistency. Section 16.5 describes its limits under faults.

**Implementation requirements** (section 16.6):
- **Constant time:** prove runs in time independent of `x` and `k`, and of `alpha`'s value (not its length).
- **Blinding:** every multiplication by `x` or `k` is randomized, as section 16.6 describes. The blinding never changes any output.
- **Determinism:** the outputs are a function of `(x, alpha)` alone.

---

## 12. Verify, with the exact check order

**Inputs:** `Y = (Y.x, Y.y)`, `alpha` (felts) and `pi = (Gamma, c, s, h)`. Every input is a felt, so there is no length or range parsing beyond what follows.

**The first check that fails decides the result.** Cairo and Rust run the same checks in the same order, and return the same result for every input.

```
ECVRF_verify(Y, alpha, pi):
  1. if Y is not a valid point:      return Err(InvalidPublicKey)      # RFC 5.3 steps 1-3
  2. if Gamma is not a valid point:  return Err(InvalidPoint)          # RFC 5.4.4 steps 4-5
  3. if s >= n (as an integer):      return Err(InvalidScalar)         # RFC 5.4.4 step 8
  4. u = Hash(DST_H2C, Y.x, Y.y, alpha...)
     H = map_to_curve_checked(u, h); on failure: return Err(InvalidHint)    # 6.2, 6.3
  5. U = s * G - c * Y;      if U == O: return Err(ProofVerificationError)
  6. V = s * H - c * Gamma;  if V == O: return Err(ProofVerificationError)
  7. c' = Hash(DST_CHALLENGE, Y.x, Y.y, H.x, H.y, Gamma.x, Gamma.y, U.x, U.y, V.x, V.y)
     if c != c' (as felts):          return Err(ProofVerificationError)
  8. return Ok(beta = Hash(DST_BETA, Gamma.x, Gamma.y))
```

**Notes on the steps:**
- **Order:** this is RFC 9381's (section 5.3): the key, then `decode_proof` (Gamma, then `s`), then `H`, `U`, `V` and `c`. The hint, which the RFC doesn't have, is checked where the RFC computes `H`.
- **Steps 5 and 6:** an honest proof never has `U = O` or `V = O`, since `k` is in `[1, n)` and `H != O`. These checks exist because `O` has no encoding to hash.
- **Verify never panics.** Every failure is an `Err`.
- **Cost of the checks:** steps 1 and 2 are on-curve checks. Step 3 is an integer comparison (one form for Cairo is in section 19).

---

## 13. Canonical proofs and malleability

**Accept set:** for each `(Y, alpha)`, the verifier accepts a proof only if:
- **Gamma** is the unique point `x * H` (DLEQ soundness);
- **the hint** is the unique canonical hint (6.3);
- **`s`** is in `[0, n)`;
- **`c`** equals the hash of `(Y, H, Gamma, U, V)` as a felt.

**Changes a party without `x` might try**, all rejected:

| Change | Result |
| --- | --- |
| Negate the hint | `InvalidHint` |
| Any other hint | `InvalidHint` |
| `s + n` (a felt when `s < p - n`) | `InvalidScalar` |
| `c + n`, or any other `c` | `ProofVerificationError` |
| `-Gamma`, another point, an off-curve pair | `ProofVerificationError` or `InvalidPoint` |
| Another `(c, s)` for the same Gamma | Needs a valid DLEQ transcript for a new `U, V`: as hard as forging the proof (in the random oracle model) |

So a third party can't turn one valid proof into another one for the same `(Y, alpha)`.

**The proof is still not unique.** The key holder can produce any number of valid proofs for one `(Y, alpha)`, one per nonce `k`. All have the same Gamma and the same `beta`, as in RFC 9381.
- **Applications must key on `alpha` or on `beta`, never on proof bytes.**
- **An honest prover is deterministic:** it always returns the same proof for `(x, alpha)`.

---

## 14. Error taxonomy

### 14.1 Verifier errors (Cairo and Rust, identical)

| Error | When | Before this suite (Cairo) |
| --- | --- | --- |
| `InvalidPublicKey` | `Y` is not a valid point (step 1) | `PointAtInfinity` |
| `InvalidPoint` | Gamma is not a valid point (step 2) | `PointAtInfinity` |
| `InvalidScalar` | `s >= n` (step 3) | accepted, acting as `s - n` (so `s + n` also verified, for a valid `s < p - n`) |
| `InvalidHint` | The hint fits neither branch, or is not canonical (step 4) | `verify` panicked; `try_verify` returned `ProofVerificationError`; the other sign was accepted |
| `ProofVerificationError` | `U = O`, `V = O`, or `c != c'` (steps 5 to 7) | the same, but `U = O` and `V = O` were `PointAtInfinity` |

Cairo's `PointAtInfinity` is removed. The Rust crate before this suite had other errors: `ECVRF::new` returned `InvalidPublicKey`; `verify` took no hint, and returned `InvalidPoint` for an invalid Gamma or for `U` or `V` = `O`, `ScalarOutOfRange` for a recomputed challenge at or above `n`, and `ProofVerificationError` for a challenge that differed; its `s` was always below `n`.

### 14.2 Prover and key errors (Rust only)

| Error | When |
| --- | --- |
| `InvalidSecretKey` | A key that is 0 or at least `n` (`from_bytes_be`) |
| `NonceOutOfRange` | Section 8 (probability about `2^-124.8`) |
| `SelfCheckFailed` | Section 11, step 10 (only on a fault) |

---

## 15. Interfaces

### 15.1 Cairo package `stark_vrf`

```cairo
pub struct Point { pub x: felt252, pub y: felt252 }
pub struct Proof { pub gamma: Point, pub c: felt252, pub s: felt252, pub sqrt_ratio_hint: felt252 }
pub enum Error { InvalidPublicKey, InvalidPoint, InvalidScalar, InvalidHint, ProofVerificationError }

ECVRFImpl::new(pk: Point) -> ECVRF
ECVRFTrait::verify(self: @ECVRF, proof: Proof, alpha: Span<felt252>) -> Result<felt252, Error>  // beta
hash_to_curve(pk: Point, alpha: Span<felt252>, sqrt_ratio_hint: felt252) -> Result<EcPoint, Error>
```

**What changes:**
- **`proof_to_hash` is no longer public.**
- **`verify` returns `Err(InvalidHint)`** where it used to panic.
- **`try_verify` is removed:** with `verify` no longer panicking, it would be redundant.
- **`hash_to_curve` returns `Err(InvalidHint)`** instead of panicking. It runs verify's steps 1 and 4, in that order, so a key that is not a valid point gives `Err(InvalidPublicKey)` first.
- **`math::sqrt_ratio` and the re-export of `felt252_div` (in `ecvrf`) are removed** from the public API.

### 15.2 Rust crate `stark-vrf`

**Shape:** Stark-specific, with felts at the boundary.

```rust
pub struct Point { pub x: Felt, pub y: Felt }
pub struct Proof { pub gamma: Point, pub c: Felt, pub s: Felt, pub sqrt_ratio_hint: Felt }  // Cairo layout

impl SecretKey {                       // no Clone, Copy or Display; Debug prints nothing; wiped on drop
    pub fn generate(rng) -> SecretKey
    pub fn from_bytes_be(bytes: &[u8; 32], rng) -> Result<SecretKey>    // 1 <= x < n
    pub fn public_key(&self) -> Point                                  // Y, computed once
    pub fn prove(&self, alpha: &[Felt], rng) -> Result<(Proof, Felt)>  // proof and beta
}
pub fn verify(pk: &Point, alpha: &[Felt], proof: &Proof) -> Result<Felt>   // beta; the checks of section 12
pub fn enable_dit() -> bool                                                 // PSTATE.DIT for the calling thread
```

**Notes:**
- **In `from_bytes_be` and `prove`, the RNG only blinds** (section 16.6); it never changes an output. `generate` draws the key from its RNG, which must then be cryptographically secure (section 7).
- **No public key is passed to `prove`.** The key derives its own `Y`, so a mismatched public key can't be passed.
- **`enable_dit` affects only aarch64 CPUs with FEAT_DIT:** there it sets PSTATE.DIT (Arm's data-independent timing) on the calling thread, leaves it set and returns `true`. Elsewhere it changes nothing and returns `false`. Key construction and `prove` set PSTATE.DIT for their own duration anyway (the crate's own hardening, beyond what section 16.6 requires), so `enable_dit` is only for a caller that wants it for the whole thread. It is not part of the suite's definition.

---

## 16. Security notes

### 16.1 Domain separation

**Within the suite:** the four hashes' inputs begin with four distinct DSTs, and the padding (section 3) is injective.
- So no input of one hash is an input of another, whatever the lengths.
- Modelled as a random oracle, the sponge gives four independent random oracles (RFC 9381, "Security Considerations", hash function domain separation; section 7.8 in draft-15).

**No back separator:** RFC 9381's trailing `0x00` separates its own hashes from `expand_message`'s inputs, which end in a DST length byte. This suite has no `expand_message`, so the trailing byte would separate nothing.

**Against other uses of Poseidon:**
- **The DSTs are 29-byte strings that begin with `ECVRF-`.** `short_string` doesn't encode the length, so a string with leading zero bytes gives the same felt as the string without them: a tag is distinct from the four DSTs only as a felt. An application's own `Hash(TAG, ...)` must therefore compare its tag felt with the four DSTs, or use a short-string tag with no leading zero bytes that differs from the four DST strings.
- **Against the unversioned construction:**
  - its encode-to-curve input began with `Y.x`;
  - its challenge and output inputs began with the felts `2` and `3`;
  - its nonce input began with a coordinate of a point derived from `x`.

  So an input of one is an input of the other only for a key whose relevant coordinate equals a DST value. Proofs and outputs of the two are unrelated, and coincide only by chance, with negligible probability.

### 16.2 The nonce

**Pseudorandomness:** with `Hash` modelled as a random oracle and `x` uniform and secret, `k` is uniform on `[1, n)` and unknown to the adversary. This is what RFC 9381 requires ("Security Considerations", proper pseudorandom nonce; section 7.4 in draft-15).

**No reuse across keys or inputs.** Two different keys never share the nonce's input, which contains `x`. Two proofs by one key share `k` only if they share `H`, barring a Poseidon collision.
- **Same `Y` and `alpha`:** everything is the same, so the proofs are identical. Retries are harmless.
- **Same `Y`, a different `alpha`, the same `H`:** every input of the challenge is the same, so the proofs have the same `Gamma`, `c`, `s` and `beta`, and nothing leaks. Only the hint, which depends on `u` (section 6.3), can differ.
- **One `x` with a different `Y`, the same `H`** (a prover given a wrong public key): the challenges differ, so this would leak `x` (see below). It needs two hash-to-field outputs that the map sends to one point.
  - Each point has at most a few preimages under the map.
  - So this is a near-collision search in `F_p`, about `2^125` work.
- **The leak this closes:** before this suite, `k` ignored `Y`. A prover given the wrong public key would have made two proofs with one `k` and different `c`, which give `x = (s_1 - s_2) / (c_1 - c_2)`. Now a wrong `Y` changes `H` and therefore `k`.
- **The library makes the wrong-key case impossible anyway:** the key derives `Y` itself.

**Why `x` directly** rather than RFC 8032's hashed prefix: section 8.

### 16.3 Uniqueness, collision resistance, pseudorandomness

**These follow RFC 9381's analysis** ("Security Considerations", security levels; section 7.2 in draft-15), with this suite's parameters:

| Property | Holds because | Level |
| --- | --- | --- |
| Full uniqueness | `E` and `G` are fixed by the suite, cofactor 1, and DLEQ soundness. The RFC's level is `8 * min(qLen, cLen)`; here the challenge is a full felt, so the soundness error is about `1/n` per hash query, and the level is not bounded by the group's discrete logarithm | In the random-oracle model only, about 250 bits less the base-2 logarithm of the number of hash queries |
| Full collision resistance | Keys are always validated (section 7) | about 125 bits |
| Pseudorandomness | Decisional Diffie-Hellman in the Stark group, with `Hash` and `encode_to_curve` as random oracles, for a key generated as section 7 says | about 125 bits for selective pseudorandomness; for full pseudorandomness, less the log of the number of proofs made with the key |

**Scope of the uniqueness estimate.** The first row models the entire hash as a random oracle. The Poseidon sponge has capacity one felt (about 251 bits). Even with an ideal permutation, the generic sponge indifferentiability bound becomes uninformative at about `2^125.5` permutation queries. It therefore cannot justify a 250-bit guarantee for this instantiation. That bound alone gives no concrete forgery.

**Pseudorandomness needs a well-generated key.** A key chosen otherwise, such as `x = 1` (for which `Gamma = H`), may give none (RFC 9381, "Security Considerations", pseudorandomness under malicious key generation; section 7.1.2 in draft-15). The reduction for full pseudorandomness is looser than for selective pseudorandomness, as in RFC 9381 ("Security Considerations", selective vs. full pseudorandomness; section 7.3 in draft-15).

**The encoding is not uniform:** `encode_to_curve` with one map (`_NU_`) gives `H` a distribution that isn't uniform on the curve (RFC 9380, section 10.4). RFC 9381's `ECVRF-P256-SHA256-SSWU` makes the same choice.

### 16.4 Proofs reveal alpha

As RFC 9381 notes: anyone with `Y` and a proof can test guesses of `alpha`. For a fresh `alpha`, `beta` alone reveals nothing about it, for a key generated as section 7 says (section 16.3). But `beta` is deterministic: under the same key, a repeated `alpha` gives the same `beta`, so outputs reveal repeated inputs, and can be matched against outputs seen before.

### 16.5 Faults

**The risk:** with a deterministic nonce, an input proved twice uses the same `k` both times. If a fault changes the challenge of one of the two proofs (for example by corrupting `H`, Gamma, `U` or `V` before they are hashed), and each released `s` is `k + c * x` for its own `c`, then the two proofs give `x = (s_1 - s_2) / (c_1 - c_2) mod n`. A fault in `s` alone leaves `c` unchanged, so this equation doesn't apply (its denominator is 0). Such a fault can still leak information about `x` in other ways, for example a fault in `x` while `c * x` is computed.

**What the self-check covers.** Step 10 of section 11 rejects a proof that fails verification or yields a different beta. This catches many inconsistent computations. The verifier has no access to the secret key and cannot check the nonce derivation. A fault that consistently changes an in-range nonce can leave a valid proof and may compromise the key. Implementations exposed to physical faults need additional protections. Independent checks of the nonce computation can help detect transient faults, but repeated computations can share a fault.

### 16.6 Side channels (requirements on the prover)

**Constant time:** no branch or memory index may depend on any of these:
- `x`, `k`, `c * x`, `k + c * x`;
- Gamma, `U` and `V` before the proof is released;
- the hash inputs that contain any of the above;
- the value of `alpha`.

That rules out variable-time branches in the field arithmetic: Montgomery reduction's final subtraction, comparisons, inversion, square roots and `sgn0`.

**Scalar multiplications by `x` and `k`:**
- **A Montgomery ladder of fixed length,** with complete addition formulas (Renes, Costello and Batina 2016, Algorithm 1) and masked conditional swaps.
- **Scalar blinding with fresh randomness:** the ladder runs over `k + r * n`, where `r` is an odd random 128-bit integer, so 384 ladder steps.
- **Randomized projective coordinates** for the input point. The randomizer must be nonzero: a zero draw is replaced by a fixed nonzero value (for example 1) with a constant-time select, never by a rejection loop. The scalar blinding's `r` is odd, so it is never 0.
- **Inversion by Fermat's little theorem,** with the public exponent `p - 2`.

**The other secret-dependent steps:**
- **`map_to_curve_with_hint`:** `sqrt_ratio` with fixed loops and masked selects (RFC 9380, section 10.3).
- **Poseidon** over secret inputs.
- **The nonce's range check and the hint's sign choice:** masks, not branches.

**What may branch:** a rejection in section 8 may abort, since its outcome is visible anyway and it never happens in practice.

**Hygiene:**
- Secret values are wiped after use, and copies of them are never left in heap buffers.
- The secret-key type can't be printed, copied or cloned.

**The randomness:** blinding uses fresh random values per multiplication. A broken RNG, even one that returns only zeros, costs the blinding but not correctness: the output never depends on the RNG, and prove never hangs on it. This is about blinding only: key generation (section 7) needs a cryptographically secure RNG.

**Verification needs none of this.** Its inputs are public. The exception is the prover's self-check (section 11, step 10): it is part of prove, so it meets prove's requirements, since `alpha` and the proof are still secret there.

---

## 17. Comparison with RFC 9381

| Item | RFC 9381 (ECVRF-P256-SHA256-SSWU) | This suite | Assessment |
| --- | --- | --- | --- |
| Group | P-256, prime order | Stark curve, prime order, cofactor 1 | Conforms. About 125-bit security instead of 128 |
| Hash | SHA-256 over octet strings | Poseidon over felt sequences | Deviation. It is Starknet's native hash, cheap in Cairo; strings are felt sequences |
| Suite string | One octet (`0x02`) | `"ECVRF-STARK-POSEIDON-SSWU-V1"`, with the separator octet, packed into one felt (the DST) | Same role. It starts with `E`, not `0x01`..`0x04`, as the RFC asks of longer suite strings ("Security Considerations", futureproofing; section 7.10 in draft-15) |
| Front separators | `0x02` (challenge), `0x03` (proof to hash). `0x01` (encode to curve) is only in the try-and-increment encoding (section 5.4.1.1); this suite's encoding has a DST instead | The same, in the DST's last byte; `0x01` for encode to curve, as in try-and-increment; `0x04` for the nonce | Conforms, plus tags for encode to curve and the nonce |
| Back separator `0x00` | On the challenge and proof to hash | Omitted | Deviation, with no effect (section 16.1); saves a permutation in each |
| Encode to curve | `h2c_suite`: `encode(PK_string \|\| alpha)`, `_NU_`, with DST `"ECVRF_" \|\| h2c_suite_ID \|\| suite_string` inside `expand_message` | `map_to_curve(Hash(DST_H2C, Y, alpha))`, one SSWU map, `Z = 19` | Same shape: salt `Y`, one map. Deviation: hash to field is one Poseidon output, with no `expand_message` |
| Nonce | RFC 6979 (P-256 suites) or `Hash(prefix \|\| h_string) mod q` (section 5.4.2.2) | `Hash(DST_NONCE, x, H)`, rejected outside `[1, n)` | The section 5.4.2.2 shape, with the private scalar `x` used directly, as RFC 6979 uses it. Adds a DST, and rejects instead of reducing |
| Challenge | Truncated to `cLen = 16` octets | The full felt, about 251 bits, compared as a felt | Deviation. No cost in Cairo: the `ec_op` builtin's cost doesn't depend on the scalar's size. Stronger soundness |
| `s` | `s < q` checked in `decode_proof` | `s < n` checked | Conforms (new in this suite) |
| Points | Compressed, `ptLen = 33` octets | Affine `(x, y)`, two felts | Deviation, for Cairo: no square root in the verifier |
| Proof | `Gamma \|\| c \|\| s` | `(Gamma, c, s, hint)` | Adds the hint: advice that can't change `H` (section 6.3), canonical |
| `validate_key` | Optional | Always on (cofactor 1: on the curve, and `O` can't be encoded) | Conforms (`TRUE`) |
| `U` or `V` = `O` | No explicit check | Rejected | Stricter. Never true of an honest proof |
| Output | `beta`, `hLen` = 32 octets | `beta`, one felt (about 251 bits) | Deviation in size only |
| Proof to hash | Public, "only on proofs from prove or verify" | Not exposed; verify returns `beta` | Stricter |

---

## 18. Test vectors and the reference implementation

**The normative vectors** are `vectors/ecvrf-v1.json` (named after the suite version), written by a reference implementation in Python (standard library only) in `tools/reference/`. They replace `vectors/ecvrf.json`, the vectors of the unversioned construction, which stark-vrf 0.1.0 removes; it remains in this repository's history.
- **The reference is written from this document alone.**
- **Its Poseidon derives the round keys by the SHA-256 rule of section 3** and uses the unoptimized round structure.
- **Every implementation must reproduce every value.**

**Contents:**

1. **Metadata:** the suite string, the four DSTs, and the parameters of section 2.
2. **`map_to_curve` vectors:**
   - `u = 0` (the exceptional case), `1`, `p - 1`;
   - values of `u` in both branches, with both `sgn0` values;
   - for each: the point, the branch, the canonical hint, and its negation (which must be rejected).
3. **Proof vectors:** `(x, alpha)`, with every intermediate value: `Y`, `u`, `H`, `gx1_square`, `hint`, `Gamma`, `k`, `U`, `V`, `c`, `s` and `beta`. They cover:
   - both branches, and `alpha` of every length from 0 to 8, 16, 31 and 64;
   - `alpha = [0]`, `[p - 1]`, `[1]` against `[1, 0]`, and `alpha` equal to a DST value;
   - `x = 1`, `2`, `n - 1`, and keys with many leading zero bits.
4. **Rejection vectors:** an input and its expected error, for every error of section 14.1, including inputs that fail several checks, which pin the order. Among them:
   - an off-curve `Y`, `(0, 0)` and `(Y.x, Y.y + 1)`;
   - an off-curve Gamma;
   - `s = n`, `s = n + 1`, `s = p - 1`;
   - the negated hint, `hint + 1`, `hint = 0`;
   - `c + 1`, `-Gamma`, another point as Gamma;
   - a changed, extended or truncated `alpha`;
   - a constructed `U = O` and `V = O`.

   `s + n` and `c + n` are not among them: a proof's `s` and `c` are almost always at or above `p - n`, where these sums are not felts. Item 5 covers the arithmetic of `c + n`.
5. **Function-level vectors** for cases that `prove` produces only with negligible probability (a nonce hash or a challenge at or above `n`, about 2^-125 each, sections 8 and 9) or that a whole proof can't isolate:
   - the nonce range check at `k_int = 0`, `n - 1`, `n` and `p - 1`;
   - `s` computed with `c >= n`;
   - that `s * G - c * Y` equals `s * G - (c + n) * Y`;
   - `s * G - c * Y` and `s * H - c * Gamma` (steps 5 and 6) at `c = 0`, `c = n` and `s = 0`, where one product is `O` and the sum is not;
   - the challenge comparison of step 7, as felts: `(0, n)` and `(1, n + 1)` are unequal, and `(n, n)` is equal.
6. **A differential digest:** `N` proofs from a fixed, SHA-256-derived sequence of `(x, alpha)`, hashed into one value, so implementations can compare thousands of proofs through one felt:

   ```
   seed    = "ECVRF-STARK-POSEIDON-SSWU-V1 differential digest"   (48 ASCII bytes)
   R(i, j) = SHA-256(seed || be32(i) || be32(j)), as a big-endian integer
             (be32(v): v as 4 bytes, big-endian)

   digest(N):
     d = 0
     for i = 0, 1, ..., N - 1:
       x     = 1 + (R(i, 0) mod (n - 1))
       L     = R(i, 1) mod 17
       alpha = [R(i, 2) mod p, R(i, 3) mod p, ..., R(i, L + 1) mod p]
       if ECVRF_prove(x, alpha) fails with NonceOutOfRange: skip this entry
       ((Gamma, c, s, hint), beta) = ECVRF_prove(x, alpha);  Y = x * G
       d = Hash(d, Y.x, Y.y, Gamma.x, Gamma.y, c, s, hint, beta)
     return d
   ```

   - **Prefixes:** each value of `d` is the digest of the entries so far, so a run of 10,000 entries also gives the digest of the first 64.
   - **Not part of the suite:** this hash is a test construct, outside rule 1 of section 4; its inputs don't begin with a DST.
   - **The vectors** give the digest of 64 entries, with the first entries' `x`, `alpha` and `d`, and, as `digest_large`, the digest of 10,000 entries (which `tools/reference/check.py` recomputes only with `--full`).

**Example:** `x = 190`, `alpha = [42]`: the proof vector named "the specification's example: x = 190, alpha = [42]" in `vectors/ecvrf-v1.json`. The prototype (see "Sources") computed these values first. The reference implementation and the Rust prover reproduce all of them; the Cairo verifier, which has no `x`, reproduces those it computes (`u`, `H` and its branch, `U`, `V` and the challenge) and returns this `beta`.

| Value | Hex |
| --- | --- |
| `Y.x` | `0x5733e5c2c8030bc06888747525b1a1f0242ca770c9387b58a4529df0ca55499` |
| `Y.y` | `0x6b7ce8fb100a0098b060cd12d79449da00f1540e9176034ecb362f3605905ed` |
| `u` | `0x38c4fc413d813a27588596d4f8a9211b7a38923d9bd87f654da0fd35c71a411` |
| `H.x` | `0xb30943793293ba59dd8f37e2984a1827c3f35c12f4a0baeb52b3841df534c3` |
| `H.y` | `0x62c70e97ca3fc3fb8960c6cb33f3a0c8d9d9cca3add6e7da8071237f992cf5` |
| `gx1_square` | false |
| `hint` | `0x588c8a5780970dc18076002669372cbfbe882d07c87cba4e9ec493cdb3e755d` |
| `Gamma.x` | `0x3b811fc848e66e3161e0e845c7d88f7c8d86d6440d08c31d90c799221458dfa` |
| `Gamma.y` | `0x328cf878dd06adad55f0fe2e4e7affe8942206b49d474e3ebf4173dc5929ed4` |
| `k` | `0x7d1e8ea84101206b273180e65c9d228575200bd8521d9b6d6736607f21d0b56` |
| `U.x` | `0x454a61ad9de5d6b30f88aa5567b88bce154dc9f53c2cabd72e8b63c82eef456` |
| `U.y` | `0x19f78e539200dabc8620e9cb6f522e5cb1c44ccddcf7e8df43b3f0d3789477f` |
| `V.x` | `0xb0bf0ecc33d80340c79b7abe81dfa25e4178099dfd4ac871bf2fdc5c0e2e46` |
| `V.y` | `0x75e1595830914fbcf0a8381b89f2b97fc97388f4de69a1af84ca19953d049ef` |
| `c` | `0x480e9b7a7a56de1d6281d5f1cbfa52c85ad69a8a561be9af200b2fe612225f0` |
| `s` | `0x77f5f38f0d79888a438e4a5bc066951db13b80474d5d5c3be126d606792f0d1` |
| `beta` | `0x42ee9d8816dea04135cf504ea15e91c4112729171b62278c185a63d3d861f64` |

---

## 19. Gas

**Informative:** measured on the Cairo verifier of stark-vrf 0.1.0, except the alternatives at the end, which were measured on a prototype verifier. The cost of each call, and of each rejection, comes from estimates that `.gas-snapshot` records. The component costs ("Where gas changes", and the two forms of each check) were measured on variants of the verifier, such as `verify` without its `s < n` check, which the repository doesn't keep.

**How it was measured:**
- **Instrument:** cairo-test's gas estimates, with Scarb 2.22.0.
- **Method:** each figure of this suite's verifier is a test's estimate minus the shared setup's (`gas_setup`), in the repository's gas tests (`src/test_suite/test_gas.cairo`, whose estimates `.gas-snapshot` records). The "Before" column was measured the same way, with a copy of the unversioned construction's verifier (below), and the component costs on variants of the verifier (above): neither is in the snapshot. Each test makes one call, on a new `ECVRFImpl::new(pk)` for `verify`, and checks its result.
- **The "Before" column:** the unversioned construction's verifier as this repository optimized it (not upstream's), compiled into the same tests, on three of its own vectors with the same `alpha` lengths and the same branches of the map (`gx1_square` true, false, false). This suite's verifier measured the same on every vector tried of a given `alpha` length, in either branch and with either `sgn0(u)`. (Its own snapshot reads 800 less for `verify` and 600 less for `hash_to_curve`: its tests built their inputs differently, so only figures from the same tests are compared here.)
  To redo it: copy `src/ecvrf.cairo` as it was before this suite into a module of the crate, with its own `Error`; add proof vectors 1, 3 and 4 of `vectors/ecvrf.json` from the same state to `inputs()` in `src/test_suite/test_gas.cairo`; add tests shaped like `gas_verify_alpha_*` and `gas_hash_to_curve_alpha_3` that call the copy; and subtract `gas_setup`'s estimate from theirs. The copy is not kept in the repository.
- **What these are not:** L2 gas through a contract call, which wasn't measured. Earlier measurements found the two move together, the L2 figure adding the call's fixed cost.

| Call | Before | This suite | Change |
| --- | ---: | ---: | ---: |
| `verify`, `alpha` of 1 felt | 63,743 | 60,301 | −3,442 (−5.4%) |
| `verify`, `alpha` of 3 felts | 71,624 | 64,762 | −6,862 (−9.6%) |
| `verify`, `alpha` of 6 felts | 83,175 | 72,593 | −10,582 (−12.7%) |
| `hash_to_curve`, `alpha` of 3 felts | 31,374 | 26,084 | −5,290 (−16.9%) |

**Where gas changes:**

| Change | Gas |
| --- | ---: |
| In `verify`, together: the challenge (11 felts instead of 12, so 6 permutations instead of 7); the output (3 felts instead of 4, so 2 permutations instead of 3); the hint's sign rule (a check in place of the conditional negation); the new error type and check order; the generator held as a `NonZeroEcPoint`, so it is no longer converted on every call | −2,482 |
| In `verify`, the new `s < n` check (step 3), measured as `verify` without it | +1,610 |
| Encode to curve: `3 + L` felts as before (one DST in place of the tag `1`), so the same permutation count | 0 |
| Encode to curve, in `verify` and `hash_to_curve`: the felts absorbed two per permutation (`hades_permutation`, with `poseidon_hash_span`'s framing), in place of one `HashState::update` per felt, which branches on the state's parity; measured as each call before and after | −2,570 (`alpha` of 1 felt), −5,990 (3), −9,710 (6) |
| In `hash_to_curve`, the key check (step 1), as `y^2 = x^3 + x + B` in felt arithmetic | +700 |

**Two forms of the `s < n` check:**
- **As a `u256` comparison,** it costs 2,580.
- **The 1,610 form** uses that `s >= n` exactly when `(s - n) mod p` fits in a `u128` and is below `p - n`, since `p - n < 2^127`.

**Two forms of `hash_to_curve`'s key check:** the curve equation in felt arithmetic costs 700; the builtin's point check (`EcPointImpl::new_nz`) would cost 2,700. `verify` uses the builtin's check, since it needs the point anyway.

**Each rejection's cost** (`alpha` of 3 felts; a test's estimate minus the setup's, as above, where each test matches the exact error), in the order of section 12:

| `verify` returns | Gas |
| --- | ---: |
| `InvalidPublicKey` (step 1) | 6,040 |
| `InvalidPoint` (step 2) | 7,120 |
| `InvalidScalar` (step 3) | 8,340 |
| `InvalidHint` (step 4, the negated hint) | 32,494 |
| `ProofVerificationError`, `U = O` (step 5) | 44,544 |
| `ProofVerificationError`, `V = O` (step 6) | 55,804 |
| `ProofVerificationError`, `c != c'` (step 7) | 63,680 |
| `Ok(beta)`, for comparison (two more permutations, for beta) | 64,762 |

The map alone (`map_to_curve_checked`), at its exceptional input `u = 0`, costs 13,680.

**Alternatives measured on the prototype** (not remeasured):

| Alternative | Cost against this suite |
| --- | --- |
| Even-hint rule instead of the sign rule | +3,190: a third felt-to-`u256` conversion |
| `(SUITE, tag)` as two leading felts, with the sponge state after them precomputed as constants | −991 for odd `alpha` lengths, −450 for even ones, against the one-felt-at-a-time absorption; but 9 precomputed constants to check |

**Not affected:** the number of `ec_op` builtins (4 per `verify`) is unchanged, and the Poseidon builtin count falls by 2 per `verify`.

---

## 20. Changes from the unversioned construction

| Area | Unversioned | This suite |
| --- | --- | --- |
| Encode to curve | `u = Hash(Y.x, Y.y, 1, alpha...)` | `u = Hash(DST_H2C, Y.x, Y.y, alpha...)` |
| Nonce | `Hash(SWU(x).x, SWU(x).y, alpha...)` | `Hash(DST_NONCE, x, H.x, H.y)` |
| Challenge | `Hash(2, Y, H, Gamma, U, V, 0)` | `Hash(DST_CHALLENGE, Y, H, Gamma, U, V)` |
| Output | `Hash(3, Gamma, 0)` | `Hash(DST_BETA, Gamma)` |
| Hint | Cairo: either sign accepted. Rust: not in the proof; `verify` computed `H` itself | Canonical sign only, in both |
| `s` | Cairo: any felt that worked (`s + n` accepted when below `p`). Rust: a scalar, always below `n` | `s < n`, checked by both |
| Bad hint | Cairo: `verify` panicked | `Err(InvalidHint)`, in both |
| Errors | Cairo: 2 variants. Rust: 6 | 5 verifier errors in both (section 14.1); Rust adds 3 prover and key errors (section 14.2) |
| Public proof to hash | Yes (Cairo and Rust) | No |

`SWU(x)` is the map of section 6.2 (`map_to_curve`) applied to `x` as a felt.

**Every value changes:** `u`, `H`, the hint, Gamma, `k`, `c`, `s` and `beta`. A proof of one version verifies under the other only by chance, with negligible probability, and the outputs are unrelated.

---

## 21. Open points for review

These choices are part of the suite as defined above. Changing any of them would require a new suite version (section 4, rule 3).

1. **The nonce is derived from `x` directly**, as RFC 6979 derives it (feeding `x` into its HMAC-DRBG's initialization), not from a prefix hashed from a seed (RFC 8032's). Is that acceptable for a Poseidon sponge with `x` absorbed in the first block?
2. **The challenge is the full felt,** compared as a felt and used as an integer (in effect `c mod n`), instead of being truncated to 128 bits.
3. **The trailing `0x00` separators are dropped** (section 16.1).
4. **The canonical-hint rule** is "`sgn0(y) == sgn0(u)` without a sign flip", rather than "the hint is even". Both are unique; this one is cheaper.
5. **`k` is rejected outside `[1, n)`** rather than reduced mod `n`: prove is undefined with probability about `2^-124.8`.
6. **Hash to field is a single Poseidon output,** with no `expand_message`.
