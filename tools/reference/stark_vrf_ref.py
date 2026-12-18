"""Reference implementation of the suite ECVRF-STARK-POSEIDON-SSWU-V1.

Written from docs/SPEC.md (section numbers below are that document's) and RFC 9380 and
RFC 9381 only. It favours clarity over speed and is not constant time: it is a test oracle
that writes and checks the test vectors, never a prover for real keys.

Python standard library only. Run it as `python3 -I tools/reference/stark_vrf_ref.py digest N`
to print the differential digest of section 18 for N proofs.
"""

from __future__ import annotations

import hashlib
import sys
from typing import NamedTuple, Optional, Sequence, Tuple

# --- Section 2: curve and parameters ------------------------------------------------------

P = 2**251 + 17 * 2**192 + 1
A = 1
B = 0x6F21413EFBE40DE150E596D72F7A8C5609AD26C15C915C1F4CDFCB99CEE9E89
GX = 874739451078007766457464989774322083649278607533249481151382481072868806602
GY = 152666792071518830868575557812948353041420400780739481342941381225525861407
N = 0x800000000000010FFFFFFFFFFFFFFFFB781126DCAE7B2321E66A241ADC64D2F
Z = 19

# An affine point is a pair of felts (x, y); the point at infinity O is None.
Point = Optional[Tuple[int, int]]
G: Tuple[int, int] = (GX, GY)


def is_felt(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < P


def _felt(v: int) -> int:
    """Precondition on every felt input: a canonical integer in [0, p) (section 5).

    A value outside [0, p) is not a felt at all (Cairo and Rust can't represent it), so this
    is a programming error of the caller, not a verification result.
    """
    if not is_felt(v):
        raise ValueError(f"not a felt: {v!r}")
    return v


# --- Section 1: notation ------------------------------------------------------------------


def sgn0(v: int) -> int:
    """RFC 9380, section 4.1, for m = 1: the parity of the canonical integer."""
    return v % 2


def short_string(s: bytes) -> int:
    """The big-endian integer of the ASCII bytes of s (at most 31 bytes)."""
    if len(s) > 31:
        raise ValueError("a short string has at most 31 bytes")
    return int.from_bytes(s, "big")


# --- Section 3: Poseidon ------------------------------------------------------------------

FULL_ROUNDS_FRONT = 4  # rounds r < 4 are full
FULL_ROUNDS_BACK_START = 87  # rounds r >= 87 are full
ROUNDS = 91


def round_key(r: int, j: int) -> int:
    """K[r][j] = int(SHA-256("Hades" || decimal(3r + j))) mod p, big-endian (section 3.1)."""
    digest = hashlib.sha256(b"Hades" + str(3 * r + j).encode("ascii")).digest()
    return int.from_bytes(digest, "big") % P


ROUND_KEYS = [[round_key(r, j) for j in range(3)] for r in range(ROUNDS)]


def permute(state: Sequence[int]) -> Tuple[int, int, int]:
    """The Hades permutation pi on F_p^3, unoptimized: 91 rounds of key, S-box and mix."""
    s0, s1, s2 = state
    for r in range(ROUNDS):
        k0, k1, k2 = ROUND_KEYS[r]
        s0, s1, s2 = (s0 + k0) % P, (s1 + k1) % P, (s2 + k2) % P
        if r < FULL_ROUNDS_FRONT or r >= FULL_ROUNDS_BACK_START:
            s0, s1, s2 = pow(s0, 3, P), pow(s1, 3, P), pow(s2, 3, P)
        else:
            s2 = pow(s2, 3, P)
        s0, s1, s2 = (3 * s0 + s1 + s2) % P, (s0 - s1 + s2) % P, (s0 + s1 - 2 * s2) % P
    return s0, s1, s2


def poseidon_hash(m: Sequence[int]) -> int:
    """Hash(m_0, ..., m_{L-1}) of section 3.2: rate 2, capacity 1, padding m || 1 || 0*."""
    for v in m:
        _felt(v)
    s = (0, 0, 0)
    length = len(m)
    i = 0
    while i + 1 < length:
        s = permute(((s[0] + m[i]) % P, (s[1] + m[i + 1]) % P, s[2]))
        i += 2
    if length % 2 == 1:
        s = permute(((s[0] + m[length - 1]) % P, (s[1] + 1) % P, s[2]))
    else:
        s = permute(((s[0] + 1) % P, s[1], s[2]))
    return s[0]


# --- Section 4: suite string and domain-separation tags -----------------------------------

SUITE_STRING = b"ECVRF-STARK-POSEIDON-SSWU-V1"


def dst(t: int) -> int:
    """DST(t) = short_string(SUITE_STRING || byte(t))."""
    return short_string(SUITE_STRING + bytes([t]))


DST_H2C = dst(0x01)
DST_CHALLENGE = dst(0x02)
DST_BETA = dst(0x03)
DST_NONCE = dst(0x04)


# --- Field helpers ------------------------------------------------------------------------


def inv(a: int) -> int:
    """Inverse in F_p by Fermat's little theorem; a must be nonzero."""
    if a % P == 0:
        raise ZeroDivisionError("inverse of 0")
    return pow(a, P - 2, P)


def is_square(a: int) -> bool:
    """Euler's criterion; 0 counts as a square."""
    a %= P
    return a == 0 or pow(a, (P - 1) // 2, P) == 1


# p - 1 = 2^192 * (2^59 + 17) (section 2).
TS_S = 192
TS_Q = (P - 1) >> TS_S
assert TS_Q * 2**TS_S == P - 1 and TS_Q % 2 == 1


def sqrt(a: int) -> Optional[int]:
    """A square root of a in F_p by Tonelli-Shanks (either root), or None for a non-square.

    Variable time, which a reference may be. The non-residue is Z = 19 (section 2).
    """
    a %= P
    if a == 0:
        return 0
    if not is_square(a):
        return None
    m = TS_S
    c = pow(Z, TS_Q, P)  # a generator of the 2-Sylow subgroup, since Z is a non-square
    t = pow(a, TS_Q, P)
    r = pow(a, (TS_Q + 1) // 2, P)
    while t != 1:
        # The least i in (0, m) with t^(2^i) = 1.
        i, t2 = 0, t
        while t2 != 1:
            t2 = t2 * t2 % P
            i += 1
        b = pow(c, 1 << (m - i - 1), P)
        m, c = i, b * b % P
        t, r = t * c % P, r * b % P
    assert r * r % P == a
    return r


def sqrt_ratio(num: int, den: int) -> Tuple[bool, int]:
    """RFC 9380, appendix F.2.1.1's contract: (True, sqrt(num/den)) if num/den is a square,
    else (False, sqrt(Z * num/den)). Either root."""
    ratio = num * inv(den) % P
    if is_square(ratio):
        root = sqrt(ratio)
        assert root is not None
        return True, root
    root = sqrt(Z * ratio % P)
    assert root is not None
    return False, root


# --- Curve: affine (the plain definition) -------------------------------------------------


def is_on_curve(pt: Tuple[int, int]) -> bool:
    """A valid point (section 5): two felts with y^2 = x^3 + x + B. O has no encoding."""
    x, y = pt
    if not (is_felt(x) and is_felt(y)):
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


def neg(pt: Point) -> Point:
    if pt is None:
        return None
    return (pt[0], (-pt[1]) % P)


def affine_add(p1: Point, p2: Point) -> Point:
    """The chord-and-tangent law, with every special case spelled out."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None  # P + (-P), including y = 0 (which no point of this curve has)
        lam = (3 * x1 * x1 + A) * inv(2 * y1) % P
    else:
        lam = (y2 - y1) * inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def affine_mul(k: int, pt: Point) -> Point:
    """k * pt for any integer k >= 0, by double-and-add in affine coordinates (slow)."""
    if k < 0:
        raise ValueError("negative scalar")
    acc: Point = None
    for bit in bin(k)[2:] if k else "":
        acc = affine_add(acc, acc)
        if bit == "1":
            acc = affine_add(acc, pt)
    return acc


# --- Curve: Jacobian coordinates (the fast path; tested against the affine one) ------------
# (X, Y, Z) represents (X / Z^2, Y / Z^3); Z = 0 is O.

_JO = (1, 1, 0)


def _jac(pt: Point) -> Tuple[int, int, int]:
    return _JO if pt is None else (pt[0], pt[1], 1)


def _affine(j: Tuple[int, int, int]) -> Point:
    x, y, z = j
    if z % P == 0:
        return None
    zi = inv(z)
    zi2 = zi * zi % P
    return (x * zi2 % P, y * zi2 * zi % P)


def _jdouble(j: Tuple[int, int, int]) -> Tuple[int, int, int]:
    x, y, z = j
    if z == 0 or y == 0:
        return _JO
    yy = y * y % P
    s = 4 * x * yy % P
    zz = z * z % P
    m = (3 * x * x + A * zz * zz) % P
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * yy * yy) % P
    z3 = 2 * y * z % P
    return (x3, y3, z3)


def _jadd(j1: Tuple[int, int, int], j2: Tuple[int, int, int]) -> Tuple[int, int, int]:
    x1, y1, z1 = j1
    x2, y2, z2 = j2
    if z1 == 0:
        return j2
    if z2 == 0:
        return j1
    z1z1 = z1 * z1 % P
    z2z2 = z2 * z2 % P
    u1 = x1 * z2z2 % P
    u2 = x2 * z1z1 % P
    s1 = y1 * z2 * z2z2 % P
    s2 = y2 * z1 * z1z1 % P
    if u1 == u2:
        if s1 != s2:
            return _JO
        return _jdouble(j1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    hh = h * h % P
    hhh = h * hh % P
    v = u1 * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    y3 = (r * (v - x3) - s1 * hhh) % P
    z3 = h * z1 * z2 % P
    return (x3, y3, z3)


def add(p1: Point, p2: Point) -> Point:
    return _affine(_jadd(_jac(p1), _jac(p2)))


def mul(k: int, pt: Point) -> Point:
    """k * pt for any integer k >= 0 (not reduced mod n), by double-and-add."""
    if k < 0:
        raise ValueError("negative scalar")
    base = _jac(pt)
    acc = _JO
    for bit in bin(k)[2:] if k else "":
        acc = _jdouble(acc)
        if bit == "1":
            acc = _jadd(acc, base)
    return _affine(acc)


def mul_sub(s: int, p1: Point, c: int, p2: Point) -> Point:
    """s * p1 - c * p2, with s and c used as the integers they are (sections 9 and 12).

    This is how verify computes U = s*G - c*Y and V = s*H - c*Gamma.
    """
    return add(mul(s, p1), neg(mul(c, p2)))


# --- Section 6: hash to curve, and the hint -----------------------------------------------


def hash_to_field(y_pt: Tuple[int, int], alpha: Sequence[int]) -> int:
    """u = Hash(DST_H2C, Y.x, Y.y, alpha_0, ..., alpha_{L-1}) (section 6.1)."""
    return poseidon_hash([DST_H2C, y_pt[0], y_pt[1], *alpha])


class MapParts(NamedTuple):
    tv1: int
    tv3: int
    tv4: int
    num: int  # N of section 6.2: g(x1) = N / D
    den: int  # D


def map_parts(u: int) -> MapParts:
    """map_parts(u) of section 6.2, for A = 1 and Z = 19."""
    _felt(u)
    tv1 = Z * u * u % P
    tv2 = (tv1 * tv1 + tv1) % P
    tv3 = B * (tv2 + 1) % P
    tv4 = Z if tv2 == 0 else (-tv2) % P
    den = pow(tv4, 3, P)
    num = ((tv3 * tv3 + tv4 * tv4) * tv3 + B * den) % P
    return MapParts(tv1, tv3, tv4, num, den)


class MapResult(NamedTuple):
    point: Tuple[int, int]
    gx1_square: bool
    hint: int


def map_to_curve_with_hint(u: int) -> MapResult:
    """The prover's map of section 6.2: the point and its canonical hint (section 6.3)."""
    tv1, tv3, tv4, num, den = map_parts(u)
    gx1_square, y1 = sqrt_ratio(num, den)
    y = y1 if gx1_square else tv1 * u % P * y1 % P
    xnum = tv3 if gx1_square else tv1 * tv3 % P
    hint = y1 if sgn0(y) == sgn0(u) else (-y1) % P
    y = y if sgn0(y) == sgn0(u) else (-y) % P
    return MapResult((xnum * inv(tv4) % P, y), gx1_square, hint)


def map_to_curve_checked(u: int, h: int) -> Optional[Tuple[int, int]]:
    """The verifier's map of section 6.2: the point, or None for a hint that fails."""
    _felt(h)
    tv1, tv3, tv4, num, den = map_parts(u)
    if h * h % P * den % P == num:
        xnum, y = tv3, h
    elif h * h % P * den % P == Z * num % P:
        xnum, y = tv1 * tv3 % P, tv1 * u % P * h % P
    else:
        return None
    if sgn0(y) != sgn0(u):  # the canonical-hint rule
        return None
    return (xnum * inv(tv4) % P, y)


def map_to_curve_rfc9380(u: int) -> Tuple[Tuple[int, int], bool]:
    """RFC 9380, section 6.6.2's simplified SWU in its plain (non straight-line) form.

    An independent cross-check of map_parts and map_to_curve_with_hint; returns the point
    and whether gx1 is a square.
    """
    _felt(u)
    tv1 = (Z * Z * pow(u, 4, P) + Z * u * u) % P
    if tv1 == 0:
        x1 = B * inv(Z * A) % P
    else:
        x1 = (-B) * inv(A) % P * (1 + inv(tv1)) % P
    gx1 = (pow(x1, 3, P) + A * x1 + B) % P
    if is_square(gx1):
        x, y, square = x1, sqrt(gx1), True
    else:
        x = Z * u * u % P * x1 % P
        y, square = sqrt((pow(x, 3, P) + A * x + B) % P), False
    assert y is not None
    if sgn0(u) != sgn0(y):
        y = (-y) % P
    return (x, y), square


# --- Sections 8 to 10: nonce, challenge, proof to hash ------------------------------------


class ProveError(Exception):
    """A prover error of section 14.2 (NonceOutOfRange, SelfCheckFailed, InvalidSecretKey)."""

    def __init__(self, name: str):
        super().__init__(name)
        self.name = name


def nonce_hash(x: int, h_pt: Tuple[int, int]) -> int:
    """k_int = Hash(DST_NONCE, x, H.x, H.y) (section 8)."""
    return poseidon_hash([DST_NONCE, x, h_pt[0], h_pt[1]])


def nonce_from_hash(k_int: int) -> int:
    """The range check of section 8: k = k_int if 0 < k_int < n, else NonceOutOfRange."""
    _felt(k_int)
    if k_int == 0 or k_int >= N:
        raise ProveError("NonceOutOfRange")
    return k_int


def challenge(y_pt, h_pt, gamma, u_pt, v_pt) -> int:
    """c = Hash(DST_CHALLENGE, Y, H, Gamma, U, V), each point as x then y (section 9)."""
    return poseidon_hash([DST_CHALLENGE, *y_pt, *h_pt, *gamma, *u_pt, *v_pt])


def challenge_matches(c: int, c_prime: int) -> bool:
    """Step 7's comparison of the proof's c with the recomputed c', as felts (section 9).

    Not mod n: c + n, when it is a felt, never matches c.
    """
    return _felt(c) == _felt(c_prime)


def scalar_s(k: int, c: int, x: int) -> int:
    """s = (k + c * x) mod n, with c the integer in [0, p) (section 11, step 7)."""
    return (k + c * x) % N


def proof_to_hash(gamma: Tuple[int, int]) -> int:
    """beta = Hash(DST_BETA, Gamma.x, Gamma.y) (section 10)."""
    return poseidon_hash([DST_BETA, gamma[0], gamma[1]])


# --- Sections 7, 11 and 12: keys, prove, verify -------------------------------------------


class Proof(NamedTuple):
    """Section 5's proof, in its serialization order: Gamma, c, s, sqrt_ratio_hint."""

    gamma: Tuple[int, int]
    c: int
    s: int
    hint: int


ERRORS = (
    "InvalidPublicKey",
    "InvalidPoint",
    "InvalidScalar",
    "InvalidHint",
    "ProofVerificationError",
)


def public_key(x: int) -> Tuple[int, int]:
    """Y = x * G, for a secret key x in [1, n) (section 7)."""
    if not (is_felt(x) and 1 <= x < N):  # is_felt also refuses a bool
        raise ProveError("InvalidSecretKey")
    y_pt = mul(x, G)
    assert y_pt is not None
    return y_pt


def verify(y_pt: Tuple[int, int], alpha: Sequence[int], proof: Proof) -> Tuple[str, Optional[int]]:
    """ECVRF_verify of section 12, with its exact check order.

    Returns ("Ok", beta), or (error, None) for the first check that fails, with error one of
    section 14.1's names. Inputs must be felts (see _felt); it raises on nothing else.
    """
    for v in (*y_pt, *alpha, *proof.gamma, proof.c, proof.s, proof.hint):
        _felt(v)
    gamma, c, s, h = proof
    # 1. The public key.
    if not is_on_curve(y_pt):
        return "InvalidPublicKey", None
    # 2. Gamma.
    if not is_on_curve(gamma):
        return "InvalidPoint", None
    # 3. s < n, as an integer.
    if s >= N:
        return "InvalidScalar", None
    # 4. H from u and the hint.
    u = hash_to_field(y_pt, alpha)
    h_pt = map_to_curve_checked(u, h)
    if h_pt is None:
        return "InvalidHint", None
    # 5. U = s*G - c*Y.
    u_pt = mul_sub(s, G, c, y_pt)
    if u_pt is None:
        return "ProofVerificationError", None
    # 6. V = s*H - c*Gamma.
    v_pt = mul_sub(s, h_pt, c, gamma)
    if v_pt is None:
        return "ProofVerificationError", None
    # 7. The challenge, compared as felts.
    if not challenge_matches(c, challenge(y_pt, h_pt, gamma, u_pt, v_pt)):
        return "ProofVerificationError", None
    # 8. The output.
    return "Ok", proof_to_hash(gamma)


def prove_trace(x: int, alpha: Sequence[int]) -> dict:
    """ECVRF_prove of section 11, returning every intermediate value by the spec's names."""
    for v in alpha:
        _felt(v)
    y_pt = public_key(x)
    u = hash_to_field(y_pt, alpha)  # 1
    h_pt, gx1_square, hint = map_to_curve_with_hint(u)  # 2
    gamma = mul(x, h_pt)  # 3
    k_int = nonce_hash(x, h_pt)  # 4
    k = nonce_from_hash(k_int)
    u_pt = mul(k, G)  # 5
    v_pt = mul(k, h_pt)
    assert gamma is not None and u_pt is not None and v_pt is not None
    c = challenge(y_pt, h_pt, gamma, u_pt, v_pt)  # 6
    s = scalar_s(k, c, x)  # 7
    beta = proof_to_hash(gamma)  # 8
    proof = Proof(gamma, c, s, hint)  # 9
    if verify(y_pt, alpha, proof) != ("Ok", beta):  # 10
        raise ProveError("SelfCheckFailed")
    return {
        "Y": y_pt,
        "u": u,
        "H": h_pt,
        "gx1_square": gx1_square,
        "hint": hint,
        "Gamma": gamma,
        "k": k,
        "U": u_pt,
        "V": v_pt,
        "c": c,
        "s": s,
        "beta": beta,
        "proof": proof,
    }


def prove(x: int, alpha: Sequence[int]) -> Tuple[Proof, int]:
    """ECVRF_prove of section 11: the proof and beta."""
    t = prove_trace(x, alpha)
    return t["proof"], t["beta"]


# --- Section 18, item 6: the differential digest ------------------------------------------
# The definition is in docs/SPEC.md, section 18, and in the vectors' metadata.

DIGEST_SEED = b"ECVRF-STARK-POSEIDON-SSWU-V1 differential digest"
DIGEST_MAX_ALPHA = 16
DIGEST_MAX_COUNT = 2**32  # be32(i) encodes the indices 0 to 2^32 - 1


def digest_word(i: int, j: int) -> int:
    """R(i, j) = SHA-256(DIGEST_SEED || be32(i) || be32(j)), as a big-endian integer."""
    data = DIGEST_SEED + i.to_bytes(4, "big") + j.to_bytes(4, "big")
    return int.from_bytes(hashlib.sha256(data).digest(), "big")


def digest_input(i: int) -> Tuple[int, list]:
    """The i-th (x, alpha) of the digest's sequence."""
    x = 1 + digest_word(i, 0) % (N - 1)
    length = digest_word(i, 1) % (DIGEST_MAX_ALPHA + 1)
    alpha = [digest_word(i, 2 + m) % P for m in range(length)]
    return x, alpha


def digest_step(d: int, y_pt: Tuple[int, int], proof: Proof, beta: int) -> int:
    """d' = Hash(d, Y.x, Y.y, Gamma.x, Gamma.y, c, s, hint, beta)."""
    return poseidon_hash([d, *y_pt, *proof.gamma, proof.c, proof.s, proof.hint, beta])


def digest(count: int, progress=None) -> int:
    """The digest of the first `count` proofs of the sequence, starting from d = 0.

    An entry whose prove fails with NonceOutOfRange leaves d unchanged (it happens with
    probability about 2^-124.8 per entry).
    """
    if not 0 <= count <= DIGEST_MAX_COUNT:
        raise ValueError(f"the digest's count is at most 2^32, not {count}")
    d = 0
    for i in range(count):
        x, alpha = digest_input(i)
        try:
            proof, beta = prove(x, alpha)
        except ProveError as e:
            if e.name != "NonceOutOfRange":
                raise
            continue
        d = digest_step(d, public_key(x), proof, beta)
        if progress is not None:
            progress(i + 1, d)
    return d


def main(argv: Sequence[str]) -> int:
    count = None
    if len(argv) == 3 and argv[1] == "digest" and argv[2].isascii() and argv[2].isdigit():
        try:
            count = int(argv[2])
        except ValueError:  # more digits than int() converts
            pass
    if count is not None and count <= DIGEST_MAX_COUNT:
        print(hex(digest(count)))
        return 0
    print("usage: python3 -I tools/reference/stark_vrf_ref.py digest N  (N from 0 to 2^32)", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
