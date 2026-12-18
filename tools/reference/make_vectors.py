"""Write vectors/ecvrf-v1.json, the test vectors of ECVRF-STARK-POSEIDON-SSWU-V1.

The output is deterministic: a rerun writes the same bytes. `--check` writes nothing and
fails if the file differs from what this script would write.

--full first recomputes the digest of 10,000 proofs, which the file records (about 2 minutes).

Run from anywhere: python3 -I tools/reference/make_vectors.py [--check] [--full]
"""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)  # -I leaves the script's directory off sys.path
sys.dont_write_bytecode = True  # no __pycache__ in the tree

import stark_vrf_ref as ref  # noqa: E402
from stark_vrf_ref import DST_BETA, DST_CHALLENGE, DST_H2C, DST_NONCE, N, P, Proof  # noqa: E402

OUTPUT = os.path.join(HERE, "..", "..", "vectors", "ecvrf-v1.json")

DIGEST_COUNT = 64
DIGEST_FIRST_STEPS = 3
# The digest of 10,000 proofs takes about 2 minutes, so it is recorded here and recomputed only
# with --full (python3 -I tools/reference/stark_vrf_ref.py digest 10000 prints it).
DIGEST_LARGE_COUNT = 10000
DIGEST_LARGE_VALUE = 0x1A49989F90CF484594346D04D1FE6819D98517F438D8E0E15CCEA71513BE2C9

# The vectors' arbitrary inputs (keys, alpha elements, u values) are SHA-256 of a label.
LABEL_PREFIX = b"ECVRF-STARK-POSEIDON-SSWU-V1 vectors/"


def label_int(label: str) -> int:
    return int.from_bytes(hashlib.sha256(LABEL_PREFIX + label.encode("ascii")).digest(), "big")


def label_key(label: str) -> int:
    return 1 + label_int(label) % (N - 1)


def label_felt(label: str) -> int:
    return label_int(label) % P


def label_alpha(label: str, length: int) -> list:
    return [label_felt(f"{label}/alpha/{m}") for m in range(length)]


def fx(v: int) -> str:
    """A felt as lowercase hex with a 0x prefix and no leading zeros (0 is 0x0)."""
    assert ref.is_felt(v)
    return hex(v)


def hx(v: int) -> str:
    """A parameter as hex, in the same form (p itself is not a felt)."""
    assert v >= 0
    return hex(v)


def fpt(pt) -> dict:
    return {"x": fx(pt[0]), "y": fx(pt[1])}


# --- Map vectors --------------------------------------------------------------------------


def map_vector(name: str, u: int) -> dict:
    h_pt, gx1_square, hint = ref.map_to_curve_with_hint(u)
    negated = (-hint) % P
    assert ref.map_to_curve_checked(u, hint) == h_pt
    assert ref.map_to_curve_checked(u, negated) is None
    return {
        "name": name,
        "u": fx(u),
        "H": fpt(h_pt),
        "gx1_square": gx1_square,
        "hint": fx(hint),
        "negated_hint": fx(negated),
    }


def map_vectors() -> list:
    out = [
        map_vector("u = 0, the exceptional case", 0),
        map_vector("u = 1", 1),
        map_vector("u = p - 1", P - 1),
        map_vector("u = 2", 2),
        map_vector("u = p - 2", P - 2),
    ]
    # Three values of u for each branch and each sgn0(u).
    found = {(b, s): 0 for b in (True, False) for s in (0, 1)}
    i = 0
    while min(found.values()) < 3:
        u = label_felt(f"map/{i}")
        i += 1
        key = (ref.map_to_curve_with_hint(u).gx1_square, ref.sgn0(u))
        if found[key] < 3:
            found[key] += 1
            name = f"gx1_square {str(key[0]).lower()}, sgn0(u) = {key[1]} ({found[key]})"
            out.append(map_vector(name, u))
    return out


# --- Proof vectors ------------------------------------------------------------------------


def proof_vector(name: str, x: int, alpha: list) -> dict:
    t = ref.prove_trace(x, alpha)
    return {
        "name": name,
        "x": fx(x),
        "alpha": [fx(a) for a in alpha],
        "Y": fpt(t["Y"]),
        "u": fx(t["u"]),
        "H": fpt(t["H"]),
        "gx1_square": t["gx1_square"],
        "hint": fx(t["hint"]),
        "Gamma": fpt(t["Gamma"]),
        "k": fx(t["k"]),
        "U": fpt(t["U"]),
        "V": fpt(t["V"]),
        "c": fx(t["c"]),
        "s": fx(t["s"]),
        "beta": fx(t["beta"]),
    }


ALPHA_LENGTHS = list(range(9)) + [16, 31, 64]

SPECIAL_KEYS = [
    ("x = 1", 1),
    ("x = 2", 2),
    ("x = 3", 3),
    ("x = 0xff, 244 leading zero bits", 0xFF),
    ("x = 2^32 - 1", 2**32 - 1),
    ("x = 2^64 + 1", 2**64 + 1),
    ("x = 2^127 - 1", 2**127 - 1),
    ("x = 2^128 + 2^64", 2**128 + 2**64),
    ("x = 2^251", 2**251),
    ("x = (n - 1) / 2", (N - 1) // 2),
    ("x = n - 2", N - 2),
    ("x = n - 1", N - 1),
]


def proof_vectors() -> list:
    out = []
    # The section 18 example.
    out.append(proof_vector("the specification's example: x = 190, alpha = [42]", 190, [42]))

    # alpha of every length from 0 to 8, 16, 31 and 64, two keys each.
    for length in ALPHA_LENGTHS:
        for j in range(2):
            label = f"length/{length}/{j}"
            name = f"alpha of {length} felt{'' if length == 1 else 's'} ({j + 1})"
            out.append(proof_vector(name, label_key(label), label_alpha(label, length)))

    # Particular alphas, one key.
    x = label_key("special-alpha")
    for name, alpha in [
        ("alpha = [0]", [0]),
        ("alpha = [1]", [1]),
        ("alpha = [1, 0], against [1]", [1, 0]),
        ("alpha = [0, 0]", [0, 0]),
        ("alpha = [p - 1]", [P - 1]),
        ("alpha = [p - 1, p - 1]", [P - 1, P - 1]),
        ("alpha = [n]", [N]),
        ("alpha = [2^251]", [2**251]),
        ("alpha = [DST_H2C]", [DST_H2C]),
        ("alpha = [DST_CHALLENGE]", [DST_CHALLENGE]),
        ("alpha = [DST_BETA]", [DST_BETA]),
        ("alpha = [DST_NONCE]", [DST_NONCE]),
        ("alpha = [DST_H2C, Y.x, Y.y], the hash-to-field prefix", None),
    ]:
        if alpha is None:
            y_pt = ref.public_key(x)
            alpha = [DST_H2C, y_pt[0], y_pt[1]]
        out.append(proof_vector(name, x, alpha))

    # Particular keys, with an empty alpha and with one felt.
    for name, key in SPECIAL_KEYS:
        out.append(proof_vector(f"{name}, alpha = []", key, []))
        out.append(proof_vector(f"{name}, alpha of 1 felt", key, label_alpha(f"key/{name}", 1)))

    # Two vectors for each branch and each sgn0(u), whatever the vectors above cover.
    x = label_key("branches")
    found = {(b, s): 0 for b in (True, False) for s in (0, 1)}
    i = 0
    while min(found.values()) < 2:
        alpha = [label_felt(f"branches/{i}")]
        i += 1
        u = ref.hash_to_field(ref.public_key(x), alpha)
        key = (ref.map_to_curve_with_hint(u).gx1_square, ref.sgn0(u))
        if found[key] < 2:
            found[key] += 1
            name = f"gx1_square {str(key[0]).lower()}, sgn0(u) = {key[1]} ({found[key]})"
            out.append(proof_vector(name, x, alpha))

    # Keys and alphas from SHA-256, alpha of 0 to 10 felts.
    for i in range(30):
        label = f"random/{i}"
        length = label_int(label + "/length") % 11
        out.append(proof_vector(f"random {i + 1}", label_key(label), label_alpha(label, length)))
    return out


# --- Rejection vectors --------------------------------------------------------------------


def as_inputs(v: dict) -> tuple:
    y_pt = (int(v["Y"]["x"], 16), int(v["Y"]["y"], 16))
    alpha = [int(a, 16) for a in v["alpha"]]
    gamma = (int(v["Gamma"]["x"], 16), int(v["Gamma"]["y"], 16))
    h_pt = (int(v["H"]["x"], 16), int(v["H"]["y"], 16))
    return int(v["x"], 16), y_pt, alpha, gamma, int(v["c"], 16), int(v["s"], 16), int(v["hint"], 16), h_pt


def rejection(name: str, y_pt, alpha, gamma, c, s, hint, error: str) -> dict:
    """A rejection vector; `error` is the intended error, which the reference must return."""
    result = ref.verify(y_pt, alpha, Proof(gamma, c, s, hint))
    if result[0] != error:
        raise AssertionError(f"{name}: intended {error}, the reference returns {result[0]}")
    return {
        "name": name,
        "Y": fpt(y_pt),
        "alpha": [fx(a) for a in alpha],
        "Gamma": fpt(gamma),
        "c": fx(c),
        "s": fx(s),
        "hint": fx(hint),
        "error": error,
    }


def canonical_hint(y_pt, alpha) -> int:
    return ref.map_to_curve_with_hint(ref.hash_to_field(y_pt, alpha)).hint


def rejection_bases(proofs: list) -> tuple:
    """The first proof vectors of each branch with at least 3 felts of alpha."""
    base_sq = next(v for v in proofs if v["gx1_square"] and len(v["alpha"]) >= 3)
    base_nsq = next(v for v in proofs if not v["gx1_square"] and len(v["alpha"]) >= 3)
    return base_sq, base_nsq


def rejection_vectors(proofs: list) -> list:
    by_name = {v["name"]: v for v in proofs}
    base_sq, base_nsq = rejection_bases(proofs)
    assert base_sq["gx1_square"] and not base_nsq["gx1_square"]
    other = by_name["random 1"]
    out = []

    for tag, base in (("gx1_square true", base_sq), ("gx1_square false", base_nsq)):
        x, y_pt, alpha, gamma, c, s, hint, h_pt = as_inputs(base)
        _, oy, _, ogamma, _, _, ohint, _ = as_inputs(other)

        def rej(name: str, err: str, **changes) -> None:
            """The base proof with some inputs changed, and the intended error."""
            inputs = {"Y": y_pt, "alpha": alpha, "Gamma": gamma, "c": c, "s": s, "hint": hint}
            inputs.update(changes)
            out.append(
                rejection(
                    f"{name} ({tag}, from \"{base['name']}\")",
                    inputs["Y"],
                    inputs["alpha"],
                    inputs["Gamma"],
                    inputs["c"],
                    inputs["s"],
                    inputs["hint"],
                    err,
                )
            )

        # Step 1: the public key.
        rej("Y = (0, 0)", "InvalidPublicKey", Y=(0, 0))
        rej("Y = (Y.x, Y.y + 1)", "InvalidPublicKey", Y=(y_pt[0], (y_pt[1] + 1) % P))
        if base is base_sq:
            rej("Y = (Y.x + 1, Y.y)", "InvalidPublicKey", Y=((y_pt[0] + 1) % P, y_pt[1]))
            rej("Y = (p - 1, p - 1)", "InvalidPublicKey", Y=(P - 1, P - 1))
        # Step 2: Gamma.
        rej("Gamma = (0, 0)", "InvalidPoint", Gamma=(0, 0))
        rej("Gamma = (Gamma.x, Gamma.y + 1)", "InvalidPoint", Gamma=(gamma[0], (gamma[1] + 1) % P))
        if base is base_sq:
            rej("Gamma = (Gamma.y, Gamma.x)", "InvalidPoint", Gamma=(gamma[1], gamma[0]))
        # Step 3: s < n.
        rej("s = n", "InvalidScalar", s=N)
        rej("s = p - 1", "InvalidScalar", s=P - 1)
        if base is base_sq:
            rej("s = n + 1", "InvalidScalar", s=N + 1)
            rej("s = n + 2^126, below p", "InvalidScalar", s=N + 2**126)
        # Step 4: the hint.
        rej("the negated hint", "InvalidHint", hint=(-hint) % P)
        rej("hint + 1", "InvalidHint", hint=(hint + 1) % P)
        rej("hint = 0", "InvalidHint", hint=0)
        rej("another proof's hint", "InvalidHint", hint=ohint)
        if base is base_nsq:
            rej("hint = H.y, which is the hint only when gx1_square", "InvalidHint", hint=h_pt[1])
        rej("alpha with alpha_0 + 1", "InvalidHint", alpha=[(alpha[0] + 1) % P] + alpha[1:])
        rej("alpha extended with 0", "InvalidHint", alpha=alpha + [0])
        rej("alpha truncated by one felt", "InvalidHint", alpha=alpha[:-1])
        rej("another public key", "InvalidHint", Y=oy)
        rej("Y negated, a valid point", "InvalidHint", Y=ref.neg(y_pt))
        # Steps 5 to 7.
        rej("c + 1", "ProofVerificationError", c=(c + 1) % P)
        rej("(c + n) mod p: c + n is not a felt, and wraps", "ProofVerificationError", c=(c + N) % P)
        rej("c = 0", "ProofVerificationError", c=0)
        # c >= n is a valid challenge (section 9): these fail only at step 7, U and V not O.
        for name, cv in (("c = n", N), ("c = n + 1", N + 1), ("c = p - 1", P - 1)):
            assert ref.mul_sub(s, ref.G, cv, y_pt) is not None and ref.mul_sub(s, h_pt, cv, gamma) is not None
            rej(f"{name}, a valid challenge felt that fails only at step 7", "ProofVerificationError", c=cv)
        rej("s = 0", "ProofVerificationError", s=0)
        rej("s + 1", "ProofVerificationError", s=(s + 1) % N)
        rej("(s + n) mod p: s + n is not a felt, and wraps to below n", "ProofVerificationError", s=(s + N) % P)
        rej("s = n - 1", "ProofVerificationError", s=N - 1)
        rej("Gamma negated", "ProofVerificationError", Gamma=ref.neg(gamma))
        rej("Gamma = G", "ProofVerificationError", Gamma=ref.G)
        rej("another proof's Gamma", "ProofVerificationError", Gamma=ogamma)
        alpha2 = [(alpha[0] + 1) % P] + alpha[1:]
        rej(
            "alpha with alpha_0 + 1, and its canonical hint",
            "ProofVerificationError",
            alpha=alpha2,
            hint=canonical_hint(y_pt, alpha2),
        )
        rej(
            "another public key, and its canonical hint",
            "ProofVerificationError",
            Y=oy,
            hint=canonical_hint(oy, alpha),
        )
        # Constructed U = O and V = O. With s = c * x mod n, U = s*G - c*Y = O.
        t = label_key(f"rejection/t/{tag}")
        assert t != x
        gamma_t = ref.mul(t, h_pt)
        rej("U = O and V = O: s = c * x mod n", "ProofVerificationError", s=c * x % N)
        rej(
            "U = O, V != O: s = c * x mod n, Gamma = t * H with t != x",
            "ProofVerificationError",
            s=c * x % N,
            Gamma=gamma_t,
        )
        rej(
            "V = O, U != O: Gamma = t * H with t != x, s = c * t mod n",
            "ProofVerificationError",
            s=c * t % N,
            Gamma=gamma_t,
        )
        rej("U = O and V = O: c = 0, s = 0", "ProofVerificationError", c=0, s=0)

    # The check order: every combination of two or more faults, each caught by a different
    # step, gives the error of the earliest step.
    x, y_pt, alpha, gamma, c, s, hint, _ = as_inputs(base_nsq)
    faults = [
        ("Y off the curve", "InvalidPublicKey", {"Y": (y_pt[0], (y_pt[1] + 1) % P)}),
        ("Gamma off the curve", "InvalidPoint", {"Gamma": (gamma[0], (gamma[1] + 1) % P)}),
        ("s = n", "InvalidScalar", {"s": N}),
        ("the negated hint", "InvalidHint", {"hint": (-hint) % P}),
        ("c + 1", "ProofVerificationError", {"c": (c + 1) % P}),
    ]
    for size in range(2, len(faults) + 1):
        for combo in itertools.combinations(faults, size):
            inputs = {"Y": y_pt, "alpha": alpha, "Gamma": gamma, "c": c, "s": s, "hint": hint}
            for _, _, change in combo:
                inputs.update(change)
            out.append(
                rejection(
                    "order: " + ", ".join(f[0] for f in combo) + f" (from \"{base_nsq['name']}\")",
                    inputs["Y"],
                    inputs["alpha"],
                    inputs["Gamma"],
                    inputs["c"],
                    inputs["s"],
                    inputs["hint"],
                    combo[0][1],
                )
            )
    return out


# --- Function-level vectors ---------------------------------------------------------------


def uv_point_vectors(proofs: list) -> list:
    """U = s*G - c*Y and V = s*H - c*Gamma (steps 5 and 6) at boundary values of c and s.

    At c = 0 and c = n, c * Y and c * Gamma are O; at s = 0, s * G and s * H are. U and V are
    not O. At c = n + 1 and c = p - 1, c acts as c mod n on both U and V. The inputs are the
    rejection vectors' base proofs with c or s changed.
    """
    out = []
    for base in rejection_bases(proofs):
        _, y_pt, _, gamma, c, s, _, h_pt = as_inputs(base)
        tag = "gx1_square true" if base["gx1_square"] else "gx1_square false"
        cases = (
            ("c = 0", 0, s),
            ("c = n", N, s),
            ("s = 0", c, 0),
            ("s = n - 1, the largest s, c = 0", 0, N - 1),
            ("c = n + 1", N + 1, s),
            ("c = p - 1", P - 1, s),
        )
        for name, cv, sv in cases:
            u_pt = ref.mul_sub(sv, ref.G, cv, y_pt)
            v_pt = ref.mul_sub(sv, h_pt, cv, gamma)
            assert u_pt is not None and v_pt is not None
            if cv < N:  # one product is O
                assert (ref.mul(cv, y_pt) is None) == (sv != 0) and (ref.mul(sv, ref.G) is None) == (sv == 0)
            else:  # c acts as c mod n
                assert u_pt == ref.mul_sub(sv, ref.G, cv % N, y_pt) and v_pt == ref.mul_sub(sv, h_pt, cv % N, gamma)
            if sv == N - 1:  # s at or above 2^251, which an honest s is with probability about 2^-55
                assert sv >= 2**251 and u_pt == ref.neg(ref.G) and v_pt == ref.neg(h_pt)
            out.append(
                {
                    "name": f"{name} ({tag}, from \"{base['name']}\")",
                    "s": fx(sv),
                    "c": fx(cv),
                    "Y": fpt(y_pt),
                    "H": fpt(h_pt),
                    "Gamma": fpt(gamma),
                    "U": fpt(u_pt),
                    "V": fpt(v_pt),
                }
            )
    return out


def challenge_compare_vectors() -> list:
    """Step 7's comparison of c with the recomputed c', as felts: not mod n."""
    out = []
    for name, c, c_prime in [
        ("(0, n)", 0, N),
        ("(1, n + 1)", 1, N + 1),
        ("(n, n)", N, N),
        ("(0, 2^128): only bit 128 differs", 0, 2**128),
        ("(0, 2^251): only bit 251 differs", 0, 2**251),
        ("(2^128, 2^128 + 2^251): only bit 251 differs", 2**128, 2**128 + 2**251),
        ("(p - 1, p - 1)", P - 1, P - 1),
        ("(n, 0): the proof's c is the one at or above n", N, 0),
        ("(n + 1, 1): the proof's c is the one at or above n", N + 1, 1),
    ]:
        out.append({"name": name, "c": fx(c), "c_prime": fx(c_prime), "equal": ref.challenge_matches(c, c_prime)})
    assert [v["equal"] for v in out] == [False, False, True, False, False, False, True, False, False]
    return out


def function_vectors(proofs: list) -> dict:
    nonce = []
    for name, k_int in [
        ("k_int = 0", 0),
        ("k_int = 1", 1),
        ("k_int = n - 1", N - 1),
        ("k_int = n", N),
        ("k_int = n + 1", N + 1),
        ("k_int = p - 1", P - 1),
    ]:
        try:
            result = fx(ref.nonce_from_hash(k_int))
        except ref.ProveError as e:
            result = e.name
        nonce.append({"name": name, "k_int": fx(k_int), "result": result})

    scalar = []
    kx = label_key("scalar/k")
    xx = label_key("scalar/x")
    for name, k, c, x in [
        ("c = 0", kx, 0, xx),
        ("c = n - 1", kx, N - 1, xx),
        ("c = n", kx, N, xx),
        ("c = n + 1", kx, N + 1, xx),
        ("c = p - 1", kx, P - 1, xx),
        ("c = p - 1, k = x = n - 1", N - 1, P - 1, N - 1),
        ("k + c * x = n exactly: k = 1, c = n - 1, x = 1", 1, N - 1, 1),
    ]:
        scalar.append({"name": name, "k": fx(k), "c": fx(c), "x": fx(x), "s": fx(ref.scalar_s(k, c, x))})

    point = []
    y_pt = ref.public_key(label_key("point/x"))
    sv = label_key("point/s")
    for name, c in [
        ("c = 0", 0),
        ("c = 1", 1),
        ("c = 2^64 + 1", 2**64 + 1),
        ("c = p - n - 1, the largest c with c + n a felt", P - N - 1),
        ("c = n", N),
        ("c = n + 1", N + 1),
        ("c = p - 1", P - 1),
    ]:
        alias = c + N if c + N < P else c - N
        assert 0 <= alias < P
        u_pt = ref.mul_sub(sv, ref.G, c, y_pt)
        assert u_pt is not None and u_pt == ref.mul_sub(sv, ref.G, alias, y_pt)
        point.append(
            {"name": name, "s": fx(sv), "c": fx(c), "c_alias": fx(alias), "Y": fpt(y_pt), "U": fpt(u_pt)}
        )
    return {
        "nonce_range": nonce,
        "scalar_s": scalar,
        "u_point": point,
        "uv_points": uv_point_vectors(proofs),
        "challenge_compare": challenge_compare_vectors(),
    }


# --- Digest -------------------------------------------------------------------------------


def digest_section() -> dict:
    steps = []
    d = 0

    def progress(i: int, value: int) -> None:
        nonlocal d
        d = value
        if i <= DIGEST_FIRST_STEPS:
            x, alpha = ref.digest_input(i - 1)
            steps.append({"i": i - 1, "x": fx(x), "alpha": [fx(a) for a in alpha], "d": fx(value)})

    value = ref.digest(DIGEST_COUNT, progress)
    assert value == d and len(steps) == DIGEST_FIRST_STEPS
    return {
        "definition": [
            "seed = the 48 ASCII bytes \"ECVRF-STARK-POSEIDON-SSWU-V1 differential digest\".",
            "R(i, j) = SHA-256(seed || be32(i) || be32(j)), as a big-endian integer; be32(v) is v as 4 bytes, big-endian.",
            "d = 0; then for i = 0, 1, ..., count - 1:",
            "  x = 1 + (R(i, 0) mod (n - 1)); L = R(i, 1) mod 17; alpha = [R(i, 2) mod p, ..., R(i, L + 1) mod p];",
            "  ((Gamma, c, s, hint), beta) = ECVRF_prove(x, alpha) and Y = x * G, skipping the entry if prove fails",
            "  with NonceOutOfRange; d = Hash(d, Y.x, Y.y, Gamma.x, Gamma.y, c, s, hint, beta), Hash being the suite's",
            "  Poseidon (section 3).",
            "The digest of count entries is the final d, and each d is the digest of the entries so far. This hash is",
            "a test construct, not part of the suite: its inputs don't begin with a DST (docs/SPEC.md, section 18).",
        ],
        "seed": ref.DIGEST_SEED.decode("ascii"),
        "first_steps": steps,
        "count": DIGEST_COUNT,
        "value": fx(value),
    }


# --- The file -----------------------------------------------------------------------------

DESCRIPTION = [
    "Test vectors for the VRF suite ECVRF-STARK-POSEIDON-SSWU-V1, specified in docs/SPEC.md.",
    "Written by tools/reference/make_vectors.py, from a Python reference implementation written from",
    "docs/SPEC.md and RFC 9380 and RFC 9381 alone; tools/reference/check.py recomputes every value.",
    "Every implementation of the suite must reproduce every value, intermediates included.",
    "Encoding: every field element and scalar is a hex string, lowercase, 0x-prefixed, without leading",
    "zeros (zero is 0x0), and a felt, an integer in [0, p), except parameters.p itself. digest.count and",
    "digest.first_steps[].i are JSON integers. A point is {x, y}, affine. Names follow the spec:",
    "x is the secret key, Y = x * G the public key, alpha the input, and a proof is (Gamma, c, s, hint),",
    "serialized in that order (hint is the Cairo Proof's sqrt_ratio_hint).",
    "parameters, dst: the curve and parameters (section 2) and the four DSTs (section 4).",
    "map_to_curve: u, the point H = map_to_curve(u), the branch (gx1_square), the canonical hint",
    "(section 6.3), and its negation, which map_to_curve_checked must reject.",
    "proofs: (x, alpha) with every intermediate of prove (section 11): Y, u, H, gx1_square, hint,",
    "Gamma, k, U, V, c, s, beta. Verify must return beta, and InvalidHint for the negated hint.",
    "rejections: inputs (Y, alpha, Gamma, c, s, hint) and the exact error verify returns (section 14.1),",
    "under the check order of section 12. The \"order\" vectors fail several checks at once; the",
    "earliest decides. Errors of steps 5 to 7 are all ProofVerificationError, so no vector pins their",
    "order. U = O is constructed with s = c * x mod n: with the proof's Gamma = x * H, V = O too;",
    "with Gamma = t * H for some t != x, V != O. V = O alone: Gamma = t * H and s = c * t mod n.",
    "functions: cases prove can't reach in practice. nonce_range: section 8's range check on k_int",
    "(the result is k or NonceOutOfRange). scalar_s: s = (k + c * x) mod n with c up to p - 1, and",
    "with k + c * x = n exactly (s = 0). u_point: U = s * G - c * Y, which is the same for c and",
    "c_alias, the other felt congruent to c mod n. uv_points: U = s * G - c * Y",
    "and V = s * H - c * Gamma (steps 5 and 6) at c = 0, c = n and s = 0, where one product is O and",
    "the sum is not; at s = n - 1 (above 2^251) with c = 0, where U = -G and V = -H; and at c = n + 1",
    "and c = p - 1, where c acts as c mod n on both.",
    "challenge_compare: step 7's comparison of the proof's c with the recomputed c',",
    "which is as felts, not mod n and not truncated: pairs that differ by n, or only in bit 128 or",
    "bit 251, are unequal (equal is the result).",
    "digest: count proofs from a SHA-256-derived sequence of (x, alpha), folded into one felt with",
    "Poseidon (definition below and in docs/SPEC.md, section 18). digest_large: the digest of 10,000",
    "proofs, by the same definition. check.py recomputes it only with --full (about 2 minutes on one",
    "core), which CI's weekly scheduled run does; a run for a pull request doesn't.",
    "The arbitrary inputs (keys, alpha elements, u values) are SHA-256 of labels, mod n - 1 (plus 1) or",
    "mod p; see make_vectors.py.",
]


def build() -> dict:
    proofs = proof_vectors()
    maps = map_vectors()
    rejections = rejection_vectors(proofs)
    check_coverage(proofs, maps, rejections)
    return {
        "description": DESCRIPTION,
        "suite": ref.SUITE_STRING.decode("ascii"),
        "parameters": {
            "p": hx(P),
            "A": fx(ref.A),
            "B": fx(ref.B),
            "G": fpt(ref.G),
            "n": fx(N),
            "cofactor": fx(1),
            "Z": fx(ref.Z),
        },
        "dst": {
            "h2c": fx(DST_H2C),
            "challenge": fx(DST_CHALLENGE),
            "beta": fx(DST_BETA),
            "nonce": fx(DST_NONCE),
        },
        "map_to_curve": maps,
        "proofs": proofs,
        "rejections": rejections,
        "functions": function_vectors(proofs),
        "digest": digest_section(),
        "digest_large": {"count": DIGEST_LARGE_COUNT, "value": fx(DIGEST_LARGE_VALUE)},
    }


def check_coverage(proofs: list, maps: list, rejections: list) -> None:
    """The coverage that section 18 asks for, asserted rather than assumed."""
    lengths = {len(v["alpha"]) for v in proofs}
    assert set(ALPHA_LENGTHS) <= lengths, lengths
    combos = {}
    for v in proofs:
        key = (v["gx1_square"], int(v["u"], 16) % 2)
        combos[key] = combos.get(key, 0) + 1
    assert len(combos) == 4 and min(combos.values()) >= 2, combos
    map_combos = {(v["gx1_square"], int(v["u"], 16) % 2) for v in maps}
    assert len(map_combos) == 4, map_combos
    keys = {int(v["x"], 16) for v in proofs}
    assert {1, 2, N - 1} <= keys
    alphas = [[int(a, 16) for a in v["alpha"]] for v in proofs]
    for wanted in ([0], [P - 1], [1], [1, 0], [DST_H2C], [DST_CHALLENGE], [DST_BETA], [DST_NONCE]):
        assert wanted in alphas, wanted
    errors = {v["error"] for v in rejections}
    assert errors == set(ref.ERRORS), errors
    names = [v["name"] for v in proofs] + [v["name"] for v in maps] + [v["name"] for v in rejections]
    assert len(proofs) == len({v["name"] for v in proofs})
    assert len(rejections) == len({v["name"] for v in rejections})
    assert len(maps) == len({v["name"] for v in maps})
    assert all(n.isascii() for n in names)


def render() -> bytes:
    return (json.dumps(build(), indent=2) + "\n").encode("ascii")


def main(argv: list) -> int:
    args = argv[1:]
    full = "--full" in args
    args = [a for a in args if a != "--full"]
    if full:
        value = ref.digest(DIGEST_LARGE_COUNT)
        if value != DIGEST_LARGE_VALUE:
            print(f"FAIL: the digest of {DIGEST_LARGE_COUNT} proofs is {hex(value)}, not the recorded value")
            return 1
    data = render()
    if args == ["--check"]:
        with open(OUTPUT, "rb") as f:
            if f.read() != data:
                print(f"FAIL: {os.path.relpath(OUTPUT)} differs from what make_vectors.py writes")
                return 1
        print("ok: vectors/ecvrf-v1.json is what make_vectors.py writes")
        return 0
    if args:
        print("usage: python3 -I tools/reference/make_vectors.py [--check] [--full]", file=sys.stderr)
        return 2
    with open(OUTPUT, "wb") as f:
        f.write(data)
    print(f"wrote {os.path.relpath(OUTPUT)} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
