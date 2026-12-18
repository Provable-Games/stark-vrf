"""Check vectors/ecvrf-v1.json against the reference, and the reference against the spec.

1. The values docs/SPEC.md states, copied here and not read from the JSON: the parameters
   (section 2), the Poseidon check values (section 3), the DSTs (section 4), the map's example
   values (section 6.3) and the example proof (section 18).
2. Self-checks of the reference: its Jacobian arithmetic against the affine definition, and its
   map against RFC 9380's plain form.
3. Every value in the JSON, recomputed from that vector's inputs: each proof vector's
   intermediates, that it verifies to its beta and that its negated hint gets InvalidHint; each
   rejection vector's exact error; the map, function-level and digest vectors.

The digest of 10,000 proofs (digest_large) is recomputed only with --full, which takes about
2 minutes; CI's weekly scheduled run uses it.

Exits 1 on any difference. Run from anywhere: python3 -I tools/reference/check.py [--full]
"""

from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)  # -I leaves the script's directory off sys.path
sys.dont_write_bytecode = True  # no __pycache__ in the tree

import stark_vrf_ref as ref  # noqa: E402
from stark_vrf_ref import N, P, Proof  # noqa: E402

VECTORS = os.path.join(HERE, "..", "..", "vectors", "ecvrf-v1.json")

# --- 1. Values stated in docs/SPEC.md -------------------------------------------------------

SPEC_P = 0x800000000000011000000000000000000000000000000000000000000000001
SPEC_B = 0x6F21413EFBE40DE150E596D72F7A8C5609AD26C15C915C1F4CDFCB99CEE9E89
SPEC_B_DECIMAL = 3141592653589793238462643383279502884197169399375105820974944592307816406665
SPEC_G = (
    874739451078007766457464989774322083649278607533249481151382481072868806602,
    152666792071518830868575557812948353041420400780739481342941381225525861407,
)
SPEC_N = 0x800000000000010FFFFFFFFFFFFFFFFB781126DCAE7B2321E66A241ADC64D2F
SPEC_N_DECIMAL = 3618502788666131213697322783095070105526743751716087489154079457884512865583
SPEC_P_MINUS_N = 0x487EED9235184DCDE1995DBE5239B2D2

SPEC_K00 = 2950795762459345168613727575620414179244544320470208355568817838579231751791
SPEC_PI_9_11_2 = (
    0x510F3A3FAF4084E3B1E95FD44C30746271B48723F7EA9C8BE6A9B6B5408E7E6,
    0x4F511749BD4101266904288021211333FB0A514CB15381AF087462FA46E6BD9,
    0x186F6DD1A6E79CB1B66D505574C349272CD35C07C223351A0990410798BB9D8,
)
SPEC_HASH_1_TO_6 = 0xF50993F0797E4CC05734A47DAEB214FDE2D444EF6619A7C1F7C8E0924FEB0B

SPEC_SUITE = "ECVRF-STARK-POSEIDON-SSWU-V1"
SPEC_DSTS = {
    "h2c": 0x45435652462D535441524B2D504F534549444F4E2D535357552D563101,
    "challenge": 0x45435652462D535441524B2D504F534549444F4E2D535357552D563102,
    "beta": 0x45435652462D535441524B2D504F534549444F4E2D535357552D563103,
    "nonce": 0x45435652462D535441524B2D504F534549444F4E2D535357552D563104,
}

# Section 6.3: u -> (H.x, H.y, gx1_square, canonical hint).
SPEC_MAP_EXAMPLES = {
    0: (
        0x5D95446AEF10E3447A04B4EB1A822555ED337EF3AC448378AC86908185D273,
        0x24BB3D5004149F2AED90D719D5FB11BF941D9F4311D2565701E63B9657E4E1C,
        True,
        0x24BB3D5004149F2AED90D719D5FB11BF941D9F4311D2565701E63B9657E4E1C,
    ),
    1: (
        0x5AF9B1DCF4AE09E95483ECE31DEE41CC2E10AA82DC954B78878BE6345A4B3F9,
        0x12E962BF3340164452AF6D6E36E0F4421C8C9005D2B8EC8CAFF5B03332F26C5,
        False,
        0x7A422D9E4610D9C1E9678C7F105CAE8A3765B6BCF024AE225A1A6796E7BBEAD,
    ),
    SPEC_P - 1: (
        0x5AF9B1DCF4AE09E95483ECE31DEE41CC2E10AA82DC954B78878BE6345A4B3F9,
        0x6D169D40CCBFEACBAD509291C91F0BBDE3736FFA2D471373500A4FCCCD0D93C,
        False,
        0x7A422D9E4610D9C1E9678C7F105CAE8A3765B6BCF024AE225A1A6796E7BBEAD,
    ),
}

# Section 18: x = 190, alpha = [42].
SPEC_EXAMPLE = {
    "Y": (
        0x5733E5C2C8030BC06888747525B1A1F0242CA770C9387B58A4529DF0CA55499,
        0x6B7CE8FB100A0098B060CD12D79449DA00F1540E9176034ECB362F3605905ED,
    ),
    "u": 0x38C4FC413D813A27588596D4F8A9211B7A38923D9BD87F654DA0FD35C71A411,
    "H": (
        0xB30943793293BA59DD8F37E2984A1827C3F35C12F4A0BAEB52B3841DF534C3,
        0x62C70E97CA3FC3FB8960C6CB33F3A0C8D9D9CCA3ADD6E7DA8071237F992CF5,
    ),
    "gx1_square": False,
    "hint": 0x588C8A5780970DC18076002669372CBFBE882D07C87CBA4E9EC493CDB3E755D,
    "Gamma": (
        0x3B811FC848E66E3161E0E845C7D88F7C8D86D6440D08C31D90C799221458DFA,
        0x328CF878DD06ADAD55F0FE2E4E7AFFE8942206B49D474E3EBF4173DC5929ED4,
    ),
    "k": 0x7D1E8EA84101206B273180E65C9D228575200BD8521D9B6D6736607F21D0B56,
    "U": (
        0x454A61AD9DE5D6B30F88AA5567B88BCE154DC9F53C2CABD72E8B63C82EEF456,
        0x19F78E539200DABC8620E9CB6F522E5CB1C44CCDDCF7E8DF43B3F0D3789477F,
    ),
    "V": (
        0xB0BF0ECC33D80340C79B7ABE81DFA25E4178099DFD4AC871BF2FDC5C0E2E46,
        0x75E1595830914FBCF0A8381B89F2B97FC97388F4DE69A1AF84CA19953D049EF,
    ),
    "c": 0x480E9B7A7A56DE1D6281D5F1CBFA52C85AD69A8A561BE9AF200B2FE612225F0,
    "s": 0x77F5F38F0D79888A438E4A5BC066951DB13B80474D5D5C3BE126D606792F0D1,
    "beta": 0x42EE9D8816DEA04135CF504EA15E91C4112729171B62278C185A63D3D861F64,
}

# \Z, not $: $ also matches before a final newline, which int() then ignores.
HEX = re.compile(r"\A0x(0|[1-9a-f][0-9a-f]*)\Z")

PROOF_FIELDS = ("Y", "u", "H", "gx1_square", "hint", "Gamma", "k", "U", "V", "c", "s", "beta")


class Checker:
    def __init__(self) -> None:
        self.failures: list = []
        self.counts: dict = {}

    def eq(self, label: str, got, want) -> None:
        if got != want:
            self.failures.append(f"{label}: got {show(got)}, want {show(want)}")

    def true(self, label: str, cond: bool) -> None:
        if not cond:
            self.failures.append(label)

    def count(self, what: str) -> None:
        self.counts[what] = self.counts.get(what, 0) + 1

    def guarded(self, label: str, fn) -> None:
        """Run one group of checks: an exception fails that group, not the whole run."""
        try:
            fn()
        except Exception as e:  # a faulty reference may raise anywhere
            self.failures.append(f"{label}: raised {type(e).__name__}: {e}")


def show(v) -> str:
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return repr(v)
    if isinstance(v, int):
        return hex(v)
    if isinstance(v, (tuple, list)):
        return "(" + ", ".join(show(e) for e in v) + ")"
    return repr(v)


def check_spec_values(ck: Checker) -> None:
    ck.eq("p", ref.P, SPEC_P)
    ck.eq("B", ref.B, SPEC_B)
    ck.eq("B (decimal)", ref.B, SPEC_B_DECIMAL)
    ck.eq("G", ref.G, SPEC_G)
    ck.eq("n", ref.N, SPEC_N)
    ck.eq("n (decimal)", ref.N, SPEC_N_DECIMAL)
    ck.eq("p - n", ref.P - ref.N, SPEC_P_MINUS_N)
    ck.eq("A", ref.A, 1)
    ck.eq("Z", ref.Z, 19)
    ck.true("G is on the curve", ref.is_on_curve(ref.G))
    ck.true("n * G = O", ref.mul(ref.N, ref.G) is None)
    ck.eq("K[0][0]", ref.ROUND_KEYS[0][0], SPEC_K00)
    ck.eq("pi(9, 11, 2)", ref.permute((9, 11, 2)), SPEC_PI_9_11_2)
    ck.eq("Hash(1, 2, 3, 4, 5, 6)", ref.poseidon_hash([1, 2, 3, 4, 5, 6]), SPEC_HASH_1_TO_6)
    ck.eq("suite string", ref.SUITE_STRING.decode("ascii"), SPEC_SUITE)
    ck.eq("DST_H2C", ref.DST_H2C, SPEC_DSTS["h2c"])
    ck.eq("DST_CHALLENGE", ref.DST_CHALLENGE, SPEC_DSTS["challenge"])
    ck.eq("DST_BETA", ref.DST_BETA, SPEC_DSTS["beta"])
    ck.eq("DST_NONCE", ref.DST_NONCE, SPEC_DSTS["nonce"])
    for u, (hx_, hy, square, hint) in SPEC_MAP_EXAMPLES.items():
        got = ref.map_to_curve_with_hint(u)
        ck.eq(f"section 6.3, u = {hex(u)}", (got.point, got.gx1_square, got.hint), ((hx_, hy), square, hint))
    t = ref.prove_trace(190, [42])
    for name, want in SPEC_EXAMPLE.items():
        ck.eq(f"section 18 example, {name}", t[name], want)
    ck.eq(
        "section 18 example, verify",
        ref.verify(SPEC_EXAMPLE["Y"], [42], t["proof"]),
        ("Ok", SPEC_EXAMPLE["beta"]),
    )


def check_self_check(ck: Checker) -> None:
    """Prove's step 10 (section 11): a verify that fails, or returns another beta, must make
    prove fail with SelfCheckFailed. verify is replaced for the call, then restored."""
    real_verify = ref.verify
    for label, fake in (
        ("verify returning an error", lambda *a: ("ProofVerificationError", None)),
        ("verify returning another beta", lambda *a: ("Ok", (real_verify(*a)[1] + 1) % P)),
    ):
        ref.verify = fake
        try:
            ref.prove(190, [42])
            got = "no error"
        except ref.ProveError as e:
            got = e.name
        finally:
            ref.verify = real_verify
        ck.eq(f"self-check of prove, {label}", got, "SelfCheckFailed")


def check_high_challenges(ck: Checker) -> None:
    """Section 9: any felt is a valid challenge, 0 and those at or above n included. With the
    challenge hash replaced by one that returns 0, n, n + 1 or p - 1 (for one call each), prove
    must keep that c, and verify must accept the proof and return its beta. The hash is
    restored afterwards."""
    real_challenge = ref.challenge
    for c_value in (0, N, N + 1, P - 1):
        ref.challenge = lambda *points, c_value=c_value: c_value
        try:
            proof, beta = ref.prove(190, [42])
            y_pt = ref.public_key(190)
            ck.eq(f"prove with a challenge of {hex(c_value)}: c", proof.c, c_value)
            ck.eq(f"verify with a challenge of {hex(c_value)}", ref.verify(y_pt, [42], proof), ("Ok", beta))
        except ref.ProveError as e:
            ck.failures.append(f"prove with a challenge of {hex(c_value)}: {e.name}")
        finally:
            ref.challenge = real_challenge


def check_boundary_responses(ck: Checker) -> None:
    """Section 12, step 3: every s in [0, n) is valid, the ends included. With x = 1, a nonce
    hash of 1 and a challenge of n - 1 or n - 2 (both hashes replaced for one call each),
    s = (1 + c) mod n is 0 or n - 1: prove must give that s, and verify must accept the proof
    and return its beta. The hashes are restored afterwards."""
    real_nonce_hash, real_challenge = ref.nonce_hash, ref.challenge
    for c_value, s_value in ((N - 1, 0), (N - 2, N - 1)):
        ref.nonce_hash = lambda x, h_pt: 1
        ref.challenge = lambda *points, c_value=c_value: c_value
        try:
            proof, beta = ref.prove(1, [42])
            ck.eq(f"prove with s = {hex(s_value)}: s", proof.s, s_value)
            ck.eq(f"verify with s = {hex(s_value)}", ref.verify(ref.public_key(1), [42], proof), ("Ok", beta))
        except ref.ProveError as e:
            ck.failures.append(f"prove with s = {hex(s_value)}: {e.name}")
        finally:
            ref.nonce_hash, ref.challenge = real_nonce_hash, real_challenge


def check_prove_errors(ck: Checker) -> None:
    """Prove's errors (section 14.2) and the digest's skip rule (section 18, item 6).

    Keys outside [1, n) give InvalidSecretKey. A nonce hash of 0 or n, substituted for one
    call, gives NonceOutOfRange; in the digest, such an entry leaves d unchanged, and any other
    prover error propagates.
    """
    for key in (0, N, N + 1, P - 1, True):
        try:
            ref.prove(key, [42])
            got = "no error"
        except ref.ProveError as e:
            got = e.name
        ck.eq(f"prove with the secret key {key!r}", got, "InvalidSecretKey")

    real_nonce_hash, real_prove = ref.nonce_hash, ref.prove
    for k_int in (0, N):
        ref.nonce_hash = lambda x, h_pt, k_int=k_int: k_int
        try:
            ref.prove(190, [42])
            got = "no error"
        except ref.ProveError as e:
            got = e.name
        finally:
            ref.nonce_hash = real_nonce_hash
        ck.eq(f"prove with a nonce hash of {hex(k_int)}", got, "NonceOutOfRange")

    # The digest of entries 0 to 2 with entry 1's nonce out of range: entries 0 and 2 only.
    want = 0
    for i in (0, 2):
        x, alpha = ref.digest_input(i)
        want = ref.digest_step(want, ref.public_key(x), *ref.prove(x, alpha))
    x1 = ref.digest_input(1)[0]
    ref.nonce_hash = lambda x, h_pt: N if x == x1 else real_nonce_hash(x, h_pt)
    try:
        got = ref.digest(3)
    finally:
        ref.nonce_hash = real_nonce_hash
    ck.eq("digest of 3 entries, the second skipped (NonceOutOfRange)", got, want)

    def failing_prove(x, alpha):
        raise ref.ProveError("SelfCheckFailed")

    ref.prove = failing_prove
    try:
        ref.digest(1)
        got = "no error"
    except ref.ProveError as e:
        got = e.name
    finally:
        ref.prove = real_prove
    ck.eq("digest with prove failing with SelfCheckFailed", got, "SelfCheckFailed")


def check_self(ck: Checker) -> None:
    # A felt's hex is canonical only as a whole string: no trailing newline.
    for s, ok in (("0x1", True), ("0x1\n", False), ("0x01", False), ("0X1", False)):
        ck.eq(f"self-check: {s!r} is canonical hex", bool(HEX.match(s)), ok)
    # Step 7 compares whole felts: pairs that differ only in the low 128 bits are unequal.
    for c, c_prime in ((0, 1), (2**128, 2**128 + 1)):
        ck.eq(f"self-check: challenge_matches({hex(c)}, {hex(c_prime)})", ref.challenge_matches(c, c_prime), False)
    pts = [ref.G, ref.public_key(0x1234567), ref.public_key(N - 5)]
    scalars = [0, 1, 2, 3, N - 1, N, N + 1, 2**251 + 12345, P - 1]
    for i, pt in enumerate(pts):
        for k in scalars:
            ck.eq(f"self-check: {hex(k)} * point {i}, Jacobian against affine", ref.mul(k, pt), ref.affine_mul(k, pt))
        ck.eq(f"self-check: point {i} doubled", ref.add(pt, pt), ref.affine_add(pt, pt))
        ck.eq(f"self-check: point {i} minus itself", ref.add(pt, ref.neg(pt)), None)
        ck.eq(f"self-check: point {i} plus O", ref.add(pt, None), pt)


def felt(ck: Checker, label: str, s) -> int:
    if not (isinstance(s, str) and HEX.match(s)):
        ck.failures.append(f"{label}: {s!r} is not lowercase 0x hex without leading zeros")
        return 0
    v = int(s, 16)
    if v >= P:
        ck.failures.append(f"{label}: {s} is not below p")
    return v


def point(ck: Checker, label: str, obj) -> tuple:
    if not (isinstance(obj, dict) and set(obj) == {"x", "y"}):
        ck.failures.append(f"{label}: not a point {{x, y}}")
        return (0, 0)
    return (felt(ck, label + ".x", obj["x"]), felt(ck, label + ".y", obj["y"]))


def check_metadata(ck: Checker, data: dict) -> None:
    ck.eq("suite", data["suite"], SPEC_SUITE)
    prm = data["parameters"]
    p_hex = prm["p"]
    ck.true("parameters.p format", isinstance(p_hex, str) and bool(HEX.match(p_hex)))
    ck.eq("parameters.p", int(p_hex, 16), SPEC_P)
    ck.eq("parameters.A", felt(ck, "parameters.A", prm["A"]), 1)
    ck.eq("parameters.B", felt(ck, "parameters.B", prm["B"]), SPEC_B)
    ck.eq("parameters.G", point(ck, "parameters.G", prm["G"]), SPEC_G)
    ck.eq("parameters.n", felt(ck, "parameters.n", prm["n"]), SPEC_N)
    ck.eq("parameters.cofactor", felt(ck, "parameters.cofactor", prm["cofactor"]), 1)
    ck.eq("parameters.Z", felt(ck, "parameters.Z", prm["Z"]), 19)
    for name, want in SPEC_DSTS.items():
        ck.eq(f"dst.{name}", felt(ck, f"dst.{name}", data["dst"][name]), want)


def check_maps(ck: Checker, data: dict) -> None:
    for v in data["map_to_curve"]:
        label = f"map_to_curve \"{v['name']}\""
        ck.guarded(label, lambda v=v, label=label: check_map(ck, v, label))


def check_map(ck: Checker, v: dict, label: str) -> None:
    u = felt(ck, label + " u", v["u"])
    want_pt = point(ck, label + " H", v["H"])
    hint = felt(ck, label + " hint", v["hint"])
    negated = felt(ck, label + " negated_hint", v["negated_hint"])
    got = ref.map_to_curve_with_hint(u)
    ck.eq(label + " H", got.point, want_pt)
    ck.eq(label + " gx1_square", got.gx1_square, v["gx1_square"])
    ck.eq(label + " hint", got.hint, hint)
    ck.eq(label + " negated_hint", negated, (-hint) % P)
    ck.eq(label + " H, RFC 9380's plain form", ref.map_to_curve_rfc9380(u), (want_pt, v["gx1_square"]))
    ck.eq(label + " checked with the hint", ref.map_to_curve_checked(u, hint), want_pt)
    ck.eq(label + " checked with the negated hint", ref.map_to_curve_checked(u, negated), None)
    ck.count("map_to_curve")


def check_proofs(ck: Checker, data: dict) -> None:
    for v in data["proofs"]:
        label = f"proof \"{v['name']}\""
        ck.guarded(label, lambda v=v, label=label: check_proof(ck, v, label))


def check_proof(ck: Checker, v: dict, label: str) -> None:
    x = felt(ck, label + " x", v["x"])
    alpha = [felt(ck, label + " alpha", a) for a in v["alpha"]]
    want = {}
    for name in PROOF_FIELDS:
        if name == "gx1_square":
            want[name] = v[name]
        elif isinstance(v[name], dict):
            want[name] = point(ck, f"{label} {name}", v[name])
        else:
            want[name] = felt(ck, f"{label} {name}", v[name])
    try:
        got = ref.prove_trace(x, alpha)
    except ref.ProveError as e:
        ck.failures.append(f"{label}: prove failed with {e.name}")
        return
    for name in PROOF_FIELDS:
        ck.eq(f"{label} {name}", got[name], want[name])
    proof = Proof(want["Gamma"], want["c"], want["s"], want["hint"])
    ck.eq(label + " verify", ref.verify(want["Y"], alpha, proof), ("Ok", want["beta"]))
    negated = proof._replace(hint=(-want["hint"]) % P)
    ck.eq(label + " verify with the negated hint", ref.verify(want["Y"], alpha, negated), ("InvalidHint", None))
    ck.count("proofs")


def check_rejections(ck: Checker, data: dict) -> None:
    for v in data["rejections"]:
        label = f"rejection \"{v['name']}\""
        ck.guarded(label, lambda v=v, label=label: check_rejection(ck, v, label))


def check_rejection(ck: Checker, v: dict, label: str) -> None:
    y_pt = point(ck, label + " Y", v["Y"])
    alpha = [felt(ck, label + " alpha", a) for a in v["alpha"]]
    proof = Proof(
        point(ck, label + " Gamma", v["Gamma"]),
        felt(ck, label + " c", v["c"]),
        felt(ck, label + " s", v["s"]),
        felt(ck, label + " hint", v["hint"]),
    )
    ck.true(f"{label}: unknown error {v['error']!r}", v["error"] in ref.ERRORS)
    ck.eq(label, ref.verify(y_pt, alpha, proof), (v["error"], None))
    ck.count("rejections")


def check_functions(ck: Checker, data: dict) -> None:
    fns = data["functions"]
    for v in fns["nonce_range"]:
        label = f"nonce_range \"{v['name']}\""
        k_int = felt(ck, label + " k_int", v["k_int"])
        try:
            got = hex(ref.nonce_from_hash(k_int))
        except ref.ProveError as e:
            got = e.name
        ck.eq(label, got, v["result"])
        ck.count("functions")
    for v in fns["scalar_s"]:
        label = f"scalar_s \"{v['name']}\""
        k, c, x = (felt(ck, f"{label} {f}", v[f]) for f in ("k", "c", "x"))
        ck.eq(label, ref.scalar_s(k, c, x), felt(ck, label + " s", v["s"]))
        ck.count("functions")
    for v in fns["u_point"]:
        label = f"u_point \"{v['name']}\""
        s, c, alias = (felt(ck, f"{label} {f}", v[f]) for f in ("s", "c", "c_alias"))
        y_pt = point(ck, label + " Y", v["Y"])
        want = point(ck, label + " U", v["U"])
        ck.eq(label + " c_alias is c -+ n", (alias - c) in (N, -N), True)
        ck.eq(label + " with c", ref.mul_sub(s, ref.G, c, y_pt), want)
        ck.eq(label + " with c_alias", ref.mul_sub(s, ref.G, alias, y_pt), want)
        ck.count("functions")


def check_uv_point(ck: Checker, v: dict, label: str) -> None:
    s, c = felt(ck, label + " s", v["s"]), felt(ck, label + " c", v["c"])
    y_pt, h_pt, gamma = (point(ck, f"{label} {f}", v[f]) for f in ("Y", "H", "Gamma"))
    ck.eq(label + " U", ref.mul_sub(s, ref.G, c, y_pt), point(ck, label + " U", v["U"]))
    ck.eq(label + " V", ref.mul_sub(s, h_pt, c, gamma), point(ck, label + " V", v["V"]))
    ck.count("functions")


def check_challenge_compare(ck: Checker, data: dict) -> None:
    for v in data["functions"]["challenge_compare"]:
        label = f"challenge_compare \"{v['name']}\""
        c, c_prime = felt(ck, label + " c", v["c"]), felt(ck, label + " c_prime", v["c_prime"])
        ck.eq(label, ref.challenge_matches(c, c_prime), v["equal"])
        ck.count("functions")


def check_digest(ck: Checker, data: dict) -> None:
    dg = data["digest"]
    ck.eq("digest seed", dg["seed"], ref.DIGEST_SEED.decode("ascii"))
    steps = {}

    def progress(i: int, d: int) -> None:
        steps[i] = d

    count = dg["count"]
    ck.true("digest count", isinstance(count, int) and count >= len(dg["first_steps"]))
    got = ref.digest(count, progress)
    for st in dg["first_steps"]:
        i = st["i"]
        x, alpha = ref.digest_input(i)
        label = f"digest step {i}"
        ck.eq(label + " x", x, felt(ck, label + " x", st["x"]))
        ck.eq(label + " alpha", alpha, [felt(ck, label + " alpha", a) for a in st["alpha"]])
        ck.eq(label + " d", steps.get(i + 1), felt(ck, label + " d", st["d"]))
    ck.eq(f"digest of {count} proofs", got, felt(ck, "digest value", dg["value"]))


def check_digest_large(ck: Checker, data: dict, full: bool) -> None:
    dg = data["digest_large"]
    count = dg["count"]
    value = felt(ck, "digest_large value", dg["value"])
    ck.true("digest_large count", isinstance(count, int) and not isinstance(count, bool) and count > 0)
    if full:
        ck.eq(f"digest of {count} proofs", ref.digest(count), value)


def main(argv: list) -> int:
    if argv[1:] not in ([], ["--full"]):
        print("usage: python3 -I tools/reference/check.py [--full]", file=sys.stderr)
        return 2
    full = argv[1:] == ["--full"]
    ck = Checker()
    ck.guarded("the spec's values", lambda: check_spec_values(ck))
    ck.guarded("self-check", lambda: check_self(ck))
    ck.guarded("prove's self-check", lambda: check_self_check(ck))
    ck.guarded("prove's errors", lambda: check_prove_errors(ck))
    ck.guarded("challenges at or above n", lambda: check_high_challenges(ck))
    ck.guarded("responses of 0 and n - 1", lambda: check_boundary_responses(ck))
    with open(VECTORS, encoding="utf-8") as f:
        data = json.load(f)
    check_metadata(ck, data)
    check_maps(ck, data)
    check_proofs(ck, data)
    check_rejections(ck, data)
    ck.guarded("functions", lambda: check_functions(ck, data))
    for v in data["functions"]["uv_points"]:
        label = f"uv_points \"{v['name']}\""
        ck.guarded(label, lambda v=v, label=label: check_uv_point(ck, v, label))
    ck.guarded("challenge_compare", lambda: check_challenge_compare(ck, data))
    ck.guarded("digest", lambda: check_digest(ck, data))
    ck.guarded("digest_large", lambda: check_digest_large(ck, data, full))
    if ck.failures:
        for line in ck.failures[:50]:
            print(line)
        if len(ck.failures) > 50:
            print(f"... and {len(ck.failures) - 50} more")
        print(f"FAIL: {len(ck.failures)} checks failed")
        return 1
    c = ck.counts
    print(
        "ok: the spec's values, and vectors/ecvrf-v1.json: "
        f"{c.get('map_to_curve', 0)} map, {c.get('proofs', 0)} proof, {c.get('rejections', 0)} rejection "
        f"and {c.get('functions', 0)} function-level vectors, and the digest of {data['digest']['count']} proofs"
        + (
            f" and of {data['digest_large']['count']}"
            if full
            else f" (not the digest of {data['digest_large']['count']}: --full)"
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
