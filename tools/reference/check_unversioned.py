"""Recompute the unversioned construction's test vectors (vectors/ecvrf.json) and README example.

The construction is the unversioned one as docs/SPEC.md, section 20,
describes it, on the reference's Poseidon, curve and map. Agreement shows that those
primitives are the ones the earlier code used. This script retires with vectors/ecvrf.json.

Run from anywhere: python3 -I tools/reference/check_unversioned.py
"""

from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)  # -I leaves the script's directory off sys.path
sys.dont_write_bytecode = True  # no __pycache__ in the tree

import stark_vrf_ref as ref  # noqa: E402

VECTORS = os.path.join(HERE, "..", "..", "vectors", "ecvrf.json")

# The README's example before the suite: secret key 190, alpha [42] (decimal felts).
README_EXAMPLE = {
    "sk": 190,
    "alpha": [42],
    "pk": (
        2465182048640915825114623967805639036884813714770257338089158027381626459289,
        3038635738014387716559859267483610492356329532552881764846792983975787300333,
    ),
    "gamma": (
        1506339363762384048749124975867331702319430609263271304275332020910807468800,
        36259598506905210600179635686591002688831785399437338349196739602416217657,
    ),
    "c": 2613903846701008054856365693011070443633034612733309583190565217827378733393,
    "s": 1867682679224997956048283066055885717352683300581532690215097247223135564277,
    "sqrt_ratio_hint": 2921944847064913001096235045564630676660517332237551444115611698074403533689,
    "beta": 1749760720107131022781690892024891617311129198096286233628341005792224087740,
}


def prove_unversioned(x: int, alpha: list) -> dict:
    """The unversioned prover, from section 20's table."""
    y_pt = ref.public_key(x)
    u = ref.poseidon_hash([y_pt[0], y_pt[1], 1, *alpha])  # Hash(Y.x, Y.y, 1, alpha...)
    h_pt, gx1_square, hint = ref.map_to_curve_with_hint(u)
    gamma = ref.mul(x, h_pt)
    swu_x = ref.map_to_curve_with_hint(x).point  # SWU(x): the map applied to x as a felt
    k = ref.poseidon_hash([swu_x[0], swu_x[1], *alpha])  # Hash(SWU(x).x, SWU(x).y, alpha...)
    assert 0 < k < ref.N
    u_pt = ref.mul(k, ref.G)
    v_pt = ref.mul(k, h_pt)
    c = ref.poseidon_hash([2, *y_pt, *h_pt, *gamma, *u_pt, *v_pt, 0])  # Hash(2, Y, H, Gamma, U, V, 0)
    s = (k + c * x) % ref.N
    beta = ref.poseidon_hash([3, *gamma, 0])  # Hash(3, Gamma, 0)
    return {
        "pk": y_pt,
        "h": h_pt,
        "gx1_square": gx1_square,
        "hint": hint,
        "gamma": gamma,
        "c": c,
        "s": s,
        "beta": beta,
    }


def point(obj: dict) -> tuple:
    return (int(obj["x"], 16), int(obj["y"], 16))


def main() -> int:
    with open(VECTORS, encoding="utf-8") as f:
        data = json.load(f)
    failures = []

    def expect(label: str, got, want) -> None:
        if got != want:
            failures.append(f"{label}: got {got!r}, want {want!r}")

    def expect_hint(label: str, got: int, want: int) -> None:
        # The unversioned verifier accepted either root: the recorded hint may be either sign.
        if want not in (got, (-got) % ref.P):
            failures.append(f"{label}: got +-{hex(got)}, want {hex(want)}")

    for i, v in enumerate(data["vectors"]):
        sk = int(v["sk"], 16)
        alpha = [int(a, 16) for a in v["alpha"]]
        t = prove_unversioned(sk, alpha)
        expect(f"vector {i} pk", t["pk"], point(v["pk"]))
        expect(f"vector {i} h", t["h"], point(v["h"]))
        expect(f"vector {i} gx1_square", t["gx1_square"], v["gx1_square"])
        expect_hint(f"vector {i} sqrt_ratio_hint", t["hint"], int(v["sqrt_ratio_hint"], 16))
        expect(f"vector {i} gamma", t["gamma"], point(v["gamma"]))
        expect(f"vector {i} c", t["c"], int(v["c"], 16))
        expect(f"vector {i} s", t["s"], int(v["s"], 16))
        expect(f"vector {i} beta", t["beta"], int(v["beta"], 16))

    for i, v in enumerate(data["map_to_curve"]):
        u = int(v["u"], 16)
        h_pt, gx1_square, hint = ref.map_to_curve_with_hint(u)
        expect(f"map {i} point", h_pt, (int(v["x"], 16), int(v["y"], 16)))
        expect(f"map {i} gx1_square", gx1_square, v["gx1_square"])
        expect_hint(f"map {i} sqrt_ratio_hint", hint, int(v["sqrt_ratio_hint"], 16))

    e = README_EXAMPLE
    t = prove_unversioned(e["sk"], e["alpha"])
    for key in ("pk", "gamma", "c", "s", "beta"):
        expect(f"README example {key}", t[key], e[key])
    expect_hint("README example sqrt_ratio_hint", t["hint"], e["sqrt_ratio_hint"])

    n_proofs, n_maps = len(data["vectors"]), len(data["map_to_curve"])
    if failures:
        print("\n".join(failures))
        print(f"FAIL: {len(failures)} values differ")
        return 1
    print(
        f"ok: unversioned vectors reproduced ({n_proofs} proof vectors, {n_maps} map vectors, "
        "the README example)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
