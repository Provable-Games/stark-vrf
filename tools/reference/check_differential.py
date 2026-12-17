"""Check the differential corpus (tools/differential/corpus.json) against the reference.

The corpus holds proofs of the Rust prover, each with mutated variants (rust/src/differential.rs
makes it), and the result of the Rust verifier for each: an error name, or Ok with beta. The
reference's verify must give the same result for every proof and every variant: the same
error, or Ok with the same beta.

Exits 1 on any difference (and prints the first ones, with the corpus's seed). Run from
anywhere: python3 -I tools/reference/check_differential.py [CORPUS.json]
"""

from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)  # -I leaves the script's directory off sys.path
sys.dont_write_bytecode = True  # no __pycache__ in the tree

import stark_vrf_ref as ref  # noqa: E402
from stark_vrf_ref import Proof  # noqa: E402

CORPUS = os.path.join(HERE, "..", "differential", "corpus.json")
FIELDS = ("pk.x", "pk.y", "gamma.x", "gamma.y", "c", "s", "sqrt_ratio_hint", "alpha")
RESULTS = ("Ok",) + ref.ERRORS


def felt(v: str) -> int:
    """A felt from the corpus: 0x-prefixed lowercase hex without leading zeros, below p."""
    if not (isinstance(v, str) and v.startswith("0x") and v == hex(int(v, 16))):
        raise ValueError(f"not a canonical hex felt: {v!r}")
    x = int(v, 16)
    if x >= ref.P:
        raise ValueError(f"not below p: {v}")
    return x


def inputs(case: dict, changes: dict):
    """(pk, alpha, proof) of a case, with a variant's changes applied."""
    values = {
        "pk.x": case["pk"]["x"],
        "pk.y": case["pk"]["y"],
        "gamma.x": case["proof"]["gamma"]["x"],
        "gamma.y": case["proof"]["gamma"]["y"],
        "c": case["proof"]["c"],
        "s": case["proof"]["s"],
        "sqrt_ratio_hint": case["proof"]["sqrt_ratio_hint"],
        "alpha": case["alpha"],
    }
    unknown = set(changes) - set(FIELDS)
    if unknown:
        raise ValueError(f"unknown fields: {sorted(unknown)}")
    values.update(changes)
    pk = (felt(values["pk.x"]), felt(values["pk.y"]))
    alpha = [felt(a) for a in values["alpha"]]
    proof = Proof(
        (felt(values["gamma.x"]), felt(values["gamma.y"])),
        felt(values["c"]),
        felt(values["s"]),
        felt(values["sqrt_ratio_hint"]),
    )
    return pk, alpha, proof


def main(argv) -> int:
    path = argv[0] if argv else CORPUS
    with open(path) as f:
        corpus = json.load(f)
    seed = corpus["seed"]
    if corpus["suite"] != ref.SUITE_STRING.decode():
        print(f"FAIL: the corpus is for {corpus['suite']}")
        return 1
    counts = dict.fromkeys(RESULTS, 0)
    mismatches = []
    variants = 0
    for i, case in enumerate(corpus["cases"]):
        expected = [("valid proof", {}, "Ok", case["beta"])]
        for v in case["variants"]:
            if v["result"] not in RESULTS:
                raise ValueError(f"proof {i}, {v['name']}: unknown result {v['result']!r}")
            expected.append((v["name"], v["set"], v["result"], v.get("beta")))
        variants += len(case["variants"])
        for name, changes, result, beta in expected:
            pk, alpha, proof = inputs(case, changes)
            got, got_beta = ref.verify(pk, alpha, proof)
            want_beta = felt(beta) if result == "Ok" else None
            if (got, got_beta) != (result, want_beta):
                shown = f"Ok({hex(got_beta)})" if got == "Ok" else got
                mismatches.append(f"proof {i}, {name}: the reference gives {shown}, the corpus {result}")
            counts[result] += 1
    if len(corpus["cases"]) != corpus["proofs"] or variants != corpus["variants"]:
        print(f"FAIL: the corpus says {corpus['proofs']} proofs and {corpus['variants']} variants")
        return 1
    if corpus["results"] != counts:
        print(f"FAIL: the corpus's result counts {corpus['results']} are not its contents' {counts}")
        return 1
    if mismatches:
        for m in mismatches[:20]:
            print("FAIL:", m)
        print(f"FAIL: {len(mismatches)} differences in the corpus of seed {seed}")
        return 1
    summary = ", ".join(f"{k} {v}" for k, v in counts.items())
    print(
        f"ok: the differential corpus of seed {seed}: {len(corpus['cases'])} proofs and "
        f"{variants} variants, each with the Rust verifier's result ({summary})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
