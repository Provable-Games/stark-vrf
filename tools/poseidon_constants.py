"""The 107 round constants of the Rust Poseidon permutation, derived from the round keys.

docs/SPEC.md, section 3.1, defines Starknet's Poseidon permutation: 91 rounds, each of which
adds the round keys K[r][0..2], applies the S-box (to all three elements in the full rounds,
r < 4 or r >= 87, and to s_2 alone in the other 83, the partial rounds), and mixes with
M = [[3, 1, 1], [1, -1, 1], [1, 1, -2]]. The keys are K[r][j] = int(SHA-256("Hades" ||
decimal(3r + j))) mod p; the reference implementation computes them (`ROUND_KEYS` in
tools/reference/stark_vrf_ref.py), and this script imports them from it.

rust/src/ct/poseidon.rs runs the same permutation with one constant per partial round instead
of three. In a partial round the S-box leaves s_0 and s_1 alone, so their keys can be added
after it instead of before: they then go through the mix, which adds M (k_0, k_1, 0) to the
next round's state, so they join the next round's keys. Carried from round 4 to round 86, the
keys are K'[4] = K[4] and K'[r + 1] = K[r + 1] + M (K'[r][0], K'[r][1], 0), and the constants
are:
- rounds 0 to 3 (full): K[r][0], K[r][1], K[r][2] (12 constants);
- rounds 4 to 86 (partial): K'[r][2] (83 constants);
- rounds 87 to 90 (full): K'[87][0], K'[87][1], K'[87][2], then K[r][0..2] for r = 88 to 90
  (12 constants).

Before it prints or checks anything, the script runs the permutation in that form, as the Rust
code does, and requires it to equal the reference's `permute` (the 91 rounds as section 3.1
states them) on a few states, the spec's check value pi(9, 11, 2) among them.

Python 3 standard library only. From anywhere:
  python3 -I tools/poseidon_constants.py           print the Rust table (`RC_HEX`)
  python3 -I tools/poseidon_constants.py --check   exit 1 unless rust/src/ct/poseidon.rs holds
                                                   exactly that table
"""

from __future__ import annotations

import os
import re
import sys
from typing import List, Sequence

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "reference"))  # -I leaves it off sys.path
sys.dont_write_bytecode = True  # no __pycache__ in the tree

import stark_vrf_ref as ref  # noqa: E402

P = ref.P
FRONT = ref.FULL_ROUNDS_FRONT  # rounds 0 to 3 are full
BACK = ref.FULL_ROUNDS_BACK_START  # rounds 87 to 90 are full
COUNT = 3 * FRONT + (BACK - FRONT) + 3 * (ref.ROUNDS - BACK)  # 107

RUST_FILE = os.path.join(HERE, "..", "rust", "src", "ct", "poseidon.rs")
TABLE_RE = re.compile(r"^const RC_HEX: \[&str; (\d+)\] = \[\n(.*?)^\];\n", re.M | re.S)


def mix(s0: int, s1: int, s2: int) -> List[int]:
    """M (s_0, s_1, s_2), the mix of section 3.1."""
    return [(3 * s0 + s1 + s2) % P, (s0 - s1 + s2) % P, (s0 + s1 - 2 * s2) % P]


def derive() -> List[int]:
    """The constants, in the order of rust/src/ct/poseidon.rs's `RC_HEX`."""
    keys = ref.ROUND_KEYS
    out: List[int] = []
    for r in range(FRONT):
        out += keys[r]
    carry = [0, 0, 0]
    for r in range(FRONT, BACK):
        k = [(keys[r][j] + carry[j]) % P for j in range(3)]
        out.append(k[2])
        carry = mix(k[0], k[1], 0)
    out += [(keys[BACK][j] + carry[j]) % P for j in range(3)]
    for r in range(BACK + 1, ref.ROUNDS):
        out += keys[r]
    assert len(out) == COUNT
    return out


def permute_optimized(state: Sequence[int], rc: Sequence[int]) -> List[int]:
    """The permutation as rust/src/ct/poseidon.rs's `permute` runs it, on the constants rc."""
    s = list(state)
    i = 0
    for r in range(ref.ROUNDS):
        if r < FRONT or r >= BACK:
            s = mix(*[pow((s[j] + rc[i + j]) % P, 3, P) for j in range(3)])
            i += 3
        else:
            s[2] = pow((s[2] + rc[i]) % P, 3, P)
            s = mix(*s)
            i += 1
    assert i == len(rc)
    return s


def self_test(rc: Sequence[int]) -> None:
    """The optimized form equals the reference's 91 rounds, on the spec's check input and more."""
    states = [(9, 11, 2), (0, 0, 0), (1, 2, 3), (P - 1, P - 2, P - 3)]
    states += [tuple(ref.round_key(1000 + r, j) for j in range(3)) for r in range(4)]
    for s in states:
        if permute_optimized(s, rc) != list(ref.permute(s)):
            sys.exit(f"the optimized permutation differs from the reference on {s}")


def rust_table(rc: Sequence[int]) -> str:
    lines = [f"const RC_HEX: [&str; {len(rc)}] = ["]
    lines += [f'    "{v:x}",' for v in rc]
    lines.append("];")
    return "\n".join(lines) + "\n"


def check(rc: Sequence[int]) -> int:
    with open(RUST_FILE, encoding="utf-8") as f:
        src = f.read()
    found = TABLE_RE.findall(src)
    if len(found) != 1:
        print(f"{RUST_FILE}: expected one `const RC_HEX` table, found {len(found)}")
        return 1
    size, body = found[0]
    literals = re.findall(r'"([^"]*)"', body)
    if int(size) != COUNT or len(literals) != COUNT:
        print(f"RC_HEX: expected {COUNT} constants, found {size} declared, {len(literals)} given")
        return 1
    for i, (lit, want) in enumerate(zip(literals, rc)):
        if re.fullmatch(r"[0-9a-fA-F]{1,64}", lit) is None or int(lit, 16) != want:
            print(f"RC_HEX[{i}] is {lit!r}, the derivation gives {want:x}")
            return 1
    if f"const RC_HEX: [&str; {size}] = [\n{body}];\n" != rust_table(rc):
        print(
            f"RC_HEX: the {COUNT} values are right, but the table is not this script's output: "
            "replace it with `python3 -I tools/poseidon_constants.py`"
        )
        return 1
    print(f"RC_HEX: the {COUNT} constants equal the derivation from the round keys")
    return 0


def main(argv: Sequence[str]) -> int:
    if argv not in ([], ["--check"]):
        print("usage: python3 -I tools/poseidon_constants.py [--check]", file=sys.stderr)
        return 2
    rc = derive()
    self_test(rc)
    if argv:
        return check(rc)
    sys.stdout.write(rust_table(rc))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
