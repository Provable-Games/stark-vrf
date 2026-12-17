#!/usr/bin/env python3
"""Mutation testing of the Cairo verifier: each curated mutation of src/ecvrf.cairo must make
`scarb test` fail.

    python3 -I tools/cairo-mutations/run.py                 every mutation
    python3 -I tools/cairo-mutations/run.py --only ID ...   some of them
    python3 -I tools/cairo-mutations/run.py --list          list them
    options: --scarb PATH (default: scarb on PATH), --timeout SECONDS (per command, default 600)

The runner never writes to the repository: it copies the package (Scarb.toml, Scarb.lock,
.tool-versions, README.md and src/, as they are on disk) into a new temporary directory (under
$TMPDIR), runs everything there, and deletes the copy at the end, also on an error, Ctrl-C or
SIGTERM. In the copy, the unmutated suite must pass first. Then, for each mutation alone:
apply its edits (each `old` text must occur exactly once), run `scarb build`, then `scarb test`,
and restore the copy's file. A mutation is
- caught: it compiles and at least one test fails (the failing tests are listed);
- survived: it compiles and every test passes, so no test pins the behaviour it changes;
- invalid: it doesn't compile (the mutation list is out of date with the source);
- timeout: scarb build or scarb test ran past --timeout; its partial output is ignored.
scarb gets the copy's manifest (--manifest-path), and runs without SCARB_MANIFEST_PATH and
SCARB_TARGET_DIR, which `scarb run` sets and which would point it back at the repository.

Exit status: 0 if every mutation was caught, 1 otherwise, 2 for a usage or setup error.
Python 3 standard library only.
"""

import argparse
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
ECVRF = "src/ecvrf.cairo"
# What scarb needs to build and test the package (the manifest names README.md), copied into
# the scratch directory.
PACKAGE_FILES = ("Scarb.toml", "Scarb.lock", ".tool-versions", "README.md")
PACKAGE_DIRS = ("src",)


def m(id_, description, *edits, file=ECVRF):
    return {"id": id_, "description": description, "file": file, "edits": list(edits)}


# Each mutation is a fault the tests must catch. Edits are (old, new), applied in order.
MUTATIONS = [
    # --- The check order and the error of each check (section 12) ---
    m(
        "order-gamma-before-key",
        "check Gamma before the public key",
        (
            "        let neg_pk = neg_point(pk).ok_or(Error::InvalidPublicKey)?;\n"
            "        // 2. Gamma is a valid point.\n"
            "        let neg_gamma = neg_point(gamma).ok_or(Error::InvalidPoint)?;\n",
            "        let neg_gamma = neg_point(gamma).ok_or(Error::InvalidPoint)?;\n"
            "        let neg_pk = neg_point(pk).ok_or(Error::InvalidPublicKey)?;\n",
        ),
    ),
    m(
        "order-hint-before-key",
        "compute H (and check the hint) before checking the key",
        (
            "        // 1. Y is a valid point (-Y is what U needs).\n",
            "        let h = map_to_curve_nz(hash_to_field(pk, alpha), sqrt_ratio_hint)\n"
            "            .ok_or(Error::InvalidHint)?;\n",
        ),
        (
            "        // 4. H, from u and the canonical hint.\n"
            "        let h = map_to_curve_nz(hash_to_field(pk, alpha), sqrt_ratio_hint)\n"
            "            .ok_or(Error::InvalidHint)?;\n",
            "",
        ),
    ),
    m(
        "order-scalar-after-hint",
        "check s < n after the hint",
        (
            "        if !scalar_below_n(s) {\n"
            "            return Result::Err(Error::InvalidScalar);\n"
            "        }\n",
            "",
        ),
        (
            "            .ok_or(Error::InvalidHint)?;\n",
            "            .ok_or(Error::InvalidHint)?;\n"
            "        if !scalar_below_n(s) {\n"
            "            return Result::Err(Error::InvalidScalar);\n"
            "        }\n",
        ),
    ),
    m(
        "error-key-is-invalid-point",
        "an invalid key gives InvalidPoint",
        ("neg_point(pk).ok_or(Error::InvalidPublicKey)", "neg_point(pk).ok_or(Error::InvalidPoint)"),
    ),
    m(
        "error-gamma-is-invalid-public-key",
        "an invalid Gamma gives InvalidPublicKey",
        (
            "neg_point(gamma).ok_or(Error::InvalidPoint)",
            "neg_point(gamma).ok_or(Error::InvalidPublicKey)",
        ),
    ),
    m(
        "error-scalar-is-invalid-hint",
        "s >= n gives InvalidHint",
        (
            "return Result::Err(Error::InvalidScalar);",
            "return Result::Err(Error::InvalidHint);",
        ),
    ),
    m(
        "error-hint-is-proof-error",
        "a wrong hint gives ProofVerificationError (as the unversioned try_verify did)",
        (".ok_or(Error::InvalidHint)?;", ".ok_or(Error::ProofVerificationError)?;"),
    ),
    m(
        "error-u-infinity-is-invalid-point",
        "U = O gives InvalidPoint (PointAtInfinity before the suite)",
        (
            "mul_sub(s, *vrf.g, c, neg_pk).ok_or(Error::ProofVerificationError)",
            "mul_sub(s, *vrf.g, c, neg_pk).ok_or(Error::InvalidPoint)",
        ),
    ),
    m(
        "error-v-infinity-is-invalid-point",
        "V = O gives InvalidPoint (PointAtInfinity before the suite)",
        (
            "mul_sub(s, h, c, neg_gamma).ok_or(Error::ProofVerificationError)",
            "mul_sub(s, h, c, neg_gamma).ok_or(Error::InvalidPoint)",
        ),
    ),
    # --- s < n (section 19's u128 form) ---
    m(
        "scalar-check-dropped",
        "no s < n check",
        (
            "        if !scalar_below_n(s) {\n"
            "            return Result::Err(Error::InvalidScalar);\n"
            "        }\n",
            "",
        ),
    ),
    m(
        "scalar-bound-strict",
        "compare with > instead of >= (rejects s = 0)",
        ("Option::Some(d) => d >= P_MINUS_N,", "Option::Some(d) => d > P_MINUS_N,"),
    ),
    m(
        "scalar-bound-minus-one",
        "the bound p - n moved down by one (accepts s = p - 1)",
        ("Option::Some(d) => d >= P_MINUS_N,", "Option::Some(d) => d >= P_MINUS_N - 1,"),
    ),
    # The bound moves with the subtrahend (p - (n + 1) and p - (n - 1)), so that each of these
    # two differs from s < n at its one boundary value and nowhere else.
    m(
        "scalar-n-plus-one",
        "compare s with n + 1 (accepts s = n, and only it)",
        ("(s - stark_curve::ORDER).try_into()", "(s - stark_curve::ORDER - 1).try_into()"),
        ("Option::Some(d) => d >= P_MINUS_N,", "Option::Some(d) => d >= P_MINUS_N - 1,"),
    ),
    m(
        "scalar-n-minus-one",
        "compare s with n - 1 (rejects s = n - 1, and only it)",
        ("(s - stark_curve::ORDER).try_into()", "(s - stark_curve::ORDER + 1).try_into()"),
        ("Option::Some(d) => d >= P_MINUS_N,", "Option::Some(d) => d >= P_MINUS_N + 1,"),
    ),
    m(
        "scalar-fits-u128-only",
        "s >= n whenever (s - n) mod p fits in a u128, without the comparison",
        ("Option::Some(d) => d >= P_MINUS_N,", "Option::Some(_d) => false,"),
    ),
    # --- Valid edges: any c (section 9) and any s in [0, n) (section 12, step 3) ---
    # A verifier that refused one of them would reject valid proofs, which the suite's hash
    # makes only with negligible probability, so no proof vector has them.
    m(
        "reject-challenge-0",
        "refuse a challenge of 0",
        (
            "        // 5. U = s*G - c*Y.\n",
            "        if c == 0 {\n"
            "            return Result::Err(Error::ProofVerificationError);\n"
            "        }\n"
            "        // 5. U = s*G - c*Y.\n",
        ),
    ),
    m(
        "reject-challenge-at-or-above-n",
        "refuse a challenge at or above n",
        (
            "        // 5. U = s*G - c*Y.\n",
            "        if !scalar_below_n(c) {\n"
            "            return Result::Err(Error::ProofVerificationError);\n"
            "        }\n"
            "        // 5. U = s*G - c*Y.\n",
        ),
    ),
    m(
        "reject-response-0",
        "refuse s = 0, as a failed proof",
        (
            "        // 5. U = s*G - c*Y.\n",
            "        if s == 0 {\n"
            "            return Result::Err(Error::ProofVerificationError);\n"
            "        }\n"
            "        // 5. U = s*G - c*Y.\n",
        ),
    ),
    m(
        "reject-response-n-minus-one",
        "refuse s = n - 1, as a failed proof",
        (
            "        // 5. U = s*G - c*Y.\n",
            "        if s == stark_curve::ORDER - 1 {\n"
            "            return Result::Err(Error::ProofVerificationError);\n"
            "        }\n"
            "        // 5. U = s*G - c*Y.\n",
        ),
    ),
    # --- The hint (sections 6.2 and 6.3) ---
    m(
        "hint-sign-flipped",
        "require sgn0(y) != sgn0(u)",
        ("if u_256.low % 2 != y_256.low % 2 {", "if u_256.low % 2 == y_256.low % 2 {"),
    ),
    m(
        "hint-sign-dropped",
        "accept either sign of the hint",
        (
            "    if u_256.low % 2 != y_256.low % 2 {\n        return Option::None;\n    }\n",
            "",
        ),
    ),
    m(
        "hint-sign-negated",
        "negate y when the signs differ, accepting either hint (as before the suite)",
        (
            "    if u_256.low % 2 != y_256.low % 2 {\n        return Option::None;\n    }\n",
            "    let y = if u_256.low % 2 == y_256.low % 2 {\n        y\n    } else {\n        -y\n    };\n",
        ),
    ),
    m(
        "sgn0-of-the-high-limb",
        "sgn0(u) from the high u128 limb",
        ("if u_256.low % 2 != y_256.low % 2 {", "if u_256.high % 2 != y_256.low % 2 {"),
    ),
    m(
        "map-second-branch-dropped",
        "accept only hint^2 = N / D",
        (
            "    } else if h2d == Z * num {\n        (tv1 * tv3, tv1 * u * hint)\n    } else {\n",
            "    } else {\n",
        ),
    ),
    m(
        "map-second-branch-y-without-u",
        "y = tv1 * hint in the second branch",
        ("(tv1 * tv3, tv1 * u * hint)", "(tv1 * tv3, tv1 * hint)"),
    ),
    m(
        "map-second-branch-x1",
        "x = x1 in the second branch",
        ("(tv1 * tv3, tv1 * u * hint)", "(tv3, tv1 * u * hint)"),
    ),
    m(
        "map-exceptional-case-dropped",
        "tv4 = -tv2 also at u = 0",
        (
            "    let tv4 = if tv2.is_zero() {\n        Z\n    } else {\n        -tv2\n    };\n",
            "    let tv4 = -tv2;\n",
        ),
    ),
    # --- U, V and the challenge (sections 9 and 12) ---
    m(
        "negate-the-scalar-not-the-point",
        "U = s*G + (p - c)*Y: add_mul(-c, Y) instead of negating Y",
        ("EcPointImpl::new_nz(p.x, -p.y)", "EcPointImpl::new_nz(p.x, p.y)"),
        ("st.add_mul(c, neg_q);", "st.add_mul(-c, neg_q);"),
    ),
    m(
        "point-not-negated",
        "U = s*G + c*Y",
        ("EcPointImpl::new_nz(p.x, -p.y)", "EcPointImpl::new_nz(p.x, p.y)"),
    ),
    m(
        "v-with-g",
        "V = s*G - c*Gamma",
        ("mul_sub(s, h, c, neg_gamma)", "mul_sub(s, *vrf.g, c, neg_gamma)"),
    ),
    m(
        "challenge-mod-n",
        "compare c with c' mod n",
        (
            "    c == c_prime\n",
            "    let a: u256 = c.into();\n    let b: u256 = c_prime.into();\n    let n: u256 = stark_curve::ORDER.into();\n    a % n == b % n\n",
        ),
    ),
    m(
        "challenge-mod-n-in-verify",
        "verify compares c with c' mod n, below which challenge_matches stays exact",
        (
            "        if !challenge_matches(c, c_prime) {\n",
            "        let a: u256 = c.into();\n"
            "        let b: u256 = c_prime.into();\n"
            "        let n: u256 = stark_curve::ORDER.into();\n"
            "        if a % n != b % n {\n",
        ),
    ),
    m(
        "u-identity-goes-on",
        "U = O is not rejected: G stands in for it, and step 7 decides",
        (
            "        let u = mul_sub(s, *vrf.g, c, neg_pk).ok_or(Error::ProofVerificationError)?;\n",
            "        let u = match mul_sub(s, *vrf.g, c, neg_pk) {\n"
            "            Option::Some(u) => u,\n"
            "            Option::None => *vrf.g,\n"
            "        };\n",
        ),
    ),
    m(
        "v-identity-goes-on",
        "V = O is not rejected: H stands in for it, and step 7 decides",
        (
            "        let v = mul_sub(s, h, c, neg_gamma).ok_or(Error::ProofVerificationError)?;\n",
            "        let v = match mul_sub(s, h, c, neg_gamma) {\n"
            "            Option::Some(v) => v,\n"
            "            Option::None => h,\n"
            "        };\n",
        ),
    ),
    m(
        "challenge-check-dropped",
        "no step 7: any c is accepted once U and V are not O",
        (
            "        if !challenge_matches(c, c_prime) {\n"
            "            return Result::Err(Error::ProofVerificationError);\n"
            "        }\n",
            "",
        ),
    ),
    m(
        "challenge-low-limb-only",
        "compare only the low 128 bits of c and c'",
        (
            "    c == c_prime\n",
            "    let a: u256 = c.into();\n    let b: u256 = c_prime.into();\n    a.low == b.low\n",
        ),
    ),
    m(
        "challenge-high-limb-only",
        "compare only the high 124 bits of c and c'",
        (
            "    c == c_prime\n",
            "    let a: u256 = c.into();\n    let b: u256 = c_prime.into();\n    a.high == b.high\n",
        ),
    ),
    m(
        "challenge-swaps-h",
        "the challenge hashes H as (y, x)",
        ("hades_permutation(s0 + pk.y, s1 + h.x, s2)", "hades_permutation(s0 + pk.y, s1 + h.y, s2)"),
        ("hades_permutation(s0 + h.y, s1 + gamma.x, s2)", "hades_permutation(s0 + h.x, s1 + gamma.x, s2)"),
    ),
    m(
        "challenge-pad-in-s0",
        "the challenge's last block pads into s0",
        ("hades_permutation(s0 + v.y, s1 + 1, s2)", "hades_permutation(s0 + v.y + 1, s1, s2)"),
    ),
    # --- The DSTs and the other hashes (sections 4, 6.1 and 10) ---
    m(
        "dst-h2c",
        "a wrong DST_H2C",
        (
            "DST_H2C: felt252 = 0x45435652462d535441524b2d504f534549444f4e2d535357552d563101;",
            "DST_H2C: felt252 = 0x45435652462d535441524b2d504f534549444f4e2d535357552d563201;",
        ),
    ),
    m(
        "dst-challenge",
        "a wrong DST_CHALLENGE",
        (
            "0x45435652462d535441524b2d504f534549444f4e2d535357552d563102;",
            "0x45435652462d535441524b2d504f534549444f4e2d535357552d563202;",
        ),
    ),
    m(
        "dst-beta",
        "a wrong DST_BETA",
        (
            "DST_BETA: felt252 = 0x45435652462d535441524b2d504f534549444f4e2d535357552d563103;",
            "DST_BETA: felt252 = 0x45435652462d535441524b2d504f534549444f4e2d535357552d563203;",
        ),
    ),
    m(
        "dst-nonce",
        "a wrong DST_NONCE (the verifier doesn't use it; the tests check it)",
        (
            "DST_NONCE: felt252 = 0x45435652462d535441524b2d504f534549444f4e2d535357552d563104;",
            "DST_NONCE: felt252 = 0x45435652462d535441524b2d504f534549444f4e2d535357552d563204;",
        ),
    ),
    m(
        "h2c-key-swapped",
        "u hashes the key as (y, x)",
        ("hades_permutation(DST_H2C, pk.x, 0)", "hades_permutation(DST_H2C, pk.y, 0)"),
        ("(s0 + pk.y, s1, s2)", "(s0 + pk.x, s1, s2)"),
    ),
    m(
        "h2c-drops-an-alpha-element",
        "u skips alpha's first element",
        (
            "    let mut alpha = alpha;\n    loop {\n",
            "    let mut alpha = alpha;\n    let _ = alpha.pop_front();\n    loop {\n",
        ),
    ),
    m(
        "h2c-unversioned-framing",
        "u = Hash(Y.x, Y.y, 1, alpha...), the unversioned framing",
        ("hades_permutation(DST_H2C, pk.x, 0)", "hades_permutation(pk.x, pk.y, 0)"),
        ("(s0 + pk.y, s1, s2)", "(s0 + 1, s1, s2)"),
    ),
    # --- u's framing, two felts per permutation (section 3.2's Hash) ---
    m(
        "h2c-key-y-in-second-lane",
        "pk.y goes into the second rate lane, with alpha's first felt",
        ("(s0 + pk.y, s1, s2)", "(s0, s1 + pk.y, s2)"),
    ),
    m(
        "h2c-pair-in-one-lane",
        "alpha's felt that completes a pair goes into the first rate lane too",
        ("hades_permutation(s0, s1 + *a, s2)", "hades_permutation(s0 + *a, s1, s2)"),
    ),
    m(
        "h2c-even-pad-in-second-lane",
        "an even number of felts pads into the second rate lane",
        ("hades_permutation(t0 + 1, t1, t2)", "hades_permutation(t0, t1 + 1, t2)"),
    ),
    m(
        "h2c-even-without-the-pad-block",
        "an even number of felts ends without the pad's permutation",
        (
            "                        let (u, _, _) = hades_permutation(t0 + 1, t1, t2);\n"
            "                        break u;\n",
            "                        break t0;\n",
        ),
    ),
    m(
        "h2c-odd-pad-in-first-lane",
        "an odd number of felts pads into the first rate lane",
        ("hades_permutation(s0, s1 + 1, s2)", "hades_permutation(s0 + 1, s1, s2)"),
    ),
    m(
        "h2c-odd-without-the-pad",
        "an odd number of felts ends without the pad",
        ("hades_permutation(s0, s1 + 1, s2)", "hades_permutation(s0, s1, s2)"),
    ),
    m(
        "beta-hashes-u",
        "beta hashes U instead of Gamma",
        ("Result::Ok(proof_to_hash(gamma))", "Result::Ok(proof_to_hash(point_of(u)))"),
    ),
    m(
        "beta-swaps-gamma",
        "beta hashes Gamma as (y, x)",
        ("hades_permutation(DST_BETA, gamma.x, 0)", "hades_permutation(DST_BETA, gamma.y, 0)"),
        ("hades_permutation(s0 + gamma.y, s1 + 1, s2)", "hades_permutation(s0 + gamma.x, s1 + 1, s2)"),
    ),
    # --- hash_to_curve's own key check ---
    m(
        "hash-to-curve-no-key-check",
        "hash_to_curve accepts any key",
        (
            "    if !on_curve(pk) {\n        return Result::Err(Error::InvalidPublicKey);\n    }\n",
            "",
        ),
    ),
    m(
        "hash-to-curve-key-check-after-hint",
        "hash_to_curve checks the key only when the hint fails",
        (
            "    if !on_curve(pk) {\n        return Result::Err(Error::InvalidPublicKey);\n    }\n",
            "",
        ),
        (
            "        Option::None => Result::Err(Error::InvalidHint),\n",
            "        Option::None => if !on_curve(pk) {\n"
            "            Result::Err(Error::InvalidPublicKey)\n"
            "        } else {\n"
            "            Result::Err(Error::InvalidHint)\n"
            "        },\n",
        ),
    ),
    m(
        "on-curve-without-a",
        "the key check drops the x term (A = 1)",
        ("p.y * p.y == (p.x * p.x + 1) * p.x + B", "p.y * p.y == p.x * p.x * p.x + B"),
    ),
]

FAILED_TEST = re.compile(r"^test (\S+) \.\.\. fail", re.MULTILINE)
ANSI = re.compile(r"\x1b\[[0-9;]*m")


class Abort(Exception):
    pass


# While `run` starts a process, a SIGTERM or SIGINT is only recorded: raised there, it would
# unwind out of Popen after the process started but before `run` holds it in the region that
# kills its group, leaving scarb to write into a copy that is then deleted. `run` raises it
# once it does.
deferring = False
deferred = None


def on_signal(signum, _frame):
    global deferred
    if deferring:
        deferred = signum
        return
    raise Abort(f"signal {signum}")


def kill_group(p):
    """Kills p and every process it started (scarb runs its compiler and test runner as
    children), so that none of them writes to the scratch copy after it is deleted."""
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


# Variables that would point scarb at another package or target directory (`scarb run` sets
# them for its scripts): the children must build and test the scratch copy, and only there.
SCARB_ENV_DROPPED = ("SCARB_MANIFEST_PATH", "SCARB_TARGET_DIR")


def run(cmd, cwd, timeout):
    """Runs cmd in cwd, in a process group of its own, without SCARB_ENV_DROPPED.

    Returns (status, output): status is "passed", "failed" or "timeout". A timed-out
    command's partial output is never read as a result.
    """
    global deferring, deferred
    env = {k: v for k, v in os.environ.items() if k not in SCARB_ENV_DROPPED}
    deferring = True
    try:
        p = subprocess.Popen(
            cmd,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
    except BaseException:
        # No process to stop. A signal that came meanwhile is still an interruption.
        deferring = False
        if deferred is not None:
            raise Abort(f"signal {deferred}") from None
        raise
    try:
        deferring = False
        if deferred is not None:
            raise Abort(f"signal {deferred}")
        try:
            out, _ = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            # Inside the outer try: a signal from here on still reaches the kill below.
            kill_group(p)
            out, _ = p.communicate()
            return "timeout", ANSI.sub("", out)
    except BaseException:
        kill_group(p)
        p.wait()
        raise
    return ("passed" if p.returncode == 0 else "failed"), ANSI.sub("", out)


def mutate(text, edits, id_):
    for old, new in edits:
        count = text.count(old)
        if count != 1:
            raise ValueError(f"{id_}: an edit's old text occurs {count} times, not once: {old!r}")
        text = text.replace(old, new)
    return text


def main(argv):
    ap = argparse.ArgumentParser(description="Mutation testing of the Cairo verifier.")
    ap.add_argument("--scarb", default="scarb")
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--only", nargs="+", metavar="ID")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args(argv)

    ids = [x["id"] for x in MUTATIONS]
    if len(set(ids)) != len(ids):
        print("error: duplicate mutation ids", file=sys.stderr)
        return 2
    if args.list:
        for x in MUTATIONS:
            print(f"{x['id']:40} {x['description']}")
        return 0
    selected = MUTATIONS
    if args.only:
        unknown = sorted(set(args.only) - set(ids))
        if unknown:
            print(f"error: unknown mutation ids: {', '.join(unknown)}", file=sys.stderr)
            return 2
        selected = [x for x in MUTATIONS if x["id"] in args.only]

    files = sorted({x["file"] for x in selected})
    # scarb runs in the scratch directory: resolve it from here first (a relative --scarb).
    found = shutil.which(args.scarb)
    if found is None:
        print(f"error: scarb not found: {args.scarb}", file=sys.stderr)
        return 2
    scarb = [os.path.abspath(found)]
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    results = []
    work = Path(tempfile.mkdtemp(prefix="cairo-mutations-"))
    try:
        for name in PACKAGE_FILES:
            if (ROOT / name).exists():
                shutil.copy2(ROOT / name, work / name)
        for name in PACKAGE_DIRS:
            shutil.copytree(ROOT / name, work / name)
        # The copy's sources are the ones mutated and restored. Every mutation must apply to
        # them before anything runs.
        originals = {f: (work / f).read_bytes() for f in files}
        try:
            for x in selected:
                mutate(originals[x["file"]].decode("utf-8"), x["edits"], x["id"])
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(f"baseline: scarb test, in a copy of the package ({work}) ...", flush=True)
        scarb = scarb + ["--manifest-path", str(work / "Scarb.toml")]
        status, out = run(scarb + ["test"], work, args.timeout)
        if status != "passed":
            print(out)
            if status == "timeout":
                print(f"error: the unmutated scarb test took over {args.timeout} s", file=sys.stderr)
            else:
                print("error: the unmutated tests fail", file=sys.stderr)
            return 2
        for n, x in enumerate(selected, 1):
            path = work / x["file"]
            start = time.monotonic()
            try:
                path.write_text(mutate(originals[x["file"]].decode("utf-8"), x["edits"], x["id"]))
                status, out = run(scarb + ["build"], work, args.timeout)
                if status == "timeout":
                    verdict, detail = "timeout", f"scarb build took over {args.timeout} s"
                elif status == "failed":
                    verdict, detail = "invalid", "does not compile"
                else:
                    status, out = run(scarb + ["test"], work, args.timeout)
                    failed = FAILED_TEST.findall(out)
                    if status == "timeout":
                        verdict, detail = "timeout", f"scarb test took over {args.timeout} s"
                    elif status == "passed":
                        verdict, detail = "survived", ""
                    elif failed:
                        names = sorted(f.split("::")[-1] for f in failed)
                        verdict, detail = "caught", f"{len(names)} failed: {', '.join(names)}"
                    else:
                        verdict, detail = "invalid", "scarb test failed without a failing test"
            finally:
                path.write_bytes(originals[x["file"]])
            took = time.monotonic() - start
            results.append((x["id"], verdict))
            print(
                f"[{n}/{len(selected)}] {verdict:8} {x['id']} ({took:.0f} s) {detail}".rstrip(),
                flush=True,
            )
    except Abort as e:
        print(f"interrupted ({e})", file=sys.stderr)
        return 2
    finally:
        shutil.rmtree(work, ignore_errors=True)

    caught = sum(1 for _, v in results if v == "caught")
    print(f"\n{caught} of {len(results)} mutations caught.")
    for id_, verdict in results:
        if verdict != "caught":
            print(f"  {verdict}: {id_}")
    return 0 if caught == len(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
