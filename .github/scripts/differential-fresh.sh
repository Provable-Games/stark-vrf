#!/usr/bin/env bash
# The differential corpus (rust/src/differential.rs) for a fresh seed: rewrites
# tools/differential/corpus.json and src/test_suite/differential.cairo in the working tree with
# that seed's corpus, then checks that the Cairo verifier (scarb test) and the reference
# (tools/reference/check_differential.py) give every variant the Rust verifier's result.
#
# Usage: differential-fresh.sh [SEED]   SEED: a u64 (decimal, below 2^64); a random one by
#                                       default.
# Prints the seed first, and with any failure the command that reproduces it. The two corpus
# files are put back as they were when it exits, passing or not, unless
# STARK_VRF_DIFFERENTIAL_KEEP=1 (to look at a failing seed's corpus).
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
seed=${1:-$(od -An -N8 -tu8 /dev/urandom | tr -d ' ')}
if ! [[ $seed =~ ^[0-9]{1,20}$ ]] || ! python3 -I -c 'import sys; sys.exit(int(sys.argv[1]) >= 2**64)' "$seed"; then
  echo "usage: differential-fresh.sh [SEED], SEED a decimal u64, below 2^64 (got: $seed)" >&2
  exit 2
fi
echo "seed: $seed"
files=(tools/differential/corpus.json src/test_suite/differential.cairo)
if [ "${STARK_VRF_DIFFERENTIAL_KEEP:-}" != 1 ]; then
  saved=$(mktemp -d)
  for f in "${files[@]}"; do cp "$root/$f" "$saved/$(basename "$f")"; done
  restore() {
    for f in "${files[@]}"; do cp "$saved/$(basename "$f")" "$root/$f"; done
    rm -rf "$saved"
  }
  trap restore EXIT
fi
fail() {
  echo "::error title=differential corpus::seed $seed: $1." \
    "Reproduce with: bash .github/scripts/differential-fresh.sh $seed"
  exit 1
}
# The files of this checkout, whatever STARK_VRF_DIFFERENTIAL_ROOT says.
STARK_VRF_DIFFERENTIAL_ROOT="$root" STARK_VRF_DIFFERENTIAL_WRITE=1 STARK_VRF_DIFFERENTIAL_SEED="$seed" \
  bash "$root/.github/scripts/cargo-test-ignored.sh" differential::differential_corpus ||
  fail "the Rust generator failed"
bash "$root/.github/scripts/scarb-test.sh" || fail "the Cairo verifier differs from the Rust verifier"
python3 -I "$root/tools/reference/check_differential.py" ||
  fail "the reference differs from the Rust verifier"
echo "ok: the corpus of seed $seed"
