#!/usr/bin/env bash
# Runs `scarb test` (the scarb on PATH) at the repository root, then fails unless the
# differential corpus's tests ran and passed: corpus_shape and one differential_K for each
# chunk of src/test_suite/differential.cairo. A test module that is deleted, or no longer
# declared, would otherwise leave `scarb test` passing with the corpus unchecked.
# It tests this checkout's package, whatever the environment says: SCARB_MANIFEST_PATH and
# SCARB_TARGET_DIR (which `scarb run` sets for its scripts) would point scarb at another one.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
unset SCARB_MANIFEST_PATH SCARB_TARGET_DIR
log=$(mktemp)
plain=$(mktemp)
trap 'rm -f "$log" "$plain"' EXIT
# pipefail: a failing test fails the script here, whatever tee returns.
scarb --manifest-path "$root/Scarb.toml" test 2>&1 | tee "$log"
# Without color codes, in a file: `grep -q` in a pipe exits at its first match, and the writer's
# SIGPIPE would then fail the pipe under pipefail.
sed -E 's/\x1b\[[0-9;]*m//g' "$log" >"$plain"
# The chunks: CHUNK_VARIANTS's length.
chunks=$(sed -nE 's/^pub const CHUNK_VARIANTS: \[usize; ([0-9]+)\].*/\1/p' src/test_suite/differential.cairo)
if [ -z "$chunks" ]; then
  echo "::error::src/test_suite/differential.cairo has no CHUNK_VARIANTS."
  exit 1
fi
want=(corpus_shape)
for ((k = 0; k < chunks; k++)); do want+=("differential_$k"); done
missing=()
for t in "${want[@]}"; do
  grep -qE "^test stark_vrf::test_suite::test_differential::$t \.\.\. ok" "$plain" || missing+=("$t")
done
if [ "${#missing[@]}" -ne 0 ]; then
  echo "::error::The differential corpus's tests did not run: ${missing[*]} (src/test_suite.cairo must declare mod differential and mod test_differential)."
  exit 1
fi
echo "The differential corpus's ${#want[@]} tests ran and passed."
