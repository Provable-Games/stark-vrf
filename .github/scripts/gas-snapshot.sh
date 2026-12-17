#!/usr/bin/env bash
# Runs `scarb test` (through scarb-test.sh) and compares the gas estimates of the `gas_*` tests (one call each, and their
# shared setup alone in `gas_setup`; src/test_suite/test_gas.cairo) and of README's vector
# (`tests::ecvrf_verify`) with .gas-snapshot.
#
#   bash .github/scripts/gas-snapshot.sh            check (CI's `cairo` job)
#   bash .github/scripts/gas-snapshot.sh --update   rewrite .gas-snapshot
#
# cairo-test's estimates are deterministic for one compiler but differ between compilers, so the
# snapshot is for the Scarb version in .tool-versions only.
set -euo pipefail

cd "$(dirname "$0")/../.."
snapshot=.gas-snapshot
update_command="bash .github/scripts/gas-snapshot.sh --update"

case "${1:-}" in
  "") update=false ;;
  --update) update=true ;;
  *) echo "usage: $0 [--update]" >&2; exit 2 ;;
esac

want=$(awk '$1 == "scarb" { print $2 }' .tool-versions)
have=$(scarb --version | awk 'NR == 1 { print $2 }')
if [ "$have" != "$want" ]; then
  echo "::error::.gas-snapshot is for Scarb $want (.tool-versions), not $have."
  exit 1
fi

log=$(mktemp)
measured=$(mktemp)
trap 'rm -f "$log" "$measured"' EXIT

# `scarb test`, which also checks that the differential corpus's tests ran. pipefail: a failing
# test fails the script here, whatever tee returns.
bash .github/scripts/scarb-test.sh 2>&1 | tee "$log"

# "test <path> ... ok (gas usage est.: <n>)" becomes "<path> <n>", without color codes.
sed -E 's/\x1b\[[0-9;]*m//g' "$log" \
  | sed -nE 's/^test (stark_vrf::(tests::ecvrf_verify|test_suite::test_gas::gas_[a-z0-9_]+)) \.\.\. ok \(gas usage est\.: ([0-9]+)\)$/\1 \3/p' \
  | LC_ALL=C sort >"$measured"
if [ ! -s "$measured" ]; then
  echo "::error::No gas estimates found in the output of scarb test."
  exit 1
fi

if "$update"; then
  cp "$measured" "$snapshot"
  echo "Wrote $snapshot."
elif ! diff -u "$snapshot" "$measured"; then
  echo "::error::The gas estimates differ from $snapshot. If the change is intended, run: $update_command"
  exit 1
else
  echo "Gas estimates match $snapshot."
fi
