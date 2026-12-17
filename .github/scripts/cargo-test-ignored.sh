#!/usr/bin/env bash
# Runs one ignored test of the Rust crate's library, by its exact name, and fails unless it
# ran and passed: `cargo test` passes when its filter matches no test, as it would after a
# rename.
#
# Usage: cargo-test-ignored.sh NAME [CARGO-TEST-ARGS...]   for example
#   cargo-test-ignored.sh differential::differential_corpus
#   cargo-test-ignored.sh vectors::digest_of_10000_proofs --release
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
name=$1
shift
log=$(mktemp)
trap 'rm -f "$log"' EXIT
(cd "$root/rust" && cargo test --locked --lib "$@" -- --ignored --exact "$name" --nocapture) 2>&1 |
  tee "$log"
if ! grep -q '^test result: ok\. 1 passed;' "$log"; then
  echo "FAIL: the test $name did not run (renamed, or no longer ignored?)" >&2
  exit 1
fi
