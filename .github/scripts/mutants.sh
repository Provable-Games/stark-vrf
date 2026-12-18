#!/usr/bin/env bash
# Mutation testing of the Rust crate (rust/) with cargo-mutants, under rust/.cargo/mutants.toml:
# every mutant must be caught (or fail to build), outside that file's exclusions.
# The builds use the `mutants` profile of rust/Cargo.toml (dev at opt-level 1, no debug info),
# which mutants.toml selects.
#
# Usage: mutants.sh diff [BASE]   the mutants of the lines of rust/ changed from the merge base
#                                 of BASE and HEAD to HEAD (default HEAD^1: in a pull_request
#                                 run, HEAD is the PR merged into its base, so HEAD^1 is the base;
#                                 in a push run, CI passes the push's previous head)
#        mutants.sh full          every mutant
# MUTANTS_ARGS: more arguments for cargo-mutants, such as --shard 0/8.
# The report goes to target/mutants/mutants.out. Exit status:
# cargo-mutants' (0 if every mutant was caught or unviable, 2 if one was missed, 3 on a
# timeout, 4 if the unmutated tests fail).
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root/rust"
# Cargo can configure these independently. Both must be relative to each worker's
# copy of rust/ or one worker can run a test binary compiled by another.
export CARGO_TARGET_DIR=target CARGO_BUILD_BUILD_DIR=target
# Keep reports outside the tree copied by cargo-mutants.
out="$root/target/mutants"
mkdir -p "$out"
# The vector tests read vectors/ecvrf-v1.json through rust/vectors/, a symlink out of rust/,
# which cargo-mutants' copy of rust/ doesn't carry: give them its path.
export STARK_VRF_VECTORS="$root/vectors/ecvrf-v1.json"
read -r -a extra <<<"${MUTANTS_ARGS:-}"
case "${1:-}" in
  diff)
    base=${2:-HEAD^1}
    # Paths relative to rust/, the tree cargo-mutants mutates: a diff from the repository root
    # names rust/src/..., which matches no mutant, and the run would pass having tested nothing.
    # From the merge base (three dots): a BASE that has moved on since the branch left it, such
    # as origin/main locally, doesn't bring its own later changes in, reversed.
    git diff --relative "$base...HEAD" -- . >"$out/changes.diff"
    echo "rust/ files changed from the merge base of $base: $(git diff --relative --name-only "$base...HEAD" -- . | tr '\n' ' ')"
    cargo mutants --in-diff "$out/changes.diff" --output "$out" "${extra[@]}"
    ;;
  full)
    cargo mutants --output "$out" "${extra[@]}"
    ;;
  *)
    echo "usage: mutants.sh diff [BASE] | full" >&2
    exit 2
    ;;
esac
