#!/usr/bin/env bash
# The dudect timing tests (rust/ct-tests/src/bin/dudect.rs), advisory: the check of the timed
# binary's assembly and the harness's self-test, then, with bounded samples, the classes of the secret key (key construction and
# prove), of alpha's value (prove) and of the map's input, the A/A run (the noise floor) and the
# positive controls (arkworks' variable-time code, which must show).
#
# Usage: dudect.sh            CT_SCALE (unset or empty: 1) scales every class's sample count:
#                             a decimal number in (0, 100] (dudect.rs's MAX_SCALE), written
#                             as Rust reads it (ASCII digits, an optional `+`, point and
#                             exponent: no `_`, space, `inf` or `nan`), or the script exits 2
#                             before it builds anything.
# Writes dudect.log and dudect.md (the results as a Markdown table) into OUT (default: the
# current directory), and the table to $GITHUB_STEP_SUMMARY when it is set. A constant-time
# class with |t| > 4.5 is a warning (an annotation in Actions); an A/A run (the noise floor) is
# informational, never a warning. The exit status is the harness's: 1 if a constant-time class
# has |t| > 10, a control isn't detected, or a statistic is undefined. A crop whose times are
# all one value in both classes is an "equal crop": it is reported and gives no t, and a test
# whose crops are all equal (or none has enough samples) is undefined, unless its classes are
# each constant at a different value: that infinite |t| is a leak, and takes precedence over
# undefined (rust/ct-tests/src/bin/dudect.rs explains the rules). The build is for the host's
# triple, named (--target), so that a CARGO_BUILD_TARGET or a configured build.target doesn't
# move the binary and its assembly away from where this reads them.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
out=$(mkdir -p "${OUT:-.}" && cd "${OUT:-.}" && pwd)
# This run's results only: a previous run's must not stand in for one that stops early, even
# before it checks its arguments.
rm -f "$out/dudect.log" "$out/dudect.md"
# The scale, checked as the harness checks it (parse_scale), before anything is built.
scale=${CT_SCALE:-1}
if ! [[ $scale =~ ^[0123456789.eE+-]+$ ]] ||
  ! python3 -I -c 'import sys; v = float(sys.argv[1]); sys.exit(not 0 < v <= 100)' "$scale" 2>/dev/null; then
  echo "usage: CT_SCALE must be a decimal number in (0, 100] (got: $scale)" >&2
  exit 2
fi
check="$root/.github/scripts/ct_asm_check.py"
cd "$root/rust/ct-tests"
# From the crate, so that rustup takes the toolchain of rust/rust-toolchain.toml.
target=$(rustc -vV | sed -n 's/^host: //p')
metadata=$(cargo metadata --locked --format-version 1 --no-deps)
build_dir=$(python3 -I "$check" --build-dir <<<"$metadata")
bin="$(python3 -I -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])' \
  <<<"$metadata")/$target/release/dudect"
# The binary that is timed, with its assembly from the same compilation (one codegen unit, as
# ct-asm-check.sh builds it on every PR): each of its timed windows must hold its timed call.
find "$build_dir/$target/release" -name 'dudect*.s' -delete 2>/dev/null || true
touch src/bin/dudect.rs
cargo rustc --locked --release --bin dudect --target "$target" -- --emit asm -C codegen-units=1
mapfile -t asm < <(find "$build_dir/$target/release" -name 'dudect*.s')
if [ "${#asm[@]}" -ne 1 ]; then
  echo "FAIL: expected one assembly file of dudect, found ${#asm[@]}: ${asm[*]}" >&2
  exit 1
fi
python3 -I "$check" --dudect "${target%%-*}" "${asm[0]}"
"$bin" --self-test
# One core for steadier times: the highest this process may run on (CPU numbers, not a count:
# a container's set can be sparse).
core=$(python3 -I -c 'import os; print(max(os.sched_getaffinity(0)))')
status=0
CT_SCALE=$scale CT_REPORT="$out/dudect.md" taskset -c "$core" \
  "$bin" key prove_key prove_alpha map prove_aa control | tee "$out/dudect.log" || status=$?
# Warnings are constant-time classes' (an A/A run's verdict is "noise", never "warning").
grep -E ' warning$' "$out/dudect.log" | sed 's/  */ /g; s/^/::warning title=dudect::/' || true
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "## dudect, $(uname -m), CT_SCALE=$scale"
    if [ -s "$out/dudect.md" ]; then cat "$out/dudect.md"; else echo "No results: the harness stopped (exit $status)."; fi
  } >>"$GITHUB_STEP_SUMMARY"
fi
exit "$status"
