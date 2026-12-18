#!/usr/bin/env bash
# Checks the release assembly of the constant-time code (rust/src/ct/) for conditional
# branches: builds the probes of rust/ct-tests/src/lib.rs with `--emit asm` in the release
# profile, as one codegen unit, and runs ct_asm_check.py on the result. Then checks the dudect
# harness (rust/ct-tests/src/bin/dudect.rs) the same way: each of its timed windows calls the
# operation it times (ct_asm_check.py --dudect).
#
# Usage: ct-asm-check.sh [TARGET]
#   TARGET: an x86_64 or aarch64 Linux target triple, for example
#   aarch64-unknown-linux-gnu; the host by default. No linker for the target is needed, only
#   its standard library on the pinned toolchain: the library is an rlib, and the dudect binary
#   is linked with `true`, since only its assembly is read. rust/rust-toolchain.toml lists
#   aarch64-unknown-linux-gnu, so rustup installs it with the toolchain; for another target,
#   run `rustup target add TARGET` in rust/, where the pin applies.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
crate="$root/rust/ct-tests"
check="$root/.github/scripts/ct_asm_check.py"
# From the crate, so that rustup takes the toolchain of rust/rust-toolchain.toml.
cd "$crate"
target=${1:-$(rustc -vV | sed -n 's/^host: //p')}
arch=${target%%-*}
# The checker reads LLVM's ELF assembly (`.type NAME,@function`), for x86_64 and aarch64.
case "$target" in
  x86_64-*-linux-* | aarch64-*-linux-*) ;;
  *)
    echo "FAIL: only x86_64 and aarch64 Linux targets are supported (got $target);" \
      "pass one, for example aarch64-unknown-linux-gnu" >&2
    exit 1
    ;;
esac
# Cargo writes the assembly into its build directory (`build.build-dir`, which defaults to the
# target directory), wherever the environment (CARGO_TARGET_DIR, CARGO_BUILD_TARGET_DIR,
# CARGO_BUILD_BUILD_DIR) or a configuration file puts it: cargo metadata says where.
build_dir=$(cargo metadata --locked --format-version 1 --no-deps | python3 -I "$check" --build-dir)
# The release profile's output for the target, which this script's builds write: a shared build
# directory's other profiles (a debug build's assembly, for one) are left alone.
asm_dir="$build_dir/$target/release"
# Remove old copies there, and make cargo rerun rustc, which it skips when nothing changed.
find "$asm_dir" \( -name 'ct_tests-*.s' -o -name 'dudect*.s' \) -delete 2>/dev/null || true
touch "$crate/src/lib.rs" "$crate/src/bin/dudect.rs"
cargo rustc --locked --release --lib --target "$target" \
  -- --emit asm -C codegen-units=1
cargo rustc --locked --release --bin dudect --target "$target" \
  -- --emit asm -C codegen-units=1 -C linker=true
# The one assembly file named $1 under the build directory.
one() {
  local files
  mapfile -t files < <(find "$asm_dir" -name "$1")
  if [ "${#files[@]}" -ne 1 ]; then
    echo "FAIL: expected one assembly file $1 under $asm_dir, found ${#files[@]}: ${files[*]}" >&2
    exit 1
  fi
  echo "${files[0]}"
}
lib=$(one 'ct_tests-*.s')
bin=$(one 'dudect*.s')
python3 -I "$check" --self-test
python3 -I "$check" "$arch" "$lib"
python3 -I "$check" --dudect "$arch" "$bin"
