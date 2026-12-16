#!/usr/bin/env bash
# The AI reviewers' tools (pr-review.yml's `setup_script`): Scarb from .tool-versions and the
# Rust toolchain from rust/rust-toolchain.toml, made the default, both added to $GITHUB_PATH.
# The reusable review workflow runs it from the repository root on ubuntu-slim, before any
# review credential is written, and stops it after 2 minutes.
set -euo pipefail

: "${GITHUB_PATH:?GITHUB_PATH is not set: this script is for GitHub Actions}"

# Scarb: the release archive from GitHub, checked against the release's checksums.
version=$(awk '$1 == "scarb" { print $2 }' .tool-versions)
name="scarb-v${version}-$(uname -m)-unknown-linux-gnu"
url="https://github.com/software-mansion/scarb/releases/download/v${version}"
dir="$HOME/.local/share/scarb-install"
mkdir -p "$dir"
(
  cd "$dir"
  curl --proto '=https' --tlsv1.2 -sSfL -o "$name.tar.gz" "$url/$name.tar.gz"
  curl --proto '=https' --tlsv1.2 -sSfL -o checksums.sha256 "$url/checksums.sha256"
  sha256sum --check --ignore-missing checksums.sha256
  tar -xzf "$name.tar.gz"
  rm "$name.tar.gz"
)
echo "$dir/$name/bin" >>"$GITHUB_PATH"
"$dir/$name/bin/scarb" --version

# Rust: rustup if the runner has none, then the pinned toolchain as the default, so that
# cargo works from the repository root too.
if ! command -v rustup >/dev/null; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
    sh -s -- -y --profile minimal --default-toolchain none --no-modify-path
  export PATH="$HOME/.cargo/bin:$PATH"
fi
echo "$HOME/.cargo/bin" >>"$GITHUB_PATH"
(
  cd rust
  rustup toolchain install
  rustup default "$(rustup show active-toolchain | cut -d' ' -f1)"
)
cargo --version
