#!/usr/bin/env bash
set -euo pipefail

# Each runner slot has its own RUNNER_TEMP, cleaned before and after its job.
# Keep the path stable within that slot so rust-cache can reuse dependencies.
root="${RUNNER_TEMP:?}/synapse-rust"
mkdir -m 700 "$root"
export RUSTUP_HOME="$root/rustup"
export CARGO_HOME="$root/cargo"

# Bootstrap our own proxies even if rustup is on PATH. Do not edit HOME's shell files.
curl --proto '=https' --tlsv1.2 --retry 10 --retry-connrefused -fsSL https://sh.rustup.rs \
  | sh -s -- --default-toolchain none --no-modify-path -y

printf '%s\n' "RUSTUP_HOME=$RUSTUP_HOME" "CARGO_HOME=$CARGO_HOME" >> "$GITHUB_ENV"
printf '%s\n' "$CARGO_HOME/bin" >> "$GITHUB_PATH"
