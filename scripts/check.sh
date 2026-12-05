#!/bin/sh
# The single entry point for every deterministic check. CI and agents both run
# this script; do not duplicate its steps elsewhere.
set -eu
cd "$(dirname "$0")/.."

step() { printf '\n==> %s\n' "$*"; }

step "toolchain pin matches rust-version"
channel=$(sed -n 's/^channel *= *"\(.*\)"$/\1/p' rust-toolchain.toml)
msrv=$(sed -n 's/^rust-version *= *"\(.*\)"$/\1/p' Cargo.toml)
case "$channel" in
  "$msrv" | "$msrv".*) echo "ok: channel $channel, rust-version $msrv" ;;
  *)
    echo "rust-toolchain.toml channel '$channel' does not match rust-version '$msrv' in Cargo.toml" >&2
    exit 1
    ;;
esac

step "rustfmt"
cargo fmt --all -- --check

step "clippy"
cargo clippy --workspace --all-targets --locked -- -D warnings

step "crate layering"
scripts/check-layering.sh

step "tests"
cargo test --workspace --locked

step "rustdoc"
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --locked

step "ply drift"
cargo run -q --locked -p ply-docs -- check --strict

printf '\nAll checks passed.\n'
