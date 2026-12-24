#!/usr/bin/env bash
set -euo pipefail

# The fuzz workspace is detached from the root workspace and must be checked
# through its own manifest, matching the dedicated CI job.
if [[ -n "$(bash scripts/fuzz-duration.sh self-test 2>/dev/null)" ]]; then
  echo "::error::the resolver self-test wrote to stdout"
  exit 1
fi
bash scripts/fuzz-duration.sh self-test
cargo fmt --manifest-path fuzz/Cargo.toml -- --check
if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* || "$(uname -s)" == CYGWIN* ]]; then
    # There is no libFuzzer library target. Keep the seed-corpus test compile
    # and seed replay; --all-targets would try to link libFuzzer binaries with
    # the MSVC toolchain, which is unsupported for these targets.
    # --tests on this bin-only workspace prepares every libFuzzer bin, so do
    # the supported seed-corpus build directly with --no-default-features.
    cargo clippy --manifest-path fuzz/Cargo.toml --no-default-features --test seed_corpus -- -D warnings
    cargo check --manifest-path fuzz/Cargo.toml --no-default-features --test seed_corpus
    cargo test --manifest-path fuzz/Cargo.toml --no-default-features --test seed_corpus
    exit 0
else
    cargo clippy --manifest-path fuzz/Cargo.toml --locked --all-targets -- -D warnings
    cargo check --manifest-path fuzz/Cargo.toml --locked --all-targets
fi
cargo test --manifest-path fuzz/Cargo.toml --locked --test seed_corpus
