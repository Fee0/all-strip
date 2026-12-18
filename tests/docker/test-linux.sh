#!/bin/sh
# Runs the workspace tests on Linux in Docker, including run-equivalence for the ELF fixtures
# (musl's loader is installed first, so the musl fixtures run too).
# It runs as root, so the owner and set-user-ID test runs too. With ALL_STRIP_REQUIRE_ALL set
# (as the Extended workflow does), a test that would skip itself fails instead.
# Usage (from the repository root):  sh tests/docker/test-linux.sh [cargo test args...]
# From Git Bash on Windows, prefix MSYS_NO_PATHCONV=1 so the container paths are not rewritten.
set -eu
exec docker run --rm \
    -v "$(pwd):/src:ro" \
    -v all-strip-cargo-registry:/usr/local/cargo/registry \
    -v all-strip-linux-target:/target \
    -e CARGO_TARGET_DIR=/target \
    -e ALL_STRIP_REQUIRE_ALL \
    -w /src \
    rust:1-bookworm \
    sh -c 'apt-get update -qq \
        && apt-get install -y -qq --no-install-recommends musl >/dev/null \
        && exec cargo test --workspace "$@"' sh "$@"
