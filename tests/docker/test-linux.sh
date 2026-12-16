#!/bin/sh
# Runs the workspace tests on Linux in Docker, including run-equivalence for the ELF fixtures.
# Usage (from the repository root):  sh tests/docker/test-linux.sh [cargo test args...]
set -eu
exec docker run --rm \
    -v "$(pwd):/src:ro" \
    -v ustrip-cargo-registry:/usr/local/cargo/registry \
    -v ustrip-linux-target:/target \
    -e CARGO_TARGET_DIR=/target \
    -w /src \
    rust:1-bookworm \
    cargo test --workspace "$@"
