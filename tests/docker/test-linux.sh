#!/bin/sh
# Runs the workspace tests on Linux in Docker, including run-equivalence for the ELF fixtures
# (musl's loader is installed first, so the musl fixtures run too) and the second opinions of
# llvm-readobj, readelf and eu-elflint on every stripped fixture (USTRIP_READERS=1).
# Usage (from the repository root):  sh tests/docker/test-linux.sh [cargo test args...]
# From Git Bash on Windows, prefix MSYS_NO_PATHCONV=1 so the container paths are not rewritten.
set -eu
exec docker run --rm \
    -v "$(pwd):/src:ro" \
    -v ustrip-cargo-registry:/usr/local/cargo/registry \
    -v ustrip-linux-target:/target \
    -e CARGO_TARGET_DIR=/target \
    -e USTRIP_READERS=1 \
    -w /src \
    rust:1-bookworm \
    sh -c 'apt-get update -qq \
        && apt-get install -y -qq --no-install-recommends musl llvm binutils elfutils >/dev/null \
        && exec cargo test --workspace "$@"' sh "$@"
