#!/bin/sh
# Builds the WebAssembly fixture, with a Rust toolchain that has the wasm32-unknown-unknown target
# (the all-strip-fixtures image has not): sh tests/fixtures/build-wasm.sh
# On Windows, run it from Git Bash with MSYS_NO_PATHCONV=1, so that the remapped paths stay as
# they are. Paths are remapped as build.sh does for rdep, to alice's Cargo home and project.
set -eu
cd "$(dirname "$0")/src"
mkdir -p ../bin/wasm
H=/home/alice
# The working directory (DWARF's comp_dir) as rustc sees it: on Windows with backslashes.
if CWD=$(pwd -W 2>/dev/null); then
    CWD=$(printf %s "$CWD" | tr / '\\')
else
    CWD=$(pwd)
fi
# The toolchain's own sources, which DWARF names where rustup installed them.
SYSROOT=$(rustc --print sysroot)
# Later mappings take precedence.
rustc --target wasm32-unknown-unknown --crate-type cdylib -O -C debuginfo=line-tables-only \
    --remap-path-prefix="=$H/work/src/" \
    --remap-path-prefix="$CWD=$H/work/src" \
    --remap-path-prefix="$SYSROOT=$H/.rustup/toolchains/stable-x86_64-unknown-linux-gnu" \
    --remap-path-prefix="rdep/util=$H/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/acme-util-0.3.1/src" \
    --remap-path-prefix="rdep/billing=$H/.cargo/git/checkouts/acme-billing-5bd6122274fc2f04/9346127/src" \
    --remap-path-prefix="rdep/out=$H/work/target/release/build/whello-0123456789abcdef/out" \
    -o ../bin/wasm/whello.wasm whello.rs
ls -l ../bin/wasm
