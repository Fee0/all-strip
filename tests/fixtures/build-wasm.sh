#!/bin/sh
# Builds the Rust WebAssembly fixtures, with a Rust toolchain that has the wasm32-unknown-unknown
# and wasm32-wasip1 targets (the all-strip-fixtures image has not):
#   sh tests/fixtures/build-wasm.sh [whello] [whello-wasi]   (default: both)
# - whello.wasm: wasm32-unknown-unknown with line tables.
# - whello-wasi.wasm: wasm32-wasip1 with full debug information, and WASI's standard library.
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
WANT=${*:-whello whello-wasi}
want() { case " $WANT " in *" $1 "*) return 0;; *) return 1;; esac; }
# $1: the target, $2: the debug information, $3: the output. Later mappings take precedence.
build() {
rustc --target "$1" --crate-type cdylib -O -C debuginfo="$2" \
    --remap-path-prefix="=$H/work/src/" \
    --remap-path-prefix="$CWD=$H/work/src" \
    --remap-path-prefix="$SYSROOT=$H/.rustup/toolchains/stable-x86_64-unknown-linux-gnu" \
    --remap-path-prefix="rdep/util=$H/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/acme-util-0.3.1/src" \
    --remap-path-prefix="rdep/billing=$H/.cargo/git/checkouts/acme-billing-5bd6122274fc2f04/9346127/src" \
    --remap-path-prefix="rdep/out=$H/work/target/release/build/whello-0123456789abcdef/out" \
    -o "../bin/wasm/$3" whello.rs
}
if want whello; then build wasm32-unknown-unknown line-tables-only whello.wasm; fi
if want whello-wasi; then build wasm32-wasip1 2 whello-wasi.wasm; fi
ls -l ../bin/wasm
