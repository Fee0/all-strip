#!/bin/sh
# Strips real distribution binaries with each preset and checks they behave like unstripped
# copies: system tools, the Rust toolchain itself (rustc and librustc_driver), which then has to
# compile and run a program, a Rust dylib, and the whole library closure of a Python and Qt
# program. The last step installs python3-pyqt5 and replaces system libraries in the container.
# Usage (from the repository root; prefix MSYS_NO_PATHCONV=1 in Git Bash):
#   docker run --rm -v "$(pwd):/src:ro" -v all-strip-cargo-registry:/usr/local/cargo/registry \
#     -v all-strip-linux-target:/target -e CARGO_TARGET_DIR=/target -w /src rust:1-bookworm \
#     sh tests/docker/real-binaries.sh
set -eu
cargo build -q --release -p all-strip-cli
U=/target/release/all-strip
W=$(mktemp -d)
fail=0
checked=0

# name|binary|arguments (run through sh -c with $B replaced by the binary path)
cat > "$W/cases" <<'EOF'
ls|/bin/ls|$B /
cat|/bin/cat|$B /etc/os-release
grep|/bin/grep|$B -c root /etc/passwd
bash|/bin/bash|$B -c 'echo $((6*7)) $BASH_VERSION'
sed|/bin/sed|echo hello world | $B s/world/there/
tar|/bin/tar|$B --version
python3|/usr/bin/python3|$B -c 'import json,sys,hashlib; print(json.dumps(sys.version_info[:2]), hashlib.sha256(b"x").hexdigest())'
perl|/usr/bin/perl|$B -e 'print join(",", map { $_ * 2 } 1..5), "\n"'
git|/usr/bin/git|$B --version
curl|/usr/bin/curl|$B --version
openssl|/usr/bin/openssl|$B sha256 /etc/os-release
gpg|/usr/bin/gpg|$B --version
EOF

run_case() { # dir name binary args
    cp "$3" "$1/$2"
    sh -c "$(echo "$4" | sed "s|\\\$B|$1/$2|g")" > "$1/$2.out" 2>&1 || echo "exit $?" >> "$1/$2.out"
}

while IFS='|' read -r name bin args; do
    [ -x "$bin" ] || { echo "skip $name (not installed)"; continue; }
    mkdir -p "$W/orig"
    run_case "$W/orig" "$name" "$bin" "$args"
    # A case that fails unstripped would compare two identical errors.
    if grep -q '^exit [0-9]' "$W/orig/$name.out"; then fail=1; echo "$name: the unstripped copy fails"; continue; fi
    for preset in default max; do
        d="$W/$preset"; mkdir -p "$d"
        cp "$bin" "$d/$name"
        $U -q --preset "$preset" "$d/$name"
        sh -c "$(echo "$args" | sed "s|\\\$B|$d/$name|g")" > "$d/$name.out" 2>&1 || echo "exit $?" >> "$d/$name.out"
        # Outputs may name the binary's own path; compare with it normalised.
        if [ "$(sed "s|$W/orig/|X/|g" "$W/orig/$name.out")" = "$(sed "s|$d/|X/|g" "$d/$name.out")" ]; then
            checked=$((checked + 1))
            printf '%-8s %-8s ok   %8d -> %8d bytes\n' "$name" "$preset" "$(stat -L -c %s "$bin")" "$(stat -c %s "$d/$name")"
        else
            fail=1
            echo "$name $preset: output differs"; diff "$W/orig/$name.out" "$d/$name.out" | head -10
        fi
    done
done < "$W/cases"

# The Rust toolchain: strip rustc and its large shared library (librustc_driver), then build and run a program.
TC=$(rustc --print sysroot)
echo 'fn main() { let v: Vec<u64> = (1..=10).collect(); println!("{}", v.iter().sum::<u64>()); std::process::exit(3) }' > "$W/hello.rs"
for preset in orig default max; do
    t="$W/tc-$preset"
    cp -a "$TC" "$t"
    if [ "$preset" != orig ]; then
        $U -q --preset "$preset" "$t/bin/rustc" "$t"/lib/librustc_driver-*.so
    fi
    "$t/bin/rustc" -O -o "$W/hello-$preset" "$W/hello.rs"
    out=$(set +e; "$W/hello-$preset"; echo "exit $?")
    ver=$("$t/bin/rustc" --version)
    echo "rustc    $preset: $ver -> $(echo $out)"
    if [ "$preset" = orig ]; then want="$out $ver"; elif [ "$out $ver" != "$want" ]; then fail=1; echo "rustc $preset differs"; else checked=$((checked + 1)); fi
    # The program rustc built, stripped too.
    if [ "$preset" != orig ]; then
        cp "$W/hello-orig" "$W/hello-s-$preset"; $U -q --preset "$preset" "$W/hello-s-$preset"
        [ "$(set +e; "$W/hello-s-$preset"; echo "exit $?")" = "$(echo "$want" | sed 's/ rustc.*//')" ] && checked=$((checked + 1)) || { fail=1; echo "built program $preset differs"; }
    fi
done
# A Rust dylib (crate metadata in .rustc, which default removes): a program built against the
# unstripped library runs against the stripped one.
echo 'pub fn f() -> u32 { 7 }' > "$W/lib.rs"
echo 'extern crate my; fn main() { println!("{}", my::f()) }' > "$W/m.rs"
RUSTLIB="$TC/lib/rustlib/$(rustc -vV | sed -n 's/host: //p')/lib"
rustc --crate-name my -C prefer-dynamic --crate-type dylib -o "$W/libmy.so" "$W/lib.rs"
rustc -C prefer-dynamic -L "$W" -o "$W/m" "$W/m.rs"
for preset in default max; do
    l="$W/dylib-$preset"; mkdir -p "$l"
    cp "$W/libmy.so" "$l/"
    $U -q --preset "$preset" "$l/libmy.so"
    if [ "$(LD_LIBRARY_PATH="$l:$RUSTLIB" "$W/m")" = 7 ]; then
        checked=$((checked + 1)); echo "rdylib   $preset ok"
    else fail=1; echo "rust dylib $preset: the program fails against the stripped library"; fi
done

# A proc-macro, which rustc loads: it keeps .rustc and its section headers, and a crate using it
# still compiles and runs.
mkdir -p "$W/pm/src"
printf '[package]\nname = "pm"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n' > "$W/pm/Cargo.toml"
cat > "$W/pm/src/lib.rs" <<'EOF'
use proc_macro::TokenStream;
#[proc_macro]
pub fn answer(_: TokenStream) -> TokenStream { "42".parse().unwrap() }
#[proc_macro_derive(Hi)]
pub fn hi(_: TokenStream) -> TokenStream { "impl Hi for S { fn hi() -> u32 { 7 } }".parse().unwrap() }
EOF
echo 'trait Hi { fn hi() -> u32; } #[derive(pm::Hi)] struct S; fn main() { println!("{} {}", pm::answer!(), S::hi()) }' > "$W/usepm.rs"
CARGO_TARGET_DIR="$W/pm/target" cargo build -q --release --manifest-path "$W/pm/Cargo.toml"
for preset in default max; do
    l="$W/pm-$preset"; mkdir -p "$l"
    cp "$W/pm/target/release/libpm.so" "$l/"
    $U -q --preset "$preset" "$l/libpm.so"
    if rustc --edition 2021 --extern pm="$l/libpm.so" -o "$l/usepm" "$W/usepm.rs" && [ "$("$l/usepm")" = "42 7" ]; then
        checked=$((checked + 1)); echo "procmac  $preset ok"
    else fail=1; echo "proc-macro $preset: a crate using the stripped proc-macro fails"; fi
done

# A whole library closure, stripped in place with the default preset: every ELF file a Python
# and Qt program maps (libc and ld.so included), every Python extension module and every Qt
# plugin. Last, since it changes the system's own libraries.
apt-get update -qq > /dev/null && apt-get install -y -qq --no-install-recommends python3-pyqt5 > /dev/null 2>&1
T='import ssl, sqlite3, json, ctypes, ctypes.util, zlib, hashlib, decimal
from PyQt5.QtWidgets import QApplication, QLabel
a = QApplication([]); w = QLabel("x"); w.show(); a.processEvents()
print(a.platformName(), hashlib.sha256(b"x").hexdigest()[:8], sqlite3.connect(":memory:").execute("select 1").fetchone(), zlib.crc32(b"x"), decimal.Decimal(1) / 3)
print(ctypes.CDLL(ctypes.util.find_library("m")).cos is not None)'
mkdir -m 700 "$W/xdg"
closure() { QT_QPA_PLATFORM=offscreen XDG_RUNTIME_DIR="$W/xdg" python3 -c "$T$1" 2>&1; }
closure '' > "$W/closure-orig.out"
{
    closure '
print(open("/proc/self/maps").read())' | awk '$6 ~ /^\// { print $6 }'
    find /usr/lib/x86_64-linux-gnu/qt5/plugins /usr/lib/python3*/lib-dynload /usr/lib/python3/dist-packages/PyQt5 -name '*.so*'
} | sort -u | while read -r f; do [ "$(head -c 4 "$f" | tail -c 3)" = ELF ] && echo "$f"; done > "$W/closure" || true
while read -r f; do $U -q -o "$f.stripped" "$f"; done < "$W/closure"
# The C library and the loader go last: every command after them runs with the stripped copies.
grep -v -e '/libc\.so' -e '/ld-linux' "$W/closure" > "$W/closure-first"
grep -e '/libc\.so' -e '/ld-linux' "$W/closure" > "$W/closure-last"
cat "$W/closure-first" "$W/closure-last" | while read -r f; do mv "$f.stripped" "$f"; done
if [ "$(closure '')" = "$(cat "$W/closure-orig.out")" ]; then
    checked=$((checked + 1)); echo "closure  default ok   $(wc -l < "$W/closure") libraries and programs"
else fail=1; echo "closure default: output differs"; closure '' | diff "$W/closure-orig.out" - | head -10; fi
echo "real binaries: $checked stripped variants behaved like the originals"
exit $fail
