#!/bin/sh
# Strips real distribution binaries with each preset and checks they behave like unstripped
# copies: system tools, and the Rust toolchain itself (rustc and librustc_driver), which then
# has to compile and run a program.
# Usage (from the repository root; prefix MSYS_NO_PATHCONV=1 in Git Bash):
#   docker run --rm -v "$(pwd):/src:ro" -v ustrip-cargo-registry:/usr/local/cargo/registry \
#     -v ustrip-linux-target:/target -e CARGO_TARGET_DIR=/target -w /src rust:1-bookworm \
#     sh tests/docker/real-binaries.sh
set -eu
cargo build -q --release -p ustrip-cli
U=/target/release/ustrip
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
# Libraries that others build against, stripped and then linked against: glibc (a library with
# a PT_INTERP) and a Rust dylib (crate metadata in .rustc).
LIBC=/lib/x86_64-linux-gnu/libc.so.6
echo 'int main(void) { return 0; }' > "$W/t.c"
echo 'pub fn f() -> u32 { 7 }' > "$W/lib.rs"
echo 'extern crate my; fn main() { println!("{}", my::f()) }' > "$W/m.rs"
RUSTLIB="$TC/lib/rustlib/$(rustc -vV | sed -n 's/host: //p')/lib"
rustc --crate-name my -C prefer-dynamic --crate-type dylib -o "$W/libmy.so" "$W/lib.rs"
# The unstripped copies first: a check that fails there proves nothing about ustrip.
for preset in orig default max; do
    l="$W/link-$preset"; mkdir -p "$l"
    cp "$LIBC" "$W/libmy.so" "$l/"
    [ "$preset" = orig ] || $U -q --preset "$preset" "$l/libc.so.6" "$l/libmy.so"
    if gcc "$W/t.c" -nodefaultlibs "$l/libc.so.6" -o "$l/t" && "$l/t"; then
        [ "$preset" = orig ] || checked=$((checked + 1)); echo "libc     $preset ok (linked against)"
    else fail=1; echo "libc $preset: cannot link against the stripped library"; fi
    if rustc -C prefer-dynamic -L "$l" -o "$l/m" "$W/m.rs" && [ "$(LD_LIBRARY_PATH="$l:$RUSTLIB" "$l/m")" = 7 ]; then
        [ "$preset" = orig ] || checked=$((checked + 1)); echo "rdylib   $preset ok (compiled against)"
    else fail=1; echo "rust dylib $preset: cannot compile against the stripped library"; fi
done
echo "real binaries: $checked stripped variants behaved like the originals"
exit $fail
