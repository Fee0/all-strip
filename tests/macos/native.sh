#!/bin/bash
# Mach-O run-equivalence on a Mac, with programs built by the Mac's own toolchains (Apple clang
# and ld, swiftc, rustc, go): C with a dylib found through @rpath and one opened with dlopen,
# C++ with exceptions and RTTI, Objective-C, Swift, Rust and Go. Each is stripped with every
# preset and must print the same and exit the same; a file that was signed must still pass
# `codesign --verify --strict` (the refreshed ad-hoc signature). x86_64 builds run natively on
# Intel and through Rosetta on Apple silicon; universal files are stripped slice by slice.
# Homebrew programs with ad-hoc signatures are stripped too, and so is all-strip itself.
#
# Usage: tests/macos/native.sh path/to/all-strip
set -u
AS=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
SRC=$(cd "$(dirname "$0")" && pwd)/src
W=$(mktemp -d)
fail=0
checked=0
starts=0

bad() { echo "FAIL: $*"; fail=1; }

# Output and exit code of `<prefix> ./<main> arg-one`, run from the program's directory.
run() { # dir main prefix
    (cd "$1" && $3 "./$2" arg-one 2>"$W/stderr"; echo "exit $?")
}

# check <name> <dir> <main> [prefix]: strip the Mach-O files in a copy of <dir> with each preset.
check() {
    local name=$1 dir=$2 main=$3 prefix=${4:-}
    local want
    want=$(run "$dir" "$main" "$prefix")
    case $want in
        "exit "*) bad "$name: the original printed nothing ($want)"; return ;;
    esac
    for preset in minimal default max; do
        local out="$W/$name-$preset"
        rm -rf "$out"
        cp -R "$dir" "$out"
        local report files=""
        for f in "$out"/*; do lipo -info "$f" >/dev/null 2>&1 && files="$files $f"; done
        # shellcheck disable=SC2086
        if ! report=$("$AS" --preset "$preset" $files 2>&1); then
            bad "$name $preset: all-strip failed: $report"
            continue
        fi
        case $report in *macho.function-starts*) starts=$((starts + 1)) ;; esac
        for f in "$dir"/*; do
            if codesign --verify "$f" 2>/dev/null &&
                ! codesign --verify --strict "$out/$(basename "$f")" 2>"$W/cs"; then
                bad "$name $preset: $(basename "$f") no longer verifies: $(cat "$W/cs")"
            fi
        done
        local got
        got=$(run "$out" "$main" "$prefix")
        if [ "$got" = "$want" ]; then
            checked=$((checked + 1))
            echo "ok    $name $preset"
        else
            bad "$name $preset: got [$got], want [$want]"
            echo "$report"
        fi
    done
}

native=$(uname -m)
archs=$native
if [ "$native" = arm64 ]; then
    # Rosetta, for the x86_64 builds.
    arch -x86_64 /usr/bin/true 2>/dev/null ||
        sudo softwareupdate --install-rosetta --agree-to-license >/dev/null 2>&1 || true
    if arch -x86_64 /usr/bin/true 2>/dev/null; then archs="arm64 x86_64"; else bad "Rosetta is not available"; fi
fi

for a in $archs; do
    prefix=""
    [ "$a" != "$native" ] && prefix="arch -$a"
    d="$W/c-$a"; mkdir -p "$d"
    clang -arch "$a" -g -O1 -dynamiclib -install_name @rpath/libdyn.dylib -o "$d/libdyn.dylib" "$SRC/lib.c"
    clang -arch "$a" -g -O1 -o "$d/hello" "$SRC/hello.c" -L"$d" -ldyn -Wl,-rpath,@loader_path
    check "c-$a" "$d" hello "$prefix"
    d="$W/dlopen-$a"; mkdir -p "$d"
    cp "$W/c-$a/libdyn.dylib" "$d/"
    clang -arch "$a" -g -O1 -o "$d/uselib" "$SRC/uselib.c" -L"$d" -ldyn -Wl,-rpath,@loader_path
    check "dlopen-$a" "$d" uselib "$prefix"
    d="$W/cxx-$a"; mkdir -p "$d"
    clang++ -arch "$a" -std=c++17 -g -O1 -o "$d/exc" "$SRC/exc.cpp"
    check "cxx-$a" "$d" exc "$prefix"
    d="$W/objc-$a"; mkdir -p "$d"
    clang -arch "$a" -fobjc-arc -g -O1 -Wno-arc-performSelector-leaks -o "$d/objc" "$SRC/objc.m" -framework Foundation
    check "objc-$a" "$d" objc "$prefix"
    d="$W/swift-$a"; mkdir -p "$d"
    if swiftc -target "$a-apple-macos12" -g -O -o "$d/swift" "$SRC/swift.swift" 2>"$W/swiftc"; then
        check "swift-$a" "$d" swift "$prefix"
    else
        bad "swiftc failed: $(cat "$W/swiftc")"
    fi
done

# A universal file: both slices stripped, the native one runs.
d="$W/fat"; mkdir -p "$d"
clang -arch arm64 -arch x86_64 -g -O1 -o "$d/fat" "$SRC/hello.c" "$SRC/lib.c"
check fat "$d" fat

# Rust, with a caught panic (its message goes to stderr, which max may change).
d="$W/rust"; mkdir -p "$d"
rustc -O -g -o "$d/panic" "$SRC/panic.rs" && check rust "$d" panic

# Go: the runtime reads its own tables (pclntab, type names).
if command -v go >/dev/null; then
    d="$W/go"; mkdir -p "$d"
    (cd "$W" && GO111MODULE=off go build -o "$d/gohello" "$SRC/gohello.go") && check go "$d" gohello
else
    bad "go is not installed"
fi

# Homebrew programs with ad-hoc signatures (Apple's own binaries carry Apple's signature).
for tool in jq xz zstd pkg-config; do
    p=$(command -v "$tool") || continue
    codesign -dv "$p" 2>&1 | grep -q "Signature=adhoc" || continue
    d="$W/brew-$tool"; mkdir -p "$d"
    cp -L "$p" "$d/$tool"
    printf '#!/bin/sh\nexec "$(dirname "$0")/%s" --version\n' "$tool" >"$d/run.sh"
    chmod +x "$d/run.sh"
    # A program that finds its libraries relative to the Homebrew prefix cannot run from a copy.
    if ! "$d/run.sh" >/dev/null 2>&1; then
        echo "skip  brew-$tool: the unstripped copy does not run outside Homebrew"
        continue
    fi
    check "brew-$tool" "$d" run.sh
done

# all-strip stripped with itself still strips the same.
cp "$AS" "$W/self"
"$AS" -q --preset max "$W/self"
cp "$W/c-$native/hello" "$W/h1"; cp "$W/c-$native/hello" "$W/h2"
"$AS" -q "$W/h1"; "$W/self" -q "$W/h2"
if cmp -s "$W/h1" "$W/h2"; then checked=$((checked + 1)); echo "ok    self"; else bad "stripped all-strip strips differently"; fi

[ "$starts" -gt 0 ] || bad "no build had LC_FUNCTION_STARTS to remove"
echo "macOS native: $checked checks passed"
exit $fail
