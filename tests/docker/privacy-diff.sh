#!/bin/sh
# Privacy check: builds the same sources as two users (alice and carol: same name length, so the
# layouts match) a few seconds apart, strips both with --preset max and requires the outputs to
# be byte-identical, i.e. nothing about the builder or the build time survives, apart from the
# Mach-O load-command residue checked below.
# Needs the Linux all-strip binary (run tests/docker/real-binaries.sh or a release build first):
#   docker run --rm -v "$(pwd):/src:ro" -v all-strip-linux-target:/target all-strip-fixtures \
#     sh /src/tests/docker/privacy-diff.sh
# (prefix MSYS_NO_PATHCONV=1 in Git Bash)
set -eu
U=/target/release/all-strip
OUT=/tmp/privacy
id carol >/dev/null 2>&1 || { useradd -m carol && ln -s /home/carol /Users/carol; }

build() { # user
    u=$1
    o=$OUT/$u
    mkdir -p "$o" && chown "$u" "$o"
    runuser -u "$u" -- env HOME=/home/$u PATH="$PATH" GOFLAGS=-buildvcs=false GOTOOLCHAIN=local \
        GOCACHE=/home/$u/.cache/go RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo sh -eu -c '
        W=/home/'"$u"'/work; M=/Users/'"$u"'/work; O='"$o"'
        rm -rf "$W"; mkdir -p "$W/lib"; cp -r /src/tests/fixtures/src "$W/src"; S=$W/src
        gcc -O1 -g -fPIC -shared -Wl,--build-id -o "$O/libfix.so" "$S/lib.c"
        cp "$O/libfix.so" "$W/lib/"
        gcc -O1 -g -frecord-gcc-switches -o "$O/hello" "$S/hello.c" -L"$W/lib" -lfix -Wl,-rpath,"$W/lib"
        rustc -O -o "$O/rhello" "$S/rhello.rs"
        (cd "$S/gohello" && go build -o "$O/gohello" .)
        x86_64-w64-mingw32-gcc -O1 -g -shared -o "$O/fix.dll" "$S/lib.c" -Wl,--out-implib,"$W/lib/libfix.dll.a"
        x86_64-w64-mingw32-gcc -O1 -g -o "$O/hello.exe" "$S/hello.c" -L"$W/lib" -lfix
        rustc -O --target x86_64-pc-windows-gnu -o "$O/rhello.exe" "$S/rhello.rs"; rm -f "$O/rhello.pdb"
        (cd "$S/gohello" && GOOS=windows GOARCH=amd64 go build -o "$O/gohello.exe" .)
        cd "$M"
        for a in x86_64 aarch64; do
            zig cc -target $a-macos -O1 -g -o "$O/hello-$a" "$M/src/standalone.c" -Wl,-rpath,"$M/lib"
        done
        (cd "$M/src/gohello" && GOOS=darwin GOARCH=arm64 go build -o "$O/gohello-arm64" .)
        rm -rf "$W"'
}

rm -rf "$OUT"
build alice
sleep 2
build carol

# Mach-O differences all-strip reports as residue may only be in the load commands (Go compresses
# DWARF, and the zeroed __DWARF sections keep the compressed sizes) and in the code signature
# (whose page hashes cover them). Prints "headers_end sig_start sig_end" for a Mach-O file.
macho_regions() {
    hdr=$((32 + $(od -An -tu4 -j20 -N4 "$1")))   # 64-bit header + sizeofcmds
    llvm-objdump --macho --private-headers "$1" 2>/dev/null | awk -v hdr="$hdr" '
        /cmd LC_CODE_SIGNATURE/ { sig = 1 }
        sig && /dataoff/ { off = $2 } sig && /datasize/ { size = $2; sig = 0 }
        END { if (hdr && size) print hdr, off, off + size }'
}
fail=0
for f in $(ls "$OUT/alice"); do
    a=$OUT/alice/$f; c=$OUT/carol/$f
    before=$(cmp -l "$a" "$c" 2>/dev/null | wc -l)
    "$U" -q --preset max "$a" "$c"
    after=$(cmp -l "$a" "$c" 2>/dev/null | wc -l)
    names=$(grep -c -a -e alice -e carol "$a" "$c" | awk -F: '{s+=$2} END {print s}')
    if [ "$after" -eq 0 ] && [ "$(stat -c %s "$a")" = "$(stat -c %s "$c")" ] && [ "$names" -eq 0 ]; then
        printf '%-14s identical after max (%d differing bytes before)\n' "$f" "$before"
    elif [ "$names" -eq 0 ] && r=$(macho_regions "$a") && [ -n "$r" ] && \
         cmp -l "$a" "$c" | awk -v r="$r" 'BEGIN { split(r, x, " ") }
             { o = $1 - 1; if (!(o < x[1] || (o >= x[2] && o < x[3]))) bad++ } END { exit bad > 0 }'; then
        printf '%-14s %d bytes differ, all in load commands or signature (reported residue)\n' "$f" "$after"
    else
        fail=1
        printf '%-14s DIFFERS: %d bytes, user-name lines %d\n' "$f" "$after" "$names"
        cmp -l "$a" "$c" | head -5
    fi
done
exit $fail
