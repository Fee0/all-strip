#!/bin/sh
# Builds the all-strip test fixtures (the strings "ustrip fixture" and ustrip_interp are baked
# into the checked-in binaries, from before the rename). Runs inside the all-strip-fixtures image as user alice:
#   docker run --rm -u alice -v "$PWD/tests/fixtures:/fixtures" all-strip-fixtures sh /fixtures/build.sh [section...]
# Sections: elf pe macho android musl (default: all). Outputs go to tests/fixtures/bin/{elf,pe,macho}.
set -eu
SECTIONS=${*:-elf pe macho android musl}
want() { case " $SECTIONS " in *" $1 "*) return 0;; *) return 1;; esac; }

W=/home/alice/work
M=/Users/alice/work          # same directory, macOS-style path for Mach-O builds
O=/fixtures/bin
rm -rf "$W" && mkdir -p "$W" && cp -r /fixtures/src "$W/src"
mkdir -p "$O/elf" "$O/pe" "$O/macho" "$W/lib"
export HOME=/home/alice GOFLAGS=-buildvcs=false GOCACHE=/home/alice/.cache/go GOTOOLCHAIN=local
S="$W/src"

if want elf; then
echo "== ELF"
gcc -O1 -g -fPIC -shared -Wl,--build-id -o "$O/elf/libfix.so" "$S/lib.c"
cp "$O/elf/libfix.so" "$W/lib/"
gcc -O1 -g -frecord-gcc-switches -o "$O/elf/hello" "$S/hello.c" -L"$W/lib" -lfix \
    -Wl,--enable-new-dtags -Wl,-rpath,'$ORIGIN':/home/alice/work/lib \
    -Xlinker '--package-metadata={"type":"deb","name":"hello-fixture","version":"1.0-1alice"}'
gcc -O1 -g -static -no-pie -o "$O/elf/standalone-static" "$S/standalone.c"
g++ -O1 -g -o "$O/elf/exc" "$S/exc.cpp"
i686-linux-gnu-gcc -O1 -g -o "$O/elf/standalone-i686" "$S/standalone.c"
powerpc64-linux-gnu-gcc -O1 -g -o "$O/elf/standalone-ppc64be" "$S/standalone.c"
aarch64-linux-gnu-gcc -O1 -g -mbranch-protection=standard -o "$O/elf/standalone-aarch64" "$S/standalone.c"
rustc -O -C strip=debuginfo -o "$O/elf/rhello" "$S/rhello.rs"
# A library with an interpreter and a SONAME, like glibc's libc.so.6 (runnable, still a library).
gcc -O1 -fPIC -shared -Wl,-soname,libinterp.so -o "$O/elf/libinterp.so" "$S/libinterp.c"
# A Rust dylib: .rustc carries the crate metadata.
rustc -O -C strip=debuginfo --crate-type dylib -o "$O/elf/librdylib.so" "$S/rdylib.rs"
# GNU ld stores the symbol name "init" inside the RPATH string ".../init" (tail merging).
gcc -O1 -fPIC -shared -o "$O/elf/libinit.so" "$S/init.c"
gcc -O1 -o "$O/elf/rpath-merge" "$S/rpath-merge.c" -L"$O/elf" -linit \
    -Wl,--disable-new-dtags -Wl,-rpath,'$ORIGIN':/home/alice/work/init
(cd "$S/gohello" && go build -o "$O/elf/gohello" .)

fi

if want pe; then
echo "== PE"
x86_64-w64-mingw32-gcc -O1 -g -shared -o "$O/pe/fix.dll" "$S/lib.c" -Wl,--out-implib,"$W/lib/libfix.dll.a"
x86_64-w64-mingw32-gcc -O1 -g -o "$O/pe/hello.exe" "$S/hello.c" -L"$W/lib" -lfix
x86_64-w64-mingw32-gcc -O1 -s -o "$O/pe/standalone-stripped.exe" "$S/standalone.c"
i686-w64-mingw32-gcc -O1 -g -o "$O/pe/standalone-i686.exe" "$S/standalone.c"
x86_64-w64-mingw32-g++ -O1 -g -static -o "$O/pe/exc.exe" "$S/exc.cpp"
x86_64-w64-mingw32-windres -o "$W/version.o" "$S/version.rc"
x86_64-w64-mingw32-gcc -O1 -o "$O/pe/hello-ver.exe" "$S/standalone.c" "$W/version.o"
rustc -O -C strip=debuginfo --target x86_64-pc-windows-gnu -o "$O/pe/rhello.exe" "$S/rhello.rs"
rm -f "$O/pe/rhello.pdb"
(cd "$S/gohello" && GOOS=windows GOARCH=amd64 go build -ldflags=-w -o "$O/pe/gohello.exe" .)
# Signed copy (self-signed test certificate) and a copy with an overlay.
openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=Alice Example Signing/O=Alice Example Corp" \
    -keyout "$W/key.pem" -out "$W/cert.pem" -days 3650 2>/dev/null
osslsigncode sign -certs "$W/cert.pem" -key "$W/key.pem" -n "ustrip fixture" \
    -in "$O/pe/standalone-stripped.exe" -out "$W/signed.exe" >/dev/null
cp "$W/signed.exe" "$O/pe/standalone-signed.exe"
cp "$O/pe/standalone-stripped.exe" "$O/pe/standalone-overlay.exe"
printf 'OVERLAY-PAYLOAD-alice-0123456789' >> "$O/pe/standalone-overlay.exe"

fi

if want macho; then
echo "== Mach-O"
cd "$M"
for arch in x86_64 aarch64; do
    zig cc -target "$arch-macos" -O1 -g -shared -Wl,-install_name,@rpath/libfix.dylib \
        -o "$O/macho/libfix-$arch.dylib" "$M/src/lib.c"
    cp "$O/macho/libfix-$arch.dylib" "$W/lib/libfix.dylib"
    zig cc -target "$arch-macos" -O1 -g -o "$O/macho/hello-$arch" "$M/src/hello.c" \
        -L"$W/lib" -lfix -Wl,-rpath,@loader_path -Wl,-rpath,/Users/alice/work/lib
    zig c++ -target "$arch-macos" -O1 -g -o "$O/macho/exc-$arch" "$M/src/exc.cpp"
done
LIPO=$(command -v llvm-lipo || ls /usr/lib/llvm-*/bin/llvm-lipo | head -n1)
"$LIPO" -create -output "$O/macho/standalone-fat" \
    "$(zig cc -target x86_64-macos -O1 -o "$W/sa-x86_64" "$M/src/standalone.c" && echo "$W/sa-x86_64")" \
    "$(zig cc -target aarch64-macos -O1 -o "$W/sa-aarch64" "$M/src/standalone.c" && echo "$W/sa-aarch64")"
(cd "$M/src/gohello" && GOOS=darwin GOARCH=arm64 go build -o "$O/macho/gohello-arm64" .)
(cd "$M/src/gohello" && GOOS=darwin GOARCH=amd64 go build -ldflags=-w -o "$O/macho/gohello-x86_64" .)
fi

if want android; then
echo "== Android (NDK, bionic)"
# Built for arm64, the main Android ABI; nothing here can run them, so they are checked
# structurally. The first library targets an older API level than its program.
NDK_BIN=/opt/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
mkdir -p "$W/android"
"$NDK_BIN/aarch64-linux-android21-clang" -O1 -g -fPIC -shared -Wl,-soname,libfix.so \
    -o "$O/elf/android-libfix-aarch64.so" "$S/lib.c"
cp "$O/elf/android-libfix-aarch64.so" "$W/android/libfix.so"
"$NDK_BIN/aarch64-linux-android24-clang" -O1 -g -o "$O/elf/android-hello-aarch64" "$S/hello.c" \
    -L"$W/android" -lfix -Wl,-rpath,/home/alice/work/android
# Built as current apps ship: API 35, packed relocations (Android's format plus RELR) and
# 16 KiB pages, which Android 15 requires. C++ for the relocations of vtables and typeinfo.
"$NDK_BIN/aarch64-linux-android35-clang++" -O1 -g -static-libstdc++ \
    -Wl,--pack-dyn-relocs=android+relr -Wl,-z,max-page-size=16384 \
    -o "$O/elf/android35-exc-aarch64" "$S/exc.cpp"
"$NDK_BIN/aarch64-linux-android35-clang" -O1 -g -fPIC -shared -Wl,-soname,libfix.so \
    -Wl,-z,max-page-size=16384 -o "$O/elf/android35-libfix-aarch64.so" "$S/lib.c"
fi

if want musl; then
echo "== musl"
mkdir -p "$W/musl"
musl-gcc -O1 -g -fPIC -shared -Wl,-soname,libfix.so -o "$O/elf/musl-libfix.so" "$S/lib.c"
cp "$O/elf/musl-libfix.so" "$W/musl/libfix.so"
musl-gcc -O1 -g -o "$O/elf/musl-hello" "$S/hello.c" -L"$W/musl" -lfix \
    -Wl,-rpath,'$ORIGIN':/home/alice/work/musl
musl-gcc -O1 -g -static -o "$O/elf/musl-static" "$S/standalone.c"
fi

rm -rf "$W"
echo "== done"
ls -l "$O"/*
