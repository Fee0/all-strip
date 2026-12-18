# Mach-O passes: prior-art review

Sources read before implementing (December 2026):

- **llvm-objcopy:** `llvm/lib/ObjCopy/MachO/MachOObjcopy.cpp`, `MachOLayoutBuilder.cpp`, `MachOWriter.cpp` (llvm-project main).
- **cctools strip:** `misc/strip.c` (apple-oss-distributions/cctools main): the symbol selection and the indirect symbol table handling.

- **Install names:** dyld4 `Loader.cpp` (`getLoader`), `JustInTimeLoader.cpp` (`make`, `matchesPath`) and dyld-852 `ImageLoader.cpp`; cctools `misc/install_name_tool.c` (`update_load_commands`), llvm-objcopy's install-name handling in `MachOObjcopy.cpp` (`processLoadCommands`, `updateLoadCommandPayloadString`), and arwen's `arwen-macho` `patcher.rs` and `commands.rs` (December 2026).

- **Platforms:** LLVM `BinaryFormat/MachO.def` (platform ids, `LC_VERSION_MIN_*`), and Apple Platform Security, "App code signing process in iOS, iPadOS, tvOS, watchOS and visionOS" (December 2026).

LIEF (Binary.cpp) removes a symbol only when no binding names it; nothing it does changes the choices below.

## Symbols (`macho.stabs`, `macho.local-symbols`, `macho.exported-symbols`)

**How others do it**

- **llvm-objcopy:** never removes a symbol that is referenced (`N->Referenced`: from the indirect symbol table or relocations), or one whose `n_desc` has `REFERENCED_DYNAMICALLY`. `--strip-debug` removes `N_STAB` entries, "consistent with cctools' strip". `--discard-all` removes non-`N_EXT` symbols. The layout builder then lays out all of `__LINKEDIT` again and recomputes the `LC_DYSYMTAB` group boundaries from the sorted table.
- **cctools strip:** keeps a `saves[]` map from old to new symbol indices. It rewrites the indirect symbol table and external relocations through it, and checks the indirect table for symbols that must stay.

**What all-strip does**

- **Adopted:** the same keep rules (referenced, `REFERENCED_DYNAMICALLY`, undefined symbols) and the same index remap of the indirect symbol table, external relocations and `LC_DYSYMTAB` ranges.
- **Improvement, no relayout:** the nlist array, indirect symbol table and string table are rewritten inside the span they already occupy. The string table is padded to fill it, so `__LINKEDIT` keeps no gaps, nothing else moves, and the code signature offset stays valid. When other data sits in that span, the tables are rewritten at their own offsets and the freed bytes zeroed.
- **Only the names symbols use are rewritten:** the string table ends where the last name any symbol (an `N_INDR` symbol's target included, through its `n_value`) points into. Bytes after that stay, and are reported when they are not zeros: PyInstaller appends its archive to `__LINKEDIT` and grows `strsize` over it, then finds it from the end of the file.
- **Declines** when old-style TOC or module tables, or section relocations, refer to symbol indices.
- **`macho.local-symbols`:** `dladdr` and crash backtraces name a code address by the nearest symbol; without the locals that is the nearest exported one.
- **`macho.exported-symbols`:** only for executables. A bundle linked with `-bundle_loader` and flat-namespace or `-undefined dynamic_lookup` images bind to the executable's exports when they load (dyld `Loader.cpp`), so such a plugin fails to load, and runtime hooks the executable defines (weak sanitizer callbacks) are ignored. It is risky for that reason. It keeps `__mh_execute_header` and weak definitions, which are coalesced across images through the export trie, and rebuilds the export trie with the remaining names using the ld64 pre-order layout with ULEB offsets iterated to a fixed point. llvm-objcopy copies the trie unchanged, so removed exports stay visible there.

## Code signature (`macho.adhoc-signature`, `macho.code-signature`)

**How others do it**

- **llvm-objcopy (`MachOWriter::writeCodeSignatureData`):** after any change it writes a new linker-style ad-hoc signature: a SuperBlob with one CodeDirectory, `CS_ADHOC | CS_LINKER_SIGNED`, SHA-256 page hashes, and the output file name as identifier. This mirrors lld's `CodeSignatureSection`, and it means llvm-strip keeps arm64 binaries launchable.

**What all-strip does**

- **Adopted:** the signature is kept valid without an identity. all-strip does not build a new signature: when every code directory is ad-hoc and there is no CMS blob with content, it recomputes the code-slot hashes of the existing code directories in place. Primary and alternate directories are all handled, with SHA-1, SHA-256, truncated SHA-256 and SHA-384.
- **Why not regenerate:** the signature never moves, so its size, the code limit, special slots (entitlements, requirements) and the identifier all stay the same.
- **Tested:** rehashing an untouched fixture reproduces the zig and Go linkers' hashes byte for byte.
- **Other signatures:** a real signature (CMS) cannot be refreshed; the user is warned.
- **`macho.code-signature` (risky):** removes the command and cuts the file at the signature when it is last, setting `__LINKEDIT` filesize and vmsize. Otherwise it zeroes the blob.

## Load commands

- **`LC_UUID`:** replaced, never removed: dyld refuses images without one, dylibs and bundles built for the Fall 2021 epoch and executables for Fall 2025 (`MachOAnalyzer.cpp`, `mach_o/Policy.cpp`), and macOS keys local network privacy on it. The `zero` mode gives every stripped program the same UUID, which TN3179 warns makes local network privacy "behave weirdly"; `hash` and `random` do not. The hash mode leaves out the UUID field and the code signature, so the value is a fixed point and a second run changes nothing.
- **`LC_BUILD_VERSION`:** the tool entries are dropped and `ntools` set to 0. The `platform`, `minos` and `sdk` fields are kept, because dyld bases linked-on-or-after behaviour on the SDK version.
- **Dylib commands:** timestamps are set to 2 for loads and 1 for `LC_ID_DYLIB`, the values ld64 writes.
- **`LC_SOURCE_VERSION`:** zeroed.
- **Absolute `LC_RPATH`:** removed (risky), except those in the system directories (`/usr/lib/`, `/System/`, `/Library/Apple/`): Swift programs built for old systems carry `/usr/lib/swift`, which names no one.
- **Install name (`macho.install-name`):** an absolute `LC_ID_DYLIB` outside `/usr/lib/`, `/System/` and `/Library/Apple/` becomes `@rpath/` plus the file name, or plus the path from the innermost `Name.framework/` on. This is `install_name_tool -id`. dyld finds a library through the name stored in each client, so existing clients still load it, and clients linked later need a matching rpath. The pass is risky, not tooling, because dyld4 also uses the install name at run time: when a dylib's ID differs from the path it was loaded from, a later request for exactly that ID reuses the loaded image (`JustInTimeLoader::make` sets `altInstallName`, `matchesPath` compares against it, and `Loader::getLoader` checks loaded images this way before searching rpaths). Renaming the ID moves that alias, so an image that asks for the old name no longer finds the loaded library, and one that asks for `@rpath/<name>` now does.
- **Dependency paths (`macho.dylib-paths`, risky):** loads in a home directory become `@rpath/` or `@loader_path/` plus the same relative name. This is `install_name_tool -change`. Like `-change`, it covers the plain, weak, re-export, lazy and upward loads, but not `LC_ID_DYLIB`. A rewrite that would make two loads name the same library is skipped. In `rpath` mode an executable with no `LC_RPATH` left (after `macho.rpath`) cannot resolve the new name, so the pass declines there unless forced.
- **Dylib command layout:** adopted from cctools. The name follows the 24-byte `dylib_command` (name offset 24), `cmdsize` is rounded to 4 bytes for 32-bit files and 8 for 64-bit, the padding is zero, and the timestamp and version fields are kept. LLVM always rounds to 8 bytes and never resets the name offset; arwen hard-codes offset 24.
- **Room:** cctools grows the load commands into the header padding (up to the first non-zerofill section, keeping 16 bytes for a future signature) and refuses with "larger updated load commands do not fit" otherwise. all-strip never grows commands: a rename that does not fit in its own command is skipped and reported. Replacing a home-directory path with `@rpath/` almost always shortens the name; `@loader_path/` is 6 bytes longer and can miss on short paths.
- **Signatures:** cctools regenerates linker-signed signatures and otherwise warns that the signature is invalid; llvm-objcopy regenerates an ad-hoc one; arwen tells the user to run `codesign`. all-strip regenerates any ad-hoc signature (cctools only linker-signed ones) through `macho.adhoc-signature`, and warns about one made with a certificate.
- **Function starts and data-in-code:** removed and their data zeroed, by default: profilers, crash tools and disassemblers read them, the loader does not, and ld64 leaves them out on request (`-no_function_starts`, `-no_data_in_code_info`). Not yet run on a Mac.
- **Rewriting:** load commands are edited as a list and written back once into the header area, padded with zeros. `ncmds` and `sizeofcmds` are updated; nothing outside the header moves.

## Sections

- **`__DWARF` (Go and other non-Apple linkers) and `__LLVM` (bitcode):** zeroed in place.
- **dSYM and debug map:** Apple's toolchain keeps DWARF in the `.o` files the debug map points to, so removing the STABs is what cuts that link.
- **Rust crate metadata (`macho.rust-metadata`):** a Rust dylib keeps it in `__DATA,.rustc`, which is mapped, so it is zeroed in place. Only rustc reads it, to compile against the library; proc-macros, which rustc loads, keep it (as on ELF, see `elf.md`). cargo-auditable's `.dep-v0`, matched by section name in any segment, is zeroed the same way (`rust.audit-data`, see `scrub.md`).

## Fat files

Each slice is processed as a thin image at its existing offset. If a slice shrinks (signature removal), `fat_arch.size` is updated and the freed bytes are zeroed; no slice moves.

## Target environments (platforms)

**Detection:** the platform and minimum OS version from `LC_BUILD_VERSION`, or else from `LC_VERSION_MIN_MACOSX`, `_IPHONEOS`, `_TVOS` or `_WATCHOS`. A zippered library has a second `LC_BUILD_VERSION` for Mac Catalyst and is reported as macOS. The slices of a fat file are merged: the same platform keeps the lowest minimum version, and different platforms give `unknown`.

**What depends on it:** only the code signature.

- **Device platforms** (iOS, tvOS, watchOS, visionOS, bridgeOS): Apple's Platform Security guide says they "require that all executable code be signed using an Apple-issued certificate". So `macho.code-signature` declines on every architecture there, not only arm64, unless forced. A real signature that is now stale gets a warning naming the platform and the certificate it needs.
- **macOS, Mac Catalyst and the simulators** run on macOS and keep the existing rule: arm64 needs a signature, and an ad-hoc one is refreshed.
- **Not verified:** whether those devices reject ad-hoc signatures outright, what the simulators require, and DriverKit. No sourced page answered these, so all-strip refreshes ad-hoc signatures everywhere, as before. Nothing was run on a device; the platforms are tested on fixtures with the platform field patched.
