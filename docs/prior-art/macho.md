# Mach-O passes: prior-art review

Sources read before implementing (December 2026):

- **llvm-objcopy:** `llvm/lib/ObjCopy/MachO/MachOObjcopy.cpp`, `MachOLayoutBuilder.cpp`, `MachOWriter.cpp` (llvm-project main).
- **cctools strip:** `misc/strip.c` (apple-oss-distributions/cctools main): the symbol selection and the indirect symbol table handling.

Downloaded but not reviewed in detail: cctools `install_name_tool.c`. Not reviewed: LIEF and arwen.

## Symbols (`macho.stabs`, `macho.local-symbols`, `macho.exported-symbols`)

**How others do it**

- **llvm-objcopy:** never removes a symbol that is referenced (`N->Referenced`: from the indirect symbol table or relocations), or one whose `n_desc` has `REFERENCED_DYNAMICALLY`. `--strip-debug` removes `N_STAB` entries, "consistent with cctools' strip". `--discard-all` removes non-`N_EXT` symbols. The layout builder then lays out all of `__LINKEDIT` again and recomputes the `LC_DYSYMTAB` group boundaries from the sorted table.
- **cctools strip:** keeps a `saves[]` map from old to new symbol indices. It rewrites the indirect symbol table and external relocations through it, and checks the indirect table for symbols that must stay.

**What ustrip does**

- **Adopted:** the same keep rules (referenced, `REFERENCED_DYNAMICALLY`, undefined symbols) and the same index remap of the indirect symbol table, external relocations and `LC_DYSYMTAB` ranges.
- **Improvement, no relayout:** the nlist array, indirect symbol table and string table are rewritten inside the span they already occupy. The string table is padded to fill it, so `__LINKEDIT` keeps no gaps, nothing else moves, and the code signature offset stays valid. When other data sits in that span, the tables are rewritten at their own offsets and the freed bytes zeroed.
- **Declines** when old-style TOC or module tables, or section relocations, refer to symbol indices.
- **`macho.exported-symbols`:** only for executables. It keeps `__mh_execute_header` and weak definitions, which are coalesced across images through the export trie, and rebuilds the export trie with the remaining names using the ld64 pre-order layout with ULEB offsets iterated to a fixed point. llvm-objcopy copies the trie unchanged, so removed exports stay visible there.

## Code signature (`macho.adhoc-signature`, `macho.code-signature`)

**How others do it**

- **llvm-objcopy (`MachOWriter::writeCodeSignatureData`):** after any change it writes a new linker-style ad-hoc signature: a SuperBlob with one CodeDirectory, `CS_ADHOC | CS_LINKER_SIGNED`, SHA-256 page hashes, and the output file name as identifier. This mirrors lld's `CodeSignatureSection`, and it means llvm-strip keeps arm64 binaries launchable.

**What ustrip does**

- **Adopted:** the signature is kept valid without an identity. ustrip does not build a new signature: when every code directory is ad-hoc and there is no CMS blob with content, it recomputes the code-slot hashes of the existing code directories in place. Primary and alternate directories are all handled, with SHA-1, SHA-256, truncated SHA-256 and SHA-384.
- **Why not regenerate:** the signature never moves, so its size, the code limit, special slots (entitlements, requirements) and the identifier all stay the same.
- **Tested:** rehashing an untouched fixture reproduces the zig and Go linkers' hashes byte for byte.
- **Other signatures:** a real signature (CMS) cannot be refreshed; the user is warned.
- **`macho.code-signature` (risky):** removes the command and cuts the file at the signature when it is last, setting `__LINKEDIT` filesize and vmsize. Otherwise it zeroes the blob.

## Load commands

- **`LC_UUID`:** replaced, never removed (macOS 15 needs it for local-network privacy prompts). The hash mode leaves out the UUID field and the code signature, so the value is a fixed point and a second run changes nothing.
- **`LC_BUILD_VERSION`:** the tool entries are dropped and `ntools` set to 0. The `platform`, `minos` and `sdk` fields are kept, because dyld bases linked-on-or-after behaviour on the SDK version.
- **Dylib commands:** timestamps are set to 2 for loads and 1 for `LC_ID_DYLIB`, the values ld64 writes.
- **`LC_SOURCE_VERSION`:** zeroed.
- **Absolute `LC_RPATH`:** removed (risky).
- **Function starts and data-in-code:** removed (risky) and their data zeroed.
- **Rewriting:** load commands are edited as a list and written back once into the header area, padded with zeros. `ncmds` and `sizeofcmds` are updated; nothing outside the header moves.

## Sections

- **`__DWARF` (Go and other non-Apple linkers) and `__LLVM` (bitcode):** zeroed in place.
- **dSYM and debug map:** Apple's toolchain keeps DWARF in the `.o` files the debug map points to, so removing the STABs is what cuts that link.

## Fat files

Each slice is processed as a thin image at its existing offset. If a slice shrinks (signature removal), `fat_arch.size` is updated and the freed bytes are zeroed; no slice moves.
