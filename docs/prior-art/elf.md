# ELF passes: prior-art review

Sources read before implementing (December 2026):

- **sstrip:** ELFkickers `sstrip/sstrip.c` (BR903/ELFkickers master).
- **llvm-objcopy:** `llvm/lib/ObjCopy/ELF/ELFObjcopy.cpp` and `ELFObject.cpp` (llvm-project main).
- **patchelf:** `src/patchelf.cc` (NixOS/patchelf master).
- **object-rewrite:** `crates/rewrite/src/elf.rs` (gimli-rs/object master).
- **GNU binutils and eu-strip:** from the research notes in `research_notes/`, because their sources could not be fetched (mirrors returned 404).

## Removing unloaded sections (`elf.symtab`, `elf.debug`, `elf.comment`, `elf.debuglink`, `elf.build-flags`, `elf.other-nonalloc`)

**How others do it**

- **llvm-objcopy:** `--strip-all` removes every section that is non-`SHF_ALLOC` and has no parent segment, except `.shstrtab`, `.gnu.warning*`, `.gnu_debuglink` and `SHT_ARM_ATTRIBUTES` (kept for a Debian packaging bug).
  - Debug sections are matched by the `.debug*` prefix plus `.gdb_index`.
  - Removing a section that a kept section links to (`sh_link`) is an error unless broken links are allowed (`removeSectionReferences`).
  - The writer then lays the whole file out again.
- **GNU strip:** removes only what BFD flags as debugging, and keeps `.gnu_debuglink`/`.gnu_debugaltlink` explicitly.
- **eu-strip:** never removes `SHT_NOTE` sections and keeps `.comment` by default.

**What all-strip does**

- **From LLVM, the predicate "non-alloc and not inside any segment"**, applied per section: a section lying before the end of the image but in no segment (between the segments of a file patchelf grew, or under RISC-V's unloaded `PT_RISCV_ATTRIBUTES`) is zeroed in place instead of keeping everything after it.
- **Unknown unloaded sections stay.** GNU strip and llvm-strip remove every unloaded section; all-strip removes only those it knows as toolchain metadata (notes, attributes, LLVM and GCC sections, `.ident` and the like). Anything else may be a program's own data, found through the section headers: PyInstaller's `pydata`, staticx's `.staticx.archive`. Such a section stays, with the headers, unless `elf.other-nonalloc` is forced.
- **Data between sections** that no section covers counts as appended data: it keeps its offset unless `elf.trailing-data` removes it, and the report counts it.
- **Adopted: keep link targets.** A section that a kept section references through `sh_link` (or through `sh_info` for relocation sections) is kept instead of failing the run, and the skip is reported.
- **Improvement: no relayout.** LLVM and GNU lay out the whole file again; all-strip keeps every byte up to the end of the last segment where it is, and rebuilds only the unloaded tail. The loaded image is therefore provably unchanged, and the validator checks this.
- **Improvement: privacy defaults.** `.gnu_debuglink`, `.comment` and notes outside segments are removed by default, each behind its own switch. The ARM attributes exception is not needed for executables and is dropped by `elf.other-nonalloc`.
- **Section indices change** when sections are removed:
  - `sh_link`, `sh_info` (for `SHF_INFO_LINK` and REL/RELA sections) and `e_shstrndx` are remapped.
  - `st_shndx` in a kept `.symtab` and in `.dynsym` is remapped; for `.dynsym` this is an in-place edit.
  - In practice, removed sections follow all allocated ones, so the remap is the identity for loaded data.
- **Relocatable objects (`ET_REL`) are not handled.** sstrip takes the same stance: only `ET_EXEC` and `ET_DYN`.

## Section header table (`elf.section-headers`)

**How sstrip does it:** it keeps the bytes up to the end of the program header table or the last segment (`p_type != PT_NULL`), whichever is later, and truncates the file. It zeroes `e_shoff`, `e_shnum` and `e_shstrndx` only when the table lies past the new end, and leaves `e_shentsize` alone. Its `-z` option also trims trailing zero bytes inside segments by shrinking `p_filesz`; all-strip does not adopt this, because it changes the layout of loaded data.

**What all-strip does**

- **Adopted:** the same end-of-image computation. All four header fields are zeroed, `e_shentsize` included, as llvm-objcopy and eu-strip `--strip-sections` do; no loader reads it once `e_shnum` is 0 (bionic fails earlier, on the missing headers).
- **Improvement: appended data survives.** sstrip silently drops data appended after the image (self-extracting payloads). all-strip keeps it unless `elf.trailing-data` is enabled.
- **Shared libraries:** glibc's and musl's loaders never read section headers, so they go from libraries too. Checked on the whole library closure of a Python and Qt 5 program, stripped in place on Debian (glibc, 129 files) and on Alpine (musl, 194 files). Linking against such a library then fails, which is not all-strip's concern: only running is. The pass declines, unless forced, where something reads them at run time: Android's linker, Qt 5's plugin loader (which reads `.qtmetadata`; a platform plugin without section headers is not found, while Qt 6 plugins load without them), rustc loading a proc-macro, and libraries whose C library is not known (an Android library without the NDK's note looks like a musl one). A PIE executable is told apart from a library by the presence of `PT_INTERP`.

## Rust crate metadata (`elf.rust-metadata`)

**What it is:** a Rust dylib (`--crate-type dylib`, and every proc-macro) carries its crate metadata in the unloaded `.rustc` section: item names, source file names and crate hashes. rustc reads it to compile crates against the library, and when it loads a proc-macro. Nothing reads it when a program runs. GNU strip keeps it, as it keeps every section it does not know; llvm-strip removes it with every other unloaded section.

**What all-strip does**

- Removes `.rustc` with the other unloaded sections. Its own pass id lets it stay without keeping everything `elf.other-nonalloc` removes; while it stays, so do the section headers rustc finds it through.
- rustc defines a dynamic symbol `rust_metadata_<crate>_<hash>` inside `.rustc`. When the section goes and the headers stay, the symbol's section index becomes that of `.shstrtab`, another unloaded section. It must not become undefined, nor absolute: glibc adds the load address to every defined symbol except an `SHN_ABS` one, and skips one with value 0 unless it is absolute (`check_match`), so `SHN_ABS` would change what `dlsym` returns. Without headers the old index stays; nothing can resolve it then.
- Proc-macros, recognised by their exported `__rustc_proc_macro_decls_*` symbol, keep `.rustc` and their section headers.
- Checked by `tests/docker/real-binaries.sh`: a program built against an unstripped dylib runs against the stripped one, and rustc runs with its own `librustc_driver.so` stripped.

## Notes inside segments (`elf.build-id`, `elf.package-note`, `elf.abi-note`, `elf.gnu-property`)

**How others do it:** no tool found removes notes inside `PT_NOTE`.

- llvm-objcopy's `--remove-note` explicitly excludes notes in segments.
- eu-strip never touches notes.
- debugedit recomputes the build-id but keeps it.

**What all-strip does (improvement):** it overwrites notes in place, keeping each note frame valid so every note parser still walks the list.

- **build-id:** the descriptor is replaced by a hash of the stripped output (default), zeros, or random bytes. Its length is kept.
- **package note:** the JSON is replaced by `{}` followed by NULs, which is still a valid empty JSON object.
- **ABI tag:** the kernel version words are zeroed, by default. The OS word stays. (Current glibc no longer compares the note with the running kernel.)
- **GNU property:** the descriptor is zeroed and the note type changed, and `PT_GNU_PROPERTY` is turned into `PT_NULL`. This disables CET, BTI and GCS marking, so the pass is risky and off by default: where GCS is enforced, glibc refuses to load an unmarked object.

## RPATH and `.dynstr` (`elf.rpath`, `elf.dynstr-slack`)

**How others do it**

- **patchelf `--remove-rpath`:** compacts `.dynamic` in place by dropping the entries, zeroing the tail and fixing `DT_MIPS_RLD_MAP_REL`, which is relative to its own slot.
- **patchelf `--shrink-rpath`:** keeps only directories that contain a needed library. This needs the target file system, which all-strip cannot see.
- **patchelf leaves the old string in `.dynstr`**, so the path still leaks.
- **chrpath:** can only shorten paths in place.

**What all-strip does**

- **Adopted from patchelf:** in-place compaction with DT_NULL fill, and the `DT_MIPS_RLD_MAP_REL` adjustment.
- **Mode `drop-absolute` (default):** keeps `$ORIGIN`-relative and relative components and rewrites the string in place (shorter, NUL-padded).
- **Mode `remove`:** drops the entries.
- **RPATH next to RUNPATH:** glibc and musl ignore `DT_RPATH` when `DT_RUNPATH` is present. Such an RPATH goes whole in either mode, so removing the RUNPATH cannot bring it into force.
- **Improvement: the old path does not survive.** The bytes of the old string are zeroed when no other dynamic entry, symbol or version record references them.
- **`elf.dynstr-slack`** applies the same reference analysis to the whole `.dynstr`. It covers every string-valued dynamic tag, symbol names, and verneed/verdef names. It declines when `.dynamic` contains any tag it does not know, because an unknown tag might reference a string. The processor tags it knows (elfutils `elf.h`, LLVM `DynamicTags.def`) are AArch64's (BTI and PAC PLT, variant PCS, MTE, PAuth RELR), PowerPC's, RISC-V's variant calling convention, and every MIPS tag but `DT_MIPS_IVERSION` and `DT_MIPS_PERF_SUFFIX` (string offsets) and `DT_MIPS_LIBLIST` (whose entries name strings). Checked on MIPS and RISC-V programs and libraries built by Debian's cross compilers: they run the same under qemu-user after `default` and `max`.

## Trailing data (`elf.trailing-data`)

**How sstrip does it:** it drops anything after the image implicitly.

**What all-strip does:** this is a separate, risky pass. It removes only bytes that no segment, section or section header table covers, after the image or between the sections that follow it. It is held for AppImages, .NET single-file apps and PyInstaller bundles whose program is that data, which their runtimes find at its file offset or from the end of the file; a forced pass goes ahead.

## Target environments (Android, musl)

Sources read (December 2026): bionic's `android-changes-for-ndk-developers.md`, `linker/linker_phdr.cpp` (`ElfReader::VerifyElfHeader`, `ReadSectionHeaders`, `ReadDynamicSection`) and `linker/linker_main.cpp`.

- **Section headers on Android:** "Missing Section Headers (Enforced for API level >= 24)". In the current code `ReadSectionHeaders` fails with "has no section headers" whatever the target API level, and from API 26 `VerifyElfHeader` also rejects a wrong `e_shentsize` or a zero `e_shstrndx`. `ReadDynamicSection` finds `.dynamic` through the section headers and, from API 26, requires its offset and size to match `PT_DYNAMIC` and its link to be a string table.
- **Which files that covers:** `ElfReader` reads every library the linker loads. The kernel maps a program started normally, and the linker then takes its program headers from the auxiliary vector, so the section headers of a program are only read when it is started through the linker (`linker64 <program>`). all-strip keeps them on both, unless the pass is forced, and then warns.
- **Detection:** the NDK's crt objects add `.note.android.ident` (name `Android`, type 1, API level in the descriptor) to programs and libraries; the interpreter `/system/bin/linker64` identifies programs without it. A library that needs only `libc.so` can be for musl or for Android and is reported as `unknown`.
- **Every refusal, mapped to the passes:** a grep of `DL_ERR` and `DL_ERROR_AFTER` in `linker_phdr.cpp` and `linker.cpp` (main, December 2026) lists the checks. Those an edit by all-strip can affect are the section header checks above and the `.dynstr` that `.dynamic` links to lying inside the file; the output is checked for all of them. The rest concern data all-strip never edits: ELF identity, program headers, W+E segments, `PT_NOTE` contents, text relocations, hash tables, `DT_NEEDED` (whose strings `elf.dynstr-slack` keeps), version records and the relocation tables.
- **Android dynamic tags:** `DT_ANDROID_REL`, `_RELSZ`, `_RELA`, `_RELASZ` (0x6000000f to 0x60000012) and `DT_ANDROID_RELR*` (0x6fffe000, 0x6fffe001, 0x6fffe003, 0x6fffe005) hold packed relocation tables, not strings (bionic `libc/include/elf.h`). They sit in the OS-specific range, so `elf.dynstr-slack` accepts them only for Android files. A build with `--pack-dyn-relocs=android+relr` has them; before this, the pass declined on it.
- **musl:** `ldso/dynlink.c` never reads `e_sh*` or section headers, so headerless libraries are fine. No pass needed an exception for the musl fixtures, which run unchanged after stripping with every preset and every pass alone in the Linux suite.
- **What general tools do:** GNU strip, llvm-objcopy, sstrip and patchelf know file formats and CPUs, not loaders. Android's guidance is to drop build steps that strip section headers; the environment knowledge lives in the build systems (Soong, `dh_strip`, `find-debuginfo`) that choose the flags.
