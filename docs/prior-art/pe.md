# PE passes: prior-art review

Sources read before implementing (December 2026):

- **lld:** `lld/COFF/Writer.cpp` (llvm-project main): `/Brepro`, DOS stub, checksum, linker version.
- **llvm-objcopy:** `llvm/lib/ObjCopy/COFF/COFFObjcopy.cpp` and `COFFWriter.cpp`.
- **ducible:** `src/ducible/patch_image.cpp` (jasonwhite/ducible, archived 2023).
- **osslsigncode:** `pe.c` (mtrojnar/osslsigncode master), signature removal.
- **Research notes:** for the Rich header (bytepointer, VB2019 paper), msvcpp-normalize-pe and the PE format specification.
- **Target environments:** the PE format specification (MicrosoftDocs `pe-format.md`: subsystem values, `CheckSum`, `FORCE_INTEGRITY`), Microsoft's kernel-mode code signing policy, LLVM `BinaryFormat/COFF.h`, and EDK2's `BasePeCoffLib/BasePeCoff.c` and `DxeImageVerificationLib.c` (December 2026).

## Rich header (`pe.rich-header`)

**How others do it**

- Removal tools (richie_rich, RichKiller) and the bytepointer analysis zero the block from the `DanS` marker through `Rich` and its 4-byte XOR key.
- The block is not referenced by anything, so zeroing is enough. The checksum must be updated when it is non-zero.
- MSVC's undocumented `/emittoolversioninfo:no` avoids the header at build time.

**What ustrip does**

- **Adopted:** locate `Rich`, read the key, search backwards for `DanS ^ key`, and zero the block together with the padding up to the PE header.
- **Improvement:** the checksum is fixed as part of the same run (`pe.checksum`).

## DOS stub (`pe.dos-stub`)

**How others do it:** lld writes its own stub ending in `mode.$` (no CR CR LF) with mostly zero DOS header fields. MSVC writes `mode.\r\r\n$` with `e_maxalloc = 0xffff` and `e_sp = 0xb8`. The stub alone therefore tells linker families apart.

**What ustrip does:** writes the canonical Microsoft header fields and 64-byte stub (the most common form in the wild) and keeps `e_lfanew`.

## Timestamps (`pe.timestamp`, `pe.dir-timestamps`)

**How others do it**

- **ducible:** patches the COFF header, export directory, root resource directory and every debug directory entry with a fixed date (1 January 2010). It avoids 0 because "it has a special meaning".
- **lld `/Brepro`:** writes the low 32 bits of a content hash into all of them and adds a REPRO debug entry.
- **msvcpp-normalize-pe:** writes the constant 1.

**What ustrip does**

- **Adopted from lld:** the hash. The COFF stamp becomes a hash of the stripped output, so different DLLs keep different stamps and bound-import identity checks stay meaningful. A `zero` mode is offered.
- **Improvement: more directories.** ducible patches only the root resource directory; ustrip zeroes the timestamp of every resource directory table at every level, plus the load-config stamp and the delay-import `dwTimeStamp`. 0 means "not bound" for delay imports, so the delay-load helper resolves names normally.
- **Import descriptors are left alone:** their stamp selects old-style or new-style binding.

## Debug directory (`pe.debug-directory`, `pe.cet-debug-entry`)

**How others do it**

- **ducible, msvcpp-normalize-pe:** replace the CodeView GUID/age and REPRO hash but keep the PDB path, which is the most identifying part.
- **llvm-objcopy (`COFFWriter::patchDebugDirectory`):** never removes entries. After relayout it only rewrites each entry's `PointerToRawData`; the CodeView payload, PDB path included, survives `--strip-all`.
- **LIEF:** has a `remove_debug` builder option; whether it keeps the CET entry was not checked in its source (unverified).

**What ustrip does (improvement)**

- Removes every entry (CodeView with the PDB path, POGO, VC_FEATURE, ILTCG, REPRO, embedded PDB, PDB checksum, FPO, MISC) and zeroes each payload, whether it sits inside a section or only in the file.
- The `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS` entry is kept, because Windows reads it for CET shadow-stack compatibility. Removing it is a separate, risky pass.
- The array is compacted in place and the data directory size updated.

## Linker version (`pe.linker-version`)

**What ustrip does:** adopts lld's reasoning and sets 14.0. A value of 0.0 makes Authenticode verification fail on Windows 7.

## COFF symbols and MinGW debug sections (`pe.coff-symbols`)

**How others do it**

- **GNU strip on PE:** removes the COFF symbol table.
- **llvm-objcopy (`COFFObjcopy.cpp`):** `--strip-debug` and `--strip-all` remove sections that are both `isDebugSection` (`.debug*`) and `IMAGE_SCN_MEM_DISCARDABLE`. `COFFWriter` then lays out every section again, recomputes `SizeOfImage` from the last section, clears `PointerToSymbolTable` when nothing is left, and sets `CheckSum` to 0 instead of recomputing it.

**What ustrip does**

- Resolves long section names (`/4` refers to the COFF string table) before the table is dropped.
- Removes trailing discardable `.debug_*` sections: their headers are removed, `NumberOfSections` and `SizeOfImage` are reduced, and the raw data is cut.
- Debug sections that are not trailing are zeroed in place, because removing them would move other sections.
- Clears `PointerToSymbolTable` and `NumberOfSymbols`.

## Checksum (`pe.checksum`)

**How others do it:** lld and osslsigncode use the RFC 1071 fold: 16-bit little-endian words, folded, plus the file length, computed with the checksum field zeroed. llvm-objcopy does not recompute it: it writes 0. Kernel-mode drivers need a valid checksum to load.

**What ustrip does**

- **Adopted:** the same algorithm.
- **Improvement:** the checksum is recomputed only when it was non-zero, so an unchecked image stays unchecked. Enabling the pass explicitly forces the computation.

## Authenticode (`pe.authenticode`)

**How osslsigncode does it:** assumes the certificate table is the last part of the file (true since MS12-024), truncates at its offset, clears data directory 4 and recomputes the checksum.

**What ustrip does**

- **Adopted:** the same steps.
- **Improvement:** when another strip pass changes a signed file and this pass is off, the user is warned that the signature is now invalid.

## Overlay and version resource (`pe.overlay`, `pe.version-info`)

**Overlay:** the bytes after the last section's raw data that are not the certificate table. stripcert and UPX document that removing them breaks installers, so the pass is risky.

**Version resource**

- rcedit can only set version resources; no surveyed tool deletes them.
- ustrip removes the `RT_VERSION` (16) entry from the root resource directory in place (later entries shift up, the count is decremented) and zeroes the orphaned data blobs.
- Real-binary runs showed that MUI-enabled images, most of System32, fail with `ERROR_RESOURCE_TYPE_NOT_FOUND` once the version resource is gone, unless their `.mui` file sits next to them. The pass therefore declines on images with an `MUI` resource unless it is enabled explicitly.

## Image base (`pe.image-base`)

GNU ld's `--enable-auto-image-base`, the MinGW default for DLLs, derives the preferred base from a hash of the output file name as given on the command line. The privacy diff confirmed it: the same DLL built by two users at `/tmp/privacy/<user>/fix.dll` got different bases, and the difference spread to every absolute pointer.

The way to change a base is the one Cygwin's `rebase`, `editbin /REBASE` and the Windows loader use:

- add the delta to every `IMAGE_REL_BASED_HIGHLOW`/`DIR64` target listed in `.reloc`;
- then set `ImageBase`.

These sources were not re-read for this note. The fixture test checks each relocation target against the delta, and run-equivalence loads the rebased `fix.dll` from `hello.exe`.

ustrip moves DLLs to MSVC's default base: `0x180000000` for PE32+, `0x10000000` for PE32. Unless the pass is enabled explicitly, it declines when the base can matter:

- non-ASLR DLLs;
- DLLs that import `cygwin1.dll` or `msys-2.0.dll`, because fork() relies on their distinct bases, which is why Cygwin ships `rebaseall`.

Images with stripped relocations or other relocation kinds are always left alone.

## Target environments (subsystems)

**Detection:** the optional header's subsystem field. GUI (2) and console (3) are one environment, `windows`: the difference means nothing to the loader, and for a DLL nothing at all. Native (1) is `windows-native`, EFI applications, drivers and ROMs (10 to 13) are `efi`, and the boot application (16), Windows CE (9) and Xbox (14) have their own values. OS/2, POSIX and the rest are `unknown`.

**What depends on it:** only signatures and the checksum. No pass declines.

- **Drivers:** the specification says the checksum of all drivers is checked when they load. When `pe.checksum` is off and a changed driver had a non-zero checksum, ustrip warns. Windows 10 version 1607 and later loads only signed kernel-mode drivers (Microsoft's code signing policy; older versions require it on 64-bit only), so a stale or removed signature gets a warning that says so. The native subsystem also covers native programs such as smss.exe, so the warning says "if this is a kernel-mode driver".
- **`FORCE_INTEGRITY`** (DllCharacteristics 0x80, "Code Integrity checks are enforced"): the same warning on any subsystem.
- **UEFI:** EDK2's loader reads neither the checksum nor anything ustrip zeroes. It skips a debug directory whose RVA is 0 and reads only CodeView entries. With Secure Boot on, `DxeImageVerificationLib` refuses an image whose signature fails, so the warning names Secure Boot.
- **Declining is no help:** a changed image's signature is invalid whether it is kept or removed, and unlike Mach-O's ad-hoc signatures there is nothing ustrip can refresh. So `pe.authenticode` warns rather than declines.
- **Not checked:** the .NET strong-name hash, and whether native programs other than drivers (smss.exe) are verified the same way. None of this was run on Windows in kernel mode or under UEFI.
