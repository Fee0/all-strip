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

**What all-strip does**

- **Adopted:** locate `Rich`, read the key, search backwards for `DanS ^ key`, and zero the block from `DanS` through the key.
- **Improvement:** the checksum is fixed as part of the same run (`pe.checksum`).

## DOS stub (`pe.dos-stub`)

**How others do it:** lld writes its own stub ending in `mode.$` (no CR CR LF) with mostly zero DOS header fields. MSVC writes `mode.\r\r\n$` with `e_maxalloc = 0xffff` and `e_sp = 0xb8`. The stub alone therefore tells linker families apart.

**What all-strip does:** writes the canonical Microsoft header fields up to the reserved words (0x1c) and the 64-byte stub (the most common form in the wild), and keeps `e_lfanew`. It does so only where the bytes at 0x40 are a linker's stub (MSVC, lld and GNU ld; Borland and Watcom) and nothing but zeros and the Rich header follows them: a program may keep its own data there. Old Inno Setup keeps "Inno" and an offset at 0x30, in the reserved words, and Wine marks its builtin DLLs with text at 0x40. Anything else is left as it is and the pass is reported as skipped.

## Timestamps (`pe.timestamp`, `pe.dir-timestamps`)

**How others do it**

- **ducible:** patches the COFF header, export directory, root resource directory and every debug directory entry with a fixed date (1 January 2010). It avoids 0 because "it has a special meaning".
- **lld `/Brepro`:** writes the low 32 bits of a content hash into all of them and adds a REPRO debug entry.
- **msvcpp-normalize-pe:** writes the constant 1.

**What all-strip does**

- **Adopted from lld:** the hash. The COFF stamp becomes a hash of the stripped output, so different DLLs keep different stamps and bound-import identity checks stay meaningful. A `zero` mode is offered.
- **Improvement: more directories.** ducible patches only the root resource directory; all-strip zeroes the timestamp of every resource directory table at every level, plus the load-config stamp and the delay-import `dwTimeStamp`. 0 means "not bound" for delay imports, so the delay-load helper resolves names normally.
- **Import descriptors are left alone:** their stamp selects old-style or new-style binding.

## Debug directory (`pe.debug-directory`, `pe.cet-debug-entry`)

**How others do it**

- **ducible, msvcpp-normalize-pe:** replace the CodeView GUID/age and REPRO hash but keep the PDB path, which is the most identifying part.
- **llvm-objcopy (`COFFWriter::patchDebugDirectory`):** never removes entries. After relayout it only rewrites each entry's `PointerToRawData`; the CodeView payload, PDB path included, survives `--strip-all`.
- **LIEF:** has a `remove_debug` builder option; whether it keeps the CET entry was not checked in its source (unverified).

**What all-strip does (improvement)**

- Removes every entry (CodeView with the PDB path, POGO, VC_FEATURE, ILTCG, REPRO, embedded PDB, PDB checksum, FPO, MISC) and zeroes each payload, whether it sits inside a section or only in the file.
- The `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS` entry is kept, because Windows reads it for CET shadow-stack compatibility. Removing it is a separate, risky pass.
- The array is compacted in place and the data directory size updated.

**Payload pointers:** no loader reads an entry's `PointerToRawData`, and tools that lay a file out again leave it stale; llvm-objcopy and GNU ld recompute it from `AddressOfRawData`. all-strip zeroes a loaded payload only where the two agree, and one that is not loaded only where it lies outside every section. Otherwise the entry still goes, its payload stays and is reported. Before, a stale pointer into code made all-strip zero code.

## Linker version (`pe.linker-version`)

**What all-strip does:** adopts lld's reasoning and sets 14.0. A value of 0.0 makes Authenticode verification fail on Windows 7.

## COFF symbols and MinGW debug sections (`pe.coff-symbols`)

**How others do it**

- **GNU strip on PE:** removes the COFF symbol table.
- **llvm-objcopy (`COFFObjcopy.cpp`):** `--strip-debug` and `--strip-all` remove sections that are both `isDebugSection` (`.debug*`) and `IMAGE_SCN_MEM_DISCARDABLE`. `COFFWriter` then lays out every section again, recomputes `SizeOfImage` from the last section, clears `PointerToSymbolTable` when nothing is left, and sets `CheckSum` to 0 instead of recomputing it.

**What all-strip does**

- Resolves long section names (`/4` refers to the COFF string table) before the table is dropped, and replaces each kept one by its first 8 bytes. Windows never reads section names, but a program reading its own file may: Go's `debug/pe` (`buildinfo.ReadFile(os.Executable())`) refuses a name it cannot resolve. llvm-objcopy writes a new string table holding only the section names instead.
- `.gnu_debuglink` (the name and CRC of a separate debug file) goes with the debug sections.
- Removes trailing discardable `.debug_*` sections: their headers are removed, `NumberOfSections` and `SizeOfImage` are reduced, and the raw data is cut.
- Debug sections that are not trailing are zeroed in place, because removing them would move other sections. As for cutting, and as llvm-objcopy requires, only discardable ones that hold no data directory.
- The symbol table is zeroed in place only where it lies in no section but a debug section. The loader never reads `PointerToSymbolTable`; one that leads into code (stale, or crafted) only loses the pointer. Before, all-strip zeroed the code it pointed at.
- Sets `IMAGE_FILE_LINE_NUMS_STRIPPED`, `LOCAL_SYMS_STRIPPED` and `DEBUG_STRIPPED`, as GNU strip and ld do (`coffcode.h`), when the symbols or debug sections went: without them a stripped image still says it was built with symbols. No loader reads these bits.
- Clears `PointerToSymbolTable` and `NumberOfSymbols`.

## Checksum (`pe.checksum`)

**How others do it:** lld and osslsigncode use the RFC 1071 fold: 16-bit little-endian words, folded, plus the file length, computed with the checksum field zeroed. llvm-objcopy does not recompute it: it writes 0. Kernel-mode drivers need a valid checksum to load.

**What all-strip does**

- **Adopted:** the same algorithm.
- **Improvement:** the checksum is recomputed only when it was non-zero, so an unchecked image stays unchecked. Forcing the pass forces the computation.

## Authenticode (`pe.authenticode`)

**How osslsigncode does it:** assumes the certificate table is the last part of the file (true since MS12-024), truncates at its offset, clears data directory 4 and recomputes the checksum.

**What all-strip does**

- **Adopted:** the same steps.
- **Improvement:** when another strip pass changes a signed file and this pass is off, the user is warned that the signature no longer matches the file.

## Overlay and version resource (`pe.overlay`, `pe.version-info`)

**Overlay:** the bytes after the last section's raw data that are not the certificate table. stripcert and UPX document that removing them breaks installers, so the pass is risky.

**NSIS installers** (Source/exehead/fileform.c `loadHeaders`, exec.c `EW_WRITEUNINSTALLER`, build.cpp, NSIS master, December 2026) find their first header (flags, `0xDEADBEEF`, `NullsoftInst`) at a 512-byte boundary and, unless built with `CRCCheck off`, check a CRC-32 over the file from offset 512 to the end of their data. The uninstaller an installer writes is its own file up to that header, with the uninstaller icons patched in, followed by data whose CRC the compiler took over that code as it was built. Refreshing the installer's CRC would therefore not be enough: every uninstaller it writes would fail its check. So on such an installer every pass that edits past offset 512 is held (a forced one goes ahead), the header passes run when the section table starts before offset 512, and `pe.overlay` is held too. Checked with an installer built by makensis 3: the default preset broke it before (exit code 2, the integrity check); now it installs, and its uninstaller uninstalls.

**Inno Setup installers, .NET single-file apps and PyInstaller bundles** read their data or their program from the overlay too, so `pe.overlay` is held for them (on Inno Setup installers every pass is held). A forced pass goes ahead.

**Version resource**

- rcedit can only set version resources; no surveyed tool deletes them.
- all-strip removes the `RT_VERSION` (16) entry from the root resource directory in place (later entries shift up, the count is decremented) and zeroes the orphaned data blobs.
- Real-binary runs showed that MUI-enabled images, most of System32, fail with `ERROR_RESOURCE_TYPE_NOT_FOUND` once the version resource is gone, unless their `.mui` file sits next to them. The pass therefore declines on images with an `MUI` resource unless it is forced.

## Image base (`pe.image-base`)

GNU ld's `--enable-auto-image-base`, the MinGW default for DLLs, derives the preferred base from a hash of the output file name as given on the command line. The privacy diff confirmed it: the same DLL built by two users at `/tmp/privacy/<user>/fix.dll` got different bases, and the difference spread to every absolute pointer.

The way to change a base is the one Cygwin's `rebase`, `editbin /REBASE` and the Windows loader use:

- add the delta to every `IMAGE_REL_BASED_HIGHLOW`/`DIR64` target listed in `.reloc`;
- then set `ImageBase`.

The fixture test checks each relocation target against the delta, and run-equivalence loads the rebased `fix.dll` from `hello.exe`.

all-strip moves every DLL off MSVC's default base to it, whatever chose the base: `0x180000000` for PE32+ DLLs based above 4 GB, `0x10000000` for the rest. Windows keeps an ASLR DLL on the side of 4 GB its preferred base is on, and a 64-bit DLL based below may hold 32-bit absolute pointers (HIGHLOW relocations), which a base above 4 GB would truncate. ReactOS's `LdrRelocateImageWithBias` (image.c) applies HIGHLOW and DIR64 as all-strip does. Unless the pass is forced, it declines when the base can matter:

- non-ASLR DLLs;
- DLLs that import `cygwin1.dll` or `msys-2.0.dll`, because fork() relies on their distinct bases, which is why Cygwin ships `rebaseall`.

Images with stripped relocations or other relocation kinds are always left alone.

## Rust crate metadata (`pe.rust-metadata`)

A Rust DLL built as `--crate-type dylib` keeps its crate metadata in a loaded `.rustc` section (initialized read-only data): item names, source file names and crate hashes, which only rustc reads to compile against it. all-strip zeroes the section in place and keeps it, so the image layout does not change. Proc-macro DLLs, which rustc loads, keep it (as on ELF, see `elf.md`). cargo-auditable's `.dep-v0` is a loaded section too and is zeroed the same way (`rust.audit-data`, see `scrub.md`).

## Target environments (subsystems)

**Detection:** the optional header's subsystem field. GUI (2) and console (3) are one environment, `windows`: the difference means nothing to the loader, and for a DLL nothing at all. Native (1) is `windows-native`, EFI applications, drivers and ROMs (10 to 13) are `efi`, and the boot application (16), Windows CE (9) and Xbox (14) have their own values. OS/2, POSIX and the rest are `unknown`.

**What depends on it:** only signatures and the checksum. No pass declines.

- **Drivers:** the specification says the checksum of all drivers is checked when they load. When `pe.checksum` is off and a changed driver had a non-zero checksum, all-strip warns. Windows 10 version 1607 and later loads only signed kernel-mode drivers (Microsoft's code signing policy; older versions require it on 64-bit only), so a stale or removed signature gets a warning that says so. The native subsystem also covers native programs such as smss.exe, so the warning says "if this is a kernel-mode driver".
- **`FORCE_INTEGRITY`** (DllCharacteristics 0x80, "Code Integrity checks are enforced"): the same warning on any subsystem.
- **UEFI:** EDK2's loader reads neither the checksum nor anything all-strip zeroes. It skips a debug directory whose RVA is 0 and reads only CodeView entries. With Secure Boot on, `DxeImageVerificationLib` refuses an image whose signature fails, so the warning names Secure Boot.
- **Declining is no help:** a changed image's signature is invalid whether it is kept or removed, and unlike Mach-O's ad-hoc signatures there is nothing all-strip can refresh. So `pe.authenticode` warns rather than declines.
- **.NET strong names:** the signature covers the headers and every section (with the checksum hashed as zero), so any edit invalidates it. .NET Framework refuses such an assembly where it verifies strong names (the GAC, partial trust); .NET Core does not check. all-strip warns when the CLR header names a strong-name signature.
- **Bound imports:** directory 11 holds the build stamps of the DLLs the image was bound against, which identify the binding machine's Windows build. No tool clears them. The loader compares each with the stamp of the DLL it loads and uses the bound addresses only on a match, so a zeroed stamp could match a DLL whose own stamp is 0 (as `pe.timestamp` in zero mode writes) and stale addresses would be used. all-strip leaves them and lists them as residue.
- **Not checked:** whether native programs other than drivers (smss.exe) are verified the same way. None of this was run on Windows in kernel mode or under UEFI.
