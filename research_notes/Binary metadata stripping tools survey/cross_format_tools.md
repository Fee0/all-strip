# Cross-format binary stripping tools: GNU strip/objcopy, llvm-strip/llvm-objcopy, eu-strip, LIEF

Research date: 2026-12-16. All sources fetched on that date. Source-code citations are to the development head (`HEAD` / `main`) of each project, not to a tagged release, unless stated.

Source abbreviations used below:

- [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html), [GNU objcopy manual](https://sourceware.org/binutils/docs/binutils/objcopy.html) (the [manual index](https://sourceware.org/binutils/docs/binutils/index.html) identifies itself as binutils version 2.47)
- [binutils NEWS](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/NEWS;hb=HEAD), [objcopy.c](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/objcopy.c;hb=HEAD), [peXXigen.c](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=bfd/peXXigen.c;hb=HEAD)
- [llvm-strip guide](https://llvm.org/docs/CommandGuide/llvm-strip.html), [llvm-objcopy guide](https://llvm.org/docs/CommandGuide/llvm-objcopy.html) (pages are for "LLVM 24.0.0git", "Last updated on 2026-12-16")
- LLVM source: [ConfigManager.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/ConfigManager.cpp), [COFFObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/COFF/COFFObjcopy.cpp), [COFFWriter.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/COFF/COFFWriter.cpp), [MachOObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/MachO/MachOObjcopy.cpp), [MachOWriter.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/MachO/MachOWriter.cpp)
- elfutils source: [strip.c](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=src/strip.c;hb=HEAD), [elf-knowledge.h](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=libelf/elf-knowledge.h;hb=HEAD), [eblsectionstripp.c](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=libebl/eblsectionstripp.c;hb=HEAD), [elfutils NEWS](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=NEWS;hb=HEAD)
- LIEF source (`main`): [README](https://github.com/lief-project/LIEF/blob/main/README.md), [ELF/Binary.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/ELF/Binary.hpp), [PE/Binary.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/PE/Binary.hpp), [PE/Builder.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/PE/Builder.hpp), [MachO/Binary.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/MachO/Binary.hpp), [changelog](https://github.com/lief-project/LIEF/blob/main/doc/sphinx/changelog.md), Rust: [elf/binary.rs](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/lief/src/elf/binary.rs), [elf/builder.rs](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/lief/src/elf/builder.rs), [pe/binary.rs](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/lief/src/pe/binary.rs), [pe/builder.rs](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/lief/src/pe/builder.rs), [macho/binary.rs](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/lief/src/macho/binary.rs), [macho/builder.rs](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/lief/src/macho/builder.rs), [Rust crates README](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/README.md), [Rust docs page source](https://github.com/lief-project/LIEF/blob/main/doc/sphinx/api/rust/index.md), [releases](https://github.com/lief-project/LIEF/releases)

## GNU strip/objcopy: what does each strip level remove, what is left after --strip-all on ELF, and how well are PE and Mach-O handled?

### Takeaway
GNU strip/objcopy remove symbols, relocations and sections flagged as debugging; they do not target identifying metadata. Per the source, `--strip-all` only drops debugging-flagged sections (explicitly keeping `.gnu_debuglink`), and only `--strip-section-headers` (ELF only, since 2.41) or explicit `-R` goes further. PE support is documented through a handful of PE-only header options; no documentation of Mach-O support was found.

### Cited Findings

Strip levels and flags (manual, binutils 2.47):
- `strip -s/--strip-all`: "Remove all symbols." — [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html)
- `objcopy -S/--strip-all`: "Do not copy relocation and symbol information from the source file. Also deletes debug sections." — [GNU objcopy manual](https://sourceware.org/binutils/docs/binutils/objcopy.html)
- `-g/-S/-d/--strip-debug` (strip) and `-g/--strip-debug` (objcopy): remove debugging symbols/sections only. Note `-S` means strip-debug in `strip` but strip-all in `objcopy`. — [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html); [GNU objcopy manual](https://sourceware.org/binutils/docs/binutils/objcopy.html)
- `--strip-unneeded`: "Remove all symbols that are not needed for relocation processing in addition to debugging symbols and sections stripped by --strip-debug." — [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html)
- `--strip-dwo`: removes the contents of all DWARF `.dwo` sections, leaving the remaining debugging sections and all symbols intact; intended for the compiler's `-gsplit-dwarf` flow together with objcopy `--extract-dwo`. — [GNU objcopy manual](https://sourceware.org/binutils/docs/binutils/objcopy.html)
- `-R/--remove-section=sectionname`: removes any named section "in addition to whatever sections would otherwise be removed"; repeatable; trailing `*` wildcard; a leading `!` excludes a section from an earlier pattern; "using this option inappropriately may make the output file unusable". — [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html)
- `--keep-section=sectionpattern`: keep matching sections when removing sections. Added in 2.34. — [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html); [binutils NEWS](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/NEWS;hb=HEAD)
- `--remove-relocations=sectionpattern`: remove relocations for matching sections. Added in 2.28. — [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html); [binutils NEWS](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/NEWS;hb=HEAD)
- `--strip-section-headers`: "Strip section headers. This option is specific to ELF files. Implies --strip-all and --merge-notes." Exists in both strip and objcopy; added in binutils 2.41 "to remove ELF section header from ELF file". — [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html); [binutils NEWS](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/NEWS;hb=HEAD)
- `--only-keep-debug`: empties the contents of sections that `--strip-debug` would not strip, leaves debugging sections intact; "In ELF files, this preserves all the note sections in the output as well"; section headers of stripped sections are kept with their sizes. Intended to pair with `objcopy --add-gnu-debuglink`. — [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html)
- `-M/--merge-notes`, `--no-merge-notes`: for ELF, reduce the size of `SHT_NOTE` sections "by removing duplicate notes"; default in `strip` is to attempt this unless stripping debug or DWO information. Added to objcopy in 2.29. — [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html); [binutils NEWS](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/NEWS;hb=HEAD)
- `-D/--enable-deterministic-archives`: applies to archives only: "When copying archive members and writing the archive index, use zero for UIDs, GIDs, timestamps, and use consistent file modes for all files." Default only if binutils was configured with `--enable-deterministic-archives`; `-U` reverses it. — [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html)
- Symbol-level flags: `-N/--strip-symbol`, `-K/--keep-symbol`, `-w/--wildcard`, `-x/--discard-all` (remove non-global symbols), `-X/--discard-locals` (remove compiler-generated local symbols), `--keep-file-symbols` (retain source file name symbols that would otherwise be stripped), `--keep-section-symbols` (added 2.37). — [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html); [binutils NEWS](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/NEWS;hb=HEAD)
- `-p/--preserve-dates`: preserve the file's access/modification dates. In objcopy, "This option also copies the date stored in a PE format file's header, unless the SOURCE_DATE_EPOCH environment variable is defined. If it is defined then this variable will be used as the date stored in the header". — [GNU objcopy manual](https://sourceware.org/binutils/docs/binutils/objcopy.html)
- `strip` modifies files in place unless `-o` is given. — [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html)

What the section-removal code actually does (source, HEAD):
- `is_strip_section_1` removes a section under `STRIP_DEBUG`, `STRIP_UNNEEDED`, `STRIP_ALL` or discard-all only when the section has the BFD `SEC_DEBUGGING` flag, and even then keeps three names: `.reloc` ("for pe-coff special meaning"), `.gnu_debuglink` and `.gnu_debugaltlink` ("we do not want to strip debuglink sections"). — [objcopy.c](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/objcopy.c;hb=HEAD)
- With `--strip-section-headers`, every section without `SEC_ALLOC` is removed ("Remove non-alloc sections for --strip-section-headers"). — [objcopy.c](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/objcopy.c;hb=HEAD)
- For PE output, objcopy copies the input's PE optional header wholesale (`pe->pe_opthdr = pe_data (ibfd)->pe_opthdr`) and sets the timestamp to the input's value only with `--preserve-dates`; otherwise it is set to `-1`. In BFD's PE writer, `-1` selects the branch commented "Use a real timestamp by default". — [objcopy.c](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/objcopy.c;hb=HEAD); [peXXigen.c](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=bfd/peXXigen.c;hb=HEAD)

PE-specific options (objcopy only):
- `--file-alignment`, `--heap`, `--image-base`, `--section-alignment`, `--stack`, `--subsystem` are each marked "[This option is specific to PE targets.]"; `--long-section-names {enable,disable,keep}` applies to COFF and PE-COFF. None of these remove information. — [GNU objcopy manual](https://sourceware.org/binutils/docs/binutils/objcopy.html)

### Inferences
- After `--strip-all` on ELF, `.gnu_debuglink` survives by explicit exception, and any section BFD does not flag as `SEC_DEBUGGING` survives. That covers allocated notes such as `.note.gnu.build-id` and, as commonly observed, `.comment`; however, which sections BFD flags as `SEC_DEBUGGING` is decided elsewhere in BFD and was not read here, so `.comment` survival is an inference, not a verified fact. Based on [objcopy.c](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/objcopy.c;hb=HEAD).
- `--strip-section-headers` is the strongest built-in ELF level: non-allocated sections (which would include `.comment` and `.gnu_debuglink`) are dropped along with the section header table and section names. Allocated notes inside `PT_NOTE` are not removed by it; duplicate notes are only merged.
- Removing `.comment` or a build-id with GNU tools requires an explicit `-R .comment` / `-R .note.gnu.build-id`; no strip level names them.
- On PE, stripping with GNU tools without `-p` and without `SOURCE_DATE_EPOCH` appears to write a fresh timestamp rather than preserve or zero it. Useful to know: the tool introduces a new time-of-processing value.
- `-D` has no effect on a single executable; it only normalises `ar` member headers.

### Gaps
- No primary documentation was found on how completely binutils handles Mach-O. The strip and objcopy manuals do not mention Mach-O at all. Treat GNU Mach-O stripping support as undocumented.
- Nothing fetched shows GNU strip/objcopy handling the PE Rich header, debug directory (CodeView/PDB path), checksum or Authenticode data. Unknown from these sources.
- The exact code between the `timestamp == -1` test and the write in `peXXigen.c` was not read; the "current time" reading rests on the code comment and the manual text.
- Sourceware's cgit mirror is behind a bot challenge; gitweb `blob_plain` URLs worked and are the ones cited.

## llvm-strip/llvm-objcopy: which flags exist, and which are supported per format?

### Takeaway
ELF support is complete and is the only format with section-header stripping, note removal and most symbol controls. COFF and Mach-O support is a subset, enforced by explicit reject lists in the source. The CommandGuide and the source disagree in a few places (notably `--strip-unneeded` and `--strip-all-gnu` on Mach-O).

### Cited Findings

Documented behaviour (CommandGuide, LLVM 24.0.0git):
- `llvm-strip` defaults to `--strip-all` when no other strip/remove option is given, and edits in place. — [llvm-strip guide](https://llvm.org/docs/CommandGuide/llvm-strip.html)
- `--strip-all`: "For ELF objects, remove from the output all symbols and non-alloc sections not within segments, except for .gnu.warning, .ARM.attribute sections and the section name table. For COFF and Mach-O objects, remove all symbols, debug sections, and relocations from the output." — [llvm-strip guide](https://llvm.org/docs/CommandGuide/llvm-strip.html)
- `--strip-all-gnu`: "Remove all symbols, debug sections and relocations from the output. This option is equivalent to GNU strip's --strip-all switch." — [llvm-strip guide](https://llvm.org/docs/CommandGuide/llvm-strip.html)
- Listed as generic/cross-platform in llvm-strip: `--discard-all/-x`, `-D`/`-U` (deterministic archives; `-D` is "On by default"), `--only-keep-debug`, `--regex`, `--remove-section/-R`, `--strip-all`, `--strip-all-gnu`, `--strip-debug`, `--strip-symbol/-N`, `--strip-unneeded`, `--wildcard`. — [llvm-strip guide](https://llvm.org/docs/CommandGuide/llvm-strip.html)
- Listed as ELF-specific in llvm-strip: `--allow-broken-links`, `--discard-locals/-X`, `--keep-file-symbols`, `--keep-section`, `--keep-symbol/-K`, `--preserve-dates/-p`, `--strip-sections` ("Remove from the output all section headers and all section data not within segments"). Used on other formats, the tool "will either emit an error or silently ignore them". — [llvm-strip guide](https://llvm.org/docs/CommandGuide/llvm-strip.html)
- The only Mach-O-specific llvm-strip option is `-T` ("Remove Swift symbols"). There is no COFF-specific section in the llvm-strip page. — [llvm-strip guide](https://llvm.org/docs/CommandGuide/llvm-strip.html)
- llvm-objcopy ELF-specific options relevant to stripping: `--remove-note [<name>/]<type>` (only for `SHT_NOTE` sections "that are not in a segment"), `--strip-dwo`, `--extract-dwo`, `--split-dwo`, `--strip-non-alloc`, `--strip-sections`, `--keep-section`, `--keep-symbol(s)`, `--localize-hidden`, `--compress-debug-sections`, `--rename-section`. — [llvm-objcopy guide](https://llvm.org/docs/CommandGuide/llvm-objcopy.html)
- llvm-objcopy's only documented Mach-O-specific option is `--keep-undefined`; its only COFF-specific option is `--subsystem <name>[:<version>]`. — [llvm-objcopy guide](https://llvm.org/docs/CommandGuide/llvm-objcopy.html)
- For Mach-O, section arguments to `-R`, `--only-section`, `--add-section`, `--dump-section` must be written `<segment name>,<section name>`. — [llvm-objcopy guide](https://llvm.org/docs/CommandGuide/llvm-objcopy.html)
- Known documented bug: `--input-target`/`--target` only take effect for `binary` and `ihex`. The supported-format list contains only ELF bfdnames plus `binary`, `ihex`, `srec`. — [llvm-objcopy guide](https://llvm.org/docs/CommandGuide/llvm-objcopy.html)

Per-format rejections enforced in source (`main`):
- Note: the two reject lists below are written as CLI flag names, but the source tests internal `Common.*` config fields (e.g. `Common.StripSections`, `Common.SymbolsToKeep`); the flag names are my mapping from those field names.
- ELF `--strip-all` section predicate in source: keeps the section name table, sections whose names start with `.gnu.warning` or `.gnu_debuglink`, `SHT_ARM_ATTRIBUTES` sections, and any section with a parent segment; otherwise removes sections without `SHF_ALLOC`. The `.gnu_debuglink` exception is not mentioned in the CommandGuide. — [ELFObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/ELF/ELFObjcopy.cpp)
- COFF: an "option is not supported for COFF" error is raised for `--split-dwo`, `--prefix-symbols`, `--remove-symbol-prefix`, `--skip-symbol(s)`, `--prefix-alloc-sections`, `--keep-section`, `--globalize-symbol`, `--keep-symbol`, `--localize-symbol`, `--weaken-symbol`, `--keep-global-symbol`, `--rename-section`, `--set-section-alignment`, `--set-section-type`, `--extract-dwo`, `--strip-dwo`, `--strip-non-alloc`, `--strip-sections`, `--weaken`, all compression options, `--discard-locals`, `--add-symbol`, `--gap-fill`, `--pad-to`, `--change-section-lma`, `--change-section-address`, `--extract-section`. — [ConfigManager.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/ConfigManager.cpp)
- Mach-O: an "option is not supported for MachO" error is raised for `--split-dwo`, `--prefix-symbols`, `--remove-symbol-prefix`, `--prefix-alloc-sections`, `--keep-section`, `--keep-symbol`, `--rename-section`, `--strip-unneeded-symbol(s)`, `--set-section-alignment`, `--set-section-flags`, `--set-section-type`, `--extract-dwo`, `--preserve-dates`, `--strip-all-gnu`, `--strip-dwo`, `--strip-non-alloc`, `--strip-sections`, all compression options, `--strip-unneeded`, `--discard-locals`, `--add-symbol`, `--gap-fill`, `--pad-to`, `--change-section-lma`, `--change-section-address`, `--extract-section`. — [ConfigManager.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/ConfigManager.cpp)
- Conflict: the CommandGuide lists `--strip-unneeded` and `--strip-all-gnu` as generic/cross-platform, but the source rejects both for Mach-O. — [llvm-strip guide](https://llvm.org/docs/CommandGuide/llvm-strip.html); contradicted by [ConfigManager.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/ConfigManager.cpp)

COFF/PE implementation details (source, `main`):
- A COFF "debug section" is a section whose name starts with `.debug`; under `--strip-debug`, `--strip-all`, `--strip-all-gnu`, `--discard-all` or `--strip-unneeded` it is removed only if it also has `IMAGE_SCN_MEM_DISCARDABLE`. — [COFFObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/COFF/COFFObjcopy.cpp)
- `--strip-all`/`--strip-all-gnu` on COFF clear all section relocations and remove all symbols. — [COFFObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/COFF/COFFObjcopy.cpp)
- `--only-keep-debug` on COFF truncates code/initialised-data sections except `.debug*` sections, `.buildid`, and the section holding the debug directory. — [COFFObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/COFF/COFFObjcopy.cpp)
- The COFF writer copies the DOS stub back (`memcpy(Ptr, Obj.DosStub.data(), ...)`), clears the PE header checksum if one was present ("since it isn't valid"), and patches debug directory entries' `PointerToRawData` rather than removing them. — [COFFWriter.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/COFF/COFFWriter.cpp)

Mach-O implementation details (source, `main`):
- `--strip-all` or `--strip-debug` removes every section in the `__DWARF` segment. — [MachOObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/MachO/MachOObjcopy.cpp)
- `--strip-all` removes symbols and clears section relocations; a code comment states "Symbols referenced from the indirect symbol table must not be removed"; `--keep-undefined` keeps undefined symbols; `--discard-all` removes non-external symbols; `--strip-debug` removes `N_STAB` symbols; `-T` removes Swift symbols in `MH_DYLDLINK` binaries. — [MachOObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/MachO/MachOObjcopy.cpp)
- Conflict: the CommandGuide says `--discard-all` "Additionally, remove all debug sections", but the Mach-O section-removal code removes `__DWARF` sections only when `StripAll` or `StripDebug` is set. — [llvm-strip guide](https://llvm.org/docs/CommandGuide/llvm-strip.html); contradicted by [MachOObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/MachO/MachOObjcopy.cpp)
- `MH_PRELOAD` files are rejected as unsupported. — [MachOObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/MachO/MachOObjcopy.cpp)
- The Mach-O writer has a `writeCodeSignatureData` step that rewrites the code-signature blob hashes, kept in sync with LLD's `CodeSignatureSection`. — [MachOWriter.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/MachO/MachOWriter.cpp)
- The Mach-O code path also implements rpath removal/update and removal of empty segments (`RPathsToRemove`, `EmptySegmentsToRemove`). — [MachOObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/MachO/MachOObjcopy.cpp)

### Inferences
- On Mach-O, symbols referenced by the indirect symbol table probably survive `--strip-all`; this rests on the code comment, as the removal predicate itself was not read in full.
- `--only-keep-debug` on Mach-O is probably a silent no-op: it is not in the Mach-O reject list and no handler for it appeared in `MachOObjcopy.cpp`.
- On PE, llvm-strip leaves the DOS stub region (where the Rich header lives) and the debug directory in place, so a CodeView record with a PDB path would survive `--strip-all`. This follows from the writer code above; it was not tested.
- On ELF, `--strip-all` is more aggressive than GNU's (drops non-alloc sections outside segments, so `.comment` goes, though `.gnu_debuglink` is kept by a source-level exception), but anything inside a segment stays, including `PT_NOTE` contents such as a build-id. `--remove-note` explicitly excludes notes in segments.
- Options documented as "ELF-specific" split in practice into hard errors (the reject lists) and silent ignores; the reject lists are the reliable reference.
- The rpath and empty-segment features seen in source are likely exposed through separate front-ends (e.g. an install-name tool) rather than llvm-strip flags; their CLI was not checked.

### Gaps
- No documentation states which Mach-O load commands (e.g. UUID, build version, source version) llvm-strip keeps; the source read here shows no removal of them, but the file was grepped, not read end to end.
- Whether the code-signature rewrite applies to all signatures or only ad-hoc/linker-generated ones was not determined.
- Behaviour on PE Authenticode certificates and overlays was not determined.

## eu-strip: what does it do differently from GNU strip? ELF only?

### Takeaway
eu-strip's distinguishing features are single-pass extraction of removed sections into a separate debug file (`-f`), an explicit `--remove-comment`, relocation resolution for debug sections, and `--strip-sections`. By default it never removes `.comment`, any `SHT_NOTE` section, or allocated sections.

### Cited Findings
- Option table (HEAD): `-o/--output FILE`; `-f FILE` "Extract the removed sections into FILE"; `-F FILE` "Embed name FILE instead of -f argument"; `-g/--strip-debug` (aliases `-d`, `-S`) "Remove all debugging symbols"; `--strip-sections` "Remove section headers (not recommended)"; `-p/--preserve-dates`; `--reloc-debug-sections`; `--reloc-debug-sections-only`; `--remove-comment` "Remove .comment section"; `-R/--remove-section SECTION`; `--keep-section SECTION`; `--permissive` "Relax a few rules to handle slightly broken ELF files". `-s/--strip-all` exists as a hidden option. — [strip.c](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=src/strip.c;hb=HEAD)
- `-R` takes an extended wildcard pattern, may be repeated, and "Only non-allocated sections can be removed." — [strip.c](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=src/strip.c;hb=HEAD)
- `--reloc-debug-sections`: "Resolve all trivial relocations between debug sections if the removed sections are placed in a debug file (only relevant for ET_REL files, operation is not reversible, needs -f)". `--reloc-debug-sections-only` does the same in place with no other stripping and is incompatible with `-f`, `-g`, `--remove-comment` and `--remove-section`. — [strip.c](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=src/strip.c;hb=HEAD)
- Default removal rule (`SECTION_STRIP_P`): a section is strippable only if it is not `SHF_ALLOC`, is not `SHT_NOTE` ("We never remove .note sections"), and, if `SHT_PROGBITS`, is not named `.gnu.warning.*` and is not `.comment` unless `--remove-comment` was given ("We remove .comment sections only if explicitly told to do so"). — [elf-knowledge.h](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=libelf/elf-knowledge.h;hb=HEAD)
- With `-g`, only sections identified by name as debug sections, and `SHT_REL`/`SHT_RELA` sections that apply to them, are removed. — [eblsectionstripp.c](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=libebl/eblsectionstripp.c;hb=HEAD)
- With `--strip-sections`, the criterion becomes simply "not `SHF_ALLOC`". — [strip.c](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=src/strip.c;hb=HEAD)
- When a debug file name is given (`-f`), sections are being removed and section headers are kept, eu-strip adds a `.gnu_debuglink` section (with CRC) to the stripped output. — [strip.c](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=src/strip.c;hb=HEAD)
- History: `-R/--remove-section` and `--keep-section` were added in 0.170; `--reloc-debug-sections-only` in 0.175. The top NEWS entry at HEAD is "Version 0.198". — [elfutils NEWS](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=NEWS;hb=HEAD)

### Inferences
- eu-strip is ELF only: it is implemented entirely on libelf/libebl section-header logic and has no target-selection option. No source states this in so many words.
- Compared with GNU strip: no symbol-level options (`-N`, `-K`, `--strip-unneeded`, `-x`), no archive determinism flag, and no way to remove allocated sections or notes. Its `-R` is stricter than GNU's (non-allocated only), making it safer but unable to remove a build-id note.
- Using `-f` for privacy stripping is counterproductive unless the `.gnu_debuglink` it inserts is then removed, since that section embeds a file name.
- "0.198" at the top of HEAD NEWS may be an in-development version; release status was not checked.

### Gaps
- The eu-strip man page (`doc/eu-strip.1`) could not be retrieved (HTTP 404/429 from gitweb, bot challenge on cgit). Findings rest on the source instead.
- What `--strip-sections` does with the section-name string table and with `-f` was not traced beyond the lines cited.

## LIEF: modification and writing capability per format, stripping helpers, bindings, and Rust write support

### Takeaway
LIEF is a library, not a stripping tool: it offers per-format removal primitives and a rebuild/write step for ELF, PE and Mach-O, but the only `strip()` helper is on ELF. The Rust bindings on `main` expose write support for all three formats and most removal primitives, with a few C++ functions (notably the PE Rich header setter) not seen on the Rust side.

### Cited Findings

Versions and bindings:
- Latest GitHub release is 1.0.0, published 2026-07-12; the changelog on `main` has a "2.0.0 - Not Released Yet" section. — [releases](https://github.com/lief-project/LIEF/releases); [changelog](https://github.com/lief-project/LIEF/blob/main/doc/sphinx/changelog.md)
- Conflict: the Rust crates README on `main` shows `lief = "2.0.0"` as the dependency line, although 2.0.0 is unreleased. All LIEF API facts below are from `main` and may differ from 1.0.0. — [Rust crates README](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/README.md); contradicted by [releases](https://github.com/lief-project/LIEF/releases)
- LIEF parses ELF, PE, Mach-O, COFF, OAT, DEX, VDEX and ART, and "can be used to modify some parts of these formats". APIs: C++, Python, Rust, plus an unofficial AI-generated Node.js binding. — [README](https://github.com/lief-project/LIEF/blob/main/README.md)
- The legacy C API "has been completely removed" in the unreleased 2.0.0. — [changelog](https://github.com/lief-project/LIEF/blob/main/doc/sphinx/changelog.md)
- Rust bindings are official; split into `lief` (high-level API) and `lief-ffi` (low-level FFI based on `cxx`); they need Rust 2024 edition and Rust 1.91.1+ on `main` (1.85.0 as of 1.0.0); pre-compiled FFI artifacts are downloaded by default; the crate docs are not on docs.rs. — [Rust docs page source](https://github.com/lief-project/LIEF/blob/main/doc/sphinx/api/rust/index.md); [changelog](https://github.com/lief-project/LIEF/blob/main/doc/sphinx/changelog.md)
- In 1.0.0 the Rust FFI dropped `autocxx`/`bindgen` for plain `cxx`. — [changelog](https://github.com/lief-project/LIEF/blob/main/doc/sphinx/changelog.md)

ELF (C++):
- `strip()`: "Strip the binary by removing symtab symbols". — [ELF/Binary.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/ELF/Binary.hpp)
- Removal primitives: `remove(const Section&, bool clear)`, `remove_section(name, clear)`, `remove(const Note&)`, `remove(Note::TYPE)`, `remove(const Segment&, clear)`, `remove(Segment::TYPE, clear)`, `remove(const DynamicEntry&)`, `remove(DynamicEntry::TAG)`, `remove_symbol`, `remove_symtab_symbol`, `remove_dynamic_symbol`, `remove_library`, `remove_version_requirement`. `write(filename[, Builder::config_t])` and `write(ostream)`. — [ELF/Binary.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/ELF/Binary.hpp)

PE (C++):
- Removal primitives: `remove_section(name, clear)`, `remove(const Section&, clear)`, `remove_all_relocations()`, `remove_debug(const Debug&)` ("Remove a specific debug entry"), `clear_debug()` ("Remove all debug info from the binary"), `remove_tls()`, `remove_import(name)`, `remove_all_imports()`. Also `compute_checksum()`. No `strip()` appears in the header. — [PE/Binary.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/PE/Binary.hpp)
- Rich header: accessor `rich_header()`, `has_rich_header()`, and a setter `rich_header(const RichHeader&)`. No dedicated removal function appears. — [PE/Binary.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/PE/Binary.hpp)
- `Builder::config_t` booleans: `imports` (default false), `exports` (false), `resources`, `relocations`, `load_configuration`, `tls`, `overlay` ("write back any overlay data"), `debug` ("regenerate debug entries"), `dos_stub` ("write back dos stub (including the rich header)"); the latter group default to true. — [PE/Builder.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/PE/Builder.hpp)

Mach-O (C++):
- Removal primitives: `remove_section(name, clear)`, `remove_section(segname, secname, clear)`, `remove(const LoadCommand&)`, `remove(LoadCommand::TYPE)` ("Remove all LoadCommand with the given type"), `remove_command(index)`, `remove_signature()` ("Remove the LC_SIGNATURE command"), `remove_symbol(name)`, `remove(const Symbol&)`, `can_remove(sym)` ("Check if the given symbol can be safely removed"), `unexport(name|sym)`. `write(filename[, config])`, `write(ostream)`. No `strip()` appears in the header. — [MachO/Binary.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/MachO/Binary.hpp)

Rust (`main`):
- ELF: `write`, `write_with_config`, `write_to_bytes`, `write_to_bytes_with_config`, `strip` (doc comment: "Strip all debug symbols from the binary"), `remove_section`, `remove_section_if`, `remove_note`, `remove_segment`, `remove_segment_if`, `remove_segments_by_type`, `remove_symtab_symbol`, `remove_dynamic_symbol`, `remove_dynamic_entry`, `remove_dynamic_entry_if`, `remove_dynamic_entries_by_tag`, `remove_library`, `remove_version_requirement`, `set_overlay`. Builder `Config` has 22 public fields including `notes`, `symtab`, `static_symtab`, `force_relocate`, `skip_dynamic`. — [elf/binary.rs](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/lief/src/elf/binary.rs); [elf/builder.rs](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/lief/src/elf/builder.rs)
- PE: `write`, `write_with_config`, `write_to_bytes`, `write_to_bytes_with_config`, `remove_section`, `remove_all_relocations`, `remove_debug`, `clear_debug`, `remove_tls`, `remove_import`, `remove_all_imports`, `compute_checksum`, `rich_header()` getter only. Builder `Config` exposes `imports`, `exports`, `resources`, `relocations`, `load_configuration`, `tls`, `overlay`, `debug`, `dos_stub` and section-name strings. — [pe/binary.rs](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/lief/src/pe/binary.rs); [pe/builder.rs](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/lief/src/pe/builder.rs)
- Mach-O: `write`, `write_with_config`, `write_to_bytes`, `write_to_bytes_with_config`, `remove_section`, `remove_section_from_segment`, `remove_command`, `remove_commands_by_type`, `remove_signature`, `remove_symbol`, `can_remove`, `can_remove_symbol`, `unexport_name`, `unexport_symbol`. Builder `Config` has one field, `linkedit`. — [macho/binary.rs](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/lief/src/macho/binary.rs); [macho/builder.rs](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/lief/src/macho/builder.rs)

### Inferences
- The two descriptions of ELF `strip()` differ (C++: "removing symtab symbols"; Rust: "Strip all debug symbols"). The C++ comment is closer to the implementation's owner; treat `strip()` as symbol-table removal only, not as removal of `.comment`, notes or debug sections.
- The PE Rich header can probably be dropped with LIEF only indirectly, by writing with `dos_stub = false` (which also drops the DOS stub) or by setting an empty Rich header through the C++ setter. Neither route was tested, and the Rust side lacks the setter.
- LIEF's Rust write support looks functionally close to C++ for the removal operations a stripper needs, but it is an FFI wrapper over a C++ static library, not a pure-Rust implementation; a pure-Rust tool cannot depend on it without a C++ toolchain or the downloaded pre-compiled artifacts.
- LIEF rebuilds parts of the binary on write (builder config), so "does not affect execution" depends on builder options rather than being guaranteed.

### Gaps
- LIEF's prose documentation at lief.re on per-format modification limits was not fetched; findings are from headers and bindings source only.
- Whether these APIs exist unchanged in the released 1.0.0 was not checked.
- Whether `remove_signature()` on Mach-O leaves a binary that still runs on platforms requiring a signature is not addressed by the header.
- No LIEF function for zeroing PE timestamps or removing Authenticode data was looked for; header fields are presumably settable but this was not verified.

## For each tool, what identifying metadata does it NOT remove?

### Takeaway
None of the four is designed as a privacy scrubber. Each leaves notes, comment/producer strings, PE header artifacts or Mach-O load commands in place unless the user names them explicitly, and for most such items the tools offer no named option at all. Much of this section is inference from source, because no tool documents what it leaves behind.

### Cited Findings
- GNU strip/objcopy: strip levels act only on `SEC_DEBUGGING` sections and symbols; `.gnu_debuglink` and `.gnu_debugaltlink` are explicitly preserved; `--only-keep-debug` and normal stripping preserve ELF note sections; `--merge-notes` only removes duplicate notes. — [objcopy.c](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/objcopy.c;hb=HEAD); [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html)
- GNU objcopy on PE: copies the input optional header; the header date is copied only with `-p`, or replaced by `SOURCE_DATE_EPOCH`. — [objcopy.c](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/objcopy.c;hb=HEAD); [GNU objcopy manual](https://sourceware.org/binutils/docs/binutils/objcopy.html)
- llvm-strip on ELF: keeps everything inside segments, plus `.gnu.warning`, `.ARM.attribute` and the section name table; `--remove-note` cannot touch notes inside a segment. — [llvm-strip guide](https://llvm.org/docs/CommandGuide/llvm-strip.html); [llvm-objcopy guide](https://llvm.org/docs/CommandGuide/llvm-objcopy.html)
- llvm-strip on COFF: only removes discardable `.debug*` sections, symbols and relocations; DOS stub is written back; debug directory entries are patched, not removed. — [COFFObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/COFF/COFFObjcopy.cpp); [COFFWriter.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/COFF/COFFWriter.cpp)
- llvm-strip on Mach-O: removes `__DWARF` sections, symbols and relocations; the code signature is rewritten rather than removed. — [MachOObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/MachO/MachOObjcopy.cpp); [MachOWriter.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/MachO/MachOWriter.cpp)
- eu-strip: never removes `SHT_NOTE` sections or allocated sections; keeps `.comment` unless `--remove-comment`; adds `.gnu_debuglink` when `-f` is used. — [elf-knowledge.h](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=libelf/elf-knowledge.h;hb=HEAD); [strip.c](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=src/strip.c;hb=HEAD)
- LIEF: its one stripping helper, ELF `strip()`, removes symtab symbols only; everything else must be removed by explicit calls. — [ELF/Binary.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/ELF/Binary.hpp)

### Inferences
- Common residue across the CLI tools after their strongest documented level: ELF notes in `PT_NOTE` (build-id, ABI/package notes), dynamic-section strings (`DT_RPATH`/`DT_RUNPATH`, `DT_NEEDED`, soname), and any strings in allocated data. No CLI tool here has an option naming these; only LIEF exposes primitives (`remove(DynamicEntry::TAG)`, `remove(Note)`).
- For PE, none of the CLI tools addresses the Rich header, debug directory, or timestamps as privacy items; LIEF is the only one with debug-directory removal.
- For Mach-O, llvm-strip is the only CLI tool here with documented support, and it is limited to symbols, `__DWARF` and relocations. `LC_UUID`, `LC_BUILD_VERSION`, `LC_SOURCE_VERSION` and embedded paths appear untouched.
- GNU and LLVM tools can add identifying data as a side effect: a fresh PE timestamp (GNU, without `-p`) and `.gnu_debuglink` file names (GNU/LLVM `--add-gnu-debuglink`, eu-strip `-f`).
- The gap a new tool would fill: a single cross-format pass that targets identifying metadata by name (notes, comment, Rich header, debug directory, timestamps, UUID, paths) rather than symbols and debug sections.

#### Tool x format x what-it-strips matrix (derived from the cited findings in this file)

Legend: Y = supported per cited source; N = rejected or absent per cited source; ? = not determined from sources read. Each cell summarises the per-tool Cited Findings in the sections above, where the URLs are given; cells marked "inferred" are not directly stated by a source.

| Capability | GNU strip/objcopy | llvm-strip/llvm-objcopy | eu-strip | LIEF (library, `main`) |
|---|---|---|---|---|
| ELF: symbol table | Y (`--strip-all`) | Y (`--strip-all`) | Y (default) | Y (`strip()`, `remove_symtab_symbol`) |
| ELF: debug sections | Y (`--strip-debug`) | Y (`--strip-debug`) | Y (`-g`) | Y via `remove_section` (no helper) |
| ELF: `.comment` | only via `-R .comment` or `--strip-section-headers` (inferred) | Y under `--strip-all` if outside segments (inferred) | only with `--remove-comment` | Y via `remove_section` |
| ELF: build-id / notes | only via `-R`; notes otherwise preserved | `--remove-note` only for notes not in a segment | N (never removes `SHT_NOTE`; `-R` is non-alloc only) | Y (`remove(Note)`, `remove(Note::TYPE)`) |
| ELF: `.gnu_debuglink` | explicitly kept; `-R` needed | kept by `--strip-all` (source exception); `-R` needed | removable as non-alloc; added by `-f` | Y via `remove_section` |
| ELF: section headers | Y (`--strip-section-headers`, 2.41+) | Y (`--strip-sections`) | Y (`--strip-sections`) | ? |
| ELF: split debug file | `--only-keep-debug` + `--add-gnu-debuglink` | `--only-keep-debug`, `--add-gnu-debuglink` | Y in one step (`-f`, `-F`) | N (no helper seen) |
| PE: COFF symbols / `.debug*` sections | ? (not stated for PE in the manual; inferred from generic options and the `.reloc` exception) | Y (discardable `.debug*` only) | N (ELF only, inferred) | Y via `remove_section` |
| PE: debug directory (CodeView/PDB path) | ? | N (patched, kept) | N | Y (`remove_debug`, `clear_debug`) |
| PE: Rich header | ? | N (DOS stub written back; inferred) | N | indirect only (`dos_stub=false` or C++ setter; untested) |
| PE: header timestamp | rewritten: kept with `-p`, else new value or `SOURCE_DATE_EPOCH` | ? | N | ? |
| PE: checksum | ? | cleared to 0 if present | N | `compute_checksum()` available |
| PE: overlay | ? | ? | N | Y (`Config.overlay=false`) |
| Mach-O: symbols | ? (undocumented) | Y (`--strip-all`, `-x`, `-T`; indirect-referenced kept) | N | Y (`remove_symbol`, `unexport`) |
| Mach-O: `__DWARF` sections | ? | Y | N | Y via `remove_section` |
| Mach-O: code signature | ? | rewritten, not removed | N | Y (`remove_signature`) |
| Mach-O: arbitrary load commands (UUID, build version, rpath) | ? | rpath handling exists in source; others ? | N | Y (`remove(LoadCommand::TYPE)`, `remove_command`) |
| Archive member UID/GID/mtime | Y (`-D`) | Y (`-D`, on by default) | N (no option) | ? |

### Gaps
- No tool documents its residue; every "does not remove" entry above is derived from what the code or manual says it does remove. None was confirmed by running the tools on sample binaries.
- Mach-O `LC_UUID`/build-version handling by llvm-strip, PE Rich header and Authenticode handling by GNU and LLVM tools, and binutils Mach-O support in general remain unverified.
- Compiler-embedded paths inside allocated data (e.g. panic/assert file paths, `__FILE__` strings) are outside the scope of all four tools' documentation and were not researched here.
