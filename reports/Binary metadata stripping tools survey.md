# Existing strippers leave identifying metadata behind

No tool found in this research removes identifying metadata from PE, ELF and Mach-O binaries in one execution-preserving pass, so ultra-strip targets an unoccupied niche. The mainstream strippers (GNU strip/objcopy, llvm-strip, eu-strip, Apple strip) remove symbols and debug sections and nothing else by default: ELF build-ids and package notes, the PE Rich header, PDB paths and timestamps, and Mach-O UUIDs, tool versions and build paths all survive their strongest documented levels. Around them sit some thirty single-purpose tools that each fix one item (one Rich header remover, one RPATH editor, one signature remover), plus reproducibility normalisers that replace nondeterministic values while keeping the identifying ones. The metadata itself falls into three classes: data outside the loaded image that can be deleted, data inside loaded segments that must be overwritten or rewritten in place, and identifying data that is load-bearing (imports, symbol versions, unwind tables, Objective-C and Go runtime tables) and has to stay. Two findings constrain the design hard: **any edit to a Mach-O requires re-signing on Apple silicon**, and **a binary without `LC_UUID` lost local network access on macOS 15**, so the UUID must be replaced, not removed. In Rust, the `object` crate gives pure-Rust read-modify-write for ELF and Mach-O but not PE, `goblin` writes PE, and `lief` covers all three through a C++ FFI. Most safety classifications below are inferences from format documentation, not sourced statements, and none was tested on real binaries; the tables mark which is which.

## Thirty-odd tools each remove one slice of the metadata

### General strippers act on symbols and debug sections only

The four general-purpose tools share a design premise: they strip what a debugger needs, not what identifies a builder. GNU `strip --strip-all` removes a section only when BFD flags it as debugging, and its source explicitly keeps `.gnu_debuglink` and `.gnu_debugaltlink` ([objcopy.c](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/objcopy.c;hb=HEAD)). The only stronger built-in level is `--strip-section-headers`, ELF-only since binutils 2.41, which drops every non-allocated section along with the header table ([GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html)). llvm-strip's ELF `--strip-all` is more aggressive, removing all non-allocated sections outside segments, yet anything inside a segment stays and `--remove-note` works only on notes "that are not in a segment" ([llvm-strip guide](https://llvm.org/docs/CommandGuide/llvm-strip.html); [llvm-objcopy guide](https://llvm.org/docs/CommandGuide/llvm-objcopy.html)). eu-strip never removes an `SHT_NOTE` section and keeps `.comment` unless `--remove-comment` is given ([elf-knowledge.h](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=libelf/elf-knowledge.h;hb=HEAD)). LIEF is a library, and its single helper, ELF `strip()`, is documented as "removing symtab symbols"; everything else needs explicit calls ([LIEF ELF/Binary.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/ELF/Binary.hpp)).

Outside ELF the coverage thins fast. On PE, llvm-strip removes only discardable `.debug*` sections, symbols and relocations; its writer copies the DOS stub back and patches debug directory entries instead of removing them, so a PDB path survives (the survival is inferred from the writer code, not tested) ([COFFObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/COFF/COFFObjcopy.cpp); [COFFWriter.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/COFF/COFFWriter.cpp)). On Mach-O it removes `__DWARF` sections, symbols and relocations, rewrites the code signature hashes, and rejects `--strip-sections`, `--strip-unneeded` and `--keep-section` outright ([MachOObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/MachO/MachOObjcopy.cpp); [ConfigManager.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/ConfigManager.cpp)). The GNU manuals do not mention Mach-O at all, and nothing fetched shows GNU tools touching the Rich header or debug directory.

Two of these tools add identifying data as a side effect. GNU objcopy on PE sets the header timestamp to `-1` unless `--preserve-dates` is given, which selects the BFD branch commented "Use a real timestamp by default"; the inference, resting on that comment and the manual with the write path itself unread, is that a stripped PE gains a time-of-processing stamp unless `SOURCE_DATE_EPOCH` is set ([objcopy.c](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/objcopy.c;hb=HEAD); [peXXigen.c](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=bfd/peXXigen.c;hb=HEAD); [GNU objcopy manual](https://sourceware.org/binutils/docs/binutils/objcopy.html)). eu-strip `-f` inserts a `.gnu_debuglink` section carrying a file name ([elfutils strip.c](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=src/strip.c;hb=HEAD)).

The matrix below summarises these four tools. Y means supported per a cited source, N means rejected or absent per source, and ? means not determined from the sources read. Cells marked "inferred" follow from source code but are not stated by any document. LIEF entries describe the `main` branch, which is ahead of the released 1.0.0.

| Capability | GNU strip/objcopy | llvm-strip/llvm-objcopy | eu-strip | LIEF (library) |
|---|---|---|---|---|
| ELF symbol table | Y (`--strip-all`) | Y (`--strip-all`) | Y (default) | Y (`strip()`) |
| ELF debug sections | Y (`--strip-debug`) | Y | Y (`-g`) | Y via `remove_section` |
| ELF `.comment` | only `-R .comment` or `--strip-section-headers` (inferred) | Y under `--strip-all` when outside segments (inferred) | only `--remove-comment` | Y via `remove_section` |
| ELF build-id and notes | only via `-R`; otherwise preserved | `--remove-note` for notes outside segments only | N | Y (`remove(Note)`) |
| ELF `.gnu_debuglink` | explicitly kept | kept by source-level exception | removable; added by `-f` | Y via `remove_section` |
| ELF section headers | Y (2.41+) | Y (`--strip-sections`) | Y (`--strip-sections`) | ? |
| ELF RPATH, dynamic entries | N (inferred) | N (inferred) | N (inferred) | Y (`remove(DynamicEntry::TAG)`) |
| PE COFF symbols, `.debug*` | ? | Y (discardable `.debug*` only) | N (ELF only, inferred) | Y via `remove_section` |
| PE debug directory (PDB path) | ? | N (patched, kept) | N | Y (`clear_debug`) |
| PE Rich header | ? | N (DOS stub written back; inferred) | N | indirect only (`dos_stub=false`; untested) |
| PE header timestamp | rewritten to a new value unless `-p` or `SOURCE_DATE_EPOCH` (inferred) | ? | N | ? |
| PE checksum | ? | cleared to 0 if present | N | `compute_checksum()` |
| PE overlay | ? | ? | N | Y (`Config.overlay=false`) |
| Mach-O symbols | ? (undocumented) | Y (`--strip-all`, `-x`, `-T`) | N | Y (`remove_symbol`) |
| Mach-O `__DWARF` | ? | Y | N | Y via `remove_section` |
| Mach-O code signature | ? | rewritten, not removed | N | Y (`remove_signature`) |
| Mach-O load commands (UUID, versions, rpath) | ? | rpath handling exists in source; others ? | N | Y (`remove(LoadCommand::TYPE)`) |
| Archive member UID/GID/mtime | Y (`-D`) | Y (`-D`, default on) | N | ? |

Sources for the matrix: [GNU strip manual](https://sourceware.org/binutils/docs/binutils/strip.html), [objcopy.c](https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=binutils/objcopy.c;hb=HEAD), [llvm-strip guide](https://llvm.org/docs/CommandGuide/llvm-strip.html), [ELFObjcopy.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/ELF/ELFObjcopy.cpp), [COFFWriter.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/COFF/COFFWriter.cpp), [MachOWriter.cpp](https://github.com/llvm/llvm-project/blob/main/llvm/lib/ObjCopy/MachO/MachOWriter.cpp), [elfutils strip.c](https://sourceware.org/git/?p=elfutils.git;a=blob_plain;f=src/strip.c;hb=HEAD), [LIEF PE/Binary.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/PE/Binary.hpp), [LIEF PE/Builder.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/PE/Builder.hpp), [LIEF MachO/Binary.hpp](https://github.com/lief-project/LIEF/blob/main/include/LIEF/MachO/Binary.hpp).

### Single-purpose tools cover one item per format

The remaining prior art splits into three groups with little overlap: build-time flags that need a rebuild, reproducibility normalisers that keep identifying values such as the PDB path, and single-item removers. The table lists what each one does.

| Tool | Formats | What it removes or rewrites | Limits and status |
|---|---|---|---|
| [sstrip](https://raw.githubusercontent.com/BR903/ELFkickers/master/sstrip/README) | ELF | Truncates everything after the last byte covered by a program header, usually the section header table and non-loaded sections | Tail truncation only; cannot touch anything inside a loaded segment; man page dated 2011 |
| [patchelf](https://raw.githubusercontent.com/NixOS/patchelf/master/patchelf.1) | ELF | `--remove-rpath`, `--shrink-rpath`, `--remove-needed`, interpreter and soname edits | Dynamic-tag level; whether old path bytes remain in `.dynstr` was not verified |
| [chrpath](https://manpages.debian.org/unstable/chrpath/chrpath.1.en.html) | ELF | Deletes or replaces RPATH/RUNPATH in place | New path must be the same length or shorter |
| [debugedit](https://manpages.debian.org/unstable/debugedit/debugedit.1.en.html) | ELF | Rewrites a DWARF path prefix; recomputes the build-id | Rewrites, never deletes; no option to drop the build-id note |
| [elfedit](https://sourceware.org/binutils/docs/binutils/elfedit.html) | ELF | Edits header fields and x86 IBT/SHSTK property bits | No removal of sections, notes or strings |
| [dwz](https://manpages.debian.org/unstable/dwz/dwz.1.en.html) | ELF | Deduplicates DWARF | Adds `.gnu_debugaltlink` in multifile mode |
| [strip-nondeterminism](https://salsa.debian.org/reproducible-builds/strip-nondeterminism/-/raw/master/lib/File/StripNondeterminism.pm) 1.16.0 | Archives, not executables | Timestamps in ar, zip, jar, gzip, png and similar | No ELF, PE or Mach-O handler; `ar` handler disabled by default |
| [ducible](https://github.com/jasonwhite/ducible) | PE + PDB | "Timestamps and other non-deterministic data" (fields not enumerated) | Archived 2023; cannot handle signed files with trusted timestamps or `__DATE__`/`__TIME__` |
| [msvcpp-normalize-pe](https://pypi.org/project/msvcpp-normalize-pe/) | PE | Sets COFF stamp and four debug-entry stamps to 1, zeroes CodeView GUID and REPRO hash, sets Age to 1 | Leaves PDB path, Rich header and resources untouched |
| [richie_rich](https://github.com/v-rzh/richie_rich), [RichKiller](https://github.com/onlyone-rnd/RichKiller) | PE | Rich header | richie_rich README does not say whether it fixes the checksum |
| [debug_remover](https://github.com/iArtorias/debug_remover), [pdbstripper](https://github.com/p4yl0ad/pdbstripper) | PE | Debug information; PDB path string | READMEs give no list of what is removed |
| [signtool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool), [osslsigncode](https://github.com/mtrojnar/osslsigncode), [UnSign](https://github.com/SV-Foster/UnSign), [stripcert](https://github.com/assarbad/stripcert) | PE | Authenticode signature | UnSign offers three checksum policies; stripcert also drops any overlay after the signature |
| [rcedit](https://github.com/electron/rcedit) | PE | Sets version strings, icon, manifest | No documented option to delete a resource |
| [anonlink](https://github.com/StackOverflowExcept1on/anonlink) (Rust) | MSVC `link.exe` | Patches the linker so later builds have no Rich header | Build-time toolchain patch, not a post-link stripper |
| [Astral-PE](https://github.com/DosX-dev/Astral-PE) | PE | Timestamp, Rich header, debug directory, checksum, version fields, section names | Also patches the entry point, mangles import names, fakes exports and sets RWX sections; obfuscation, not execution-preserving cleaning |
| [Apple strip](https://keith.github.io/xcode-man-pages/strip.1.html) | Mach-O | Symbols (`-S`, `-x`, `-N`), `LC_UUID` (`-no_uuid`), split info, atom info | Invalidates the signature and does not re-sign |
| [install_name_tool](https://keith.github.io/xcode-man-pages/install_name_tool.1.html), [llvm-install-name-tool](https://github.com/llvm/llvm-project/blob/main/llvm/tools/llvm-objcopy/InstallNameToolOpts.td) | Mach-O | Rpaths and install names; LLVM adds `--delete_all_rpaths` | Longer names need header padding |
| [vtool](https://keith.github.io/xcode-man-pages/vtool.1.html) | Mach-O | Build-version, tool-version and source-version load commands | Writes load commands "in a different order than ld(1)", itself a fingerprint |
| [llvm-bitcode-strip](https://github.com/llvm/llvm-project/blob/main/llvm/tools/llvm-objcopy/BitcodeStripOpts.td) | Mach-O | `__LLVM` bitcode segment | Single option |
| [codesign](https://keith.github.io/xcode-man-pages/codesign.1.html), [rcodesign](https://gregoryszorc.com/docs/apple-codesign/stable/), [ldid](https://github.com/ProcursusTeam/ldid/blob/master/docs/ldid.1), [zsign](https://github.com/zhlynn/zsign/blob/master/README.md) | Mach-O | Remove, replace or ad-hoc re-create the code signature | rcodesign runs on Linux and Windows; its docs list a "long tail of minor differences" from Apple's tool |
| [object-rewrite](https://github.com/gimli-rs/object/blob/master/crates/rewrite/src/main.rs) (Rust) | ELF; Mach-O on git master only | Delete or rename sections and symbols; ELF runpath, needed, soname edits | Generic editor with no privacy policy; no PE |
| [arwen](https://github.com/nichmor/arwen) (Rust) | ELF, Mach-O | patchelf plus install_name_tool equivalent | Tells users to re-sign Mach-O output |
| [garble](https://github.com/burrowers/garble) | Go (build time) | Hashes identifiers, package paths and positions; removes build and module info | Wraps the compiler; cannot be applied to a finished binary |
| [nuke-refs](https://github.com/NixOS/nixpkgs/blob/master/pkgs/build-support/nuke-references/nuke-refs), [refix](https://github.com/yosefk/refix) | Any file | Same-length in-place overwrite of a known path string | Caller must know the exact string in advance |

General metadata removers do not fill the gap. mat2's supported-format list covers media, office, archive and web formats with no executable type, and ExifTool lists EXE, ELF and Mach-O files as read-only ([mat2 README](https://github.com/jvoisin/mat2); [ExifTool supported types](https://exiftool.org/#supported)). In the Rust ecosystem `cargo-strip` and `cargo-binutils` are wrappers that shell out to system or LLVM tools ([cargo-strip](https://github.com/guedou/cargo-strip); [cargo-binutils](https://github.com/rust-embedded/cargo-binutils)).

## Whether metadata is loaded decides whether it can be deleted

One rule organises every format. Bytes that the loader never maps (non-allocated ELF sections, the PE debug directory payload and Rich header, Mach-O STAB entries) can be removed. Bytes inside a loaded segment shift addresses if cut, so they must be overwritten in place or the file must be laid out again. Bytes the loader or a language runtime reads are identifying and load-bearing at once, and stay.

The tables use three classes plus "Undetermined" where the research found no basis for a verdict. The Basis column carries the epistemic status: **Sourced** means a cited document states the safety property; **Inferred** means the researcher derived it from cited facts about the format; **Unverified** means it rests on background knowledge with no fetched source. Nothing in any table was confirmed by running a modified binary.

### PE: the debug directory and Rich header go, functional directories stay

Microsoft's specification supplies the two strongest sourced statements. Debug information "can generally be considered advisory to debuggers" and it is "quite literally possible to remove debug information from an image after a product has been delivered and not affect the functionality of the program" ([PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)). The Rich header, present in **94.2% of 120,000 clean samples** in ESET's dataset and used by analysts to cluster binaries by build environment, "can even be safely zeroed-out from the executable without affecting any functionality" provided the checksum is updated when non-zero ([VB2019 paper](https://www.virusbulletin.com/virusbulletin/2020/01/vb2019-paper-rich-headers-leveraging-mysterious-artifact-pe-format/); [bytepointer](http://web.archive.org/web/20240229114512/https://bytepointer.com/articles/the_microsoft_rich_header.htm)). The CodeView record is the most direct leak: the linker "by default puts the absolute path to the generated PDB file in the output binary" ([LLVM blog](https://blog.llvm.org/2019/11/deterministic-builds-with-clang-and-lld.html)).

Three constraints shape the PE writer. First, empty is not always neutral: lld-link hard-codes linker version 14.0 because a 0.0 value made Authenticode signatures fail on Windows 7 ([lld Writer.cpp](https://github.com/llvm/llvm-project/blob/main/lld/COFF/Writer.cpp)). Second, the COFF timestamp doubles as a DLL identity for bound imports, which is why a hash-derived stamp is the safer neutral value for DLLs ([The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20180103-00/?p=97705)). Third, Authenticode hashes all section data, so any strip invalidates a signature; only the checksum field, the certificate table and data past the last section lie outside the hash ([PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)). The tool should remove the signature first and report it, then recompute the checksum whenever the original was non-zero.

| Item | What it leaks | Class | Basis |
|---|---|---|---|
| Rich header | MSVC tool builds, object counts per language, import count | Always safe | Sourced ([bytepointer](http://web.archive.org/web/20240229114512/https://bytepointer.com/articles/the_microsoft_rich_header.htm)); fix checksum if non-zero |
| CodeView RSDS record | PDB path with user name, GUID, age | Always safe | Sourced ([PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)); loses symbol lookup |
| POGO, VC_FEATURE, ILTCG, FPO, MISC, COFF, OMAP, REPRO debug entries | Layout groups, feature counts, DBG path, determinism marker | Always safe | Inferred from the same spec statement; POGO, VC_FEATURE and ILTCG formats are not in the spec |
| Embedded PDB (type 17), PDB checksum (type 19) | Full debug info, PDB hash | Always safe | Inferred |
| EX_DLLCHARACTERISTICS debug entry | CET compatibility | Safe with caveats | Inferred; removal drops the CET shadow-stack opt-in |
| Debug-entry, export, resource and load-config timestamps | Build time | Always safe | Inferred; the spec gives them no loader role |
| COFF `TimeDateStamp` | Build time or content hash | Safe with caveats | Facts sourced, class inferred; zero is safe for an EXE, use a hash-derived value for DLLs |
| Import and delay-load stamps | Bound DLL build time | Safe with caveats | Zero as the unbound state is sourced; consistency risk on bound images is inferred |
| DOS stub | Linker family, custom stubs | Safe with caveats | Inferred; `e_lfanew` must stay valid (`editbin /nostub` breaks files by removing it, per [bytepointer](http://web.archive.org/web/20240229114512/https://bytepointer.com/articles/the_microsoft_rich_header.htm)) |
| Linker version | Linker family and version | Safe with caveats | Sourced ([lld Writer.cpp](https://github.com/llvm/llvm-project/blob/main/lld/COFF/Writer.cpp)); set 14.0, never 0.0 |
| `CheckSum` | Stale value shows post-link editing | Safe with caveats | Sourced; must be valid for drivers, boot-time DLLs and critical-process DLLs |
| Authenticode certificate table | Signer identity, chain, signing time | Safe with caveats | Removability sourced; the file becomes unsigned, and load failure for drivers and `/INTEGRITYCHECK` images is inferred from the signing policy |
| COFF symbol and string tables, `.debug_*` sections (MinGW) | Function and file names, source paths | Safe with caveats | Inferred; long section names refer to the string table (unverified) |
| VS_VERSIONINFO, icons, other resources | Company, product, original filename | Safe with caveats | Inferred; installers and programs that read their own resources notice |
| Overlay | Installer payloads, debug data | Safe with caveats | Sourced ([UPX docs](https://github.com/upx/upx/blob/devel/doc/upx-doc.txt)): stripping "may make the compressed program crash" |
| Absolute paths in `.rdata` | User name, directory layout | Safe with caveats | Inferred; same-length overwrite only, diagnostics change |
| Image version | User-set version | Always safe | Inferred |
| OS and subsystem versions, section names, .NET MVID, export DLL name | Target OS floor, toolchain traces | Undetermined | No primary source found; do not touch |
| Manifest | Assembly identity | Breaks execution if removed | Sourced ([Application manifests](https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests)); controls elevation, DPI, common controls |
| Export names | API surface | Breaks execution | Sourced; the loader searches the name pointer table |
| `.pdata`/`.xdata`, `.reloc`, TLS, load config, delay-load directory | Hardening options, DLL names | Breaks execution | x64 unwind and relocation roles sourced ([x64 exception handling](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64)); ARM64 inferred |

### ELF: non-allocated sections are free, notes in PT_NOTE need in-place edits

The ELF manual page separates the two worlds cleanly. `.comment` and `.debug` are not allocated, while `.note.gnu.build-id`, `.note.ABI-tag`, `.dynsym`, `.dynstr`, the `.gnu.version*` sections and `.hash` are, and the section header table itself is optional: a file needs only "a program header table or a section header table, or both" ([elf(5)](https://man7.org/linux/man-pages/man5/elf.5.html)). GDB's manual confirms the practical result that the build ID survives in the "stripped variant" of a binary ([GDB separate debug files](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Separate-Debug-Files.html)). The `.note.package` note is the starkest example: a JSON object naming distro, package and exact version, deliberately allocated so that it is "preserved in a core dump" ([UAPI package metadata spec](https://uapi-group.org/specifications/specs/package_metadata_for_executable_files/)).

Consumers find the build-id through `PT_NOTE` and the note type, since the section name "is not mandatory", so dropping the section header alone hides nothing ([GDB separate debug files](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Separate-Debug-Files.html)). The tool has three escalating options for such notes (overwrite the descriptor, retype the note, shrink the `PT_NOTE` entry), and which one each consumer tolerates was not verified. `.note.gnu.property` deserves separate handling: the kernel "does not process these applications markers directly"; the loader reads them to enable shadow stack, so removal silently disables a hardening feature ([kernel shadow stack docs](https://docs.kernel.org/arch/x86/shstk.html)).

| Item | What it leaks | Class | Basis |
|---|---|---|---|
| `.symtab` / `.strtab` | Function, variable and source file names | Always safe | Inferred from non-allocated status ([elf(5)](https://man7.org/linux/man-pages/man5/elf.5.html)); relocatable objects excluded |
| DWARF `.debug_*` | Source paths, compiler flags, type names | Always safe | Inferred from non-allocated status; self-symbolising programs lose file and line output (unverified) |
| `.comment` | Compiler name and exact version | Always safe | Inferred from non-allocated status |
| `.gnu_debuglink`, `.gnu_debugaltlink` | Debug file names, dwz file build-id | Always safe | Content sourced; non-allocated status unverified |
| `.GCC.command.line`, annobin notes | Full compiler command line, hardening flags | Always safe | Content sourced; section names and allocation unverified |
| Section header table and `.shstrtab` | Section inventory, custom section names | Safe with caveats | Sourced ([sstrip README](https://raw.githubusercontent.com/BR903/ELFkickers/master/sstrip/README)); gdb and objdump degrade, shared libraries can no longer be linked against |
| `.note.gnu.build-id` | Per-build ID linking binary to debuginfo | Safe with caveats | Consumers sourced, class inferred; overwrite the ID bytes and keep the length |
| `.note.package` | Distro, package name and version | Safe with caveats | Sourced as crash-tooling data only; needs in-place overwrite |
| `.note.ABI-tag` | Minimum kernel ABI | Safe with caveats, opt-in | Undetermined effect; glibc behaviour without it was not verified |
| `.note.gnu.property` | CET (IBT/SHSTK) marking | Safe with caveats, opt-in | Sourced for shadow stack; a security regression, not a functional one |
| DT_RPATH / DT_RUNPATH | Build directory, user name | Safe with caveats | Sourced ([ld.so(8)](https://man7.org/linux/man-pages/man8/ld.so.8.html)); breaks programs that rely on the path, including `$ORIGIN` forms |
| Paths in `.rodata` | Build directory, user name | Safe with caveats | Inferred; same-length overwrite only |
| Go build info | Go version, every module and version, VCS revision | Safe with caveats | Inferred; the program can read it at run time, and no safe blanking method was verified |
| Trailing data after the last segment | Appended payloads | Safe with caveats | Sourced for the memory image; self-reading programs break (unverified) |
| DT_NEEDED, `.interp` | Library names, libc family | Breaks execution | Sourced ([ld.so(8)](https://man7.org/linux/man-pages/man8/ld.so.8.html)) |
| DT_SONAME | Library name and ABI version | Breaks execution for libraries others depend on | Unverified reasoning |
| `.gnu.version*`, `.dynsym`, `.dynstr`, hash tables, `.dynamic` | `GLIBC_2.xx` requirements, imported names | Breaks execution | Allocation sourced; exact failure modes unverified |
| `.eh_frame`, `.eh_frame_hdr`, `.gcc_except_table` | Function boundaries | Breaks execution | Sourced for C++ exceptions ([MaskRay, secondary](https://maskray.me/blog/2020-11-08-stack-unwinding)); inferred for Rust `panic=unwind` |
| Go `pclntab` | All function names and file paths | Breaks execution | Unverified in the ELF notes; see the language section |

### Mach-O: every edit ends in a re-sign, and the UUID must survive

Mach-O adds a constraint the other formats lack. On Apple silicon "the operating system enforces that any executable must be signed before it's allowed to run", an ad-hoc signature suffices, and Apple tells developers using `strip` or `install_name_tool` to re-run `codesign` afterwards ([Big Sur 11.0.1 release notes](https://developer.apple.com/documentation/macos-release-notes/macos-big-sur-11_0_1-universal-apps-release-notes)). An ad-hoc re-sign is itself a privacy gain over a Developer ID signature, because it drops the certificate chain, Team ID and signing timestamp. It also costs Gatekeeper status, since such binaries "cannot pass through Gatekeeper", and macOS "can't reliably track the identity of the code", so privacy prompts repeat ([TN3127](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements)). The signing identifier still leaks: it defaults to the Info.plist identifier or the executable's file name ([codesign(1)](https://keith.github.io/xcode-man-pages/codesign.1.html)).

`LC_UUID` is the trap. Apple's own tools delete it (`ld -no_uuid`, `strip -no_uuid`), yet an Apple DTS engineer states "Executable need to include build UUIDs", and a Go-built launch agent without one lost local network access on macOS 15 ([Apple Developer Forums 761001](https://developer.apple.com/forums/thread/761001); [golang/go#68678](https://github.com/golang/go/issues/68678)). Replacing the UUID with a value unrelated to the original build cuts the link to the developer's dSYM while keeping system components working; this is the researcher's recommendation, and whether an all-zero UUID is accepted is untested. Path leaks concentrate in two places: STAB debug-map entries, which carry object-file paths and modification times, and install names, which default to the `-o` output path and are copied into every client ([ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)).

Almost the whole Mach-O classification is inference. The loader header and man pages say what each field holds and rarely what is safe to delete.

| Item | What it leaks | Class | Basis |
|---|---|---|---|
| STAB / debug-map entries (`N_SO`, `N_OSO`, `N_AST`) | Absolute source and object paths, mtimes | Always safe | Inferred; `strip -S` exists for this |
| Local symbols | Internal names, crate and module names | Always safe | Inferred; header calls them "used only for debugging" ([loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)) |
| `__LLVM` bitcode, `__DWARF` segment | LLVM IR, debug info | Always safe | Inferred; dedicated strip tools exist |
| Header and segment padding | Stale bytes after in-place edits | Always safe to zero | Inferred; no source describes stale data |
| `LC_BUILD_VERSION` tool entries, `LC_SOURCE_VERSION` | Exact clang, swift and ld versions; project version | Always safe (probable) | Inferred; `vtool` removes both, no runtime consumer found |
| `LC_SEGMENT_SPLIT_INFO`, `LC_DATA_IN_CODE` | Nothing identifying | Always safe (probable) | Unverified; Rosetta 2 dependence unknown |
| `struct dylib` timestamps | Library build time | Always safe (probable) | Unverified against dyld source |
| `LC_UUID` | Stable build fingerprint | Safe with caveats; replace, do not delete | Sourced failure on macOS 15 ([forum thread](https://developer.apple.com/forums/thread/761001)) |
| `LC_CODE_SIGNATURE` | Identifier, Team ID, certificate chain, entitlements | Safe with caveats | Sourced; arm64 needs an ad-hoc replacement, and entitlements must be carried over |
| External and undefined symbols in `LC_SYMTAB` | Exported and imported names | Safe with caveats | Inferred from `strip -N`; plugins and `dlsym` depend on them |
| `LC_FUNCTION_STARTS` | Function boundaries | Safe with caveats | Inferred; the linker offers `-no_function_starts` |
| `LC_RPATH`, `LC_ID_DYLIB` name | User name, build tree layout | Safe with caveats | Inferred; needed rpaths must stay |
| `__TEXT,__info_plist` | Bundle ID, build machine keys | Safe with caveats | Unverified; edit keys, do not remove the section |
| `__cstring` / `__const` paths | Source paths with user names | Safe with caveats | Inferred; same-length overwrite only |
| Fat slices | Architectures built | Safe with caveats | Inferred |
| `LC_BUILD_VERSION` platform, minos, sdk | Target OS and SDK version | Undetermined; assume required | Unverified; no source for dyld behaviour when absent |
| `__objc_*` and `__swift5_*` metadata | Class, method, type and field names | Undetermined; assume required | Unverified; no primary source fetched |
| `LC_LOAD_DYLIB` names | Dependency paths | Breaks execution if removed | Inferred; rewrite only |
| `LC_DYSYMTAB`, `LC_DYLD_INFO`, `LC_DYLD_CHAINED_FIXUPS`, export trie of dylibs | Imported and exported names | Breaks execution | Inferred from header descriptions of dyld binding |
| `__unwind_info`, `__eh_frame` | Nothing identifying | Breaks execution | Unverified; no privacy benefit either |

### Language runtimes embed paths that no strip level reaches

The most personal leak sits in read-only data, not in any header. Rust release binaries embed panic location strings such as `/home/username/.cargo/registry/src/...`, exposing the builder's account name, and standard-library paths of the form `/rustc/<commit hash>/library/...` pin the exact compiler commit ([RFC 3127](https://rust-lang.github.io/rfcs/3127-trim-paths.html); [Cargo nightly profiles](https://doc.rust-lang.org/nightly/cargo/reference/profiles.html)). The rustc book says plainly that "`-Cstrip` cannot be relied on as a meaningful security or obfuscation measure" ([rustc codegen options](https://doc.rust-lang.org/rustc/codegen-options/index.html)). Cargo's `profile.trim-paths` fix was merged on 2026-10-06 for Rust 1.101 and is not on the stable channel as of this research; it defaults to `none` in every profile, so binaries keep these paths unless the builder opts in ([rust-lang/cargo#17488](https://github.com/rust-lang/cargo/pull/17488)). Even with it enabled, remapped paths such as `/cargo/registry/<id>/foo-0.1.0/src/lib.rs` still carry crate names and versions.

Go is the hard case. A Go binary carries a build-info record with toolchain version, every dependency module and checksum, and the VCS revision, time and dirty flag ([runtime/debug](https://pkg.go.dev/runtime/debug)). garble's authors state that "even with debug information and symbol tables stripped, many names and positions remain in place for the sake of traces, reflection, and debugging" ([garble README](https://github.com/burrowers/garble)). A Go core developer's explanation that the garbage collector and stack copier need `pclntab` was read only through a search summary, and a proposal for a linker flag to omit function names remains open ([golang/go#36555](https://github.com/golang/go/issues/36555)). For Go input the honest behaviour is detection plus a report pointing to `-trimpath -buildvcs=false` or garble.

| Leak | Where it lives | Post-link action | Class | Basis |
|---|---|---|---|---|
| Rust `.comment` (`rustc version 1.x`) | Non-loaded section | Remove | Always safe | Content sourced ([rust-lang/rust#97550](https://github.com/rust-lang/rust/pull/97550)); class inferred |
| Rust `.rustc` section in dylibs | Section holding link metadata and build paths | Remove when the dylib is only loaded | Safe with caveats | One anecdotal source ([internals thread](https://internals.rust-lang.org/t/whats-the-usage-rustc-section-in-dylib/13474)) |
| Rust panic `Location` paths | Read-only data, pointer plus length | Same-length overwrite | Safe with caveats | Inferred; panic output changes |
| Rust panic messages, `Debug` type names | Read-only data | None; needs nightly `-Zlocation-detail`, `-Zfmt-debug`, `-Zbuild-std` | Build-time only | Sourced ([Unstable Book](https://doc.rust-lang.org/nightly/unstable-book/compiler-flags/location-detail.html)) |
| C/C++ `__FILE__` strings | Read-only data | Same-length overwrite; `-ffile-prefix-map` at build time | Safe with caveats | Leak sourced ([Reproducible Builds](https://reproducible-builds.org/docs/build-path/)); class inferred |
| C/C++ RTTI type names | Read-only data | Leave alone | Undetermined | Inferred design caution; names are compared at run time |
| `__DATE__` / `__TIME__` strings | Program data | None found | Undetermined | Leak sourced ([ducible](https://github.com/jasonwhite/ducible)) |
| Clang `.comment` with repository URL and commit | Non-loaded section | Remove | Always safe | Content sourced; class inferred |
| Go build info | Data the runtime references | Blank in place | Safe with caveats | Inferred, untested; no tool found doing it |
| Go `pclntab`, type descriptors | Runtime tables | None | Breaks execution | Search-summary source only |
| .NET PDB path | PE debug directory | Remove with the debug directory | Always safe | Leak sourced ([C# compiler options](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/compiler-options/advanced)); class inferred |
| .NET `CallerFilePath` strings, MVID | CLI metadata heaps | None at PE level | Undetermined | Inferred |
| PyInstaller, Nim, Swift reflection names | Embedded archives or runtime metadata | Detect and warn | Undetermined | Search summaries only; not read in full |

Same-length overwriting is established practice in build systems, though not for privacy. Nix's `nuke-refs` replaces store hashes with runs of `e`, and the Rust tool `refix` overwrites fixed-length prefixes in `.rodata`, `.debug_line` and `.debug_str`, padding shorter replacements with slashes ([nuke-refs](https://github.com/NixOS/nixpkgs/blob/master/pkgs/build-support/nuke-references/nuke-refs); [refix blog post](https://www.yosefk.com/blog/refix-fast-debuggable-reproducible-builds.html)). refix does not handle compressed debug sections, and Nix re-signs after patching because integrity data goes stale. Both require the caller to know the exact string. Overwriting also changes what panics and assertions print, which conflicts with a strict reading of "does not affect execution"; ultra-strip needs to declare diagnostic text in or out of scope and make path scrubbing an explicit option.

## Pure Rust covers ELF and Mach-O rewriting; PE needs assembly

The `object` crate is the strongest pure-Rust foundation and has a specific hole. Its `build` module provides read-modify-write builders for ELF (since 0.33.0) and Mach-O (since 0.40.0, released 2026-08-01), where elements are deleted by setting a `delete` field; there is no PE builder, only a low-level `write::pe` writer with which the caller lays out the whole file ([object::build docs](https://docs.rs/object/latest/object/build/index.html); [object CHANGELOG](https://github.com/gimli-rs/object/blob/master/CHANGELOG.md)). The gap matters less than it looks. Most PE operations (zeroing timestamps, the Rich header, debug directory payloads, the checksum) are fixed-offset in-place patches that need only a parser; the missing builder bites only when removing or shrinking sections. Two cautions apply: the Mach-O builder is four months old and its handling of fat binaries, chained fixups and `LC_CODE_SIGNATURE` was not checked, and the crate's README positions it for trusted toolchain inputs, not arbitrary third-party binaries ([object README](https://github.com/gimli-rs/object/blob/master/README.md)).

`lief` is the only crate whose Rust API exposes write plus removal primitives for all three formats, including `clear_debug` for PE, `remove_note` for ELF and `remove_signature` and `remove_commands_by_type` for Mach-O ([LIEF pe/binary.rs](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/lief/src/pe/binary.rs); [LIEF macho/binary.rs](https://github.com/lief-project/LIEF/blob/main/api/rust/crates/lief/src/macho/binary.rs)). It is an FFI wrapper over the C++ library using `cxx`, it downloads pre-compiled artifacts by default, its docs.rs build failed for 1.0.0, and the method list was read from the `main` branch, so individual methods may be newer than the published crate ([docs.rs/lief](https://docs.rs/lief/latest/lief/)). The Rust side exposes a Rich header getter and no setter. LIEF also rebuilds parts of the binary on write, so execution preservation depends on builder options.

Versions and dates below come from the crates.io API on 2026-12-16; the date is the crate's `updated_at` field and can be later than the release of the listed version ([crates.io: object](https://crates.io/api/v1/crates/object); [goblin](https://crates.io/api/v1/crates/goblin); [lief](https://crates.io/api/v1/crates/lief); [apple-codesign](https://crates.io/api/v1/crates/apple-codesign)).

| Crate | Version (date), licence | PE | ELF | Mach-O | Notes |
|---|---|---|---|---|---|
| [`object`](https://docs.rs/object/latest/object/write/index.html) | 0.41.1 (2026-12-08), Apache-2.0 OR MIT | Read; low-level writer, no builder | Read; read-modify-write builder | Read; read-modify-write builder (young) | Pure Rust; about 798M downloads |
| [`object-rewrite`](https://docs.rs/crate/object-rewrite/0.1.1/source/src/) | 0.1.1 (2024-04-10), Apache-2.0 OR MIT | None | Rewrite | Git master only | CLI over `object::build` |
| [`goblin`](https://github.com/m4b/goblin/blob/master/README.md) | 0.10.7 (2026-05-28), MIT | Read; write since 0.8.0 | Read; raw structs derive `Pwrite` | Read; raw structs derive `Pwrite` | No read-modify-write API seen for ELF or Mach-O |
| [`lief`](https://docs.rs/lief/latest/lief/) | 1.0.0 (2026-07-12), Apache-2.0 | Read, modify, write | Read, modify, write | Read, modify, write | C++ via FFI |
| [`pelite`](https://github.com/CasualX/pelite/blob/master/readme.md) | 0.10.0 (2022-11-04), MIT | Read only | None | None | |
| [`exe`](https://github.com/frank2/exe-rs) | 0.5.7 (2026-04-19), GPL-3.0 | Read; in-place modification | None | None | Tested on malformed PEs; GPL |
| [`editpe`](https://github.com/Systemcluster/editpe) | 0.2.4 (2026-08-12), BSD-2-Clause | Parse and modify resources | None | None | Rebuilds the resource directory, keeps overlay |
| [`portex`](https://crates.io/api/v1/crates/portex) | 0.4.0 (2026-10-28), MIT OR Apache-2.0 | Parser, editor, builder | None | None | New; 738 downloads |
| [`authenticode`](https://crates.io/api/v1/crates/authenticode) | 0.7.0 (2026-12-07), MIT OR Apache-2.0 | Signature handling | None | None | |
| [`elf`](https://crates.io/api/v1/crates/elf), [`xmas-elf`](https://crates.io/api/v1/crates/xmas-elf) | 0.8.0 (2025-05-14); 0.10.0 (2025-03-26) | None | Parse only | None | |
| [`arwen`](https://github.com/nichmor/arwen) | 0.0.5 (2026-01-16), MIT | None | Patch RPATH, interpreter, NEEDED, soname | Patch rpaths, install names | |
| [`elb`](https://crates.io/api/v1/crates/elb), [`oxipatch`](https://crates.io/api/v1/crates/oxipatch) | 0.4.1 (2026-10-02); 0.1.0 (2026-08-03) | None | Patch RPATH, RUNPATH, interpreter | None | |
| [`apple-codesign`](https://github.com/indygreg/apple-platform-rs/blob/main/apple-codesign/README.md) | 0.29.0 (2024-11-29), MPL-2.0 | None | None | Signing, including ad-hoc | Pure Rust; no release in two years |
| [`gimli`](https://crates.io/api/v1/crates/gimli) | 0.34.1 (2026-12-11), MIT OR Apache-2.0 | DWARF read and write | DWARF read and write | DWARF read and write | |

A workable split follows from the table: `object::build` for ELF and Mach-O restructuring, a parser plus in-place patches for PE with `goblin` or `object::write::pe` reserved for section removal, and `apple-codesign` in-process for the mandatory ad-hoc re-sign, which its documentation says works from Linux and Windows hosts ([apple-codesign docs](https://gregoryszorc.com/docs/apple-codesign/stable/)). Licences fit a permissive project except `exe` (GPL-3.0) and `apple-codesign` (MPL-2.0, file-level copyleft).

## Seven capabilities exist in no tool surveyed

The searches behind these findings were not exhaustive (first pages of GitHub, crates.io and PyPI results, in English), so each gap reads as "none found", not "none exists".

The first gap is the product itself: no cross-format, privacy-motivated, execution-preserving stripper turned up. The closest PE tool in breadth, Astral-PE, mixes metadata removal with entry-point patching, import-name mangling, fake exports and RWX sections ([Astral-PE](https://github.com/DosX-dev/Astral-PE)). No privacy-oriented Mach-O stripper was found at all, and no maintained Rust reimplementation of strip or objcopy exists.

The second is metadata inside loaded ELF segments. No CLI tool has an option naming build-id or `.note.package` when they sit in `PT_NOTE`: eu-strip refuses notes, llvm-objcopy's `--remove-note` excludes notes in segments, and sstrip leaves the memory image untouched by definition. RPATH editors work at the dynamic-tag level, and whether they zero the string in `.dynstr` was not verified.

The third is a complete PE pass. No tool combines Rich header removal, debug directory removal, all directory timestamps, version resources, signature removal and checksum repair; the reproducibility tools deliberately keep the PDB path and GUID so that debugging still works.

The fourth is Mach-O residue outside the Apple toolset's reach: `__cstring` paths, `__info_plist` build keys, `struct dylib` timestamps, post-link removal of `LC_FUNCTION_STARTS` and `LC_DATA_IN_CODE`, and zeroing of header slack left by in-place edits. No single tool performs "strip, then re-sign" in one step either; Apple's workflow chains strip, install_name_tool, vtool and codesign.

The fifth is discovery of path strings. Every existing overwriter needs the exact string up front, and none of the PE cleaners examined documents scrubbing `.rdata`. A heuristic scanner for home-directory, registry and CI paths, restricted to read-only data sections to avoid false hits in code, appears to be new.

The sixth is language awareness. No stripper detects a Go, .NET or PyInstaller payload and reports what it cannot remove.

The seventh is honest reporting. No tool documents its own residue; every "does not remove" finding here was derived from what the code or manual says it does remove.

## Conclusion

The design question for ultra-strip is less "what can be deleted" than "what neutral value survives scrutiny". A linker version of 0.0 breaks signing on Windows 7, a missing `LC_UUID` breaks networking on macOS 15, and a zeroed DLL timestamp erases the loader's identity check, so the tool should write common values (linker 14.0, a hash-derived stamp, a fresh UUID) where an empty field is either unsafe or itself distinctive. This points to a tiered model: a default tier limited to the "always safe" rows (those sourced, or following from the data never being loaded), an opt-in tier for in-place note and path overwrites and for hardening-relevant notes, and a report that lists what remains.

That report matters because the ceiling is low. After every safe removal a binary still exposes its imports, symbol-version requirements, dependency names, runtime metadata and string literals, and its unchanged code bytes still match the original build. Stylometry research reports programmer attribution from executables at up to 96% accuracy among 100 candidates, and separately reports 66% accuracy once symbol information is stripped, though both figures were read from a search summary of the abstract and their baselines were not compared ([arXiv:1512.08546](https://arxiv.org/abs/1512.08546)). The defensible claim is "removes embedded metadata", not "anonymises the author". The cheapest way to earn that claim is the test the research never ran: build one source tree under two user names, paths and times, strip both, and diff the results with diffoscope; any remaining difference is build-environment data the tool missed.
