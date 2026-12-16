# Identifying metadata in Windows PE/COFF binaries and the tools that remove it

Research date: 2026-12-16. Tool versions and last-push dates were read from the GitHub REST API (`api.github.com/repos/<owner>/<repo>` and `/releases/latest`) on that date.

Conventions used below:

- **Safe** = removal or zeroing has no effect on execution according to a cited source.
- **Caveat** = safe for most programs, with a stated condition.
- **Breaks** = removal changes or prevents execution.
- "(inference)" marks a classification that I derived from cited facts but that no fetched source states outright.
- "Snippet-level" marks a claim seen only in a search-result summary, not on a page I read in full.

Short source keys used repeatedly (Markdown reference links): `[PE spec]`, `[LINK options]`, `[lld Writer]`, `[lld Driver]`, `[lld Options]`, `[VB2019]`, `[bytepointer]`, `[dotnet PE-COFF]`, `[LLVM blog]`.

[PE spec]: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
[LINK options]: https://learn.microsoft.com/en-us/cpp/build/reference/linker-options
[lld Writer]: https://github.com/llvm/llvm-project/blob/main/lld/COFF/Writer.cpp
[lld Driver]: https://github.com/llvm/llvm-project/blob/main/lld/COFF/Driver.cpp
[lld Options]: https://github.com/llvm/llvm-project/blob/main/lld/COFF/Options.td
[VB2019]: https://www.virusbulletin.com/virusbulletin/2020/01/vb2019-paper-rich-headers-leveraging-mysterious-artifact-pe-format/
[bytepointer]: http://web.archive.org/web/20240229114512/https://bytepointer.com/articles/the_microsoft_rich_header.htm
[dotnet PE-COFF]: https://github.com/dotnet/runtime/blob/main/docs/design/specs/PE-COFF.md
[LLVM blog]: https://blog.llvm.org/2019/11/deterministic-builds-with-clang-and-lld.html

## Inventory and safety of each piece of identifying metadata in a PE file

### Takeaway

A PE file leaks build information in about two dozen distinct places. Most of them (Rich header, debug directory payloads, every directory timestamp, linker version, checksum, version resources, signature, overlay debug data) are not consulted when the program runs, and can be zeroed or removed. The exceptions are metadata that lives inside functional structures: export names, the manifest, load config, TLS, `.pdata` and `.reloc` must stay, and only their timestamp or string fields can be neutralised. Embedded source paths in `.rdata` can only be overwritten in place, not removed.

### Cited Findings

**COFF header and optional header**

- COFF `TimeDateStamp` is "the low 32 bits of the number of seconds since 00:00 January 1, 1970 ... which indicates when the file was created". A stamp of 0 or 0xFFFFFFFF "does not represent a real or meaningful date/time stamp". — [PE spec]
- In a reproducible build the stamp fields "are filled with part or all the bits from a calculated hash value that uses PE file content as input, and therefore no longer represent the actual date and time". — [PE spec]
- For deterministic .NET files the COFF `TimeDateStamp` "is derived from a hash of the file content"; the algorithm is an implementation detail of the tool. — [dotnet PE-COFF]
- `MajorLinkerVersion`/`MinorLinkerVersion` are "the linker major/minor version number"; the OS, image and subsystem version pairs are "the major/minor version number of the required operating system / of the image / of the subsystem". — [PE spec]
- lld-link hard-codes `MajorLinkerVersion = 14`, minor 0; the source comment says a 0.0 value made Authenticode signatures fail on Windows 7, and 14.0 matches VS2015 output. — [lld Writer]
- The ESET paper compares the optional-header linker version with the linker ProdID in the Rich header to detect edited headers. — [VB2019]
- `CheckSum`: "The following are checked for validation at load time: all drivers, any DLL loaded at boot time, and any DLL that is loaded into a critical Windows process." — [PE spec]
- `PointerToSymbolTable` and `NumberOfSymbols` "should be zero for an image because COFF debugging information is deprecated"; COFF line numbers "are no longer produced". — [PE spec]

**DOS stub and Rich header**

- The Rich header is an undocumented block that the Microsoft linker has placed between the DOS stub and the PE header since Visual Studio 97 SP3, "without any possibility to opt out" (as of the paper's writing, VS2019). — [VB2019]
- Layout: the plaintext starts with `DanS` (0x536E6144) and three null DWORDs of padding, then an array of 64-bit entries (`dwProdid`, `dwCount`); it ends with `Rich` (0x68636952) followed by the XOR key DWORD that encrypts the rest. `dwProdid` splits into a 16-bit product ID and a 16-bit build number. — [VB2019]
- A ProdID names a toolchain product: linker, C compiler, C++ compiler, MASM, resource converter (cvtres), imports, import libraries, exports, LTCG and POGO variants. One is assigned to every object file, and the linker collects them all. — [VB2019]
- The ID and build number come from the `@comp.id` symbol each compiler or assembler writes into every OBJ (and so every LIB). The count for an entry is the number of OBJ files linked in that carry that exact `@comp.id`. Statically linking the CRT therefore adds the entries for the tools Microsoft used to build the CRT. — [bytepointer]
- The `Import0` entry counts imported functions; the paper says its count "correlates highly" with the number of imports in the import directory. The cvtres entry appears whenever resources are present, with count 1. — [VB2019]
- Build numbers are finer-grained than the version the tools print: Visual C++ 6.0 `cl.exe` reports 12.00.8804 for SP4 to SP6, but the `@comp.id` build differs per service pack. — [bytepointer]
- The XOR key is "a checksum of the DOS header, the DOS stub and plaintext Rich Header data", computed by addition and 32-bit rotate-left, so collisions exist. — [VB2019]
- What it reveals: "the various features used in the project like imports, resources, or whether the project was written in Assembly, C, C++ or (pre .NET) Visual Basic, and approximately how large the project is". — [VB2019]
- It contains no machine identifiers: "the only thing stored here are the build numbers for the Microsoft-specific tools". — [bytepointer]
- Prevalence: in ESET's datasets, 73.20% of about one million native PEs in one set had a Rich header (83.30% after excluding other compilers), and 94.20% of 120,000 clean samples (98.50% after excluding other compilers). Files without one come from Turbo C++, MinGW GCC, Clang, Delphi, Go and similar. — [VB2019]
- Fingerprinting: analysts match files by identical headers, by XOR key (supported by YARA and VirusTotal), by a hash of the (ProdID, build) sequence with and without sorting, and by range queries on counts. Headers survive several commercial protectors, so a protected file can be linked to the original build. The paper gives several case studies where this grouped binaries by build environment. — [VB2019]
- Forgery is possible and has been observed: Kaspersky found one sample whose Rich header "was deliberately copied" from another group's files and "has no connection with the contents of the binary"; the header indicated Visual Studio 6 while the code came from MSVC 2010. — [Securelist](https://securelist.com/the-devils-in-the-rich-header/84348/)
- Consistency checks exist: the XOR key can be recomputed, duplicate entries are invalid, and the linker ProdID should agree with the optional-header linker version. In ESET's clean set only about 0.95% of files had an invalid key and none had duplicates. — [VB2019]
- Removal safety: "the structure can even be safely zeroed-out from the executable without affecting any functionality. Just ensure you update the PE OptionalHeader's checksum if you alter any bytes in the file; although this is not necessary if the checksum field is zero". — [bytepointer]
- lld-link always writes a DOS stub: either the user's `/stub` file or a built-in program that prints a fixed message. — [lld Writer]
- MSVC's `/STUB` "attaches an MS-DOS stub program to a Win32 program". — [LINK options]
- The Rich header normally starts at file offset 0x80 (about 99% of cases) because most files carry the default stub; other offsets occur in valid files. — [VB2019]

**Debug directory**

- The debug directory is optional. It "can be in a discardable .debug section (if one exists), or it can be included in any other section in the image file, or not be in a section at all". Each entry has its own `TimeDateStamp` ("the time and date that the debug data was created"), version fields, type, size, RVA and file pointer. — [PE spec]
- "The default for the linker is that debug information is not mapped into the address space of the image." — [PE spec]
- Entry types documented by Microsoft: COFF (1), CODEVIEW (2), FPO (3), MISC (4, "the location of DBG file"), EXCEPTION (5), FIXUP (6), OMAP_TO_SRC (7), OMAP_FROM_SRC (8), BORLAND (9), RESERVED10 (10), CLSID (11), REPRO (16), an undefined 17 ("debugging information is embedded in the PE file"), an undefined 19 ("crypto hash for the content of the symbol file used to build the PE/COFF file") and EX_DLLCHARACTERISTICS (20). The fetched specification does not list POGO, ILTCG, MPX or VC_FEATURE. — [PE spec]
- CodeView (RSDS) record: 16-byte GUID of the PDB, 4-byte Age, then a NUL-terminated UTF-8 path to the `.pdb`. Debuggers use Path, GUID and Age to find the PDB locally or on a symbol server. In a non-deterministic build the GUID is random and the entry stamp is the creation time. — [dotnet PE-COFF]
- "The linker by default puts the absolute path to the generated PDB file in the output binary." — [LLVM blog]
- REPRO (16): its presence "indicates the PE file is built in a way to achieve determinism"; its data "may be empty, or may contain a calculated hash value preceded by a four-byte value that represents the hash value length". — [PE spec]
- An MSVC `/Brepro` build carries four debug entries, each with its own timestamp: CODEVIEW, VC_FEATURE, POGO and REPRO, and the REPRO entry holds a 36-byte hash. — [msvcpp-normalize-pe](https://pypi.org/project/msvcpp-normalize-pe/)
- EX_DLLCHARACTERISTICS (20) carries flag bits "in addition to those that could be set in image's optional header": 0x0001 CET_COMPAT ("Image is Control-flow Enforcement Technology (CET) Shadow Stack compatible") and 0x0040 FORWARD_CFI_COMPAT ("This bit is not used by Windows"). — [PE spec]
- lld-link emits the EX_DLLCHARACTERISTICS entry when a CET or hotpatch option is set, and emits the debug directory at all when `/debug`, a build-ID hash or `/Brepro` is requested. — [lld Writer]
- Type 19 (PDB checksum): algorithm name (SHA256/384/512) plus a hash of the PDB content. Type 17: embedded Portable PDB. Type 21: R2R PerfMap record containing a signature and a path to an `.r2rmap` file. — [dotnet PE-COFF]

**Directory timestamps**

- Export directory: "Time/Date Stamp — the time and date that the export data was created"; major/minor version "can be set by the user"; Name RVA points to "the ASCII string that contains the name of the DLL". — [PE spec]
- Import directory: the stamp "is set to zero until the image is bound. After the image is bound, this field is set to the time/data stamp of the DLL." — [PE spec]
- Delay-load directory: "Time Stamp — the timestamp of the DLL to which this image has been bound". — [PE spec]
- Resource directory tables: "Time/Date Stamp — the time that the resource data was created by the resource compiler"; each table in the tree has one, plus user-set major/minor version. — [PE spec]
- Load configuration: `TimeDateStamp` "date and time stamp value"; the same structure holds functional fields (SecurityCookie, SEHandlerTable, the Control Flow Guard tables, DependentLoadFlags, ProcessHeapFlags and more). — [PE spec]

**Exports, resources, signature, overlay**

- "When another image file imports a symbol by name, the Win32 loader searches the name pointer table for a matching string." Imports by ordinal skip that search. — [PE spec]
- The manifest resource controls run-time behaviour: `requestedExecutionLevel` (asInvoker, requireAdministrator, highestAvailable; specifying it also disables file and registry virtualization), `dpiAware`/`dpiAwareness`, `supportedOS` (without a compatibility element the app defaults to Windows Vista compatibility on Windows 7), `dependentAssembly` (for example Common-Controls 6.0.0.0), `activeCodePage`, `longPathAware`, `heapType`. — [Application manifests](https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests)
- The manifest also carries a required `assemblyIdentity` whose name should take the form `Organization.Division.Name` and a required four-part version. — [Application manifests](https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests)
- The attribute certificate table is located by a file offset, is not loaded into memory, and holds a PKCS#7 SignedData for Authenticode. — [PE spec]
- "Information past of the end of the last section ... is not hashed. This area commonly contains debug information." — [PE spec]
- Overlay data "often contains application specific data"; stripping it "may make the compressed program crash or otherwise unusable". — [UPX documentation](https://github.com/upx/upx/blob/devel/doc/upx-doc.txt)

**.NET, embedded paths, MinGW**

- Without `/deterministic`, the C# and VB compilers depend "on the time of day and random numbers for GUIDs". The output depends on the full path of source files unless `/pathmap` is used, and on the current directory. MVIDs identify referenced assemblies. — [Roslyn Deterministic Inputs](https://github.com/dotnet/roslyn/blob/main/docs/compilers/Deterministic%20Inputs.md)
- `__DATE__`, `__TIME__` and `__TIMESTAMP__` embed the compile time in the binary's data; ducible states it can do nothing about them. — [LLVM blog]; [ducible README](https://github.com/jasonwhite/ducible)
- rustc's `--remap-path-prefix` exists to "remap source path prefixes in all output, including compiler diagnostics, debug information, macro expansions". — [rustc command-line arguments](https://doc.rust-lang.org/rustc/command-line-arguments.html)
- GNU ld's PE target inserts a real timestamp by default; `--no-insert-timestamp` inserts zero; with `--insert-timestamp` it honours `SOURCE_DATE_EPOCH`. `--build-id` creates a `.buildid` COFF section. — [GNU ld options](https://sourceware.org/binutils/docs/ld/Options.html)

### Inferences

Classification table. "Basis" says whether the class is stated by a source cited above or is my inference.

| Item | What it leaks | Class | Basis and caveat |
| --- | --- | --- | --- |
| COFF `TimeDateStamp` | Build time, or a content hash | Caveat | Spec allows 0. The loader uses it as a DLL identity for bound imports (see next section), and some tools read it as a date. Zeroing an EXE is safe (inference); zeroing a DLL that others are bound against is the caveat. |
| Export directory stamp, version | Build time | Safe (inference) | Spec gives it no loader role. |
| Import and delay-load stamps | Bound DLL's build time | Caveat | Zero is the documented unbound state. Zeroing a bound image without also clearing the bound data leaves it inconsistent (inference). |
| Resource directory stamps and versions | Resource compile time | Safe (inference) | Spec gives them no run-time role. |
| Debug directory entry stamps | Build time | Safe (inference) | PDB matching uses GUID and Age per [dotnet PE-COFF]; debugger matching changes, execution does not. |
| Load config `TimeDateStamp` | Build time | Safe (inference) | Only this field; the structure itself is functional. |
| Rich header | MSVC tool builds, object counts per language, import count, CRT build | Safe | Stated by [bytepointer]. Recompute `CheckSum` if non-zero. |
| DOS stub | Linker family (default stub text differs), custom stubs | Caveat (inference) | Not executed on Windows. `e_lfanew` must stay valid: [bytepointer] reports `editbin /nostub` breaks the file by removing it. |
| CodeView RSDS record | PDB path (user name, project path), GUID, age | Safe | Spec: debug information is "advisory to debuggers". Loses symbol lookup for crash analysis. |
| POGO, VC_FEATURE, ILTCG, FPO, MISC, COFF, OMAP entries | Section-group layout, compiler feature counts, LTCG use, DBG path | Safe (inference) | Same spec statement. POGO, VC_FEATURE and ILTCG are not in the fetched spec, so contents are not confirmed here. |
| REPRO entry | That the build was deterministic, plus a hash | Safe (inference) | Marker only. |
| EX_DLLCHARACTERISTICS entry | CET compatibility | Caveat (inference) | Removing it drops the CET shadow-stack opt-in. The spec's remark that only the forward-CFI bit "is not used by Windows" implies the CET bit is read; no source fetched confirms when. |
| Embedded PDB (17), PDB checksum (19) | Full debug info, PDB hash | Safe (inference) | Managed debuggers lose symbols. |
| COFF symbol table and string table | Function, file and variable names (MinGW) | Safe (inference) | Spec calls it deprecated for images. Long section names in MinGW files refer to the string table, so it cannot be dropped while such sections remain (not verified here; covered by the strip/objcopy researcher). |
| DWARF `.debug_*` sections | Source paths, producer string, types | Safe (inference) | Not verified here; covered by the strip/objcopy researcher. |
| `MajorLinkerVersion`/`MinorLinkerVersion` | Linker family and version | Caveat | [lld Writer]: a 0.0 value broke Authenticode on Windows 7. Set a common value such as 14.0 instead of zero. |
| OS and subsystem versions | Target OS floor | Uncertain | I found no primary source for which Windows versions check these fields or how. Treat as "do not touch" until verified. |
| Image version | User-set version | Safe (inference) | Spec gives it no loader role. |
| `CheckSum` | Nothing by itself; a stale value shows post-link editing | Caveat | Must be valid for drivers, boot-time DLLs and DLLs in critical processes; zero is acceptable elsewhere. |
| Section names | Toolchain (`.buildid`, `/4`-style names, non-default names) | Uncertain | Programs or runtimes that look up their own sections by name would break; I found no primary source on loader use. |
| VS_VERSIONINFO | Company, product, original filename, internal name, copyright | Caveat (inference) | Not used by the loader. Installers, updaters and programs that read their own version would notice. |
| Manifest | Assembly name and version, tool-generated comments | Breaks if removed | Controls elevation, DPI, common controls, code page. Only the identity strings can be normalised. |
| Icons and other resources | Branding, authoring tool traces | Caveat (inference) | The program may load them at run time. |
| Authenticode certificate table | Signer identity, certificate chain, timestamp time | Caveat | Removable without touching hashed content; the file becomes unsigned (see next section). |
| Overlay | Installer payloads, debug info, anything | Depends on program | UPX warns stripping may crash the program. |
| .NET MVID, assembly attributes, managed PDB path | Random or content-derived GUID, company, configuration, paths | Uncertain | MVID is used to identify referenced assemblies; I did not verify what breaks if it is changed. |
| Absolute paths in `.rdata` (`__FILE__`, assert, panic locations) | User name, directory layout, dependency versions | Caveat (inference) | Referenced by code, so they can only be overwritten in place with same-length or shorter text. Error messages change. |
| Export names, DLL name | API surface, original file name | Breaks (names) / Uncertain (DLL name) | The loader resolves by-name imports through the name table. The DLL name field's run-time role was not verified. |
| Delay-load directory, TLS directory | DLL names; nothing else identifying | Breaks if removed | Functional structures. Only the delay-load stamp is strippable. |

- Because the Rich header's key and entries can be checked for consistency, a privacy tool should remove the block cleanly (and fix the checksum) and should document that absence of a Rich header is common for non-Microsoft toolchains per the VB2019 statistics.

### Gaps

- POGO, VC_FEATURE and ILTCG entry formats: not in the fetched PE specification. I did not fetch a primary description of their contents.
- COFF symbol table and DWARF details in MinGW and Rust `-gnu` binaries: not researched here by design.
- I found no primary source stating which Windows versions enforce the OS and subsystem version fields, or how.
- .NET metadata (MVID, assembly attributes, `DebuggableAttribute`, managed resource names) was only covered through the two Roslyn/runtime documents; the run-time effect of rewriting the MVID is unverified.
- No primary source fetched on how Rust panic location strings are stored in PE files beyond the rustc option text.
- Whether the export directory's DLL name is read by any loader path was not verified.

## Which structures are required at runtime, and what breaks if they are touched

### Takeaway

`.pdata`/`.xdata`, `.reloc`, TLS, load config, exports, imports and the manifest are functional and must not be removed. The loader uses the timestamp as a DLL identity for bound imports (some other tools read it as a date), and the checksum is verified only for drivers and boot-critical or critical-process DLLs. Any change inside a section invalidates an Authenticode signature; only the checksum, the certificate table and data after the last section are outside the hash.

### Cited Findings

**.reloc and ASLR**

- `IMAGE_FILE_RELOCS_STRIPPED` "indicates that the file does not contain base relocations and must therefore be loaded at its preferred base address. If the base address is not available, the loader reports an error. The default behavior of the linker is to strip base relocations from executable (EXE) files." — [PE spec]
- `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` means "DLL can be relocated at load time". — [PE spec]
- `/DYNAMICBASE` is on by default and marks the image to "be randomly rebased at load time"; it is required for `/HIGHENTROPYVA`. "Because ASLR can't be disabled on ARM, ARM64, or ARM64EC architectures, `/DYNAMICBASE:NO` isn't supported for these targets." — [/DYNAMICBASE](https://learn.microsoft.com/en-us/cpp/build/reference/dynamicbase-use-address-space-layout-randomization)
- `/FIXED` "creates a program that can be loaded only at its preferred base address". — [LINK options]

**.pdata / .xdata**

- "The .pdata section contains an array of function table entries that are used for exception handling. It is pointed to by the exception table entry in the image data directory. The entries must be sorted." The format varies by target platform. — [PE spec]
- On x64, "table-based exception handling requires a table entry for all functions that allocate stack space or call another function". The data serves both "exception handling and debugger support". — [x64 exception handling](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64)
- During dispatch, if no function table entry is found for the current RIP, "the code is assumed to be part of a leaf function, and RSP directly addresses the return pointer". For generated code, failing to register function tables "results in unreliable exception handling and debugging of processes". — [x64 exception handling](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64)
- lld-link sorts `.pdata` for AMD64, ARMNT, ARM64, ARM64EC and ARM64X, which shows the table is emitted in sorted form on all of them. — [lld Writer]

**CheckSum**

- Verified at load time for "all drivers, any DLL loaded at boot time, and any DLL that is loaded into a critical Windows process". — [PE spec]
- `/RELEASE` "sets the Checksum in the .exe header". — [LINK options]
- lld-link computes the checksum only when the corresponding option is set (`config.writeCheckSum`). — [lld Writer]
- The checksum "includes the entire file (including any attribute certificates in the file)". — [PE spec]

**Authenticode**

- "All data in sections of the PE image that are specified in the section table are hashed in their entirety" except the `CheckSum` field, the Certificate Table data-directory entry, and the certificate table itself. Data past the end of the last section is not hashed. — [PE spec]
- "Debug information contained within the specified sections of the PE Image cannot be removed without invaliding the Authenticode signature." — [PE spec]
- "Authenticode signatures can be added to or removed from an image without affecting the overall integrity of the image." — [PE spec]
- A PE hash can also sit in a separate catalog file, so "it becomes possible to invalidate the PE image hash in an Authenticode-signed catalog file by modifying a PE image that does not actually contain an Authenticode signature". — [PE spec]
- Drivers: "Starting with Windows 10, version 1607, Windows will not load any new kernel-mode drivers which are not signed by the Dev Portal." Earlier 64-bit versions require an embedded or catalog signature; 32-bit Vista and Windows 7 did not. — [Driver signing policy](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-)
- `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` means "Code Integrity checks are enforced", and `/INTEGRITYCHECK` "specifies that the module requires a signature check at load time". — [PE spec]; [LINK options]

**Timestamp use by the loader**

- Raymond Chen: the timestamp "is really a unique ID that tells the loader, 'The exports of this DLL have not changed since the last time anybody bound to it.'" Rebinding a DLL keeps the original stamp. "Setting the timestamp to be a hash of the resulting binary preserves reproducibility." — [The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20180103-00/?p=97705)
- The delay-load bound import table "is used along with the timestamp field of the delay-load directory table by a post-process binding phase". — [PE spec]
- "Some tools, such as Windows 7's app compatibility database, try to interpret that field as an actual timestamp and can get confused if it's set to a hash of the binary." — [LLVM blog]
- `IMAGE_DLLCHARACTERISTICS_NO_BIND` means "do not bind the image". — [PE spec]

**Debug directory and Rich header at load time**

- Debug information is by default "not mapped into the address space of the image" and "can generally be considered advisory to debuggers; it does not affect the actual integrity of the executable program. It is quite literally possible to remove debug information from an image after a product has been delivered and not affect the functionality of the program." — [PE spec]
- The EX_DLLCHARACTERISTICS debug entry carries the CET shadow-stack compatibility bit, which is a loader-relevant property rather than debugger data (that Windows reads it from there at load time is my inference from the spec wording, not a cited statement). — [PE spec]
- The Rich header can be "safely zeroed-out from the executable without affecting any functionality". — [bytepointer]

**Manifest and load config**

- The manifest decides elevation, DPI awareness, OS compatibility context, side-by-side dependencies such as Common Controls 6, the process code page, long-path support and heap type. — [Application manifests](https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests)
- "The operating system loader always expects" a particular load-config size; the structure holds the security cookie pointer, the x86 safe SEH handler table and the Control Flow Guard tables. — [PE spec]

### Inferences

- Stripping `.reloc` from an x86/x64 EXE without setting `RELOCS_STRIPPED` and clearing `DYNAMIC_BASE` would leave the header inconsistent; done consistently, the EXE still runs but loses ASLR. For a DLL it risks a load failure whenever the preferred base is taken. On ARM64 it is not a supported configuration. A privacy tool should classify `.reloc` removal as "breaks" and leave it alone: relocation data reveals nothing about the builder.
- `.pdata`/`.xdata` removal breaks any x64 or ARM64 program that raises or unwinds through an exception: C++ exceptions, SEH, Rust unwinding panics, and stack walks in crash dumps. The cited text confirms this for x64; ARM64 follows from the spec's per-platform formats and lld's handling, but I did not fetch the ARM64 exception-handling page.
- Zeroing the COFF timestamp of a DLL makes every build of it carry the same identity. A dependent image bound against an older build would then look validly bound when it is not. Binding is rare today, so the practical risk is low, but a hash-derived stamp (as `/Brepro` does) is the safer neutral value for DLLs.
- Any strip operation on a signed file invalidates the signature unless it touches only the checksum, the certificate table or the unhashed tail. A tool should therefore either refuse signed input or remove the signature first and report that it did so.
- After any edit, the tool should recompute `CheckSum` when the original was non-zero, and always for `.sys` files.

### Gaps

- SmartScreen and Mark-of-the-Web behaviour for unsigned files: I fetched no Microsoft source, so the user-mode consequence of removing a signature is unquantified here.
- Whether current Windows versions verify the checksum for anything beyond the three categories in the specification was not checked.
- I found no primary source confirming at which point Windows reads the EX_DLLCHARACTERISTICS debug entry (the `/CETCOMPAT` documentation page was not retrieved).
- Symbol-server and crash-dump tooling index PE files by timestamp and image size; I did not fetch a source for this, so the debugging cost of zeroing the stamp is unstated above.
- Whether the modern loader still honours bound imports at all was not verified.

## Tools and linker options that remove or neutralise PE metadata

### Takeaway

No maintained tool performs a complete, privacy-oriented clean of a finished PE while guaranteeing unchanged execution. Build-time linker flags cover timestamps and PDB paths; ducible and msvcpp-normalize-pe normalise timestamps and GUIDs for reproducibility only; the remaining post-link tools each handle one item (Rich header, PDB path, signature, resources). That gap is the opening for the planned Rust tool.

### Cited Findings

**MSVC link.exe**

- The official option table lists `/DEBUG`, `/PDBALTPATH` ("uses an alternate location to save a PDB file"), `/PDBSTRIPPED`, `/RELEASE` ("sets the Checksum in the .exe header"), `/STUB`, `/VERSION`, `/FIXED`, `/DYNAMICBASE`, `/MANIFEST`, `/MANIFESTUAC` and `/INTEGRITYCHECK`. It does not list `/Brepro`, `/NOCOFFGRPINFO`, `/emittoolversioninfo`, `/NOVCFEATURE` or `/EMITPOGOPHASEINFO`; those are undocumented there (page updated 2026-11-11). — [LINK options]
- `/Brepro` makes link.exe write "a hash of the binary" into the timestamp field instead of the current time. — [LLVM blog]
- `/PDBALTPATH:name` "does not change the location or name of the actual `.pdb` file; it changes the information that the linker writes in the binary file", giving "a path that is independent of the file structure of the build computer". `%_PDB%` expands to the PDB file name without any path; `%_EXT%` is the executable's extension. — [/PDBALTPATH](https://learn.microsoft.com/en-us/cpp/build/reference/pdbaltpath-use-alternate-pdb-path)
- With `/DEBUG`, the executable "contains the name and path of the corresponding PDB"; the linker "embeds the path where it was created". `/DEBUG:NONE` "doesn't generate a PDB". — [/DEBUG](https://learn.microsoft.com/en-us/cpp/build/reference/debug-generate-debug-info)
- `/CETCOMPAT` "tells the linker to mark the binary as CET Shadow Stack-compatible"; x64 only, available from Visual Studio 2019. The page does not say where the mark is stored. — [/CETCOMPAT](https://learn.microsoft.com/en-us/cpp/build/reference/cetcompat)
- Even with `/Brepro`, MSVC output still differs between builds in the COFF stamp, four debug-entry stamps, the CodeView GUID and Age, and the REPRO hash, according to the author of a normaliser tool (who labels the project AI-assisted and reverse-engineered, so treat with caution). — [msvcpp-normalize-pe](https://pypi.org/project/msvcpp-normalize-pe/)
- `/emittoolversioninfo:no` is reported to suppress the Rich header. Snippet-level only: seen in search summaries of the richprint repository and of an LLVM commit, neither read in full. — [richprint](https://github.com/dishather/richprint); [LLVM commit 3e42146](https://lists.llvm.org/pipermail/llvm-commits/Week-of-Mon-20250728/1691971.html)
- Before that flag, the known build-time method was patching link.exe so the header is never written. — [bytepointer]
- `anonlink` automates that patch: it locates link.exe and replaces two bytes, and must run as administrator. Rust crate; last push 2025-11-02. — [anonlink](https://github.com/StackOverflowExcept1on/anonlink)
- EDITBIN's documented options are header switches, not strippers: `/RELEASE` ("sets the checksum in the header"), `/VERSION`, `/SUBSYSTEM`, `/DYNAMICBASE`, `/HIGHENTROPYVA`, `/NXCOMPAT`, `/INTEGRITYCHECK`, `/ALLOWBIND`, `/BIND`, `/REBASE`, `/SECTION`, `/LARGEADDRESSAWARE`, `/TSAWARE`, `/APPCONTAINER`, `/HEAP`, `/STACK`, `/SWAPRUN`. None removes the debug directory, Rich header, timestamps or resources. — [EDITBIN options](https://learn.microsoft.com/en-us/cpp/build/reference/editbin-options)
- `editbin /nostub` (version 7.x and up, undocumented) zeroes the Rich structure but "also removes the PE header offset from the DOS header effectively breaking the executable"; the author advises against it. — [bytepointer]

**lld-link**

- `/Brepro`: "Use a hash of the executable as the PE header timestamp". `/timestamp`: "Specify the PE header timestamp". `/pdbaltpath`: "PDB file path to embed in the image". Also present: `/pdbstripped`, `/pdbsourcepath`, `/stub`, `/release`, `/nocoffgrpinfo`. — [lld Options]
- Precedence: the last of `/timestamp` and `/Brepro` wins. With neither, lld uses `SOURCE_DATE_EPOCH` if set (a fatal error if it is not a 32-bit integer), otherwise the current time. — [lld Driver]
- Under `/Brepro` the stamp is the low 32 bits of an xxh3 64-bit hash of the output file, written to both the COFF header and every debug directory entry. — [lld Writer]
- When lld synthesises the PDB identity from the binary hash, Age is 1 and the GUID is the 8-byte hash followed by the fixed text `LLD PDB.`. — [lld Writer]
- `/Brepro` also makes lld add a REPRO debug entry. — [lld Writer]
- `/pdbaltpath:%_PDB%` makes the linker write a relative PDB name instead of the absolute path. — [LLVM blog]
- clang-cl needs `/Brepro` too, or it writes the current time into each `.obj`. — [LLVM blog]
- Whether current lld emits a Rich header is snippet-level: a 2025 commit summary says `/emittoolversioninfo` support was added and writes one between the DOS stub and PE header. — [LLVM commit 3e42146](https://lists.llvm.org/pipermail/llvm-commits/Week-of-Mon-20250728/1691971.html)

**GNU ld (PE targets)**

- `--no-insert-timestamp` writes a zero timestamp; the default inserts link time or `SOURCE_DATE_EPOCH`. — [GNU ld options](https://sourceware.org/binutils/docs/ld/Options.html)

**Compiler-side path controls**

- clang: `-fdebug-compilation-dir .` and relative input paths keep absolute paths out of output; the post advises against the `-f*-prefix-map` family for build-path independence. `/pdbsourcepath:` fixes the root used in PDBs. `-Wdate-time` warns on `__DATE__`/`__TIME__`. — [LLVM blog]
- rustc: `--remap-path-prefix FROM=TO`. — [rustc command-line arguments](https://doc.rust-lang.org/rustc/command-line-arguments.html)
- C#/VB: `/deterministic` and `/pathmap`. — [Roslyn Deterministic Inputs](https://github.com/dotnet/roslyn/blob/main/docs/compilers/Deterministic%20Inputs.md)

**Post-link reproducibility tools**

- ducible: `ducible IMAGE [PDB]` rewrites the EXE/DLL in place and rewrites the PDB, because "changing the image invalidates the signature for the PDB". The README says it fixes "timestamps and other non-deterministic data" and that "all changes have no functional effect"; it does not enumerate fields. Limits: cannot handle `__DATE__`/`__TIME__`, signed files with trusted timestamps, or `/INCREMENTAL` output. C++11, MIT. Latest release v1.2.2 (2019-05-17), last push 2019-10-02, archived 2023-10-06 and described as unmaintained. — [ducible](https://github.com/jasonwhite/ducible)
- msvcpp-normalize-pe: Python. Sets eight fields to fixed values: the COFF stamp and the CODEVIEW, VC_FEATURE, POGO and REPRO entry stamps become 1; the CodeView GUID becomes all zeros; Age becomes 1; the 36-byte REPRO hash becomes zeros. It leaves the PDB path, Rich header, resources and everything else untouched. Version 0.0.post38 (2025-11-16), Apache-2.0. — [msvcpp-normalize-pe](https://pypi.org/project/msvcpp-normalize-pe/)
- strip-nondeterminism: the Debian manual page lists ar, gzip, jar and zip among supported types and no PE normaliser. Snippet-level: seen through a search summary; the handler directory on salsa.debian.org could not be fetched. — [strip-nondeterminism(1)](https://dyn.manpages.debian.org/trixie/strip-nondeterminism/strip-nondeterminism.1p)
- reproducible-builds.org's timestamp page has no PE-specific guidance; it recommends `SOURCE_DATE_EPOCH` and post-processing in general. — [reproducible-builds.org](https://reproducible-builds.org/docs/timestamps/)

**Single-purpose cleaners**

- richie_rich: C command-line tool that decodes, verifies (`-v`) and strips (`-s`, writing a new file with `-w`) the Rich header; `-o` sets a non-default header offset (default 0x80). The original file is never altered. MIT; last push 2021-07-12; no releases. The README does not say whether it fixes the PE checksum. — [richie_rich](https://github.com/v-rzh/richie_rich)
- peupdate is named by the bytepointer article as a tool for automated Rich header removal. The article links it from the same site's tools page (`/tools/index.htm#peupdate`), which I did not fetch; no public source repository was found. — [bytepointer]
- debug_remover: "a tiny tool to strip the debug information from Windows binary files", built on RetDec's PeLib. The README gives no list of what is removed. Last push 2022-03-16. — [debug_remover](https://github.com/iArtorias/debug_remover)
- pdbstripper: described only as a tool to remove the PDB path string from a binary. No README; last push 2023-03-01. — [pdbstripper](https://github.com/p4yl0ad/pdbstripper)
- Astral-PE: a header-rewriting tool for native PE files (MIT, last push 2025-04-26). Its README lists timestamp, Rich header, debug directory, checksum and version-field edits among a wider set of changes whose stated purpose is obfuscation, and several of those changes alter functional structures. It is out of scope as prior art for an execution-preserving privacy tool and was not evaluated further. — [Astral-PE](https://github.com/DosX-dev/Astral-PE)

**Resource editors**

- rcedit: sets version strings, file and product version, icon, resource strings, the requested execution level and the application manifest; reads version and resource strings. The README documents no option to delete a resource or the version block. MIT; latest release v2.0.0 (2023-11-16); the GitHub API reports the repository as archived, last push 2026-04-01. — [rcedit](https://github.com/electron/rcedit)

**Signature removal**

- `signtool remove /s` "removes the signature entirely"; `/c` removes all certificates except the signer certificate; `/u` removes unauthenticated attributes such as dual signatures and timestamps. — [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)
- osslsigncode "supports signature verification, removal and extraction" for PE, CAB, CAT, MSI, APPX and script files. Version 2.16 (2026-11-13), actively maintained (last push 2026-12-14). — [osslsigncode](https://github.com/mtrojnar/osslsigncode)
- UnSign: Windows command-line tool that strips embedded signatures in place from PE32 and PE32+ files. `/CRC` selects the checksum policy: zero it, always recalculate, or recalculate only if it was non-zero (default). Version 1.3 (2026-11-05). — [UnSign](https://github.com/SV-Foster/UnSign)
- stripcert: strips the Authenticode signature; "it will strip anything beyond the so-called security directory", so an overlay appended after the signature is lost too. Its author points to osslsigncode as the modern equivalent. v1.0.0 (2023-09-29). — [stripcert](https://github.com/assarbad/stripcert)

**UPX (side effect)**

- UPX has PE options that touch metadata-bearing areas: `--strip-relocs`, `--compress-exports` (never applied to a DLL's export section), `--compress-icons`, `--compress-resources`, `--keep-resource`, and overlay handling `--overlay=copy|strip|skip` (copy is the default). — [UPX documentation](https://github.com/upx/upx/blob/devel/doc/upx-doc.txt)
- Version 5.3.1 (2026-11-26), actively maintained. — [UPX](https://github.com/upx/upx)

**Libraries**

- pefile (Python) is maintained (last push 2026-12-16; latest tagged release v2024.8.26, MIT). — [pefile](https://github.com/erocarrera/pefile)

### Inferences

- The existing tools split into three groups with little overlap: build-time flags (need a rebuild and the right toolchain), reproducibility normalisers (replace nondeterministic values but keep identifying ones such as the PDB path), and single-item removers. None combines Rich header, debug directory, all directory timestamps, version resources, signature and checksum repair in one execution-preserving pass.
- Reproducibility tools and privacy tools want different end states. `/Brepro` and ducible keep a GUID and a PDB file name so debugging still works; a privacy tool wants them gone. lld's `LLD PDB.` GUID suffix and constant linker version 14.0 are themselves toolchain markers.
- UPX is not a stripping tool: it compresses rather than removes, the original data returns at run time, and the packed file gains its own recognisable layout. Its documentation is useful mainly as evidence that overlay and resource handling are program-dependent.
- Signature removers show the correct handling of the checksum after an edit (UnSign's three policies) and the overlay hazard (stripcert).

### Gaps

- `editbin /nostub` is undocumented; its behaviour rests only on the bytepointer article.
- `/NOCOFFGRPINFO`, `/NOVCFEATURE`, `/EMITPOGOPHASEINFO`: undocumented by Microsoft; only lld's option name for the first is cited. Their exact effect on the POGO and VC_FEATURE entries is unverified. Whether `/DEBUG:NONE` output omits the debug directory entirely is not stated on the option page.
- `/emittoolversioninfo:no`: no page read in full; the MSVC version that introduced it is unknown.
- pefile-based scripts: two gists (Rich header zeroing, debug-info masking) appeared in search results but were not read.
- MinGW `strip` on PE: left to the strip/objcopy researcher.
- strip-nondeterminism's current handler list was not verified from source.
- `delcert` and the exact osslsigncode subcommand name (`remove-signature`) were not confirmed from a fetched page.
- GitHub searches for "pe-strip", "strip-pe", "PEStrip", "stripreloc" and "petools" were not run individually; one combined search surfaced only the tools listed above.

## What a fully cleaned PE still reveals

### Takeaway

Header and directory cleaning does not anonymise the code itself. The import list, the statically linked runtime, section layout, embedded strings and the absence of expected metadata all remain and can still identify the toolchain and, in some cases, link builds to each other.

### Cited Findings

- Import hashing ("imphash") identifies related binaries from the library and function names in the import table and their order; it was introduced by Mandiant and is exposed by VirusTotal. Snippet-level: from a search summary of the Mandiant post, not read in full. — [Mandiant: Tracking Malware with Import Hashing](https://cloud.google.com/blog/topics/threat-intelligence/tracking-malware-import-hashing)
- A 2019 paper argues the import hash can be changed without changing behaviour by reordering imports. Snippet-level. — [Breaking Imphash](https://arxiv.org/pdf/1909.07630)
- Runtime startup code identifies the compiler generation independently of headers: Kaspersky dated a binary to MSVC 2010 from its `__tmainCRTStartup` code and its reference to `mscoree.dll`, despite a header claiming Visual Studio 6. — [Securelist](https://securelist.com/the-devils-in-the-rich-header/84348/)
- The number of imports correlates with the Rich header's `Import0` count, and the presence of resources with the cvtres entry, so the remaining structures still describe project shape after the header is gone. — [VB2019]
- Files from MinGW GCC, Clang, Delphi and Go carry no Rich header at all, so its absence combined with other traits narrows the toolchain. — [VB2019]
- lld-link writes linker version 14.0, its own DOS stub program and, for hash-derived PDB identities, the text `LLD PDB.`; these are constant across lld builds. — [lld Writer]
- Compile-time strings from `__DATE__`/`__TIME__` live in program data and are outside what a header normaliser can fix. — [ducible](https://github.com/jasonwhite/ducible)
- Source paths appear in output wherever the compiler was not told to remap them. — [rustc command-line arguments](https://doc.rust-lang.org/rustc/command-line-arguments.html); [Roslyn Deterministic Inputs](https://github.com/dotnet/roslyn/blob/main/docs/compilers/Deterministic%20Inputs.md)
- Control Flow Guard tables, the safe SEH table, the security cookie and CET compatibility are recorded in load config and the extended DLL characteristics, and reveal which hardening options the build used. — [PE spec]

### Inferences

- Residual signals a tool cannot remove without changing code or behaviour: import names and order, export names, the CRT or language runtime linked in (and so its version), code-generation idioms, exception-handling data layout, section count, order, alignment and sizes, hardening flags, resource content, and any strings the program prints.
- Residual signals a tool can reduce but only by rewriting data in place: absolute paths and build-time strings in `.rdata`. These need same-length overwrites and a scan heuristic, with a risk of false positives.
- Stripping should aim for values that are common rather than empty. The lld comment on linker version 0.0 shows that an "empty" field can have functional consequences, and a file with every optional field zeroed is distinguishable from ordinary compiler output.
- Two builds of the same source by the same person remain linkable to each other after cleaning through identical code bytes, even if nothing links them to the person.

### Gaps

- I did not read a primary source on compiler identification from code (for example function-signature libraries or tools such as Detect It Easy), so the "code and CRT fingerprinting" point rests on the single Kaspersky example.
- The imphash sources were not read in full.
- No source was found that measures how identifiable a metadata-stripped PE remains; this is an open empirical question for the report.
