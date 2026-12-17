# Mach-O identifying metadata and the tools that remove it

Reading notes for the report writer:

- Research date 2026-12-16. Man pages were read from the keith.github.io mirror of the Xcode man pages, which shows no Xcode/cctools version number, so the exact tool version behind each man-page claim is unknown.
- Apple's developer.apple.com pages were read through their JSON data endpoints (`/tutorials/data/documentation/...json`); the links below point at the normal human-readable URLs for the same documents.
- Quotes marked "paraphrase" were summarised by the fetch tool rather than returned verbatim.
- Safety classifications (always safe / safe with caveats / breaks things) are mostly **my inferences**, not statements from a source. They are kept in the Inferences subsections and labelled with their basis. Nothing in this file was tested on a real Mach-O.

## 1. Inventory: what in a Mach-O file can identify the builder, machine, toolchain, source tree or build time?

### Takeaway
A Mach-O leaks through four channels: load commands (UUID, build/SDK/tool versions, rpaths, install names, source version), the `__LINKEDIT` tables (symbol and string tables with STAB debug-map entries carrying absolute paths and mtimes, export trie, function starts, code signature), section contents (C strings with paths, Objective-C/Swift names, embedded plists, bitcode, DWARF), and the code signature (identifier, Team ID, certificate chain, timestamp, entitlements). The loader header and the tool man pages confirm what each field holds; they rarely say what is safe to delete, so the safety table below is inference.

### Cited Findings

Load commands (from Apple's `mach-o/loader.h` as shipped in xnu):

- `LC_UUID` holds 16 bytes; the header comment calls it "a single 128-bit unique random number that identifies an object". — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- The current Apple linker does not generate it randomly by default: "By default the linker generates the UUID of the output file based on a hash of the output file's content", and "Using a hash based UUID is important for reproducible builds". `-random_uuid` switches to a random one. — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- `LC_BUILD_VERSION` (`build_version_command`) holds `platform`, `minos`, `sdk` (each "X.Y.Z is encoded in nibbles xxxx.yy.zz") and `ntools` followed by `build_tool_version {tool, version}` entries. Defined tool values are `TOOL_CLANG 1`, `TOOL_SWIFT 2`, `TOOL_LD 3`. Platform values in this copy of the header run from `PLATFORM_MACOS 1` to `PLATFORM_DRIVERKIT 10`. — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- The older `LC_VERSION_MIN_MACOSX / _IPHONEOS / _WATCHOS / _TVOS` (`version_min_command`) holds `version` (minimum OS) and `sdk`. — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- `LC_SOURCE_VERSION` is described as "an optional load command containing the version of the sources used to build the binary", a 64-bit `A.B.C.D.E` value packed `a24.b10.c10.d10.e10`. — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- `LC_RPATH` "contains a path which at runtime should be added to the current run path used to find @rpath prefixed dylibs". The linker adds one per `-rpath` argument. — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h); [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- `LC_ID_DYLIB`, `LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB` and `LC_REEXPORT_DYLIB` all carry a `struct dylib` with `name` ("library's path name"), `timestamp` ("library's build time stamp"), `current_version` and `compatibility_version`. — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- The install name defaults to the output path if not set: "If this option is not specified, then the -o path will be used", and "Any clients linked against the library will record that path as the way dyld should locate this library." So a dylib built without `-install_name` records the build output path, and every client copies it. — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- `LC_LINKER_OPTION` is commented "only used in MH_OBJECT filetypes" and holds "linker options embedded in object files" (auto-link directives). It should not appear in linked executables or dylibs. — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- `LC_NOTE` describes "a region of arbitrary data included in a Mach-O file", tagged with a 16-byte `data_owner` name, a file offset and a size. — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- The `linkedit_data_command` layout (file offset and size of a blob in `__LINKEDIT`) is shared by `LC_CODE_SIGNATURE`, `LC_SEGMENT_SPLIT_INFO`, `LC_FUNCTION_STARTS`, `LC_DATA_IN_CODE`, `LC_DYLIB_CODE_SIGN_DRS`, `LC_LINKER_OPTIMIZATION_HINT`, `LC_DYLD_EXPORTS_TRIE` and `LC_DYLD_CHAINED_FIXUPS`. — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- `LC_DYLD_EXPORTS_TRIE` and `LC_DYLD_CHAINED_FIXUPS` are both defined with the `LC_REQ_DYLD` bit set (`0x33 | LC_REQ_DYLD`, `0x34 | LC_REQ_DYLD`). — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- Apple's strip also knows an `LC_ATOM_INFO` load command (removed with `-no_atom_info`) and `LC_SEGMENT_SPLIT_INFO` (removed with `-no_split_info`). `LC_ATOM_INFO` was not present in the xnu copy of loader.h that I read; that is a difference between header copies, not evidence the command does not exist. — [strip(1)](https://keith.github.io/xcode-man-pages/strip.1.html)

Symbol table and debug map:

- `LC_SYMTAB` gives the offset and count of the nlist symbol table and the offset and size of the string table; the header describes it as "4.3BSD 'stab' style symbol table information". — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- `LC_DYSYMTAB` partitions those symbols into three groups: local symbols, defined external symbols, and undefined symbols; the local group is "used only for debugging". — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- The linker's debug map contains OSO symbols holding object-file paths: `-oso_prefix` exists so that "the linker will remove the specified prefix-path from the path in OSO symbols". — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- `-add_ast_path` adds "a N_AST stab symbol to the output file where the string is the path pointed by file and its values is the modification time of the file" (Swift module paths plus an mtime). — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- STAB entries carry file modification times: ld64 sets "some stabs modification times to 0 for hermetic builds" only when `ZERO_AR_DATE` is set; ld64.lld zeroes them by default. — [LLD: ld64 vs LLD-MachO](https://lld.llvm.org/MachO/ld64-vs-lld.html)
- `-object_path_lto` keeps the temporary LTO object at a given path. — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)

Other `__LINKEDIT` data:

- Function starts: "By default the linker creates a compress table of function start addresses in the LINKEDIT of final linked image." — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- Export information: "The symbols exported by a dylib are encoded in a trie." Rebase and bind information are consumed by dyld at load ("Dyld rebases an image whenever dyld loads it at an address different from its preferred address"; "Dyld binds an image during the loading process, if the image requires any pointers to be initialized to symbols in other images"). — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)

Code signature (`LC_CODE_SIGNATURE`):

- The code directory holds per-page hash slots ("0 is the hash for the first page of code, 1 for the second, and so on") and negative "special" slots: "Slot -1 holds a hash of the `Info.plist`", "Slot -3 holds a hash of the resources", "Slot -5 holds a hash of the entitlements" (legacy plist form) and slot -7 the DER entitlements. — [TN3126](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes)
- "Hashing a code directory results in a code directory hash, or cdhash. This value uniquely identifies the code being signed." — [TN3126](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes)
- The signing identifier is "a string chosen by the signer to uniquely identify their code. For bundled code this is typically the bundle identifier". If not given, "the identifier is derived from either the Info.plist (if present), or the filename of the executable being signed". — [TN3127](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements); [codesign(1)](https://keith.github.io/xcode-man-pages/codesign.1.html)
- "Team identifiers are automatically recorded in signatures when signing with suitable Apple-issued signing certificates." In a Developer ID certificate the Team ID is the leaf certificate's Organizational Unit, and the leaf Common Name can be of the form `Apple Development: …`. — [codesign(1)](https://keith.github.io/xcode-man-pages/codesign.1.html); [TN3127](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements)
- The certificate chain is embedded and extractable: `--extract-certificates` writes it out, where "Certificate 0 is the leaf (signing) certificate". — [codesign(1)](https://keith.github.io/xcode-man-pages/codesign.1.html)
- A secure timestamp from a timestamp authority can be embedded (`--timestamp`), "to authenticate the time of signing"; `--timestamp=none` disables it. — [codesign(1)](https://keith.github.io/xcode-man-pages/codesign.1.html)
- Entitlements are embedded in the signature and can be extracted with `-d --entitlements`. — [codesign(1)](https://keith.github.io/xcode-man-pages/codesign.1.html)
- A linker-made ad-hoc signature carries no identity: such signatures "are not bound to the specific machine that was used to build the executable" and "do not bear any valid identity". — [macOS Big Sur 11.0.1 Universal Apps Release Notes](https://developer.apple.com/documentation/macos-release-notes/macos-big-sur-11_0_1-universal-apps-release-notes)

Sections and segments:

- Embedded bitcode lives in a `__LLVM` segment: llvm-bitcode-strip's `-r` is "Remove the __LLVM bitcode segment entirely". ld64.lld marks `-bitcode_bundle` as "Obsolete since the App Store no longer supports binaries with embedded bitcode". — [BitcodeStripOpts.td](https://github.com/llvm/llvm-project/blob/main/llvm/tools/llvm-objcopy/BitcodeStripOpts.td); [lld MachO Options.td](https://github.com/llvm/llvm-project/blob/main/lld/MachO/Options.td)
- Arbitrary files can be embedded as sections with `-sectcreate segname sectname file`. — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- Header padding exists after the load commands: `-headerpad` "Specifies the minimum space for future expansion of the load commands"; `-headerpad_max_install_names` reserves enough "that all paths could expand to MAXPATHLEN". — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- In a universal binary "Each architecture in a universal binary is signed independently and so has different hash values." — [TN3126](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes)

### Inferences

Safety classification per inventory item. "Basis" says whether the row rests on a cited source or on my own background knowledge of the format (uncited, treat as a hypothesis to test).

| Item | What it can reveal | Classification | Basis and caveat |
|---|---|---|---|
| `LC_SYMTAB` local symbols (non-debug) | Internal function/variable names, mangled Swift/C++/Rust names with module and crate names | Always safe for final linked images | Header says local symbols are "used only for debugging"; `strip -x` removes them. Costs symbolicated crash logs and profiler output. |
| STAB / debug-map entries (`N_SO`, `N_OSO`, `N_AST`, etc.) | Absolute source directory, absolute object-file paths (which contain username and project layout), file mtimes | Always safe | `strip -S` and `ld -S` exist for exactly this. Breaks later `dsymutil` runs and lldb debugging against the .o files. |
| `LC_SYMTAB` defined external symbols | Exported API names | Safe with caveats | For a main executable that nothing links against or `dlsym`s into, strip's `-N` removes all nlists. For dylibs, strip(1) says the maximum usual level is `-x`. Background knowledge: modern dyld resolves through the export trie rather than nlists, but `dlsym`, plugins and tools that read nlists may depend on them. Untested. |
| `LC_SYMTAB` undefined symbols | Names of imported functions | Safe with caveats | strip's default (`-u -r`) keeps them; `-N` removes them for dyld-using binaries. Background knowledge: needed when binding uses classic lazy/non-lazy pointers via the indirect symbol table without `LC_DYLD_INFO`/chained fixups (very old binaries). The imported names remain in the bind/fixup data regardless. |
| `LC_DYSYMTAB` (indices, indirect symbol table) | Little by itself | Breaks things if removed; must be rewritten consistently | strip(1) says it "updates external relocation and indirect symbol table entries" rather than dropping them. |
| `LC_UUID` | Stable build fingerprint: links the binary to a dSYM, to crash reports, and to other copies of the same build. With the default content hash it does not directly encode host data. | Safe with caveats (risky on macOS 15+) | Removing it has caused real failures: see section 2. Safer option for a privacy tool is to replace it with a fresh or zero-derived value rather than delete it. Replacement is my suggestion, not something a source recommends. |
| `LC_BUILD_VERSION` platform/minos/sdk | Target OS, deployment target, SDK version (which implies an Xcode version range) | Assume required; unverified | Background knowledge: dyld and the kernel use platform and minos for loading policy, and frameworks use the SDK version for "linked on or after" behaviour switches, so changing `sdk` can change runtime behaviour. Notarization checks the SDK: "notarization only works for binaries linked against macOS 10.9 or later". I found no primary source stating exactly what dyld does when the command is absent. |
| `LC_BUILD_VERSION` tool entries (clang/swift/ld versions) | Exact toolchain versions | Probably always safe | `vtool -remove-build-tool` exists to drop them. I found no source showing a runtime consumer. |
| `LC_VERSION_MIN_*` | Same as above for old binaries | Same as `LC_BUILD_VERSION` | Same reasoning. |
| `LC_SOURCE_VERSION` | Project version number | Probably always safe | The header calls it "optional"; `vtool -remove-source-version` removes it. |
| `LC_FUNCTION_STARTS` | Function boundaries (helps reverse engineering, not identity) | Safe with caveats | Linker offers `-no_function_starts`, so binaries without it are valid. Background knowledge: used by debuggers, crash symbolication, profilers and some instrumentation tools. No source found for a dyld runtime dependency. |
| `LC_DATA_IN_CODE` | Jump-table locations | Probably always safe at runtime | ld64.lld has `-no_data_in_code_info`. Background knowledge: used by disassemblers and binary translators. Uncertain whether Rosetta 2 consults it for x86_64 binaries; not verified. |
| `LC_RPATH` with absolute build paths | Username, home directory, build tree layout | Safe with caveats | Removing an rpath that is actually needed to find an `@rpath/` dylib breaks loading. Absolute paths into a build tree that do not exist on the target are dead and removable. |
| `LC_ID_DYLIB` name | Build output path if `-install_name` was not used | Safe with caveats | Changing it does not affect already-linked clients (they hold their own copy) but affects anything linked later. |
| `LC_LOAD_DYLIB` names | Absolute paths to non-system dylibs in the build tree | Breaks things if removed; rewrite only | dyld uses the name to find the library. Rewrite with `install_name_tool -change` to an `@rpath`/`@loader_path` form and ship the library accordingly. |
| `struct dylib` timestamp fields | Library build time | Probably always safe to zero or normalise | Background knowledge: modern linkers write a constant (commonly 2) and dyld only used it for the long-dead prebinding scheme. Not verified against dyld source. |
| `struct dylib` current/compat versions | Library versions | Safe with caveats | Background knowledge: dyld compares the client's recorded compatibility version against the library's; lowering the client's value is harmless, raising it can fail. Not verified. |
| `LC_LINKER_OPTION` | Auto-linked framework names | Not present in linked images | Header: "only used in MH_OBJECT filetypes". Only relevant if the tool also processes `.o` files. |
| `LC_NOTE` | Arbitrary owner-tagged data | Depends on the owner | Typically seen in core files and special-purpose binaries. Unknown owners should be reported, not blindly removed. |
| `LC_CODE_SIGNATURE` | Identifier, Team ID, certificate chain with developer name, signing timestamp, entitlements, cdhash | Safe with caveats | Removal is supported (`codesign --remove-signature`), but arm64 macOS will not run the result until it is at least ad-hoc signed, and replacing a Developer ID signature with ad-hoc loses Gatekeeper/notarization status, Team-ID-based privileges and TCC identity. See section 2. |
| Entitlements inside the signature | App capabilities, app group and keychain group names containing Team ID | Breaks things if dropped for programs that rely on them | Must be carried over on re-signing (`--preserve-metadata=entitlements`). Restricted entitlements are not honoured under an ad-hoc signature (background knowledge; not verified in a fetched source). |
| `__LLVM,__bundle` bitcode | Full LLVM IR, original compiler command line in the xar metadata | Always safe | `bitcode_strip -r` / `llvm-bitcode-strip -r` remove it; not used at runtime. Obsolete in current toolchains. |
| `__TEXT,__info_plist` | Bundle ID, version, build machine keys such as `DTXcode`, `BuildMachineOSBuild` (key names from background knowledge) | Safe with caveats | The section is read at runtime for single-file tools (bundle identifier, usage-description strings needed by TCC). Edit individual keys rather than remove the section. Changing it changes the hash in code-signature special slot -1. |
| `__DWARF` segment | Full debug info including source paths | Always safe | Normally only in `.o` and dSYM files, not in linked images. |
| dSYM reference | The dSYM is found by UUID, not by a path in the binary | n/a | Follows from the Apple staff statement that the UUID "is how our system matches crash logs to symbol files". |
| `__swift5_*` reflection sections | Type, field and module names | Depends on the program | Background knowledge: `__swift5_types`, `__swift5_proto`, `__swift5_protos` are needed for dynamic casts and protocol conformance lookup; `__swift5_reflstr`/`__swift5_fieldmd` are needed by `Mirror`, `String(describing:)`, and by `Codable` debug output. Swift has compile-time flags to reduce reflection metadata; post-link removal is unsafe in general. No primary source fetched. |
| `__objc_classname`, `__objc_methname`, `__objc_methtype`, `__objc_selrefs` | Class, method and selector names | Assume required; unverified | Background knowledge: the Objective-C runtime dispatches by selector name and registers classes by name. Renaming consistently (obfuscation) is possible in principle but is a different class of tool. No primary source fetched. |
| `__TEXT,__cstring` / `__const` paths | Absolute source paths with usernames from `__FILE__`, `assert`, Rust panic locations (`/Users/<name>/.cargo/registry/...`) | Safe with caveats | These are ordinary program data referenced by code. Overwriting the bytes in place with same-length filler keeps the program running but changes what assertions and panics print; removal or shortening is not possible without relinking. Best fixed at compile time (`-ffile-prefix-map`, Rust `--remap-path-prefix`; flag names from background knowledge). |
| `LC_DYLD_INFO(_ONLY)` rebase/bind/lazy-bind | Imported symbol and library names | Breaks things | Header describes these as what dyld uses to rebase and bind. |
| `LC_DYLD_EXPORTS_TRIE` / export part of dyld info | Exported symbol names | Breaks things for dylibs; safe with caveats for main executables | Trie entries can be pruned only for symbols nobody looks up. Background knowledge: a main executable's entry point comes from `LC_MAIN`, so its trie is often removable, but plugins that bind back to the executable and `dlsym(RTLD_MAIN_ONLY, …)` need it. |
| `LC_DYLD_CHAINED_FIXUPS` | Imported symbol names | Breaks things | Header says dyld binds and rebases from this kind of data at load; in chained-fixup binaries this is the only copy (background knowledge). The meaning of the `LC_REQ_DYLD` bit was not confirmed. |
| `LC_SEGMENT_SPLIT_INFO` | Nothing identifying | Safe for third-party binaries | strip has `-no_split_info`. Background knowledge: only used when building the dyld shared cache. |
| `LC_LINKER_OPTIMIZATION_HINT` | Nothing identifying | Not in linked images | Listed in the header as a linkedit blob; background knowledge says it is for `.o` files. |
| Header padding, segment padding | Normally zero. After in-place edits (install_name_tool, vtool, strip) stale bytes of old load commands or strings can remain in slack space. | Always safe to zero | No source found that describes stale data explicitly; this is an inference from how in-place editing works and should be checked empirically. |
| Fat header and slices | Set of architectures built; per-slice data duplicates every leak above | Safe with caveats | Removing unused slices with `lipo` is safe only if the target never runs that architecture (for example Rosetta needs the x86_64 slice when the app or a plugin host is launched translated). |

Additional inferences:

- `-sectcreate` is, from background knowledge, the mechanism that produces `__TEXT,__info_plist`; `-object_path_lto` output paths end up referenced by the debug map; `-reproducible` exists to remove the remaining input-timestamp sensitivity the man page describes. None of these three readings is stated by the man page.
- Because strip's `-N` removes every nlist symbol from a dyld-using binary, Apple evidently considers a dyld-loaded image with no nlist symbols loadable.
- ld64.lld's ad-hoc signing should work on non-macOS hosts since lld is cross-platform; not confirmed in a fetched source.

- The loader.h comment calling the UUID "random" and the ld(1) statement that it is a content hash by default are not in conflict: the header describes the field, the man page the current generation policy. The practical consequence is that the UUID is a stable fingerprint of one specific build output, and it changes automatically if a tool regenerates it after stripping.
- Because install names default to the `-o` path, third-party dylibs built by ad-hoc build scripts are the most likely place to find a full `/Users/<name>/…` path in a load command, and that path is duplicated into every binary linked against them.

### Gaps
- I did not fetch Apple's `nlist.h`/`stab.h`, so the exact field layout of `N_SO`, `N_OSO` (path in the string table, mtime in `n_value`) is stated from background knowledge and the indirect evidence in ld(1) and the lld documentation.
- No primary source was fetched for the contents of the bitcode xar bundle, for `Info.plist` build keys (`DTXcode`, `BuildMachineOSBuild`, etc.), or for the list of `__swift5_*` and `__objc_*` sections and their runtime roles.
- `LC_ATOM_INFO`, `LC_FUNCTION_VARIANTS` and the fat header structures (`mach-o/fat.h`) were not in the header copy I read; newer cctools/dyld copies of loader.h should be checked for load commands added in 2024-2026.
- Unverified conflicting lead: a search summary of Go's linker source (`cmd/link/internal/ld/macho_update_uuid.go`, https://go.dev/src/cmd/link/internal/ld/macho_update_uuid.go) says Apple's tools seem to derive the UUID from object timestamps and paths, which sits awkwardly beside ld(1)'s "hash of the output file's content". Not fetched. If true for some linker versions, the UUID indirectly encodes build-environment state.
- No source found describing stale data left in header padding after in-place edits.
- No source found on whether Rosetta 2 depends on `LC_DATA_IN_CODE` or `LC_FUNCTION_STARTS`.

## 2. Which of these are required at runtime, and what does modifying the file do to the code signature?

### Takeaway
On Apple silicon macOS every executable must carry at least an ad-hoc signature, and Apple's own release notes tell developers to re-sign after running `strip` or `install_name_tool`, so any Mach-O rewriter must finish with a re-signing step for arm64. Ad-hoc re-signing keeps the program runnable locally but cannot pass Gatekeeper or notarization and resets the identity macOS uses for privacy permissions. Removing `LC_UUID` is not harmless on macOS 15: an Apple engineer states "Executable need to include build UUIDs".

### Cited Findings

Signature requirement on arm64:

- "New in macOS 11 on Macs with Apple silicon, and starting in macOS Big Sur 11 beta 6, the operating system enforces that any executable must be signed before it's allowed to run. There isn't a specific identity requirement for this signature: a simple ad-hoc signature is sufficient." — [macOS Big Sur 11.0.1 Universal Apps Release Notes](https://developer.apple.com/documentation/macos-release-notes/macos-big-sur-11_0_1-universal-apps-release-notes)
- "This new policy doesn't apply to translated x86 binaries running under Rosetta 2, nor does it apply to macOS 11 running on Intel-based platforms." — [same](https://developer.apple.com/documentation/macos-release-notes/macos-big-sur-11_0_1-universal-apps-release-notes)
- "If you use a custom workflow involving tools that modify a binary after linking (e.g. `strip` or `install_name_tool`) you might need to manually call `codesign(1)` as an additional build phase to properly ad-hoc sign your binary." — [same](https://developer.apple.com/documentation/macos-release-notes/macos-big-sur-11_0_1-universal-apps-release-notes)
- Apple's suggested re-sign command: `codesign -s - --preserve-metadata=identifier,entitlements,flags,runtime -f <path to mach-O>`; validity check: `codesign -v -vvvv --ignore-resources <path>`. (The page renders the double hyphens as em dashes.) — [same](https://developer.apple.com/documentation/macos-release-notes/macos-big-sur-11_0_1-universal-apps-release-notes)
- The linker signs by default on arm64: "The default for Apple Silicon binaries is to be ad-hoc codesigned"; `-no_adhoc_codesign` turns it off. ld64.lld mirrors this ("default for arm64 binaries" / "default for x86_64 binaries" not signed). — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html); [lld MachO Options.td](https://github.com/llvm/llvm-project/blob/main/lld/MachO/Options.td)
- "given that these signatures do not bear any valid identity, binaries signed this way cannot pass through Gatekeeper." — [Big Sur release notes](https://developer.apple.com/documentation/macos-release-notes/macos-big-sur-11_0_1-universal-apps-release-notes)

How modification interacts with the signature:

- Page hashes cover the code: "This per-page architecture allows the kernel to check each page as it's loaded into memory", although "macOS doesn't always check code as it's paged in." — [TN3126](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes)
- Apple's strip expects to invalidate signatures: it has `-no_code_signature_warning` to suppress the warning about "an invalid signature in the output" (paraphrase). — [strip(1)](https://keith.github.io/xcode-man-pages/strip.1.html)
- A linker-signed signature can be replaced without `--force` and is never preserved by `--preserve-metadata`. Other existing signatures need `-f`. — [codesign(1)](https://keith.github.io/xcode-man-pages/codesign.1.html)
- "Significant restrictions apply to the use of ad-hoc signed code." — [codesign(1)](https://keith.github.io/xcode-man-pages/codesign.1.html)

Identity, TCC, hardened runtime, notarization:

- "Unsigned code has no DR. Ad hoc signed code, called Sign to Run Locally by Xcode, has a DR but it's tied to that specific version of the code. In both cases macOS can't reliably track the identity of the code." Consequence for privacy prompts: "If you tweak the code and run it again, macOS repeats that prompt." — [TN3127](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements)
- Notarization requires a Developer ID signature ("You can only notarize apps that you sign with a Developer ID certificate"), a secure timestamp ("The signature does not include a secure timestamp" is a failure), the hardened runtime ("The executable does not have the hardened runtime enabled" is a failure), and an SDK of 10.9 or later ("The binary uses an SDK older than the 10.9 SDK"). Any modification after signing fails with "The signature of the binary is invalid." — [Resolving common notarization issues](https://developer.apple.com/documentation/security/resolving-common-notarization-issues)
- The hardened runtime is a signature flag: `-o runtime` "opts signed processes into a hardened runtime environment"; `library` forces library validation so the code links only against system libraries or ones with the same team identifier (paraphrase). — [codesign(1)](https://keith.github.io/xcode-man-pages/codesign.1.html)

`LC_UUID`:

- Linker warning: "binaries without UUIDs may cause the debugger and crash reporting tools to be unable to track and inspect the binary." — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- Apple DTS engineer (Kevin Elliott), accepted forum answer: "things can get weird when an executable doesn't include LC_UUID"; "the biggest issue (in my view) is that it breaks any kind of automatic symbolication, since that UUID is how our system matches crash logs to symbol files"; "Executable need to include build UUIDs." — [Apple Developer Forums thread 761001](https://developer.apple.com/forums/thread/761001)
- Concrete failure on macOS 15: a launch agent built with Go's internal linker (no `LC_UUID`) could not reach the local network even though Settings showed permission granted; the log showed `nehelper +[NEProcessInfo copyUUIDsForExecutable:]_block_invoke: failed to get UUIDs for …`. — [Apple Developer Forums thread 761001](https://developer.apple.com/forums/thread/761001)
- Go tracked this as "Go binaries built with the default linker for macOS do not have a `LC_UUID` load command", with symptoms "Network request fails to route" and `connect: no route to host`; the issue is closed under the Go 1.24 milestone with a change titled "cmd/link: generate Mach-O UUID when -B flag is specified". — [golang/go#68678](https://github.com/golang/go/issues/68678)

Symbols needed by dyld:

- strip's default for a dyld-using executable is `-u -r`: keep undefined symbols and the global symbols referenced dynamically; for dylibs "the maximum usual stripping is -x" (paraphrase). — [strip(1)](https://keith.github.io/xcode-man-pages/strip.1.html)
- `-N` goes further: for binaries that use the dynamic linker it removes all nlist symbols and the string table (paraphrase); the `STRIP_NLISTS` environment variable does the same. — [strip(1)](https://keith.github.io/xcode-man-pages/strip.1.html)
- strip "no longer removes relocation entries. It updates external relocation and indirect symbol table entries instead, and reports errors for needed symbols missing from the result" (paraphrase). — [strip(1)](https://keith.github.io/xcode-man-pages/strip.1.html)
- For executables that load plugins the man page suggests `-S -x` on the executable after linking with `-exported_symbols_list` (paraphrase), i.e. plugin hosts need their exported symbols. `-export_dynamic` exists because "a main executable may load a plug-in which requires certain symbols from the main executable". — [strip(1)](https://keith.github.io/xcode-man-pages/strip.1.html); [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)

Function starts and data-in-code:

- Both can be disabled at link time (`-no_function_starts` in ld and ld64.lld; `-no_data_in_code_info` in ld64.lld, undocumented group), so the toolchain considers binaries without them valid. — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html); [lld MachO Options.td](https://github.com/llvm/llvm-project/blob/main/lld/MachO/Options.td)

### Inferences
- Any byte change in a signed Mach-O invalidates the page hashes, and any change to `__LINKEDIT` size moves or truncates the signature blob, so a rewriter must drop the old signature and produce a new one. This follows from TN3126's page-hash design and Apple's re-sign instruction; no source states it in exactly these words.
- Required order of operations for a privacy tool: strip and rewrite, then, for arm64 macOS, ad-hoc sign (iOS-family devices need a real provisioning-backed identity instead, so ad-hoc output is not runnable on stock devices; unverified background knowledge), preserving identifier, entitlements and flags where the program depends on them. The identifier itself can leak (it defaults to the file name or bundle ID), so the tool should let the user override it.
- Three distinct outcomes should be offered: (a) keep the developer's signature and touch nothing covered by it (nothing useful can be stripped); (b) strip and ad-hoc sign (runs locally, Gatekeeper quarantine checks fail for downloaded files, TCC permissions reset on every rebuild, Team-ID-based features such as library validation against same-team libraries and keychain access groups stop working); (c) strip and leave signing to the user's own Developer ID plus notarization, which deliberately re-adds identity.
- An ad-hoc signature removes the certificate chain, Team ID and CMS timestamp from the file, which is a privacy gain compared with a Developer ID signature. What remains is the identifier string, the flags, the entitlements and hashes.
- x86_64-only macOS binaries can legally stay unsigned after stripping (the release note exempts Intel and Rosetta), but a universal binary's arm64 slice cannot.
- `LC_UUID`: classify as "safe with caveats", and prefer replacement over removal. Deleting it is supported by Apple's own tools (`ld -no_uuid`, `strip -no_uuid`) but demonstrably broke local network access on macOS 15 and breaks crash symbolication. Replacing it with a value unrelated to the original build (random, or a hash of the stripped output) removes linkability to the developer's dSYM archive while keeping system components that expect a UUID working. Whether a constant all-zero UUID would be accepted is untested.
- `__unwind_info` / `__eh_frame`: required whenever the program can unwind (C++ exceptions, Rust panics with `panic=unwind`, Objective-C exceptions, Swift error paths that cross C++ frames, `backtrace()`); they contain no names or paths, so there is no privacy reason to touch them. Classification: breaks things, and no benefit. This is background knowledge; no primary source was fetched.
- Objective-C and Swift metadata: required at runtime in general (see table in section 1). A stripping tool should leave them alone and report them as residual leakage.

### Gaps
- I did not fetch dyld or xnu source, so there is no primary citation for: what dyld does when `LC_BUILD_VERSION`/`LC_VERSION_MIN_*` is absent; whether dyld on current systems ever reads nlist symbols for binding; whether the kernel kills (SIGKILL, "Code Signature Invalid") an arm64 process with a stale signature at exec time versus at page-in. The Apple release note only says such executables are not "allowed to run".
- No primary source fetched on iOS (all code must be signed with a provisioning-profile-backed identity; ad-hoc works only on jailbroken devices or the simulator). Treat iOS statements as background knowledge.
- No primary source on whether notarization or Gatekeeper rejects binaries lacking `LC_UUID`.
- No primary source on restricted entitlements being ignored under ad-hoc signatures, or on exactly which "significant restrictions" codesign(1) refers to.
- The Go issue page did not confirm which Go release made UUID generation the default; only the milestone (1.24) is known.
- TN3125 (provisioning profiles) and Apple's hardened-runtime documentation were not fetched.

## 3. Which Mach-O-specific tools remove or neutralise this data, what does each do, and what are the limits?

### Takeaway
Apple's tools split the job across many single-purpose programs (strip for symbols and UUID, install_name_tool for paths, vtool for version commands, bitcode_strip, lipo, codesign), most of which only run on macOS unless built from the cctools-port, and none of which touch section contents such as `__cstring` or the export trie. Off macOS, LLVM ships work-alikes for strip, install_name_tool and bitcode_strip, and re-signing is available from rcodesign (Rust), ldid and zsign; rcodesign is the natural fit for a Rust tool because it is also a library crate.

### Cited Findings

Apple `strip` (cctools):

- Symbol-removing flags: `-S` removes debugging symbol table entries; `-x` removes all local symbols, keeping only globals; `-X` removes local symbols whose names start with "L"; `-T` is intended to remove Swift symbols (those beginning `_$S` or `_$s`) only under certain conditions and "may change"; `-N` removes all nlist symbols and the string table for dyld-using binaries; `-c` removes section contents of a dylib to create a stub library. (All paraphrased.) — [strip(1)](https://keith.github.io/xcode-man-pages/strip.1.html)
- Symbol-saving flags: `-u` saves undefined symbols; `-r` saves symbols referenced dynamically; `-s file` saves the listed globals; `-R file` removes the listed globals; `-i` ignores listed symbols that are absent; `-d file` saves debugging entries for listed source base names (stabs only, not DWARF). (Paraphrased.) — [strip(1)](https://keith.github.io/xcode-man-pages/strip.1.html)
- Load-command flags: `-no_uuid` "Removes any LC_UUID load commands"; `-no_split_info` removes `LC_SEGMENT_SPLIT_INFO` and its payload; `-no_atom_info` removes `LC_ATOM_INFO` and its payload. (Paraphrased.) So Apple strip does have a `-no_uuid` flag. — [strip(1)](https://keith.github.io/xcode-man-pages/strip.1.html)
- `-D` applies to static libraries: it sets the archive SYMDEF member's user ID, group ID, date and mode to defaults (deterministic archives). It is not a Mach-O image option. (Paraphrased.) — [strip(1)](https://keith.github.io/xcode-man-pages/strip.1.html)
- `-no_code_signature_warning` only suppresses the warning that the output's signature will be invalid; strip does not re-sign. `-arch` selects slices of a universal file (default all); `-o` writes to a separate output. (Paraphrased.) — [strip(1)](https://keith.github.io/xcode-man-pages/strip.1.html)
- Defaults: no options on a dyld-using executable behaves like `-u -r`; on a static/preload executable the entire symbol table is removed. (Paraphrased.) — [strip(1)](https://keith.github.io/xcode-man-pages/strip.1.html)

`llvm-strip` (Mach-O specifics only):

- The documentation lists one Mach-O-specific option, `-T` "Remove Swift symbols", and notes that for COFF and Mach-O `--strip-all` removes all symbols, debug sections and relocations, unlike ELF. It says nothing about code signatures. — [llvm-strip docs](https://llvm.org/docs/CommandGuide/llvm-strip.html)

Bitcode:

- `llvm-bitcode-strip` defines only `-r` ("Remove the __LLVM bitcode segment entirely"), `-o <file>`, `--help` and `--version`. — [BitcodeStripOpts.td](https://github.com/llvm/llvm-project/blob/main/llvm/tools/llvm-objcopy/BitcodeStripOpts.td)

`install_name_tool` and `llvm-install-name-tool`:

- Apple: `-change old new` changes a dependent library install name (non-matching entries silently skipped); `-id name` changes a dylib's identification name; `-rpath old new`, `-add_rpath new`, `-delete_rpath old` edit rpaths, with errors for missing or duplicate entries. Longer names need a binary linked with `-headerpad_max_install_names`. The man page says nothing about code signatures. (Paraphrased.) — [install_name_tool(1)](https://keith.github.io/xcode-man-pages/install_name_tool.1.html)
- LLVM's version defines `--add_rpath`, `--prepend_rpath`, `--delete_rpath`, `--delete_all_rpaths` ("Delete all rpath directives"), `--rpath`, `--id`, `--change`, `--output`. — [InstallNameToolOpts.td](https://github.com/llvm/llvm-project/blob/main/llvm/tools/llvm-objcopy/InstallNameToolOpts.td)

`vtool`:

- Shows and edits version load commands: `-show`, `-show-build`, `-show-source`, `-show-space`; `-set-build-version platform minos sdk [-tool …]`; `-set-build-tool`; `-set-source-version`; `-set-version-min` (docs advise preferring `-set-build-version`); `-remove-build-version platform`; `-remove-build-tool` ("Removes tool from the platform build version"); `-remove-source-version` ("Removes the source version from the Mach-O file"); `-replace`; `-arch`; `-output` (required for all set/remove commands, input never modified in place). — [vtool(1)](https://keith.github.io/xcode-man-pages/vtool.1.html)
- Limits: "There is only a limited amount of space available for vtool to save changes"; "Currently vtool does not work with object files or archives"; it "will write load commands in a different order than ld(1)". The man page does not mention code signatures. — [vtool(1)](https://keith.github.io/xcode-man-pages/vtool.1.html)

`codesign`:

- `--remove-signature` "Removes the current code signature from the path(s) given." `-s -` performs ad-hoc signing, which "does not use an identity at all". `-f` replaces an existing signature. `--preserve-metadata=` accepts identifier, entitlements, requirements, flags, runtime, launch-constraints, library-constraints and requires `-f`. `--timestamp=none` disables timestamping. `-i` sets the identifier. — [codesign(1)](https://keith.github.io/xcode-man-pages/codesign.1.html)

Apple `ld` link-time options (prevention rather than removal):

- `-no_uuid`: "Do not generate an LC_UUID load command in the output file." — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- `-reproducible`: "By default output content will be deterministic, but small changes in input files such as a compilation time might affect certain data structures in the linked binary." — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- `-oso_prefix prefix`: removes the prefix from OSO paths; `.` expands to the current working directory. — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- `-S`: "Do not put debug information (STABS or DWARF) in the output file." `-x`: "Do not put non-global symbols in the output file's symbol table." `-dead_strip`: "Remove functions and data that are unreachable by the entry point or exported symbols." `-no_function_starts` disables the function-starts table. — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- `-s` is obsolete: "Completely strip the output, including removing the symbol table. This file format variant is no longer supported." — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- `-exported_symbols_list` / `-unexported_symbols_list` control which globals stay global. — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)
- Not found in the ld(1) man page text I read: `-no_data_in_code_info`, `-source_version`, `-fixup_chains`, `-no_fixup_chains`, `-no_encryption`. — [ld(1)](https://keith.github.io/xcode-man-pages/ld.1.html)

`ld64.lld` equivalents (cross-platform linker):

- Implemented and documented: `-no_uuid` ("Do not generate the LC_UUID load command"), `-reproducible` ("Make the output reproducible by removing timestamps and other non-deterministic data. This is the default behavior."), `-oso_prefix`, `-no_function_starts`, `-dead_strip`, `-x`, `-S`, `-adhoc_codesign` / `-no_adhoc_codesign`, `-add_ast_path`, `-headerpad`, `-headerpad_max_install_names`, `-non_global_symbols_strip_list`, `-non_global_symbols_no_strip_list`, `-exported_symbols_list`, `-unexported_symbols_list`. — [lld MachO Options.td](https://github.com/llvm/llvm-project/blob/main/lld/MachO/Options.td)
- Present in the "undocumented" group: `-no_data_in_code_info` ("Do not emit data-in-code information"), `-fixup_chains`, `-no_fixup_chains`, `-no_encryption`, `-function_starts`. Hidden/placeholder entries: `-random_uuid` and `-source_version` ("This option is undocumented in ld64"); `-s` and `-bitcode_bundle` are in the obsolete group. — [lld MachO Options.td](https://github.com/llvm/llvm-project/blob/main/lld/MachO/Options.td)
- lld zeroes STAB/archive modification times by default where ld64 needs `ZERO_AR_DATE`: "LLD flips this default to prefer hermetic builds"; `ZERO_AR_DATE=0` turns it off. — [LLD: ld64 vs LLD-MachO](https://lld.llvm.org/MachO/ld64-vs-lld.html)
- ld64.lld writes an ad-hoc signature itself; this is the "default for arm64 binaries". — [lld MachO Options.td](https://github.com/llvm/llvm-project/blob/main/lld/MachO/Options.td)

Cross-platform ports and signers:

- cctools-port is a port of Apple's cctools and ld64 to Linux, *BSD and macOS, at cctools 973.0.1 and ld64 609. Hosts listed: Linux, Android (Termux), FreeBSD, Mac OS X, iOS, OpenBSD, NetBSD; Windows is not listed. Targets include armv7, arm64, arm64e, i386, x86_64 across macOS, iOS, tvOS, watchOS and others, with the caveat "Not all of the targets have been tested." Requires Clang 3.4+ and Apple's TAPI library for newer SDKs. — [cctools-port README](https://github.com/tpoechtrager/cctools-port/blob/master/README.md)
- apple-codesign / rcodesign (version 0.29.0 in the stable docs): "The `apple-codesign` Rust crate and its corresponding `rcodesign` CLI tool implement code signing for Apple platforms." "you can sign, notarize, and release Apple software from non-Apple operating systems (like Linux, Windows, and BSDs) without needing access to proprietary Apple software!" Supports signing Mach-O binaries, bundles, DMGs and `.pkg`/XAR, plus notarizing and stapling. — [apple-codesign docs](https://gregoryszorc.com/docs/apple-codesign/stable/)
- rcodesign ad-hoc signing: running `rcodesign sign <path>` with no certificate will "attempt to create an ad-hoc signature (read: no code signing certificate), rewriting the file/directory in place." Signing is recursive for bundles by default, and settings can be scoped to "individual Macho-O within a universal Macho-O binary". The page's executable example passes `--code-signature-flags runtime` without defining it. — [rcodesign signing docs](https://gregoryszorc.com/docs/apple-codesign/stable/apple_codesign_rcodesign_signing.html)
- rcodesign known limits: "bundle signing is susceptible to a lot of subtle bugs and variation from how Apple's tooling does it"; "There is likely a long tail of minor differences in implementation"; auto-derived code requirements "may not be exactly what Apple's tools derive automatically"; "The exact logic for determining what flags to set when is complex"; signature padding size differs from Apple's; launch/library constraints are not fully understood and "can result in invalid signatures in some cases"; it cannot sign files inside DMGs or nested content of `.pkg` installers. — [rcodesign known issues](https://gregoryszorc.com/docs/apple-codesign/stable/apple_codesign_quirks.html)
- ldid (Procursus fork man page, dated January 2022): a "Link Identity Editor" that "adds SHA1 and SHA256 hashes to a Mach-O file" so it runs on systems that enforce hash validation but not signature verification. `-S[file.xml]` pseudo-signs (optionally embedding entitlements); `-r` removes the signature; `-s` re-signs keeping existing entitlements; `-M` merges entitlements; `-I name` sets the identifier (default: the binary's basename); `-C[flags]` sets signature flags (adhoc, enforcement, hard, kill, runtime, linker-signed); `-H[sha1|sha256]` restricts hash types; `-K file` signs with a p12 or PKCS#11 identity; `-e` prints entitlements; `-h` prints signature details; `-arch` selects a slice. (Paraphrased.) — [ldid man page](https://github.com/ProcursusTeam/ldid/blob/master/docs/ldid.1)
- zsign: a "fast, open-source, cross-platform codesign alternative for iOS 12+" that re-signs IPAs, Mach-O binaries and `.app` bundles "without Xcode, without macOS"; platforms listed are macOS, Linux, Windows, Android and FreeBSD; `-a` performs an ad-hoc signature only; depends on OpenSSL. Its README does not describe a signature-removal mode. (Partly paraphrased.) — [zsign README](https://github.com/zhlynn/zsign/blob/master/README.md)

### Inferences
- Coverage map of the Apple toolset against the inventory: symbols and STABs (strip); `LC_UUID`, split info, atom info (strip); rpaths and install names (install_name_tool); build/source version commands and tool entries (vtool); bitcode (bitcode_strip); slices (lipo); signature (codesign). Not covered by any Apple or LLVM tool found in this research: `__cstring` paths, `__info_plist` keys, export-trie pruning beyond what strip does for symbol lists, `struct dylib` timestamps, `LC_FUNCTION_STARTS` / `LC_DATA_IN_CODE` removal after link, zeroing of header slack, and Objective-C/Swift name metadata. That uncovered set is the gap a new tool can fill.
- No single existing tool performs "strip everything safe, then re-sign" in one step; Apple's workflow is strip, then install_name_tool/vtool, then codesign. A Rust implementation can do all edits in one pass and then call the `apple-codesign` crate in-process for the ad-hoc signature, which works on Windows and Linux hosts according to its documentation.
- For Windows hosts specifically: cctools-port does not list Windows, so the realistic cross-platform building blocks are LLVM tools (llvm-strip, llvm-install-name-tool, llvm-bitcode-strip, ld64.lld), rcodesign, and zsign (which lists Windows). ldid's man page does not state supported hosts.
- ldid and zsign are aimed at iOS re-signing workflows (jailbreak and sideloading); their ad-hoc output is accepted where only hashes are checked, as the ldid man page says. Whether arm64 macOS accepts ldid-produced or zsign-produced ad-hoc signatures in all cases was not verified.
- vtool is the only stock tool that removes the clang/swift/ld tool-version entries, and since it writes load commands in a different order than ld, its output is itself a fingerprint ("this binary was post-processed with vtool").
- rcodesign's `--code-signature-flags runtime` presumably sets the hardened-runtime flag, by analogy with `codesign -o runtime`; the fetched page does not define it.
- `strip -T` and `llvm-strip -T` remove Swift symbols from the symbol table only; they do not touch `__swift5_*` metadata sections.

### Gaps
- Unverified leads on reproducibility, taken from search-result summaries rather than fetched pages (re-verify before quoting): Xcode 14.3 passes `-reproducible` to ld64 by default and the flag appeared (undocumented) in Xcode 14.0 ([lld commit mail](https://lists.llvm.org/pipermail/llvm-commits/Week-of-Mon-20230403/1144377.html)); ld64 zeroes `N_OSO` timestamps under `ZERO_AR_DATE`, and lldb was changed to skip the object-timestamp check when the value is zero ([LLVM review D65826](https://reviews.llvm.org/D65826?id=213960)); MacPorts documents `ZERO_AR_DATE` for debug-map mtimes ([MacPorts ReproducibleBuilds wiki](https://trac.macports.org/wiki/ReproducibleBuilds)); a reproducible-builds list thread notes `ZERO_AR_DATE` zeroes timestamps rather than honouring `SOURCE_DATE_EPOCH` ([rb-general, July 2024](https://lists.reproducible-builds.org/pipermail/rb-general/2024-July/003447.html)).
- `lipo`, `dsymutil`, Apple `bitcode_strip` (its `-m` marker-only mode and `-l` leave-marker behaviour), `osxcross`, and `codesign_allocate` were not fetched; nothing about them is cited. Background knowledge: `lipo -thin`/`-remove`/`-extract` drop slices; `dsymutil` reads the debug map (`N_OSO`) to build a dSYM and so must run before stripping; osxcross packages cctools-port plus an SDK for Linux/BSD hosts.
- The llvm-bitcode-strip command-guide page on llvm.org returned 404; the option list comes from the options table in the source tree.
- The cctools-port README does not list which tools it builds (strip, lipo, install_name_tool, vtool, otool, bitcode_strip), and its versions (cctools 973.0.1, ld64 609) predate Apple's newer linker, so newer strip flags such as `-no_atom_info` may be missing. Not verified.
- The rcodesign pages fetched do not say how an existing signature is handled on re-signing (which fields are carried over), whether there is a signature-removal command, or document `--binary-identifier`, `--entitlements-xml-file`, and timestamp options. The CLI help or `apple_codesign_rcodesign.html` should be checked.
- No documentation found (in the pages fetched) on whether llvm-strip / llvm-objcopy / llvm-install-name-tool drop, keep or invalidate `LC_CODE_SIGNATURE`; the other researcher's llvm-objcopy notes should cover this.
- reproducible-builds.org has no fetched page specific to Mach-O; only the mailing-list thread and third-party pages surfaced, via search summaries.
- The strip man page mirror shows no version, so I cannot say in which Xcode release `-no_uuid`, `-N`, `-T` and `-no_atom_info` appeared.

## 4. What does a fully stripped Mach-O still reveal?

### Takeaway
Even after removing symbols, debug map, UUID, version tool entries, rpaths, bitcode and the developer signature, a Mach-O still discloses its target platform, minimum OS and SDK version, its imported libraries and symbols, its exported symbols (for dylibs), Objective-C and Swift type and method names, every string literal including embedded source paths, and its signing identifier and entitlements. These are either required by dyld and the language runtimes or are program data that cannot be removed without changing the program.

### Cited Findings
- Platform, minimum OS and SDK version stay in `LC_BUILD_VERSION`; notarization depends on the SDK value ("notarization only works for binaries linked against macOS 10.9 or later"). — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h); [Resolving common notarization issues](https://developer.apple.com/documentation/security/resolving-common-notarization-issues)
- Imported library paths and versions stay in `LC_LOAD_DYLIB` commands, which dyld uses to locate libraries. — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- Bind information and the export trie stay: dyld binds "pointers to be initialized to symbols in other images", and "The symbols exported by a dylib are encoded in a trie"; both chained fixups and the exports trie carry the `LC_REQ_DYLD` bit. — [xnu loader.h](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- Apple's strip keeps undefined and dynamically referenced symbols by default and treats `-x` as the usual maximum for dylibs (paraphrase). — [strip(1)](https://keith.github.io/xcode-man-pages/strip.1.html)
- On arm64 a signature must remain, and even an ad-hoc one contains an identifier that defaults to "the Info.plist (if present), or the filename of the executable being signed", plus flags and any entitlements. — [Big Sur release notes](https://developer.apple.com/documentation/macos-release-notes/macos-big-sur-11_0_1-universal-apps-release-notes); [codesign(1)](https://keith.github.io/xcode-man-pages/codesign.1.html)
- The cdhash "uniquely identifies the code being signed", so the re-signed output has a new stable identifier of its own. — [TN3126](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes)
- Post-processing leaves traces: vtool "will write load commands in a different order than ld(1)". — [vtool(1)](https://keith.github.io/xcode-man-pages/vtool.1.html)

### Inferences
Residual information after maximal safe stripping, grouped by why it cannot go:

- Needed by the loader: CPU type/subtype and file type in the Mach header; segment and section names and sizes; platform, minimum OS and SDK version; dependent library install names (which reveal third-party frameworks and, if not rewritten, their install layout); imported symbol names in bind/chained-fixup data; exported symbol names for dylibs and plugin hosts; needed rpaths.
- Needed by language runtimes: Objective-C class, category, protocol, selector and ivar names with type encodings; Swift type metadata, protocol conformances and (unless disabled at compile time) reflection field names. Module names inside mangled names reveal project and dependency names.
- Program data: all string literals in `__cstring`, `__const`, `__ustring` and Swift/Rust string storage, including `__FILE__` paths, assertion text, log format strings, Rust panic locations with `~/.cargo/registry` paths and crate versions, embedded URLs. A tool can overwrite recognised path prefixes in place with same-length filler, at the cost of changed diagnostic output; anything more requires rebuilding with path remapping.
- Toolchain fingerprints with no dedicated field: code generation patterns, the set and order of load commands and sections, stub and helper layouts, compiler runtime functions that are statically linked, Rust/Swift/Go runtime strings containing compiler versions (for example rustc version strings; background knowledge), the SDK version, and the minimum-OS choice. Removing the `LC_BUILD_VERSION` tool entries hides exact version numbers but not the compiler family.
- Signature residue: identifier, flags, entitlements (which may embed a Team ID prefix in application-identifier or keychain-access-group values; background knowledge) and the page hashes. The file-system level also leaks outside the Mach-O: extended attributes such as quarantine data, bundle `Info.plist`, `CodeResources`, embedded provisioning profiles; these are outside this file-format survey.
- Linkability: the stripped file's code bytes are unchanged, so it can still be matched to the original build by hashing `__TEXT`, even with a new UUID and cdhash. Stripping removes identifying metadata, not the identity of the code.

### Gaps
- No source was found that enumerates residual information in stripped Mach-O files; this section is synthesis from the format documentation plus background knowledge, and should be validated by dumping a stripped sample binary (C, Objective-C, Swift and Rust variants) with `otool -l`, `strings` and `codesign -dvvv`.
- Whether Rust and Swift standard libraries embed compiler version strings in Mach-O output in a recoverable way was not checked against a primary source.
- Entitlement values containing Team ID prefixes were not confirmed in a fetched source (TN3125 not fetched).
