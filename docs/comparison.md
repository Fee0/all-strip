# all-strip compared with the tools from the survey

This compares what `astrip` does with the tools in [the survey](reports/Binary%20metadata%20stripping%20tools%20survey.md) and the [prior-art notes](prior-art/). Claims about other tools come from those documents: their manuals and source code, as read in December 2026. Claims about all-strip come from its pass list (`astrip --list-passes`) and its tests.

Legend: **Y** supported. **–** no option for it in that tool's documentation or source as surveyed. **?** not determined. *default* means all-strip does it without any flag.

## General strippers

| Capability | astrip | GNU strip/objcopy | llvm-strip/objcopy | eu-strip | sstrip | Apple strip | LIEF (library) |
|---|---|---|---|---|---|---|---|
| ELF `.symtab`/`.strtab` | Y, default | Y | Y | Y | Y (when at the end) | – | Y |
| ELF DWARF and stabs | Y, default | Y | Y | Y | Y (when at the end) | – | Y, manually |
| ELF `.comment` | Y, default | only `-R .comment` | Y, outside segments | only `--remove-comment` | Y (when at the end) | – | Y, manually |
| ELF `.gnu_debuglink` | Y, default | kept on purpose | kept on purpose | removable; `-f` adds one | Y (when at the end) | – | Y, manually |
| ELF `.GCC.command.line`, annobin notes | Y, default | only `-R` | only `-R` | – | Y (when at the end) | – | Y, manually |
| ELF build ID in a loaded `PT_NOTE` | Y, default (overwritten in place) | only `-R`, which leaves the bytes in the segment | – (`--remove-note` skips notes in segments) | – (never removes notes) | – | – | Y (`remove(Note)`) |
| ELF `.note.package` (distro, package, version) | Y, default | – | – | – | – | – | Y (`remove(Note)`) |
| ELF `.note.ABI-tag` kernel version | Y, default | – | – | – | – | – | Y (`remove(Note)`) |
| ELF section header table | Y, default (declines where a runtime reads it) | Y (2.41+) | Y | Y | Y | – | ? |
| ELF stale `.dynstr` strings | Y, default | – | – | – | – | – | – |
| ELF RPATH/RUNPATH | Y, opt-in (drops absolute parts, zeroes the string) | – | – | – | – | – | Y (removes the entry) |
| ELF data after the last segment | Y, opt-in | – | – | – | Y, always | – | ? |
| PE COFF symbols, MinGW `.debug_*` | Y, default | ? | Y (discardable `.debug*`) | – | – | – | Y, manually |
| PE debug directory (PDB path, GUID, POGO, REPRO) | Y, default | ? | – (entries patched, kept) | – | – | – | Y (`clear_debug`) |
| PE Rich header | Y, default | ? | – (DOS stub copied back) | – | – | – | indirect only |
| PE header timestamp | Y, default (hash of the output) | sets a new time unless `-p` or `SOURCE_DATE_EPOCH` | ? | – | – | – | ? |
| PE directory timestamps (export, resource, debug, load config, delay import) | Y, default | ? | ? | – | – | – | ? |
| PE linker and image versions | Y, default | ? | ? | – | – | – | ? |
| PE checksum | Y, default (recomputed) | ? | cleared to 0 | – | – | – | `compute_checksum()` |
| PE Authenticode signature | Y, opt-in | ? | ? | – | – | – | ? |
| PE overlay | Y, opt-in | ? | ? | – | – | – | Y |
| PE version resource | Y, opt-in | ? | ? | – | – | – | ? |
| Mach-O local symbols and STABs | Y, default | ? | Y | – | – | Y | Y |
| Mach-O `__DWARF` | Y, default (zeroed) | ? | Y | – | – | ? | Y, manually |
| Mach-O `LC_UUID` | Y, default (replaced; removing it breaks some images) | ? | ? | – | – | removed (`-no_uuid`) | Y (removed) |
| Mach-O tool and source versions, dylib timestamps | Y, default | ? | ? | – | – | – | Y, manually |
| Mach-O function starts, data in code | Y, default | ? | ? | – | – | – | Y, manually |
| Mach-O rpaths, install names, dylib paths | Y, opt-in | ? | rpath handling exists | – | – | – | Y, manually |
| Mach-O code signature after editing | Y: ad-hoc signatures refreshed, others warned about | ? | rewritten | – | – | left invalid | Y (removed) |
| Fat (universal) Mach-O | Y, each slice | ? | ? | – | – | Y | Y |
| Archive member UID/GID/mtime | – | Y (`-D`) | Y (`-D`) | – | – | ? | ? |

## Single-purpose tools

| Tool | What it does | all-strip |
|---|---|---|
| sstrip | truncates everything after the last segment | `elf.section-headers` and the section passes remove the same data; `elf.trailing-data` (opt-in) drops appended data, which sstrip removes silently even when a program needs it |
| patchelf, chrpath, arwen, elb, oxipatch | edit or delete RPATH, RUNPATH, interpreter, NEEDED, soname | `elf.rpath` drops absolute RPATH parts and zeroes the old string, so nothing stays in `.dynstr`. It does not set new paths or edit the interpreter, NEEDED or soname |
| debugedit | rewrites DWARF path prefixes, recomputes the build ID | removes DWARF instead of rewriting it; `elf.build-id` replaces the ID |
| elfedit | edits header fields and the x86 IBT/SHSTK bits | `elf.gnu-property` (opt-in) neutralises the property note |
| dwz | deduplicates DWARF (and adds `.gnu_debugaltlink`) | removes DWARF and `.gnu_debugaltlink` |
| strip-nondeterminism | timestamps in archives, zip, jar, gzip, png | – (no archive formats) |
| ducible, msvcpp-normalize-pe | normalise PE timestamps, the CodeView GUID and REPRO hash; keep the PDB path | timestamps, GUID, REPRO hash **and** the PDB path go. PDB files themselves are not touched |
| richie_rich, RichKiller | Rich header | `pe.rich-header`, with the checksum recomputed |
| debug_remover, pdbstripper | PE debug data, PDB path | `pe.debug-directory`, `pe.coff-symbols` |
| signtool, osslsigncode, UnSign, stripcert | remove (or add) an Authenticode signature | `pe.authenticode` (opt-in) removes it; all-strip never signs |
| rcedit | sets version strings, icons, manifest | `pe.version-info` (opt-in) removes the version resource; nothing is set |
| anonlink | patches `link.exe` so builds have no Rich header | works on finished binaries instead |
| Astral-PE | timestamp, Rich header, debug directory, checksum, versions, section names; also mangles imports, patches the entry point, adds fake exports | same metadata, minus section names, and none of the obfuscation: all-strip refuses any edit to machine code |
| install_name_tool, llvm-install-name-tool | rewrite rpaths and install names | `macho.rpath`, `macho.install-name`, `macho.dylib-paths` (opt-in) rewrite only absolute or home-directory paths, to `@rpath`/`@loader_path` |
| vtool | edits build, tool and source versions | `macho.tool-versions`, `macho.source-version` remove the identifying parts and keep the platform and minimum OS that dyld reads |
| llvm-bitcode-strip | `__LLVM` bitcode | `macho.bitcode` |
| codesign, rcodesign, ldid, zsign | sign, re-sign or remove Mach-O signatures | refreshes ad-hoc signatures in place after its edits; `macho.code-signature` (opt-in) removes one; never signs with an identity |
| object-rewrite | delete or rename sections and symbols | no generic editing; a fixed set of passes |
| garble, `-trimpath`, Cargo `trim-paths` | remove names and paths at build time | post-link: `scrub.paths` (including the Cargo registry, git checkout, OUT_DIR and rustup directories in Rust panic locations), `scrub.rustc-commit`, `go.buildinfo` (all opt-in), and by default `go.buildid` and `rust.audit-data` (cargo-auditable's dependency list); names the runtime reads (Go `pclntab`, type names) stay |
| nuke-refs, refix | same-length overwrite of a known string | `scrub.paths` finds home-directory paths itself (`auto`) or takes `--scrub-path` strings, in read-only data and in strings of writable data no relocation touches |
| mat2, ExifTool | metadata in documents and media | – (they treat executables as unsupported or read-only) |

## What only all-strip does

The survey listed seven capabilities no tool had. All seven are in all-strip:

1. **One stripper for ELF, PE, Mach-O and WebAssembly** whose rule is that the program runs the same. Every output is parsed again and checked before it's written, including a check that no byte of machine code changed. CI runs stripped programs next to the originals on Linux, Windows and macOS.
2. **Metadata inside loaded ELF segments:** the build ID, package note and ABI note are overwritten in place, and unreferenced `.dynstr` bytes are zeroed.
3. **A complete PE pass:** the Rich header, debug directory, every directory timestamp, versions, DOS stub, COFF symbols, the DLL image base, and optionally signature, overlay and version resource, with the checksum recomputed.
4. **Mach-O metadata Apple's tools miss:** dylib timestamps, function starts, data in code and header padding, with ad-hoc signatures refreshed in the same step.
5. **Finding path strings:** `scrub.paths` detects home-directory paths and CI runners' directories (GitHub Actions' homes and checkouts, which name the repository), and in Rust binaries the build directories Cargo and rustup put in front of source paths, without being told the string: in read-only data, and in the strings of writable data that no relocation touches (MSVC may put C string literals, `__FILE__` among them, in `.data`).
6. **Knowing the toolchain:** it detects Rust, Go, MSVC, MinGW, .NET, Swift, Objective-C, PyInstaller, NSIS, Inno Setup and AppImage. Passes decline where that toolchain reads the data at run time; for example, an NSIS installer checks a CRC over its own file, an AppImage's runtime finds its file system image at the end of the section headers, and a Rust proc-macro is loaded by rustc.
7. **Reporting what stays:** every run lists the remaining metadata and why it stays.

Beyond the survey's list:

- **Neutral values instead of empty ones** where empty breaks something or stands out: linker version 14.0, a hash-derived timestamp, a replacement UUID.
- **Tiers and decline rules:** a pass declines on a binary it would break unless it is forced.
- **Same output every time:** a second run changes nothing.
- **A dry run, JSON reports and a TOML config file.**
- **A library crate** (`all-strip-core`) as well as the CLI.

## What other tools do and all-strip does not

| Feature | Who has it | Why all-strip doesn't |
|---|---|---|
| Object files (`.o`) and static archives (`.a`, `.lib`), including archive member timestamps | GNU, LLVM, strip-nondeterminism | all-strip only handles executables and shared libraries (and Mach-O bundles). Not built yet |
| Writing the debug info to a separate file (`--only-keep-debug`, `eu-strip -f`, dSYM) | GNU, LLVM, eu-strip | Out of scope; doing it would also add a link back to the debug file |
| Rewriting DWARF paths instead of removing DWARF | debugedit | all-strip removes debug info outright |
| Signing with a certificate | codesign, rcodesign, osslsigncode, signtool | By design all-strip never signs |
| Setting new paths, interpreter, NEEDED or soname | patchelf, chrpath, install_name_tool, arwen | Editing what the loader resolves is not metadata removal |
| Removing `LC_UUID` | Apple strip, LIEF | Deliberate: dyld refuses some images without one, and macOS 15 keys permissions on it |
| Renaming PE section names | Astral-PE | The survey found no source on what reads them, so they stay |
| Editing `__info_plist` keys, PE icons and manifests | rcedit (PE) | Not built; the manifest is load-bearing on Windows |
| .NET MVID, `CallerFilePath` strings | – | No tool does it; the CLI metadata is not edited |
| Normalising PDB files | ducible | all-strip removes the link to the PDB instead |
| Choosing individual symbols or sections (`--keep-symbol`, `-R name`) | GNU, LLVM, object-rewrite, LIEF | all-strip works by passes, not per-item selection |
| Obfuscation (import mangling, renamed identifiers) | Astral-PE, garble | Out of scope: it changes the program |
