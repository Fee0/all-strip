# all-strip

all-strip removes metadata from ELF, PE and Mach-O binaries without changing how they run. The command is `astrip`.

Ordinary `strip` removes symbols and debug sections. A lot of metadata survives it:

- build IDs and UUIDs
- the PE Rich header, which records the exact linker toolchain
- the PDB path, usually under the developer's home directory
- link timestamps
- toolchain versions
- RPATHs, Mach-O install names and absolute source paths
- Go module and build information
- MinGW's GCC ident strings

all-strip removes or neutralises each of these as a separate *pass* that can be switched on or off. Afterwards it reports what changed and what metadata is still in the file, and why.

It is written in Rust and does not call any other tool.

## Quick start

```sh
cargo install --path crates/all-strip-cli

astrip -n app                  # dry run: what the default preset would remove
astrip app                     # strip in place with the default preset
astrip --preset max -o out app # everything that is safe for this binary, to a new file
astrip --list-passes           # all passes with tier, default and modes
```

More examples:

```sh
astrip -e scrub.paths app                    # also overwrite /home/<user>/... paths
astrip --scrub-path /home/alice/src=/src app # overwrite a specific prefix (same length)
astrip --only 'pe.*' -d pe.checksum app.exe  # only PE passes, except the checksum
astrip -m elf.build-id=zero app              # zero the build ID instead of hashing it
astrip --force elf.section-headers lib.so    # remove them where all-strip is unsure
astrip --report json -n app                  # machine-readable report (docs/report.md)
```

Files are rewritten atomically. With `-o` the input is left untouched. Before a file is written, the output is checked:
- the part of the file that keeps its position may differ from the input only where a pass recorded an edit;
- no edit may touch machine code, apart from data a pass declares there (relocated pointers, Go's build ID);
- the output must parse.

A file that fails a check is not written. The exit code is 0 on success, 1 if any file failed and 2 for usage errors.

`--deny-warnings` turns warnings into failures, for CI:
- A warning about the configuration stops all-strip with exit code 2 before any file is read.
- A file whose stripping gives a warning, such as a signature the edit invalidates, is not written and counts as failed.
- A warning that comes only after writing makes the exit code 1, though the files are written. Examples are a scrub path that no file contained, and a warning from the write itself. Add `-n` to check without writing anything.

## Configuration file

The pass settings can also be kept in a TOML file and given with `--config`. Each key corresponds to a flag:

```toml
# astrip.toml
version = 1                      # optional: the file format version
preset  = "max"                  # --preset; or only = ["pe.*", "elf.symtab"] for --only
disable = ["pe.checksum", "macho.code-signature"]   # --disable
enable  = ["elf.rpath"]          # --enable
force   = []                     # --force

[modes]                          # --mode
"elf.build-id" = "zero"          # or: [modes.elf] with build-id = "zero"

[[scrub-path]]                   # --scrub-path FROM[=TO]; enables scrub.paths
from = '/home/alice/src'         # single quotes keep backslashes in Windows paths literal
to   = '/src'                    # optional
```

```sh
astrip --config astrip.toml app
astrip --config astrip.toml -e pe.authenticode app.exe   # flags apply on top of the file
astrip --preset max -d 'macho.*' --print-config > astrip.toml
```

- **Only a file named with `--config` is read.** all-strip does not look for one in the working directory or the environment.
- **Order.** Flags apply in the order given: `-d '*' -e elf.symtab` runs only `elf.symtab`. A file's lists are applied from the least to the most specific, so their order in the file does not matter: patterns (enabled, then disabled), then exact ids (enabled, then disabled), then forced passes. `disable = ["*"]` with `enable = ["elf.symtab"]` runs only `elf.symtab`, and `enable = ["pe.*"]` with `disable = ["pe.checksum"]` runs every PE pass but the checksum. Naming one id in two lists that contradict each other is an error.
- **Flags apply on top of the file.** The file is applied first, then the flags, so a flag wins where the two disagree. `--preset` or `--only` replaces the file's whole pass selection: `preset`, `only`, `enable`, `disable`, `force`, and the enabling of `scrub.paths` by its scrub paths. The file's modes and scrub paths stay, for passes that the flags turn on.
- **Mistakes are errors.** An unknown key, pass or mode, a contradiction, both `preset` and `only`, an empty `only`, or an unknown `version` stops all-strip with exit code 2 and the file's name. So does a configuration that enables no pass.
- **Settings that do nothing get a warning.** A mode for a pass that is off, scrub paths while `scrub.paths` is off, and a scrub path that none of the files contains. With `--deny-warnings` they fail the run.
- **`--print-config`** writes the settings of the file and the flags together as a file and exits; it takes no input files. It is a snapshot: `only` lists every pass that runs and `force` the forced ones, so passes that a later all-strip adds to a preset do not run under it. A file written by hand with `preset` runs them.
- **The report records the configuration.** The text report starts with the file and its SHA-256, and the number of flags added on top. The JSON report has the file, its hash, the flag count, the resulting settings and the warnings under `config` (see [docs/report.md](docs/report.md)).
- **Output, report and dry-run options stay flags.** The file holds only which passes run and how.
- **Text encoding.** Files are read as UTF-8, or as UTF-16 with a byte order mark, which is what `>` writes in Windows PowerShell 5.1.

## Tiers and presets

Every pass has a tier that says who could notice the removal:

| Tier | Meaning | `minimal` | `default` | `max` |
|---|---|---|---|---|
| safe | Nothing reads the data | yes | yes | yes |
| tooling | Only debuggers, crash reporters, profilers or linkers notice | | yes | yes |
| diagnostic | Text the program prints may change (panic locations, `debug.ReadBuildInfo`) | | | yes |
| risky | May change behaviour or weaken hardening for some programs | | | yes |

Passes also decline on their own when they would break the binary at hand. For example, section headers are kept on Android, and code signatures are kept on arm64 and on Apple's device platforms (see [Target environments](#target-environments)). A declined pass is listed under `skipped` in the report. `--force ID` overrides that for one pass, and the report then lists each check the pass went past under `forced`. Enabling a pass with `-e` or `--only` never overrides its checks.

## Passes

<!-- passes:start (generated by crates/all-strip-cli/tests/readme.rs) -->
#### ELF

| Pass | Tier | Default | What it removes | What the data reveals |
|---|---|---|---|---|
| `elf.symtab` | safe | on | Remove .symtab, .strtab and .symtab_shndx (backtraces a program prints itself, such as Rust's with RUST_BACKTRACE set, then name no functions). | Function, variable and source file names |
| `elf.debug` | safe | on | Remove DWARF (.debug_*, .zdebug_*), .gdb_index and stabs sections. | Source paths, compiler flags, type and variable names |
| `elf.comment` | safe | on | Remove .comment. | Compiler and linker name and exact version |
| `elf.debuglink` | tooling | on | Remove .gnu_debuglink and .gnu_debugaltlink. | Separate debug file name and CRC, dwz file build-id |
| `elf.build-flags` | safe | on | Remove .GCC.command.line and annobin build notes. | Full compiler command line and hardening flags |
| `elf.other-nonalloc` | tooling | on | Remove the remaining unloaded sections known as toolchain metadata (others, such as a packer's archive, stay unless forced). | Toolchain-specific metadata in unloaded sections (.gnu_debugdata, attributes, notes) |
| `elf.rust-metadata` | tooling | on | Remove the crate metadata of Rust dylibs, which only rustc reads to compile against them (proc-macro libraries keep it: rustc loads them). | Item names, source file names and crate hashes of a Rust dylib (.rustc) |
| `elf.build-id` | tooling | on | Overwrite the NT_GNU_BUILD_ID note in place (zero gives every build one ID, which caches keyed on it confuse). Modes: `hash`, `zero`, `random` (default `hash`). | A per-build ID that links the binary to its debug info and build |
| `elf.package-note` | tooling | on | Blank the FDO package metadata note in place. | Distribution, package name and exact version (.note.package) |
| `elf.section-headers` | tooling | on | Remove the section header table and .shstrtab (kept unless forced where something reads them at run time: Android, Qt 5 plugins, Rust proc-macros, and libraries for an unidentified C library). | Section inventory and section names |
| `elf.dynstr-slack` | safe | on | Zero .dynstr bytes that no dynamic entry, symbol or version record references. | Stale strings in .dynstr, such as old RPATHs left by patchelf |
| `elf.trailing-data` | risky | off | Truncate bytes that no segment or section covers (breaks self-extracting payloads). | Data appended after the last segment and section |
| `elf.rpath` | risky | off | Drop absolute RPATH/RUNPATH components, or the whole entry, and zero the string (an RPATH next to RUNPATH, which the loader ignores, goes whole). Modes: `drop-absolute`, `remove` (default `drop-absolute`). | Build directories and user names in RPATH/RUNPATH |
| `elf.abi-note` | tooling | on | Zero the kernel version in the ABI tag note. | Minimum kernel version from the toolchain (.note.ABI-tag) |
| `elf.gnu-property` | risky | off | Neutralise .note.gnu.property and PT_GNU_PROPERTY (disables shadow stack, BTI and GCS; where GCS is enforced, glibc refuses unmarked objects). | CET/BTI marking and ISA level (compiler flags) |

#### PE

| Pass | Tier | Default | What it removes | What the data reveals |
|---|---|---|---|---|
| `pe.rich-header` | safe | on | Zero the Rich header. | MSVC tool build numbers and object counts (build-environment fingerprint) |
| `pe.dos-stub` | safe | on | Replace a linker's DOS header and stub with Microsoft's (e_lfanew, reserved words and any other data there kept). | Linker family via a custom or non-standard DOS stub |
| `pe.timestamp` | tooling | on | Replace the COFF TimeDateStamp (a hash of the output keeps DLL bound-import checks meaningful). Modes: `hash`, `zero` (default `hash`). | Build time in the COFF header |
| `pe.dir-timestamps` | safe | on | Zero the timestamps in those directories. | Build time in export, resource, debug, load-config and delay-import structures |
| `pe.debug-directory` | tooling | on | Remove debug directory entries and zero their payloads (the CET entry is kept; backtraces then cannot find the PDB to name functions). | PDB path (often with user name), PDB GUID/age, POGO and VC feature data, REPRO hash |
| `pe.linker-version` | safe | on | Set the linker version to 14.0 (0.0 breaks Authenticode on Windows 7). | Linker family and version |
| `pe.coff-symbols` | tooling | on | Remove the COFF symbol and string tables and MinGW .debug_* sections (backtraces a MinGW program prints itself then name no functions). | Function and file names from MinGW/GCC builds, DWARF debug info |
| `pe.checksum` | safe | on | Recompute the optional-header checksum (only when it was non-zero, unless forced). | A stale checksum shows the file was edited after linking |
| `pe.image-base` | tooling | on | Rebase ASLR DLLs off the standard base to it (0x180000000, or 0x10000000 below 4 GB) by applying their base relocations. | DLL image base chosen by GNU ld from a hash of the output path (which names the build directory) |
| `pe.authenticode` | risky | off | Remove the Authenticode certificate table (the file becomes unsigned). | Signer identity, certificate chain and signing time |
| `pe.version-info` | diagnostic | off | Remove the VS_VERSIONINFO resource. | Company, product, original file name and version strings |
| `pe.overlay` | risky | off | Truncate the overlay (breaks self-extracting installers). | Data appended after the image (installer payloads, debug data) |
| `pe.image-version` | safe | on | Zero the image version in the optional header. | User-set image version |
| `pe.cet-debug-entry` | risky | off | Remove the EX_DLLCHARACTERISTICS debug entry (drops the CET shadow-stack opt-in). | CET compatibility flag |
| `pe.rust-metadata` | tooling | on | Zero the crate metadata of Rust dylibs in place, which only rustc reads to compile against them (proc-macro libraries keep it: rustc loads them). | Item names, source file names and crate hashes of a Rust dylib (.rustc) |

#### Mach-O

| Pass | Tier | Default | What it removes | What the data reveals |
|---|---|---|---|---|
| `macho.stabs` | tooling | on | Remove STAB symbol table entries. | Absolute source and object file paths and their modification times (debug map) |
| `macho.local-symbols` | tooling | on | Remove local (non-external) symbols that nothing references (dladdr and crash backtraces then name the nearest exported one). | Internal function and variable names |
| `macho.dwarf` | tooling | on | Zero the contents of __DWARF sections. | DWARF debug info: source paths, types, compiler flags |
| `macho.bitcode` | safe | on | Zero the contents of __LLVM sections. | Embedded LLVM bitcode and compiler command lines |
| `macho.uuid` | tooling | on | Replace LC_UUID in place (not removed: dyld refuses some images without one; zero gives every app the same UUID, and macOS keys local network permission on it). Modes: `hash`, `random`, `zero` (default `hash`). | A stable per-build UUID that links the binary to its dSYM |
| `macho.tool-versions` | safe | on | Drop the tool entries from LC_BUILD_VERSION. | Exact clang, swift and ld versions in LC_BUILD_VERSION |
| `macho.source-version` | safe | on | Zero LC_SOURCE_VERSION. | Project source version |
| `macho.dylib-timestamps` | safe | on | Set dylib load command timestamps to the values modern ld64 writes. | Build times of linked libraries |
| `macho.header-padding` | safe | on | Zero the padding between the load commands and the first section. | Stale bytes left in the header slack by earlier edits |
| `macho.function-starts` | tooling | on | Remove LC_FUNCTION_STARTS and zero its data (profilers and crash tools use it; ld64 omits it with -no_function_starts). | Function boundaries |
| `macho.data-in-code` | tooling | on | Remove LC_DATA_IN_CODE and zero its data (disassemblers use it; ld64 omits it with -no_data_in_code_info). | Locations of data embedded in code |
| `macho.code-signature` | risky | off | Remove LC_CODE_SIGNATURE and the signature (arm64 binaries, and any built for iOS, tvOS, watchOS or visionOS, will not run until re-signed). | Signing identifier, Team ID, certificate chain, entitlements |
| `macho.adhoc-signature` | safe | on | Recompute the page hashes of an ad-hoc (linker) signature after other edits; other signatures are left invalid with a warning. | Nothing; keeps edited arm64 binaries launchable |
| `macho.rpath` | risky | off | Remove absolute LC_RPATH entries outside the system directories (/usr/lib/swift and the like stay), or all of them. Modes: `drop-absolute`, `remove` (default `drop-absolute`). | Build directories and user names in LC_RPATH |
| `macho.install-name` | risky | off | Rewrite an absolute LC_ID_DYLIB outside the system directories to @rpath/ plus the file name (dyld also matches load requests against it, so an image that asks for the old name may stop finding the loaded library; programs linked later need a matching rpath). | Build directory and user name in a dylib's install name (copied into every program linked against it) |
| `macho.dylib-paths` | risky | off | Rewrite dependency paths in a home directory to @rpath/ or @loader_path/ plus the file name (dyld then looks there instead). Modes: `rpath`, `loader-path` (default `rpath`). | Build directories and user names in the paths of linked dylibs |
| `macho.exported-symbols` | risky | off | Remove external symbols from the symbol table of executables (dlsym, plugins that bind to the executable, and flat lookups may break). | Names of exported functions in executables |
| `macho.rust-metadata` | tooling | on | Zero the crate metadata of Rust dylibs in place, which only rustc reads to compile against them (proc-macro libraries keep it: rustc loads them). | Item names, source file names and crate hashes of a Rust dylib (__DATA,.rustc) |

#### All formats

| Pass | Tier | Default | What it removes | What the data reveals |
|---|---|---|---|---|
| `scrub.paths` | diagnostic | off | Overwrite home-directory prefixes, the build directories in front of Rust source paths (Cargo registry, git checkouts, OUT_DIR, rustup, path dependencies in a home directory; the crate directory and what follows stay) and --scrub-path strings in read-only data, same length (a program that opens files under a hard-coded home path stops finding them). Modes: `auto`, `explicit` (default `auto`). | User names and directory layout in embedded source paths (panic locations, __FILE__): home directories, private registry hosts, git dependency names and revisions, path dependency and OUT_DIR directories |
| `scrub.compiler-ident` | tooling | on | Zero the unreferenced compiler ident strings in read-only data. | Exact GCC version (`GCC: (GNU) 13.2.0` ident strings MinGW links into .rdata) |
| `scrub.rustc-commit` | diagnostic | off | Replace the commit hash with zeros in read-only data. | Exact Rust compiler commit in /rustc/<hash>/ paths |
| `rust.audit-data` | tooling | on | Remove cargo-auditable's dependency list, or zero it in place where it is loaded (PE, Mach-O); only SBOM and vulnerability scanners read it. | Every crate in the build with its exact version and source kind, private ones included (cargo-auditable's .dep-v0) |
| `go.buildid` | tooling | on | Overwrite the Go build ID string and note in place. | Go build ID (action and content hashes of the build) |
| `go.buildinfo` | diagnostic | off | Blank the module info in place (runtime/debug.ReadBuildInfo returns an empty result). | Go main module path, every dependency and version, VCS revision, build flags |
<!-- passes:end -->

## How it works

**The loaded image is never moved.**

- Data the loader maps is only overwritten in place: zeroed, or replaced with a neutral value of the same size.
- Only the unloaded tail of a file is rebuilt: ELF non-allocated sections and section headers, PE COFF symbols, trailing debug sections, overlay and certificate, and a Mach-O signature at the end.
- This avoids the bugs of full re-layout tools, and it keeps working on binaries those tools refuse, such as Go ELF files whose section headers lie inside a segment.

**Every write is checked.** All in-place writes go through a recorder. Before anything is written to disk, all-strip runs two checks and rejects the output if either fails:

- no byte of the preserved image may differ from the input outside a recorded edit;
- the output must parse with the [`object`](https://crates.io/crates/object) crate.

**Neutral values, not zeros**, where zero would be unusual or unsafe:

- **PE:** the linker version becomes 14.0, and the COFF timestamp becomes a hash of the stripped content.
- **ELF build IDs and Mach-O UUIDs** become content hashes.

Hashes are computed with the field itself treated as zero, so running all-strip twice changes nothing the second time.

**Code signatures.** all-strip never signs anything.

- **Ad-hoc signatures:** the linker signature that Apple silicon requires on every binary. After an edit, all-strip recomputes its page hashes in place, as llvm-objcopy does, so stripped arm64 binaries should keep launching. The recomputed hashes match the linkers' own byte for byte, but no stripped Mach-O has been run on a Mac yet.
- **Real signatures (Authenticode, Apple Developer ID and distribution):** become invalid when the file changes, and all-strip says so. The warning says when the system will refuse the file, for example a Windows driver, a UEFI image under Secure Boot or an iOS app. Re-sign afterwards, or remove the signature with `pe.authenticode` or `macho.code-signature`.

**What stays.** Every report has a `residue` list. It names the metadata that remains and the reason:

- imports and exports, which the loader needs;
- Go's pclntab, which the Go runtime needs;
- .NET metadata;
- Objective-C and Swift class names;
- string literals;
- anything left because its pass was off.

Some data is best removed at build time. Examples are `-trimpath`, `--remap-path-prefix`, `/Brepro` and `-Wl,--build-id=none`; the survey in `reports/` lists them per toolchain.

## Supported inputs

- **ELF:** executables and shared libraries; 32 and 64 bit; little and big endian (tested on x86_64, i686, aarch64, ppc64); glibc, musl and Android.
- **PE:** PE32 and PE32+ executables and DLLs from MSVC, MinGW, Rust and Go.
- **Mach-O:** executables, dylibs and bundles, thin and fat (x86_64, arm64), including Go binaries.

Object files, core dumps and static archives are rejected.

## Target environments

Most passes remove data no loader reads, which is safe on every system. The few that touch what a loader reads or checks depend on the system that runs the file. all-strip detects that system from the file itself and reports it as `env` (in the text report: `for android-24`).

| Format | Detected from | Values |
|---|---|---|
| ELF | the NDK's `.note.android.ident` note (with the API level), the program interpreter, the C library in `DT_NEEDED`, glibc's ABI tag note, the OS/ABI byte | `linux-glibc`, `linux-musl`, `android-<api>` (or `android` without the note), `freebsd`, `static` (no dynamic loader) |
| PE | the subsystem field | `windows` (GUI and console), `windows-native` (drivers and native programs), `efi`, `windows-boot`, `windows-ce`, `xbox` |
| Mach-O | `LC_BUILD_VERSION`, or the older `LC_VERSION_MIN_*` commands, with the minimum OS version | `macos-14.0`, `ios-17.4`, `ios-simulator-17.0`, `maccatalyst-14.0`, and likewise for tvOS, watchOS, visionOS, bridgeOS and DriverKit |

A file that does not tell is `unknown`. The slices of a fat Mach-O file are merged: the same platform keeps the lowest minimum version, and different platforms give `unknown`.

A shared library for `unknown` keeps its section headers, since it may be for Android: an Android library linked without the NDK's note names only `libc.so`, as a musl library does.

**What depends on the program that loads a library:** a few hosts read a library's sections through its section headers at run time, and `elf.section-headers` declines on their libraries:

- **Qt 5 plugins:** Qt 5's plugin loader reads a plugin's metadata from its `.qtmetadata` section before loading it; a platform plugin without section headers is not found. Plugins are recognised by that section or the exported `qt_plugin_query_metadata` symbol. Qt 6 finds its metadata note through the program headers, and its plugins load without section headers.
- **Rust proc-macros:** rustc loads them and reads their `.rustc`, so they keep both. Without them, a crate using the proc-macro no longer compiles ("found invalid metadata files"). They are recognised by their exported `__rustc_proc_macro_decls_*` symbol.

**What depends on the environment:**

- **Android:**
  - `elf.section-headers` declines. bionic's linker refuses libraries without section headers, and reads a program's when it starts the program itself (`linker64 <program>`).
  - `elf.dynstr-slack` knows Android's packed relocation tags (`DT_ANDROID_RELA` and others), which mean nothing elsewhere.
  - Every changed output gets the checks of bionic's linker that an edit can affect: the section header entry size, a non-zero `e_shstrndx`, and a `.dynamic` section header that matches `PT_DYNAMIC` and links to a string table the file holds. An output fails only if its input passed; an input that already fails gets a warning.
- **Apple's device platforms** (iOS, tvOS, watchOS, visionOS, bridgeOS) run only code signed with an Apple-issued certificate. `macho.code-signature` declines there on every architecture, not only arm64, and a stale signature gets a warning naming the platform and the certificate it needs. macOS, Mac Catalyst and the simulators follow the macOS rule: arm64 needs a signature, and an ad-hoc one is refreshed.
- **Windows drivers, UEFI and `FORCE_INTEGRITY`:**
  - Current Windows loads kernel-mode drivers only when they are signed, Secure Boot starts only signed UEFI images, and images marked `FORCE_INTEGRITY` load only with a valid signature. For these, a stale or removed Authenticode signature gets a warning that says so; the native subsystem counts as a possible driver.
  - On the native subsystem, turning off `pe.checksum` gets a warning too, since Windows checks the checksum of drivers when it loads them.
  - No PE pass declines: there is nothing to refresh, and a changed image's signature is invalid whether it is kept or not.
- **glibc, musl, FreeBSD, static files and user-mode Windows:** no pass needed an exception.

**How far this is verified:**

- The musl fixtures run unchanged after stripping in the Linux suite.
- The Android fixtures (API 21, 24 and 35, the last with packed relocations and 16 KiB pages) are checked structurally: under `max`, everything bionic links with stays the same.
- The other Apple platforms and the PE subsystems are tested on fixture copies with one header field patched.
- Nothing has been run on an Android or Apple device, in Windows kernel mode or under UEFI.
- There is no option yet to override the detected environment.

## Development

```sh
cargo test --workspace         # unit tests, fixture tests, run-equivalence for fixtures this host can run
sh tests/docker/test-linux.sh  # the same on Linux (prefix MSYS_NO_PATHCONV=1 in Git Bash)
```

`test-linux.sh` installs musl's loader in the container so that the musl fixtures run; this needs network access. The CI workflow installs musl on Linux. A host that should run a fixture but lacks its loader fails the tests; `ALL_STRIP_SKIP_HOSTS=linux-x86_64-musl` skips those fixtures on purpose.

**Fixtures.** The fixtures in `tests/fixtures/bin` are small programs: C, C++ with exceptions, Rust, Go, a shared library, static, cross-architecture, Android (NDK, API 21 to 35) and musl, signed, and with an overlay. They are built by a user named `alice`, so leftover build paths are easy to find.

- `tests/fixtures/build.sh` builds them in the `tests/docker/fixtures.Dockerfile` image, which includes the Android NDK. Section names build only those sections, for example `build.sh android musl`.
- `tests/fixtures/build-msvc.ps1` builds the MSVC fixtures.

**What the tests check.**

- **Fixed points and run-equivalence.** Every fixture is stripped with every preset and with every applicable pass alone, in each of its modes but `random`, and each result must be a fixed point: a second run changes nothing. Every stripped fixture the host can run is then run next to the original (except under the modes that remove or redirect load paths by design: `elf.rpath=remove`, `macho.rpath=remove` and `macho.dylib-paths=loader-path`), and their stdout and exit codes must match, plus stderr for the safe and tooling passes. Every fixture for the host must run at least once, and the manifest must list exactly the fixture files. CI runs it on Linux, Windows and macOS (x86_64, and arm64 with the x86_64 fixtures through Rosetta).
- **What the loader reads** (`tests/loader`). Every input is stripped under every config of the golden matrix: the presets, all passes, and each pass alone in each mode, 3,162 combinations. The test then compares what a loader reads before and after: the mapped image byte by byte, by address, and the entry point, segment and section tables, dynamic entries and their strings, symbol versions, imports, data directories, load commands, dyld binding data and the external and indirect symbols. It parses these with its own small parsers, not all-strip's. A change counts only if a pass that reported a change made it, and `MAY_CHANGE` lists what each pass may touch. This covers the fixtures no host runs (Android, aarch64, ppc64be, i686), and the test also checks that the report says truthfully whether anything changed. A second test corrupts stripped outputs where the loader reads and requires the check to notice.
- **Leftover build paths** (`tests/leaks.rs`). After `--preset max`, the build user's name may survive only where the test lists it, searched as UTF-8 and UTF-16.
- **Golden hashes** (`tests/golden.rs`). These pin every output and report, so refactoring cannot change behaviour unnoticed.

**Real binaries and privacy.** Three more scripts check all-strip outside the fixtures:

- **`tests/docker/real-binaries.sh` (Linux):** strips system tools (bash, coreutils, python3, perl, git, curl, openssl, gpg) with the default and max presets and compares their output with unstripped copies. It also strips the Rust toolchain, `rustc` plus the 160 MB `librustc_driver.so`, then compiles and runs a program with it. It also runs a program against a stripped Rust dylib, compiles a crate with a stripped proc-macro, and strips with the default preset the whole library closure of a Python and Qt program in place (129 files: `libc.so.6`, `ld-linux`, Python's extension modules and every Qt plugin), then runs the program again. 33 variants pass.
- **`tests/macos/native.sh` (macOS, run by CI):** builds programs with the Mac's own toolchains (C with a dylib found through `@rpath` and one opened with `dlopen`, C++ with exceptions and RTTI, Objective-C, Swift, Rust and Go, plus a universal file), strips each with every preset, runs it next to the original and checks every refreshed ad-hoc signature with `codesign --verify --strict`. On Apple silicon the x86_64 builds run through Rosetta. It also strips Homebrew programs with ad-hoc signatures, and all-strip itself.
- **`tests/windows/real-binaries.ps1` (Windows):** does the same with System32 tools, Git, cargo, and `rustc.exe` plus `rustc_driver.dll`. 14 variants pass. This found that removing the version resource breaks MUI-localised system tools when their `.mui` file is not next to them, so that pass now declines on them.
- **`tests/docker/privacy-diff.sh`:** builds the same sources as two users (`alice` and `carol`) at different times, as ELF, PE and Mach-O from C, Rust and Go. After `--preset max`, 10 of 11 outputs are byte-identical. In the Go arm64 Mach-O, the differing bytes are confined to the load commands and the code signature. The script checks this: Go compresses DWARF, and the zeroed `__DWARF` sections keep their compressed sizes, which the report lists as residue. The diff also found that GNU ld derives a DLL's base from its output path; `pe.image-base` now rebases such DLLs.

**Prior art.** Each format's passes were designed after reading how existing tools do the same job. The reviews are in `docs/prior-art/`:

- llvm-objcopy, lld, sstrip, patchelf and object-rewrite (ELF, PE and Mach-O);
- bionic's linker, for Android (ELF);
- ducible, osslsigncode, the PE format specification, Microsoft's driver signing policy and EDK2's image loader (PE);
- cctools strip and install_name_tool, dyld, arwen and Apple Platform Security (Mach-O);
- nuke-refs and Go's runtime (scrubbing).

## Library use

```rust
let cfg = all_strip_core::Config::preset(all_strip_core::Preset::Default);
let (stripped, report) = all_strip_core::strip(&std::fs::read("app")?, &cfg)?;
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
