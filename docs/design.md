# Design

## How it works

**The loaded image is never moved.**

- Data the loader maps is only overwritten in place: zeroed, or replaced with a neutral value of the same size.
- Only the unloaded tail of a file is rebuilt: ELF non-allocated sections and section headers, PE COFF symbols, trailing debug sections, overlay and certificate, and a Mach-O signature at the end.
- Loaded data is found where the loader finds it. For example, Windows reads a PE section from its PointerToRawData rounded down to a multiple of 0x200, and finds each part of the resource tree by address.
- Data that is not loaded is edited only by the pass that owns it. A debug entry without an address (its payload found through a file pointer alone) loses the entry, and its payload stays unless `pe.overlay` or `pe.coff-symbols` removes the data it lies in.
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


Some data is best removed at build time. Examples are `-trimpath`, `--remap-path-prefix`, `/Brepro` and `-Wl,--build-id=none`; [the survey](reports/Binary%20metadata%20stripping%20tools%20survey.md) lists them per toolchain.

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
| Mach-O | `LC_BUILD_VERSION`, or the older `LC_VERSION_MIN_*` commands, with the minimum OS version. Those name no simulator: as dyld does, an iOS, tvOS or watchOS one on i386 or x86_64 is the simulator | `macos-14.0`, `ios-17.4`, `ios-simulator-17.0`, `maccatalyst-14.0`, and likewise for tvOS, watchOS, visionOS, bridgeOS and DriverKit |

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
