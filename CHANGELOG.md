# Changelog

All notable changes to `astrip` and `all-strip-core` are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and both crates follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) and share one version number.

## [Unreleased]

## [0.1.0] - unreleased

The first release.

### Added

- Stripping of ELF, PE and Mach-O binaries, thin and fat, without moving data the loader maps or changing machine code. Every output must parse and may differ from the input only where a pass recorded an edit; an output that fails is not written.
- Passes with stable ids for symbols, debug information, build IDs and UUIDs, timestamps, toolchain and linker versions, build paths, RPATHs, signatures and overlays, plus Rust, Go and cargo-auditable metadata. Each pass has a tier (safe, tooling, diagnostic, risky), and the `minimal`, `default` and `max` presets select passes by tier.
- Detection of the target environment (glibc, musl, Android with its API level, FreeBSD, Apple platforms, Windows subsystems, UEFI), so a pass can decline where the binary needs its data, unless it is forced.
- A report of what changed, what was skipped and why, and what metadata remains, as text or JSON. The text report gives one line per pass with sizes in KiB and MiB and a total of the metadata removed or overwritten, separates hints (data a pass that is off would remove) from what every file keeps, ends a run over several files with totals, and is coloured on a terminal (`--color`, `NO_COLOR`); `-v` lists every change and every skipped file. With `-q` or `--report json`, a file's warnings still go to stderr.
- `astrip`, the command-line tool: atomic in-place writes that keep the file's owner, mode and extended attributes, output to a new file, a dry run, a TOML configuration file and `--deny-warnings` for CI. On Windows, the input's alternate data streams, such as the Mark of the Web, carry over to the stripped file, in place or not.
- `scrub.paths` also overwrites the directories of CI runners, which name the build machine and the repository: GitHub Actions' container home and workspace (`/github/home/`, `/github/workspace/`), checkouts (`/__w/<repo>/<repo>/`, `D:\a\<repo>\<repo>\`, and `work/<repo>/<repo>/` or `actions-runner/_work/…` in a home directory, also where the path ends with the checkout), in Rust source paths and in other paths alike. The report counts them apart from home directories.
- `scrub.crate-dirs` (diagnostic, in `max`) also overwrites the crate directory of the Rust source paths `scrub.paths` finds (`regex-1.10.2/`, a path dependency's directory), which names every dependency with its exact version, and that of the standard library's own dependencies (`/rust/deps/`). Panic messages then name only the file inside the crate.
- WebAssembly modules: the custom sections toolchains write go by pass (`wasm.debug` for DWARF, `wasm.debuglink` for source map and debug file links, `wasm.names`, `wasm.producers`, `wasm.other-custom` for `target_features`, and cargo-auditable's `.dep-v0` with `rust.audit-data`); other custom sections, which a host or tool may read, stay unless forced, and `dylink.0` always stays. The string scrubbing passes work on the data segments. Object files and components are refused. Every section other than a custom one must come out unchanged apart from the scrubbed strings.
- In Rust binaries, `scrub.paths` and `scrub.crate-dirs` also scrub the build and crate directories of the C and C++ (and CUDA) sources that `-sys` crates build (`__FILE__` in aws-lc's, ring's, libgit2's or whisper.cpp's assertion and error messages): paths ending in `.c`, `.h`, `.cpp`, `.hpp`, `.cu` and the like in NUL-terminated strings (8-bit, or UTF-16 as MSVC's `assert` writes them), under a home directory or one of Cargo's. Reports count "source paths" rather than "Rust source paths".
- `scrub.paths` and `scrub.crate-dirs` also look in the writable data of PE files (`.data`), where MSVC may put C string literals such as `__FILE__` (seen with C libraries that `-sys` crates build): only in NUL-terminated strings that no base relocation touches, and not at all in a file without relocations or in Go's data. The kept-paths line no longer says "in read-only data".
- `elf.gdb-scripts` zeroes a loaded `.debug_gdb_scripts`, where rustc names the gdb script that loads Rust's pretty-printers.
- Packages that wrap the program are left as they are unless a pass is forced: AppImages (the runtime mounts the application's file system image from the end of the section header table, and the file records a digest and signature of itself), Inno Setup installers, found by the loader's offset table in resource 11111 or behind `Inno` at offset 0x30 (the loader reads its data at fixed offsets and checks the file's size) and the overlay of NSIS installers. The data that .NET single-file apps (found by the apphost's bundle marker) and PyInstaller bundles carry after the image stays too: `pe.overlay` and `elf.trailing-data` are held for them, since that data is the program itself. The report names the payload and says to strip the programs before packaging them.
- Directories as inputs: every executable and library below a directory is stripped and other files are skipped; `--skip-unsupported` does the same for named files.
- Shell completions for bash, zsh, fish, PowerShell and elvish (`--completions`) and a man page (`--man`), also included in the release archives.
- `all-strip-core`, the library: `strip` works on bytes and returns the output with a `Report`. The `serde` feature implements `Serialize` for the report and the pass registry.

[Unreleased]: https://github.com/Fee0/all-strip/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Fee0/all-strip/releases/tag/v0.1.0
