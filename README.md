# all-strip

[![crates.io](https://img.shields.io/crates/v/astrip.svg)](https://crates.io/crates/astrip)
[![CI](https://github.com/Fee0/all-strip/actions/workflows/ci.yml/badge.svg)](https://github.com/Fee0/all-strip/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**Remove metadata from ELF, PE, Mach-O and WebAssembly binaries without changing how they run.**

`strip` removes symbols and debug information. Binaries still carry build paths, user names, toolchain versions, timestamps and unique build IDs. all-strip removes those too, verifies every output before writing it, and reports what is left and why. The command is `astrip`.

- **One tool for all three formats:** Linux, Windows and macOS binaries, including fat Mach-O files.
- **The program runs the same:** loaded data is never moved, machine code is never changed, and every output is checked before it is written.
- **Every removal is a switch:** each one is a pass you can turn on or off, and three presets cover the common cases.
- **Reports what it did:** each run lists what changed, what was skipped and what metadata remains.
- **Pure Rust:** it calls no other tools and never signs anything.

## What it removes

| Format | Removed by the default preset |
|---|---|
| ELF | symbol tables, DWARF, `.comment`, debug links, build flags, build ID, package and ABI notes, section headers, unused `.dynstr` strings |
| PE | Rich header, PDB path and debug directory, timestamps, linker and image versions, COFF symbols; the DOS stub and image base are normalized and the checksum recomputed |
| Mach-O | STABs, local symbols, DWARF, bitcode, UUID, tool and source versions, dylib timestamps, function starts, data in code, header padding |
| All | GCC version strings, Rust crate metadata, cargo-auditable dependency lists, Go build IDs |

Home-directory and Cargo build paths, the Rust compiler commit, Go build info, RPATHs, signatures and overlays can also be removed with the `max` preset or one switch each. See the [full pass list](https://github.com/Fee0/all-strip/blob/master/docs/passes.md).

## Installation

With Rust 1.85 or later:

```sh
cargo install astrip
```

Or the latest version from the repository:

```sh
cargo install --git https://github.com/Fee0/all-strip astrip
```

## Usage

```sh
astrip -n app                    # dry run: show what would be removed
astrip app                       # strip in place with the default preset
astrip dist/                     # strip every executable and library below dist/
astrip --preset max -o out app   # remove everything this binary allows, into a new file
astrip --list-passes             # list every pass with its tier and default
```

| Option | Description |
|---|---|
| `-o, --output <PATH>` | Write the result to a new file; the input stays untouched |
| `--preset <minimal\|default\|max>` | Choose the starting set of passes |
| `-e, --enable <ID\|GLOB>` | Turn passes on, for example `-e scrub.paths` |
| `-d, --disable <ID\|GLOB>` | Turn passes off, for example `-d 'pe.*'` |
| `--only <ID\|GLOB>` | Run exactly these passes |
| `-m, --mode <ID=MODE>` | Set a pass mode, for example `elf.build-id=zero` |
| `--scrub-path <FROM[=TO]>` | Overwrite a specific path prefix, keeping its length |
| `--config <FILE>` | Read pass settings from a TOML file |
| `--report json` | Write a machine-readable report |
| `-v, --verbose` | List every change on its own line, and the data every file keeps for the loader |
| `--color <auto\|always\|never>` | Colour the text report; `auto` colours a terminal unless `NO_COLOR` is set |
| `--deny-warnings` | Treat warnings as failures, for CI |
| `--skip-unsupported` | Skip named files that are not executables or libraries, as is done for files found in a directory |
| `--completions <SHELL>`, `--man` | Print a shell completion script or the man page |

Files are replaced atomically. The exit code is 0 on success, 1 if any file failed and 2 for usage errors. See [usage](https://github.com/Fee0/all-strip/blob/master/docs/usage.md) for the configuration file and every option.

## Presets

Each pass has a tier that says who could notice the removal:

| Tier | Who notices | `minimal` | `default` | `max` |
|---|---|:---:|:---:|:---:|
| safe | Nothing reads the data | ✓ | ✓ | ✓ |
| tooling | Debuggers, crash reporters, profilers or linkers | | ✓ | ✓ |
| diagnostic | Text the program prints, such as panic locations | | | ✓ |
| risky | Behavior or hardening of some programs | | | ✓ |

A pass declines on its own where the binary at hand needs the data. For example, Android libraries keep their section headers, and arm64 Mach-O files keep their code signature. `--force` overrides one pass's checks.

## Safety

- **Nothing the loader maps is moved.** That data is only overwritten in place. Only the unloaded end of the file is rebuilt.
- **Every output is verified.** It must parse, and the part of the file that keeps its position may differ from the input only where a pass recorded an edit. No machine code may change. An output that fails is not written.
- **Neutral values instead of zeros** where zeros would stand out or break something. For example, build IDs and UUIDs become content hashes, so a second run changes nothing.
- **Signatures:** ad-hoc Mach-O signatures are recomputed after an edit. Authenticode and Apple Developer ID signatures become invalid, and all-strip warns.
- **Tested:** CI strips test programs on Linux, Windows and macOS and runs each next to its original. Their output and exit code must match. See [testing](https://github.com/Fee0/all-strip/blob/master/docs/testing.md).

Some metadata has to stay because the program needs it at run time, such as imports, exports and Go's function table. The report lists it.

## Supported inputs

| Format | Inputs |
|---|---|
| ELF | Executables and shared libraries; 32- and 64-bit, little and big endian; glibc, musl and Android |
| PE | PE32 and PE32+ executables and DLLs from MSVC, MinGW, Rust and Go |
| Mach-O | Executables, dylibs and bundles for x86_64 and arm64, thin and fat |

Object files, core dumps and static archives are rejected.

## Documentation

- [Passes](https://github.com/Fee0/all-strip/blob/master/docs/passes.md): every pass, its tier and default, and what the data reveals
- [Usage](https://github.com/Fee0/all-strip/blob/master/docs/usage.md): command-line options, the configuration file and exit codes
- [Report format](https://github.com/Fee0/all-strip/blob/master/docs/report.md): the text and JSON reports
- [Design](https://github.com/Fee0/all-strip/blob/master/docs/design.md): how it works and how it adapts to the target system
- [Testing](https://github.com/Fee0/all-strip/blob/master/docs/testing.md): how the tests work and how to run them
- [Comparison](https://github.com/Fee0/all-strip/blob/master/docs/comparison.md): all-strip next to other stripping tools

## Library

The core is a library crate, [`all-strip-core`](https://crates.io/crates/all-strip-core) ([API documentation](https://docs.rs/all-strip-core)):

```rust
let cfg = all_strip_core::Config::preset(all_strip_core::Preset::Default);
let (stripped, report) = all_strip_core::strip(&std::fs::read("app")?, &cfg)?;
```

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/Fee0/all-strip/blob/master/LICENSE-APACHE) or [MIT license](https://github.com/Fee0/all-strip/blob/master/LICENSE-MIT), at your option.
