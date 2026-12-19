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
- Directories as inputs: every executable and library below a directory is stripped and other files are skipped; `--skip-unsupported` does the same for named files.
- Shell completions for bash, zsh, fish, PowerShell and elvish (`--completions`) and a man page (`--man`), also included in the release archives.
- `all-strip-core`, the library: `strip` works on bytes and returns the output with a `Report`. The `serde` feature implements `Serialize` for the report and the pass registry.

[Unreleased]: https://github.com/Fee0/all-strip/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Fee0/all-strip/releases/tag/v0.1.0
