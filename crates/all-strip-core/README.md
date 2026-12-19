# all-strip-core

[![crates.io](https://img.shields.io/crates/v/all-strip-core.svg)](https://crates.io/crates/all-strip-core)
[![docs.rs](https://img.shields.io/docsrs/all-strip-core)](https://docs.rs/all-strip-core)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**Remove metadata from ELF, PE, Mach-O and WebAssembly binaries without changing how they run.**

This is the library behind [`astrip`](https://crates.io/crates/astrip). It removes what `strip` leaves behind: build paths, user names, toolchain versions, timestamps and unique build IDs, as well as symbols and debug information. Every output is verified before it is returned, and a report lists what changed, what was skipped and what metadata remains.

- **Works on bytes:** `strip` takes the input file's bytes and returns the output's. It reads and writes no files.
- **The program runs the same:** data the loader maps is never moved, machine code is never changed, and an output that fails verification is an error, not a result.
- **Every removal is a pass** with a stable id that a `Config` turns on or off, with three presets for the common cases.
- **Pure Rust:** it runs no other tools and never signs anything.

## Example

```rust
use all_strip_core::{Config, Preset};

let input = std::fs::read("app")?;
let mut config = Config::preset(Preset::Default);
config.disable("pe.*")?; // pass ids and globs, as `astrip --list-passes` shows them
let (output, report) = all_strip_core::strip(&input, &config)?;

for change in &report.changes {
    println!("{}: {} ({} bytes)", change.pass, change.what, change.bytes);
}
std::fs::write("app.stripped", output)?;
```

## Features

- `serde`: implements `Serialize` for `Report` and the pass registry, with the field names `astrip --report json` and `astrip --list-passes --report json` use. Off by default.

## Documentation

- [API documentation](https://docs.rs/all-strip-core)
- [Passes](https://github.com/Fee0/all-strip/blob/master/docs/passes.md): every pass, its tier and default, and what the data reveals
- [Design](https://github.com/Fee0/all-strip/blob/master/docs/design.md): how it works and how it adapts to the target system
- [Report format](https://github.com/Fee0/all-strip/blob/master/docs/report.md): the fields of a report, as JSON

The minimum supported Rust version is 1.85.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/Fee0/all-strip/blob/master/LICENSE-APACHE) or [MIT license](https://github.com/Fee0/all-strip/blob/master/LICENSE-MIT), at your option.
