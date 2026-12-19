# Testing

## Running the tests

```sh
cargo nextest run --workspace  # unit tests, fixture tests, run-equivalence for fixtures this host can run
cargo test --workspace --doc   # doctests, which nextest does not run
sh tests/docker/test-linux.sh  # the same on Linux (prefix MSYS_NO_PATHCONV=1 in Git Bash)
```

`test-linux.sh` installs musl's loader in the container so that the musl fixtures run; this needs network access. The CI workflow installs musl on Linux. Likewise, the .NET single-file app runs on Windows with a .NET runtime, 8 or later. A host that should run a fixture but lacks its loader or runtime fails the tests; `ALL_STRIP_SKIP_HOSTS=linux-x86_64-musl` or `ALL_STRIP_SKIP_HOSTS=windows-x86_64-dotnet` skips those fixtures on purpose.

A few tests cannot run everywhere: keeping a file's owner and set-user-ID bit needs root, keeping extended attributes needs a file system with user attributes, and run-equivalence needs a host that runs some fixture. They say so on stderr and pass. With `ALL_STRIP_REQUIRE_ALL` set they fail instead; `test-linux.sh` passes it into the container, which runs as root.

`cargo test --workspace` runs the same tests, one test binary after another; CI uses it. The slow tests share their cases out to all CPUs themselves, so neither waits long on a single one.

**Fixtures.** The fixtures in `tests/fixtures/bin` are small programs: C, C++ with exceptions, Rust, Go, a shared library, static, cross-architecture (i686, aarch64, ppc64be, riscv64, and ARM64 PE), Android (NDK, API 21 to 35) and musl, signed, and with an overlay. The linkers are GNU ld, MSVC's, lld and Go's; the PE fixtures also include a .NET assembly and a .NET single-file app, and the WebAssembly ones come from Rust and from C. They are built by a user named `alice`, so leftover build paths are easy to find. `tests/fixtures/manifest.txt` lists them, with the host that runs each one.

- `tests/fixtures/build.sh` builds them in the `tests/docker/fixtures.Dockerfile` image, which includes the Android NDK, zig, and clang with lld. Section names build only those sections, for example `build.sh android musl`.
- `tests/fixtures/build-msvc.ps1` builds the MSVC fixtures, `tests/fixtures/build-dotnet.ps1` the .NET ones, and `tests/fixtures/build-wasm.sh` the Rust WebAssembly ones. Building a fixture again changes its bytes, and with them every golden line for it: build only the fixtures that are new or meant to change.

**What the tests check.**

- **Fixed points and run-equivalence.** Every fixture is stripped with every preset and with every applicable pass alone, in each of its modes, and each result must be a fixed point: a second run changes nothing (except in the `random` modes, which draw a new ID each run). Every stripped fixture the host can run is then run next to the original (except under the modes that remove or redirect load paths by design: `elf.rpath=remove`, `macho.rpath=remove` and `macho.dylib-paths=loader-path`), and their stdout and exit codes must match, plus stderr for the safe and tooling passes. Every fixture for the host must run at least once, and the manifest must list exactly the fixture files. CI runs it on Linux, Windows and macOS (x86_64, and arm64 with the x86_64 fixtures through Rosetta).
- **What the loader reads** (`tests/loader`). Every input is stripped under every config of the golden matrix: the presets, all passes, and each pass alone in each mode: the combinations `golden.txt` pins, one per line. The test then compares what a loader reads before and after: the mapped image byte by byte, by address, and the entry point, segment and section tables, dynamic entries and their strings, symbol versions, imports, data directories, load commands, dyld binding data and the external and indirect symbols. It parses these with its own small parsers, not all-strip's. A change counts only if a pass that reported a change made it, and `MAY_CHANGE` lists what each pass may touch. This covers the fixtures no host runs (Android, aarch64, ppc64be, i686, riscv64, ARM64 PE, the .NET assembly and WebAssembly), and the test also checks that the report says truthfully whether anything changed. A second test corrupts stripped outputs where the loader reads and requires the check to notice.
- **Leftover build paths** (`tests/leaks.rs`). After `--preset max`, the build user's name may survive only where the test lists it, searched as UTF-8 and UTF-16.
- **Bundled programs** (`tests/bundles.rs`). A .NET single-file app or a PyInstaller bundle carries the program after the image, so the passes that cut appended data must leave it, at the same offset.
- **Properties** (`proptest`, in the library's unit tests). Generated inputs are checked against rules rather than examples:
  - **Path scrubbing** (`src/scrub_props.rs`). Generators build every kind of build path the passes know (Cargo's registry and git checkouts, path dependencies, build script output, C sources, home directories, CI runners) and kinds they must leave alone, each with the result a model expects, and pack them with junk between them. The output must match the model, among writable data too; a second run must change nothing; a UTF-16 string must come out as its 8-bit result widened; and any text keeps its length, with only separators written.
  - **The building blocks** (`src/props.rs`). Every byte the patcher changes lies in a recorded range, and its machine-code check finds an edit to code exactly when there is one. An export trie parses back to the entries it was built from; any bytes parse or are refused, and what parses rebuilds to the same entries.

  Each property runs a few hundred cases per test run. `PROPTEST_CASES=20000` runs more. A failing case is kept as an example test.
- **Random IDs** (`tests/random.rs`). The golden matrix leaves out `elf.build-id=random` and `macho.uuid=random`, since their output differs per run. This test checks that each run draws a new ID, that nothing but the ID changes (plus the refreshed Mach-O signature), and that the size matches the `hash` mode. The loader check runs them too, alone and within the max preset.
- **In-place writing** (`astrip`'s `tests/inplace.rs`). A symlink's target is stripped, hard links are refused, owner, mode and extended attributes stay, read-only files are replaced and stay read-only, and no temporary file is left. On Windows the alternate data streams, including the `Zone.Identifier` Mark of the Web, stay in place and carry over to an `--output` file.
- **Golden hashes** (`tests/golden.rs`). These pin every output and report, so refactoring cannot change behaviour unnoticed. They compare reports as JSON, so they need the `serde` feature, which the workspace turns on through the CLI; for core alone, run `cargo nextest run -p all-strip-core --features serde`.

**Real binaries and privacy.** Four more scripts check all-strip outside the fixtures. The CI workflow runs the macOS one; the `Extended` workflow runs the Linux and Windows ones weekly, on demand and on pull requests that change them, after `test-linux.sh` with `ALL_STRIP_REQUIRE_ALL`:

- **`tests/docker/real-binaries.sh` (Linux):** strips system tools (bash, coreutils, python3, perl, git, curl, openssl, gpg) with the default and max presets and compares their output with unstripped copies. It also strips the Rust toolchain, `rustc` plus the 160 MB `librustc_driver.so`, then compiles and runs a program with it. It also runs a program against a stripped Rust dylib, compiles a crate with a stripped proc-macro, and strips with the default preset the whole library closure of a Python and Qt program in place (129 files: `libc.so.6`, `ld-linux`, Python's extension modules and every Qt plugin), then runs the program again. 33 variants pass.
- **`tests/macos/native.sh` (macOS, run by CI):** builds programs with the Mac's own toolchains (C with a dylib found through `@rpath` and one opened with `dlopen`, C++ with exceptions and RTTI, Objective-C, Swift, Rust and Go, plus a universal file), strips each with every preset, runs it next to the original and checks every refreshed ad-hoc signature with `codesign --verify --strict`. On Apple silicon the x86_64 builds run through Rosetta. It also strips Homebrew programs with ad-hoc signatures, and all-strip itself.
- **`tests/windows/real-binaries.ps1` (Windows):** does the same with System32 tools, Git, cargo, and `rustc.exe` plus `rustc_driver.dll`. 14 variants pass. This found that removing the version resource breaks MUI-localised system tools when their `.mui` file is not next to them, so that pass now declines on them.
- **`tests/docker/privacy-diff.sh`:** builds the same sources as two users (`alice` and `carol`) at different times, as ELF, PE and Mach-O from C, Rust and Go. After `--preset max`, 10 of 11 outputs are byte-identical. In the Go arm64 Mach-O, the differing bytes are confined to the load commands and the code signature. The script checks this: Go compresses DWARF, and the zeroed `__DWARF` sections keep their compressed sizes, which the report lists as residue. The diff also found that GNU ld derives a DLL's base from its output path; `pe.image-base` now rebases such DLLs.

**Prior art.** Each format's passes were designed after reading how existing tools do the same job. The reviews are in [`prior-art/`](prior-art/):

- llvm-objcopy, lld, sstrip, patchelf and object-rewrite (ELF, PE and Mach-O);
- bionic's linker, for Android (ELF);
- ducible, osslsigncode, the PE format specification, Microsoft's driver signing policy and EDK2's image loader (PE);
- cctools strip and install_name_tool, dyld, arwen and Apple Platform Security (Mach-O);
- nuke-refs and Go's runtime (scrubbing).
