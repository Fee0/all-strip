# Cross-format scrubbing: prior-art review

Sources read before implementing (December 2026):

- **nixpkgs `nuke-references`:** the `nuke-refs` script and `default.nix`.
- **Go:** `src/runtime/debug/mod.go` (release-branch.go1.23), for `ReadBuildInfo` and `ParseBuildInfo`.
- **The survey's notes** on build-time options: rustc `--remap-path-prefix` and `trim-paths`, `go build -trimpath -buildvcs=false`, garble. These are not re-read here.

## Paths (`scrub.paths`)

**How others do it**

- **nuke-refs:** one Perl substitution over the whole file, `s|/nix/store/[a-z0-9]{32}-|/nix/store/eeee…-|g`. It is same-length, so no offset moves, but it is unrestricted: it also rewrites code, relocations or compressed data that happen to match.
- **Build-time options** (`--remap-path-prefix`, `-trimpath`, `-fdebug-prefix-map`) are the clean fix when the binary can be rebuilt. all-strip is for when it cannot.

**What all-strip does**

- **Adopted:** same-length replacement.
- **Improvement, read-only data only:** only read-only data sections are touched: ELF read-only PROGBITS, PE `.rdata`-like sections, Mach-O `__TEXT` data and `__DATA_CONST`.
- **Two sources of prefixes:**
  - Heuristic prefixes: `/home/<user>/`, `/Users/<user>/`, and `<drive>:\Users\<user>\` with either separator and either case of `Users` (rustc and MSVC write `C:/Users/…` and `c:\users\…`). The user name is checked as a single path component; on Windows it may contain spaces, and `Public` and `Default` are not users. Each is also matched as UTF-16LE, the form Windows programs and resources keep strings in. `/root/` is not matched: it names no one.
  - Same-length replacement can still change what a program does with a path it reads at run time (a GOROOT or a data directory compiled in), which is one more reason the pass is off by default.
  - User-given `--scrub-path FROM=TO`.
- **Separator filler:** the replacement is padded with path separators, not a fill letter. `/home/alice/work/x.c` becomes `////////////work/x.c`, which still reads as a path and normalises to `/work/x.c`.
- **Rust build directories:** panic locations of dependencies are absolute paths into Cargo's directories, often outside any home directory (CI builds use `/usr/local/cargo`): `$CARGO_HOME/registry/src/<index>-<hash>/<crate>-<version>/src/…` (the index names a private registry's host), `$CARGO_HOME/git/checkouts/<repo>-<hash>/<revision>/src/…`, a build script's `…/target/<profile>/build/<package>-<hash>/out/…`, and with rust-src installed (MSVC) rustup's `…/toolchains/<toolchain>/lib/rustlib/src/rust/library/…`. Workspace members are relative and stay. In binaries all-strip knows are Rust, such a path, and any `.rs` path in a home directory (a path dependency), loses everything in front of the crate directory: the component that holds the last `src`, the file name without one. A git revision in front of `src` goes too. The user's and Cargo's own directories always go, whatever a `src` among them suggests: the user name (`~/src/mylib/lib.rs` keeps `src/mylib/lib.rs`), and Cargo's directories up to the registry crate (a registry crate with `lib.rs` at its root keeps `<crate>-<version>/lib.rs`), the checkout revision, rustup's `rust` directory or the build script's `out`. So `…/registry/src/index.crates.io-…/regex-1.11.1/src/lib.rs` keeps `regex-1.11.1/src/lib.rs`. rustc packs these strings without separators or NULs (`lib.rs/home/…`, `failsC:\Users\…`), so a path ends just after its first `.rs`, and its start is taken only where it can be told: a home prefix or a drive letter (not a URL's `scheme://`). Otherwise the text in front may be another string's (`/proc/self/exe/usr/local/cargo/…`), and only Cargo's own directories go, from `/registry/`, `/git/checkouts/`, `/rustlib/` or the build script's `/build/` on: a CI build keeps `/usr/local/cargo` or its project directory, which name no one. All of this is unit-tested in `scrub.rs` and checked on `rdep`, which `build.sh` builds with `--remap-path-prefix` mapping its modules to these directories, for ELF, PE and Mach-O.
- **Build-time alternatives:** `--remap-path-prefix` (stable) covers all of this when given for `$CARGO_HOME` and the project. `trim-paths` (the Cargo profile option) and `-Zlocation-detail=none` still need nightly with Rust 1.93.
- **Off by default (diagnostic):** the program prints these strings in panic messages, `assert` output and Go stack traces.

## Rust compiler commit (`scrub.rustc-commit`)

- **What it covers:** standard library panic locations carry `/rustc/<40-hex commit>/library/…`. `trim-paths` and `--remap-path-prefix` only cover paths of the crate being built, not this sysroot prefix.
- **What all-strip does:** the commit is overwritten with `0`s and the slashes kept. Windows builds of rustc write `/rustc/<commit>\library\…`, which is matched too.

## cargo-auditable dependency list (`rust.audit-data`)

- **The data:** `cargo auditable build` adds `.dep-v0`, zlib-compressed JSON with every package in the build: name, exact version, source kind (`crates.io`, `git`, `local`, `registry`) and the dependency graph. Private crates are listed too. Only SBOM tools and vulnerability scanners read it (`cargo audit bin`, syft, trivy, grype); the program never does.
- **Where it is:** on ELF an unloaded section, which goes with the rebuilt tail, and the section headers with it. On PE (`.dep-v0`, initialized read-only data, checked on a cargo-auditable MinGW build) and Mach-O it is loaded. On Mach-O it is matched by its section name in any segment: no cargo-auditable Mach-O build was checked, and the fixture's `__DATA,.dep-v0` is all-strip's assumption. Loaded, so all-strip zeroes it in place and keeps the section.
- **Default on (tooling):** removing it is the point for a binary not meant to be audited by others. Off, it stays whole with the ELF section headers the tools find it through, and is reported.

## Compiler ident (`scrub.compiler-ident`)

- **The leak:** GCC's `.ident` directive puts `GCC: (GNU) <version>` into `.comment` on ELF, which `elf.comment` removes. MinGW's linker puts it into `.rdata` instead: 41 copies in the MinGW fixture.
- **What all-strip does:** only where the linker puts them. MinGW's linker script collects `.rdata$zzz`, where GCC emits its idents, at the end of `.rdata`, followed only by the runtime pseudo-relocation list. So all-strip zeroes the final run of `GCC: (…` strings that ends the section, separated by NULs only and followed by nothing but NULs or that list (whose version-2 header it recognises). A string elsewhere is program data, such as a `--version` text, and stays. This is on by default (tooling).

## Go build ID (`go.buildid`)

- **The data:** on ELF the linker puts the build ID only in a `Go` note (type 4) in `PT_NOTE`. Elsewhere it embeds `\xff Go build ID: "<actionID>/<contentID>"\n \xff` at the start of the text, where cmd/go looks for it in the first 32 KiB (`buildid.go`; on Mach-O, in `__text`).
- **What all-strip does:** overwrites the ID with `0`s, keeping the `/` separators, only in those places: a program may embed another Go binary, whose ID is that binary's own. Only the go command's cache reads it.

## Go build info (`go.buildinfo`)

- **Where Go keeps it:** a 32-byte header (`\xff Go buildinf:`) in `.go.buildinfo` on ELF, `__go_buildinfo` on Mach-O, and on PE the first section whose characteristics, alignment aside, are initialised read-write data (`debug/buildinfo`). Since Go 1.18 (flag 2) the version and the module information follow inline, each with a varint length; `runtime.modinfo` keeps a copy in read-only data. all-strip blanks the inline text and every copy in read-only data with the same text, and declines the older format, which points into data instead. The copies are found before `scrub.paths` runs, which may rewrite the one in read-only data; the strings must lie in the header's own section; and when no copy matches, the report says that only the header's text was blanked.
- **How Go reads it:** the module information sits between two 16-byte sentinels. `debug.ReadBuildInfo` strips 16 bytes from each end and hands the rest to `ParseBuildInfo`. That parser cuts lines on `\n` and matches known prefixes, so empty lines are ignored without an error.
- **What all-strip does:** fills the text between the sentinels with `\n`. The length prefix stays valid and `ReadBuildInfo` still returns `ok=true` with empty fields. This is checked at run time by the Go fixtures (Linux and Windows).
- **The Go version string is kept:** it is stored separately and returned by `runtime.Version()`.
