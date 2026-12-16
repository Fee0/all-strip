# Cross-format scrubbing: prior-art review

Sources read before implementing (December 2026):

- **nixpkgs `nuke-references`:** the `nuke-refs` script and `default.nix`.
- **Go:** `src/runtime/debug/mod.go` (release-branch.go1.23), for `ReadBuildInfo` and `ParseBuildInfo`.
- **The survey's notes** on build-time options: rustc `--remap-path-prefix` and `trim-paths`, `go build -trimpath -buildvcs=false`, garble. These are not re-read here.

## Paths (`scrub.paths`)

**How others do it**

- **nuke-refs:** one Perl substitution over the whole file, `s|/nix/store/[a-z0-9]{32}-|/nix/store/eeee…-|g`. It is same-length, so no offset moves, but it is unrestricted: it also rewrites code, relocations or compressed data that happen to match.
- **Build-time options** (`--remap-path-prefix`, `-trimpath`, `-fdebug-prefix-map`) are the clean fix when the binary can be rebuilt. ustrip is for when it cannot.

**What ustrip does**

- **Adopted:** same-length replacement.
- **Improvement, read-only data only:** only read-only data sections are touched: ELF read-only PROGBITS, PE `.rdata`-like sections, Mach-O `__TEXT` data and `__DATA_CONST`.
- **Two sources of prefixes:**
  - Heuristic prefixes: `/home/<user>/`, `/Users/<user>/` and `<drive>:\Users\<user>\`. The user name is checked as a single path component.
  - User-given `--scrub-path FROM=TO`.
- **Separator filler:** the replacement is padded with path separators, not a fill letter. `/home/alice/work/x.c` becomes `////////////work/x.c`, which still reads as a path and normalises to `/work/x.c`.
- **Off by default (diagnostic):** the program prints these strings in panic messages, `assert` output and Go stack traces.

## Rust compiler commit (`scrub.rustc-commit`)

- **What it covers:** standard library panic locations carry `/rustc/<40-hex commit>/library/…`. `trim-paths` and `--remap-path-prefix` only cover paths of the crate being built, not this sysroot prefix.
- **What ustrip does:** the commit is overwritten with `0`s and the slashes kept.

## Compiler ident (`scrub.compiler-ident`)

- **The leak:** GCC's `.ident` directive puts `GCC: (GNU) <version>` into `.comment` on ELF, which `elf.comment` removes. MinGW's linker puts it into `.rdata` instead: 41 copies in the MinGW fixture.
- **What ustrip does:** nothing references these strings, so whole NUL-delimited strings are zeroed. This is on by default (tooling).

## Go build ID (`go.buildid`)

- **The data:** `go build` embeds `\xff Go build ID: "<actionID>/<contentID>"` at the start of the text, plus an ELF `.note.go.buildid` with the same string.
- **What ustrip does:** every copy of the ID is overwritten with `0`s, keeping the `/` separators. Only the go command's cache reads it.

## Go build info (`go.buildinfo`)

- **How Go reads it:** the module information sits between two 16-byte sentinels. `debug.ReadBuildInfo` strips 16 bytes from each end and hands the rest to `ParseBuildInfo`. That parser cuts lines on `\n` and matches known prefixes, so empty lines are ignored without an error.
- **What ustrip does:** fills the text between the sentinels with `\n`. The length prefix stays valid and `ReadBuildInfo` still returns `ok=true` with empty fields. This is checked at run time by the Go fixtures (Linux and Windows).
- **The Go version string is kept:** it is stored separately and returned by `runtime.Version()`.
