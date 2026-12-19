# Reports

## Text report

The default report prints, for each file, a header and one line per pass (one `hint` line of this Rust binary is left out):

```
app: ELF64 LE x86_64 PIE executable, for linux-glibc, toolchains: rust
  stripped     elf.abi-note                   2 B  minimum kernel version zeroed
  stripped     elf.comment                   83 B  removed .comment
  stripped     elf.symtab                69.4 KiB  removed .strtab, .symtab
  stripped     elf.section-headers        2.1 KiB  removed the section header table and .shstrtab
  stripped     elf.build-id                  20 B  build-id replaced with a hash of the stripped output
  hint         Rust compiler commit hash in /rustc/<hash>/ paths: kept (enable scrub.rustc-commit)
  required     what the loader and the program need (4 entries, -v lists them)
  total        71.6 KiB of metadata; file 420.0 KiB -> 348.1 KiB
```

| Status | Meaning |
|---|---|
| `stripped` | A pass changed the file (`would strip` in a dry run). The size is what the pass removed or, for an edit in place, the bytes that differ, so replacing a 4-byte timestamp may count 3. A pass's changes share a line, largest first (in a fat Mach-O, one line per slice); `-v` lists each on its own line. |
| `skipped` | An enabled pass declined. `--force` overrides that. |
| `forced` | A forced pass ran past this check. |
| `warning` | Something to act on, such as a code signature that no longer matches the file. Also printed to stderr when the text report is not (`-q`, `--report json`). |
| `hint` | Metadata that a pass which is off or held would remove. |
| `kept` | Metadata that stays in this file, and why. |
| `required` | What every file of the format keeps for the loader and the program. Folded into one line unless `-v` is given. |
| `written` | Where the output went, when `-o` names another file. |
| `total` | How much metadata the passes removed or overwritten, and the file size before and after. A file gets smaller only where metadata sat in its unloaded tail, as symbols and debug information do in ELF and MinGW PE files; the rest is overwritten in place, as nearly all Mach-O edits are, and when nothing was cut off the line says the size is unchanged. |

Files that were passed over are counted at the end, and with `-v` listed with their reasons. A run over several files ends with the totals: `4 files: 2 stripped, 1 unchanged, 1 skipped; 276.3 KiB of metadata`. On a terminal the report is coloured; `--color never` or `NO_COLOR` turns that off, and `--color always` keeps it when the output is piped. Messages on stderr start with `astrip: error:` or `astrip: warning:`; a mistake in the command line itself gets the argument parser's `error:` and a usage line.

## JSON report

`astrip --report json` prints one JSON document to stdout after all files are processed. Errors are still also written to stderr.

```json
{
  "schema": 1,
  "astrip": "0.1.0",
  "config": {
    "file": "astrip.toml",
    "sha256": "5f1c…",
    "flags": 1,
    "effective": {
      "version": 1,
      "only": ["elf.symtab", "elf.debug", "..."],
      "force": ["elf.section-headers"],
      "modes": { "elf.build-id": "zero" }
    },
    "warnings": []
  },
  "files": [
    {
      "file": "app",
      "dry_run": false,
      "written": "app",
      "report": {
        "format": "elf",
        "kind": "ELF64 LE x86_64 executable",
        "env": "linux-glibc",
        "toolchains": ["rust"],
        "input_size": 3866520,
        "output_size": 433352,
        "changes": [
          { "pass": "elf.debug", "what": "removed .debug_info", "bytes": 1203339 }
        ],
        "skipped": [
          { "pass": "macho.code-signature", "reason": "arm64 code must be signed to run; ..." }
        ],
        "forced": [
          { "pass": "elf.section-headers", "reason": "shared library for unknown: whether its loader needs the section headers is not known" }
        ],
        "residue": [
          { "what": "dynamic symbol names (.dynsym)", "why": "required for dynamic linking" }
        ],
        "warnings": []
      }
    },
    { "file": "notes.txt", "error": "unsupported input: not an ELF, PE, Mach-O or WebAssembly file" }
  ],
  "skipped_files": [
    { "file": "dist/README.md", "reason": "unsupported input: not an ELF, PE, Mach-O or WebAssembly file" }
  ]
}
```

### Top level

| Field | Type | Meaning |
|---|---|---|
| `schema` | integer | Version of this layout. It grows on incompatible changes; new fields can appear without a bump. |
| `astrip` | string | astrip version. |
| `config` | object | The configuration of the run; see below. |
| `files` | array | One entry per input file, in command-line order. A directory's files follow in file-name order, depth first. |
| `skipped_files` | array | Each `{file, reason}`: a file that was passed over without an attempt to strip it. These are files found in a directory, or named with `--skip-unsupported`, that are not ELF, PE or Mach-O executables or libraries, and symbolic links and special files inside a directory. |

### Configuration

| Field | Type | Meaning |
|---|---|---|
| `file` | string or null | The `--config` file as given on the command line, or `null` without one. |
| `sha256` | string or null | SHA-256 of the config file's bytes, in hex. |
| `flags` | integer | How many pass-selection flags (`--preset`, `--only`, `-e`, `-d`, `--force`, `-m`, `--scrub-path`) the command line added. |
| `effective` | object | The resulting settings, in the form `--print-config` writes: `version`, `only` (every enabled pass), `force`, `modes` (of passes that run, where they differ from the default) and `scrub-path` (while `scrub.paths` runs). |
| `warnings` | array of strings | Settings that had no effect: a mode for a pass that is off, scrub paths while `scrub.paths` is off, a scrub path that no file contained. |

### File entry

Each entry has either a `report` or an `error`.

| Field | Type | Meaning |
|---|---|---|
| `file` | string | The input path as given. |
| `dry_run` | bool | `-n` was given, so nothing was written. |
| `written` | string or null | Where the output went. `null` for a dry run, or when nothing changed and `-o` was not given. |
| `report` | object | See below. |
| `error` | string | The file was not processed: unreadable, unsupported, malformed, rejected by validation, or not writable; or, with `--deny-warnings`, not written because stripping gave warnings (they are in the message). |

### Report

| Field | Type | Meaning |
|---|---|---|
| `format` | string | `elf`, `pe`, `macho`, `macho-fat` or `wasm`. |
| `kind` | string | Short human-readable description, such as `PE32+ x86_64 DLL` or `Mach-O universal (x86_64, arm64)`. |
| `env` | string, optional | The environment the file is built for, detected from the file. ELF: `linux-glibc`, `linux-musl`, `android` or `android-<api>`, `freebsd`, `static` (no dynamic loader). PE, by subsystem: `windows` (GUI or console), `windows-native` (drivers), `windows-boot`, `efi`, `windows-ce`, `xbox`. Mach-O: the platform and minimum OS version, such as `macos-14.0`, `ios-17.4`, `ios-simulator-17.0`, `maccatalyst-14.0`, `tvos`, `watchos`, `visionos`, `driverkit`; a fat file whose slices name different platforms is `unknown`. Any format: `unknown` when the file does not tell. |
| `toolchains` | array of strings | Toolchains and runtimes recognised in the input: `rust`, `go`, `msvc`, `mingw`, `dotnet`, `swift`, `objc`, `pyinstaller`, `nsis`, `inno`, `appimage`. |
| `input_size` | integer | Bytes. |
| `output_size` | integer | Bytes. Equals `input_size` when only in-place edits were made. |
| `changes` | array | Each `{pass, what, bytes}`: a pass id, a description, and the number of bytes removed or, for an edit in place, the bytes that differ. Fat Mach-O entries start with `[arch] `. |
| `skipped` | array | Each `{pass, reason}`: an enabled pass that declined, for example because it would break this binary. `--force` overrides that. |
| `forced` | array | Each `{pass, reason}`: a forced pass that went ahead although this check would have made it decline. |
| `residue` | array | Each `{what, why}`: metadata still in the output, with the reason it stays. `pass`, when present, names a pass that is off or held and would remove it. `required: true` marks what every file of the format keeps because the loader or the program needs it. |
| `warnings` | array of strings | Things the user should act on, for example a code signature that the edit invalidated. |
| `scrub_paths` | array, optional | Each `{from, matches}`: a configured scrub path and how often it was found. Present while `scrub.paths` runs with scrub paths configured. |

`changes` is empty when nothing was stripped. In that case the output is byte-identical to the input, and the file is not rewritten.

### Pass list

`astrip --list-passes --report json` prints the pass registry as an array of:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Pass id, as used by `-e`, `-d`, `--only` and `-m`. |
| `target` | string | `elf`, `pe`, `macho` or `any`. |
| `risk` | string | `safe`, `tooling`, `diagnostic` or `risky`. |
| `leaks` | string | What the data reveals. |
| `action` | string | What the pass does. |
| `modes` | array of strings | Accepted modes; the first is the default. Empty when the pass has no modes. |
