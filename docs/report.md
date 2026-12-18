# JSON report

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
        "kind": "ELF64 x86_64 executable",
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
    { "file": "notes.txt", "error": "unsupported input: not an ELF, PE or Mach-O file" }
  ],
  "skipped_files": [
    { "file": "dist/README.md", "reason": "unsupported input: not an ELF, PE or Mach-O file" }
  ]
}
```

## Top level

| Field | Type | Meaning |
|---|---|---|
| `schema` | integer | Version of this layout. It grows on incompatible changes; new fields can appear without a bump. |
| `astrip` | string | astrip version. |
| `config` | object | The configuration of the run; see below. |
| `files` | array | One entry per input file, in command-line order. A directory's files follow in file-name order, depth first. |
| `skipped_files` | array | Each `{file, reason}`: a file that was passed over without an attempt to strip it. These are files found in a directory, or named with `--skip-unsupported`, that are not ELF, PE or Mach-O executables or libraries, and symbolic links and special files inside a directory. |

## Configuration

| Field | Type | Meaning |
|---|---|---|
| `file` | string or null | The `--config` file as given on the command line, or `null` without one. |
| `sha256` | string or null | SHA-256 of the config file's bytes, in hex. |
| `flags` | integer | How many pass-selection flags (`--preset`, `--only`, `-e`, `-d`, `--force`, `-m`, `--scrub-path`) the command line added. |
| `effective` | object | The resulting settings, in the form `--print-config` writes: `version`, `only` (every enabled pass), `force`, `modes` (of passes that run, where they differ from the default) and `scrub-path` (while `scrub.paths` runs). |
| `warnings` | array of strings | Settings that had no effect: a mode for a pass that is off, scrub paths while `scrub.paths` is off, a scrub path that no file contained. |

## File entry

Each entry has either a `report` or an `error`.

| Field | Type | Meaning |
|---|---|---|
| `file` | string | The input path as given. |
| `dry_run` | bool | `-n` was given, so nothing was written. |
| `written` | string or null | Where the output went. `null` for a dry run, or when nothing changed and `-o` was not given. |
| `report` | object | See below. |
| `error` | string | The file was not processed: unreadable, unsupported, malformed, rejected by validation, or not writable; or, with `--deny-warnings`, not written because stripping gave warnings (they are in the message). |

## Report

| Field | Type | Meaning |
|---|---|---|
| `format` | string | `elf`, `pe`, `macho` or `macho-fat`. |
| `kind` | string | Short human-readable description, such as `PE32+ x86_64 DLL` or `Mach-O universal (x86_64, arm64)`. |
| `env` | string, optional | The environment the file is built for, detected from the file. ELF: `linux-glibc`, `linux-musl`, `android` or `android-<api>`, `freebsd`, `static` (no dynamic loader). PE, by subsystem: `windows` (GUI or console), `windows-native` (drivers), `windows-boot`, `efi`, `windows-ce`, `xbox`. Mach-O: the platform and minimum OS version, such as `macos-14.0`, `ios-17.4`, `ios-simulator-17.0`, `maccatalyst-14.0`, `tvos`, `watchos`, `visionos`, `driverkit`; a fat file whose slices name different platforms is `unknown`. Any format: `unknown` when the file does not tell. |
| `toolchains` | array of strings | Toolchains and runtimes recognised in the input: `rust`, `go`, `msvc`, `mingw`, `dotnet`, `swift`, `objc`, `pyinstaller`. |
| `input_size` | integer | Bytes. |
| `output_size` | integer | Bytes. Equals `input_size` when only in-place edits were made. |
| `changes` | array | Each `{pass, what, bytes}`: a pass id, a description, and the number of bytes removed or overwritten. Fat Mach-O entries start with `[arch] `. |
| `skipped` | array | Each `{pass, reason}`: an enabled pass that declined, for example because it would break this binary. `--force` overrides that. |
| `forced` | array | Each `{pass, reason}`: a forced pass that went ahead although this check would have made it decline. |
| `residue` | array | Each `{what, why}`: metadata still in the output, with the reason it stays. |
| `warnings` | array of strings | Things the user should act on, for example a code signature that the edit invalidated. |
| `scrub_paths` | array, optional | Each `{from, matches}`: a configured scrub path and how often it was found. Present while `scrub.paths` runs with scrub paths configured. |

`changes` is empty when nothing was stripped. In that case the output is byte-identical to the input, and the file is not rewritten.

## Pass list

`astrip --list-passes --report json` prints the pass registry as an array of:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Pass id, as used by `-e`, `-d`, `--only` and `-m`. |
| `target` | string | `elf`, `pe`, `macho` or `any`. |
| `risk` | string | `safe`, `tooling`, `diagnostic` or `risky`. |
| `leaks` | string | What the data reveals. |
| `action` | string | What the pass does. |
| `modes` | array of strings | Accepted modes; the first is the default. Empty when the pass has no modes. |
