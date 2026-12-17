# JSON report

`ustrip --report json` prints one JSON document to stdout after all files are processed. Errors are still also written to stderr.

```json
{
  "schema": 1,
  "ustrip": "0.1.0",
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
          { "pass": "elf.section-headers", "reason": "shared library: ..." }
        ],
        "residue": [
          { "what": "dynamic symbol names (.dynsym)", "why": "required for dynamic linking" }
        ],
        "warnings": []
      }
    },
    { "file": "notes.txt", "error": "unsupported input: not an ELF, PE or Mach-O file" }
  ]
}
```

## Top level

| Field | Type | Meaning |
|---|---|---|
| `schema` | integer | Version of this layout. It grows on incompatible changes; new fields can appear without a bump. |
| `ustrip` | string | ustrip version. |
| `files` | array | One entry per input file, in command-line order. |

## File entry

Each entry has either a `report` or an `error`.

| Field | Type | Meaning |
|---|---|---|
| `file` | string | The input path as given. |
| `dry_run` | bool | `-n` was given, so nothing was written. |
| `written` | string or null | Where the output went. `null` for a dry run, or when nothing changed and `-o` was not given. |
| `report` | object | See below. |
| `error` | string | The file was not processed: unreadable, unsupported, malformed, rejected by validation, or not writable. |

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
| `skipped` | array | Each `{pass, reason}`: an enabled pass that declined, for example because it would break this binary. Enable it explicitly to override. |
| `residue` | array | Each `{what, why}`: identifying data still in the output, with the reason it stays. |
| `warnings` | array of strings | Things the user should act on, for example a code signature that the edit invalidated. |

`changes` is empty when nothing was stripped. In that case the output is byte-identical to the input, and the file is not rewritten.

## Pass list

`ustrip --list-passes --report json` prints the pass registry as an array of:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Pass id, as used by `-e`, `-d`, `--only` and `-m`. |
| `target` | string | `elf`, `pe`, `macho` or `any`. |
| `risk` | string | `safe`, `tooling`, `diagnostic` or `risky`. |
| `leaks` | string | What the data reveals. |
| `action` | string | What the pass does. |
| `modes` | array of strings | Accepted modes; the first is the default. Empty when the pass has no modes. |
