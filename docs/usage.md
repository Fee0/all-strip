# Usage

## Examples

```sh
astrip -n app                  # dry run: what the default preset would remove
astrip app                     # strip in place with the default preset
astrip --preset max -o out app # everything that is safe for this binary, to a new file
astrip --list-passes           # all passes with tier, default and modes
```

```sh
astrip -e scrub.paths app                    # also overwrite /home/<user>/... paths
astrip --scrub-path /home/alice/src=/src app # overwrite a specific prefix (same length)
astrip --only 'pe.*' -d pe.checksum app.exe  # only PE passes, except the checksum
astrip -m elf.build-id=zero app              # zero the build ID instead of hashing it
astrip --force elf.section-headers lib.so    # remove them where all-strip is unsure
astrip --report json -n app                  # machine-readable report (see report.md)
```

## Output, checks and exit codes

Files are rewritten atomically: the output goes to a new file in the same directory, which then replaces the destination. With `-o` the input is left untouched. Stripping in place keeps what the file is:

- A symlink's target is stripped, and the link stays.
- The owner, mode and extended attributes (file capabilities, ACLs) carry over.
- A file with several hard links is refused, as replacing it would separate them. Write the result elsewhere with `-o`.
- `-o` naming the input itself, by any spelling or through a symlink, counts as in place.
- Read-only files are replaced and stay read-only, on Windows too. With `-o`, the output gets the input's mode or read-only flag, and an existing output is replaced even if it is read-only.

Before a file is written, the output is checked:

- the part of the file that keeps its position may differ from the input only where a pass recorded an edit;
- no edit may touch machine code, apart from data a pass declares there (relocated pointers, Go's build ID);
- the output must parse.

A file that fails a check is not written. The exit code is 0 on success, 1 if any file failed and 2 for usage errors.

`--deny-warnings` turns warnings into failures, for CI:

- A warning about the configuration stops all-strip with exit code 2 before any file is read.
- A file whose stripping gives a warning, such as a signature the edit invalidates, is not written and counts as failed.
- A warning that comes only after writing makes the exit code 1, though the files are written. Examples are a scrub path that no file contained, and a warning from the write itself. Add `-n` to check without writing anything.

## Configuration file

The pass settings can also be kept in a TOML file and given with `--config`. Each key corresponds to a flag:

```toml
# astrip.toml
version = 1                      # optional: the file format version
preset  = "max"                  # --preset; or only = ["pe.*", "elf.symtab"] for --only
disable = ["pe.checksum", "macho.code-signature"]   # --disable
enable  = ["elf.rpath"]          # --enable
force   = []                     # --force

[modes]                          # --mode
"elf.build-id" = "zero"          # or: [modes.elf] with build-id = "zero"

[[scrub-path]]                   # --scrub-path FROM[=TO]; enables scrub.paths
from = '/home/alice/src'         # single quotes keep backslashes in Windows paths literal
to   = '/src'                    # optional
```

```sh
astrip --config astrip.toml app
astrip --config astrip.toml -e pe.authenticode app.exe   # flags apply on top of the file
astrip --preset max -d 'macho.*' --print-config > astrip.toml
```

- **Only a file named with `--config` is read.** all-strip does not look for one in the working directory or the environment.
- **Order.** Flags apply in the order given: `-d '*' -e elf.symtab` runs only `elf.symtab`. A file's lists are applied from the least to the most specific, so their order in the file does not matter: patterns (enabled, then disabled), then exact ids (enabled, then disabled), then forced passes. `disable = ["*"]` with `enable = ["elf.symtab"]` runs only `elf.symtab`, and `enable = ["pe.*"]` with `disable = ["pe.checksum"]` runs every PE pass but the checksum. Naming one id in two lists that contradict each other is an error.
- **Flags apply on top of the file.** The file is applied first, then the flags, so a flag wins where the two disagree. `--preset` or `--only` replaces the file's whole pass selection: `preset`, `only`, `enable`, `disable`, `force`, and the enabling of `scrub.paths` by its scrub paths. The file's modes and scrub paths stay, for passes that the flags turn on.
- **Mistakes are errors.** An unknown key, pass or mode, a contradiction, both `preset` and `only`, an empty `only`, a mode given twice (`"elf.build-id"` and `[modes.elf]` `build-id`), or an unknown `version` stops all-strip with exit code 2 and the file's name. So does a configuration that enables no pass. The file's `preset`, `only`, `enable`, `disable` and `force` are checked even when `--preset` or `--only` replaces them.
- **Settings that do nothing get a warning.** A mode for a pass that is off, scrub paths while `scrub.paths` is off, and a scrub path that none of the files contains. With `--deny-warnings` they fail the run.
- **`--print-config`** writes the settings of the file and the flags together as a file and exits; it takes no input files. It is a snapshot: `only` lists every pass that runs and `force` the forced ones, so passes that a later all-strip adds to a preset do not run under it. A file written by hand with `preset` runs them. Modes and scrub paths are written only for passes that run, so the printed file has nothing to warn about.
- **The report records the configuration.** The text report starts with the file and its SHA-256, and the number of flags added on top. The JSON report has the file, its hash, the flag count, the resulting settings and the warnings under `config` (see [docs/report.md](report.md)).
- **Output, report and dry-run options stay flags.** The file holds only which passes run and how.
- **Text encoding.** Files are read as UTF-8, or as UTF-16 with a byte order mark, which is what `>` writes in Windows PowerShell 5.1.
