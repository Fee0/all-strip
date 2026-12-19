# Notes for coding agents

all-strip is a Cargo workspace:
- `crates/all-strip-core` is the library.
- `crates/all-strip-cli` is the `astrip` binary.

[`docs/design.md`](docs/design.md) explains how stripping works, and [`docs/testing.md`](docs/testing.md) explains what the tests check.

The commands below are for a POSIX shell (Git Bash on Windows). `VAR=value command` does not work in PowerShell.

## After every code change

Run these from the repository root, in this order. Each one must pass before you call the change done.

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p all-strip-core --all-targets -- -D warnings
cargo nextest run --workspace
cargo test --workspace --doc
cargo +1.85.0 check --workspace --all-targets --locked
```

CI runs these checks, plus the doc build and the publish dry-run below, on every push (it runs the tests with `cargo test`). Several CI jobs build with `--locked`.

- **Run the tests with [cargo-nextest](https://nexte.st/).** Install it with `cargo install cargo-nextest --locked`. Nextest does not run doctests, so `cargo test --doc` runs those.

- **Lint the library twice.** The workspace always turns on core's `serde` feature through the CLI. Built on its own with `-p`, core has no features, so the second clippy run is the only check of the library without `serde`.
- **Some tests skip themselves.** A test that needs root, extended attributes or a fixture this host can run prints a note and passes (add `--no-capture` to see the note). A missing loader or runtime is different. On Linux x86_64 the musl fixtures fail without musl's loader: install `musl`, or set `ALL_STRIP_SKIP_HOSTS=linux-x86_64-musl`. On Windows x86_64 the .NET fixture fails without a .NET runtime (8 or later): install one, or set `ALL_STRIP_SKIP_HOSTS=windows-x86_64-dotnet`.
- **Check against Rust 1.85, the oldest version the project supports.** Don't use language features or library APIs newer than 1.85. For example, `if let ... && ...` chains need 1.88: write a tuple pattern or nested `if`s instead. If the toolchain is missing, run `rustup toolchain install 1.85.0` first.
- **Commit `Cargo.lock`** whenever a `Cargo.toml` changes.
- **Update stable if CI disagrees.** CI lints with the newest stable Rust. If clippy passes locally but fails in CI, run `rustup update stable`.

## When the change touches more

- **Platform-specific code** (`#[cfg(unix)]` / `#[cfg(windows)]`, mostly in `crates/all-strip-cli/src/write.rs`): CI runs clippy only on Linux. Lint and check the other platforms too. Each target must be installed first, with `rustup target add [--toolchain 1.85.0] <target>`:
  ```sh
  cargo clippy --workspace --all-targets --target x86_64-unknown-linux-gnu -- -D warnings
  cargo +1.85.0 check --workspace --all-targets --target x86_64-unknown-linux-gnu
  cargo +1.85.0 check --workspace --all-targets --target x86_64-pc-windows-msvc
  cargo +1.85.0 check --workspace --all-targets --target aarch64-apple-darwin
  ```
  On Windows, with Docker running, `MSYS_NO_PATHCONV=1 sh tests/docker/test-linux.sh` runs the whole test suite on Linux.
- **Code under `cfg(feature = "serde")`:** also run the library's tests without the feature. This skips `golden`, which needs `serde`:
  ```sh
  cargo nextest run -p all-strip-core
  ```
- **Doc comments or the public API** (CI also runs this on every push):
  ```sh
  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
  ```
- **`Cargo.toml` files or anything that gets packaged** (CI also runs this on every push):
  ```sh
  CARGO_HOME="$(mktemp -d)" cargo publish --workspace --dry-run --allow-dirty --locked
  ```
  - **Why the fresh `CARGO_HOME`:** a plain dry run reuses the copy of `all-strip-core` that an earlier dry run unpacked under `~/.cargo/registry/src/`. It would then check `astrip` against old library code. With a fresh `CARGO_HOME`, the dependencies download again, which takes about a minute.
  - **Never run `cargo publish` for real.** Releases publish from CI (below).

## Releases

A tag `vX.Y.Z` on a commit whose crates carry version `X.Y.Z` starts the Release workflow (`.github/workflows/release.yml`). It checks the tag against the version, builds and strips the binaries for four targets, attaches them to a draft GitHub release, and then publishes both crates to crates.io through trusted publishing, in the `crates-io` environment. To prepare one, raise `version` in the root `Cargo.toml`, give the `## [Unreleased]` section of `CHANGELOG.md` the version and date, and let CI pass before tagging. Push the tag only when asked: a published version can never be replaced. Publishing the draft release is left to a person.

## Generated files

- **`crates/all-strip-core/tests/golden.txt`** pins the exact output and report for every fixture under every configuration. The test that checks it is `crates/all-strip-core/tests/golden.rs`.
  - **If it fails after a refactor,** the refactor changed behaviour. Fix the code; don't regenerate the file.
  - **If you meant to change behaviour,** regenerate the file, then check that only the expected lines changed:
    ```sh
    ALL_STRIP_BLESS=1 cargo nextest run -p all-strip-core --features serde --test golden
    git diff crates/all-strip-core/tests/golden.txt
    ```
- **The pass tables in `docs/passes.md`** are generated from the pass registry in `crates/all-strip-core/src/pass.rs`. `crates/all-strip-cli/tests/pass_docs.rs` fails when they are out of date. Regenerate them after editing a pass's entry in the registry:
  ```sh
  ALL_STRIP_BLESS=1 cargo nextest run -p astrip --test pass_docs
  ```

## Rules the code relies on

- **Data the loader maps is never moved.** It is only overwritten in place, at the same size. Only the unloaded tail of a file is rebuilt.
- **Every in-place write goes through `Patcher`**, which records it. The validator rejects any output that differs from the input outside a recorded edit, or that changes machine code. Don't weaken the validator to get an edit through.
- **The registry in `pass.rs` is the only list of passes.** A new pass needs:
  - an entry there,
  - its checks through `Ctx` (`on`, `check`, `kept`),
  - an entry in `MAY_CHANGE` (`crates/all-strip-core/tests/loader/main.rs`) if it changes anything the loader reads,
  - a fixture test,
  - regenerated golden and pass-doc files.
- **Dependencies are declared once**, in the root `Cargo.toml` under `[workspace.dependencies]`, with `default-features = false` and only the features the code uses. Member crates just write `<name>.workspace = true`.
- **User-visible changes go into `CHANGELOG.md`**, under `## [Unreleased]`.
