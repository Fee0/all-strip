#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The repository root.
pub fn repo_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// `tests/fixtures`, holding the manifest and the built fixtures in `bin`.
pub fn fixtures_dir() -> PathBuf {
    repo_dir().join("tests/fixtures")
}

/// Runs `astrip` with `args`.
pub fn all_strip(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_astrip"))
        .args(args)
        .output()
        .unwrap()
}

/// `p` as a command-line argument.
pub fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A fresh, empty directory for one test step.
pub fn scratch(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("all-strip-test-{}-{n}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// Says why the rest of a test cannot run on this machine. With `ALL_STRIP_REQUIRE_ALL` set (as
/// in the Docker job, which runs as root), it fails instead, so that a test that never ran
/// cannot pass unnoticed.
pub fn skip(why: &str) {
    assert!(
        std::env::var_os("ALL_STRIP_REQUIRE_ALL").is_none(),
        "{why}, and ALL_STRIP_REQUIRE_ALL is set"
    );
    eprintln!("{why}; skipping");
}
