//! In-place stripping on Windows: the file is replaced through a temporary file renamed over it,
//! which must not be left behind, its alternate data streams carry over (to an `--output` file
//! too), and a file that cannot be replaced is left as it was.
#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod common;

use common::{fixtures_dir, scratch};

fn fixture() -> Vec<u8> {
    fs::read(fixtures_dir().join("bin/pe/hello.exe")).unwrap()
}

fn all_strip(path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_astrip"))
        .arg("-q")
        .arg(path)
        .output()
        .unwrap()
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn in_place_leaves_no_temporary_file() {
    let d = scratch("win-inplace");
    let f = d.join("hello.exe");
    fs::write(&f, fixture()).unwrap();
    let out = all_strip(&f);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_ne!(
        fs::read(&f).unwrap(),
        fixture(),
        "the file was not stripped"
    );
    assert_eq!(names(&d), ["hello.exe"]);
    let _ = fs::remove_dir_all(&d);
}

/// Windows does not rename over a read-only file, so stripping one in place fails, and must fail
/// cleanly: the file unchanged and still read-only, and no temporary file left. (On Unix the
/// rename succeeds and the mode carries over.)
#[test]
fn read_only_file_is_refused_untouched() {
    let d = scratch("win-readonly");
    let f = d.join("hello.exe");
    fs::write(&f, fixture()).unwrap();
    let mut perm = fs::metadata(&f).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&f, perm.clone()).unwrap();

    let out = all_strip(&f);
    let still_read_only = fs::metadata(&f).unwrap().permissions().readonly();
    let unchanged = fs::read(&f).unwrap() == fixture();
    let left = names(&d);
    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    fs::set_permissions(&f, perm).unwrap();
    let _ = fs::remove_dir_all(&d);

    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot write"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(unchanged, "the read-only file was modified");
    assert!(still_read_only, "the file is no longer read-only");
    assert_eq!(left, ["hello.exe"]);
}

/// Alternate data streams for a test: the Mark of the Web (the `Zone.Identifier` stream of a
/// downloaded file, which makes SmartScreen warn before running it), arbitrary bytes, and an
/// empty stream.
const STREAMS: [(&str, &[u8]); 3] = [
    ("Zone.Identifier", b"[ZoneTransfer]\r\nZoneId=3\r\n"),
    ("all-strip-test", &[0, 1, 2, 0xff]),
    ("empty", &[]),
];

fn stream(file: &Path, name: &str) -> PathBuf {
    let mut s = file.as_os_str().to_owned();
    s.push(format!(":{name}"));
    PathBuf::from(s)
}

/// Writes the fixture to `file` with `STREAMS`; false on a file system without streams.
fn with_streams(file: &Path) -> bool {
    fs::write(file, fixture()).unwrap();
    STREAMS
        .iter()
        .all(|(name, value)| fs::write(stream(file, name), value).is_ok())
}

/// The streams of `file` that differ from `STREAMS`.
fn missing_streams(file: &Path) -> Vec<&'static str> {
    STREAMS
        .iter()
        .filter(|(name, value)| fs::read(stream(file, name)).ok().as_deref() != Some(*value))
        .map(|(name, _)| *name)
        .collect()
}

/// Alternate data streams stay in place, like extended attributes on Unix.
#[test]
fn alternate_data_streams_are_kept() {
    let d = scratch("win-ads");
    let f = d.join("hello.exe");
    if !with_streams(&f) {
        common::skip("file system without alternate data streams");
        let _ = fs::remove_dir_all(&d);
        return;
    }
    let out = all_strip(&f);
    let stripped = fs::read(&f).unwrap() != fixture();
    let missing = missing_streams(&f);
    let _ = fs::remove_dir_all(&d);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stripped, "the file was not stripped");
    assert_eq!(missing, Vec::<&str>::new());
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

/// With `--output`, the stripped copy gets the input's streams, replacing any the output file
/// had; the input keeps its own.
#[test]
fn alternate_data_streams_carry_over_to_the_output() {
    let d = scratch("win-ads-output");
    let (f, o) = (d.join("hello.exe"), d.join("out.exe"));
    if !with_streams(&f) {
        common::skip("file system without alternate data streams");
        let _ = fs::remove_dir_all(&d);
        return;
    }
    fs::write(&o, b"old output").unwrap();
    fs::write(stream(&o, "stale"), b"from the old output").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_astrip"))
        .arg("-q")
        .arg("-o")
        .arg(&o)
        .arg(&f)
        .output()
        .unwrap();
    let stripped = fs::read(&o).unwrap() != fixture();
    let input_unchanged = fs::read(&f).unwrap() == fixture();
    let (missing_out, missing_in) = (missing_streams(&o), missing_streams(&f));
    let stale = fs::read(stream(&o, "stale")).is_ok();
    let _ = fs::remove_dir_all(&d);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stripped, "the output is not a stripped copy");
    assert!(input_unchanged, "the input was modified");
    assert_eq!(
        missing_out,
        Vec::<&str>::new(),
        "streams missing on the output"
    );
    assert_eq!(
        missing_in,
        Vec::<&str>::new(),
        "streams missing on the input"
    );
    assert!(!stale, "the old output's stream survived");
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}
