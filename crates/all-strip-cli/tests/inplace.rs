//! In-place stripping keeps what the file is: a symlink's target is stripped, hard links are
//! not split, and owner, mode and extended attributes stay, and on Windows alternate data
//! streams (with `--output` too). `--output` naming the input is in place too, and read-only
//! files can be replaced.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;
use std::process::Command;

mod common;

use common::{fixtures_dir, scratch, skip};

fn fixture() -> Vec<u8> {
    fs::read(fixtures_dir().join("bin/elf/hello")).unwrap()
}

fn all_strip(args: &[&Path]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_astrip"))
        .arg("-q")
        .args(args)
        .output()
        .unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn set_readonly(path: &Path, readonly: bool) {
    let mut p = fs::metadata(path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    p.set_readonly(readonly);
    fs::set_permissions(path, p).unwrap();
}

/// A read-only file can be stripped in place, as on Unix, where only the directory's
/// permissions matter; and so can a read-only output be replaced. Both stay read-only.
#[test]
fn read_only_files_are_replaced() {
    let d = scratch("readonly");
    let (ro, out) = (d.join("ro"), d.join("out"));
    fs::write(&ro, fixture()).unwrap();
    set_readonly(&ro, true);
    let o = all_strip(&[&ro]);
    assert!(o.status.success(), "in place: {}", stderr(&o));
    assert_ne!(fs::read(&ro).unwrap(), fixture());
    assert!(fs::metadata(&ro).unwrap().permissions().readonly());

    set_readonly(&ro, false);
    fs::write(&ro, fixture()).unwrap();
    set_readonly(&ro, true);
    for run in ["first", "second"] {
        let o = all_strip(&[Path::new("-o"), &out, &ro]);
        assert!(o.status.success(), "{run} -o: {}", stderr(&o));
        assert!(fs::metadata(&out).unwrap().permissions().readonly());
    }
    assert_eq!(fs::read(&ro).unwrap(), fixture(), "the input was changed");
    assert_ne!(fs::read(&out).unwrap(), fixture());
    for f in [&ro, &out] {
        set_readonly(f, false);
    }
    let _ = fs::remove_dir_all(&d);
}

/// No temporary file is left next to the output.
#[test]
fn no_temporary_file_is_left() {
    let d = scratch("tmpfile");
    let f = d.join("bin");
    fs::write(&f, fixture()).unwrap();
    assert!(all_strip(&[&f]).status.success());
    let names: Vec<_> = fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["bin"]);
    let _ = fs::remove_dir_all(&d);
}

/// `-o` naming the input in other letter case strips it in place, and it keeps its name.
#[cfg(windows)]
#[test]
fn output_naming_the_input_keeps_its_name() {
    let d = scratch("same-output-case");
    let f = d.join("bin");
    fs::write(&f, fixture()).unwrap();
    let o = all_strip(&[Path::new("-o"), &d.join(".").join("BIN"), &f]);
    assert!(o.status.success(), "{}", stderr(&o));
    let names: Vec<_> = fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["bin"]);
    assert_ne!(fs::read(&f).unwrap(), fixture());
    let _ = fs::remove_dir_all(&d);
}

/// `-o` naming the input, however spelt, is stripping in place: hard links are not split and
/// extended attributes stay.
#[cfg(unix)]
#[test]
fn output_naming_the_input_is_in_place() {
    let d = scratch("same-output");
    let (a, b) = (d.join("a"), d.join("b"));
    fs::write(&a, fixture()).unwrap();
    fs::hard_link(&a, &b).unwrap();
    let respelt = d.join("sub/../a");
    fs::create_dir(d.join("sub")).unwrap();
    for out in [&a, &respelt] {
        let o = all_strip(&[Path::new("-o"), out, &a]);
        assert!(!o.status.success(), "{}: hard links split", out.display());
        assert!(stderr(&o).contains("hard links"), "{}", stderr(&o));
        assert_eq!(fs::read(&a).unwrap(), fixture());
        assert_eq!(
            fs::metadata(&a).unwrap().ino(),
            fs::metadata(&b).unwrap().ino()
        );
    }
    // Another hard link as the output is a different file: it is replaced, the input stays.
    let o = all_strip(&[Path::new("-o"), &b, &a]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(fs::read(&a).unwrap(), fixture());
    assert_ne!(fs::read(&b).unwrap(), fixture());

    fs::remove_file(&b).unwrap();
    if xattr::set(&a, "user.all-strip-test", b"kept").is_ok() {
        let o = all_strip(&[Path::new("-o"), &respelt, &a]);
        assert!(o.status.success(), "{}", stderr(&o));
        assert_ne!(fs::read(&a).unwrap(), fixture());
        assert_eq!(
            xattr::get(&a, "user.all-strip-test").unwrap().as_deref(),
            Some(&b"kept"[..])
        );
    }
    let _ = fs::remove_dir_all(&d);
}

/// Extended attributes of a file without write permission stay, too: they are copied before
/// the copy loses its write permission.
#[cfg(unix)]
#[test]
fn extended_attributes_of_read_only_files_are_kept() {
    let d = scratch("xattr-ro");
    let f = d.join("bin");
    fs::write(&f, fixture()).unwrap();
    if xattr::set(&f, "user.all-strip-test", b"kept").is_err() {
        eprintln!("file system without user extended attributes; skipping");
        return;
    }
    fs::set_permissions(&f, fs::Permissions::from_mode(0o555)).unwrap();
    let o = all_strip(&[&f]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).is_empty(), "{}", stderr(&o));
    assert_ne!(fs::read(&f).unwrap(), fixture());
    assert_eq!(fs::metadata(&f).unwrap().mode() & 0o7777, 0o555);
    assert_eq!(
        xattr::get(&f, "user.all-strip-test").unwrap().as_deref(),
        Some(&b"kept"[..])
    );
    let _ = fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn symlink_target_is_stripped() {
    let d = scratch("symlink");
    let (real, link) = (d.join("real"), d.join("link"));
    fs::write(&real, fixture()).unwrap();
    std::os::unix::fs::symlink("real", &link).unwrap();
    assert!(all_strip(&[&link]).status.success());
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_ne!(
        fs::read(&real).unwrap(),
        fixture(),
        "the target was not stripped"
    );
    let _ = fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn hard_links_are_not_split() {
    let d = scratch("hardlink");
    let (a, b) = (d.join("a"), d.join("b"));
    fs::write(&a, fixture()).unwrap();
    fs::hard_link(&a, &b).unwrap();
    let out = all_strip(&[&a]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("hard links"));
    assert_eq!(fs::read(&a).unwrap(), fixture());
    assert_eq!(
        fs::metadata(&a).unwrap().ino(),
        fs::metadata(&b).unwrap().ino()
    );
    // --output is fine.
    let o = d.join("out");
    let status = Command::new(env!("CARGO_BIN_EXE_astrip"))
        .args(["-q", "-o"])
        .arg(&o)
        .arg(&a)
        .status()
        .unwrap();
    assert!(status.success());
    let _ = fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn extended_attributes_are_kept() {
    let d = scratch("xattr");
    let f = d.join("bin");
    fs::write(&f, fixture()).unwrap();
    if xattr::set(&f, "user.all-strip-test", b"kept").is_err() {
        skip("file system without user extended attributes");
        return;
    }
    assert!(all_strip(&[&f]).status.success());
    assert_ne!(fs::read(&f).unwrap(), fixture());
    assert_eq!(
        xattr::get(&f, "user.all-strip-test").unwrap().as_deref(),
        Some(&b"kept"[..])
    );
    let _ = fs::remove_dir_all(&d);
}

/// Owner and set-user-ID bit (needs root, as in the Docker test job).
#[cfg(unix)]
#[test]
fn owner_and_mode_are_kept() {
    let d = scratch("owner");
    let f = d.join("bin");
    fs::write(&f, fixture()).unwrap();
    if fs::metadata(&f).unwrap().uid() != 0 {
        skip("not root");
        return;
    }
    std::os::unix::fs::chown(&f, Some(65534), Some(65534)).unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o4750)).unwrap();
    assert!(all_strip(&[&f]).status.success());
    let m = fs::metadata(&f).unwrap();
    assert_ne!(fs::read(&f).unwrap(), fixture());
    assert_eq!((m.uid(), m.gid()), (65534, 65534));
    assert_eq!(m.permissions().mode() & 0o7777, 0o4750);
    let _ = fs::remove_dir_all(&d);
}

/// Alternate data streams for a test: the Mark of the Web (the `Zone.Identifier` stream of a
/// downloaded file, which makes SmartScreen warn before running it), arbitrary bytes, and an
/// empty stream.
#[cfg(windows)]
const STREAMS: [(&str, &[u8]); 3] = [
    ("Zone.Identifier", b"[ZoneTransfer]\r\nZoneId=3\r\n"),
    ("all-strip-test", &[0, 1, 2, 0xff]),
    ("empty", &[]),
];

#[cfg(windows)]
fn stream(file: &Path, name: &str) -> PathBuf {
    let mut s = file.as_os_str().to_owned();
    s.push(format!(":{name}"));
    PathBuf::from(s)
}

/// Writes the fixture to `file` with `STREAMS`; false on a file system without streams.
#[cfg(windows)]
fn with_streams(file: &Path) -> bool {
    fs::write(file, fixture()).unwrap();
    STREAMS
        .iter()
        .all(|(name, value)| fs::write(stream(file, name), value).is_ok())
}

/// The streams of `file` that differ from `STREAMS`.
#[cfg(windows)]
fn missing_streams(file: &Path) -> Vec<&'static str> {
    STREAMS
        .iter()
        .filter(|(name, value)| fs::read(stream(file, name)).ok().as_deref() != Some(*value))
        .map(|(name, _)| *name)
        .collect()
}

/// Alternate data streams stay in place, like extended attributes on Unix.
#[cfg(windows)]
#[test]
fn alternate_data_streams_are_kept() {
    let d = scratch("win-ads");
    let f = d.join("hello.exe");
    if !with_streams(&f) {
        skip("file system without alternate data streams");
        let _ = fs::remove_dir_all(&d);
        return;
    }
    let out = all_strip(&[&f]);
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
#[cfg(windows)]
#[test]
fn alternate_data_streams_carry_over_to_the_output() {
    let d = scratch("win-ads-output");
    let (f, o) = (d.join("hello.exe"), d.join("out.exe"));
    if !with_streams(&f) {
        skip("file system without alternate data streams");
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
