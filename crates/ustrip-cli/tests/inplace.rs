//! In-place stripping keeps what the file is: a symlink's target is stripped, hard links are
//! not split, and owner, mode and extended attributes stay.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture() -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin/elf/hello"))
        .unwrap()
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ustrip-inplace-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn ustrip(args: &[&Path]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ustrip"))
        .arg("-q")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn symlink_target_is_stripped() {
    let d = scratch("symlink");
    let (real, link) = (d.join("real"), d.join("link"));
    fs::write(&real, fixture()).unwrap();
    std::os::unix::fs::symlink("real", &link).unwrap();
    assert!(ustrip(&[&link]).status.success());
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

#[test]
fn hard_links_are_not_split() {
    let d = scratch("hardlink");
    let (a, b) = (d.join("a"), d.join("b"));
    fs::write(&a, fixture()).unwrap();
    fs::hard_link(&a, &b).unwrap();
    let out = ustrip(&[&a]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("hard links"));
    assert_eq!(fs::read(&a).unwrap(), fixture());
    assert_eq!(
        fs::metadata(&a).unwrap().ino(),
        fs::metadata(&b).unwrap().ino()
    );
    // --output is fine.
    let o = d.join("out");
    let status = Command::new(env!("CARGO_BIN_EXE_ustrip"))
        .args(["-q", "-o"])
        .arg(&o)
        .arg(&a)
        .status()
        .unwrap();
    assert!(status.success());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn extended_attributes_are_kept() {
    let d = scratch("xattr");
    let f = d.join("bin");
    fs::write(&f, fixture()).unwrap();
    if xattr::set(&f, "user.ustrip-test", b"kept").is_err() {
        eprintln!("file system without user extended attributes; skipping");
        return;
    }
    assert!(ustrip(&[&f]).status.success());
    assert_ne!(fs::read(&f).unwrap(), fixture());
    assert_eq!(
        xattr::get(&f, "user.ustrip-test").unwrap().as_deref(),
        Some(&b"kept"[..])
    );
    let _ = fs::remove_dir_all(&d);
}

/// Owner and set-user-ID bit (needs root, as in the Docker test container).
#[test]
fn owner_and_mode_are_kept() {
    let d = scratch("owner");
    let f = d.join("bin");
    fs::write(&f, fixture()).unwrap();
    if fs::metadata(&f).unwrap().uid() != 0 {
        eprintln!("not root; skipping");
        return;
    }
    std::os::unix::fs::chown(&f, Some(65534), Some(65534)).unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o4750)).unwrap();
    assert!(ustrip(&[&f]).status.success());
    let m = fs::metadata(&f).unwrap();
    assert_ne!(fs::read(&f).unwrap(), fixture());
    assert_eq!((m.uid(), m.gid()), (65534, 65534));
    assert_eq!(m.permissions().mode() & 0o7777, 0o4750);
    let _ = fs::remove_dir_all(&d);
}
