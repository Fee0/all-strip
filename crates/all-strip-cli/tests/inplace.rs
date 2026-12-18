//! In-place stripping keeps what the file is: a symlink's target is stripped, hard links are
//! not split, and owner, mode and extended attributes stay.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

mod common;

use common::{fixtures_dir, scratch};

fn fixture() -> Vec<u8> {
    fs::read(fixtures_dir().join("bin/elf/hello")).unwrap()
}

fn all_strip(args: &[&Path]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_all-strip"))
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
    let status = Command::new(env!("CARGO_BIN_EXE_all-strip"))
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
    if xattr::set(&f, "user.all-strip-test", b"kept").is_err() {
        eprintln!("file system without user extended attributes; skipping");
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
    assert!(all_strip(&[&f]).status.success());
    let m = fs::metadata(&f).unwrap();
    assert_ne!(fs::read(&f).unwrap(), fixture());
    assert_eq!((m.uid(), m.gid()), (65534, 65534));
    assert_eq!(m.permissions().mode() & 0o7777, 0o4750);
    let _ = fs::remove_dir_all(&d);
}
