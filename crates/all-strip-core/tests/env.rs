//! Detecting the environment a file is built for.

mod common;

use all_strip_core::Preset;
use common::*;

fn env(d: &[u8]) -> Option<String> {
    let (_, report) = strip_with(d, &preset(Preset::Minimal));
    report.env.map(|e| e.to_string())
}

#[test]
fn environment_is_detected() {
    for (f, want) in [
        ("elf/hello", "linux-glibc"),
        ("elf/standalone-static", "linux-glibc"),
        ("elf/standalone-ppc64be", "linux-glibc"),
        ("elf/gohello", "static"),
        ("elf/musl-hello", "linux-musl"),
        ("elf/musl-static", "static"),
        // Needs plain "libc.so", which musl and Android both use.
        ("elf/musl-libfix.so", "unknown"),
        ("elf/android-hello-aarch64", "android-24"),
        ("elf/android-libfix-aarch64.so", "android-21"),
        ("elf/android35-exc-aarch64", "android-35"),
        ("pe/hello.exe", "windows"),
        // The GUI subsystem: no different from the console one.
        ("pe/msvc-fix.dll", "windows"),
        ("pe/standalone-i686.exe", "windows"),
        ("macho/hello-x86_64", "macos-11.7.1"),
        ("macho/gohello-arm64", "macos-11.0"),
        ("macho/libfix-aarch64.dylib", "macos-11.7.1"),
        ("macho/standalone-fat", "macos-11.7.1"),
    ] {
        assert_eq!(env(&fixture(f)).as_deref(), Some(want), "{f}");
    }
}

#[test]
fn windows_subsystems() {
    let exe = fixture("pe/hello.exe");
    for (subsystem, want) in [
        (1, "windows-native"),
        (9, "windows-ce"),
        (10, "efi"),
        (11, "efi"),
        (12, "efi"),
        (13, "efi"),
        (14, "xbox"),
        (16, "windows-boot"),
        (0, "unknown"),
        (7, "unknown"),
    ] {
        assert_eq!(
            env(&set_subsystem(&exe, subsystem)).as_deref(),
            Some(want),
            "{subsystem}"
        );
    }
}

#[test]
fn apple_platforms() {
    let exe = fixture("macho/hello-aarch64");
    for (platform, minos, want) in [
        (2, 0x0011_0400, "ios-17.4"),
        (3, 0x0011_0000, "tvos-17.0"),
        (4, 0x000a_0000, "watchos-10.0"),
        (6, 0x000e_0000, "maccatalyst-14.0"),
        (7, 0x0011_0000, "ios-simulator-17.0"),
        (10, 0x0014_0000, "driverkit-20.0"),
        (11, 0x0001_0000, "visionos-1.0"),
        (12, 0x0002_0000, "visionos-simulator-2.0"),
        (1, 0, "macos"),
        (99, 0x0001_0000, "unknown"),
    ] {
        assert_eq!(
            env(&set_platform(&exe, platform, minos)).as_deref(),
            Some(want),
            "{platform}"
        );
    }
}

/// The slices of a fat file are merged: the same platform keeps the lowest minimum version,
/// different platforms make it unknown.
#[test]
fn fat_slices_are_merged() {
    let (x86, arm) = (
        fixture("macho/hello-x86_64"),
        fixture("macho/hello-aarch64"),
    );
    let older = set_platform(&arm, 1, 0x000b_0000);
    assert_eq!(env(&fat(&[&x86, &older])).as_deref(), Some("macos-11.0"));
    let ios = set_platform(&arm, 2, 0x000b_0701);
    assert_eq!(env(&fat(&[&x86, &ios])).as_deref(), Some("unknown"));
}
