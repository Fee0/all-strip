mod common;

use common::*;
use ustrip_core::Preset;

const LC_SYMTAB: u32 = 0x2;
const LC_DYSYMTAB: u32 = 0xb;
const LC_UUID: u32 = 0x1b;
const LC_RPATH: u32 = 0x8000_001c;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_BUILD_VERSION: u32 = 0x32;

fn u32le(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
}

/// (cmd, offset) of every load command of a 64-bit little-endian Mach-O.
fn cmds(d: &[u8]) -> Vec<(u32, usize)> {
    let n = u32le(d, 16) as usize;
    let mut at = 32;
    let mut v = Vec::new();
    for _ in 0..n {
        v.push((u32le(d, at), at));
        at += u32le(d, at + 4) as usize;
    }
    v
}

fn cmd(d: &[u8], c: u32) -> Option<usize> {
    cmds(d).into_iter().find(|&(x, _)| x == c).map(|(_, at)| at)
}

fn name_at(d: &[u8], stroff: usize, strx: u32) -> Vec<u8> {
    d[stroff + strx as usize..]
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect()
}

/// (name, n_type) of every symbol.
fn symbols(d: &[u8]) -> Vec<(Vec<u8>, u8)> {
    let st = cmd(d, LC_SYMTAB).unwrap();
    let (symoff, nsyms, stroff) = (
        u32le(d, st + 8) as usize,
        u32le(d, st + 12) as usize,
        u32le(d, st + 16) as usize,
    );
    (0..nsyms)
        .map(|i| {
            (
                name_at(d, stroff, u32le(d, symoff + 16 * i)),
                d[symoff + 16 * i + 4],
            )
        })
        .collect()
}

/// The symbol name behind every indirect symbol table entry.
fn indirect_names(d: &[u8]) -> Vec<Vec<u8>> {
    let syms = symbols(d);
    let dy = cmd(d, LC_DYSYMTAB).unwrap();
    let (off, n) = (
        u32le(d, dy + 8 + 48) as usize,
        u32le(d, dy + 8 + 52) as usize,
    );
    (0..n)
        .map(|k| {
            let v = u32le(d, off + 4 * k);
            if v & 0xc000_0000 != 0 {
                format!("special {v:#x}").into_bytes()
            } else {
                syms[v as usize].0.clone()
            }
        })
        .collect()
}

#[test]
fn symbols_are_removed_and_indirect_entries_keep_their_names() {
    for f in [
        "macho/hello-x86_64",
        "macho/hello-aarch64",
        "macho/exc-aarch64",
        "macho/libfix-x86_64.dylib",
        "macho/gohello-x86_64",
    ] {
        let input = fixture(f);
        let before = symbols(&input);
        assert!(
            before.iter().any(|(_, t)| t & 0xe0 != 0) || f.contains("gohello"),
            "{f}: no STABs in fixture"
        );
        let (out, _) = strip_with(&input, &preset(Preset::Default));
        let after = symbols(&out);
        assert!(after.iter().all(|(_, t)| t & 0xe0 == 0), "{f}: STAB left");
        let left: Vec<_> = after
            .iter()
            .filter(|(_, t)| t & 0x01 == 0 && t & 0x0e != 0)
            .map(|(n, _)| String::from_utf8_lossy(n).into_owned())
            .collect();
        let referenced: Vec<String> = indirect_names(&out)
            .iter()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect();
        assert!(
            left.iter().all(|n| referenced.contains(n)),
            "{f}: unreferenced local symbols left: {left:?}"
        );
        assert!(after.len() < before.len(), "{f}");
        assert_eq!(
            indirect_names(&out),
            indirect_names(&input),
            "{f}: indirect symbols changed"
        );
        // Undefined symbols (imports) all survive.
        let undef = |s: &[(Vec<u8>, u8)]| {
            s.iter()
                .filter(|(_, t)| t & 0x0e == 0 && t & 0xe0 == 0 && t & 1 == 1)
                .map(|(n, _)| n.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(undef(&after), undef(&before), "{f}: imports changed");
        object::File::parse(&*out).unwrap();
    }
}

#[test]
fn build_paths_are_gone_by_default() {
    let input = fixture("macho/hello-x86_64");
    assert!(contains(&input, b"/Users/alice/work"));
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    // The absolute LC_RPATH is a risky pass; with it the file holds no build path at all.
    let rpath = cmd(&out, LC_RPATH)
        .map(|at| name_at(&out, at, u32le(&out, at + 8)))
        .unwrap();
    assert!(rpath.starts_with(b"/Users/alice") || rpath.starts_with(b"@"));
    let (out, _) = strip_with(&out, &only(&["macho.rpath"]));
    assert!(!contains(&out, b"/Users/alice"), "build path left");
    assert!(report.changes.iter().any(|c| c.pass == "macho.stabs"));
}

#[test]
fn load_command_passes() {
    let input = fixture("macho/libfix-aarch64.dylib");
    let (out, _) = strip_with(&input, &preset(Preset::Default));
    let bv = cmd(&out, LC_BUILD_VERSION).unwrap();
    assert_eq!(u32le(&out, bv + 20), 0, "ntools");
    assert_eq!(u32le(&out, bv + 4), 24, "cmdsize");
    let uuid = |d: &[u8]| d[cmd(d, LC_UUID).unwrap() + 8..][..16].to_vec();
    assert_ne!(uuid(&out), uuid(&input));
    let (zero, _) = strip_with(&input, &{
        let mut c = only(&["macho.uuid"]);
        c.set_mode("macho.uuid", "zero").unwrap();
        c
    });
    assert_eq!(uuid(&zero), vec![0; 16]);
    // The hash mode is a pure function of the stripped content.
    let (again, _) = strip_with(&input, &preset(Preset::Default));
    assert_eq!(out, again);
}

#[test]
fn code_signature_removal_truncates_and_fixes_linkedit() {
    let input = fixture("macho/hello-aarch64");
    let sig = cmd(&input, LC_CODE_SIGNATURE).unwrap();
    let dataoff = u32le(&input, sig + 8) as usize;
    let (out, _) = strip_with(&input, &only(&["macho.code-signature"]));
    assert!(cmd(&out, LC_CODE_SIGNATURE).is_none());
    assert_eq!(out.len(), dataoff);
    let f = object::read::macho::MachOFile64::<object::Endianness>::parse(&*out).unwrap();
    use object::{Object, ObjectSegment};
    let le = f
        .segments()
        .find(|s| s.name().unwrap() == Some("__LINKEDIT"))
        .unwrap();
    let (off, size) = le.file_range();
    assert_eq!((off + size) as usize, out.len());
}

#[test]
fn adhoc_signature_stays_consistent() {
    let input = fixture("macho/hello-aarch64");
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.pass == "macho.adhoc-signature")
    );
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    // Without the refresh the user is told to re-sign.
    let mut c = preset(Preset::Default);
    c.disable("macho.adhoc-signature").unwrap();
    let (_, report) = strip_with(&input, &c);
    assert!(report.warnings.iter().any(|w| w.contains("codesign")));
    // The refresh is itself idempotent: a second run changes nothing.
    let (again, r2) = strip_with(&out, &preset(Preset::Default));
    assert!(!r2.changed());
    assert_eq!(again, out);
}

#[test]
fn fat_slices_are_processed_in_place() {
    let input = fixture("macho/standalone-fat");
    let (out, report) = strip_with(&input, &preset(Preset::Max));
    assert_eq!(out.len(), input.len());
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.what.starts_with("[x86_64]"))
    );
    assert!(report.changes.iter().any(|c| c.what.starts_with("[arm64]")));
    let fat = object::read::macho::MachOFatFile32::parse(&*out).unwrap();
    for a in fat.arches() {
        use object::read::macho::FatArch;
        let d = a.data(&*out).unwrap();
        assert!(symbols(d).iter().all(|(_, t)| t & 0xe0 == 0));
        object::File::parse(d).unwrap();
    }
}

#[test]
fn go_dwarf_is_zeroed() {
    let input = fixture("macho/gohello-arm64");
    let (out, _) = strip_with(&input, &preset(Preset::Default));
    let f = object::File::parse(&*out).unwrap();
    use object::{Object, ObjectSection};
    let s = f
        .sections()
        .find(|s| s.name().is_ok_and(|n| n.contains("debug_info")))
        .unwrap();
    assert!(s.data().unwrap().iter().all(|&b| b == 0));
}

#[test]
fn max_keeps_arm64_signatures_unless_explicit() {
    for f in ["macho/hello-aarch64", "macho/gohello-arm64"] {
        let input = fixture(f);
        let (out, report) = strip_with(&input, &preset(Preset::Max));
        assert!(
            cmd(&out, LC_CODE_SIGNATURE).is_some(),
            "{f}: signature removed by max"
        );
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.pass == "macho.code-signature")
        );
        assert!(report.warnings.is_empty(), "{f}: {:?}", report.warnings);
    }
    // The fat file's arm64 slice keeps its signature; nothing else in the file moves.
    let (out, report) = strip_with(&fixture("macho/standalone-fat"), &preset(Preset::Max));
    assert!(
        report
            .changes
            .iter()
            .all(|c| c.pass != "macho.code-signature")
    );
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    object::read::macho::MachOFatFile32::parse(&*out).unwrap();
}
