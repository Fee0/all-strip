mod common;

use all_strip_core::Preset;
use common::*;

const LC_SYMTAB: u32 = 0x2;
const LC_DYSYMTAB: u32 = 0xb;
const LC_ID_DYLIB: u32 = 0xd;
const LC_UUID: u32 = 0x1b;
const LC_RPATH: u32 = 0x8000_001c;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_BUILD_VERSION: u32 = 0x32;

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

/// PyInstaller appends its archive to a macOS executable and extends the string table and
/// `__LINKEDIT` over it, so that codesign accepts the file. The bootloader reads it back from
/// its own file.
#[test]
fn data_after_the_last_symbol_name_survives() {
    let mut d = fixture("macho/hello-x86_64");
    assert!(cmd(&d, LC_CODE_SIGNATURE).is_none(), "fixture is signed");
    let st = cmd(&d, LC_SYMTAB).unwrap();
    let stroff = u32le(&d, st + 16) as usize;
    assert_eq!(
        stroff + u32le(&d, st + 20) as usize,
        d.len(),
        "strings not last"
    );
    let payload: Vec<u8> = b"MEI\x0c\x0b\x0a\x0b\x0e"
        .iter()
        .copied()
        .chain((0..4096).map(|i| (i % 251) as u8))
        .collect();
    d.extend_from_slice(&payload);
    let strsize = (d.len() - stroff) as u32;
    set_u32le(&mut d, st + 20, strsize);
    let le = cmds(&d)
        .into_iter()
        .find(|&(c, at)| c == 0x19 && d[at + 8..at + 18] == *b"__LINKEDIT")
        .unwrap()
        .1;
    let filesize = (d.len() as u64 - u64le(&d, le + 40)).to_le_bytes();
    d[le + 48..le + 56].copy_from_slice(&filesize);
    let vmsize = (u64::from_le_bytes(filesize) + 0xfff) & !0xfff;
    d[le + 32..le + 40].copy_from_slice(&vmsize.to_le_bytes());

    let (out, report) = strip_with(&d, &preset(Preset::Max));
    assert!(report.changes.iter().any(|c| c.pass == "macho.stabs"));
    assert!(out.ends_with(&payload), "payload changed");
    let st = cmd(&out, LC_SYMTAB).unwrap();
    assert_eq!(
        u32le(&out, st + 16) as usize + u32le(&out, st + 20) as usize,
        out.len(),
        "the string table no longer covers the payload"
    );
    assert!(
        report
            .residue
            .iter()
            .any(|r| r.what.contains("after the last symbol name"))
    );
    object::File::parse(&*out).unwrap();
}

/// A segment without sections (packers write `__TEXT` that way) bounds the header padding: its
/// contents start at its file offset.
#[test]
fn header_padding_stops_at_a_segment_without_sections() {
    let input = fixture("macho/hello-x86_64");
    let text = cmds(&input)
        .into_iter()
        .find(|&(c, at)| c == 0x19 && input[at + 8..at + 14] == *b"__TEXT")
        .unwrap()
        .1;
    // The first section of __TEXT, before its headers are dropped from the count.
    let (off, size) = (
        u32le(&input, text + 72 + 48) as usize,
        u64le(&input, text + 72 + 40) as usize,
    );
    let mut d = input.clone();
    set_u32le(&mut d, text + 64, 0);
    let (out, _) = strip_with(&d, &preset(Preset::Max));
    assert_eq!(out[off..off + size], input[off..off + size], "code zeroed");
}

/// A zippered library has a second LC_BUILD_VERSION, for Mac Catalyst.
#[test]
fn every_build_version_loses_its_tools() {
    let mut d = fixture("macho/hello-x86_64");
    // Turn a 32-byte LC_RPATH into LC_BUILD_VERSION { macCatalyst, ntools 1 }.
    let at = cmds(&d)
        .into_iter()
        .find(|&(c, at)| c == LC_RPATH && u32le(&d, at + 4) == 32)
        .unwrap()
        .1;
    for (k, v) in [
        LC_BUILD_VERSION,
        32,
        6,
        0x000e_0000,
        0x000e_0000,
        1,
        3,
        0x0352_0000,
    ]
    .into_iter()
    .enumerate()
    {
        set_u32le(&mut d, at + 4 * k, v);
    }
    let versions = |d: &[u8]| -> Vec<u32> {
        cmds(d)
            .into_iter()
            .filter(|&(c, _)| c == LC_BUILD_VERSION)
            .map(|(_, at)| u32le(d, at + 20))
            .collect()
    };
    assert_eq!(versions(&d).len(), 2);
    assert!(versions(&d).iter().all(|&n| n > 0));
    let (out, _) = strip_with(&d, &preset(Preset::Default));
    assert_eq!(versions(&out), vec![0, 0]);
}

/// Swift programs find `@rpath/libswiftCore.dylib` through `/usr/lib/swift`.
#[test]
fn system_rpaths_stay() {
    let mut d = fixture("macho/hello-x86_64");
    let at = cmds(&d)
        .into_iter()
        .find(|&(c, at)| c == LC_RPATH && u32le(&d, at + 4) == 32)
        .unwrap()
        .1;
    let name = u32le(&d, at + 8) as usize;
    d[at + name..at + 32].fill(0);
    d[at + name..at + name + 14].copy_from_slice(b"/usr/lib/swift");
    let rpaths = |d: &[u8]| -> Vec<Vec<u8>> {
        cmds(d)
            .into_iter()
            .filter(|&(c, _)| c == LC_RPATH)
            .map(|(_, at)| name_at(d, at, u32le(d, at + 8)))
            .collect()
    };
    assert!(rpaths(&d).iter().any(|r| r.starts_with(b"/Users/")));
    let (out, _) = strip_with(&d, &only(&["macho.rpath"]));
    assert_eq!(rpaths(&out), vec![b"/usr/lib/swift".to_vec()]);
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

/// (cmd, name) of every dylib command (`LC_ID_DYLIB` and the loads).
fn dylibs(d: &[u8]) -> Vec<(u32, Vec<u8>)> {
    cmds(d)
        .into_iter()
        .filter(|(c, _)| DYLIB_CMDS.contains(c))
        .map(|(c, at)| (c, lc_name(d, at)))
        .collect()
}

fn id_name(d: &[u8]) -> Vec<u8> {
    lc_name(d, cmd(d, LC_ID_DYLIB).unwrap())
}

#[test]
fn install_name_is_rewritten_to_rpath() {
    let lib = rename_dylib(
        &fixture("macho/libfix-x86_64.dylib"),
        b"@rpath/libfix.dylib",
        b"/Users/al/libfix.dylib",
    );
    // Risky (dyld also matches requests against install names): enabled on top of default.
    let mut on = preset(Preset::Default);
    on.enable("macho.install-name").unwrap();
    let (out, report) = strip_with(&lib, &on);
    assert_eq!(id_name(&out), b"@rpath/libfix.dylib");
    assert!(!contains(&out, b"/Users/al/"), "old install name left");
    let at = cmd(&out, LC_ID_DYLIB).unwrap();
    assert_eq!(u32le(&out, at + 4), 48, "cmdsize: 24 + name rounded to 8");
    assert_eq!(u32le(&out, at + 8), 24, "name offset");
    let lib_at = cmd(&lib, LC_ID_DYLIB).unwrap();
    assert_eq!(
        &out[at + 16..at + 24],
        &lib[lib_at + 16..lib_at + 24],
        "versions kept"
    );
    assert!(report.changes.iter().any(|c| c.pass == "macho.install-name"
        && c.what == "install name /Users/al/libfix.dylib -> @rpath/libfix.dylib"));
    object::File::parse(&*out).unwrap();
    // A second run finds nothing left to do.
    let (_, again) = strip_with(&out, &only(&["macho.install-name"]));
    assert!(!again.changed());

    // Off by default: reported as kept.
    let (out, report) = strip_with(&lib, &preset(Preset::Default));
    assert_eq!(id_name(&out), b"/Users/al/libfix.dylib");
    assert!(
        report
            .residue
            .iter()
            .any(|r| r.what == "install name /Users/al/libfix.dylib"
                && r.why.contains("enable macho.install-name"))
    );
}

/// arm64 slices keep a valid ad-hoc signature after the rename, and each slice of a fat file
/// is renamed on its own.
#[test]
fn install_name_in_signed_and_fat_files() {
    let home = |f: &str| {
        rename_dylib(
            &fixture(f),
            b"@rpath/libfix.dylib",
            b"/Users/al/libfix.dylib",
        )
    };
    let mut on = preset(Preset::Default);
    on.enable("macho.install-name").unwrap();
    let arm = home("macho/libfix-aarch64.dylib");
    let (out, report) = strip_with(&arm, &on);
    assert_eq!(id_name(&out), b"@rpath/libfix.dylib");
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.pass == "macho.adhoc-signature")
    );
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    // The refreshed signature already matches: a second run changes nothing.
    let (again, r2) = strip_with(&out, &on);
    assert!(!r2.changed(), "{:?}", r2.changes);
    assert_eq!(again, out);

    let input = fat(&[&home("macho/libfix-x86_64.dylib"), &arm]);
    let (out, report) = strip_with(&input, &on);
    assert_eq!(out.len(), input.len());
    for arch in ["[x86_64] ", "[arm64] "] {
        assert!(
            report
                .changes
                .iter()
                .any(|c| c.pass == "macho.install-name" && c.what.starts_with(arch)),
            "{arch}"
        );
    }
    let fat = object::read::macho::MachOFatFile32::parse(&*out).unwrap();
    for a in fat.arches() {
        use object::read::macho::FatArch;
        assert_eq!(id_name(a.data(&*out).unwrap()), b"@rpath/libfix.dylib");
    }
}

#[test]
fn install_name_edge_cases() {
    let lib = fixture("macho/libfix-x86_64.dylib");
    let run = |name: &[u8]| {
        let (out, report) = strip_with(
            &rename_dylib(&lib, b"@rpath/libfix.dylib", name),
            &only(&["macho.install-name"]),
        );
        (id_name(&out), report)
    };
    // Frameworks keep their bundle layout below the rpath.
    let (name, _) = run(b"/Users/al/F.framework/F");
    assert_eq!(name, b"@rpath/F.framework/F");
    // System libraries and names already relative are left alone.
    for keep in [&b"/usr/lib/libfix.dylib"[..], b"@loader_path/fix.dylib"] {
        let (name, report) = run(keep);
        assert_eq!(name, keep);
        assert!(!report.changed());
    }
    // A short absolute name whose rewrite would not fit is skipped, not grown.
    let (name, report) = run(b"/a/libfix.dylib");
    assert_eq!(name, b"/a/libfix.dylib");
    assert!(report.skipped.iter().any(
        |s| s.pass == "macho.install-name" && s.reason.contains("longer than the load command")
    ));
}

#[test]
fn dependency_paths_are_rewritten_only_when_enabled() {
    let input = rename_dylib(
        &fixture("macho/hello-x86_64"),
        b"@rpath/libfix.dylib",
        b"/Users/al/libfix.dylib",
    );
    let before = dylibs(&input);
    // Risky: off by default, and reported as kept.
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    assert_eq!(dylibs(&out), before);
    assert!(
        report
            .residue
            .iter()
            .any(|r| r.what == "dependency /Users/al/libfix.dylib")
    );

    // Only the home-directory dependency changes; libSystem stays.
    let (out, _) = strip_with(&input, &only(&["macho.dylib-paths"]));
    let after = dylibs(&out);
    assert_eq!(after.len(), before.len());
    for ((c0, n0), (c1, n1)) in before.iter().zip(&after) {
        assert_eq!(c0, c1);
        if n0.starts_with(b"/Users/") {
            assert_eq!(n1, b"@rpath/libfix.dylib");
        } else {
            assert_eq!(n1, n0, "{}", String::from_utf8_lossy(n0));
        }
    }
    object::File::parse(&*out).unwrap();

    // loader-path: the libSystem command has room for the longer name, the libfix one has not
    // and is skipped.
    let system = before
        .iter()
        .find(|(_, n)| n.starts_with(b"/usr/lib/"))
        .unwrap()
        .1
        .clone();
    let mut c = only(&["macho.dylib-paths"]);
    c.set_mode("macho.dylib-paths", "loader-path").unwrap();
    let (out, report) = strip_with(
        &rename_dylib(&input, &system, b"/Users/al/libSystem.B.dylib"),
        &c,
    );
    let names: Vec<_> = dylibs(&out).into_iter().map(|(_, n)| n).collect();
    assert!(names.contains(&b"@loader_path/libSystem.B.dylib".to_vec()));
    assert!(names.contains(&b"/Users/al/libfix.dylib".to_vec()));
    assert!(report.skipped.iter().any(|s| s.reason
        == "dependency /Users/al/libfix.dylib: @loader_path/libfix.dylib is longer than the load command"));

    // Two home-directory dependencies with the same file name: the second is skipped.
    let twice = rename_dylib(&input, &system, b"/Users/al/x/libfix.dylib");
    let (out, report) = strip_with(&twice, &only(&["macho.dylib-paths"]));
    let names: Vec<_> = dylibs(&out).into_iter().map(|(_, n)| n).collect();
    assert!(names.contains(&b"@rpath/libfix.dylib".to_vec()));
    assert_eq!(
        names.iter().filter(|n| n.starts_with(b"/Users/")).count(),
        1
    );
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.reason.contains("is already loaded"))
    );

    // max with every rpath removed: an executable could not resolve @rpath/, so the pass
    // declines unless forced.
    let mut max = preset(Preset::Max);
    max.set_mode("macho.rpath", "remove").unwrap();
    let (out, report) = strip_with(&input, &max);
    assert!(cmd(&out, LC_RPATH).is_none());
    assert!(
        dylibs(&out)
            .iter()
            .any(|(_, n)| n == b"/Users/al/libfix.dylib")
    );
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.pass == "macho.dylib-paths" && s.reason.contains("no LC_RPATH"))
    );
    max.force("macho.dylib-paths").unwrap();
    let (out, _) = strip_with(&input, &max);
    assert!(
        dylibs(&out)
            .iter()
            .any(|(_, n)| n == b"@rpath/libfix.dylib")
    );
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

/// A 64-bit little-endian Mach-O with its load command number `from` moved to number `to`.
fn move_cmd(d: &[u8], from: usize, to: usize) -> Vec<u8> {
    let mut list: Vec<Vec<u8>> = cmds(d)
        .into_iter()
        .map(|(_, at)| d[at..at + u32le(d, at + 4) as usize].to_vec())
        .collect();
    let moved = list.remove(from);
    list.insert(to, moved);
    let mut out = d.to_vec();
    let area = list.concat();
    out[32..32 + area.len()].copy_from_slice(&area);
    out
}

/// Commands removed ahead of __LINKEDIT by earlier passes must not make the signature removal
/// resize another segment (or panic on a shorter command).
#[test]
fn code_signature_removal_after_earlier_commands_are_removed() {
    const LC_SEGMENT_64: u32 = 0x19;
    let seg_at = |d: &[u8], name: &[u8]| {
        cmds(d).iter().position(|&(c, at)| {
            c == LC_SEGMENT_64 && d[at + 8..at + 24].split(|&b| b == 0).next() == Some(name)
        })
    };
    let segment = |d: &[u8], name: &[u8]| {
        let at = cmds(d)[seg_at(d, name).unwrap()].1;
        d[at..at + u32le(d, at + 4) as usize].to_vec()
    };
    let input = fixture("macho/hello-aarch64");
    // Also with __LINKEDIT first, so that a stale index lands on __PAGEZERO.
    let linkedit_first = move_cmd(&input, seg_at(&input, b"__LINKEDIT").unwrap(), 0);
    for base in [&input, &linkedit_first] {
        let linkedit = seg_at(base, b"__LINKEDIT").unwrap();
        for (c, pass) in [
            (0x26, "macho.function-starts"),
            (0x29, "macho.data-in-code"),
        ] {
            for to in 0..=linkedit {
                let from = cmds(base).iter().position(|&(x, _)| x == c).unwrap();
                let d = move_cmd(base, from, to);
                let dataoff = u32le(&d, cmd(&d, LC_CODE_SIGNATURE).unwrap() + 8) as usize;
                let (out, _) = strip_with(&d, &only(&[pass, "macho.code-signature"]));
                assert!(cmd(&out, LC_CODE_SIGNATURE).is_none(), "{pass} at {to}");
                assert_eq!(out.len(), dataoff, "{pass} at {to}");
                for name in [&b"__PAGEZERO"[..], b"__TEXT", b"__DATA_CONST", b"__DATA"] {
                    assert_eq!(segment(&out, name), segment(&d, name), "{pass} at {to}");
                }
                let le = segment(&out, b"__LINKEDIT");
                let (fileoff, filesize) = (u64le(&le, 40), u64le(&le, 48));
                assert_eq!((fileoff + filesize) as usize, out.len(), "{pass} at {to}");
                assert_eq!(u64le(&le, 32), filesize.next_multiple_of(0x4000));
            }
        }
    }
}

/// An export trie whose child points back at an ancestor is left alone, not walked forever.
#[test]
fn cyclic_export_trie_is_skipped() {
    let mut d = fixture("macho/hello-x86_64");
    let info = cmd(&d, 0x8000_0022).unwrap();
    let (off, size) = (u32le(&d, info + 40) as usize, u32le(&d, info + 44) as usize);
    // Root: one edge "_" to node 5; node 5: terminal, one edge "a" back to itself.
    let t = [0, 1, b'_', 0, 5, 2, 0, 0, 1, b'a', 0, 5];
    assert!(t.len() <= size);
    d[off..off + size].fill(0);
    d[off..off + t.len()].copy_from_slice(&t);
    let (out, report) = strip_with(&d, &preset(Preset::Max));
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.pass == "macho.exported-symbols"
                && s.reason == "export trie could not be parsed"),
        "{:?}",
        report.skipped
    );
    assert_eq!(&out[off..off + size], &d[off..off + size]);
    // The names left the symbol table but are still exported: the report says so.
    assert!(
        report
            .residue
            .iter()
            .any(|r| r.what == "exported symbol names (export trie)"),
        "{:?}",
        report.residue
    );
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

/// A universal static library, as `lipo` builds from `.a` files, is not supported rather than
/// malformed: a directory of build outputs often holds one next to the binaries.
#[test]
fn fat_static_library_is_unsupported() {
    let mut archive = b"!<arch>\n".to_vec();
    archive.resize(128, b' ');
    let input = fat(&[&archive, &archive]);
    match all_strip_core::strip(&input, &preset(Preset::Default)) {
        Err(all_strip_core::Error::Unsupported(why)) => {
            assert!(why.contains("static library"), "{why}")
        }
        other => panic!("expected Unsupported, got {:?}", other.map(|(_, r)| r)),
    }
}

/// Each slice of a fat file reports only its own runtimes.
#[test]
fn fat_slices_report_their_own_runtime_metadata() {
    let input = fat(&[
        &as_objc(&fixture("macho/hello-x86_64")),
        &fixture("macho/hello-aarch64"),
    ]);
    let (_, report) = strip_with(&input, &preset(Preset::Default));
    assert_eq!(report.kind, "Mach-O universal (x86_64, arm64)");
    assert_eq!(report.toolchains, ["objc"]);
    let objc: Vec<&str> = report
        .residue
        .iter()
        .filter(|r| r.what.contains("Objective-C"))
        .map(|r| r.what.as_str())
        .collect();
    assert_eq!(objc.len(), 1, "{objc:?}");
    assert!(objc[0].starts_with("[x86_64] "));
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
fn max_keeps_arm64_signatures_unless_forced() {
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

/// Checks an ad-hoc signature as the kernel does when it pages code in: every SHA-256 code
/// slot of every CodeDirectory matches its page. `None` without a CodeDirectory.
fn adhoc_valid(d: &[u8]) -> Option<bool> {
    use sha2::{Digest, Sha256};
    let be = |at: usize| u32::from_be_bytes(d[at..at + 4].try_into().unwrap());
    let lc = cmd(d, LC_CODE_SIGNATURE)?;
    let sig = u32le(d, lc + 8) as usize;
    if be(sig) != 0xfade_0cc0 {
        return None;
    }
    let mut found = false;
    for i in 0..be(sig + 8) as usize {
        let cd = sig + be(sig + 12 + 8 * i + 4) as usize;
        if be(cd) != 0xfade_0c02 || d[cd + 37] != 2 {
            continue;
        }
        found = true;
        let (hashes, slots, limit) = (
            be(cd + 16) as usize,
            be(cd + 28) as usize,
            be(cd + 32) as usize,
        );
        let (size, page) = (d[cd + 36] as usize, 1usize << d[cd + 39]);
        for k in 0..slots {
            let data = &d[k * page..((k + 1) * page).min(limit)];
            let want = &d[cd + hashes + k * size..cd + hashes + (k + 1) * size];
            if Sha256::digest(data).as_slice() != want {
                return Some(false);
            }
        }
    }
    found.then_some(true)
}

/// The ad-hoc signature all-strip refreshes covers everything every pass changed, function starts
/// and data in code included: checked page by page, on every signed fixture and slice.
#[test]
fn refreshed_adhoc_signatures_match_every_page() {
    let mut checked = 0;
    for f in [
        "macho/hello-aarch64",
        "macho/exc-aarch64",
        "macho/gohello-arm64",
        "macho/libfix-aarch64.dylib",
    ] {
        let input = fixture(f);
        let Some(true) = adhoc_valid(&input) else {
            continue;
        };
        // The check itself sees a changed byte.
        let mut bad = input.clone();
        bad[0x1000] ^= 1;
        assert_eq!(adhoc_valid(&bad), Some(false), "{f}");
        for p in [Preset::Minimal, Preset::Default, Preset::Max] {
            let (out, report) = strip_with(&input, &preset(p));
            assert_eq!(
                adhoc_valid(&out),
                Some(true),
                "{f} {p:?}: {:?}",
                report.changes
            );
            checked += 1;
        }
    }
    assert!(checked >= 6, "only {checked} signed cases");
}

/// What `codesign` does to an unsigned binary: an LC_CODE_SIGNATURE taken from the header
/// padding, a signature appended at a 16-byte boundary, and __LINKEDIT grown to cover it.
fn codesign(d: &[u8]) -> Option<Vec<u8>> {
    let mut out = d.to_vec();
    let (ncmds, sizeofcmds) = (u32le(&out, 16), u32le(&out, 20) as usize);
    let lc = 32 + sizeofcmds;
    // codesign needs room for the command, as here.
    if !out[lc..lc + 16].iter().all(|&b| b == 0) {
        return None;
    }
    out.resize(out.len().next_multiple_of(16), 0);
    let sig_at = out.len();
    let mut blob = Vec::new();
    blob.extend_from_slice(&0xfade_0cc0u32.to_be_bytes()); // SuperBlob, no entries
    blob.extend_from_slice(&0x200u32.to_be_bytes());
    blob.extend_from_slice(&0u32.to_be_bytes());
    blob.resize(0x200, 0);
    out.extend_from_slice(&blob);
    set_u32le(&mut out, lc, LC_CODE_SIGNATURE);
    set_u32le(&mut out, lc + 4, 16);
    set_u32le(&mut out, lc + 8, sig_at as u32);
    set_u32le(&mut out, lc + 12, blob.len() as u32);
    set_u32le(&mut out, 16, ncmds + 1);
    set_u32le(&mut out, 20, (sizeofcmds + 16) as u32);
    let (_, le) = cmds(&out)
        .into_iter()
        .find(|&(c, at)| c == 0x19 && out[at + 8..at + 18] == *b"__LINKEDIT")
        .unwrap();
    let fileoff = u64le(&out, le + 40);
    let filesize = out.len() as u64 - fileoff;
    out[le + 48..le + 56].copy_from_slice(&filesize.to_le_bytes());
    out[le + 32..le + 40].copy_from_slice(&filesize.next_multiple_of(0x1000).to_le_bytes());
    Some(out)
}

/// Build, strip, sign, strip again: the second run must leave the signed file alone (the
/// LC_UUID hash used to cover the signature's load command and the __LINKEDIT size).
#[test]
fn signing_after_stripping_is_stable() {
    let mut signed_any = 0;
    for f in [
        "macho/hello-x86_64",
        "macho/exc-x86_64",
        "macho/gohello-x86_64",
    ] {
        let (stripped, _) = strip_with(&fixture(f), &preset(Preset::Default));
        assert!(cmd(&stripped, LC_CODE_SIGNATURE).is_none(), "{f} is signed");
        // zig leaves no room after the load commands; codesign could not sign those either.
        let Some(signed) = codesign(&stripped) else {
            continue;
        };
        signed_any += 1;
        let (again, report) = strip_with(&signed, &preset(Preset::Default));
        assert!(!report.changed(), "{f}: {:?}", report.changes);
        assert_eq!(again, signed, "{f}");
    }
    assert!(signed_any > 0);
}

/// Truncated and oversized load commands must give an error, never a panic or an abort.
#[test]
fn malformed_load_commands_are_errors() {
    for f in [
        "macho/hello-x86_64",
        "macho/hello-aarch64",
        "macho/libfix-aarch64.dylib",
    ] {
        let input = fixture(f);
        let list = cmds(&input);
        let mut tried = 0;
        for &(_, at) in &list {
            let size = u32le(&input, at + 4) as usize;
            // Shrink command i to k bytes and fill the rest with an unknown command.
            for k in (8..=size.saturating_sub(8)).step_by(4) {
                let mut d = input.clone();
                set_u32le(&mut d, at + 4, k as u32);
                set_u32le(&mut d, at + k, 0x7fff_fff0);
                set_u32le(&mut d, at + k + 4, (size - k) as u32);
                set_u32le(&mut d, 16, list.len() as u32 + 1);
                for cfg in [preset(Preset::Max), preset(Preset::Default)] {
                    let _ = all_strip_core::strip(&d, &cfg);
                }
                tried += 1;
            }
        }
        assert!(tried > 50, "{f}: {tried}");
        let mut d = input.clone();
        set_u32le(&mut d, 16, 0x7fff_ffff);
        assert!(all_strip_core::strip(&d, &preset(Preset::Max)).is_err());
    }
}

/// Apple's device platforms run only code signed with an Apple-issued certificate, on every
/// architecture; macOS and the simulators run x86_64 code unsigned.
#[test]
fn apple_devices_need_signatures_on_every_architecture() {
    let signed = [
        "macho/hello-x86_64",
        "macho/exc-x86_64",
        "macho/gohello-x86_64",
    ]
    .into_iter()
    .find_map(|f| codesign(&fixture(f)))
    .expect("no x86_64 fixture has room for a signature");
    let (out, _) = strip_with(&signed, &preset(Preset::Max));
    assert!(cmd(&out, LC_CODE_SIGNATURE).is_none());
    let (_, report) = strip_with(&signed, &preset(Preset::Default));
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("before running or distributing")),
        "{:?}",
        report.warnings
    );

    let ios = set_platform(&signed, 2, 0x0011_0000);
    let (out, report) = strip_with(&ios, &preset(Preset::Max));
    assert!(cmd(&out, LC_CODE_SIGNATURE).is_some());
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.pass == "macho.code-signature"
                && s.reason
                    .starts_with("iOS runs only code signed with an Apple-issued certificate")),
        "{:?}",
        report.skipped
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("iOS will not run it until it is re-signed")),
        "{:?}",
        report.warnings
    );
    // Forced, it goes, and the file that cannot run as it is gets a warning.
    let (out, report) = strip_with(&ios, &only(&["macho.code-signature"]));
    assert!(cmd(&out, LC_CODE_SIGNATURE).is_none());
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("has no code signature")),
        "{:?}",
        report.warnings
    );

    let simulator = set_platform(&signed, 7, 0x0011_0000);
    let (out, _) = strip_with(&simulator, &preset(Preset::Max));
    assert!(cmd(&out, LC_CODE_SIGNATURE).is_none());
}

/// A copy with its LC_BUILD_VERSION turned into the older `LC_VERSION_MIN_*` command `cmd`
/// (version, then SDK; the command keeps its size).
fn set_version_min(d: &[u8], cmd: u32, version: u32) -> Vec<u8> {
    let mut out = d.to_vec();
    let at = self::cmd(d, LC_BUILD_VERSION).expect("no LC_BUILD_VERSION");
    set_u32le(&mut out, at, cmd);
    set_u32le(&mut out, at + 8, version);
    set_u32le(&mut out, at + 12, version);
    out
}

/// Before LC_BUILD_VERSION, a simulator build said iOS, tvOS or watchOS: its Intel
/// architecture made it a simulator, which runs on macOS without an Apple-issued signature.
#[test]
fn intel_version_min_commands_are_simulators() {
    let env = |d: &[u8]| {
        strip_with(d, &preset(Preset::Minimal))
            .1
            .env
            .unwrap()
            .to_string()
    };
    let (x86, arm) = (
        fixture("macho/hello-x86_64"),
        fixture("macho/hello-aarch64"),
    );
    let mut i386 = x86.clone();
    set_u32le(&mut i386, 4, 7);
    for (cmd, device, simulator) in [
        (0x25, "ios-9.0", "ios-simulator-9.0"),
        (0x2f, "tvos-9.0", "tvos-simulator-9.0"),
        (0x30, "watchos-9.0", "watchos-simulator-9.0"),
        (0x24, "macos-9.0", "macos-9.0"),
    ] {
        assert_eq!(env(&set_version_min(&arm, cmd, 0x0009_0000)), device);
        assert_eq!(env(&set_version_min(&x86, cmd, 0x0009_0000)), simulator);
        assert_eq!(env(&set_version_min(&i386, cmd, 0x0009_0000)), simulator);
    }

    let signed = [
        "macho/hello-x86_64",
        "macho/exc-x86_64",
        "macho/gohello-x86_64",
    ]
    .into_iter()
    .find_map(|f| codesign(&fixture(f)))
    .expect("no x86_64 fixture has room for a signature");
    let simulator = set_version_min(&signed, 0x25, 0x0009_0000);
    let (out, report) = strip_with(&simulator, &preset(Preset::Max));
    assert!(
        cmd(&out, LC_CODE_SIGNATURE).is_none(),
        "{:?}",
        report.skipped
    );
    let (_, report) = strip_with(&simulator, &preset(Preset::Default));
    assert!(
        !report.warnings.iter().any(|w| w.contains("Apple-issued")),
        "{:?}",
        report.warnings
    );
}

/// The realistic case: an arm64 file with the linker's ad-hoc signature, built for iOS.
#[test]
fn ios_arm64_with_an_adhoc_signature() {
    let ios = set_platform(&fixture("macho/hello-aarch64"), 2, 0x0011_0000);
    let (out, report) = strip_with(&ios, &preset(Preset::Max));
    assert!(cmd(&out, LC_CODE_SIGNATURE).is_some());
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.pass == "macho.code-signature" && s.reason.starts_with("iOS runs only")),
        "{:?}",
        report.skipped
    );
    // Without the refresh the advice is a real certificate, not `codesign -s -`.
    let mut c = preset(Preset::Default);
    c.disable("macho.adhoc-signature").unwrap();
    let (_, report) = strip_with(&ios, &c);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("Apple-issued certificate (iOS runs nothing else)")),
        "{:?}",
        report.warnings
    );
    assert!(!report.warnings.iter().any(|w| w.contains("codesign")));
}
