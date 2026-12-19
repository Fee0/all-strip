mod common;

use all_strip_core::{Config, Preset};
use common::*;
use object::{Object, ObjectSection, ObjectSymbol};

#[test]
fn default_preset_removes_unloaded_metadata() {
    let input = fixture("elf/hello");
    let orig = object::File::parse(&*input).unwrap();
    let orig_build_id = orig.build_id().unwrap().unwrap().to_vec();
    assert!(orig.section_by_name(".debug_info").is_some());

    let (out, report) = strip_with(&input, &preset(Preset::Default));
    let f = object::File::parse(&*out).unwrap();
    // Section headers are gone, so no section survives by name.
    assert_eq!(f.sections().count(), 0);
    assert!(
        !contains(&out, b"GCC: ("),
        "compiler version left in .comment"
    );
    assert!(
        !contains(&out, b"-frecord-gcc-switches"),
        "command line left"
    );
    assert!(!contains(&out, &orig_build_id), "original build-id left");
    assert!(!contains(&out, b"hello-fixture"), "package note left");
    assert!(out.len() < input.len());
    let run = passes_run(&report);
    for p in [
        "elf.symtab",
        "elf.debug",
        "elf.comment",
        "elf.build-id",
        "elf.package-note",
        "elf.section-headers",
    ] {
        assert!(run.iter().any(|r| r == p), "{p} did not run: {run:?}");
    }
}

#[test]
fn build_id_modes() {
    let input = fixture("elf/hello");
    let orig_id = object::File::parse(&*input)
        .unwrap()
        .build_id()
        .unwrap()
        .unwrap()
        .to_vec();
    let mut cfg = only(&["elf.build-id"]);
    let (hashed, _) = strip_with(&input, &cfg);
    let hashed_id = object::File::parse(&*hashed)
        .unwrap()
        .build_id()
        .unwrap()
        .unwrap()
        .to_vec();
    assert_eq!(hashed_id.len(), orig_id.len());
    assert_ne!(hashed_id, orig_id);
    // Deterministic: the same input gives the same output.
    assert_eq!(strip_with(&input, &cfg).0, hashed);
    cfg.set_mode("elf.build-id", "zero").unwrap();
    let (zeroed, _) = strip_with(&input, &cfg);
    let id = object::File::parse(&*zeroed)
        .unwrap()
        .build_id()
        .unwrap()
        .unwrap()
        .to_vec();
    assert!(id.iter().all(|&b| b == 0));
}

#[test]
fn shared_library_keeps_section_headers_unless_forced() {
    let input = fixture("elf/libfix.so");
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    let f = object::File::parse(&*out).unwrap();
    assert!(
        f.section_by_name(".dynsym").is_some(),
        "section headers must stay for libraries"
    );
    assert!(f.section_by_name(".symtab").is_none());
    assert!(f.section_by_name(".debug_info").is_none());
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.pass == "elf.section-headers")
    );

    // Enabling the pass by its id is not forcing it.
    let mut enabled = Config::empty();
    enabled.enable("elf.section-headers").unwrap();
    let (out, report) = strip_with(&input, &enabled);
    assert!(object::File::parse(&*out).unwrap().sections().count() > 0);
    assert!(report.forced.is_empty());

    // Forced, they go, and the report names the check that was overridden.
    let (out, report) = strip_with(&input, &only(&["elf.section-headers"]));
    assert_eq!(object::File::parse(&*out).unwrap().sections().count(), 0);
    assert!(
        report
            .forced
            .iter()
            .any(|f| f.pass == "elf.section-headers" && f.reason.starts_with("shared library")),
        "{:?}",
        report.forced
    );
    assert!(
        report
            .skipped
            .iter()
            .all(|s| s.pass != "elf.section-headers")
    );
}

#[test]
fn rpath_drops_absolute_components_and_zeroes_the_string() {
    let input = fixture("elf/hello");
    assert!(contains(&input, b"/home/alice/work/lib"));
    let (out, report) = strip_with(&input, &only(&["elf.rpath"]));
    assert!(
        !contains(&out, b"/home/alice/work/lib"),
        "absolute RUNPATH component left"
    );
    assert!(contains(&out, b"$ORIGIN"));
    assert!(report.changes.iter().any(|c| c.pass == "elf.rpath"));

    let mut cfg = only(&["elf.rpath"]);
    cfg.set_mode("elf.rpath", "remove").unwrap();
    let (out, _) = strip_with(&input, &cfg);
    assert!(!contains(&out, b"$ORIGIN:/home"));
    assert!(!contains(&out, b"/home/alice/work/lib"));
}

#[test]
fn go_binary_with_section_headers_inside_the_image() {
    let input = fixture("elf/gohello");
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    assert!(
        out.len() < input.len() - 500_000,
        "DWARF and symbols should be gone"
    );
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.pass == "elf.section-headers")
    );
}

/// Without section headers, a read-only PT_LOAD that ends inside the program header table gives
/// no read-only range (it used to give an inverted one, which the Go pass sliced and panicked on).
#[test]
fn headerless_load_inside_the_headers_is_no_readonly_range() {
    let mut d = fixture("elf/gohello");
    assert_eq!(&d[4..6], &[2, 1], "ELF64 LE expected");
    // No section headers: e_shoff, e_shnum, e_shstrndx.
    d[40..48].fill(0);
    d[60..64].fill(0);
    let phoff = u64le(&d, 32) as usize;
    let (phent, phnum) = (usize::from(u16le(&d, 54)), usize::from(u16le(&d, 56)));
    let types: Vec<u32> = (0..phnum).map(|i| u32le(&d, phoff + i * phent)).collect();
    // A static binary: no PT_INTERP or PT_DYNAMIC; the notes are the only hole.
    assert!(!types.contains(&3) && !types.contains(&2), "{types:?}");
    let note = types.iter().position(|&t| t == 4).unwrap();
    // The note becomes a read-only PT_LOAD of the first 16 bytes, which lie before the end of
    // the program headers.
    let ph = phoff + note * phent;
    set_u32le(&mut d, ph, 1);
    set_u32le(&mut d, ph + 4, 4);
    for (at, v) in [
        (8, 0),
        (16, 0x40_0000),
        (24, 0x40_0000),
        (32, 0x10),
        (40, 0x10),
    ] {
        d[ph + at..ph + at + 8].copy_from_slice(&u64::to_le_bytes(v));
    }
    for cfg in [preset(Preset::Default), preset(Preset::Max)] {
        let _ = all_strip_core::strip(&d, &cfg);
    }
}

#[test]
fn keeps_sections_when_their_pass_is_disabled() {
    let input = fixture("elf/hello");
    let (out, _) = strip_with(&input, &only(&["elf.debug"]));
    let f = object::File::parse(&*out).unwrap();
    assert!(f.section_by_name(".debug_info").is_none());
    assert!(f.section_by_name(".symtab").is_some());
    assert!(f.section_by_name(".comment").is_some());
    // The symbol table still resolves names.
    assert!(
        f.symbols()
            .any(|s| object::ObjectSymbol::name(&s) == Ok("main"))
    );
}

#[test]
fn big_endian_and_32_bit() {
    for f in [
        "elf/standalone-ppc64be",
        "elf/standalone-i686",
        "elf/standalone-aarch64",
    ] {
        let input = fixture(f);
        let (out, report) = strip_with(&input, &preset(Preset::Max));
        assert!(report.changed(), "{f}: nothing stripped");
        assert!(!contains(&out, b"GCC: ("), "{f}: .comment left");
        object::File::parse(&*out).unwrap();
    }
}

fn shoff_shnum(d: &[u8]) -> (u64, u16) {
    (u64le(d, 40), u16le(d, 60))
}

/// glibc's libc.so.6 has a PT_INTERP (it can be run) but is a library. Its loader never reads
/// section headers, so the default preset removes them; the dynamic section stays readable.
#[test]
fn glibc_library_loses_section_headers() {
    let input = fixture("elf/libinterp.so");
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    assert!(report.kind.contains("shared library"), "{}", report.kind);
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.pass == "elf.section-headers")
    );
    assert_eq!(shoff_shnum(&out).1, 0);
    let f = object::File::parse(&*out).unwrap();
    assert!(f.imports().is_ok());
}

/// A library that names no C library may be for Android, whose loader refuses it without
/// section headers: the headers stay unless the pass is named.
#[test]
fn library_for_an_unknown_loader_keeps_section_headers() {
    let input = fixture("elf/libfix.so");
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.pass == "elf.section-headers" && s.reason.contains("loader is unknown"))
    );
    assert_ne!(shoff_shnum(&out).1, 0);
    let (out, _) = strip_with(&input, &only(&["elf.section-headers"]));
    assert_eq!(shoff_shnum(&out).1, 0);
}

/// Only rustc reads the crate metadata of a Rust dylib, to compile against it: default removes
/// it, and with elf.rust-metadata off it stays with the headers rustc finds it through.
#[test]
fn rust_dylib_crate_metadata() {
    let input = fixture("elf/librdylib.so");
    let meta = object::File::parse(&*input)
        .unwrap()
        .section_by_name(".rustc")
        .unwrap()
        .data()
        .unwrap()
        .to_vec();
    for p in [Preset::Default, Preset::Max] {
        let (out, report) = strip_with(&input, &preset(p));
        assert!(report.changes.iter().any(|c| c.pass == "elf.rust-metadata"));
        assert_eq!(shoff_shnum(&out).1, 0);
        assert!(!contains(&out, &meta[..meta.len().min(64)]));
    }
    let mut cfg = preset(Preset::Default);
    cfg.disable("elf.rust-metadata").unwrap();
    let (out, report) = strip_with(&input, &cfg);
    let f = object::File::parse(&*out).unwrap();
    assert_eq!(
        f.section_by_name(".rustc").unwrap().data().unwrap(),
        &meta[..]
    );
    assert!(report.residue.iter().any(|r| r.what.contains(".rustc")));
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.pass == "elf.section-headers" && s.reason.contains(".rustc"))
    );
}

/// PyInstaller adds its archive as an unloaded section (`objcopy --add-section pydata=...`) and
/// the bootloader finds it through the section headers, as staticx does with
/// `.staticx.archive`. A section all-strip does not know stays, with the headers, unless forced.
#[test]
fn unknown_unloaded_sections_stay_with_the_headers() {
    let input = rename_symbol(&fixture("elf/hello"), b".comment\0", b"pydata\0");
    let payload = |d: &[u8]| -> Option<Vec<u8>> {
        let f = object::File::parse(d).ok()?;
        Some(f.section_by_name("pydata")?.data().ok()?.to_vec())
    };
    let want = payload(&input).unwrap();
    for p in [Preset::Default, Preset::Max] {
        let (out, report) = strip_with(&input, &preset(p));
        assert_eq!(payload(&out), Some(want.clone()), "{p:?}");
        for pass in ["elf.other-nonalloc", "elf.section-headers"] {
            assert!(
                report
                    .skipped
                    .iter()
                    .any(|s| s.pass == pass && s.reason.contains("pydata")),
                "{p:?} {pass}: {:?}",
                report.skipped
            );
        }
        // Everything all-strip knows still goes.
        assert!(report.changes.iter().any(|c| c.pass == "elf.symtab"));
    }
    // With the pass that would remove it off, it stays too, and so do the headers.
    let mut cfg = preset(Preset::Max);
    cfg.disable("elf.other-nonalloc").unwrap();
    let (out, _) = strip_with(&input, &cfg);
    assert_eq!(payload(&out), Some(want.clone()));
    let mut cfg = preset(Preset::Default);
    cfg.force("elf.other-nonalloc").unwrap();
    let (out, _) = strip_with(&input, &cfg);
    assert_eq!(shoff_shnum(&out).1, 0);
    assert!(!contains(&out, &want));
}

/// PyInstaller on Linux keeps its archive in the section pydata, not after the image: the
/// archive stays with the section, the report says so whatever cuts appended data, and data
/// appended after it is no bundled program.
#[test]
fn pyinstaller_archive_in_a_section() {
    let mut input = rename_symbol(&fixture("elf/hello"), b".debug_info ", b"pydata ");
    // A cookie that ends the section: magic, archive length, TOC offset and length, Python
    // version, library name.
    let mut cookie = b"MEI
"
    .to_vec();
    for v in [88u32, 0, 0, 312] {
        cookie.extend(v.to_be_bytes());
    }
    cookie.resize(88, 0);
    let pydata = section_range(&input, "pydata");
    input[pydata.end - 88..pydata.end].copy_from_slice(&cookie);
    let kept = |r: &all_strip_core::Report| {
        r.residue
            .iter()
            .any(|r| r.what.starts_with("PyInstaller archive"))
    };
    for force in [None, Some("elf.trailing-data")] {
        let mut cfg = preset(Preset::Max);
        if let Some(pass) = force {
            cfg.force(pass).unwrap();
        }
        let (out, report) = strip_with(&input, &cfg);
        assert!(report.toolchains.iter().any(|t| *t == "pyinstaller"));
        assert!(contains(&out, &cookie), "{force:?}");
        assert!(kept(&report), "{force:?}: {:?}", report.residue);
        assert!(report.forced.is_empty(), "{force:?}: {:?}", report.forced);
    }
    // Bytes appended after it are no archive: enabled, the pass cuts them.
    let extra = b"appended, and no archive".to_vec();
    let appended = [input.as_slice(), &extra].concat();
    let mut cfg = preset(Preset::Default);
    cfg.enable("elf.trailing-data").unwrap();
    let (out, report) = strip_with(&appended, &cfg);
    assert!(!contains(&out, &extra), "{:?}", report.skipped);
    assert!(contains(&out, &cookie));
}

/// A section that lies before the end of the image but in no segment (between the segments of
/// a file patchelf grew, or before RISC-V's unloaded PT_RISCV_ATTRIBUTES) is zeroed in place.
#[test]
fn sections_outside_every_segment_are_zeroed_in_place() {
    let mut d = fixture("elf/hello");
    let strtab = object::File::parse(&*d)
        .unwrap()
        .section_by_name(".strtab")
        .unwrap()
        .file_range()
        .unwrap();
    // PT_GNU_STACK becomes an unloaded segment over .strtab, the last section but .shstrtab.
    let (phoff, phent, phnum) = (
        u64le(&d, 32) as usize,
        u16le(&d, 54) as usize,
        u16le(&d, 56),
    );
    let ph = (0..phnum as usize)
        .map(|i| phoff + i * phent)
        .find(|&at| u32le(&d, at) == 0x6474_e551)
        .expect("PT_GNU_STACK");
    set_u32le(&mut d, ph, 0x7000_0003);
    d[ph + 8..ph + 16].copy_from_slice(&strtab.0.to_le_bytes());
    d[ph + 32..ph + 40].copy_from_slice(&strtab.1.to_le_bytes());
    assert!(contains(&d, b"GCC: ("));
    let (out, report) = strip_with(&d, &preset(Preset::Default));
    assert!(!contains(&out, b"GCC: ("), ".comment left");
    assert!(report.changes.iter().any(|c| c.pass == "elf.comment"));
    assert!(report.changes.iter().any(|c| c.pass == "elf.symtab"));
}

/// Data between the sections after the image, which no section covers, counts as appended data:
/// it keeps its offset (the sections around it are zeroed in place) unless elf.trailing-data
/// removes it, and then the report says so.
#[test]
fn data_between_sections_is_appended_data() {
    let mut d = fixture("elf/hello");
    let f = object::File::parse(&*d).unwrap();
    let mut spans: Vec<(u64, u64)> = f
        .sections()
        .filter_map(|s| s.file_range())
        .filter(|r| r.1 > 0)
        .map(|(o, n)| (o, o + n))
        .collect();
    spans.sort();
    let gap = spans
        .windows(2)
        .map(|w| (w[0].1 as usize, w[1].0 as usize))
        .rfind(|g| g.1 > g.0)
        .expect("padding between two sections");
    drop(f);
    d[gap.0..gap.1].fill(0xa5);
    let (out, report) = strip_with(&d, &preset(Preset::Default));
    assert_eq!(out.len(), d.len());
    assert_eq!(out[gap.0..gap.1], d[gap.0..gap.1]);
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.pass == "elf.section-headers" && s.reason.contains("between sections"))
    );
    let mut cfg = preset(Preset::Default);
    cfg.enable("elf.trailing-data").unwrap();
    let (out, report) = strip_with(&d, &cfg);
    assert!(out.len() < d.len());
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.pass == "elf.trailing-data" && c.what.contains("between sections"))
    );
}

/// A section marked loaded that no segment covers moves with the rebuilt tail like any other
/// kept section; before, its header kept pointing at whatever came to lie there.
#[test]
fn loaded_section_outside_every_segment_keeps_its_data() {
    let mut d = fixture("elf/libfix.so");
    let f = object::File::parse(&*d).unwrap();
    let comment = f.section_by_name(".comment").unwrap();
    let want = comment.data().unwrap().to_vec();
    let index = comment.index().0;
    drop(f);
    let (shoff, shent) = (u64le(&d, 40) as usize, u16le(&d, 58) as usize);
    let flags = shoff + index * shent + 8;
    d[flags] |= 2; // SHF_ALLOC
    let mut cfg = preset(Preset::Default);
    cfg.disable("elf.comment").unwrap();
    let (out, report) = strip_with(&d, &cfg);
    assert!(report.changes.iter().any(|c| c.pass == "elf.symtab"));
    let f = object::File::parse(&*out).unwrap();
    assert_eq!(
        f.section_by_name(".comment").unwrap().data().unwrap(),
        &want[..]
    );
}

/// `name` overwritten, at its first occurrence, with `with`, a prefix of the same length or
/// shorter (the rest of the name stays, so the string table keeps its layout).
fn rename_symbol(input: &[u8], name: &[u8], with: &[u8]) -> Vec<u8> {
    assert!(with.len() <= name.len());
    let at = input
        .windows(name.len())
        .position(|w| w == name)
        .expect("symbol name");
    let mut d = input.to_vec();
    d[at..at + with.len()].copy_from_slice(with);
    d
}

/// rustc loads a proc-macro library and reads its .rustc through the section headers; both stay
/// by default. rustc marks proc-macros with an exported `__rustc_proc_macro_decls_*` symbol.
#[test]
fn proc_macro_keeps_crate_metadata_and_headers() {
    let input = rename_symbol(
        &fixture("elf/librdylib.so"),
        b"rust_metadata_rdylib_972b",
        b"__rustc_proc_macro_decls_",
    );
    let (out, report) = strip_with(&input, &preset(Preset::Max));
    let f = object::File::parse(&*out).unwrap();
    assert!(f.section_by_name(".rustc").is_some());
    assert!(!report.changes.iter().any(|c| c.pass == "elf.rust-metadata"));
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.pass == "elf.section-headers" && s.reason.contains("proc-macro"))
    );
    // Forced, the headers go, and with them .rustc, which rustc can no longer find.
    let (out, report) = strip_with(&input, &only(&["elf.section-headers"]));
    assert_eq!(shoff_shnum(&out).1, 0);
    assert!(!report.skipped.iter().any(|s| s.pass == "elf.rust-metadata"));
    assert!(!report.residue.iter().any(|r| r.what.contains(".rustc")));
}

/// Qt 5 reads a plugin's metadata through its section headers before loading it; a library that
/// exports `qt_plugin_query_metadata` keeps them (but not a .rustc, which Qt does not read).
#[test]
fn qt_plugin_keeps_section_headers() {
    let input = rename_symbol(
        &fixture("elf/librdylib.so"),
        b"rust_metadata_rdylib_972b",
        b"qt_plugin_query_metadata\0",
    );
    let (out, report) = strip_with(&input, &preset(Preset::Max));
    assert_ne!(shoff_shnum(&out).1, 0);
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.pass == "elf.section-headers" && s.reason.contains("Qt"))
    );
    let f = object::File::parse(&*out).unwrap();
    assert!(f.section_by_name(".rustc").is_none());
}

/// GNU ld stores the symbol name `init` inside the RPATH `$ORIGIN:/home/alice/work/init`;
/// shortening the RPATH in place would erase it.
/// The loader ignores DT_RPATH next to DT_RUNPATH. Removing an all-absolute RUNPATH must not
/// bring a relative RPATH into force: the RPATH goes too.
#[test]
fn rpath_next_to_runpath_goes_with_it() {
    let mut d = fixture("elf/hello");
    let (phoff, phnum) = (u64le(&d, 32) as usize, u16le(&d, 56) as usize);
    let dynamic = (0..phnum)
        .map(|i| phoff + 56 * i)
        .find(|&ph| u32le(&d, ph) == 2)
        .unwrap();
    let off = u64le(&d, dynamic + 8) as usize;
    let slot = |d: &[u8], tag: u64| {
        (off..)
            .step_by(16)
            .take_while(|&at| u64le(d, at) != 0)
            .find(|&at| u64le(d, at) == tag)
    };
    // RUNPATH `$ORIGIN:/home/alice/work/lib` becomes RPATH; a new RUNPATH names only the
    // absolute part, inside the same string.
    let runpath = slot(&d, 29).expect("RUNPATH");
    let debug = slot(&d, 21).expect("DT_DEBUG");
    let val = u64le(&d, runpath + 8);
    d[runpath..runpath + 8].copy_from_slice(&15u64.to_le_bytes());
    d[debug..debug + 8].copy_from_slice(&29u64.to_le_bytes());
    d[debug + 8..debug + 16].copy_from_slice(&(val + 8).to_le_bytes());

    let (out, report) = strip_with(&d, &only(&["elf.rpath"]));
    assert_eq!(slot(&out, 15), None, "RPATH left");
    assert_eq!(slot(&out, 29), None, "RUNPATH left");
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.pass == "elf.rpath" && c.what.contains("next to RUNPATH"))
    );
    assert!(!contains(&out, b"/home/alice/work/lib"));
}

#[test]
fn rpath_sharing_bytes_with_a_symbol_name_is_kept() {
    let input = fixture("elf/rpath-merge");
    let names = |d: &[u8]| {
        let f = object::File::parse(d).unwrap();
        f.dynamic_symbols()
            .map(|s| s.name().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    let (out, report) = strip_with(&input, &only(&["elf.rpath"]));
    assert_eq!(names(&out), names(&input));
    assert!(names(&out).iter().any(|n| n == "init"));
    assert!(report.skipped.iter().any(|s| s.pass == "elf.rpath"));
}

/// Data appended to an executable (self-extracting payloads, AppImages) keeps its offset, and
/// the section header table stays where those programs look for the payload's start.
#[test]
fn appended_data_keeps_its_offset() {
    let mut input = fixture("elf/hello");
    let at = input.len();
    input.extend_from_slice(b"APPENDED-PAYLOAD-0123456789");
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    assert_eq!(out.len(), input.len());
    assert_eq!(&out[at..], &input[at..]);
    assert_eq!(shoff_shnum(&out), shoff_shnum(&input));
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.pass == "elf.section-headers")
    );
    assert!(
        report
            .residue
            .iter()
            .any(|r| r.why == "kept (enable elf.trailing-data)")
    );
    // The metadata is still gone, zeroed in place.
    assert!(!contains(&out, b"GCC: ("));
    let f = object::File::parse(&*out).unwrap();
    assert!(f.section_by_name(".debug_info").is_none());
    assert!(f.section_by_name(".symtab").is_none());

    // With elf.trailing-data the payload goes and the tail is rebuilt.
    let mut cfg = preset(Preset::Default);
    cfg.enable("elf.trailing-data").unwrap();
    let (cut, _) = strip_with(&input, &cfg);
    assert!(!contains(&cut, b"APPENDED-PAYLOAD"));
    assert!(cut.len() < at);
}

/// An AppImage's runtime mounts the file system image that follows it from the end of the
/// section header table, and its sections record a digest and signature of the whole file: it
/// stays as it is, even under max
/// (before, max cut the application off and left a runtime that could not start).
#[test]
fn appimages_stay_as_they_are() {
    let mut input = fixture("elf/hello");
    input[8..11].copy_from_slice(b"AI\x02");
    input.extend_from_slice(b"hsqs-APPLICATION-FILE-SYSTEM");
    for p in [Preset::Default, Preset::Max] {
        let (out, report) = strip_with(&input, &preset(p));
        assert_eq!(out, input, "{p:?}");
        assert!(report.toolchains.iter().any(|t| t.as_str() == "appimage"));
        assert!(
            report
                .residue
                .iter()
                .any(|r| r.what.contains("file system image") && r.why.contains("before packaging")),
            "{p:?}: {:?}",
            report.residue
        );
        // No hint to enable the pass that would cut the application off.
        assert!(
            report
                .residue
                .iter()
                .all(|r| !r.why.contains("elf.trailing-data")),
            "{p:?}: {:?}",
            report.residue
        );
    }
    // A forced pass goes ahead, and says what it overrode; the image keeps its offset.
    let mut cfg = preset(Preset::Default);
    cfg.force("elf.comment").unwrap();
    let (out, report) = strip_with(&input, &cfg);
    assert!(!contains(&out, b"GCC: ("));
    assert!(report.forced.iter().any(|f| f.pass == "elf.comment"));
    assert_eq!(shoff_shnum(&out), shoff_shnum(&input));
    assert!(out.ends_with(b"hsqs-APPLICATION-FILE-SYSTEM"));
    assert_eq!(out.len(), input.len());
}

/// rustc puts the gdb script that loads Rust's pretty-printers into a loaded
/// .debug_gdb_scripts, which --strip-debug keeps; it is zeroed in place.
#[test]
fn gdb_scripts_are_zeroed() {
    let input = fixture("elf/rci");
    let script = b"gdb_load_rust_pretty_printers.py";
    assert!(contains(&input, script));
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    assert!(!contains(&out, script));
    assert!(report.changes.iter().any(|c| c.pass == "elf.gdb-scripts"));
    let mut cfg = preset(Preset::Default);
    cfg.disable("elf.gdb-scripts").unwrap();
    let (out, report) = strip_with(&input, &cfg);
    assert!(contains(&out, script));
    assert!(
        report
            .residue
            .iter()
            .any(|r| r.why == "kept (enable elf.gdb-scripts)")
    );
}

/// A file without section headers but with appended data used to panic when the appended data
/// was removed.
#[test]
fn headerless_file_with_appended_data() {
    let (headerless, _) = strip_with(&fixture("elf/hello"), &preset(Preset::Default));
    assert_eq!(shoff_shnum(&headerless), (0, 0));
    let mut input = headerless.clone();
    input.extend_from_slice(b"APPENDED");
    let (out, _) = strip_with(&input, &only(&["elf.trailing-data"]));
    assert_eq!(out, headerless);
    let (out, _) = strip_with(&input, &preset(Preset::Max));
    assert!(!contains(&out, b"APPENDED"));
}

#[test]
fn android_keeps_section_headers_unless_forced() {
    for f in ["elf/android-hello-aarch64", "elf/android-libfix-aarch64.so"] {
        let input = fixture(f);
        // Even max keeps them; the output passes the checks bionic's linker makes.
        let (out, report) = strip_with(&input, &preset(Preset::Max));
        assert!(shoff_shnum(&out).1 > 0, "{f}");
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.pass == "elf.section-headers" && s.reason.starts_with("Android")),
            "{f}: {:?}",
            report.skipped
        );
        assert!(report.changes.iter().any(|c| c.pass == "elf.debug"), "{f}");
        // Forced, they go, with a warning.
        let (out, report) = strip_with(&input, &only(&["elf.section-headers"]));
        assert_eq!(shoff_shnum(&out).1, 0, "{f}");
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("Android's linker")),
            "{f}: {:?}",
            report.warnings
        );
    }
}

/// An Android library whose .dynamic section header does not match PT_DYNAMIC (bionic refuses
/// it from API level 26) can still be stripped: the check judges all-strip's edit, and reports
/// what the input already got wrong.
#[test]
fn android_input_failing_bionic_checks_is_stripped_with_a_warning() {
    let mut input = fixture("elf/android-libfix-aarch64.so");
    let (shoff, shnum) = shoff_shnum(&input);
    let dynamic = (0..shnum as usize)
        .map(|i| shoff as usize + 64 * i)
        .find(|&at| u32le(&input, at + 4) == 6)
        .expect("no .dynamic section header");
    let off = u64le(&input, dynamic + 24);
    input[dynamic + 24..dynamic + 32].copy_from_slice(&(off + 8).to_le_bytes());
    let (_, report) = strip_with(&input, &preset(Preset::Default));
    assert!(report.changed());
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("it did before stripping") && w.contains(".dynamic")),
        "{:?}",
        report.warnings
    );
}

/// The dynamic entries of a 64-bit little-endian ELF file, without the search paths (`max`
/// edits those), with the strings DT_NEEDED and DT_SONAME name.
fn dynamic_linking(d: &[u8]) -> (Vec<(u64, u64)>, Vec<Vec<u8>>) {
    let (phoff, phnum) = (u64le(d, 32) as usize, u16le(d, 56) as usize);
    let phdr = |i: usize| phoff + 56 * i;
    let dynamic = (0..phnum).map(phdr).find(|&ph| u32le(d, ph) == 2).unwrap();
    let (off, size) = (
        u64le(d, dynamic + 8) as usize,
        u64le(d, dynamic + 32) as usize,
    );
    let entries: Vec<(u64, u64)> = (off..off + size)
        .step_by(16)
        .map(|at| (u64le(d, at), u64le(d, at + 8)))
        .take_while(|&(tag, _)| tag != 0)
        .collect();
    let strtab = entries.iter().find(|e| e.0 == 5).unwrap().1;
    let strtab = (0..phnum)
        .map(phdr)
        .filter(|&ph| u32le(d, ph) == 1)
        .find(|&ph| (u64le(d, ph + 16)..u64le(d, ph + 16) + u64le(d, ph + 32)).contains(&strtab))
        .map(|ph| (strtab - u64le(d, ph + 16) + u64le(d, ph + 8)) as usize)
        .unwrap();
    let names = entries
        .iter()
        .filter(|e| e.0 == 1 || e.0 == 14)
        .map(|e| {
            d[strtab + e.1 as usize..]
                .iter()
                .copied()
                .take_while(|&b| b != 0)
                .collect()
        })
        .collect();
    let kept = entries
        .into_iter()
        .filter(|e| e.0 != 15 && e.0 != 29)
        .collect();
    (kept, names)
}

/// Android programs cannot be run here, so this stands in: under `max` everything bionic links
/// with is unchanged (dynamic entries apart from the search paths, the names they refer to, and
/// the dynamic symbol names), and the result still passes the checks bionic makes.
#[test]
fn android_dynamic_linking_data_is_unchanged() {
    for f in [
        "elf/android-hello-aarch64",
        "elf/android-libfix-aarch64.so",
        "elf/android35-exc-aarch64",
        "elf/android35-libfix-aarch64.so",
    ] {
        let input = fixture(f);
        let (out, report) = strip_with(&input, &preset(Preset::Max));
        assert!(report.changed(), "{f}");
        assert_eq!(dynamic_linking(&out), dynamic_linking(&input), "{f}");
        let dynsyms = |d: &[u8]| -> Vec<String> {
            object::File::parse(d)
                .unwrap()
                .dynamic_symbols()
                .map(|s| s.name().unwrap().to_string())
                .collect()
        };
        assert_eq!(dynsyms(&out), dynsyms(&input), "{f}");
    }
    // The packed Android relocation tags no longer stop elf.dynstr-slack.
    let (_, report) = strip_with(
        &fixture("elf/android35-exc-aarch64"),
        &preset(Preset::Default),
    );
    assert!(
        !report.skipped.iter().any(|s| s.pass == "elf.dynstr-slack"),
        "{:?}",
        report.skipped
    );
}

fn set_u64le(d: &mut [u8], at: usize, v: u64) {
    d[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// File range of a section, by name.
fn section_range(d: &[u8], name: &str) -> std::ops::Range<usize> {
    let f = object::File::parse(d).unwrap();
    let (at, len) = f.section_by_name(name).unwrap().file_range().unwrap();
    at as usize..(at + len) as usize
}

/// Offset of the section header of a 64-bit little-endian file's section `name`.
fn section_header(d: &[u8], name: &str) -> usize {
    let index = object::File::parse(d)
        .unwrap()
        .section_by_name(name)
        .unwrap()
        .index()
        .0;
    u64le(d, 40) as usize + index * u16le(d, 58) as usize
}

/// Offset of the first entry with `tag` in the dynamic section of a 64-bit little-endian file.
fn dynamic_entry(d: &[u8], tag: u64) -> Option<usize> {
    let (phoff, phnum) = (u64le(d, 32) as usize, u16le(d, 56) as usize);
    let dynamic = (0..phnum)
        .map(|i| phoff + 56 * i)
        .find(|&ph| u32le(d, ph) == 2)?;
    (u64le(d, dynamic + 8) as usize..)
        .step_by(16)
        .take_while(|&at| u64le(d, at) != 0)
        .find(|&at| u64le(d, at) == tag)
}

/// The DT_RUNPATH string of `elf/hello` or a variant (its .dynstr has the same file offset as
/// address).
fn runpath(d: &[u8]) -> Option<Vec<u8>> {
    let strtab = u64le(d, dynamic_entry(d, 5)? + 8) as usize;
    let at = strtab + u64le(d, dynamic_entry(d, 29)? + 8) as usize;
    Some(d[at..].iter().copied().take_while(|&b| b != 0).collect())
}

/// Dynamic values near 2^64 do not overflow the offset arithmetic: a string table size, a
/// search path offset that would wrap to a string before .dynstr (which the pass must not
/// edit), and tables in a segment whose file offset is near 2^64.
#[test]
fn dynamic_values_near_the_top_of_the_address_space() {
    let input = fixture("elf/hello");
    let configs = [
        only(&["elf.rpath", "elf.dynstr-slack"]),
        preset(Preset::Max),
    ];

    let mut d = input.clone();
    let at = dynamic_entry(&d, 10).expect("DT_STRSZ");
    set_u64le(&mut d, at + 8, u64::MAX);
    for cfg in &configs {
        strip_with(&d, cfg);
    }

    let mut d = input.clone();
    let strtab = u64le(&d, dynamic_entry(&d, 5).expect("DT_STRTAB") + 8);
    let target = section_range(&d, ".note.package").start + 16;
    d[target..target + 16].copy_from_slice(b"rel:/home/alice\0");
    let at = dynamic_entry(&d, 29).expect("DT_RUNPATH");
    set_u64le(&mut d, at + 8, (target as u64).wrapping_sub(strtab));
    let (out, _) = strip_with(&d, &configs[0]);
    assert_eq!(out[target..target + 16], d[target..target + 16]);
    strip_with(&d, &configs[1]);

    // DT_VERNEED, then DT_HASH (in place of DT_DEBUG), at the start of the third PT_LOAD,
    // whose file offset is 2^64 - 2.
    let (phoff, phnum) = (u64le(&input, 32) as usize, u16le(&input, 56) as usize);
    let load = (0..phnum)
        .map(|i| phoff + 56 * i)
        .filter(|&ph| u32le(&input, ph) == 1)
        .nth(2)
        .expect("third PT_LOAD");
    let vaddr = u64le(&input, load + 16);
    for (tag, replaces) in [(0x6fff_fffe, 0x6fff_fffe), (4, 21)] {
        let mut d = input.clone();
        set_u64le(&mut d, load + 8, u64::MAX - 1);
        let at = dynamic_entry(&d, replaces).expect("dynamic entry");
        set_u64le(&mut d, at, tag);
        set_u64le(&mut d, at + 8, vaddr);
        for cfg in &configs {
            // An output or an error, never a panic.
            let _ = all_strip_core::strip(&d, cfg);
        }
    }
}

/// glibc reads an empty search path component (`a::b`, a leading or trailing colon) as the
/// current directory, and ignores an empty string. `drop-absolute` drops only the absolute
/// components: empty ones stay, and a lone empty one is written `:`.
#[test]
fn rpath_keeps_empty_components() {
    let input = fixture("elf/hello");
    let old = b"$ORIGIN:/home/alice/work/lib\0";
    let at = input
        .windows(old.len())
        .position(|w| w == old)
        .expect("RUNPATH");
    let cases: [(&[u8], Option<&[u8]>); 8] = [
        (b"/home/alice/work/lib:", Some(b":")),
        (b":/home/alice/work/lib", Some(b":")),
        (b"$ORIGIN::/home/alice/lib", Some(b"$ORIGIN:")),
        (b"/home/alice::/home/bob", Some(b":")),
        (b"$ORIGIN:", Some(b"$ORIGIN:")),
        (b":", Some(b":")),
        (b"/home/alice/work/lib", None),
        (b"", None),
    ];
    for (before, after) in cases {
        let mut d = input.clone();
        d[at..at + old.len()].fill(0);
        d[at..at + before.len()].copy_from_slice(before);
        let (out, _) = strip_with(&d, &only(&["elf.rpath"]));
        assert_eq!(
            runpath(&out).as_deref(),
            after,
            "{}",
            String::from_utf8_lossy(before)
        );
    }
}

/// A kept .symtab that lies in the preserved prefix is renumbered in place when a section
/// before one its symbols name goes.
#[test]
fn symtab_in_the_preserved_prefix_is_renumbered() {
    let mut d = fixture("elf/hello");
    let symtab = section_range(&d, ".symtab");
    // PT_GNU_STACK becomes an unloaded segment over .symtab, which then lies in the prefix.
    let (phoff, phnum) = (u64le(&d, 32) as usize, u16le(&d, 56) as usize);
    let ph = (0..phnum)
        .map(|i| phoff + 56 * i)
        .find(|&at| u32le(&d, at) == 0x6474_e551)
        .expect("PT_GNU_STACK");
    set_u32le(&mut d, ph, 0x7000_0003);
    set_u64le(&mut d, ph + 8, symtab.start as u64);
    set_u64le(&mut d, ph + 32, symtab.len() as u64);
    // `main` names .strtab, which comes after .comment.
    let f = object::File::parse(&*d).unwrap();
    let strtab = f.section_by_name(".strtab").unwrap().index().0 as u16;
    let main = f
        .symbols()
        .find(|s| s.name() == Ok("main"))
        .unwrap()
        .index()
        .0;
    drop(f);
    let at = symtab.start + main * 24 + 6;
    d[at..at + 2].copy_from_slice(&strtab.to_le_bytes());
    let sections = |d: &[u8]| -> Vec<(String, Option<String>)> {
        let f = object::File::parse(d).unwrap();
        f.symbols()
            .map(|s| {
                let section = s
                    .section_index()
                    .map(|i| f.section_by_index(i).unwrap().name().unwrap().to_string());
                (s.name().unwrap().to_string(), section)
            })
            .collect()
    };
    let (out, report) = strip_with(&d, &only(&["elf.comment"]));
    assert!(report.changes.iter().any(|c| c.pass == "elf.comment"));
    assert_eq!(sections(&out), sections(&d));
}

/// The descriptors of the GNU build-id notes (20 bytes) of a little-endian file.
fn build_id_descs(d: &[u8]) -> Vec<std::ops::Range<usize>> {
    let header = [4, 0, 0, 0, 20, 0, 0, 0, 3, 0, 0, 0, b'G', b'N', b'U', 0];
    d.windows(16)
        .enumerate()
        .filter(|(_, w)| *w == header)
        .map(|(at, _)| at + 16..at + 36)
        .collect()
}

/// A GNU build-id note of 20 bytes.
fn build_id_note(id: &[u8; 20]) -> Vec<u8> {
    [
        &[4, 0, 0, 0, 20, 0, 0, 0, 3, 0, 0, 0, b'G', b'N', b'U', 0][..],
        id,
    ]
    .concat()
}

/// In `hash` mode every build-id note gets the hash, not only the last one found.
#[test]
fn build_id_hash_covers_every_note() {
    let mut d = fixture("elf/hello");
    let id: [u8; 20] = object::File::parse(&*d)
        .unwrap()
        .build_id()
        .unwrap()
        .unwrap()
        .try_into()
        .unwrap();
    // .note.package, after .note.gnu.build-id in the same PT_NOTE, becomes a second one.
    let package = section_range(&d, ".note.package");
    d[package.clone()].fill(0);
    d[package.start..package.start + 36].copy_from_slice(&build_id_note(&id));
    assert_eq!(count(&d, &id), 2);
    for cfg in [only(&["elf.build-id"]), preset(Preset::Default)] {
        let (out, _) = strip_with(&d, &cfg);
        assert_eq!(count(&out, &id), 0, "original build-id left");
        let descs = build_id_descs(&out);
        assert_eq!(descs.len(), 2);
        assert_eq!(out[descs[0].clone()], out[descs[1].clone()]);
    }
}

/// In `hash` mode the hash goes to a build-id note in a loaded section outside every segment,
/// which moves with the rebuilt tail, at its new offset, and nowhere else.
#[test]
fn build_id_hash_follows_a_note_moved_with_the_tail() {
    let mut d = fixture("elf/hello");
    let marker = *b"MOVED-BUILD-ID-NOTE!";
    // .GCC.command.line, after .comment, becomes a loaded note section holding a build-id.
    let gcc = section_range(&d, ".GCC.command.line");
    let sh = section_header(&d, ".GCC.command.line");
    d[gcc.clone()].fill(0);
    d[gcc.start..gcc.start + 36].copy_from_slice(&build_id_note(&marker));
    set_u32le(&mut d, sh + 4, 7); // SHT_NOTE
    d[sh + 8] |= 2; // SHF_ALLOC
    set_u64le(&mut d, sh + 32, 36);
    set_u64le(&mut d, sh + 48, 4);
    let cfg = only(&["elf.build-id", "elf.comment"]);
    let (out, report) = strip_with(&d, &cfg);
    assert!(report.changes.iter().any(|c| c.pass == "elf.comment"));
    let moved = section_range(&out, ".GCC.command.line");
    assert_ne!(moved.start, gcc.start, "the note did not move");
    assert!(!contains(&out, &marker), "moved build-id left");
    // Compared with `zero` mode, only the two descriptors differ.
    let mut zero = cfg.clone();
    zero.set_mode("elf.build-id", "zero").unwrap();
    let (zeroed, _) = strip_with(&d, &zero);
    let descs = build_id_descs(&out);
    assert_eq!(descs.len(), 2);
    assert_eq!(descs[1].start, moved.start + 16);
    assert_eq!(out.len(), zeroed.len());
    for (i, (a, b)) in out.iter().zip(&zeroed).enumerate() {
        assert!(
            a == b || descs.iter().any(|r| r.contains(&i)),
            "byte {i:#x} differs outside the build-id descriptors"
        );
    }
    assert_eq!(out[descs[0].clone()], out[descs[1].clone()]);
}

/// A section that starts inside the preserved prefix only because another section extends it
/// (the two overlap) is kept whole, not cut where the rebuilt tail begins.
#[test]
fn sections_overlapping_the_extended_prefix_stay_whole() {
    let mut d = fixture("elf/hello");
    let comment = section_range(&d, ".comment");
    let gcc = section_range(&d, ".GCC.command.line");
    let sh = section_header(&d, ".comment");
    // .comment now starts 8 bytes inside the last segment and ends 16 bytes into
    // .GCC.command.line.
    let start = comment.start - 8;
    set_u64le(&mut d, sh + 24, start as u64);
    set_u64le(&mut d, sh + 32, (gcc.start + 16 - start) as u64);
    let data = |d: &[u8], name: &str| -> Vec<u8> {
        let f = object::File::parse(d).unwrap();
        f.section_by_name(name).unwrap().data().unwrap().to_vec()
    };
    let (out, report) = strip_with(&d, &only(&["elf.symtab"]));
    assert!(report.changes.iter().any(|c| c.pass == "elf.symtab"));
    for name in [".comment", ".GCC.command.line", ".debug_info"] {
        assert_eq!(data(&out, name), data(&d, name), "{name}");
    }
}
