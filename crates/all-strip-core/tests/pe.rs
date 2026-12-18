mod common;

use all_strip_core::Preset;
use common::*;
use object::read::pe::{PeFile32, PeFile64};
use object::{Object, ObjectSection};

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn coff_timestamp(d: &[u8]) -> u32 {
    u32le(d, u32le(d, 0x3c) as usize + 8)
}

/// Offset of the COFF header.
fn coff(d: &[u8]) -> usize {
    u32le(d, 0x3c) as usize + 4
}

/// Offset of data directory `i`.
fn dir_at(d: &[u8], i: usize) -> usize {
    let opt = coff(d) + 20;
    opt + if u16le(d, opt) == 0x20b { 112 } else { 96 } + 8 * i
}

/// Sections as (name, va, raw_ptr, raw_size).
fn sections(d: &[u8]) -> Vec<([u8; 8], u32, u32, u32)> {
    let c = coff(d);
    let table = c + 20 + u16le(d, c + 16) as usize;
    (0..u16le(d, c + 2) as usize)
        .map(|i| {
            let at = table + 40 * i;
            (
                d[at..at + 8].try_into().unwrap(),
                u32le(d, at + 12),
                u32le(d, at + 20),
                u32le(d, at + 16),
            )
        })
        .collect()
}

fn rva_to_off(d: &[u8], rva: u32) -> usize {
    let s = sections(d)
        .into_iter()
        .find(|s| rva >= s.1 && rva < s.1 + s.3)
        .unwrap();
    (rva - s.1 + s.2) as usize
}

/// The file range of the first executable section.
fn text(d: &[u8]) -> std::ops::Range<usize> {
    let s = sections(d)
        .into_iter()
        .find(|s| s.0.starts_with(b".text"))
        .unwrap();
    s.2 as usize..(s.2 + s.3) as usize
}

/// The loader never reads PointerToSymbolTable. One that leads into code (stale or crafted)
/// must not make all-strip zero the code: only the pointer goes.
#[test]
fn symbol_table_pointer_into_code_leaves_the_code() {
    let mut d = fixture("pe/standalone-stripped.exe");
    let t = text(&d);
    let c = coff(&d);
    set_u32le(&mut d, c + 8, t.start as u32);
    set_u32le(&mut d, c + 12, 1);
    let (out, report) = strip_with(&d, &preset(Preset::Default));
    assert_eq!(out[t.clone()], d[t]);
    assert_eq!(u32le(&out, c + 8), 0);
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.pass == "pe.coff-symbols" && s.reason.contains("loaded section"))
    );
}

/// A debug entry's file pointer that disagrees with its address (stale after a relayout, or
/// crafted) is not trusted: the entry goes, the bytes it points at stay.
#[test]
fn debug_payload_pointer_must_match_its_address() {
    let mut d = fixture("pe/msvc-hello.exe");
    let (rva, size) = (u32le(&d, dir_at(&d, 6)), u32le(&d, dir_at(&d, 6) + 4));
    let table = rva_to_off(&d, rva);
    let cv = (table..table + size as usize)
        .step_by(28)
        .find(|&e| u32le(&d, e + 12) == 2)
        .expect("CodeView entry");
    let t = text(&d);
    set_u32le(&mut d, cv + 24, t.start as u32);
    let (out, report) = strip_with(&d, &preset(Preset::Default));
    assert_eq!(out[t.clone()], d[t]);
    assert!(
        report
            .residue
            .iter()
            .any(|r| r.why.contains("file pointer"))
    );
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.pass == "pe.debug-directory")
    );
}

/// Like GNU strip: an image left without symbols and debug sections says so.
#[test]
fn stripped_images_are_marked_stripped() {
    let input = fixture("pe/hello.exe");
    let (out, _) = strip_with(&input, &preset(Preset::Default));
    let c = coff(&out);
    assert_eq!(u16le(&out, c + 18) & 0x020c, 0x020c);
}

/// A strong-name signature covers the headers and sections: a changed assembly gets a warning.
#[test]
fn strong_named_assemblies_get_a_warning() {
    let mut d = fixture("pe/msvc-hello.exe");
    // A CLR header in .rdata naming a 128-byte strong-name signature.
    let rdata = sections(&d)
        .into_iter()
        .find(|s| s.0.starts_with(b".rdata"))
        .unwrap();
    let at = rdata.2 as usize;
    d[at..at + 72].fill(0);
    set_u32le(&mut d, at, 72);
    set_u32le(&mut d, at + 32, rdata.1 + 0x100);
    set_u32le(&mut d, at + 36, 128);
    let dir = dir_at(&d, 14);
    set_u32le(&mut d, dir, rdata.1);
    set_u32le(&mut d, dir + 4, 72);
    let (_, report) = strip_with(&d, &preset(Preset::Default));
    assert!(
        report.warnings.iter().any(|w| w.contains("strong-name")),
        "{:?}",
        report.warnings
    );
}

#[test]
fn msvc_rich_header_and_codeview_are_removed() {
    let input = fixture("pe/msvc-hello.exe");
    assert!(contains(&input, b"Rich"));
    assert!(contains(&input, b"RSDS"));
    assert!(contains(&input, b"C:\\Users\\alice\\work\\msvc-hello.pdb"));
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    assert!(!contains(&out[..0x400], b"Rich"), "Rich header left");
    assert!(!contains(&out, b"RSDS"), "CodeView record left");
    assert!(!contains(&out, b"msvc-hello.pdb"), "PDB path left");
    assert_ne!(coff_timestamp(&out), coff_timestamp(&input));
    let f = PeFile64::parse(&*out).unwrap();
    assert_eq!(f.pdb_info().unwrap(), None);
    for p in ["pe.rich-header", "pe.debug-directory", "pe.timestamp"] {
        assert!(
            report.changes.iter().any(|c| c.pass == p),
            "{p} did not run"
        );
    }
}

#[test]
fn dll_exports_and_imports_survive() {
    let input = fixture("pe/msvc-fix.dll");
    let (out, report) = strip_with(&input, &preset(Preset::Max));
    assert!(
        report.changes.iter().any(|c| c.pass == "pe.dir-timestamps"),
        "export timestamp not zeroed"
    );
    let a = PeFile64::parse(&*input).unwrap();
    let b = PeFile64::parse(&*out).unwrap();
    let names = |f: &PeFile64| {
        f.exports()
            .unwrap()
            .map(|e| format!("{:?}", e.unwrap().name()))
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&a), names(&b));
    assert_eq!(a.imports().unwrap().count(), b.imports().unwrap().count());
    assert_eq!(a.entry(), b.entry());
}

/// GNU ld's hash-derived DLL base is replaced by the standard one, with every relocation target
/// moved by the same amount.
#[test]
fn mingw_dll_is_rebased() {
    let input = fixture("pe/fix.dll");
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    assert!(report.changes.iter().any(|c| c.pass == "pe.image-base"));
    let a = PeFile64::parse(&*input).unwrap();
    let b = PeFile64::parse(&*out).unwrap();
    assert_eq!(b.relative_address_base(), 0x1_8000_0000);
    let delta = 0x1_8000_0000u64.wrapping_sub(a.relative_address_base());
    let (mut blocks, mut n) = (
        a.data_directories()
            .relocation_blocks(&*input, &a.section_table())
            .unwrap()
            .unwrap(),
        0,
    );
    while let Some(block) = blocks.next().unwrap() {
        for r in block {
            if r.typ != object::pe::IMAGE_REL_BASED_DIR64 {
                continue;
            }
            let at = |f: &PeFile64, d: &[u8]| {
                let s = f.section_table().pe_data_at(d, r.virtual_address).unwrap();
                u64le(s, 0)
            };
            assert_eq!(at(&b, &out), at(&a, &input).wrapping_add(delta));
            n += 1;
        }
    }
    assert!(n > 0);
    assert_eq!(a.entry(), b.entry().wrapping_sub(delta));
}

/// A 64-bit DLL based below 4 GB may hold 32-bit absolute pointers (HIGHLOW relocations), and
/// Windows keeps it there: it moves to 0x10000000, not above 4 GB.
#[test]
fn low_based_64_bit_dll_stays_below_4_gb() {
    let mut input = fixture("pe/fix.dll");
    // PE32+: ImageBase is the 8 bytes at offset 24 of the optional header.
    let opt = u32le(&input, 0x3c) as usize + 24;
    input[opt + 24..opt + 32].copy_from_slice(&0x6a00_0000u64.to_le_bytes());
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.pass == "pe.image-base" && c.what.contains("to 0x10000000")),
        "{:?}",
        report.changes
    );
    assert_eq!(
        PeFile64::parse(&*out).unwrap().relative_address_base(),
        0x1000_0000
    );
}

/// Old Inno Setup keeps "Inno" and an offset at 0x30, in the DOS header's reserved words; Wine
/// marks its builtin DLLs with text at 0x40, where the stub goes. Both stay.
#[test]
fn dos_header_data_that_is_no_stub_stays() {
    let mut inno = fixture("pe/hello.exe");
    inno[0x30..0x38].copy_from_slice(b"Inno\x00\x10\x00\x00");
    let (out, report) = strip_with(&inno, &only(&["pe.dos-stub"]));
    assert_eq!(out[0x30..0x38], inno[0x30..0x38]);
    assert!(report.skipped.iter().all(|s| s.pass != "pe.dos-stub"));

    let mut wine = fixture("pe/hello.exe");
    wine[0x40..0x80].fill(0);
    wine[0x40..0x50].copy_from_slice(b"Wine builtin DLL");
    let (out, report) = strip_with(&wine, &only(&["pe.dos-stub"]));
    assert_eq!(out[..0x80], wine[..0x80]);
    assert!(report.skipped.iter().any(|s| s.pass == "pe.dos-stub"));
}

#[test]
fn mingw_debug_sections_and_symbols_are_removed() {
    let input = fixture("pe/hello.exe");
    let before = PeFile64::parse(&*input).unwrap();
    assert!(before.section_by_name(".debug_info").is_some());
    let (out, _) = strip_with(&input, &only(&["pe.coff-symbols"]));
    let after = PeFile64::parse(&*out).unwrap();
    assert!(after.section_by_name(".debug_info").is_none());
    assert!(after.symbols().next().is_none(), "COFF symbols left");
    assert!(out.len() < input.len() / 2);
    assert_eq!(before.entry(), after.entry());
}

#[test]
fn checksum_is_valid_after_stripping() {
    for f in ["pe/hello.exe", "pe/fix.dll", "pe/standalone-i686.exe"] {
        let input = fixture(f);
        let (out, _) = strip_with(&input, &preset(Preset::Max));
        let field = opt_header(&out).0 + 64;
        if u32le(&input, field) != 0 {
            assert_eq!(
                u32le(&out, field),
                pe_checksum(&out, field),
                "{f}: checksum wrong"
            );
        }
    }
}

#[test]
fn authenticode_and_overlay() {
    let signed = fixture("pe/standalone-signed.exe");
    let unsigned = fixture("pe/standalone-stripped.exe");
    let (kept, report) = strip_with(&signed, &preset(Preset::Default));
    assert!(
        contains(&kept, b"Alice Example Signing"),
        "default must keep the signature"
    );
    assert!(report.warnings.iter().any(|w| w.contains("signature")));
    let (out, _) = strip_with(&signed, &only(&["pe.authenticode"]));
    assert!(!contains(&out, b"Alice Example Signing"));
    assert_eq!(out.len(), unsigned.len());

    let overlay = fixture("pe/standalone-overlay.exe");
    let (out, _) = strip_with(&overlay, &preset(Preset::Default));
    assert!(
        contains(&out, b"OVERLAY-PAYLOAD-alice"),
        "default must keep the overlay"
    );
    let (out, _) = strip_with(&overlay, &only(&["pe.overlay"]));
    assert!(!contains(&out, b"OVERLAY-PAYLOAD"));
    assert_eq!(out.len(), unsigned.len());
}

#[test]
fn version_resource_is_removed() {
    let input = fixture("pe/hello-ver.exe");
    assert!(contains(&input, &utf16("Alice Example Corp")));
    let (out, _) = strip_with(&input, &only(&["pe.version-info"]));
    assert!(!contains(&out, &utf16("Alice Example Corp")));
    // The resource directory still parses.
    let f = PeFile64::parse(&*out).unwrap();
    assert!(
        f.data_directories()
            .resource_directory(f.data(), &f.section_table())
            .unwrap()
            .is_some()
    );
}

#[test]
fn pe32_is_handled() {
    let input = fixture("pe/standalone-i686.exe");
    let (out, report) = strip_with(&input, &preset(Preset::Max));
    assert!(report.changed());
    PeFile32::parse(&*out).unwrap();
}

/// `input` as an NSIS installer: its first header at the next 512-byte boundary after the
/// file, with `flags`, then data and a CRC (not checked here).
fn as_nsis(input: &[u8], flags: u32) -> (Vec<u8>, usize) {
    let mut d = input.to_vec();
    d.resize(d.len().next_multiple_of(512), 0);
    let at = d.len();
    let data = b"installer data";
    for v in [flags, 0xDEAD_BEEF] {
        d.extend_from_slice(&v.to_le_bytes());
    }
    d.extend_from_slice(b"NullsoftInst");
    d.extend_from_slice(&(data.len() as u32).to_le_bytes());
    d.extend_from_slice(&((28 + data.len() + 4) as u32).to_le_bytes());
    d.extend_from_slice(data);
    d.extend_from_slice(&[1, 2, 3, 4]);
    (d, at)
}

/// NSIS checks a CRC of its file from offset 512 on, and the uninstallers it writes are its own
/// code up to its data with a CRC taken when it was built: only the headers before offset 512
/// may change, and the overlay stays even under max. (Checked against a real installer built by
/// makensis: before, the default preset broke it.)
#[test]
fn nsis_installers_change_only_below_offset_512() {
    let (input, at) = as_nsis(&fixture("pe/hello.exe"), 0);
    for p in [Preset::Default, Preset::Max] {
        let (out, report) = strip_with(&input, &preset(p));
        assert_eq!(out.len(), input.len(), "{p:?}");
        assert_eq!(out[512..], input[512..], "{p:?}");
        assert_ne!(out[..512], input[..512], "{p:?}");
        assert!(report.toolchains.iter().any(|t| t.as_str() == "nsis"));
        assert!(report.residue.iter().any(|r| r.why.contains("NSIS")));
    }
    // A forced pass goes ahead, and says what it overrode.
    let mut cfg = preset(Preset::Default);
    cfg.force("pe.coff-symbols").unwrap();
    let (out, report) = strip_with(&input, &cfg);
    assert_ne!(out[512..at], input[512..at]);
    assert!(report.forced.iter().any(|f| f.pass == "pe.coff-symbols"));
    // An installer built without its CRC check is stripped like any program with an overlay.
    let (input, at) = as_nsis(&fixture("pe/hello.exe"), 4);
    let (out, _) = strip_with(&input, &preset(Preset::Default));
    assert_ne!(out[512..at], input[512..at]);
}

/// A long section name (`/4`) names an offset in the COFF string table. Without the table it
/// becomes its first 8 bytes, so a program reading its own file (Go's debug/pe) still can.
#[test]
fn long_section_names_outlive_the_string_table() {
    let input = fixture("pe/standalone-i686.exe");
    let names = |d: &[u8]| -> Vec<String> {
        PeFile32::parse(d)
            .unwrap()
            .sections()
            .map(|s| s.name().unwrap().to_string())
            .collect()
    };
    let before = names(&input);
    assert!(before.iter().any(|n| n.len() > 8), "{before:?}");
    let (out, _) = strip_with(&input, &preset(Preset::Default));
    let after = names(&out);
    assert!(after.iter().all(|n| n.len() <= 8), "{after:?}");
    assert!(
        after
            .iter()
            .all(|n| before.iter().any(|b| b.starts_with(n.as_str())))
    );
}

/// Windows system tools load localized strings through MUI, which depends on the version
/// resource; max must keep it (found by stripping real System32 binaries).
#[test]
#[cfg(windows)]
fn mui_binaries_keep_version_info() {
    let input = std::fs::read(r"C:\Windows\System32\where.exe").unwrap();
    let (_, report) = strip_with(&input, &preset(Preset::Max));
    assert!(report.skipped.iter().any(|s| s.pass == "pe.version-info"));
    assert!(report.changes.iter().all(|c| c.pass != "pe.version-info"));
}

/// Build, strip, sign, strip again: the second run must leave the signed file alone (the
/// timestamp hash used to cover the certificate table).
#[test]
fn signing_after_stripping_is_stable() {
    for f in [
        "pe/standalone-stripped.exe",
        "pe/hello.exe",
        "pe/standalone-i686.exe",
    ] {
        let (stripped, _) = strip_with(&fixture(f), &preset(Preset::Default));
        let signed = sign(&stripped);
        let (again, report) = strip_with(&signed, &preset(Preset::Default));
        assert!(!report.changed(), "{f}: {:?}", report.changes);
        assert_eq!(again, signed, "{f}");
        assert!(report.warnings.is_empty(), "{f}: {:?}", report.warnings);
    }
}

/// An overlay (installer payload) keeps its offset when COFF symbols and debug sections go.
#[test]
fn overlay_keeps_its_offset() {
    for f in ["pe/gohello.exe", "pe/hello.exe", "pe/exc.exe"] {
        let mut input = fixture(f);
        let at = input.len();
        input.extend_from_slice(b"OVERLAY-PAYLOAD-0123456789");
        let (out, report) = strip_with(&input, &preset(Preset::Default));
        assert!(report.changed(), "{f}");
        assert_eq!(out.len(), input.len(), "{f}");
        assert_eq!(&out[at..], &input[at..], "{f}");
        let p = PeFile64::parse(&*out).unwrap();
        assert_eq!(p.entry(), PeFile64::parse(&*input).unwrap().entry());
        let ptr_at = opt_header(&out).0 - 20 + 8; // PointerToSymbolTable
        assert_eq!(&out[ptr_at..ptr_at + 8], &[0; 8], "{f}: COFF symbols left");
        // Reported as kept even though the rest of the tail was rebuilt.
        assert!(
            report
                .residue
                .iter()
                .any(|r| r.why == "kept (enable pe.overlay)"),
            "{f}: {:?}",
            report.residue
        );
    }
}

/// Drivers, UEFI images under Secure Boot and images marked FORCE_INTEGRITY load only with a
/// valid signature, and Windows checks the checksum of drivers.
#[test]
fn images_that_need_a_valid_signature() {
    let signed = fixture("pe/standalone-signed.exe");
    let warnings = |d: &[u8], cfg: &all_strip_core::Config| strip_with(d, cfg).1.warnings;
    let has = |w: &[String], s: &str| assert!(w.iter().any(|w| w.contains(s)), "{s}: {w:?}");

    has(
        &warnings(&signed, &preset(Preset::Default)),
        "enable pe.authenticode to remove it",
    );
    assert!(warnings(&signed, &only(&["pe.authenticode"])).is_empty());

    let driver = set_subsystem(&signed, 1);
    has(
        &warnings(&driver, &preset(Preset::Default)),
        "is now invalid, and if this is a kernel-mode driver, Windows loads it only when it is signed",
    );
    has(
        &warnings(&driver, &only(&["pe.authenticode"])),
        "was removed, and if this is a kernel-mode driver, Windows loads it only when it is signed",
    );
    let mut no_checksum = preset(Preset::Default);
    no_checksum.disable("pe.checksum").unwrap();
    has(
        &warnings(&driver, &no_checksum),
        "Windows checks it when it loads a driver",
    );
    assert!(
        !warnings(&driver, &preset(Preset::Default))
            .iter()
            .any(|w| w.contains("checksum"))
    );

    has(
        &warnings(&set_subsystem(&signed, 10), &preset(Preset::Default)),
        "with Secure Boot on",
    );

    let mut integrity = signed.clone();
    integrity[opt_header(&signed).0 + 70] |= 0x80;
    has(
        &warnings(&integrity, &preset(Preset::Default)),
        "(FORCE_INTEGRITY)",
    );
}

/// With pe.checksum off, the stale checksum an edit leaves is reported as residue; an unedited
/// file (even one whose checksum was already stale) or a zero checksum is not.
#[test]
fn a_stale_checksum_is_residue() {
    let stale = |r: &all_strip_core::Report| r.residue.iter().any(|r| r.what.contains("checksum"));
    let input = fixture("pe/fix.dll");
    let mut off = preset(Preset::Default);
    off.disable("pe.checksum").unwrap();
    let (_, report) = strip_with(&input, &off);
    assert!(report.changed() && stale(&report), "{:?}", report.residue);
    let (_, report) = strip_with(&input, &preset(Preset::Default));
    assert!(!stale(&report));
    let (_, report) = strip_with(&input, &only(&["pe.overlay"]));
    assert!(!report.changed() && !stale(&report));
    // The overlay was appended after linking, so the input's checksum is already stale.
    let (_, report) = strip_with(
        &fixture("pe/standalone-overlay.exe"),
        &only(&["elf.symtab"]),
    );
    assert!(!report.changed() && !stale(&report));
    // MSVC leaves the checksum zero.
    let (_, report) = strip_with(&fixture("pe/msvc-hello.exe"), &off);
    assert!(report.changed() && !stale(&report));
}

/// Removing a signature gives back the file as it was before signing, padding included, apart
/// from the checksum when that is not recomputed.
#[test]
fn removing_a_signature_restores_the_unsigned_file() {
    for f in ["pe/hello.exe", "pe/fix.dll"] {
        let unsigned = fixture(f);
        let signed = common::sign(&unsigned);
        assert_ne!(signed.len(), unsigned.len());
        let (out, report) = strip_with(&signed, &only(&["pe.authenticode", "pe.checksum"]));
        assert_eq!(out.len(), unsigned.len(), "{f}: {:?}", report.changes);
        let field = common::opt_header(&out).0 + 64;
        assert_eq!(&out[..field], &unsigned[..field], "{f}");
        assert_eq!(&out[field + 4..], &unsigned[field + 4..], "{f}");
    }
}

/// A signature does not change how the rest of a file is stripped: the stripped signed file is
/// the stripped unsigned one with the certificate table after it (the certificate's directory
/// entry is a file offset, which once kept debug sections that seemed to hold it).
#[test]
fn signed_files_strip_like_unsigned_ones() {
    for f in ["pe/hello.exe", "pe/fix.dll"] {
        let cfg = preset(Preset::Default);
        let (plain, _) = strip_with(&fixture(f), &cfg);
        let (signed, report) = strip_with(&common::sign(&fixture(f)), &cfg);
        assert!(signed.len() > plain.len(), "{f}");
        let (opt, plus) = common::opt_header(&plain);
        let security = opt + if plus { 112 } else { 96 } + 4 * 8;
        let at = u32le(&signed, security) as usize;
        assert_eq!(
            at,
            plain.len().next_multiple_of(8),
            "{f}: {:?}",
            report.changes
        );
        for (i, (a, b)) in plain.iter().zip(&signed).enumerate() {
            let skip = (opt + 64..opt + 68).contains(&i) || (security..security + 8).contains(&i);
            assert!(skip || a == b, "{f}: byte {i:#x} differs");
        }
    }
}
