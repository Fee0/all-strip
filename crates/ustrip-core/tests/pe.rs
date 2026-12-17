mod common;

use common::*;
use object::Object;
use object::read::pe::{PeFile32, PeFile64};
use ustrip_core::Preset;

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn coff_timestamp(d: &[u8]) -> u32 {
    let lfanew = u32::from_le_bytes(d[0x3c..0x40].try_into().unwrap()) as usize;
    u32::from_le_bytes(d[lfanew + 8..lfanew + 12].try_into().unwrap())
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
                u64::from_le_bytes(s[..8].try_into().unwrap())
            };
            assert_eq!(at(&b, &out), at(&a, &input).wrapping_add(delta));
            n += 1;
        }
    }
    assert!(n > 0);
    assert_eq!(a.entry(), b.entry().wrapping_sub(delta));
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
        let lfanew = u32::from_le_bytes(out[0x3c..0x40].try_into().unwrap()) as usize;
        let field = lfanew + 24 + 64;
        let stored = u32::from_le_bytes(out[field..field + 4].try_into().unwrap());
        let orig = u32::from_le_bytes(input[field..field + 4].try_into().unwrap());
        if orig != 0 {
            let mut z = out.clone();
            z[field..field + 4].fill(0);
            // Recompute independently.
            let mut sum: u64 = 0;
            for c in z.chunks(2) {
                sum += u64::from(c[0]) | (u64::from(*c.get(1).unwrap_or(&0)) << 8);
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let expect = (sum as u32).wrapping_add(out.len() as u32);
            assert_eq!(stored, expect, "{f}: checksum wrong");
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

/// Offset of the optional header and whether it is PE32+.
fn opt_header(d: &[u8]) -> (usize, bool) {
    let lfanew = u32::from_le_bytes(d[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = lfanew + 24;
    (
        opt,
        u16::from_le_bytes(d[opt..opt + 2].try_into().unwrap()) == 0x20b,
    )
}

/// The PE checksum as signing tools compute it: 16-bit one's-complement sum without the
/// checksum field, plus the file length.
fn pe_checksum(d: &[u8], field: usize) -> u32 {
    let mut sum: u64 = 0;
    for (i, ch) in d.chunks(2).enumerate() {
        if (field..field + 4).contains(&(i * 2)) {
            continue;
        }
        sum += u64::from(u16::from_le_bytes([ch[0], *ch.get(1).unwrap_or(&0)]));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    ((sum & 0xffff) + (sum >> 16)) as u32 + d.len() as u32
}

/// What signtool and osslsigncode do: pad to 8 bytes, append a certificate table, point the
/// security directory at it and update the checksum.
fn sign(d: &[u8]) -> Vec<u8> {
    let mut out = d.to_vec();
    out.resize(out.len().next_multiple_of(8), 0);
    let at = out.len();
    let blob = b"fake PKCS#7 SignedData for the test";
    let len = (8 + blob.len()).next_multiple_of(8);
    out.extend_from_slice(&(len as u32).to_le_bytes());
    out.extend_from_slice(&0x0200u16.to_le_bytes());
    out.extend_from_slice(&0x0002u16.to_le_bytes());
    out.extend_from_slice(blob);
    out.resize(at + len, 0);
    let (opt, plus) = opt_header(&out);
    let dir = opt + if plus { 112 } else { 96 } + 4 * 8;
    out[dir..dir + 4].copy_from_slice(&(at as u32).to_le_bytes());
    out[dir + 4..dir + 8].copy_from_slice(&(len as u32).to_le_bytes());
    let sum = pe_checksum(&out, opt + 64);
    out[opt + 64..opt + 68].copy_from_slice(&sum.to_le_bytes());
    out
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
    }
}
