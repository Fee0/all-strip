//! Programs bundled after the image keep their bundle: .NET single-file apps and PyInstaller
//! bundles. The passes that cut appended data (`pe.overlay`, `elf.trailing-data`) are held, and
//! the report names the bundler.

mod common;

use all_strip_core::{PassId, Preset, Report};
use common::*;

/// What a .NET apphost keeps after its bundle's header offset: SHA-256 of ".net core bundle".
const DOTNET_SIGNATURE: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

/// A .NET bundle appended at `at`: its header (version 6.0, one file) and, as the apphost
/// keeps it, the header's offset followed by the signature.
fn dotnet_bundle(at: usize) -> Vec<u8> {
    let mut b = [6u32.to_le_bytes(), 0u32.to_le_bytes(), 1u32.to_le_bytes()].concat();
    b.extend(b"bundled-assembly".repeat(4));
    b.extend((at as u64).to_le_bytes());
    b.extend(DOTNET_SIGNATURE);
    b
}

/// A PyInstaller archive: the modules, then the cookie the bootloader finds at the end of the
/// file (magic, archive length, TOC offset and length, Python version, library name).
fn pyinstaller_archive() -> Vec<u8> {
    let mut b = b"PYZ-modules-".repeat(10);
    let len = (b.len() + 88) as u32;
    b.extend(b"MEI\x0c\x0b\x0a\x0b\x0e");
    for v in [len, 40, 30, 312] {
        b.extend(v.to_be_bytes());
    }
    let mut lib = b"python312.dll".to_vec();
    lib.resize(64, 0);
    b.extend(lib);
    b
}

#[test]
fn bundles_after_the_image_stay() {
    // Both have sections to remove before the bundle, whose offset must not move.
    for name in ["pe/hello.exe", "elf/hello"] {
        let d = fixture(name);
        let bundles = [
            ("dotnet", dotnet_bundle(d.len())),
            ("pyinstaller", pyinstaller_archive()),
        ];
        for (tool, bundle) in bundles {
            let input = [d.as_slice(), &bundle].concat();
            let (out, report) = strip_with(&input, &preset(Preset::Max));
            assert!(
                report.toolchains.iter().any(|t| *t == tool),
                "{name} + {tool}: {:?}",
                report.toolchains
            );
            // At the same offset: the .NET apphost stores where its bundle starts.
            assert_eq!(
                out.get(d.len()..),
                Some(bundle.as_slice()),
                "{name} + {tool}: the bundle moved or changed"
            );
            assert!(
                report
                    .residue
                    .iter()
                    .any(|r| r.why.starts_with("the program itself")),
                "{name} + {tool}: the bundle is not reported"
            );
        }
    }
}

/// `dotnet publish -p:PublishSingleFile=true`: the apphost with the program bundled after it.
/// The run-equivalence test runs it on Windows; this checks the bundle on every host.
#[test]
fn dotnet_single_file_app_keeps_its_bundle() {
    let d = fixture("pe/dotnet-single.exe");
    let sig = d
        .windows(32)
        .position(|w| w == DOTNET_SIGNATURE)
        .expect("the apphost's bundle marker");
    let header = u64le(&d, sig - 8) as usize;
    assert!(header > 0 && header < d.len());
    let (out, report) = strip_with(&d, &preset(Preset::Max));
    assert!(report.toolchains.iter().any(|t| *t == "dotnet"));
    assert_eq!(out.len(), d.len());
    assert_eq!(out[header..], d[header..]);
    assert_eq!(u64le(&out, sig - 8), header as u64);
}

/// An apphost without a bundle stores offset 0: it is an ordinary program.
#[test]
fn apphost_without_a_bundle_is_no_dotnet_app() {
    let mut d = fixture("pe/dotnet-single.exe");
    let sig = d.windows(32).position(|w| w == DOTNET_SIGNATURE).unwrap();
    d[sig - 8..sig].fill(0);
    let (_, report) = strip_with(&d, &preset(Preset::Max));
    assert!(
        !report.toolchains.iter().any(|t| *t == "dotnet"),
        "{:?}",
        report.toolchains
    );
}

/// Forcing the pass that cuts appended data cuts the bundle: the report then lists it as
/// removed, not as kept. Forcing the other format's pass changes nothing and reports nothing.
#[test]
fn a_forced_cut_is_no_kept_bundle() {
    let d = fixture("pe/dotnet-single.exe");
    let kept = |r: &Report| {
        r.residue
            .iter()
            .any(|r| r.why.starts_with("the program itself"))
    };
    let mut cfg = preset(Preset::Default);
    cfg.force("pe.overlay").unwrap();
    let (out, report) = strip_with(&d, &cfg);
    assert!(out.len() < d.len(), "the forced pass cut nothing");
    assert!(!kept(&report), "{:?}", report.residue);
    assert!(report.forced.iter().any(|f| f.pass == PassId::PeOverlay));

    let mut cfg = preset(Preset::Default);
    cfg.force("elf.trailing-data").unwrap();
    let (out, report) = strip_with(&d, &cfg);
    assert_eq!(out[d.len() - 4096..], d[d.len() - 4096..]);
    assert!(kept(&report), "{:?}", report.residue);
    assert!(report.forced.is_empty(), "{:?}", report.forced);
}

/// Under `max`, `elf.trailing-data` is on but held for the bundle: the section headers'
/// decline must not suggest enabling it.
#[test]
fn held_trailing_data_is_not_suggested() {
    let d = fixture("elf/hello");
    let input = [d.as_slice(), &pyinstaller_archive()].concat();
    let (_, report) = strip_with(&input, &preset(Preset::Max));
    let reasons: Vec<&str> = report.skipped.iter().map(|s| s.reason.as_str()).collect();
    assert!(
        !reasons
            .iter()
            .any(|r| r.contains("enable elf.trailing-data")),
        "{reasons:?}"
    );
}

/// A bundle header is appended data: an offset into the image (a marker kept as data, as in
/// a tool that writes apphosts) is no bundle, even where it reads as a plausible version.
#[test]
fn a_header_inside_the_image_is_no_bundle() {
    let mut d = fixture("pe/dotnet-single.exe");
    let sig = d.windows(32).position(|w| w == DOTNET_SIGNATURE).unwrap();
    let inside = (0..0x400)
        .step_by(4)
        .find(|&o| (1..=32).contains(&u32le(&d, o)))
        .expect("a small value in the headers");
    d[sig - 8..sig].copy_from_slice(&(inside as u64).to_le_bytes());
    let (_, report) = strip_with(&d, &preset(Preset::Max));
    assert!(
        !report.toolchains.iter().any(|t| *t == "dotnet"),
        "{:?}",
        report.toolchains
    );
}
