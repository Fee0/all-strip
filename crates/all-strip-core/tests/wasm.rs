//! WebAssembly modules: custom sections go by pass, the strings in data segments are scrubbed,
//! and every other section comes out unchanged.
mod common;

use all_strip_core::{Error, Preset};
use common::*;

/// The custom section names of a module, in order, and its other sections as (id, contents).
fn sections(d: &[u8]) -> (Vec<String>, Vec<(u8, Vec<u8>)>) {
    let leb = |at: &mut usize| -> usize {
        let mut v = 0;
        for i in 0.. {
            let b = d[*at];
            *at += 1;
            v |= usize::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                break;
            }
        }
        v
    };
    assert_eq!(&d[..8], b"\0asm\x01\0\0\0");
    let (mut custom, mut other) = (Vec::new(), Vec::new());
    let mut at = 8;
    while at < d.len() {
        let id = d[at];
        at += 1;
        let size = leb(&mut at);
        let body = at..at + size;
        at += size;
        if id == 0 {
            let mut n = body.start;
            let len = leb(&mut n);
            custom.push(String::from_utf8_lossy(&d[n..n + len]).into_owned());
        } else {
            other.push((id, d[body].to_vec()));
        }
    }
    (custom, other)
}

/// `d` with a custom section `name` appended.
fn with_custom(d: &[u8], name: &str) -> Vec<u8> {
    let mut body = vec![name.len() as u8];
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(b"payload");
    let mut out = d.to_vec();
    out.push(0);
    out.push(body.len() as u8);
    out.extend(body);
    out
}

#[test]
fn custom_sections_go_by_pass() {
    let input = fixture("wasm/whello.wasm");
    let (custom, code) = sections(&input);
    for name in [
        ".debug_info",
        "name",
        "producers",
        "target_features",
        ".dep-v0",
    ] {
        assert!(custom.iter().any(|c| c == name), "{name}: {custom:?}");
    }
    // Safe passes only: DWARF and the producers section.
    let (out, _) = strip_with(&input, &preset(Preset::Minimal));
    let (left, _) = sections(&out);
    assert!(
        left.iter()
            .all(|c| !c.starts_with(".debug_") && c != "producers")
    );
    assert!(left.iter().any(|c| c == "name"), "{left:?}");
    // Default: every custom section the toolchain wrote.
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    let (left, after) = sections(&out);
    assert!(left.is_empty(), "{left:?}");
    for pass in [
        "wasm.debug",
        "wasm.names",
        "wasm.producers",
        "wasm.other-custom",
        "rust.audit-data",
    ] {
        assert!(report.changes.iter().any(|c| c.pass == pass), "{pass}");
    }
    // The paths in the data segment stay by default; nothing else changes.
    assert_eq!(after, code);
    assert!(contains(&out, b"/home/alice/.cargo/registry"));
    // The producers section named the compiler and its version.
    assert!(!contains(&out, b"1.99.0"));
    assert!(out.len() < input.len() / 10);
}

/// The strings in data segments are scrubbed in place, as in other formats' read-only data;
/// the code and every other section stay.
#[test]
fn data_segments_are_scrubbed() {
    let input = fixture("wasm/whello.wasm");
    let (_, before) = sections(&input);
    let (out, report) = strip_with(&input, &preset(Preset::Max));
    assert!(!contains(&out, b"alice"));
    assert!(!contains(&out, b"acme-util-0.3.1"));
    assert!(!contains(&out, b"b940084d7eb6a299eb4bfeb8e34901bc051e7ac4"));
    for pass in ["scrub.paths", "scrub.crate-dirs"] {
        assert!(report.changes.iter().any(|c| c.pass == pass), "{pass}");
    }
    let (_, after) = sections(&out);
    assert_eq!(before.len(), after.len());
    for ((id, a), (_, b)) in before.iter().zip(&after) {
        if *id != 11 {
            assert_eq!(a, b, "section {id}");
        } else {
            assert_eq!(a.len(), b.len());
        }
    }
    // The export a host calls keeps its name.
    assert!(contains(&out, b"plugin_nth"));
}

/// A custom section no toolchain is known to write may be a host's or a tool's: it stays unless
/// the pass is forced. dylink.0, which the loader of a shared module reads, always stays.
#[test]
fn unknown_custom_sections_stay_unless_forced() {
    let input = with_custom(
        &with_custom(&fixture("wasm/whello.wasm"), "host-plugin-abi"),
        "dylink.0",
    );
    for p in [Preset::Default, Preset::Max] {
        let (out, report) = strip_with(&input, &preset(p));
        let (left, _) = sections(&out);
        assert_eq!(left, ["host-plugin-abi", "dylink.0"], "{p:?}");
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.pass == "wasm.other-custom" && s.reason.contains("host-plugin-abi")),
            "{p:?}: {:?}",
            report.skipped
        );
    }
    // With the pass off, the report says what removes it.
    let (_, report) = strip_with(&input, &preset(Preset::Minimal));
    assert!(
        report.residue.iter().any(
            |r| r.what.contains("host-plugin-abi") && r.why.contains("force wasm.other-custom")
        ),
        "{:?}",
        report.residue
    );
    let mut cfg = preset(Preset::Default);
    cfg.force("wasm.other-custom").unwrap();
    let (out, report) = strip_with(&input, &cfg);
    assert_eq!(sections(&out).0, ["dylink.0"]);
    assert!(report.forced.iter().any(|f| f.pass == "wasm.other-custom"));
}

/// Object files (a linking section) and components are not linked modules.
#[test]
fn object_files_and_components_are_refused() {
    let object = with_custom(&fixture("wasm/whello.wasm"), "linking");
    assert!(matches!(
        all_strip_core::strip(&object, &preset(Preset::Default)),
        Err(Error::Unsupported(_))
    ));
    let mut component = fixture("wasm/whello.wasm");
    component[4..8].copy_from_slice(&[0x0d, 0, 1, 0]);
    assert!(matches!(
        all_strip_core::strip(&component, &preset(Preset::Default)),
        Err(Error::Unsupported(_))
    ));
}

/// The sections that point to separate debug information or a source map go with
/// wasm.debuglink, in the default preset; the minimal one keeps them.
#[test]
fn debug_links_are_removed() {
    let mut input = fixture("wasm/whello.wasm");
    for name in ["sourceMappingURL", "external_debug_info", "build_id"] {
        input = with_custom(&input, name);
    }
    let (_, code) = sections(&input);
    let (out, report) = strip_with(&input, &preset(Preset::Minimal));
    let (left, _) = sections(&out);
    for name in ["sourceMappingURL", "external_debug_info", "build_id"] {
        assert!(left.iter().any(|c| c == name), "{name}: {left:?}");
    }
    assert!(
        report
            .residue
            .iter()
            .any(|r| r.pass.is_some_and(|p| p.as_str() == "wasm.debuglink"))
    );
    let (out, report) = strip_with(&input, &preset(Preset::Default));
    let (left, after) = sections(&out);
    assert!(left.is_empty(), "{left:?}");
    assert_eq!(
        report
            .changes
            .iter()
            .filter(|c| c.pass == "wasm.debuglink")
            .count(),
        3
    );
    assert_eq!(after, code);
}

/// A kept source map addresses instructions by their offset in the file: removing a custom
/// section in front of the code moves them, and the report warns.
#[test]
fn moving_the_code_under_a_kept_source_map_warns() {
    let whello = fixture("wasm/whello.wasm");
    let front = with_custom(&whello[..8], "producers");
    let input = with_custom(&[&front[..], &whello[8..]].concat(), "sourceMappingURL");
    let mut cfg = preset(Preset::Default);
    cfg.disable("wasm.debuglink").unwrap();
    let (out, report) = strip_with(&input, &cfg);
    assert_eq!(sections(&out).0, ["sourceMappingURL"]);
    assert!(
        report.warnings.iter().any(|w| w.contains("source map")),
        "{:?}",
        report.warnings
    );
    // The data segments, scrubbed in place, move with their section and still validate.
    let (out, report) = strip_with(&input, &preset(Preset::Max));
    assert!(!contains(&out, b"alice"));
    assert!(report.changes.iter().any(|c| c.pass == "scrub.paths"));
    // Removed with it, or nothing in front of the code: no warning.
    for (input, cfg) in [
        (input.clone(), preset(Preset::Default)),
        (with_custom(&whello, "sourceMappingURL"), {
            let mut c = preset(Preset::Default);
            c.disable("wasm.debuglink").unwrap();
            c
        }),
    ] {
        let (_, report) = strip_with(&input, &cfg);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    }
}
