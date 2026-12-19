//! Rust programs and dylibs as Cargo and rustc build them: build directories in panic
//! locations, cargo-auditable's dependency list (`.dep-v0`) and crate metadata (`.rustc`).
mod common;

use all_strip_core::{Config, Preset};
use common::*;
use object::{Object, ObjectSection};

/// The `rdep` fixtures: an ELF file built where CI builds (`/usr/local/cargo`, `/build`), a PE
/// file in a Windows home directory and a Mach-O file in a macOS one.
const RDEP: [&str; 3] = ["elf/rdep", "pe/rdep.exe", "macho/rdep-aarch64"];

fn section(d: &[u8], name: &str) -> Option<Vec<u8>> {
    let f = object::File::parse(d).unwrap();
    let s = f.section_by_name(name)?;
    Some(s.data().unwrap().to_vec())
}

fn with(p: Preset, on: &[&str], off: &[&str]) -> Config {
    let mut c = Config::preset(p);
    for id in on {
        c.enable(id).unwrap();
    }
    for id in off {
        c.disable(id).unwrap();
    }
    c
}

/// Only the directories go: the registry crate with its version, `src` and the file name of
/// a build script's output stay, so a panic message still names the code. Outside a home
/// directory only Cargo's own directories go: the text in front may be another string's.
#[test]
fn cargo_build_directories_are_scrubbed() {
    for f in RDEP {
        let input = fixture(f);
        let (out, report) = strip_with(&input, &only(&["scrub.paths"]));
        assert_eq!(out.len(), input.len(), "{f}: size changed");
        assert!(
            report.changes.iter().any(|c| c.pass == "scrub.paths"
                && c.what.contains("build directories of 3 Rust source paths")),
            "{f}: {:?}",
            report.changes
        );
        for gone in [
            &b"crates.io-1949cf8c6b5b557f"[..],
            b"acme-billing-5bd6122274fc2f04",
            b"9346127",
            b"rdep-0123456789abcdef",
            b"/Users/alice",
            b"\\Users\\alice",
        ] {
            assert!(
                !contains(&out, gone),
                "{f}: {} left",
                String::from_utf8_lossy(gone)
            );
        }
        if f.starts_with("elf/") {
            assert!(contains(&out, b"/usr/local/cargo/git//////"), "{f}");
        }
        for kept in [&b"acme-util-0.3.1"[..], b"generated.rs"] {
            assert!(
                contains(&out, kept),
                "{f}: {}",
                String::from_utf8_lossy(kept)
            );
        }
        // The linker's paths in the Mach-O debug map go with macho.stabs.
        let (out, _) = strip_with(&input, &preset(Preset::Max));
        assert!(!contains(&out, b"alice"), "{f}: user name left");
        // Off by default, and reported.
        let (_, report) = strip_with(&input, &preset(Preset::Default));
        assert!(
            report.residue.iter().any(|r| r
                .what
                .contains("the build directories of 3 Rust source paths")),
            "{f}: {:?}",
            report.residue
        );
    }
}

/// The `rci` fixtures: rdep's modules built as GitHub Actions builds them, in a Linux container
/// job (/github/home, /__w/acme/acme), on Windows (C:\Users\runneradmin, D:\a\acme\acme) and on
/// macOS (/Users/runner, /Users/runner/work/acme/acme), with the checkout compiled in.
const RCI: [&str; 3] = ["elf/rci", "pe/rci.exe", "macho/rci-aarch64"];

/// A CI runner's home and checkout name the build machine and the repository. They mark where
/// a path starts, so they go whole: in front of Rust source paths, and in other paths too (the
/// checkout's assets directory).
#[test]
fn ci_runner_paths_are_scrubbed() {
    for f in RCI {
        let input = fixture(f);
        assert!(contains(&input, b"acme/assets"), "{f}");
        let (out, report) = strip_with(&input, &only(&["scrub.paths"]));
        assert_eq!(out.len(), input.len(), "{f}: size changed");
        for gone in [
            &b"/github/"[..],
            b"/__w/",
            b"acme/acme",
            b"acme\\acme",
            b"runneradmin",
            b"runner/work",
            b"crates.io-1949cf8c6b5b557f",
            b"rdep-0123456789abcdef",
        ] {
            assert!(
                !contains(&out, gone),
                "{f}: {} left",
                String::from_utf8_lossy(gone)
            );
        }
        for kept in [&b"acme-util-0.3.1"[..], b"generated.rs", b"assets"] {
            assert!(
                contains(&out, kept),
                "{f}: {}",
                String::from_utf8_lossy(kept)
            );
        }
        assert!(report.changes.iter().any(|c| c.pass == "scrub.paths"));
        // Off by default, and reported.
        let (_, report) = strip_with(&input, &preset(Preset::Default));
        assert!(
            report
                .residue
                .iter()
                .any(|r| r.what.contains("CI runner path")),
            "{f}: {:?}",
            report.residue
        );
    }
}

/// The crate directory names a dependency with its exact version: scrub.crate-dirs fills it too,
/// in the paths scrub.paths finds, so only the file inside the crate stays. On without
/// scrub.paths as well. Off by default, and in max.
#[test]
fn crate_directories_are_scrubbed() {
    for f in RDEP.iter().chain(&RCI) {
        let input = fixture(f);
        assert!(contains(&input, b"acme-util-0.3.1"), "{f}");
        for passes in [
            &["scrub.crate-dirs"][..],
            &["scrub.crate-dirs", "scrub.paths"],
        ] {
            let (out, report) = strip_with(&input, &only(passes));
            assert_eq!(out.len(), input.len(), "{f}: size changed");
            assert!(!contains(&out, b"acme-util-0.3.1"), "{f} {passes:?}");
            assert!(contains(&out, b"src/lib.rs"), "{f} {passes:?}");
            assert!(
                report.changes.iter().any(|c| c.pass == "scrub.crate-dirs"),
                "{f} {passes:?}: {:?}",
                report.changes
            );
        }
        let (out, _) = strip_with(&input, &preset(Preset::Max));
        assert!(!contains(&out, b"acme-util-0.3.1"), "{f}");
        let (out, report) = strip_with(&input, &preset(Preset::Default));
        assert!(contains(&out, b"acme-util-0.3.1"), "{f}");
        assert!(
            report
                .residue
                .iter()
                .any(|r| r.why.starts_with("kept (enable scrub.crate-dirs")),
            "{f}: {:?}",
            report.residue
        );
    }
}

/// Only SBOM and vulnerability scanners read cargo-auditable's list. ELF keeps it unloaded and
/// loses it with the section headers; PE and Mach-O load it, so it is zeroed in place.
#[test]
fn cargo_auditable_dependency_list() {
    let blob = fixture("../src/rdep.dep-v0");
    for f in RDEP {
        let input = fixture(f);
        assert_eq!(section(&input, ".dep-v0").unwrap(), blob, "{f}");
        let (out, report) = strip_with(&input, &preset(Preset::Default));
        assert!(
            report.changes.iter().any(|c| c.pass == "rust.audit-data"),
            "{f}"
        );
        assert!(!contains(&out, &blob[..32]), "{f}: list left");
        if f.starts_with("elf/") {
            assert!(section(&out, ".dep-v0").is_none());
        } else {
            let s = section(&out, ".dep-v0").unwrap();
            assert!(s.len() >= blob.len() && s.iter().all(|&b| b == 0), "{f}");
        }
        // Off: it stays whole, the ELF section headers with it, and it is reported.
        let (out, report) = strip_with(&input, &with(Preset::Default, &[], &["rust.audit-data"]));
        assert_eq!(section(&out, ".dep-v0").unwrap(), blob, "{f}");
        assert!(
            report.residue.iter().any(|r| r.what.contains(".dep-v0")),
            "{f}: {:?}",
            report.residue
        );
        if f.starts_with("elf/") {
            assert!(
                report
                    .skipped
                    .iter()
                    .any(|s| s.pass == "elf.section-headers" && s.reason.contains(".dep-v0"))
            );
        }
    }
}

/// Only rustc reads a dylib's crate metadata, to compile against it. PE and Mach-O load it,
/// so it is zeroed in place. A proc-macro library keeps it: rustc loads that one.
#[test]
fn rust_dylib_crate_metadata_is_zeroed() {
    for (f, pass) in [
        ("pe/rdylib.dll", "pe.rust-metadata"),
        ("macho/librdylib-x86_64.dylib", "macho.rust-metadata"),
    ] {
        let input = fixture(f);
        let meta = section(&input, ".rustc").unwrap();
        assert!(meta.starts_with(b"rust"), "{f}");
        for p in [Preset::Default, Preset::Max] {
            let (out, report) = strip_with(&input, &preset(p));
            assert!(report.changes.iter().any(|c| c.pass == pass), "{f}");
            assert!(
                section(&out, ".rustc").unwrap().iter().all(|&b| b == 0),
                "{f}"
            );
        }
        let (out, report) = strip_with(&input, &with(Preset::Default, &[], &[pass]));
        assert_eq!(section(&out, ".rustc").unwrap(), meta, "{f}");
        assert!(
            report.residue.iter().any(|r| r.what.contains(".rustc")),
            "{f}"
        );

        // The proc-macro table's symbol name, written over the end of the metadata.
        let mut pm = input.clone();
        let at = pm.windows(meta.len()).position(|w| w == meta).unwrap() + meta.len() - 64;
        pm[at..at + 25].copy_from_slice(b"__rustc_proc_macro_decls_");
        let (out, report) = strip_with(&pm, &preset(Preset::Max));
        assert!(
            contains(&out, &pm[at - 64..at + 25]),
            "{f}: metadata changed"
        );
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.pass == pass && s.reason.contains("proc-macro")),
            "{f}"
        );
    }
}
