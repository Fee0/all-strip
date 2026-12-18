mod common;

use all_strip_core::{Config, Preset};
use common::*;

const GO: [&str; 3] = ["elf/gohello", "pe/gohello.exe", "macho/gohello-arm64"];

#[test]
fn home_paths_are_scrubbed_in_place() {
    for f in [
        "elf/libfix.so",
        "elf/rhello",
        "pe/rhello.exe",
        "macho/libfix-x86_64.dylib",
        "elf/gohello",
    ] {
        let input = fixture(f);
        // Alone: same size, nothing but scrubbing.
        let (out, report) = strip_with(&input, &only(&["scrub.paths"]));
        assert_eq!(out.len(), input.len(), "{f}: size changed");
        assert!(report.changes.iter().all(|c| c.pass == "scrub.paths"));
        // With the debug info gone too, no home path is left anywhere.
        let mut c = Config::preset(Preset::Default);
        c.enable("scrub.paths").unwrap();
        let (out, _) = strip_with(&input, &c);
        assert!(
            !contains(&out, b"/home/alice/") && !contains(&out, b"/Users/alice/"),
            "{f}: home path left"
        );
        // Off by default, but reported as residue (in Rust binaries as source paths).
        let (_, report) = strip_with(&input, &preset(Preset::Default));
        assert!(
            report
                .residue
                .iter()
                .any(|r| r.what.contains("home-directory paths")
                    || r.what.contains("Rust source paths")),
            "{f}: no residue entry"
        );
    }
}

#[test]
fn explicit_scrub_path_pads_with_separators() {
    let input = fixture("elf/libfix.so");
    let mut c = Config::preset(Preset::Default);
    c.enable("scrub.paths").unwrap();
    c.add_scrub_path("/home/alice/work", "/src").unwrap();
    c.set_mode("scrub.paths", "explicit").unwrap();
    c.add_scrub_path("/home/nobody", "").unwrap();
    let (out, report) = strip_with(&input, &c);
    assert!(!contains(&out, b"/home/alice/work"));
    assert!(contains(&out, b"/src////////////"));
    // Every configured path is reported with its count, a path never found too.
    let counts: Vec<_> = report
        .scrub_paths
        .iter()
        .map(|m| (m.from.as_str(), m.matches))
        .collect();
    assert!(matches!(counts[..], [("/home/alice/work", n), ("/home/nobody", 0)] if n > 0));
}

#[test]
fn rustc_commit_is_zeroed() {
    let input = fixture("elf/rhello");
    let (out, _) = strip_with(&input, &only(&["scrub.rustc-commit"]));
    assert!(
        contains(&input, b"/rustc/")
            && !contains(&input, &[b"/rustc/".as_slice(), &[b'0'; 40]].concat())
    );
    assert!(contains(
        &out,
        &[b"/rustc/".as_slice(), &[b'0'; 40], b"/"].concat()
    ));
    let text = String::from_utf8_lossy(&out);
    for (i, _) in text.match_indices("/rustc/") {
        let h = &text[i + 7..(i + 47).min(text.len())];
        assert!(
            h.chars().all(|c| c == '0') || !h.chars().all(|c| c.is_ascii_hexdigit()),
            "commit left: {h}"
        );
    }
}

#[test]
fn go_build_info_and_build_id() {
    for f in GO {
        let input = fixture(f);
        assert!(contains(&input, b"example.com/alice/gohello"), "{f}");
        let (out, report) = strip_with(&input, &only(&["go.buildinfo", "go.buildid"]));
        assert!(
            !contains(&out, b"example.com/alice/gohello"),
            "{f}: module path left"
        );
        assert!(report.toolchains.iter().any(|t| t == "go"));
        // In the text on PE and Mach-O, in .note.go.buildid on ELF.
        assert!(
            report.changes.iter().any(|c| c.pass == "go.buildid"),
            "{f}: build ID not found"
        );
        if contains(&input, b"\xff Go build ID: \"") {
            let at = out
                .windows(15)
                .position(|w| w == b"\xff Go build ID: ")
                .unwrap()
                + 16;
            assert!(
                out[at..at + 20].iter().all(|&b| b == b'0' || b == b'/'),
                "{f}: build ID left"
            );
        }
    }
}

#[test]
fn mingw_gcc_idents_are_removed_by_default() {
    let input = fixture("pe/hello.exe");
    assert!(contains(&input, b"GCC: ("));
    let (out, _) = strip_with(&input, &preset(Preset::Default));
    assert!(!contains(&out, b"GCC: ("));
}

#[test]
fn max_preset_leaves_no_build_user_anywhere() {
    for f in [
        "elf/hello",
        "elf/libfix.so",
        "elf/rhello",
        "elf/gohello",
        "pe/hello.exe",
        "pe/rhello.exe",
        "pe/gohello.exe",
        "pe/msvc-hello.exe",
        "macho/hello-x86_64",
        "macho/gohello-arm64",
        "macho/standalone-fat",
    ] {
        let (out, _) = strip_with(&fixture(f), &preset(Preset::Max));
        assert!(!contains(&out, b"alice"), "{f}: user name left");
    }
}

/// The test binary links all-strip-core, so it holds every magic byte string all-strip searches for
/// (Go headers and sentinels, the PyInstaller cookie, `GCC: (`) as constants. None of the
/// content-matching passes may fire on them.
#[test]
fn own_constants_are_not_mistaken_for_payloads() {
    let me = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    assert!(contains(&me, b"\xff Go buildinf:") && contains(&me, b"MEI\x0c\x0b\x0a\x0b\x0e"));
    let (_, report) = strip_with(&me, &preset(Preset::Max));
    for t in ["go", "pyinstaller"] {
        assert!(
            !report.toolchains.iter().any(|x| x == t),
            "false toolchain {t}"
        );
    }
    for c in &report.changes {
        assert!(
            !c.pass.as_str().starts_with("go.") && c.pass != "scrub.compiler-ident",
            "false match: {} {}",
            c.pass,
            c.what
        );
    }
}

/// Without section headers the scrub falls back to read-only segments; the dynamic string table
/// (DT_RUNPATH, DT_NEEDED) in them must stay untouched, so a second run is a no-op.
#[test]
fn headerless_elf_keeps_runpath() {
    let mut c = Config::preset(Preset::Default);
    c.enable("scrub.paths").unwrap();
    let input = fixture("elf/hello");
    let (once, _) = strip_with(&input, &c);
    assert!(
        contains(&once, b"/home/alice"),
        "fixture RUNPATH expected to hold the build path"
    );
    let (twice, report) = strip_with(&once, &c);
    assert!(
        !report.changed(),
        "second run changed: {:?}",
        report.changes
    );
    assert_eq!(once, twice);
}
