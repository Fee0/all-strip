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

/// Rust source paths lose the user name and Cargo's directories also where a `src` component is
/// not a crate's (`~/src/...`) and where a registry crate keeps `lib.rs` at its root. Checked
/// through the whole pass: once the Rust heuristic has filled part of a home prefix, the
/// home-prefix scrub that follows no longer finds it.
#[test]
fn rust_source_paths_lose_user_and_registry_host() {
    // (path written into the input, what it must become)
    let cases: [(&[u8], &[u8]); 3] = [
        (
            b"/home/alice/src/mylib/lib.rs",
            b"////////////src/mylib/lib.rs",
        ),
        (
            b"/home/alice/.cargo/registry/src/priv.example.com-0123456789abcdef/foo-1.0.0/lib.rs",
            b"//////////////////////////////////////////////////////////////////foo-1.0.0/lib.rs",
        ),
        (
            b"/usr/local/cargo/registry/src/priv.example.com-0123456789abcdef/foo-1.0.0/lib.rs",
            b"/usr/local/cargo////////////////////////////////////////////////foo-1.0.0/lib.rs",
        ),
    ];
    let mut input = fixture("elf/rhello");
    // Same-length overwrites of standard library panic locations in .rodata, far apart.
    let mut at = 0;
    let mut placed = Vec::new();
    for (path, want) in cases {
        at = (at..input.len() - path.len())
            .find(|&i| {
                input[i..].starts_with(b"/rustc/")
                    && input[i..i + path.len()]
                        .iter()
                        .all(|b| (0x21..0x7f).contains(b))
            })
            .unwrap();
        input[at..at + path.len()].copy_from_slice(path);
        placed.push((at, want));
        at += 256;
    }
    let (out, _) = strip_with(&input, &only(&["scrub.paths"]));
    for (at, want) in placed {
        assert_eq!(
            String::from_utf8_lossy(&out[at..at + want.len()]),
            String::from_utf8_lossy(want)
        );
    }
}

const MODINFO_START: &[u8] = b"\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6";
const MODINFO_END: &[u8] = b"\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2";

/// (offset, length) of every Go module information body between the sentinels.
fn modinfo_bodies(d: &[u8]) -> Vec<(usize, usize)> {
    (0..d.len())
        .filter(|&i| d[i..].starts_with(MODINFO_START))
        .filter_map(|i| {
            let b = i + MODINFO_START.len();
            let len = d[b..].windows(16).position(|w| w == MODINFO_END)?;
            Some((b, len))
        })
        .collect()
}

/// Both copies of the module information (the build info header's and runtime.modinfo's in
/// read-only data) are blanked although path scrubbing rewrote the read-only copy first, with an
/// explicit --scrub-path and with a home directory in a build setting (auto mode).
#[test]
fn go_module_info_is_blanked_after_path_scrubbing() {
    for f in GO.into_iter().chain(["macho/gohello-x86_64"]) {
        let input = fixture(f);
        assert_eq!(modinfo_bodies(&input).len(), 2, "{f}");
        let mut explicit = only(&["scrub.paths", "go.buildinfo"]);
        explicit
            .add_scrub_path("example.com/alice", "example.com/x")
            .unwrap();
        // A home directory in both copies, same length as what it replaces.
        let mut home = input.clone();
        for (b, _) in modinfo_bodies(&input) {
            let at = b + home[b..]
                .windows(14)
                .position(|w| w == b"-buildmode=exe")
                .unwrap();
            home[at..at + 14].copy_from_slice(b"/home/bob/x.go");
        }
        for (input, cfg) in [
            (&input, explicit),
            (&home, only(&["scrub.paths", "go.buildinfo"])),
        ] {
            let (out, report) = strip_with(input, &cfg);
            for (b, len) in modinfo_bodies(&out) {
                assert!(
                    out[b..b + len].iter().all(|&c| c == b'\n'),
                    "{f}: module information left at {b:#x}: {}",
                    String::from_utf8_lossy(&out[b..b + len])
                );
            }
            assert!(
                report
                    .changes
                    .iter()
                    .any(|c| c.pass == "go.buildinfo" && c.what == "Go module information blanked"),
                "{f}: {:?}",
                report.changes
            );
        }
    }
}

/// A sentinel-delimited body in read-only data that is not the header's copy (another Go
/// binary's, kept as data) stays, and the report says only the header's copy was blanked.
#[test]
fn go_module_info_report_names_what_was_blanked() {
    for f in GO {
        let mut input = fixture(f);
        // The first copy is runtime.modinfo's in read-only data, the second the header's.
        let (b, len) = modinfo_bodies(&input)[0];
        let at = b + input[b..b + len]
            .windows(5)
            .position(|w| w == b"GOOS=")
            .unwrap();
        input[at + 5] = b'z';
        let (out, report) = strip_with(&input, &only(&["go.buildinfo"]));
        assert_eq!(out[b..b + len], input[b..b + len], "{f}");
        let c = report
            .changes
            .iter()
            .find(|c| c.pass == "go.buildinfo")
            .unwrap();
        assert!(
            c.what.contains("build info header") && c.what.contains("runtime.modinfo"),
            "{f}: {}",
            c.what
        );
    }
}
