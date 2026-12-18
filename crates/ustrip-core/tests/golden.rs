//! Pins the exact output and report of every fixture under every preset, every pass alone and
//! every non-random mode, so refactoring cannot change behaviour unnoticed.
//!
//! Each line of `golden.txt` is `<fixture> <config> <output hash> <report hash>`. After an
//! intended change, regenerate with `USTRIP_BLESS=1 cargo test -p ustrip-core --test golden`
//! and review which lines changed.

use std::fmt::Write as _;
use std::path::Path;

mod common;

use common::{as_objc, fat, fixture, fixtures_dir, rename_dylib, sign};
use sha2::{Digest, Sha256};
use ustrip_core::{Config, PASSES, Preset};

fn fixtures() -> Vec<(String, Vec<u8>)> {
    let root = fixtures_dir();
    let mut out = Vec::new();
    for dir in ["elf", "macho", "pe"] {
        let mut files: Vec<_> = std::fs::read_dir(root.join(dir))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for f in files {
            let name = format!("{dir}/{}", f.file_name().unwrap().to_string_lossy());
            out.push((name, std::fs::read(&f).unwrap()));
        }
    }
    out.extend(derived());
    out
}

/// Inputs built from fixtures for layouts no fixture has: appended data and certificate tables in
/// different orders, a fat file whose slices differ, and dylib names in a home directory.
fn derived() -> Vec<(String, Vec<u8>)> {
    let overlay = |mut d: Vec<u8>| {
        d.extend_from_slice(b"OVERLAY-PAYLOAD-0123456789");
        d
    };
    let mingw = fixture("pe/hello.exe");
    vec![
        ("derived/pe-mingw+sig".into(), sign(&mingw)),
        ("derived/pe-mingw+sig+overlay".into(), overlay(sign(&mingw))),
        ("derived/pe-mingw+overlay+sig".into(), sign(&overlay(mingw))),
        ("derived/pe-dll+sig".into(), sign(&fixture("pe/fix.dll"))),
        (
            "derived/elf-hello+overlay".into(),
            overlay(fixture("elf/hello")),
        ),
        (
            "derived/elf-lib+overlay".into(),
            overlay(fixture("elf/libfix.so")),
        ),
        (
            "derived/fat-objc-x86_64+arm64".into(),
            fat(&[
                &as_objc(&fixture("macho/hello-x86_64")),
                &fixture("macho/hello-aarch64"),
            ]),
        ),
        (
            "derived/macho-lib+home-id".into(),
            rename_dylib(
                &fixture("macho/libfix-aarch64.dylib"),
                b"@rpath/libfix.dylib",
                b"/Users/al/libfix.dylib",
            ),
        ),
        (
            "derived/macho-hello+home-dep".into(),
            rename_dylib(
                &fixture("macho/hello-aarch64"),
                b"@rpath/libfix.dylib",
                b"/Users/al/libfix.dylib",
            ),
        ),
    ]
}
fn configs() -> Vec<(String, Config)> {
    let mut v = vec![
        ("minimal".to_string(), Config::preset(Preset::Minimal)),
        ("default".to_string(), Config::preset(Preset::Default)),
        ("max".to_string(), Config::preset(Preset::Max)),
    ];
    let mut all = Config::empty();
    for p in PASSES {
        all.force(p.id).unwrap();
    }
    v.push(("all-forced".to_string(), all));
    for p in PASSES {
        let mut c = Config::empty();
        c.force(p.id).unwrap();
        v.push((p.id.to_string(), c));
        for m in p.modes.iter().skip(1).filter(|m| **m != "random") {
            let mut c = Config::empty();
            c.force(p.id).unwrap();
            c.set_mode(p.id, m).unwrap();
            v.push((format!("{}={m}", p.id), c));
        }
    }
    let mut c = Config::empty();
    c.force("scrub.paths").unwrap();
    c.add_scrub_path("/home/alice", "/src").unwrap();
    c.add_scrub_path("C:\\Users\\alice", "").unwrap();
    v.push(("scrub-path".to_string(), c));
    v
}

fn short(d: impl AsRef<[u8]>) -> String {
    Sha256::digest(d.as_ref())[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn render_one(name: &str, input: &[u8], configs: &[(String, Config)]) -> String {
    let mut out = String::new();
    for (cname, cfg) in configs {
        let (o, r) = match ustrip_core::strip(input, cfg) {
            Ok((data, report)) => (short(&data), short(serde_json::to_vec(&report).unwrap())),
            Err(e) => ("error".to_string(), short(e.to_string())),
        };
        writeln!(out, "{name} {cname} {o} {r}").unwrap();
    }
    out
}

fn render() -> String {
    let configs = configs();
    let fixtures = fixtures();
    std::thread::scope(|s| {
        let handles: Vec<_> = fixtures
            .iter()
            .map(|(name, input)| s.spawn(|| render_one(name, input, &configs)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

#[test]
fn outputs_and_reports_are_unchanged() {
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden.txt");
    let now = render();
    if std::env::var_os("USTRIP_BLESS").is_some() {
        std::fs::write(&golden, &now).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&golden)
        .expect("tests/golden.txt missing; run with USTRIP_BLESS=1")
        .replace("\r\n", "\n");
    let diffs: Vec<String> = want
        .lines()
        .zip(now.lines())
        .filter(|(a, b)| a != b)
        .map(|(a, b)| format!("  was {a}\n  now {b}"))
        .collect();
    assert!(
        diffs.is_empty() && want.lines().count() == now.lines().count(),
        "{} of {} lines differ (output hash, then report hash):\n{}",
        diffs.len(),
        now.lines().count(),
        diffs
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
