//! Pins the exact output and report of every fixture under every preset, every pass alone and
//! every non-random mode, so refactoring cannot change behaviour unnoticed.
//!
//! Each line of `golden.txt` is `<fixture> <config> <output hash> <report hash>`. After an
//! intended change, regenerate with `USTRIP_BLESS=1 cargo test -p ustrip-core --test golden`
//! and review which lines changed.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use ustrip_core::{Config, PASSES, Preset};

fn fixtures() -> Vec<(String, PathBuf)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bin");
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
            out.push((name, f));
        }
    }
    out
}

fn configs() -> Vec<(String, Config)> {
    let mut v = vec![
        ("minimal".to_string(), Config::preset(Preset::Minimal)),
        ("default".to_string(), Config::preset(Preset::Default)),
        ("max".to_string(), Config::preset(Preset::Max)),
    ];
    let mut all = Config::empty();
    for p in PASSES {
        all.enable(p.id).unwrap();
    }
    v.push(("all-explicit".to_string(), all));
    for p in PASSES {
        let mut c = Config::empty();
        c.enable(p.id).unwrap();
        v.push((p.id.to_string(), c));
        for m in p.modes.iter().skip(1).filter(|m| **m != "random") {
            let mut c = Config::empty();
            c.enable(p.id).unwrap();
            c.set_mode(p.id, m).unwrap();
            v.push((format!("{}={m}", p.id), c));
        }
    }
    let mut c = Config::empty();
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

fn render_one(name: &str, path: &Path, configs: &[(String, Config)]) -> String {
    let input = std::fs::read(path).unwrap();
    let mut out = String::new();
    for (cname, cfg) in configs {
        let (o, r) = match ustrip_core::strip(&input, cfg) {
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
            .map(|(name, path)| s.spawn(|| render_one(name, path, &configs)))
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
