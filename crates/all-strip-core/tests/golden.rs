//! Pins the exact output and report of every fixture under every preset, every pass alone and
//! every non-random mode, so refactoring cannot change behaviour unnoticed.
//!
//! Each line of `golden.txt` is `<fixture> <config> <output hash> <report hash>`. After an
//! intended change, regenerate with `ALL_STRIP_BLESS=1 cargo test -p all-strip-core --features serde --test golden`
//! and review which lines changed.

use std::fmt::Write as _;
use std::path::Path;

mod common;

use all_strip_core::Config;
use common::{configs, inputs};
use sha2::{Digest, Sha256};

fn short(d: impl AsRef<[u8]>) -> String {
    Sha256::digest(d.as_ref())[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn render_one(name: &str, input: &[u8], configs: &[(String, Config)]) -> String {
    let mut out = String::new();
    for (cname, cfg) in configs {
        let (o, r) = match all_strip_core::strip(input, cfg) {
            Ok((data, report)) => (short(&data), short(serde_json::to_vec(&report).unwrap())),
            Err(e) => ("error".to_string(), short(e.to_string())),
        };
        writeln!(out, "{name} {cname} {o} {r}").unwrap();
    }
    out
}

fn render() -> String {
    let configs = configs();
    let fixtures = inputs();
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
    if std::env::var_os("ALL_STRIP_BLESS").is_some() {
        std::fs::write(&golden, &now).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&golden)
        .expect("tests/golden.txt missing; run with ALL_STRIP_BLESS=1")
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
