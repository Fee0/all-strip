//! End-to-end tests over the fixtures in `tests/fixtures`.
//!
//! - Every fixture is stripped with each preset and with each pass alone; stripping must succeed
//!   (the core validates every output) and a second run with the same settings must change
//!   nothing, except in the random modes, which draw a new ID each run.
//! - Fixtures for the current host (chosen by its OS and architecture) are executed before and
//!   after stripping; stdout and the exit code must be identical, and stderr too unless a
//!   diagnostic or risky pass ran. Every such fixture must be run at least once, and a missing
//!   loader or runtime (musl's loader, or a .NET runtime 8 or later) fails the test;
//!   `ALL_STRIP_SKIP_HOSTS=linux-x86_64-musl` or `windows-x86_64-dotnet` opts out.
//! - The manifest lists exactly the fixture files, and all of them must be present.
//! - The CLI is exercised end to end on one fixture.

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

mod common;

use all_strip_core::{Config, PASSES, Preset, Target};
use common::{fixtures_dir as root, scratch, skip};

struct Fixture {
    path: String,
    host: String,
    deps: Vec<(String, String)>,
}

impl Fixture {
    fn bytes(&self) -> Vec<u8> {
        fs::read(root().join("bin").join(&self.path)).unwrap()
    }
    fn target(&self) -> Target {
        match self.path.split('/').next().unwrap() {
            "elf" => Target::Elf,
            "pe" => Target::Pe,
            "macho" => Target::MachO,
            "wasm" => Target::Wasm,
            dir => panic!("fixture directory {dir}"),
        }
    }
}

fn fixtures() -> Vec<Fixture> {
    let text = fs::read_to_string(root().join("manifest.txt")).expect("manifest");
    let all: Vec<Fixture> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut it = l.split_whitespace();
            let path = it.next().unwrap().to_string();
            let host = it.next().unwrap().to_string();
            let deps = it
                .map(|d| match d.split_once('=') {
                    Some((src, name)) => (src.to_string(), name.to_string()),
                    None => (d.to_string(), d.rsplit('/').next().unwrap().to_string()),
                })
                .collect();
            Fixture { path, host, deps }
        })
        .collect();
    // The fixtures are checked in: a missing one is an error, not something to skip.
    let missing: Vec<&str> = all
        .iter()
        .filter(|f| !root().join("bin").join(&f.path).exists())
        .map(|f| f.path.as_str())
        .collect();
    assert!(
        missing.is_empty(),
        "fixtures missing (run tests/fixtures/build.sh): {missing:?}"
    );
    all
}

const MUSL_LOADER: &str = "/lib/ld-musl-x86_64.so.1";

/// The hosts whose fixtures this machine must run, from its OS and architecture alone, so that a
/// missing loader fails the test instead of skipping fixtures. `ALL_STRIP_SKIP_HOSTS`
/// (comma-separated host names) opts out explicitly.
fn hosts_here() -> Vec<&'static str> {
    let mut hosts = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => vec!["linux-x86_64", "linux-x86_64-musl"],
        ("windows", "x86_64") => vec!["windows-x86_64", "windows-x86_64-dotnet"],
        // x86_64 code runs on Apple silicon through Rosetta.
        ("macos", "x86_64") => vec!["macos-x86_64", "macos-any"],
        ("macos", "aarch64") => vec!["macos-aarch64", "macos-x86_64", "macos-any"],
        _ => vec![],
    };
    if let Ok(skip) = std::env::var("ALL_STRIP_SKIP_HOSTS") {
        hosts.retain(|h| !skip.split(',').any(|s| s.trim() == *h));
    }
    hosts
}

/// Whether `dotnet --list-runtimes` lists a .NET runtime the .NET fixtures run on (8 or later).
fn dotnet_runtime() -> bool {
    let Ok(out) = Command::new("dotnet").arg("--list-runtimes").output() else {
        return false;
    };
    String::from_utf8_lossy(&out.stdout).lines().any(|l| {
        l.strip_prefix("Microsoft.NETCore.App ")
            .and_then(|v| v.split('.').next()?.parse::<u32>().ok())
            .is_some_and(|major| major >= 8)
    })
}

#[test]
fn manifest_lists_every_fixture() {
    let listed: std::collections::BTreeSet<String> =
        fixtures().into_iter().map(|f| f.path).collect();
    let mut on_disk = std::collections::BTreeSet::new();
    for dir in ["elf", "pe", "macho", "wasm"] {
        for e in fs::read_dir(root().join("bin").join(dir)).unwrap() {
            let name = e.unwrap().file_name().to_string_lossy().into_owned();
            on_disk.insert(format!("{dir}/{name}"));
        }
    }
    assert_eq!(
        listed, on_disk,
        "tests/fixtures/manifest.txt and tests/fixtures/bin differ"
    );
}

/// The settings each fixture is stripped with: the presets and every applicable pass alone.
/// The flag says whether stderr must stay identical.
fn variants(target: Target) -> Vec<(String, Config, bool)> {
    let mut v = vec![
        ("minimal".to_string(), Config::preset(Preset::Minimal), true),
        ("default".to_string(), Config::preset(Preset::Default), true),
        ("max".to_string(), Config::preset(Preset::Max), false),
    ];
    for p in PASSES
        .iter()
        .filter(|p| p.target == target || p.target == Target::Any)
    {
        // The pass alone in each mode.
        for mode in std::iter::once(None).chain(p.modes.iter().copied().skip(1).map(Some)) {
            let mut c = Config::empty();
            c.force(p.id).unwrap();
            // Any edit invalidates an ad-hoc signature, which Apple silicon enforces; keep the
            // refresh on so a single pass is judged on its own effect.
            if target == Target::MachO && p.id != "macho.code-signature" {
                c.enable("macho.adhoc-signature").unwrap();
            }
            let name = match mode {
                Some(m) => {
                    c.set_mode(p.id, m).unwrap();
                    format!("{}={m}", p.id)
                }
                None => p.id.to_string(),
            };
            v.push((name, c, p.default_on()));
        }
    }
    v
}

/// Modes that remove or redirect load paths by design (all of RPATH, including `$ORIGIN`; all
/// of LC_RPATH; dependencies to `@loader_path/`). Whether a program still finds its libraries
/// then depends on where they are, so these are checked for idempotency but not run.
const LOAD_PATH_MODES: &[&str] = &[
    "elf.rpath=remove",
    "macho.rpath=remove",
    "macho.dylib-paths=loader-path",
];

/// A random mode draws a new ID on every run, so its output is never a fixed point.
fn is_random(variant: &str) -> bool {
    variant.ends_with("=random")
}

/// Pass/fixture combinations that are expected to stop the program from running.
fn expected_to_break(pass: &str, f: &Fixture) -> bool {
    // Apple silicon refuses unsigned code (a fat file runs its arm64 slice there).
    (pass == "macho.code-signature"
        && (f.host == "macos-aarch64"
            || (f.host == "macos-any" && std::env::consts::ARCH == "aarch64")))
        // Forced, the overlay pass overrides its hold and cuts the bundled program.
        || (pass == "pe.overlay" && f.path == "pe/dotnet-single.exe")
}

fn write_executable(p: &Path, data: &[u8]) {
    fs::write(p, data).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

/// Writes `binary` under the fixture's name into `dir`, with its dependencies next to it,
/// stripped with `cfg` when given (so stripped libraries get loaded too). Returns the path and
/// whether stripping changed any dependency.
fn stage(f: &Fixture, dir: &Path, binary: &[u8], cfg: Option<&Config>) -> (PathBuf, bool) {
    let dest = dir.join(f.path.rsplit('/').next().unwrap());
    write_executable(&dest, binary);
    let mut changed = false;
    for (src, as_name) in &f.deps {
        let mut lib = fs::read(root().join("bin").join(src)).unwrap();
        if let Some(cfg) = cfg {
            let (out, report) = all_strip_core::strip(&lib, cfg)
                .unwrap_or_else(|e| panic!("{src} (dependency of {}) failed: {e}", f.path));
            changed |= report.changed();
            lib = out;
        }
        write_executable(&dir.join(as_name), &lib);
    }
    (dest, changed)
}

fn run(exe: &Path) -> (String, String, Option<i32>) {
    let mut tries = 0;
    let out = loop {
        match Command::new(exe)
            .arg("arg-one")
            .current_dir(exe.parent().unwrap())
            .env("RUST_BACKTRACE", "0")
            .output()
        {
            // ETXTBSY ("text file busy"): the fixtures are written and run on several threads,
            // and a child another thread is starting holds a copy of this file's write handle
            // until it execs. That passes quickly.
            Err(e) if cfg!(unix) && e.raw_os_error() == Some(26) && tries < 100 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            r => break r.unwrap_or_else(|e| panic!("cannot run {}: {e}", exe.display())),
        }
    };
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code(),
    )
}

/// Strips `input` with `cfg` twice: the second run must change nothing.
fn check_idempotent(path: &str, name: &str, input: &[u8], cfg: &Config) -> Result<(), String> {
    let (out, report) =
        all_strip_core::strip(input, cfg).map_err(|e| format!("{path} [{name}] failed: {e}"))?;
    if is_random(name) {
        return Ok(());
    }
    let (again, report2) = all_strip_core::strip(&out, cfg)
        .map_err(|e| format!("{path} [{name}] second run failed: {e}"))?;
    if report2.changed() || again != out {
        return Err(format!(
            "{path} [{name}] is not idempotent; first run: {:?}\nsecond run: {:?}",
            report.changes, report2.changes
        ));
    }
    Ok(())
}

#[test]
fn every_fixture_strips_and_is_idempotent() {
    let fixtures: Vec<(Fixture, Vec<u8>)> = fixtures()
        .into_iter()
        .map(|f| {
            let d = f.bytes();
            (f, d)
        })
        .collect();
    // Every (fixture, variant) on its own, shared out to all CPUs.
    let jobs: Vec<(usize, String, Config)> = fixtures
        .iter()
        .enumerate()
        .flat_map(|(i, (f, _))| {
            variants(f.target())
                .into_iter()
                .map(move |(name, cfg, _)| (i, name, cfg))
        })
        .collect();
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let mut failures: Vec<(usize, String)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut out = Vec::new();
                    loop {
                        let j = next.fetch_add(1, Ordering::Relaxed);
                        let Some((i, name, cfg)) = jobs.get(j) else {
                            return out;
                        };
                        let (f, input) = &fixtures[*i];
                        let r = catch_unwind(AssertUnwindSafe(|| {
                            check_idempotent(&f.path, name, input, cfg)
                        }))
                        .unwrap_or_else(|_| Err(format!("{} [{name}] panicked", f.path)));
                        if let Err(e) = r {
                            out.push((j, e));
                        }
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    failures.sort_by_key(|(j, _)| *j);
    assert!(
        failures.is_empty(),
        "{} of {} runs failed:\n{}",
        failures.len(),
        jobs.len(),
        failures
            .iter()
            .map(|(_, e)| e.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn runnable_fixtures_behave_identically() {
    let all = fixtures();
    let hosts = hosts_here();
    let runnable: Vec<&Fixture> = all
        .iter()
        .filter(|f| hosts.contains(&f.host.as_str()))
        .collect();
    if runnable.is_empty() {
        skip("no fixtures for this host, so run-equivalence is not checked");
        return;
    }
    if hosts.contains(&"linux-x86_64-musl") {
        assert!(
            Path::new(MUSL_LOADER).exists(),
            "{MUSL_LOADER} is missing: install musl (apt-get install musl), or set \
             ALL_STRIP_SKIP_HOSTS=linux-x86_64-musl to skip its fixtures"
        );
    }
    if hosts.contains(&"windows-x86_64-dotnet") {
        assert!(
            dotnet_runtime(),
            "no .NET runtime (8 or later) found: install one, or set \
             ALL_STRIP_SKIP_HOSTS=windows-x86_64-dotnet to skip its fixtures"
        );
    }
    // The fixtures run side by side, each in its own scratch directories.
    let results: Vec<Result<usize, String>> = std::thread::scope(|s| {
        let handles: Vec<_> = runnable
            .iter()
            .map(|f| s.spawn(move || run_variants(f)))
            .collect();
        handles
            .into_iter()
            .zip(&runnable)
            .map(|(h, f)| {
                h.join()
                    .unwrap_or_else(|_| Err(format!("{}: panicked", f.path)))
            })
            .collect()
    });
    let failures: Vec<&str> = results
        .iter()
        .filter_map(|r| r.as_ref().err().map(String::as_str))
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let checked: usize = results.iter().flatten().sum();
    eprintln!("run-equivalence: {checked} stripped variants behaved identically");
}

/// Runs `f` and each stripped variant of it that changed something, and compares what they
/// print. Returns how many variants ran.
fn run_variants(f: &Fixture) -> Result<usize, String> {
    let mut checked = 0;
    let input = f.bytes();
    let base_dir = scratch("orig");
    let base = run(&stage(f, &base_dir, &input, None).0);
    // Every fixture prints: an original that printed nothing did not start, and its stripped
    // copies would compare equal for nothing.
    if base.0.is_empty() {
        return Err(format!(
            "{}: the original printed nothing (exit code {:?}); stderr: {}",
            f.path, base.2, base.1
        ));
    }
    for (name, cfg, compare_stderr) in variants(f.target()) {
        let (out, report) = all_strip_core::strip(&input, &cfg)
            .map_err(|e| format!("{} [{name}] failed: {e}", f.path))?;
        if expected_to_break(&name, f) || LOAD_PATH_MODES.contains(&name.as_str()) {
            continue;
        }
        let dir = scratch("run");
        let (exe, deps_changed) = stage(f, &dir, &out, Some(&cfg));
        if !report.changed() && !deps_changed {
            let _ = fs::remove_dir_all(&dir);
            continue;
        }
        let got = run(&exe);
        let _ = fs::remove_dir_all(&dir);
        let differs = |what: &str, a: &dyn std::fmt::Debug, b: &dyn std::fmt::Debug| {
            format!(
                "{} [{name}]: {what} differs\n  original: {b:?}\n  stripped: {a:?}",
                f.path
            )
        };
        if got.0 != base.0 {
            return Err(differs("stdout", &got.0, &base.0));
        }
        if got.2 != base.2 {
            return Err(differs("exit code", &got.2, &base.2));
        }
        if compare_stderr && got.1 != base.1 {
            return Err(differs("stderr", &got.1, &base.1));
        }
        checked += 1;
    }
    let _ = fs::remove_dir_all(&base_dir);
    if checked == 0 {
        return Err(format!("{}: no stripped variant was run", f.path));
    }
    Ok(checked)
}

#[test]
fn cli_end_to_end() {
    let f = fixtures()
        .into_iter()
        .find(|f| f.path == "elf/hello")
        .expect("elf/hello fixture");
    let dir = scratch("cli");
    let src = stage(&f, &dir, &f.bytes(), None).0;
    let dest = dir.join("out");
    let bin = env!("CARGO_BIN_EXE_astrip");

    let list = Command::new(bin).arg("--list-passes").output().unwrap();
    assert!(list.status.success());
    assert!(String::from_utf8_lossy(&list.stdout).contains("elf.build-id"));

    let dry = Command::new(bin)
        .args(["-n", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(dry.status.success());
    assert_eq!(
        fs::read(&src).unwrap(),
        f.bytes(),
        "dry run must not modify the input"
    );

    let out = Command::new(bin)
        .args([
            "--report",
            "json",
            "-o",
            dest.to_str().unwrap(),
            src.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["schema"], 1);
    assert_eq!(json["files"][0]["report"]["format"], "elf");
    assert!(json["files"][0]["written"].is_string());
    assert!(dest.exists());
    assert_eq!(
        fs::read(&src).unwrap(),
        f.bytes(),
        "-o must not modify the input"
    );

    let bad = Command::new(bin)
        .args(["-e", "nope.*", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    let _ = fs::remove_dir_all(&dir);
}
