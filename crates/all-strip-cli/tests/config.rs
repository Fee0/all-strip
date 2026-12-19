//! `--config` and `--print-config` from the command line: a file strips exactly like the flags
//! it stands for, bad files are usage errors, and the JSON report names the file.

use std::fs;
use std::path::Path;

mod common;

use common::{all_strip, fixtures_dir, s, scratch};

/// Strips the ELF fixture to a new file with `args` and returns the output.
fn strip(dir: &Path, name: &str, args: &[&str]) -> Vec<u8> {
    let input = fixtures_dir().join("bin/elf/hello");
    let dest = dir.join(name);
    let mut all = vec!["-q", "-o", s(&dest)];
    all.extend_from_slice(args);
    all.push(s(&input));
    let out = all_strip(&all);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::read(dest).unwrap()
}

const FLAGS: &[&str] = &[
    "--preset",
    "max",
    "-d",
    "elf.section-headers",
    "-m",
    "elf.build-id=zero",
    "--scrub-path",
    "/home/alice=/src",
];

const FILE: &str = r#"
preset = "max"
disable = ["elf.section-headers"]

[modes]
"elf.build-id" = "zero"

[[scrub-path]]
from = "/home/alice"
to = "/src"
"#;

#[test]
fn a_file_strips_like_its_flags() {
    let dir = scratch("config");
    let file = dir.join("astrip.toml");
    fs::write(&file, FILE).unwrap();

    let by_flags = strip(&dir, "flags", FLAGS);
    let by_file = strip(&dir, "file", &["--config", s(&file)]);
    assert!(by_flags == by_file, "--config and its flags differ");
    // The defaults would have removed the section headers, so the file was read.
    assert!(by_file != strip(&dir, "default", &[]));

    // What --print-config writes strips the same, too.
    let printed = all_strip(&[FLAGS, &["--print-config"]].concat());
    assert!(printed.status.success());
    let printed_file = dir.join("printed.toml");
    fs::write(&printed_file, &printed.stdout).unwrap();
    assert!(by_flags == strip(&dir, "printed", &["--config", s(&printed_file)]));

    // A flag applies on top of the file.
    let layered = strip(
        &dir,
        "layered",
        &["--config", s(&file), "-e", "elf.section-headers"],
    );
    let plain = strip(
        &dir,
        "plain",
        &[
            "--preset",
            "max",
            "-m",
            "elf.build-id=zero",
            "--scrub-path",
            "/home/alice=/src",
        ],
    );
    assert!(layered == plain);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bad_files_are_usage_errors() {
    let dir = scratch("config-bad");
    let input = fixtures_dir().join("bin/elf/hello");
    for (name, text) in [
        ("typo.toml", "disabel = [\"pe.checksum\"]\n"),
        ("unknown-pass.toml", "enable = [\"nope\"]\n"),
        ("both.toml", "preset = \"max\"\nonly = [\"pe.*\"]\n"),
        (
            "contradiction.toml",
            "enable = [\"elf.rpath\"]\ndisable = [\"elf.rpath\"]\n",
        ),
        ("version.toml", "version = 2\n"),
        (
            "mode-twice.toml",
            "[modes]\n\"elf.build-id\" = \"zero\"\n[modes.elf]\nbuild-id = \"random\"\n",
        ),
    ] {
        let file = dir.join(name);
        fs::write(&file, text).unwrap();
        let out = all_strip(&["-n", "--config", s(&file), s(&input)]);
        assert_eq!(out.status.code(), Some(2), "{name}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(name), "{name}: {err}");
    }
    let out = all_strip(&["-n", "--config", s(&dir.join("missing.toml")), s(&input)]);
    assert_eq!(out.status.code(), Some(2));
    let _ = fs::remove_dir_all(&dir);
}

/// `--only` or `--preset` replaces the file's selection, but a typo in it is still an error.
#[test]
fn a_replaced_selection_is_still_checked() {
    let dir = scratch("config-replaced");
    let input = fixtures_dir().join("bin/elf/hello");
    for (name, text) in [
        ("only.toml", "only = [\"nope\"]\n"),
        ("enable.toml", "enable = [\"nope\"]\n"),
    ] {
        let file = dir.join(name);
        fs::write(&file, text).unwrap();
        for flags in [&["--preset", "max"][..], &["--only", "elf.*"]] {
            let out = all_strip(&[&["-n", "--config", s(&file)], flags, &[s(&input)]].concat());
            assert_eq!(out.status.code(), Some(2), "{name} {flags:?}");
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(err.contains(name) && err.contains("nope"), "{name}: {err}");
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

/// What `--print-config` writes under `--only` holds no settings for passes that are off, so
/// it passes its own `--deny-warnings` run.
#[test]
fn a_printed_config_passes_its_own_deny_warnings_run() {
    let dir = scratch("config-printed");
    let input = fixtures_dir().join("bin/elf/hello");
    let file = dir.join("shared.toml");
    fs::write(
        &file,
        "[modes]\n\"pe.timestamp\" = \"zero\"\n\"elf.build-id\" = \"zero\"\n\
         [[scrub-path]]\nfrom = \"/home/alice\"\n",
    )
    .unwrap();
    let printed = all_strip(&["--config", s(&file), "--only", "elf.*", "--print-config"]);
    assert!(printed.status.success());
    let text = String::from_utf8(printed.stdout).unwrap();
    assert!(!text.contains("pe.timestamp"), "{text}");
    assert!(text.contains("\"elf.build-id\" = \"zero\""), "{text}");
    let printed_file = dir.join("printed.toml");
    fs::write(&printed_file, &text).unwrap();
    let out = all_strip(&[
        "--deny-warnings",
        "-n",
        "-q",
        "--config",
        s(&printed_file),
        s(&input),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_report_records_the_configuration() {
    let dir = scratch("config-json");
    let file = dir.join("astrip.toml");
    fs::write(&file, FILE).unwrap();
    let input = fixtures_dir().join("bin/elf/hello");
    let json = |args: &[&str]| -> serde_json::Value {
        let out = all_strip(&[args, &["-n", "--report", "json", s(&input)]].concat());
        assert!(out.status.success());
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let doc = json(&["--config", s(&file), "-e", "pe.*"]);
    let config = &doc["config"];
    assert_eq!(config["file"], s(&file));
    assert_eq!(config["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(config["flags"], 1);
    assert_eq!(config["effective"]["version"], 1);
    let only = config["effective"]["only"].as_array().unwrap();
    assert!(only.iter().any(|id| id == "pe.overlay"));
    assert!(!only.iter().any(|id| id == "elf.section-headers"));
    assert_eq!(config["effective"]["modes"]["elf.build-id"], "zero");

    let doc = json(&[]);
    assert!(doc["config"]["file"].is_null() && doc["config"]["sha256"].is_null());
    assert_eq!(doc["config"]["flags"], 0);

    // The text report starts with the file and its hash.
    let out = all_strip(&["-n", "--config", s(&file), "-e", "pe.*", s(&input)]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.lines().next().unwrap().starts_with("config ")
            && text.contains("(sha256 ")
            && text.contains("plus 1 flag"),
        "{text}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verbose_lists_each_change_and_what_every_file_keeps() {
    let input = fixtures_dir().join("bin/elf/hello");
    let text = |args: &[&str]| {
        let out = all_strip(args);
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let short = text(&["-n", s(&input)]);
    assert!(
        short.contains("removed .strtab, .symtab") || short.contains("removed .symtab, .strtab"),
        "{short}"
    );
    assert!(short.contains("-v lists them"), "{short}");
    assert!(
        !has_line(&short, &["required", "dynamic", "symbol"]),
        "{short}"
    );
    assert!(
        short.lines().last().unwrap().contains("of metadata; file "),
        "{short}"
    );

    let long = text(&["-n", "-v", s(&input)]);
    assert!(has_line(&long, &["would", "strip", "elf.symtab"]), "{long}");
    assert_eq!(long.matches("elf.symtab").count(), 2, "{long}");
    assert!(
        has_line(&long, &["required", "dynamic", "symbol"]),
        "{long}"
    );
}

/// Whether a line of the text report starts with these words, whatever the spacing.
fn has_line(text: &str, words: &[&str]) -> bool {
    text.lines().any(|l| {
        let w: Vec<_> = l.split_whitespace().collect();
        w.starts_with(words)
    })
}

#[test]
fn forcing_is_reported() {
    let input = fixtures_dir().join("bin/elf/android-libfix-aarch64.so");
    // Enabled by id, the pass still declines on Android.
    let out = all_strip(&["-n", "--only", "elf.section-headers", s(&input)]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        has_line(&text, &["skipped", "elf.section-headers"]),
        "{text}"
    );
    // Forced, it goes ahead, and the report names the check it overrode.
    let out = all_strip(&["-n", "--force", "elf.section-headers", s(&input)]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        has_line(&text, &["forced", "elf.section-headers", "Android:"]),
        "{text}"
    );
    assert!(text.contains("would strip  elf.section-headers"), "{text}");

    // The same for an arm64 signature, which the binary needs to launch.
    let input = fixtures_dir().join("bin/macho/hello-aarch64");
    let out = all_strip(&["-n", "-e", "macho.code-signature", s(&input)]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        has_line(&text, &["skipped", "macho.code-signature"]),
        "{text}"
    );
    let out = all_strip(&["-n", "--force", "macho.code-signature", s(&input)]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("would strip  macho.code-signature"), "{text}");
    assert!(
        text.lines().any(
            |l| l.trim_start().starts_with("forced") && l.contains("arm64 code must be signed")
        ),
        "{text}"
    );
}

#[test]
fn scrub_paths_found_nowhere_are_warned_about() {
    let input = fixtures_dir().join("bin/elf/hello");
    let out = all_strip(&[
        "-n",
        "--scrub-path",
        "/home/runnr/work",
        "--report",
        "json",
        s(&input),
    ]);
    assert!(out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("`/home/runnr/work` was not found in any file"),
        "{err}"
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        doc["config"]["warnings"][0]
            .as_str()
            .unwrap()
            .contains("/home/runnr/work")
    );
    assert_eq!(doc["files"][0]["report"]["scrub_paths"][0]["matches"], 0);
}

#[test]
fn print_config_takes_no_files() {
    let input = fixtures_dir().join("bin/elf/hello");
    let out = all_strip(&["--print-config", s(&input)]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn deny_warnings_fails_the_run() {
    let dir = scratch("deny");
    let dest = dir.join("out");
    let signed = fixtures_dir().join("bin/pe/standalone-signed.exe");
    let hello = fixtures_dir().join("bin/elf/hello");
    // The edit invalidates the signature: without the flag a warning, with it no output.
    let out = all_strip(&["-q", "-o", s(&dest), s(&signed)]);
    assert!(out.status.success() && dest.exists());
    fs::remove_file(&dest).unwrap();
    let out = all_strip(&["-q", "--deny-warnings", "-o", s(&dest), s(&signed)]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!dest.exists(), "written despite --deny-warnings");
    assert!(String::from_utf8_lossy(&out.stderr).contains("Authenticode"));
    // A configuration warning stops before any file is read.
    let out = all_strip(&["--deny-warnings", "-n", "-m", "elf.rpath=remove", s(&hello)]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    // A scrub path no file contained is known only at the end.
    let out = all_strip(&[
        "--deny-warnings",
        "-n",
        "-q",
        "--scrub-path",
        "/nowhere/x",
        s(&hello),
    ]);
    assert_eq!(out.status.code(), Some(1));
    // A clean run passes.
    let out = all_strip(&["--deny-warnings", "-n", "-q", s(&hello)]);
    assert!(out.status.success());
    let _ = fs::remove_dir_all(&dir);
}
