//! Directories as inputs, skipping what is not an executable or library, and the generated
//! shell completions and man page.

use std::fs;
use std::process::Output;

mod common;

use common::{all_strip, fixtures_dir, s, scratch};

fn elf() -> Vec<u8> {
    fs::read(fixtures_dir().join("bin/elf/hello")).unwrap()
}

fn pe() -> Vec<u8> {
    fs::read(fixtures_dir().join("bin/pe/exc.exe")).unwrap()
}

/// `dist/` with two binaries in nested directories, a text file, a Java class (which shares the
/// fat Mach-O magic) and an empty directory.
fn tree(tag: &str) -> std::path::PathBuf {
    let d = scratch(tag);
    fs::create_dir_all(d.join("bin")).unwrap();
    fs::create_dir_all(d.join("lib/empty")).unwrap();
    fs::write(d.join("bin/hello"), elf()).unwrap();
    fs::write(d.join("lib/exc.exe"), pe()).unwrap();
    fs::write(d.join("README.md"), "# not a binary\n").unwrap();
    fs::write(d.join("A.class"), b"\xca\xfe\xba\xbe\x00\x00\x00\x34rest").unwrap();
    d
}

fn json(out: &Output) -> serde_json::Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn names(list: &serde_json::Value) -> Vec<String> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let f = e["file"].as_str().unwrap().replace('\\', "/");
            f.rsplit('/').next().unwrap().to_string()
        })
        .collect()
}

#[test]
fn directory_strips_every_binary_below_it() {
    let d = tree("dir");
    let doc = json(&all_strip(&["--report", "json", s(&d)]));
    assert_eq!(
        names(&doc["files"]),
        ["hello", "exc.exe"],
        "file-name order"
    );
    assert_eq!(names(&doc["skipped_files"]), ["A.class", "README.md"]);
    assert!(
        doc["skipped_files"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("Java class")
    );
    assert_ne!(fs::read(d.join("bin/hello")).unwrap(), elf());
    assert_ne!(fs::read(d.join("lib/exc.exe")).unwrap(), pe());
    assert_eq!(
        fs::read_to_string(d.join("README.md")).unwrap(),
        "# not a binary\n"
    );

    // The text report counts what it passed over.
    fs::write(d.join("bin/hello"), elf()).unwrap();
    let out = all_strip(&["-n", s(&d)]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("skipped 2 files: not ELF, PE, Mach-O or WebAssembly"),
        "{text}"
    );
    // Several inputs end with the totals (exc.exe is stripped already).
    let last = text.lines().last().unwrap();
    assert!(
        last.starts_with("4 files: 1 would be stripped, 1 unchanged, 2 skipped; ")
            && last.ends_with(" of metadata"),
        "{text}"
    );
    let _ = fs::remove_dir_all(&d);
}

/// A directory given with `/` lists its files with `/`, on Windows too.
#[test]
fn found_paths_keep_the_directory_separator() {
    let d = tree("sep");
    let arg = s(&d).replace('\\', "/");
    let doc = json(&all_strip(&["-n", "--report", "json", &arg]));
    let files: Vec<&str> = doc["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["file"].as_str().unwrap())
        .collect();
    assert_eq!(
        files,
        [format!("{arg}/bin/hello"), format!("{arg}/lib/exc.exe")]
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn named_unsupported_file_fails_unless_skipped() {
    let d = tree("named");
    let readme = d.join("README.md");
    let hello = d.join("bin/hello");

    let out = all_strip(&["-n", s(&readme), s(&hello)]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--skip-unsupported"));

    let doc = json(&all_strip(&[
        "-n",
        "--report",
        "json",
        "--skip-unsupported",
        s(&readme),
        s(&hello),
    ]));
    assert_eq!(names(&doc["files"]), ["hello"]);
    assert_eq!(names(&doc["skipped_files"]), ["README.md"]);

    // Naming it still asks for it to be stripped when a directory holds it too, in either order.
    for args in [[s(&d), s(&readme)], [s(&readme), s(&d)]] {
        let out = all_strip(&["-n", args[0], args[1]]);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
    }
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_file_is_processed_once() {
    let d = tree("once");
    let hello = d.join("bin/hello");
    let other_spelling = d.join("bin").join(".").join("hello");
    let doc = json(&all_strip(&[
        "-n",
        "--report",
        "json",
        s(&hello),
        s(&d.join("bin")),
        s(&other_spelling),
        s(&d),
    ]));
    assert_eq!(names(&doc["files"]), ["hello", "exc.exe"]);
    // The first spelling is the one reported.
    assert_eq!(doc["files"][0]["file"], s(&hello));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn directory_without_binaries_is_a_warning() {
    let d = tree("empty");
    let empty = d.join("lib/empty");
    let out = all_strip(&["-n", s(&empty)]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no ELF, PE, Mach-O or WebAssembly"));
    let out = all_strip(&["-n", "--deny-warnings", s(&empty)]);
    assert_eq!(out.status.code(), Some(1));

    // Files that are not binaries do not count.
    let docs = d.join("docs");
    fs::create_dir(&docs).unwrap();
    fs::write(
        docs.join("README.md"),
        "text
",
    )
    .unwrap();
    let out = all_strip(&["-n", "--deny-warnings", s(&docs)]);
    assert_eq!(out.status.code(), Some(1));

    // A binary counts for its directory even when it was named first.
    let hello = d.join("bin/hello");
    let out = all_strip(&["-n", "--deny-warnings", s(&hello), s(&d.join("bin"))]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn output_takes_a_file_not_a_directory() {
    let d = tree("output");
    let out = all_strip(&["-o", s(&d.join("out")), s(&d)]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!d.join("out").exists());
    assert_eq!(fs::read(d.join("bin/hello")).unwrap(), elf());
    let _ = fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn symlinks_in_a_directory_are_not_followed() {
    let d = tree("symlink");
    let outside = scratch("symlink-target");
    fs::write(outside.join("hello"), elf()).unwrap();
    std::os::unix::fs::symlink(outside.join("hello"), d.join("bin/link")).unwrap();
    let doc = json(&all_strip(&["--report", "json", s(&d)]));
    assert!(names(&doc["skipped_files"]).contains(&"link".to_string()));
    assert_eq!(fs::read(outside.join("hello")).unwrap(), elf());
    let _ = fs::remove_dir_all(&d);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn completions_and_man_page() {
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let out = all_strip(&["--completions", shell]);
        assert!(out.status.success(), "{shell}");
        let script = String::from_utf8_lossy(&out.stdout);
        assert!(script.contains("skip-unsupported"), "{shell}");
    }
    let man = all_strip(&["--man"]);
    assert!(man.status.success());
    let page = String::from_utf8_lossy(&man.stdout);
    assert!(page.contains(".TH astrip 1"), "{page}");
    assert!(page.contains("scrub\\-path"));
    // Neither takes files.
    assert_eq!(all_strip(&["--man", "app"]).status.code(), Some(2));
}
