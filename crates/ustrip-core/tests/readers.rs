//! Second opinions from other tools: `llvm-readobj --all` (every format), `readelf -a` and
//! `eu-elflint` (ELF) must not complain about a stripped file in a way they did not about its
//! input. Messages are compared with numbers masked, since offsets and counts change.
//!
//! Runs when `USTRIP_READERS=1`, as `tests/docker/test-linux.sh` sets it after installing the
//! tools; a missing tool then fails the test. Each input is checked under every config of the
//! golden matrix, once per distinct output.
//!
//! `KNOWN` lists the complaints found so far, each with its cause. An entry that no longer
//! matches anything fails the test too, so a fix shows up as a stale entry to delete.

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::{configs, inputs};
use sha2::{Digest, Sha256};

/// A complaint found so far: where it occurs, a part of the masked message, and why.
struct Known {
    inputs: &'static [&'static str],
    /// The configs whose (distinct) outputs draw it.
    configs: &'static [&'static str],
    tool: &'static str,
    part: &'static str,
    why: &'static str,
}

const KNOWN: &[Known] = &[
    Known {
        inputs: &[
            "pe/standalone-i686.exe",
            "derived/pe-mingw+sig",
            "derived/pe-mingw+sig+overlay",
            "derived/pe-mingw+overlay+sig",
            "derived/pe-dll+sig",
        ],
        configs: &["default", "max", "pe.coff-symbols"],
        tool: "llvm-readobj",
        part: "Invalid data was encountered while parsing the file",
        why: "bug: pe.coff-symbols removes the COFF string table, but kept sections with long \
              names (`/4`: .eh_frame of i686 MinGW, debug sections zeroed in place) still refer \
              to it, so llvm-readobj cannot read the file",
    },
    Known {
        inputs: &["elf/standalone-aarch64", "elf/standalone-ppc64be"],
        configs: &["elf.comment", "elf.debug"],
        tool: "llvm-readobj",
        part: "unable to get section index for symbol with st_shndx = # (SHN_UNDEF)",
        why: "bug: a removed section's STT_SECTION symbol stays in a kept .symtab with \
              st_shndx 0 (objcopy drops it)",
    },
    Known {
        inputs: &[
            "elf/hello",
            "elf/exc",
            "elf/rhello",
            "elf/rpath-merge",
            "elf/standalone-static",
            "derived/elf-hello+overlay",
        ],
        configs: &["max", "elf.gnu-property"],
        tool: "eu-elflint",
        part: "unknown object file note type # with owner name 'GNU'",
        why: "elf.gnu-property (risky, off by default) neutralises .note.gnu.property by setting \
              its type to 0, which elflint does not know",
    },
];

struct Tool {
    name: &'static str,
    args: &'static [&'static str],
    elf_only: bool,
    /// Where the tool writes its complaints: stderr, or (eu-elflint) stdout.
    stdout: bool,
}

const TOOLS: &[Tool] = &[
    Tool {
        name: "llvm-readobj",
        args: &["--all"],
        elf_only: false,
        stdout: false,
    },
    Tool {
        name: "readelf",
        args: &["-a", "-W"],
        elf_only: true,
        stdout: false,
    },
    Tool {
        name: "eu-elflint",
        args: &["--gnu-ld", "-q"],
        elf_only: true,
        stdout: true,
    },
];

/// The tool on PATH, or (for LLVM) in Debian's versioned directories.
fn locate(name: &str) -> Option<PathBuf> {
    let on_path = Command::new(name)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();
    if on_path {
        return Some(PathBuf::from(name));
    }
    let mut dirs: Vec<PathBuf> = std::fs::read_dir("/usr/lib")
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path().join("bin").join(name)))
        .filter(|p| p.exists())
        .collect();
    dirs.sort();
    dirs.pop()
}

/// The tool's complaints about `file`, with the file name and numbers masked.
fn complaints(tool: &Tool, exe: &Path, file: &Path) -> BTreeSet<String> {
    let out = Command::new(exe)
        .args(tool.args)
        .arg(file)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run {}: {e}", tool.name));
    let text = String::from_utf8_lossy(if tool.stdout {
        &out.stdout
    } else {
        &out.stderr
    });
    let file = file.to_string_lossy();
    let mut set: BTreeSet<String> = text
        .lines()
        .filter(|l| {
            let l = l.to_ascii_lowercase();
            tool.stdout || l.contains("warning") || l.contains("error")
        })
        .map(|l| mask(&l.replace(&*file, "FILE")))
        .collect();
    if !out.status.success() && !tool.stdout && set.is_empty() {
        set.insert(format!("exit status {:?}", out.status.code()));
    }
    set
}

/// Replaces runs of digits (and hex digits after 0x) with `#`.
fn mask(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() {
            if c == '0' && chars.peek() == Some(&'x') {
                chars.next();
            }
            while chars.peek().is_some_and(|c| c.is_ascii_hexdigit()) {
                chars.next();
            }
            out.push('#');
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn readers_find_nothing_new() {
    if std::env::var_os("USTRIP_READERS").is_none() {
        eprintln!("USTRIP_READERS not set; the external readers are not run");
        return;
    }
    let tools: Vec<(&Tool, PathBuf)> = TOOLS
        .iter()
        .map(|t| {
            let exe = locate(t.name).unwrap_or_else(|| panic!("{} not found", t.name));
            (t, exe)
        })
        .collect();
    let dir = std::env::temp_dir().join(format!("ustrip-readers-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let configs = configs();
    let inputs = inputs();
    let found: Vec<(String, &str, &str, String)> = std::thread::scope(|s| {
        let handles: Vec<_> = inputs
            .iter()
            .enumerate()
            .map(|(i, (name, input))| {
                let (tools, dir, configs) = (&tools, &dir, &configs);
                s.spawn(move || {
                    let elf = input.starts_with(b"\x7fELF");
                    let src = dir.join(format!("{i}-input"));
                    std::fs::write(&src, input).unwrap();
                    let before: Vec<_> = tools
                        .iter()
                        .map(|(tool, exe)| complaints(tool, exe, &src))
                        .collect();
                    let mut problems = Vec::new();
                    let mut seen = BTreeSet::new();
                    for (cname, cfg) in configs {
                        let Ok((out, _)) = ustrip_core::strip(input, cfg) else {
                            continue;
                        };
                        if out == *input || !seen.insert(Sha256::digest(&out)) {
                            continue;
                        }
                        let dst = dir.join(format!("{i}-{}", seen.len()));
                        std::fs::write(&dst, &out).unwrap();
                        for ((tool, exe), before) in tools.iter().zip(&before) {
                            if tool.elf_only && !elf {
                                continue;
                            }
                            for c in complaints(tool, exe, &dst).difference(before) {
                                problems.push((name.clone(), cname.as_str(), tool.name, c.clone()));
                            }
                        }
                        let _ = std::fs::remove_file(&dst);
                    }
                    problems
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    let _ = std::fs::remove_dir_all(&dir);
    let mut used = vec![false; KNOWN.len()];
    let mut problems: Vec<String> = found
        .into_iter()
        .filter(|(input, config, tool, msg)| {
            let k = KNOWN.iter().position(|k| {
                k.inputs.contains(&input.as_str())
                    && k.configs.contains(config)
                    && k.tool == *tool
                    && msg.contains(k.part)
            });
            if let Some(k) = k {
                used[k] = true;
            }
            k.is_none()
        })
        .map(|(input, config, tool, msg)| format!("{input} [{config}] {tool}: {msg}"))
        .collect();
    for (k, known) in KNOWN.iter().enumerate() {
        if !used[k] {
            problems.push(format!("stale KNOWN entry ({}): {}", known.tool, known.why));
        }
    }
    assert!(
        problems.is_empty(),
        "{} problems:\n{}",
        problems.len(),
        problems
            .iter()
            .take(60)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
