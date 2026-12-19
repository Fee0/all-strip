//! The fixtures were built by a user called alice in /home/alice/work (/Users/alice/work,
//! C:\Users\alice\work), so the name marks build-environment data. After `--preset max`, every
//! place it survives must be one listed in `SURVIVORS`, and every listed one must still be there:
//! a new survivor is a leak, a vanished one a stale entry.
//!
//! The name is searched case-insensitively, as UTF-8 and as UTF-16LE (as in version resources:
//! hello-ver.exe names "Alice Example Corp").

mod common;

use all_strip_core::Preset;
use common::{inputs, preset};
use object::{Object, ObjectSection};

/// Where the name may survive `max`: the input, the string holding it, the section the string is
/// in (empty when the output has no section headers), and why it stays.
const SURVIVORS: &[(&str, &str, &str, &str)] = &[(
    "elf/rpath-merge",
    "$ORIGIN:/home/alice/work/init",
    "",
    "GNU ld stored the symbol name `init` inside this RPATH (reported as skipped)",
)];

/// Inputs built without the name in them.
const CLEAN_INPUTS: &[&str] = &[
    "elf/libinit.so",
    "elf/libinterp.so",
    // Built the way GitHub Actions builds (tests/rust.rs checks its paths).
    "elf/rci",
    // Built the way CI builds (/usr/local/cargo, /build).
    "elf/rdep",
    // zig writes only the PDB's file name.
    "pe/arm64-fix.dll",
    "pe/arm64-hello.exe",
    // The apphost names only Microsoft's build machine, the program only its PDB's file name.
    "pe/dotnet-single.exe",
    "pe/rci.exe",
    "pe/standalone-stripped.exe",
];

const NAME: &[u8] = b"alice";

/// Offsets of the name in `d`: as UTF-8, then as UTF-16LE, ignoring case.
fn find(d: &[u8]) -> Vec<(usize, bool)> {
    let lower: Vec<u8> = d.iter().map(u8::to_ascii_lowercase).collect();
    let wide: Vec<u8> = NAME.iter().flat_map(|&c| [c, 0]).collect();
    let mut hits: Vec<(usize, bool)> = memchr::memmem::find_iter(&lower, NAME)
        .map(|at| (at, false))
        .collect();
    hits.extend(memchr::memmem::find_iter(&lower, &wide).map(|at| (at, true)));
    hits
}

/// The printable string around a UTF-8 hit, or the UTF-16 one decoded.
fn around(d: &[u8], at: usize, wide: bool) -> String {
    let printable = |b: u8| (0x20..0x7f).contains(&b);
    if wide {
        let mut s = at;
        while s >= 2 && printable(d[s - 2]) && d[s - 1] == 0 {
            s -= 2;
        }
        let units: Vec<u16> = d[s..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let start = d[..at]
        .iter()
        .rposition(|&b| !printable(b))
        .map_or(0, |i| i + 1);
    let end = d[at..]
        .iter()
        .position(|&b| !printable(b))
        .map_or(d.len(), |i| at + i);
    String::from_utf8_lossy(&d[start..end]).into_owned()
}

/// The name of the section whose file data holds `at`, if the file has section headers.
fn section_at(d: &[u8], at: usize) -> String {
    let Ok(f) = object::File::parse(d) else {
        return String::new();
    };
    f.sections()
        .find(|s| {
            s.file_range()
                .is_some_and(|(o, n)| (o..o + n).contains(&(at as u64)))
        })
        .and_then(|s| s.name().ok().map(str::to_string))
        .unwrap_or_default()
}

#[test]
fn only_listed_build_paths_survive_max() {
    let max = preset(Preset::Max);
    let mut found = Vec::new();
    let mut clean = Vec::new();
    let mut wide_inputs = 0;
    for (name, input) in inputs() {
        let hits = find(&input);
        if hits.is_empty() {
            clean.push(name.clone());
            continue;
        }
        wide_inputs += usize::from(hits.iter().any(|h| h.1));
        let (out, _) = all_strip_core::strip(&input, &max).unwrap();
        for (at, wide) in find(&out) {
            found.push((name.clone(), around(&out, at, wide), section_at(&out, at)));
        }
    }
    found.sort();
    found.dedup();
    let want: Vec<(String, String, String)> = SURVIVORS
        .iter()
        .map(|(f, s, sec, _)| (f.to_string(), s.to_string(), sec.to_string()))
        .collect();
    assert_eq!(
        found, want,
        "survivors of max differ from SURVIVORS (input, string, section)"
    );
    // The check means something only if the inputs carry the name.
    assert_eq!(clean, CLEAN_INPUTS, "inputs without the name");
    assert!(wide_inputs > 0, "no input holds the name as UTF-16");
}
