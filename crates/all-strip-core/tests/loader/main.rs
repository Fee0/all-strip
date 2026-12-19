//! Everything a loader reads must come out of stripping unchanged, apart from what the passes
//! that reported a change are documented to change (`MAY_CHANGE`).
//!
//! The check has its own small parsers, independent of all-strip's. For every input under every
//! config of the golden matrix it compares, before and after stripping:
//!
//! - the loaded image, byte by byte and by address (so moved file data does not matter): ELF
//!   `PT_LOAD` segments, PE sections, Mach-O segments other than `__LINKEDIT`;
//! - facts the loader acts on: entry point, segment and section tables, dynamic entries with their
//!   strings, symbol versions, imports by name, PE data directories, Mach-O load commands, dyld
//!   binding data and the external and indirect symbols.
//!
//! Headers inside the image (the ELF header and program headers, the Mach-O load commands) are
//! compared as facts, not as bytes. A PE DLL rebased by `pe.image-base` is compared after the
//! test applies the input's base relocations itself.
//!
//! It also checks that the report is honest about whether anything changed.

#[path = "../common/mod.rs"]
mod common;
mod elf;
mod macho;
mod pe;
mod wasm;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Display;
use std::ops::Range;

use all_strip_core::{Config, PassId, Report};
use common::{configs, inputs, random_configs};

/// ELF passes that remove sections: the section indices in .dynsym and, where the section
/// header table is mapped (Go), the table itself change with them.
const RENUMBER: &[&str] = &["shdrs", "dynsym shndx"];

/// For each pass: the facts it may change (key prefixes; with a leading `-`, only remove) and
/// the tagged image regions it may write to (tag prefixes). Passes not listed may change nothing
/// the loader reads.
const MAY_CHANGE: &[(&str, &[&str], &[&str])] = &[
    ("elf.symtab", &[], RENUMBER),
    ("elf.debug", &[], RENUMBER),
    ("elf.comment", &[], RENUMBER),
    ("elf.debuglink", &[], RENUMBER),
    ("elf.build-flags", &[], RENUMBER),
    ("elf.other-nonalloc", &[], RENUMBER),
    ("elf.rust-metadata", &[], RENUMBER),
    ("elf.section-headers", &[], RENUMBER),
    ("elf.build-id", &[], &["note GNU/3"]),
    ("elf.package-note", &[], &["note FDO/cafe1a7e"]),
    ("elf.dynstr-slack", &[], &["dynstr"]),
    (
        "elf.rpath",
        &["dyn RPATH", "dyn RUNPATH", "dyn NULL"],
        &["dynstr", "dynamic"],
    ),
    ("elf.abi-note", &[], &["note GNU/1"]),
    ("elf.gdb-scripts", &[], &["section .debug_gdb_scripts"]),
    // The note's type becomes 0, and its segment PT_NULL.
    (
        "elf.gnu-property",
        &["phdr GNU_PROPERTY", "phdr NULL", "note "],
        &["note GNU/5"],
    ),
    ("pe.dir-timestamps", &[], &["timestamp"]),
    ("pe.debug-directory", &["dir DEBUG"], &["debug"]),
    ("pe.cet-debug-entry", &["dir DEBUG"], &["debug"]),
    // MinGW's DWARF sections are mapped; removing them shrinks the image, and the certificate
    // table after them moves. (Which sections went is checked through their mapped bytes.)
    (
        "pe.coff-symbols",
        &["-section ", "size-of-image", "dir SECURITY"],
        &["section .debug_", "section .symtab"],
    ),
    ("pe.image-base", &["image-base"], &[]),
    ("pe.authenticode", &["dir SECURITY"], &[]),
    ("pe.overlay", &["dir SECURITY"], &[]),
    ("pe.version-info", &["dir RESOURCE"], &["resources"]),
    ("macho.code-signature", &["-lc code-signature"], &[]),
    ("macho.function-starts", &["-lc function-starts"], &[]),
    ("macho.data-in-code", &["-lc data-in-code"], &[]),
    ("macho.dwarf", &[], &["section __DWARF,"]),
    ("macho.bitcode", &[], &["section __LLVM,"]),
    ("macho.rpath", &["rpath"], &[]),
    ("macho.install-name", &["id-dylib"], &[]),
    ("macho.dylib-paths", &["dylib "], &[]),
    // Trims the export trie as well (dlsym from plugins may then fail, as documented).
    (
        "macho.exported-symbols",
        &["extdef", "dyld-info export", "linkedit 0x80000033"],
        &[],
    ),
    (
        "scrub.crate-dirs",
        &[],
        &[
            "string home-path",
            "string ci-path",
            "string cargo-path",
            "string std-deps",
        ],
    ),
    ("scrub.compiler-ident", &[], &["string ident"]),
    ("scrub.rustc-commit", &[], &["string rustc-commit"]),
    (
        "scrub.paths",
        &[],
        &["string home-path", "string ci-path", "string cargo-path"],
    ),
    ("pe.rust-metadata", &[], &["section .rustc"]),
    ("macho.rust-metadata", &[], &["section __DATA,.rustc"]),
    (
        "rust.audit-data",
        &["-custom .dep-v0"],
        &["section .dep-v0", "section __DATA,.dep-v0"],
    ),
    ("wasm.debug", &["-custom .debug_"], &[]),
    (
        "wasm.debuglink",
        &[
            "-custom sourceMappingURL",
            "-custom external_debug_info",
            "-custom build_id",
        ],
        &[],
    ),
    ("wasm.names", &["-custom name"], &[]),
    ("wasm.producers", &["-custom producers"], &[]),
    // Forced, it takes every custom section but dylink.0.
    ("wasm.other-custom", &["-custom "], &[]),
    ("go.buildid", &[], &["go buildid", "note Go/4"]),
    ("go.buildinfo", &[], &["go buildinfo", "go modinfo"]),
];

/// A reader of integers and strings at file offsets.
#[derive(Clone, Copy)]
pub struct Rd<'a> {
    pub d: &'a [u8],
    pub be: bool,
}

impl<'a> Rd<'a> {
    pub fn bytes(&self, at: u64, n: u64) -> Option<&'a [u8]> {
        let at = usize::try_from(at).ok()?;
        self.d.get(at..at.checked_add(usize::try_from(n).ok()?)?)
    }
    pub fn uint(&self, at: u64, n: u64) -> Option<u64> {
        let b = self.bytes(at, n)?;
        let fold = |v: u64, &x: &u8| (v << 8) | u64::from(x);
        Some(if self.be {
            b.iter().fold(0, fold)
        } else {
            b.iter().rev().fold(0, fold)
        })
    }
    pub fn u16(&self, at: u64) -> Option<u64> {
        self.uint(at, 2)
    }
    pub fn u32(&self, at: u64) -> Option<u64> {
        self.uint(at, 4)
    }
    pub fn u64(&self, at: u64) -> Option<u64> {
        self.uint(at, 8)
    }
    /// A 4- or 8-byte word.
    pub fn word(&self, at: u64, wide: bool) -> Option<u64> {
        self.uint(at, if wide { 8 } else { 4 })
    }
    pub fn cstr(&self, at: u64) -> Option<String> {
        let rest = self.d.get(usize::try_from(at).ok()?..)?;
        let end = rest.iter().position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    }
}

/// What the loader of one image (one slice of a fat file) reads.
#[derive(Default)]
pub struct View<'a> {
    /// Header fields, load commands, dynamic entries and the like: name to value.
    pub facts: BTreeMap<String, String>,
    counts: HashMap<String, usize>,
    /// File-backed bytes the loader maps, by address, sorted.
    pub image: Vec<(u64, &'a [u8])>,
    /// Address ranges compared as facts rather than bytes (headers inside the image).
    pub masked: Vec<Range<u64>>,
    /// Address ranges tagged with what they hold, for the passes allowed to edit them.
    pub regions: Vec<(String, Range<u64>)>,
    /// PE: the image base and the base relocations (address and width) the loader applies.
    pub base: u64,
    pub relocs: Vec<(u64, u8)>,
    /// Mach-O: whether the embedded code signature matches the file, if there is one.
    pub signed: Option<bool>,
}

impl<'a> View<'a> {
    pub fn fact(&mut self, key: impl Into<String>, value: impl Display) {
        self.facts.insert(key.into(), value.to_string());
    }
    /// A fact that may occur several times: numbered in order of appearance.
    pub fn nth(&mut self, key: impl Into<String>, value: impl Display) {
        let key = key.into();
        let n = self.counts.entry(key.clone()).or_default();
        let k = format!("{key} #{n}");
        *n += 1;
        self.facts.insert(k, value.to_string());
    }
    pub fn region(&mut self, tag: impl Into<String>, r: Range<u64>) {
        if r.start < r.end {
            self.regions.push((tag.into(), r));
        }
    }
    /// `n` bytes at address `at`, if one mapped piece holds them all.
    pub fn read(&self, at: u64, n: u64) -> Option<&'a [u8]> {
        let (start, data) = self.piece(at)?;
        let off = usize::try_from(at - start).ok()?;
        data.get(off..off.checked_add(usize::try_from(n).ok()?)?)
    }
    pub fn read_uint(&self, at: u64, n: u64, be: bool) -> Option<u64> {
        Rd {
            d: self.read(at, n)?,
            be,
        }
        .uint(0, n)
    }
    pub fn cstr(&self, at: u64) -> Option<String> {
        let (start, data) = self.piece(at)?;
        Rd { d: data, be: false }.cstr(at - start)
    }
    fn piece(&self, at: u64) -> Option<(u64, &'a [u8])> {
        let i = self
            .image
            .partition_point(|(s, _)| *s <= at)
            .checked_sub(1)?;
        let (s, d) = self.image[i];
        (at - s < d.len() as u64).then_some((s, d))
    }
    fn byte(&self, at: u64) -> Option<u8> {
        self.piece(at).map(|(s, d)| d[(at - s) as usize])
    }
    pub fn finish(mut self) -> Self {
        self.image.sort_by_key(|(a, _)| *a);
        self
    }
}

/// The views of a file: one, or one per slice of a fat Mach-O file. None if it does not parse.
fn views(d: &[u8]) -> Option<Vec<(String, View<'_>)>> {
    let views = match d.get(..4)? {
        [0x7f, b'E', b'L', b'F'] => vec![(String::new(), elf::view(d)?)],
        [b'M', b'Z', ..] => vec![(String::new(), pe::view(d)?)],
        [0, b'a', b's', b'm'] => vec![(String::new(), wasm::view(d)?)],
        _ => macho::views(d)?,
    };
    Some(views)
}

/// The views of an input, with the strings the passes may overwrite tagged.
fn input_views(d: &[u8]) -> Option<Vec<(String, View<'_>)>> {
    let mut views = views(d)?;
    for (_, v) in &mut views {
        go_regions(v);
        string_regions(v);
    }
    Some(views)
}

/// Tags the printable string around each match of `needle` (or, with `len`, that many bytes).
fn tag_matches(v: &mut View, tag: &str, needle: &[u8], len: Option<usize>) {
    let printable = |b: u8| (0x20..0x7f).contains(&b);
    let mut found = Vec::new();
    for &(start, data) in &v.image {
        for at in memchr::memmem::find_iter(data, needle) {
            let (s, e) = match len {
                Some(n) => (at, (at + n).min(data.len())),
                None => (
                    data[..at]
                        .iter()
                        .rposition(|&b| !printable(b))
                        .map_or(0, |i| i + 1),
                    data[at..]
                        .iter()
                        .position(|&b| !printable(b))
                        .map_or(data.len(), |i| at + i),
                ),
            };
            found.push(start + s as u64..start + e as u64);
        }
    }
    for r in found {
        v.region(format!("string {tag}"), r);
    }
}

/// Tags the UTF-16 string (printable ASCII units) around each match of `needle` widened.
fn tag_wide_matches(v: &mut View, tag: &str, needle: &[u8]) {
    let wide: Vec<u8> = needle.iter().flat_map(|&b| [b, 0]).collect();
    let unit = |d: &[u8], at: usize| (0x20..0x7f).contains(&d[at]) && d[at + 1] == 0;
    let mut found = Vec::new();
    for &(start, data) in &v.image {
        for at in memchr::memmem::find_iter(data, &wide) {
            let mut s = at;
            while s >= 2 && unit(data, s - 2) {
                s -= 2;
            }
            let mut e = at;
            while e + 2 <= data.len() && unit(data, e) {
                e += 2;
            }
            found.push(start + s as u64..start + e as u64);
        }
    }
    for r in found {
        v.region(format!("string {tag}"), r);
    }
}

/// Tags what the scrubbing passes overwrite: compiler ident strings, `/rustc/<commit>/` paths
/// and strings holding a home directory, the standard library's dependencies, a CI runner's (GitHub Actions' container home and
/// checkouts, a Windows runner's checkout) or one of Cargo's (registry, git checkouts, rustup's
/// sources, a target directory's build script output).
fn string_regions(v: &mut View) {
    tag_matches(v, "ident", b"GCC: (", None);
    tag_matches(v, "rustc-commit", b"/rustc/", Some(48));
    for home in [&b"/home/"[..], b"/Users/", b"\\Users\\"] {
        tag_matches(v, "home-path", home, None);
        // MSVC's wide `__FILE__` (`__FILEW__`).
        tag_wide_matches(v, "home-path", home);
    }
    tag_matches(v, "std-deps", b"/rust/deps", None);
    for ci in [&b"/github/"[..], b"/__w/", b":\\a\\", b":/a/"] {
        tag_matches(v, "ci-path", ci, None);
    }
    for dir in [
        &b"/registry/src/"[..],
        b"\\registry\\src\\",
        b"/git/checkouts/",
        b"\\git\\checkouts\\",
        b"/rustlib/src/rust",
        b"\\rustlib\\src\\rust",
        b"/target/",
        b"\\target\\",
    ] {
        tag_matches(v, "cargo-path", dir, None);
    }
}

/// Tags Go's build ID string, its build info record and the module info string.
fn go_regions(v: &mut View) {
    use memchr::memmem::find_iter;
    let mut found = Vec::new();
    for &(start, data) in &v.image {
        for at in find_iter(data, b"\xff Go build ID: \"") {
            let body = at + 16;
            if let Some(end) = data[body..].iter().position(|&b| b == b'"') {
                found.push((
                    "go buildid",
                    start + at as u64..start + (body + end + 1) as u64,
                ));
            }
        }
        for at in find_iter(data, b"\xff Go buildinf:") {
            // A 32-byte header; with flag 2, the version and module info follow inline, each
            // prefixed with its length as a uvarint.
            let mut end = at + 32;
            if data.get(at + 15).is_some_and(|f| f & 2 != 0) {
                for _ in 0..2 {
                    let (mut len, mut shift) = (0usize, 0);
                    while let Some(&b) = data.get(end) {
                        end += 1;
                        len |= usize::from(b & 0x7f) << shift;
                        shift += 7;
                        if b & 0x80 == 0 {
                            break;
                        }
                    }
                    end += len;
                }
            }
            found.push(("go buildinfo", start + at as u64..start + end as u64));
        }
        const BEGIN: [u8; 16] =
            *b"\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6";
        const END: [u8; 16] = *b"\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2";
        for at in find_iter(data, &BEGIN) {
            if let Some(len) = memchr::memmem::find(&data[at..], &END) {
                found.push((
                    "go modinfo",
                    start + at as u64..start + (at + len + 16) as u64,
                ));
            }
        }
    }
    for (tag, r) in found {
        v.region(tag, r);
    }
}

fn hex(r: &Range<u64>) -> String {
    format!("{:#x}..{:#x}", r.start, r.end)
}

/// The differences between two views that none of `passes` may make.
fn compare(a: &View, b: &View, passes: &[&str]) -> Vec<String> {
    let allowed: Vec<&(&str, &[&str], &[&str])> = MAY_CHANGE
        .iter()
        .filter(|(p, ..)| passes.contains(p))
        .collect();
    let fact_ok = |k: &str, after: Option<&String>| {
        allowed.iter().any(|(_, f, _)| {
            f.iter().any(|p| match p.strip_prefix('-') {
                Some(p) => after.is_none() && k.starts_with(p),
                None => k.starts_with(p),
            })
        })
    };
    let mut problems = Vec::new();
    let keys: BTreeSet<&String> = a.facts.keys().chain(b.facts.keys()).collect();
    for k in keys {
        let (x, y) = (a.facts.get(k), b.facts.get(k));
        if x != y && !fact_ok(k, y) {
            let show = |v: Option<&String>| v.map_or("(none)".to_string(), |v| v.clone());
            problems.push(format!("{k}: {} -> {}", show(x), show(y)));
        }
    }

    let regions: Vec<&Range<u64>> = a
        .regions
        .iter()
        .filter(|(t, _)| {
            allowed
                .iter()
                .any(|(_, _, r)| r.iter().any(|p| t.starts_with(p)))
        })
        .map(|(_, r)| r)
        .collect();
    let free = |at: u64| {
        regions.iter().any(|r| r.contains(&at))
            || a.masked.iter().chain(&b.masked).any(|r| r.contains(&at))
    };
    // Rebasing adds the same delta to every relocated pointer; apply it to the input.
    let delta = b.base.wrapping_sub(a.base);
    let mut rebased: HashMap<u64, u8> = HashMap::new();
    if delta != 0 && passes.contains(&"pe.image-base") {
        for &(at, w) in &a.relocs {
            if let Some(v) = a.read_uint(at, u64::from(w), false) {
                let v = v.wrapping_add(delta).to_le_bytes();
                for i in 0..u64::from(w) {
                    rebased.insert(at + i, v[i as usize]);
                }
            }
        }
    }
    let mut runs: Vec<Range<u64>> = Vec::new();
    for &(start, data) in &a.image {
        if rebased.is_empty() && b.read(start, data.len() as u64) == Some(data) {
            continue;
        }
        for (i, &x) in data.iter().enumerate() {
            let at = start + i as u64;
            let want = rebased.get(&at).copied().unwrap_or(x);
            if b.byte(at) == Some(want) || free(at) {
                continue;
            }
            match runs.last_mut() {
                Some(r) if r.end == at => r.end += 1,
                _ => runs.push(at..at + 1),
            }
        }
    }
    for r in runs {
        let tags: Vec<&str> = a
            .regions
            .iter()
            .filter(|(_, x)| x.contains(&r.start))
            .map(|(t, _)| t.as_str())
            .collect();
        problems.push(format!(
            "bytes {} changed (in: {})",
            hex(&r),
            tags.join(", ")
        ));
    }
    problems
}

/// What the report must get right whatever the pass: whether anything changed, the sizes, and
/// that only enabled passes made changes.
fn honesty(input: &[u8], out: &[u8], report: &Report, cfg: &Config) -> Vec<String> {
    let mut p = Vec::new();
    if (out != input) != report.changed() {
        p.push(format!(
            "output {} the input but the report lists {} changes",
            if out == input {
                "equals"
            } else {
                "differs from"
            },
            report.changes.len()
        ));
    }
    if report.input_size != input.len() || report.output_size != out.len() {
        p.push(format!(
            "sizes reported {} -> {}, actual {} -> {}",
            report.input_size,
            report.output_size,
            input.len(),
            out.len()
        ));
    }
    for c in &report.changes {
        if !cfg.is_enabled(c.pass) {
            p.push(format!(
                "change by disabled pass {}: {}",
                c.pass.as_str(),
                c.what
            ));
        }
    }
    p
}

/// A valid code signature must stay valid while `macho.adhoc-signature` is on (the fixtures'
/// signatures are ad-hoc); otherwise its invalidation must be reported.
fn signature(a: &View, b: &View, report: &Report, cfg: &Config) -> Option<String> {
    if a.signed != Some(true) || b.signed != Some(false) {
        return None;
    }
    if cfg.is_enabled(PassId::MachoAdhocSignature) {
        Some("the code signature no longer matches the code".to_string())
    } else if !report.warnings.iter().any(|w| w.contains("signature")) {
        Some("the code signature is invalid, and no warning says so".to_string())
    } else {
        None
    }
}

fn check_input(name: &str, input: &[u8], configs: &[(String, Config)]) -> Vec<String> {
    let Some(before) = input_views(input) else {
        return vec![format!("{name}: the test cannot parse the input")];
    };
    let mut problems = Vec::new();
    for (cname, cfg) in configs {
        let Ok((out, report)) = all_strip_core::strip(input, cfg) else {
            continue;
        };
        let mut found = honesty(input, &out, &report, cfg);
        if out != input {
            let passes: Vec<&str> = report.changes.iter().map(|c| c.pass.as_str()).collect();
            match views(&out) {
                Some(after) if after.len() == before.len() => {
                    for ((slice, a), (_, b)) in before.iter().zip(&after) {
                        found.extend(
                            compare(a, b, &passes)
                                .into_iter()
                                .map(|p| format!("{slice}{p}")),
                        );
                        if let Some(p) = signature(a, b, &report, cfg) {
                            found.push(format!("{slice}{p}"));
                        }
                    }
                }
                _ => found.push("the test cannot parse the output".to_string()),
            }
        }
        problems.extend(found.into_iter().map(|p| format!("{name} [{cname}]: {p}")));
    }
    problems
}

/// The problems of every input under every config in `configs`.
fn check_all(configs: &[(String, Config)]) -> Vec<String> {
    let inputs = inputs();
    std::thread::scope(|s| {
        let handles: Vec<_> = inputs
            .iter()
            .map(|(name, input)| s.spawn(|| check_input(name, input, configs)))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    })
}

fn assert_none(problems: &[String]) {
    assert!(
        problems.is_empty(),
        "{} problems:\n{}",
        problems.len(),
        problems
            .iter()
            .take(80)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn only_documented_loader_data_changes() {
    let problems = check_all(&configs());
    if let Some(path) = std::env::var_os("ALL_STRIP_LOADER_DUMP") {
        std::fs::write(path, problems.join("\n")).unwrap();
    }
    assert_none(&problems);
}

/// The same for the random modes, which the golden matrix leaves out.
#[test]
fn random_modes_change_only_documented_loader_data() {
    assert_none(&check_all(&random_configs()));
}

/// The views of every input parse, and cover what the check relies on.
#[test]
fn the_views_see_the_fixtures() {
    let mut signed = Vec::new();
    for (name, input) in inputs() {
        let views = views(&input).unwrap_or_else(|| panic!("{name}: no view"));
        for (slice, v) in &views {
            assert!(!v.image.is_empty(), "{name}{slice}: nothing mapped");
            assert!(v.facts.len() > 3, "{name}{slice}: {:?}", v.facts);
            // Derived inputs are edited without re-signing, as install_name_tool leaves them.
            if !name.starts_with("derived/") {
                assert_ne!(v.signed, Some(false), "{name}{slice}: invalid signature");
            }
            if v.signed == Some(true) {
                signed.push(format!("{name}{slice}"));
            }
        }
    }
    // The linker signs arm64 Mach-O files; the signature check must see those.
    assert!(signed.len() >= 5, "signed inputs: {signed:?}");
}

/// Strips `name` with `cfg`, corrupts the output with `corrupt`, and returns what the check says.
fn corrupted(name: &str, cfg: &Config, corrupt: impl Fn(&mut Vec<u8>)) -> Vec<String> {
    let input = common::fixture(name);
    let (mut out, report) = all_strip_core::strip(&input, cfg).unwrap();
    corrupt(&mut out);
    let passes: Vec<&str> = report.changes.iter().map(|c| c.pass.as_str()).collect();
    let (a, b) = (input_views(&input).unwrap(), views(&out).unwrap());
    a.iter()
        .zip(&b)
        .flat_map(|((_, a), (_, b))| {
            let mut p = compare(a, b, &passes);
            p.extend(signature(a, b, &report, cfg));
            p
        })
        .collect()
}

/// Overwrites the first occurrence of `old` with `new`.
fn replace(d: &mut [u8], old: &[u8], new: &[u8]) {
    let at = memchr::memmem::find(d, old).unwrap_or_else(|| panic!("{old:?} not found"));
    d[at..at + new.len()].copy_from_slice(new);
}

/// The check is only worth something if it fails: edits to what the loader reads, made after
/// stripping, must be reported, including in regions a pass may edit and in a rebased DLL.
#[test]
fn the_check_catches_loader_edits() {
    use all_strip_core::Preset;
    use common::{only, preset};
    let (default, max) = (preset(Preset::Default), preset(Preset::Max));
    type Corrupt = Box<dyn Fn(&mut Vec<u8>)>;
    let cases: Vec<(&str, Config, Corrupt, &str)> = vec![
        // A string literal, in read-only data that scrubbing passes edit elsewhere.
        (
            "elf/hello",
            max.clone(),
            Box::new(|d| replace(d, b"hello fixture", b"jello fixture")),
            "bytes",
        ),
        (
            "pe/hello.exe",
            default.clone(),
            Box::new(|d| replace(d, b"hello fixture", b"jello fixture")),
            "bytes",
        ),
        // Code.
        (
            "elf/exc",
            max.clone(),
            Box::new(|d| {
                let entry = Rd { d, be: false }.u64(24).unwrap();
                let off = elf_offset(d, entry);
                d[off] ^= 0xff;
            }),
            "bytes",
        ),
        // A loaded dynamic symbol made absolute (only symbols of unloaded sections may be).
        (
            "elf/libinterp.so",
            default.clone(),
            Box::new(|d| {
                use object::{Object, ObjectSection, ObjectSymbol};
                let input = common::fixture("elf/libinterp.so");
                let f = object::File::parse(&*input).unwrap();
                let dynsym = f
                    .section_by_name(".dynsym")
                    .unwrap()
                    .file_range()
                    .unwrap()
                    .0;
                let sym = f
                    .dynamic_symbols()
                    .find(|s| s.name() == Ok("lib_answer"))
                    .unwrap();
                let at = (dynsym + 24 * sym.index().0 as u64 + 6) as usize;
                d[at..at + 2].copy_from_slice(&0xfff1u16.to_le_bytes());
            }),
            "dynsym",
        ),
        // A needed library's name, inside .dynstr, which elf.dynstr-slack may edit.
        (
            "elf/hello",
            only(&["elf.dynstr-slack"]),
            Box::new(|d| replace(d, b"libfix.so\0", b"libfiy.so\0")),
            "dyn NEEDED",
        ),
        // The entry point.
        (
            "elf/exc",
            max.clone(),
            Box::new(|d| d[24] ^= 0x10),
            "header",
        ),
        // An imported DLL's name.
        (
            "pe/hello.exe",
            max.clone(),
            Box::new(|d| replace(d, b"fix.dll\0", b"fiy.dll\0")),
            "import",
        ),
        // A pointer in a DLL that pe.image-base rebased.
        (
            "pe/fix.dll",
            only(&["pe.image-base"]),
            Box::new(|d| {
                let v = views(d).unwrap();
                let (at, _) = *v[0].1.relocs.first().unwrap();
                let off = pe_offset(d, at);
                d[off] ^= 1;
            }),
            "bytes",
        ),
        // A run path (max would let macho.rpath edit those), and an imported symbol's name in
        // dyld's binding data and in the symbol table.
        (
            "macho/hello-aarch64",
            default.clone(),
            Box::new(|d| replace(d, b"@loader_path", b"@loader_pat_")),
            "rpath",
        ),
        (
            "macho/hello-aarch64",
            default.clone(),
            Box::new(|d| replace(d, b"_lib_add\0", b"_lib_adx\0")),
            "dyld-info",
        ),
        (
            "macho/hello-aarch64",
            default.clone(),
            Box::new(|d| {
                let at = memchr::memmem::rfind(d, b"_lib_add\0").unwrap();
                d[at + 7] = b'x';
            }),
            "undef",
        ),
        // A page the ad-hoc signature covers.
        (
            "macho/hello-aarch64",
            default,
            Box::new(|d| replace(d, b"hello fixture", b"jello fixture")),
            "the code signature",
        ),
    ];
    for (name, cfg, corrupt, expect) in cases {
        let found = corrupted(name, &cfg, corrupt);
        assert!(
            found.iter().any(|p| p.starts_with(expect)),
            "{name}: expected a `{expect}` problem, got {found:?}"
        );
    }
}

/// The file offset of an RVA in a PE file.
fn pe_offset(d: &[u8], rva: u64) -> usize {
    let r = Rd { d, be: false };
    let coff = r.u32(0x3c).unwrap() + 4;
    let table = coff + 20 + r.u16(coff + 16).unwrap();
    (0..r.u16(coff + 2).unwrap())
        .map(|i| table + 40 * i)
        .find_map(|s| {
            let (va, size, raw) = (r.u32(s + 12)?, r.u32(s + 16)?, r.u32(s + 20)?);
            (va..va + size)
                .contains(&rva)
                .then(|| (raw + rva - va) as usize)
        })
        .unwrap()
}

/// The file offset of an address in an ELF file's loaded segments (64-bit little-endian).
fn elf_offset(d: &[u8], addr: u64) -> usize {
    let r = Rd { d, be: false };
    let (phoff, phnum) = (r.u64(32).unwrap(), r.u16(56).unwrap());
    (0..phnum)
        .map(|i| phoff + 56 * i)
        .find_map(|p| {
            let (kind, off, va, size) = (r.u32(p)?, r.u64(p + 8)?, r.u64(p + 16)?, r.u64(p + 32)?);
            (kind == 1 && (va..va + size).contains(&addr)).then(|| (off + addr - va) as usize)
        })
        .unwrap()
}
