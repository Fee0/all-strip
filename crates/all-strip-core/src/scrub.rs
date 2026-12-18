//! Same-length string scrubbing in read-only data: compiler idents, Rust compiler commit hashes,
//! home-directory or user-given path prefixes, and the build directories in front of Rust source
//! paths.
//!
//! Only bytes inside the given ranges (read-only data sections) are touched, and every
//! replacement has the length of what it replaces, so no offset anywhere changes.

use std::ops::Range;

use crate::bytes::find_all;
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::{PassId, ScrubPathsMode};
use crate::patcher::Patcher;
use crate::report::count;
use crate::toolchain::Toolchain;

/// `ranges` come from the parsed models, which keep them inside the file. `idents` are the
/// sections where a linker collects compiler ident strings into loaded data (MinGW's `.rdata`).
pub(crate) fn run(
    p: &mut Patcher,
    ctx: &mut Ctx,
    ranges: &[Range<usize>],
    idents: &[Range<usize>],
) -> Result<()> {
    debug_assert!(ranges.iter().all(|r| r.end <= p.len()), "{ranges:?}");
    debug_assert!(idents.iter().all(|r| r.end <= p.len()), "{idents:?}");
    let ranges: Vec<Range<usize>> = ranges.iter().filter(|r| r.start < r.end).cloned().collect();
    compiler_ident(p, ctx, idents)?;
    rustc_commit(p, ctx, &ranges)?;
    paths(p, ctx, &ranges)?;
    Ok(())
}

/// All matches of `needle` inside the ranges, as absolute offsets.
fn find_in(p: &Patcher, ranges: &[Range<usize>], needle: &[u8]) -> Vec<usize> {
    ranges
        .iter()
        .flat_map(|r| {
            find_all(&p.bytes()[r.clone()], needle)
                .into_iter()
                .map(move |i| r.start + i)
        })
        .collect()
}

fn range_end(ranges: &[Range<usize>], at: usize) -> usize {
    ranges
        .iter()
        .find(|r| r.contains(&at))
        .map_or(at, |r| r.end)
}

/// `GCC: (GNU) 13.2.0` strings (`.ident`, one per object file) that MinGW links into `.rdata`.
/// Nothing references them, but a program can hold strings of the same shape, so only the run
/// that ends a section is taken: GCC puts idents into `.rdata$zzz`, which the linker script
/// sorts after every other `.rdata` input, and only MinGW's pseudo-relocation list follows it.
fn compiler_ident(p: &mut Patcher, ctx: &mut Ctx, ranges: &[Range<usize>]) -> Result<()> {
    let hits: Vec<(usize, usize)> = ranges
        .iter()
        .flat_map(|r| ident_run(p.bytes(), r.clone()))
        .collect();
    if hits.is_empty() {
        return Ok(());
    }
    if !ctx.on(PassId::ScrubCompilerIdent) {
        ctx.kept(
            PassId::ScrubCompilerIdent,
            format!(
                "{} in read-only data",
                count(hits.len(), "GCC version string", "GCC version strings")
            ),
            None,
        );
        return Ok(());
    }
    let mut n = 0;
    for &(at, len) in &hits {
        n += p.zero(at..at + len)?;
    }
    ctx.change(
        PassId::ScrubCompilerIdent,
        format!(
            "zeroed {}",
            count(
                hits.len(),
                "compiler version string",
                "compiler version strings"
            )
        ),
        n,
    );
    Ok(())
}

/// `GCC: (<vendor>) <digit>...`, printable, as the `.ident` directive writes it.
fn is_gcc_ident(s: &[u8]) -> bool {
    let Some(close) = s.iter().position(|&b| b == b')') else {
        return false;
    };
    s.starts_with(b"GCC: (")
        && s.len() <= 160
        && s.iter().all(|&b| (0x20..0x7f).contains(&b))
        && s.get(close + 1) == Some(&b' ')
        && s.get(close + 2).is_some_and(u8::is_ascii_digit)
}

/// The ident strings that end the section `r`, as (offset, length): a run of idents with only
/// NULs between them, followed by nothing but NULs and MinGW's runtime pseudo-relocation list
/// (`.rdata_runtime_pseudo_reloc`, placed after `.rdata$zzz`). Empty when the section does not
/// end that way.
fn ident_run(d: &[u8], r: Range<usize>) -> Vec<(usize, usize)> {
    let end = data_end(d, r.clone());
    let mut out = Vec::new();
    let mut at = end;
    loop {
        while at > r.start && d[at - 1] == 0 {
            at -= 1;
        }
        if at == r.start {
            break;
        }
        let start = d[r.start..at]
            .iter()
            .rposition(|&b| b == 0)
            .map_or(r.start, |i| r.start + i + 1);
        if !is_gcc_ident(&d[start..at]) {
            break;
        }
        out.push((start, at - start));
        at = start;
    }
    out.reverse();
    out
}

/// Where the section's data ends, before trailing NULs and a version 2 pseudo-relocation list
/// (a header of three words 0, 0, 1, then 12-byte entries whose flags give a size in bits).
fn data_end(d: &[u8], r: Range<usize>) -> usize {
    let word = |at: usize| u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]]);
    // The list can only be walked forwards, from its header.
    let mut at = r.start + (4 - r.start % 4) % 4;
    while at + 12 <= r.end {
        if word(at) == 0 && word(at + 4) == 0 && word(at + 8) == 1 {
            let mut e = at + 12;
            while e + 12 <= r.end && matches!(word(e + 8) & 0xff, 8 | 16 | 32 | 64) {
                e += 12;
            }
            if d[e..r.end].iter().all(|&b| b == 0) {
                return at;
            }
        }
        at += 4;
    }
    r.end
}

/// `/rustc/<40 hex>/` prefixes of standard library paths in panic locations (`\` after the hash
/// in Windows builds, which join the rest of the path with the host separator).
fn rustc_commit(p: &mut Patcher, ctx: &mut Ctx, ranges: &[Range<usize>]) -> Result<()> {
    let hits: Vec<usize> = find_in(p, ranges, b"/rustc/")
        .into_iter()
        .filter(|&at| {
            let h = at + 7;
            h + 41 <= range_end(ranges, at)
                && p.bytes()[h..h + 40].iter().all(u8::is_ascii_hexdigit)
                && matches!(p.bytes()[h + 40], b'/' | b'\\')
        })
        .collect();
    if hits.is_empty() {
        return Ok(());
    }
    if !ctx.on(PassId::ScrubRustcCommit) {
        ctx.kept(
            PassId::ScrubRustcCommit,
            "Rust compiler commit hash in /rustc/<hash>/ paths",
            None,
        );
        return Ok(());
    }
    let mut n = 0;
    for &at in &hits {
        n += p.fill(at + 7..at + 47, b'0')?;
    }
    ctx.change(
        PassId::ScrubRustcCommit,
        format!(
            "replaced {}",
            count(hits.len(), "rustc commit hash", "rustc commit hashes")
        ),
        n,
    );
    Ok(())
}

/// A plausible account name: letters, digits, `.`, `_`, `-` (and spaces in Windows profiles).
/// Format strings and variables (`%s`, `$USER`, `{}`) are not names: a program builds those paths
/// at run time, so rewriting them would change what it does.
fn user_char(b: u8, windows: bool) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') || (b == b' ' && windows)
}

/// Shared profile directories that name no person.
const NOT_USERS: [&[u8]; 6] = [
    b"Shared",
    b"Public",
    b"Default",
    b"Default User",
    b"All Users",
    b"Guest",
];

/// The code unit at `at`: a byte (`w == 1`), or a UTF-16LE unit in the ASCII range (`w == 2`).
fn unit(d: &[u8], at: usize, w: usize) -> Option<u8> {
    let b = *d.get(at)?;
    (b < 0x80 && (w == 1 || d.get(at + 1) == Some(&0))).then_some(b)
}

/// `s` as code units of width `w`.
fn widen(s: &[u8], w: usize) -> Vec<u8> {
    s.iter().flat_map(|&b| [b, 0].into_iter().take(w)).collect()
}

/// The length in units of the account name at `at` (what follows `/home/` or `/Users/`), if it
/// is one and `sep` ends it. Windows profile names may hold spaces and compare without case.
fn user_name_len(d: &[u8], at: usize, w: usize, sep: u8, windows: bool) -> Option<usize> {
    let name: Vec<u8> = (0..=64)
        .map_while(|i| unit(d, at + i * w, w).filter(|&b| user_char(b, windows)))
        .collect();
    let n = name.len();
    let shared = NOT_USERS.iter().any(|u| {
        if windows {
            u.eq_ignore_ascii_case(&name)
        } else {
            *u == name.as_slice()
        }
    });
    (n > 0 && n <= 64 && unit(d, at + n * w, w) == Some(sep) && !shared).then_some(n)
}

/// Whether an absolute Unix path lies in a person's home directory (`/Users/<user>/…`,
/// `/home/<user>/…`).
pub(crate) fn in_home_dir(path: &[u8]) -> bool {
    [&b"/Users/"[..], b"/home/"]
        .iter()
        .any(|h| path.starts_with(h) && user_name_len(path, h.len(), 1, b'/', false).is_some())
}

/// A home-directory prefix in the data: `units` code units of width `w` from `start`, with a
/// drive letter and colon in front when `drive` is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Home {
    start: usize,
    units: usize,
    w: usize,
    sep: u8,
    drive: bool,
}

/// Home-directory prefixes, in 8-bit strings and in UTF-16 ones (MSVC's wide `__FILE__`):
/// `/home/<user>/`, `/Users/<user>/` and `<drive>:\Users\<user>\` with either separator and
/// either case.
fn home_prefixes(p: &Patcher, ranges: &[Range<usize>]) -> Vec<Home> {
    // (needle, separator, only after a drive letter)
    const NEEDLES: [(&[u8], u8, bool); 5] = [
        (b"/home/", b'/', false),
        (b"/Users/", b'/', false),
        (b"/users/", b'/', true),
        (b"\\Users\\", b'\\', false),
        (b"\\users\\", b'\\', false),
    ];
    let mut out = Vec::new();
    for w in [1, 2] {
        for (needle, sep, needs_drive) in NEEDLES {
            for at in find_in(p, ranges, &widen(needle, w)) {
                let d = &p.bytes()[..range_end(ranges, at)];
                let drive = at >= 2 * w
                    && unit(d, at - w, w) == Some(b':')
                    && unit(d, at - 2 * w, w).is_some_and(|b| b.is_ascii_alphabetic());
                if needs_drive && !drive {
                    continue;
                }
                let user_start = at + needle.len() * w;
                let windows = sep == b'\\' || drive;
                let Some(n) = user_name_len(d, user_start, w, sep, windows) else {
                    continue;
                };
                let start = if drive { at - 2 * w } else { at };
                out.push(Home {
                    start,
                    units: (user_start - start) / w + n + 1,
                    w,
                    sep,
                    drive,
                });
            }
        }
    }
    out.sort();
    out.dedup_by_key(|h| h.start);
    out
}

/// A byte of a path component or separator, as Cargo and rustc write source paths (no spaces:
/// a run of them is message text).
fn path_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'~' | b'@' | b'/' | b'\\')
}

fn is_sep(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

fn is_hex(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(u8::is_ascii_hexdigit)
}

/// `<name>-<16 hex digits>`: Cargo's registry index, git checkout and build script directories.
fn hashed_dir(s: &[u8]) -> bool {
    s.len() > 17 && s[s.len() - 17] == b'-' && is_hex(&s[s.len() - 16..])
}

/// The components of the path in `d[start..end]` with their offsets.
fn components(d: &[u8], start: usize, end: usize) -> Vec<(usize, &[u8])> {
    let mut out = Vec::new();
    let mut at = start;
    for (i, &b) in d[start..end].iter().enumerate() {
        if is_sep(b) {
            if start + i > at {
                out.push((at, &d[at..start + i]));
            }
            at = start + i + 1;
        }
    }
    if end > at {
        out.push((at, &d[at..end]));
    }
    out
}

/// Where Cargo and rustup put sources: `…/registry/src/<index>-<hash>/`, `…/git/checkouts/
/// <repo>-<hash>/`, `…/lib/rustlib/src/rust/`, and build script output `…/build/<package>-
/// <hash>/out/`. Each holds only absolute paths. Returns the offset of a separator inside one.
fn cargo_anchors(d: &[u8], r: &Range<usize>) -> Vec<usize> {
    let comp = |at: usize| -> &[u8] {
        let n = d[at..r.end]
            .iter()
            .take_while(|&&b| path_char(b) && !is_sep(b))
            .count();
        &d[at..at + n]
    };
    // The component after the one that ends at `at` (a separator), if a separator follows it.
    let next = |at: usize| -> Option<(usize, &[u8])> {
        let c = comp(at + 1);
        let end = at + 1 + c.len();
        (!c.is_empty() && end < r.end && is_sep(d[end])).then_some((end, c))
    };
    /// What must follow each directory name.
    #[derive(Clone, Copy)]
    enum Dir {
        /// `registry/src/<index>-<hash>/`.
        Registry,
        /// `git/checkouts/<repo>-<hash>/`.
        Checkouts,
        /// `rustlib/src/rust/`.
        Rustlib,
        /// `build/<package>-<hash>/out/`.
        Build,
    }
    let mut out = Vec::new();
    for (name, dir) in [
        (&b"registry"[..], Dir::Registry),
        (b"checkouts", Dir::Checkouts),
        (b"rustlib", Dir::Rustlib),
        (b"build", Dir::Build),
    ] {
        for at in find_all(&d[r.clone()], name)
            .into_iter()
            .map(|i| r.start + i)
        {
            let end = at + name.len();
            if at == r.start || !is_sep(d[at - 1]) || end >= r.end || !is_sep(d[end]) {
                continue;
            }
            let ok = match dir {
                Dir::Registry => next(end).is_some_and(|(e, c)| {
                    c == b"src" && next(e).is_some_and(|(_, c)| hashed_dir(c))
                }),
                Dir::Checkouts => {
                    next(end).is_some_and(|(_, c)| hashed_dir(c))
                        && d[r.start..at - 1].ends_with(b"git")
                }
                Dir::Rustlib => next(end).is_some_and(|(e, c)| {
                    c == b"src" && next(e).is_some_and(|(_, c)| c == b"rust")
                }),
                Dir::Build => next(end).is_some_and(|(e, c)| {
                    hashed_dir(c) && next(e).is_some_and(|(_, c)| c == b"out")
                }),
            };
            if ok {
                out.push(at - 1);
            }
        }
    }
    out
}

/// Where to start on the path through the Cargo anchor at `sep`, and whether that is a drive
/// letter. Strings are packed without terminators, so the text in front may belong to another
/// string: only a start that can be told is taken. A drive letter (not a URL's `scheme://`)
/// is one, and so is a home prefix (`homes`, sorted), from which the path is found instead
/// (None). Otherwise only Cargo's directories go, from the anchor on.
fn anchor_start(d: &[u8], r: &Range<usize>, sep: usize, homes: &[usize]) -> Option<(usize, bool)> {
    let mut k = sep;
    while k > r.start && path_char(d[k - 1]) {
        k -= 1;
    }
    let drive = k >= r.start + 2
        && d[k - 1] == b':'
        && d[k - 2].is_ascii_alphabetic()
        && is_sep(d[k])
        && !d[k..].starts_with(b"//");
    // Behind an earlier path that ends in `.rs`, the text in front is not this path's.
    let behind = d[k..sep]
        .windows(4)
        .rposition(|w| w[..3] == *b".rs" && is_sep(w[3]))
        .map(|i| k + i + 3);
    let from = behind.unwrap_or(if drive { k - 2 } else { k });
    if homes
        .get(homes.partition_point(|&h| h < from))
        .is_some_and(|&h| h < sep)
    {
        return None;
    }
    Some(match (drive, behind) {
        (true, None) => (k - 2, true),
        _ => (sep, false),
    })
}

/// The end of the Rust source path that starts at `start`: just after the first `.rs`, which
/// the packed string after it may follow directly. None for any other file.
fn rs_end(d: &[u8], r: &Range<usize>, start: usize) -> Option<usize> {
    let mut at = start;
    while at < r.end
        && at - start < 4096
        && (path_char(d[at]) || (at == start + 1 && d[at] == b':'))
    {
        if d[at..].starts_with(b".rs") && at > start {
            return Some(at + 3);
        }
        at += 1;
    }
    None
}

/// A git revision as Cargo names its checkout directories (a short or full commit hash).
fn is_rev(s: &[u8]) -> bool {
    (7..=40).contains(&s.len()) && is_hex(s)
}

/// The index of the first path component that may name the crate, and whether it does for
/// certain: everything before it is the user's or Cargo's. That is the user name of a home
/// directory (`home`, `<user>`), and Cargo's directories wherever they occur: the registry
/// index (`registry/src/<index>-<hash>`, after which comes the crate itself), a git checkout
/// (`checkouts/<repo>-<hash>/<rev>`), rustup's sources (`rustlib/src/rust`) and build script
/// output (`build/<package>-<hash>/out`). A `src` up to there is not a crate's.
fn crate_floor(c: &[&[u8]], home: bool) -> (usize, bool) {
    let (mut floor, mut exact) = (if home { 2 } else { 0 }, false);
    let at = |i: usize| c.get(i).copied().unwrap_or_default();
    for (i, &name) in c.iter().enumerate() {
        let end = match name {
            b"registry" if at(i + 1) == b"src" && hashed_dir(at(i + 2)) => i + 3,
            b"checkouts" if hashed_dir(at(i + 1)) => i + 2 + usize::from(is_rev(at(i + 2))),
            b"rustlib" if at(i + 1) == b"src" && at(i + 2) == b"rust" => i + 3,
            b"build" if hashed_dir(at(i + 1)) && at(i + 2) == b"out" => i + 3,
            _ => continue,
        };
        if end >= floor {
            exact = name == b"registry";
            floor = end;
        }
    }
    (floor, exact)
}

/// The build directories in front of Rust source paths, as (range to overwrite, separator):
/// everything before the crate directory (the one that holds `src`, or the file itself
/// without one), and at least the user's and Cargo's directories ([`crate_floor`]). A git
/// revision in front of `src` goes too, and a drive letter stays.
/// Paths start at a home-directory prefix or a drive letter, or hold one of Cargo's
/// directories ([`cargo_anchors`]), from which they are scrubbed when their start cannot be
/// told; `/rustc/<hash>/` paths are `scrub.rustc-commit`'s. `homes` is what [`home_prefixes`]
/// finds in the same bytes. The ranges returned are sorted and disjoint.
fn rust_build_dirs(
    p: &Patcher,
    ranges: &[Range<usize>],
    homes: &[Home],
) -> Vec<(Range<usize>, u8)> {
    let d = p.bytes();
    let mut starts: Vec<(usize, bool)> = homes
        .iter()
        .filter(|h| h.w == 1)
        .map(|h| (h.start, h.drive))
        .collect();
    // Sorted, as `home_prefixes` returns them.
    let homes: Vec<usize> = starts.iter().map(|s| s.0).collect();
    for r in ranges {
        starts.extend(
            cargo_anchors(d, r)
                .into_iter()
                .filter_map(|sep| anchor_start(d, r, sep, &homes)),
        );
    }
    starts.sort();
    starts.dedup();
    let mut out: Vec<(Range<usize>, u8)> = Vec::new();
    let mut done = 0;
    for (start, drive) in starts {
        let Some(r) = ranges.iter().find(|r| r.contains(&start)) else {
            continue;
        };
        if d[start..].starts_with(b"/rustc/") || start < done {
            continue;
        }
        let Some(end) = rs_end(d, r, start) else {
            continue;
        };
        done = end;
        let comps = components(d, start + if drive { 2 } else { 0 }, end);
        if comps.len() < 3 {
            continue;
        }
        let last = comps.len() - 1;
        let names: Vec<&[u8]> = comps.iter().map(|&(_, c)| c).collect();
        let (floor, exact) = crate_floor(&names, homes.binary_search(&start).is_ok());
        let floor = floor.min(last);
        // The crate directory holds `src`; only a `src` after the floor is a crate's.
        let keep = match names[floor..last].iter().rposition(|c| *c == b"src") {
            _ if exact => floor,
            Some(i) if i > 0 && floor + i >= 2 && is_rev(names[floor + i - 1]) => floor + i,
            Some(i) if i > 0 => floor + i - 1,
            // Right at the floor: the user's own directory (`~/src`), or the `src` of a crate
            // checked out at the root of its repository (`<rev>/src`).
            Some(i) if floor > 0 => floor + i,
            _ => last,
        };
        let from = start + if drive { 2 } else { 0 };
        let to = comps[keep].0;
        let sep = d[from..to]
            .iter()
            .copied()
            .find(|&b| is_sep(b))
            .unwrap_or(b'/');
        if to > from && !d[from..to].iter().all(|&b| b == sep) {
            out.push((from..to, sep));
        }
    }
    out
}

fn paths(p: &mut Patcher, ctx: &mut Ctx, ranges: &[Range<usize>]) -> Result<()> {
    let rust = ctx.has_toolchain(Toolchain::Rust);
    if !ctx.on(PassId::ScrubPaths) {
        let homes = home_prefixes(p, ranges);
        let dirs = if rust {
            rust_build_dirs(p, ranges, &homes)
        } else {
            Vec::new()
        };
        // Counted once: as a Rust source path when one starts with it (after a drive letter).
        // Of the sorted, disjoint `dirs`, only the first that ends after `h.start` can hold it.
        let homes = homes
            .iter()
            .filter(|h| {
                !dirs
                    .get(dirs.partition_point(|(r, _)| r.end <= h.start))
                    .is_some_and(|(r, _)| r.start <= h.start + 2)
            })
            .count();
        let dirs = dirs.len();
        let mut what = Vec::new();
        if homes > 0 {
            what.push(format!(
                "{} in read-only data (panic locations, __FILE__, Go file names)",
                count(homes, "home-directory path", "home-directory paths")
            ));
        }
        if dirs > 0 {
            what.push(format!("{} with a build directory in front (home directory, Cargo registry and git checkouts, OUT_DIR, rustup)", count(dirs, "Rust source path", "Rust source paths")));
        }
        if !what.is_empty() {
            ctx.kept(
                PassId::ScrubPaths,
                what.join("; "),
                Some("may change error messages"),
            );
        }
        return Ok(());
    }
    let (mut n, mut n_prefixes) = (0, 0);
    // Explicit replacements first: they are usually longer and more specific.
    let cfg = ctx.cfg;
    for sp in cfg.scrub_paths() {
        let from = sp.from.as_bytes();
        let sep = if from.contains(&b'\\') && !from.contains(&b'/') {
            b'\\'
        } else {
            b'/'
        };
        let mut to = sp.to.as_bytes().to_vec();
        to.resize(from.len(), sep);
        // As 8-bit strings and as UTF-16 ones (wide string literals).
        let mut matched = 0;
        for w in [1, 2] {
            let to = widen(&to, w);
            let hits = find_in(p, ranges, &widen(from, w));
            for &at in &hits {
                n += p.overwrite(at, &to)?;
            }
            matched += hits.len();
        }
        n_prefixes += matched;
        ctx.scrub_matched(&sp.from, matched);
    }
    let mut dirs = 0;
    if ctx.mode::<ScrubPathsMode>() == ScrubPathsMode::Auto {
        // Recomputed after each step: explicit replacements may have covered some.
        if rust {
            for (r, sep) in rust_build_dirs(p, ranges, &home_prefixes(p, ranges)) {
                n += p.fill(r, sep)?;
                dirs += 1;
            }
        }
        // The drive letter stays.
        for h in home_prefixes(p, ranges) {
            let skip = if h.drive { 2 } else { 0 };
            let fill = widen(&vec![h.sep; h.units - skip], h.w);
            n += p.overwrite(h.start + skip * h.w, &fill)?;
            n_prefixes += 1;
        }
    }
    let prefixes = count(n_prefixes, "path prefix", "path prefixes");
    let sources = count(dirs, "Rust source path", "Rust source paths");
    let what = match (n_prefixes, dirs) {
        (_, 0) => format!("scrubbed {prefixes}"),
        (0, _) => format!("scrubbed the build directories of {sources}"),
        _ => format!("scrubbed {prefixes} and the build directories of {sources}"),
    };
    ctx.change(PassId::ScrubPaths, what, n);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::single_range_in_vec_init)]
mod tests {
    use super::*;
    use crate::bytes::Endian;

    fn matches(s: &[u8]) -> Vec<Vec<u8>> {
        let p = Patcher::new(s.to_vec(), Endian::Little);
        home_prefixes(&p, &[0..s.len()])
            .into_iter()
            .map(|h| s[h.start..h.start + h.units * h.w].to_vec())
            .collect()
    }

    #[test]
    fn home_prefix_heuristics() {
        assert_eq!(
            matches(b"\0/home/alice/work/x.c\0"),
            vec![b"/home/alice/".to_vec()]
        );
        assert_eq!(
            matches(b"C:\\Users\\John Smith\\src\\a.rs"),
            vec![b"C:\\Users\\John Smith\\".to_vec()]
        );
        assert_eq!(
            matches(b"/c/Users/bob.k/x"),
            vec![b"/Users/bob.k/".to_vec()]
        );
        // Go and MSYS tools write Windows paths with `/`, in either case.
        assert_eq!(
            matches(b"C:/Users/John Smith/go/x.go"),
            vec![b"C:/Users/John Smith/".to_vec()]
        );
        assert_eq!(matches(b"c:/users/bob/x"), vec![b"c:/users/bob/".to_vec()]);
        // MSVC's wide __FILE__.
        assert_eq!(
            matches(&widen(b"C:\\Users\\bob\\src\\a.c\0", 2)),
            vec![widen(b"C:\\Users\\bob\\", 2)]
        );
        // Built at run time or naming no person: left alone.
        for s in [
            &b"/home/%s/.config"[..],
            b"/home/$USER/x",
            b"/Users/{}/x",
            b"/Users/Shared/x",
            b"C:\\Users\\Public\\x",
            b"c:/users/public/x",
            b"/home//x",
            // No drive letter: not a Windows profile.
            b"/users/bob/x",
            b"/home/John Smith/x",
        ] {
            assert!(matches(s).is_empty(), "{}", String::from_utf8_lossy(s));
        }
    }

    /// `s` with the build directories of its Rust source paths filled.
    fn rust_scrub(s: &str) -> String {
        let p = Patcher::new(s.as_bytes().to_vec(), Endian::Little);
        let mut out = s.as_bytes().to_vec();
        let ranges = [0..s.len()];
        for (r, sep) in rust_build_dirs(&p, &ranges, &home_prefixes(&p, &ranges)) {
            out[r].fill(sep);
        }
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn rust_source_paths() {
        // (kept in front, filled with `sep`, kept behind)
        for (front, gone, rest, sep) in [
            // Registry: the crate and its version stay.
            (
                "",
                "/home/alice/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/",
                "regex-1.0.0/src/lib.rs",
                "/",
            ),
            // Outside a home directory the start of a path cannot be told from the string in
            // front of it, so only Cargo's own directories go: from the anchor on.
            // A git checkout: repository and revision go.
            (
                "/usr/local/cargo/git",
                "/checkouts/acme-billing-5bd6122274fc2f04/9346127/",
                "src/lib.rs",
                "/",
            ),
            // Build script output.
            (
                "/build/acme/target/release",
                "/build/acme-1234567890abcdef/out/",
                "gen.rs",
                "/",
            ),
            (
                "http://example.com/v1/usr/local/cargo",
                "/registry/src/idx-0123456789abcdef/",
                "x-1.0.0/src/lib.rs",
                "/",
            ),
            (
                "src/lib.rsfoo/usr/local/cargo",
                "/registry/src/idx-0123456789abcdef/",
                "x-1.0.0/src/lib.rs",
                "/",
            ),
            (
                "/proc/self/exe/usr/local/cargo",
                "/registry/src/idx-0123456789abcdef/",
                "x-1.0.0/src/lib.rs",
                "/",
            ),
            // A drive letter marks the start, also in front of separators (`C:\\`, unlike a
            // URL's `p://`).
            (
                "C:",
                r"\\\\\\\\\\\\\\.cargo\registry\src\idx-0123456789abcdef\",
                r"x-1.0.0\src\lib.rs",
                r"\",
            ),
            // A home directory marks the start; a string in front of it stays.
            (
                "application/json",
                "/home/alice/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/",
                "x-1.0.0/src/lib.rs",
                "/",
            ),
            // A path dependency in a home directory.
            ("", "/home/alice/work/", "auth/src/lib.rs", "/"),
            // rustup's std sources with mixed separators: the drive letter stays.
            (
                "C:",
                r"\Users\bob\.rustup\toolchains\stable-x86_64-pc-windows-msvc\lib/rustlib/src/rust\library\",
                r"std\src\x.rs",
                r"\",
            ),
            // Packed without separators behind another panic location or message.
            (
                "nfa.rsmultiplelib.rs",
                "/home/alice/p/",
                "a/src/main.rs",
                "/",
            ),
            (
                "failsC:",
                r"\Users\bob\.cargo\registry\src\idx-0123456789abcdef\",
                r"anyhow-1.0.0\src\lib.rs",
                r"\",
            ),
            // A `src` directory right after the user name is not a crate's: the whole home
            // prefix goes, whatever follows.
            ("", "/home/alice/", "src/mylib/lib.rs", "/"),
            ("", "/home/alice/", "src/lib.rs", "/"),
            ("C:", r"\Users\bob\", r"src\app\main.rs", r"\"),
            // Nor is a `src` in front of Cargo's directories.
            (
                "",
                "/home/alice/src/app/target/debug/build/app-0123456789abcdef/out/",
                "gen.rs",
                "/",
            ),
            // A registry crate without `src`: the crate directory still stays, the private
            // registry host goes.
            (
                "",
                "/home/alice/.cargo/registry/src/priv.example.com-0123456789abcdef/",
                "foo-1.0.0/lib.rs",
                "/",
            ),
            (
                "/usr/local/cargo",
                "/registry/src/priv.example.com-0123456789abcdef/",
                "foo-1.0.0/lib.rs",
                "/",
            ),
            // A git checkout without `src`: repository and revision go.
            (
                "/usr/local/cargo/git",
                "/checkouts/acme-billing-5bd6122274fc2f04/9346127/",
                "lib.rs",
                "/",
            ),
        ] {
            let from = format!("{front}{gone}{rest}");
            let to = format!("{front}{}{rest}", sep.repeat(gone.len()));
            assert_eq!(rust_scrub(&from), to, "{from}");
        }
        // Behind an earlier Rust path in a home directory: both are scrubbed.
        assert_eq!(
            rust_scrub(
                "/home/alice/a.rs/usr/local/cargo/registry/src/idx-0123456789abcdef/x-1.0.0/src/lib.rs"
            ),
            "////////////a.rs/usr/local/cargo///////////////////////////////////x-1.0.0/src/lib.rs"
        );
        // Workspace members, the standard library's own paths and other files stay.
        for s in [
            "src/main.rs",
            "crates/a/foo/src/lib.rs",
            "/rustc/90b35a6239c3d8bdabc530a6a0816f7ff89a0aaf/library/std/src/x.rs",
            "/usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/regex-1.0.0/README.md",
            "/opt/app/src/main.rs",
        ] {
            assert_eq!(rust_scrub(s), s);
        }
    }

    #[test]
    fn home_dir_paths() {
        assert!(in_home_dir(b"/Users/alice/build/libfoo.dylib"));
        assert!(in_home_dir(b"/home/bob/lib/libfoo.so"));
        for s in [
            &b"/Users/Shared/lib/libfoo.dylib"[..],
            b"/usr/lib/libSystem.B.dylib",
            b"/opt/homebrew/lib/libssl.dylib",
            b"@rpath/libfoo.dylib",
            b"/Users/alice",
            b"x/Users/alice/libfoo.dylib",
        ] {
            assert!(!in_home_dir(s), "{}", String::from_utf8_lossy(s));
        }
    }
}
