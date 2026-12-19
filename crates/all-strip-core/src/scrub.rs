//! Same-length string scrubbing in read-only data: compiler idents, Rust compiler commit hashes,
//! home-directory or user-given path prefixes, and the build directories in front of Rust source
//! paths. Paths are also scrubbed in the strings of writable data that no relocation touches.
//!
//! Only bytes inside the given ranges are touched, and every replacement has the length of what
//! it replaces, so no offset anywhere changes.

use std::ops::Range;

use crate::bytes::find_all;
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::{PassId, ScrubPathsMode};
use crate::patcher::Patcher;
use crate::report::count;
use crate::toolchain::Toolchain;

/// `ranges` (read-only data) and `writable` (writable data no relocation touches) come from the
/// parsed models, which keep them inside the file. `idents` are the sections where a linker
/// collects compiler ident strings into loaded data (MinGW's `.rdata`).
pub(crate) fn run(
    p: &mut Patcher,
    ctx: &mut Ctx,
    ranges: &[Range<usize>],
    writable: &[Range<usize>],
    idents: &[Range<usize>],
) -> Result<()> {
    debug_assert!(ranges.iter().all(|r| r.end <= p.len()), "{ranges:?}");
    debug_assert!(writable.iter().all(|r| r.end <= p.len()), "{writable:?}");
    debug_assert!(idents.iter().all(|r| r.end <= p.len()), "{idents:?}");
    let ranges: Vec<Range<usize>> = ranges.iter().filter(|r| r.start < r.end).cloned().collect();
    compiler_ident(p, ctx, idents)?;
    rustc_commit(p, ctx, &ranges)?;
    // Paths, in read-only data and in the strings of writable data; and the UTF-16 strings of
    // both, whose source paths are found apart (MSVC's `assert` names its file in one).
    let d = p.bytes();
    let mut wide = utf16_strings(d, &ranges);
    wide.extend(utf16_strings(d, writable));
    let mut all = ranges;
    all.extend(strings_in(d, writable));
    all.sort_by_key(|r| r.start);
    paths(p, ctx, &all, &wide)?;
    Ok(())
}

/// The shortest string [`strings_in`] takes, in characters.
const MIN_STRING: usize = 4;

/// The NUL-terminated strings in `ranges`, of at least 4 characters: 8-bit ones (printable
/// ASCII, tabs and UTF-8) and UTF-16 ones ([`utf16_strings`]), without the terminator. A string
/// that `ranges` cut short (by a relocation) is not one.
fn strings_in(d: &[u8], ranges: &[Range<usize>]) -> Vec<Range<usize>> {
    let text = |b: u8| b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80;
    let mut out = Vec::new();
    for r in ranges {
        let s = &d[r.clone()];
        let mut start = 0;
        for (i, &b) in s.iter().enumerate() {
            if text(b) {
                continue;
            }
            if b == 0 && i - start >= MIN_STRING {
                out.push(r.start + start..r.start + i);
            }
            start = i + 1;
        }
    }
    out.extend(utf16_strings(d, ranges));
    out
}

/// The NUL-terminated UTF-16 strings of printable ASCII in `ranges`, at even offsets, of at
/// least 4 characters, without the terminator.
fn utf16_strings(d: &[u8], ranges: &[Range<usize>]) -> Vec<Range<usize>> {
    const MIN: usize = MIN_STRING;
    let mut out = Vec::new();
    for r in ranges {
        let mut at = r.start + r.start % 2;
        let mut start = at;
        while at + 2 <= r.end {
            let u = u16::from_le_bytes([d[at], d[at + 1]]);
            if !(0x20..0x7f).contains(&u) {
                if u == 0 && at - start >= 2 * MIN {
                    out.push(start..at);
                }
                start = at + 2;
            }
            at += 2;
        }
    }
    out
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

/// The name at `at` (letters, digits, `.`, `_`, `-`, and spaces if `windows`), up to `max` units.
fn name_until(d: &[u8], at: usize, w: usize, windows: bool, max: usize) -> Vec<u8> {
    (0..=max)
        .map_while(|i| unit(d, at + i * w, w).filter(|&b| user_char(b, windows)))
        .collect()
}

/// [`name_until`] 64 units, if `sep` ends the name.
fn name_at(d: &[u8], at: usize, w: usize, sep: u8, windows: bool) -> Option<Vec<u8>> {
    let name = name_until(d, at, w, windows, 64);
    let n = name.len();
    (n > 0 && n <= 64 && unit(d, at + n * w, w) == Some(sep)).then_some(name)
}

/// The length in units of the account name at `at` (what follows `/home/` or `/Users/`), if it
/// is one and `sep` ends it. Windows profile names may hold spaces and compare without case.
fn user_name_len(d: &[u8], at: usize, w: usize, sep: u8, windows: bool) -> Option<usize> {
    let name = name_at(d, at, w, sep, windows)?;
    let shared = NOT_USERS.iter().any(|u| {
        if windows {
            u.eq_ignore_ascii_case(&name)
        } else {
            *u == name.as_slice()
        }
    });
    (!shared).then_some(name.len())
}

/// `<repo>/<repo>/` at `at`, the same name twice (of up to 100 units, as GitHub allows), as
/// GitHub Actions lays out a checkout: its length in units. The repeated name marks where the
/// path ends; either separator may follow it (`D:\a\acme\acme/assets`, joined by the program),
/// or nothing, where the checkout itself is named (`/__w/acme/acme`, then no path character).
fn twin_dirs(d: &[u8], at: usize, w: usize, sep: u8) -> Option<usize> {
    const MAX: usize = 100;
    let a = name_until(d, at, w, false, MAX);
    if a.is_empty() || a.len() > MAX || unit(d, at + a.len() * w, w) != Some(sep) {
        return None;
    }
    let next = at + (a.len() + 1) * w;
    if name_until(d, next, w, false, MAX) != a {
        return None;
    }
    match unit(d, next + a.len() * w, w) {
        Some(b) if b == sep || b == b'/' => Some(2 * (a.len() + 1)),
        Some(b) if path_char(b) || b == b':' => None,
        _ => Some(2 * a.len() + 1),
    }
}

/// A runner's checkout in its home directory, at `at`: `work/<repo>/<repo>/` (GitHub's hosted
/// runners), `_work/…` or `actions-runner/_work/…` (self-hosted ones). Its length in units.
fn runner_checkout(d: &[u8], at: usize, w: usize, sep: u8) -> Option<usize> {
    [&b"work/"[..], b"_work/", b"actions-runner/_work/"]
        .iter()
        .find_map(|dir| {
            let dir: Vec<u8> = dir
                .iter()
                .map(|&b| if b == b'/' { sep } else { b })
                .collect();
            if !d[at..].starts_with(&widen(&dir, w)) {
                return None;
            }
            Some(dir.len() + twin_dirs(d, at + dir.len() * w, w, sep)?)
        })
}

/// Whether an absolute Unix path lies in a person's home directory (`/Users/<user>/…`,
/// `/home/<user>/…`).
pub(crate) fn in_home_dir(path: &[u8]) -> bool {
    [&b"/Users/"[..], b"/home/"]
        .iter()
        .any(|h| path.starts_with(h) && user_name_len(path, h.len(), 1, b'/', false).is_some())
}

/// A path prefix that names a person or a build machine in the data (a home directory, a CI
/// runner's checkout): `units` code units of width `w` from `start`, ending in a separator (or
/// where a checkout's path ends), with a drive letter and colon in front when `drive` is set.
#[derive(Clone, Copy, Debug)]
struct Home {
    start: usize,
    units: usize,
    w: usize,
    sep: u8,
    drive: bool,
    /// A CI runner's directory rather than a person's.
    ci: bool,
}

/// What follows a needle that starts a [`Home`].
#[derive(Clone, Copy)]
enum After {
    /// An account name: `/home/<user>/`.
    User,
    /// A checkout, `<repo>/<repo>/`: `/__w/<repo>/<repo>/`, `D:\a\<repo>\<repo>\`.
    Twin,
    /// Nothing: the needle is the whole prefix (`/github/home/`).
    Nothing,
}

/// Home-directory and CI prefixes, in 8-bit strings and in UTF-16 ones (MSVC's wide
/// `__FILE__`): `/home/<user>/`, `/Users/<user>/` and `<drive>:\Users\<user>\` with either
/// separator and either case, each with a runner's checkout behind it ([`runner_checkout`]);
/// and GitHub Actions' directories: the home and workspace of container jobs (`/github/home/`,
/// `/github/workspace/`), their checkouts (`/__w/<repo>/<repo>/`) and those of Windows runners
/// (`<drive>:\a\<repo>\<repo>\`). A match inside another one (`/home/.cargo/` in
/// `/github/home/.cargo/`) is not one.
fn home_prefixes(p: &Patcher, ranges: &[Range<usize>]) -> Vec<Home> {
    // (needle, separator, only after a drive letter, what follows)
    const NEEDLES: [(&[u8], u8, bool, After); 10] = [
        (b"/home/", b'/', false, After::User),
        (b"/Users/", b'/', false, After::User),
        (b"/users/", b'/', true, After::User),
        (b"\\Users\\", b'\\', false, After::User),
        (b"\\users\\", b'\\', false, After::User),
        (b"/github/home/", b'/', false, After::Nothing),
        (b"/github/workspace/", b'/', false, After::Nothing),
        (b"/__w/", b'/', false, After::Twin),
        (b"\\a\\", b'\\', true, After::Twin),
        (b"/a/", b'/', true, After::Twin),
    ];
    let mut out = Vec::new();
    for w in [1, 2] {
        for (needle, sep, needs_drive, after) in NEEDLES {
            for at in find_in(p, ranges, &widen(needle, w)) {
                let d = &p.bytes()[..range_end(ranges, at)];
                let drive = at >= 2 * w
                    && unit(d, at - w, w) == Some(b':')
                    && unit(d, at - 2 * w, w).is_some_and(|b| b.is_ascii_alphabetic());
                if needs_drive && !drive {
                    continue;
                }
                let next = at + needle.len() * w;
                let windows = sep == b'\\' || drive;
                // The units after the needle, and whether they are a CI runner's.
                let (n, ci) = match after {
                    After::User => {
                        let Some(n) = user_name_len(d, next, w, sep, windows) else {
                            continue;
                        };
                        match runner_checkout(d, next + (n + 1) * w, w, sep) {
                            Some(u) => (n + 1 + u, true),
                            None => (n + 1, false),
                        }
                    }
                    After::Twin => match twin_dirs(d, next, w, sep) {
                        Some(n) => (n, true),
                        None => continue,
                    },
                    After::Nothing => (0, true),
                };
                let start = if drive { at - 2 * w } else { at };
                out.push(Home {
                    start,
                    units: (next - start) / w + n,
                    w,
                    sep,
                    drive,
                    ci,
                });
            }
        }
    }
    // The longest of those that start together, and none inside another (`/home/.cargo/` in
    // `/github/home/.cargo/`). One that starts at another's last separator continues the path
    // (`/home/alice/github/home/`) and joins it: filling only the first would leave the second
    // for the next run to find. It is a CI runner's only if both parts are.
    out.sort_by_key(|h| (h.start, std::cmp::Reverse(h.units)));
    let mut merged: Vec<Home> = Vec::with_capacity(out.len());
    for h in out {
        match merged.last_mut() {
            Some(last) if h.start < last.start + last.units * last.w => {
                let last_end = last.start + last.units * last.w;
                if h.w == last.w && h.start + h.w == last_end && h.units > 1 {
                    last.units += h.units - 1;
                    last.ci &= h.ci;
                }
            }
            _ => merged.push(h),
        }
    }
    merged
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

/// The path component after the separator at `at`, and the separator that ends it, if one does
/// inside `r`.
fn next_comp<'a>(d: &'a [u8], r: &Range<usize>, at: usize) -> Option<(usize, &'a [u8])> {
    let start = at + 1;
    let n = d[start.min(r.end)..r.end]
        .iter()
        .take_while(|&&b| path_char(b) && !is_sep(b))
        .count();
    let end = start + n;
    (n > 0 && end < r.end && is_sep(d[end])).then_some((end, &d[start..end]))
}

/// Where Cargo and rustup put sources: `…/registry/src/<index>-<hash>/`, `…/git/checkouts/
/// <repo>-<hash>/`, `…/lib/rustlib/src/rust/`, and build script output `…/build/<package>-
/// <hash>/out/`. Each holds only absolute paths. Returns the offset of a separator inside one.
fn cargo_anchors(d: &[u8], r: &Range<usize>) -> Vec<usize> {
    let next = |at: usize| next_comp(d, r, at);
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
fn anchor_start(d: &[u8], r: &Range<usize>, sep: usize, homes: &[&Home]) -> Option<(usize, bool)> {
    let mut k = sep;
    while k > r.start && path_char(d[k - 1]) {
        k -= 1;
    }
    let drive = k >= r.start + 2
        && d[k - 1] == b':'
        && d[k - 2].is_ascii_alphabetic()
        && is_sep(d[k])
        && !d[k..].starts_with(b"//");
    // Behind an earlier path that ends in `.rs`, the text in front is not this path's. Any
    // `.rs` ends one, as in `source_end`: a path from in front of it would end there, before
    // this anchor (`lib.rs-/home/…`, `lib.rsfoo/usr/local/cargo/…`).
    let behind = d[k..sep]
        .windows(3)
        .rposition(|w| w == b".rs")
        .map(|i| k + i + 3);
    let from = behind.unwrap_or(if drive { k - 2 } else { k });
    if homes
        .get(homes.partition_point(|h| h.start < from))
        .is_some_and(|h| h.start < sep)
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

/// The extensions of C and C++ (and CUDA) sources and headers, whose paths the C libraries that
/// `-sys` crates build put in the data (`__FILE__`, in assertion and error messages).
const C_SOURCES: [&[u8]; 16] = [
    b"c", b"h", b"cc", b"cp", b"cpp", b"cxx", b"c++", b"hh", b"hpp", b"hxx", b"h++", b"inl",
    b"ipp", b"tcc", b"cu", b"cuh",
];

/// The end of the source path that starts at `start`: just after the first `.rs`, which the
/// packed string after it may follow directly, or after a C or C++ file ([`C_SOURCES`]) that a
/// NUL ends (C strings are terminated). None for any other file.
fn source_end(d: &[u8], r: &Range<usize>, start: usize) -> Option<usize> {
    let mut at = start;
    while at < r.end
        && at - start < 4096
        && (path_char(d[at]) || (at == start + 1 && d[at] == b':'))
    {
        if d[at] == b'.' && at > start {
            if d[at..].starts_with(b".rs") {
                return Some(at + 3);
            }
            let ext = C_SOURCES.iter().find(|ext| {
                let end = at + 1 + ext.len();
                d.get(at + 1..end)
                    .is_some_and(|e| e.eq_ignore_ascii_case(ext))
                    && d.get(end) == Some(&0)
            });
            if let Some(ext) = ext {
                return Some(at + 1 + ext.len());
            }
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
/// certain: everything before it is the user's or Cargo's. That is the `root` components of a
/// home or CI directory (`home`, `<user>`), and Cargo's directories wherever they occur: the registry
/// index (`registry/src/<index>-<hash>`, after which comes the crate itself), a git checkout
/// (`checkouts/<repo>-<hash>/<rev>`), rustup's sources (`rustlib/src/rust`) and build script
/// output (`build/<package>-<hash>/out`). A `src` up to there is not a crate's.
fn crate_floor(c: &[&[u8]], root: usize) -> (usize, bool) {
    let (mut floor, mut exact) = (root, false);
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

/// The build directories in front of source paths ([`source_end`]: Rust files, and C and C++
/// ones in C strings), as (range to overwrite, separator):
/// everything before the crate directory (the one that holds `src`, or the file itself
/// without one), and at least the user's and Cargo's directories ([`crate_floor`]). A git
/// revision in front of `src` goes too, and a drive letter stays.
/// Paths start at a home-directory prefix or a drive letter, or hold one of Cargo's
/// directories ([`cargo_anchors`]), from which they are scrubbed when their start cannot be
/// told; `/rustc/<hash>/` paths are `scrub.rustc-commit`'s. `homes` is what [`home_prefixes`]
/// finds in the same bytes. The paths returned are sorted and disjoint.
fn rust_build_dirs(p: &Patcher, ranges: &[Range<usize>], homes: &[Home]) -> Vec<RustPath> {
    let d = p.bytes();
    // Sorted, as `home_prefixes` returns them.
    let homes: Vec<&Home> = homes.iter().filter(|h| h.w == 1).collect();
    // (start, drive letter, started by one of Cargo's directories rather than a home)
    let mut starts: Vec<(usize, bool, bool)> =
        homes.iter().map(|h| (h.start, h.drive, false)).collect();
    for r in ranges {
        starts.extend(
            cargo_anchors(d, r)
                .into_iter()
                .filter_map(|sep| anchor_start(d, r, sep, &homes))
                .map(|(start, drive)| (start, drive, true)),
        );
    }
    starts.sort();
    starts.dedup();
    let mut out: Vec<RustPath> = Vec::new();
    let mut done = 0;
    for (start, drive, anchored) in starts {
        let Some(r) = ranges.iter().find(|r| r.contains(&start)) else {
            continue;
        };
        if d[start..].starts_with(b"/rustc/") || start < done {
            continue;
        }
        let Some(end) = source_end(d, r, start) else {
            continue;
        };
        done = end;
        let comps = components(d, start + if drive { 2 } else { 0 }, end);
        if comps.len() < 3 {
            continue;
        }
        let last = comps.len() - 1;
        let names: Vec<&[u8]> = comps.iter().map(|&(_, c)| c).collect();
        // The components of the home prefix the path starts with.
        let root = homes
            .binary_search_by_key(&start, |h| h.start)
            .map_or(0, |i| {
                let end = homes[i].start + homes[i].units;
                comps.partition_point(|&(at, _)| at < end)
            });
        let (floor, exact) = crate_floor(&names, root);
        // A path found by one of Cargo's directories must hold it: the directory is checked on
        // what follows it, and a path that ends in a `.rs` before that (a file `.rs` right in
        // `checkouts/`) is no Cargo path, to be read by rules it does not meet.
        if anchored && floor == root {
            continue;
        }
        // A C or C++ file below one of Cargo's directories belongs to the crate right there
        // (`aws-lc-sys-0.30.0/`, `libgit2-sys/` in a checkout); a `src` further down is a
        // vendored library's (`libgit2/src/`).
        let exact = exact || (!d[..end].ends_with(b".rs") && floor > root);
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
        let build = if to > from && !d[from..to].iter().all(|&b| b == sep) {
            from..to
        } else {
            to..to
        };
        // The crate's own directory, with the separator after it; `src` names no crate.
        let krate = (keep < last && names[keep] != b"src").then(|| {
            let end = comps[keep + 1].0;
            (comps[keep].0..end, d[end - 1])
        });
        if !build.is_empty() || krate.is_some() {
            out.push(RustPath {
                build,
                sep,
                krate,
                w: 1,
            });
        }
    }
    out
}

/// A source path, as [`rust_build_dirs`] divides it.
struct RustPath {
    /// The build directories in front of the crate directory (empty when there are none left),
    /// which `scrub.paths` fills with `sep`.
    build: Range<usize>,
    sep: u8,
    /// The crate directory (`regex-1.0.0/`, a path dependency's name), with its separator, which
    /// `scrub.crate-dirs` fills.
    krate: Option<(Range<usize>, u8)>,
    /// The width of the string's code units: 2 in a UTF-16 string, whose ranges cover both bytes
    /// of each unit.
    w: usize,
}

/// Fills the code units of width `w` in `r` with `sep`.
fn fill_units(p: &mut Patcher, r: Range<usize>, sep: u8, w: usize) -> Result<usize> {
    if w == 1 {
        p.fill(r, sep)
    } else {
        p.overwrite(r.start, &widen(&vec![sep; r.len() / w], w))
    }
}

/// The source paths in the UTF-16 strings `wide` (MSVC's `assert` names its file in one),
/// found as in 8-bit strings, in a copy of the strings narrowed to 8 bits.
fn utf16_source_paths(p: &Patcher, wide: &[Range<usize>]) -> Vec<RustPath> {
    let d = p.bytes();
    // Each string with a NUL on either side, and where it starts in both.
    let mut narrow = vec![0];
    let mut starts = Vec::new();
    for r in wide {
        starts.push((narrow.len(), r.start));
        narrow.extend(d[r.clone()].iter().step_by(2));
        narrow.push(0);
    }
    if starts.is_empty() {
        return Vec::new();
    }
    let n = Patcher::new(narrow, crate::bytes::Endian::Little);
    #[allow(clippy::single_range_in_vec_init)]
    let whole = [0..n.len()];
    let to_wide = |at: usize| {
        let (from, to) = starts[starts.partition_point(|&(s, _)| s <= at) - 1];
        to + 2 * (at - from)
    };
    let widened = |r: Range<usize>| to_wide(r.start)..to_wide(r.start) + 2 * r.len();
    rust_build_dirs(&n, &whole, &home_prefixes(&n, &whole))
        .into_iter()
        .map(|sp| RustPath {
            build: widened(sp.build),
            sep: sp.sep,
            krate: sp.krate.map(|(r, sep)| (widened(r), sep)),
            w: 2,
        })
        .collect()
}

/// The crate directories of the standard library's own dependencies, which the Rust project
/// builds from `/rust/deps/<crate>-<version>/` (their versions narrow down the toolchain). On
/// Windows the rest of the path follows with `\`: `/rust/deps\hashbrown-0.17.1\src\raw.rs`.
fn std_deps(p: &Patcher, ranges: &[Range<usize>]) -> Vec<(Range<usize>, u8)> {
    const DEPS: &[u8] = b"/rust/deps";
    let d = p.bytes();
    let mut out = Vec::new();
    for r in ranges {
        for at in find_all(&d[r.clone()], DEPS)
            .into_iter()
            .map(|i| r.start + i)
        {
            let sep = at + DEPS.len();
            if sep >= r.end || !is_sep(d[sep]) {
                continue;
            }
            if let Some((end, _)) = next_comp(d, r, sep) {
                if rs_end(d, r, end).is_some() {
                    out.push((sep + 1..end + 1, d[end]));
                }
            }
        }
    }
    out
}

/// `scrub.crate-dirs`: the crate directories of the source paths in `dirs` and of the
/// standard library's dependencies, which name every dependency with its exact version. For
/// Rust binaries only.
fn crate_dirs(
    p: &mut Patcher,
    ctx: &mut Ctx,
    ranges: &[Range<usize>],
    dirs: &[RustPath],
) -> Result<()> {
    let mut crates: Vec<(Range<usize>, u8, usize)> = dirs
        .iter()
        .filter_map(|d| d.krate.clone().map(|(r, sep)| (r, sep, d.w)))
        .collect();
    let std: Vec<(Range<usize>, u8, usize)> = std_deps(p, ranges)
        .into_iter()
        .filter(|(r, _)| {
            !crates
                .iter()
                .any(|(c, _, _)| c.start < r.end && r.start < c.end)
        })
        .map(|(r, sep)| (r, sep, 1))
        .collect();
    crates.extend(std);
    if crates.is_empty() {
        return Ok(());
    }
    let what = count(crates.len(), "source path", "source paths");
    if !ctx.on(PassId::ScrubCrateDirs) {
        ctx.kept(
            PassId::ScrubCrateDirs,
            format!("the crate names and versions of {what}"),
            Some("may change error messages"),
        );
        return Ok(());
    }
    let mut n = 0;
    for (r, sep, w) in crates {
        n += fill_units(p, r, sep, w)?;
    }
    ctx.change(
        PassId::ScrubCrateDirs,
        format!("scrubbed the crate directories of {what}"),
        n,
    );
    Ok(())
}

/// What `scrub.paths`, off, would have overwritten: the home-directory and CI paths `homes`,
/// and the build directories of the source paths `paths`.
fn kept_paths(ctx: &mut Ctx, homes: &[Home], paths: &[RustPath]) {
    let dirs: Vec<&Range<usize>> = paths
        .iter()
        .map(|d| &d.build)
        .filter(|r| !r.is_empty())
        .collect();
    // Counted once: as a source path when one starts with it (after a drive letter).
    // Of the sorted, disjoint `dirs`, only the first that ends after `h.start` can hold it.
    let (ci, homes): (Vec<&Home>, Vec<&Home>) = homes
        .iter()
        .filter(|h| {
            !dirs
                .get(dirs.partition_point(|r| r.end <= h.start))
                .is_some_and(|r| r.start <= h.start + 2 * h.w)
        })
        .partition(|h| h.ci);
    let mut what = Vec::new();
    if !homes.is_empty() {
        what.push(count(
            homes.len(),
            "home-directory path",
            "home-directory paths",
        ));
    }
    if !ci.is_empty() {
        what.push(count(ci.len(), "CI runner path", "CI runner paths"));
    }
    if !dirs.is_empty() {
        what.push(format!(
            "the build directories of {}",
            count(dirs.len(), "source path", "source paths")
        ));
    }
    if !what.is_empty() {
        ctx.kept(
            PassId::ScrubPaths,
            what.join("; "),
            Some("may change error messages"),
        );
    }
}

/// `scrub.paths` (and `scrub.crate-dirs`) in `ranges`; `wide` are the UTF-16 strings among
/// them, whose source paths are found apart.
fn paths(
    p: &mut Patcher,
    ctx: &mut Ctx,
    ranges: &[Range<usize>],
    wide: &[Range<usize>],
) -> Result<()> {
    let rust = ctx.has_toolchain(Toolchain::Rust);
    let on = ctx.on(PassId::ScrubPaths);
    let (mut n, mut n_prefixes) = (0, 0);
    // Explicit replacements first: they are usually longer and more specific.
    let cfg = ctx.cfg;
    let explicit = if on { cfg.scrub_paths() } else { &[] };
    for sp in explicit {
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
    // Found after the explicit replacements, which may have covered some (and the home prefixes
    // only where they are needed: for source paths, or for the report).
    let homes = if rust || !on {
        home_prefixes(p, ranges)
    } else {
        Vec::new()
    };
    let paths = if rust {
        let mut paths = rust_build_dirs(p, ranges, &homes);
        paths.extend(utf16_source_paths(p, wide));
        paths.sort_by_key(|d| (d.build.start, d.krate.as_ref().map(|k| k.0.start)));
        paths
    } else {
        Vec::new()
    };
    if rust {
        crate_dirs(p, ctx, ranges, &paths)?;
    }
    if !on {
        kept_paths(ctx, &homes, &paths);
        return Ok(());
    }
    let mut dirs = 0;
    if ctx.mode::<ScrubPathsMode>() == ScrubPathsMode::Auto {
        for path in paths.into_iter().filter(|d| !d.build.is_empty()) {
            n += fill_units(p, path.build, path.sep, path.w)?;
            dirs += 1;
        }
        // Found again, after the build directories: the drive letter stays.
        for h in home_prefixes(p, ranges) {
            let skip = if h.drive { 2 } else { 0 };
            let fill = widen(&vec![h.sep; h.units - skip], h.w);
            n += p.overwrite(h.start + skip * h.w, &fill)?;
            n_prefixes += 1;
        }
    }
    let prefixes = count(n_prefixes, "path prefix", "path prefixes");
    let sources = count(dirs, "source path", "source paths");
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
    fn strings_in_writable_data() {
        let strings = |d: &[u8], r: Range<usize>| -> Vec<Range<usize>> { strings_in(d, &[r]) };
        // NUL-terminated, at least 4 characters; a run the range cuts short is none.
        let d = b"\x01abc\0path\0\xffC:\\x\0tail";
        assert_eq!(strings(d, 0..d.len()), [5..9, 10..15]);
        assert_eq!(strings(d, 0..13), [5..9]);
        // UTF-16 at even offsets, ended by a 0 unit.
        let mut w = vec![0xff, 0xff];
        w.extend(widen(b"C:\\x\\y", 2));
        w.extend([0, 0, b'a', 0]);
        assert_eq!(strings(&w, 0..w.len()), [2..14]);
        // An odd range start still reads units at even offsets.
        assert_eq!(strings(&w, 1..w.len()), [2..14]);
        assert_eq!(strings(&w, 3..w.len()), [4..14]);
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
        // CI runners: GitHub's container jobs, hosted and self-hosted runners, Windows.
        for (s, prefix) in [
            (&b"/github/home/.cargo/x"[..], &b"/github/home/"[..]),
            (b"/github/workspace/src/a.rs", b"/github/workspace/"),
            (b"/__w/acme/acme/assets", b"/__w/acme/acme/"),
            (
                b"/home/runner/work/acme/acme/src/a.rs",
                b"/home/runner/work/acme/acme/",
            ),
            (
                b"/Users/runner/work/acme/acme/assets",
                b"/Users/runner/work/acme/acme/",
            ),
            (
                b"/home/ci/actions-runner/_work/acme/acme/x",
                b"/home/ci/actions-runner/_work/acme/acme/",
            ),
            (b"D:\\a\\acme\\acme\\src\\a.rs", b"D:\\a\\acme\\acme\\"),
            (b"D:\\a\\acme\\acme/assets", b"D:\\a\\acme\\acme/"),
            (b"D:\\a\\acme\\acme/assets", b"D:\\a\\acme\\acme/"),
            (
                b"C:\\Users\\runneradmin\\.cargo\\x",
                b"C:\\Users\\runneradmin\\",
            ),
            // Another checkout path in the runner's home: only the home goes.
            (b"/home/runner/work/acme/other/x", b"/home/runner/"),
            // The checkout itself (`CARGO_MANIFEST_DIR`, a C `SRC_DIR`).
            (b"\0/__w/acme/acme\0", b"/__w/acme/acme"),
            (b"D:\\a\\acme\\acme\0", b"D:\\a\\acme\\acme"),
            (
                b"/home/runner/work/acme/acme\0",
                b"/home/runner/work/acme/acme",
            ),
            (b"/__w/acme/acme for", b"/__w/acme/acme"),
            // A name of up to 100 characters.
            (
                b"/__w/the-repository-name-of-an-acme-project-that-is-quite-a-lot-longer-than-64-c/the-repository-name-of-an-acme-project-that-is-quite-a-lot-longer-than-64-c/x",
                b"/__w/the-repository-name-of-an-acme-project-that-is-quite-a-lot-longer-than-64-c/the-repository-name-of-an-acme-project-that-is-quite-a-lot-longer-than-64-c/",
            ),
        ] {
            assert_eq!(
                matches(s),
                vec![prefix.to_vec()],
                "{}",
                String::from_utf8_lossy(s)
            );
        }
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
            // Not GitHub's checkout layout, or no drive letter.
            b"/__w/acme/other/x",
            b"/__w/acme/",
            b"/__w/acme/acme2",
            b"/__w/acme/acme.git",
            b"/__w/acme/acme: not found",
            b"/a/acme/acme/x",
            b"x:\\a\\acme\\",
        ] {
            assert!(matches(s).is_empty(), "{}", String::from_utf8_lossy(s));
        }
    }

    /// `s` with the build directories of its Rust source paths filled.
    fn rust_scrub(s: &str) -> String {
        scrub_with(s, |d| Some((d.build, d.sep)))
    }

    /// `s` with the range `fill` picks of each of its Rust source paths filled.
    fn scrub_with(s: &str, fill: impl Fn(RustPath) -> Option<(Range<usize>, u8)>) -> String {
        let p = Patcher::new(s.as_bytes().to_vec(), Endian::Little);
        let mut out = s.as_bytes().to_vec();
        let ranges = [0..s.len()];
        for d in rust_build_dirs(&p, &ranges, &home_prefixes(&p, &ranges)) {
            if let Some((r, sep)) = fill(d) {
                out[r].fill(sep);
            }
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
            // On CI runners: GitHub's container home and checkout, and a Windows checkout.
            (
                "",
                "/github/home/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/",
                "regex-1.0.0/src/lib.rs",
                "/",
            ),
            ("", "/__w/acme/acme/", "src/main.rs", "/"),
            ("", "/__w/acme/acme/crates/", "ui/src/lib.rs", "/"),
            (
                "",
                "/__w/acme/acme/target/release/build/acme-0123456789abcdef/out/",
                "gen.rs",
                "/",
            ),
            ("D:", r"\a\acme\acme\", r"src\main.rs", r"\"),
            ("", "/Users/runner/work/acme/acme/", "src/main.rs", "/"),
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

    /// The C and C++ sources of `-sys` crates (`__FILE__`), as NUL-terminated strings: their
    /// build and crate directories go like those of Rust sources.
    #[test]
    fn c_source_paths() {
        // (kept in front, filled with `sep`, crate directory, kept behind)
        for (front, gone, krate, rest, sep) in [
            (
                "\0C:",
                r"\Users\fee\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\",
                r"aws-lc-sys-0.30.0\",
                "aws-lc\\crypto\\fipsmodule\\bn/add.c\0",
                r"\",
            ),
            (
                "\0D:",
                r"\code\app\target\release\build\whisper-rs-sys-f063d7477b9fa056\out\",
                r"whisper.cpp\",
                "ggml\\src\\ggml-cuda\\common.cuh\0",
                r"\",
            ),
            // A library a -sys crate vendors: the crate is what follows the checkout.
            (
                "\0",
                "/home/u/.cargo/git/checkouts/git2-rs-0123456789abcdef/abcdef1/",
                "libgit2-sys/",
                "libgit2/src/util/alloc.c\0",
                "/",
            ),
            (
                "\0",
                "/home/alice/.cargo/git/checkouts/libgit2-0123456789abcdef/abcdef1/",
                "libgit2/",
                "src/util/alloc.H\0",
                "/",
            ),
            (
                "\0",
                "/home/alice/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/",
                "ring-0.17.8/",
                "crypto/curve25519/curve25519.c\0",
                "/",
            ),
        ] {
            let from = format!("{front}{gone}{krate}{rest}");
            let to = format!("{front}{}{krate}{rest}", sep.repeat(gone.len()));
            assert_eq!(rust_scrub(&from), to, "{from}");
            let to = format!("{front}{gone}{}{rest}", sep.repeat(krate.len()));
            assert_eq!(crate_scrub(&from), to, "{from}");
        }
        // Other files, C sources that no NUL ends (text, not a C string) and paths outside a
        // home directory or Cargo's stay.
        for s in [
            "\0/usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/x-1.0.0/data/a.txt\0",
            "\0/usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/x-1.0.0/src/a.c is\0",
            "\0/usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/x-1.0.0/src/a.cs\0",
            "\0/opt/app/src/main.c\0",
        ] {
            assert_eq!(rust_scrub(s), s);
        }
    }

    /// MSVC's `assert` names its file in a UTF-16 string: its build and crate directories go
    /// too, unit by unit.
    #[test]
    fn utf16_source_paths_are_found() {
        let gone = r"\Users\fee\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\";
        let krate = r"aws-lc-sys-0.30.0\";
        let rest = r"aws-lc\crypto\fipsmodule\bn\add.c";
        let path = format!("C:{gone}{krate}{rest}");
        let mut d = widen(b"(n == 5)\0", 2);
        let at = d.len();
        d.extend(widen(path.as_bytes(), 2));
        d.extend([0, 0, 0x41, 0x41]);
        let mut p = Patcher::new(d.clone(), Endian::Little);
        let wide = utf16_strings(&d, &[0..d.len()]);
        let paths = utf16_source_paths(&p, &wide);
        assert_eq!(paths.len(), 1);
        for sp in paths {
            fill_units(&mut p, sp.build, sp.sep, sp.w).unwrap();
            let (r, sep) = sp.krate.unwrap();
            fill_units(&mut p, r, sep, sp.w).unwrap();
        }
        let want = format!("C:{}{rest}", "\\".repeat(gone.len() + krate.len()));
        assert_eq!(
            p.bytes()[at..at + 2 * path.len()],
            widen(want.as_bytes(), 2)
        );
        assert_eq!(p.bytes()[..at], d[..at]);
    }

    /// Found by the property tests: each run must leave nothing for the next to find.
    #[test]
    fn scrubbing_is_done_in_one_run() {
        // A CI home that continues a home directory joins it; one inside another stays out.
        assert_eq!(
            matches(b"/home/alice/github/home/x.txt"),
            vec![b"/home/alice/github/home/".to_vec()]
        );
        assert_eq!(
            matches(b"/github/home/.cargo/x"),
            vec![b"/github/home/".to_vec()]
        );
        // The joined path is still a person's, and the report must say so.
        let ci = |s: &[u8]| -> Vec<bool> {
            let p = Patcher::new(s.to_vec(), Endian::Little);
            home_prefixes(&p, &[0..s.len()])
                .iter()
                .map(|h| h.ci)
                .collect()
        };
        assert_eq!(ci(b"/home/alice/github/home/x.txt"), [false]);
        assert_eq!(ci(b"/github/home/github/workspace/x.txt"), [true]);
        // A path behind any `.rs` starts after it: one from the drive letter in front would end
        // at that `.rs`, before the Cargo directory, and leave it to a second run.
        let front = r"D:\x\src\lib.rsfoo/usr/local/cargo";
        let gone = "/registry/src/idx-0123456789abcdef/";
        let rest = "x-1.0.0/src/lib.rs";
        let s = format!("{front}{gone}{rest}");
        let once = rust_scrub(&s);
        assert_eq!(once, format!("{front}{}{rest}", "/".repeat(gone.len())));
        assert_eq!(rust_scrub(&once), once);
        let krate = crate_scrub(&s);
        assert_eq!(krate, format!("{front}{gone}{}src/lib.rs", "/".repeat(8)));
        // A path found by one of Cargo's directories must hold it. Here the path ends at the
        // `.rs` right after `checkouts\`, in front of the hashed directory that made it one, and
        // read by the rules for other paths it lost `Users\`, then the rest on a second run.
        let s = r"C:\Users\src/\.cargo\git\checkouts\.rsindex.crates.io-0123456789abcdef/";
        assert_eq!(rust_scrub(s), s);
        assert_eq!(crate_scrub(s), s);
    }

    /// `s` with the crate directories of its Rust source paths filled.
    fn crate_scrub(s: &str) -> String {
        scrub_with(s, |d| d.krate)
    }

    #[test]
    fn crate_directories() {
        // (kept in front, filled with `sep`, kept behind)
        for (front, gone, rest, sep) in [
            (
                "/home/a/.cargo/registry/src/idx-0123456789abcdef/",
                "regex-1.0.0/",
                "src/lib.rs",
                "/",
            ),
            (
                r"C:\Users\a\.cargo\registry\src\idx-0123456789abcdef\",
                r"regex-1.0.0\",
                r"src\lib.rs",
                r"\",
            ),
            // A path dependency is named by its directory.
            ("/home/a/work/", "auth/", "src/lib.rs", "/"),
            // A registry crate without `src`.
            (
                "/usr/local/cargo/registry/src/idx-0123456789abcdef/",
                "foo-1.0.0/",
                "lib.rs",
                "/",
            ),
        ] {
            let from = format!("{front}{gone}{rest}");
            let to = format!("{front}{}{rest}", sep.repeat(gone.len()));
            assert_eq!(crate_scrub(&from), to, "{from}");
        }
        // The standard library's dependencies.
        let p = Patcher::new(
            b"x/rust/deps/hashbrown-0.17.1/src/raw.rs/rust/deps/a.txt\0/rust/deps\\gimli-0.34.0\\src\\a.rs"
                .to_vec(),
            Endian::Little,
        );
        let deps: Vec<Range<usize>> = std_deps(&p, &[0..p.len()])
            .into_iter()
            .map(|d| d.0)
            .collect();
        assert_eq!(deps, [12..29, 67..80]);
        // No crate directory: a git checkout's (its repository is a build directory), a crate at
        // the checkout's root, build script output.
        for s in [
            "/usr/local/cargo/git/checkouts/acme-5bd6122274fc2f04/9346127/src/lib.rs",
            "/__w/acme/acme/src/main.rs",
            "/__w/acme/acme/target/release/build/acme-0123456789abcdef/out/gen.rs",
        ] {
            assert_eq!(crate_scrub(s), s);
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

#[cfg(test)]
#[path = "scrub_props.rs"]
mod props;
