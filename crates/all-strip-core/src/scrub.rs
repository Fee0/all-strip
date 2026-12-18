//! Same-length string scrubbing in read-only data: compiler idents, Rust compiler commit hashes
//! and home-directory or user-given path prefixes.
//!
//! Only bytes inside the given ranges (read-only data sections) are touched, and every
//! replacement has the length of what it replaces, so no offset anywhere changes.

use std::ops::Range;

use crate::bytes::find_all;
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::{PassId, ScrubPathsMode};
use crate::patcher::Patcher;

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
            format!("{} GCC version strings in read-only data", hits.len()),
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
        format!("zeroed {} compiler version strings", hits.len()),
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
        format!("replaced {} rustc commit hashes", hits.len()),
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

fn paths(p: &mut Patcher, ctx: &mut Ctx, ranges: &[Range<usize>]) -> Result<()> {
    if !ctx.on(PassId::ScrubPaths) {
        let homes = home_prefixes(p, ranges);
        if !homes.is_empty() {
            ctx.kept(
                PassId::ScrubPaths,
                format!("{} home-directory paths in read-only data (panic locations, __FILE__, Go file names)", homes.len()),
                Some("may change error messages"),
            );
        }
        return Ok(());
    }
    let (mut n, mut count) = (0, 0);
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
        count += matched;
        ctx.scrub_matched(&sp.from, matched);
    }
    if ctx.mode::<ScrubPathsMode>() == ScrubPathsMode::Auto {
        // Recomputed: explicit replacements may have covered some. The drive letter stays.
        for h in home_prefixes(p, ranges) {
            let skip = if h.drive { 2 } else { 0 };
            let fill = widen(&vec![h.sep; h.units - skip], h.w);
            n += p.overwrite(h.start + skip * h.w, &fill)?;
            count += 1;
        }
    }
    ctx.change(
        PassId::ScrubPaths,
        format!("scrubbed {count} path prefixes"),
        n,
    );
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
