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

/// `ranges` come from the parsed models, which keep them inside the file.
pub(crate) fn run(p: &mut Patcher, ctx: &mut Ctx, ranges: &[Range<usize>]) -> Result<()> {
    debug_assert!(ranges.iter().all(|r| r.end <= p.len()), "{ranges:?}");
    let ranges: Vec<Range<usize>> = ranges.iter().filter(|r| r.start < r.end).cloned().collect();
    compiler_ident(p, ctx, &ranges)?;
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

/// `GCC: (GNU) 13.2.0` strings (`.ident`) that MinGW links into `.rdata`; nothing references them.
fn compiler_ident(p: &mut Patcher, ctx: &mut Ctx, ranges: &[Range<usize>]) -> Result<()> {
    // Whole NUL-delimited strings only.
    let hits: Vec<(usize, usize)> = find_in(p, ranges, b"GCC: (")
        .into_iter()
        .filter(|&at| at == 0 || p.bytes()[at - 1] == 0)
        .filter_map(|at| {
            let end = range_end(ranges, at);
            let len = p.bytes()[at..end].iter().take(160).position(|&b| b == 0)?;
            is_gcc_ident(&p.bytes()[at..at + len]).then_some((at, len))
        })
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

/// `GCC: (<vendor>) <digit>...`, printable, as the `.ident` directive writes it. The check keeps
/// a program's own "GCC: (" string constants (in a tool that parses idents) out.
fn is_gcc_ident(s: &[u8]) -> bool {
    let Some(close) = s.iter().position(|&b| b == b')') else {
        return false;
    };
    s.iter().all(|&b| (0x20..0x7f).contains(&b))
        && s.get(close + 1) == Some(&b' ')
        && s.get(close + 2).is_some_and(u8::is_ascii_digit)
}

/// `/rustc/<40 hex>/` prefixes of standard library paths in panic locations.
fn rustc_commit(p: &mut Patcher, ctx: &mut Ctx, ranges: &[Range<usize>]) -> Result<()> {
    let hits: Vec<usize> = find_in(p, ranges, b"/rustc/")
        .into_iter()
        .filter(|&at| {
            let h = at + 7;
            h + 41 <= range_end(ranges, at)
                && p.bytes()[h..h + 40].iter().all(u8::is_ascii_hexdigit)
                && p.bytes()[h + 40] == b'/'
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
fn user_char(b: u8, sep: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') || (b == b' ' && sep == b'\\')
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

/// The length of the account name at the start of `rest` (what follows `/home/` or `/Users/`),
/// if it is one and `sep` ends it.
fn user_name_len(rest: &[u8], sep: u8) -> Option<usize> {
    let n = rest.iter().take_while(|&&b| user_char(b, sep)).count();
    (n > 0 && n <= 64 && rest.get(n) == Some(&sep) && !NOT_USERS.contains(&&rest[..n])).then_some(n)
}

/// Whether an absolute Unix path lies in a person's home directory (`/Users/<user>/…`,
/// `/home/<user>/…`).
pub(crate) fn in_home_dir(path: &[u8]) -> bool {
    [&b"/Users/"[..], b"/home/"].iter().any(|h| {
        path.strip_prefix(*h)
            .is_some_and(|rest| user_name_len(rest, b'/').is_some())
    })
}

/// Home-directory prefixes: `/home/<user>/`, `/Users/<user>/`, `<drive>:\Users\<user>\` (either
/// separator). Returns (start, len, separator) of the part to overwrite.
fn home_prefixes(p: &Patcher, ranges: &[Range<usize>]) -> Vec<(usize, usize, u8)> {
    let mut out = Vec::new();
    for (needle, sep) in [
        (&b"/home/"[..], b'/'),
        (b"/Users/", b'/'),
        (b"\\Users\\", b'\\'),
        (b"\\users\\", b'\\'),
    ] {
        for at in find_in(p, ranges, needle) {
            let end = range_end(ranges, at);
            let user_start = at + needle.len();
            let Some(user_len) = user_name_len(&p.bytes()[user_start..end], sep) else {
                continue;
            };
            // Windows: also the drive letter in front.
            let start = if sep == b'\\'
                && at >= 2
                && p.bytes()[at - 1] == b':'
                && p.bytes()[at - 2].is_ascii_alphabetic()
            {
                at - 2
            } else {
                at
            };
            out.push((start, user_start + user_len + 1 - start, sep));
        }
    }
    out.sort();
    out.dedup_by_key(|x| x.0);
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
        let hits = find_in(p, ranges, from);
        for &at in &hits {
            n += p.overwrite(at, &to)?;
        }
        count += hits.len();
        ctx.scrub_matched(&sp.from, hits.len());
    }
    if ctx.mode::<ScrubPathsMode>() == ScrubPathsMode::Auto {
        // Recomputed: explicit replacements may have covered some.
        for (at, len, sep) in home_prefixes(p, ranges) {
            let keep_drive = sep == b'\\' && p.bytes()[at + 1] == b':';
            let start = if keep_drive { at + 2 } else { at };
            n += p.fill(start..at + len, sep)?;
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
            .map(|(at, len, _)| s[at..at + len].to_vec())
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
        // Built at run time or naming no person: left alone.
        for s in [
            &b"/home/%s/.config"[..],
            b"/home/$USER/x",
            b"/Users/{}/x",
            b"/Users/Shared/x",
            b"C:\\Users\\Public\\x",
            b"/home//x",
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
