//! Same-length string scrubbing in read-only data: compiler idents, Rust compiler commit hashes
//! and home-directory or user-given path prefixes.
//!
//! Only bytes inside the given ranges (read-only data sections) are touched, and every
//! replacement has the length of what it replaces, so no offset anywhere changes.

use std::ops::Range;

use crate::bytes::{Patcher, find_all};
use crate::ctx::Ctx;
use crate::error::Result;

pub(crate) fn run(p: &mut Patcher, ctx: &mut Ctx, ranges: &[Range<usize>]) -> Result<()> {
    let ranges: Vec<Range<usize>> = ranges
        .iter()
        .map(|r| r.start.min(p.len())..r.end.min(p.len()))
        .filter(|r| r.start < r.end)
        .collect();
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
            find_all(&p.data[r.clone()], needle)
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
    let hits = find_in(p, ranges, b"GCC: (");
    if hits.is_empty() {
        return Ok(());
    }
    if !ctx.on("scrub.compiler-ident") {
        ctx.residue(
            format!("{} GCC version strings in read-only data", hits.len()),
            "kept (enable scrub.compiler-ident)",
        );
        return Ok(());
    }
    let (mut n, mut count) = (0, 0);
    for at in hits {
        // Only whole strings: preceded by NUL (or the start of the data).
        if at > 0 && p.data[at - 1] != 0 {
            continue;
        }
        let end = range_end(ranges, at);
        let len = p.data[at..end]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(end - at);
        n += p.zero(at..at + len)?;
        count += 1;
    }
    ctx.change(
        "scrub.compiler-ident",
        format!("zeroed {count} compiler version strings"),
        n,
    );
    Ok(())
}

/// `/rustc/<40 hex>/` prefixes of standard library paths in panic locations.
fn rustc_commit(p: &mut Patcher, ctx: &mut Ctx, ranges: &[Range<usize>]) -> Result<()> {
    let hits: Vec<usize> = find_in(p, ranges, b"/rustc/")
        .into_iter()
        .filter(|&at| {
            let h = at + 7;
            h + 41 <= range_end(ranges, at)
                && p.data[h..h + 40].iter().all(u8::is_ascii_hexdigit)
                && p.data[h + 40] == b'/'
        })
        .collect();
    if hits.is_empty() {
        return Ok(());
    }
    if !ctx.on("scrub.rustc-commit") {
        ctx.residue(
            "Rust compiler commit hash in /rustc/<hash>/ paths",
            "kept (enable scrub.rustc-commit)",
        );
        return Ok(());
    }
    let mut n = 0;
    for &at in &hits {
        n += p.fill(at + 7..at + 47, b'0')?;
    }
    ctx.change(
        "scrub.rustc-commit",
        format!("replaced {} rustc commit hashes", hits.len()),
        n,
    );
    Ok(())
}

fn user_char(b: u8) -> bool {
    !matches!(
        b,
        0 | b'/'
            | b'\\'
            | b' '
            | b'"'
            | b'\''
            | b'\n'
            | b'\r'
            | b'\t'
            | b':'
            | b'*'
            | b'?'
            | b'<'
            | b'>'
            | b'|'
    ) && b >= 0x20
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
            let user_len = p.data[user_start..end]
                .iter()
                .take_while(|&&b| user_char(b))
                .count();
            if user_len == 0
                || user_len > 64
                || user_start + user_len >= end
                || p.data[user_start + user_len] != sep
            {
                continue;
            }
            // Windows: also the drive letter in front.
            let start = if sep == b'\\'
                && at >= 2
                && p.data[at - 1] == b':'
                && p.data[at - 2].is_ascii_alphabetic()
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
    let homes = home_prefixes(p, ranges);
    if !ctx.on("scrub.paths") {
        if !homes.is_empty() {
            ctx.residue(
                format!("{} home-directory paths in read-only data (panic locations, __FILE__, Go file names)", homes.len()),
                "kept (enable scrub.paths; may change error messages)",
            );
        }
        return Ok(());
    }
    let (mut n, mut count) = (0, 0);
    // Explicit replacements first: they are usually longer and more specific.
    for sp in ctx.cfg.scrub_paths().to_vec() {
        let from = sp.from.as_bytes();
        let sep = if from.contains(&b'\\') && !from.contains(&b'/') {
            b'\\'
        } else {
            b'/'
        };
        let mut to = sp.to.as_bytes().to_vec();
        to.resize(from.len(), sep);
        for at in find_in(p, ranges, from) {
            n += p.overwrite(at, &to)?;
            count += 1;
        }
    }
    if ctx.mode("scrub.paths") == "auto" {
        // Recomputed: explicit replacements may have covered some.
        for (at, len, sep) in home_prefixes(p, ranges) {
            let keep_drive = sep == b'\\' && p.data[at + 1] == b':';
            let start = if keep_drive { at + 2 } else { at };
            n += p.fill(start..at + len, sep)?;
            count += 1;
        }
    }
    ctx.change("scrub.paths", format!("scrubbed {count} path prefixes"), n);
    Ok(())
}
