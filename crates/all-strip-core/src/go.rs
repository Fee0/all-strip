//! Go payloads: the build ID (`go.buildid`) and the module information (`go.buildinfo`).
//!
//! Both are looked for only where the Go linker puts the binary's own copies and where the go
//! command reads them ([`GoPlaces`]), never in the rest of the file: a Go program can embed
//! other Go binaries as data, and those must stay byte for byte. Every search also checks the
//! structure around the magic bytes.

use std::ops::Range;

use crate::bytes::{Endian, find_iter};
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;

const GO_BUILDID: &[u8] = b"\xff Go build ID: \"";
const GO_BUILDINFO: &[u8] = b"\xff Go buildinf:";
/// Sentinels around the module information string (cmd/go/internal/modload).
const MODINFO_START: &[u8] = b"\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6";
const MODINFO_END: &[u8] = b"\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2";
const GO_BUILDID_END: &[u8] = b"\"\n \xff";
/// Size of the build info header (`debug/buildinfo`: magic, pointer size, flags, two pointers).
const BUILDINFO_HEADER: usize = 32;
/// How much of the text cmd/go reads for the build ID (`cmd/internal/buildid`: readSize).
pub(crate) const BUILDID_TEXT: usize = 32 * 1024;

/// Where the Go toolchain keeps this binary's own build ID and build info, as file ranges.
#[derive(Debug, Default)]
pub(crate) struct GoPlaces {
    /// Descriptors of ELF notes named `Go` with type 4 (`.note.go.buildid`), the only copy of the
    /// build ID on ELF.
    pub notes: Vec<Range<usize>>,
    /// The start of the text on other formats, where the linker puts the build ID string
    /// (`textbuildid`) and cmd/go looks for it.
    pub text: Option<Range<usize>>,
    /// The section `debug/buildinfo` searches for the build info header: `.go.buildinfo`,
    /// `__go_buildinfo`, or the first writable data section of a PE.
    pub data: Option<Range<usize>>,
}

/// Offset of a real Go build-info header in `data`: 16-byte aligned, followed by a pointer size.
fn buildinfo_header(data: &[u8]) -> Option<usize> {
    find_iter(data, GO_BUILDINFO)
        .find(|&at| at % 16 == 0 && matches!(data.get(at + GO_BUILDINFO.len()), Some(4 | 8)))
}

/// (offset, length) of the Go build ID string: `\xff Go build ID: "<id>"\n \xff`.
fn buildid_span(data: &[u8]) -> Option<(usize, usize)> {
    find_iter(data, GO_BUILDID).find_map(|at| {
        let start = at + GO_BUILDID.len();
        let len = data[start..]
            .iter()
            .take(256)
            .take_while(|&&b| is_buildid_char(b))
            .count();
        (len >= 8 && data[start + len..].starts_with(GO_BUILDID_END)).then_some((start, len))
    })
}

fn is_buildid_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-_/=+".contains(&b)
}

/// (offset, length) of the descriptor of every ELF Go build ID note (name `Go`, type 4), in
/// either byte order. Used only to recognise Go binaries.
fn note_ids(data: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for at in find_iter(data, b"Go\0\0").filter(|&at| at >= 12) {
        for e in [Endian::Little, Endian::Big] {
            // In bounds: the three words lie in the 12 bytes before `at`.
            let u = |o: usize| e.u32(data, o).unwrap_or(0);
            let (namesz, descsz, ty) = (u(at - 12), u(at - 8) as usize, u(at - 4));
            let desc = at + 4;
            if namesz == 4
                && ty == 4
                && (8..=256).contains(&descsz)
                && desc + descsz <= data.len()
                && is_buildid(&data[desc..desc + descsz])
            {
                out.push((desc, descsz));
            }
        }
    }
    out
}

/// A build ID as the go command writes it: hashes joined by `/`.
fn is_buildid(id: &[u8]) -> bool {
    id.len() >= 8 && id.iter().all(|&b| is_buildid_char(b)) && id.contains(&b'/')
}

/// A module information body as cmd/go writes it: `path\t...` lines of text.
fn is_modinfo(body: &[u8]) -> bool {
    body.starts_with(b"path\t") && body.iter().all(|&b| b == b'\t' || b == b'\n' || b >= 0x20)
}

/// Whether the data holds a Go build-info header, build ID string or build ID note (toolchain
/// detection only).
pub(crate) fn present(data: &[u8]) -> bool {
    buildinfo_header(data).is_some() || buildid_span(data).is_some() || !note_ids(data).is_empty()
}

/// Runs the `go.*` passes on this binary's own build ID and on the module information that
/// [`modinfo`] found before string scrubbing.
pub(crate) fn run(
    p: &mut Patcher,
    ctx: &mut Ctx,
    places: &GoPlaces,
    modinfo: &ModInfo,
) -> Result<()> {
    buildid(p, ctx, places)?;
    buildinfo(p, ctx, modinfo)?;
    Ok(())
}

/// The Go build ID (`actionID/contentID` hashes), replaced by zeros with the separators kept.
fn buildid(p: &mut Patcher, ctx: &mut Ctx, places: &GoPlaces) -> Result<()> {
    let mut spans: Vec<Range<usize>> = places
        .notes
        .iter()
        .filter(|r| is_buildid(&p.bytes()[(*r).clone()]))
        .cloned()
        .collect();
    if let Some(t) = &places.text {
        if let Some((at, len)) = buildid_span(&p.bytes()[t.clone()]) {
            let r = t.start + at..t.start + at + len;
            p.data_in_code(r.clone());
            spans.push(r);
        }
    }
    spans.retain(|r| !p.bytes()[r.clone()].iter().all(|&b| b == b'0' || b == b'/'));
    if spans.is_empty() {
        return Ok(());
    }
    if !ctx.on(PassId::GoBuildid) {
        ctx.kept(PassId::GoBuildid, "Go build ID", None);
        return Ok(());
    }
    let mut n = 0;
    for r in spans {
        let blank: Vec<u8> = p.bytes()[r.clone()]
            .iter()
            .map(|&b| if b == b'/' { b'/' } else { b'0' })
            .collect();
        n += p.overwrite(r.start, &blank)?;
    }
    ctx.change(PassId::GoBuildid, "Go build ID zeroed", n);
    Ok(())
}

/// An unsigned LEB128 varint (Go's `binary.Uvarint`) at `at`: (value, length).
fn uvarint(data: &[u8], at: usize) -> Option<(usize, usize)> {
    let mut v: u64 = 0;
    for (i, &b) in data.get(at..)?.iter().take(10).enumerate() {
        v |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Some((usize::try_from(v).ok()?, i + 1));
        }
    }
    None
}

/// The module information of the build info header at `h` (Go 1.18 and later store both
/// strings after the header, each prefixed by its length): the text between the sentinels.
/// `data` ends with the section that holds the header, and the strings.
fn inline_modinfo(data: &[u8], h: usize) -> Option<Range<usize>> {
    const FLAGS_INLINE: u8 = 0x2;
    if data.get(h + 15)? & FLAGS_INLINE == 0 {
        return None;
    }
    let (vlen, n) = uvarint(data, h + BUILDINFO_HEADER)?;
    let at = (h + BUILDINFO_HEADER + n).checked_add(vlen)?;
    let (mlen, n) = uvarint(data, at)?;
    let m = at + n..(at + n).checked_add(mlen)?;
    let s = data.get(m.clone())?;
    (s.len() >= MODINFO_START.len() + MODINFO_END.len()
        && s.starts_with(MODINFO_START)
        && s.ends_with(MODINFO_END))
    .then(|| m.start + MODINFO_START.len()..m.end - MODINFO_END.len())
}

/// This binary's own module information, as found before string scrubbing, which may rewrite
/// the copy in read-only data so that it no longer reads like the header's.
#[derive(Debug)]
pub(crate) enum ModInfo {
    /// No build info header, or module information that is empty or already blanked.
    None,
    /// A build info header in the pre-1.18 format, or without module information.
    Unhandled,
    /// The text in the build info header, and its copies in read-only data (runtime.modinfo's):
    /// the same text between the same sentinels.
    Found {
        header: Range<usize>,
        copies: Vec<Range<usize>>,
    },
}

/// Finds the module information in the build info header (what `go version -m` reads) and its
/// copies in `readonly`, the loaded read-only data, where `runtime.modinfo` keeps the one that
/// debug.ReadBuildInfo returns. A copy must hold the same text: a Go binary embedded as data
/// has its own, which stays.
pub(crate) fn modinfo(p: &Patcher, places: &GoPlaces, readonly: &[Range<usize>]) -> ModInfo {
    let Some(data) = &places.data else {
        return ModInfo::None;
    };
    let Some(h) = buildinfo_header(&p.bytes()[data.clone()]).map(|h| data.start + h) else {
        return ModInfo::None;
    };
    let Some(header) = inline_modinfo(&p.bytes()[..data.end], h) else {
        // Before Go 1.18 the header points at the strings instead of holding them.
        return ModInfo::Unhandled;
    };
    let body = &p.bytes()[header.clone()];
    if body.iter().all(|&b| b == b'\n') || !is_modinfo(body) {
        return ModInfo::None;
    }
    let mut copies = Vec::new();
    for r in readonly {
        let Some(d) = p.bytes().get(r.clone()) else {
            continue;
        };
        for s in find_iter(d, MODINFO_START) {
            let b = s + MODINFO_START.len();
            let copy = r.start + b..r.start + b + body.len();
            if d[b..].starts_with(body)
                && d[b + body.len()..].starts_with(MODINFO_END)
                && copy != header
                && !copies.contains(&copy)
            {
                copies.push(copy);
            }
        }
    }
    ModInfo::Found { header, copies }
}

/// Module path, main module and dependency versions, VCS revision and build settings: the text
/// between the modinfo sentinels becomes blank lines, both in the build info header (what
/// `go version -m` reads) and in `runtime.modinfo` (what debug.ReadBuildInfo returns). The Go
/// runtime still parses it: debug.ReadBuildInfo skips empty lines.
fn buildinfo(p: &mut Patcher, ctx: &mut Ctx, modinfo: &ModInfo) -> Result<()> {
    let (header, copies) = match modinfo {
        ModInfo::None => return Ok(()),
        ModInfo::Unhandled => {
            if ctx.on(PassId::GoBuildinfo) {
                ctx.skip(
                    PassId::GoBuildinfo,
                    "Go build info in the pre-1.18 format (or without modules) is not handled",
                );
            }
            return Ok(());
        }
        ModInfo::Found { header, copies } => (header, copies),
    };
    if !ctx.on(PassId::GoBuildinfo) {
        ctx.kept(
            PassId::GoBuildinfo,
            "Go build info (module path, dependency versions, VCS revision, build flags)",
            Some("`go version -m` and debug.ReadBuildInfo then show none"),
        );
        return Ok(());
    }
    let mut n = 0;
    for r in [header].into_iter().chain(copies) {
        n += p.fill(r.clone(), b'\n')?;
    }
    let what = if copies.is_empty() {
        "Go module information blanked in the build info header only (no runtime.modinfo copy of it in read-only data)"
    } else {
        "Go module information blanked"
    };
    ctx.change(PassId::GoBuildinfo, what, n);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `v` as an unsigned LEB128 varint.
    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        while v >= 0x80 {
            out.push(v as u8 | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
        out
    }

    /// A version string length that makes the module information's offset wrap around to 0
    /// must be rejected, not wrap (and in debug builds, not panic).
    #[test]
    fn wrapping_string_length_is_rejected() {
        // A length-prefixed module information body at offset 0.
        let body = [MODINFO_START, b"path\tx\n", MODINFO_END].concat();
        let mut d = vec![body.len() as u8];
        d.extend(&body);
        d.resize(64, 0);
        let h = d.len();
        d.extend(GO_BUILDINFO);
        d.push(8);
        d.resize(h + BUILDINFO_HEADER, 0);
        d[h + 15] = 2;
        let vlen = (1..=10)
            .map(|n| (0usize.wrapping_sub(h + BUILDINFO_HEADER + n) as u64, n))
            .find(|&(v, n)| varint(v).len() == n)
            .unwrap()
            .0;
        d.extend(varint(vlen));
        d.resize(d.len() + 16, 0);
        assert_eq!(inline_modinfo(&d, h), None);
    }

    /// The strings follow the header in its own section: a length that points past the end of
    /// that section is not followed.
    #[test]
    fn module_information_outside_the_section_is_not_taken() {
        let body = [MODINFO_START, b"path\tx\n", MODINFO_END].concat();
        let mut d = GO_BUILDINFO.to_vec();
        d.push(8);
        d.resize(BUILDINFO_HEADER, 0);
        d[15] = 2;
        // An empty version string would put the module information at 33; this one skips 64.
        d.push(64);
        d.resize(BUILDINFO_HEADER + 1 + 64, 0);
        d.push(body.len() as u8);
        d.extend(&body);
        let p = Patcher::new(d.clone(), crate::bytes::Endian::Little);
        let section = |end| GoPlaces {
            data: Some(0..end),
            ..GoPlaces::default()
        };
        assert!(matches!(
            modinfo(&p, &section(d.len()), &[]),
            ModInfo::Found { .. }
        ));
        assert!(matches!(modinfo(&p, &section(64), &[]), ModInfo::Unhandled));
    }
}
