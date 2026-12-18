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

/// Runs the `go.*` passes on this binary's own build ID and build info. `readonly` is the loaded
/// read-only data, where `runtime.modinfo` keeps its copy of the module information.
pub(crate) fn run(
    p: &mut Patcher,
    ctx: &mut Ctx,
    places: &GoPlaces,
    readonly: &[Range<usize>],
) -> Result<()> {
    buildid(p, ctx, places)?;
    buildinfo(p, ctx, places, readonly)?;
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
fn inline_modinfo(data: &[u8], h: usize) -> Option<Range<usize>> {
    const FLAGS_INLINE: u8 = 0x2;
    if data.get(h + 15)? & FLAGS_INLINE == 0 {
        return None;
    }
    let (vlen, n) = uvarint(data, h + BUILDINFO_HEADER)?;
    let at = h + BUILDINFO_HEADER + n + vlen;
    let (mlen, n) = uvarint(data, at)?;
    let m = at + n..(at + n).checked_add(mlen)?;
    let s = data.get(m.clone())?;
    (s.len() >= MODINFO_START.len() + MODINFO_END.len()
        && s.starts_with(MODINFO_START)
        && s.ends_with(MODINFO_END))
    .then(|| m.start + MODINFO_START.len()..m.end - MODINFO_END.len())
}

/// Module path, main module and dependency versions, VCS revision and build settings: the text
/// between the modinfo sentinels becomes blank lines, both in the build info header (what
/// `go version -m` reads) and in `runtime.modinfo` (what debug.ReadBuildInfo returns). The Go
/// runtime still parses it: debug.ReadBuildInfo skips empty lines.
fn buildinfo(
    p: &mut Patcher,
    ctx: &mut Ctx,
    places: &GoPlaces,
    readonly: &[Range<usize>],
) -> Result<()> {
    let Some(data) = &places.data else {
        return Ok(());
    };
    let Some(h) = buildinfo_header(&p.bytes()[data.clone()]).map(|h| data.start + h) else {
        return Ok(());
    };
    let Some(own) = inline_modinfo(p.bytes(), h) else {
        // Before Go 1.18 the header points at the strings instead of holding them.
        if ctx.on(PassId::GoBuildinfo) {
            ctx.skip(
                PassId::GoBuildinfo,
                "Go build info in the pre-1.18 format (or without modules) is not handled",
            );
        }
        return Ok(());
    };
    let body = p.bytes()[own.clone()].to_vec();
    if body.iter().all(|&b| b == b'\n') || !is_modinfo(&body) {
        return Ok(());
    }
    // The header's copy, plus runtime.modinfo's: the same text between the same sentinels.
    let mut spans = vec![own];
    for r in readonly {
        for s in find_iter(&p.bytes()[r.clone()], MODINFO_START) {
            let b = r.start + s + MODINFO_START.len();
            let copy = b..b + body.len();
            if copy.end + MODINFO_END.len() <= r.end
                && p.bytes()[copy.clone()] == body[..]
                && p.bytes()[copy.end..].starts_with(MODINFO_END)
                && !spans.contains(&copy)
            {
                spans.push(copy);
            }
        }
    }
    if !ctx.on(PassId::GoBuildinfo) {
        ctx.kept(
            PassId::GoBuildinfo,
            "Go build info (module path, dependency versions, VCS revision, build flags)",
            Some("`go version -m` and debug.ReadBuildInfo then show none"),
        );
        return Ok(());
    }
    let mut n = 0;
    for r in spans {
        n += p.fill(r, b'\n')?;
    }
    ctx.change(PassId::GoBuildinfo, "Go module information blanked", n);
    Ok(())
}
