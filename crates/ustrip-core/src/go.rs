//! Go payloads: the build ID (`go.buildid`) and the module information (`go.buildinfo`).
//!
//! Every search checks structure around the magic bytes: tools that handle Go binaries (ustrip
//! included, and the go command) carry the same magic bytes as constants.

use crate::bytes::find_all;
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

/// Offset of a real Go build-info header: 16-byte aligned, followed by a pointer size.
fn buildinfo_header(data: &[u8]) -> Option<usize> {
    find_all(data, GO_BUILDINFO)
        .into_iter()
        .find(|&at| at % 16 == 0 && matches!(data.get(at + GO_BUILDINFO.len()), Some(4 | 8)))
}

/// (offset, length) of the Go build ID string: `\xff Go build ID: "<id>"\n \xff`.
fn buildid_span(data: &[u8]) -> Option<(usize, usize)> {
    find_all(data, GO_BUILDID).into_iter().find_map(|at| {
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
/// either byte order. On ELF the linker stores the ID only there, not in the text.
fn note_ids(data: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for at in find_all(data, b"Go\0\0").into_iter().filter(|&at| at >= 12) {
        for be in [false, true] {
            let u = |o: usize| {
                let b: [u8; 4] = data[o..o + 4].try_into().unwrap();
                if be {
                    u32::from_be_bytes(b)
                } else {
                    u32::from_le_bytes(b)
                }
            };
            let (namesz, descsz, ty) = (u(at - 12), u(at - 8) as usize, u(at - 4));
            let desc = at + 4;
            if namesz == 4
                && ty == 4
                && (8..=256).contains(&descsz)
                && desc + descsz <= data.len()
                && data[desc..desc + descsz]
                    .iter()
                    .all(|&b| is_buildid_char(b))
                && data[desc..desc + descsz].contains(&b'/')
            {
                out.push((desc, descsz));
            }
        }
    }
    out
}

/// A module information body as cmd/go writes it: `path\t...` lines of text.
fn is_modinfo(body: &[u8]) -> bool {
    body.starts_with(b"path\t") && body.iter().all(|&b| b == b'\t' || b == b'\n' || b >= 0x20)
}

/// Whether the data holds a Go build-info header, build ID string or build ID note.
pub(crate) fn present(data: &[u8]) -> bool {
    buildinfo_header(data).is_some() || buildid_span(data).is_some() || !note_ids(data).is_empty()
}

/// Runs the `go.*` passes over the whole buffer.
pub(crate) fn run(p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    buildid(p, ctx)?;
    buildinfo(p, ctx)?;
    Ok(())
}

/// The Go build ID (`actionID/contentID` hashes): the string in the text segment and every
/// other copy of it (the ELF `.note.go.buildid`), replaced by zeros with the separators kept.
fn buildid(p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    let mut ids: Vec<Vec<u8>> = buildid_span(p.bytes())
        .into_iter()
        .chain(note_ids(p.bytes()))
        .map(|(start, len)| p.bytes()[start..start + len].to_vec())
        .filter(|id| !id.iter().all(|&b| b == b'0' || b == b'/'))
        .collect();
    ids.dedup();
    if ids.is_empty() {
        return Ok(());
    }
    if !ctx.on(PassId::GoBuildid) {
        ctx.kept(PassId::GoBuildid, "Go build ID", None);
        return Ok(());
    }
    let mut n = 0;
    for id in ids {
        let blank: Vec<u8> = id
            .iter()
            .map(|&b| if b == b'/' { b'/' } else { b'0' })
            .collect();
        for hit in find_all(p.bytes(), &id) {
            n += p.overwrite(hit, &blank)?;
        }
    }
    ctx.change(PassId::GoBuildid, "Go build ID zeroed", n);
    Ok(())
}

/// Module path, main module and dependency versions, VCS revision and build settings: the text
/// between the modinfo sentinels, wherever it is stored, becomes blank lines. The Go runtime
/// still parses it (debug.ReadBuildInfo skips empty lines).
fn buildinfo(p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    if buildinfo_header(p.bytes()).is_none() {
        return Ok(());
    }
    let mut spans = Vec::new();
    for s in find_all(p.bytes(), MODINFO_START) {
        let body = s + MODINFO_START.len();
        let limit = (body + (1 << 20)).min(p.len());
        if let Some(e) = find_all(&p.bytes()[body..limit], MODINFO_END).first() {
            let span = body..body + e;
            if is_modinfo(&p.bytes()[span.clone()]) {
                spans.push(span);
            }
        }
    }
    if spans.is_empty() {
        return Ok(());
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
