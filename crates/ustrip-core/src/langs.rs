//! Language and toolchain payloads (`go.*` passes) and toolchain detection.

use crate::bytes::{Patcher, find_all};
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;

const GO_BUILDID: &[u8] = b"\xff Go build ID: \"";
const GO_BUILDINFO: &[u8] = b"\xff Go buildinf:";
/// Sentinels around the module information string (cmd/go/internal/modload).
const MODINFO_START: &[u8] = b"\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6";
const MODINFO_END: &[u8] = b"\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2";
const GO_BUILDID_END: &[u8] = b"\"\n \xff";
const PYINSTALLER_COOKIE: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";

// Every search below checks structure around the magic bytes: tools that handle Go or PyInstaller
// binaries (ustrip included, and the go command) carry the same magic bytes as constants.

/// Offset of a real Go build-info header: 16-byte aligned, followed by a pointer size.
fn go_buildinfo_header(data: &[u8]) -> Option<usize> {
    find_all(data, GO_BUILDINFO)
        .into_iter()
        .find(|&at| at % 16 == 0 && matches!(data.get(at + GO_BUILDINFO.len()), Some(4 | 8)))
}

/// (offset, length) of the Go build ID string: `\xff Go build ID: "<id>"\n \xff`.
fn go_buildid_span(data: &[u8]) -> Option<(usize, usize)> {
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
fn go_note_ids(data: &[u8]) -> Vec<(usize, usize)> {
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

/// A PyInstaller archive cookie with plausible fields (magic, archive length, TOC offset and
/// length, Python version), all big-endian.
fn pyinstaller_cookie(data: &[u8]) -> bool {
    find_all(data, PYINSTALLER_COOKIE).into_iter().any(|at| {
        let f = |k: usize| {
            data.get(at + 8 + 4 * k..at + 12 + 4 * k)
                .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
        };
        let (Some(len), Some(toc), Some(toc_len), Some(pyver)) = (f(0), f(1), f(2), f(3)) else {
            return false;
        };
        // The archive ends with the cookie (24 bytes, plus a 64-byte library name since 2.1).
        (len as usize) <= at + 88 && toc < len && toc_len <= len && (20..1000).contains(&pyver)
    })
}

/// A module information body as cmd/go writes it: `path\t...` lines of text.
fn is_modinfo(body: &[u8]) -> bool {
    body.starts_with(b"path\t") && body.iter().all(|&b| b == b'\t' || b == b'\n' || b >= 0x20)
}

/// Records toolchains and runtimes recognisable from the file contents.
pub(crate) fn detect(data: &[u8], ctx: &mut Ctx) {
    let has = |needle: &[u8]| !find_all(data, needle).is_empty();
    if has(b"/rustc/") || has(b"rustc version") || has(b"RUST_BACKTRACE") {
        ctx.toolchain("rust");
    }
    if go_buildinfo_header(data).is_some()
        || go_buildid_span(data).is_some()
        || !go_note_ids(data).is_empty()
    {
        ctx.toolchain("go");
        ctx.residue(
            "Go function names and source file names (pclntab), Go version",
            "read by the Go runtime for stack traces and garbage collection",
        );
    }
    if pyinstaller_cookie(data) {
        ctx.toolchain("pyinstaller");
        ctx.residue(
            "PyInstaller archive (bundled Python modules and their paths)",
            "the program itself; extract and clean it separately",
        );
    }
}

/// Runs the `go.*` passes over the whole buffer.
pub(crate) fn run(p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    go_buildid(p, ctx)?;
    go_buildinfo(p, ctx)?;
    Ok(())
}

/// The Go build ID (`actionID/contentID` hashes): the string in the text segment and every
/// other copy of it (the ELF `.note.go.buildid`), replaced by zeros with the separators kept.
fn go_buildid(p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    let mut ids: Vec<Vec<u8>> = go_buildid_span(p.bytes())
        .into_iter()
        .chain(go_note_ids(p.bytes()))
        .map(|(start, len)| p.bytes()[start..start + len].to_vec())
        .filter(|id| !id.iter().all(|&b| b == b'0' || b == b'/'))
        .collect();
    ids.dedup();
    if ids.is_empty() {
        return Ok(());
    }
    if !ctx.on(PassId::GoBuildid) {
        ctx.residue("Go build ID", "kept (enable go.buildid)");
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
fn go_buildinfo(p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    if go_buildinfo_header(p.bytes()).is_none() {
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
        ctx.residue(
            "Go build info (module path, dependency versions, VCS revision, build flags)",
            "kept (enable go.buildinfo; `go version -m` and debug.ReadBuildInfo then show none)",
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
