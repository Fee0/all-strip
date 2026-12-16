//! Language and toolchain payloads (`go.*` passes) and toolchain detection.

use crate::bytes::{Patcher, find_all};
use crate::ctx::Ctx;
use crate::error::Result;

const GO_BUILDID: &[u8] = b"\xff Go build ID: \"";
const GO_BUILDINFO: &[u8] = b"\xff Go buildinf:";
/// Sentinels around the module information string (cmd/go/internal/modload).
const MODINFO_START: &[u8] = b"\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6";
const MODINFO_END: &[u8] = b"\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2";
const PYINSTALLER_COOKIE: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";

/// Records toolchains and runtimes recognisable from the file contents.
pub(crate) fn detect(data: &[u8], ctx: &mut Ctx) {
    let has = |needle: &[u8]| !find_all(data, needle).is_empty();
    if has(b"/rustc/") || has(b"rustc version") || has(b"RUST_BACKTRACE") {
        ctx.toolchain("rust");
    }
    if has(GO_BUILDINFO) || has(GO_BUILDID) {
        ctx.toolchain("go");
        ctx.residue(
            "Go function names and source file names (pclntab), Go version",
            "read by the Go runtime for stack traces and garbage collection",
        );
    }
    if has(PYINSTALLER_COOKIE) {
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
    let Some(at) = find_all(&p.data, GO_BUILDID).first().copied() else {
        return Ok(());
    };
    let start = at + GO_BUILDID.len();
    let Some(len) = p.data[start..].iter().take(256).position(|&b| b == b'"') else {
        return Ok(());
    };
    let id = p.data[start..start + len].to_vec();
    if id.is_empty() || id.iter().all(|&b| b == b'0' || b == b'/') {
        return Ok(());
    }
    if !ctx.on("go.buildid") {
        ctx.residue("Go build ID", "kept (enable go.buildid)");
        return Ok(());
    }
    let blank: Vec<u8> = id
        .iter()
        .map(|&b| if b == b'/' { b'/' } else { b'0' })
        .collect();
    let mut n = 0;
    for hit in find_all(&p.data, &id) {
        n += p.overwrite(hit, &blank)?;
    }
    ctx.change("go.buildid", "Go build ID zeroed", n);
    Ok(())
}

/// Module path, main module and dependency versions, VCS revision and build settings: the text
/// between the modinfo sentinels, wherever it is stored, becomes blank lines. The Go runtime
/// still parses it (debug.ReadBuildInfo skips empty lines).
fn go_buildinfo(p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    let mut spans = Vec::new();
    for s in find_all(&p.data, MODINFO_START) {
        let body = s + MODINFO_START.len();
        let limit = (body + (1 << 20)).min(p.len());
        if let Some(e) = find_all(&p.data[body..limit], MODINFO_END).first() {
            spans.push(body..body + e);
        }
    }
    if spans
        .iter()
        .all(|r| p.data[r.clone()].iter().all(|&b| b == b'\n'))
    {
        return Ok(());
    }
    if !ctx.on("go.buildinfo") {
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
    ctx.change("go.buildinfo", "Go module information blanked", n);
    Ok(())
}
