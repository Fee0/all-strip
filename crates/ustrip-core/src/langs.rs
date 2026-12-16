//! Language and toolchain payloads (`go.*` passes) and toolchain detection.

use crate::bytes::{Patcher, find_all};
use crate::ctx::Ctx;
use crate::error::Result;

/// Records toolchains and runtimes recognisable from the file contents.
pub(crate) fn detect(data: &[u8], ctx: &mut Ctx) {
    let has = |needle: &[u8]| !find_all(data, needle).is_empty();
    if has(b"/rustc/") || has(b"rustc version") || has(b"RUST_BACKTRACE") {
        ctx.toolchain("rust");
    }
    if has(b"\xff Go buildinf:") || has(b"\xff Go build ID: \"") {
        ctx.toolchain("go");
    }
}

/// Runs the `go.*` passes over the whole buffer.
pub(crate) fn run(_p: &mut Patcher, _ctx: &mut Ctx) -> Result<()> {
    Ok(())
}
