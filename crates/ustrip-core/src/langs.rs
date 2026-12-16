//! Language and toolchain payloads (`go.*` passes) and toolchain detection.

use crate::bytes::Patcher;
use crate::ctx::Ctx;
use crate::error::Result;

/// Runs the `go.*` passes over the whole buffer.
pub(crate) fn run(_p: &mut Patcher, _ctx: &mut Ctx) -> Result<()> {
    Ok(())
}
