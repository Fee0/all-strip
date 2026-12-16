//! Mach-O passes.

use crate::bytes::Patcher;
use crate::ctx::Ctx;
use crate::error::Result;

/// Runs all enabled Mach-O passes on a thin file.
pub(crate) fn run_thin(p: &mut Patcher, _ctx: &mut Ctx) -> Result<usize> {
    Ok(p.len())
}

/// Runs all enabled Mach-O passes on every slice of a fat file.
pub(crate) fn run_fat(p: &mut Patcher, _ctx: &mut Ctx) -> Result<usize> {
    Ok(p.len())
}
