//! ELF passes.

use crate::bytes::Patcher;
use crate::ctx::Ctx;
use crate::error::Result;

/// Runs all enabled ELF passes. Returns the length of the prefix that kept its position.
pub(crate) fn run(p: &mut Patcher, _ctx: &mut Ctx) -> Result<usize> {
    Ok(p.len())
}
