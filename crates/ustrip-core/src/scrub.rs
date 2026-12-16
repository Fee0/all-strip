//! Cross-format string scrubbing in read-only data (`scrub.*` passes).

use std::ops::Range;

use crate::bytes::Patcher;
use crate::ctx::Ctx;
use crate::error::Result;

/// Runs the `scrub.*` passes over the given read-only data ranges.
pub(crate) fn run(_p: &mut Patcher, _ctx: &mut Ctx, _ranges: &[Range<usize>]) -> Result<()> {
    Ok(())
}
