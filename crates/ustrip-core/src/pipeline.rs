//! The phases of a strip run, in their fixed order, for every container format.
//!
//! A format implements [`Container`]; [`run`] drives it. The order matters: in-place passes run
//! while the original headers still describe the file, string scrubbing and the language passes
//! run on the same read-only ranges for every format, the unloaded tail is rebuilt after that,
//! and values derived from the output (hashes, checksums, signatures) are computed last, on the
//! final bytes.

use std::ops::Range;

use crate::bytes::Endian;
use crate::ctx::Ctx;
use crate::error::Result;
use crate::patcher::Patcher;

/// One thin binary of a given format, as a strip run sees it.
pub(crate) trait Container: Sized {
    /// Parses the input. Fails for malformed input and for kinds of file ustrip does not
    /// handle (object files, core dumps).
    fn parse(data: &[u8], ctx: &Ctx) -> Result<Self>;

    /// The byte order of multi-byte fields.
    fn endian(&self) -> Endian;

    /// Short description for the report, such as `ELF64 LE x86_64 PIE executable`.
    fn describe(&self) -> String;

    /// Records toolchains, and residue known from the structure alone, before any edit.
    fn inspect(&mut self, p: &Patcher, ctx: &mut Ctx);

    /// Passes that overwrite data in place, before string scrubbing.
    fn in_place(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<()>;

    /// Loaded, read-only, non-code data: where string scrubbing and the language passes look.
    fn readonly_ranges(&self, p: &Patcher) -> Vec<Range<usize>>;

    /// Structural passes on what follows the loaded image. Returns the length of the prefix
    /// that kept its position (the validator compares it with the input).
    fn rebuild(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<usize>;

    /// Values derived from the final output: content hashes, checksums, signatures.
    fn finalize(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<()>;

    /// Identifying data that always remains, with the reason (string literals and code are
    /// added for every format).
    fn residue(&self, ctx: &mut Ctx);
}

/// Runs every phase of `C` on `data`. Returns the output and the preserved prefix length.
pub(crate) fn run<C: Container>(data: Vec<u8>, ctx: &mut Ctx) -> Result<(Patcher, usize)> {
    let mut c = C::parse(&data, ctx)?;
    ctx.report.kind = c.describe();
    let mut p = Patcher::new(data, c.endian());
    c.inspect(&p, ctx);
    crate::toolchain::detect(p.bytes(), ctx);
    c.in_place(&mut p, ctx)?;
    let ranges = c.readonly_ranges(&p);
    crate::scrub::run(&mut p, ctx, &ranges)?;
    crate::go::run(&mut p, ctx)?;
    let preserved = c.rebuild(&mut p, ctx)?;
    c.finalize(&mut p, ctx)?;
    c.residue(ctx);
    ctx.residue("string literals and code", "part of the program");
    Ok((p, preserved))
}
