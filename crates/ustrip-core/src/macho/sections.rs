//! Section data: DWARF and bitcode are zeroed in place, and the read-only sections are where
//! string scrubbing looks.

use std::ops::Range;

use super::parse::Segment;
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;

/// `macho.dwarf` and `macho.bitcode`.
pub(super) fn dwarf_and_bitcode(p: &mut Patcher, ctx: &mut Ctx, segs: &[Segment]) -> Result<()> {
    zero_segment(p, ctx, segs, b"__DWARF", PassId::MachoDwarf, "DWARF")?;
    if segs.iter().any(|s| s.name == b"__DWARF") {
        ctx.residue(
            "__DWARF section sizes (compressed DWARF is as long as the paths it held compress to)",
            "the zeroed sections keep their size, since __LINKEDIT would have to move",
        );
    }
    zero_segment(
        p,
        ctx,
        segs,
        b"__LLVM",
        PassId::MachoBitcode,
        "embedded bitcode",
    )?;
    Ok(())
}

fn zero_segment(
    p: &mut Patcher,
    ctx: &mut Ctx,
    segs: &[Segment],
    seg: &[u8],
    id: PassId,
    what: &str,
) -> Result<()> {
    if !ctx.on(id) {
        return Ok(());
    }
    let mut n = 0;
    for s in segs
        .iter()
        .filter(|s| s.name == seg)
        .flat_map(|s| s.sections.iter())
    {
        if s.offset > 0 && s.size > 0 {
            n += p.zero(s.offset as usize..(s.offset as usize + s.size as usize).min(p.len()))?;
        }
    }
    ctx.change(id, format!("zeroed {what} sections"), n);
    Ok(())
}

/// Read-only data: the non-code sections of __TEXT and the sections of __DATA_CONST (Go keeps
/// rodata and pclntab there).
pub(super) fn readonly_ranges(segs: &[Segment]) -> Vec<Range<usize>> {
    const SKIP: [&[u8]; 4] = [
        b"__unwind_info",
        b"__eh_frame",
        b"__gcc_except_tab",
        b"__info_plist",
    ];
    segs.iter()
        .filter(|s| s.name == b"__TEXT" || s.name == b"__DATA_CONST")
        .flat_map(|s| s.sections.iter())
        .filter(|s| {
            s.offset > 0 && s.flags & 0x8000_0400 == 0 && !matches!(s.flags & 0xff, 1 | 0xc | 0x12)
        })
        .filter(|s| !SKIP.contains(&s.sectname.as_slice()))
        .map(|s| s.offset as usize..s.offset as usize + s.size as usize)
        .collect()
}
