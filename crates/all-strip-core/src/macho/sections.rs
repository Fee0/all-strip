//! Section data: DWARF and bitcode are zeroed in place, and the read-only sections are where
//! string scrubbing looks.

use std::ops::Range;

use super::parse::{Section, Segment};
use crate::ctx::Ctx;
use crate::error::Result;
use crate::go::GoPlaces;
use crate::pass::PassId;
use crate::patcher::Patcher;
use crate::rust::RustSections;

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
        n += p.zero(s.data.clone())?;
    }
    ctx.change(id, format!("zeroed {what} sections"), n);
    Ok(())
}

/// The build ID string at the start of `__text` and the `__go_buildinfo` section, where cmd/go
/// and debug/buildinfo look for them.
pub(super) fn go_places(segs: &[Segment]) -> GoPlaces {
    let section = |name| named(segs, name).next().map(|s| s.data.clone());
    GoPlaces {
        notes: Vec::new(),
        text: section(b"__text").map(|r| r.start..r.end.min(r.start + crate::go::BUILDID_TEXT)),
        data: section(b"__go_buildinfo"),
    }
}

/// `__DATA,.rustc` and `__DATA,.dep-v0` (found by section name in any segment).
pub(super) fn rust_sections(segs: &[Segment]) -> RustSections {
    let section = |name| {
        named(segs, name)
            .find(|s| !s.is_zerofill() && !s.data.is_empty())
            .map(|s| s.data.clone())
    };
    RustSections {
        metadata: section(b".rustc").map(|r| (PassId::MachoRustMetadata, r)),
        audit: section(b".dep-v0"),
    }
}

/// The sections called `name`, in any segment, in file order.
fn named<'a>(segs: &'a [Segment], name: &'a [u8]) -> impl Iterator<Item = &'a Section> {
    segs.iter()
        .flat_map(|s| s.sections.iter())
        .filter(move |s| s.sectname == name)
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
        .filter(|s| !s.data.is_empty() && !s.has_instructions() && !s.is_zerofill())
        .filter(|s| !SKIP.contains(&s.sectname.as_slice()))
        .map(|s| s.data.clone())
        .collect()
}
