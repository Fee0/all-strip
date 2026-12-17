//! The DOS header and stub, and the Rich header MSVC's linker hides between them.

use std::ops::Range;

use super::parse::{Pe, opt_hdr};
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;

/// The Microsoft DOS header fields from offset 2 up to `e_lfanew` (0x3c).
const MS_DOS_HEADER: [u8; 58] = {
    let mut h = [0u8; 58];
    h[0] = 0x90; // e_cblp
    h[2] = 0x03; // e_cp
    h[6] = 0x04; // e_cparhdr
    h[10] = 0xff; // e_maxalloc
    h[11] = 0xff;
    h[14] = 0xb8; // e_sp
    h[22] = 0x40; // e_lfarlc
    h
};

/// The Microsoft DOS stub program ("This program cannot be run in DOS mode.").
const MS_DOS_STUB: [u8; 64] = *b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21This program cannot be run in DOS mode.\r\r\n$\0\0\0\0\0\0\0";

/// `pe.rich-header` and `pe.dos-stub`. Without the first, the stub pass keeps the Rich header.
pub(super) fn rich_and_stub(
    pe: &Pe,
    p: &mut Patcher,
    ctx: &mut Ctx,
    rich: Option<Range<usize>>,
) -> Result<()> {
    if ctx.on(PassId::PeRichHeader) {
        if let Some(r) = rich.clone() {
            let n = p.zero(r)?;
            ctx.change(PassId::PeRichHeader, "Rich header zeroed", n);
        }
    }
    if ctx.on(PassId::PeDosStub) {
        let keep = if ctx.on(PassId::PeRichHeader) {
            None
        } else {
            rich
        };
        dos_stub(pe, p, ctx, keep)?;
    }
    Ok(())
}

/// `pe.linker-version` and `pe.image-version`.
pub(super) fn versions(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    if ctx.on(PassId::PeLinkerVersion) {
        let n = p.overwrite(pe.opt_field(opt_hdr::LINKER_VERSION), &[14, 0])?;
        ctx.change(PassId::PeLinkerVersion, "linker version set to 14.0", n);
    }
    if ctx.on(PassId::PeImageVersion) {
        let n = p.overwrite(pe.opt_field(opt_hdr::IMAGE_VERSION), &[0; 4])?;
        ctx.change(PassId::PeImageVersion, "image version zeroed", n);
    }
    Ok(())
}

/// The Rich header block, from `DanS` through `Rich` and its key.
pub(super) fn rich_range(pe: &Pe, p: &Patcher) -> Option<Range<usize>> {
    let end = pe.lfanew.min(p.len());
    let mut r = (0x40..end.saturating_sub(7))
        .rev()
        .find(|&i| i % 4 == 0 && &p.bytes()[i..i + 4] == b"Rich")?;
    let key = p.u32(r + 4).ok()?;
    let dans = 0x536e_6144 ^ key;
    let mut i = r;
    while i >= 0x40 {
        if p.u32(i).ok()? == dans {
            r += 8;
            return Some(i..r);
        }
        i -= 4;
    }
    None
}

fn dos_stub(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx, keep: Option<Range<usize>>) -> Result<()> {
    if pe.lfanew < 0x80 {
        ctx.skip(
            PassId::PeDosStub,
            format!(
                "e_lfanew is {:#x}; no room for the standard stub",
                pe.lfanew
            ),
        );
        return Ok(());
    }
    let mut n = p.overwrite(2, &MS_DOS_HEADER)?;
    n += p.overwrite(0x40, &MS_DOS_STUB)?;
    let gap = 0x80..pe.lfanew;
    match keep {
        Some(k) => {
            n += p.zero(gap.start..k.start.max(gap.start))?;
            n += p.zero(k.end.min(gap.end)..gap.end)?;
        }
        None => n += p.zero(gap)?,
    }
    ctx.change(PassId::PeDosStub, "DOS header and stub normalised", n);
    Ok(())
}
