//! Rebasing MinGW DLLs whose image base GNU ld derived from the output path.

use super::parse::{DIR_CLR, Pe};
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;

const DIR_BASERELOC: usize = 5;
const DLL_DYNAMIC_BASE: u16 = 0x40;
const FILE_RELOCS_STRIPPED: u16 = 0x1;
const REL_ABSOLUTE: u16 = 0;
const REL_HIGHLOW: u16 = 3;
const REL_DIR64: u16 = 10;

/// GNU ld (`--enable-auto-image-base`, the MinGW default for DLLs) picks a DLL's base from a hash
/// of the output path, which names the build directory. Rebases such DLLs to the standard base
/// (MSVC's default), applying the base relocations as the loader would. Only for ASLR DLLs, where
/// Windows relocates the image at every load anyway.
pub(super) fn image_base(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    if !pe.is_dll() || pe.dir(p.bytes(), DIR_CLR).is_some() {
        return Ok(());
    }
    let at = pe.opt + if pe.plus { 24 } else { 28 };
    let width = if pe.plus { 8 } else { 4 };
    let old = if pe.plus {
        u64::from_le_bytes(p.get(at, 8)?.try_into().unwrap())
    } else {
        u64::from(p.u32(at)?)
    };
    let new: u64 = if pe.plus { 0x1_8000_0000 } else { 0x1000_0000 };
    if old == new {
        return Ok(());
    }
    let residue = |ctx: &mut Ctx, why: &str| {
        ctx.residue(
            "DLL image base (GNU ld derives it from a hash of the output path)",
            why.to_string(),
        )
    };
    if !ctx.on(PassId::PeImageBase) {
        residue(ctx, "kept (enable pe.image-base)");
        return Ok(());
    }
    let explicit = ctx.explicit(PassId::PeImageBase);
    let dll_chars = p.u16(pe.opt + 70)?;
    let decline = if pe.characteristics & FILE_RELOCS_STRIPPED != 0 {
        Some("relocations are stripped")
    } else if dll_chars & DLL_DYNAMIC_BASE == 0 && !explicit {
        Some("not an ASLR DLL, so its base may matter; enable explicitly to rebase anyway")
    } else if !explicit && imports_posix_runtime(p.bytes()) {
        // Cygwin and MSYS fork() needs every DLL at the same address in parent and child;
        // their DLLs are given distinct bases on purpose.
        Some("Cygwin/MSYS DLL (fork needs distinct bases); enable explicitly to rebase anyway")
    } else {
        None
    };
    if let Some(why) = decline {
        ctx.skip(PassId::PeImageBase, why);
        residue(ctx, why);
        return Ok(());
    }
    let Some(targets) = reloc_targets(pe, p) else {
        ctx.skip(
            PassId::PeImageBase,
            "unsupported or malformed base relocations",
        );
        residue(ctx, "unsupported base relocations");
        return Ok(());
    };
    let delta = new.wrapping_sub(old);
    let mut n = 0;
    for (off, kind) in targets {
        if kind == REL_DIR64 {
            let v = u64::from_le_bytes(p.get(off, 8)?.try_into().unwrap());
            n += p.overwrite(off, &v.wrapping_add(delta).to_le_bytes())?;
        } else {
            let v = p.u32(off)?.wrapping_add(delta as u32);
            n += p.overwrite(off, &v.to_le_bytes())?;
        }
    }
    n += p.overwrite(at, &new.to_le_bytes()[..width])?;
    ctx.change(
        PassId::PeImageBase,
        format!("rebased from {old:#x} to {new:#x}"),
        n,
    );
    Ok(())
}

/// File offsets and kinds of every base relocation target, or None if any entry is of a kind
/// other than HIGHLOW/DIR64 or points outside the file data.
fn reloc_targets(pe: &Pe, p: &Patcher) -> Option<Vec<(usize, u16)>> {
    let (_, rva, size) = pe.dir(p.bytes(), DIR_BASERELOC)?;
    let base = pe.rva_to_off(rva, size)?;
    let mut out = Vec::new();
    let mut at = base;
    while at + 8 <= base + size as usize {
        let page = p.u32(at).ok()?;
        let len = p.u32(at + 4).ok()? as usize;
        if len < 8 || at + len > base + size as usize {
            return None;
        }
        for e in (at + 8..at + len).step_by(2) {
            let v = p.u16(e).ok()?;
            let (kind, rel) = (v >> 12, u32::from(v & 0xfff));
            let width = match kind {
                REL_ABSOLUTE => continue,
                REL_HIGHLOW => 4,
                REL_DIR64 if pe.plus => 8,
                _ => return None,
            };
            out.push((pe.rva_to_off(page.checked_add(rel)?, width)?, kind));
        }
        at += len;
    }
    (!out.is_empty()).then_some(out)
}

fn imports_posix_runtime(data: &[u8]) -> bool {
    [&b"cygwin1.dll"[..], b"msys-2.0.dll"].iter().any(|name| {
        data.windows(name.len())
            .any(|w| w.eq_ignore_ascii_case(name))
    })
}
