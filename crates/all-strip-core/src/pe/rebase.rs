//! Rebasing MinGW DLLs whose image base GNU ld derived from the output path.

use super::parse::{DIR_CLR, DLL_DYNAMIC_BASE, FILE_RELOCS_STRIPPED, Pe, opt_hdr};
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;

const DIR_BASERELOC: usize = 5;
const REL_ABSOLUTE: u16 = 0;
const REL_HIGHLOW: u16 = 3;
const REL_DIR64: u16 = 10;

/// GNU ld (`--enable-auto-image-base`, the MinGW default for DLLs) picks a DLL's base from a hash
/// of the output path, which names the build directory. Rebases every DLL off the standard base
/// (MSVC's default) to it, applying the base relocations as the loader would. Only for ASLR
/// DLLs, where Windows relocates the image at every load anyway.
pub(super) fn image_base(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    if !pe.is_dll() || pe.dir(p.bytes(), DIR_CLR).is_some() {
        return Ok(());
    }
    let (at, width) = pe.image_base_at();
    let old = p.word(at, pe.plus)?;
    // MSVC's defaults, on the side of 4 GB the DLL is on: Windows keeps an ASLR DLL on the side
    // of its preferred base, and a 64-bit DLL based low may hold 32-bit absolute pointers
    // (HIGHLOW relocations) that a base above 4 GB would truncate.
    let new: u64 = if pe.plus && old >= 1 << 32 {
        0x1_8000_0000
    } else {
        0x1000_0000
    };
    if old == new {
        return Ok(());
    }
    const WHAT: &str = "DLL image base (GNU ld derives it from a hash of the output path)";
    let residue = |ctx: &mut Ctx, why: &str| ctx.residue(WHAT, why.to_string());
    if !ctx.on(PassId::PeImageBase) {
        ctx.kept(PassId::PeImageBase, WHAT, None);
        return Ok(());
    }
    if pe.characteristics & FILE_RELOCS_STRIPPED != 0 {
        let why = "relocations are stripped";
        ctx.skip(PassId::PeImageBase, why);
        residue(ctx, why);
        return Ok(());
    }
    let dll_chars = p.u16(pe.opt_field(opt_hdr::DLL_CHARACTERISTICS))?;
    let decline = if dll_chars & DLL_DYNAMIC_BASE == 0 {
        Some("not an ASLR DLL, so its base may matter")
    } else if imports_posix_runtime(p.bytes()) {
        // Cygwin and MSYS fork() needs every DLL at the same address in parent and child;
        // their DLLs are given distinct bases on purpose.
        Some("Cygwin/MSYS DLL (fork needs distinct bases)")
    } else {
        None
    };
    if !ctx.check(
        PassId::PeImageBase,
        decline,
        "; force the pass to rebase anyway",
    ) {
        residue(ctx, decline.unwrap_or_default());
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
    for (off, width) in targets {
        p.data_in_code(off..off + width);
        if width == 8 {
            let v = p.word(off, true)?;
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

/// File offsets and widths (4 for HIGHLOW, 8 for DIR64) of every base relocation target, or None
/// if any entry is of another kind or points outside the file data.
pub(super) fn reloc_targets(pe: &Pe, p: &Patcher) -> Option<Vec<(usize, usize)>> {
    let table = pe.dir_data(p.bytes(), DIR_BASERELOC)?;
    let mut out = Vec::new();
    let mut at = table.start;
    while at + 8 <= table.end {
        let page = p.u32(at).ok()?;
        let len = p.u32(at + 4).ok()? as usize;
        if len < 8 || at + len > table.end {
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
            out.push((
                pe.rva_to_off(page.checked_add(rel)?, width)?,
                width as usize,
            ));
        }
        at += len;
    }
    (!out.is_empty()).then_some(out)
}

/// Whether the file names the Cygwin or MSYS runtime DLL anywhere, in any case.
fn imports_posix_runtime(data: &[u8]) -> bool {
    [&b"cygwin1.dll"[..], b"msys-2.0.dll"]
        .iter()
        .any(|name| contains_ignore_ascii_case(data, name))
}

/// Whether `needle` (not empty) occurs in `hay`, ignoring ASCII case. Compares only where the
/// first byte matches, found with memchr.
fn contains_ignore_ascii_case(hay: &[u8], needle: &[u8]) -> bool {
    let first = needle[0];
    memchr::memchr2_iter(first.to_ascii_lowercase(), first.to_ascii_uppercase(), hay).any(|i| {
        hay.get(i..i + needle.len())
            .is_some_and(|w| w.eq_ignore_ascii_case(needle))
    })
}

#[cfg(test)]
mod tests {
    use super::imports_posix_runtime;

    #[test]
    fn posix_runtime_is_found_in_any_case() {
        assert!(imports_posix_runtime(b"\0KERNEL32.dll\0cygwin1.dll\0"));
        assert!(imports_posix_runtime(b"xxCYGWIN1.DLL"));
        assert!(imports_posix_runtime(b"Msys-2.0.Dll"));
        assert!(imports_posix_runtime(b"ccmmmsys-2.0.dllx"));
        assert!(!imports_posix_runtime(b"cygwin1.dl"));
        assert!(!imports_posix_runtime(b"msys-2.0.dl"));
        assert!(!imports_posix_runtime(b"cygwin2.dll msys-2.1.dll"));
        assert!(!imports_posix_runtime(b"c"));
        assert!(!imports_posix_runtime(b""));
    }
}
