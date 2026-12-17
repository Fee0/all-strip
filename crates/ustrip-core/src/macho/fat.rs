//! Universal (fat) files: every slice is processed at its own fixed offset.

use super::parse::{FAT_MAGIC_64, arch_name};
use crate::bytes::Endian;
use crate::ctx::Ctx;
use crate::error::Result;
use crate::patcher::Patcher;

/// Runs all enabled Mach-O passes on every slice of a fat file. Slices keep their offsets.
pub(crate) fn run(input: &[u8], ctx: &mut Ctx) -> Result<(Patcher, usize)> {
    let mut out = Patcher::new(input.to_vec(), Endian::Big);
    let p = &mut out;
    let wide = p.u32(0)? == FAT_MAGIC_64;
    let n = p.u32(4)? as usize;
    let entry = if wide { 32 } else { 20 };
    let mut arches = Vec::new();
    for k in 0..n {
        let at = 8 + k * entry;
        let cputype = p.u32(at)?;
        let (off, size) = if wide {
            (
                p.word(at + 8, true)? as usize,
                p.word(at + 16, true)? as usize,
            )
        } else {
            (p.u32(at + 8)? as usize, p.u32(at + 12)? as usize)
        };
        let slice = p.get(off, size)?.to_vec();
        ctx.label = format!("[{}] ", arch_name(cputype));
        arches.push(arch_name(cputype));
        let (sub, _) = crate::pipeline::run::<super::Image>(slice, ctx)?;
        if sub.allowed().is_empty() && sub.len() == size {
            continue;
        }
        let new_size = sub.len();
        p.splice(off, &sub)?;
        if new_size < size {
            p.zero(off + new_size..off + size)?;
            if wide {
                p.set_word(at + 16, new_size as u64, true)?;
            } else {
                p.set_u32(at + 12, new_size as u32)?;
            }
        }
    }
    ctx.label.clear();
    ctx.report.kind = format!("Mach-O universal ({})", arches.join(", "));
    let len = out.len();
    Ok((out, len))
}
