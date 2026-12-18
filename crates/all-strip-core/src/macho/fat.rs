//! Universal (fat) files: every slice is processed at its own fixed offset.

use super::Image;
use super::parse::{FAT_MAGIC_64, arch_name};
use crate::bytes::Endian;
use crate::ctx::Ctx;
use crate::error::{Error, Result};
use crate::patcher::Patcher;
use crate::pipeline::{Input, Stripped};

/// A universal file: thin Mach-O slices, each stripped as an [`Image`] at its own offset.
pub(crate) struct Fat;

/// One `fat_arch(_64)` entry.
struct Arch {
    /// Offset of the entry.
    at: usize,
    cputype: u32,
    offset: usize,
    size: usize,
}

/// The fat header: 64-bit offsets and sizes, and the entries.
fn arches(p: &Patcher) -> Result<(bool, Vec<Arch>)> {
    let wide = p.u32(0)? == FAT_MAGIC_64;
    let (entry, w) = if wide { (32, 8) } else { (20, 4) };
    // fat_arch(_64): cputype, cpusubtype, then offset and size as 32- or 64-bit words.
    let arches = (0..p.u32(4)? as usize)
        .map(|k| {
            let at = 8 + k * entry;
            Ok(Arch {
                at,
                cputype: p.u32(at)?,
                offset: p.word(at + 8, wide)? as usize,
                size: p.word(at + 8 + w, wide)? as usize,
            })
        })
        .collect::<Result<_>>()?;
    Ok((wide, arches))
}

impl Input for Fat {
    /// Slices keep their offsets; one that shrinks is padded with zeros and its size updated.
    fn strip(data: Vec<u8>, ctx: &mut Ctx) -> Result<Stripped> {
        let mut p = Patcher::new(data, Endian::Big);
        let (wide, arches) = arches(&p)?;
        let size_at = |a: &Arch| a.at + 8 + if wide { 8 } else { 4 };
        let mut names = Vec::new();
        for a in &arches {
            let name = arch_name(a.cputype);
            // A slice the file does not hold completely is an error, not a shorter slice.
            let slice = p.get(a.offset, a.size)?.to_vec();
            // `lipo` also builds universal static libraries, whose slices are ar archives.
            if slice.starts_with(
                b"!<arch>
",
            ) {
                return Err(Error::Unsupported(format!(
                    "[{name}] static library: only executables, dylibs and bundles are supported"
                )));
            }
            let sub = ctx.scoped(format!("[{name}] "), |ctx| Image::strip(slice, ctx))?;
            names.push(name);
            let sub = sub.patcher;
            if sub.allowed().is_empty() && sub.len() == a.size {
                continue;
            }
            p.splice(a.offset, &sub)?;
            if sub.len() < a.size {
                p.zero(a.offset + sub.len()..a.offset + a.size)?;
                p.set_word(size_at(a), sub.len() as u64, wide)?;
            }
        }
        let preserved = p.len();
        Ok(Stripped {
            patcher: p,
            preserved,
            kind: format!("Mach-O universal ({})", names.join(", ")),
        })
    }
}
