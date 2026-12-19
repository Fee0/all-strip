//! Post-strip safety net.
//!
//! Two independent checks run before any output is returned:
//! 1. Every byte in the part of the file that keeps its position (the loaded image) must equal
//!    the input, except inside ranges that a pass recorded as a deliberate in-place edit.
//! 2. The output must parse with the `object` crate, an independent parser (WebAssembly, which
//!    `object` reads only with a feature all-strip leaves off, is re-read section by section and
//!    compared with the input in the format's own check).

use std::ops::Range;

use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};

use crate::detect::Format;
use crate::error::{Error, Result};
use crate::macho::parse::FAT_MAGIC_64;

pub(crate) fn check_preserved(
    orig: &[u8],
    out: &[u8],
    preserved_end: usize,
    allowed: &[Range<usize>],
) -> Result<()> {
    let end = preserved_end.min(orig.len());
    if out.len() < end {
        return Err(Error::Validation(format!(
            "output ({:#x} bytes) is shorter than the preserved image ({end:#x})",
            out.len()
        )));
    }
    let mut ranges: Vec<Range<usize>> = allowed.to_vec();
    ranges.sort_by_key(|r| r.start);
    let mut pos = 0;
    let cmp = |from: usize, to: usize| -> Result<()> {
        if from >= to {
            return Ok(());
        }
        if orig[from..to] != out[from..to] {
            let at = (from..to).find(|&i| orig[i] != out[i]).unwrap();
            return Err(Error::Validation(format!(
                "byte at {at:#x} changed outside any recorded edit"
            )));
        }
        Ok(())
    };
    for r in ranges {
        if r.start >= end {
            break;
        }
        if r.start > pos {
            cmp(pos, r.start)?;
        }
        pos = pos.max(r.end);
    }
    if pos < end {
        cmp(pos, end)?;
    }
    Ok(())
}

pub(crate) fn check_parses(out: &[u8], format: Format) -> Result<()> {
    let fail = |e: object::Error| Error::Validation(format!("output does not parse: {e}"));
    match format {
        Format::MachOFat => {
            let slices: Vec<(u64, u64)> = if out.get(..4) == Some(&FAT_MAGIC_64.to_be_bytes()[..]) {
                let f = MachOFatFile64::parse(out).map_err(fail)?;
                f.arches().iter().map(|a| a.file_range()).collect()
            } else {
                let f = MachOFatFile32::parse(out).map_err(fail)?;
                f.arches().iter().map(|a| a.file_range()).collect()
            };
            for (off, size) in slices {
                let s = out
                    .get(off as usize..(off + size) as usize)
                    .ok_or_else(|| Error::Validation("fat slice out of range".into()))?;
                object::File::parse(s).map_err(fail)?;
            }
        }
        // Re-read and compared with the input by `wasm::Module::check_output`.
        Format::Wasm => {}
        _ => {
            object::File::parse(out).map_err(fail)?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::single_range_in_vec_init)]
mod tests {
    use super::*;

    #[test]
    fn preserved_diff() {
        let a = [0u8, 1, 2, 3, 4, 5];
        let b = [0u8, 9, 9, 3, 4, 7];
        assert!(check_preserved(&a, &b, 6, &[1..3]).is_err());
        assert!(check_preserved(&a, &b, 5, &[1..3]).is_ok());
        assert!(check_preserved(&a, &b, 6, &[1..3, 5..6]).is_ok());
        assert!(check_preserved(&a, &b[..4], 6, &[]).is_err());
    }
}
