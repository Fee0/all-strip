//! Build times: the COFF header stamp and the stamps inside data directories.

use super::parse::{
    DEBUG_ENTRY_SIZE, DIR_DEBUG, DIR_DELAY_IMPORT, DIR_EXPORT, DIR_LOAD_CONFIG, DIR_RESOURCE,
    DIR_SECURITY, Pe, coff_hdr,
};
use super::resources::walk;
use crate::ctx::Ctx;
use crate::error::Result;
use crate::hash;
use crate::pass::{PassId, TimestampMode};
use crate::patcher::Patcher;

/// `pe.timestamp`, on the final output.
pub(super) fn coff_timestamp(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    if !ctx.on(PassId::PeTimestamp) {
        return Ok(());
    }
    let stamp = match ctx.mode::<TimestampMode>() {
        TimestampMode::Zero => 0,
        TimestampMode::Hash => {
            let d = stamp_digest(pe, p.bytes());
            u32::from_le_bytes([d[0], d[1], d[2], d[3]]).max(1)
        }
    };
    let n = p.overwrite(
        pe.coff_field(coff_hdr::TIME_DATE_STAMP),
        &stamp.to_le_bytes(),
    )?;
    ctx.change(PassId::PeTimestamp, "COFF timestamp replaced", n);
    Ok(())
}

/// Hash of the image for the timestamp, independent of the fields signing changes (timestamp,
/// checksum, certificate directory entry) and of the certificate table and its padding, so a
/// file signed after stripping is left alone by another run.
fn stamp_digest(pe: &Pe, data: &[u8]) -> [u8; 32] {
    let at = pe.coff_field(coff_hdr::TIME_DATE_STAMP);
    let mut exclude = vec![at..at + 4, pe.checksum_at()..pe.checksum_at() + 4];
    // The hashed body: the file without the certificate table, as (before, after) slices.
    let (mut head, mut tail): (&[u8], &[u8]) = (data, &[]);
    if let Some((dir_at, off, size)) = pe.dir(data, DIR_SECURITY) {
        exclude.push(dir_at..dir_at + 8);
        let (start, end) = (off as usize, (off as usize + size as usize).min(data.len()));
        if start >= pe.image_end() && start <= end {
            (head, tail) = (hash::trim_trailing_zeros(&data[..start]), &data[end..]);
        }
    }
    // Trailing zeros of the whole body: the tail's, or the head's when the tail is all zeros.
    tail = hash::trim_trailing_zeros(tail);
    if tail.is_empty() {
        head = hash::trim_trailing_zeros(head);
    }
    hash::digest_parts_excluding(&[head, tail], &exclude)
}

pub(super) fn dir_timestamps(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    if !ctx.on(PassId::PeDirTimestamps) {
        return Ok(());
    }
    let mut n = 0;
    let mut zero_stamp = |p: &mut Patcher, dir: usize, at_off: u32| -> Result<()> {
        if let Some((_, rva, size)) = pe.dir(p.bytes(), dir) {
            if size >= at_off + 4 {
                if let Some(off) = pe.rva_to_off(rva, at_off + 4) {
                    n += p.zero(off + at_off as usize..off + at_off as usize + 4)?;
                }
            }
        }
        Ok(())
    };
    zero_stamp(p, DIR_EXPORT, 4)?;
    zero_stamp(p, DIR_LOAD_CONFIG, 4)?;
    // Every resource directory table, at every level.
    if let Some((_, rva, size)) = pe.dir(p.bytes(), DIR_RESOURCE) {
        if let Some(base) = pe.rva_to_off(rva, 16) {
            match walk(p.bytes(), base, size as usize, 0x8000_0000, 5) {
                Some(tree) => {
                    for at in tree.dirs {
                        n += p.zero(at + 4..at + 8)?;
                    }
                }
                None => ctx.skip(
                    PassId::PeDirTimestamps,
                    "the resource directory is malformed or implausibly large; its timestamps are kept",
                ),
            }
        }
    }
    // Kept debug entries.
    if let Some((_, rva, size)) = pe.dir(p.bytes(), DIR_DEBUG) {
        if let Some(off) = pe.rva_to_off(rva, size) {
            for i in 0..size as usize / DEBUG_ENTRY_SIZE {
                let at = off + i * DEBUG_ENTRY_SIZE;
                n += p.zero(at + 4..at + 8)?;
            }
        }
    }
    // Delay-import descriptors (0 = not bound; the helper resolves by name).
    if let Some((_, rva, size)) = pe.dir(p.bytes(), DIR_DELAY_IMPORT) {
        if let Some(off) = pe.rva_to_off(rva, size) {
            for i in 0..size as usize / 32 {
                let at = off + i * 32;
                if p.get(at, 32)?.iter().all(|&b| b == 0) {
                    break;
                }
                n += p.zero(at + 28..at + 32)?;
            }
        }
    }
    ctx.change(PassId::PeDirTimestamps, "directory timestamps zeroed", n);
    Ok(())
}
