//! Build times: the COFF header stamp and the stamps inside data directories.

use std::ops::Range;

use super::parse::{
    DEBUG_ENTRY_SIZE, DIR_DEBUG, DIR_DELAY_IMPORT, DIR_EXPORT, DIR_LOAD_CONFIG, DIR_RESOURCE, Pe,
    coff_hdr, entries,
};
use super::resources::{by_address, walk};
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
    if let Some((dir_at, cert)) = pe.cert(data) {
        exclude.push(dir_at..dir_at + 8);
        if cert.start >= pe.image_end() {
            (head, tail) = (
                hash::trim_trailing_zeros(&data[..cert.start]),
                &data[cert.end..],
            );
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
    for dir in [DIR_EXPORT, DIR_LOAD_CONFIG] {
        if let Some(r) = stamp_field(pe, p.bytes(), dir) {
            n += p.zero(r)?;
        }
    }
    // Every resource directory table, at every level.
    if let Some((_, rva, size)) = pe.dir(p.bytes(), DIR_RESOURCE) {
        // Each table by address: the directory need not be contiguous in the file.
        match walk(
            p.bytes(),
            size as usize,
            0x8000_0000,
            5,
            by_address(pe, rva),
        ) {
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
    // Kept debug entries.
    if let Some(table) = pe.dir_data(p.bytes(), DIR_DEBUG) {
        for at in entries(table, DEBUG_ENTRY_SIZE) {
            n += p.zero(at + 4..at + 8)?;
        }
    }
    // Delay-import descriptors (0 = not bound; the helper resolves by name).
    if let Some(table) = pe.dir_data(p.bytes(), DIR_DELAY_IMPORT) {
        for at in entries(table, 32) {
            if p.get(at, 32)?.iter().all(|&b| b == 0) {
                break;
            }
            n += p.zero(at + 28..at + 32)?;
        }
    }
    ctx.change(PassId::PeDirTimestamps, "directory timestamps zeroed", n);
    Ok(())
}

/// The timestamp at offset 4 of a directory (export, load config) that holds it, when the file
/// backs it.
fn stamp_field(pe: &Pe, d: &[u8], dir: usize) -> Option<Range<usize>> {
    let (_, rva, _) = pe.dir(d, dir).filter(|&(_, _, size)| size >= 8)?;
    let off = pe.rva_to_off(rva, 8)?;
    Some(off + 4..off + 8)
}
