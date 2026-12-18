//! The debug directory: CodeView (PDB path), POGO, VC feature, REPRO and CET entries.

use std::ops::Range;

use super::parse::{DEBUG_ENTRY_SIZE, DIR_DEBUG, Pe, entries};
use crate::bytes::span;
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;

const DEBUG_TYPE_EX_DLLCHARACTERISTICS: u32 = 20;

pub(super) fn debug_directory(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    if !ctx.on(PassId::PeDebugDirectory) && !ctx.on(PassId::PeCetDebugEntry) {
        return Ok(());
    }
    let Some((dir_at, rva, size)) = pe.dir(p.bytes(), DIR_DEBUG) else {
        return Ok(());
    };
    let Some(off) = pe.rva_to_off(rva, size) else {
        ctx.skip(
            PassId::PeDebugDirectory,
            "debug directory is not backed by file data",
        );
        return Ok(());
    };
    let entries = entries(off..off + size as usize, DEBUG_ENTRY_SIZE);
    let count = entries.len();
    // Kept entries with their payloads; removed ones with the pass that removes them.
    let mut kept: Vec<(Vec<u8>, Range<usize>)> = Vec::new();
    let mut removed: Vec<(PassId, u32, Range<usize>)> = Vec::new();
    for at in entries {
        let entry = p.get(at, DEBUG_ENTRY_SIZE)?.to_vec();
        let ty = p.u32(at + 12)?;
        let (len, addr, ptr) = (p.u32(at + 16)?, p.u32(at + 20)?, p.u32(at + 24)?);
        // No loader reads the file pointer, and tools that lay a file out again leave it
        // stale (llvm-objcopy and GNU ld recompute it from the address). A payload that is
        // loaded is zeroed only where both agree, and only in a section (the headers hold no
        // debug data). One that is not loaded (address 0) is found through the file pointer
        // alone, and is not zeroed here: what lies after the image belongs to the passes that
        // rebuild it (pe.overlay, pe.coff-symbols, pe.authenticode), and everything else is
        // headers or section data.
        let trusted =
            addr >= pe.size_of_headers.max(1) && pe.rva_to_off(addr, len) == Some(ptr as usize);
        let file_range = span(ptr.into(), len.into(), p.len());
        let payload = if trusted { file_range.clone() } else { 0..0 };
        let pass = if ty == DEBUG_TYPE_EX_DLLCHARACTERISTICS {
            PassId::PeCetDebugEntry
        } else {
            PassId::PeDebugDirectory
        };
        if ctx.on(pass) {
            let why = if trusted || len == 0 || ptr == 0 {
                None
            } else if addr == 0 {
                (!removed_with_the_tail(pe, p.bytes(), ctx, &file_range)).then_some(
                    "it is not loaded, and the pass leaves what its file pointer leads to (headers, section data, the certificate table, or data after the image that stays)",
                )
            } else if addr < pe.size_of_headers {
                Some("its address lies in the headers, which hold no debug data; left as it is")
            } else {
                Some(
                    "its file pointer does not match its address, so it may point at other data; left as it is",
                )
            };
            if let Some(why) = why {
                ctx.residue(
                    format!("payload of the {} debug entry", debug_type_name(ty)),
                    why,
                );
            }
            removed.push((pass, ty, payload));
        } else {
            kept.push((entry, payload));
        }
    }
    if removed.is_empty() {
        return Ok(());
    }
    // Payloads, unless a kept entry shares them.
    for (pass, ty, r) in &removed {
        let mut n = 0;
        if r.start > 0
            && r.start < r.end
            && !kept.iter().any(|(_, k)| k.start < r.end && r.start < k.end)
        {
            n = p.zero(r.clone())?;
        }
        ctx.change(
            *pass,
            format!("removed {} debug entry", debug_type_name(*ty)),
            n + DEBUG_ENTRY_SIZE,
        );
    }
    let mut table: Vec<u8> = kept.iter().flat_map(|(e, _)| e.iter().copied()).collect();
    table.resize(count * DEBUG_ENTRY_SIZE, 0);
    p.overwrite(off, &table)?;
    let new_size = (kept.len() * DEBUG_ENTRY_SIZE) as u32;
    let new_rva = if kept.is_empty() { 0 } else { rva };
    p.overwrite(
        dir_at,
        &[new_rva.to_le_bytes(), new_size.to_le_bytes()].concat(),
    )?;
    Ok(())
}

/// Whether rebuilding the data after the image removes `r` (data that is not loaded): the
/// symbol table with pe.coff-symbols, or overlay data with pe.overlay.
fn removed_with_the_tail(pe: &Pe, d: &[u8], ctx: &Ctx, r: &Range<usize>) -> bool {
    let overlaps = |o: &Range<usize>| o.start < r.end && r.start < o.end;
    if r.start < pe.image_end() || pe.cert(d).is_some_and(|(_, c)| overlaps(&c)) {
        return false;
    }
    match pe.symtab(d) {
        Some(s) if s.start <= r.start && r.end <= s.end => {
            s.start >= pe.image_end() && ctx.on(PassId::PeCoffSymbols)
        }
        Some(s) if overlaps(&s) => false,
        _ => ctx.on(PassId::PeOverlay),
    }
}

fn debug_type_name(ty: u32) -> String {
    match ty {
        1 => "COFF".into(),
        2 => "CodeView (PDB path and GUID)".into(),
        3 => "FPO".into(),
        4 => "MISC".into(),
        9 => "BORLAND".into(),
        12 => "VC_FEATURE".into(),
        13 => "POGO".into(),
        14 => "ILTCG".into(),
        16 => "REPRO".into(),
        17 => "embedded PDB".into(),
        19 => "PDB checksum".into(),
        20 => "EX_DLLCHARACTERISTICS (CET)".into(),
        t => format!("type {t}"),
    }
}
