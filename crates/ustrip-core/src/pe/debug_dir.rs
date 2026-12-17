//! The debug directory: CodeView (PDB path), POGO, VC feature, REPRO and CET entries.

use std::ops::Range;

use super::parse::{DEBUG_ENTRY_SIZE, DIR_DEBUG, Pe};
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
    let count = size as usize / DEBUG_ENTRY_SIZE;
    // Kept entries with their payloads; removed ones with the pass that removes them.
    let mut kept: Vec<(Vec<u8>, Range<usize>)> = Vec::new();
    let mut removed: Vec<(PassId, u32, Range<usize>)> = Vec::new();
    for i in 0..count {
        let at = off + i * DEBUG_ENTRY_SIZE;
        let entry = p.get(at, DEBUG_ENTRY_SIZE)?.to_vec();
        let ty = p.u32(at + 12)?;
        let data_size = p.u32(at + 16)? as usize;
        let ptr = p.u32(at + 24)? as usize;
        let pass = if ty == DEBUG_TYPE_EX_DLLCHARACTERISTICS {
            PassId::PeCetDebugEntry
        } else {
            PassId::PeDebugDirectory
        };
        if ctx.on(pass) {
            removed.push((pass, ty, ptr..(ptr + data_size).min(p.len())));
        } else {
            kept.push((entry, ptr..ptr + data_size));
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
