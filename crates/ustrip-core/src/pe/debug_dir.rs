//! The debug directory: CodeView (PDB path), POGO, VC feature, REPRO and CET entries.

use std::ops::Range;

use super::parse::{DIR_DEBUG, Pe};
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;

const DEBUG_TYPE_EX_DLLCHARACTERISTICS: u32 = 20;

pub(super) fn debug_directory(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    let (dbg_on, cet_on) = (
        ctx.on(PassId::PeDebugDirectory),
        ctx.on(PassId::PeCetDebugEntry),
    );
    if !dbg_on && !cet_on {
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
    let count = size as usize / 28;
    let mut kept: Vec<Vec<u8>> = Vec::new();
    let mut removed: Vec<(u32, Range<usize>)> = Vec::new();
    for i in 0..count {
        let at = off + i * 28;
        let entry = p.get(at, 28)?.to_vec();
        let ty = p.u32(at + 12)?;
        let data_size = p.u32(at + 16)? as usize;
        let ptr = p.u32(at + 24)? as usize;
        let remove = if ty == DEBUG_TYPE_EX_DLLCHARACTERISTICS {
            cet_on
        } else {
            dbg_on
        };
        if remove {
            removed.push((ty, ptr..(ptr + data_size).min(p.len())));
        } else {
            kept.push(entry);
        }
    }
    if removed.is_empty() {
        return Ok(());
    }
    // Payloads, unless a kept entry shares them.
    let kept_payloads: Vec<Range<usize>> = kept
        .iter()
        .map(|e| {
            let ptr = u32::from_le_bytes(e[24..28].try_into().unwrap()) as usize;
            ptr..ptr + u32::from_le_bytes(e[16..20].try_into().unwrap()) as usize
        })
        .collect();
    for (ty, r) in &removed {
        let pass = if *ty == DEBUG_TYPE_EX_DLLCHARACTERISTICS {
            PassId::PeCetDebugEntry
        } else {
            PassId::PeDebugDirectory
        };
        let mut n = 0;
        if r.start > 0
            && r.start < r.end
            && !kept_payloads
                .iter()
                .any(|k| k.start < r.end && r.start < k.end)
        {
            n = p.zero(r.clone())?;
        }
        ctx.change(
            pass,
            format!("removed {} debug entry", debug_type_name(*ty)),
            n + 28,
        );
    }
    let mut table: Vec<u8> = kept.concat();
    table.resize(count * 28, 0);
    p.overwrite(off, &table)?;
    let new_size = (kept.len() * 28) as u32;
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
