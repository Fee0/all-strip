//! Everything after the loaded image: COFF symbols, trailing MinGW debug sections, the overlay
//! and the certificate table.

use std::ops::Range;

use super::parse::{DIR_SECURITY, Pe, SCN_MEM_DISCARDABLE, coff_hdr, opt_hdr};
use crate::bytes::align_up;
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;

/// What lies after the loaded image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Piece {
    /// Appended data (installer payloads, debug data).
    Overlay,
    /// The COFF symbol and string tables.
    Symtab,
    /// The Authenticode certificate table.
    Cert,
}

fn is_debug_section(name: &[u8]) -> bool {
    name.starts_with(b".debug") || name.starts_with(b".zdebug")
}

/// COFF symbols, MinGW debug sections, overlay and certificate table.
pub(super) fn tail(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<usize> {
    let len = p.len();
    let image_end = pe.image_end().min(len);
    let cert = pe
        .dir(p.bytes(), DIR_SECURITY)
        .map(|(at, off, size)| (at, off as usize..(off as usize + size as usize).min(len)));

    // COFF symbol and string table.
    let symtab = if pe.symtab_ptr != 0 {
        let start = pe.symtab_ptr as usize;
        let strtab = start + pe.nsyms as usize * 18;
        let strsize = p.u32(strtab).map(|s| s as usize).unwrap_or(0);
        Some(start..(strtab + strsize.max(4)).min(len))
    } else {
        None
    };
    let syms_on = ctx.on(PassId::PeCoffSymbols);

    // Classify everything after the image.
    let drop_cert = cert.is_some() && ctx.on(PassId::PeAuthenticode);
    let drop_overlay = ctx.on(PassId::PeOverlay);
    let mut pieces: Vec<(Range<usize>, Piece)> = Vec::new(); // (range, kind)
    let mut marks: Vec<(usize, Piece)> = vec![(image_end, Piece::Overlay)];
    if let Some(s) = &symtab {
        if s.start >= image_end {
            marks.push((s.start, Piece::Symtab));
            marks.push((s.end, Piece::Overlay));
        }
    }
    if let Some((_, c)) = &cert {
        if c.start >= image_end {
            marks.push((c.start, Piece::Cert));
            marks.push((c.end, Piece::Overlay));
        }
    }
    marks.sort_by_key(|m| m.0);
    for (k, &(start, kind)) in marks.iter().enumerate() {
        let end = marks.get(k + 1).map(|m| m.0).unwrap_or(len).min(len);
        if start < end {
            pieces.push((start..end, kind));
        }
    }
    let has_overlay = pieces
        .iter()
        .any(|(r, k)| *k == Piece::Overlay && p.bytes()[r.clone()].iter().any(|&b| b != 0));
    // A kept overlay (installer payload) must keep its offset: such programs locate it by
    // absolute offsets or from the end of the last section. Nothing before it moves then.
    let keep_layout = has_overlay && !drop_overlay;

    // Trailing debug sections can be cut; others are zeroed in place.
    let mut keep_count = pe.sections.len();
    let mut zeroed_debug: Vec<usize> = Vec::new();
    if syms_on {
        let mut by_va: Vec<usize> = (0..pe.sections.len()).collect();
        by_va.sort_by_key(|&i| pe.sections[i].va);
        let dirs: Vec<(u32, u32)> = (0..pe.ndirs)
            .filter_map(|i| pe.dir(p.bytes(), i))
            .map(|(_, r, s)| (r, s))
            .collect();
        // Must be the last sections both in the table and by address, and hold no directory.
        while !keep_layout && keep_count > 0 {
            let s = &pe.sections[keep_count - 1];
            let last_by_va = *by_va.last().unwrap() == keep_count - 1;
            let holds_dir = dirs.iter().any(|&(r, _)| r >= s.va && r < s.mem_end());
            let holds_symtab = pe.symtab_ptr != 0 && s.raw_size > 0 && s.raw_ptr == pe.symtab_ptr;
            if (is_debug_section(&s.name) || holds_symtab)
                && s.chars & SCN_MEM_DISCARDABLE != 0
                && last_by_va
                && !holds_dir
            {
                by_va.pop();
                keep_count -= 1;
            } else {
                break;
            }
        }
        for (i, s) in pe.sections.iter().enumerate().take(keep_count) {
            let holds_symtab = pe.symtab_ptr != 0 && s.raw_ptr == pe.symtab_ptr;
            if (is_debug_section(&s.name) || (keep_layout && holds_symtab)) && s.raw_size > 0 {
                zeroed_debug.push(i);
            }
        }
    }
    let kept_end = pe.sections[..keep_count]
        .iter()
        .map(|s| s.raw_end())
        .max()
        .unwrap_or(0)
        .max(pe.size_of_headers as usize)
        .min(len);

    for &i in &zeroed_debug {
        let s = &pe.sections[i];
        let n = p.zero(s.raw_ptr as usize..s.raw_end().min(len))?;
        ctx.change(
            PassId::PeCoffSymbols,
            format!("zeroed {}", String::from_utf8_lossy(&s.name)),
            n,
        );
    }

    let removed_sections = keep_count < pe.sections.len();
    let symtab_in_image = symtab.as_ref().is_some_and(|s| s.start < image_end);
    // Cut together with a removed trailing section.
    let symtab_cut = symtab
        .as_ref()
        .is_some_and(|s| s.start >= kept_end && s.start < image_end);
    let drop_symtab = syms_on && symtab.is_some();
    let any = removed_sections
        || (drop_symtab && !symtab_in_image)
        || drop_cert
        || (drop_overlay && pieces.iter().any(|(_, k)| *k == Piece::Overlay));
    if drop_symtab && symtab_in_image && !symtab_cut {
        let r = symtab.clone().unwrap();
        let n = p.zero(r)?;
        ctx.change(PassId::PeCoffSymbols, "COFF symbol table zeroed", n);
    }
    if drop_symtab {
        p.overwrite(pe.coff_field(coff_hdr::POINTER_TO_SYMBOL_TABLE), &[0; 8])?;
    }
    if !any {
        if has_overlay && !drop_overlay {
            ctx.residue(
                "overlay data after the image",
                "kept (enable pe.overlay to remove)",
            );
        }
        return Ok(image_end);
    }

    // Header updates for removed trailing sections.
    if removed_sections {
        for s in &pe.sections[keep_count..] {
            ctx.change(
                PassId::PeCoffSymbols,
                format!("removed {}", String::from_utf8_lossy(&s.name)),
                s.raw_size as usize,
            );
            p.zero(s.hdr_at..s.hdr_at + 40)?;
            if s.raw_size > 0 && (s.raw_ptr as usize) < kept_end {
                p.zero(s.raw_ptr as usize..s.raw_end().min(kept_end))?;
            }
        }
        p.set_u16(
            pe.coff_field(coff_hdr::NUMBER_OF_SECTIONS),
            keep_count as u16,
        )?;
        let mem_end = pe.sections[..keep_count]
            .iter()
            .map(|s| s.mem_end())
            .max()
            .unwrap_or(0);
        let size_of_image =
            align_up(u64::from(mem_end), u64::from(pe.section_alignment.max(1))) as u32;
        p.set_u32(pe.opt_field(opt_hdr::SIZE_OF_IMAGE), size_of_image)?;
    }

    let mut out = p.bytes()[..kept_end].to_vec();
    let mut new_cert_at = None;
    let keep = |kind: &Piece| match kind {
        Piece::Symtab => !drop_symtab,
        Piece::Cert => !drop_cert,
        _ => !drop_overlay,
    };
    // With a kept overlay, removed pieces before the last kept one become zeros of the same
    // length instead of moving what follows.
    let last_kept = pieces.iter().rposition(|(_, k)| keep(k));
    for (idx, (r, kind)) in pieces.iter().enumerate() {
        if !keep(kind) {
            if keep_layout && last_kept.is_some_and(|l| idx < l) {
                out.resize(out.len() + r.len(), 0);
            }
            let what = match *kind {
                Piece::Symtab => (
                    PassId::PeCoffSymbols,
                    "removed COFF symbol and string tables",
                ),
                Piece::Cert => (
                    PassId::PeAuthenticode,
                    "removed the Authenticode certificate table",
                ),
                _ => (PassId::PeOverlay, "removed overlay data"),
            };
            ctx.change(what.0, what.1, r.len());
            continue;
        }
        if *kind == Piece::Cert {
            out.resize(align_up(out.len() as u64, 8) as usize, 0);
            new_cert_at = Some(out.len());
        } else if *kind == Piece::Symtab && out.len() != r.start {
            p.set_u32(
                pe.coff_field(coff_hdr::POINTER_TO_SYMBOL_TABLE),
                out.len() as u32,
            )?;
        }
        out.extend_from_slice(&p.bytes()[r.clone()]);
    }
    if let Some((dir_at, _)) = &cert {
        if drop_cert {
            p.overwrite(*dir_at, &[0; 8])?;
        } else if let Some(at) = new_cert_at {
            p.set_u32(*dir_at, at as u32)?;
        }
    }
    p.replace_tail(kept_end, &out[kept_end..]);
    Ok(kept_end)
}
