//! Everything after the loaded image: COFF symbols, trailing MinGW debug sections, the overlay
//! and the certificate table.
//!
//! [`TailPlan::new`] decides from the parsed headers and the configuration what goes, what is
//! zeroed and where every kept piece lands; [`TailPlan::apply`] carries that out without further
//! decisions.

use std::ops::Range;

use super::parse::{Pe, SCN_MEM_DISCARDABLE, Section, coff_hdr, opt_hdr};

const FILE_LINE_NUMS_STRIPPED: u16 = 0x0004;
const FILE_LOCAL_SYMS_STRIPPED: u16 = 0x0008;
const FILE_DEBUG_STRIPPED: u16 = 0x0200;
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

impl Piece {
    /// The pass that removes this piece, and how the removal is reported.
    fn removal(self) -> (PassId, &'static str) {
        match self {
            Piece::Symtab => (
                PassId::PeCoffSymbols,
                "removed COFF symbol and string tables",
            ),
            Piece::Cert => (
                PassId::PeAuthenticode,
                "removed the Authenticode certificate table",
            ),
            Piece::Overlay => (PassId::PeOverlay, "removed overlay data"),
        }
    }
}

/// One step of building the new tail, which starts at the end of the kept sections.
#[derive(Debug, PartialEq, Eq)]
enum Op {
    /// Copy these input bytes.
    Copy(Range<usize>),
    /// Alignment padding.
    Pad(usize),
    /// A removed piece; `fill` keeps its length as zeros so what follows keeps its offset.
    Drop {
        piece: Piece,
        len: usize,
        fill: bool,
    },
}

impl Op {
    /// The bytes this step writes to the new tail.
    fn out_len(&self) -> usize {
        match self {
            Op::Copy(r) => r.len(),
            Op::Pad(n) => *n,
            Op::Drop {
                len, fill: true, ..
            } => *len,
            Op::Drop { fill: false, .. } => 0,
        }
    }
}

/// The new layout after the kept sections.
#[derive(Debug)]
struct Layout {
    ops: Vec<Op>,
    /// The kept certificate table's new offset.
    cert_at: Option<usize>,
    /// The kept symbol table's new offset, when it moved.
    symtab_at: Option<usize>,
}

/// Everything the tail pass will do, decided before any byte changes.
#[derive(Debug)]
pub(super) struct TailPlan {
    /// End of the loaded image: the preserved prefix when nothing is rebuilt.
    image_end: usize,
    /// End of the kept sections' data: where the rebuilt tail starts.
    kept_end: usize,
    /// Sections kept, from the front of the table; the rest are removed.
    keep_count: usize,
    /// Kept debug sections whose data is zeroed in place.
    zero_sections: Vec<usize>,
    /// The symbol table when it lies inside the image and is zeroed there.
    zero_symtab: Option<Range<usize>>,
    /// The symbol table pointer leads into headers or loaded data, which stay as they are.
    symtab_in_data: bool,
    /// Clear PointerToSymbolTable and NumberOfSymbols.
    clear_symtab_ptr: bool,
    /// The security directory entry and whether the certificate table goes.
    cert_dir: Option<(usize, bool)>,
    /// The new tail; `None` when nothing after the image changes.
    layout: Option<Layout>,
    /// Non-zero overlay data that stays.
    kept_overlay: bool,
}

/// Whether the section's data is the COFF symbol table (MinGW puts it in a section).
fn holds_symtab(pe: &Pe, s: &Section) -> bool {
    pe.symtab_ptr != 0 && s.raw_size > 0 && s.raw_ptr == pe.symtab_ptr
}

/// DWARF, and the name and CRC of a separate debug file (`objcopy --add-gnu-debuglink`).
fn is_debug_section(name: &[u8]) -> bool {
    name.starts_with(b".debug") || name.starts_with(b".zdebug") || name == b".gnu_debuglink"
}

impl TailPlan {
    pub(super) fn new(pe: &Pe, data: &[u8], ctx: &Ctx) -> TailPlan {
        let len = data.len();
        let image_end = pe.image_end().min(len);
        let cert = pe.cert(data);
        let symtab = pe.symtab(data);
        let syms_on = ctx.on(PassId::PeCoffSymbols);
        let drop_cert = cert.is_some() && ctx.on(PassId::PeAuthenticode);
        let drop_overlay = ctx.on(PassId::PeOverlay);
        let drop_symtab = syms_on && symtab.is_some();

        let pieces = pieces(
            data,
            image_end,
            symtab.as_ref(),
            cert.as_ref().map(|c| &c.1),
        );
        // A kept overlay (installer payload) must keep its offset: such programs locate it by
        // absolute offsets or from the end of the last section. Nothing before it moves then.
        let keep_layout = !drop_overlay
            && pieces
                .iter()
                .any(|(r, k)| *k == Piece::Overlay && data[r.clone()].iter().any(|&b| b != 0));

        let (keep_count, zero_sections) = if syms_on {
            debug_sections(pe, data, keep_layout)
        } else {
            (pe.sections.len(), Vec::new())
        };
        let kept_end = pe.raw_end_of(keep_count).min(len);

        let symtab_in_image = symtab.as_ref().is_some_and(|s| s.start < image_end);
        // Cut together with a removed trailing section.
        let symtab_cut = symtab
            .as_ref()
            .is_some_and(|s| s.start >= kept_end && s.start < image_end);
        // The loader never reads PointerToSymbolTable: in place, only what lies in no section
        // but a debug section (or none at all, after the headers) is the symbol table.
        let symtab_in_data = symtab.as_ref().is_some_and(|r| {
            r.start < pe.size_of_headers as usize
                || pe.sections.iter().any(|s| {
                    let m = s.mapped(s.raw_size, len);
                    m.start < r.end
                        && r.start < m.end
                        && !is_debug_section(&s.name)
                        && !holds_symtab(pe, s)
                })
        });
        let zero_symtab = symtab
            .clone()
            .filter(|_| drop_symtab && symtab_in_image && !symtab_cut && !symtab_in_data);
        let rebuild = keep_count < pe.sections.len()
            || (drop_symtab && !symtab_in_image)
            || drop_cert
            || (drop_overlay && pieces.iter().any(|(_, k)| *k == Piece::Overlay));

        let keep = |kind: Piece| match kind {
            Piece::Symtab => !drop_symtab,
            Piece::Cert => !drop_cert,
            Piece::Overlay => !drop_overlay,
        };
        let layout = rebuild.then(|| {
            // With a kept overlay, removed pieces before the last kept one become zeros of the
            // same length instead of moving what follows.
            let last_kept = pieces.iter().rposition(|(_, k)| keep(*k));
            let mut ops = Vec::new();
            let (mut cert_at, mut symtab_at) = (None, None);
            let mut pos = kept_end;
            for (idx, (r, kind)) in pieces.iter().enumerate() {
                if !keep(*kind) {
                    let fill = keep_layout && last_kept.is_some_and(|l| idx < l);
                    if fill {
                        pos += r.len();
                    }
                    ops.push(Op::Drop {
                        piece: *kind,
                        len: r.len(),
                        fill,
                    });
                    continue;
                }
                if *kind == Piece::Cert {
                    let pad = align_up(pos as u64, 8) as usize - pos;
                    if pad > 0 {
                        ops.push(Op::Pad(pad));
                    }
                    pos += pad;
                    cert_at = Some(pos);
                } else if *kind == Piece::Symtab && pos != r.start {
                    symtab_at = Some(pos);
                }
                ops.push(Op::Copy(r.clone()));
                pos += r.len();
            }
            Layout {
                ops,
                cert_at,
                symtab_at,
            }
        });

        TailPlan {
            image_end,
            kept_end,
            keep_count,
            zero_sections,
            zero_symtab,
            symtab_in_data: drop_symtab && symtab_in_data,
            clear_symtab_ptr: drop_symtab,
            cert_dir: cert.map(|(at, _)| (at, drop_cert)),
            layout,
            kept_overlay: keep_layout,
        }
    }

    /// Carries out the plan. Returns the length of the prefix that kept its position.
    pub(super) fn apply(self, pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<usize> {
        // A held overlay is described where it was held (an installer's data).
        if self.kept_overlay && !ctx.held(PassId::PeOverlay) {
            ctx.kept(PassId::PeOverlay, "overlay data after the image", None);
        }
        if let Some((_, false)) = self.cert_dir {
            ctx.kept(
                PassId::PeAuthenticode,
                "Authenticode certificate table (signer and timestamp certificates)",
                None,
            );
        }
        for &i in &self.zero_sections {
            let s = &pe.sections[i];
            let n = p.zero(s.raw.clone())?;
            ctx.change(
                PassId::PeCoffSymbols,
                format!("zeroed {}", String::from_utf8_lossy(&s.name)),
                n,
            );
        }
        if let Some(r) = self.zero_symtab {
            let n = p.zero(r)?;
            ctx.change(PassId::PeCoffSymbols, "COFF symbol table zeroed", n);
        }
        if self.symtab_in_data {
            ctx.skip(
                PassId::PeCoffSymbols,
                "the COFF symbol table pointer leads into the headers or a loaded section; only the pointer is cleared",
            );
        }
        // What GNU strip and ld write for an image without symbols or debug sections.
        let mut stripped = 0u16;
        if self.clear_symtab_ptr {
            stripped |= FILE_LINE_NUMS_STRIPPED | FILE_LOCAL_SYMS_STRIPPED;
        }
        if self.keep_count < pe.sections.len() || !self.zero_sections.is_empty() {
            stripped |= FILE_DEBUG_STRIPPED;
        }
        if pe.characteristics & stripped != stripped {
            let at = pe.coff_field(coff_hdr::CHARACTERISTICS);
            let n = p.overwrite(at, &(pe.characteristics | stripped).to_le_bytes())?;
            ctx.change(
                PassId::PeCoffSymbols,
                "marked as stripped in the COFF characteristics",
                n,
            );
        }
        if self.clear_symtab_ptr {
            p.overwrite(pe.coff_field(coff_hdr::POINTER_TO_SYMBOL_TABLE), &[0; 8])?;
            // A long name (`/4`) is an offset into the string table that goes: it becomes its
            // first 8 bytes. Windows never reads section names, but a program reading its own
            // file may (Go's debug/pe refuses a name it cannot resolve).
            for s in &pe.sections[..self.keep_count] {
                if p.bytes()[s.hdr_at] == b'/' {
                    let mut short = [0u8; 8];
                    let n = s.name.len().min(8);
                    short[..n].copy_from_slice(&s.name[..n]);
                    p.overwrite(s.hdr_at, &short)?;
                }
            }
        }
        let Some(layout) = self.layout else {
            return Ok(self.image_end);
        };

        let kept_end = self.kept_end;
        if self.keep_count < pe.sections.len() {
            remove_sections(pe, p, ctx, self.keep_count, kept_end)?;
        }
        let mut out = Vec::with_capacity(layout.ops.iter().map(Op::out_len).sum());
        for op in &layout.ops {
            match op {
                Op::Copy(r) => out.extend_from_slice(&p.bytes()[r.clone()]),
                Op::Pad(n) => out.resize(out.len() + n, 0),
                Op::Drop { piece, len, fill } => {
                    if *fill {
                        out.resize(out.len() + len, 0);
                    }
                    let (pass, what) = piece.removal();
                    ctx.change(pass, what, *len);
                }
            }
        }
        if let Some(at) = layout.symtab_at {
            p.set_u32(pe.coff_field(coff_hdr::POINTER_TO_SYMBOL_TABLE), at as u32)?;
        }
        if let Some((dir_at, drop)) = self.cert_dir {
            if drop {
                p.overwrite(dir_at, &[0; 8])?;
            } else if let Some(at) = layout.cert_at {
                p.set_u32(dir_at, at as u32)?;
            }
        }
        p.replace_tail(kept_end, &out);
        Ok(kept_end)
    }
}

/// Splits everything from `image_end` to the end of `data` into pieces by kind. The zeros that
/// align the certificate table to 8 bytes belong to no piece: the new layout aligns it again.
fn pieces(
    data: &[u8],
    image_end: usize,
    symtab: Option<&Range<usize>>,
    cert: Option<&Range<usize>>,
) -> Vec<(Range<usize>, Piece)> {
    let len = data.len();
    let mut marks: Vec<(usize, Piece)> = vec![(image_end, Piece::Overlay)];
    for (r, kind) in [(symtab, Piece::Symtab), (cert, Piece::Cert)] {
        if let Some(r) = r.filter(|r| r.start >= image_end && !r.is_empty()) {
            marks.push((r.start, kind));
            marks.push((r.end, Piece::Overlay));
        }
    }
    // Where one piece ends and the next starts, the end (an overlay mark) comes first, so the
    // piece that starts there runs to its own end.
    marks.sort_by_key(|m| (m.0, m.1 != Piece::Overlay));
    let mut pieces = Vec::new();
    for (k, &(start, kind)) in marks.iter().enumerate() {
        let end = marks.get(k + 1).map(|m| m.0).unwrap_or(len).min(len);
        let cert_padding = kind == Piece::Overlay
            && end - start < 8
            && marks.get(k + 1).is_some_and(|m| m.1 == Piece::Cert)
            && data[start..end].iter().all(|&b| b == 0);
        if start < end && !cert_padding {
            pieces.push((start..end, kind));
        }
    }
    pieces
}

/// How many sections stay (trailing debug sections can be cut) and which kept debug sections
/// are zeroed in place instead.
fn debug_sections(pe: &Pe, data: &[u8], keep_layout: bool) -> (usize, Vec<usize>) {
    let mut keep_count = pe.sections.len();
    let mut by_va: Vec<usize> = (0..pe.sections.len()).collect();
    by_va.sort_by_key(|&i| pe.sections[i].va);
    let dirs: Vec<(u32, u32)> = pe.rva_dirs(data).collect();
    // Must be the last sections both in the table and by address, and hold no directory.
    while !keep_layout && keep_count > 0 {
        let s = &pe.sections[keep_count - 1];
        let last_by_va = *by_va.last().unwrap() == keep_count - 1;
        let holds_dir = dirs.iter().any(|&(r, _)| r >= s.va && r < s.mem_end());
        if (is_debug_section(&s.name) || holds_symtab(pe, s))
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
    let zeroed = pe
        .sections
        .iter()
        .enumerate()
        .take(keep_count)
        .filter(|(_, s)| {
            // As for cutting: discardable, and holding no directory.
            (is_debug_section(&s.name) || (keep_layout && holds_symtab(pe, s)))
                && s.raw_size > 0
                && s.chars & SCN_MEM_DISCARDABLE != 0
                && !dirs.iter().any(|&(r, _)| r >= s.va && r < s.mem_end())
        })
        .map(|(i, _)| i)
        .collect();
    (keep_count, zeroed)
}

/// Removes the section headers from `keep_count` on and updates the section count and image size.
fn remove_sections(
    pe: &Pe,
    p: &mut Patcher,
    ctx: &mut Ctx,
    keep_count: usize,
    kept_end: usize,
) -> Result<()> {
    for s in &pe.sections[keep_count..] {
        ctx.change(
            PassId::PeCoffSymbols,
            format!("removed {}", String::from_utf8_lossy(&s.name)),
            s.raw_size as usize,
        );
        p.zero(s.hdr_at..s.hdr_at + 40)?;
        if s.raw.start < kept_end {
            p.zero(s.raw.start..s.raw.end.min(kept_end))?;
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
    let size_of_image = align_up(u64::from(mem_end), u64::from(pe.section_alignment.max(1))) as u32;
    p.set_u32(pe.opt_field(opt_hdr::SIZE_OF_IMAGE), size_of_image)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Piece, pieces};

    #[test]
    fn pieces_split_the_tail_by_kind() {
        // Image ends at 100; symbol table 100..150, gap, certificate 160..200, then overlay.
        let p = pieces(&[0; 220], 100, Some(&(100..150)), Some(&(160..200)));
        assert_eq!(
            p,
            vec![
                (100..150, Piece::Symtab),
                (150..160, Piece::Overlay),
                (160..200, Piece::Cert),
                (200..220, Piece::Overlay),
            ]
        );
        // A piece that starts where another ends, in either order.
        assert_eq!(
            pieces(&[0; 220], 100, Some(&(150..200)), Some(&(100..150))),
            vec![
                (100..150, Piece::Cert),
                (150..200, Piece::Symtab),
                (200..220, Piece::Overlay),
            ]
        );
        assert_eq!(
            pieces(&[0; 220], 100, Some(&(100..150)), Some(&(150..200))),
            vec![
                (100..150, Piece::Symtab),
                (150..200, Piece::Cert),
                (200..220, Piece::Overlay),
            ]
        );
        // An empty certificate table (an offset with size 0) is no piece: the overlay around it
        // stays overlay.
        assert_eq!(
            pieces(&[1; 220], 100, None, Some(&(150..150))),
            vec![(100..220, Piece::Overlay)]
        );
        // A symbol table inside the image is not a tail piece.
        assert_eq!(
            pieces(&[0; 120], 100, Some(&(50..80)), None),
            vec![(100..120, Piece::Overlay)]
        );
        // Zeros that only align the certificate table are not overlay data; anything else is.
        let mut data = [0; 140];
        assert_eq!(
            pieces(&data, 98, None, Some(&(104..140))),
            vec![(104..140, Piece::Cert)]
        );
        data[100] = 1;
        assert_eq!(
            pieces(&data, 98, None, Some(&(104..140)))[0],
            (98..104, Piece::Overlay)
        );
    }
}
