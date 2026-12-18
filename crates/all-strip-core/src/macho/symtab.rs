//! Symbol table rebuild: STABs, local symbols and (in executables) exported symbols.
//!
//! The nlist array, indirect symbol table and string table are rewritten inside the space they
//! already occupy, so nothing else in __LINKEDIT moves. Symbol indices are remapped in
//! LC_DYSYMTAB, the indirect symbol table and external relocations.

use std::collections::{HashMap, HashSet};

use super::parse::{LC_DYSYMTAB, LC_SYMTAB, MH_EXECUTE, MachO, Segment};
use crate::bytes::{Endian, align_up, cstr};
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;
use crate::report::count;

const N_STAB: u8 = 0xe0;
const N_TYPE: u8 = 0x0e;
const N_INDR: u8 = 0x0a;
const REFERENCED_DYNAMICALLY: u16 = 0x10;
const N_WEAK_DEF: u16 = 0x80;
const INDIRECT_SYMBOL_LOCAL: u32 = 0x8000_0000;
const INDIRECT_SYMBOL_ABS: u32 = 0x4000_0000;

fn dy(m: &MachO, di: usize, k: usize) -> u32 {
    m.get32(di, 8 + 4 * k)
}

/// The symbol `v` of an indirect symbol table entry refers to, unless it is local or absolute.
fn indirect_symbol(v: u32, nsyms: usize) -> Option<usize> {
    (v & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS) == 0 && (v as usize) < nsyms)
        .then_some(v as usize)
}

/// The symbol an external relocation's second word refers to, when it is symbol-relative.
fn reloc_symbol(w: u32, nsyms: usize) -> Option<usize> {
    let idx = (w & 0xff_ffff) as usize;
    ((w >> 27) & 1 == 1 && idx < nsyms).then_some(idx)
}

/// Rebuilds the symbol table. Returns the names of external symbols still defined when
/// exported symbols are being removed (for trimming the export trie).
pub(super) fn run(
    m: &mut MachO,
    p: &mut Patcher,
    ctx: &mut Ctx,
    segs: &[Segment],
) -> Result<Option<HashSet<Vec<u8>>>> {
    let stabs = ctx.on(PassId::MachoStabs);
    let locals = ctx.on(PassId::MachoLocalSymbols);
    let exports = ctx.on(PassId::MachoExportedSymbols) && m.filetype == MH_EXECUTE;
    if ctx.on(PassId::MachoExportedSymbols) && m.filetype != MH_EXECUTE {
        ctx.skip(
            PassId::MachoExportedSymbols,
            "only executables; a library's exports are its interface",
        );
    }
    if !(stabs || locals || exports) {
        return Ok(None);
    }
    let (Some(si), Some(di)) = (m.find(LC_SYMTAB), m.find(LC_DYSYMTAB)) else {
        return Ok(None);
    };
    let symoff = m.get32(si, 8) as usize;
    let nsyms = m.get32(si, 12) as usize;
    let stroff = m.get32(si, 16) as usize;
    let strsize = m.get32(si, 20) as usize;
    if nsyms == 0 {
        return Ok(None);
    }
    let decline = |ctx: &mut Ctx, why: &str| {
        for (on, id) in [
            (stabs, PassId::MachoStabs),
            (locals, PassId::MachoLocalSymbols),
            (exports, PassId::MachoExportedSymbols),
        ] {
            if on {
                ctx.skip(id, why.to_string());
            }
        }
    };
    if dy(m, di, 7) != 0 || dy(m, di, 9) != 0 || dy(m, di, 11) != 0 {
        decline(
            ctx,
            "old-style dylib tables (TOC, module table) reference symbol indices",
        );
        return Ok(None);
    }
    if segs
        .iter()
        .flat_map(|s| s.sections.iter())
        .any(|s| s.nreloc > 0)
    {
        decline(ctx, "section relocations reference symbol indices");
        return Ok(None);
    }
    let nextrel = dy(m, di, 15) as usize;
    if nextrel > 0 && p.endian() == Endian::Big {
        decline(ctx, "big-endian external relocations are not supported");
        return Ok(None);
    }
    let esz = if m.wide { 16 } else { 12 };
    let e = p.endian();
    // Borrowed: every read is done before the first write below.
    let syms = p.get(symoff, nsyms * esz)?;
    let strtab = p.get(stroff, strsize)?;
    let strx = |i: usize| e.u32(syms, i * esz).unwrap_or(0) as usize;
    let ntype = |i: usize| syms[i * esz + 4];
    let ndesc = |i: usize| e.u16(syms, i * esz + 6).unwrap_or(0);
    let string = |off: usize| -> &[u8] {
        if off == 0 {
            b""
        } else {
            cstr(strtab, off, strtab.len()).unwrap_or(b"")
        }
    };
    let name = |i: usize| string(strx(i));
    // An N_INDR symbol's value is the string offset of the symbol it stands for.
    let indr = |i: usize| ntype(i) & N_STAB == 0 && ntype(i) & N_TYPE == N_INDR;
    let value = |i: usize| e.word(syms, i * esz + 8, m.wide).unwrap_or(0) as usize;
    // The end of the last string a symbol names. Anything after it is not a name: PyInstaller
    // stores its archive there (it extends the string table over it so that codesign accepts
    // the file), and it stays byte for byte.
    let used_end = (0..nsyms)
        .flat_map(|i| [Some(strx(i)), indr(i).then(|| value(i))])
        .flatten()
        .filter(|&off| off != 0 && off < strsize)
        .map(|off| off + string(off).len() + 1)
        .max()
        .unwrap_or(0)
        .min(strsize);

    // Symbols the loader or other tables point at by index.
    let mut referenced = vec![false; nsyms];
    let (indoff, nind) = (dy(m, di, 12) as usize, dy(m, di, 13) as usize);
    let indirect: Vec<u32> = (0..nind)
        .map(|k| e.u32(p.bytes(), indoff + 4 * k))
        .collect::<Result<_>>()?;
    for &v in &indirect {
        if let Some(i) = indirect_symbol(v, nsyms) {
            referenced[i] = true;
        }
    }
    let extreloff = dy(m, di, 14) as usize;
    for k in 0..nextrel {
        if let Some(i) = reloc_symbol(p.u32(extreloff + 8 * k + 4)?, nsyms) {
            referenced[i] = true;
        }
    }

    let range = |a: u32, n: u32| a as usize..(a as usize + n as usize).min(nsyms);
    let (lr, er) = (
        range(dy(m, di, 0), dy(m, di, 1)),
        range(dy(m, di, 2), dy(m, di, 3)),
    );
    let mut keep = vec![true; nsyms];
    let (mut n_stabs, mut n_locals, mut n_exports) = (0usize, 0usize, 0usize);
    for i in 0..nsyms {
        if referenced[i] || ndesc(i) & REFERENCED_DYNAMICALLY != 0 {
            continue;
        }
        if lr.contains(&i) {
            if ntype(i) & N_STAB != 0 {
                if stabs {
                    keep[i] = false;
                    n_stabs += 1;
                }
            } else if locals {
                keep[i] = false;
                n_locals += 1;
            }
        } else if er.contains(&i)
            && exports
            && ndesc(i) & N_WEAK_DEF == 0
            && name(i) != b"__mh_execute_header"
        {
            // Weak definitions are coalesced across images through the export trie.
            keep[i] = false;
            n_exports += 1;
        }
    }
    let kept_exports = exports.then(|| {
        er.clone()
            .filter(|&i| keep[i])
            .map(|i| name(i).to_vec())
            .collect()
    });
    if n_stabs + n_locals + n_exports == 0 {
        return Ok(kept_exports);
    }

    // New symbol and string tables.
    let mut map = vec![u32::MAX; nsyms];
    let mut new_syms = Vec::new();
    let mut new_str: Vec<u8> = if strtab.first() == Some(&b' ') {
        vec![b' ', 0]
    } else {
        vec![0]
    };
    let mut offsets: HashMap<&[u8], u32> = HashMap::new();
    let mut intern = |s, new_str: &mut Vec<u8>| -> u32 {
        *offsets.entry(s).or_insert_with(|| {
            let o = new_str.len() as u32;
            new_str.extend_from_slice(s);
            new_str.push(0);
            o
        })
    };
    for i in (0..nsyms).filter(|&i| keep[i]) {
        map[i] = (new_syms.len() / esz) as u32;
        let off = if strx(i) == 0 {
            0
        } else {
            intern(name(i), &mut new_str)
        };
        let at = new_syms.len();
        new_syms.extend_from_slice(&syms[i * esz..(i + 1) * esz]);
        new_syms[at..at + 4].copy_from_slice(&e.bytes_u32(off));
        if indr(i) && value(i) != 0 {
            let v = intern(string(value(i)), &mut new_str);
            if m.wide {
                new_syms[at + 8..at + 16].copy_from_slice(&e.bytes_u64(u64::from(v)));
            } else {
                new_syms[at + 8..at + 12].copy_from_slice(&e.bytes_u32(v));
            }
        }
    }
    let new_n = new_syms.len() / esz;
    if new_str.len() > used_end {
        decline(ctx, "the rebuilt string table would not fit");
        return Ok(None);
    }
    if strtab[used_end..].iter().any(|&b| b != 0) {
        ctx.residue(
            format!(
                "{} bytes after the last symbol name in the string table",
                strsize - used_end
            ),
            "not symbol names (PyInstaller keeps its archive there); left as they are",
        );
    }
    let new_ind: Vec<u8> = indirect
        .iter()
        .flat_map(|&v| e.bytes_u32(indirect_symbol(v, nsyms).map_or(v, |i| map[i])))
        .collect();

    // Compact symtab, indirect table and strings inside their old span when nothing else lives
    // there. The string table keeps its end, and the bytes after the last name stay.
    let region = symoff..stroff + used_end;
    let others_inside = m
        .linkedit_ranges()
        .into_iter()
        .filter(|(w, _)| !matches!(*w, "symbols" | "strings" | "indirect symbols"))
        .any(|(_, r)| r.start < region.end && region.start < r.end);
    let ind_between = nind == 0 || (indoff >= symoff + nsyms * esz && indoff + 4 * nind <= stroff);
    let ind_at = symoff + new_syms.len();
    let str_at = align_up((ind_at + new_ind.len()) as u64, m.w() as u64) as usize;
    if !others_inside
        && ind_between
        && stroff >= symoff + nsyms * esz
        && str_at + new_str.len() <= region.end
    {
        let mut out = new_syms;
        out.extend_from_slice(&new_ind);
        out.resize(str_at - symoff, 0);
        out.extend_from_slice(&new_str);
        out.resize(region.len(), 0);
        p.overwrite(symoff, &out)?;
        m.set32(si, 16, str_at as u32);
        m.set32(si, 20, (stroff + strsize - str_at) as u32);
        if nind > 0 {
            m.set32(di, 8 + 4 * 12, ind_at as u32);
        }
    } else {
        let mut syms_out = new_syms;
        syms_out.resize(nsyms * esz, 0);
        p.overwrite(symoff, &syms_out)?;
        let mut str_out = new_str;
        str_out.resize(used_end, 0);
        p.overwrite(stroff, &str_out)?;
        if nind > 0 {
            p.overwrite(indoff, &new_ind)?;
        }
    }
    m.set32(si, 12, new_n as u32);
    for k in 0..nextrel {
        let at = extreloff + 8 * k + 4;
        let w = p.u32(at)?;
        if let Some(i) = reloc_symbol(w, nsyms) {
            p.set_u32(at, (w & !0xff_ffff) | map[i])?;
        }
    }
    // Group boundaries: the number of kept symbols before each old boundary.
    let rank = |k: usize| keep[..k.min(nsyms)].iter().filter(|&&b| b).count() as u32;
    for (start, count) in [(0usize, 1usize), (2, 3), (4, 5)] {
        let a = dy(m, di, start) as usize;
        let b = a + dy(m, di, count) as usize;
        let (na, nb) = (rank(a), rank(b));
        m.set32(di, 8 + 4 * start, na);
        m.set32(di, 8 + 4 * count, nb - na);
    }

    ctx.change(
        PassId::MachoStabs,
        format!(
            "removed {} (debug map)",
            count(n_stabs, "STAB entry", "STAB entries")
        ),
        n_stabs * esz,
    );
    ctx.change(
        PassId::MachoLocalSymbols,
        format!(
            "removed {}",
            count(n_locals, "local symbol", "local symbols")
        ),
        n_locals * esz,
    );
    ctx.change(
        PassId::MachoExportedSymbols,
        format!(
            "removed {}",
            count(n_exports, "exported symbol", "exported symbols")
        ),
        n_exports * esz,
    );
    Ok(kept_exports)
}
