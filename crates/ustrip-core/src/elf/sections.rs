//! Removal of unloaded sections, the section header table and trailing data.
//!
//! Everything up to the end of the loaded image keeps its position byte for byte. Only the
//! tail (unloaded sections, `.shstrtab`, the section header table, appended data) is rebuilt.

use super::parse::{
    Elf, SHF_INFO_LINK, SHN_LORESERVE, SHT_DYNSYM, SHT_GROUP, SHT_NOBITS, SHT_NULL, SHT_REL,
    SHT_RELA, SHT_SYMTAB, SHT_SYMTAB_SHNDX, Shdr,
};
use crate::bytes::align_up;
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;

/// The pass that owns an unloaded section.
fn classify(name: &[u8], sh_type: u32) -> PassId {
    let starts = |p: &[u8]| name.starts_with(p);
    if sh_type == SHT_SYMTAB
        || sh_type == SHT_SYMTAB_SHNDX
        || name == b".symtab"
        || name == b".strtab"
    {
        PassId::ElfSymtab
    } else if starts(b".debug")
        || starts(b".zdebug")
        || starts(b".rel.debug")
        || starts(b".rela.debug")
        || name == b".gdb_index"
        || starts(b".stab")
        || name == b".line"
    {
        PassId::ElfDebug
    } else if name == b".comment" {
        PassId::ElfComment
    } else if name == b".gnu_debuglink" || name == b".gnu_debugaltlink" {
        PassId::ElfDebuglink
    } else if name == b".GCC.command.line"
        || starts(b".gnu.build.attributes")
        || starts(b".annobin")
    {
        PassId::ElfBuildFlags
    } else if name == b".note.gnu.build-id" {
        PassId::ElfBuildId
    } else if name == b".note.package" {
        PassId::ElfPackageNote
    } else {
        PassId::ElfOtherNonalloc
    }
}

fn is_reloc(s: &Shdr) -> bool {
    s.sh_type == SHT_REL || s.sh_type == SHT_RELA
}

/// Runs the section passes. Returns the end of the preserved prefix.
pub fn run(elf: &Elf, p: &mut Patcher, ctx: &mut Ctx) -> Result<usize> {
    let image_end = elf.image_end() as usize;
    let n = elf.shdrs.len();
    let has_headers = n > 0;

    // Sections that start inside the image keep their place; the preserved prefix extends to
    // cover them completely.
    let mut fixed_end = image_end;
    for s in elf.shdrs.iter().skip(1) {
        let r = s.file_range();
        if (r.start as usize) < image_end && r.end > r.start {
            fixed_end = fixed_end.max(r.end as usize);
        }
    }
    let in_fixed =
        |s: &Shdr| (s.offset as usize) < fixed_end && s.sh_type != SHT_NOBITS && s.size > 0;

    // Which unloaded sections the enabled passes remove.
    let mut remove = vec![false; n];
    let mut stuck: Vec<String> = Vec::new();
    for (i, s) in elf.shdrs.iter().enumerate().skip(1) {
        // .rustc holds the crate metadata of Rust dylibs: rustc needs it to build against them.
        if s.alloc() || s.sh_type == SHT_NULL || i == elf.shstrndx || s.name == b".rustc" {
            continue;
        }
        let pass = classify(&s.name, s.sh_type);
        if !ctx.on(pass) {
            continue;
        }
        if in_fixed(s) {
            stuck.push(format!("{} ({pass})", String::from_utf8_lossy(&s.name)));
            continue;
        }
        remove[i] = true;
    }
    // Unloaded relocation sections go with the section they relocate.
    for (i, s) in elf.shdrs.iter().enumerate() {
        if is_reloc(s) && !s.alloc() && !in_fixed(s) && remove.get(s.info as usize) == Some(&true) {
            remove[i] = true;
        }
    }
    // Keep anything a kept section links to.
    loop {
        let mut again = false;
        for (i, s) in elf.shdrs.iter().enumerate() {
            if remove[i] || i == 0 {
                continue;
            }
            let link = s.link as usize;
            if link > 0 && link < n && remove[link] {
                remove[link] = false;
                again = true;
                ctx.skip(
                    classify(&elf.shdrs[link].name, elf.shdrs[link].sh_type),
                    format!(
                        "{} kept: referenced by {}",
                        String::from_utf8_lossy(&elf.shdrs[link].name),
                        String::from_utf8_lossy(&s.name)
                    ),
                );
            }
        }
        if !again {
            break;
        }
    }
    for s in stuck {
        ctx.skip(
            PassId::ElfOtherNonalloc,
            format!("{s} lies inside the loaded image; left in place"),
        );
    }

    // Section headers. Go places the table inside the first loaded segment; there it is
    // rewritten or zeroed in place (nothing reads it at run time).
    let table_len = (elf.shentsize * n as u64) as usize;
    let table_in_image = has_headers && (elf.shoff as usize) < fixed_end;
    // Data after everything the headers describe: appended payloads.
    let mut covered_end = fixed_end;
    for s in &elf.shdrs {
        covered_end = covered_end.max(s.file_range().end as usize);
    }
    if has_headers {
        covered_end = covered_end.max(elf.shoff as usize + table_len);
    }
    let covered_end = covered_end.min(p.len());
    let trailing = covered_end..p.len();
    let drop_trailing = !trailing.is_empty() && ctx.on(PassId::ElfTrailingData);
    // Appended data that stays must keep its offset: self-extracting programs and AppImages
    // find it from the end of the section header table or by absolute offsets.
    let keep_layout = !trailing.is_empty() && !drop_trailing;

    if !has_headers {
        // Nothing to rebuild; only the appended data can go.
        if drop_trailing {
            ctx.change(
                PassId::ElfTrailingData,
                "removed data appended after the image",
                trailing.len(),
            );
            p.replace_tail(trailing.start, &[]);
        }
        return Ok(fixed_end);
    }

    let mut drop_headers = false;
    if ctx.on(PassId::ElfSectionHeaders) {
        if elf.is_library() && !ctx.explicit(PassId::ElfSectionHeaders) {
            ctx.skip(
                PassId::ElfSectionHeaders,
                "shared library: linkers need its section headers (enable the pass explicitly to remove them)",
            );
        } else if keep_layout && !ctx.explicit(PassId::ElfSectionHeaders) {
            ctx.skip(
                PassId::ElfSectionHeaders,
                "data is appended after the image and would move (enable elf.trailing-data to remove it, or this pass explicitly)",
            );
        } else {
            drop_headers = true;
        }
    }
    if drop_headers {
        // Without headers nothing can reach unloaded sections; they all go.
        for (i, s) in elf.shdrs.iter().enumerate().skip(1) {
            if !s.alloc() && !in_fixed(s) {
                remove[i] = true;
            }
        }
    }
    if table_in_image && elf.shoff as usize + table_len > fixed_end {
        ctx.skip(
            PassId::ElfSectionHeaders,
            "the section header table straddles the end of the loaded image",
        );
        return Ok(fixed_end);
    }

    let any_removed = remove.iter().any(|&r| r);
    if !any_removed && !drop_headers && !drop_trailing {
        return Ok(fixed_end);
    }
    if keep_layout && !drop_headers {
        // Same layout: the removed sections' data and header entries become zeros.
        for (i, s) in elf.shdrs.iter().enumerate() {
            if !remove[i] || i == elf.shstrndx {
                continue;
            }
            let mut n = 0;
            if s.sh_type != SHT_NOBITS {
                let r = s.file_range();
                n += p.zero(r.start as usize..(r.end as usize).min(p.len()))?;
            }
            let at = elf.shoff as usize + i * elf.shentsize as usize;
            n += p.zero(at..at + elf.shentsize as usize)?;
            ctx.change(
                classify(&s.name, s.sh_type),
                format!(
                    "zeroed {} in place (appended data keeps its offset)",
                    String::from_utf8_lossy(&s.name)
                ),
                n,
            );
        }
        return Ok(fixed_end);
    }

    // Index map for kept sections.
    let mut map: Vec<Option<u32>> = vec![None; n];
    let mut next = 0u32;
    for i in 0..n {
        if !remove[i] {
            map[i] = Some(next);
            next += 1;
        }
    }
    let identity = (0..n).all(|i| remove[i] || map[i] == Some(i as u32));
    if !drop_headers && !identity {
        if let Some(s) = elf
            .shdrs
            .iter()
            .enumerate()
            .find(|(i, s)| !remove[*i] && s.sh_type == SHT_GROUP)
            .map(|x| x.1)
        {
            ctx.skip(
                PassId::ElfOtherNonalloc,
                format!(
                    "section group {} would need renumbering; sections not removed",
                    String::from_utf8_lossy(&s.name)
                ),
            );
            return Ok(fixed_end);
        }
    }
    let remap = |idx: u32| -> u32 {
        if idx == 0 || idx >= SHN_LORESERVE || idx as usize >= n {
            idx
        } else {
            map[idx as usize].unwrap_or(0)
        }
    };

    // Report removals.
    for (i, s) in elf.shdrs.iter().enumerate() {
        if remove[i] && i != elf.shstrndx {
            let pass = if drop_headers && !ctx.on(classify(&s.name, s.sh_type)) {
                PassId::ElfSectionHeaders
            } else {
                classify(&s.name, s.sh_type)
            };
            ctx.change(
                pass,
                format!("removed {}", String::from_utf8_lossy(&s.name)),
                s.size.max(1) as usize,
            );
        }
    }

    // .dynsym section indices are patched in place when the numbering changes.
    let ent = if elf.wide { 24 } else { 16 };
    let shndx_at = if elf.wide { 6 } else { 14 };
    if !drop_headers && !identity {
        for s in elf.shdrs.iter().filter(|s| s.sh_type == SHT_DYNSYM) {
            for k in 0..(s.size as usize / ent) {
                let at = s.offset as usize + k * ent + shndx_at;
                let old = u32::from(p.u16(at)?);
                let new = remap(old);
                if new != old {
                    p.set_u16(at, new as u16)?;
                }
            }
        }
    }

    // Build the tail.
    let src = p.bytes().to_vec();
    let mut tail: Vec<u8> = Vec::new();
    let mut new_shdrs: Vec<Shdr> = Vec::new();
    let pos = |tail: &Vec<u8>| (fixed_end + tail.len()) as u64;
    if !drop_headers {
        let mut order: Vec<usize> = (1..n)
            .filter(|&i| !remove[i] && i != elf.shstrndx)
            .collect();
        order.sort_by_key(|&i| elf.shdrs[i].offset);
        let mut placed: Vec<Option<u64>> = vec![None; n];
        for i in order {
            let s = &elf.shdrs[i];
            if in_fixed(s) || s.alloc() {
                continue;
            }
            if s.sh_type == SHT_NOBITS {
                placed[i] = Some(pos(&tail));
                continue;
            }
            let align = s.addralign.max(1);
            let at = align_up(pos(&tail), align);
            tail.resize((at - fixed_end as u64) as usize, 0);
            placed[i] = Some(at);
            let r = s.file_range();
            let mut bytes = src[r.start as usize..r.end as usize].to_vec();
            if s.sh_type == SHT_SYMTAB && !identity {
                for k in 0..(bytes.len() / ent) {
                    let at = k * ent + shndx_at;
                    let old = u32::from(p.endian().u16(&bytes, at)?);
                    let new = remap(old);
                    bytes[at..at + 2].copy_from_slice(&p.endian().bytes_u16(new as u16));
                }
            }
            tail.extend_from_slice(&bytes);
        }
        // .shstrtab with only the kept names.
        let mut strtab = vec![0u8];
        let mut name_offs = vec![0u32; n];
        for i in 0..n {
            if remove[i] {
                continue;
            }
            let name = &elf.shdrs[i].name;
            if name.is_empty() {
                continue;
            }
            name_offs[i] =
                match crate::bytes::find_all(&strtab, &[name.as_slice(), b"\0"].concat()).first() {
                    Some(&o) if o == 0 || strtab[o - 1] == 0 => o as u32,
                    _ => {
                        let o = strtab.len() as u32;
                        strtab.extend_from_slice(name);
                        strtab.push(0);
                        o
                    }
                };
        }
        let strtab_at = pos(&tail);
        tail.extend_from_slice(&strtab);
        let shoff = if table_in_image {
            elf.shoff
        } else {
            let shalign = if elf.wide { 8 } else { 4 };
            let at = align_up(pos(&tail), shalign);
            tail.resize((at - fixed_end as u64) as usize, 0);
            at
        };
        for i in 0..n {
            if remove[i] {
                continue;
            }
            let mut s = elf.shdrs[i].clone();
            s.name_off = name_offs[i];
            if i == 0 {
                // Extended numbering lives in section 0.
                let count = new_count(&remove);
                let str_idx = map.get(elf.shstrndx).copied().flatten().unwrap_or(0);
                s.size = if count >= u64::from(SHN_LORESERVE) {
                    count
                } else {
                    0
                };
                s.link = if str_idx >= SHN_LORESERVE { str_idx } else { 0 };
            } else if i == elf.shstrndx {
                s.offset = strtab_at;
                s.size = strtab.len() as u64;
            } else if let Some(at) = placed[i] {
                s.offset = at;
            }
            if i != 0 {
                s.link = remap(s.link);
                if s.flags & SHF_INFO_LINK != 0 || is_reloc(&s) {
                    s.info = remap(s.info);
                }
            }
            new_shdrs.push(s);
        }
        let mut table = Vec::with_capacity(table_len);
        for s in &new_shdrs {
            table.extend_from_slice(&s.to_bytes(p.endian(), elf.wide));
        }
        if table_in_image {
            // Fewer entries in the same place; the freed slots are zeroed.
            let at = elf.shoff as usize;
            p.overwrite(at, &table)?;
            p.zero(at + table.len()..at + table_len)?;
        } else {
            tail.extend_from_slice(&table);
        }
        // Header fields.
        let h = elf.hdr();
        let count = new_shdrs.len() as u64;
        let str_idx = map.get(elf.shstrndx).copied().flatten().unwrap_or(0);
        p.set_word(h.shoff, shoff, elf.wide)?;
        p.set_u16(
            h.shnum,
            if count >= u64::from(SHN_LORESERVE) {
                0
            } else {
                count as u16
            },
        )?;
        p.set_u16(
            h.shstrndx,
            if str_idx >= SHN_LORESERVE {
                0xffff
            } else {
                str_idx as u16
            },
        )?;
    } else {
        let h = elf.hdr();
        p.set_word(h.shoff, 0, elf.wide)?;
        p.set_u16(h.shnum, 0)?;
        p.set_u16(h.shstrndx, 0)?;
        p.set_u16(h.shentsize, 0)?;
        if table_in_image {
            let at = elf.shoff as usize;
            p.zero(at..at + table_len)?;
        }
        ctx.change(
            PassId::ElfSectionHeaders,
            "removed the section header table and .shstrtab",
            (elf.shentsize * n as u64) as usize,
        );
    }

    if !trailing.is_empty() {
        if drop_trailing {
            ctx.change(
                PassId::ElfTrailingData,
                "removed data appended after the image",
                trailing.len(),
            );
        } else {
            tail.extend_from_slice(&src[trailing.clone()]);
        }
    }

    // The prefix comes from the patcher so it includes the recorded header edits.
    p.replace_tail(fixed_end, &tail);
    Ok(fixed_end)
}

fn new_count(remove: &[bool]) -> u64 {
    remove.iter().filter(|&&r| !r).count() as u64
}

#[cfg(test)]
mod tests {
    use super::classify;
    use crate::pass::PassId;

    #[test]
    fn classification() {
        assert_eq!(classify(b".symtab", 2), PassId::ElfSymtab);
        assert_eq!(classify(b".strtab", 3), PassId::ElfSymtab);
        assert_eq!(classify(b".debug_info", 1), PassId::ElfDebug);
        assert_eq!(classify(b".zdebug_line", 1), PassId::ElfDebug);
        assert_eq!(classify(b".comment", 1), PassId::ElfComment);
        assert_eq!(classify(b".gnu_debuglink", 1), PassId::ElfDebuglink);
        assert_eq!(classify(b".GCC.command.line", 1), PassId::ElfBuildFlags);
        assert_eq!(classify(b".gnu_debugdata", 1), PassId::ElfOtherNonalloc);
    }
}
