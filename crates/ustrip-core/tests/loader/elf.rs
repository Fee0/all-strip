//! What the dynamic loader (and the kernel) read from an ELF file.

use super::{Rd, View};

const PT_LOAD: u64 = 1;
const PT_DYNAMIC: u64 = 2;
const PT_INTERP: u64 = 3;
const PT_NOTE: u64 = 4;
const SHF_ALLOC: u64 = 2;
const SHT_NOBITS: u64 = 8;

fn phdr_type(t: u64) -> String {
    match t {
        0 => "NULL".into(),
        1 => "LOAD".into(),
        2 => "DYNAMIC".into(),
        3 => "INTERP".into(),
        4 => "NOTE".into(),
        6 => "PHDR".into(),
        7 => "TLS".into(),
        0x6474_e550 => "GNU_EH_FRAME".into(),
        0x6474_e551 => "GNU_STACK".into(),
        0x6474_e552 => "GNU_RELRO".into(),
        0x6474_e553 => "GNU_PROPERTY".into(),
        t => format!("{t:#x}"),
    }
}

fn dyn_tag(t: u64) -> String {
    match t {
        0 => "NULL".into(),
        1 => "NEEDED".into(),
        14 => "SONAME".into(),
        15 => "RPATH".into(),
        29 => "RUNPATH".into(),
        0x7fff_fffd => "AUXILIARY".into(),
        0x7fff_ffff => "FILTER".into(),
        t => format!("{t:#x}"),
    }
}

struct Phdr {
    kind: u64,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    align: u64,
}

pub fn view(d: &[u8]) -> Option<View<'_>> {
    let wide = *d.get(4)? == 2;
    let r = Rd {
        d,
        be: *d.get(5)? == 2,
    };
    let mut v = View::default();
    let (phoff, flags, ehsize) = if wide {
        (r.u64(32)?, r.u32(48)?, r.u16(52)?)
    } else {
        (r.u32(28)?, r.u32(36)?, r.u16(40)?)
    };
    let eh = if wide { 54 } else { 42 };
    let (phent, phnum) = (r.u16(eh)?, r.u16(eh + 2)?);
    v.fact(
        "header",
        format!(
            "class {} data {} osabi {} type {} machine {} entry {:#x} flags {flags:#x}",
            d[4],
            d[5],
            d[7],
            r.u16(16)?,
            r.u16(18)?,
            r.word(24, wide)?
        ),
    );

    let mut phdrs = Vec::new();
    for i in 0..phnum {
        let at = phoff + i * phent;
        let ph = if wide {
            (
                r.u32(at)?,
                r.u32(at + 4)?,
                r.u64(at + 8)?,
                r.u64(at + 16)?,
                r.u64(at + 24)?,
                r.u64(at + 32)?,
                r.u64(at + 40)?,
                r.u64(at + 48)?,
            )
        } else {
            (
                r.u32(at)?,
                r.u32(at + 24)?,
                r.u32(at + 4)?,
                r.u32(at + 8)?,
                r.u32(at + 12)?,
                r.u32(at + 16)?,
                r.u32(at + 20)?,
                r.u32(at + 28)?,
            )
        };
        let (kind, pflags, offset, vaddr, paddr, filesz, memsz, align) = ph;
        v.nth(
            format!("phdr {}", phdr_type(kind)),
            format!(
                "flags {pflags:#x} offset {offset:#x} vaddr {vaddr:#x} paddr {paddr:#x} \
                 filesz {filesz:#x} memsz {memsz:#x} align {align:#x}"
            ),
        );
        phdrs.push(Phdr {
            kind,
            offset,
            vaddr,
            filesz,
            align,
        });
    }
    // File offset to address, through the loaded segments.
    let addr = |off: u64| {
        phdrs
            .iter()
            .find(|p| p.kind == PT_LOAD && (p.offset..p.offset + p.filesz).contains(&off))
            .map(|p| p.vaddr + (off - p.offset))
    };
    for p in phdrs.iter().filter(|p| p.kind == PT_LOAD) {
        let end = (p.offset + p.filesz).min(d.len() as u64);
        if let Some(data) = d.get(p.offset as usize..end as usize) {
            v.image.push((p.vaddr, data));
        }
    }
    // The ELF header and program headers are facts.
    for (off, len) in [(0, ehsize), (phoff, phent * phnum)] {
        if let Some(a) = addr(off) {
            v.masked.push(a..a + len);
        }
    }
    let mut v = v.finish();

    for p in &phdrs {
        if p.kind == PT_INTERP {
            v.fact("interp", r.cstr(p.offset)?);
        }
        if p.kind == PT_NOTE {
            notes(&mut v, r, p);
        }
    }
    let unloaded = sections(&mut v, r, wide);
    if let Some(p) = phdrs.iter().find(|p| p.kind == PT_DYNAMIC) {
        dynamic(&mut v, r, wide, p, &unloaded);
    }
    Some(v)
}

/// Each note of a PT_NOTE segment, tagged `note <owner>/<type in hex>`.
fn notes(v: &mut View, r: Rd, p: &Phdr) {
    let align = if p.align == 8 { 8 } else { 4 };
    let mut at = p.offset;
    let end = p.offset + p.filesz;
    while at + 12 <= end {
        let (Some(namesz), Some(descsz), Some(kind)) = (r.u32(at), r.u32(at + 4), r.u32(at + 8))
        else {
            return;
        };
        let owner = r
            .bytes(at + 12, namesz)
            .map(|b| String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or(b)).into_owned())
            .unwrap_or_default();
        let next = (at + 12 + namesz).next_multiple_of(align) + descsz;
        let next = next.next_multiple_of(align);
        let a = p.vaddr + (at - p.offset);
        v.region(format!("note {owner}/{kind:x}"), a..a + (next - at));
        v.nth("note", format!("{owner}/{kind:x}"));
        at = next;
    }
}

/// The dynamic entries with the strings they name, the dynamic symbol names and the symbol
/// versions: what the loader links by. Their bytes are in the image too, but the string table
/// may legitimately change around the strings in use.
fn dynamic(v: &mut View, r: Rd, wide: bool, p: &Phdr, unloaded: &[u64]) {
    let w = if wide { 8 } else { 4 };
    let mut entries = Vec::new();
    let mut at = p.offset;
    while at + 2 * w <= p.offset + p.filesz {
        let (Some(tag), Some(val)) = (r.word(at, wide), r.word(at + w, wide)) else {
            break;
        };
        entries.push((tag, val));
        at += 2 * w;
    }
    let get = |t: u64| entries.iter().find(|e| e.0 == t).map(|e| e.1);
    let strtab = get(5).unwrap_or(0);
    let s = |v: &View, off: u64| {
        v.cstr(strtab + off)
            .unwrap_or_else(|| "(unreadable)".into())
    };
    v.region("dynamic", p.vaddr..p.vaddr + p.filesz);
    if let Some(size) = get(10) {
        v.region("dynstr", strtab..strtab + size);
    }
    for &(tag, val) in &entries {
        let value = match tag {
            1 | 14 | 15 | 29 | 0x7fff_fffd | 0x7fff_ffff => s(v, val),
            _ => format!("{val:#x}"),
        };
        v.nth(format!("dyn {}", dyn_tag(tag)), value);
    }

    // Dynamic symbols: the count comes from the hash tables.
    let be = r.be;
    let u32at = |v: &View, a: u64| v.read_uint(a, 4, be);
    let count = if let Some(h) = get(4) {
        u32at(v, h + 4)
    } else if let Some(h) = get(0x6fff_fef5) {
        gnu_hash_count(v, h, wide, be)
    } else {
        None
    };
    if let (Some(symtab), Some(n)) = (get(6), count) {
        let ent = get(11).unwrap_or(if wide { 24 } else { 16 });
        let shndx = if wide { 6 } else { 14 };
        for i in 1..n {
            let at = symtab + i * ent;
            let name = u32at(v, at).map_or("(unreadable)".into(), |o| s(v, o));
            // Which section a symbol is in may be renumbered; whether it is defined may not. A
            // symbol in an unloaded section (rustc's `rust_metadata_*` in .rustc) counts as
            // absolute, which it becomes when the section goes.
            let kind = match v.read_uint(at + shndx, 2, be) {
                Some(0) => "undefined",
                Some(0xfff1) => "absolute",
                Some(i) if unloaded.contains(&i) => "absolute",
                Some(_) => "defined",
                None => "(unreadable)",
            };
            v.fact(format!("dynsym {i}"), format!("{name} {kind}"));
            v.region("dynsym shndx", at + shndx..at + shndx + 2);
        }
    }

    // Version requirements and definitions.
    if let (Some(mut at), Some(n)) = (get(0x6fff_fffe), get(0x6fff_ffff)) {
        for _ in 0..n {
            let rd = |o: u64, n: u64| v.read_uint(at + o, n, be);
            let (Some(cnt), Some(file), Some(aux), Some(next)) =
                (rd(2, 2), rd(4, 4), rd(8, 4), rd(12, 4))
            else {
                break;
            };
            let mut names = Vec::new();
            let mut a = at + aux;
            for _ in 0..cnt {
                let (Some(name), Some(nx)) =
                    (v.read_uint(a + 8, 4, be), v.read_uint(a + 12, 4, be))
                else {
                    break;
                };
                names.push(s(v, name));
                a += nx;
            }
            let key = format!("verneed {}", s(v, file));
            v.fact(key, names.join(" "));
            if next == 0 {
                break;
            }
            at += next;
        }
    }
    if let (Some(mut at), Some(n)) = (get(0x6fff_fffc), get(0x6fff_fffd)) {
        for _ in 0..n {
            let rd = |o: u64, n: u64| v.read_uint(at + o, n, be);
            let (Some(ndx), Some(cnt), Some(aux), Some(next)) =
                (rd(4, 2), rd(6, 2), rd(12, 4), rd(16, 4))
            else {
                break;
            };
            let mut names = Vec::new();
            let mut a = at + aux;
            for _ in 0..cnt {
                let (Some(name), Some(nx)) = (v.read_uint(a, 4, be), v.read_uint(a + 4, 4, be))
                else {
                    break;
                };
                names.push(s(v, name));
                a += nx;
            }
            v.fact(format!("verdef {ndx}"), names.join(" "));
            if next == 0 {
                break;
            }
            at += next;
        }
    }
}

/// The number of dynamic symbols, from a DT_GNU_HASH table: past the highest bucket, follow its
/// chain to the entry with the end bit set.
fn gnu_hash_count(v: &View, h: u64, wide: bool, be: bool) -> Option<u64> {
    let u = |a: u64| v.read_uint(a, 4, be);
    let (nbuckets, symoffset, bloom) = (u(h)?, u(h + 4)?, u(h + 8)?);
    let buckets = h + 16 + bloom * if wide { 8 } else { 4 };
    let max = (0..nbuckets).filter_map(|i| u(buckets + 4 * i)).max()?;
    if max < symoffset {
        return Some(symoffset);
    }
    let chains = buckets + 4 * nbuckets;
    let mut i = max;
    while u(chains + 4 * (i - symoffset))? & 1 == 0 {
        i += 1;
    }
    Some(i + 1)
}

/// Tags each allocated section of the input, by name.
/// Tags the loaded sections; returns the indices of the unloaded ones.
fn sections(v: &mut View, r: Rd, wide: bool) -> Vec<u64> {
    let mut unloaded = Vec::new();
    let (shoff, eh) = if wide {
        (r.u64(40), 58)
    } else {
        (r.u32(32), 46)
    };
    let (Some(shoff), Some(shent), Some(shnum), Some(shstrndx)) =
        (shoff, r.u16(eh), r.u16(eh + 2), r.u16(eh + 4))
    else {
        return unloaded;
    };
    if shoff == 0 {
        return unloaded;
    }
    let field = |i: u64, o32: u64, o64: u64| {
        let at = shoff + i * shent;
        if wide {
            r.u64(at + o64)
        } else {
            r.u32(at + o32)
        }
    };
    let Some(names) = field(shstrndx, 16, 24) else {
        return unloaded;
    };
    // Go maps the section header table, right after the program headers.
    if let Some((start, data)) = v.image.first().copied() {
        if shoff < data.len() as u64 {
            v.region("shdrs", start + shoff..start + shoff + shent * shnum);
        }
    }
    for i in 1..shnum {
        let at = shoff + i * shent;
        let (Some(name), Some(kind), Some(flags), Some(addr), Some(size)) = (
            r.u32(at),
            r.u32(at + 4),
            field(i, 8, 8),
            field(i, 12, 16),
            field(i, 20, 32),
        ) else {
            continue;
        };
        if flags & SHF_ALLOC == 0 {
            unloaded.push(i);
        } else if kind != SHT_NOBITS {
            let name = r.cstr(names + name).unwrap_or_default();
            v.region(format!("section {name}"), addr..addr + size);
        }
    }
    unloaded
}
