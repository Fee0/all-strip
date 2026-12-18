//! `.dynamic` and `.dynstr`: RPATH/RUNPATH editing and zeroing of unreferenced strings.

use std::ops::Range;

use super::parse::{
    DT_SONAME, EM_AARCH64, EM_MIPS, EM_PPC, EM_PPC64, EM_RISCV, Elf, PT_DYNAMIC, SHT_DYNSYM,
};
use crate::bytes::cstr;
use crate::ctx::Ctx;
use crate::env::Env;
use crate::error::Result;
use crate::pass::{ElfRpathMode, PassId};
use crate::patcher::Patcher;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_STRSZ: u64 = 10;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;
const DT_GNU_HASH: u64 = 0x6fff_fef5;
const DT_VERDEF: u64 = 0x6fff_fffc;
const DT_VERDEFNUM: u64 = 0x6fff_fffd;
const DT_VERNEED: u64 = 0x6fff_fffe;
const DT_VERNEEDNUM: u64 = 0x6fff_ffff;
const DT_MIPS_RLD_MAP_REL: u64 = 0x7000_0035;

/// Tags whose value is an offset into `.dynstr`.
const STRING_TAGS: &[u64] = &[
    DT_NEEDED,
    DT_SONAME,
    DT_RPATH,
    DT_RUNPATH,
    0x6fff_fefa, // DT_CONFIG
    0x6fff_fefb, // DT_DEPAUDIT
    0x6fff_fefc, // DT_AUDIT
    0x7fff_fffd, // DT_AUXILIARY
    0x7fff_ffff, // DT_FILTER
];

/// Generic tags known not to reference `.dynstr`.
fn known_non_string(tag: u64) -> bool {
    matches!(tag, 0..=14 | 16..=28 | 30..=37)
        || matches!(
            tag,
            0x6fff_fdf5..=0x6fff_fdff   // GNU prelink / checksum / move / syminfo sizes
                | 0x6fff_fef5..=0x6fff_fef7 // GNU_HASH, TLSDESC_PLT, TLSDESC_GOT
                | 0x6fff_fefd..=0x6fff_feff // PLTPAD, MOVETAB, SYMINFO
                | 0x6fff_fff0               // VERSYM
                | 0x6fff_fff9..=0x6fff_ffff // RELACOUNT, RELCOUNT, FLAGS_1, VERDEF*, VERNEED*
        )
}

/// OS-specific tags known not to reference `.dynstr`, for the environment that defines them:
/// elsewhere the same values may mean something else. Android's are its packed relocation
/// tables (bionic `libc/include/elf.h`).
fn known_os_tag(env: Env, tag: u64) -> bool {
    match env {
        Env::Android { .. } => matches!(
            tag,
            0x6000_000f
                ..=0x6000_0012 // DT_ANDROID_REL, _RELSZ, _RELA, _RELASZ
                | 0x6fff_e000 | 0x6fff_e001 | 0x6fff_e003 | 0x6fff_e005 // DT_ANDROID_RELR*
        ),
        _ => false,
    }
}

/// Processor-specific tags known not to reference `.dynstr`, per machine (elfutils
/// `libelf/elf.h`, LLVM `BinaryFormat/DynamicTags.def`).
fn known_processor_tag(machine: u16, tag: u64) -> bool {
    match machine {
        // BTI_PLT, PAC_PLT, VARIANT_PCS, MEMTAG_MODE, _HEAP, _STACK, _GLOBALS, _GLOBALSSZ,
        // AUTH_RELR, AUTH_RELRSZ, AUTH_RELRENT.
        EM_AARCH64 => matches!(
            tag,
            0x7000_0001
                | 0x7000_0003
                | 0x7000_0005
                | 0x7000_0009
                | 0x7000_000b..=0x7000_000d
                | 0x7000_000f
                | 0x7000_0011..=0x7000_0013
        ),
        EM_PPC64 => matches!(tag, 0x7000_0000..=0x7000_0003),
        EM_PPC => matches!(tag, 0x7000_0000 | 0x7000_0001),
        // VARIANT_CC.
        EM_RISCV => tag == 0x7000_0001,
        // Addresses, counts and flags. Not IVERSION (0x70000004) and PERF_SUFFIX
        // (0x7000002e), which are string offsets, nor LIBLIST (0x70000009, count 0x70000010),
        // whose entries name strings.
        EM_MIPS => {
            matches!(tag, 0x7000_0001..=0x7000_0036)
                && !matches!(tag, 0x7000_0004 | 0x7000_0009 | 0x7000_0010 | 0x7000_002e)
        }
        _ => false,
    }
}

struct Dynamic {
    /// File offset and size of `.dynamic` (the PT_DYNAMIC segment).
    start: usize,
    entsize: usize,
    /// (tag, value) up to, not including, DT_NULL.
    entries: Vec<(u64, u64)>,
    /// Number of entry slots that fit in the segment.
    capacity: usize,
    strtab: Range<usize>,
}

/// File range of the dynamic string table (DT_STRTAB, DT_STRSZ), if any.
pub(super) fn dynstr_range(elf: &Elf, p: &Patcher) -> Option<Range<usize>> {
    read_dynamic(elf, p).ok().flatten().map(|d| d.strtab)
}

/// The DT_NEEDED library names, in order (empty without a readable dynamic section).
pub(super) fn needed(elf: &Elf, p: &Patcher) -> Vec<Vec<u8>> {
    let Ok(Some(d)) = read_dynamic(elf, p) else {
        return Vec::new();
    };
    d.entries
        .iter()
        .filter(|e| e.0 == DT_NEEDED)
        .filter_map(|e| {
            let at = d.strtab.start.checked_add(usize::try_from(e.1).ok()?)?;
            cstr(p.bytes(), at, d.strtab.end).map(<[u8]>::to_vec)
        })
        .collect()
}

fn read_dynamic(elf: &Elf, p: &Patcher) -> Result<Option<Dynamic>> {
    let Some(ph) = elf.phdrs.iter().find(|ph| ph.p_type == PT_DYNAMIC) else {
        return Ok(None);
    };
    let entsize = if elf.wide { 16 } else { 8 };
    // Past the end of the file the first read fails.
    let start = ph.data.start;
    let capacity = ph.filesz as usize / entsize;
    let mut entries = Vec::new();
    for i in 0..capacity {
        let at = start + i * entsize;
        let tag = p.word(at, elf.wide)?;
        if tag == DT_NULL {
            break;
        }
        entries.push((tag, p.word(at + entsize / 2, elf.wide)?));
    }
    let mut dynm = Dynamic {
        start,
        entsize,
        entries,
        capacity,
        strtab: 0..0,
    };
    let (Some(strtab_va), Some(strsz)) = (dynm.get(DT_STRTAB), dynm.get(DT_STRSZ)) else {
        return Ok(None);
    };
    let Some(off) = file_offset(elf, p, strtab_va) else {
        return Ok(None);
    };
    let Some(end) = usize::try_from(strsz)
        .ok()
        .and_then(|n| off.checked_add(n))
        .filter(|&end| end <= p.len())
    else {
        return Ok(None);
    };
    dynm.strtab = off..end;
    Ok(Some(dynm))
}

/// The file offset of address `va`, if it lies within the file: offsets near 2^64 would make
/// the arithmetic on them overflow.
fn file_offset(elf: &Elf, p: &Patcher, va: u64) -> Option<usize> {
    elf.vaddr_to_offset(va).filter(|&off| off <= p.len())
}

impl Dynamic {
    fn get(&self, t: u64) -> Option<u64> {
        self.entries.iter().find(|e| e.0 == t).map(|e| e.1)
    }
}

/// Number of `.dynsym` entries.
///
/// An undercount would make referenced names look unused, so this takes the largest of every
/// available estimate: the section header, DT_HASH, DT_GNU_HASH (ambiguous when no symbol is
/// hashed), and the gap between `.dynsym` and the next dynamic table in memory.
fn dynsym_count(elf: &Elf, p: &Patcher, dynm: &Dynamic) -> Option<usize> {
    let ent = elf.sym_entsize();
    let from_shdr = elf
        .shdrs
        .iter()
        .find(|s| s.sh_type == SHT_DYNSYM)
        .map(|sh| sh.size as usize / ent);
    let from_hash = dynm
        .get(DT_HASH)
        .and_then(|v| file_offset(elf, p, v))
        .and_then(|off| p.u32(off + 4).ok())
        .map(|n| n as usize);
    let from_gap = dynm.get(DT_SYMTAB).and_then(|symtab| {
        dynm.entries
            .iter()
            .filter(|(t, _)| TABLE_TAGS.contains(t))
            .map(|&(_, v)| v)
            .filter(|&v| v > symtab)
            .min()
            .map(|n| ((n - symtab) as usize) / ent)
    });
    [from_shdr, from_hash, gnu_hash_count(elf, p, dynm), from_gap]
        .into_iter()
        .flatten()
        .max()
}

/// Tags whose value is the address of a table that may follow `.dynsym` in memory.
const TABLE_TAGS: &[u64] = &[
    DT_HASH,
    DT_STRTAB,
    7,  /* RELA */
    17, /* REL */
    23, /* JMPREL */
    36, /* RELR */
    DT_GNU_HASH,
    0x6fff_fff0, /* VERSYM */
    DT_VERDEF,
    DT_VERNEED,
];

fn gnu_hash_count(elf: &Elf, p: &Patcher, dynm: &Dynamic) -> Option<usize> {
    let off = file_offset(elf, p, dynm.get(DT_GNU_HASH)?)?;
    let nbuckets = p.u32(off).ok()? as usize;
    let symoffset = p.u32(off + 4).ok()? as usize;
    let bloom = p.u32(off + 8).ok()? as usize;
    let buckets = off + 16 + bloom * if elf.wide { 8 } else { 4 };
    let chains = buckets + nbuckets * 4;
    let mut max = 0usize;
    for i in 0..nbuckets {
        max = max.max(p.u32(buckets + i * 4).ok()? as usize);
    }
    if max < symoffset {
        return Some(symoffset);
    }
    let mut i = max;
    loop {
        let h = p.u32(chains + (i - symoffset) * 4).ok()?;
        if h & 1 != 0 {
            return Some(i + 1);
        }
        i += 1;
        if i > 1 << 24 {
            return None;
        }
    }
}

/// Every `.dynstr` offset referenced by the dynamic section, `.dynsym` and version records.
/// `None` when the references cannot be determined completely.
fn string_refs(
    elf: &Elf,
    env: Env,
    p: &Patcher,
    dynm: &Dynamic,
    skip_entries: &[usize],
) -> Option<Vec<u64>> {
    let mut refs = Vec::new();
    for (i, &(tag, val)) in dynm.entries.iter().enumerate() {
        if skip_entries.contains(&i) {
            continue;
        }
        if STRING_TAGS.contains(&tag) {
            refs.push(val);
        } else if (0x7000_0000..0x8000_0000).contains(&tag) {
            if !known_processor_tag(elf.machine, tag) {
                return None;
            }
        } else if !known_non_string(tag) && !known_os_tag(env, tag) {
            return None;
        }
    }
    if let Some(symtab) = dynm.get(DT_SYMTAB) {
        let off = file_offset(elf, p, symtab)?;
        let n = dynsym_count(elf, p, dynm)?;
        let ent = elf.sym_entsize();
        // An overcount may read bytes that are not symbols; that only keeps more bytes.
        for i in 0..n {
            match p.u32(off + i * ent) {
                Ok(v) => refs.push(u64::from(v)),
                Err(_) => break,
            }
        }
    }
    for (tag, num_tag, chain) in [
        (DT_VERNEED, DT_VERNEEDNUM, &VERNEED),
        (DT_VERDEF, DT_VERDEFNUM, &VERDEF),
    ] {
        if let (Some(va), Some(num)) = (dynm.get(tag), dynm.get(num_tag)) {
            chain.refs(p, file_offset(elf, p, va)?, num, &mut refs)?;
        }
    }
    Some(refs)
}

/// Where the records of a symbol version chain (`.gnu.version_r` or `.gnu.version_d`) keep the
/// fields the walk reads, as offsets into an entry and into an aux record.
struct VersionChain {
    /// The entry's number of aux records (u16).
    cnt: usize,
    /// The entry's own name, if it has one (VERNEED's file name).
    name: Option<usize>,
    /// The first aux record, relative to the entry.
    aux: usize,
    /// The next entry, relative to this one (0 ends the chain).
    next: usize,
    /// The aux record's name.
    aux_name: usize,
    /// The next aux record, relative to this one (0 ends the list).
    aux_next: usize,
}

/// `Elf*_Verneed` and `Elf*_Vernaux`.
const VERNEED: VersionChain = VersionChain {
    cnt: 2,
    name: Some(4),
    aux: 8,
    next: 12,
    aux_name: 8,
    aux_next: 12,
};

/// `Elf*_Verdef` and `Elf*_Verdaux`.
const VERDEF: VersionChain = VersionChain {
    cnt: 6,
    name: None,
    aux: 12,
    next: 16,
    aux_name: 0,
    aux_next: 4,
};

impl VersionChain {
    /// Adds to `refs` the `.dynstr` offsets named by the `num` entries from file offset `at`.
    /// `None` when a record cannot be read.
    fn refs(&self, p: &Patcher, mut at: usize, num: u64, refs: &mut Vec<u64>) -> Option<()> {
        for _ in 0..num {
            let cnt = p.u16(at + self.cnt).ok()?;
            if let Some(name) = self.name {
                refs.push(u64::from(p.u32(at + name).ok()?));
            }
            let mut aux = at + p.u32(at + self.aux).ok()? as usize;
            for _ in 0..cnt {
                refs.push(u64::from(p.u32(aux + self.aux_name).ok()?));
                let next = p.u32(aux + self.aux_next).ok()? as usize;
                if next == 0 {
                    break;
                }
                aux += next;
            }
            let next = p.u32(at + self.next).ok()? as usize;
            if next == 0 {
                break;
            }
            at += next;
        }
        Some(())
    }
}

/// Marks the bytes of `.dynstr` covered by the referenced strings (each up to its NUL).
fn used_bytes(p: &Patcher, strtab: &Range<usize>, refs: &[u64]) -> Vec<bool> {
    let len = strtab.len();
    let mut used = vec![false; len];
    if len > 0 {
        used[0] = true;
    }
    for &r in refs {
        let mut i = r as usize;
        while i < len {
            used[i] = true;
            if p.bytes()[strtab.start + i] == 0 {
                break;
            }
            i += 1;
        }
    }
    used
}

/// Zeroes the bytes of `.dynstr` within `limit` (relative to the table) that nothing references.
fn zero_unused(
    p: &mut Patcher,
    strtab: &Range<usize>,
    used: &[bool],
    limit: Range<usize>,
) -> Result<usize> {
    let mut n = 0;
    let end = limit.end.min(used.len());
    let mut i = limit.start;
    while i < end {
        if used[i] {
            i += 1;
            continue;
        }
        // One write per run of unreferenced bytes.
        let run = used[i..end].iter().position(|&u| u).map_or(end, |k| i + k);
        n += p.zero(strtab.start + i..strtab.start + run)?;
        i = run;
    }
    Ok(n)
}

fn is_absolute(component: &[u8]) -> bool {
    component.first() == Some(&b'/')
}

fn rewrite_entries(elf: &Elf, p: &mut Patcher, dynm: &Dynamic, drop: &[usize]) -> Result<usize> {
    let mut out = Vec::new();
    for (i, &(tag, mut val)) in dynm.entries.iter().enumerate() {
        if drop.contains(&i) {
            continue;
        }
        let shift = (i - out.len()) as u64;
        if elf.machine == EM_MIPS && tag == DT_MIPS_RLD_MAP_REL && shift > 0 {
            // Relative to its own slot, which moves down.
            val = val.wrapping_add(shift * dynm.entsize as u64);
        }
        out.push((tag, val));
    }
    let mut changed = 0;
    for slot in 0..dynm.capacity.min(dynm.entries.len() + 1) {
        let at = dynm.start + slot * dynm.entsize;
        let (tag, val) = out.get(slot).copied().unwrap_or((DT_NULL, 0));
        let mut bytes = Vec::with_capacity(dynm.entsize);
        p.endian().push_word(&mut bytes, tag, elf.wide);
        p.endian().push_word(&mut bytes, val, elf.wide);
        changed += p.overwrite(at, &bytes)?;
    }
    Ok(changed)
}

/// Runs `elf.rpath` and `elf.dynstr-slack`.
pub fn run(elf: &Elf, env: Env, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    let (rpath_on, slack_on) = (ctx.on(PassId::ElfRpath), ctx.on(PassId::ElfDynstrSlack));
    if !rpath_on && !slack_on {
        return Ok(());
    }
    let Some(dynm) = read_dynamic(elf, p)? else {
        return Ok(());
    };
    if rpath_on {
        rpath(elf, env, p, ctx, &dynm)?;
    }
    if slack_on {
        slack(elf, env, p, ctx, &dynm.strtab)?;
    }
    Ok(())
}

/// `elf.rpath`: removes the absolute components of RPATH and RUNPATH (in `remove` mode, the
/// whole entries).
fn rpath(elf: &Elf, env: Env, p: &mut Patcher, ctx: &mut Ctx, dynm: &Dynamic) -> Result<()> {
    let strtab = &dynm.strtab;
    let remove_all = ctx.mode::<ElfRpathMode>() == ElfRpathMode::Remove;
    let mut drop = Vec::new();
    let mut cleared: Vec<Range<usize>> = Vec::new();
    let mut done: Vec<u64> = Vec::new();
    // Strings referenced by everything except the search paths. GNU ld merges string
    // tails, so another name can live inside a search path string.
    let path_entries: Vec<usize> = (0..dynm.entries.len())
        .filter(|&i| matches!(dynm.entries[i].0, DT_RPATH | DT_RUNPATH))
        .collect();
    let other_refs = string_refs(elf, env, p, dynm, &path_entries);
    // glibc and musl ignore DT_RPATH when DT_RUNPATH is present. Such an RPATH goes whole:
    // were the RUNPATH removed, it would come into force.
    let has_runpath = path_entries
        .iter()
        .any(|&i| dynm.entries[i].0 == DT_RUNPATH);
    for &i in &path_entries {
        let (tag, val) = dynm.entries[i];
        let Some(start) = usize::try_from(val)
            .ok()
            .and_then(|v| strtab.start.checked_add(v))
        else {
            continue;
        };
        let Some(s) = cstr(p.bytes(), start, strtab.end).map(<[u8]>::to_vec) else {
            continue;
        };
        let label = if tag == DT_RPATH { "RPATH" } else { "RUNPATH" };
        // An empty component (`a::b`, a leading or trailing colon) is the current directory
        // to glibc, which ignores an empty string. Relative, it stays.
        let components: Vec<&[u8]> = if s.is_empty() {
            Vec::new()
        } else {
            s.split(|&b| b == b':').collect()
        };
        let dead = tag == DT_RPATH && has_runpath;
        let kept: Vec<&[u8]> = if remove_all || dead {
            Vec::new()
        } else {
            components
                .iter()
                .copied()
                .filter(|c| !is_absolute(c))
                .collect()
        };
        if kept.len() == components.len() && !s.is_empty() {
            continue;
        }
        if kept.is_empty() {
            drop.push(i);
            cleared.push(val as usize..val as usize + s.len());
            let why = if dead {
                " (the loader ignores it next to RUNPATH)"
            } else {
                ""
            };
            ctx.change(
                PassId::ElfRpath,
                format!("{label} `{}` removed{why}", String::from_utf8_lossy(&s)),
                s.len().max(1),
            );
            continue;
        }
        if done.contains(&val) {
            continue;
        }
        done.push(val);
        // Shorter string written in place, the rest of the old one zeroed: only if no other
        // string starts inside it.
        let inside = |r: u64| r >= val && r < val + s.len() as u64;
        let shared = match &other_refs {
            Some(refs) => refs.iter().any(|&r| inside(r)),
            None => true,
        } || path_entries.iter().any(|&j| {
            let v = dynm.entries[j].1;
            let dead_j = dynm.entries[j].0 == DT_RPATH && has_runpath;
            j != i && v != val && inside(v) && !dead_j
        });
        if shared {
            ctx.skip(
                PassId::ElfRpath,
                format!(
                    "{label} `{}` kept: other dynamic strings share its bytes, or their use is unknown",
                    String::from_utf8_lossy(&s)
                ),
            );
            continue;
        }
        let mut new = kept.join(&b":"[..]);
        if new.is_empty() {
            // Only an empty component stays: an empty string would not name the current
            // directory. The old string held an absolute component and a colon.
            new = b":".to_vec();
        }
        let n = p.overwrite(start, &new)?;
        let tail = start + new.len()..start + s.len();
        let z = p.zero(tail)?;
        ctx.change(
            PassId::ElfRpath,
            format!(
                "{label} `{}` -> `{}`",
                String::from_utf8_lossy(&s),
                String::from_utf8_lossy(&new)
            ),
            n + z,
        );
    }
    if drop.is_empty() {
        return Ok(());
    }
    let n = rewrite_entries(elf, p, dynm, &drop)?;
    ctx.change(
        PassId::ElfRpath,
        "dynamic entries compacted",
        n.min(dynm.entsize * drop.len()),
    );
    // `drop` indexes the entries as they were read.
    match string_refs(elf, env, p, dynm, &drop) {
        Some(refs) => {
            let used = used_bytes(p, strtab, &refs);
            for r in cleared {
                let n = zero_unused(p, strtab, &used, r.start..r.end + 1)?;
                ctx.change(PassId::ElfRpath, "old path string zeroed in .dynstr", n);
            }
        }
        None => ctx.skip(
            PassId::ElfRpath,
            "old RPATH string left in .dynstr: the dynamic section has tags whose string use is unknown",
        ),
    }
    Ok(())
}

/// `elf.dynstr-slack`: zeroes the bytes of `strtab` that nothing references, as the dynamic
/// section reads after `elf.rpath`.
fn slack(elf: &Elf, env: Env, p: &mut Patcher, ctx: &mut Ctx, strtab: &Range<usize>) -> Result<()> {
    let Some(dynm) = read_dynamic(elf, p)? else {
        return Ok(());
    };
    match string_refs(elf, env, p, &dynm, &[]) {
        Some(refs) => {
            let used = used_bytes(p, strtab, &refs);
            let n = zero_unused(p, strtab, &used, 0..strtab.len())?;
            ctx.change(
                PassId::ElfDynstrSlack,
                "unreferenced .dynstr bytes zeroed",
                n,
            );
        }
        None => ctx.skip(
            PassId::ElfDynstrSlack,
            "the dynamic section has tags whose string use is unknown; .dynstr left as is",
        ),
    }
    Ok(())
}
