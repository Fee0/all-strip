//! PE passes.

pub(crate) mod parse;

use std::ops::Range;

use parse::{
    DIR_CLR, DIR_DEBUG, DIR_DELAY_IMPORT, DIR_EXPORT, DIR_LOAD_CONFIG, DIR_RESOURCE, DIR_SECURITY,
    Pe, SCN_CNT_INITIALIZED_DATA, SCN_MEM_DISCARDABLE, SCN_MEM_EXECUTE, SCN_MEM_WRITE, checksum,
};

use crate::bytes::{Endian, Patcher, align_up};
use crate::ctx::Ctx;
use crate::error::Result;
use crate::hash;
use crate::pass::{PassId, TimestampMode};

const DEBUG_TYPE_EX_DLLCHARACTERISTICS: u32 = 20;
const RT_VERSION: u32 = 16;

/// The Microsoft DOS header fields from offset 2 up to `e_lfanew` (0x3c).
const MS_DOS_HEADER: [u8; 58] = {
    let mut h = [0u8; 58];
    h[0] = 0x90; // e_cblp
    h[2] = 0x03; // e_cp
    h[6] = 0x04; // e_cparhdr
    h[10] = 0xff; // e_maxalloc
    h[11] = 0xff;
    h[14] = 0xb8; // e_sp
    h[22] = 0x40; // e_lfarlc
    h
};

/// The Microsoft DOS stub program ("This program cannot be run in DOS mode.").
const MS_DOS_STUB: [u8; 64] = *b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21This program cannot be run in DOS mode.\r\r\n$\0\0\0\0\0\0\0";

/// Runs all enabled PE passes. Returns the output and the length of the prefix that kept its
/// position.
pub(crate) fn run(input: &[u8], ctx: &mut Ctx) -> Result<(Patcher, usize)> {
    let pe = Pe::parse(input)?;
    let mut out = Patcher::new(input.to_vec(), Endian::Little);
    let p = &mut out;
    ctx.report.kind = pe.describe();
    let original_checksum = pe.checksum;
    let rich = rich_range(&pe, p);
    if rich.is_some() {
        ctx.toolchain("msvc");
    }
    if pe.dir(p.bytes(), DIR_CLR).is_some() {
        ctx.toolchain("dotnet");
        ctx.residue(
            ".NET metadata (type and member names, assembly identity, MVID)",
            "read by the runtime; not modified",
        );
    }
    if pe.sections.iter().any(|s| s.name == b".CRT")
        && !crate::bytes::find_all(p.bytes(), b"GCC: (").is_empty()
    {
        ctx.toolchain("mingw");
    }
    crate::langs::detect(p.bytes(), ctx);

    // In place. Rebasing first: it rewrites pointers that later passes leave alone.
    image_base(&pe, p, ctx)?;
    if ctx.on(PassId::PeRichHeader) {
        if let Some(r) = rich.clone() {
            let n = p.zero(r)?;
            ctx.change(PassId::PeRichHeader, "Rich header zeroed", n);
        }
    }
    if ctx.on(PassId::PeDosStub) {
        dos_stub(
            &pe,
            p,
            ctx,
            if ctx.on(PassId::PeRichHeader) {
                None
            } else {
                rich.clone()
            },
        )?;
    }
    debug_directory(&pe, p, ctx)?;
    if ctx.on(PassId::PeDirTimestamps) {
        dir_timestamps(&pe, p, ctx)?;
    }
    if ctx.on(PassId::PeLinkerVersion) {
        let n = p.overwrite(pe.opt + 2, &[14, 0])?;
        ctx.change(PassId::PeLinkerVersion, "linker version set to 14.0", n);
    }
    if ctx.on(PassId::PeImageVersion) {
        let n = p.overwrite(pe.opt + 44, &[0; 4])?;
        ctx.change(PassId::PeImageVersion, "image version zeroed", n);
    }
    if ctx.on(PassId::PeVersionInfo) {
        version_info(&pe, p, ctx)?;
    }
    crate::scrub::run(p, ctx, &readonly_ranges(&pe))?;
    crate::langs::run(p, ctx)?;

    // Structural: COFF symbols, trailing debug sections, overlay and certificate.
    let preserved = tail(&pe, p, ctx)?;

    // Final values derived from the output.
    let pe = Pe::parse(p.bytes())?;
    if ctx.on(PassId::PeTimestamp) {
        let at = pe.coff + 4;
        let stamp = match ctx.mode::<TimestampMode>() {
            TimestampMode::Zero => 0,
            TimestampMode::Hash => {
                let d = stamp_digest(&pe, p.bytes());
                u32::from_le_bytes([d[0], d[1], d[2], d[3]]).max(1)
            }
        };
        let n = p.overwrite(at, &stamp.to_le_bytes())?;
        ctx.change(PassId::PeTimestamp, "COFF timestamp replaced", n);
    }
    if ctx.on(PassId::PeChecksum) && (original_checksum != 0 || ctx.explicit(PassId::PeChecksum)) {
        let sum = checksum(p.bytes(), pe.checksum_at());
        let n = p.overwrite(pe.checksum_at(), &sum.to_le_bytes())?;
        if n > 0 && (ctx.changed() || ctx.explicit(PassId::PeChecksum)) {
            ctx.change(PassId::PeChecksum, "checksum recomputed", n);
        }
    }
    if pe.dir(p.bytes(), DIR_SECURITY).is_some() && ctx.changed() {
        ctx.warn("the Authenticode signature is now invalid (enable pe.authenticode to remove it)");
    }

    ctx.residue("import and export names", "required by the loader");
    ctx.residue(
        "manifest, .pdata/.xdata, relocations, TLS and load config",
        "required at run time",
    );
    ctx.residue("string literals and code", "part of the program");
    Ok((out, preserved))
}

/// Hash of the image for the timestamp, independent of the fields signing changes (timestamp,
/// checksum, certificate directory entry) and of the certificate table and its padding, so a
/// file signed after stripping is left alone by another run.
fn stamp_digest(pe: &Pe, data: &[u8]) -> [u8; 32] {
    let at = pe.coff + 4;
    let mut exclude = vec![at..at + 4, pe.checksum_at()..pe.checksum_at() + 4];
    let mut body = data.to_vec();
    if let Some((dir_at, off, size)) = pe.dir(data, DIR_SECURITY) {
        exclude.push(dir_at..dir_at + 8);
        let (start, end) = (off as usize, (off as usize + size as usize).min(data.len()));
        if start >= pe.image_end() && start <= end {
            body = hash::trim_trailing_zeros(&data[..start]).to_vec();
            body.extend_from_slice(&data[end..]);
        }
    }
    let body = hash::trim_trailing_zeros(&body);
    hash::digest_excluding(body, &exclude)
}

const DIR_BASERELOC: usize = 5;
const DLL_DYNAMIC_BASE: u16 = 0x40;
const FILE_RELOCS_STRIPPED: u16 = 0x1;
const REL_ABSOLUTE: u16 = 0;
const REL_HIGHLOW: u16 = 3;
const REL_DIR64: u16 = 10;

/// GNU ld (`--enable-auto-image-base`, the MinGW default for DLLs) picks a DLL's base from a hash
/// of the output path, which names the build directory. Rebases such DLLs to the standard base
/// (MSVC's default), applying the base relocations as the loader would. Only for ASLR DLLs, where
/// Windows relocates the image at every load anyway.
fn image_base(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    if !pe.is_dll() || pe.dir(p.bytes(), DIR_CLR).is_some() {
        return Ok(());
    }
    let at = pe.opt + if pe.plus { 24 } else { 28 };
    let width = if pe.plus { 8 } else { 4 };
    let old = if pe.plus {
        u64::from_le_bytes(p.get(at, 8)?.try_into().unwrap())
    } else {
        u64::from(p.u32(at)?)
    };
    let new: u64 = if pe.plus { 0x1_8000_0000 } else { 0x1000_0000 };
    if old == new {
        return Ok(());
    }
    let residue = |ctx: &mut Ctx, why: &str| {
        ctx.residue(
            "DLL image base (GNU ld derives it from a hash of the output path)",
            why.to_string(),
        )
    };
    if !ctx.on(PassId::PeImageBase) {
        residue(ctx, "kept (enable pe.image-base)");
        return Ok(());
    }
    let explicit = ctx.explicit(PassId::PeImageBase);
    let dll_chars = p.u16(pe.opt + 70)?;
    let decline = if pe.characteristics & FILE_RELOCS_STRIPPED != 0 {
        Some("relocations are stripped")
    } else if dll_chars & DLL_DYNAMIC_BASE == 0 && !explicit {
        Some("not an ASLR DLL, so its base may matter; enable explicitly to rebase anyway")
    } else if !explicit && imports_posix_runtime(p.bytes()) {
        // Cygwin and MSYS fork() needs every DLL at the same address in parent and child;
        // their DLLs are given distinct bases on purpose.
        Some("Cygwin/MSYS DLL (fork needs distinct bases); enable explicitly to rebase anyway")
    } else {
        None
    };
    if let Some(why) = decline {
        ctx.skip(PassId::PeImageBase, why);
        residue(ctx, why);
        return Ok(());
    }
    let Some(targets) = reloc_targets(pe, p) else {
        ctx.skip(
            PassId::PeImageBase,
            "unsupported or malformed base relocations",
        );
        residue(ctx, "unsupported base relocations");
        return Ok(());
    };
    let delta = new.wrapping_sub(old);
    let mut n = 0;
    for (off, kind) in targets {
        if kind == REL_DIR64 {
            let v = u64::from_le_bytes(p.get(off, 8)?.try_into().unwrap());
            n += p.overwrite(off, &v.wrapping_add(delta).to_le_bytes())?;
        } else {
            let v = p.u32(off)?.wrapping_add(delta as u32);
            n += p.overwrite(off, &v.to_le_bytes())?;
        }
    }
    n += p.overwrite(at, &new.to_le_bytes()[..width])?;
    ctx.change(
        PassId::PeImageBase,
        format!("rebased from {old:#x} to {new:#x}"),
        n,
    );
    Ok(())
}

/// File offsets and kinds of every base relocation target, or None if any entry is of a kind
/// other than HIGHLOW/DIR64 or points outside the file data.
fn reloc_targets(pe: &Pe, p: &Patcher) -> Option<Vec<(usize, u16)>> {
    let (_, rva, size) = pe.dir(p.bytes(), DIR_BASERELOC)?;
    let base = pe.rva_to_off(rva, size)?;
    let mut out = Vec::new();
    let mut at = base;
    while at + 8 <= base + size as usize {
        let page = p.u32(at).ok()?;
        let len = p.u32(at + 4).ok()? as usize;
        if len < 8 || at + len > base + size as usize {
            return None;
        }
        for e in (at + 8..at + len).step_by(2) {
            let v = p.u16(e).ok()?;
            let (kind, rel) = (v >> 12, u32::from(v & 0xfff));
            let width = match kind {
                REL_ABSOLUTE => continue,
                REL_HIGHLOW => 4,
                REL_DIR64 if pe.plus => 8,
                _ => return None,
            };
            out.push((pe.rva_to_off(page.checked_add(rel)?, width)?, kind));
        }
        at += len;
    }
    (!out.is_empty()).then_some(out)
}

fn imports_posix_runtime(data: &[u8]) -> bool {
    [&b"cygwin1.dll"[..], b"msys-2.0.dll"].iter().any(|name| {
        data.windows(name.len())
            .any(|w| w.eq_ignore_ascii_case(name))
    })
}

/// The Rich header block, from `DanS` through `Rich` and its key.
fn rich_range(pe: &Pe, p: &Patcher) -> Option<Range<usize>> {
    let end = pe.lfanew.min(p.len());
    let mut r = (0x40..end.saturating_sub(7))
        .rev()
        .find(|&i| i % 4 == 0 && &p.bytes()[i..i + 4] == b"Rich")?;
    let key = p.u32(r + 4).ok()?;
    let dans = 0x536e_6144 ^ key;
    let mut i = r;
    while i >= 0x40 {
        if p.u32(i).ok()? == dans {
            r += 8;
            return Some(i..r);
        }
        i -= 4;
    }
    None
}

fn dos_stub(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx, keep: Option<Range<usize>>) -> Result<()> {
    if pe.lfanew < 0x80 {
        ctx.skip(
            PassId::PeDosStub,
            format!(
                "e_lfanew is {:#x}; no room for the standard stub",
                pe.lfanew
            ),
        );
        return Ok(());
    }
    let mut n = p.overwrite(2, &MS_DOS_HEADER)?;
    n += p.overwrite(0x40, &MS_DOS_STUB)?;
    let gap = 0x80..pe.lfanew;
    match keep {
        Some(k) => {
            n += p.zero(gap.start..k.start.max(gap.start))?;
            n += p.zero(k.end.min(gap.end)..gap.end)?;
        }
        None => n += p.zero(gap)?,
    }
    ctx.change(PassId::PeDosStub, "DOS header and stub normalised", n);
    Ok(())
}

fn debug_directory(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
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

fn dir_timestamps(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    let mut n = 0;
    let mut zero_stamp = |p: &mut Patcher, dir: usize, at_off: u32| -> Result<()> {
        if let Some((_, rva, size)) = pe.dir(p.bytes(), dir) {
            if size >= at_off + 4 {
                if let Some(off) = pe.rva_to_off(rva, at_off + 4) {
                    n += p.zero(off + at_off as usize..off + at_off as usize + 4)?;
                }
            }
        }
        Ok(())
    };
    zero_stamp(p, DIR_EXPORT, 4)?;
    zero_stamp(p, DIR_LOAD_CONFIG, 4)?;
    // Every resource directory table, at every level.
    if let Some((_, rva, size)) = pe.dir(p.bytes(), DIR_RESOURCE) {
        if let Some(base) = pe.rva_to_off(rva, 16) {
            let mut stack = vec![(0usize, 0u32)];
            let mut seen = Vec::new();
            while let Some((rel, depth)) = stack.pop() {
                if depth > 4 || seen.contains(&rel) || rel + 16 > size as usize {
                    continue;
                }
                seen.push(rel);
                let at = base + rel;
                n += p.zero(at + 4..at + 8)?;
                let entries = p.u16(at + 12)? as usize + p.u16(at + 14)? as usize;
                for e in 0..entries {
                    let target = p.u32(at + 16 + e * 8 + 4)?;
                    if target & 0x8000_0000 != 0 {
                        stack.push(((target & 0x7fff_ffff) as usize, depth + 1));
                    }
                }
            }
        }
    }
    // Kept debug entries.
    if let Some((_, rva, size)) = pe.dir(p.bytes(), DIR_DEBUG) {
        if let Some(off) = pe.rva_to_off(rva, size) {
            for i in 0..size as usize / 28 {
                n += p.zero(off + i * 28 + 4..off + i * 28 + 8)?;
            }
        }
    }
    // Delay-import descriptors (0 = not bound; the helper resolves by name).
    if let Some((_, rva, size)) = pe.dir(p.bytes(), DIR_DELAY_IMPORT) {
        if let Some(off) = pe.rva_to_off(rva, size) {
            for i in 0..size as usize / 32 {
                let at = off + i * 32;
                if p.get(at, 32)?.iter().all(|&b| b == 0) {
                    break;
                }
                n += p.zero(at + 28..at + 32)?;
            }
        }
    }
    ctx.change(PassId::PeDirTimestamps, "directory timestamps zeroed", n);
    Ok(())
}

fn version_info(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
    let Some((_, rva, size)) = pe.dir(p.bytes(), DIR_RESOURCE) else {
        return Ok(());
    };
    let Some(base) = pe.rva_to_off(rva, size.min(16)) else {
        return Ok(());
    };
    let named = p.u16(base + 12)? as usize;
    let ids = p.u16(base + 14)? as usize;
    let total = named + ids;
    let Some(idx) = (named..total).find(|&e| p.u32(base + 16 + e * 8).ok() == Some(RT_VERSION))
    else {
        return Ok(());
    };
    // MUI-enabled images (most system binaries) keep their strings in a separate .mui file.
    // Observed: without the version resource, such an image fails with
    // ERROR_RESOURCE_TYPE_NOT_FOUND unless its .mui file sits next to it; the loader's fallback
    // to the system copy appears to need the version resource.
    let has_mui = (0..named).any(|e| {
        let name = p.u32(base + 16 + e * 8).unwrap_or(0);
        let at = base + (name & 0x7fff_ffff) as usize;
        name & 0x8000_0000 != 0
            && p.u16(at).ok() == Some(3)
            && p.get(at + 2, 6).ok() == Some(&b"M\0U\0I\0"[..])
    });
    if has_mui && !ctx.explicit(PassId::PeVersionInfo) {
        ctx.skip(
            PassId::PeVersionInfo,
            "MUI resources are located through the version resource; enable explicitly to remove anyway",
        );
        return Ok(());
    }
    // Zero the data blobs of the subtree.
    let mut n = 0;
    let target = p.u32(base + 16 + idx * 8 + 4)?;
    let Some(entries) = resource_data_entries(p.bytes(), base, target) else {
        ctx.skip(
            PassId::PeVersionInfo,
            "the resource directory is malformed or implausibly large",
        );
        return Ok(());
    };
    for at in entries {
        let data_rva = p.u32(at)?;
        let data_size = p.u32(at + 4)?;
        if let Some(off) = pe.rva_to_off(data_rva, data_size) {
            n += p.zero(off..off + data_size as usize)?;
        }
    }
    // Remove the entry from the root directory.
    let first = base + 16;
    let mut entries = p.get(first, total * 8)?.to_vec();
    entries.drain(idx * 8..idx * 8 + 8);
    entries.extend_from_slice(&[0; 8]);
    n += p.overwrite(first, &entries)?;
    p.set_u16(base + 14, (ids - 1) as u16)?;
    ctx.change(
        PassId::PeVersionInfo,
        "VS_VERSIONINFO resource removed",
        n + 2,
    );
    Ok(())
}

/// File offsets of the data entries below the resource directory entry `target` (relative to
/// the resource directory at `base`). Each subdirectory is visited once, and the walk gives up
/// (None) on malformed or implausibly large trees, so crafted cycles cannot make it hang.
fn resource_data_entries(data: &[u8], base: usize, target: u32) -> Option<Vec<usize>> {
    const MAX_DEPTH: u32 = 4;
    const MAX_ENTRIES: usize = 1 << 16;
    let le = crate::bytes::Endian::Little;
    let mut seen = std::collections::BTreeSet::new();
    let mut found = Vec::new();
    let mut walked = 0usize;
    let mut stack = vec![(target, 0u32)];
    while let Some((t, depth)) = stack.pop() {
        let at = base.checked_add((t & 0x7fff_ffff) as usize)?;
        if t & 0x8000_0000 == 0 {
            if !found.contains(&at) {
                found.push(at);
            }
            continue;
        }
        if depth >= MAX_DEPTH || !seen.insert(at) {
            continue;
        }
        let count = le.u16(data, at + 12).ok()? as usize + le.u16(data, at + 14).ok()? as usize;
        walked += count;
        if walked > MAX_ENTRIES {
            return None;
        }
        for e in 0..count {
            stack.push((le.u32(data, at + 16 + e * 8 + 4).ok()?, depth + 1));
        }
    }
    Some(found)
}

/// Read-only initialised data sections (where string literals live).
fn readonly_ranges(pe: &Pe) -> Vec<Range<usize>> {
    pe.sections
        .iter()
        .filter(|s| {
            s.chars & SCN_CNT_INITIALIZED_DATA != 0
                && s.chars & (SCN_MEM_WRITE | SCN_MEM_EXECUTE | SCN_MEM_DISCARDABLE) == 0
        })
        .map(|s| s.raw_ptr as usize..s.raw_ptr as usize + s.raw_size.min(s.vsize.max(1)) as usize)
        .collect()
}

fn is_debug_section(name: &[u8]) -> bool {
    name.starts_with(b".debug") || name.starts_with(b".zdebug")
}

/// COFF symbols, MinGW debug sections, overlay and certificate table.
fn tail(pe: &Pe, p: &mut Patcher, ctx: &mut Ctx) -> Result<usize> {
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
    let mut pieces: Vec<(Range<usize>, &'static str)> = Vec::new(); // (range, kind)
    let mut marks: Vec<(usize, &'static str)> = vec![(image_end, "overlay")];
    if let Some(s) = &symtab {
        if s.start >= image_end {
            marks.push((s.start, "symtab"));
            marks.push((s.end, "overlay"));
        }
    }
    if let Some((_, c)) = &cert {
        if c.start >= image_end {
            marks.push((c.start, "cert"));
            marks.push((c.end, "overlay"));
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
        .any(|(r, k)| *k == "overlay" && p.bytes()[r.clone()].iter().any(|&b| b != 0));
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
        || (drop_overlay && pieces.iter().any(|(_, k)| *k == "overlay"));
    if drop_symtab && symtab_in_image && !symtab_cut {
        let r = symtab.clone().unwrap();
        let n = p.zero(r)?;
        ctx.change(PassId::PeCoffSymbols, "COFF symbol table zeroed", n);
    }
    if drop_symtab {
        p.overwrite(pe.coff + 8, &[0; 8])?;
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
        p.set_u16(pe.coff + 2, keep_count as u16)?;
        let mem_end = pe.sections[..keep_count]
            .iter()
            .map(|s| s.mem_end())
            .max()
            .unwrap_or(0);
        let size_of_image =
            align_up(u64::from(mem_end), u64::from(pe.section_alignment.max(1))) as u32;
        p.set_u32(pe.opt + 56, size_of_image)?;
    }

    let mut out = p.bytes()[..kept_end].to_vec();
    let mut new_cert_at = None;
    let keep = |kind: &str| match kind {
        "symtab" => !drop_symtab,
        "cert" => !drop_cert,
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
                "symtab" => (
                    PassId::PeCoffSymbols,
                    "removed COFF symbol and string tables",
                ),
                "cert" => (
                    PassId::PeAuthenticode,
                    "removed the Authenticode certificate table",
                ),
                _ => (PassId::PeOverlay, "removed overlay data"),
            };
            ctx.change(what.0, what.1, r.len());
            continue;
        }
        if *kind == "cert" {
            out.resize(align_up(out.len() as u64, 8) as usize, 0);
            new_cert_at = Some(out.len());
        } else if *kind == "symtab" && out.len() != r.start {
            p.set_u32(pe.coff + 8, out.len() as u32)?;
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

#[cfg(test)]
mod tests {
    use super::resource_data_entries;

    /// A directory whose entries all point back to itself, plus one data entry: the walk must
    /// visit it once (a cyclic tree used to make the walk grow exponentially).
    #[test]
    fn cyclic_resource_directory_terminates() {
        const N: usize = 1000;
        let mut d = vec![0u8; 16 + (N + 1) * 8 + 16];
        d[14..16].copy_from_slice(&((N + 1) as u16).to_le_bytes());
        for e in 0..N {
            let at = 16 + e * 8;
            d[at + 4..at + 8].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        }
        let data_entry = (16 + (N + 1) * 8) as u32;
        let at = 16 + N * 8;
        d[at + 4..at + 8].copy_from_slice(&data_entry.to_le_bytes());
        let found = resource_data_entries(&d, 0, 0x8000_0000).unwrap();
        assert_eq!(found, vec![data_entry as usize]);
    }
}
