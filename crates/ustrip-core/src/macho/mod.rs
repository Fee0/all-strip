//! Mach-O passes.
//!
//! Everything is edited in place: load commands are rewritten inside the header area, the symbol
//! and string tables inside their own span of __LINKEDIT. The file only shrinks when the code
//! signature at its end is removed. Fat files are processed slice by slice at fixed offsets.

mod parse;
mod sig;
mod symtab;
mod trie;

use std::ops::Range;

use parse::{
    LC_BUILD_VERSION, LC_CODE_SIGNATURE, LC_DATA_IN_CODE, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO,
    LC_DYLD_INFO_ONLY, LC_FUNCTION_STARTS, LC_ID_DYLIB, LC_RPATH, LC_SOURCE_VERSION, LC_UUID,
    MH_BUNDLE, MH_DYLIB, MH_EXECUTE, MachO, Segment, arch_name,
};

use crate::bytes::{Endian, Patcher, align_up};
use crate::ctx::Ctx;
use crate::error::{Error, Result};
use crate::hash;
use crate::pass::{MachoRpathMode, Mode, PassId, UuidMode};

/// Runs all enabled Mach-O passes on a thin file.
pub(crate) fn run_thin(input: &[u8], ctx: &mut Ctx) -> Result<(Patcher, usize)> {
    run_slice(input.to_vec(), ctx, true)
}

/// Runs all enabled Mach-O passes on every slice of a fat file. Slices keep their offsets.
pub(crate) fn run_fat(input: &[u8], ctx: &mut Ctx) -> Result<(Patcher, usize)> {
    let mut out = Patcher::new(input.to_vec(), Endian::Big);
    let p = &mut out;
    let wide = p.u32(0)? == crate::detect::FAT_MAGIC_64;
    let n = p.u32(4)? as usize;
    let entry = if wide { 32 } else { 20 };
    let mut arches = Vec::new();
    for k in 0..n {
        let at = 8 + k * entry;
        let cputype = p.u32(at)?;
        let (off, size) = if wide {
            (
                p.word(at + 8, true)? as usize,
                p.word(at + 16, true)? as usize,
            )
        } else {
            (p.u32(at + 8)? as usize, p.u32(at + 12)? as usize)
        };
        let slice = p.get(off, size)?.to_vec();
        ctx.label = format!("[{}] ", arch_name(cputype));
        arches.push(arch_name(cputype));
        let (sub, _) = run_slice(slice, ctx, false)?;
        if sub.allowed().is_empty() && sub.len() == size {
            continue;
        }
        let new_size = sub.len();
        p.splice(off, &sub)?;
        if new_size < size {
            p.zero(off + new_size..off + size)?;
            if wide {
                p.set_word(at + 16, new_size as u64, true)?;
            } else {
                p.set_u32(at + 12, new_size as u32)?;
            }
        }
    }
    ctx.label.clear();
    ctx.report.kind = format!("Mach-O universal ({})", arches.join(", "));
    let len = out.len();
    Ok((out, len))
}

/// Processes one thin Mach-O image. `top` is false inside a fat file (no truncation of the file
/// itself, report kind set by the caller).
fn run_slice(data: Vec<u8>, ctx: &mut Ctx, top: bool) -> Result<(Patcher, usize)> {
    let mut m = MachO::parse(&data)?;
    let mut out = Patcher::new(data, m.endian);
    let p = &mut out;
    if top {
        ctx.report.kind = m.describe();
    }
    if !matches!(m.filetype, MH_EXECUTE | MH_DYLIB | MH_BUNDLE) {
        return Err(Error::Unsupported(format!(
            "{}{}: only executables, dylibs and bundles are supported",
            ctx.label,
            m.describe()
        )));
    }
    let changes_before = ctx.report.changes.len();
    let segs = m.segments();
    detect_toolchains(&segs, p, ctx);
    let sig_cmd = m.find(LC_CODE_SIGNATURE);
    let signature = sig_cmd.and_then(|i| {
        let (o, s) = m.linkedit_data(i);
        sig::parse(p.bytes(), o, s)
    });

    // Section data.
    zero_segment(p, ctx, &segs, b"__DWARF", PassId::MachoDwarf, "DWARF")?;
    if segs.iter().any(|s| s.name == b"__DWARF") {
        ctx.residue(
            "__DWARF section sizes (compressed DWARF is as long as the paths it held compress to)",
            "the zeroed sections keep their size, since __LINKEDIT would have to move",
        );
    }
    zero_segment(
        p,
        ctx,
        &segs,
        b"__LLVM",
        PassId::MachoBitcode,
        "embedded bitcode",
    )?;
    crate::scrub::run(p, ctx, &readonly_ranges(&segs))?;
    crate::langs::run(p, ctx)?;

    // __LINKEDIT.
    let outcome = symtab::run(&mut m, p, ctx)?;
    if let Some(keep) = outcome.kept_exports {
        trim_exports(&m, p, ctx, &keep)?;
    }
    for (cmd, id, what) in [
        (
            LC_FUNCTION_STARTS,
            PassId::MachoFunctionStarts,
            "LC_FUNCTION_STARTS",
        ),
        (LC_DATA_IN_CODE, PassId::MachoDataInCode, "LC_DATA_IN_CODE"),
    ] {
        if ctx.on(id) {
            while let Some(i) = m.find(cmd) {
                let (o, s) = m.linkedit_data(i);
                let n = p.zero(o..o + s)?;
                let size = m.cmds.remove(i).data.len();
                ctx.change(id, format!("removed {what}"), n + size);
            }
        }
    }

    // Load commands.
    let uuid_mode = ctx.mode::<UuidMode>();
    if ctx.on(PassId::MachoUuid) && uuid_mode != UuidMode::Hash {
        if let Some(i) = m.find(LC_UUID) {
            let v = if uuid_mode == UuidMode::Random {
                hash::random_bytes(16)
            } else {
                vec![0; 16]
            };
            m.cmds[i].data[8..24].copy_from_slice(&v);
            ctx.change(
                PassId::MachoUuid,
                format!("LC_UUID set ({})", uuid_mode.name()),
                16,
            );
        }
    }
    if ctx.on(PassId::MachoToolVersions) {
        if let Some(i) = m.find(LC_BUILD_VERSION) {
            let ntools = m.get32(i, 20) as usize;
            if ntools > 0 {
                m.cmds[i].data.truncate(24);
                m.set32(i, 4, 24);
                m.set32(i, 20, 0);
                ctx.change(
                    PassId::MachoToolVersions,
                    format!("removed {ntools} tool versions"),
                    8 * ntools,
                );
            }
        }
    }
    if ctx.on(PassId::MachoSourceVersion) {
        if let Some(i) = m.find(LC_SOURCE_VERSION) {
            if m.cmds[i].data[8..16].iter().any(|&b| b != 0) {
                m.cmds[i].data[8..16].fill(0);
                ctx.change(PassId::MachoSourceVersion, "LC_SOURCE_VERSION zeroed", 8);
            }
        }
    }
    if ctx.on(PassId::MachoDylibTimestamps) {
        let mut n = 0;
        for i in 0..m.cmds.len() {
            if MachO::is_dylib_cmd(m.cmds[i].cmd) {
                let want = if m.cmds[i].cmd == LC_ID_DYLIB { 1 } else { 2 };
                if m.get32(i, 12) != want {
                    m.set32(i, 12, want);
                    n += 4;
                }
            }
        }
        ctx.change(
            PassId::MachoDylibTimestamps,
            "dylib timestamps neutralised",
            n,
        );
    }
    if ctx.on(PassId::MachoRpath) {
        let all = ctx.mode::<MachoRpathMode>() == MachoRpathMode::Remove;
        let mut i = 0;
        while i < m.cmds.len() {
            if m.cmds[i].cmd == LC_RPATH {
                let path = m.lc_str(i, 8);
                if all || path.first() == Some(&b'/') {
                    let size = m.cmds.remove(i).data.len();
                    ctx.change(
                        PassId::MachoRpath,
                        format!("removed LC_RPATH {}", String::from_utf8_lossy(&path)),
                        size,
                    );
                    continue;
                }
            }
            i += 1;
        }
    }

    // Code signature removal: the file is cut at the signature when it is the last thing in it.
    let mut truncate_at = None;
    let arm64 = matches!(m.cputype, 0x0100_000c | 0x0200_000c);
    let mut remove_sig = ctx.on(PassId::MachoCodeSignature);
    if remove_sig
        && arm64
        && !ctx.explicit(PassId::MachoCodeSignature)
        && m.find(LC_CODE_SIGNATURE).is_some()
    {
        ctx.skip(
            PassId::MachoCodeSignature,
            "arm64 code must be signed to run; enable the pass explicitly and re-sign afterwards",
        );
        remove_sig = false;
    }
    if let (true, Some(i)) = (remove_sig, m.find(LC_CODE_SIGNATURE)) {
        let (o, s) = m.linkedit_data(i);
        let others_end = m
            .linkedit_ranges()
            .into_iter()
            .filter(|(_, r)| r.start != o)
            .map(|(_, r)| r.end)
            .max()
            .unwrap_or(0);
        let size = m.cmds.remove(i).data.len();
        if o + s + 16 >= p.len() && others_end <= o {
            truncate_at = Some(o);
            if let Some(le) = segs.iter().find(|s| s.name == b"__LINKEDIT") {
                let Some(filesize) = (o as u64).checked_sub(le.fileoff) else {
                    return Err(Error::Validation(
                        "code signature lies before __LINKEDIT".into(),
                    ));
                };
                let page = if m.cputype == 0x0100_000c {
                    0x4000
                } else {
                    0x1000
                };
                let (fs, vs) = m.seg_size_fields();
                m.set_word(le.cmd, fs, filesize);
                m.set_word(le.cmd, vs, align_up(filesize, page));
            }
        } else {
            p.zero(o..(o + s).min(p.len()))?;
        }
        ctx.change(
            PassId::MachoCodeSignature,
            "removed the code signature",
            s + size,
        );
    }

    // Write the load commands back.
    let old_end = m.hdr_size + m.sizeofcmds;
    let Some(mut area) = m.commands_bytes() else {
        return Err(Error::Validation("load commands grew".into()));
    };
    let new_sizeofcmds = area.len();
    area.resize(m.sizeofcmds, 0);
    p.overwrite(m.hdr_size, &area)?;
    p.set_u32(16, m.cmds.len() as u32)?;
    p.set_u32(20, new_sizeofcmds as u32)?;
    if ctx.on(PassId::MachoHeaderPadding) {
        let first = segs
            .iter()
            .flat_map(|s| s.sections.iter())
            .filter(|s| s.offset > 0 && s.size > 0 && !matches!(s.flags & 0xff, 1 | 0xc | 0x12))
            .map(|s| s.offset as usize)
            .min()
            .unwrap_or(old_end)
            .min(p.len());
        if first > old_end {
            let n = p.zero(old_end..first)?;
            ctx.change(PassId::MachoHeaderPadding, "header padding zeroed", n);
        }
    }

    if let Some(at) = truncate_at {
        p.replace_tail(at, &[]);
    }

    // Derived values, last.
    let m = MachO::parse(p.bytes())?;
    let sig_range = m.find(LC_CODE_SIGNATURE).map(|i| {
        let (o, s) = m.linkedit_data(i);
        o..(o + s).min(p.len())
    });
    if ctx.on(PassId::MachoUuid) && uuid_mode == UuidMode::Hash {
        if let Some(at) = cmd_offset(&m, LC_UUID) {
            let field = at + 8..at + 24;
            let d = uuid_digest(&m, p.bytes(), sig_range.clone());
            let mut u = d[..16].to_vec();
            u[6] = (u[6] & 0x0f) | 0x40;
            u[8] = (u[8] & 0x3f) | 0x80;
            let n = p.overwrite(field.start, &u)?;
            ctx.change(PassId::MachoUuid, "LC_UUID replaced (content hash)", n);
        }
    }
    let changed = ctx.report.changes.len() > changes_before;
    // The signature never moves, so the parsed code directory offsets are still valid.
    if let (true, Some(s), true) = (changed, &signature, sig_range.is_some()) {
        if s.adhoc && ctx.on(PassId::MachoAdhocSignature) {
            match sig::rehash(p, s) {
                Ok(n) => ctx.change(PassId::MachoAdhocSignature, "ad-hoc signature page hashes refreshed", n),
                Err(e) => ctx.warn(format!(
                    "the ad-hoc code signature could not be refreshed ({e}); re-sign with `codesign -s - -f`"
                )),
            }
        } else if s.adhoc {
            ctx.warn("the ad-hoc code signature is now invalid; re-sign with `codesign -s - -f` (arm64 will not run it otherwise)");
        } else {
            ctx.warn(
                "the code signature is now invalid; re-sign the binary before distributing it",
            );
        }
    }

    if let Some(s) = &signature {
        if sig_range.is_some() && !s.identifier.is_empty() {
            ctx.residue(
                format!(
                    "code signature identifier \"{}\"",
                    String::from_utf8_lossy(&s.identifier)
                ),
                "part of the signature (enable macho.code-signature to remove it)",
            );
        }
    }
    ctx.residue(
        "dylib load paths, install name and imported symbol names",
        "required by dyld",
    );
    if m.find(LC_DYLD_EXPORTS_TRIE).is_some()
        || m.find(LC_DYLD_INFO_ONLY).is_some()
        || m.find(LC_DYLD_INFO).is_some()
    {
        ctx.residue(
            "exported symbol names (export trie)",
            "required by dyld for libraries; executables: macho.exported-symbols",
        );
    }
    if ctx
        .report
        .toolchains
        .iter()
        .any(|t| t == "objc" || t == "swift")
    {
        ctx.residue(
            "Objective-C and Swift metadata (class, selector and type names)",
            "read by the runtime",
        );
    }
    ctx.residue("string literals and code", "part of the program");
    let preserved = truncate_at.unwrap_or(p.len());
    Ok((out, preserved))
}

/// Hash of the image for LC_UUID, independent of everything `codesign` adds or changes: the
/// LC_CODE_SIGNATURE command (and so the command count and size), the __LINKEDIT sizes, the
/// signature and its padding. Re-running ustrip on a binary signed after stripping changes
/// nothing then.
fn uuid_digest(m: &MachO, data: &[u8], sig: Option<Range<usize>>) -> [u8; 32] {
    let mut norm = data[..m.hdr_size.min(data.len())].to_vec();
    if norm.len() >= 24 {
        norm[16..24].fill(0); // ncmds, sizeofcmds
    }
    let linkedit = m
        .segments()
        .into_iter()
        .find(|s| s.name == b"__LINKEDIT")
        .map(|s| s.cmd);
    let (fs, vs) = m.seg_size_fields();
    for (i, c) in m.cmds.iter().enumerate() {
        if c.cmd == LC_CODE_SIGNATURE {
            continue;
        }
        let mut d = c.data.clone();
        if c.cmd == LC_UUID && d.len() >= 24 {
            d[8..24].fill(0);
        }
        if Some(i) == linkedit {
            let w = if m.wide { 8 } else { 4 };
            for f in [fs, vs] {
                if let Some(b) = d.get_mut(f..f + w) {
                    b.fill(0);
                }
            }
        }
        norm.extend_from_slice(&d);
    }
    let body_start = (m.hdr_size + m.sizeofcmds).min(data.len());
    let body_end = sig.map_or(data.len(), |r| r.start.clamp(body_start, data.len()));
    let body = hash::trim_trailing_zeros(&data[body_start..body_end]);
    // A signature command added later takes room from the zero padding after the commands.
    let lead = body.iter().position(|&b| b != 0).unwrap_or(body.len());
    norm.extend_from_slice(&body[lead..]);
    hash::digest_excluding(&norm, &[])
}
fn cmd_offset(m: &MachO, cmd: u32) -> Option<usize> {
    let mut at = m.hdr_size;
    for c in &m.cmds {
        if c.cmd == cmd {
            return Some(at);
        }
        at += c.data.len();
    }
    None
}

fn detect_toolchains(segs: &[Segment], p: &Patcher, ctx: &mut Ctx) {
    for s in segs.iter().flat_map(|s| s.sections.iter()) {
        if s.sectname.starts_with(b"__swift5") {
            ctx.toolchain("swift");
        } else if s.sectname.starts_with(b"__objc_") {
            ctx.toolchain("objc");
        } else if s.sectname == b"__go_buildinfo" {
            ctx.toolchain("go");
        }
    }
    crate::langs::detect(p.bytes(), ctx);
}

fn zero_segment(
    p: &mut Patcher,
    ctx: &mut Ctx,
    segs: &[Segment],
    seg: &[u8],
    id: PassId,
    what: &str,
) -> Result<()> {
    if !ctx.on(id) {
        return Ok(());
    }
    let mut n = 0;
    for s in segs
        .iter()
        .filter(|s| s.name == seg)
        .flat_map(|s| s.sections.iter())
    {
        if s.offset > 0 && s.size > 0 {
            n += p.zero(s.offset as usize..(s.offset as usize + s.size as usize).min(p.len()))?;
        }
    }
    ctx.change(id, format!("zeroed {what} sections"), n);
    Ok(())
}

/// Read-only data: the non-code sections of __TEXT and the sections of __DATA_CONST (Go keeps
/// rodata and pclntab there).
fn readonly_ranges(segs: &[Segment]) -> Vec<Range<usize>> {
    const SKIP: [&[u8]; 4] = [
        b"__unwind_info",
        b"__eh_frame",
        b"__gcc_except_tab",
        b"__info_plist",
    ];
    segs.iter()
        .filter(|s| s.name == b"__TEXT" || s.name == b"__DATA_CONST")
        .flat_map(|s| s.sections.iter())
        .filter(|s| {
            s.offset > 0 && s.flags & 0x8000_0400 == 0 && !matches!(s.flags & 0xff, 1 | 0xc | 0x12)
        })
        .filter(|s| !SKIP.contains(&s.sectname.as_slice()))
        .map(|s| s.offset as usize..s.offset as usize + s.size as usize)
        .collect()
}

/// Rebuilds the export trie of an executable with only the names still in the symbol table.
fn trim_exports(
    m: &MachO,
    p: &mut Patcher,
    ctx: &mut Ctx,
    keep: &std::collections::HashSet<Vec<u8>>,
) -> Result<()> {
    let loc = if let Some(i) = m.find(LC_DYLD_EXPORTS_TRIE) {
        Some(m.linkedit_data(i))
    } else {
        m.find(LC_DYLD_INFO_ONLY)
            .or(m.find(LC_DYLD_INFO))
            .map(|i| (m.get32(i, 40) as usize, m.get32(i, 44) as usize))
    };
    let Some((off, size)) = loc.filter(|&(_, s)| s > 0) else {
        return Ok(());
    };
    let Some(entries) = trie::parse(p.get(off, size)?) else {
        ctx.skip(
            PassId::MachoExportedSymbols,
            "export trie could not be parsed",
        );
        return Ok(());
    };
    let kept: Vec<_> = entries
        .iter()
        .filter(|(n, _)| keep.contains(n) || n.as_slice() == b"__mh_execute_header")
        .cloned()
        .collect();
    if kept.len() == entries.len() {
        return Ok(());
    }
    let mut t = trie::build(&kept);
    if t.len() > size {
        ctx.skip(
            PassId::MachoExportedSymbols,
            "rebuilt export trie would not fit",
        );
        return Ok(());
    }
    t.resize(size, 0);
    let n = p.overwrite(off, &t)?;
    ctx.change(
        PassId::MachoExportedSymbols,
        format!(
            "removed {} names from the export trie",
            entries.len() - kept.len()
        ),
        n,
    );
    Ok(())
}
