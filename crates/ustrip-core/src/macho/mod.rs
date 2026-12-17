//! Mach-O passes.
//!
//! Everything is edited in place: load commands are rewritten inside the header area, the symbol
//! and string tables inside their own span of __LINKEDIT. The file only shrinks when the code
//! signature at its end is removed. Fat files are processed slice by slice at fixed offsets.

mod commands;
mod fat;
mod linkedit;
pub(crate) mod parse;
mod sections;
mod sig;
mod symtab;
mod trie;
mod uuid;

use parse::{
    LC_CODE_SIGNATURE, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY, MH_BUNDLE, MH_DYLIB,
    MH_EXECUTE, MachO, Segment,
};

use crate::ctx::Ctx;
use crate::error::{Error, Result};
use crate::patcher::Patcher;
use crate::toolchain::Toolchain;

pub(crate) use fat::run as run_fat;

/// Runs all enabled Mach-O passes on a thin file.
pub(crate) fn run_thin(input: &[u8], ctx: &mut Ctx) -> Result<(Patcher, usize)> {
    run_slice(input.to_vec(), ctx, true)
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
    let signature = m.find(LC_CODE_SIGNATURE).and_then(|i| {
        let (o, s) = m.linkedit_data(i);
        sig::parse(p.bytes(), o, s)
    });

    // Section data.
    sections::dwarf_and_bitcode(p, ctx, &segs)?;
    crate::scrub::run(p, ctx, &sections::readonly_ranges(&segs))?;
    crate::go::run(p, ctx)?;

    // __LINKEDIT.
    let outcome = symtab::run(&mut m, p, ctx)?;
    if let Some(keep) = outcome.kept_exports {
        linkedit::trim_exports(&m, p, ctx, &keep)?;
    }
    linkedit::drop_tables(&mut m, p, ctx)?;

    // Load commands.
    uuid::set(&mut m, ctx);
    commands::edit(&mut m, ctx);
    let truncate_at = sig::remove(&mut m, p, ctx, &segs)?;
    commands::write_back(&m, p, ctx, &segs)?;
    if let Some(at) = truncate_at {
        p.replace_tail(at, &[]);
    }

    // Derived values, last.
    let m = MachO::parse(p.bytes())?;
    let sig_range = m.find(LC_CODE_SIGNATURE).map(|i| {
        let (o, s) = m.linkedit_data(i);
        o..(o + s).min(p.len())
    });
    uuid::replace_with_hash(&m, p, ctx, sig_range.clone())?;
    if let (Some(s), Some(_)) = (&signature, &sig_range) {
        let changed = ctx.report.changes.len() > changes_before;
        sig::after_edits(p, ctx, s, changed);
    }

    residue(&m, ctx);
    let preserved = truncate_at.unwrap_or(p.len());
    Ok((out, preserved))
}

fn residue(m: &MachO, ctx: &mut Ctx) {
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
        .any(|t| matches!(t, Toolchain::Objc | Toolchain::Swift))
    {
        ctx.residue(
            "Objective-C and Swift metadata (class, selector and type names)",
            "read by the runtime",
        );
    }
    ctx.residue("string literals and code", "part of the program");
}

fn detect_toolchains(segs: &[Segment], p: &Patcher, ctx: &mut Ctx) {
    for s in segs.iter().flat_map(|s| s.sections.iter()) {
        if s.sectname.starts_with(b"__swift5") {
            ctx.toolchain(Toolchain::Swift);
        } else if s.sectname.starts_with(b"__objc_") {
            ctx.toolchain(Toolchain::Objc);
        } else if s.sectname == b"__go_buildinfo" {
            ctx.toolchain(Toolchain::Go);
        }
    }
    crate::toolchain::detect(p.bytes(), ctx);
}
