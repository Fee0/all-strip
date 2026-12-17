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

use std::ops::Range;

use parse::{
    LC_CODE_SIGNATURE, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY, MH_BUNDLE, MH_DYLIB,
    MH_EXECUTE, MachO, Segment,
};

use crate::bytes::Endian;
use crate::ctx::Ctx;
use crate::error::{Error, Result};
use crate::patcher::Patcher;
use crate::pipeline::Container;
use crate::toolchain::Toolchain;

pub(crate) use fat::run as run_fat;

/// A thin Mach-O executable, dylib or bundle being stripped (alone or as a slice of a fat file).
pub(crate) struct Image {
    /// The header and load commands. Passes edit the commands here; they are written back
    /// before the file is cut, and re-parsed from the output for the final values.
    m: MachO,
    /// Segments as parsed from the input.
    segs: Vec<Segment>,
    signature: Option<sig::Signature>,
    /// Report changes before this image, so a fat slice knows whether it changed anything.
    changes_before: usize,
}

impl Container for Image {
    fn parse(data: &[u8], ctx: &Ctx) -> Result<Self> {
        let m = MachO::parse(data)?;
        if !matches!(m.filetype, MH_EXECUTE | MH_DYLIB | MH_BUNDLE) {
            return Err(Error::Unsupported(format!(
                "{}{}: only executables, dylibs and bundles are supported",
                ctx.label,
                m.describe()
            )));
        }
        let segs = m.segments();
        let signature = m.find(LC_CODE_SIGNATURE).and_then(|i| {
            let (o, s) = m.linkedit_data(i);
            sig::parse(data, o, s)
        });
        Ok(Image {
            m,
            segs,
            signature,
            changes_before: ctx.report.changes.len(),
        })
    }

    fn endian(&self) -> Endian {
        self.m.endian
    }

    fn describe(&self) -> String {
        self.m.describe()
    }

    fn inspect(&mut self, _: &Patcher, ctx: &mut Ctx) {
        for s in self.segs.iter().flat_map(|s| s.sections.iter()) {
            if s.sectname.starts_with(b"__swift5") {
                ctx.toolchain(Toolchain::Swift);
            } else if s.sectname.starts_with(b"__objc_") {
                ctx.toolchain(Toolchain::Objc);
            } else if s.sectname == b"__go_buildinfo" {
                ctx.toolchain(Toolchain::Go);
            }
        }
    }

    fn in_place(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
        sections::dwarf_and_bitcode(p, ctx, &self.segs)
    }

    fn readonly_ranges(&self, _: &Patcher) -> Vec<Range<usize>> {
        sections::readonly_ranges(&self.segs)
    }

    /// __LINKEDIT, then the load commands, then the signature; the file is cut only when the
    /// signature at its end goes.
    fn rebuild(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<usize> {
        let m = &mut self.m;
        let outcome = symtab::run(m, p, ctx)?;
        if let Some(keep) = outcome.kept_exports {
            linkedit::trim_exports(m, p, ctx, &keep)?;
        }
        linkedit::drop_tables(m, p, ctx)?;
        uuid::set(m, ctx);
        commands::edit(m, ctx);
        let truncate_at = sig::remove(m, p, ctx, &self.segs)?;
        commands::write_back(m, p, ctx, &self.segs)?;
        if let Some(at) = truncate_at {
            p.replace_tail(at, &[]);
        }
        Ok(truncate_at.unwrap_or(p.len()))
    }

    fn finalize(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
        self.m = MachO::parse(p.bytes())?;
        let m = &self.m;
        let sig_range = m.find(LC_CODE_SIGNATURE).map(|i| {
            let (o, s) = m.linkedit_data(i);
            o..(o + s).min(p.len())
        });
        uuid::replace_with_hash(m, p, ctx, sig_range.clone())?;
        if let (Some(s), Some(_)) = (&self.signature, &sig_range) {
            let changed = ctx.report.changes.len() > self.changes_before;
            sig::after_edits(p, ctx, s, changed);
        }
        Ok(())
    }

    fn residue(&self, ctx: &mut Ctx) {
        let m = &self.m;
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
}
