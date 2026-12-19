//! Mach-O passes.
//!
//! Everything is edited in place: load commands are rewritten inside the header area, the symbol
//! and string tables inside their own span of __LINKEDIT. The file only shrinks when the code
//! signature at its end is removed. Fat files are processed slice by slice at fixed offsets.

mod commands;
mod env;
mod fat;
mod linkedit;
pub(crate) mod parse;
mod sections;
mod sig;
mod symtab;
pub(crate) mod trie;
mod uuid;

use std::ops::Range;

use parse::{
    LC_CODE_SIGNATURE, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY, MH_BUNDLE, MH_DYLIB,
    MH_EXECUTE, MachO, Segment,
};

use crate::bytes::Endian;
use crate::ctx::Ctx;
use crate::env::Env;
use crate::error::{Error, Result};
use crate::go::GoPlaces;
use crate::pass::PassId;
use crate::patcher::Patcher;
use crate::pipeline::Container;
use crate::rust::RustSections;
use crate::toolchain::Toolchain;

/// What the export trie keeps, as the report names it.
const EXPORTS: &str = "exported symbol names (export trie)";

pub(crate) use fat::Fat;

/// A thin Mach-O executable, dylib or bundle being stripped (alone or as a slice of a fat file).
pub(crate) struct Image {
    /// The header and load commands. Passes edit the commands here; they are written back
    /// before the file is cut, and re-parsed from the output for the final values.
    m: MachO,
    /// Segments as parsed from the input.
    segs: Vec<Segment>,
    signature: Option<sig::Signature>,
    env: Env,
}

impl Container for Image {
    fn parse(data: &[u8], ctx: &Ctx) -> Result<Self> {
        let m = MachO::parse(data)?;
        if !matches!(m.filetype, MH_EXECUTE | MH_DYLIB | MH_BUNDLE) {
            return Err(Error::Unsupported(format!(
                "{}{}: only executables, dylibs and bundles are supported",
                ctx.label(),
                m.describe()
            )));
        }
        let segs = m.segments();
        let signature = m.find(LC_CODE_SIGNATURE).and_then(|i| {
            let r = m.linkedit_data(i);
            sig::parse(data, r.start, r.len())
        });
        let env = env::detect(&m);
        Ok(Image {
            m,
            segs,
            signature,
            env,
        })
    }

    fn endian(&self) -> Endian {
        self.m.endian
    }

    fn describe(&self) -> String {
        self.m.describe()
    }

    fn inspect(&mut self, _: &Patcher, ctx: &mut Ctx) {
        ctx.set_env(self.env);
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

    fn go_places(&self, _: &Patcher) -> GoPlaces {
        sections::go_places(&self.segs)
    }

    fn rust_sections(&self, _: &Patcher) -> RustSections {
        sections::rust_sections(&self.segs)
    }

    /// Sections marked as holding instructions.
    fn code_ranges(&self, _p: &Patcher) -> Vec<Range<usize>> {
        self.segs
            .iter()
            .flat_map(|s| s.sections.iter())
            .filter(|s| s.has_instructions())
            .map(|s| s.data.clone())
            .collect()
    }

    /// __LINKEDIT, then the load commands, then the signature; the file is cut only when the
    /// signature at its end goes.
    fn rebuild(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<usize> {
        let m = &mut self.m;
        if let Some(keep) = symtab::run(m, p, ctx, &self.segs)? {
            linkedit::trim_exports(m, p, ctx, &keep)?;
        }
        linkedit::drop_tables(m, p, ctx)?;
        uuid::set(m, ctx);
        commands::edit(m, ctx);
        let truncate_at = sig::remove(m, p, ctx, self.env)?;
        commands::write_back(m, p, ctx, &self.segs)?;
        if let Some(at) = truncate_at {
            p.replace_tail(at, &[]);
        }
        Ok(truncate_at.unwrap_or(p.len()))
    }

    fn finalize(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
        self.m = MachO::parse(p.bytes())?;
        let m = &self.m;
        let sig_range = m.find(LC_CODE_SIGNATURE).map(|i| m.linkedit_data(i));
        uuid::replace_with_hash(m, p, ctx, sig_range.clone())?;
        if let (Some(s), Some(_)) = (&self.signature, &sig_range) {
            sig::after_edits(p, ctx, s, self.env, m.needs_signature());
        }
        Ok(())
    }

    fn residue(&self, ctx: &mut Ctx) {
        let m = &self.m;
        ctx.required(
            "dylib load paths, install name and imported symbol names",
            "required by dyld",
        );
        let trie = m.find(LC_DYLD_EXPORTS_TRIE).is_some()
            || m.find(LC_DYLD_INFO_ONLY).is_some()
            || m.find(LC_DYLD_INFO).is_some();
        // In an executable they are `macho.exported-symbols`' to remove; once it ran, what it
        // left is what the program still exports.
        if trie && m.filetype != MH_EXECUTE {
            ctx.residue(
                EXPORTS,
                "the library's interface, which dyld binds programs to",
            );
        } else if trie && !ctx.on(PassId::MachoExportedSymbols) {
            ctx.kept(PassId::MachoExportedSymbols, EXPORTS, None);
        }
        if ctx.has_toolchain(Toolchain::Objc) || ctx.has_toolchain(Toolchain::Swift) {
            ctx.residue(
                "Objective-C and Swift metadata (class, selector and type names)",
                "read by the runtime",
            );
        }
    }
}
