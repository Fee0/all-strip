//! PE passes.

mod debug_dir;
mod header;
pub(crate) mod parse;
mod rebase;
mod resources;
mod tail;
mod timestamps;

use std::ops::Range;

use parse::{
    DIR_CLR, DIR_SECURITY, Pe, SCN_CNT_INITIALIZED_DATA, SCN_MEM_DISCARDABLE, SCN_MEM_EXECUTE,
    SCN_MEM_WRITE, checksum,
};

use crate::bytes::Endian;
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;
use crate::pipeline::Container;
use crate::toolchain::Toolchain;

/// A PE executable or DLL being stripped.
pub(crate) struct Image {
    /// The parsed headers; re-parsed from the output before the final values are derived.
    pe: Pe,
    /// The input's checksum: a zero checksum is only recomputed when asked explicitly.
    original_checksum: u32,
    /// The Rich header, between the DOS stub and the PE header.
    rich: Option<Range<usize>>,
}

impl Container for Image {
    fn parse(data: &[u8], _: &Ctx) -> Result<Self> {
        let pe = Pe::parse(data)?;
        Ok(Image {
            original_checksum: pe.checksum,
            pe,
            rich: None,
        })
    }

    fn endian(&self) -> Endian {
        Endian::Little
    }

    fn describe(&self) -> String {
        self.pe.describe()
    }

    fn inspect(&mut self, p: &Patcher, ctx: &mut Ctx) {
        self.rich = header::rich_range(&self.pe, p);
        if self.rich.is_some() {
            ctx.toolchain(Toolchain::Msvc);
        }
        if self.pe.dir(p.bytes(), DIR_CLR).is_some() {
            ctx.toolchain(Toolchain::Dotnet);
            ctx.residue(
                ".NET metadata (type and member names, assembly identity, MVID)",
                "read by the runtime; not modified",
            );
        }
        if self.pe.sections.iter().any(|s| s.name == b".CRT")
            && !crate::bytes::find_all(p.bytes(), b"GCC: (").is_empty()
        {
            ctx.toolchain(Toolchain::Mingw);
        }
    }

    /// Rebasing first: it rewrites pointers that later passes leave alone.
    fn in_place(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
        let pe = &self.pe;
        rebase::image_base(pe, p, ctx)?;
        header::rich_and_stub(pe, p, ctx, self.rich.clone())?;
        debug_dir::debug_directory(pe, p, ctx)?;
        if ctx.on(PassId::PeDirTimestamps) {
            timestamps::dir_timestamps(pe, p, ctx)?;
        }
        header::versions(pe, p, ctx)?;
        if ctx.on(PassId::PeVersionInfo) {
            resources::version_info(pe, p, ctx)?;
        }
        Ok(())
    }

    /// Read-only initialised data sections (where string literals live).
    fn readonly_ranges(&self, _: &Patcher) -> Vec<Range<usize>> {
        self.pe
            .sections
            .iter()
            .filter(|s| {
                s.chars & SCN_CNT_INITIALIZED_DATA != 0
                    && s.chars & (SCN_MEM_WRITE | SCN_MEM_EXECUTE | SCN_MEM_DISCARDABLE) == 0
            })
            .map(|s| {
                s.raw_ptr as usize..s.raw_ptr as usize + s.raw_size.min(s.vsize.max(1)) as usize
            })
            .collect()
    }

    /// COFF symbols, trailing debug sections, overlay and certificate.
    fn rebuild(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<usize> {
        tail::TailPlan::new(&self.pe, p.bytes(), ctx.cfg).apply(&self.pe, p, ctx)
    }

    fn finalize(&mut self, p: &mut Patcher, ctx: &mut Ctx) -> Result<()> {
        self.pe = Pe::parse(p.bytes())?;
        let pe = &self.pe;
        timestamps::coff_timestamp(pe, p, ctx)?;
        let explicit = ctx.explicit(PassId::PeChecksum);
        if ctx.on(PassId::PeChecksum) && (self.original_checksum != 0 || explicit) {
            let sum = checksum(p.bytes(), pe.checksum_at());
            let n = p.overwrite(pe.checksum_at(), &sum.to_le_bytes())?;
            if n > 0 && (ctx.changed() || explicit) {
                ctx.change(PassId::PeChecksum, "checksum recomputed", n);
            }
        }
        if pe.dir(p.bytes(), DIR_SECURITY).is_some() && ctx.changed() {
            ctx.warn(
                "the Authenticode signature is now invalid (enable pe.authenticode to remove it)",
            );
        }
        Ok(())
    }

    fn residue(&self, ctx: &mut Ctx) {
        ctx.residue("import and export names", "required by the loader");
        ctx.residue(
            "manifest, .pdata/.xdata, relocations, TLS and load config",
            "required at run time",
        );
        ctx.residue("string literals and code", "part of the program");
    }
}
