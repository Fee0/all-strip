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
    DIR_CLR, DLL_FORCE_INTEGRITY, Pe, SCN_CNT_INITIALIZED_DATA, SCN_MEM_DISCARDABLE,
    SCN_MEM_EXECUTE, SCN_MEM_WRITE, checksum,
};

use crate::bytes::{Endian, span};
use crate::ctx::Ctx;
use crate::env::Env;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;
use crate::pipeline::Container;
use crate::toolchain::Toolchain;

/// The environment the optional header's subsystem names (values from the PE format spec).
fn subsystem_env(data: &[u8], pe: &Pe) -> Env {
    match Endian::Little.u16(data, pe.opt + parse::opt_hdr::SUBSYSTEM) {
        Ok(2 | 3) => Env::Windows,
        Ok(1) => Env::WindowsNative,
        Ok(9) => Env::WindowsCe,
        Ok(10..=13) => Env::Efi,
        Ok(14) => Env::Xbox,
        Ok(16) => Env::WindowsBoot,
        _ => Env::Unknown,
    }
}

/// A PE executable or DLL being stripped.
pub(crate) struct Image {
    /// The parsed headers; re-parsed from the output before the final values are derived.
    pe: Pe,
    /// The input's checksum: a zero checksum is only recomputed when the pass is forced.
    original_checksum: u32,
    /// The Rich header, between the DOS stub and the PE header.
    rich: Option<Range<usize>>,
    env: Env,
    /// The input carries an Authenticode signature.
    signed: bool,
    /// `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`: Windows loads the image only with a valid
    /// signature (PE format spec: "Code Integrity checks are enforced").
    force_integrity: bool,
}

impl Image {
    /// Why the image does not load without a valid signature, if it does not.
    fn signature_required(&self) -> Option<&'static str> {
        if self.force_integrity {
            Some("Windows loads this image only with a valid signature (FORCE_INTEGRITY)")
        } else if self.env == Env::WindowsNative {
            Some("if this is a kernel-mode driver, Windows loads it only when it is signed")
        } else if self.env == Env::Efi {
            Some("with Secure Boot on, the firmware starts it only with a valid signature")
        } else {
            None
        }
    }
}

impl Container for Image {
    fn parse(data: &[u8], _: &Ctx) -> Result<Self> {
        let pe = Pe::parse(data)?;
        Ok(Image {
            original_checksum: pe.checksum,
            env: subsystem_env(data, &pe),
            signed: pe.cert(data).is_some(),
            force_integrity: Endian::Little
                .u16(data, pe.opt + parse::opt_hdr::DLL_CHARACTERISTICS)
                .is_ok_and(|c| c & DLL_FORCE_INTEGRITY != 0),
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
        ctx.set_env(self.env);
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
            && crate::bytes::contains(p.bytes(), b"GCC: (")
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
        timestamps::dir_timestamps(pe, p, ctx)?;
        header::versions(pe, p, ctx)?;
        resources::version_info(pe, p, ctx)
    }

    /// Read-only initialised data sections (where string literals live).
    fn readonly_ranges(&self, p: &Patcher) -> Vec<Range<usize>> {
        self.pe
            .sections
            .iter()
            .filter(|s| {
                s.chars & SCN_CNT_INITIALIZED_DATA != 0
                    && s.chars & (SCN_MEM_WRITE | SCN_MEM_EXECUTE | SCN_MEM_DISCARDABLE) == 0
            })
            .map(|s| {
                let size = s.raw_size.min(s.vsize.max(1));
                span(s.raw_ptr.into(), size.into(), p.len())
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
        // Only when something changed (an unchanged file is returned as it was), and a zero
        // checksum only when the pass is forced.
        let forced = ctx.forced(PassId::PeChecksum);
        if ctx.on(PassId::PeChecksum)
            && (self.original_checksum != 0 || forced)
            && (ctx.changed() || forced)
        {
            let sum = checksum(p.bytes(), pe.checksum_at());
            let n = p.overwrite(pe.checksum_at(), &sum.to_le_bytes())?;
            ctx.change(PassId::PeChecksum, "checksum recomputed", n);
        }
        // With the pass off, the checksum an edit left stale shows the file was edited. (A
        // checksum that was stale before is not the pass's to fix unless it is forced.)
        if !ctx.on(PassId::PeChecksum)
            && self.original_checksum != 0
            && ctx.changed()
            && checksum(p.bytes(), pe.checksum_at()) != self.original_checksum
        {
            ctx.kept(
                PassId::PeChecksum,
                "a stale optional-header checksum (shows the file was edited after linking)",
                None,
            );
        }
        // The PE format spec: the checksum of every driver is checked at load time.
        if self.env == Env::WindowsNative
            && !ctx.on(PassId::PeChecksum)
            && self.original_checksum != 0
            && ctx.changed()
        {
            ctx.warn("the checksum is now wrong, and Windows checks it when it loads a driver (enable pe.checksum)");
        }
        let still_signed = pe.cert(p.bytes()).is_some();
        if self.signed && (ctx.changed() || !still_signed) {
            match self.signature_required() {
                Some(why) if still_signed => ctx.warn(format!(
                    "the Authenticode signature is now invalid, and {why}; re-sign the file"
                )),
                Some(why) => ctx.warn(format!(
                    "the Authenticode signature was removed, and {why}; re-sign the file"
                )),
                None if still_signed => ctx.warn(
                    "the Authenticode signature is now invalid (enable pe.authenticode to remove it)",
                ),
                None => {}
            }
        }
        Ok(())
    }

    fn residue(&self, ctx: &mut Ctx) {
        ctx.residue("import and export names", "required by the loader");
        ctx.residue(
            "manifest, .pdata/.xdata, relocations, TLS and load config",
            "required at run time",
        );
    }
}
