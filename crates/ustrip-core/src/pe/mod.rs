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
use crate::toolchain::Toolchain;

/// Runs all enabled PE passes. Returns the output and the length of the prefix that kept its
/// position.
pub(crate) fn run(input: &[u8], ctx: &mut Ctx) -> Result<(Patcher, usize)> {
    let pe = Pe::parse(input)?;
    let mut out = Patcher::new(input.to_vec(), Endian::Little);
    let p = &mut out;
    ctx.report.kind = pe.describe();
    let original_checksum = pe.checksum;
    let rich = header::rich_range(&pe, p);
    if rich.is_some() {
        ctx.toolchain(Toolchain::Msvc);
    }
    if pe.dir(p.bytes(), DIR_CLR).is_some() {
        ctx.toolchain(Toolchain::Dotnet);
        ctx.residue(
            ".NET metadata (type and member names, assembly identity, MVID)",
            "read by the runtime; not modified",
        );
    }
    if pe.sections.iter().any(|s| s.name == b".CRT")
        && !crate::bytes::find_all(p.bytes(), b"GCC: (").is_empty()
    {
        ctx.toolchain(Toolchain::Mingw);
    }
    crate::toolchain::detect(p.bytes(), ctx);

    // In place. Rebasing first: it rewrites pointers that later passes leave alone.
    rebase::image_base(&pe, p, ctx)?;
    header::rich_and_stub(&pe, p, ctx, rich)?;
    debug_dir::debug_directory(&pe, p, ctx)?;
    if ctx.on(PassId::PeDirTimestamps) {
        timestamps::dir_timestamps(&pe, p, ctx)?;
    }
    header::versions(&pe, p, ctx)?;
    if ctx.on(PassId::PeVersionInfo) {
        resources::version_info(&pe, p, ctx)?;
    }
    crate::scrub::run(p, ctx, &readonly_ranges(&pe))?;
    crate::go::run(p, ctx)?;

    // Structural: COFF symbols, trailing debug sections, overlay and certificate.
    let preserved = tail::tail(&pe, p, ctx)?;

    // Final values derived from the output.
    let pe = Pe::parse(p.bytes())?;
    timestamps::coff_timestamp(&pe, p, ctx)?;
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
