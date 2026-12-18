//! Rust payloads in loaded sections: the crate metadata of a Rust dylib (`.rustc`, which only
//! rustc reads) and cargo-auditable's dependency list (`.dep-v0`, which only SBOM and
//! vulnerability scanners read). Both are zeroed in place; the section keeps its size and name.
//!
//! On ELF both sections are unloaded and go with the rebuilt tail (`elf/sections.rs`).

use std::ops::Range;

use crate::bytes::contains;
use crate::ctx::Ctx;
use crate::error::Result;
use crate::pass::PassId;
use crate::patcher::Patcher;
use crate::toolchain::Toolchain;

/// The loaded Rust sections of one image, as file ranges.
#[derive(Debug, Default)]
pub(crate) struct RustSections {
    /// `.rustc`, with the pass of the format that owns it.
    pub metadata: Option<(PassId, Range<usize>)>,
    /// `.dep-v0`.
    pub audit: Option<Range<usize>>,
}

/// The name rustc gives the symbol of a proc-macro library's macro table
/// (`__rustc_proc_macro_decls_<hash>__`). rustc loads such a library and reads its `.rustc`.
pub(crate) const PROC_MACRO_DECLS: &[u8] = b"__rustc_proc_macro_decls_";

pub(crate) const METADATA: &str =
    "Rust crate metadata (.rustc: item names, source file names, crate hashes)";
pub(crate) const AUDIT: &str =
    "cargo-auditable dependency list (.dep-v0: every crate with its version and source kind)";

impl RustSections {
    /// Records the Rust toolchain. Before `scrub`, which scrubs Rust source paths only in
    /// Rust binaries: a dylib may hold no other trace of Rust.
    pub fn detect(&self, ctx: &mut Ctx) {
        if self.metadata.is_some() || self.audit.is_some() {
            ctx.toolchain(Toolchain::Rust);
        }
    }
}

pub(crate) fn run(p: &mut Patcher, ctx: &mut Ctx, s: &RustSections) -> Result<()> {
    if let Some((pass, r)) = &s.metadata {
        // The name is in the export table or symbol table; anywhere else in the file it can
        // only make the pass keep data it could have zeroed.
        if contains(p.bytes(), PROC_MACRO_DECLS) {
            ctx.residue(METADATA, "rustc loads this proc-macro library and reads it");
            if ctx.on(*pass) {
                ctx.skip(
                    *pass,
                    "rustc, which loads this proc-macro library, reads it",
                );
            }
        } else if ctx.on(*pass) {
            let n = p.zero(r.clone())?;
            ctx.change(*pass, "zeroed the crate metadata (.rustc)", n);
        } else {
            ctx.kept(*pass, METADATA, None);
        }
    }
    if let Some(r) = &s.audit {
        if ctx.on(PassId::RustAuditData) {
            let n = p.zero(r.clone())?;
            ctx.change(
                PassId::RustAuditData,
                "zeroed the cargo-auditable dependency list (.dep-v0)",
                n,
            );
        } else {
            ctx.kept(PassId::RustAuditData, AUDIT, None);
        }
    }
    Ok(())
}
