//! Remove identifying metadata from ELF, PE and Mach-O binaries without changing how they run.
//!
//! Every removal is a *pass* with a stable id (see [`PASSES`]) that a [`Config`] enables or
//! disables. [`strip`] runs the enabled passes and returns the new bytes with a [`Report`] of
//! what changed, what was skipped and what identifying data remains.
//!
//! Design rules:
//! - Data the loader maps is never moved. It is overwritten in place (zeroed, or replaced by a
//!   neutral value of the same size); only the unloaded tail of a file is rebuilt.
//! - Every in-place write is recorded, and the output is rejected if any byte of the loaded
//!   image changed outside a recorded edit, or if it no longer parses.
//! - Passes refuse when they judge themselves unsafe for the given binary (for example section
//!   header removal on a shared library) unless the pass was enabled explicitly.

mod bytes;
mod config;
mod ctx;
mod detect;
mod elf;
mod error;
mod go;
mod hash;
mod macho;
mod pass;
mod patcher;
mod pe;
mod pipeline;
mod report;
mod scrub;
mod toolchain;
mod validate;

pub use config::{Config, Preset, ScrubPath};
pub use detect::{Format, detect};
pub use error::{Error, Result};
pub use pass::{PASSES, PassId, PassInfo, Risk, Target, find_pass};
pub use report::{Change, Report, Residue, Skip};

use ctx::Ctx;

/// Strips `input` according to `config`.
///
/// Returns the output bytes (identical to the input when nothing applied) and a report.
/// Fails without output when the input is unsupported or malformed, or when the result does
/// not pass validation.
pub fn strip(input: &[u8], config: &Config) -> Result<(Vec<u8>, Report)> {
    let format = detect(input)?;
    let mut ctx = Ctx::new(config, Report::new(format, input.len()));
    let (p, preserved_end) = match format {
        Format::Elf => pipeline::run::<elf::Image>(input.to_vec(), &mut ctx)?,
        Format::Pe => pipeline::run::<pe::Image>(input.to_vec(), &mut ctx)?,
        Format::MachO => pipeline::run::<macho::Image>(input.to_vec(), &mut ctx)?,
        Format::MachOFat => macho::run_fat(input, &mut ctx)?,
    };

    if ctx.changed() && config.validates() {
        validate::check_preserved(input, p.bytes(), preserved_end, p.allowed())?;
        validate::check_parses(p.bytes(), format)?;
    }
    let mut report = ctx.report;
    let out = if report.changed() {
        p.into_bytes()
    } else {
        // Freed first: a third copy of the file is not needed.
        drop(p);
        input.to_vec()
    };
    report.output_size = out.len();
    Ok((out, report))
}
