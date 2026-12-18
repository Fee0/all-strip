//! Remove metadata from ELF, PE and Mach-O binaries without changing how they run.
//!
//! Every removal is a *pass* with a stable id (see [`PASSES`]) that a [`Config`] enables or
//! disables. [`strip`] runs the enabled passes and returns the new bytes with a [`Report`] of
//! what changed, what was skipped and what metadata remains.
//!
//! Design rules:
//! - Data the loader maps is never moved. It is overwritten in place (zeroed, or replaced by a
//!   neutral value of the same size); only the unloaded tail of a file is rebuilt.
//! - Every in-place write is recorded, and the output is rejected if any byte of the loaded
//!   image changed outside a recorded edit, or if it no longer parses.
//! - Passes decline when they judge themselves unsafe for the given binary (for example section
//!   header removal on an Android library) unless the pass is forced ([`Config::force`]).
//!
//! # Example
//!
//! ```
//! use all_strip_core::{Config, PassId, Preset};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut config = Config::preset(Preset::Default);
//! // Pass ids and globs as in `astrip --list-passes`, or from a `PassId`.
//! config.disable("pe.*")?;
//! config.set_mode(PassId::ElfBuildId.as_str(), "zero")?;
//! config.add_scrub_path("/home/alice/project", "/src")?;
//!
//! let input = std::fs::read(std::env::current_exe()?)?;
//! let (output, report) = all_strip_core::strip(&input, &config)?;
//! for change in &report.changes {
//!     println!("{}: {} ({} bytes)", change.pass, change.what, change.bytes);
//! }
//! assert_eq!(report.output_size, output.len());
//! # Ok(())
//! # }
//! ```

#![warn(missing_docs)]

mod bytes;
mod config;
mod ctx;
mod detect;
mod elf;
mod env;
mod error;
mod go;
mod hash;
mod macho;
mod pass;
mod patcher;
mod pe;
mod pipeline;
mod report;
mod rust;
mod scrub;
mod toolchain;
mod validate;

pub use config::{Config, Preset, ScrubPath};
pub use detect::{Format, detect};
pub use env::{ApplePlatform, Env};
pub use error::{Error, Result};
pub use pass::{PASSES, PassId, PassInfo, Risk, Target};
pub use report::{Change, Report, Residue, ScrubMatch, Skip};
pub use toolchain::Toolchain;

use ctx::Ctx;
use pipeline::{Input, Stripped};

/// Strips `input` according to `config`.
///
/// Returns the output bytes (identical to the input when nothing applied) and a report.
/// Fails without output when the input is unsupported or malformed, or when the result does
/// not pass validation.
pub fn strip(input: &[u8], config: &Config) -> Result<(Vec<u8>, Report)> {
    let format = detect(input)?;
    let mut ctx = Ctx::new(config, Report::new(format, input.len()));
    let strip_as = match format {
        Format::Elf => <elf::Image as Input>::strip,
        Format::Pe => <pe::Image as Input>::strip,
        Format::MachO => <macho::Image as Input>::strip,
        Format::MachOFat => <macho::Fat as Input>::strip,
    };
    let Stripped {
        patcher: p,
        preserved,
        kind,
    } = strip_as(input.to_vec(), &mut ctx)?;

    let mut report = ctx.report;
    report.kind = kind;
    if report.changed() && config.validates() {
        validate::check_preserved(input, p.bytes(), preserved, p.allowed())?;
        if let Some(at) = p.code_edit() {
            return Err(Error::Validation(format!(
                "byte at {at:#x}, in machine code, was edited"
            )));
        }
        validate::check_parses(p.bytes(), format)?;
        // Android's linker refuses files that fail its checks. Judge all-strip's edit, not the
        // input: an input that already fails gets a warning, not a refusal.
        if report.env.is_some_and(Env::is_android) {
            if let Some(why) = elf::bionic_problem(p.bytes()) {
                if elf::bionic_problem(input).is_none() {
                    return Err(Error::Validation(format!(
                        "Android's linker would refuse the output: {why}"
                    )));
                }
                report.warnings.push(format!(
                    "Android's linker refuses this file (it did before stripping): {why}"
                ));
            }
        }
    }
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
