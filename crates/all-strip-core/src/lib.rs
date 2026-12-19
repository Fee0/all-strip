//! Remove metadata from ELF, PE, Mach-O and WebAssembly binaries without changing how they run.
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
#[cfg(test)]
mod props;
mod report;
mod rust;
mod scrub;
mod toolchain;
mod validate;
mod wasm;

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
    match format {
        Format::Elf => strip_as::<elf::Image>(input, format, config),
        Format::Pe => strip_as::<pe::Image>(input, format, config),
        Format::MachO => strip_as::<macho::Image>(input, format, config),
        Format::MachOFat => strip_as::<macho::Fat>(input, format, config),
        Format::Wasm => strip_as::<wasm::Module>(input, format, config),
    }
}

/// [`strip`] for an input of `format`, read as an `I`.
fn strip_as<I: Input>(input: &[u8], format: Format, config: &Config) -> Result<(Vec<u8>, Report)> {
    let mut ctx = Ctx::new(config, Report::new(format, input.len()));
    let Stripped {
        patcher: p,
        preserved,
        kind,
    } = I::strip(input.to_vec(), &mut ctx)?;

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
        if let Some(warning) = I::check_output(report.env, input, p.bytes(), p.allowed())? {
            report.warnings.push(warning);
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
