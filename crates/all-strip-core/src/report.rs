//! What a strip run found, changed, skipped and left behind.

use crate::detect::Format;
use crate::env::Env;
use crate::pass::PassId;
use crate::toolchain::Toolchain;

/// One modification made by a pass.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct Change {
    pub pass: PassId,
    pub what: String,
    /// Size of the change: for a removed item its size, for an in-place edit the number of bytes
    /// that differ. A rough measure for the report, not an exact byte diff.
    pub bytes: usize,
}

/// A pass with a reason: in `skipped`, one that was enabled but did not run or ran only partly;
/// in `forced`, one that ran past a check that would have made it decline.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct Skip {
    pub pass: PassId,
    pub reason: String,
}

/// How often a configured scrub path was found and overwritten.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct ScrubMatch {
    pub from: String,
    pub matches: usize,
}

/// Metadata that remains in the output, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct Residue {
    pub what: String,
    pub why: String,
}

/// The result of one strip run.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct Report {
    /// Serialised as `elf`, `pe`, `macho` or `macho-fat`.
    pub format: Format,
    /// Short description such as `ELF64 x86_64 shared library`.
    pub kind: String,
    /// The loader and C library the file is built for (ELF only so far): `linux-glibc`,
    /// `linux-musl`, `android` or `android-<api>`, `freebsd`, `static` or `unknown`.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub env: Option<Env>,
    /// Toolchains and runtimes recognised in the input (`rust`, `go`, `msvc`, ...).
    pub toolchains: Vec<Toolchain>,
    pub input_size: usize,
    pub output_size: usize,
    pub changes: Vec<Change>,
    pub skipped: Vec<Skip>,
    /// Forced passes that went ahead although one of their checks would have made them
    /// decline, with that check's reason.
    pub forced: Vec<Skip>,
    pub residue: Vec<Residue>,
    pub warnings: Vec<String>,
    /// Every configured scrub path with its number of matches, while `scrub.paths` runs.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Vec::is_empty"))]
    pub scrub_paths: Vec<ScrubMatch>,
}

impl Report {
    /// An empty report for an input of `input_size` bytes.
    pub fn new(format: Format, input_size: usize) -> Self {
        Report {
            format,
            kind: String::new(),
            env: None,
            toolchains: Vec::new(),
            input_size,
            output_size: 0,
            changes: Vec::new(),
            skipped: Vec::new(),
            forced: Vec::new(),
            residue: Vec::new(),
            warnings: Vec::new(),
            scrub_paths: Vec::new(),
        }
    }

    /// Whether any pass changed the file.
    pub fn changed(&self) -> bool {
        !self.changes.is_empty()
    }

    /// Total bytes removed or overwritten.
    pub fn bytes_changed(&self) -> usize {
        self.changes.iter().map(|c| c.bytes).sum()
    }
}
