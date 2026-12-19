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
    /// The pass that made it.
    pub pass: PassId,
    /// What was removed or overwritten, such as a section name.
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
    /// The pass.
    pub pass: PassId,
    /// Why it declined, or which check it ran past.
    pub reason: String,
}

/// How often a configured scrub path was found and overwritten.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct ScrubMatch {
    /// The configured string ([`ScrubPath::from`](crate::ScrubPath::from)).
    pub from: String,
    /// How often it was found, as an 8-bit or a UTF-16 string.
    pub matches: usize,
}

/// Metadata that remains in the output, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct Residue {
    /// What remains, such as Go's function names.
    pub what: String,
    /// Why it stays, usually because the program reads it at run time.
    pub why: String,
    /// The pass that removes it, when that pass is off or held: enabling or forcing the pass
    /// would remove it.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub pass: Option<PassId>,
    /// Whether every file of this format keeps it, because the loader or the program needs it
    /// (dynamic symbols, imports, code): it says nothing particular about this file.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "std::ops::Not::not"))]
    pub required: bool,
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
    /// The environment the file is built for: for ELF the loader and C library (`linux-glibc`,
    /// `android-<api>`), for PE the subsystem (`windows`, `efi`), for Mach-O the platform and
    /// minimum OS version (`macos-14.0`); `unknown` when the file does not tell. See [`Env`].
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub env: Option<Env>,
    /// Toolchains and runtimes recognised in the input (`rust`, `go`, `msvc`, ...).
    pub toolchains: Vec<Toolchain>,
    /// The size of the input in bytes.
    pub input_size: usize,
    /// The size of the output in bytes.
    pub output_size: usize,
    /// Every modification, in the order the passes made them.
    pub changes: Vec<Change>,
    /// Enabled passes that declined, or ran only partly, with the reason.
    pub skipped: Vec<Skip>,
    /// Forced passes that went ahead although one of their checks would have made them
    /// decline, with that check's reason.
    pub forced: Vec<Skip>,
    /// Metadata that remains in the output, and why.
    pub residue: Vec<Residue>,
    /// Problems worth a person's attention, such as a signature the strip made invalid.
    pub warnings: Vec<String>,
    /// Every configured scrub path with its number of matches, while `scrub.paths` runs.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Vec::is_empty"))]
    pub scrub_paths: Vec<ScrubMatch>,
}

impl Report {
    /// An empty report for an input of `input_size` bytes.
    pub(crate) fn new(format: Format, input_size: usize) -> Self {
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

/// `n` and the noun that goes with it: `one` for 1, else `many` ("1 path prefix",
/// "2 path prefixes").
pub(crate) fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}
