//! What a strip run found, changed, skipped and left behind.

use serde::Serialize;

use crate::detect::Format;
use crate::pass::PassId;
use crate::toolchain::Toolchain;

/// One modification made by a pass.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Change {
    pub pass: PassId,
    pub what: String,
    /// Size of the change: for a removed item its size, for an in-place edit the number of bytes
    /// that differ. A rough measure for the report, not an exact byte diff.
    pub bytes: usize,
}

/// A pass that was enabled but did not run, or ran only partly.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Skip {
    pub pass: PassId,
    pub reason: String,
}

/// Identifying data that remains in the output, and why.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Residue {
    pub what: String,
    pub why: String,
}

/// The result of one strip run.
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    /// Serialised as `elf`, `pe`, `macho` or `macho-fat`.
    pub format: Format,
    /// Short description such as `ELF64 x86_64 shared library`.
    pub kind: String,
    /// Toolchains and runtimes recognised in the input (`rust`, `go`, `msvc`, ...).
    pub toolchains: Vec<Toolchain>,
    pub input_size: usize,
    pub output_size: usize,
    pub changes: Vec<Change>,
    pub skipped: Vec<Skip>,
    pub residue: Vec<Residue>,
    pub warnings: Vec<String>,
}

impl Report {
    /// An empty report for an input of `input_size` bytes.
    pub fn new(format: Format, input_size: usize) -> Self {
        Report {
            format,
            kind: String::new(),
            toolchains: Vec::new(),
            input_size,
            output_size: 0,
            changes: Vec::new(),
            skipped: Vec::new(),
            residue: Vec::new(),
            warnings: Vec::new(),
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
