//! What a strip run found, changed, skipped and left behind.

use serde::Serialize;

use crate::pass::PassId;

/// One modification made by a pass.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Change {
    pub pass: PassId,
    pub what: String,
    /// Bytes removed or overwritten.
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
#[derive(Clone, Debug, Default, Serialize)]
pub struct Report {
    /// `elf`, `pe`, `macho` or `macho-fat`.
    pub format: String,
    /// Short description such as `ELF64 x86_64 shared library`.
    pub kind: String,
    /// Toolchains and runtimes recognised in the input (`rust`, `go`, `msvc`, ...).
    pub toolchains: Vec<String>,
    pub input_size: usize,
    pub output_size: usize,
    pub changes: Vec<Change>,
    pub skipped: Vec<Skip>,
    pub residue: Vec<Residue>,
    pub warnings: Vec<String>,
}

impl Report {
    /// Whether any pass changed the file.
    pub fn changed(&self) -> bool {
        !self.changes.is_empty()
    }

    /// Total bytes removed or overwritten.
    pub fn bytes_changed(&self) -> usize {
        self.changes.iter().map(|c| c.bytes).sum()
    }
}
