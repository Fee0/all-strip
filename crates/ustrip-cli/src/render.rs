//! Text and JSON output.

use std::path::Path;

use serde::Serialize;
use ustrip_core::{PASSES, Report};

/// The `--report json` document.
#[derive(Serialize)]
pub struct JsonDocument {
    /// Version of this layout; bumped on incompatible changes.
    pub schema: u32,
    pub ustrip: &'static str,
    pub files: Vec<FileEntry>,
}

/// The outcome for one input file.
#[derive(Serialize)]
#[serde(untagged)]
pub enum FileEntry {
    Done {
        file: String,
        dry_run: bool,
        /// Where the output went; none for a dry run or when nothing changed.
        written: Option<String>,
        report: Report,
    },
    Failed {
        file: String,
        error: String,
    },
}

impl JsonDocument {
    pub fn new(files: Vec<FileEntry>) -> Self {
        JsonDocument {
            schema: 1,
            ustrip: env!("CARGO_PKG_VERSION"),
            files,
        }
    }

    /// Pretty JSON with object keys in sorted order, as earlier versions wrote it.
    pub fn print(&self) {
        let value = serde_json::to_value(self).expect("report serialises");
        println!("{}", serde_json::to_string_pretty(&value).unwrap());
    }
}

pub fn list_passes(json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(PASSES).unwrap());
        return;
    }
    println!(
        "{:<24} {:<6} {:<10} {:<7} DESCRIPTION",
        "PASS", "FORMAT", "TIER", "DEFAULT"
    );
    for p in PASSES {
        let modes = if p.modes.is_empty() {
            String::new()
        } else {
            format!(" [modes: {}]", p.modes.join("|"))
        };
        println!(
            "{:<24} {:<6} {:<10} {:<7} {}{}",
            p.id,
            p.target.as_str(),
            p.risk.as_str(),
            if p.default_on() { "on" } else { "off" },
            p.action,
            modes
        );
        println!("{:<50} leaks: {}", "", p.leaks);
    }
}

pub fn print_text(path: &Path, r: &Report, dry_run: bool) {
    let toolchains = if r.toolchains.is_empty() {
        String::new()
    } else {
        let names: Vec<&str> = r.toolchains.iter().map(|t| t.as_str()).collect();
        format!(", toolchains: {}", names.join(", "))
    };
    let env = r.env.map(|e| format!(", for {e}")).unwrap_or_default();
    println!("{}: {}{}{}", path.display(), r.kind, env, toolchains);
    let verb = if dry_run { "would " } else { "" };
    for c in &r.changes {
        println!(
            "  {verb}strip  {:<24} {} ({} bytes)",
            c.pass, c.what, c.bytes
        );
    }
    for s in &r.skipped {
        println!("  skipped  {:<24} {}", s.pass, s.reason);
    }
    for w in &r.warnings {
        println!("  warning  {w}");
    }
    for res in &r.residue {
        println!("  residue  {}: {}", res.what, res.why);
    }
    if r.changes.is_empty() {
        println!("  nothing to strip with the selected passes");
    } else {
        println!(
            "  size {} -> {} bytes ({} bytes removed or overwritten)",
            r.input_size,
            r.output_size,
            r.bytes_changed()
        );
    }
}
