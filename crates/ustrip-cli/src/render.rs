//! Text and JSON output.

use std::path::Path;

use ustrip_core::{PASSES, Report};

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
        format!(", toolchains: {}", r.toolchains.join(", "))
    };
    println!("{}: {}{}", path.display(), r.kind, toolchains);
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
