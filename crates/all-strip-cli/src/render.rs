//! Text and JSON output.

use std::fmt::Display;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use all_strip_core::{Change, Env, Format, PASSES, PassId, Report};
use anstream::println;
use anstyle::{AnsiColor, Color, Style};
use serde::Serialize;

use crate::config_file::ConfigFile;

/// The configuration a run used, for the record.
#[derive(Serialize)]
pub struct ConfigSummary {
    /// The `--config` path as given, if any.
    pub file: Option<String>,
    /// SHA-256 of the file's bytes, if any.
    pub sha256: Option<String>,
    /// How many pass-selection flags the command line added.
    pub flags: usize,
    /// The resulting settings, as `--print-config` writes them.
    pub effective: ConfigFile,
    pub warnings: Vec<String>,
}

/// The `--report json` document.
#[derive(Serialize)]
pub struct JsonDocument {
    /// Version of this layout; bumped on incompatible changes.
    pub schema: u32,
    #[serde(rename = "astrip")]
    pub all_strip: &'static str,
    pub config: ConfigSummary,
    pub files: Vec<FileEntry>,
    /// Files found in a directory, or named with --skip-unsupported, that were not stripped.
    pub skipped_files: Vec<SkippedFile>,
}

/// A file that was passed over without an attempt to strip it.
#[derive(Serialize)]
pub struct SkippedFile {
    pub file: String,
    pub reason: String,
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
        report: Box<Report>,
    },
    Failed {
        file: String,
        error: String,
    },
}

impl JsonDocument {
    pub fn new(config: ConfigSummary, files: Vec<FileEntry>, skipped: Vec<SkippedFile>) -> Self {
        JsonDocument {
            schema: 1,
            all_strip: env!("CARGO_PKG_VERSION"),
            config,
            files,
            skipped_files: skipped,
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

/// Prints `astrip: error: <msg>` to stderr.
pub fn print_error(msg: impl Display) {
    anstream::eprintln!("astrip: {} {msg}", paint(RED.bold(), "error:"));
}

/// Prints an error about one file. In the text report it stands apart from the reports around
/// it, as a file's report does.
pub fn print_file_error(msg: impl Display, text_report: bool) {
    if text_report && PRINTED.swap(true, Ordering::Relaxed) {
        println!();
    }
    print_error(msg);
}

/// The last line of a file's report when the output went to another file (`-o`).
pub fn print_written(dest: &Path) {
    println!("  {}  {}", status("written", BOLD), dest.display());
}

/// Prints `astrip: warning: <msg>` to stderr.
pub fn print_warning(msg: impl Display) {
    anstream::eprintln!("astrip: {} {msg}", paint(YELLOW.bold(), "warning:"));
}

const fn fg(c: AnsiColor) -> Style {
    Style::new().fg_color(Some(Color::Ansi(c)))
}

const BOLD: Style = Style::new().bold();
const DIM: Style = Style::new().dimmed();
const PLAIN: Style = Style::new();
const RED: Style = fg(AnsiColor::Red);
const GREEN: Style = fg(AnsiColor::Green);
const YELLOW: Style = fg(AnsiColor::Yellow);
const MAGENTA: Style = fg(AnsiColor::Magenta);
const CYAN: Style = fg(AnsiColor::Cyan);

/// `text` in `style`. anstream drops the escape codes when colour is off.
fn paint(style: Style, text: &str) -> String {
    format!("{style}{text}{style:#}")
}

/// The width of the status column: "would strip".
const STATUS: usize = 11;
/// The width of the size column: "1023.9 KiB".
const SIZE: usize = 10;

/// The status column of a report line.
fn status(word: &str, style: Style) -> String {
    paint(style, &format!("{word:<STATUS$}"))
}

/// The width of the pass column: the longest pass id.
fn pass_width() -> usize {
    PASSES.iter().map(|p| p.id.len()).max().unwrap_or(0)
}

/// Whether a file report has been printed, so the next one starts after a blank line.
static PRINTED: AtomicBool = AtomicBool::new(false);

/// Prints the text report of one file. Consecutive changes of one pass share a line unless
/// `verbose`, which also lists the data every file of the format keeps.
pub fn print_text(path: &Path, r: &Report, dry_run: bool, verbose: bool) {
    if PRINTED.swap(true, Ordering::Relaxed) {
        println!();
    }
    let mut about = r.kind.clone();
    match r.env {
        Some(Env::Static) => about += ", statically linked",
        Some(Env::Unknown) => about += ", environment unknown",
        Some(e) => about += &format!(", for {e}"),
        None => {}
    }
    if !r.toolchains.is_empty() {
        let names: Vec<&str> = r.toolchains.iter().map(|t| t.as_str()).collect();
        about += &format!(", toolchains: {}", names.join(", "));
    }
    println!("{}: {about}", paint(BOLD, &path.display().to_string()));

    let pw = pass_width();
    let verb = if dry_run { "would strip" } else { "stripped" };
    for row in rows(&r.changes, verbose, r.format == Format::MachOFat) {
        println!(
            "  {}  {:<pw$}  {:>SIZE$}  {}",
            status(verb, GREEN),
            row.pass.as_str(),
            size(row.bytes),
            row.what
        );
    }
    for (list, word, style) in [
        (&r.skipped, "skipped", YELLOW),
        (&r.forced, "forced", MAGENTA),
    ] {
        for s in list {
            println!(
                "  {}  {:<pw$}  {:SIZE$}  {}",
                status(word, style),
                s.pass.as_str(),
                "",
                s.reason
            );
        }
    }
    for w in &r.warnings {
        println!("  {}  {w}", status("warning", YELLOW.bold()));
    }
    // What an enabled pass would remove, then what stays for a reason particular to this
    // file, then what every file of the format keeps.
    for res in r.residue.iter().filter(|res| res.pass.is_some()) {
        println!("  {}  {}: {}", status("hint", CYAN), res.what, res.why);
    }
    for res in r
        .residue
        .iter()
        .filter(|res| res.pass.is_none() && !res.required)
    {
        println!("  {}  {}: {}", status("kept", PLAIN), res.what, res.why);
    }
    let required: Vec<_> = r.residue.iter().filter(|res| res.required).collect();
    if verbose {
        for res in required {
            let line = format!("{:<STATUS$}  {}: {}", "required", res.what, res.why);
            println!("  {}", paint(DIM, &line));
        }
    } else if !required.is_empty() {
        let line = format!(
            "{:<STATUS$}  what the loader and the program need ({}, -v lists them)",
            "required",
            plural(required.len(), "entry", "entries")
        );
        println!("  {}", paint(DIM, &line));
    }

    if r.changes.is_empty() {
        println!("  nothing to strip with the selected passes");
    } else {
        println!(
            "  {}  {}",
            status("total", BOLD),
            total(r.bytes_changed(), r.input_size, r.output_size)
        );
    }
}

/// One line of the changes: consecutive changes of one pass, merged.
struct Row {
    pass: PassId,
    bytes: usize,
    what: String,
}

/// The rows of the changes: one per pass, in the order the passes first changed something, or,
/// in a fat file, one per pass and slice (its changes run slice by slice). A merged row lists
/// the largest changes first, so that what it has no room for is the least.
fn rows(changes: &[Change], verbose: bool, fat: bool) -> Vec<Row> {
    let mut groups: Vec<Vec<&Change>> = Vec::new();
    for c in changes {
        let at = match (verbose, fat) {
            (true, _) => None,
            (false, false) => groups.iter().position(|g| g[0].pass == c.pass),
            (false, true) => groups
                .len()
                .checked_sub(1)
                .filter(|&i| groups[i][0].pass == c.pass),
        };
        match at {
            Some(i) => groups[i].push(c),
            None => groups.push(vec![c]),
        }
    }
    groups
        .into_iter()
        .map(|mut g| {
            g.sort_by_key(|c| std::cmp::Reverse(c.bytes));
            let items: Vec<&str> = g.iter().map(|c| c.what.as_str()).collect();
            Row {
                pass: g[0].pass,
                bytes: g.iter().map(|c| c.bytes).sum(),
                what: merge(&items),
            }
        })
        .collect()
}

/// Joins change descriptions, dropping a first word that repeats the previous one's
/// ("removed .symtab, .strtab"). Past [`MERGED`] characters the rest is counted, not listed.
fn merge(items: &[&str]) -> String {
    fn first(s: &str) -> &str {
        s.split(' ').next().unwrap_or("")
    }
    let mut out = String::new();
    for (i, &item) in items.iter().enumerate() {
        let part = match i {
            0 => item,
            _ if first(item) == first(items[i - 1]) && item.contains(' ') => {
                &item[first(item).len() + 1..]
            }
            _ => item,
        };
        // "and 1 more" would hide an item to save hardly any room.
        let last = i + 1 == items.len();
        let room = if last { 0 } else { " and 99 more".len() };
        if i > 0 && !last && out.chars().count() + 2 + part.chars().count() + room > MERGED {
            out += &format!(" and {} more", items.len() - i);
            break;
        }
        if i > 0 {
            out += ", ";
        }
        out += part;
    }
    out
}

/// How long a merged change description may grow before the rest is only counted.
const MERGED: usize = 68;

/// A byte count for people: "83 B", "69.4 KiB", "1.6 MiB".
fn size(n: usize) -> String {
    if n < 1024 {
        return format!("{n} B");
    }
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64 / 1024.0;
    let mut unit = 0;
    while v >= 1024.0 && unit + 1 < UNITS.len() {
        v /= 1024.0;
        unit += 1;
    }
    format!("{v:.1} {}", UNITS[unit])
}

/// "73.4 KiB of metadata; file 420.0 KiB -> 348.1 KiB", or, when every edit was in place,
/// "50.6 KiB of metadata, overwritten in place; file size unchanged". The file shrinks only
/// where metadata sat in the unloaded tail, so its size is a side fact, not the result.
fn total(metadata: usize, input: usize, output: usize) -> String {
    let amount = paint(BOLD, &format!("{} of metadata", size(metadata)));
    let (before, after) = (size(input), size(output));
    if input == output {
        format!("{amount}, overwritten in place; file size unchanged")
    } else if before == after {
        // Rounded alike: say by how much instead.
        let by = size(input.abs_diff(output));
        let way = if output < input { "smaller" } else { "larger" };
        format!("{amount}; file {before}, {by} {way}")
    } else {
        format!("{amount}; file {before} -> {after}")
    }
}

/// "1 entry", "2 entries".
fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Prints what a run passed over (each file with its reason if `verbose`) and, when it had more
/// than one input, the totals. `unsupported` of the `skipped` files were not executables or
/// libraries; the others were symbolic links or special files in a directory.
pub fn print_totals(
    entries: &[FileEntry],
    skipped_files: &[SkippedFile],
    unsupported: usize,
    dry_run: bool,
    verbose: bool,
) {
    let skipped = skipped_files.len();
    let other = skipped - unsupported;
    let mut lines = Vec::new();
    if verbose {
        for s in skipped_files {
            lines.push(format!(
                "{}  {}: {}",
                status("skipped", YELLOW),
                s.file,
                s.reason
            ));
        }
    }
    if !verbose {
        match unsupported {
            0 => {}
            1 => {
                lines.push("skipped 1 file: not an ELF, PE or Mach-O executable or library".into())
            }
            n => lines.push(format!(
                "skipped {n} files: not ELF, PE or Mach-O executables or libraries"
            )),
        }
        match other {
            0 => {}
            1 => lines.push("skipped 1 symbolic link or special file in a directory".into()),
            n => lines.push(format!(
                "skipped {n} symbolic links or special files in directories"
            )),
        }
    }
    let reports: Vec<&Report> = entries
        .iter()
        .filter_map(|e| match e {
            FileEntry::Done { report, .. } => Some(&**report),
            FileEntry::Failed { .. } => None,
        })
        .collect();
    let failed = entries.len() - reports.len();
    let changed = reports.iter().filter(|r| r.changed()).count();
    if entries.len() + skipped > 1 {
        let mut parts = Vec::new();
        if changed > 0 {
            let verb = if dry_run {
                "would be stripped"
            } else {
                "stripped"
            };
            parts.push(paint(GREEN, &format!("{changed} {verb}")));
        }
        if reports.len() > changed {
            parts.push(format!("{} unchanged", reports.len() - changed));
        }
        if skipped > 0 {
            parts.push(paint(YELLOW, &format!("{skipped} skipped")));
        }
        if failed > 0 {
            parts.push(paint(RED.bold(), &format!("{failed} failed")));
        }
        let mut line = format!(
            "{}: {}",
            paint(BOLD, &plural(entries.len() + skipped, "file", "files")),
            parts.join(", ")
        );
        if changed > 0 {
            let metadata = reports.iter().map(|r| r.bytes_changed()).sum();
            line += &format!("; {} of metadata", paint(BOLD, &size(metadata)));
        }
        lines.push(line);
    }
    if !lines.is_empty() && PRINTED.load(Ordering::Relaxed) {
        println!();
    }
    for l in lines {
        println!("{l}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_read_as_people_write_them() {
        assert_eq!(size(0), "0 B");
        assert_eq!(size(1023), "1023 B");
        assert_eq!(size(1024), "1.0 KiB");
        assert_eq!(size(71_066), "69.4 KiB");
        assert_eq!(size(3 << 20), "3.0 MiB");
        let plain = |s: String| anstream::adapter::strip_str(&s).to_string();
        assert_eq!(
            plain(total(75_162, 430_120, 356_448)),
            "73.4 KiB of metadata; file 420.0 KiB -> 348.1 KiB"
        );
        assert_eq!(
            plain(total(656, 1000, 1000)),
            "656 B of metadata, overwritten in place; file size unchanged"
        );
        assert_eq!(
            plain(total(930, 39_936, 39_888)),
            "930 B of metadata; file 39.0 KiB, 48 B smaller"
        );
    }

    #[test]
    fn merged_changes_drop_the_repeated_verb_and_count_the_rest() {
        assert_eq!(
            merge(&["removed .symtab", "removed .strtab"]),
            "removed .symtab, .strtab"
        );
        assert_eq!(
            merge(&["marked as stripped", "removed .debug_info"]),
            "marked as stripped, removed .debug_info"
        );
        let many: Vec<String> = (0..20)
            .map(|i| format!("removed .debug_section{i}"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let m = merge(&many);
        assert!(
            m.starts_with("removed .debug_section0, .debug_section1"),
            "{m}"
        );
        assert!(m.ends_with(" more"), "{m}");
        assert!(m.chars().count() <= MERGED, "{m}");
    }
}
