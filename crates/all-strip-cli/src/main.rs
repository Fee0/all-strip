//! `astrip`: strip metadata from ELF, PE and Mach-O binaries.

mod args;
mod config_file;
mod inputs;
mod render;
mod write;

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use all_strip_core::Config;
use args::{Built, Cli, ReportFormat, build_config};
use clap::CommandFactory;
use inputs::Input;
use render::{ConfigSummary, FileEntry, JsonDocument, SkippedFile, list_passes, print_text};
use write::write_atomic;

fn main() -> ExitCode {
    let cli = Cli::parse_ordered();
    if let Some(shell) = cli.completions {
        clap_complete::generate(shell, &mut Cli::command(), "astrip", &mut std::io::stdout());
        return ExitCode::SUCCESS;
    }
    if cli.man {
        let mut out = std::io::stdout().lock();
        let printed = clap_mangen::Man::new(Cli::command())
            .render(&mut out)
            .and_then(|()| out.flush());
        if let Err(e) = printed {
            eprintln!("astrip: {e}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    if cli.list_passes {
        list_passes(cli.report == ReportFormat::Json);
        return ExitCode::SUCCESS;
    }
    let Built {
        cfg,
        mut warnings,
        sha256,
    } = match build_config(&cli) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("astrip: {e}");
            return ExitCode::from(2);
        }
    };
    if cli.deny_warnings && !warnings.is_empty() {
        for w in &warnings {
            eprintln!("astrip: {w} (--deny-warnings)");
        }
        return ExitCode::from(2);
    }
    let warn = |w: &str| {
        if !cli.quiet {
            eprintln!("astrip: warning: {w}");
        }
    };
    warnings.iter().for_each(|w| warn(w));
    if cli.print_config {
        print!("{}", config_file::render(&cfg));
        return ExitCode::SUCCESS;
    }
    if cli.output.is_some() && cli.files.len() != 1 {
        eprintln!("astrip: --output needs exactly one input file");
        return ExitCode::from(2);
    }
    if cli.output.is_some() && cli.files[0].is_dir() {
        eprintln!("astrip: --output needs a file to strip, not a directory");
        return ExitCode::from(2);
    }
    let file = cli.config.as_ref().map(|p| p.display().to_string());
    if let (Some(name), Some(sum), ReportFormat::Text, false) =
        (&file, &sha256, cli.report, cli.quiet)
    {
        let flags = match cli.selection_flags() {
            0 => String::new(),
            1 => ", plus 1 flag".to_string(),
            n => format!(", plus {n} flags"),
        };
        println!("config {name} (sha256 {}){flags}", &sum[..16]);
    }

    let (inputs, dirs) = inputs::expand(&cli.files);
    let mut entries: Vec<FileEntry> = Vec::new();
    let mut skipped: Vec<SkippedFile> = Vec::new();
    let mut unsupported = 0;
    let mut dir_has_binary = vec![false; dirs.len()];
    for input in inputs {
        match input {
            Input::File { path, named, dirs } => {
                // Naming a file asks for it to be stripped, even if a directory holds it too.
                match process(&cli, &cfg, &path, !named || cli.skip_unsupported) {
                    Ok(entry) => {
                        for d in dirs {
                            dir_has_binary[d] = true;
                        }
                        entries.push(entry);
                    }
                    Err(skip) => {
                        unsupported += 1;
                        skipped.push(skip);
                    }
                }
            }
            Input::Skipped { path, reason } => skipped.push(SkippedFile {
                file: path.display().to_string(),
                reason,
            }),
            Input::Error { path, error } => {
                eprintln!("astrip: {}: {error}", path.display());
                entries.push(FileEntry::Failed {
                    file: path.display().to_string(),
                    error,
                });
            }
        }
    }
    if cli.report == ReportFormat::Text && !cli.quiet {
        // The JSON report lists each skipped file with its reason; the text report counts them.
        let other = skipped.len() - unsupported;
        match unsupported {
            0 => {}
            1 => println!("skipped 1 file: not an ELF, PE or Mach-O executable or library"),
            n => println!("skipped {n} files: not ELF, PE or Mach-O executables or libraries"),
        }
        match other {
            0 => {}
            1 => println!("skipped 1 symbolic link or special file in a directory"),
            n => println!("skipped {n} symbolic links or special files in directories"),
        }
    }
    let mut late = unmatched_scrub_paths(&cfg, &entries);
    for (dir, found) in dirs.iter().zip(&dir_has_binary) {
        if !found {
            late.push(format!(
                "{}: no ELF, PE or Mach-O executable or library found",
                dir.display()
            ));
        }
    }
    for w in &late {
        if cli.deny_warnings {
            eprintln!("astrip: {w} (--deny-warnings)");
        } else {
            warn(w);
        }
    }
    // With --deny-warnings, warnings that came after writing (from the write itself, or a
    // scrub path no file contained) still fail the run.
    let failed = entries.iter().any(|e| match e {
        FileEntry::Failed { .. } => true,
        FileEntry::Done { report, .. } => cli.deny_warnings && !report.warnings.is_empty(),
    }) || (cli.deny_warnings && !late.is_empty());
    warnings.extend(late);
    if cli.report == ReportFormat::Json {
        let config = ConfigSummary {
            file,
            sha256,
            flags: cli.selection_flags(),
            effective: config_file::effective(&cfg),
            warnings,
        };
        JsonDocument::new(config, entries, skipped).print();
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// A warning for each configured scrub path that no stripped file contained.
fn unmatched_scrub_paths(cfg: &Config, entries: &[FileEntry]) -> Vec<String> {
    let reports: Vec<_> = entries
        .iter()
        .filter_map(|e| match e {
            FileEntry::Done { report, .. } => Some(report),
            FileEntry::Failed { .. } => None,
        })
        .collect();
    if reports.is_empty() || !cfg.is_enabled("scrub.paths") {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for sp in cfg.scrub_paths() {
        let found = reports
            .iter()
            .flat_map(|r| &r.scrub_paths)
            .any(|m| m.from == sp.from && m.matches > 0);
        let w = format!("scrub path `{}` was not found in any file", sp.from);
        if !found && !out.contains(&w) {
            out.push(w);
        }
    }
    out
}

/// Whether two paths name the same directory entry once symlinks, `.` and `..` are resolved.
/// Two hard links of one file are different entries: replacing one leaves the other as it was.
fn same_entry(a: &Path, b: &Path) -> bool {
    matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}

/// Strips one file and writes the result. Errors go to stderr as they happen, and so do text
/// reports; the returned entry is for the JSON document and the exit code. With `skip`, a file
/// that is not a supported executable or library is passed over instead: the error is the
/// reason.
fn process(cli: &Cli, cfg: &Config, path: &Path, skip: bool) -> Result<FileEntry, SkippedFile> {
    let skipped = |reason: String| SkippedFile {
        file: path.display().to_string(),
        reason,
    };
    if skip {
        if let Some(reason) = inputs::not_binary(path) {
            return Err(skipped(reason));
        }
    }
    let fail = |stderr: String, error: String| {
        eprintln!("astrip: {stderr}");
        Ok(FileEntry::Failed {
            file: path.display().to_string(),
            error,
        })
    };
    let input = match fs::read(path) {
        Ok(d) => d,
        Err(e) => return fail(format!("{}: {e}", path.display()), e.to_string()),
    };
    let (out, mut report) = match all_strip_core::strip(&input, cfg) {
        Ok(r) => r,
        Err(e @ all_strip_core::Error::Unsupported(_)) if skip => {
            return Err(skipped(e.to_string()));
        }
        Err(e @ all_strip_core::Error::Unsupported(_)) => {
            return fail(
                format!(
                    "{}: {e} (--skip-unsupported skips such files)",
                    path.display()
                ),
                e.to_string(),
            );
        }
        Err(e) => return fail(format!("{}: {e}", path.display()), e.to_string()),
    };
    if cli.deny_warnings && !report.warnings.is_empty() {
        if cli.report == ReportFormat::Text && !cli.quiet {
            print_text(path, &report, true);
        }
        let warnings = report.warnings.join("; ");
        return fail(
            format!(
                "{}: not written (--deny-warnings): {warnings}",
                path.display()
            ),
            format!("not written (--deny-warnings): {warnings}"),
        );
    }
    let mut written = None;
    let dest = cli.output.as_deref().unwrap_or(path);
    // `--output` naming the input, however spelt, replaces it: that is stripping in place, and
    // the file keeps the name it has.
    let in_place = cli.output.is_none() || same_entry(dest, path);
    let target = if in_place { path } else { dest };
    if !cli.dry_run && (report.changed() || cli.output.is_some()) {
        match write_atomic(target, &out, path, in_place) {
            Ok(warnings) => {
                // Shown even with --quiet: the file lost metadata.
                for w in &warnings {
                    eprintln!("astrip: {}: warning: {w}", dest.display());
                }
                report.warnings.extend(warnings);
            }
            Err(e) => {
                return fail(
                    format!("{}: cannot write: {e}", dest.display()),
                    format!("cannot write {}: {e}", dest.display()),
                );
            }
        }
        written = Some(dest.display().to_string());
    }
    if cli.report == ReportFormat::Text && !cli.quiet {
        print_text(path, &report, cli.dry_run);
    }
    Ok(FileEntry::Done {
        file: path.display().to_string(),
        dry_run: cli.dry_run,
        written,
        report: Box::new(report),
    })
}
