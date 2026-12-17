//! `ustrip`: strip identifying metadata from ELF, PE and Mach-O binaries.

mod args;
mod render;
mod write;

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use args::{Cli, ReportFormat, build_config};
use clap::Parser;
use render::{FileEntry, JsonDocument, list_passes, print_text};
use ustrip_core::Config;
use write::write_atomic;

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.list_passes {
        list_passes(cli.report == ReportFormat::Json);
        return ExitCode::SUCCESS;
    }
    if cli.output.is_some() && cli.files.len() != 1 {
        eprintln!("ustrip: --output needs exactly one input file");
        return ExitCode::from(2);
    }
    let cfg = match build_config(&cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ustrip: {e}");
            return ExitCode::from(2);
        }
    };

    let entries: Vec<FileEntry> = cli
        .files
        .iter()
        .map(|path| process(&cli, &cfg, path))
        .collect();
    let failed = entries
        .iter()
        .any(|e| matches!(e, FileEntry::Failed { .. }));
    if cli.report == ReportFormat::Json {
        JsonDocument::new(entries).print();
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Strips one file and writes the result. Errors go to stderr as they happen, and so do text
/// reports; the returned entry is for the JSON document and the exit code.
fn process(cli: &Cli, cfg: &Config, path: &Path) -> FileEntry {
    let fail = |stderr: String, error: String| {
        eprintln!("ustrip: {stderr}");
        FileEntry::Failed {
            file: path.display().to_string(),
            error,
        }
    };
    let input = match fs::read(path) {
        Ok(d) => d,
        Err(e) => return fail(format!("{}: {e}", path.display()), e.to_string()),
    };
    let (out, mut report) = match ustrip_core::strip(&input, cfg) {
        Ok(r) => r,
        Err(e) => return fail(format!("{}: {e}", path.display()), e.to_string()),
    };
    let mut written = None;
    let dest = cli.output.as_deref().unwrap_or(path);
    if !cli.dry_run && (report.changed() || cli.output.is_some()) {
        match write_atomic(dest, &out, path, cli.output.is_none()) {
            Ok(warnings) => {
                // Shown even with --quiet: the file lost metadata.
                for w in &warnings {
                    eprintln!("ustrip: {}: warning: {w}", dest.display());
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
    FileEntry::Done {
        file: path.display().to_string(),
        dry_run: cli.dry_run,
        written,
        report,
    }
}
