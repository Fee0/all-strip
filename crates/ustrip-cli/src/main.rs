//! `ustrip`: strip identifying metadata from ELF, PE and Mach-O binaries.

mod args;
mod render;
mod write;

use std::fs;
use std::process::ExitCode;

use args::{Cli, ReportFormat, build_config};
use clap::Parser;
use render::{list_passes, print_text};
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

    let mut failed = false;
    let mut json_reports = Vec::new();
    for path in &cli.files {
        let input = match fs::read(path) {
            Ok(d) => d,
            Err(e) => {
                let msg = format!("{}: {e}", path.display());
                eprintln!("ustrip: {msg}");
                json_reports.push(serde_json::json!({ "file": path.display().to_string(), "error": e.to_string() }));
                failed = true;
                continue;
            }
        };
        let (out, mut report) = match ustrip_core::strip(&input, &cfg) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("ustrip: {}: {e}", path.display());
                json_reports.push(serde_json::json!({ "file": path.display().to_string(), "error": e.to_string() }));
                failed = true;
                continue;
            }
        };
        let mut written = None;
        if !cli.dry_run {
            let dest = cli.output.as_deref().unwrap_or(path);
            if report.changed() || cli.output.is_some() {
                match write_atomic(dest, &out, path, cli.output.is_none()) {
                    Ok(warnings) => {
                        // Shown even with --quiet: the file lost metadata.
                        for w in &warnings {
                            eprintln!("ustrip: {}: warning: {w}", dest.display());
                        }
                        report.warnings.extend(warnings);
                    }
                    Err(e) => {
                        eprintln!("ustrip: {}: cannot write: {e}", dest.display());
                        json_reports.push(serde_json::json!({
                            "file": path.display().to_string(),
                            "error": format!("cannot write {}: {e}", dest.display()),
                        }));
                        failed = true;
                        continue;
                    }
                }
                written = Some(dest.display().to_string());
            }
        }
        match cli.report {
            ReportFormat::Json => json_reports.push(serde_json::json!({
                "file": path.display().to_string(),
                "dry_run": cli.dry_run,
                "written": written,
                "report": report,
            })),
            ReportFormat::Text if !cli.quiet => print_text(path, &report, cli.dry_run),
            ReportFormat::Text => {}
        }
    }
    if cli.report == ReportFormat::Json {
        let doc = serde_json::json!({
            "schema": 1,
            "ustrip": env!("CARGO_PKG_VERSION"),
            "files": json_reports,
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
