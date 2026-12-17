//! `ustrip`: strip identifying metadata from ELF, PE and Mach-O binaries.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use ustrip_core::{Config, PASSES, Preset, Report};

#[derive(Parser, Debug)]
#[command(
    name = "ustrip",
    version,
    about = "Strip identifying metadata from ELF, PE and Mach-O binaries without changing how they run",
    long_about = "Strip identifying metadata from ELF, PE and Mach-O binaries without changing how they run.\n\n\
Every removal is a pass with its own switch (see --list-passes). Passes are grouped in tiers:\n  \
safe        nothing reads the data\n  \
tooling     only debuggers, crash reporters, profilers or linkers notice\n  \
diagnostic  text the program prints may change (panic locations, version output)\n  \
risky       may change behaviour or weaken hardening for some programs\n\n\
The default preset runs safe and tooling passes. Files are modified in place unless --output is given.",
    after_help = "Examples:\n  \
ustrip app                          strip with the default preset, in place\n  \
ustrip -n --preset max app          show everything that could be removed, change nothing\n  \
ustrip -e scrub.paths -o out app    also scrub home-directory paths, write to out\n  \
ustrip --only 'pe.*' -d pe.checksum app.exe\n  \
ustrip -m elf.build-id=zero --scrub-path /home/alice/src=/src app"
)]
struct Cli {
    /// Files to strip.
    #[arg(required_unless_present = "list_passes", value_name = "FILE")]
    files: Vec<PathBuf>,

    /// Write the result here instead of modifying the input (one input file only).
    #[arg(short, long, value_name = "PATH")]
    output: Option<PathBuf>,

    /// Starting set of passes.
    #[arg(long, value_enum, default_value_t = PresetArg::Default)]
    preset: PresetArg,

    /// Run exactly these passes (ignores --preset). Repeatable; `*` is a wildcard.
    #[arg(long, value_name = "ID|GLOB")]
    only: Vec<String>,

    /// Enable passes. Explicitly enabled passes also run where they would otherwise decline.
    #[arg(short = 'e', long = "enable", value_name = "ID|GLOB")]
    enable: Vec<String>,

    /// Disable passes.
    #[arg(short = 'd', long = "disable", value_name = "ID|GLOB")]
    disable: Vec<String>,

    /// Set a pass mode, e.g. elf.build-id=zero.
    #[arg(short = 'm', long = "mode", value_name = "ID=MODE")]
    mode: Vec<String>,

    /// Overwrite FROM with TO (padded to the same length) in read-only data. Enables scrub.paths.
    #[arg(long = "scrub-path", value_name = "FROM[=TO]")]
    scrub_path: Vec<String>,

    /// List all passes with their tier, default and modes.
    #[arg(long)]
    list_passes: bool,

    /// Show what would change without writing anything.
    #[arg(short = 'n', long)]
    dry_run: bool,

    /// Report format.
    #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
    report: ReportFormat,

    /// Print only errors.
    #[arg(short, long)]
    quiet: bool,

    /// Skip the post-strip safety checks (not recommended).
    #[arg(long, hide = true)]
    no_validate: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum PresetArg {
    /// Only passes whose data nothing reads.
    Minimal,
    /// Safe and tooling passes.
    Default,
    /// Every pass; passes still decline where they would break the given binary.
    Max,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum ReportFormat {
    Text,
    Json,
}

fn build_config(cli: &Cli) -> Result<Config, String> {
    let mut cfg = if cli.only.is_empty() {
        Config::preset(match cli.preset {
            PresetArg::Minimal => Preset::Minimal,
            PresetArg::Default => Preset::Default,
            PresetArg::Max => Preset::Max,
        })
    } else {
        let mut c = Config::empty();
        for p in &cli.only {
            c.enable(p).map_err(|e| e.to_string())?;
        }
        c
    };
    for p in &cli.enable {
        cfg.enable(p).map_err(|e| e.to_string())?;
    }
    for p in &cli.disable {
        cfg.disable(p).map_err(|e| e.to_string())?;
    }
    for m in &cli.mode {
        let (id, mode) = m
            .split_once('=')
            .ok_or_else(|| format!("--mode `{m}` is not ID=MODE"))?;
        cfg.set_mode(id, mode).map_err(|e| e.to_string())?;
    }
    for s in &cli.scrub_path {
        let (from, to) = s.split_once('=').unwrap_or((s.as_str(), ""));
        cfg.add_scrub_path(from, to).map_err(|e| e.to_string())?;
    }
    cfg.validate = !cli.no_validate;
    Ok(cfg)
}

fn list_passes(json: bool) {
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

fn print_text(path: &Path, r: &Report, dry_run: bool) {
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

/// Writes `data` to `dest` through a temporary file in the same directory, renamed over it.
/// A symlink is followed, so its target is replaced. In place, the file's owner, mode and
/// extended attributes (file capabilities, ACLs) carry over, and a file with several hard links
/// is refused, as replacing it would separate them. Otherwise the mode of `perm_from` is used.
/// Returns warnings about metadata that could not be kept.
fn write_atomic(
    dest: &Path,
    data: &[u8],
    perm_from: &Path,
    in_place: bool,
) -> std::io::Result<Vec<String>> {
    let resolved;
    let dest = if fs::symlink_metadata(dest).is_ok_and(|m| m.file_type().is_symlink()) {
        resolved = fs::canonicalize(dest)?;
        resolved.as_path()
    } else {
        dest
    };
    let original = fs::metadata(dest).ok();
    #[cfg(unix)]
    if in_place {
        use std::os::unix::fs::MetadataExt;
        if let Some(m) = &original {
            if m.nlink() > 1 {
                return Err(std::io::Error::other(format!(
                    "it has {} hard links, which stripping in place would separate; use --output",
                    m.nlink()
                )));
            }
        }
    }
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut warnings = Vec::new();
    let dir = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.ustrip-{}.tmp", std::process::id()));
    let result = (|| {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        let from = if in_place {
            original.clone()
        } else {
            fs::metadata(perm_from).ok()
        };
        // Owner first: changing it clears set-user-ID bits and file capabilities.
        #[cfg(unix)]
        if let (true, Some(m)) = (in_place, &from) {
            use std::os::unix::fs::MetadataExt;
            let mine = fs::metadata(&tmp)?;
            if (mine.uid(), mine.gid()) != (m.uid(), m.gid()) {
                if let Err(e) = std::os::unix::fs::chown(&tmp, Some(m.uid()), Some(m.gid())) {
                    warnings.push(format!("owner {}:{} not kept: {e}", m.uid(), m.gid()));
                }
            }
        }
        if let Some(m) = &from {
            fs::set_permissions(&tmp, m.permissions())?;
        }
        #[cfg(unix)]
        if in_place {
            copy_xattrs(dest, &tmp, &mut warnings);
        }
        fs::rename(&tmp, dest)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map(|()| warnings)
}

/// Copies the extended attributes of `from` to `to` (file capabilities, POSIX ACLs, SELinux
/// labels, user attributes).
#[cfg(unix)]
fn copy_xattrs(from: &Path, to: &Path, warnings: &mut Vec<String>) {
    let Ok(names) = xattr::list(from) else {
        return;
    };
    for name in names {
        match xattr::get(from, &name) {
            Ok(Some(value)) => {
                if let Err(e) = xattr::set(to, &name, &value) {
                    warnings.push(format!(
                        "extended attribute {} not kept: {e}",
                        name.to_string_lossy()
                    ));
                }
            }
            Ok(None) => {}
            Err(e) => warnings.push(format!(
                "extended attribute {} not read: {e}",
                name.to_string_lossy()
            )),
        }
    }
}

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
