//! Command-line arguments and the configuration they build.

use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use ustrip_core::{Config, Preset};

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
pub struct Cli {
    /// Files to strip.
    #[arg(required_unless_present = "list_passes", value_name = "FILE")]
    pub files: Vec<PathBuf>,

    /// Write the result here instead of modifying the input (one input file only).
    #[arg(short, long, value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// Starting set of passes.
    #[arg(long, value_enum, default_value_t = PresetArg::Default)]
    pub preset: PresetArg,

    /// Run exactly these passes (ignores --preset). Repeatable; `*` is a wildcard.
    #[arg(long, value_name = "ID|GLOB")]
    pub only: Vec<String>,

    /// Enable passes. Explicitly enabled passes also run where they would otherwise decline.
    #[arg(short = 'e', long = "enable", value_name = "ID|GLOB")]
    pub enable: Vec<String>,

    /// Disable passes.
    #[arg(short = 'd', long = "disable", value_name = "ID|GLOB")]
    pub disable: Vec<String>,

    /// Set a pass mode, e.g. elf.build-id=zero.
    #[arg(short = 'm', long = "mode", value_name = "ID=MODE")]
    pub mode: Vec<String>,

    /// Overwrite FROM with TO (padded to the same length) in read-only data. Enables scrub.paths.
    #[arg(long = "scrub-path", value_name = "FROM[=TO]")]
    pub scrub_path: Vec<String>,

    /// List all passes with their tier, default and modes.
    #[arg(long)]
    pub list_passes: bool,

    /// Show what would change without writing anything.
    #[arg(short = 'n', long)]
    pub dry_run: bool,

    /// Report format.
    #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
    pub report: ReportFormat,

    /// Print only errors.
    #[arg(short, long)]
    pub quiet: bool,

    /// Skip the post-strip safety checks (not recommended).
    #[arg(long, hide = true)]
    pub no_validate: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum PresetArg {
    /// Only passes whose data nothing reads.
    Minimal,
    /// Safe and tooling passes.
    Default,
    /// Every pass; passes still decline where they would break the given binary.
    Max,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    Text,
    Json,
}

impl From<PresetArg> for Preset {
    fn from(p: PresetArg) -> Preset {
        match p {
            PresetArg::Minimal => Preset::Minimal,
            PresetArg::Default => Preset::Default,
            PresetArg::Max => Preset::Max,
        }
    }
}

pub fn build_config(cli: &Cli) -> Result<Config, String> {
    let mut cfg = if cli.only.is_empty() {
        Config::preset(cli.preset.into())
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
    cfg.set_validate(!cli.no_validate);
    Ok(cfg)
}
