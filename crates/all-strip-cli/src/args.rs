//! Command-line arguments and the configuration they build.

use std::path::PathBuf;

use all_strip_core::{Config, PassId, Preset};
use clap::{ArgMatches, CommandFactory, FromArgMatches, Parser, ValueEnum};
use serde::{Deserialize, Serialize};

use crate::config_file::ConfigFile;

#[derive(Parser, Debug)]
#[command(
    name = "astrip",
    version,
    about = "Strip metadata from ELF, PE, Mach-O and WebAssembly binaries without changing how they run",
    long_about = "Strip metadata from ELF, PE, Mach-O and WebAssembly binaries without changing how they run.\n\n\
Every removal is a pass with its own switch (see --list-passes). Passes are grouped in tiers:\n  \
safe        nothing reads the data\n  \
tooling     only debuggers, crash reporters, profilers or linkers notice\n  \
diagnostic  text the program prints may change (panic locations, version output)\n  \
risky       may change behaviour or weaken hardening for some programs\n\n\
The default preset runs safe and tooling passes. A pass still declines where it would break the \
given binary unless it is forced with --force. -e, -d, --force and --scrub-path apply in the order \
given. Files are modified in place unless --output is given. A directory stands for every file below it; those that are not ELF, PE or Mach-O executables or libraries or WebAssembly modules are skipped.",
    after_help = "Examples:\n  \
astrip app                          strip with the default preset, in place\n  \
astrip -n --preset max app          show everything that could be removed, change nothing\n  \
astrip -e scrub.paths -o out app    also scrub home-directory paths, write to out\n  \
astrip --only 'pe.*' -d pe.checksum app.exe\n  \
astrip -m elf.build-id=zero --scrub-path /home/alice/src=/src app\n  \
astrip --force elf.section-headers libfoo.so    also where all-strip is unsure they are unused\n  \
astrip --config astrip.toml -e elf.rpath app\n  \
astrip --config astrip.toml --deny-warnings -n app    check in CI that the policy applies\n  \
astrip --preset max -d pe.checksum --print-config > astrip.toml

Exit status: 0 when every file was stripped or skipped, 1 when a file failed (or, with --deny-warnings, gave a warning), 2 for a usage or configuration error."
)]
pub struct Cli {
    /// Files to strip, or directories to search for them.
    #[arg(
        required_unless_present_any = ["list_passes", "print_config", "completions", "man"],
        value_name = "PATH"
    )]
    pub files: Vec<PathBuf>,

    /// Write the result here instead of modifying the input (one input file only, not a
    /// directory).
    #[arg(short, long, value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// Read the pass settings from a TOML file; the flags below apply on top of it.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Starting set of passes [default: the config file's, else default]. Replaces the config
    /// file's whole pass selection.
    #[arg(long, value_enum, conflicts_with = "only")]
    pub preset: Option<PresetArg>,

    /// Start from exactly these passes instead of a preset. Replaces the config file's whole
    /// pass selection. Repeatable; `*` is a wildcard.
    #[arg(long, value_name = "ID|GLOB")]
    pub only: Vec<String>,

    /// Enable passes. They still decline where they would break the given binary (see --force).
    #[arg(short = 'e', long = "enable", value_name = "ID|GLOB")]
    pub enable: Vec<String>,

    /// Disable passes.
    #[arg(short = 'd', long = "disable", value_name = "ID|GLOB")]
    pub disable: Vec<String>,

    /// Enable a pass and run it even where its own checks would make it decline, such as
    /// removing the section headers of a shared library. The report lists each check it
    /// overrode. One exact pass id per flag.
    #[arg(long, value_name = "ID")]
    pub force: Vec<String>,

    /// Set a pass mode, e.g. elf.build-id=zero.
    #[arg(short = 'm', long = "mode", value_name = "ID=MODE")]
    pub mode: Vec<String>,

    /// Overwrite FROM with TO (padded to the same length) where scrub.paths looks. Enables scrub.paths.
    #[arg(long = "scrub-path", value_name = "FROM[=TO]")]
    pub scrub_path: Vec<String>,

    /// List all passes with their tier, default and modes.
    #[arg(long)]
    pub list_passes: bool,

    /// Print the effective pass settings (config file and flags) as a config file, and exit.
    #[arg(long, conflicts_with_all = ["files", "output", "dry_run"])]
    pub print_config: bool,

    /// Skip named files that are not ELF, PE or Mach-O executables or libraries or WebAssembly
    /// modules instead of failing on them, as is always done for files found in a directory.
    #[arg(long)]
    pub skip_unsupported: bool,

    /// Show what would change without writing anything.
    #[arg(short = 'n', long)]
    pub dry_run: bool,

    /// Report format.
    #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
    pub report: ReportFormat,

    /// Print only errors, and the warnings about each file (such as a signature that no longer
    /// matches it).
    #[arg(short, long)]
    pub quiet: bool,

    /// List every change on its own line, and also the data every file of its format keeps
    /// because the loader or the program needs it.
    #[arg(short, long)]
    pub verbose: bool,

    /// When to colour the text report and messages.
    #[arg(long, value_enum, value_name = "WHEN", default_value_t = ColorArg::Auto)]
    pub color: ColorArg,

    /// Treat warnings as errors: a configuration warning stops all-strip before any file is read,
    /// a file whose stripping gives a warning is not written and counts as failed, and a
    /// warning found later (a scrub path no file contained) makes the exit code 1.
    #[arg(long)]
    pub deny_warnings: bool,

    /// Print a completion script for SHELL and exit.
    #[arg(long, value_enum, value_name = "SHELL", exclusive = true)]
    pub completions: Option<clap_complete::Shell>,

    /// Print the man page (roff) and exit.
    #[arg(long, exclusive = true)]
    pub man: bool,

    /// Skip the post-strip safety checks (not recommended).
    #[arg(long, hide = true)]
    pub no_validate: bool,

    /// -e, -d, --force and --scrub-path in command-line order.
    #[arg(skip)]
    pub ops: Vec<Op>,
}

/// One pass-selection flag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Enable(String),
    Disable(String),
    Force(String),
    ScrubPath(String),
}

impl Cli {
    /// Parses the process arguments; exits on a usage error.
    pub fn parse_ordered() -> Self {
        Self::from_matches(&Self::command().get_matches()).unwrap_or_else(|e| e.exit())
    }

    /// Parses `args` (the first is the program name).
    #[cfg(test)]
    pub fn try_parse_ordered_from<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        Self::from_matches(&Self::command().try_get_matches_from(args)?)
    }

    /// Fills `ops` from where each selection flag stood on the command line.
    fn from_matches(m: &ArgMatches) -> Result<Self, clap::Error> {
        let mut cli = Self::from_arg_matches(m)?;
        let mut ops: Vec<(usize, Op)> = Vec::new();
        for (id, op) in [
            ("enable", Op::Enable as fn(String) -> Op),
            ("disable", Op::Disable),
            ("force", Op::Force),
            ("scrub_path", Op::ScrubPath),
        ] {
            if let (Some(values), Some(at)) = (m.get_many::<String>(id), m.indices_of(id)) {
                ops.extend(at.zip(values.cloned().map(op)));
            }
        }
        ops.sort_by_key(|(at, _)| *at);
        cli.ops = ops.into_iter().map(|(_, op)| op).collect();
        Ok(cli)
    }

    /// The number of pass-selection flags given.
    pub fn selection_flags(&self) -> usize {
        self.ops.len() + self.mode.len() + self.only.len() + usize::from(self.preset.is_some())
    }

    /// Whether the text report goes to stdout: `--report text` without `--quiet`.
    pub fn text_output(&self) -> bool {
        self.report == ReportFormat::Text && !self.quiet
    }

    /// Whether `--only` or `--preset` replaces a config file's pass selection.
    fn replaces_selection(&self) -> bool {
        !self.only.is_empty() || self.preset.is_some()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PresetArg {
    /// Only passes whose data nothing reads.
    Minimal,
    /// Safe and tooling passes.
    Default,
    /// Every pass; passes still decline where they would break the given binary.
    Max,
}

/// `--color`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ColorArg {
    /// When the output is a terminal and NO_COLOR is not set
    Auto,
    Always,
    Never,
}

impl From<ColorArg> for anstream::ColorChoice {
    fn from(c: ColorArg) -> Self {
        match c {
            ColorArg::Auto => anstream::ColorChoice::Auto,
            ColorArg::Always => anstream::ColorChoice::Always,
            ColorArg::Never => anstream::ColorChoice::Never,
        }
    }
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

/// The configuration of a run, with warnings about settings that have no effect.
pub struct Built {
    pub cfg: Config,
    pub warnings: Vec<String>,
    /// SHA-256 of the config file, in hex.
    pub sha256: Option<String>,
}

/// Builds the configuration from `--config` and the flags.
pub fn build_config(cli: &Cli) -> Result<Built, String> {
    let Some(path) = &cli.config else {
        return merge(cli, None);
    };
    let name = path.display().to_string();
    let (file, sha256) = ConfigFile::load(path)?;
    let built = merge(cli, Some((&name, &file)))?;
    Ok(Built {
        sha256: Some(sha256),
        ..built
    })
}

/// Applies a configuration file (with its name, for errors), then the flags.
///
/// `--only` or `--preset` replaces the file's whole pass selection (`preset`, `only`,
/// `enable`, `disable`, `force` and the enabling of scrub.paths by its scrub paths); the
/// file's modes and scrub paths stay. The other flags apply after the file, in command-line
/// order.
pub fn merge(cli: &Cli, file: Option<(&str, &ConfigFile)>) -> Result<Built, String> {
    let in_file = |e: all_strip_core::Error| match file {
        Some((name, _)) => format!("{name}: {}", describe(&e)),
        None => describe(&e),
    };
    let flag = |e: all_strip_core::Error| describe(&e);
    let file_selects = file.is_some() && !cli.replaces_selection();

    let mut cfg = if !cli.only.is_empty() {
        only(&cli.only).map_err(flag)?
    } else if let Some(p) = cli.preset {
        Config::preset(p.into())
    } else if let Some((_, f)) = file {
        f.start().map_err(in_file)?
    } else {
        Config::preset(Preset::Default)
    };
    if let Some((_, f)) = file {
        if file_selects {
            f.select(&mut cfg).map_err(in_file)?;
        } else {
            // Replaced by the flags, but still checked, so a typo shows up in every run.
            f.start().map_err(in_file)?;
            f.select(&mut Config::empty()).map_err(in_file)?;
        }
        f.settings(&mut cfg).map_err(in_file)?;
    }
    for op in &cli.ops {
        match op {
            Op::Enable(p) => cfg.enable(p),
            Op::Disable(p) => cfg.disable(p),
            Op::Force(id) => cfg.force(id),
            Op::ScrubPath(s) => {
                let (from, to) = s.split_once('=').unwrap_or((s.as_str(), ""));
                cfg.add_scrub_path(from, to)
                    .and_then(|()| cfg.enable("scrub.paths"))
            }
        }
        .map_err(flag)?;
    }
    let mut cli_modes = Vec::new();
    for m in &cli.mode {
        let (id, mode) = m
            .split_once('=')
            .ok_or_else(|| format!("--mode `{m}` is not ID=MODE"))?;
        cfg.set_mode(id, mode).map_err(flag)?;
        cli_modes.push(id);
    }
    cfg.set_validate(!cli.no_validate);

    if PassId::ALL.iter().all(|&p| !cfg.is_enabled(p)) {
        return Err("no passes are enabled".into());
    }
    // Settings that do nothing because their pass is off. The file's are not mentioned when
    // --only or --preset replaced its selection: a shared file holds settings for passes that
    // a narrower run leaves out.
    let mut warnings = Vec::new();
    let mut moded: Vec<&str> = cli_modes;
    if let (true, Some((_, f))) = (file_selects, file) {
        moded.extend(f.modes.keys().map(String::as_str));
    }
    moded.sort_unstable();
    moded.dedup();
    for id in moded {
        if PassId::from_id(id).is_some_and(|p| !cfg.is_enabled(p)) {
            warnings.push(format!("the mode of {id} has no effect: the pass is off"));
        }
    }
    let scrubbing = !cli.scrub_path.is_empty()
        || (file_selects && file.is_some_and(|(_, f)| !f.scrub_path.is_empty()));
    if scrubbing && !cfg.is_enabled(PassId::ScrubPaths) {
        warnings.push("the scrub paths have no effect: scrub.paths is off".into());
    }
    Ok(Built {
        cfg,
        warnings,
        sha256: None,
    })
}

/// An error from all-strip-core, with a pointer to `--list-passes` where a pass name is wrong.
fn describe(e: &all_strip_core::Error) -> String {
    match e {
        all_strip_core::Error::UnknownPass(_) => format!("{e} (see --list-passes)"),
        _ => e.to_string(),
    }
}

/// A configuration with exactly the passes matching `patterns`.
pub fn only(patterns: &[String]) -> all_strip_core::Result<Config> {
    let mut c = Config::empty();
    for p in patterns {
        c.enable(p)?;
    }
    Ok(c)
}
