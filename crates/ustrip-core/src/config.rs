//! Which passes run, in which mode.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, Result};
use crate::pass::{PASSES, PassInfo, Risk, glob_match};

/// Named starting points for the set of enabled passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    /// Only passes whose data nothing reads (`safe`).
    Minimal,
    /// `safe` and `tooling`: nothing the program itself notices.
    Default,
    /// Every pass. Passes still refuse when they judge themselves breaking for the given
    /// binary, unless enabled explicitly.
    Max,
}

impl Preset {
    fn includes(self, risk: Risk) -> bool {
        match self {
            Preset::Minimal => risk == Risk::Safe,
            Preset::Default => risk <= Risk::Tooling,
            Preset::Max => true,
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "minimal" => Ok(Preset::Minimal),
            "default" => Ok(Preset::Default),
            "max" => Ok(Preset::Max),
            _ => Err(Error::Config(format!(
                "unknown preset `{s}` (minimal, default, max)"
            ))),
        }
    }
}

/// An explicit `FROM[=TO]` string to overwrite in read-only data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubPath {
    pub from: String,
    pub to: String,
}

/// The configuration for one strip run.
#[derive(Clone, Debug)]
pub struct Config {
    enabled: BTreeSet<&'static str>,
    explicit: BTreeSet<&'static str>,
    modes: BTreeMap<&'static str, &'static str>,
    scrub_paths: Vec<ScrubPath>,
    /// Run the post-strip safety checks (on by default).
    pub validate: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config::preset(Preset::Default)
    }
}

fn matching(pattern: &str) -> Result<Vec<&'static PassInfo>> {
    let hits: Vec<_> = PASSES
        .iter()
        .filter(|p| glob_match(pattern, p.id))
        .collect();
    if hits.is_empty() {
        return Err(Error::UnknownPass(pattern.to_string()));
    }
    Ok(hits)
}

impl Config {
    /// Starts from a preset.
    pub fn preset(preset: Preset) -> Self {
        Config {
            enabled: PASSES
                .iter()
                .filter(|p| preset.includes(p.risk))
                .map(|p| p.id)
                .collect(),
            explicit: BTreeSet::new(),
            modes: BTreeMap::new(),
            scrub_paths: Vec::new(),
            validate: true,
        }
    }

    /// Starts with no passes enabled.
    pub fn empty() -> Self {
        Config {
            enabled: BTreeSet::new(),
            explicit: BTreeSet::new(),
            modes: BTreeMap::new(),
            scrub_paths: Vec::new(),
            validate: true,
        }
    }

    /// Enables the passes matching `pattern`. A pass named by its exact id is also marked
    /// explicit, which overrides its own judgement that it is unsuitable for the given binary;
    /// a wildcard (`pe.*`) never does that.
    pub fn enable(&mut self, pattern: &str) -> Result<()> {
        let exact = !pattern.contains(['*', '?']);
        for p in matching(pattern)? {
            self.enabled.insert(p.id);
            if exact {
                self.explicit.insert(p.id);
            }
        }
        Ok(())
    }

    /// Disables the passes matching `pattern`.
    pub fn disable(&mut self, pattern: &str) -> Result<()> {
        for p in matching(pattern)? {
            self.enabled.remove(p.id);
            self.explicit.remove(p.id);
        }
        Ok(())
    }

    /// Sets the mode of one pass (exact id).
    pub fn set_mode(&mut self, id: &str, mode: &str) -> Result<()> {
        let pass = crate::pass::find_pass(id).ok_or_else(|| Error::UnknownPass(id.to_string()))?;
        let m = pass
            .modes
            .iter()
            .find(|m| **m == mode)
            .ok_or_else(|| Error::InvalidMode {
                pass: id.to_string(),
                mode: mode.to_string(),
                expected: if pass.modes.is_empty() {
                    "(this pass has no modes)".to_string()
                } else {
                    pass.modes.join(", ")
                },
            })?;
        self.modes.insert(pass.id, m);
        Ok(())
    }

    /// Adds a string to overwrite in read-only data. `to` must not be longer than `from`;
    /// it is padded with the path separator used in `from`. Enables `scrub.paths`.
    pub fn add_scrub_path(&mut self, from: &str, to: &str) -> Result<()> {
        if from.is_empty() {
            return Err(Error::Config(
                "--scrub-path needs a non-empty string".into(),
            ));
        }
        if to.len() > from.len() {
            return Err(Error::Config(format!(
                "--scrub-path replacement `{to}` is longer than `{from}`; replacements must not grow"
            )));
        }
        self.scrub_paths.push(ScrubPath {
            from: from.to_string(),
            to: to.to_string(),
        });
        self.enabled.insert("scrub.paths");
        self.explicit.insert("scrub.paths");
        Ok(())
    }

    pub fn scrub_paths(&self) -> &[ScrubPath] {
        &self.scrub_paths
    }

    pub fn is_enabled(&self, id: &str) -> bool {
        self.enabled.contains(id)
    }

    pub fn is_explicit(&self, id: &str) -> bool {
        self.explicit.contains(id)
    }

    /// The configured mode of a pass, or its default mode.
    pub fn mode(&self, id: &str) -> &'static str {
        if let Some(m) = self.modes.get(id) {
            return m;
        }
        crate::pass::find_pass(id)
            .and_then(|p| p.modes.first().copied())
            .unwrap_or("")
    }

    /// Ids of all enabled passes, sorted.
    pub fn enabled(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.enabled.iter().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_follow_risk() {
        let min = Config::preset(Preset::Minimal);
        assert!(min.is_enabled("pe.rich-header"));
        assert!(!min.is_enabled("elf.build-id"));
        let def = Config::default();
        assert!(def.is_enabled("elf.build-id"));
        assert!(!def.is_enabled("scrub.paths"));
        let max = Config::preset(Preset::Max);
        assert!(max.is_enabled("scrub.paths"));
        assert!(!max.is_explicit("scrub.paths"));
    }

    #[test]
    fn enable_disable_and_modes() {
        let mut c = Config::empty();
        // A wildcard enables without overriding the passes' own safety checks; an exact id
        // does override them.
        c.enable("pe.*").unwrap();
        assert!(c.is_enabled("pe.version-info") && !c.is_explicit("pe.version-info"));
        assert!(c.is_enabled("pe.image-base") && !c.is_explicit("pe.image-base"));
        c.enable("pe.overlay").unwrap();
        assert!(c.is_enabled("pe.overlay") && c.is_explicit("pe.overlay"));
        c.disable("pe.overlay").unwrap();
        assert!(!c.is_enabled("pe.overlay"));
        assert!(matches!(c.enable("nope.*"), Err(Error::UnknownPass(_))));
        assert_eq!(c.mode("elf.build-id"), "hash");
        c.set_mode("elf.build-id", "zero").unwrap();
        assert_eq!(c.mode("elf.build-id"), "zero");
        assert!(c.set_mode("elf.build-id", "bogus").is_err());
        assert!(c.add_scrub_path("/a", "/abc").is_err());
        c.add_scrub_path("/home/alice", "/src").unwrap();
        assert!(c.is_enabled("scrub.paths"));
    }
}
