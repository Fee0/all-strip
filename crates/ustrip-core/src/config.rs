//! Which passes run, in which mode.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, Result};
use crate::pass::{Mode, PassId, Risk, glob_match};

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
}

impl std::str::FromStr for Preset {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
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
    enabled: BTreeSet<PassId>,
    explicit: BTreeSet<PassId>,
    /// Index into the pass's mode names.
    modes: BTreeMap<PassId, usize>,
    scrub_paths: Vec<ScrubPath>,
    validate: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config::preset(Preset::Default)
    }
}

fn matching(pattern: &str) -> Result<Vec<PassId>> {
    let hits: Vec<_> = PassId::ALL
        .iter()
        .copied()
        .filter(|p| glob_match(pattern, p.as_str()))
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
            enabled: PassId::ALL
                .iter()
                .copied()
                .filter(|p| preset.includes(p.info().risk))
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
            self.enabled.insert(p);
            if exact {
                self.explicit.insert(p);
            }
        }
        Ok(())
    }

    /// Disables the passes matching `pattern`.
    pub fn disable(&mut self, pattern: &str) -> Result<()> {
        for p in matching(pattern)? {
            self.enabled.remove(&p);
            self.explicit.remove(&p);
        }
        Ok(())
    }

    /// Sets the mode of one pass (exact id).
    pub fn set_mode(&mut self, id: &str, mode: &str) -> Result<()> {
        let pid = PassId::from_id(id).ok_or_else(|| Error::UnknownPass(id.to_string()))?;
        let pass = pid.info();
        let m = pass
            .modes
            .iter()
            .position(|m| *m == mode)
            .ok_or_else(|| Error::InvalidMode {
                pass: id.to_string(),
                mode: mode.to_string(),
                expected: if pass.modes.is_empty() {
                    "(this pass has no modes)".to_string()
                } else {
                    pass.modes.join(", ")
                },
            })?;
        self.modes.insert(pid, m);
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
        self.enabled.insert(PassId::ScrubPaths);
        self.explicit.insert(PassId::ScrubPaths);
        Ok(())
    }

    /// Whether to run the post-strip safety checks (on by default). Turning them off is only
    /// for diagnosing a rejected output.
    pub fn set_validate(&mut self, on: bool) {
        self.validate = on;
    }

    pub fn validates(&self) -> bool {
        self.validate
    }

    pub fn scrub_paths(&self) -> &[ScrubPath] {
        &self.scrub_paths
    }

    /// Whether the pass with this id is enabled (false for unknown ids).
    pub fn is_enabled(&self, id: &str) -> bool {
        PassId::from_id(id).is_some_and(|p| self.on(p))
    }

    /// Whether the pass with this id was enabled by its exact id (false for unknown ids).
    pub fn is_explicit(&self, id: &str) -> bool {
        PassId::from_id(id).is_some_and(|p| self.explicit.contains(&p))
    }

    /// The configured mode of a pass, or its default mode ("" for passes without modes).
    pub fn mode(&self, id: &str) -> &'static str {
        let Some(p) = PassId::from_id(id) else {
            return "";
        };
        let names = p.info().modes;
        names
            .get(self.modes.get(&p).copied().unwrap_or(0))
            .copied()
            .unwrap_or("")
    }

    /// Ids of all enabled passes, in registry order.
    pub fn enabled(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.enabled.iter().map(|p| p.as_str())
    }

    pub(crate) fn on(&self, pass: PassId) -> bool {
        self.enabled.contains(&pass)
    }

    pub(crate) fn explicit(&self, pass: PassId) -> bool {
        self.explicit.contains(&pass)
    }

    /// The configured mode of the pass that `M` belongs to.
    pub(crate) fn mode_of<M: Mode>(&self) -> M {
        M::from_index(self.modes.get(&M::PASS).copied().unwrap_or(0))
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
