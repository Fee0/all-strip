//! Which passes run, in which mode.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, Result};
use crate::pass::{Mode, PassId, Risk, glob_match};

/// Named starting points for the set of enabled passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Preset {
    /// Only passes whose data nothing reads (`safe`).
    Minimal,
    /// `safe` and `tooling`: nothing the program itself notices.
    Default,
    /// Every pass. Passes still decline when they judge themselves breaking for the given
    /// binary, unless forced.
    Max,
}

impl Preset {
    fn includes(self, risk: Risk) -> bool {
        match self {
            Preset::Minimal => risk == Risk::Safe,
            Preset::Default => risk.in_default(),
            Preset::Max => true,
        }
    }
}

/// An explicit `FROM[=TO]` string to overwrite in read-only data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubPath {
    /// The string to find, such as a build directory.
    pub from: String,
    /// What to write over it: no longer than `from`, and padded to its length with the path
    /// separator `from` uses.
    pub to: String,
}

/// The configuration for one strip run.
#[derive(Clone, Debug)]
pub struct Config {
    enabled: BTreeSet<PassId>,
    /// Enabled passes that run even where their own checks would make them decline.
    forced: BTreeSet<PassId>,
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
            ..Config::empty()
        }
    }

    /// Starts with no passes enabled.
    pub fn empty() -> Self {
        Config {
            enabled: BTreeSet::new(),
            forced: BTreeSet::new(),
            modes: BTreeMap::new(),
            scrub_paths: Vec::new(),
            validate: true,
        }
    }

    /// Enables the passes matching `pattern` (`*` is a wildcard). They still decline where
    /// they would break the given binary; see [`Config::force`].
    pub fn enable(&mut self, pattern: &str) -> Result<()> {
        for p in matching(pattern)? {
            self.enabled.insert(p);
        }
        Ok(())
    }

    /// Disables the passes matching `pattern`, forced ones included.
    pub fn disable(&mut self, pattern: &str) -> Result<()> {
        for p in matching(pattern)? {
            self.enabled.remove(&p);
            self.forced.remove(&p);
        }
        Ok(())
    }

    /// Enables one pass (exact id, no wildcard) and makes it run even where its own checks
    /// would make it decline, such as removing the section headers of a shared library. The
    /// report lists every check a forced pass overrode.
    pub fn force(&mut self, id: &str) -> Result<()> {
        if id.contains('*') {
            return Err(Error::Config(format!(
                "`{id}`: only a single pass id can be forced, not a pattern"
            )));
        }
        let pid = PassId::from_id(id).ok_or_else(|| Error::UnknownPass(id.to_string()))?;
        self.enabled.insert(pid);
        self.forced.insert(pid);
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

    /// Adds a string for `scrub.paths` to overwrite in read-only data. `to` must not be
    /// longer than `from`; it is padded with the path separator used in `from`. This does not
    /// enable `scrub.paths`.
    pub fn add_scrub_path(&mut self, from: &str, to: &str) -> Result<()> {
        if from.is_empty() {
            return Err(Error::Config("a scrub path must not be empty".into()));
        }
        if to.len() > from.len() {
            return Err(Error::Config(format!(
                "scrub path replacement `{to}` is longer than `{from}`; replacements must not grow"
            )));
        }
        self.scrub_paths.push(ScrubPath {
            from: from.to_string(),
            to: to.to_string(),
        });
        Ok(())
    }

    /// Whether to run the post-strip safety checks (on by default). Turning them off is only
    /// for diagnosing a rejected output.
    pub fn set_validate(&mut self, on: bool) {
        self.validate = on;
    }

    /// Whether outputs are verified before they are returned (see [`Config::set_validate`]).
    pub fn validates(&self) -> bool {
        self.validate
    }

    /// The strings added with [`Config::add_scrub_path`], in the order they were added.
    pub fn scrub_paths(&self) -> &[ScrubPath] {
        &self.scrub_paths
    }

    /// Whether the pass with this id is enabled (false for unknown ids).
    pub fn is_enabled(&self, id: &str) -> bool {
        PassId::from_id(id).is_some_and(|p| self.on(p))
    }

    /// Whether the pass with this id is forced (false for unknown ids).
    pub fn is_forced(&self, id: &str) -> bool {
        PassId::from_id(id).is_some_and(|p| self.forced.contains(&p))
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

    pub(crate) fn on(&self, pass: PassId) -> bool {
        self.enabled.contains(&pass)
    }

    pub(crate) fn forced(&self, pass: PassId) -> bool {
        self.forced.contains(&pass)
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
        assert!(!max.is_forced("scrub.paths"));
    }

    #[test]
    fn enable_disable_and_modes() {
        let mut c = Config::empty();
        // Enabling never overrides the passes' own safety checks, by wildcard or by id;
        // forcing does.
        c.enable("pe.*").unwrap();
        assert!(c.is_enabled("pe.version-info") && !c.is_forced("pe.version-info"));
        c.enable("pe.overlay").unwrap();
        assert!(c.is_enabled("pe.overlay") && !c.is_forced("pe.overlay"));
        c.force("pe.overlay").unwrap();
        assert!(c.is_enabled("pe.overlay") && c.is_forced("pe.overlay"));
        assert!(matches!(c.force("pe.*"), Err(Error::Config(_))));
        assert!(matches!(c.force("nope"), Err(Error::UnknownPass(_))));
        c.disable("pe.*").unwrap();
        assert!(!c.is_enabled("pe.overlay") && !c.is_forced("pe.overlay"));
        assert!(matches!(c.enable("nope.*"), Err(Error::UnknownPass(_))));
        // Only `*` is a wildcard.
        assert!(matches!(c.enable("pe.overla?"), Err(Error::UnknownPass(_))));
        assert_eq!(c.mode("elf.build-id"), "hash");
        c.set_mode("elf.build-id", "zero").unwrap();
        assert_eq!(c.mode("elf.build-id"), "zero");
        assert!(c.set_mode("elf.build-id", "bogus").is_err());
        assert!(c.add_scrub_path("/a", "/abc").is_err());
        c.add_scrub_path("/home/alice", "/src").unwrap();
        assert!(!c.is_enabled("scrub.paths"));
    }
}
