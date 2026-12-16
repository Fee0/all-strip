//! Per-run context handed to passes: configuration lookups and report recording.

use crate::config::Config;
use crate::report::{Change, Report, Residue, Skip};

pub(crate) struct Ctx<'a> {
    pub cfg: &'a Config,
    pub report: Report,
    /// Prefix for report entries, e.g. `[arm64] ` inside a fat Mach-O.
    pub label: String,
}

impl<'a> Ctx<'a> {
    pub fn new(cfg: &'a Config) -> Self {
        Ctx {
            cfg,
            report: Report::default(),
            label: String::new(),
        }
    }

    pub fn on(&self, id: &str) -> bool {
        debug_assert!(
            crate::pass::find_pass(id).is_some(),
            "unregistered pass {id}"
        );
        self.cfg.is_enabled(id)
    }

    pub fn explicit(&self, id: &str) -> bool {
        self.cfg.is_explicit(id)
    }

    pub fn mode(&self, id: &str) -> &'static str {
        self.cfg.mode(id)
    }

    pub fn change(&mut self, pass: &str, what: impl Into<String>, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.report.changes.push(Change {
            pass: pass.to_string(),
            what: format!("{}{}", self.label, what.into()),
            bytes,
        });
    }

    pub fn skip(&mut self, pass: &str, reason: impl Into<String>) {
        self.report.skipped.push(Skip {
            pass: pass.to_string(),
            reason: format!("{}{}", self.label, reason.into()),
        });
    }

    pub fn residue(&mut self, what: impl Into<String>, why: impl Into<String>) {
        let r = Residue {
            what: format!("{}{}", self.label, what.into()),
            why: why.into(),
        };
        if !self.report.residue.contains(&r) {
            self.report.residue.push(r);
        }
    }

    pub fn warn(&mut self, msg: impl Into<String>) {
        let m = format!("{}{}", self.label, msg.into());
        if !self.report.warnings.contains(&m) {
            self.report.warnings.push(m);
        }
    }

    pub fn toolchain(&mut self, name: &str) {
        if !self.report.toolchains.iter().any(|t| t == name) {
            self.report.toolchains.push(name.to_string());
        }
    }

    /// Whether any pass has changed the file so far.
    pub fn changed(&self) -> bool {
        !self.report.changes.is_empty()
    }
}
