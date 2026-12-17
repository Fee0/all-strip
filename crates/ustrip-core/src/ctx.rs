//! Per-run context handed to passes: configuration lookups and report recording.

use crate::config::Config;
use crate::pass::{Mode, PassId};
use crate::report::{Change, Report, Residue, Skip};
use crate::toolchain::Toolchain;

pub(crate) struct Ctx<'a> {
    pub cfg: &'a Config,
    pub report: Report,
    /// Prefix for report entries, e.g. `[arm64] ` inside a fat Mach-O.
    pub label: String,
}

impl<'a> Ctx<'a> {
    pub fn new(cfg: &'a Config, report: Report) -> Self {
        Ctx {
            cfg,
            report,
            label: String::new(),
        }
    }

    pub fn on(&self, pass: PassId) -> bool {
        self.cfg.on(pass)
    }

    pub fn explicit(&self, pass: PassId) -> bool {
        self.cfg.explicit(pass)
    }

    /// The configured mode of the pass that `M` belongs to.
    pub fn mode<M: Mode>(&self) -> M {
        self.cfg.mode_of::<M>()
    }

    pub fn change(&mut self, pass: PassId, what: impl Into<String>, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.report.changes.push(Change {
            pass,
            what: format!("{}{}", self.label, what.into()),
            bytes,
        });
    }

    pub fn skip(&mut self, pass: PassId, reason: impl Into<String>) {
        self.report.skipped.push(Skip {
            pass,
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

    /// Identifying data that `pass` removes, found while the pass is off. Every pass reports
    /// such data the same way: as residue, `kept (enable <pass>)`, with an optional note on
    /// what enabling it costs.
    pub fn kept(&mut self, pass: PassId, what: impl Into<String>, note: Option<&str>) {
        let why = match note {
            Some(n) => format!("kept (enable {pass}; {n})"),
            None => format!("kept (enable {pass})"),
        };
        self.residue(what, why);
    }

    pub fn warn(&mut self, msg: impl Into<String>) {
        let m = format!("{}{}", self.label, msg.into());
        if !self.report.warnings.contains(&m) {
            self.report.warnings.push(m);
        }
    }

    pub fn toolchain(&mut self, t: Toolchain) {
        if !self.report.toolchains.contains(&t) {
            self.report.toolchains.push(t);
        }
    }

    /// Whether any pass has changed the file so far.
    pub fn changed(&self) -> bool {
        !self.report.changes.is_empty()
    }
}
