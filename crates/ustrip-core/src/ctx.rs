//! Per-run context handed to passes: configuration lookups and report recording.

use crate::config::Config;
use crate::env::Env;
use crate::pass::{Mode, PassId};
use crate::report::{Change, Report, Residue, Skip};
use crate::toolchain::Toolchain;

pub(crate) struct Ctx<'a> {
    pub cfg: &'a Config,
    pub report: Report,
    scope: Scope,
}

/// The image being stripped: the whole file, or one slice of a fat Mach-O.
#[derive(Default)]
struct Scope {
    /// Prefix for report entries, e.g. `[arm64] `.
    label: String,
    /// Index of the image's first change in the report.
    first_change: usize,
    /// Toolchains recognised in this image.
    toolchains: Vec<Toolchain>,
}

impl<'a> Ctx<'a> {
    pub fn new(cfg: &'a Config, report: Report) -> Self {
        Ctx {
            cfg,
            report,
            scope: Scope::default(),
        }
    }

    /// Runs `f` on one image inside the file, whose report entries carry `label`.
    pub fn scoped<T>(&mut self, label: String, f: impl FnOnce(&mut Self) -> T) -> T {
        let inner = Scope {
            label,
            first_change: self.report.changes.len(),
            toolchains: Vec::new(),
        };
        let outer = std::mem::replace(&mut self.scope, inner);
        let r = f(self);
        self.scope = outer;
        r
    }

    /// The prefix for this image's report entries (empty for a thin file).
    pub fn label(&self) -> &str {
        &self.scope.label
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
            what: format!("{}{}", self.scope.label, what.into()),
            bytes,
        });
    }

    pub fn skip(&mut self, pass: PassId, reason: impl Into<String>) {
        self.report.skipped.push(Skip {
            pass,
            reason: format!("{}{}", self.scope.label, reason.into()),
        });
    }

    pub fn residue(&mut self, what: impl Into<String>, why: impl Into<String>) {
        let r = Residue {
            what: format!("{}{}", self.scope.label, what.into()),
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

    /// Records the environment the file is built for; the slices of a fat file are merged.
    pub fn set_env(&mut self, env: Env) {
        self.report.env = Some(match self.report.env {
            Some(e) => e.merge(env),
            None => env,
        });
    }

    pub fn warn(&mut self, msg: impl Into<String>) {
        let m = format!("{}{}", self.scope.label, msg.into());
        if !self.report.warnings.contains(&m) {
            self.report.warnings.push(m);
        }
    }

    /// Records a toolchain recognised in this image; the report lists those of every image.
    pub fn toolchain(&mut self, t: Toolchain) {
        if !self.scope.toolchains.contains(&t) {
            self.scope.toolchains.push(t);
        }
        if !self.report.toolchains.contains(&t) {
            self.report.toolchains.push(t);
        }
    }

    /// Whether `t` was recognised in this image.
    pub fn has_toolchain(&self, t: Toolchain) -> bool {
        self.scope.toolchains.contains(&t)
    }

    /// Whether any pass has changed this image so far.
    pub fn changed(&self) -> bool {
        self.report.changes.len() > self.scope.first_change
    }
}
