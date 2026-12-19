//! Per-run context handed to passes: configuration lookups and report recording.

use crate::config::Config;
use crate::env::Env;
use crate::pass::{Mode, PassId, Target};
use crate::report::{Change, Report, Residue, ScrubMatch, Skip};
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
    /// Passes declined for the whole image (see [`Ctx::hold`]).
    held: Vec<PassId>,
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
            held: Vec::new(),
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
        self.cfg.is_enabled(pass) && !self.held(pass)
    }

    /// Turns `pass` off for the rest of this image, because of something about the whole image
    /// (`reason`), which the caller reports once. A forced pass goes ahead, and the report
    /// lists the reason it overrode. A pass that is off is recorded as held too: only forcing
    /// it would help.
    pub fn hold(&mut self, pass: PassId, reason: &str) {
        if self.held(pass) {
            return;
        }
        if self.on(pass) && self.forced(pass) {
            self.overridden(pass, reason);
        } else {
            self.scope.held.push(pass);
        }
    }

    /// Holds every pass for `target` and the cross-format ones (see [`Ctx::hold`]).
    pub fn hold_all(&mut self, target: Target, reason: &str) {
        for pass in PassId::ALL.iter().copied() {
            if pass.applies_to(target) {
                self.hold(pass, reason);
            }
        }
    }

    /// Whether `pass` is held for this image.
    pub fn held(&self, pass: PassId) -> bool {
        self.scope.held.contains(&pass)
    }

    pub fn forced(&self, pass: PassId) -> bool {
        self.cfg.is_forced(pass)
    }

    /// Decides a pass's own check: with `reason` set the pass would decline. A forced pass
    /// goes ahead and the report lists the check it overrode; otherwise the pass is recorded
    /// as skipped, with `hint` appended to the reason. Returns whether the pass may go ahead.
    pub fn check(&mut self, pass: PassId, reason: Option<&str>, hint: &str) -> bool {
        let Some(reason) = reason else {
            return true;
        };
        if self.forced(pass) {
            self.overridden(pass, reason);
            true
        } else {
            self.skip(pass, format!("{reason}{hint}"));
            false
        }
    }

    /// Adds `matches` to the count of a configured scrub path (the slices of a fat file add up).
    pub fn scrub_matched(&mut self, from: &str, matches: usize) {
        match self.report.scrub_paths.iter_mut().find(|m| m.from == from) {
            Some(m) => m.matches += matches,
            None => self.report.scrub_paths.push(ScrubMatch {
                from: from.to_string(),
                matches,
            }),
        }
    }

    /// Records that a forced pass went ahead although its check said `reason`.
    pub fn overridden(&mut self, pass: PassId, reason: impl Into<String>) {
        let f = Skip {
            pass,
            reason: format!("{}{}", self.scope.label, reason.into()),
        };
        if !self.report.forced.contains(&f) {
            self.report.forced.push(f);
        }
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

    /// Metadata this file keeps, and why.
    pub fn residue(&mut self, what: impl Into<String>, why: impl Into<String>) {
        self.add_residue(what.into(), why.into(), None, false);
    }

    /// Metadata every file of its format keeps, because the loader or the program needs it.
    pub fn required(&mut self, what: impl Into<String>, why: impl Into<String>) {
        self.add_residue(what.into(), why.into(), None, true);
    }

    fn add_residue(&mut self, what: String, why: String, pass: Option<PassId>, required: bool) {
        let r = Residue {
            what: format!("{}{what}", self.scope.label),
            why,
            pass,
            required,
        };
        if !self.report.residue.contains(&r) {
            self.report.residue.push(r);
        }
    }

    /// Metadata that `pass` removes, found while the pass is off. Every pass reports
    /// such data the same way: as residue, `kept (enable <pass>)`, with an optional note on
    /// what enabling it costs.
    pub fn kept(&mut self, pass: PassId, what: impl Into<String>, note: Option<&str>) {
        // Only forcing a held pass helps.
        let force = self.cfg.is_enabled(pass) || self.held(pass);
        self.kept_as(pass, what.into(), note, force);
    }

    /// [`Ctx::kept`] for data that `pass` removes only when forced, enabled or not.
    pub fn kept_unless_forced(
        &mut self,
        pass: PassId,
        what: impl Into<String>,
        note: Option<&str>,
    ) {
        self.kept_as(pass, what.into(), note, true);
    }

    fn kept_as(&mut self, pass: PassId, what: String, note: Option<&str>, force: bool) {
        let verb = if force { "force" } else { "enable" };
        let why = match note {
            Some(n) => format!("kept ({verb} {pass}; {n})"),
            None => format!("kept ({verb} {pass})"),
        };
        self.add_residue(what, why, Some(pass), false);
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
