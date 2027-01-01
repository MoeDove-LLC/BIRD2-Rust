//! Switching between configurations (`conf/conf.c`).
//!
//! A new configuration is passed to all modules in a fixed order. Those which
//! cannot switch immediately, because e.g. a protocol has to flush its routes,
//! add obstacles to the old configuration. The reconfiguration is finished when
//! the last one is removed. Until then, further changes wait in a queue of
//! length one. The previous configuration is kept for undo.

use super::keywords::AttrNames;
use super::Config;
use crate::cli::Cli;
use crate::evloop::{EventId, Owner, TimerId};
use crate::log::FixedFiles;
use crate::sysdep::PreparedOutputs;
use crate::{log_info, Core};
use bird_lib::Btime;
use std::cell::OnceCell;
use std::rc::{Rc, Weak};

/// Time in which commands have to finish their output from removed tables.
const OUTPUT_TIME: Btime = Btime::secs(10);

/// `RECONFIG_*`
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Reconfig {
    #[default]
    Hard,
    /// Do not reload routes after changes of filters.
    Soft,
}
/// Result of [`Core::config_commit`] (`CONF_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CommitResult {
    Done,
    Progress,
    Queued,
    Unqueued,
    Confirm,
    /// Also returned when cold startup cannot continue after publication.
    Shutdown,
    Rejected,
    Nothing,
}

// Requests with no synchronous CLI reply report the reason once to the log.
fn report_failure(msg: std::fmt::Arguments<'_>) {
    let text = crate::cli::config_line(msg);
    crate::log::diagnostic(crate::log::Level::Err, format_args!("{text}"));
}

fn undo_rejected(msg: String) -> CommitResult {
    report_failure(format_args!("Cannot undo configuration: {msg}"));
    CommitResult::Rejected
}

/// A change can run immediately or wait for the previous configuration to retire.
enum Change {
    New(Rc<Config>, Reconfig, Btime),
    Undo(Undo),
}

/// Keep file identities with the single undo point, even while queued.
/// Other users may hold a Config long after its undo point has expired.
struct Undo {
    ty: Reconfig,
    files: FixedFiles,
}

/// A parsed write must still refer to the same publication and queue slot.
/// The instance is stable even before the first configuration is published.
pub(crate) struct ConfigTarget {
    instance: Weak<()>,
    generation: u64,
    queue_serial: u64,
    queued: bool,
    undo_failed: bool,
}

/// Progress of reconfiguration.
#[derive(Default)]
pub struct ConfState {
    instance: Rc<()>,
    /// Previous configuration, active until the reconfiguration is finished.
    pub old: Option<Rc<Config>>,
    /// Monotonic within this daemon, including when the same Config is reinstated.
    generation: u64,
    /// The previous configuration may be needed for retirement even after undo is consumed.
    undo: Option<Undo>,
    /// A failed rollback still needs attention until a configuration is published.
    undo_failed: bool,
    queued: Option<Change>,
    /// Retain the last number even if a candidate is cancelled before publication.
    queue_serial: u64,
    /// Shutdown was requested, no changes are accepted.
    pub shutting_down: bool,
    /// Reconfiguration is running.
    pub configuring: bool,
    /// Held until confirmation or undo, including while the timeout hook starts.
    timer: Option<TimerId>,
    /// Finishes the reconfiguration.
    event: Option<EventId>,
    /// Runs when a reconfiguration takes time, see [`Core::cli_end_blocking`].
    output_timer: Option<TimerId>,
    /// Session to be told about the automatic undo.
    pub(crate) undo_session: Weak<Cli>,
    /// Some dropped configuration was large, or the present one is.
    is_large: bool,
    /// Prepared for the parser when it is used for the first time.
    pub(super) attr_names: OnceCell<AttrNames>,
}

impl ConfState {
    fn enqueue(&mut self, change: Change) {
        self.queue_serial += 1;
        self.queued = Some(change);
    }

    fn failed_change(&mut self, change: Change) {
        if let Change::Undo(undo) = change {
            self.undo = Some(undo);
            self.undo_failed = true;
        } else if self.undo.is_none() {
            self.old = None;
        }
    }
}

/// Called with the new and the previous configuration.
type CommitHook = fn(&mut Core, &Rc<Config>, Option<&Rc<Config>>);

/// Actions related to configuration which belong to the program around the
/// core.
#[derive(Clone, Copy, Default)]
pub struct SysdepHooks {
    /// Manage the process logger, control sockets and event loop limits.
    pub manage_outputs: bool,
    /// Observe bound tables and filters before protocols switch. On cold start,
    /// an automatic router ID may still need the first interface scan.
    pub commit: Option<CommitHook>,
    /// Everything is down, the daemon may exit (`sysdep_shutdown_done`).
    pub shutdown_done: Option<fn(&mut Core)>,
}

impl SysdepHooks {
    /// Embedded cores leave process-wide settings alone by default.
    pub fn daemon() -> Self {
        Self { manage_outputs: true, commit: None, shutdown_done: Some(Core::sysdep_shutdown_done) }
    }
}

impl Core {
    /// Identity of the active publication. Reading or queueing a candidate does not publish it.
    pub fn config_generation(&self) -> u64 {
        self.conf.generation
    }

    /// Identity of the change waiting for retirement, local to this daemon.
    pub fn config_queue_id(&self) -> Option<u64> {
        self.conf.queued.as_ref().map(|_| self.conf.queue_serial)
    }

    pub(crate) fn config_target(&self) -> ConfigTarget {
        ConfigTarget {
            instance: Rc::downgrade(&self.conf.instance),
            generation: self.conf.generation,
            queue_serial: self.conf.queue_serial,
            queued: self.conf.queued.is_some(),
            undo_failed: self.conf.undo_failed,
        }
    }

    pub(crate) fn config_reject_stale(&mut self, target: ConfigTarget) -> bool {
        let current = self.config_target();
        if current.generation == target.generation
            && current.instance.ptr_eq(&target.instance)
            && current.queue_serial == target.queue_serial
            && current.queued == target.queued
            && current.undo_failed == target.undo_failed
        {
            return false;
        }
        // Even an obsolete command must give a due timeout priority.
        self.config_expire_at(Btime::now_mono());
        true
    }

    /// Whether a new submission must wait, even before evaluating its file name.
    pub(crate) fn config_commit_pending(&self) -> Option<&'static str> {
        if matches!(self.conf.queued, Some(Change::Undo(_))) {
            return Some("Configuration undo pending");
        }
        self.config_deadline().map(|_| "Configuration pending confirmation")
    }

    /// Check after authorization and before reading a candidate. A request
    /// overtaken by the deadline must not apply to the restored configuration.
    pub(crate) fn config_commit_blocked(&mut self) -> Option<&'static str> {
        let expired = self.config_expire_at(Btime::now_mono());
        self.config_commit_pending().or(expired.then_some("Configuration confirmation timeout expired"))
    }

    /// Check the candidate before changing timers or consuming an undo.
    /// Repeat after queueing because the active sessions may have changed.
    fn prepare_config(&self, change: &Change) -> Result<Option<PreparedOutputs>, String> {
        let (cf, ty, timed, files) = match change {
            Change::New(cf, ty, timeout) => (cf, *ty, *timeout > Btime::ZERO, None),
            Change::Undo(undo) => {
                let old = self.conf.old.as_ref().expect("undo without previous configuration");
                (old, undo.ty, false, Some(&undo.files))
            }
        };
        cf.pending_attrs.check(self)?;
        // Use the same effective name for the session decision and the logger.
        // Undo restores the result of the previous lookup, including failure.
        let mut hostname = cf.hostname.borrow().clone();
        if hostname.is_none() && !cf.shutdown && matches!(change, Change::New(..)) {
            hostname = bird_sys::proc::hostname();
        }
        if ty == Reconfig::Soft {
            self.check_soft_reconfiguration(cf, timed, hostname.as_deref().unwrap_or_default())?;
        }
        self.prepare_rds(cf)?;
        // A queue slot holds declarations only. Shutdown inherits the current writers.
        if self.conf.configuring || cf.shutdown {
            return Ok(None);
        }
        self.prepare_outputs(cf, hostname, files).map(Some)
    }

    /// Use a new configuration (`config_commit`). A nonzero timeout asks for a
    /// confirmation. Must not be called from hooks of protocols.
    pub fn config_commit(&mut self, cf: Config, ty: Reconfig, timeout: Btime) -> CommitResult {
        self.try_config_commit(cf, ty, timeout).unwrap_or_else(|msg| {
            report_failure(format_args!("{msg}"));
            CommitResult::Rejected
        })
    }

    /// Return this request's diagnostic directly to the submitting client.
    pub(crate) fn try_config_commit(
        &mut self,
        cf: Config,
        ty: Reconfig,
        timeout: Btime,
    ) -> Result<CommitResult, String> {
        if self.conf.shutting_down {
            return Ok(CommitResult::Shutdown);
        }
        if let Some(reason) = self.config_commit_blocked() {
            return Err(reason.into());
        }
        // The running configuration may have changed since this one was parsed.
        if cf.is_large() {
            crate::sys::proc::release_memory();
        }
        let change = Change::New(Rc::new(cf), ty, timeout);
        let outputs = self.prepare_config(&change)?;
        self.conf.undo_session = Weak::new();
        if self.conf.configuring {
            if self.conf.queued.is_some() {
                log_info!("Queueing new configuration, ignoring the one already queued");
            } else {
                log_info!("Queueing new configuration");
            }
            self.conf.enqueue(change);
            return Ok(CommitResult::Queued);
        }
        Ok(self.commit_result(change, outputs))
    }

    fn commit_result(&mut self, change: Change, outputs: Option<PreparedOutputs>) -> CommitResult {
        let result = self.config_do_commit(change, outputs);
        if result == CommitResult::Done {
            self.config_done();
        }
        result
    }

    /// Pass the published configuration to all modules.
    fn config_do_commit(&mut self, change: Change, mut outputs: Option<PreparedOutputs>) -> CommitResult {
        let (new, ty, timeout) = match change {
            Change::New(mut cf, ty, timeout) => {
                let candidate = Rc::get_mut(&mut cf).expect("unpublished configuration is private");
                candidate.pending_attrs.publish(&mut self.custom_attrs);
                self.conf.undo = self.config.as_ref().filter(|_| !candidate.shutdown).map(|_| Undo {
                    ty,
                    files: outputs.as_mut().map(|o| std::mem::take(&mut o.previous)).unwrap_or_default(),
                });
                (cf, ty, timeout)
            }
            Change::Undo(undo) => {
                (self.conf.old.take().expect("undo without previous configuration"), undo.ty, Btime::ZERO)
            }
        };
        new.bind_ifaces(self);
        if timeout > Btime::ZERO {
            self.config_timer_start(timeout);
        }
        self.conf.generation += 1;
        self.conf.undo_failed = false;
        let old = self.config.replace(new.clone());
        let dropped = std::mem::replace(&mut self.conf.old, old.clone());
        self.conf.is_large |= new.is_large() || dropped.is_some_and(|c| c.is_large());
        self.conf.configuring = true;
        if let Some(outputs) = outputs {
            self.sysdep_commit(&new, outputs);
        }
        if let Some(old) = &old {
            if !new.shutdown {
                log_info!("Reconfiguring");
            }
            // Obstacles which come and go meanwhile do not finish the commit.
            self.config_add_obstacle(old);
        }
        let old_ref = old.as_ref();
        self.global_commit(&new, old_ref);
        self.mpls_commit(&new, old_ref);
        self.rt_commit(&new, old_ref);
        // Compare filters only after their table references have been bound.
        crate::filter::filter_commit(&new, old.as_deref());
        if let Some(commit) = self.sysdep.commit {
            commit(self, &new, old_ref);
        }
        if let Err(msg) = self.protos_commit(&new, old_ref, false, ty == Reconfig::Soft) {
            // The initial configuration is already active. Let the launcher
            // release the PID file and listeners before terminating.
            self.conf.shutting_down = true;
            self.config_timer_stop();
            self.request_exit();
            crate::log::log_text(crate::log::Level::Fatal, &msg, self.sysdep.manage_outputs);
            return CommitResult::Shutdown;
        }
        self.trim_after_configuration();
        // The original does all immediate consequences inside of the calls.
        self.run_deferred();
        if let Some(old) = old {
            old.obstacles.set(old.obstacles.get() - 1);
            if old.obstacles.get() != 0 {
                self.config_limit_output();
                return CommitResult::Progress;
            }
        }
        CommitResult::Done
    }
    fn config_limit_output(&mut self) {
        let timer = self.conf.output_timer.unwrap_or_else(|| {
            // A dump may stall on an error reply after the first check.
            self.timer_new(Owner::Core, OUTPUT_TIME, Btime::ZERO, Rc::new(Core::cli_end_blocking))
        });
        self.conf.output_timer = Some(timer);
        self.timer_start(timer, OUTPUT_TIME);
    }

    fn global_commit(&mut self, new: &Rc<Config>, old: Option<&Rc<Config>>) {
        new.router_id.set(self.config_router_id(new, old.map(Rc::as_ref), &crate::log::log_msg));
    }

    /// Resolve the effective global router ID before publishing a configuration.
    pub(crate) fn config_router_id(
        &self,
        new: &Config,
        old: Option<&Config>,
        report: super::Report<'_>,
    ) -> u32 {
        let Some(old) = old.filter(|_| new.router_id.get() == 0) else { return new.router_id.get() };
        let old_id = old.router_id.get();
        if let Some(patt) = &new.router_id_from {
            match self.choose_router_id(Some(patt), old_id, report) {
                0 => {
                    report(crate::log::Level::Warn, format_args!("Cannot determine router ID, using old one"))
                }
                id => return id,
            }
        }
        old_id
    }

    /// The reconfiguration is finished; begin the next one if there is any.
    fn config_done(&mut self) {
        if let Some(timer) = self.conf.output_timer {
            self.timer_stop(timer);
        }
        loop {
            if self.config.as_ref().is_some_and(|c| c.shutdown) {
                // The process ends here.
                if let Some(done) = self.sysdep.shutdown_done {
                    return done(self);
                }
                return;
            }
            self.conf.configuring = false;
            if std::mem::take(&mut self.conf.is_large) {
                self.trim_after_configuration();
            }
            if self.conf.old.is_some() {
                log_info!("Reconfigured");
            }
            if self.conf.queued.is_some() {
                self.ignore_blocked_reload();
            }
            let Some(change) = self.conf.queued.take() else {
                if self.conf.undo.is_none() {
                    self.conf.old = None;
                }
                return;
            };
            // Retiring instances have now gone away and the router ID may
            // depend on an interface which has changed in the meantime.
            let outputs = match self.prepare_config(&change) {
                Ok(outputs) => outputs,
                Err(msg) => {
                    let target = if matches!(change, Change::Undo(_)) { "undo" } else { "configuration" };
                    report_failure(format_args!("Cannot apply queued {target}: {msg}"));
                    self.conf.failed_change(change);
                    self.conf.undo_session = Weak::new();
                    return;
                }
            };
            if self.config_do_commit(change, outputs) != CommitResult::Done {
                return;
            }
        }
    }

    /// Accept a configuration committed with a timeout for good.
    pub fn config_confirm(&mut self) -> CommitResult {
        if self.config_expire_at(Btime::now_mono()) || self.config_deadline().is_none() {
            return CommitResult::Nothing;
        }
        self.config_timer_stop();
        CommitResult::Confirm
    }

    /// Return to the previous configuration, or forget the queued one.
    pub fn config_undo(&mut self) -> CommitResult {
        self.try_config_undo().unwrap_or_else(undo_rejected)
    }

    pub(crate) fn try_config_undo(&mut self) -> Result<CommitResult, String> {
        if self.config_expire_at(Btime::now_mono()) {
            return Ok(CommitResult::Nothing);
        }
        self.request_undo()
    }

    fn request_undo(&mut self) -> Result<CommitResult, String> {
        if self.conf.shutting_down {
            return Ok(CommitResult::Shutdown);
        }
        // A failed attempt may be retried explicitly, never by the old timer.
        self.config_timer_stop();
        // A cancelled candidate never replaced the active configuration's undo.
        if matches!(self.conf.queued, Some(Change::New(..))) {
            self.conf.queued = None;
            log_info!("Removing queued configuration");
            return Ok(CommitResult::Unqueued);
        }
        let Some(undo) = self.conf.undo.take() else { return Ok(CommitResult::Nothing) };
        let change = Change::Undo(undo);
        let outputs = match self.prepare_config(&change) {
            Ok(outputs) => outputs,
            Err(msg) => {
                self.conf.failed_change(change);
                return Err(msg);
            }
        };
        if self.conf.configuring {
            log_info!("Queueing undo configuration");
            self.conf.enqueue(change);
            return Ok(CommitResult::Queued);
        }
        Ok(self.commit_result(change, outputs))
    }

    /// State of reconfiguration and time remaining to the automatic undo.
    /// `Rejected` here means the last rollback could not be applied.
    pub fn config_status(&self) -> (CommitResult, Option<Btime>) {
        let status = if self.conf.shutting_down {
            CommitResult::Shutdown
        } else if !self.conf.configuring {
            if self.conf.undo_failed {
                CommitResult::Rejected
            } else {
                CommitResult::Done
            }
        } else if self.conf.queued.is_some() {
            CommitResult::Queued
        } else {
            CommitResult::Progress
        };
        (status, self.config_timer_status())
    }

    /// Begin a shutdown of the daemon (`order_shutdown`) by switching to an
    /// empty configuration.
    pub fn order_shutdown(&mut self, graceful: bool) {
        if let Some(commit) = self.accept_shutdown(graceful) {
            commit(self);
        }
    }

    /// Cancel pending changes at admission. The loop drains outstanding work
    /// before calling the commit hook, just as for every other signal.
    pub(crate) fn accept_shutdown(&mut self, graceful: bool) -> Option<impl FnOnce(&mut Core)> {
        if self.conf.shutting_down {
            return None;
        }
        let cf = self.config.as_ref()?.for_shutdown(graceful);
        if graceful {
            log_info!("Shutting down for graceful restart");
        } else {
            log_info!("Shutting down");
        }
        self.conf.shutting_down = true;
        self.conf.undo = None;
        self.config_timer_stop();
        if self.sysdep.manage_outputs {
            self.cli_close_extras();
        }
        let shutdown = Change::New(Rc::new(cf), Reconfig::Hard, Btime::ZERO);
        if self.conf.configuring {
            self.conf.enqueue(shutdown);
            return None;
        }
        Some(move |core: &mut Core| {
            core.commit_result(shutdown, None);
        })
    }

    /// Something needs more time to leave the given configuration.
    pub(crate) fn config_add_obstacle(&mut self, cf: &Rc<Config>) {
        cf.obstacles.set(cf.obstacles.get() + 1);
    }
    pub(crate) fn config_del_obstacle(&mut self, cf: &Rc<Config>) {
        let n = cf.obstacles.get().checked_sub(1).expect("unbalanced obstacles of a configuration");
        cf.obstacles.set(n);
        let current = self.config.as_ref().is_some_and(|c| Rc::ptr_eq(c, cf));
        if n == 0 && !current {
            let event = match self.conf.event {
                Some(e) => e,
                None => self.event_new(Owner::Core, Rc::new(Core::config_done)),
            };
            self.conf.event = Some(event);
            self.event_schedule(event);
        }
    }

    // Timer of the automatic undo

    fn config_timer_start(&mut self, timeout: Btime) {
        self.update_time();
        let t = self.timer_new(Owner::Core, Btime::ZERO, Btime::ZERO, Rc::new(Core::config_timeout));
        self.conf.timer = Some(t);
        self.timer_start(t, timeout);
    }
    fn config_timer_stop(&mut self) {
        if let Some(t) = self.conf.timer {
            self.ignore_blocked_reload();
            self.conf.timer = None;
            self.timer_free(t);
        }
        self.conf.undo_session = Weak::new();
    }
    fn config_deadline(&self) -> Option<Btime> {
        // A one-shot timer is already inactive when its hook runs. Zero is due.
        self.conf.timer.map(|t| self.timer_expires(t))
    }
    fn config_timer_status(&self) -> Option<Btime> {
        self.config_deadline().map(|d| (d - Btime::now_mono()).max(Btime::ZERO))
    }
    // An ordinary event can run before the loop fires a timer that is already due.
    fn config_expire_at(&mut self, now: Btime) -> bool {
        if self.config_deadline().is_some_and(|d| now >= d) {
            self.config_timeout();
            return true;
        }
        false
    }
    fn config_timeout(&mut self) {
        log_info!("Config timeout expired, starting undo");
        if let Some(cli) = self.conf.undo_session.upgrade() {
            self.cli_async(&cli, format_args!("Config timeout expired, starting undo"));
        }
        let result = self.request_undo().unwrap_or_else(undo_rejected);
        if matches!(result, CommitResult::Nothing | CommitResult::Shutdown) {
            report_failure(format_args!("Undo request failed"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::symbols::Scope;

    #[test]
    fn failed_startup_cancels_confirmation() {
        let mut core = Core::new(vec![]);
        let cf = Config::new("initial", core.now(), Scope::root());
        let (result, _) = crate::log::log_capture(|| core.config_commit(cf, Reconfig::Hard, Btime::secs(60)));
        assert_eq!(result, CommitResult::Shutdown);
        assert!(core.exit);
        assert_eq!(core.config_status(), (CommitResult::Shutdown, None));
        assert_eq!(core.config_confirm(), CommitResult::Nothing);
        assert!(!core.config_expire_at(Btime::INFINITY));
    }

    #[test]
    fn expiration_includes_the_deadline() {
        let mut core = Core::new(vec![]);
        let apply = |core: &mut Core, id, timeout| {
            let cf = Config::new("test", core.now(), Scope::root());
            cf.router_id.set(id);
            assert_eq!(core.config_commit(cf, Reconfig::Hard, timeout), CommitResult::Done);
        };
        apply(&mut core, 1, Btime::ZERO);
        apply(&mut core, 2, Btime::secs(60));
        let deadline = core.config_deadline().unwrap();
        assert!(!core.config_expire_at(deadline - Btime::micros(1)));
        assert_eq!(core.config_deadline(), Some(deadline));
        assert!(core.config_expire_at(deadline));
        assert_eq!(core.config_confirm(), CommitResult::Nothing);
        assert!(!core.config_expire_at(deadline + Btime::micros(1)));
        assert_eq!(core.config.as_ref().unwrap().router_id.get(), 1);
        assert_eq!(core.config_generation(), 3);
    }
}
