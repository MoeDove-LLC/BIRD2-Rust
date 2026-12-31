//! Switching between configurations (`conf/conf.c`).
//!
//! A new configuration is passed to all modules in a fixed order. Those which
//! cannot switch immediately, because e.g. a protocol has to flush its routes,
//! add obstacles to the old configuration. The reconfiguration is finished when
//! the last one is removed. Until then, further changes wait in a queue of
//! length one. The previous configuration is kept for undo.

use super::Config;
use crate::cli::Cli;
use crate::evloop::{EventId, Owner, TimerId};
use crate::{log_err, log_info, log_warn, Core};
use bird_lib::Btime;
use super::keywords::AttrNames;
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
    Shutdown,
    Rejected,
    Nothing,
}

/// A change can run immediately or wait for the previous configuration to retire.
enum Change {
    New(Rc<Config>, Reconfig, Btime),
    Undo(Reconfig),
}

/// Progress of reconfiguration.
#[derive(Default)]
pub struct ConfState {
    /// Previous configuration, active until the reconfiguration is finished.
    pub old: Option<Rc<Config>>,
    /// Monotonic within this daemon, including when the same Config is reinstated.
    generation: u64,
    /// The previous configuration may be needed for retirement even after undo is consumed.
    undo: Option<Reconfig>,
    /// A failed rollback still needs attention until a configuration is published.
    undo_failed: bool,
    queued: Option<Change>,
    /// Shutdown was requested, no changes are accepted.
    pub shutting_down: bool,
    /// Reconfiguration is running.
    pub configuring: bool,
    /// Runs until an unconfirmed configuration is reverted.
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
    pub(super) attr_names: Option<Rc<AttrNames>>,
}

/// Called with the new and the previous configuration.
type CommitHook = fn(&mut Core, &Rc<Config>, Option<&Rc<Config>>);

/// Actions related to configuration which belong to the program around the
/// core.
#[derive(Clone, Copy, Default)]
pub struct SysdepHooks {
    /// Switch logs and control sockets (`sysdep_commit`).
    pub commit: Option<CommitHook>,
    /// Everything is down, the daemon may exit (`sysdep_shutdown_done`).
    pub shutdown_done: Option<fn(&mut Core)>,
}

impl Core {
    /// Identity of the active publication. Reading or queueing a candidate does not publish it.
    pub fn config_generation(&self) -> u64 {
        self.conf.generation
    }

    /// Check the candidate before changing timers or consuming an undo.
    /// Repeat after queueing because the active sessions may have changed.
    fn prepare_config(&self, cf: &Config, ty: Reconfig) -> Result<(), String> {
        if ty == Reconfig::Soft {
            self.check_soft_reconfiguration(cf)?;
        }
        self.prepare_rds(cf)
    }

    /// Use a new configuration (`config_commit`). A nonzero timeout asks for a
    /// confirmation. Must not be called from hooks of protocols.
    pub fn config_commit(&mut self, cf: Config, ty: Reconfig, timeout: Btime) -> CommitResult {
        self.try_config_commit(cf, ty, timeout).unwrap_or(CommitResult::Rejected)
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
        // The running configuration may have changed since this one was parsed.
        if let Err(msg) = self.prepare_config(&cf, ty) {
            log_err!("{msg}");
            return Err(msg);
        }
        self.config_timer_stop();
        self.conf.undo_session = Weak::new();
        if cf.is_large() {
            // What was used by the parser should not be there together with new tables.
            crate::sys::proc::release_memory();
        }
        let change = Change::New(Rc::new(cf), ty, timeout);
        if self.conf.configuring {
            if self.conf.queued.is_some() {
                log_info!("Queueing new configuration, ignoring the one already queued");
            } else {
                log_info!("Queueing new configuration");
            }
            self.conf.queued = Some(change);
            return Ok(CommitResult::Queued);
        }
        Ok(self.commit_result(change))
    }

    fn commit_result(&mut self, change: Change) -> CommitResult {
        if self.config_do_commit(change) {
            self.config_done();
            CommitResult::Done
        } else {
            CommitResult::Progress
        }
    }

    /// Pass the configuration to all modules. Returns `true` when it was
    /// accepted by all of them immediately.
    fn config_do_commit(&mut self, change: Change) -> bool {
        let (new, ty) = match change {
            Change::New(cf, ty, timeout) => {
                self.conf.undo = self.config.as_ref().map(|_| ty);
                if timeout > Btime::ZERO {
                    self.update_time();
                    let timer = self.config_timer();
                    self.timer_start(timer, timeout);
                }
                (cf, ty)
            }
            Change::Undo(ty) => (self.conf.old.take().expect("undo without previous configuration"), ty),
        };
        self.conf.generation += 1;
        self.conf.undo_failed = false;
        let old = self.config.replace(new.clone());
        let dropped = std::mem::replace(&mut self.conf.old, old.clone());
        self.conf.is_large |= new.is_large() || dropped.is_some_and(|c| c.is_large());
        self.conf.configuring = true;
        if let Some(old) = &old {
            if !new.shutdown {
                log_info!("Reconfiguring");
            }
            // Obstacles which come and go meanwhile do not finish the commit.
            self.config_add_obstacle(old);
        }
        let old_ref = old.as_ref();
        if let Some(commit) = self.sysdep.commit {
            commit(self, &new, old_ref);
        }
        self.global_commit(&new, old_ref);
        self.mpls_commit(&new, old_ref);
        self.rt_commit(&new, old_ref);
        // Compare filters only after their table references have been bound.
        crate::filter::filter_commit(&new, old.as_deref());
        self.protos_commit(&new, old_ref, false, ty == Reconfig::Soft);
        self.trim_after_configuration();
        // The original does all immediate consequences inside of the calls.
        self.run_deferred();
        match old {
            Some(old) => {
                old.obstacles.set(old.obstacles.get() - 1);
                let is_done = old.obstacles.get() == 0;
                if !is_done {
                    self.config_limit_output();
                }
                is_done
            }
            None => true,
        }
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
        if self.mrtdump.as_ref().map(|f| f.name()) != new.mrtdump_file.as_deref() {
            self.mrtdump = new.mrtdump_file.as_deref().map(crate::bgpwatch::MrtLog::new);
        }
        if new.hostname.borrow().is_none() {
            let name = bird_sys::proc::hostname();
            if name.is_none() {
                log_warn!("Cannot determine hostname");
            }
            *new.hostname.borrow_mut() = name;
        }
        new.router_id.set(self.config_router_id(new, old.map(Rc::as_ref)));
    }

    pub(super) fn config_router_id(&self, new: &Config, old: Option<&Config>) -> u32 {
        let Some(old) = old.filter(|_| new.router_id.get() == 0) else { return new.router_id.get() };
        let old_id = old.router_id.get();
        if let Some(patt) = &new.router_id_from {
            match self.if_choose_router_id(Some(patt), old_id) {
                0 => log_warn!("Cannot determine router ID, using old one"),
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
            let Some(change) = self.conf.queued.take() else {
                if self.conf.undo.is_none() {
                    self.conf.old = None;
                }
                return;
            };
            // Retiring instances have now gone away and the router ID may
            // depend on an interface which has changed in the meantime.
            let (cf, ty) = match &change {
                Change::New(cf, ty, _) => (cf, *ty),
                Change::Undo(ty) => {
                    (self.conf.old.as_ref().expect("undo without previous configuration"), *ty)
                }
            };
            if let Err(msg) = self.prepare_config(cf, ty) {
                log_err!("Cannot apply queued configuration: {msg}");
                if let Change::Undo(ty) = change {
                    self.conf.undo = Some(ty);
                    self.conf.undo_failed = true;
                }
                self.conf.undo_session = Weak::new();
                return;
            }
            log_info!("Reconfiguring to queued configuration");
            if !self.config_do_commit(change) {
                return;
            }
        }
    }

    /// Accept a configuration committed with a timeout for good.
    pub fn config_confirm(&mut self) -> CommitResult {
        if self.config_timer_status().is_none() {
            return CommitResult::Nothing;
        }
        self.config_timer_stop();
        CommitResult::Confirm
    }

    /// Return to the previous configuration, or forget the queued one.
    pub fn config_undo(&mut self) -> CommitResult {
        self.try_config_undo().unwrap_or(CommitResult::Rejected)
    }

    pub(crate) fn try_config_undo(&mut self) -> Result<CommitResult, String> {
        if self.conf.shutting_down {
            return Ok(CommitResult::Shutdown);
        }
        // A cancelled candidate never replaced the active configuration's undo.
        if matches!(self.conf.queued, Some(Change::New(..))) {
            self.conf.queued = None;
            self.conf.undo_session = Weak::new();
            log_info!("Removing queued configuration");
            return Ok(CommitResult::Unqueued);
        }
        let Some(ty) = self.conf.undo else { return Ok(CommitResult::Nothing) };
        let old = self.conf.old.as_ref().expect("undo without previous configuration");
        if let Err(msg) = self.prepare_config(old, ty) {
            log_err!("Cannot undo configuration: {msg}");
            self.conf.undo_failed = true;
            return Err(msg);
        }
        self.conf.undo = None;
        self.config_timer_stop();
        if self.conf.configuring {
            log_info!("Queueing undo configuration");
            self.conf.queued = Some(Change::Undo(ty));
            return Ok(CommitResult::Queued);
        }
        Ok(self.commit_result(Change::Undo(ty)))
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
        if self.conf.shutting_down {
            return;
        }
        let Some(cf) = &self.config else { return };
        if graceful {
            log_info!("Shutting down for graceful restart");
        } else {
            log_info!("Shutting down");
        }
        let cf = cf.for_shutdown(graceful);
        self.config_commit(cf, Reconfig::Hard, Btime::ZERO);
        self.conf.shutting_down = true;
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

    fn config_timer(&mut self) -> TimerId {
        if let Some(t) = self.conf.timer {
            return t;
        }
        let t = self.timer_new(Owner::Core, Btime::ZERO, Btime::ZERO, Rc::new(Core::config_timeout));
        self.conf.timer = Some(t);
        t
    }
    fn config_timer_stop(&mut self) {
        if let Some(t) = self.conf.timer {
            self.timer_stop(t);
        }
    }
    fn config_timer_status(&self) -> Option<Btime> {
        let t = self.conf.timer.filter(|t| self.timer_active(*t))?;
        Some(self.timer_remains(t))
    }
    fn config_timeout(&mut self) {
        log_info!("Config timeout expired, starting undo");
        if let Some(cli) = self.conf.undo_session.upgrade() {
            self.cli_async(&cli, format_args!("Config timeout expired, starting undo"));
        }
        if matches!(
            self.config_undo(),
            CommitResult::Nothing | CommitResult::Shutdown | CommitResult::Rejected
        ) {
            log_err!("Undo request failed");
        }
    }
}
