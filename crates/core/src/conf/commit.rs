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
    Nothing,
}

/// Change waiting for the end of the running reconfiguration.
enum Queued {
    New(Rc<Config>, Reconfig),
    Undo,
}

/// Progress of reconfiguration.
#[derive(Default)]
pub struct ConfState {
    /// Previous configuration, active until the reconfiguration is finished.
    pub old: Option<Rc<Config>>,
    /// How the running configuration was committed.
    old_type: Reconfig,
    /// Number of commits. An undo is another one, although it uses the same configuration again.
    pub(crate) commits: u64,
    queued: Option<Queued>,
    undo_available: bool,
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
    /// Use a new configuration (`config_commit`). A nonzero timeout asks for a
    /// confirmation. Must not be called from hooks of protocols.
    pub fn config_commit(&mut self, cf: Config, ty: Reconfig, timeout: Btime) -> CommitResult {
        if self.conf.shutting_down {
            return CommitResult::Shutdown;
        }
        self.conf.undo_available = true;
        self.config_timer_stop();
        if timeout > Btime::ZERO {
            let timer = self.config_timer();
            self.timer_start(timer, timeout);
        }
        if cf.is_large() {
            // What was used by the parser should not be there together with new tables.
            crate::sys::proc::release_memory();
        }
        let cf = Rc::new(cf);
        if self.conf.configuring {
            if self.conf.queued.is_some() {
                log_info!("Queueing new configuration, ignoring the one already queued");
            } else {
                log_info!("Queueing new configuration");
            }
            self.conf.queued = Some(Queued::New(cf, ty));
            return CommitResult::Queued;
        }
        self.commit_result(cf, ty)
    }

    fn commit_result(&mut self, cf: Rc<Config>, ty: Reconfig) -> CommitResult {
        if self.config_do_commit(cf, ty) {
            self.config_done();
            CommitResult::Done
        } else {
            CommitResult::Progress
        }
    }

    /// Pass the configuration to all modules. Returns `true` when it was
    /// accepted by all of them immediately.
    fn config_do_commit(&mut self, new: Rc<Config>, ty: Reconfig) -> bool {
        let old = self.config.replace(new.clone());
        let dropped = std::mem::replace(&mut self.conf.old, old.clone());
        self.conf.is_large |= new.is_large() || dropped.is_some_and(|c| c.is_large());
        self.conf.old_type = ty;
        self.conf.commits += 1;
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
        // Filters which use a replaced table are not the same.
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
            self.timer_new(Owner::Core, Btime::ZERO, Btime::ZERO, Rc::new(Core::cli_end_blocking))
        });
        self.conf.output_timer = Some(timer);
        self.timer_start(timer, OUTPUT_TIME);
    }

    fn global_commit(&mut self, new: &Rc<Config>, old: Option<&Rc<Config>>) {
        if new.hostname.borrow().is_none() {
            let name = bird_sys::proc::hostname();
            if name.is_none() {
                log_warn!("Cannot determine hostname");
            }
            *new.hostname.borrow_mut() = name;
        }
        let Some(old) = old else { return };
        if new.router_id.get() == 0 {
            let old_id = old.router_id.get();
            new.router_id.set(old_id);
            if let Some(patt) = &new.router_id_from {
                match self.if_choose_router_id(Some(patt), old_id) {
                    0 => log_warn!("Cannot determine router ID, using old one"),
                    id => new.router_id.set(id),
                }
            }
        }
    }

    /// The reconfiguration is finished; begin the next one if there is any.
    fn config_done(&mut self) {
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
            let Some(queued) = self.conf.queued.take() else { return };
            log_info!("Reconfiguring to queued configuration");
            let done = match queued {
                Queued::New(cf, ty) => self.config_do_commit(cf, ty),
                Queued::Undo => self.config_do_undo(),
            };
            if !done {
                return;
            }
        }
    }

    /// The daemon ends, and so do all protocols. Protocol `kernel` is the last one and removes what it finds in the
    /// tables, so others need not withdraw anything.
    pub fn is_ending(&self) -> bool {
        self.config.as_ref().is_some_and(|c| c.shutdown)
    }

    /// Commit the previous configuration again.
    fn config_do_undo(&mut self) -> bool {
        match self.conf.old.take() {
            Some(old) => {
                let ty = self.conf.old_type;
                self.config_do_commit(old, ty)
            }
            None => true,
        }
    }

    /// Forget the previous configuration before another one is read, so that three of
    /// them are not in memory, and an undo after an error does not revert something else
    /// (`config_free_old`). Unlike in the original, one which a scheduled undo needs is
    /// kept.
    pub(crate) fn config_forget_old(&mut self) {
        if self.conf.configuring || self.config_timer_status().is_some() {
            return;
        }
        self.conf.undo_available = false;
        self.conf.is_large |= self.conf.old.take().is_some_and(|c| c.is_large());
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
        if self.conf.shutting_down {
            return CommitResult::Shutdown;
        }
        if !self.conf.undo_available || self.conf.old.is_none() {
            return CommitResult::Nothing;
        }
        self.conf.undo_available = false;
        self.config_timer_stop();
        if self.conf.configuring {
            if self.conf.queued.take().is_some() {
                log_info!("Removing queued configuration");
                return CommitResult::Unqueued;
            }
            log_info!("Queueing undo configuration");
            self.conf.queued = Some(Queued::Undo);
            return CommitResult::Queued;
        }
        if self.config_do_undo() {
            self.config_done();
            CommitResult::Done
        } else {
            CommitResult::Progress
        }
    }

    /// State of reconfiguration: `Done`, `Progress`, `Queued` or `Shutdown`; and
    /// the remaining time to the automatic undo.
    pub fn config_status(&self) -> (CommitResult, Option<Btime>) {
        let status = if self.conf.shutting_down {
            CommitResult::Shutdown
        } else if !self.conf.configuring {
            CommitResult::Done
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
        if matches!(self.config_undo(), CommitResult::Nothing | CommitResult::Shutdown) {
            log_err!("Undo request failed");
        }
    }
}
