//! Recovery from a graceful restart.
//!
//! After a start with the option `-R`, forwarding continues by routes left in
//! the kernel until protocols learn the topology again. Protocols started by the
//! first configuration get [`ProtoSlot::gr_recovery`]. Those able to recover
//! lock the recovery by [`Core::channel_graceful_restart_lock`] in their hook
//! `start` and unlock it when they have received all routes. A channel with
//! [`Channel::gr_wait`](crate::channel::Channel::gr_wait) set does not export
//! anything until the recovery ends, which is when all locks are released or
//! after a timeout. Labels of the previous daemon stay in use for a while after that, as
//! neighbors hear about new ones only then (RFC 4781 5).

use super::*;
use crate::channel::{ChState, ExportState};
use crate::evloop::{Owner, TimerId};
use crate::{cli_msg, log_info};

/// `graceful_restart_state`
#[derive(Default)]
pub(super) enum Recovery {
    #[default]
    None,
    /// Protocols are being started.
    Starting {
        locks: u32,
    },
    Active {
        locks: u32,
        timer: TimerId,
    },
    /// Neighbors get new labels.
    Relabelling {
        timer: TimerId,
    },
    Done,
}

/// How long labels of the previous daemon are kept after the recovery. Protocols which have
/// waited for its end send their whole tables in this time.
const LABELS_KEPT: Btime = Btime::secs(60);

impl Recovery {
    pub fn is_starting(&self) -> bool {
        matches!(self, Recovery::Starting { .. })
    }
    pub fn is_active(&self) -> bool {
        matches!(self, Recovery::Active { .. })
    }
}

impl Core {
    /// Prepare recovery before the first configuration is applied
    /// (`graceful_restart_recovery`).
    pub(super) fn graceful_restart_recovery(&mut self) {
        self.pstate.recovery = Recovery::Starting { locks: 0 };
    }
    /// All protocols have been started (`graceful_restart_init`).
    pub(super) fn graceful_restart_init(&mut self) {
        let Recovery::Starting { locks } = self.pstate.recovery else { return };
        log_info!("Graceful restart started");
        if locks == 0 {
            self.graceful_restart_done();
            return;
        }
        let timer =
            self.timer_new(Owner::Core, Btime::ZERO, Btime::ZERO, Rc::new(Core::graceful_restart_done));
        self.pstate.recovery = Recovery::Active { locks, timer };
        self.timer_start(timer, Btime::secs(self.gr_wait_time().into()));
    }
    fn gr_wait_time(&self) -> u32 {
        self.config.as_ref().map_or(0, |c| c.gr_wait)
    }
    /// Recovery is complete or has taken too long.
    fn graceful_restart_done(&mut self) {
        log_info!("Graceful restart done");
        if let Recovery::Active { timer, .. } = self.pstate.recovery {
            self.timer_free(timer);
        }
        let timer = self.timer_new(Owner::Core, Btime::ZERO, Btime::ZERO, Rc::new(Core::relabelling_done));
        self.pstate.recovery = Recovery::Relabelling { timer };
        self.timer_start(timer, LABELS_KEPT);
        for pid in self.proto_order.clone() {
            if !std::mem::take(&mut self.protos[pid].gr_recovery) {
                continue;
            }
            for ch in self.protos[pid].channels.clone() {
                let c = &mut self.channels[ch];
                c.gr_lock = false;
                let waiting = std::mem::take(&mut c.gr_wait);
                if waiting && c.state == ChState::Up && c.export_state == ExportState::Down {
                    self.channel_start_export(ch);
                }
            }
        }
    }
    /// Protocol `kernel` has looked for routes of the previous daemon in one of its tables, at its start.
    pub fn graceful_restart_note_kept(&mut self, is_kept: bool) {
        *self.pstate.has_kept_routes.get_or_insert(false) |= is_kept;
    }
    /// Has the kernel gone on with routes of the previous daemon? It has none after a start of the computer. At any other time, the
    /// option `-R` says so, as there may just be no routes to install: a route reflector has none.
    pub fn graceful_restart_has_kept(&self) -> bool {
        !self.params.is_new_start || self.pstate.has_kept_routes.unwrap_or(true)
    }

    fn relabelling_done(&mut self) {
        if let Recovery::Relabelling { timer } = self.pstate.recovery {
            self.timer_free(timer);
        }
        self.pstate.recovery = Recovery::Done;
        // The kernel has to forget the labels before somebody gets them.
        self.mpls_tell_relabelled();
        self.mpls_recovery_done();
    }
    /// Neighbors use labels of the previous daemon, whose routes are still in the kernel.
    pub fn mpls_recovers(&self) -> bool {
        !matches!(self.pstate.recovery, Recovery::None | Recovery::Done)
    }

    /// Postpone the end of recovery until the channel is unlocked or closed. Does
    /// nothing unless the protocol has `gr_recovery` set
    /// (`channel_graceful_restart_lock`).
    pub fn channel_graceful_restart_lock(&mut self, ch: ChannelId) {
        let locks = match &mut self.pstate.recovery {
            Recovery::Starting { locks } | Recovery::Active { locks, .. } => locks,
            Recovery::None | Recovery::Relabelling { .. } | Recovery::Done => return,
        };
        let c = &mut self.channels[ch];
        if self.protos[c.proto].gr_recovery && !std::mem::replace(&mut c.gr_lock, true) {
            *locks += 1;
        }
    }
    /// `channel_graceful_restart_unlock`
    pub fn channel_graceful_restart_unlock(&mut self, ch: ChannelId) {
        if !std::mem::take(&mut self.channels[ch].gr_lock) {
            return;
        }
        match &mut self.pstate.recovery {
            Recovery::Starting { locks } => *locks -= 1,
            Recovery::Active { locks, timer } => {
                *locks -= 1;
                if *locks == 0 {
                    let timer = *timer;
                    self.timer_start(timer, Btime::ZERO);
                }
            }
            Recovery::None | Recovery::Relabelling { .. } | Recovery::Done => {}
        }
    }
    /// Is export to channels postponed now?
    pub(crate) fn graceful_restart_is_active(&self) -> bool {
        self.pstate.recovery.is_active()
    }
    /// Part of `show status` (`graceful_restart_show_status`).
    pub fn graceful_restart_show_status(&self, cli: &CliRef) {
        let Recovery::Active { locks, timer } = &self.pstate.recovery else { return };
        cli_msg!(cli, -24, "Graceful restart recovery in progress");
        cli_msg!(cli, -24, "  Waiting for {locks} channels to recover");
        cli_msg!(cli, -24, "  Wait timer is {:.3}/{}", self.timer_remains(*timer), self.gr_wait_time());
    }
}
