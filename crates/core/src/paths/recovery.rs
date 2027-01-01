//! Start with the option `-R`, for protocols which follow an IGP.
//!
//! The IGP finds its neighbors one after another. Until it knows all of them, its routes may lead in circles: others
//! still count on what this router has announced before, while its kernel goes on with the entries of the previous daemon
//! (RFC 3623 2.1). So routes do not count before the IGP has recovered. After that, services need some time to find their
//! new paths. The recovery of the daemon waits for it, otherwise protocol `kernel` would remove their routes for a
//! moment.

use super::PathChannels;
use crate::channel::ChannelId;
use crate::proto::ProtoClassId;
use crate::Core;
use bird_lib::{Btime, NetAddr};
use std::collections::BTreeSet;

/// How often we look whether the IGP has recovered, as nobody tells.
const CHECK: Btime = Btime::millis(100);
/// Time for services
const SERVICES: Btime = Btime::secs(1);

#[derive(Default)]
pub struct PathRecovery {
    phase: Phase,
    /// The protocol does not wait longer for the IGP.
    limit: Btime,
    /// Networks whose routes have changed before the IGP has recovered
    held: BTreeSet<NetAddr>,
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Phase {
    #[default]
    Over,
    Igp,
    Services {
        end: Btime,
    },
}
/// What has happened
pub enum RecoveryStep {
    Nothing,
    /// Routes of these networks count from now on.
    Routes(BTreeSet<NetAddr>),
    /// The recovery is over just now.
    End,
}

impl PathRecovery {
    /// To be called when the protocol begins. When a neighbor does not come back, the IGP waits for it, maybe for minutes.
    /// `patience` is for a protocol whose old entries are of no use for others, so that everybody waits for the new ones.
    pub fn begin(core: &mut Core, channels: PathChannels, patience: Option<Btime>) -> PathRecovery {
        let has_restarted = core.protos[core.channels[channels.paths].proto].gr_recovery;
        if has_restarted {
            core.channel_graceful_restart_lock(channels.paths);
        }
        PathRecovery {
            phase: if has_restarted { Phase::Igp } else { Phase::Over },
            limit: patience.map_or(Btime::INFINITY, |p| core.now() + p),
            held: BTreeSet::new(),
        }
    }
    pub fn is_over(&self) -> bool {
        self.phase == Phase::Over
    }
    /// Does the route of the network not count yet? It is remembered for [`RecoveryStep::Routes`] then.
    pub fn holds(&mut self, n: &NetAddr) -> bool {
        let is_held = self.phase == Phase::Igp;
        if is_held {
            self.held.insert(n.clone());
        }
        is_held
    }
    /// When to call [`PathRecovery::proceed`] at the latest.
    pub fn next_time(&self, now: Btime) -> Btime {
        match self.phase {
            Phase::Over => Btime::INFINITY,
            Phase::Igp => now + CHECK,
            Phase::Services { end } => end,
        }
    }
    pub fn proceed(&mut self, core: &mut Core, channels: PathChannels) -> RecoveryStep {
        match self.phase {
            Phase::Igp if !core.igp_recovers(channels.igp) || self.limit <= core.now() => {
                self.phase = Phase::Services { end: core.now() + SERVICES };
                RecoveryStep::Routes(std::mem::take(&mut self.held))
            }
            Phase::Services { end } if end <= core.now() => {
                self.phase = Phase::Over;
                core.channel_graceful_restart_unlock(channels.paths);
                RecoveryStep::End
            }
            _ => RecoveryStep::Nothing,
        }
    }
}

impl Core {
    /// Does an IGP with routes in the table of this channel still recover from a restart of the daemon? BGP needs the
    /// IGP for that, and its routes are not followed.
    fn igp_recovers(&self, igp: ChannelId) -> bool {
        let is_igp = |class: ProtoClassId| class != ProtoClassId::Bgp && !class.makes_paths();
        let table = &self.tables[self.channels[igp].table];
        let mut channels = table.channels.iter().map(|ch| &self.channels[*ch]);
        channels.any(|c| c.gr_lock && is_igp(self.protos[c.proto].class.id))
    }
}
