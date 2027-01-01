//! Start with the option `-R`, for protocols which follow an IGP.
//!
//! The IGP finds its neighbors one after another, while others still count on what this router has announced before, and its
//! kernel goes on with entries of the previous daemon (RFC 3623 2.1). Until the IGP knows all neighbors again, it gives a route
//! only if it is as before the restart. OSPF leaves out the rest, so its routes can be followed from the first one on.
//!
//! When the IGP has recovered, services need some time to find their new paths. The recovery of the daemon waits for it,
//! otherwise protocol `kernel` would remove their routes for a moment.

use crate::channel::ChannelId;
use crate::proto::ProtoClassId;
use crate::Core;
use bird_lib::Btime;

/// How often we look whether the IGP has recovered, as nobody tells.
const CHECK: Btime = Btime::millis(100);
/// Time for services
const SERVICES: Btime = Btime::secs(1);

#[derive(Default)]
pub struct PathRecovery {
    phase: Phase,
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

impl PathRecovery {
    /// To be called when the protocol begins, with its channel for paths.
    pub fn begin(core: &mut Core, paths: ChannelId) -> PathRecovery {
        let has_restarted = core.protos[core.channels[paths].proto].gr_recovery;
        if has_restarted {
            core.channel_graceful_restart_lock(paths);
        }
        PathRecovery { phase: if has_restarted { Phase::Igp } else { Phase::Over } }
    }
    pub fn is_over(&self) -> bool {
        self.phase == Phase::Over
    }
    /// When to call [`PathRecovery::proceed`] at the latest.
    pub fn next_time(&self, now: Btime) -> Btime {
        match self.phase {
            Phase::Over => Btime::INFINITY,
            Phase::Igp => now + CHECK,
            Phase::Services { end } => end,
        }
    }
    /// Returns whether the recovery has ended just now. A protocol which follows one IGP only gives its name.
    pub fn proceed(&mut self, core: &mut Core, paths: ChannelId, igp: Option<&str>) -> bool {
        match self.phase {
            Phase::Igp if !core.igp_recovers(igp) => {
                self.phase = Phase::Services { end: core.now() + SERVICES };
                false
            }
            Phase::Services { end } if end <= core.now() => {
                self.phase = Phase::Over;
                core.channel_graceful_restart_unlock(paths);
                true
            }
            _ => false,
        }
    }
}

impl Core {
    /// Does this IGP, or any, still recover from a restart of the daemon? BGP needs the IGP for that, and its routes are not
    /// followed.
    fn igp_recovers(&self, igp: Option<&str>) -> bool {
        let is_igp = |class: ProtoClassId| class != ProtoClassId::Bgp && !class.makes_paths();
        let is_meant = |name: &str| igp.is_none_or(|igp| igp == name);
        let mut protos = self.protos_iter().filter(|p| is_igp(p.class.id) && is_meant(&p.name));
        protos.any(|p| p.channels.iter().any(|ch| self.channels[*ch].gr_lock))
    }
}
