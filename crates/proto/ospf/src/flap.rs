//! Damping of links and adjacencies which flap, options `link damping` and
//! `neighbor damping`.
//!
//! Every failure adds `withdraw penalty` and every recovery `readvertise penalty`
//! to a penalty which decays in time. When it reaches the suppress threshold, the
//! next recovery is delayed until it falls to the reuse threshold: an interface
//! stays in the state Loopback and a neighbor in the state 2-Way. Failures
//! themselves are never delayed.

use crate::config::OspfIfaceConfig;
use crate::iface::{IfaceEvent, IfaceId, IfaceState, OspfIface};
use crate::proto::OspfProto;
use crate::*;
use bird_core::damping::DampingConfig;
use hashbrown::HashMap;

/// Neighbors with a history on one interface. Old ones are forgotten above this
/// number, as anybody could otherwise fill the memory.
const MAX_NEIGHBORS: usize = 256;

/// History of a link or an adjacency.
#[derive(Default, Clone, Debug)]
pub struct Flap {
    penalty: f64,
    updated: Btime,
    suppressed: bool,
}

impl Flap {
    fn penalty(&self, cf: &DampingConfig, now: Btime) -> f64 {
        cf.decay(self.penalty, now - self.updated)
    }
    fn charge(&mut self, cf: &DampingConfig, now: Btime, penalty: u32) {
        self.penalty = (self.penalty(cf, now) + penalty as f64).min(cf.ceiling());
        self.updated = now;
        self.suppressed |= self.penalty >= cf.suppress as f64;
    }
    fn failed(&mut self, cf: &DampingConfig, now: Btime) {
        self.charge(cf, now, cf.withdraw_penalty);
    }
    fn recovered(&mut self, cf: &DampingConfig, now: Btime) {
        self.charge(cf, now, cf.readvertise_penalty);
    }
    /// Remaining time of suppression.
    fn suppressed_for(&self, cf: &DampingConfig, now: Btime) -> Option<Btime> {
        let time = cf.time_to(self.penalty(cf, now), cf.reuse as f64);
        (self.suppressed && time > Btime::ZERO).then_some(time)
    }
    /// End the suppression when it is time.
    fn is_suppressed(&mut self, cf: &DampingConfig, now: Btime) -> bool {
        self.suppressed = self.suppressed_for(cf, now).is_some();
        self.suppressed
    }
    /// Whether it does not matter any more.
    fn is_old(&self, cf: &DampingConfig, now: Btime) -> bool {
        self.penalty(cf, now) < cf.reuse as f64 / 2.0
    }
}

/// State of damping of one interface.
#[derive(Default)]
pub struct IfaceFlaps {
    link: Flap,
    /// Runs until the link may be used again.
    pub timer: Option<TimerId>,
    /// By router IDs.
    neighbors: HashMap<u32, Flap>,
}

impl OspfIface {
    /// How long the link will not be used although it is up.
    pub fn link_damped(&self, now: Btime) -> Option<Btime> {
        let cf = self.cf.link_damping.as_ref().filter(|_| self.check_link)?;
        self.flaps.link.suppressed_for(cf, now)
    }
    /// How long there will not be an adjacency with a neighbor.
    pub fn neighbor_damped(&self, rid: u32, now: Btime) -> Option<Btime> {
        self.flaps.neighbors.get(&rid)?.suppressed_for(self.cf.neighbor_damping.as_ref()?, now)
    }
    /// Penalty of the link and the remaining time of its suppression, `None` without
    /// damping.
    pub fn link_damping(&self, now: Btime) -> Option<(f64, Option<Btime>)> {
        let cf = self.cf.link_damping.as_ref()?;
        Some((self.flaps.link.penalty(cf, now), self.link_damped(now)))
    }
}

impl OspfProto {
    /// The link has changed its state.
    pub fn link_changed(&mut self, core: &mut Core, ifa: IfaceId) {
        let i = &mut self.ifaces[ifa];
        let has_link = i.has_link();
        if let Some(cf) = i.cf.link_damping.clone().filter(|_| i.check_link) {
            if has_link {
                i.flaps.link.recovered(&cf, core.now());
            } else {
                i.flaps.link.failed(&cf, core.now());
            }
        }
        if has_link {
            self.link_up(core, ifa);
        } else {
            self.iface_sm(core, ifa, IfaceEvent::Loop);
        }
    }

    /// Use the link unless it is damped.
    pub fn link_up(&mut self, core: &mut Core, ifa: IfaceId) {
        let Some(wait) = self.ifaces[ifa].link_damped(core.now()) else {
            return self.iface_sm(core, ifa, IfaceEvent::Unloop);
        };
        ptrace!(self, core, D_EVENTS, "Link of {} is not stable, suppressed for {wait} s", self.ifaces[ifa].name);
        let timer = match self.ifaces[ifa].flaps.timer {
            Some(t) => t,
            None => self.iface_timer(core, ifa, 0, OspfProto::link_reuse),
        };
        core.timer_start(timer, wait);
        self.ifaces[ifa].flaps.timer = Some(timer);
    }
    fn link_reuse(&mut self, core: &mut Core, ifa: IfaceId) {
        let now = core.now();
        let i = &mut self.ifaces[ifa];
        if let Some(cf) = &i.cf.link_damping {
            i.flaps.link.is_suppressed(cf, now);
        }
        if i.state == IfaceState::Loop && i.has_link() {
            self.link_up(core, ifa);
        }
    }

    /// An adjacency was lost because of the neighbor or the network.
    pub fn adjacency_failed(&mut self, core: &Core, ifa: IfaceId, rid: u32) {
        let i = &mut self.ifaces[ifa];
        let Some(cf) = &i.cf.neighbor_damping else { return };
        let now = core.now();
        let list = &mut i.flaps.neighbors;
        if list.len() >= MAX_NEIGHBORS {
            list.retain(|_, f| !f.is_old(cf, now));
        }
        if list.len() < MAX_NEIGHBORS || list.contains_key(&rid) {
            list.entry(rid).or_default().failed(cf, now);
        }
    }
    /// An adjacency is complete.
    pub fn adjacency_recovered(&mut self, core: &Core, ifa: IfaceId, rid: u32) {
        let i = &mut self.ifaces[ifa];
        if let (Some(cf), Some(f)) = (&i.cf.neighbor_damping, i.flaps.neighbors.get_mut(&rid)) {
            f.recovered(cf, core.now());
        }
    }
    /// Whether an adjacency must not be established now. It is tried again with the
    /// next Hello packet.
    pub fn is_adjacency_damped(&mut self, core: &Core, ifa: IfaceId, rid: u32) -> bool {
        let i = &mut self.ifaces[ifa];
        match (&i.cf.neighbor_damping, i.flaps.neighbors.get_mut(&rid)) {
            (Some(cf), Some(f)) => f.is_suppressed(cf, core.now()),
            _ => false,
        }
    }

    /// Use new options. Parameters of a penalty have changed, so its history is
    /// forgotten. The caller has already replaced the configuration.
    pub fn change_damping(&mut self, core: &mut Core, ifa: IfaceId, old: &OspfIfaceConfig) {
        let i = &mut self.ifaces[ifa];
        if i.cf.neighbor_damping != old.neighbor_damping {
            i.flaps.neighbors.clear();
        }
        if i.cf.link_damping != old.link_damping {
            i.flaps.link = Flap::default();
        }
        // Also when links are not checked any more
        if i.state == IfaceState::Loop && i.has_link() && i.link_damped(core.now()).is_none() {
            self.iface_sm(core, ifa, IfaceEvent::Unloop);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> DampingConfig {
        DampingConfig {
            half_life: Btime::secs(10),
            reuse: 1000,
            suppress: 2500,
            max_suppress_time: Btime::secs(20),
            withdraw_penalty: 1000,
            readvertise_penalty: 100,
            change_penalty: 0,
        }
    }

    #[test]
    fn penalties() {
        let cf = config();
        let at = |s| Btime::secs(s);
        let mut f = Flap::default();
        assert_eq!(f.suppressed_for(&cf, at(0)), None);
        f.failed(&cf, at(0));
        f.recovered(&cf, at(0));
        f.failed(&cf, at(0));
        assert!(!f.is_suppressed(&cf, at(0)));
        // 2100 decays to 1050, so one more failure is not enough
        f.failed(&cf, at(10));
        assert!(!f.is_suppressed(&cf, at(10)));
        f.failed(&cf, at(10));
        assert!(f.is_suppressed(&cf, at(10)));
        // 3050 is under the suppress threshold in 3 s and at the reuse one in 16.1 s
        assert!(f.is_suppressed(&cf, at(15)));
        assert!(f.is_suppressed(&cf, at(26)));
        assert!(!f.is_suppressed(&cf, at(27)));
        assert!(!f.is_old(&cf, at(27)) && f.is_old(&cf, at(37)));
    }

    #[test]
    fn suppression_is_limited() {
        let cf = config();
        let mut f = Flap::default();
        for _ in 0..1000 {
            f.failed(&cf, Btime::secs(5));
        }
        let left = f.suppressed_for(&cf, Btime::secs(5)).unwrap();
        assert!((left - cf.max_suppress_time).0.abs() < 1000, "{left}");
        assert!(!f.is_suppressed(&cf, Btime::secs(26)));
    }
}
