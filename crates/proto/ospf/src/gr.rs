//! Graceful restart (RFC 3623, RFC 5187): announcement of our restart and help to
//! restarting neighbors. The recovery after our restart is in [`recovery`].

mod recovery;

use crate::body::tlv_u32;
use crate::config::{GrMode, IfaceType};
use crate::iface::{IfaceEvent, IfaceId};
use crate::lsa::{LSA_GR_ADDRESS, LSA_GR_PERIOD};
use crate::lsdb::LsaId;
use crate::neighbor::{NeighId, NeighState, OspfNeighbor};
use crate::proto::OspfProto;
use crate::*;

/// How often and how many times Grace-LSAs are sent before we stop.
const GRACE_INTERVAL: Btime = Btime::millis(500);
const GRACE_ATTEMPTS: u32 = 4;
/// The same for a flush of all LSAs, which takes longer because of MinLSArrival.
const FLUSH_ATTEMPTS: u32 = 10;

/// We wait until neighbors acknowledge our Grace-LSAs.
pub struct Goodbye {
    timer: TimerId,
    /// `None` when all our LSAs are being flushed instead.
    lsas: Option<Vec<LsaId>>,
    attempts: u32,
}

/// Our restart.
impl OspfProto {
    /// Announce our graceful restart. A lost Grace-LSA would make a neighbor
    /// forget us, so wait for acknowledgements, but not for long.
    pub fn gr_shutdown(&mut self, core: &mut Core) -> PState {
        let mut lsas = vec![];
        for ifa in self.iface_list.clone() {
            lsas.extend(self.originate_gr_lsa(core, ifa));
        }
        self.say_goodbye(core, Some(lsas))
    }
    /// Flush all our LSAs before we continue with another router ID (RFC 2328 5, C.1), as nobody
    /// could do that later.
    pub fn flush_shutdown(&mut self, core: &mut Core) -> PState {
        let is_own = |e: &lsdb::LsaEntry| e.lsa.rt == self.router_id && e.has_body();
        let own = self.lsdb.iter().filter(|(_, e)| is_own(e)).map(|(en, _)| en);
        for en in own.collect::<Vec<_>>() {
            self.flush_lsa(core, en);
        }
        self.flood_queued(core);
        core.timer_stop(self.spf_timer);
        self.say_goodbye(core, None)
    }
    fn say_goodbye(&mut self, core: &mut Core, lsas: Option<Vec<LsaId>>) -> PState {
        if !self.is_goodbye_pending(&lsas) {
            return self.leave(core, &lsas);
        }
        let hook = proto_hook(self.id, OspfProto::gr_goodbye);
        let timer = core.timer_new(Owner::Proto(self.id), GRACE_INTERVAL, Btime::ZERO, hook);
        core.timer_start(timer, GRACE_INTERVAL);
        self.goodbye = Some(Goodbye { timer, lsas, attempts: 1 });
        PState::Stop
    }
    /// Neighbors hear that we are leaving, unless we restart gracefully.
    fn leave(&mut self, core: &mut Core, lsas: &Option<Vec<LsaId>>) -> PState {
        if lsas.is_none() {
            self.iface_list.clone().into_iter().for_each(|ifa| self.iface_shutdown(core, ifa));
        }
        PState::Down
    }
    fn is_goodbye_pending(&self, lsas: &Option<Vec<LsaId>>) -> bool {
        let is_pending = |n: NeighId, x: &OspfNeighbor| match lsas {
            Some(lsas) => lsas.iter().any(|en| self.is_unacked(*en, n)),
            None => x.unacked > 0 && x.state >= NeighState::Exchange,
        };
        self.neighbors.iter().any(|(n, x)| is_pending(n, x))
    }
    fn is_unacked(&self, en: LsaId, n: NeighId) -> bool {
        self.lsdb.get(en).is_some_and(|e| e.waiting.contains(n.index()))
    }
    /// The timer has expired, or something was acknowledged.
    fn gr_goodbye(&mut self, core: &mut Core) {
        let Some(mut g) = self.goodbye.take() else { return };
        let limit = if g.lsas.is_some() { GRACE_ATTEMPTS } else { FLUSH_ATTEMPTS };
        if g.attempts >= limit || !self.is_goodbye_pending(&g.lsas) {
            core.timer_stop(g.timer);
            let state = self.leave(core, &g.lsas);
            core.proto_notify_state(self.id, state);
            return;
        }
        g.attempts += 1;
        for n in self.neighbors.ids() {
            match &g.lsas {
                Some(lsas) => {
                    let list: Vec<_> = lsas.iter().copied().filter(|en| self.is_unacked(*en, n)).collect();
                    self.send_lsupd(core, &list, n);
                }
                None if self.neighbors[n].unacked > 0 => self.rxmt_lsupd(core, n),
                None => {}
            }
        }
        self.goodbye = Some(g);
    }
    /// Finish as soon as everything is acknowledged.
    pub fn gr_acknowledged(&mut self, core: &mut Core) {
        if let Some(g) = self.goodbye.as_ref().filter(|g| !self.is_goodbye_pending(&g.lsas)) {
            core.timer_start(g.timer, Btime::ZERO);
        }
    }
}

/// Help to neighbors.
impl OspfProto {
    fn neigh_start_restart(&mut self, core: &mut Core, n: NeighId, period: Btime) {
        let (rid, name) = self.neigh_name(n);
        ptrace!(self, core, D_EVENTS, "Neighbor {rid} on {name} started graceful restart");

        let hook = proto_hook(self.id, move |p: &mut OspfProto, core| p.neigh_restart_expired(core, n));
        let timer = core.timer_new(Owner::Proto(self.id), Btime::ZERO, Btime::ZERO, hook);
        core.timer_start(timer, period);
        let x = &mut self.neighbors[n];
        x.gr_active = true;
        x.gr_timer = Some(timer);
        x.gr_since = core.now();
        self.gr_count += 1;
    }
    /// Treat the neighbor according to its state again
    /// (`ospf_neigh_stop_graceful_restart_`).
    pub fn neigh_end_restart(&mut self, core: &mut Core, n: NeighId) {
        let x = &mut self.neighbors[n];
        let ifa = x.ifa;
        x.gr_active = false;
        self.gr_count = self.gr_count.saturating_sub(1);
        if let Some(t) = x.gr_timer.take() {
            core.timer_free(t);
        }
        if x.state != NeighState::Full {
            let fadj = &mut self.ifaces[ifa].fadj;
            *fadj = fadj.saturating_sub(1);
        }
        self.notify_adjacency(ifa);
        self.ls_neighbor_changed(core, n, self.neighbors[n].ip);
        self.iface_sm(core, ifa, IfaceEvent::NeighborChange);
    }
    /// The neighbor might be kept only because of its restart.
    fn neigh_drop_restart(&mut self, core: &mut Core, n: NeighId) {
        self.neigh_end_restart(core, n);
        if self.neighbors.get(n).is_some_and(|x| x.state == NeighState::Down) {
            self.neighbor_remove(core, n);
        }
    }
    fn neigh_restart_expired(&mut self, core: &mut Core, n: NeighId) {
        if !self.neighbors.get(n).is_some_and(|x| x.gr_active) {
            return;
        }
        let (rid, name) = self.neigh_name(n);
        ptrace!(self, core, D_EVENTS, "Graceful restart timer expired for nbr {rid} on {name}");
        self.neigh_drop_restart(core, n);
    }
    /// Stop helping neighbors of an interface.
    pub fn cancel_restarts(&mut self, core: &mut Core, ifa: IfaceId) {
        for n in self.ifaces[ifa].neighbors.clone() {
            if self.neighbors.get(n).is_some_and(|x| x.gr_active) {
                let (rid, name) = self.neigh_name(n);
                ptrace!(self, core, D_EVENTS, "Graceful restart canceled for nbr {rid} on {name}");
                self.neigh_drop_restart(core, n);
            }
        }
    }

    /// A Grace-LSA was received from a neighbor `from`
    /// (`ospf_neigh_notify_grace_lsa`).
    pub fn neigh_notify_grace_lsa(&mut self, core: &mut Core, from: NeighId, en: LsaId) {
        let e = &self.lsdb[en];
        let ifa = self.neighbors[from].ifa;
        // In OSPFv2, neighbors are identified by either IP or Router ID, based on
        // network type
        let ty = self.ifaces[ifa].ty;
        let is_by_ip = matches!(ty, IfaceType::Bcast | IfaceType::Nbma | IfaceType::Ptmp);
        let n = if self.ospf2 && is_by_ip {
            self.find_neigh_by_ip(ifa, Ip4(tlv_u32(e.body(), LSA_GR_ADDRESS)).into())
        } else {
            self.find_neigh(ifa, e.lsa.rt)
        };
        let Some(n) = n else { return };

        let is_active = self.neighbors[n].gr_active;
        if e.is_max_age() {
            if is_active {
                let (rid, name) = self.neigh_name(n);
                ptrace!(self, core, D_EVENTS, "Neighbor {rid} on {name} finished graceful restart");
                self.neigh_drop_restart(core, n);
            }
            return;
        }

        let age = Btime::secs(e.header(core.now()).age as i64);
        let period = Btime::secs(tlv_u32(e.body(), LSA_GR_PERIOD) as i64) - age;
        // The neighbor must not prolong it forever.
        let longest = Btime::secs(self.config().gr_max_time as i64);
        if is_active {
            let x = &self.neighbors[n];
            let left = x.gr_since + longest - core.now();
            if let Some(t) = x.gr_timer {
                core.timer_start(t, period.min(left).max(Btime::ZERO));
            }
            return;
        }
        if self.can_help(core, n) && period > Btime::ZERO {
            self.neigh_start_restart(core, n, period.min(longest));
        }
    }
    /// RFC 3623 3.1
    fn can_help(&self, core: &Core, n: NeighId) -> bool {
        let x = &self.neighbors[n];
        let has_change = || {
            let mut cursor = x.unacked_span.cursor();
            while let Some(en) = self.lsdb.next_in(x.unacked_span, &mut cursor) {
                let e = &self.lsdb[en];
                if e.waiting.has_change(n.index()) && e.ty.affects_routes() {
                    return true;
                }
            }
            false
        };
        // (1) - full adjacency
        x.state == NeighState::Full
            // (2) - no changes in LSADB
            && !(x.unacked > 0 && has_change())
            // (4) - helper mode allowed
            && self.gr_mode != GrMode::Off
            // (5) - no local graceful restart
            && !self.gr_recovery
            && !core.protos[self.id].gr_recovery
    }

    /// The database has changed: stop to help neighbors in the flooding scope of
    /// the LSA (`ospf_neigh_lsadb_changed`). To be called when the content of a
    /// topology LSA changes.
    pub fn neigh_lsadb_changed(&mut self, core: &mut Core, en: LsaId) {
        let (ty, domain) = (self.lsdb[en].ty, self.lsdb[en].domain);
        if self.gr_count == 0 || !ty.affects_routes() {
            return;
        }
        // RFC 3623 3.2 (3) - cancel graceful restart when LSdb changed
        for ifa in self.iface_list.clone() {
            if self.flooding_allowed(ty, domain, &self.ifaces[ifa]) {
                self.cancel_restarts(core, ifa);
            }
        }
    }
}
