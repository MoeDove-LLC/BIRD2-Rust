//! Recovery after our graceful restart.

use super::*;
use crate::body::{net_routers, rt_links, LinkType, RtLink};
use crate::lsa::LsaType;
use crate::lsdb::LsaMode;
use crate::iface::IfaceState;
use crate::proto::AreaId;

/// Reason of a failure and a related value.
type Failure = (&'static str, u32);
/// Whether a part of the topology is the same as before the restart.
type Recovered = Result<bool, Failure>;

impl OspfProto {
    /// `ospf_start_gr_recovery`
    pub fn start_gr_recovery(&mut self, core: &mut Core) {
        ptrace!(self, core, D_EVENTS, "Graceful restart started");
        let period = Btime::secs(self.gr_time as i64);
        self.gr_recovery = true;
        self.gr_timeout = core.now() + period;
        if let Some(ch) = core.protos[self.id].main_channel {
            core.channel_graceful_restart_lock(ch);
            core.channels[ch].gr_wait = true;
        }
        // Check it as soon as the time is over.
        let hook = proto_hook(self.id, |p: &mut OspfProto, core| core.timer_start(p.disp_timer, Btime::ZERO));
        let timer = core.timer_new(Owner::Proto(self.id), Btime::ZERO, Btime::ZERO, hook);
        core.timer_start(timer, period);
    }
    /// The rest is done in [`Self::cleanup_gr_recovery`]. Reorigination of router
    /// and network LSAs is already scheduled (`ospf_stop_gr_recovery`).
    fn stop_gr_recovery(&mut self, core: &mut Core) {
        self.gr_recovery = false;
        self.gr_cleanup = true;
        // Nobody counts on lost neighbors any more.
        self.schedule_rtcalc(core);
    }
    /// `ospf_cleanup_gr_recovery`
    pub fn cleanup_gr_recovery(&mut self, core: &mut Core) {
        // Flush dirty LSAs except external ones, these will be handled by feed
        let dirty = self.lsdb.iter().filter(|(_, e)| e.gr_dirty).map(|(en, e)| (en, e.ty));
        for (en, ty) in dirty.collect::<Vec<_>>() {
            if ty == LsaType::EXT || ty == LsaType::NSSA {
                self.lsdb[en].mode = LsaMode::Export;
            } else {
                self.flush_lsa(core, en);
            }
        }
        // End graceful restart on channel, will also schedule feed
        if let Some(ch) = core.protos[self.id].main_channel {
            core.channel_graceful_restart_unlock(ch);
        }
        self.gr_cleanup = false;
    }

    /// Seeing ourselves as a designated router in a packet of a neighbor means
    /// that we were it before the restart, so take the role again (RFC 3623 2.1).
    /// Returns whether we did so.
    pub fn reclaim_dr(&mut self, ifa: IfaceId, dr: u32, bdr: u32) -> bool {
        let i = &self.ifaces[ifa];
        let (ip, myid) = (i.ip(), self.router_id);
        let me = if self.ospf2 { ip.to_ip4().0 } else { myid };
        if !self.gr_recovery || me != dr && me != bdr {
            return false;
        }
        let i = &mut self.ifaces[ifa];
        if me == dr {
            (i.drid, i.drip, i.dr_iface_id) = (myid, ip, i.iface_id);
        } else {
            (i.bdrid, i.bdrip) = (myid, ip);
        }
        true
    }

    /// RFC 3623 2.2 - checking for graceful restart termination conditions
    /// (`ospf_update_gr_recovery`).
    ///
    /// We check here for three cases:
    /// - RFC 3623 2.2 (1) - success when all adjacencies are established
    /// - RFC 3623 2.2 (2) - failure when inconsistent LSA was received
    /// - RFC 3623 2.2 (3) - grace period timeout
    ///
    /// It is handled by processing pre-restart local router-LSA and adjacent
    /// network-LSAs, checking neighbor association for referenced routers (1) and
    /// checking back links from their router-LSAs (2).
    pub fn update_gr_recovery(&mut self, core: &mut Core) {
        if core.now() >= self.gr_timeout {
            log_info!("{}: Graceful restart ended - grace period expired", self.name);
            return self.stop_gr_recovery(core);
        }
        // RFC 3623 2.1: others count on what the kernel does without us, which is nothing after a start of the computer.
        if !core.graceful_restart_has_kept() && !self.may_come_back(core.now()) {
            log_info!("{}: Graceful restart ended - no routes were kept for a missing neighbor", self.name);
            return self.stop_gr_recovery(core);
        }
        // Routes may be there when an area is given up.
        let awaits_areas = self.awaits_areas(core.now());
        if std::mem::replace(&mut self.gr_awaits_areas, awaits_areas) && !awaits_areas {
            self.schedule_rtcalc(core);
        }
        let mut is_complete = true;
        for oa in &self.area_list {
            match self.area_recovered(*oa) {
                Ok(done) => is_complete &= done,
                Err((dsc, val)) => {
                    log_info!("{}: Graceful restart ended - {dsc} ({})", self.name, RouterId(val));
                    return self.stop_gr_recovery(core);
                }
            }
        }
        if is_complete {
            ptrace!(self, core, D_EVENTS, "Graceful restart finished");
            self.stop_gr_recovery(core);
        }
    }

    /// Time since our restart
    pub fn gr_age(&self, now: Btime) -> Btime {
        now - (self.gr_timeout - Btime::secs(self.gr_time.into()))
    }
    /// Who was silent for the dead interval since our restart has gone. Without interfaces, the default one counts.
    fn may_come_back(&self, now: Btime) -> bool {
        let dead = self.ifaces.iter().filter(|(_, i)| !i.stub).map(|(_, i)| i.deadint).max();
        self.gr_age(now) < Btime::secs(dead.unwrap_or(40).into())
    }

    fn area_recovered(&self, oa: AreaId) -> Recovered {
        // Get the router-LSA
        let rt = self.areas[oa].rt_lsa.filter(|rt| self.lsdb.get(*rt).is_some_and(|e| !e.is_max_age()));
        let Some(rt) = rt else { return self.router_lsa_expected(oa) };
        let bodies = self.router_bodies(rt);
        let mut is_complete = true;
        for (pos, l) in bodies.iter().flat_map(|b| rt_links(b, self.ospf2)).enumerate() {
            if l.ty == LinkType::Stub {
                continue;
            }
            let Some(ifa) = self.rt_find_iface(oa, pos, l.data, l.lif) else {
                return Err(("inconsistent interface", if self.ospf2 { l.data } else { l.lif }));
            };
            is_complete &= match l.ty {
                LinkType::Net => self.network_recovered(oa, ifa, rt, &l)?,
                _ => self.router_recovered(oa, ifa, l.id, rt, &l)?,
            };
        }
        Ok(is_complete)
    }

    /// We do not have our router-LSA from the time before the restart yet. When all neighbors in
    /// the area have finished their exchange of databases without it, nobody has kept it.
    fn router_lsa_expected(&self, oa: AreaId) -> Recovered {
        let ifaces = || self.iface_list.iter().filter(move |ifa| self.ifaces[**ifa].oa == oa);
        let neighbors = || ifaces().flat_map(|ifa| self.neighbors_of(*ifa));
        let is_without_it =
            |n: &OspfNeighbor| matches!(n.state, NeighState::TwoWay | NeighState::Full) && !n.got_my_rt_lsa;
        match neighbors().find(|n| n.state == NeighState::Full) {
            Some(n) if neighbors().all(is_without_it) => Err(("not received my router-LSA", n.rid)),
            _ => Ok(false),
        }
    }

    /// The neighbor is fully adjacent again.
    fn neighbor_recovered(&self, n: Option<NeighId>) -> Recovered {
        let Some(x) = n.map(|n| &self.neighbors[n]).filter(|x| x.state == NeighState::Full) else {
            return Ok(false);
        };
        if x.got_my_rt_lsa { Ok(true) } else { Err(("not received my router-LSA", x.rid)) }
    }
    /// The router is adjacent again, and has a link back to an LSA.
    fn router_recovered(&self, oa: AreaId, ifa: IfaceId, rid: u32, par: LsaId, l: &RtLink) -> Recovered {
        if !self.neighbor_recovered(self.find_neigh(ifa, rid))? {
            return Ok(false);
        }
        let en = self.lsdb.find_rt(self.areas[oa].id, rid);
        if en.is_some_and(|en| self.has_link_back(en, par, l.lif, l.nif)) {
            Ok(true)
        } else {
            Err(("inconsistent router-LSA", rid))
        }
    }
    fn network_recovered(&self, oa: AreaId, ifa: IfaceId, rt: LsaId, l: &RtLink) -> Recovered {
        // Find the network-LSA
        let Some(net) = self.lsdb.find_net(self.areas[oa].id, l.id, l.nif) else { return Ok(false) };
        let e = &self.lsdb[net];
        if !self.has_link_back(net, rt, l.lif, l.nif) {
            return Err(("Inconsistent network-LSA", e.lsa.id));
        }
        // We are or were the designated router, adjacent to all others
        if self.ifaces[ifa].state == IfaceState::Dr || e.lsa.rt == self.router_id {
            let any = RtLink { lif: 0, nif: 0, ..*l };
            let mut is_complete = true;
            for rid in net_routers(e.body()).filter(|rid| *rid != self.router_id) {
                is_complete &= self.router_recovered(oa, ifa, rid, net, &any)?;
            }
            return Ok(is_complete);
        }
        // Find the DR (by IP for OSPFv2)
        self.neighbor_recovered(if self.ospf2 {
            self.find_neigh_by_ip(ifa, Ip4(l.id).into())
        } else {
            self.find_neigh(ifa, l.id)
        })
    }
}
