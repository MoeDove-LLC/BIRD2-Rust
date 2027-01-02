//! Routes between areas (RFC 2328 16.2, 16.3), and the work of area border
//! routers: aggregation, summary LSAs (12.4.3) and virtual links.

use super::{Aggregates, Ort, OspfRoute, RouteKind, Via};
use crate::body::*;
use crate::iface::{IfaceEvent, IfaceId, IfaceState};
use crate::lsa::*;
use crate::lsdb::{LsaId, LsaMode};
use crate::proto::{AreaId, OspfArea, OspfProto};
use crate::*;

/// Content of a summary LSA.
enum Summary {
    Net(NetAddr),
    Router { id: u32, options: u32 },
}

impl OspfProto {
    /// Destination and metric of a summary LSA in an area, `None` for one which is
    /// not used for the calculation.
    fn usable_summary(&self, id: LsaId, domain: u32) -> Option<(Summary, u32)> {
        // 16.2 (2), 16.3 (2)
        let is_own = self.lsdb.get(id)?.lsa.rt == self.router_id;
        self.summary(id, domain).filter(|_| !is_own)
    }
    fn summary(&self, id: LsaId, domain: u32) -> Option<(Summary, u32)> {
        let en = self.lsdb.get(id).filter(|e| e.domain == domain && !e.is_max_age())?;
        let (dst, metric) = if en.ty == LsaType::SUM_NET {
            let lsa = parse_sum_net(&en.lsa, en.body(), self.ospf2, self.af);
            if !is_valid_prefix(&lsa.net) {
                self.log_invalid_prefix(id);
                return None;
            }
            // RFC 4576 4: LSAs with the DN-bit are not used on PE routers.
            let ignored = OPT_PX_NU | if self.vpn_pe { OPT_PX_DN } else { 0 };
            if lsa.pxopts & ignored != 0 {
                return None;
            }
            (Summary::Net(lsa.net), lsa.metric)
        } else {
            let lsa = parse_sum_rt(&en.lsa, en.body(), self.ospf2);
            (Summary::Router { id: lsa.drid, options: lsa.options }, lsa.metric)
        };
        (metric != LSINFINITY).then_some((dst, metric))
    }

    /// 16.2: routes to other areas (`ospf_rt_sum`).
    pub(super) fn calc_summaries(&mut self, core: &Core, oa: AreaId, summaries: &[LsaId]) {
        let domain = self.areas[oa].id;
        ptrace!(
            self,
            core,
            D_EVENTS,
            "Starting routing table calculation for inter-area (area {})",
            RouterId(domain)
        );
        for id in summaries {
            let Some((dst, metric)) = self.usable_summary(*id, domain) else { continue };
            let rid = self.lsdb[*id].lsa.rt;
            // The border router has to be in the same area.
            let abr = self.areas[oa].rt.routers.get(&rid);
            let Some(abr) = abr.filter(|r| r.is_border_router() && r.kind == RouteKind::Intra) else {
                continue;
            };
            let route = OspfRoute {
                kind: RouteKind::Inter,
                options: 0,
                metric1: abr.metric1.saturating_add(metric),
                rid,
                voa: None,
                ..abr.clone()
            };
            match dst {
                Summary::Net(net) => {
                    let slot = self.install_net(self.lsdb[*id].route_slot, &net, route);
                    if let Some(e) = self.lsdb.get_quietly(*id) {
                        e.route_slot = slot;
                    }
                }
                // This router is not wanted among boundary routers.
                Summary::Router { id, .. } if id == self.router_id => {}
                Summary::Router { id, options } => {
                    let route = OspfRoute { options: options | OPT_RT_E, ..route };
                    self.install_router(oa, id, route)
                }
            }
        }
    }

    /// After our restart, neighbors in some areas may be back before others. What this router has announced to an area
    /// before, it has not reached through that area, so such a path is not the right one (RFC 3623 2.1).
    pub(super) fn leave_out_detours(&mut self, now: Btime, summaries: &[LsaId]) {
        for oa in self.area_list.clone() {
            let domain = self.areas[oa].id;
            for id in summaries.iter().filter(|id| self.lsdb[**id].lsa.rt == self.router_id) {
                let Some((dst, _)) = self.summary(*id, domain) else { continue };
                let route = match &dst {
                    // It may stand for others.
                    Summary::Net(net) if self.is_range_elsewhere(oa, net) => None,
                    Summary::Net(net) => self.rt.routes.find_mut(net).and_then(|r| r.route.as_mut()),
                    Summary::Router { id, .. } => self.areas[oa].rt.routers.get_mut(id),
                };
                if let Some(r) = route.filter(|r| r.leads_through(oa)) {
                    r.via = Via::Missing;
                }
            }
        }
        // Just the range of such a network was announced.
        let awaited: Vec<_> = self.area_list.iter().copied().filter(|oa| self.is_awaited(now, *oa)).collect();
        for r in self.rt.routes.iter_mut().filter(|_| !awaited.is_empty()) {
            let is_inside = |oa: AreaId| self.areas[oa].rt.nets.route(&r.net).is_some();
            let is_detour =
                |n: &&mut OspfRoute| awaited.iter().any(|oa| !n.leads_through(*oa) && is_inside(*oa));
            if let Some(n) = r.route.as_mut().filter(is_detour) {
                n.via = Via::Missing;
            }
        }
    }

    fn is_range_elsewhere(&self, oa: AreaId, net: &NetAddr) -> bool {
        let has_it = |a: &OspfArea| a.rt.nets.find(net).is_some_and(|range| !range.is_hidden);
        self.areas.iter().any(|(id, a)| id != oa && has_it(a))
    }

    /// 16.3: better paths from the backbone through a transit area, which replace
    /// also those through virtual links (`ospf_rt_sum_tr`).
    pub(super) fn calc_transit_summaries(&mut self, oa: AreaId, summaries: &[LsaId]) {
        let Some(bb) = self.backbone() else { return };
        let domain = self.areas[oa].id;
        for id in summaries {
            let Some((dst, metric)) = self.usable_summary(*id, domain) else { continue };
            let Some(abr) = self.areas[oa].rt.routers.get(&self.lsdb[*id].lsa.rt) else { continue };
            let (metric, via) = (abr.metric1.saturating_add(metric), abr.via.clone());
            let route = match &dst {
                Summary::Net(net) => self.rt.routes.find_mut(net).and_then(|r| r.route.as_mut()),
                Summary::Router { id, .. } => self.areas[bb].rt.routers.get_mut(id),
            };
            let Some(route) = route.filter(|r| r.oa == bb && r.kind.is_internal()) else { continue };
            // Next hops are restricted to one area to simplify the check in `is_announced`.
            // A path with the same metric replaces just a virtual one or that from the
            // same area.
            if metric < route.metric1 || metric == route.metric1 && route.via.is_vlink() {
                route.metric1 = metric;
                route.voa = Some(oa);
                route.via = via;
            } else if metric == route.metric1 && route.voa == Some(oa) && self.ecmp > 0 {
                route.via.merge(&via, self.ecmp as usize);
            }
        }
    }

    /// The first part of the work for areas (`ospf_rt_abr1`): routes through
    /// unresolved virtual links are dropped, aggregates are activated, default
    /// routes and summary LSAs for boundary routers are originated and virtual links
    /// are checked.
    pub(super) fn update_border_networks(&mut self, core: &mut Core) {
        // RFC 2328 G.3: incomplete resolution of virtual next hops
        for r in self.rt.routes.iter_mut() {
            r.route.take_if(|n| n.via.is_vlink());
        }
        let bb = self.backbone();
        if let Some(bb) = bb {
            self.areas[bb].rt.routers.retain(|_, r| !r.via.is_vlink());
        }
        self.activate_area_nets();
        for oa in self.area_list.clone() {
            self.originate_defaults(core, oa);
        }
        if let Some(bb) = bb {
            self.choose_boundary_routers(bb);
            self.announce_boundary_routers(core, bb);
        }
        self.check_vlinks(core);
    }

    /// Compute metrics of aggregates from their networks and create their entries.
    fn activate_area_nets(&mut self) {
        for r in self.rt.routes.nodes() {
            let Some(route) = r.route.as_ref().filter(|n| n.kind == RouteKind::Intra) else { continue };
            let area = &mut self.areas[route.oa];
            area.rt.nets.include(&r.net, route.metric1);
        }
        for net in self.active_aggregates(|a| &a.rt.nets) {
            let entry = self.rt.entry(&net);
            entry.is_aggregate = true;
            // 16.2 (3)
            entry.route.take_if(|n| n.kind == RouteKind::Inter);
        }
        // 11.1: a discard route for each range with a network inside, also when nothing is announced for it because
        // the network belongs to a more specific one. One for everything would hide default routes of others.
        let Some(oa) = self.backbone().filter(|_| self.config().discard_routes) else { return };
        for range in self.areas.iter().flat_map(|(_, a)| a.rt.nets.with_networks()) {
            if range.net.pxlen() == 0 {
                continue;
            }
            let route = &mut self.rt.entry(&range.net).route;
            if route.as_ref().is_none_or(|n| n.kind == RouteKind::Inter) {
                *route = Some(OspfRoute::discard(RouteKind::Inter, oa, self.router_id));
            }
        }
    }
    pub(super) fn active_aggregates(&self, nets: fn(&OspfArea) -> &Aggregates) -> Vec<NetAddr> {
        let all = self.areas.iter().flat_map(|(_, a)| nets(a).iter());
        all.filter(|a| a.is_active()).map(|a| a.net.clone()).collect()
    }

    /// Default routes to stub areas and NSSAs (12.4.3.1, RFC 3101 2.7).
    fn originate_defaults(&mut self, core: &mut Core, oa: AreaId) {
        let default = match self.af {
            NetType::Ip4 => NetAddr::ip4(Ip4::NONE, 0),
            _ => NetAddr::ip6(Ip6::NONE, 0),
        };
        self.rt.entry(&default).is_aggregate = true;
        let area = &self.areas[oa];
        let cf = area.cf.clone();
        if area.is_stub() || area.is_nssa() && !cf.summary {
            self.originate_sum_net_lsa(core, oa, &default, cf.default_cost & LSA_METRIC_MASK);
        }
        if self.areas[oa].is_nssa() && cf.default_nssa {
            let ext = ExtLsa {
                net: default,
                fwaddr: IpAddr::NONE,
                metric: cf.default_cost & LSA_METRIC_MASK,
                ebit: cf.default_cost & LSA_EXT3_EBIT != 0,
                tag: 0,
                propagate: false,
                downwards: false,
                pxopts: 0,
            };
            self.originate_ext_lsa(core, Some(oa), LsaMode::RtCalc, &ext);
        }
    }

    /// Put the best boundary routers of all areas to the table of the backbone
    /// (16.4 (3)).
    fn choose_boundary_routers(&mut self, bb: AreaId) {
        for oa in self.area_list.clone() {
            if !self.areas[oa].is_ext() || oa == bb {
                continue;
            }
            let routers = self.areas[oa].rt.routers.iter().filter(|(_, r)| r.is_boundary_router());
            for (id, new) in routers.map(|(id, r)| (*id, r.clone())).collect::<Vec<_>>() {
                let old = self.areas[bb].rt.routers.get(&id);
                if old.is_none_or(|old| self.is_better_asbr(&new, old)) {
                    self.areas[bb].rt.routers.insert(id, new);
                }
            }
        }
    }
    /// `check_sum_rt_lsa`
    fn announce_boundary_routers(&mut self, core: &mut Core, bb: AreaId) {
        for oa in self.area_list.clone() {
            let area = &self.areas[oa];
            if !area.is_ext() {
                continue;
            }
            let is_wanted = |r: &OspfRoute| r.is_boundary_router() && self.is_announced(area, r);
            let routers = self.areas[bb].rt.routers.iter().filter(|(_, r)| is_wanted(r));
            let lsa =
                |(id, r): (&u32, &OspfRoute)| SumRt { drid: *id, metric: r.metric1, options: r.options };
            for lsa in routers.map(lsa).collect::<Vec<_>>() {
                self.originate_sum_rt_lsa(core, oa, &lsa);
            }
        }
    }

    /// Is a route from another area suitable for a summary LSA in this one? Common
    /// conditions for networks and routers from `decide_sum_lsa` (12.4.3).
    fn is_announced(&self, area: &OspfArea, r: &OspfRoute) -> bool {
        let is_area = |oa: AreaId| self.areas.get(oa).is_some_and(|a| a.id == area.id);
        r.kind.is_internal() && !is_area(r.oa) && !r.voa.is_some_and(is_area) && r.metric1 < LSINFINITY
    }
    fn is_net_announced(&self, area: &OspfArea, net: &NetAddr, r: &OspfRoute) -> bool {
        if !self.is_announced(area, r) {
            return false;
        }
        // Inter-area routes are not propagated to the backbone.
        if r.kind == RouteKind::Inter {
            return area.id != 0;
        }
        // Networks of the backbone are not aggregated for a transit area.
        let Some(source) = self.areas.get(r.oa) else { return false };
        source.id == 0 && area.rt.is_transit || source.rt.nets.route(net).is_none()
    }
    /// Metric of an aggregate from other areas (`decide_anet_lsa`). When several areas
    /// have the same one, it describes networks of all of them.
    fn aggregate_metric(&self, area: &OspfArea, net: &NetAddr) -> Option<u32> {
        let is_source = |a: &OspfArea| a.id != area.id && !(a.id == 0 && area.rt.is_transit);
        let sources = self.areas.iter().filter(|(_, a)| is_source(a));
        sources.filter_map(|(_, a)| a.rt.nets.find(net)?.visible_metric()).max()
    }
    /// Metric of the summary LSA for a network in an area, if there should be any
    /// (`check_sum_net_lsa`).
    fn summary_metric(&self, area: &OspfArea, r: &Ort) -> Option<u32> {
        // For stub areas, origination of summary LSAs is configurable.
        if !area.is_ext() && !area.cf.summary {
            return None;
        }
        let aggregate = if r.is_aggregate { self.aggregate_metric(area, &r.net) } else { None };
        let route = r.route.as_ref().filter(|n| self.is_net_announced(area, &r.net, n));
        aggregate.or(route.map(|n| n.metric1))
    }
    /// Originate summary LSAs for networks (16.7).
    pub(super) fn announce_networks(&mut self, core: &mut Core) {
        for oa in self.area_list.clone() {
            // The default route for stub areas has been originated already.
            let is_default = |r: &Ort| r.is_aggregate && r.net.pxlen() == 0;
            let area = &self.areas[oa];
            let wanted = self.rt.routes.nodes().filter(|r| !is_default(r));
            let wanted = wanted.filter_map(|r| Some((r.net.clone(), self.summary_metric(area, r)?)));
            for (net, metric) in wanted.collect::<Vec<_>>() {
                self.originate_sum_net_lsa(core, oa, &net, metric);
            }
        }
    }

    /// Find new and lost endpoints of virtual links (`ospf_check_vlinks`, 16.7).
    pub(super) fn check_vlinks(&mut self, core: &mut Core) {
        for ifa in self.iface_list.clone() {
            if self.ifaces.get(ifa).is_some_and(|i| i.is_vlink()) {
                self.check_vlink(core, ifa);
            }
        }
    }
    fn check_vlink(&mut self, core: &mut Core, ifa: IfaceId) {
        let i = &self.ifaces[ifa];
        let vid = i.vid;
        let Some((hop_ifa, addr, cost)) = self.vlink_path(ifa) else {
            if i.state > IfaceState::Down {
                ptrace!(self, core, D_EVENTS, "Vlink peer {} lost", RouterId(vid));
                self.iface_sm(core, ifa, IfaceEvent::Down);
            }
            return;
        };
        if i.state != IfaceState::Ptp || i.vifa != Some(hop_ifa) || i.vip != addr {
            ptrace!(self, core, D_EVENTS, "Vlink peer {} found", RouterId(vid));
            self.iface_sm(core, ifa, IfaceEvent::Down);
            let hop_addr = self.ifaces[hop_ifa].addr.clone();
            let i = &mut self.ifaces[ifa];
            i.vifa = Some(hop_ifa);
            i.addr = hop_addr;
            i.cost = cost;
            i.vip = addr;
            self.iface_sm(core, ifa, IfaceEvent::Up);
        } else if i.cost != cost {
            let oa = i.oa;
            self.ifaces[ifa].cost = cost;
            self.notify_rt_lsa(oa);
        }
    }
    /// Local interface, remote address and cost of a path to the peer of a virtual
    /// link.
    fn vlink_path(&self, ifa: IfaceId) -> Option<(IfaceId, IpAddr, u32)> {
        let i = &self.ifaces[ifa];
        let en = &self.lsdb[self.lsdb.find_rt(self.areas.get(i.voa)?.id, i.vid)?];
        let node = en.node.as_ref()?;
        let hop = node.via.hops().first()?;
        (en.is_reachable && !node.lb.is_zero()).then_some((hop.ifa, node.lb, node.dist))
    }
}
