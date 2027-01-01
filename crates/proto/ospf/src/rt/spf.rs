//! Shortest path tree of an area (RFC 2328 16.1, RFC 5340 4.8.1).

use super::hops::with_gateway;
use super::{Hop, OspfRoute, RouteKind, Via};
use crate::body::*;
use crate::config::{GrMode, IfaceType};
use crate::iface::{IfaceId, IfaceState, OspfIface};
use crate::lsa::*;
use crate::lsdb::{LsaEntry, LsaId, LsaKey};
use crate::neighbor::NeighState;
use crate::proto::{AreaId, OspfProto};
use crate::*;
use smallvec::SmallVec;
use std::cmp::Ordering;
use std::collections::BinaryHeap;

/// State of a node of the tree, a part of [`crate::lsdb::LsaEntry`].
#[derive(Default)]
pub struct SpfNode {
    pub dist: u32,
    pub(super) via: Via,
    /// Some address of the router, to be used by virtual links.
    pub(super) lb: IpAddr,
    /// Position among candidates, `None` for others.
    order: Option<Order>,
    /// Where links led in the last calculation, by their positions.
    targets: Vec<LsaId>,
}
impl SpfNode {
    /// Forget results of the last calculation.
    pub(super) fn reset(&mut self) {
        (self.dist, self.lb, self.order) = (0, IpAddr::NONE, None);
        self.via = Via::default();
    }
}

/// Order in which candidates are processed. Of nodes with the same distance,
/// networks go first in the order of addition, and then routers from the last one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Order(u64);

impl Order {
    /// Bits for numbers of additions; the kind of the node is above them, and then the
    /// distance, which is lower than `LSINFINITY`.
    const NUMBER: u32 = 39;

    fn new(dist: u32, is_router: bool, added: u64) -> Order {
        let number = if is_router { (2 << Self::NUMBER) - 1 - added } else { added };
        Order((dist as u64) << (Self::NUMBER + 1) | number)
    }
    fn dist(self) -> u32 {
        (self.0 >> (Self::NUMBER + 1)) as u32
    }
}

/// Item of the queue, whose top has the shortest distance.
struct Candidate {
    order: Order,
    id: LsaId,
}
impl Ord for Candidate {
    fn cmp(&self, other: &Candidate) -> Ordering {
        other.order.cmp(&self.order)
    }
}
impl PartialOrd for Candidate {
    fn partial_cmp(&self, other: &Candidate) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Candidate {
    fn eq(&self, other: &Candidate) -> bool {
        self.order == other.order
    }
}
impl Eq for Candidate {}

/// Link in the graph with values needed to find an interface.
#[derive(Clone, Copy)]
struct Edge {
    dist: u32,
    /// Position in the own router-LSA
    pos: usize,
    data: u32,
    lif: u32,
    nif: u32,
}

/// Node which is being processed: its LSA and the path to it. It is read once, because each of
/// its links needs that.
struct Parent {
    id: LsaId,
    is_net: bool,
    lsa_id: u32,
    rt: u32,
    dist: u32,
    via: Via,
    body: LsaBody,
    /// Slot of the first network
    route_slot: u32,
}
impl Parent {
    fn new(id: LsaId, e: &LsaEntry) -> Parent {
        let node = e.node.as_ref();
        Parent {
            id,
            is_net: e.ty == LsaType::NET,
            lsa_id: e.lsa.id,
            rt: e.lsa.rt,
            dist: node.map_or(0, |n| n.dist),
            via: node.map(|n| n.via.clone()).unwrap_or_default(),
            body: e.body.clone(),
            route_slot: e.route_slot,
        }
    }
}

/// Where links back to the parent lead to: addresses in OSPFv2, interface
/// identifiers in OSPFv3.
type BackLinks = SmallVec<[u32; 1]>;

/// Places of networks of a node in the routing table. Their entries were usually created
/// together, so each one is expected behind the previous one.
struct Slots {
    first: u32,
    next: u32,
    is_empty: bool,
}
impl Slots {
    fn new(expected: u32) -> Slots {
        Slots { first: expected, next: expected, is_empty: true }
    }
    fn used(&mut self, slot: u32) {
        if std::mem::take(&mut self.is_empty) {
            self.first = slot;
        }
        self.next = slot.wrapping_add(1);
    }
}

struct Spf<'a> {
    p: &'a mut OspfProto,
    oa: AreaId,
    domain: u32,
    root: LsaId,
    candidates: BinaryHeap<Candidate>,
    added: u64,
    /// Somebody wants to know addresses of routers.
    has_vlinks: bool,
}

impl OspfProto {
    /// `ospf_rt_spfa`
    pub(super) fn spf_area(&mut self, core: &Core, oa: AreaId, prefixes: &[LsaId]) {
        let area = &self.areas[oa];
        let domain = area.id;
        let is_usable = |id: &LsaId| self.lsdb.get(*id).is_some_and(|e| !e.is_max_age() && e.has_body());
        let Some(root) = area.rt_lsa.filter(is_usable) else { return };
        if self.gr_recovery && !self.has_database(oa) {
            return;
        }
        ptrace!(self, core, D_EVENTS, "Starting routing table calculation for area {}", RouterId(domain));
        let has_vlinks = self.ifaces.iter().any(|(_, i)| i.is_vlink());
        let mut spf = Spf { p: self, oa, domain, root, candidates: BinaryHeap::new(), added: 0, has_vlinks };
        spf.push(root, 0, Via::default(), IpAddr::NONE);
        while let Some(next) = spf.candidates.pop() {
            spf.process(next);
        }
        if !spf.p.ospf2 {
            spf.process_prefixes(prefixes);
        }
    }

    /// After our restart, a neighbor has given us all LSAs of the area. Before that, links are missing, and routes would
    /// lead to routers which still send these packets to us.
    fn has_database(&self, oa: AreaId) -> bool {
        let mut ifaces = self.iface_list.iter().filter(|i| self.ifaces[**i].oa == oa);
        ifaces.any(|i| self.neighbors_of(*i).any(|n| n.state == NeighState::Full))
    }
    /// Nobody is back yet in an area where there may be neighbors. Who is not there after the dead interval has gone.
    pub(super) fn is_awaited(&self, now: Btime, oa: AreaId) -> bool {
        let start = self.gr_timeout - Btime::secs(self.gr_time.into());
        let may_come = |i: &OspfIface| now - start < Btime::secs(i.deadint.into());
        let is_open = |i: &OspfIface| i.oa == oa && i.state > IfaceState::Loop && !i.stub;
        let mut ifaces = self.ifaces.iter().filter(|(_, i)| is_open(i) && may_come(i));
        self.gr_recovery && ifaces.next().is_some() && !self.has_database(oa)
    }
    pub fn awaits_areas(&self, now: Btime) -> bool {
        self.area_list.iter().any(|oa| self.is_awaited(now, *oa))
    }

    /// Add a route to a network unless there is a better one (`ri_install_net`). The
    /// entry might be in the slot `hint`; returns where it is.
    pub(super) fn install_net(&mut self, hint: u32, net: &NetAddr, new: OspfRoute) -> u32 {
        let slot = self.rt.get_or_insert_at(hint, net);
        let Some(r) = self.rt.routes.slot_mut(slot) else { return slot };
        let Some(old) = r.route.take() else {
            r.route = Some(new);
            return slot;
        };
        let route = self.choose_internal(old, new);
        if let Some(r) = self.rt.routes.slot_mut(slot) {
            r.route = Some(route);
        }
        slot
    }
    /// `ri_install_rt`
    pub(super) fn install_router(&mut self, oa: AreaId, rid: u32, new: OspfRoute) {
        let route = match self.areas[oa].rt.routers.remove(&rid) {
            Some(old) => self.choose_internal(old, new),
            None => new,
        };
        self.areas[oa].rt.routers.insert(rid, route);
    }
    fn choose_internal(&self, mut old: OspfRoute, new: OspfRoute) -> OspfRoute {
        match self.compare_internal(&new, &old) {
            Ordering::Greater => new,
            Ordering::Less => old,
            Ordering::Equal => {
                old.via.merge(&new.via, self.ecmp as usize);
                old.rid = old.rid.max(new.rid);
                old
            }
        }
    }
    /// How many next hops a path may have.
    pub(super) fn hop_limit(&self) -> usize {
        self.ecmp.max(1) as usize
    }

    pub(super) fn log_invalid_prefix(&self, id: LsaId) {
        let e = &self.lsdb[id];
        log_warn!(
            "{}: Invalid prefix in LSA (Type: {:04x}, Id: {}, Rt: {})",
            self.name,
            e.ty.0,
            RouterId(e.lsa.id),
            RouterId(e.lsa.rt)
        );
    }

    /// `rt_find_iface`: the interface with the link at position `pos` of the own
    /// router-LSA; when we can restart gracefully, that with the link data (v2) or
    /// the interface identifier (v3), because the LSA is from the time before the
    /// restart.
    pub fn rt_find_iface(&self, oa: AreaId, pos: usize, data: u32, lif: u32) -> Option<IfaceId> {
        let is_wanted = |i: &OspfIface| match self.ospf2 {
            true => i.addr.is_some() && i.link_data() == data,
            false => i.iface_id == lif,
        };
        if self.gr_mode == GrMode::Able {
            let mut in_area = self.iface_list.iter().filter(|i| self.ifaces[**i].oa == oa);
            return in_area.find(|i| is_wanted(&self.ifaces[**i])).copied();
        }
        self.owner_of_link(oa, pos)
    }

    /// Bodies of all router-LSAs of a router, `id` is one of them.
    pub fn router_bodies(&self, id: LsaId) -> SmallVec<[LsaBody; 1]> {
        let e = &self.lsdb[id];
        if self.ospf2 {
            return [e.body.clone()].into();
        }
        let fragments = self.lsdb.router_fragments(id);
        fragments.iter().map(|f| self.lsdb[*f].body.clone()).collect()
    }

    /// Whether `en` has a link back to `par` (`link_back`), with interface
    /// identifiers of the link in OSPFv3. `par` has to be the LSA which
    /// [`crate::lsdb::Lsdb::find_rt`] or `find_net` gives for its originator.
    pub fn has_link_back(&self, en: LsaId, par: LsaId, lif: u32, nif: u32) -> bool {
        let par = Parent::new(par, &self.lsdb[par]);
        self.links_back(en, &self.lsdb[en], &par, lif, nif, false).is_some()
    }
    /// Find links back from `en` to `par` (RFC 2328 16.1 (2b)).
    ///
    /// For networks, `all` of them are wanted, because their addresses are used as
    /// next hops, otherwise the result may be empty. Any link is sufficient between two
    /// routers in OSPFv2 (note 23 in the RFC), it has to be the same one in OSPFv3.
    fn links_back(
        &self,
        en: LsaId,
        e: &LsaEntry,
        par: &Parent,
        lif: u32,
        nif: u32,
        all: bool,
    ) -> Option<BackLinks> {
        let &Parent { is_net, lsa_id: id, rt, .. } = par;
        if !all && !is_net && self.ospf2 && e.ty == LsaType::RT {
            // The most usual case
            let is_back = |l: RtLink| l.id == rt && matches!(l.ty, LinkType::Ptp | LinkType::Vlink);
            return rt_links(e.body(), true).any(is_back).then(BackLinks::new);
        }
        if e.ty == LsaType::NET {
            return (!is_net && net_routers(e.body()).any(|r| r == rt)).then(BackLinks::new);
        }
        let mut list = BackLinks::new();
        let mut add_from = |body: &[u8]| {
            for l in rt_links(body, self.ospf2) {
                let is_back = match (l.ty, self.ospf2) {
                    (LinkType::Stub, _) => false,
                    (LinkType::Net, true) => is_net && l.id == id,
                    (LinkType::Net, false) => is_net && l.id == rt && l.nif == id,
                    (_, true) => !is_net && l.id == rt,
                    (_, false) => !is_net && l.id == rt && l.lif == nif && l.nif == lif,
                };
                if is_back {
                    list.push(if self.ospf2 { l.data } else { l.lif });
                    if !all {
                        return;
                    }
                }
            }
        };
        if self.ospf2 || !self.lsdb.has_fragments() {
            add_from(e.body());
        } else {
            self.lsdb.router_fragments(en).iter().for_each(|f| add_from(self.lsdb[*f].body()));
        }
        (!list.is_empty()).then_some(list)
    }
}

impl Spf<'_> {
    /// Results of the calculation in an entry
    fn entry(&mut self, id: LsaId) -> &mut LsaEntry {
        self.p.lsdb.get_quietly(id).expect("LSAs are not removed by the calculation")
    }
    fn node(&mut self, id: LsaId) -> &mut SpfNode {
        self.entry(id).node.get_or_insert_default()
    }
    fn is_router(&self, id: LsaId) -> bool {
        self.p.lsdb[id].ty == LsaType::RT
    }
    /// Add a candidate or move it to a shorter distance.
    fn push(&mut self, id: LsaId, dist: u32, via: Via, lb: IpAddr) {
        self.added += 1;
        let added = self.added;
        let e = self.entry(id);
        let order = Order::new(dist, e.ty == LsaType::RT, added);
        let node = e.node.get_or_insert_default();
        (node.dist, node.order, node.via, node.lb) = (dist, Some(order), via, lb);
        self.candidates.push(Candidate { order, id });
    }
    /// Follow links of a node from the queue.
    fn process(&mut self, Candidate { id, order }: Candidate) {
        let e = self.entry(id);
        // Candidates with a shorter path found later have two items.
        if e.node.as_ref().is_none_or(|n| n.order != Some(order)) {
            return;
        }
        e.is_reachable = true;
        let par = Parent::new(id, e);
        let node = e.node.get_or_insert_default();
        node.order = None;
        let mut targets = std::mem::take(&mut node.targets);
        let slot = match par.is_net {
            true => self.process_net(&par, &mut targets),
            false => self.process_router(&par, &mut targets),
        };
        let e = self.entry(id);
        e.route_slot = slot;
        e.node.get_or_insert_default().targets = targets;
    }

    /// Returns the slot of its first network (`spfa_process_rt`).
    fn process_router(&mut self, par: &Parent, targets: &mut Vec<LsaId>) -> u32 {
        let ospf2 = self.p.ospf2;
        let options = rt_options(&par.body);
        // Positions of our links are those in the current LSA.
        let is_own = par.id == self.root;
        let bodies = match is_own || ospf2 || !self.p.lsdb.has_fragments() {
            true => [par.body.clone()].into(),
            false => self.p.router_bodies(par.id),
        };
        if options & OPT_RT_V != 0 {
            self.p.areas[self.oa].rt.is_transit = true;
        }
        // Other routers are not needed in the table of routers, because prefixes in
        // OSPFv3 use the database.
        if options & (OPT_RT_E | OPT_RT_B) != 0 && par.rt != self.p.router_id {
            let route = OspfRoute { options, ..self.route_through(par, par.dist) };
            self.p.install_router(self.oa, par.rt, route);
        }
        // Skip links from routers which do not forward (errata 2078 to RFC 5340 4.8.1).
        if !ospf2 && !is_own && options & OPT_R == 0 {
            return par.route_slot;
        }
        let mut slots = Slots::new(par.route_slot);
        // Position of a link among all of the router
        let mut next_pos = 0;
        for body in &bodies {
            for l in rt_links(body, ospf2) {
                let pos = next_pos;
                next_pos += 1;
                let dist = par.dist.saturating_add(l.metric as u32);
                let next = match l.ty {
                    // The RFC handles them after the rest of the tree. The result is the same,
                    // because the best route is chosen.
                    LinkType::Stub => {
                        let owner = |p: &OspfProto, a| p.owner_of_link(a, pos);
                        self.add_network(par, &mut slots, &stub_network(&l), dist, owner);
                        None
                    }
                    LinkType::Net => self.p.lsdb.find_net(self.domain, l.id, l.nif),
                    LinkType::Ptp | LinkType::Vlink => self.find_router(targets, pos, l.id),
                };
                if let Some(next) = next {
                    let edge = Edge { dist, pos, data: l.data, lif: l.lif, nif: l.nif };
                    self.add_candidate(next, par, edge);
                }
            }
        }
        slots.first
    }
    /// Router-LSA with a body of the router a link leads to, first of all where it was the
    /// last time. `None` also for a router which was processed already.
    #[inline]
    fn find_router(&self, targets: &mut Vec<LsaId>, pos: usize, rid: u32) -> Option<LsaId> {
        let last = targets.get(pos).and_then(|t| Some((*t, self.p.lsdb.get(*t)?)));
        // In OSPFv3, there may be another fragment before others than the first one.
        let is_first = |e: &LsaEntry| self.p.ospf2 || e.lsa.id == 0 && !e.is_max_age();
        let is_it = |e: &LsaEntry| (e.ty, e.lsa.rt, e.domain) == (LsaType::RT, rid, self.domain);
        if let Some((id, e)) = last.filter(|(_, e)| is_it(e) && is_first(e) && e.has_body()) {
            return (!e.is_reachable).then_some(id);
        }
        self.search_router(targets, pos, rid)
    }
    /// The same when it is not there, and remember it for the next time.
    #[cold]
    fn search_router(&self, targets: &mut Vec<LsaId>, pos: usize, rid: u32) -> Option<LsaId> {
        let found = self.p.lsdb.find_rt(self.domain, rid);
        if targets.len() <= pos {
            targets.resize(pos + 1, LsaId::NONE);
        }
        targets[pos] = found.unwrap_or(LsaId::NONE);
        found
    }
    /// Returns the slot of its network (`spfa_process_net`).
    fn process_net(&mut self, par: &Parent, targets: &mut Vec<LsaId>) -> u32 {
        let mut slots = Slots::new(par.route_slot);
        if self.p.ospf2 {
            let net = net2_prefix(par.lsa_id, &par.body);
            self.add_network(par, &mut slots, &net, par.dist, |_, _| None);
        }
        for (pos, rid) in net_routers(&par.body).enumerate() {
            if let Some(next) = self.find_router(targets, pos, rid) {
                self.add_candidate(next, par, Edge { dist: par.dist, pos: 0, data: 0, lif: 0, nif: 0 });
            }
        }
        slots.first
    }
    /// Networks of OSPFv3 are in prefix-LSAs (`spfa_process_prefixes`).
    fn process_prefixes(&mut self, prefixes: &[LsaId]) {
        for id in prefixes {
            let en = &self.p.lsdb[*id];
            if en.domain != self.domain {
                continue;
            }
            let body = en.body.clone();
            let lsa = PrefixLsa::parse(&body, self.p.af);
            // Prefixes of a router belong to its first router-LSA.
            let src = match lsa.ref_type {
                LsaType::RT => self.p.lsdb.find_rt(self.domain, lsa.ref_rt),
                LsaType::NET => self.p.lsdb.find_net(self.domain, lsa.ref_rt, lsa.ref_id),
                _ => None,
            };
            let Some(src) = src.filter(|s| self.p.lsdb[*s].is_reachable) else { continue };
            let par = Parent::new(src, &self.p.lsdb[src]);
            let mut slots = Slots::new(self.p.lsdb[*id].route_slot);
            for (pos, px) in lsa.prefixes.enumerate() {
                if px.opts & OPT_PX_NU != 0 {
                    continue;
                }
                let is_address = px.opts & OPT_PX_LA != 0 && self.p.af == NetType::Ip6;
                let node = self.node(src);
                if is_address && node.lb.is_zero() {
                    node.lb = px.net.prefix();
                }
                let metric = par.dist.saturating_add(px.rest as u32);
                let owner = |p: &OspfProto, a| p.owner_of_prefix(a, &body, pos);
                self.add_network(&par, &mut slots, &px.net, metric, owner);
            }
            self.entry(*id).route_slot = slots.first;
        }
    }

    fn route_through(&self, node: &Parent, metric1: u32) -> OspfRoute {
        OspfRoute {
            kind: RouteKind::Intra,
            options: 0,
            metric1,
            metric2: 0,
            tag: 0,
            rid: node.rt,
            oa: self.oa,
            voa: None,
            via: node.via.clone(),
            ext: None,
        }
    }
    /// Add a network of the node `src`. For our own ones, `owner` finds the
    /// interface; configured stub networks do not have any.
    fn add_network(
        &mut self,
        src: &Parent,
        slots: &mut Slots,
        net: &NetAddr,
        metric: u32,
        owner: impl Fn(&OspfProto, AreaId) -> Option<IfaceId>,
    ) {
        if !is_valid_prefix(net) {
            return self.p.log_invalid_prefix(src.id);
        }
        let mut route = self.route_through(src, metric);
        if src.id == self.root {
            let ifa = owner(self.p, self.oa);
            route.via = ifa.and_then(|i| self.device_hop(i)).map_or(Via::Nowhere, Via::one);
        }
        let slot = self.p.install_net(slots.next, net, route);
        slots.used(slot);
    }
    /// Next hop for destinations directly on an interface, `None` for a virtual link.
    fn device_hop(&self, ifa: IfaceId) -> Option<Hop> {
        let i = &self.p.ifaces[ifa];
        let iface = Some(i.iface.clone()?);
        Some(Hop { nh: Nexthop { iface, weight: i.ecmp_weight, ..Nexthop::default() }, ifa })
    }

    /// Consider a path to `en` through `par` (`add_cand`).
    fn add_candidate(&mut self, en: LsaId, par: &Parent, edge: Edge) {
        let e = &self.p.lsdb[en];
        if e.is_max_age() || e.is_reachable || !self.has_required_options(e) {
            return;
        }
        let order = e.node.as_ref().and_then(|n| n.order);
        let is_worse = order.is_some_and(|o| edge.dist > o.dist());
        if edge.dist >= LSINFINITY || is_worse {
            return;
        }
        // Of links between routers, only addresses for virtual links are needed.
        let all = par.is_net || self.has_vlinks;
        let Some(back) = self.p.links_back(en, e, par, edge.lif, edge.nif, all) else { return };
        let via = self.next_hops(en, par, edge, &back);
        let Some(via) = via.or_else(|| self.p.gr_recovery.then_some(Via::Missing)) else {
            let e = &self.p.lsdb[en];
            let (id, rt) = (RouterId(e.lsa.id), RouterId(e.lsa.rt));
            log_warn!(
                "{}: Cannot find next hop for LSA (Type: {:04x}, Id: {id}, Rt: {rt})",
                self.p.name,
                e.ty.0
            );
            self.p.areas[self.oa].rt.has_lost_hops = true;
            return;
        };
        let lb = self.endpoint(en, &back);
        if order.is_some_and(|o| o.dist() == edge.dist) {
            let limit = self.p.ecmp as usize;
            let node = self.node(en);
            if !node.via.is_dummy() {
                if limit > 0 && !via.is_dummy() {
                    node.via.merge(&via, limit);
                    if node.lb.is_zero() {
                        node.lb = lb;
                    }
                }
                return;
            }
        }
        self.push(en, edge.dist, via, lb);
    }
    /// Routers without the V6-bit are not used for IPv6 unicast.
    fn has_required_options(&self, en: &LsaEntry) -> bool {
        let is_needed = !self.p.ospf2 && self.p.areas[self.oa].options & OPT_V6 != 0;
        !is_needed || en.ty != LsaType::RT || rt_options(en.body()) & OPT_V6 != 0
    }
    /// Address of a router for a virtual link to it. In OSPFv3, it is found later in
    /// prefix-LSAs. Data of unnumbered links are not addresses.
    fn endpoint(&self, en: LsaId, back: &BackLinks) -> IpAddr {
        if !self.has_vlinks || !self.p.ospf2 || !self.is_router(en) {
            return IpAddr::NONE;
        }
        let mut addrs = back.iter().map(|a| IpAddr::from(Ip4(*a)));
        addrs.find(|a| a.host_scope().is_some()).unwrap_or(IpAddr::NONE)
    }

    /// Calculate next hops of `en` reached through `par` (`calc_next_hop`, RFC 2328
    /// 16.1.1). Usually, they are inherited. There are three other cases:
    ///
    /// 1. `en` is a local network and `par` is this router,
    /// 2. `en` is a neighbor on a point-to-point link and `par` is this router,
    /// 3. `en` is a neighbor on a local network `par`.
    fn next_hops(&self, en: LsaId, par: &Parent, edge: Edge, back: &BackLinks) -> Option<Via> {
        if par.id != self.root {
            let rid = || self.p.lsdb[en].lsa.rt;
            return match &par.via {
                Via::Vlink => Some(Via::Vlink),
                via => via.resolve_devices(self.p.hop_limit(), |hop| self.lan_hops(hop, rid(), back)),
            };
        }
        let ifa = self.p.rt_find_iface(self.oa, edge.pos, edge.data, edge.lif)?;
        let i = &self.p.ifaces[ifa];
        if !self.p.ospf2 && i.iface_id != edge.lif {
            log_warn!("{}: Inconsistent interface ID {}/{}", self.p.name, i.iface_id, edge.lif);
        }
        if i.ty == IfaceType::Vlink {
            return Some(Via::Vlink);
        }
        let device = self.device_hop(ifa)?;
        if !self.is_router(en) {
            return Some(Via::one(device));
        }
        let mut hop = with_gateway(&device, self.ptp_neighbor_addr(ifa, self.p.lsdb[en].lsa.rt, edge.nif)?);
        hop.nh.onlink = i.addr.as_ref().is_some_and(|a| a.has(IfFlags::IA_HOST));
        Some(Via::one(hop))
    }
    /// Address of a neighbor on a point-to-point link.
    fn ptp_neighbor_addr(&self, ifa: IfaceId, rid: u32, nif: u32) -> Option<IpAddr> {
        if self.p.ospf2 || self.p.af == NetType::Ip6 {
            // The source address of its packets. That is practical even for OSPFv3, because
            // it works when the neighbor does not originate link-LSAs.
            let n = self.p.neighbors_of(ifa).find(|n| n.rid == rid && n.is_adjacent())?;
            return Some(n.ip);
        }
        self.link_lsa_addr(ifa, nif, rid)
    }
    /// Next hops to a router on a directly connected network. It may have several
    /// interfaces there.
    fn lan_hops(&self, hop: &Hop, rid: u32, back: &BackLinks) -> Vec<Hop> {
        let addr = |b: &u32| match self.p.ospf2 {
            true => (*b != 0).then(|| IpAddr::from(Ip4(*b))),
            false => self.link_lsa_addr(hop.ifa, *b, rid),
        };
        let gateways = back.iter().filter_map(addr).take(self.p.hop_limit());
        gateways.map(|gw| with_gateway(hop, gw)).collect()
    }
    /// Address from the link-LSA of a neighbor (`link_lsa_lladdr`).
    fn link_lsa_addr(&self, ifa: IfaceId, nif: u32, rid: u32) -> Option<IpAddr> {
        let domain = self.p.ifaces[ifa].iface_id;
        let id = self.p.lsdb.find(LsaKey { domain, ty: LsaType::LINK, id: nif, rt: rid })?;
        LinkLsa::parse(self.p.lsdb[id].body(), self.p.af).next_hop()
    }
}

impl OspfProto {
    fn owner_of_link(&self, oa: AreaId, pos: usize) -> Option<IfaceId> {
        let body = &self.lsdb.get(self.areas[oa].rt_lsa?)?.body;
        self.areas[oa].rt.links.owner(body, pos).filter(|i| self.ifaces.get(*i).is_some())
    }
    fn owner_of_prefix(&self, oa: AreaId, body: &LsaBody, pos: usize) -> Option<IfaceId> {
        self.areas[oa].rt.prefixes.owner(body, pos).filter(|i| self.ifaces.get(*i).is_some())
    }
}

fn stub_network(l: &RtLink) -> NetAddr {
    net_from_mask(l.id, l.data)
}
