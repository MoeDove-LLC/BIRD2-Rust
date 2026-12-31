//! Contents of LSAs about our links: router, network, link, prefix, Grace and
//! router information LSAs, and the decision when to originate them.

use super::NewLsa;
use crate::body::*;
use crate::config::{GrMode, IfaceType, StubnetConfig};
use crate::iface::{IfaceId, IfaceState, OspfIface};
use crate::lsa::*;
use crate::lsdb::{LsaId, LsaKey, LsaMode};
use crate::neighbor::OspfNeighbor;
use crate::proto::{AreaId, OspfArea, OspfProto};
use crate::rt::Positions;
use crate::*;

/// Preference of an address of an interface as an address of the router:
/// addresses of hosts, of stub interfaces and of others.
fn address_rank(a: &Ifa, is_stub: bool) -> u32 {
    match (a.has(IfFlags::IA_HOST), is_stub) {
        (true, _) => 3,
        (_, true) => 2,
        _ => 1,
    }
}

/// Whether the address of the other end of a point-to-point link is announced as that of a host
/// (RFC 2328 12.4.1.1, option 1).
fn announces_peer(i: &OspfIface) -> bool {
    i.cf.ptp_peer && i.ty == IfaceType::Ptp
}

/// Is the network of an address covered by a configured stub network?
fn is_configured_stubnet(oa: &OspfArea, a: &Ifa) -> bool {
    let covers = |sn: &StubnetConfig| {
        if sn.summary {
            a.prefix.is_in(&sn.prefix)
        } else {
            a.prefix == sn.prefix
        }
    };
    oa.cf.stubnets.iter().any(covers)
}

/// Prefix in an LSA of OSPFv3 originated by us.
fn own_prefix(net: &NetAddr, cost: u32) -> Prefix {
    let is_host = net.pxlen() == net.prefix().max_pxlen();
    Prefix { net: net.clone(), opts: if is_host { OPT_PX_LA } else { 0 }, rest: cost as u16 }
}

/// Links or prefixes of an own LSA with the interfaces they belong to.
struct Parts<T> {
    list: Vec<T>,
    owners: Vec<Option<IfaceId>>,
}
impl<T> Parts<T> {
    fn new() -> Parts<T> {
        Parts { list: vec![], owners: vec![] }
    }
    fn add(&mut self, owner: Option<IfaceId>, item: T) {
        self.list.push(item);
        self.owners.push(owner);
    }
}

impl OspfProto {
    /// The link of a broadcast network leads to a designated router
    /// (`bcast_net_active`).
    fn has_active_network(&self, ifa: IfaceId) -> bool {
        let i = &self.ifaces[ifa];
        let is_dr_reached = |n: &OspfNeighbor| n.rid == i.drid || i.state == IfaceState::Dr;
        i.is_multiaccess()
            && i.state != IfaceState::Waiting
            && self.neighbors_of(ifa).any(|n| n.is_adjacent() && is_dr_reached(n))
    }
    /// Peer of a virtual link when it is usable.
    fn vlink_peer(&self, ifa: IfaceId) -> Option<&OspfNeighbor> {
        let peer = self.neighbors_of(ifa).next().filter(|n| n.is_adjacent())?;
        (self.ifaces[ifa].cost <= 0xffff).then_some(peer)
    }
    /// Flags of a router-LSA (`get_rt_options`).
    fn rt_flags(&self, oa: AreaId) -> u32 {
        let a = &self.areas[oa];
        let is_transit = |i: &IfaceId| {
            let ifa = &self.ifaces[*i];
            ifa.is_vlink() && ifa.voa == oa && self.vlink_peer(*i).is_some()
        };
        let flags = [
            (self.is_abr(), OPT_RT_B),
            (self.is_abr() && a.is_nssa() && a.cf.translator, OPT_RT_NT),
            (self.asbr && !a.is_stub(), OPT_RT_E),
            (self.iface_list.iter().any(is_transit), OPT_RT_V),
        ];
        flags.iter().filter(|(on, _)| *on).fold(0, |sum, (_, f)| sum | f)
    }

    /// Links to neighbors over an interface (RFC 2328 12.4.1, RFC 5340 4.4.3.2).
    fn neighbor_links(&self, ifa: IfaceId) -> Vec<RtLink> {
        let i = &self.ifaces[ifa];
        // OSPFv3 clears the R-bit instead.
        let cost = if self.stub_router && self.ospf2 { 0xffff } else { i.cost };
        let link = |ty, id, data, nif| RtLink { ty, metric: cost as u16, id, data, lif: i.iface_id, nif };
        let own_ip = || i.ip().to_ip4().0;
        match i.ty {
            IfaceType::Ptp | IfaceType::Ptmp => {
                let adjacent = self.neighbors_of(ifa).filter(|n| n.is_adjacent());
                adjacent.map(|n| link(LinkType::Ptp, n.rid, i.link_data(), n.iface_id)).collect()
            }
            IfaceType::Bcast | IfaceType::Nbma if !self.has_active_network(ifa) => vec![],
            IfaceType::Bcast | IfaceType::Nbma => {
                let id = if self.ospf2 { i.drip.to_ip4().0 } else { i.drid };
                vec![link(LinkType::Net, id, own_ip(), i.dr_iface_id)]
            }
            IfaceType::Vlink => {
                let peer = self.vlink_peer(ifa).into_iter();
                peer.map(|n| link(LinkType::Vlink, n.rid, own_ip(), n.iface_id)).collect()
            }
        }
    }
    /// Link to the network of an interface which has no network-LSA.
    fn stub_link(&self, ifa: IfaceId) -> Option<RtLink> {
        let i = &self.ifaces[ifa];
        let a = i.addr.as_ref()?;
        let has_peer = i.cf.stub || announces_peer(i) && i.state == IfaceState::Ptp;
        let is_foreign = a.has(IfFlags::IA_PEER) && !has_peer;
        if i.is_vlink() || is_foreign || is_configured_stubnet(&self.areas[i.oa], a) {
            return None;
        }
        let is_host = a.has(IfFlags::IA_HOST) || i.state == IfaceState::Loop || i.ty == IfaceType::Ptmp;
        Some(match is_host {
            true => stub_rt_link(&NetAddr::host(a.ip), 0),
            false => stub_rt_link(&a.prefix, i.cost),
        })
    }
    /// Networks of an interface in LSAs of this router or of a designated one while its link is up.
    pub(super) fn each_announced_net(&self, ifa: IfaceId, mut f: impl FnMut(&NetAddr)) {
        let i = &self.ifaces[ifa];
        // Only addresses of routers are announced for point-to-multipoint interfaces.
        if i.is_vlink() || i.ty == IfaceType::Ptmp {
            return;
        }
        let area = &self.areas[i.oa];
        let has_peer = announces_peer(i) || self.ospf2 && i.cf.stub;
        let is_covered = |a: &Ifa| area.cf.stubnets.iter().any(|sn| !sn.hidden && a.prefix.is_in(&sn.prefix));
        let is_announced = |a: &&Rc<Ifa>| {
            let is_replaced = is_configured_stubnet(area, a) && !self.has_active_network(ifa);
            (!a.has(IfFlags::IA_PEER) || has_peer) && (!is_replaced || is_covered(a))
        };
        match self.ospf2 {
            true => i.addr.iter().filter(is_announced).for_each(|a| f(&a.prefix)),
            false => self.global_addrs(ifa).iter().filter(is_announced).for_each(|a| f(&a.prefix)),
        }
    }
    /// Interfaces of an area which are up, in the order of LSAs.
    fn active_ifaces(&self, oa: AreaId) -> impl Iterator<Item = IfaceId> + '_ {
        let is_active =
            move |i: &IfaceId| self.ifaces[*i].oa == oa && self.ifaces[*i].state != IfaceState::Down;
        self.iface_list.iter().copied().filter(is_active)
    }
    /// `prepare_rt2_lsa_body`, `prepare_rt3_lsa_body`
    fn router_links(&self, oa: AreaId) -> Parts<RtLink> {
        let mut links = Parts::new();
        for ifa in self.active_ifaces(oa) {
            let list = self.neighbor_links(ifa);
            let has_net = list.iter().any(|l| l.ty == LinkType::Net);
            list.into_iter().for_each(|l| links.add(Some(ifa), l));
            if let Some(l) = self.stub_link(ifa).filter(|_| self.ospf2 && !has_net) {
                links.add(Some(ifa), l);
            }
        }
        if self.ospf2 {
            let visible = self.areas[oa].cf.stubnets.iter().filter(|sn| !sn.hidden);
            visible.for_each(|sn| links.add(None, stub_rt_link(&sn.prefix, sn.cost)));
        }
        links
    }
    fn originate_rt_lsa(&mut self, core: &mut Core, oa: AreaId) {
        let area = &self.areas[oa];
        ptrace!(self, core, D_EVENTS, "Updating router state for area {}", RouterId(area.id));
        let links = self.router_links(oa);
        let options =
            if self.ospf2 { links.list.len() as u32 & 0xffff } else { area.options & LSA_OPTIONS_MASK };
        let mut body = (self.rt_flags(oa) | options).to_be_bytes().to_vec();
        links.list.iter().for_each(|l| put_rt_link(&mut body, l, self.ospf2));

        let id = if self.ospf2 { self.router_id } else { 0 };
        let mut lsa = NewLsa::basic(LsaType::RT, area.id, id, &body);
        lsa.opts = area.options as u8;
        let (en, positions) = self.originate_with_positions(core, lsa, links.owners, |a| &a.links, oa);
        self.areas[oa].rt_lsa = en;
        self.areas[oa].rt.links = positions;
    }
    /// Originate an LSA and remember interfaces of its parts together with the
    /// contents. The current instance may stay in use when the new one is
    /// postponed.
    fn originate_with_positions(
        &mut self,
        core: &mut Core,
        lsa: NewLsa<'_>,
        owners: Vec<Option<IfaceId>>,
        old: fn(&rt::AreaRt) -> &Positions,
        oa: AreaId,
    ) -> (Option<LsaId>, Positions) {
        let new: LsaBody = lsa.body.into();
        let en = self.originate_lsa(core, lsa);
        // An interface or an adjacency may return before the LSA is changed because of its failure.
        // Although the LSA is the same, routes have to be calculated again.
        let is_current = en.is_some_and(|en| self.lsdb[en].body == new);
        let has_moved = is_current && !old(&self.areas[oa].rt).has(&new, &owners);
        if has_moved || std::mem::take(&mut self.areas[oa].rt.has_lost_hops) {
            self.schedule_rtcalc(core);
        }
        let current = en.map(|en| &self.lsdb[en].body);
        (en, old(&self.areas[oa].rt).updated(current, new, owners))
    }

    /// `ospf_originate_net_lsa`
    fn originate_net_lsa(&mut self, core: &mut Core, ifa: IfaceId) {
        let i = &self.ifaces[ifa];
        let id = if self.ospf2 { i.ip().to_ip4().0 } else { i.iface_id };
        ptrace!(self, core, D_EVENTS, "Updating network state for {} (Id: {})", i.name, RouterId(id));

        let adjacent = || self.neighbors_of(ifa).filter(|n| n.is_adjacent());
        let head = if self.ospf2 {
            mask_of(i.addr.as_ref().map_or(0, |a| a.prefix.pxlen()))
        } else {
            // Options of all routers are merged.
            let options = |lsa: LsaId| LinkLsa::parse(self.lsdb[lsa].body(), self.af).options;
            let links = adjacent().filter_map(|n| self.link_lsa_of(ifa, n));
            links.fold(0, |sum, lsa| sum | options(lsa))
        };
        let words = [head, self.router_id].into_iter().chain(adjacent().map(|n| n.rid));
        let body: Vec<u8> = words.flat_map(u32::to_be_bytes).collect();

        let area = &self.areas[i.oa];
        let mut lsa = NewLsa::basic(LsaType::NET, area.id, id, &body);
        lsa.opts = area.options as u8;
        self.ifaces[ifa].net_lsa = self.originate_lsa(core, lsa);
    }
    fn link_lsa_of(&self, ifa: IfaceId, n: &OspfNeighbor) -> Option<LsaId> {
        let domain = self.ifaces[ifa].iface_id;
        self.lsdb.find(LsaKey { domain, ty: LsaType::LINK, id: n.iface_id, rt: n.rid })
    }

    /// Global addresses of an interface in the address family of the instance.
    fn global_addrs(&self, ifa: IfaceId) -> Vec<Rc<Ifa>> {
        let i = &self.ifaces[ifa];
        let Some(iface) = i.iface.as_ref() else { return vec![] };
        let is_usable = |a: &&Rc<Ifa>| {
            a.prefix.net_type() == self.af
                && (i.cf.secondary || !a.has(IfFlags::IA_SECONDARY))
                && a.scope > Scope::Link
        };
        iface.addrs.borrow().iter().filter(is_usable).cloned().collect()
    }
    /// Choose an address of this router for next hops on interfaces without their
    /// own IPv4 address (`update_loopback_addr`).
    fn update_loopback_addr(&mut self) {
        let old = self.rt.loopback_addr;
        let mut best = (0, false, IpAddr::NONE);
        for ifa in &self.iface_list {
            for a in self.global_addrs(*ifa) {
                let rank = (address_rank(&a, self.ifaces[*ifa].stub), a.ip == old);
                if rank > (best.0, best.1) {
                    best = (rank.0, rank.1, a.ip);
                }
            }
        }
        if best.2 != old {
            self.rt.loopback_addr = best.2;
            let users = self.ifaces.iter_mut().filter(|(_, i)| i.loopback_addr_used);
            users.for_each(|(_, i)| i.update_link_lsa = true);
        }
    }
    /// `ospf_originate_link_lsa`
    fn originate_link_lsa(&mut self, core: &mut Core, ifa: IfaceId) {
        let id = self.ifaces[ifa].iface_id;
        ptrace!(
            self,
            core,
            D_EVENTS,
            "Updating link state for {} (Id: {})",
            self.ifaces[ifa].name,
            RouterId(id)
        );

        let addrs = self.global_addrs(ifa);
        let prefixes: Vec<Prefix> = addrs.iter().map(|a| own_prefix(&a.prefix, 0)).collect();
        let nh = match self.af {
            NetType::Ip4 => addrs.first().map(|a| a.ip),
            _ => Some(self.ifaces[ifa].ip()),
        };
        self.ifaces[ifa].loopback_addr_used = nh.is_none();
        let nh = nh.unwrap_or(self.rt.loopback_addr);
        let i = &self.ifaces[ifa];
        if nh.is_zero2() {
            log_err!("{}: Cannot find next hop address for {}", self.name, i.name);
        }
        let body = link_lsa_body(self.areas[i.oa].options, i.priority, addr_to6(nh), &prefixes);
        self.ifaces[ifa].link_lsa = self.originate_lsa(core, NewLsa::basic(LsaType::LINK, id, id, &body));
        // RFC 5340 4.4.3, events 6 and 7
        self.notify_net_lsa(ifa);
    }

    /// Prefixes of the router (`prepare_prefix_rt_lsa_body`).
    fn router_prefixes(&self, oa: AreaId) -> Parts<Prefix> {
        let area = &self.areas[oa];
        let mut list = Parts::new();
        for ifa in self.active_ifaces(oa) {
            let i = &self.ifaces[ifa];
            let has_net = self.has_active_network(ifa);
            let is_host_only = i.state == IfaceState::Loop || i.ty == IfaceType::Ptmp;
            for a in self.global_addrs(ifa) {
                let is_net = a.prefix.pxlen() < a.ip.max_pxlen();
                if a.has(IfFlags::IA_PEER) {
                    // It is not our address, so there is no LA-bit.
                    let px = Prefix { net: a.prefix.clone(), opts: 0, rest: i.cost as u16 };
                    let is_wanted = announces_peer(i) && i.state == IfaceState::Ptp;
                    if is_wanted && !is_configured_stubnet(area, &a) {
                        list.add(Some(ifa), px);
                    }
                    continue;
                }
                if is_net && has_net || is_configured_stubnet(area, &a) {
                    continue;
                }
                let px = match is_host_only || a.has(IfFlags::IA_HOST) {
                    true => own_prefix(&NetAddr::host(a.ip), 0),
                    false => own_prefix(&a.prefix, i.cost),
                };
                list.add(Some(ifa), px);
            }
        }
        let visible = area.cf.stubnets.iter().filter(|sn| !sn.hidden);
        visible.for_each(|sn| list.add(None, own_prefix(&sn.prefix, sn.cost)));

        // Virtual links need some global address as their endpoint, even from another
        // area.
        let has_host = list.list.iter().any(|p| p.opts & OPT_PX_LA != 0);
        if !self.config().vlinks.is_empty() && !has_host && self.af == NetType::Ip6 {
            let up = self.iface_list.iter().filter(|i| self.ifaces[**i].state != IfaceState::Down);
            if let Some(a) = up.flat_map(|i| self.global_addrs(*i)).next() {
                list.add(None, own_prefix(&NetAddr::host(a.ip), 0));
            }
        }
        list
    }
    /// `ospf_originate_prefix_rt_lsa`
    fn originate_prefix_rt_lsa(&mut self, core: &mut Core, oa: AreaId) {
        let list = self.router_prefixes(oa);
        let body = prefix_lsa_body(LsaType::RT, 0, self.router_id, &list.list);
        let lsa = NewLsa::basic(LsaType::PREFIX, self.areas[oa].id, 0, &body);
        let (_, positions) = self.originate_with_positions(core, lsa, list.owners, |a| &a.prefixes, oa);
        self.areas[oa].rt.prefixes = positions;
    }

    /// Prefixes of a network merged from link-LSAs of routers on it
    /// (`prepare_prefix_net_lsa_body`).
    fn network_prefixes(&self, ifa: IfaceId) -> Vec<Prefix> {
        let own = self.ifaces[ifa].link_lsa.and_then(|id| self.lsdb.get(id));
        let own = own.map(|e| e.next.as_ref().map_or(&e.body, |n| &n.body));
        let adjacent = self.neighbors_of(ifa).filter(|n| n.is_adjacent());
        let others = adjacent.filter_map(|n| Some(&self.lsdb[self.link_lsa_of(ifa, n)?].body));

        let mut list: Vec<Prefix> = vec![];
        for body in own.into_iter().chain(others) {
            for p in LinkLsa::parse(body, self.af).prefixes {
                let is_link_local = p.net.pxlen() >= 10 && p.net.prefix().is_link_local();
                if p.opts & (OPT_PX_NU | OPT_PX_LA) != 0 || is_link_local {
                    continue;
                }
                match list.iter_mut().find(|q| q.net == p.net) {
                    // Options should be logically OR'ed together.
                    Some(q) => q.opts |= p.opts,
                    None => list.push(Prefix { rest: 0, ..p }),
                }
            }
        }
        list
    }
    /// `ospf_originate_prefix_net_lsa`
    fn originate_prefix_net_lsa(&mut self, core: &mut Core, ifa: IfaceId) {
        let i = &self.ifaces[ifa];
        // The ID of the network-LSA
        let id = i.iface_id;
        let body = prefix_lsa_body(LsaType::NET, id, self.router_id, &self.network_prefixes(ifa));
        let lsa = NewLsa::basic(LsaType::PREFIX, self.areas[i.oa].id, id, &body);
        self.ifaces[ifa].pxn_lsa = self.originate_lsa(core, lsa);
    }

    /// Ask neighbors on an interface to help us with a graceful restart
    /// (`ospf_originate_gr_lsa`).
    pub fn originate_gr_lsa(&mut self, core: &mut Core, ifa: IfaceId) -> Option<LsaId> {
        let i = &self.ifaces[ifa];
        let mut body = vec![];
        put_tlv(&mut body, LSA_GR_PERIOD, &self.gr_time.to_be_bytes());
        // Unknown reason
        put_tlv(&mut body, LSA_GR_REASON, &[0]);
        if self.ospf2 && (i.is_multiaccess() || i.ty == IfaceType::Ptmp) {
            put_tlv(&mut body, LSA_GR_ADDRESS, &i.ip().to_ip4().octets());
        }
        let id = if self.ospf2 { 0 } else { i.iface_id };
        self.originate_lsa(core, NewLsa::basic(LsaType::GR, i.iface_id, id, &body))
    }

    /// Router information LSA (RFC 7770), announced only when it is configured.
    fn update_ri_lsa(&mut self, core: &mut Core, oa: AreaId) {
        let domain = self.areas[oa].id;
        if self.config().router_information {
            // Bits are numbered from the highest one. We always support stub routers.
            let is_able = self.gr_mode == GrMode::Able;
            let bits = [(is_able, 0), (self.gr_mode != GrMode::Off, 1), (true, 2)];
            let bits = bits.iter().filter(|(on, _)| *on).fold(0u32, |sum, (_, bit)| sum | 1 << (31 - bit));
            let mut body = vec![];
            put_tlv(&mut body, LSA_RI_RIC, &bits.to_be_bytes());
            self.originate_lsa(core, NewLsa::basic(LsaType::RI_AREA, domain, 0, &body));
            return;
        }
        let id = if self.ospf2 { (LsaType::RI_AREA.opaque_type() as u32) << 24 } else { 0 };
        let key = LsaKey { domain, ty: LsaType::RI_AREA, id, rt: self.router_id };
        if let Some(en) = self.lsdb.find_any(key) {
            self.flush_lsa(core, en);
        }
    }

    /// Originate and flush own topology LSAs whose update is wanted
    /// (`ospf_update_topology`).
    pub fn update_topology(&mut self, core: &mut Core) {
        self.update_attached_areas(core);
        // They must not change during a graceful restart.
        if self.gr_recovery {
            return;
        }
        for oa in self.area_list.clone() {
            self.update_area_lsas(core, oa);
        }
        if !self.ospf2 && self.af == NetType::Ip4 {
            self.update_loopback_addr();
        }
        for ifa in self.iface_list.clone() {
            if !self.ifaces[ifa].is_vlink() {
                self.update_iface_lsas(core, ifa);
            }
        }
        self.update_fwaddrs(core);
    }
    fn update_area_lsas(&mut self, core: &mut Core, oa: AreaId) {
        let area = &self.areas[oa];
        // MinLSInterval is enforced by postponing of LSAs. It is better not to do that for the
        // router-LSA, as only its last version matters. It must not wait for the prefix-LSA,
        // because an interface which goes up changes just that one, and the adjacency which
        // follows has to be announced soon.
        let is_live = |en: &LsaId| self.lsdb.get(*en).is_some_and(|e| !e.is_max_age());
        let is_too_recent = area.rt_lsa.filter(is_live).is_some_and(|en| self.is_too_recent(core, en));
        if !area.update_rt_lsa || is_too_recent {
            return;
        }
        self.originate_rt_lsa(core, oa);
        if !self.ospf2 {
            self.originate_prefix_rt_lsa(core, oa);
        }
        self.update_ri_lsa(core, oa);
        self.areas[oa].update_rt_lsa = false;
    }
    fn update_iface_lsas(&mut self, core: &mut Core, ifa: IfaceId) {
        if std::mem::take(&mut self.ifaces[ifa].update_link_lsa) {
            let i = &mut self.ifaces[ifa];
            i.loopback_addr_used = false;
            let is_wanted = i.state > IfaceState::Loop && !i.link_lsa_suppression;
            if is_wanted && !self.ospf2 {
                self.originate_link_lsa(core, ifa);
            } else {
                self.flush_iface_lsa(core, ifa, |i| &mut i.link_lsa);
            }
        }
        if std::mem::take(&mut self.ifaces[ifa].update_net_lsa) {
            let i = &self.ifaces[ifa];
            if i.state == IfaceState::Dr && self.neighbors_of(ifa).any(|n| n.is_adjacent()) {
                self.originate_net_lsa(core, ifa);
                if !self.ospf2 {
                    self.originate_prefix_net_lsa(core, ifa);
                }
            } else {
                self.flush_iface_lsa(core, ifa, |i| &mut i.net_lsa);
                self.flush_iface_lsa(core, ifa, |i| &mut i.pxn_lsa);
            }
        }
    }

    /// Address of this router in an NSSA for LSAs which must have a forwarding
    /// address (`find_surrogate_fwaddr`, RFC 3101 2.3).
    pub(super) fn find_surrogate_fwaddr(&self, oa: AreaId) -> IpAddr {
        let mut best = (0, IpAddr::NONE);
        for ifa in &self.iface_list {
            let i = &self.ifaces[*ifa];
            if i.oa != oa || i.is_vlink() {
                continue;
            }
            let addrs = if self.ospf2 { i.addr.iter().cloned().collect() } else { self.global_addrs(*ifa) };
            for a in addrs.iter().filter(|a| !a.has(IfFlags::IA_PEER)) {
                let rank = address_rank(a, i.stub);
                if rank > best.0 {
                    best = (rank, a.ip);
                }
            }
        }
        best.1
    }
}

/// Link of OSPFv2 to a network without other routers.
fn stub_rt_link(net: &NetAddr, cost: u32) -> RtLink {
    let (id, data) = (net.prefix().to_ip4().0, mask_of(net.pxlen()));
    RtLink { ty: LinkType::Stub, metric: cost as u16, id, data, lif: 0, nif: 0 }
}

impl NewLsa<'_> {
    fn basic(ty: LsaType, domain: u32, id: u32, body: &[u8]) -> NewLsa<'_> {
        NewLsa { ty, mode: LsaMode::Basic, domain, id, opts: 0, body }
    }
}
