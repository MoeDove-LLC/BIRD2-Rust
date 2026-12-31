//! Summary, external and NSSA-LSAs: assignment of their IDs, origination for
//! calculated routes, and export of routes from the table.

use super::NewLsa;
use crate::body::*;
use crate::lsa::*;
use crate::lsdb::{LsaEntry, LsaId, LsaKey, LsaMode};
use crate::proto::{AreaId, OspfArea, OspfProto};
use crate::rt::{OSPF_METRIC1, OSPF_METRIC2, OSPF_PROPAGATE, OSPF_TAG};
use crate::*;
use smallvec::SmallVec;

/// Route exported to OSPF.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Export {
    metric: u32,
    /// The metric is of type 2.
    ebit: bool,
    /// It may be propagated from an NSSA to others.
    propagate: bool,
    tag: u32,
    /// Next hop, `NONE` when others cannot use it.
    gw: IpAddr,
    /// Index of its interface.
    gw_iface: u32,
}

/// Network which others can reach by our LSAs: the index of the device, the network and the area.
pub type Subnet = (u32, NetAddr, AreaId);

/// Those of one device, from a list in the order of devices
fn subnets_of(list: &[Subnet], device: u32) -> &[Subnet] {
    let rest = &list[list.partition_point(|s| s.0 < device)..];
    &rest[..rest.partition_point(|s| s.0 == device)]
}

/// How many addresses of a network are tried for a unique ID.
const MAX_ID_ATTEMPTS: u32 = 256;

/// LSA IDs suitable for a network in OSPFv2, the best one first.
///
/// An ID interpreted as an address has to belong to the network, so that of a
/// host is given. For others, the first or the last address is chosen in the way
/// that it cannot be the ID of the parent network: 192.168.0.0/24 is mapped to
/// 192.168.0.255 and 192.168.1.0/24 to 192.168.1.0, because 192.168.0.0 and
/// 192.168.1.255 might be used by 192.168.0.0/23. This is different from appendix
/// E of RFC 2328, whose IDs depend on other networks. The rest is for collisions
/// with addresses of hosts.
pub(super) fn ids_for(net: &NetAddr) -> impl Iterator<Item = u32> {
    let first = net.prefix().to_ip4().0;
    let last = first | !mask_of(net.pxlen());
    // Zero for a default route and hosts
    let parent_bit =
        1u32.checked_shl(32 - net.pxlen().min(32) as u32).filter(|_| net.pxlen() != 32).unwrap_or(0);
    let is_plain = net.pxlen() == 0 || net.pxlen() >= 32 || first & parent_bit != 0;
    let best = if is_plain { [first, last] } else { [last, first] };
    let others = (1..MAX_ID_ATTEMPTS).map_while(move |i| (i < last - first).then(|| first + i));
    let count = if first == last { 1 } else { 2 };
    best.into_iter().take(count).chain(others)
}

impl OspfProto {
    /// ID for LSAs with the network of an entry in our routing table
    /// (`ort_to_lsaid`). It belongs to the entry until that is removed.
    fn lsa_id_for(&mut self, core: &mut Core, slot: u32) -> Option<u32> {
        let r = self.rt.routes.slot(slot)?;
        if let Some(id) = r.lsa_id {
            return Some(id);
        }
        let net = &r.net.clone();
        let id = if self.ospf2 { self.new_lsa_id2(core, net) } else { Some(self.rt.ids.alloc()) };
        match id {
            Some(id) => self.rt.assign_id(slot, id),
            None => {
                log_err!("{}: LSA ID collision for {net}", self.name);
                self.rt.has_suppressed = true;
            }
        }
        id
    }
    /// Find a free ID in OSPFv2. When there is none, the owner of the best one is
    /// moved if it can use another.
    fn new_lsa_id2(&mut self, core: &mut Core, net: &NetAddr) -> Option<u32> {
        let free = |p: &OspfProto, net: &NetAddr| ids_for(net).find(|id| !p.rt.id_owners.contains_key(id));
        if let Some(id) = free(self, net) {
            return Some(id);
        }
        let wanted = ids_for(net).next()?;
        let owner = self.rt.routes.slot(*self.rt.id_owners.get(&wanted)?)?.net.clone();
        let other = free(self, &owner).filter(|_| owner.pxlen() < net.pxlen())?;
        self.change_lsa_id(core, &owner, other);
        Some(wanted)
    }
    fn change_lsa_id(&mut self, core: &mut Core, net: &NetAddr, id: u32) {
        let Some(slot) = self.rt.routes.find_slot(net) else { return };
        for en in self.lsas_of_network(slot) {
            self.flush_lsa(core, en);
        }
        self.rt.release_id(slot, self.ospf2);
        self.rt.assign_id(slot, id);
        self.originate_export(core, slot);
        // Others are results of the calculation.
        self.schedule_rtcalc(core);
    }
    /// Own LSAs with the network of an entry
    fn lsas_of_network(&self, slot: u32) -> Vec<LsaId> {
        let Some(id) = self.rt.routes.slot(slot).and_then(|r| r.lsa_id) else { return vec![] };
        let areas = self.area_list.iter().map(|oa| self.areas[*oa].id);
        let in_areas = areas.flat_map(|a| [(LsaType::SUM_NET, a), (LsaType::NSSA, a)]);
        let kinds = in_areas.chain([(LsaType::EXT, 0)]);
        let keys = kinds.map(|(ty, domain)| LsaKey { domain, ty, id, rt: self.router_id });
        keys.filter_map(|k| self.lsdb.find_any(k)).collect()
    }
    /// Some IDs were released, so try again LSAs which could not get any.
    pub(crate) fn retry_suppressed(&mut self, core: &mut Core) {
        self.rt.has_suppressed = false;
        for slot in self.slots_with(|r| r.export.is_some() && r.lsa_id.is_none()) {
            self.originate_export(core, slot);
        }
        self.schedule_rtcalc(core);
    }

    /// Entries of our routing table which fulfil a condition.
    fn slots_with(&self, is_wanted: impl Fn(&rt::Ort) -> bool) -> Vec<u32> {
        let slots = self.rt.routes.slots();
        slots.filter(|slot| self.rt.routes.slot(*slot).is_some_and(&is_wanted)).collect()
    }

    /// `ospf_originate_sum_net_lsa`
    pub(crate) fn originate_sum_net_lsa(&mut self, core: &mut Core, oa: AreaId, net: &NetAddr, metric: u32) {
        let slot = self.rt.get_or_insert(net);
        let Some(id) = self.lsa_id_for(core, slot) else { return };
        let area = &self.areas[oa];
        let lsa = NewLsa {
            ty: LsaType::SUM_NET,
            mode: LsaMode::RtCalc,
            domain: area.id,
            id,
            opts: area.options as u8,
            body: &sum_net_body(net, metric, self.ospf2),
        };
        self.originate_lsa(core, lsa);
    }
    /// `ospf_originate_sum_rt_lsa`
    pub(crate) fn originate_sum_rt_lsa(&mut self, core: &mut Core, oa: AreaId, asbr: &SumRt) {
        let area = &self.areas[oa];
        let lsa = NewLsa {
            ty: LsaType::SUM_RT,
            mode: LsaMode::RtCalc,
            domain: area.id,
            id: asbr.drid,
            opts: area.options as u8,
            body: &sum_rt_body(asbr, self.ospf2),
        };
        self.originate_lsa(core, lsa);
    }
    /// Originate an NSSA-LSA for the given area, or an external LSA
    /// (`ospf_originate_ext_lsa`).
    pub(crate) fn originate_ext_lsa(
        &mut self,
        core: &mut Core,
        oa: Option<AreaId>,
        mode: LsaMode,
        ext: &ExtLsa,
    ) {
        let slot = self.rt.get_or_insert(&ext.net);
        self.originate_ext_lsa_for(core, slot, oa, mode, ext);
    }
    /// The same with a known entry of the network.
    fn originate_ext_lsa_for(
        &mut self,
        core: &mut Core,
        slot: u32,
        oa: Option<AreaId>,
        mode: LsaMode,
        ext: &ExtLsa,
    ) {
        let Some(id) = self.lsa_id_for(core, slot) else { return };
        let options = match oa {
            Some(_) if ext.propagate => OPT_P,
            Some(_) => 0,
            None => OPT_E,
        };
        let lsa = NewLsa {
            ty: if oa.is_some() { LsaType::NSSA } else { LsaType::EXT },
            mode,
            domain: oa.map_or(0, |a| self.areas[a].id),
            id,
            opts: (options | if ext.downwards { OPT_DN } else { 0 }) as u8,
            body: &ext.body(self.ospf2),
        };
        self.originate_lsa(core, lsa);
    }

    /// Type and domain of LSAs for exported routes. They are exported to the area when this is
    /// an internal router of an NSSA, otherwise to the whole autonomous system. `None` in a stub
    /// area.
    pub(crate) fn export_kind(&self) -> Option<(LsaType, u32)> {
        let oa = self.first_area().map(|oa| &self.areas[oa]);
        match oa {
            Some(oa) if oa.is_stub() => None,
            Some(oa) if oa.is_nssa() => Some((LsaType::NSSA, oa.id)),
            _ => Some((LsaType::EXT, 0)),
        }
    }
    /// The NSSA to which routes are exported
    fn export_area(&self) -> Option<AreaId> {
        self.first_area().filter(|oa| self.areas[*oa].is_nssa())
    }
    /// Originate an LSA for an exported route in an entry. Returns `false` when there
    /// is no forwarding address; it is repeated when one appears.
    fn originate_export(&mut self, core: &mut Core, slot: u32) -> bool {
        let Some(r) = self.rt.routes.slot(slot) else { return true };
        let Some(e) = r.export else { return true };
        let mut subnets = subnets_of(&self.rt.subnets, e.gw_iface).iter();
        // The area where the next hop is, when others can use it
        let shared = subnets.find(|(_, net, _)| net.contains(e.gw)).map(|s| s.2);
        let mut ext = ExtLsa {
            net: r.net.clone(),
            fwaddr: if shared.is_some() { e.gw } else { IpAddr::NONE },
            metric: e.metric,
            ebit: e.ebit,
            tag: e.tag,
            propagate: false,
            downwards: self.vpn_pe,
            pxopts: 0,
        };
        if let Some(oa) = self.export_area() {
            // NSSA-LSAs with the P-bit must have a forwarding address (RFC 3101 2.3).
            ext.propagate = e.propagate;
            if ext.propagate && !ext.has_fwaddr() {
                ext.fwaddr = self.rt.surrogate_fwaddr;
                if !ext.has_fwaddr() {
                    self.flush_export(core, slot, |_| true);
                    return false;
                }
            }
            self.originate_ext_lsa_for(core, slot, Some(oa), LsaMode::Export, &ext);
            return true;
        }
        // Routers of a stub area or an NSSA do not know external LSAs, so a border router cannot use
        // a forwarding address there (RFC 3101 2.5 (3)). An NSSA gets an NSSA-LSA, too, without the
        // P-bit because it must not be translated (2.4). Our default route of the area has the same
        // key. With `import external no`, everything is as in the original.
        let area = shared.and_then(|oa| self.areas.get(oa)).filter(|a| a.is_stub() || a.cf.import_external);
        let has_default = |a: &OspfArea| ext.net.pxlen() == 0 && a.cf.default_nssa;
        let nssa = shared.filter(|_| area.is_some_and(|a| a.is_nssa() && !has_default(a)));
        if nssa.is_none() && area.is_some_and(|a| !a.is_ext()) {
            ext.fwaddr = IpAddr::NONE;
        }
        self.originate_ext_lsa_for(core, slot, None, LsaMode::Export, &ext);
        if self.area_list.iter().any(|oa| self.areas[*oa].is_nssa()) {
            let domain = nssa.map(|oa| self.areas[oa].id);
            self.flush_export(core, slot, |e| e.ty == LsaType::NSSA && Some(e.domain) != domain);
            if nssa.is_some() {
                self.originate_ext_lsa_for(core, slot, nssa, LsaMode::Export, &ext);
            }
        }
        true
    }
    /// Flush some of LSAs for an exported route (`ospf_flush_ext_lsa`).
    fn flush_export(&mut self, core: &mut Core, slot: u32, is_unwanted: impl Fn(&LsaEntry) -> bool) {
        let Some(id) = self.rt.routes.slot(slot).and_then(|r| r.lsa_id) else { return };
        let external = self.export_area().is_none().then_some((LsaType::EXT, 0));
        let nssas = self.area_list.iter().map(|oa| &self.areas[*oa]).filter(|a| a.is_nssa());
        let kinds = external.into_iter().chain(nssas.map(|a| (LsaType::NSSA, a.id)));
        for (ty, domain) in kinds.collect::<SmallVec<[_; 4]>>() {
            let Some(en) = self.lsdb.find_any(LsaKey { domain, ty, id, rt: self.router_id }) else {
                continue;
            };
            let e = &self.lsdb[en];
            if matches!(e.mode, LsaMode::Export | LsaMode::ExportStale) && is_unwanted(e) {
                self.flush_lsa(core, en);
            }
        }
    }
    /// Originate LSAs again when possible forwarding addresses have changed: networks
    /// of our interfaces, or the address of this router in an NSSA.
    pub(super) fn update_fwaddrs(&mut self, core: &mut Core) {
        self.rt.has_new_ifaces = false;
        let subnets = self.shared_subnets();
        let addr = self.export_area().map_or(IpAddr::NONE, |oa| self.find_surrogate_fwaddr(oa));
        let is_all = addr != self.rt.surrogate_fwaddr;
        if subnets == self.rt.subnets && !is_all {
            return;
        }
        // Devices where something is different. Routes through others do not change.
        let missing = |a: &[Subnet], b: &[Subnet]| -> Vec<u32> {
            a.iter().filter(|s| !subnets_of(b, s.0).contains(s)).map(|s| s.0).collect()
        };
        let mut changed = missing(&subnets, &self.rt.subnets);
        changed.extend(missing(&self.rt.subnets, &subnets));
        changed.sort_unstable();
        self.rt.subnets = subnets;
        self.rt.surrogate_fwaddr = addr;
        let is_affected = |e: &Export| is_all || changed.binary_search(&e.gw_iface).is_ok();
        for slot in self.slots_with(|r| r.export.as_ref().is_some_and(is_affected)) {
            self.originate_export(core, slot);
        }
    }
    /// Networks where next hops of exported routes are reachable for others, too.
    fn shared_subnets(&self) -> Vec<Subnet> {
        let mut subnets = vec![];
        for ifa in &self.iface_list {
            let i = &self.ifaces[*ifa];
            let Some(dev) = &i.iface else { continue };
            self.each_announced_net(*ifa, |net| subnets.push((dev.index.get(), net.clone(), i.oa)));
        }
        subnets.sort_by_key(|s| s.0);
        subnets
    }
    fn export_metric(&self, net: &NetAddr, attrs: &Rta, code: EaCode, name: &str) -> Option<u32> {
        let value = attrs.eattrs.find(code)?.val.int();
        if value > LSINFINITY {
            log_warn!("{}: Invalid {name} value {value} for route {net}", self.name);
        }
        Some(value.min(LSINFINITY))
    }

    // Hooks of the protocol

    /// Export of a route (`ospf_rt_notify`).
    ///
    /// Internal routers of an NSSA originate NSSA-LSAs, others external LSAs.
    /// Routes cannot be exported to a stub area.
    pub fn ospf_rt_notify(&mut self, core: &mut Core, n: &NetAddr, new: Option<&Rte>) {
        let Some(new) = new else { return self.withdraw_export(core, n) };
        let attrs = &new.attrs;
        let m1 = self.export_metric(n, attrs, OSPF_METRIC1, "ospf_metric1");
        let m2 = self.export_metric(n, attrs, OSPF_METRIC2, "ospf_metric2");
        let mut metric2 = m2.unwrap_or(10000);
        // Ensure monotonicity if both metrics are used.
        if m1.unwrap_or(0) > 0 && metric2 < LSINFINITY {
            metric2 += 1;
        }
        let ebit = m2.is_some() || m1.is_none();
        // A gateway which gets labels from us may not know the network.
        let is_usable = |nh: &&Nexthop| {
            !nh.gw.is_zero2() && !nh.gw.is_link_local() && nh.iface.is_some() && nh.labels.is_empty()
        };
        let nh = attrs.nexthop().filter(|_| attrs.dest == Rtd::Unicast).filter(is_usable);
        let export = Export {
            metric: if ebit { metric2 } else { m1.unwrap_or(0) },
            ebit,
            propagate: attrs.eattrs.get_int(OSPF_PROPAGATE, 1) & 1 != 0,
            tag: attrs.eattrs.get_int(OSPF_TAG, 0),
            gw: nh.map_or(IpAddr::NONE, |nh| nh.gw),
            gw_iface: nh.and_then(|nh| nh.iface.as_ref()).map_or(0, |i| i.index.get()),
        };
        if self.rt.has_new_ifaces {
            self.update_fwaddrs(core);
        }
        let slot = self.rt.get_or_insert(n);
        if let Some(r) = self.rt.routes.slot_mut(slot) {
            r.export = Some(export);
        }
        if !self.originate_export(core, slot) {
            log_err!("{}: Cannot find forwarding address for NSSA-LSA {n}", self.name);
        }
    }
    fn withdraw_export(&mut self, core: &mut Core, n: &NetAddr) {
        let Some(slot) = self.rt.routes.find_slot(n) else { return };
        if self.rt.routes.slot(slot).is_none_or(|r| r.export.is_none()) {
            return;
        }
        self.flush_export(core, slot, |_| true);
        let Some(r) = self.rt.routes.slot_mut(slot) else { return };
        r.export = None;
        // The exported route might have blocked translation from an NSSA, also to a range, or its
        // ID might be needed by another one.
        let is_range = r.is_aggregate;
        let oa = r.route.as_ref().filter(|n| n.is_nssa()).map(|n| n.oa);
        let is_translated = oa.and_then(|oa| self.areas.get(oa)).is_some_and(|a| a.rt.is_translating());
        if self.is_abr() && (is_translated || is_range) || self.rt.has_suppressed {
            self.schedule_rtcalc(core);
        }
    }

    /// Exported routes are going to be announced again.
    pub fn ospf_feed_begin(&mut self, _core: &mut Core) {
        self.change_mode(LsaMode::Export, LsaMode::ExportStale);
    }
    pub fn ospf_feed_end(&mut self, core: &mut Core) {
        self.flush_with_mode(core, LsaMode::ExportStale);
    }
}
