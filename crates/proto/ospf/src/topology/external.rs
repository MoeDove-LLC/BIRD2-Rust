//! Summary, external and NSSA-LSAs: assignment of their IDs, origination for
//! calculated routes, and export of routes from the table.

use super::NewLsa;
use crate::body::*;
use crate::lsa::*;
use crate::lsdb::{LsaKey, LsaMode};
use crate::proto::{AreaId, OspfProto};
use crate::rt::{OSPF_METRIC1, OSPF_METRIC2, OSPF_TAG};
use crate::*;

/// Route exported to OSPF.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Export {
    metric: u32,
    /// The metric is of type 2.
    ebit: bool,
    tag: u32,
    /// Next hop which is reachable in OSPF, `NONE` when the router itself has to be
    /// used.
    fwaddr: IpAddr,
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
fn ids_for(net: &NetAddr) -> impl Iterator<Item = u32> {
    let first = net.prefix().to_ip4().0;
    let last = first | !mask_of(net.pxlen());
    // Zero for a default route and hosts
    let parent_bit =
        1u32.checked_shl(32 - net.pxlen().min(32) as u32).filter(|_| net.pxlen() != 32).unwrap_or(0);
    let is_plain = net.pxlen() == 0 || net.pxlen() >= 32 || first & parent_bit != 0;
    let best = if is_plain { [first, last] } else { [last, first] };
    let others = (1..MAX_ID_ATTEMPTS).map_while(move |i| Some(first + i).filter(|_| i < last - first));
    let count = if first == last { 1 } else { 2 };
    best.into_iter().take(count).chain(others)
}

impl OspfProto {
    /// ID for LSAs with a network (`ort_to_lsaid`). It belongs to the entry of the
    /// network in our routing table until that is removed.
    fn lsa_id_for(&mut self, core: &mut Core, net: &NetAddr) -> Option<u32> {
        let slot = self.rt.get_or_insert(net);
        if let Some(id) = self.rt.routes.slot(slot)?.lsa_id {
            return Some(id);
        }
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
        let own = |e: &lsdb::LsaEntry| e.lsa.rt == self.router_id && e.net.as_ref() == Some(net);
        let lsas: Vec<_> = self.lsdb.iter().filter(|(_, e)| own(e)).map(|(id, _)| id).collect();
        lsas.into_iter().for_each(|en| self.flush_lsa(core, en));
        self.rt.release_id(slot, self.ospf2);
        self.rt.assign_id(slot, id);
        self.originate_export(core, net);
        // Others are results of the calculation.
        self.schedule_rtcalc(core);
    }
    /// Some IDs were released, so try again LSAs which could not get any.
    pub(crate) fn retry_suppressed(&mut self, core: &mut Core) {
        self.rt.has_suppressed = false;
        let is_suppressed = |r: &&rt::Ort| r.export.is_some() && r.lsa_id.is_none();
        let nets: Vec<NetAddr> = self.rt.routes.iter().filter(is_suppressed).map(|r| r.net.clone()).collect();
        for net in &nets {
            self.originate_export(core, net);
        }
        self.schedule_rtcalc(core);
    }

    /// `ospf_originate_sum_net_lsa`
    pub(crate) fn originate_sum_net_lsa(&mut self, core: &mut Core, oa: AreaId, net: &NetAddr, metric: u32) {
        let Some(id) = self.lsa_id_for(core, net) else { return };
        let area = &self.areas[oa];
        let lsa = NewLsa {
            ty: LsaType::SUM_NET,
            mode: LsaMode::RtCalc,
            domain: area.id,
            id,
            opts: area.options as u8,
            net: Some(net.clone()),
            body: sum_net_body(net, metric, self.ospf2),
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
            net: None,
            body: sum_rt_body(asbr, self.ospf2),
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
        let Some(id) = self.lsa_id_for(core, &ext.net) else { return };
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
            net: Some(ext.net.clone()),
            body: ext.body(self.ospf2),
        };
        self.originate_lsa(core, lsa);
    }

    /// Routes are exported to the area when this is an internal router of an NSSA,
    /// otherwise to the whole autonomous system.
    fn export_area(&self) -> Option<AreaId> {
        match self.area_list[..] {
            [oa] if self.areas[oa].is_nssa() => Some(oa),
            _ => None,
        }
    }
    /// Originate an LSA for an exported route. Returns `false` when there is no
    /// forwarding address; it is repeated when one appears.
    fn originate_export(&mut self, core: &mut Core, net: &NetAddr) -> bool {
        let Some(e) = self.rt.routes.find(net).and_then(|r| r.export.clone()) else { return true };
        let oa = self.export_area();
        let mut fwaddr = e.fwaddr;
        // NSSA-LSAs with the P-bit must have a forwarding address.
        if oa.is_some() && fwaddr.is_zero2() {
            fwaddr = self.rt.surrogate_fwaddr;
            if fwaddr.is_zero2() {
                self.flush_export(core, net);
                return false;
            }
        }
        let ext = ExtLsa {
            net: net.clone(),
            fwaddr,
            metric: e.metric,
            ebit: e.ebit,
            tag: e.tag,
            propagate: oa.is_some(),
            downwards: self.vpn_pe,
            pxopts: 0,
        };
        self.originate_ext_lsa(core, oa, LsaMode::Export, &ext);
        true
    }
    /// `ospf_flush_ext_lsa`
    fn flush_export(&mut self, core: &mut Core, net: &NetAddr) {
        let Some(id) = self.rt.routes.find(net).and_then(|r| r.lsa_id) else { return };
        let (ty, domain) = match self.export_area() {
            Some(oa) => (LsaType::NSSA, self.areas[oa].id),
            None => (LsaType::EXT, 0),
        };
        if let Some(en) = self.lsdb.find_any(LsaKey { domain, ty, id, rt: self.router_id }) {
            if self.lsdb[en].net.as_ref() == Some(net) {
                self.flush_lsa(core, en);
            }
        }
    }
    /// Originate LSAs again when the address of this router in an NSSA has changed.
    pub(super) fn update_surrogate_fwaddr(&mut self, core: &mut Core) {
        let addr = self.export_area().map_or(IpAddr::NONE, |oa| self.find_surrogate_fwaddr(oa));
        if addr == self.rt.surrogate_fwaddr {
            return;
        }
        self.rt.surrogate_fwaddr = addr;
        let is_affected = |r: &&rt::Ort| r.export.as_ref().is_some_and(|e| e.fwaddr.is_zero2());
        let nets: Vec<NetAddr> = self.rt.routes.iter().filter(is_affected).map(|r| r.net.clone()).collect();
        for net in nets {
            self.originate_export(core, &net);
        }
    }

    /// Is the next hop in a network of an OSPF interface, so that others may use it
    /// directly?
    fn is_usable_fwaddr(&self, nh: &Nexthop) -> bool {
        if nh.gw.is_zero2() || nh.gw.is_link_local() {
            return false;
        }
        self.iface_list.iter().map(|i| &self.ifaces[*i]).any(|i| {
            let has_addr = || i.addr.as_ref().is_some_and(|a| a.prefix.contains(nh.gw));
            i.iface.is_some()
                && same_iface(i.iface.as_ref(), nh.iface.as_ref())
                && (!self.ospf2 || has_addr())
        })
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
        let nh = attrs.nexthop().filter(|nh| attrs.dest == Rtd::Unicast && self.is_usable_fwaddr(nh));
        let export = Export {
            metric: if ebit { metric2 } else { m1.unwrap_or(0) },
            ebit,
            tag: attrs.eattrs.get_int(OSPF_TAG, 0),
            fwaddr: nh.map_or(IpAddr::NONE, |nh| nh.gw),
        };
        self.update_surrogate_fwaddr(core);
        let slot = self.rt.get_or_insert(n);
        if let Some(r) = self.rt.routes.slot_mut(slot) {
            r.export = Some(export);
        }
        if !self.originate_export(core, n) {
            log_err!("{}: Cannot find forwarding address for NSSA-LSA {n}", self.name);
        }
    }
    fn withdraw_export(&mut self, core: &mut Core, n: &NetAddr) {
        if !self.rt.routes.find(n).is_some_and(|r| r.export.is_some()) {
            return;
        }
        self.flush_export(core, n);
        let Some(r) = self.rt.routes.find_mut(n) else { return };
        r.export = None;
        // The exported route might have blocked translation from an NSSA, or its ID
        // might be needed by another one.
        let oa = r.route.as_ref().filter(|n| n.is_nssa()).map(|n| n.oa);
        let is_translated = oa.and_then(|oa| self.areas.get(oa)).is_some_and(|a| a.rt.is_translating());
        if self.is_abr() && is_translated || self.rt.has_suppressed {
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
