//! Update of the routing table of the core (`rt_sync`).

use super::compare::{OSPF_METRIC1, OSPF_METRIC2, OSPF_ROUTER_ID, OSPF_TAG};
use super::{Hop, Hops, OspfRoute, RouteKind, Via};
use crate::lsdb::LsaMode;
use crate::proto::OspfProto;
use crate::*;
use bird_core::fib::FibCursor;
use bird_core::log_rl;
use hashbrown::HashMap;

/// Next hops with their checked versions, so that each list shared by many routes
/// is processed once. Original lists are kept to have unique addresses.
type CheckedHops = HashMap<*const Hop, (Hops, Via)>;

impl OspfRoute {
    /// Would the route look the same in the table?
    fn is_same(&self, other: &OspfRoute) -> bool {
        let key = |r: &OspfRoute| (r.kind, r.metric1, r.metric2, r.tag, r.rid);
        key(self) == key(other) && self.via.equal(&other.via)
    }
    fn to_rta(&self, pref: u16) -> Rta {
        let mut a = Rta::new(self.kind.source(), Scope::Universe, Rtd::Unicast);
        a.pref = pref;
        a.nh = self.via.hops().iter().map(|h| h.nh.clone()).collect();
        a.eattrs.set_int(OSPF_METRIC1, 0, EaType::Int, self.metric1);
        if self.kind == RouteKind::Ext2 {
            a.eattrs.set_int(OSPF_METRIC2, 0, EaType::Int, self.metric2);
        }
        if !self.kind.is_internal() {
            a.eattrs.set_int(OSPF_TAG, 0, EaType::Int, self.tag);
        }
        a.eattrs.set_int(OSPF_ROUTER_ID, 0, EaType::RouterId, self.rid);
        a
    }
}

impl OspfProto {
    /// Announce differences from the last calculation, or everything when `reload` is
    /// set, and remove unused entries and LSAs.
    pub(super) fn sync_routes(&mut self, core: &mut Core, reload: bool) {
        ptrace!(self, core, D_EVENTS, "Starting routing table synchronization");
        let pref = core.protos[self.id].main_channel.map_or(0, |c| core.channels[c].preference);
        let mut checked = CheckedHops::new();
        let mut cursor = FibCursor::default();
        while let Some(slot) = self.rt.routes.next(&mut cursor) {
            self.sync_route(core, slot, pref, reload, &mut checked);
            if self.rt.routes.slot(slot).is_some_and(|r| !r.is_used()) {
                self.rt.release_id(slot, self.ospf2);
                self.rt.routes.remove_slot(slot);
            }
        }
        self.rt.routes.compact();
        self.flush_with_mode(core, LsaMode::RtCalcStale);
        if std::mem::take(&mut self.rt.has_released) && self.rt.has_suppressed {
            self.retry_suppressed(core);
        }
    }

    fn sync_route(&mut self, core: &mut Core, slot: u32, pref: u16, reload: bool, checked: &mut CheckedHops) {
        let Some(r) = self.rt.routes.slot_mut(slot) else { return };
        let mut new = r.route.take();
        // Configured stub networks are announced to others, but they are not routes.
        r.is_stubnet = new.as_ref().is_some_and(|n| matches!(n.via, Via::Nowhere));
        if r.is_stubnet {
            new = None;
        }
        if let Some(n) = &mut new {
            n.via = self.check_hops(core, &n.via, checked);
        }
        let new = new.filter(|n| !n.via.hops().is_empty());

        let Some(r) = self.rt.routes.slot_mut(slot) else { return };
        let is_changed = match (&new, &r.announced) {
            (Some(new), Some(old)) => reload || !new.is_same(old),
            (None, None) => false,
            _ => true,
        };
        r.route = new.clone();
        // Even an equal route is replaced to free old next hops.
        r.announced = new;
        if is_changed {
            let attrs = r.announced.as_ref().map(|n| n.to_rta(pref));
            core.rte_update_main(self.id, &r.net, attrs);
        }
    }

    /// Leave out next hops which are not neighbors. That happens when a router has an
    /// address outside of our network.
    fn check_hops(&mut self, core: &mut Core, via: &Via, checked: &mut CheckedHops) -> Via {
        let Via::Hops(hops) = via else { return via.clone() };
        if let Some((_, result)) = checked.get(&hops.as_ptr()) {
            return result.clone();
        }
        let list: Vec<Hop> = hops.iter().filter_map(|h| self.check_hop(core, h)).collect();
        let is_unchanged =
            list.len() == hops.len() && list.iter().zip(hops.iter()).all(|(a, b)| a.nh.equal(&b.nh));
        let result = match is_unchanged {
            true => via.clone(),
            false => Via::from_list(list, self.hop_limit()).unwrap_or_default(),
        };
        checked.insert(hops.as_ptr(), (hops.clone(), result.clone()));
        result
    }
    fn check_hop(&mut self, core: &mut Core, hop: &Hop) -> Option<Hop> {
        let nh = &hop.nh;
        if nh.gw.is_zero() {
            return Some(hop.clone());
        }
        let mut is_neighbor = |onlink| {
            let flags = if onlink { NeighFlags::ONLINK } else { NeighFlags::empty() };
            let n = core.neigh_find(self.id, nh.gw, nh.iface.as_ref(), flags);
            n.is_some_and(|n| n.scope.get() != Some(Scope::Host))
        };
        if is_neighbor(nh.onlink) {
            return Some(hop.clone());
        }
        // RFC 5838 2.5: a direct interface address of the neighbor may be from another
        // network.
        if !self.ospf2 && nh.gw.is_ip4() && is_neighbor(true) {
            return Some(Hop { nh: Nexthop { onlink: true, ..nh.clone() }, ifa: hop.ifa });
        }
        let iface = nh.iface.as_ref().map_or("?", |i| &i.name);
        log_rl!(&mut self.rt.log_nexthops, Warn, "{}: Invalid next hop {} on {iface}", self.name, nh.gw);
        None
    }
}
