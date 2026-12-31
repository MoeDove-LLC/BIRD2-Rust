//! From routes of the IGP to networks with SIDs, from the speaker to the tables, and labels of LDP.

use crate::options::{Entry, Hop, Route, RouteHop};
use crate::proto::Sr;
use bird_core::lib::ip::MPLS_NULL;
use bird_core::log_rl;
use bird_core::paths::{OwnAddresses, PathHop, Way};
use bird_core::prelude::*;

/// Router ID of the router to which a network inside of the area belongs, `ospf_router_id`.
const OSPF_ROUTER_ID: EaCode = ea_code(ProtoClassId::Ospf, 3);

impl Sr {
    /// Take account of changed interfaces and addresses.
    pub(crate) fn update_ifaces(&mut self, core: &mut Core) {
        let new = OwnAddresses::find(core);
        let old = std::mem::replace(&mut self.own, new);
        for a in self.own.differences(&old) {
            self.update_route(core, &NetAddr::host(a.into()));
        }
        self.update_loopback(core);
        self.update_iface_options(core);
    }
    /// Entries for packets which end here lead to the loopback.
    fn update_loopback(&mut self, core: &mut Core) {
        let has_sids = !self.conf().prefixes.is_empty();
        let new = self.tables.local(core).and_then(|a| a.nh[0].iface.clone());
        if self.loopback.as_ref().map(Rc::as_ptr) != new.as_ref().map(Rc::as_ptr) {
            if let Some(old) = std::mem::replace(&mut self.loopback, new) {
                core.mpls_use_iface(self.id, &old, false);
            }
            self.speaker.repeat();
        }
        // Packets for services on this router have more labels, and come from there again.
        if let Some(i) = &self.loopback {
            core.mpls_use_iface(self.id, i, has_sids);
        }
    }

    /// Tell the speaker about the present route to a network.
    pub(crate) fn update_route(&mut self, core: &Core, n: &NetAddr) {
        let route = if self.is_own_address(n) {
            Some(Route::Local)
        } else if self.recovery == Some(Btime::INFINITY) {
            self.held.insert(n.clone());
            return;
        } else {
            self.route_of(core, n)
        };
        self.speaker.set_route(n, route.as_ref());
    }
    /// Packets to our addresses are for us, whatever the IGP says about them.
    fn is_own_address(&self, n: &NetAddr) -> bool {
        matches!(n, NetAddr::Ip4 { .. }) && n.pxlen() == 32 && self.own.all.contains(&n.prefix().to_ip4())
    }
    fn route_of(&self, core: &Core, n: &NetAddr) -> Option<Route> {
        core.path_way(self.channels.igp, &self.own, n).map(|way| match way {
            Way::Local => Route::Local,
            Way::Via(r) => {
                // Others do not say whether the prefix belongs to the router itself.
                let is_inside = r.attrs.source == Rts::Ospf;
                let origin = r.attrs.eattrs.find(OSPF_ROUTER_ID).filter(|_| is_inside).map(|a| a.val.int());
                Route::Via {
                    hops: r.attrs.nh.iter().filter_map(route_hop).collect(),
                    metric: core.rt_get_igp_metric(n, r),
                    origin,
                }
            }
        })
    }

    // Tables

    /// The path to a router, for services which are resolved by it.
    pub(crate) fn put_path(
        &mut self,
        core: &mut Core,
        net: NetAddr,
        metric: u32,
        label: Option<u32>,
        hops: Vec<Hop>,
    ) {
        let attrs = self.tables.forward(core, hops.into_iter().map(path_hop)).map(|mut a| {
            if metric != IGP_METRIC_UNKNOWN {
                a.eattrs.set_int(EA_GEN_IGP_METRIC, 0, EaType::Int, metric);
            }
            if let Some(label) = label {
                a.eattrs.set_int(EA_MPLS_LABEL, 0, EaType::Int, label);
            }
            a
        });
        self.tables.put_path(core, net, attrs);
    }
    /// What to do with packets which have a label of ours. `None` ends the use of the label.
    pub(crate) fn put_entry(&mut self, core: &mut Core, label: u32, entry: Option<Entry>) {
        let Some(entry) = entry else {
            self.tables.put_entry(core, label, None);
            return self.ranges.free(core, label, self.speaker.options().label_rest);
        };
        let is_ours = self.ranges.lease(core, label);
        self.lacks_labels |= !is_ours;
        let attrs = match entry {
            // It may belong to somebody else.
            _ if !is_ours => None,
            Entry::Local => self.local_entry(core, label),
            Entry::Forward(hops) => self.tables.forward(core, hops.into_iter().map(path_hop)),
        };
        self.warn_about_label(core, label);
        self.tables.put_entry(core, label, attrs);
    }
    fn local_entry(&mut self, core: &Core, label: u32) -> Option<Rta> {
        let attrs = self.tables.local(core);
        if attrs.is_none() {
            let name = &core.protos[self.id].name;
            log_rl!(&mut self.log, Warn, "{name}: Packets with label {label} are lost, as no loopback is up");
        }
        attrs
    }
    /// Label routes of the configuration may have any label, and they are better than ours.
    fn warn_about_label(&mut self, core: &Core, label: u32) {
        let n = core.tables[core.channels[self.mpls].table].fib.find(&NetAddr::Mpls { label });
        let others = n.into_iter().flat_map(|n| n.valid()).map(|r| r.sender_proto(core));
        let Some(other) = others.into_iter().find(|p| *p != self.id) else { return };
        let (name, other) = (&core.protos[self.id].name, &core.protos[other].name);
        log_rl!(
            &mut self.log,
            Warn,
            "{name}: Label {label} has a route of {other} too, so one of them is not used"
        );
    }
}

fn route_hop(nh: &Nexthop) -> Option<RouteHop> {
    let iface = nh.iface.as_ref()?.index.get();
    Some(RouteHop { gateway: nh.gw, iface, weight: nh.weight, onlink: nh.onlink })
}
fn path_hop(h: Hop) -> PathHop {
    let RouteHop { gateway, iface, weight, onlink } = h.to;
    PathHop { gateway, iface, onlink, weight, label: h.label }
}

/// The label which LDP has for a next hop, [`MPLS_NULL`] for none on the packet. It is in the path of LDP, which has
/// to be in the same table as ours.
pub(crate) fn ldp_label(core: &Core, paths: TableId, n: &NetAddr, to: &RouteHop) -> Option<u32> {
    let routes = core.tables[paths].fib.find(n)?.valid().filter(|r| r.attrs.source == Rts::Ldp);
    let is_it =
        |nh: &&Nexthop| nh.gw == to.gateway && nh.iface.as_ref().is_some_and(|i| i.index.get() == to.iface);
    let hop = routes.flat_map(|r| &r.attrs.nh).find(is_it)?;
    Some(hop.labels.first().copied().unwrap_or(MPLS_NULL))
}
