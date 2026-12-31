//! From routes of the IGP to classes, and from the speaker to the tables.

use crate::database::{Route, RouteHop};
use crate::options::{Entry, Hop};
use crate::proto::Ldp;
use bird_core::prelude::*;
use std::collections::BTreeSet;

/// Warn when so many per cent of the range of labels are used, and again after it was less than the second one.
const FEW_LEFT: u64 = 90;
const ENOUGH_LEFT: u64 = 80;

/// IPv4 addresses of this router outside of VRFs.
#[derive(Default)]
pub(crate) struct OwnAddresses {
    /// Neighbors hear about them, as they are next hops of their routes.
    pub all: BTreeSet<Ip4>,
    /// Those of loopbacks, which always have labels: they are the ends of paths.
    pub loopback: BTreeSet<Ip4>,
    /// Packets for us go there when their label is taken off.
    pub device: Option<Rc<Iface>>,
}

/// Labels are common to the whole router, so customers in VRFs have nothing to do with them.
pub(crate) fn is_in_vrf(i: &Iface) -> bool {
    i.has(IfFlags::VRF) || i.master.borrow().as_ref().is_some_and(|m| m.has(IfFlags::VRF))
}
fn addresses(i: &Iface) -> Vec<Ip4> {
    let addrs = i.addrs.borrow();
    addrs.iter().filter(|a| a.ip.is_ip4() && a.scope > Scope::Host).map(|a| a.ip.to_ip4()).collect()
}
/// Is it an address of any interface, whatever its state is?
pub(crate) fn has_address(core: &Core, a: Ip4) -> bool {
    let has = |i: &&Rc<Iface>| !i.has(IfFlags::SHUTDOWN) && !is_in_vrf(i) && addresses(i).contains(&a);
    core.ifaces.list.iter().any(|i| has(&i))
}

impl OwnAddresses {
    pub fn find(core: &Core) -> OwnAddresses {
        let mut own = OwnAddresses::default();
        for i in core.ifaces.list.iter().filter(|i| i.is_up() && !is_in_vrf(i)) {
            let list = addresses(i);
            if i.has(IfFlags::LOOPBACK) {
                own.loopback.extend(&list);
                own.device.get_or_insert_with(|| i.clone());
            }
            own.all.extend(list);
        }
        own
    }
}

impl Ldp {
    /// Tell the speaker and neighbors about addresses which are new or gone.
    pub(crate) fn update_addresses(&mut self, core: &Core) {
        let new = OwnAddresses::find(core);
        let old = std::mem::replace(&mut self.own, new);
        // An address may have moved from one interface to another.
        let mut changed: BTreeSet<Ip4> = &self.own.all ^ &old.all;
        changed.extend(&self.own.loopback ^ &old.loopback);
        for a in changed {
            self.speaker.set_address(a, self.own.all.contains(&a));
            self.update_route(core, &NetAddr::host(a.into()));
        }
    }

    /// Tell the speaker about the present route to a network.
    pub(crate) fn update_route(&mut self, core: &Core, n: &NetAddr) {
        let route = self.route_of(core, n);
        self.speaker.set_route(n, route.as_ref());
    }
    /// The route of a network which should have a label.
    fn route_of(&self, core: &Core, n: &NetAddr) -> Option<Route> {
        let host = (n.pxlen() == n.prefix().max_pxlen()).then(|| n.prefix().to_ip4());
        if host.is_some_and(|a| self.own.loopback.contains(&a)) {
            return Some(Route::Local);
        }
        let r = core.rt_best_exported(self.channels.igp, n)?;
        if !r.attrs.is_reachable() {
            return None;
        }
        // Behind a next hop without an address there is no other router.
        let is_direct = r.attrs.nh.iter().any(|nh| nh.gw.is_zero2());
        if is_direct || host.is_some_and(|a| self.own.all.contains(&a)) {
            return Some(Route::Local);
        }
        let hop = |nh: &Nexthop| {
            let iface = nh.iface.as_ref()?.index.get();
            Some(RouteHop { gateway: nh.gw, iface, weight: nh.weight, onlink: nh.onlink })
        };
        let hops = r.attrs.nh.iter().filter_map(hop).collect();
        Some(Route::Via { hops, metric: core.rt_get_igp_metric(n, r) })
    }

    // Tables

    /// The path to a router, for services which are resolved by it.
    pub(crate) fn put_path(
        &mut self,
        core: &mut Core,
        net: NetAddr,
        metric: u32,
        label: Option<u32>,
        hops: &[Hop],
    ) {
        let attrs = attributes(core, hops).map(|mut a| {
            if metric != IGP_METRIC_UNKNOWN {
                a.eattrs.set_int(EA_GEN_IGP_METRIC, 0, EaType::Int, metric);
            }
            if let Some(label) = label {
                a.eattrs.set_int(EA_MPLS_LABEL, 0, EaType::Int, label);
            }
            a
        });
        self.put(core, self.channels.paths, net, attrs);
    }
    /// What to do with packets which have a label of ours.
    pub(crate) fn put_entry(&mut self, core: &mut Core, label: u32, entry: Option<Entry>) {
        let attrs = match entry {
            None => None,
            Some(Entry::Forward(hops)) => attributes(core, &hops),
            Some(Entry::Local) => self.own.device.clone().map(|lo| Rta {
                nh: Nexthops::from_iter([Nexthop { iface: Some(lo), ..Nexthop::default() }]),
                ..Rta::new(Rts::Ldp, Scope::Universe, Rtd::Unicast)
            }),
        };
        self.put(core, self.mpls, NetAddr::Mpls { label }, attrs);
    }
    fn put(&mut self, core: &mut Core, ch: ChannelId, net: NetAddr, attrs: Option<Rta>) {
        let Some(src) = core.protos[self.id].main_source.clone() else { return };
        self.tables_changed = true;
        let pref = core.channels[ch].preference;
        core.rte_update_later(ch, net, attrs.map(|a| Rte::new(Rta { pref, ..a }, &src)), src);
    }
    /// Entries have to be in the kernel before neighbors hear about their labels, as they begin to use them at
    /// once.
    pub(crate) fn finish_entries(&mut self, core: &mut Core) {
        if std::mem::take(&mut self.tables_changed) {
            core.run_announcements();
            core.krt_flush();
        }
    }

    /// Tell the administrator in time that there will be no labels for new networks.
    pub(crate) fn check_labels(&mut self, core: &Core) {
        if !std::mem::take(&mut self.labels_changed) {
            return;
        }
        let usage = self.range.and_then(|r| core.mpls_range_usage(self.mpls, r));
        let Some((used, size)) = usage else { return };
        let is_above = |percent: u64| u64::from(used) * 100 >= u64::from(size) * percent;
        if is_above(FEW_LEFT) && !self.is_short {
            log_warn!(
                "{}: {used} of {size} labels are used, define a longer 'label range' in the MPLS domain",
                self.name(core)
            );
        }
        self.is_short = is_above(if self.is_short { ENOUGH_LEFT } else { FEW_LEFT });
    }
    /// Are there labels in our range which nobody has, whether the kernel accepts them or not?
    pub(crate) fn has_free_labels(&self, core: &Core) -> bool {
        let usage = self.range.and_then(|r| core.mpls_range_usage(self.mpls, r));
        usage.is_some_and(|(used, size)| used < size)
    }
}

/// Attributes of a route to these next hops, `None` when their interfaces are gone.
fn attributes(core: &Core, hops: &[Hop]) -> Option<Rta> {
    let nexthop = |h: &Hop| {
        Some(Nexthop {
            gw: h.to.gateway,
            iface: Some(core.if_find_by_index(h.to.iface)?),
            onlink: h.to.onlink,
            weight: h.to.weight,
            labels: h.label.into_iter().collect(),
            ..Nexthop::default()
        })
    };
    let nh = nexthops_of(hops.iter().filter_map(nexthop));
    let dest = Rtd::Unicast;
    (!nh.is_empty()).then(|| Rta { nh, ..Rta::new(Rts::Ldp, Scope::Universe, dest) })
}
