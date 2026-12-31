//! Between the speaker and the tables: which way the IGP knows, labels, paths to egress routers, and entries for
//! packets with our labels.

use crate::follow::NextHop;
use crate::options::{Entry, Hop, NextHops, Outside, TunnelHop};
use crate::packet::{Prefix, Sender, Session};
use crate::proto::Rsvp;
use crate::sockets::Link;
use bird_core::paths::{path_attributes, PathHop, PathTables, RouteHop};
use bird_core::prelude::*;
use std::collections::BTreeMap;

/// A label of ours for a path rests like those of LSPs, for neighbors of BGP which have it.
const LABEL_REST: Btime = Btime::secs(30);

/// Answers questions of the speaker.
pub(crate) struct Routes<'a> {
    pub core: &'a mut Core,
    pub tables: &'a mut PathTables,
    pub links: &'a BTreeMap<u32, Link>,
    /// The channel which follows the IGP
    pub igp: ChannelId,
}
impl Outside for Routes<'_> {
    fn new_label(&mut self) -> Option<u32> {
        self.tables.new_label(self.core)
    }
    fn neighbors(&mut self, to: Prefix) -> NextHops {
        neighbors(self.links, to)
    }
    fn ways(&mut self, to: Prefix) -> NextHops {
        ways(self.core, self.links, self.igp, to)
    }
}

/// Addresses of links are the only ones of other routers which are known here.
fn neighbors(links: &BTreeMap<u32, Link>, to: Prefix) -> NextHops {
    let address = to.address;
    let links = links.iter().filter(|(_, l)| to == Prefix::host(address) && l.has_neighbor(address));
    links.map(|(iface, _)| NextHop { iface: *iface, address }).collect()
}
fn ways(core: &Core, links: &BTreeMap<u32, Link>, igp: ChannelId, to: Prefix) -> NextHops {
    let direct = neighbors(links, to);
    if !direct.is_empty() {
        return direct;
    }
    let host = (to == Prefix::host(to.address)).then_some(to.address);
    let Some((_, r)) = core.rt_way_exported(igp, &net_of(to)) else { return direct };
    let hop = |nh: &Nexthop| {
        // Without a gateway, the address is on the link.
        let address = if nh.gw.is_zero2() { host? } else { nh.gw.to_ip4() };
        Some(NextHop { iface: nh.iface.as_ref()?.index.get(), address })
    };
    let ip4 = r.attrs.nh.iter().filter(|nh| nh.gw.is_zero2() || nh.gw.is_ip4());
    ip4.filter_map(hop).collect()
}
fn net_of(p: Prefix) -> NetAddr {
    NetAddr::ip4(p.address, p.len)
}

/// What a label of ours is for.
pub(crate) enum LabelUse {
    Lsp(Session, Sender),
    /// The path to an egress router
    Path(Ip4),
}

/// The path to an egress router.
pub(crate) struct Path {
    hops: Vec<TunnelHop>,
    /// Our label for it, which others may announce as that of the router. None when there was no free one.
    pub label: Option<u32>,
}

impl Rsvp {
    /// Why this router has no next router for addresses in this network, in words for users. `None` when it has one.
    pub(crate) fn why_no_way(&self, core: &Core, to: Prefix) -> Option<String> {
        let igp = self.channels.igp;
        let hops = ways(core, &self.links, igp, to);
        let name = |h: &NextHop| core.if_find_by_index(h.iface).map_or("?".into(), |i| i.name.clone());
        let is_link = |h: &&NextHop| self.links.contains_key(&h.iface);
        if hops.iter().filter(is_link).any(|h| !self.speaker.is_down(h)) {
            return None;
        }
        Some(match (hops.iter().find(is_link), hops.first()) {
            (Some(h), _) => format!("router {} on {} is down", h.address, name(h)),
            (None, Some(h)) => {
                format!("the way leads over {}, which is not an interface of {}", name(h), self.name(core))
            }
            (None, None) => core.rt_why_no_way(igp, &net_of(to), self.conf().igp.as_deref()),
        })
    }

    fn hop(&self, h: &Hop, weight: u8) -> PathHop {
        let NextHop { iface, address } = h.to;
        // The address of an unnumbered link belongs to another one.
        let onlink = !self.links.get(&iface).is_some_and(|l| l.has_neighbor(address));
        PathHop { to: RouteHop { gateway: address.into(), iface, weight, onlink }, label: h.label }
    }

    /// The tunnels to an egress router have changed.
    pub(crate) fn set_path(&mut self, core: &mut Core, to: Ip4, hops: Vec<TunnelHop>) {
        let label = self.paths.remove(&to).and_then(|p| p.label);
        if hops.is_empty() {
            self.tables.put_path(core, NetAddr::host(to.into()), None);
            if let Some(l) = label {
                self.tables.put_entry(core, l, None);
                self.tables.free_label(core, l, LABEL_REST);
                self.labels.remove(&l);
            }
            return;
        }
        self.paths.insert(to, Path { hops, label });
        self.put_path(core, to);
    }
    /// The kernel accepts more labels now. Paths for which there was none get one.
    pub(crate) fn give_missing_labels(&mut self, core: &mut Core) {
        let lacking = self.paths.iter().filter(|(_, p)| p.label.is_none()).map(|(to, _)| *to);
        for to in lacking.collect::<Vec<_>>() {
            self.put_path(core, to);
        }
    }
    /// Put the path to an egress router into the table of paths, for services which are resolved by it, and
    /// our label for it into the MPLS table.
    pub(crate) fn put_path(&mut self, core: &mut Core, to: Ip4) {
        let Some(p) = self.paths.get_mut(&to) else { return };
        if p.label.is_none() {
            p.label = self.tables.new_label(core);
            self.labels.extend(p.label.map(|l| (l, LabelUse::Path(to))));
        }
        let Some(p) = self.paths.get(&to) else { return };
        let net = NetAddr::host(to.into());
        let attrs = self.tables.forward(core, p.hops.iter().map(|h| self.hop(&h.hop, h.weight)));
        let label = p.label;
        if let Some(label) = label {
            self.tables.put_entry(core, label, attrs.clone());
        }
        let attrs = attrs.map(|a| {
            let way = core.rt_way_exported(self.channels.igp, &net);
            let metric = way.map_or(IGP_METRIC_UNKNOWN, |(n, r)| core.rt_get_igp_metric(n, r));
            let mut a = path_attributes(a, metric, label);
            // The next interface of this router limits packets anyway.
            let is_known = |h: &&TunnelHop| self.links.get(&h.hop.to.iface).is_some_and(|l| h.mtu < l.mtu);
            if let Some(mtu) = p.hops.iter().filter(is_known).map(|h| h.mtu).min() {
                a.eattrs.set_int(EA_KRT_MTU, 0, EaType::Int, mtu);
            }
            a
        });
        self.tables.put_path(core, net, attrs);
    }

    /// What to do with packets which have a label of ours.
    pub(crate) fn set_entry(&mut self, core: &mut Core, label: u32, lsp: LabelUse, entry: Option<Entry>) {
        let attrs = match &entry {
            None => None,
            Some(Entry::Forward(h)) => self.tables.forward(core, [self.hop(h, 0)]),
            Some(Entry::Local) => self.tables.local(core),
        };
        match entry {
            Some(_) => self.labels.insert(label, lsp),
            None => self.labels.remove(&label),
        };
        self.tables.put_entry(core, label, attrs);
    }

    /// Put everything into the tables again.
    pub(crate) fn repeat_routes(&mut self, core: &mut Core) {
        for to in self.paths.keys().copied().collect::<Vec<_>>() {
            self.put_path(core, to);
        }
        self.speaker.repeat_entries();
    }

    /// The route of a network has changed in the table of the IGP.
    pub(crate) fn route_changed(&mut self, core: &Core, n: &NetAddr) {
        let net = Prefix::new(n.prefix().to_ip4(), n.pxlen());
        self.speaker.routes_changed(core.now(), net);
        let last = Ip4(net.address.0 | !Ip4::mkmask(net.len).0);
        self.new_metrics.extend(self.paths.range(net.address..=last).map(|(to, _)| *to));
    }
}
