//! What a node does with a packet, by its tables, as Linux would do it.

use super::walk::{FaultKind, SERVICE};
use super::{index_of, link_of, LinkId, Net, NodeId, LOOPBACK};
use bird_core::lib::{IpAddr, NetAddr, NetType};
use bird_core::prelude::{IfFlags, Iface, Nexthop, Rtd, Rte};
use std::rc::Rc;

/// Where a packet goes next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Hop {
    /// `None` when the node looks at the packet again, without its outer label
    pub link: Option<LinkId>,
    pub node: NodeId,
    pub labels: Vec<u32>,
}

/// IPv4 explicit null and IPv6 explicit null
const NULLS: [u32; 2] = [0, 2];

impl Net {
    pub(super) fn has_addr(&self, n: NodeId, a: IpAddr) -> bool {
        (LOOPBACK..index_of(self.links.len())).any(|i| self.iface_at(n, i).is_some_and(|i| has(&i, a)))
    }
    pub(super) fn has_addr_on(&self, n: NodeId, l: LinkId, a: IpAddr) -> bool {
        self.iface_at(n, index_of(l)).is_some_and(|i| has(&i, a))
    }
    fn iface_at(&self, n: NodeId, index: u32) -> Option<Rc<Iface>> {
        self.nodes[n].lab.core.if_find_by_index(index)
    }

    /// Equal ways of a packet with these labels from a node, none when it is for the node itself.
    /// `table` is looked at for the address instead of tables of the kernel.
    pub(super) fn next_hops(
        &self,
        n: NodeId,
        labels: &[u32],
        to: IpAddr,
        table: Option<&str>,
    ) -> Result<Vec<Hop>, FaultKind> {
        match labels {
            [SERVICE, ..] => Ok(vec![]),
            [null, rest @ ..] if NULLS.contains(null) => {
                Ok(vec![Hop { link: None, node: n, labels: rest.to_vec() }])
            }
            [label, rest @ ..] => {
                let net = NetAddr::Mpls { label: *label };
                let tables = self.nodes[n].lab.core.tables.iter().filter(|t| t.1.addr_type == NetType::Mpls);
                let route = tables.filter_map(|t| t.1.find_valid(&net)?.best()).next();
                self.ways(n, route.ok_or(FaultKind::UnknownLabel(*label))?, rest, to)
            }
            [] => self.next_hops_of_ip(n, to, table),
        }
    }
    fn next_hops_of_ip(&self, n: NodeId, to: IpAddr, table: Option<&str>) -> Result<Vec<Hop>, FaultKind> {
        if table.is_none() && self.has_addr(n, to) {
            return Ok(vec![]);
        }
        let name = table.unwrap_or(if to.is_ip4() { "master4" } else { "master6" });
        let mut tables = self.nodes[n].lab.core.tables.iter().filter(|t| t.1.name == name);
        let found = tables.find_map(|t| t.1.route(&NetAddr::host(to)));
        // Networks of interfaces are in the kernel without us.
        if table.is_none() {
            let connected =
                (0..self.links.len()).filter_map(|l| Some((self.connected_length(n, l, to)?, l))).max();
            if let Some((_, l)) = connected.filter(|c| found.is_none_or(|f| f.addr.pxlen() <= c.0)) {
                return Ok(vec![Hop { link: Some(l), node: self.neighbor(l, to)?, labels: vec![] }]);
            }
        }
        self.ways(n, found.and_then(|f| f.best()).ok_or(FaultKind::NoRoute)?, &[], to)
    }
    /// Length of the network of an interface which contains the address
    fn connected_length(&self, n: NodeId, l: LinkId, a: IpAddr) -> Option<u8> {
        let i = self.iface_at(n, index_of(l)).filter(|i| is_alive(i))?;
        let addrs = i.addrs.borrow();
        addrs.iter().filter(|x| x.prefix.contains(a)).map(|x| x.prefix.pxlen()).max()
    }

    /// Next hops of a route, for a packet with these labels below its own ones. Linux does not use
    /// those with a dead link when there are others.
    fn ways(&self, n: NodeId, route: &Rte, labels: &[u32], to: IpAddr) -> Result<Vec<Hop>, FaultKind> {
        if route.attrs.dest != Rtd::Unicast {
            return Err(FaultKind::Refused(route.attrs.dest.name()));
        }
        let alive = |nh: &&Nexthop| nh.iface.as_ref().is_some_and(|i| is_alive(i));
        let hops: Vec<_> = route.attrs.nh.iter().filter(alive).collect();
        if hops.is_empty() {
            return Err(FaultKind::LinkDown);
        }
        let hop = |nh: &Nexthop| {
            let index = nh.iface.as_ref().map_or(0, |i| i.index.get());
            let labels = nh.labels.iter().chain(labels).copied().collect();
            if index == LOOPBACK {
                return Ok(Hop { link: None, node: n, labels });
            }
            let l = link_of(index);
            Ok(Hop {
                link: Some(l),
                node: self.neighbor(l, if nh.gw.is_zero() { to } else { nh.gw })?,
                labels,
            })
        };
        hops.into_iter().map(hop).collect()
    }
    /// The member of a link with an address
    pub(super) fn neighbor(&self, l: LinkId, a: IpAddr) -> Result<NodeId, FaultKind> {
        let link = &self.links[l];
        if link.is_cut || link.quality.loss == 100 {
            return Err(FaultKind::LinkDown);
        }
        link.members.iter().copied().find(|n| self.has_addr_on(*n, l, a)).ok_or(FaultKind::NoNeighbor(a))
    }
}

fn is_alive(i: &Iface) -> bool {
    i.has(IfFlags::UP | IfFlags::LINK_UP)
}
fn has(i: &Iface, a: IpAddr) -> bool {
    i.addrs.borrow().iter().any(|x| x.ip == a)
}
