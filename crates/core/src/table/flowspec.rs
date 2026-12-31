//! Validation of flow specifications against unicast routes (RFC 8955 and
//! RFC 9117) and its repetition after changes of these routes.

use super::{groups_of, Net, Routes, Rte, TableId};
use crate::aspath;
use crate::attrs::{ea_code, EaCode, EaType, Rta, Rts, EA_FLOW_FIRST_AS, EA_FLOW_LOCAL, EA_FLOW_ORIGINATOR};
use crate::proto::ProtoClassId;
use crate::trie::Trie;
use crate::Core;
use bird_lib::{Ip4, IpAddr, NetAddr, NetType};
use std::borrow::Cow;

const BGP_AS_PATH: EaCode = ea_code(ProtoClassId::Bgp, 0x02);
const BGP_ORIGINATOR_ID: EaCode = ea_code(ProtoClassId::Bgp, 0x09);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Path {
    Local,
    Neighbor(u32),
    Unknown,
}

impl Path {
    fn from_as(asn: u32) -> Self {
        if asn == 0 {
            Self::Unknown
        } else {
            Self::Neighbor(asn)
        }
    }

    /// A missing attribute, an AS_SET and multiple confederation segments
    /// do not prove local origination (RFC 9117 sections 1 and 4.1).
    fn received(a: &Rta) -> Self {
        if let Some(e) = a.eattrs.find(EA_FLOW_FIRST_AS) {
            return Self::from_as(e.val.int());
        }
        if a.eattrs.find(EA_FLOW_LOCAL).is_some() {
            return Self::Local;
        }
        let Some(path) = a.eattrs.get_data(BGP_AS_PATH) else { return Self::Unknown };
        let mut segments = aspath::segments(path);
        let confed = |(ty, _)| matches!(ty, aspath::AS_PATH_CONFED_SEQUENCE | aspath::AS_PATH_CONFED_SET);
        if path.is_empty() || segments.next().is_some_and(confed) && segments.next().is_none() {
            return Self::Local;
        }
        aspath::first_regular(path).map_or(Self::Unknown, Self::from_as)
    }
}

/// Resolve the originator independently on each side, including a direct
/// IPv4 peer whose address is the other route's ORIGINATOR_ID.
fn originator(a: &Rta) -> IpAddr {
    if let Some(e) = a.eattrs.find(EA_FLOW_ORIGINATOR) {
        return e.val.ip();
    }
    a.eattrs.find(BGP_ORIGINATOR_ID).map_or(a.from, |e| Ip4(e.val.int()).into())
}

impl Rta {
    /// The first write by policy must not erase the evidence needed for
    /// later validation, including in tables reached through a pipe.
    pub(crate) fn preserve_flow_attr(&mut self, code: EaCode) {
        match code {
            BGP_AS_PATH if self.source == Rts::Bgp => {
                // Store only a scalar, even for a long or rewritten path.
                let (key, value) = match Path::received(self) {
                    Path::Local => (EA_FLOW_LOCAL, 1),
                    Path::Neighbor(asn) => (EA_FLOW_FIRST_AS, asn),
                    Path::Unknown => (EA_FLOW_FIRST_AS, 0),
                };
                self.eattrs.set_int(key, 0, EaType::Int, value);
            }
            BGP_ORIGINATOR_ID => self.preserve_flow_originator(),
            _ => {}
        }
    }

    pub(crate) fn preserve_flow_originator(&mut self) {
        if self.source == Rts::Bgp && self.eattrs.find(EA_FLOW_ORIGINATOR).is_none() {
            let ip = originator(self);
            self.eattrs.set_data(EA_FLOW_ORIGINATOR, 0, EaType::IpAddress, &ip.octets());
        }
    }
}

fn unicast(r: &Rte, afi: u16) -> bool {
    match r.src.bgp_family() {
        Some(family) => family == (afi, 1),
        None => r.src.class.id != ProtoClassId::Bgp,
    }
}

impl Core {
    fn neighboring_as(&self, r: &Rte) -> Option<u32> {
        if r.attrs.source != Rts::Bgp {
            return None;
        }
        match Path::received(&r.attrs) {
            Path::Neighbor(asn) => Some(asn),
            Path::Local => {
                let own = self.protos.get(r.src.proto)?.own_as;
                (own.is_interior && own.asn != 0).then_some(own.asn)
            }
            Path::Unknown => None,
        }
    }

    /// A mixed table can have a different winner among unicast routes.
    /// Recompute group selection on that subset, without changing the table.
    fn best_unicast(&self, net: &Net, afi: u16, sorted: bool) -> Option<Rte> {
        if net.valid().all(|r| unicast(r, afi)) {
            return net.best().cloned();
        }
        let routes = net.valid().filter(|r| unicast(r, afi));
        if sorted {
            // The incumbent may have kept its position only against a non-unicast challenger.
            return self.best_in_subset(&net.addr, routes, Cow::Borrowed, net.best()).cloned();
        }
        let mut routes: Routes = routes.cloned().collect();
        let groups = routes.iter().find_map(groups_of);
        if let Some(groups) = groups.filter(|_| routes.len() > 1) {
            (groups.select)(&mut routes, None);
        }
        self.elect_best(&net.addr, &mut routes, net.best());
        routes.take_first()
    }

    /// Revalidate flowspec routes of `dst` after changes of `src`.
    pub fn rt_flowspec_link(&mut self, src: TableId, dst: TableId) {
        if let Some(l) = self.tables[src].flowspec_links.iter_mut().find(|l| l.0 == dst) {
            l.1 += 1;
            return;
        }
        self.tables[src].flowspec_links.push((dst, 1));
        self.rt_lock_table(src);
        self.rt_lock_table(dst);
    }
    pub fn rt_flowspec_unlink(&mut self, src: TableId, dst: TableId) {
        let links = &mut self.tables[src].flowspec_links;
        let Some(i) = links.iter().position(|l| l.0 == dst) else { return };
        links[i].1 -= 1;
        if links[i].1 == 0 {
            links.remove(i);
            if links.is_empty() && !self.tables[src].config.opts.borrow().needs_trie() {
                self.tables[src].use_trie(false);
            }
            self.rt_unlock_table(src);
            self.rt_unlock_table(dst);
        }
    }
    /// A unicast route, possibly a backup, has changed.
    pub(super) fn rt_flowspec_notify(&mut self, src: TableId, n: &NetAddr) {
        for i in 0..self.tables[src].flowspec_links.len() {
            let dst = self.tables[src].flowspec_links[i].0;
            let Some(tab) = self.tables.get(dst).filter(|t| !t.nhu.scheduled) else { continue };
            if tab.flowspec_trie.as_ref().is_some_and(|trie| trie.match_net(n)) {
                self.rt_schedule_nhu(dst);
            }
        }
    }

    /// Validate a flowspec route from the table `tab_flow` or going there against
    /// unicast routes of `tab_ip` (`rt_flowspec_check`). `interior` tells that the
    /// neighbor is in the same AS or confederation.
    pub fn rt_flowspec_check(
        &mut self,
        tab_ip: TableId,
        tab_flow: TableId,
        n: &NetAddr,
        a: &Rta,
        interior: bool,
    ) -> bool {
        // RFC 8955 6. a) There has to be a destination prefix, with zero offset
        // for IPv6 (RFC 8956 5.).
        let (NetAddr::Flow4(flow) | NetAddr::Flow6(flow)) = n else { return false };
        let Some(dst) = flow.dst_net() else { return false };

        let (afi, max_pxlen) = if dst.net_type() == NetType::Ip4 { (1, 32) } else { (2, 128) };
        let tab = &self.tables[tab_ip];
        let best = tab.longest_match(&dst, |net| {
            self.best_unicast(net, afi, tab.sorted).map(|r| (net.addr.pxlen(), r))
        });
        // Watch for the first covering route even when validation fails.
        let min_pxlen = best.as_ref().map_or(0, |b| b.0);
        let trie = self.tables[tab_flow].flowspec_trie.get_or_insert_with(Trie::new);
        trie.add_prefix(&dst, min_pxlen, max_pxlen);

        // RFC 9117 4.1 replaces only condition b. Coverage and c still apply.
        let Some((_, best)) = best.filter(|(_, r)| r.attrs.source == Rts::Bgp) else { return false };
        let path = Path::received(a);
        if !(interior && path == Path::Local) && originator(a) != originator(&best.attrs) {
            return false;
        }
        // RFC 9117 4.2 compares the received leftmost AS on both paths.
        // An internal route's own AS is useful only for the subnet check.
        let asn = match (interior, path) {
            (true, _) => self.neighboring_as(&best),
            (false, Path::Neighbor(first)) if path == Path::received(&best.attrs) => Some(first),
            _ => return false,
        };
        self.are_subnets_from(tab_ip, &dst, afi, asn)
    }

    /// RFC 8955 6 c: every eligible, strictly more-specific unicast path
    /// must come from the same neighboring AS, including backup paths.
    fn are_subnets_from(&self, t: TableId, n: &NetAddr, afi: u16, asn: Option<u32>) -> bool {
        let tab = &self.tables[t];
        let is_ok = |net: &Net| {
            net.addr.pxlen() <= n.pxlen()
                || net
                    .valid()
                    .filter(|r| unicast(r, afi))
                    .all(|r| asn.is_some() && self.neighboring_as(r) == asn)
        };
        let Some(trie) = &tab.trie else {
            return tab.fib.iter().filter(|net| net.addr.is_in(n)).all(is_ok);
        };
        let mut walk = trie.walk(Some(n));
        while let Some(subnet) = trie.walk_next(&mut walk) {
            if !tab.fib.find(&subnet).is_none_or(is_ok) {
                return false;
            }
        }
        true
    }

    /// Only the channel which received the rule from its neighbor validates it.
    /// This affects route eligibility, independently of the policy's destination.
    pub(crate) fn rt_flowspec_invalid(&mut self, t: TableId, n: &NetAddr, r: &Rte) -> bool {
        if r.attrs.source != Rts::Bgp || r.sender_proto(self) != r.src.proto {
            return false;
        }
        let Some(v) = self.channels.get(r.sender(self)).and_then(|c| c.rt.flow_validation) else {
            return false;
        };
        !self.rt_flowspec_check(v.base_table, t, n, &r.attrs, v.interior)
    }
}
