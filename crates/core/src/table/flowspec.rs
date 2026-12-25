//! Validation of flow specifications against unicast routes (RFC 8955 and
//! RFC 9117) and its repetition after changes of these routes.

use super::{Rte, TableId};
use crate::aspath;
use crate::attrs::{ea_code, EaCode, Rta, Rtd, Rts};
use crate::proto::ProtoClassId;
use crate::trie::Trie;
use crate::Core;
use bird_lib::{NetAddr, NetType};
use std::rc::Rc;

const BGP_AS_PATH: EaCode = ea_code(ProtoClassId::Bgp, 0x02);
const BGP_ORIGINATOR_ID: EaCode = ea_code(ProtoClassId::Bgp, 0x09);

fn as_path(a: &Rta) -> &[u8] {
    a.eattrs.get_data(BGP_AS_PATH).map_or(&[], |p| p)
}
/// The neighboring AS, `None` when the path does not begin with a sequence.
fn first_asn(a: &Rta) -> Option<u32> {
    aspath::first_regular(as_path(a)).filter(|asn| *asn != 0)
}
/// ORIGINATOR_ID if present, otherwise the address of the BGP neighbor.
fn is_same_originator(a: &Rta, b: &Rta) -> bool {
    match (a.eattrs.get_int(BGP_ORIGINATOR_ID, 0), b.eattrs.get_int(BGP_ORIGINATOR_ID, 0)) {
        (0, 0) => a.from == b.from,
        (x, y) => x == y,
    }
}

impl Core {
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
            self.rt_unlock_table(src);
            self.rt_unlock_table(dst);
        }
    }
    /// The best route to a network has changed.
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

        // RFC 9117 4.1. A route originated in our AS
        if interior && aspath::len(as_path(a)) == 0 {
            return true;
        }

        let best =
            self.tables[tab_ip].route(&dst).and_then(|net| Some((net.addr.pxlen(), net.best()?.clone())));
        // Changes of these networks can change the result.
        let max_pxlen = if matches!(dst.net_type(), NetType::Ip4) { 32 } else { 128 };
        let min_pxlen = best.as_ref().map_or(0, |b| b.0);
        let trie = self.tables[tab_flow].flowspec_trie.get_or_insert_with(Trie::new);
        trie.add_prefix(&dst, min_pxlen, max_pxlen);

        // RFC 8955 6. b) The best matching unicast route has the same originator.
        let Some((_, best)) = best.filter(|(_, r)| r.attrs.source == Rts::Bgp) else { return false };
        if !is_same_originator(a, &best.attrs) {
            return false;
        }
        let Some(asn) = first_asn(&best.attrs) else { return false };
        // RFC 9117 4.2. For EBGP, it is from the same AS, too.
        if !interior && first_asn(a) != Some(asn) {
            return false;
        }
        // RFC 8955 6. c) More specific unicast routes are from the same AS.
        self.are_subnets_from(tab_ip, &dst, asn)
    }

    /// Whether valid routes to all networks inside `n` are BGP routes from the
    /// given neighboring AS.
    fn are_subnets_from(&self, t: TableId, n: &NetAddr, asn: u32) -> bool {
        let tab = &self.tables[t];
        let is_ok = |r: &Rte| r.attrs.source == Rts::Bgp && first_asn(&r.attrs) == Some(asn);
        let Some(trie) = &tab.trie else {
            // Slow, but BGP enables the trie in tables used for validation.
            let mut subnets = tab.fib.iter().filter(|net| net.addr.is_in(n));
            return subnets.all(|net| net.best().is_none_or(is_ok));
        };
        let mut walk = trie.walk(Some(n));
        while let Some(subnet) = trie.walk_next(&mut walk) {
            if !tab.find_valid(&subnet).and_then(|net| net.best()).is_none_or(is_ok) {
                return false;
            }
        }
        true
    }

    /// Attributes of a flowspec route after repeated validation, `None` when the
    /// result is the same as before (`rt_flowspec_update_rte`). Only the channel
    /// which received the route from a neighbor validates it.
    pub(crate) fn rt_flowspec_update_rte(&mut self, t: TableId, n: &NetAddr, r: &Rte) -> Option<Rc<Rta>> {
        if r.attrs.source != Rts::Bgp || r.sender_proto(self) != r.src.proto {
            return None;
        }
        let v = self.channels.get(r.sender(self))?.rt.flow_validation?;
        let is_valid = self.rt_flowspec_check(v.base_table, t, n, &r.attrs, v.interior);
        let dest = if is_valid { Rtd::None } else { Rtd::Unreachable };
        if dest == r.attrs.dest {
            return None;
        }
        let mut a = (*r.attrs).clone();
        a.dest = dest;
        Some(self.rta_lookup(Rc::new(a)))
    }
}
