//! Comparison of routes, RFC 4271 9.1.2, and other hooks of the routing table.
//!
//! Everything is computed from the attributes of a route and from [`SessionInfo`] of
//! its session, so it works for sessions which are down.

use crate::attrs::*;
use crate::proto::SessionInfo;
use bird_core::aspath;
use bird_core::prelude::*;
use bird_core::sets;
use std::cell::Ref;
use std::cmp::Ordering;
use std::fmt::Write;

/// Another route of the same neighboring AS is better, see [`recalculate`]
/// (`BGP_REF_SUPPRESSED`).
const SUPPRESSED: u8 = 1;

fn is_suppressed(r: &Rte) -> bool {
    r.pflags & SUPPRESSED != 0
}
/// Kept over a long restart of the neighbor, RFC 9494 (`rte_stale`).
fn is_stale(r: &Rte) -> bool {
    r.attrs.eattrs.get_data(bgp_ea(BA_COMMUNITY)).is_some_and(|c| sets::contains(c, COMM_LLGR_STALE))
}
fn is_resolvable(r: &Rte) -> bool {
    r.attrs.dest != Rtd::Unreachable
}

/// A route with data needed for comparison.
struct Candidate<'a> {
    rte: &'a Rte,
    attrs: &'a EaList,
    peer: Ref<'a, SessionInfo>,
}

impl<'a> Candidate<'a> {
    fn new(rte: &'a Rte) -> Option<Self> {
        Some(Candidate { rte, attrs: &rte.attrs.eattrs, peer: rte.src.info_ref()? })
    }
    fn local_pref(&self) -> u32 {
        self.attrs.get_int(bgp_ea(BA_LOCAL_PREF), self.peer.conf.default_local_pref)
    }
    fn aigp(&self) -> u64 {
        total_aigp(&self.rte.attrs).unwrap_or(AIGP_MAX)
    }
    fn path_length(&self) -> u32 {
        self.attrs.get_data(EA_AS_PATH).map_or(aspath::AS_PATH_MAXLEN as u32, |p| aspath::len(p))
    }
    fn origin(&self) -> u32 {
        self.attrs.get_int(bgp_ea(BA_ORIGIN), ORIGIN_INCOMPLETE)
    }
    /// The neighboring AS from which the route has come (`bgp_get_neighbor`).
    fn neighbor_as(&self) -> u32 {
        let first = self.attrs.get_data(EA_AS_PATH).and_then(|p| aspath::first_regular(p));
        // Without it, the route has originated in our AS.
        first.unwrap_or(match self.peer.conf.confederation {
            0 => self.peer.local_as,
            confederation => confederation,
        })
    }
    fn med(&self) -> u32 {
        self.attrs.get_int(bgp_ea(BA_MULTI_EXIT_DISC), self.peer.conf.default_med)
    }
    fn igp_metric(&self) -> u32 {
        if self.peer.conf.igp_metric {
            self.rte.attrs.igp_metric
        } else {
            0
        }
    }
    /// Router ID of the originator, RFC 4456 9.
    fn router_id(&self) -> u32 {
        self.attrs.get_int(bgp_ea(BA_ORIGINATOR_ID), self.peer.remote_id)
    }
    fn cluster_list_length(&self) -> usize {
        self.attrs.get_data(bgp_ea(BA_CLUSTER_LIST)).map_or(0, |l| l.len())
    }

    /// Criteria which have to be equal for routes used together, `Greater` when
    /// `self` is better.
    fn compare(&self, o: &Self) -> Ordering {
        let either = |f: fn(&SessionInfo) -> bool| f(&self.peer) || f(&o.peer);
        // Better are greater values here
        is_suppressed(o.rte)
            .cmp(&is_suppressed(self.rte))
            // Resolvability of the next hop, RFC 4271 9.1.2.1
            .then_with(|| is_resolvable(self.rte).cmp(&is_resolvable(o.rte)))
            .then_with(|| is_stale(o.rte).cmp(&is_stale(self.rte)))
            .then_with(|| self.local_pref().cmp(&o.local_pref()))
            // and lower ones from here.
            // RFC 7311 4.1
            .then_with(|| o.aigp().cmp(&self.aigp()))
            // RFC 4271 9.1.2.2 a)
            .then_with(|| match either(|p| p.conf.compare_path_lengths) {
                true => o.path_length().cmp(&self.path_length()),
                false => Ordering::Equal,
            })
            // b)
            .then_with(|| o.origin().cmp(&self.origin()))
            // c) This is not a linear order unless MED is always compared, see
            // `recalculate`.
            .then_with(|| match either(|p| p.conf.med_metric) || self.neighbor_as() == o.neighbor_as() {
                true => o.med().cmp(&self.med()),
                false => Ordering::Equal,
            })
            // d)
            .then_with(|| o.peer.is_interior.cmp(&self.peer.is_interior))
            // e)
            .then_with(|| o.igp_metric().cmp(&self.igp_metric()))
    }
    /// Remaining criteria which choose one route.
    fn break_tie(&self, old: &Self) -> bool {
        let (new_id, old_id) = (self.router_id(), old.router_id());
        // RFC 5004
        let prefer_older = self.peer.conf.prefer_older || old.peer.conf.prefer_older;
        if prefer_older && !self.peer.is_internal && new_id != old_id {
            return false;
        }
        // RFC 4271 9.1.2.2 f), RFC 4456 9, RFC 4271 9.1.2.2 g)
        let key = |c: &Self| (c.router_id(), c.cluster_list_length(), c.peer.remote_ip);
        key(self) < key(old)
    }
}

/// Is a new route better than an old one (`bgp_rte_better`)?
pub fn better(_: &Core, _: &NetAddr, new: &Rte, old: &Rte) -> bool {
    is_better(new, old)
}
fn is_better(new: &Rte, old: &Rte) -> bool {
    let (Some(new), Some(old)) = (Candidate::new(new), Candidate::new(old)) else { return false };
    match new.compare(&old) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => new.break_tie(&old),
    }
}

/// May two routes be used together as a multipath route (`bgp_rte_mergable`)?
pub fn mergable(_: &Core, a: &Rte, b: &Rte) -> bool {
    is_mergable(a, b)
}
fn is_mergable(a: &Rte, b: &Rte) -> bool {
    let (Some(a), Some(b)) = (Candidate::new(a), Candidate::new(b)) else { return false };
    a.compare(&b) == Ordering::Equal
}

/// Routes whose MED can be compared: the preference and the neighboring AS.
type MedGroup = (u16, u32);

/// `None` for a route which does not take part in the deterministic selection.
fn med_group(r: &Rte) -> Option<MedGroup> {
    let c = Candidate::new(r)?;
    if !c.peer.conf.deterministic_med {
        return None;
    }
    Some((r.attrs.pref, c.neighbor_as()))
}

/// Deterministic comparison of MED (`bgp_rte_recalculate`).
///
/// Selection according to RFC 4271 is not a linear order, because MED is compared
/// just between routes from the same neighboring AS. It has two levels: at first
/// the best route of each such group is chosen, and then the best one of them.
/// The first level is done here for the group of a changed route. All other
/// routes of the group than its best one and those mergable with it are marked as
/// suppressed, so they lose against all routes which are not. Routes of protocols
/// without this option are never suppressed.
///
/// Returns whether the best route has to be found again among all of them. The
/// table finds it itself when only `new` could replace the current one.
pub fn recalculate(
    _: &Core,
    net: &mut Net,
    new: Option<&Rte>,
    old: Option<&Rte>,
    old_best: Option<&Rte>,
) -> bool {
    // Invalid routes are the same as none.
    let new = new.filter(|r| r.is_valid());
    let new_group = new.and_then(med_group);
    let old_group = old.and_then(med_group);
    if new_group.is_none() && old_group.is_none() {
        return false;
    }
    let new_pos =
        new.and_then(|n| net.routes.iter().position(|r| r.id == n.id && Rc::ptr_eq(&r.src, &n.src)));
    if new_group.is_some() && old_group.is_some() && new_group != old_group {
        // These are two independent events. The first one may have removed the
        // best route from another group.
        let was_best = old.zip(old_best).is_some_and(|(o, b)| o.id == b.id);
        let is_forced = select_in_group(net, None, old, None, old_group);
        return select_in_group(net, new_pos, None, old_best, new_group) || is_forced || was_best;
    }
    select_in_group(net, new_pos, old, old_best, new_group.or(old_group))
}

fn select_in_group(
    net: &mut Net,
    new: Option<usize>,
    old: Option<&Rte>,
    old_best: Option<&Rte>,
    group: Option<MedGroup>,
) -> bool {
    if group.is_none() {
        return false;
    }
    let routes = &mut net.routes;
    let was_suppressed = old.is_some_and(is_suppressed);
    if let Some(i) = new {
        routes[i].pflags |= SUPPRESSED;
    }
    // A route which was not the best one is replaced by a worse one or removed.
    if let Some(old) = old.filter(|_| was_suppressed) {
        if !new.is_some_and(|i| is_better(&routes[i], old)) {
            return false;
        }
    }

    // Filtered routes may be anywhere in the list.
    let group_members: Vec<usize> =
        (0..routes.len()).filter(|&i| routes[i].is_valid() && med_group(&routes[i]) == group).collect();
    for &i in &group_members {
        routes[i].pflags |= SUPPRESSED;
    }
    let others = group_members.iter().copied().filter(|i| Some(*i) != new);
    let best = others.fold(new, |best, i| match best {
        Some(b) if !is_better(&routes[i], &routes[b]) => best,
        _ => Some(i),
    });
    let Some(best) = best else { return false };
    let chosen: Vec<usize> =
        group_members.into_iter().filter(|&i| i == best || is_mergable(&routes[best], &routes[i])).collect();
    routes[best].pflags &= !SUPPRESSED;
    for i in chosen {
        routes[i].pflags &= !SUPPRESSED;
    }

    if new == Some(best) {
        // The new route is a candidate for the best one. The comparison with the
        // previous one is not enough if that belongs to the same group, as it is
        // suppressed now.
        old_best.is_some_and(|b| med_group(b) == group)
    } else {
        // Another route becomes the best one of the group when `old` was it.
        !was_suppressed
    }
}

/// Routes of a neighbor which is restarting for a long time, RFC 9494
/// (`bgp_rte_modify_stale`).
pub fn modify(_: &Core, r: &Rte) -> Option<Rte> {
    let old = r.attrs.eattrs.find(bgp_ea(BA_COMMUNITY));
    let list = old.map_or(&[][..], |a| a.val.data());
    if sets::contains(list, COMM_NO_LLGR) {
        return None;
    }
    let mut r = r.clone();
    if !sets::contains(list, COMM_LLGR_STALE) {
        let flags = old.map_or(BAF_PARTIAL, |a| a.flags);
        let list = sets::add(&list.into(), COMM_LLGR_STALE);
        set_data(&mut r.attrs_mut().eattrs, BA_COMMUNITY, flags, list);
    }
    Some(r)
}

/// Metric of a route for protocols which export it (`bgp_rte_igp_metric`).
pub fn igp_metric(r: &Rte) -> u32 {
    total_aigp(&r.attrs).map_or(IGP_METRIC_UNKNOWN, |m| m.min(IGP_METRIC_UNKNOWN.into()) as u32)
}

/// Text in the first line of a route (`bgp_get_route_info`).
pub fn route_info(_: &Core, r: &Rte, out: &mut String) {
    let a = &r.attrs;
    let _ = write!(out, " ({}", a.pref);
    if is_suppressed(r) {
        out.push('-');
    }
    if is_stale(r) {
        out.push('s');
    }
    match (total_aigp(a), a.igp_metric) {
        (Some(m), _) if m < AIGP_MAX => {
            let _ = write!(out, "/{m}");
        }
        (_, 0) => {}
        _ if !is_resolvable(r) => out.push_str("/-"),
        (_, IGP_METRIC_UNKNOWN..) => out.push_str("/?"),
        (_, m) => {
            let _ = write!(out, "/{m}");
        }
    }
    out.push_str(") [");
    if let Some(asn) = a.eattrs.get_data(EA_AS_PATH).and_then(|p| aspath::last(p)) {
        let _ = write!(out, "AS{asn}");
    }
    if let Some(origin) = a.eattrs.find(bgp_ea(BA_ORIGIN)) {
        out.push(match origin.val.int() {
            0 => 'i',
            1 => 'e',
            _ => '?',
        });
    }
    out.push(']');
}
