//! Comparison of routes, RFC 4271 9.1.2, and other hooks of the routing table.
//!
//! Everything is computed from the attributes of a route and from [`SessionInfo`] of
//! its session, so it works for sessions which are down.

use crate::attrs::*;
use crate::proto::SessionInfo;
use bird_core::aspath;
use bird_core::prelude::*;
use bird_core::sets;
use smallvec::SmallVec;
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

/// The neighboring AS from which a route has come (`bgp_get_neighbor`).
fn neighbor_as(path: Option<&Adata>, peer: &SessionInfo) -> u32 {
    // Without it, the route has originated in our AS.
    path.and_then(|p| aspath::first_regular(p)).unwrap_or(match peer.conf.confederation {
        0 => peer.local_as,
        confederation => confederation,
    })
}

/// A route with data needed for comparison. They are found in one pass through its
/// attributes, as networks may have many routes and all of them are compared.
struct Candidate<'a> {
    rte: &'a Rte,
    peer: Ref<'a, SessionInfo>,
    is_suppressed: bool,
    is_stale: bool,
    local_pref: u32,
    has_aigp: bool,
    path: Option<&'a Adata>,
    origin: u32,
    med: u32,
    /// Router ID of the originator, RFC 4456 9.
    router_id: u32,
    cluster_list_length: usize,
}

impl<'a> Candidate<'a> {
    fn new(rte: &'a Rte) -> Option<Self> {
        const ORIGIN: EaCode = bgp_ea(BA_ORIGIN);
        const MED: EaCode = bgp_ea(BA_MULTI_EXIT_DISC);
        const LOCAL_PREF: EaCode = bgp_ea(BA_LOCAL_PREF);
        const COMMUNITY: EaCode = bgp_ea(BA_COMMUNITY);
        const ORIGINATOR_ID: EaCode = bgp_ea(BA_ORIGINATOR_ID);
        const CLUSTER_LIST: EaCode = bgp_ea(BA_CLUSTER_LIST);
        let peer = rte.src.info_ref::<SessionInfo>()?;
        let mut c = Candidate {
            rte,
            is_suppressed: is_suppressed(rte),
            is_stale: false,
            local_pref: peer.conf.default_local_pref,
            has_aigp: false,
            path: None,
            origin: ORIGIN_INCOMPLETE,
            med: peer.conf.default_med,
            router_id: peer.remote_id,
            cluster_list_length: 0,
            peer,
        };
        for a in rte.attrs.eattrs.iter().filter(|a| !a.undef) {
            match a.id {
                ORIGIN => c.origin = a.val.int(),
                EA_AS_PATH => c.path = a.val.adata(),
                MED => c.med = a.val.int(),
                LOCAL_PREF => c.local_pref = a.val.int(),
                COMMUNITY => c.is_stale = sets::contains(a.val.data(), COMM_LLGR_STALE),
                ORIGINATOR_ID => c.router_id = a.val.int(),
                CLUSTER_LIST => c.cluster_list_length = a.val.data().len(),
                EA_AIGP => c.has_aigp = true,
                _ => {}
            }
        }
        Some(c)
    }
    fn aigp(&self) -> u64 {
        if self.has_aigp { total_aigp(&self.rte.attrs).unwrap_or(AIGP_MAX) } else { AIGP_MAX }
    }
    fn path_length(&self) -> u32 {
        self.path.map_or(aspath::AS_PATH_MAXLEN as u32, |p| aspath::len(p))
    }
    fn neighbor_as(&self) -> u32 {
        neighbor_as(self.path, &self.peer)
    }
    fn igp_metric(&self) -> u32 {
        if self.peer.conf.igp_metric {
            self.rte.attrs.igp_metric
        } else {
            0
        }
    }

    /// Criteria which have to be equal for routes used together, `Greater` when
    /// `self` is better.
    fn compare(&self, o: &Self) -> Ordering {
        let either = |f: fn(&SessionInfo) -> bool| f(&self.peer) || f(&o.peer);
        // Better are greater values here
        o.is_suppressed
            .cmp(&self.is_suppressed)
            // Resolvability of the next hop, RFC 4271 9.1.2.1
            .then_with(|| is_resolvable(self.rte).cmp(&is_resolvable(o.rte)))
            .then_with(|| o.is_stale.cmp(&self.is_stale))
            .then_with(|| self.local_pref.cmp(&o.local_pref))
            // and lower ones from here.
            // RFC 7311 4.1
            .then_with(|| o.aigp().cmp(&self.aigp()))
            // RFC 4271 9.1.2.2 a)
            .then_with(|| match either(|p| p.conf.compare_path_lengths) {
                true => o.path_length().cmp(&self.path_length()),
                false => Ordering::Equal,
            })
            // b)
            .then_with(|| o.origin.cmp(&self.origin))
            // c) This is not a linear order unless MED is always compared, see
            // `recalculate`.
            .then_with(|| match either(|p| p.conf.med_metric) || self.neighbor_as() == o.neighbor_as() {
                true => o.med.cmp(&self.med),
                false => Ordering::Equal,
            })
            // d)
            .then_with(|| o.peer.is_interior.cmp(&self.peer.is_interior))
            // e)
            .then_with(|| o.igp_metric().cmp(&self.igp_metric()))
    }
    /// Remaining criteria which choose one route.
    fn break_tie(&self, old: &Self) -> bool {
        // RFC 5004
        let prefer_older = self.peer.conf.prefer_older || old.peer.conf.prefer_older;
        if prefer_older && !self.peer.is_internal && self.router_id != old.router_id {
            return false;
        }
        // RFC 4271 9.1.2.2 f), RFC 4456 9, RFC 4271 9.1.2.2 g)
        let key = |c: &Self| (c.router_id, c.cluster_list_length, c.peer.remote_ip);
        key(self) < key(old)
    }
    fn is_better(&self, old: &Self) -> bool {
        match self.compare(old) {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => self.break_tie(old),
        }
    }
}

/// Is a new route better than an old one (`bgp_rte_better`)?
pub fn better(_: &Core, _: &NetAddr, new: &Rte, old: &Rte) -> bool {
    // A suppressed route is never the best one, so its attributes are not read. There may be thousands.
    if is_suppressed(new) || is_suppressed(old) {
        return !is_suppressed(new);
    }
    is_better(new, old)
}
fn is_better(new: &Rte, old: &Rte) -> bool {
    let (Some(new), Some(old)) = (Candidate::new(new), Candidate::new(old)) else { return false };
    new.is_better(&old)
}

/// May two routes be used together as a multipath route (`bgp_rte_mergable`)?
pub fn mergable(_: &Core, a: &Rte, b: &Rte) -> bool {
    let (Some(a), Some(b)) = (Candidate::new(a), Candidate::new(b)) else { return false };
    a.compare(&b) == Ordering::Equal
}

/// Routes whose MED can be compared: the preference and the neighboring AS.
type MedGroup = (u16, u32);

/// `None` for a route which does not take part in the deterministic selection.
fn med_group(r: &Rte) -> Option<MedGroup> {
    let peer = r.src.info_ref::<SessionInfo>().filter(|p| p.conf.deterministic_med)?;
    Some((r.attrs.pref, neighbor_as(r.attrs.eattrs.get_data(EA_AS_PATH), &peer)))
}

/// Does the route take part in the deterministic selection?
pub fn is_in_group(r: &Rte) -> bool {
    r.src.info_ref::<SessionInfo>().is_some_and(|p| p.conf.deterministic_med)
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
    routes: &mut Routes,
    new: Option<usize>,
    old: Option<&Rte>,
    old_best: Option<&Rte>,
) -> bool {
    // Invalid routes are the same as none.
    let new = new.filter(|i| routes[*i].is_valid());
    let new_group = new.and_then(|i| med_group(&routes[i]));
    let old_group = old.and_then(med_group);
    if new_group.is_none() && old_group.is_none() {
        return false;
    }
    if new_group.is_some() && old_group.is_some() && new_group != old_group {
        // These are two independent events. The first one may have removed the
        // best route from another group.
        let was_best = old.zip(old_best).is_some_and(|(o, b)| o.id == b.id);
        let is_forced = select_in_group(routes, None, old, None, old_group);
        return select_in_group(routes, new, None, old_best, new_group) || is_forced || was_best;
    }
    select_in_group(routes, new, old, old_best, new_group.or(old_group))
}

fn select_in_group(
    routes: &mut Routes,
    new: Option<usize>,
    old: Option<&Rte>,
    old_best: Option<&Rte>,
    group: Option<MedGroup>,
) -> bool {
    if group.is_none() {
        return false;
    }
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
    if let Some(order) = compare_with_group(routes, new, group) {
        match (order, new) {
            // It becomes the only best route.
            (Ordering::Greater, Some(i)) => suppress_others(routes, i, group),
            (Ordering::Equal, Some(i)) => {
                routes[i].pflags &= !SUPPRESSED;
                return false;
            }
            _ => return false,
        }
        return old_best.is_some_and(|b| med_group(b) == group);
    }

    let Some((best, marks)) = choose_in_group(routes, new, group) else { return false };
    // Both are in the same order. There may be many routes, and each access by a place is a walk.
    let mut marks = marks.into_iter().peekable();
    for (i, r) in routes.iter_mut().enumerate() {
        if let Some((_, is_suppressed)) = marks.next_if(|m| m.0 == i) {
            r.pflags = r.pflags & !SUPPRESSED | if is_suppressed { SUPPRESSED } else { 0 };
        }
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

/// Compare the changed route, which is suppressed now, with the best one of its group. That is any
/// other which is not suppressed, as all of them are equal in what `Candidate::compare` looks at.
/// Without a new route, it is worse. `None` when there is no such route, so another one is the best.
///
/// A neighbor may send thousands of paths of one network, so attributes of others are not read.
fn compare_with_group(routes: &Routes, new: Option<usize>, group: Option<MedGroup>) -> Option<Ordering> {
    let best = routes.iter().find(|r| is_best_in_group(r, group))?;
    let Some(i) = new else { return Some(Ordering::Less) };
    let new = Candidate { is_suppressed: false, ..Candidate::new(&routes[i])? };
    Some(new.compare(&Candidate::new(best)?))
}
fn is_best_in_group(r: &Rte, group: Option<MedGroup>) -> bool {
    !is_suppressed(r) && r.is_valid() && med_group(r) == group
}
/// Mark a route as the only best one of its group.
fn suppress_others(routes: &mut Routes, best: usize, group: Option<MedGroup>) {
    for (i, r) in routes.iter_mut().enumerate() {
        if i == best {
            r.pflags &= !SUPPRESSED;
        } else if is_best_in_group(r, group) {
            r.pflags |= SUPPRESSED;
        }
    }
}

/// Places of the best route of a group and of all its members, which of them are
/// suppressed. The new route belongs to it, too, and all others are suppressed until now.
#[allow(clippy::type_complexity)]
fn choose_in_group(
    routes: &Routes,
    new: Option<usize>,
    group: Option<MedGroup>,
) -> Option<(usize, SmallVec<[(usize, bool); 8]>)> {
    // Filtered routes may be anywhere in the list.
    let is_member = |r: &Rte| is_suppressed(r) && r.is_valid() && med_group(r) == group;
    let members: Vec<(usize, Candidate)> = routes
        .iter()
        .enumerate()
        .filter(|(i, r)| Some(*i) == new || is_member(r))
        .filter_map(|(i, r)| Some((i, Candidate { is_suppressed: false, ..Candidate::new(r)? })))
        .collect();
    let first = members.iter().find(|(i, _)| Some(*i) == new).or(members.first())?;
    let (best, values) = members.iter().fold(first, |best, m| if m.1.is_better(&best.1) { m } else { best });
    let is_worse = |i: usize, c: &Candidate| i != *best && values.compare(c) != Ordering::Equal;
    Some((*best, members.iter().map(|(i, c)| (*i, is_worse(*i, c))).collect()))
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
