//! Comparison of routes, RFC 4271 9.1.2, and other hooks of the routing table.
//!
//! Everything is computed from the attributes of a route and from [`SessionInfo`] of
//! its session, so it works for sessions which are down.

use crate::attrs::*;
use crate::prefix_sid::is_srv6_service;
use crate::proto::SessionInfo;
use bird_core::aspath;
use bird_core::prelude::*;
use bird_core::sets;
use std::cell::Ref;
use std::cmp::Ordering;
use std::fmt::Write;

// Flags of routes for the deterministic comparison of MED, see [`is_group_needed`]

/// Another route of the same neighboring AS is better, see [`recalculate`]
/// (`BGP_REF_SUPPRESSED`).
pub(crate) const SUPPRESSED: u8 = 1;
/// Hash of the neighboring AS, zero for a route which is in no group. It is not known until
/// somebody needs it.
const TAG: u8 = 0b1110;
// About the network. The last three may be set without a reason.
const KNOWN: u8 = 0x10;
/// Some route has MED other than zero.
const HAS_MED: u8 = 0x20;
/// Routes are in more groups.
const MIXED: u8 = 0x40;
/// Some routes of one group have a different MED.
const CLASH: u8 = 0x80;

fn is_suppressed(r: &Rte) -> bool {
    r.pflags & SUPPRESSED != 0
}
/// Kept over a long restart of the neighbor, RFC 9494 (`rte_stale`).
fn is_stale(r: &Rte) -> bool {
    r.attrs.eattrs.get_data(bgp_ea(BA_COMMUNITY)).is_some_and(|c| sets::contains(c, COMM_LLGR_STALE))
}
fn is_resolvable(r: &Rte) -> bool {
    !r.attrs.resolution_failed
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
        // RFC 5004. It is not for neighbors in the confederation. Here both routes are from them
        // or none is.
        let prefer_older = self.peer.conf.prefer_older || old.peer.conf.prefer_older;
        if prefer_older && !self.peer.is_interior && self.router_id != old.router_id {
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

/// Session of a route which takes part in the deterministic selection. When MED of all
/// neighbors is compared, no groups are needed.
fn grouped(r: &Rte) -> Option<Ref<'_, SessionInfo>> {
    r.src.info_ref::<SessionInfo>().filter(|p| p.conf.deterministic_med && !p.conf.med_metric)
}
/// MED of a route in a group, `None` for others.
fn med(r: &Rte) -> Option<u32> {
    let peer = grouped(r)?;
    Some(r.attrs.eattrs.get_int(bgp_ea(BA_MULTI_EXIT_DISC), peer.conf.default_med))
}
fn med_group(r: &Rte) -> Option<MedGroup> {
    let peer = grouped(r)?;
    Some((r.attrs.pref, neighbor_as(r.attrs.eattrs.get_data(EA_AS_PATH), &peer)))
}
/// Value of [`TAG`] for a route.
fn tag(r: &Rte) -> u8 {
    match r.pflags & TAG {
        0 => med_group(r).map_or(0, |(_, asn)| (1 + (asn.wrapping_mul(0x9e37_79b1) >> 24) as u8 % 7) << 1),
        known => known,
    }
}

/// Decide whether the change of one route needs [`recalculate`].
///
/// Usually it does not: selection is a linear order when MED is the same in every group,
/// as when nobody uses it, or when there is just one group. This is known from flags of the
/// network, so other routes are examined just when somebody uses MED and there are more
/// groups.
pub fn is_group_needed(routes: &mut Routes, old: Option<usize>, new: Option<&mut Rte>) -> bool {
    let mut new = new.filter(|r| r.is_valid());
    let is_conflict = |net: u8| net & (MIXED | CLASH) == MIXED | CLASH;
    let known = routes.first().map(|r| r.pflags).filter(|net| net & KNOWN != 0);
    if known.is_some_and(is_conflict) {
        return changes_group(routes, old, new);
    }
    if known.is_some() && new.is_none() {
        return false;
    }
    // Routes outside of groups need nothing.
    let changed = new.as_deref().or_else(|| routes.get(old?));
    let Some(new_med) = changed.map_or(Some(0), med) else { return false };
    let is_sole = routes.sole().is_some();
    let Some(first) = routes.first_mut() else { return false };
    let mut net = first.pflags & Rte::NET_FLAGS;
    if net & KNOWN == 0 {
        if !is_sole {
            return true;
        }
        // Nobody has compared it with others until now.
        net = KNOWN | if med(first).is_some_and(|m| m != 0) { HAS_MED } else { 0 };
    }
    if let Some(new) = &mut new {
        if new_med != 0 {
            net |= HAS_MED;
        }
        if net & HAS_MED == 0 {
            // The groups do not matter, so it is not worth looking.
            net |= MIXED;
        } else {
            new.pflags = tag(new);
            net |= conflicts(net, routes, old, new);
        }
    }
    if let Some(first) = routes.first_mut() {
        first.pflags = first.pflags & !Rte::NET_FLAGS | net;
    }
    is_conflict(net)
}
/// Which of flags [`MIXED`] and [`CLASH`] are needed because of a new route, besides the present ones.
fn conflicts(net: u8, routes: &Routes, old: Option<usize>, new: &Rte) -> u8 {
    let group = med_group(new);
    let is_in_group = |r: &Rte| tag(r) == tag(new) && med_group(r) == group;
    // Unless the flag says something else, all of them are in the group of the first one.
    let mut members = routes.iter().filter(|r| r.is_valid() && tag(r) != 0);
    let is_mixed = net & MIXED != 0 || members.next().is_some_and(|r| !is_in_group(r));
    if !is_mixed {
        // As long as there is one group, it does not matter whether it has more values.
        return CLASH;
    }
    // The table compares a new version of the best route with the old one.
    let gone = old.filter(|i| *i != 0);
    let mut others = routes.iter().enumerate().filter(|(i, r)| Some(*i) != gone && r.is_valid());
    let has_clash = net & CLASH == 0 && others.any(|(_, r)| is_in_group(r) && med(r) != med(new));
    MIXED | if has_clash { CLASH } else { 0 }
}

/// Is the best route of some group another one after the change? There are marks already, and they
/// stay when the route was worse than the best one of its group and is worse again. So a neighbor
/// which sends thousands of paths of one network does not cost a selection for each of them.
fn changes_group(routes: &Routes, old: Option<usize>, new: Option<&mut Rte>) -> bool {
    let old = old.map(|i| &routes[i]).filter(|r| r.is_valid());
    if old.is_some_and(|r| !is_suppressed(r) && grouped(r).is_some()) {
        return true;
    }
    // Without a known change, anything may be different.
    let Some(new) = new else { return old.is_none() };
    let Some(group) = med_group(new) else { return false };
    new.pflags = tag(new);
    let is_best =
        |r: &Rte| !is_suppressed(r) && r.is_valid() && tag(r) == tag(new) && med_group(r) == Some(group);
    // The route may begin a new group.
    let Some(best) = routes.iter().find(|r| is_best(r)).and_then(Candidate::new) else { return false };
    let Some(order) = Candidate::new(new).map(|c| c.compare(&best)) else { return false };
    if order == Ordering::Less {
        new.pflags |= SUPPRESSED;
    }
    order == Ordering::Greater
}

/// Deterministic comparison of MED (`bgp_rte_recalculate`).
///
/// Selection according to RFC 4271 is not a linear order, because MED is compared
/// just between routes from the same neighboring AS. It has two levels: at first
/// the best route of each such group is chosen, and then the best one of them.
/// The first level is done here. All other routes of a group than its best one and
/// those mergable with it are marked as suppressed, so they lose against all routes
/// which are not. Routes of protocols without this option are never suppressed. Nothing is
/// marked when the order is linear, but marks may stay when it becomes so.
///
/// Returns whether the best route has to be found again among all of them. The
/// table finds it itself when only `new` could replace the current one.
pub fn recalculate(routes: &mut Routes, new: Option<usize>) -> bool {
    let member = |(i, r): (usize, &'_ Rte)| Some((med_group(r)?, i));
    let mut members: Vec<(MedGroup, usize)> =
        routes.iter().enumerate().filter(|(_, r)| r.is_valid()).filter_map(member).collect();
    members.sort_unstable();
    let list: Vec<&Rte> = routes.iter().collect();
    let candidate = |i: usize| Some(Candidate { is_suppressed: false, ..Candidate::new(list[i])? });
    let candidates: Vec<(MedGroup, usize, Candidate)> =
        members.into_iter().filter_map(|(group, i)| Some((group, i, candidate(i)?))).collect();

    let groups = || candidates.chunk_by(|a, b| a.0 == b.0);
    let is_mixed = groups().count() > 1;
    let has_clash = groups().any(|g| g.iter().any(|m| m.2.med != g[0].2.med));
    let has_med = candidates.iter().any(|m| m.2.med != 0);
    let net = [(has_med, HAS_MED), (is_mixed, MIXED), (has_clash, CLASH)];
    let net = net.iter().filter(|f| f.0).fold(KNOWN, |all, f| all | f.1);
    let mut suppressed = vec![false; list.len()];
    for group in groups().filter(|_| is_mixed && has_clash) {
        let best = group.iter().reduce(|best, m| if m.2.is_better(&best.2) { m } else { best });
        let is_worse = |c: &Candidate| best.is_some_and(|b| b.2.compare(c) != Ordering::Equal);
        group.iter().for_each(|(_, i, c)| suppressed[*i] = is_worse(c));
    }
    drop(candidates);

    let flags_of = |r: &Rte, is_suppressed: bool| net | tag(r) | u8::from(is_suppressed);
    let is_same = |(r, s): (&&Rte, &bool)| r.pflags == flags_of(r, *s);
    let is_changed = |(i, (r, s)): (usize, (&&Rte, &bool))| Some(i) != new && is_suppressed(r) != *s;
    let is_other_changed = list.iter().zip(&suppressed).enumerate().any(is_changed);
    // Routes are not touched without a need, as they may be shared with an announcement.
    if !list.iter().zip(&suppressed).all(is_same) {
        routes.iter_mut().zip(suppressed).for_each(|(r, s)| r.pflags = flags_of(r, s));
    }
    is_other_changed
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
pub fn route_info(core: &Core, r: &Rte, out: &mut String) {
    let a = &r.attrs;
    let _ = write!(out, " ({}", a.pref);
    if is_suppressed(r) {
        out.push('-');
    }
    if is_stale(r) {
        out.push('s');
    }
    // The CLI marks unreachable destinations, including explicit discards.
    // Selection separately checks whether next-hop resolution failed.
    let unreachable = a.dest == Rtd::Unreachable;
    match (total_aigp(a), a.igp_metric) {
        (Some(m), _) if !unreachable && m < AIGP_MAX => {
            let _ = write!(out, "/{m}");
        }
        (_, 0) => {}
        _ if unreachable => out.push_str("/-"),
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
    let is_vpn = |ty: NetType| ty.is_vpn() || ty == NetType::Evpn;
    if is_srv6_service(&a.eattrs) && core.channels.get(r.sender(core)).is_some_and(|c| is_vpn(c.net_type)) {
        out.push_str("\n\tnot used as an MPLS route: the service has an SRv6 SID");
    }
}
