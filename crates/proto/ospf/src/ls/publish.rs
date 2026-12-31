//! Records of routers and networks, made of their LSAs.

use super::sr::{self, ExtLink, ExtPrefix, RouterInfo};
use super::te::{self, TeLink, TeLsa};
use super::*;
use crate::body::*;
use crate::lsa::LsaBody;
use bird_core::linkstate::{AdjSid, LsLink, LsNode, LsPrefix, PrefixFlags, SidValue, SrCaps};
use smallvec::SmallVec;

/// What is wrong with an opaque LSA, if there is something. One which cannot be read is not used, but
/// others get it: a neighbor would send it again and again.
pub fn complaint(ty: LsaType, body: &[u8]) -> Option<&'static str> {
    match ty {
        LsaType::TE_AREA => match te::parse(body) {
            Ok(TeLsa { link: Some(TeLink { has_wrong_groups: true, .. }), .. }) => {
                Some("administrative groups differ in both sub-TLVs")
            }
            result => result.err(),
        },
        LsaType::RI_AREA | LsaType::RI_AS => RouterInfo::parse(body).err(),
        LsaType::EXT_LINK_AREA if sr::count_links(body) > 1 => Some("more than one link"),
        LsaType::EXT_LINK_AREA => sr::parse_link(body).err(),
        _ => match sr::parse_prefixes(body) {
            Ok(list) => has_repeated(&list).then_some("the same prefix twice"),
            Err(dsc) => Some(dsc),
        },
    }
}
/// What a prefix or a range is known by.
fn name_of(p: &ExtPrefix) -> (NetAddr, Option<u32>) {
    (p.net.clone(), p.range)
}
fn has_repeated(list: &[ExtPrefix]) -> bool {
    let mut names: Vec<_> = list.iter().map(name_of).collect();
    names.sort();
    names.windows(2).any(|w| w[0] == w[1])
}

/// What an LSA calls its link: type, ID, and its data, which are addresses or a number of an interface.
type LinkName = (u8, u32, SmallVec<[u32; 2]>);
/// Which link of a router-LSA an LSA is about.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    Link(usize),
    /// Another LSA has given attributes to the link already.
    Repeated,
    Unknown,
}

/// Find the links of LSAs, which are ordered by their IDs. One LSA gives attributes to one link, and that
/// with the lowest ID goes first (RFC 7684 3.1).
///
/// Without addresses of their own, links have numbers of interfaces in the router-LSA. FRR calls them by
/// the address nevertheless, and others may tell nothing. Such an LSA gets the next link to the same
/// neighbor which has no address and to which no other LSA belongs.
fn find_places(links: &[(RtLink, LsLink)], names: &[LinkName]) -> Vec<Place> {
    /// The highest number of an interface which cannot be an address
    const LAST_NUMBER: u32 = 0xff_ffff;
    let all = links.iter().enumerate().map(|(i, (l, _))| (l.ty as u8, l.id, l.data, i));
    let mut free: BTreeSet<_> = all.collect();
    let find = |free: &BTreeSet<(u8, u32, u32, usize)>, (ty, id, _): &LinkName, first: u32, last: u32| {
        free.range((*ty, *id, first, 0)..=(*ty, *id, last, usize::MAX)).next().copied()
    };
    let is_exact = |name: &LinkName| name.2.iter().any(|d| find(&free, name, *d, *d).is_some());
    let mut places: Vec<_> =
        names.iter().map(|n| if is_exact(n) { Place::Repeated } else { Place::Unknown }).collect();
    for kind in [Place::Repeated, Place::Unknown] {
        for (name, place) in names.iter().zip(&mut places).filter(|(_, p)| **p == kind) {
            let found = match kind {
                Place::Repeated => name.2.iter().find_map(|d| find(&free, name, *d, *d)),
                _ if name.2.is_empty() => find(&free, name, 0, u32::MAX),
                _ => find(&free, name, 0, LAST_NUMBER),
            };
            if let Some(link) = found {
                free.remove(&link);
                *place = Place::Link(link.3);
            }
        }
    }
    places
}

impl OspfProto {
    /// After a calculation of routes: records of routers which got or lost their paths.
    pub(super) fn ls_mark_reachability(&mut self, core: &Core) {
        for oa in self.area_list.clone() {
            let area = self.ls_area(oa);
            let Some(nodes) = core.ls_area(area) else { continue };
            let has_changed = |n: &&Rc<LsNode>| n.reachable != self.is_node_reachable(area.area, n.key);
            for key in nodes.nodes().filter(has_changed).map(|n| n.key).collect::<Vec<_>>() {
                self.ls.mark(area.area, key);
                if let LsKey::Network { id, .. } = key {
                    self.ls.changed_networks.insert((area.area, id));
                }
            }
        }
    }
    /// Make marked records anew.
    pub(super) fn ls_publish(&mut self, core: &mut Core) {
        self.mark_users_of_networks();
        for (area, key) in std::mem::take(&mut self.ls.changed) {
            let Some(oa) = self.find_area(area) else { continue };
            let a = self.ls_area(oa);
            let mut repeated = None;
            let node = match key {
                LsKey::Router(rt) => self.router_record(oa, rt, &mut repeated),
                LsKey::Network { dr, id } => self.network_record(area, dr, id),
            };
            let node = node.map(Rc::new);
            let is_new = || core.ls_area(a).and_then(|t| t.node(key)) != node.as_ref();
            if let Some(lsa) = repeated.filter(|_| is_new()) {
                self.ls_log_mistake(lsa, "the limit of labels is in another LSA already");
            }
            core.ls_put(a, key, node);
        }
        for oa in &self.area_list {
            core.ls_done(self.ls_area(*oa));
        }
    }
    /// A link to a network has the router ID of its designated router, which is in the network-LSA.
    fn mark_users_of_networks(&mut self) {
        let nets = std::mem::take(&mut self.ls.changed_networks);
        if nets.is_empty() {
            return;
        }
        for (_, e) in self.lsdb.iter().filter(|(_, e)| e.ty == LsaType::RT && is_live(e)) {
            if rt_links(e.body(), true).any(|l| l.ty == LinkType::Net && nets.contains(&(e.domain, l.id))) {
                self.ls.mark(e.domain, LsKey::Router(e.lsa.rt));
            }
        }
    }

    fn live(&self, id: Option<LsaId>) -> Option<&LsaEntry> {
        id.map(|id| &self.lsdb[id]).filter(|e| is_live(e))
    }
    fn is_node_reachable(&self, area: u32, key: LsKey) -> bool {
        let id = match key {
            LsKey::Router(rt) => self.lsdb.find_rt(area, rt),
            LsKey::Network { dr, id } => {
                self.lsdb.find(LsaKey { domain: area, ty: LsaType::NET, id, rt: dr })
            }
        };
        match (self.live(id), key) {
            (Some(e), _) => e.is_reachable,
            // RFC 5250 5
            (None, LsKey::Router(rt)) => self.has_boundary_router(rt),
            (None, _) => false,
        }
    }

    fn network_record(&self, area: u32, dr: u32, id: u32) -> Option<LsNode> {
        let e = self.live(self.lsdb.find(LsaKey { domain: area, ty: LsaType::NET, id, rt: dr }))?;
        let links = net_routers(e.body()).map(|rt| LsLink::new(LsKey::Router(rt), 0)).collect();
        Some(LsNode { reachable: e.is_reachable, links, ..LsNode::new(LsKey::Network { dr, id }) })
    }
    /// Router of the area, or one elsewhere whose LSAs are flooded everywhere. `repeated` is one of them
    /// which should not be there.
    fn router_record(&self, oa: AreaId, rt: u32, repeated: &mut Option<LsaKey>) -> Option<LsNode> {
        let area = &self.areas[oa];
        let lsa = self.live(self.lsdb.find_rt(area.id, rt));
        let key = LsKey::Router(rt);
        let mut node = LsNode { reachable: self.is_node_reachable(area.id, key), ..LsNode::new(key) };
        // RFC 5250 5: who originates such LSAs calls itself a boundary router.
        let is_boundary = lsa.is_none_or(|e| rt_options(e.body()) & OPT_RT_E != 0);
        let bodies = |in_area, everywhere| {
            // Those from the area are useless when the router is reached through another one.
            let mut list = if lsa.is_some() { self.bodies(rt, in_area, area.id) } else { vec![] };
            if area.is_ext() && is_boundary {
                list.extend(self.bodies(rt, everywhere, 0));
            }
            list
        };

        let infos = bodies(LsaType::RI_AREA, LsaType::RI_AS);
        let infos = infos.iter().filter_map(|b| RouterInfo::parse(b).ok());
        let sr = infos.fold(RouterInfo::default(), RouterInfo::or).caps();
        let algorithms = match (&sr, lsa) {
            (Some(sr), _) => Some(sr.algorithms.to_vec()),
            // A router of another area may have said it only there.
            (None, None) => None,
            (None, Some(_)) => Some(vec![]),
        };
        let prefixes = bodies(LsaType::EXT_PREFIX_AREA, LsaType::EXT_PREFIX_AS);
        node.prefixes = prefixes_of(&prefixes, algorithms.as_deref());
        if let Some(e) = lsa {
            node.links = self.links_of(&mut node.te_addr, area.id, e, sr.as_ref(), repeated);
        } else if node.prefixes.is_empty() && sr.is_none() {
            return None;
        }
        node.sr = sr.map(Box::new);
        Some(node)
    }
    fn bodies(&self, rt: u32, ty: LsaType, domain: u32) -> Vec<LsaBody> {
        let entries = self.ls.opaque_of(rt, ty, domain).filter_map(|k| self.live(self.lsdb.find(k)));
        entries.map(|e| e.body.clone()).collect()
    }

    /// Links in the order of the router-LSA, so that a new attribute does not move them. Virtual links
    /// are not among them: nobody can send a packet through one, it follows the routes of another area.
    fn links_of(
        &self,
        te_addr: &mut IpAddr,
        area: u32,
        e: &LsaEntry,
        sr: Option<&SrCaps>,
        repeated: &mut Option<LsaKey>,
    ) -> Vec<LsLink> {
        let mut links: Vec<_> = rt_links(e.body(), true)
            .filter_map(|l| {
                let to = match l.ty {
                    LinkType::Ptp => LsKey::Router(l.id),
                    // Without its LSA, the network cannot be used.
                    LinkType::Net => LsKey::Network { dr: self.designated_router(area, l.id)?, id: l.id },
                    LinkType::Stub | LinkType::Vlink => return None,
                };
                let mut link = LsLink::new(to, l.metric as u32);
                match IpAddr::from(Ip4(l.data)) {
                    a if a.host_scope().is_some() => link.local = a,
                    _ => link.local_id = l.data,
                }
                Some((l, link))
            })
            .collect();
        self.add_te(te_addr, area, e.lsa.rt, &mut links);
        *repeated = self.add_segments(area, e.lsa.rt, &mut links, sr);
        links.into_iter().map(|(_, l)| l).collect()
    }
    /// A router which has changed its ID may have left an old LSA with the same address. The calculation
    /// of routes has used the right one. Without that, all routers have to choose the same.
    fn designated_router(&self, area: u32, net: u32) -> Option<u32> {
        let all = self.lsdb.networks(area, net).filter_map(|id| self.live(Some(id)));
        all.map(|e| (e.is_reachable, e.lsa.rt)).max().map(|(_, rt)| rt)
    }
    fn add_te(&self, te_addr: &mut IpAddr, area: u32, rt: u32, links: &mut [(RtLink, LsLink)]) {
        let bodies = self.bodies(rt, LsaType::TE_AREA, area);
        let lsas: Vec<_> = bodies.iter().filter_map(|b| te::parse(b).ok()).collect();
        if let Some(a) = lsas.iter().filter_map(|l| l.router_addr).find(|a| *a != 0) {
            *te_addr = Ip4(a).into();
        }
        let lsas: Vec<_> = lsas.into_iter().filter_map(|l| l.link).collect();
        let name_of = |l: &TeLink| {
            let ty = if l.is_ptp { LinkType::Ptp } else { LinkType::Net };
            let id = Some(l.local_id).filter(|id| *id != 0);
            (ty as u8, l.id, l.local.iter().copied().chain(id).collect())
        };
        let places = find_places(links, &lsas.iter().map(name_of).collect::<Vec<_>>());
        for (l, place) in lsas.into_iter().zip(places) {
            let Place::Link(i) = place else { continue };
            let link = &mut links[i].1;
            for (to, from) in [(&mut link.local, &l.local), (&mut link.remote, &l.remote)] {
                if let Some(a) = from.first().filter(|_| *to == IpAddr::NONE) {
                    *to = Ip4(*a).into();
                }
            }
            if l.local_id != 0 {
                (link.local_id, link.remote_id) = (l.local_id, l.remote_id);
            }
            link.te = Some(Box::new(l.attrs));
        }
    }
    /// Returns an LSA which repeats the limit of labels of a link (RFC 8476 3).
    fn add_segments(
        &self,
        area: u32,
        rt: u32,
        links: &mut [(RtLink, LsLink)],
        sr: Option<&SrCaps>,
    ) -> Option<LsaKey> {
        let parse = |key| sr::parse_link(self.live(self.lsdb.find(key))?.body()).ok()?;
        let keys = self.ls.opaque_of(rt, LsaType::EXT_LINK_AREA, area);
        let lsas: Vec<_> = keys.filter_map(|key| Some((key, parse(key)?))).collect();
        let name_of = |(_, l): &(LsaKey, ExtLink)| (l.ty, l.id, [l.data].into_iter().collect());
        let places = find_places(links, &lsas.iter().map(name_of).collect::<Vec<_>>());
        let mut repeated = None;
        for ((key, lsa), place) in lsas.into_iter().zip(places) {
            let Place::Link(i) = place else {
                let is_repeated = place == Place::Repeated && lsa.max_depth.is_some();
                repeated = repeated.or(is_repeated.then_some(key));
                continue;
            };
            let link = &mut links[i].1;
            link.max_depth = lsa.max_depth;
            let end = match link.to {
                LsKey::Router(id) => id,
                LsKey::Network { dr, .. } => dr,
            };
            // Without the algorithms the router does no segment routing. An index is a label of its own.
            let Some(sr) = sr else { continue };
            let label = |sid| match sid {
                SidValue::Label(l) => Some(l),
                SidValue::Index(i) => sr.global.label(i),
            };
            link.sids = lsa
                .sids
                .iter()
                .filter_map(|s| {
                    let neighbor = s.neighbor.unwrap_or(end);
                    Some(AdjSid { neighbor, flags: s.flags, weight: s.weight, label: label(s.sid)? })
                })
                .collect();
        }
        repeated
    }
}

/// Prefixes with SIDs in LSAs which are ordered by their IDs: when one is there more times, the first
/// one counts (RFC 7684 2.1). SIDs for algorithms which the router does not have are ignored
/// (RFC 8665 5), if they are known.
fn prefixes_of(bodies: &[LsaBody], algorithms: Option<&[u8]>) -> Vec<LsPrefix> {
    let mut names = BTreeSet::new();
    let mut list = vec![];
    for p in bodies.iter().filter_map(|b| sr::parse_prefixes(b).ok()).flatten() {
        if !names.insert(name_of(&p)) {
            continue;
        }
        for is_mapped in [false, true] {
            let is_right = |s: &&(bool, _)| s.0 == is_mapped;
            let sids = p.sids.iter().filter(is_right).map(|(_, s)| *s);
            let sids = sids.filter(|s: &bird_core::linkstate::PrefixSid| {
                algorithms.is_none_or(|a| a.contains(&s.algorithm))
            });
            let mut prefix = LsPrefix { net: p.net.clone(), flags: p.flags, sids: sids.collect() };
            prefix.flags.set(PrefixFlags::MAPPED, is_mapped);
            if !prefix.sids.is_empty() {
                list.push(prefix);
            }
        }
    }
    list
}
