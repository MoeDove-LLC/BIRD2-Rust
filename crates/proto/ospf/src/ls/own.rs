//! Opaque LSAs about this router: router information, links for traffic engineering, and segments which
//! a protocol wants to be announced ([`SrWish`]).
//!
//! All of them are made anew after changes of our router-LSA, options, neighbors and wishes, and those with
//! another content are originated. Each prefix and link has a number, which is the ID of its LSAs as long
//! as any of them is in the database. So neighbors never see it move from one LSA to another.

use super::sr::{ExtLink, ExtPrefix, LinkSid};
use super::te::TeLink;
use super::{sr, te};
use crate::body::*;
use crate::config::GrMode;
use crate::iface::{IfaceId, IfaceState, OspfIface};
use crate::lsa::{LsaType, LSA_RI_RIC};
use crate::lsdb::{LsaKey, LsaMode};
use crate::neighbor::OspfNeighbor;
use crate::proto::{AreaId, OspfProto};
use crate::topology::{address_rank, NewLsa};
use crate::*;
use bird_core::lib::bits::Idm;
use bird_core::linkstate::*;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Larger router information is divided, as LSAs above the MTU need fragments of IP.
const LARGE_INFO: usize = 1400;

/// When the free bandwidth changes by less than a tenth, this waits for some time (RFC 3630 3). So many
/// small reservations do not flood the network.
const SMALL_CHANGE: f32 = 0.1;
const SMALL_CHANGE_DELAY: Btime = Btime::secs(30);

/// ID of the LSA with the address of the router. Those of links have numbers from 1.
const ROUTER_ADDRESS_ID: u32 = 0;

/// What a number is given to.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
enum Subject {
    /// `to` is the neighbor on a point-to-point link and 0 for a network, whatever its designated router is.
    /// Links without addresses of their own may have the same ends. Only their order tells others which
    /// one an LSA is about, so `place` is that in the router-LSA.
    Link {
        addr: IpAddr,
        to: u32,
        place: u32,
    },
    Prefix(NetAddr),
    Range(NetAddr, u32),
}
struct Number {
    id: u32,
    /// Some wanted LSA has it.
    is_used: bool,
}

/// Bandwidth of an interface in our LSA.
struct Announced {
    bandwidth: Option<Bandwidth>,
    /// When a small change has to be announced.
    due: Btime,
}
impl Announced {
    /// The present bandwidth, or still the old one while the difference can wait.
    fn next(old: Option<&Announced>, new: Option<Bandwidth>, now: Btime) -> Announced {
        let can_wait =
            |o: &&Announced| o.bandwidth != new && !is_large_change(o.bandwidth, new) && now < o.due;
        match old.filter(can_wait) {
            Some(o) => Announced { bandwidth: o.bandwidth, due: o.due.min(now + SMALL_CHANGE_DELAY) },
            None => Announced { bandwidth: new, due: Btime::INFINITY },
        }
    }
}

/// Type, area or interface, and ID of an LSA. They are originated in this order, as RFC 7684 2.1 and
/// 3.1 recommend.
type OwnKey = (LsaType, u32, u32);
/// Options and the body.
type Wanted = BTreeMap<OwnKey, (u8, Vec<u8>)>;

#[derive(Default)]
pub struct OwnLsas {
    /// Something may have changed since they were made.
    pub is_due: bool,
    list: BTreeSet<OwnKey>,
    numbers: HashMap<Subject, Number>,
    /// `None` until the first number is needed.
    free_numbers: Option<Idm>,
    /// Of links which are announced
    bandwidth: HashMap<IfaceId, Announced>,
}

impl OwnLsas {
    #[cfg(test)]
    pub fn count_numbers(&self) -> usize {
        self.numbers.len()
    }
    fn number(&mut self, s: Subject) -> u32 {
        let free = self.free_numbers.get_or_insert_with(|| Idm::new(1));
        let n = self.numbers.entry(s).or_insert_with(|| Number { id: free.alloc(), is_used: true });
        n.is_used = true;
        n.id
    }
    /// When does something have to be announced without another change?
    pub fn next_time(&self) -> Btime {
        self.bandwidth.values().map(|b| b.due).min().unwrap_or(Btime::INFINITY)
    }
}

fn is_large_change(old: Option<Bandwidth>, new: Option<Bandwidth>) -> bool {
    let (Some(old), Some(new)) = (old, new) else { return true };
    let has_other_limits = (old.maximum, old.reservable) != (new.maximum, new.reservable);
    let is_large = |(a, b): (&f32, &f32)| (a - b).abs() > SMALL_CHANGE * a.max(*b);
    has_other_limits || old.unreserved.iter().zip(&new.unreserved).any(is_large)
}

/// SIDs of adjacencies by interfaces and addresses of neighbors.
type LinkSids<'a> = HashMap<(*const Iface, IpAddr), Vec<&'a AdjSid>>;

impl OspfProto {
    /// Originate our opaque LSAs which have changed, and flush those which are not wanted any more.
    pub fn update_opaque_lsas(&mut self, core: &mut Core) {
        if !self.ls.own.is_due && core.now() < self.ls.own.next_time() {
            return;
        }
        self.ls.own.is_due = false;
        self.ls.own.numbers.values_mut().for_each(|n| n.is_used = false);
        let wanted = self.wanted_lsas(core);
        for ((ty, domain, id), (opts, body)) in &wanted {
            let lsa = NewLsa { ty: *ty, mode: LsaMode::Basic, domain: *domain, id: *id, opts: *opts, body };
            self.originate_lsa(core, lsa);
        }
        for key in std::mem::take(&mut self.ls.own.list).into_iter().filter(|k| !wanted.contains_key(k)) {
            if let Some(en) = self.lsdb.find_any(self.own_key(key)) {
                self.flush_lsa(core, en);
            }
        }
        self.ls.own.list = wanted.into_keys().collect();
        self.return_numbers();
    }
    fn own_key(&self, (ty, domain, id): OwnKey) -> LsaKey {
        let opaque_type = if self.ospf2 { (ty.opaque_type() as u32) << 24 } else { 0 };
        LsaKey { domain, ty, id: id | opaque_type, rt: self.router_id }
    }
    /// Forget what has neither a wanted LSA nor one which is being flushed or remembered.
    fn return_numbers(&mut self) {
        const NUMBERED: [LsaType; 3] = [LsaType::TE_AREA, LsaType::EXT_PREFIX_AREA, LsaType::EXT_LINK_AREA];
        let mut own = std::mem::take(&mut self.ls.own);
        let is_there = |ty, id| {
            self.areas.iter().any(|(_, a)| self.lsdb.find_any(self.own_key((ty, a.id, id))).is_some())
        };
        own.numbers.retain(|_, n| {
            let is_kept = n.is_used || NUMBERED.iter().any(|ty| is_there(*ty, n.id));
            if let Some(free) = own.free_numbers.as_mut().filter(|_| !is_kept) {
                free.free(n.id);
            }
            is_kept
        });
        self.ls.own = own;
    }

    fn wanted_lsas(&mut self, core: &Core) -> Wanted {
        let mut wanted = Wanted::new();
        let old_bandwidth = std::mem::take(&mut self.ls.own.bandwidth);
        // Segments are not announced by OSPFv3 yet.
        let wish = core.ls_wish(self.id).cloned().filter(|_| self.ospf2);
        let has_te = self.config().traffic_engineering;
        if !has_te && wish.is_none() && !self.config().router_information {
            return wanted;
        }
        let mut sids = LinkSids::new();
        for (i, addr, sid) in wish.iter().flat_map(|w| &w.adjacencies) {
            sids.entry((Rc::as_ptr(i), *addr)).or_default().push(sid);
        }
        let infos = self.router_infos(wish.as_deref());
        let router_address = self.router_address().filter(|_| has_te);
        for oa in self.area_list.clone() {
            let area = self.areas[oa].id;
            // The E-bit belongs to all LSAs outside of stub areas (RFC 2328 12.1.2).
            let opts = (self.areas[oa].options & OPT_E) as u8;
            let mut put = |ty, domain, id, body| wanted.insert((ty, domain, id), (opts, body));
            for (instance, body) in infos.iter().enumerate() {
                put(LsaType::RI_AREA, area, instance as u32, body.clone());
            }
            if let Some(a) = router_address {
                put(LsaType::TE_AREA, area, ROUTER_ADDRESS_ID, te::router_address_body(a));
            }
            let mut places = HashMap::new();
            for (ifa, l) in self.announced_links(oa) {
                let i = &self.ifaces[ifa];
                let (addr, to) = (i.ip(), if l.ty == LinkType::Ptp { l.id } else { 0 });
                let next_place = places.entry((addr, to)).or_insert(0);
                let subject = Subject::Link { addr, to, place: *next_place };
                *next_place += 1;
                if has_te {
                    if is_unnumbered(i) {
                        put(LsaType::TE_LINK, i.iface_id, 0, te::link_local_body(i.iface_id));
                    }
                    let bandwidth = i.iface.as_ref().and_then(|dev| core.ls_iface(dev).bandwidth);
                    let bandwidth = Announced::next(old_bandwidth.get(&ifa), bandwidth, core.now());
                    let link = self.te_link(ifa, &l, bandwidth.bandwidth);
                    self.ls.own.bandwidth.insert(ifa, bandwidth);
                    let id = self.ls.own.number(subject.clone());
                    put(LsaType::TE_AREA, area, id, te::link_body(&link));
                }
                if let Some(link) = self.ext_link(ifa, &l, &sids) {
                    let id = self.ls.own.number(subject);
                    put(LsaType::EXT_LINK_AREA, area, id, sr::link_body(&link));
                }
            }
            for p in wish.iter().flat_map(|w| self.ext_prefixes(oa, w)).collect::<Vec<_>>() {
                let id = self.ls.own.number(match p.range {
                    Some(count) => Subject::Range(p.net.clone(), count),
                    None => Subject::Prefix(p.net.clone()),
                });
                put(LsaType::EXT_PREFIX_AREA, area, id, sr::prefix_body(&p));
            }
        }
        wanted
    }

    /// Bodies of router information LSAs, usually one.
    fn router_infos(&self, wish: Option<&SrWish>) -> Vec<Vec<u8>> {
        let segments = wish.map_or(vec![], |w| sr::router_info(&w.caps));
        let mut parts = vec![];
        if self.config().router_information || !segments.is_empty() {
            // Bits are numbered from the highest one. We always support stub routers.
            let bits = [
                (self.gr_mode == GrMode::Able, 0),
                (self.gr_mode != GrMode::Off, 1),
                (true, 2),
                (self.config().traffic_engineering, 3),
            ];
            let bits = bits.iter().filter(|(on, _)| *on).fold(0u32, |sum, (_, bit)| sum | 1 << (31 - bit));
            // It should be in the first LSA (RFC 7770 2.1), and then it has to be the first one there (2.4).
            let mut tlv = vec![];
            put_tlv(&mut tlv, LSA_RI_RIC, &bits.to_be_bytes());
            parts.push(tlv);
        }
        parts.extend(segments);
        let mut bodies: Vec<Vec<u8>> = vec![];
        for part in parts {
            match bodies.last_mut().filter(|b| b.len() + part.len() <= LARGE_INFO) {
                Some(b) => b.extend(part),
                None => bodies.push(part),
            }
        }
        bodies
    }

    /// Address which does not depend on any link (RFC 3630 2.4.1): the router ID if we have it,
    /// otherwise the best one. That of an interface without a network of its own is not announced, so it
    /// is the last choice.
    fn router_address(&self) -> Option<u32> {
        let ifaces = self.iface_list.iter().map(|i| &self.ifaces[*i]);
        let up = ifaces.filter(|i| i.state != IfaceState::Down && !i.is_vlink());
        let addrs = up.filter_map(|i| Some((i.addr.as_ref()?, i.stub)));
        let rank = |(a, is_stub): (&Rc<Ifa>, bool)| {
            let ip = a.ip.to_ip4().0;
            (!a.has(IfFlags::IA_PEER), ip == self.router_id, address_rank(a, is_stub), Reverse(ip))
        };
        addrs.map(rank).max().map(|(.., Reverse(ip))| ip)
    }

    /// Links to other routers in our router-LSA. Nothing is sent through virtual ones.
    fn announced_links(&self, oa: AreaId) -> Vec<(IfaceId, RtLink)> {
        let is_real = |l: &RtLink| matches!(l.ty, LinkType::Ptp | LinkType::Net);
        let of_iface = |ifa| self.neighbor_links(ifa).into_iter().filter(is_real).map(move |l| (ifa, l));
        self.active_ifaces(oa).flat_map(of_iface).collect()
    }
    fn te_link(&self, ifa: IfaceId, l: &RtLink, bandwidth: Option<Bandwidth>) -> TeLink {
        let i = &self.ifaces[ifa];
        let is_ptp = l.ty == LinkType::Ptp;
        let mut link = TeLink { is_ptp, id: l.id, ..TeLink::default() };
        let neighbor = self.neighbors_of(ifa).find(|n| is_ptp && n.rid == l.id);
        // The same as in the router-LSA, otherwise nobody could find the link there.
        if l.data == i.ip().to_ip4().0 {
            link.local.push(l.data);
            link.remote.extend(neighbor.map(|n| n.ip.to_ip4().0));
        }
        if is_unnumbered(i) {
            let remote = neighbor.and_then(|n| {
                let key = LsaKey { rt: n.rid, ..self.own_key((LsaType::TE_LINK, i.iface_id, 0)) };
                let lsa = &self.lsdb[self.lsdb.find(key)?];
                te::parse_link_local(lsa.body()).ok()?.filter(|_| !lsa.is_max_age())
            });
            (link.local_id, link.remote_id) = (i.iface_id, remote.unwrap_or(0));
        }
        let (metric, groups, srlg) = (i.cf.te_metric, i.cf.admin_groups.clone(), i.cf.srlg.clone());
        link.attrs = TeAttrs { metric, groups, srlg, bandwidth: bandwidth.unwrap_or_default(), delay: None };
        link
    }
    /// SIDs of adjacencies over a link, `None` when there are none (RFC 8665 7.4).
    fn ext_link(&self, ifa: IfaceId, l: &RtLink, sids: &LinkSids<'_>) -> Option<ExtLink> {
        let i = &self.ifaces[ifa];
        let dev = Rc::as_ptr(i.iface.as_ref()?);
        let is_concerned =
            |n: &&OspfNeighbor| Self::is_next_hop(n) && (l.ty == LinkType::Net || n.rid == l.id);
        let mut list = vec![];
        for n in self.neighbors_of(ifa).filter(is_concerned) {
            let of_neighbor = sids.get(&(dev, n.ip)).into_iter().flatten();
            // The link of a network leads to its designated router.
            let neighbor = (l.ty == LinkType::Net && n.rid != i.drid).then_some(n.rid);
            list.extend(of_neighbor.filter(|s| s.neighbor == n.rid).map(|s| LinkSid {
                neighbor,
                flags: s.flags,
                weight: s.weight,
                sid: SidValue::Label(s.label),
            }));
        }
        let link = ExtLink { ty: l.ty as u8, id: l.id, data: l.data, sids: list, max_depth: None };
        (!link.sids.is_empty()).then_some(link)
    }

    /// Wanted SIDs of prefixes which this router announces in the area, and ranges for which it is a
    /// mapping server.
    fn ext_prefixes(&self, oa: AreaId, wish: &SrWish) -> Vec<ExtPrefix> {
        let announced = self.announced_nets(oa);
        let mut list: Vec<_> = wish
            .prefixes
            .iter()
            .filter(|p| announced.contains(&p.net))
            .map(|p| {
                let mut flags = p.flags & (PrefixFlags::NODE | PrefixFlags::ENTROPY);
                // Such an address does not belong to one router (RFC 8402 3.3).
                if p.flags.contains(PrefixFlags::ANYCAST) {
                    flags.remove(PrefixFlags::NODE);
                }
                ExtPrefix {
                    net: p.net.clone(),
                    range: None,
                    flags,
                    sids: p.sids.iter().map(|s| (false, *s)).collect(),
                }
            })
            .collect();
        for p in &wish.mappings {
            let counts: BTreeSet<_> = p.sids.iter().map(|s| s.count).collect();
            for count in counts.into_iter().filter(|c| sr::is_range(&p.net, *c)) {
                let sids = p.sids.iter().filter(|s| s.count == count).map(|s| (true, *s)).collect();
                let (net, flags) = (p.net.clone(), PrefixFlags::empty());
                list.push(ExtPrefix { net, range: Some(count), flags, sids });
            }
        }
        list
    }
    /// Networks and hosts in our router-LSA, and networks to which it has links.
    fn announced_nets(&self, oa: AreaId) -> HashSet<NetAddr> {
        let links = self.router_links(oa).list;
        let stubs = links.iter().filter(|l| l.ty == LinkType::Stub).map(|l| net_from_mask(l.id, l.data));
        let transit = self.active_ifaces(oa).filter(|ifa| self.has_active_network(*ifa));
        stubs.chain(transit.filter_map(|ifa| Some(self.ifaces[ifa].addr.as_ref()?.prefix.clone()))).collect()
    }
}

/// Neither end has an address which belongs to the link only.
fn is_unnumbered(i: &OspfIface) -> bool {
    let has_none = |a: &Rc<Ifa>| a.flags.get().intersects(IfFlags::IA_HOST | IfFlags::IA_PEER);
    i.ty == config::IfaceType::Ptp && i.addr.as_ref().is_some_and(has_none)
}
