//! Routes received from neighbors and routes advertised to them.

use crate::iface::{IfaceId, RipIface};
use crate::neighbor::{NeighborId, RipNeighbor};
use crate::{Rip, EA_METRIC, EA_TAG};
use bird_core::arena::Arena;
use bird_core::fib::{FibNode, Vacancy};
use bird_core::lib::list::CompactVec;
use bird_core::prelude::*;
use smallvec::SmallVec;

/// Route received from a neighbor.
#[derive(Clone, Debug)]
pub struct Route {
    pub from: NeighborId,
    pub next_hop: IpAddr,
    pub metric: u32,
    pub tag: u16,
    /// `INFINITY` for routes from demand circuits.
    pub expires: Btime,
    /// From a demand circuit, where it will not be repeated.
    pub is_kept: bool,
}

impl Route {
    fn key(&self) -> RouteKey {
        (self.from, self.next_hop, self.metric, self.tag)
    }
}

/// What attributes of an announced route follow from. The same is valid for others
/// until the configuration changes.
pub type RouteKey = (NeighborId, IpAddr, u32, u16);

/// Does an entry have a route to be advertised?
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Validity {
    /// No.
    #[default]
    Dummy = 0,
    Valid = 1,
    /// It was withdrawn, which is advertised for the garbage time.
    Stale = 2,
}

/// Properties of an advertised route.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Advert {
    pub metric: u32,
    pub tag: u16,
    /// Interfaces the route was learned from by this protocol. The split horizon
    /// is applied there.
    pub from: SmallVec<[IfaceId; 1]>,
    /// Next hop to be told to neighbors on its interface, and the index of that.
    pub next_hop: IpAddr,
    pub ifindex: u32,
}

impl Advert {
    pub fn none(infinity: u32) -> Advert {
        Advert { metric: infinity, tag: 0, from: SmallVec::new(), next_hop: IpAddr::NONE, ifindex: 0 }
    }
    /// Does the difference matter to neighbors on an interface? Values which are the same
    /// everywhere are equal; what remains are the split horizon and the next hop.
    fn differs_on(&self, other: &Advert, id: IfaceId, i: &RipIface) -> bool {
        let is_hidden = |a: &Advert| i.cf.split_horizon && a.from.contains(&id);
        match (is_hidden(self), is_hidden(other)) {
            (true, true) => false,
            (false, false) => {
                let index = i.iface.index.get();
                let next_hop = |a: &Advert| (a.ifindex == index).then_some(a.next_hop);
                i.has_next_hops() && next_hop(self) != next_hop(other)
            }
            _ => true,
        }
    }
}

/// Who has to know about a change of an advertised route.
#[derive(PartialEq, Eq, Debug)]
pub enum Concerned {
    Nobody,
    Everybody,
    /// Neighbors on interfaces where the route looks different than before.
    Somewhere(Rc<Advert>, Rc<Advert>),
}
impl Concerned {
    pub fn includes(&self, id: IfaceId, i: &RipIface) -> bool {
        match self {
            Concerned::Nobody => false,
            Concerned::Everybody => true,
            Concerned::Somewhere(old, new) => old.differs_on(new, id, i),
        }
    }
}

/// Network known to the protocol.
pub struct Entry {
    pub addr: NetAddr,
    /// Received routes ordered by metric. Those with the lowest one are announced
    /// to the core. Others are there just when nobody would repeat them. Most entries of a
    /// router with many own networks have none.
    pub routes: CompactVec<Route>,
    pub valid: Validity,
    /// The route to be advertised, shared by entries where it is the same. It is `None`
    /// before the first one.
    pub out: Option<Rc<Advert>>,
    /// Last change of `out`, and its number in [`crate::changes::Changes`].
    pub changed: Btime,
    pub last_change: u64,
}

impl FibNode for Entry {
    fn addr(&self) -> &NetAddr {
        &self.addr
    }
}

impl Entry {
    fn new(addr: &NetAddr) -> Entry {
        Entry {
            addr: addr.clone(),
            routes: CompactVec::new(),
            valid: Validity::Dummy,
            out: None,
            changed: Btime::ZERO,
            last_change: 0,
        }
    }
    /// When something expires, `INFINITY` for never.
    pub fn deadline(&self, garbage_time: Btime) -> Btime {
        let stale = if self.valid == Validity::Stale { self.changed + garbage_time } else { Btime::INFINITY };
        self.routes.iter().fold(stale, |first, r| first.min(r.expires))
    }
    pub fn is_unused(&self) -> bool {
        self.valid == Validity::Dummy && self.routes.is_empty()
    }
    fn best_metric(&self) -> Option<u32> {
        self.routes.first().map(|r| r.metric)
    }
    /// Routes used at once, `ecmp` being their limit.
    fn announced<'a>(
        &'a self,
        neighbors: &'a Arena<RipNeighbor>,
        ecmp: usize,
    ) -> impl Iterator<Item = (&'a Route, &'a RipNeighbor)> {
        let mut valid = self.routes.iter().filter_map(|r| Some((r, neighbors.get(r.from)?))).peekable();
        let best = valid.peek().map(|(r, _)| r.metric);
        valid.take_while(move |(r, _)| Some(r.metric) == best).take(ecmp.max(1))
    }
    /// Remove routes which are not wanted; tells whether there were some.
    fn retain(
        &mut self,
        neighbors: &mut Arena<RipNeighbor>,
        wanted: impl Fn(&Arena<RipNeighbor>, &Route) -> bool,
    ) -> bool {
        let before = self.routes.len();
        self.routes.retain(|r| {
            let keep = wanted(neighbors, r);
            if !keep {
                forget(neighbors, r);
            }
            keep
        });
        self.routes.len() != before
    }
}

/// Update the number of routes of a neighbor whose route is removed.
fn forget(neighbors: &mut Arena<RipNeighbor>, r: &Route) {
    if let Some(n) = neighbors.get_mut(r.from) {
        n.routes -= 1;
    }
}

impl Rip {
    /// Slot of a network in the table, or the place for an unknown one.
    fn probe(&mut self, net: &NetAddr) -> Result<u32, Vacancy> {
        let next = self.last_slot.wrapping_add(1);
        let is_next = self.table.slot(next).is_some_and(|en| en.addr == *net);
        let slot = if is_next { next } else { self.table.probe(net)? };
        self.last_slot = slot;
        Ok(slot)
    }
    fn find_slot(&mut self, net: &NetAddr) -> Option<u32> {
        self.probe(net).ok()
    }
    fn find_or_insert(&mut self, net: &NetAddr) -> u32 {
        self.probe(net).unwrap_or_else(|place| {
            self.last_slot = self.table.insert(place, Entry::new(net));
            self.last_slot
        })
    }

    /// Tell the core about the best received routes, if there are any, when the running
    /// hook has returned (`rip_announce_rte`).
    pub(crate) fn announce(&mut self, core: &mut Core, slot: u32) {
        let (Some(en), Some(ch)) = (self.table.slot(slot), core.protos[self.id].main_channel) else { return };
        if self.updates.is_empty() {
            core.rte_update_after_hook(self.id, |p: &mut Rip| {
                p.last_update = None;
                std::mem::take(&mut p.updates)
            });
        }
        // Usually, there is one route with the same properties as the previous one.
        if let ([r], Some((keys, attrs))) = (&en.routes[..], &self.last_update) {
            if keys[..] == [r.key()] && self.neighbors.contains(r.from) {
                self.updates.push((ch, en.addr.clone(), Some(attrs.clone())));
                return;
            }
        }
        let ecmp = self.conf().ecmp;
        let routes = || en.announced(&self.neighbors, ecmp);
        let Some((first, from)) = routes().next() else {
            self.updates.push((ch, en.addr.clone(), None));
            return;
        };
        // More routes are usually from the same neighbors as those of the previous network.
        let keys = || routes().map(|(r, _)| r.key());
        if let Some((_, attrs)) = self.last_update.as_ref().filter(|(last, _)| keys().eq(last.iter().copied())) {
            self.updates.push((ch, en.addr.clone(), Some(attrs.clone())));
            return;
        }
        let mut a = Rta::new(Rts::Rip, Scope::Universe, Rtd::Unicast);
        a.pref = core.channels[ch].preference;
        a.from = from.addr;
        a.nh = nexthops_of(routes().filter_map(|(r, n)| {
            let ifa = self.ifaces.get(n.iface)?;
            let weight = if ecmp > 0 { ifa.cf.ecmp_weight } else { 0 };
            Some(Nexthop { gw: r.next_hop, iface: Some(ifa.iface.clone()), weight, ..Nexthop::default() })
        }));
        // The first one is the route; others with the same metric only add next hops. Its tag has
        // to be advertised again (RFC 2453, section 4.2).
        a.eattrs.set_int(EA_METRIC, 0, EaType::Int, first.metric);
        a.eattrs.set_int(EA_TAG, 0, EaType::Int, first.tag.into());
        let (keys, attrs) = (keys().collect(), core.rta_intern(a));
        self.updates.push((ch, en.addr.clone(), Some(attrs.clone())));
        self.last_update = Some((keys, attrs));
    }

    /// New version of a route received from a neighbor (`rip_update_rte`).
    /// `ecmp` is the option of the protocol.
    pub(crate) fn update_route(&mut self, core: &mut Core, net: &NetAddr, new: Route, ecmp: usize) {
        let slot = self.find_or_insert(net);
        let Some(en) = self.table.slot_mut(slot) else { return };
        let neighbors = &mut self.neighbors;
        // Routes of a lost neighbor would compete until the main timer.
        let mut changed = self.has_lost_neighbor && en.retain(neighbors, |n, r| n.contains(r.from));

        let before = en.best_metric();
        let is_visible = |i: usize| i < ecmp.max(1);
        let mut position = None;
        if let Some(i) = en.routes.iter().position(|r| r.from == new.from) {
            let old = &mut en.routes[i];
            if (old.metric, old.tag, old.next_hop) == (new.metric, new.tag, new.next_hop) {
                *old = new;
                if changed {
                    self.announce(core, slot);
                }
                return;
            }
            let old = en.routes.remove(i);
            forget(neighbors, &old);
            changed |= Some(old.metric) == before && is_visible(i);
            position = (old.metric == new.metric).then_some(i);
        }

        let mut i = position.unwrap_or_else(|| en.routes.partition_point(|r| r.metric <= new.metric));
        changed |= en.routes.first().is_none_or(|r| new.metric <= r.metric) && is_visible(i);
        // A worse route is of no use, as it will come again when it is the best. It is removed
        // first, so that there is just one route most of the time.
        let best = en.best_metric().map_or(new.metric, |m| m.min(new.metric));
        let is_useful = |r: &Route| r.is_kept || r.metric == best;
        if en.routes.last().is_some_and(|r| r.metric > best) {
            i = en.routes[..i].iter().filter(|r| is_useful(r)).count();
            en.retain(neighbors, |_, r| is_useful(r));
        }
        if is_useful(&new) {
            if let Some(n) = neighbors.get_mut(new.from) {
                n.routes += 1;
            }
            en.routes.insert(i, new);
        }
        if en.routes.len() <= 1 {
            en.routes.shrink_to_fit();
        }
        if changed {
            self.announce(core, slot);
        }
    }

    /// The neighbor does not have a route any more (`rip_withdraw_rte`).
    pub(crate) fn withdraw_route(&mut self, core: &mut Core, net: &NetAddr, from: NeighborId, ecmp: usize) {
        let Some(slot) = self.find_slot(net) else { return };
        let Some(en) = self.table.slot_mut(slot) else { return };
        let Some(i) = en.routes.iter().position(|r| r.from == from) else { return };
        let is_best = en.best_metric() == Some(en.routes[i].metric);
        let old = en.routes.remove(i);
        if en.routes.is_empty() {
            en.routes.shrink_to_fit();
        }
        forget(&mut self.neighbors, &old);
        // If routes of a lost neighbor are before it, the main timer will announce the rest.
        if is_best && i < ecmp.max(1) {
            self.announce(core, slot);
        }
    }

    /// Let routes of a neighbor on a demand circuit expire unless they are sent
    /// again (`rip_flush_table`).
    pub(crate) fn flush_routes(&mut self, from: NeighborId, expires: Btime) {
        for r in self.table.iter_mut().flat_map(|en| en.routes.iter_mut()) {
            if r.from == from && r.expires == Btime::INFINITY {
                r.expires = expires;
            }
        }
    }

    /// Remove routes which are too old or whose neighbor is lost.
    pub(crate) fn expire_routes(&mut self, slot: u32, now: Btime) -> bool {
        let Some(en) = self.table.slot_mut(slot) else { return false };
        let changed = en.retain(&mut self.neighbors, |n, r| n.contains(r.from) && r.expires > now);
        if changed {
            en.routes.shrink_to_fit();
        }
        changed
    }
    /// Forget an advertised route which was withdrawn long ago, and an entry
    /// which is not needed. Returns the time of the next check.
    pub(crate) fn expire_entry(&mut self, slot: u32, now: Btime, garbage_time: Btime) -> Btime {
        let Some(en) = self.table.slot_mut(slot) else { return Btime::INFINITY };
        if en.valid == Validity::Stale && en.changed + garbage_time <= now {
            en.valid = Validity::Dummy;
        }
        let next = en.deadline(garbage_time);
        if en.is_unused() {
            self.table.remove_slot(slot);
        }
        next
    }

    /// A route exported by the core has changed (`rip_rt_notify`).
    pub(crate) fn route_notify(&mut self, core: &mut Core, net: &NetAddr, new: Option<&Rte>) {
        let (slot, concerned) = if let Some(new) = new {
            let slot = self.find_or_insert(net);
            let from = if new.src.proto == self.id { self.origins(slot) } else { SmallVec::new() };
            let mut last =
                self.last_export.take().filter(|(a, out)| Rc::ptr_eq(a, &new.attrs) && out.from == from);
            let out = if let Some((_, out)) = &last {
                out.clone()
            } else {
                let (advert, is_valid) = self.advert(core, net, new);
                let out = Rc::new(Advert { from, ..advert });
                // Every route with a wrong value is reported.
                last = is_valid.then(|| (new.attrs.clone(), out.clone()));
                out
            };
            self.last_export = last;
            (slot, self.set_advert(slot, Validity::Valid, out, core.now()))
        } else {
            let Some(slot) = self.find_slot(net) else { return };
            if self.table.slot(slot).is_none_or(|en| en.valid != Validity::Valid) {
                return;
            }
            let infinity = self.conf().infinity;
            let out = self.unreachable.get_or_insert_with(|| Rc::new(Advert::none(infinity))).clone();
            (slot, self.set_advert(slot, Validity::Stale, out, core.now()))
        };
        self.trigger_update(core, slot, &concerned);
    }
    /// Interfaces from which the announced route was learned.
    fn origins(&self, slot: u32) -> SmallVec<[IfaceId; 1]> {
        let mut list = SmallVec::new();
        let Some(en) = self.table.slot(slot) else { return list };
        if let [r] = &en.routes[..] {
            list.extend(self.neighbors.get(r.from).map(|n| n.iface));
            return list;
        }
        for (_, n) in en.announced(&self.neighbors, self.conf().ecmp) {
            if !list.contains(&n.iface) {
                list.push(n.iface);
            }
        }
        list
    }
    /// Tells which neighbors have to know about the change.
    fn set_advert(&mut self, slot: u32, valid: Validity, out: Rc<Advert>, now: Btime) -> Concerned {
        let Some(en) = self.table.slot_mut(slot) else { return Concerned::Nobody };
        let concerned = match en.out.take() {
            Some(old) if en.valid != Validity::Dummy => {
                if old == out {
                    Concerned::Nobody
                } else if (old.metric, old.tag) == (out.metric, out.tag) {
                    Concerned::Somewhere(old, out.clone())
                } else {
                    Concerned::Everybody
                }
            }
            _ => Concerned::Everybody,
        };
        en.valid = valid;
        if concerned != Concerned::Nobody {
            en.changed = now;
        }
        en.out = Some(out);
        concerned
    }
    /// Advertised properties of an exported route, and whether its attributes are right. A
    /// route may be exported with the infinite metric, when a filter sets it; such one is
    /// still valid.
    fn advert(&self, core: &Core, net: &NetAddr, r: &Rte) -> (Advert, bool) {
        let infinity = self.conf().infinity;
        let mut is_valid = true;
        let mut metric = r.attrs.eattrs.get_int(EA_METRIC, 1);
        let mut tag = r.attrs.eattrs.get_int(EA_TAG, 0);
        if !(1..=infinity).contains(&metric) {
            log_warn!("{}: Invalid rip_metric value {metric} for route {net}", self.name(core));
            metric = if metric == 0 { 1 } else { infinity };
            is_valid = false;
        }
        if tag > 0xffff {
            log_warn!("{}: Invalid rip_tag value {tag} for route {net}", self.name(core));
            (metric, tag) = (infinity, 0);
            is_valid = false;
        }
        // Others would send packets without our labels, so the gateway may not know the network.
        let nh = r.attrs.nexthop().filter(|nh| nh.labels.is_empty());
        let out = Advert {
            metric,
            tag: tag as u16,
            from: SmallVec::new(),
            next_hop: nh.map_or(IpAddr::NONE, |n| n.gw),
            ifindex: nh.and_then(|n| n.iface.as_ref()).map_or(0, |i| i.index.get()),
        };
        (out, is_valid)
    }
}
