//! Routes received from neighbors and routes advertised to them.

use crate::neighbor::{NeighborId, RipNeighbor};
use crate::{Rip, EA_METRIC, EA_TAG};
use bird_core::arena::Arena;
use bird_core::fib::FibNode;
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
#[derive(Clone, Debug)]
pub struct Advert {
    pub metric: u32,
    pub tag: u16,
    /// Interfaces the route was learned from by this protocol. The split horizon
    /// is applied there.
    pub from: SmallVec<[Rc<Iface>; 1]>,
    /// Next hop to be told to neighbors on its interface.
    pub iface: Option<Rc<Iface>>,
    pub next_hop: IpAddr,
}

impl PartialEq for Advert {
    fn eq(&self, o: &Advert) -> bool {
        (self.metric, self.tag, self.next_hop) == (o.metric, o.tag, o.next_hop)
            && same_iface(self.iface.as_ref(), o.iface.as_ref())
            && self.from.len() == o.from.len()
            && self.from.iter().zip(&o.from).all(|(a, b)| Rc::ptr_eq(a, b))
    }
}

impl Advert {
    fn none(infinity: u32) -> Advert {
        Advert { metric: infinity, tag: 0, from: SmallVec::new(), iface: None, next_hop: IpAddr::NONE }
    }
    pub fn is_from(&self, i: &Rc<Iface>) -> bool {
        self.from.iter().any(|x| Rc::ptr_eq(x, i))
    }
}

/// Network known to the protocol.
pub struct Entry {
    pub addr: NetAddr,
    /// Received routes ordered by metric. Those with the lowest one are announced
    /// to the core. Others are there just when nobody would repeat them.
    pub routes: SmallVec<[Route; 1]>,
    pub valid: Validity,
    pub out: Advert,
    /// Last change of `out`.
    pub changed: Btime,
}

impl FibNode for Entry {
    fn addr(&self) -> &NetAddr {
        &self.addr
    }
}

impl Entry {
    fn new(addr: &NetAddr, infinity: u32) -> Entry {
        Entry {
            addr: addr.clone(),
            routes: SmallVec::new(),
            valid: Validity::Dummy,
            out: Advert::none(infinity),
            changed: Btime::ZERO,
        }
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
    /// Tell the core about the best received routes, if there are any
    /// (`rip_announce_rte`).
    pub(crate) fn announce(&self, core: &mut Core, slot: u32) {
        let Some(en) = self.table.slot(slot) else { return };
        let ecmp = self.conf().ecmp;
        let Some(&(first, from)) = en.announced(&self.neighbors, ecmp).peekable().peek() else {
            return core.rte_update_main(self.id, &en.addr, None);
        };
        let mut a = Rta::new(Rts::Rip, Scope::Universe, Rtd::Unicast);
        a.pref = core.protos[self.id].main_channel.map_or(0, |c| core.channels[c].preference);
        a.from = from.addr;
        let mut tag = first.tag;
        for (r, n) in en.announced(&self.neighbors, ecmp) {
            let Some(ifa) = self.ifaces.get(n.iface) else { continue };
            let weight = if ecmp > 0 { ifa.cf.ecmp_weight } else { 0 };
            let nh = Nexthop { gw: r.next_hop, iface: Some(ifa.iface.clone()), weight, ..Nexthop::default() };
            nexthop_insert(&mut a.nh, nh);
            if r.tag != tag {
                tag = 0;
            }
        }
        a.eattrs.set_int(EA_METRIC, 0, EaType::Int, first.metric);
        a.eattrs.set_int(EA_TAG, 0, EaType::Int, tag.into());
        core.rte_update_main(self.id, &en.addr, Some(a));
    }

    /// New version of a route received from a neighbor (`rip_update_rte`).
    pub(crate) fn update_route(&mut self, core: &mut Core, net: &NetAddr, new: Route) {
        let (ecmp, infinity) = (self.conf().ecmp, self.conf().infinity);
        let slot = self.table.get_or_insert(net, || Entry::new(net, infinity));
        let Some(en) = self.table.slot_mut(slot) else { return };
        let neighbors = &mut self.neighbors;
        // Routes of a lost neighbor would compete until the main timer.
        let mut changed = en.retain(neighbors, |n, r| n.contains(r.from));

        let before = en.best_metric();
        let is_visible = |i: usize| i == 0 || ecmp > 0;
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

        let i = position.unwrap_or_else(|| en.routes.partition_point(|r| r.metric <= new.metric));
        changed |= en.routes.first().is_none_or(|r| new.metric <= r.metric) && is_visible(i);
        if let Some(n) = neighbors.get_mut(new.from) {
            n.routes += 1;
        }
        en.routes.insert(i, new);
        // A worse route is of no use, as it will come again when it is the best.
        let best = en.best_metric();
        en.retain(neighbors, |_, r| r.is_kept || Some(r.metric) == best);
        if changed {
            self.announce(core, slot);
        }
    }

    /// The neighbor does not have a route any more (`rip_withdraw_rte`).
    pub(crate) fn withdraw_route(&mut self, core: &mut Core, net: &NetAddr, from: NeighborId) {
        let ecmp = self.conf().ecmp;
        let Some(slot) = self.table.find_slot(net) else { return };
        let Some(en) = self.table.slot_mut(slot) else { return };
        let Some(i) = en.routes.iter().position(|r| r.from == from) else { return };
        let is_best = en.best_metric() == Some(en.routes[i].metric);
        let old = en.routes.remove(i);
        forget(&mut self.neighbors, &old);
        if is_best && (i == 0 || ecmp > 0) {
            self.announce(core, slot);
        }
    }

    /// Let routes of a neighbor on a demand circuit expire unless they are sent
    /// again (`rip_flush_table`).
    pub(crate) fn flush_routes(&mut self, from: NeighborId, expires: Btime) {
        for r in self.table.iter_mut().flat_map(|en| &mut en.routes) {
            if r.from == from && r.expires == Btime::INFINITY {
                r.expires = expires;
            }
        }
    }

    /// Remove routes which are too old or whose neighbor is lost.
    pub(crate) fn expire_routes(&mut self, slot: u32, now: Btime) -> bool {
        let Some(en) = self.table.slot_mut(slot) else { return false };
        en.retain(&mut self.neighbors, |n, r| n.contains(r.from) && r.expires > now)
    }
    /// Forget an advertised route which was withdrawn long ago, and an entry
    /// which is not needed. Returns the time of the next check.
    pub(crate) fn expire_entry(&mut self, slot: u32, now: Btime, garbage_time: Btime) -> Btime {
        let Some(en) = self.table.slot_mut(slot) else { return Btime::INFINITY };
        let mut next = en.routes.iter().map(|r| r.expires).min().unwrap_or(Btime::INFINITY);
        if en.valid == Validity::Stale {
            let expires = en.changed + garbage_time;
            if expires <= now {
                en.valid = Validity::Dummy;
            } else {
                next = next.min(expires);
            }
        }
        if en.valid == Validity::Dummy && en.routes.is_empty() {
            self.table.remove_slot(slot);
        }
        next
    }

    /// A route exported by the core has changed (`rip_rt_notify`).
    pub(crate) fn route_notify(&mut self, core: &mut Core, net: &NetAddr, new: Option<&Rte>) {
        let infinity = self.conf().infinity;
        let is_changed = if let Some(new) = new {
            let mut out = self.advert(core, net, new);
            let slot = self.table.get_or_insert(net, || Entry::new(net, infinity));
            if new.src.proto == self.id {
                out.from = self.origins(slot);
            }
            self.set_advert(slot, Validity::Valid, out, core.now())
        } else {
            let Some(slot) = self.table.find_slot(net) else { return };
            if self.table.slot(slot).is_none_or(|en| en.valid != Validity::Valid) {
                return;
            }
            self.set_advert(slot, Validity::Stale, Advert::none(infinity), core.now())
        };
        if is_changed {
            self.trigger_update(core);
        }
    }
    /// Interfaces from which the announced route was learned.
    fn origins(&self, slot: u32) -> SmallVec<[Rc<Iface>; 1]> {
        let mut list = SmallVec::<[Rc<Iface>; 1]>::new();
        let routes = self.table.slot(slot).into_iter();
        for (_, n) in routes.flat_map(|en| en.announced(&self.neighbors, self.conf().ecmp)) {
            let Some(ifa) = self.ifaces.get(n.iface) else { continue };
            if !list.iter().any(|i| Rc::ptr_eq(i, &ifa.iface)) {
                list.push(ifa.iface.clone());
            }
        }
        list
    }
    /// Tells whether neighbors have to know about the change.
    fn set_advert(&mut self, slot: u32, valid: Validity, out: Advert, now: Btime) -> bool {
        let Some(en) = self.table.slot_mut(slot) else { return false };
        let is_new = en.valid == Validity::Dummy || en.out != out;
        if is_new {
            en.changed = now;
        }
        (en.valid, en.out) = (valid, out);
        is_new
    }
    /// Advertised properties of an exported route. A route may be exported with
    /// the infinite metric, when a filter sets it; such one is still valid.
    fn advert(&self, core: &Core, net: &NetAddr, r: &Rte) -> Advert {
        let infinity = self.conf().infinity;
        let mut metric = r.attrs.eattrs.get_int(EA_METRIC, 1);
        let mut tag = r.attrs.eattrs.get_int(EA_TAG, 0);
        if metric > infinity {
            log_warn!("{}: Invalid rip_metric value {metric} for route {net}", self.name(core));
            metric = infinity;
        }
        if tag > 0xffff {
            log_warn!("{}: Invalid rip_tag value {tag} for route {net}", self.name(core));
            (metric, tag) = (infinity, 0);
        }
        let nh = r.attrs.nexthop();
        Advert {
            metric,
            tag: tag as u16,
            from: SmallVec::new(),
            iface: nh.and_then(|n| n.iface.clone()),
            next_hop: nh.map_or(IpAddr::NONE, |n| n.gw),
        }
    }
}
