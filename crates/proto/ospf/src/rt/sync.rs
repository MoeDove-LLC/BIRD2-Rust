//! Update of the routing table of the core (`rt_sync`).

use super::compare::{OSPF_METRIC1, OSPF_METRIC2, OSPF_ROUTER_ID, OSPF_TAG};
use super::{Hop, Hops, Ort, OspfRoute, RouteKind, Via};
use crate::lsdb::LsaMode;
use crate::proto::{CalcRt, OspfProto};
use crate::*;
use bird_core::log_rl;
use hashbrown::HashMap;

/// Next hops with their checked versions, so that each list shared by many routes
/// is processed once. Original lists are kept to have unique addresses.
#[derive(Default)]
pub(super) struct CheckedHops {
    all: HashMap<*const Hop, (Hops, Via)>,
    /// The last one which has no wrong next hops
    last: Option<Hops>,
}

impl CheckedHops {
    /// Are these the last ones, which are right?
    pub(super) fn is_last(&self, via: &Via) -> bool {
        matches!((via, &self.last), (Via::Hops(a), Some(b)) if a.ptr_eq(b))
    }
    /// Whether an already checked path has at least one usable next hop.
    pub(super) fn has_path(&self, via: &Via) -> bool {
        let Via::Hops(hops) = via else { return false };
        self.all.get(&hops.as_ptr()).is_some_and(|(_, result)| !result.hops().is_empty())
    }
}

/// What the core knows about a route.
#[derive(Clone)]
pub(super) struct Announced {
    kind: RouteKind,
    metric1: u32,
    metric2: u32,
    tag: u32,
    rid: u32,
    via: Via,
}
/// The same with the address of next hops.
type RouteKey = (RouteKind, [u32; 4], *const Hop);

impl Announced {
    fn new(r: &OspfRoute) -> Announced {
        Announced {
            kind: r.kind,
            metric1: r.metric1,
            metric2: r.metric2,
            tag: r.tag,
            rid: r.rid,
            via: r.via.clone(),
        }
    }
    fn numbers(&self) -> [u32; 4] {
        [self.metric1, self.metric2, self.tag, self.rid]
    }
    /// Is the route still the same? The next hops of an equal one replace the old ones,
    /// which are thus freed.
    fn update(&mut self, new: &OspfRoute) -> bool {
        let is_same = self.kind == new.kind
            && self.numbers() == [new.metric1, new.metric2, new.tag, new.rid]
            && self.via.equal(&new.via);
        if is_same && !self.via.is_same(&new.via) {
            self.via = new.via.clone();
        }
        is_same
    }
    fn key(&self) -> RouteKey {
        (self.kind, self.numbers(), self.via.hops().as_ptr())
    }
    fn to_rta(&self, pref: u16, nh: Nexthops) -> Rta {
        let mut a = match self.via {
            Via::Discard => Rta::new_discard(self.kind.source()),
            _ => Rta::new(self.kind.source(), Scope::Universe, Rtd::Unicast),
        };
        a.pref = pref;
        a.nh = nh;
        a.eattrs.set_int(OSPF_METRIC1, 0, EaType::Int, self.metric1);
        if self.kind == RouteKind::Ext2 {
            a.eattrs.set_int(OSPF_METRIC2, 0, EaType::Int, self.metric2);
        }
        if !self.kind.is_internal() {
            a.eattrs.set_int(OSPF_TAG, 0, EaType::Int, self.tag);
        }
        a.eattrs.set_int(OSPF_ROUTER_ID, 0, EaType::RouterId, self.rid);
        a
    }
}

impl Ort {
    /// The core is going to know about the calculated route. Tells whether it has changed.
    fn note_announced(&mut self) -> bool {
        let Some(new) = &self.route else { return self.announced.take().is_some() };
        let is_same = self.announced.as_mut().is_some_and(|old| old.update(new));
        if !is_same {
            self.announced = Some(Announced::new(new));
        }
        !is_same
    }
}

/// Entries of the table to be processed after a calculation.
#[derive(Default)]
pub(super) struct Changes {
    /// Those to be announced, the last one goes first.
    changed: Vec<u32>,
    unused: Vec<u32>,
}
/// How many changes are announced at once. While this protocol is running, the core
/// has to keep copies of routes for it, which are larger than the routes.
const BATCH: usize = 1000;

impl OspfProto {
    /// Announce differences from the last calculation, or everything when `reload` is
    /// set, and remove unused entries and LSAs.
    pub(super) fn sync_routes(&mut self, core: &mut Core, reload: bool, mut checked: CheckedHops) {
        ptrace!(self, core, D_EVENTS, "Starting routing table synchronization");
        // Most routes do not change, so all of them are compared in the order of
        // memory first.
        let mut list = Changes::default();
        for slot in self.rt.routes.slots() {
            let Some(r) = self.rt.routes.slot(slot) else { continue };
            if r.route.as_ref().is_some_and(|n| !checked.is_last(&n.via)) {
                self.check_route(core, slot, &mut checked);
            }
            let Some(r) = self.rt.routes.slot_mut(slot) else { continue };
            if r.note_announced() || reload && r.route.is_some() {
                list.changed.push(slot);
            }
            if !r.is_used() {
                list.unused.push(slot);
            }
        }
        self.rt.routes.sort_slots(&mut list.changed);
        let p = &core.protos[self.id];
        if let Some(ch) = p.main_channel.filter(|ch| reload && core.recheck_imports_first(*ch, [])) {
            // Order the entire reload before splitting it into batches.
            core.order_imports(ch, &mut list.changed, |slot| {
                Some((&self.rt.routes.slot(*slot)?.net, p.main_source.as_ref()?.private_id))
            });
        }
        list.changed.reverse();
        self.rt.changes = list;
        self.flush_with_mode(core, LsaMode::RtCalcStale);
        self.continue_sync(core);
    }
    /// Announce some changes and let the core process them before the rest.
    fn continue_sync(&mut self, core: &mut Core) {
        let changed = &mut self.rt.changes.changed;
        let batch = changed.split_off(changed.len().saturating_sub(BATCH));
        self.announce_routes(core, batch);
        if self.rt.changes.changed.is_empty() {
            return self.finish_changes(core);
        }
        let id = self.id;
        core.defer(move |core| {
            core.with_proto(id, |p: &mut OspfProto, core| p.continue_sync(core));
        });
    }
    /// Announce the rest immediately.
    pub(super) fn finish_sync(&mut self, core: &mut Core) {
        if self.rt.changes.changed.is_empty() {
            return;
        }
        let rest = std::mem::take(&mut self.rt.changes.changed);
        self.announce_routes(core, rest);
        self.finish_changes(core);
    }
    fn finish_changes(&mut self, core: &mut Core) {
        // A new reload queued during this calculation belongs to the next SPF.
        if let Some(ch) = core.protos[self.id].main_channel.filter(|_| self.calcrt != CalcRt::Reload) {
            core.channel_set_import_pending(ch, false);
        }
        let unused = std::mem::take(&mut self.rt.changes.unused);
        core.many_released(unused.len());
        for slot in unused {
            // Some route might have been exported meanwhile.
            if self.rt.routes.slot(slot).is_some_and(|r| !r.is_used()) {
                self.rt.release_id(slot, self.ospf2);
                self.rt.routes.remove_slot(slot);
            }
        }
        self.rt.routes.compact();
        if std::mem::take(&mut self.rt.has_released) && self.rt.has_suppressed {
            self.retry_suppressed(core);
        }
    }
    /// Leave out wrong next hops of a calculated route, and the route when there are no others.
    fn check_route(&mut self, core: &mut Core, slot: u32, checked: &mut CheckedHops) {
        let Some(via) = self.rt.routes.slot(slot).and_then(|r| Some(r.route.as_ref()?.via.clone())) else {
            return;
        };
        if let Via::Discard = via {
            return;
        }
        let new = self.check_hops(core, &via, checked);
        let Some(r) = self.rt.routes.slot_mut(slot) else { return };
        // Configured stub networks are announced to others, but they are not routes.
        r.is_stubnet = matches!(via, Via::Nowhere);
        r.route.take_if(|_| new.hops().is_empty());
        if let Some(n) = &mut r.route {
            n.via = new;
        }
    }
    fn announce_routes(&self, core: &mut Core, slots: Vec<u32>) {
        let p = &core.protos[self.id];
        let (Some(ch), Some(src)) = (p.main_channel, p.main_source.clone()) else { return };
        let pref = core.channels[ch].preference;
        // Many external routes differ just in their networks, and many routes have the
        // same next hops.
        let mut blocks: HashMap<RouteKey, Rc<Rta>> = HashMap::new();
        let mut last: Option<(&Via, Nexthops)> = None;
        for slot in slots.into_iter().rev() {
            let Some(r) = self.rt.routes.slot(slot) else { continue };
            let new = r.announced.as_ref().map(|n| {
                if let Some(attrs) = blocks.get(&n.key()).filter(|_| !n.kind.is_internal()) {
                    return Rte::new(attrs.clone(), &src);
                }
                if last.as_ref().is_none_or(|(via, _)| !via.is_same(&n.via)) {
                    last = Some((&n.via, n.via.hops().iter().map(|h| h.nh.clone()).collect()));
                }
                let nh = last.as_ref().map(|x| x.1.clone()).unwrap_or_default();
                let attrs = core.rta_intern(n.to_rta(pref, nh));
                if !n.kind.is_internal() {
                    blocks.insert(n.key(), attrs.clone());
                }
                Rte::new(attrs, &src)
            });
            core.rte_update_later(ch, r.net.clone(), new, src.clone());
        }
        core.rte_updates_done();
    }

    /// Leave out next hops which are not neighbors. That happens when a router has an
    /// address outside of our network.
    pub(super) fn check_hops(&mut self, core: &mut Core, via: &Via, checked: &mut CheckedHops) -> Via {
        let Via::Hops(hops) = via else { return via.clone() };
        if let Some((_, result)) = checked.all.get(&hops.as_ptr()) {
            return result.clone();
        }
        let list: Vec<Hop> = hops.iter().filter_map(|h| self.check_hop(core, h)).collect();
        let is_unchanged =
            list.len() == hops.len() && list.iter().zip(hops.iter()).all(|(a, b)| a.nh.equal(&b.nh));
        let result = match is_unchanged {
            true => via.clone(),
            false => Via::from_list(list, self.hop_limit()).unwrap_or_default(),
        };
        checked.all.insert(hops.as_ptr(), (hops.clone(), result.clone()));
        checked.last = is_unchanged.then(|| hops.clone());
        result
    }
    fn check_hop(&mut self, core: &mut Core, hop: &Hop) -> Option<Hop> {
        let nh = &hop.nh;
        if nh.gw.is_zero() {
            return Some(hop.clone());
        }
        let is_neighbor = |onlink| {
            let flags = if onlink { NeighFlags::ONLINK } else { NeighFlags::empty() };
            let n = core.neigh_lookup(self.id, nh.gw, nh.iface.as_ref(), flags);
            n.is_some_and(|(scope, _)| scope != Scope::Host)
        };
        if is_neighbor(nh.onlink) {
            return Some(hop.clone());
        }
        // RFC 5838 2.5: a direct interface address of the neighbor may be from another
        // network.
        if !self.ospf2 && nh.gw.is_ip4() && is_neighbor(true) {
            return Some(Hop { nh: Nexthop { onlink: true, ..nh.clone() }, ifa: hop.ifa });
        }
        let iface = nh.iface.as_ref().map_or("?", |i| &i.name);
        log_rl!(&mut self.rt.log_nexthops, Warn, "{}: Invalid next hop {} on {iface}", self.name, nh.gw);
        None
    }
}
