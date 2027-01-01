//! Next hops which no protocol watches: those chosen by filters (`gw`, `ifname`), and those of
//! BGP other than the session peer. RFC 1812 5.3.12.3 wants routes through an
//! interface which has failed to be removed, so the table watches these interfaces. The routes
//! are marked, and after a change they are examined by the walk which updates recursive next
//! hops. A route which cannot be used waits for the interface as other unresolved ones.

use super::{update::Reason, Rte, TableId};
use crate::attrs::{nexthop_sort, Nexthop, Rta};
use crate::iface::{Ifa, Iface, IfaceTable};
use crate::neighbor::NeighFlags;
use crate::proto::ProtoId;
use crate::Core;
use bird_lib::{bits::Bmap, Scope};
use hashbrown::{HashMap, HashSet};
use std::collections::BTreeMap;
use std::rc::Rc;

/// What the routes of a table with the flag `WATCHED` depend on.
#[derive(Default)]
pub(crate) struct WatchedHops {
    /// Only allocated for watched policy rewrites or denials. Route ids
    /// survive an attribute change, but are released on removal.
    policy: Option<Box<PolicyRoutes>>,
    /// A replacement with the same name reuses the Iface object. Keep
    /// its first observed index until all users have been rechecked.
    ifaces: HashMap<*const Iface, u32>,
    previous: HashMap<*const Iface, u32>,
    /// Interfaces selected by an unbound gateway, which can move to
    /// a better matching network on another interface.
    unbound: HashSet<*const Iface>,
    /// Some of the routes are not used now. Any interface may help them.
    has_lost: bool,
}

#[derive(Default)]
struct PolicyRoutes {
    rewritten: Bmap,
    blocked: Bmap,
    /// A new input can arrive after an interface was renumbered but
    /// before the walk has visited this route. Consumed by that walk.
    confirmed: BTreeMap<u32, u32>,
}

impl WatchedHops {
    pub(super) fn received(&mut self, id: u32, reason: Reason, r: &Rte) {
        if reason == Reason::Rewritten {
            let p = self.policy.get_or_insert_default();
            p.rewritten.set(id);
            p.blocked.clear(id);
            p.confirmed.remove(&id);
            if let Some(i) = r.attrs.nexthop().and_then(|nh| nh.iface.as_ref()) {
                let index = i.index.get();
                if [&self.ifaces, &self.previous]
                    .iter()
                    .any(|m| m.get(&Rc::as_ptr(i)).is_some_and(|old| *old != index))
                {
                    p.confirmed.insert(id, index);
                }
            }
        } else if reason == Reason::Update {
            self.forget(id);
        }
    }

    pub(super) fn forget(&mut self, id: u32) {
        if let Some(p) = &mut self.policy {
            p.rewritten.clear(id);
            p.blocked.clear(id);
            p.confirmed.remove(&id);
        }
    }

    pub(super) fn rewritten(&self, id: u32) -> bool {
        self.policy.as_ref().is_some_and(|p| p.rewritten.test(id))
    }

    pub(super) fn block(&mut self, id: u32, missing_hop: bool) {
        self.policy.get_or_insert_default().blocked.set(id);
        self.has_lost |= missing_hop;
    }

    pub(super) fn begin_update(&mut self) {
        std::mem::swap(&mut self.previous, &mut self.ifaces);
        self.ifaces.clear();
        self.unbound.clear();
        self.has_lost = false;
    }
}

impl super::Table {
    pub(crate) fn finish_watched_update(&mut self) {
        self.watched.previous.clear();
        if self.nhu.is_idle() {
            if let Some(p) = &mut self.watched.policy {
                p.confirmed.clear();
            }
        }
    }

    pub(crate) fn gateway_blocked(&self, id: u32) -> bool {
        self.watched.policy.as_ref().is_some_and(|p| p.blocked.test(id))
    }

    pub(crate) fn gateway_needs_input(&self, id: u32) -> bool {
        self.gateway_blocked(id) && self.watched.rewritten(id)
    }

    pub(crate) fn watched_index_changed(&mut self, r: &Rte) -> bool {
        let confirmed = self.watched.policy.as_mut().and_then(|p| p.confirmed.remove(&r.id));
        r.attrs.nh.iter().enumerate().any(|(k, nh)| {
            let Some(i) = &nh.iface else { return false };
            let old =
                confirmed.filter(|_| k == 0).or_else(|| self.watched.previous.get(&Rc::as_ptr(i)).copied());
            old.is_some_and(|index| index != i.index.get())
        })
    }
}

fn is_unbound(nh: &Nexthop) -> bool {
    !nh.gw.is_zero() && !nh.onlink && !nh.gw.is_link_local()
}

impl Core {
    /// Does the protocol check the link of next hops? This is its option `check link`, which
    /// concerns those chosen by filters for its routes, too.
    pub fn proto_set_check_link(&mut self, pid: ProtoId, is_on: bool) {
        if std::mem::replace(&mut self.protos[pid].checks_link, is_on) != is_on {
            let concerned = self.tables.iter().filter(|(_, t)| !t.watched.ifaces.is_empty());
            for t in concerned.map(|(id, _)| id).collect::<Vec<_>>() {
                self.rt_schedule_nhu(t);
            }
        }
    }
    /// An interface, its link or its addresses have changed.
    pub(crate) fn rt_iface_changed(&mut self, i: &Rc<Iface>, added: &[Rc<Ifa>]) {
        self.rt_recheck_watched(i, |ifs| {
            added.iter().flat_map(|a| ifs.covering(a)).map(Rc::as_ptr).collect()
        });
    }
    /// A previously reserved address may now have a better match on this interface.
    pub(crate) fn rt_ifa_removed(&mut self, i: &Rc<Iface>, a: &Ifa) {
        self.rt_recheck_watched(i, |ifs| {
            a.reserved_addresses()
                .filter(|ip| i.is_up() && ifs.covering_ip(*ip).any(|other| Rc::ptr_eq(i, other)))
                .flat_map(|ip| ifs.covering_ip(ip))
                .map(Rc::as_ptr)
                .collect()
        });
    }
    fn rt_recheck_watched(&mut self, i: &Rc<Iface>, overlaps: impl Fn(&IfaceTable) -> HashSet<*const Iface>) {
        self.policy_changed();
        // A more specific match can only displace a covering one. Use
        // the connected networks index once for all tables instead of
        // keeping a second index of every gateway received from peers.
        let mut covering = None;
        let concerned = self.tables.iter().filter(|(_, t)| {
            let w = &t.watched;
            if w.has_lost || w.ifaces.contains_key(&Rc::as_ptr(i)) {
                return true;
            }
            if w.unbound.is_empty() {
                return false;
            }
            !w.unbound.is_disjoint(covering.get_or_insert_with(|| overlaps(&self.ifaces)))
        });
        for t in concerned.map(|(id, _)| id).collect::<Vec<_>>() {
            self.rt_schedule_nhu(t);
        }
    }
    /// Remember interfaces of a watched route, which is in the table or is going there. Tells
    /// whether it can be used, and gives new attributes when the gateway is connected to another
    /// interface now. One from an import table may have been received long ago.
    pub(crate) fn watch_next_hops(&mut self, t: TableId, r: &Rte) -> (Option<Rc<Rta>>, bool) {
        let (attrs, is_ok) = self.resolve_watched(r);
        let watched = &mut self.tables[t].watched;
        for nh in attrs.as_ref().unwrap_or(&r.attrs).nh.iter() {
            let Some(iface) = &nh.iface else { continue };
            let i = Rc::as_ptr(iface);
            watched.ifaces.entry(i).or_insert(iface.index.get());
            if is_unbound(nh) {
                watched.unbound.insert(i);
            }
        }
        watched.has_lost |= !is_ok;
        (attrs, is_ok)
    }
    /// Refresh the raw input before running policy without subscribing
    /// to a next hop which the policy may replace.
    pub(super) fn resolve_watched(&mut self, r: &Rte) -> (Option<Rc<Rta>>, bool) {
        // A copy made by a pipe may stay for a while longer than the protocol.
        let has_proto = self.protos.contains(r.src.proto);
        let mut moved = None;
        let mut is_ok = true;
        for (k, nh) in r.attrs.nh.iter().enumerate().filter(|_| has_proto) {
            match (self.find_watched(r, nh), &nh.iface) {
                (None, _) => is_ok = false,
                (Some(new), Some(old)) if !Rc::ptr_eq(&new, old) => {
                    moved.get_or_insert_with(|| (*r.attrs).clone()).nh[k].iface = Some(new);
                }
                _ => {}
            }
        }
        let attrs = moved.map(|mut a| {
            nexthop_sort(&mut a.nh);
            self.rta_lookup(Rc::new(a))
        });
        (attrs, is_ok)
    }
    /// Interface which leads to a next hop, as when a filter sets it.
    pub(super) fn find_watched(&self, r: &Rte, nh: &Nexthop) -> Option<Rc<Iface>> {
        let known = nh.iface.as_ref();
        let found = if nh.gw.is_zero() {
            known.filter(|i| i.is_up()).cloned()
        } else {
            let flags = if nh.onlink { NeighFlags::ONLINK } else { NeighFlags::empty() };
            let on = known.filter(|_| !is_unbound(nh));
            self.neigh_lookup(r.src.proto, nh.gw, on, flags).filter(|(s, _)| *s != Scope::Host)?.1
        };
        found.filter(|i| self.if_has_link(i) || !self.protos[r.src.proto].checks_link)
    }
}
