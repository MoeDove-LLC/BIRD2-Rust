//! Next hops which no protocol watches: those chosen by filters (`gw`, `ifname`), and those of
//! BGP which are not on the link of the session. RFC 1812 5.3.12.3 wants routes through an
//! interface which has failed to be removed, so the table watches these interfaces. The routes
//! are marked, and after a change they are examined by the walk which updates recursive next
//! hops. A route which cannot be used waits for the interface as other unresolved ones.

use super::{Rte, TableId};
use crate::attrs::{nexthop_sort, Nexthop, Rta};
use crate::iface::Iface;
use crate::neighbor::NeighFlags;
use crate::Core;
use bird_lib::Scope;
use hashbrown::HashSet;
use std::rc::Rc;

/// What the routes of a table with the flag `WATCHED` depend on.
#[derive(Default)]
pub(crate) struct WatchedHops {
    /// Interfaces by the address of the object. Routes hold them.
    ifaces: HashSet<*const Iface>,
    /// Some of the routes are not used now. Any interface may help them.
    has_lost: bool,
}
impl WatchedHops {
    fn concerns(&self, i: &Rc<Iface>) -> bool {
        self.has_lost || self.ifaces.contains(&Rc::as_ptr(i))
    }
}

impl Core {
    /// Remember interfaces of a route which is going to the table. Tells whether it can be used:
    /// somebody has just found the gateway, but the link may be down.
    pub(super) fn watch_next_hops(&mut self, t: TableId, r: &Rte) -> bool {
        let is_usable = |i: &Rc<Iface>| i.is_up() && self.if_has_link(i);
        let is_ok = r.attrs.nh.iter().filter_map(|nh| nh.iface.as_ref()).all(is_usable);
        let watched = &mut self.tables[t].watched;
        watched.ifaces.extend(r.attrs.nh.iter().filter_map(|nh| nh.iface.as_ref()).map(Rc::as_ptr));
        watched.has_lost |= !is_ok;
        is_ok
    }
    /// An interface, its link or its addresses have changed.
    pub(crate) fn rt_iface_changed(&mut self, i: &Rc<Iface>) {
        let concerned = self.tables.iter().filter(|(_, t)| t.watched.concerns(i));
        for t in concerned.map(|(id, _)| id).collect::<Vec<_>>() {
            self.rt_schedule_nhu(t);
        }
    }
    /// Examine a watched route in the table again. Tells whether it can be used, and gives new
    /// attributes when the gateway is connected to another interface now.
    pub(crate) fn rewatch_next_hops(&mut self, t: TableId, r: &Rte) -> (Option<Rc<Rta>>, bool) {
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
        let watched = &mut self.tables[t].watched;
        let ifaces = attrs.as_ref().unwrap_or(&r.attrs).nh.iter().filter_map(|nh| nh.iface.as_ref());
        watched.ifaces.extend(ifaces.map(Rc::as_ptr));
        watched.has_lost |= !is_ok;
        (attrs, is_ok)
    }
    /// Interface which leads to a next hop, as when a filter sets it.
    fn find_watched(&self, r: &Rte, nh: &Nexthop) -> Option<Rc<Iface>> {
        let known = nh.iface.as_ref();
        let found = if nh.gw.is_zero() {
            known.filter(|i| i.is_up()).cloned()
        } else {
            let flags = if nh.onlink { NeighFlags::ONLINK } else { NeighFlags::empty() };
            let on = known.filter(|_| nh.onlink || nh.gw.is_link_local());
            self.neigh_lookup(r.src.proto, nh.gw, on, flags).filter(|(s, _)| *s != Scope::Host)?.1
        };
        found.filter(|i| self.if_has_link(i))
    }
}
