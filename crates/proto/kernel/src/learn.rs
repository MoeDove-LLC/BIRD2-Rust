//! Routes learned from the kernel ("inherited" or "alien" routes).
//!
//! The kernel may have more routes to a network, usually with different
//! metrics. All of them are kept in the order of the kernel, the first one with
//! the lowest metric is announced.

use bird_core::attrs::Rta;
use bird_core::fib::{Depth, Fib, FibNode, FibWalk};
use bird_core::lib::NetAddr;
use bird_core::prelude::{ChannelId, Core};
use smallvec::SmallVec;
use std::rc::Rc;

/// A learned route.
#[derive(Clone, Debug)]
pub(crate) struct Alien {
    /// The kernel metric.
    pub metric: u32,
    /// Interned attributes.
    pub attrs: Rc<Rta>,
}
impl PartialEq for Alien {
    fn eq(&self, o: &Alien) -> bool {
        self.metric == o.metric && Rc::ptr_eq(&self.attrs, &o.attrs)
    }
}

type Routes = SmallVec<[Alien; 1]>;

/// The beginning of a dump normally matches the live routes, in order. Only
/// build a new list when the first difference is found.
#[derive(Clone, Copy)]
enum Scanned {
    Prefix(u32),
    Pending(u32),
}

struct AlienNet {
    addr: NetAddr,
    routes: Routes,
    announced: Option<Rc<Rta>>,
    /// The last scan which found a route to this network.
    scan: u32,
    found: Scanned,
}
impl FibNode for AlienNet {
    fn addr(&self) -> &NetAddr {
        &self.addr
    }
}
impl AlienNet {
    fn new(n: &NetAddr) -> AlienNet {
        AlienNet {
            addr: n.clone(),
            routes: Routes::new(),
            announced: None,
            scan: 0,
            found: Scanned::Prefix(0),
        }
    }
    /// What to announce if it is not announced already.
    fn change(&mut self, force: bool) -> Option<Change> {
        let best = self.routes.iter().min_by_key(|r| r.metric).map(|r| r.attrs.clone());
        let same = match (&best, &self.announced) {
            (Some(a), Some(b)) => Rc::ptr_eq(a, b) && !force,
            (None, None) => true,
            _ => false,
        };
        self.announced.clone_from(&best);
        (!same).then_some(best)
    }
}

/// New route of a network, `None` to withdraw it.
pub(crate) type Change = Option<Rc<Rta>>;

/// How a route found by a scan compares to known ones.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Found {
    Seen,
    Updated,
    Created,
}

/// Position of a new route among those with the same metric.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Place {
    First,
    Last,
    /// Instead of the first one.
    Replace,
}

/// Result of a notification.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Async {
    Same,
    Updated,
    Created,
    Removed,
    /// There is no such route.
    Unknown,
}

#[derive(Default)]
pub(crate) struct Aliens {
    nets: Fib<AlienNet>,
    /// Number of the running or the last scan.
    scan: u32,
    /// Slot and replacement list for each changed network. Notifications are
    /// processed after the synchronous dump finishes or is abandoned.
    pending: Vec<(u32, Routes)>,
}

#[derive(Default)]
pub(crate) struct Prune {
    walk: FibWalk,
    ordered: Option<std::vec::IntoIter<u32>>,
    reload: bool,
}

impl Aliens {
    /// Load entries of networks to the cache of the processor.
    pub fn prefetch<'a>(&self, nets: impl Iterator<Item = &'a NetAddr>) {
        self.nets.prefetch_nets(nets, Depth::Routes);
    }
    pub fn start_scan(&mut self) {
        debug_assert!(self.pending.is_empty());
        if self.scan == u32::MAX {
            // A stale index must never refer to a later scan's pending list.
            for net in self.nets.iter_mut() {
                net.scan = 0;
            }
            self.scan = 0;
        }
        self.scan += 1;
    }
    pub fn abort_scan(&mut self) {
        for (slot, _) in std::mem::take(&mut self.pending) {
            // A new network has no live routes yet.
            if self.nets.slot(slot).is_some_and(|net| net.routes.is_empty()) {
                self.nets.remove_slot(slot);
            }
        }
        self.nets.compact();
    }
    /// `krt_learn_scan`
    pub fn scanned(&mut self, n: &NetAddr, new: Alien) -> Found {
        let slot = self.nets.get_or_insert(n, || AlienNet::new(n));
        let Some(net) = self.nets.slot_mut(slot) else { return Found::Created };
        if net.scan != self.scan {
            (net.scan, net.found) = (self.scan, Scanned::Prefix(0));
        }
        let index = match net.found {
            Scanned::Prefix(i) if net.routes.get(i as usize) == Some(&new) => {
                net.found = Scanned::Prefix(i + 1);
                return Found::Seen;
            }
            Scanned::Prefix(i) => {
                let index = self.pending.len() as u32;
                self.pending.push((slot, net.routes[..i as usize].iter().cloned().collect()));
                net.found = Scanned::Pending(index);
                index
            }
            Scanned::Pending(index) => index,
        };
        let routes = &mut self.pending[index as usize].1;
        let result = if net.routes.contains(&new) {
            Found::Seen
        } else if net.routes.iter().chain(routes.iter()).any(|r| r.metric == new.metric) {
            Found::Updated
        } else {
            Found::Created
        };
        routes.push(new);
        result
    }
    /// A new candidate may need a slot released at the very end of the
    /// dump. Keep just changed slots until their turn to be announced.
    pub fn begin_prune(&self, core: &Core, main: Option<ChannelId>, reload: bool) -> Prune {
        let Some(ch) = main.filter(|&ch| core.recheck_imports_first(ch, [])) else {
            return Prune { reload, ..Prune::default() };
        };
        let mut walk = FibWalk::of_addresses();
        let mut slots = Vec::with_capacity(if reload { self.nets.len() } else { 0 });
        while let Some((slot, net)) = self.nets.next_node(&mut walk) {
            let unchanged = net.scan == self.scan
                && matches!(net.found, Scanned::Prefix(n) if n as usize == net.routes.len());
            if reload || !unchanged {
                slots.push(slot);
            }
        }
        core.order_imports(ch, &mut slots, |slot| Some((&self.nets.slot(*slot)?.addr, 0)));
        Prune { walk, ordered: Some(slots.into_iter()), reload }
    }

    /// Forget routes which were not found by the finished scan, network by network
    /// (`krt_learn_prune`). Returns the next change of an announced route, or the next one
    /// at all for a reload.
    pub fn finish_scan(&mut self, prune: &mut Prune) -> Option<(NetAddr, Change)> {
        while let Some(slot) = match &mut prune.ordered {
            Some(slots) => slots.next(),
            None => self.nets.next_node(&mut prune.walk).map(|(slot, _)| slot),
        } {
            let Some(net) = self.nets.slot_mut(slot) else { continue };
            if net.scan != self.scan {
                net.routes.clear();
            } else {
                match net.found {
                    Scanned::Prefix(len) => net.routes.truncate(len as usize),
                    Scanned::Pending(i) => net.routes = std::mem::take(&mut self.pending[i as usize].1),
                }
            }
            let change = net.change(prune.reload).map(|c| (net.addr.clone(), c));
            if net.routes.is_empty() {
                self.nets.remove_slot(slot);
            }
            if change.is_some() {
                return change;
            }
        }
        self.pending = Vec::new();
        self.nets.compact();
        None
    }

    /// A route was added to the kernel table (`krt_learn_async`).
    pub fn add(&mut self, n: &NetAddr, new: Alien, place: Place) -> (Async, Option<Change>) {
        let slot = self.nets.get_or_insert(n, || AlienNet::new(n));
        let Some(net) = self.nets.slot_mut(slot) else { return (Async::Unknown, None) };
        let same = |r: &Alien| r.metric == new.metric;
        if net.routes.contains(&new) {
            return (Async::Same, net.change(false));
        }
        let result = match (net.routes.iter().position(same), place) {
            (Some(i), Place::Replace) => {
                net.routes[i] = new;
                Async::Updated
            }
            (Some(i), Place::First) => {
                net.routes.insert(i, new);
                Async::Created
            }
            _ => {
                net.routes.push(new);
                Async::Created
            }
        };
        (result, net.change(false))
    }
    /// A route was removed. `rest` gives what remains when just some next hops
    /// of the route were removed.
    pub fn remove(&mut self, n: &NetAddr, gone: &Alien, rest: Option<Alien>) -> (Async, Option<Change>) {
        let slot = self.nets.find_slot(n);
        let Some((slot, net)) = slot.and_then(|i| Some((i, self.nets.slot_mut(i)?))) else {
            return (Async::Unknown, None);
        };
        let routes = &mut net.routes;
        let Some(i) = routes.iter().position(|r| r == gone) else { return (Async::Unknown, None) };
        let result = match rest {
            Some(r) => {
                routes[i] = r;
                Async::Updated
            }
            None => {
                routes.remove(i);
                Async::Removed
            }
        };
        let change = net.change(false);
        if net.routes.is_empty() {
            self.nets.remove_slot(slot);
        }
        if self.nets.is_empty() {
            // Return the memory.
            self.nets = Fib::default();
        }
        (result, change)
    }

    /// Routes to a network in the order of the kernel.
    pub fn routes(&self, n: &NetAddr) -> &[Alien] {
        self.nets.find(n).map_or(&[], |n| &n.routes)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&NetAddr, &Alien)> {
        self.nets.iter().flat_map(|net| net.routes.iter().map(move |r| (&net.addr, r)))
    }
    /// Forget everything and return networks which were announced.
    pub fn clear(&mut self) -> Vec<NetAddr> {
        self.pending = Vec::new();
        let nets = std::mem::take(&mut self.nets);
        nets.iter().filter(|n| n.announced.is_some()).map(|n| n.addr.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_core::attrs::{Rtd, Rts};
    use bird_core::lib::{Ip4, Scope};

    fn net(i: u8) -> NetAddr {
        NetAddr::ip4(Ip4::new(10, i, 0, 0), 16)
    }
    fn alien(metric: u32) -> Alien {
        Alien { metric, attrs: Rc::new(Rta::new(Rts::Inherit, Scope::Universe, Rtd::Blackhole)) }
    }
    fn scan(a: &mut Aliens, routes: &[(u8, &Alien)], reload: bool) -> (Vec<Found>, Vec<(NetAddr, Change)>) {
        a.start_scan();
        let found = routes.iter().map(|(n, r)| a.scanned(&net(*n), (*r).clone())).collect();
        let mut walk = Prune { reload, ..Prune::default() };
        let mut changes: Vec<_> = std::iter::from_fn(|| a.finish_scan(&mut walk)).collect();
        changes.sort_by(|a, b| a.0.cmp(&b.0));
        (found, changes)
    }

    #[test]
    fn scans() {
        let mut a = Aliens::default();
        let (x, y, z) = (alien(10), alien(5), alien(5));
        let (found, changes) = scan(&mut a, &[(1, &x), (1, &y), (2, &x)], false);
        assert_eq!(found, [Found::Created; 3]);
        assert_eq!(changes, [(net(1), Some(y.attrs.clone())), (net(2), Some(x.attrs.clone()))]);
        assert!(Rc::ptr_eq(changes[0].1.as_ref().unwrap(), &y.attrs));

        // No change, or a reload of everything.
        assert_eq!(scan(&mut a, &[(1, &x), (1, &y), (2, &x)], false), (vec![Found::Seen; 3], vec![]));
        assert_eq!(scan(&mut a, &[(1, &x), (1, &y), (2, &x)], true).1.len(), 2);

        // Two routes with the same metric do not replace each other, the first
        // one is used.
        let (found, changes) = scan(&mut a, &[(1, &z), (1, &y)], false);
        assert_eq!(found, [Found::Updated, Found::Seen]);
        assert_eq!(changes, [(net(1), Some(z.attrs.clone())), (net(2), None)]);
        assert_eq!(scan(&mut a, &[(1, &z), (1, &y)], false), (vec![Found::Seen; 2], vec![]));
        assert_eq!(a.clear(), [net(1)]);
        assert!(a.routes(&net(1)).is_empty());
    }

    #[test]
    fn notifications() {
        let mut a = Aliens::default();
        let (x, y, z) = (alien(10), alien(10), alien(5));
        let n = net(1);
        let some = |x: &Alien| Some(Some(x.attrs.clone()));
        assert_eq!(a.add(&n, x.clone(), Place::Last), (Async::Created, some(&x)));
        assert_eq!(a.add(&n, x.clone(), Place::Last), (Async::Same, None));
        assert_eq!(a.add(&n, y.clone(), Place::Last), (Async::Created, None));
        assert_eq!(a.remove(&n, &x, None), (Async::Removed, some(&y)));
        assert_eq!(a.remove(&n, &x, None), (Async::Unknown, None));
        assert_eq!(a.add(&n, x.clone(), Place::First), (Async::Created, some(&x)));
        assert_eq!(a.add(&n, z.clone(), Place::Replace), (Async::Created, some(&z)));
        let w = alien(10);
        assert_eq!(a.add(&n, w.clone(), Place::Replace), (Async::Updated, None));
        assert_eq!(a.routes(&n), [w.clone(), y.clone(), z.clone()]);
        // Only some next hops of a route were removed.
        let rest = alien(5);
        assert_eq!(a.remove(&n, &z, Some(rest.clone())), (Async::Updated, some(&rest)));
        assert_eq!(a.remove(&n, &rest, None), (Async::Removed, some(&w)));
        assert_eq!(a.remove(&n, &w, None), (Async::Removed, some(&y)));
        assert_eq!(a.remove(&n, &y, None), (Async::Removed, Some(None)));
        assert_eq!(a.remove(&n, &y, None), (Async::Unknown, None));
        assert_eq!(a.iter().count(), 0);
        // Everything is consistent with a following scan.
        assert_eq!(scan(&mut a, &[(1, &x)], false).0, [Found::Created]);
    }

    /// The order is always that of the last scan, and a scan which fails changes nothing.
    #[test]
    fn order_of_routes() {
        let mut a = Aliens::default();
        let (x, y, z) = (alien(5), alien(5), alien(5));
        scan(&mut a, &[(1, &x), (1, &y), (1, &z)], false);
        assert_eq!(
            scan(&mut a, &[(1, &z), (1, &x), (1, &y)], false),
            (vec![Found::Seen; 3], vec![(net(1), Some(z.attrs.clone()))])
        );
        assert_eq!(a.routes(&net(1)), [z.clone(), x.clone(), y.clone()]);

        // The scan ends before the last route and does not count.
        let w = alien(1);
        a.start_scan();
        assert_eq!(
            [a.scanned(&net(1), z.clone()), a.scanned(&net(1), w.clone())],
            [Found::Seen, Found::Created]
        );
        assert_eq!(a.routes(&net(1)), [z.clone(), x, y.clone()]);
        a.abort_scan();
        // The queued notification is the first confirmed sighting of w.
        assert_eq!(a.add(&net(1), w.clone(), Place::First), (Async::Created, Some(Some(w.attrs.clone()))));
        let (found, changes) = scan(&mut a, &[(1, &z), (1, &w), (1, &y)], false);
        assert_eq!((found, changes), (vec![Found::Seen; 3], vec![]));
        assert_eq!(a.routes(&net(1)), [z, w, y]);
    }

    #[test]
    fn interrupted_replacement() {
        let mut a = Aliens::default();
        let (x, y, z) = (alien(5), alien(5), alien(5));
        scan(&mut a, &[(1, &x), (1, &y)], false);
        a.start_scan();
        a.scanned(&net(1), y.clone());
        a.scanned(&net(1), z.clone());
        a.scanned(&net(2), x.clone());
        a.abort_scan();
        assert_eq!(a.routes(&net(1)), [x.clone(), y.clone()]);
        assert_eq!(a.remove(&net(2), &x, None), (Async::Unknown, None));
        assert_eq!(a.add(&net(1), z.clone(), Place::Replace), (Async::Updated, Some(Some(z.attrs.clone()))));
        assert_eq!(a.remove(&net(1), &z, None), (Async::Removed, Some(Some(y.attrs.clone()))));
        assert_eq!(a.routes(&net(1)), [y]);
    }
}
