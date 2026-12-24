//! Routes learned from the kernel ("inherited" or "alien" routes).
//!
//! The kernel may have more routes to a network, usually with different
//! metrics. All of them are kept in the order of the kernel, the first one with
//! the lowest metric is announced.

use bird_core::attrs::Rta;
use bird_core::lib::NetAddr;
use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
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

#[derive(Default)]
struct AlienNet {
    routes: Vec<Alien>,
    announced: Option<Rc<Rta>>,
}
impl AlienNet {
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
    nets: BTreeMap<NetAddr, AlienNet>,
    /// Routes found by the running scan.
    scan: BTreeMap<NetAddr, Vec<Alien>>,
}

impl Aliens {
    pub fn start_scan(&mut self) {
        self.scan.clear();
    }
    /// `krt_learn_scan`
    pub fn scanned(&mut self, n: &NetAddr, new: Alien) -> Found {
        let known = self.nets.get(n).map_or(&[][..], |n| &n.routes);
        let found = if known.contains(&new) {
            Found::Seen
        } else if known.iter().any(|r| r.metric == new.metric) {
            Found::Updated
        } else {
            Found::Created
        };
        self.scan.entry(n.clone()).or_default().push(new);
        found
    }
    /// Replace all routes by those found. Returns changes of announced routes,
    /// or all of them for a reload (`krt_learn_prune`).
    pub fn finish_scan(&mut self, reload: bool) -> Vec<(NetAddr, Change)> {
        let scan = std::mem::take(&mut self.scan);
        self.nets.values_mut().for_each(|n| n.routes.clear());
        for (n, routes) in scan {
            self.nets.entry(n).or_default().routes = routes;
        }
        let mut changes = vec![];
        self.nets.retain(|n, net| {
            changes.extend(net.change(reload).map(|c| (n.clone(), c)));
            !net.routes.is_empty()
        });
        changes
    }

    /// A route was added to the kernel table (`krt_learn_async`).
    pub fn add(&mut self, n: &NetAddr, new: Alien, place: Place) -> (Async, Option<Change>) {
        let net = self.nets.entry(n.clone()).or_default();
        let same = |r: &Alien| r.metric == new.metric;
        if net.routes.contains(&new) {
            return (Async::Same, None);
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
        let Entry::Occupied(mut net) = self.nets.entry(n.clone()) else { return (Async::Unknown, None) };
        let routes = &mut net.get_mut().routes;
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
        let change = net.get_mut().change(false);
        if net.get().routes.is_empty() {
            net.remove();
        }
        (result, change)
    }

    /// Routes to a network in the order of the kernel.
    pub fn routes(&self, n: &NetAddr) -> &[Alien] {
        self.nets.get(n).map_or(&[], |n| &n.routes)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&NetAddr, &Alien)> {
        self.nets.iter().flat_map(|(n, net)| net.routes.iter().map(move |r| (n, r)))
    }
    /// Forget everything and return networks which were announced.
    pub fn clear(&mut self) -> Vec<NetAddr> {
        self.scan.clear();
        let nets = std::mem::take(&mut self.nets);
        nets.into_iter().filter(|(_, n)| n.announced.is_some()).map(|(n, _)| n).collect()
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
        (found, a.finish_scan(reload))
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
}
