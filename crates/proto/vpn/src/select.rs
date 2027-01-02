//! Choice among routes to one destination which come from several route distinguishers.
//!
//! MED is compared just between routes from the same neighboring AS, so pairs of routes give no order: each of three may
//! be better than the next one. Therefore the best route of every AS is chosen at first, and then the best one of these, as
//! `deterministic med` of BGP does it.

use crate::{EA_BGP_AS_PATH, EA_BGP_MED};
use bird_core::aspath;
use bird_core::attrs::Rta;
use bird_core::prelude::*;
use std::cmp::Ordering;
use std::collections::hash_map::{Entry, HashMap};

/// How a protocol compares routes, the better one is less. For routes of one [`Group`], and for the best ones of all
/// groups, this has to be an order.
pub type Compare = fn(&Rta, &Rta) -> Ordering;

/// Routes whose MED can be compared: the preference and the neighboring AS.
type Group = (u16, Option<u32>);

/// Another route of the same group is better.
const SUPPRESSED: u8 = 1;

fn is_suppressed(r: &Rte) -> bool {
    r.pflags & SUPPRESSED != 0
}
fn is_member(r: &Rte, class: ProtoClassId) -> bool {
    r.is_valid() && r.src.class.id == class
}
fn med(a: &Rta) -> u32 {
    a.eattrs.get_int(EA_BGP_MED, 0)
}
fn group(a: &Rta) -> Group {
    (a.pref, a.eattrs.get_data(EA_BGP_AS_PATH).and_then(|p| aspath::first_regular(p)))
}

/// Is the first route better? Those which [`mark_worse`] has marked lose against all others.
pub fn better(new: &Rte, old: &Rte, compare: Compare) -> bool {
    match (is_suppressed(new), is_suppressed(old)) {
        // Many routes to one network usually share their attributes.
        (false, false) | (true, true) => !Rc::ptr_eq(&new.attrs, &old.attrs) && compare(&new.attrs, &old.attrs).is_lt(),
        (_, is_worse) => is_worse,
    }
}

/// The best one of each group. The function `attrs` gives attributes of an item.
fn best_of_groups<T>(
    list: impl Iterator<Item = T>,
    attrs: impl Fn(&T) -> &Rta,
    compare: impl Fn(&T, &T) -> Ordering,
) -> HashMap<Group, T> {
    let mut best = HashMap::new();
    for new in list {
        match best.entry(group(attrs(&new))) {
            Entry::Vacant(e) => _ = e.insert(new),
            Entry::Occupied(mut e) if compare(&new, e.get()).is_lt() => _ = e.insert(new),
            Entry::Occupied(_) => {}
        }
    }
    best
}

/// The best one of a list, whose items must not be equal.
pub fn best<T>(
    mut list: impl Iterator<Item = T>,
    attrs: impl Fn(&T) -> &Rta,
    compare: impl Fn(&T, &T) -> Ordering,
) -> Option<T> {
    let first = list.next()?;
    let Some(second) = list.next() else { return Some(first) };
    let list = [first, second].into_iter().chain(list);
    best_of_groups(list, attrs, &compare).into_values().min_by(&compare)
}

/// Does a change of one route need [`mark_worse`]? Usually it does not, as all routes of the protocol class have the same
/// MED or none, and nothing is marked.
pub fn is_group_needed(
    routes: &mut Routes,
    old: Option<usize>,
    new: Option<&mut Rte>,
    class: ProtoClassId,
) -> bool {
    let others = routes.iter().enumerate().filter(|(i, r)| Some(*i) != old && is_member(r, class)).map(|(_, r)| r);
    let mut members = others.chain(new.as_deref().filter(|r| r.is_valid())).peekable();
    let first = members.peek().map_or(0, |r| med(&r.attrs));
    if members.all(|r| med(&r.attrs) == first && !is_suppressed(r)) {
        return false;
    }
    // Any of them may be the first one afterwards, which has to know what BGP needs for its routes.
    let net = routes.first().map_or(0, |r| r.pflags & Rte::NET_FLAGS);
    for r in routes.iter_mut().chain(new).filter(|r| r.pflags & Rte::NET_FLAGS != net) {
        r.pflags = r.pflags & !Rte::NET_FLAGS | net;
    }
    true
}

/// Mark routes of a protocol class in a table which are not the best ones of their groups. Returns that the best route
/// has to be found again.
pub fn mark_worse(routes: &mut Routes, class: ProtoClassId, compare: Compare) -> bool {
    let members = routes.iter().filter(|r| is_member(r, class)).map(|r| r.attrs.clone());
    let best = best_of_groups(members, |a| a, |a, b| compare(a, b));
    for r in routes.iter_mut().filter(|r| is_member(r, class)) {
        let is_worse = compare(&r.attrs, &best[&group(&r.attrs)]) != Ordering::Equal;
        r.pflags = r.pflags & !SUPPRESSED | if is_worse { SUPPRESSED } else { 0 };
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{bgp_compare, EA_BGP_ORIGINATOR_ID};
    use bird_core::attrs::{EaType, RteSrc};

    /// All combinations of three routes, which are told apart at last by a number, like the address of a router.
    #[test]
    fn no_dependency_on_the_order() {
        let mut kinds = vec![];
        for asn in [None, Some(1), Some(2)] {
            for (med, metric) in [(0, 1), (0, 2), (1, 1), (1, 2)] {
                for originator in [None, Some(1), Some(2)] {
                    let mut a = Rta::new(Rts::L3vpn, Scope::Universe, Rtd::Blackhole);
                    a.igp_metric = metric;
                    a.eattrs.set_int(EA_BGP_MED, 0, EaType::Int, med);
                    if let Some(n) = asn {
                        a.eattrs.set_data(EA_BGP_AS_PATH, 0, EaType::AsPath, &aspath::prepend(&[], 2, n));
                    }
                    if let Some(id) = originator {
                        a.eattrs.set_int(EA_BGP_ORIGINATOR_ID, 0, EaType::RouterId, id);
                    }
                    kinds.push(a);
                }
            }
        }
        let best = |list: [(u32, &Rta); 3]| {
            best(list.into_iter(), |r| r.1, |a, b| bgp_compare(a.1, b.1).then(a.0.cmp(&b.0))).unwrap().0
        };
        for x in &kinds {
            for y in &kinds {
                for z in &kinds {
                    let [x, y, z] = [(1, x), (2, y), (3, z)];
                    let first = best([x, y, z]);
                    for list in [[x, z, y], [y, x, z], [y, z, x], [z, x, y], [z, y, x]] {
                        assert_eq!(best(list), first, "{x:?} {y:?} {z:?}");
                    }
                }
            }
        }
    }

    static VPN: ProtoClass = ProtoClass { id: ProtoClassId::L3vpn, ..bird_testkit::DUMMY };

    /// Flags of a network, which BGP keeps in the first route, get to all routes before they move, and
    /// marks are only on routes of this protocol.
    #[test]
    fn flags_of_others() {
        let route = |class: &'static ProtoClass, id: u32, med: u32| {
            let mut a = Rta::new(Rts::L3vpn, Scope::Universe, Rtd::Blackhole);
            a.eattrs.set_int(EA_BGP_MED, 0, EaType::Int, med);
            let src = RteSrc {
                proto: ProtoId::NONE,
                class,
                private_id: id.into(),
                global_id: id,
                info: Default::default(),
                proto_name: std::cell::RefCell::new("test".into()),
            };
            Rte { id, ..Rte::new(a, &Rc::new(src)) }
        };
        fn needed(routes: &mut Routes, old: Option<usize>, new: Option<&mut Rte>) -> bool {
            is_group_needed(routes, old, new, VPN.id)
        }
        let mark = |routes: &mut Routes| mark_worse(routes, VPN.id, bgp_compare);
        let mut routes = Routes::default();
        for (class, med) in [(&bird_testkit::DUMMY, 5), (&VPN, 3), (&VPN, 3)] {
            routes.insert_behind_valid(route(class, med, med));
        }
        routes[0].pflags = 0x92;
        let flags = |routes: &Routes| routes.iter().map(|r| r.pflags).collect::<Vec<_>>();
        // The same MED as that of others
        assert!(!needed(&mut routes, None, Some(&mut route(&VPN, 9, 3))));
        assert!(!needed(&mut routes, Some(1), Some(&mut route(&VPN, 9, 3))));
        assert_eq!(flags(&routes), [0x92, 0, 0]);
        // Another one, which also replaces one of two
        let mut new = route(&VPN, 9, 2);
        assert!(needed(&mut routes, Some(1), Some(&mut new)));
        assert_eq!((flags(&routes), new.pflags), (vec![0x92, 0x90, 0x90], 0x90));
        routes[1] = new;
        assert!(mark(&mut routes));
        assert_eq!(flags(&routes), [0x92, 0x90, 0x91]);
        // Without the best one, the mark has to go.
        assert!(needed(&mut routes, Some(1), None));
        routes.remove(1);
        assert!(mark(&mut routes));
        assert_eq!(flags(&routes), [0x92, 0x90]);
    }
}
