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

/// Mark routes of a protocol class in a table which are not the best ones of their groups.
///
/// Returns whether the best route has to be found again. Usually it does not, as all routes
/// have the same MED or none.
pub fn mark_worse(routes: &mut Routes, class: ProtoClassId, compare: Compare) -> bool {
    let is_member = |r: &Rte| r.is_valid() && r.src.class.id == class;
    let mut members = routes.iter().filter(|r| is_member(r)).peekable();
    let first = members.peek().map_or(0, |r| med(&r.attrs));
    if members.all(|r| med(&r.attrs) == first && !is_suppressed(r)) {
        return false;
    }
    let members = routes.iter().filter(|r| is_member(r)).map(|r| r.attrs.clone());
    let best = best_of_groups(members, |a| a, |a, b| compare(a, b));
    for r in routes.iter_mut().filter(|r| is_member(r)) {
        let is_worse = compare(&r.attrs, &best[&group(&r.attrs)]) != Ordering::Equal;
        r.pflags = if is_worse { SUPPRESSED } else { 0 };
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{bgp_compare, EA_BGP_ORIGINATOR_ID};
    use bird_core::attrs::EaType;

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
}
