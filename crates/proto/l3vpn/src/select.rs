//! Choice among routes to one network of a VRF, which come from several route distinguishers.

use bird_core::attrs::Rta;
use bird_core::aspath;
use bird_core::prelude::*;
use bird_vpn::{bgp_better, bgp_compare, EA_BGP_AS_PATH, EA_BGP_MED};
use std::cmp::Ordering;
use std::collections::HashMap;

/// Another route of the same neighboring AS is better.
const SUPPRESSED: u8 = 1;

fn is_suppressed(r: &Rte) -> bool {
    r.pflags & SUPPRESSED != 0
}
fn med(a: &Rta) -> u32 {
    a.eattrs.get_int(EA_BGP_MED, 0)
}
/// Routes whose MED can be compared: the preference and the neighboring AS.
fn group(a: &Rta) -> (u16, Option<u32>) {
    (a.pref, a.eattrs.get_data(EA_BGP_AS_PATH).and_then(|p| aspath::first_regular(p)))
}

/// Is the first route better?
pub fn better(new: &Rte, old: &Rte) -> bool {
    match (is_suppressed(new), is_suppressed(old)) {
        (false, false) | (true, true) => bgp_better(new, old),
        (_, is_worse) => is_worse,
    }
}

/// As MED is compared just between routes from the same neighboring AS, pairs of routes give no
/// order: each of three may be better than the next one. So the best route of every AS is chosen at
/// first, and others are marked. They lose against all which are not marked.
///
/// Returns whether the best route has to be found again. Usually it does not, as all routes
/// have the same MED or none.
pub fn mark_worse(routes: &mut Routes) -> bool {
    let is_member = |r: &Rte| r.is_valid() && r.src.class.id == ProtoClassId::L3vpn;
    let mut members = routes.iter().filter(|r| is_member(r)).peekable();
    let first = members.peek().map_or(0, |r| med(&r.attrs));
    if members.all(|r| med(&r.attrs) == first && !is_suppressed(r)) {
        return false;
    }
    let mut best: HashMap<_, Rc<Rta>> = HashMap::new();
    for r in routes.iter().filter(|r| is_member(r)) {
        let best = best.entry(group(&r.attrs)).or_insert_with(|| r.attrs.clone());
        if bgp_compare(&r.attrs, best) == Ordering::Less {
            *best = r.attrs.clone();
        }
    }
    for r in routes.iter_mut().filter(|r| is_member(r)) {
        let is_worse = bgp_compare(&r.attrs, &best[&group(&r.attrs)]) != Ordering::Equal;
        r.pflags = if is_worse { SUPPRESSED } else { 0 };
    }
    true
}
