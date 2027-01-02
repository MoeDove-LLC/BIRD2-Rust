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
fn is_member(r: &Rte) -> bool {
    r.is_valid() && r.src.class.id == ProtoClassId::L3vpn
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

/// Does a change of one route need [`mark_worse`]? Usually it does not, as all routes have the same
/// MED or none, and nothing is marked.
pub fn is_group_needed(routes: &mut Routes, old: Option<usize>, new: Option<&mut Rte>) -> bool {
    let others = routes.iter().enumerate().filter(|(i, r)| Some(*i) != old && is_member(r)).map(|(_, r)| r);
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

/// As MED is compared just between routes from the same neighboring AS, pairs of routes give no
/// order: each of three may be better than the next one. So the best route of every AS is chosen at
/// first, and others are marked. They lose against all which are not marked. Returns that the best route
/// has to be found again.
pub fn mark_worse(routes: &mut Routes, _: Option<usize>) -> bool {
    let mut best: HashMap<_, Rc<Rta>> = HashMap::new();
    for r in routes.iter().filter(|r| is_member(r)) {
        let best = best.entry(group(&r.attrs)).or_insert_with(|| r.attrs.clone());
        if bgp_compare(&r.attrs, best) == Ordering::Less {
            *best = r.attrs.clone();
        }
    }
    for r in routes.iter_mut().filter(|r| is_member(r)) {
        let is_worse = bgp_compare(&r.attrs, &best[&group(&r.attrs)]) != Ordering::Equal;
        r.pflags = r.pflags & !SUPPRESSED | if is_worse { SUPPRESSED } else { 0 };
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_core::attrs::{EaType, RteSrc};
    use bird_proto_bgp::BGP;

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
        let mut routes = Routes::default();
        for (class, med) in [(&BGP, 5), (&crate::L3VPN, 3), (&crate::L3VPN, 3)] {
            routes.insert_behind_valid(route(class, med, med));
        }
        routes[0].pflags = 0x92;
        let flags = |routes: &Routes| routes.iter().map(|r| r.pflags).collect::<Vec<_>>();
        // The same MED as that of others
        assert!(!is_group_needed(&mut routes, None, Some(&mut route(&crate::L3VPN, 9, 3))));
        assert!(!is_group_needed(&mut routes, Some(1), Some(&mut route(&crate::L3VPN, 9, 3))));
        assert_eq!(flags(&routes), [0x92, 0, 0]);
        // Another one, which also replaces one of two
        let mut new = route(&crate::L3VPN, 9, 2);
        assert!(is_group_needed(&mut routes, Some(1), Some(&mut new)));
        assert_eq!((flags(&routes), new.pflags), (vec![0x92, 0x90, 0x90], 0x90));
        routes[1] = new;
        assert!(mark_worse(&mut routes, Some(1)));
        assert_eq!(flags(&routes), [0x92, 0x90, 0x91]);
        // Without the best one, the mark has to go.
        assert!(is_group_needed(&mut routes, Some(1), None));
        routes.remove(1);
        assert!(mark_worse(&mut routes, None));
        assert_eq!(flags(&routes), [0x92, 0x90]);
    }
}
