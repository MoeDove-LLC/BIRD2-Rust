//! Choice of the best route in tables of a VPN, whose routes mostly come from BGP
//! sessions but belong to another protocol there.

use crate::*;
use bird_core::aspath;
use bird_core::attrs::{Rta, EA_GEN_IGP_METRIC, IGP_METRIC_UNKNOWN};
use bird_core::sets;
use bird_core::table::Rte;
use std::cmp::{Ordering, Reverse};
use std::rc::Rc;

/// Assumed for routes without the attribute, as BGP does.
const DEFAULT_LOCAL_PREF: u32 = 100;
const ORIGIN_IGP: u32 = 0;

/// Metric of the way to the next hop, kept from the original route.
pub fn igp_metric(a: &Rta) -> u32 {
    a.eattrs.get_int(EA_GEN_IGP_METRIC, a.igp_metric).min(IGP_METRIC_UNKNOWN)
}
/// Text for the route line: ` (80/10)`.
pub fn format_metric(r: &Rte) -> String {
    match igp_metric(&r.attrs) {
        IGP_METRIC_UNKNOWN => format!(" ({}/?)", r.attrs.pref),
        m => format!(" ({}/{m})", r.attrs.pref),
    }
}

/// Is the route kept only because its neighbor restarts for a long time (RFC 9494)?
pub fn is_stale(a: &Rta) -> bool {
    a.eattrs.get_data(EA_BGP_COMMUNITY).is_some_and(|c| sets::contains(c, COMM_LLGR_STALE))
}
/// What makes a route the last choice, before everything else is compared: its next hop cannot be
/// reached (RFC 4271 9.1.2.1), or it is stale (RFC 9494 4.4). The better one is less.
pub fn flaws(a: &Rta) -> (bool, bool) {
    (a.resolution_failed, is_stale(a))
}

/// Is the first route better by the rules of BGP (RFC 4271 9.1.2)? Routes without
/// attributes of BGP are taken for local ones with default values, so only the
/// metric decides between two of them.
pub fn bgp_better(new: &Rte, old: &Rte) -> bool {
    // Many routes to one network usually share their attributes.
    !Rc::ptr_eq(&new.attrs, &old.attrs) && bgp_compare(&new.attrs, &old.attrs) == Ordering::Less
}

/// The better route is less.
pub fn bgp_compare(a: &Rta, b: &Rta) -> Ordering {
    let int = |a: &Rta, id, default| a.eattrs.get_int(id, default);
    let len = |a: &Rta| a.eattrs.get_data(EA_BGP_AS_PATH).map_or(0, |p| aspath::len(p));
    let neighbor = |a: &Rta| a.eattrs.get_data(EA_BGP_AS_PATH).and_then(|p| aspath::first_regular(p));

    let preferred = |a| Reverse(int(a, EA_BGP_LOCAL_PREF, DEFAULT_LOCAL_PREF));
    flaws(a)
        .cmp(&flaws(b))
        .then_with(|| preferred(a).cmp(&preferred(b)))
        .then_with(|| len(a).cmp(&len(b)))
        .then_with(|| int(a, EA_BGP_ORIGIN, ORIGIN_IGP).cmp(&int(b, EA_BGP_ORIGIN, ORIGIN_IGP)))
        .then_with(|| {
            // Values from different networks cannot be compared.
            if neighbor(a) != neighbor(b) {
                return Ordering::Equal;
            }
            int(a, EA_BGP_MED, 0).cmp(&int(b, EA_BGP_MED, 0))
        })
        .then_with(|| igp_metric(a).cmp(&igp_metric(b)))
        .then_with(|| {
            let originator = |a: &Rta| a.eattrs.find(EA_BGP_ORIGINATOR_ID).map(|e| e.val.int());
            match (originator(a), originator(b)) {
                (Some(a), Some(b)) => a.cmp(&b),
                _ => Ordering::Equal,
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_core::attrs::{EaType, Rtd, RteSrc, Rts};
    use bird_core::lib::Scope;
    use bird_core::proto::ProtoId;

    /// Route with integer attributes, a path and a metric.
    fn route(ints: &[(EaCode, u32)], path: &[u32], metric: u32) -> Rte {
        let mut a = Rta::new(Rts::L3vpn, Scope::Universe, Rtd::Blackhole);
        a.igp_metric = metric;
        for (id, v) in ints {
            a.eattrs.set_int(*id, 0, EaType::Int, *v);
        }
        if !path.is_empty() {
            let mut p = bird_core::filter::null_adata();
            path.iter().rev().for_each(|asn| p = aspath::prepend(&p, 2, *asn));
            a.eattrs.set_data(EA_BGP_AS_PATH, 0, EaType::AsPath, &p);
        }
        let src = RteSrc {
            proto: ProtoId::NONE,
            class: &bird_testkit::DUMMY,
            private_id: 0,
            global_id: 1,
            info: Default::default(),
            proto_name: std::cell::RefCell::new("test".into()),
        };
        Rte::new(a, &Rc::new(src))
    }

    #[test]
    fn order_of_rules() {
        let better = [
            // Preference over a shorter path
            (route(&[(EA_BGP_LOCAL_PREF, 200)], &[1, 2], 9), route(&[], &[], 1)),
            (route(&[(EA_BGP_ORIGIN, 2)], &[1], 9), route(&[], &[1, 2], 1)),
            (route(&[(EA_BGP_MED, 5)], &[1], 9), route(&[(EA_BGP_ORIGIN, 1)], &[1], 1)),
            (route(&[(EA_BGP_MED, 5)], &[1, 2], 9), route(&[(EA_BGP_MED, 6)], &[1, 3], 1)),
            // Different neighbors
            (route(&[(EA_BGP_MED, 6)], &[2, 1], 1), route(&[(EA_BGP_MED, 5)], &[1, 2], 9)),
            (route(&[(EA_BGP_ORIGINATOR_ID, 7)], &[1], 5), route(&[(EA_BGP_ORIGINATOR_ID, 9)], &[1], 5)),
            // Without attributes of BGP
            (route(&[], &[], 5), route(&[], &[], 6)),
            (route(&[(EA_GEN_IGP_METRIC, 4)], &[], 8), route(&[], &[], 5)),
        ];
        for (i, (a, b)) in better.iter().enumerate() {
            assert!(bgp_better(a, b) && !bgp_better(b, a), "pair {i}");
        }
        let same = [
            (route(&[(EA_BGP_LOCAL_PREF, 100)], &[], 5), route(&[], &[], 5)),
            (route(&[], &[], IGP_METRIC_UNKNOWN), route(&[], &[], u32::MAX)),
        ];
        for (a, b) in &same {
            assert!(!bgp_better(a, b) && !bgp_better(b, a));
        }
    }

    /// Such routes lose against all others, and the usual rules decide between two of them.
    #[test]
    fn last_choice() {
        let kinds = [
            (Rtd::Unicast, false),
            (Rtd::Unicast, true),
            (Rtd::Unreachable, false),
            (Rtd::Unreachable, true),
        ];
        let route = |(dest, is_stale): (Rtd, bool), pref: u32| {
            let mut r = route(&[(EA_BGP_LOCAL_PREF, pref)], &[1], 5);
            let communities = [7, COMM_LLGR_STALE];
            let list = sets::from_iter(communities.into_iter().take(1 + usize::from(is_stale)));
            let a = r.attrs_mut();
            a.dest = dest;
            a.resolution_failed = dest == Rtd::Unreachable;
            a.eattrs.set_data(EA_BGP_COMMUNITY, 0, EaType::IntSet, &list);
            r
        };
        for (i, a) in kinds.into_iter().enumerate() {
            for b in &kinds[i + 1..] {
                let (a, b) = (route(a, 100), route(*b, 200));
                assert!(bgp_better(&a, &b) && !bgp_better(&b, &a), "{i} {:?}", b.attrs);
            }
            assert!(bgp_better(&route(a, 200), &route(a, 100)));
        }
    }

    #[test]
    fn text() {
        assert_eq!(format_metric(&route(&[], &[], 10)), " (0/10)");
        assert_eq!(format_metric(&route(&[], &[], u32::MAX)), " (0/?)");
    }
}
