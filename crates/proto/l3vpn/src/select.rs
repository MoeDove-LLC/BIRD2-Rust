//! Selection across route distinguishers. Comparing MED in some pairs but
//! skipping it in others can produce a cycle, even with just three exits.

use bird_core::aspath;
use bird_core::prelude::*;
use bird_vpn::{
    igp_metric, EA_BGP_AS_PATH, EA_BGP_LOCAL_PREF, EA_BGP_MED, EA_BGP_ORIGIN, EA_BGP_ORIGINATOR_ID,
};
use smallvec::SmallVec;
use std::cmp::Reverse;
use std::rc::Rc;

struct Candidate {
    first: (bool, bool, Reverse<u32>, u32, u32),
    neighbor: Option<u32>,
    med: u32,
    behind: u32,
    last: (u32, Option<u32>, u64, Rc<str>),
    slot: usize,
}

impl Candidate {
    fn new(slot: usize, r: &Rte) -> Self {
        let ea = &r.attrs.eattrs;
        let path = ea.get_data(EA_BGP_AS_PATH);
        let pref = ea.get_int(EA_BGP_LOCAL_PREF, 100);
        let origin = ea.get_int(EA_BGP_ORIGIN, 0);
        // A missing originator sorts before a present one. The RD and protocol
        // identify a source even after its route is withdrawn and re-added.
        let originator = ea.find(EA_BGP_ORIGINATOR_ID).map(|e| e.val.int());
        Candidate {
            first: (
                r.attrs.resolution_failed,
                bird_vpn::is_stale(&r.attrs),
                Reverse(pref),
                path.map_or(0, |p| aspath::len(p)),
                origin,
            ),
            neighbor: path.and_then(|p| aspath::first_regular(p)),
            med: ea.get_int(EA_BGP_MED, 0),
            behind: 0,
            last: (igp_metric(&r.attrs), originator, r.src.private_id, r.src.proto_name.borrow().clone()),
            slot,
        }
    }

    fn same_group(&self, other: &Self) -> bool {
        self.first == other.first && self.neighbor == other.neighbor
    }
}

/// Group equal paths by neighboring AS, with the best MED first in each.
/// Across groups only the head of each group competes.
pub(super) fn order(slots: &mut [&mut Rte], sorted: bool) {
    let mut paths = SmallVec::<[_; 4]>::with_capacity(slots.len());
    paths.extend(slots.iter().enumerate().map(|(i, r)| Candidate::new(i, r)));
    paths.sort_unstable_by(|a, b| {
        (a.first, a.neighbor, a.med, &a.last).cmp(&(b.first, b.neighbor, b.med, &b.last))
    });
    if !sorted {
        let heads = paths.chunk_by(Candidate::same_group).map(|g| &g[0]);
        if let Some(best) = heads.min_by_key(|p| (p.first, &p.last)) {
            if best.slot != 0 {
                let (first, rest) = slots.split_at_mut(1);
                std::mem::swap(first[0], rest[best.slot - 1]);
            }
        }
        return;
    }

    // Repeatedly removing the winner exposes one new head. It cannot be
    // emitted before any of its predecessors, so its effective key is the
    // largest seen in the group so far. Keys of different groups are unique.
    // Count the followers of each such key to retain MED order without
    // the scratch space of a second array for a stable sort.
    for group in paths.chunk_by_mut(Candidate::same_group) {
        for i in 1..group.len() {
            if group[i].last <= group[i - 1].last {
                group[i].last = group[i - 1].last.clone();
                group[i].behind = group[i - 1].behind + 1;
            }
        }
    }
    // The first sort has already put these tiers in their final order.
    for tier in paths.chunk_by_mut(|a, b| a.first == b.first) {
        tier.sort_unstable_by(|a, b| (&a.last, a.behind).cmp(&(&b.last, b.behind)));
    }

    // Apply each cycle of the permutation once, without copying any routes.
    for start in 0..paths.len() {
        let mut i = start;
        loop {
            let from = std::mem::replace(&mut paths[i].slot, i);
            if from == start {
                break;
            }
            let [a, b] = slots.get_disjoint_mut([i, from]).unwrap();
            std::mem::swap(*a, *b);
            i = from;
        }
    }
}
