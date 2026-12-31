//! Shortest paths from one node to all others, or from all others to it.

use crate::graph::{Edge, Graph, LinkIx, NodeIx, NO_COST};
use crate::path::NoPath;
use std::cmp::Reverse;
use std::collections::BinaryHeap;

/// What is minimized.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Metric {
    #[default]
    Igp,
    /// That of traffic engineering. The metric of the IGP is used for links without it.
    Te,
    /// Only links with a known delay can be used.
    Delay,
}

/// What must not be used: links in both directions, routers and networks except for the one where
/// a path begins, and links in any of the shared risk link groups.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct Avoid {
    pub links: Vec<LinkIx>,
    pub nodes: Vec<NodeIx>,
    pub srlg: Vec<u32>,
}

/// [`Avoid`] in the form for calculations.
pub(crate) struct Banned<'a> {
    graph: &'a Graph,
    links: Vec<LinkIx>,
    avoid: &'a Avoid,
}

/// All shortest paths from the root, or to the root when it is a reverse tree.
pub struct Tree(Search);

/// Calculation by the algorithm of Dijkstra.
pub(crate) struct Search {
    /// Of nodes by their numbers
    costs: Vec<u64>,
    /// The last item of [`Search::ways`] for each node
    last: Vec<u32>,
    ways: Vec<Way>,
    heap: BinaryHeap<Reverse<(u64, NodeIx)>>,
}
/// Link by which one of the shortest paths comes. Those to the same node are linked.
struct Way {
    link: LinkIx,
    next: u32,
}
const UNKNOWN: u64 = u64::MAX;
const NO_WAY: u32 = u32::MAX;

impl Search {
    /// Begin in the given node, if there is such a one.
    pub fn new(nodes: usize, start: NodeIx) -> Search {
        let mut search = Search {
            costs: vec![UNKNOWN; nodes],
            last: vec![NO_WAY; nodes],
            ways: Vec::with_capacity(nodes),
            heap: BinaryHeap::with_capacity(nodes / 2),
        };
        if let Some(cost) = search.costs.get_mut(start.0 as usize) {
            *cost = 0;
            search.heap.push(Reverse((0, start)));
        }
        search
    }
    /// The nearest node which was not returned yet, with its cost.
    pub fn next(&mut self) -> Option<(u64, NodeIx)> {
        loop {
            let Reverse((cost, n)) = self.heap.pop()?;
            if self.costs[n.0 as usize] == cost {
                return Some((cost, n));
            }
        }
    }
    /// There is a way to a node by a link, if it is allowed. This is asked only when the way would
    /// be a shortest one.
    pub fn add(&mut self, n: NodeIx, cost: u64, link: LinkIx, is_allowed: impl FnOnce() -> bool) {
        let best = self.costs[n.0 as usize];
        if cost > best || !is_allowed() {
            return;
        }
        let last = &mut self.last[n.0 as usize];
        let next = if cost < best { NO_WAY } else { *last };
        *last = self.ways.len() as u32;
        self.ways.push(Way { link, next });
        if cost < best {
            self.costs[n.0 as usize] = cost;
            self.heap.push(Reverse((cost, n)));
        }
    }
    pub fn cost(&self, n: NodeIx) -> Option<u64> {
        self.costs.get(n.0 as usize).copied().filter(|c| *c != UNKNOWN)
    }
}

impl Tree {
    pub fn cost(&self, n: NodeIx) -> Option<u64> {
        self.0.cost(n)
    }
    /// Last links of all shortest paths to the node, or the first ones from it in a reverse tree.
    /// None of them for the root and for nodes without a path.
    pub fn links(&self, n: NodeIx) -> impl Iterator<Item = LinkIx> + '_ {
        let mut next = self.0.last.get(n.0 as usize).copied().unwrap_or(NO_WAY);
        std::iter::from_fn(move || {
            let way = self.0.ways.get(next as usize)?;
            next = way.next;
            Some(way.link)
        })
    }
}

impl<'a> Banned<'a> {
    pub fn new(graph: &'a Graph, avoid: &'a Avoid) -> Banned<'a> {
        let twins = avoid.links.iter().filter_map(|l| graph.twin(*l));
        Banned { graph, links: avoid.links.iter().copied().chain(twins).collect(), avoid }
    }
    /// The rule against a link to or from the given node.
    pub fn rule(&self, l: LinkIx, n: NodeIx) -> Option<NoPath> {
        if self.links.contains(&l) || self.avoid.nodes.contains(&n) {
            return Some(NoPath::Excluded);
        }
        // Both directions fail together, whoever has announced the group.
        let has_risk = |l: LinkIx| {
            let offer = self.graph.offer(l);
            offer.is_some_and(|o| o.srlg.iter().any(|g| self.avoid.srlg.contains(g)))
        };
        let is_risky =
            !self.avoid.srlg.is_empty() && (has_risk(l) || self.graph.twin(l).is_some_and(has_risk));
        is_risky.then_some(NoPath::Srlg)
    }
}

impl Graph {
    /// Shortest paths from the root to all nodes.
    pub fn tree(&self, root: NodeIx, m: Metric, without: &Avoid) -> Tree {
        let banned = Banned::new(self, without);
        let mut found = Search::new(self.nodes.len(), root);
        while let Some((cost, n)) = found.next() {
            for (place, e) in self.nodes[n.0 as usize].out.iter().enumerate() {
                let l = LinkIx { from: n, place: place as u32 };
                extend(&mut found, cost, m, e, l, e.to, &banned);
            }
        }
        Tree(found)
    }
    /// Shortest paths from all nodes to the root.
    pub fn reverse_tree(&self, root: NodeIx, m: Metric, without: &Avoid) -> Tree {
        let banned = Banned::new(self, without);
        let mut found = Search::new(self.nodes.len(), root);
        while let Some((cost, n)) = found.next() {
            for l in &self.nodes[n.0 as usize].inc {
                let e = &self.nodes[l.from.0 as usize].out[l.place as usize];
                extend(&mut found, cost, m, e, *l, l.from, &banned);
            }
        }
        Tree(found)
    }
}

/// Go on by a link to its other end `to`.
#[inline]
fn extend(found: &mut Search, cost: u64, m: Metric, e: &Edge, l: LinkIx, to: NodeIx, banned: &Banned) {
    let c = e.costs[m as usize];
    if c != NO_COST {
        found.add(to, cost + c as u64, l, || banned.rule(l, to).is_none());
    }
}
