//! Paths with constraints, also called CSPF (RFC 3630 1.1, RFC 3209 4.7).

use crate::graph::{Edge, Graph, LinkIx, NodeIx, NO_COST};
use crate::tree::{Avoid, Banned, Metric, Search};
use bird_core::linkstate::Groups;
use bird_core::prelude::IpAddr;
use hashbrown::HashMap;
use std::collections::BinaryHeap;
use std::fmt;

/// Which path is wanted.
pub struct Demand<'a> {
    pub from: NodeIx,
    pub to: NodeIx,
    pub metric: Metric,
    /// Bandwidth to be reserved, in octets per second. Reservations, also those of zero, are
    /// possible only on links which are announced for traffic engineering: others are no part of
    /// its topology (RFC 3630 4). `None` for paths without reservations, those of segments.
    pub bandwidth: Option<f64>,
    /// Setup priority from 0, the best one, to 7.
    pub priority: u8,
    pub groups: &'a GroupRules,
    pub avoid: &'a Avoid,
    /// Bandwidth on a link which the tunnel has reserved already and may share (RFC 3209 2.5).
    pub held: &'a dyn Fn(LinkIx) -> f64,
    pub max_hops: u8,
}

/// Rules for administrative groups of links (RFC 3209 4.7.4).
#[derive(Clone, Default, PartialEq, Debug)]
pub struct GroupRules {
    /// A link with any of them is not used.
    pub exclude: Groups,
    /// A link has to be in one of them, unless the set is empty.
    pub include_any: Groups,
    /// A link has to be in all of them.
    pub include_all: Groups,
}

/// A path: links one after another.
#[derive(Clone, PartialEq, Debug)]
pub struct Path {
    pub links: Vec<LinkIx>,
    /// Sum of metrics.
    pub cost: u64,
}

/// Next router of a path.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Hop {
    pub router: NodeIx,
    /// Link of the router before.
    pub link: LinkIx,
    /// Address of the router on the link by which the path comes, if it is known.
    pub addr: IpAddr,
}

/// Why there is no path. Rules are applied in this order: the first one which leaves no way is
/// the reason.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum NoPath {
    UnknownRouter,
    /// Not even without any rules.
    Unreachable,
    /// Links do not have the wanted metric.
    Metric,
    /// It would need a router or link to be avoided.
    Excluded,
    /// The same because of a shared risk link group.
    Srlg,
    Groups,
    /// Links are not announced for traffic engineering.
    Reservations,
    Bandwidth,
    Hops,
}

impl fmt::Display for NoPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NoPath::UnknownRouter => "router is not known",
            NoPath::Unreachable => "router is not reachable",
            NoPath::Metric => "delay of links is not known",
            NoPath::Excluded => "no way without excluded routers and links",
            NoPath::Srlg => "no way without excluded risk groups",
            NoPath::Groups => "no way with the wanted groups of links",
            NoPath::Reservations => "no way with links which take reservations",
            NoPath::Bandwidth => "not enough bandwidth",
            NoPath::Hops => "too many hops",
        })
    }
}

impl GroupRules {
    pub fn accept(&self, link: &Groups) -> bool {
        !link.intersects(&self.exclude)
            && (self.include_any.is_empty() || link.intersects(&self.include_any))
            && link.contains(&self.include_all)
    }
}

/// Costs are compared together with the number of hops: of equal paths, the one with fewer hops
/// is better.
const HOP: u64 = 1;
const COST: u64 = 1 << 16;

struct Rules<'a> {
    graph: &'a Graph,
    demand: &'a Demand<'a>,
    banned: Banned<'a>,
}

impl Graph {
    /// The cheapest path which satisfies the demand. Equal ones are always decided in the same way.
    pub fn path(&self, d: &Demand<'_>) -> Result<Path, NoPath> {
        if self.record(d.from).is_none() || self.record(d.to).is_none() {
            return Err(NoPath::UnknownRouter);
        }
        let rules = Rules { graph: self, demand: d, banned: Banned::new(self, d.avoid) };
        let path = rules.cheapest().ok_or_else(|| rules.reason())?;
        if self.hops(&path).count() <= d.max_hops as usize {
            return Ok(path);
        }
        rules.cheapest_with_limit().ok_or(NoPath::Hops)
    }
    /// Routers of a path behind its first one, with addresses for an explicit route.
    pub fn hops<'a>(&'a self, p: &'a Path) -> impl Iterator<Item = Hop> + 'a {
        let mut link = None;
        p.links.iter().filter_map(move |l| {
            // Networks between routers are no hops.
            let first = *link.get_or_insert(*l);
            let router = self.end(*l).filter(|n| self.is_router(*n))?;
            link = None;
            let own = self.twin(*l).and_then(|t| self.link(t)).map(|l| l.local);
            let known = own.into_iter().chain(self.link(*l).map(|l| l.remote));
            let addr = known.reduce(|a, b| if a == IpAddr::NONE { b } else { a }).unwrap_or(IpAddr::NONE);
            Some(Hop { router, link: first, addr })
        })
    }
    pub(crate) fn is_router(&self, n: NodeIx) -> bool {
        self.node(n).is_some_and(|n| n.is_router())
    }
}

impl Rules<'_> {
    /// The first rule in the order of [`NoPath`] which forbids the link.
    fn broken_by(&self, l: LinkIx, e: &Edge) -> Option<NoPath> {
        let d = self.demand;
        if e.costs[d.metric as usize] == NO_COST {
            return Some(NoPath::Metric);
        }
        let banned = self.banned.rule(l, e.to);
        if banned.is_some() || !self.graph.is_router(l.from) {
            return banned;
        }
        let offer = self.graph.offer(l)?;
        if !d.groups.accept(&offer.groups) {
            return Some(NoPath::Groups);
        }
        let wanted = d.bandwidth?;
        let Some(unreserved) = offer.unreserved else { return Some(NoPath::Reservations) };
        let free = unreserved.get(d.priority as usize).copied().unwrap_or(0.0);
        // Bandwidth has 24 bits in LSAs, so ten tenths have to fit to the whole.
        let free = (free as f64 + (d.held)(l)) * (1.0 + 1e-6);
        // Something that is not a number is not enough.
        let is_enough = wanted <= 0.0 || free >= wanted;
        (!is_enough).then_some(NoPath::Bandwidth)
    }

    /// Links from a node which have the wanted metric, with their costs and hops. Leaving a
    /// network is no hop.
    fn links(&self, n: NodeIx) -> impl Iterator<Item = (LinkIx, &Edge, u64)> {
        let node = self.graph.node(n);
        let links = node.into_iter().flat_map(move |node| {
            node.out.iter().zip(0..).map(move |(e, place)| (LinkIx { from: n, place }, e))
        });
        links.filter_map(|(l, e)| Some((l, e, self.cost(l, e)?)))
    }
    fn cost(&self, l: LinkIx, e: &Edge) -> Option<u64> {
        let metric = e.costs[self.demand.metric as usize];
        let hop = if self.graph.is_router(l.from) { HOP } else { 0 };
        (metric != NO_COST).then_some(metric as u64 * COST + hop)
    }

    /// The path with the lowest cost and then with the fewest hops, however many they are.
    fn cheapest(&self) -> Option<Path> {
        let d = self.demand;
        let mut search = Search::new(self.graph.nodes.len(), d.from);
        while let Some((cost, n)) = search.next() {
            if n == d.to {
                return self.way(cost, |n, c| search.cost(n) == Some(c));
            }
            for (l, e, c) in self.links(n) {
                search.add(e.to, cost.saturating_add(c), l, || self.broken_by(l, e).is_none());
            }
        }
        None
    }
    /// The same when this path has too many hops: a node may then be reached first by a cheap way
    /// which is too long to go on. So this goes round by round, and after each of them the
    /// cheapest ways with at most so many hops are known. The work is limited, whatever metrics
    /// others announce.
    fn cheapest_with_limit(&self) -> Option<Path> {
        let d = self.demand;
        let mut best = vec![u64::MAX; self.graph.nodes.len()];
        // Nodes to which the round has found a cheaper way
        let mut rounds = vec![HashMap::from([(d.from, 0)])];
        for _ in 0..d.max_hops {
            let mut round = HashMap::new();
            let mut go_on = |n: NodeIx, cost: u64, round: &mut HashMap<NodeIx, u64>| {
                for (l, e, c) in self.links(n) {
                    let (cost, to) = (cost + c, e.to.0 as usize);
                    let is_better = cost < best[to] && cost <= best[d.to.0 as usize];
                    if is_better && self.broken_by(l, e).is_none() {
                        best[to] = cost;
                        round.insert(e.to, cost);
                    }
                }
            };
            let is_router = |(n, _): &(NodeIx, u64)| self.graph.is_router(*n);
            let last = rounds.last()?.iter().map(|(n, c)| (*n, *c));
            last.filter(is_router).for_each(|(n, c)| go_on(n, c, &mut round));
            // The way through a network belongs to the same hop.
            let networks: Vec<_> = round.iter().map(|(n, c)| (*n, *c)).filter(|r| !is_router(r)).collect();
            networks.into_iter().for_each(|(n, c)| go_on(n, c, &mut round));
            rounds.push(round);
        }
        let cost = Some(best[d.to.0 as usize]).filter(|c| *c != u64::MAX)?;
        self.way(cost, |n, c| rounds.get((c % COST) as usize).is_some_and(|r| r.get(&n) == Some(&c)))
    }
    /// Go back from the end of a path with the given cost. `is_reached`: is there a way to the node
    /// with exactly this cost?
    fn way(&self, cost: u64, is_reached: impl Fn(NodeIx, u64) -> bool) -> Option<Path> {
        let (g, d) = (self.graph, self.demand);
        let (mut links, mut n, mut rest) = (vec![], d.to, cost);
        while n != d.from {
            let before = |l: &LinkIx| {
                let e = g.edge(*l)?;
                let rest = rest.checked_sub(self.cost(*l, e)?)?;
                (is_reached(l.from, rest) && self.broken_by(*l, e).is_none()).then_some((*l, rest))
            };
            let ways = g.node(n)?.inc.iter().filter_map(before);
            let (link, before) = ways.min_by_key(|w| self.rank(w.0))?;
            links.push(link);
            (n, rest) = (link.from, before);
        }
        links.reverse();
        Some(Path { links, cost: cost / COST })
    }
    /// Order of equal links, which does not depend on the order of records.
    fn rank(&self, l: LinkIx) -> impl Ord {
        let link = self.graph.link(l);
        (self.graph.key(l.from), link.map(|l| (l.local, l.local_id, l.remote, l.remote_id)))
    }

    /// Why there is no path: of all ways, the one is taken which gets through most of the rules,
    /// and the first rule which it breaks is returned.
    fn reason(&self) -> NoPath {
        let (g, d) = (self.graph, self.demand);
        let mut best = vec![None; g.nodes.len()];
        // Ways which break no rule could only have too many hops.
        let mut waiting = BinaryHeap::from([(NoPath::Hops, d.from)]);
        while let Some((rule, n)) = waiting.pop() {
            if n == d.to {
                return rule;
            }
            if best[n.0 as usize].is_some_and(|b| b != rule) {
                continue;
            }
            for l in g.links(n) {
                let Some(e) = g.edge(l) else { continue };
                let new = self.broken_by(l, e).map_or(rule, |b| b.min(rule));
                let old = &mut best[e.to.0 as usize];
                if Some(new) > *old {
                    *old = Some(new);
                    waiting.push((new, e.to));
                }
            }
        }
        NoPath::Unreachable
    }
}
