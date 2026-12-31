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
    /// Octets per second. Zero needs no reservation, so every link has enough.
    pub bandwidth: f64,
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
const UNFINISHED: u64 = u64::MAX;

/// Numbers of states for [`Search`]: those of nodes, or with a limit of hops, one for each pair of
/// a node and a number of hops, as the shortest way to a node may be too long to go on.
struct States {
    with_hops: bool,
    numbers: HashMap<(NodeIx, u64), u32>,
    /// Nodes of `numbers`
    nodes: Vec<NodeIx>,
}
impl States {
    fn number(&mut self, search: &mut Search, n: NodeIx, hops: u64) -> u32 {
        if !self.with_hops {
            return n.0;
        }
        *self.numbers.entry((n, hops)).or_insert_with(|| {
            self.nodes.push(n);
            search.add_state()
        })
    }
    fn node(&self, state: u32) -> NodeIx {
        if self.with_hops {
            self.nodes[state as usize]
        } else {
            NodeIx(state)
        }
    }
}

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
        let Some(path) = rules.cheapest(None) else { return Err(rules.reason()) };
        if self.hops(&path).count() <= d.max_hops as usize {
            return Ok(path);
        }
        rules.cheapest(Some(d.max_hops)).ok_or(NoPath::Hops)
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
        if d.bandwidth > 0.0 {
            let free = offer.unreserved.get(d.priority as usize).copied().unwrap_or(0.0);
            // Bandwidth has 24 bits in LSAs, so ten tenths have to fit to the whole.
            let free = (free as f64 + (d.held)(l)) * (1.0 + 1e-6);
            // Written so that something what is not a number is not enough.
            let is_enough = free >= d.bandwidth;
            return (!is_enough).then_some(NoPath::Bandwidth);
        }
        None
    }

    /// The path with the lowest cost and then with the fewest hops, at most the given number.
    fn cheapest(&self, limit: Option<u8>) -> Option<Path> {
        let (g, d) = (self.graph, self.demand);
        let mut states = States { with_hops: limit.is_some(), numbers: HashMap::new(), nodes: vec![] };
        let mut search = Search::new(if limit.is_some() { 0 } else { g.nodes.len() });
        let start = states.number(&mut search, d.from, 0);
        search.start(start);
        let mut fewest = vec![u64::MAX; if limit.is_some() { g.nodes.len() } else { 0 }];
        let mut found = UNFINISHED;
        while let Some((cost, s)) = search.next().filter(|(cost, _)| *cost <= found) {
            let (n, hops) = (states.node(s), cost % COST);
            if n == d.to {
                found = cost;
                continue;
            }
            // Who was here before with fewer hops had a lower cost, too.
            if let Some(f) = fewest.get_mut(n.0 as usize) {
                if *f <= hops {
                    continue;
                }
                *f = hops;
            }
            let node = &g.nodes[n.0 as usize];
            let hop = if node.is_router() { HOP } else { 0 };
            if limit.is_some_and(|h| hops + hop > h as u64) {
                continue;
            }
            for (place, e) in node.out.iter().enumerate() {
                let c = e.costs[d.metric as usize];
                if c != NO_COST {
                    let l = LinkIx { from: n, place: place as u32 };
                    let cost = cost.saturating_add(c as u64 * COST + hop);
                    let next = states.number(&mut search, e.to, hops + hop);
                    search.add(next, cost, l, || self.broken_by(l, e).is_none());
                }
            }
        }
        if found == UNFINISHED {
            return None;
        }
        // Back to the beginning
        let (mut links, mut n, mut hops) = (vec![], d.to, found % COST);
        while n != d.from {
            let state = states.number(&mut search, n, hops);
            let link = search.links(state).min_by_key(|l| self.rank(*l))?;
            links.push(link);
            n = link.from;
            hops = hops.wrapping_sub(if g.is_router(n) { HOP } else { 0 });
        }
        links.reverse();
        Some(Path { links, cost: found / COST })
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
