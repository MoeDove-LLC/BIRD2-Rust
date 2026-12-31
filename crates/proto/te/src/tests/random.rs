//! Random small networks. All ways through them are found by an exhaustive search, which works with
//! the records and shares nothing with the graph.

use super::*;
use std::collections::{BTreeMap, BTreeSet};

struct Random(u64);
impl Random {
    fn below(&mut self, n: u32) -> u32 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) as u32 % n
    }
    fn chance(&mut self, percent: u32) -> bool {
        self.below(100) < percent
    }
    fn pick<T: Copy>(&mut self, list: &[T]) -> T {
        list[self.below(list.len() as u32) as usize]
    }
}

const ROUTERS: u32 = 6;
const LANS: u32 = 2;
const CABLES: u32 = 12;
const METRICS: [Metric; 3] = [Metric::Igp, Metric::Te, Metric::Delay];

fn lan(n: u32) -> LsKey {
    LsKey::Network { dr: 1, id: n }
}

/// One direction of a link in a record: the node and the place among its links.
type Place = (LsKey, usize);

/// Links between routers, in which both directions have the same number, and records made of them.
struct Network {
    /// Ends and whether each of them announces the link
    cables: Vec<([LsKey; 2], [bool; 2])>,
    knows_remote: bool,
    records: BTreeMap<LsKey, LsNode>,
    /// Numbers of cables by places
    cable_of: BTreeMap<Place, usize>,
}

fn key(r: &mut Random) -> LsKey {
    LsKey::Router(1 + r.below(ROUTERS))
}

impl Network {
    fn new(r: &mut Random) -> Network {
        let mut cables = vec![];
        for _ in 0..CABLES {
            let ends = [key(r), if r.chance(60) { lan(1 + r.below(LANS)) } else { key(r) }];
            let is_known = |c: &([LsKey; 2], _)| c.0 == ends;
            // A router is connected to a network once.
            if ends[0] != ends[1] && (ends[1] < lan(0) || !cables.iter().any(is_known)) {
                cables.push((ends, [true; 2]));
            }
        }
        let mut n = Network {
            cables,
            knows_remote: r.chance(50),
            records: BTreeMap::new(),
            cable_of: BTreeMap::new(),
        };
        let keys = (1..=ROUTERS).map(LsKey::Router).chain((1..=LANS).map(lan));
        keys.for_each(|k| drop(n.records.insert(k, LsNode::new(k))));
        n.cables.iter_mut().for_each(|c| Network::announce(r, c, n.knows_remote));
        for k in n.records.keys().copied().collect::<Vec<_>>() {
            n.renew(r, k);
        }
        n
    }
    /// Which ends see the cable. When the other end is not known, nobody could say which one of
    /// several cables has failed on one side only.
    fn announce(r: &mut Random, c: &mut ([LsKey; 2], [bool; 2]), knows_remote: bool) {
        c.1 = if knows_remote { [r.chance(90), r.chance(90)] } else { [r.chance(90); 2] };
    }
    /// New record of a node.
    fn renew(&mut self, r: &mut Random, key: LsKey) {
        self.cable_of.retain(|p, _| p.0 != key);
        let mut links = vec![];
        for (n, (ends, seen)) in self.cables.iter().enumerate() {
            for side in 0..2 {
                if ends[side] != key || !seen[side] {
                    continue;
                }
                let address = |side: u32| Ip4(0x0a00_0000 + n as u32 * 4 + side).into();
                let is_lan = ends[1] > lan(0);
                let mut l = LsLink::new(ends[1 - side], r.below(4));
                if key < lan(0) {
                    l.local = address(side as u32);
                    if self.knows_remote && !is_lan {
                        l.remote = address(1 - side as u32);
                    }
                    l.te = r.chance(80).then(|| Box::new(attributes(r)));
                }
                self.cable_of.insert((key, links.len()), n);
                links.push(l);
            }
        }
        let node = self.records.get_mut(&key).unwrap();
        (node.links, node.reachable) = (links, !r.chance(5));
        segment_routing(r, node);
    }
    /// Something has changed: a cable, the record of a router, or attributes for traffic
    /// engineering.
    fn change(&mut self, r: &mut Random) -> Vec<LsKey> {
        if r.chance(50) && !self.cables.is_empty() {
            let n = r.below(self.cables.len() as u32) as usize;
            Network::announce(r, &mut self.cables[n], self.knows_remote);
            let ends = self.cables[n].0;
            ends.iter().for_each(|k| self.renew(r, *k));
            return ends.to_vec();
        }
        let key = key(r);
        if r.chance(30) {
            self.renew(r, key);
        } else {
            let links = &mut self.records.get_mut(&key).unwrap().links;
            links.iter_mut().filter_map(|l| l.te.as_mut()).for_each(|te| **te = attributes(r));
        }
        vec![key]
    }

    fn link(&self, p: Place) -> &LsLink {
        &self.records[&p.0].links[p.1]
    }
    /// The other direction, when it is announced.
    fn twin(&self, p: Place) -> Option<Place> {
        let same = |q: &(&Place, &usize)| *q.1 == self.cable_of[&p] && *q.0 != p;
        self.cable_of.iter().find(same).map(|q| *q.0)
    }
    /// Links which the IGP uses from a node.
    fn usable(&self, key: LsKey) -> Vec<Place> {
        let node = &self.records[&key];
        let has_link_back = |l: &LsLink| {
            let other = &self.records[&l.to];
            other.reachable && other.links.iter().any(|b| b.to == key)
        };
        let links = node.links.iter().enumerate().filter(|(_, l)| node.reachable && has_link_back(l));
        links.map(|(i, _)| (key, i)).collect()
    }
    fn cost(&self, p: Place, m: Metric) -> Option<u64> {
        let l = self.link(p);
        let te = l.te.as_deref();
        let metric = match m {
            _ if p.0 > lan(0) => return Some(0),
            Metric::Igp => l.metric,
            Metric::Te => te.and_then(|t| t.metric).unwrap_or(l.metric),
            Metric::Delay => te?.delay?,
        };
        Some(metric.max(1) as u64)
    }
    /// All ways between two nodes which do not visit any node twice.
    fn ways(&self, from: LsKey, to: LsKey) -> Vec<Vec<Place>> {
        fn search(
            n: &Network,
            to: LsKey,
            way: &mut Vec<Place>,
            seen: &mut Vec<LsKey>,
            all: &mut Vec<Vec<Place>>,
        ) {
            let here = *seen.last().unwrap();
            if here == to {
                return all.push(way.clone());
            }
            for p in n.usable(here) {
                let next = n.link(p).to;
                if !seen.contains(&next) {
                    way.push(p);
                    seen.push(next);
                    search(n, to, way, seen, all);
                    way.pop();
                    seen.pop();
                }
            }
        }
        let mut all = vec![];
        search(self, to, &mut vec![], &mut vec![from], &mut all);
        all
    }
    fn total(&self, way: &[Place], m: Metric) -> Option<u64> {
        way.iter().map(|p| self.cost(*p, m)).sum()
    }
}

fn attributes(r: &mut Random) -> TeAttrs {
    let free = |r: &mut Random| r.pick(&[0.0, 10.0, 20.0, 30.0, f32::INFINITY]);
    TeAttrs {
        metric: r.chance(70).then(|| r.below(4)),
        groups: (0..40).filter(|_| r.chance(20)).collect(),
        srlg: (0..3).filter(|_| r.chance(15)).collect(),
        bandwidth: Bandwidth { maximum: 30.0, reservable: 30.0, unreserved: [(); 8].map(|_| free(r)) },
        delay: r.chance(85).then(|| r.below(4)),
    }
}
/// SIDs of a router and its links. Some routers do not know all of them.
fn segment_routing(r: &mut Random, n: &mut LsNode) {
    let LsKey::Router(id) = n.key else { return };
    let block = LabelBlock { start: 16000 + 100 * id, length: if r.chance(85) { 10 } else { id } };
    let caps = SrCaps {
        algorithms: [0].into_iter().collect(),
        global: LabelBlocks::new([block]),
        ..SrCaps::default()
    };
    n.sr = r.chance(95).then(|| Box::new(caps));
    let sid = PrefixSid { algorithm: 0, flags: SidFlags::empty(), sid: SidValue::Index(id), count: 1 };
    let net = NetAddr::host(loopback(id));
    let prefix = LsPrefix { net, flags: PrefixFlags::NODE, sids: [sid].into_iter().collect() };
    n.prefixes = if r.chance(85) { vec![prefix] } else { vec![] };
    for (i, l) in n.links.iter_mut().enumerate().filter(|_| r.chance(80)) {
        let sid = |neighbor| AdjSid { neighbor, flags: SidFlags::empty(), weight: 0, label: 100 + i as u32 };
        match l.to {
            LsKey::Router(neighbor) => l.sids.push(sid(neighbor)),
            LsKey::Network { .. } => l.sids.extend((1..=ROUTERS).map(sid)),
        }
    }
}

/// The graph together with the network from which it is made.
struct Compared<'a> {
    graph: &'a Graph,
    network: &'a Network,
}

impl Compared<'_> {
    fn ix(&self, key: LsKey) -> NodeIx {
        self.graph.find(key).unwrap()
    }
    fn place(&self, l: LinkIx) -> Place {
        (self.graph.key(l.from).unwrap(), l.place as usize)
    }
    fn link(&self, p: Place) -> LinkIx {
        LinkIx { from: self.ix(p.0), place: p.1 as u32 }
    }
    fn places(&self, links: &[LinkIx]) -> Vec<Place> {
        links.iter().map(|l| self.place(*l)).collect()
    }

    /// The same for this graph as for another one.
    fn translated(&self, a: &Avoid, other: &Compared) -> Avoid {
        let links = other.places(&a.links).into_iter().map(|p| self.link(p)).collect();
        let nodes = a.nodes.iter().map(|n| self.ix(other.graph.key(*n).unwrap())).collect();
        Avoid { links, nodes, srlg: a.srlg.clone() }
    }

    /// Links which can be used and which belong together.
    fn links(&self) {
        for key in self.network.records.keys() {
            let Some(n) = self.graph.find(*key) else { continue };
            let links: Vec<_> = self.graph.links(n).collect();
            assert_eq!(self.places(&links), self.network.usable(*key));
            for l in links {
                let twin = self.graph.twin(l).map(|t| self.place(t));
                assert_eq!(twin, self.network.twin(self.place(l)), "{:?}", self.place(l));
            }
        }
    }
    /// Does a link break the rules about what to avoid?
    fn is_avoided(&self, a: &Avoid, p: Place) -> Option<NoPath> {
        let directions: Vec<_> = [Some(p), self.network.twin(p)].into_iter().flatten().collect();
        let srlg = |p: &Place| self.network.link(*p).te.iter().flat_map(|t| &t.srlg).collect::<Vec<_>>();
        let is_link_avoided = directions.iter().any(|p| a.links.contains(&self.link(*p)));
        if is_link_avoided || a.nodes.contains(&self.ix(self.network.link(p).to)) {
            Some(NoPath::Excluded)
        } else {
            directions.iter().flat_map(srlg).any(|g| a.srlg.contains(g)).then_some(NoPath::Srlg)
        }
    }
    /// Costs of trees and all links by which equal paths come or go.
    fn trees(&self, root: LsKey, m: Metric, a: &Avoid) {
        let just_links = Avoid { nodes: vec![], ..a.clone() };
        let trees = [self.graph.tree(self.ix(root), m, a), self.graph.reverse_tree(self.ix(root), m, a)];
        for other in self.network.records.keys().filter(|k| self.graph.find(**k).is_some()) {
            for (tree, ends) in trees.iter().zip([(root, *other), (*other, root)]) {
                let is_allowed = |w: &&Vec<Place>| {
                    let mut nodes = w.iter().flat_map(|p| [p.0, self.network.link(*p).to]);
                    !nodes.any(|k| k != root && a.nodes.contains(&self.ix(k)))
                        && w.iter().all(|p| self.is_avoided(&just_links, *p).is_none())
                };
                let ways = self.network.ways(ends.0, ends.1);
                let costs = ways.iter().filter(is_allowed);
                let costs: Vec<_> = costs.filter_map(|w| Some((self.network.total(w, m)?, w))).collect();
                let best = costs.iter().map(|c| c.0).min();
                assert_eq!(tree.cost(self.ix(*other)), best, "{ends:?} {m:?} {a:?}");
                let end =
                    |w: &Vec<Place>| if ends.0 == root { w.last().copied() } else { w.first().copied() };
                let want: BTreeSet<_> =
                    costs.iter().filter(|c| Some(c.0) == best).filter_map(|c| end(c.1)).collect();
                let links: Vec<_> = tree.links(self.ix(*other)).collect();
                let got: BTreeSet<_> = self.places(&links).into_iter().collect();
                assert_eq!(got, want);
                assert_eq!(got.len(), links.len());
            }
        }
    }
    /// The first broken rule, as it is written in RFC 3209 4.7.4 and in the description of
    /// [`Demand`].
    fn broken_rule(&self, d: &Demand<'_>, p: Place) -> Option<NoPath> {
        if self.network.cost(p, d.metric).is_none() {
            return Some(NoPath::Metric);
        }
        let avoided = self.is_avoided(d.avoid, p);
        if avoided.is_some() || p.0 > lan(0) {
            return avoided;
        }
        let te = self.network.link(p).te.as_deref();
        let has = |g: u32| te.is_some_and(|t| t.groups.iter().any(|x| x == g));
        let (any, rules) = (d.groups.include_any.iter().count() > 0, d.groups);
        if rules.exclude.iter().any(has)
            || any && !rules.include_any.iter().any(has)
            || !rules.include_all.iter().all(has)
        {
            return Some(NoPath::Groups);
        }
        let wanted = d.bandwidth?;
        let Some(te) = te else { return Some(NoPath::Reservations) };
        let free = te.bandwidth.unreserved[d.priority as usize] as f64 + (d.held)(self.link(p));
        (wanted > free).then_some(NoPath::Bandwidth)
    }
    /// The path, or the reason why there is none. Returns places of its links.
    fn path(&self, d: &Demand<'_>, from: LsKey, to: LsKey) -> Result<Vec<Place>, NoPath> {
        let hops = |w: &[Place]| w.iter().filter(|p| p.0 < lan(0)).count();
        let ways = self.network.ways(from, to);
        let first_broken = |w: &Vec<Place>| w.iter().filter_map(|p| self.broken_rule(d, *p)).min();
        let good: Vec<_> = ways.iter().filter(|w| first_broken(w).is_none()).collect();
        let short = good.iter().filter(|w| hops(w) <= d.max_hops as usize);
        let best = short.map(|w| (self.network.total(w, d.metric).unwrap(), hops(w))).min();
        match self.graph.path(d) {
            Ok(path) => {
                let links = self.places(&path.links);
                assert!(good.contains(&&links), "{links:?}");
                assert_eq!(Some((path.cost, hops(&links))), best);
                self.hops(&path);
                Ok(links)
            }
            Err(reason) => {
                assert_eq!(best, None, "{reason:?}");
                let want = match good.is_empty() {
                    false => NoPath::Hops,
                    true => ways.iter().filter_map(first_broken).max().unwrap_or(NoPath::Unreachable),
                };
                assert_eq!(reason, want);
                Err(reason)
            }
        }
    }
    /// Addresses on the way are those of the routers which get the packets.
    fn hops(&self, path: &Path) {
        let mut links = path.links.iter().map(|l| self.place(*l)).peekable();
        for h in self.graph.hops(path) {
            let first = links.next().unwrap();
            assert_eq!(self.place(h.link), first);
            let last = if self.network.link(first).to > lan(0) { links.next().unwrap() } else { first };
            assert_eq!(self.graph.key(h.router), Some(self.network.link(last).to));
            // Both ends of a cable have the addresses 0 and 1 of its network.
            let twin = self.network.twin(last).map(|t| self.network.link(t).local);
            assert_eq!(h.addr, twin.unwrap_or(self.network.link(last).remote));
        }
        assert_eq!(links.next(), None);
    }

    /// Follow a list of segments: it must lead along the path, and no shorter list does it.
    fn segments(&self, links: &[Place]) -> Option<usize> {
        let path = &Path { links: links.iter().map(|p| self.link(*p)).collect(), cost: 0 };
        // Places where routers begin
        let mut routers: Vec<_> = (0..links.len()).filter(|i| links[*i].0 < lan(0)).collect();
        routers.push(links.len());
        let name = |i: usize| self.network.link(links[i - 1]).to;
        let knows = |k: LsKey, index: u32| {
            let sr = self.network.records[&k].sr.as_ref();
            sr.is_some_and(|s| s.global.label(index).is_some())
        };
        // Can one segment lead from the place `i` to `j`?
        let can = |i: usize, j: usize| {
            let (from, to) = (links[i].0, name(j));
            let LsKey::Router(id) = to else { panic!("a network at the end") };
            let ways = self.network.ways(from, to);
            let costs: Vec<_> = ways.iter().map(|w| (self.network.total(w, Metric::Igp), w)).collect();
            let best = costs.iter().map(|c| c.0).min().unwrap();
            let mut best = costs.iter().filter(|c| c.0 == best).map(|c| &c.1[..]);
            let is_only = best.next() == Some(&links[i..j]) && best.next().is_none();
            let mut inside = routers.iter().filter(|r| (i..=j).contains(*r) && **r > 0);
            let by_node = is_only
                && !self.network.records[&to].prefixes.is_empty()
                && inside.all(|r| knows(name(*r), id));
            let is_one = routers.iter().filter(|r| (i + 1..=j).contains(*r)).count() == 1;
            by_node || is_one && self.network.link(links[i]).sids.iter().any(|s| s.neighbor == id)
        };
        let mut fewest = vec![None; links.len() + 1];
        fewest[0] = Some(0);
        for j in routers.iter().skip(1) {
            let before = routers.iter().filter(|i| *i < j && fewest[**i].is_some() && can(**i, *j));
            fewest[*j] = before.filter_map(|i| fewest[*i]).min().map(|n: usize| n + 1);
        }
        let want = fewest[links.len()];

        let got = self.graph.segments(path, usize::MAX);
        assert_eq!(got.as_ref().map(Vec::len), want, "{links:?}");
        let list = got?;
        let mut at = 0;
        for s in &list {
            let to = match *s {
                Segment::Node(n) => n,
                Segment::Adjacency(l, n) => {
                    assert_eq!(self.place(l), links[at]);
                    assert_eq!(self.graph.adjacency_sid(l, n).unwrap().label, 100 + links[at].1 as u32);
                    n
                }
            };
            let next = *routers.iter().find(|r| **r > at && self.ix(name(**r)) == to).unwrap();
            assert!(can(at, next));
            at = next;
        }
        assert_eq!(at, links.len());
        assert_eq!(self.graph.segments(path, list.len()), Some(list.clone()));
        if let Some(less) = list.len().checked_sub(1) {
            assert_eq!(self.graph.segments(path, less), None);
        }
        want
    }
}

fn random_avoid(r: &mut Random, c: &Compared) -> Avoid {
    let keys: Vec<_> = c.network.records.keys().copied().filter(|k| c.graph.find(*k).is_some()).collect();
    let mut avoid = Avoid::default();
    if r.chance(30) {
        avoid.nodes.push(c.ix(r.pick(&keys)));
    }
    let places: Vec<_> = c.network.cable_of.keys().copied().collect();
    if r.chance(30) && !places.is_empty() {
        avoid.links.push(c.link(r.pick(&places)));
    }
    if r.chance(30) {
        avoid.srlg.push(r.below(3));
    }
    avoid
}
fn random_groups(r: &mut Random) -> GroupRules {
    let mut set = |percent| -> Groups { (0..45).filter(|_| r.chance(percent)).collect() };
    GroupRules { exclude: set(2), include_any: set(3), include_all: set(1) }
}

#[test]
fn compared_with_exhaustive_search() {
    let mut r = Random(1);
    let mut reasons = BTreeMap::new();
    let (mut paths, mut lists) = (0, BTreeMap::new());
    let networks = std::env::var("NETWORKS").ok().and_then(|n| n.parse().ok()).unwrap_or(1000);
    for _ in 0..networks {
        let mut network = Network::new(&mut r);
        let mut world = World::new();
        // In any order, so that nodes get other numbers than in a new graph
        let mut records: Vec<_> = network.records.values().cloned().collect();
        while !records.is_empty() {
            let n = r.below(records.len() as u32) as usize;
            world.put([records.swap_remove(n)]);
        }
        for _ in 0..6 {
            let changed = network.change(&mut r);
            world.put(changed.iter().map(|k| network.records[k].clone()));
            // The result must not depend on the way by which the graph was made.
            let fresh = Graph::new(world.topology());
            let graph = world.graph.borrow();
            let compared = [&*graph, &fresh].map(|graph| Compared { graph, network: &network });
            let c = &compared[0];
            compared.iter().for_each(|c| c.links());

            let avoid = random_avoid(&mut r, c);
            let metric = r.pick(&METRICS);
            c.trees(key(&mut r), metric, &avoid);

            for _ in 0..4 {
                let (from, to) = (key(&mut r), key(&mut r));
                let shared = (key(&mut r), 0);
                let (avoid, groups) = (random_avoid(&mut r, c), random_groups(&mut r));
                let (metric, bandwidth) =
                    (r.pick(&METRICS), r.pick(&[None, Some(0.0), Some(10.0), Some(25.0)]));
                let (priority, max_hops) = (r.below(8) as u8, r.pick(&[1, 2, 3, 255]));
                let [result, other] = [0, 1].map(|i| {
                    let c = &compared[i];
                    let demand = Demand {
                        from: c.ix(from),
                        to: c.ix(to),
                        metric,
                        bandwidth,
                        priority,
                        groups: &groups,
                        avoid: &c.translated(&avoid, &compared[0]),
                        held: &|l| if l == c.link(shared) { 15.0 } else { 0.0 },
                        max_hops,
                    };
                    c.path(&demand, from, to)
                });
                assert_eq!(result, other);
                match result {
                    Ok(path) => {
                        paths += 1;
                        *lists.entry(c.segments(&path)).or_insert(0) += 1;
                    }
                    Err(reason) => *reasons.entry(reason).or_insert(0) += 1,
                }
            }
        }
    }
    // Everything has really happened.
    let expected = [
        NoPath::Unreachable,
        NoPath::Metric,
        NoPath::Excluded,
        NoPath::Srlg,
        NoPath::Groups,
        NoPath::Reservations,
        NoPath::Bandwidth,
        NoPath::Hops,
    ];
    assert!(expected.iter().all(|e| reasons.get(e).is_some_and(|n| *n > 5)), "{reasons:?}");
    assert!(
        [None, Some(1), Some(2), Some(3)].iter().all(|l| lists.get(l).is_some_and(|n| *n > 5)),
        "{lists:?}"
    );
    assert!(paths > 500, "{paths}");
}

/// A record as nobody should send it: links to itself, to nodes without a record, between networks,
/// several times the same, with addresses which contradict each other.
fn senseless(r: &mut Random, key: LsKey) -> LsNode {
    let any_key =
        |r: &mut Random| if r.chance(70) { LsKey::Router(1 + r.below(4)) } else { lan(1 + r.below(3)) };
    let address = |r: &mut Random| if r.chance(30) { IpAddr::NONE } else { Ip4(1 + r.below(3)).into() };
    let mut node = LsNode::new(key);
    for _ in 0..r.below(8) {
        let to = any_key(r);
        let metric = r.pick(&[0, 1, 2, u32::MAX]);
        let mut l = LsLink::new(to, metric);
        (l.local, l.remote, l.local_id, l.remote_id) = (address(r), address(r), r.below(2), r.below(2));
        l.te = r.chance(80).then(|| Box::new(attributes(r)));
        node.links.push(l);
    }
    node.reachable = !r.chance(10);
    segment_routing(r, &mut node);
    node
}

/// Whatever comes, the graph is the same as a new one of the same records.
#[test]
fn senseless_records() {
    let mut r = Random(7);
    let keys: Vec<_> = (1..=4).map(LsKey::Router).chain((1..=3).map(lan)).collect();
    for _ in 0..300 {
        let mut world = World::new();
        for _ in 0..20 {
            let key = r.pick(&keys);
            if r.chance(20) {
                world.remove(key);
            } else {
                world.put([senseless(&mut r, key)]);
            }
            let graph = world.graph.borrow();
            let fresh = Graph::new(world.topology());
            let place = |g: &Graph, l: LinkIx| (g.key(l.from).unwrap(), l.place);
            // Everything that can be asked about a graph, with names in the place of numbers
            let content = |g: &Graph| {
                let known: Vec<_> = keys.iter().filter_map(|k| g.find(*k)).collect();
                let mut all = vec![];
                for n in &known {
                    let twins: Vec<_> =
                        g.links(*n).map(|l| (place(g, l), g.twin(l).map(|t| place(g, t)))).collect();
                    let avoid = Avoid { srlg: vec![1], ..Avoid::default() };
                    let paths: Vec<_> = known
                        .iter()
                        .flat_map(|to| [2, 255].map(|max_hops| (to, max_hops)))
                        .map(|(to, max_hops)| {
                            let path =
                                g.path(&Demand { max_hops, ..demand(*n, *to, &Default::default(), &avoid) });
                            path.map(|p| {
                                let links: Vec<_> = p.links.iter().map(|l| place(g, *l)).collect();
                                (links, p.cost, g.segments(&p, 9).map(|s| s.len()))
                            })
                        })
                        .collect();
                    all.push((g.key(*n), twins, paths));
                }
                all
            };
            assert_eq!(content(&graph), content(&fresh));
        }
    }
}
