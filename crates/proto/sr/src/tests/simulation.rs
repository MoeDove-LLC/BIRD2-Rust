//! Random networks with random events, in simulated time. Links fail and come back, costs, SIDs and blocks
//! change, and routers without segment routing are among the others. Records, routes and neighbors come to
//! each router at another time. When everything is quiet, the tables of all routers are compared with the
//! model, and packets have to reach the right router from everywhere.

use super::model::Situation;
use super::*;

/// Which protocols a router speaks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Kind {
    sr: bool,
    ldp: bool,
}

struct Link {
    /// Routers and their costs
    members: Vec<(usize, u32)>,
    is_cut: bool,
}

struct Node {
    kind: Kind,
    lab: Lab,
    options: crate::Options,
    /// What this router has heard of others, whether they can be reached or not
    records: BTreeMap<usize, LsNode>,
    neighbors: BTreeMap<(u32, IpAddr), usize>,
    routes: BTreeMap<usize, Route>,
}

/// What comes to a router later.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum News {
    /// The record of another router has changed.
    Record(usize),
    Neighbors,
    Routes,
    /// Another one speaks LDP now, or not any more.
    Labels,
}

#[derive(Clone, Copy, Default, Debug)]
struct Variant {
    /// Percentages of routers without segment routing, and with LDP
    foreign: usize,
    ldp: usize,
    /// SIDs are given twice, and some blocks are too small.
    has_mistakes: bool,
    /// Only blocks change after the beginning.
    only_blocks: bool,
    /// No label ever means something else.
    is_harmless: bool,
}

struct Network {
    variant: Variant,
    nodes: Vec<Node>,
    links: Vec<Link>,
    /// Routers with the networks which come after the loopbacks. The last one is not a host.
    owners: Vec<BTreeSet<usize>>,
    now: Btime,
    news: BTreeSet<(Btime, usize, News)>,
    random: Random,
}

/// Number of the mapping server
const SERVER: u32 = 50;
const LDP_LABELS: u32 = 100_000;
/// A label of a VPN below those of the path. Just the egress router knows it.
const SERVICE: u32 = 999_999;

fn address(link: usize, r: usize) -> IpAddr {
    gateway(r as u32 + 1, link as u32 + 1)
}

impl Network {
    fn new(seed: u64, variant: Variant) -> Network {
        let mut random = Random(seed);
        let count = 3 + random.below(6);
        let mut links = vec![];
        for r in 1..count {
            links.push(vec![random.below(r), r]);
        }
        for _ in 0..random.below(count + 2) {
            let mut members = vec![];
            for _ in 0..2 + random.below(3) {
                let r = random.below(count);
                if !members.contains(&r) {
                    members.push(r);
                }
            }
            if members.len() > 1 {
                links.push(members);
            }
        }
        let mut link = |m: Vec<usize>| {
            let members = m.into_iter().map(|r| (r, 1 + random.below(2) as u32)).collect();
            Link { members, is_cut: false }
        };
        let links = links.into_iter().map(&mut link).collect();
        let mut network = Network {
            variant,
            nodes: vec![],
            links,
            owners: vec![],
            now: Btime::ZERO,
            news: BTreeSet::new(),
            random,
        };
        for _ in 0..3 {
            let owners = (0..1 + network.random.below(3)).map(|_| network.random.below(count)).collect();
            network.owners.push(owners);
        }
        for r in 0..count {
            let node = network.new_node(r);
            network.nodes.push(node);
        }
        (0..=count).for_each(|r| network.changed(r));
        network.topology_changed();
        network
    }
    fn new_node(&mut self, r: usize) -> Node {
        let kind =
            Kind { sr: !self.random.chance(self.variant.foreign), ldp: self.random.chance(self.variant.ldp) };
        let options = self.options(r);
        let lab = Lab::with(options.clone());
        Node {
            kind,
            lab,
            options,
            records: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            routes: BTreeMap::new(),
        }
    }
    fn blocks(&mut self) -> LabelBlocks {
        let mut lists = vec![
            &[(16000, 100)][..],
            &[(16000, 1000)],
            &[(17000, 100)],
            &[(20000, 10), (30000, 1), (400, 80)],
        ];
        if !self.variant.is_harmless {
            // Others get labels of the networks 0 to 12 with another meaning.
            lists.extend([&[(16003, 100)][..], &[(16005, 4), (16000, 5), (16040, 50)]]);
        }
        if self.variant.has_mistakes {
            lists.push(&[(16000, 4)]);
        }
        blocks(self.random.pick(&lists))
    }
    fn options(&mut self, r: usize) -> crate::Options {
        let mut prefixes = vec![];
        let ours: Vec<_> = self.nets().filter(|d| self.has_net(r, *d)).collect();
        for d in ours {
            let is_anycast = d >= 10;
            let is_wrong = self.variant.has_mistakes && self.random.chance(20);
            // Some of an anycast group do not announce the SID (RFC 8660 2.5).
            if self.random.chance(if is_anycast { 60 } else { 95 }) {
                prefixes.push(OwnPrefix {
                    net: self.net(d),
                    index: if is_wrong { self.random.below(12) as u32 } else { d as u32 },
                    egress_label: self.random.pick(&[
                        EgressLabel::Implicit,
                        EgressLabel::Explicit,
                        EgressLabel::Own,
                    ]),
                    anycast: is_anycast,
                });
            }
        }
        let global = self.blocks();
        crate::Options { prefixes, ..crate::Options::new(router(r as u32 + 1), global, blocks(LOCAL)) }
    }

    /// Numbers of networks: loopbacks of routers, which are at most 8, then the others.
    fn nets(&self) -> impl Iterator<Item = usize> + use<> {
        (0..8).chain(10..10 + self.owners.len())
    }
    fn net(&self, d: usize) -> NetAddr {
        match d {
            0..8 => loopback(d as u32 + 1),
            12 => net("203.0.113.0/24"),
            _ => net(&format!("198.51.100.{d}/32")),
        }
    }
    fn has_net(&self, r: usize, d: usize) -> bool {
        if d < 8 {
            r == d
        } else {
            self.owners[d - 10].contains(&r)
        }
    }

    // The IGP

    /// Costs of the shortest ways to a network.
    fn distances(&self, d: usize) -> Vec<Option<u32>> {
        let mut distance: Vec<_> =
            (0..self.nodes.len()).map(|r| self.has_net(r, d).then_some(0_u32)).collect();
        for _ in 0..self.nodes.len() {
            for l in self.links.iter().filter(|l| !l.is_cut) {
                for (a, cost) in &l.members {
                    let others = l.members.iter().filter(|m| m.0 != *a);
                    let best = others.filter_map(|(b, _)| Some(distance[*b]? + cost)).min();
                    distance[*a] = distance[*a].into_iter().chain(best).min();
                }
            }
        }
        distance
    }
    /// All shortest ways of a router to a network. Of an anycast network nobody asks for the owner here.
    fn route(&self, r: usize, d: usize) -> Option<Route> {
        if self.has_net(r, d) {
            return Some(Route::Local);
        }
        let distance = self.distances(d);
        let metric = distance[r]?;
        let mut hops = smallvec::SmallVec::new();
        for (i, l) in self.links.iter().enumerate().filter(|(_, l)| !l.is_cut) {
            let Some((_, cost)) = l.members.iter().find(|m| m.0 == r) else { continue };
            for (n, _) in l.members.iter().filter(|m| m.0 != r) {
                if distance[*n].is_some_and(|d| d + cost == metric) {
                    let gateway = address(i, *n);
                    hops.push(RouteHop { gateway, iface: i as u32 + 1, weight: 0, onlink: false });
                }
            }
        }
        Some(Route::Via { hops, metric, origin: (d < 8).then(|| router(d as u32 + 1)) })
    }
    /// What OSPF says about a router, made of its announcement. Behind the last one comes a mapping server which is
    /// somewhere else. It gives SIDs to loopbacks of routers which do no segment routing.
    fn record_of(&self, r: usize) -> LsNode {
        if r == self.nodes.len() {
            let foreign = (0..r).filter(|d| !self.nodes[*d].kind.sr);
            let prefixes = foreign.map(|d| mapped(self.net(d), d as u32)).collect();
            return LsNode { prefixes, ..LsNode::new(LsKey::Router(router(SERVER))) };
        }
        let node = &self.nodes[r];
        let mut record = LsNode::new(LsKey::Router(router(r as u32 + 1)));
        if let Some(a) = node.lab.tables.announced.as_ref().filter(|_| node.kind.sr) {
            record.sr = Some(Box::new(a.caps.clone()));
            let is_there = |p: &&LsPrefix| self.nets().any(|d| self.has_net(r, d) && self.net(d) == p.net);
            record.prefixes = a.prefixes.iter().filter(is_there).cloned().collect();
        }
        record
    }

    fn later(&mut self, r: usize, news: News, limit: i64) {
        let time = self.now + Btime(self.random.below(secs(limit).0 as usize) as i64);
        self.news.insert((time, r, news));
    }
    /// All routers hear of a new record after a while.
    fn changed(&mut self, r: usize) {
        for to in 0..self.nodes.len() {
            self.later(to, News::Record(r), 20);
        }
    }
    fn topology_changed(&mut self) {
        for r in 0..self.nodes.len() {
            self.later(r, News::Neighbors, 3);
            self.later(r, News::Routes, 3);
        }
    }
    fn hear(&mut self, r: usize, news: News) {
        match news {
            News::Record(of) => {
                let record = self.record_of(of);
                self.nodes[r].records.insert(of, record);
                self.tell_record(r, of);
            }
            News::Neighbors => {
                let mut list = BTreeMap::new();
                for (i, l) in self.links.iter().enumerate().filter(|(_, l)| !l.is_cut) {
                    if l.members.iter().any(|m| m.0 == r) {
                        let others = l.members.iter().filter(|m| m.0 != r);
                        list.extend(others.map(|(n, _)| ((i as u32 + 1, address(i, *n)), *n)));
                    }
                }
                let node = &mut self.nodes[r];
                for (iface, address) in node.neighbors.keys().filter(|k| !list.contains_key(k)) {
                    node.lab.speaker.set_neighbor(*iface, *address, None);
                }
                for ((iface, address), n) in &list {
                    node.lab.speaker.set_neighbor(*iface, *address, Some(router(*n as u32 + 1)));
                }
                node.neighbors = list;
            }
            News::Routes => {
                for d in self.nets() {
                    let (net, route) = (self.net(d), self.route(r, d));
                    let node = &mut self.nodes[r];
                    node.lab.speaker.set_route(&net, route.as_ref());
                    node.routes.remove(&d);
                    node.routes.extend(route.map(|route| (d, route)));
                }
                // The IGP publishes at the same time which routers can be reached.
                (0..=self.nodes.len()).for_each(|of| self.tell_record(r, of));
            }
            News::Labels => self.tell_labels(r),
        }
        self.settle(r);
    }
    fn tell_record(&mut self, r: usize, of: usize) {
        let is_reachable = of == self.nodes.len() || self.nodes[r].routes.contains_key(&of);
        let node = &mut self.nodes[r];
        let Some(record) = node.records.get(&of) else { return };
        let record = LsNode { reachable: is_reachable, ..record.clone() };
        node.lab.speaker.set_record(record.key, Some(&Rc::new(record)));
    }
    fn tell_labels(&mut self, r: usize) {
        let mut labels = BTreeMap::new();
        for (i, l) in self.links.iter().enumerate() {
            for (n, _) in l.members.iter().filter(|m| m.0 != r) {
                let of = |d| Some(((self.net(d), address(i, *n)), self.ldp_label(*n, d)?));
                let is_session = self.nodes[r].kind.ldp && l.members.iter().any(|m| m.0 == r);
                labels.extend(self.nets().filter(|_| is_session).filter_map(of));
            }
        }
        self.nodes[r].lab.world.ldp = labels;
        for d in self.nets() {
            let net = self.net(d);
            self.nodes[r].lab.speaker.label_changed(&net);
        }
    }
    fn settle(&mut self, r: usize) {
        let node = &mut self.nodes[r];
        node.lab.now = self.now;
        let actions = node.lab.settle();
        if actions.iter().any(|a| matches!(a, Action::Announce(_))) {
            self.changed(r);
        }
    }

    // Time

    /// Everything until this time. With `is_careful`, no packet may get to a wrong router meanwhile, and none
    /// may be lost if changes are harmless.
    fn run(&mut self, until: Btime, is_careful: bool) {
        loop {
            let news = self.news.first().map_or(Btime::INFINITY, |n| n.0);
            let timers = self.nodes.iter().map(|n| n.lab.speaker.next_time()).min();
            let time = news.min(timers.unwrap_or(Btime::INFINITY));
            if time > until {
                break;
            }
            self.now = self.now.max(time);
            for r in 0..self.nodes.len() {
                if self.nodes[r].lab.speaker.next_time() <= self.now {
                    self.nodes[r].lab.speaker.timeout(self.now);
                    self.settle(r);
                }
            }
            while let Some((_, r, news)) = self.news.first().copied().filter(|n| n.0 <= self.now) {
                self.news.pop_first();
                self.hear(r, news);
            }
            if is_careful {
                self.walk_all(self.variant.is_harmless);
            }
        }
        self.now = until;
    }
    fn is_quiet(&self) -> bool {
        let is_done = |n: &Node| n.lab.speaker.next_time() == Btime::INFINITY;
        self.news.is_empty() && self.nodes.iter().all(is_done)
    }

    fn event(&mut self) {
        let count = self.nodes.len();
        let r = self.random.below(count);
        let kinds = if self.variant.only_blocks { 5..6 } else { 0..8 };
        match kinds.start + self.random.below(kinds.len()) {
            0 | 1 => {
                let l = self.random.below(self.links.len());
                self.links[l].is_cut ^= true;
                self.topology_changed();
            }
            2 => {
                let l = self.random.below(self.links.len());
                let m = self.random.below(self.links[l].members.len());
                self.links[l].members[m].1 = 1 + self.random.below(2) as u32;
                self.topology_changed();
            }
            3 | 4 => {
                let options = self.options(r);
                let global = self.nodes[r].options.global.clone();
                self.reconfigure(r, crate::Options { global, ..options });
            }
            5 => {
                let global = self.blocks();
                let options = self.nodes[r].options.clone();
                self.reconfigure(r, crate::Options { global, ..options });
            }
            6 => {
                let d = self.random.below(self.owners.len());
                let owners = &mut self.owners[d];
                if !owners.remove(&r) {
                    owners.insert(r);
                } else if owners.is_empty() {
                    owners.insert((r + 1) % count);
                }
                self.topology_changed();
                (0..count).for_each(|r| self.changed(r));
                (0..count).for_each(|r| self.later(r, News::Labels, 3));
            }
            _ => {
                let kind = &mut self.nodes[r].kind;
                if self.variant.ldp > 0 && self.random.chance(50) {
                    kind.ldp ^= true;
                    (0..count).for_each(|r| self.later(r, News::Labels, 3));
                } else if self.variant.foreign > 0 {
                    kind.sr ^= true;
                    self.changed(r);
                    self.changed(count);
                }
            }
        }
    }
    fn reconfigure(&mut self, r: usize, options: crate::Options) {
        self.nodes[r].options = options.clone();
        assert!(self.nodes[r].lab.speaker.reconfigure(self.now, options));
        self.settle(r);
    }

    // Checks

    fn situation(&self, r: usize) -> Situation {
        let node = &self.nodes[r];
        let records = (0..=self.nodes.len()).map(|of| {
            let reachable = of == self.nodes.len() || self.route(r, of).is_some();
            let record = LsNode { reachable, ..self.record_of(of) };
            let LsKey::Router(id) = record.key else { panic!() };
            (id, record)
        });
        let routes = self.nets().filter_map(|d| Some((self.net(d), self.route(r, d)?)));
        let neighbors = node.neighbors.iter().map(|(at, n)| (*at, router(*n as u32 + 1)));
        Situation {
            options: node.options.clone(),
            records: records.collect(),
            neighbors: neighbors.collect(),
            routes: routes.collect(),
            labels: BTreeMap::new(),
            ldp: node.lab.world.ldp.clone(),
        }
    }
    fn check(&self) {
        for (r, node) in self.nodes.iter().enumerate().filter(|(_, n)| n.kind.sr) {
            self.situation(r).check(&node.lab);
        }
        self.walk_all(true);
    }

    /// The label of a router for LDP. It has its own networks without one.
    fn ldp_label(&self, r: usize, d: usize) -> Option<u32> {
        let label = LDP_LABELS + (r * 100 + d) as u32;
        self.nodes[r].kind.ldp.then_some(if self.has_net(r, d) { 3 } else { label })
    }
    /// Where a packet with a label of LDP goes. Routers which stitch both kinds of labels come later.
    fn ldp_hops(&self, r: usize, d: usize) -> Vec<(usize, Option<u32>)> {
        let Some(Route::Via { hops, .. }) = self.nodes[r].routes.get(&d) else { return vec![] };
        let next = hops.iter().filter_map(|h| self.end(r, h));
        next.filter_map(|n| Some((n, Some(self.ldp_label(n, d)?).filter(|l| *l != 3)))).collect()
    }
    /// The router behind a next hop, if the link works.
    fn end(&self, r: usize, to: &RouteHop) -> Option<usize> {
        let link = self.links.get(to.iface as usize - 1).filter(|l| !l.is_cut)?;
        let members = link.members.iter().map(|m| m.0);
        assert!(members.clone().any(|m| m == r), "not a link of router {r}");
        members.into_iter().find(|n| address(to.iface as usize - 1, *n) == to.gateway)
    }

    /// Follow all paths of all routers, and the SIDs of all adjacencies.
    fn walk_all(&self, is_quiet: bool) {
        for (r, node) in self.nodes.iter().enumerate().filter(|(_, n)| n.kind.sr) {
            let distances: Vec<_> = (0..15).map(|d| self.has_owner(d).then(|| self.distances(d))).collect();
            for (net, (metric, _, hops)) in &node.lab.tables.paths {
                let d = self.nets().find(|d| self.net(*d) == *net).unwrap();
                let distance = distances[d].as_ref().unwrap();
                if is_quiet {
                    assert_eq!(distance[r], Some(*metric));
                }
                for h in hops {
                    let stack: Vec<u32> = [SERVICE].into_iter().chain(h.label).collect();
                    let Some(next) = self.end(r, &h.to) else { continue };
                    self.walk(d, next, stack, &mut vec![r], is_quiet.then_some(&distance[..]));
                }
            }
            let sids = node.lab.tables.announced.iter().flat_map(|a| &a.adjacencies);
            for (at, sid) in sids.filter(|_| is_quiet) {
                let Some(Entry::Forward(hops)) = node.lab.entry(sid.label) else { panic!("{sid:?}") };
                assert_eq!((hops.len(), hops[0].label, hops[0].to.gateway), (1, None, at.address));
                let end = self.end(r, &hops[0].to).unwrap();
                assert_eq!(router(end as u32 + 1), sid.neighbor);
            }
        }
    }
    fn has_owner(&self, d: usize) -> bool {
        d < self.nodes.len() || (10..10 + self.owners.len()).contains(&d)
    }
    /// The packet is at router r. The last label is on top. When everything is quiet, each step has to go nearer
    /// to the network by shortest ways, and packets are lost only where nobody could forward them.
    fn walk(
        &self,
        d: usize,
        r: usize,
        mut stack: Vec<u32>,
        way: &mut Vec<usize>,
        distance: Option<&[Option<u32>]>,
    ) {
        if let Some(distance) = distance {
            let last = way[way.len() - 1];
            assert!(distance[r] < distance[last], "{way:?} to {r} for {}", self.net(d));
        }
        // Without a loop, no router comes twice.
        if way.len() > self.nodes.len() && distance.is_none() {
            return;
        }
        way.push(r);
        let node = &self.nodes[r];
        loop {
            let top = stack.pop().expect("the label of the service is always there");
            let next: Vec<(usize, Option<u32>)> = match top {
                0 => continue,
                SERVICE => {
                    assert!(self.has_net(r, d), "wrong egress {r} of {}, {way:?}", self.net(d));
                    break;
                }
                LDP_LABELS.. => {
                    assert!(node.kind.ldp);
                    self.ldp_hops(r, (top - LDP_LABELS) as usize % 100)
                }
                _ => match node.lab.entry(top).filter(|_| node.kind.sr) {
                    Some(Entry::Local) => continue,
                    Some(Entry::Forward(hops)) => {
                        hops.iter().filter_map(|h| Some((self.end(r, &h.to)?, h.label))).collect()
                    }
                    None => vec![],
                },
            };
            if next.is_empty() && distance.is_some() {
                assert!(
                    self.is_dead_end(r, d, top >= LDP_LABELS),
                    "lost at {r} on the way to {}, {way:?}",
                    self.net(d)
                );
            }
            for (n, label) in next {
                let stack = stack.iter().copied().chain(label).collect();
                self.walk(d, n, stack, way, distance);
            }
            break;
        }
        way.pop();
    }
    /// None of the next routers can take a packet with a label: they have no labels for it. A label of LDP
    /// is only replaced by one of LDP yet.
    fn is_dead_end(&self, r: usize, d: usize, is_ldp: bool) -> bool {
        let Some(Route::Via { hops, .. }) = self.route(r, d) else { return false };
        let node = &self.nodes[r];
        let sid = node.lab.speaker.class(&self.net(d)).and_then(|c| c.sid?.ok());
        hops.iter().map(|h| &self.nodes[self.end(r, h).unwrap()]).all(|next| {
            let has_label = |(index, _)| next.options.global.label(index).is_some();
            let is_sr = !is_ldp && node.kind.sr && next.kind.sr && sid.is_some_and(has_label);
            !is_sr && !(node.kind.ldp && next.kind.ldp)
        })
    }
}

fn random_network(seed: u64, variant: Variant) {
    let mut network = Network::new(seed, variant);
    for r in 0..network.nodes.len() {
        network.tell_labels(r);
        network.settle(r);
    }
    let quiet = |network: &mut Network| {
        while !network.is_quiet() {
            network.run(network.now + secs(60), false);
        }
        network.check();
    };
    quiet(&mut network);
    for _ in 0..6 {
        for _ in 0..1 + network.random.below(6) {
            network.event();
            let time = network.now + Btime(network.random.below(secs(25).0 as usize) as i64);
            network.run(time, variant.only_blocks);
        }
        if variant.only_blocks {
            network.run(network.now + secs(200), true);
        }
        quiet(&mut network);
    }
}

/// All routers do segment routing with different blocks.
#[test]
fn networks() {
    for_seeds(150, |s| random_network(s, Variant::default()));
}
/// Some do not, and a few of them speak LDP.
#[test]
fn networks_with_other_routers() {
    for_seeds(150, |s| random_network(s, Variant { foreign: 25, ldp: 40, ..Variant::default() }));
}
/// SIDs are given twice, and blocks are too small.
#[test]
fn networks_with_mistakes() {
    for_seeds(150, |s| {
        random_network(s, Variant { foreign: 10, ldp: 20, has_mistakes: true, ..Variant::default() })
    });
}
/// Blocks change while packets are on their way. They may be lost, but never get to another router.
#[test]
fn changed_blocks() {
    for_seeds(100, |s| random_network(s, Variant { only_blocks: true, ..Variant::default() }));
}
/// Other blocks, larger and smaller ones, in which no label means something else: nothing is lost.
#[test]
fn harmless_blocks() {
    for_seeds(100, |s| {
        random_network(s, Variant { only_blocks: true, is_harmless: true, ..Variant::default() })
    });
}
