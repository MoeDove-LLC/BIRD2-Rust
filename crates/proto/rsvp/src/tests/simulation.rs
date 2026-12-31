//! Random networks with random events, in simulated time. Messages are lost, repeated and reordered,
//! links and routers fail with and without notice, tunnels come, change and go, and the IGP of each
//! router learns the topology at another time. When everything is quiet, the paths of all tunnels are
//! compared with those of a simple model: labelled packets have to reach the egress over the right
//! routers, no other label may exist, and nothing at all when all tunnels are gone.

use super::*;
use crate::random::Random;

impl Random {
    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 33) as usize % n
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    fn time(&mut self, limit: Btime) -> Btime {
        Btime(self.below(limit.0 as usize) as i64)
    }
}

/// A link with two or more routers.
#[derive(Clone)]
struct Link {
    /// Routers with their costs.
    members: Vec<(usize, u32)>,
    is_cut: bool,
}
/// What the IGP knows.
#[derive(Clone, Default)]
struct Topology {
    links: Vec<Link>,
}

fn router(r: usize) -> Ip4 {
    Ip4(0xc000_0201 + r as u32)
}
/// Interfaces have the numbers of their links, beginning with one.
fn address(link: usize, r: usize) -> Ip4 {
    Ip4(0x0a00_0001 + ((link as u32) << 8) + r as u32)
}

fn describe(o: &TunnelOptions) -> String {
    let step = |s: &Step| match s {
        Step::Node { to, loose: true } => format!("loose {}", to.address),
        Step::Node { to, .. } => to.address.to_string(),
        other => format!("{other:?}"),
    };
    let path = |p: &Vec<Step>| format!("[{}]", p.iter().map(step).collect::<Vec<_>>().join(", "));
    let paths: Vec<String> = o.paths.iter().map(path).collect();
    format!("to {} by {}, bandwidth {}, recorded: {}", o.endpoint, paths.join(" or "), o.bandwidth, o.record)
}

/// What becomes of a path.
enum Expansion {
    Routers(Vec<usize>),
    Impossible,
    /// It comes to a router again, and nobody records the route, or has not enough bandwidth. That can work
    /// or not.
    Unclear,
}

impl Topology {
    /// Neighbors of a router on all links which work, in order.
    fn neighbors(&self, r: usize) -> impl Iterator<Item = (usize, NextHop, u32)> + '_ {
        let links = self.links.iter().enumerate().filter(|(_, l)| !l.is_cut);
        links.flat_map(move |(i, l)| {
            let cost = l.members.iter().find(|(m, _)| *m == r).map(|(_, c)| *c);
            let others = l.members.iter().filter(move |(m, _)| *m != r && cost.is_some());
            others.map(move |(m, _)| {
                (*m, NextHop { iface: i as u32 + 1, address: address(i, *m) }, cost.unwrap())
            })
        })
    }
    /// Costs from all routers to one.
    fn distances(&self, to: usize, count: usize) -> Vec<Option<u32>> {
        let mut distance = vec![None; count];
        distance[to] = Some(0);
        for _ in 0..count {
            for r in 0..count {
                let best = self.neighbors(r).filter_map(|(m, _, cost)| Some(distance[m]? + cost)).min();
                distance[r] = distance[r].into_iter().chain(best).min();
            }
        }
        distance
    }
    /// The first of the best ways, which is the same for all routers with the same topology.
    fn way(&self, from: usize, to: usize, count: usize) -> Option<(usize, NextHop)> {
        let distance = self.distances(to, count);
        let ways = self.neighbors(from).filter_map(|(m, hop, cost)| Some((distance[m]? + cost, hop, m)));
        ways.min().map(|(_, hop, m)| (m, hop))
    }
    /// The router with an address, and whether the address can be reached from outside.
    fn owner(&self, a: Ip4, count: usize) -> Option<usize> {
        if let Some(r) = (0..count).find(|r| router(*r) == a) {
            return Some(r);
        }
        let has = |(i, l): (usize, &Link)| l.members.iter().map(|(m, _)| *m).find(|m| address(i, *m) == a);
        self.links.iter().enumerate().filter(|(_, l)| !l.is_cut).find_map(has)
    }
    /// The next router of an explicit route which has a step to this address.
    fn neighbor(&self, from: usize, to: Ip4, count: usize) -> Option<(usize, NextHop)> {
        let owner = self.owner(to, count)?;
        let all: Vec<_> = self.neighbors(from).filter(|(m, ..)| *m == owner).collect();
        let direct = all.iter().find(|(_, hop, _)| hop.address == to);
        let best = all.iter().min_by_key(|(_, hop, cost)| (*cost, *hop));
        direct.or(best).map(|(m, hop, _)| (*m, *hop))
    }
}

/// The outside of a router, with its own view of the topology.
struct Node {
    /// `None` while the daemon does not run. Its entries are gone then.
    speaker: Option<Speaker>,
    world: World,
    me: usize,
    count: usize,
    view: Topology,
    /// The next view, when it is there.
    update: Option<(Btime, Topology)>,
    /// Tunnels which are configured.
    tunnels: BTreeMap<u16, TunnelOptions>,
    /// Interfaces with a carrier, as the router knows it.
    up: BTreeSet<u32>,
    lives: u64,
    /// Its socket has no space until then.
    blocked: Option<Btime>,
}
/// Answers from the view of the router; everything else is done by its world.
struct Eyes<'a> {
    world: &'a mut World,
    view: &'a Topology,
    me: usize,
    count: usize,
}
impl Outside for Eyes<'_> {
    fn new_label(&mut self) -> Option<u32> {
        self.world.new_label()
    }
    fn ways(&mut self, to: Prefix) -> NextHops {
        let direct = self.view.neighbors(self.me).find(|(_, hop, _)| hop.address == to.address);
        let by_igp = || Some(self.view.way(self.me, self.view.owner(to.address, self.count)?, self.count)?.1);
        direct.map(|(_, hop, _)| hop).or_else(by_igp).into_iter().collect()
    }
    fn neighbors(&mut self, to: Prefix) -> NextHops {
        self.view.neighbor(self.me, to.address, self.count).into_iter().map(|(_, hop)| hop).collect()
    }
    fn is_far(&mut self, to: Prefix) -> bool {
        self.neighbors(to).is_empty()
    }
    fn admit(&mut self, demand: &Demand) -> Result<(), Error> {
        self.world.admit(demand)
    }
    fn release(&mut self, iface: u32, session: &Session, sender: &Sender) {
        self.world.release(iface, session, sender)
    }
}

struct InFlight {
    arrives: Btime,
    to: usize,
    at: Arrival,
    data: Vec<u8>,
}

#[derive(Clone, Copy, Default, Debug)]
struct Variant {
    hello: bool,
    /// Only the costs of links and options of tunnels change, and nothing is lost.
    is_gentle: bool,
    /// Links have less bandwidth than tunnels want. Who gets it is a matter of chance.
    is_scarce: bool,
}
const REFRESH: Btime = Btime::secs(5);
/// (K + 0.5) * 1.5 * R, and a bit more
const LIFE: Btime = Btime::secs(27);

struct Network {
    variant: Variant,
    nodes: Vec<Node>,
    real: Topology,
    /// Lost messages in percent.
    loss: usize,
    in_flight: Vec<InFlight>,
    now: Btime,
    random: Random,
    /// Some path of a tunnel which does not record its route may come to a router twice.
    has_loops: bool,
    /// Number of messages since the beginning of the present second.
    messages: (i64, usize),
    log: Vec<String>,
}
/// All routers together send less than half as many messages in a second. With more of them, some routers
/// answer each other for ever.
const STORM: usize = 600;

impl Network {
    fn new(seed: u64, variant: Variant) -> Network {
        let mut random = Random::new(seed);
        let count = 3 + random.below(6);
        let mut links = vec![];
        // A tree and some more links
        for r in 1..count {
            links.push(vec![r, random.below(r)]);
        }
        for _ in 0..random.below(count) {
            let (a, b) = (random.below(count), random.below(count));
            links.push(if a == b { vec![a, (a + 1) % count] } else { vec![a, b] });
        }
        if random.chance(50) {
            let first = random.below(count);
            links.push((0..3).map(|i| (first + i) % count).collect());
        }
        let mut link = |members: Vec<usize>| Link {
            members: members.into_iter().map(|m| (m, 1 + random.below(4) as u32)).collect(),
            is_cut: false,
        };
        let real = Topology { links: links.into_iter().map(&mut link).collect() };
        let node = |me| Node {
            speaker: None,
            world: World::new(100..100),
            me,
            count,
            view: real.clone(),
            update: None,
            tunnels: BTreeMap::new(),
            up: BTreeSet::new(),
            lives: 0,
            blocked: None,
        };
        let nodes = (0..count).map(node).collect();
        let mut net = Network {
            variant,
            nodes,
            real,
            loss: 0,
            in_flight: vec![],
            now: secs(100),
            random,
            has_loops: false,
            messages: (0, 0),
            log: vec![],
        };
        (0..count).for_each(|r| net.start(r));
        net
    }
    fn note(&mut self, text: String) {
        self.log.push(format!("{:.3} {text}", self.now));
        if std::env::var("TRACE").is_ok() {
            println!("{}", self.log.last().unwrap());
        }
    }
    fn interface(&self, link: usize, r: usize) -> InterfaceOptions {
        InterfaceOptions {
            refresh: REFRESH,
            hello: self.variant.hello.then_some(secs(2)),
            ..InterfaceOptions::new(address(link, r))
        }
    }

    // Events

    fn start(&mut self, r: usize) {
        self.note(format!("router {r} starts"));
        let seed = (r as u64) << 32 | self.nodes[r].lives;
        let egress = [EgressLabel::Implicit, EgressLabel::Explicit, EgressLabel::Own][self.random.below(3)];
        let options = crate::Options {
            egress_label: egress,
            retry: (secs(1), secs(8)),
            setup_time: secs(8),
            ..crate::Options::new(router(r))
        };
        let node = &mut self.nodes[r];
        node.lives += 1;
        let mut speaker = Speaker::new(options, seed);
        speaker.set_address(self.now, router(r), true);
        // Other labels than those of other routers and of earlier lives, so mistakes are seen.
        let first = 10_000 * (r as u32 + 1) + 1000 * (node.lives as u32 % 10);
        node.world = World::new(first..first + 1000);
        if self.variant.is_scarce {
            let links = 1..=self.real.links.len() as u32;
            node.world.capacity = links.map(|i| (i, 3.0 + (i + r as u32) as f32 % 4.0)).collect();
        }
        node.speaker = Some(speaker);
        node.up.clear();
        for i in 0..self.real.links.len() {
            if self.real.links[i].members.iter().any(|(m, _)| *m == r) {
                self.with(r, |s, _, now| s.set_address(now, address(i, r), true));
                self.carrier(r, i);
            }
        }
        for (id, o) in self.nodes[r].tunnels.clone() {
            self.with(r, |s, e, now| s.set_tunnel(now, e, id, Some(o)));
        }
    }
    fn stop(&mut self, r: usize, is_graceful: bool) {
        self.note(format!("router {r} stops, gracefully: {is_graceful}"));
        if is_graceful {
            self.with(r, |s, e, now| s.shutdown(now, e));
            assert!(self.nodes[r].world.entries.is_empty() && self.nodes[r].world.used.is_empty());
            assert!(self.nodes[r].world.paths.is_empty() && self.nodes[r].world.reserved.is_empty());
        }
        let node = &mut self.nodes[r];
        node.speaker = None;
        node.world = World::new(0..0);
    }
    /// The router sees the state of its interface.
    fn carrier(&mut self, r: usize, link: usize) {
        let options = (!self.real.links[link].is_cut).then(|| self.interface(link, r));
        let iface = link as u32 + 1;
        let node = &mut self.nodes[r];
        let is_new = if options.is_some() { node.up.insert(iface) } else { node.up.remove(&iface) };
        if is_new {
            self.with(r, |s, e, now| s.set_interface(now, e, iface, options));
        }
    }
    /// The topology has changed: routers learn it one after another.
    fn flood(&mut self) {
        for r in 0..self.nodes.len() {
            let at = self.now + self.random.time(Btime::millis(1500));
            self.nodes[r].update = Some((at, self.real.clone()));
        }
    }
    /// A link fails or comes back. When only one side sees it, or none, Hellos and lifetimes have to help.
    fn change_link(&mut self, link: usize, notice: usize) {
        let is_cut = !self.real.links[link].is_cut;
        self.real.links[link].is_cut = is_cut;
        self.note(format!("link {link} is cut: {is_cut}, notice {notice}"));
        if is_cut {
            let is_there = |d: &InFlight| d.at.iface != link as u32 + 1;
            self.in_flight.retain(is_there);
        }
        for (i, (m, _)) in self.real.links[link].members.clone().into_iter().enumerate() {
            if self.nodes[m].speaker.is_some() && (i < notice || !is_cut) {
                self.carrier(m, link);
            }
        }
        self.flood();
    }
    fn random_steps(&mut self, from: usize, to: usize) -> Vec<Step> {
        let count = self.nodes.len();
        let mut steps = vec![];
        let mut at = from;
        for _ in 0..self.random.below(4) {
            let all: Vec<_> = self.real.neighbors(at).collect();
            let Some((next, hop, _)) = (!all.is_empty()).then(|| all[self.random.below(all.len())]) else {
                break;
            };
            match self.random.below(6) {
                // Both ends of a link, loopbacks, and a link behind the router
                0 => steps
                    .extend([Step::strict(address(hop.iface as usize - 1, at)), Step::strict(hop.address)]),
                1 | 2 => steps.push(Step::strict(hop.address)),
                3 => steps.push(Step::strict(router(next))),
                4 => steps.push(Step::loose(router(next))),
                _ => {
                    let far = self.random.below(count);
                    steps.push(Step::loose(router(far)));
                    at = far;
                    continue;
                }
            }
            at = next;
        }
        if self.random.chance(30) {
            steps.push(Step::loose(router(to)));
        }
        steps
    }
    fn change_tunnel(&mut self, r: usize) {
        let id = 1 + self.random.below(3) as u16;
        let others: Vec<usize> = (0..self.nodes.len()).filter(|x| *x != r).collect();
        let to = match self.nodes[r].tunnels.get(&id) {
            Some(o) if self.variant.is_gentle => o.endpoint,
            _ => router(others[self.random.below(others.len())]),
        };
        let end = (0..self.nodes.len()).find(|x| router(*x) == to).unwrap();
        let options = (self.variant.is_gentle || self.random.chance(75)).then(|| {
            let mut o = TunnelOptions::new("t", to);
            o.paths = (0..1 + self.random.below(3)).map(|_| self.random_steps(r, end)).collect();
            if self.variant.is_gentle {
                o.paths.push(vec![]);
            }
            o.record = !self.random.chance(20);
            self.has_loops |= !o.record;
            o.record_labels = self.random.chance(30);
            o.bandwidth = self.random.below(5) as f32;
            o.switch_delay = Btime::millis(self.random.below(2000) as i64);
            o
        });
        self.note(format!("router {r}, tunnel {id}: {}", options.as_ref().map_or("none".into(), describe)));
        match &options {
            Some(o) => drop(self.nodes[r].tunnels.insert(id, o.clone())),
            None => drop(self.nodes[r].tunnels.remove(&id)),
        }
        if self.nodes[r].speaker.is_some() {
            self.with(r, |s, e, now| s.set_tunnel(now, e, id, options));
        }
    }

    // Running

    /// Do something with a speaker and deliver what it sends.
    fn with(&mut self, r: usize, f: impl FnOnce(&mut Speaker, &mut Eyes<'_>, Btime)) {
        let now = self.now;
        let Node { speaker, world, me, count, view, blocked, .. } = &mut self.nodes[r];
        let Some(speaker) = speaker else { return };
        world.now = now;
        world.space = if blocked.is_some() { 0 } else { usize::MAX };
        f(speaker, &mut Eyes { world, view, me: *me, count: *count }, now);
        let sent = world.settle(now, speaker);
        speaker.check();
        for d in sent {
            self.send(r, &d);
        }
    }
    fn send(&mut self, from: usize, d: &Datagram) {
        let second = self.now.to_s();
        self.messages = if self.messages.0 == second { (second, self.messages.1 + 1) } else { (second, 1) };
        assert!(self.messages.1 < STORM, "a storm of messages\n{}", self.log.join("\n"));
        let link = d.to.iface as usize - 1;
        let to =
            self.real.links[link].members.iter().map(|(m, _)| *m).find(|m| address(link, *m) == d.to.address);
        let data = message_of(d);
        if std::env::var("TRACE").is_ok() {
            let m = decode(&data).unwrap();
            let more = if let Message::Hello(h) = &m { format!("{h:?}") } else { String::new() };
            println!("{:.3}   {from} to {to:?} on {}: {} {more}", self.now, d.to.iface, short(&m));
        }
        let Some(to) = to.filter(|_| !self.real.links[link].is_cut) else { return };
        let at = Arrival { iface: d.to.iface, from: d.source, to: d.to.address, ttl: d.ttl };
        let copies = if self.loss > 0 && self.random.chance(5) { 2 } else { 1 };
        for _ in 0..copies {
            if !self.random.chance(self.loss) {
                // Messages overtake each other.
                let limit = if self.loss > 0 && self.random.chance(10) { 300 } else { 10 };
                let mut arrives = self.now + Btime::millis(1) + self.random.time(Btime::millis(limit));
                if self.loss == 0 {
                    // Good links keep the order.
                    let before = self.in_flight.iter().filter(|d| (d.to, d.at.from) == (to, at.from));
                    arrives = before.map(|d| d.arrives + Btime(1)).fold(arrives, Btime::max);
                }
                self.in_flight.push(InFlight { arrives, to, at, data: data.clone() });
            }
        }
    }
    fn next_time(&self) -> Btime {
        let timers = self.nodes.iter().filter_map(|n| n.speaker.as_ref()).map(|s| s.next_time());
        let updates = self.nodes.iter().filter_map(|n| n.update.as_ref()).map(|(t, _)| *t);
        let updates = updates.chain(self.nodes.iter().filter_map(|n| n.blocked));
        self.in_flight.iter().map(|d| d.arrives).chain(timers).chain(updates).min().unwrap_or(Btime::INFINITY)
    }
    fn run(&mut self, time: Btime) {
        let end = self.now + time;
        while self.next_time() <= end {
            self.now = self.now.max(self.next_time());
            let first = self.in_flight.iter().enumerate().min_by_key(|(_, d)| d.arrives).map(|(i, _)| i);
            if let Some(i) = first.filter(|i| self.in_flight[*i].arrives <= self.now) {
                let d = self.in_flight.swap_remove(i);
                self.with(d.to, |s, e, now| s.receive(now, e, &d.at, &d.data));
            } else {
                self.update_views();
                for r in 0..self.nodes.len() {
                    if self.nodes[r].blocked.take_if(|t| *t <= self.now).is_some() {
                        self.with(r, |_, _, _| {});
                    }
                }
                for r in 0..self.nodes.len() {
                    if self.nodes[r].speaker.as_ref().is_some_and(|s| s.next_time() <= self.now) {
                        self.with(r, |s, e, now| s.timeout(now, e));
                    }
                }
            }
            if self.variant.is_gentle {
                self.check_traffic(true);
            }
        }
        self.now = end;
    }
    fn update_views(&mut self) {
        for r in 0..self.nodes.len() {
            let now = self.now;
            if let Some((_, view)) = self.nodes[r].update.take_if(|(t, _)| *t <= now) {
                self.nodes[r].view = view;
                self.with(r, |s, _, now| s.routes_changed(now, Prefix::new(Ip4::NONE, 0)));
            }
        }
    }

    // The model

    /// Routers of a path as RFC 3209 4.3.4 says, without states and messages.
    fn expand(&self, from: usize, endpoint: Ip4, steps: &[Step], record: bool) -> Expansion {
        let mut path = vec![from];
        match self.expand_steps(&mut path, endpoint, steps) {
            Some(()) => Expansion::Routers(path),
            None if path.len() < 2 || record => Expansion::Impossible,
            None if path.iter().collect::<BTreeSet<_>>().len() < path.len() => Expansion::Unclear,
            None => Expansion::Impossible,
        }
    }
    /// Append the routers. `None` when there is no way, or it comes back to one of them.
    fn expand_steps(&self, path: &mut Vec<usize>, endpoint: Ip4, steps: &[Step]) -> Option<()> {
        let count = self.nodes.len();
        let links = self.real.links.len();
        for s in steps {
            let Step::Node { to, loose } = s else { return None };
            // Our own address is known to us also when nobody else can reach it.
            let is_here =
                |r: usize| router(r) == to.address || (0..links).any(|l| address(l, r) == to.address);
            while !is_here(*path.last()?) {
                let at = *path.last()?;
                let owner = self.real.owner(to.address, count)?;
                let direct = self.real.neighbors(at).find(|(_, hop, _)| hop.address == to.address);
                let next = match direct {
                    Some((m, ..)) => m,
                    None if *loose => self.real.way(at, owner, count)?.0,
                    None => self.real.neighbor(at, to.address, count)?.0,
                };
                add(path, next)?;
            }
        }
        let end = self.real.owner(endpoint, count)?;
        while *path.last()? != end {
            let next = self.real.way(*path.last()?, end, count)?.0;
            add(path, next)?;
        }
        Some(())
    }
    /// Follow a packet. Returns the routers on its way with their labels, to the one which routes it by IP.
    fn walk(&self, from: usize, first: Hop) -> Vec<(usize, Option<u32>)> {
        let mut seen = vec![(from, None)];
        let mut hop = first;
        loop {
            assert!(seen.len() < 64, "a loop: {seen:?}\n{}", self.log.join("\n"));
            let link = &self.real.links[hop.to.iface as usize - 1];
            let next = link
                .members
                .iter()
                .map(|(m, _)| *m)
                .find(|m| address(hop.to.iface as usize - 1, *m) == hop.to.address);
            let next = next.unwrap();
            seen.push((next, hop.label));
            // Nulls are popped by the kernel.
            let Some(label) = hop.label.filter(|l| *l >= FIRST_LABEL) else { return seen };
            match self.nodes[next].world.entries.get(&label) {
                Some((_, _, Entry::Forward(h))) => hop = *h,
                Some((_, _, Entry::Local)) => return seen,
                None => panic!("{next} has no entry for {label}: {seen:?}\n{}", self.log.join("\n")),
            }
        }
    }
    /// Packets of all tunnels reach the egress. `is_up`: every tunnel has to be up.
    fn check_traffic(&self, is_up: bool) {
        for (r, node) in self.nodes.iter().enumerate() {
            for t in node.tunnels.iter().filter(|_| is_up) {
                let hops = node.world.paths.get(&t.1.endpoint).into_iter().flatten();
                let hop = hops.into_iter().find(|h| h.tunnel == *t.0);
                let hop =
                    hop.unwrap_or_else(|| panic!("tunnel {} of {r} is down\n{}", t.0, self.log.join("\n")));
                let way = self.walk(r, hop.hop);
                assert_eq!(router(way.last().unwrap().0), t.1.endpoint, "{way:?}\n{}", self.log.join("\n"));
            }
        }
    }
    /// Everything is as in the model. LSPs which have found their way while the network was another one
    /// stay there as long as they work, so `is_strict` is right for new ones only.
    fn check(&self, is_strict: bool) {
        let log = || self.log.join("\n");
        let mut labels: BTreeSet<(usize, u32)> = BTreeSet::new();
        for (r, node) in self.nodes.iter().enumerate() {
            let mut hops: Vec<(u16, Hop)> = vec![];
            node.world.paths.values().flatten().for_each(|h| hops.push((h.tunnel, h.hop)));
            for (id, o) in &node.tunnels {
                let mut paths = o.paths.iter().map(|p| self.expand(r, o.endpoint, p, o.record)).enumerate();
                let mut first = paths.find(|(_, p)| !matches!(p, Expansion::Impossible));
                if self.variant.is_scarce && first.is_some() {
                    first = Some((0, Expansion::Unclear));
                }
                let tunnel =
                    node.speaker.as_ref().unwrap().tunnels().into_iter().find(|t| t.id == *id).unwrap();
                let hop = hops.iter().find(|(x, _)| x == id).map(|(_, h)| *h);
                let active = tunnel.active.as_ref().map(|(path, ..)| *path);
                let about =
                    || format!("tunnel {id} of {r}: {active:?}, {:?}\n{}", tunnel.last_failure, log());
                assert_eq!(hop.is_some(), active.is_some(), "{}", about());
                let way = hop.map(|h| self.walk(r, h)).unwrap_or_default();
                assert!(way.last().is_none_or(|(x, _)| router(*x) == o.endpoint), "{way:?} {}", about());
                labels.extend(
                    way.iter().filter_map(|(x, l)| Some((*x, (*l)?))).filter(|(_, l)| *l >= FIRST_LABEL),
                );
                match first {
                    Some((i, Expansion::Routers(path))) => {
                        let is_right = active.is_some_and(|a| a == i || a < i && !is_strict);
                        assert!(is_right, "path {i} is possible, {}", about());
                        let routers: Vec<_> = way.iter().map(|(x, _)| *x).collect();
                        assert!(routers == path || !is_strict, "{routers:?} instead of {path:?} {}", about());
                    }
                    Some(_) => {}
                    None => assert!(active.is_none() || !is_strict, "{}", about()),
                }
            }
            hops.retain(|(id, _)| !node.tunnels.contains_key(id));
            assert_eq!(hops, []);
            for (iface, limit) in &node.world.capacity {
                assert!(node.world.load(*iface, None) <= *limit, "too much on {iface} of {r}\n{}", log());
            }
        }
        // No other label exists, unless there are still attempts.
        let all =
            self.nodes.iter().enumerate().flat_map(|(r, n)| n.world.entries.keys().map(move |l| (r, *l)));
        let all: BTreeSet<_> = all.collect();
        assert!(
            labels == all || labels.is_subset(&all) && self.variant.is_scarce,
            "{labels:?} {all:?}\n{}",
            log()
        );
    }
    fn check_nothing(&self) {
        for node in &self.nodes {
            let speaker = node.speaker.as_ref().unwrap();
            assert_eq!(speaker.lsps(), [], "{}\n{}", node.me, self.log.join("\n"));
            let w = &node.world;
            assert!(w.entries.is_empty() && w.used.is_empty() && w.paths.is_empty() && w.reserved.is_empty());
            assert!(speaker.neighbors().iter().all(|n| n.states == 0 && !n.is_down));
        }
    }
    /// Wait until everything which was lost or forgotten is repaired.
    fn calm(&mut self) {
        self.note("calm".into());
        self.loss = 0;
        for r in 0..self.nodes.len() {
            if self.nodes[r].speaker.is_none() {
                self.start(r);
            }
        }
        for link in 0..self.real.links.len() {
            for (m, _) in self.real.links[link].members.clone() {
                self.carrier(m, link);
            }
        }
        // Lifetimes one after another, attempts, and the change to a better path
        self.run(LIFE * 3 + secs(40));
    }
    /// Begin all tunnels again.
    fn renew(&mut self) {
        self.note("renew".into());
        for r in 0..self.nodes.len() {
            for (id, o) in self.nodes[r].tunnels.clone() {
                self.with(r, |s, e, now| s.set_tunnel(now, e, id, None));
                self.with(r, |s, e, now| s.set_tunnel(now, e, id, Some(o)));
            }
        }
        self.run(secs(30));
    }
    fn end(&mut self) {
        for r in 0..self.nodes.len() {
            for id in std::mem::take(&mut self.nodes[r].tunnels).into_keys() {
                self.with(r, |s, e, now| s.set_tunnel(now, e, id, None));
            }
        }
        self.run(secs(1));
        // Paths without a recorded route may have been going round. They live from each other until their
        // TTL ends.
        let is_left = self.nodes.iter().any(|n| !n.speaker.as_ref().unwrap().lsps().is_empty());
        if is_left && self.has_loops {
            self.run(LIFE * 3);
        }
        self.check_nothing();
    }
}

fn add(path: &mut Vec<usize>, next: usize) -> Option<()> {
    let is_new = !path.contains(&next);
    path.push(next);
    is_new.then_some(())
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn random_events(seed: u64, variant: Variant) {
    let mut net = Network::new(seed, variant);
    for _ in 0..3 {
        for r in 0..net.nodes.len() {
            net.change_tunnel(r);
        }
        net.loss = [0, 10, 30][net.random.below(3)];
        for _ in 0..net.random.below(25) {
            let (r, link) = (net.random.below(net.nodes.len()), net.random.below(net.real.links.len()));
            match net.random.below(10) {
                0..=3 => net.change_tunnel(r),
                4..=6 => {
                    let notice = net.random.below(4);
                    net.change_link(link, notice);
                }
                7 if net.nodes[r].speaker.is_some() => {
                    let is_graceful = net.random.chance(50);
                    net.stop(r, is_graceful);
                    if net.random.chance(50) {
                        net.start(r);
                    }
                }
                7 => net.start(r),
                8 => {
                    let cost = 1 + net.random.below(4) as u32;
                    net.real.links[link].members[0].1 = cost;
                    net.flood();
                }
                _ if net.random.chance(50) => {
                    let time = net.random.time(secs(4));
                    net.note(format!("router {r} cannot send for {time} s"));
                    net.nodes[r].blocked = Some(net.now + time);
                }
                _ => net.loss = [0, 10, 30][net.random.below(3)],
            }
            let limit = if net.random.chance(30) { 20 } else { 2 };
            let pause = net.random.time(secs(limit));
            net.run(pause);
        }
        net.calm();
        net.check(false);
        net.renew();
        net.check(true);
    }
    net.end();
}

#[test]
fn random_networks() {
    for_seeds(60, |s| random_events(s, Variant { hello: s.is_multiple_of(2), ..Variant::default() }));
}
/// The same when bandwidth is missing everywhere: refused paths and reservations, larger ones which are
/// refused while the old ones stay, and new attempts of all.
#[test]
fn scarce_bandwidth() {
    for_seeds(60, |s| {
        random_events(s, Variant { hello: s.is_multiple_of(2), is_scarce: true, ..Variant::default() })
    });
}
fn for_seeds(count: u64, f: impl Fn(u64) + std::panic::RefUnwindSafe) {
    let seed = number("SEED", 0);
    for s in seed..seed + number("COUNT", count) {
        assert!(std::panic::catch_unwind(|| f(s)).is_ok(), "SEED={s} COUNT=1");
    }
}

/// While nothing fails, no packet is lost: not by other costs, other options, nor by better paths.
#[test]
fn gentle_changes() {
    for_seeds(30, |s| {
        let mut net = Network::new(s, Variant { hello: true, ..Variant::default() });
        net.variant.is_gentle = true;
        for r in 0..net.nodes.len() {
            net.change_tunnel(r);
        }
        net.variant.is_gentle = false;
        net.calm();
        net.variant.is_gentle = true;
        for _ in 0..12 {
            let (r, link) = (net.random.below(net.nodes.len()), net.random.below(net.real.links.len()));
            if net.random.chance(50) && !net.nodes[r].tunnels.is_empty() {
                let mut o = net.nodes[r].tunnels.values().next().unwrap().clone();
                let id = *net.nodes[r].tunnels.keys().next().unwrap();
                o.bandwidth += 1.0;
                o.paths.rotate_left(1);
                net.note(format!("router {r}, tunnel {id}: {}", describe(&o)));
                net.nodes[r].tunnels.insert(id, o.clone());
                net.with(r, |s, e, now| s.set_tunnel(now, e, id, Some(o)));
            } else {
                let member = net.random.below(net.real.links[link].members.len());
                net.real.links[link].members[member].1 = 1 + net.random.below(6) as u32;
                net.note(format!("other costs of the link {link}"));
                net.flood();
            }
            // All routers know it before one of them follows.
            let pause = secs(4) + net.random.time(secs(10));
            net.run(pause);
        }
        net.variant.is_gentle = false;
        net.calm();
        net.check(false);
        net.renew();
        net.check(true);
        net.end();
    });
}
