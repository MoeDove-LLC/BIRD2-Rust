//! Random networks with random events, in simulated time. Hellos are lost, repeated and reordered,
//! connections break or hang, links and routers fail, and routes change at each router at another
//! time. When everything is quiet, the entries of all routers are compared with those of a simple
//! model, and packets have to reach the egress from everywhere.

use super::*;
use std::collections::{BTreeSet, HashMap};

struct Random(u64);
impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % n
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    fn time(&mut self, limit: Btime) -> Btime {
        Btime(self.below(limit.0 as usize) as i64)
    }
}

/// Routers on a link: number, cost, and whether LDP is configured on the interface.
struct Link {
    members: Vec<(usize, u32, bool)>,
    is_cut: bool,
    /// Lost Hellos in percents.
    loss: usize,
}

struct Datagram {
    arrives: Btime,
    to: usize,
    arrival: Arrival,
    data: Vec<u8>,
}

/// One end of a connection.
struct End {
    node: usize,
    conn: Option<ConnId>,
    /// Data on their way to this end, and when the next part comes.
    wire: Vec<u8>,
    next: Btime,
    /// Received, but not used yet.
    buffer: Vec<u8>,
    is_paused: bool,
    /// The other side has closed the connection: nothing comes after the data.
    is_ending: bool,
}
struct Stream {
    /// The first one opens the connection.
    ends: [End; 2],
    is_open: bool,
}
/// Space of a socket. One write may be larger.
const SPACE: usize = 2000;

struct Node {
    /// `None` when the daemon does not run. IP packets are forwarded nevertheless.
    speaker: Option<Speaker>,
    outside: Outside,
    /// The present routes by networks, and when they are calculated again.
    routes: BTreeMap<usize, Route>,
    update: Option<Btime>,
    /// Networks which do not get a label.
    unwanted: BTreeSet<usize>,
    options: crate::Options,
    labels: u32,
}

#[derive(Clone, Copy, Default, Debug)]
struct Variant {
    /// Percentage of routers which detect loops by path vectors.
    loop_detection: usize,
    explicit_null: bool,
    few_labels: bool,
}

struct Network {
    variant: Variant,
    nodes: Vec<Node>,
    links: Vec<Link>,
    /// Routers with other networks, which come after the networks of the routers themselves.
    origins: Vec<Option<usize>>,
    /// Pairs with targeted Hellos.
    targets: BTreeSet<(usize, usize)>,
    datagrams: Vec<Datagram>,
    streams: Vec<Stream>,
    now: Btime,
    random: Random,
    log: Vec<String>,
    trace: bool,
}

fn router(r: usize) -> u32 {
    0xc000_0201 + r as u32
}
fn loopback(r: usize) -> IpAddr {
    Ip4(router(r)).into()
}
fn address(link: usize, r: usize) -> IpAddr {
    Ip4(0x0a00_0001 + ((link as u32) << 8) + r as u32).into()
}

impl Network {
    fn new(seed: u64, variant: Variant) -> Network {
        let mut random = Random(seed);
        let count = 3 + random.below(5);
        let mut links = vec![];
        for r in 1..count {
            links.push(vec![random.below(r), r]);
        }
        for _ in 0..random.below(count + 1) {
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
        let mut member = |r| (r, 1 + random.below(3) as u32, random.chance(95));
        let links = links.into_iter().map(|m| Link {
            members: m.into_iter().map(&mut member).collect(),
            is_cut: false,
            loss: 0,
        });
        let links = links.collect();
        let mut nodes = vec![];
        for r in 0..count {
            let mut options = crate::Options::new(router(r), loopback(r));
            options.path_limit = random.chance(variant.loop_detection).then_some(32);
            options.explicit_null = variant.explicit_null;
            options.keepalive = [30, 180][random.below(2)];
            options.accept_targeted = vec![net("192.0.2.0/24")];
            nodes.push(Node {
                speaker: None,
                outside: Outside::new(0..0),
                routes: BTreeMap::new(),
                update: Some(Btime::ZERO),
                unwanted: BTreeSet::new(),
                options,
                labels: 1000 * (r as u32 + 1),
            });
        }
        let mut network = Network {
            variant,
            nodes,
            links,
            origins: vec![Some(0), None, Some(count - 1)],
            targets: BTreeSet::new(),
            datagrams: vec![],
            streams: vec![],
            now: Btime::ZERO,
            random,
            log: vec![],
            trace: std::env::var_os("TRACE").is_some(),
        };
        network.note(format!(
            "{variant:?}, links {:?}",
            network.links.iter().map(|l| &l.members).collect::<Vec<_>>()
        ));
        // One router in ten does not know LDP.
        (0..count).for_each(|r| {
            if r == 0 || network.random.chance(90) {
                network.start(r);
            }
        });
        network
    }
    fn note(&mut self, text: String) {
        if self.trace {
            eprintln!("{}: {text}", self.now);
        }
        self.log.push(format!("{}: {text}", self.now));
    }

    fn net(&self, d: usize) -> NetAddr {
        match d.checked_sub(self.nodes.len()) {
            None => NetAddr::host(loopback(d)),
            Some(2) => net("203.0.113.0/24"),
            Some(k) => net(&format!("198.51.100.{k}/32")),
        }
    }
    fn origin(&self, d: usize) -> Option<usize> {
        match d.checked_sub(self.nodes.len()) {
            None => Some(d),
            Some(k) => self.origins[k],
        }
    }
    fn nets(&self) -> std::ops::Range<usize> {
        0..self.nodes.len() + self.origins.len()
    }

    // The network of IP

    /// Costs of the shortest ways to a router.
    fn distances(&self, to: usize) -> Vec<Option<u32>> {
        let mut distance = vec![None; self.nodes.len()];
        distance[to] = Some(0);
        for _ in 0..self.nodes.len() {
            for l in self.links.iter().filter(|l| !l.is_cut) {
                for (a, cost, _) in &l.members {
                    for (b, ..) in l.members.iter().filter(|m| m.0 != *a) {
                        if let Some(d) = distance[*b] {
                            let d = d + cost;
                            distance[*a] = Some(distance[*a].map_or(d, |old: u32| old.min(d)));
                        }
                    }
                }
            }
        }
        distance
    }
    fn is_reachable(&self, a: usize, b: usize) -> bool {
        self.distances(a)[b].is_some()
    }
    /// All shortest ways of a router to a network.
    fn route(&self, r: usize, d: usize) -> Option<Route> {
        let origin = self.origin(d)?;
        if origin == r {
            return Some(Route::Local);
        }
        let distance = self.distances(origin);
        let own = distance[r]?;
        let mut hops = smallvec::SmallVec::new();
        for (i, l) in self.links.iter().enumerate().filter(|(_, l)| !l.is_cut) {
            let Some((_, cost, _)) = l.members.iter().find(|m| m.0 == r) else { continue };
            for (n, ..) in l.members.iter().filter(|m| m.0 != r) {
                if distance[*n].is_some_and(|d| d + cost == own) {
                    let gateway = address(i, *n);
                    hops.push(RouteHop { gateway, iface: i as u32 + 1, weight: 0, onlink: false });
                }
            }
        }
        Some(Route::Via { hops, metric: own })
    }
    fn topology_changed(&mut self) {
        for r in 0..self.nodes.len() {
            let delay = self.random.time(secs(3));
            self.nodes[r].update = Some(self.now + delay);
        }
    }
    fn update_routes(&mut self, r: usize) {
        let routers = self.nodes.len();
        for d in self.nets() {
            let route = self.route(r, d);
            let net = self.net(d);
            let node = &mut self.nodes[r];
            if let Some(speaker) = &mut node.speaker {
                speaker.set_route(&net, route.as_ref().filter(|_| !node.unwanted.contains(&d)));
                if d < routers && d != r && node.routes.get(&d) != route.as_ref() {
                    speaker.way_changed(self.now, router(d));
                }
            }
            match route {
                Some(route) => drop(node.routes.insert(d, route)),
                None => drop(node.routes.remove(&d)),
            }
        }
    }

    // LDP

    fn start(&mut self, r: usize) {
        self.note(format!("router {r} starts"));
        let labels = if self.variant.few_labels { 6 } else { 500 };
        let node = &mut self.nodes[r];
        let first = node.labels;
        node.outside = Outside::new(first..first + labels);
        let mut speaker = Speaker::new(self.now, node.options.clone());
        speaker.set_address(loopback(r).to_ip4(), true);
        for (i, l) in self.links.iter().enumerate() {
            if let Some((.., is_on)) = l.members.iter().find(|m| m.0 == r) {
                speaker.set_address(address(i, r).to_ip4(), true);
                let times = HelloTimes { interval: secs(5), hold: 15 };
                speaker.set_interface(self.now, i as u32 + 1, is_on.then_some(times));
            }
        }
        for (_, b) in self.targets.iter().filter(|(a, _)| *a == r) {
            speaker.set_target(self.now, loopback(*b), Some(HelloTimes::TARGETED));
        }
        self.nodes[r].speaker = Some(speaker);
        self.update_routes(r);
        self.settle(r);
    }
    /// The daemon dies. Its system closes the connections, or it is gone, too.
    fn kill(&mut self, r: usize, is_power_lost: bool) {
        self.note(format!("router {r} dies{}", if is_power_lost { " without a word" } else { "" }));
        self.nodes[r].speaker = None;
        self.nodes[r].outside = Outside::new(0..0);
        for s in &mut self.streams {
            for i in 0..2 {
                if s.ends[i].node == r {
                    s.ends[i].conn = None;
                    s.ends[1 - i].is_ending |= !is_power_lost;
                }
            }
        }
    }
    fn settle(&mut self, r: usize) {
        loop {
            let node = &mut self.nodes[r];
            let Some(speaker) = &mut node.speaker else { return };
            let Some(action) = node.outside.next_action(speaker, self.now) else { return };
            match action {
                Action::SendHello { to: Place::Link(iface), data } => {
                    self.multicast(r, iface as usize - 1, &data)
                }
                Action::SendHello { to: Place::Target(to), data } => {
                    let to = (to.to_ip4().0 - router(0)) as usize;
                    if self.is_reachable(r, to) {
                        let arrival = Arrival { iface: 0, from: loopback(r), is_multicast: false };
                        self.send_datagram(to, arrival, &data);
                    }
                }
                Action::Connect { conn, to, .. } => {
                    let next = self.now + self.random.time(secs(1));
                    let end = |node, conn| End {
                        node,
                        conn,
                        wire: vec![],
                        next,
                        buffer: vec![],
                        is_paused: false,
                        is_ending: false,
                    };
                    let to = (to.to_ip4().0 - router(0)) as usize;
                    self.streams.push(Stream { ends: [end(r, Some(conn)), end(to, None)], is_open: false });
                }
                Action::Write { conn } => self.write(r, conn),
                Action::Read { conn, on } => {
                    if let Some((s, i)) = self.stream(r, conn) {
                        self.streams[s].ends[i].is_paused = !on;
                    }
                }
                Action::Close { conn, last } => {
                    if let Some((s, i)) = self.stream(r, conn) {
                        let [this, other] = self.ends(s, i);
                        this.conn = None;
                        other.wire.extend(last);
                        other.is_ending = true;
                    }
                }
                Action::ProtectByTtl { .. } => {}
                other => panic!("{other:?}"),
            }
        }
    }
    fn multicast(&mut self, r: usize, link: usize, data: &[u8]) {
        let l = &self.links[link];
        if !l.members.iter().any(|m| m.0 == r && m.2) {
            return;
        }
        let (is_cut, loss) = (l.is_cut, l.loss);
        for to in l.members.iter().map(|m| m.0).filter(|m| *m != r).collect::<Vec<_>>() {
            let copies = [1, 1, 1, 2][self.random.below(4)];
            for _ in 0..if is_cut { 0 } else { copies } {
                if !self.random.chance(loss) {
                    let arrival =
                        Arrival { iface: link as u32 + 1, from: address(link, r), is_multicast: true };
                    self.send_datagram(to, arrival, data);
                }
            }
        }
    }
    fn send_datagram(&mut self, to: usize, arrival: Arrival, data: &[u8]) {
        let limit = [Btime::millis(10), secs(2)][self.random.below(2)];
        let arrives = self.now + self.random.time(limit);
        self.datagrams.push(Datagram { arrives, to, arrival, data: data.to_vec() });
    }

    // Connections

    fn stream(&self, r: usize, conn: ConnId) -> Option<(usize, usize)> {
        let is_it = |e: &End| e.node == r && e.conn == Some(conn);
        let find = |(s, stream): (usize, &Stream)| Some((s, stream.ends.iter().position(is_it)?));
        self.streams.iter().enumerate().find_map(find)
    }
    /// This end and the other one.
    fn ends(&mut self, s: usize, i: usize) -> [&mut End; 2] {
        let [a, b] = &mut self.streams[s].ends;
        if i == 0 {
            [a, b]
        } else {
            [b, a]
        }
    }
    fn write(&mut self, r: usize, conn: ConnId) {
        let Some((s, i)) = self.stream(r, conn) else { return };
        while self.streams[s].ends[1 - i].wire.len() < SPACE {
            let Some(speaker) = &mut self.nodes[r].speaker else { return };
            let data = speaker.transmit(self.now, conn);
            if data.is_empty() {
                return;
            }
            self.streams[s].ends[1 - i].wire.extend(data);
        }
    }
    /// The next part of the data comes, or the connection is opened or broken.
    fn deliver(&mut self, s: usize, i: usize) {
        let limit = [Btime::millis(20), secs(1)][self.random.below(2)];
        let next = self.now + self.random.time(limit);
        let [this, other] = self.ends(s, i);
        this.next = next;
        let (r, peer) = (this.node, other.node);
        if this.wire.is_empty() && !this.is_ending && self.streams[s].is_open {
            // Whoever has something for this end looks at the time again.
            self.streams[s].ends[i].next = Btime::INFINITY;
            return;
        }
        if !self.is_reachable(r, peer) {
            return;
        }
        if !std::mem::replace(&mut self.streams[s].is_open, true) {
            return self.open(s);
        }
        let [this, other] = self.ends(s, i);
        let Some(conn) = this.conn else {
            // Nobody is there any more. The other side hears of it when it sends something.
            other.is_ending |= !std::mem::take(&mut this.wire).is_empty();
            return;
        };
        let is_ending = this.is_ending;
        if this.wire.is_empty() {
            if is_ending {
                this.conn = None;
                if let Some(speaker) = &mut self.nodes[r].speaker {
                    speaker.closed(self.now, conn);
                }
                self.settle(r);
            }
            return;
        }
        let len = match self.random.below(3) {
            0 => 1 + self.random.below(self.streams[s].ends[i].wire.len()),
            _ => self.streams[s].ends[i].wire.len(),
        };
        let [this, other] = self.ends(s, i);
        this.buffer.extend(this.wire.drain(..len));
        let writer = other.conn;
        if !this.is_paused {
            if let Some(speaker) = &mut self.nodes[r].speaker {
                let used = speaker.receive(self.now, conn, &self.streams[s].ends[i].buffer);
                self.streams[s].ends[i].buffer.drain(..used);
            }
            self.settle(r);
        }
        if let Some(conn) = writer {
            self.write(peer, conn);
            self.settle(peer);
        }
    }
    fn open(&mut self, s: usize) {
        let [from, to] = self.streams[s].ends.each_ref().map(|e| e.node);
        let Some(conn) = self.streams[s].ends[0].conn else { return };
        let accepted = match &mut self.nodes[to].speaker {
            Some(speaker) => speaker.accept(self.now, loopback(from)),
            None => None,
        };
        self.streams[s].ends[1].conn = accepted;
        let Some(speaker) = &mut self.nodes[from].speaker else { return };
        match accepted {
            Some(_) => speaker.connected(self.now, conn),
            None => {
                speaker.closed(self.now, conn);
                self.streams[s].ends[0].conn = None;
            }
        }
        self.settle(from);
        self.settle(to);
    }
    /// Is this connection open and does everybody know the neighbor?
    fn is_up(&self, a: usize, b: usize) -> bool {
        let state = |r: usize, n: usize| {
            let speaker = self.nodes[r].speaker.as_ref()?;
            speaker.neighbors().find(|v| v.router == router(n))?.state
        };
        let connects = |s: &Stream| {
            s.ends.iter().all(|e| e.conn.is_some() && !e.is_ending)
                && [[a, b], [b, a]].contains(&[s.ends[0].node, s.ends[1].node])
        };
        self.streams.iter().any(connects)
            && [(a, b), (b, a)].iter().all(|(r, n)| state(*r, *n) == Some(State::Operational))
    }

    // Time

    fn next_time(&self) -> Btime {
        let mut next = Btime::INFINITY;
        for n in &self.nodes {
            next = next.min(n.update.unwrap_or(Btime::INFINITY));
            next = next.min(n.speaker.as_ref().map_or(Btime::INFINITY, |s| s.next_time()));
        }
        for d in &self.datagrams {
            next = next.min(d.arrives);
        }
        for e in self.streams.iter().flat_map(|s| &s.ends) {
            next = next.min(e.next);
        }
        next
    }
    /// Do everything which happens next at the same time.
    fn step(&mut self) {
        self.now = self.now.max(self.next_time());
        for r in 0..self.nodes.len() {
            if self.nodes[r].update.is_some_and(|t| t <= self.now) {
                self.nodes[r].update = None;
                self.update_routes(r);
                self.settle(r);
            }
        }
        for i in (0..self.datagrams.len()).rev() {
            if self.datagrams[i].arrives <= self.now {
                let d = self.datagrams.swap_remove(i);
                if let Some(speaker) = &mut self.nodes[d.to].speaker {
                    // Hellos on interfaces without LDP are refused.
                    let _ = speaker.receive_hello(self.now, &d.arrival, &d.data);
                    self.settle(d.to);
                }
            }
        }
        let mut is_any_delivered = false;
        for s in 0..self.streams.len() {
            for i in 0..2 {
                if self.streams[s].ends[i].next <= self.now {
                    self.deliver(s, i);
                    is_any_delivered = true;
                }
            }
        }
        let is_over = |s: &Stream| s.ends[0].conn.is_none() && s.ends[1].conn.is_none();
        self.streams.retain(|s| !is_over(s));
        let now = self.now;
        for e in self.streams.iter_mut().flat_map(|s| &mut s.ends) {
            if !e.wire.is_empty() || e.is_ending {
                e.next = e.next.min(now + Btime::millis(20));
            }
        }
        for r in 0..self.nodes.len() {
            if let Some(speaker) = self.nodes[r].speaker.as_mut().filter(|s| s.next_time() <= self.now) {
                speaker.timeout(self.now);
                self.settle(r);
            }
        }
        if is_any_delivered {
            self.check_meanings();
        }
    }
    fn pass(&mut self, time: Btime) {
        let end = self.now + time;
        while self.next_time() <= end {
            self.step();
        }
        self.now = end;
    }

    /// A label which a neighbor uses must never lead to another network, whatever happens.
    fn check_meanings(&self) {
        for (a, b) in (0..self.nodes.len()).flat_map(|a| (0..self.nodes.len()).map(move |b| (a, b))) {
            let Some(speaker) = self.nodes[a].speaker.as_ref().filter(|_| a != b && self.is_up(a, b)) else {
                continue;
            };
            for class in speaker.classes() {
                for (_, label) in class.labels.iter().filter(|(r, _)| *r == router(b)) {
                    if let Some((net, _)) = self.nodes[b].outside.entries.get(label) {
                        assert_eq!(
                            *net,
                            class.net,
                            "label {label} of router {b} at {a}\n{}",
                            self.log.join("\n")
                        );
                    }
                }
            }
        }
    }

    // The model

    fn has_ldp(&self, r: usize, link: usize) -> bool {
        self.nodes[r].speaker.is_some() && self.links[link].members.iter().any(|m| m.0 == r && m.2)
    }
    fn is_adjacent(&self, a: usize, b: usize, link: usize) -> bool {
        !self.links[link].is_cut && self.has_ldp(a, link) && self.has_ldp(b, link)
    }
    fn has_session(&self, a: usize, b: usize) -> bool {
        let is_target = self.targets.contains(&(a, b)) || self.targets.contains(&(b, a));
        let runs = |r: usize| self.nodes[r].speaker.is_some();
        (0..self.links.len()).any(|l| self.is_adjacent(a, b, l))
            || is_target && runs(a) && runs(b) && self.is_reachable(a, b)
    }
    /// The label which router r announces for a network.
    fn announced(&self, r: usize, d: usize) -> Option<u32> {
        self.nodes[r].speaker.as_ref()?.class(&self.net(d))?.label
    }
    /// Entry for our label and hops of the path, as they should be.
    fn expected(&self, r: usize, d: usize) -> (Option<Entry>, Vec<Hop>) {
        if self.nodes[r].unwanted.contains(&d) {
            return (None, vec![]);
        }
        let hops = match self.route(r, d) {
            None => return (None, vec![]),
            Some(Route::Local) => return (Some(Entry::Local), vec![]),
            Some(Route::Via { hops, .. }) => hops,
        };
        let (mut labelled, mut foreign, mut is_blocked) = (vec![], vec![], false);
        for to in hops {
            let link = to.iface as usize - 1;
            let n = (to.gateway.to_ip4().0 - address(link, 0).to_ip4().0) as usize;
            if !self.has_session(r, n) {
                foreign.push(Hop { to, label: None });
            } else if let Some(label) = self.announced(n, d).filter(|_| self.is_adjacent(r, n, link)) {
                labelled.push(Hop { to, label: (label != IMPLICIT_NULL).then_some(label) });
            } else {
                is_blocked = true;
            }
        }
        match (labelled.is_empty(), is_blocked) {
            (false, _) => (Some(Entry::Forward(labelled.clone())), labelled),
            (true, false) => (Some(Entry::Forward(foreign)), vec![]),
            (true, true) => (None, vec![]),
        }
    }
    fn differences(&self) -> Vec<String> {
        let mut all = vec![];
        for r in (0..self.nodes.len()).filter(|r| self.nodes[*r].speaker.is_some()) {
            let node = &self.nodes[r];
            let Some(speaker) = &node.speaker else { continue };
            for d in self.nets() {
                let net = self.net(d);
                let (entry, hops) = self.expected(r, d);
                let label = self.announced(r, d);
                let is_wanted = self.route(r, d).is_some() && !node.unwanted.contains(&d);
                let is_short = node.outside.free.is_empty();
                if label.is_some() != is_wanted && !(is_short && is_wanted) {
                    all.push(format!("router {r} announces {label:?} for {net}, wanted: {is_wanted}"));
                }
                let own = node.outside.entries.iter().find(|(_, (n, _))| *n == net);
                let entry = entry.filter(|_| label.is_some_and(|l| l > IMPLICIT_NULL));
                if own.map(|(l, (_, e))| (*l, e)) != entry.as_ref().and_then(|e| Some((label?, e))) {
                    all.push(format!("router {r} has {own:?} for {net}, not {label:?} {entry:?}"));
                }
                let path = node.outside.paths.get(&net);
                let hops = if net.pxlen() == 32 { hops } else { vec![] };
                if path.map_or(&[][..], |p| &p.hops) != hops {
                    all.push(format!("router {r} has the path {path:?} to {net}, not {hops:?}"));
                }
                if path.is_some_and(|p| p.label != label) {
                    all.push(format!("router {r} has {path:?} with the label {label:?}"));
                }
                // Everybody has the labels of all neighbors, except those which lead back.
                let class = speaker.class(&net);
                for n in (0..self.nodes.len()).filter(|n| *n != r) {
                    let theirs = if self.has_session(r, n) { self.announced(n, d) } else { None };
                    let known = class.as_ref().and_then(|c| c.labels.iter().find(|l| l.0 == router(n)));
                    let known = known.map(|l| l.1);
                    let may_miss = node.options.path_limit.is_some() && known.is_none();
                    if known != theirs && !may_miss {
                        all.push(format!("router {r} has {known:?} of {n} for {net}, not {theirs:?}"));
                    }
                }
            }
            // Nothing is left of labels which nobody needs.
            let labels = speaker.classes().filter(|c| c.label.is_some_and(|l| l > IMPLICIT_NULL)).count();
            if node.outside.labels_in_use() != labels {
                all.push(format!("router {r} uses {} labels for {labels}", node.outside.labels_in_use()));
            }
        }
        all
    }

    /// Follow a packet on all of its ways. It may only be dropped where the next hop speaks LDP but does
    /// not take labels.
    fn walk(&self, r: usize, label: Option<u32>, d: usize, on_way: &mut Vec<(usize, Option<u32>)>) {
        let place = (r, label);
        assert!(!on_way.contains(&place), "a loop to {}: {on_way:?} {place:?}", self.net(d));
        let label = label.filter(|l| *l != EXPLICIT_NULL);
        let hops: Vec<Hop> = match label {
            Some(l) => match self.nodes[r].outside.entries.get(&l) {
                Some((_, Entry::Forward(hops))) => hops.clone(),
                Some((_, Entry::Local)) => vec![],
                None => {
                    assert_eq!(self.expected(r, d).0, None, "no entry: {on_way:?} {place:?}");
                    return;
                }
            },
            None => match &self.nodes[r].routes[&d] {
                Route::Local => vec![],
                Route::Via { hops, .. } => hops.iter().map(|to| Hop { to: *to, label: None }).collect(),
            },
        };
        if hops.is_empty() {
            assert_eq!(self.origin(d), Some(r), "a wrong end: {on_way:?} {place:?}");
        }
        on_way.push(place);
        for h in hops {
            let link = h.to.iface as usize - 1;
            let n = (h.to.gateway.to_ip4().0 - address(link, 0).to_ip4().0) as usize;
            self.walk(n, h.label, d, on_way);
        }
        on_way.pop();
    }
    fn check_packets(&self) {
        for r in 0..self.nodes.len() {
            for d in self.nets() {
                if let Some(path) = self.nodes[r].outside.paths.get(&self.net(d)) {
                    for h in &path.hops {
                        let link = h.to.iface as usize - 1;
                        let n = (h.to.gateway.to_ip4().0 - address(link, 0).to_ip4().0) as usize;
                        self.walk(n, h.label, d, &mut vec![]);
                    }
                }
            }
        }
    }

    // Events

    fn random_event(&mut self) {
        let link = self.random.below(self.links.len());
        let r = self.random.below(self.nodes.len());
        match self.random.below(15) {
            0..=2 => {
                let l = &mut self.links[link];
                l.is_cut = !l.is_cut;
                let text = format!("link {link} {}", if l.is_cut { "is cut" } else { "works" });
                self.note(text);
                self.topology_changed();
            }
            3 => {
                let m = self.random.below(self.links[link].members.len());
                let cost = 1 + self.random.below(3) as u32;
                self.links[link].members[m].1 = cost;
                self.note(format!(
                    "cost of link {link} at router {} is {cost}",
                    self.links[link].members[m].0
                ));
                self.topology_changed();
            }
            4 | 5 => {
                let k = self.random.below(self.origins.len());
                self.origins[k] = self.random.chance(70).then_some(r);
                self.note(format!("network {k} is at {:?}", self.origins[k]));
                self.topology_changed();
            }
            6 => {
                self.links[link].loss = [0, 10, 50, 90][self.random.below(4)];
                self.note(format!("link {link} loses {} %", self.links[link].loss));
            }
            7 | 8 if self.nodes[r].speaker.is_some() => {
                let is_power_lost = self.random.chance(50);
                self.kill(r, is_power_lost);
            }
            7 | 8 => self.start(r),
            9 => {
                if !self.streams.is_empty() {
                    let s = self.random.below(self.streams.len());
                    let ends = self.streams[s].ends.each_mut().map(|e| {
                        e.is_ending = true;
                        e.wire.clear();
                        e.node
                    });
                    self.note(format!("a connection of {ends:?} breaks"));
                }
            }
            10 => {
                let d = self.random.below(self.nets().end);
                let unwanted = &mut self.nodes[r].unwanted;
                if !unwanted.remove(&d) {
                    unwanted.insert(d);
                }
                self.note(format!("router {r} does not want {:?}", self.nodes[r].unwanted));
                self.nodes[r].update = Some(self.now);
            }
            11 => {
                let m = self.random.below(self.links[link].members.len());
                let (r, _, is_on) = &mut self.links[link].members[m];
                *is_on = !*is_on;
                let (r, is_on) = (*r, *is_on);
                let is_failure = !is_on && self.random.chance(50);
                self.note(format!("LDP of router {r} on link {link}: {is_on}, failure {is_failure}"));
                let now = self.now;
                if let Some(speaker) = &mut self.nodes[r].speaker {
                    match is_failure {
                        true => speaker.interface_down(now, link as u32 + 1, r.is_multiple_of(2)),
                        false => {
                            speaker.set_interface(now, link as u32 + 1, is_on.then_some(HelloTimes::LINK))
                        }
                    }
                }
                self.settle(r);
            }
            12 | 13 => {
                let n = self.random.below(self.nodes.len());
                let is_bfd = self.random.chance(50);
                let what = if is_bfd { "sees by BFD the end of" } else { "restarts the session with" };
                self.note(format!("router {r} {what} router {n} on link {link}"));
                let now = self.now;
                if let Some(speaker) = &mut self.nodes[r].speaker {
                    match is_bfd {
                        true => speaker.adjacency_failed(now, Place::Link(link as u32 + 1), router(n)),
                        false => speaker.restart_session(now, router(n)),
                    }
                }
                self.settle(r);
            }
            _ => {
                let to = self.random.below(self.nodes.len());
                if to != r {
                    let is_on = !self.targets.remove(&(r, to));
                    if is_on {
                        self.targets.insert((r, to));
                    }
                    self.note(format!("targeted Hellos from {r} to {to}: {is_on}"));
                    let now = self.now;
                    if let Some(speaker) = &mut self.nodes[r].speaker {
                        speaker.set_target(now, loopback(to), is_on.then_some(HelloTimes::TARGETED));
                    }
                    self.settle(r);
                }
            }
        }
    }
    /// Wait until everybody has the right entries, and check that they stay. Returns the needed time.
    fn converge(&mut self, limit: Btime) -> Btime {
        let start = self.now;
        while !self.differences().is_empty() {
            assert!(
                self.now - start < limit,
                "no convergence at {}: {}\n{}",
                self.now,
                self.differences().join("\n"),
                self.log.join("\n")
            );
            self.pass(Btime::millis(200));
        }
        let needed = self.now - start;
        // Nobody hears of a session which is about to end in this time.
        self.pass(secs(200));
        let changes = |n: &Network| n.nodes.iter().map(|n| n.outside.changes).sum::<usize>();
        let before = changes(self);
        self.pass(secs(200));
        assert_eq!(self.differences(), [] as [String; 0], "{}", self.log.join("\n"));
        assert_eq!(changes(self), before, "it is not quiet\n{}", self.log.join("\n"));
        self.check_packets();
        needed
    }
    fn run(&mut self, rounds: usize) -> Vec<Btime> {
        let mut times = vec![self.converge(secs(60))];
        for _ in 0..rounds {
            for _ in 0..1 + self.random.below(8) {
                self.random_event();
                let time = [Btime(1), Btime::millis(300), secs(2), secs(20), secs(100)][self.random.below(5)];
                self.pass(time);
            }
            self.links.iter_mut().for_each(|l| l.loss = 0);
            self.note("no losses any more".into());
            times.push(self.converge(secs(400)));
        }
        times
    }
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// `SEED`, `COUNT` and `ROUNDS` are for longer tests.
#[test]
fn random_networks() {
    let variants = [
        Variant::default(),
        Variant { explicit_null: true, ..Variant::default() },
        Variant { loop_detection: 100, ..Variant::default() },
        Variant { few_labels: true, ..Variant::default() },
        Variant { loop_detection: 50, ..Variant::default() },
    ];
    let seed = number("SEED", 0);
    let mut reports: HashMap<String, usize> = HashMap::new();
    for s in seed..seed + number("COUNT", 20) {
        let mut n = Network::new(s, variants[s as usize % variants.len()]);
        let times = n.run(number("ROUNDS", 2) as usize);
        eprintln!("seed {s}: {} routers, {} links, {times:?}", n.nodes.len(), n.links.len());
        for r in n.nodes.iter().flat_map(|n| &n.outside.reports) {
            let text = match r {
                Report::Down { cause, .. } => cause.to_string(),
                Report::Up { .. } => "up".to_string(),
                other => other.to_string(),
            };
            *reports.entry(text).or_default() += 1;
        }
    }
    eprintln!("{reports:#?}");
}
