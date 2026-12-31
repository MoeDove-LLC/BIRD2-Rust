//! Random networks with random events, in simulated time: packets are lost, repeated and
//! reordered, links and routers fail, costs and sources of routes change. There must never
//! be a loop, and the shortest ways are found when everything is quiet.

use crate::iface::IfaceId;
use crate::packet::INFINITY;
use crate::Babel;
use crate::BABEL;
use bird_core::prelude::*;
use bird_testkit::Lab;

pub struct Random(pub u64);

impl Random {
    pub fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % n
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

/// Routers on a link, with the costs which they announce to others.
struct Link {
    members: Vec<(usize, u16)>,
    is_cut: bool,
    /// Lost packets in percents.
    loss: usize,
}

struct Packet {
    arrives: Btime,
    link: usize,
    from: usize,
    to: usize,
    is_unicast: bool,
    data: Vec<u8>,
}

struct Node {
    lab: Lab,
    /// Networks announced by the router.
    own: Vec<usize>,
    router_id: usize,
}

struct Network {
    nodes: Vec<Node>,
    links: Vec<Link>,
    packets: Vec<Packet>,
    now: Btime,
    /// When there was no loop of networks with more sources.
    last_quiet: Btime,
    /// A router was started again and its neighbors may not know that yet.
    unsafe_until: Btime,
    random: Random,
    options: Options,
    trace: bool,
    log: Vec<String>,
}

#[derive(Clone, Copy, Default)]
struct Options {
    /// Of the protocol and of interfaces.
    proto: &'static str,
    iface: &'static str,
    /// Two routers have one ID.
    shares_id: bool,
    /// Networks are source-specific and they overlap.
    is_sadr: bool,
    /// Every other router sends all routes to all links, as the original does.
    is_mixed: bool,
    /// The second network is a part of the first one.
    is_nested: bool,
}
impl Options {
    fn nets(self) -> [&'static str; 3] {
        if self.is_sadr {
            ["2001:db8::/32 from ::/0", "2001:db8::/32 from 2001:db8:1::/48", "2001:db8:1::/48 from ::/0"]
        } else if self.is_nested {
            ["10.0.0.0/8", "10.1.0.0/16", "12.0.0.0/8"]
        } else {
            ["10.0.0.0/8", "11.0.0.0/8", "12.0.0.0/8"]
        }
    }
    fn channel(self, options: &str) -> String {
        if self.is_sadr {
            format!("ipv6 sadr {{ table s6; {options} }};")
        } else {
            format!("ipv4 {{ {options} }};")
        }
    }
    fn table(self) -> &'static str {
        if self.is_sadr {
            "s6"
        } else {
            "master4"
        }
    }
    fn net(self, k: usize) -> NetAddr {
        let prefix = |s: &str| {
            let (a, len) = s.split_once('/').unwrap();
            (ip(a), len.parse().unwrap())
        };
        match self.nets()[k].split_once(" from ") {
            None => {
                let (a, len) = prefix(self.nets()[k]);
                NetAddr::from_ipa(a, len)
            }
            Some((to, from)) => {
                let ((dst, dst_len), (src, src_len)) = (prefix(to), prefix(from));
                NetAddr::sadr(dst.to_ip6(), dst_len, src.to_ip6(), src_len)
            }
        }
    }
}

const NETS: usize = 3;
/// So many of them have one source only. When there are more, there may be a loop for a
/// short time (RFC 8966, section 2.8).
const SINGLE: usize = 2;
const MAX_LOOP: Btime = Btime::secs(5);
const TICK: Btime = Btime::millis(10);

fn ip(s: &str) -> IpAddr {
    IpAddr::parse(s).unwrap()
}
fn address(r: usize) -> String {
    format!("fe80::{:x}", r + 1)
}
fn with<R>(lab: &mut Lab, f: impl FnOnce(&mut Babel, &mut Core) -> R) -> R {
    let pid = lab.core.find_proto("b").unwrap();
    let r = lab.run(|core| core.with_proto::<Babel, _>(pid, f)).unwrap();
    lab.settle();
    r
}
fn iface_of(p: &Babel, link: usize) -> IfaceId {
    p.ifaces.iter().find(|(_, i)| i.iface.index.get() as usize == link + 1).unwrap().0
}

impl Network {
    fn new(seed: u64, options: Options) -> Network {
        let mut random = Random(seed);
        let count = 3 + random.below(5);
        let mut links = vec![];
        let cost = |random: &mut Random| [1, 5, 20, 96, 96, 96, 300, 1000][random.below(8)];
        for r in 1..count {
            links.push(vec![(random.below(r), cost(&mut random)), (r, cost(&mut random))]);
        }
        for _ in 0..random.below(count + 1) {
            let mut members: Vec<(usize, u16)> = vec![];
            for _ in 0..2 + random.below(3) {
                let r = random.below(count);
                if members.iter().all(|m| m.0 != r) {
                    members.push((r, cost(&mut random)));
                }
            }
            if members.len() > 1 {
                links.push(members);
            }
        }
        let links = links.into_iter().map(|members| Link { members, is_cut: false, loss: 0 }).collect();
        let mut network = Network {
            nodes: vec![],
            links,
            packets: vec![],
            now: Btime::ZERO,
            last_quiet: Btime::ZERO,
            unsafe_until: Btime::ZERO,
            random,
            options,
            trace: std::env::var_os("TRACE").is_some(),
            log: vec![],
        };
        for r in 0..count {
            let mut own = vec![];
            for k in 0..NETS {
                if r == k || k >= SINGLE && network.random.chance(10) {
                    own.push(k);
                }
            }
            let router_id = if options.shares_id && r == count - 1 { 0 } else { r };
            network.note(format!("router {r} with the ID {router_id} announces {own:?}"));
            let node = network.start(r, own, router_id);
            network.nodes.push(node);
        }
        network
    }
    fn note(&mut self, text: String) {
        if self.trace {
            eprintln!("{}: {text}", self.now);
        }
        self.log.push(format!("{}: {text}", self.now));
    }
    fn config(&self, r: usize, own: &[usize], router_id: usize) -> String {
        let o = self.options;
        let horizon = if o.is_mixed && r % 2 == 1 { "split horizon no;" } else { "" };
        let routes: String = own.iter().map(|k| format!("route {} blackhole; ", o.nets()[*k])).collect();
        let mut ifaces = String::new();
        for (k, l) in self.links.iter().enumerate() {
            for m in l.members.iter().filter(|m| m.0 == r) {
                ifaces += &format!("interface \"l{k}\" {{ rxcost {}; {} {horizon} }};\n", m.1, o.iface);
            }
        }
        let debug = if self.trace { "debug all;" } else { "" };
        format!(
            "ipv6 sadr table s6;
             protocol static {{ {} {routes} }}
             protocol babel b {{ {debug} router id 0.0.0.{}; {} {}\n{ifaces} }}",
            o.channel(""),
            router_id + 1,
            o.channel("export all;"),
            o.proto
        )
    }
    fn start(&mut self, r: usize, own: Vec<usize>, router_id: usize) -> Node {
        let mut lab = Lab::new(&[&BABEL, &bird_proto_static::STATIC]);
        for (k, l) in self.links.iter().enumerate() {
            if l.members.iter().any(|m| m.0 == r) {
                lab.iface(&format!("l{k}"), k as u32 + 1, &[&format!("{}/64", address(r))]);
            }
        }
        lab.configure(&self.config(r, &own, router_id));
        with(&mut lab, |p, core| p.iface_order.clone().into_iter().for_each(|id| p.force_iface(core, id)));
        Node { lab, own, router_id }
    }
    fn reconfigure(&mut self, r: usize) {
        let text = self.config(r, &self.nodes[r].own, self.nodes[r].router_id);
        self.nodes[r].lab.configure(&text);
    }

    /// Let everybody work for a while.
    fn step(&mut self) {
        self.now += TICK;
        Lab::skip_time(TICK);
        let now = self.now;
        let (due, later) = std::mem::take(&mut self.packets).into_iter().partition(|p| p.arrives <= now);
        self.packets = later;
        for p in due {
            self.deliver(p);
        }
        for r in 0..self.nodes.len() {
            let node = &mut self.nodes[r];
            node.lab.run(|core| core.run_once(Btime::ZERO));
            node.lab.settle();
            if self.trace {
                for m in node.lab.log() {
                    eprintln!("{now} router {r}: {m}");
                }
            }
            self.collect(r);
        }
        self.check_loops();
    }
    fn deliver(&mut self, p: Packet) {
        let target = if p.is_unicast { address(p.to) } else { "ff02::1:6".into() };
        let info = RxInfo {
            faddr: ip(&address(p.from)),
            fport: 6696,
            laddr: ip(&target),
            lifindex: p.link as u32 + 1,
            ttl: 1,
            truncated: false,
        };
        with(&mut self.nodes[p.to].lab, |b, core| b.receive(core, iface_of(b, p.link), &p.data, &info));
        self.check_loops();
    }
    fn collect(&mut self, r: usize) {
        for link in 0..self.links.len() {
            if self.links[link].members.iter().all(|m| m.0 != r) {
                continue;
            }
            let packets = with(&mut self.nodes[r].lab, |p, core| p.take_packets(core, iface_of(p, link)));
            let l = &self.links[link];
            for (target, data) in packets {
                for &(to, _) in l.members.iter().filter(|m| m.0 != r && !l.is_cut) {
                    if target.is_some_and(|a| a != ip(&address(to))) {
                        continue;
                    }
                    let mut copies = usize::from(!self.random.chance(l.loss));
                    if copies > 0 && l.loss > 0 && self.random.chance(10) {
                        copies = 2;
                    }
                    for _ in 0..copies {
                        // Some come much later than others.
                        let delay = if l.loss > 0 { self.random.below(30) + 1 } else { 1 };
                        self.packets.push(Packet {
                            arrives: self.now + TICK * delay as i64,
                            link,
                            from: r,
                            to,
                            is_unicast: target.is_some(),
                            data: data.clone(),
                        });
                    }
                }
            }
        }
    }

    fn is_lossy(&self) -> bool {
        self.links.iter().any(|l| l.loss > 0)
    }

    /// Where a router sends packets for a network.
    fn next(&self, r: usize, k: usize) -> Option<usize> {
        let table = self.nodes[r].lab.table(self.options.table());
        let find = |k| {
            let net = self.options.net(k);
            table.fib.iter().find(|n| n.addr == net)?.routes.first()
        };
        let best = find(k).or_else(|| find(0).filter(|_| self.options.is_nested && k == 1))?;
        let gw = best.attrs.nh.first().filter(|_| best.attrs.dest == Rtd::Unicast)?.gw;
        (0..self.nodes.len()).find(|r| ip(&address(*r)) == gw)
    }
    fn check_loops(&mut self) {
        for k in 0..NETS {
            let mut is_loop = false;
            for start in 0..self.nodes.len() {
                let mut way = vec![start];
                while let Some(next) = self.next(way[way.len() - 1], k) {
                    if way.contains(&next) {
                        is_loop = true;
                        let is_short =
                            k >= SINGLE && (self.is_lossy() || self.now - self.last_quiet < MAX_LOOP);
                        if is_short || self.now < self.unsafe_until {
                            break;
                        }
                        panic!(
                            "{}: loop {way:?} {next} of {}\n{}",
                            self.now,
                            self.options.nets()[k],
                            self.log.join("\n")
                        );
                    }
                    way.push(next);
                }
            }
            if k >= SINGLE && !is_loop {
                self.last_quiet = self.now;
            }
        }
    }
    /// Metric of the used route.
    fn metric(&self, r: usize, k: usize) -> u16 {
        let core = &self.nodes[r].lab.core;
        let p = core.proto_ref::<Babel>(core.find_proto("b").unwrap()).unwrap();
        let en = p.tables.find(&self.options.net(k)).and_then(|id| p.tables.get(id));
        en.filter(|_| !self.nodes[r].own.contains(&k))
            .and_then(|en| en.selected_route())
            .map_or(INFINITY, |r| r.metric)
    }
    /// The shortest distances from sources of a network (Bellman and Ford).
    fn distances(&self, k: usize) -> Vec<u16> {
        let own = |r: usize| self.nodes[r].own.contains(&k);
        let mut best: Vec<u32> =
            (0..self.nodes.len()).map(|r| if own(r) { 0 } else { INFINITY.into() }).collect();
        for _ in 0..self.nodes.len() {
            for l in self.links.iter().filter(|l| !l.is_cut) {
                for &(to, cost) in &l.members {
                    for &(from, _) in l.members.iter().filter(|m| m.0 != to) {
                        best[from] = best[from].min(best[to] + u32::from(cost));
                    }
                }
            }
        }
        best.into_iter()
            .enumerate()
            .map(|(r, d)| if own(r) { INFINITY } else { d.min(INFINITY.into()) as u16 })
            .collect()
    }
    fn differences(&self) -> Vec<String> {
        let mut out = vec![];
        // Routers with one ID ignore routes from each other.
        let is_shared = |n: &Node| self.options.shares_id && n.router_id == 0;
        for (k, name) in self.options.nets().iter().enumerate() {
            if self.nodes.iter().any(|n| is_shared(n) && n.own.contains(&k)) {
                continue;
            }
            for (r, d) in self.distances(k).into_iter().enumerate() {
                let metric = self.metric(r, k);
                if metric != d && !self.nodes[r].own.contains(&k) {
                    out.push(format!("router {r}, {name}: {metric} instead of {d}"));
                }
            }
        }
        out
    }

    fn random_event(&mut self) {
        let link = self.random.below(self.links.len());
        let r = self.random.below(self.nodes.len());
        match self.random.below(9) {
            0 | 1 => {
                let l = &mut self.links[link];
                l.is_cut = !l.is_cut;
                let text = format!("link {link} {}", if l.is_cut { "is cut" } else { "works" });
                self.note(text);
            }
            2 | 3 => {
                let cost = [1, 7, 50, 96, 200, 2000][self.random.below(6)];
                let member = self.random.below(self.links[link].members.len());
                self.links[link].members[member].1 = cost;
                let r = self.links[link].members[member].0;
                self.note(format!("cost of link {link} at router {r} is {cost}"));
                self.reconfigure(r);
            }
            4 | 5 => {
                let k = self.random.below(NETS);
                if self.options.is_nested && k == 1 {
                    // The source itself does not wait with a less specific route.
                    return;
                }
                let r = if k < SINGLE { k } else { r };
                let own = &mut self.nodes[r].own;
                if own.contains(&k) {
                    own.retain(|n| *n != k);
                } else {
                    own.push(k);
                }
                let text = format!("router {r} announces {own:?}");
                self.note(text);
                self.reconfigure(r);
            }
            6 => {
                self.links[link].loss = [0, 10, 50, 90][self.random.below(4)];
                let text = format!("link {link} loses {} % of packets", self.links[link].loss);
                self.note(text);
            }
            7 => {
                // Also routes hidden by the split horizon are sent then.
                let net = self.options.net(self.random.below(NETS));
                self.note(format!("router {r} asks for {net}"));
                with(&mut self.nodes[r].lab, |p, core| {
                    let neighbors: Vec<_> = p.neighbors.iter().map(|(n, _)| n).collect();
                    neighbors.into_iter().for_each(|n| p.send_route_request(core, &net, n));
                });
            }
            _ => {
                self.note(format!("router {r} is started again"));
                // Its neighbors know that when they receive its first packets.
                let is_late = self.is_lossy() || self.links.iter().any(|l| l.is_cut);
                let delay = Btime::secs(if is_late { 80 } else { 1 });
                self.unsafe_until = self.unsafe_until.max(self.now + delay);
                let (own, id) = (self.nodes[r].own.clone(), self.nodes[r].router_id);
                self.packets.retain(|p| p.to != r);
                self.nodes[r] = self.start(r, own, id);
            }
        }
    }
    /// Wait until all routers use the shortest ways. Returns the needed time.
    fn converge(&mut self, limit: Btime) -> Btime {
        let start = self.now;
        while !self.differences().is_empty() {
            assert!(
                self.now - start < limit,
                "no convergence at {}: {:#?}\n{}",
                self.now,
                self.differences(),
                self.log.join("\n")
            );
            self.step();
        }
        self.now - start
    }
    fn run(&mut self, rounds: usize) -> Vec<Btime> {
        let long = number("LONG", 3000) as usize;
        let mut times = vec![self.converge(Btime::secs(200))];
        for _ in 0..rounds {
            for _ in 0..1 + self.random.below(8) {
                self.random_event();
                for _ in 0..[1, 20, 100, 500, long][self.random.below(5)] {
                    self.step();
                }
            }
            for l in &mut self.links {
                l.loss = 0;
            }
            self.note("no losses any more".into());
            times.push(self.converge(Btime::secs(400)));
        }
        times
    }
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// `SEED`, `COUNT`, `ROUNDS` and `LONG` (steps after an event) are for longer tests.
#[test]
fn random_networks() {
    let variants = [
        Options::default(),
        Options {
            proto: "metric smoothing 0;",
            iface: "hello interval 1 s; update interval 4 s; split horizon no;",
            ..Options::default()
        },
        Options { iface: "type wireless; hello interval 1 s;", ..Options::default() },
        Options { proto: "metric smoothing 4 s;", iface: "hello interval 1 s;", ..Options::default() },
        Options { iface: "hello interval 1 s;", shares_id: true, ..Options::default() },
        Options { iface: "hello interval 1 s;", is_sadr: true, ..Options::default() },
        Options {
            iface: "hello interval 1 s; authentication mac; password \"abc\";",
            is_sadr: true,
            ..Options::default()
        },
        Options { iface: "hello interval 1 s;", is_mixed: true, ..Options::default() },
        Options { iface: "hello interval 1 s; update interval 2 s;", is_nested: true, ..Options::default() },
    ];
    let seed = number("SEED", 0);
    for s in seed..seed + number("COUNT", 9) {
        let mut n = Network::new(s, variants[s as usize % variants.len()]);
        let times = n.run(number("ROUNDS", 1) as usize);
        eprintln!("seed {s}: {} routers, {} links, {times:?}", n.nodes.len(), n.links.len());
    }
}
