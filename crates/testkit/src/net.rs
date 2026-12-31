//! Several daemons in one test, connected by a simulated network with the movable clock. Their
//! sockets are used as in a real network, but packets go over links of the test, which may lose,
//! delay and reorder them, and through routers by their tables. So the same protocols, sessions and
//! timers run as in the daemon, hours pass in seconds, and nothing needs any rights.
//!
//! ```
//! use bird_core::lib::Btime;
//! use bird_testkit::net::{Net, Quality};
//! # static PROTOCOL: bird_core::proto::ProtoClass = bird_testkit::DUMMY;
//! let mut net = Net::new(1);
//! let (a, b) = (net.node(&[&PROTOCOL]), net.node(&[&PROTOCOL]));
//! let link = net.link(&[a, b]);
//! net.configure(a, "protocol dummy d { }");
//! net.set_quality(link, Quality { loss: 10, ..Quality::default() });
//! net.run(Btime::secs(60));
//! assert_eq!(net.walk(a, &[], net.addr_on(b, link)), Ok(b));
//! assert_eq!(net.lab(a).state("d"), "up");
//! ```
//!
//! Tables with the names `master4` and `master6`, and those for MPLS, are taken for tables of the
//! kernel, as there is no protocol `kernel`. BFD has a thread of its own, which does not know this
//! network. Passwords of TCP and VRFs are not simulated.

mod forward;
mod sockets;
mod stream;
mod walk;

use crate::Lab;
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_sys::test_net::{self, TestNet};
use forward::Hop;
use sockets::{Body, Packet, Sockets};
use std::cell::Cell;
use std::ops::Range;
use std::rc::Rc;
use stream::Streams;
pub use walk::{Fault, FaultKind};

/// Step of the clock, the shortest time of a packet on the way.
const TICK: Btime = Btime::millis(10);
const LOOPBACK: u32 = 1;
/// Number of a link, as an index of its interfaces
const fn index_of(link: usize) -> u32 {
    link as u32 + 2
}
const fn link_of(index: u32) -> usize {
    index as usize - 2
}

pub type NodeId = usize;
pub type LinkId = usize;

/// How packets are passed by a link.
#[derive(Clone, Debug)]
pub struct Quality {
    /// Lost packets in per cent. Such a link also repeats some.
    pub loss: usize,
    /// Time on the way in milliseconds, at random. Packets overtake each other in a wide range.
    pub delay: Range<usize>,
}
impl Default for Quality {
    fn default() -> Quality {
        Quality { loss: 0, delay: 10..11 }
    }
}

struct Node {
    lab: Lab,
    classes: Vec<&'static ProtoClass>,
    /// The last configuration, for another start
    config: String,
}
struct Link {
    members: Vec<NodeId>,
    /// Interfaces of all members have no carrier.
    is_cut: bool,
    quality: Quality,
}

/// A packet on a link.
struct Flight {
    arrives: Btime,
    /// `None` for a packet of a node for itself
    link: Option<LinkId>,
    to: NodeId,
    packet: Packet,
}

/// Numbers which are the same in every run
pub struct Random(pub u64);
impl Random {
    pub fn choose<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }
    pub fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % n
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    fn within(&mut self, r: &Range<usize>) -> usize {
        r.start + self.below(r.len().max(1))
    }
}

/// Makes a daemon use the network of the test instead of that of the system.
pub(crate) struct Host {
    sockets: Rc<Sockets>,
    node: NodeId,
    /// Clock and name for messages which are printed at once
    trace: Option<(Rc<Cell<Btime>>, IpAddr)>,
}
/// The daemon runs until this is dropped.
pub(crate) struct Running(Option<Rc<dyn TestNet>>);
impl Host {
    pub(crate) fn enter(&self, core: &Core) -> Running {
        self.sockets.set_running(self.node, core);
        Running(test_net::replace(Some(self.sockets.clone())))
    }
    pub(crate) fn trace(&self, messages: &[(Level, String)]) {
        if let Some((clock, name)) = &self.trace {
            messages.iter().for_each(|(_, m)| eprintln!("{} {name}: {m}", clock.get()));
        }
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        test_net::replace(self.0.take());
    }
}

pub struct Net {
    nodes: Vec<Node>,
    links: Vec<Link>,
    sockets: Rc<Sockets>,
    streams: Streams,
    flights: Vec<Flight>,
    clock: Rc<Cell<Btime>>,
    random: Random,
    /// Events with their times, for messages of failed tests
    events: Vec<String>,
    is_traced: bool,
}

impl Net {
    /// Random numbers, also of [`Net::random_event`], follow from the seed. With the environment
    /// variable `TRACE`, events and logs of daemons are printed at once.
    pub fn new(seed: u64) -> Net {
        Net {
            nodes: vec![],
            links: vec![],
            sockets: Rc::new(Sockets::new(LOOPBACK)),
            streams: Streams::default(),
            flights: vec![],
            clock: Rc::default(),
            random: Random(seed),
            events: vec![],
            is_traced: std::env::var_os("TRACE").is_some(),
        }
    }

    // Topology

    /// Add a router with the addresses [`Net::addr`] and [`Net::addr6`] on the interface `lo`.
    pub fn node(&mut self, classes: &[&'static ProtoClass]) -> NodeId {
        let id = self.nodes.len();
        assert!(id < 250, "too many nodes");
        let lab = self.new_lab(id, classes);
        self.nodes.push(Node { lab, classes: classes.to_vec(), config: String::new() });
        id
    }
    /// A link between two or more routers. The name of its interfaces is [`Net::iface`].
    pub fn link(&mut self, members: &[NodeId]) -> LinkId {
        let id = self.links.len();
        self.links.push(Link { members: members.to_vec(), is_cut: false, quality: Quality::default() });
        self.sockets.set_last_iface(index_of(id));
        members.iter().for_each(|n| self.set_iface(*n, id));
        id
    }
    /// The address of a node, 192.0.2.1 for the first one. It is the router ID, too.
    pub fn addr(&self, n: NodeId) -> IpAddr {
        Ip4::new(192, 0, 2, n as u8 + 1).into()
    }
    pub fn addr6(&self, n: NodeId) -> IpAddr {
        ip(&format!("2001:db8::{:x}", n + 1))
    }
    /// Address on a link: 10.0.LINK.NODE, where links have numbers from 0 and nodes from 1.
    pub fn addr_on(&self, n: NodeId, l: LinkId) -> IpAddr {
        Ip4::new(10, (l >> 8) as u8, l as u8, n as u8 + 1).into()
    }
    pub fn addr6_on(&self, n: NodeId, l: LinkId) -> IpAddr {
        ip(&format!("2001:db8:{:x}::{:x}", l + 1, n + 1))
    }
    /// The link-local address of a node, the same on all links
    pub fn link_local(&self, n: NodeId) -> IpAddr {
        ip(&format!("fe80::{:x}", n + 1))
    }
    pub fn iface(&self, l: LinkId) -> String {
        format!("l{l}")
    }
    /// A daemon without a configuration, whose sockets belong to this network
    fn new_lab(&self, n: NodeId, classes: &[&'static ProtoClass]) -> Lab {
        let mut lab = Lab::new(classes);
        lab.router_id = self.addr(n).to_string();
        let trace = self.is_traced.then(|| (self.clock.clone(), self.addr(n)));
        lab.host = Some(Host { sockets: self.sockets.clone(), node: n, trace });
        let addrs = [format!("{}/32", self.addr(n)), format!("{}/128", self.addr6(n))];
        let flags = IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::LOOPBACK;
        lab.iface_flags("lo", LOOPBACK, flags, &addrs.each_ref().map(String::as_str));
        lab
    }
    /// Tell a node the state of a link.
    fn set_iface(&mut self, n: NodeId, l: LinkId) {
        let own = self.link_local(n);
        let addrs = [
            format!("{}/24", self.addr_on(n, l)),
            format!("{own}/64"),
            format!("{}/64", self.addr6_on(n, l)),
        ];
        let mut flags = IfFlags::ADMIN_UP | IfFlags::MULTICAST;
        flags.set(IfFlags::LINK_UP, !self.links[l].is_cut);
        flags.set(IfFlags::MULTIACCESS | IfFlags::BROADCAST, self.links[l].members.len() > 2);
        let name = self.iface(l);
        self.nodes[n].lab.iface_flags(&name, index_of(l), flags, &addrs.each_ref().map(String::as_str));
    }

    // Daemons

    pub fn lab(&self, n: NodeId) -> &Lab {
        &self.nodes[n].lab
    }
    /// Its core uses sockets of this network only in functions of [`Lab`], such as [`Lab::run`].
    pub fn lab_mut(&mut self, n: NodeId) -> &mut Lab {
        &mut self.nodes[n].lab
    }
    pub fn configure(&mut self, n: NodeId, text: &str) {
        let node = &mut self.nodes[n];
        node.config = text.to_owned();
        node.lab.configure(text);
    }
    pub fn cli(&mut self, n: NodeId, command: &str) -> String {
        self.nodes[n].lab.cli(command)
    }
    /// The power of a router fails and it starts again with its last configuration. Others do not
    /// hear about it, except when it answers packets of old connections.
    pub fn restart(&mut self, n: NodeId) {
        self.note(format!("router {} is started again", self.addr(n)));
        self.start_again(n, false);
    }
    /// The daemon ends by the command `graceful restart` and is started with the option `-R`, as for an
    /// upgrade. Neighbors help when they are configured to do so.
    pub fn restart_gracefully(&mut self, n: NodeId) {
        self.note(format!("router {} restarts gracefully", self.addr(n)));
        self.lab_mut(n).command("graceful restart");
        self.run(Btime::secs(3));
        self.start_again(n, true);
    }
    fn start_again(&mut self, n: NodeId, is_graceful: bool) {
        self.sockets.forget(n);
        self.flights.retain(|f| f.to != n);
        self.nodes[n].lab = self.new_lab(n, &self.nodes[n].classes);
        self.nodes[n].lab.core.params.graceful_recovery = is_graceful;
        for l in 0..self.links.len() {
            if self.links[l].members.contains(&n) {
                self.set_iface(n, l);
            }
        }
        let node = &mut self.nodes[n];
        node.lab.configure(&node.config);
    }

    // Links

    pub fn set_quality(&mut self, l: LinkId, quality: Quality) {
        self.note(format!("link {l}: {quality:?}"));
        self.links[l].quality = quality;
    }
    /// Raw sockets of a node for this protocol have no space on a link, as if its neighbors did not answer the
    /// kernel, or have it again.
    pub fn set_full(&mut self, n: NodeId, l: LinkId, protocol: u8, is_full: bool) {
        self.note(format!("sockets for protocol {protocol} on link {l} of node {n}: full: {is_full}"));
        self.sockets.set_full((n, index_of(l), protocol), is_full);
    }
    /// Take the carrier of a link away from all its members, or give it back.
    pub fn cut(&mut self, l: LinkId, is_cut: bool) {
        if self.links[l].is_cut == is_cut {
            return;
        }
        self.note(format!("link {l} {}", if is_cut { "is cut" } else { "works again" }));
        self.send_waiting();
        self.links[l].is_cut = is_cut;
        self.flights.retain(|f| f.link != Some(l));
        self.links[l].members.clone().into_iter().for_each(|n| self.set_iface(n, l));
    }

    /// One of the things which happen in networks: a link fails, with or without a notice, works
    /// again or loses packets, or a router is started again.
    pub fn random_event(&mut self) {
        let l = self.random.below(self.links.len());
        match self.random.below(8) {
            0..3 => self.cut(l, !self.links[l].is_cut),
            3..6 => {
                let loss = [0, 10, 50, 100][self.random.below(4)];
                let delay = if loss > 0 { 10..300 } else { 10..11 };
                self.set_quality(l, Quality { loss, delay });
            }
            _ => {
                let n = self.random.below(self.nodes.len());
                self.restart(n);
            }
        }
    }
    /// All links work as at the beginning.
    pub fn repair(&mut self) {
        for l in 0..self.links.len() {
            self.cut(l, false);
            self.links[l].quality = Quality::default();
        }
        self.note("all links are repaired".into());
    }
    fn note(&mut self, text: String) {
        let text = format!("{} {text}", self.now());
        if self.is_traced {
            eprintln!("{text}");
        }
        self.events.push(text);
    }
    /// What has happened, one event in a line
    pub fn events(&self) -> String {
        self.events.join("\n")
    }

    // Time

    /// Time since the beginning
    pub fn now(&self) -> Btime {
        self.clock.get()
    }
    /// Let everybody work for some time.
    pub fn run(&mut self, time: Btime) {
        let end = self.now() + time;
        while self.now() < end {
            self.step();
        }
    }
    /// Let everybody work until a condition is met, and return the needed time.
    ///
    /// # Panics
    /// When it takes longer than `limit`.
    pub fn run_until(&mut self, what: &str, limit: Btime, cond: impl Fn(&Net) -> bool) -> Btime {
        let start = self.now();
        while !cond(self) {
            assert!(self.now() - start < limit, "waiting for {what} since {start}\n{}", self.events());
            self.step();
        }
        self.now() - start
    }
    fn step(&mut self) {
        let now = self.now() + TICK;
        self.clock.set(now);
        Lab::skip_time(TICK);
        let (mut due, later) =
            std::mem::take(&mut self.flights).into_iter().partition::<Vec<_>, _>(|f| f.arrives <= now);
        self.flights = later;
        // Those which left at the same time stay in their order.
        due.sort_by_key(|f| f.arrives);
        for f in due {
            self.arrive(f);
        }
        self.run_streams();
        for n in &mut self.nodes {
            n.lab.run(|core| core.run_once(Btime::ZERO));
            n.lab.settle();
        }
        self.send_waiting();
    }

    // Packets

    /// Send what daemons have written to their sockets since the last call.
    fn send_waiting(&mut self) {
        for (n, packet) in self.sockets.take_sent() {
            self.send(n, packet);
        }
    }
    /// Send a packet of a node: directly to an interface, or by its tables.
    fn send(&mut self, n: NodeId, mut p: Packet) {
        if p.iface > LOOPBACK {
            let l = link_of(p.iface);
            if p.from.is_zero2() {
                p.from = self.source_on(n, l, p.to);
            }
            let Ok(next) = p.next_hop.map(|a| self.neighbor(l, a)).transpose() else { return };
            return self.transmit(n, l, next, p);
        }
        if self.has_addr(n, p.to) {
            let arrives = self.now() + TICK;
            return self.flights.push(Flight { arrives, link: None, to: n, packet: p });
        }
        self.forward(n, p);
    }
    /// Pass a packet to the next node by the tables, or drop it when there is no way. Equal ways
    /// are used at random.
    fn forward(&mut self, n: NodeId, mut p: Packet) {
        // A route may lead through the loopback to a label route of the same node.
        for _ in 0..8 {
            let Ok(ways) = self.next_hops(n, &p.labels, p.to, None) else { return };
            let Some(Hop { link, node, labels }) = ways.get(self.random.below(ways.len().max(1))).cloned()
            else {
                return self.receive(n, LOOPBACK, p);
            };
            p.labels = labels;
            if let Some(l) = link {
                if p.from.is_zero2() {
                    p.from = self.source_on(n, l, p.to);
                }
                return self.transmit(n, l, Some(node), p);
            }
        }
    }
    /// Address which the system chooses for a connection, `None` when there is no way
    fn source_for(&self, n: NodeId, iface: u32, to: IpAddr) -> Option<IpAddr> {
        if iface > LOOPBACK {
            return Some(self.source_on(n, link_of(iface), to));
        }
        if self.has_addr(n, to) {
            return Some(to);
        }
        let ways = self.next_hops(n, &[], to, None).ok()?;
        Some(self.source_on(n, ways.first()?.link?, to))
    }
    /// The same for a packet which leaves by a link
    fn source_on(&self, n: NodeId, l: LinkId, to: IpAddr) -> IpAddr {
        match to {
            _ if to.is_ip4() => self.addr_on(n, l),
            _ if to.is_link_local() || to.is_multicast() => self.link_local(n),
            _ => self.addr6_on(n, l),
        }
    }
    /// Put a packet to a link, for one node, for that with the address of the packet, or for all of
    /// them.
    fn transmit(&mut self, from: NodeId, l: LinkId, next: Option<NodeId>, packet: Packet) {
        let link = &self.links[l];
        if link.is_cut {
            return;
        }
        let is_for = |n: NodeId| match next {
            Some(next) => next == n,
            None => packet.to.is_multicast() || self.has_addr_on(n, l, packet.to),
        };
        let targets: Vec<_> = link.members.iter().copied().filter(|n| *n != from && is_for(*n)).collect();
        let Quality { loss, delay } = link.quality.clone();
        for to in targets {
            let is_lost = self.random.chance(loss);
            let is_repeated = loss > 0 && self.random.chance(10);
            for _ in 0..usize::from(!is_lost) * (1 + usize::from(is_repeated)) {
                let arrives = self.now() + Btime::millis(self.random.within(&delay) as i64);
                self.flights.push(Flight { arrives, link: Some(l), to, packet: packet.clone() });
            }
        }
    }
    fn arrive(&mut self, f: Flight) {
        let Flight { link, to: n, mut packet, .. } = f;
        let is_own = packet.to.is_multicast() || self.has_addr(n, packet.to);
        if packet.labels.is_empty() && is_own {
            return self.receive(n, link.map_or(LOOPBACK, index_of), packet);
        }
        // Linux looks for a route first.
        let is_seen =
            packet.has_alert && packet.labels.is_empty() && self.next_hops(n, &[], packet.to, None).is_ok();
        if is_seen && self.sockets.deliver_alert(n, link.map_or(LOOPBACK, index_of), &packet) {
            return;
        }
        if packet.ttl <= 1 || packet.to.is_link_local() {
            return;
        }
        packet.ttl -= 1;
        self.forward(n, packet);
    }
    /// Give a packet to sockets of a node.
    fn receive(&mut self, n: NodeId, iface: u32, p: Packet) {
        match p.body {
            Body::Segment(s) => self.receive_segment(n, iface, p.ttl, s),
            _ => self.sockets.deliver(n, iface, &p),
        }
    }
}

fn ip(s: &str) -> IpAddr {
    IpAddr::parse(s).expect("bad address")
}
