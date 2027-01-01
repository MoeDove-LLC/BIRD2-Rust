//! The whole of RSVP on one router: neighbors, and the states of all LSPs. `path` and `resv` process
//! messages, `states` keeps inputs, outputs, labels and entries of an LSP consistent after every change,
//! `ways` follows changes of routes and of neighbors, `tunnels` makes the LSPs which begin here, and
//! `transmit` writes messages from states.

#[cfg(test)]
mod check;
mod path;
mod resv;
mod states;
mod transmit;
mod tunnels;
mod view;
mod ways;

pub use transmit::Datagram;
pub use view::{Failure, LspView, NeighborView, TunnelView};

use crate::follow::{Ask, BadRoute, Decision, Next, NextHop, Position};
use crate::hello::Hello;
use crate::neighbor::{Neighbors, Side, Timing};
use crate::options::*;
use crate::packet::*;
use crate::random::Random;
use crate::state::*;
use bird_core::paths::Slab;
use bird_lib::{Btime, Ip4};
use smallvec::SmallVec;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use transmit::Outbox;
use tunnels::{News, Tunnel};
use ways::Choice;

/// Where a message came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Arrival {
    pub iface: u32,
    /// Addresses in the IP header.
    pub from: Ip4,
    pub to: Ip4,
    pub ttl: u8,
}
impl Arrival {
    fn sender(&self) -> NextHop {
        NextHop { iface: self.iface, address: self.from }
    }
}

pub struct Speaker {
    options: Options,
    ifaces: BTreeMap<u32, InterfaceOptions>,
    /// Ours, in order.
    addresses: Vec<Ip4>,
    neighbors: Neighbors,
    lsps: Slab<Lsp>,
    /// LSPs of each session, in the order of their senders.
    sessions: HashMap<Session, SmallVec<[(Sender, u32); 1]>>,
    /// Inputs from other routers.
    foreign: usize,
    /// Networks to which a way was looked for, with the LSP.
    asked: BTreeSet<(Prefix, u32)>,
    /// LSPs whose way is looked for again at this time.
    repairs: VecDeque<(Btime, u32)>,

    tunnels: BTreeMap<u16, Tunnel>,
    /// Tunnels by their egress routers.
    by_endpoint: BTreeSet<(Ip4, u16)>,
    /// Tunnels whose last attempt has failed in this router, or whose next router was lost. Another route or
    /// link may help, or the return of that router.
    stuck: BTreeSet<u16>,
    /// When something is to be done for a tunnel.
    tunnel_times: BTreeSet<(Btime, u16)>,
    /// What has happened to LSPs of ours, by tunnel and LSP ID.
    news: VecDeque<(u16, u16, News)>,
    /// The last LSP ID.
    last_lsp: u16,
    /// Egress routers whose path has changed.
    changed_paths: BTreeSet<Ip4>,

    /// Messages which wait for the socket of each interface.
    outboxes: BTreeMap<u32, Outbox>,
    /// Interfaces for which [`Action::Write`] is due.
    unwritten: VecDeque<u32>,
    last_ticket: u32,
    actions: VecDeque<Action>,
    random: Random,
    /// Our number in Hellos on each interface, for neighbors which were never lost.
    instances: BTreeMap<u32, u32>,
    packet_id: u16,
}

/// Messages to a neighbor go with this TTL. Hellos have another one.
const TTL: u8 = 255;

impl Speaker {
    /// `seed` should be another one for each start: LSPs and Hellos of an earlier life must not be taken for
    /// those of this one.
    pub fn new(options: Options, seed: u64) -> Speaker {
        let mut random = Random::new(seed);
        Speaker {
            options,
            ifaces: BTreeMap::new(),
            addresses: vec![],
            neighbors: Neighbors::default(),
            lsps: Slab::default(),
            sessions: HashMap::new(),
            foreign: 0,
            asked: BTreeSet::new(),
            repairs: VecDeque::new(),
            tunnels: BTreeMap::new(),
            by_endpoint: BTreeSet::new(),
            stuck: BTreeSet::new(),
            tunnel_times: BTreeSet::new(),
            news: VecDeque::new(),
            last_lsp: random.next() as u16,
            changed_paths: BTreeSet::new(),
            outboxes: BTreeMap::new(),
            unwritten: VecDeque::new(),
            last_ticket: 0,
            actions: VecDeque::new(),
            instances: BTreeMap::new(),
            random,
            packet_id: 0,
        }
    }

    /// Apply other options. `false` when that is not possible in a running instance, and nothing has
    /// changed then.
    pub fn reconfigure(&mut self, options: Options) -> bool {
        let is_possible =
            (options.router, options.egress_label) == (self.options.router, self.options.egress_label);
        if is_possible {
            self.options = options;
        }
        is_possible
    }
    /// Speak RSVP on an interface, with other options, or not any more: it is gone, down, or not configured.
    pub fn set_interface(
        &mut self,
        now: Btime,
        outside: &mut dyn Outside,
        iface: u32,
        options: Option<InterfaceOptions>,
    ) {
        let before = self.ifaces.get(&iface).map(|i| i.address);
        if before.is_some() && before != options.map(|o| o.address) {
            // Neighbors know us by the old address.
            self.ifaces.remove(&iface);
            self.instances.remove(&iface);
            self.interface_lost(now, outside, iface);
        }
        if let Some(o) = options {
            self.ifaces.insert(iface, o);
            self.track_neighbors(now, iface);
            if before != Some(o.address) {
                // Neighbors may not have seen that the interface was gone. By another number, they hear that
                // nothing is common any more (RFC 3209 5.2).
                let instance = self.new_instance();
                self.instances.insert(iface, instance);
                self.wake_tunnels(now);
            }
        }
        self.settle(now, outside);
    }
    /// An IPv4 address is there on any interface of ours, or on none.
    pub fn set_address(&mut self, now: Btime, addr: Ip4, is_present: bool) {
        match (self.addresses.binary_search(&addr), is_present) {
            (Err(i), true) => self.addresses.insert(i, addr),
            (Ok(i), false) => drop(self.addresses.remove(i)),
            _ => return,
        }
        // LSPs to this address end here, or not any more.
        let sessions = self.sessions.iter().filter(|(s, _)| s.endpoint == addr);
        let lsps: Vec<u32> = sessions.flat_map(|(_, all)| all.iter().map(|(_, l)| *l)).collect();
        lsps.into_iter().for_each(|l| self.repair_at(now, l));
    }
    /// A number of ours for Hellos, which is never zero.
    fn new_instance(&mut self) -> u32 {
        self.random.next() as u32 | 1
    }
    /// That of an interface with RSVP.
    fn instance(&self, iface: u32) -> u32 {
        self.instances.get(&iface).copied().unwrap_or(1)
    }
    fn is_ours(&self, a: Ip4) -> bool {
        self.addresses.binary_search(&a).is_ok()
    }
    /// Is one of our addresses in this network?
    fn is_in(&self, p: &Prefix) -> bool {
        let first = self.addresses.partition_point(|a| *a < p.address);
        self.addresses.get(first).is_some_and(|a| p.contains(*a))
    }
    /// Has this router failed? Nobody knows it of one without common states.
    pub fn is_down(&self, a: &NextHop) -> bool {
        self.neighbors.find(a).and_then(|n| self.neighbors.get(n)).is_some_and(|n| n.is_down())
    }

    /// Process a message, the contents of an IP packet. Others than those from interfaces with RSVP are
    /// ignored.
    pub fn receive(&mut self, now: Btime, outside: &mut dyn Outside, at: &Arrival, data: &[u8]) {
        let Some(iface) = self.ifaces.get(&at.iface).map(|i| i.address) else { return };
        if let Some(n) = self.neighbors.find(&at.sender()).and_then(|n| self.neighbors.get_mut(n)) {
            n.is_heard = true;
        }
        match decode(data) {
            Err(Fault::Malformed(why)) => self.report(Report::Malformed { from: at.sender(), why }),
            Err(Fault::Refused(r)) => {
                let to = NextHop { iface: at.iface, address: r.from.address };
                self.send_answer(to, &r.answer(iface, TTL));
            }
            Ok(m) => match m {
                Message::Path(p) => self.receive_path(now, outside, at, &p),
                Message::PathTear(t) => self.receive_path_tear(now, outside, at, &t),
                Message::PathErr(e) => self.receive_path_err(now, outside, at, &e),
                Message::Resv(r) => self.receive_resv(now, outside, at, &r),
                Message::ResvTear(t) => self.receive_resv_tear(now, outside, at, &t),
                Message::ResvErr(e) => self.receive_resv_err(now, &e),
                Message::ResvConf(c) => self.receive_resv_conf(now, &c),
                Message::Hello(h) => self.receive_hello(now, outside, at, &h),
            },
        }
        self.settle(now, outside);
    }

    /// When to call [`Self::timeout`] at the latest.
    pub fn next_time(&self) -> Btime {
        let repair = self.repairs.front().map(|(t, _)| *t);
        let tunnel = self.tunnel_times.first().map(|(t, _)| *t);
        repair.into_iter().chain(tunnel).fold(self.neighbors.next_time(), Btime::min)
    }
    /// Do what is due. Received data should be processed before, otherwise states could expire because of our
    /// own delay.
    pub fn timeout(&mut self, now: Btime, outside: &mut dyn Outside) {
        for n in self.neighbors.numbers() {
            while let Some(side) = self.neighbors.get_mut(n).and_then(|x| x.pop_due(now)) {
                self.side_due(now, outside, side, n);
            }
            self.hello_due(now, outside, n);
        }
        while let Some((_, l)) = self.repairs.pop_front_if(|(t, _)| *t <= now) {
            if let Some(lsp) = self.lsps.get_mut(l) {
                lsp.is_in_repair = false;
                self.look_again(now, outside, l);
            }
        }
        self.tunnels_due(now, outside);
        self.settle(now, outside);
    }

    /// Everything which follows from the changes of LSPs which begin here.
    fn settle(&mut self, now: Btime, outside: &mut dyn Outside) {
        while let Some((tunnel, lsp, news)) = self.news.pop_front() {
            self.tunnel_news(now, outside, tunnel, lsp, news);
        }
    }

    /// The next thing to be done outside. This is called after every event, or after several of them,
    /// until there is nothing left.
    pub fn next_action(&mut self) -> Option<Action> {
        if let Some(a) = self.actions.pop_front() {
            return Some(a);
        }
        if let Some(to) = self.changed_paths.pop_first() {
            return Some(Action::Path { to, hops: self.tunnel_hops(to) });
        }
        self.unwritten.pop_front().map(|iface| Action::Write { iface })
    }

    /// End as a router which is shut down: all neighbors forget our common LSPs. The messages for that wait
    /// until they are sent.
    pub fn shutdown(&mut self, now: Btime, outside: &mut dyn Outside) {
        for t in self.tunnels.keys().copied().collect::<Vec<_>>() {
            self.set_tunnel(now, outside, t, None);
        }
        for l in self.lsps.numbers() {
            self.withdraw(l);
            self.end_lsp(now, outside, l);
        }
        self.settle(now, outside);
    }

    fn report(&mut self, r: Report) {
        self.actions.push_back(Action::Report(r));
    }
}
