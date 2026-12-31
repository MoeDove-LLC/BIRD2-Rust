//! Sockets: one for Hellos on each interface, one for Hellos to single addresses, and TCP connections.
//!
//! Several instances may use the port of LDP. The listening socket for an address is common to
//! all of them, and a connection goes to the instance which knows the neighbor. Hellos to an address of ours
//! come to any of the sockets, so they are shown to all instances.

use crate::config::IfaceConfig;
use crate::discovery::{Arrival, Place};
use crate::keys;
use crate::options::ConnId;
use crate::packet::LDP_PORT;
use crate::proto::{Ldp, Peer};
use crate::routes::{is_in_vrf, OwnAddresses};
use crate::session::Cause;
use crate::show::no_route;
use crate::trace;
use bird_core::conf::TcpAuth;
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_core::sys::strerror;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// All routers on a link (RFC 5036 3.10.1)
const ALL_ROUTERS: Ip4 = Ip4(0xe000_0002);
/// Several PDUs at once
const BUFFER: usize = 32768;
/// TTL of segments, and the lowest one of those which come from a neighbor on the same link.
/// A label switched path between two loopbacks takes one, so FRR accepts 254 as well.
const TTL: u8 = 255;
const MIN_TTL: u8 = 254;
/// Pause between attempts to open a socket.
const RETRY: Btime = Btime::secs(10);
/// So many senders of Hellos which are ignored are remembered, each for a minute after its last one.
const MAX_IGNORED: usize = 64;
const IGNORED_TIME: Btime = Btime::secs(60);

/// Why Hellos from an address are ignored.
pub(crate) struct Ignored {
    pub why: &'static str,
    last: Btime,
}
impl Ignored {
    pub fn is_present(&self, now: Btime) -> bool {
        self.last + IGNORED_TIME > now
    }
}

/// An interface with Hellos.
pub(crate) struct Link {
    pub iface: Rc<Iface>,
    pub cf: Rc<IfaceConfig>,
    /// Source of our Hellos
    pub local: Ip4,
    pub sk: Option<SockId>,
}

pub(crate) struct Connection {
    pub sk: SockId,
    pub remote: IpAddr,
    /// Neighbor to which we have connected
    router: Option<u32>,
    /// We wait for the other side to accept it.
    is_opening: bool,
    /// The TTL of segments was checked from the beginning.
    by_ttl: bool,
    test: Test,
}

/// Does the neighbor answer to another connection? See [`Ldp::check_connections`].
#[derive(Default)]
enum Test {
    #[default]
    None,
    Open(SockId),
    /// It did at that time.
    Passed(Btime),
}
/// TCP has to repeat our data so often before we ask that, which takes 3 s. Before, just some packets may be lost.
const REPETITIONS: u8 = 4;
/// Time for an answer to what TCP has repeated after that.
const ANSWER_TIME: Btime = Btime::secs(1);

/// Listening sockets of all instances.
#[derive(Default)]
struct Listeners(Vec<Listener>);
struct Listener {
    addr: Ip4,
    sk: SockId,
    users: usize,
}

fn control_socket(ty: SkType, saddr: Ip4) -> SockParams {
    let mut par = SockParams::new(ty);
    par.af = Some(Af::Ip4);
    par.saddr = saddr.into();
    par.tos = Some(IP_PREC_INTERNET_CONTROL);
    par.priority = Some(SK_PRIORITY_CONTROL);
    par.ttl = Some(TTL);
    par
}

/// Interfaces and Hellos.
impl Ldp {
    /// Interfaces where Hellos are exchanged now.
    pub(crate) fn wanted_links(&self, core: &Core) -> BTreeMap<u32, Link> {
        let wanted = |i: &Rc<Iface>| {
            let is_usable =
                i.has(IfFlags::UP | IfFlags::LINK_UP) && !i.has(IfFlags::LOOPBACK) && !i.has(IfFlags::IGNORE);
            let local = i.addr4.borrow().as_ref().filter(|_| is_usable)?.ip.to_ip4();
            let cf = self.link_config(i)?.clone();
            Some((i.index.get(), Link { iface: i.clone(), cf, local, sk: None }))
        };
        core.ifaces.list.iter().filter_map(wanted).collect()
    }
    /// Options of an interface which is one of ours, also while it is down.
    fn link_config(&self, i: &Iface) -> Option<&Rc<IfaceConfig>> {
        iface_patt_find(&self.conf().ifaces, i, None).filter(|_| !is_in_vrf(i))
    }
    /// Neighbors on links send packets with labels. Nobody else may do that: who can, gets to any VPN (RFC 8402 8.1).
    ///
    /// An interface which is down for a moment remains, as its neighbors keep our labels. The loopback gets packets
    /// again whose label explicit null was above that of a service.
    pub(crate) fn update_label_ifaces(&self, core: &mut Core, links: &BTreeMap<u32, Link>) {
        // Another value of `explicit null` restarts the protocol, which ends all of its wishes.
        let is_ours = |i: &Rc<Iface>| i.has(IfFlags::LOOPBACK) || self.link_config(i).is_some();
        let used = core.mpls_used_ifaces().filter(|(_, users)| users.contains(&self.id));
        let others: Vec<_> = used.map(|(i, _)| i.clone()).filter(|i| !is_ours(i)).collect();
        others.iter().for_each(|i| core.mpls_use_iface(self.id, i, false));
        let loopback = OwnAddresses::find(core).device.filter(|_| self.conf().explicit_null);
        for i in links.values().map(|l| &l.iface).chain(&loopback) {
            core.mpls_use_iface(self.id, i, true);
        }
    }
    pub(crate) fn update_links(&mut self, core: &mut Core) {
        let now = core.now();
        let wanted = self.wanted_links(core);
        let mut old = std::mem::replace(&mut self.links, wanted);
        for (index, link) in &mut self.links {
            let times = link.cf.times;
            match old.remove(index) {
                Some(before) if Rc::ptr_eq(&before.iface, &link.iface) && before.local == link.local => {
                    link.sk = before.sk;
                    if before.cf.times != times {
                        self.speaker.set_interface(now, *index, Some(times));
                    }
                }
                before => {
                    if let Some(sk) = before.and_then(|l| l.sk) {
                        core.sk_close(sk);
                    }
                    self.speaker.set_interface(now, *index, Some(times));
                }
            }
        }
        for (index, link) in old {
            if let Some(sk) = link.sk {
                core.sk_close(sk);
            }
            let has_carrier = link.iface.has(IfFlags::UP | IfFlags::LINK_UP);
            match self.link_config(&link.iface).is_some() {
                true => self.speaker.interface_down(now, index, has_carrier),
                false => self.speaker.set_interface(now, index, None),
            }
        }
        self.update_label_ifaces(core, &self.links);
        repeat_farewells(core);
        self.open_sockets(core);
    }

    /// Open sockets which are missing. What does not work is tried again after a while.
    pub(crate) fn open_sockets(&mut self, core: &mut Core) {
        let pid = self.id;
        let mut failed = false;
        let mut note = |core: &Core, r: SkResult<SockId>, what: &str| {
            r.inspect_err(|e| {
                failed = true;
                log_err!("{}: Cannot open socket for {what}: {e}", core.protos[pid].name);
            })
            .ok()
        };
        for link in self.links.values_mut().filter(|l| l.sk.is_none()) {
            let opened = open_link_socket(core, pid, link);
            link.sk = note(core, opened, &link.iface.name);
        }
        let transport = self.transport;
        let cf = self.conf();
        let needs_targeted = !cf.targets.is_empty() || !cf.accept_targeted.is_empty();
        match (self.targeted, needs_targeted) {
            (None, true) => {
                let opened = open_targeted_socket(core, pid, transport);
                self.targeted = note(core, opened, "targeted Hellos");
            }
            (Some(sk), false) => {
                core.sk_close(sk);
                self.targeted = None;
            }
            _ => {}
        }
        if !self.is_listening {
            let opened = open_listener(core, transport);
            self.is_listening = note(core, opened, "connections").is_some();
            if let Some(sk) = self.listener(core) {
                for (a, key) in std::mem::take(&mut self.keys) {
                    self.install_key(core, Some(sk), a, key);
                }
            }
        }
        if failed {
            self.sockets_retry = Some(core.now() + RETRY);
        }
    }
    /// The protocol goes down. Others may use the listening socket.
    pub(crate) fn close_sockets(&mut self, core: &mut Core) {
        let links = self.links.values_mut().filter_map(|l| l.sk.take());
        links.chain(self.targeted.take()).for_each(|sk| core.sk_close(sk));
        for conn in self.conns.keys().copied().collect::<Vec<_>>() {
            if let Some(c) = self.forget_connection(core, conn) {
                core.sk_close(c.sk);
            }
        }
        self.keys.clear();
        if std::mem::take(&mut self.is_listening) {
            close_listener(core, self.transport);
        }
    }

    pub(crate) fn send_hello(&mut self, core: &mut Core, to: Place, data: &[u8]) {
        let (sk, addr) = match to {
            Place::Link(i) => (self.links.get(&i).and_then(|l| l.sk), ALL_ROUTERS.into()),
            // Without a way, every Hello would cause a message about it.
            Place::Target(a) => (self.targeted.filter(|_| self.has_way(core, a)), a),
        };
        if let Some(sk) = sk {
            trace::pdus(core, self.id, "Sending to", addr, data);
            core.sk_send_to(sk, data, addr, LDP_PORT);
        }
    }
    /// An error says why the Hello is ignored, for [`Self::ignore_hello`] when no other instance wants it.
    fn receive_hello(
        &mut self,
        core: &mut Core,
        data: &[u8],
        info: &RxInfo,
    ) -> Option<Result<(), &'static str>> {
        if core.protos[self.id].state != PState::Up || info.truncated {
            return None;
        }
        let is_multicast = info.laddr.is_multicast();
        let arrival = Arrival { iface: info.lifindex, from: info.faddr, is_multicast };
        trace::pdus(core, self.id, "Received from", info.faddr, data);
        let result = self.speaker.receive_hello(core.now(), &arrival, data);
        self.wake(core);
        if result.is_ok() {
            self.ignored.remove(&info.faddr);
        }
        Some(result)
    }
    /// Somebody looks for the reason why there is no neighbor, and it is not there to be asked. Once is enough for
    /// the log, commands show it as long as Hellos come.
    fn ignore_hello(&mut self, core: &Core, from: IpAddr, why: &'static str) {
        trace!(core, self.id, D_PACKETS, "Hello from {from} is ignored: {why}");
        let last = core.now();
        self.ignored.retain(|_, i| i.is_present(last));
        if self.ignored.len() >= MAX_IGNORED && !self.ignored.contains_key(&from) {
            return;
        }
        let old = self.ignored.insert(from, Ignored { why, last });
        if old.is_none_or(|old| old.why != why) {
            self.log_limited(core, Level::Remote, format_args!("Hellos from {from} are ignored: {why}"));
        }
    }
    fn socket_error(&mut self, core: &Core, errno: i32) {
        self.log_limited(core, Level::Err, format_args!("Error on socket for Hellos: {}", strerror(errno)));
    }
    /// Is there a route to the address in the table of the IGP, or a common link? Otherwise packets would
    /// go to a default gateway which has nothing to do with this network.
    pub(crate) fn has_way(&self, core: &Core, a: IpAddr) -> bool {
        self.way(core, a).is_some() || core.neigh_lookup(self.id, a, None, NeighFlags::empty()).is_some()
    }
    fn way<'a>(&self, core: &'a Core, a: IpAddr) -> Option<&'a Nexthops> {
        let table = &core.tables[core.channels[self.channels.igp].table];
        let route = table.route(&NetAddr::host(a))?.best()?;
        route.attrs.is_reachable().then_some(&route.attrs.nh)
    }
    /// After changes of routes, tell the speaker which neighbors are concerned. A session should come up as soon as
    /// the IGP sends packets to a neighbor, as those of VPNs are lost until then.
    ///
    /// Those with a session get something: TCP repeats later and later what it could not send without a route, but
    /// sends all of it with new data. And the neighbor may have been restarted meanwhile and not know the session.
    pub(crate) fn update_ways(&mut self, core: &mut Core) {
        if !std::mem::take(&mut self.routes_changed) {
            return;
        }
        // The system needs these routes for what follows.
        core.krt_flush();
        // Neighbors should hear about the end of a session before they get a new connection.
        repeat_farewells(core);
        let is_new = |p: &Peer| self.way(core, p.transport) != p.way.as_ref();
        for router in self.peers.iter().filter(|(_, p)| is_new(p)).map(|(r, _)| *r).collect::<Vec<_>>() {
            let way = self.peers.get(&router).and_then(|p| self.way(core, p.transport)).cloned();
            let has_way = way.is_some();
            if let Some(p) = self.peers.get_mut(&router) {
                p.way = way;
            }
            self.speaker.way_changed(core.now(), router);
            if has_way {
                self.speaker.probe(router);
            }
        }
    }
}

fn hello_socket(core: &mut Core, pid: ProtoId, mut par: SockParams) -> SkResult<SockId> {
    let is_link = par.iface.is_some();
    par.sport = LDP_PORT;
    par.flags = SkFlags::LADDR_RX;
    par.fast_rx = true;
    par.hooks = SockHooks {
        rx: Some(Rc::new(move |core: &mut Core, _, data: &[u8], info: &RxInfo| {
            let targets = match (info.laddr.is_multicast(), is_link) {
                (true, true) => vec![pid],
                // Linux gives Hellos of all links to this socket, too.
                (true, false) => vec![],
                // Which socket gets a packet for one address does not say whose it is.
                (false, _) => instances(core),
            };
            let mut refusals = vec![];
            let mut is_accepted = false;
            for pid in targets {
                match core.with_proto(pid, |p: &mut Ldp, core| p.receive_hello(core, data, info)).flatten() {
                    Some(Ok(())) => is_accepted = true,
                    Some(Err(why)) => refusals.push((pid, why)),
                    None => {}
                }
            }
            for (pid, why) in refusals.into_iter().filter(|_| !is_accepted) {
                core.with_proto(pid, |p: &mut Ldp, core| p.ignore_hello(core, info.faddr, why));
            }
            data.len()
        })),
        err: proto_err(pid, |p: &mut Ldp, core, _, errno| p.socket_error(core, errno)),
        ..SockHooks::default()
    };
    core.sk_open(Owner::Proto(pid), par)
}
fn open_link_socket(core: &mut Core, pid: ProtoId, link: &Link) -> SkResult<SockId> {
    let mut par = control_socket(SkType::Udp, link.local);
    // RFC 6720 2.2
    par.ttl = Some(1);
    par.iface = Some(link.iface.clone());
    let sk = hello_socket(core, pid, par)?;
    let joined = core.sk_setup_multicast(sk).and_then(|()| core.sk_join_group(sk, ALL_ROUTERS.into()));
    joined.inspect_err(|_| core.sk_close(sk)).map(|()| sk)
}
fn open_targeted_socket(core: &mut Core, pid: ProtoId, transport: Ip4) -> SkResult<SockId> {
    hello_socket(core, pid, control_socket(SkType::Udp, transport))
}

/// All instances, which share the port.
fn instances(core: &Core) -> Vec<ProtoId> {
    core.protos_iter().filter(|p| p.class.id == ProtoClassId::Ldp).map(|p| p.id).collect()
}
fn open_listener(core: &mut Core, addr: Ip4) -> SkResult<SockId> {
    if let Some(l) = core.shared_state::<Listeners>().0.iter_mut().find(|l| l.addr == addr) {
        l.users += 1;
        return Ok(l.sk);
    }
    let mut par = control_socket(SkType::TcpPassive, addr);
    par.sport = LDP_PORT;
    par.rbsize = BUFFER;
    par.hooks.accept = Some(Rc::new(move |core, _, sk| incoming(core, addr, sk)));
    par.hooks.err = Some(Rc::new(|_, _, errno| {
        log_err!("LDP: Error on listening socket: {}", strerror(errno));
    }));
    let sk = core.sk_open(Owner::Core, par)?;
    core.shared_state::<Listeners>().0.push(Listener { addr, sk, users: 1 });
    Ok(sk)
}
fn close_listener(core: &mut Core, addr: Ip4) {
    let list = &mut core.shared_state::<Listeners>().0;
    let Some(i) = list.iter().position(|l| l.addr == addr) else { return };
    list[i].users -= 1;
    if list[i].users == 0 {
        let l = list.remove(i);
        core.sk_close(l.sk);
    }
}
/// Somebody has connected to an address of ours.
fn incoming(core: &mut Core, addr: Ip4, sk: SockId) {
    let remote = core.socks[sk].par.daddr;
    let mut candidates = instances(core);
    candidates.retain(|p| {
        let is_open = |p: &Ldp| p.is_listening && p.transport == addr;
        core.protos[*p].state == PState::Up && core.proto_ref::<Ldp>(*p).is_some_and(is_open)
    });
    let knows =
        |p: &&ProtoId| core.proto_ref::<Ldp>(**p).is_some_and(|p| p.peers_at(remote).next().is_some());
    let target = candidates.iter().find(knows).or(candidates.first()).copied();
    if target.and_then(|p| core.with_proto(p, |p: &mut Ldp, core| p.accept(core, sk, remote))).is_none() {
        core.sk_close(sk);
    }
}

/// Connections.
impl Ldp {
    fn listener(&self, core: &mut Core) -> Option<SockId> {
        let list = &core.shared_state::<Listeners>().0;
        list.iter().find(|l| self.is_listening && l.addr == self.transport).map(|l| l.sk)
    }
    /// Neighbors with this address. There is just one, unless somebody pretends to be another one.
    fn peers_at(&self, transport: IpAddr) -> impl Iterator<Item = (u32, &Peer)> {
        let has_address = move |p: &(&u32, &Peer)| p.1.transport == transport;
        self.peers.iter().filter(has_address).map(|(router, p)| (*router, p))
    }

    /// A neighbor was found, has another transport address, or is gone.
    pub(crate) fn neighbor_changed(&mut self, core: &mut Core, router: u32, transport: Option<IpAddr>) {
        let way = transport.and_then(|a| self.way(core, a)).cloned();
        let new = transport.map(|transport| Peer { transport, way, ..Peer::default() });
        let old = match new {
            Some(p) => self.peers.insert(router, p),
            None => self.peers.remove(&router),
        };
        for a in old.map(|p| p.transport).into_iter().chain(transport) {
            // Somebody who invents routers does not cause searches among them.
            if self.keys.contains_key(&a) || *self.conf().auth(router, a) != TcpAuth::None {
                self.update_key(core, a);
            }
        }
    }
    /// The key for connections with an address. Several routers are there when a neighbor has got another router
    /// ID, or when somebody pretends to be it: the present key stays as long as one of them needs it.
    fn wanted_key(&self, a: IpAddr) -> &TcpAuth {
        let of_peers = || self.peers_at(a).map(|(router, _)| self.conf().auth(router, a));
        let present = self.keys.get(&a).and_then(|present| of_peers().find(|k| *k == present));
        present.or_else(|| of_peers().find(|k| **k != TcpAuth::None)).unwrap_or(&TcpAuth::None)
    }
    /// Give the listening socket the key which connections with an address need now. Those which are open have to
    /// be made again with it, unless just one of several keys has changed.
    fn update_key(&mut self, core: &mut Core, a: IpAddr) {
        let listener = self.listener(core);
        let new = self.wanted_key(a).clone();
        let old = self.keys.get(&a).cloned().unwrap_or_default();
        if new == old {
            return;
        }
        let with_address = self.conns.iter().filter(|(_, c)| c.remote == a);
        let open: Vec<_> = with_address.map(|(id, c)| (*id, c.sk)).collect();
        if let (TcpAuth::Ao(o), TcpAuth::Ao(n)) = (&old, &new) {
            let listener = listener.map(|sk| (sk, false)).into_iter();
            let mut sockets = listener.chain(open.iter().map(|(_, sk)| (*sk, true)));
            if keys::can_replace(&old, &new)
                && sockets.all(|(sk, is_open)| keys::replace(core, sk, a, o, n, is_open).is_ok())
            {
                self.keys.insert(a, new);
                return;
            }
        }
        self.keys.remove(&a);
        if let Some(sk) = listener {
            [&old, &new].into_iter().for_each(|k| keys::remove(core, sk, a, k));
        }
        self.peers.values_mut().filter(|p| p.transport == a).for_each(|p| p.attempts = 0);
        let has_key = new != TcpAuth::None;
        if has_key {
            self.install_key(core, listener, a, new);
        }
        for (id, _) in open {
            match self.speaker.router_of(id) {
                Some(router) => self.speaker.restart_session(core.now(), router),
                None if has_key => self.lost(core, id, "there is no key".into()),
                None => {}
            }
        }
    }
    fn install_key(&mut self, core: &mut Core, listener: Option<SockId>, a: IpAddr, key: TcpAuth) {
        match listener.map_or(Ok(()), |sk| keys::install(core, sk, a, &key)) {
            Ok(()) => drop(self.keys.insert(a, key)),
            Err(e) => log_err!("{}: Cannot set keys for neighbor {a}: {e}", self.name(core)),
        }
    }
    /// The configuration of any neighbor may have changed.
    pub(crate) fn update_keys(&mut self, core: &mut Core) {
        let addresses = self.peers.values().map(|p| p.transport).chain(self.keys.keys().copied());
        for a in addresses.collect::<BTreeSet<_>>() {
            self.update_key(core, a);
        }
    }

    pub(crate) fn connect(&mut self, core: &mut Core, conn: ConnId, router: u32, to: IpAddr, by_ttl: bool) {
        if !self.has_way(core, to) {
            return self.lost(core, conn, no_route(to));
        }
        trace!(core, self.id, D_EVENTS, "Connecting to {to}");
        match self.open_connection(core, router, to, by_ttl, self.conn_hooks(conn)) {
            Ok(sk) => {
                let router = Some(router);
                let c = Connection { sk, remote: to, router, is_opening: true, by_ttl, test: Test::None };
                self.conns.insert(conn, c);
            }
            Err(e) => self.lost(core, conn, e.to_string()),
        }
    }
    fn open_connection(
        &mut self,
        core: &mut Core,
        router: u32,
        to: IpAddr,
        by_ttl: bool,
        hooks: SockHooks,
    ) -> SkResult<SockId> {
        let mut par = control_socket(SkType::TcpActive, self.transport);
        (par.daddr, par.dport) = (to, LDP_PORT);
        (par.rbsize, par.fast_rx) = (BUFFER, true);
        par.min_ttl = by_ttl.then_some(MIN_TTL);
        par.hooks = hooks;
        let attempts = self.peers.get_mut(&router).map(|p| &mut p.attempts);
        let attempt = attempts.map_or(0, |n| std::mem::replace(n, *n + 1));
        keys::for_connecting(self.conf().auth(router, to), attempt).apply(&mut par);
        core.sk_open(Owner::Proto(self.id), par)
    }
    /// `None` when the connection has to be closed.
    fn accept(&mut self, core: &mut Core, sk: SockId, remote: IpAddr) -> Option<()> {
        // The kernel refuses connections without the key, but it has to have the key for that.
        let key = self.wanted_key(remote).clone();
        let has_key = match &key {
            TcpAuth::None => true,
            TcpAuth::Md5(_) => self.keys.get(&remote) == Some(&key),
            TcpAuth::Ao(_) => keys::has_ao(core, sk),
        };
        if !has_key {
            self.log_limited(core, Level::Remote, format_args!("Connection from {remote} has no key"));
            return None;
        }
        let Some(conn) = self.speaker.accept(core.now(), remote) else {
            let text = format_args!("Too many connections, that from {remote} is refused");
            self.log_limited(core, Level::Remote, text);
            return None;
        };
        trace!(core, self.id, D_EVENTS, "Connection from {remote}");
        keys::prefer_best(core, sk, &key);
        core.sk_set_owner(sk, Owner::Proto(self.id));
        core.sk_set_hooks(sk, self.conn_hooks(conn));
        if let Some(s) = core.socks.get_mut(sk) {
            s.par.fast_rx = true;
        }
        let c = Connection { sk, remote, router: None, is_opening: false, by_ttl: false, test: Test::None };
        self.conns.insert(conn, c);
        self.wake(core);
        Some(())
    }
    fn conn_hooks(&self, conn: ConnId) -> SockHooks {
        let id = self.id;
        SockHooks {
            rx: proto_rx(id, move |p: &mut Ldp, core, _, data, _| p.receive(core, conn, data)),
            tx: proto_tx(id, move |p: &mut Ldp, core, _| p.can_send(core, conn)),
            err: proto_err(id, move |p: &mut Ldp, core, _, errno| {
                let why = if errno == 0 { "closed by the neighbor".into() } else { strerror(errno) };
                p.lost(core, conn, why)
            }),
            accept: None,
        }
    }
    fn receive(&mut self, core: &mut Core, conn: ConnId, data: &[u8]) -> usize {
        let used = self.speaker.receive(core.now(), conn, data);
        if let Some(c) = self.conns.get(&conn) {
            trace::pdus(core, self.id, "Received from", c.remote, &data[..used]);
        }
        self.wake(core);
        used
    }
    /// The connection is established, or everything was sent.
    fn can_send(&mut self, core: &mut Core, conn: ConnId) {
        let Some(c) = self.conns.get_mut(&conn) else { return };
        if std::mem::take(&mut c.is_opening) {
            let (sk, router, remote) = (c.sk, c.router.unwrap_or(0), c.remote);
            keys::prefer_best(core, sk, self.conf().auth(router, remote));
            self.speaker.connected(core.now(), conn);
        } else {
            self.writers.push(conn);
        }
        self.wake(core);
    }
    pub(crate) fn transmit(&mut self, core: &mut Core, conn: ConnId) {
        let Some((sk, remote)) = self.conns.get(&conn).map(|c| (c.sk, c.remote)) else { return };
        loop {
            let data = self.speaker.transmit(core.now(), conn);
            if data.is_empty() {
                return;
            }
            trace::pdus(core, self.id, "Sending to", remote, &data);
            // The hooks `tx` and `err` continue otherwise.
            if core.sk_send(sk, &data) != SkSend::Done {
                return;
            }
        }
    }
    pub(crate) fn protect_by_ttl(&mut self, core: &mut Core, conn: ConnId) {
        let Some(sk) = self.conns.get(&conn).map(|c| c.sk) else { return };
        if let Err(e) = core.sk_set_min_ttl(sk, MIN_TTL) {
            sk_log_error(self.name(core), &e);
        }
    }

    /// A neighbor which was restarted, but could not tell us, does not know our connection. Its system says so in vain,
    /// because of TTL security, and the KeepAlive timer needs minutes. So another connection is tried when nothing answers
    /// to our data. When there is an answer to it, but still none to what TCP repeats after that, the session has ended.
    ///
    /// Otherwise the way is broken in one direction, and the session waits for the IGP, as the labels may be in use on
    /// other links. Where the neighbor connects, nothing is needed: it does so after a restart.
    pub(crate) fn check_connections(&mut self, core: &mut Core) {
        let now = core.now();
        for conn in self.conns.keys().copied().collect::<Vec<_>>() {
            let opened_by_us = |c: &&Connection| c.router.is_some() && !c.is_opening;
            let Some(c) = self.conns.get(&conn).filter(opened_by_us) else { continue };
            let unanswered = core.sk_unanswered(c.sk).ok().filter(|u| u.repetitions >= REPETITIONS);
            match (unanswered, &c.test) {
                (Some(u), Test::Passed(t)) => {
                    if now - u.age > *t && u.age >= ANSWER_TIME {
                        self.speaker.stop_because(now, conn, Cause::Silent);
                    }
                }
                (Some(_), _) => self.begin_test(core, conn),
                (None, _) => self.set_test(core, conn, Test::None),
            }
        }
    }
    fn begin_test(&mut self, core: &mut Core, conn: ConnId) {
        let Some((router, remote, by_ttl)) =
            self.conns.get(&conn).and_then(|c| Some((c.router?, c.remote, c.by_ttl)))
        else {
            return;
        };
        trace!(core, self.id, D_EVENTS, "No answer from {remote}, trying another connection");
        let id = self.id;
        let hooks = SockHooks {
            tx: proto_tx(id, move |p: &mut Ldp, core, _| p.set_test(core, conn, Test::Passed(core.now()))),
            err: proto_err(id, move |p: &mut Ldp, core, _, _| p.set_test(core, conn, Test::None)),
            ..SockHooks::default()
        };
        let opened =
            self.has_way(core, remote).then(|| self.open_connection(core, router, remote, by_ttl, hooks));
        let test = opened.and_then(Result::ok).map_or(Test::None, Test::Open);
        self.set_test(core, conn, test);
    }
    fn set_test(&mut self, core: &mut Core, conn: ConnId, test: Test) {
        let old = self.conns.get_mut(&conn).map(|c| std::mem::replace(&mut c.test, test));
        if let Some(Test::Open(sk)) = old {
            core.sk_close(sk);
        }
    }
    fn forget_connection(&mut self, core: &mut Core, conn: ConnId) -> Option<Connection> {
        self.set_test(core, conn, Test::None);
        self.conns.remove(&conn)
    }

    /// The connection is gone, or there was none.
    pub(crate) fn lost(&mut self, core: &mut Core, conn: ConnId, why: String) {
        if let Some(c) = self.forget_connection(core, conn) {
            core.sk_close(c.sk);
        }
        let router = self.speaker.router_of(conn);
        if let Some(p) = router.and_then(|r| self.peers.get_mut(&r)) {
            p.trouble = Some(why);
        }
        self.speaker.closed(core.now(), conn);
        self.wake(core);
    }
    /// Close a connection after the last words.
    pub(crate) fn close(&mut self, core: &mut Core, conn: ConnId, last: &[u8]) {
        let Some(c) = self.forget_connection(core, conn) else { return };
        self.writers.retain(|w| *w != conn);
        if last.is_empty() {
            return core.sk_close(c.sk);
        }
        trace::pdus(core, self.id, "Sending to", c.remote, last);
        core.sk_send(c.sk, last);
        begin_farewell(core, c.sk);
    }
}

/// Connections of which only the last words are left, the oldest first. They are common to all instances and stay when one
/// goes down.
///
/// The neighbor has to hear the end: otherwise it keeps the session for minutes, and refuses another one when we connect.
/// Often there is no route just then, as the same failure has ended the session. TCP goes on trying, but not for a closed
/// socket to which the neighbor still sends something: the system forgets that one, and says so in vain because of TTL
/// security. So just our direction is closed, until the neighbor closes the other one.
#[derive(Default)]
struct Farewells(VecDeque<Farewell>);
struct Farewell {
    sk: SockId,
    timer: TimerId,
}
/// So long at most, as the IGP may need its time to find a way, and so many, as strangers get last words, too.
const FAREWELL_TIME: Btime = Btime::secs(60);
const MAX_FAREWELLS: usize = 256;

fn begin_farewell(core: &mut Core, sk: SockId) {
    if !core.sk_can_send(sk) {
        return core.sk_close(sk);
    }
    core.sk_set_owner(sk, Owner::Core);
    core.sk_set_hooks(
        sk,
        SockHooks {
            rx: Some(Rc::new(|_, _, data, _| data.len())),
            tx: Some(Rc::new(end_our_direction)),
            // It is also called when the neighbor closes the connection.
            err: Some(Rc::new(|core, sk, _| end_farewell(core, sk))),
            accept: None,
        },
    );
    core.sk_pause_rx(sk, false);
    let end = Rc::new(move |core: &mut Core| end_farewell(core, sk));
    let timer = core.timer_new(Owner::Core, Btime::ZERO, Btime::ZERO, end);
    core.timer_start(timer, FAREWELL_TIME);
    let list = &mut core.shared_state::<Farewells>().0;
    list.push_back(Farewell { sk, timer });
    let oldest = list.front().filter(|_| list.len() > MAX_FAREWELLS).map(|f| f.sk);
    if let Some(oldest) = oldest {
        end_farewell(core, oldest);
    }
    if core.sk_tx_buffer_empty(sk) {
        end_our_direction(core, sk);
    }
}
fn end_our_direction(core: &mut Core, sk: SockId) {
    if core.sk_shutdown(sk).is_err() {
        end_farewell(core, sk);
    }
}
fn end_farewell(core: &mut Core, sk: SockId) {
    let list = &mut core.shared_state::<Farewells>().0;
    if let Some(f) = list.iter().position(|f| f.sk == sk).and_then(|i| list.remove(i)) {
        core.timer_free(f.timer);
    }
    core.sk_close(sk);
}
/// There are other routes or interfaces, so neighbors may be reachable now.
fn repeat_farewells(core: &mut Core) {
    let list: Vec<_> = core.shared_state::<Farewells>().0.iter().map(|f| f.sk).collect();
    for sk in list {
        // What the neighbor has refused is noticed by the hooks.
        let _ = core.sk_push(sk);
    }
}
