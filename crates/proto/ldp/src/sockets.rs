//! Sockets: one for Hellos on each interface, one for Hellos to single addresses, and TCP connections.
//!
//! Several instances may use the port of LDP. The listening socket for an address is common to
//! all of them, and a connection goes to the instance which knows the neighbor. Hellos to an address of ours
//! come to any of the sockets, so they are shown to all instances.

use crate::config::{IfaceConfig, LdpConfig};
use crate::discovery::{Arrival, Place};
use crate::keys;
use crate::options::ConnId;
use crate::packet::LDP_PORT;
use crate::proto::{Ldp, Peer};
use crate::routes::is_in_vrf;
use crate::trace;
use bird_core::conf::TcpAuth;
use bird_core::lib::ip::RouterId;
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_core::sys::strerror;
use std::cell::Cell;
use std::collections::BTreeMap;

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
/// The last words of a session wait so long for a neighbor which does not read.
const LINGER: Btime = Btime::secs(5);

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
}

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
    fn wanted_links(&self, core: &Core) -> BTreeMap<u32, Link> {
        let wanted = |i: &Rc<Iface>| {
            let is_usable = i.has(IfFlags::UP | IfFlags::LINK_UP)
                && !i.has(IfFlags::LOOPBACK)
                && !i.has(IfFlags::IGNORE)
                && !is_in_vrf(i);
            let local = i.addr4.borrow().as_ref().filter(|_| is_usable)?.ip.to_ip4();
            let cf = iface_patt_find(&self.conf().ifaces, i, None)?.clone();
            Some((i.index.get(), Link { iface: i.clone(), cf, local, sk: None }))
        };
        core.ifaces.list.iter().filter_map(wanted).collect()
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
            self.speaker.set_interface(now, index, None);
        }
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
            if self.is_listening {
                self.install_all_keys(core);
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
        self.conns.drain().for_each(|(_, c)| core.sk_close(c.sk));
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
    fn receive_hello(&mut self, core: &mut Core, data: &[u8], info: &RxInfo) {
        if core.protos[self.id].state != PState::Up || info.truncated {
            return;
        }
        let is_multicast = info.laddr.is_multicast();
        let arrival = Arrival { iface: info.lifindex, from: info.faddr, is_multicast };
        trace::pdus(core, self.id, "Received from", info.faddr, data);
        if let Err(why) = self.speaker.receive_hello(core.now(), &arrival, data) {
            trace!(core, self.id, D_PACKETS, "Hello from {} is ignored: {why}", info.faddr);
        }
        self.wake(core);
    }
    fn socket_error(&mut self, core: &Core, errno: i32) {
        self.log_limited(core, Level::Err, format_args!("Error on socket for Hellos: {}", strerror(errno)));
    }
    /// Is there a route to the address in the table of the IGP, or a common link? Otherwise packets would
    /// go to a default gateway which has nothing to do with this network.
    pub(crate) fn has_way(&self, core: &Core, a: IpAddr) -> bool {
        let table = &core.tables[core.channels[self.channels.igp].table];
        let route = table.route(&NetAddr::host(a)).and_then(|n| n.best());
        route.is_some_and(|r| r.attrs.is_reachable())
            || core.neigh_lookup(self.id, a, None, NeighFlags::empty()).is_some()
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
            for p in targets {
                core.with_proto(p, |p: &mut Ldp, core| p.receive_hello(core, data, info));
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
        let listener = self.listener(core);
        if let Some(old) = self.peers.remove(&router) {
            if let Some(sk) = listener.filter(|_| old.has_keys) {
                keys::remove(core, sk, old.transport, self.conf().auth(router, old.transport));
            }
        }
        let Some(transport) = transport else { return };
        let peer =
            Peer { transport, up_since: None, has_keys: false, failures: 0, trouble: None, logged: None };
        self.peers.insert(router, peer);
        self.install_keys(core, router);
        if *self.conf().auth(router, transport) != TcpAuth::None {
            // They were made without the key, before we knew that there has to be one.
            let is_open = |c: &Connection| c.router.is_none() && c.remote == transport;
            let open: Vec<_> = self.conns.iter().filter(|(_, c)| is_open(c)).map(|(id, _)| *id).collect();
            for id in open {
                self.lost(core, id, "there is no key".into());
            }
        }
    }
    fn install_all_keys(&mut self, core: &mut Core) {
        for router in self.peers.keys().copied().collect::<Vec<_>>() {
            self.install_keys(core, router);
        }
    }
    fn install_keys(&mut self, core: &mut Core, router: u32) {
        let Some(sk) = self.listener(core) else { return };
        let cf = self.cf.clone();
        let Some(p) = self.peers.get_mut(&router) else { return };
        let r = keys::install(core, sk, p.transport, cf.spec::<LdpConfig>().auth(router, p.transport));
        p.has_keys = r.is_ok();
        if let Err(e) = r {
            let name = &core.protos[self.id].name;
            log_err!("{name}: Cannot set keys for neighbor {}: {e}", RouterId(router));
        }
    }
    /// Use keys and TTL security of a new configuration, which is set already. A session goes on when just one of
    /// several keys has changed.
    pub(crate) fn update_keys(&mut self, core: &mut Core, old: &LdpConfig) {
        let cf = self.cf.clone();
        let new = cf.spec::<LdpConfig>();
        let listener = self.listener(core);
        for (router, transport) in self.peers.iter().map(|(r, p)| (*r, p.transport)).collect::<Vec<_>>() {
            let (before, after) = (old.auth(router, transport), new.auth(router, transport));
            let ttl_security = |cf: &LdpConfig| cf.neighbors.get(&router).is_none_or(|n| n.ttl_security);
            let mut is_lost = ttl_security(old) != ttl_security(new);
            if before != after {
                let conn = self.conns.values().find(|c| c.remote == transport).map(|c| c.sk);
                let has_new_keys = match (before, after) {
                    (TcpAuth::Ao(o), TcpAuth::Ao(n)) if keys::can_replace(before, after) => {
                        let mut sockets =
                            listener.map(|sk| (sk, false)).into_iter().chain(conn.map(|sk| (sk, true)));
                        sockets.all(|(sk, is_open)| keys::replace(core, sk, transport, o, n, is_open).is_ok())
                    }
                    _ => false,
                };
                if !has_new_keys {
                    if let Some(sk) = listener {
                        keys::remove(core, sk, transport, before);
                        keys::remove(core, sk, transport, after);
                    }
                    self.install_keys(core, router);
                    is_lost = true;
                }
            }
            if is_lost {
                self.speaker.restart_session(core.now(), router);
            }
        }
    }

    pub(crate) fn connect(&mut self, core: &mut Core, conn: ConnId, router: u32, to: IpAddr) {
        if !self.has_way(core, to) {
            return self.lost(core, conn, format!("no route to {to}"));
        }
        let mut par = control_socket(SkType::TcpActive, self.transport);
        (par.daddr, par.dport) = (to, LDP_PORT);
        (par.rbsize, par.fast_rx) = (BUFFER, true);
        par.hooks = self.conn_hooks(conn);
        let failures = self.peers.get(&router).map_or(0, |p| p.failures);
        keys::for_connecting(self.conf().auth(router, to), failures).apply(&mut par);
        trace!(core, self.id, D_EVENTS, "Connecting to {to}");
        match core.sk_open(Owner::Proto(self.id), par) {
            Ok(sk) => {
                let c = Connection { sk, remote: to, router: Some(router), is_opening: true };
                self.conns.insert(conn, c);
            }
            Err(e) => self.lost(core, conn, e.to_string()),
        }
    }
    /// `None` when the connection has to be closed.
    fn accept(&mut self, core: &mut Core, sk: SockId, remote: IpAddr) -> Option<()> {
        // The kernel refuses connections without the key, but it has to have the key for that.
        let has_key = |(router, p): (u32, &Peer)| match self.conf().auth(router, remote) {
            TcpAuth::None => true,
            TcpAuth::Md5(_) => p.has_keys,
            TcpAuth::Ao(_) => keys::has_ao(core, sk),
        };
        if !self.peers_at(remote).all(has_key) {
            self.log_limited(core, Level::Remote, format_args!("Connection from {remote} has no key"));
            return None;
        }
        let Some(conn) = self.speaker.accept(core.now(), remote) else {
            let text = format_args!("Too many connections, that from {remote} is refused");
            self.log_limited(core, Level::Remote, text);
            return None;
        };
        trace!(core, self.id, D_EVENTS, "Connection from {remote}");
        if let Some((router, _)) = self.peers_at(remote).next() {
            keys::prefer_best(core, sk, self.conf().auth(router, remote));
        }
        core.sk_set_owner(sk, Owner::Proto(self.id));
        core.sk_set_hooks(sk, self.conn_hooks(conn));
        if let Some(s) = core.socks.get_mut(sk) {
            s.par.fast_rx = true;
        }
        self.conns.insert(conn, Connection { sk, remote, router: None, is_opening: false });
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

    /// The connection is gone, or there was none.
    fn lost(&mut self, core: &mut Core, conn: ConnId, why: String) {
        let c = self.conns.remove(&conn);
        if let Some(c) = &c {
            core.sk_close(c.sk);
        }
        let router = self.speaker.router_of(conn);
        if let Some(p) = router.and_then(|r| self.peers.get_mut(&r)) {
            p.failures += usize::from(c.is_some_and(|c| c.is_opening));
            p.trouble = Some(why);
        }
        self.speaker.closed(core.now(), conn);
        self.wake(core);
    }
    /// Close a connection after the last words.
    pub(crate) fn close(&mut self, core: &mut Core, conn: ConnId, last: &[u8]) {
        let Some(c) = self.conns.remove(&conn) else { return };
        self.writers.retain(|w| *w != conn);
        if !last.is_empty() {
            trace::pdus(core, self.id, "Sending to", c.remote, last);
            core.sk_send(c.sk, last);
        }
        close_later(core, c.sk);
    }
}

/// Close a socket when it has sent everything, but do not wait for ever.
fn close_later(core: &mut Core, sk: SockId) {
    if core.sk_tx_buffer_empty(sk) || !core.sk_can_send(sk) {
        return core.sk_close(sk);
    }
    let close = |core: &mut Core, sk: SockId| core.sk_close(sk);
    core.sk_set_owner(sk, Owner::Core);
    core.sk_set_hooks(
        sk,
        SockHooks {
            tx: Some(Rc::new(close)),
            err: Some(Rc::new(move |core, sk, _| close(core, sk))),
            ..SockHooks::default()
        },
    );
    let own = Rc::new(Cell::new(TimerId::NONE));
    let id = own.clone();
    let timer = core.timer_new(
        Owner::Core,
        Btime::ZERO,
        Btime::ZERO,
        Rc::new(move |core| {
            core.sk_close(sk);
            core.timer_free(id.get());
        }),
    );
    own.set(timer);
    core.timer_start(timer, LINGER);
}
