//! Sockets of all hosts of a simulated network, as the system would have them. Daemons use them
//! through [`TestNet`]; packets are passed to and from the network by [`Sockets::take_sent`] and
//! [`Sockets::deliver`]. Connections are in [`super::stream`].

use super::stream::Segment;
use super::NodeId;
use bird_core::lib::{Ip4, Ip6, IpAddr};
use bird_core::sock::{Af, RxInfo, SkError, SkFlags, SkResult};
use bird_core::Core;
use bird_sys::poll::hung_up;
use bird_sys::sock::{Endpoint, Opened, SockKind, SockSpec};
use bird_sys::test_net::TestNet;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::rc::Rc;

/// Datagrams waiting for a daemon. More of them are lost.
const MAX_WAITING: usize = 1000;
/// Type and length of the option of IPv4 (RFC 2113 2.1)
const ROUTER_ALERT: [u8; 2] = [148, 4];
/// Ports for sockets which did not ask for any
const FIRST_PORT: u16 = 32768;

#[derive(Clone, Debug)]
pub(super) struct Packet {
    /// Zero when the source was not chosen yet
    pub from: IpAddr,
    pub to: IpAddr,
    pub ttl: u8,
    /// Interface it has to leave by, zero when tables decide
    pub iface: u32,
    /// Neighbor on the interface to which it goes, whatever its destination is
    pub next_hop: Option<IpAddr>,
    /// Routers on the way look at it: it has the option router alert.
    pub has_alert: bool,
    /// From the outer one
    pub labels: Vec<u32>,
    pub body: Body,
}
#[derive(Clone, Debug)]
pub(super) enum Body {
    Udp {
        sport: u16,
        dport: u16,
        data: Rc<[u8]>,
    },
    /// For raw sockets
    Ip {
        protocol: u8,
        data: Rc<[u8]>,
    },
    Segment(Segment),
}

pub(super) type SocketId = u64;
pub(super) struct Socket {
    pub node: NodeId,
    kind: SockKind,
    af: Af,
    flags: SkFlags,
    /// Interface it is bound to, or zero
    pub iface: u32,
    pub local: Endpoint,
    /// Where it is connected to
    pub remote: Endpoint,
    pub ttl: u8,
    pub min_ttl: u8,
    multicast_ttl: u8,
    multicast_iface: u32,
    groups: Vec<(u32, IpAddr)>,
    /// The end of the pair which is not that of the daemon. It has data of a stream. For others, it
    /// says by an octet that something waits in the lists below.
    pub wire: UnixStream,
    datagrams: VecDeque<(Vec<u8>, RxInfo)>,
    accepted: VecDeque<OwnedFd>,
    /// Result of a connection attempt as errno, `None` before it is known
    pub result: Option<i32>,
    /// No connection uses it any more.
    is_over: bool,
}

/// Node, interface to which a raw socket is bound, and its protocol
pub(super) type Place = (NodeId, u32, u8);

#[derive(Default)]
struct State {
    running: NodeId,
    sockets: BTreeMap<SocketId, Socket>,
    /// Descriptors of daemons. A closed one stays here until another socket gets its number.
    by_fd: HashMap<RawFd, SocketId>,
    last_id: SocketId,
    last_port: u16,
    sent: Vec<(NodeId, Packet)>,
    /// Sockets which want to be connected
    connecting: Vec<SocketId>,
    addrs: HashMap<NodeId, Addrs>,
    /// The highest index of an interface
    last_iface: u32,
    /// Raw sockets without space, see [`Sockets::set_full`]
    full: BTreeSet<Place>,
}
/// Addresses of a node and the state of its interfaces which they belong to
#[derive(Default)]
struct Addrs {
    generation: u64,
    list: Vec<IpAddr>,
}

pub(super) struct Sockets(RefCell<State>);

/// Two connected local sockets which do not block
fn pair() -> io::Result<(OwnedFd, UnixStream)> {
    let (a, b) = UnixStream::pair()?;
    a.set_nonblocking(true)?;
    b.set_nonblocking(true)?;
    Ok((a.into(), b))
}
fn os_error(errno: i32) -> io::Error {
    io::Error::from_raw_os_error(errno)
}

impl Socket {
    /// Has the daemon closed it?
    pub fn is_closed(&self) -> bool {
        hung_up(self.wire.as_raw_fd())
    }
    fn place(&self) -> Option<Place> {
        match self.kind {
            SockKind::Ip(protocol) => Some((self.node, self.iface, protocol)),
            _ => None,
        }
    }
    fn is_bound_to(&self, iface: u32) -> bool {
        self.iface == 0 || self.iface == iface
    }
    fn has_local(&self, a: IpAddr) -> bool {
        self.local.addr.is_zero2() || self.local.addr == a
    }
    /// Would the system give the packet to this socket?
    fn wants(&self, iface: u32, p: &Packet) -> bool {
        let fits = match (&p.body, self.kind) {
            (Body::Udp { sport, dport, .. }, SockKind::Udp) => {
                let is_peer = !self.flags.contains(SkFlags::CONNECT)
                    || (self.remote.addr, self.remote.port) == (p.from, *sport);
                self.local.port == *dport && is_peer
            }
            (Body::Ip { protocol, .. }, SockKind::Ip(own)) => *protocol == own,
            _ => false,
        };
        let is_member = !p.to.is_multicast() || self.groups.contains(&(iface, p.to));
        fits && is_member && self.is_bound_to(iface) && self.has_local(p.to) && self.af.accepts(p.to)
    }
    /// The same for a packet with the option router alert, which is for somebody else
    fn wants_alert(&self, iface: u32, p: &Packet) -> bool {
        let is_for = |protocol| self.kind == SockKind::Ip(protocol);
        self.flags.contains(SkFlags::ROUTER_ALERT)
            && matches!(&p.body, Body::Ip { protocol, .. } if is_for(*protocol))
            && self.is_bound_to(iface)
    }
    /// Tell the daemon that a list is not empty any more.
    fn signal(&mut self, was_empty: bool) {
        if was_empty {
            // Nobody reads it when the socket has just been closed.
            let _ = self.wire.write(&[0]);
        }
    }
    fn put(&mut self, iface: u32, p: &Packet) {
        let (data, fport) = match &p.body {
            Body::Udp { sport, data, .. } => (data.to_vec(), *sport),
            Body::Ip { protocol, data } if self.af == Af::Ip4 => (with_header(p, *protocol, data), 0),
            Body::Ip { data, .. } => (data.to_vec(), 0),
            Body::Segment(_) => return,
        };
        if self.datagrams.len() >= MAX_WAITING {
            return;
        }
        let wants = |f| self.flags.contains(f);
        let info = RxInfo {
            faddr: p.from,
            fport,
            laddr: if wants(SkFlags::LADDR_RX) { p.to } else { IpAddr::NONE },
            lifindex: if wants(SkFlags::LADDR_RX) { iface } else { 0 },
            ttl: if wants(SkFlags::TTL_RX) { p.ttl.into() } else { -1 },
            truncated: false,
        };
        let was_empty = self.datagrams.is_empty();
        self.datagrams.push_back((data, info));
        self.signal(was_empty);
    }
}

/// A packet which has a header of its own. Those in several parts are not simulated.
fn whole_packet(octets: &[u8], iface: u32, next_hop: IpAddr) -> Option<Packet> {
    let ip4 = |at: usize| Some(Ip4::from_bytes(*octets.get(at..)?.first_chunk()?).into());
    let is_part = octets.get(6..8)? != [0, 0];
    let length = usize::from(octets[0] & 15) * 4;
    let data = octets.get(length..).filter(|_| !is_part)?;
    Some(Packet {
        from: ip4(12)?,
        to: ip4(16)?,
        ttl: octets[8],
        iface,
        next_hop: Some(next_hop),
        has_alert: octets.get(20..length)?.starts_with(&ROUTER_ALERT),
        labels: vec![],
        body: Body::Ip { protocol: octets[9], data: data.into() },
    })
}

/// Raw sockets for IPv4 get packets with their headers.
fn with_header(p: &Packet, protocol: u8, data: &[u8]) -> Vec<u8> {
    let length = ((20 + data.len()) as u16).to_be_bytes();
    let mut packet = vec![0x45, 0, length[0], length[1], 0, 0, 0, 0, p.ttl, protocol, 0, 0];
    packet.extend(p.from.to_ip4().octets());
    packet.extend(p.to.to_ip4().octets());
    packet.extend(data);
    packet
}

impl State {
    fn by_fd(&mut self, fd: BorrowedFd<'_>) -> io::Result<&mut Socket> {
        let id = self.by_fd.get(&fd.as_raw_fd());
        id.and_then(|id| self.sockets.get_mut(id)).ok_or_else(|| os_error(libc::EBADF))
    }
    fn add(&mut self, s: Socket, fd: &OwnedFd) -> SocketId {
        self.last_id += 1;
        // Its number may have been that of a closed one, whose last data are perhaps on the way.
        if let Some(old) = self.by_fd.insert(fd.as_raw_fd(), self.last_id) {
            let is_stream = |s: &Socket| matches!(s.kind, SockKind::Tcp | SockKind::TcpActive);
            if self.sockets.get(&old).is_some_and(|s| s.is_over || !is_stream(s)) {
                self.sockets.remove(&old);
            }
        }
        self.sockets.insert(self.last_id, s);
        self.last_id
    }
    fn has_addr(&self, a: IpAddr) -> bool {
        self.addrs.get(&self.running).is_some_and(|l| l.list.contains(&a))
    }
    fn free_port(&mut self) -> u16 {
        self.last_port = if self.last_port < FIRST_PORT { FIRST_PORT } else { self.last_port + 1 };
        self.last_port
    }
    /// Address and port of a new socket
    fn bind(&mut self, spec: &SockSpec) -> SkResult<Endpoint> {
        let is_bound = !spec.kind.is_datagram() || spec.flags.contains(SkFlags::BIND);
        let addr = if is_bound { spec.saddr } else { IpAddr::NONE };
        let is_free = spec.flags.contains(SkFlags::FREEBIND);
        if !addr.is_zero2() && !is_free && !self.has_addr(addr) {
            return Err(SkError { what: "bind", errno: libc::EADDRNOTAVAIL });
        }
        let scope = spec.iface.as_ref().map_or(0, |i| i.index);
        let port = match spec.kind {
            SockKind::Ip(_) => 0,
            _ if spec.sport == 0 => self.free_port(),
            _ => spec.sport,
        };
        let is_same = |s: &Socket| {
            let is_near = s.local.addr == addr || s.local.addr.is_zero2() || addr.is_zero2();
            s.kind == SockKind::TcpPassive
                && (s.node, s.iface, s.local.port) == (self.running, scope, port)
                && is_near
                && !s.is_closed()
        };
        if spec.kind == SockKind::TcpPassive && self.sockets.values().any(is_same) {
            return Err(SkError { what: "bind", errno: libc::EADDRINUSE });
        }
        Ok(Endpoint::new(addr, port, scope))
    }
}

impl Sockets {
    pub fn new(last_iface: u32) -> Sockets {
        Sockets(RefCell::new(State { last_iface, ..State::default() }))
    }
    pub fn set_last_iface(&self, index: u32) {
        self.0.borrow_mut().last_iface = index;
    }
    /// Raw sockets there have no space for more packets, or have it again.
    pub fn set_full(&self, place: Place, is_full: bool) {
        let mut state = self.0.borrow_mut();
        if is_full {
            state.full.insert(place);
        } else if state.full.remove(&place) {
            for s in state.sockets.values_mut().filter(|s| s.place() == Some(place)) {
                while matches!(s.wire.read(&mut [0; 4096]), Ok(1..)) {}
            }
        }
    }
    /// Sockets opened from now on belong to a node. They may be bound to its addresses.
    pub fn set_running(&self, node: NodeId, core: &Core) {
        let mut state = self.0.borrow_mut();
        state.running = node;
        let last_iface = state.last_iface;
        let known = state.addrs.entry(node).or_default();
        if known.generation != core.if_generation() {
            known.generation = core.if_generation();
            let ifaces = (0..=last_iface).filter_map(|i| core.if_find_by_index(i));
            known.list =
                ifaces.flat_map(|i| i.addrs.borrow().iter().map(|a| a.ip).collect::<Vec<_>>()).collect();
        }
    }
    /// Remove sockets of a node which has lost its power.
    pub fn forget(&self, node: NodeId) {
        let mut state = self.0.borrow_mut();
        state.sockets.retain(|_, s| s.node != node);
        state.addrs.remove(&node);
    }
    pub fn take_sent(&self) -> Vec<(NodeId, Packet)> {
        std::mem::take(&mut self.0.borrow_mut().sent)
    }
    pub fn take_connecting(&self) -> Vec<SocketId> {
        std::mem::take(&mut self.0.borrow_mut().connecting)
    }
    /// No connection uses this socket any more, but perhaps the daemon does.
    pub fn finish(&self, id: SocketId) {
        let mut state = self.0.borrow_mut();
        match state.sockets.get_mut(&id) {
            Some(s) if !s.is_closed() => s.is_over = true,
            _ => drop(state.sockets.remove(&id)),
        }
    }
    /// Work with a socket which is still there.
    pub fn with<R>(&self, id: SocketId, f: impl FnOnce(&mut Socket) -> R) -> Option<R> {
        self.0.borrow_mut().sockets.get_mut(&id).map(f)
    }

    /// Give a datagram to the sockets of a node which want it: one of UDP for an address of the node,
    /// otherwise all.
    pub fn deliver(&self, node: NodeId, iface: u32, p: &Packet) {
        let mut state = self.0.borrow_mut();
        let mut found: Vec<_> = state
            .sockets
            .values_mut()
            .filter(|s| s.node == node && s.wants(iface, p) && !s.is_closed())
            .collect();
        if matches!(p.body, Body::Udp { .. }) && !p.to.is_multicast() {
            let best = found.iter().map(|s| score(s)).max();
            found.retain(|s| Some(score(s)) == best);
            found.truncate(1);
        }
        found.into_iter().for_each(|s| s.put(iface, p));
    }
    /// Give a packet with the option router alert to those who want such packets for others. `false` when nobody
    /// does.
    pub fn deliver_alert(&self, node: NodeId, iface: u32, p: &Packet) -> bool {
        let mut state = self.0.borrow_mut();
        let sockets = state.sockets.values_mut().filter(|s| s.node == node && !s.is_closed());
        sockets.filter(|s| s.wants_alert(iface, p)).map(|s| s.put(iface, p)).count() > 0
    }
    /// Socket which waits for connections to this address
    pub fn listener(&self, node: NodeId, iface: u32, to: Endpoint) -> Option<SocketId> {
        let state = self.0.borrow();
        let is_it = |s: &Socket| {
            s.kind == SockKind::TcpPassive
                && (s.node, s.local.port) == (node, to.port)
                && s.is_bound_to(iface)
                && s.has_local(to.addr)
                && s.af.accepts(to.addr)
                && !s.is_closed()
        };
        state.sockets.iter().filter(|s| is_it(s.1)).max_by_key(|s| score(s.1)).map(|s| *s.0)
    }
    /// Make the socket of an accepted connection. `None` when nobody can accept it any more.
    pub fn accept_for(&self, listener: SocketId, local: Endpoint, remote: Endpoint) -> Option<SocketId> {
        let mut state = self.0.borrow_mut();
        let l = state.sockets.get(&listener).filter(|l| !l.is_closed())?;
        let (fd, wire) = pair().ok()?;
        let new = Socket {
            kind: SockKind::Tcp,
            local,
            remote,
            wire,
            groups: vec![],
            datagrams: VecDeque::new(),
            accepted: VecDeque::new(),
            result: Some(0),
            is_over: false,
            ..*l
        };
        let id = state.add(new, &fd);
        let l = state.sockets.get_mut(&listener)?;
        let was_empty = l.accepted.is_empty();
        l.accepted.push_back(fd);
        l.signal(was_empty);
        Some(id)
    }
}

/// Sockets bound to an address or an interface go before others.
fn score(s: &Socket) -> (bool, bool) {
    (s.iface != 0, !s.local.addr.is_zero2())
}

impl TestNet for Sockets {
    fn open(&self, spec: &mut SockSpec) -> SkResult<Opened> {
        if spec.kind == SockKind::Tcp
            || spec.password.is_some()
            || !spec.ao_keys.is_empty()
            || spec.vrf.is_some()
        {
            return Err(SkError { what: "not simulated", errno: libc::EINVAL });
        }
        if !spec.af.accepts(spec.saddr) || !spec.af.accepts(spec.daddr) {
            return Err(SkError { what: "socket", errno: libc::EAFNOSUPPORT });
        }
        if !spec.saddr.is_zero2() && !spec.flags.contains(SkFlags::BIND) {
            spec.flags |= SkFlags::PKTINFO;
        }
        let mut state = self.0.borrow_mut();
        let local = state.bind(spec)?;
        let (fd, wire) = pair().map_err(|e| SkError::io("socket", &e))?;
        let s = Socket {
            node: state.running,
            kind: spec.kind,
            af: spec.af,
            flags: spec.flags,
            iface: spec.iface.as_ref().map_or(0, |i| i.index),
            local,
            remote: spec.peer(),
            ttl: spec.ttl.unwrap_or(64),
            min_ttl: spec.min_ttl.unwrap_or(0),
            multicast_ttl: 1,
            multicast_iface: 0,
            groups: vec![],
            wire,
            datagrams: VecDeque::new(),
            accepted: VecDeque::new(),
            result: None,
            is_over: false,
        };
        let id = state.add(s, &fd);
        if spec.kind == SockKind::TcpActive {
            state.connecting.push(id);
        }
        Ok(Opened { fd, warnings: vec![] })
    }

    fn set_option(&self, fd: BorrowedFd<'_>, level: i32, option: i32, value: &[u8]) -> i32 {
        let mut state = self.0.borrow_mut();
        let Ok(s) = state.by_fd(fd) else { return libc::EBADF };
        let int = |at: usize| {
            value.get(at..at + 4).map_or(0, |v| i32::from_ne_bytes(v.try_into().unwrap_or_default()))
        };
        // Structures `ip_mreqn` and `ipv6_mreq`
        let group4 =
            || (int(8) as u32, value.first_chunk().map_or(IpAddr::NONE, |a| Ip4::from_bytes(*a).into()));
        let group6 =
            || (int(16) as u32, value.first_chunk().map_or(IpAddr::NONE, |a| Ip6::from_bytes(*a).into()));
        match (level, option) {
            (libc::SOL_IP, libc::IP_TTL) | (libc::SOL_IPV6, libc::IPV6_UNICAST_HOPS) => s.ttl = int(0) as u8,
            (libc::SOL_IP, libc::IP_MINTTL) | (libc::SOL_IPV6, libc::IPV6_MINHOPCOUNT) => {
                s.min_ttl = int(0) as u8
            }
            (libc::SOL_IP, libc::IP_MULTICAST_TTL) | (libc::SOL_IPV6, libc::IPV6_MULTICAST_HOPS) => {
                s.multicast_ttl = int(0) as u8;
            }
            (libc::SOL_IP, libc::IP_MULTICAST_IF) => s.multicast_iface = group4().0,
            (libc::SOL_IPV6, libc::IPV6_MULTICAST_IF) => s.multicast_iface = int(0) as u32,
            (libc::SOL_IP, libc::IP_ADD_MEMBERSHIP) => s.groups.push(group4()),
            (libc::SOL_IPV6, libc::IPV6_ADD_MEMBERSHIP) => s.groups.push(group6()),
            (libc::SOL_IP, libc::IP_DROP_MEMBERSHIP) => s.groups.retain(|g| *g != group4()),
            (libc::SOL_IPV6, libc::IPV6_DROP_MEMBERSHIP) => s.groups.retain(|g| *g != group6()),
            // Without a meaning here, or known from the beginning
            (libc::SOL_SOCKET, _)
            | (libc::IPPROTO_TCP, libc::TCP_NODELAY)
            | (libc::SOL_IP, libc::IP_PKTINFO | libc::IP_RECVTTL | libc::IP_TOS | libc::IP_MTU_DISCOVER)
            | (libc::SOL_IP, libc::IP_MULTICAST_LOOP | libc::IP_FREEBIND)
            | (libc::SOL_IPV6, libc::IPV6_RECVPKTINFO | libc::IPV6_RECVHOPLIMIT | libc::IPV6_TCLASS)
            | (libc::SOL_IPV6, libc::IPV6_MTU_DISCOVER | libc::IPV6_MULTICAST_LOOP | libc::IPV6_CHECKSUM)
            | (libc::SOL_ICMPV6, _) => {}
            _ => return libc::ENOPROTOOPT,
        }
        0
    }

    fn connect(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        match self.0.borrow_mut().by_fd(fd)?.result {
            Some(0) => Ok(()),
            result => Err(os_error(result.unwrap_or(libc::EINPROGRESS))),
        }
    }

    fn accept(&self, fd: BorrowedFd<'_>) -> io::Result<(OwnedFd, Option<Endpoint>)> {
        let mut state = self.0.borrow_mut();
        let s = state.by_fd(fd)?;
        let new = s.accepted.pop_front().ok_or(io::ErrorKind::WouldBlock);
        let new = new.map_err(|_| os_error(libc::EAGAIN))?;
        if s.accepted.is_empty() {
            clear_signal(fd);
        }
        let remote = state.by_fd(std::os::fd::AsFd::as_fd(&new))?.remote;
        Ok((new, Some(remote)))
    }

    fn local_addr(&self, fd: BorrowedFd<'_>) -> io::Result<Endpoint> {
        self.0.borrow_mut().by_fd(fd).map(|s| s.local)
    }

    fn receive(&self, fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<(usize, RxInfo)> {
        let mut state = self.0.borrow_mut();
        let s = state.by_fd(fd)?;
        let (data, mut info) = s.datagrams.pop_front().ok_or_else(|| os_error(libc::EAGAIN))?;
        if s.datagrams.is_empty() {
            clear_signal(fd);
        }
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        info.truncated = data.len() > n;
        Ok((n, info))
    }

    fn send(
        &self,
        fd: BorrowedFd<'_>,
        data: &[u8],
        to: &Endpoint,
        source: Option<Endpoint>,
    ) -> io::Result<usize> {
        let mut state = self.0.borrow_mut();
        let place = state.by_fd(fd)?.place();
        if place.is_some_and(|p| state.full.contains(&p)) {
            // Nobody reads what is written there, so the daemon can wait for space as with a real socket.
            while bird_sys::sock::write(fd, &[0; 4096]).is_ok() {}
            return Err(os_error(libc::EAGAIN));
        }
        let s = state.by_fd(fd)?;
        let is_multicast = to.addr.is_multicast();
        let ifaces = [
            s.iface,
            source.map_or(0, |e| e.scope),
            to.scope,
            if is_multicast { s.multicast_iface } else { 0 },
        ];
        if s.flags.contains(SkFlags::HDRINCL) {
            let packet = whole_packet(data, s.iface, to.addr).ok_or_else(|| os_error(libc::EINVAL))?;
            let node = s.node;
            state.sent.push((node, packet));
            return Ok(data.len());
        }
        let packet = Packet {
            from: source.map(|e| e.addr).filter(|a| !a.is_zero2()).unwrap_or(s.local.addr),
            to: to.addr,
            ttl: if is_multicast { s.multicast_ttl } else { s.ttl },
            iface: ifaces.into_iter().find(|i| *i != 0).unwrap_or(0),
            next_hop: None,
            has_alert: false,
            labels: vec![],
            body: match s.kind {
                SockKind::Ip(protocol) => Body::Ip { protocol, data: data.into() },
                _ => Body::Udp { sport: s.local.port, dport: to.port, data: data.into() },
            },
        };
        let node = s.node;
        state.sent.push((node, packet));
        Ok(data.len())
    }
}

/// Read the octet which said that a list is not empty.
fn clear_signal(fd: BorrowedFd<'_>) {
    let _ = bird_sys::sock::read(fd, &mut [0]);
}

impl Socket {
    /// Data of a stream which the daemon has written: `None` when there are none, nothing at the end.
    pub fn read(&mut self, limit: usize) -> Option<Vec<u8>> {
        let mut data = vec![0; limit];
        match self.wire.read(&mut data) {
            Ok(n) => {
                data.truncate(n);
                Some(data)
            }
            Err(e) if bird_sys::is_temporary(&e) => None,
            // It was closed with unread data. What it has written before comes after this error.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => self.read(limit),
            Err(_) => Some(vec![]),
        }
    }
}
