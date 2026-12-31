//! UDP sockets of the BFD thread, RFC 5881 section 4 and RFC 5883 section 5.
//!
//! Sockets are identified by their properties and shared by sessions with the
//! same ones. One which cannot be opened, for example because its IPv6 address
//! is tentative, is tried again later.

use crate::packet::MAX_LEN;
use bird_core::arena::{Arena, Id};
use bird_core::lib::{Btime, IpAddr};
use bird_core::log::RateLimit;
use bird_core::sock::SK_PRIORITY_CONTROL;
use bird_core::sys::sock::{self, Af, Endpoint, IfRef, RxBatch, SkError, SkFlags, SockKind, SockSpec};
use bird_core::{log_err, log_info, log_rl, log_warn, sys};
use hashbrown::HashMap;
use std::hash::Hash;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

const CONTROL_PORT: u16 = 3784;
const MULTIHOP_PORT: u16 = 4784;
/// Internetwork control, RFC 791.
pub const TOS_CONTROL: u8 = 0xc0;
/// Space for packets waiting in a common socket: those which some thousands of sessions get
/// within a second, so that they are not lost when the thread has to wait for a processor.
/// The kernel uses it only when it is needed.
const COMMON_BUFFER: usize = 4 << 20;
/// Time until a failed socket is tried again; it grows up to the second value.
const RETRY_FIRST: Btime = Btime::secs(1);
const RETRY_LAST: Btime = Btime::secs(30);

fn port(multihop: bool) -> u16 {
    if multihop {
        MULTIHOP_PORT
    } else {
        CONTROL_PORT
    }
}

/// Properties of a socket.
pub trait Key: Clone + Eq + Hash {
    fn spec(&self) -> SockSpec;
    /// For messages.
    fn describe(&self) -> String;
}

/// Socket for received packets.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct RxKey {
    pub af: Af,
    pub multihop: bool,
    /// Local address and interface with the option `strict bind`.
    pub bind: Option<(IpAddr, Option<IfRef>)>,
    pub vrf: Option<String>,
    /// Accept IPv6 packets without a checksum.
    pub zero_checksum: bool,
}

impl Key for RxKey {
    fn spec(&self) -> SockSpec {
        let mut s = SockSpec::new(SockKind::Udp, self.af);
        s.sport = port(self.multihop);
        s.vrf = self.vrf.clone();
        s.flags = SkFlags::LADDR_RX | SkFlags::TTL_RX;
        s.flags.set(SkFlags::UDP6_NO_CSUM_RX, self.zero_checksum);
        if let Some((addr, iface)) = &self.bind {
            s.saddr = *addr;
            s.iface = iface.clone();
            s.flags |= SkFlags::BIND;
        } else {
            s.rcvbuf = COMMON_BUFFER;
        }
        s
    }
    fn describe(&self) -> String {
        let port = port(self.multihop);
        match &self.bind {
            Some((addr, _)) => format!("{addr} port {port}"),
            None => format!("{} port {port}", if self.af == Af::Ip4 { "IPv4" } else { "IPv6" }),
        }
    }
}

/// Socket for sent packets.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct TxKey {
    pub local: IpAddr,
    /// Present for direct sessions.
    pub iface: Option<IfRef>,
    pub vrf: Option<String>,
    pub opts: TxOptions,
    /// Port which the sessions have used before, or zero for any
    pub port: u16,
}

/// Properties of sent packets.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct TxOptions {
    pub tos: u8,
    pub priority: i32,
    /// `None` for the default of the system.
    pub ttl: Option<u8>,
}

impl Default for TxOptions {
    fn default() -> TxOptions {
        TxOptions { tos: TOS_CONTROL, priority: SK_PRIORITY_CONTROL, ttl: None }
    }
}

impl TxKey {
    pub fn af(&self) -> Af {
        Af::of(self.local, self.local)
    }
    /// Where packets for the neighbor are sent to.
    pub fn destination(&self, addr: IpAddr) -> Destination {
        let scope = self.iface.as_ref().map_or(0, |i| i.index);
        let endpoint = Endpoint::new(addr, port(self.iface.is_none()), scope);
        Destination { af: self.af(), local: self.local, endpoint }
    }
}

pub struct Destination {
    af: Af,
    local: IpAddr,
    endpoint: Endpoint,
}

impl Key for TxKey {
    fn spec(&self) -> SockSpec {
        let mut s = SockSpec::new(SockKind::Udp, self.af());
        s.saddr = self.local;
        s.sport = self.port;
        s.iface = self.iface.clone();
        s.vrf = self.vrf.clone();
        s.tos = Some(self.opts.tos);
        s.priority = Some(self.opts.priority);
        s.ttl = self.opts.ttl;
        s.flags = SkFlags::BIND | SkFlags::HIGH_PORT;
        s
    }
    fn describe(&self) -> String {
        self.local.to_string()
    }
}

enum State {
    Open(Arc<OwnedFd>),
    Failed { error: SkError, retry: Btime, delay: Btime },
}

pub type SocketId = Id<Socket>;

pub struct Socket {
    state: State,
    users: u32,
    /// Reason of the last failure to send a packet, until one is sent.
    send_error: Option<String>,
    log: RateLimit,
}

impl Socket {
    /// What is wrong with the socket now.
    pub fn error(&self) -> Option<String> {
        match &self.state {
            State::Open(_) => self.send_error.clone(),
            State::Failed { error, .. } => Some(error.to_string()),
        }
    }
}

/// Sockets of one direction.
pub struct Pool<K> {
    ids: HashMap<K, SocketId>,
    sockets: Arena<Socket>,
    /// Number of sockets which are not open.
    failed: usize,
    /// Increased with every change of the set of open sockets.
    version: u64,
}

impl<K> Default for Pool<K> {
    fn default() -> Pool<K> {
        Pool { ids: HashMap::new(), sockets: Arena::new(), failed: 0, version: 0 }
    }
}

impl<K: Key> Pool<K> {
    pub fn get(&self, key: &K) -> Option<&Socket> {
        self.sockets.get(*self.ids.get(key)?)
    }
    /// Use a socket, which is opened unless somebody else uses it. `who` is the
    /// name of the protocol for messages.
    pub fn acquire(&mut self, who: &str, now: Btime, key: &K) -> SocketId {
        if let Some(id) = self.ids.get(key) {
            self.sockets[*id].users += 1;
            return *id;
        }
        let state = open(who, key).unwrap_or_else(|error| {
            log_err!("{who}: Socket error: {error}");
            self.failed += 1;
            State::Failed { error, retry: now + RETRY_FIRST, delay: RETRY_FIRST }
        });
        let s = Socket { state, users: 1, send_error: None, log: RateLimit::log_default() };
        let id = self.sockets.insert(s);
        self.ids.insert(key.clone(), id);
        self.version += 1;
        id
    }
    pub fn release(&mut self, key: &K) {
        let Some(id) = self.ids.get(key).copied() else { return };
        let s = &mut self.sockets[id];
        s.users -= 1;
        if s.users == 0 {
            self.failed -= matches!(s.state, State::Failed { .. }) as usize;
            self.sockets.remove(id);
            self.ids.remove(key);
            self.version += 1;
        }
    }
    /// Try to open failed sockets, whose time has come or all of them. Returns
    /// the time of the next attempt.
    pub fn retry(&mut self, who: &str, now: Btime, all: bool) -> Option<Btime> {
        let mut next = None;
        if self.failed == 0 {
            return None;
        }
        for (key, id) in &self.ids {
            let s = &mut self.sockets[*id];
            let State::Failed { error, retry, delay } = &mut s.state else { continue };
            if all || *retry <= now {
                match open(who, key) {
                    Ok(state) => {
                        log_info!("{who}: Socket for {} opened", key.describe());
                        s.state = state;
                        self.failed -= 1;
                        self.version += 1;
                        continue;
                    }
                    Err(e) => {
                        if e != *error {
                            log_err!("{who}: Socket error: {e}");
                        }
                        *error = e;
                        *delay = if all { RETRY_FIRST } else { (*delay * 2).min(RETRY_LAST) };
                        *retry = now + *delay;
                    }
                }
            }
            next = Some(next.map_or(*retry, |n: Btime| n.min(*retry)));
        }
        next
    }
}

fn open<K: Key>(who: &str, key: &K) -> Result<State, SkError> {
    let mut spec = key.spec();
    let new = sock::open(&mut spec)?;
    new.warnings.iter().for_each(|w| log_warn!("{who}: Socket error: {w}"));
    Ok(State::Open(Arc::new(new.fd)))
}

impl Pool<TxKey> {
    /// The port of a socket for its successor, zero when it is not open.
    pub fn port(&self, id: SocketId) -> u16 {
        match self.sockets.get(id).map(|s| &s.state) {
            Some(State::Open(fd)) => sock::share_port(fd.as_fd()).unwrap_or(0),
            _ => 0,
        }
    }
    /// Send a packet and tell whether that was possible. Failures are logged, but not too
    /// often, and not at all without a name of the protocol.
    pub fn send(&mut self, who: Option<&str>, id: SocketId, to: &Destination, data: &[u8]) -> bool {
        let Some(s) = self.sockets.get_mut(id) else { return false };
        let State::Open(fd) = &s.state else { return false };
        let result = sock::send_datagram(fd.as_fd(), to.af, data, &to.endpoint, None);
        let Some(who) = who else { return result.is_ok() };
        match &result {
            Ok(_) => {
                if s.send_error.take().is_some() {
                    log_rl!(&mut s.log, Info, "{who}: Socket for {} works again", to.local);
                }
            }
            Err(e) => {
                let text = sys::strerror(sys::errno_of(e));
                log_rl!(&mut s.log, Err, "{who}: Socket error: {text}");
                s.send_error = Some(text);
            }
        }
        result.is_ok()
    }
}

/// Open sockets of a pool.
pub type Descriptors = Arc<Vec<(RxKey, Arc<OwnedFd>)>>;

impl Pool<RxKey> {
    pub fn version(&self) -> u64 {
        self.version
    }
    /// Descriptor of a socket which is open.
    pub fn descriptor(&self, key: &RxKey) -> Option<Arc<OwnedFd>> {
        match &self.get(key)?.state {
            State::Open(fd) => Some(fd.clone()),
            State::Failed { .. } => None,
        }
    }
    pub fn descriptors(&self) -> Descriptors {
        let open = |k: &RxKey| Some((k.clone(), self.descriptor(k)?));
        Arc::new(self.ids.keys().filter_map(open).collect())
    }
}

/// Packets taken from one socket before others and timers have their turn.
pub const BATCH: usize = 32;
/// A longer packet is cut, which is recognized by the length inside of it.
pub fn new_batch() -> RxBatch {
    RxBatch::new(BATCH, MAX_LEN)
}
/// Receive packets which are waiting. Returns whether there may be more of them.
pub fn receive(fd: &OwnedFd, batch: &mut RxBatch) -> io::Result<bool> {
    match batch.receive(fd.as_fd()) {
        Err(e) if !sys::is_temporary(&e) => Err(e),
        r => Ok(r.unwrap_or(0) == BATCH),
    }
}
