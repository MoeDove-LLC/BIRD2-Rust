//! Sessions of an instance with their sockets and timers. They are served by a
//! thread of their own ([`crate::thread`]), so that a busy main loop does not
//! delay packets; the main thread controls them under a lock.

use crate::packet::{state_name, Header, BASE_LEN};
use crate::session::{random_time, Change, Due, Options, Session};
use crate::socket::{self, Descriptors, Destination, Pool, RxKey, SocketId, TxKey, TxOptions};
use bird_core::bfd::BfdState;
use bird_core::lib::{Btime, IpAddr};
use bird_core::log::{log_msg, Level, RateLimit};
use bird_core::proto::{D_EVENTS, D_PACKETS};
use bird_core::sys::random::random_u32;
use bird_core::sys::sock::{Af, IfRef, RxBatch, RxInfo};
use bird_core::{log_err, log_rl};
use hashbrown::{HashMap, HashSet};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fmt::Arguments;
use std::hash::Hash;
use std::os::fd::OwnedFd;
use std::sync::Arc;

/// Packets sent to the neighbor when a session ends, RFC 5880 6.8.16.
const LAST_PACKETS: u8 = 3;
/// Bounds of the time between them.
const LAST_INTERVAL: (Btime, Btime) = (Btime::millis(100), Btime::millis(400));
/// More packets follow slowly until the detection time of the neighbor has passed, or this one.
const LAST_TIME: Btime = Btime::secs(5);
/// An address without a session is mentioned in the log once per this time.
const STRANGER_LOG_TIME: Btime = Btime::secs(600);
const STRANGER_CLEANUP_TIME: Btime = Btime::secs(10);
const MAX_STRANGERS: usize = 256;

/// Path to the neighbor.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Path {
    pub addr: IpAddr,
    pub local: IpAddr,
    /// `None` for a multihop session.
    pub iface: Option<IfRef>,
    /// The interface is a link with just one neighbor.
    pub is_ptp: bool,
    pub vrf: Option<String>,
}

/// Everything about a session what is configured.
#[derive(Clone, PartialEq, Debug)]
pub struct Params {
    pub session: Options,
    pub tx: TxOptions,
    /// Packets with a lower TTL are dropped.
    pub min_ttl: u8,
}

/// Which sockets are open.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Listen {
    /// Accepted kinds of sessions: address family and whether they are multihop.
    pub kinds: Vec<(Af, bool)>,
    /// Separate sockets for sessions instead of common ones.
    pub strict_bind: bool,
    pub zero_checksum: bool,
}

/// Message for the main thread.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    /// Every change of the state of a session, in order.
    State(u32, Report),
    /// All sessions are closed, see [`Engine::stop`].
    Stopped,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Report {
    pub state: BfdState,
    pub diag: u8,
    /// The neighbor has disabled the session, which is not a failure.
    pub by_neighbor: bool,
}

/// A session which has ended here, but its neighbor has yet to hear about it.
struct Closing {
    left: u8,
    next: Btime,
    until: Btime,
}

struct Slot {
    session: Session,
    path: Path,
    params: Params,
    tx: TxKey,
    /// The socket for that key, and where packets are sent to.
    tx_socket: SocketId,
    destination: Destination,
    /// Socket which exists just for sessions like this one.
    rx: Option<RxKey>,
    /// Source and destination of the packet which has told the discriminator of the neighbor.
    contact: Option<(IpAddr, IpAddr)>,
    closing: Option<Closing>,
    /// Time of the item in the queue of timers.
    scheduled: Option<Btime>,
}

impl Slot {
    /// Is a packet on the way of those of the neighbor which is known?
    fn is_neighbor(&self, info: &RxInfo) -> bool {
        self.contact == Some((info.faddr, info.laddr))
    }
    fn deadline(&self) -> Option<Btime> {
        self.closing.as_ref().map_or_else(|| self.session.deadline(), |c| Some(c.next))
    }
}

/// Copy of a session for output.
pub struct View {
    pub session: Session,
    pub path: Path,
    /// Problem of its sockets.
    pub error: Option<String>,
}

pub struct Engine {
    pub name: String,
    pub debug: u32,
    /// The instance works in this VRF. Sessions for others need their own
    /// sockets.
    vrf: Option<String>,
    listen: Listen,
    notify: Box<dyn Fn(Event) + Send>,
    sessions: HashMap<u32, Slot>,
    /// Sessions which are not closing, by address and interface.
    direct: HashMap<(IpAddr, u32), u32>,
    /// Those of them on point-to-point links by address family (is it IPv4?) and interface.
    ptp: HashMap<(bool, u32), Vec<u32>>,
    /// The same for multihop ones by address.
    multihop: HashMap<IpAddr, Vec<u32>>,
    /// Sessions which are closing.
    closing: HashMap<Path, u32>,
    /// Number of direct sessions which accept packets from routers behind the
    /// neighbor.
    lax_ttl: usize,
    rx: Pool<RxKey>,
    tx: Pool<TxKey>,
    descriptors: (u64, Descriptors),
    timers: BinaryHeap<Reverse<(Btime, u32)>>,
    /// Sessions whose detection time has passed, but there may be a packet which says that
    /// the neighbor is alive.
    suspects: Vec<u32>,
    /// Number of packets sent and received.
    pub packets: u64,
    retry: Option<Btime>,
    strangers: HashMap<IpAddr, Btime>,
    /// When old ones are forgotten.
    strangers_cleanup: Btime,
    log_packets: RateLimit,
    log_auth: RateLimit,
    log_keys: RateLimit,
    stopping: bool,
}

/// Interface for the main thread. `now` is the current time.
impl Engine {
    pub fn new(name: &str, debug: u32, vrf: Option<String>, notify: Box<dyn Fn(Event) + Send>) -> Engine {
        Engine {
            name: name.to_owned(),
            debug,
            vrf,
            listen: Listen::default(),
            notify,
            sessions: HashMap::new(),
            direct: HashMap::new(),
            ptp: HashMap::new(),
            multihop: HashMap::new(),
            closing: HashMap::new(),
            lax_ttl: 0,
            rx: Pool::default(),
            tx: Pool::default(),
            descriptors: (0, Descriptors::default()),
            timers: BinaryHeap::new(),
            suspects: vec![],
            packets: 0,
            retry: None,
            strangers: HashMap::new(),
            strangers_cleanup: Btime::ZERO,
            log_packets: RateLimit::log_default(),
            log_auth: RateLimit::log_default(),
            log_keys: RateLimit::log_default(),
            stopping: false,
        }
    }

    /// Open sockets for the given kinds of sessions and close other ones.
    pub fn listen(&mut self, now: Btime, new: Listen) {
        let old = std::mem::replace(&mut self.listen, new);
        // Those which stay in use must not be closed meanwhile.
        for key in common_sockets(&self.listen, &self.vrf) {
            self.rx.acquire(&self.name, now, &key);
        }
        for slot in self.sessions.values_mut() {
            let key = own_socket(&self.listen, &self.vrf, &slot.path);
            if key != slot.rx {
                if let Some(k) = &key {
                    self.rx.acquire(&self.name, now, k);
                }
                if let Some(k) = std::mem::replace(&mut slot.rx, key) {
                    self.rx.release(&k);
                }
            }
        }
        for key in common_sockets(&old, &self.vrf) {
            self.rx.release(&key);
        }
        self.retry_sockets(now, false);
    }

    /// Create a session and return its number, which is also its discriminator
    /// (`bfd_add_session`).
    pub fn add(&mut self, now: Btime, path: Path, params: Params) -> u32 {
        self.finish(now, &path);
        let id = self.free_id();
        let rx = own_socket(&self.listen, &self.vrf, &path);
        if let Some(k) = &rx {
            self.rx.acquire(&self.name, now, k);
        }
        let tx = tx_key(&path, &params);
        let tx_socket = self.tx.acquire(&self.name, now, &tx);
        match &path.iface {
            Some(i) => {
                self.direct.insert((path.addr, i.index), id);
                if path.is_ptp {
                    self.ptp.entry((path.addr.is_ip4(), i.index)).or_default().push(id);
                }
            }
            None => self.multihop.entry(path.addr).or_default().push(id),
        }
        self.trace(D_EVENTS, format_args!("Session to {} added", path.addr));
        let session = Session::new(now, id, params.session.clone());
        let destination = tx.destination(path.addr);
        let (contact, closing, scheduled) = (None, None, None);
        let slot =
            Slot { session, path, params, tx, tx_socket, destination, rx, contact, closing, scheduled };
        self.lax_ttl += is_lax(&slot) as usize;
        self.sessions.insert(id, slot);
        self.schedule(id);
        self.retry_sockets(now, false);
        id
    }
    /// Is the neighbor being told about the end of a session?
    pub fn is_closing(&self, path: &Path) -> bool {
        self.closing.contains_key(path)
    }
    /// Another session begins on the path. The neighbor needs one packet about the end of the
    /// old one, which would be a failure otherwise, but later packets would end the new one.
    pub fn finish(&mut self, now: Btime, path: &Path) {
        let Some(id) = self.closing.get(path).copied() else { return };
        let closing = self.sessions.get(&id).and_then(|s| s.closing.as_ref());
        if closing.is_some_and(|c| c.left == LAST_PACKETS) {
            self.send(now, id, false);
        }
        self.drop_session(id);
    }
    /// `bfd_get_free_id`
    fn free_id(&self) -> u32 {
        let mut id = random_u32();
        while id == 0 || self.sessions.contains_key(&id) {
            id = id.wrapping_add(1);
        }
        id
    }

    /// Change options of a session (`bfd_reconfigure_session`).
    pub fn configure(&mut self, now: Btime, id: u32, params: Params) {
        let Some(s) = self.sessions.get_mut(&id) else { return };
        self.lax_ttl -= is_lax(s) as usize;
        s.params = params;
        self.lax_ttl += is_lax(s) as usize;
        s.session.configure(now, s.params.session.clone());
        let addr = s.path.addr;
        if s.params.tx != s.tx.opts {
            // The session has the same port as long as it exists, RFC 5881 4.
            let tx = TxKey { port: self.tx.port(s.tx_socket), ..tx_key(&s.path, &s.params) };
            s.tx_socket = self.tx.acquire(&self.name, now, &tx);
            s.destination = tx.destination(addr);
            self.tx.release(&std::mem::replace(&mut s.tx, tx));
        }
        self.schedule(id);
        self.retry_sockets(now, false);
        self.trace(D_EVENTS, format_args!("Session to {addr} reconfigured"));
    }

    /// End a session. When the neighbor knows about it, it is told that this is
    /// not a failure (`bfd_remove_session`).
    pub fn remove(&mut self, now: Btime, id: u32) {
        let Some(s) = self.sessions.get_mut(&id).filter(|s| s.closing.is_none()) else { return };
        let addr = s.path.addr;
        match &s.path.iface {
            // A session with the interface under its new name may be there already.
            Some(i) => {
                if self.direct.get(&(addr, i.index)) == Some(&id) {
                    self.direct.remove(&(addr, i.index));
                }
                remove_from_list(&mut self.ptp, &(addr.is_ip4(), i.index), id);
            }
            None => remove_from_list(&mut self.multihop, &addr, id),
        }
        if s.session.rem_id != 0 && s.session.rem_min_rx_int != 0 {
            s.session.admin_down(now);
            // One which has ended the session itself does not react.
            let has_ended = s.session.rem_state == BfdState::AdminDown;
            let time = if has_ended { Btime::ZERO } else { s.session.own_detection_time().min(LAST_TIME) };
            let until = now + time;
            s.closing = Some(Closing { left: LAST_PACKETS, next: now, until });
            self.closing.insert(s.path.clone(), id);
            self.schedule(id);
        } else {
            self.drop_session(id);
        }
        self.trace(D_EVENTS, format_args!("Session to {addr} removed"));
    }
    fn drop_session(&mut self, id: u32) {
        let Some(s) = self.sessions.remove(&id) else { return };
        if s.closing.is_some() {
            self.closing.remove(&s.path);
        }
        self.lax_ttl -= is_lax(&s) as usize;
        self.tx.release(&s.tx);
        if let Some(k) = &s.rx {
            self.rx.release(k);
        }
    }

    /// End all sessions, [`Event::Stopped`] is sent when neighbors were told.
    /// Returns `false` when there is nobody to tell, and no event.
    pub fn stop(&mut self, now: Btime) -> bool {
        let ids: Vec<_> = self.sessions.keys().copied().collect();
        ids.into_iter().for_each(|id| self.remove(now, id));
        self.stopping = !self.sessions.is_empty();
        self.stopping
    }

    /// Try again to open sockets which do not work: `all` of them, or those
    /// whose time has come.
    pub fn retry_sockets(&mut self, now: Btime, all: bool) {
        let next = [self.rx.retry(&self.name, now, all), self.tx.retry(&self.name, now, all)];
        self.retry = next.into_iter().flatten().min();
    }
    /// Problems of sockets which are not related to a session.
    pub fn socket_errors(&self) -> Vec<String> {
        let common = common_sockets(&self.listen, &self.vrf);
        common
            .iter()
            .filter_map(|k| Some(format!("{}: {}", socket::Key::describe(k), self.rx_error(k)?)))
            .collect()
    }
    fn rx_error(&self, key: &RxKey) -> Option<String> {
        self.rx.get(key)?.error()
    }
    /// Socket which gets packets for a session.
    fn rx_key(&self, s: &Slot) -> Option<RxKey> {
        s.rx.clone().or_else(|| {
            let af = Af::of(s.path.local, s.path.addr);
            let is_right = |k: &RxKey| k.af == af && k.multihop == s.path.iface.is_none();
            common_sockets(&self.listen, &self.vrf).into_iter().find(is_right)
        })
    }

    pub fn view(&self, id: u32) -> Option<View> {
        let s = self.sessions.get(&id)?;
        let rx = || self.rx_error(&self.rx_key(s)?);
        let error = self.tx.get(&s.tx).and_then(|t| t.error()).or_else(rx);
        Some(View { session: s.session.clone(), path: s.path.clone(), error })
    }

    fn trace(&self, flag: u32, text: Arguments<'_>) {
        if self.debug & flag != 0 {
            log_msg(Level::Trace, format_args!("{}: {text}", self.name));
        }
    }
}

/// Does a session accept packets which came through a router, although it is a
/// direct one?
fn is_lax(s: &Slot) -> bool {
    s.path.iface.is_some() && s.params.min_ttl < 255
}

fn remove_from_list<K: Eq + Hash>(lists: &mut HashMap<K, Vec<u32>>, key: &K, id: u32) {
    if let Some(list) = lists.get_mut(key) {
        list.retain(|x| *x != id);
        if list.is_empty() {
            lists.remove(key);
        }
    }
}

fn tx_key(path: &Path, params: &Params) -> TxKey {
    let (iface, vrf) = (path.iface.clone(), path.vrf.clone());
    TxKey { local: path.local, iface, vrf, opts: params.tx.clone(), port: 0 }
}
/// Sockets shared by all sessions.
fn common_sockets(cf: &Listen, vrf: &Option<String>) -> Vec<RxKey> {
    if cf.strict_bind {
        return vec![];
    }
    let key = |&(af, multihop): &(Af, bool)| RxKey {
        af,
        multihop,
        bind: None,
        vrf: vrf.clone(),
        zero_checksum: cf.zero_checksum,
    };
    cf.kinds.iter().map(key).collect()
}
/// Socket for a session which cannot use a common one. Packets from another VRF
/// get to a socket outside of it only with `net.ipv4.udp_l3mdev_accept`.
fn own_socket(cf: &Listen, vrf: &Option<String>, path: &Path) -> Option<RxKey> {
    if !cf.strict_bind && path.vrf == *vrf {
        return None;
    }
    Some(RxKey {
        af: Af::of(path.local, path.addr),
        multihop: path.iface.is_none(),
        bind: cf.strict_bind.then(|| (path.local, path.iface.clone())),
        vrf: path.vrf.clone(),
        zero_checksum: cf.zero_checksum,
    })
}

/// Work of the thread.
impl Engine {
    /// Sockets to be read from.
    pub fn descriptors(&mut self) -> Descriptors {
        if self.descriptors.0 != self.rx.version() {
            self.descriptors = (self.rx.version(), self.rx.descriptors());
        }
        self.descriptors.1.clone()
    }

    fn schedule(&mut self, id: u32) {
        let Some(s) = self.sessions.get_mut(&id) else { return };
        // An item for a later time is replaced; for an earlier one, the time is
        // looked at again when it comes. The detection time, which is moved by
        // every packet, therefore costs nothing.
        if let Some(t) = s.deadline().filter(|t| s.scheduled.is_none_or(|old| *t < old)) {
            s.scheduled = Some(t);
            self.timers.push(Reverse((t, id)));
            self.limit_timers();
        }
    }
    /// Replaced items stay in the queue until their time comes, which may be in days. A
    /// neighbor changing its intervals all the time must not fill the memory with them.
    fn limit_timers(&mut self) {
        if self.timers.len() > 4 * self.sessions.len() + 64 {
            let item = |(id, s): (&u32, &Slot)| Some(Reverse((s.scheduled?, *id)));
            self.timers = self.sessions.iter().filter_map(item).collect();
        }
    }
    #[cfg(test)]
    pub fn timer_count(&self) -> usize {
        self.timers.len()
    }
    /// Do everything whose time has come. When it returns `true`, [`Engine::check_suspects`]
    /// has to follow.
    #[must_use]
    pub fn run_timers(&mut self, now: Btime) -> bool {
        while let Some(&Reverse((t, id))) = self.timers.peek().filter(|x| x.0 .0 <= now) {
            self.timers.pop();
            let Some(s) = self.sessions.get_mut(&id).filter(|s| s.scheduled == Some(t)) else { continue };
            s.scheduled = None;
            self.run_session(now, id, false);
        }
        if self.retry.is_some_and(|t| t <= now) {
            self.retry_sockets(now, false);
        }
        if self.stopping && self.sessions.is_empty() {
            self.stopping = false;
            (self.notify)(Event::Stopped);
        }
        !self.suspects.is_empty()
    }
    /// Sockets which may have packets for suspected sessions. The thread may have waited for
    /// a processor for longer than the detection time.
    pub fn suspect_sockets(&self) -> Vec<(RxKey, Arc<OwnedFd>)> {
        let sessions = self.suspects.iter().filter_map(|id| self.sessions.get(id));
        let keys: HashSet<_> = sessions.filter_map(|s| self.rx_key(s)).collect();
        keys.into_iter().filter_map(|k| Some((k.clone(), self.rx.descriptor(&k)?))).collect()
    }
    /// All packets which came to these sockets before `now` were read. Neighbors not heard
    /// until then are lost.
    pub fn check_suspects(&mut self, now: Btime) {
        for id in std::mem::take(&mut self.suspects) {
            self.run_session(now, id, true);
        }
    }
    /// When there will be something to do, `None` for never.
    pub fn deadline(&self) -> Option<Btime> {
        let next = self.timers.peek().map(|x| x.0 .0);
        next.into_iter().chain(self.retry).min()
    }
    fn run_session(&mut self, now: Btime, id: u32, has_read: bool) {
        loop {
            let Some(s) = self.sessions.get_mut(&id) else { return };
            if s.closing.is_some() {
                self.run_closing(now, id);
                return self.schedule(id);
            }
            match s.session.due(now) {
                None => return self.schedule(id),
                Some(Due::Transmit) => _ = self.send(now, id, false),
                Some(Due::Expire) if !has_read => return self.suspects.push(id),
                Some(Due::Expire) => {
                    let (addr, change) = (s.path.addr, s.session.expire(now));
                    self.trace(D_EVENTS, format_args!("Session to {addr} expired"));
                    self.report(id, change);
                }
            }
        }
    }
    fn run_closing(&mut self, now: Btime, id: u32) {
        let Some(s) = self.sessions.get_mut(&id) else { return };
        let Some(c) = s.closing.as_mut().filter(|c| c.next <= now) else { return };
        if c.left == 0 && now >= c.until {
            return self.drop_session(id);
        }
        c.left = c.left.saturating_sub(1);
        let wanted = Btime(s.session.rem_min_rx_int as i64);
        let slow = wanted.max(Btime::secs(1)).0;
        c.next = match c.left {
            0 => c.until.min(random_time(now + Btime(slow * 3 / 4), Btime(slow * 3 / 20))),
            _ => now + wanted.clamp(LAST_INTERVAL.0, LAST_INTERVAL.1),
        };
        // Without the interface, for example, there is nobody to tell.
        if !self.send(now, id, false) {
            self.drop_session(id);
        }
    }

    /// Tell the main thread.
    fn report(&self, id: u32, change: Option<Change>) {
        let (Some(c), Some(s)) = (change, self.sessions.get(&id)) else { return };
        self.trace(
            D_EVENTS,
            format_args!(
                "Session to {} changed state from {} to {}",
                s.path.addr,
                state_name(c.old),
                state_name(c.new)
            ),
        );
        let by_neighbor = s.session.rem_state == BfdState::AdminDown;
        (self.notify)(Event::State(id, Report { state: c.new, diag: s.session.loc_diag, by_neighbor }));
    }

    /// `bfd_send_ctl`. Tells whether the packet was sent.
    fn send(&mut self, now: Btime, id: u32, is_final: bool) -> bool {
        let Some(s) = self.sessions.get_mut(&id) else { return false };
        let (addr, state) = (s.path.addr, s.session.loc_state);
        self.packets += 1;
        let Some((flags, data)) = s.session.packet(now, s.session.key_time(), is_final) else {
            // Without authentication, it would only tell others that it is missing.
            let name = &self.name;
            log_rl!(&mut self.log_keys, Err, "{name}: No suitable password found for authentication");
            return false;
        };
        // It is no news that the end of a session cannot be sent when the link is down.
        let who = s.closing.is_none().then_some(&*self.name);
        let is_sent = self.tx.send(who, s.tx_socket, &s.destination, &data);
        self.trace(D_PACKETS, format_args!("Sending CTL to {addr} [{}{flags}]", state_name(state)));
        is_sent
    }

    /// Read from a socket which may be ready. Returns whether more packets may be waiting.
    pub fn read(&mut self, now: Btime, key: &RxKey, fd: &OwnedFd, batch: &mut RxBatch) -> bool {
        let is_full = socket::receive(fd, batch).unwrap_or_else(|e| {
            let (name, errno) = (&self.name, bird_core::sys::errno_of(&e));
            let text = bird_core::sys::strerror(errno);
            log_rl!(&mut self.log_packets, Err, "{name}: Socket error: {text}");
            false
        });
        for (data, info) in batch.iter() {
            self.receive(now, key, data, &info);
        }
        is_full
    }

    /// Process a received packet (`bfd_rx_hook`).
    fn receive(&mut self, now: Btime, key: &RxKey, data: &[u8], info: &RxInfo) {
        let (h, id) = match self.accept(now, key, data, info) {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err((what, val)) => {
                let (name, from) = (&self.name, info.faddr);
                log_rl!(&mut self.log_packets, Remote, "{name}: Bad packet from {from} - {what} ({val})");
                return;
            }
        };
        let Some(s) = self.sessions.get_mut(&id) else { return };
        let pkt = &data[..(data[3] as usize).max(BASE_LEN)];
        self.packets += 1;
        if let Err(e) = s.session.authenticate(now, s.session.key_time(), &h, pkt) {
            let (name, addr) = (&self.name, s.path.addr);
            log_rl!(&mut self.log_auth, Auth, "{name}: Authentication failed for {addr} - {e}");
            return;
        }
        if s.session.rem_id != h.my_disc {
            s.contact = Some((info.faddr, info.laddr));
        }
        let change = s.session.receive(now, &h);
        // A neighbor which has noticed that the session ended needs no more packets.
        if let Some(c) = s.closing.as_mut().filter(|_| h.state <= BfdState::Down) {
            (c.left, c.next, c.until) = (0, now, now);
        }
        let has_ended = s.closing.is_some();
        self.trace(
            D_PACKETS,
            format_args!("CTL received from {} [{}{}]", info.faddr, state_name(h.state), h.flags),
        );
        self.report(id, change);
        if h.flags.contains(crate::packet::Flags::POLL) && !has_ended {
            self.send(now, id, true);
        }
        self.schedule(id);
    }

    /// Check a packet except for authentication and find its session. `None` when
    /// it belongs to nobody.
    fn accept(
        &mut self,
        now: Btime,
        key: &RxKey,
        data: &[u8],
        info: &RxInfo,
    ) -> Result<Option<(Header, u32)>, crate::packet::Reject> {
        let wrong_ttl = ("wrong TTL", info.ttl.max(0) as u32);
        if !key.multihop && info.ttl < 255 && self.lax_ttl == 0 {
            return Err(wrong_ttl);
        }
        let (h, _) = Header::parse(data)?;
        let id = if h.your_disc != 0 {
            match self.sessions.get(&h.your_disc) {
                None => return Err(("unknown session id", h.your_disc)),
                // Otherwise the check of TTL could be avoided.
                Some(s) if s.path.iface.is_none() != key.multihop => {
                    return Err(("session of another type", h.your_disc))
                }
                Some(_) => h.your_disc,
            }
        } else {
            if h.state > BfdState::Down {
                return Err(("invalid init state", h.state as u32));
            }
            match self.find(key, info, h.my_disc) {
                Some(id) => id,
                None => {
                    self.log_stranger(now, info.faddr);
                    return Ok(None);
                }
            }
        };
        let Some(s) = self.sessions.get(&id) else { return Ok(None) };
        if info.ttl < s.params.min_ttl as i32 {
            return Err(wrong_ttl);
        }
        // For active sessions, the remote discriminator has to match, as anybody may send such a
        // packet. One with TTL 255 is from the neighbor, which has started again (RFC 5881 3),
        // unless it is for another address of ours: the neighbor may have a session for each.
        if h.your_disc == 0
            && s.session.loc_state == BfdState::Up
            && h.my_disc != s.session.rem_id
            && (s.params.min_ttl < 255 || !s.is_neighbor(info))
        {
            return Err(("mismatched remote id", h.my_disc));
        }
        Ok(Some((h, id)))
    }

    /// Session for a packet from a neighbor which does not know its discriminator
    /// yet.
    fn find(&self, key: &RxKey, info: &RxInfo, my_disc: u32) -> Option<u32> {
        let bound = key.bind.as_ref();
        if !key.multihop {
            let ifindex = bound.and_then(|b| b.1.as_ref()).map_or(info.lifindex, |i| i.index);
            let id = self.direct.get(&(info.faddr, ifindex)).copied();
            return id.or_else(|| self.find_ptp(info, ifindex, my_disc));
        }
        let local = bound.map_or(info.laddr, |b| b.0);
        let list = self.multihop.get(&info.faddr)?;
        let sessions = || list.iter().filter_map(|id| Some((*id, self.sessions.get(id)?)));
        let exact = sessions().find(|(_, s)| s.path.local == local && s.path.vrf == key.vrf);
        if exact.is_some() {
            return exact.map(|x| x.0);
        }
        // The neighbor may use another address of this router, or a socket may
        // receive packets from all VRFs. That works as long as it is not
        // ambiguous.
        let mut free = sessions().filter(|(_, s)| {
            (key.vrf.is_none() || s.path.vrf == key.vrf)
                && (s.session.rem_id == 0 || s.session.rem_id == my_disc)
        });
        let id = free.next()?.0;
        (free.next().is_none()).then_some(id)
    }

    /// A point-to-point link has one neighbor, whatever its address is (RFC 5881 6). It may have
    /// more sessions with different addresses of ours. With more sessions for one of them, there may
    /// be more neighbors, as with some tunnels, and their addresses decide. For the same reason,
    /// nobody else may speak for a neighbor which is known already.
    fn find_ptp(&self, info: &RxInfo, ifindex: u32, my_disc: u32) -> Option<u32> {
        let list = self.ptp.get(&(info.faddr.is_ip4(), ifindex))?;
        let sessions = list.iter().filter_map(|id| Some((*id, self.sessions.get(id)?)));
        let mut own = sessions.filter(|(_, s)| s.path.local == info.laddr);
        let ((id, s), None) = (own.next()?, own.next()) else { return None };
        let rem_id = s.session.rem_id;
        (rem_id == 0 || rem_id == my_disc || s.is_neighbor(info)).then_some(id)
    }

    fn log_stranger(&mut self, now: Btime, addr: IpAddr) {
        self.trace(D_PACKETS, format_args!("CTL received from {addr}, which has no session"));
        // There may be a flood of such packets, so this has to be quick.
        if now >= self.strangers_cleanup {
            self.strangers_cleanup = now + STRANGER_CLEANUP_TIME;
            self.strangers.retain(|_, t| now - *t < STRANGER_LOG_TIME);
        }
        if self.strangers.len() < MAX_STRANGERS && !self.strangers.contains_key(&addr) {
            self.strangers.insert(addr, now);
            let name = &self.name;
            log_rl!(
                &mut self.log_packets,
                Remote,
                "{name}: Packet from {addr} does not belong to any session"
            );
        }
    }

    /// Log a failure of the thread itself.
    pub fn log_failure(&self, what: &str, e: &std::io::Error) {
        log_err!("{}: {what}: {}", self.name, bird_core::sys::strerror(bird_core::sys::errno_of(e)));
    }
}
