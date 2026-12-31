//! Interfaces, their sockets and timers.

use crate::auth::{self, PacketCounter};
use crate::config::{BabelConfig, IfaceConfig, IfaceType, IP_UDP_HEADERS, MIN_MTU};
use crate::neighbor::{BabelNeighbor, NeighborId};
use crate::packet::{Seqno, HEADER_LENGTH};
use crate::send::{Changes, PendingAck, Queue, QUEUE_DELAY};
use crate::table::{round_up, EntrySet};
use crate::{Babel, KICK};
use bird_core::arena::Id;
use bird_core::locks::{LockId, LockSpec, LockType};
use bird_core::log::RateLimit;
use bird_core::prelude::*;
use bird_core::sys::random::{random_u32, random_upto};
use std::collections::HashMap;

/// The multicast group ff02::1:6.
pub const IP6_BABEL_ROUTERS: Ip6 = Ip6::build(0xff02_0000, 0, 0, 0x0001_0006);

/// The whole table is sent so many times without a delay when neighbors ask for it. One small
/// packet causes thousands of them when the table is large, so later there is one answer for each
/// hello interval, as in the original.
const QUICK_TABLES: i64 = 3;
/// Triggered updates are not sent more often, unless a change is urgent: a lost route, another
/// source of a route or an answer which somebody is waiting for. These have to be sent in 200 ms
/// (RFC 8966, sections 3.1 and 3.7.2). That is enough for [`KICK`] or this interval, and for a
/// long queue.
const TRIGGERED_INTERVAL: Btime = Btime::secs(1);
const URGENT_INTERVAL: Btime = Btime::millis(100);
/// Each of them looks at the whole table, so routes which change all the time are not urgent.
const URGENT_UPDATES: RateLimit = RateLimit::new(2, 20);
/// Regular messages are sent sooner by a random part of their period, up to a tenth. Otherwise
/// routers which have started together would send them together (section 3.1). They must not
/// be late, as the interval is a promise, so they may also wait in the queue for a while.
const JITTER_PART: i64 = 10;
/// Hellos sent because of new neighbors: each of them goes to everybody and may contain an IHU
/// for each neighbor.
const GREETINGS: RateLimit = RateLimit::new(5, 5);
/// When there are more of them, one hello greets them all together after this time.
const GREETING_DELAY: Btime = Btime::millis(200);

/// Space for messages which has to be left by authentication. The longest one is
/// an answer to a challenge.
const MIN_BODY_LENGTH: usize = 256;

pub type IfaceId = Id<BabelIface>;

pub struct BabelIface {
    pub iface: Rc<Iface>,
    pub cf: Rc<IfaceConfig>,
    lock: LockId,
    /// A missing socket alone could also mean we are still waiting for the lock.
    open_failed: bool,
    pub sock: Option<SockId>,
    /// Link-local address used by the socket.
    pub local: IpAddr,
    // Next hops of advertised routes, zero when not known.
    pub next_hop4: IpAddr,
    pub next_hop6: IpAddr,
    /// Has the protocol been started on the interface?
    pub is_up: bool,
    /// Neighbors in the order of their creation.
    pub neighbors: Vec<NeighborId>,

    /// The first one is random, so neighbors recognize a new start by it.
    pub hello_seqno: Seqno,
    pub counter: PacketCounter,

    pub queue: Queue,
    pub send_timer: TimerId,
    /// Maximum length of a packet without IP and UDP headers and without data for
    /// authentication.
    pub body_limit: usize,
    /// Entries which were advertised here and whose retraction was not acknowledged by all neighbors.
    pub told: EntrySet,
    /// When the interface was started, neighbors may have remembered older routes.
    pub started: Btime,
    /// Urgent updates which were not acknowledged by all neighbors.
    pub pending: Vec<PendingAck>,
    pub ack_nonce: u16,

    /// Limit of hellos for new neighbors.
    pub greetings: RateLimit,
    /// Neighbors by their addresses.
    pub by_addr: HashMap<IpAddr, NeighborId>,
    timer: TimerId,
    pub next_hello: Btime,
    pub next_regular: Btime,
    last_triggered: Btime,
    /// The whole table is not sent sooner because of a request.
    next_table: Btime,
    /// Time of the oldest change to be sent.
    want_triggered: Option<Btime>,
    is_urgent: bool,
    urgent_updates: RateLimit,
    /// A neighbor wants all routes.
    wants_table: bool,
    /// It works without a socket.
    #[cfg(test)]
    is_simulated: bool,
}

impl BabelIface {
    /// Time when something has to be sent because of a change or a request.
    fn triggered_time(&self) -> Option<Btime> {
        // Other changes are sent within a half of the interval of hellos.
        let limit = (self.cf.hello_interval / 2).max(URGENT_INTERVAL).min(self.cf.update_interval / 2);
        let usual = self.last_triggered + TRIGGERED_INTERVAL.min(limit);
        let change = if self.is_urgent { usual.min(self.last_triggered + URGENT_INTERVAL) } else { usual };
        let table = self.wants_table.then_some(usual.max(self.next_table));
        self.want_triggered.map(|_| change).into_iter().chain(table).min()
    }
    fn is_link_up(&self) -> bool {
        !self.cf.check_link || self.iface.has(IfFlags::LINK_UP)
    }
    fn can_send(&self) -> bool {
        #[cfg(test)]
        if self.is_simulated {
            return true;
        }
        self.sock.is_some()
    }
    fn set_next_hops(&mut self) {
        let or = |a: IpAddr, default| if a.is_zero() { default } else { a };
        let addr4 = self.iface.addr4.borrow().as_ref().map_or(IpAddr::NONE, |a| a.ip);
        self.next_hop4 = or(self.cf.next_hop4, addr4);
        self.next_hop6 = or(self.cf.next_hop6, self.local);
    }
    /// Next hops of our updates for both families. The one for IPv4 may be missing.
    fn next_hops(&self) -> (IpAddr, IpAddr) {
        let is_ip4_used =
            !self.next_hop4.is_zero() && !self.cf.prefer_next_hop6 || !self.cf.extended_next_hop;
        (if is_ip4_used { self.next_hop4 } else { self.next_hop6 }, self.next_hop6)
    }
    /// Are routes not advertised to the link from which they have come (RFC 8966, section 3.7.4)? All
    /// routers there have to hear each other, which is known about wires and links with two ends.
    pub fn has_split_horizon(&self) -> bool {
        self.cf.split_horizon.unwrap_or(match self.cf.ty {
            IfaceType::Wired => true,
            IfaceType::Wireless => false,
            IfaceType::Tunnel => !self.iface.has(IfFlags::MULTIACCESS),
        })
    }
    pub fn next_hop(&self, net: &NetAddr) -> IpAddr {
        let (for_ip4, for_ip6) = self.next_hops();
        if net.net_type() == NetType::Ip4 {
            for_ip4
        } else {
            for_ip6
        }
    }
}

impl Babel {
    /// `babel_if_notify`
    pub(crate) fn iface_notify(&mut self, core: &mut Core, change: IfChange, i: &Rc<Iface>) {
        let id = self.find_iface(i);
        if change.intersects(IfChange::UPDOWN | IfChange::LLV6) {
            if let Some(id) = id {
                self.remove_iface(core, id);
            }
            if let Some(cf) = self.wanted_iface(core, i) {
                self.add_iface(core, i, cf);
            }
            return;
        }
        let Some(id) = id else { return };
        if change.contains(IfChange::ADDR4) {
            let old = self.ifaces[id].next_hops();
            self.ifaces[id].set_next_hops();
            self.check_next_hop(core, id);
            if self.ifaces[id].next_hops() != old {
                self.trigger_table(core, id);
            }
        }
        if change.contains(IfChange::MTU) {
            self.update_buffers(core, id);
        }
        if change.contains(IfChange::LINK) {
            self.update_state(core, id);
        }
    }
    fn find_iface(&self, i: &Rc<Iface>) -> Option<IfaceId> {
        self.iface_order.iter().copied().find(|id| Rc::ptr_eq(&self.ifaces[*id].iface, i))
    }
    /// Configuration of an interface which can be used.
    fn wanted_iface(&self, core: &Core, i: &Rc<Iface>) -> Option<Rc<IfaceConfig>> {
        let s = &core.protos[self.id];
        if !i.is_up()
            || i.has(IfFlags::IGNORE)
            || s.vrf_set && !i.in_vrf(s.vrf.as_ref())
            || i.llv6.borrow().is_none()
        {
            return None;
        }
        let cf = iface_patt_find(&self.cf.spec::<BabelConfig>().ifaces, i, None).cloned()?;
        if !i.has(IfFlags::MULTICAST) {
            log_err!("{}: Interface {} does not support multicast", s.name, i.name);
            return None;
        }
        Some(cf)
    }

    /// `babel_reconfigure_ifaces`; the new configuration is set already.
    pub(crate) fn reconfigure_ifaces(&mut self, core: &mut Core) {
        for i in core.ifaces.list.clone() {
            match (self.find_iface(&i), self.wanted_iface(core, &i)) {
                (Some(id), Some(cf)) => {
                    if self.ifaces[id].cf.has_same_socket(&cf) {
                        self.reconfigure_iface(core, id, cf);
                    } else {
                        log_info!("{}: Restarting interface {}", self.name(core), i.name);
                        self.remove_iface(core, id);
                        self.add_iface(core, &i, cf);
                    }
                }
                (Some(id), None) => self.remove_iface(core, id),
                (None, Some(cf)) => self.add_iface(core, &i, cf),
                (None, None) => {}
            }
        }
    }
    /// `babel_reconfigure_iface`
    fn reconfigure_iface(&mut self, core: &mut Core, id: IfaceId, new: Rc<IfaceConfig>) {
        let i = &mut self.ifaces[id];
        trace!(core, self.id, D_EVENTS, "Reconfiguring interface {}", i.iface.name);
        let (old_next_hops, had_split_horizon) = (i.next_hops(), i.has_split_horizon());
        let old = std::mem::replace(&mut i.cf, new.clone());
        i.set_next_hops();
        if i.open_failed {
            return self.iface_locked(core, id);
        }
        if !new.has_same_auth(&old) {
            for n in &i.neighbors {
                if let Some(n) = self.neighbors.get_mut(*n) {
                    n.auth.has_passed = false;
                }
            }
        }
        let now = core.now();
        if i.next_hello > now + new.hello_interval {
            i.next_hello = first_time(now, new.hello_interval);
        }
        if i.next_regular > now + new.update_interval {
            i.next_regular = first_time(now, new.update_interval);
        }
        self.update_buffers(core, id);
        self.check_next_hop(core, id);
        self.update_state(core, id);
        // Neighbors shall not wait for new costs and next hops.
        if self.ifaces[id].next_hops() != old_next_hops {
            self.trigger_table(core, id);
        }
        if self.ifaces[id].has_split_horizon() != had_split_horizon {
            let on_link = self.tables.iter_mut().filter(|(_, en)| en.link == id);
            on_link.for_each(|(_, en)| (en.updated, en.urgent) = (now, now));
            self.trigger_iface(core, id, true);
        }
        for n in self.ifaces[id].neighbors.clone() {
            self.update_cost(core, n);
            // The time to the next IHU was promised according to the old interval (section 3.4.2).
            if let Some(n) = self.neighbors.get_mut(n).filter(|_| new.hello_interval > old.hello_interval) {
                n.ihu_countdown = 0;
            }
            if self.neighbors.get(n).is_some_and(BabelNeighbor::wants_ihu) {
                self.ifaces[id].next_hello = now;
            }
        }
        if self.ifaces[id].is_up {
            self.kick_iface_timer(core, id);
        }
    }

    /// The protocol is started there when the lock is acquired (`babel_add_iface`).
    fn add_iface(&mut self, core: &mut Core, i: &Rc<Iface>, cf: Rc<IfaceConfig>) {
        trace!(core, self.id, D_EVENTS, "Adding interface {}", i.name);
        let Some(ifa) = i.llv6.borrow().clone() else { return };
        let (pid, owner) = (self.id, Owner::Proto(self.id));
        let spec = LockSpec {
            ty: LockType::Udp,
            addr: IP6_BABEL_ROUTERS.into(),
            addr_local: IpAddr::NONE,
            port: cf.port,
            inst: 0,
            iface: Some(i.clone()),
            vrf: None,
        };
        let id = self.ifaces.insert_with(|id| BabelIface {
            iface: i.clone(),
            cf,
            lock: core.olock_acquire(
                owner,
                spec,
                proto_hook(pid, move |p: &mut Babel, c| p.iface_locked(c, id)),
            ),
            open_failed: false,
            sock: None,
            local: ifa.ip,
            next_hop4: IpAddr::NONE,
            next_hop6: IpAddr::NONE,
            is_up: false,
            neighbors: vec![],
            hello_seqno: Seqno(random_u32() as u16),
            counter: PacketCounter::new(),
            queue: Queue::default(),
            send_timer: core.timer_new(
                owner,
                Btime::ZERO,
                Btime::ZERO,
                proto_hook(pid, move |p: &mut Babel, c| p.send_queue(c, id)),
            ),
            body_limit: 0,
            told: EntrySet::default(),
            started: Btime::ZERO,
            pending: vec![],
            ack_nonce: 0,
            timer: core.timer_new(
                owner,
                Btime::ZERO,
                Btime::ZERO,
                proto_hook(pid, move |p: &mut Babel, c| p.iface_timer(c, id)),
            ),
            next_hello: Btime::ZERO,
            next_regular: Btime::ZERO,
            greetings: GREETINGS,
            by_addr: HashMap::new(),
            last_triggered: Btime::ZERO,
            next_table: Btime::ZERO,
            want_triggered: None,
            is_urgent: false,
            urgent_updates: URGENT_UPDATES,
            wants_table: false,
            #[cfg(test)]
            is_simulated: false,
        });
        self.iface_order.push(id);
        self.ifaces[id].set_next_hops();
        self.check_next_hop(core, id);
    }
    /// `babel_remove_iface`
    fn remove_iface(&mut self, core: &mut Core, id: IfaceId) {
        let Some(i) = self.ifaces.get(id) else { return };
        trace!(core, self.id, D_EVENTS, "Removing interface {}", i.iface.name);
        for n in i.neighbors.clone() {
            self.remove_neighbor(core, n);
        }
        self.iface_order.retain(|x| *x != id);
        let Some(i) = self.ifaces.remove(id) else { return };
        if let Some(sk) = i.sock {
            core.sk_close(sk);
        }
        core.olock_release(i.lock);
        core.timer_free(i.timer);
        core.timer_free(i.send_timer);
    }

    /// `babel_iface_locked`
    fn iface_locked(&mut self, core: &mut Core, id: IfaceId) {
        if !self.ifaces.contains(id) {
            return;
        }
        let result = self.open_socket(core, id);
        self.ifaces[id].open_failed = result.is_err();
        match result {
            Ok(sk) => self.ifaces[id].sock = Some(sk),
            Err(e) => {
                let name = self.name(core);
                sk_log_error(name, &e);
                log_err!("{name}: Cannot open socket for {}", self.ifaces[id].iface.name);
                return;
            }
        }
        self.update_buffers(core, id);
        self.update_state(core, id);
    }
    /// `babel_open_socket`
    fn open_socket(&self, core: &mut Core, id: IfaceId) -> SkResult<SockId> {
        let i = &self.ifaces[id];
        let mut par = SockParams::new(SkType::Udp);
        (par.sport, par.dport) = (i.cf.port, i.cf.port);
        par.iface = Some(i.iface.clone());
        par.saddr = i.local;
        par.vrf = core.protos[self.id].vrf.clone();
        par.tos = Some(i.cf.tx_tos);
        par.priority = Some(i.cf.tx_priority);
        par.ttl = Some(1);
        par.flags = SkFlags::LADDR_RX;
        par.rx_queue = RX_QUEUE;
        par.hooks = SockHooks {
            rx: proto_rx(self.id, move |p: &mut Babel, core, _, data, info| {
                p.receive(core, id, data, info);
                data.len()
            }),
            tx: proto_tx(self.id, move |p: &mut Babel, core, _| p.socket_ready(core, id)),
            err: proto_err(self.id, move |p: &mut Babel, core, _, errno| p.socket_error(core, id, errno)),
            accept: None,
        };
        let sk = core.sk_open(Owner::Proto(self.id), par)?;
        let group = IP6_BABEL_ROUTERS.into();
        match core.sk_setup_multicast(sk).and_then(|()| core.sk_join_group(sk, group)) {
            Ok(()) => Ok(sk),
            Err(e) => {
                core.sk_close(sk);
                Err(e)
            }
        }
    }
    /// `babel_iface_update_buffers`
    fn update_buffers(&mut self, core: &mut Core, id: IfaceId) {
        let name = &core.protos[self.id].name;
        let i = &mut self.ifaces[id];
        let mtu = (i.iface.mtu.get() as usize).clamp(MIN_MTU, u16::MAX.into());
        let or_mtu = |v| if v > 0 { v } else { mtu };
        // Longer packets are not allowed, and all up to the MTU have to be received (RFC 8966, section 4).
        let mut tx_size = or_mtu(i.cf.tx_length).min(mtu);
        let overhead = auth::overhead(&i.cf);
        let least = IP_UDP_HEADERS + HEADER_LENGTH + MIN_BODY_LENGTH + overhead;
        if tx_size < least {
            let iface = &i.iface.name;
            log_warn!(
                "{name}: Packets of {tx_size} B are too short for all keys on {iface}, using {least} B"
            );
            tx_size = least;
        }
        i.body_limit = tx_size - IP_UDP_HEADERS - overhead;
        if let Some(sk) = i.sock {
            core.sk_set_rbsize(sk, i.cf.rx_buffer.max(mtu).max(tx_size));
            core.sk_set_tbsize(sk, tx_size);
        }
    }
    fn check_next_hop(&self, core: &Core, id: IfaceId) {
        let i = &self.ifaces[id];
        if i.next_hop4.is_zero() && self.ip4.is_some() && !i.cf.extended_next_hop {
            log_warn!("{}: Missing IPv4 next hop address for {}", self.name(core), i.iface.name);
        }
    }

    /// Start or stop the protocol according to the state of the link
    /// (`babel_iface_update_state`).
    fn update_state(&mut self, core: &mut Core, id: IfaceId) {
        let i = &self.ifaces[id];
        match i.can_send() && i.is_link_up() {
            up if up == i.is_up => {}
            true => self.start_iface(core, id),
            false => self.stop_iface(core, id),
        }
    }
    /// `babel_iface_start`
    fn start_iface(&mut self, core: &mut Core, id: IfaceId) {
        let now = core.now();
        let i = &mut self.ifaces[id];
        trace!(core, self.id, D_EVENTS, "Starting interface {}", i.iface.name);
        i.is_up = true;
        // There will be a retraction of everything.
        (i.told, i.started) = (EntrySet::default(), now);
        // Neighbors known before may have forgotten us meanwhile.
        for n in &i.neighbors {
            if let Some(n) = self.neighbors.get_mut(*n) {
                n.ihu_countdown = 0;
            }
        }
        i.next_hello = first_time(now, i.cf.hello_interval);
        i.next_regular = first_time(now, i.cf.update_interval);
        i.last_triggered = now;
        (i.want_triggered, i.is_urgent) = (None, false);
        (i.wants_table, i.next_table) = (false, Btime::ZERO);
        core.timer_start(i.timer, KICK);

        self.send_hello(core, id, None);
        self.send_wildcard_retraction(core, id);
        self.send_wildcard_request(core, id);
        self.send_update(core, id, Btime::ZERO, None);
    }
    /// Retract routes from neighbors instead of removing them, so that their
    /// history is known when the interface comes back (`babel_iface_stop`).
    fn stop_iface(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        trace!(core, self.id, D_EVENTS, "Stopping interface {}", i.iface.name);
        i.is_up = false;
        i.queue.clear();
        i.pending.clear();
        core.timer_stop(i.timer);
        for n in i.neighbors.clone() {
            for e in self.neighbors.get(n).map(|n| n.routes.to_vec()).unwrap_or_default() {
                self.retract_route(core, e, n);
            }
        }
    }
    /// Retract all our routes, and let neighbors recognize the end soon by a short
    /// interval of hellos (`babel_iface_shutdown`).
    pub(crate) fn say_goodbye(&mut self, core: &mut Core, id: IfaceId) {
        if self.ifaces[id].is_up {
            self.send_hello(core, id, Some(crate::packet::MIN_INTERVAL));
            self.send_wildcard_retraction(core, id);
            self.flush_queue(core, id);
        }
    }

    // Timer

    /// Send hellos and updates. An update is regular, with everything, or
    /// triggered, with entries changed since the trigger (`babel_iface_timer`).
    fn iface_timer(&mut self, core: &mut Core, id: IfaceId) {
        let Some(i) = self.ifaces.get_mut(id).filter(|i| i.is_up) else { return };
        let now = core.now();
        if now >= i.next_hello {
            i.next_hello = next_time(now, i.cf.hello_interval);
            self.send_hello(core, id, None);
        }
        let i = &mut self.ifaces[id];
        if now >= i.next_regular {
            trace!(core, self.id, D_EVENTS, "Sending regular updates on {}", i.iface.name);
            i.next_regular = next_time(now, i.cf.update_interval);
            self.send_wanted(core, id, true);
        } else if i.triggered_time().is_some_and(|t| now >= t) {
            trace!(core, self.id, D_EVENTS, "Sending triggered updates on {}", i.iface.name);
            i.last_triggered = now;
            let is_whole = i.wants_table && now >= i.next_table;
            if is_whole {
                let interval = i.cf.hello_interval;
                i.next_table = i.next_table.max(now - interval * (QUICK_TABLES - 1)) + interval;
            }
            self.send_wanted(core, id, is_whole);
        }
        self.repeat_urgent(core, id);

        let i = &self.ifaces[id];
        let triggered = i.triggered_time();
        let acks = i.pending.iter().map(|p| p.expires);
        let next = acks.chain(triggered).fold(i.next_hello.min(i.next_regular), Btime::min);
        core.timer_set(i.timer, next);
        // This time was random already.
        self.hurry(core, id, Btime::ZERO);
    }
    /// Send the whole table or changes.
    fn send_wanted(&mut self, core: &mut Core, id: IfaceId, is_whole: bool) {
        let i = &mut self.ifaces[id];
        let change = i.want_triggered.take();
        i.is_urgent = false;
        i.wants_table &= !is_whole;
        let since = change.filter(|_| !is_whole).unwrap_or(Btime::ZERO);
        self.send_update(core, id, since, change);
    }
    /// Send a hello because of a new neighbor, or a bit later when there are too many of them.
    pub(crate) fn greet_all(&mut self, core: &mut Core, id: IfaceId) {
        let (i, now) = (&mut self.ifaces[id], core.now());
        if !i.greetings.limit(now) {
            self.send_hello(core, id, None);
        } else if i.is_up {
            let at = now + GREETING_DELAY;
            i.next_hello = i.next_hello.min(at);
            core.timer_set_min(i.timer, at);
        }
    }
    /// `babel_iface_kick_timer`
    fn kick_iface_timer(&self, core: &mut Core, id: IfaceId) {
        // Usually, there is something to do on several interfaces, which is done together then.
        let when = round_up(core.now() + KICK / 2 + random_time(KICK / 2), KICK / 10);
        core.timer_set_min(self.ifaces[id].timer, when);
    }
    /// Let the timer repeat urgent updates.
    pub(crate) fn watch_pending(&self, core: &mut Core, id: IfaceId) {
        let i = &self.ifaces[id];
        if let Some(when) = i.pending.iter().map(|p| p.expires).min() {
            core.timer_set_min(i.timer, when);
        }
    }

    /// Send entries updated just now, or since the previous call, soon
    /// (`babel_trigger_iface_update`).
    pub(crate) fn trigger_iface(&mut self, core: &mut Core, id: IfaceId, is_urgent: bool) {
        self.changes = Changes::default();
        let i = &mut self.ifaces[id];
        if i.is_up {
            // A table which is wanted may have to wait longer.
            let mut was_triggered = i.want_triggered.is_some();
            i.want_triggered.get_or_insert(core.now());
            if is_urgent && !i.is_urgent && !i.urgent_updates.limit(core.now()) {
                (i.is_urgent, was_triggered) = (true, false);
            }
            self.schedule_triggered(core, id, was_triggered);
        }
    }
    /// Something has changed for all entries, so they are sent soon.
    fn trigger_table(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        // Not only when an answer to a request would be sent.
        (i.next_table, i.wants_table) = (Btime::ZERO, false);
        self.answer_by_table(core, id);
    }
    /// A neighbor wants all entries. They are sent soon, unless that was done just now.
    pub(crate) fn answer_by_table(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        if i.is_up {
            let was_triggered = std::mem::replace(&mut i.wants_table, true) || i.want_triggered.is_some();
            self.schedule_triggered(core, id, was_triggered);
        }
    }
    fn schedule_triggered(&self, core: &mut Core, id: IfaceId, is_scheduled: bool) {
        if is_scheduled {
            return;
        }
        let name = &self.ifaces[id].iface.name;
        let seqno = self.update_seqno.0;
        trace!(core, self.id, D_EVENTS, "Scheduling triggered updates for {name} seqno {seqno}");
        self.kick_iface_timer(core, id);
    }
    /// Neighbors have to know about a change made now (`babel_trigger_update`).
    pub(crate) fn trigger_update(&mut self, core: &mut Core, is_urgent: bool) {
        for i in 0..self.iface_order.len() {
            self.trigger_iface(core, self.iface_order[i], is_urgent);
        }
    }
}

/// Time of the next regular message after one which is sent now.
pub fn next_time(now: Btime, period: Btime) -> Btime {
    let part = period / JITTER_PART;
    now + period - QUEUE_DELAY.min(part) - random_time(part)
}
/// The first time is random to avoid synchronization of routers.
fn first_time(now: Btime, period: Btime) -> Btime {
    now + random_time(period)
}
/// Random time shorter than the given one.
pub fn random_time(max: Btime) -> Btime {
    Btime::micros(random_upto(max.to_us().max(1) as u64 - 1) as i64)
}

#[cfg(test)]
impl Babel {
    /// Start an interface although it has no socket.
    pub(crate) fn force_iface(&mut self, core: &mut Core, id: IfaceId) {
        self.ifaces[id].is_simulated = true;
        self.ifaces[id].open_failed = false;
        self.update_buffers(core, id);
        self.start_iface(core, id);
    }
}
