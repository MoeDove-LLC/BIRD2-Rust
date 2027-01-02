//! Interfaces, their sockets and timers of updates.

use crate::auth;
use crate::config::{AuthType, IfaceConfig, Mode, RipConfig, TtlSecurity};
use crate::neighbor::NeighborId;
use crate::send::{Changed, Destination, Retry, Session};
use crate::table::Concerned;
use crate::{Rip, KICK};
use bird_core::arena::Id;
use bird_core::locks::{LockId, LockSpec, LockType};
use bird_core::log::RateLimit;
use bird_core::prelude::*;
use bird_core::sys::random::{random_u32, random_upto};
use smallvec::SmallVec;

const IP4_RIP_ROUTERS: Ip4 = Ip4(0xe000_0009);
const IP6_RIP_ROUTERS: Ip6 = Ip6::build(0xff02_0000, 0, 0, 9);

const IP4_HEADER_LENGTH: usize = 20;
const IP6_HEADER_LENGTH: usize = 40;
const UDP_HEADER_LENGTH: usize = 8;

/// Limits of the random time between two triggered updates (RFC 2453, section 3.10.1).
const TRIGGERED_INTERVAL: (Btime, Btime) = (Btime::secs(1), Btime::secs(5));
/// Whole tables sent to single neighbors which have asked for them. One small packet causes
/// thousands of them when the table is large.
const TABLES: RateLimit = RateLimit::new(1, 20);
/// When more neighbors ask, a regular update after this time answers them all together.
const COMMON_ANSWER_DELAY: Btime = Btime::secs(1);
/// Demand circuits: a request makes us repeat a packet for all at once, but not more often. The
/// packet is much longer than the request.
const REPETITIONS: RateLimit = RateLimit::new(1, 3);

pub type IfaceId = Id<RipIface>;

pub struct RipIface {
    pub iface: Rc<Iface>,
    pub cf: Rc<IfaceConfig>,
    lock: LockId,
    pub sock: Option<SockId>,
    /// Address used by the socket.
    pub local: IpAddr,
    /// Destination of updates.
    pub addr: IpAddr,
    /// Has the protocol been started on the interface?
    pub is_up: bool,
    /// Neighbors in the order of their creation.
    pub neighbors: Vec<NeighborId>,

    timer: TimerId,
    pub next_regular: Btime,
    pub next_triggered: Btime,
    /// Number of the oldest change which has not been sent yet.
    pub want_triggered: Option<u64>,
    /// Time of that change.
    triggered_at: Btime,

    /// Maximum length of a packet without IP and UDP headers and without an
    /// authentication trailer.
    pub tx_length: usize,
    pub session: Option<Session>,
    /// Limit of answers to requests for the whole table.
    pub tables: RateLimit,
    /// Sequence number of cryptographic authentication.
    pub auth_seq: u32,
    /// The first packet has the number zero, which is accepted after a restart.
    pub was_authenticated: bool,
    /// Wall clock time of the last look for expired keys.
    keys_checked: Btime,
    has_no_valid_key: bool,

    // Demand circuits.
    pub retry_timer: TimerId,
    /// Sequence number of the update which is being sent, or of the next one. The first one is
    /// random, so neighbors recognize a new start.
    pub seq: u16,
    /// The oldest one from the time since the last start.
    pub first_seq: u16,
    /// The last session was for a single neighbor.
    pub was_for_one: bool,
    /// Limit of repetitions caused by requests.
    pub repetitions: RateLimit,
    /// Repetition of a request which nobody has answered.
    pub request: Option<Retry>,
    /// Neighbors which do not answer any more. Nobody else would ask them for their tables when
    /// they are reachable again.
    pub lost: Vec<IpAddr>,
}

impl RipIface {
    /// Should a triggered update be sent now?
    pub fn has_waiting_changes(&self, now: Btime) -> bool {
        self.want_triggered.is_some() && now >= self.next_triggered
    }
    pub fn is_link_up(&self) -> bool {
        !self.cf.check_link || self.iface.has(IfFlags::LINK_UP)
    }
    /// Where updates are sent usually.
    pub fn everybody(&self) -> Destination {
        Destination { addr: self.addr, port: self.cf.port, only: None }
    }
    /// Are routes advertised with next hops other than this router? A demand circuit has none
    /// (RFC 2091, section 5.3).
    pub fn has_next_hops(&self) -> bool {
        !self.cf.demand_circuit
    }
    /// Do updates have to be sent here?
    pub fn is_active(&self) -> bool {
        self.is_up && !self.cf.passive
    }
}

/// Address needed by the protocol.
fn local_address(i: &Iface, ng: bool) -> Option<Rc<Ifa>> {
    if ng { &i.llv6 } else { &i.addr4 }.borrow().clone()
}

impl Rip {
    pub(crate) fn iface_notify(&mut self, core: &mut Core, change: IfChange, i: &Rc<Iface>) {
        if i.has(IfFlags::IGNORE) {
            return;
        }
        let id = self.find_iface(i);
        let address = if self.is_ng() { IfChange::LLV6 } else { IfChange::ADDR4 };
        if change.intersects(IfChange::UPDOWN | address) {
            if let Some(id) = id {
                self.remove_iface(core, id);
            }
            if !i.is_up() {
                self.sequences.forget_iface(i.index.get());
            }
            if let Some(cf) = self.wanted_iface(core, self.conf(), i) {
                self.add_iface(core, i, cf);
            }
            return;
        }
        let Some(id) = id else { return };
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
    fn wanted_iface(&self, core: &Core, cf: &RipConfig, i: &Rc<Iface>) -> Option<Rc<IfaceConfig>> {
        let s = &core.protos[self.id];
        let is_usable = i.is_up()
            && !(s.vrf_set && !i.in_vrf(s.vrf.as_ref()))
            && local_address(i, self.is_ng()).is_some();
        is_usable.then(|| iface_patt_find(&cf.ifaces, i, None).cloned()).flatten()
    }

    /// `rip_reconfigure_ifaces`; the new configuration is set already.
    pub(crate) fn reconfigure_ifaces(&mut self, core: &mut Core) {
        for i in core.ifaces.list.clone() {
            let s = &core.protos[self.id];
            if (s.vrf_set && !i.in_vrf(s.vrf.as_ref())) || !i.is_up() {
                continue;
            }
            match (self.find_iface(&i), self.wanted_iface(core, self.conf(), &i)) {
                (Some(id), Some(cf)) => {
                    if !self.ifaces[id].cf.has_same_socket(&cf) {
                        log_info!("{}: Restarting interface {}", self.name(core), i.name);
                        self.remove_iface(core, id);
                        self.add_iface(core, &i, cf);
                    } else {
                        self.reconfigure_iface(core, id, cf);
                    }
                }
                (Some(id), None) => self.remove_iface(core, id),
                (None, Some(cf)) => self.add_iface(core, &i, cf),
                (None, None) => {}
            }
        }
    }
    /// `rip_reconfigure_iface`
    fn reconfigure_iface(&mut self, core: &mut Core, id: IfaceId, new: Rc<IfaceConfig>) {
        let i = &mut self.ifaces[id];
        trace!(core, self.id, D_EVENTS, "Reconfiguring interface {}", i.iface.name);
        // It may stop to be passive.
        self.is_triggered = false;
        let old = std::mem::replace(&mut i.cf, new.clone());
        if !new.demand_circuit && i.next_regular > core.now() + new.update_time {
            i.next_regular = first_update(core.now(), new.update_time);
        }
        let is_up = i.is_up;
        self.update_buffers(core, id);
        let view = |c: &IfaceConfig| (c.metric, c.split_horizon, c.poison_reverse, c.passive);
        if is_up && new.demand_circuit && view(&new) != view(&old) {
            if !new.passive {
                // Nothing is sent regularly, so all routes have to be exchanged again.
                for n in &self.ifaces[id].neighbors {
                    self.neighbors[*n].has_sent_table = false;
                }
                self.introduce(core, id);
            } else if !old.passive {
                self.ifaces[id].request = None;
                self.reset_session(core, id);
                self.send_flush(core, id);
                // Nothing is repeated from now on, so a lost packet would mean a lost neighbor.
                for n in &self.ifaces[id].neighbors {
                    self.neighbors[*n].unanswered_since = None;
                }
            }
        }
        self.update_state(core, id);
        if new.bfd != old.bfd {
            for n in self.ifaces[id].neighbors.clone() {
                self.update_bfd(core, n);
            }
        }
        let i = &self.ifaces[id];
        if i.is_up {
            self.kick_iface_timer(core, id);
        } else if i.sock.is_none() {
            core.olock_retry(i.lock);
        }
    }

    /// The protocol is started there when the lock is acquired (`rip_add_iface`).
    fn add_iface(&mut self, core: &mut Core, i: &Rc<Iface>, cf: Rc<IfaceConfig>) {
        trace!(core, self.id, D_EVENTS, "Adding interface {}", i.name);
        let ng = self.is_ng();
        let Some(ifa) = local_address(i, ng) else { return };
        let addr = match cf.mode {
            _ if !cf.address.is_zero() => cf.address,
            Mode::Multicast if ng => IP6_RIP_ROUTERS.into(),
            Mode::Multicast => IP4_RIP_ROUTERS.into(),
            Mode::Broadcast => ifa.brd,
        };
        let (pid, owner) = (self.id, Owner::Proto(self.id));
        let spec = LockSpec {
            ty: LockType::Udp,
            // Sockets of different families do not collide.
            addr: if ng { IpAddr::NONE } else { Ip4::default().into() },
            addr_local: IpAddr::NONE,
            port: cf.port,
            inst: 0,
            iface: Some(i.clone()),
            vrf: None,
        };
        let seq = random_u32() as u16;
        let id = self.ifaces.insert_with(|id| RipIface {
            iface: i.clone(),
            cf,
            lock: core.olock_acquire(
                owner,
                spec,
                proto_hook(pid, move |p: &mut Rip, c| p.iface_locked(c, id)),
            ),
            sock: None,
            local: ifa.ip,
            addr,
            is_up: false,
            neighbors: vec![],
            timer: core.timer_new(
                owner,
                Btime::ZERO,
                Btime::ZERO,
                proto_hook(pid, move |p: &mut Rip, c| p.iface_timer(c, id)),
            ),
            next_regular: Btime::ZERO,
            next_triggered: Btime::ZERO,
            want_triggered: None,
            triggered_at: Btime::ZERO,
            tx_length: 0,
            session: None,
            tables: TABLES,
            auth_seq: 0,
            was_authenticated: false,
            keys_checked: Btime::ZERO,
            has_no_valid_key: false,
            retry_timer: core.timer_new(
                owner,
                Btime::ZERO,
                Btime::ZERO,
                proto_hook(pid, move |p: &mut Rip, c| p.retry_timer(c, id)),
            ),
            seq,
            first_seq: seq,
            was_for_one: false,
            repetitions: REPETITIONS,
            request: None,
            lost: vec![],
        });
        self.iface_order.push(id);
    }
    /// `rip_remove_iface`
    fn remove_iface(&mut self, core: &mut Core, id: IfaceId) {
        self.stop_iface(core, id);
        self.iface_order.retain(|x| *x != id);
        let Some(i) = self.ifaces.remove(id) else { return };
        trace!(core, self.id, D_EVENTS, "Removing interface {}", i.iface.name);
        if let Some(sk) = i.sock {
            core.sk_close(sk);
        }
        core.olock_release(i.lock);
        core.timer_free(i.timer);
        core.timer_free(i.retry_timer);
    }

    fn iface_locked(&mut self, core: &mut Core, id: IfaceId) {
        if !self.ifaces.contains(id) {
            return;
        }
        match self.open_socket(core, id) {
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
    /// `rip_open_socket`
    fn open_socket(&self, core: &mut Core, id: IfaceId) -> SkResult<SockId> {
        let i = &self.ifaces[id];
        let mut par = SockParams::new(SkType::Udp);
        par.af = Some(if self.is_ng() { Af::Ip6 } else { Af::Ip4 });
        (par.sport, par.dport) = (i.cf.port, i.cf.port);
        par.iface = Some(i.iface.clone());
        par.saddr = i.local;
        par.vrf = core.protos[self.id].vrf.clone();
        par.tos = Some(i.cf.tx_tos);
        par.priority = Some(i.cf.tx_priority);
        par.ttl = Some(if i.cf.ttl_security == TtlSecurity::Off { 1 } else { 255 });
        par.flags = SkFlags::LADDR_RX;
        par.rx_queue = RX_QUEUE;
        if i.cf.ttl_security == TtlSecurity::On {
            par.flags |= SkFlags::TTL_RX;
        }
        par.hooks = SockHooks {
            rx: proto_rx(self.id, move |p: &mut Rip, core, _, data, info| {
                p.receive(core, id, data, info);
                data.len()
            }),
            tx: proto_tx(self.id, move |p: &mut Rip, core, _| p.continue_session(core, id)),
            err: proto_err(self.id, move |p: &mut Rip, core, _, errno| p.socket_error(core, id, errno)),
            accept: None,
        };
        let sk = core.sk_open(Owner::Proto(self.id), par)?;
        let result = match i.cf.mode {
            Mode::Multicast => core.sk_setup_multicast(sk).and_then(|()| core.sk_join_group(sk, i.addr)),
            Mode::Broadcast if i.addr.is_zero() => Err(SkError::msg("Missing broadcast address")),
            Mode::Broadcast => core.sk_setup_broadcast(sk),
        };
        match result {
            Ok(()) => Ok(sk),
            Err(e) => {
                core.sk_close(sk);
                Err(e)
            }
        }
    }
    /// `rip_iface_update_buffers`
    fn update_buffers(&mut self, core: &mut Core, id: IfaceId) {
        let headers = UDP_HEADER_LENGTH + if self.is_ng() { IP6_HEADER_LENGTH } else { IP4_HEADER_LENGTH };
        let i = &mut self.ifaces[id];
        let or_mtu = |v| if v > 0 { v } else { i.iface.mtu.get() as usize };
        let tx_size = or_mtu(i.cf.tx_length);
        i.tx_length = tx_size.saturating_sub(headers + auth::trailer_length(&i.cf));
        if let Some(sk) = i.sock {
            core.sk_set_rbsize(sk, or_mtu(i.cf.rx_buffer).max(tx_size));
            core.sk_set_tbsize(sk, tx_size);
        }
    }

    /// Start or stop the protocol according to the state of the link
    /// (`rip_iface_update_state`).
    fn update_state(&mut self, core: &mut Core, id: IfaceId) {
        let i = &self.ifaces[id];
        match i.sock.is_some() && i.is_link_up() {
            up if up == i.is_up => {}
            true => self.start_iface(core, id),
            false => self.stop_iface(core, id),
        }
    }
    pub(crate) fn start_iface(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        trace!(core, self.id, D_EVENTS, "Starting interface {}", i.iface.name);
        i.is_up = true;
        self.is_triggered = false;
        if i.cf.auth_type == AuthType::Cryptographic {
            // The main timer looks for expired keys.
            core.timer_set_min(self.timer, core.now() + KICK);
        }
        if i.cf.demand_circuit {
            i.next_regular = Btime::INFINITY;
        } else {
            i.next_regular = first_update(core.now(), i.cf.update_time);
            core.timer_set(i.timer, i.next_regular);
        }
        if !i.cf.passive {
            self.introduce(core, id);
        }
    }
    /// Exchange complete tables with neighbors.
    fn introduce(&mut self, core: &mut Core, id: IfaceId) {
        let to = self.ifaces[id].everybody();
        self.send_request(core, id);
        self.send_table(core, id, to, None);
    }
    pub(crate) fn stop_iface(&mut self, core: &mut Core, id: IfaceId) {
        let i = &self.ifaces[id];
        trace!(core, self.id, D_EVENTS, "Stopping interface {}", i.iface.name);
        let says_goodbye = i.cf.demand_circuit && i.is_active();
        self.reset_session(core, id);
        if says_goodbye {
            self.send_flush(core, id);
        }
        self.ifaces[id].is_up = false;
        for n in self.ifaces[id].neighbors.clone() {
            self.remove_neighbor(core, n);
        }
        let i = &mut self.ifaces[id];
        i.request = None;
        i.lost.clear();
        (i.next_regular, i.next_triggered, i.want_triggered) = (Btime::ZERO, Btime::ZERO, None);
        self.is_triggered = false;
        core.timer_stop(i.timer);
        core.timer_stop(i.retry_timer);
    }

    /// Tell the administrator about expired keys (RFC 4822, section 5.1). Returns the time when
    /// the next one may expire.
    pub(crate) fn check_keys(&mut self, core: &Core) -> Btime {
        let (name, now) = (&core.protos[self.id].name, core.now_real());
        let mut next = Btime::INFINITY;
        for (_, i) in self.ifaces.iter_mut() {
            if !i.is_up || i.cf.auth_type != AuthType::Cryptographic {
                continue;
            }
            let (last, iface) = (std::mem::replace(&mut i.keys_checked, now), &i.iface.name);
            for p in &i.cf.passwords {
                let ends =
                    [p.generate_to, p.accept_to].map(|t| if t.is_zero() { Btime::INFINITY } else { t });
                ends.iter().filter(|t| **t > now).for_each(|t| next = next.min(*t));
                let end = ends[0].max(ends[1]);
                if end <= now && end > last && !last.is_zero() {
                    log_auth!("{name}: Authentication key {} on {iface} has expired", p.id);
                }
            }
            let expired = auth::expired_key(&i.cf, now);
            if let Some(key) = expired.filter(|_| !i.has_no_valid_key) {
                let what = if i.cf.fail_secure { "not used" } else { "used until there is another one" };
                log_auth!(
                    "{name}: No valid key for authentication on {iface}, the expired key {} is {what}",
                    key.id
                );
            }
            i.has_no_valid_key = expired.is_some();
        }
        if next == Btime::INFINITY {
            next
        } else {
            core.now() + (next - now)
        }
    }

    // Updates

    /// Send a regular or a triggered update. An update is not started while the
    /// previous one is still running (`rip_iface_timer`).
    fn iface_timer(&mut self, core: &mut Core, id: IfaceId) {
        // There were no changes for a moment. Attributes should not be held longer.
        self.last_export = None;
        let Some(i) = self.ifaces.get_mut(id).filter(|i| i.is_active()) else { return };
        let (now, period) = (core.now(), i.cf.update_time);
        trace!(core, self.id, D_EVENTS, "Interface timer fired for {}", i.iface.name);
        if i.session.is_some() {
            return;
        }
        let to = i.everybody();
        if now >= i.next_regular {
            trace!(core, self.id, D_EVENTS, "Sending regular updates for {}", i.iface.name);
            // The period does not depend on delays.
            let missed = (now - i.next_regular).to_us() / period.to_us().max(1);
            i.next_regular += period * (missed + 1);
            i.want_triggered = None;
            self.is_triggered = false;
            self.send_table(core, id, to, None);
        } else if let Some(since) = i.want_triggered.filter(|_| now >= i.next_triggered) {
            trace!(core, self.id, D_EVENTS, "Sending triggered updates for {}", i.iface.name);
            let (min, max) = TRIGGERED_INTERVAL;
            i.next_triggered = now + (min + random_time(max - min)).min(period / 2);
            i.want_triggered = None;
            let since = Changed { number: since, at: i.triggered_at };
            self.is_triggered = false;
            self.send_table(core, id, to, Some(since));
        }
        self.schedule_update(core, id);
    }
    /// Send the next regular update soon.
    pub(crate) fn hurry_update(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        i.next_regular = i.next_regular.min(core.now() + COMMON_ANSWER_DELAY);
        self.schedule_update(core, id);
    }
    /// Set the timer to the next update unless one is running; then it is called
    /// at its end.
    pub(crate) fn schedule_update(&mut self, core: &mut Core, id: IfaceId) {
        let i = &self.ifaces[id];
        if i.session.is_some() || !i.is_active() {
            return;
        }
        let triggered = i.want_triggered.map_or(Btime::INFINITY, |_| i.next_triggered);
        let next = i.next_regular.min(triggered);
        if next == Btime::INFINITY {
            core.timer_stop(i.timer);
        } else {
            core.timer_set(i.timer, next);
        }
    }
    /// `rip_iface_kick_timer`
    fn kick_iface_timer(&self, core: &mut Core, id: IfaceId) {
        core.timer_set_min(self.ifaces[id].timer, core.now() + KICK);
    }
    /// Neighbors have to know about a change of an entry (`rip_trigger_update`).
    pub(crate) fn trigger_update(&mut self, core: &mut Core, slot: u32, concerned: &Concerned) {
        if *concerned == Concerned::Nobody {
            return;
        }
        if self.is_triggered {
            self.add_change(slot);
            return;
        }
        // Others do not have to know, or they wait for a triggered update already.
        let needs_update = |id: &IfaceId| {
            let i = &self.ifaces[*id];
            i.is_active() && i.want_triggered.is_none() && concerned.includes(*id, i)
        };
        let new: SmallVec<[IfaceId; 4]> = self.iface_order.iter().copied().filter(needs_update).collect();
        if !new.is_empty() {
            self.drop_sent_changes();
        }
        let (number, now) = (self.add_change(slot), core.now());
        for id in new {
            let i = &mut self.ifaces[id];
            trace!(core, self.id, D_EVENTS, "Scheduling triggered updates for {}", i.iface.name);
            (i.want_triggered, i.triggered_at) = (Some(number), now);
            core.timer_set_min(i.timer, now + KICK);
        }
        self.is_triggered = *concerned == Concerned::Everybody;
    }
}

/// Time of the first regular update, random to avoid synchronization of
/// routers.
fn first_update(now: Btime, period: Btime) -> Btime {
    now + random_time(period) + KICK
}
fn random_time(limit: Btime) -> Btime {
    Btime::micros(random_upto(limit.to_us().max(1) as u64 - 1) as i64)
}
