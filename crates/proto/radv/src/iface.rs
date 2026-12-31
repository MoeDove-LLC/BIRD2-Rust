//! Interfaces, timers of advertisements and their contents.

use crate::config::{DnsLifetime, IfaceConfig, OptionLists, Preference};
use crate::packet::{self, advertised, Advertisement, Header, Message, TooMuch};
use crate::prefixes::Prefix;
use crate::Radv;
use bird_core::arena::Id;
use bird_core::locks::{LockId, LockSpec, LockType};
use bird_core::log::{log_rl_msg, Level, RateLimit};
use bird_core::prelude::*;
use bird_core::sys::random::random_upto;
use std::collections::BTreeMap;

#[cfg(test)]
mod tests;

/// Minimum delay between router advertisements on ordinary multicast links (RFC 4861 6.2.6).
const MIN_DELAY: Btime = Btime::secs(3);
/// `MAX_INITIAL_RTR_ADVERTISEMENTS`
const INITIAL_COUNT: u8 = 3;
/// `MAX_INITIAL_RTR_ADVERT_INTERVAL`
const MAX_INITIAL_INTERVAL: Btime = Btime::secs(16);
/// Longest random delay of an answer to a solicitation (`MAX_RA_DELAY_TIME`).
const MAX_ANSWER_DELAY: Btime = Btime::millis(500);
/// Answers sent by unicast; there is a common one when more are needed.
const UNICAST_ANSWERS: RateLimit = RateLimit::new(5, 10);
const ALL_NODES: IpAddr = IpAddr(Ip6::build(0xff02_0000, 0, 0, 1));
const ALL_ROUTERS: IpAddr = IpAddr(Ip6::build(0xff02_0000, 0, 0, 2));
/// Most packets of one advertisement. They have place for thousands of routes.
const MAX_PACKETS: usize = 64;

pub type IfaceId = Id<RadvIface>;

/// The multicast limit belongs to the link. A new owner of the interface
/// lock may start immediately after its predecessor sent a final RA.
#[derive(Default)]
struct RecentMulticasts {
    sent: BTreeMap<u32, Btime>,
    prune_at: Btime,
}
impl RecentMulticasts {
    fn remember(&mut self, index: u32, last: Btime, now: Btime) {
        if now >= self.prune_at {
            self.sent.retain(|_, t| *t + MIN_DELAY > now);
            self.prune_at = now + MIN_DELAY;
        }
        if last + MIN_DELAY > now {
            self.sent.insert(index, last);
        }
    }
}

/// The first multicast may be delayed beyond a short linger interval.
pub(super) struct Withdrawal {
    changed: Btime,
    /// None once sent. Even with persistent send errors, a host won't
    /// retain the old route beyond its advertised lifetime.
    pending_until: Option<Btime>,
    /// The packet containing this option in the current rotation.
    packet: Option<usize>,
}

impl Withdrawal {
    pub(super) fn new(now: Btime, lifetime: u32) -> Self {
        Self { changed: now, pending_until: Some(now + Btime::secs(lifetime.into())), packet: None }
    }

    fn record(&mut self, ra: &Advertisement, first: &mut Option<usize>) {
        if self.pending_until.is_some() {
            let index = ra.current_packet();
            self.packet = Some(index);
            first.get_or_insert(index);
        }
    }

    fn lingers(&mut self, now: Btime, linger: Btime, valid: &mut Btime, defer: bool) -> bool {
        self.packet = None;
        let end = self.changed + linger;
        let end = self.pending_until.map_or(end, |t| end.max(t));
        if linger.is_zero() || (end <= now && !defer) {
            return false;
        }
        *valid = (*valid).min(end);
        true
    }
}

/// `struct radv_iface`
pub struct RadvIface {
    pub iface: Rc<Iface>,
    pub cf: Rc<IfaceConfig>,
    lock: LockId,
    /// A missing socket alone could also mean we are still waiting for the lock.
    open_failed: bool,
    sock: Option<SockId>,
    pub prefixes: BTreeMap<NetAddr, Prefix>,
    /// Former RIOs, scoped to the link on which they were advertised.
    withdrawn: BTreeMap<NetAddr, (Preference, Withdrawal)>,
    /// A packet with pending withdrawals may go ahead of the regular rotation.
    priority: Option<usize>,
    /// Short lifetimes require a complete rotation before repacking.
    preserve_positions: bool,
    /// Advance the regular cursor at least every other multicast.
    rotate_next: bool,
    /// The last advertisement, which says that this router must not be used.
    closing: bool,
    /// Give a congested socket one more chance without blocking shutdown.
    retry_final: bool,

    pub timer: TimerId,
    /// Time of the last advertisement for all.
    pub last: Option<Btime>,
    /// Rotate through the current packets; never queue a snapshot across changes.
    next_packet: usize,
    /// Only an actual solicitation can shorten the periodic interval.
    solicited: usize,
    /// How many of the first advertisements remain; these are more frequent.
    initial: u8,
    /// Router lifetime in the last advertisement.
    pub router_lifetime: u32,
    /// Prepared advertisement, valid until some prefix or route is forgotten.
    packets: Option<Rc<Vec<Vec<u8>>>>,
    valid_time: Btime,

    /// Hosts waiting for an answer, with the time to send it.
    solicitors: Vec<(Btime, IpAddr)>,
    answer_timer: TimerId,
    answers: RateLimit,
}

impl RadvIface {
    pub(crate) fn forget_default(&mut self) {
        self.withdrawn.remove(&NetAddr::ip6(Ip6::default(), 0));
    }

    pub(crate) fn withdraw(&mut self, net: &NetAddr, route: (Preference, u32), now: Btime) {
        if self.sock.is_some() && self.cf.route_linger > Btime::ZERO {
            let (preference, lifetime) = route;
            self.withdrawn.insert(net.clone(), (preference, Withdrawal::new(now, lifetime)));
            self.packets = None;
        }
    }

    fn set_config(&mut self, cf: Rc<IfaceConfig>, now: Btime) {
        // A deleted default passes back to the header or a propagated RIO.
        let old = std::mem::replace(&mut self.cf, cf);
        for (n, &route) in &old.options.routes {
            if n.pxlen() > 0 && !self.cf.options.routes.contains_key(n) {
                self.withdraw(n, route, now);
            }
        }
    }

    fn lifetime(&self, active: bool) -> u32 {
        if self.closing {
            0
        } else {
            advertised(self.cf.default_lifetime, active)
        }
    }

    fn multicast_delay(&self) -> Btime {
        self.cf.min_delay.max(MIN_DELAY).min(Btime::secs(self.cf.max_ra_int.into()))
    }
}

/// Reasons to send an advertisement.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Event {
    /// The interface or its link has come up.
    Init,
    /// Options, prefixes or routes have changed.
    Change,
    /// Somebody asked for it.
    Solicitation,
}
impl Event {
    fn name(self) -> &'static str {
        match self {
            Event::Init => "Init",
            Event::Change => "Change",
            Event::Solicitation => "RS",
        }
    }
}

impl Radv {
    pub(crate) fn find_iface(&self, i: &Rc<Iface>) -> Option<IfaceId> {
        // Addresses of a new interface, the last one, are announced after it.
        self.iface_order.iter().rev().copied().find(|id| Rc::ptr_eq(&self.ifaces[*id].iface, i))
    }

    // Changes of interfaces

    /// `radv_if_notify`
    pub(crate) fn iface_changed(&mut self, core: &mut Core, change: IfChange, i: &Rc<Iface>) {
        // During daemon shutdown Device flushes the interface inventory,
        // even though the link and our bound socket are still usable. Keep
        // a pending final advertisement until its multicast deadline.
        if core.protos[self.id].state == PState::Stop && core.config.as_ref().is_some_and(|c| c.shutdown) {
            return;
        }
        let id = self.find_iface(i);
        if change.intersects(IfChange::UPDOWN | IfChange::LLV6) {
            if let Some(id) = id {
                self.remove_iface(core, id);
            }
            if core.protos[self.id].state == PState::Up {
                if let Some(cf) = self.wanted_iface(core, i) {
                    self.add_iface(core, i, cf);
                }
            }
            return;
        }
        let Some(id) = id else { return };
        if change.contains(IfChange::LINK) {
            if i.has(IfFlags::LINK_UP) {
                self.notify(core, id, Event::Init);
            } else {
                self.withdraw_routers(core, i);
            }
        }
        if change.contains(IfChange::MTU) {
            self.ifaces[id].packets = None;
            if let Some(sk) = self.ifaces[id].sock {
                core.sk_set_rbsize(sk, buffer_size(i));
            }
        }
    }
    /// Configuration of an interface which can be used.
    fn wanted_iface(&self, core: &Core, i: &Rc<Iface>) -> Option<Rc<IfaceConfig>> {
        let s = &core.protos[self.id];
        let is_usable = i.is_up()
            && !i.has(IfFlags::IGNORE)
            && i.has(IfFlags::MULTICAST)
            && !(s.vrf_set && !i.in_vrf(s.vrf.as_ref()))
            && i.llv6.borrow().is_some();
        is_usable.then(|| iface_patt_find(&self.conf().ifaces, i, None).cloned()).flatten()
    }
    /// `radv_iface_new`
    fn add_iface(&mut self, core: &mut Core, i: &Rc<Iface>, cf: Rc<IfaceConfig>) {
        trace!(core, self.id, D_EVENTS, "Adding interface {}", i.name);
        let (pid, owner) = (self.id, Owner::Proto(self.id));
        let id = self.ifaces.insert(RadvIface {
            iface: i.clone(),
            cf,
            lock: LockId::NONE,
            open_failed: false,
            sock: None,
            prefixes: BTreeMap::new(),
            withdrawn: BTreeMap::new(),
            priority: None,
            preserve_positions: false,
            rotate_next: false,
            closing: false,
            retry_final: false,
            timer: TimerId::NONE,
            last: None,
            next_packet: 0,
            solicited: 0,
            initial: 0,
            router_lifetime: 0,
            packets: None,
            valid_time: Btime::INFINITY,
            solicitors: vec![],
            answer_timer: TimerId::NONE,
            answers: UNICAST_ANSWERS,
        });
        self.iface_order.push(id);
        let mut timer = |f: fn(&mut Radv, &mut Core, IfaceId)| {
            core.timer_new(
                owner,
                Btime::ZERO,
                Btime::ZERO,
                proto_hook(pid, move |p: &mut Radv, core| f(p, core, id)),
            )
        };
        self.ifaces[id].timer = timer(Radv::timer_fired);
        self.ifaces[id].answer_timer = timer(Radv::answer_solicitors);
        let hook = proto_hook(pid, move |p: &mut Radv, core| p.lock_acquired(core, id));
        self.ifaces[id].lock = core.olock_acquire(owner, Self::lock_spec(i), hook);
    }
    fn lock_spec(i: &Rc<Iface>) -> LockSpec {
        LockSpec {
            ty: LockType::Ip,
            addr: IpAddr::NONE,
            addr_local: IpAddr::NONE,
            port: packet::ICMPV6_PROTO.into(),
            inst: 0,
            iface: Some(i.clone()),
            vrf: None,
        }
    }
    /// `radv_iface_add`
    fn lock_acquired(&mut self, core: &mut Core, id: IfaceId) {
        if self.ifaces.get(id).is_none() {
            return;
        }
        let result = self.open_socket(core, id);
        self.ifaces[id].open_failed = result.is_err();
        match result {
            Ok(sk) => {
                let i = &mut self.ifaces[id];
                i.sock = Some(sk);
                let index = i.iface.index.get();
                let last = core.shared_state::<RecentMulticasts>().sent.remove(&index);
                i.last = last.filter(|t| *t + MIN_DELAY > core.now());
                self.notify(core, id, Event::Init);
            }
            Err(e) => {
                sk_log_error(self.name(core), &e);
                let (name, i) = (self.name(core), &self.ifaces[id].iface);
                log_err!("{name}: Socket open failed on interface {}", i.name);
            }
        }
    }
    /// `radv_iface_remove`
    fn remove_iface(&mut self, core: &mut Core, id: IfaceId) {
        let Some(i) = self.ifaces.remove(id) else { return };
        trace!(core, self.id, D_EVENTS, "Removing interface {}", i.iface.name);
        self.iface_order.retain(|x| *x != id);
        self.withdraw_routers(core, &i.iface);
        core.timer_free(i.timer);
        core.timer_free(i.answer_timer);
        if let Some(sk) = i.sock {
            core.sk_close(sk);
        }
        if let Some(last) = i.last {
            let now = core.now();
            core.shared_state::<RecentMulticasts>().remember(i.iface.index.get(), last, now);
        }
        core.olock_release(i.lock);
        if self.iface_order.is_empty() && core.protos[self.id].state == PState::Stop {
            core.proto_notify_state(self.id, PState::Down);
        }
    }
    /// Tell hosts that they must not use this router any more
    /// (`radv_iface_shutdown`).
    pub(crate) fn stop_advertising(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        if i.sock.is_none() || !i.iface.is_up() || i.iface.has(IfFlags::IGNORE) {
            return self.remove_iface(core, id);
        }
        if i.closing {
            return;
        }
        i.closing = true;
        i.retry_final = true;
        i.packets = None;
        i.next_packet = 0;
        i.solicited = 0;
        i.solicitors.clear();
        core.timer_stop(i.answer_timer);
        // A single final multicast is enough (RFC 4861 6.2.5). Even the
        // last one must respect the multicast spacing on this link.
        let iface = i.iface.clone();
        let at = i.last.map_or(Btime::ZERO, |t| t + MIN_DELAY);
        self.withdraw_routers(core, &iface);
        if at > core.now() {
            let i = &self.ifaces[id];
            core.timer_set(i.timer, at);
        } else {
            self.timer_fired(core, id);
        }
    }

    pub(crate) fn reconfigure_ifaces(&mut self, core: &mut Core, global_change: bool) {
        for i in core.ifaces.list.clone() {
            // Others were removed when they became unusable.
            let old = self.find_iface(&i);
            match (old, self.wanted_iface(core, &i)) {
                (Some(id), Some(cf)) => {
                    if !cf.router_discovery {
                        self.withdraw_routers(core, &i);
                    }
                    let iface = &mut self.ifaces[id];
                    let changed = global_change || iface.closing || iface.cf != cf;
                    // A quick undo may cancel a still pending final multicast.
                    iface.closing = false;
                    if !cf.solicited_ra_unicast {
                        iface.solicitors.clear();
                        core.timer_stop(iface.answer_timer);
                    }
                    iface.set_config(cf, core.now());
                    if iface.open_failed {
                        self.lock_acquired(core, id);
                    } else if changed {
                        // An unchanged reload must not restart initial advertisements.
                        self.notify(core, id, Event::Change);
                    }
                }
                (Some(id), None) => self.stop_advertising(core, id),
                (None, Some(cf)) => self.add_iface(core, &i, cf),
                (None, None) => {}
            }
        }
    }

    // Timers

    pub(crate) fn notify_all(&mut self, core: &mut Core, ev: Event) {
        for id in self.iface_order.clone() {
            self.notify(core, id, ev);
        }
    }
    /// Plan an advertisement (`radv_iface_notify`).
    pub(crate) fn notify(&mut self, core: &mut Core, id: IfaceId, ev: Event) {
        let i = &self.ifaces[id];
        if i.sock.is_none() || i.closing {
            return;
        }
        trace!(core, self.id, D_EVENTS, "Event {} on {}", ev.name(), i.iface.name);
        if ev != Event::Solicitation {
            self.ifaces[id].packets = None;
            self.ifaces[id].initial = INITIAL_COUNT;
            self.update_prefixes(core, id);
        }
        let (i, now) = (&mut self.ifaces[id], core.now());
        let earliest = i.last.map_or(now, |t| (t + i.multicast_delay()).max(now));
        if ev == Event::Solicitation {
            // Count parts when we actually send. A change can alter their number.
            i.solicited = MAX_PACKETS;
            core.timer_set_min(i.timer, earliest + Btime(random_upto(MAX_ANSWER_DELAY.0 as u64) as i64));
        } else {
            i.solicited = 0;
            core.timer_set(i.timer, earliest);
        }
    }
    fn update_prefixes(&mut self, core: &mut Core, id: IfaceId) {
        let (cf, pid, now) = (self.cf.clone(), self.id, core.now());
        let i = &mut self.ifaces[id];
        i.update_prefixes(cf.spec(), now, |s| trace!(core, pid, D_EVENTS, "{s}"));
    }
    // A change can make an advertisement due before a feed has reached
    // the trigger. Wait for its actual export or withdrawal.
    fn waiting_for_trigger(&self, core: &Core) -> bool {
        self.conf().trigger.is_some()
            && core.protos[self.id]
                .main_channel
                .is_some_and(|ch| core.channels[ch].export_state == ExportState::Feeding)
    }

    pub(super) fn resume_advertising(&self, core: &mut Core) {
        for (_, i) in self.ifaces.iter() {
            if i.sock.is_none() || i.closing {
                continue;
            }
            if !core.timer_active(i.timer) {
                core.timer_set(i.timer, core.now());
            }
            if !i.solicitors.is_empty() && !core.timer_active(i.answer_timer) {
                core.timer_set(i.answer_timer, core.now());
            }
        }
    }

    /// `radv_timer`
    fn timer_fired(&mut self, core: &mut Core, id: IfaceId) {
        let (pid, now) = (self.id, core.now());
        let Some(i) = self.ifaces.get(id) else { return };
        if !i.closing && self.waiting_for_trigger(core) {
            return;
        }
        trace!(core, pid, D_EVENTS, "Timer fired on {}", i.iface.name);
        let sent = self.send_ra(core, id, None);
        let i = &mut self.ifaces[id];
        if i.closing {
            if sent == SkSend::Sleep && i.retry_final {
                i.retry_final = false;
                core.timer_start(i.timer, Btime::millis(100));
                return;
            }
            return self.remove_iface(core, id);
        }
        if sent != SkSend::Done {
            // A congested socket did not send and must not advance the cursor.
            core.timer_start(i.timer, MIN_DELAY);
            return;
        }
        // Every multicast, even one part of a split response, resets the
        // periodic timer (RFC 4861 sections 6.2.4 and 6.2.6).
        let (min, max) = (Btime::secs(i.cf.min_ra_int.into()), Btime::secs(i.cf.max_ra_int.into()));
        let mut t = min + Btime(random_upto((max - min).0 as u64) as i64);
        i.initial = i.initial.saturating_sub(1);
        if i.initial > 0 {
            t = t.min(MAX_INITIAL_INTERVAL);
        }
        let interval = if i.solicited > 0 { t.min(i.multicast_delay()) } else { t };
        core.timer_set(i.timer, i.last.unwrap_or(now).max(now) + interval);
    }

    // Solicitations

    /// `radv_receive_rs`
    fn receive_solicitation(&mut self, core: &mut Core, id: IfaceId, from: IpAddr) {
        let i = &mut self.ifaces[id];
        trace!(core, self.id, D_PACKETS, "Received RS from {from} via {}", i.iface.name);
        let now = core.now();
        // A host which has no address yet can be reached only by multicast.
        if !i.cf.solicited_ra_unicast || from.is_zero() || i.answers.limit(now) {
            return self.notify(core, id, Event::Solicitation);
        }
        if !i.solicitors.iter().any(|s| s.1 == from) {
            let t = now + Btime(random_upto(MAX_ANSWER_DELAY.0 as u64) as i64);
            i.solicitors.push((t, from));
            core.timer_set_min(i.answer_timer, t);
        }
    }
    fn answer_solicitors(&mut self, core: &mut Core, id: IfaceId) {
        if self.waiting_for_trigger(core) {
            return;
        }
        let now = core.now();
        let Some(i) = self.ifaces.get_mut(id) else { return };
        let due: Vec<_> = i.solicitors.extract_if(.., |s| s.0 <= now).map(|s| s.1).collect();
        if let Some(next) = i.solicitors.iter().map(|s| s.0).min() {
            core.timer_set(i.answer_timer, next);
        }
        if due.into_iter().any(|to| self.send_ra(core, id, Some(to)) != SkSend::Done) {
            self.notify(core, id, Event::Solicitation);
        }
    }

    // Advertisements

    /// Send an advertisement to a host or to all of them (`radv_send_ra`).
    fn send_ra(&mut self, core: &mut Core, id: IfaceId, to: Option<IpAddr>) -> SkSend {
        let Some(sk) = self.ifaces[id].sock else { return SkSend::Error };
        let packets = self.current_ra(core, id);
        let i = &mut self.ifaces[id];
        let name = &i.iface.name;
        if let Some(to) = to {
            trace!(core, self.id, D_PACKETS, "Sending RA to {to} via {name}");
            for p in packets.iter() {
                let sent = core.sk_send_to(sk, p, to, 0);
                if sent != SkSend::Done {
                    return sent;
                }
            }
        } else {
            trace!(core, self.id, D_PACKETS, "Sending RA via {name}");
            let n = packets.len();
            let next = i.next_packet % n;
            let index = if i.closing {
                0
            } else if i.preserve_positions || i.rotate_next || i.solicited > 0 {
                next
            } else {
                i.priority.unwrap_or(next)
            };
            let sent = core.sk_send_to(sk, &packets[index], ALL_NODES, 0);
            if sent != SkSend::Done {
                return sent;
            }
            i.last = Some(Btime::now_mono());
            i.rotate_next = index != next;
            if index == next {
                i.next_packet = (index + 1) % n;
                i.solicited = i.solicited.min(n).saturating_sub(1);
            }
            if i.priority.is_some() {
                // A unicast or a failed multicast retires no withdrawals.
                for (n, (_, w)) in &mut i.withdrawn {
                    if n.pxlen() == 0 || w.packet == Some(index) {
                        w.pending_until = None;
                    }
                }
                for w in i.prefixes.values_mut().filter_map(|p| p.withdrawal.as_mut()) {
                    if w.packet == Some(index) {
                        w.pending_until = None;
                    }
                }
                i.packets = None;
            }
        }
        i.router_lifetime = i.lifetime(self.active);
        SkSend::Done
    }
    pub(crate) fn current_ra(&mut self, core: &Core, id: IfaceId) -> Rc<Vec<Vec<u8>>> {
        let i = &self.ifaces[id];
        match &i.packets {
            // A timer can fire after the last feed batch but before its
            // route-change event invalidates the previous advertisement.
            Some(p) if i.valid_time > core.now() && !core.event_active(self.routes_event) => p.clone(),
            _ => self.prepare_ra(core, id),
        }
    }
    fn prepare_ra(&mut self, core: &Core, id: IfaceId) -> Rc<Vec<Vec<u8>>> {
        let mut ra = self.header(id);
        let mut valid_time = Btime::INFINITY;
        let truncated = self.add_options(core, id, &mut ra, &mut valid_time).is_err();
        let shortest = ra.shortest;
        let packets = Rc::new(ra.into_packets());
        let i = &mut self.ifaces[id];
        let (name, iface) = (&core.protos[self.id].name, &i.iface.name);
        let rotation = i.cf.max_ra_int * packets.len() as u32;
        // Giving withdrawals extra turns may double the refresh interval.
        // Keep the ordinary rotation when an option cannot wait that long.
        i.preserve_positions = shortest <= 2 * rotation;
        if truncated {
            let text = format_args!("{name}: Too many RA options on interface {iface}");
            log_rl_msg(&mut self.log_options, Level::Warn, text);
        } else if !i.closing && packets.len() > 1 && shortest < rotation {
            let text = format_args!("{name}: RA option lifetime {shortest}s on {iface} may expire before all advertisements repeat (up to {rotation}s)");
            log_rl_msg(&mut self.log_options, Level::Warn, text);
        }
        (i.packets, i.valid_time) = (Some(packets.clone()), valid_time);
        packets
    }
    /// Beginning of an advertisement.
    fn header(&self, id: IfaceId) -> Advertisement {
        let i = &self.ifaces[id];
        let c = &i.cf;
        let h = Header {
            hop_limit: c.current_hop_limit,
            managed: c.managed,
            other_config: c.other_config,
            preference: c.default_preference,
            // The parser checks its range.
            lifetime: i.lifetime(self.active) as u16,
            reachable_time: c.reachable_time,
            retrans_timer: c.retrans_timer,
        };
        Advertisement::new(&h, i.iface.mtu.get() as usize, MAX_PACKETS)
    }
    /// Append all options (`radv_prepare_ra`). When there is no place for one of
    /// them, the rest is left out. `valid_time` is lowered to the time when some
    /// of them has to disappear.
    fn add_options(
        &mut self,
        core: &Core,
        id: IfaceId,
        ra: &mut Advertisement,
        valid_time: &mut Btime,
    ) -> Result<(), TooMuch> {
        let (i, now) = (&mut self.ifaces[id], core.now());
        let (c, global) = (&i.cf, &self.cf.spec::<crate::config::RadvConfig>().options);
        let usable = !i.closing && (self.active || !c.route_lifetime.sensitive);
        // Expiring withdrawals can move live options behind the cursor.
        // Defer compaction until the rotation wraps if a missed turn could
        // let those options expire.
        let defer = i.preserve_positions && i.next_packet != 0;
        // A reappearing route (including a newly exposed propagated
        // route) supersedes a withdrawal, even before it reaches the wire.
        i.withdrawn.retain(|n, (_, w)| {
            !c.options.routes.contains_key(n)
                && !self.routes.contains_key(n)
                && w.lingers(now, c.route_linger, valid_time, defer)
        });
        i.prefixes.retain(|net, p| {
            let Some(w) = &mut p.withdrawal else { return true };
            let keep = w.lingers(now, c.prefix_linger, valid_time, defer);
            if !keep {
                trace!(core, self.id, D_EVENTS, "Removing prefix {net} on {}", i.iface.name);
            }
            keep
        });
        let mut route = |net: &NetAddr| {
            let dynamic = self.routes.get(net).map(|r| r.resolve(c));
            let explicit = c.options.routes.get(net).copied();
            if explicit.is_some() && dynamic.is_some() && explicit != dynamic {
                let name = &core.protos[self.id].name;
                let iface = &i.iface.name;
                log_rl_msg(
                    &mut self.log_options,
                    Level::Warn,
                    format_args!(
                        "{name}: Configured RA route for {net} overrides propagated route on {iface}"
                    ),
                );
            }
            let (preference, lifetime) = explicit.or(dynamic)?;
            Some((preference, if usable { lifetime } else { 0 }))
        };
        let default = NetAddr::ip6(Ip6::default(), 0);
        if let Some((pref, lifetime)) = route(&default) {
            ra.default_route(pref, lifetime)?;
        } else if let Some((pref, _)) = i.withdrawn.get(&default) {
            ra.default_route(*pref, 0)?;
        }
        // Preserve the positions of unchanged options across withdrawals.
        // Merge the three ordered sources without copying the routing table.
        let mut add_routes = |ra: &mut Advertisement, first: &mut Option<usize>| -> Result<(), TooMuch> {
            let mut dynamic = self.routes.keys().peekable();
            let mut explicit = c.options.routes.keys().peekable();
            let mut removed = i.withdrawn.iter_mut().peekable();
            loop {
                let live = [dynamic.peek(), explicit.peek()].into_iter().flatten().copied().min();
                if let Some((net, (pref, w))) = removed.next_if(|(n, _)| live.is_none_or(|l| *n < l)) {
                    if net.pxlen() > 0 {
                        ra.route(net, *pref, 0)?;
                        w.record(ra, first);
                    }
                    continue;
                }
                let Some(net) = live else { return Ok(()) };
                dynamic.next_if_eq(&net);
                explicit.next_if_eq(&net);
                if net.pxlen() > 0 {
                    if let Some((preference, lifetime)) = route(net) {
                        ra.route(net, preference, lifetime)?;
                    }
                }
            }
        };
        i.priority = None;
        // The final multicast still gives routes precedence over other options.
        if i.closing {
            add_routes(ra, &mut i.priority)?;
        }
        if c.link_mtu > 0 {
            ra.mtu(c.link_mtu)?;
        }
        for (net, p) in &mut i.prefixes {
            if let Some(w) = &mut p.withdrawal {
                ra.prefix(net, p.cf.flags, 0, 0)?;
                w.record(ra, &mut i.priority);
            } else {
                let [valid, preferred] = [p.cf.valid, p.cf.preferred].map(|l| advertised(l, self.active));
                ra.prefix(net, p.cf.flags, valid, preferred)?;
            }
        }
        let lists =
            |only_local: bool| [(!only_local).then_some(global), Some(&c.options)].into_iter().flatten();
        lists(c.rdnss_local).try_for_each(|l| add_rdnss(ra, l, c))?;
        lists(c.dnssl_local).try_for_each(|l| add_dnssl(ra, l, c))?;
        for (ty, data) in lists(c.custom_local).flat_map(|l| &l.custom) {
            ra.custom(*ty, data)?;
        }
        if !i.closing {
            add_routes(ra, &mut i.priority)?;
        }
        // A withdrawn default is present in every packet.
        if i.withdrawn.get(&default).is_some_and(|(_, w)| w.pending_until.is_some()) {
            i.priority.get_or_insert(i.next_packet % (ra.current_packet() + 1));
        }
        Ok(())
    }

    // Socket

    /// `radv_sk_open`
    fn open_socket(&self, core: &mut Core, id: IfaceId) -> SkResult<SockId> {
        let i = &self.ifaces[id].iface;
        let mut par = SockParams::new(SkType::Ip);
        par.af = Some(Af::Ip6);
        par.dport = packet::ICMPV6_PROTO.into();
        par.saddr = i.llv6.borrow().as_ref().map_or(IpAddr::NONE, |a| a.ip);
        par.vrf = core.protos[self.id].vrf.clone();
        par.iface = Some(i.clone());
        // Mandatory for neighbor discovery.
        par.ttl = Some(255);
        par.flags = SkFlags::LADDR_RX | SkFlags::TTL_RX;
        par.rbsize = buffer_size(i);
        par.tbsize = par.rbsize;
        par.hooks = SockHooks {
            rx: proto_rx(self.id, move |p: &mut Radv, core, _, data, info| {
                p.receive(core, id, data, info);
                data.len()
            }),
            // Do not keep obsolete datagrams in the socket across reloads.
            // A failed multicast leaves the cursor at the same packet.
            tx: None,
            err: proto_err(self.id, move |p: &mut Radv, core, _, errno| {
                if let Some(i) = p.ifaces.get(id) {
                    let error = bird_core::sys::strerror(errno);
                    log_err!("{}: Socket error on {}: {error}", p.name(core), i.iface.name);
                }
            }),
            accept: None,
        };
        let sk = core.sk_open(Owner::Proto(self.id), par)?;
        let result = core
            .sk_set_icmp6_filter(sk, packet::ICMPV6_RS, packet::ICMPV6_RA)
            .and_then(|()| core.sk_setup_multicast(sk))
            .and_then(|()| core.sk_join_group(sk, ALL_ROUTERS));
        match result {
            Ok(()) => Ok(sk),
            Err(e) => {
                core.sk_close(sk);
                Err(e)
            }
        }
    }
    /// `radv_rx_hook`
    fn receive(&mut self, core: &mut Core, id: IfaceId, data: &[u8], info: &RxInfo) {
        let Some(i) = self.ifaces.get(id) else { return };
        let is_own = i.iface.llv6.borrow().as_ref().is_some_and(|a| a.ip == info.faddr);
        if i.closing || info.lifindex != i.iface.index.get() || is_own {
            return;
        }
        let from = info.faddr;
        match packet::parse(data, from, info.ttl) {
            None => {}
            Some(Ok(Message::Solicitation)) => self.receive_solicitation(core, id, from),
            Some(Ok(Message::Advertisement { lifetime })) => self.receive_ra(core, id, from, lifetime),
            Some(Err((what, val))) => {
                let kind = if data.first() == Some(&packet::ICMPV6_RS) { "RS" } else { "RA" };
                let iface = i.iface.name.clone();
                self.log_packet(
                    core,
                    format_args!("Bad {kind} packet from {from} via {iface} - {what} ({val})"),
                );
            }
        }
    }
}

/// Received advertisements may use the whole MTU.
fn buffer_size(i: &Iface) -> usize {
    i.mtu.get().clamp(1280, 65535) as usize
}
fn seconds(l: DnsLifetime, c: &IfaceConfig) -> u32 {
    match l {
        DnsLifetime::Secs(n) => n,
        DnsLifetime::Mult(n) => n * c.max_ra_int,
    }
}
/// Neighboring definitions with the same lifetime share an option
/// (`radv_prepare_rdnss`).
fn add_rdnss(ra: &mut Advertisement, l: &OptionLists, c: &IfaceConfig) -> Result<(), TooMuch> {
    for group in l.rdnss.chunk_by(|a, b| a.0 == b.0) {
        let servers: Vec<_> = group.iter().map(|x| x.1).collect();
        ra.rdnss(seconds(group[0].0, c), &servers)?;
    }
    Ok(())
}
/// `radv_prepare_dnssl`
fn add_dnssl(ra: &mut Advertisement, l: &OptionLists, c: &IfaceConfig) -> Result<(), TooMuch> {
    for group in l.dnssl.chunk_by(|a, b| a.0 == b.0) {
        let domains: Vec<_> = group.iter().map(|x| &x.1[..]).collect();
        ra.dnssl(seconds(group[0].0, c), &domains)?;
    }
    Ok(())
}
