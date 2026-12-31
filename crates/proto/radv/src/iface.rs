//! Interfaces, timers of advertisements and their contents.

use crate::config::{DnsLifetime, IfaceConfig, OptionLists};
use crate::packet::{self, advertised, Advertisement, Header, Message, TooMuch};
use crate::prefixes::Prefix;
use crate::Radv;
use bird_core::arena::Id;
use bird_core::locks::{LockId, LockSpec, LockType};
use bird_core::log::{log_rl_msg, Level, RateLimit};
use bird_core::prelude::*;
use bird_core::sys::random::random_upto;
use std::collections::BTreeMap;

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

/// `struct radv_iface`
pub struct RadvIface {
    pub iface: Rc<Iface>,
    pub cf: Rc<IfaceConfig>,
    lock: LockId,
    /// A missing socket alone could also mean we are still waiting for the lock.
    open_failed: bool,
    sock: Option<SockId>,
    pub prefixes: BTreeMap<NetAddr, Prefix>,
    /// The last advertisement, which says that this router must not be used.
    closing: bool,

    pub timer: TimerId,
    /// Time of the last advertisement for all.
    pub last: Option<Btime>,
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
            closing: false,
            timer: TimerId::NONE,
            last: None,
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
        let spec = LockSpec {
            ty: LockType::Ip,
            addr: IpAddr::NONE,
            addr_local: IpAddr::NONE,
            port: packet::ICMPV6_PROTO.into(),
            inst: 0,
            iface: Some(i.clone()),
            vrf: None,
        };
        let hook = proto_hook(pid, move |p: &mut Radv, core| p.lock_acquired(core, id));
        self.ifaces[id].lock = core.olock_acquire(owner, spec, hook);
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
                self.ifaces[id].sock = Some(sk);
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
        core.olock_release(i.lock);
    }
    /// Tell hosts that they must not use this router any more
    /// (`radv_iface_shutdown`).
    pub(crate) fn stop_advertising(&mut self, core: &mut Core, id: IfaceId) {
        let i = &mut self.ifaces[id];
        (i.closing, i.packets) = (true, None);
        self.send_ra(core, id, None);
    }

    pub(crate) fn reconfigure_ifaces(&mut self, core: &mut Core) {
        for i in core.ifaces.list.clone() {
            // Others were removed when they became unusable.
            let old = self.find_iface(&i);
            match (old, self.wanted_iface(core, &i)) {
                (Some(id), Some(cf)) => {
                    if !cf.router_discovery {
                        self.withdraw_routers(core, &i);
                    }
                    self.ifaces[id].cf = cf;
                    if self.ifaces[id].open_failed {
                        self.lock_acquired(core, id);
                        continue;
                    }
                    // Unnecessary when nothing has changed, but it means just a
                    // few more advertisements.
                    self.notify(core, id, Event::Change);
                }
                (Some(id), None) => {
                    self.stop_advertising(core, id);
                    self.remove_iface(core, id);
                }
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
        if i.sock.is_none() {
            return;
        }
        trace!(core, self.id, D_EVENTS, "Event {} on {}", ev.name(), i.iface.name);
        if ev != Event::Solicitation {
            self.ifaces[id].packets = None;
            self.ifaces[id].initial = INITIAL_COUNT;
            self.update_prefixes(core, id);
        }
        let (i, now) = (&self.ifaces[id], core.now());
        let earliest = i.last.map_or(now, |t| (t + i.cf.min_delay).max(now));
        if ev == Event::Solicitation {
            // More routers may answer at once.
            core.timer_set_min(i.timer, earliest + Btime(random_upto(MAX_ANSWER_DELAY.0 as u64) as i64));
        } else {
            core.timer_set(i.timer, earliest);
        }
    }
    fn update_prefixes(&mut self, core: &mut Core, id: IfaceId) {
        let (cf, pid, now) = (self.cf.clone(), self.id, core.now());
        let i = &mut self.ifaces[id];
        i.update_prefixes(cf.spec(), now, |s| trace!(core, pid, D_EVENTS, "{s}"));
        i.prune_prefixes(now, |s| trace!(core, pid, D_EVENTS, "{s}"));
    }
    /// `radv_timer`
    fn timer_fired(&mut self, core: &mut Core, id: IfaceId) {
        let (pid, now) = (self.id, core.now());
        let Some(i) = self.ifaces.get_mut(id) else { return };
        trace!(core, pid, D_EVENTS, "Timer fired on {}", i.iface.name);
        i.prune_prefixes(now, |s| trace!(core, pid, D_EVENTS, "{s}"));
        i.last = Some(now);
        let (min, max) = (Btime::secs(i.cf.min_ra_int.into()), Btime::secs(i.cf.max_ra_int.into()));
        let mut t = min + Btime(random_upto((max - min).0 as u64) as i64);
        if i.initial > 0 {
            t = t.min(MAX_INITIAL_INTERVAL);
            i.initial -= 1;
        }
        core.timer_start(i.timer, t);
        self.prune_routes(now);
        self.send_ra(core, id, None);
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
        let now = core.now();
        let Some(i) = self.ifaces.get_mut(id) else { return };
        let due: Vec<_> = i.solicitors.extract_if(.., |s| s.0 <= now).map(|s| s.1).collect();
        if let Some(next) = i.solicitors.iter().map(|s| s.0).min() {
            core.timer_set(i.answer_timer, next);
        }
        due.into_iter().for_each(|to| self.send_ra(core, id, Some(to)));
    }

    // Advertisements

    /// Send an advertisement to a host or to all of them (`radv_send_ra`).
    fn send_ra(&mut self, core: &mut Core, id: IfaceId, to: Option<IpAddr>) {
        let Some(sk) = self.ifaces[id].sock.filter(|sk| core.sk_tx_buffer_empty(*sk)) else { return };
        let packets = self.current_ra(core, id);
        let i = &self.ifaces[id];
        match to {
            None => trace!(core, self.id, D_PACKETS, "Sending RA via {}", i.iface.name),
            Some(to) => trace!(core, self.id, D_PACKETS, "Sending RA to {to} via {}", i.iface.name),
        }
        for p in packets.iter() {
            if core.sk_send_to(sk, p, to.unwrap_or(ALL_NODES), 0) != SkSend::Done {
                log_warn!("{}: TX queue full on {}", self.name(core), i.iface.name);
                break;
            }
        }
    }
    pub(crate) fn current_ra(&mut self, core: &Core, id: IfaceId) -> Rc<Vec<Vec<u8>>> {
        let i = &self.ifaces[id];
        match &i.packets {
            Some(p) if i.valid_time > core.now() => p.clone(),
            _ => self.prepare_ra(core, id),
        }
    }
    fn prepare_ra(&mut self, core: &Core, id: IfaceId) -> Rc<Vec<Vec<u8>>> {
        let (mut ra, lifetime) = self.header(id);
        let mut valid_time = Btime::INFINITY;
        if self.add_options(core.now(), &self.ifaces[id], &mut ra, &mut valid_time).is_err() {
            let (name, iface) = (&core.protos[self.id].name, &self.ifaces[id].iface.name);
            let text = format_args!("{name}: Too many RA options on interface {iface}");
            log_rl_msg(&mut self.log_options, Level::Warn, text);
        }
        let packets = Rc::new(ra.into_packets());
        let i = &mut self.ifaces[id];
        (i.packets, i.valid_time, i.router_lifetime) = (Some(packets.clone()), valid_time, lifetime);
        packets
    }
    /// Beginning of an advertisement, and the lifetime of the router in it.
    fn header(&self, id: IfaceId) -> (Advertisement, u32) {
        let i = &self.ifaces[id];
        let c = &i.cf;
        let lifetime = if i.closing { 0 } else { advertised(c.default_lifetime, self.active) };
        let h = Header {
            hop_limit: c.current_hop_limit,
            managed: c.managed,
            other_config: c.other_config,
            preference: c.default_preference,
            // The parser checks its range.
            lifetime: lifetime as u16,
            reachable_time: c.reachable_time,
            retrans_timer: c.retrans_timer,
        };
        (Advertisement::new(&h, i.iface.mtu.get() as usize, MAX_PACKETS), lifetime)
    }
    /// Append all options (`radv_prepare_ra`). When there is no place for one of
    /// them, the rest is left out. `valid_time` is lowered to the time when some
    /// of them has to disappear.
    fn add_options(
        &self,
        now: Btime,
        i: &RadvIface,
        ra: &mut Advertisement,
        valid_time: &mut Btime,
    ) -> Result<(), TooMuch> {
        let (c, global) = (&i.cf, &self.conf().options);
        if c.link_mtu > 0 {
            ra.mtu(c.link_mtu)?;
        }
        // Whether something withdrawn has to be advertised.
        let mut lingers = |changed: Btime, linger: Btime| {
            let end = changed + linger;
            if end > now {
                *valid_time = (*valid_time).min(end);
            }
            end > now
        };
        for (net, p) in &i.prefixes {
            if p.valid {
                let lifetimes = [p.cf.valid, p.cf.preferred].map(|l| advertised(l, self.active));
                ra.prefix(net, p.cf.flags, lifetimes[0], lifetimes[1])?;
            } else if lingers(p.changed, c.prefix_linger) {
                ra.prefix(net, p.cf.flags, 0, 0)?;
            }
        }
        let lists =
            |only_local: bool| [(!only_local).then_some(global), Some(&c.options)].into_iter().flatten();
        lists(c.rdnss_local).try_for_each(|l| add_rdnss(ra, l, c))?;
        lists(c.dnssl_local).try_for_each(|l| add_dnssl(ra, l, c))?;
        for (ty, data) in lists(c.custom_local).flat_map(|l| &l.custom) {
            ra.custom(*ty, data)?;
        }
        for (n, r) in &self.routes {
            let preference = r.attrs.preference.unwrap_or(c.route_preference);
            if r.valid {
                let usable = !i.closing && (self.active || !c.route_lifetime.sensitive);
                let lifetime = r.attrs.lifetime.unwrap_or(c.route_lifetime.secs);
                ra.route(n, preference, if usable { lifetime } else { 0 })?;
            } else if lingers(r.changed, c.route_linger) {
                ra.route(n, preference, 0)?;
            }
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
            tx: proto_tx(self.id, move |p: &mut Radv, core, _| p.tx_ready(core, id)),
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
    /// Some advertisement was not sent because of a full queue (`radv_tx_hook`).
    fn tx_ready(&mut self, core: &mut Core, id: IfaceId) {
        if let Some(i) = self.ifaces.get(id) {
            log_info!("{}: TX queue ready on {}", self.name(core), i.iface.name);
            self.notify(core, id, Event::Solicitation);
        }
    }
    /// `radv_rx_hook`
    fn receive(&mut self, core: &mut Core, id: IfaceId, data: &[u8], info: &RxInfo) {
        let Some(i) = self.ifaces.get(id) else { return };
        let is_own = i.iface.llv6.borrow().as_ref().is_some_and(|a| a.ip == info.faddr);
        if info.lifindex != i.iface.index.get() || is_own {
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
