//! Protocol `bfd`: detection of failures of paths to neighbors (`proto/bfd`).
//!
//!  - RFC 5880: base protocol, without the echo function,
//!  - RFC 5881: IPv4 and IPv6 links,
//!  - RFC 5882: usage by other protocols,
//!  - RFC 5883: multihop paths.
//!
//! Sessions exist because of requests of protocols, see [`bird_core::bfd`], and of
//! the option `neighbor`, which makes such requests too. Requests for the same
//! path share one session. The main thread has a [`Group`] for each session; the
//! session itself belongs to an [`engine::Engine`] in another thread, which reports
//! every change of its state through [`reports::Reports`].

mod config;
mod dampening;
mod engine;
mod packet;
mod reports;
mod session;
mod show;
mod socket;
mod thread;

#[cfg(test)]
mod tests;

use bird_core::bfd::{BfdEvent, BfdOptions, BfdRequest, BfdRequestId, BfdState, BfdStatus};
use bird_core::evloop::proto_mail;
use bird_core::prelude::*;
use bird_core::sys::sock::{Af, IfRef};
use config::{shared_passwords, BfdConfig, IfaceConfig, NeighborConfig};
use dampening::Dampening;
use engine::{Engine, Event, Listen, Params, Path, Report};
use packet::AuthType;
use reports::Reports;
use std::collections::HashMap;
use thread::BfdThread;

/// Class to be registered in the core.
pub static BFD: ProtoClass = ProtoClass {
    name: "BFD",
    template: "bfd",
    id: ProtoClassId::Bfd,
    preference: 0,
    channel_mask: &[],
    start_keywords: &["bfd"],
    attrs: &[],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(BfdConfig::default());
        Ok(())
    },
    parse_item: config::parse_item,
    postconfig: |_, _| Ok(()),
    init: |core, pid, cf| {
        core.protos[pid].wants = Wants::IFACES | Wants::ADDRS;
        Box::new(Bfd::new(pid, cf))
    },
    rte: RteHooks::EMPTY,
    commands: show::COMMANDS,
    parse_global: None,
    with_copy: None,
};

/// Requests sharing a session.
struct Group {
    addr: IpAddr,
    iface: Option<Rc<Iface>>,
    /// VRF of the first request.
    vrf: Option<Rc<Iface>>,
    key: Path,
    /// The oldest one goes first. Some may be cancelled already when `is_dirty` is set.
    requests: Vec<BfdRequestId>,
    is_dirty: bool,
    params: Params,
    /// Requests ask for different authentication.
    has_conflict: bool,
    /// Current state, and the one which requests know about.
    actual: Report,
    known: Report,
    dampening: Option<Dampening>,
}

/// Session requested by the configuration.
struct Neigh {
    cf: NeighborConfig,
    neigh: Option<Rc<Neighbor>>,
    request: Option<BfdRequestId>,
}

/// `struct bfd_proto`
struct Bfd {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    /// Absent when the protocol is down.
    thread: Option<BfdThread>,
    /// By numbers given by the engine.
    groups: HashMap<u32, Group>,
    by_key: HashMap<Path, u32>,
    /// Groups whose requests have changed, and the event which looks at them.
    dirty: Vec<u32>,
    event: EventId,
    neighbors: Vec<Neigh>,
    /// Releases sessions held by dampening.
    timer: TimerId,
}

fn if_ref(i: &Rc<Iface>) -> IfRef {
    IfRef { name: i.name.clone(), index: i.index.get() }
}

/// Address of an interface to be used for a session with the given neighbor when
/// the client did not choose any.
fn own_address(i: &Iface, neighbor: IpAddr) -> IpAddr {
    if neighbor.is_link_local() && !neighbor.is_ip4() {
        return i.llv6.borrow().as_ref().map_or(IpAddr::NONE, |a| a.ip);
    }
    let a = if neighbor.is_ip4() { &i.addr4 } else { &i.addr6 };
    a.borrow().as_ref().map_or(IpAddr::NONE, |a| a.ip)
}
/// VRF to which an interface belongs.
fn vrf_of(i: &Rc<Iface>) -> Option<Rc<Iface>> {
    i.master.borrow().clone().filter(|m| m.has(IfFlags::VRF))
}
/// Sockets needed by a configuration.
fn listen(c: &BfdConfig) -> Listen {
    let af = [(Af::Ip4, c.ipv4), (Af::Ip6, c.ipv6)];
    let mut kinds = vec![];
    for af in af.iter().filter(|x| x.1).map(|x| x.0) {
        kinds.extend(c.direct.then_some((af, false)));
        kinds.extend(c.multihop.then_some((af, true)));
    }
    Listen { kinds, strict_bind: c.strict_bind, zero_checksum: c.zero_udp6_checksum_rx }
}

impl Bfd {
    fn new(id: ProtoId, cf: &Rc<ProtoConfig>) -> Bfd {
        Bfd {
            id,
            cf: cf.clone(),
            thread: None,
            groups: HashMap::new(),
            by_key: HashMap::new(),
            dirty: vec![],
            event: EventId::NONE,
            neighbors: vec![],
            timer: TimerId::NONE,
        }
    }
    fn config(&self) -> &BfdConfig {
        self.cf.spec()
    }

    // Requests

    fn on_request(&mut self, core: &mut Core, ev: BfdEvent) {
        match ev {
            BfdEvent::Added(id) => self.add_request(core, id),
            BfdEvent::Updated(id) => {
                if let Some((_, n)) = core.bfd.requests.get(id).and_then(|r| r.session) {
                    self.requests_changed(core, n);
                }
            }
            BfdEvent::Removed(_, (_, n)) => self.requests_changed(core, n),
        }
    }
    /// Look at requests of a session later, for many changes together. Thousands of static
    /// routes may share a next hop, and thus a session.
    fn requests_changed(&mut self, core: &mut Core, n: u32) {
        let Some(g) = self.groups.get_mut(&n).filter(|g| !g.is_dirty) else { return };
        g.is_dirty = true;
        if self.dirty.is_empty() {
            core.event_schedule(self.event);
        }
        self.dirty.push(n);
    }
    fn update_dirty(&mut self, core: &mut Core) {
        for n in std::mem::take(&mut self.dirty) {
            let Some(g) = self.groups.get_mut(&n) else { continue };
            g.is_dirty = false;
            g.requests.retain(|r| core.bfd.requests.get(*r).is_some());
            if g.requests.is_empty() {
                self.remove_group(n);
            } else {
                self.update_options(core, n);
            }
        }
    }
    fn accepts(&self, core: &Core, addr: IpAddr, iface: Option<&Rc<Iface>>, vrf: Option<&Rc<Iface>>) -> bool {
        let (p, c) = (&core.protos[self.id], self.config());
        let vrf_matches = !p.vrf_set || same_iface(p.vrf.as_ref(), vrf);
        vrf_matches
            && (if addr.is_ip4() { c.ipv4 } else { c.ipv6 })
            && (if iface.is_some() { c.direct } else { c.multihop })
    }
    /// `bfd_add_request`
    fn add_request(&mut self, core: &mut Core, id: BfdRequestId) {
        let Some(r) = core.bfd.requests.get(id).filter(|r| r.session.is_none()) else { return };
        if self.thread.is_none() || !self.accepts(core, r.addr, r.iface.as_ref(), r.vrf.as_ref()) {
            return;
        }
        let vrf = r.vrf.clone().or_else(|| r.iface.as_ref().and_then(vrf_of));
        let own = r.iface.as_ref().filter(|_| r.local.is_zero()).map(|i| own_address(i, r.addr));
        let path = Path {
            addr: r.addr,
            local: own.unwrap_or(r.local),
            iface: r.iface.as_ref().map(if_ref),
            is_ptp: r.iface.as_ref().is_some_and(|i| !i.has(IfFlags::MULTIACCESS)),
            vrf: vrf.map(|i| i.name.clone()),
        };
        // There is only one session with a neighbor on a link, whatever its local address
        // is, and whether requests say that the interface is in a VRF.
        let key = match path.iface {
            Some(_) => Path { local: IpAddr::NONE, vrf: None, ..path.clone() },
            None => path.clone(),
        };
        let n = match self.by_key.get(&key).copied() {
            Some(n) => {
                self.groups.get_mut(&n).into_iter().for_each(|g| g.requests.push(id));
                self.requests_changed(core, n);
                n
            }
            None => self.add_group(core, id, r, path, key),
        };
        let k = self.groups[&n].known;
        core.bfd_accept(id, (self.id, n), k.state, k.diag);
    }
    fn add_group(&mut self, core: &Core, id: BfdRequestId, r: &BfdRequest, path: Path, key: Path) -> u32 {
        let new = Report { state: BfdState::Down, diag: 0, by_neighbor: false };
        let (addr, iface, vrf) = (r.addr, r.iface.clone(), r.vrf.clone());
        let cf = self.config().find(addr, iface.as_deref());
        let (params, _) = merge_options(core, &[id], cf);
        let dampening = cf.dampening.as_ref().map(Dampening::new);
        self.finish_elsewhere(core, &path);
        let n = self.thread.as_ref().map_or(0, |t| t.change(|e, now| e.add(now, path, params.clone())));
        self.by_key.insert(key.clone(), n);
        let g = Group {
            addr,
            iface,
            vrf,
            key,
            requests: vec![id],
            is_dirty: false,
            params,
            has_conflict: false,
            actual: new,
            known: new,
            dampening,
        };
        self.groups.insert(n, g);
        n
    }
    /// The session may have been moved here from another instance.
    fn finish_elsewhere(&self, core: &Core, path: &Path) {
        let others = core.bfd.instances().filter(|id| *id != self.id);
        for t in others.filter_map(|id| core.proto_ref::<Bfd>(id)?.thread.as_ref()) {
            if t.read(|e| e.is_closing(path)) {
                t.change(|e, now| e.finish(now, path));
            }
        }
    }
    fn remove_group(&mut self, n: u32) {
        if let Some(g) = self.groups.remove(&n) {
            self.by_key.remove(&g.key);
            if let Some(t) = &self.thread {
                t.change(|e, now| e.remove(now, n));
            }
        }
    }
    /// Compute options of a session from its requests and the configuration
    /// again.
    fn update_options(&mut self, core: &Core, n: u32) {
        let Some(g) = self.groups.get(&n) else { return };
        let cf = self.config().find(g.addr, g.iface.as_deref());
        let (params, conflict) = merge_options(core, &g.requests, cf);
        let dampening = cf.dampening.clone();
        let Some(g) = self.groups.get_mut(&n) else { return };
        if conflict && !g.has_conflict {
            let name = &core.protos[self.id].name;
            log_warn!("{name}: Protocols request different authentication for session to {}", g.addr);
        }
        g.has_conflict = conflict;
        Dampening::configure(&mut g.dampening, dampening.as_ref());
        if params != g.params {
            g.params = params.clone();
            if let Some(t) = &self.thread {
                t.change(|e, now| e.configure(now, n, params));
            }
        }
    }

    // Changes of state

    fn on_event(&mut self, core: &mut Core, ev: Event) {
        match ev {
            Event::State(n, r) => self.state_changed(core, n, r),
            Event::Stopped => {
                self.thread = None;
                core.bfd.leaving.retain(|id| *id != self.id);
                core.proto_notify_state(self.id, PState::Down);
            }
        }
    }
    fn state_changed(&mut self, core: &mut Core, n: u32, r: Report) {
        // Sessions might be removed meanwhile.
        let Some(g) = self.groups.get_mut(&n) else { return };
        let now = core.now();
        let has_failed = g.actual.state == BfdState::Up && !r.by_neighbor;
        g.actual = r;
        if let Some(d) = &mut g.dampening {
            if has_failed && r.state == BfdState::Down && d.failure(now) {
                trace!(core, self.id, D_EVENTS, "Session to {} suppressed", g.addr);
            }
            if r.state == BfdState::Up && d.is_suppressed(now) {
                self.plan_release(core);
                return;
            }
        }
        g.tell(core);
    }
    /// Set the timer to the time when some session which is up may be reported.
    fn plan_release(&self, core: &mut Core) {
        let held = self.groups.values().filter(|g| g.is_held());
        if let Some(t) = held.filter_map(|g| Some(g.dampening.as_ref()?.release_time())).min() {
            let now = core.now();
            core.timer_start(self.timer, (t - now).max(Btime(1)));
        }
    }
    fn release_sessions(&mut self, core: &mut Core) {
        let now = core.now();
        for g in self.groups.values_mut().filter(|g| g.is_held()) {
            if !g.dampening.as_mut().is_some_and(|d| d.is_suppressed(now)) {
                trace!(core, self.id, D_EVENTS, "Session to {} released", g.addr);
                g.tell(core);
            }
        }
        self.plan_release(core);
    }

    // Neighbors

    /// `bfd_start_neighbor`
    fn start_neighbor(&mut self, core: &mut Core, cf: NeighborConfig) {
        let mut n = Neigh { cf, neigh: None, request: None };
        if n.cf.multihop {
            n.request = Some(self.request(core, &n.cf, n.cf.local, None));
            self.neighbors.push(n);
            return;
        }
        let text =
            format!("{}{}", n.cf.addr, n.cf.iface.as_ref().map_or(String::new(), |i| format!("%{}", i.name)));
        let name = core.protos[self.id].name.clone();
        let iface = n.cf.iface.as_ref().map(|i| i.published());
        match core.neigh_find(self.id, n.cf.addr, iface.as_ref(), NeighFlags::STICKY) {
            None => log_err!("{name}: Invalid remote address {text}"),
            Some(nb) if self.neighbors.iter().any(|x| x.is_at(&nb)) => {
                log_err!("{name}: Duplicate neighbor {}", n.cf.addr)
            }
            Some(nb) => {
                n.neigh = Some(nb);
                self.update_neighbor(core, &mut n);
                if n.request.is_none() {
                    trace!(core, self.id, D_EVENTS, "Waiting for {text} to become my neighbor");
                }
            }
        }
        self.neighbors.push(n);
    }
    /// Request a session when the neighbor is reachable (`bfd_neigh_notify`).
    fn update_neighbor(&self, core: &mut Core, n: &mut Neigh) {
        let Some(nb) = &n.neigh else { return };
        let iface = nb.iface().filter(|_| nb.scope.get().is_some_and(|s| s > Scope::Host));
        match (iface, n.request) {
            (Some(i), None) => {
                let own = nb.ifa.borrow().as_ref().map_or(IpAddr::NONE, |a| a.ip);
                let local = if n.cf.local.is_zero() { own } else { n.cf.local };
                n.request = Some(self.request(core, &n.cf, local, Some(i)));
            }
            (None, Some(_)) => stop_neighbor(core, n),
            _ => {}
        }
    }
    fn request(
        &self,
        core: &mut Core,
        n: &NeighborConfig,
        local: IpAddr,
        iface: Option<Rc<Iface>>,
    ) -> BfdRequestId {
        core.bfd_request(BfdRequest {
            owner: Owner::Proto(self.id),
            addr: n.addr,
            local,
            iface,
            vrf: core.protos[self.id].vrf.clone(),
            opts: BfdOptions::default(),
            status: BfdStatus::default(),
            session: None,
            hook: Rc::new(|_, _| {}),
        })
    }
    /// `bfd_reconfigure_neighbors`
    fn reconfigure_neighbors(&mut self, core: &mut Core, new: &BfdConfig) {
        let (mut kept, removed): (Vec<_>, Vec<_>) =
            self.neighbors.drain(..).partition(|n| new.neighbors.iter().any(|x| *x == n.cf));
        removed.into_iter().for_each(|mut n| stop_neighbor(core, &mut n));
        std::mem::swap(&mut self.neighbors, &mut kept);
        for cf in new.neighbors.iter() {
            if let Some(n) = self.neighbors.iter_mut().find(|n| n.cf == *cf) {
                // An undo may rebind the old configuration's interface.
                n.cf = cf.clone();
            } else {
                self.start_neighbor(core, cf.clone());
            }
        }
    }

    // Reconfiguration

    /// Give requests which the new configuration does not accept to others.
    fn decline_requests(&mut self, core: &mut Core) {
        let refused = |g: &Group| !self.accepts(core, g.addr, g.iface.as_ref(), g.vrf.as_ref());
        let list: Vec<_> = self.groups.iter().filter(|(_, g)| refused(g)).map(|(n, _)| *n).collect();
        for n in list {
            let requests = self.groups.get_mut(&n).map(|g| std::mem::take(&mut g.requests));
            requests.into_iter().flatten().for_each(|r| core.bfd_decline(r));
            self.remove_group(n);
        }
    }
}

impl Neigh {
    fn is_at(&self, nb: &Rc<Neighbor>) -> bool {
        self.neigh.as_ref().is_some_and(|n| Rc::ptr_eq(n, nb))
    }
}
/// `bfd_stop_neighbor`
fn stop_neighbor(core: &mut Core, n: &mut Neigh) {
    if let Some(r) = n.request.take() {
        core.bfd_release(r);
    }
}

impl Group {
    /// The session is up, but nobody knows because of dampening.
    fn is_held(&self) -> bool {
        self.actual.state == BfdState::Up && self.known.state != BfdState::Up
    }
    /// Report the current state to all requests.
    fn tell(&mut self, core: &mut Core) {
        self.known = self.actual;
        let Report { state, diag, by_neighbor } = self.known;
        for r in &self.requests {
            core.bfd_notify(*r, BfdStatus { state, diag, down: !by_neighbor, ..BfdStatus::default() });
        }
    }
}

/// Options of a session for the given requests. Failures are detected as fast as
/// the most demanding of them wants. The second value tells that requests disagree
/// on authentication; the first one wins (`bfd_merge_options`).
fn merge_options(core: &Core, requests: &[BfdRequestId], cf: &IfaceConfig) -> (Params, bool) {
    let opts: Vec<_> = requests.iter().filter_map(|r| core.bfd.requests.get(*r)).map(|r| &r.opts).collect();
    // Values which do not fit are refused by the parser.
    let least = |get: fn(&BfdOptions) -> Option<Btime>, default: u32| {
        let vals = opts.iter().map(|o| get(o).map_or(default, |t| t.0.clamp(1, u32::MAX as i64) as u32));
        vals.min().unwrap_or(default)
    };
    let mut s = cf.session.clone();
    s.min_rx_int = least(|o| o.min_rx_int, s.min_rx_int);
    s.min_tx_int = least(|o| o.min_tx_int, s.min_tx_int);
    s.idle_tx_int = least(|o| o.idle_tx_int, s.idle_tx_int);
    let default = s.multiplier;
    s.multiplier = opts.iter().map(|o| o.multiplier.unwrap_or(default)).min().unwrap_or(default);
    s.passive = opts.iter().all(|o| o.passive.unwrap_or(cf.session.passive));

    let auth = |o: &BfdOptions| {
        (o.auth_type.is_some() || o.passwords.is_some()).then(|| (o.auth_type, o.passwords.clone()))
    };
    let mut wanted = opts.iter().filter_map(|o| auth(o));
    let first = wanted.next();
    let has_conflict = first.as_ref().is_some_and(|f| wanted.any(|w| w != *f));
    if let Some((ty, passwords)) = first {
        s.auth_type = ty.map_or(s.auth_type, AuthType::from_u8);
        if passwords.is_some() {
            s.passwords = shared_passwords(passwords.as_ref());
        }
    }
    (Params { session: s, tx: cf.tx.clone(), min_ttl: cf.min_ttl }, has_conflict)
}

impl Proto for Bfd {
    proto_common!();

    fn visit_ifaces(&self, visit: &mut dyn FnMut(&Rc<IfaceRef>)) {
        self.config().neighbors.iter().filter_map(|n| n.iface.as_ref()).for_each(visit);
    }

    fn start(&mut self, core: &mut Core) -> PState {
        let pid = self.id;
        let reports = Reports::default();
        let waiting = reports.clone();
        let hook = move |p: &mut Bfd, core: &mut Core, ()| {
            waiting.take().into_iter().for_each(|ev| p.on_event(core, ev));
        };
        let (_, mail) = core.mailbox_new(Owner::Proto(pid), proto_mail(pid, hook));
        // Nobody is interested after the shutdown.
        let notify = Box::new(move |ev| {
            if reports.push(ev) {
                mail.send(());
            }
        });
        let slot = &core.protos[pid];
        let vrf = slot.vrf.as_ref().map(|i| i.name.clone());
        let engine = Engine::new(&slot.name, slot.debug, vrf, notify);
        let mut thread = match BfdThread::new(engine) {
            Ok(t) => t,
            Err(e) => {
                log_err!("{}: Cannot start thread: {e}", slot.name);
                return PState::Down;
            }
        };
        let sockets = listen(self.config());
        thread.change(|e, now| e.listen(now, sockets));
        if let Err(e) = thread.start() {
            log_err!("{}: Cannot start thread: {e}", core.protos[pid].name);
            return PState::Down;
        }
        self.thread = Some(thread);
        self.timer = core.timer_new(
            Owner::Proto(pid),
            Btime::ZERO,
            Btime::ZERO,
            proto_hook(pid, |p: &mut Bfd, core| p.release_sessions(core)),
        );
        self.event = core.event_new(Owner::Proto(pid), proto_hook(pid, Bfd::update_dirty));
        let handler =
            move |core: &mut Core, ev| _ = core.with_proto(pid, |p: &mut Bfd, core| p.on_request(core, ev));
        core.bfd_add_handler(pid, Rc::new(handler));
        let neighbors: Vec<_> = self.config().neighbors.iter().cloned().collect();
        neighbors.into_iter().for_each(|n| self.start_neighbor(core, n));
        PState::Up
    }

    /// The protocol stays in the state `Stop` until neighbors are told.
    fn shutdown(&mut self, core: &mut Core) -> PState {
        std::mem::take(&mut self.neighbors).iter_mut().for_each(|n| stop_neighbor(core, n));
        core.bfd_remove_handler(self.id);
        self.groups.clear();
        self.by_key.clear();
        self.dirty.clear();
        if self.thread.as_ref().is_some_and(|t| t.change(|e, now| e.stop(now))) {
            core.bfd.leaving.push(self.id);
            return PState::Stop;
        }
        self.thread = None;
        PState::Down
    }

    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        self.cf = new.clone();
        let slot = &core.protos[self.id];
        let (name, debug) = (slot.name.to_string(), slot.debug);
        let new = new.spec::<BfdConfig>();
        if let Some(t) = &self.thread {
            t.change(|e, now| {
                (e.name, e.debug) = (name, debug);
                e.listen(now, listen(new));
            });
        }
        self.decline_requests(core);
        // Others are updated soon.
        let sessions: Vec<_> = self.groups.iter().filter(|(_, g)| !g.is_dirty).map(|(n, _)| *n).collect();
        sessions.into_iter().for_each(|n| self.update_options(core, n));
        self.reconfigure_neighbors(core, new);
        core.bfd_offer_waiting();
        // Sessions may be held for a shorter time than before.
        self.release_sessions(core);
        true
    }
    fn debug_changed(&mut self, core: &mut Core) {
        let debug = core.protos[self.id].debug;
        if let Some(t) = &self.thread {
            t.change(|e, _| e.debug = debug);
        }
    }

    fn if_notify(&mut self, _: &mut Core, change: IfChange, _: &Rc<Iface>) {
        self.retry_sockets(change);
    }
    fn ifa_notify(&mut self, _: &mut Core, change: IfChange, _: &Rc<Ifa>) {
        self.retry_sockets(change);
    }
    fn neigh_notify(&mut self, core: &mut Core, nb: &Rc<Neighbor>) {
        if let Some(i) = self.neighbors.iter().position(|n| n.is_at(nb)) {
            let mut n = self.neighbors.swap_remove(i);
            self.update_neighbor(core, &mut n);
            self.neighbors.push(n);
        }
    }

    fn show_proto_info(&self, _: &Core, cli: &CliRef) {
        let errors = self.thread.as_ref().map(|t| t.read(|e| e.socket_errors()));
        for e in errors.into_iter().flatten() {
            cli_msg!(cli, -1006, "  Socket error:   {e}");
        }
    }
}

impl Bfd {
    /// A socket may work after an interface or an address appears.
    fn retry_sockets(&self, change: IfChange) {
        if let Some(t) = self.thread.as_ref().filter(|_| change.contains(IfChange::UP)) {
            t.change(|e, now| e.retry_sockets(now, true));
        }
    }
}
