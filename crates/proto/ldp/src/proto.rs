//! The instance in the daemon. All hooks tell the speaker what has happened and wake [`Ldp::run`], which does
//! what the speaker wants. So many routes or messages which come together are answered together.

use crate::config::{self, LdpConfig};
use crate::discovery::Place;
use crate::options::{Action, ConnId, Options, Report};
use crate::routes::{has_address, OwnAddresses};
use crate::session::Cause;
use crate::show;
use crate::sockets::{Connection, Ignored, Link};
use crate::speaker::Speaker;
use bird_core::bfd::{BfdOptions, BfdRequest, BfdRequestId, BfdStatus};
use bird_core::conf::TcpAuth;
use bird_core::lib::ip::RouterId;
use bird_core::log::{log_rl_msg, Level, RateLimit};
use bird_core::mpls::{LabelShortage, RangeId};
use bird_core::paths::{path_preexport, PathChannels};
use bird_core::prelude::*;
use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Arguments, Display, Formatter, Write};

/// Class to be registered in the core.
pub static LDP: ProtoClass = ProtoClass {
    name: "LDP",
    template: "ldp",
    id: ProtoClassId::Ldp,
    preference: DEF_PREF_LDP,
    channel_mask: &[NetType::Ip4, NetType::Mpls],
    start_keywords: &["ldp"],
    attrs: &[],
    parse_start: config::parse_start,
    parse_item: config::parse_item,
    postconfig: config::postconfig,
    init: |core, pid, cf| Box::new(Ldp::new(core, pid, cf)),
    rte: RteHooks {
        better: Some(|_, _, new, old| igp_metric(new) < igp_metric(old)),
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
        route_info: Some(route_info),
        attr_text: None,
    },
    commands: show::COMMANDS,
    parse_global: None,
    with_copy: None,
};

fn igp_metric(r: &Rte) -> u32 {
    r.attrs.eattrs.get_int(EA_GEN_IGP_METRIC, IGP_METRIC_UNKNOWN)
}
fn route_info(_: &Core, r: &Rte, out: &mut String) {
    let _ = match r.attrs.eattrs.find(EA_GEN_IGP_METRIC) {
        Some(e) => write!(out, " ({}/{})", r.attrs.pref, e.val.int()),
        None => write!(out, " ({})", r.attrs.pref),
    };
}

/// When our own work has taken so long, data of neighbors are waiting, which come before timeouts.
const LATE: Btime = Btime::millis(100);
const FIRST_DATA: Btime = Btime::millis(10);
/// How often connections are looked at.
const CHECK_TIME: Btime = Btime::secs(5);
/// So many actions are done before the clock is looked at.
const ACTIONS_TOGETHER: usize = 1024;

pub(crate) struct Ldp {
    pub id: ProtoId,
    pub cf: Rc<ProtoConfig>,
    pub channels: PathChannels,
    pub mpls: ChannelId,
    pub range: Option<RangeId>,
    /// The number behind our highest label since the last start
    labels_end: u32,
    /// Our end of connections since the last start, or the address which we wait for. The one in the
    /// configuration may be the router ID, which changes with that of the daemon.
    pub transport: Ip4,
    /// What the protocol waits for in the state `start`, as the log has said.
    obstacle: Option<Obstacle>,
    /// A new one at every start.
    pub speaker: Speaker,
    /// Fires at the next time when the speaker or sockets have something to do.
    timer: TimerId,
    next_event: Btime,
    /// Runs [`Ldp::run`].
    event: EventId,
    /// The timer has fired late and waits for data once.
    has_waited: bool,

    pub own: OwnAddresses,
    /// Something may be new about interfaces and their addresses, or about routes to neighbors.
    pub ifaces_changed: bool,
    pub routes_changed: bool,
    /// Interfaces with Hellos by their indices.
    pub links: BTreeMap<u32, Link>,
    /// Socket for Hellos to single addresses.
    pub targeted: Option<SockId>,
    pub is_listening: bool,
    /// When to open sockets again which could not be opened.
    pub sockets_retry: Option<Btime>,
    pub conns: HashMap<ConnId, Connection>,
    /// When [`Ldp::check_connections`] is called.
    next_check: Btime,
    /// Keys on the listening socket by the addresses of neighbors.
    pub keys: BTreeMap<IpAddr, TcpAuth>,
    /// Connections with something to send.
    pub writers: Vec<ConnId>,

    /// By router ID
    pub peers: BTreeMap<u32, Peer>,
    pub adjacencies: BTreeMap<(Place, u32), Adjacent>,
    /// By address
    pub ignored: BTreeMap<IpAddr, Ignored>,
    /// Adjacencies, sessions or options have changed since the last [`Ldp::update_bfd`].
    bfd_changed: bool,

    /// Tables have changed since protocol `kernel` was told the last time.
    pub tables_changed: bool,
    pub labels_changed: bool,
    pub shortage: LabelShortage,
    /// Limits for messages which neighbors cause.
    pub log_sessions: RateLimit,
    pub log_errors: RateLimit,
}

/// Why the protocol cannot begin.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Obstacle {
    /// The kernel would drop packets with our labels.
    Kernel,
    Address(Ip4),
}
impl Display for Obstacle {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            // Protocol `kernel` logs the command which changes that.
            Obstacle::Kernel => f.write_str("Kernel has no MPLS"),
            Obstacle::Address(a) => write!(f, "Waiting for address {a}"),
        }
    }
}

/// A neighbor, from its first Hello.
#[derive(Default)]
pub(crate) struct Peer {
    pub transport: IpAddr,
    /// The route to this address when it was looked at the last time
    pub way: Option<Nexthops>,
    /// The beginning of the present session
    pub up_since: Option<Btime>,
    /// Connections which we have opened since the last session.
    pub attempts: usize,
    /// Why the last connection was lost, in words of the system.
    pub trouble: Option<String>,
    /// The last reason why there is no session which was logged.
    pub logged: Option<String>,
}

/// Source of Hellos and its BFD session.
pub(crate) struct Adjacent {
    pub from: IpAddr,
    pub bfd: Option<BfdRequestId>,
}

impl Ldp {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Ldp {
        // The parser refuses protocols without them.
        let channels = core.path_channels_add(id, cf, NetType::Ip4).expect("no channel for paths");
        let mpls = core.proto_add_channel(id, cf.mpls_channel().expect("no channel for labels"));
        core.channels[mpls].reloadable = true;
        let slot = &mut core.protos[id];
        slot.rejects_own = true;
        slot.any_order = true;
        Ldp {
            id,
            cf: cf.clone(),
            channels,
            mpls,
            range: None,
            labels_end: 0,
            transport: Ip4::default(),
            obstacle: None,
            speaker: idle_speaker(),
            timer: TimerId::NONE,
            next_event: Btime::ZERO,
            event: EventId::NONE,
            has_waited: false,
            own: OwnAddresses::default(),
            ifaces_changed: false,
            routes_changed: false,
            links: BTreeMap::new(),
            targeted: None,
            is_listening: false,
            sockets_retry: None,
            conns: HashMap::new(),
            next_check: Btime::ZERO,
            keys: BTreeMap::new(),
            writers: vec![],
            peers: BTreeMap::new(),
            adjacencies: BTreeMap::new(),
            ignored: BTreeMap::new(),
            bfd_changed: false,
            tables_changed: false,
            labels_changed: false,
            shortage: LabelShortage::default(),
            // All neighbors may come up at once.
            log_sessions: RateLimit::new(5, 200),
            log_errors: RateLimit::log_default(),
        }
    }
    pub fn conf(&self) -> &LdpConfig {
        self.cf.spec()
    }
    pub fn name<'a>(&self, core: &'a Core) -> &'a Rc<str> {
        &core.protos[self.id].name
    }
    fn options(&self, core: &Core, cf: &ProtoConfig) -> Options {
        cf.spec::<LdpConfig>().options(core.proto_router_id(cf))
    }

    /// Something has happened: do what follows from it when everything else that came with it was told to the
    /// speaker, too.
    pub fn wake(&self, core: &mut Core) {
        if !core.event_active(self.event) {
            core.event_schedule(self.event);
        }
    }
    fn run(&mut self, core: &mut Core) {
        if core.protos[self.id].state == PState::Start {
            // Something may be there which we wait for.
            self.try_begin(core);
            return;
        }
        if std::mem::take(&mut self.ifaces_changed) && !self.update_ifaces(core) {
            return;
        }
        self.update_ways(core);
        loop {
            if !self.take_actions(core) {
                return self.wake(core);
            }
            let Some(conn) = self.writers.pop() else { break };
            self.finish_entries(core);
            self.transmit(core, conn);
        }
        self.update_bfd(core);
        self.check_labels(core);
        self.set_timer(core);
    }
    /// Do what the speaker wants. `false` when others should have their turn before the rest.
    fn take_actions(&mut self, core: &mut Core) -> bool {
        let now = core.now();
        for i in 1.. {
            let mut new_label = || {
                self.labels_changed = true;
                let label = core.mpls_label_new(self.mpls, self.range?)?;
                self.labels_end = self.labels_end.max(label + 1);
                Some(label)
            };
            let Some(action) = self.speaker.next_action(now, &mut new_label) else { break };
            self.act(core, action);
            if i % ACTIONS_TOGETHER == 0 && core.is_turn_over() {
                return false;
            }
        }
        true
    }
    fn act(&mut self, core: &mut Core, action: Action) {
        match action {
            Action::SendHello { to, data } => self.send_hello(core, to, &data),
            Action::Neighbor { router, transport } => self.neighbor_changed(core, router, transport),
            Action::Adjacency { place, router, from } => {
                self.bfd_changed = true;
                let old = self.adjacencies.remove(&(place, router));
                if let Some(b) = old.and_then(|a| a.bfd) {
                    core.bfd_release(b);
                }
                if let Some(from) = from {
                    self.adjacencies.insert((place, router), Adjacent { from, bfd: None });
                }
            }
            Action::Connect { conn, router, to, by_ttl } => self.connect(core, conn, router, to, by_ttl),
            Action::ProtectByTtl { conn } => self.protect_by_ttl(core, conn),
            Action::Write { conn } => self.writers.push(conn),
            Action::Read { conn, on } => {
                if let Some(c) = self.conns.get(&conn) {
                    core.sk_pause_rx(c.sk, !on);
                }
            }
            Action::Close { conn, last } => self.close(core, conn, &last),
            Action::Path { net, metric, label, hops } => self.put_path(core, net, metric, label, &hops),
            Action::Entry { label, entry, .. } => self.put_entry(core, label, entry),
            Action::FreeLabel { label, rest } => {
                self.labels_changed = true;
                core.mpls_label_free(self.mpls, label, rest)
            }
            Action::Report(r) => self.report(core, &r),
        }
    }

    fn set_timer(&mut self, core: &mut Core) {
        self.next_event = self.speaker.next_time().min(self.sockets_retry.unwrap_or(Btime::INFINITY));
        if self.next_event == Btime::INFINITY {
            core.timer_stop(self.timer);
        } else {
            core.timer_set(self.timer, self.next_event);
        }
    }
    fn on_timer(&mut self, core: &mut Core) {
        // Neighbors must not be blamed for our own delay.
        if core.now() - self.next_event > LATE && !std::mem::replace(&mut self.has_waited, true) {
            return core.timer_start(self.timer, FIRST_DATA);
        }
        self.has_waited = false;
        if self.sockets_retry.take_if(|t| *t <= core.now()).is_some() {
            self.open_sockets(core);
        }
        // The timer fires for each Hello of ours.
        if core.now() >= self.next_check {
            self.next_check = core.now() + CHECK_TIME;
            self.check_connections(core);
        }
        self.speaker.timeout(core.now());
        self.wake(core);
    }

    fn find_obstacle(&self, core: &Core) -> Option<Obstacle> {
        // While protocol `kernel` restarts, who waits for it goes on waiting.
        let has_no_answer = self.obstacle == Some(Obstacle::Kernel) && core.mpls_kernel_restarts();
        if !core.mpls_can_forward() || has_no_answer {
            return Some(Obstacle::Kernel);
        }
        (!has_address(core, self.transport)).then_some(Obstacle::Address(self.transport))
    }
    /// Why there is nothing to show, unless the protocol is up.
    pub fn why_not_up(&self, core: &Core) -> Option<String> {
        match core.protos[self.id].state {
            PState::Up => None,
            PState::Start => self.obstacle.map(|o| o.to_string()),
            _ => Some("is not up".into()),
        }
    }
    /// Begin when nothing is missing any more. Otherwise we wait for it, and `false` is returned.
    fn try_begin(&mut self, core: &mut Core) -> bool {
        self.transport = self.conf().transport_address(core.proto_router_id(&self.cf));
        let new = self.find_obstacle(core);
        let old = std::mem::replace(&mut self.obstacle, new);
        if let Some(o) = new {
            if old != new {
                self.log_obstacle(core, o);
            }
            // The administrator should hear about all settings at once.
            let links = self.wanted_links(core);
            self.update_label_ifaces(core, &links);
            return false;
        }
        self.warn_without_kernel(core);
        for ch in [self.channels.paths, self.mpls] {
            // They only import.
            core.channel_disable_export(ch);
        }
        core.proto_notify_state(self.id, PState::Up);
        self.speaker = Speaker::new(core.now(), self.options(core, &self.cf));
        self.range = core.mpls_range(self.mpls, None);
        self.update_addresses(core);
        self.open_sockets(core);
        for (a, t) in &self.cf.spec::<LdpConfig>().targets {
            self.speaker.set_target(core.now(), (*a).into(), Some(t.times));
        }
        self.ifaces_changed = true;
        self.wake(core);
        true
    }
    fn log_obstacle(&self, core: &Core, o: Obstacle) {
        let name = self.name(core);
        match o {
            Obstacle::Kernel => {
                log_warn!(
                    "{name}: {o}. Waiting until it accepts labels, protocol kernel has logged the command"
                )
            }
            Obstacle::Address(a) => log_warn!(
                "{name}: Transport address {a} is not an address of this router. Waiting for it, or use \
                 the option 'transport address'"
            ),
        }
    }
    fn warn_without_kernel(&self, core: &Core) {
        if core.mpls_kernel().is_none() && !core.mpls_kernel_restarts() {
            log_warn!(
                "{}: Packets with our labels are dropped, as no protocol kernel has the channel 'mpls'",
                self.name(core)
            );
        }
    }
    /// Does it accept all labels which neighbors may have from us?
    fn kernel_takes_labels(&self, core: &Core) -> bool {
        core.mpls_can_forward() && core.mpls_kernel().is_none_or(|k| self.labels_end <= k.limit)
    }
    /// Another module, another limit of labels, or another protocol `kernel`
    fn kernel_changed(&mut self, core: &mut Core) {
        match core.protos[self.id].state {
            PState::Start => drop(self.try_begin(core)),
            PState::Up if !self.kernel_takes_labels(core) => {
                // There may be more changes until the end.
                if self.obstacle.replace(Obstacle::Kernel).is_none() {
                    log_warn!("{}: Kernel does not accept our labels", self.name(core));
                    core.proto_schedule_down(self.id, true, DownCode::None);
                }
            }
            PState::Up => self.warn_without_kernel(core),
            _ => {}
        }
    }
    /// Take account of changed interfaces and addresses. `false` when we cannot go on.
    fn update_ifaces(&mut self, core: &mut Core) -> bool {
        if !has_address(core, self.transport) {
            log_warn!("{}: Transport address {} was removed", self.name(core), self.transport);
            core.proto_schedule_down(self.id, true, DownCode::None);
            return false;
        }
        self.update_addresses(core);
        self.update_links(core);
        self.bfd_changed = true;
        true
    }

    /// Log something that others may cause again and again.
    pub fn log_limited(&mut self, core: &Core, level: Level, text: Arguments<'_>) {
        log_rl_msg(&mut self.log_errors, level, format_args!("{}: {text}", core.protos[self.id].name));
    }
    fn report(&mut self, core: &Core, r: &Report) {
        let name = core.protos[self.id].name.clone();
        match r {
            Report::Up { router } => {
                self.bfd_changed = true;
                if let Some(p) = self.peers.get_mut(router) {
                    (p.up_since, p.attempts) = (Some(core.now()), 0);
                    (p.trouble, p.logged) = (None, None);
                }
                log_rl_msg(&mut self.log_sessions, Level::Info, format_args!("{name}: {r}"));
            }
            Report::Down { router, cause, was_up, delay } => {
                self.report_down(&name, *router, *cause, *was_up, *delay)
            }
            Report::NoLabels => match core.mpls_kernel().filter(|_| self.has_free_labels(core)) {
                Some(k) => log_warn!(
                    "{name}: Kernel accepts only labels below {}, some networks have none. Protocol kernel has logged the \
                     command",
                    k.limit
                ),
                None => log_warn!("{name}: No free labels, some networks have none"),
            },
            Report::Complete { .. } => trace!(core, self.id, D_EVENTS, "{r}"),
            Report::Refused { .. } | Report::Complaint { .. } | Report::TooMany { .. } => {
                self.log_limited(core, Level::Remote, format_args!("{r}"))
            }
        }
    }
    /// The active side tries again after a second, which nobody wants to read again and again.
    fn report_down(&mut self, name: &str, router: u32, cause: Cause, was_up: bool, delay: Option<Btime>) {
        let Some(p) = self.peers.get_mut(&router) else { return };
        self.bfd_changed |= p.up_since.take().is_some();
        let why = match (cause, p.trouble.take()) {
            (Cause::Lost, Some(trouble)) => trouble,
            _ => cause.to_string(),
        };
        if cause == Cause::Lost {
            p.trouble = Some(why.clone());
        }
        // An attempt which we have ended ourselves is no news.
        let is_known = !was_up && (cause == Cause::Stopped || p.logged.as_ref() == Some(&why));
        if is_known {
            return;
        }
        let what = if was_up { "is down" } else { "was not established" };
        let level = if was_up && cause != Cause::Stopped { Level::Warn } else { Level::Info };
        let mut text = format!("{name}: Session with {} {what}: {why}", RouterId(router));
        if let Some(d) = delay.filter(|d| *d > Btime::secs(1)) {
            let _ = write!(text, ", next attempt in {d:.0} s");
        }
        p.logged = Some(why);
        log_rl_msg(&mut self.log_sessions, level, format_args!("{text}"));
    }

    /// BFD watches routers which we have a session with, on links with the option `bfd`. Everybody on a link can
    /// send Hellos, so these are not a reason for a BFD session.
    fn update_bfd(&mut self, core: &mut Core) {
        if !std::mem::take(&mut self.bfd_changed) {
            return;
        }
        for (key @ (place, router), a) in &mut self.adjacencies {
            let link = place.link().and_then(|i| self.links.get(&i)).filter(|l| l.cf.bfd);
            let link = link.filter(|_| self.peers.get(router).is_some_and(|p| p.up_since.is_some()));
            match (link, a.bfd) {
                (Some(l), None) => {
                    let (pid, key) = (self.id, *key);
                    a.bfd = Some(core.bfd_request(BfdRequest {
                        owner: Owner::Proto(pid),
                        addr: a.from,
                        local: l.local.into(),
                        iface: Some(l.iface.clone()),
                        vrf: None,
                        opts: BfdOptions::default(),
                        status: BfdStatus::default(),
                        session: None,
                        hook: Rc::new(move |core, status| {
                            core.with_proto(pid, |p: &mut Ldp, core| p.bfd_notify(core, key, status));
                        }),
                    }));
                }
                (None, Some(b)) => {
                    core.bfd_release(b);
                    a.bfd = None;
                }
                _ => {}
            }
        }
    }
    fn bfd_notify(&mut self, core: &mut Core, (place, router): (Place, u32), status: BfdStatus) {
        if status.down {
            trace!(core, self.id, D_EVENTS, "BFD session with {} is down", RouterId(router));
            self.speaker.adjacency_failed(core.now(), place, router);
            self.wake(core);
        }
    }

    /// Whether segments are protected is decided at the beginning of a session.
    fn update_ttl_security(&mut self, core: &Core, old: &LdpConfig) {
        let has = |cf: &LdpConfig, router: &u32| cf.neighbors.get(router).is_none_or(|n| n.ttl_security);
        for router in self.peers.keys().filter(|r| has(old, r) != has(self.cf.spec(), r)) {
            self.speaker.restart_session(core.now(), *router);
        }
    }
    /// Other targets for Hellos.
    fn update_targets(&mut self, core: &Core, old: &LdpConfig) {
        let cf = self.cf.clone();
        let new = &cf.spec::<LdpConfig>().targets;
        for a in old.targets.keys().filter(|a| !new.contains_key(a)) {
            self.speaker.set_target(core.now(), (*a).into(), None);
        }
        for (a, t) in new.iter().filter(|(a, t)| old.targets.get(a).map(|o| o.times) != Some(t.times)) {
            self.speaker.set_target(core.now(), (*a).into(), Some(t.times));
        }
    }
}

/// What stands for the speaker while the protocol is not up.
fn idle_speaker() -> Speaker {
    Speaker::new(Btime::ZERO, Options::new(0, IpAddr::NONE4))
}

impl Proto for Ldp {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        let owner = Owner::Proto(self.id);
        let run = proto_hook(self.id, |p: &mut Ldp, core| p.run(core));
        self.event = core.event_new(owner, run);
        let hook = proto_hook(self.id, |p: &mut Ldp, core| p.on_timer(core));
        self.timer = core.timer_new(owner, Btime::ZERO, Btime::ZERO, hook);
        core.mpls_watch_kernel(self.id, proto_hook(self.id, |p: &mut Ldp, core| p.kernel_changed(core)));
        match self.try_begin(core) {
            true => PState::Up,
            false => PState::Start,
        }
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        if core.protos[self.id].state == PState::Up {
            core.many_released(self.speaker.nets().count() * (1 + self.peers.len()));
            let now = core.now();
            self.speaker.shutdown(now);
            // At the end of the daemon, protocol `kernel` removes what it finds in the tables.
            let is_end = core.config.as_ref().is_some_and(|c| c.shutdown);
            while let Some(action) = self.speaker.next_action(now, &mut || None) {
                if !is_end || matches!(action, Action::Close { .. } | Action::Report(_)) {
                    self.act(core, action);
                }
            }
        }
        for router in self.peers.keys().copied().collect::<Vec<_>>() {
            self.neighbor_changed(core, router, None);
        }
        self.close_sockets(core);
        PState::Down
    }
    fn cleanup(&mut self, _: &mut Core) {
        self.speaker = idle_speaker();
        self.transport = Ip4::default();
        self.obstacle = None;
        self.labels_end = 0;
        self.own = OwnAddresses::default();
        self.links.clear();
        self.adjacencies.clear();
        self.ignored.clear();
        self.writers.clear();
        self.sockets_retry = None;
        self.shortage = LabelShortage::default();
    }

    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let (id, channels) = (self.id, self.channels);
        if !core.path_channels_configure(self, channels, new, NetType::Ip4)
            || !core.proto_configure_channels(self, id, new)
        {
            return false;
        }
        if core.protos[id].state != PState::Up {
            self.cf = new.clone();
            self.try_begin(core);
            return true;
        }
        // Another range could not take the new bounds.
        let is_same_range = core.mpls_range(self.mpls, None) == self.range;
        if !is_same_range || !self.speaker.reconfigure(core.now(), self.options(core, new)) {
            return false;
        }
        trace!(core, id, D_EVENTS, "Reconfiguring");
        let old = std::mem::replace(&mut self.cf, new.clone());
        let old = old.spec::<LdpConfig>();
        self.ignored.clear();
        self.update_keys(core);
        self.update_ttl_security(core, old);
        self.open_sockets(core);
        self.update_targets(core, old);
        self.ifaces_changed = true;
        self.wake(core);
        true
    }

    fn get_status(&self, core: &Core) -> String {
        let up = self.peers.values().filter(|p| p.up_since.is_some()).count();
        match (core.protos[self.id].state, self.peers.len()) {
            (PState::Start, _) => self.why_not_up(core).unwrap_or_default(),
            (PState::Up, 0) => "No neighbors".into(),
            (PState::Up, all) => format!("{up} of {all} sessions"),
            _ => String::new(),
        }
    }
    fn show_proto_info(&self, core: &Core, cli: &CliRef) {
        self.show_info(core, cli);
        core.show_channels(cli, self.id);
    }

    fn if_notify(&mut self, core: &mut Core, _: IfChange, _: &Rc<Iface>) {
        self.ifaces_changed = true;
        self.wake(core);
    }
    fn ifa_notify(&mut self, core: &mut Core, _: IfChange, _: &Rc<Ifa>) {
        self.ifaces_changed = true;
        self.wake(core);
    }

    fn is_unwanted(&self, ch: ChannelId, _: &NetAddr, r: &Rte) -> bool {
        ch != self.channels.igp || path_preexport(r) == PreExport::Reject
    }
    fn preexport(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, r: &Rte) -> PreExport {
        if self.is_unwanted(ch, n, r) {
            return PreExport::Reject;
        }
        // Without the option `export`, all hosts have labels: VPNs need no others.
        match &core.channels[ch].out_filter {
            FilterRef::Undef if n.pxlen() == n.prefix().max_pxlen() => PreExport::Accept,
            FilterRef::Undef => PreExport::Reject,
            _ => PreExport::Process,
        }
    }
    fn rt_notify(&mut self, core: &mut Core, _: ChannelId, n: &NetAddr, _: Option<&Rte>, _: Option<&Rte>) {
        self.update_route(core, n);
        self.routes_changed = true;
        self.wake(core);
    }
    fn reload_routes(&mut self, core: &mut Core, _: ChannelId) {
        self.speaker.repeat_routes();
        self.wake(core);
    }

    fn label_describe(&self, _: &Core, label: u32) -> Option<String> {
        self.speaker.labelled_net(label).map(NetAddr::to_string)
    }
    fn path_describe(&self, core: &Core, a: IpAddr) -> Option<String> {
        self.describe_path(core, a)
    }
}
