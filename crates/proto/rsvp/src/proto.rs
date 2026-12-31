//! The instance in the daemon. All hooks tell the speaker what has happened and wake [`Rsvp::run`], which does
//! what the speaker wants. So LSPs which change together are sent together, after all of their entries.

use crate::config::{self, RsvpConfig};
use crate::follow::NextHop;
use crate::options::{Action, Cause, Options, Report, TunnelOptions};
use crate::routes::{LabelUse, Path, Routes};
use crate::show::{self, hop_text};
use crate::sockets::Link;
use crate::speaker::Speaker;
use bird_core::bfd::{BfdOptions, BfdRequest, BfdRequestId, BfdState, BfdStatus};
use bird_core::log::{log_rl_msg, Level, RateLimit};
use bird_core::paths::{path_preexport, OwnAddresses, PathChannels, PathTables, PATH_HOOKS};
use bird_core::prelude::*;
use bird_core::sys::random::random_u64;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Arguments;

/// Class to be registered in the core.
pub static RSVP: ProtoClass = ProtoClass {
    name: "RSVP",
    template: "rsvp",
    id: ProtoClassId::Rsvp,
    preference: DEF_PREF_RSVP,
    channel_mask: &[NetType::Ip4, NetType::Mpls],
    start_keywords: &["rsvp"],
    attrs: &[],
    parse_start: config::parse_start,
    parse_item: config::parse_item,
    postconfig: config::postconfig,
    init: |core, pid, cf| Box::new(Rsvp::new(core, pid, cf)),
    rte: PATH_HOOKS,
    commands: show::COMMANDS,
    parse_global: None,
    with_copy: None,
};

/// When our own work has taken so long, data of neighbors are waiting, which come before timeouts: they may
/// prolong a state which would expire. A flood of data does not hold up timeouts for ever.
const LATE: Btime = Btime::millis(100);
const NEXT_DATA: Btime = Btime::millis(10);
const PATIENCE: Btime = Btime::secs(1);
/// So many actions are done before the clock is looked at.
const ACTIONS_TOGETHER: usize = 1024;
/// The last messages wait so long for the socket.
const LINGER: Btime = Btime::secs(5);
/// So many different failures of a tunnel are remembered.
const MAX_LOGGED: usize = 100;
/// Everybody on a link can invent routers. No more of them get a BFD session there. All these sessions have one
/// socket, and packets for neighbors which do not answer the kernel stay in it for some seconds.
const MAX_BFD: usize = 32;

pub(crate) struct Rsvp {
    pub id: ProtoId,
    pub cf: Rc<ProtoConfig>,
    pub channels: PathChannels,
    pub tables: PathTables,
    /// Our address in LSPs which begin here, since the last start, or the one which we wait for. That in the
    /// configuration may be the router ID, which changes with that of the daemon.
    pub router: Ip4,
    /// A new one at every start.
    pub speaker: Speaker,
    /// Fires at the next time when the speaker or sockets have something to do.
    timer: TimerId,
    next_event: Btime,
    late_since: Option<Btime>,
    /// Runs [`Rsvp::run`].
    event: EventId,

    pub own: OwnAddresses,
    /// Something may be new about interfaces and their addresses.
    ifaces_changed: bool,
    /// Interfaces with RSVP by their indices
    pub links: BTreeMap<u32, Link>,
    /// Interfaces whose sockets have something to send
    pub writers: Vec<u32>,
    /// When to open sockets again which could not be opened.
    pub sockets_retry: Option<Btime>,

    /// Neighbors with common states, and their BFD sessions
    pub neighbors: BTreeMap<NextHop, Option<BfdRequestId>>,
    bfd_changed: bool,
    /// Numbers of tunnels, which stay the same as long as the tunnel has its name.
    numbers: BTreeMap<Rc<str>, u16>,
    pub tunnels: BTreeMap<u16, Named>,
    /// By egress router
    pub paths: BTreeMap<Ip4, Path>,
    /// Egress routers whose route has changed in the table of the IGP.
    pub new_metrics: BTreeSet<Ip4>,
    pub labels: HashMap<u32, LabelUse>,

    /// Limits for messages: all tunnels may change at once, and neighbors may cause errors all the time.
    log_tunnels: RateLimit,
    log_errors: RateLimit,
}

/// A tunnel in messages
pub(crate) struct Named {
    pub name: Rc<str>,
    /// Failures which were logged since it was up. The same ones are no news.
    logged: Vec<String>,
}

impl Rsvp {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Rsvp {
        // The parser refuses protocols without them.
        let channels = core.path_channels_add(id, cf, NetType::Ip4).expect("no channel for paths");
        let mpls = core.proto_add_channel(id, cf.mpls_channel().expect("no channel for labels"));
        core.channels[mpls].reloadable = true;
        let slot = &mut core.protos[id];
        slot.rejects_own = true;
        slot.any_order = true;
        Rsvp {
            id,
            cf: cf.clone(),
            channels,
            tables: PathTables::new(Rts::Rsvp, channels, mpls),
            router: Ip4::NONE,
            speaker: idle_speaker(),
            timer: TimerId::NONE,
            next_event: Btime::ZERO,
            late_since: None,
            event: EventId::NONE,
            own: OwnAddresses::default(),
            ifaces_changed: false,
            links: BTreeMap::new(),
            writers: vec![],
            sockets_retry: None,
            neighbors: BTreeMap::new(),
            bfd_changed: false,
            numbers: BTreeMap::new(),
            tunnels: BTreeMap::new(),
            paths: BTreeMap::new(),
            new_metrics: BTreeSet::new(),
            labels: HashMap::new(),
            log_tunnels: RateLimit::new(5, 200),
            log_errors: RateLimit::log_default(),
        }
    }
    pub fn conf(&self) -> &RsvpConfig {
        self.cf.spec()
    }
    pub fn name<'a>(&self, core: &'a Core) -> &'a Rc<str> {
        &core.protos[self.id].name
    }
    fn options(&self, core: &Core, cf: &ProtoConfig) -> Options {
        cf.spec::<RsvpConfig>().options(core.proto_router_id(cf))
    }

    /// Tell the speaker something. Its questions are answered from the tables.
    pub fn tell<R>(
        &mut self,
        core: &mut Core,
        f: impl FnOnce(&mut Speaker, Btime, &mut Routes<'_>) -> R,
    ) -> R {
        let now = core.now();
        let mut routes =
            Routes { core, tables: &mut self.tables, links: &self.links, igp: self.channels.igp };
        f(&mut self.speaker, now, &mut routes)
    }
    /// Something has happened: do what follows from it when everything else that came with it was told to the
    /// speaker, too.
    pub fn wake(&self, core: &mut Core) {
        if !core.event_active(self.event) {
            core.event_schedule(self.event);
        }
    }
    fn run(&mut self, core: &mut Core) {
        match core.protos[self.id].state {
            PState::Up => {}
            PState::Stop => return self.leave(core),
            _ => return,
        }
        if std::mem::take(&mut self.ifaces_changed) && !self.update_ifaces(core) {
            return;
        }
        while let Some(to) = self.new_metrics.pop_first() {
            self.put_path(core, to);
        }
        if !self.take_actions(core) || !self.transmit(core) {
            return self.wake(core);
        }
        self.update_bfd(core);
        self.tables.check_labels(core);
        self.set_timer(core);
    }
    /// Do what the speaker wants. `false` when others should have their turn before the rest.
    fn take_actions(&mut self, core: &mut Core) -> bool {
        for i in 1.. {
            let Some(action) = self.speaker.next_action() else { break };
            self.act(core, action);
            if i % ACTIONS_TOGETHER == 0 && core.is_turn_over() {
                return false;
            }
        }
        true
    }
    fn act(&mut self, core: &mut Core, action: Action) {
        match action {
            Action::Write { iface } => self.writers.push(iface),
            Action::Neighbor { address, is_present } => {
                self.bfd_changed = true;
                let old = if is_present {
                    self.neighbors.insert(address, None)
                } else {
                    self.neighbors.remove(&address)
                };
                if let Some(b) = old.flatten() {
                    core.bfd_release(b);
                }
            }
            Action::Path { to, hops } => self.set_path(core, to, hops),
            Action::Entry { label, session, sender, entry } => {
                self.set_entry(core, label, LabelUse::Lsp(session, sender), entry)
            }
            Action::FreeLabel { label, rest } => self.tables.free_label(core, label, rest),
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
        let now = core.now();
        if core.protos[self.id].state != PState::Up {
            return self.finish(core);
        }
        if now - self.next_event > LATE {
            let since = *self.late_since.get_or_insert(now);
            if now - since < PATIENCE && self.has_unread(core) {
                return core.timer_start(self.timer, NEXT_DATA);
            }
        }
        self.late_since = None;
        if self.sockets_retry.take_if(|t| *t <= now).is_some() {
            self.open_missing_sockets(core);
        }
        self.tell(core, |s, now, routes| s.timeout(now, routes));
        self.wake(core);
    }

    // Begin and end

    /// Why the protocol cannot begin.
    pub fn obstacle(&self, core: &Core) -> Option<String> {
        if !core.mpls_can_forward() {
            // Protocol `kernel` has logged the command which changes that.
            return Some("Kernel has no MPLS".into());
        }
        (!core.has_stable_address(self.router)).then(|| format!("Waiting for address {}", self.router))
    }
    /// Why there is nothing to show, unless the protocol is up.
    pub fn why_not_up(&self, core: &Core) -> Option<String> {
        let state = core.protos[self.id].state;
        let obstacle = || self.obstacle(core).filter(|_| state == PState::Start);
        (state != PState::Up).then(|| obstacle().unwrap_or("is not up".into()))
    }
    /// Begin when nothing is missing any more. Otherwise we wait for it, and `false` is returned.
    fn try_begin(&mut self, core: &mut Core) -> bool {
        let router = self.conf().router_address(core.proto_router_id(&self.cf));
        let is_new = std::mem::replace(&mut self.router, router) != router;
        if self.obstacle(core).is_some() {
            if is_new && !core.has_stable_address(router) {
                log_warn!(
                    "{}: Router address {router} is not an address of this router. Waiting for it, or use the \
                     option 'router address'",
                    self.name(core)
                );
            }
            return false;
        }
        if core.mpls_kernel().is_none() {
            log_warn!(
                "{}: Packets of LSPs are dropped, as no protocol kernel has the channel 'mpls'",
                self.name(core)
            );
        }
        if let Some(why) = self.lacks_kernel_routes(core) {
            log_warn!("{}: {why}, so LSPs of others cannot get through this router", self.name(core));
        }
        if self.conf().explicit_null {
            // The kernel takes the label away and looks at the next one as if the packet had come from there.
            let lo = core.ifaces.list.iter().find(|i| i.has(IfFlags::LOOPBACK)).cloned();
            lo.into_iter().for_each(|lo| core.mpls_use_iface(self.id, &lo, true));
        }
        self.tables.begin(core);
        self.speaker = Speaker::new(self.options(core, &self.cf), random_u64());
        self.update_addresses(core);
        self.update_links(core);
        self.update_tunnels(core);
        self.wake(core);
        true
    }
    /// Path of others is addressed to the last router. Linux gives it to us only when it has a route for it.
    pub(crate) fn lacks_kernel_routes(&self, core: &Core) -> Option<String> {
        let table = core.channels[self.channels.igp].table;
        let has_routes = |ch: &ChannelId| {
            let c = &core.channels[*ch];
            c.table == table && !matches!(c.out_filter, FilterRef::Reject)
        };
        let mut kernels = core.protos.iter().map(|(_, p)| p).filter(|p| p.class.id == ProtoClassId::Kernel);
        let is_there = kernels.any(|p| p.channels.iter().any(has_routes));
        (!is_there).then(|| format!("No protocol kernel exports table {}", core.tables[table].name))
    }
    /// Another module, or another limit of labels
    fn kernel_changed(&mut self, core: &mut Core) {
        match core.protos[self.id].state {
            PState::Start => drop(self.try_begin(core)),
            PState::Up if !core.mpls_can_forward() => {
                log_warn!("{}: Kernel does not accept labels any more", self.name(core));
                core.proto_schedule_down(self.id, true, DownCode::None);
            }
            _ => {}
        }
    }
    /// Send the last messages while the protocol goes down.
    fn leave(&mut self, core: &mut Core) {
        if !self.transmit(core) {
            self.wake(core);
        } else if !self.has_unsent() {
            self.finish(core);
        }
    }
    fn finish(&mut self, core: &mut Core) {
        self.close_sockets(core);
        core.proto_notify_state(self.id, PState::Down);
    }

    // Interfaces and tunnels

    /// Take account of changed interfaces and addresses. `false` when we cannot go on.
    fn update_ifaces(&mut self, core: &mut Core) -> bool {
        if !core.has_stable_address(self.router) {
            log_warn!("{}: Router address {} was removed", self.name(core), self.router);
            core.proto_schedule_down(self.id, true, DownCode::None);
            return false;
        }
        self.update_addresses(core);
        self.update_links(core);
        self.bfd_changed = true;
        true
    }
    fn update_addresses(&mut self, core: &Core) {
        let old = std::mem::replace(&mut self.own, OwnAddresses::find(core));
        for a in &self.own.all ^ &old.all {
            self.speaker.set_address(core.now(), a, self.own.all.contains(&a));
        }
    }
    fn interfaces_notify(&mut self, core: &mut Core) {
        if core.protos[self.id].state == PState::Start {
            self.try_begin(core);
        } else {
            self.ifaces_changed = true;
            self.wake(core);
        }
    }
    /// Tell the speaker about tunnels which are new, have changed, or are gone.
    fn update_tunnels(&mut self, core: &mut Core) {
        let cf = self.cf.clone();
        let wanted = &cf.spec::<RsvpConfig>().tunnels;
        self.numbers.retain(|name, _| wanted.contains_key(name));
        let gone: Vec<_> = self.tunnels.extract_if(.., |_, t| !wanted.contains_key(&t.name)).collect();
        for (number, _) in gone {
            self.set_tunnel(core, number, None);
        }
        let mut free = (1..=u16::MAX).filter({
            let used: BTreeSet<u16> = self.numbers.values().copied().collect();
            move |n| !used.contains(n)
        });
        for (name, options) in wanted {
            let number = self.numbers.get(name).copied().or_else(|| free.next());
            // The parser refuses more of them.
            let Some(number) = number else { return };
            self.numbers.insert(name.clone(), number);
            self.tunnels.entry(number).or_insert(Named { name: name.clone(), logged: vec![] });
            self.set_tunnel(core, number, Some(options.clone()));
        }
    }
    fn set_tunnel(&mut self, core: &mut Core, number: u16, options: Option<TunnelOptions>) {
        self.tell(core, |s, now, routes| s.set_tunnel(now, routes, number, options));
    }

    // Messages

    /// Log something that others may cause again and again.
    pub fn log_limited(&mut self, core: &Core, level: Level, text: Arguments<'_>) {
        log_rl_msg(&mut self.log_errors, level, format_args!("{}: {text}", core.protos[self.id].name));
    }
    fn report(&mut self, core: &Core, r: &Report) {
        match r {
            Report::Up { tunnel, .. } | Report::Down { tunnel, .. } | Report::Failed { tunnel, .. } => {
                self.report_tunnel(core, *tunnel, r)
            }
            Report::NeighborLost { address } => {
                let text = format!("Neighbor {} is lost", hop_text(core, address));
                self.log_limited(core, Level::Warn, format_args!("{text}"))
            }
            Report::Malformed { from, why } => {
                let text = format!("Bad message from {}: {why}", hop_text(core, from));
                self.log_limited(core, Level::Remote, format_args!("{text}"))
            }
            Report::NoLabels | Report::TooMany => self.log_limited(core, Level::Warn, format_args!("{r}")),
        }
    }
    fn report_tunnel(&mut self, core: &Core, number: u16, r: &Report) {
        let why = match r {
            Report::Failed { path, cause, .. } => self.why_failed(core, number, *path, cause),
            _ => String::new(),
        };
        let Some(t) = self.tunnels.get_mut(&number) else { return };
        let (level, text) = match r {
            Report::Up { path, .. } => {
                t.logged.clear();
                (Level::Info, format!("is up, path {}", path + 1))
            }
            Report::Down { cause, .. } => (Level::Warn, format!("is down: {cause}")),
            Report::Failed { path, .. } => {
                let text = format!("cannot use path {}: {why}", path + 1);
                // The same attempts go on for ever. The first ones are enough for the log, commands show the rest.
                if t.logged.contains(&text) {
                    return;
                }
                if t.logged.len() >= MAX_LOGGED {
                    t.logged.clear();
                }
                t.logged.push(text.clone());
                (Level::Info, text)
            }
            _ => return,
        };
        let name = &core.protos[self.id].name;
        log_rl_msg(&mut self.log_tunnels, level, format_args!("{name}: Tunnel \"{}\" {text}", t.name));
    }
    /// Why a path of a tunnel cannot be used. When this router has no way, the user can do something about it, so the
    /// reason is there as well.
    pub(crate) fn why_failed(&self, core: &Core, tunnel: u16, path: usize, cause: &Cause) -> String {
        let options = self.tunnels.get(&tunnel).and_then(|t| self.conf().tunnels.get(&t.name));
        let why = match (cause, options) {
            (Cause::Error(e), Some(o)) if e.node == self.router && e.error.is_no_way() => {
                let to = self.speaker.first_step(o, path);
                let is_ours = self.own.all.contains(&to.address);
                let why = || format!("{} is an address of this router", to.address);
                if is_ours { Some(why()) } else { self.why_no_way(core, to) }.map(|why| (e, why))
            }
            _ => None,
        };
        why.map_or_else(|| cause.to_string(), |(e, why)| format!("{} (from {}: {why})", e.error, e.node))
    }

    // BFD

    /// BFD watches neighbors with common LSPs on interfaces with the option `bfd`.
    fn update_bfd(&mut self, core: &mut Core) {
        if !std::mem::take(&mut self.bfd_changed) {
            return;
        }
        let mut watched: BTreeMap<u32, usize> = BTreeMap::new();
        for (to, _) in self.neighbors.iter().filter(|(_, b)| b.is_some()) {
            *watched.entry(to.iface).or_default() += 1;
        }
        let mut unwatched = vec![];
        for (to, request) in &mut self.neighbors {
            let link = self.links.get(&to.iface).filter(|l| l.cf.bfd && l.has_neighbor(to.address));
            let count = watched.entry(to.iface).or_default();
            match (link, *request) {
                (Some(l), None) if *count < MAX_BFD => {
                    let (pid, to) = (self.id, *to);
                    *count += 1;
                    *request = Some(core.bfd_request(BfdRequest {
                        owner: Owner::Proto(pid),
                        addr: to.address.into(),
                        local: l.local.into(),
                        iface: Some(l.iface.clone()),
                        vrf: None,
                        opts: BfdOptions::default(),
                        status: BfdStatus::default(),
                        session: None,
                        hook: Rc::new(move |core, status| {
                            core.with_proto(pid, |p: &mut Rsvp, core| p.bfd_notify(core, to, status));
                        }),
                    }));
                }
                (None, Some(b)) => {
                    core.bfd_release(b);
                    *request = None;
                    unwatched.push(*to);
                }
                _ => {}
            }
        }
        // The last word of BFD does not count any more.
        for to in unwatched {
            self.set_usable(core, to, true);
        }
    }
    fn set_usable(&mut self, core: &mut Core, to: NextHop, is_usable: bool) {
        self.tell(core, |s, now, routes| s.set_neighbor_usable(now, routes, to, is_usable));
        self.wake(core);
    }
    fn bfd_notify(&mut self, core: &mut Core, to: NextHop, status: BfdStatus) {
        // Before the first session is up, nobody knows whether the neighbor has BFD at all.
        let is_usable = match status.state {
            _ if status.down => false,
            BfdState::Up | BfdState::AdminDown => true,
            _ => return,
        };
        trace!(core, self.id, D_EVENTS, "BFD session with {} is {:?}", to.address, status.state);
        self.set_usable(core, to, is_usable);
    }
}

/// What stands for the speaker while the protocol is not up.
fn idle_speaker() -> Speaker {
    Speaker::new(Options::new(Ip4::NONE), 0)
}

impl Proto for Rsvp {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        let owner = Owner::Proto(self.id);
        self.event = core.event_new(owner, proto_hook(self.id, |p: &mut Rsvp, core| p.run(core)));
        let hook = proto_hook(self.id, |p: &mut Rsvp, core| p.on_timer(core));
        self.timer = core.timer_new(owner, Btime::ZERO, Btime::ZERO, hook);
        core.mpls_watch_kernel(self.id, proto_hook(self.id, |p: &mut Rsvp, core| p.kernel_changed(core)));
        match self.try_begin(core) {
            true => PState::Up,
            false => PState::Start,
        }
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        if core.protos[self.id].state != PState::Up {
            return PState::Down;
        }
        core.many_released(self.labels.len());
        self.tell(core, |s, now, routes| s.shutdown(now, routes));
        // At the end of the daemon, protocol `kernel` removes what it finds in the tables.
        let is_end = core.config.as_ref().is_some_and(|c| c.shutdown);
        while let Some(action) = self.speaker.next_action() {
            if !is_end || matches!(action, Action::Write { .. } | Action::Neighbor { .. }) {
                self.act(core, action);
            }
        }
        // Neighbors should hear the end of all LSPs, which may be more messages than the socket takes at once.
        core.timer_start(self.timer, LINGER);
        self.wake(core);
        PState::Stop
    }
    fn cleanup(&mut self, _: &mut Core) {
        self.speaker = idle_speaker();
        self.router = Ip4::NONE;
        self.own = OwnAddresses::default();
        self.sockets_retry = None;
        self.neighbors.clear();
        self.tunnels.clear();
        self.paths.clear();
        self.new_metrics.clear();
        self.labels.clear();
    }

    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let (id, channels) = (self.id, self.channels);
        if !core.path_channels_configure(self, channels, new, NetType::Ip4)
            || !core.proto_configure_channels(self, id, new)
        {
            return false;
        }
        match core.protos[id].state {
            PState::Up => {}
            PState::Start => {
                self.cf = new.clone();
                self.try_begin(core);
                return true;
            }
            // It is about to end, and begins with the new configuration.
            _ => return false,
        }
        let options = self.options(core, new);
        if !self.tables.reconfigure(core) || !self.speaker.reconfigure(options) {
            return false;
        }
        trace!(core, id, D_EVENTS, "Reconfiguring");
        let old = std::mem::replace(&mut self.cf, new.clone());
        if old.spec::<RsvpConfig>().igp != self.conf().igp {
            core.channel_request_feeding(channels.igp);
        }
        self.ifaces_changed = true;
        self.update_tunnels(core);
        self.wake(core);
        true
    }

    fn get_status(&self, core: &Core) -> String {
        match core.protos[self.id].state {
            PState::Start => self.obstacle(core).unwrap_or_default(),
            PState::Up => self.summary(),
            _ => String::new(),
        }
    }
    fn show_proto_info(&self, core: &Core, cli: &CliRef) {
        self.show_info(core, cli);
        core.show_channels(cli, self.id);
    }

    fn if_notify(&mut self, core: &mut Core, _: IfChange, _: &Rc<Iface>) {
        self.interfaces_notify(core);
    }
    fn ifa_notify(&mut self, core: &mut Core, _: IfChange, _: &Rc<Ifa>) {
        self.interfaces_notify(core);
    }

    fn is_unwanted(&self, ch: ChannelId, _: &NetAddr, r: &Rte) -> bool {
        ch != self.channels.igp || path_preexport(r) == PreExport::Reject
    }
    fn preexport(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, r: &Rte) -> PreExport {
        let is_from = |name: &Rc<str>| core.protos.get(r.src.proto).is_some_and(|p| p.name == *name);
        if self.is_unwanted(ch, n, r) || !self.conf().igp.as_ref().is_none_or(is_from) {
            return PreExport::Reject;
        }
        // Without the option `export`, all of them are followed.
        match core.channels[ch].out_filter {
            FilterRef::Undef => PreExport::Accept,
            _ => PreExport::Process,
        }
    }
    fn rt_notify(&mut self, core: &mut Core, _: ChannelId, n: &NetAddr, _: Option<&Rte>, _: Option<&Rte>) {
        self.route_changed(core, n);
        self.wake(core);
    }
    fn reload_routes(&mut self, core: &mut Core, _: ChannelId) {
        self.repeat_routes(core);
        self.wake(core);
    }

    fn label_describe(&self, _: &Core, label: u32) -> Option<String> {
        self.describe_label(label)
    }
    fn path_describe(&self, core: &Core, a: IpAddr) -> Option<String> {
        self.describe_path(core, a)
    }
}
