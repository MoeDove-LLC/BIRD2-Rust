//! The instance in the daemon. All hooks tell the speaker what has happened and wake [`Sr::run`], which does what the
//! speaker wants. So many records and routes which come together are answered together.

use crate::config::{self, SrConfig};
use crate::igp::Link;
use crate::labels::Ranges;
use crate::options::{Action, Options, Outside, Report, RouteHop};
use crate::routes::ldp_label;
use crate::show;
use crate::speaker::Speaker;
use bird_core::linkstate::LabelBlocks;
use bird_core::log::RateLimit;
use bird_core::log_rl;
use bird_core::paths::{path_preexport, OwnAddresses, PathChannels, PathTables, PATH_HOOKS};
use bird_core::prelude::*;
use bird_core::sys::mpls::{command, LABEL_LIMIT};
use std::collections::{BTreeMap, BTreeSet};

/// Class to be registered in the core.
pub static SR: ProtoClass = ProtoClass {
    name: "SR",
    template: "sr",
    id: ProtoClassId::Sr,
    preference: DEF_PREF_SR,
    channel_mask: &[NetType::Ip4, NetType::Mpls],
    start_keywords: &["sr"],
    attrs: &[],
    parse_start: config::parse_start,
    parse_item: config::parse_item,
    postconfig: config::postconfig,
    init: |core, pid, cf| Box::new(Sr::new(core, pid, cf)),
    rte: PATH_HOOKS,
    commands: show::COMMANDS,
    parse_global: None,
    with_copy: None,
};

/// Longest time for the first records of the IGP
const FIRST_RECORDS: Btime = Btime::secs(1);
/// After this time, all networks of this router are up and announced by the IGP, unless there is a mistake.
pub(crate) const OWN_SIDS_CHECK: Btime = Btime::secs(15);
/// So many actions are done before the clock is looked at.
const ACTIONS_TOGETHER: usize = 1024;
/// How often we look whether the IGP has recovered, and the time in which services find their new paths after
/// that.
const RECOVERY_CHECK: Btime = Btime::secs(1);

pub(crate) struct Sr {
    pub id: ProtoId,
    pub cf: Rc<ProtoConfig>,
    pub channels: PathChannels,
    pub mpls: ChannelId,
    /// A new one at every start.
    pub speaker: Speaker,
    pub ranges: Ranges,
    pub tables: PathTables,
    /// Fires at the next time when there is something to do.
    timer: TimerId,
    /// Runs [`Sr::run`].
    event: EventId,
    /// Why we do not begin yet
    pub waits_for: Option<String>,
    /// Some entries are missing, as their labels are not in our ranges. That can happen after two changes of a
    /// block, for the labels before the first one.
    pub lacks_labels: bool,
    /// The daemon was restarted, and services do not notice that. This is the time when they have found our new paths,
    /// `INFINITY` before the IGP has its routes.
    pub recovery: Option<Btime>,
    /// Networks whose routes have changed before the IGP has recovered. What it finds until then may be wrong, as some
    /// neighbors are missing, while the kernel still has entries which are right (RFC 3623 2.1).
    pub held: BTreeSet<NetAddr>,
    /// Channels which have not told all of their routes yet. Neighbors must not hear of our blocks before, as
    /// entries would be missing.
    unfed: BTreeSet<ChannelId>,
    /// The same for records of the IGP, which it makes when somebody begins to read. It may have none, so we do not wait
    /// longer than this.
    pub records_due: Option<Btime>,
    /// When to look whether others get our own SIDs, once after each change of the configuration
    pub check_due: Option<Btime>,

    pub own: OwnAddresses,
    ifaces_changed: bool,
    /// Loopback for packets which have more labels below one of ours
    pub loopback: Option<Rc<Iface>>,
    /// Numbers of interfaces whose adjacencies have a configured label
    pub labelled_ifaces: BTreeSet<u32>,
    /// Neighbors of the IGP by interface and address, with their router IDs
    pub neighbors: BTreeMap<(u32, IpAddr), u32>,
    pub links: BTreeMap<u32, Link>,
    /// Limit for messages which may come for each label
    pub log: RateLimit,
}

/// What the speaker asks while it makes entries.
struct Labels<'a> {
    core: &'a mut Core,
    ranges: &'a Ranges,
    paths: TableId,
}
impl Outside for Labels<'_> {
    fn new_label(&mut self) -> Option<u32> {
        self.ranges.new_label(self.core)
    }
    fn ldp_label(&mut self, net: &NetAddr, to: &RouteHop) -> Option<u32> {
        ldp_label(self.core, self.paths, net, to)
    }
}

impl Sr {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Sr {
        // The parser refuses protocols without them.
        let channels = core.path_channels_add(id, cf, NetType::Ip4).expect("no channel for paths");
        let mpls = core.proto_add_channel(id, cf.mpls_channel().expect("no channel for labels"));
        core.channels[mpls].reloadable = true;
        let slot = &mut core.protos[id];
        slot.rejects_own = true;
        slot.any_order = true;
        Sr {
            id,
            cf: cf.clone(),
            channels,
            mpls,
            speaker: idle_speaker(),
            ranges: Ranges::new(mpls),
            tables: PathTables::new(Rts::Sr, channels, mpls),
            timer: TimerId::NONE,
            event: EventId::NONE,
            waits_for: None,
            lacks_labels: false,
            recovery: None,
            held: BTreeSet::new(),
            unfed: BTreeSet::new(),
            records_due: None,
            check_due: None,
            own: OwnAddresses::default(),
            ifaces_changed: false,
            loopback: None,
            labelled_ifaces: BTreeSet::new(),
            neighbors: BTreeMap::new(),
            links: BTreeMap::new(),
            log: RateLimit::log_default(),
        }
    }
    pub fn conf(&self) -> &SrConfig {
        self.cf.spec()
    }
    pub fn name<'a>(&self, core: &'a Core) -> &'a Rc<str> {
        &core.protos[self.id].name
    }
    /// Options for the speaker. Our router ID is that of the IGP, as others know our SIDs by it.
    fn options(&self, core: &Core, cf: &SrConfig) -> Options {
        let [global, local] = self.ranges.blocks();
        Options { global, local, ..cf.options(core.proto_router_id(cf.igp.get())) }
    }

    /// Something has happened: do what follows from it when everything else that came with it was told to the
    /// speaker, too.
    pub fn wake(&self, core: &mut Core) {
        if !core.event_active(self.event) {
            core.event_schedule(self.event);
        }
    }
    fn run(&mut self, core: &mut Core) {
        if core.protos[self.id].state != PState::Up || !self.unfed.is_empty() {
            return;
        }
        if let Some(t) = self.records_due.filter(|t| *t > core.now()) {
            return core.timer_set(self.timer, t);
        }
        self.records_due = None;
        if std::mem::take(&mut self.ifaces_changed) {
            self.update_ifaces(core);
        }
        if !self.take_actions(core) {
            return self.wake(core);
        }
        self.ranges.return_former(core);
        self.finish_recovery(core);
        self.set_timer(core);
    }
    /// Do what the speaker wants. `false` when others should have their turn before the rest.
    fn take_actions(&mut self, core: &mut Core) -> bool {
        let (now, paths) = (core.now(), core.channels[self.channels.paths].table);
        for i in 1.. {
            let mut labels = Labels { core, ranges: &self.ranges, paths };
            let Some(action) = self.speaker.next_action(now, &mut labels) else { break };
            self.act(core, action);
            if i % ACTIONS_TOGETHER == 0 && core.is_turn_over() {
                return false;
            }
        }
        true
    }
    fn act(&mut self, core: &mut Core, action: Action) {
        match action {
            Action::Entry { label, entry } => self.put_entry(core, label, entry),
            Action::Path { net, metric, label, hops } => self.put_path(core, net, metric, label, hops),
            Action::Announce(a) => self.announce(core, a),
            // Usually it was returned with its entry.
            Action::FreeLabel { label, rest } => self.ranges.free(core, label, rest),
            Action::Report(r) => self.report(core, &r),
        }
    }
    fn report(&mut self, core: &Core, r: &Report) {
        let name = &core.protos[self.id].name;
        match r {
            // Any router of the area can cause them again and again.
            Report::Unused { .. } => log_rl!(&mut self.log, Warn, "{name}: {r}, see show sr conflicts"),
            Report::NewBlock { .. } => log_warn!("{name}: {r}"),
            Report::NoLabels => log_warn!("{name}: No free labels, some adjacencies have none"),
        }
    }

    fn set_timer(&mut self, core: &mut Core) {
        let links = self.links.values().filter_map(|l| l.until);
        let recovery = self.recovery.map(|_| core.now() + RECOVERY_CHECK);
        let times = links.chain(self.ranges.retry).chain(recovery).chain(self.check_due);
        match times.fold(self.speaker.next_time(), Btime::min) {
            Btime::INFINITY => core.timer_stop(self.timer),
            time => core.timer_set(self.timer, time),
        }
    }
    fn on_timer(&mut self, core: &mut Core) {
        if core.protos[self.id].state == PState::Start {
            _ = self.try_begin(core);
            return;
        }
        if self.ranges.retry.is_some_and(|t| t <= core.now()) {
            self.update_blocks(core);
        }
        self.drop_old_links(core);
        if self.check_due.is_some_and(|t| t <= core.now()) {
            self.check_own_sids(core);
        }
        self.speaker.timeout(core.now());
        self.wake(core);
    }

    /// Begin when our blocks are free. Otherwise we wait, and `false` is returned.
    fn try_begin(&mut self, core: &mut Core) -> bool {
        // Ranges belong to channels which are not down.
        core.channel_init(self.mpls);
        if !self.take_blocks(core, "") {
            if let Some(t) = self.ranges.retry {
                core.timer_set(self.timer, t);
            }
            return false;
        }
        self.begin(core);
        true
    }
    /// Take the blocks of the configuration, which others compute labels from without asking us. `false` when the kernel
    /// does not accept all of their labels yet, or somebody else has some. The log says why, and what follows from it.
    fn take_blocks(&mut self, core: &mut Core, consequence: &str) -> bool {
        let cf = self.cf.clone();
        let cf = cf.spec::<SrConfig>();
        self.ranges.retry = None;
        let end = cf.end_of_blocks();
        let of_kernel = core.mpls_obstacle(end);
        let advice = match core.mpls_kernel() {
            // Protocol `kernel` tells about other cases.
            Some(k) if of_kernel.is_some() && k.limit > 0 => format!(", run: {}", command(LABEL_LIMIT, end)),
            _ => String::new(),
        };
        let old = self.waits_for.take();
        self.waits_for = of_kernel.or_else(|| self.ranges.reserve(core, cf).err());
        if let Some(why) = self.waits_for.as_ref().filter(|why| old.as_ref() != Some(why)) {
            log_warn!("{}: {why}{consequence}{advice}", self.name(core));
        }
        self.waits_for.is_none()
    }
    fn begin(&mut self, core: &mut Core) {
        self.unfed = BTreeSet::from([self.channels.igp]);
        self.records_due = Some(core.now() + FIRST_RECORDS);
        self.check_due = Some(core.now() + OWN_SIDS_CHECK);
        self.tables.begin(core);
        if self.follow_ldp(core) {
            self.unfed.insert(self.channels.paths);
        }
        self.ranges.update_dynamic(core);
        let options = self.options(core, self.conf());
        if core.protos[self.id].gr_recovery {
            // Neighbors still use our labels, which the kernel has from the previous daemon. When the recovery of
            // the IGP ends, it withdraws what nobody wants.
            self.announce(core, Some(options.announcement()));
            core.channel_graceful_restart_lock(self.channels.paths);
            self.recovery = Some(Btime::INFINITY);
        }
        self.speaker = Speaker::new(core.now(), options);
        self.subscribe(core);
        self.ifaces_changed = true;
        self.wake(core);
    }
    /// Labels of LDP are in its paths. When nobody makes such paths, we do not want to hear about each change of the
    /// table, which may be the main one with all routes of BGP.
    fn follow_ldp(&self, core: &mut Core) -> bool {
        let has_ldp =
            |c: &Rc<bird_core::conf::Config>| c.protos.iter().any(|p| p.class.id == ProtoClassId::Ldp);
        let is_there = core.config.as_ref().is_some_and(has_ldp);
        if is_there {
            core.channel_enable_export(self.channels.paths);
        }
        is_there
    }
    /// The recovery of the daemon ends when services have paths again. Otherwise protocol `kernel` would remove their
    /// routes for a moment.
    fn finish_recovery(&mut self, core: &mut Core) {
        let Some(end) = self.recovery.filter(|_| !self.igp_recovers(core)) else { return };
        let now = core.now();
        if end == Btime::INFINITY {
            self.recovery = Some(now + RECOVERY_CHECK);
            std::mem::take(&mut self.held).iter().for_each(|n| self.update_route(core, n));
            return self.wake(core);
        }
        self.recovery = Some(end).filter(|end| *end > now);
        if self.recovery.is_none() {
            core.channel_graceful_restart_unlock(self.channels.paths);
            self.announce(core, Some(self.speaker.announcement()));
        }
    }
    /// The kernel may have lost its module, or takes labels at last.
    fn kernel_changed(&mut self, core: &mut Core) {
        match core.protos[self.id].state {
            PState::Start => _ = self.try_begin(core),
            PState::Up if core.mpls_obstacle(self.ranges.end_of_blocks()).is_some() => {
                core.proto_schedule_down(self.id, true, DownCode::None);
            }
            PState::Up if self.waits_for.is_some() => self.update_blocks(core),
            _ => {}
        }
    }

    /// Use the blocks of the configuration as soon as we can have them.
    fn update_blocks(&mut self, core: &mut Core) {
        if !self.take_blocks(core, ", so our blocks stay as they were until then") {
            return;
        }
        let options = self.options(core, self.conf());
        // The router ID is still the same.
        self.speaker.reconfigure(core.now(), options);
        if std::mem::take(&mut self.lacks_labels) {
            self.speaker.repeat();
        }
        self.wake(core);
    }
}

/// What stands for the speaker while the protocol is not up.
fn idle_speaker() -> Speaker {
    Speaker::new(Btime::ZERO, Options::new(0, LabelBlocks::default(), LabelBlocks::default()))
}

impl Proto for Sr {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        let owner = Owner::Proto(self.id);
        self.event = core.event_new(owner, proto_hook(self.id, |p: &mut Sr, core| p.run(core)));
        let hook = proto_hook(self.id, |p: &mut Sr, core| p.on_timer(core));
        self.timer = core.timer_new(owner, Btime::ZERO, Btime::ZERO, hook);
        core.mpls_watch_kernel(self.id, proto_hook(self.id, |p: &mut Sr, core| p.kernel_changed(core)));
        match self.try_begin(core) {
            true => PState::Up,
            false => PState::Start,
        }
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        // At the end of the daemon, protocol `kernel` removes what it finds in the tables, and the IGP says
        // goodbye for us, or that it will be back soon.
        let is_end = core.config.as_ref().is_some_and(|c| c.shutdown);
        if core.protos[self.id].state == PState::Up && !is_end {
            self.speaker.shutdown();
            core.many_released(self.speaker.count_classes());
            self.take_all_actions(core);
        }
        PState::Down
    }
    fn cleanup(&mut self, _: &mut Core) {
        self.speaker = idle_speaker();
        self.ranges = Ranges::new(self.mpls);
        self.waits_for = None;
        self.lacks_labels = false;
        self.recovery = None;
        self.held.clear();
        self.own = OwnAddresses::default();
        self.loopback = None;
        self.labelled_ifaces.clear();
        self.neighbors.clear();
        self.links.clear();
    }

    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let (id, channels) = (self.id, self.channels);
        let igp = new.spec::<SrConfig>().igp.get();
        if igp.name != *self.igp_name()
            || !core.path_channels_configure(self, channels, new, NetType::Ip4)
            || !core.proto_configure_channels(self, id, new)
        {
            return false;
        }
        if core.protos[id].state != PState::Up {
            self.cf = new.clone();
            self.try_begin(core);
            return true;
        }
        if core.proto_router_id(igp) != self.speaker.options().router_id {
            return false;
        }
        trace!(core, id, D_EVENTS, "Reconfiguring");
        self.cf = new.clone();
        if self.ranges.update_dynamic(core) {
            let ranges = &self.ranges;
            self.speaker.replace_labels(|label| ranges.is_dynamic(core, label));
        }
        // The old blocks count for the other options until the new ones are free.
        let options = self.options(core, new.spec());
        self.speaker.reconfigure(core.now(), options);
        self.update_blocks(core);
        self.follow_ldp(core);
        self.check_due = Some(core.now() + OWN_SIDS_CHECK);
        self.ifaces_changed = true;
        self.wake(core);
        true
    }

    fn get_status(&self, core: &Core) -> String {
        match core.protos[self.id].state {
            PState::Start => self.waits_for.clone().unwrap_or_default(),
            PState::Up if self.area(core).is_none() => format!("Waiting for {}", self.igp_name()),
            PState::Up => match self.neighbors.len() {
                0 => "No neighbors".into(),
                1 => "1 neighbor".into(),
                n => format!("{n} neighbors"),
            },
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
        if ch == self.channels.igp {
            path_preexport(r) == PreExport::Reject
        } else {
            // From the table of paths, we only want to know the labels of LDP.
            r.attrs.source != Rts::Ldp
        }
    }
    fn preexport(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, r: &Rte) -> PreExport {
        if self.is_unwanted(ch, n, r) {
            return PreExport::Reject;
        }
        // Without the option `export`, all networks which have a SID are used.
        let is_chosen = ch != self.channels.igp || matches!(core.channels[ch].out_filter, FilterRef::Undef);
        if is_chosen {
            PreExport::Accept
        } else {
            PreExport::Process
        }
    }
    fn rt_notify(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, _: Option<&Rte>, _: Option<&Rte>) {
        if ch == self.channels.igp {
            self.update_route(core, n);
        } else {
            self.speaker.label_changed(n);
        }
        self.wake(core);
    }
    fn feed_end(&mut self, core: &mut Core, ch: ChannelId) {
        if self.unfed.remove(&ch) {
            self.wake(core);
        }
    }
    fn reload_routes(&mut self, core: &mut Core, _: ChannelId) {
        self.speaker.repeat();
        self.wake(core);
    }

    fn label_describe(&self, _: &Core, label: u32) -> Option<String> {
        self.speaker.label(label).map(|m| m.to_string())
    }
    fn path_describe(&self, core: &Core, a: IpAddr) -> Option<String> {
        self.describe_path(core, a)
    }
}

impl Sr {
    /// Without a pause for others, at the end
    fn take_all_actions(&mut self, core: &mut Core) {
        while !self.take_actions(core) {}
    }
}
