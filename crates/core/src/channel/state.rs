//! State machine of channels, feeding and reloading.
//!
//! The state changes at once, hooks of the protocol are called later. Events of
//! a channel exist as long as the channel itself.

use super::rpki::Direction::{Export, Import};
use super::*;
use crate::cli::CliRef;
use crate::evloop::Owner;
use crate::log_err;
use crate::mpls::MplsChannelSpec;
use crate::proto::{ProtoClassId, Wants};
use crate::table::TableOpts;
use bird_lib::digits::{pad, push_num};
use bird_lib::Btime;
use std::cell::{Cell, RefCell};

/// Trace message about a state of a channel, controlled by its option `debug`.
macro_rules! channel_trace {
    ($core:expr, $ch:expr, $fmt:literal $($a:tt)*) => {{
        let c = &$core.channels[$ch];
        if c.debug & $crate::proto::D_STATES != 0 {
            $crate::log_trace!("{}.{}: {}", $core.protos[c.proto].name, c.name, format_args!($fmt $($a)*));
        }
    }};
}
pub(super) use channel_trace;

impl ChState {
    pub fn name(self) -> &'static str {
        ["DOWN", "START", "UP", "FLUSHING"][self as usize]
    }
}
impl ExportState {
    pub fn name(self) -> &'static str {
        ["DOWN", "FEEDING", "READY"][self as usize]
    }
}

/// Creation and removal.
impl Core {
    /// Create a channel of a protocol being initialised (`proto_add_channel`).
    ///
    /// The first channel with the net type of the protocol becomes the main one
    /// ([`ProtoSlot::main_channel`](crate::proto::ProtoSlot::main_channel)),
    /// and the MPLS channel of a protocol for other networks is registered too.
    pub fn proto_add_channel(&mut self, pid: ProtoId, cf: &Rc<ChannelConfig>) -> ChannelId {
        let table = cf.table.as_ref().expect("channel without a table").table.get();
        self.rt_lock_table(table);
        self.note_debug(cf.debug);
        let now = self.now();
        let ch = self.channels.insert(Channel {
            name: cf.name.clone(),
            proto: pid,
            cf: cf.clone(),
            table,
            in_filter: cf.in_filter.clone(),
            out_filter: cf.out_filter.clone(),
            export_map: Bmap::new(),
            rx_limit: cf.rx_limit.into(),
            in_limit: cf.in_limit.into(),
            out_limit: cf.out_limit.into(),
            stats: ChannelStats::default(),
            net_type: cf.net_type,
            ra_mode: cf.ra_mode,
            preference: cf.preference,
            debug: cf.debug,
            merge_limit: cf.merge_limit,
            in_keep_filtered: cf.in_keep_filtered,
            disabled: false,
            stale: false,
            state: ChState::Down,
            export_state: ExportState::Down,
            refeeding: false,
            reloadable: false,
            compares: false,
            gr_lock: false,
            gr_wait: false,
            last_state_change: now,
            in_table: None,
            input_state: InputState::Retired,
            out_table: None,
            rpki_reload: cf.rpki_reload,
            bmp_hack: cf.bmp_hack,
            export_wait: false,
            feed_paused: false,
            damping: None,
            mpls: None,
            feed_event: EventId::NONE,
            feed_active: None,
            reload_event: EventId::NONE,
            reload_active: None,
            rt: Default::default(),
            rpki: Default::default(),
        });
        let feed = self.event_new(Owner::Core, Rc::new(move |core| core.channel_feed_loop(ch)));
        let reload = self.event_new(Owner::Core, Rc::new(move |core| core.channel_reload_loop(ch)));
        let c = &mut self.channels[ch];
        (c.feed_event, c.reload_event) = (feed, reload);

        let p = &mut self.protos[pid];
        p.channels.push(ch);
        if p.main_channel.is_none() && p.net_type == Some(cf.net_type) {
            p.main_channel = Some(ch);
        } else if p.mpls_channel.is_none() && cf.net_type == NetType::Mpls {
            p.mpls_channel = Some(ch);
        }
        if let Some(spec) = cf.spec_opt::<MplsChannelSpec>() {
            self.mpls_channel_init(ch, spec);
        }
        self.damping_configure(ch, cf.damping.as_ref());
        channel_trace!(self, ch, "Connected to table {}", self.tables[table].name);
        ch
    }
    /// Remove a channel which is down (`proto_remove_channel`).
    pub fn proto_remove_channel(&mut self, pid: ProtoId, ch: ChannelId) {
        debug_assert_eq!(self.channels[ch].state, ChState::Down);
        channel_trace!(self, ch, "Removed");
        // A channel can hold a recovery lock before its first start.
        self.channel_graceful_restart_unlock(ch);
        self.damping_configure(ch, None);
        let p = &mut self.protos[pid];
        p.channels.retain(|c| *c != ch);
        p.main_channel = p.main_channel.filter(|c| *c != ch);
        p.mpls_channel = p.mpls_channel.filter(|c| *c != ch);
        if let Some(c) = self.channels.remove(ch) {
            self.event_free(c.feed_event);
            self.event_free(c.reload_event);
            self.rt_unlock_table(c.table);
        }
    }
    pub fn proto_find_channel_by_table(&self, pid: ProtoId, t: TableId) -> Option<ChannelId> {
        self.protos[pid].channels.iter().copied().find(|c| self.channels[*c].table == t)
    }
    pub fn proto_find_channel_by_name(&self, pid: ProtoId, name: &str) -> Option<ChannelId> {
        self.protos[pid].channels.iter().copied().find(|c| self.channels[*c].name == name)
    }
}

/// State changes.
impl Core {
    /// `channel_set_state`. Allowed changes are from `Down` to `Start` and `Up`,
    /// between the latter two, from them to `Flushing` and from it to `Down`.
    /// Flushing ends by itself when all routes are removed from the table, unless
    /// the channel has `bmp_hack` set.
    pub fn channel_set_state(&mut self, ch: ChannelId, state: ChState) {
        self.rte_updates_done();
        let now = self.now();
        let Some(c) = self.channels.get_mut(ch) else { return };
        let old = c.state;
        if state == old {
            return;
        }
        let valid = match state {
            ChState::Start => matches!(old, ChState::Down | ChState::Up),
            ChState::Up => matches!(old, ChState::Down | ChState::Start),
            ChState::Flushing => matches!(old, ChState::Start | ChState::Up),
            ChState::Down => old == ChState::Flushing,
        };
        if !valid {
            crate::log::log_msg(
                crate::log::Level::Bug,
                format_args!("Channel {}: Invalid state change {} -> {}", c.name, old.name(), state.name()),
            );
            return;
        }
        (c.state, c.last_state_change) = (state, now);
        if old == ChState::Down {
            self.channel_do_start(ch);
        }
        if old == ChState::Up {
            self.channel_leave_up(ch);
        }
        match state {
            ChState::Start => {}
            ChState::Up => {
                self.channels[ch].rt.input_generation += 1;
                self.channel_start_export(ch);
                // After the hook `channel_start`, which may set up tables.
                self.defer_for(self.channels[ch].proto, move |core| {
                    if core.channels.get(ch).is_some_and(|c| c.state == ChState::Up) {
                        core.channel_roa_subscribe(ch);
                    }
                });
            }
            ChState::Flushing => self.channel_do_flush(ch),
            ChState::Down => self.channel_do_down(ch),
        }
        self.channel_log_state_change(ch);
    }
    pub fn channel_init(&mut self, ch: ChannelId) {
        self.channel_set_state(ch, ChState::Start)
    }
    pub fn channel_open(&mut self, ch: ChannelId) {
        self.channel_set_state(ch, ChState::Up)
    }
    pub fn channel_close(&mut self, ch: ChannelId) {
        self.channel_set_state(ch, ChState::Flushing)
    }

    fn channel_do_start(&mut self, ch: ChannelId) {
        let c = &mut self.channels[ch];
        c.export_map.reset();
        c.stats = ChannelStats::default();
        for l in [&mut c.rx_limit, &mut c.in_limit, &mut c.out_limit] {
            l.reset();
        }
        let (pid, table) = (c.proto, c.table);
        self.tables[table].channels.push(ch);
        self.protos[pid].active_channels += 1;
        if self.channels[ch].mpls.is_some() {
            self.mpls_channel_start(ch);
        } else {
            self.channel_hook(ch, move |p, core| p.channel_start(core, ch));
        }
    }
    /// A restart stops export, but the retained input still follows policy.
    fn channel_leave_up(&mut self, ch: ChannelId) {
        let c = &mut self.channels[ch];
        if c.export_state != ExportState::Down {
            c.feed_active = None;
            c.stats.exp_routes = 0;
            c.export_map.reset();
            self.channel_set_export_state(ch, ExportState::Down);
        }
        let c = &mut self.channels[ch];
        c.rt.feed_pass = None;
        let (feed, out_table) = (c.feed_event, c.out_table);
        self.event_postpone(feed);
        if let Some(t) = out_table {
            self.rt_prune_sync(t, true);
        }
        if self.channels[ch].paused_with_input() {
            self.channel_roa_stop_export(ch);
        } else if self.channels[ch].state == ChState::Start {
            self.channel_roa_unsubscribe(ch);
        }
        self.damping_channel_down(ch);
    }
    pub(crate) fn channel_discard_input(&mut self, ch: ChannelId) {
        self.policy_wait_clear(ch);
        self.channels[ch].input_state = InputState::Retired;
        self.channel_abort_reload(ch);
        self.channel_roa_unsubscribe(ch);
        if let Some(t) = self.channels[ch].in_table {
            self.rt_prune_sync(t, true);
        }
    }
    fn channel_do_flush(&mut self, ch: ChannelId) {
        self.channel_discard_input(ch);
        let c = &self.channels[ch];
        if !c.bmp_hack {
            self.rt_schedule_prune(c.table);
        }
        self.channels[ch].gr_wait = false;
        // Flushing routes on a local restart does not complete recovery.
        if !self.protos[self.channels[ch].proto].is_restarting {
            self.channel_graceful_restart_unlock(ch);
        }
        if self.channels[ch].mpls.is_none() {
            self.channel_hook(ch, move |p, core| p.channel_shutdown(core, ch));
        }
        let c = &mut self.channels[ch];
        c.export_wait = false;
        for t in [c.in_table.take(), c.out_table.take()].into_iter().flatten() {
            self.rt_drop_internal(t);
        }
    }
    fn channel_do_down(&mut self, ch: ChannelId) {
        let c = &mut self.channels[ch];
        let (pid, table) = (c.proto, c.table);
        let left = c.stats.imp_routes + c.stats.filt_routes + c.stats.damp_routes;
        c.stats = ChannelStats::default();
        if left != 0 {
            let name = &self.protos[pid].name;
            log_err!("{name}: Channel {} is down but still has some routes", self.channels[ch].name);
        }
        self.tables[table].channels.retain(|c| *c != ch);
        if self.channels[ch].mpls.is_some() {
            self.mpls_channel_cleanup(ch);
        } else {
            self.channel_hook(ch, move |p, core| p.channel_cleanup(core, ch));
        }
        self.proto_channel_flushed(pid);
    }
    /// Call a hook of the protocol later, if the channel still exists.
    fn channel_hook(&mut self, ch: ChannelId, f: impl FnOnce(&mut dyn Proto, &mut Core) + 'static) {
        self.defer_before_changes(self.channels[ch].proto, move |p, core| {
            if core.channels.contains(ch) {
                f(p, core)
            }
        });
    }
    fn channel_log_state_change(&self, ch: ChannelId) {
        let c = &self.channels[ch];
        if c.export_state == ExportState::Down {
            channel_trace!(self, ch, "State changed to {}", c.state.name());
        } else {
            channel_trace!(self, ch, "State changed to {}/{}", c.state.name(), c.export_state.name());
        }
    }
}

/// Export of routes.
impl Core {
    /// Begin export to a channel which is up, unless something still prevents
    /// that.
    pub(crate) fn channel_start_export(&mut self, ch: ChannelId) {
        let c = &self.channels[ch];
        if c.state == ChState::Up
            && c.export_state == ExportState::Down
            && !c.gr_wait
            && !c.export_wait
            && self.protos[c.proto].wants.contains(Wants::ROUTES)
        {
            self.channel_schedule_feed(ch, true);
            self.rt_export_started(ch);
        }
    }
    /// Every change of `export_state` has to go through here, the table has a list
    /// of its listeners.
    pub(crate) fn channel_set_export_state(&mut self, ch: ChannelId, state: ExportState) {
        let c = &mut self.channels[ch];
        let old = std::mem::replace(&mut c.export_state, state);
        // Channels with targets hear about all changes until they have been fed.
        if (old == ExportState::Down) != (state == ExportState::Down) || c.has_targets() && old != state {
            let t = c.table;
            self.rt_update_listeners(t);
        }
    }
    fn channel_schedule_feed(&mut self, ch: ChannelId, initial: bool) {
        self.channel_set_export_state(ch, ExportState::Feeding);
        let c = &mut self.channels[ch];
        c.refeeding = !initial;
        let event = c.feed_event;
        self.event_schedule_work(event);
    }
    fn channel_is_feeding(&self, ch: ChannelId) -> bool {
        self.channels.get(ch).is_some_and(|c| c.export_state == ExportState::Feeding)
    }
    /// Event which exports a part of the table.
    fn channel_feed_loop(&mut self, ch: ChannelId) {
        if !self.channel_is_feeding(ch) || self.channels[ch].feed_paused {
            return;
        }
        let c = &mut self.channels[ch];
        let (pid, event) = (c.proto, c.feed_event);
        if c.feed_active.is_none() {
            let initial = !c.refeeding;
            self.with_inst(pid, |p, core| p.feed_begin(core, ch, initial));
            if !self.channel_is_feeding(ch) {
                return;
            }
        }
        let done = self.rt_feed_channel(ch);
        // The protocol may have closed the channel meanwhile.
        if !self.channel_is_feeding(ch) {
            return;
        }
        if !done {
            self.event_schedule_work(event);
            return;
        }
        self.channel_set_export_state(ch, ExportState::Ready);
        self.channel_verify_limits(ch);
        if let Some(peer) = self.feed_destination(ch) {
            self.channel_verify_limits(peer);
        }
        self.channel_log_state_change(ch);
        // Consequences of the feed come before its end.
        self.channel_hook(ch, move |p, core| p.feed_end(core, ch));
        self.defer_for(pid, move |core| core.channel_roa_ready(ch, Export));
    }
    /// Export all routes again (`channel_request_feeding`). A feed which is
    /// running already starts from the beginning.
    pub fn channel_request_feeding(&mut self, ch: ChannelId) {
        let c = &mut self.channels[ch];
        if c.state != ChState::Up {
            return;
        }
        channel_trace!(self, ch, "Feeding requested");
        let c = &mut self.channels[ch];
        match c.export_state {
            // Everything will be exported anyway.
            ExportState::Down => return,
            ExportState::Feeding if c.feed_active.is_none() => return,
            _ => {}
        }
        c.feed_active = None;
        c.rt.feed_pass = None;
        self.channel_schedule_feed(ch, false);
        self.channel_log_state_change(ch);
    }
    /// Hold feeds of the channel back or let them continue. For protocols which
    /// cannot pass so many routes on at once. Changes of the table are announced
    /// meanwhile.
    pub fn channel_pause_feeding(&mut self, ch: ChannelId, pause: bool) {
        let Some(c) = self.channels.get_mut(ch) else { return };
        let was_paused = std::mem::replace(&mut c.feed_paused, pause);
        let event = c.feed_event;
        if was_paused && !pause && self.channel_is_feeding(ch) {
            self.event_schedule_work(event);
        }
    }
    /// Do not start export when the channel gets up, until
    /// [`Core::channel_enable_export`] or the end of the session.
    pub fn channel_disable_export(&mut self, ch: ChannelId) {
        debug_assert_eq!(self.channels[ch].export_state, ExportState::Down);
        self.channels[ch].export_wait = true;
    }
    pub fn channel_enable_export(&mut self, ch: ChannelId) {
        if std::mem::take(&mut self.channels[ch].export_wait) {
            self.channel_start_export(ch);
        }
    }
}

/// Import of routes.
impl Core {
    /// Ask the protocol for all routes again (`channel_request_reload`). Only for
    /// reloadable channels which are up or have retained input.
    pub fn channel_request_reload(&mut self, ch: ChannelId) {
        let c = &self.channels[ch];
        if c.paused_with_input() {
            return self.channel_schedule_reload(ch);
        }
        if c.state != ChState::Up || !c.reloadable {
            return;
        }
        channel_trace!(self, ch, "Reload requested");
        let (pid, is_mpls) = (c.proto, c.mpls.is_some());
        self.channels[ch].rx_limit.reopen();
        self.channels[ch].in_limit.reopen();
        if is_mpls {
            self.mpls_reload_begin(pid);
        }
        self.channel_hook(ch, move |p, core| {
            if core.channels[ch].state == ChState::Up {
                p.reload_routes(core, ch)
            }
        });
        if is_mpls {
            self.defer_for(pid, move |core| core.mpls_reload_end(pid));
        }
    }
    /// Import all routes from the import table again
    /// (`channel_schedule_reload`).
    pub fn channel_schedule_reload(&mut self, ch: ChannelId) {
        let c = &mut self.channels[ch];
        if c.can_replay() {
            c.reload_active = None;
            let event = c.reload_event;
            self.event_schedule_work(event);
        }
    }
    /// A local replay cannot fill missing paths. Only ask for more if
    /// we can accept them, and keep the gap until a whole feed succeeds.
    pub fn channel_lacks_routes(&self, ch: ChannelId) -> bool {
        let c = &self.channels[ch];
        let count = c.in_table.map_or(0, |t| self.tables[t].rt_count);
        matches!(c.input_state, InputState::Gap | InputState::Limited) && c.rx_limit.config.admits(count)
    }
    /// A gateway can recover or a receive limit can be relaxed during a
    /// running refresh. The protocol checks the gap again before sending.
    pub(crate) fn channel_request_refill(&mut self, ch: ChannelId) {
        let c = &self.channels[ch];
        if c.state != ChState::Up || self.protos[c.proto].class.id != ProtoClassId::Bgp {
            return;
        }
        let (generation, input) = (c.rt.input_generation, c.in_table);
        self.channel_hook(ch, move |p, core| {
            let c = &core.channels[ch];
            if c.rt.input_generation == generation && c.in_table == input && core.channel_recheck_refill(ch) {
                p.refill_routes(core, ch);
            }
        });
    }
    /// Give up a running reload (`rt_reload_channel_abort`), also a scheduled one.
    pub fn channel_abort_reload(&mut self, ch: ChannelId) {
        let c = &mut self.channels[ch];
        c.reload_active = None;
        c.rt.reload_pass = None;
        c.rt.import_pending = false;
        let event = c.reload_event;
        self.event_postpone(event);
    }
    fn channel_reload_loop(&mut self, ch: ChannelId) {
        let Some(c) = self.channels.get(ch).filter(|c| c.can_replay()) else { return };
        let event = c.reload_event;
        if !self.rt_reload_channel(ch) {
            // One which was aborted meanwhile does not go on, and one which has to begin
            // again is scheduled already.
            if self.channels.get(ch).is_some_and(|c| c.reload_active.is_some()) {
                self.event_schedule_work(event);
            }
        } else {
            self.channel_verify_limits(ch);
            self.channel_roa_ready(ch, Import);
        }
    }
    /// Keep all received routes in a private table. To be called before the
    /// channel is up (`channel_setup_in_table`).
    pub fn channel_setup_in_table(&mut self, ch: ChannelId) {
        let t = self.channel_new_table(ch, "import");
        let c = &mut self.channels[ch];
        (c.in_table, c.input_state) = (Some(t), InputState::Complete);
    }
    /// The same for a channel which has routes already, unless they should be left alone
    /// (`configure soft`) or are being removed. The protocol has to get all routes again.
    pub fn channel_begin_in_table(&mut self, ch: ChannelId) -> bool {
        if self.pstate.soft_reconfig || !self.channels[ch].is_active() {
            return false;
        }
        // The old post-policy routes cannot be revalidated from their
        // modified attributes. Retire them before attaching an empty input.
        self.rt_refresh_begin(self.channels[ch].table, ch);
        self.rt_discard_stale(ch, |_, _| true);
        self.channel_setup_in_table(ch);
        self.channel_mark_input_gap(ch, InputState::Gap);
        self.channels[ch].reloadable = true;
        true
    }
    /// Keep all exported routes in a private table (`channel_setup_out_table`).
    pub fn channel_setup_out_table(&mut self, ch: ChannelId) {
        let t = self.channel_new_table(ch, "export");
        self.channels[ch].out_table = Some(t);
    }
    fn channel_new_table(&mut self, ch: ChannelId, name: &str) -> TableId {
        self.rt_setup(&Rc::new(TableConfig {
            name: name.into(),
            addr_type: self.channels[ch].net_type,
            opts: RefCell::new(TableOpts {
                gc_threshold: 0,
                gc_period: Btime::ZERO,
                debug: 0,
                sorted: false,
                internal: true,
                trie: None,
                trie_needed: false,
                min_settle_time: Btime::ZERO,
                max_settle_time: Btime::ZERO,
            }),
            table: Cell::new(TableId::NONE),
            krt_attached: RefCell::default(),
        }))
    }
}

/// Output.
impl Core {
    /// Lines of `show protocols all` about a channel (`channel_show_info`).
    pub fn channel_show_info(&self, cli: &CliRef, ch: ChannelId) {
        let c = &self.channels[ch];
        cli_msg!(cli, -1006, "  Channel {}", c.name);
        cli_msg!(cli, -1006, "    State:          {}", c.state.name());
        cli_msg!(cli, -1006, "    Table:          {}", self.tables[c.table].name);
        cli_msg!(cli, -1006, "    Preference:     {}", c.preference);
        cli_msg!(cli, -1006, "    Input filter:   {}", c.in_filter.name());
        cli_msg!(cli, -1006, "    Output filter:  {}", c.out_filter.name());
        self.show_gateway_gaps(cli, ch);
        if self.graceful_restart_is_active() {
            let opt = |f, text| if f { text } else { "" };
            cli_msg!(
                cli,
                -1006,
                "    GR recovery:   {}{}",
                opt(c.gr_lock, " pending"),
                opt(c.gr_wait, " waiting")
            );
        }
        c.rx_limit.show(cli, "Receive limit:");
        c.in_limit.show(cli, "Import limit:");
        c.out_limit.show(cli, "Export limit:");
        if c.state != ChState::Down {
            let policy = c.net_type.is_ip()
                && c.in_table.is_none()
                && self.protos[c.proto].class.id == ProtoClassId::Bgp;
            c.show_stats(&self.channel_stats(ch), cli, policy);
        }
        self.damping_show_info(cli, ch);
    }
}

impl Channel {
    /// `channel_is_active`
    pub fn is_active(&self) -> bool {
        matches!(self.state, ChState::Start | ChState::Up)
    }
    pub(crate) fn can_replay(&self) -> bool {
        self.is_active() && !self.disabled && self.in_table.is_some()
    }
    pub(crate) fn paused_with_input(&self) -> bool {
        self.state == ChState::Start && self.can_replay()
    }
    fn show_stats(&self, s: &ChannelStats, cli: &CliRef, gateway_policy: bool) {
        let filtered =
            if self.in_keep_filtered { format!("{} filtered, ", s.filt_routes) } else { String::new() };
        cli_msg!(
            cli,
            -1006,
            "    Routes:         {} imported, {filtered}{} exported, {} preferred",
            s.imp_routes,
            s.exp_routes,
            s.pref_routes
        );
        if s.unresolved_routes > 0 {
            let reason = if gateway_policy { "an eligible" } else { "a reachable" };
            cli_msg!(cli, -1006, "    Not used:       {} without {reason} next hop", s.unresolved_routes);
        }
        cli_msg!(
            cli,
            -1006,
            "    Route change stats:     received   rejected   filtered    ignored   accepted"
        );
        let row = |name: &str, cols: [Option<u32>; 5]| {
            cli.msg_with(-1006, |out| {
                let mut start = out.len();
                out.push_str("      ");
                out.push_str(name);
                pad(out, start, 25);
                for c in cols {
                    start = out.len();
                    match c {
                        None => out.push_str("        ---"),
                        Some(n) => {
                            let width = n.checked_ilog10().map_or(1, |i| i as usize + 1);
                            pad(out, start, 11 - width);
                            push_num(out, n);
                        }
                    }
                }
                true
            });
        };
        row(
            "Import updates:",
            [
                Some(s.imp_updates_received),
                Some(s.imp_updates_invalid),
                Some(s.imp_updates_filtered),
                Some(s.imp_updates_ignored),
                Some(s.imp_updates_accepted),
            ],
        );
        row(
            "Import withdraws:",
            [
                Some(s.imp_withdraws_received),
                Some(s.imp_withdraws_invalid),
                None,
                Some(s.imp_withdraws_ignored),
                Some(s.imp_withdraws_accepted),
            ],
        );
        row(
            "Export updates:",
            [
                Some(s.exp_updates_received),
                Some(s.exp_updates_rejected),
                Some(s.exp_updates_filtered),
                None,
                Some(s.exp_updates_accepted),
            ],
        );
        row(
            "Export withdraws:",
            [Some(s.exp_withdraws_received), None, None, None, Some(s.exp_withdraws_accepted)],
        );
    }
}
