//! State machine of channels, feeding and reloading.
//!
//! The state changes at once, hooks of the protocol are called later. Events of
//! a channel exist as long as the channel itself.

use super::*;
use crate::cli::CliRef;
use bird_lib::digits::{pad, push_num};
use crate::evloop::{Hook, Owner};
use crate::mpls::MplsChannelSpec;
use crate::proto::{ProtoClassId, Wants};
use crate::table::TableOpts;
use crate::{log_err, log_info, log_warn};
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
            rx_limit: cf.rx_limit,
            in_limit: cf.in_limit,
            out_limit: cf.out_limit,
            stats: ChannelStats::default(),
            refeed_count: 0,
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
            in_table_lacks: false,
            in_table_kept: 0,
            out_table: None,
            reload_pending: false,
            refeed_pending: false,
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
            roa_subscriptions: vec![],
            roa_delays: Default::default(),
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
                // All routes are announced again after a restart of the neighbor, in both directions.
                self.channels[ch].reset_limits();
                // Some may have been loaded from the import table meanwhile.
                self.damping_channel_down(ch);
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
        c.in_table_kept = 0;
        c.stats = ChannelStats::default();
        c.reset_limits();
        let (pid, table) = (c.proto, c.table);
        self.tables[table].channels.push(ch);
        self.protos[pid].active_channels += 1;
        if self.channels[ch].mpls.is_some() {
            self.mpls_channel_start(ch);
        } else {
            self.channel_hook(ch, move |p, core| p.channel_start(core, ch));
        }
    }
    /// Stop feeds. Routes of a neighbor which restarts gracefully stay in the import table, so
    /// reloads and subscriptions of the import filter go on until the channel is flushed.
    fn channel_leave_up(&mut self, ch: ChannelId) {
        let c = &mut self.channels[ch];
        if c.export_state != ExportState::Down {
            c.feed_active = None;
            c.stats.exp_routes = 0;
            c.export_map.reset();
            self.channel_set_export_state(ch, ExportState::Down);
        }
        let c = &mut self.channels[ch];
        c.refeed_pending = false;
        let (feed, in_table, out_table) = (c.feed_event, c.in_table, c.out_table);
        c.in_table_kept = in_table.map_or(0, |t| self.tables[t].rt_count);
        self.event_postpone(feed);
        if let Some(t) = out_table {
            self.rt_prune_sync(t, true);
        }
        self.channel_roa_unsubscribe(ch, false);
        if in_table.is_none() {
            self.channel_roa_unsubscribe(ch, true);
        }
        self.damping_channel_down(ch);
    }
    fn channel_do_flush(&mut self, ch: ChannelId) {
        self.channel_abort_reload(ch);
        self.channel_roa_unsubscribe(ch, true);
        self.channel_roa_unsubscribe(ch, false);
        if let Some(t) = self.channels[ch].in_table {
            self.rt_prune_sync(t, true);
        }
        let c = &self.channels[ch];
        if !c.bmp_hack {
            self.rt_schedule_prune(c.table);
        }
        self.channels[ch].gr_wait = false;
        self.channel_graceful_restart_unlock(ch);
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
            // Nothing was exported because of earlier changes.
            self.channel_roa_reset(ch, false);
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
        let c = &self.channels[ch];
        let (pid, event, initial) = (c.proto, c.feed_event, !c.refeeding);
        if c.feed_active.is_none() {
            self.channel_roa_begin(ch, false);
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
        if !done || self.channel_reset_export_limit(ch) {
            self.event_schedule_work(event);
            return;
        }
        self.channel_set_export_state(ch, ExportState::Ready);
        self.channel_log_state_change(ch);
        // Consequences of the feed come before its end.
        self.channel_hook(ch, move |p, core| p.feed_end(core, ch));
        self.defer_for(pid, move |core| {
            if core.channels.get(ch).is_some_and(|c| c.refeed_pending) {
                core.channel_request_feeding(ch);
            }
        });
    }
    /// A repeated feed may end with an acceptable number of routes. The limit is
    /// reset then and everything is exported once again.
    fn channel_reset_export_limit(&mut self, ch: ChannelId) -> bool {
        let c = &mut self.channels[ch];
        let l = &mut c.out_limit;
        if !c.refeeding
            || l.state != LimitState::Blocked
            || c.refeed_count > l.limit
            || c.stats.exp_routes > l.limit
        {
            return false;
        }
        l.reset();
        c.refeed_count = 0;
        log_info!("Protocol {} resets route export limit ({})", self.protos[c.proto].name, l.limit);
        true
    }
    /// Export all routes again (`channel_request_feeding`). A feed which is
    /// running already starts from the beginning.
    pub fn channel_request_feeding(&mut self, ch: ChannelId) {
        let c = &mut self.channels[ch];
        if c.state != ChState::Up {
            return;
        }
        channel_trace!(self, ch, "Feeding requested");
        self.channel_roa_done(ch, false);
        let c = &mut self.channels[ch];
        match c.export_state {
            // Everything will be exported anyway.
            ExportState::Down => return,
            ExportState::Feeding if c.feed_active.is_none() => return,
            _ => {}
        }
        c.feed_active = None;
        c.refeed_count = 0;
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
    /// reloadable channels which are up, or which have kept an import table.
    pub fn channel_request_reload(&mut self, ch: ChannelId) {
        let c = &self.channels[ch];
        if c.has_kept_routes() {
            channel_trace!(self, ch, "Reload requested");
            self.channel_roa_done(ch, true);
            self.channel_schedule_reload(ch);
            return self.channels[ch].in_limit.reset();
        }
        if c.state != ChState::Up || !c.reloadable {
            return;
        }
        channel_trace!(self, ch, "Reload requested");
        let (pid, is_mpls) = (c.proto, c.mpls.is_some());
        self.channel_roa_done(ch, true);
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
        // Routes come after the hook, so they are counted against fresh limits.
        let c = &mut self.channels[ch];
        c.rx_limit.reset();
        c.in_limit.reset();
    }
    /// Import all routes from the import table again
    /// (`channel_schedule_reload`).
    pub fn channel_schedule_reload(&mut self, ch: ChannelId) {
        let c = &mut self.channels[ch];
        if c.can_load() {
            c.reload_active = None;
            let event = c.reload_event;
            self.event_schedule_work(event);
        }
    }
    /// Whether a reload from the import table is not enough, as some routes were refused by
    /// the receive limit and there is space for them now. The protocol should get
    /// them again then; this is told once.
    pub fn channel_lacks_routes(&mut self, ch: ChannelId) -> bool {
        let count = self.channel_received_routes(ch);
        let c = &mut self.channels[ch];
        let has_space = c.rx_limit.action == LimitAction::None || count < c.rx_limit.limit;
        has_space && std::mem::take(&mut c.in_table_lacks)
    }
    /// Give up a running reload (`rt_reload_channel_abort`), also a scheduled one.
    pub fn channel_abort_reload(&mut self, ch: ChannelId) {
        let c = &mut self.channels[ch];
        c.reload_active = None;
        c.reload_pending = false;
        let event = c.reload_event;
        self.event_postpone(event);
    }
    fn channel_reload_loop(&mut self, ch: ChannelId) {
        let Some(c) = self.channels.get(ch).filter(|c| c.can_load()) else { return };
        let event = c.reload_event;
        if c.reload_active.is_none() {
            self.channel_roa_begin(ch, true);
        }
        if !self.rt_reload_channel(ch) {
            // One which was aborted meanwhile does not go on, and one which has to begin
            // again is scheduled already.
            if self.channels.get(ch).is_some_and(|c| c.reload_active.is_some()) {
                self.event_schedule_work(event);
            }
        } else if self.channels.get(ch).is_some_and(|c| c.reload_pending) {
            self.channel_request_reload(ch);
        }
    }
    /// Keep all received routes in a private table. To be called before the
    /// channel is up (`channel_setup_in_table`).
    pub fn channel_setup_in_table(&mut self, ch: ChannelId) {
        let t = self.channel_new_table(ch, "import");
        self.channels[ch].in_table = Some(t);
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
                trie_used: false,
                min_settle_time: Btime::ZERO,
                max_settle_time: Btime::ZERO,
            }),
            table: Cell::new(TableId::NONE),
            krt_attached: RefCell::default(),
        }))
    }
}

/// Reload after changes of tables used by functions `roa_check` and
/// `aspa_check`.
///
/// A reload is due from a change until another one or a feed lets all routes of the direction pass the
/// filter again. Options may forbid it for a while, it is done as soon as they allow it.
///
/// It stays due when the neighbor announces all routes again, after a restart or in a refresh. This may be
/// needless, but tables may change meanwhile, and routes refused by a limit get another chance just by a reload.
impl Core {
    /// Subscribe to tables used by filters, also when automatic reloads are not possible now.
    pub(super) fn channel_roa_subscribe(&mut self, ch: ChannelId) {
        self.channel_roa_subscribe_filter(ch, true);
        self.channel_roa_subscribe_filter(ch, false);
    }
    fn channel_roa_subscribe_filter(&mut self, ch: ChannelId, import: bool) {
        let c = &self.channels[ch];
        if !import && c.state != ChState::Up {
            return;
        }
        let filter = if import { &c.in_filter } else { &c.out_filter };
        let tables = filter.roa_tables();
        if tables.is_empty() {
            return;
        }
        if c.rpki_reload && !self.channel_roa_is_followed(ch, import) {
            let (p, dir) = (&self.protos[c.proto].name, if import { "import" } else { "export" });
            log_warn!("{p}.{}: Automatic RPKI reload not active for {dir}", c.name);
        }
        for t in tables.iter().map(|t| t.table.get()) {
            if self.channels[ch].roa_subscriptions.iter().any(|s| (s.0, s.1) == (t, import)) {
                continue;
            }
            let id = self.rt_subscribe(t, Owner::Core, Rc::new(move |core| core.channel_roa_changed(ch, import)));
            self.channels[ch].roa_subscriptions.push((t, import, id));
        }
    }
    /// Do options allow reloads of a direction after changes of RPKI data?
    fn channel_roa_is_followed(&self, ch: ChannelId, import: bool) -> bool {
        let c = &self.channels[ch];
        // Neighbors should not be asked for all routes after each change of RPKI
        // data (RFC 9324), and they should not get all of ours. So BGP needs its own
        // copy of routes, or the consent of the user together with a limit.
        let is_limited = c.cf.rpki_interval > Btime::ZERO;
        let possible = match (self.protos[c.proto].class.id, import) {
            (ProtoClassId::Bgp, true) => c.in_table.is_some() || (is_limited && c.reloadable),
            (ProtoClassId::Bgp, false) => c.out_table.is_some() || is_limited,
            (_, true) => c.reloadable,
            (_, false) => true,
        };
        c.rpki_reload && possible
    }
    /// Use tables and options of a new configuration. What is due stays due.
    pub(super) fn channel_roa_resubscribe(&mut self, ch: ChannelId) {
        for (t, _, id) in std::mem::take(&mut self.channels[ch].roa_subscriptions) {
            self.rt_unsubscribe(t, id);
        }
        self.channel_roa_subscribe(ch);
    }
    /// The routes are going to be removed or announced again.
    fn channel_roa_unsubscribe(&mut self, ch: ChannelId, import: bool) {
        let c = &mut self.channels[ch];
        let (ended, kept): (Vec<_>, _) =
            std::mem::take(&mut c.roa_subscriptions).into_iter().partition(|s| s.1 == import);
        c.roa_subscriptions = kept;
        for (t, _, id) in ended {
            self.rt_unsubscribe(t, id);
        }
        self.channel_roa_reset(ch, import);
    }
    /// Earlier changes and reloads do not matter any more.
    fn channel_roa_reset(&mut self, ch: ChannelId, import: bool) {
        self.channel_roa_done(ch, import);
        self.channels[ch].roa_delays[usize::from(import)].last = None;
    }
    /// A reload from the import table or a feed begins, perhaps long after it was asked for.
    fn channel_roa_begin(&mut self, ch: ChannelId, import: bool) {
        let now = self.now();
        self.channel_roa_done(ch, import);
        let c = &mut self.channels[ch];
        let pending = if import { &mut c.reload_pending } else { &mut c.refeed_pending };
        if std::mem::take(pending) {
            c.roa_delays[usize::from(import)].last = Some(now);
        }
    }
    /// All routes of a direction are going to pass the filter.
    fn channel_roa_done(&mut self, ch: ChannelId, import: bool) {
        let delay = &mut self.channels[ch].roa_delays[usize::from(import)];
        delay.is_due = false;
        if let Some(t) = delay.timer.take() {
            self.timer_free(t);
        }
    }
    fn channel_roa_changed(&mut self, ch: ChannelId, import: bool) {
        let Some(c) = self.channels.get_mut(ch) else { return };
        let delay = &mut c.roa_delays[usize::from(import)];
        delay.is_due = true;
        if delay.timer.is_none() {
            self.channel_roa_proceed(ch, import);
        }
    }
    /// Do a reload which is due, or wait for the end of the option `rpki reload interval`. To be called
    /// whenever options have changed.
    pub(super) fn channel_roa_proceed(&mut self, ch: ChannelId, import: bool) {
        let now = self.now();
        let Some(c) = self.channels.get_mut(ch) else { return };
        let delay = &mut c.roa_delays[usize::from(import)];
        let (is_due, next) = (delay.is_due, delay.last.map_or(now, |t| t + c.cf.rpki_interval));
        if let Some(t) = delay.timer.take() {
            self.timer_free(t);
        }
        // A soft reconfiguration may have brought a filter which does not use any tables.
        let is_used = self.channels[ch].roa_subscriptions.iter().any(|s| s.1 == import);
        if !is_due || !is_used || !self.channel_roa_is_followed(ch, import) {
            return;
        }
        if now < next {
            let hook: Hook = Rc::new(move |core| core.channel_roa_proceed(ch, import));
            let timer = self.timer_new(Owner::Core, Btime::ZERO, Btime::ZERO, hook);
            self.timer_set(timer, next);
            self.channels[ch].roa_delays[usize::from(import)].timer = Some(timer);
            return;
        }
        let delay = &mut self.channels[ch].roa_delays[usize::from(import)];
        (delay.is_due, delay.last) = (false, Some(now));
        if import {
            self.channel_roa_in_changed(ch);
        } else {
            self.channel_roa_out_changed(ch);
        }
    }
    fn channel_roa_in_changed(&mut self, ch: ChannelId) {
        let Some(c) = self.channels.get(ch) else { return };
        let active = self.event_active(c.reload_event);
        let note = if active { " - already active" } else { "" };
        channel_trace!(self, ch, "Reload triggered by RPKI change{note}");
        let c = &mut self.channels[ch];
        c.reload_pending = c.in_table.is_some();
        if !active {
            self.channel_request_reload(ch);
        }
    }
    fn channel_roa_out_changed(&mut self, ch: ChannelId) {
        if !self.channels.contains(ch) {
            return;
        }
        let active = self.channel_is_feeding(ch);
        let note = if active { " - already active" } else { "" };
        channel_trace!(self, ch, "Feeding triggered by RPKI change{note}");
        let c = &mut self.channels[ch];
        c.refeed_pending = c.export_state != ExportState::Down;
        if !active {
            self.channel_request_feeding(ch);
        }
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
            c.show_stats(&self.channel_stats(ch), cli);
        }
        self.damping_show_info(cli, ch);
    }
}

impl Channel {
    /// `channel_is_active`
    pub fn is_active(&self) -> bool {
        matches!(self.state, ChState::Start | ChState::Up)
    }
    /// Nothing was refused by limits yet.
    fn reset_limits(&mut self) {
        self.in_table_lacks = false;
        for l in [&mut self.rx_limit, &mut self.in_limit, &mut self.out_limit] {
            l.reset();
        }
    }
    /// The neighbor restarts gracefully, and routes received before are in the import table.
    pub(super) fn has_kept_routes(&self) -> bool {
        self.state == ChState::Start && self.in_table.is_some()
    }
    /// Can routes be loaded from the import table?
    pub(crate) fn can_load(&self) -> bool {
        self.in_table.is_some() && self.is_active()
    }
    fn show_stats(&self, s: &ChannelStats, cli: &CliRef) {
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
