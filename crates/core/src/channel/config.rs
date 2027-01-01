//! Reconfiguration of channels and their limits.

use super::state::channel_trace;
use super::*;
use crate::cli::CliRef;
use crate::mpls::MplsChannelSpec;
use crate::proto::{DownCode, ProtoClassId};
use crate::{log_info, log_warn};

impl LimitAction {
    /// `channel_limit_name`
    pub fn name(self) -> &'static str {
        match self {
            LimitAction::None => "none",
            LimitAction::Warn => "warn",
            LimitAction::Block => "block",
            LimitAction::Restart => "restart",
            LimitAction::Disable => "disable",
        }
    }
}
impl LimitDir {
    fn name(self) -> &'static str {
        ["receive", "import", "export"][self as usize]
    }
}

impl Limit {
    /// Can the new limit refuse a path that the previous one would admit?
    pub fn tighter_than(self, previous: Limit) -> bool {
        self.restricts() && (!previous.restricts() || self.limit < previous.limit)
    }

    pub(crate) fn restricts(self) -> bool {
        !matches!(self.action, LimitAction::None | LimitAction::Warn)
    }
    /// Whether this policy admits one more path, ignoring any earlier lockout.
    pub(crate) fn admits(self, count: u32) -> bool {
        !self.restricts() || count < self.limit
    }
}

impl From<Limit> for ChannelLimit {
    fn from(config: Limit) -> Self {
        Self { config, ..Self::default() }
    }
}

impl ChannelLimit {
    /// Retry admission on a full replay. Keep the history of actual refusals.
    pub(crate) fn reopen(&mut self) {
        if self.state == LimitState::Blocked {
            self.state = LimitState::Active;
        }
    }
    pub(super) fn reset(&mut self) {
        self.state = LimitState::Initial;
        self.has_refused = false;
    }
    fn is_exceeded(&self, count: u32) -> bool {
        self.config.action != LimitAction::None && count > self.config.limit
    }
    /// Use a limit from a new configuration. Tells whether routes refused earlier would
    /// be accepted now, as the limit was raised or there are fewer routes than before.
    fn reconfigure(&mut self, new: &Limit, count: u32) -> bool {
        self.config = *new;
        self.state = LimitState::Initial;
        new.admits(count) && std::mem::take(&mut self.has_refused)
    }
    /// Lines of `show protocols all` (`channel_show_limit`).
    pub fn show(&self, cli: &CliRef, dsc: &str) {
        if self.config.action != LimitAction::None {
            let hit = if self.state == LimitState::Initial { "" } else { " [HIT]" };
            cli_msg!(cli, -1006, "    {dsc:<16}{}{hit}", self.config.limit);
            cli_msg!(cli, -1006, "      Action:       {}", self.config.action.name());
        }
    }
}

/// Limits.
impl Core {
    /// Pipe exports are imported through the opposite channel.
    pub(crate) fn pipe_peer(&self, ch: ChannelId) -> Option<ChannelId> {
        let p = self.protos.get(self.channels.get(ch)?.proto)?;
        if p.class.id != ProtoClassId::Pipe {
            return None;
        }
        p.channels.iter().copied().find(|id| *id != ch && self.channels.contains(*id))
    }

    /// Take action of a limit which was reached (`channel_notify_limit`).
    pub fn channel_notify_limit(&mut self, ch: ChannelId, dir: LimitDir, count: u32) {
        let c = &mut self.channels[ch];
        let pid = c.proto;
        let l = c.limit_mut(dir);
        if l.state == LimitState::Blocked || l.config.action == LimitAction::None {
            return;
        }
        // The action `warn` logs a message every time the limit is hit.
        if l.state == LimitState::Initial || (l.config.action == LimitAction::Warn && count == l.config.limit)
        {
            log_warn!(
                "Protocol {} hits route {} limit ({}), action: {}",
                self.protos[pid].name,
                dir.name(),
                l.config.limit,
                l.config.action.name()
            );
        }
        let action = l.config.action;
        l.state = if l.config.admits(count) { LimitState::Active } else { LimitState::Blocked };
        if matches!(action, LimitAction::Restart | LimitAction::Disable) {
            let code = match dir {
                LimitDir::Rx => DownCode::RxLimitHit,
                LimitDir::In => DownCode::InLimitHit,
                LimitDir::Out => DownCode::OutLimitHit,
            };
            self.proto_schedule_down(pid, action == LimitAction::Restart, code);
        }
    }
    /// Numbers of routes to which limits apply.
    fn channel_limited_routes(&self, ch: ChannelId) -> [(LimitDir, u32); 3] {
        let c = &self.channels[ch];
        let s = &c.stats;
        let received = c.receive_limit_count(self);
        [(LimitDir::Rx, received), (LimitDir::In, s.imp_routes), (LimitDir::Out, s.exp_routes)]
    }
    /// Defer checking retained occupancy across a protocol's asynchronous
    /// import replay. New paths are still checked at admission.
    pub fn channel_set_import_pending(&mut self, ch: ChannelId, pending: bool) {
        let was_pending = std::mem::replace(&mut self.channels[ch].rt.import_pending, pending);
        if was_pending && !pending {
            self.rte_updates_done();
            self.channel_verify_limits(ch);
        }
    }
    /// A lowered limit and a tighter filter may be part of one commit. Check
    /// retained occupancy only after the corresponding local walk has finished.
    pub(super) fn channel_verify_limits(&mut self, ch: ChannelId) {
        let Some(c) = self.channels.get(ch).filter(|c| c.is_active()) else { return };
        let feeding = |id| self.channels[id].export_state == ExportState::Feeding;
        let pending = c.rt.import_pending || self.feed_destination(ch).is_some_and(feeding);
        let retained = c.in_table.is_some();
        let reloading = c.can_replay() && (c.reload_active.is_some() || self.event_active(c.reload_event));
        let exporting = feeding(ch);
        for (dir, count) in self.channel_limited_routes(ch) {
            match dir {
                LimitDir::Rx if !retained && pending => continue,
                LimitDir::In if reloading || pending => continue,
                LimitDir::Out if exporting => continue,
                _ => {}
            }
            if self.channels[ch].limit_mut(dir).is_exceeded(count) {
                self.channel_notify_limit(ch, dir, count);
            }
        }
    }
}
impl Channel {
    /// Paths counted against the receive limit, including filtered paths.
    pub fn receive_limit_count(&self, core: &Core) -> u32 {
        match self.in_table {
            Some(t) => core.tables[t].rt_count,
            None => self.stats.imp_routes + self.stats.filt_routes + self.stats.damp_routes,
        }
    }

    pub(crate) fn limit_mut(&mut self, dir: LimitDir) -> &mut ChannelLimit {
        match dir {
            LimitDir::Rx => &mut self.rx_limit,
            LimitDir::In => &mut self.in_limit,
            LimitDir::Out => &mut self.out_limit,
        }
    }
}

impl ChannelConfig {
    /// Domain declarations are matched by name when a configuration is committed.
    fn mpls_domain(&self) -> Option<&str> {
        self.spec_opt::<MplsChannelSpec>().map(|s| s.domain.name.as_str())
    }

    /// Can the channel keep its table, announcement mode and domain? Preflight
    /// predicts table reuse while a published configuration checks the bound ID.
    pub fn can_reuse_binding(
        &self,
        before: &Self,
        mode: RaMode,
        matches_table: impl FnOnce(&TableConfig) -> bool,
    ) -> bool {
        self.table.as_deref().is_some_and(matches_table)
            && (self.ra_mode == RaMode::Undef || self.ra_mode == mode)
            && self.mpls_domain() == before.mpls_domain()
    }
}

/// Reconfiguration, called from [`Proto::reconfigure`] with the instance itself.
impl Core {
    /// Bring the main channel and the MPLS channel of a protocol in accord with
    /// its new configuration, see [`Core::proto_configure_channel`].
    pub fn proto_configure_channels(
        &mut self,
        inst: &mut dyn Proto,
        pid: ProtoId,
        cf: &ProtoConfig,
    ) -> bool {
        let p = &self.protos[pid];
        let (mut main, mut mpls) = (p.main_channel, p.mpls_channel);
        self.proto_configure_channel(inst, pid, &mut main, cf.main_channel())
            && self.proto_configure_channel(inst, pid, &mut mpls, cf.mpls_channel())
    }
    /// Bring an optional channel in accord with its new configuration: add,
    /// remove or reconfigure it. `false` means that a restart of the protocol is
    /// needed (`proto_configure_channel`).
    pub fn proto_configure_channel(
        &mut self,
        inst: &mut dyn Proto,
        pid: ProtoId,
        ch: &mut Option<ChannelId>,
        cf: Option<&Rc<ChannelConfig>>,
    ) -> bool {
        match (*ch, cf) {
            (None, None) => {}
            (None, Some(cf)) => {
                let p = &self.protos[pid];
                if p.state != PState::Down {
                    log_info!("Cannot add channel {}.{}", p.name, cf.name);
                    return false;
                }
                *ch = Some(self.proto_add_channel(pid, cf));
            }
            (Some(c), None) => {
                if self.channels[c].state != ChState::Down {
                    log_info!("Cannot remove channel {}.{}", self.protos[pid].name, self.channels[c].name);
                    return false;
                }
                self.proto_remove_channel(pid, c);
                *ch = None;
            }
            (Some(c), Some(cf)) => {
                if !self.channel_reconfigure(inst, c, cf) {
                    log_info!(
                        "Cannot reconfigure channel {}.{}",
                        self.protos[pid].name,
                        self.channels[c].name
                    );
                    return false;
                }
            }
        }
        true
    }

    /// Switch a channel to a new configuration and reload routes when it is
    /// necessary; `false` means that a restart is needed
    /// (`channel_reconfigure`).
    pub fn channel_reconfigure(
        &mut self,
        inst: &mut dyn Proto,
        ch: ChannelId,
        cf: &Rc<ChannelConfig>,
    ) -> bool {
        self.note_debug(cf.debug);
        let counts = self.channel_limited_routes(ch);
        let c = &mut self.channels[ch];
        c.stale = false;
        if !cf.can_reuse_binding(&c.cf, c.ra_mode, |t| t.is_bound_to(c.table)) {
            return false;
        }

        let filters_changed = [!c.in_filter.same(&cf.in_filter), !c.out_filter.same(&cf.out_filter)];
        let mut import_changed = filters_changed[0]
            || c.preference != cf.preference
            // Without a reload, the option is applied to routes received later.
            || (c.in_keep_filtered != cf.in_keep_filtered && c.reloadable);
        let mut export_changed = filters_changed[1] || c.merge_limit != cf.merge_limit;
        let roa_changed = c.rpki_reload != cf.rpki_reload || c.cf.rpki_interval != cf.rpki_interval;

        c.in_filter = cf.in_filter.clone();
        c.out_filter = cf.out_filter.clone();
        let mut refill = false;
        for (dir, count) in counts {
            match dir {
                LimitDir::Rx => {
                    let old = c.rx_limit.config;
                    if !old.admits(count) && c.input_state == InputState::Limited {
                        c.rx_limit.has_refused = true;
                    }
                    let retry = c.rx_limit.reconfigure(&cf.rx_limit, count);
                    if c.state == ChState::Up
                        && c.in_table.is_some()
                        && self.protos[c.proto].class.id == ProtoClassId::Bgp
                    {
                        // Request missing paths without replaying an earlier soft filter change.
                        // A further relaxation can help even if a soft change consumed the retry.
                        let relaxed = old.tighter_than(cf.rx_limit) && cf.rx_limit.admits(count);
                        refill = !self.pstate.soft_reconfig && c.input_state.has_gap() && (retry || relaxed);
                    } else {
                        import_changed |= retry && c.reloadable;
                    }
                }
                LimitDir::In => import_changed |= c.in_limit.reconfigure(&cf.in_limit, count) && c.reloadable,
                LimitDir::Out => export_changed |= c.out_limit.reconfigure(&cf.out_limit, count),
            }
        }
        c.merge_limit = cf.merge_limit;
        c.preference = cf.preference;
        c.debug = cf.debug;
        c.in_keep_filtered = cf.in_keep_filtered;
        c.rpki_reload = cf.rpki_reload;
        self.damping_configure(ch, cf.damping.as_ref());

        let ok = match cf.spec_opt::<MplsChannelSpec>() {
            Some(spec) => self.mpls_channel_reconfigure(ch, spec, &mut import_changed),
            None => inst.channel_reconfigure(self, ch, cf, &mut import_changed, &mut export_changed),
        };
        if !ok {
            return false;
        }
        self.channels[ch].cf = cf.clone();

        let up = self.channels[ch].state == ChState::Up;
        if up || self.channels[ch].paused_with_input() {
            let validation = if import_changed || export_changed || roa_changed {
                self.channel_roa_subscribe(ch)
            } else {
                (false, false)
            };
            if !self.channel_apply_changes(ch, import_changed, up && export_changed, refill, validation) {
                return false;
            }
        }
        if counts.iter().any(|(dir, n)| self.channels[ch].limit_mut(*dir).is_exceeded(*n)) {
            // Let the protocol schedule the local reload and both pipe directions.
            self.defer(move |core| core.channel_verify_limits(ch));
        }
        channel_trace!(self, ch, "Reconfigured");
        true
    }
    /// A soft policy change affects new routes only. A new validation source
    /// must also check existing routes, as if its contents had just changed.
    fn channel_apply_changes(
        &mut self,
        ch: ChannelId,
        import: bool,
        export: bool,
        mut refill: bool,
        (revalidate, refeed): (bool, bool),
    ) -> bool {
        let c = &self.channels[ch];
        let proto = &self.protos[c.proto].name;
        if self.pstate.soft_reconfig {
            for (_, dir) in [(import, "import"), (export, "export")].iter().filter(|x| x.0) {
                log_info!("Channel {proto}.{} changed {dir}", c.name);
            }
        }
        let import = import && !self.pstate.soft_reconfig;
        let export = export && !self.pstate.soft_reconfig;
        if import && !c.reloadable {
            return false;
        }
        if import {
            log_info!("Reloading channel {proto}.{} for import", c.name);
        }
        if export {
            log_info!("Reloading channel {proto}.{} for export", c.name);
        }
        if import && c.can_replay() {
            // Apply local policy now. Only the protocol knows whether a feed
            // is still running after another refusal changed the input state.
            refill |= c.input_state.has_gap();
            self.channel_schedule_reload(ch);
        } else if import {
            self.channel_request_reload(ch);
        } else if revalidate {
            self.channel_roa_reload(ch);
        }
        if refill {
            self.channel_request_refill(ch);
        }
        if export || refeed {
            self.channel_request_feeding(ch);
        }
        true
    }
}
