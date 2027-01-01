//! Changes of the configuration of a running instance.

use crate::af::Afi;
use crate::config::{bgp_channels, channel_conf, BgpChannelConfig, BgpConfig};
use crate::proto::*;
use bird_core::prelude::*;

#[cfg(test)]
mod tests;

pub(crate) fn check_soft_import(
    core: &Core,
    current: &ProtoConfig,
    new: &ProtoConfig,
    live: Option<ProtoId>,
    undo: Option<SoftUndo<'_>>,
) -> Result<(), String> {
    let instance = live.and_then(|id| core.proto_ref::<BgpProto>(id));
    let old = instance.map_or_else(|| current.spec::<Rc<BgpConfig>>(), |p| &p.conf);
    let running = |afi| {
        let p = instance?;
        Some(&core.channels[p.channels[p.channel_index(afi)?].id])
    };
    let mut needs_session = None;
    let mut restart = false;
    for (cf, bgp) in bgp_channels(new) {
        let Some((before, prev)) = family_config(current, bgp.afi) else {
            restart = true;
            continue;
        };
        let ip = matches!(bgp.afi, Afi::IPV4 | Afi::IPV6);
        let ch = running(bgp.afi);
        let active = ch.filter(|c| c.is_active() && !c.disabled);
        let validates = match active.filter(|c| c.in_table.is_none() || c.input_state.has_gap()) {
            Some(c) => check_missing_input(core, c, cf, new, ip, undo.is_some())?,
            None => undo.is_some() && ip && !before.in_filter.roa_tables().is_empty(),
        };
        if undo.is_none() {
            continue;
        }
        // All families share the session, including those without an import check.
        let attributes_changed = import_attributes_changed(before, cf, ch, prev, bgp);
        restart |= channel_may_restart(core, before, cf, ch)
            || needs_restart(prev, bgp, ch, |a, b| can_reuse_table(core, a, b))
            || (attributes_changed && instance.zip(active).is_some_and(|(p, c)| p.refresh_needs_restart(c)));
        if !validates {
            continue;
        }
        let rx = ch.map_or(before.rx_limit, |c| c.rx_limit.config);
        if cf.rx_limit.tighter_than(rx) {
            return Err(undo_error(new, &before.name, "tighter receive limit"));
        }
        if attributes_changed {
            return Err(undo_error(new, &before.name, "changed pre-policy attributes"));
        }
        // Dropping the last automatic dependency leaves a live table
        // attached, but a replacement session will not create it.
        if !bgp.import_table {
            needs_session = Some(&before.name);
            restart |= instance.is_some() && active.is_none();
        }
    }
    let (Some(undo), Some(ch)) = (undo, needs_session) else { return Ok(()) };
    // A child spawned during the timeout starts with the candidate's
    // settings. Only existing sessions can keep an attached input table.
    if new.parent.is_none() && new.spec::<Rc<BgpConfig>>().is_dynamic() {
        return Err(undo_error(new, ch, "new dynamic neighbors would lack an import table"));
    }
    let removable = |ch: Option<&Channel>| ch.is_some_and(|c| c.state == ChState::Down);
    restart |=
        bgp_channels(current).any(|(_, c)| !removable(running(c.afi)) && family_config(new, c.afi).is_none());
    // The neighbor channel belongs to the dynamic parent checked above.
    // A session can also have a generic MPLS channel outside bgp_channels().
    let mpls = live.and_then(|id| core.protos[id].mpls_channel).map(|id| &core.channels[id]);
    restart |= match (current.mpls_channel(), new.mpls_channel()) {
        (None, None) => false,
        (None, Some(_)) => true,
        (Some(_), None) => !removable(mpls),
        (Some(before), Some(cf)) => channel_may_restart(core, before, cf, mpls),
    };
    let id = if new.router_id == 0 { undo.router_id } else { new.router_id };
    let hostname = new.hostname.as_deref().unwrap_or(undo.hostname);
    let can_keep = match instance {
        Some(p) => p.local_id == id && p.hostname == hostname && p.can_keep_session(core, new, undo),
        None => {
            core.proto_router_id(current) == id
                && core.proto_hostname(current) == hostname
                && same_session_options(old, new.spec::<Rc<BgpConfig>>())
        }
    };
    if restart || undo.restart || !can_keep {
        return Err(undo_error(new, ch, "restart without an import table"));
    }
    Ok(())
}

fn same_session_options(old: &BgpConfig, new: &BgpConfig) -> bool {
    !old.needs_restart(new) && BgpProto::iface_wants(old) == BgpProto::iface_wants(new)
}

fn family_config(cf: &ProtoConfig, afi: Afi) -> Option<(&Rc<ChannelConfig>, &Rc<BgpChannelConfig>)> {
    bgp_channels(cf).find(|(_, c)| c.afi == afi)
}

impl BgpProto {
    fn refresh_needs_restart(&self, ch: &Channel) -> bool {
        ch.state == ChState::Up && !self.route_refresh
    }

    fn can_keep_session(&self, core: &Core, new: &ProtoConfig, undo: SoftUndo<'_>) -> bool {
        let bound = if new.parent.is_some() {
            let Some(bound) = self.bind_child_config(new) else { return false };
            Some(bound)
        } else {
            None
        };
        let new = bound.as_ref().unwrap_or(new);
        let clusters = self.clusters_for(undo.protos, undo.router_id);
        self.session_compatible(core, new, &clusters) && self.supports_config(new)
    }

    fn session_compatible(&self, core: &Core, new: &ProtoConfig, clusters: &[u32]) -> bool {
        let conf = new.spec::<Rc<BgpConfig>>();
        let same_llgr = |c: &BgpChannelConfig| {
            self.channel_index(c.afi).is_none_or(|i| self.channels[i].conf.llgr_aware == c.llgr_aware)
        };
        // Cluster loops are discarded before the import table. A local replay
        // cannot supply paths discarded under a different set of clusters.
        same_session_options(&self.conf, conf)
            && (self.info.clusters.as_ref() == clusters || self.conn.is_none() && !self.is_restarting())
            && bgp_channels(new).all(|(_, c)| same_llgr(c))
            && self.has_allowed_ifaces(core, conf)
    }

    /// Switch to new options; `false` when a restart is needed
    /// (`bgp_reconfigure`). The documentation describes which changes force it.
    pub(crate) fn do_reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        if core.proto_router_id(new) != self.local_id || core.proto_hostname(new) != self.hostname {
            return false;
        }
        // Spawned instances follow their parent, but they have own neighbors.
        let bound = match new.parent {
            Some(_) => match self.bind_child_config(new) {
                Some(cf) => Some(Rc::new(cf)),
                None => return false,
            },
            None => None,
        };
        let new = bound.as_ref().unwrap_or(new);
        let conf = new.spec::<Rc<BgpConfig>>().clone();
        let old = self.conf.clone();
        let clusters = self.ignored_clusters(core);
        let is_same = self.session_compatible(core, new, &clusters) && self.reconfigure_keys(core, &conf);
        // All channels have to be configured even when a restart follows.
        if !(self.reconfigure_channels(core, new) & is_same) {
            return false;
        }

        (self.cf, self.conf) = (new.clone(), conf);
        if !self.supports_config(new) {
            return false;
        }
        if self.no_caps_since.is_some() && !Self::can_work_without_caps(new) {
            self.no_caps_since = None;
        }
        core.proto_setup_mpls_map(self.id, Rts::Bgp);
        if !self.start_state.is_preparing() {
            self.update_bfd(core);
        }
        self.listen_reload(core, &old);
        self.reconfigure_timers(core, &old);
        if self.refusal.is_final() {
            // Another option may help.
            self.refusal = Refusal::default();
            core.event_schedule(self.event);
        }
        let members = self.info.confed_members.clone();
        self.publish_session(core, clusters);
        let changed = |id: &u32| members.get(id) != self.info.confed_members.get(id);
        for c in self.channels.iter().filter(|c| c.active && c.afi.is_role_applicable()) {
            if c.otc_sources.borrow().iter().any(changed) {
                core.channel_request_feeding(c.id);
            }
        }
        self.ask_missed_neighbors(core);
        true
    }

    /// Existing connections must not use interfaces which were removed from the
    /// pattern.
    fn has_allowed_ifaces(&self, core: &Core, new: &BgpConfig) -> bool {
        let Some(patt) = &new.ipatt else { return true };
        let ifaces = Side::BOTH.iter().filter_map(|s| core.socks.get(self.conns[*s].sk?)?.par.iface.as_ref());
        self.is_dynamic() || ifaces.into_iter().all(|i| patt.matches(i, None))
    }
    /// Apply changes of options which are used just when timers are started.
    fn reconfigure_timers(&mut self, core: &mut Core, old: &BgpConfig) {
        if self.conf.dynamic_idle_time != old.dynamic_idle_time && self.conn.is_none() {
            self.start_idle_timer(core);
        }
        // A session whose neighbor was withdrawn may be not wanted any more.
        if self.is_released && self.conf.dynamic_release {
            core.proto_unspawn(self.id);
        }
    }

    fn reconfigure_channels(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let id = self.id;
        let mut same = true;
        for (cf, cc) in bgp_channels(new) {
            let mut ch = self.channel_index(cc.afi).map(|i| self.channels[i].id);
            let is_new = ch.is_none();
            same &= core.proto_configure_channel(self, id, &mut ch, Some(cf));
            if let Some(ch) = ch.filter(|_| is_new) {
                self.channels.push(BgpChannel::new(ch, cc));
            }
        }
        let mut mpls = core.protos[id].mpls_channel;
        same &= core.proto_configure_channel(self, id, &mut mpls, new.mpls_channel());
        let mut nbr = self.nbr_channel;
        same &= core.proto_configure_channel(self, id, &mut nbr, new.channel(NetType::Neighbor));
        self.nbr_channel = nbr;

        let is_removed = |c: &BgpChannel| family_config(new, c.afi).is_none();
        for c in self.channels.iter().filter(|c| is_removed(c)).map(|c| c.id).collect::<Vec<_>>() {
            let mut ch = Some(c);
            same &= core.proto_configure_channel(self, id, &mut ch, None);
            if ch.is_none() {
                self.channels.retain(|x| x.id != c);
            }
        }
        same
    }

    /// Switch a BGP channel to new options (`bgp_channel_reconfigure`).
    pub(crate) fn reconfigure_channel(
        &mut self,
        core: &mut Core,
        i: usize,
        cf: &Rc<ChannelConfig>,
        import_changed: &mut bool,
        export_changed: &mut bool,
    ) -> bool {
        let Some(new) = channel_conf(cf) else { return false };
        let c = &self.channels[i];
        let (old, ch) = (c.conf.clone(), &core.channels[c.id]);
        let refresh_needs_restart = self.refresh_needs_restart(ch);
        let is_time_ok = c.llgr_time == 0 || (new.min_llgr_time..=new.max_llgr_time).contains(&c.llgr_time);
        if needs_restart(&old, new, Some(ch), |a, b| b.is_bound_to(a.table.get())) || !is_time_ok {
            return false;
        }

        // The protocol itself sets these attributes, so an import table does not
        // help.
        if import_attributes_changed(&ch.cf, cf, Some(ch), &old, new) {
            if refresh_needs_restart {
                return false;
            }
            if ch.state == ChState::Up && ch.in_table.is_some() {
                self.request_refresh(core, i);
            }
            *import_changed = true;
        }
        *export_changed |= new.next_hop_self != old.next_hop_self
            || new.next_hop_keep != old.next_hop_keep
            || new.allow_uninstalled != old.allow_uninstalled
            || new.llnh_format != old.llnh_format
            || new.aigp != old.aigp
            || new.aigp_originate != old.aigp_originate
            || new.prefix_sid != old.prefix_sid;
        (self.channels[i].conf, self.channels[i].igp) = (new.clone(), new.vias());
        core.channel_set_needs_next_hop(self.channels[i].id, !new.allow_unresolved);
        core.channels[self.channels[i].id].rt.needs_installed = !new.allow_uninstalled;
        // A newly attached table does not cover paths received earlier.
        // Recover over the current session if possible, else start afresh.
        let c = &self.channels[i];
        let is_missing = c.is_prepared && new.import_table && core.channels[c.id].in_table.is_none();
        if is_missing && core.channel_begin_in_table(c.id) {
            if refresh_needs_restart {
                return false;
            }
            self.request_refresh(core, i);
            *import_changed = true;
        }
        if new.adv_interval != old.adv_interval {
            // What waits now does not know the new time.
            self.reset_advertising(core, i);
            self.schedule_update(core, i);
        }
        true
    }
}

fn undo_error(new: &ProtoConfig, channel: &str, reason: &str) -> String {
    format!(
        "{}.{channel}: Cannot preserve validation input for undo ({reason}), \
         use configure without soft (may refresh routes or restart the session)",
        new.name
    )
}

fn can_reuse_table(core: &Core, old: &TableConfig, new: &TableConfig) -> bool {
    core.tables.get(old.table.get()).is_some_and(|t| t.can_reconfigure(new))
}

// A gap matters when a dependency is added or automatic validation resumes.
// Return whether the old unicast policy needs input for undo.
fn check_missing_input(
    core: &Core,
    ch: &Channel,
    cf: &ChannelConfig,
    new: &ProtoConfig,
    ip: bool,
    timed: bool,
) -> Result<bool, String> {
    let old = ch.in_filter.rpki_sources();
    let next = cf.in_filter.rpki_sources();
    let added = || {
        next.iter()
            .any(|(n, need)| !old.iter().any(|(o, had)| can_reuse_table(core, o, n) && had.contains(*need)))
    };
    let removed = || {
        old.iter()
            .any(|(o, had)| !next.iter().any(|(n, need)| can_reuse_table(core, o, n) && need.contains(*had)))
    };
    if !next.is_empty()
        && (ch.in_table.is_none() || old.is_empty() || ip && ((!ch.rpki_reload && cf.rpki_reload) || added()))
    {
        return Err(format!(
            "{}.{}: Incomplete import table for validation, use configure without soft",
            new.name, ch.name
        ));
    }
    let validates = timed && ip && !old.is_empty();
    if validates && (ch.in_table.is_none() || (ch.rpki_reload && !cf.rpki_reload) || removed()) {
        return Err(undo_error(new, &ch.name, "incomplete import table"));
    }
    Ok(validates)
}

fn channel_may_restart(
    core: &Core,
    before: &ChannelConfig,
    cf: &ChannelConfig,
    ch: Option<&Channel>,
) -> bool {
    let Some(old) = &before.table else { return true };
    let mode = ch.map_or(before.ra_mode, |c| c.ra_mode);
    if !cf.can_reuse_binding(before, mode, |new| can_reuse_table(core, old, new)) {
        return true;
    }
    // A new stop action can interrupt input for another family during the
    // timeout. Its actual trigger depends on occupancy after revalidation.
    let stops = |l: Limit| matches!(l.action, LimitAction::Restart | LimitAction::Disable);
    let stricter = |a: Limit, b: Limit| stops(b) && (!stops(a) || b.limit < a.limit);
    let rx = stricter(before.rx_limit, cf.rx_limit);
    let import = stricter(before.in_limit, cf.in_limit);
    if cf.net_type == NetType::Mpls {
        // The auxiliary channel exports nothing. Check the input already
        // counted against the new limits when the configuration takes effect.
        return ch.is_some_and(|c| {
            c.is_active()
                && (rx && c.receive_limit_count(core) > cf.rx_limit.limit
                    || import && c.stats.imp_routes > cf.in_limit.limit)
        });
    }
    // BGP filters new exports before counting them. A soft change may
    // retain earlier exports, which are checked against the new limit.
    let export_risk = !matches!(cf.out_filter, FilterRef::Reject)
        || ch.map_or_else(
            || !matches!(before.out_filter, FilterRef::Reject),
            |ch| ch.stats.exp_routes > cf.out_limit.limit,
        );
    rx || import || (export_risk && stricter(before.out_limit, cf.out_limit))
}

fn needs_restart(
    old: &BgpChannelConfig,
    new: &BgpChannelConfig,
    ch: Option<&Channel>,
    tables_match: impl Fn(&TableConfig, &TableConfig) -> bool,
) -> bool {
    let same = |a: &[Rc<TableConfig>], b: &[Rc<TableConfig>]| {
        a.len() == b.len() && a.iter().zip(b).all(|(o, n)| tables_match(o, n))
    };
    new.secondary != old.secondary
        || new.validate != old.validate
        || (new.mandatory && !old.mandatory && ch.is_some_and(|c| c.state != ChState::Up))
        || new.gr_able != old.gr_able
        || new.llgr_able != old.llgr_able
        || new.llgr_time != old.llgr_time
        || new.ext_next_hop != old.ext_next_hop
        || new.add_path != old.add_path
        || new.multiple_labels != old.multiple_labels
        || new.import_table != old.import_table
            && !(new.has_automatic_import_table() && old.has_automatic_import_table())
        || new.export_table != old.export_table
        // Too complex to be updated.
        || new.next_hop_addr != old.next_hop_addr
        || !same(&old.igp_tables.ip4, &new.igp_tables.ip4)
        || !same(&old.igp_tables.ip6, &new.igp_tables.ip6)
        || !same(old.base_table.as_slice(), new.base_table.as_slice())
}
/// Have options changed which decide about attributes of received routes?
fn import_attributes_changed(
    before: &ChannelConfig,
    cf: &ChannelConfig,
    ch: Option<&Channel>,
    old: &BgpChannelConfig,
    new: &BgpChannelConfig,
) -> bool {
    // Core has already assigned the new preference when it calls the BGP hook.
    before.preference != cf.preference
        || ch.is_some_and(|c| c.preference != cf.preference)
        || new.gw_mode != old.gw_mode
        || new.next_hop_prefer != old.next_hop_prefer
        || new.ignore_otc != old.ignore_otc
        || new.aigp != old.aigp
        || new.prefix_sid != old.prefix_sid
        || new.cost != old.cost
}
