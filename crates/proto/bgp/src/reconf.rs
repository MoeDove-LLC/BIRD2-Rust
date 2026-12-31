//! Changes of the configuration of a running instance.

use crate::config::{bgp_channels, channel_conf, BgpChannelConfig, BgpConfig};
use crate::proto::*;
use bird_core::prelude::*;

impl BgpProto {
    pub(crate) fn check_soft_import(&self, core: &Core, new: &ProtoConfig) -> Result<(), String> {
        for (cf, bgp) in bgp_channels(new) {
            let Some(i) = self.channel_index(bgp.afi) else { continue };
            let ch = &core.channels[self.channels[i].id];
            if ch.is_active()
                && !ch.disabled
                && !cf.in_filter.roa_tables().is_empty()
                && (ch.in_table.is_none() || ch.input_state.has_gap() && ch.in_filter.roa_tables().is_empty())
            {
                return Err(format!(
                    "{}.{}: Incomplete import table for validation, use configure without soft",
                    new.name, ch.name
                ));
            }
        }
        Ok(())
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
        // The option of the session or that of a channel
        let same_llgr = |c: &BgpChannelConfig| {
            self.channel_index(c.afi).is_none_or(|i| self.channels[i].conf.llgr_aware == c.llgr_aware)
        };
        // Cluster loops are discarded before the import table. A different
        // set can both invalidate retained routes and admit previously ignored
        // ones. A local replay alone cannot recover the latter.
        let clusters = self.ignored_clusters(core);
        let is_same = !old.needs_restart(&conf)
            && (self.info.clusters == clusters || self.conn.is_none() && !self.is_restarting())
            && bgp_channels(new).all(|(_, c)| same_llgr(c))
            && BgpProto::iface_wants(&old) == BgpProto::iface_wants(&conf)
            && self.has_allowed_ifaces(core, &conf)
            && self.reconfigure_keys(core, &conf);
        // All channels have to be configured even when a restart follows.
        if !(self.reconfigure_channels(core, new) & is_same) {
            return false;
        }

        (self.cf, self.conf) = (new.clone(), conf);
        for side in Side::BOTH {
            let is_negotiated =
                matches!(self.conns[side].state, ConnState::OpenConfirm | ConnState::Established);
            if is_negotiated && self.conns[side].local_caps.announced && !self.check_capabilities(side) {
                return false;
            }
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

        let is_removed = |c: &BgpChannel| !bgp_channels(new).any(|(_, cc)| cc.afi == c.afi);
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
        let is_up = ch.state == ChState::Up;
        let is_time_ok = c.llgr_time == 0 || (new.min_llgr_time..=new.max_llgr_time).contains(&c.llgr_time);
        if needs_restart(&old, new) || !is_time_ok || (new.mandatory && !old.mandatory && !is_up) {
            return false;
        }

        // The protocol itself sets these attributes, so an import table does not
        // help.
        let has_other_preference = ch.preference != cf.preference || ch.cf.preference != cf.preference;
        if has_other_attributes(&old, new) || has_other_preference {
            if is_up && !self.route_refresh {
                return false;
            }
            if is_up && ch.in_table.is_some() {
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
            if is_up && !self.route_refresh {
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

fn needs_restart(old: &BgpChannelConfig, new: &BgpChannelConfig) -> bool {
    let table = |t: &Option<Rc<TableConfig>>| t.as_ref().map(|t| t.table.get());
    new.secondary != old.secondary
        || new.validate != old.validate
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
        || new.igp_tables.vias(false) != old.igp_tables.vias(false)
        || table(&new.base_table) != table(&old.base_table)
}
/// Have options changed which decide about attributes of received routes?
fn has_other_attributes(old: &BgpChannelConfig, new: &BgpChannelConfig) -> bool {
    new.gw_mode != old.gw_mode
        || new.next_hop_prefer != old.next_hop_prefer
        || new.ignore_otc != old.ignore_otc
        || new.aigp != old.aigp
        || new.prefix_sid != old.prefix_sid
        || new.cost != old.cost
}
