//! Established sessions: negotiated properties of channels, their preparation for
//! routes, and announcements of sessions to other protocols.

use crate::af::{Afi, AFI_L2VPN};
use crate::caps::{ra_mode, AfCaps, GRF_FORWARDING, GRF_RESTART};
use crate::error::LastError;
use crate::proto::*;
use bird_core::bgpwatch::{BgpDownReason, BgpSession, BgpSessionChannel};
use bird_core::prelude::*;
use bird_core::table::FlowValidation;

impl BgpProto {
    /// `bgp_conn_enter_established_state`
    pub(crate) fn enter_established(&mut self, core: &mut Core, side: Side) {
        trace!(core, self.id, D_EVENTS, "BGP session established");
        self.last_established = core.now();
        self.stats.established_transitions += 1;

        if let Some(s) = self.conns[side].sk.and_then(|sk| core.socks.get_mut(sk)) {
            s.par.fast_rx = false;
            // Not known before for a multihop session.
            if self.local_ip.is_zero() {
                self.local_ip = s.par.saddr;
            }
        }
        if self.remote_as == 0 {
            self.remote_as = self.conns[side].received_as;
        }
        // The address might have been missing at the start.
        if self.link_addr.is_zero() {
            self.update_link_addr();
        }

        self.conn = Some(side);
        self.last_error = LastError::None;
        self.refusal.attempts = 0;
        let c = &self.conns[side];
        self.as4_session = c.as4_session;
        self.route_refresh = c.remote_caps.route_refresh;
        self.enhanced_refresh = c.local_caps.enhanced_refresh && c.remote_caps.enhanced_refresh;
        core.timer_stop(self.gr_timer);
        core.timer_stop(self.idle_timer);

        (self.gr_ready, self.llgr_ready) = (false, false);
        for i in 0..self.channels.len() {
            self.negotiate_channel(core, side, i);
        }
        if self.conf.disable_rx {
            self.set_receiving(core, side, false);
            core.timer_stop(self.conns[side].timers.hold);
        }
        self.set_state(core, side, ConnState::Established);

        // Routes may be imported before the hook `channel_start` is called.
        for i in 0..self.channels.len() {
            if self.channels[i].active {
                self.prepare_channel(core, i);
            }
        }
        core.proto_notify_state(self.id, PState::Up);
        self.publish_info(core);
        self.is_announced = true;
        self.announce_session(core, true);
    }

    /// Set properties of a channel according to capabilities of both sides.
    fn negotiate_channel(&mut self, core: &mut Core, side: Side, i: usize) {
        let conn = &self.conns[side];
        let (local, remote) = (&conn.local_caps, &conn.remote_caps);
        let c = &mut self.channels[i];
        let (loc, rem) = (local.family(c.afi), remote.family(c.afi));
        let cf = &c.conf;

        c.active = loc.ready && rem.ready;
        c.pending = ChanPending::empty();
        c.input_refresh = None;
        c.refill_after = false;
        c.refill_warned = false;
        (c.feed_state, c.load_state) = (FeedState::None, FeedState::None);
        if remote.gr_aware {
            // It implies that the neighbor will send End-of-RIB.
            c.load_state = FeedState::Loading;
        }
        // IPv4 transport of IPv6 routes uses a local mapping option, outside RFC 8950.
        c.ext_next_hop = (c.afi.is_ipv6() && cf.ext_next_hop) || loc.ext_next_hop_with(&rem);
        let add_path_rx = loc.add_path.rx && rem.add_path.tx;
        let same_encoding = add_path_rx == c.add_path_rx;
        c.add_path_rx = add_path_rx;
        c.add_path_tx = loc.add_path.tx && rem.add_path.rx;
        let old_labels = c.labels.rx;
        c.labels = LabelStacks::new(cf.multiple_labels, loc.labels, rem.labels);

        // Can we handle a restart of the neighbor?
        let gr_ready = c.active && local.gr_aware && rem.gr_able;
        let previously_listed = std::mem::replace(&mut c.gr_listed, gr_ready);
        c.llgr_time = 0;
        if c.active && local.llgr_aware && cf.llgr_aware && rem.llgr_able && rem.llgr_time != 0 {
            c.llgr_time = rem.llgr_time.max(cf.min_llgr_time).min(cf.max_llgr_time);
        }
        // Without any time it is not used, RFC 9494 4.2.
        let llgr_ready = c.llgr_time > 0;
        c.gr_ready = gr_ready || llgr_ready;
        c.is_overdue = false;
        self.gr_ready |= c.gr_ready;
        self.llgr_ready |= llgr_ready;

        // Can the neighbor handle ours? Not if it has restarted too.
        let handles_ours = remote.gr_aware && remote.gr_flags & GRF_RESTART == 0;
        let (is_active, id) = (c.active, c.id);
        let recovering = core.protos[self.id].gr_recovery;
        if recovering && (!is_active || !handles_ours) {
            core.channel_graceful_restart_unlock(id);
        }
        let ch = &mut core.channels[id];
        // An inactive family never opens or flushes. Recompute the export
        // gate on each session, including a return after a local disable.
        ch.gr_wait = recovering && is_active && loc.gr_able && handles_ours;
        ch.disabled = !is_active;
        ch.reloadable = self.route_refresh || cf.import_table || ch.in_table.is_some();
        ch.ra_mode = ra_mode(c.add_path_tx, cf.secondary);

        // Withdrawals must still be able to identify the retained paths.
        let kept = |able: bool, flags: u8| is_active && same_encoding && able && flags & GRF_FORWARDING != 0;
        let AfCaps { gr_able, gr_flags, llgr_able, llgr_flags, .. } = rem;
        let regular = kept(gr_able, gr_flags);
        let long_lived = kept(llgr_able, llgr_flags);
        c.llgr_pending &= llgr_ready && long_lived;
        match c.gr_active {
            GrActive::Regular if !regular => self.restart_done(core, i),
            GrActive::LongLived if !long_lived || (previously_listed || gr_able) && !regular => {
                self.restart_done(core, i)
            }
            GrActive::None => {}
            _ => {
                let max = c.labels.rx;
                if max < old_labels && c.desc.is_labelled() {
                    core.rt_discard_stale(id, |raw, _| {
                        raw.attrs
                            .eattrs
                            .get_data(crate::attrs::EA_LABEL_STACK)
                            .is_some_and(|b| b.len() / 4 > max)
                    });
                }
                self.limit_stale(core, i);
            }
        }
    }

    /// Get a channel ready for routes of the new session (`bgp_channel_start`).
    fn prepare_channel(&mut self, core: &mut Core, i: usize) {
        if !self.channels[i].is_prepared {
            self.lock_tables(core, i);
        }
        let c = &self.channels[i];
        let ch = &mut core.channels[c.id];
        if ch.in_table.is_some() {
            // An initial feed without GR has no missing history if the
            // table has been attached since before the first UPDATE.
            ch.input_state =
                if c.load_state == FeedState::Loading { InputState::Filling } else { InputState::Complete };
        }
        let (next_hop, link) = self.find_next_hop(core, i);
        let name = &core.protos[self.id].name;
        if next_hop.is_zero() {
            log_warn!("{name}: Missing next hop address");
        } else if next_hop.is_ip6() && self.neigh.is_some() && link.is_zero() {
            log_warn!("{name}: Missing link-local address");
        }
        let c = &mut self.channels[i];
        c.link_addr = link;
        c.update_next_hop_subnet(self.neigh.as_deref());
        // It is in the other field already.
        c.next_hop_addr = if next_hop.is_link_local() { IpAddr::NONE } else { next_hop };
    }
    fn lock_tables(&mut self, core: &mut Core, i: usize) {
        let (long_lived, refresh) = (self.stale_timer(core, i, false), self.stale_timer(core, i, true));
        self.begin_validation(core, i);
        let c = &mut self.channels[i];
        c.is_prepared = true;
        (c.stale_timer, c.refresh_timer) = (long_lived, refresh);
        c.other_tables().for_each(|t| core.rt_lock_table(t));
        if c.conf.import_table {
            core.channel_setup_in_table(c.id);
        }
        if c.conf.export_table {
            core.channel_setup_out_table(c.id);
        }
    }
    /// Received routes are used just when their next hop is resolvable, and flowspec routes are to
    /// be compared with unicast ones, also after changes of them.
    pub(crate) fn begin_validation(&self, core: &mut Core, i: usize) {
        let c = &self.channels[i];
        core.channel_set_needs_next_hop(c.id, !c.conf.allow_unresolved);
        core.channels[c.id].rt.needs_installed = !c.conf.allow_uninstalled;
        if let Some(base_table) = c.base_table.filter(|_| c.conf.validate) {
            let ch = &mut core.channels[c.id];
            ch.rt.flow_validation = Some(FlowValidation { base_table, interior: self.is_interior });
            let table = ch.table;
            core.rt_flowspec_link(base_table, table);
        }
    }
    /// Nothing is sent any more (`bgp_channel_shutdown`).
    pub(crate) fn close_channel(&mut self, core: &mut Core, i: usize) {
        let c = &mut self.channels[i];
        (c.next_hop_addr, c.link_addr) = (IpAddr::NONE, IpAddr::NONE);
        c.next_hop_ifa = None;
        c.pending = ChanPending::empty();
        c.input_refresh = None;
        c.refill_after = false;
        c.tx.clear();
        c.origins.clear();
        core.timer_stop(c.stale_timer);
        core.timer_stop(c.refresh_timer);
        self.reset_advertising(core, i);
    }
    /// The channel is down (`bgp_channel_cleanup`).
    pub(crate) fn release_channel(&mut self, core: &mut Core, i: usize) {
        let c = &mut self.channels[i];
        if !std::mem::take(&mut c.is_prepared) {
            return;
        }
        let ch = &mut core.channels[c.id];
        if let Some(v) = ch.rt.flow_validation.take() {
            let table = ch.table;
            core.rt_flowspec_unlink(v.base_table, table);
        }
        c.other_tables().for_each(|t| core.rt_unlock_table(t));
        *c = BgpChannel::new(c.id, &c.conf);
    }

    /// Local addresses to be used as next hops: any one, and a link-local one for
    /// direct sessions.
    fn find_next_hop(&self, core: &mut Core, i: usize) -> (IpAddr, IpAddr) {
        let (c, src) = (&self.channels[i], self.local_ip);
        let mut addr = c.conf.next_hop_addr;
        // The source address is the first choice, then the preferred ones of the
        // interface.
        let fits = c.ext_next_hop
            || (c.afi.is_ipv4() && src.is_ip4())
            || (c.afi.is_ipv6() && src.is_ip6())
            || c.afi.afi() == AFI_L2VPN;
        if addr.is_zero() && fits {
            addr = src;
        }
        if addr.is_zero() {
            let neigh = self.neigh.clone().or_else(|| core.neigh_find(self.id, src, None, NeighFlags::empty()));
            if let Some(iface) = neigh.and_then(|n| n.iface()) {
                let preferred = if c.afi.is_ipv4() { &iface.addr4 } else { &iface.addr6 };
                addr = preferred.borrow().as_ref().map_or(IpAddr::NONE, |a| a.ip);
            }
        }
        // The network has IPv4 only, RFC 4659 3.2.1.2.
        if addr.is_zero() && c.afi == Afi::VPN6_MPLS {
            addr = src;
        }
        let is_link_used = !addr.is_zero() && addr.is_ip6() && self.neigh.is_some();
        (addr, if is_link_used { self.link_addr } else { IpAddr::NONE })
    }

    /// The session is not established any more. To be called before its routes are
    /// flushed or become stale.
    pub(crate) fn end_session(&mut self, core: &mut Core, reason: BgpDownReason) {
        if std::mem::take(&mut self.is_announced) {
            core.bgp_session_down(self.id, reason);
        }
    }
    /// Tell others about the session, if there is one.
    pub(crate) fn announce_session(&self, core: &mut Core, is_new: bool) {
        let Some(side) = self.conn.filter(|_| self.is_announced) else { return };
        let conn = &self.conns[side];
        let (Some(sent), Some(received)) = (&conn.local_open, &conn.remote_open) else { return };
        let channel = |c: &BgpChannel| {
            let ch = &core.channels[c.id];
            BgpSessionChannel {
                channel: c.id,
                name: ch.name.as_str().into(),
                afi: c.afi.0,
                net_type: ch.net_type,
                table: ch.table,
                in_table: ch.in_table,
                out_table: ch.out_table,
                add_path_rx: c.add_path_rx,
                add_path_tx: c.add_path_tx,
                ext_next_hop: c.ext_next_hop,
            }
        };
        let p = &core.protos[self.id];
        let session = BgpSession {
            proto: self.id,
            name: p.name.clone(),
            peer: self.peer(core, side),
            vrf: p.vrf.as_ref().map(|v| v.name.as_str().into()),
            sent_open: sent.clone(),
            received_open: received.clone(),
            channels: self.channels.iter().filter(|c| c.active).map(channel).collect(),
            is_new,
        };
        core.bgp_session_up(session);
    }
}
