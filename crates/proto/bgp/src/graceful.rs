//! Graceful restart of the neighbor, both the regular one (RFC 4724) and the
//! long-lived one (RFC 9494), and refresh of routes (RFC 2918, RFC 7313).
//!
//! Routes of a restarted neighbor stay in tables, marked as stale, until it
//! announces them again and sends End-of-RIB, or until a timeout.

use crate::af::Afi;
use crate::caps::GRF_RESTART;
use crate::error::{CEASE_COLLISION, ERR_CEASE};
use crate::fsm::{start_exact, Cease};
use crate::proto::*;
use bird_core::bgpwatch::BgpDownReason;
use bird_core::log::Level;
use bird_core::prelude::*;
use std::collections::HashSet;

/// Default time for End-of-RIB after the end of a session in seconds, RFC 8538 4.1.
const STALE_TIME: u32 = 180;
/// The same for a neighbor which says that it has restarted. It waits for routes of all its
/// neighbors before it announces its own (RFC 4724 4.1), in BIRD for up to 240 s.
const RESTARTED_STALE_TIME: u32 = 360;

/// Neighbors which have had a session since the start of the daemon.
#[derive(Default)]
struct KnownNeighbors(HashSet<NeighborKey>);
/// Address and port of the neighbor, our configured address, and an interface: a link-local
/// address belongs to one, others to a VRF. There may be several sessions with one neighbor.
type NeighborKey = (IpAddr, u16, IpAddr, u32);

impl BgpProto {
    fn neighbor_key(&self, core: &Core) -> NeighborKey {
        let place = match self.remote_ip.is_link_local() {
            true => self.conf.iface.clone(),
            false => core.protos[self.id].vrf.clone(),
        };
        (self.remote_ip, self.conf.remote_port, self.conf.local_ip, place.map_or(0, |i| i.index.get()))
    }
    /// All routes which the neighbor may have from us were announced by this daemon, which has
    /// not stopped forwarding since then. Before the first session, they may be from a previous
    /// one, whose state is gone. This outlives the instance, which may be replaced.
    pub(crate) fn is_known_neighbor(&self, core: &mut Core) -> bool {
        let key = self.neighbor_key(core);
        core.shared_state::<KnownNeighbors>().0.contains(&key)
    }
    pub(crate) fn remember_neighbor(&self, core: &mut Core) {
        let key = self.neighbor_key(core);
        core.shared_state::<KnownNeighbors>().0.insert(key);
    }

    /// Does any channel keep routes of a restarted neighbor?
    pub(crate) fn is_restarting(&self) -> bool {
        self.channels.iter().any(|c| c.gr_active != GrActive::None)
    }

    /// The neighbor restarts gracefully: its session is over, but routes stay for
    /// a while. The protocol goes back to the state `Start`, the connection is up
    /// to the caller (`bgp_handle_graceful_restart`).
    pub(crate) fn begin_restart(&mut self, core: &mut Core, reason: BgpDownReason) {
        let pending = if self.is_restarting() { " - already pending" } else { "" };
        trace!(core, self.id, D_EVENTS, "Neighbor graceful restart detected{pending}");
        // The neighbor has given up one of two connections, and has not restarted again.
        let is_collision = matches!(&reason, BgpDownReason::Received(n)
            if (n.code, n.subcode) == (ERR_CEASE, CEASE_COLLISION));
        self.end_session(core, reason);

        let is_notification_kept =
            is_collision || self.conn.is_some_and(|side| self.has_notification_restart(side));
        let remote = self.conn.map(|side| &self.conns[side].remote_caps);
        for c in self.channels.iter_mut().filter(|c| c.active) {
            let t = core.channels[c.id].table;
            let is_kept = c.gr_ready && !std::mem::take(&mut c.is_overdue);
            // Those which are stale since a previous restart are removed by RFC 4724 4.2, but
            // not when RFC 8538 (4.1) or RFC 9494 (4.2) is used.
            let is_old_kept = is_notification_kept || c.llgr_time > 0;
            if !(is_kept && is_old_kept && c.gr_active == GrActive::Regular) {
                core.timer_stop(c.refresh_timer);
            }
            if !is_kept || c.gr_active == GrActive::Regular && !is_old_kept {
                // Nothing else than a flush of routes which are not fresh.
                if !is_kept {
                    core.rt_refresh_begin(t, c.id);
                }
                core.rt_refresh_end(t, c.id);
            }
            if is_kept {
                core.rt_refresh_begin(t, c.id);
                // The restart time is for the listed families only, RFC 9494 4.2.
                if c.gr_active != GrActive::LongLived && remote.is_some_and(|r| r.family(c.afi).gr_able) {
                    c.gr_active = GrActive::Regular;
                } else {
                    begin_long_lived(core, c);
                }
            } else {
                c.gr_active = GrActive::None;
                core.timer_stop(c.stale_timer);
            }
            c.tx.clear();
            c.origins.clear();
            c.pending = ChanPending::empty();
        }
        if !self.is_restarting() {
            // The caller stops the protocol, as after any other end of a session.
            return;
        }

        let cf = &self.conf;
        let time = self.established().map_or(0, |c| c.remote_caps.gr_time.into());
        let time = time.max(cf.min_gr_time).min(cf.max_gr_time);
        core.proto_notify_state(self.id, PState::Start);
        if self.channels.iter().any(|c| c.gr_active == GrActive::Regular) {
            core.timer_start(self.gr_timer, Btime::secs(time.into()));
        }
    }

    /// The restart is finished, successfully or not; routes which were not
    /// announced again are removed (`bgp_graceful_restart_done`).
    pub(crate) fn restart_done(&mut self, core: &mut Core, i: usize) {
        self.channels[i].gr_active = GrActive::None;
        if !self.is_restarting() {
            trace!(core, self.id, D_EVENTS, "Neighbor graceful restart done");
            core.timer_stop(self.gr_timer);
            if self.is_released && self.conn.is_none() {
                core.proto_unspawn(self.id);
            }
        }
        let c = &self.channels[i];
        core.timer_stop(c.stale_timer);
        core.timer_stop(c.refresh_timer);
        core.rt_refresh_end(core.channels[c.id].table, c.id);
    }

    /// The neighbor has not come back in time (`bgp_graceful_restart_timeout`). In a dynamic
    /// instance after our own restart, the same is true for all neighbors which have no session.
    pub(crate) fn restart_timeout(&mut self, core: &mut Core) {
        if self.is_dynamic() {
            if !core.protos[self.id].gr_recovery {
                return;
            }
            trace!(core, self.id, D_EVENTS, "Not waiting for other neighbors after the restart");
            return self.channels.iter().for_each(|c| core.channel_graceful_restart_unlock(c.id));
        }
        trace!(core, self.id, D_EVENTS, "Neighbor graceful restart timeout");
        if !self.llgr_ready {
            return self.stop(core, Cease::PLAIN);
        }
        for i in 0..self.channels.len() {
            let c = &mut self.channels[i];
            // Others are flushed already, or they wait since the last restart.
            if c.gr_active != GrActive::Regular {
                continue;
            }
            if c.llgr_time == 0 {
                self.restart_done(core, i);
                continue;
            }
            begin_long_lived(core, c);
        }
    }

    /// Timer of a channel for the end of a long-lived restart or for the limit of
    /// a refresh.
    pub(crate) fn stale_timer(&self, core: &mut Core, i: usize, is_limit: bool) -> TimerId {
        let afi = self.channels[i].afi;
        let hook = proto_hook(self.id, move |p: &mut BgpProto, core| {
            let Some(i) = p.channel_index(afi) else { return };
            if is_limit {
                p.stale_limit(core, i);
            } else {
                trace!(core, p.id, D_EVENTS, "Long-lived stale timeout");
                p.channels[i].is_overdue = p.conn.is_some();
                p.restart_done(core, i);
            }
        });
        core.timer_new(Owner::Proto(self.id), Btime::ZERO, Btime::ZERO, hook)
    }
    /// The neighbor should announce everything soon. Old routes must not stay for
    /// ever when it does not finish that.
    ///
    /// After a restart, RFC 8538 4.1 wants a limit. A neighbor which restarts again and again
    /// does not extend it. The long-lived restart has one of its own, and there is none for a
    /// refresh, as a whole table may take long and RFC 7313 4 does not ask for it.
    pub(crate) fn limit_stale(&self, core: &mut Core, i: usize) {
        let c = &self.channels[i];
        let is_regular = c.gr_active == GrActive::Regular;
        if !(is_regular && core.timer_active(c.refresh_timer)) {
            let has_restarted = self.established().is_some_and(|c| c.remote_caps.gr_flags & GRF_RESTART != 0);
            let default = match (is_regular, has_restarted) {
                (false, _) => 0,
                (true, false) => STALE_TIME,
                (true, true) => RESTARTED_STALE_TIME,
            };
            start_exact(core, c.refresh_timer, self.conf.stale_time.unwrap_or(default));
        }
    }
    fn stale_limit(&mut self, core: &mut Core, i: usize) {
        let c = &mut self.channels[i];
        let (name, channel) = (&core.protos[self.id].name, &core.channels[c.id].name);
        let mark = if c.load_state == FeedState::Refreshing { "END-OF-RR" } else { "END-OF-RIB" };
        if c.gr_active == GrActive::Regular && c.llgr_time > 0 && self.conf.stale_time.is_none() {
            log_warn!("{name}.{channel}: No {mark} received in time, stale routes are long-lived now");
            return begin_long_lived(core, c);
        }
        log_warn!("{name}.{channel}: No {mark} received in time, removing stale routes");
        if c.gr_active != GrActive::None {
            self.restart_done(core, i);
        } else if c.load_state == FeedState::Refreshing {
            self.finish_refresh(core, i);
        }
    }

    /// End-of-RIB was received for an address family (`bgp_rx_end_mark`).
    pub(crate) fn rx_end_of_rib(&mut self, core: &mut Core, afi: Afi) {
        core.rte_updates_done();
        trace!(core, self.id, D_PACKETS, "Got END-OF-RIB");
        let Some(i) = self.active_channel(afi) else {
            self.report_unexpected(afi);
            return;
        };
        let c = &mut self.channels[i];
        if c.load_state == FeedState::Loading {
            c.load_state = FeedState::None;
        }
        c.is_overdue = false;
        core.channel_graceful_restart_unlock(c.id);
        if c.gr_active != GrActive::None {
            self.restart_done(core, i);
        }
    }

    /// The neighbor begins to announce all routes again (`bgp_refresh_begin`). The
    /// load state ensures that this does not overlap with a graceful restart.
    pub(crate) fn refresh_begin(&mut self, core: &mut Core, i: usize) {
        let c = &mut self.channels[i];
        if c.load_state == FeedState::Loading {
            let text = format_args!("BEGIN-OF-RR received before END-OF-RIB, ignoring");
            self.info.report(Level::Warn, text);
            return;
        }
        c.load_state = FeedState::Refreshing;
        // It would confirm routes which the neighbor may not announce again.
        core.channel_abort_reload(c.id);
        let ch = &core.channels[c.id];
        let (table, in_table) = (ch.table, ch.in_table);
        core.damping_refresh(c.id);
        core.rt_refresh_begin(table, c.id);
        if let Some(t) = in_table {
            core.rt_refresh_begin(t, c.id);
        }
        self.limit_stale(core, i);
    }
    /// `bgp_refresh_end`
    pub(crate) fn refresh_end(&mut self, core: &mut Core, i: usize) {
        if self.channels[i].load_state != FeedState::Refreshing {
            let text = format_args!("END-OF-RR received without prior BEGIN-OF-RR, ignoring");
            self.info.report(Level::Warn, text);
            return;
        }
        self.finish_refresh(core, i);
    }
    fn finish_refresh(&mut self, core: &mut Core, i: usize) {
        let c = &mut self.channels[i];
        c.load_state = FeedState::None;
        core.timer_stop(c.refresh_timer);
        let ch = &core.channels[c.id];
        let (table, in_table) = (ch.table, ch.in_table);
        core.rt_refresh_end(table, c.id);
        if let Some(t) = in_table {
            core.rt_prune_sync(t, false);
        }
        if std::mem::take(&mut c.postponed_reload) {
            trace!(core, self.id, D_EVENTS, "Reload resumed (route refresh completed)");
            core.channel_schedule_reload(c.id);
        }
    }

    /// Import all routes again, from the import table or from the neighbor
    /// (`bgp_reload_routes`).
    pub(crate) fn reload_channel(&mut self, core: &mut Core, i: usize) {
        if core.channels[self.channels[i].id].in_table.is_none() {
            return self.request_refresh(core, i);
        }
        // Known routes come from the table. When the neighbor marks the begin of its
        // announcements, they are examined again then.
        if core.channel_lacks_routes(self.channels[i].id) {
            self.request_refresh(core, i);
        }
        let c = &mut self.channels[i];
        if c.load_state == FeedState::Refreshing {
            trace!(core, self.id, D_EVENTS, "Reload postponed (route refresh in progress)");
            c.postponed_reload = true;
        } else {
            core.channel_schedule_reload(c.id);
        }
    }
    /// Ask the neighbor for all its routes.
    pub(crate) fn request_refresh(&mut self, core: &mut Core, i: usize) {
        if self.conn.is_some() && self.route_refresh {
            core.damping_refresh(self.channels[i].id);
            self.schedule_channel(core, i, ChanPending::ROUTE_REFRESH);
        }
    }

    /// `bgp_feed_begin`
    pub(crate) fn begin_feed(&mut self, core: &mut Core, i: usize, initial: bool) {
        if self.conn.is_none() {
            return;
        }
        let c = &mut self.channels[i];
        if initial {
            if self.conf.gr_mode.is_on() {
                c.feed_state = FeedState::Loading;
            }
        } else if self.enhanced_refresh && !matches!(c.feed_state, FeedState::Loading | FeedState::Loaded) {
            // BoRR must not be sent before End-of-RIB.
            c.feed_state = FeedState::Refreshing;
            self.schedule_channel(core, i, ChanPending::BEGIN_REFRESH);
        }
    }
    /// All routes are in the queue, an end mark comes after them
    /// (`bgp_feed_end`).
    pub(crate) fn end_feed(&mut self, core: &mut Core, i: usize) {
        let c = &mut self.channels[i];
        c.feed_state = match c.feed_state {
            FeedState::Loading => FeedState::Loaded,
            FeedState::Refreshing => FeedState::Refreshed,
            // Without marks there is nothing to do.
            _ => return,
        };
        self.schedule_channel(core, i, ChanPending::UPDATE);
    }
}

/// Stale routes are the last choice from now on (RFC 9494 4.2). The time for which they stay
/// is not extended by another restart.
fn begin_long_lived(core: &mut Core, c: &mut BgpChannel) {
    if std::mem::replace(&mut c.gr_active, GrActive::LongLived) != GrActive::LongLived {
        start_exact(core, c.stale_timer, c.llgr_time);
    }
    core.rt_modify_stale(core.channels[c.id].table, c.id);
}
