//! Revalidate routes when a table used by roa_check or aspa_check changes.

use super::state::channel_trace;
use super::*;
use crate::evloop::{Owner, TimerId};
use crate::filter::RpkiChecks;
use crate::log_warn;
use crate::proto::ProtoClassId;
use crate::table::SubscriptionId;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Direction {
    Import,
    Export,
}
use Direction::{Export, Import};

struct Subscription {
    table: TableId,
    id: SubscriptionId,
    checks: RpkiChecks,
    pending: bool,
}

#[derive(Default)]
pub(crate) struct Subscriptions {
    tables: Vec<Subscription>,
    /// Time the last automatic pass was requested, not the last table change.
    last: Btime,
    timer: Option<TimerId>,
}

impl Subscriptions {
    fn pending(&self) -> bool {
        self.tables.iter().any(|s| s.pending)
    }
}

impl Core {
    /// Keep subscriptions to any tables still in use. Newly subscribed
    /// directions must check routes received before the subscription.
    pub(super) fn channel_roa_subscribe(&mut self, ch: ChannelId) -> (bool, bool) {
        (self.channel_roa_update(ch, Import), self.channel_roa_update(ch, Export))
    }

    fn channel_roa_update(&mut self, ch: ChannelId, dir: Direction) -> bool {
        let c = &self.channels[ch];
        if dir == Export && c.state != ChState::Up {
            self.channel_roa_stop_export(ch);
            return false;
        }
        let p = &self.protos[c.proto];
        let filter = if dir == Import { &c.in_filter } else { &c.out_filter };
        let mut tables = filter.rpki_sources();
        let possible = match (p.class.id, dir) {
            (ProtoClassId::Bgp, Import) => c.can_replay(),
            (ProtoClassId::Bgp, Export) => c.out_table.is_some() || c.cf.rpki_interval > Btime::ZERO,
            (_, Import) => c.reloadable,
            (_, Export) => true,
        };
        if !tables.is_empty() && (!c.rpki_reload || !possible) {
            let side = if dir == Import { "import" } else { "export" };
            log_warn!(
                "{}.{}: Automatic RPKI reload not active for {side}, validation may be stale until manual reload",
                p.name, c.name
            );
            tables.clear();
        }
        self.channel_roa_set(ch, dir, &tables)
    }

    fn channel_roa_set(
        &mut self,
        ch: ChannelId,
        dir: Direction,
        tables: &[(Rc<TableConfig>, RpkiChecks)],
    ) -> bool {
        let mut subs = std::mem::take(&mut self.channels[ch].rpki[dir as usize]);
        let mut added = false;
        subs.tables.retain_mut(|s| {
            if let Some((_, checks)) = tables.iter().find(|(cf, _)| cf.is_bound_to(s.table)) {
                // Keep the existing hook and any pending notification.
                added |= !s.checks.contains(*checks);
                s.checks = *checks;
                return true;
            }
            self.rt_unsubscribe(s.table, s.id);
            false
        });
        if subs.tables.is_empty() {
            subs.last = Btime::ZERO;
        }
        if let Some(timer) = subs.timer {
            if subs.pending() {
                // A shorter interval may advance a pending pass. Neither
                // editing an unrelated filter nor a longer interval postpones it.
                self.timer_set_min(timer, subs.last + self.channels[ch].cf.rpki_interval);
            } else {
                self.timer_free(timer);
                subs.timer = None;
            }
        }
        for (cf, checks) in tables {
            let table = cf.table.get();
            if subs.tables.iter().any(|s| s.table == table) {
                continue;
            }
            let hook = Rc::new(move |core: &mut Core| core.channel_roa_changed(ch, dir, table));
            let id = self.rt_subscribe(table, Owner::Core, hook);
            subs.tables.push(Subscription { table, id, checks: *checks, pending: false });
            added = true;
        }
        self.channels[ch].rpki[dir as usize] = subs;
        added
    }

    pub(super) fn channel_roa_stop_export(&mut self, ch: ChannelId) {
        self.channel_roa_set(ch, Export, &[]);
    }

    pub(super) fn channel_roa_unsubscribe(&mut self, ch: ChannelId) {
        self.channel_roa_set(ch, Import, &[]);
        self.channel_roa_stop_export(ch);
    }

    fn channel_roa_changed(&mut self, ch: ChannelId, dir: Direction, table: TableId) {
        let now = self.now();
        let Some(c) = self.channels.get_mut(ch) else { return };
        let subs = &mut c.rpki[dir as usize];
        let pending = subs.pending();
        let Some(source) = subs.tables.iter_mut().find(|s| s.table == table) else { return };
        source.pending = true;
        if pending {
            return;
        }

        let deadline = subs.last + c.cf.rpki_interval;
        if subs.last == Btime::ZERO || now >= deadline {
            return self.channel_roa_ready(ch, dir);
        }
        let hook = Rc::new(move |core: &mut Core| {
            let Some(c) = core.channels.get_mut(ch) else { return };
            if let Some(timer) = c.rpki[dir as usize].timer.take() {
                core.timer_free(timer);
                core.channel_roa_ready(ch, dir);
            }
        });
        let timer = self.timer_new(Owner::Core, Btime::ZERO, Btime::ZERO, hook);
        self.timer_set(timer, deadline);
        self.channels[ch].rpki[dir as usize].timer = Some(timer);
    }

    /// During a scan, keep the affected subscriptions pending. When the scan
    /// ends, only sources that are still subscribed can request a final pass.
    pub(super) fn channel_roa_ready(&mut self, ch: ChannelId, dir: Direction) {
        let now = self.now();
        let Some(c) = self.channels.get_mut(ch) else { return };
        let active = match dir {
            Import => c.reload_active.is_some(),
            Export => c.feed_active.is_some(),
        };
        let subs = &mut c.rpki[dir as usize];
        if active || subs.timer.is_some() || !subs.pending() {
            return;
        }
        for source in &mut subs.tables {
            source.pending = false;
        }
        subs.last = now;
        match dir {
            Import => self.channel_roa_reload(ch),
            Export => {
                channel_trace!(self, ch, "Feeding triggered by RPKI change");
                self.channel_request_feeding(ch);
            }
        }
    }

    /// Revalidation uses the local copy. In particular it must not consume
    /// a pending request to recover routes missing due to a receive limit.
    pub(super) fn channel_roa_reload(&mut self, ch: ChannelId) {
        channel_trace!(self, ch, "Reload triggered by RPKI change");
        if self.channels[ch].can_replay() {
            self.channel_schedule_reload(ch);
        } else {
            self.channel_request_reload(ch);
        }
    }
}
