//! Background work: refresh cycles, pruning, notifications of subscribers.

use super::{table_trace, RteFlags, SubscriptionId, TableId, Walk};
use crate::arena::ShortId;
use crate::channel::{ChState, ChannelId};
use crate::evloop::{Hook, Owner};
use crate::fib::{Depth, FibBatch, FibCursor};
use crate::proto::D_EVENTS;
use crate::{log_trace, Core};
use bird_lib::Btime;

impl Walk {
    pub(crate) fn is_idle(&self) -> bool {
        self.cursor.is_none() && !self.scheduled
    }
    /// Continue, or begin the scheduled walk. The flag tells that it has just
    /// begun; `None` means that there is nothing to do.
    pub(crate) fn resume(&mut self) -> Option<(FibCursor, bool)> {
        match self.cursor {
            Some(c) => Some((c, false)),
            None if std::mem::take(&mut self.scheduled) => {
                self.changed = 0;
                Some((FibCursor::default(), true))
            }
            None => None,
        }
    }
}

impl super::Table {
    /// A validation update can cause a policy response which removes and reuses
    /// the next slot. Resume by key after propagating each such update.
    pub(super) fn walk_batch(&self, cursor: &mut FibCursor, depth: Depth) -> FibBatch {
        if self.addr_type.is_validation() {
            FibBatch::single(self.fib.next(cursor))
        } else {
            self.fib.next_batch(cursor, depth)
        }
    }

    /// The first of the networks which has a route to be removed or modified by a prune. Most
    /// of them have none, so this decides how much time the prune takes.
    fn position_to_prune(&self, slots: &[u32]) -> Option<usize> {
        let flags = RteFlags::DISCARD | RteFlags::MODIFY;
        let is_due = |r: &super::Rte| r.flags.intersects(flags) || self.flushing.iter().any(|ch| r.sender == *ch);
        slots.iter().position(|s| self.fib.slot(*s).is_some_and(|n| n.routes.iter().any(is_due)))
    }
}

/// Networks visited by one run of a background walk. Most of them usually need
/// no change.
pub(crate) const NETS_PER_RUN: usize = 1 << 16;

impl Core {
    /// Set flags of routes imported by a channel; tells whether there were any.
    fn flag_routes(&mut self, t: TableId, ch: ChannelId, on: RteFlags, off: RteFlags, set: RteFlags) -> bool {
        let mut found = false;
        let discarding = set == RteFlags::DISCARD && self.tables[t].addr_type.is_validation();
        let mut lost = false;
        let ch = ShortId::from(ch);
        for r in self.tables[t].fib.iter_mut().flat_map(|n| n.routes.iter_mut()) {
            if r.sender == ch && r.flags.contains(on) && !r.flags.intersects(off) {
                if discarding && !lost {
                    lost = r.is_valid() && !r.flags.contains(RteFlags::DISCARD);
                }
                r.flags |= set;
                found = true;
            }
        }
        if lost {
            self.rt_validation_changed(t);
        }
        found
    }
    fn trace_refresh(&self, ch: ChannelId, what: &str) {
        let c = &self.channels[ch];
        if c.debug & D_EVENTS != 0 {
            log_trace!("{}.{}: Route refresh {what}", self.protos[c.proto].name, c.name);
        }
    }

    /// Start a refresh cycle: mark all routes of a channel as stale. The protocol
    /// announces all its valid routes again then (`rt_refresh_begin`).
    pub fn rt_refresh_begin(&mut self, t: TableId, ch: ChannelId) {
        self.rte_updates_done();
        self.trace_refresh(ch, "begin");
        self.flag_routes(t, ch, RteFlags::empty(), RteFlags::empty(), RteFlags::STALE);
    }
    /// End a refresh cycle: remove routes which are still stale
    /// (`rt_refresh_end`).
    pub fn rt_refresh_end(&mut self, t: TableId, ch: ChannelId) {
        self.rte_updates_done();
        self.trace_refresh(ch, "end");
        if self.flag_routes(t, ch, RteFlags::STALE, RteFlags::empty(), RteFlags::DISCARD) {
            self.rt_schedule_prune(t);
        }
    }
    /// Invalidate an expired cache in one pass. The ensuing channel flush
    /// removes the routes and announces their withdrawals.
    pub fn rt_expire_authorizations(&mut self, t: TableId, ch: ChannelId) {
        self.rte_updates_done();
        debug_assert!(self.tables[t].addr_type.is_validation());
        if self.channels[ch].stats.imp_routes != 0 {
            self.flag_routes(t, ch, RteFlags::empty(), RteFlags::DISCARD, RteFlags::DISCARD);
        }
    }
    /// Pass stale routes to `rte_modify` (`rt_modify_stale`).
    pub fn rt_modify_stale(&mut self, t: TableId, ch: ChannelId) {
        self.rte_updates_done();
        if let Some(input) = self.channels[ch].in_table {
            // Preserve the original attributes, but reapply the hook on replay.
            self.flag_routes(input, ch, RteFlags::STALE, RteFlags::empty(), RteFlags::MODIFY);
        }
        if self.flag_routes(t, ch, RteFlags::STALE, RteFlags::FILTERED, RteFlags::MODIFY) {
            self.rt_schedule_prune(t);
        }
    }

    pub fn rt_schedule_prune(&mut self, t: TableId) {
        let tab = &mut self.tables[t];
        let (was_idle, ev) = (tab.prune.is_idle(), tab.rt_event);
        tab.prune.scheduled = true;
        if was_idle {
            self.event_schedule(ev);
        }
    }
    /// Re-evaluate routes using next hops of a changed hostentry.
    pub(crate) fn rt_schedule_nhu(&mut self, t: TableId) {
        // The table with dependent routes may be gone already.
        let Some(tab) = self.tables.get_mut(t) else { return };
        let (was_idle, ev) = (tab.nhu.is_idle(), tab.rt_event);
        tab.nhu.scheduled = true;
        if was_idle {
            self.event_schedule(ev);
        }
    }

    /// Background work of a table (`rt_event`). Consequences of the change of each
    /// network are processed before the next one, so that they get to other tables
    /// in the same order as in C and do not accumulate.
    pub(super) fn rt_event(&mut self, t: TableId) {
        self.rt_lock_table(t);
        if self.tables[t].hcu_scheduled {
            self.rt_update_hostcache(t);
        }
        self.rt_next_hop_update(t);
        self.egress_table_updated(t);
        self.rt_announce_refused(t);
        self.rt_prune_table(t);
        let tab = &self.tables[t];
        if !tab.refused.is_settled() || tab.hcu_scheduled || !tab.nhu.is_idle() || !tab.prune.is_idle() {
            let ev = tab.rt_event;
            self.event_schedule(ev);
        }
        self.rt_unlock_table(t);
    }

    /// Remove discarded routes and routes of flushing channels, and let protocols
    /// modify stale ones (`rt_prune_table`). When the whole table is done, the
    /// flushing channels go down.
    fn rt_prune_table(&mut self, t: TableId) {
        const ROUTES_PER_RUN: usize = 2000;
        const CHANGES_TOGETHER: usize = 16;
        let Some((mut cursor, is_new)) = self.tables[t].prune.resume() else { return };
        if is_new {
            self.begin_prune(t);
            cursor = self.rt_begin_walk(t, t);
        }

        let (mut visited, mut changed) = (0, 0);
        while visited < NETS_PER_RUN && changed < ROUTES_PER_RUN {
            let batch = self.tables[t].walk_batch(&mut cursor, Depth::Routes);
            if batch.is_empty() {
                self.tables[t].prune.changed += changed;
                return self.finish_prune(t);
            }
            visited += batch.len();
            if self.may_record(t) {
                // The table changes first, and then channels learn about all changes.
                self.tables[t].announcing = true;
                let mut count = self.prune_together(t, &batch);
                // Most routes may be from other channels, as in a table connected by a
                // pipe to a common one.
                while count < CHANGES_TOGETHER && visited < NETS_PER_RUN {
                    let batch = self.tables[t].fib.next_batch(&mut cursor, Depth::Routes);
                    if batch.is_empty() {
                        break;
                    }
                    visited += batch.len();
                    count += self.prune_together(t, &batch);
                }
                self.tables[t].announcing = false;
                self.announce_recorded(t);
                if count > 0 {
                    changed += count;
                    self.run_deferred();
                }
                continue;
            }
            for slot in batch.iter() {
                let count = self.prune_net(t, *slot, false);
                if count > 0 {
                    changed += count;
                    self.run_deferred();
                }
            }
        }
        let prune = &mut self.tables[t].prune;
        prune.changed += changed;
        prune.cursor = Some(cursor);
    }

    /// Cursor for a walk through `walked`, which is `t` or an import table of its channel.
    /// Changes caused by it are announced from `t`.
    pub(super) fn rt_begin_walk(&mut self, t: TableId, walked: TableId) -> FibCursor {
        let listeners = self.rt_listeners(t);
        if !self.tables[t].addr_type.is_validation()
            && listeners.items.iter().all(|l| self.takes_any_order(l.ch))
        {
            self.tables[walked].fib.cursor_of_slots()
        } else {
            FibCursor::default()
        }
    }

    fn begin_prune(&mut self, t: TableId) {
        let now = self.now();
        let is_flushing = |c: &ChannelId| {
            self.channels.get(*c).is_some_and(|x| x.state == ChState::Flushing) && !self.egress_keeps(*c)
        };
        let flushing = self.tables[t].channels.iter().copied().filter(is_flushing).collect();
        let tab = &mut self.tables[t];
        tab.flushing = flushing;
        tab.gc_counter = 0;
        tab.gc_time = now;
    }

    /// Prune several networks and leave announcements for later.
    fn prune_together(&mut self, t: TableId, slots: &[u32]) -> usize {
        // The channel of the last route, and whether its routes are just removed
        let mut last = (ChannelId::NONE, false);
        let mut count = 0;
        let mut rest = slots;
        while let Some(i) = self.tables[t].position_to_prune(rest) {
            let slot = &rest[i];
            rest = &rest[i + 1..];
            let Some(net) = self.tables[t].fib.slot(*slot) else { continue };
            // This is the usual case when a protocol goes down.
            if let Some(r) = net.routes.sole() {
                let ch = r.sender(self);
                if last.0 != ch {
                    let is_simple = self.channels.contains(ch) && !self.uses_mpls_map(ch);
                    last = (ch, is_simple && self.tables[t].flushing.contains(&ch));
                }
                if last.1 {
                    let tab = &mut self.tables[t];
                    let Some(mut net) = tab.net_delete(*slot) else { continue };
                    let Some(old) = net.routes.take_first() else { continue };
                    self.record_removal(ch, t, net.addr, old);
                    self.rt_net_removed(t);
                    count += 1;
                    continue;
                }
            }
            count += self.prune_net(t, *slot, true);
        }
        count
    }

    /// Returns the number of changed routes. With `is_recording`, the changes are
    /// announced later.
    fn prune_net(&mut self, t: TableId, slot: u32, is_recording: bool) -> usize {
        let mut count = 0;
        let ordered = !is_recording && self.tables[t].addr_type.is_validation();
        // Others may react by changes of the same network, therefore it is examined
        // again after each step.
        while let Some(net) = self.tables[t].fib.slot(slot) {
            let addr = ordered.then(|| net.addr.clone());
            let flushing = &self.tables[t].flushing;
            let is_removable = |r: &super::Rte| {
                let ch = r.sender(self);
                (r.flags.contains(RteFlags::DISCARD) || flushing.contains(&ch)) && self.channels.contains(ch)
            };
            // From the worst one, so others do not hear about routes which are chosen just
            // for a moment. For the same reason, many of them take less time.
            if let Some(i) = net.routes.last_position(is_removable) {
                self.rte_discard_at(t, slot, i, is_recording);
            } else if let Some(r) = net.routes.iter().find(|r| r.flags.contains(RteFlags::MODIFY)) {
                // This removes the flag.
                let (n, r) = (net.addr.clone(), r.clone());
                self.rte_modify(t, &n, &r);
            } else {
                break;
            }
            count += 1;
            if let Some(addr) = addr {
                self.run_deferred();
                if self.tables[t].fib.slot(slot).is_none_or(|net| net.addr != addr) {
                    break;
                }
            }
        }
        count
    }

    fn finish_prune(&mut self, t: TableId) {
        let tab = &mut self.tables[t];
        tab.prune.cursor = None;
        let much_released = tab.compact() || tab.prune.changed >= NETS_PER_RUN;
        table_trace(tab, D_EVENTS, format_args!("Pruned, {} routes changed", tab.prune.changed));
        let flushed = std::mem::take(&mut tab.flushing);
        // Routes in the way of others may be gone.
        let collided = if flushed.is_empty() { vec![] } else { std::mem::take(&mut tab.collided) };
        self.rt_prune_sources();
        // After all announcements of removed routes.
        for ch in flushed {
            self.defer(move |core| {
                if core.channels.get(ch).is_some_and(|c| c.state == ChState::Flushing) {
                    core.channel_set_state(ch, ChState::Down);
                }
            });
        }
        for ch in collided {
            self.defer(move |core| {
                if core.channels.contains(ch) {
                    core.channel_request_reload(ch);
                }
            });
        }
        if much_released {
            self.defer(|_| crate::sys::proc::release_memory());
        }
    }

    /// A network has lost its last route. After many of them, the table is pruned
    /// to return memory.
    pub(super) fn rt_net_removed(&mut self, t: TableId) {
        let tab = &mut self.tables[t];
        tab.gc_counter = tab.gc_counter.saturating_add(1);
        if tab.internal {
            return self.compact_internal(t);
        }
        // Little is left of a large table, so its memory is returned without waiting.
        if tab.fib.is_deserted() {
            return self.rt_schedule_prune(t);
        }
        if tab.gc_counter < tab.config.opts.borrow().gc_threshold || tab.prune.scheduled {
            return;
        }
        let (timer, period) = (tab.prune_timer, tab.config.opts.borrow().gc_period);
        if self.timer_active(timer) {
            return;
        }
        // Randomize the period to +/- 50 %, so that tables are not pruned at once.
        let jitter = crate::sys::random::random_upto(period.0.max(0) as u64);
        self.timer_start(timer, Btime(period.0 / 2 + jitter as i64));
    }
    /// Private tables are never pruned. As the work depends on the size of the table, it is
    /// done when more networks were removed than what is left, or when nothing is left.
    fn compact_internal(&mut self, t: TableId) {
        const MIN_REMOVED: usize = 4096;
        let tab = &mut self.tables[t];
        let len = tab.fib.len();
        if len != 0 && (tab.gc_counter as usize) < len.max(MIN_REMOVED) {
            return;
        }
        tab.gc_counter = 0;
        if tab.fib.compact() {
            self.defer(|_| crate::sys::proc::release_memory());
        }
    }
    pub(super) fn rt_prune_timer(&mut self, t: TableId) {
        let tab = &self.tables[t];
        if tab.gc_counter >= tab.config.opts.borrow().gc_threshold {
            self.rt_schedule_prune(t);
        }
    }

    // Subscriptions

    /// Marking or clearing DISCARD can change a validation lookup without
    /// replacing the route. Use the same settling window as for an update.
    pub(super) fn rt_validation_changed(&mut self, t: TableId) {
        self.tables[t].last_rt_change = self.now();
        self.rt_schedule_notify(t);
    }

    /// Get notified after changes, once they settle down (`rt_subscribe`).
    pub fn rt_subscribe(&mut self, t: TableId, owner: Owner, hook: Hook) -> SubscriptionId {
        self.rt_lock_table(t);
        self.rt.last_subscription += 1;
        let id = self.rt.last_subscription;
        self.tables[t].subscribers.push((id, owner, hook));
        id
    }
    pub fn rt_unsubscribe(&mut self, t: TableId, id: SubscriptionId) {
        let Some(tab) = self.tables.get_mut(t) else { return };
        let count = tab.subscribers.len();
        tab.subscribers.retain(|s| s.0 != id);
        if tab.subscribers.len() < count {
            self.rt_unlock_table(t);
        }
    }

    /// Changes are settled when there was none for the minimal time, or when the
    /// maximal time since the first one has passed.
    fn rt_settled_time(&self, t: TableId, base: Btime) -> Btime {
        let tab = &self.tables[t];
        let opts = tab.config.opts.borrow();
        (tab.last_rt_change + opts.min_settle_time).min(base + opts.max_settle_time)
    }
    pub(super) fn rt_schedule_notify(&mut self, t: TableId) {
        let now = self.now();
        let tab = &mut self.tables[t];
        if tab.subscribers.is_empty() || tab.base_settle_time.is_some() {
            return;
        }
        tab.base_settle_time = Some(now);
        let timer = tab.settle_timer;
        if !self.timer_active(timer) {
            let when = self.rt_settled_time(t, now);
            self.timer_set(timer, when);
        }
    }
    pub(super) fn rt_settle_timer(&mut self, t: TableId) {
        let Some(base) = self.tables[t].base_settle_time else { return };
        let settled = self.rt_settled_time(t, base);
        if self.now() < settled {
            let timer = self.tables[t].settle_timer;
            return self.timer_set(timer, settled);
        }

        self.tables[t].base_settle_time = None;
        table_trace(&self.tables[t], D_EVENTS, format_args!("Changes have settled"));
        // Hooks may add and remove subscriptions, even remove the table.
        for (id, owner, hook) in self.tables[t].subscribers.clone() {
            let Some(tab) = self.tables.get(t) else { return };
            if !tab.subscribers.iter().any(|s| s.0 == id) {
                continue;
            }
            match owner {
                Owner::Proto(pid) if !self.protos.contains(pid) => self.rt_unsubscribe(t, id),
                _ => hook(self),
            }
            self.run_deferred();
        }
    }
}
