//! Announcements of changes to channels and feeding of channels.
//!
//! A change is recorded by [`Core::rte_announce`] in the queue of its table and
//! processed by [`Core::rt_process_announce`] after the running hook has returned.

use super::{table_trace, valid_routes, Announce, PipeTrail, RaMode, Routes, Rte, TableId};
use crate::attrs::{nexthop_merge, Nexthops, Rtd};
use crate::channel::{Channel, ChannelId, ExportState, LimitDir};
use crate::fib::FibCursor;
use crate::filter::{FilterRef, FilterResult};
use crate::proto::{PreExport, Proto, D_FILTERS, D_ROUTES};
use crate::{Core, Deferred};
use bird_lib::NetAddr;
use smallvec::SmallVec;
use std::rc::Rc;

/// What has changed in a network. The fields have the same meaning as in
/// [`Announce`], but routes may be invalid.
#[derive(Default)]
pub(crate) struct Change {
    pub(crate) new: Option<Rte>,
    pub(crate) old: Option<Rte>,
    pub(crate) new_best: Option<Rte>,
    pub(crate) old_best: Option<Rte>,
    pub(crate) before: Option<Routes>,
}

impl PipeTrail {
    pub(super) fn contains(&self, t: TableId) -> bool {
        std::iter::successors(Some(self), |p| p.previous.as_deref()).any(|p| p.table == t)
    }
}

impl Announce {
    fn is_best_changed(&self) -> bool {
        match (&self.new_best, &self.old_best) {
            (Some(new), Some(old)) => !new.is_same_version(old),
            (new, old) => new.is_some() || old.is_some(),
        }
    }
    /// Does a channel with the given mode have to know about the change?
    fn concerns(&self, mode: RaMode) -> bool {
        let is_changed = self.new.is_some() || self.old.is_some();
        let mode = mode.for_net(&self.net);
        (self.ty == RaMode::Undef || self.ty == mode)
            && match mode {
                RaMode::Undef | RaMode::Flood => false,
                RaMode::Optimal => self.is_best_changed(),
                RaMode::Any => is_changed,
                RaMode::Accepted => is_changed || self.before.is_some(),
                RaMode::Merged => {
                    (self.new_best.is_some() || self.old_best.is_some())
                        && (is_changed || self.before.is_some() || self.is_best_changed())
                }
            }
    }
}

/// Can `other` provide additional next hops to the best route?
fn rte_mergable(core: &Core, best: &Rte, other: &Rte) -> bool {
    best.is_valid()
        && other.is_valid()
        && best.attrs.pref == other.attrs.pref
        && best.src.class.id == other.src.class.id
        && best.src.class.rte.mergable.is_some_and(|f| f(core, best, other))
}

/// Notification of one channel.
struct Notification<'a> {
    inst: &'a mut dyn Proto,
    ch: ChannelId,
    net: &'a NetAddr,
    /// A repeated feed; counted, and it passes the export table even without a
    /// change.
    refeed: bool,
}

impl Core {
    /// Announce a change of a table (`rte_announce`). The table has its new
    /// content already.
    pub(crate) fn rte_announce(&mut self, t: TableId, ty: RaMode, n: &NetAddr, change: Change) {
        let valid = |r: Option<Rte>| r.filter(Rte::is_valid);
        let mut a = Announce {
            table: t,
            ty,
            net: n.clone(),
            new: valid(change.new),
            old: valid(change.old),
            new_best: valid(change.new_best),
            old_best: valid(change.old_best),
            before: change.before,
            routes: None,
            seq: 0,
            trail: None,
        };
        let is_changed = a.new.is_some() || a.old.is_some() || a.is_best_changed();
        if !is_changed && a.before.is_none() {
            return;
        }
        if a.is_best_changed() {
            self.count_preferred(&a);
            self.trace_best(&a);
            self.rt_notify_hostcache(t, n);
            self.rt_flowspec_notify(t, n);
        }
        self.rt_schedule_notify(t);

        let (mut concerned, mut snapshot) = (false, false);
        for c in self.tables[t].channels.iter().filter_map(|c| self.channels.get(*c)) {
            if c.export_state != ExportState::Down && a.concerns(c.ra_mode) {
                concerned = true;
                snapshot |= needs_routes(c);
            }
        }
        let tab = &mut self.tables[t];
        tab.change_seq += 1;
        if !concerned {
            return;
        }
        a.seq = tab.change_seq;
        if snapshot {
            a.routes = Some(tab.fib.find(n).map(|net| net.routes.clone()).unwrap_or_default());
        }
        a.trail = self.rt.trail.clone();
        tab.waiting.push_back(Rc::new(a));
        self.deferred.push_back(Deferred::Announce(t));
    }

    /// Report a changed best route if the option `debug` of the table asks for it.
    fn trace_best(&self, a: &Announce) {
        let tab = &self.tables[a.table];
        if tab.debug & D_ROUTES == 0 {
            return;
        }
        let Some((n, r)) = a.new_best.as_ref().map(|r| (&a.net, r)) else {
            return table_trace(tab, D_ROUTES, format_args!("no route to {}", a.net));
        };
        let from = self.protos.get(r.sender_proto).map_or("", |p| &p.name);
        let (src, dest) = (&r.src, r.attrs.dest.name());
        let ids = format_args!("{}L {}G", src.private_id, src.global_id);
        table_trace(tab, D_ROUTES, format_args!("best route to {n} {ids} {dest} from {from}"));
    }
    fn count_preferred(&mut self, a: &Announce) {
        if let Some(c) = a.new_best.as_ref().and_then(|r| self.channels.get_mut(r.sender)) {
            c.stats.pref_routes += 1;
        }
        if let Some(c) = a.old_best.as_ref().and_then(|r| self.channels.get_mut(r.sender)) {
            c.stats.pref_routes = c.stats.pref_routes.saturating_sub(1);
        }
    }

    /// Announce the oldest waiting change to all channels of the table.
    pub(crate) fn rt_process_announce(&mut self, t: TableId) {
        // The table may be gone, with everything that waited.
        let Some(tab) = self.tables.get(t) else { return };
        let Some(a) = tab.waiting.front().cloned() else { return };
        self.announce = Some(a.clone());
        let channels: SmallVec<[ChannelId; 8]> = tab.channels.iter().copied().collect();
        for ch in channels {
            // A channel which started its export after the change gets the result by
            // its feed. One whose export was stopped has forgotten everything.
            let Some(c) = self.channels.get(ch).filter(|c| {
                c.table == t
                    && c.export_state != ExportState::Down
                    && a.seq > c.rt.export_start
                    && a.concerns(c.ra_mode)
            }) else {
                continue;
            };
            self.with_inst(c.proto, |inst, core| {
                let mut to = Notification { inst, ch, net: &a.net, refeed: false };
                core.rt_notify(&mut to, &a);
            });
        }
        self.announce = None;
        if let Some(tab) = self.tables.get_mut(t) {
            tab.waiting.pop_front();
            tab.reuse_released_ids();
        }
    }

    fn rt_notify(&mut self, to: &mut Notification<'_>, a: &Announce) {
        self.rt.source = Some(a.table);
        self.rt.trail = a.trail.clone();
        let (new, old) = (a.new.as_ref(), a.old.as_ref());
        let (new_best, old_best) = (a.new_best.as_ref(), a.old_best.as_ref());
        // The snapshot is missing when the mode was changed in the meantime. Such a
        // change of configuration causes a new feed.
        let routes = a.routes.as_deref().map(valid_routes);
        match (self.channels[to.ch].ra_mode.for_net(to.net), routes) {
            (RaMode::Optimal, _) => self.rt_notify_basic(to, new_best, old_best),
            (RaMode::Any, _) => self.rt_notify_basic(to, new, old),
            (RaMode::Accepted, Some(routes)) => {
                self.rt_notify_accepted(to, routes, a.before.as_deref(), new, old);
            }
            (RaMode::Merged, Some(routes)) => {
                // Is the change relevant to the merged route?
                let affects = |best: Option<&Rte>, r: Option<&Rte>| {
                    best.zip(r).is_some_and(|(best, r)| rte_mergable(self, best, r))
                };
                if a.before.is_some()
                    || a.is_best_changed()
                    || affects(new_best, new)
                    || affects(old_best, old)
                {
                    self.rt_notify_merged(to, routes, old_best);
                }
            }
            _ => {}
        }
        self.rt.source = None;
        self.rt.trail = None;
    }

    /// Announce a route in the modes `Optimal` and `Any` (`rt_notify_basic`).
    fn rt_notify_basic(&mut self, to: &mut Notification<'_>, new: Option<&Rte>, old: Option<&Rte>) {
        self.count_received(to.ch, new.is_some());
        let new = new.and_then(|r| self.export_filter(to.inst, to.ch, to.net, r, false));
        let old = old.filter(|r| self.is_exported(to.ch, r));
        self.do_rt_notify(to, new, old);
    }

    /// Announce the first route accepted by the export filter
    /// (`rt_notify_accepted`). At most one route of the network has been exported
    /// before.
    ///
    /// When just one route has changed, there are three cases:
    /// - the exported route was changed or withdrawn: select again
    /// - it is before the changed one: nothing happens
    /// - it is after the changed one: replace it if the filter accepts the new one
    ///
    /// This relies on the order of other routes, which does not change in sorted
    /// tables. When more of them have changed, from what was `before`, and during a
    /// feed we always select again.
    fn rt_notify_accepted(
        &mut self,
        to: &mut Notification<'_>,
        routes: &[Rte],
        before: Option<&[Rte]>,
        new_changed: Option<&Rte>,
        old_changed: Option<&Rte>,
    ) {
        self.count_received(to.ch, !routes.is_empty());

        let old_changed = old_changed.filter(|r| self.is_exported(to.ch, r));
        let others = before.unwrap_or(routes);
        let old_place = others.iter().position(|r| self.is_exported(to.ch, r));
        let old_best = old_changed.or(old_place.map(|i| &others[i]));

        let new_best = if before.is_some() || old_changed.is_some() {
            routes.iter().find_map(|r| self.export_filter(to.inst, to.ch, to.net, r, false))
        } else {
            let new_place = new_changed.and_then(|new| routes.iter().position(|r| r.id == new.id));
            let Some(i) = new_place.filter(|i| old_place.is_none_or(|old| *i < old)) else { return };
            let Some(new) = self.export_filter(to.inst, to.ch, to.net, &routes[i], false) else { return };
            Some(new)
        };
        self.do_rt_notify(to, new_best, old_best);
    }

    /// Announce the best route with merged next hops (`rt_notify_merged`).
    fn rt_notify_merged(&mut self, to: &mut Notification<'_>, routes: &[Rte], old_best: Option<&Rte>) {
        self.count_received(to.ch, !routes.is_empty());
        let new = self.rt_export_merged(to.inst, to.ch, to.net, routes, false);
        let old = old_best.filter(|r| self.is_exported(to.ch, r));
        self.do_rt_notify(to, new, old);
    }

    fn count_received(&mut self, ch: ChannelId, is_update: bool) {
        let s = &mut self.channels[ch].stats;
        if is_update {
            s.exp_updates_received += 1;
        } else {
            s.exp_withdraws_received += 1;
        }
    }
    fn is_exported(&self, ch: ChannelId, r: &Rte) -> bool {
        self.channels[ch].export_map.test(r.id)
    }

    /// Pass a route through the `preexport` hook and the export filter
    /// (`export_filter`). `silent` suppresses statistics and messages.
    fn export_filter(
        &mut self,
        inst: &mut dyn Proto,
        ch: ChannelId,
        n: &NetAddr,
        r: &Rte,
        silent: bool,
    ) -> Option<Rte> {
        let mut r = r.clone();
        match inst.preexport(self, ch, n, &mut r) {
            PreExport::Accept => {
                if !silent {
                    self.rte_trace_out(D_FILTERS, ch, n, &r, "forced accept by protocol");
                }
                return Some(r);
            }
            PreExport::Process => {}
            v => {
                if !silent {
                    self.channels[ch].stats.exp_updates_rejected += 1;
                    if v == PreExport::Reject {
                        self.rte_trace_out(D_FILTERS, ch, n, &r, "rejected by protocol");
                    }
                }
                return None;
            }
        }
        let is_accepted = match &self.channels[ch].out_filter {
            FilterRef::Accept => true,
            // BGP replaces an undefined filter while reading the configuration. If
            // one got here, nothing may leak.
            FilterRef::Reject | FilterRef::Undef => false,
            f => self.f_run(f, n, &mut r, silent) == FilterResult::Accept,
        };
        if !is_accepted {
            if !silent {
                self.channels[ch].stats.exp_updates_filtered += 1;
                self.rte_trace_out(D_FILTERS, ch, n, &r, "filtered out");
            }
            return None;
        }
        Some(r)
    }

    /// Apply the export limit and the export table, account the change and pass
    /// it to the protocol (`do_rt_notify`).
    fn do_rt_notify(&mut self, to: &mut Notification<'_>, new: Option<Rte>, old: Option<&Rte>) {
        let ch = to.ch;
        if new.is_none() && old.is_none() {
            return;
        }
        if to.refeed && new.is_some() {
            self.channels[ch].refeed_count += 1;
        }
        if let (Some(new), None) = (&new, old) {
            if !self.is_within_limit(ch, LimitDir::Out, self.channels[ch].stats.exp_routes) {
                self.channels[ch].stats.exp_updates_rejected += 1;
                self.rte_trace_out(D_FILTERS, ch, to.net, new, "rejected [limit]");
                return;
            }
        }
        if !self.rte_update_out(ch, to.net, new.as_ref(), old, to.refeed) {
            return;
        }

        let c = &mut self.channels[ch];
        match new {
            Some(_) => c.stats.exp_updates_accepted += 1,
            None => c.stats.exp_withdraws_accepted += 1,
        }
        // Both may have the same identifier.
        if let Some(old) = old {
            c.export_map.clear(old.id);
            c.stats.exp_routes = c.stats.exp_routes.saturating_sub(1);
        }
        if let Some(new) = &new {
            c.export_map.set(new.id);
            c.stats.exp_routes += 1;
        }
        let (r, msg) = match (&new, old) {
            (Some(new), Some(_)) => (new, "replaced"),
            (Some(new), None) => (new, "added"),
            (None, Some(old)) => (old, "removed"),
            (None, None) => return,
        };
        self.rte_trace_out(D_ROUTES, ch, to.net, r, msg);
        to.inst.rt_notify(self, ch, to.net, new.as_ref(), old);
    }

    /// Best route with next hops of others merged (`rt_export_merged`). Next hops
    /// of the best route are always present, those of others are added up to the
    /// limit of the channel.
    pub fn rt_export_merged(
        &mut self,
        inst: &mut dyn Proto,
        ch: ChannelId,
        n: &NetAddr,
        routes: &[Rte],
        silent: bool,
    ) -> Option<Rte> {
        let (best0, others) = valid_routes(routes).split_first()?;
        let mut best = self.export_filter(inst, ch, n, best0, silent)?;
        if best.attrs.dest != Rtd::Unicast {
            return Some(best);
        }

        let mut added = Nexthops::new();
        for r in others.iter().filter(|r| r.is_valid()) {
            if !rte_mergable(self, best0, r) {
                continue;
            }
            let r = self.export_filter(inst, ch, n, r, true).filter(|r| r.attrs.dest == Rtd::Unicast);
            if let Some(r) = r {
                added = nexthop_merge(&added, &r.attrs.nh, usize::MAX);
            }
        }
        added.retain(|x| !best.attrs.nh.iter().any(|y| x.equal(y)));
        added.truncate((self.channels[ch].merge_limit as usize).saturating_sub(best.attrs.nh.len()));
        if !added.is_empty() {
            let nh = nexthop_merge(&best.attrs.nh, &added, usize::MAX);
            best.attrs_mut().nh = nh;
        }
        Some(best)
    }

    /// Whether the best route to `n` would be accepted by the `preexport` hook of
    /// the given instance and by `filter` (`rt_examine`).
    pub fn rt_examine(
        &mut self,
        inst: &mut dyn Proto,
        t: TableId,
        n: &NetAddr,
        ch: ChannelId,
        filter: &FilterRef,
    ) -> bool {
        let Some(mut r) = self.tables[t].find_valid(n).and_then(|net| net.best()).cloned() else {
            return false;
        };
        match inst.preexport(self, ch, n, &mut r) {
            PreExport::Accept => true,
            PreExport::Process => match filter {
                FilterRef::Accept => true,
                FilterRef::Reject | FilterRef::Undef => false,
                f => self.f_run(f, n, &mut r, true) == FilterResult::Accept,
            },
            _ => false,
        }
    }

    // Feeding

    /// To be called when `export_state` of a channel changes from `Down` to
    /// `Feeding`.
    pub(crate) fn rt_export_started(&mut self, ch: ChannelId) {
        let c = &mut self.channels[ch];
        c.rt.export_start = self.tables[c.table].change_seq;
        c.feed_active = None;
    }

    /// Feed a part of the table to a channel, returning `true` at the end. Must be
    /// called from an event of the core. An unfinished feed has the position in
    /// `Channel::feed_active`; to abort it, set that to `None`.
    pub(crate) fn rt_feed_channel(&mut self, ch: ChannelId) -> bool {
        const ROUTES_PER_RUN: usize = 256;
        let Some(c) = self.channels.get_mut(ch).filter(|c| c.export_state == ExportState::Feeding) else {
            return false;
        };
        let t = c.table;
        let mut cursor = *c.feed_active.get_or_insert_default();
        let mut count = 0;
        while count < ROUTES_PER_RUN {
            // The channel has to know about previous changes of a network before it
            // is fed, otherwise it would hear about them once more in a wrong
            // order. Others get consequences of the feed as they come.
            self.run_deferred();
            // Anything could have stopped or restarted the feed.
            if !self.is_feeding_from(ch, cursor) {
                return false;
            }
            let Some(slot) = self.tables[t].fib.next(&mut cursor) else {
                self.channels[ch].feed_active = None;
                return true;
            };
            self.channels[ch].feed_active = Some(cursor);
            count += self.feed_net(ch, t, slot, cursor);
        }
        false
    }
    fn is_feeding_from(&self, ch: ChannelId, cursor: FibCursor) -> bool {
        self.channels
            .get(ch)
            .is_some_and(|c| c.export_state == ExportState::Feeding && c.feed_active == Some(cursor))
    }

    /// Returns the number of announced routes.
    fn feed_net(&mut self, ch: ChannelId, t: TableId, slot: u32, cursor: FibCursor) -> usize {
        let Some(net) = self.tables[t].fib.slot(slot).filter(|n| n.best().is_some()) else { return 0 };
        let c = &self.channels[ch];
        let (n, mode, refeed) = (net.addr.clone(), c.ra_mode.for_net(&net.addr), c.refeeding);
        let routes: Routes = match mode {
            RaMode::Optimal if !needs_routes(c) => net.best().cloned().into_iter().collect(),
            _ => net.valid().iter().cloned().collect(),
        };
        if c.rt.needs_routes {
            self.announce = Some(Rc::new(self.feed_announcement(t, &n, &routes)));
        }
        self.with_inst(self.channels[ch].proto, |inst, core| {
            let mut to = Notification { inst, ch, net: &n, refeed };
            core.rt.source = Some(t);
            let best = routes.first();
            match mode {
                RaMode::Undef | RaMode::Flood => {}
                RaMode::Optimal => core.rt_notify_basic(&mut to, best, best),
                RaMode::Any => {
                    for r in &routes {
                        if !core.is_feeding_from(ch, cursor) {
                            break;
                        }
                        core.rt_notify_basic(&mut to, Some(r), Some(r));
                    }
                }
                RaMode::Accepted => core.rt_notify_accepted(&mut to, &routes, Some(&routes), None, None),
                RaMode::Merged => core.rt_notify_merged(&mut to, &routes, best),
            }
            core.rt.source = None;
        });
        self.announce = None;
        if mode == RaMode::Any {
            routes.len()
        } else {
            1
        }
    }

    /// Description of the present state for hooks which use `Core::announce`.
    fn feed_announcement(&self, t: TableId, n: &NetAddr, routes: &Routes) -> Announce {
        Announce {
            table: t,
            ty: RaMode::Undef,
            net: n.clone(),
            new: None,
            old: None,
            new_best: routes.first().cloned(),
            old_best: routes.first().cloned(),
            before: None,
            routes: Some(routes.clone()),
            seq: self.tables[t].change_seq,
            trail: None,
        }
    }
}

/// Does the channel need all routes of a network?
fn needs_routes(c: &Channel) -> bool {
    c.rt.needs_routes || matches!(c.ra_mode, RaMode::Accepted | RaMode::Merged)
}
