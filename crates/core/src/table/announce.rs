//! Announcements of changes to channels and feeding of channels.
//!
//! A change is recorded by [`Core::rte_announce`] in the queue of its table and
//! processed by [`Core::rt_process_announce`] after the running hook has returned.

use super::targets::Unwanted;
use super::{
    table_trace, Announce, Listener, ListenerList, Listeners, PipeTrail, RaMode, Routes, Rte, RteFlags,
    TableId,
};
use crate::arena::ShortId;
use crate::attrs::{nexthop_cmp, nexthop_merge, Nexthop, Nexthops, Rtd, RteSrc};
use crate::channel::{ChState, Channel, ChannelId, ExportState, LimitAction, LimitDir};
use crate::fib::{Depth, FibCursor};
use crate::filter::{FilterRef, FilterResult};
use crate::proto::{PreExport, Proto, ProtoClassId, ProtoId, D_FILTERS, D_ROUTES};
use crate::{Core, Deferred};
use bird_lib::NetAddr;
use smallvec::SmallVec;
use std::borrow::Cow;
use std::rc::Rc;

/// What has changed in a network. The fields have the same meaning as in
/// [`Announce`], but routes may be invalid.
#[derive(Clone, Copy, Default)]
pub(crate) struct Change<'a> {
    pub(crate) new: Option<&'a Rte>,
    pub(crate) old: Option<&'a Rte>,
    pub(crate) new_best: Option<&'a Rte>,
    pub(crate) old_best: Option<&'a Rte>,
    pub(crate) before: Option<&'a Routes>,
}
impl<'a> Change<'a> {
    /// A change to one path can reverse the order of two other paths.
    fn may_reorder(&self) -> bool {
        self.before.is_some()
            || self.new.is_some_and(super::update::orders_set)
            || self.old.is_some_and(super::update::orders_set)
            || self.old_best.is_some_and(|r| {
                r.src.class.rte.retain_best.is_some()
                    && self.old.is_none_or(|old| old.id != r.id)
                    && self.new_best.is_some_and(|new| new.id != r.id)
            })
    }

    /// Without invalid routes, about which nobody has to know.
    #[inline]
    pub(super) fn valid(&self) -> Change<'a> {
        let valid = |r: &&Rte| r.is_valid();
        Change {
            new: self.new.filter(valid),
            old: self.old.filter(valid),
            new_best: self.new_best.filter(valid),
            old_best: self.old_best.filter(valid),
            before: self.before,
        }
    }
    /// Some route has or had no next hop.
    #[inline]
    pub(super) fn is_about_unresolved(&self) -> bool {
        self.new.is_some_and(Rte::is_unresolved) || self.old.is_some_and(Rte::is_unresolved)
    }
}


/// Announcements nested one in another, as when a route goes through a chain of
/// pipes. Deeper ones wait in the queue, so the stack cannot overflow.
pub(super) const MAX_DEPTH: u32 = 64;

impl PipeTrail {
    pub(super) fn contains(&self, t: TableId) -> bool {
        let mut rest = self;
        loop {
            match rest {
                PipeTrail::Empty => return false,
                PipeTrail::One(x) => return *x == t,
                PipeTrail::More(p) if p.0 == t => return true,
                PipeTrail::More(p) => rest = &p.1,
            }
        }
    }
    pub(super) fn with(&self, t: TableId) -> PipeTrail {
        match self {
            PipeTrail::Empty => PipeTrail::One(t),
            previous => PipeTrail::More(Rc::new((t, previous.clone()))),
        }
    }
}

/// Which aspects of a network an announcement is about.
#[derive(Clone, Copy)]
pub(super) struct Aspects {
    /// Modes of channels which have to know about the change, one bit for each.
    modes: u8,
    /// The best route has changed.
    best: bool,
    /// More routes have changed at once.
    more: bool,
}
impl Aspects {
    /// The only route of a network was added or removed.
    pub(super) const OF_SOLE: Aspects = Aspects {
        modes: 1 << RaMode::Optimal as u8
            | 1 << RaMode::Any as u8
            | 1 << RaMode::Accepted as u8
            | 1 << RaMode::Merged as u8,
        best: true,
        more: false,
    };
    #[inline]
    pub(super) fn new(ty: RaMode, c: &Change<'_>) -> Aspects {
        let has_best = c.new_best.is_some() || c.old_best.is_some();
        let best = match (c.new_best, c.old_best) {
            (Some(new), Some(old)) => !new.is_same_version(old),
            _ => has_best,
        };
        let (route, more) = (c.new.is_some() || c.old.is_some(), c.before.is_some());
        let bit = |mode: RaMode, is_set: bool| (is_set as u8) << mode as u8;
        let modes = bit(RaMode::Optimal, best)
            | bit(RaMode::Any, route)
            | bit(RaMode::Accepted, route || more)
            | bit(RaMode::Merged, has_best && (route || more || best));
        let wanted = if ty == RaMode::Undef { !0 } else { bit(ty, true) };
        Aspects { modes: modes & wanted, best, more }
    }
    /// Has anything changed at all?
    pub(super) fn is_any(self) -> bool {
        self.modes != 0 || self.best
    }
    pub(super) fn is_best(self) -> bool {
        self.best
    }
    /// Does a channel with the given mode have to know about the change?
    pub(super) fn concern(self, mode: RaMode) -> bool {
        self.modes >> mode as u8 & 1 != 0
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

impl Channel {
    /// A route was removed which has not been exported, so it is just counted. This is
    /// the most frequent change for a channel whose filter refuses most of routes.
    #[inline]
    pub(super) fn is_unknown_removal(&mut self, new: Option<&Rte>, old: Option<&Rte>) -> bool {
        let is_unknown = new.is_none() && old.is_none_or(|r| !self.export_map.test(r.id));
        if is_unknown {
            self.stats.exp_withdraws_received += 1;
        }
        is_unknown
    }
    /// See [`Channel::compares`].
    #[inline]
    fn compares_versions(&self) -> bool {
        self.compares && self.export_state == ExportState::Ready
    }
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
    ///
    /// Channels learn about it at once if nothing prevents that. The change waits
    /// in the queue for those whose protocol is running a hook, or for all when there
    /// is older common work.
    pub(crate) fn rte_announce(&mut self, t: TableId, ty: RaMode, n: &NetAddr, c: &Change<'_>) {
        let has_unresolved = self.announce_unresolved(t, ty, n, c);
        let c = c.valid();
        let about = Aspects::new(ty, &c);
        if !about.is_any() {
            return;
        }
        if about.best {
            self.count_preferred(c.new_best.map(|r| r.sender), c.old_best.map(|r| r.sender));
        }
        let listeners = self.rt_listeners(t);
        let tab = &mut self.tables[t];
        let seq = tab.next_seq();
        if tab.is_watched() {
            self.notify_watchers(t, about, n, &c);
        }
        if listeners.items.is_empty() {
            return;
        }
        // A copy of all routes is made only when they could change before somebody reads
        // them. A network may have many routes, and most of changes do not matter.
        let mut routes = None;
        let is_announcing = std::mem::replace(&mut self.tables[t].announcing, true);
        let is_free = !is_announcing && self.common_work == 0 && self.rt.depth < MAX_DEPTH;
        self.rt.depth += 1;
        let source = self.rt.source.replace(t);
        let mut later = Listeners::new();
        let (mut is_private, mut needs_copy) = (is_free, false);
        let chosen = self.choose_listeners(t, &listeners, about, &c);
        for l in listeners.told(chosen.as_deref()) {
            let mode = l.mode.for_net(n);
            if !about.concern(mode) || has_unresolved && l.hears_unresolved {
                continue;
            }
            let Some(ch) = self.channels.get(l.ch) else { continue };
            if ch.export_state == ExportState::Down || seq <= ch.rt.export_start {
                continue;
            }
            let has_waiting = ch.rt.waiting > 0;
            let is_ready =
                l.with_copy.is_some() || self.protos.get(l.proto).is_some_and(|p| p.may_be_notified());
            if is_free && is_ready && !has_waiting {
                let is_safe = self.protos.get(l.proto).is_some_and(|p| p.just_listens);
                if listeners.needs_routes && routes.is_none() && (mode == RaMode::Merged || !is_safe) {
                    routes = Some(self.snapshot(t, n));
                }
                self.announce_to(*l, mode, about, n, &c, routes.as_deref());
            } else if has_waiting || is_announcing || !self.is_own_change(l.ch, mode, n, &c, routes.as_deref()) {
                // Others may go on without a protocol which is busy.
                is_private &= !is_ready;
                needs_copy |= mode.needs_routes();
                later.push(l.ch);
            }
        }
        if needs_copy && routes.is_none() {
            routes = Some(self.snapshot(t, n));
        }
        self.rt.source = source;
        self.rt.depth -= 1;
        let tab = &mut self.tables[t];
        tab.announcing = is_announcing;
        if later.is_empty() {
            tab.reuse_released_ids();
        } else {
            self.postpone_announcement(t, ty, seq, n, &c, routes, later, is_private);
        }
    }
    /// Monitoring sees the individual path. A VPN importer sees only the
    /// ordinary winner, or candidates for a local discard when no path works.
    /// Both get a separate announcement instead of the regular valid-only one.
    pub(super) fn announce_unresolved(
        &mut self,
        t: TableId,
        ty: RaMode,
        n: &NetAddr,
        c: &Change<'_>,
    ) -> bool {
        let unresolved = c.is_about_unresolved();
        let invalid = |r: &Rte| !r.is_valid();
        // A valid path can be withdrawn while another one is still waiting.
        let check = ty != RaMode::Any
            && n.net_type().is_vpn()
            && (c.before.is_some() || c.old_best.is_some_and(invalid) || c.new_best.is_some_and(invalid));
        if !unresolved && !check {
            return false;
        }
        let listeners = self.rt_listeners(t);
        if !listeners.needs_unresolved {
            return false;
        }
        let current = || self.tables[t].fib.find(n).map(|net| &net.routes);
        let has_pending = |routes: &Routes| routes.iter().any(Rte::is_unresolved);
        if !unresolved && !c.before.is_some_and(has_pending) && !current().is_some_and(has_pending) {
            return false;
        }
        let selected = if self.traces_routes {
            None
        } else {
            let paths =
                current().into_iter().chain(c.before).flat_map(Routes::iter).chain(c.old).chain(c.new);
            listeners.for_pending(paths)
        };
        let seq = self.tables[t].next_seq();
        let recipients = |mode| -> Listeners {
            listeners
                .told(selected.as_deref())
                .filter(|l| l.hears_unresolved && l.mode == mode)
                .map(|l| l.ch)
                .filter(|ch| {
                    self.channels
                        .get(*ch)
                        .is_some_and(|c| c.export_state != ExportState::Down && seq > c.rt.export_start)
                })
                .collect()
        };
        let monitor = recipients(RaMode::Any);
        let protect = recipients(RaMode::Optimal);
        if !monitor.is_empty() && (c.new.is_some() || c.old.is_some()) {
            let imported = |r: &&Rte| r.is_imported();
            let paths =
                Change { new: c.new.filter(imported), old: c.old.filter(imported), ..Change::default() };
            self.postpone_announcement(t, RaMode::Any, seq, n, &paths, None, monitor, false);
        }
        if !protect.is_empty() && ty != RaMode::Any {
            let unchanged =
                c.old_best.zip(c.new_best).is_some_and(|(a, b)| a.is_valid() && a.is_same_version(b));
            if !unchanged {
                let seq = self.tables[t].next_seq();
                self.announce_protection(t, seq, n, c, protect);
            }
        }
        true
    }

    /// The old export can be any formerly unresolved route. Keep both sets
    /// until the channel's protocol is free to check its targets and policy.
    #[cold]
    fn announce_protection(&mut self, t: TableId, seq: u64, n: &NetAddr, c: &Change<'_>, to: Listeners) {
        let current = self.tables[t].fib.find(n).map(|net| &net.routes);
        let paths = || current.into_iter().flat_map(Routes::iter);
        let old;
        let before = match c.before {
            Some(before) => before,
            None => {
                old = paths()
                    .filter(|r| c.new.is_none_or(|new| new.id != r.id))
                    .chain(c.old)
                    .cloned()
                    .collect();
                &old
            }
        };
        let candidates = match current.and_then(Routes::first).filter(|r| r.is_valid()) {
            Some(best) => std::iter::once(best.clone()).collect(),
            None => paths().filter(|r| r.is_unresolved()).cloned().collect(),
        };
        let change = Change { before: Some(before), ..Change::default() };
        self.postpone_announcement(
            t,
            RaMode::Accepted,
            seq,
            n,
            &change,
            Some(Box::new(candidates)),
            to,
            false,
        );
    }
    /// Announce changes of several routes of a network made at once, and then their
    /// common effect. Nobody may react before all of them are in the queue, for the
    /// table has its final content already.
    pub(crate) fn rte_announce_together<'a>(
        &mut self,
        t: TableId,
        n: &NetAddr,
        changes: impl Iterator<Item = Change<'a>>,
        effect: Change<'a>,
    ) {
        let is_announcing = std::mem::replace(&mut self.tables[t].announcing, true);
        for c in changes {
            self.rte_announce(t, RaMode::Any, n, &c);
        }
        self.rte_announce(t, RaMode::Undef, n, &effect);
        self.tables[t].announcing = is_announcing;
    }
    /// Channels which export routes are collected again, when they are needed. Many
    /// channels may come or go before that.
    pub(crate) fn rt_update_listeners(&mut self, t: TableId) {
        self.settle_kept_changes(t);
        self.tables[t].listeners_changed = true;
    }
    /// Channels which export routes.
    #[inline]
    pub(super) fn rt_listeners(&mut self, t: TableId) -> Rc<ListenerList> {
        if self.tables[t].listeners_changed {
            self.rt_find_listeners_again(t);
        }
        debug_assert!(self.is_listener_list_right(t), "channel_set_export_state was not used");
        self.tables[t].listeners.clone()
    }
    /// Collect channels which export routes, in the order of channels.
    #[cold]
    fn rt_find_listeners_again(&mut self, t: TableId) {
        self.tables[t].listeners_changed = false;
        let list = ListenerList::new(self, self.rt_find_listeners(t));
        self.tables[t].listeners = Rc::new(list);
    }
    fn rt_find_listeners(&self, t: TableId) -> Vec<Listener> {
        let of_channel = |ch: &ChannelId| {
            let c = self.channels.get(*ch).filter(|c| c.export_state != ExportState::Down)?;
            let with_copy = self.protos.get(c.proto).and_then(|p| p.class.with_copy);
            let (by_targets, hears_unresolved) = (c.is_told_by_targets(), c.rt.hears_unresolved);
            Some(Listener { ch: *ch, proto: c.proto, mode: c.ra_mode, with_copy, by_targets, hears_unresolved })
        };
        self.tables[t].channels.iter().filter_map(of_channel).collect()
    }
    /// May the channel hear about many networks in any order? Pipes and VRFs pass them to
    /// another table, so it depends on all channels which hear about them there.
    pub(super) fn takes_any_order(&self, ch: ChannelId) -> bool {
        if self.channels[ch].net_type.is_validation() {
            return false;
        }
        /// It is not worth looking for all of them otherwise.
        const MIN: usize = 1024;
        let mut seen = vec![self.channels[ch].table];
        let is_large = self.tables[seen[0]].fib.len() >= MIN;
        self.passes_any_order(ch, is_large, &mut seen)
    }
    fn passes_any_order(&self, ch: ChannelId, is_large: bool, seen: &mut Vec<TableId>) -> bool {
        let from = &self.channels[ch];
        if from.out_limit.config.restricts() {
            return false;
        }
        let Some(p) = self.protos.get(from.proto) else { return false };
        let is_target = |to: &Channel| match p.class.id {
            ProtoClassId::Pipe => true,
            // In the other direction, routes get labels in the order in which they come.
            ProtoClassId::L3vpn => from.net_type.is_vpn() && to.net_type.is_ip(),
            _ => false,
        };
        let others = p.channels.iter().filter(|c| **c != ch).map(|c| &self.channels[*c]);
        let mut targets = others.filter(|c| is_target(c)).peekable();
        if p.any_order || !is_large || targets.peek().is_none() {
            return p.any_order;
        }
        targets.all(|to| {
            // A limit accepts the first routes.
            if to.has_import_limit() {
                return false;
            }
            // Pipes may form a cycle.
            if seen.contains(&to.table) {
                return true;
            }
            seen.push(to.table);
            // These protocols do not take back what they have passed.
            let listeners = self.rt_find_listeners(to.table);
            listeners.iter().filter(|l| l.proto != from.proto).all(|l| self.passes_any_order(l.ch, true, seen))
        })
    }
    fn is_listener_list_right(&self, t: TableId) -> bool {
        let known = self.tables[t].listeners.items.iter().map(|l| (l.ch, l.mode, l.by_targets));
        self.rt_find_listeners(t).iter().map(|l| (l.ch, l.mode, l.by_targets)).eq(known)
    }
    /// Other users of the table than channels.
    #[cold]
    pub(super) fn notify_watchers(&mut self, t: TableId, about: Aspects, n: &NetAddr, c: &Change<'_>) {
        if about.best {
            self.trace_best(t, n, c.new_best);
        }
        // A more-specific backup can invalidate a FlowSpec rule as well.
        self.rt_flowspec_notify(t, n);
        // A recursive route beside the best one matters unless that is recursive, too.
        let is_recursive = |r: Option<&Rte>| r.is_some_and(|r| r.attrs.own_hostentry(t).is_some());
        let is_important =
            about.best || !is_recursive(c.new_best) && (is_recursive(c.new) || is_recursive(c.old));
        self.rt_notify_hostcache(t, n, is_important);
        if c.new.is_some() || c.old.is_none_or(|r| !r.discarded_authorization(n)) {
            self.rt_schedule_notify(t);
        }
    }
    #[cold]
    fn snapshot(&self, t: TableId, n: &NetAddr) -> Box<Routes> {
        Box::new(self.tables[t].fib.find(n).map(|net| net.routes.clone()).unwrap_or_default())
    }
    #[cold]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn postpone_announcement(
        &mut self,
        t: TableId,
        ty: RaMode,
        seq: u64,
        n: &NetAddr,
        c: &Change<'_>,
        routes: Option<Box<Routes>>,
        to: Listeners,
        is_private: bool,
    ) {
        for ch in &to {
            self.channels[*ch].rt.waiting += 1;
        }
        let waiting = &mut self.tables[t].waiting;
        // Channels which were told about this change at once may have caused others,
        // which are in the queue already.
        let is_older = |a: &Announce| a.seq < seq;
        let place = match waiting.back() {
            Some(last) if !is_older(last) => waiting.partition_point(is_older),
            _ => waiting.len(),
        };
        let change = Announce {
            table: t,
            ty,
            net: n.clone(),
            new: c.new.cloned(),
            old: c.old.cloned(),
            new_best: c.new_best.cloned(),
            old_best: c.old_best.cloned(),
            before: c.before.map(|r| Box::new(r.clone())),
            routes,
            seq,
            trail: self.rt.trail.clone(),
            to,
        };
        waiting.insert(place, change);
        self.postpone(Deferred::Announce(t, seq), is_private);
    }
    /// A running protocol imports routes to the table which it listens to. If it
    /// would just refuse the change, there is no need to tell it. This accounts the
    /// refusal then. `routes` are all routes of the network unless they are in the table.
    pub(super) fn is_own_change(
        &mut self,
        ch: ChannelId,
        mode: RaMode,
        n: &NetAddr,
        c: &Change<'_>,
        routes: Option<&Routes>,
    ) -> bool {
        let pid = self.channels[ch].proto;
        let (new, old) = match mode {
            RaMode::Optimal => (c.new_best, c.old_best),
            RaMode::Any => (c.new, c.old),
            RaMode::Accepted if !c.may_reorder() => (c.new, c.old),
            _ => return false,
        };
        let is_foreign = |r: &&Rte| r.sender_proto(self) != pid;
        if !self.protos.get(pid).is_some_and(|p| p.rejects_own)
            || new.is_some_and(|r| is_foreign(&r))
            || old.filter(is_foreign).is_some_and(|r| self.is_exported(ch, r))
        {
            return false;
        }
        // Another route may be exported in this mode. If it is before the new one, that is
        // not examined.
        let (is_update, new) = match mode {
            RaMode::Accepted => {
                let mut routes = self.present_routes(ch, n, routes).peekable();
                let is_update = routes.peek().is_some();
                let mut places = routes.take_while(|r| !self.is_exported(ch, r));
                (is_update, new.filter(|new| places.any(|r| r.id == new.id)))
            }
            _ => (new.is_some(), new),
        };
        self.count_received(ch, is_update);
        if let Some(r) = new {
            self.channels[ch].stats.exp_updates_rejected += 1;
            self.rte_trace_out(D_FILTERS, ch, n, r, "rejected by protocol");
        }
        true
    }
    /// Valid routes of a changed network: the given copy, or those in the table.
    fn present_routes<'a>(
        &'a self,
        ch: ChannelId,
        n: &NetAddr,
        copy: Option<&'a Routes>,
    ) -> impl Iterator<Item = &'a Rte> + Clone + use<'a> {
        let of_table = || self.tables[self.channels[ch].table].fib.find(n).map(|net| &net.routes);
        let protected = self.channels[ch].rt.hears_unresolved;
        copy.or_else(of_table)
            .into_iter()
            .flat_map(Routes::iter)
            .take_while(move |r| r.is_valid() || protected && r.is_unresolved())
    }
    /// Number of the oldest waiting change.
    pub(crate) fn rt_oldest_change(&self, t: TableId) -> Option<u64> {
        self.tables.get(t)?.waiting.front().map(|a| a.seq)
    }
    /// Protocol which cannot be told about the oldest waiting change before its own
    /// calls.
    pub(crate) fn rt_receiver_with_calls(&self, t: TableId) -> Option<ProtoId> {
        let to = &self.tables.get(t)?.waiting.front()?.to;
        let mut protos = to.iter().filter_map(|ch| Some(self.channels.get(*ch)?.proto));
        protos.find(|p| self.protos.get(*p).is_some_and(|p| p.own_calls > 0))
    }
    /// The oldest waiting change can be announced although some hook is running.
    pub(crate) fn rt_can_process_announce(&self, t: TableId) -> bool {
        let Some(tab) = self.tables.get(t) else { return true };
        let is_ready = |ch: &ChannelId| {
            let p = self.channels.get(*ch).and_then(|c| self.protos.get(c.proto));
            p.is_none_or(|p| p.may_be_notified())
        };
        // Changes of one table are announced one after another.
        !tab.announcing && tab.waiting.front().is_none_or(|a| a.to.iter().all(is_ready))
    }

    /// Report a changed best route if the option `debug` of the table asks for it.
    fn trace_best(&self, t: TableId, n: &NetAddr, best: Option<&Rte>) {
        let tab = &self.tables[t];
        if tab.debug & D_ROUTES == 0 {
            return;
        }
        let Some(r) = best else {
            return table_trace(tab, D_ROUTES, format_args!("no route to {n}"));
        };
        let from = self.protos.get(r.sender_proto(self)).map_or("", |p| &p.name);
        let (src, dest) = (&r.src, r.attrs.dest.name());
        let ids = format_args!("{}L {}G", src.local_id(), src.global_id);
        table_trace(tab, D_ROUTES, format_args!("best route to {n} {ids} {dest} from {from}"));
    }
    /// Account a change of the best route, given by the channels which imported them.
    pub(super) fn count_preferred(&mut self, new: Option<ShortId<Channel>>, old: Option<ShortId<Channel>>) {
        if new == old {
            return;
        }
        let [new, old] = [new, old].map(|ch| self.channels.id_of(ch.unwrap_or(ShortId::NONE)));
        if let Some(c) = self.channels.get_mut(new) {
            c.stats.pref_routes += 1;
        }
        if let Some(c) = self.channels.get_mut(old) {
            c.stats.pref_routes = c.stats.pref_routes.saturating_sub(1);
        }
    }

    /// Announce the oldest waiting change to all channels of the table.
    pub(crate) fn rt_process_announce(&mut self, t: TableId) {
        // The table may be gone, with everything that waited.
        let Some(tab) = self.tables.get_mut(t) else { return };
        let Some(a) = tab.waiting.pop_front() else { return };
        for ch in &a.to {
            if let Some(c) = self.channels.get_mut(*ch) {
                c.rt.waiting = c.rt.waiting.saturating_sub(1);
            }
        }
        let c = Change {
            new: a.new.as_ref(),
            old: a.old.as_ref(),
            new_best: a.new_best.as_ref(),
            old_best: a.old_best.as_ref(),
            before: a.before.as_deref(),
        };
        let trail = std::mem::replace(&mut self.rt.trail, a.trail);
        let about = Aspects::new(a.ty, &c);
        self.tables[t].announcing = true;
        let source = self.rt.source.replace(t);
        for id in &a.to {
            // A channel which started its export after the change gets the result by
            // its feed. One whose export was stopped has forgotten everything.
            let Some(ch) = self.channels.get(*id) else { continue };
            // The protected snapshot contains just the winner when there
            // is one. Otherwise check the waiting paths until one matches.
            let mode = match ch.ra_mode.for_net(&a.net) {
                RaMode::Optimal if ch.rt.hears_unresolved && a.ty == RaMode::Accepted => RaMode::Accepted,
                mode => mode,
            };
            // Without the routes which it needs, the mode was changed in the meantime. Such
            // a change of configuration causes a new feed.
            let is_other_mode = mode.needs_routes() && a.routes.is_none();
            let knows = ch.table != t || a.seq <= ch.rt.export_start || is_other_mode;
            if !knows && ch.export_state != ExportState::Down && about.concern(mode) {
                let with_copy = self.protos.get(ch.proto).and_then(|p| p.class.with_copy);
                let l =
                    Listener { ch: *id, proto: ch.proto, mode, with_copy, by_targets: false, hears_unresolved: false };
                self.announce_to(l, mode, about, &a.net, &c, a.routes.as_deref());
            }
        }
        (self.rt.source, self.rt.trail) = (source, trail);
        if let Some(tab) = self.tables.get_mut(t) {
            tab.announcing = false;
            tab.reuse_released_ids();
        }
    }

    /// Announce a change to a channel. `routes` are missing when the mode of the
    /// channel was changed in the meantime. Such a change of configuration causes a
    /// new feed.
    pub(super) fn announce_to(
        &mut self,
        l: Listener,
        mode: RaMode,
        about: Aspects,
        net: &NetAddr,
        c: &Change<'_>,
        routes: Option<&Routes>,
    ) {
        if let Some(with_copy) = l.with_copy {
            let mut notify = |inst: &mut dyn Proto, core: &mut Core| {
                core.notify(inst, l.ch, mode, about, net, c, routes);
                core.rte_updates_done();
            };
            return with_copy(self, l.proto, &mut notify);
        }
        // This is the most frequent call of a hook, so it does without closures.
        let Some(mut inst) = self.protos.get_mut(l.proto).and_then(|p| p.inst.take()) else { return };
        self.notify(&mut *inst, l.ch, mode, about, net, c, routes);
        self.rte_updates_done();
        if let Some(p) = self.protos.get_mut(l.proto) {
            p.inst = Some(inst);
        }
    }

    /// Announce a change by an instance.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn notify(
        &mut self,
        inst: &mut dyn Proto,
        ch: ChannelId,
        mode: RaMode,
        about: Aspects,
        net: &NetAddr,
        c: &Change<'_>,
        routes: Option<&Routes>,
    ) {
        let mut to = Notification { inst, ch, net, refeed: false };
        self.rt_notify(&mut to, mode, about, c, routes);
    }
    #[inline]
    fn rt_notify(
        &mut self,
        to: &mut Notification<'_>,
        mode: RaMode,
        about: Aspects,
        c: &Change<'_>,
        routes: Option<&Routes>,
    ) {
        match (mode, routes) {
            (RaMode::Optimal, _) => self.rt_notify_basic(to, c.new_best, c.old_best),
            (RaMode::Any, _) => self.rt_notify_any(to, c.new, c.old),
            (RaMode::Accepted, _) => self.rt_notify_accepted(to, routes, c),
            (RaMode::Merged, Some(routes)) => {
                // Is the change relevant to the merged route?
                let affects = |best: Option<&Rte>, r: Option<&Rte>| {
                    best.zip(r).is_some_and(|(best, r)| rte_mergable(self, best, r))
                };
                if about.more || about.best || affects(c.new_best, c.new) || affects(c.old_best, c.old) {
                    self.rt_notify_merged(to, routes, c);
                }
            }
            _ => {}
        }
    }

    /// Announce a route in the modes `Optimal` and `Any`.
    #[inline]
    pub(super) fn notify_basic(
        &mut self,
        inst: &mut dyn Proto,
        ch: ChannelId,
        mode: RaMode,
        net: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
    ) {
        let mut to = Notification { inst, ch, net, refeed: false };
        match mode {
            RaMode::Any => self.rt_notify_any(&mut to, new, old),
            _ => self.rt_notify_basic(&mut to, new, old),
        }
    }
    /// Receivers of all routes know them by their sources. When a route is replaced by one
    /// from another source, which is what `aggregator` does, they are told about two changes.
    /// C announces only the new route, so the old one stays in the next table behind a pipe
    /// and at neighbors with ADD-PATH.
    #[inline]
    fn rt_notify_any(&mut self, to: &mut Notification<'_>, new: Option<&Rte>, old: Option<&Rte>) {
        let has_other_source = |new: &Rte| old.is_some_and(|old| !Rc::ptr_eq(&new.src, &old.src));
        if new.is_some_and(has_other_source) {
            self.rt_notify_basic(to, None, old);
            return self.rt_notify_basic(to, new, None);
        }
        self.rt_notify_basic(to, new, old)
    }
    /// A failed pipe filter may be waiting for an interface even when there
    /// is no exported route. The source withdrawal cancels that wait.
    pub(super) fn forget_pipe_input(&mut self, ch: ChannelId, n: &NetAddr, old: Option<&Rte>) {
        if let (Some(old), Some(dst)) = (old, self.pipe_peer(ch)) {
            self.policy_wait(dst, n, &old.src, None);
        }
    }

    /// `rt_notify_basic`
    fn rt_notify_basic(&mut self, to: &mut Notification<'_>, new: Option<&Rte>, old: Option<&Rte>) {
        if new.is_none() {
            self.forget_pipe_input(to.ch, to.net, old);
        }
        let c = &mut self.channels[to.ch];
        if c.is_unknown_removal(new, old) {
            return;
        }
        let Some(new) = new else {
            c.stats.exp_withdraws_received += 1;
            return self.do_rt_notify(to, None, old);
        };
        c.stats.exp_updates_received += 1;
        let old = old.filter(|r| c.export_map.test(r.id));
        let compares = c.compares_versions();
        let new = self.export_filter(to.inst, to.ch, to.net, new, false);
        if new.is_some() || old.is_some() {
            let compared = old.filter(|_| compares && new.is_some());
            let exported = compared.and_then(|r| self.export_filter(to.inst, to.ch, to.net, r, true));
            self.do_rt_notify(to, new, exported.as_deref().or(old));
        }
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
    /// If other routes can trade places, check everything ahead of the
    /// unchanged export. A bulk change or feed checks all routes.
    ///
    /// Without a copy of routes, those in the table are used.
    fn rt_notify_accepted(&mut self, to: &mut Notification<'_>, copy: Option<&Routes>, change: &Change<'_>) {
        let ch = to.ch;
        let old_changed = change.old.filter(|r| self.is_exported(ch, r));
        let is_repeated = change.before.is_some() || old_changed.is_some();
        let (has_routes, old_best, places) = {
            let mut routes = self.present_routes(ch, to.net, copy);
            let has_routes = routes.clone().next().is_some();
            let find_exported = |l: &mut dyn Iterator<Item = &Rte>| {
                l.enumerate().find(|(_, r)| self.is_exported(ch, r)).map(|(i, r)| (i, r.clone()))
            };
            // At most one route is exported, so nobody searches it when it is the changed one.
            let exported = match (old_changed, change.before) {
                (Some(r), _) => Some((0, r.clone())),
                (None, Some(l)) => find_exported(&mut l.iter()),
                (None, None) => find_exported(&mut routes.clone()),
            };
            // Places of routes which may replace the exported one
            let end = exported.as_ref().map_or(usize::MAX, |(i, _)| *i);
            let places = if is_repeated {
                0..usize::MAX
            } else if change.may_reorder() {
                0..end
            } else {
                let mut better = routes.by_ref().take(end);
                change.new.and_then(|new| better.position(|r| r.id == new.id)).map_or(0..0, |i| i..i + 1)
            };
            (has_routes, exported.map(|(_, r)| r), places)
        };
        self.count_received(ch, has_routes);

        // The filter usually accepts one of the first ones, so few of them are copied.
        let (mut start, mut size) = (places.start, 1);
        while start < places.end {
            let some: SmallVec<[Rte; 2]> =
                self.present_routes(ch, to.net, copy).skip(start).take(size.min(places.end - start)).cloned().collect();
            if some.is_empty() {
                break;
            }
            for r in &some {
                if let Some(new) = self.export_filter(to.inst, ch, to.net, r, false) {
                    return self.do_rt_notify(to, Some(new), old_best.as_ref());
                }
            }
            (start, size) = (start + size, 2 * size);
        }
        if is_repeated {
            self.do_rt_notify(to, None, old_best.as_ref());
        }
    }

    /// Announce the best route with merged next hops (`rt_notify_merged`).
    fn rt_notify_merged(&mut self, to: &mut Notification<'_>, routes: &Routes, c: &Change<'_>) {
        self.count_received(to.ch, routes.valid().next().is_some());
        let new = self.rt_export_merged(to.inst, to.ch, to.net, routes, false);
        let old = c.old_best.filter(|r| self.is_exported(to.ch, r));
        let compared = old.filter(|_| new.is_some() && self.channels[to.ch].compares_versions());
        let exported = compared.and_then(|best| {
            // Routes before the change. The order matters just for the best one.
            let is_other = |r: &&Rte| r.id != best.id;
            let (all, replaced) = match c.before {
                Some(before) => (before, None),
                None => (routes, c.new.map(|r| r.id)),
            };
            let kept = all.valid().filter(|r| Some(r.id) != replaced);
            let others = kept.chain(c.old.filter(|_| c.before.is_none())).filter(is_other);
            self.export_merged(to.inst, to.ch, to.net, std::iter::once(best).chain(others), true)
        });
        self.do_rt_notify(to, new, exported.as_deref().or(old));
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

    /// The hook `preexport` of a protocol, which does not have to know about discard routes.
    pub(crate) fn ask_preexport(
        &mut self,
        inst: &mut dyn Proto,
        ch: ChannelId,
        n: &NetAddr,
        r: &Rte,
        silent: bool,
    ) -> PreExport {
        let verdict =
            if silent { inst.preexport(self, ch, n, r) } else { inst.preexport_update(self, ch, n, r) };
        if !r.attrs.is_discard() {
            return verdict;
        }
        match self.protos[self.channels[ch].proto].class.id {
            ProtoClassId::Kernel | ProtoClassId::Pipe => verdict,
            _ => PreExport::Reject,
        }
    }
    /// Pass a route through the `preexport` hook and the export filter
    /// (`export_filter`). `silent` suppresses statistics and messages.
    fn export_filter<'r>(
        &mut self,
        inst: &mut dyn Proto,
        ch: ChannelId,
        n: &NetAddr,
        r: &'r Rte,
        silent: bool,
    ) -> Option<Cow<'r, Rte>> {
        if self.is_kept_from(ch, n) {
            if !silent {
                self.channels[ch].stats.exp_updates_rejected += 1;
                self.rte_trace_out(D_FILTERS, ch, n, r, "rejected [not installed]");
            }
            return None;
        }
        match self.ask_preexport(inst, ch, n, r, silent) {
            PreExport::Accept => {
                if !silent {
                    self.rte_trace_out(D_FILTERS, ch, n, r, "forced accept by protocol");
                }
                return Some(Cow::Borrowed(r));
            }
            PreExport::Process => {}
            v => {
                if !silent {
                    self.channels[ch].stats.exp_updates_rejected += 1;
                    if v == PreExport::Reject {
                        self.rte_trace_out(D_FILTERS, ch, n, r, "rejected by protocol");
                    }
                }
                return None;
            }
        }
        let protected = r.attrs.is_vpn_protection();
        let mut r = Cow::Borrowed(r);
        // A copied gateway changes only when its source exports a new
        // decision. A gateway chosen by this pipe's filter is watched here.
        let dst = if silent { None } else { self.pipe_peer(ch) };
        if dst.is_some() && r.flags.contains(RteFlags::WATCHED) {
            r.to_mut().flags.remove(RteFlags::WATCHED);
        }
        let mut run = || match &self.channels[ch].out_filter {
            FilterRef::Accept => true,
            // BGP replaces an undefined filter while reading the configuration. If
            // one got here, nothing may leak.
            FilterRef::Reject | FilterRef::Undef => false,
            f => self.f_with_export(ch, |core| core.f_run_shared(f, n, &mut r, silent)) == FilterResult::Accept,
        };
        let is_accepted = if let Some(dst) = dst {
            let (accepted, missing) = self.track_policy(run);
            self.policy_wait(dst, n, &r.src, missing);
            accepted
        } else {
            run()
        };
        if !is_accepted {
            if !silent {
                self.channels[ch].stats.exp_updates_filtered += 1;
                self.rte_trace_out(D_FILTERS, ch, n, &r, "filtered out");
            }
            return None;
        }
        if protected {
            if let Cow::Owned(r) = &mut r {
                r.protect_vpn();
            }
        }
        if !inst.postexport(self, ch, n, &r, silent) {
            if !silent {
                self.channels[ch].stats.exp_updates_rejected += 1;
                self.rte_trace_out(D_FILTERS, ch, n, &r, "rejected after export filter");
            }
            return None;
        }
        Some(r)
    }

    /// Apply the export limit and the export table, account the change and pass
    /// it to the protocol (`do_rt_notify`).
    fn do_rt_notify(&mut self, to: &mut Notification<'_>, new: Option<Cow<'_, Rte>>, old: Option<&Rte>) {
        let (new, ch) = (new.as_deref(), to.ch);
        if new.is_none() && old.is_none() {
            return;
        }
        let c = &mut self.channels[ch];
        // Usually there is neither of them.
        let (has_limit, has_table) = (c.out_limit.config.action != LimitAction::None, c.out_table.is_some());
        if let (Some(new), None, true) = (new, old, has_limit) {
            if !self.is_within_limit(ch, LimitDir::Out, self.channels[ch].stats.exp_routes) {
                self.channels[ch].stats.exp_updates_rejected += 1;
                self.rte_trace_out(D_FILTERS, ch, to.net, new, "rejected [limit]");
                return;
            }
        }
        if has_table {
            let record = new.map(|r| {
                let mut copy = r.clone();
                if let Some(attr) = to.inst.export_table_attr(ch, r) {
                    copy.attrs_mut().eattrs.set(attr);
                }
                copy
            });
            if !self.store_export(ch, to.net, record, old, to.refeed) {
                return;
            }
        }

        let c = &mut self.channels[ch];
        let (r, msg) = match (new, old) {
            (Some(new), Some(old)) => {
                if new.id != old.id {
                    c.export_map.clear(old.id);
                    c.export_map.set(new.id);
                }
                (new, "replaced")
            }
            (Some(new), None) => {
                c.export_map.set(new.id);
                c.stats.exp_routes += 1;
                (new, "added")
            }
            (None, Some(old)) => {
                c.export_map.clear(old.id);
                c.stats.exp_routes = c.stats.exp_routes.saturating_sub(1);
                (old, "removed")
            }
            (None, None) => return,
        };
        if new.is_some() {
            c.stats.exp_updates_accepted += 1;
        } else {
            c.stats.exp_withdraws_accepted += 1;
        }
        self.rte_trace_out(D_ROUTES, ch, to.net, r, msg);
        to.inst.rt_notify(self, ch, to.net, new, old);
    }

    /// Best route with next hops of others merged (`rt_export_merged`). Next hops
    /// of the best route are always present, those of others are added up to the
    /// limit of the channel.
    pub fn rt_export_merged<'r>(
        &mut self,
        inst: &mut dyn Proto,
        ch: ChannelId,
        n: &NetAddr,
        routes: &'r Routes,
        silent: bool,
    ) -> Option<Cow<'r, Rte>> {
        self.export_merged(inst, ch, n, routes.valid(), silent)
    }
    fn export_merged<'r>(
        &mut self,
        inst: &mut dyn Proto,
        ch: ChannelId,
        n: &NetAddr,
        routes: impl Iterator<Item = &'r Rte>,
        silent: bool,
    ) -> Option<Cow<'r, Rte>> {
        let mut others = routes;
        let best0 = others.next()?;
        let mut best = self.export_filter(inst, ch, n, best0, silent)?;
        if best.attrs.dest != Rtd::Unicast {
            return Some(best);
        }

        // Those of the best route, which stay, may be among the first ones. A neighbor may send
        // thousands of paths, so no others are collected.
        let limit = self.channels[ch].merge_limit as usize;
        let max = limit + best.attrs.nh.len();
        let mut added = Nexthops::new();
        for r in others {
            if !rte_mergable(self, best0, r) {
                continue;
            }
            let r = self.export_filter(inst, ch, n, r, true).filter(|r| r.attrs.dest == Rtd::Unicast);
            let is_new = |x: &Nexthop| added.binary_search_by(|a| nexthop_cmp(a, x)).is_err_and(|i| i < max);
            if let Some(r) = r.filter(|r| r.attrs.nh.iter().any(is_new)) {
                added = nexthop_merge(&added, &r.attrs.nh, max);
            }
        }
        added.retain(|x| !best.attrs.nh.iter().any(|y| x.equal(y)));
        added.truncate(limit.saturating_sub(best.attrs.nh.len()));
        if !added.is_empty() {
            let nh = nexthop_merge(&best.attrs.nh, &added, usize::MAX);
            best.to_mut().attrs_mut().nh = nh;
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
        match self.ask_preexport(inst, ch, n, &r, true) {
            PreExport::Accept => true,
            PreExport::Process => {
                let accepted = match filter {
                    FilterRef::Accept => true,
                    FilterRef::Reject | FilterRef::Undef => false,
                    f => {
                        self.f_with_export(ch, |core| core.f_run(f, n, &mut r, true)) == FilterResult::Accept
                    }
                };
                accepted && inst.postexport(self, ch, n, &r, true)
            }
            _ => false,
        }
    }

    /// The dependency belongs to the importing channel. Repeat the real export
    /// of just its source path, without starting a feed or resetting limits.
    pub(crate) fn replay_pipe_input(&mut self, dst: ChannelId, n: &NetAddr, src: &Rc<RteSrc>) {
        let Some(ch) = self.pipe_peer(dst) else { return };
        let c = &self.channels[ch];
        if c.export_state == ExportState::Down || self.channels[dst].state != ChState::Up {
            return;
        }
        let (t, pid) = (c.table, c.proto);
        let current = self.tables[t].fib.find(n).and_then(|net| net.find_src(src));
        let Some(r) = current.filter(|r| r.is_valid() && r.sender_proto(self) != pid).cloned() else {
            return;
        };
        let Some(with_copy) = self.protos[pid].class.with_copy else { return };
        let was_announcing = std::mem::replace(&mut self.tables[t].announcing, true);
        let source = self.rt.source.replace(t);
        with_copy(self, pid, &mut |inst, core| {
            core.damping_refresh_route(dst, n, src);
            // rt_notify_basic checks the export map before using the old value.
            core.notify_basic(inst, ch, RaMode::Any, n, Some(&r), Some(&r));
            core.rte_updates_done();
        });
        self.rt.source = source;
        let tab = &mut self.tables[t];
        tab.announcing = was_announcing;
        tab.reuse_released_ids();
    }

    /// Announce present routes of a network to a channel, which did not get them, or withdraw them
    /// with `is_withdraw`, although nothing has changed in the table.
    pub(super) fn export_again(&mut self, ch: ChannelId, t: TableId, n: &NetAddr, routes: &Routes, is_withdraw: bool) {
        let Some(best) = routes.first() else { return };
        let was_announcing = std::mem::replace(&mut self.tables[t].announcing, true);
        let source = self.rt.source.replace(t);
        self.with_inst(self.channels[ch].proto, |inst, core| {
            let mut to = Notification { inst, ch, net: n, refeed: false };
            let mode = core.channels[ch].ra_mode.for_net(n);
            for r in routes.iter().filter(|_| is_withdraw || mode == RaMode::Any) {
                // Some may be exported when the routes were unwanted just for a moment.
                match core.is_exported(ch, r) {
                    true if is_withdraw => core.rt_notify_basic(&mut to, None, Some(r)),
                    false if !is_withdraw => core.rt_notify_basic(&mut to, Some(r), None),
                    _ => {}
                }
            }
            if !is_withdraw && !core.is_exported(ch, best) {
                match mode {
                    RaMode::Undef | RaMode::Flood | RaMode::Any => {}
                    RaMode::Optimal => core.rt_notify_basic(&mut to, Some(best), None),
                    RaMode::Accepted => {
                        let feed = Change { before: Some(routes), ..Change::default() };
                        core.rt_notify_accepted(&mut to, Some(routes), &feed);
                    }
                    RaMode::Merged => core.rt_notify_merged(&mut to, routes, &Change::default()),
                }
            }
            core.rte_updates_done();
        });
        self.rt.source = source;
        let tab = &mut self.tables[t];
        tab.announcing = was_announcing;
        tab.reuse_released_ids();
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
        let Some(c) = self.channels.get(ch).filter(|c| c.export_state == ExportState::Feeding) else {
            return false;
        };
        let t = c.table;
        let position = c.feed_active;
        if position.is_none() {
            self.begin_refeed(ch);
        }
        let mut cursor = position.unwrap_or_else(|| match self.takes_any_order(ch) {
            true => self.tables[t].fib.cursor_of_slots(),
            false => FibCursor::default(),
        });
        self.channels[ch].feed_active = Some(cursor);
        let is_bgp = self.protos[self.channels[ch].proto].class.id == ProtoClassId::Bgp;
        let depth = if is_bgp { Depth::Attributes } else { Depth::Routes };
        let (mut count, mut unwanted) = (0, Unwanted::default());
        loop {
            // The channel has to know about previous changes of a network before it
            // is fed, otherwise it would hear about them once more in a wrong
            // order. Others get consequences of the feed as they come.
            self.run_deferred();
            // Anything could have stopped or restarted the feed.
            if !self.is_feeding_from(ch, t, cursor) {
                return false;
            }
            // It ends now when there is nothing more. Otherwise a feed of a table which is just
            // being filled through a pipe at the same pace would never catch up, and the
            // channel would be told about each new route twice.
            if count >= ROUTES_PER_RUN && self.tables[t].fib.next(&mut { cursor }).is_some() {
                return false;
            }
            let batch = self.tables[t].walk_batch(&mut cursor, depth);
            if batch.is_empty() {
                if super::replay::Replay::next_pass(&mut self.channels[ch].rt.feed_pass) {
                    cursor = FibCursor::default();
                    self.channels[ch].feed_active = Some(cursor);
                    continue;
                }
                self.channels[ch].feed_active = None;
                return true;
            }
            self.channels[ch].feed_active = Some(cursor);
            let mut rest = &batch[..];
            while !rest.is_empty() {
                let (nets, routes) = self.feed_nets(ch, t, rest, cursor, &mut unwanted);
                rest = &rest[nets..];
                count += routes;
                self.run_deferred();
                if !self.is_feeding_from(ch, t, cursor) {
                    return false;
                }
            }
        }
    }
    fn is_feeding_from(&self, ch: ChannelId, t: TableId, cursor: FibCursor) -> bool {
        self.channels.get(ch).is_some_and(|c| {
            c.table == t && c.export_state == ExportState::Feeding && c.feed_active == Some(cursor)
        })
    }

    /// Feed networks until something has been put to the queue, at least one. Returns
    /// the number of networks and of announced routes.
    fn feed_nets(
        &mut self,
        ch: ChannelId,
        t: TableId,
        slots: &[u32],
        cursor: FibCursor,
        unwanted: &mut Unwanted,
    ) -> (usize, usize) {
        let (mut nets, mut routes) = (0, 0);
        // Changes caused by the feed wait until the end, as the feed goes on with present
        // routes of a network.
        self.tables[t].announcing = true;
        let source = self.rt.source.replace(t);
        self.with_inst(self.channels[ch].proto, |inst, core| {
            for slot in slots {
                nets += 1;
                routes += core.feed_net(inst, ch, t, *slot, cursor, unwanted);
                if !core.deferred.is_empty() || !core.is_feeding_from(ch, t, cursor) {
                    break;
                }
            }
            core.rte_updates_done();
        });
        self.rt.source = source;
        let tab = &mut self.tables[t];
        tab.announcing = false;
        tab.reuse_released_ids();
        (nets.max(1), routes)
    }
    /// Returns the number of announced routes.
    fn feed_net(
        &mut self,
        inst: &mut dyn Proto,
        ch: ChannelId,
        t: TableId,
        slot: u32,
        cursor: FibCursor,
        unwanted: &mut Unwanted,
    ) -> usize {
        let c = &mut self.channels[ch];
        let hears_unresolved = c.rt.hears_unresolved;
        let is_heard = |r: &&Rte| r.is_valid() || hears_unresolved && r.is_unresolved();
        let has_some = |net: &&super::Net| net.routes.iter().any(|r| is_heard(&r));
        let Some(net) = self.tables[t].fib.slot(slot).filter(has_some) else { return 0 };
        let mode = match c.ra_mode.for_net(&net.addr) {
            RaMode::Optimal if hears_unresolved && net.best().is_none() => RaMode::Accepted,
            mode => mode,
        };
        if c.rt.feed_pass.is_none()
            && matches!(mode, RaMode::Optimal | RaMode::Any)
            && !self.traces_routes
            && (mode == RaMode::Optimal || !hears_unresolved)
        {
            let routes = net.valid().take(if mode == RaMode::Any { usize::MAX } else { 1 });
            let mut is_unwanted = |r: &Rte| unwanted.contains(c, &r.attrs) || inst.is_unwanted(ch, &net.addr, r);
            if routes.clone().all(|r| !c.export_map.test(r.id) && is_unwanted(r)) {
                let count = routes.count();
                c.stats.exp_updates_received += count as u32;
                c.stats.exp_updates_rejected += count as u32;
                return count;
            }
        }
        let n = net.addr.clone();
        let routes: Routes = match mode {
            RaMode::Optimal => net.best().cloned().into_iter().collect(),
            _ => net.routes.iter().filter(is_heard).cloned().collect(),
        };
        let best = routes.first();
        let mut to = Notification { inst, ch, net: &n, refeed: c.refeeding };
        if mode != RaMode::Any && !self.replay_export(to.inst, ch, &n, routes.iter()) {
            return 1;
        }
        match mode {
            RaMode::Undef | RaMode::Flood => {}
            RaMode::Optimal => self.rt_notify_basic(&mut to, best, best),
            RaMode::Any => {
                for r in &routes {
                    if !self.is_feeding_from(ch, t, cursor) {
                        break;
                    }
                    if self.replay_export(to.inst, ch, &n, std::iter::once(r)) {
                        self.rt_notify_basic(&mut to, Some(r), Some(r));
                    }
                }
                return routes.len();
            }
            RaMode::Accepted => {
                let feed = Change { before: Some(&routes), ..Change::default() };
                self.rt_notify_accepted(&mut to, Some(&routes), &feed);
            }
            RaMode::Merged => {
                self.rt_notify_merged(&mut to, &routes, &Change { old_best: best, ..Change::default() })
            }
        }
        1
    }
}
