//! Changes of a table made together.
//!
//! The way of a route from a protocol to the table and from there to other
//! protocols needs more code than fits into the first cache of a processor. When
//! many routes go through it one by one, the processor waits for instructions most
//! of the time. Therefore, routes are collected and each stage is done for all of
//! them: the import filter, the search of attributes, the change of the table, and
//! announcements to one channel after another.
//!
//! An update must become visible before the next policy read of its result.
//! Pipes and aggregators preserve the address family, so only ROA and ASPA
//! updates can affect the validation tables queried by policy.

use super::announce::{Aspects, MAX_DEPTH};
use super::update::{route_counter, Reason, Selection, Unchanged};
use super::{Change, Listener, Listeners, RaMode, Rte, TableId, QUEUE_KEPT};
use crate::attrs::RteSrc;
use crate::fib::{Depth, Vacancy};
use crate::channel::{ChState, ChannelId, ExportState};
use crate::proto::{Proto, ProtoClassId, ProtoId};
use crate::Core;
use bird_lib::NetAddr;
use std::rc::Rc;

/// More routes would not fit into the first cache with everything they need.
const BATCH: usize = 32;

/// Update of a route which waits for processing.
struct Import {
    ch: ChannelId,
    net: NetAddr,
    new: Option<Rte>,
    src: Rc<RteSrc>,
}
/// Change of a table which was not announced yet. This is much smaller than
/// [`Selection`], as there are only one or two routes in most cases.
pub(super) struct Recorded {
    net: NetAddr,
    /// Places in the list of routes, or `NO_ROUTE`.
    new: u32,
    old: u32,
    new_best: u32,
    old_best: u32,
    /// Number of the change, zero when nobody has to know.
    pub(super) seq: u64,
    pub(super) about: Aspects,
    /// Channels which have to wait do so just because their protocols are running a
    /// hook.
    is_private: bool,
    /// Channels which hear about routes without a next hop were told.
    has_unresolved: bool,
}
const NO_ROUTE: u32 = u32::MAX;

#[derive(Default)]
pub(super) struct Changes {
    pub(super) list: Vec<Recorded>,
    /// Valid routes, others are not announced.
    pub(super) routes: Vec<Rte>,
    /// See [`Core::choose_changes`].
    pub(super) chosen: Vec<(u32, u32)>,
    /// Channels which have to wait, with the index of the change.
    later: Vec<(usize, ChannelId)>,
}
impl Changes {
    fn put(&mut self, r: Option<Rte>) -> u32 {
        let Some(r) = r.filter(|r| r.is_valid()) else { return NO_ROUTE };
        self.routes.push(r);
        self.routes.len() as u32 - 1
    }
}
impl Recorded {
    #[inline]
    pub(super) fn change<'a>(&self, routes: &'a [Rte]) -> Change<'a> {
        let get = |i: u32| routes.get(i as usize);
        Change {
            new: get(self.new),
            old: get(self.old),
            new_best: get(self.new_best),
            old_best: get(self.old_best),
            before: None,
        }
    }
}

#[derive(Default)]
pub(crate) struct Batch {
    imports: Vec<Import>,
    changes: Changes,
    /// Empty lists with memory for announcements nested one in another.
    unused_imports: Vec<Vec<Import>>,
    unused_changes: Vec<Changes>,
}
#[cfg(test)]
impl Batch {
    /// Number of changes for which there is memory.
    pub(super) fn kept(&self) -> usize {
        self.unused_changes.iter().chain([&self.changes]).map(|c| c.list.capacity().max(c.routes.capacity())).sum()
    }
}
impl Core {
    /// The same as [`Core::rte_update`] for protocols which have more routes at once.
    /// They are finished after the running hook, or by [`Core::rte_updates_done`]. In
    /// `rt_notify`, that is after the last of changes announced together.
    #[inline]
    pub fn rte_update_later(&mut self, ch: ChannelId, net: NetAddr, new: Option<Rte>, src: Rc<RteSrc>) {
        if net.net_type().is_validation() && !self.may_buffer_validation(ch) {
            self.rte_update(ch, &net, new, &src);
            // Nested announcements still belong to this update. At the producer
            // boundary, pass the change through mirrors before the next read.
            if self.rt.source.is_none() && !self.deferred.is_empty() {
                self.run_announcements();
            }
            return;
        }
        self.batch.imports.push(Import { ch, net, new, src });
        if self.batch.imports.len() >= BATCH {
            self.rte_updates_done();
        }
    }

    /// RPKI decodes records without consulting policy. Static flushes before
    /// route commands. Keep their batches for independent, terminal imports.
    fn may_buffer_validation(&mut self, ch: ChannelId) -> bool {
        if self.rt.source.is_some() {
            return false;
        }
        if let Some(last) = self.batch.imports.last() {
            return last.ch == ch;
        }
        let Some(c) = self.channels.get(ch) else { return false };
        if !matches!(self.protos[c.proto].class.id, ProtoClassId::Static | ProtoClassId::Rpki)
            || c.state != ChState::Up
            || c.has_import_limit()
            || c.damping.is_some()
        {
            return false;
        }
        if c.in_filter.uses_rpki() {
            let reads = c.in_filter.roa_tables();
            if reads.is_empty()
                || !self.deferred.is_empty()
                || reads.iter().any(|cf| {
                    let read = cf.table.get();
                    read == c.table || !self.tables.contains(read)
                })
            {
                return false;
            }
        }
        self.rt_listeners(c.table).items.is_empty()
    }
    /// Finish everything started by [`Core::rte_update_later`]. The core does it itself
    /// before other operations with routes of the channel.
    #[inline]
    pub fn rte_updates_done(&mut self) {
        if !self.batch.imports.is_empty() {
            self.process_imports();
        }
    }
    fn process_imports(&mut self) {
        // Hooks called below may have other routes.
        let unused = self.batch.unused_imports.pop().unwrap_or_default();
        let mut imports = std::mem::replace(&mut self.batch.imports, unused);
        for part in imports.chunk_by_mut(|a, b| a.ch == b.ch) {
            if part.len() == 1 || !self.import_together(part) {
                self.prefetch_imports(part);
                part.iter_mut().for_each(|i| self.rte_update(i.ch, &i.net, i.new.take(), &i.src));
            }
        }
        imports.clear();
        self.batch.unused_imports.push(imports);
    }
    /// Load networks to the cache of the processor before they are changed one by one, as in
    /// tables with labels.
    fn prefetch_imports(&self, part: &[Import]) {
        let Some(c) = self.channels.get(part[0].ch).filter(|_| part.len() > 1) else { return };
        let depth = self.depth_for_imports(c.proto);
        for t in c.in_table.into_iter().chain([c.table]).filter_map(|t| self.tables.get(t)) {
            t.fib.prefetch_nets(part.iter().map(|i| &i.net), depth);
        }
    }
    fn depth_for_imports(&self, p: ProtoId) -> Depth {
        if self.protos[p].class.id == ProtoClassId::Bgp { Depth::Attributes } else { Depth::Routes }
    }
    /// Changes may be announced later than made. Messages about routes would come in
    /// another order, and some channels need the state of the table right after every
    /// change.
    pub(super) fn may_record(&mut self, t: TableId) -> bool {
        let tab = &self.tables[t];
        if self.traces_routes || tab.announcing {
            return false;
        }
        let validation = tab.addr_type.is_validation();
        let listeners = self.rt_listeners(t);
        // Grouping by listener could reverse two writes arriving at a common
        // destination, e.g. which of them reaches an export limit first.
        !listeners.needs_routes && !listeners.multiple_writers && (!validation || listeners.items.is_empty())
    }

    /// Import several routes from one channel, unless they have to go one by one.
    fn import_together(&mut self, part: &mut [Import]) -> bool {
        let ch = part[0].ch;
        let Some(c) = self.channels.get(ch).filter(|c| c.state == ChState::Up) else { return false };
        let (t, pid) = (c.table, c.proto);
        if c.damping.is_some() || self.uses_mpls_map(ch) || !self.may_record(t) {
            return false;
        }
        let is_pipe = self.protos[pid].class.id == ProtoClassId::Pipe;
        let trail = self.rt.source.filter(|_| is_pipe).map(|from| self.rt.trail.with(from));
        if trail.as_ref().is_some_and(|trail| trail.contains(t)) {
            return false;
        }
        let previous = trail.map(|trail| std::mem::replace(&mut self.rt.trail, trail));
        self.import_to(ch, t, part);
        if let Some(previous) = previous {
            self.rt.trail = previous;
        }
        true
    }
    fn import_to(&mut self, ch: ChannelId, t: TableId, part: &mut [Import]) {
        if let Some(in_table) = self.channels[ch].in_table {
            self.tables[in_table].fib.prefetch_nets(part.iter().map(|i| &i.net), Depth::Routes);
        }
        let mut reasons = [None; BATCH];
        let mut routes = [const { None }; BATCH];
        for ((i, reason), route) in part.iter_mut().zip(&mut reasons).zip(&mut routes) {
            let Some((_, in_table)) = self.importing_channel(ch) else { break };
            let new = match self.receive_input(ch, &i.net, i.new.take(), &i.src, in_table) {
                Ok(new) => new,
                Err(Unchanged) => continue,
            };
            if let Some(new) = new {
                self.channels[ch].stats.imp_updates_received += 1;
                let (result, why) = self.rte_process(ch, &i.net, new);
                (*route, *reason) = (result, Some(why));
            } else {
                self.channels[ch].stats.imp_withdraws_received += 1;
                *reason = Some(Reason::Withdraw);
            }
        }
        self.rta_lookup_all(&mut routes[..part.len()]);
        let depth = self.depth_for_imports(self.channels[ch].proto);
        self.tables[t].fib.prefetch_nets(part.iter().map(|i| &i.net), depth);
        // A cleanup of another table withdraws labels before it announces its changes.
        let others = (!self.batch.changes.list.is_empty()).then(|| std::mem::take(&mut self.batch.changes));
        let is_limited = self.channels[ch].has_import_limit();
        let is_recording = std::mem::replace(&mut self.tables[t].announcing, true);
        for ((i, reason), route) in part.iter_mut().zip(reasons).zip(&mut routes) {
            // A limit reached by the previous route may close the channel.
            if !self.channels.get(ch).is_some_and(|c| c.state == ChState::Up) {
                break;
            }
            let net = std::mem::replace(&mut i.net, NetAddr::Aspa { asn: 0 });
            let slot = self.tables[t].fib.probe(&net);
            let Some(reason) = reason else { continue };
            match (slot, route.take()) {
                (Err(place), Some(new)) if !is_limited && new.is_valid() => {
                    self.record_addition(ch, t, net, place, new, reason);
                }
                (slot, route) => {
                    if let Some(change) = self.rte_store(ch, &net, slot, route, &i.src, reason) {
                        self.record_change(ch, t, net, change, reason);
                    }
                }
            }
        }
        self.tables[t].announcing = is_recording;
        self.announce_recorded(t);
        if let Some(others) = others {
            self.batch.changes = others;
        }
    }

    /// Account a change of a route in the table and remember it for
    /// [`Core::announce_recorded`]. The table has to be marked as being announced, so
    /// that nobody uses the identifier of a removed route.
    pub(super) fn record_change(&mut self, ch: ChannelId, t: TableId, net: NetAddr, change: Selection, reason: Reason) {
        let c = change.change();
        self.count_change(ch, &net, c.new, c.old, reason);
        let has_unresolved = self.announce_unresolved(t, RaMode::Undef, &net, &c);
        if let (Some(old), None) = (c.old, c.new) {
            self.tables[t].release_id(old.id);
        }
        let list = &mut self.batch.changes;
        let (new, old) = (list.put(change.new), list.put(change.old));
        let new_best = if change.new_best.is_some() { list.put(change.new_best) } else { new };
        let old_best = if change.old_best.is_some() { list.put(change.old_best) } else { old };
        let none = Aspects::new(RaMode::Undef, &Change::default());
        let mut r =
            Recorded { net, new, old, new_best, old_best, seq: 0, about: none, is_private: true, has_unresolved };
        let c = r.change(&self.batch.changes.routes);
        let (new_best, old_best) = (c.new_best.map(|r| r.sender), c.old_best.map(|r| r.sender));
        r.about = Aspects::new(RaMode::Undef, &c);
        if r.about.is_any() {
            if r.about.is_best() {
                self.count_preferred(new_best, old_best);
            }
            r.seq = self.tables[t].next_seq();
        }
        self.batch.changes.list.push(r);
    }
    /// Add a valid route to a network which was not in the table. This is what happens
    /// with most routes when a table is filled, so everything is done at once.
    fn record_addition(
        &mut self,
        ch: ChannelId,
        t: TableId,
        net: NetAddr,
        place: Vacancy,
        mut new: Rte,
        reason: Reason,
    ) {
        let now = self.now();
        let s = &mut self.channels[ch].stats;
        s.imp_updates_accepted += 1;
        s.imp_routes += 1;
        s.pref_routes += 1;
        let tab = &mut self.tables[t];
        (new.id, new.lastmod) = (tab.alloc_id(), now.into());
        tab.watched.received(new.id, reason, &new);
        tab.net_insert(place, &net, new.clone().into());
        tab.rt_count += 1;
        tab.last_rt_change = now;
        let (seq, changes) = (tab.next_seq(), &mut self.batch.changes);
        let place = changes.routes.len() as u32;
        changes.routes.push(new);
        changes.list.push(Recorded {
            net,
            new: place,
            old: NO_ROUTE,
            new_best: place,
            old_best: NO_ROUTE,
            seq,
            about: Aspects::OF_SOLE,
            is_private: true,
            has_unresolved: false,
        });
    }
    /// The same for removal of the only route of a network by the table. Whole tables
    /// are cleaned up this way, so everything is done at once.
    pub(super) fn record_removal(&mut self, ch: ChannelId, t: TableId, net: NetAddr, old: Rte) {
        let now = self.now();
        let s = &mut self.channels[ch].stats;
        let tab = &mut self.tables[t];
        tab.rt_count -= 1;
        tab.release_id(old.id);
        let count = route_counter(s, &old);
        *count = count.saturating_sub(1);
        s.imp_withdraws_accepted += old.is_imported() as u32;
        if !old.is_valid() {
            if old.is_unresolved() {
                self.count_unresolved(&net, None, Some(&old));
                let change = Change { old: Some(&old), ..Change::default() };
                self.announce_unresolved(t, RaMode::Undef, &net, &change);
            }
            return;
        }
        s.pref_routes = s.pref_routes.saturating_sub(1);
        if !old.discarded_authorization(&net) {
            tab.last_rt_change = now;
        }
        let (seq, changes) = (tab.next_seq(), &mut self.batch.changes);
        let place = changes.routes.len() as u32;
        changes.routes.push(old);
        changes.list.push(Recorded {
            net,
            new: NO_ROUTE,
            old: place,
            new_best: NO_ROUTE,
            old_best: place,
            seq,
            about: Aspects::OF_SOLE,
            is_private: true,
            has_unresolved: false,
        });
    }

    /// Announce recorded changes, see [`Core::rte_announce`].
    pub(super) fn announce_recorded(&mut self, t: TableId) {
        if self.batch.changes.list.is_empty() {
            // Routes about which nobody has to know may be gone.
            return self.tables[t].reuse_released_ids();
        }
        let unused = self.batch.unused_changes.pop().unwrap_or_default();
        let mut changes = std::mem::replace(&mut self.batch.changes, unused);
        if self.tables[t].is_watched() {
            for r in changes.list.iter().filter(|r| r.seq > 0) {
                self.notify_watchers(t, r.about, &r.net, &r.change(&changes.routes));
            }
        }
        let listeners = self.rt_listeners(t);
        self.tables[t].announcing = true;
        self.rt.depth += 1;
        let source = self.rt.source.replace(t);
        self.choose_changes(t, &listeners, &mut changes);
        let chosen = std::mem::take(&mut changes.chosen);
        let mut rest = &chosen[..];
        for (place, l) in (0..).zip(&listeners.items) {
            let (own, others) = rest.split_at(rest.iter().take_while(|c| c.0 == place).count());
            rest = others;
            if !l.by_targets {
                self.announce_all_to(l, None, &mut changes);
            } else if !own.is_empty() {
                self.announce_all_to(l, Some(own), &mut changes);
            }
        }
        changes.chosen = chosen;
        self.rt.source = source;
        self.rt.depth -= 1;
        self.tables[t].announcing = false;
        // By changes, and the order of channels stays.
        changes.later.sort_by_key(|(i, _)| *i);
        for later in changes.later.chunk_by(|a, b| a.0 == b.0) {
            let r = &changes.list[later[0].0];
            let to: Listeners = later.iter().map(|(_, ch)| *ch).collect();
            let c = r.change(&changes.routes);
            self.postpone_announcement(t, RaMode::Undef, r.seq, &r.net, &c, None, to, r.is_private);
        }
        self.tables[t].reuse_released_ids();
        changes.later.clear();
        changes.chosen.clear();
        changes.routes.clear();
        changes.list.clear();
        // There may be very many of them when a network with many routes is cleaned up.
        if changes.list.capacity() <= QUEUE_KEPT {
            self.batch.unused_changes.push(changes);
        }
    }
    /// Announce changes to one channel, all or the chosen ones. Those which have to wait are marked.
    fn announce_all_to(&mut self, l: &Listener, chosen: Option<&[(u32, u32)]>, changes: &mut Changes) {
        if let Some(with_copy) = l.with_copy {
            let mut all = |inst: &mut dyn Proto, core: &mut Core| core.announce_all_by(Some(inst), l, chosen, changes);
            return with_copy(self, l.proto, &mut all);
        }
        let is_ready = self.protos.get(l.proto).is_some_and(|p| p.may_be_notified());
        let slot = self.protos.get_mut(l.proto).filter(|_| is_ready);
        let mut inst = slot.and_then(|p| p.inst.take());
        self.announce_all_by(inst.as_deref_mut(), l, chosen, changes);
        if let (Some(inst), Some(p)) = (inst, self.protos.get_mut(l.proto)) {
            p.inst = Some(inst);
        }
    }
    /// The same with the instance, which is missing when a hook of it is running.
    fn announce_all_by(
        &mut self,
        mut inst: Option<&mut dyn Proto>,
        l: &Listener,
        chosen: Option<&[(u32, u32)]>,
        changes: &mut Changes,
    ) {
        let count = chosen.map_or(changes.list.len(), <[_]>::len);
        let places = (0..count).map(|i| chosen.map_or(i, |c| c[i].1 as usize));
        let mut is_late = false;
        let mut state = None;
        let just_listens = self.protos.get(l.proto).is_some_and(|p| p.just_listens);
        if let Some(inst) = inst.as_deref().filter(|_| count > 1) {
            let get = |i: u32| changes.routes.get(i as usize);
            inst.prefetch(l.ch, &mut places.clone().map(|i| &changes.list[i]).filter_map(|r| Some((&r.net, get(r.new).or(get(r.old))?))));
        }
        for i in places {
            let r = &mut changes.list[i];
            let mode = l.mode.for_net(&r.net);
            if r.seq == 0 || !r.about.concern(mode) || r.has_unresolved && l.hears_unresolved {
                continue;
            }
            let Some(s) = state.or_else(|| self.receiver(l, inst.is_some())) else { break };
            debug_assert_eq!(Some(s), self.receiver(l, inst.is_some()));
            state = Some(s);
            if r.seq <= s.export_start {
                continue;
            }
            is_late |= s.is_waiting;
            let routes = &changes.routes[..];
            let (new, old) = if mode == RaMode::Any { (r.new, r.old) } else { (r.new_best, r.old_best) };
            let (new, old) = (routes.get(new as usize), routes.get(old as usize));
            if !is_late && new.is_none() && self.channels[l.ch].is_unknown_removal(None, old) {
                self.forget_pipe_input(l.ch, &r.net, old);
                continue;
            }
            match inst.as_deref_mut().filter(|_| s.is_free && s.is_ready && !is_late) {
                Some(inst) => {
                    self.notify_basic(inst, l.ch, mode, &r.net, new, old);
                    // Any hook may change these conditions, but then something is in the
                    // queue. It may also announce changes of tables, which is not there.
                    if !just_listens || !self.deferred.is_empty() {
                        state = None;
                    }
                }
                None if is_late || !self.is_own_change(l.ch, mode, &r.net, &r.change(routes), None) => {
                    r.is_private &= s.is_free && !s.is_ready;
                    changes.later.push((i, l.ch));
                    is_late = true;
                }
                None => {}
            }
        }
        self.rte_updates_done();
    }
    /// Can a channel be told about changes now? `None` when it does not listen any more.
    fn receiver(&self, l: &Listener, has_inst: bool) -> Option<Receiver> {
        let ch = self.channels.get(l.ch).filter(|ch| ch.export_state != ExportState::Down)?;
        let has_calls = || self.protos.get(l.proto).is_none_or(|p| p.own_calls > 0);
        Some(Receiver {
            export_start: ch.rt.export_start,
            is_waiting: ch.rt.waiting > 0,
            is_free: self.common_work == 0 && self.rt.depth <= MAX_DEPTH,
            is_ready: has_inst && (l.with_copy.is_some() || !has_calls()),
        })
    }
}
/// State of a channel which gets recorded changes.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Receiver {
    /// It does not hear about changes up to this one.
    export_start: u64,
    /// Some of older changes are in the queue.
    is_waiting: bool,
    /// There is no older common work.
    is_free: bool,
    /// The protocol does nothing.
    is_ready: bool,
}
