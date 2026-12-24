//! Changes of a table made together.
//!
//! The way of a route from a protocol to the table and from there to other
//! protocols needs more code than fits into the first cache of a processor. When
//! many routes go through it one by one, the processor waits for instructions most
//! of the time. Therefore, routes are collected and each stage is done for all of
//! them: the import filter, the search of attributes, the change of the table, and
//! announcements to one channel after another.
//!
//! The result is the same as when all routes are processed one by one and every
//! channel is told about them later, which is usual for channels of busy protocols.

use super::announce::{Aspects, MAX_DEPTH};
use super::update::{Reason, Selection};
use super::{Listener, Listeners, RaMode, Rte, TableId};
use crate::attrs::RteSrc;
use crate::channel::{ChState, ChannelId, ExportState};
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
/// Change of a table which was not announced yet.
struct Recorded {
    net: NetAddr,
    change: Selection,
    about: Aspects,
    /// Number of the change, zero when nobody has to know.
    seq: u64,
    /// Channels which have to wait.
    later: Listeners,
    /// They wait just because their protocols are running a hook.
    is_private: bool,
}
#[derive(Default)]
pub(crate) struct Batch {
    imports: Vec<Import>,
    changes: Vec<Recorded>,
}
impl Batch {
    pub(crate) fn is_empty(&self) -> bool {
        self.imports.is_empty() && self.changes.is_empty()
    }
}

impl Core {
    /// The same as [`Core::rte_update`] for protocols which have more routes at once.
    /// The caller has to call [`Core::rte_updates_done`] at the end of its hook.
    #[inline]
    pub fn rte_update_later(&mut self, ch: ChannelId, net: NetAddr, new: Option<Rte>, src: Rc<RteSrc>) {
        self.batch.imports.push(Import { ch, net, new, src });
        if self.batch.imports.len() >= BATCH {
            self.rte_updates_done();
        }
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
        let mut imports = std::mem::take(&mut self.batch.imports);
        for part in imports.chunk_by_mut(|a, b| a.ch == b.ch) {
            let ch = part[0].ch;
            let t = self.channels.get(ch).filter(|c| {
                c.state == ChState::Up && c.in_table.is_none() && c.damping.is_none() && !self.uses_mpls_map(ch)
            });
            match t.map(|c| c.table) {
                Some(t) if part.len() > 1 && self.may_record(t) => self.import_together(ch, t, part),
                _ => part.iter_mut().for_each(|i| self.rte_update(ch, &i.net, i.new.take(), &i.src)),
            }
        }
        imports.clear();
        if self.batch.imports.capacity() == 0 {
            self.batch.imports = imports;
        }
    }
    /// Changes may be announced later than made. Messages about routes would come in
    /// another order, and some channels need the state of the table right after every
    /// change.
    pub(super) fn may_record(&mut self, t: TableId) -> bool {
        self.rt_check_listeners(t);
        let tab = &self.tables[t];
        !self.traces_routes && !tab.announcing && !tab.listeners.needs_routes && self.rt.source.is_none()
    }

    fn import_together(&mut self, ch: ChannelId, t: TableId, part: &mut [Import]) {
        let mut is_update = [false; BATCH];
        for (i, is_update) in part.iter_mut().zip(&mut is_update) {
            if let Some(new) = i.new.take() {
                *is_update = true;
                self.channels[ch].stats.imp_updates_received += 1;
                i.new = self.rte_process(ch, &i.net, new);
            } else {
                self.channels[ch].stats.imp_withdraws_received += 1;
            }
        }
        for i in part.iter_mut() {
            i.new = i.new.take().map(|r| self.rte_intern(r));
        }
        self.tables[t].fib.prefetch_nets(part.iter().map(|i| &i.net));
        let is_recording = std::mem::replace(&mut self.tables[t].announcing, true);
        for (i, is_update) in part.iter_mut().zip(is_update) {
            // A limit reached by the previous route may close the channel.
            if !self.channels.get(ch).is_some_and(|c| c.state == ChState::Up) {
                break;
            }
            let reason = if is_update { Reason::Update } else { Reason::Withdraw };
            if let Some(change) = self.rte_store(ch, &i.net, i.new.take(), &i.src, reason) {
                let net = std::mem::replace(&mut i.net, NetAddr::Aspa { asn: 0 });
                self.record_change(ch, t, net, change, reason);
            }
        }
        self.tables[t].announcing = is_recording;
        self.announce_recorded(t);
    }

    /// Account a change of a route in the table and remember it for
    /// [`Core::announce_recorded`]. The table has to be marked as being announced, so
    /// that nobody uses the identifier of a removed route.
    pub(super) fn record_change(&mut self, ch: ChannelId, t: TableId, net: NetAddr, change: Selection, reason: Reason) {
        let c = change.change();
        self.count_change(ch, c.new, c.old, reason);
        if let (Some(old), None) = (c.old, c.new) {
            self.tables[t].release_id(old.id);
        }
        let c = c.valid();
        let about = Aspects::new(RaMode::Undef, &c);
        let mut seq = 0;
        if about.is_any() {
            if about.is_best() {
                self.count_preferred(c.new_best, c.old_best);
            }
            seq = self.tables[t].next_seq();
        }
        let later = Listeners::new();
        self.batch.changes.push(Recorded { net, change, about, seq, later, is_private: true });
    }

    /// Announce recorded changes, see [`Core::rte_announce`].
    pub(super) fn announce_recorded(&mut self, t: TableId) {
        if self.batch.changes.is_empty() {
            return;
        }
        let mut changes = std::mem::take(&mut self.batch.changes);
        self.rt_check_listeners(t);
        debug_assert!(self.is_listener_list_right(t), "channel_set_export_state was not used");
        if self.tables[t].is_watched() {
            for r in changes.iter().filter(|r| r.seq > 0) {
                self.notify_watchers(t, r.about, &r.net, r.change.change().valid().new_best);
            }
        }
        let listeners = self.tables[t].listeners.clone();
        self.tables[t].announcing = true;
        self.rt.depth += 1;
        let source = self.rt.source.replace(t);
        for l in &listeners.items {
            self.announce_all_to(l, &mut changes);
        }
        self.rt.source = source;
        self.rt.depth -= 1;
        self.tables[t].announcing = false;
        for r in changes.iter_mut().filter(|r| !r.later.is_empty()) {
            let later = std::mem::take(&mut r.later);
            let c = r.change.change().valid();
            self.postpone_announcement(t, RaMode::Undef, r.seq, &r.net, &c, None, later, r.is_private);
        }
        self.tables[t].reuse_released_ids();
        changes.clear();
        if self.batch.changes.capacity() == 0 {
            self.batch.changes = changes;
        }
    }
    /// Announce changes to one channel. Those which have to wait are marked.
    fn announce_all_to(&mut self, l: &Listener, changes: &mut [Recorded]) {
        let is_ready = |core: &Core| core.protos.get(l.proto).is_some_and(|p| p.may_be_notified());
        let mut inst = match l.with_copy {
            None if is_ready(self) => self.protos.get_mut(l.proto).and_then(|p| p.inst.take()),
            _ => None,
        };
        let mut is_late = false;
        for r in changes.iter_mut().filter(|r| r.seq > 0) {
            let mode = l.mode.for_net(&r.net);
            if !r.about.concern(mode) {
                continue;
            }
            // Any hook may change these conditions.
            let Some(ch) = self.channels.get(l.ch) else { break };
            if ch.export_state == ExportState::Down || r.seq <= ch.rt.export_start {
                continue;
            }
            is_late |= ch.rt.waiting > 0;
            let is_free = self.common_work == 0 && self.rt.depth <= MAX_DEPTH;
            let has_calls = || self.protos.get(l.proto).is_none_or(|p| p.own_calls > 0);
            let is_ready = l.with_copy.is_some() || inst.is_some() && !has_calls();
            let c = r.change.change().valid();
            if is_free && is_ready && !is_late {
                match inst.as_deref_mut() {
                    Some(inst) => self.notify(inst, l.ch, mode, r.about, &r.net, &c, None),
                    None => self.announce_to(*l, mode, r.about, &r.net, &c, None),
                }
            } else if is_late || !self.is_own_change(l.ch, mode, &r.net, &c) {
                r.is_private &= is_free && !is_ready;
                r.later.push(l.ch);
                is_late = true;
            }
        }
        if let (Some(inst), Some(p)) = (inst, self.protos.get_mut(l.proto)) {
            p.inst = Some(inst);
        }
    }
}
