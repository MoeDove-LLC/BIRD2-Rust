//! Limited local policy replay. Revisit occupants first so rejected paths
//! release their places before new candidates compete for them. Never run
//! policy as a preflight. Keep only path ids across event-loop turns.

use super::{Rte, TableConfig};
use crate::attrs::RteSrc;
use crate::channel::{Channel, ChannelId, ExportState};
use crate::filter::{FilterRef, Line};
use crate::proto::Proto;
use crate::Core;
use bird_lib::{bits::Bmap, NetAddr};
use std::rc::Rc;

#[derive(Clone, Debug, Default)]
pub(crate) struct Replay {
    visited: Bmap,
    /// An import at the opposite channel also occupies an export here.
    /// Revisit imports, any remaining receive slots, then other exports.
    destination: Option<ChannelId>,
    retained: Option<ChannelId>,
    local: bool,
}

impl Replay {
    fn visit(&mut self, id: u32, selected: bool) -> bool {
        if self.visited.test(id) {
            return false;
        }
        if selected {
            self.visited.set(id);
        }
        selected || (self.destination.is_none() && self.retained.is_none() && !self.local)
    }

    /// Advance past the current group, or release the bitmap when done.
    pub(super) fn next_pass(pass: &mut Option<Box<Replay>>) -> bool {
        let Some(p) = pass else { return false };
        if p.destination.take().is_some() {
            return true;
        }
        if p.retained.take().is_some() {
            return true;
        }
        if p.local {
            p.local = false;
            return true;
        }
        *pass = None;
        false
    }
}

impl Channel {
    /// Revisit imported paths before admitting new ones to a limited channel.
    pub fn needs_import_pass(&self) -> bool {
        self.in_limit.config.restricts() && self.stats.imp_routes != 0
    }

    /// A raw input table accounts for receive slots independently of import.
    /// Otherwise revisit only occupants not already covered by the import pass.
    pub fn needs_receive_pass(&self) -> bool {
        self.in_table.is_none()
            && self.rx_limit.config.restricts()
            && (self.stats.filt_routes != 0
                || self.stats.damp_routes != 0
                || !self.needs_import_pass() && self.stats.imp_routes != 0)
    }
}

impl Core {
    /// A retained path may have to surrender a place on local revalidation.
    pub fn recheck_imports_first<'a>(
        &self,
        ch: ChannelId,
        commands: impl IntoIterator<Item = &'a Line>,
    ) -> bool {
        let c = &self.channels[ch];
        (c.needs_import_pass() || c.needs_receive_pass())
            && (!c.net_type.is_validation()
                || self.independent_validation_replay(ch, commands.into_iter().flat_map(Line::roa_tables)))
    }

    /// Stable order for locally generated paths. A filtered or damped path
    /// can consume a receive slot but must yield to existing imports when
    /// both limits apply. Never create sources just to look them up.
    pub fn order_imports<T, N: std::borrow::Borrow<NetAddr>>(
        &self,
        ch: ChannelId,
        batch: &mut [T],
        key: impl Fn(&T) -> Option<(N, u64)>,
    ) {
        let c = &self.channels[ch];
        let (imports, received) = (c.needs_import_pass(), c.needs_receive_pass());
        batch.sort_by_cached_key(|item| {
            let old = key(item).and_then(|(n, id)| {
                let src = self.rt_find_source(c.proto, id)?;
                self.channel_input(ch, n.borrow(), &src)
            });
            (imports && !old.is_some_and(Rte::is_imported), received && old.is_none())
        });
    }

    /// A ROA or ASPA update may change the answer to a later policy query,
    /// even through a mirror. Keep such updates in their original order.
    fn independent_validation_replay(
        &self,
        ch: ChannelId,
        extra: impl IntoIterator<Item = Rc<TableConfig>>,
    ) -> bool {
        let c = &self.channels[ch];
        let mut writes = vec![c.table];
        let mut reads = c.in_filter.roa_tables();
        if let Some(from) = self.pipe_peer(ch) {
            reads.extend(self.channels[from].out_filter.roa_tables());
        }
        let mut i = 0;
        while i < writes.len() {
            for &id in &self.tables[writes[i]].channels {
                let to = &self.channels[id];
                if to.proto == c.proto
                    || to.export_state == ExportState::Down
                    || matches!(to.out_filter, FilterRef::Reject)
                {
                    continue;
                }
                let Some(inst) = self.protos[to.proto].inst.as_deref() else { return false };
                reads.extend(to.out_filter.roa_tables());
                if let Some(dst) = inst.validation_destination(self, id, &mut reads) {
                    reads.extend(self.channels[dst].in_filter.roa_tables());
                    let table = self.channels[dst].table;
                    if !writes.contains(&table) {
                        writes.push(table);
                    }
                }
            }
            i += 1;
        }
        reads.into_iter().chain(extra).all(|t| {
            let id = t.table.get();
            self.tables.contains(id) && !writes.contains(&id)
        })
    }

    /// An export can write a validation table via a synchronous merge
    /// even when its routes do not map one-to-one to destination paths.
    fn independent_validation_export(&self, ch: ChannelId) -> bool {
        let c = &self.channels[ch];
        let Some(inst) = self.protos[c.proto].inst.as_deref() else { return false };
        let mut reads = c.out_filter.roa_tables();
        let Some(dst) = inst.validation_destination(self, ch, &mut reads) else { return true };
        self.independent_validation_replay(dst, reads)
    }

    /// Paired local channels pass routes to one another in both directions.
    pub(crate) fn feed_destination(&self, ch: ChannelId) -> Option<ChannelId> {
        let p = self.protos.get(self.channels.get(ch)?.proto)?;
        p.inst.as_ref()?.feed_destination(self, ch)
    }

    pub fn channel_input(&self, ch: ChannelId, n: &NetAddr, src: &Rc<RteSrc>) -> Option<&Rte> {
        let net = self.tables[self.channels.get(ch)?.table].fib.find(n)?;
        net.routes.iter().find(|r| r.sender == ch && Rc::ptr_eq(&r.src, src))
    }

    /// A queued walk starts with a new bitmap. With damping, a processed
    /// path needs the ordinary update to apply any change of suppression.
    pub(super) fn defer_confirmation(&self, ch: ChannelId, id: u32) -> bool {
        let c = &self.channels[ch];
        if c.reload_active.is_none() {
            return self.event_active(c.reload_event) && self.recheck_imports_first(ch, []);
        }
        c.rt.reload_pass.as_ref().is_some_and(|pass| c.damping.is_none() || !pass.visited.test(id))
    }

    pub(super) fn replay_input(&mut self, ch: ChannelId, n: &NetAddr, id: u32, src: &Rc<RteSrc>) -> bool {
        let c = &self.channels[ch];
        let Some(pass) = &c.rt.reload_pass else { return true };
        // For damping, remember the final pass too. A later confirmation
        // can release a suppressed path before the timer reaches it.
        let selected = if pass.local {
            self.channel_input(ch, n, src).is_some_and(Rte::is_imported)
        } else {
            c.damping.is_some()
        };
        self.channels[ch].rt.reload_pass.as_mut().unwrap().visit(id, selected)
    }

    pub(super) fn begin_replay(&mut self, ch: ChannelId) {
        let split = self.recheck_imports_first(ch, []);
        let c = &mut self.channels[ch];
        c.in_limit.reopen();
        c.rt.reload_pass = split.then(|| Box::new(Replay { local: true, ..Replay::default() }));
    }

    pub(super) fn begin_refeed(&mut self, ch: ChannelId) {
        let c = &self.channels[ch];
        let local = c.out_limit.config.restricts()
            && c.stats.exp_routes > 0
            && (!c.net_type.is_validation() || self.independent_validation_export(ch));
        let peer = self.feed_destination(ch).filter(|_| c.refeeding);
        let ordered = peer.filter(|id| self.recheck_imports_first(*id, []));
        let destination = ordered.filter(|id| self.channels[*id].needs_import_pass());
        let retained = ordered.filter(|id| self.channels[*id].needs_receive_pass());
        let split = c.refeeding && (local || ordered.is_some());
        let c = &mut self.channels[ch];
        c.rt.feed_pass =
            split.then(|| Box::new(Replay { destination, retained, local, ..Replay::default() }));
        if c.refeeding {
            c.out_limit.reopen();
        }
        if let Some(to) = peer {
            self.channels[to].in_limit.reopen();
            self.channels[to].rx_limit.reopen();
        }
    }

    pub(super) fn replay_export<'a>(
        &mut self,
        inst: &dyn Proto,
        ch: ChannelId,
        n: &NetAddr,
        mut routes: impl Iterator<Item = &'a Rte>,
    ) -> bool {
        let c = &self.channels[ch];
        let Some(pass) = &c.rt.feed_pass else { return true };
        let Some(r) = routes.next() else { return true };
        let occupied = match pass.destination.or(pass.retained) {
            Some(to) => inst
                .input_at(self, to, n, r)
                .is_some_and(|old| pass.destination.is_none() || old.is_imported()),
            // Accepted can export a route other than the best.
            None => pass.local && (c.export_map.test(r.id) || routes.any(|r| c.export_map.test(r.id))),
        };
        self.channels[ch].rt.feed_pass.as_mut().unwrap().visit(r.id, occupied)
    }
}
