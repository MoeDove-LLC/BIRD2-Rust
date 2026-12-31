//! Limited local policy replay. Revisit occupants first so rejected paths
//! release their places before new candidates compete for them. Never run
//! policy as a preflight. Keep only path ids across event-loop turns.

use super::Rte;
use crate::attrs::RteSrc;
use crate::channel::{ChannelId, ExportState};
use crate::filter::{FilterRef, Line};
use crate::proto::{Proto, ProtoClassId};
use crate::Core;
use bird_lib::{bits::Bmap, NetAddr};
use std::rc::Rc;

#[derive(Clone, Debug, Default)]
pub(crate) struct Replay {
    visited: Bmap,
    /// An import at the opposite channel also occupies an export here.
    /// Revisit those imports, then other exports, then new candidates.
    destination: Option<ChannelId>,
    local: bool,
}

impl Replay {
    fn visit(&mut self, id: u32, occupied: bool) -> bool {
        if self.visited.test(id) {
            return false;
        }
        if self.destination.is_none() && !self.local {
            return true;
        }
        if occupied {
            self.visited.set(id);
        }
        occupied
    }

    /// Advance past the current group, or release the bitmap when done.
    pub(super) fn next_pass(pass: &mut Option<Box<Replay>>) -> bool {
        let Some(p) = pass else { return false };
        if p.destination.take().is_some() {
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

impl Core {
    /// An accepted path may have to surrender a place on local revalidation.
    pub fn recheck_imports_first<'a>(
        &self,
        ch: ChannelId,
        commands: impl IntoIterator<Item = &'a Line>,
    ) -> bool {
        let c = &self.channels[ch];
        c.stats.imp_routes > 0
            && (c.in_limit.config.restricts() || c.in_table.is_none() && c.rx_limit.config.restricts())
            && (!c.net_type.is_validation() || self.independent_validation_replay(ch, commands))
    }

    /// A ROA or ASPA update may change the answer to a later policy query,
    /// even through a mirror. Keep such updates in their original order.
    fn independent_validation_replay<'a>(
        &self,
        ch: ChannelId,
        commands: impl IntoIterator<Item = &'a Line>,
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
                // Merge policy observes other paths in the group.
                if self.protos[to.proto].class.id == ProtoClassId::Aggregator {
                    return false;
                }
                reads.extend(to.out_filter.roa_tables());
                if let Some(dst) = self.pipe_peer(id) {
                    let table = self.channels[dst].table;
                    if !writes.contains(&table) {
                        writes.push(table);
                    }
                }
            }
            i += 1;
        }
        reads.into_iter().chain(commands.into_iter().flat_map(Line::roa_tables)).all(|t| {
            let id = t.table.get();
            self.tables.contains(id) && !writes.contains(&id)
        })
    }

    /// Paired local channels pass routes to one another in both directions.
    pub(crate) fn feed_destination(&self, ch: ChannelId) -> Option<ChannelId> {
        let p = self.protos.get(self.channels.get(ch)?.proto)?;
        p.inst.as_ref()?.feed_destination(self, ch)
    }

    pub fn channel_imported(&self, ch: ChannelId, n: &NetAddr, src: &Rc<RteSrc>) -> bool {
        let Some(c) = self.channels.get(ch) else { return false };
        let Some(net) = self.tables[c.table].fib.find(n) else { return false };
        net.routes.iter().any(|r| r.sender == ch && r.is_imported() && Rc::ptr_eq(&r.src, src))
    }

    pub(super) fn replay_input(&mut self, ch: ChannelId, n: &NetAddr, id: u32, src: &Rc<RteSrc>) -> bool {
        let Some(pass) = &self.channels[ch].rt.reload_pass else { return true };
        let occupied = pass.local && self.channel_imported(ch, n, src);
        self.channels[ch].rt.reload_pass.as_mut().unwrap().visit(id, occupied)
    }

    pub(super) fn begin_replay(&mut self, ch: ChannelId) {
        let split = self.recheck_imports_first(ch, []);
        let c = &mut self.channels[ch];
        c.in_limit.reopen();
        c.rt.reload_pass = split.then(|| Box::new(Replay { local: true, ..Replay::default() }));
    }

    pub(super) fn begin_refeed(&mut self, ch: ChannelId) {
        let c = &self.channels[ch];
        let local = c.out_limit.config.restricts() && c.stats.exp_routes > 0;
        let peer = self.feed_destination(ch).filter(|_| c.refeeding);
        let destination = peer.filter(|id| self.recheck_imports_first(*id, []));
        let split = c.refeeding && (local || destination.is_some());
        let c = &mut self.channels[ch];
        c.rt.feed_pass = split.then(|| Box::new(Replay { destination, local, ..Replay::default() }));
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
        let occupied = match pass.destination {
            Some(to) => inst.imported_at(self, to, n, r),
            // Accepted can export a route other than the best.
            None => pass.local && (c.export_map.test(r.id) || routes.any(|r| c.export_map.test(r.id))),
        };
        self.channels[ch].rt.feed_pass.as_mut().unwrap().visit(r.id, occupied)
    }
}
