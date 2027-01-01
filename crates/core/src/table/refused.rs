//! Networks whose routes the kernel has refused. RFC 4271 9.1.3 does not allow BGP to announce
//! what is not forwarded according to the routing table, so its channels do not get them until
//! the kernel accepts the route. Everybody else does, above all the kernel protocol,
//! which tries it again.
//!
//! Failures are rare, so nothing is remembered about routes which are installed.

use super::{Routes, TableId};
use crate::channel::{ChannelId, ExportState};
use crate::krt::InstalledRoute;
use crate::proto::ProtoId;
use crate::Core;
use bird_lib::NetAddr;
use hashbrown::HashMap;
use smallvec::SmallVec;
use std::collections::VecDeque;

#[derive(Default)]
pub(crate) struct Refused {
    /// With kernel protocols whose routes were refused
    nets: HashMap<NetAddr, SmallVec<[ProtoId; 1]>>,
    /// Networks about which channels have to hear
    changed: VecDeque<NetAddr>,
}
impl Refused {
    pub(super) fn contains(&self, n: &NetAddr) -> bool {
        !self.nets.is_empty() && self.nets.contains_key(n)
    }
    pub(super) fn is_settled(&self) -> bool {
        self.changed.is_empty()
    }
    fn set(&mut self, n: &NetAddr, by: ProtoId, is_refused: bool) {
        if is_refused {
            let list = self.nets.entry(n.clone()).or_default();
            if list.is_empty() {
                self.changed.push_back(n.clone());
            }
            if !list.contains(&by) {
                list.push(by);
            }
            return;
        }
        let Some(list) = self.nets.get_mut(n) else { return };
        list.retain(|p| *p != by);
        if list.is_empty() {
            self.nets.remove(n);
            if self.nets.is_empty() {
                // There may have been very many of them.
                self.nets = HashMap::new();
            }
            self.changed.push_back(n.clone());
        }
    }
}

impl Core {
    /// Note whether a kernel protocol has failed to install the route exported to it for a
    /// network. To be cleared when it does not want to install any route.
    pub fn rt_set_refused(&mut self, t: TableId, n: &NetAddr, by: ProtoId, is_refused: bool) {
        let Some(tab) = self.tables.get_mut(t) else { return };
        if tab.refused.nets.is_empty() && !is_refused {
            return;
        }
        tab.refused.set(n, by, is_refused);
        if !tab.refused.is_settled() {
            let ev = tab.rt_event;
            self.event_schedule(ev);
        }
    }
    /// The kernel has answered a request to install a route. The route may have been withdrawn
    /// meanwhile, and nobody would tell later that there is nothing to install any more.
    pub(crate) fn rt_note_installation(&mut self, r: &InstalledRoute, is_refused: bool) {
        let Some(c) = self.channels.get(r.channel) else { return };
        let (t, by) = (c.table, c.proto);
        // A route number can already belong to another network. Neither
        // the install bit nor a refusal is valid outside this export.
        let winner = self.tables.get(t).and_then(|t| t.fib.find(&r.net)).and_then(|n| n.best());
        if !c.export_map.test(r.id) || winner.is_none_or(|route| route.id != r.id) {
            return;
        }
        if is_refused {
            r.accepted.borrow_mut().clear(r.id);
            if let Some(ev) = r.retry.filter(|&ev| !self.event_active(ev)) {
                self.event_schedule(ev);
            }
        } else {
            r.accepted.borrow_mut().set(r.id);
        }
        self.rt_set_refused(t, &r.net, by, is_refused);
    }
    /// Has a kernel protocol failed to install a route to the network?
    pub fn rt_is_refused(&self, t: TableId, n: &NetAddr) -> bool {
        self.tables.get(t).is_some_and(|t| t.refused.contains(n))
    }
    /// Are there networks refused in the table?
    pub fn rt_has_refused(&self, t: TableId) -> bool {
        self.tables.get(t).is_some_and(|t| !t.refused.nets.is_empty())
    }
    /// The kernel protocol goes down.
    pub fn rt_forget_refused(&mut self, t: TableId, by: ProtoId) {
        let Some(tab) = self.tables.get(t) else { return };
        for n in tab.refused.nets.keys().cloned().collect::<Vec<_>>() {
            self.rt_set_refused(t, &n, by, false);
        }
    }
    /// Must the channel not get routes to the network now?
    #[inline]
    pub(crate) fn is_kept_from(&self, ch: ChannelId, n: &NetAddr) -> bool {
        let c = &self.channels[ch];
        c.rt.needs_installed && self.tables[c.table].refused.contains(n)
    }

    /// Withdraw routes to refused networks from channels which do not want them, and pass them on
    /// when they are installed.
    pub(super) fn rt_announce_refused(&mut self, t: TableId) {
        const NETS_PER_RUN: usize = 256;
        let changed = &mut self.tables[t].refused.changed;
        let nets: Vec<_> = changed.drain(..changed.len().min(NETS_PER_RUN)).collect();
        for n in nets {
            // Channels have to know about previous changes of the network.
            self.run_deferred();
            let Some(tab) = self.tables.get(t) else { return };
            for ch in tab.channels.clone() {
                let c = self.channels.get(ch).filter(|c| c.export_state != ExportState::Down && c.table == t);
                if c.is_some_and(|c| c.rt.needs_installed) {
                    self.announce_refused_to(ch, t, &n);
                    self.run_deferred();
                }
            }
        }
    }
    fn announce_refused_to(&mut self, ch: ChannelId, t: TableId, n: &NetAddr) {
        let Some(net) = self.tables[t].fib.find(n) else { return };
        let routes: Routes = net.valid().cloned().collect();
        let is_kept = self.is_kept_from(ch, n);
        self.export_again(ch, t, n, &routes, is_kept);
    }
}
