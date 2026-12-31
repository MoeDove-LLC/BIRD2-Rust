//! Re-evaluate policy when a gateway moves or becomes reachable.
//! A failed initial assignment leaves no installed route to watch.
//! Keep the key of its input, never a copy of old attributes or policy.

use super::{ChannelId, Core, NetAddr, Rc, Rte, RteSrc, TableId};
use crate::channel::ChState;
use crate::filter::FilterRef;
use crate::iface::Iface;
use crate::neighbor::NeighFlags;
use crate::proto::ProtoClassId;
use bird_lib::{IpAddr, Scope};
use hashbrown::{HashMap, HashSet};
use std::cell::Cell;

/// A recoverable failure setting a next hop in the filter language.
pub enum MissingHop {
    Gateway(IpAddr, Option<Rc<Iface>>, NeighFlags),
    Interface(Rc<str>),
    /// A previously installed route changed its outgoing interface or reachability.
    Changed,
}

struct Wait {
    src: Rc<RteSrc>,
    table: TableId,
    input: Option<TableId>,
    hop: MissingHop,
}

impl Wait {
    fn ready(&self, core: &Core) -> bool {
        match &self.hop {
            MissingHop::Gateway(gw, iface, flags) => {
                let pid = self.src.proto;
                core.protos.contains(pid)
                    && core
                        .neigh_lookup(pid, *gw, iface.as_ref(), *flags)
                        .is_some_and(|(scope, _)| scope != Scope::Host)
            }
            MissingHop::Interface(name) => core.if_find_by_name(name).is_some(),
            MissingHop::Changed => true,
        }
    }
}

#[derive(Default)]
pub(super) struct Policy {
    capture: Cell<Option<Option<MissingHop>>>,
    pending: HashMap<ChannelId, HashMap<(NetAddr, u32), Rc<Wait>>>,
    queued: bool,
    changed: bool,
}

impl Core {
    /// Only real imports, static route commands and Pipe exports collect
    /// failures. In particular, inspection and old-value trials do not.
    pub fn track_policy<T>(&self, f: impl FnOnce() -> T) -> (T, Option<MissingHop>) {
        let capture = &self.rt.policy.capture;
        let previous = capture.replace(Some(None));
        let result = f();
        (result, capture.replace(previous).flatten())
    }

    pub(crate) fn missing_hop(&self, hop: MissingHop) {
        let capture = &self.rt.policy.capture;
        if capture.take().is_some() {
            capture.set(Some(Some(hop)));
        }
    }

    /// Replace any earlier failure of the same input, including on
    /// rejection for another reason or withdrawal.
    pub fn policy_wait(&mut self, ch: ChannelId, n: &NetAddr, src: &Rc<RteSrc>, missing: Option<MissingHop>) {
        let pending = &mut self.rt.policy.pending;
        if let Some(hop) = missing {
            let c = &self.channels[ch];
            if !c.is_active() || c.disabled {
                return;
            }
            let wait = Wait { src: src.clone(), table: c.table, input: c.in_table, hop };
            pending.entry(ch).or_default().insert((n.clone(), src.global_id), Rc::new(wait));
        } else if let Some(paths) = pending.get_mut(&ch) {
            paths.remove(&(n.clone(), src.global_id));
            if paths.is_empty() {
                pending.remove(&ch);
            }
        }
    }

    pub(crate) fn policy_wait_clear(&mut self, ch: ChannelId) {
        self.rt.policy.pending.remove(&ch);
    }

    /// The rest of a filter can depend on ifname or ifindex. An old
    /// decision must not authorize forwarding on a new interface.
    pub(crate) fn policy_recheck(&mut self, t: TableId, n: &NetAddr, r: &Rte) -> bool {
        let ch = r.sender(self);
        let Some(c) = self.channels.get(ch) else { return false };
        if c.table != t || r.is_filtered() || !c.is_active() || c.disabled {
            return false;
        }
        match self.protos[c.proto].class.id {
            ProtoClassId::Static | ProtoClassId::Pipe => {}
            ProtoClassId::Bgp if c.can_replay() && matches!(c.in_filter, FilterRef::Filter(_)) => {}
            _ => return false,
        }
        self.policy_wait(ch, n, &r.src, Some(MissingHop::Changed));
        self.rt.policy.changed = true;
        true
    }

    /// Group changes from a whole table walk. In particular Static need
    /// only visit its configuration once, not for each affected prefix.
    pub(crate) fn policy_recheck_done(&mut self) {
        if std::mem::take(&mut self.rt.policy.changed) {
            self.policy_changed();
        }
    }

    /// An interface event may precede the final address or neighbor
    /// notification. Coalesce the events and retry outside protocol hooks.
    pub(super) fn policy_changed(&mut self) {
        let policy = &mut self.rt.policy;
        if policy.queued || policy.pending.is_empty() {
            return;
        }
        policy.queued = true;
        self.defer(|core| {
            core.rt.policy.queued = false;
            let mut channels: Vec<_> = core.rt.policy.pending.keys().copied().collect();
            channels.sort_unstable();
            for ch in channels {
                if let Some(c) = core.channels.get(ch) {
                    core.defer_for(c.proto, move |core| core.retry_policy(ch));
                }
            }
        });
    }

    fn retry_policy(&mut self, ch: ChannelId) {
        self.rte_updates_done();
        let Some(c) = self.channels.get(ch) else { return };
        if c.state != ChState::Up && !c.paused_with_input() {
            return;
        }
        let pid = c.proto;
        let class = self.protos[pid].class.id;
        let Some(paths) = self.rt.policy.pending.get(&ch) else { return };
        // The same interface change may disqualify an occupant. Wait for
        // its table walk to collect those paths before trying new ones.
        if (c.needs_import_pass() || c.needs_receive_pass()) && !self.tables[c.table].nhu.is_idle() {
            self.rt.policy.changed = true;
            return;
        }
        // Static orders its marked routes at announcement. For Pipe and
        // BGP, check occupancy with the original source before replay.
        let limited = class != ProtoClassId::Static && c.needs_import_pass();
        let mut ready: Vec<_> = paths
            .iter()
            .filter(|(_, wait)| c.table == wait.table && c.in_table == wait.input && wait.ready(self))
            .map(|((n, _), wait)| {
                let new = limited && !self.channel_input(ch, n, &wait.src).is_some_and(Rte::is_imported);
                ((new, n.clone()), wait.clone())
            })
            .collect();
        // Admission under route limits must not depend on hash table order.
        ready.sort_unstable_by(|(a, x), (b, y)| {
            (a, x.src.private_id, x.src.global_id).cmp(&(b, y.src.private_id, y.src.global_id))
        });
        let mut configured = HashSet::new();
        for ((_, n), wait) in ready {
            self.rte_updates_done();
            // An earlier replay can withdraw or replace a later path,
            // including a new failure of the very same source.
            let current =
                self.rt.policy.pending.get(&ch).and_then(|paths| paths.get(&(n.clone(), wait.src.global_id)));
            if !current.is_some_and(|x| Rc::ptr_eq(x, &wait)) {
                continue;
            }
            self.policy_wait(ch, &n, &wait.src, None);
            match class {
                ProtoClassId::Static => {
                    configured.insert((n, wait.src.private_id));
                }
                ProtoClassId::Pipe => self.replay_pipe_input(ch, &n, &wait.src),
                ProtoClassId::Bgp => {
                    if let Some(input) = wait.input {
                        self.replay_bgp_input(ch, input, &n, &wait.src);
                    }
                }
                _ => {}
            }
        }
        if !configured.is_empty() {
            self.with_inst(pid, |p, core| {
                p.retry_routes(core, &|n, id| configured.contains(&(n.clone(), id)));
            });
        }
    }
}
