//! Choice of channels by route targets.
//!
//! A table of VPN routes is read by all VRFs or bridges, of which there may be hundreds, and
//! each route is imported by a few of them. To ask all of them about every change would take
//! most of the time. Therefore, a protocol may tell which extended communities its channel
//! wants ([`Core::channel_want_targets`]), and it does not hear about other routes. Such
//! routes are counted once for the table, as if every channel had refused them itself.

use super::announce::Aspects;
use super::batch::Changes;
use super::{Change, Listener, ListenerList, RaMode, Rte, TableId};
use crate::attrs::{Rta, EA_BGP_EXT_COMMUNITY};
use crate::channel::{Channel, ChannelId, ChannelStats, ExportState};
use crate::{sets, Core};
use smallvec::SmallVec;
use std::rc::Rc;

/// Extended communities, disjoint intervals of which a route needs at least one.
pub type WantedTargets = Rc<[(u64, u64)]>;

/// Places of channels in [`ListenerList`], in ascending order
type Places = SmallVec<[u32; 16]>;

fn communities(a: &Rta) -> impl Iterator<Item = u64> + '_ {
    sets::iter(a.eattrs.get_data(EA_BGP_EXT_COMMUNITY).map_or(&[][..], |c| c))
}

/// Channels by targets which they want.
#[derive(Default)]
pub(super) struct TargetIndex {
    /// Targets with places of channels, sorted
    by_target: Vec<(u64, u32)>,
    /// Channels which hear about all changes
    others: Vec<u32>,
    /// There are channels which do not.
    is_used: bool,
}

impl TargetIndex {
    fn add_places(&self, a: &Rta, to: &mut Places) {
        for ec in communities(a) {
            let start = self.by_target.partition_point(|t| t.0 < ec);
            to.extend(self.by_target[start..].iter().take_while(|t| t.0 == ec).map(|t| t.1));
        }
    }
    /// Channels for which some of the routes in a change have targets. Others neither accept the
    /// new route nor have exported the old one.
    fn places(&self, c: &Change<'_>) -> Places {
        self.route_places([c.new, c.old, c.new_best, c.old_best].into_iter().flatten())
    }
    fn route_places<'a>(&self, routes: impl Iterator<Item = &'a Rte>) -> Places {
        let mut places = Places::new();
        let mut last: Option<&Rte> = None;
        for r in routes {
            if !last.is_some_and(|last| Rc::ptr_eq(&last.attrs, &r.attrs)) {
                self.add_places(&r.attrs, &mut places);
            }
            last = Some(r);
        }
        places.sort_unstable();
        places.dedup();
        places
    }
}

impl ListenerList {
    pub(super) fn new(core: &Core, items: Vec<Listener>) -> ListenerList {
        let mut index = TargetIndex::default();
        for (i, l) in (0..).zip(&items) {
            if l.by_targets {
                index.is_used = true;
                index.by_target.extend(core.channels[l.ch].targets().into_iter().map(|ec| (ec, i)));
            } else {
                index.others.push(i);
            }
        }
        index.by_target.sort_unstable();
        let needs_routes = items.iter().any(|l| l.mode.needs_routes());
        let needs_unresolved = items.iter().any(|l| l.hears_unresolved);
        let mut writers = items.iter().filter(|l| !core.protos.get(l.proto).is_some_and(|p| p.just_listens));
        let multiple_writers = writers.nth(1).is_some();
        ListenerList { items, needs_routes, needs_unresolved, multiple_writers, index }
    }
    /// During next-hop failure any of the previous or remaining paths may
    /// match a VRF. Keep using the target index for these notifications.
    pub(super) fn for_pending<'a>(&self, paths: impl Iterator<Item = &'a Rte>) -> Option<Places> {
        if !self.index.is_used {
            return None;
        }
        let mut places = self.index.route_places(paths);
        places.extend_from_slice(&self.index.others);
        places.sort_unstable();
        Some(places)
    }
    /// Channels in the given places or all of them
    #[inline]
    pub(super) fn told<'a>(&'a self, chosen: Option<&'a [u32]>) -> impl Iterator<Item = &'a Listener> {
        let count = chosen.map_or(self.items.len(), <[u32]>::len);
        (0..count).map(move |i| &self.items[chosen.map_or(i, |c| c[i] as usize)])
    }
}

/// Numbers of announced routes and withdrawals, for modes `Any` and `Optimal`
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub(super) struct Heard([Count; 2]);
#[derive(Clone, Copy, Default, PartialEq, Debug)]
struct Count {
    updates: u32,
    withdraws: u32,
}
impl Heard {
    /// What a channel of each mode counts when it hears about the change and refuses it. This has
    /// to agree with `rt_notify_any` and `rt_notify_basic`.
    fn about(about: Aspects, c: &Change<'_>) -> Heard {
        let count = |mode, new: Option<&Rte>, old: Option<&Rte>| {
            if !about.concern(mode) {
                return Count::default();
            }
            let has_other_source =
                mode == RaMode::Any && new.zip(old).is_some_and(|(new, old)| !Rc::ptr_eq(&new.src, &old.src));
            Count { updates: new.is_some() as u32, withdraws: (new.is_none() || has_other_source) as u32 }
        };
        Heard([count(RaMode::Any, c.new, c.old), count(RaMode::Optimal, c.new_best, c.old_best)])
    }
    fn add(&mut self, more: Heard) {
        for (sum, c) in self.0.iter_mut().zip(more.0) {
            sum.updates = sum.updates.wrapping_add(c.updates);
            sum.withdraws = sum.withdraws.wrapping_add(c.withdraws);
        }
    }
}

impl Channel {
    /// Does the channel hear just about routes with its targets? It does not before its feed is
    /// finished: routes exported because of previous targets may have none of the present ones.
    pub(super) fn is_told_by_targets(&self) -> bool {
        self.export_state == ExportState::Ready
            && matches!(self.ra_mode, RaMode::Any | RaMode::Optimal)
            && self.rt.wanted_targets.as_ref().is_some_and(|t| t.iter().all(|(from, to)| from == to))
    }
    pub(crate) fn has_targets(&self) -> bool {
        self.rt.wanted_targets.is_some()
    }
    pub(super) fn targets(&self) -> Vec<u64> {
        self.rt.wanted_targets.iter().flat_map(|t| t.iter()).map(|(ec, _)| *ec).collect()
    }
    /// Count changes which were kept from the channel. It would have refused them.
    fn count_kept(&self, announced: &Heard, s: &mut ChannelStats) {
        let place = (self.ra_mode == RaMode::Optimal) as usize;
        let (all, heard) = (announced.0[place], self.rt.heard.0[place]);
        let updates = all.updates.wrapping_sub(heard.updates);
        s.exp_updates_received = s.exp_updates_received.wrapping_add(updates);
        s.exp_updates_rejected = s.exp_updates_rejected.wrapping_add(updates);
        let withdraws = all.withdraws.wrapping_sub(heard.withdraws);
        s.exp_withdraws_received = s.exp_withdraws_received.wrapping_add(withdraws);
    }
}

/// The last attributes without targets wanted by a channel, found during its feed. Many routes
/// in a row usually have the same ones.
#[derive(Default)]
pub(super) struct Unwanted(Option<Rc<Rta>>);
impl Unwanted {
    pub(super) fn contains(&mut self, c: &Channel, a: &Rc<Rta>) -> bool {
        let Some(targets) = &c.rt.wanted_targets else { return false };
        if self.0.as_ref().is_some_and(|last| Rc::ptr_eq(last, a)) {
            return true;
        }
        let is_wanted = |ec: u64| targets.iter().any(|(from, to)| (*from..=*to).contains(&ec));
        let is_unwanted = !communities(a).any(is_wanted);
        if is_unwanted {
            self.0 = Some(a.clone());
        }
        is_unwanted
    }
}

impl Core {
    /// The protocol rejects all routes without some of these extended communities in `preexport`,
    /// so its channel does not have to hear about them. `None` if there is no such condition.
    /// Routes are exported again if they were already, as other ones may be accepted now.
    pub fn channel_want_targets(&mut self, ch: ChannelId, targets: Option<WantedTargets>) {
        // Changes until now were refused because of the old ones.
        self.rt_update_listeners(self.channels[ch].table);
        self.channels[ch].rt.wanted_targets = targets;
        self.channel_request_feeding(ch);
    }
    /// Places of channels to be told about a change, `None` when all of them are. The change is
    /// counted for others.
    pub(super) fn choose_listeners(
        &mut self,
        t: TableId,
        listeners: &ListenerList,
        about: Aspects,
        c: &Change<'_>,
    ) -> Option<Places> {
        // Messages about refused routes are wanted when something is traced.
        if !listeners.index.is_used || self.traces_routes {
            return None;
        }
        let mut places = listeners.index.places(c);
        let heard = Heard::about(about, c);
        self.tables[t].announced.add(heard);
        for i in &places {
            if let Some(ch) = self.channels.get_mut(listeners.items[*i as usize].ch) {
                ch.rt.heard.add(heard);
            }
        }
        if !listeners.index.others.is_empty() {
            places.extend_from_slice(&listeners.index.others);
            places.sort_unstable();
        }
        Some(places)
    }
    /// The same for changes made together: pairs of a channel told by targets and a change, sorted.
    /// Others are told about all changes.
    pub(super) fn choose_changes(&mut self, t: TableId, listeners: &ListenerList, changes: &mut Changes) {
        let mut pairs = std::mem::take(&mut changes.chosen);
        for (i, r) in (0..).zip(&changes.list).filter(|(_, r)| listeners.index.is_used && r.seq > 0) {
            let c = r.change(&changes.routes);
            let heard = Heard::about(r.about, &c);
            self.tables[t].announced.add(heard);
            for place in listeners.index.places(&c) {
                pairs.push((place, i));
                if let Some(ch) = self.channels.get_mut(listeners.items[place as usize].ch) {
                    ch.rt.heard.add(heard);
                }
            }
        }
        pairs.sort_unstable();
        changes.chosen = pairs;
    }
    /// Statistics of a channel with changes which were kept from it.
    pub(crate) fn channel_stats(&self, ch: ChannelId) -> ChannelStats {
        let c = &self.channels[ch];
        let mut s = c.stats;
        if let Some(t) = self.tables.get(c.table).filter(|t| !t.listeners_changed && c.is_told_by_targets()) {
            c.count_kept(&t.announced, &mut s);
        }
        s
    }
    /// Move common counts to channels before the list of channels changes.
    pub(super) fn settle_kept_changes(&mut self, t: TableId) {
        let announced = std::mem::take(&mut self.tables[t].announced);
        if announced == Heard::default() {
            return;
        }
        let listeners = self.tables[t].listeners.clone();
        for l in listeners.items.iter().filter(|l| l.by_targets) {
            let Some(c) = self.channels.get_mut(l.ch) else { continue };
            let mut s = c.stats;
            c.count_kept(&announced, &mut s);
            (c.stats, c.rt.heard) = (s, Heard::default());
        }
    }
}
