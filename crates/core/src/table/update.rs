//! Changes of routes: import from protocols, selection of the best route, import
//! and export tables.

use super::{log_limited, Change, Routes, Rte, RteFlags, TableId};
use crate::attrs::{Rta, Rtd, RteSrc};
use crate::channel::{
    ChState, ChannelId, ChannelLimit, ChannelStats, InputState, LimitAction, LimitDir, LimitState,
};
use crate::damping::FlapEvent;
use crate::fib::Vacancy;
use crate::filter::{FilterRef, FilterResult};
use crate::proto::{
    rte_better, GroupSelection, Proto, ProtoClassId, ProtoId, Recalculate, SelectInGroups, D_FILTERS,
    D_ROUTES,
};
use crate::table::RaMode;
use crate::{log_trace, Core};
use bird_lib::ip::AddrClass;
use bird_lib::{NetAddr, NetMask, NetType, Scope};
use smallvec::SmallVec;
use std::borrow::Cow;
use std::ops::Range;
use std::rc::Rc;

/// Why a route is changed and whether its original input is still usable.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Reason {
    /// An update by the protocol, even when it was rejected and removes the
    /// previous version of the route.
    Update,
    /// An update whose watched next hop or other attributes were changed
    /// by policy without retaining a pre-policy copy.
    Rewritten,
    Withdraw,
    /// Removal by the table, as after the end of a refresh cycle.
    Discard,
}

/// Counter of routes in the table for the state of a route.
pub(super) fn route_counter<'a>(s: &'a mut ChannelStats, r: &Rte) -> &'a mut u32 {
    if r.is_filtered() {
        &mut s.filt_routes
    } else if r.is_damped() {
        &mut s.damp_routes
    } else {
        &mut s.imp_routes
    }
}

/// `rte_same`; flags related to refresh and pruning do not matter.
fn rte_same(a: &Rte, b: &Rte) -> bool {
    Rc::ptr_eq(&a.attrs, &b.attrs) && Rc::ptr_eq(&a.src, &b.src) && a.is_same_validity(b)
}

impl Rte {
    /// Same path as the winner before the update, possibly with new attributes.
    pub(crate) fn is_incumbent(&self, before: Option<&Rte>) -> bool {
        before.is_some_and(|r| r.is_valid() && self.id == r.id && Rc::ptr_eq(&self.src, &r.src))
    }

    /// The protocol may preserve the current winner on a tie. A temporary
    /// leader during a selection has no such privilege.
    pub(crate) fn retain_over(&self, better: &Rte) -> bool {
        self.src.class.rte.retain_best.is_some_and(|retain| {
            self.is_valid()
                && better.is_valid()
                && self.src.class.id == better.src.class.id
                && self.attrs.pref == better.attrs.pref
                && retain(self, better)
        })
    }

    fn is_same_validity(&self, o: &Rte) -> bool {
        const FLAGS: RteFlags = RteFlags::INVALID.union(RteFlags::WATCHED);
        self.flags & FLAGS == o.flags & FLAGS
    }
    const REFRESH: RteFlags = RteFlags::STALE.union(RteFlags::DISCARD).union(RteFlags::MODIFY);

    /// Subscribers already lost this authorization at the end of refresh.
    pub(super) fn discarded_authorization(&self, n: &NetAddr) -> bool {
        self.flags.contains(RteFlags::DISCARD) && n.net_type().is_validation()
    }
}

/// Changes for [`Core::rte_update_after_hook`], `None` for a withdrawn route.
pub type LaterUpdates = Vec<(ChannelId, NetAddr, Option<Rc<Rta>>)>;

impl Core {
    /// Import a new version of a route, or withdraw it with `None`: import
    /// table, filter, MPLS label, limits, damping, selection of the best route
    /// and announcement (`rte_update3`).
    ///
    /// `src` identifies the replaced route. It is the source of `new` too, except
    /// for protocols which choose one of several sources, like `aggregator`.
    pub fn rte_update(&mut self, ch: ChannelId, n: &NetAddr, new: Option<Rte>, src: &Rc<RteSrc>) {
        self.rte_updates_done();
        let Some((pid, in_table)) = self.importing_channel(ch) else { return };
        let is_pipe = |_: &TableId| self.protos[pid].class.id == ProtoClassId::Pipe;
        let Some(from) = self.rt.source.filter(is_pipe) else {
            return self.rte_import(ch, n, new, src, in_table);
        };
        let target = self.channels[ch].table;
        let trail = self.rt.trail.with(from);
        let mut new = new;
        if trail.contains(target) {
            let name = &self.tables[target].name;
            log_limited!(self, pipe_log, log_err, "Pipe loop detected when sending {n} to table {name}");
            // The previous version may be there, as it has got there by a feed, which
            // does not know where the route comes from. It must not stay.
            if self.find_route(target, n, |r| r.sender == ch && Rc::ptr_eq(&r.src, src)).is_none() {
                return;
            }
            new = None;
        }
        let previous = std::mem::replace(&mut self.rt.trail, trail);
        self.rte_import(ch, n, new, src, in_table);
        self.rt.trail = previous;
    }

    /// The same for the main channel and the main source of a protocol
    /// (`rte_update`).
    pub fn rte_update_main(&mut self, pid: ProtoId, n: &NetAddr, new: Option<Rta>) {
        let p = &self.protos[pid];
        let src = p.main_source.clone().expect("protocol without the main source");
        let ch = p.main_channel.expect("protocol without the main channel");
        let new = new.map(|a| Rte::new(a, &src));
        self.rte_update(ch, n, new, &src)
    }

    /// Import routes from the main source after the running hook has returned; `take`
    /// gets them from the instance then. A protocol which exports its own routes is told
    /// about these changes directly, while those made by its hooks have to wait for it in a
    /// queue.
    pub fn rte_update_after_hook<P: Proto>(&mut self, pid: ProtoId, take: fn(&mut P) -> LaterUpdates) {
        self.defer_for(pid, move |core| {
            let list = core.with_proto(pid, |p, _| take(p)).unwrap_or_default();
            let Some(src) = core.protos.get(pid).and_then(|p| p.main_source.clone()) else { return };
            for (ch, n, attrs) in list {
                core.rte_update_later(ch, n, attrs.map(|a| Rte::new(a, &src)), src.clone());
            }
            core.rte_updates_done();
        });
    }

    /// Protocol and import table of a channel. A protocol may still process data
    /// received before its channel went down; such updates are ignored.
    pub(super) fn importing_channel(&self, ch: ChannelId) -> Option<(ProtoId, Option<TableId>)> {
        let c = self.channels.get(ch).filter(|c| c.state == ChState::Up)?;
        Some((c.proto, c.in_table))
    }

    fn rte_import(
        &mut self,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<Rte>,
        src: &Rc<RteSrc>,
        in_table: Option<TableId>,
    ) {
        if let Ok(new) = self.receive_input(ch, n, new, src, in_table) {
            self.rte_update2(ch, n, new, src)
        }
    }

    /// Both import paths reach this point, but local replays do not. A
    /// withdrawal can cover a gap even when there is no route to remove.
    pub(super) fn receive_input(
        &mut self,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<Rte>,
        src: &Rc<RteSrc>,
        in_table: Option<TableId>,
    ) -> Result<Option<Rte>, Unchanged> {
        let withdrawal = new.is_none();
        let result = match in_table {
            None => {
                self.cancel_filtered_retry(ch, n, src);
                Ok(new)
            }
            Some(t) => self.rte_update_in(ch, t, n, new, src),
        };
        if self.channels.get(ch).is_some_and(|c| c.rt.gateway_gaps.is_some()) {
            // The import table may refuse a new path before policy sees it.
            // An unchanged stored input counts. Without an import table,
            // policy sees the input before the independent admission checks.
            if withdrawal
                || result.is_ok()
                || in_table
                    .is_some_and(|t| self.tables[t].fib.find(n).and_then(|net| net.find_src(src)).is_some())
            {
                self.cover_gateway_gap(ch, n, src);
            }
        }
        result
    }

    /// The part of an update after the import table (`rte_update2`).
    pub(super) fn rte_update2(&mut self, ch: ChannelId, n: &NetAddr, new: Option<Rte>, src: &Rc<RteSrc>) {
        let Some(new) = new else {
            self.channels[ch].stats.imp_withdraws_received += 1;
            self.damping_withdraw(ch, n, src);
            return self.rte_recalculate(ch, n, None, src, Reason::Withdraw);
        };
        self.channels[ch].stats.imp_updates_received += 1;
        // A rejected update removes the previous version of the route.
        let (new, reason) = self.rte_process(ch, n, new);
        self.rte_recalculate(ch, n, new, src, reason)
    }

    /// Check a received route, run the import filter and account flaps.
    pub(super) fn rte_process(&mut self, ch: ChannelId, n: &NetAddr, new: Rte) -> (Option<Rte>, Reason) {
        let event = self.damping_event(ch, &new);
        self.filter_input(ch, n, new, event)
    }

    fn filter_input(
        &mut self,
        ch: ChannelId,
        n: &NetAddr,
        mut new: Rte,
        event: Option<FlapEvent>,
    ) -> (Option<Rte>, Reason) {
        new.sender = ch.into();

        let c = &self.channels[ch];
        let replayable = match self.protos[c.proto].class.id {
            ProtoClassId::Static => true,
            ProtoClassId::Bgp => c.can_replay(),
            _ => false,
        };
        let track_gap = c.in_table.is_none()
            && c.proto == new.src.proto
            && matches!(c.in_filter, FilterRef::Filter(_))
            && super::policy::unicast_input(n, &new.src);
        // Compare only across this invocation of the filter. An existing
        // third-party hop or a kept rejection may still carry the input.
        let flags = new.flags;
        let was_watched = flags.contains(RteFlags::WATCHED);
        let retry_filtered = c.in_keep_filtered && !c.disabled;
        let original = (track_gap && (was_watched || retry_filtered) && c.in_filter.changes_routes())
            .then(|| new.attrs.clone());
        if !self.rte_validate(n, &new) {
            if replayable {
                self.policy_wait(ch, n, &new.src, None);
            }
            self.channels[ch].stats.imp_updates_invalid += 1;
            self.rte_trace_in(D_FILTERS, ch, n, &new, "invalid");
            return (None, Reason::Update);
        }

        // Evaluate the received rule on import and on local replay, before policy.
        if n.net_type().is_flow() && self.rt_flowspec_invalid(self.channels[ch].table, n, &new) {
            new.flags.insert(RteFlags::FLOW_INVALID);
        }
        let mut run = || match &self.channels[ch].in_filter {
            FilterRef::Accept => true,
            FilterRef::Reject | FilterRef::Undef => false,
            FilterRef::Filter(f) => {
                let protected = new.attrs.is_vpn_protection();
                let result = self.f_run_import(ch, f, n, &mut new);
                if protected {
                    new.protect_vpn();
                }
                result == FilterResult::Accept
            }
        };
        let (accepted, missing) =
            if replayable || track_gap { self.track_policy(run) } else { (run(), None) };
        let watched = track_gap && new.flags.contains(RteFlags::WATCHED);
        let kept_failure = retry_filtered && missing.is_some() && original.is_some();
        let rewritten = (watched || kept_failure)
            && (new.flags != flags || original.is_some_and(|a| new.policy_rewritten(a)));
        if replayable || kept_failure && !rewritten {
            self.policy_wait(ch, n, &new.src, missing);
        } else if let Some(hop) = missing {
            self.missing_gateway_input(ch, n, &new.src, hop);
        }
        if !accepted {
            new.flags |= RteFlags::FILTERED;
            self.channels[ch].stats.imp_updates_filtered += 1;
            self.rte_trace_in(D_FILTERS, ch, n, &new, "filtered out");
        }
        if self.channels[ch].damping.is_some() {
            self.damping_import(ch, n, &mut new, event);
            if new.is_damped() {
                self.rte_trace_in(D_ROUTES, ch, n, &new, "suppressed [damping]");
            }
        }
        if self.resolve_import(ch, &mut new) && new.is_unresolved() {
            self.rte_trace_in(D_ROUTES, ch, n, &new, "not used [next hop]");
        }
        let reason = if watched && rewritten { Reason::Rewritten } else { Reason::Update };
        ((accepted || self.channels[ch].in_keep_filtered).then_some(new), reason)
    }

    /// Resolve and subscribe to the final next hop. Report a missing hop.
    pub(super) fn resolve_import(&mut self, ch: ChannelId, new: &mut Rte) -> bool {
        let lacking = if new.flags.contains(RteFlags::WATCHED) {
            let (attrs, usable) = self.watch_next_hops(self.channels[ch].table, new);
            if let Some(a) = attrs {
                new.attrs = a;
            }
            !usable
        } else {
            self.lacks_next_hop(ch, &new.attrs)
        };
        if lacking {
            new.flags.insert(RteFlags::UNRESOLVED);
        }
        lacking
    }

    /// Basic checks of a route (`rte_validate`).
    fn rte_validate(&mut self, n: &NetAddr, r: &Rte) -> bool {
        let ty = n.net_type();
        let a = &r.attrs;
        // Scope of a flow specification does not matter.
        let is_usable =
            ty.is_flow() || matches!(n.classify(), Some((AddrClass::Host, scope)) if scope > Scope::Link);
        // Flow rules may have an explicit discard destination. Destinations in EVPN
        // depend on the type of the route.
        let is_dest_valid = match a.dest {
            Rtd::Unreachable if ty.is_flow() => true,
            _ if ty == NetType::Evpn => true,
            dest => ty.is_in(NetMask::DEST) == (dest != Rtd::None),
        };
        let from = || self.protos.get(r.sender_proto(self)).map(|p| p.name.clone()).unwrap_or_default();
        let msg = if !n.validate() {
            format!("Ignoring bogus prefix {n} received via {}", from())
        } else if !is_usable {
            format!("Ignoring bogus route {n} received via {}", from())
        } else if !is_dest_valid {
            format!("Ignoring route {n} with invalid dest {} received via {}", a.dest as u8, from())
        } else if a.dest == Rtd::Unicast && !crate::attrs::nexthop_is_sorted(&a.nh) {
            format!("Ignoring unsorted multipath route {n} received via {}", from())
        } else {
            return true;
        };
        log_limited!(self, invalid_log, log_warn, "{msg}");
        false
    }

    /// Replace, add or remove a route in its network, select the best one, account
    /// and announce the change (`rte_recalculate`). `new` has passed the filter
    /// and may be marked as invalid.
    fn rte_recalculate(
        &mut self,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<Rte>,
        src: &Rc<RteSrc>,
        reason: Reason,
    ) {
        // Label a route which is going to be used, at the latest when its next hop is resolved.
        let pid = self.channels[ch].proto;
        let mut label = None;
        let is_labelled = self.uses_mpls_map(ch);
        let new = match new {
            Some(mut r) if is_labelled && r.is_imported() => {
                match self.mpls_handle_rte(pid, n, &mut r) {
                    Ok(l) => {
                        label = l;
                        Some(r)
                    }
                    Err(()) => {
                        self.channels[ch].stats.imp_updates_invalid += 1;
                        self.rte_trace_in(D_FILTERS, ch, n, &r, "invalid");
                        None
                    }
                }
            }
            new => new,
        };
        let new = new.map(|r| self.rte_intern(r));
        self.rte_replace(ch, n, new, src, reason, is_labelled);
        if let Some(l) = label {
            self.mpls_handle_rte_cleanup(pid, l);
        }
    }

    /// Replace attributes of a route by shared ones.
    #[inline]
    pub(super) fn rte_intern(&mut self, mut r: Rte) -> Rte {
        r.attrs = self.rta_lookup(r.attrs);
        r
    }

    /// Whether routes of the channel are associated with MPLS labels. Routes of
    /// the MPLS channel itself are never labelled.
    pub(super) fn uses_mpls_map(&self, ch: ChannelId) -> bool {
        let p = &self.protos[self.channels[ch].proto];
        p.mpls_map.is_some() && p.mpls_channel != Some(ch)
    }

    /// The same for a route which has its label already and interned attributes.
    /// `is_labelled` is the result of [`Core::uses_mpls_map`].
    fn rte_replace(
        &mut self,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<Rte>,
        src: &Rc<RteSrc>,
        reason: Reason,
        is_labelled: bool,
    ) {
        let t = self.channels[ch].table;
        let slot = self.tables[t].fib.probe(n);
        if let Some(s) = self.rte_store(ch, n, slot, new, src, reason) {
            self.rte_changed(ch, t, n, reason, &s.change(), is_labelled);
        }
    }
    /// Change the table and return what has changed. `slot` is the result of
    /// [`Fib::probe`].
    ///
    /// [`Fib::probe`]: crate::fib::Fib::probe
    pub(super) fn rte_store(
        &mut self,
        ch: ChannelId,
        n: &NetAddr,
        slot: Result<u32, Vacancy>,
        mut new: Option<Rte>,
        src: &Rc<RteSrc>,
        reason: Reason,
    ) -> Option<Selection> {
        let c = &self.channels[ch];
        let (t, pid) = (c.table, c.proto);
        let is_limited = |l: &ChannelLimit| l.config.action != LimitAction::None;
        let (has_rx_limit, has_in_limit) = (is_limited(&c.rx_limit), is_limited(&c.in_limit));
        let tab = &self.tables[t];
        let stored = slot.as_ref().ok().and_then(|s| tab.fib.slot(*s)).map(|net| &net.routes);
        let old = stored.and_then(|l| l.iter().enumerate().find(|(_, r)| Rc::ptr_eq(&r.src, src)));
        let (old_place, old) = old.unzip();
        let has_others = stored.is_some_and(|l| old.is_none() || l.sole().is_none());
        let (old_id, had_imported) = (old.map(|r| r.id), old.is_some_and(Rte::is_imported));
        if let Some(old) = old {
            // The same route got here from another protocol: there are two ways
            // from its origin through pipes, which is not allowed. A withdraw may
            // concern a route refused earlier.
            if old.sender != ch && old.sender_proto(self) != pid {
                if new.is_some() {
                    self.filtered_input_refused(ch, n, src);
                    self.report_collision(t, ch, n);
                }
                return None;
            }
            if let Some(new) = new.as_ref().filter(|new| rte_same(old, new)) {
                if let (Ok(slot), Some(i)) = (slot, old_place) {
                    let id = old.id;
                    self.tables[t].watched.received(id, reason, new);
                    self.rte_refresh(ch, n, (slot, i), new);
                }
                return None;
            }
        } else if has_rx_limit && !self.check_rx_limit(ch, n, new.as_ref()) {
            self.filtered_input_refused(ch, n, src);
            self.damping_refused(ch, n, src);
            return None;
        }
        if has_in_limit && !had_imported && !self.check_in_limit(ch, n, &mut new) {
            self.damping_refused(ch, n, src);
        }
        if old_place.is_none() && new.is_none() {
            if reason == Reason::Withdraw {
                self.channels[ch].stats.imp_withdraws_ignored += 1;
            }
            return None;
        }

        let now = self.now();
        if let Some(new) = &mut new {
            new.id = old_id.unwrap_or_else(|| self.tables[t].alloc_id());
            self.tables[t].watched.received(new.id, reason, new);
            (new.sender, new.lastmod, new.pflags) = (ch.into(), now.into(), 0);
        }

        if has_others {
            let select = self.selection_in_groups(t, &slot, old_place, new.as_mut());
            let change = self.store_beside_best(t, &slot, n, &mut new, old_place, select);
            return change.or_else(|| Some(self.select_best(t, slot, n, new, old_place, select)));
        }
        let old = self.replace_sole(t, slot, n, new.as_ref());
        Some(Selection { new, old, ..Selection::default() })
    }
    /// Remove a route on behalf of the table (`rte_discard`). Its place is given by
    /// the slot of the network and the index of the route. With `is_recording`, the
    /// change is remembered for [`Core::announce_recorded`].
    pub(super) fn rte_discard_at(&mut self, t: TableId, slot: u32, i: usize, is_recording: bool) {
        let Some(net) = self.tables[t].fib.slot(slot) else { return };
        let ch = net.routes[i].sender(self);
        let is_labelled = self.uses_mpls_map(ch);
        let (n, change) = if net.routes.sole().is_none() {
            let n = net.addr.clone();
            let select = self.selection_in_groups(t, &Ok(slot), Some(i), None);
            let change = self.select_best(t, Ok(slot), &n, None, Some(i), select);
            (n, change)
        } else {
            let Some(mut net) = self.tables[t].net_delete(slot) else { return };
            self.rt_net_removed(t);
            (net.addr, Selection { old: net.routes.take_first(), ..Selection::default() })
        };
        if let Some(r) = change.old.as_ref().filter(|r| r.is_filtered()) {
            self.cancel_filtered_retry(ch, &n, &r.src);
        }
        if is_recording && !is_labelled {
            self.record_change(ch, t, n, change, Reason::Discard);
        } else {
            self.rte_changed(ch, t, &n, Reason::Discard, &change.change(), is_labelled);
        }
    }
    /// Account and announce a change of one route.
    fn rte_changed(
        &mut self,
        ch: ChannelId,
        t: TableId,
        n: &NetAddr,
        reason: Reason,
        c: &Change<'_>,
        is_labelled: bool,
    ) {
        self.count_change(ch, n, c.new, c.old, reason);
        self.trace_change(ch, n, c);
        self.rte_announce(t, RaMode::Undef, n, c);
        if is_labelled {
            if let Some(old) = c.old.filter(|r| r.is_imported()) {
                self.mpls_rte_remove(n, old);
            }
            if let Some(new) = c.new.filter(|r| r.is_imported()) {
                self.mpls_rte_insert(n, new);
            }
        }
        if let (Some(old), None) = (c.old, c.new) {
            self.tables[t].release_id(old.id);
        }
    }
    /// Change a network which has no other route. Returns the old route.
    fn replace_sole(
        &mut self,
        t: TableId,
        slot: Result<u32, Vacancy>,
        n: &NetAddr,
        new: Option<&Rte>,
    ) -> Option<Rte> {
        let tab = &mut self.tables[t];
        match (slot, new) {
            (Err(place), Some(new)) => {
                tab.net_insert(place, n, new.clone().into());
                None
            }
            (Ok(slot), Some(new)) => {
                let stored = tab.fib.slot_mut(slot)?.routes.first_mut()?;
                Some(std::mem::replace(stored, new.clone()))
            }
            (Ok(slot), None) => {
                let old = tab.net_delete(slot)?.routes.take_first();
                self.rt_net_removed(t);
                old
            }
            (Err(_), None) => None,
        }
    }
    /// Add a route or change one that is neither the current winner nor the
    /// ordinary winner. Only these leaders need to be considered.
    /// Does nothing and returns `None` in other cases.
    fn store_beside_best(
        &mut self,
        t: TableId,
        slot: &Result<u32, Vacancy>,
        n: &NetAddr,
        changed: &mut Option<Rte>,
        old_place: Option<usize>,
        select: Option<SelectInGroups>,
    ) -> Option<Selection> {
        let (slot, new) = (*slot.as_ref().ok()?, changed.as_ref().filter(|r| r.is_valid())?);
        let tab = &self.tables[t];
        let routes = &tab.fib.slot(slot)?.routes;
        let old = old_place.map(|i| &routes[i]);
        if tab.sorted
            || old_place == Some(0)
            || select.is_some()
            || orders_set(new)
            || !old.is_none_or(Rte::is_valid)
        {
            return None;
        }
        let best = routes.first().filter(|r| r.is_valid())?;
        let ordinary = ordinary_winner(routes);
        if old_place == Some(ordinary) {
            return None;
        }
        let rank = self.challenge(n, new, routes, ordinary);
        let is_better = rank == Some(0);
        let best = best.clone();
        if is_better {
            changed.as_mut()?.set_net_flags(best.pflags);
        }
        let new = changed.as_ref()?;
        let routes = &mut self.tables[t].fib.slot_mut(slot)?.routes;
        let old = match old_place {
            Some(i) => {
                let old = std::mem::replace(&mut routes[i], new.clone());
                if let Some(rank) = rank {
                    routes.move_up(i, rank);
                }
                Some(old)
            }
            None => {
                match rank {
                    Some(i) => routes.insert(i, new.clone()),
                    None => routes.insert_behind_valid(new.clone()),
                }
                None
            }
        };
        let new_best = (!is_better).then(|| best.clone());
        Some(Selection { new: changed.take(), old, new_best, old_best: Some(best), before: None })
    }
    /// Change one of several routes of a network and select the best one.
    fn select_best(
        &mut self,
        t: TableId,
        slot: Result<u32, Vacancy>,
        n: &NetAddr,
        new: Option<Rte>,
        old_place: Option<usize>,
        select: Option<SelectInGroups>,
    ) -> Selection {
        let mut routes = self.take_routes(t, &slot);
        // Group selection can suppress or restore a third route even when neither
        // the best nor the changed route contributes a different next hop. A merged
        // export must see both sets of candidates with their original eligibility.
        let before = (select.is_some()
            && routes.len() > 1
            && self.rt_listeners(t).items.iter().any(|l| l.mode == RaMode::Merged))
        .then(|| Box::new(routes.clone()));
        let is_sorted = self.tables[t].sorted;
        let ordinary = if is_sorted { 0 } else { ordinary_winner(&routes) };
        let old_best = if old_place == Some(0) { None } else { routes.first().cloned() };
        let net_flags = routes.first().map_or(0, |r| r.pflags);
        // A new version usually gets the place of the old one, so others do not move.
        let mut new = new;
        let mut is_placed = false;
        let old = old_place.map(|i| match new.take_if(|new| !is_sorted && new.is_valid() && routes[i].is_valid()) {
            Some(new) => {
                is_placed = true;
                std::mem::replace(&mut routes[i], new)
            }
            None => routes.remove(i),
        });
        let place = Place { old_best: old_best.as_ref().or(old.as_ref()), old_place, ordinary, select };
        let new = match new {
            None if is_placed => Some(self.select_new(n, &mut routes, old_place.unwrap_or(0), place)),
            Some(new) if new.is_valid() => Some(self.insert_route(t, n, &mut routes, new, place)),
            invalid => {
                // Kept for `show route filtered` and similar, always after valid ones. As
                // in C, the newest is before the others in a sorted table or when there
                // is no valid route.
                if let Some(r) = invalid.clone() {
                    let valid = routes.valid().count();
                    routes.insert(if valid == 0 || is_sorted { valid } else { routes.len() }, r);
                }
                if is_sorted {
                    if old_place == Some(1) {
                        self.check_sorted_winner(n, &mut routes, None);
                    }
                } else if select.is_some_and(|s| s(&mut routes, None))
                    || old_place == Some(0)
                    || old_place == Some(ordinary)
                {
                    self.elect_best(n, &mut routes, place.old_best);
                }
                invalid
            }
        };
        Self::order_candidates(&mut routes, is_sorted, new.iter().chain(&old));
        if let Some(first) = routes.first_mut().filter(|_| select.is_none()) {
            first.set_net_flags(net_flags);
        }
        let is_new = |r: &Rte| new.as_ref().is_some_and(|new| new.id == r.id);
        let new_best = routes.first().filter(|r| !is_new(r)).cloned();
        self.store_routes(t, slot, n, routes);
        Selection { new, old, new_best, old_best, before }
    }

    /// The core has ranked classes and preferences. Within a class, removing
    /// even a non-winning route can change which of the others wins.
    pub(crate) fn order_candidates<'a>(
        routes: &mut Routes,
        sorted: bool,
        changed: impl Iterator<Item = &'a Rte>,
    ) {
        let mut seen = SmallVec::<[_; 2]>::new();
        for r in changed {
            let Some(Recalculate::Order(order)) = r.src.class.rte.recalculate else { continue };
            let key = (r.src.class.id, r.attrs.pref);
            if !r.is_valid() || seen.contains(&key) {
                continue;
            }
            seen.push(key);
            let included = |r: &Rte| (r.src.class.id, r.attrs.pref) == key;
            // Leave a shared array alone if the group needs no ordering.
            let count = routes.valid().filter(|r| included(r)).count();
            if count > 1 {
                let mut slots = SmallVec::<[_; 8]>::with_capacity(count);
                slots.extend(routes.iter_mut().take_while(|r| r.is_valid()).filter(|r| included(r)));
                order(&mut slots, sorted);
            }
        }
    }

    #[cold]
    fn report_collision(&mut self, t: TableId, ch: ChannelId, n: &NetAddr) {
        let tab = &mut self.tables[t];
        if !tab.collided.contains(&ch) {
            tab.collided.push(ch);
        }
        let name = &self.tables[t].name;
        log_limited!(self, pipe_log, log_err, "Pipe collision detected when sending {n} to table {name}");
    }

    /// Place of a route: slot of the network and index of the route.
    fn find_route(&self, t: TableId, n: &NetAddr, f: impl Fn(&Rte) -> bool) -> Option<(u32, usize)> {
        let fib = &self.tables[t].fib;
        let slot = fib.find_slot(n)?;
        Some((slot, fib.slot(slot)?.routes.iter().position(f)?))
    }
    /// The place of a network for [`Core::take_routes`], and that of its route.
    fn probe_route(
        &self,
        t: TableId,
        n: &NetAddr,
        f: impl Fn(&Rte) -> bool,
    ) -> (Result<u32, Vacancy>, Option<usize>) {
        let fib = &self.tables[t].fib;
        let place = fib.probe(n);
        let net = place.ok().and_then(|slot| fib.slot(slot));
        (place, net.and_then(|net| net.routes.iter().position(f)))
    }
    fn find_last_route(&self, t: TableId, n: &NetAddr, f: impl Fn(&Rte) -> bool) -> Option<(u32, usize)> {
        let fib = &self.tables[t].fib;
        let slot = fib.find_slot(n)?;
        Some((slot, fib.slot(slot)?.routes.last_position(f)?))
    }
    fn stored_route(&self, t: TableId, (slot, i): (u32, usize)) -> &Rte {
        &self.tables[t].fib.slot(slot).expect("place of a route is valid").routes[i]
    }
    fn stored_route_mut(&mut self, t: TableId, (slot, i): (u32, usize)) -> &mut Rte {
        &mut self.tables[t].fib.slot_mut(slot).expect("place of a route is valid").routes[i]
    }

    /// Take routes of a network out of the table to change them. They have to be
    /// returned by [`Core::store_routes`]. `place` is the result of [`Fib::probe`].
    ///
    /// [`Fib::probe`]: crate::fib::Fib::probe
    pub(crate) fn take_routes(&mut self, t: TableId, place: &Result<u32, Vacancy>) -> Routes {
        let net = place.as_ref().ok().and_then(|s| self.tables[t].fib.slot_mut(*s));
        net.map(|net| std::mem::take(&mut net.routes)).unwrap_or_default()
    }
    pub(crate) fn store_routes(
        &mut self,
        t: TableId,
        place: Result<u32, Vacancy>,
        n: &NetAddr,
        routes: Routes,
    ) {
        let tab = &mut self.tables[t];
        match place {
            Ok(slot) if routes.is_empty() => {
                tab.net_delete(slot);
                self.rt_net_removed(t);
            }
            Ok(slot) => {
                if let Some(net) = tab.fib.slot_mut(slot) {
                    net.routes = routes;
                }
            }
            Err(_) if routes.is_empty() => {}
            Err(place) => tab.net_insert(place, n, routes),
        }
    }

    /// A confirmation can restore an authorization before pruning removes it.
    fn confirm_route(&mut self, t: TableId, n: &NetAddr, pos: (u32, usize)) {
        let r = self.stored_route_mut(t, pos);
        let restored = r.discarded_authorization(n) && r.is_valid();
        r.flags -= Rte::REFRESH;
        if restored {
            self.rt_validation_changed(t);
        }
    }

    /// An identical route may also be a replay of a still unconfirmed input.
    fn rte_refresh(&mut self, ch: ChannelId, n: &NetAddr, pos: (u32, usize), new: &Rte) {
        let t = self.channels[ch].table;
        if new.flags.contains(RteFlags::STALE) {
            self.stored_route_mut(t, pos).flags |= RteFlags::STALE;
        } else {
            self.confirm_route(t, n, pos);
        }
        if !new.is_filtered() {
            self.channels[ch].stats.imp_updates_ignored += 1;
            self.rte_trace_in(D_ROUTES, ch, n, new, "ignored");
        }
    }

    /// Apply the receive limit to a route from a new source; `false` when the
    /// route has to be dropped. With an import table, the limit is applied there.
    fn check_rx_limit(&mut self, ch: ChannelId, n: &NetAddr, new: Option<&Rte>) -> bool {
        let c = &self.channels[ch];
        let Some(new) = new.filter(|_| c.in_table.is_none()) else { return true };
        let count = c.stats.imp_routes + c.stats.filt_routes + c.stats.damp_routes;
        if self.is_within_limit(ch, LimitDir::Rx, count) {
            return true;
        }
        self.channels[ch].stats.imp_updates_ignored += 1;
        self.rte_trace_in(D_FILTERS, ch, n, new, "ignored [limit]");
        false
    }
    /// Apply the import limit to a route which was not accepted yet. An excessive
    /// route is handled as if it was rejected by the filter; `false` tells that it is
    /// not going to be stored.
    fn check_in_limit(&mut self, ch: ChannelId, n: &NetAddr, new: &mut Option<Rte>) -> bool {
        let Some(r) = new.as_mut().filter(|r| r.is_imported()) else { return true };
        if self.is_within_limit(ch, LimitDir::In, self.channels[ch].stats.imp_routes) {
            return true;
        }
        self.channels[ch].stats.imp_updates_ignored += 1;
        self.rte_trace_in(D_FILTERS, ch, n, r, "ignored [limit]");
        let is_kept = self.channels[ch].in_keep_filtered;
        if is_kept {
            r.flags |= RteFlags::FILTERED;
        } else {
            *new = None;
        }
        is_kept
    }
    /// Whether another route may be added to `count` ones. Reaching the limit
    /// triggers its action.
    #[inline]
    pub(super) fn is_within_limit(&mut self, ch: ChannelId, dir: LimitDir, count: u32) -> bool {
        let limit = self.channels[ch].limit_mut(dir);
        if limit.config.action == LimitAction::None {
            return true;
        }
        let config = limit.config;
        if count >= config.limit {
            self.channel_notify_limit(ch, dir, count);
        }
        let limit = self.channels[ch].limit_mut(dir);
        let admitted = config.admits(count) && limit.state != LimitState::Blocked;
        limit.has_refused |= !admitted;
        admitted
    }

    pub(super) fn count_change(
        &mut self,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
        reason: Reason,
    ) {
        let now = self.now();
        let c = &mut self.channels[ch];
        let is_ok = |r: Option<&Rte>| r.is_some_and(Rte::is_imported);
        match reason {
            _ if is_ok(new) => c.stats.imp_updates_accepted += 1,
            // A rejected update is not a withdraw, even if it removes the route.
            Reason::Update | Reason::Rewritten => {}
            _ if is_ok(old) => c.stats.imp_withdraws_accepted += 1,
            Reason::Withdraw => c.stats.imp_withdraws_ignored += 1,
            Reason::Discard => {}
        }
        if let Some(r) = new {
            *route_counter(&mut c.stats, r) += 1;
        }
        if let Some(r) = old {
            let counter = route_counter(&mut c.stats, r);
            *counter = counter.saturating_sub(1);
        }
        let t = &mut self.tables[c.table];
        if is_ok(new) || old.is_some_and(|r| r.is_imported() && !r.discarded_authorization(n)) {
            t.last_rt_change = now;
        }
        t.rt_count = t.rt_count + new.is_some() as u32 - old.is_some() as u32;
        self.count_unresolved(n, new, old);
    }

    /// A new ordinary winner either takes first place or sits immediately
    /// behind the incumbent. Nothing else can displace the incumbent.
    fn challenge(&self, n: &NetAddr, new: &Rte, routes: &Routes, ordinary: usize) -> Option<usize> {
        rte_better(self, n, new, Some(&routes[ordinary])).then(|| usize::from(routes[0].retain_over(new)))
    }

    /// Index of the first route in the range which is worse than the given one, or the end of
    /// the range. The routes are ordered from the best one.
    pub(crate) fn place_in_sorted(&self, n: &NetAddr, routes: &Routes, range: Range<usize>, new: &Rte) -> usize {
        /// More routes are searched by halves, after a look at the last one, as they often come in
        /// this order. A neighbor may send any number of paths to one network, and comparisons
        /// with all of them would block the daemon. The result is different only when there is no
        /// order at all: when metrics (MED) compared just in some pairs make a circle, and then the
        /// order depends on history anyway.
        const ONE_BY_ONE: usize = if cfg!(test) { 3 } else { 256 };
        let is_better = |i: &usize| rte_better(self, n, new, Some(&routes[*i]));
        let (mut from, mut to) = (range.start, range.end);
        if range.len() > ONE_BY_ONE && !is_better(&(to - 1)) {
            return to;
        }
        while to - from > ONE_BY_ONE {
            let middle = from + (to - from) / 2;
            if is_better(&middle) {
                to = middle;
            } else {
                from = middle + 1;
            }
        }
        (from..to).find(is_better).unwrap_or(to)
    }
    /// Put a valid route on its place among others: the best route is the first
    /// one and invalid routes are at the end. In a sorted table, also the rest is
    /// ordered. Returns the stored route, which may have been modified by the
    /// protocol.
    fn insert_route(&self, t: TableId, n: &NetAddr, routes: &mut Routes, new: Rte, place: Place<'_>) -> Rte {
        let valid = routes.valid().count();
        if self.tables[t].sorted {
            // Only the incumbent can be out of the ordinary sort order.
            let incumbent =
                place.old_place != Some(0) && valid > 0 && routes[0].src.class.rte.retain_best.is_some();
            let mut start = usize::from(incumbent);
            // An update usually does not move the route towards the best one.
            if let Some(i) = place.old_place.filter(|&i| start < i && i <= valid) {
                if !rte_better(self, n, &new, Some(&routes[i - 1])) {
                    start = i;
                }
            }
            let mut i = self.place_in_sorted(n, routes, start..valid, &new);
            if i != 0 && new.is_incumbent(place.old_best) && new.retain_over(&routes[0]) {
                i = 0;
            }
            routes.insert(i, new.clone());
            if incumbent && (i == 1 || place.old_place == Some(1)) {
                self.check_sorted_winner(n, routes, Some(valid + 1));
            }
            return new;
        }

        let i = place.old_place.map_or(valid, |i| i.min(valid));
        routes.insert(i, new);
        self.select_new(n, routes, i, place)
    }

    /// The ordinary best alternative has changed. If it displaces the
    /// incumbent, restore the incumbent's ordinary rank without reallocating.
    fn check_sorted_winner(&self, n: &NetAddr, routes: &mut Routes, valid: Option<usize>) {
        let Some(next) = routes.get(1) else { return };
        let best = &routes[0];
        if best.src.class.rte.retain_best.is_none()
            || !rte_better(self, n, next, Some(best))
            || best.retain_over(next)
        {
            return;
        }
        let valid = valid.unwrap_or_else(|| routes.valid().count());
        let end = self.place_in_sorted(n, routes, 2..valid, best);
        let mut moved = routes.iter_mut().take(end);
        let mut prior = moved.next().expect("the incumbent");
        for next in moved {
            std::mem::swap(prior, next);
            prior = next;
        }
    }
    /// Select the best route after a change of the one with the given index.
    fn select_new(&self, n: &NetAddr, routes: &mut Routes, i: usize, place: Place<'_>) -> Rte {
        // With groups, the comparison with the old version of the best route is not enough.
        let forced = place.select.is_some_and(|s| s(routes, Some(i)) || place.old_place == Some(0));
        let new = routes[i].clone();
        let changed_leader = place.ordinary == 1 && matches!(place.old_place, Some(0 | 1));
        if forced
            || changed_leader
            || (place.old_place == Some(0) && !rte_better(self, n, &new, place.old_best))
        {
            self.elect_best(n, routes, place.old_best);
        } else if i > 0 {
            if let Some(rank) = self.challenge(n, &new, routes, place.ordinary) {
                routes.move_up(i, rank);
            }
        }
        new
    }

    /// How to prepare the selection of the best route after a change of one with others, when
    /// groups of routes are needed for that (`rte_recalculate` hook).
    fn selection_in_groups(
        &mut self,
        t: TableId,
        slot: &Result<u32, Vacancy>,
        old_place: Option<usize>,
        new: Option<&mut Rte>,
    ) -> Option<SelectInGroups> {
        let tab = &mut self.tables[t];
        let routes = &mut tab.fib.slot_mut(*slot.as_ref().ok()?).filter(|_| !tab.sorted)?.routes;
        let groups = groups_of(new.as_deref().or_else(|| old_place.map(|i| &routes[i]))?)?;
        (groups.is_needed)(routes, old_place, new).then_some(groups.select)
    }

    /// Reconstruct the ordinary ranking before a change (`rte_find_old_best`).
    /// The changed route alone cannot identify a previous incumbent.
    pub fn rte_find_old_best<'a>(
        &self,
        n: &NetAddr,
        routes: &'a Routes,
        new: Option<&Rte>,
        old: Option<&'a Rte>,
    ) -> Option<&'a Rte> {
        let others = routes.iter().filter(|r| new.is_none_or(|new| new.id != r.id));
        self.best_in_subset(n, old.into_iter().chain(others).filter(|r| r.is_valid()), Cow::Borrowed, None)
    }

    /// Re-elect among the remaining paths. The previous order can depend
    /// on a route which is no longer eligible, even if it was not first.
    pub(crate) fn best_in_subset<'a>(
        &self,
        n: &NetAddr,
        paths: impl Iterator<Item = &'a Rte> + Clone,
        present: fn(&'a Rte) -> Cow<'a, Rte>,
        before: Option<&'a Rte>,
    ) -> Option<&'a Rte> {
        let best = self.election(n, paths.clone(), present, before)?.winner;
        let Some(Recalculate::Order(order)) = best.src.class.rte.recalculate else { return Some(best) };
        let mut group =
            paths.filter(|r| r.src.class.id == best.src.class.id && r.attrs.pref == best.attrs.pref);
        let mut copies: SmallVec<[_; 4]> = group.clone().map(|r| present(r).into_owned()).collect();
        let mut slots: SmallVec<[_; 4]> = copies.iter_mut().collect();
        order(&mut slots, false);
        group.find(|r| r.id == slots[0].id)
    }

    /// Find the best route and move it to the first place.
    pub(crate) fn elect_best(&self, n: &NetAddr, routes: &mut Routes, before: Option<&Rte>) {
        if let Some(e) = self.election(n, routes.valid(), Cow::Borrowed, before) {
            routes.move_up(e.ordinary, usize::from(e.retained));
        }
    }

    /// Select by ordinary rank first. Only the final challenger can decide
    /// whether to retain the incumbent, if it is still present and valid.
    /// The input preserves table order, so the incumbent is first or absent.
    fn election<'a>(
        &self,
        n: &NetAddr,
        paths: impl Iterator<Item = &'a Rte>,
        present: fn(&'a Rte) -> Cow<'a, Rte>,
        before: Option<&Rte>,
    ) -> Option<Election<'a>> {
        let mut paths = paths.enumerate().peekable();
        let (_, first) = paths.next()?;
        let mut e = Election { ordinary: 0, winner: first, retained: false };
        if paths.peek().is_none() {
            return Some(e);
        }
        let initial = present(first);
        let mut leader = Cow::Borrowed(initial.as_ref());
        for (i, r) in paths {
            let candidate = present(r);
            if rte_better(self, n, &candidate, Some(&leader)) {
                (e.ordinary, e.winner, leader) = (i, r, candidate);
            }
        }
        if e.ordinary != 0 && first.is_incumbent(before) && initial.retain_over(&leader) {
            e.winner = first;
            e.retained = true;
        }
        Some(e)
    }

    /// Account routes without a next hop, about which nobody else is told.
    #[inline]
    pub(crate) fn count_unresolved(&mut self, n: &NetAddr, new: Option<&Rte>, old: Option<&Rte>) {
        let flags = |r: Option<&Rte>| r.map_or(RteFlags::empty(), |r| r.flags);
        if (flags(new) | flags(old)).contains(RteFlags::UNRESOLVED) {
            self.count_unresolved_routes(n, new, old);
        }
    }
    #[cold]
    fn count_unresolved_routes(&mut self, n: &NetAddr, new: Option<&Rte>, old: Option<&Rte>) {
        for (r, is_new) in [(new, true), (old, false)] {
            let Some(r) = r.filter(|r| r.is_unresolved()) else { continue };
            let ch = r.sender(self);
            let Some(c) = self.channels.get_mut(ch) else { continue };
            let count = &mut c.stats.unresolved_routes;
            *count = if is_new { *count + 1 } else { count.saturating_sub(1) };
            let t = c.table;
            // It is in the way of others in the same table, see `resolve_host`.
            self.rt_notify_hostcache(t, n, true);
        }
    }

    fn trace_change(&self, ch: ChannelId, n: &NetAddr, c: &Change<'_>) {
        if !self.is_traced(D_ROUTES, ch) {
            return;
        }
        if let Some(new) = c.new.filter(|r| r.is_valid()) {
            let is_best = c.new_best.is_some_and(|r| r.id == new.id);
            let msg = if is_best { "added [best]" } else { "added" };
            self.rte_trace_in(D_ROUTES, ch, n, new, msg);
        } else if let Some(old) = c.old.filter(|r| r.is_valid()) {
            let msg = if c.old_best.is_some_and(|b| b.id != old.id) {
                "removed"
            } else if c.new_best.is_some_and(|r| r.is_valid()) {
                "removed [replaced]"
            } else {
                "removed [sole]"
            };
            self.rte_trace_in(D_ROUTES, ch, n, old, msg);
        }
    }

    /// `rte_trace_in`
    #[inline]
    pub(crate) fn rte_trace_in(&self, flag: u32, ch: ChannelId, n: &NetAddr, r: &Rte, msg: &str) {
        if self.is_traced(flag, ch) {
            self.rte_trace(ch, n, r, '>', msg)
        }
    }
    /// `rte_trace_out`
    #[inline]
    pub(super) fn rte_trace_out(&self, flag: u32, ch: ChannelId, n: &NetAddr, r: &Rte, msg: &str) {
        if self.is_traced(flag, ch) {
            self.rte_trace(ch, n, r, '<', msg)
        }
    }
    #[inline]
    fn is_traced(&self, flag: u32, ch: ChannelId) -> bool {
        debug_assert!(self.traces_routes || !self.has_debug_flag(flag, ch), "note_debug was not called");
        self.traces_routes && self.has_debug_flag(flag, ch)
    }
    fn has_debug_flag(&self, flag: u32, ch: ChannelId) -> bool {
        let Some(c) = self.channels.get(ch) else { return false };
        (c.debug | self.protos.get(c.proto).map_or(0, |p| p.debug)) & flag != 0
    }
    /// To be called with new debug flags of a protocol or a channel.
    pub(crate) fn note_debug(&mut self, flags: u32) {
        self.traces_routes |= flags & (D_ROUTES | D_FILTERS) != 0;
    }
    #[cold]
    fn rte_trace(&self, ch: ChannelId, n: &NetAddr, r: &Rte, dir: char, msg: &str) {
        let c = &self.channels[ch];
        let ids = format_args!("{}L {}G", r.src.local_id(), r.src.global_id);
        let (proto, dest) = (&self.protos[c.proto].name, r.attrs.dest.name());
        log_trace!("{proto}.{} {dir} {msg} {n} {ids} {dest}", c.name);
    }

    /// Let the protocol change a stale route or drop it (`rte_modify`).
    pub(super) fn rte_modify(&mut self, t: TableId, n: &NetAddr, r: &Rte) {
        // Removed first, as the hook may keep the route as it is.
        let Some(pos) = self.find_route(t, n, |x| x.id == r.id) else { return };
        self.stored_route_mut(t, pos).flags -= RteFlags::MODIFY;
        let Some(hook) = r.src.class.rte.modify else { return };
        let ch = r.sender(self);
        let Some(mut new) = hook(self, r) else {
            if self.channels.contains(ch) {
                self.rte_discard_at(t, pos.0, pos.1, false);
            }
            return;
        };
        new.attrs = self.rta_lookup(new.attrs);
        new.flags = r.flags - RteFlags::MODIFY;
        if Rc::ptr_eq(&new.attrs, &r.attrs) {
            let stored = self.stored_route_mut(t, pos);
            new.set_net_flags(stored.pflags);
            stored.pflags = new.pflags;
        } else if self.channels.contains(ch) {
            self.rte_replace(ch, n, Some(new), &r.src, Reason::Discard, self.uses_mpls_map(ch));
        }
    }

    /// Use a route which was suppressed by damping until now: clear `DAMPED` and
    /// recalculate the net, as if the route has just been imported. Does nothing
    /// when there is no such route or it is not suppressed.
    pub(crate) fn rte_release_damped(&mut self, ch: ChannelId, n: &NetAddr, src: &Rc<RteSrc>) {
        let t = self.channels[ch].table;
        let found = self.tables[t].fib.find(n).and_then(|net| net.find_src(src));
        let Some(r) = found.filter(|r| r.sender == ch && r.is_damped()) else { return };
        let mut new = r.clone();
        new.flags -= RteFlags::DAMPED;
        self.rte_trace_in(D_ROUTES, ch, n, &new, "reused [damping]");
        self.rte_recalculate(ch, n, Some(new), src, Reason::Discard);
    }

    // Import table

    /// Store a route as it was received; the result tells whether and how to go on
    /// with the update (`rte_update_in`).
    pub(super) fn rte_update_in(
        &mut self,
        ch: ChannelId,
        t: TableId,
        n: &NetAddr,
        new: Option<Rte>,
        src: &Rc<RteSrc>,
    ) -> Result<Option<Rte>, Unchanged> {
        let new = new.map(|mut r| {
            r.attrs = self.rta_lookup(r.attrs);
            r.sender = ch.into();
            r
        });
        let (slot, pos) = self.probe_route(t, n, |r| Rc::ptr_eq(&r.src, src));
        let Some(new) = new else {
            if pos.is_none() {
                let s = &mut self.channels[ch].stats;
                s.imp_withdraws_received += 1;
                s.imp_withdraws_ignored += 1;
                return Err(Unchanged);
            }
            self.replace_simple(t, n, None, slot, pos);
            return Ok(None);
        };

        let ignore = |core: &mut Core| {
            let s = &mut core.channels[ch].stats;
            s.imp_updates_received += 1;
            s.imp_updates_ignored += 1;
            Err(Unchanged)
        };
        if let (Ok(slot), Some(pos)) = (slot, pos) {
            let old = self.stored_route_mut(t, (slot, pos));
            if rte_same(old, &new) {
                // A route confirmed in a refresh cycle has to be refreshed in the
                // main table too.
                let was_stale = old.flags.intersects(Rte::REFRESH);
                let confirmation = was_stale && !old.flags.contains(RteFlags::MODIFY);
                old.flags -= Rte::REFRESH;
                let id = old.id;
                // An identical confirmation during a limited replay is not a
                // new candidate. Confirm liveness now and leave admission to
                // the walk. Removing LLGR depreference is a real change.
                if confirmation && self.defer_confirmation(ch, id) {
                    let main = self.channels[ch].table;
                    let same = |r: &Rte| r.sender == ch && Rc::ptr_eq(&r.src, src);
                    if let Some(place) = self.find_route(main, n, same) {
                        self.confirm_route(main, n, place);
                    }
                    // The first real announcement still starts the comparison
                    // for damping. Import policy may exempt this path.
                    if self.channels[ch].damping.is_some() {
                        let (result, reason) = self.rte_process(ch, n, new);
                        if !result.as_ref().is_some_and(Rte::is_imported) {
                            self.channels[ch].stats.imp_updates_received += 1;
                            self.rte_recalculate(ch, n, result, src, reason);
                            return Err(Unchanged);
                        }
                    }
                    return ignore(self);
                }
                return if was_stale { Ok(Some(new)) } else { ignore(self) };
            }
        } else if !self.is_within_limit(ch, LimitDir::Rx, self.tables[t].rt_count) {
            self.channel_mark_input_gap(ch, InputState::Limited);
            self.rte_trace_in(D_FILTERS, ch, n, &new, "ignored [limit]");
            return ignore(self);
        }
        self.replace_simple(t, n, Some(new.clone()), slot, pos);
        Ok(Some(new))
    }

    /// Change a route in an import or export table and announce it. There is no
    /// selection of the best route. The place of the network and of the old route is given.
    fn replace_simple(
        &mut self,
        t: TableId,
        n: &NetAddr,
        new: Option<Rte>,
        slot: Result<u32, Vacancy>,
        pos: Option<usize>,
    ) {
        let now = self.now();
        let mut routes = self.take_routes(t, &slot);
        let old = pos.map(|i| match new {
            Some(_) => routes[i].clone(),
            None => routes.remove(i),
        });
        let tab = &mut self.tables[t];
        let new = new.map(|mut r| {
            r.id = old.as_ref().map_or_else(|| tab.alloc_id(), |old| old.id);
            r.lastmod = now.into();
            r
        });
        tab.rt_count = tab.rt_count + new.is_some() as u32 - old.is_some() as u32;
        match (&new, pos) {
            (Some(new), Some(i)) => routes[i] = new.clone(),
            (Some(new), None) => routes.push(new.clone()),
            (None, _) => {}
        }
        self.store_routes(t, slot, n, routes);
        let released = old.as_ref().filter(|_| new.is_none());
        if let Some(r) = released {
            // A pending retry belongs to the raw path, even when the
            // policy result disappeared while its gateway was unavailable.
            let ch = r.sender(self);
            if self.channels.get(ch).is_some_and(|c| c.in_table == Some(t)) {
                self.policy_wait(ch, n, &r.src, None);
            }
        }
        let change = Change { new: new.as_ref(), old: old.as_ref(), ..Change::default() };
        self.rte_announce(t, RaMode::Any, n, &change);
        if let Some(r) = released {
            self.tables[t].release_id(r.id);
        }
    }

    /// Expire unconfirmed paths immediately in the import and main tables.
    /// The predicate sees the received path and, if available, its policy result.
    /// Without an import table only the latter is available.
    pub fn rt_discard_stale(&mut self, ch: ChannelId, discard: impl Fn(&Rte, Option<&Rte>) -> bool) {
        self.rte_updates_done();
        let Some(c) = self.channels.get(ch) else { return };
        let (main, input) = (c.table, c.in_table);
        let stale = |r: &Rte| r.sender == ch && r.flags.contains(RteFlags::STALE);
        let current =
            |core: &Self| core.channels.get(ch).is_some_and(|c| c.table == main && c.in_table == input);
        let t = input.unwrap_or(main);
        let mut cursor = super::FibCursor::default();
        while let Some(slot) = self.tables[t].fib.next(&mut cursor) {
            // Discard from the end. Each announcement may change this network.
            while let Some(net) = self.tables[t].fib.slot(slot) {
                let remove = |r: &Rte| {
                    if !stale(r) {
                        return false;
                    }
                    let imported = || self.tables[main].fib.find(&net.addr)?.find_src(&r.src);
                    discard(r, (t != main).then(imported).flatten().filter(|r| stale(r)))
                };
                let Some(i) = net.routes.last_position(remove) else { break };
                if t == main {
                    self.rte_discard_at(t, slot, i, false);
                } else {
                    let (n, src) = (net.addr.clone(), net.routes[i].src.clone());
                    self.replace_simple(t, &n, None, Ok(slot), Some(i));
                    if !current(self) {
                        return;
                    }
                    let same = |r: &Rte| stale(r) && Rc::ptr_eq(&r.src, &src);
                    if let Some((slot, i)) = self.find_route(main, &n, same) {
                        self.rte_discard_at(main, slot, i, false);
                    }
                }
                if !current(self) {
                    return;
                }
            }
        }
    }

    /// Remove all routes from an import or export table, or just those which are
    /// stale after a refresh cycle (`rt_prune_sync`).
    pub fn rt_prune_sync(&mut self, t: TableId, all: bool) {
        self.rte_updates_done();
        if !self.tables.contains(t) {
            return;
        }
        if all {
            self.tables[t].clear_seq += 1;
            if self.rt_listeners(t).items.is_empty() && self.tables[t].forget_routes() {
                return;
            }
        }
        let tab = &self.tables[t];
        let is_removed = |r: &Rte| all || r.flags.intersects(RteFlags::STALE | RteFlags::DISCARD);
        let mut cursor = super::FibCursor::default();
        let mut nets = vec![];
        while let Some(slot) = tab.fib.next(&mut cursor) {
            nets.extend(
                tab.fib.slot(slot).filter(|n| n.routes.iter().any(is_removed)).map(|n| n.addr.clone()),
            );
        }
        for n in nets {
            // From the last one, so the others do not move
            while let Some((slot, pos)) = self.find_last_route(t, &n, is_removed) {
                self.replace_simple(t, &n, None, Ok(slot), Some(pos));
            }
        }
        self.tables[t].fib.compact();
    }

    pub(super) fn replay_import(&mut self, ch: ChannelId, n: &NetAddr, mut r: Rte) {
        // The next hop follows current reachability. Only a peer update can
        // confirm a retained path or remove its long-lived restart status.
        if let Some(a) = self.rte_updated_attrs(self.channels[ch].table, &r) {
            r.attrs = a;
        }
        // A directly connected third-party gateway can move to a new
        // interface. A policy reading ifname must see that move too.
        if r.flags.contains(RteFlags::WATCHED) && matches!(self.channels[ch].in_filter, FilterRef::Filter(_))
        {
            if let (Some(a), _) = self.resolve_watched(&r) {
                r.attrs = a;
            }
        }
        let modified = r.flags.contains(RteFlags::MODIFY);
        r.flags &= RteFlags::WATCHED | RteFlags::STALE;
        let src = r.src.clone();
        self.channels[ch].stats.imp_updates_received += 1;
        let (mut new, reason) = self.filter_input(ch, n, r, None);
        // Reapply LLGR after policy, even on first admission. Discarding the
        // path here also invalidates its input for any subsequent replay.
        let eligible = new.as_ref().filter(|r| modified && !r.is_filtered());
        if let (Some(modify), Some(r)) = (src.class.rte.modify, eligible) {
            new = modify(self, r);
            if new.is_none() {
                if let Some(t) = self.channels[ch].in_table {
                    let _ = self.rte_update_in(ch, t, n, None, &src);
                }
            }
        }
        self.rte_recalculate(ch, n, new, &src, reason);
    }

    /// Reload a part of the import table, returning `true` at the end. The
    /// position is in `Channel::reload_active`.
    pub(crate) fn rt_reload_channel(&mut self, ch: ChannelId) -> bool {
        const ROUTES_PER_RUN: usize = 64;
        let Some(c) = self.channels.get(ch).filter(|c| c.can_replay()) else { return true };
        let (main, Some(t)) = (c.table, c.in_table) else { return true };
        let mut cursor = c.reload_active.unwrap_or_else(|| {
            self.begin_replay(ch);
            self.rt_begin_walk(main, t)
        });
        let mut count = 0;
        while count < ROUTES_PER_RUN {
            let Some(slot) = self.tables[t].fib.next(&mut cursor) else {
                if super::replay::Replay::next_pass(&mut self.channels[ch].rt.reload_pass) {
                    cursor = self.rt_begin_walk(main, t);
                    continue;
                }
                self.channels[ch].reload_active = None;
                return true;
            };
            self.channels[ch].reload_active = Some(cursor);
            let Some(net) = self.tables[t].fib.slot(slot) else { continue };
            // A response to one path may remove the next and reuse its id or slot.
            let n = net.addr.clone();
            let paths: SmallVec<[_; 4]> = net.routes.iter().map(|r| (r.id, r.src.clone())).collect();
            count += paths.len();
            for (id, src) in paths {
                let Some(net) = self.tables[t].fib.slot(slot).filter(|net| net.addr == n) else { break };
                let same_path = |r: &&Rte| r.id == id && Rc::ptr_eq(&r.src, &src);
                let Some(r) = net.routes.iter().find(same_path).cloned() else { continue };
                if !self.replay_input(ch, &n, id, &src) {
                    continue;
                }
                self.replay_import(ch, &n, r);
                self.run_deferred();
                let Some(c) = self.channels.get(ch) else { return true };
                if !c.can_replay() || c.table != main || c.in_table != Some(t) {
                    return true;
                }
                if c.reload_active != Some(cursor) {
                    return false;
                }
            }
        }
        false
    }

    // Export table

    /// Update the export table; `false` when nothing changed
    /// (`rte_update_out`). The table has all routes with their sources for
    /// channels in the mode `Any`, otherwise one route for a network.
    pub fn rte_update_out(
        &mut self,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
        refeed: bool,
    ) -> bool {
        self.store_export(ch, n, new.cloned(), old, refeed)
    }

    pub(super) fn store_export(
        &mut self,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<Rte>,
        old: Option<&Rte>,
        refeed: bool,
    ) -> bool {
        let c = &self.channels[ch];
        let any = c.ra_mode.for_net(n) == RaMode::Any;
        let Some(t) = c.out_table else { return true };
        let Some(src) = new.as_ref().or(old).map(|r| r.src.clone()) else { return false };
        let (slot, pos) = self.probe_route(t, n, |r| !any || Rc::ptr_eq(&r.src, &src));
        let new = new.map(|mut r| {
            r.attrs = self.rta_lookup(r.attrs);
            (r.sender, r.flags) = (ch.into(), RteFlags::empty());
            r
        });
        let old = slot.ok().zip(pos).map(|place| self.stored_route(t, place));
        match (&new, old) {
            (Some(new), Some(old)) if rte_same(old, new) => return refeed,
            (None, None) => return false,
            _ => {}
        }
        self.replace_simple(t, n, new, slot, pos);
        true
    }
}

/// The update has no effect.
pub(super) struct Unchanged;

/// Result of a change of one route.
#[derive(Default)]
pub(super) struct Selection {
    pub(super) new: Option<Rte>,
    pub(super) old: Option<Rte>,
    /// The best route before and after the change, unless it is the changed one.
    /// These are copies, as the table may change during the announcement.
    pub(super) new_best: Option<Rte>,
    pub(super) old_best: Option<Rte>,
    before: Option<Box<Routes>>,
}
impl Selection {
    pub(super) fn change(&self) -> Change<'_> {
        let (new, old) = (self.new.as_ref(), self.old.as_ref());
        let (new_best, old_best) = (self.new_best.as_ref().or(new), self.old_best.as_ref().or(old));
        Change { new, old, new_best, old_best, before: self.before.as_deref() }
    }
}

/// How to select the best route when some are chosen from groups.
pub(crate) fn groups_of(r: &Rte) -> Option<GroupSelection> {
    match r.src.class.rte.recalculate? {
        Recalculate::Groups(groups) => Some(groups),
        Recalculate::Order(_) => None,
    }
}

pub(super) fn orders_set(r: &Rte) -> bool {
    matches!(r.src.class.rte.recalculate, Some(Recalculate::Order(_)))
}

struct Election<'a> {
    ordinary: usize,
    winner: &'a Rte,
    retained: bool,
}

/// Where and among what a changed route has been.
#[derive(Clone, Copy)]
struct Place<'a> {
    old_best: Option<&'a Rte>,
    /// Index of the winner without the incumbent exception.
    ordinary: usize,
    /// Index of the old version, which is not there any more.
    old_place: Option<usize>,
    /// Set when groups of routes are needed.
    select: Option<SelectInGroups>,
}

/// An unsorted table keeps the ordinary winner second whenever a tie
/// exception keeps the previous winner first.
fn ordinary_winner(routes: &Routes) -> usize {
    usize::from(routes.get(1).is_some_and(|r| routes[0].retain_over(r)))
}
