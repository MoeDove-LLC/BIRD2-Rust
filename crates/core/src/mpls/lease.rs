//! Leases: labels which protocols take directly, not by a map of classes.
//!
//! A lease belongs to an MPLS channel and ends at the latest with its cleanup, when its routes
//! are gone. A neighbor may use a label for a while after it was returned, and then it must
//! not lead elsewhere. Therefore labels which were not used yet are given first, then the
//! one which has been free for the longest time (RFC 3478 3.3, RFC 4781 6), but none before
//! the end of the rest which its protocol has asked for. Labels of classes of routes
//! ([`FecMap`]) follow the same order where somebody leases from their range. Elsewhere the
//! lowest free one is used, as in the original.
//!
//! After a restart with the option `-R`, neighbors use labels of the previous daemon, whose
//! routes are still in the kernel. What they were for is not known, so they get new labels
//! while the old ones stay as they are (RFC 3478 3.2, RFC 4781 5). Protocol `kernel` reports
//! these labels by [`Core::mpls_label_found`].

use super::*;
use crate::channel::{ChState, ChannelId};
use crate::proto::ProtoId;
use crate::{log_warn, Core};
use bird_lib::bits::Bmap;
use bird_lib::Btime;
use hashbrown::HashMap;
use smallvec::SmallVec;
use std::collections::BTreeSet;

/// Labels of a domain which are leased, and labels which wait: nobody has them, but they are
/// not free as others are.
#[derive(Default)]
pub(super) struct Leases {
    labels: HashMap<u32, Lease>,
    /// Returned labels of each current range in the order in which they are given again, those which nobody can have
    /// now apart from others. Ranges may overlap, so a label may be there several times.
    returned: BTreeSet<(RangeId, Place, Btime, u32)>,
    /// The kernel accepted labels below this one when the last was leased.
    limit: u32,
    /// Labels of the previous daemon
    found: Bmap,
    /// Ranges which channels have or had for themselves. A channel knows what its labels were for, also in a
    /// range which was replaced meanwhile. They are forgotten with the channel.
    reserved: Vec<(RangeId, ChannelId)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Lease {
    Held {
        ch: ChannelId,
        range: RangeId,
    },
    /// Free since or from the given time, a label of this range before
    Returned {
        from: Btime,
        range: RangeId,
    },
}
/// There may be many of them.
const _: () = assert!(size_of::<Lease>() == 16);

/// Who may have a returned label
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Place {
    Usual,
    /// The kernel does not accept it, so it is not leased.
    AboveLimit,
    /// It is in a range which a channel has for itself, and is given from that one only.
    InBlock,
}

/// Why a label was not leased.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LabelTaken {
    /// Who has the label. Nobody when it is reserved or out of the range.
    pub by: Option<ProtoId>,
}
/// Why a whole range was not leased.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RangeTaken {
    /// The label which has, or had just now, another meaning. `None` when somebody else has the
    /// whole range, or there is no such range.
    pub label: Option<u32>,
    pub by: Option<ProtoId>,
}

impl Leases {
    /// Does the label wait? Others which are not free are in use.
    pub(super) fn is_waiting(&self, label: u32) -> bool {
        self.found.test(label) || matches!(self.labels.get(&label), Some(Lease::Returned { .. }))
    }
    /// Channel which has the label
    pub(super) fn holder(&self, label: u32) -> Option<ChannelId> {
        match self.labels.get(&label) {
            Some(Lease::Held { ch, .. }) => Some(*ch),
            _ => None,
        }
    }
    /// All leased labels with their channels
    pub(super) fn held(&self) -> impl Iterator<Item = (u32, ChannelId)> + '_ {
        self.labels.iter().filter_map(|(label, l)| match l {
            Lease::Held { ch, .. } => Some((*label, *ch)),
            Lease::Returned { .. } => None,
        })
    }
    /// A label of the previous daemon
    pub(super) fn is_found(&self, label: u32) -> bool {
        self.found.test(label)
    }
    /// Time from which a returned label may be used
    pub(super) fn returned_from(&self, label: u32) -> Option<Btime> {
        match self.labels.get(&label) {
            Some(Lease::Returned { from, .. }) => Some(*from),
            _ => None,
        }
    }

    /// The label does not wait any more. `false` when it did not.
    fn stop_waiting(&mut self, label: u32, ranges: &[MplsRange]) -> bool {
        if !self.is_waiting(label) {
            return false;
        }
        self.found.clear(label);
        if let Some(Lease::Returned { from, .. }) = self.labels.remove(&label) {
            for place in self.places(label, from, ranges) {
                self.returned.remove(&place);
            }
        }
        true
    }
    /// What `returned` has for a label.
    fn places(
        &self,
        label: u32,
        from: Btime,
        ranges: &[MplsRange],
    ) -> SmallVec<[(RangeId, Place, Btime, u32); 4]> {
        let place = |r| match label {
            _ if block_with(label, r, ranges).is_some() => Place::InBlock,
            l if l >= self.limit => Place::AboveLimit,
            _ => Place::Usual,
        };
        MplsRange::all_with(label, ranges).map(|r| (r, place(r), from, label)).collect()
    }
    /// Number of labels of the range which nobody has, but which are not given before some time has passed
    fn unavailable(&self, r: &MplsRange, now: Btime) -> u32 {
        let of = |place| (r.id(), place, now, u32::MAX)..=(r.id(), place, Btime(i64::MAX), u32::MAX);
        let places = [Place::Usual, Place::AboveLimit, Place::InBlock];
        let resting: usize = places.map(|p| self.returned.range(of(p)).count()).iter().sum();
        let found = self.found.iter().filter(|label| r.contains(*label));
        (resting + found.count()) as u32
    }
    /// Returned label which has been free for the longest time. Only leases respect the limit of the kernel.
    fn longest_free(&self, range: RangeId, now: Btime, is_lease: bool) -> Option<u32> {
        let first = |place| {
            let free = (range, place, Btime(i64::MIN), 0)..=(range, place, now, u32::MAX);
            self.returned.range(free).next().map(|(_, _, from, label)| (*from, *label))
        };
        let above = first(Place::AboveLimit).filter(|_| !is_lease);
        first(Place::Usual).into_iter().chain(above).min().map(|(_, label)| label)
    }
}
/// The range which contains the label and belongs to one channel alone, other than the given range
fn block_with(label: u32, range: RangeId, ranges: &[MplsRange]) -> Option<&MplsRange> {
    ranges.iter().find(|r| r.holder.is_some() && r.contains(label) && r.id() != range)
}

impl MplsDomain {
    /// The second half of [`MplsDomain::new_label`], for a range without free labels: the wanted
    /// one if it waits, or one which has waited long enough. When there is none, labels of the
    /// previous daemon are given up. Otherwise routes would be refused, and nobody would try them
    /// again after the recovery.
    pub(super) fn take_waiting(
        &mut self,
        range: RangeId,
        wanted: Option<u32>,
        now: Btime,
        is_lease: bool,
    ) -> Option<u32> {
        let limit = self.limit_for(is_lease);
        let r = self.range(range)?;
        let (lo, hi) = (r.lo, r.hi.min(limit));
        let label = match wanted {
            Some(l) => Some(l).filter(|l| r.contains(*l)),
            None => self.leases.longest_free(range, now, is_lease),
        };
        if label.is_some_and(|l| self.leases.stop_waiting(l, &self.ranges)) {
            return label;
        }
        if wanted.is_some() || !self.forget_found(lo, hi) {
            return None;
        }
        let name = self.range(range).map_or("?", |r| &r.name);
        log_warn!("MPLS range {name} is too small for a restart, labels from before it are used again");
        self.first_free(range).filter(|l| *l < hi)
    }
    /// The first label which is too high
    pub(super) fn limit_for(&self, is_lease: bool) -> u32 {
        if is_lease {
            self.leases.limit
        } else {
            MPLS_MAX_LABEL
        }
    }
    /// The lowest label of the range which was not used yet and does not belong to another channel with its whole range. Two
    /// current ranges do not overlap then, but old labels stay for a while after a change of the configuration.
    pub(super) fn first_free(&mut self, range: RangeId) -> Option<u32> {
        let r = self.ranges.iter_mut().find(|r| r.id() == range)?;
        r.first_free = self.labels.first_zero_in_range(r.first_free.max(r.lo), r.hi);
        let (mut label, hi) = (r.first_free, r.hi);
        while let Some(block) = block_with(label, range, &self.ranges).filter(|_| label < hi) {
            label = self.labels.first_zero_in_range(block.hi, hi);
        }
        Some(label).filter(|l| *l < hi)
    }
    /// Does the label belong to somebody else with its whole range?
    pub(super) fn is_in_block(&self, label: u32, ch: Option<ChannelId>) -> bool {
        self.ranges.iter().any(|r| r.contains(label) && r.holder.is_some() && r.holder != ch)
    }

    /// `false` when the channel has it already.
    fn lease_range(&mut self, ch: ChannelId, range: RangeId) -> bool {
        let r = self.ranges.iter_mut().find(|r| r.id() == range);
        r.filter(|r| !r.lessees.contains(&ch)).map(|r| r.lessees.push(ch)).is_some()
    }
    fn lease(
        &mut self,
        ch: ChannelId,
        range: RangeId,
        wanted: Option<u32>,
        now: Btime,
        limit: u32,
    ) -> Option<u32> {
        self.range(range).filter(|r| r.lessees.contains(&ch))?;
        if std::mem::replace(&mut self.leases.limit, limit) != limit {
            self.sort_returned();
        }
        let label = self.new_label_for(range, wanted, Some(ch), now)?;
        self.leases.labels.insert(label, Lease::Held { ch, range });
        Some(label)
    }
    /// `false` when the channel does not have the label.
    fn end_lease(&mut self, ch: ChannelId, label: u32, from: Btime) -> bool {
        let Some(Lease::Held { ch: holder, range }) = self.leases.labels.get(&label).copied() else {
            return false;
        };
        if holder != ch {
            return false;
        }
        self.uncount(range);
        self.put_back(range, label, from);
        true
    }
    /// Give a whole range to a channel. The error is a label which others use or have used just now. What it means
    /// when labels were in another reserved range of the channel is known to the channel only.
    fn reserve(&mut self, ch: ChannelId, range: RangeId, now: Btime) -> Result<(), Option<u32>> {
        let is_own = |r: RangeId| self.leases.reserved.contains(&(r, ch));
        let r = self.range(range).filter(|r| r.holder.is_none_or(|h| h == ch)).ok_or(None)?;
        let (lo, mut hi) = (r.lo, r.hi);
        // Others may begin to use any label of their blocks.
        let is_of_other = |r: &&MplsRange| r.holder.is_some_and(|h| h != ch) && r.lo < hi && lo < r.hi;
        if let Some(other) = self.ranges.iter().find(is_of_other) {
            return Err(Some(other.lo.max(lo)));
        }
        let mut moved = vec![];
        while let Some(label) = self.labels.last_one_in_range(lo, hi) {
            hi = label;
            let is_ours = match self.leases.labels.get(&label) {
                Some(Lease::Held { ch: c, range: of }) if *c == ch && *of == range => true,
                Some(Lease::Held { ch: c, range: of }) if *c == ch && is_own(*of) => {
                    moved.push((label, *of));
                    true
                }
                Some(Lease::Held { .. }) => false,
                Some(Lease::Returned { from, range: of }) => *from <= now || *of == range || is_own(*of),
                None => self.leases.is_found(label),
            };
            if !is_ours {
                return Err(Some(label));
            }
        }
        self.lease_range(ch, range);
        if let Some(r) = self.range_mut(range) {
            (r.holder, r.is_block) = (Some(ch), true);
        }
        if !self.leases.reserved.contains(&(range, ch)) {
            self.leases.reserved.push((range, ch));
        }
        for (label, old) in moved {
            self.leases.labels.insert(label, Lease::Held { ch, range });
            self.move_label(old, range);
        }
        self.sort_returned();
        Ok(())
    }
    /// The channel does not take labels from the range any more. `false` while somebody has labels of it.
    fn return_range(&mut self, ch: ChannelId, range: RangeId) -> bool {
        let Some(r) = self.range_mut(range).filter(|r| r.lessees.contains(&ch)) else { return true };
        if r.label_count > 0 {
            return false;
        }
        let was_block = r.holder.is_some();
        r.leave(ch);
        if was_block {
            self.block_returned(range);
        }
        self.drop_unused_ranges();
        if was_block {
            self.sort_returned();
        }
        true
    }
    /// The channel is gone.
    pub(super) fn end_leases(&mut self, ch: ChannelId, now: Btime) {
        if !self.ranges.iter().any(|r| r.lessees.contains(&ch)) {
            return;
        }
        let labels: Vec<u32> = self.leases.held().filter(|l| l.1 == ch).map(|l| l.0).collect();
        for label in labels {
            self.end_lease(ch, label, now);
        }
        self.leases.reserved.retain(|(_, c)| *c != ch);
        let blocks: Vec<_> = self.ranges.iter().filter(|r| r.holder == Some(ch)).map(|r| r.id()).collect();
        self.ranges.iter_mut().for_each(|r| r.leave(ch));
        blocks.iter().for_each(|b| self.block_returned(*b));
        self.drop_unused_ranges();
        if !blocks.is_empty() {
            self.sort_returned();
        }
    }
    /// Return a label of a range to all ranges which have it. While there is none, nobody can get it.
    pub(super) fn put_back(&mut self, range: RangeId, label: u32, from: Btime) {
        self.leases.labels.insert(label, Lease::Returned { from, range });
        let places = self.leases.places(label, from, &self.ranges);
        self.leases.returned.extend(places);
    }
    /// Sort returned labels into changed ranges, or by another limit.
    pub(super) fn sort_returned(&mut self) {
        let returned = self.leases.labels.iter().filter_map(|(label, l)| match l {
            Lease::Returned { from, .. } => Some((*label, *from)),
            Lease::Held { .. } => None,
        });
        let places = |(label, from)| self.leases.places(label, from, &self.ranges);
        self.leases.returned = returned.flat_map(places).collect();
    }

    fn mark_found(&mut self, label: u32) {
        if label < MPLS_MAX_LABEL && !self.labels.test(label) {
            self.labels.set(label);
            self.leases.found.set(label);
        }
    }
    /// Labels of the previous daemon between the bounds are as others. `false` when there are none.
    fn forget_found(&mut self, lo: u32, hi: u32) -> bool {
        let mut end = hi;
        while let Some(label) = self.leases.found.last_one_in_range(lo, end) {
            self.leases.found.clear(label);
            self.release(label);
            end = label;
        }
        end != hi
    }
}

impl Core {
    /// Range of the domain of an MPLS channel, that of the channel without a name. The channel
    /// has to be started and may take labels from the range until its cleanup.
    ///
    /// Ask again in the hook `reconfigure`: another range than before means that labels in use
    /// do not fit into the new bounds.
    pub fn mpls_range(&mut self, ch: ChannelId, name: Option<&str>) -> Option<RangeId> {
        let m = self.mpls_active_channel(ch)?;
        let d = &mut self.mpls_domains[m.domain];
        let range = name.map_or(Some(m.range), |n| d.find_range(n))?;
        if d.lease_range(ch, range) {
            self.mpls_ask_for_range();
        }
        Some(range)
    }
    /// Take a whole range by its name, for labels which others know before they are used, such as the global
    /// block of segment routing. From now on, only this channel gets labels from it, by
    /// [`Core::mpls_label_take`]. While others have some of them or have returned them just now, there is
    /// an error, and the channel has to try again: nobody tells when they are free. Protocol `kernel` has raised the
    /// limit of labels after this if it may, so [`Core::mpls_obstacle`] says whether the kernel accepts all of them.
    ///
    /// Ask again after a reconfiguration, as for [`Core::mpls_range`]. When the range has other bounds, the
    /// new labels may be used by others.
    pub fn mpls_range_reserve(&mut self, ch: ChannelId, name: &str) -> Result<RangeId, RangeTaken> {
        let now = self.now();
        let Some(m) = self.mpls_active_channel(ch) else { return Err(RangeTaken { label: None, by: None }) };
        let d = &mut self.mpls_domains[m.domain];
        let Some(range) = d.find_range(name) else { return Err(RangeTaken { label: None, by: None }) };
        match d.reserve(ch, range, now) {
            Ok(()) => {
                self.mpls_ask_for_range();
                Ok(range)
            }
            Err(None) => {
                let holder = d.range(range).and_then(|r| r.holder);
                Err(RangeTaken { label: None, by: holder.map(|ch| self.channels[ch].proto) })
            }
            Err(Some(l)) => Err(RangeTaken { label: Some(l), by: self.mpls_label_owner(m.domain, l) }),
        }
    }
    /// Return a range got by [`Core::mpls_range`] or [`Core::mpls_range_reserve`], also one which was replaced since
    /// then. `false` while there are labels of it in use.
    pub fn mpls_range_return(&mut self, ch: ChannelId, range: RangeId) -> bool {
        let Some(m) = self.mpls_active_channel(ch) else { return true };
        let is_returned = self.mpls_domains[m.domain].return_range(ch, range);
        self.mpls_ask_again(m.domain);
        is_returned
    }
    /// Does the channel lease the label?
    pub fn mpls_has_label(&self, ch: ChannelId, label: u32) -> bool {
        let domain = self.mpls_active_channel(ch).map(|m| &self.mpls_domains[m.domain]);
        domain.is_some_and(|d| d.leases.holder(label) == Some(ch))
    }
    /// The number behind the highest label which the channel leases. Zero without any.
    pub fn mpls_labels_end(&self, ch: ChannelId) -> u32 {
        let domain = self.mpls_active_channel(ch).map(|m| &self.mpls_domains[m.domain]);
        let labels = domain.into_iter().flat_map(|d| d.leases.held()).filter(|l| l.1 == ch);
        labels.map(|l| l.0 + 1).max().unwrap_or(0)
    }
    /// A label from a range got by [`Core::mpls_range`]: one which was not used before, or
    /// the one which has been free for the longest time. When the range of the channel is full
    /// and gets other bounds later, the import of the channel is reloaded.
    ///
    /// Nobody gets a label which the kernel does not accept, as packets with it would be lost.
    pub fn mpls_label_new(&mut self, ch: ChannelId, range: RangeId) -> Option<u32> {
        self.mpls_lease(ch, range, None)
    }
    /// Labels of a range got by [`Core::mpls_range`] which nobody can get now, and the size of the range.
    /// Besides leased ones, these are labels which rest or are left from before a restart.
    pub fn mpls_range_usage(&self, ch: ChannelId, range: RangeId) -> Option<(u32, u32)> {
        self.mpls_range_usage_at(ch, range, self.now())
    }
    /// The same at a later time if nobody takes or returns any label until then.
    pub(super) fn mpls_range_usage_at(&self, ch: ChannelId, range: RangeId, at: Btime) -> Option<(u32, u32)> {
        let d = &self.mpls_domains[self.mpls_active_channel(ch)?.domain];
        let r = d.range(range)?;
        Some((r.label_count + d.leases.unavailable(r, at), r.hi - r.lo))
    }
    /// Are there some of them which will be free after a while?
    pub fn mpls_range_rests(&self, ch: ChannelId, range: RangeId) -> bool {
        let domain = self.mpls_active_channel(ch).map(|m| &self.mpls_domains[m.domain]);
        let r = domain.and_then(|d| Some((d, d.range(range)?)));
        r.is_some_and(|(d, r)| d.leases.unavailable(r, self.now()) > 0)
    }
    /// The given label, also when it rests or was found in the kernel after a restart.
    pub fn mpls_label_take(&mut self, ch: ChannelId, range: RangeId, label: u32) -> Result<(), LabelTaken> {
        match self.mpls_lease(ch, range, Some(label)) {
            Some(_) => Ok(()),
            None => {
                let domain = self.mpls_active_channel(ch).map(|m| m.domain);
                Err(LabelTaken { by: domain.and_then(|d| self.mpls_label_owner(d, label)) })
            }
        }
    }
    /// Return a label. Its route has to be withdrawn before the end of the rest. Nobody gets the
    /// label earlier, except who asks for this very label. The cleanup of the channel returns the
    /// others without a rest, so a protocol which needs one calls this in `shutdown`.
    pub fn mpls_label_free(&mut self, ch: ChannelId, label: u32, rest: Btime) {
        let from = self.now() + rest;
        let Some(m) = self.mpls_active_channel(ch) else { return };
        if !self.mpls_domains[m.domain].end_lease(ch, label, from) {
            let c = &self.channels[ch];
            let name = &self.protos[c.proto].name;
            let text = format_args!("{name}.{}: Returned label {label} is not leased", c.name);
            crate::log::log_msg(crate::log::Level::Bug, text);
        }
    }
    /// The previous daemon has left a route for this label in the kernel. Until
    /// [`Core::mpls_recovers`] ends, only who asks for this very label gets it. To be called
    /// from the hook `init`, as other protocols take labels when they start.
    pub fn mpls_label_found(&mut self, label: u32) {
        if self.mpls_recovers() {
            self.mpls_domains.iter_mut().for_each(|(_, d)| d.mark_found(label));
        }
    }
    pub(crate) fn mpls_recovery_done(&mut self) {
        for (_, d) in self.mpls_domains.iter_mut() {
            d.forget_found(0, MPLS_MAX_LABEL);
            d.leases.found = Bmap::new();
        }
    }

    fn mpls_active_channel(&self, ch: ChannelId) -> Option<MplsChannel> {
        self.channels.get(ch).filter(|c| c.state != ChState::Down)?.mpls
    }
    fn mpls_lease(&mut self, ch: ChannelId, range: RangeId, wanted: Option<u32>) -> Option<u32> {
        let (m, now) = (self.mpls_active_channel(ch)?, self.now());
        let limit = self.mpls_kernel().map_or(MPLS_MAX_LABEL, |k| k.limit);
        self.mpls_domains[m.domain].lease(ch, range, wanted, now, limit)
    }
    /// Protocol which has the label, by a lease, for a class of routes, or with a whole range
    pub(super) fn mpls_label_owner(&self, domain: DomainId, label: u32) -> Option<ProtoId> {
        let d = &self.mpls_domains[domain];
        let block = || d.ranges.iter().find(|r| r.contains(label) && r.holder.is_some())?.holder;
        if let Some(ch) = d.leases.holder(label).or_else(block) {
            return self.channels.get(ch).map(|c| c.proto);
        }
        let has_label = |m: &FecMap| m.domain == domain && m.has_label(label);
        self.protos.iter().find(|(_, p)| p.mpls_map.as_deref().is_some_and(has_label)).map(|(id, _)| id)
    }
}

#[cfg(test)]
mod tests {
    use super::super::domain::tests;
    use super::*;
    use crate::table::RaMode;
    use crate::testutil::{add_channel, add_proto, table_config, DUMMY};
    use bird_lib::NetType;

    struct Idle {
        id: ProtoId,
    }
    impl crate::proto::Proto for Idle {
        crate::proto_common!();
    }
    /// Identifiers of different channels
    fn channels(n: usize) -> Vec<ChannelId> {
        let mut core = Core::new(vec![]);
        let t = core.rt_setup(&table_config("labels", NetType::Mpls, |_| {}));
        let pid = add_proto(&mut core, &DUMMY, "p", |id| Box::new(Idle { id }));
        (0..n).map(|_| add_channel(&mut core, pid, t, RaMode::Any)).collect()
    }
    /// Name, the first label and the one behind the last
    type Bounds = (&'static str, u32, u32);
    fn config(ranges: &[Bounds]) -> Rc<MplsDomainConfig> {
        let ranges = ranges.iter().map(|(name, lo, hi)| tests::range(name, *lo, hi - lo));
        tests::config(&ranges.collect::<Vec<_>>())
    }
    const NOW: Btime = Btime::secs(1000);
    /// No limit of the kernel
    const ANY: u32 = MPLS_MAX_LABEL;
    fn at(s: i64) -> Btime {
        NOW + Btime::secs(s)
    }

    #[test]
    fn returned_labels_are_the_last_ones() {
        let ch = channels(2);
        let mut d = MplsDomain::new(&config(&[("a", 100, 104)]));
        let a = d.find_range("a").unwrap();
        assert_eq!(d.lease(ch[0], a, None, NOW, ANY), None, "the channel has not asked for the range");
        d.lease_range(ch[0], a);
        let get = |d: &mut MplsDomain, s| d.lease(ch[0], a, None, at(s), ANY);
        assert_eq!((get(&mut d, 0), get(&mut d, 0)), (Some(100), Some(101)));
        assert!(d.end_lease(ch[0], 101, at(30)) && d.end_lease(ch[0], 100, at(1)));
        assert!(!d.end_lease(ch[0], 100, at(1)) && !d.end_lease(ch[1], 101, at(1)));
        assert_eq!((get(&mut d, 1), get(&mut d, 1)), (Some(102), Some(103)));
        assert_eq!((get(&mut d, 1), get(&mut d, 1)), (Some(100), None));
        assert_eq!((get(&mut d, 29), get(&mut d, 30)), (None, Some(101)));
        // The order of returning matters, not that of labels.
        for (label, s) in [(103, 40), (100, 41), (102, 42)] {
            assert!(d.end_lease(ch[0], label, at(s)));
        }
        assert_eq!([get(&mut d, 50), get(&mut d, 50), get(&mut d, 50)], [Some(103), Some(100), Some(102)]);
    }

    #[test]
    fn given_labels_do_not_wait() {
        let ch = channels(1)[0];
        let mut d = MplsDomain::new(&config(&[("a", 100, 200)]));
        let a = d.find_range("a").unwrap();
        d.lease_range(ch, a);
        d.mark_found(100);
        d.mark_found(101);
        assert_eq!(d.lease(ch, a, None, NOW, ANY), Some(102));
        assert!(d.end_lease(ch, 102, at(30)));
        assert_eq!(d.last_label(d.range(a).unwrap()), 0);
        for label in [100, 102] {
            assert_eq!(d.lease(ch, a, Some(label), NOW, ANY), Some(label));
            assert_eq!(d.lease(ch, a, Some(label), NOW, ANY), None);
        }
        assert_eq!((d.lease(ch, a, Some(99), NOW, ANY), d.lease(ch, a, Some(200), NOW, ANY)), (None, None));
        // Only the one which nobody has taken is free after the recovery.
        assert!(d.forget_found(0, MPLS_MAX_LABEL) && !d.forget_found(0, MPLS_MAX_LABEL));
        assert_eq!((d.lease(ch, a, None, NOW, ANY), d.lease(ch, a, None, NOW, ANY)), (Some(101), Some(103)));
    }

    /// After a change of the configuration, another range may have labels of a block whose holder still uses it. Nobody
    /// else gets them, also those which its holder has not used yet.
    #[test]
    fn labels_of_a_former_block() {
        let ch = channels(3);
        let mut d = MplsDomain::new(&config(&[("block", 100, 110), ("a", 200, 300)]));
        let old = d.find_range("block").unwrap();
        d.reserve(ch[0], old, NOW).unwrap();
        for label in [100, 101] {
            assert_eq!(d.lease(ch[0], old, Some(label), NOW, ANY), Some(label));
        }
        assert!(d.end_lease(ch[0], 101, NOW));
        d.reconfigure(&config(&[("block", 200, 210), ("a", 98, 112)]));
        let (new, a) = (d.find_range("block").unwrap(), d.find_range("a").unwrap());
        d.reserve(ch[0], new, NOW).unwrap();
        d.lease_range(ch[1], a);
        let labels: Vec<_> = std::iter::from_fn(|| d.lease(ch[1], a, None, NOW, ANY)).collect();
        assert_eq!(labels, [98, 99, 110, 111]);
        assert_eq!((d.new_label(a, None, NOW), d.new_label(a, Some(105), NOW)), (None, None));
        assert_eq!(d.lease(ch[1], a, Some(105), NOW, ANY), None);
        // The holder may use all of them, and nobody else can have the whole range.
        assert_eq!(d.lease(ch[0], old, Some(105), NOW, ANY), Some(105));
        for label in [98, 99, 110, 111] {
            assert!(d.end_lease(ch[1], label, NOW));
        }
        assert_eq!(d.reserve(ch[2], a, NOW), Err(Some(100)));
        // They are like others when the block is given back.
        for label in [100, 105] {
            assert!(d.end_lease(ch[0], label, at(30)));
        }
        assert!(d.return_range(ch[0], old));
        let labels: Vec<_> = std::iter::from_fn(|| d.lease(ch[1], a, None, NOW, ANY)).collect();
        assert_eq!(labels, [102, 103, 104, 106, 107, 108, 109, 98, 99, 101, 110, 111]);
        assert_eq!(d.lease(ch[1], a, None, at(30), ANY), Some(100));
    }

    /// What a label is in the simple reference. Ranges are numbers of [`Reference::ranges`].
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum State {
        Free,
        Class(usize),
        Held(ChannelId, usize),
        Returned(Btime, usize),
        Found,
    }
    struct RefRange {
        id: RangeId,
        bounds: Bounds,
        current: bool,
        lessees: Vec<ChannelId>,
        holder: Option<ChannelId>,
        /// All which have or had it for themselves
        holders: Vec<ChannelId>,
        is_block: bool,
    }
    impl RefRange {
        fn new(id: RangeId, bounds: Bounds) -> RefRange {
            RefRange {
                id,
                bounds,
                current: true,
                lessees: vec![],
                holder: None,
                holders: vec![],
                is_block: false,
            }
        }
        fn has(&self, label: u32) -> bool {
            (self.bounds.1..self.bounds.2).contains(&label)
        }
    }
    /// The rules without any index: every question is answered by a look at all labels.
    struct Reference {
        labels: Vec<State>,
        ranges: Vec<RefRange>,
        /// The limit at the last lease
        limit: u32,
    }
    const LABELS: u32 = 64;

    impl Reference {
        fn labels_in(&self, i: usize) -> impl Iterator<Item = (u32, State)> + '_ {
            let (_, lo, hi) = self.ranges[i].bounds;
            (lo.max(MPLS_FIRST_LABEL)..hi).map(|l| (l, self.labels[l as usize]))
        }
        /// Labels which wait in a current range, with their times
        fn returned(&self, i: usize) -> impl Iterator<Item = (Btime, u32)> + '_ {
            self.labels_in(i).filter(move |_| self.ranges[i].current).filter_map(|(l, s)| match s {
                State::Returned(from, _) => Some((from, l)),
                _ => None,
            })
        }
        /// Can a channel have the whole range?
        fn is_available(&self, c: ChannelId, i: usize, now: Btime) -> bool {
            let is_others = |s| match s {
                State::Class(_) => true,
                State::Held(ch, j) => ch != c || j != i && !self.ranges[j].holders.contains(&c),
                State::Returned(from, j) => from > now && j != i && !self.ranges[j].holders.contains(&c),
                State::Free | State::Found => false,
            };
            let r = &self.ranges[i];
            let is_reserved = r.bounds.1 < MPLS_FIRST_LABEL || r.holder.is_some_and(|h| h != c);
            let is_in_block = |l| self.blocks_with(l).any(|(_, holder)| holder != c);
            !is_reserved && !self.labels_in(i).any(|(l, s)| is_others(s) || is_in_block(l))
        }
        /// Ranges with the label which belong to one channel, and these channels
        fn blocks_with(&self, label: u32) -> impl Iterator<Item = (usize, ChannelId)> + '_ {
            let ranges = self.ranges.iter().enumerate().filter(move |(_, r)| r.has(label));
            ranges.filter_map(|(i, r)| Some((i, r.holder?)))
        }
        fn place(&self, i: usize, label: u32) -> Place {
            match label {
                l if self.blocks_with(l).any(|(j, _)| j != i) => Place::InBlock,
                l if l >= self.limit => Place::AboveLimit,
                _ => Place::Usual,
            }
        }
        fn get(
            &mut self,
            i: usize,
            wanted: Option<u32>,
            c: Option<ChannelId>,
            now: Btime,
            limit: u32,
        ) -> Option<u32> {
            if self.ranges[i].holder.is_some() && self.ranges[i].holder != c {
                return None;
            }
            if let Some(w) = wanted {
                let is_used = |s| matches!(s, State::Class(_) | State::Held(..));
                let is_of_other = self.blocks_with(w).any(|(_, holder)| Some(holder) != c);
                let mut labels = self.labels_in(i).filter(|_| !is_of_other);
                return labels.find(|(l, s)| *l == w && !is_used(*s)).map(|x| x.0);
            }
            let is_low = |label: &u32| *label < limit;
            let may_have = |r: &Reference, l| l < limit && r.place(i, l) != Place::InBlock;
            let first = |r: &Reference, wanted| {
                r.labels_in(i)
                    .find(|x| x.1 == wanted && r.place(i, x.0) != Place::InBlock)
                    .map(|x| x.0)
                    .filter(is_low)
            };
            let oldest = self.returned(i).filter(|x| x.0 <= now && may_have(self, x.1)).min();
            if let Some(l) = first(self, State::Free).or(oldest.map(|x| x.1)) {
                return Some(l);
            }
            let found = first(self, State::Found);
            let all = self.labels_in(i).filter(|x| x.1 == State::Found && is_low(&x.0));
            let all: Vec<_> = all.map(|x| x.0).collect();
            all.iter().for_each(|l| self.labels[*l as usize] = State::Free);
            found
        }
        /// Use other bounds for the same names.
        fn configure(&mut self, new: &[Bounds], d: &MplsDomain) {
            for bounds in new {
                let is_old = |r: &RefRange| r.current && r.bounds.0 == bounds.0;
                let i = self.ranges.iter().position(is_old).unwrap();
                let is_used = |s| matches!(s, State::Class(_) | State::Held(..));
                let fits = self.labels_in(i).all(|(l, s)| !is_used(s) || l < bounds.2);
                let id = d.find_range(bounds.0).unwrap();
                let is_moved = self.ranges[i].is_block && bounds.1 != self.ranges[i].bounds.1;
                if fits && bounds.1 <= self.ranges[i].bounds.1 && !is_moved {
                    self.ranges[i].bounds = *bounds;
                    assert_eq!(self.ranges[i].id, id);
                } else {
                    self.ranges[i].current = false;
                    assert!(self.ranges.iter().all(|r| r.id != id));
                    self.ranges.push(RefRange::new(id, *bounds));
                }
            }
        }
        fn compare(&self, d: &MplsDomain, now: Btime) {
            for (l, s) in (0..).zip(&self.labels).skip(MPLS_FIRST_LABEL as usize) {
                assert_eq!(!d.labels.test(l), *s == State::Free, "{l} {s:?}");
                assert_eq!(
                    d.leases.is_waiting(l),
                    matches!(s, State::Returned(..) | State::Found),
                    "{l} {s:?}"
                );
                assert_eq!(
                    d.leases.holder(l),
                    if let State::Held(ch, _) = s { Some(*ch) } else { None },
                    "{l}"
                );
            }
            let is_known = |s: &&State| matches!(s, State::Returned(..) | State::Held(..));
            assert_eq!(d.leases.labels.len(), self.labels.iter().filter(is_known).count());
            let mut returned = BTreeSet::new();
            for (i, r) in self.ranges.iter().enumerate() {
                returned.extend(self.returned(i).map(|(from, l)| (r.id, self.place(i, l), from, l)));
                let is_counted = |s: &&State| matches!(s, State::Class(j) | State::Held(_, j) if *j == i);
                let count = self.labels.iter().filter(is_counted).count();
                let known = d.range(r.id).map(|r| r.label_count);
                let is_known = r.current || count > 0 || !r.lessees.is_empty();
                assert_eq!(known, is_known.then_some(count as u32), "{:?}", r.bounds);
                assert_eq!(d.range(r.id).and_then(|r| r.holder), r.holder, "{:?}", r.bounds);
                let is_waiting = |s| matches!(s, State::Returned(from, _) if from > now) || s == State::Found;
                if let Some(range) = d.range(r.id).filter(|_| r.current) {
                    let waiting = self.labels_in(i).filter(|x| is_waiting(x.1)).count();
                    assert_eq!(d.leases.unavailable(range, now), waiting as u32, "{:?}", r.bounds);
                }
            }
            assert_eq!(d.leases.returned, returned);
        }
    }

    /// Random leases, classes of routes, rests, restarts and changes of ranges
    #[test]
    fn model() {
        let mut state = 7u64;
        let mut below = move |n: usize| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((state >> 33) % n as u64) as usize
        };
        let ch = channels(3);
        let (mut now, mut given, mut refused, mut replaced, mut reserved) = (NOW, 0, 0, 0, 0);
        // Ranges overlap and one has reserved labels.
        let mut cf: Vec<Bounds> = vec![("a", 10, 30), ("b", 20, 40), ("c", 40, 60)];
        let mut d = MplsDomain::new(&config(&cf));
        let range = |b: &Bounds| (d.find_range(b.0).unwrap(), *b);
        let ranges = cf.iter().map(range).map(|(id, bounds)| RefRange::new(id, bounds));
        let mut r =
            Reference { labels: vec![State::Free; LABELS as usize], ranges: ranges.collect(), limit: 0 };
        for _ in 0..60_000 {
            // Those which were replaced are used for a while, too.
            let existing: Vec<_> =
                (0..r.ranges.len()).filter(|i| d.range(r.ranges[*i].id).is_some()).collect();
            let (i, c) = (existing[below(existing.len())], ch[below(ch.len())]);
            let id = r.ranges[i].id;
            let label = below(LABELS as usize) as u32;
            let wanted = (below(4) == 0).then_some(label);
            match below(17) {
                0..=2 => {
                    let l = d.new_label(id, wanted, now);
                    assert_eq!(l, r.get(i, wanted, None, now, ANY));
                    l.into_iter().for_each(|l| r.labels[l as usize] = State::Class(i));
                }
                3..=6 => {
                    if !r.ranges[i].lessees.contains(&c) {
                        assert_eq!(d.lease(c, id, wanted, now, ANY), None);
                        r.ranges[i].lessees.push(c);
                    }
                    d.lease_range(c, id);
                    // The kernel does not accept all labels at some times.
                    let limit = [ANY, ANY, 25, 45][below(4)];
                    let l = d.lease(c, id, wanted, now, limit);
                    r.limit = limit;
                    assert_eq!(l, r.get(i, wanted, Some(c), now, limit));
                    l.into_iter().for_each(|l| r.labels[l as usize] = State::Held(c, i));
                    (given, refused) = (given + l.is_some() as u32, refused + l.is_none() as u32);
                }
                7..=11 => match r.labels[label as usize] {
                    State::Held(c, i) => {
                        let from = now + Btime::secs([0, 0, 5, 30][below(4)]);
                        assert!(d.end_lease(c, label, from));
                        r.labels[label as usize] = State::Returned(from, i);
                    }
                    State::Class(i) => {
                        d.free_label(r.ranges[i].id, label, now);
                        let is_shared = r.ranges.iter().any(|r| r.has(label) && !r.lessees.is_empty());
                        r.labels[label as usize] =
                            if is_shared { State::Returned(now, i) } else { State::Free };
                    }
                    _ => assert!(!d.end_lease(c, label, now)),
                },
                12 => now += Btime::secs(below(10) as i64),
                13 => {
                    d.mark_found(label);
                    let s = &mut r.labels[label as usize];
                    if *s == State::Free && label >= MPLS_FIRST_LABEL {
                        *s = State::Found;
                    }
                }
                14 if below(10) == 0 => {
                    d.forget_found(0, MPLS_MAX_LABEL);
                    r.labels.iter_mut().filter(|s| **s == State::Found).for_each(|s| *s = State::Free);
                }
                14 if below(10) == 0 => {
                    d.end_leases(c, now);
                    for s in &mut r.labels {
                        if let State::Held(x, i) = *s {
                            *s = if x == c { State::Returned(now, i) } else { *s };
                        }
                    }
                    for r in &mut r.ranges {
                        r.lessees.retain(|x| *x != c);
                        r.holder = r.holder.filter(|x| *x != c);
                        r.holders.retain(|x| *x != c);
                    }
                }
                16 if below(3) > 0 => {
                    let is_available = r.is_available(c, i, now);
                    assert_eq!(d.reserve(c, id, now).is_ok(), is_available, "{:?}", r.ranges[i].bounds);
                    if is_available {
                        for label in r.labels_in(i).map(|(l, _)| l).collect::<Vec<_>>() {
                            let s = &mut r.labels[label as usize];
                            *s = if let State::Held(..) = *s { State::Held(c, i) } else { *s };
                        }
                        let range = &mut r.ranges[i];
                        range.lessees.retain(|x| *x != c);
                        range.lessees.push(c);
                        range.holder = Some(c);
                        range.holders.push(c);
                        range.is_block = true;
                        reserved += 1;
                    }
                }
                16 => {
                    let is_in_use = |s: &State| matches!(s, State::Class(j) | State::Held(_, j) if *j == i);
                    let is_unused = !r.labels.iter().any(is_in_use) || !r.ranges[i].lessees.contains(&c);
                    assert_eq!(d.return_range(c, id), is_unused);
                    if is_unused {
                        let range = &mut r.ranges[i];
                        range.lessees.retain(|x| *x != c);
                        range.holder = range.holder.filter(|x| *x != c);
                    }
                }
                15 if below(10) == 0 => {
                    let b = &mut cf[below(3)];
                    let lo = 10 + below(30) as u32;
                    (b.1, b.2) = (lo, lo + 1 + below(24) as u32);
                    d.reconfigure(&config(&cf));
                    let count = r.ranges.len();
                    r.configure(&cf, &d);
                    replaced += r.ranges.len() - count;
                }
                _ => {}
            }
            r.compare(&d, now);
        }
        let counts = [given, refused, replaced as u32, reserved];
        assert!(counts.iter().zip([1000, 1000, 100, 50]).all(|(n, least)| *n > least), "{counts:?}");
    }
}
