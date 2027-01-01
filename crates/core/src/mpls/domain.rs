//! Domains, ranges and allocation of labels.

use super::lease::Leases;
use super::*;
use crate::arena::Id;
use crate::channel::{ChState, Channel, ChannelId};
use crate::conf::Config;
use crate::proto::DownCode;
use crate::Core;
use bird_lib::bits::Bmap;
use bird_lib::Btime;

/// Allocator of labels (`struct mpls_domain`).
pub struct MplsDomain {
    pub cf: Rc<MplsDomainConfig>,
    /// Labels in use, reserved ones and those which wait in `leases`.
    pub(super) labels: Bmap,
    pub(super) leases: Leases,
    /// Channels and maps of classes.
    use_count: u32,
    /// Configuration in which the domain was removed.
    removed: Option<Rc<Config>>,
    /// Current ranges in order of configuration, then removed ones which are
    /// still used.
    pub(super) ranges: Vec<MplsRange>,
    last_range: u32,
}
pub type DomainId = Id<MplsDomain>;

/// Part of a domain for allocation of labels (`struct mpls_range`).
pub struct MplsRange {
    pub name: String,
    pub lo: u32,
    /// The first label behind the range.
    pub hi: u32,
    /// Allocated labels.
    pub label_count: u32,
    id: RangeId,
    /// Channels and maps of classes.
    use_count: u32,
    /// Channels which take labels from the range by [`Core::mpls_label_new`].
    pub(super) lessees: Vec<ChannelId>,
    /// The channel which has the whole range, see [`Core::mpls_range_reserve`]. It is one of `lessees`.
    pub(super) holder: Option<ChannelId>,
    /// It has or had a holder, so others know its labels by their places in it.
    pub(super) is_block: bool,
    removed: bool,
    /// All labels below this one are used.
    pub(super) first_free: u32,
    /// Some allocation has failed.
    exhausted: bool,
    /// See [`MplsChannel::range_changes`].
    changes: u32,
}
/// Identifier unique in a domain. An existing range keeps it when its bounds are
/// changed.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct RangeId(u32);

impl MplsDomain {
    pub(super) fn new(cf: &Rc<MplsDomainConfig>) -> MplsDomain {
        let mut labels = Bmap::new();
        (0..MPLS_FIRST_LABEL).for_each(|l| labels.set(l));
        let ranges = vec![];
        let mut d = MplsDomain {
            cf: cf.clone(),
            labels,
            leases: Leases::default(),
            use_count: 0,
            removed: None,
            ranges,
            last_range: 0,
        };
        d.ranges = cf.ranges.borrow().iter().map(|r| d.new_range(r)).collect();
        d
    }
    fn new_range(&mut self, cf: &MplsRangeConfig) -> MplsRange {
        self.last_range += 1;
        let mut r = MplsRange {
            name: cf.name.clone(),
            lo: 0,
            hi: 0,
            label_count: 0,
            id: RangeId(self.last_range),
            use_count: 0,
            lessees: vec![],
            holder: None,
            is_block: false,
            removed: false,
            first_free: 0,
            exhausted: false,
            changes: 0,
        };
        r.set_bounds(cf);
        r
    }
    /// `mpls_reconfigure_domain`
    pub(super) fn reconfigure(&mut self, cf: &Rc<MplsDomainConfig>) {
        self.cf = cf.clone();
        let bounds = |d: &MplsDomain| d.ranges().map(|r| (r.id, r.lo, r.hi)).collect::<Vec<_>>();
        let old_bounds = bounds(self);
        let mut old = std::mem::take(&mut self.ranges);
        for rc in cf.ranges.borrow().iter() {
            let kept = old
                .iter()
                .position(|r| r.name == rc.name && !r.removed && self.can_reconfigure(r, rc))
                .map(|i| old.remove(i));
            let range = match kept {
                Some(mut r) => {
                    r.set_bounds(rc);
                    r
                }
                None => self.new_range(rc),
            };
            self.ranges.push(range);
        }
        old.iter_mut().for_each(|r| r.removed = true);
        old.retain(|r| !r.is_unused());
        self.ranges.append(&mut old);
        if bounds(self) != old_bounds {
            self.sort_returned();
        }
    }
    /// All labels allocated from the range have to fit into it. When a block moves, they get another meaning, so it is
    /// not the same range any more.
    fn can_reconfigure(&self, r: &MplsRange, cf: &MplsRangeConfig) -> bool {
        let (lo, hi) = cf.bounds();
        lo <= r.lo && self.last_label(r) < hi && !(r.is_block && lo != r.lo)
    }

    /// Ranges which are not removed.
    pub fn ranges(&self) -> impl Iterator<Item = &MplsRange> {
        self.ranges.iter().filter(|r| !r.removed)
    }
    pub(super) fn find_range(&self, name: &str) -> Option<RangeId> {
        self.ranges().find(|r| r.name == name).map(|r| r.id)
    }
    pub fn range(&self, id: RangeId) -> Option<&MplsRange> {
        self.ranges.iter().find(|r| r.id == id)
    }
    pub(super) fn range_mut(&mut self, id: RangeId) -> Option<&mut MplsRange> {
        self.ranges.iter_mut().find(|r| r.id == id)
    }
    pub(super) fn lock_range(&mut self, id: RangeId) {
        if let Some(r) = self.range_mut(id) {
            r.use_count += 1;
        }
    }
    pub(super) fn unlock_range(&mut self, id: RangeId) {
        if let Some(r) = self.range_mut(id) {
            r.use_count = r.use_count.saturating_sub(1);
        }
        self.drop_unused_ranges();
    }
    /// Labels of a block belong to everybody again.
    pub(super) fn block_returned(&mut self, block: RangeId) {
        let Some(bounds) = self.range(block).map(|r| (r.lo, r.hi)) else { return };
        self.ranges.iter_mut().filter(|r| r.overlaps(bounds)).for_each(MplsRange::note_change);
    }
    /// The block of a channel where a range has its labels, or some of them, after a change of the configuration
    pub(super) fn block_inside(&self, range: RangeId) -> Option<ChannelId> {
        let bounds = self.range(range).map(|r| (r.lo, r.hi))?;
        self.ranges.iter().filter(|b| b.id != range && b.overlaps(bounds)).find_map(|b| b.holder)
    }
    /// Forget removed ranges which nobody uses any more.
    pub(super) fn drop_unused_ranges(&mut self) {
        self.ranges.retain(|r| !(r.removed && r.is_unused()));
    }
    /// The highest used label of a range, zero when there is none.
    pub(super) fn last_label(&self, r: &MplsRange) -> u32 {
        let (lo, mut hi) = (r.lo.max(MPLS_FIRST_LABEL), r.hi);
        while let Some(label) = self.labels.last_one_in_range(lo, hi) {
            if !self.leases.is_waiting(label) {
                return label;
            }
            hi = label;
        }
        0
    }

    /// Allocate the given label or the lowest free one in the range
    /// (`mpls_new_label`). Those which wait in `leases` are the last ones.
    pub(super) fn new_label(&mut self, range: RangeId, wanted: Option<u32>, now: Btime) -> Option<u32> {
        self.new_label_for(range, wanted, None, now)
    }
    /// The same for a channel which leases the label. One which is not given has to be below the limit of the kernel.
    pub(super) fn new_label_for(
        &mut self,
        range: RangeId,
        wanted: Option<u32>,
        ch: Option<ChannelId>,
        now: Btime,
    ) -> Option<u32> {
        let limit = self.limit_for(ch.is_some());
        let r = self.range(range)?;
        let is_of_other = r.holder.is_some() && r.holder != ch;
        let label = match wanted {
            _ if is_of_other => None,
            Some(l) if self.is_in_block(l, ch) => None,
            Some(l) if r.contains(l) && !self.labels.test(l) => Some(l),
            Some(_) => self.take_waiting(range, wanted, now, ch.is_some()),
            None => {
                let first = self.first_free(range).filter(|l| *l < limit);
                first.or_else(|| self.take_waiting(range, None, now, ch.is_some()))
            }
        };
        let r = self.range_mut(range)?;
        let Some(label) = label else {
            r.exhausted |= wanted.is_none();
            return None;
        };
        r.label_count += 1;
        self.labels.set(label);
        Some(label)
    }
    /// `mpls_free_label`. Where others may lease the label, it is given again as late as theirs.
    pub(super) fn free_label(&mut self, range: RangeId, label: u32, now: Btime) {
        let is_shared = self.ranges.iter().any(|r| r.contains(label) && !r.lessees.is_empty());
        self.uncount(range);
        if is_shared {
            self.put_back(range, label, now);
        } else {
            self.release(label);
        }
    }
    /// The label is free at once.
    pub(super) fn release(&mut self, label: u32) {
        self.labels.clear(label);
        // Ranges may overlap.
        self.ranges.iter_mut().filter(|r| r.contains(label)).for_each(|r| r.first_free = r.first_free.min(label));
    }
    /// The range has one allocated label less.
    pub(super) fn uncount(&mut self, range: RangeId) {
        if let Some(r) = self.range_mut(range) {
            r.label_count = r.label_count.saturating_sub(1);
        }
        self.drop_unused_ranges();
    }
    /// Account an allocated label to another range (`mpls_move_label`).
    pub(super) fn move_label(&mut self, from: RangeId, to: RangeId) {
        if let Some(r) = self.range_mut(to) {
            r.label_count += 1;
        }
        self.uncount(from);
    }
}

impl MplsRange {
    pub(super) fn id(&self) -> RangeId {
        self.id
    }
    pub(super) fn contains(&self, label: u32) -> bool {
        (self.lo..self.hi).contains(&label)
    }
    fn set_bounds(&mut self, cf: &MplsRangeConfig) {
        let old = (self.lo, self.hi);
        (self.lo, self.hi) = cf.bounds();
        self.first_free = self.lo;
        if old != (self.lo, self.hi) {
            self.note_change();
        }
    }
    /// The range has got other labels. Who was refused one should ask again.
    fn note_change(&mut self) {
        self.changes += u32::from(std::mem::take(&mut self.exhausted));
    }
    fn overlaps(&self, (lo, hi): (u32, u32)) -> bool {
        self.lo < hi && lo < self.hi
    }
    /// Current ranges which have the label
    pub(super) fn all_with(label: u32, ranges: &[MplsRange]) -> impl Iterator<Item = RangeId> + '_ {
        ranges.iter().filter(move |r| !r.removed && r.contains(label)).map(|r| r.id)
    }
    /// The channel does not take labels any more.
    pub(super) fn leave(&mut self, ch: ChannelId) {
        self.lessees.retain(|c| *c != ch);
        self.holder = self.holder.filter(|c| *c != ch);
    }
    fn is_unused(&self) -> bool {
        self.use_count == 0 && !self.has_labels()
    }
    /// Somebody has labels of it, or will take them by leases.
    pub fn has_labels(&self) -> bool {
        self.label_count > 0 || !self.lessees.is_empty()
    }
}
impl MplsRangeConfig {
    /// The first label and the one behind the last.
    pub fn bounds(&self) -> (u32, u32) {
        let lo = self.start.unwrap_or(0);
        (lo, lo.saturating_add(self.length.unwrap_or(0)).min(MPLS_MAX_LABEL))
    }
}

impl Core {
    pub(super) fn mpls_find_domain(&self, name: &str) -> Option<DomainId> {
        self.mpls_order.iter().copied().find(|d| {
            let d = &self.mpls_domains[*d];
            d.removed.is_none() && d.cf.name == name
        })
    }
    /// Create, reconfigure and remove domains (`mpls_commit`).
    pub(crate) fn mpls_commit(&mut self, new: &Rc<Config>, old: Option<&Rc<Config>>) {
        let mut order = vec![];
        for cf in &new.mpls_domains {
            let id = match self.mpls_find_domain(&cf.name) {
                Some(id) => {
                    self.mpls_domains[id].reconfigure(cf);
                    id
                }
                None => self.mpls_domains.insert(MplsDomain::new(cf)),
            };
            order.push(id);
        }
        let removed: Vec<_> = self.mpls_order.iter().copied().filter(|d| !order.contains(d)).collect();
        order.extend(&removed);
        self.mpls_order = order;
        for id in removed {
            let d = &mut self.mpls_domains[id];
            if let (None, Some(old)) = (&d.removed, old) {
                d.removed = Some(old.clone());
                self.config_add_obstacle(old);
                self.mpls_free_unused(id);
            }
        }
    }
    fn mpls_free_unused(&mut self, id: DomainId) {
        let is_unused = |d: &MplsDomain| d.use_count == 0 && d.removed.is_some();
        if self.mpls_domains.get(id).is_some_and(is_unused) {
            self.mpls_order.retain(|d| *d != id);
            if let Some(cf) = self.mpls_domains.remove(id).and_then(|d| d.removed) {
                self.config_del_obstacle(&cf);
            }
        }
    }
    pub(super) fn mpls_lock_domain(&mut self, id: DomainId) {
        if let Some(d) = self.mpls_domains.get_mut(id) {
            d.use_count += 1;
        }
    }
    pub(super) fn mpls_unlock_domain(&mut self, id: DomainId) {
        if let Some(d) = self.mpls_domains.get_mut(id) {
            d.use_count = d.use_count.saturating_sub(1);
            self.mpls_free_unused(id);
        }
    }

    // MPLS channels

    /// Domain and range used by a channel, which exist in the running
    /// configuration.
    fn mpls_channel_state(&self, spec: &MplsChannelSpec) -> Option<MplsChannel> {
        let domain = self.mpls_find_domain(&spec.domain.name)?;
        let d = &self.mpls_domains[domain];
        let range = d.find_range(spec.range_name())?;
        let range_changes = d.range(range)?.changes;
        Some(MplsChannel { domain, range, label_policy: spec.label_policy, range_changes })
    }
    pub(crate) fn mpls_channel_init(&mut self, ch: ChannelId, spec: &MplsChannelSpec) {
        let state = self.mpls_channel_state(spec).expect("MPLS domain of a channel does not exist");
        self.channels[ch].mpls = Some(state);
    }
    pub(crate) fn mpls_channel_start(&mut self, ch: ChannelId) {
        let Some(m) = self.channels[ch].mpls else { return };
        self.mpls_lock_domain(m.domain);
        self.mpls_domains[m.domain].lock_range(m.range);
    }
    pub(crate) fn mpls_channel_cleanup(&mut self, ch: ChannelId) {
        let Some(m) = self.channels[ch].mpls else { return };
        let now = self.now();
        self.mpls_domains[m.domain].end_leases(ch, now);
        self.mpls_ask_again(m.domain);
        self.mpls_domains[m.domain].unlock_range(m.range);
        self.mpls_unlock_domain(m.domain);
    }
    /// Routes of channels whose range has got labels after it had none are tried again.
    pub(super) fn mpls_ask_again(&mut self, domain: DomainId) {
        let d = &self.mpls_domains[domain];
        let changes = |m: MplsChannel| (m.domain == domain).then(|| d.range(m.range))?.map(|r| r.changes);
        let is_late =
            |c: &Channel| c.mpls.and_then(|m| Some(changes(m)? != m.range_changes)).unwrap_or(false);
        let late: Vec<_> = self.channels.iter().filter(|(_, c)| is_late(c)).map(|(ch, _)| ch).collect();
        for ch in late {
            let c = &mut self.channels[ch];
            if let Some(m) = &mut c.mpls {
                m.range_changes = self.mpls_domains[domain].range(m.range).map_or(0, |r| r.changes);
            }
            let (pid, is_up) = (c.proto, c.state == ChState::Up);
            if c.reloadable {
                self.channel_request_reload(ch);
            } else if is_up {
                self.proto_schedule_down(pid, true, DownCode::CfRestart);
            }
        }
    }
    /// `mpls_channel_reconfigure`. A new range or policy is applied by a reload of
    /// all routes of the protocol.
    pub(crate) fn mpls_channel_reconfigure(
        &mut self,
        ch: ChannelId,
        spec: &MplsChannelSpec,
        import_changed: &mut bool,
    ) -> bool {
        let Some(old) = self.channels[ch].mpls else { return false };
        let Some(new) = self.mpls_channel_state(spec).filter(|m| m.domain == old.domain) else { return false };
        if new == old {
            return true;
        }
        *import_changed = true;
        self.channels[ch].mpls = Some(new);
        if new.range != old.range && self.channels[ch].state != ChState::Down {
            let d = &mut self.mpls_domains[old.domain];
            d.lock_range(new.range);
            d.unlock_range(old.range);
        }
        true
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(crate) fn range(name: &str, start: u32, length: u32) -> Rc<MplsRangeConfig> {
        let (domain, name) = ("d".to_string(), name.to_string());
        Rc::new(MplsRangeConfig { domain, name, start: Some(start), length: Some(length), implicit: false })
    }
    pub(crate) fn config(ranges: &[Rc<MplsRangeConfig>]) -> Rc<MplsDomainConfig> {
        Rc::new(MplsDomainConfig { name: "d".into(), ranges: RefCell::new(ranges.to_vec()) })
    }

    #[test]
    fn allocation() {
        let mut d = MplsDomain::new(&config(&[range("a", 0, 20), range("b", 18, 4)]));
        let (a, b) = (d.find_range("a").unwrap(), d.find_range("b").unwrap());
        // Reserved labels are never allocated.
        assert_eq!(d.last_label(d.range(a).unwrap()), 0);
        let labels: Vec<_> = std::iter::from_fn(|| d.new_label(a, None, Btime::ZERO)).collect();
        assert_eq!(labels, [16, 17, 18, 19]);
        assert_eq!(d.new_label(a, Some(3), Btime::ZERO), None);
        assert_eq!(d.new_label(b, None, Btime::ZERO), Some(20));
        assert_eq!(d.new_label(b, Some(20), Btime::ZERO), None);
        assert_eq!(d.new_label(b, Some(21), Btime::ZERO), Some(21));
        assert_eq!(d.new_label(b, Some(22), Btime::ZERO), None);
        // The lowest free label is used again, even in an overlapping range.
        d.free_label(a, 19, Btime::ZERO);
        d.free_label(a, 18, Btime::ZERO);
        assert_eq!(d.new_label(b, None, Btime::ZERO), Some(18));
        assert_eq!(d.new_label(a, None, Btime::ZERO), Some(19));
        assert_eq!((d.range(a).unwrap().label_count, d.range(b).unwrap().label_count), (3, 3));
    }

    #[test]
    fn range_changes() {
        let mut d = MplsDomain::new(&config(&[range("a", 100, 100)]));
        let a = d.find_range("a").unwrap();
        d.lock_range(a);
        assert_eq!(d.new_label(a, None, Btime::ZERO), Some(100));
        assert_eq!(d.new_label(a, Some(150), Btime::ZERO), Some(150));
        // Used labels fit.
        d.reconfigure(&config(&[range("a", 100, 51)]));
        assert_eq!(d.find_range("a"), Some(a));
        // They do not; the old range stays until they are released.
        d.reconfigure(&config(&[range("a", 100, 50)]));
        let new = d.find_range("a").unwrap();
        assert_ne!(new, a);
        assert_eq!(d.new_label(new, None, Btime::ZERO), Some(101));
        d.move_label(a, new);
        d.unlock_range(a);
        assert!(d.range(a).is_some());
        d.free_label(a, 150, Btime::ZERO);
        assert!(d.range(a).is_none());
        assert_eq!(d.range(new).unwrap().label_count, 2);
        // An unused range is dropped at once.
        d.reconfigure(&config(&[range("b", 10, 10)]));
        assert_eq!(d.ranges.len(), 2);
        d.free_label(new, 100, Btime::ZERO);
        d.free_label(new, 101, Btime::ZERO);
        assert_eq!(d.ranges.len(), 1);
        assert_eq!(d.ranges().map(|r| &*r.name).collect::<Vec<_>>(), ["b"]);
    }
}
