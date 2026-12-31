//! Networks, their routes and the selection of the best ones (RFC 8966,
//! sections 3.5 to 3.8).

use crate::config::Smoothing;
use crate::iface::{BabelIface, IfaceId};
use crate::neighbor::NeighborId;
use crate::packet::{Message, Seqno, INFINITY};
use crate::{router_id, Babel, EA_METRIC, EA_ROUTER_ID, EA_SEQNO};
use bird_core::fib::{Fib, FibCursor, FibNode};
use bird_core::lib::bits::Bmap;
use bird_core::lib::ip::RouterId64;
use bird_core::lib::list::CompactVec;
use bird_core::lib::time::ShortTime;
use bird_core::prelude::*;
use smallvec::SmallVec;

/// How many times a request is repeated, with intervals getting longer (RFC 8966, appendix B).
const REQUEST_RETRIES: u32 = 3;
const REQUEST_EXPIRY: Btime = Btime::secs(2);
/// How long a forwarded request waits for an answer.
const FORWARD_EXPIRY: Btime = Btime::secs(10);
/// How long the same request from other neighbors is not forwarded. That does not
/// hold for its repetition.
const DUPLICATE_TIME: Btime = Btime::secs(1);
const INITIAL_HOP_COUNT: u8 = 255;
/// A route which returns after a loss, or which was much worse, starts by a smoothed metric at
/// most so many times higher than its present one. If the used route has twice its metric,
/// it waits for 1.6 half-lives.
const MAX_PENALTY: f64 = 4.0;
/// Routes which have waited are used at so many times in a half-life. Updates about many of them are
/// sent together so.
const SMOOTHING_STEPS: i64 = 2;
/// When unreachable routes are looked at for the first time.
const RETRACTION_TIME: Btime = Btime::secs(1);
/// How long feasibility distances are remembered at least.
pub const SOURCE_EXPIRY: Btime = Btime::secs(300);

/// Position of an entry in [`Tables`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct EntryId {
    is_ip6: bool,
    slot: u32,
}

/// Networks of both families, IPv4 first.
#[derive(Default)]
pub struct Tables {
    ip4: Fib<Entry>,
    /// These are source-specific if the channel is such.
    ip6: Fib<Entry>,
}
#[derive(Default)]
pub struct TablesCursor {
    is_ip6: bool,
    cursor: FibCursor,
}

/// Set of entries.
#[derive(Default)]
pub struct EntrySet {
    ip4: Bmap,
    ip6: Bmap,
    len: usize,
}
impl EntrySet {
    fn slots(&mut self, is_ip6: bool) -> &mut Bmap {
        if is_ip6 { &mut self.ip6 } else { &mut self.ip4 }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn contains(&self, id: EntryId) -> bool {
        (if id.is_ip6 { &self.ip6 } else { &self.ip4 }).test(id.slot)
    }
    pub fn insert(&mut self, id: EntryId) {
        let slots = self.slots(id.is_ip6);
        let is_new = !slots.test(id.slot);
        slots.set(id.slot);
        self.len += is_new as usize;
    }
    pub fn remove(&mut self, id: EntryId) {
        let slots = self.slots(id.is_ip6);
        let was_there = slots.test(id.slot);
        slots.clear(id.slot);
        self.len -= was_there as usize;
    }
    pub fn to_vec(&self) -> Vec<EntryId> {
        let ids = |is_ip6, slots: &Bmap| slots.iter().map(|slot| EntryId { is_ip6, slot }).collect::<Vec<_>>();
        [ids(false, &self.ip4), ids(true, &self.ip6)].concat()
    }
}

impl Tables {
    fn table(&self, is_ip6: bool) -> &Fib<Entry> {
        if is_ip6 {
            &self.ip6
        } else {
            &self.ip4
        }
    }
    fn table_mut(&mut self, is_ip6: bool) -> &mut Fib<Entry> {
        if is_ip6 {
            &mut self.ip6
        } else {
            &mut self.ip4
        }
    }
    pub fn get(&self, id: EntryId) -> Option<&Entry> {
        self.table(id.is_ip6).slot(id.slot)
    }
    pub fn get_mut(&mut self, id: EntryId) -> Option<&mut Entry> {
        self.table_mut(id.is_ip6).slot_mut(id.slot)
    }
    pub fn find(&self, net: &NetAddr) -> Option<EntryId> {
        let is_ip6 = is_ip6(net);
        self.table(is_ip6).find_slot(net).map(|slot| EntryId { is_ip6, slot })
    }
    pub fn get_or_insert(&mut self, net: &NetAddr, now: Btime) -> EntryId {
        let is_ip6 = is_ip6(net);
        let slot = self.table_mut(is_ip6).get_or_insert(net, || Entry::new(net, now));
        EntryId { is_ip6, slot }
    }
    pub fn remove(&mut self, id: EntryId) {
        self.table_mut(id.is_ip6).remove_slot(id.slot);
    }
    /// Returns whether there was a lot of unused memory.
    pub fn compact(&mut self) -> bool {
        self.ip4.compact() | self.ip6.compact()
    }
    pub fn len(&self) -> usize {
        self.ip4.len() + self.ip6.len()
    }
    pub fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.ip4.iter().chain(self.ip6.iter())
    }
    /// All entries in no particular order.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (EntryId, &mut Entry)> {
        let id = |is_ip6| move |(slot, en)| (EntryId { is_ip6, slot }, en);
        self.ip4.iter_mut_slots().map(id(false)).chain(self.ip6.iter_mut_slots().map(id(true)))
    }
    /// Entries which fulfil a condition, in the order of a walk.
    pub fn sorted_ids(&self, mut is_wanted: impl FnMut(&Entry) -> bool) -> Vec<EntryId> {
        let mut ids = vec![];
        for is_ip6 in [false, true] {
            let table = self.table(is_ip6);
            let mut slots: Vec<_> = table.slots().filter(|i| table.slot(*i).is_some_and(&mut is_wanted)).collect();
            table.sort_slots(&mut slots);
            ids.extend(slots.into_iter().map(|slot| EntryId { is_ip6, slot }));
        }
        ids
    }
    /// The next entry of a walk during which the tables may be changed.
    pub fn next(&self, c: &mut TablesCursor) -> Option<EntryId> {
        loop {
            if let Some(slot) = self.table(c.is_ip6).next(&mut c.cursor) {
                return Some(EntryId { is_ip6: c.is_ip6, slot });
            }
            if c.is_ip6 {
                return None;
            }
            *c = TablesCursor { is_ip6: true, cursor: FibCursor::default() };
        }
    }
}

pub fn is_ip6(net: &NetAddr) -> bool {
    net.net_type() != NetType::Ip4
}

/// What attributes of an announced route follow from. The same is valid for others until
/// something else changes.
pub type RouteKey = (ChannelId, NeighborId, IpAddr, u64, u16, Seqno);

/// State of the advertised route.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Validity {
    /// There is none.
    Dummy,
    Valid,
    /// It was withdrawn recently and neighbors have to know about it.
    Stale,
}

/// Route received from a neighbor.
#[derive(Clone, Debug)]
pub struct Route {
    pub from: NeighborId,
    /// A route which could be a part of a loop is not feasible. This is the state when it
    /// was received, see [`Entry::is_still_feasible`].
    pub is_feasible: bool,
    pub seqno: Seqno,
    /// Metric including the cost of the link.
    pub metric: u16,
    pub advertised_metric: u16,
    pub router_id: u64,
    pub next_hop: IpAddr,
    /// When the neighbor will be asked for the route before it expires.
    pub refresh: Btime,
    pub expires: Btime,
    /// The smoothed metric at the time of the last change of the metric.
    smoothed: u16,
    smoothed_at: ShortTime,
}

impl Route {
    pub fn new(from: NeighborId) -> Route {
        Route {
            from,
            is_feasible: false,
            seqno: Seqno::default(),
            metric: 0,
            advertised_metric: 0,
            router_id: 0,
            next_hop: IpAddr::NONE,
            refresh: Btime::INFINITY,
            expires: Btime::INFINITY,
            smoothed: 0,
            smoothed_at: ShortTime::default(),
        }
    }
    pub fn set_metric(&mut self, metric: u16, smoothing: Smoothing, now: Btime) {
        // Only the metric of a new route is zero, as each link has a cost.
        let value = match (self.metric, smoothing.is_strict) {
            (0, true) => f64::from(INFINITY / 2),
            (0, false) => f64::from(metric),
            (_, true) => self.smoothed_metric(smoothing, now),
            // The average with the infinity would be far away from all others for a long time.
            (_, false) => self.smoothed_metric(smoothing, now).min(MAX_PENALTY * f64::from(metric)),
        };
        (self.smoothed, self.smoothed_at) = (value.round() as u16, now.into());
        self.metric = metric;
    }
    fn retract(&mut self, smoothing: Smoothing, now: Btime) {
        self.set_metric(INFINITY, smoothing, now);
        self.advertised_metric = INFINITY;
    }
    /// Metric which follows changes slowly (RFC 8966, section A.3).
    fn smoothed_metric(&self, smoothing: Smoothing, now: Btime) -> f64 {
        let (metric, old) = (f64::from(self.metric), f64::from(self.smoothed));
        if self.smoothed == self.metric || smoothing.half_life.is_zero() {
            return metric;
        }
        let halves = (now - self.smoothed_at.into()).to_us() as f64 / smoothing.half_life.to_us() as f64;
        metric + (old - metric) * libm::exp2(-halves)
    }
}

/// The best distance which was advertised for a source. Worse routes from the
/// same source may lead through us.
#[derive(Clone, Debug)]
pub struct Source {
    pub router_id: u64,
    pub seqno: Seqno,
    pub metric: u16,
    pub expires: Btime,
}

impl Source {
    /// Is a route surely not a part of a loop (RFC 8966, section 3.5.1)? The metric is as
    /// received and it is not infinite.
    fn allows(&self, seqno: Seqno, metric: u16) -> bool {
        seqno.is_newer(self.seqno) || seqno == self.seqno && metric < self.metric
    }
}

/// Pending request for a newer route.
#[derive(Clone, Debug)]
pub struct Request {
    pub router_id: u64,
    pub seqno: Seqno,
    pub hop_count: u8,
    /// It was made by another router.
    is_forwarded: bool,
    /// Neighbor from which it was received.
    pub asked_by: Option<NeighborId>,
    retries: u32,
    expires: Btime,
    duplicates_until: Btime,
}

impl Request {
    pub fn message(&self, net: &NetAddr) -> Message {
        let &Request { router_id, seqno, hop_count, .. } = self;
        Message::SeqnoRequest { net: net.clone(), router_id, seqno, hop_count }
    }
}

/// Network known to the protocol.
pub struct Entry {
    pub addr: NetAddr,
    pub routes: CompactVec<Route>,
    /// The best route, which is announced to the core.
    pub selected: Option<NeighborId>,
    /// Interface of its neighbor.
    pub link: IfaceId,
    pub sources: CompactVec<Source>,
    pub requests: CompactVec<Request>,

    // Route exported by the core, which is advertised to neighbors.
    pub valid: Validity,
    pub seqno: Seqno,
    pub metric: u16,
    pub router_id: u64,
    /// Last change of the above.
    pub updated: Btime,
    /// Last change which neighbors have to know: a retraction or another source.
    pub urgent: Btime,
    /// Metric in the last sent update.
    pub sent_metric: u16,

    /// An unreachable route is announced instead of the lost one.
    pub is_unreachable: bool,
}

impl FibNode for Entry {
    fn addr(&self) -> &NetAddr {
        &self.addr
    }
}

/// What to do after a change of a route.
#[derive(PartialEq, Eq, Debug)]
enum Choice {
    Keep,
    Select(NeighborId),
    /// There is no route any more.
    Lost,
}

impl Entry {
    fn new(addr: &NetAddr, now: Btime) -> Entry {
        Entry {
            addr: addr.clone(),
            routes: CompactVec::new(),
            selected: None,
            link: IfaceId::NONE,
            sources: CompactVec::new(),
            requests: CompactVec::new(),
            valid: Validity::Dummy,
            seqno: Seqno::default(),
            metric: 0,
            router_id: 0,
            updated: now,
            urgent: Btime::ZERO,
            sent_metric: INFINITY,
            is_unreachable: false,
        }
    }
    pub fn route(&self, from: NeighborId) -> Option<&Route> {
        self.routes.iter().find(|r| r.from == from)
    }
    fn route_mut(&mut self, from: NeighborId) -> Option<&mut Route> {
        self.routes.iter_mut().find(|r| r.from == from)
    }
    pub fn selected_route(&self) -> Option<&Route> {
        self.route(self.selected?)
    }
    pub fn source(&self, router_id: u64) -> Option<&Source> {
        self.sources.iter().find(|s| s.router_id == router_id)
    }
    /// May a route with these properties be used?
    pub fn is_feasible(&self, router_id: u64, seqno: Seqno, metric: u16) -> bool {
        self.source(router_id).is_none_or(|s| s.allows(seqno, metric))
    }
    /// Which sequence number makes routes from the source of a lost one feasible: a newer one than
    /// that which was advertised. When none was, all are feasible, so the source does not
    /// have to change it.
    fn wanted_seqno(&self, lost: &Route) -> Seqno {
        self.source(lost.router_id).map_or(lost.seqno, |s| s.seqno.next())
    }
    /// Is a received route feasible now? We may have advertised a better metric since it came.
    /// Then its neighbor may use us, although its update is not here yet.
    pub fn is_still_feasible(&self, r: &Route) -> bool {
        let is_known = self.selected == Some(r.from) || r.advertised_metric == INFINITY;
        r.is_feasible && (is_known || self.is_feasible(r.router_id, r.seqno, r.advertised_metric))
    }
    /// May a route be selected?
    pub fn is_usable(&self, r: &Route) -> bool {
        r.metric < INFINITY && self.is_still_feasible(r)
    }

    /// Note that the entry was advertised. Of routes from other routers, only
    /// better ones are feasible then (section 3.7.3). A retraction does not change that.
    pub fn note_sent(&mut self, is_foreign: bool, expires: Btime) {
        self.sent_metric = self.metric;
        if is_foreign && self.metric < INFINITY {
            self.update_source(self.router_id, self.seqno, self.metric, expires);
        }
    }
    fn update_source(&mut self, router_id: u64, seqno: Seqno, metric: u16, expires: Btime) {
        match self.sources.iter_mut().find(|s| s.router_id == router_id) {
            Some(s) => {
                // An answer which nobody repeats is valid for longer than others.
                s.expires = s.expires.max(expires);
                if seqno.is_newer(s.seqno) || seqno == s.seqno && metric < s.metric {
                    (s.seqno, s.metric) = (seqno, metric);
                }
            }
            None => self.sources.push(Source { router_id, seqno, metric, expires }),
        }
    }

    /// Choose the best route. When only `modified` has changed, others do not
    /// have to be compared (`babel_select_route`).
    fn choose(
        &self,
        modified: Option<NeighborId>,
        smoothing: impl Fn(NeighborId) -> Smoothing,
        now: Btime,
    ) -> Choice {
        let is_better = |new: &Route, old: &Route| is_better(new, old, &smoothing, now);
        let old = self.selected_route();
        if let Some(r) = modified.filter(|m| self.selected != Some(*m)).and_then(|m| self.route(m)) {
            let is_better = self.is_usable(r) && old.is_none_or(|old| is_better(r, old));
            return if is_better { Choice::Select(r.from) } else { Choice::Keep };
        }
        let mut routes = self.routes.iter().filter(|r| self.is_usable(r));
        let best = match old.filter(|r| self.is_usable(r)) {
            // The old one wins in case of a tie.
            Some(old) => Some(routes.fold(old, |best, r| if is_better(r, best) { r } else { best })),
            None => {
                routes.next().map(|r| routes.fold(r, |best, r| if r.metric < best.metric { r } else { best }))
            }
        };
        match best {
            Some(r) => Choice::Select(r.from),
            None if self.selected.is_some() => Choice::Lost,
            None => Choice::Keep,
        }
    }
    /// Time when a better route which has to wait will win, because its smoothed metric falls or that of
    /// the selected one grows. Infinity when there is none. Only one route is looked at when it is given.
    fn change_time(
        &self,
        only: Option<NeighborId>,
        smoothing: impl Fn(NeighborId) -> Smoothing,
        now: Btime,
    ) -> Btime {
        let Some(old) = self.selected_route() else { return Btime::INFINITY };
        let is_candidate =
            |r: &&Route| r.metric < old.metric && only.is_none_or(|n| n == r.from) && self.is_usable(r);
        let mut candidates = self.routes.iter().filter(is_candidate).peekable();
        if candidates.peek().is_none() {
            return Btime::INFINITY;
        }
        let rest = |r: &Route| r.smoothed_metric(smoothing(r.from), now) - f64::from(r.metric);
        let old_rest = rest(old);
        let time = |r: &Route| {
            // The differences from final values are halved again and again. When half-lives are not the
            // same, the result is sooner than it should be, and the entry is looked at again.
            let halves = libm::log2((rest(r) - old_rest) / f64::from(old.metric - r.metric));
            let half_life = smoothing(r.from).half_life.min(smoothing(old.from).half_life);
            if halves > 0.0 {
                let when = now + Btime::micros((halves * half_life.to_us() as f64) as i64);
                round_up(when, half_life / SMOOTHING_STEPS)
            } else {
                now
            }
        };
        candidates.map(time).min().unwrap_or(Btime::INFINITY)
    }

    /// Time when something has to be done with the entry.
    fn deadline(&self, hold_time: Btime) -> Btime {
        let mut first = Btime::INFINITY;
        if self.valid == Validity::Stale {
            first = self.updated + hold_time;
        }
        for r in &self.routes {
            first = first.min(r.expires).min(r.refresh);
        }
        for s in &self.sources {
            first = first.min(s.expires);
        }
        self.requests.iter().fold(first, |first, r| first.min(r.expires))
    }
    fn is_empty(&self) -> bool {
        self.valid == Validity::Dummy
            && self.routes.is_empty()
            && self.sources.is_empty()
            && self.requests.is_empty()
    }
}

/// The next multiple of the step.
pub fn round_up(t: Btime, step: Btime) -> Btime {
    let step = step.to_us().max(1);
    Btime::micros((t.to_us() / step + 1) * step)
}
/// With smoothing, a better route is not used until it is better for some time, so that
/// routes whose metrics change around one value do not alternate (RFC 8966, section A.3). It
/// does not have to wait when the old one is much worse now.
fn is_better(new: &Route, old: &Route, smoothing: impl Fn(NeighborId) -> Smoothing, now: Btime) -> bool {
    if new.metric >= old.metric {
        return false;
    }
    let smoothed = |r: &Route| r.smoothed_metric(smoothing(r.from), now);
    let value = smoothed(new);
    value < smoothed(old) || is_much_worse(value.round() as u16, old.metric)
}

impl Babel {
    pub(crate) fn channel(&self, net: &NetAddr) -> Option<ChannelId> {
        if is_ip6(net) {
            self.ip6
        } else {
            self.ip4
        }
    }

    /// Announce the selected route to the core when the running hook has returned. When it
    /// was lost, an unreachable route prevents packets from using a less specific one, which could lead
    /// back to us; that is not needed for our own network (`babel_announce_rte`).
    pub(crate) fn announce(&mut self, core: &mut Core, id: EntryId) {
        let Some(en) = self.tables.get_mut(id) else { return };
        let is_lost = en.selected.is_none() && en.valid != Validity::Dummy && en.router_id != self.router_id;
        en.is_unreachable = is_lost;
        let Some(en) = self.tables.get(id) else { return };
        let Some(ch) = self.channel(&en.addr) else { return };
        if self.updates.is_empty() {
            core.rte_update_after_hook(self.id, |p: &mut Babel| {
                p.last_update = None;
                std::mem::take(&mut p.updates)
            });
        }
        let attrs = if let Some(r) = en.selected_route() {
            let key = (ch, r.from, r.next_hop, r.router_id, r.metric, r.seqno);
            match &self.last_update {
                Some((last, attrs)) if *last == key => Some(attrs.clone()),
                _ => {
                    let attrs = self.unicast_rta(core, ch, r).map(|a| core.rta_intern(a));
                    self.last_update = attrs.clone().map(|a| (key, a));
                    attrs
                }
            }
        } else if is_lost {
            let mut a = Rta::new(Rts::Babel, Scope::Universe, Rtd::Unreachable);
            a.pref = 1;
            Some(core.rta_intern(a))
        } else {
            None
        };
        self.updates.push((ch, en.addr.clone(), attrs));
    }
    fn unicast_rta(&self, core: &Core, ch: ChannelId, r: &Route) -> Option<Rta> {
        let n = self.neighbors.get(r.from)?;
        let iface = &self.ifaces.get(n.iface)?.iface;
        let mut a = Rta::new(Rts::Babel, Scope::Universe, Rtd::Unicast);
        a.pref = core.channels[ch].preference;
        a.from = n.addr;
        a.eattrs.set_int(EA_METRIC, 0, EaType::Int, r.metric.into());
        a.eattrs.set_data(EA_ROUTER_ID, 0, EaType::Opaque, &r.router_id.to_ne_bytes());
        a.eattrs.set_int(EA_SEQNO, 0, EaType::Int, r.seqno.0.into());
        // Without a matching address of the interface, the next hop is on link. It
        // makes possible to use just /32 addresses in mesh networks.
        let onlink = core.neigh_lookup(self.id, r.next_hop, Some(iface), NeighFlags::empty()).is_none();
        a.nh.push(Nexthop { gw: r.next_hop, iface: Some(iface.clone()), onlink, ..Nexthop::default() });
        Some(a)
    }

    /// Use the best route and tell the core about it. `modified` is the only route
    /// which was changed, if it is known. Updates for neighbors are caused by the
    /// notification from the core (`babel_select_route`).
    pub(crate) fn select_route(&mut self, core: &mut Core, id: EntryId, modified: Option<NeighborId>) {
        let Some(en) = self.tables.get(id) else { return };
        let choice = en.choose(modified, |n| self.smoothing(n), core.now());
        let Some(en) = self.tables.get_mut(id) else { return };
        match choice {
            // The time is known already for others.
            Choice::Keep => return self.await_candidate(core, id, modified),
            Choice::Select(n) => {
                if let Some(r) = en.route(n).filter(|_| en.selected != Some(n)) {
                    trace!(
                        core,
                        self.id,
                        D_EVENTS,
                        "Picked new route for prefix {}: router-id {} metric {}",
                        en.addr,
                        RouterId64(r.router_id),
                        r.metric
                    );
                }
                let link = self.neighbors.get(n).map_or(IfaceId::NONE, |n| n.iface);
                en.selected = Some(n);
                let links = [std::mem::replace(&mut en.link, link), link];
                self.move_horizon(core, id, links);
            }
            Choice::Lost => {
                trace!(core, self.id, D_EVENTS, "Lost feasible route for prefix {}", en.addr);
                let old = en.selected_route().map(|r| (r.router_id, en.wanted_seqno(r)));
                (en.selected, en.link) = (None, IfaceId::NONE);
                // Ask for a new route if our one was advertised, and always when there are others
                // which are not feasible (section 3.8.2.1). It may have been changed just now, and the
                // core does not know that yet.
                let is_own = en.valid != Validity::Dummy && en.router_id == self.router_id;
                let was_advertised = en.valid != Validity::Dummy && !is_own;
                let has_others = en.routes.iter().any(|r| r.metric < INFINITY);
                let has_own = is_own && en.valid == Validity::Valid;
                if let Some(wanted) = old.filter(|_| was_advertised || has_others && !has_own) {
                    self.add_request(core, id, wanted, None);
                }
            }
        }
        self.announce(core, id);
        self.await_candidate(core, id, None);
    }
    /// The split horizon has hidden the entry on one link, and it hides it on another one now.
    fn move_horizon(&mut self, core: &mut Core, id: EntryId, links: [IfaceId; 2]) {
        // Changes of others are announced to everybody.
        let is_advertised = |en: &&mut Entry| en.valid == Validity::Valid && en.router_id != self.router_id;
        let Some(en) = self.tables.get_mut(id).filter(is_advertised) else { return };
        if links[0] == links[1] {
            return;
        }
        for link in links {
            let Some(i) = self.ifaces.get(link).filter(|i| i.has_split_horizon()) else { continue };
            en.updated = core.now();
            if i.told.contains(id) {
                // Neighbors must not use us any more, as we may use them.
                en.urgent = core.now();
            }
        }
        let is_urgent = en.urgent == core.now();
        for link in links {
            if self.ifaces.get(link).is_some_and(BabelIface::has_split_horizon) {
                self.trigger_iface(core, link, is_urgent);
            }
        }
    }
    fn smoothing(&self, of: NeighborId) -> Smoothing {
        self.neighbors.get(of).map_or(Smoothing::default(), |n| n.smoothing)
    }
    /// Look at the entry again when a better route was good for a sufficient time.
    fn await_candidate(&mut self, core: &mut Core, id: EntryId, only: Option<NeighborId>) {
        if let Some(en) = self.tables.get(id).filter(|_| self.conf().is_smoothed()) {
            let when = en.change_time(only, |n| self.smoothing(n), core.now());
            self.check_at(core, when);
        }
    }

    /// Announce all routes of a channel again.
    pub(crate) fn reannounce(&mut self, core: &mut Core, ch: ChannelId) {
        let mut batch = core.recheck_imports_first(ch, []).then(Vec::new);
        let mut cursor = TablesCursor::default();
        while let Some(id) = self.tables.next(&mut cursor) {
            let is_announced = |en: &Entry| en.selected.is_some() || en.is_unreachable;
            if self.tables.get(id).is_some_and(|en| is_announced(en) && self.channel(&en.addr) == Some(ch)) {
                if let Some(ids) = &mut batch {
                    ids.push(id);
                } else {
                    self.announce(core, id);
                }
            }
        }
        if let Some(mut ids) = batch {
            core.order_imports(ch, &mut ids, |id| Some((&self.tables.get(*id)?.addr, 0)));
            for id in ids {
                self.announce(core, id);
            }
        }
    }

    /// The metric of a route has changed because of the cost of its neighbor.
    pub(crate) fn update_metric(&mut self, core: &mut Core, id: EntryId, from: NeighborId) {
        let Some(n) = self.neighbors.get(from) else { return };
        let Some(r) = self.tables.get_mut(id).and_then(|en| en.route_mut(from)) else { return };
        r.set_metric(n.metric(r.advertised_metric), n.smoothing, core.now());
        self.select_route(core, id, Some(from));
    }
    /// The neighbor cannot be used for the network (`babel_retract_route`).
    pub(crate) fn retract_route(&mut self, core: &mut Core, id: EntryId, from: NeighborId) {
        let Some(en) = self.tables.get_mut(id) else { return };
        if let Some(n) = self.neighbors.get_mut(from) {
            if let Some(r) = en.route_mut(from) {
                r.retract(n.smoothing, core.now());
            }
            n.live.remove(id);
        }
        if en.selected == Some(from) {
            self.select_route(core, id, Some(from));
        }
    }
    /// Forget a route which is not selected (`babel_flush_route`).
    pub(crate) fn remove_route(&mut self, id: EntryId, from: NeighborId) {
        if let Some(en) = self.tables.get_mut(id) {
            en.routes.retain(|r| r.from != from);
            if en.selected == Some(from) {
                (en.selected, en.link) = (None, IfaceId::NONE);
            }
        }
        if let Some(n) = self.neighbors.get_mut(from) {
            n.routes.remove(id);
            n.live.remove(id);
        }
    }

    // Requests for newer routes

    /// Remember a request, given by the router ID and the wanted number, and send
    /// it. A forwarded one has a remaining hop count, a neighbor it is sent to and one
    /// who asks; our own ones are sent to everybody (`babel_add_seqno_request`).
    pub(crate) fn add_request(
        &mut self,
        core: &mut Core,
        id: EntryId,
        (router_id, seqno): (u64, Seqno),
        forward: Option<(u8, NeighborId, NeighborId)>,
    ) {
        let now = core.now();
        let Some(en) = self.tables.get_mut(id) else { return };
        let mut is_forwarded = forward.is_some();
        if let Some(i) = en.requests.iter().position(|r| r.router_id == router_id) {
            // Do not repeat the same or older one. Our own is repeated in any case,
            // and a forwarded one comes from more neighbors just now.
            let r = &en.requests[i];
            if r.seqno.is_at_least(seqno) && (!r.is_forwarded || is_forwarded && now < r.duplicates_until) {
                return;
            }
            is_forwarded &= r.is_forwarded;
            en.requests.remove(i);
        }
        let expires = now + if is_forwarded { FORWARD_EXPIRY } else { REQUEST_EXPIRY };
        let request = Request {
            router_id,
            seqno,
            hop_count: forward.map_or(INITIAL_HOP_COUNT, |(hops, ..)| hops),
            is_forwarded,
            asked_by: forward.map(|(.., asking)| asking),
            retries: 0,
            expires,
            duplicates_until: now + DUPLICATE_TIME,
        };
        en.requests.push(request.clone());
        let net = en.addr.clone();
        self.check_at(core, expires);
        self.send_seqno_request(core, id, &net, &request, forward.map(|(_, n, _)| n));
    }
    /// Ask a neighbor once for a route which would be feasible
    /// (`babel_generate_seqno_request`).
    pub(crate) fn request_feasible(&mut self, core: &mut Core, id: EntryId, net: &NetAddr, s: &Source, from: NeighborId) {
        let request = Request {
            router_id: s.router_id,
            seqno: s.seqno.next(),
            hop_count: INITIAL_HOP_COUNT,
            is_forwarded: false,
            asked_by: None,
            retries: 0,
            expires: Btime::ZERO,
            duplicates_until: Btime::ZERO,
        };
        self.send_seqno_request(core, id, net, &request, Some(from));
    }
    /// `babel_expire_requests`
    fn expire_requests(&mut self, core: &mut Core, id: EntryId, now: Btime) {
        let Some(en) = self.tables.get_mut(id) else { return };
        if en.requests.is_empty() {
            return;
        }
        let is_found = en.selected.is_some();
        let mut repeated = vec![];
        let mut requests = std::mem::take(&mut en.requests).into_vec();
        requests.retain_mut(|r| {
            if r.expires > now {
                return true;
            }
            if r.is_forwarded || r.retries >= REQUEST_RETRIES || is_found {
                trace!(
                    core,
                    self.id,
                    D_EVENTS,
                    "Seqno request for {} router-id {} expired",
                    en.addr,
                    RouterId64(r.router_id)
                );
                return false;
            }
            r.retries += 1;
            r.expires += REQUEST_EXPIRY * (1 << r.retries);
            repeated.push(r.clone());
            true
        });
        en.requests = requests.into_iter().collect();
        if repeated.is_empty() {
            return;
        }
        let net = en.addr.clone();
        for r in repeated {
            self.send_seqno_request(core, id, &net, &r, None);
        }
    }

    // Expiration

    /// Do everything what was planned for entries. Returns the time of the next
    /// check (`babel_expire_routes`).
    pub(crate) fn expire_entries(&mut self, core: &mut Core, now: Btime) -> Btime {
        let hold_time = self.conf().hold_time;
        let mut next = Btime::INFINITY;
        // Usually, there is nothing to do with most entries, so they are looked at in the
        // order of memory first. Routes may be waiting also when smoothing was just switched off.
        let change_time = |en: &Entry| en.change_time(None, |n| self.smoothing(n), now);
        let due = self.tables.sorted_ids(|en| {
            let deadline = en.deadline(hold_time).min(change_time(en));
            let is_due = deadline <= now || en.is_unreachable || en.is_empty();
            if !is_due {
                next = next.min(deadline);
            }
            is_due
        });
        for id in due {
            let Some(en) = self.tables.get(id) else { continue };
            if en.change_time(None, |n| self.smoothing(n), now) < Btime::INFINITY {
                self.select_route(core, id, None);
            }
            // When no neighbor uses us, packets may follow a less specific route (section 3.5.4).
            let is_over =
                |en: &Entry| en.is_unreachable && en.valid == Validity::Stale && !self.may_be_used(id, now);
            if self.tables.get(id).is_some_and(is_over) {
                self.tables.get_mut(id).into_iter().for_each(|en| en.valid = Validity::Dummy);
            }
            let own_id = self.router_id;
            let is_obsolete =
                |en: &Entry| en.is_unreachable && (en.valid == Validity::Dummy || en.router_id == own_id);
            let Some(en) = self.tables.get(id) else { continue };
            if en.deadline(hold_time) <= now || is_obsolete(en) || en.is_empty() {
                self.expire_entry(core, id, now, hold_time);
            }
            if let Some(en) = self.tables.get(id) {
                next = next.min(en.deadline(hold_time));
            }
        }
        if self.tables.compact() {
            core.many_released(usize::MAX);
        }
        next
    }
    /// May some neighbor have a route of ours for the entry?
    fn may_be_used(&self, id: EntryId, now: Btime) -> bool {
        let hold_time = self.conf().hold_time;
        self.ifaces.iter().any(|(_, i)| i.is_up && (i.told.contains(id) || now < i.started + hold_time))
    }
    fn expire_entry(&mut self, core: &mut Core, id: EntryId, now: Btime, hold_time: Btime) {
        self.expire_routes(core, id, now, hold_time);
        let Some(en) = self.tables.get_mut(id) else { return };
        if en.valid == Validity::Stale && en.updated + hold_time <= now {
            en.valid = Validity::Dummy;
        }
        if en.is_unreachable && (en.valid == Validity::Dummy || en.router_id == self.router_id) {
            self.announce(core, id);
        }
        self.expire_requests(core, id, now);
        let Some(en) = self.tables.get_mut(id) else { return };
        let count = en.sources.len();
        en.sources.retain(|s| s.expires > now);
        if en.sources.len() < count && !en.routes.is_empty() {
            // A route which was refused because of the distance may be used now. Its next
            // update may be the same as the last one, so it would not be noticed.
            self.select_route(core, id, None);
        }
        let Some(en) = self.tables.get(id) else { return };
        if en.is_empty() {
            self.tables.remove(id);
        }
    }
    fn expire_routes(&mut self, core: &mut Core, id: EntryId, now: Btime, hold_time: Btime) {
        let Some(en) = self.tables.get_mut(id) else { return };
        let (mut refreshed, mut removed) = (None, SmallVec::<[NeighborId; 2]>::new());
        let mut has_changed = false;
        for r in en.routes.iter_mut() {
            let is_selected = en.selected == Some(r.from);
            if r.refresh <= now {
                r.refresh = Btime::INFINITY;
                if is_selected {
                    refreshed = Some(r.from);
                }
            }
            if r.expires > now {
                continue;
            }
            // `babel_expire_route`
            trace!(
                core,
                self.id,
                D_EVENTS,
                "Route expiry timer for {} router-id {} fired",
                en.addr,
                RouterId64(r.router_id)
            );
            has_changed |= is_selected;
            if r.metric < INFINITY {
                if let Some(n) = self.neighbors.get_mut(r.from) {
                    r.retract(n.smoothing, now);
                    n.live.remove(id);
                }
                r.expires = now + hold_time;
            } else {
                removed.push(r.from);
            }
        }
        if let Some(n) = refreshed {
            let net = en.addr.clone();
            self.send_route_request(core, &net, n);
        }
        if has_changed {
            self.select_route(core, id, None);
        }
        for n in removed {
            self.remove_route(id, n);
        }
    }

    // Exported routes

    /// `babel_rt_notify`
    pub(crate) fn route_notify(&mut self, core: &mut Core, net: &NetAddr, new: Option<&Rte>) {
        let now = core.now();
        let Some(new) = new else {
            let Some(id) = self.tables.find(net) else { return };
            let Some(en) = self.tables.get_mut(id).filter(|en| en.valid == Validity::Valid) else { return };
            (en.valid, en.metric) = (Validity::Stale, INFINITY);
            (en.updated, en.urgent) = (now, now);
            // Neighbors usually acknowledge the retraction soon.
            self.check_at(core, now + self.conf().hold_time.min(RETRACTION_TIME));
            return self.trigger_update(core, true);
        };

        let ea = &new.attrs.eattrs;
        let (seqno, router_id) = if new.src.proto == self.id {
            (Seqno(ea.get_int(EA_SEQNO, 0) as u16), router_id(ea).unwrap_or(0))
        } else {
            (self.update_seqno, self.router_id)
        };
        let metric = ea.get_int(EA_METRIC, 0);
        let metric = u16::try_from(metric).unwrap_or_else(|_| {
            log_warn!("{}: Invalid babel_metric value {metric} for route {net}", self.name(core));
            INFINITY
        });

        let id = self.tables.get_or_insert(net, now);
        let Some(en) = self.tables.get_mut(id) else { return };
        let is_new = en.valid != Validity::Valid;
        // Also when the old one was withdrawn a moment ago
        let is_other_source = en.valid != Validity::Dummy && en.router_id != router_id;
        let is_changed = is_new || is_other_source || is_much_worse(en.sent_metric, metric);
        if is_other_source {
            en.urgent = now;
        }
        if is_changed {
            en.updated = now;
        }
        (en.valid, en.seqno, en.metric, en.router_id) = (Validity::Valid, seqno, metric, router_id);
        if en.is_unreachable && router_id == self.router_id {
            self.check_at(core, now);
        }
        if is_changed {
            self.trigger_update(core, is_other_source);
        }
    }
}

/// Neighbors could prefer another route if they knew the new metric. Small
/// changes wait for a regular update.
fn is_much_worse(sent: u16, new: u16) -> bool {
    const LEAST: u16 = 96;
    new > sent && new - sent >= LEAST.max(sent / 4)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::neighbor::BabelNeighbor;
    use bird_core::arena::Arena;

    const S: Btime = Btime::secs(1);

    /// Entry with routes given by metrics; a negative one is not feasible.
    fn entry(metrics: &[i32], selected: Option<usize>) -> (Entry, Vec<NeighborId>) {
        let mut ids = Arena::new();
        let neighbor = || BabelNeighbor::new(IfaceId::NONE, IpAddr::NONE, Btime::ZERO);
        let from: Vec<NeighborId> = metrics.iter().map(|_| ids.insert(neighbor())).collect();
        let mut en = Entry::new(&NetAddr::ip4(Ip4(0), 0), Btime::ZERO);
        for (m, id) in metrics.iter().zip(&from) {
            en.routes.push(Route {
                is_feasible: *m >= 0,
                metric: m.unsigned_abs() as u16,
                ..Route::new(*id)
            });
        }
        en.selected = selected.map(|i| from[i]);
        (en, from)
    }

    #[test]
    fn choice_of_the_best_route() {
        const INF: i32 = INFINITY as i32;
        let check = |metrics: &[i32], selected, modified: Option<usize>| {
            let (en, from) = entry(metrics, selected);
            match en.choose(modified.map(|i| from[i]), |_| Smoothing::default(), S) {
                Choice::Select(n) => from.iter().position(|x| *x == n).map(|i| i as i32),
                Choice::Lost => Some(-1),
                Choice::Keep => None,
            }
        };
        // All routes are compared.
        assert_eq!(check(&[], None, None), None);
        assert_eq!(check(&[INF, -5], None, None), None);
        assert_eq!(check(&[INF, -5, 7, 6, 6], None, None), Some(3));
        assert_eq!(check(&[5, 5, 4], Some(1), None), Some(2));
        assert_eq!(check(&[5, 5, -4], Some(1), None), Some(1));
        assert_eq!(check(&[INF, -5], Some(1), Some(1)), Some(-1));
        assert_eq!(check(&[9, 7, 8], Some(0), Some(0)), Some(1));
        // Only one may be better.
        assert_eq!(check(&[9, 7, 8], Some(0), Some(2)), Some(2));
        assert_eq!(check(&[9, 9], Some(0), Some(1)), None);
        assert_eq!(check(&[9, -7], Some(0), Some(1)), None);
        assert_eq!(check(&[INF], None, Some(0)), None);
        assert_eq!(check(&[INF - 1], None, Some(0)), Some(0));
    }

    const HALF: Smoothing = Smoothing { half_life: Btime::secs(4), is_strict: false };
    const STRICT: Smoothing = Smoothing { is_strict: true, ..HALF };

    /// Set what was known about a route at the first second.
    fn set_smoothed(r: &mut Route, value: u16) {
        (r.smoothed, r.smoothed_at) = (value, S.into());
    }

    #[test]
    fn smoothed_metrics() {
        let (mut en, from) = entry(&[200, 100], Some(0));
        set_smoothed(&mut en.routes[0], 200);
        set_smoothed(&mut en.routes[1], 300);
        let value = |r: &Route, now| r.smoothed_metric(HALF, now);
        assert_eq!([S, S * 5, S * 9].map(|t| value(&en.routes[1], t)), [300.0, 200.0, 150.0]);

        let choose = |en: &Entry, now| en.choose(None, |_| HALF, now);
        assert_eq!(choose(&en, S * 4), Choice::Select(from[0]));
        assert_eq!(choose(&en, S * 6), Choice::Select(from[1]));
        // It can be switched off.
        assert_eq!(en.choose(None, |_| Smoothing::default(), S * 4), Choice::Select(from[1]));
        // A lost route is replaced at once, as is one which is much worse.
        for metric in [INFINITY, 400] {
            en.routes[0].metric = metric;
            assert_eq!(choose(&en, S * 2), Choice::Select(from[1]));
        }

        // The value is preserved when the metric changes.
        let r = &mut en.routes[1];
        r.set_metric(400, HALF, S * 5);
        assert_eq!([S * 5, S * 9].map(|t| value(r, t)), [200.0, 300.0]);
        // A route which was lost for a minute has to wait after its return, but not very long.
        r.set_metric(100, HALF, S * 60);
        r.retract(HALF, S * 60);
        r.set_metric(100, HALF, S * 120);
        assert_eq!(value(r, S * 120), 400.0);
        r.retract(STRICT, S * 200);
        r.set_metric(100, STRICT, S * 260);
        assert!(value(r, S * 260) > 60000.0);

        // New routes have to wait only when it is wanted.
        let mut r = Route::new(from[0]);
        r.set_metric(10, HALF, S);
        assert_eq!(value(&r, S), 10.0);
        let mut r = Route::new(from[0]);
        r.set_metric(10, STRICT, S);
        assert!(value(&r, S * 10) > 5000.0);
    }

    /// The entry is looked at again just when a better route wins.
    #[test]
    fn times_of_changes() {
        let (en, _) = entry(&[100, 200], Some(0));
        assert_eq!(en.change_time(None, |_| HALF, S), Btime::INFINITY);
        let mut count = 0;
        for metric in [50, 100, 150, 199] {
            for old in [1, 150, 200, 350, 60000] {
                for smoothed in [1, 100, 201, 400, 32767, 65535] {
                    let (mut en, from) = entry(&[200, metric, 500], Some(0));
                    set_smoothed(&mut en.routes[0], old);
                    set_smoothed(&mut en.routes[1], smoothed);
                    let when = en.change_time(None, |_| HALF, S * 2);
                    let one = |n| en.change_time(Some(n), |_| HALF, S * 2);
                    assert_eq!([one(from[1]), one(from[2])], [when, Btime::INFINITY]);
                    let is_changed = |t| en.choose(None, |_| HALF, t) == Choice::Select(from[1]);
                    assert!(is_changed(when), "{metric} {old} {smoothed}: {when}");
                    // Those with lower metrics are much better, perhaps sooner.
                    let step = HALF.half_life / SMOOTHING_STEPS;
                    if when > S * 2 + step && metric > 104 {
                        assert!(!is_changed(when - step), "{metric} {old} {smoothed}: {when}");
                        count += 1;
                    }
                }
            }
        }
        assert!(count > 20, "{count}");
    }

    /// Metrics which change around one value do not cause changes of the route, but the better one
    /// of stable routes is used in the end.
    #[test]
    fn oscillating_metrics() {
        let changes = |smoothing: Smoothing| {
            let (mut en, _) = entry(&[0, 0], None);
            let mut count = 0;
            let mut step = |now: i64, metrics: [u16; 2]| {
                for (r, m) in en.routes.iter_mut().zip(metrics) {
                    if r.metric != m {
                        r.set_metric(m, smoothing, S * now);
                    }
                }
                if let Choice::Select(n) = en.choose(None, |_| smoothing, S * now) {
                    count += i32::from(en.selected != Some(n));
                    en.selected = Some(n);
                }
                (count, en.selected_route().unwrap().metric)
            };
            for t in 1..100 {
                step(t, if t % 2 == 0 { [300, 340] } else { [340, 300] });
            }
            (step(100, [340, 300]).0, step(200, [340, 300]).1)
        };
        assert_eq!(changes(Smoothing::default()), (99, 300));
        let (count, metric) = changes(HALF);
        assert!(count < 5 && metric == 300, "{count} {metric}");
    }

    #[test]
    fn feasibility() {
        let s = Source { router_id: 1, seqno: Seqno(0xffff), metric: 100, expires: Btime::ZERO };
        assert!(s.allows(Seqno(0xffff), 99));
        assert!(!s.allows(Seqno(0xffff), 100));
        assert!(s.allows(Seqno(0), 60000));
        assert!(!s.allows(Seqno(0xfffe), 1));
    }

    /// Feasibility of other routes ends when we advertise a better one.
    #[test]
    fn feasibility_of_older_routes() {
        let (mut en, from) = entry(&[100, 200], Some(0));
        en.routes[1].advertised_metric = 50;
        en.update_source(0, Seqno(0), 100, S);
        let choose = |en: &Entry, modified| en.choose(modified, |_| Smoothing::default(), S);
        en.routes[0].metric = INFINITY;
        assert_eq!(choose(&en, None), Choice::Select(from[1]));
        en.update_source(0, Seqno(0), 20, S);
        assert_eq!(choose(&en, None), Choice::Lost);
        assert_eq!(choose(&en, Some(from[1])), Choice::Keep);
        // The used route is not lost so.
        (en.selected, en.routes[1].metric) = (Some(from[1]), 200);
        assert_eq!(choose(&en, None), Choice::Select(from[1]));
    }

    #[test]
    fn feasibility_distances() {
        let (mut en, _) = entry(&[], None);
        let mut update = |id, seqno, metric, t| {
            en.update_source(id, Seqno(seqno), metric, S * t + SOURCE_EXPIRY);
            let s = en.source(id).unwrap();
            (s.seqno.0, s.metric, s.expires.to_s())
        };
        assert_eq!(update(1, 5, 100, 1), (5, 100, 301));
        assert_eq!(update(1, 5, 200, 2), (5, 100, 302));
        assert_eq!(update(1, 5, 50, 3), (5, 50, 303));
        assert_eq!(update(1, 4, 10, 4), (5, 50, 304));
        assert_eq!(update(1, 6, 500, 5), (6, 500, 305));
        assert_eq!(update(2, 1, 1, 6), (1, 1, 306));
        assert_eq!(update(1, 0x9000, 10, 6), (6, 500, 306));
        assert_eq!(update(1, 6, 500, 5), (6, 500, 306));
        assert_eq!(en.sources.len(), 2);
    }

    /// There may be hundreds of thousands of them.
    #[test]
    fn size_of_routes() {
        assert_eq!(size_of::<Route>(), 64);
    }

    #[test]
    fn worse_metrics() {
        assert!(!is_much_worse(96, 96) && !is_much_worse(96, 191) && !is_much_worse(300, 100));
        assert!(is_much_worse(96, 192) && is_much_worse(0, 96));
        assert!(!is_much_worse(4000, 4999) && is_much_worse(4000, 5000));
        assert!(!is_much_worse(INFINITY, INFINITY));
    }
}
