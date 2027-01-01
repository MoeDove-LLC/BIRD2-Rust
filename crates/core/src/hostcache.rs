//! Recursive next hops: resolution of their addresses and update of dependent
//! routes (`nest/rt-table.c`).
//!
//! An address can be looked for in several tables (`igp table A, B;`). It has an entry in the cache of
//! each of them, and these are linked in this order. The first one which has a way is used. After its
//! change, or when it gets or loses its way, dependent routes are examined as with a single table.

use crate::channel::ChannelId;
use crate::attrs::{nexthop_sort, Nexthop, Nexthops, Rta, Rtd, Rts, EA_GEN_IGP_METRIC, IGP_METRIC_UNKNOWN};
use crate::iface::{IfFlags, Iface};
use crate::proto::{rte_preference, D_EVENTS, D_ROUTES};
use crate::table::{
    groups_of, log_limited, table_trace, Change, Net, PolicyDecision, RaMode, Routes, Rte, RteFlags, Table,
    TableId, NETS_PER_RUN,
};
use crate::trie::Trie;
use crate::log::RateLimit;
use crate::{log_rl, Core};
use bird_lib::{IpAddr, NetAddr, MAX_LABEL_STACK};
use smallvec::SmallVec;
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::{Rc, Weak};

thread_local! {
    /// Labels come from neighbors, and the messages are repeated for each route after every change
    /// of the way to its next hop.
    static LABELS_LOG: RefCell<RateLimit> = const { RefCell::new(RateLimit::log_default()) };
}

/// Where an address is looked for: in these tables, in this order.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct Via {
    pub tables: SmallVec<[TableId; 2]>,
    /// Packets get a local label of the address when that is possible, and its label route leads on
    /// ([`crate::egress`]).
    pub indirect: bool,
}

/// The same for next hops of both families
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Vias {
    pub ip4: Via,
    pub ip6: Via,
}
impl Vias {
    pub fn of(&self, a: IpAddr) -> &Via {
        if a.is_ip4() { &self.ip4 } else { &self.ip6 }
    }
    /// All tables, which have to be locked by a protocol
    pub fn tables(&self) -> impl Iterator<Item = TableId> + '_ {
        self.ip4.tables.iter().chain(&self.ip6.tables).copied()
    }
}

/// Address resolved through a table. Entries are shared by all routes with the
/// same next hop and are dropped when only the cache itself holds them.
#[derive(Debug)]
pub struct HostEntry {
    pub addr: IpAddr,
    /// Link-local address used as the gateway when the host is on-link.
    pub link: IpAddr,
    /// Table with routes using the entry.
    pub dep: TableId,
    /// Table used for resolution. `NONE` for an entry in front of the tables, which gives the address a
    /// local label ([`Via::indirect`]).
    pub owner: TableId,
    /// The same address in the table where it is looked for when there is no way in this one.
    pub next: Option<Rc<HostEntry>>,
    /// Entries of which this is the next one
    before: RefCell<Vec<Weak<HostEntry>>>,
    /// Attributes of the route used for resolution.
    pub src: RefCell<Option<Rc<Rta>>>,
    pub dest: Cell<Rtd>,
    /// It is an address of this router. No other table can know a way to it.
    is_own: Cell<bool>,
    /// All next hops of `src` have a gateway.
    pub nexthop_linkable: Cell<bool>,
    pub igp_metric: Cell<u32>,
    /// Number of the last change of the way, see [`Core::rt_note_way`]
    changed: Cell<u64>,
}

impl HostEntry {
    /// Entry without a way, which is not in any cache.
    pub(crate) fn new(
        [addr, link]: [IpAddr; 2],
        owner: TableId,
        dep: TableId,
        next: Option<Rc<HostEntry>>,
    ) -> HostEntry {
        HostEntry {
            addr,
            link,
            dep,
            owner,
            next,
            before: RefCell::default(),
            src: RefCell::new(None),
            dest: Cell::new(Rtd::Unreachable),
            is_own: Cell::new(false),
            nexthop_linkable: Cell::new(false),
            igp_metric: Cell::new(0),
            changed: Cell::new(0),
        }
    }
    /// Has the way changed after the change with this number?
    #[inline]
    fn has_changed_since(&self, change: u64) -> bool {
        self.chain().any(|he| he.changed.get() > change)
    }
    fn key(&self) -> HostKey {
        (self.addr, self.link, self.dep, next_key(self.next.as_ref()))
    }

    /// The entries for all tables where the address is looked for. Routes have the first one.
    pub fn chain(&self) -> impl Iterator<Item = &HostEntry> {
        std::iter::successors(Some(self), |he| he.next.as_deref())
    }
    pub fn via(&self) -> Via {
        let tables = self.chain().filter(|he| !he.is_indirect()).map(|he| he.owner);
        Via { tables: tables.collect(), indirect: self.is_indirect() }
    }
    /// The same without a label of ours, which leads to the same path.
    pub(crate) fn usual_via(&self) -> Via {
        Via { indirect: false, ..self.via() }
    }
    #[inline]
    pub(crate) fn is_indirect(&self) -> bool {
        self.owner == TableId::NONE
    }
    /// The first entry of the chain which has a way, or the last one.
    #[inline]
    pub fn resolved(&self) -> &HostEntry {
        let mut he = self;
        while let Some(next) = he.next.as_deref().filter(|_| !he.is_final()) {
            he = next;
        }
        he
    }
    fn is_final(&self) -> bool {
        self.dest.get() != Rtd::Unreachable
            || self.is_own.get()
            || self.src.borrow().as_ref().is_some_and(|a| a.is_discard())
    }
    /// The same among tables only. A label of ours leads to the way which is found there.
    fn way(&self) -> &HostEntry {
        match &self.next {
            Some(next) if self.is_indirect() => next.resolved(),
            _ => self.resolved(),
        }
    }

    /// RFC 4364 §5. Only the endpoint understands its service labels.
    /// A direct hop to it also works with penultimate hop popping.
    pub fn check_mpls_transport(&self, a: &mut Rta) {
        let usable = |nh: &Nexthop| {
            nh.labels_orig == 0
                || nh.labels.len() > usize::from(nh.labels_orig)
                || nh.gw.is_zero() && nh.iface.is_some()
                || nh.implicit_null
                || nh.gw == self.addr
                || nh.gw == self.link
        };
        if a.dest == Rtd::Unicast && !a.nh.iter().all(usable) {
            a.nh.retain(usable);
            if a.nh.is_empty() {
                a.dest = Rtd::Unreachable;
                a.resolution_failed = true;
            }
        }
    }

    /// Is there a way to this host which does not lead over the other one? Pipes pass recursive
    /// routes with their entries on, so the way is followed from one entry to another.
    fn is_reached_without(&self, host: &HostEntry) -> bool {
        self.anchor_depth().is_some() && !self.may_lead_over(host)
    }
    /// Number of lookups before a protocol supplies an independent next hop.
    pub(crate) fn anchor_depth(&self) -> Option<usize> {
        const MAX_DEPTH: usize = 32;
        let mut way = self.way().src.borrow().clone();
        for depth in 1..=MAX_DEPTH {
            let a = way.filter(|a| !a.resolution_failed && !a.is_discard())?;
            let Some(he) = &a.hostentry else { return Some(depth) };
            way = he.way().src.borrow().clone();
        }
        None
    }
    /// Tables which are not used now count, too. Otherwise two hosts could begin to depend on each
    /// other when a way in the table before is lost, and nobody would look at them again.
    pub(crate) fn may_lead_over(&self, host: &HostEntry) -> bool {
        /// More entries make no sense, and a neighbor could make very long ways.
        const MAX_ENTRIES: usize = 128;
        fn search(he: &HostEntry, host: &HostEntry, seen: &mut SmallVec<[*const HostEntry; 8]>) -> bool {
            for he in he.chain() {
                // The rest of a shared chain was counted on the first visit.
                if seen.contains(&(he as *const HostEntry)) {
                    return false;
                }
                if (he.addr, he.owner) == (host.addr, host.owner) || seen.len() == MAX_ENTRIES {
                    return true;
                }
                seen.push(he);
                let way = he.src.borrow();
                let next = way.as_ref().and_then(|a| a.hostentry.as_ref());
                if next.is_some_and(|next| search(next, host, seen)) {
                    return true;
                }
            }
            false
        }
        search(self, host, &mut SmallVec::new())
    }
}
impl Rta {
    /// A VPN or aggregate tracks where the copied next hop came from, but its
    /// protocol rebuilds it. Replaying the raw lookup would lose that transformation.
    pub(crate) fn recursive_hostentry(&self) -> Option<&Rc<HostEntry>> {
        self.hostentry.as_ref().filter(|_| !matches!(self.source, Rts::L3vpn | Rts::Aggregated))
    }
    /// The entry which decides about the next hop of a route in the table. A copy which has
    /// come from another table through a pipe has the entry too, but it changes with the
    /// original.
    pub(crate) fn own_hostentry(&self, t: TableId) -> Option<&Rc<HostEntry>> {
        self.recursive_hostentry().filter(|he| he.dep == t)
    }
}

/// Address, link-local address, the dependent table and the next entry of the chain.
type HostKey = (IpAddr, IpAddr, TableId, *const HostEntry);

/// An entry holds the next one, so no other can get its address meanwhile.
fn next_key(next: Option<&Rc<HostEntry>>) -> *const HostEntry {
    next.map_or(std::ptr::null(), Rc::as_ptr)
}

/// Addresses resolved through one table.
#[derive(Default)]
pub struct HostCache {
    index: HashMap<HostKey, Rc<HostEntry>>,
    /// In the order of creation.
    entries: Vec<Rc<HostEntry>>,
    /// Prefixes whose change may affect some entry.
    trie: Trie,
    /// Number of entries left by the last cleanup.
    kept: usize,
    /// Some routes were left out as they depend on what they should resolve, or are about to change.
    may_change: bool,
}

/// So many addresses are kept without a search for those which nobody uses.
const FEW_HOSTS: usize = 1024;

impl HostCache {
    pub(crate) fn iter(&self) -> impl ExactSizeIterator<Item = &Rc<HostEntry>> {
        self.entries.iter()
    }
    /// The entry in front of others
    pub(crate) fn find_before(&self, next: &Rc<HostEntry>) -> Option<&Rc<HostEntry>> {
        self.index.get(&(next.addr, next.link, next.dep, next_key(Some(next))))
    }
    pub(crate) fn insert(&mut self, he: &Rc<HostEntry>) {
        if let Some(next) = &he.next {
            let mut before = next.before.borrow_mut();
            before.retain(|x| x.strong_count() > 0);
            before.push(Rc::downgrade(he));
        }
        self.index.insert(he.key(), he.clone());
        self.entries.push(he.clone());
    }
    /// A neighbor may announce ever new next hops while the table which resolves them does
    /// not change, so it is not enough to clean the cache after its changes. Doing so
    /// whenever the number of entries has doubled costs little for each of them.
    fn is_crowded(&self) -> bool {
        self.entries.len() >= (2 * self.kept).max(FEW_HOSTS)
    }
    /// How many others than this object hold the entry?
    fn count_users(he: &Rc<HostEntry>) -> usize {
        Rc::strong_count(he).saturating_sub(2)
    }
    fn is_entry_used(he: &Rc<HostEntry>) -> bool {
        Self::count_users(he) > 0
    }
    /// Do routes have the entry themselves, and not just one before it?
    fn has_routes(he: &Rc<HostEntry>) -> bool {
        Self::count_users(he) > he.before.borrow().iter().filter(|x| x.strong_count() > 0).count()
    }
    /// Does the way decide about routes now, or do the entries before it have one?
    fn is_asked(he: &Rc<HostEntry>) -> bool {
        let is_passing = |x: &Weak<HostEntry>| x.upgrade().is_some_and(|x| !x.is_final());
        Self::has_routes(he) || he.before.borrow().iter().any(is_passing)
    }
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
    pub(crate) fn is_used(&self) -> bool {
        self.entries.iter().any(Self::is_entry_used)
    }
    /// Returns how many entries were dropped.
    pub(crate) fn drop_unused(&mut self) -> usize {
        let count = self.entries.len();
        let index = &mut self.index;
        self.entries.retain(|he| {
            let is_used = Self::is_entry_used(he);
            if !is_used {
                index.remove(&he.key());
            }
            is_used
        });
        self.kept = self.entries.len();
        if crate::is_sparse(self.index.len(), self.index.capacity()) {
            self.index.shrink_to_fit();
            self.entries.shrink_to_fit();
        }
        count - self.entries.len()
    }
}

/// The route of a table by which a host is reached, or why there is none.
pub(crate) struct Lookup<'a> {
    pub found: Result<(&'a Net, &'a Rte), NoWay<'a>>,
    /// Some route was left out, as it depends on the result, or is about to change.
    may_change: bool,
}
pub(crate) enum NoWay<'a> {
    NoRoute,
    /// The routes to this network lead back to the host, have no way themselves, or are recursive ones of
    /// this table.
    Recursive(&'a Net),
    /// The network and the interface which has the address.
    Own(&'a NetAddr, Rc<Iface>),
}

/// How a host is reached.
struct Resolution {
    /// Length of the matching prefix. Routes to longer prefixes may change the
    /// result.
    pxlen: u8,
    src: Option<Rc<Rta>>,
    is_own: bool,
    linkable: bool,
    igp_metric: u32,
    may_change: bool,
}

impl Core {
    /// Entry for a next hop `a` of routes in the table `dep`, looked for in the given tables
    /// (`rt_get_hostentry`); the link-local address `ll` may be `NONE`. `None` when there are no tables.
    pub fn rt_get_hostentry_via(
        &mut self,
        via: &Via,
        a: IpAddr,
        ll: IpAddr,
        dep: TableId,
    ) -> Option<Rc<HostEntry>> {
        let link = if ll == IpAddr::NONE { a } else { ll };
        let tables = via.tables.iter().rev();
        let he = tables.fold(None, |next, t| Some(self.rt_find_hostentry(*t, a, link, dep, next)))?;
        Some(if via.indirect { self.egress_hostentry(he) } else { he })
    }
    #[cfg(test)]
    pub(crate) fn rt_get_hostentry(
        &mut self,
        tab: TableId,
        a: IpAddr,
        ll: IpAddr,
        dep: TableId,
    ) -> Rc<HostEntry> {
        let via = Via { tables: [tab].into_iter().collect(), indirect: false };
        self.rt_get_hostentry_via(&via, a, ll, dep).unwrap()
    }
    /// Entry for the same address in the same tables, for routes in another table.
    pub fn rt_copy_hostentry(&mut self, he: &HostEntry, dep: TableId) -> Rc<HostEntry> {
        let next = he.next.as_ref().map(|next| self.rt_copy_hostentry(next, dep));
        match next {
            Some(next) if he.is_indirect() => self.egress_hostentry(next),
            next => self.rt_find_hostentry(he.owner, he.addr, he.link, dep, next),
        }
    }
    fn rt_find_hostentry(
        &mut self,
        tab: TableId,
        a: IpAddr,
        link: IpAddr,
        dep: TableId,
        next: Option<Rc<HostEntry>>,
    ) -> Rc<HostEntry> {
        let key = (a, link, dep, next_key(next.as_ref()));
        let known = self.tables[tab].hostcache.as_ref().and_then(|hc| hc.index.get(&key));
        if let Some(he) = known {
            return he.clone();
        }
        // The way to the address may be one of routes which wait for others.
        self.rte_updates_done();
        let mut hc = self.tables[tab].hostcache.take().unwrap_or_default();
        let he = match hc.index.get(&key) {
            Some(he) => he.clone(),
            None => {
                let he = Rc::new(HostEntry::new([a, link], tab, dep, next));
                hc.insert(&he);
                self.rt_update_hostentry(&mut hc.trie, &mut hc.may_change, &he);
                he
            }
        };
        let is_crowded = hc.is_crowded();
        self.tables[tab].hostcache = Some(hc);
        if is_crowded {
            self.schedule_hostcache_update(tab);
        }
        he
    }
    /// Entries for an address which routes have. Others are just used when the table before has no way.
    pub(crate) fn rt_used_hostentries(&self, a: IpAddr) -> Vec<&Rc<HostEntry>> {
        let caches = self.tables.iter().filter_map(|(_, t)| t.hostcache.as_deref());
        let caches = caches.chain([self.egress.hosts()]);
        caches.flat_map(|hc| &hc.entries).filter(|he| he.addr == a && HostCache::has_routes(he)).collect()
    }
    /// Names of tables as they are written after `igp table`
    pub fn rt_table_names(&self, tables: impl Iterator<Item = TableId>) -> String {
        let names: Vec<&str> = tables.filter_map(|t| Some(&*self.tables.get(t)?.name)).collect();
        names.join(", ")
    }
    /// Does anybody need entries of a table which has been removed? They may just belong to chains
    /// of other tables which nobody uses any more.
    pub(crate) fn rt_is_hostcache_used(&mut self, hc: &HostCache) -> bool {
        while hc.is_used() {
            let in_front = self.egress_clean();
            let others = self.tables.iter_mut().filter_map(|(_, t)| t.hostcache.as_deref_mut());
            if in_front + others.map(HostCache::drop_unused).sum::<usize>() == 0 {
                return true;
            }
        }
        false
    }

    /// Routes to a network have changed: the best or a recursive one, or others, which matter only when
    /// some of them were left out.
    pub(crate) fn rt_notify_hostcache(&mut self, t: TableId, n: &NetAddr, is_important: bool) {
        let tab = &self.tables[t];
        let matters = |hc: &HostCache| (is_important || hc.may_change) && hc.trie.match_net(n);
        if !tab.hcu_scheduled && tab.hostcache.as_deref().is_some_and(matters) {
            self.schedule_hostcache_update(t);
        }
    }
    fn schedule_hostcache_update(&mut self, t: TableId) {
        let tab = &mut self.tables[t];
        if !std::mem::replace(&mut tab.hcu_scheduled, true) {
            let ev = tab.rt_event;
            self.event_schedule(ev);
        }
    }

    /// Recompute all entries after a change of the table.
    pub(crate) fn rt_update_hostcache(&mut self, tab: TableId) {
        self.tables[tab].hcu_scheduled = false;
        self.egress_clean();
        let Some(mut hc) = self.tables[tab].hostcache.take() else { return };
        (hc.trie, hc.may_change) = (Trie::new(), false);
        hc.drop_unused();
        let mut is_changed = false;
        for he in &hc.entries {
            if self.rt_update_hostentry(&mut hc.trie, &mut hc.may_change, he) {
                if HostCache::is_asked(he) {
                    self.rt_schedule_nhu(he.dep);
                }
                is_changed = true;
            }
        }
        self.tables[tab].hostcache = Some(hc);
        if is_changed {
            self.egress_update();
            // A route left out, here or in another table, may not depend on what has changed any more.
            let may_change = |t: &Table| t.hostcache.as_ref().is_some_and(|hc| hc.may_change);
            let concerned = self.tables.iter().filter(|(_, t)| may_change(t)).map(|(id, _)| id);
            for t in concerned.collect::<Vec<_>>() {
                self.schedule_hostcache_update(t);
            }
        }
    }

    /// Resolve the address again; tells whether the result has changed.
    fn rt_update_hostentry(&mut self, trie: &mut Trie, may_change: &mut bool, he: &HostEntry) -> bool {
        let host = NetAddr::host(he.addr);
        let r = self.resolve_host(he, &host);
        trie.add_prefix(&host, r.pxlen, host.pxlen());
        *may_change |= r.may_change;

        he.dest.set(r.src.as_ref().map_or(Rtd::Unreachable, |a| a.dest));
        let was_own = he.is_own.replace(r.is_own);
        he.nexthop_linkable.set(r.linkable);
        let old_metric = he.igp_metric.replace(r.igp_metric);
        let old = he.src.replace(r.src);
        let is_same_route = match (&old, &*he.src.borrow()) {
            (Some(old), Some(new)) => Rc::ptr_eq(old, new),
            (old, new) => old.is_none() && new.is_none(),
        };
        let is_changed = !is_same_route || old_metric != r.igp_metric || was_own != r.is_own;
        if is_changed {
            self.rt_note_way(he);
        }
        is_changed
    }
    /// The way of an entry has changed. Changes of all entries are numbered, so a walk through a table finds
    /// out which of them its routes do not know yet.
    pub(crate) fn rt_note_way(&mut self, he: &HostEntry) {
        self.rt.way_changes += 1;
        he.changed.set(self.rt.way_changes);
    }

    fn resolve_host(&mut self, he: &HostEntry, host: &NetAddr) -> Resolution {
        let addr = he.addr;
        let Lookup { found, may_change } = self.look_up_host(he, host);
        let no_way = |pxlen, is_own| Resolution {
            pxlen,
            src: None,
            is_own,
            linkable: false,
            igp_metric: 0,
            may_change,
        };
        match found {
            Ok((net, best)) => {
                let a = &best.attrs;
                Resolution {
                    src: Some(a.clone()),
                    linkable: direct_hops(a).next().is_none(),
                    igp_metric: self.rt_get_igp_metric(&net.addr, &with_present_metric(best)),
                    ..no_way(net.addr.pxlen(), false)
                }
            }
            Err(NoWay::NoRoute) => no_way(0, false),
            Err(NoWay::Recursive(net)) => {
                let n = net.addr.clone();
                log_limited!(
                    self,
                    hostcache_log,
                    log_warn,
                    "Next hop address {addr} resolvable through recursive route for {n}"
                );
                no_way(0, false)
            }
            Err(NoWay::Own(n, i)) => {
                let (pxlen, name) = (n.pxlen(), &i.name);
                log_limited!(
                    self,
                    hostcache_log,
                    log_warn,
                    "Next hop address {addr} is a local address of iface {name}"
                );
                no_way(pxlen, true)
            }
        }
    }
    /// Find the longest match with a resolvable route which does not depend on the way to the
    /// host itself, RFC 4271 9.1.2.1.
    pub(crate) fn look_up_host(&self, he: &HostEntry, host: &NetAddr) -> Lookup<'_> {
        let t = he.owner;
        // A copy of a route from another table is not a way when it leads to its own next hop, or
        // when it has none. The copy changes later than the entry, so both have to be reachable.
        let is_copy = |r: &&Rte| r.attrs.hostentry.is_some() && r.attrs.own_hostentry(t).is_none();
        let is_reached = |a: &Rta| {
            !a.resolution_failed
                && !a.is_discard()
                && a.hostentry.as_ref().is_none_or(|x| x.is_reached_without(he))
        };
        let is_way = |r: &&Rte| !is_copy(r) || is_reached(&r.attrs);
        // An unresolved route of this table is in the way as if it was used. Otherwise it would
        // come and go when it leads to its own next hop: RFC 4271 9.1.2 excludes a route which
        // would be unresolvable if it was installed.
        let is_recursive = |r: &&Rte| r.attrs.own_hostentry(t).is_some();
        let is_waiting = |r: &&Rte| r.is_unresolved() && is_recursive(r);
        // The longest match among networks whose routes were left out
        let mut looped = None;
        let mut has_outdated = false;
        let found = self.tables[t].longest_match(host, |net| {
            let is_free = net.valid().all(|r| is_way(&r));
            let is_present = !net.valid().filter(is_copy).any(|r| is_outdated(&r.attrs));
            let best = if is_free && is_present {
                net.best()
            } else {
                has_outdated |= !is_present;
                looped = looped.or((!is_free).then_some(net));
                self.best_in_subset(&net.addr, net.valid().filter(is_way), with_present_metric, net.best())
            };
            Some((net, best.or_else(|| net.routes.iter().find(is_waiting))?))
        });
        // Another recursive route in this table is not followed. Those with the same
        // preference could become the best ones.
        let has_recursive = |net: &Net, best: &Rte| {
            let mut used = net.routes.iter().filter(|r| r.is_valid() || r.is_unresolved());
            // Compare potential preference after resolution. A stale path
            // cannot displace a fresh anchor, even with a higher preference.
            used.any(|r| is_recursive(&r) && rte_preference(r) >= rte_preference(best))
        };
        let may_change = looped.is_some() || has_outdated;
        let found = match found {
            Some((net, best)) if has_recursive(net, best) => Err(NoWay::Recursive(net)),
            Some((net, best)) => match interface_of(&best.attrs, he.addr) {
                Some(i) => Err(NoWay::Own(&net.addr, i)),
                None => Ok((net, best)),
            },
            None => Err(looped.map_or(NoWay::NoRoute, NoWay::Recursive)),
        };
        Lookup { found, may_change }
    }

    /// IGP metric of a route (`rt_get_igp_metric`).
    pub fn rt_get_igp_metric(&self, _n: &NetAddr, r: &Rte) -> u32 {
        if let Some(e) = r.attrs.eattrs.find(EA_GEN_IGP_METRIC) {
            return e.val.int();
        }
        if r.attrs.source == Rts::Device {
            return 0;
        }
        r.src.class.rte.igp_metric.map_or(IGP_METRIC_UNKNOWN, |f| f(r))
    }

    // Update of dependent routes

    /// Continue the walk through a table which updates next hops of recursive
    /// routes and validity of flow specifications (`rt_next_hop_update`).
    pub(crate) fn rt_next_hop_update(&mut self, t: TableId) {
        const ROUTES_PER_RUN: usize = 256;
        let tab = &mut self.tables[t];
        let Some((mut cursor, is_new)) = tab.nhu.resume() else { return };
        if is_new {
            tab.begin_next_hop_update(self.rt.way_changes);
        }

        let mut changed = 0;
        for _ in 0..NETS_PER_RUN {
            let Some(slot) = self.tables[t].fib.next(&mut cursor) else {
                let tab = &mut self.tables[t];
                tab.nhu.cursor = None;
                tab.finish_watched_update();
                table_trace(
                    tab,
                    D_EVENTS,
                    format_args!("Next hops updated, {} routes changed", tab.nhu.changed),
                );
                self.policy_recheck_done();
                return;
            };
            let count = self.rt_next_hop_update_net(t, slot);
            let nhu = &mut self.tables[t].nhu;
            nhu.changed += count;
            nhu.cursor = Some(cursor);
            self.run_deferred();
            changed += count;
            if changed >= ROUTES_PER_RUN {
                break;
            }
        }
    }

    /// Update all routes of one network and announce the changes together. Returns
    /// the number of changed routes.
    fn rt_next_hop_update_net(&mut self, t: TableId, slot: u32) -> usize {
        let tab = &self.tables[t];
        let Some(net) = tab.fib.slot(slot) else { return 0 };
        // Most routes have other next hops than those which have changed.
        let is_right = |r: &Rte| match r.attrs.own_hostentry(t) {
            _ if r.flags.contains(RteFlags::WATCHED) => false,
            None => true,
            Some(he) => {
                let is_known = !he.has_changed_since(tab.known_ways.0);
                let is_lacking = self.lacks_next_hop(r.sender(self), &r.attrs);
                is_known && is_lacking == r.flags.contains(RteFlags::UNRESOLVED)
            }
        };
        if !tab.is_flow() && net.routes.iter().all(is_right) {
            return 0;
        }
        let (n, before) = (net.addr.clone(), net.routes.clone());
        let mut updates = vec![];
        let mut rewritten = false;
        for (i, old) in before.iter().enumerate() {
            let (attrs, is_lacking) = if old.flags.contains(RteFlags::WATCHED) {
                let (attrs, is_usable) = self.watch_next_hops(t, old);
                // A lost route stays unresolved for diagnostics and limits.
                // Its previous policy decision cannot authorize a new exit.
                let moved = self.tables[t].watched_index_changed(old) || attrs.is_some();
                let blocked = if moved || is_usable && old.flags.contains(RteFlags::UNRESOLVED) {
                    match self.policy_recheck(t, &n, old, attrs.as_ref(), moved, is_usable) {
                        PolicyDecision::Use => false,
                        PolicyDecision::Replay => continue,
                        PolicyDecision::Block => true,
                        PolicyDecision::Rewrite(mut new) => {
                            // Like a new import, this route has no cached group tag.
                            new.pflags = 0;
                            rewritten = true;
                            updates.push((i, old, new));
                            continue;
                        }
                    }
                } else {
                    false
                };
                (attrs, !is_usable || blocked)
            } else {
                let attrs = self.rte_updated_attrs(t, old);
                let is_lacking = self.lacks_next_hop(old.sender(self), attrs.as_ref().unwrap_or(&old.attrs));
                (attrs, is_lacking)
            };
            let mut flags = old.flags;
            flags.set(RteFlags::UNRESOLVED, is_lacking);
            if n.net_type().is_flow() {
                flags.set(RteFlags::FLOW_INVALID, self.rt_flowspec_invalid(t, &n, old));
            }
            if attrs.is_some() || flags != old.flags {
                let new = Rte { flags, attrs: attrs.unwrap_or_else(|| old.attrs.clone()), ..old.clone() };
                updates.push((i, old, new));
            }
        }
        if updates.is_empty() {
            return 0;
        }

        let mut routes = self.take_routes(t, &Ok(slot));
        // There may be very many of them, so the list is passed just once.
        let mut rest = updates.iter().peekable();
        for (i, r) in routes.iter_mut().enumerate() {
            if let Some((_, _, new)) = rest.next_if(|u| u.0 == i) {
                *r = new.clone();
            }
        }
        let mut net_flags = before.first().map_or(0, |r| r.pflags);
        let is_validity_changed = updates.iter().any(|(_, old, new)| old.is_valid() != new.is_valid());
        if is_validity_changed {
            // Invalid routes are behind valid ones.
            let (valid, others): (Vec<Rte>, Vec<Rte>) = routes.iter().cloned().partition(Rte::is_valid);
            routes = valid.into_iter().chain(others).collect();
        }
        let groups = updates.iter().find_map(|(_, old, _)| groups_of(old)).filter(|_| !self.tables[t].sorted);
        if let Some(groups) = groups {
            if let Some(first) = routes.first_mut() {
                // The flags are about valid routes only. Without them, all routes are compared.
                first.set_net_flags(if is_validity_changed || rewritten { 0 } else { net_flags });
            }
            // A policy rewrite can change both group membership and winners
            // while every route stays valid. Compare the whole prefix once.
            let regroup =
                if rewritten { routes.sole().is_none() } else { (groups.is_needed)(&mut routes, None, None) };
            if regroup {
                (groups.select)(&mut routes, None);
            }
            net_flags = routes.first().map_or(0, |r| r.pflags);
        }
        if self.tables[t].sorted {
            self.sort_routes(&n, &mut routes, before.first());
        } else {
            self.elect_best(&n, &mut routes, before.first());
        }
        Self::order_candidates(
            &mut routes,
            self.tables[t].sorted,
            updates.iter().flat_map(|(_, old, new)| [old, new]),
        );
        if let Some(first) = routes.first_mut() {
            first.set_net_flags(net_flags);
        }
        let new_best = routes.first().cloned();
        self.store_routes(t, Ok(slot), &n, routes);

        let old_best = before.first().cloned();
        let is_change_valid = updates.iter().any(|(_, old, new)| old.is_valid() || new.is_valid());
        let count = updates.len();
        for (_, old, new) in &updates {
            let msg = if new.is_unresolved() { "not used [next hop]" } else { "updated" };
            self.rte_trace_in(D_ROUTES, new.sender(self), &n, new, msg);
            self.count_unresolved(&n, Some(new), Some(old));
        }
        if let Some(best) = new_best.as_ref().filter(|r| r.is_valid()) {
            if !old_best.as_ref().is_some_and(|old| best.is_same_version(old)) {
                self.rte_trace_in(D_ROUTES, best.sender(self), &n, best, "updated [best]");
            }
        }
        let (new_best, old_best) = (new_best.as_ref(), old_best.as_ref());
        let last = Change {
            new_best,
            old_best,
            before: is_change_valid.then_some(&before),
            ..Change::default()
        };
        if let [(_, old, new)] = &updates[..] {
            self.rte_announce(t, RaMode::Undef, &n, &Change { new: Some(new), old: Some(old), ..last });
        } else {
            let changes = updates.iter().map(|(_, old, new)| Change {
                new: Some(new),
                old: Some(old),
                ..Change::default()
            });
            self.rte_announce_together(t, &n, changes, last);
        }
        count
    }

    /// Order valid routes, which are before invalid ones, from the best one.
    fn sort_routes(&self, n: &NetAddr, routes: &mut Routes, before: Option<&Rte>) {
        for i in 1..routes.valid().count() {
            let place = self.place_in_sorted(n, routes, 0..i, &routes[i]);
            routes.move_up(i, place);
        }
        if before.is_some_and(|r| r.src.class.rte.retain_best.is_some()) {
            let old = routes.valid().position(|r| r.is_incumbent(before));
            if let Some(i) = old.filter(|&i| i != 0 && routes[i].retain_over(&routes[0])) {
                routes.move_up(i, 0);
            }
        }
    }

    /// Use routes imported by the channel only when their recursive next hop can be reached. A
    /// new choice is applied to routes in the table, too.
    pub fn channel_set_needs_next_hop(&mut self, ch: ChannelId, needs: bool) {
        let c = &mut self.channels[ch];
        let (t, has_routes) = (c.table, c.stats.imp_routes + c.stats.damp_routes > 0);
        if std::mem::replace(&mut c.rt.needs_next_hop, needs) != needs && has_routes {
            self.rt_schedule_nhu(t);
        }
    }
    /// An explicit discard remains usable. The option to allow unresolved
    /// next hops covers recursive lookups, never invalid BGP labels.
    #[inline]
    pub(crate) fn lacks_next_hop(&self, ch: ChannelId, a: &Rta) -> bool {
        a.resolution_failed
            && (a.source == Rts::Bgp && a.hostentry.is_none()
                || self.channels.get(ch).is_some_and(|c| c.rt.needs_next_hop))
    }

    /// Updated attributes after a change of a recursive next hop, if any.
    pub(crate) fn rte_updated_attrs(&mut self, t: TableId, r: &Rte) -> Option<Rc<Rta>> {
        // `rt_next_hop_update_rte`
        let he = r.attrs.own_hostentry(t)?;
        if he.resolved().src.borrow().is_none() && r.attrs.resolution_failed && r.attrs.igp_metric == 0 {
            return None;
        }
        let mut a = (*r.attrs).clone();
        rta_apply_hostentry(&mut a, he, own_labels(&r.attrs));
        let a = self.rta_lookup(Rc::new(a));
        (!Rc::ptr_eq(&a, &r.attrs)).then_some(a)
    }
}

/// Has the way to the next hop another metric than the route, which is updated later?
fn is_outdated(a: &Rta) -> bool {
    a.recursive_hostentry().is_some_and(|he| he.resolved().igp_metric.get() != a.igp_metric)
}
/// The route as it will be. If old metrics decided, two hosts which lead over each other could keep
/// a metric which nothing else has, and change their ways forever.
fn with_present_metric(r: &Rte) -> Cow<'_, Rte> {
    match &r.attrs.hostentry {
        Some(he) if is_outdated(&r.attrs) => {
            let mut present = r.clone();
            present.attrs_mut().igp_metric = he.resolved().igp_metric.get();
            Cow::Owned(present)
        }
        _ => Cow::Borrowed(r),
    }
}

/// Interface which has the address, when the route is one to a network on a link.
fn interface_of(a: &Rta, addr: IpAddr) -> Option<Rc<Iface>> {
    let has_address = |i: &&Rc<Iface>| i.addrs.borrow().iter().any(|b| b.ip == addr);
    direct_hops(a).filter_map(|nh| nh.iface.as_ref()).find(has_address).cloned()
}
/// Next hops to hosts on a link
fn direct_hops(a: &Rta) -> impl Iterator<Item = &Nexthop> {
    a.nh.iter().filter(|nh| a.dest == Rtd::Unicast && nh.gw == IpAddr::NONE)
}

/// Labels of a recursive route which it had before its next hop was resolved.
fn own_labels(a: &Rta) -> &[u32] {
    let Some(nh) = a.nh.first() else { return &[] };
    &nh.labels[nh.labels.len().saturating_sub(nh.labels_orig as usize)..]
}

/// Fill next hop, destination and metric of `a` from the entry, with the given
/// MPLS label stack below labels of the resolving route
/// (`rta_apply_hostentry`).
pub fn rta_apply_hostentry(a: &mut Rta, he: &Rc<HostEntry>, labels: &[u32]) {
    // The labels may be borrowed from a copy of `a`, but not from itself.
    a.hostentry = Some(he.clone());
    let way = he.resolved();
    a.dest = way.dest.get();
    a.igp_metric = way.igp_metric.get();

    let src = way.src.borrow();
    a.resolution_failed = src.as_ref().is_none_or(|src| src.resolution_failed || src.is_discard());
    a.nh = match &*src {
        Some(src) if a.dest == Rtd::Unicast => {
            src.nh.iter().filter_map(|nh| resolved_nexthop(nh, he, labels)).collect()
        }
        _ => Nexthops::new(),
    };
    if a.dest == Rtd::Unicast && a.nh.is_empty() {
        a.dest = Rtd::Unreachable;
        a.resolution_failed = true;
        LABELS_LOG.with_borrow_mut(|l| log_rl!(l, Warn, "No valid nexthop remaining, setting route unreachable"));
    }
    if a.requires_transport {
        he.check_mpls_transport(a);
    }
    if a.dest == Rtd::Unicast {
        // Different gateways of direct next hops became the same one.
        nexthop_sort(&mut a.nh);
    } else if !labels.is_empty() {
        // Keep the label stack for later changes.
        let labels_orig = labels.len() as u8;
        a.nh.push(Nexthop { labels: labels.into(), labels_orig, ..Nexthop::default() });
    }
}

/// Next hop of the resolving route adapted for a recursive one; `None` when it
/// would have too many labels.
fn resolved_nexthop(nh: &Nexthop, he: &HostEntry, labels: &[u32]) -> Option<Nexthop> {
    let count = nh.labels.len() + labels.len();
    if count > MAX_LABEL_STACK {
        let (theirs, own) = (nh.labels.len(), labels.len());
        LABELS_LOG.with_borrow_mut(|l| {
            log_rl!(l, Warn, "Sum of label stack sizes {theirs} + {own} = {count} exceedes allowed maximum ({MAX_LABEL_STACK})")
        });
        return None;
    }
    let mut new = nh.clone();
    new.labels.extend_from_slice(labels);
    new.labels_orig = labels.len() as u8;
    // PHP applies to this endpoint only, never to a further recursive lookup.
    new.implicit_null &= nh.labels.is_empty() && !labels.is_empty();
    if nh.gw == IpAddr::NONE {
        let is_ptp =
            nh.iface.as_ref().is_none_or(|i| !i.has(IfFlags::MULTIACCESS) || i.has(IfFlags::LOOPBACK));
        // The host is on the link itself. A point-to-point link needs no gateway.
        new.gw = if is_ptp { IpAddr::NONE } else { he.link };
    }
    Some(new)
}
