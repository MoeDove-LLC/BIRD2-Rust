//! Recursive next hops: resolution of their addresses and update of dependent
//! routes (`nest/rt-table.c`).

use crate::attrs::{nexthop_sort, Nexthop, Nexthops, Rta, Rtd, Rts, EA_GEN_IGP_METRIC, IGP_METRIC_UNKNOWN};
use crate::fib::FibCursor;
use crate::iface::IfFlags;
use crate::proto::{D_EVENTS, D_ROUTES};
use crate::table::{
    is_in_group, log_limited, table_trace, Change, RaMode, Routes, Rte, TableId, NETS_PER_RUN,
};
use crate::trie::Trie;
use crate::log::RateLimit;
use crate::{log_rl, Core};
use bird_lib::{IpAddr, NetAddr};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

/// Maximum depth of a label stack (`MPLS_MAX_LABEL_STACK`).
const MAX_LABELS: usize = 8;

thread_local! {
    /// Labels come from neighbors, and the messages are repeated for each route after every change
    /// of the way to its next hop.
    static LABELS_LOG: RefCell<RateLimit> = const { RefCell::new(RateLimit::log_default()) };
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
    /// Table used for resolution.
    pub owner: TableId,
    /// Attributes of the route used for resolution.
    pub src: RefCell<Option<Rc<Rta>>>,
    pub dest: Cell<Rtd>,
    /// All next hops of `src` have a gateway.
    pub nexthop_linkable: Cell<bool>,
    pub igp_metric: Cell<u32>,
}

/// Address, link-local address and the dependent table.
type HostKey = (IpAddr, IpAddr, TableId);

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
    /// Some address is refused because of a recursive route, which may go away while the best
    /// route to the same network stays.
    has_refused: bool,
    /// See [`Walk::rounds`](crate::table::Walk::rounds).
    rounds: u32,
}

/// So many addresses are kept without a search for those which nobody uses.
const FEW_HOSTS: usize = 1024;
/// Longer chains of routes, each of which is the way to the next hop of another one, make no sense.
const MAX_ROUNDS: u32 = 32;

impl HostCache {
    /// A neighbor may announce ever new next hops while the table which resolves them does
    /// not change, so it is not enough to clean the cache after its changes. Doing so
    /// whenever the number of entries has doubled costs little for each of them.
    fn is_crowded(&self) -> bool {
        self.entries.len() >= (2 * self.kept).max(FEW_HOSTS)
    }
    /// Is the entry held by somebody else than by this object?
    fn is_entry_used(he: &Rc<HostEntry>) -> bool {
        Rc::strong_count(he) > 2
    }
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
    pub(crate) fn is_used(&self) -> bool {
        self.entries.iter().any(Self::is_entry_used)
    }
    fn drop_unused(&mut self) {
        let index = &mut self.index;
        self.entries.retain(|he| {
            let is_used = Self::is_entry_used(he);
            if !is_used {
                index.remove(&(he.addr, he.link, he.dep));
            }
            is_used
        });
        self.kept = self.entries.len();
        if crate::is_sparse(self.index.len(), self.index.capacity()) {
            self.index.shrink_to_fit();
            self.entries.shrink_to_fit();
        }
    }
}

/// How a host is reached.
struct Resolution {
    /// Length of the matching prefix. Routes to longer prefixes may change the
    /// result.
    pxlen: u8,
    src: Option<Rc<Rta>>,
    linkable: bool,
    igp_metric: u32,
    /// A recursive route is in the way.
    is_refused: bool,
}
impl Resolution {
    fn unreachable(pxlen: u8) -> Resolution {
        Resolution { pxlen, src: None, linkable: false, igp_metric: 0, is_refused: false }
    }
}

impl Core {
    /// Entry for a next hop `a` of routes in the table `dep`, resolved through
    /// the table `tab` (`rt_get_hostentry`); the link-local address `ll` may be
    /// `NONE`.
    pub fn rt_get_hostentry(&mut self, tab: TableId, a: IpAddr, ll: IpAddr, dep: TableId) -> Rc<HostEntry> {
        let link = if ll == IpAddr::NONE { a } else { ll };
        let known = self.tables[tab].hostcache.as_ref().and_then(|hc| hc.index.get(&(a, link, dep)));
        if let Some(he) = known {
            return he.clone();
        }
        // The way to the address may be one of routes which wait for others.
        self.rte_updates_done();
        let mut hc = self.tables[tab].hostcache.take().unwrap_or_default();
        let he = match hc.index.get(&(a, link, dep)) {
            Some(he) => he.clone(),
            None => {
                let he = Rc::new(HostEntry {
                    addr: a,
                    link,
                    dep,
                    owner: tab,
                    src: RefCell::new(None),
                    dest: Cell::new(Rtd::Unreachable),
                    nexthop_linkable: Cell::new(false),
                    igp_metric: Cell::new(0),
                });
                hc.index.insert((a, link, dep), he.clone());
                hc.entries.push(he.clone());
                self.rt_update_hostentry(&mut hc.trie, &mut hc.has_refused, &he);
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

    /// Routes to a network have changed: the best one, or another one, which matters when its
    /// previous version was in the way of some address.
    pub(crate) fn rt_notify_hostcache(&mut self, t: TableId, n: &NetAddr, is_best: bool, old: Option<&Rte>) {
        let (tab, rounds) = (&mut self.tables[t], self.rt.rounds);
        let is_scheduled = tab.hcu_scheduled;
        let Some(hc) = tab.hostcache.as_deref_mut().filter(|hc| !is_scheduled || hc.rounds > rounds) else {
            return;
        };
        let is_recursive = || old.is_some_and(|r| r.attrs.hostentry.is_some());
        if !(is_best || hc.has_refused && is_recursive()) || !hc.trie.match_net(n) {
            return;
        }
        // Copies of routes from pipes may be the ways to next hops of each other. Then the routes
        // could change for ever.
        if rounds > MAX_ROUNDS {
            log_limited!(
                self,
                hostcache_log,
                log_warn,
                "Next hops depend on each other through routes for {n}"
            );
            return;
        }
        hc.rounds = rounds;
        self.schedule_hostcache_update(t);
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
        let Some(mut hc) = self.tables[tab].hostcache.take() else { return };
        (hc.trie, hc.has_refused) = (Trie::new(), false);
        hc.drop_unused();
        self.rt.rounds = std::mem::take(&mut hc.rounds) + 1;
        for he in &hc.entries {
            if self.rt_update_hostentry(&mut hc.trie, &mut hc.has_refused, he) {
                self.rt_schedule_nhu(he.dep);
            }
        }
        self.rt.rounds = 0;
        self.tables[tab].hostcache = Some(hc);
    }

    /// Resolve the address again; tells whether the result has changed.
    fn rt_update_hostentry(&mut self, trie: &mut Trie, has_refused: &mut bool, he: &HostEntry) -> bool {
        let host = NetAddr::host(he.addr);
        let r = self.resolve_host(he.owner, he.addr, &host);
        trie.add_prefix(&host, r.pxlen, host.pxlen());
        *has_refused |= r.is_refused;

        he.dest.set(r.src.as_ref().map_or(Rtd::Unreachable, |a| a.dest));
        he.nexthop_linkable.set(r.linkable);
        he.igp_metric.set(r.igp_metric);
        let old = he.src.replace(r.src);
        !match (&old, &*he.src.borrow()) {
            (Some(old), Some(new)) => Rc::ptr_eq(old, new),
            (old, new) => old.is_none() && new.is_none(),
        }
    }

    fn resolve_host(&mut self, t: TableId, addr: IpAddr, host: &NetAddr) -> Resolution {
        let Some(net) = self.tables[t].route(host) else { return Resolution::unreachable(0) };
        let Some(best) = net.best() else { return Resolution::unreachable(0) };
        let a = &best.attrs;

        // A recursive route should not depend on another one. Those with the same
        // preference could become the best ones.
        if net.valid().any(|r| r.attrs.pref >= a.pref && r.attrs.hostentry.is_some()) {
            let n = net.addr.clone();
            log_limited!(
                self,
                hostcache_log,
                log_warn,
                "Next hop address {addr} resolvable through recursive route for {n}"
            );
            return Resolution { is_refused: true, ..Resolution::unreachable(0) };
        }

        let pxlen = net.addr.pxlen();
        let direct = || a.nh.iter().filter(|nh| a.dest == Rtd::Unicast && nh.gw == IpAddr::NONE);
        let is_local =
            |nh: &&Nexthop| nh.iface.as_ref().is_some_and(|i| i.addrs.borrow().iter().any(|b| b.ip == addr));
        if let Some(i) = direct().find(is_local).and_then(|nh| nh.iface.clone()) {
            let name = &i.name;
            log_limited!(
                self,
                hostcache_log,
                log_warn,
                "Next hop address {addr} is a local address of iface {name}"
            );
            return Resolution::unreachable(pxlen);
        }
        Resolution {
            pxlen,
            src: Some(a.clone()),
            linkable: direct().next().is_none(),
            igp_metric: self.rt_get_igp_metric(&net.addr, best),
            is_refused: false,
        }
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
        let rounds = tab.nhu.rounds;
        if let Some(trie) = tab.flowspec_trie.as_mut().filter(|_| is_new) {
            // Repeated validation of all routes fills it again.
            *trie = Trie::new();
        }

        let mut changed = 0;
        for _ in 0..NETS_PER_RUN {
            let Some(slot) = self.tables[t].fib.next(&mut cursor) else {
                let tab = &mut self.tables[t];
                tab.nhu.cursor = None;
                table_trace(
                    tab,
                    D_EVENTS,
                    format_args!("Next hops updated, {} routes changed", tab.nhu.changed),
                );
                return;
            };
            self.rt.rounds = rounds;
            let count = self.rt_next_hop_update_net(t, slot);
            let nhu = &mut self.tables[t].nhu;
            nhu.changed += count;
            nhu.cursor = Some(cursor);
            self.run_deferred();
            self.rt.rounds = 0;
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
        if !tab.is_flow() && net.routes.iter().all(|r| r.attrs.hostentry.is_none()) {
            return 0;
        }
        let (n, before) = (net.addr.clone(), net.routes.clone());
        let mut updates = vec![];
        for (i, old) in before.iter().enumerate() {
            if let Some(attrs) = self.rte_updated_attrs(t, &n, old) {
                updates.push((i, old, Rte { attrs, ..old.clone() }));
            }
        }
        if updates.is_empty() {
            return 0;
        }

        let mut routes = self.take_routes(t, &Ok(slot));
        if updates.iter().any(|(_, old, new)| is_in_group(old) || is_in_group(new)) {
            for (i, _, new) in &updates {
                // The hook may have changed marks of all routes since the list of updates was made.
                let old = std::mem::replace(&mut routes[*i], new.clone());
                self.rte_recalculate_hook(&mut routes, Some(*i), Some(&old).filter(|r| r.is_valid()), None);
            }
        } else {
            // There may be very many of them, so the list is passed just once.
            let mut rest = updates.iter().peekable();
            for (i, r) in routes.iter_mut().enumerate() {
                if let Some((_, _, new)) = rest.next_if(|u| u.0 == i) {
                    *r = new.clone();
                }
            }
        }
        if self.tables[t].sorted {
            self.sort_routes(&n, &mut routes);
        } else {
            self.elect_best(&n, &mut routes);
        }
        let new_best = routes.first().cloned();
        self.store_routes(t, Ok(slot), &n, routes);

        let old_best = before.first().cloned();
        let is_change_valid = updates.iter().any(|(_, _, r)| r.is_valid());
        let count = updates.len();
        for (_, _, new) in &updates {
            self.rte_trace_in(D_ROUTES, new.sender(self), &n, new, "updated");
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
    fn sort_routes(&self, n: &NetAddr, routes: &mut Routes) {
        for i in 1..routes.valid().count() {
            let place = self.place_in_sorted(n, routes, 0..i, &routes[i]);
            routes.move_up(i, place);
        }
    }
    /// The same for a whole table which was not a sorted one before. Nobody is told about that.
    pub(crate) fn rt_sort(&mut self, t: TableId) {
        let mut cursor = FibCursor::default();
        while let Some(slot) = self.tables[t].fib.next(&mut cursor) {
            let net = self.tables[t].fib.slot(slot).filter(|net| net.routes.len() > 1);
            let Some(n) = net.map(|net| net.addr.clone()) else { continue };
            let mut routes = self.take_routes(t, &Ok(slot));
            self.sort_routes(&n, &mut routes);
            self.store_routes(t, Ok(slot), &n, routes);
        }
    }

    /// Attributes of a route in the table `t` after a change of what it depends
    /// on: of its next hop or of routes used for its validation. `None` when they
    /// are the same as before.
    pub(crate) fn rte_updated_attrs(&mut self, t: TableId, n: &NetAddr, r: &Rte) -> Option<Rc<Rta>> {
        if n.net_type().is_flow() {
            return self.rt_flowspec_update_rte(t, n, r);
        }
        // `rt_next_hop_update_rte`
        let he = r.attrs.hostentry.as_ref()?;
        // It does not matter why the host is unreachable. The metric may differ, but
        // it has no meaning.
        if he.src.borrow().is_none() && r.attrs.dest == Rtd::Unreachable {
            return None;
        }
        let mut a = (*r.attrs).clone();
        rta_apply_hostentry(&mut a, he, own_labels(&r.attrs));
        let a = self.rta_lookup(Rc::new(a));
        (!Rc::ptr_eq(&a, &r.attrs)).then_some(a)
    }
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
    a.dest = he.dest.get();
    a.igp_metric = he.igp_metric.get();

    let src = he.src.borrow();
    a.nh = match &*src {
        Some(src) if a.dest == Rtd::Unicast => {
            src.nh.iter().filter_map(|nh| resolved_nexthop(nh, he, labels)).collect()
        }
        _ => Nexthops::new(),
    };
    if a.dest == Rtd::Unicast && a.nh.is_empty() {
        a.dest = Rtd::Unreachable;
        LABELS_LOG.with_borrow_mut(|l| log_rl!(l, Warn, "No valid nexthop remaining, setting route unreachable"));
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
    if count > MAX_LABELS {
        let (theirs, own) = (nh.labels.len(), labels.len());
        LABELS_LOG.with_borrow_mut(|l| {
            log_rl!(l, Warn, "Sum of label stack sizes {theirs} + {own} = {count} exceedes allowed maximum ({MAX_LABELS})")
        });
        return None;
    }
    let mut new = nh.clone();
    new.labels.extend_from_slice(labels);
    new.labels_orig = labels.len() as u8;
    if nh.gw == IpAddr::NONE {
        let is_ptp =
            nh.iface.as_ref().is_none_or(|i| !i.has(IfFlags::MULTIACCESS) || i.has(IfFlags::LOOPBACK));
        // The host is on the link itself. A point-to-point link needs no gateway.
        new.gw = if is_ptp { IpAddr::NONE } else { he.link };
    }
    Some(new)
}
