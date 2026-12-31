//! Recursive next hops: resolution of their addresses and update of dependent
//! routes (`nest/rt-table.c`).

use crate::channel::ChannelId;
use crate::attrs::{nexthop_sort, Nexthop, Nexthops, Rta, Rtd, Rts, EA_GEN_IGP_METRIC, IGP_METRIC_UNKNOWN};
use crate::iface::IfFlags;
use crate::proto::{rte_better, D_EVENTS, D_ROUTES};
use crate::table::{
    groups_of, log_limited, table_trace, Change, Net, RaMode, Routes, Rte, RteFlags, Table, TableId,
    NETS_PER_RUN,
};
use crate::trie::Trie;
use crate::log::RateLimit;
use crate::{log_rl, Core};
use bird_lib::{IpAddr, NetAddr, MAX_LABEL_STACK};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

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

impl HostEntry {
    /// Is there a way to this host which does not lead over the other one? Pipes pass recursive
    /// routes with their entries on, so the way is followed from one entry to another.
    fn is_reached_without(&self, host: &HostEntry) -> bool {
        /// Longer chains make no sense, and a neighbor could make very long ones.
        const MAX_DEPTH: usize = 32;
        let next = |a: &Rta| a.hostentry.as_ref().map(|he| (he.addr, he.owner, he.src.borrow().clone()));
        let mut entry = (self.addr, self.owner, self.src.borrow().clone());
        for _ in 0..MAX_DEPTH {
            let (addr, owner, Some(way)) = entry else { return false };
            if (addr, owner) == (host.addr, host.owner) || way.dest == Rtd::Unreachable {
                return false;
            }
            let Some(e) = next(&way) else { return true };
            entry = e;
        }
        false
    }
}
impl Rta {
    /// The entry which decides about the next hop of a route in the table. A copy which has
    /// come from another table through a pipe has the entry too, but it changes with the
    /// original.
    pub(crate) fn own_hostentry(&self, t: TableId) -> Option<&Rc<HostEntry>> {
        self.hostentry.as_ref().filter(|he| he.dep == t)
    }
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
    /// Some routes were left out as they depend on what they should resolve.
    has_loops: bool,
}

/// So many addresses are kept without a search for those which nobody uses.
const FEW_HOSTS: usize = 1024;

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
    /// Some route was left out, as it depends on the result.
    has_loop: bool,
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
                self.rt_update_hostentry(&mut hc.trie, &mut hc.has_loops, &he);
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

    /// Routes to a network have changed: the best or a recursive one, or others, which matter only when
    /// some of them were left out.
    pub(crate) fn rt_notify_hostcache(&mut self, t: TableId, n: &NetAddr, is_important: bool) {
        let tab = &self.tables[t];
        let matters = |hc: &HostCache| (is_important || hc.has_loops) && hc.trie.match_net(n);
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
        let Some(mut hc) = self.tables[tab].hostcache.take() else { return };
        (hc.trie, hc.has_loops) = (Trie::new(), false);
        hc.drop_unused();
        let mut is_changed = false;
        for he in &hc.entries {
            if self.rt_update_hostentry(&mut hc.trie, &mut hc.has_loops, he) {
                self.rt_schedule_nhu(he.dep);
                is_changed = true;
            }
        }
        self.tables[tab].hostcache = Some(hc);
        if is_changed {
            // A route left out, here or in another table, may not depend on what has changed any more.
            let has_loops = |t: &Table| t.hostcache.as_ref().is_some_and(|hc| hc.has_loops);
            let concerned = self.tables.iter().filter(|(_, t)| has_loops(t)).map(|(id, _)| id);
            for t in concerned.collect::<Vec<_>>() {
                self.schedule_hostcache_update(t);
            }
        }
    }

    /// Resolve the address again; tells whether the result has changed.
    fn rt_update_hostentry(&mut self, trie: &mut Trie, has_loops: &mut bool, he: &HostEntry) -> bool {
        let host = NetAddr::host(he.addr);
        let r = self.resolve_host(he, &host);
        trie.add_prefix(&host, r.pxlen, host.pxlen());
        *has_loops |= r.has_loop;

        he.dest.set(r.src.as_ref().map_or(Rtd::Unreachable, |a| a.dest));
        he.nexthop_linkable.set(r.linkable);
        he.igp_metric.set(r.igp_metric);
        let old = he.src.replace(r.src);
        !match (&old, &*he.src.borrow()) {
            (Some(old), Some(new)) => Rc::ptr_eq(old, new),
            (old, new) => old.is_none() && new.is_none(),
        }
    }

    /// Find the longest match with a resolvable route which does not depend on the way to the
    /// host itself, RFC 4271 9.1.2.1.
    fn resolve_host(&mut self, he: &HostEntry, host: &NetAddr) -> Resolution {
        let t = he.owner;
        // A copy of a route from another table is not a way when it leads to its own next hop, or
        // when it has none. The copy changes later than the entry, so both have to be reachable.
        let is_reached =
            |r: &Rte, x: &HostEntry| r.attrs.dest != Rtd::Unreachable && x.is_reached_without(he);
        let is_way = |r: &&Rte| r.attrs.hostentry.as_ref().is_none_or(|x| x.dep == t || is_reached(r, x));
        // An unresolved route of this table is in the way as if it was used. Otherwise it would
        // come and go when it leads to its own next hop: RFC 4271 9.1.2 excludes a route which
        // would be unresolvable if it was installed.
        let is_recursive = |r: &&Rte| r.attrs.own_hostentry(t).is_some();
        let is_waiting = |r: &&Rte| r.is_unresolved() && is_recursive(r);
        // The longest match among networks whose routes were left out
        let mut looped = None;
        let found = self.tables[t].longest_match(host, |net| {
            let best = if net.valid().all(|r| is_way(&r)) {
                net.best()
            } else {
                looped.get_or_insert(&net.addr);
                let better = |a, b| if rte_better(self, &net.addr, b, Some(a)) { b } else { a };
                net.valid().filter(is_way).reduce(better)
            };
            Some((net, best.or_else(|| net.routes.iter().find(is_waiting))?))
        });
        let has_loop = looped.is_some();
        let unreachable = |pxlen| Resolution { pxlen, src: None, linkable: false, igp_metric: 0, has_loop };
        // Another recursive route in this table is not followed. Those with the same
        // preference could become the best ones.
        let has_recursive = |net: &Net, best: &Rte| {
            let mut used = net.routes.iter().filter(|r| r.is_valid() || r.is_unresolved());
            used.any(|r| r.attrs.pref >= best.attrs.pref && is_recursive(&r))
        };
        let recursive = match found {
            Some((net, best)) if has_recursive(net, best) => Some(&net.addr),
            Some(_) => None,
            None => looped,
        };
        let addr = he.addr;
        let Some((net, best)) = found.filter(|_| recursive.is_none()) else {
            if let Some(n) = recursive.cloned() {
                log_limited!(
                    self,
                    hostcache_log,
                    log_warn,
                    "Next hop address {addr} resolvable through recursive route for {n}"
                );
            }
            return unreachable(0);
        };

        let (a, pxlen) = (&best.attrs, net.addr.pxlen());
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
            return unreachable(pxlen);
        }
        Resolution {
            pxlen,
            src: Some(a.clone()),
            linkable: direct().next().is_none(),
            igp_metric: self.rt_get_igp_metric(&net.addr, best),
            has_loop,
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
        if is_new {
            tab.begin_next_hop_update();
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
        let is_fixed = |r: &Rte| r.attrs.own_hostentry(t).is_none() && !r.flags.contains(RteFlags::WATCHED);
        if !tab.is_flow() && net.routes.iter().all(is_fixed) {
            return 0;
        }
        let (n, before) = (net.addr.clone(), net.routes.clone());
        let mut updates = vec![];
        for (i, old) in before.iter().enumerate() {
            let (attrs, is_lacking) = if old.flags.contains(RteFlags::WATCHED) {
                let (attrs, is_usable) = self.watch_next_hops(t, old);
                (attrs, !is_usable)
            } else {
                let attrs = self.rte_updated_attrs(t, &n, old);
                let is_lacking = self.lacks_next_hop(old.sender(self), attrs.as_ref().unwrap_or(&old.attrs));
                (attrs, is_lacking)
            };
            if attrs.is_some() || is_lacking != old.flags.contains(RteFlags::UNRESOLVED) {
                let mut new = Rte { attrs: attrs.unwrap_or_else(|| old.attrs.clone()), ..old.clone() };
                new.flags.set(RteFlags::UNRESOLVED, is_lacking);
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
                first.set_net_flags(if is_validity_changed { 0 } else { net_flags });
            }
            if (groups.is_needed)(&mut routes, None, None) {
                (groups.select)(&mut routes, None);
            }
            net_flags = routes.first().map_or(0, |r| r.pflags);
        }
        if self.tables[t].sorted {
            self.sort_routes(&n, &mut routes);
        } else {
            self.elect_best(&n, &mut routes);
        }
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
    fn sort_routes(&self, n: &NetAddr, routes: &mut Routes) {
        for i in 1..routes.valid().count() {
            let place = self.place_in_sorted(n, routes, 0..i, &routes[i]);
            routes.move_up(i, place);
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
    /// A route with a recursive next hop which cannot be reached must not be used. Another
    /// destination, such as `blackhole`, is a purpose, but `unreachable` is not one: this
    /// is also the way to unused parts of an aggregated network.
    #[inline]
    pub(crate) fn lacks_next_hop(&self, ch: ChannelId, a: &Rta) -> bool {
        a.dest == Rtd::Unreachable
            && a.hostentry.is_some()
            && self.channels.get(ch).is_some_and(|c| c.rt.needs_next_hop)
    }

    /// Attributes of a route in the table `t` after a change of what it depends
    /// on: of its next hop or of routes used for its validation. `None` when they
    /// are the same as before.
    pub(crate) fn rte_updated_attrs(&mut self, t: TableId, n: &NetAddr, r: &Rte) -> Option<Rc<Rta>> {
        if n.net_type().is_flow() {
            return self.rt_flowspec_update_rte(t, n, r);
        }
        // `rt_next_hop_update_rte`
        let he = r.attrs.own_hostentry(t)?;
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
    if nh.gw == IpAddr::NONE {
        let is_ptp =
            nh.iface.as_ref().is_none_or(|i| !i.has(IfFlags::MULTIACCESS) || i.has(IfFlags::LOOPBACK));
        // The host is on the link itself. A point-to-point link needs no gateway.
        new.gw = if is_ptp { IpAddr::NONE } else { he.link };
    }
    Some(new)
}
