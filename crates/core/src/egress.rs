//! One local label for each egress router: `gateway indirect`.
//!
//! Many routes lead to the same router, so a new path to it means one request to the kernel for each of
//! them. With this option they get a label of this router instead, and just one route for this label
//! knows the path:
//!
//! ```text
//! route:        198.51.100.0/24  labels 100007/300  dev lo
//! label route:  100007 -> 16009 via 10.0.1.2 dev eth1
//! ```
//!
//! The kernel sends packets through `lo` to the label route. This works for paths of all protocols and for
//! plain routes of an IGP.
//!
//! In front of the usual entries for an address ([`crate::hostcache`]) there is one more. It has a way
//! when they have one and when there is a label. That way never changes, except for its metric, which
//! BGP needs for its choice. Without a label, the usual entries are used. The label route is an ordinary
//! recursive route in the MPLS table, so its next hops are found by the same rules.
//!
//! Protocol `indirect` gives its MPLS channel for that. When it ends, routes get their usual next hops
//! before the label routes are removed, see [`Core::egress_close`].

use crate::attrs::{Nexthop, Nexthops, Rta, Rtd, Rts};
use crate::channel::ChannelId;
use crate::hostcache::{rta_apply_hostentry, HostCache, HostEntry, Via};
use crate::iface::{IfFlags, Iface};
use crate::mpls::{RangeId, MPLS_MAX_LABEL};
use crate::proto::{ProtoClassId, ProtoId};
use crate::rtshow::has_sync_error;
use crate::table::{Rte, Table, TableId};
use crate::{log_info, log_warn, Core};
use bird_lib::bits::Bmap;
use bird_lib::{Btime, IpAddr, NetAddr, Scope};
use smallvec::SmallVec;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// A returned label gets another meaning after this time. All routes with the old one are gone from the
/// kernel then.
const REST: Btime = Btime::secs(30);
/// So many times in succession has [`Core::egress_tend`] to miss a label route in the kernel until it is
/// not used. The kernel may refuse one for a moment when a link fails.
const MAX_MISSED: u8 = 2;

#[derive(Default)]
pub struct Egresses {
    server: Option<Server>,
    /// Entries in front of the usual ones, for each table with routes
    hosts: HostCache,
    routers: HashMap<Router, Egress>,
    /// Labels of all routers
    labels: Bmap,
    /// Some routers have lost their last entry, or got another label.
    has_unused: bool,
    /// Labels which the kernel does not accept any more, whose routers have others. Some routes may still have them.
    former: Vec<(u32, Router)>,
    /// Tables of the routers of a protocol which goes down
    locked: Vec<TableId>,
}

/// Protocol `indirect`
struct Server {
    pid: ProtoId,
    ch: ChannelId,
    /// MPLS table
    table: TableId,
    range: RangeId,
    /// Labels which may belong to the range now
    bounds: std::ops::Range<u32>,
    loopback: Rc<Iface>,
    mtu: u32,
    state: State,
    /// There was no label for some router. Nobody asks for others until the next [`Core::egress_tend`].
    is_short: bool,
    /// The log says so.
    is_short_logged: bool,
    /// Names of interfaces which were reported as too narrow
    narrow: HashSet<String>,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Open,
    /// Labels cannot be used now, but stay as they are.
    Suspended,
    /// The protocol is down, and its label routes wait until nobody uses them.
    Leaving,
}

/// An egress router, and where its address is looked for
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct Router {
    addr: IpAddr,
    link: IpAddr,
    tables: SmallVec<[TableId; 2]>,
}
impl Router {
    /// `next` is the first of the usual entries.
    fn of(next: &HostEntry) -> Router {
        Router { addr: next.addr, link: next.link, tables: next.via().tables }
    }
    fn of_host(he: &HostEntry) -> Option<Router> {
        he.next.as_deref().map(Router::of)
    }
}

struct Egress {
    label: u32,
    /// Attributes of the way of all routes: the interface `lo` and the label
    way: Rc<Rta>,
    /// The label route was missing in the kernel so many times.
    missed: u8,
}
impl Egress {
    fn is_usable(&self) -> bool {
        self.missed < MAX_MISSED
    }
}

/// An egress router for commands
pub struct EgressView {
    pub addr: IpAddr,
    pub tables: Vec<TableId>,
    /// There is none without a way to the router or without a free label.
    pub label: Option<u32>,
    /// Routes do not use the label, as its route is not in the kernel.
    pub is_missing: bool,
    /// Entries of routes, one for each table with routes
    pub hosts: Vec<Rc<HostEntry>>,
}

impl Egresses {
    pub(crate) fn hosts(&self) -> &HostCache {
        &self.hosts
    }
    fn is_leaving(&self) -> bool {
        self.server.as_ref().is_some_and(|s| s.state == State::Leaving)
    }
    fn has_unneeded(&self) -> bool {
        self.has_unused || self.is_leaving()
    }
    fn server_of(&mut self, pid: ProtoId) -> Option<&mut Server> {
        self.server.as_mut().filter(|s| s.pid == pid)
    }
}

/// For protocol `indirect`
impl Core {
    /// Give labels from a range of the MPLS channel to egress routers. The MTU is for routes to them. To be
    /// repeated when something of that changes. `false` while another protocol does it.
    pub fn egress_open(&mut self, pid: ProtoId, ch: ChannelId, range: RangeId, mtu: u32) -> bool {
        let is_free = self.egress.server.as_ref().is_none_or(|s| s.pid == pid && s.state != State::Leaving);
        let Some(loopback) = self.egress_loopback().filter(|_| is_free) else { return false };
        let c = &self.channels[ch];
        let domain = c.mpls.map(|m| m.domain);
        let bounds = domain.and_then(|d| self.mpls_domains[d].range(range)).map_or(0..0, |r| r.lo..r.hi);
        self.egress.server = Some(Server {
            pid,
            ch,
            table: c.table,
            range,
            bounds,
            loopback,
            mtu,
            state: State::Open,
            is_short: false,
            is_short_logged: false,
            narrow: HashSet::new(),
        });
        self.egress_update();
        true
    }
    /// The interface through which packets come back, when it can be used
    pub fn egress_loopback(&self) -> Option<Rc<Iface>> {
        let is_usable = |i: &Rc<Iface>| i.has(IfFlags::LOOPBACK) && i.has(IfFlags::ADMIN_UP);
        self.if_find_by_name("lo").filter(is_usable)
    }
    /// Routes get their usual next hops until [`Core::egress_open`]. Labels stay with their routers.
    pub fn egress_suspend(&mut self, pid: ProtoId) {
        if let Some(s) = self.egress.server_of(pid).filter(|s| s.state == State::Open) {
            s.state = State::Suspended;
            self.egress_update();
        }
    }
    /// The protocol goes down. Routes are changed one after another, and until all of them have their
    /// usual next hops, packets need the label routes. The channel is not flushed before that.
    pub fn egress_close(&mut self, pid: ProtoId) {
        let Some(s) = self.egress.server_of(pid) else { return };
        s.state = State::Leaving;
        self.egress_update();
        // At the end of the daemon, protocol `kernel` removes everything by itself.
        if self.is_ending() {
            self.egress_left();
        } else {
            self.egress_settle();
        }
    }
    /// Announce all label routes again. Another filter of the channel may refuse some of them.
    pub fn egress_announce(&mut self, pid: ProtoId) {
        if let Some(s) = self.egress.server_of(pid) {
            s.is_short = false;
        }
        for (label, host) in self.egress_labelled() {
            self.egress_import(label, Some(&host));
        }
        self.egress_look(pid, false);
    }
    /// The kernel accepts fewer or more labels now. Routers whose label it does not accept any more get another one at once, or
    /// their routes get usual next hops. Others for which there was no label may get one.
    pub fn egress_limit_changed(&mut self, pid: ProtoId) {
        if let Some(s) = self.egress.server_of(pid).filter(|s| s.state == State::Open) {
            s.is_short = false;
            self.egress_update();
            self.egress_settle();
        }
    }
    /// To be called every few seconds: forget routers without routes, look whether label routes are in the
    /// kernel, and try to get labels again.
    pub fn egress_tend(&mut self, pid: ProtoId) {
        self.egress_clean();
        self.egress_settle();
        let Some(s) = self.egress.server_of(pid).filter(|s| s.state == State::Open) else { return };
        s.is_short = false;
        self.egress_look(pid, true);
    }
    /// Look which label routes are missing, and whether packets fit into links. Without `in_kernel`, just those
    /// routes count which are not even in the table, as the kernel cannot have the others yet.
    fn egress_look(&mut self, pid: ProtoId, in_kernel: bool) {
        let Some(table) = self.egress.server_of(pid).map(|s| s.table) else { return };
        let name = self.protos[pid].name.clone();
        let (mut lost, mut found) = (vec![], vec![]);
        for (label, host) in self.egress_labelled() {
            self.egress_check_mtu(&name, &host);
            let missed = match self.egress_route(table, label) {
                // Nobody waits for the end of a refusal by a filter.
                None => MAX_MISSED,
                // A route without a way has nothing to do in the kernel.
                Some(r) if !in_kernel || !r.attrs.is_reachable() => continue,
                Some(r) => u8::from(self.egress_is_missing(table, r)),
            };
            let Some(e) = self.egress.routers.get_mut(&Router::of(&host)) else { continue };
            let was_usable = e.is_usable();
            e.missed = if missed > 0 { e.missed.saturating_add(missed) } else { 0 };
            match (was_usable, e.is_usable()) {
                (true, false) => lost.push((label, host.addr)),
                (false, true) => found.push((label, host.addr)),
                _ => {}
            }
        }
        // They have the same reason most of the time.
        let others = |list: &[_]| {
            if list.len() > 1 {
                format!(" and {} others", list.len() - 1)
            } else {
                String::new()
            }
        };
        if let Some((label, a)) = lost.first() {
            let more = others(&lost);
            log_warn!("{name}: Route of label {label} for {a}{more} is not in the kernel, its routes have usual next hops");
        }
        if let Some((label, a)) = found.first() {
            log_info!("{name}: Route of label {label} for {a}{} is in the kernel", others(&found));
        }
        self.egress_update();
    }
    /// The channel of the protocol is flushed, so no label route needs a table any more.
    pub fn egress_cleanup(&mut self) {
        for t in std::mem::take(&mut self.egress.locked) {
            self.rt_unlock_table(t);
        }
    }

    /// The protocol whose labels are used, also while it goes down
    pub fn egress_proto(&self) -> Option<ProtoId> {
        self.egress.server.as_ref().map(|s| s.pid)
    }
    /// The address to which the label belongs, and where it is looked for
    pub fn egress_of_label(&self, label: u32) -> Option<(IpAddr, Via)> {
        let r = self.egress_route(self.egress.server.as_ref()?.table, label)?;
        r.attrs.hostentry.as_ref().map(|he| (he.addr, he.via()))
    }
    /// All egress routers, also those without a label, by their addresses
    pub fn egress_routers(&self) -> Vec<EgressView> {
        let mut views: HashMap<Router, EgressView> = HashMap::new();
        for he in self.egress.hosts.iter() {
            let Some(router) = Router::of_host(he) else { continue };
            let egress = self.egress.routers.get(&router);
            let view = views.entry(router).or_insert_with_key(|router| EgressView {
                addr: router.addr,
                tables: router.tables.to_vec(),
                label: egress.map(|e| e.label),
                is_missing: egress.is_some_and(|e| !e.is_usable()),
                hosts: vec![],
            });
            view.hosts.push(he.clone());
        }
        let mut views: Vec<_> = views.into_values().collect();
        views.sort_by_key(|v| (v.addr, v.label));
        views
    }
}

/// For protocol `kernel`
impl Core {
    /// Can routes have labels of egress routers now?
    #[inline]
    pub fn egress_is_used(&self) -> bool {
        self.egress.server.is_some()
    }
    /// Does the next hop lead to the label route of an egress router?
    pub fn egress_leads_to(&self, nh: &Nexthop) -> bool {
        let is_loopback =
            |i: &Rc<Iface>| self.egress.server.as_ref().is_some_and(|s| Rc::ptr_eq(&s.loopback, i));
        nh.gw.is_zero()
            && nh.iface.as_ref().is_some_and(is_loopback)
            && nh.labels.first().is_some_and(|l| self.egress.labels.test(*l))
    }
    /// The largest packet, with its labels, for routes to egress routers
    pub fn egress_mtu(&self) -> Option<u32> {
        self.egress.server.as_ref().map(|s| s.mtu)
    }
    /// Can the label be one of an egress router, perhaps of the previous daemon?
    pub(crate) fn egress_may_have(&self, label: u32) -> bool {
        self.egress.server.as_ref().is_some_and(|s| s.bounds.contains(&label))
    }
}

/// Entries in front of the usual ones
impl Core {
    /// The entry which gives a label to the address of `next`, the first of the usual ones.
    pub(crate) fn egress_hostentry(&mut self, next: Rc<HostEntry>) -> Rc<HostEntry> {
        if let Some(he) = self.egress.hosts.find_before(&next) {
            return he.clone();
        }
        let he = Rc::new(HostEntry::new([next.addr, next.link], TableId::NONE, next.dep, Some(next)));
        // Before others look for it: the label route is resolved by entries, too.
        self.egress.hosts.insert(&he);
        self.egress_update_host(&he);
        he
    }
    /// Look at all egress routers again, as a way to some of them or something about labels has changed.
    pub(crate) fn egress_update(&mut self) {
        for he in self.egress.hosts.iter().cloned().collect::<Vec<_>>() {
            if self.egress_update_host(&he) {
                self.rt_schedule_nhu(he.dep);
            }
        }
    }
    /// Tells whether routes have to be changed. Those which use the entry after this one hear about
    /// changes by themselves.
    fn egress_update_host(&mut self, he: &HostEntry) -> bool {
        let Some(next) = &he.next else { return false };
        let way = next.resolved();
        let src = if way.dest.get() == Rtd::Unicast { self.egress_way(next) } else { None };
        he.dest.set(if src.is_some() { Rtd::Unicast } else { Rtd::Unreachable });
        let metric = way.igp_metric.get();
        let old_metric = he.igp_metric.replace(metric);
        let old = he.src.replace(src);
        let is_changed = match (&old, &*he.src.borrow()) {
            (Some(old), Some(new)) => !Rc::ptr_eq(old, new) || old_metric != metric,
            (old, new) => old.is_some() != new.is_some(),
        };
        if is_changed {
            self.rt_note_way(he);
        }
        is_changed
    }
    /// The way through the label of the router, which gets one when it has none.
    fn egress_way(&mut self, next: &Rc<HostEntry>) -> Option<Rc<Rta>> {
        let limit = self.mpls_kernel().map_or(MPLS_MAX_LABEL, |k| k.limit);
        let Egresses { server, routers, former, has_unused, .. } = &mut self.egress;
        let s = server.as_ref().filter(|s| s.state == State::Open)?;
        let router = Router::of(next);
        if let Some(e) = routers.get(&router).filter(|e| e.label < limit) {
            return e.is_usable().then(|| e.way.clone());
        }
        if let Some(e) = routers.remove(&router) {
            former.push((e.label, router.clone()));
            *has_unused = true;
        }
        if s.is_short {
            return None;
        }
        let loopback = s.loopback.clone();
        let (ch, range) = (s.ch, s.range);
        // Protocol `kernel` makes the label route, so none is above its limit.
        let Some(label) = self.mpls_label_new(ch, range) else {
            let reason = match self.mpls_exceeded_limit(ch, range) {
                Some(why) => format!("{why}, so there is none for"),
                None => "No label is free for".into(),
            };
            self.egress_have_none(&reason, router.addr);
            return None;
        };
        let hop =
            Nexthop { iface: Some(loopback), labels: [label].into_iter().collect(), ..Nexthop::default() };
        let nh = Nexthops::from_iter([hop]);
        let way = self.rta_intern(Rta { nh, ..Rta::new(Rts::Indirect, Scope::Universe, Rtd::Unicast) });
        self.egress.labels.set(label);
        // The label route needs the tables after others which had them.
        router.tables.iter().for_each(|t| self.rt_lock_table(*t));
        self.egress.routers.insert(router.clone(), Egress { label, way: way.clone(), missed: 0 });
        // The label route gets to the kernel before those which use it.
        self.egress_import(label, Some(next));
        if self.egress.server.as_ref().is_some_and(|s| self.egress_route(s.table, label).is_some()) {
            self.egress.server.iter_mut().for_each(|s| s.is_short_logged = false);
            return Some(way);
        }
        self.egress.routers.remove(&router);
        self.egress_have_none("A filter or a limit refuses the label route for", router.addr);
        self.egress_end_label(label, router);
        None
    }
    /// The same will happen to others, so it is said once.
    fn egress_have_none(&mut self, reason: &str, router: IpAddr) {
        let Some(s) = &mut self.egress.server else { return };
        s.is_short = true;
        if !std::mem::replace(&mut s.is_short_logged, true) {
            let name = &self.protos[s.pid].name;
            log_warn!("{name}: {reason} {router}, its routes have usual next hops");
        }
    }
    fn egress_end_label(&mut self, label: u32, router: Router) {
        self.egress_import(label, None);
        self.egress.labels.clear(label);
        if let Some(ch) = self.egress.server.as_ref().map(|s| s.ch) {
            self.mpls_label_free(ch, label, REST);
        }
        // Those who hear about the end of the route may still have it.
        self.defer(move |core| router.tables.iter().for_each(|t| core.rt_unlock_table(*t)));
    }

    /// Announce or withdraw the label route. It leads to the same place as `next`.
    fn egress_import(&mut self, label: u32, next: Option<&HostEntry>) {
        let Some(s) = &self.egress.server else { return };
        let (ch, table) = (s.ch, s.table);
        let Some(src) = self.protos.get(s.pid).and_then(|p| p.main_source.clone()) else { return };
        let new = next.map(|next| {
            let he = self.rt_copy_hostentry(next, table);
            let mut a = Rta::new(Rts::Indirect, Scope::Universe, Rtd::Unreachable);
            a.pref = self.channels[ch].preference;
            rta_apply_hostentry(&mut a, &he, &[]);
            Rte::new(a, &src)
        });
        self.rte_update(ch, &NetAddr::Mpls { label }, new, &src);
    }
    fn egress_route(&self, table: TableId, label: u32) -> Option<&Rte> {
        let ch = self.egress.server.as_ref()?.ch;
        let net = self.tables.get(table)?.fib.find(&NetAddr::Mpls { label })?;
        net.best().filter(|r| r.sender(self) == ch)
    }
    /// Is a protocol `kernel` there which does not have the label route?
    fn egress_is_missing(&self, table: TableId, r: &Rte) -> bool {
        let channels = self.tables[table].channels.iter().filter_map(|c| self.channels.get(*c));
        let mut kernels =
            channels.filter(|c| self.protos[c.proto].class.id == ProtoClassId::Kernel).peekable();
        let has_kernel = kernels.peek().is_some();
        has_kernel && (!kernels.any(|c| c.export_map.test(r.id)) || has_sync_error(self, table, r))
    }
    /// Labels with an entry of their routers
    fn egress_labelled(&self) -> Vec<(u32, Rc<HostEntry>)> {
        let mut found = HashMap::with_capacity(self.egress.routers.len());
        for next in self.egress.hosts.iter().filter_map(|he| he.next.as_ref()) {
            if let Some(e) = self.egress.routers.get(&Router::of(next)) {
                found.entry(e.label).or_insert_with(|| next.clone());
            }
        }
        let mut list: Vec<_> = found.into_iter().collect();
        list.sort_unstable_by_key(|(label, _)| *label);
        list
    }
    /// The kernel drops labelled packets which are too large for a link without a word.
    fn egress_check_mtu(&mut self, name: &str, host: &HostEntry) {
        let Some(s) = &mut self.egress.server else { return };
        let way = host.resolved().src.borrow().clone();
        for nh in way.iter().flat_map(|a| a.nh.iter()) {
            // The first label of a packet is replaced by those of the path.
            let more = 4 * nh.labels.len().saturating_sub(1) as u32;
            let Some(i) = nh.iface.as_ref().filter(|i| i.mtu.get() < s.mtu + more) else { continue };
            if s.narrow.insert(i.name.to_string()) {
                let (size, mtu, addr) = (s.mtu + more, i.mtu.get(), host.addr);
                log_warn!("{name}: Packets of {size} octets to {addr} do not fit into {} with the MTU {mtu}, see option mtu", i.name);
            }
        }
    }

    /// Forget entries which no route has, and tell how many. Their labels stay until
    /// [`Core::egress_settle`].
    pub(crate) fn egress_clean(&mut self) -> usize {
        let count = self.egress.hosts.drop_unused();
        self.egress.has_unused |= count > 0;
        count
    }
    /// After work with next hops of a table
    pub(crate) fn egress_table_updated(&mut self, t: TableId) {
        if self.egress.server.as_ref().is_some_and(|s| s.table == t) {
            // Packets of many routes wait for this one. Those routes may have to learn another metric, which
            // takes longer and is less urgent.
            self.krt_flush();
        }
        self.egress_settle();
    }
    /// Remove label routes which nobody needs any more, unless there is still work with next hops.
    ///
    /// A route may have got its next hops with a label from another recursive one, which is changed
    /// before it. So all tables have to be finished.
    #[inline]
    pub(crate) fn egress_settle(&mut self) {
        if self.egress.has_unneeded() {
            // Others have to hear about the last changes before, and may cause new ones.
            self.defer(Core::egress_end_unneeded);
        }
    }
    fn egress_end_unneeded(&mut self) {
        let is_waiting = |(_, t): (_, &Table)| t.hcu_scheduled || !t.nhu.is_idle();
        if !self.egress.has_unneeded() || self.tables.iter().any(is_waiting) {
            return;
        }
        self.egress.has_unused = false;
        if self.egress.is_leaving() {
            return self.egress_left();
        }
        let used: HashSet<Router> = self.egress.hosts.iter().filter_map(|he| Router::of_host(he)).collect();
        let unused = self.egress.routers.extract_if(|r, _| !used.contains(r)).map(|(r, e)| (e.label, r));
        let mut ended: Vec<_> = unused.collect();
        ended.append(&mut self.egress.former);
        for (label, router) in ended {
            self.egress_end_label(label, router);
        }
    }
    /// Nobody needs the labels of the protocol which has gone down.
    fn egress_left(&mut self) {
        let Some(s) = self.egress.server.take() else { return };
        let used = std::mem::take(&mut self.egress.routers).into_iter().map(|(router, e)| (e.label, router));
        for (label, router) in used.chain(std::mem::take(&mut self.egress.former)) {
            self.mpls_label_free(s.ch, label, REST);
            self.egress.locked.extend(router.tables);
        }
        self.egress.labels = Bmap::new();
        self.rt_schedule_prune(s.table);
    }
    /// Do packets still need routes of the channel, which has gone down?
    pub(crate) fn egress_keeps(&self, ch: ChannelId) -> bool {
        self.egress.server.as_ref().is_some_and(|s| s.ch == ch)
    }
}
