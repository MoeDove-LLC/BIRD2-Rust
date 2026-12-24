//! Protocol `kernel`: synchronization of a routing table with a table of the
//! kernel (`krt_*`).
//!
//! Exported routes are installed at once when they change. In addition, the
//! kernel table is scanned periodically and everything what differs is fixed.
//! `sync` remembers routes which the kernel has accepted.

use crate::attrs::{attr_text, ATTRS, EA_KRT_METRIC};
use crate::convert::{from_kernel, to_kernel};
use crate::device;
use crate::learn::{Alien, Aliens, Async, Change, Found, Place};
use bird_core::fib::FibCursor;
use bird_core::krt::{EventKinds, KernelNotice};
use bird_core::lib::bits::Bmap;
use bird_core::lib::ip::AddrClass;
use bird_core::log::RateLimit;
use bird_core::log_rl;
use bird_core::prelude::*;
use bird_core::sys::netlink::route::{dump_routes, RTPROT_BIRD};
use bird_core::sys::netlink::{DumpError, Event, Family, Route, RouteOp};
use std::collections::HashMap;

/// Class to be registered in the core.
pub static KERNEL: ProtoClass = ProtoClass {
    name: "Kernel",
    template: "kernel",
    id: ProtoClassId::Kernel,
    preference: DEF_PREF_INHERITED,
    channel_mask: &[NetType::Ip4, NetType::Ip6, NetType::Ip6Sadr, NetType::Mpls],
    start_keywords: &["kernel"],
    keywords: &[
        "kernel", "persist", "scan", "time", "learn", "all", "graceful", "restart", "merge", "paths",
        "limit", "table", "metric", "netlink", "rx", "buffer",
    ],
    attrs: ATTRS,
    parse_start: |_, cf, _| {
        cf.spec = Box::new(KernelConfig::default());
        Ok(())
    },
    parse_item,
    postconfig,
    init: |core, id, cf| {
        core.protos[id].wants = Wants::ROUTES | Wants::IFACES;
        Box::new(Kernel::new(core, id, cf))
    },
    rte: RteHooks {
        better: None,
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
        route_info: None,
        attr_text: Some(attr_text),
    },
    commands: &[],
    parse_global: None,
};

/// Routes of others to be learned (`KRT_LEARN_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Learn {
    None,
    /// Routes of other programs.
    Alien,
    /// Also those created by the kernel itself.
    All,
}

/// `KRT_DEFAULT_ECMP_LIMIT`
const DEFAULT_ECMP_LIMIT: u8 = 16;

/// `struct krt_config`
#[derive(Clone, Debug)]
struct KernelConfig {
    /// Zero means to scan on startup only.
    scan_time: Btime,
    learn: Learn,
    graceful_restart: bool,
    /// Keep routes in the kernel when the daemon exits.
    persist: bool,
    /// Maximal number of merged next hops, zero for no merging.
    merge_paths: u8,
    /// Number of the kernel table.
    table: u32,
    /// Kernel metric of all routes, zero to use attribute `krt_metric`.
    metric: u32,
    rx_buffer: u32,
}
impl Default for KernelConfig {
    fn default() -> Self {
        KernelConfig {
            scan_time: Btime::secs(60),
            learn: Learn::None,
            graceful_restart: false,
            persist: false,
            merge_paths: 0,
            table: libc::RT_TABLE_MAIN.into(),
            metric: 32,
            rx_buffer: 0,
        }
    }
}

fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    // The last channel is the main one.
    if let Some(ty) = channel_type(p)? {
        let ok = p.proto_item(cf)?;
        cf.net_type = Some(ty);
        return Ok(ok);
    }
    let c = cf.spec_mut::<KernelConfig>();
    if p.eat_kw("persist")? {
        c.persist = p.bool()?;
    } else if p.eat_kws(&["scan", "time"])? {
        c.scan_time = Btime::secs(p.expr()?.into());
    } else if p.eat_kw("learn")? {
        c.learn = if p.eat_kw("all")? {
            Learn::All
        } else if p.bool()? {
            Learn::Alien
        } else {
            Learn::None
        };
    } else if p.eat_kws(&["graceful", "restart"])? {
        c.graceful_restart = p.bool()?;
    } else if p.eat_kws(&["merge", "paths"])? {
        let enabled = p.bool()?;
        let limit = if p.eat_kw("limit")? {
            p.expr_range(1, 255, "Merge paths limit must be in range 1-255")? as u8
        } else {
            DEFAULT_ECMP_LIMIT
        };
        c.merge_paths = if enabled { limit } else { 0 };
    } else if p.eat_kws(&["kernel", "table"])? {
        c.table = p.expr()?;
    } else if p.eat_kw("metric")? {
        c.metric = p.expr()?;
    } else if p.eat_kws(&["netlink", "rx", "buffer"])? {
        c.rx_buffer = p.expr()?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// Type of the channel whose definition starts here.
fn channel_type(p: &mut Parser<'_>) -> CfResult<Option<NetType>> {
    Ok(if p.at_kws(&["ipv6", "sadr"])? {
        Some(NetType::Ip6Sadr)
    } else if p.at_kw("ipv6") {
        Some(NetType::Ip6)
    } else if p.at_kw("ipv4") {
        Some(NetType::Ip4)
    } else if p.at_kw("mpls") {
        Some(NetType::Mpls)
    } else {
        None
    })
}

/// `krt_postconfig`
fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    // Templates are not checked at all.
    if cf.is_template {
        return Ok(());
    }
    let limit = cf.spec::<KernelConfig>().merge_paths;
    let ty = cf.net_type;
    let Some(ch) = cf.channels.iter_mut().find(|c| Some(c.net_type) == ty) else {
        return p.err("Channel not specified");
    };
    if limit != 0 {
        let c = Rc::make_mut(ch);
        c.ra_mode = RaMode::Merged;
        c.merge_limit = limit;
    }
    let Some(table) = &ch.table else { return Ok(()) };
    let mut attached = table.krt_attached.borrow_mut();
    if let Some(name) = attached.first() {
        return p.err(format!("Kernel syncer ({name}) already attached to table {}", table.name));
    }
    attached.push(cf.name.to_string());
    Ok(())
}

/// Delay of the first scan and of a scan after lost notifications.
const SCAN_DELAY: Btime = Btime::secs(1);
/// Delay of the next attempt after a scan which failed.
const RETRY_DELAY: Btime = Btime::secs(5);
/// Number of repeated attempts to get a complete list of routes.
const MAX_FAILURES: u8 = 5;

struct Kernel {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    main: Option<ChannelId>,
    /// Family and number of the kernel table after a successful start. No two
    /// instances have the same.
    table: Option<(Family, u32)>,
    timer: Option<TimerId>,
    /// The initial feed is done, so the export map is correct.
    ready: bool,
    /// The first scan with the export map is done. Kernel routes are not touched
    /// before.
    initialized: bool,
    /// Announce all learned routes at the end of the next scan.
    reload: bool,
    /// Successive scans without a complete result.
    failures: u8,
    /// Routes accepted by the kernel, by their identifiers in the table.
    sync: Bmap,
    /// Routes found by the running scan.
    seen: Bmap,
    /// Routes installed again because of their attributes. It is not repeated
    /// when the kernel shows them differently even then.
    rewritten: Bmap,
    /// Kernel metrics of installed routes when they are not configured.
    metrics: HashMap<NetAddr, u32>,
    aliens: Aliens,
    /// Some routes in the kernel table refer to next hop objects.
    uses_objects: bool,
    alien_limit: RateLimit,
}

/// Who has created a kernel route (`KRT_SRC_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Origin {
    Bird,
    /// ICMP redirect.
    Redirect,
    Kernel,
    Alien,
}

/// Running instances with their kernel tables.
fn running(core: &Core) -> Vec<(ProtoId, (Family, u32))> {
    let table = |p: &ProtoId| Some((*p, core.proto_ref::<Kernel>(*p)?.table?));
    core.proto_order.iter().filter_map(table).collect()
}

/// `krt_scan`
fn scan_timer(core: &mut Core, pid: ProtoId) {
    if device::force_scan(core) {
        // Routes and neighbors have to reflect changes of interfaces first.
        core.defer(move |core| scan(core, pid));
    } else {
        scan(core, pid);
    }
}

/// Compare the kernel table with exported routes. When the kernel cannot list a
/// single table, all instances are done together (`krt_scan_all`).
fn scan(core: &mut Core, pid: ProtoId) {
    let all = core.krt_dumps_all_tables();
    let mut group = running(core);
    group.retain(|(p, _)| all || *p == pid);
    let Some((first, table)) = group.first().copied() else { return };
    trace!(core, first, D_EVENTS, "Scanning routing table");
    for (p, _) in &group {
        core.with_proto::<Kernel, _>(*p, |p, _| p.scan_start());
    }
    let result = core.krt_dump(dump_routes((!all).then_some(table)), &mut |core, e| {
        let Event::Route { new: true, route } = e else { return };
        let table = route.family().map(|f| (f, route.table));
        if let Some((p, _)) = group.iter().find(|(_, t)| Some(*t) == table) {
            core.with_proto::<Kernel, _>(*p, |p, core| p.scan_route(core, route));
        }
    });
    for (p, _) in &group {
        core.with_proto::<Kernel, _>(*p, |p, core| {
            if p.id != pid {
                p.restart_timer(core);
            }
            p.scan_end(core, &result)
        });
    }
}

impl Kernel {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Kernel {
        let main = cf.main_channel().map(|c| core.proto_add_channel(id, c));
        if let Some(ch) = main {
            core.channels[ch].reloadable = true;
        }
        Kernel {
            id,
            cf: cf.clone(),
            main,
            table: None,
            timer: None,
            ready: false,
            initialized: false,
            reload: false,
            failures: 0,
            sync: Bmap::new(),
            seen: Bmap::new(),
            rewritten: Bmap::new(),
            metrics: HashMap::new(),
            aliens: Aliens::default(),
            uses_objects: false,
            alien_limit: RateLimit::log_default(),
        }
    }
    fn config(&self) -> &KernelConfig {
        self.cf.spec()
    }

    fn learns(&self) -> bool {
        self.config().learn != Learn::None
    }
    fn trace(&self, core: &Core, n: &NetAddr, msg: &str) {
        trace!(core, self.id, D_PACKETS, "{}: {}", n, msg);
    }
    /// For messages which may be repeated for all routes by every scan.
    fn trace_limited(&mut self, core: &Core, n: &NetAddr, msg: &str) {
        let slot = &core.protos[self.id];
        if slot.debug & D_PACKETS != 0 {
            log_rl!(&mut self.alien_limit, Trace, "{}: {n}: {msg}", slot.name);
        }
    }

    /// Scan after the given time unless it is planned sooner.
    fn scan_within(&self, core: &mut Core, delay: Btime) {
        if let Some(t) = self.timer {
            let when = core.now() + delay;
            core.timer_set_min(t, when);
        }
    }
    /// `krt_scan_timer_kick`
    fn scan_now(&self, core: &mut Core) {
        self.scan_within(core, Btime(0));
    }
    fn restart_timer(&self, core: &mut Core) {
        let period = self.config().scan_time;
        if let Some(t) = self.timer {
            core.timer_set_recurrent(t, period);
            if period.is_zero() {
                core.timer_stop(t);
            } else {
                core.timer_start(t, period);
            }
        }
    }

    // Exported routes

    /// Next network whose best route is exported (`krt_is_installed`).
    fn next_installed(&self, core: &Core, cursor: &mut FibCursor) -> Option<(NetAddr, u32)> {
        let c = &core.channels[self.main?];
        let fib = &core.tables[c.table].fib;
        while let Some(i) = fib.next(cursor) {
            let Some(net) = fib.slot(i) else { continue };
            if let Some(r) = net.routes.first().filter(|r| c.export_map.test(r.id)) {
                return Some((net.addr.clone(), r.id));
            }
        }
        None
    }
    /// The route which should be installed for a network (`krt_export_net`).
    fn exported(&mut self, core: &mut Core, n: &NetAddr) -> Option<Rte> {
        let ch = self.main?;
        let c = &core.channels[ch];
        let net = core.tables[c.table].fib.find(n)?;
        let best = net.best().filter(|r| c.export_map.test(r.id))?;
        if c.ra_mode == RaMode::Merged {
            let routes = net.routes.clone();
            return core.rt_export_merged(self, ch, n, &routes, true);
        }
        let (mut r, filter) = (best.clone(), c.out_filter.clone());
        (core.f_run(&filter, n, &mut r, true) == FilterResult::Accept).then_some(r)
    }
    fn encode(&self, n: &NetAddr, r: &Rte) -> Option<Route> {
        let metric = match self.config().metric {
            0 => r.attrs.eattrs.get_int(EA_KRT_METRIC, 0),
            m => m,
        };
        to_kernel(n, self.table?.1, metric, &r.attrs)
    }
    /// Metric which the route to a network has in the kernel.
    fn installed_metric(&self, n: &NetAddr) -> u32 {
        match self.config().metric {
            0 => self.metrics.get(n).copied().unwrap_or(0),
            m => m,
        }
    }

    /// Change what is installed for a network (`krt_replace_rte`).
    fn install(&mut self, core: &mut Core, n: &NetAddr, new: Option<&Rte>, old: bool) {
        let Some((family, table)) = self.table else { return };
        let old_metric = self.installed_metric(n);
        let route = new.and_then(|r| self.encode(n, r));
        let replace = old && route.as_ref().is_some_and(|r| may_replace(family, r, old_metric));
        if old && !replace {
            let old = Route { priority: old_metric, ..Route::new(n.clone(), table) };
            // It may be missing. The kernel removes routes of an interface
            // which went down, for example.
            let _ = core.krt_request(old.delete_request(), true);
            self.metrics.remove(n);
        }
        let Some(new) = new else { return };
        let op = if replace { RouteOp::Replace } else { RouteOp::Add };
        if route.as_ref().is_some_and(|r| core.krt_request(r.install_request(op), false).is_ok()) {
            self.sync.set(new.id);
            if let Some(r) = route.filter(|_| self.config().metric == 0) {
                self.metrics.insert(n.clone(), r.reported_priority());
            }
        } else {
            self.sync.clear(new.id);
        }
    }

    /// Remove all installed routes (`krt_flush_routes`).
    fn flush(&mut self, core: &mut Core) {
        trace!(core, self.id, D_EVENTS, "Flushing kernel routes");
        let mut cursor = FibCursor::default();
        let nets: Vec<_> = std::iter::from_fn(|| self.next_installed(core, &mut cursor)).collect();
        for (n, _) in scattered(&nets) {
            self.install(core, n, None, true);
        }
    }
    /// Should routes be removed from the kernel at shutdown? They may stay when
    /// the daemon exits, but not when the protocol is removed from the
    /// configuration, unless its successor takes them over.
    fn flush_at_shutdown(&self, core: &Core) -> bool {
        let slot = &core.protos[self.id];
        if !self.initialized || slot.down_code == DownCode::CmdGrDown {
            return false;
        }
        let same_routes = |new: &Rc<ProtoConfig>| {
            let (o, n) = (self.config(), new.spec::<KernelConfig>());
            new.net_type == self.cf.net_type && (o.table, o.metric) == (n.table, n.metric)
        };
        !self.config().persist
            || match slot.down_code {
                DownCode::CfRemove | DownCode::CfDisable => true,
                DownCode::CfRestart => !slot.cf_new.as_ref().is_some_and(same_routes),
                _ => false,
            }
    }

    // Scanning

    fn scan_start(&mut self) {
        self.seen.reset();
        self.aliens.start_scan();
        self.uses_objects = false;
    }
    /// `krt_got_route`
    fn scan_route(&mut self, core: &mut Core, mut r: Route) {
        let Some(origin) = self.accept(core, &mut r) else { return };
        match origin {
            Origin::Bird => self.scan_own(core, &r),
            Origin::Redirect => self.remove(core, &r),
            Origin::Kernel if self.config().learn != Learn::All => self.trace(core, &r.net, "ignored"),
            _ if !self.learns() => self.trace_limited(core, &r.net, "[alien] ignored"),
            _ => self.scan_alien(core, &r),
        }
    }
    /// A route of this daemon was found. It may come from its previous run.
    fn scan_own(&mut self, core: &mut Core, r: &Route) {
        // Installed routes are not known before the end of the initial feed.
        if !self.ready {
            return self.trace(core, &r.net, "ignored");
        }
        let Some(new) = self.exported(core, &r.net) else { return self.remove(core, r) };
        // A route with another metric would not be replaced.
        let expected = self.encode(&r.net, &new).map(Route::as_reported);
        let Some(expected) = expected.filter(|e| e.priority == r.priority) else {
            return self.remove(core, r);
        };
        if self.seen.test(new.id) {
            return self.trace(core, &r.net, "already seen");
        }
        self.seen.set(new.id);
        if self.config().metric == 0 {
            self.metrics.insert(r.net.clone(), r.priority);
        }
        let same = self.sync.test(new.id) && r.same_dest(&expected);
        if same && (r.same_attrs(&expected) || self.rewritten.test(new.id)) {
            return self.trace(core, &r.net, "seen");
        }
        if same {
            self.rewritten.set(new.id);
        }
        self.trace(core, &r.net, "updating");
        self.install(core, &r.net, Some(&new), true);
    }
    /// Remove a route which should not be in the kernel.
    fn remove(&mut self, core: &mut Core, r: &Route) {
        self.trace(core, &r.net, "deleting");
        let _ = core.krt_request(r.delete_exact_request(), true);
    }

    fn scan_end(&mut self, core: &mut Core, result: &Result<(), DumpError>) {
        match result {
            Ok(()) => {}
            // Routes which are just not listed would be taken for missing.
            Err(e) if self.failures < MAX_FAILURES => {
                self.failures += 1;
                let delay = if *e == DumpError::Interrupted { SCAN_DELAY } else { RETRY_DELAY };
                return self.scan_within(core, delay);
            }
            Err(DumpError::Failed(_)) => return,
            // The table changes all the time, better this than nothing.
            Err(DumpError::Interrupted) => {}
        }
        self.failures = 0;
        self.prune(core);
    }
    /// Install missing routes and announce changes of learned ones
    /// (`krt_prune`).
    fn prune(&mut self, core: &mut Core) {
        let Some(ch) = self.main else { return };
        trace!(core, self.id, D_EVENTS, "Pruning table {}", core.tables[core.channels[ch].table].name);
        if self.ready {
            let mut cursor = FibCursor::default();
            while let Some((n, id)) = self.next_installed(core, &mut cursor) {
                if self.seen.test(id) {
                    continue;
                }
                if let Some(new) = self.exported(core, &n) {
                    self.trace(core, &n, "installing");
                    self.install(core, &n, Some(&new), false);
                }
            }
        }
        if self.learns() {
            trace!(core, self.id, D_EVENTS, "Pruning inherited routes");
            let reload = std::mem::take(&mut self.reload);
            for (n, change) in self.aliens.finish_scan(reload) {
                self.announce(core, &n, change);
            }
        }
        self.initialized |= self.ready;
    }

    /// Decide whether a kernel route is of interest at all and find its origin
    /// (first part of `nl_parse_route`).
    fn accept(&mut self, core: &Core, r: &mut Route) -> Option<Origin> {
        let sadr = core.channels[self.main?].net_type == NetType::Ip6Sadr;
        match r.net {
            NetAddr::Ip6Sadr(_) if !sadr => return None,
            NetAddr::Ip6 { prefix, pxlen } if sadr => r.net = NetAddr::sadr(prefix, pxlen, Ip6::NONE, 0),
            _ => {}
        }
        if r.cloned || r.iif.is_some() || r.tos != 0 {
            return None;
        }
        if !matches!(r.net.classify(), Some((AddrClass::Host, scope)) if scope > Scope::Link) {
            return None;
        }
        self.uses_objects |= r.nh_id.is_some();
        match r.protocol {
            libc::RTPROT_UNSPEC => None,
            libc::RTPROT_REDIRECT => Some(Origin::Redirect),
            libc::RTPROT_KERNEL => Some(Origin::Kernel),
            RTPROT_BIRD => Some(Origin::Bird),
            _ => Some(Origin::Alien),
        }
    }

    // Learned routes

    fn alien(&self, core: &mut Core, r: &Route, gone: bool) -> Option<Alien> {
        let mut a = from_kernel(core, self.id, r, gone)?;
        a.pref = core.channels[self.main?].preference;
        Some(Alien { metric: r.priority, attrs: core.rta_lookup(Rc::new(a)) })
    }
    /// `krt_learn_scan`
    fn scan_alien(&mut self, core: &mut Core, r: &Route) {
        let Some(a) = self.alien(core, r, false) else { return };
        match self.aliens.scanned(&r.net, a) {
            Found::Seen => self.trace_limited(core, &r.net, "[alien] seen"),
            Found::Updated => self.trace(core, &r.net, "[alien] updated"),
            Found::Created => self.trace(core, &r.net, "[alien] created"),
        }
    }
    fn announce(&self, core: &mut Core, n: &NetAddr, change: Change) {
        let (Some(ch), Some(src)) = (self.main, core.protos[self.id].main_source.clone()) else { return };
        core.rte_update(ch, n, change.map(|a| Rte::new(a, &src)), &src);
    }

    /// Notification about a change made by somebody else
    /// (`krt_got_route_async`).
    fn notified(&mut self, core: &mut Core, new: bool, mut r: Route) {
        let Some(origin) = self.accept(core, &mut r) else { return };
        match origin {
            // Echo of a change made here.
            Origin::Bird => {}
            Origin::Redirect if new => {
                self.trace(core, &r.net, "[redirect] deleting");
                let _ = core.krt_request(r.delete_exact_request(), true);
            }
            Origin::Redirect => {}
            Origin::Kernel if self.config().learn != Learn::All => {}
            _ if !self.learns() => {}
            _ => self.learn_async(core, new, &r),
        }
    }
    /// `krt_learn_async`
    fn learn_async(&mut self, core: &mut Core, new: bool, r: &Route) {
        let Some(a) = self.alien(core, r, !new) else {
            // It might have replaced a known route.
            if self.aliens.routes(&r.net).iter().any(|k| k.metric == r.priority) {
                self.scan_within(core, SCAN_DELAY);
            }
            return;
        };
        let (result, change) =
            if new { self.add_alien(&r.net, a, r) } else { self.remove_alien(core, &r.net, &a) };
        let text = match result {
            Async::Same => "same",
            Async::Updated => "updated",
            Async::Created => "created",
            Async::Removed => "removed",
            Async::Unknown => "delete failed",
        };
        self.trace(core, &r.net, &format!("[alien async] {text}"));
        if let Some(c) = change {
            self.announce(core, &r.net, c);
        }
    }
    fn add_alien(&mut self, n: &NetAddr, a: Alien, r: &Route) -> (Async, Option<Change>) {
        let v6 = r.family() == Some(Family::Ip6);
        // An added IPv6 next hop is reported as the whole new route.
        let extended =
            |k: &&Alien| v6 && k.metric == a.metric && *k != &a && has_nexthops(&a.attrs, &k.attrs);
        if let Some(k) = self.aliens.routes(n).iter().find(extended).cloned() {
            return self.aliens.remove(n, &k, Some(a));
        }
        let place = if r.replace {
            Place::Replace
        } else if r.append || v6 {
            Place::Last
        } else {
            Place::First
        };
        self.aliens.add(n, a, place)
    }
    fn remove_alien(&mut self, core: &mut Core, n: &NetAddr, a: &Alien) -> (Async, Option<Change>) {
        let routes = self.aliens.routes(n);
        if routes.contains(a) {
            return self.aliens.remove(n, a, None);
        }
        // The kernel reports just next hops which were removed from an IPv6
        // route.
        let k = routes.iter().find(|k| k.metric == a.metric && has_nexthops(&k.attrs, &a.attrs)).cloned();
        let Some(k) = k else {
            if routes.iter().any(|k| k.metric == a.metric) {
                self.scan_within(core, SCAN_DELAY);
            }
            return (Async::Unknown, None);
        };
        let mut rest = (*k.attrs).clone();
        rest.nh.retain(|h| !a.attrs.nh.iter().any(|x| same_nexthop(x, h)));
        if let [nh] = &mut rest.nh[..] {
            nh.weight = 0;
        }
        let rest =
            (!rest.nh.is_empty()).then(|| Alien { metric: k.metric, attrs: core.rta_lookup(Rc::new(rest)) });
        self.aliens.remove(n, &k, rest)
    }

    fn notice(&mut self, core: &mut Core, n: &KernelNotice) {
        match n {
            KernelNotice::Event(Event::Route { new, route }) => {
                if route.family().map(|f| (f, route.table)) == self.table {
                    self.notified(core, *new, route.clone())
                }
            }
            KernelNotice::Event(Event::Nexthop { .. }) if self.uses_objects && self.learns() => {
                self.scan_within(core, SCAN_DELAY)
            }
            KernelNotice::Event(_) => {}
            KernelNotice::Overrun => self.scan_within(core, SCAN_DELAY),
        }
    }

    /// Take over the kernel table and begin work, unless another instance has
    /// it (`krt_sys_start`).
    fn attach(&mut self, core: &mut Core) -> bool {
        let family = match core.protos[self.id].net_type {
            Some(NetType::Ip4) => Family::Ip4,
            Some(NetType::Ip6 | NetType::Ip6Sadr) => Family::Ip6,
            Some(NetType::Mpls) => Family::Mpls,
            _ => return false,
        };
        // Zero stands for the main table in requests, but not in replies.
        let number = match self.config().table {
            0 => libc::RT_TABLE_MAIN.into(),
            t => t,
        };
        let table = (family, number);
        if let Some((other, _)) = running(core).into_iter().find(|(_, t)| *t == table) {
            let name = |p: ProtoId| core.protos[p].name.clone();
            log_err!("{}: Kernel table {number} already registered by {}", name(self.id), name(other));
            return false;
        }
        if !core.krt_open() {
            return false;
        }
        self.table = Some(table);
        let id = self.id;
        let watch = move |core: &mut Core, n: &KernelNotice| {
            core.with_proto::<Kernel, _>(id, |p, core| p.notice(core, n));
        };
        core.krt_watch(id, EventKinds::ROUTE | EventKinds::NEXTHOP, Rc::new(watch));
        update_rx_buffer(core);

        let hook = Rc::new(move |core: &mut Core| scan_timer(core, id));
        let timer = core.timer_new(Owner::Proto(id), self.config().scan_time, Btime(0), hook);
        core.timer_start(timer, SCAN_DELAY);
        self.timer = Some(timer);
        if core.protos[id].gr_recovery && self.config().graceful_restart {
            if let Some(ch) = self.main {
                core.channels[ch].gr_wait = true;
            }
        }
        true
    }
}

/// All items in an order without ascending runs.
///
/// Networks are usually sorted in some way, and removal of many IPv4 routes in
/// ascending order is very slow in the kernel (12 s instead of 2 s for 200000
/// routes, it is not linear).
fn scattered<T>(items: &[T]) -> impl Iterator<Item = &T> {
    fn gcd(a: usize, b: usize) -> usize {
        if b == 0 {
            a
        } else {
            gcd(b, a % b)
        }
    }
    let len = items.len();
    // Steps which have no common divisor with the length visit everything.
    let step = (len * 5 / 8..).find(|s| gcd(*s, len) == 1).unwrap_or(1);
    let mut i = 0;
    (0..len).filter_map(move |_| {
        i = (i + step) % len;
        items.get(i)
    })
}

/// Can a new route be installed by one request instead of the old one?
/// (`nl_allow_replace`)
///
/// A route is identified by its network and metric in the kernel. With another
/// metric, the new route would be just added.
///
/// Replacement of IPv6 routes is reliable only for regular ones. With other
/// types and with device routes, older kernels end up with both routes.
fn may_replace(family: Family, new: &Route, old_metric: u32) -> bool {
    if family != Family::Mpls && new.reported_priority() != old_metric {
        return false;
    }
    family == Family::Ip4 || new.nexthops.first().is_some_and(|nh| !nh.gw.is_zero())
}

fn same_nexthop(a: &Nexthop, b: &Nexthop) -> bool {
    a.gw == b.gw && same_iface(a.iface.as_ref(), b.iface.as_ref()) && a.labels == b.labels
}
/// Does the first route contain all next hops of the second one?
fn has_nexthops(a: &Rta, b: &Rta) -> bool {
    a.dest == b.dest && b.nh.iter().all(|y| a.nh.iter().any(|x| same_nexthop(x, y)))
}

/// Use the biggest configured size of the receive buffer
/// (`nl_update_async_bufsize`).
fn update_rx_buffer(core: &mut Core) {
    let Some(cf) = core.config.clone() else { return };
    let kernels = cf.protos.iter().filter(|c| c.class.id == ProtoClassId::Kernel && !c.disabled);
    let size = kernels.map(|c| c.spec::<KernelConfig>().rx_buffer).max().unwrap_or(0);
    core.krt_set_rx_buffer(size);
}

/// Start instances which were waiting for a kernel table of another one.
fn start_waiting(core: &mut Core) {
    for pid in core.proto_order.clone() {
        let slot = &core.protos[pid];
        if slot.class.id != ProtoClassId::Kernel || slot.state != PState::Start {
            continue;
        }
        core.with_proto::<Kernel, _>(pid, |p, core| {
            if p.table.is_none() && p.attach(core) {
                core.proto_notify_state(pid, PState::Up);
            }
        });
    }
}

impl Proto for Kernel {
    proto_common!();

    /// `krt_start`. The protocol stays in this state when its kernel table is
    /// used by another instance.
    fn start(&mut self, core: &mut Core) -> PState {
        if self.attach(core) {
            PState::Up
        } else {
            PState::Start
        }
    }

    /// `krt_shutdown`
    fn shutdown(&mut self, core: &mut Core) -> PState {
        if let Some(t) = self.timer.take() {
            core.timer_free(t);
        }
        if self.flush_at_shutdown(core) {
            self.flush(core);
        }
        core.krt_unwatch(self.id);
        if self.table.take().is_some() {
            update_rx_buffer(core);
            core.defer(start_waiting);
        }
        (self.ready, self.initialized, self.reload, self.failures) = (false, false, false, 0);
        self.sync.reset();
        self.rewritten.reset();
        self.metrics.clear();
        self.aliens.clear();
        PState::Down
    }

    /// `krt_reconfigure`
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let (id, mut main) = (self.id, self.main);
        let ok = core.proto_configure_channel(self, id, &mut main, new.main_channel());
        self.main = main;
        if !ok || self.table.is_none() {
            return false;
        }
        update_rx_buffer(core);
        let n = new.spec::<KernelConfig>();
        let o = self.config().clone();
        if (o.table, o.metric) != (n.table, n.metric) {
            return false;
        }
        self.cf = new.clone();
        if o.scan_time != n.scan_time {
            self.restart_timer(core);
        }
        if n.learn == Learn::None {
            for net in self.aliens.clear() {
                self.announce(core, &net, None);
            }
        } else if o.learn != n.learn {
            self.scan_now(core);
        }
        true
    }

    /// `krt_preexport`
    fn preexport(&mut self, _core: &mut Core, _ch: ChannelId, _n: &NetAddr, r: &mut Rte) -> PreExport {
        if r.src.proto == self.id || r.attrs.dest == Rtd::None {
            PreExport::Reject
        } else {
            PreExport::Process
        }
    }
    /// `krt_rt_notify`
    fn rt_notify(
        &mut self,
        core: &mut Core,
        _ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
    ) {
        // All routes were handled by the shutdown already.
        if core.config.as_ref().is_some_and(|c| c.shutdown) {
            return;
        }
        for r in new.iter().chain(&old) {
            self.rewritten.clear(r.id);
        }
        if self.initialized {
            self.install(core, n, new, old.is_some());
        }
    }
    /// `krt_if_notify`. The kernel removes routes to an interface which went down,
    /// often without a notification.
    fn if_notify(&mut self, core: &mut Core, change: IfChange, _: &Rc<Iface>) {
        if change.contains(IfChange::DOWN) && self.learns() {
            self.scan_now(core);
        }
    }
    /// `krt_reload_routes`
    fn reload_routes(&mut self, core: &mut Core, _ch: ChannelId) {
        if self.learns() {
            self.reload = true;
            self.scan_now(core);
        }
    }
    /// `krt_feed_end`
    fn feed_end(&mut self, core: &mut Core, _ch: ChannelId) {
        self.ready = true;
        self.scan_now(core);
    }
    /// `krt_get_sync_error`
    fn sync_error(&self, core: &Core, r: &Rte) -> bool {
        let exported = self.main.is_some_and(|c| core.channels[c].export_map.test(r.id));
        core.protos[self.id].state == PState::Up && exported && !self.sync.test(r.id)
    }

    /// `krt_dump`
    fn dump(&self, _core: &Core, out: &mut String) {
        if self.learns() {
            out.push_str("KRT: Table of inheritable routes\n");
            for (n, r) in self.aliens.iter() {
                out.push_str(&format!("{n} metric {} ", r.metric));
                rta_dump(&r.attrs, out);
                out.push('\n');
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scattered_order_is_complete() {
        for len in (0..300).chain([65536, 100_000]) {
            let v: Vec<usize> = (0..len).collect();
            let mut out: Vec<usize> = scattered(&v).copied().collect();
            // No three items one after another
            let runs = out.windows(3).filter(|w| w[0] + 1 == w[1] && w[1] + 1 == w[2]).count();
            assert!(len < 16 || runs == 0, "{len}");
            out.sort();
            assert_eq!(out, v);
        }
    }
}
