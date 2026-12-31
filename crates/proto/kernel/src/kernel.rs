//! Protocol `kernel`: synchronization of a routing table with a table of the
//! kernel (`krt_*`).
//!
//! Exported routes are installed at once when they change. In addition, the
//! kernel table is scanned periodically and everything what differs is fixed.
//! `sync` remembers routes which the kernel has accepted.

use crate::attrs::{attr_text, ATTRS, EA_KRT_METRIC};
use crate::convert::{from_kernel, to_kernel};
use crate::device;
use crate::indirect::{create_object, refer_to_object};
use crate::learn::{Alien, Aliens, Async, Change, Found, Place};
use crate::mpls::{Labels, LABEL_TABLE};
use crate::show::SHOW_MPLS_KERNEL;
use bird_core::fib::{Depth, FibWalk};
use bird_core::krt::{Accepted, EventKinds, InstalledRoute, KernelNotice, KernelTable};
use bird_core::lib::bits::Bmap;
use bird_core::lib::ip::AddrClass;
use bird_core::log::RateLimit;
use bird_core::log_rl;
use bird_core::mpls::MplsNotice;
use bird_core::prelude::*;
use bird_core::sys::netlink::route::RTPROT_BIRD;
use bird_core::sys::netlink::{DumpError, Event, Family, Request, Route, RouteOp};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

/// Class to be registered in the core.
pub static KERNEL: ProtoClass = ProtoClass {
    name: "Kernel",
    template: "kernel",
    id: ProtoClassId::Kernel,
    preference: DEF_PREF_INHERITED,
    channel_mask: &[NetType::Ip4, NetType::Ip6, NetType::Ip6Sadr, NetType::Mpls],
    start_keywords: &["kernel"],
    attrs: ATTRS,
    parse_start: |_, cf, _| {
        cf.spec = Box::new(KernelConfig::default());
        Ok(())
    },
    parse_item,
    postconfig,
    init: |core, id, cf| {
        core.protos[id].wants = Wants::ROUTES | Wants::IFACES;
        core.protos[id].rejects_own = true;
        let mut p = Kernel::new(core, id, cf);
        p.init_labels(core);
        Box::new(p)
    },
    rte: RteHooks { attr_text: Some(attr_text), ..RteHooks::EMPTY },
    commands: &[SHOW_MPLS_KERNEL],
    parse_global: None,
    with_copy: None,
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
    /// Change settings of the kernel for labels.
    mpls_setup: bool,
    /// The previous protocol has left its routes in the kernel to the one with this configuration.
    has_inherited: Cell<bool>,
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
            mpls_setup: false,
            has_inherited: Cell::new(false),
        }
    }
}

impl KernelConfig {
    /// Zero stands for the main table in requests, but not in replies.
    fn table_number(&self) -> u32 {
        match self.table {
            0 => libc::RT_TABLE_MAIN.into(),
            t => t,
        }
    }
}

fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    // A channel would begin in the same way.
    if p.eat_kws(&["mpls", "setup"])? {
        cf.spec_mut::<KernelConfig>().mpls_setup = p.bool()?;
        return Ok(true);
    }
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
    let (limit, number) = (cf.spec::<KernelConfig>().merge_paths, cf.spec::<KernelConfig>().table_number());
    let ty = cf.net_type;
    if ty == Some(NetType::Mpls) && number != LABEL_TABLE.1 {
        return p.err("MPLS routes require the main kernel table");
    }
    if cf.spec::<KernelConfig>().mpls_setup && ty != Some(NetType::Mpls) {
        return p.err("Option 'mpls setup' needs an MPLS channel");
    }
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
    // Several kernel tables may have copies of one table.
    let number_of = |name: &str| {
        let other = p.cf.protos.iter().find(|c| *c.name == *name)?;
        (other.class.id == ProtoClassId::Kernel).then(|| other.spec::<KernelConfig>().table_number())
    };
    if let Some(name) = attached.iter().find(|n| number_of(n) == Some(number)) {
        return p.err(format!("Kernel syncer ({name}) already attached to table {}", table.name));
    }
    attached.push(cf.name.to_string());
    Ok(())
}

/// Delay of the first scan and of a scan after lost notifications.
const SCAN_DELAY: Btime = Btime::secs(1);
/// A scan caused by changes waits for this multiple of the duration of the last one.
const SCAN_REST: i64 = 5;
/// Delay of the next attempt after a scan which failed.
const RETRY_DELAY: Btime = Btime::secs(5);
/// Delay of a scan caused by a change, when the last one took the given time. There may be
/// many changes and the table may be large, but scanning must not take all the time.
fn delay_after(cost: Btime) -> Btime {
    SCAN_DELAY.max(Btime(cost.0.saturating_mul(SCAN_REST)))
}
/// Number of repeated attempts to get a complete list of routes.
const MAX_FAILURES: u8 = 5;
/// Number of scans which wait for the kernel to remove routes of an interface.
const DOWN_SCANS: u8 = 3;

/// Side effects of a dump. Unchanged routes only cost a bit in `seen`.
/// The request socket stays idle until the last part of the dump is verified.
#[derive(Default)]
struct ScanChanges {
    deletes: Vec<Request>,
    updates: Vec<(NetAddr, Rte, bool)>,
    inherited: Bmap,
    rewritten: Vec<Route>,
    restored: Vec<NetAddr>,
    unrefuse: Vec<NetAddr>,
    metrics: Vec<(NetAddr, u32)>,
    kept_labels: Bmap,
    own_labels: Bmap,
    uses_objects: bool,
    has_unusable: bool,
}

/// An initial feed tells us what to export. Only a complete dump also
/// tells us which routes were left by the previous daemon.
#[derive(Clone, Copy, PartialEq, Eq)]
enum InstallState {
    Feeding,
    Ready,
    Exclusive,
    Reconciled,
}

/// A change of learning mode needs a fresh snapshot. Only a policy
/// reload should also reapply the filter to otherwise unchanged routes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reload {
    Learn,
    Policy,
}

struct Kernel {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    main: Option<ChannelId>,
    /// Family and number of the kernel table after a successful start. No two
    /// instances have the same.
    table: Option<KernelTable>,
    timer: Option<TimerId>,
    /// A requested resync stays due even if periodic scanning is disabled.
    due: Cell<Option<Btime>>,
    /// Exports whose presence could not be checked by a FIB
    /// lookup. Only the latest version of a network is of interest.
    checking: HashMap<NetAddr, (u32, Route)>,
    check_event: Option<EventId>,
    retry_event: Option<EventId>,
    /// Interfaces which have lost an address, and when to look at their routes.
    lost_addrs: Vec<u32>,
    lost_timer: Option<TimerId>,
    state: InstallState,
    /// There may be routes of the previous protocol, which nobody looks after before the first scan.
    has_inherited: bool,
    /// Cleared only after a complete scan or when learning stops.
    reload: Option<Reload>,
    /// Successive scans without a complete result.
    failures: u8,
    /// Start of the running scan and duration of the last one.
    scan_started: Btime,
    scan_cost: Btime,
    /// Routes accepted by the kernel, by their identifiers in the table.
    sync: Rc<RefCell<Bmap>>,
    /// Routes which the kernel was asked to install, with any result.
    tried: Bmap,
    /// Routes found by the running scan.
    seen: Bmap,
    changes: ScanChanges,
    /// Networks with more routes of this daemon than one, with metrics of the others.
    duplicates: Vec<(NetAddr, u32)>,
    /// Attributes that still differed at the last attempted correction.
    /// The kernel can normalize them in ways we do not know.
    rewritten: HashMap<NetAddr, Route>,
    /// MTU of routes to egress routers at the last scan
    egress_mtu: Option<u32>,
    /// Kernel metrics of installed routes when they are not configured.
    metrics: HashMap<NetAddr, u32>,
    aliens: Aliens,
    /// The last learned route and the last removed one with their attributes. The next ones
    /// are often the same except for the network.
    last_aliens: LastAliens,
    /// The last installed route seen by the running scan, as the kernel should report it.
    last_expected: Option<(Rc<Rta>, Option<Route>)>,
    /// Some routes of others in the kernel table refer to next hop objects.
    uses_objects: bool,
    /// Some routes in the kernel table were not learned or not with all next hops, as
    /// these are not reachable now.
    has_unusable: bool,
    /// An interface went down; how many times to scan again when there are still
    /// routes to it, as the kernel removes them a moment later.
    down_scans: u8,
    alien_limit: RateLimit,
    /// For label routes only
    labels: Option<Labels>,
    /// The message about routes with another metric was logged.
    has_seen_others: bool,
}

#[derive(Default)]
struct LastAliens {
    added: Option<LastAlien>,
    /// Apart from the other one, as its next hops need not be usable.
    gone: Option<LastAlien>,
}
struct LastAlien {
    route: Route,
    attrs: Rc<Rta>,
    /// State of interfaces, see [`Core::if_generation`].
    ifaces: u64,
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
fn running(core: &Core) -> Vec<(ProtoId, KernelTable)> {
    let table = |p: &ProtoId| Some((*p, core.proto_ref::<Kernel>(*p)?.table?));
    core.proto_order.iter().filter_map(table).collect()
}

/// The protocol which installs label routes, by its name
pub(crate) fn labels(core: &Core) -> Option<(&str, &Labels)> {
    let of = |p: &ProtoSlot| core.proto_ref::<Kernel>(p.id).filter(|k| k.table.is_some())?.labels.as_ref();
    core.protos_iter().find_map(|p| Some((&*p.name, of(p)?)))
}

/// `krt_scan`
fn scan_timer(core: &mut Core, pid: ProtoId) {
    if device::force_scan(core) {
        // Device changes can restart the protocol before we run again.
        let timer = core.proto_ref::<Kernel>(pid).and_then(|p| p.timer);
        core.defer(move |core| {
            if timer.is_some() && core.proto_ref::<Kernel>(pid).and_then(|p| p.timer) == timer {
                scan(core, pid);
            }
        });
    } else {
        scan(core, pid);
    }
}

/// A dump has one result, even when it covers all tables. Claim objects
/// before any table starts installing routes and possibly reading objects again.
fn scan_routes(
    core: &mut Core,
    table: Option<KernelTable>,
    mut scan: impl FnMut(&mut Core, &[Route], &mut Bmap),
) -> Result<(), DumpError> {
    let mut unknown = Bmap::new();
    let result = core.krt_dump_routes(table, |core, routes| scan(core, routes, &mut unknown));
    core.krt_finish_route_scan(unknown, result)
}

/// Compare the kernel table with exported routes. When the kernel cannot list a
/// single table, all instances are done together (`krt_scan_all`).
fn scan(core: &mut Core, pid: ProtoId) {
    if !core.krt_dumps_all_tables() {
        core.with_proto::<Kernel, _>(pid, |p, core| p.scan(core));
        return;
    }
    let mut group = running(core);
    group.retain(|(p, _)| core.with_proto::<Kernel, _>(*p, |p, core| p.scan_start(core)).unwrap_or(false));
    let Some((first, _)) = group.first() else { return };
    trace!(core, *first, D_EVENTS, "Scanning routing table");
    let result = scan_routes(core, None, |core, routes, unknown| {
        for route in routes {
            let table = route.family().map(|f| (f, route.table));
            if let Some((p, _)) = group.iter().find(|(_, t)| Some(*t) == table) {
                core.with_proto::<Kernel, _>(*p, |p, core| p.scan_route(core, route, unknown));
            }
        }
    });
    for (p, _) in &group {
        core.with_proto::<Kernel, _>(*p, |p, core| {
            if p.id != pid {
                p.restart_timer(core);
            }
            p.commit_scan(core, &result)
        });
    }
    // Announcements can change the export maps of other tables.
    if result.is_ok() {
        for (p, _) in &group {
            core.with_proto::<Kernel, _>(*p, |p, core| p.prune(core));
        }
    }
}

impl Kernel {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Kernel {
        let main = cf.main_channel().map(|c| core.proto_add_channel(id, c));
        if let Some(ch) = main {
            core.channels[ch].reloadable = true;
            core.channels[ch].compares = true;
        }
        Kernel {
            id,
            cf: cf.clone(),
            main,
            table: None,
            timer: None,
            due: Cell::default(),
            checking: HashMap::new(),
            check_event: None,
            retry_event: None,
            lost_addrs: vec![],
            lost_timer: None,
            state: InstallState::Feeding,
            has_inherited: false,
            reload: None,
            failures: 0,
            scan_started: Btime(0),
            scan_cost: Btime(0),
            sync: Default::default(),
            tried: Bmap::new(),
            seen: Bmap::new(),
            changes: ScanChanges::default(),
            duplicates: vec![],
            rewritten: HashMap::new(),
            egress_mtu: None,
            metrics: HashMap::new(),
            aliens: Aliens::default(),
            last_aliens: LastAliens::default(),
            last_expected: None,
            uses_objects: false,
            has_unusable: false,
            down_scans: 0,
            alien_limit: RateLimit::log_default(),
            labels: None,
            has_seen_others: false,
        }
    }
    fn config(&self) -> &KernelConfig {
        self.cf.spec()
    }

    /// Has the kernel refused some routes?
    fn has_refused(&self, core: &Core) -> bool {
        self.main.is_some_and(|c| core.rt_has_refused(core.channels[c].table))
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
            self.due.set(Some(self.due.get().map_or(when, |due| due.min(when))));
            core.timer_set_min(t, when);
        }
    }
    /// Scan because of a change which the kernel does not describe.
    fn scan_soon(&self, core: &mut Core) {
        self.scan_within(core, delay_after(self.scan_cost))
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
            if let Some(when) = self.due.get() {
                core.timer_set_min(t, when);
            }
        }
    }

    // Exported routes

    /// Next network whose best route is exported (`krt_is_installed`), except for those
    /// in `skip`.
    fn next_installed(&self, core: &Core, walk: &mut FibWalk, skip: &Bmap) -> Option<NetAddr> {
        let c = &core.channels[self.main?];
        let fib = &core.tables[c.table].fib;
        while let Some((_, net)) = fib.next_node(walk) {
            if net.routes.first().is_some_and(|r| c.export_map.test(r.id) && !skip.test(r.id)) {
                return Some(net.addr.clone());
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
            return core.rt_export_merged(self, ch, n, &routes, true).map(Cow::into_owned);
        }
        let (mut r, filter) = (best.clone(), c.out_filter.clone());
        (core.f_run(&filter, n, &mut r, true) == FilterResult::Accept).then_some(r)
    }
    fn encode(&self, core: &Core, n: &NetAddr, r: &Rte) -> Option<Route> {
        let metric = match self.config().metric {
            0 => r.attrs.eattrs.get_int(EA_KRT_METRIC, 0),
            m => m,
        };
        let abilities = self.labels.as_ref().map_or_else(Default::default, Labels::kernel);
        let route = to_kernel(n, self.table?.1, metric, &r.attrs, abilities);
        if core.egress_is_used() && self.labels.is_none() {
            return route.map(|route| refer_to_object(core, route, &r.attrs));
        }
        route
    }
    /// Metric which the route to a network has in the kernel.
    fn installed_metric(&self, n: &NetAddr) -> u32 {
        match self.config().metric {
            0 => self.metrics.get(n).copied().unwrap_or(0),
            m => m,
        }
    }

    fn reserved(&self, n: &NetAddr) -> bool {
        self.labels.as_ref().and_then(|l| l.reserved(n)).is_some()
    }

    /// An explicit MPLS route need not have passed through the allocator.
    /// Withdrawing our own old route must remain possible after retirement.
    fn can_install(core: &Core, n: &NetAddr) -> bool {
        !matches!(n, NetAddr::Mpls { label } if !core.mpls_label_usable(*label))
    }

    /// Change what is installed for a network (`krt_replace_rte`).
    fn install(&mut self, core: &mut Core, n: &NetAddr, new: Option<&Rte>, old: bool) {
        let Some((family, table)) = self.table else { return };
        let Some(from) = self.main.map(|c| core.channels[c].table) else { return };
        if self.reserved(n) {
            if let Some(new) = new {
                self.sync.borrow_mut().clear(new.id);
            }
            core.rt_set_refused(from, n, self.id, new.is_some());
            return;
        }
        let has_room = self.labels.as_mut().is_none_or(|l| l.has_room(core, n));
        let old_metric = self.installed_metric(n);
        let route =
            new.filter(|_| has_room && Self::can_install(core, n)).and_then(|r| self.encode(core, n, r));
        let replace = old && route.as_ref().is_some_and(|r| may_replace(family, r, old_metric));
        if old && !replace && has_room {
            let old = Route { priority: old_metric, ..Route::new(n.clone(), table) };
            // It may be missing. The kernel removes routes of an interface
            // which went down, for example.
            self.request_delete(core, old.delete_request());
            self.metrics.remove(n);
        }
        let Some(new) = new else { return core.rt_set_refused(from, n, self.id, false) };
        let Some(mut route) = route else {
            // The result of a previous request must not come later.
            core.krt_flush();
            core.rt_set_refused(from, n, self.id, !is_unknown_label(n, new));
            return self.sync.borrow_mut().clear(new.id);
        };
        let op = if replace { RouteOp::Replace } else { RouteOp::Add };
        if let Some(l) = &mut self.labels {
            if l.prepare(core, &mut route, op, |k| to_kernel(n, table, 0, &new.attrs, k)).is_none() {
                self.tried.set(new.id);
                return self.confirm(core, new.id, &route);
            }
        }
        self.request_install(core, n, new.id, &mut route, op);
    }
    /// Do not replay a failed deletion: the prefix may have a new owner.
    /// The event belongs to this instance and is cancelled at shutdown.
    fn request_delete(&self, core: &mut Core, req: Request) {
        core.krt_request_later(req, self.retry_event.map(Accepted::RescanOnError), true);
    }
    fn request_install(&mut self, core: &mut Core, n: &NetAddr, id: u32, route: &mut Route, op: RouteOp) {
        let Some(channel) = self.main else { return };
        create_object(core, route);
        self.tried.set(id);
        self.sync.borrow_mut().clear(id);
        let accepted = InstalledRoute {
            accepted: self.sync.clone(),
            id,
            net: n.clone(),
            channel,
            retry: self.retry_event,
        };
        core.krt_request_later(route.install_request(op), Some(Accepted::Route(accepted)), false);
        if self.config().metric == 0 {
            // When the kernel refuses the route, there is none with any metric.
            self.metrics.insert(n.clone(), route.reported_priority());
        }
    }
    /// A refused add, even EEXIST, gives no right to replace or delete.
    fn is_ours(&self, core: &mut Core, n: &NetAddr, old: &Rte) -> bool {
        if self.sync.borrow().test(old.id)
            || self.main.is_some_and(|ch| core.krt_finish_installation(ch, n, old.id))
        {
            return true;
        }
        self.scan_soon(core);
        false
    }

    /// A previous ACK does not identify the route now occupying the
    /// slot. A FIB query often confirms ownership without changing it.
    fn update_existing(&mut self, core: &mut Core, n: &NetAddr, new: &Rte, old: &Rte) -> bool {
        if self.reserved(n) || !Self::can_install(core, n) {
            return false;
        }
        let Some(route) = self.encode(core, n, new) else { return false };
        // Object-backed routes must go through request_install to acquire their next hops.
        if route.nh_id.is_some() {
            return false;
        }
        let expected = route.clone().as_reported();
        // Different metrics identify separate routes. The old one is
        // withdrawn by its own metric and the new one added exclusively.
        if self.installed_metric(n) != expected.priority {
            return false;
        }
        core.krt_flush();
        self.sync.borrow_mut().clear(old.id);
        self.sync.borrow_mut().clear(new.id);
        if let Some(req) = expected.lookup_request() {
            if let Ok(Some(Event::Route { new: true, route: found })) = core.krt_get(req) {
                if found.net == expected.net
                    && found.table == expected.table
                    && found.protocol == RTPROT_BIRD
                    && found.priority == expected.priority
                    && !found.cloned
                    && found.tos == 0
                    && found.iif.is_none()
                {
                    if found.same_dest(&expected) && found.same_attrs(&expected) {
                        self.confirm(core, new.id, &expected);
                    } else {
                        self.install(core, n, Some(new), true);
                    }
                    return true;
                }
            }
        }
        // A negative lookup can also mean another routing policy or a
        // blackhole. An exclusive add repairs absence without replacing a
        // conflicting route. Label routes need their own ownership checks.
        if self.labels.is_none() {
            match core.krt_try_request(route.install_request(RouteOp::Add)) {
                Ok(()) => {
                    self.tried.set(new.id);
                    self.confirm(core, new.id, &expected);
                    return true;
                }
                Err(e) if e.errno == libc::EEXIST => {}
                Err(e) => {
                    self.tried.set(new.id);
                    log_rl!(&mut self.alien_limit, Warn, "Netlink: {e}");
                    let table = self.main.map_or(TableId::NONE, |c| core.channels[c].table);
                    core.rt_set_refused(table, n, self.id, true);
                    self.scan_soon(core);
                    return true;
                }
            }
        }
        // EEXIST says nothing about the actual destination or writer.
        self.checking.insert(n.clone(), (new.id, expected));
        if let Some(ev) = self.check_event {
            core.event_schedule(ev);
        }
        true
    }

    fn confirm(&mut self, core: &mut Core, id: u32, route: &Route) {
        self.sync.borrow_mut().set(id);
        if self.config().metric == 0 {
            self.metrics.insert(route.net.clone(), route.priority);
        }
        let table = self.main.map_or(TableId::NONE, |c| core.channels[c].table);
        core.rt_set_refused(table, &route.net, self.id, false);
    }

    /// The kernel cannot do a FIB lookup in an arbitrary table. Coalesce
    /// conflicts in that table, without reconciling unrelated networks.
    fn verify_conflicts(&mut self, core: &mut Core) {
        let Some(table) = self.table else { return };
        let checking = std::mem::take(&mut self.checking);
        if checking.is_empty() {
            return;
        }
        let mut present = Bmap::new();
        let mut matches = Bmap::new();
        let result = core.krt_dump_routes(Some(table), |core, routes| {
            for r in routes
                .iter()
                .filter(|r| r.table == table.1 && r.family() == Some(table.0) && r.protocol == RTPROT_BIRD)
            {
                let Some((_, r)) = self.accept(core, r) else { continue };
                let Some((id, expected)) = checking.get(&r.net) else { continue };
                if r.priority == expected.priority {
                    present.set(*id);
                    if r.same_dest(expected) && r.same_attrs(expected) {
                        matches.set(*id);
                    }
                }
            }
        });
        if result.is_err() {
            self.scan_soon(core);
            return;
        }
        for (n, (id, expected)) in checking {
            let Some(new) = self.exported(core, &n).filter(|r| r.id == id) else { continue };
            if !self.reserved(&n) && matches.test(id) {
                self.confirm(core, id, &expected);
            } else {
                self.install(core, &n, Some(&new), present.test(id));
            }
        }
    }

    /// Before reconciliation only withdraw what an exclusive request
    /// actually installed. A conflicting route must be left alone.
    fn remove_exclusive(&mut self, core: &mut Core, n: &NetAddr, old: &Rte) {
        if !self.is_ours(core, n, old) {
            return;
        }
        if let Some(route) = self.encode(core, n, old) {
            self.request_delete(core, route.as_reported().delete_exact_request());
        }
        self.sync.borrow_mut().clear(old.id);
        self.metrics.remove(n);
    }

    /// Remove all installed routes (`krt_flush_routes`).
    fn flush(&mut self, core: &mut Core) {
        trace!(core, self.id, D_EVENTS, "Flushing kernel routes");
        let mut walk = FibWalk::default();
        let nothing = Bmap::new();
        while let Some(n) = self.next_installed(core, &mut walk, &nothing) {
            if self.state == InstallState::Exclusive {
                if let Some(old) = self.exported(core, &n) {
                    self.remove_exclusive(core, &n, &old);
                }
            } else {
                self.install(core, &n, None, true);
            }
        }
    }
    /// The same for routes of the previous protocol, which only the kernel knows, and for label
    /// routes, see [`Kernel::is_ours`].
    fn flush_found(&mut self, core: &mut Core) {
        let Some(table) = self.table.filter(|_| self.can_scan()) else { return };
        for _ in 0..MAX_FAILURES {
            let mut deletes = vec![];
            let result = core.krt_dump_routes(Some(table), |core, routes| {
                for r in routes.iter().filter(|r| (r.family(), r.table) == (Some(table.0), table.1)) {
                    if let Some((Origin::Bird, r)) = self.accept(core, r) {
                        if !self.is_of_other_daemon(&r) && self.labels.as_ref().is_none_or(|l| l.owns(&r)) {
                            deletes.push(r.delete_exact_request());
                        }
                    }
                }
            });
            if result.is_ok() {
                for request in deletes {
                    self.request_delete(core, request);
                }
                break;
            }
        }
    }
    /// Should routes be removed from the kernel at shutdown? When the configuration has changed,
    /// they are left to a successor. Otherwise, they may stay when the daemon exits, but not when
    /// the protocol is removed from the configuration.
    fn flush_at_shutdown(&self, core: &Core) -> bool {
        match core.protos[self.id].down_code {
            DownCode::CmdGrDown => false,
            DownCode::CfRemove | DownCode::CfDisable | DownCode::CfRestart => !self.leave_to_successor(core),
            _ => !self.config().persist,
        }
    }
    /// The new configuration may have a protocol for the same routes of the kernel, perhaps with
    /// another name: names of unnamed protocols depend on their order. Its first scan removes what
    /// it does not export, and others are not interrupted.
    fn leave_to_successor(&self, core: &Core) -> bool {
        let routes = |c: &ProtoConfig| {
            let k = c.spec::<KernelConfig>();
            (c.net_type, k.table_number(), k.metric)
        };
        let is_active = |c: &&Rc<ProtoConfig>| c.class.id == ProtoClassId::Kernel && !c.disabled;
        let mut all = core.config.iter().flat_map(|c| c.protos.iter().filter(is_active));
        let Some(next) = all.find(|c| routes(c) == routes(&self.cf)) else { return false };
        next.spec::<KernelConfig>().has_inherited.set(true);
        true
    }

    // Scanning

    /// Without its module, the kernel has no label routes and would list the tables of all other
    /// families instead.
    fn can_scan(&self) -> bool {
        self.labels.as_ref().is_none_or(|l| l.kernel().present)
    }
    /// Scan a single table.
    fn scan(&mut self, core: &mut Core) {
        let Some(table) = self.table else { return };
        trace!(core, self.id, D_EVENTS, "Scanning routing table");
        if !self.scan_start(core) {
            return;
        }
        if !self.can_scan() {
            return self.scan_end(core, &Ok(()));
        }
        let result = scan_routes(core, Some(table), |core, routes, unknown| {
            self.prefetch(core, routes);
            for r in routes.iter().filter(|r| (r.family(), r.table) == (Some(table.0), table.1)) {
                self.scan_route(core, r, unknown);
            }
        });
        self.scan_end(core, &result);
    }
    /// Load what is known about found routes to the cache of the processor. A large table is
    /// not there, and to wait for its parts one by one would take most of the time.
    fn prefetch(&self, core: &Core, routes: &[Route]) {
        let nets = |is_own| routes.iter().filter(move |r| (r.protocol == RTPROT_BIRD) == is_own).map(|r| &r.net);
        if let Some(c) = self.main.and_then(|c| core.channels.get(c)) {
            core.tables[c.table].fib.prefetch_nets(nets(true), Depth::Routes);
        }
        self.aliens.prefetch(nets(false));
    }
    fn scan_start(&mut self, core: &mut Core) -> bool {
        self.due.set(None);
        self.scan_started = Btime::now_mono();
        if let Some(l) = &mut self.labels {
            l.check(core);
            // Establish ownership before classifying any rows. A normal
            // scan cannot distinguish a handover from another daemon.
            if !l.find_old(core) {
                core.update_time();
                self.scan_within(core, RETRY_DELAY);
                return false;
            }
        }
        self.table.into_iter().for_each(|t| core.krt_objects_scan(t));
        let mtu = core.egress_mtu();
        if std::mem::replace(&mut self.egress_mtu, mtu) != mtu {
            // Routes get another value, also those which were installed again for the last one.
            self.rewritten.clear();
        }
        self.seen.reset();
        self.duplicates.clear();
        self.aliens.start_scan();
        self.last_expected = None;
        self.changes.uses_objects = std::mem::take(&mut self.uses_objects);
        self.changes.has_unusable = std::mem::take(&mut self.has_unusable);
        true
    }
    /// `krt_got_route`
    fn scan_route(&mut self, core: &mut Core, r: &Route, unknown: &mut Bmap) {
        if let Some(id) = r.nh_id {
            let ours = r.protocol == RTPROT_BIRD && !self.is_of_other_daemon(r);
            core.krt_object_seen(id, ours, unknown);
        }
        if let Some(label) = self.labels.as_ref().and_then(|l| l.observe(r)) {
            self.changes.kept_labels.set(label);
            // Reservation forbids writing the label. A route of another
            // program can still be learned after the reservation commits.
            if matches!(r.protocol, RTPROT_BIRD | libc::RTPROT_REDIRECT) {
                return;
            }
        }
        let Some((origin, r)) = self.accept(core, r) else { return };
        match origin {
            Origin::Bird if self.is_of_other_daemon(&r) => self.skip_other_daemon(core, &r),
            Origin::Bird => self.scan_own(core, &r),
            Origin::Redirect => self.remove(core, &r),
            Origin::Kernel if self.config().learn != Learn::All => self.trace(core, &r.net, "ignored"),
            _ if !self.learns() => self.trace_limited(core, &r.net, "[alien] ignored"),
            _ => self.scan_alien(core, &r),
        }
    }
    /// Several daemons may share a table when each of them has its own metric. The kernel
    /// does not say which one has installed a route.
    fn is_of_other_daemon(&self, r: &Route) -> bool {
        let metric = self.config().metric;
        metric != 0 && r.family() != Some(Family::Mpls) && r.priority != metric
    }
    fn skip_other_daemon(&mut self, core: &Core, r: &Route) {
        if !std::mem::replace(&mut self.has_seen_others, true) {
            let (name, metric) = (&core.protos[self.id].name, r.priority);
            log_info!("{name}: Kernel table {} has routes of BIRD with metric {metric}, they are left alone", r.table);
        }
        self.trace_limited(core, &r.net, "ignored");
    }
    /// A route of this daemon was found. It may come from its previous run.
    fn scan_own(&mut self, core: &mut Core, r: &Route) {
        if let NetAddr::Mpls { label } = r.net {
            self.changes.own_labels.set(label);
        }
        // Installed routes are not known before the end of the initial feed.
        if self.state == InstallState::Feeding {
            return self.trace(core, &r.net, "ignored");
        }
        let Some(new) = self.exported(core, &r.net) else {
            // Previous daemons' labels were excluded by Labels::observe.
            // An acknowledged handover in this process is still ours.
            return self.remove(core, r);
        };
        // Only the network is different when the attributes are the same as before.
        let is_same = |(a, _): &(Rc<Rta>, Option<Route>)| Rc::ptr_eq(a, &new.attrs) || **a == *new.attrs;
        if !self.last_expected.as_ref().is_some_and(is_same) {
            let route = self.encode(core, &r.net, &new).map(Route::as_reported);
            self.last_expected = Some((new.attrs.clone(), route));
        }
        let expected = self.last_expected.as_ref().and_then(|(_, r)| r.as_ref());
        // A route with another metric would not be replaced. This happens only when metrics
        // are chosen by the filter.
        let Some(expected) = expected.filter(|e| e.priority == r.priority) else {
            return self.remove(core, r);
        };
        if self.seen.test(new.id) {
            self.duplicates.push((r.net.clone(), r.priority));
            return self.trace(core, &r.net, "already seen");
        }
        self.seen.set(new.id);
        if self.config().metric == 0 && self.metrics.get(&r.net) != Some(&r.priority) {
            self.changes.metrics.push((r.net.clone(), r.priority));
        }
        let (is_accepted, same_dest) = (self.sync.borrow().test(new.id), r.same_dest(expected));
        let same = is_accepted && same_dest;
        // The previous daemon or protocol has left the same route. A new installation would interrupt traffic,
        // as IPv6 routes are not replaced at once.
        let is_inherited = same_dest && r.same_attrs(expected);
        if is_inherited && !is_accepted {
            self.changes.inherited.set(new.id);
            let table = self.main.map_or(TableId::NONE, |c| core.channels[c].table);
            if core.rt_is_refused(table, &r.net) {
                self.changes.unrefuse.push(r.net.clone());
            }
        }
        let previous = self.rewritten.get(&r.net);
        if is_inherited {
            if previous.is_some() {
                self.changes.restored.push(r.net.clone());
            }
            return self.trace(core, &r.net, "seen");
        }
        if same {
            if previous.is_some_and(|old| old.same_attrs(r)) {
                return self.trace(core, &r.net, "seen");
            }
            self.changes.rewritten.push(r.clone());
        }
        self.trace(core, &r.net, "updating");
        // When the kernel has refused to replace the old route, this is the old one, which
        // must not be used any more.
        let is_obsolete = self.tried.test(new.id) && !is_accepted && !same_dest;
        if is_obsolete {
            self.changes.deletes.push(r.delete_exact_request());
        }
        self.changes.updates.push((r.net.clone(), new, !is_obsolete));
    }
    /// Remove a route which should not be in the kernel.
    fn remove(&mut self, core: &Core, r: &Route) {
        self.trace(core, &r.net, "deleting");
        self.changes.deletes.push(r.delete_exact_request());
    }

    /// Leave one route where several with the same metric were found, added by something else
    /// or by older kernels instead of a replacement. A request to delete one of them may match
    /// another one as well, which has more next hops or a gateway, so all of them are deleted.
    fn remove_duplicates(&mut self, core: &mut Core) {
        let mut found = std::mem::take(&mut self.duplicates);
        found.sort();
        let Some((_, table)) = self.table else { return };
        for group in found.chunk_by(|a, b| a.0 == b.0) {
            let (n, metric) = &group[0];
            let Some((new, mut route)) = self.exported(core, n).and_then(|r| Some((r.id, self.encode(core, n, &r)?))) else { continue };
            self.trace(core, n, "updating");
            let old = Route { priority: *metric, ..Route::new(n.clone(), table) };
            for _ in 0..=group.len() {
                self.request_delete(core, old.delete_request());
            }
            // There may also be one of another program, which has not stopped the installation
            // of the present route before.
            self.request_install(core, n, new, &mut route, RouteOp::Prepend);
        }
    }

    fn scan_end(&mut self, core: &mut Core, result: &Result<(), DumpError>) {
        self.commit_scan(core, result);
        if result.is_ok() {
            self.prune(core);
        }
    }
    fn commit_scan(&mut self, core: &mut Core, result: &Result<(), DumpError>) {
        self.scan_cost = Btime::now_mono() - self.scan_started;
        self.last_expected = None;
        let changes = std::mem::take(&mut self.changes);
        if let Err(e) = result {
            self.aliens.abort_scan();
            self.duplicates.clear();
            self.uses_objects = changes.uses_objects;
            self.has_unusable = changes.has_unusable;
            // No scan can justify a destructive operation until the first
            // complete one. An exclusive add cannot displace a hidden route.
            if self.labels.is_none() && matches!(self.state, InstallState::Ready | InstallState::Exclusive) {
                self.state = InstallState::Exclusive;
                core.krt_flush();
                self.seen = self.sync.borrow().clone();
                self.install_missing(core);
            }
            self.failures = self.failures.saturating_add(1);
            let quick = *e == DumpError::Interrupted && self.failures <= MAX_FAILURES;
            core.update_time();
            return self.scan_within(core, if quick { SCAN_DELAY } else { RETRY_DELAY });
        }
        self.failures = 0;
        self.checking.clear();
        if let Some(l) = &mut self.labels {
            l.keep(core, changes.kept_labels, changes.own_labels);
        }
        self.metrics.extend(changes.metrics);
        let mut sync = self.sync.borrow_mut();
        changes.inherited.iter().for_each(|id| sync.set(id));
        drop(sync);
        for n in changes.restored {
            self.rewritten.remove(&n);
        }
        for r in changes.rewritten {
            self.rewritten.insert(r.net.clone(), r);
        }
        let table = self.main.map_or(TableId::NONE, |c| core.channels[c].table);
        for n in changes.unrefuse {
            core.rt_set_refused(table, &n, self.id, false);
        }
        for request in changes.deletes {
            self.request_delete(core, request);
        }
        for (n, new, replace) in changes.updates {
            self.install(core, &n, Some(&new), replace);
        }
        self.remove_duplicates(core);
        if self.state != InstallState::Feeding {
            self.state = InstallState::Reconciled;
            self.install_missing(core);
            self.has_inherited = false;
        }
        if let Some(table) = self.table {
            core.krt_objects_scanned(table);
        }
        if let Some(l) = self.labels.as_mut().filter(|_| self.state == InstallState::Reconciled) {
            l.set_ready(core);
        }
    }
    fn install_missing(&mut self, core: &mut Core) {
        let Some(ch) = self.main else { return };
        if core.channels[ch].export_map.is_subset(&self.seen) {
            return;
        }
        let mut walk = FibWalk::default();
        while let Some(n) = self.next_installed(core, &mut walk, &self.seen) {
            if let Some(new) = self.exported(core, &n) {
                self.trace(core, &n, "installing");
                self.install(core, &n, Some(&new), false);
            }
        }
    }
    /// Announce changes of learned routes (`krt_prune`).
    fn prune(&mut self, core: &mut Core) {
        if self.learns() {
            trace!(core, self.id, D_EVENTS, "Pruning inherited routes");
            let mut walk = self.aliens.begin_prune(core, self.main, self.reload == Some(Reload::Policy));
            // Other protocols process some of them before the next ones.
            const TOGETHER: usize = 64;
            let mut count = 0;
            while let Some((n, change)) = self.aliens.finish_scan(&mut walk) {
                self.announce(core, n, change);
                count += 1;
                if count % TOGETHER == 0 {
                    core.run_announcements();
                }
            }
            self.finish_reload(core);
            self.check_down(core);
        }
    }

    fn finish_reload(&mut self, core: &mut Core) {
        if let (Some(_), Some(ch)) = (self.reload.take(), self.main) {
            core.channel_set_import_pending(ch, false);
        }
    }

    fn check_down(&mut self, core: &mut Core) {
        let is_down = |r: &Alien| r.attrs.nh.iter().filter_map(|h| h.iface.as_ref()).any(|i| !i.has(IfFlags::ADMIN_UP));
        if self.down_scans > 0 && self.aliens.iter().any(|(_, r)| is_down(r)) {
            self.down_scans -= 1;
            self.scan_soon(core);
        } else {
            self.down_scans = 0;
        }
    }

    /// Decide whether a kernel route is of interest at all and find its origin
    /// (first part of `nl_parse_route`). The route is returned with a network of the
    /// type used by the table.
    fn accept<'a>(&mut self, core: &Core, r: &'a Route) -> Option<(Origin, Cow<'a, Route>)> {
        let sadr = core.channels[self.main?].net_type == NetType::Ip6Sadr;
        let r = match r.net {
            NetAddr::Ip6Sadr(_) if !sadr => return None,
            NetAddr::Ip6 { prefix, pxlen } if sadr => {
                Cow::Owned(Route { net: NetAddr::sadr(prefix, pxlen, Ip6::NONE, 0), ..r.clone() })
            }
            _ => Cow::Borrowed(r),
        };
        if r.cloned || r.iif.is_some() || r.tos != 0 {
            return None;
        }
        if !matches!(r.net.classify(), Some((AddrClass::Host, scope)) if scope > Scope::Link) {
            return None;
        }
        self.uses_objects |= r.nh_id.is_some() && r.protocol != RTPROT_BIRD;
        let origin = match r.protocol {
            libc::RTPROT_UNSPEC => return None,
            libc::RTPROT_REDIRECT => Origin::Redirect,
            libc::RTPROT_KERNEL => Origin::Kernel,
            RTPROT_BIRD => Origin::Bird,
            _ => Origin::Alien,
        };
        Some((origin, r))
    }

    // Learned routes

    /// Learned route from a kernel one, which may be `gone`.
    fn alien(&mut self, core: &mut Core, r: &Route, gone: bool) -> Option<Alien> {
        let ifaces = core.if_generation();
        // Dead next hops of a live route are left out.
        let has_dead = |a: &Rta| !gone && a.dest == Rtd::Unicast && a.nh.len() < r.nexthops.len();
        let last = if gone { &self.last_aliens.gone } else { &self.last_aliens.added };
        if let Some(last) = last.as_ref().filter(|l| l.ifaces == ifaces && l.route.is_like(r)) {
            self.has_unusable |= has_dead(&last.attrs);
            return Some(Alien { metric: r.priority, attrs: last.attrs.clone() });
        }
        let route = from_kernel(core, self.id, r, gone);
        self.has_unusable |= !gone && route.as_ref().is_none_or(has_dead);
        let mut a = route?;
        a.pref = core.channels[self.main?].preference;
        let attrs = core.rta_lookup(Rc::new(a));
        // Next hop objects may change.
        if r.nh_id.is_none() {
            let last = if gone { &mut self.last_aliens.gone } else { &mut self.last_aliens.added };
            *last = Some(LastAlien { route: r.clone(), attrs: attrs.clone(), ifaces });
        }
        Some(Alien { metric: r.priority, attrs })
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
    fn announce(&self, core: &mut Core, n: NetAddr, change: Change) {
        let (Some(ch), Some(src)) = (self.main, core.protos[self.id].main_source.clone()) else { return };
        core.rte_update_later(ch, n, change.map(|a| Rte::new(a, &src)), src);
    }

    /// Notification about a change made by somebody else
    /// (`krt_got_route_async`).
    fn notified(&mut self, core: &mut Core, new: bool, r: &Route) {
        if self.labels.as_ref().and_then(|l| l.observe(r)).is_some() {
            // The scan publishes occupied labels before announcing imports.
            self.scan_soon(core);
            return;
        }
        let Some((origin, r)) = self.accept(core, r) else { return };
        match origin {
            // Our own echoes are filtered by socket port. Another writer
            // using RTPROT_BIRD may have removed or changed our route.
            Origin::Bird if !self.is_of_other_daemon(&r) => {
                self.rewritten.remove(&r.net);
                self.scan_soon(core);
            }
            Origin::Bird => {}
            Origin::Redirect if new => {
                self.trace(core, &r.net, "[redirect] deleting");
                self.request_delete(core, r.delete_exact_request());
            }
            Origin::Redirect => {}
            Origin::Kernel if self.config().learn != Learn::All => {}
            _ if !self.learns() => {}
            _ => self.learn_async(core, new, &r),
        }
    }
    /// `krt_learn_async`
    fn learn_async(&mut self, core: &mut Core, new: bool, r: &Route) {
        // During a dump retry let current imports change or disappear.
        // Admit new candidates only after old slots have been rechecked.
        if let Some(ch) = self.reload.and(self.main).filter(|&ch| core.recheck_imports_first(ch, [])) {
            let src = core.protos[self.id].main_source.as_ref();
            if !src.and_then(|s| core.channel_input(ch, &r.net, s)).is_some_and(Rte::is_imported) {
                return;
            }
        }
        let Some(a) = self.alien(core, r, !new) else {
            // It might have replaced a known route.
            if self.aliens.routes(&r.net).iter().any(|k| k.metric == r.priority) {
                self.scan_soon(core);
            }
            return;
        };
        let (result, change) =
            if new { self.add_alien(core, &r.net, a, r) } else { self.remove_alien(core, &r.net, &a) };
        let text = match result {
            Async::Same => "[alien async] same",
            Async::Updated => "[alien async] updated",
            Async::Created => "[alien async] created",
            Async::Removed => "[alien async] removed",
            Async::Unknown => "[alien async] delete failed",
        };
        self.trace(core, &r.net, text);
        if let Some(c) = change {
            self.announce(core, r.net.clone(), c);
        }
    }
    fn add_alien(&mut self, core: &mut Core, n: &NetAddr, a: Alien, r: &Route) -> (Async, Option<Change>) {
        let v6 = r.family() == Some(Family::Ip6);
        // An added IPv6 next hop is reported as the whole new route.
        let extended =
            |k: &&Alien| v6 && !r.replace && k.metric == a.metric && *k != &a && has_nexthops(&a.attrs, &k.attrs);
        if let Some(k) = self.aliens.routes(n).iter().find(extended).cloned() {
            // Attributes are those of the first next hop.
            let attrs = core.rta_lookup(Rc::new(Rta { nh: a.attrs.nh.clone(), ..(*k.attrs).clone() }));
            return self.aliens.remove(n, &k, Some(Alien { attrs, ..a }));
        }
        // The kernel does not always replace the first one of more IPv6 routes.
        let same_metric = |k: &&Alien| k.metric == a.metric;
        if v6 && r.replace && self.aliens.routes(n).iter().filter(same_metric).count() > 1 {
            self.scan_soon(core);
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
                self.scan_soon(core);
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
            // Deleting an object also removes routes that use it.
            KernelNotice::Event(Event::Nexthop { .. })
                if (self.uses_objects && self.learns()) || core.krt_objects_are_lost() =>
            {
                self.scan_soon(core)
            }
            KernelNotice::Event(Event::Addr { new, addr }) => self.address_changed(core, *new, addr.index),
            KernelNotice::Event(_) => {}
            KernelNotice::Overrun => self.scan_soon(core),
        }
    }

    /// The kernel removes routes of an interface with its last address, and next hops
    /// may be usable again with a new one. It does not notify about that.
    fn address_changed(&mut self, core: &mut Core, new: bool, ifindex: u32) {
        if new && (self.has_unusable || self.has_refused(core)) {
            self.scan_soon(core);
        } else if !new && self.learns() && !self.lost_addrs.contains(&ifindex) {
            // Many addresses may be removed at once, but there may be many routes, too.
            self.lost_addrs.push(ifindex);
            if let Some(t) = self.lost_timer {
                let when = core.now() + SCAN_DELAY;
                core.timer_set_min(t, when);
            }
        }
    }
    /// Scan if some routes might have been removed with addresses.
    fn check_lost_addrs(&mut self, core: &mut Core) {
        let ifaces = std::mem::take(&mut self.lost_addrs);
        let is_there = |h: &Nexthop| h.iface.as_ref().is_some_and(|i| ifaces.contains(&i.index.get()));
        if self.aliens.iter().any(|(_, r)| r.attrs.nh.iter().any(is_there)) {
            // One delay has passed already.
            self.scan_within(core, delay_after(self.scan_cost) - SCAN_DELAY);
        }
    }

    fn kernel_table(&self) -> Option<KernelTable> {
        let family = match self.cf.net_type? {
            NetType::Ip4 => Family::Ip4,
            NetType::Ip6 | NetType::Ip6Sadr => Family::Ip6,
            NetType::Mpls => Family::Mpls,
            _ => return None,
        };
        Some((family, self.config().table_number()))
    }
    /// Before any protocol starts, others have to know what the kernel can do with labels, and
    /// nobody may take those which the previous daemon has left.
    fn init_labels(&mut self, core: &mut Core) {
        // An instance which is at work goes on until this one can replace it.
        if !self.cf.disabled && self.kernel_table() == Some(LABEL_TABLE) && core.mpls_kernel().is_none() {
            self.serve_labels(core);
        }
    }
    fn serve_labels(&mut self, core: &mut Core) -> bool {
        if self.labels.is_some() {
            return true;
        }
        let id = self.id;
        let Some(mut labels) = Labels::acquire(core, id, self.config().mpls_setup) else { return false };
        let hook = move |core: &mut Core, n: &MplsNotice| match n {
            MplsNotice::Iface(i) => {
                core.with_proto::<Kernel, _>(id, |p, core| p.check_label_iface(core, i));
            }
            MplsNotice::Relabelled => scan(core, id),
        };
        labels.serve(core, Rc::new(hook));
        labels.find_old(core);
        self.labels = Some(labels);
        true
    }
    fn check_label_iface(&mut self, core: &mut Core, i: &Iface) {
        // When the daemon ends, others end first. Before a restart, routes stay for their neighbors, and so must this.
        let is_end = core.config.as_ref().is_some_and(|c| c.shutdown);
        if let Some(l) = self.labels.as_mut().filter(|_| self.table.is_some() && !is_end) {
            l.check_iface(core, i);
        }
    }

    fn hand_over_labels(&mut self, core: &mut Core) {
        core.krt_flush();
        let mut walk = FibWalk::default();
        let mut owned = vec![];
        let skip = Bmap::new();
        while let Some(n) = self.next_installed(core, &mut walk, &skip) {
            let Some(r) = self.exported(core, &n) else { continue };
            if self.sync.borrow().test(r.id) && !self.reserved(&n) {
                owned.extend(self.encode(core, &n, &r).map(Route::as_reported));
            }
        }
        if let Some(labels) = self.labels.take() {
            labels.hand_over(core, owned.into_iter());
        }
    }

    /// Take over the kernel table and begin work, unless another instance has
    /// it (`krt_sys_start`).
    fn attach(&mut self, core: &mut Core) -> bool {
        let Some(table) = self.kernel_table() else { return false };
        let number = table.1;
        if let Some(other) = core.krt_watcher_of(table) {
            let name = |p: ProtoId| core.protos[p].name.clone();
            log_err!("{}: Kernel table {number} already registered by {}", name(self.id), name(other));
            return false;
        }
        if table == LABEL_TABLE && !self.serve_labels(core) {
            return false;
        }
        if !core.krt_open() {
            return false;
        }
        self.table = Some(table);
        self.has_inherited = self.config().has_inherited.take();
        if let Some(l) = &mut self.labels {
            l.check(core);
        }
        if table.0 != Family::Mpls {
            core.krt_objects_join(table);
        }
        let id = self.id;
        let watch = move |core: &mut Core, n: &KernelNotice| {
            core.with_proto::<Kernel, _>(id, |p, core| p.notice(core, n));
        };
        core.krt_watch(id, EventKinds::NEXTHOP | EventKinds::ADDR | EventKinds::LINK, Rc::new(watch));
        let watch = move |core: &mut Core, is_new: bool, r: &Route| {
            core.with_proto::<Kernel, _>(id, |p, core| p.notified(core, is_new, r));
        };
        core.krt_watch_routes(id, table, Rc::new(watch));
        update_rx_buffer(core);

        let hook = Rc::new(move |core: &mut Core| scan_timer(core, id));
        let timer = core.timer_new(Owner::Proto(id), self.config().scan_time, Btime(0), hook);
        self.timer = Some(timer);
        self.scan_within(core, SCAN_DELAY);
        let check = proto_hook(id, |p: &mut Kernel, core| p.verify_conflicts(core));
        self.check_event = Some(core.event_new(Owner::Proto(id), check));
        let retry = proto_hook(id, |p: &mut Kernel, core| p.scan_within(core, RETRY_DELAY));
        self.retry_event = Some(core.event_new(Owner::Proto(id), retry));
        let check = proto_hook(id, |p: &mut Kernel, core| p.check_lost_addrs(core));
        self.lost_timer = Some(core.timer_new(Owner::Proto(id), Btime(0), Btime(0), check));
        // New labels have routes at once, as they are announced during the recovery.
        if core.protos[id].gr_recovery && self.config().graceful_restart && table.0 != Family::Mpls {
            if let Some(ch) = self.main {
                core.channels[ch].gr_wait = true;
            }
        }
        true
    }
}

/// Packets with an unknown label are dropped. That is the same as a route for this label which leads
/// nowhere, and the kernel refuses such a route.
fn is_unknown_label(n: &NetAddr, r: &Rte) -> bool {
    matches!(n, NetAddr::Mpls { .. }) && r.attrs.dest != Rtd::Unicast
}

/// Can a new route be installed by one request instead of the old one?
/// (`nl_allow_replace`)
///
/// A route is identified by its network and metric in the kernel. With another
/// metric, the new route would be just added.
///
/// Replacement of IPv6 routes is reliable only for regular ones. With other
/// types and with device routes, older kernels end up with both routes.
///
/// There is just one MPLS route for a label, and Linux replaces it at once by any other
/// (mpls_route_update).
fn may_replace(family: Family, new: &Route, old_metric: u32) -> bool {
    match family {
        Family::Mpls => true,
        _ if new.reported_priority() != old_metric => false,
        Family::Ip4 => true,
        // Kernels which have objects do it right.
        Family::Ip6 if new.nh_id.is_some() => true,
        Family::Ip6 => new.nexthops.first().is_some_and(|nh| !nh.gw.is_zero()),
    }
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
    core.krt_update_rx_buffer(|cf| {
        let kernels = cf.protos.iter().filter(|c| c.class.id == ProtoClassId::Kernel && !c.disabled);
        kernels.map(|c| c.spec::<KernelConfig>().rx_buffer).max().unwrap_or(0)
    });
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
        for t in [self.timer.take(), self.lost_timer.take()].into_iter().flatten() {
            core.timer_free(t);
        }
        self.lost_addrs.clear();
        for ev in [self.check_event.take(), self.retry_event.take()].into_iter().flatten() {
            core.event_free(ev);
        }
        self.checking.clear();
        self.due.set(None);
        // Nothing was installed before the first scan.
        let has_routes =
            matches!(self.state, InstallState::Exclusive | InstallState::Reconciled) || self.has_inherited;
        let is_end = (has_routes || self.labels.is_some()) && self.flush_at_shutdown(core);
        if !is_end && self.labels.is_some() && self.table.is_some() {
            self.hand_over_labels(core);
        }
        if has_routes && is_end {
            if self.state == InstallState::Exclusive {
                core.krt_flush();
                self.flush(core);
            }
            if self.state == InstallState::Reconciled && self.labels.is_none() {
                self.flush(core);
            } else if self.has_inherited || self.labels.is_some() {
                self.flush_found(core);
            }
        }
        core.krt_unwatch(self.id);
        core.mpls_serve_no_more(self.id);
        let labels = self.labels.take().filter(|_| is_end && self.table.is_some());
        if let Some(table) = self.table.take() {
            core.krt_unwatch_routes(table);
            core.krt_objects_leave(table, has_routes && is_end);
            core.defer(start_waiting);
        }
        self.state = InstallState::Feeding;
        (self.reload, self.failures) = (None, 0);
        self.has_inherited = false;
        core.krt_flush();
        if let Some(l) = labels {
            l.restore_settings(core);
        }
        if let Some(ch) = self.main {
            core.rt_forget_refused(core.channels[ch].table, self.id);
        }
        self.sync.borrow_mut().reset();
        self.rewritten.clear();
        self.tried.reset();
        self.metrics.clear();
        self.aliens.clear();
        self.last_aliens = LastAliens::default();
        self.has_seen_others = false;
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
        self.has_inherited |= n.has_inherited.take();
        self.labels.iter_mut().for_each(|l| l.configure(core, n.mpls_setup));
        // The preference may be different.
        self.last_aliens = LastAliens::default();
        if o.scan_time != n.scan_time {
            self.restart_timer(core);
        }
        if n.learn == Learn::None {
            for net in self.aliens.clear() {
                self.announce(core, net, None);
            }
            self.finish_reload(core);
        } else if o.learn != n.learn {
            if let Some(ch) = self.main {
                self.reload.get_or_insert(Reload::Learn);
                core.channel_set_import_pending(ch, true);
                self.scan_now(core);
            }
        }
        true
    }

    /// `krt_preexport`
    fn preexport(&mut self, _core: &mut Core, _ch: ChannelId, n: &NetAddr, r: &Rte) -> PreExport {
        if r.src.proto == self.id || r.attrs.dest == Rtd::None || is_unknown_label(n, r) {
            PreExport::Reject
        } else {
            PreExport::Process
        }
    }
    /// `krt_rt_notify`
    fn rt_notify(
        &mut self,
        core: &mut Core,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
    ) {
        // All routes were handled by the shutdown already.
        if core.config.as_ref().is_some_and(|c| c.shutdown) {
            return;
        }
        self.checking.remove(n);
        self.rewritten.remove(n);
        for r in new.iter().chain(&old) {
            self.tried.clear(r.id);
        }
        match self.state {
            InstallState::Feeding | InstallState::Ready => {}
            InstallState::Exclusive => {
                if let Some(old) = old {
                    self.remove_exclusive(core, n, old);
                }
                self.install(core, n, new, false);
            }
            InstallState::Reconciled if self.labels.is_some() && old.is_some() => {
                // Linux deletes or replaces by label even if another protocol
                // has taken it over. Check ownership once for the whole batch.
                core.krt_flush();
                for r in new.iter().chain(&old) {
                    self.sync.borrow_mut().clear(r.id);
                }
                if new.is_none() {
                    self.metrics.remove(n);
                    core.rt_set_refused(core.channels[ch].table, n, self.id, false);
                }
                self.scan_now(core);
            }
            InstallState::Reconciled => {
                if new.zip(old).is_some_and(|(new, old)| self.update_existing(core, n, new, old)) {
                    return;
                }
                let has_old = old.is_some_and(|r| self.is_ours(core, n, r));
                if let Some(old) = old {
                    self.sync.borrow_mut().clear(old.id);
                }
                self.install(core, n, new, has_old);
            }
        }
    }
    /// `krt_if_notify`. The kernel removes routes to an interface which went down,
    /// often without a notification.
    fn if_notify(&mut self, core: &mut Core, change: IfChange, i: &Rc<Iface>) {
        if change.contains(IfChange::UP) {
            // It may be a new one with the usual settings.
            self.check_label_iface(core, i);
        }
        if change.contains(IfChange::DOWN) && self.learns() {
            self.down_scans = DOWN_SCANS;
            self.scan_now(core);
        } else if change.intersects(IfChange::UP | IfChange::LINK) && (self.has_unusable || self.has_refused(core)) {
            self.scan_soon(core);
        }
    }
    /// `krt_reload_routes`
    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {
        if self.learns() {
            self.reload = Some(Reload::Policy);
            core.channel_set_import_pending(ch, true);
            self.scan_now(core);
        }
    }
    /// `krt_feed_end`
    fn feed_end(&mut self, core: &mut Core, _ch: ChannelId) {
        if self.state == InstallState::Feeding {
            self.state = InstallState::Ready;
        }
        self.scan_now(core);
    }
    /// `krt_get_sync_error`
    fn sync_error(&self, core: &Core, r: &Rte) -> bool {
        let exported = self.main.is_some_and(|c| core.channels[c].export_map.test(r.id));
        core.protos[self.id].state == PState::Up && exported && !self.sync.borrow().test(r.id)
    }

    /// `krt_dump`
    fn dump(&self, _core: &Core, out: &mut Dump<'_>) {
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
    use bird_core::sys::netlink::RouteNexthop;
    use bird_testkit::Lab;

    fn route(net: u8, gw: &str) -> Route {
        let mut r = Route::new(NetAddr::ip4(Ip4::new(10, net, 0, 0), 16), 254);
        (r.protocol, r.priority) = (libc::RTPROT_STATIC, 5);
        r.nexthops.push(RouteNexthop { gw: IpAddr::parse(gw).unwrap(), ifindex: 7, ..Default::default() });
        r
    }

    /// A retry remains possible even when periodic scans are disabled.
    #[test]
    fn incomplete_scans() {
        let mut lab = Lab::new(&[&KERNEL]);
        lab.configure("protocol kernel k { disabled; learn; scan time 0; ipv4; }");
        lab.iface("eth0", 7, &["192.0.2.1/24"]);
        let id = lab.proto("k").id;
        let r = route(1, "192.0.2.9");
        lab.run(|core| {
            core.with_proto::<Kernel, _>(id, |p, core| {
                let timer = core.timer_new(Owner::Proto(id), Btime::ZERO, Btime::ZERO, Rc::new(|_| {}));
                p.timer = Some(timer);
                p.scan_start(core);
                p.scan_route(core, &r, &mut Bmap::new());
                p.scan_end(core, &Ok(()));
                assert_eq!(p.aliens.routes(&r.net).len(), 1);

                p.reload_routes(core, p.main.unwrap());
                for i in 0..16 {
                    core.timer_stop(timer);
                    p.scan_start(core);
                    let err = if (7..14).contains(&i) {
                        DumpError::Failed(bird_core::sys::netlink::NlError::new(libc::EIO))
                    } else {
                        DumpError::Interrupted
                    };
                    p.scan_end(core, &Err(err));
                    assert_eq!(p.aliens.routes(&r.net).len(), 1, "attempt {i}");
                    assert!(p.reload.is_some());
                    assert!(core.timer_active(timer));
                    assert!(core.timer_remains(timer) > Btime::ZERO);
                }
                p.scan_start(core);
                p.scan_end(core, &Ok(()));
                assert!(p.aliens.routes(&r.net).is_empty());
                assert!(p.reload.is_none());
            })
            .unwrap();
        });
    }

    bird_core::sys::netns_tests! {
        /// A withdrawal can fail before the kernel even sees the request.
        /// The export has gone, so recovery must not rely on a live route ID.
        fn failed_withdrawal() {
            use bird_core::sys::testns::cmd;

            let mut lab = Lab::new(&[&KERNEL]);
            lab.configure("protocol kernel k { scan time 0; ipv4; }");
            lab.core.krt_unwatch_routes((Family::Ip4, 254));
            cmd("ip route add blackhole 10.1.0.0/16 proto bird metric 32");
            let mut old = Route::new(NetAddr::ip4(Ip4::new(10, 1, 0, 0), 16), 254);
            old.priority = 32;
            let mut req = old.delete_request();
            req.attr(libc::RTA_MULTIPATH, &vec![0; 1 << 16]); // too large to encode
            let id = lab.proto("k").id;
            lab.core.with_proto::<Kernel, _>(id, |p, core| p.request_delete(core, req)).unwrap();
            lab.settle();
            assert!(cmd("ip route show proto bird").contains("10.1.0.0/16"));
            lab.advance(Btime::secs(10));
            assert!(cmd("ip route show proto bird").is_empty());
        }

        /// Simulate a failing dump socket with a live request socket. Neither
        /// a conflict nor a retry may overwrite the route of another writer.
        fn exclusive_startup() {
            use bird_core::sys::testns::cmd;
            use bird_proto_static::STATIC;

            let mut lab = Lab::new(&[&KERNEL, &STATIC]);
            lab.configure(
                "protocol kernel k { scan time 0; ipv4 { export all; }; }
                 protocol static initial { disabled; ipv4; route 10.1.0.0/16 blackhole; }
                 protocol static live { disabled; ipv4; route 10.2.0.0/16 blackhole; route 10.3.0.0/16 blackhole; }",
            );
            let id = lab.proto("k").id;
            let ours = || cmd("ip route show proto bird");
            let theirs = || cmd("ip route show proto static");
            cmd("ip route add unreachable 10.3.0.0/16 proto static metric 32");
            // Recreate the initial feed, then supply failures instead of a dump.
            lab.core.with_proto::<Kernel, _>(id, |p, _| p.state = InstallState::Feeding).unwrap();
            lab.command("enable initial");
            assert!(ours().is_empty());
            lab.run(|core| {
                core.with_proto::<Kernel, _>(id, |p, core| {
                    p.feed_end(core, p.main.unwrap());
                    for _ in 0..8 {
                        core.timer_stop(p.timer.unwrap());
                        p.scan_start(core);
                        let err = bird_core::sys::netlink::NlError::new(libc::EIO);
                        p.scan_end(core, &Err(DumpError::Failed(err)));
                        core.krt_flush();
                    }
                }).unwrap();
            });
            assert!(ours().contains("blackhole 10.1.0.0/16"));
            lab.command("enable live");
            assert!(ours().contains("blackhole 10.2.0.0/16"));
            assert!(theirs().contains("unreachable 10.3.0.0/16"));
            lab.command("disable live");
            assert!(!ours().contains("10.2.0.0/16"));
            assert!(theirs().contains("unreachable 10.3.0.0/16"));
            lab.command("disable k");
            assert!(ours().is_empty());
        }

        /// Changing the period must not discard a resync owed after lost events.
        fn resync_survives_reconfigure() {
            use bird_core::sys::testns::cmd;
            use bird_proto_static::STATIC;

            let mut lab = Lab::new(&[&KERNEL, &STATIC]);
            let config = |period| format!(
                "protocol kernel k {{ scan time {period}; ipv4 {{ export all; }}; }}
                 protocol static a {{ ipv4; route 10.1.0.0/16 blackhole; }}"
            );
            lab.configure(&config(30));
            let id = lab.proto("k").id;
            lab.core.krt_unwatch_routes((Family::Ip4, 254));
            for period in [0, 60, 30] {
                cmd("ip route del blackhole 10.1.0.0/16 metric 32");
                lab.core.with_proto::<Kernel, _>(id, |p, core| p.notice(core, &KernelNotice::Overrun)).unwrap();
                lab.configure(&config(period));
                Lab::skip_time(Btime::secs(2));
                lab.settle();
                assert!(cmd("ip route show proto bird").contains("blackhole 10.1.0.0/16"));
            }
        }

        /// A real write socket stays open while the dump socket has failed.
        fn interrupted_kernel_scan() {
            use bird_core::sys::testns::cmd;

            let mut lab = Lab::new(&[&KERNEL]);
            lab.configure("protocol kernel k { learn; scan time 0; ipv4; }");
            lab.iface("eth0", 7, &["192.0.2.1/24"]);
            let id = lab.proto("k").id;
            let old = route(1, "192.0.2.9");
            let new = Route { replace: true, ..route(1, "192.0.2.10") };
            let stray = Route {
                ty: libc::RTN_BLACKHOLE,
                priority: 32,
                ..Route::new(NetAddr::ip4(Ip4::new(10, 3, 0, 0), 16), 254)
            };
            let scan = |lab: &mut Lab, rows: &[&Route], result| {
                lab.core.with_proto::<Kernel, _>(id, |p, core| {
                    p.scan_start(core);
                    for route in rows {
                        p.scan_route(core, route, &mut Bmap::new());
                    }
                    p.scan_end(core, &result);
                }).unwrap();
                lab.settle();
            };
            scan(&mut lab, &[&old], Ok(()));
            cmd("ip route add blackhole 10.3.0.0/16 proto bird metric 32");
            scan(&mut lab, &[&new, &stray], Err(DumpError::Interrupted));
            assert!(cmd("ip route show proto bird").contains("10.3.0.0/16"));
            assert_eq!(lab.routes("master4"), ["10.1.0.0/16 unicast 192.0.2.9%eth0 [k]"]);
            // Replacement and deletion were queued on the notification socket.
            for add in [true, false] {
                lab.core.with_proto::<Kernel, _>(id, |p, core| p.notified(core, add, &new)).unwrap();
                lab.settle();
            }
            assert!(lab.routes("master4").is_empty());
            scan(&mut lab, &[&stray], Ok(()));
            assert!(cmd("ip route show proto bird").is_empty());
        }
    }

    #[test]
    fn delays_of_scans() {
        assert_eq!(delay_after(Btime(0)), SCAN_DELAY);
        assert_eq!(delay_after(Btime::millis(100)), SCAN_DELAY);
        assert_eq!(delay_after(Btime::secs(2)), Btime::secs(10));
    }

    #[test]
    fn replacement_by_one_request() {
        let to = |net: NetAddr, gw: &str| {
            let mut r = Route::new(net, 254);
            (r.priority, r.nexthops) = (32, route(1, gw).nexthops);
            r
        };
        let v6 = |gw: &str| to(NetAddr::ip6(Ip6::NONE, 0), gw);
        let label = |gw: &str| to(NetAddr::Mpls { label: 100 }, gw);
        let direct = "0.0.0.0";
        let v4 = |gw: &str| to(route(1, gw).net, gw);
        assert!(may_replace(Family::Ip4, &v4("192.0.2.1"), 32) && may_replace(Family::Ip4, &v4(direct), 32));
        assert!(may_replace(Family::Ip6, &v6("fe80::1"), 32) && !may_replace(Family::Ip6, &v6("::"), 32));
        // The other one would stay.
        assert!(!may_replace(Family::Ip4, &v4("192.0.2.1"), 5));
        assert!(!may_replace(Family::Ip6, &v6("fe80::1"), 5));
        // There are no metrics of MPLS routes.
        assert!(may_replace(Family::Mpls, &label("192.0.2.1"), 0));
        assert!(may_replace(Family::Mpls, &label(direct), 0));
    }

    /// Attributes of the previous route are used only when nothing else has changed.
    #[test]
    fn remembered_attributes() {
        let mut lab = Lab::new(&[&KERNEL]);
        lab.configure("protocol kernel k { disabled; learn; ipv4; }");
        lab.iface("eth0", 7, &["192.0.2.1/24"]);
        let learn = |lab: &mut Lab, r: &Route, gone| {
            let id = lab.proto("k").id;
            lab.run(|core| core.with_proto::<Kernel, _>(id, |p, core| p.alien(core, r, gone)).flatten())
        };
        let iface = |a: &Alien| a.attrs.nh[0].iface.as_ref().map(|i| i.name.clone()).unwrap_or_default();
        let first = learn(&mut lab, &route(1, "192.0.2.9"), false).unwrap();
        let next = learn(&mut lab, &route(2, "192.0.2.9"), false).unwrap();
        assert!(Rc::ptr_eq(&first.attrs, &next.attrs) && iface(&first) == "eth0");
        assert_eq!(learn(&mut lab, &route(2, "192.0.2.10"), false).unwrap().attrs.nh[0].gw, "192.0.2.10".parse_ip());

        // Any property of the route matters.
        let base = route(1, "192.0.2.9");
        let known = learn(&mut lab, &base, false).unwrap();
        let changes: [fn(&mut Route); 7] = [
            |r| r.priority = 6,
            |r| r.protocol = libc::RTPROT_BOOT,
            |r| r.scope = libc::RT_SCOPE_SITE,
            |r| r.realm = 1,
            |r| r.prefsrc = Some("192.0.2.1".parse_ip()),
            |r| r.metrics.push((2, bird_core::sys::netlink::Metric::Num(1400))),
            |r| r.nexthops[0].onlink = true,
        ];
        for change in changes {
            let mut r = base.clone();
            change(&mut r);
            assert_ne!(learn(&mut lab, &r, false).unwrap(), known, "{r:?}");
            assert_eq!(learn(&mut lab, &base, false).unwrap(), known);
        }

        // An address of this router cannot be a next hop.
        lab.iface("eth0", 7, &["192.0.2.1/24", "192.0.2.9/24"]);
        assert_eq!(learn(&mut lab, &base, false), None);
        // The same index of another interface
        lab.iface_delete("eth0");
        assert_eq!(learn(&mut lab, &base, false), None);
        lab.iface("eth1", 7, &["192.0.2.1/24"]);
        assert_eq!(iface(&learn(&mut lab, &base, false).unwrap()), "eth1");

        // A dead next hop is left out of a live route, but not of a removed one.
        let mut r = route(1, "192.0.2.9");
        r.nexthops.push(RouteNexthop { dead: true, ..route(1, "192.0.2.8").nexthops[0].clone() });
        assert_eq!(learn(&mut lab, &r, false).unwrap().attrs.nh.len(), 1);
        assert_eq!(learn(&mut lab, &r, true).unwrap().attrs.nh.len(), 2);
        assert_eq!(learn(&mut lab, &r, false).unwrap().attrs.nh.len(), 1);

        // The same for a next hop on an interface which is down, but which the kernel has not
        // marked yet.
        lab.iface("eth2", 8, &["198.51.100.1/24"]);
        let mut r = route(1, "192.0.2.9");
        r.nexthops.push(RouteNexthop { ifindex: 8, ..route(1, "198.51.100.2").nexthops[0].clone() });
        assert_eq!(learn(&mut lab, &r, false).unwrap().attrs.nh.len(), 2);
        lab.iface_flags("eth2", 8, IfFlags::empty(), &["198.51.100.1/24"]);
        for _ in 0..2 {
            let live = learn(&mut lab, &r, false).unwrap();
            assert_eq!((live.attrs.nh.len(), iface(&live)), (1, "eth1".to_string()));
            assert_eq!(learn(&mut lab, &r, true).unwrap().attrs.nh.len(), 2);
        }
        lab.iface("eth2", 8, &["198.51.100.1/24"]);
        assert_eq!(learn(&mut lab, &r, false).unwrap().attrs.nh.len(), 2);
    }

    trait ParseIp {
        fn parse_ip(&self) -> IpAddr;
    }
    impl ParseIp for str {
        fn parse_ip(&self) -> IpAddr {
            IpAddr::parse(self).unwrap()
        }
    }
}
