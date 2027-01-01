//! Connection to the OS kernel shared by protocols `device`, `kernel` and
//! `bridge` (socket part of `sysdep/linux/netlink.c`).
//!
//! There are three netlink sockets: one for requests, one for dumps, so that
//! routes may be changed while a dump is running, and one for notifications.
//! Messages are translated to [`Event`]; protocols say by
//! [`Core::krt_watch`] which ones they want to hear about.

mod objects;

use crate::channel::ChannelId;
use crate::conf::Config;
use crate::evloop::{EventId, Owner, TimerId};
use crate::log::RateLimit;
use crate::proto::ProtoId;
use crate::sock::{SkType, SockHooks, SockParams};
use crate::{log_err, log_info, log_rl, log_warn, Core};
use bird_lib::bits::Bmap;
use bird_lib::{Btime, NetAddr};
use bird_sys::netlink::route::{dump_routes, get_nexthop};
use bird_sys::netlink::{
    Batch, DumpError, Event, EventError, EventSocket, Events, Family, Msg, NexthopObject, NlError, NlSocket,
    Request, Route, RouteError,
};
use hashbrown::HashMap;
use libc::{ENOBUFS, ENOENT, ENOTCONN, ESRCH};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::os::fd::AsRawFd;
use std::rc::{Rc, Weak};

bitflags::bitflags! {
    /// Kinds of notifications.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct EventKinds: u8 {
        const LINK = 1;
        const ADDR = 2;
        const ROUTE = 4;
        /// Next hop objects.
        const NEXTHOP = 8;
        /// Forwarding databases of bridges.
        const FDB = 16;
        /// VLANs of bridge ports.
        const VLAN = 32;
    }
}

impl EventKinds {
    fn of(e: &Event) -> EventKinds {
        match e {
            Event::Link { .. } => EventKinds::LINK,
            Event::Addr { .. } => EventKinds::ADDR,
            Event::Route { .. } => EventKinds::ROUTE,
            Event::Nexthop { .. } => EventKinds::NEXTHOP,
            Event::Fdb { .. } => EventKinds::FDB,
            Event::Vlans { .. } => EventKinds::VLAN,
        }
    }
    /// Multicast groups of netlink (`RTNLGRP_*`).
    fn groups(self) -> &'static [u32] {
        match self {
            EventKinds::LINK | EventKinds::VLAN => &[libc::RTNLGRP_LINK],
            EventKinds::ADDR => &[libc::RTNLGRP_IPV4_IFADDR, libc::RTNLGRP_IPV6_IFADDR],
            EventKinds::ROUTE => &[libc::RTNLGRP_IPV4_ROUTE, libc::RTNLGRP_IPV6_ROUTE, libc::RTNLGRP_MPLS_ROUTE],
            EventKinds::NEXTHOP => &[libc::RTNLGRP_NEXTHOP],
            EventKinds::FDB => &[libc::RTNLGRP_NEIGH],
            _ => &[],
        }
    }
}

/// What a hook registered by [`Core::krt_watch`] gets. Lost notifications are reported to
/// all of them.
// Few of them wait at any time.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum KernelNotice {
    Event(Event),
    /// Some notifications were lost, state of the kernel has to be read again.
    Overrun,
}
pub type KernelHook = Rc<dyn Fn(&mut Core, &KernelNotice)>;
/// Gets routes which were added (`true`) or removed.
pub type RouteHook = Rc<dyn Fn(&mut Core, bool, &Route)>;
/// Family and number of a routing table of the kernel
pub type KernelTable = (Family, u32);

/// Where to note whether the kernel has accepted a request
pub enum Accepted {
    Route(InstalledRoute),
    /// A next hop object with this number is created.
    Object(u32),
    /// A failed withdrawal needs a fresh scan, even if its RIB entry is gone.
    RescanOnError(EventId),
    /// The function gets the results in the order of requests. It must not use anything
    /// borrowed when requests are made.
    Hook(Rc<dyn Fn(bool)>),
    /// Same ordered receipts, with a coalesced wakeup on failure.
    HookWithRetry(Rc<dyn Fn(bool)>, EventId),
}

/// Route which is being installed.
pub struct InstalledRoute {
    /// The bit with the number `id` is set when the route is accepted.
    pub accepted: Rc<RefCell<Bmap>>,
    pub id: u32,
    pub net: NetAddr,
    /// Channel by which the protocol has got it
    pub channel: ChannelId,
    /// Request a later retry if this export is still current.
    pub retry: Option<EventId>,
}

/// Request which waits for others to be sent together.
struct Queued {
    accepted: Option<Accepted>,
    ignore_missing: bool,
}
impl Queued {
    /// Note the result, `None` for success.
    fn finish(self, core: &mut Core, error: Option<&NlError>) {
        if error.is_some() {
            if let Some(Accepted::RescanOnError(ev) | Accepted::HookWithRetry(_, ev)) = self.accepted {
                if !core.event_active(ev) {
                    core.event_schedule(ev);
                }
            }
        }
        match self.accepted {
            // EEXIST can be a route that discards packets or sends them
            // to another destination. Only a positive receipt confirms ours.
            Some(Accepted::Route(r)) => core.rt_note_installation(&r, error.is_some()),
            Some(Accepted::Object(id)) if error.is_some() => core.krt.objects.refused(id),
            Some(Accepted::Object(_)) => {}
            Some(Accepted::Hook(hook) | Accepted::HookWithRetry(hook, _)) => hook(error.is_none()),
            Some(Accepted::RescanOnError(_)) | None => {}
        }
    }
}

struct Watcher {
    pid: ProtoId,
    kinds: EventKinds,
    hook: KernelHook,
}


/// Sockets and state of the connection.
pub struct KernelLink {
    requests: Option<NlSocket>,
    dumps: Option<NlSocket>,
    batch: Batch,
    /// What the batch consists of.
    queued: Vec<Queued>,
    events: Option<EventSocket>,
    /// Notifications which wait for consequences of those received before them
    waiting: VecDeque<KernelNotice>,
    /// The kernel does not filter dumps of routes by table.
    all_tables: bool,
    /// Confirmed multicast subscriptions of the event socket.
    joined: Vec<u32>,
    join_retry: Option<TimerId>,
    watchers: Vec<Watcher>,
    /// Who wants to know about routes, by the kernel table. There may be hundreds of tables
    /// and a lot of notifications.
    tables: HashMap<KernelTable, (ProtoId, RouteHook)>,
    /// Memory for routes of one datagram
    routes: Vec<Route>,
    /// Configured size of the receive buffer, `None` before the first
    /// configuration.
    rx_buffer: Option<u32>,
    /// The size was set for this one.
    last_config: Weak<Config>,
    error_limit: RateLimit,
    /// Next hop objects seen in routes, updated by notifications. Those which do not exist any
    /// more are forgotten: some programs give a new number to every object.
    nexthops: HashMap<u32, NexthopObject>,
    /// Those made by this daemon
    objects: objects::Objects,
}

impl Default for KernelLink {
    fn default() -> Self {
        KernelLink {
            requests: None,
            dumps: None,
            batch: Batch::default(),
            queued: vec![],
            events: None,
            waiting: VecDeque::new(),
            all_tables: false,
            joined: vec![],
            join_retry: None,
            watchers: vec![],
            tables: HashMap::new(),
            routes: vec![],
            rx_buffer: None,
            last_config: Weak::new(),
            error_limit: RateLimit::log_default(),
            nexthops: HashMap::new(),
            objects: Default::default(),
        }
    }
}

impl KernelLink {
    /// Keep the memory of next hop objects up to date.
    fn update_nexthops(&mut self, e: &Event) {
        self.objects.note(e);
        match e {
            Event::Nexthop { id, obj: Some(new) } => {
                if let Some(o) = self.nexthops.get_mut(id) {
                    o.clone_from(new);
                }
            }
            Event::Nexthop { id, obj: None } => _ = self.nexthops.remove(id),
            // The kernel removes objects of an interface which goes down, also from groups, and does
            // not tell it.
            Event::Link { new, link } if !*new || link.flags & READY != READY => {
                self.nexthops.retain(|_, o| match o {
                    NexthopObject::Single(n) => n.ifindex != link.index,
                    NexthopObject::Group(_) => false,
                    NexthopObject::Blackhole | NexthopObject::Other => true,
                });
            }
            _ => return,
        }
        if crate::is_sparse(self.nexthops.len(), self.nexthops.capacity()) {
            self.nexthops.shrink_to_fit();
        }
    }
}
/// Flags of an interface which is up and has a carrier.
const READY: u32 = (libc::IFF_UP | libc::IFF_RUNNING) as u32;

/// How many times notifications are read in one step of the main loop
const MAX_READS: u32 = 16;
/// Limits of requests sent at once. The memory for answers of the kernel is limited, and all
/// of the requests may fail.
pub const BATCH_MAX: usize = 128;
const BATCH_SIZE_MAX: usize = 32768;
/// Routes of a dump processed at once
const ROUTES_TOGETHER: usize = 16;
/// Attempts to get a consistent dump.
const DUMP_ATTEMPTS: u32 = 5;

fn route_group(family: Family) -> u32 {
    match family {
        Family::Ip4 => libc::RTNLGRP_IPV4_ROUTE,
        Family::Ip6 => libc::RTNLGRP_IPV6_ROUTE,
        Family::Mpls => libc::RTNLGRP_MPLS_ROUTE,
    }
}

impl Core {
    /// Open sockets for requests and dumps unless they are open (`nl_open`).
    pub fn krt_open(&mut self) -> bool {
        if self.krt.requests.is_some() && self.krt.dumps.is_some() {
            return true;
        }
        let (requests, dumps) = match (NlSocket::open(), NlSocket::open()) {
            (Ok(r), Ok(d)) => (r, d),
            (Err(e), _) | (_, Err(e)) => {
                log_err!("Unable to open rtnetlink socket: {}", NlError::from(e));
                return false;
            }
        };
        let _ = requests.set_strict_check();
        if dumps.set_strict_check().is_err() {
            log_warn!("KRT: Netlink strict checking failed, will scan all tables at once");
            self.krt.all_tables = true;
        }
        self.krt.requests = Some(requests);
        self.krt.dumps = Some(dumps);
        true
    }

    /// Get notifications of given kinds for a protocol. It replaces the
    /// previous registration of the same protocol.
    pub fn krt_watch(&mut self, pid: ProtoId, kinds: EventKinds, hook: KernelHook) {
        self.krt_unwatch(pid);
        self.krt.watchers.push(Watcher { pid, kinds, hook });
        self.krt_join(kinds.iter().flat_map(EventKinds::groups).copied());
    }
    /// Get notifications about routes of one table, which has no other watcher.
    pub fn krt_watch_routes(&mut self, pid: ProtoId, table: KernelTable, hook: RouteHook) {
        self.krt.tables.insert(table, (pid, hook));
        self.krt_join([route_group(table.0)]);
    }
    pub fn krt_unwatch_routes(&mut self, table: KernelTable) {
        self.krt.tables.remove(&table);
    }
    /// The protocol which watches routes of the table
    pub fn krt_watcher_of(&self, table: KernelTable) -> Option<ProtoId> {
        self.krt.tables.get(&table).map(|w| w.0)
    }
    fn krt_join(&mut self, groups: impl IntoIterator<Item = u32>) {
        if self.krt.events.is_none() {
            self.krt_open_events();
        }
        let mut missed = false;
        for group in groups {
            if self.krt.joined.contains(&group) {
                continue;
            }
            let Some(events) = &self.krt.events else {
                missed = true;
                break;
            };
            match events.join(group) {
                Ok(()) => self.krt.joined.push(group),
                Err(e) => {
                    log_rl!(&mut self.krt.error_limit, Warn, "Cannot join netlink group {group}: {e}");
                    missed = true;
                }
            }
        }
        if missed {
            let retry = match self.krt.join_retry {
                Some(t) => t,
                None => {
                    let t =
                        self.timer_new(Owner::Core, Btime::ZERO, Btime::ZERO, Rc::new(Core::krt_retry_joins));
                    self.krt.join_retry = Some(t);
                    t
                }
            };
            self.timer_set_min(retry, self.now() + Btime::secs(5));
        }
    }
    /// Missing subscriptions need polling even with a disabled scan timer.
    /// Resync once more on success to close the gap before subscription.
    fn krt_retry_joins(&mut self) {
        let kinds = self.krt.watchers.iter().fold(EventKinds::empty(), |a, w| a | w.kinds);
        let mut groups: Vec<_> = kinds.iter().flat_map(EventKinds::groups).copied().collect();
        groups.extend(self.krt.tables.keys().map(|(f, _)| route_group(*f)));
        groups.sort_unstable();
        groups.dedup();
        if !groups.is_empty() {
            self.krt_join(groups);
            self.krt.nexthops.clear();
            self.krt_notify(EventKinds::all(), &KernelNotice::Overrun);
        }
    }
    pub fn krt_unwatch(&mut self, pid: ProtoId) {
        self.krt.watchers.retain(|w| w.pid != pid);
    }

    /// `nl_open_async`
    fn krt_open_events(&mut self) {
        let events = match EventSocket::open() {
            Ok(e) => e,
            Err(e) => {
                log_err!("Unable to open asynchronous rtnetlink socket: {}", NlError::from(e));
                return;
            }
        };
        if self.krt_open() {
            // Without the filter, the notifications are just ignored later.
            let port = self.krt.requests.as_ref().map_or(0, NlSocket::port);
            let _ = events.ignore_own_changes(port);
        }
        let mut par = SockParams::new(SkType::Magic);
        par.fd = Some(events.as_raw_fd());
        par.hooks = SockHooks {
            rx: Some(Rc::new(|core: &mut Core, _, data: &[u8], _: &_| {
                core.krt_receive();
                data.len()
            })),
            err: Some(Rc::new(|core: &mut Core, _, errno| {
                // Reading of the pending error by the caller has cleared it.
                if errno == ENOBUFS {
                    core.krt.waiting.push_back(KernelNotice::Overrun);
                }
                core.krt_receive();
            })),
            ..Default::default()
        };
        match self.sk_open(Owner::Core, par) {
            Ok(_) => self.krt.events = Some(events),
            Err(e) => log_err!("Unable to open asynchronous rtnetlink socket: {e}"),
        }
    }

    /// Set size of the receive buffer for notifications as the present configuration wants
    /// it. Many protocols may call this, but the configuration is examined once
    /// (`nl_update_async_bufsize`).
    pub fn krt_update_rx_buffer(&mut self, size: impl FnOnce(&Config) -> u32) {
        let Some(cf) = self.config.clone() else { return };
        if self.krt.events.is_some() && !std::ptr::eq(self.krt.last_config.as_ptr(), &*cf) {
            self.krt.last_config = Rc::downgrade(&cf);
            self.krt_set_rx_buffer(size(&cf));
        }
    }
    /// Zero keeps the current size.
    pub fn krt_set_rx_buffer(&mut self, size: u32) {
        let Some(events) = &self.krt.events else { return };
        let old = self.krt.rx_buffer;
        if size == 0 || old == Some(size) {
            self.krt.rx_buffer = old.or(Some(0));
            return;
        }
        if old.is_some() {
            log_info!("KRT: Changing netlink rx buffer size to {size}");
        }
        if let Err(e) = events.set_rx_buffer(size) {
            log_warn!("KRT: Cannot set netlink rx buffer size to {size}: {}", NlError::from(e));
        }
        self.krt.rx_buffer = Some(size);
    }

    /// Process received notifications (`nl_async_hook`). Stops when some of them
    /// had consequences, as these have to be handled first.
    fn krt_receive(&mut self) {
        for _ in 0..MAX_READS {
            let may_be_more = self.krt_read();
            if !self.krt_dispatch_waiting() || !may_be_more {
                return;
            }
        }
    }
    /// Receive several notifications. Routes are passed to their protocols, unless something
    /// has to be done before that; anything else waits. Returns whether there may be more.
    fn krt_read(&mut self) -> bool {
        // Hooks for routes do not need the socket.
        let Some(mut sock) = self.krt.events.take() else { return false };
        let mut routes = std::mem::take(&mut self.krt.routes);
        let may_be_more = match sock.receive() {
            Events::Msgs(mut msgs) => {
                let port = self.krt.requests.as_ref().map(NlSocket::port);
                let mut missed = false;
                for m in &mut msgs {
                    if m.ty as i32 == libc::NLMSG_OVERRUN {
                        missed = true;
                        continue;
                    }
                    let is_route = matches!(m.ty, libc::RTM_NEWROUTE | libc::RTM_DELROUTE);
                    // Also suppress echoes if the socket filter could not be attached.
                    if is_route && Some(m.pid) == port {
                        continue;
                    }
                    let is_free = self.krt.waiting.is_empty() && self.deferred.is_empty();
                    let parsed = if is_free && is_route {
                        Route::parse_to(&m, &mut routes).map(|()| {
                            routes
                                .drain(..)
                                .for_each(|r| self.krt_dispatch_route(m.ty == libc::RTM_NEWROUTE, &r));
                        })
                    } else {
                        Event::parse(&m).map(|event| {
                            if let Some(e) = event {
                                self.krt.waiting.push_back(KernelNotice::Event(e));
                            }
                        })
                    };
                    if let Err(e) = parsed {
                        log_event_error(e);
                        missed = true;
                    }
                }
                if missed || msgs.remnant > 0 || msgs.truncated > 0 {
                    self.krt.waiting.push_back(KernelNotice::Overrun);
                }
                msgs.is_full()
            }
            Events::None => false,
            Events::Overrun => {
                self.krt.waiting.push_back(KernelNotice::Overrun);
                true
            }
            Events::Failed(e) => {
                log_err!("Netlink recvmsg: {}", NlError::from(e));
                self.krt.waiting.push_back(KernelNotice::Overrun);
                false
            }
        };
        (self.krt.events, self.krt.routes) = (Some(sock), routes);
        may_be_more
    }
    /// Returns `false` when consequences have to be handled before the rest.
    fn krt_dispatch_waiting(&mut self) -> bool {
        while self.deferred.is_empty() {
            let Some(n) = self.krt.waiting.pop_front() else {
                return true;
            };
            self.krt_dispatch(&n);
        }
        if !self.krt.waiting.is_empty() {
            self.defer(|core| _ = core.krt_dispatch_waiting());
        }
        false
    }
    fn krt_dispatch(&mut self, n: &KernelNotice) {
        let kinds = match n {
            KernelNotice::Event(Event::Route { new, route }) => return self.krt_dispatch_route(*new, route),
            KernelNotice::Event(e) => {
                self.krt.update_nexthops(e);
                EventKinds::of(e)
            }
            KernelNotice::Overrun => {
                log_warn!("Kernel dropped some netlink messages, will resync on next scan.");
                self.krt.nexthops.clear();
                self.krt.objects.forget();
                EventKinds::all()
            }
        };
        self.krt_notify(kinds, n);
    }
    fn krt_dispatch_route(&mut self, is_new: bool, r: &Route) {
        let watcher = r.family().and_then(|f| self.krt.tables.get(&(f, r.table)));
        if let Some((pid, hook)) = watcher.cloned() {
            if self.protos.contains(pid) {
                hook(self, is_new, r);
            }
        }
    }
    fn krt_notify(&mut self, kinds: EventKinds, n: &KernelNotice) {
        let list = self.krt.watchers.iter().filter(|w| w.kinds.intersects(kinds));
        let list: Vec<(ProtoId, KernelHook)> = list.map(|w| (w.pid, w.hook.clone())).collect();
        for (pid, hook) in list {
            if self.protos.contains(pid) {
                hook(self, n)
            }
        }
    }

    /// Send a request and wait until the kernel processes it. A failure is
    /// logged (`nl_exchange`). A missing object is not an error for
    /// `ignore_missing`; it is reported as ESRCH for routes and ENOENT for bridges.
    pub fn krt_request(&mut self, req: Request, ignore_missing: bool) -> Result<(), NlError> {
        match self.krt_try_request(req) {
            Err(e) if ignore_missing && matches!(e.errno, ESRCH | ENOENT) => Ok(()),
            Err(e) => {
                self.krt_log_error(&e);
                Err(e)
            }
            Ok(()) => Ok(()),
        }
    }
    /// The same when it is not known whether the kernel can do it. The caller says what a failure
    /// means.
    pub fn krt_try_request(&mut self, req: Request) -> Result<(), NlError> {
        self.krt_flush();
        let r = match &mut self.krt.requests {
            Some(s) => s.request(req),
            None => return Err(NlError::new(ENOTCONN)),
        };
        self.krt_log_warnings();
        r
    }

    /// Send a request together with following ones, at the latest at the end of this step
    /// of the main loop. The result is noted then.
    ///
    /// Everything else in this module sends waiting requests first, so the order is always
    /// that of calls.
    pub fn krt_request_later(&mut self, req: Request, accepted: Option<Accepted>, ignore_missing: bool) {
        let new = Queued { accepted, ignore_missing };
        if let Err(e) = self.krt.batch.push(req) {
            self.krt_flush();
            self.krt_log_error(&e);
            return new.finish(self, Some(&e));
        }
        self.krt.queued.push(new);
        if self.krt.batch.len() >= BATCH_MAX || self.krt.batch.size() >= BATCH_SIZE_MAX {
            self.krt_flush();
        }
    }
    /// Send waiting requests. Returns whether there were any.
    pub fn krt_flush(&mut self) -> bool {
        self.krt_flush_with(|_, _| {})
    }
    /// A withdrawal can overtake an outstanding add. Its receipt may
    /// authorize cleanup of the old route, never confirmation of a new one.
    pub fn krt_finish_installation(&mut self, ch: ChannelId, net: &NetAddr, id: u32) -> bool {
        let mut accepted = false;
        self.krt_flush_with(|r, ok| {
            if r.channel == ch && r.id == id && &r.net == net {
                accepted = ok;
            }
        });
        accepted
    }
    fn krt_flush_with(&mut self, mut receipt: impl FnMut(&InstalledRoute, bool)) -> bool {
        if self.krt.batch.is_empty() {
            return false;
        }
        let krt = &mut self.krt;
        let mut errors = match &mut krt.requests {
            Some(s) => s.request_all(&mut krt.batch),
            None => {
                krt.batch = Batch::default();
                (0..krt.queued.len()).map(|i| (i, NlError::new(ENOTCONN))).collect()
            }
        }
        .into_iter()
        .peekable();
        self.krt_log_warnings();
        // The last result counts for routes which were changed more times.
        for (i, q) in std::mem::take(&mut self.krt.queued).into_iter().enumerate() {
            let error = errors.next_if(|(j, _)| *j == i).map(|(_, e)| e);
            let error = error.filter(|e| !(q.ignore_missing && matches!(e.errno, ESRCH | ENOENT)));
            if let Some(e) = &error {
                self.krt_log_error(e);
            }
            if let Some(Accepted::Route(r)) = &q.accepted {
                receipt(r, error.is_none());
            }
            q.finish(self, error.as_ref());
        }
        true
    }

    /// Request a list of objects and process them one after another. The hook
    /// may send other requests. On `Interrupted`, some objects may be missing.
    pub fn krt_dump(
        &mut self,
        req: Request,
        hook: &mut dyn FnMut(&mut Core, Event),
    ) -> Result<(), DumpError> {
        self.krt_dump_messages(req, |core, m| {
            if let Some(e) = Event::parse(m)? {
                hook(core, e)
            }
            Ok(())
        })
    }
    /// The same for routes of a table, or of all tables. The hook gets several of them at
    /// once, so that it may load what it knows about them to the cache of the processor.
    pub fn krt_dump_routes(
        &mut self,
        table: Option<KernelTable>,
        mut hook: impl FnMut(&mut Core, &[Route]),
    ) -> Result<(), DumpError> {
        let mut routes = Vec::with_capacity(ROUTES_TOGETHER);
        let result = self.krt_dump_messages(dump_routes(table), |core, m| {
            if m.ty != libc::RTM_NEWROUTE {
                return Ok(());
            }
            Route::parse_to(m, &mut routes)?;
            if routes.len() == ROUTES_TOGETHER {
                hook(core, &routes);
                routes.clear();
            }
            Ok(())
        });
        hook(self, &routes);
        result
    }
    fn krt_dump_messages(
        &mut self,
        req: Request,
        hook: impl FnMut(&mut Core, &Msg<'_>) -> Result<(), EventError>,
    ) -> Result<(), DumpError> {
        let r = self.krt_try_dump(req, hook);
        if let Err(DumpError::Failed(e)) = &r {
            self.krt_log_error(e);
        }
        r
    }
    /// The same when the caller says what a failure means.
    fn krt_try_dump(
        &mut self,
        req: Request,
        mut hook: impl FnMut(&mut Core, &Msg<'_>) -> Result<(), EventError>,
    ) -> Result<(), DumpError> {
        self.krt_flush();
        let Some(mut sock) = self.krt.dumps.take() else {
            return Err(DumpError::Failed(NlError::new(ENOTCONN)));
        };
        // Consume the rest after a bad record. Its absence cannot be used as
        // evidence that an object disappeared, even when DONE says success.
        let mut parsed = Ok(());
        let r = sock
            .dump(req, |m| {
                if parsed.is_ok() {
                    if let Err(e) = hook(self, m) {
                        log_event_error(e);
                        parsed = Err(DumpError::Failed(NlError::new(libc::EPROTO)));
                    }
                }
            })
            .and(parsed);
        self.krt.dumps = Some(sock);
        self.krt_log_warnings();
        r
    }
    /// Process a list of objects, asking again when it was changing. The hook gets `None` at
    /// the beginning of every attempt. The result says whether the list was complete.
    pub fn krt_dump_again(
        &mut self,
        req: &Request,
        hook: &mut dyn FnMut(&mut Core, Option<Event>),
    ) -> Result<bool, NlError> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            hook(self, None);
            match self.krt_dump(req.clone(), &mut |core, e| hook(core, Some(e))) {
                Err(DumpError::Failed(e)) => return Err(e),
                Err(DumpError::Interrupted) if attempt < DUMP_ATTEMPTS => {}
                r => return Ok(r.is_ok()),
            }
        }
    }
    /// The whole list, and the flag whether it is complete.
    pub fn krt_dump_all(&mut self, req: &Request) -> Result<(Vec<Event>, bool), NlError> {
        let mut list = vec![];
        let is_complete = self.krt_dump_again(req, &mut |_, e| match e {
            Some(e) => list.push(e),
            None => list.clear(),
        })?;
        Ok((list, is_complete))
    }
    /// Dumps of routes contain all tables regardless of the request.
    pub fn krt_dumps_all_tables(&self) -> bool {
        self.krt.all_tables
    }

    /// Read one object. Only an explicit ENOENT is proof of absence.
    pub fn krt_get(&mut self, req: Request) -> Result<Option<Event>, NlError> {
        self.krt_flush();
        let Some(sock) = self.krt.requests.as_mut() else { return Err(NlError::new(ENOTCONN)) };
        let result = sock.get(req, Event::parse);
        self.krt_log_warnings();
        match result {
            Ok(Ok(Some(event))) => Ok(Some(event)),
            Ok(_) => Err(NlError::new(libc::EPROTO)),
            Err(e) if e.errno == ENOENT => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Content of a next hop object, `None` when it does not exist.
    pub fn krt_nexthop(&mut self, id: u32) -> Option<NexthopObject> {
        if let Some(o) = self.krt.nexthops.get(&id) {
            return Some(o.clone());
        }
        let Some(Event::Nexthop { obj, .. }) = self.krt_get(get_nexthop(id)).ok()? else { return None };
        // Kept only when the cache is updated by notifications.
        let is_updated =
            self.krt.joined.contains(&libc::RTNLGRP_NEXTHOP) && self.krt.joined.contains(&libc::RTNLGRP_LINK);
        if let Some(o) = obj.as_ref().filter(|_| is_updated) {
            self.krt.nexthops.insert(id, o.clone());
        }
        obj
    }

    fn krt_log_error(&mut self, e: &NlError) {
        log_rl!(&mut self.krt.error_limit, Warn, "Netlink: {e}");
    }
    fn krt_log_warnings(&mut self) {
        let krt = &mut self.krt;
        for s in [&mut krt.requests, &mut krt.dumps].into_iter().flatten() {
            s.take_warnings().iter().for_each(|w| log_warn!("{w}"));
        }
    }
}

fn log_event_error(e: EventError) {
    match e {
        EventError::Parse(e) => log_err!("{e}"),
        EventError::BadLink => log_err!("KIF: Malformed message received"),
        // Not a route which could be ever used.
        EventError::Route(RouteError::BadLabel) => {}
        EventError::Route(e @ RouteError::LabelStack(_)) => log_warn!("KRT: {e}"),
        EventError::Route(e) => log_err!("KRT: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{add_proto, DUMMY};
    use bird_lib::{Ip4, NetAddr};
    use bird_sys::netlink::{Link, LinkKind, RouteNexthop};

    struct Idle {
        id: ProtoId,
    }
    impl crate::proto::Proto for Idle {
        crate::proto_common!();
    }

    /// Only objects which exist are remembered, and only those which somebody has asked for.
    #[test]
    fn nexthop_objects() {
        let mut core = Core::new(vec![]);
        let on = |ifindex| NexthopObject::Single(RouteNexthop { ifindex, ..RouteNexthop::default() });
        let notify = |core: &mut Core, e| core.krt_dispatch(&KernelNotice::Event(e));
        for id in 0..5000 {
            core.krt.nexthops.insert(id, on(1));
            notify(&mut core, Event::Nexthop { id, obj: Some(on(2)) });
            assert_eq!(core.krt.nexthops.get(&id), Some(&on(2)));
            if id >= 10 {
                notify(&mut core, Event::Nexthop { id, obj: None });
            }
        }
        notify(&mut core, Event::Nexthop { id: 9999, obj: Some(on(1)) });
        assert_eq!(core.krt.nexthops.len(), 10);
        assert!(core.krt.nexthops.capacity() < 5000);

        // The kernel tells nothing about objects of an interface which goes down.
        core.krt.nexthops.extend([(1, on(1)), (20, NexthopObject::Group(vec![(1, 0), (2, 0)]))]);
        let link = |core: &mut Core, new, flags| {
            let (name, mac, kind) = ("d2".to_string(), None, LinkKind::Other);
            notify(core, Event::Link { new, link: Link { index: 2, name, flags, mtu: 1500, master: 0, mac, kind } });
            core.krt.nexthops.len()
        };
        assert_eq!(link(&mut core, true, READY), 11);
        assert_eq!(link(&mut core, true, libc::IFF_UP as u32), 1);
        core.krt.nexthops.insert(2, on(2));
        assert_eq!(link(&mut core, false, READY), 1);
        assert_eq!(core.krt.nexthops.get(&1), Some(&on(1)));
    }

    /// Consequences of a notification are handled before the next one.
    #[test]
    fn order_of_notifications() {
        let mut core = Core::new(vec![]);
        let pid = add_proto(&mut core, &DUMMY, "p", |id| Box::new(Idle { id }));
        let log: Rc<RefCell<Vec<String>>> = Rc::default();
        let note = |log: &Rc<RefCell<Vec<String>>>, text: String| log.borrow_mut().push(text);
        let l = log.clone();
        let hook = move |core: &mut Core, n: &KernelNotice| {
            let what = match n {
                KernelNotice::Event(Event::Nexthop { id, .. }) => format!("{id}"),
                KernelNotice::Event(_) => unreachable!(),
                KernelNotice::Overrun => "lost".to_string(),
            };
            note(&l, what.clone());
            if what == "3" {
                core.krt.waiting.push_back(KernelNotice::Event(Event::Nexthop { id: 9, obj: None }));
            } else if what == "1" || what == "lost" {
                let l = l.clone();
                core.defer(move |_| note(&l, format!("after {what}")));
            }
        };
        core.krt.watchers.push(Watcher { pid, kinds: EventKinds::NEXTHOP, hook: Rc::new(hook) });
        let l = log.clone();
        let route_hook = move |_: &mut Core, is_new: bool, r: &Route| note(&l, format!("{is_new} {}", r.net));
        core.krt.tables.insert((Family::Ip4, 254), (pid, Rc::new(route_hook)));

        let nexthop = |id| KernelNotice::Event(Event::Nexthop { id, obj: None });
        let route = |table| {
            let route = Route::new(NetAddr::ip4(Ip4(10 << 24), 8), table);
            KernelNotice::Event(Event::Route { new: true, route })
        };
        let list = [nexthop(1), nexthop(2), KernelNotice::Overrun, route(254), route(255), nexthop(3), nexthop(4)];
        core.krt.waiting.extend(list);
        assert!(!core.krt_dispatch_waiting(), "the first one has consequences");
        assert_eq!(*log.borrow(), ["1"]);
        core.run_deferred();
        assert_eq!(*log.borrow(), ["1", "after 1", "2", "lost", "after lost", "true 10.0.0.0/8", "3", "4", "9"]);
        assert!(core.krt.waiting.is_empty() && core.krt_dispatch_waiting());
    }
}
