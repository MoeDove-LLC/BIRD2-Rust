//! Connection to the OS kernel shared by protocols `device`, `kernel` and
//! `bridge` (socket part of `sysdep/linux/netlink.c`).
//!
//! There are three netlink sockets: one for requests, one for dumps, so that
//! routes may be changed while a dump is running, and one for notifications.
//! Messages are translated to [`Event`]; protocols say by
//! [`Core::krt_watch`] which ones they want to hear about.

use crate::evloop::Owner;
use crate::log::RateLimit;
use crate::proto::ProtoId;
use crate::sock::{SkType, SockHooks, SockParams};
use crate::{log_err, log_info, log_rl, log_warn, Core};
use bird_sys::netlink::route::{dump_routes, get_nexthop, RTPROT_BIRD};
use bird_sys::netlink::{
    Batch, DumpError, Event, EventError, EventSocket, Events, Family, Msg, NexthopObject, NlError, NlSocket, Request, Route,
    RouteError,
};
use libc::{ENOBUFS, ENOENT, ENOTCONN, ESRCH};
use bird_lib::bits::Bmap;
use hashbrown::HashMap;
use smallvec::SmallVec;
use std::cell::RefCell;
use std::os::fd::AsRawFd;
use std::rc::Rc;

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
// It is never stored, hooks get a reference.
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
    /// The bit with the given number
    Bit(Rc<RefCell<Bmap>>, u32),
    /// The function gets the results in the order of requests. It must not use anything
    /// borrowed when requests are made.
    Hook(Rc<dyn Fn(bool)>),
}

/// Request which waits for others to be sent together.
struct Queued {
    accepted: Option<Accepted>,
    ignore_missing: bool,
}
impl Queued {
    fn finish(self, is_done: bool) {
        match self.accepted {
            Some(Accepted::Bit(map, n)) if is_done => map.borrow_mut().set(n),
            Some(Accepted::Bit(map, n)) => map.borrow_mut().clear(n),
            Some(Accepted::Hook(hook)) => hook(is_done),
            None => {}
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
    /// The kernel does not filter dumps of routes by table.
    all_tables: bool,
    joined: EventKinds,
    watchers: Vec<Watcher>,
    /// Who wants to know about routes, by the kernel table. There may be hundreds of tables
    /// and a lot of notifications.
    tables: HashMap<KernelTable, (ProtoId, RouteHook)>,
    /// Memory for routes of one datagram
    routes: Vec<Route>,
    /// Configured size of the receive buffer, `None` before the first
    /// configuration.
    rx_buffer: Option<u32>,
    error_limit: RateLimit,
    /// Next hop objects seen in routes, updated by notifications.
    nexthops: HashMap<u32, Option<NexthopObject>>,
}

impl Default for KernelLink {
    fn default() -> Self {
        KernelLink {
            requests: None,
            dumps: None,
            batch: Batch::default(),
            queued: vec![],
            events: None,
            all_tables: false,
            joined: EventKinds::empty(),
            watchers: vec![],
            tables: HashMap::new(),
            routes: vec![],
            rx_buffer: None,
            error_limit: RateLimit::log_default(),
            nexthops: HashMap::new(),
        }
    }
}

/// Datagrams processed in one step of the main loop.
const MAX_DATAGRAMS: u32 = 64;
/// Limits of requests sent at once. The memory for answers of the kernel is limited, and all
/// of the requests may fail.
const BATCH_MAX: usize = 128;
const BATCH_SIZE_MAX: usize = 32768;
/// Routes of a dump processed at once
const ROUTES_TOGETHER: usize = 16;
/// Attempts to get a consistent dump.
const DUMP_ATTEMPTS: u32 = 5;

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
        self.krt_join(kinds);
    }
    /// Get notifications about routes of one table, which has no other watcher. It ends by
    /// [`Core::krt_unwatch`], too.
    pub fn krt_watch_routes(&mut self, pid: ProtoId, table: KernelTable, hook: RouteHook) {
        self.krt.tables.insert(table, (pid, hook));
        self.krt_join(EventKinds::ROUTE);
    }
    fn krt_join(&mut self, kinds: EventKinds) {
        if self.krt.events.is_none() {
            self.krt_open_events();
        }
        let Some(events) = &self.krt.events else { return };
        for kind in (kinds - self.krt.joined).iter() {
            for group in kind.groups() {
                // Groups of features missing in the kernel may be refused.
                let _ = events.join(*group);
            }
            self.krt.joined |= kind;
        }
    }
    pub fn krt_unwatch(&mut self, pid: ProtoId) {
        self.krt.watchers.retain(|w| w.pid != pid);
        self.krt.tables.retain(|_, (p, _)| *p != pid);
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
            let _ = events.ignore_own_changes(port, RTPROT_BIRD);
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
                    core.krt_overrun();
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

    /// Set size of the receive buffer for notifications. Zero keeps the current
    /// size (`nl_update_async_bufsize`).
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
        for _ in 0..MAX_DATAGRAMS {
            let Some(mut sock) = self.krt.events.take() else { return };
            let mut list = SmallVec::<[Event; 1]>::new();
            let mut routes = std::mem::take(&mut self.krt.routes);
            let mut is_new = false;
            let mut overrun = false;
            let more = match sock.receive() {
                Events::Msgs(mut msgs) => {
                    for m in &mut msgs {
                        // There is just one route in a datagram.
                        match m.ty {
                            libc::RTM_NEWROUTE | libc::RTM_DELROUTE if routes.is_empty() => {
                                is_new = m.ty == libc::RTM_NEWROUTE;
                                Route::parse_to(&m, &mut routes).unwrap_or_else(log_event_error);
                            }
                            _ => list.extend(parse(&m)),
                        }
                    }
                    if msgs.remnant() > 0 {
                        log_warn!("nl_async_hook: Found packet remnant of size {}", msgs.remnant());
                    }
                    true
                }
                Events::None => false,
                Events::Overrun => {
                    overrun = true;
                    true
                }
                Events::Truncated => {
                    log_warn!("Netlink got truncated asynchronous message");
                    true
                }
                Events::Failed(e) => {
                    log_err!("Netlink recvmsg: {}", NlError::from(e));
                    false
                }
            };
            self.krt.events = Some(sock);
            if overrun {
                self.krt_overrun();
            }
            routes.iter().for_each(|r| self.krt_dispatch_route(is_new, r));
            routes.clear();
            self.krt.routes = routes;
            for e in list {
                self.krt_dispatch(e);
            }
            if !more || !self.deferred.is_empty() {
                return;
            }
        }
    }
    fn krt_dispatch(&mut self, e: Event) {
        match &e {
            Event::Nexthop { id, obj } => {
                if let Some(o) = self.krt.nexthops.get_mut(id) {
                    o.clone_from(obj);
                }
            }
            Event::Route { new, route } => return self.krt_dispatch_route(*new, route),
            _ => {}
        }
        let kind = EventKinds::of(&e);
        self.krt_notify(kind, &KernelNotice::Event(e));
    }
    fn krt_dispatch_route(&mut self, is_new: bool, r: &Route) {
        let watcher = r.family().and_then(|f| self.krt.tables.get(&(f, r.table)));
        if let Some((pid, hook)) = watcher.cloned() {
            if self.protos.contains(pid) {
                hook(self, is_new, r);
            }
        }
    }
    fn krt_overrun(&mut self) {
        log_warn!("Kernel dropped some netlink messages, will resync on next scan.");
        self.krt.nexthops.clear();
        self.krt_notify(EventKinds::all(), &KernelNotice::Overrun);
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
        self.krt_flush();
        let r = match &mut self.krt.requests {
            Some(s) => s.request(req),
            None => return Err(NlError::new(ENOTCONN)),
        };
        self.krt_log_warnings();
        match r {
            Err(e) if ignore_missing && matches!(e.errno, ESRCH | ENOENT) => Ok(()),
            Err(e) => {
                self.krt_log_error(&e);
                Err(e)
            }
            Ok(()) => Ok(()),
        }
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
            return new.finish(false);
        }
        self.krt.queued.push(new);
        if self.krt.batch.len() >= BATCH_MAX || self.krt.batch.size() >= BATCH_SIZE_MAX {
            self.krt_flush();
        }
    }
    /// Send waiting requests. Returns whether there were any.
    pub fn krt_flush(&mut self) -> bool {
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
            q.finish(error.is_none());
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
            if let Some(e) = parse(m) {
                hook(core, e)
            }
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
                return;
            }
            if let Err(e) = Route::parse_to(m, &mut routes) {
                log_event_error(e);
            }
            if routes.len() == ROUTES_TOGETHER {
                hook(core, &routes);
                routes.clear();
            }
        });
        hook(self, &routes);
        result
    }
    fn krt_dump_messages(
        &mut self,
        req: Request,
        mut hook: impl FnMut(&mut Core, &Msg<'_>),
    ) -> Result<(), DumpError> {
        self.krt_flush();
        let Some(mut sock) = self.krt.dumps.take() else {
            return Err(DumpError::Failed(NlError::new(ENOTCONN)));
        };
        let r = sock.dump(req, |m| hook(self, m));
        self.krt.dumps = Some(sock);
        self.krt_log_warnings();
        if let Err(DumpError::Failed(e)) = &r {
            self.krt_log_error(e);
        }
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

    /// Content of a next hop object, `None` when it does not exist.
    pub fn krt_nexthop(&mut self, id: u32) -> Option<NexthopObject> {
        if let Some(o) = self.krt.nexthops.get(&id) {
            return o.clone();
        }
        self.krt_flush();
        let sock = self.krt.requests.as_mut()?;
        let obj = match sock.get(get_nexthop(id), Event::parse) {
            Ok(Ok(Some(Event::Nexthop { obj, .. }))) => obj,
            _ => None,
        };
        self.krt_log_warnings();
        // Kept only when the cache is updated by notifications.
        if self.krt.joined.contains(EventKinds::NEXTHOP) {
            self.krt.nexthops.insert(id, obj.clone());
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

/// Translate a message; errors are logged.
fn parse(m: &Msg<'_>) -> Option<Event> {
    Event::parse(m).unwrap_or_else(|e| {
        log_event_error(e);
        None
    })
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
