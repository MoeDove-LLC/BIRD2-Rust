//! Connection to the OS kernel shared by protocols `device`, `kernel` and
//! `bridge` (socket part of `sysdep/linux/netlink.c`).
//!
//! There are three netlink sockets: one for requests, one for dumps, so that
//! routes may be changed while a dump is running, and one for notifications.
//! Messages are translated to [`netlink::Event`]; protocols say by
//! [`Core::krt_watch`] which ones they want to hear about.

use crate::evloop::Owner;
use crate::log::{log_msg, Level, RateLimit};
use crate::proto::ProtoId;
use crate::sock::{SkType, SockHooks, SockParams};
use crate::table::{Rte, TableId};
use crate::{log_err, log_info, log_warn, Core};
use bird_sys::netlink::msg::Msg;
use bird_sys::netlink::route::get_nexthop;
use bird_sys::netlink::{
    self, DumpError, Event, EventError, EventSocket, Events, NexthopObject, NlError, NlSocket, ParseError,
    Request, RouteError,
};
use bird_sys::strerror;
use std::collections::HashMap;
use std::fmt;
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
        const LINK: u32 = 1;
        const NEIGH: u32 = 3;
        const IPV4_IFADDR: u32 = 5;
        const IPV4_ROUTE: u32 = 7;
        const IPV6_IFADDR: u32 = 9;
        const IPV6_ROUTE: u32 = 11;
        const MPLS_ROUTE: u32 = 27;
        const NEXTHOP: u32 = 32;
        match self {
            EventKinds::LINK | EventKinds::VLAN => &[LINK],
            EventKinds::ADDR => &[IPV4_IFADDR, IPV6_IFADDR],
            EventKinds::ROUTE => &[IPV4_ROUTE, IPV6_ROUTE, MPLS_ROUTE],
            EventKinds::NEXTHOP => &[NEXTHOP],
            EventKinds::FDB => &[NEIGH],
            _ => &[],
        }
    }
}

/// What a hook registered by [`Core::krt_watch`] gets.
#[derive(Clone, Debug)]
pub enum KernelNotice {
    Event(Event),
    /// Some notifications were lost, state of the kernel has to be read again.
    Overrun,
}
pub type KernelHook = Rc<dyn Fn(&mut Core, &KernelNotice)>;

struct Watcher {
    pid: ProtoId,
    kinds: EventKinds,
    hook: KernelHook,
}

/// Sockets and state of the connection.
pub struct KernelLink {
    requests: Option<NlSocket>,
    dumps: Option<NlSocket>,
    events: Option<EventSocket>,
    /// The kernel does not filter dumps of routes by table.
    all_tables: bool,
    joined: EventKinds,
    watchers: Vec<Watcher>,
    rx_buffer: u32,
    error_limit: RateLimit,
    /// Next hop objects seen in routes, updated by notifications.
    nexthops: HashMap<u32, Option<NexthopObject>>,
}

impl Default for KernelLink {
    fn default() -> Self {
        KernelLink {
            requests: None,
            dumps: None,
            events: None,
            all_tables: false,
            joined: EventKinds::empty(),
            watchers: vec![],
            rx_buffer: 0,
            error_limit: RateLimit::log_default(),
            nexthops: HashMap::new(),
        }
    }
}

/// Datagrams processed in one step of the main loop.
const MAX_DATAGRAMS: u32 = 64;
/// Attempts to get a consistent dump.
const DUMP_ATTEMPTS: u32 = 5;

/// Log with limited frequency (`log_rl`); `...` stands for the first message
/// over the limit.
pub fn log_limited(limit: &mut RateLimit, now: bird_lib::Btime, level: Level, args: fmt::Arguments<'_>) {
    if !limit.limit(now) {
        log_msg(level, args)
    } else if limit.drop == 1 {
        log_msg(level, format_args!("..."))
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
            let _ = events.ignore_routes_from(port);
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
                if errno == libc_enobufs() {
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

    /// Set size of the receive buffer for notifications; zero means the system
    /// default, which can be used only at the beginning
    /// (`nl_update_async_bufsize`).
    pub fn krt_set_rx_buffer(&mut self, size: u32, reconfiguration: bool) {
        let Some(events) = &self.krt.events else { return };
        if size == 0 || size == self.krt.rx_buffer {
            return;
        }
        if reconfiguration {
            log_info!("KRT: Changing netlink rx buffer size to {size}");
        }
        if let Err(e) = events.set_rx_buffer(size) {
            log_warn!("KRT: Cannot set netlink rx buffer size to {size}: {}", NlError::from(e));
        }
        self.krt.rx_buffer = size;
    }

    /// Process received notifications (`nl_async_hook`). Stops when some of them
    /// had consequences, as these have to be handled first.
    fn krt_receive(&mut self) {
        for _ in 0..MAX_DATAGRAMS {
            let Some(mut sock) = self.krt.events.take() else { return };
            let mut list = vec![];
            let mut overrun = false;
            let more = match sock.receive() {
                Events::Msgs(mut msgs) => {
                    list.extend((&mut msgs).filter_map(|m| parse(&m)));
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
            for e in list {
                self.krt_dispatch(e);
            }
            if !more || !self.deferred.is_empty() {
                return;
            }
        }
    }
    fn krt_dispatch(&mut self, e: Event) {
        if let Event::Nexthop { id, obj } = &e {
            if let Some(o) = self.krt.nexthops.get_mut(id) {
                o.clone_from(obj);
            }
        }
        let kind = EventKinds::of(&e);
        self.krt_notify(kind, &KernelNotice::Event(e));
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
    /// `ignore_missing`.
    pub fn krt_request(&mut self, req: Request, ignore_missing: bool) -> Result<(), NlError> {
        let r = match &mut self.krt.requests {
            Some(s) => s.request(req),
            None => return Err(NlError::new(ENOTCONN)),
        };
        self.krt_log_warnings();
        match r {
            Err(e) if ignore_missing && e.errno == ESRCH => Ok(()),
            Err(e) => {
                self.krt_log_error(&e);
                Err(e)
            }
            Ok(()) => Ok(()),
        }
    }

    /// Request a list of objects and process them one after another. The hook
    /// may send other requests. On `Interrupted`, some objects may be missing.
    pub fn krt_dump(
        &mut self,
        req: Request,
        hook: &mut dyn FnMut(&mut Core, Event),
    ) -> Result<(), DumpError> {
        let Some(mut sock) = self.krt.dumps.take() else {
            return Err(DumpError::Failed(NlError::new(ENOTCONN)));
        };
        let r = sock.dump(req, |m| {
            if let Some(e) = parse(m) {
                hook(self, e)
            }
        });
        self.krt.dumps = Some(sock);
        self.krt_log_warnings();
        if let Err(DumpError::Failed(e)) = &r {
            self.krt_log_error(e);
        }
        r
    }
    /// Collect a list of objects, asking again when it was changing.
    pub fn krt_dump_all(&mut self, req: &Request) -> Result<Vec<Event>, DumpError> {
        let mut attempt = 0;
        loop {
            let mut list = vec![];
            attempt += 1;
            match self.krt_dump(req.clone(), &mut |_, e| list.push(e)) {
                Err(DumpError::Interrupted) if attempt < DUMP_ATTEMPTS => {}
                r => return r.map(|()| list),
            }
        }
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
        let sock = self.krt.requests.as_mut()?;
        let obj = match sock.get(get_nexthop(id), |m| Event::parse(m)) {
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

    /// Was the route exported by the protocol attached to the table but refused
    /// by the kernel (`krt_get_sync_error`)?
    pub fn krt_sync_error(&self, t: TableId, r: &Rte) -> bool {
        let Some(t) = self.tables.get(t) else { return false };
        let attached = t.config.krt_attached.borrow();
        attached.iter().any(|name| {
            let slot = self.find_proto(name).map(|p| &self.protos[p]);
            slot.and_then(|s| s.inst.as_ref()).is_some_and(|i| i.sync_error(self, r))
        })
    }

    fn krt_log_error(&mut self, e: &NlError) {
        let now = self.now();
        log_limited(&mut self.krt.error_limit, now, Level::Warn, format_args!("Netlink: {e}"));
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
    match Event::parse(m) {
        Ok(e) => return e,
        Err(EventError::Parse(e)) => log_err!("{e}"),
        Err(EventError::BadLink) => log_err!("KIF: Malformed message received"),
        // Not a route which could be ever used.
        Err(EventError::Route(RouteError::BadLabel)) => {}
        Err(EventError::Route(e @ RouteError::LabelStack(_))) => log_warn!("KRT: {e}"),
        Err(EventError::Route(e)) => log_err!("KRT: {e}"),
    }
    None
}
