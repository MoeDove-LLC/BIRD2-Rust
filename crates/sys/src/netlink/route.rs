//! Routes and next hop objects.

use super::msg::{get_u16, get_u32, split_header, Attr, Attrs, Msg, ParseError, ParseResult, Request};
use bird_lib::{Ip6, IpAddr, NetAddr};
use smallvec::SmallVec;
use std::fmt;

/// Size of `struct rtmsg`.
const ROUTE_HEADER: usize = 12;
/// Size of `struct rtnexthop`.
const NEXTHOP_HEADER: usize = 8;
/// Size of `struct nhmsg`.
const NHMSG_HEADER: usize = 8;
/// Size of `struct nexthop_grp`.
const GROUP_MEMBER: usize = 8;

const RTA_NH_ID: u16 = 30;
pub(super) const RTM_NEWNEXTHOP: u16 = 104;
pub(super) const RTM_DELNEXTHOP: u16 = 105;
const RTM_GETNEXTHOP: u16 = 106;
const NHA_ID: u16 = 1;
const NHA_GROUP: u16 = 2;
const NHA_BLACKHOLE: u16 = 4;
const NHA_OIF: u16 = 5;
const NHA_GATEWAY: u16 = 6;
const NHA_ENCAP_TYPE: u16 = 7;
const NHA_ENCAP: u16 = 8;
const NHA_FDB: u16 = 11;

const RTNH_F_DEAD: u8 = 1;
const RTNH_F_ONLINK: u8 = 4;
const LWTUNNEL_ENCAP_MPLS: u16 = 1;
/// Label stack in `RTA_ENCAP` (`MPLS_IPTUNNEL_DST`).
const MPLS_IPTUNNEL_DST: u16 = 1;

/// Origin of routes installed by this daemon.
pub const RTPROT_BIRD: u8 = 12;
/// Metric used by IPv6 when none is given (`IP6_RT_PRIO_USER`).
const IP6_DEFAULT_METRIC: u32 = 1024;

pub const RTAX_LOCK: u8 = 1;
pub const RTAX_MTU: u8 = 2;
pub const RTAX_ADVMSS: u8 = 8;
pub const RTAX_HOPLIMIT: u8 = 10;
pub const RTAX_FEATURES: u8 = 12;
pub const RTAX_CC_ALGO: u8 = 16;
/// One more than the last metric known here (`KRT_METRICS_MAX`).
pub const METRICS_MAX: u8 = 18;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Family {
    Ip4,
    Ip6,
    Mpls,
}
impl Family {
    pub fn code(self) -> u8 {
        (match self {
            Family::Ip4 => libc::AF_INET,
            Family::Ip6 => libc::AF_INET6,
            Family::Mpls => libc::AF_MPLS,
        }) as u8
    }
    pub fn from_code(c: u8) -> Option<Family> {
        [Family::Ip4, Family::Ip6, Family::Mpls].into_iter().find(|f| f.code() == c)
    }
    /// Family of routes to a network, `None` for types unknown to the kernel.
    pub fn of(n: &NetAddr) -> Option<Family> {
        match n {
            NetAddr::Ip4 { .. } => Some(Family::Ip4),
            NetAddr::Ip6 { .. } | NetAddr::Ip6Sadr(_) => Some(Family::Ip6),
            NetAddr::Mpls { .. } => Some(Family::Mpls),
            _ => None,
        }
    }
}

/// Value of a route metric, one of `RTAX_*`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Metric {
    Num(u32),
    /// Name of a congestion control algorithm.
    Text(String),
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct RouteNexthop {
    /// `IpAddr::NONE` for a directly connected destination.
    pub gw: IpAddr,
    pub ifindex: u32,
    pub onlink: bool,
    /// Weight minus one.
    pub weight: u8,
    pub labels: Vec<u32>,
    /// Not used by the kernel, as the interface is down.
    pub dead: bool,
    /// Type of an encapsulation other than MPLS.
    pub unknown_encap: Option<u16>,
}

impl Default for RouteNexthop {
    fn default() -> Self {
        RouteNexthop {
            gw: IpAddr::NONE,
            ifindex: 0,
            onlink: false,
            weight: 0,
            labels: vec![],
            dead: false,
            unknown_encap: None,
        }
    }
}

/// Seldom more than one
pub type Metrics = SmallVec<[(u8, Metric); 1]>;
/// Most routes have a single one.
pub type RouteNexthops = SmallVec<[RouteNexthop; 1]>;

/// Route of a kernel table.
#[derive(Clone, PartialEq, Debug)]
pub struct Route {
    /// Destination: IPv4, IPv6, source-specific IPv6 or an MPLS label.
    pub net: NetAddr,
    pub table: u32,
    /// Origin of the route, `RTPROT_*`.
    pub protocol: u8,
    /// `RT_SCOPE_*`
    pub scope: u8,
    /// Type of the route, `RTN_*`.
    pub ty: u8,
    pub tos: u8,
    /// Temporary entry of a routing cache.
    pub cloned: bool,
    /// Valid only for packets from some interface.
    pub iif: Option<u32>,
    /// The kernel metric. For a request, zero is a default value and it
    /// deletes routes with any metric.
    pub priority: u32,
    pub prefsrc: Option<IpAddr>,
    pub realm: u32,
    /// Sorted by `RTAX_*`.
    pub metrics: Metrics,
    /// Empty for types other than unicast and possibly for routes which refer
    /// to a next hop object. The order is that of the kernel.
    pub nexthops: RouteNexthops,
    /// Number of the next hop object. A request to install the route has just this one and no
    /// next hops.
    pub nh_id: Option<u32>,
    /// The notification replaces a route with the same metric.
    pub replace: bool,
    /// The notification adds a route behind others with the same metric.
    pub append: bool,
}

/// Message about a route which cannot be used.
#[derive(Clone, PartialEq, Debug)]
pub enum RouteError {
    /// MPLS route without a label or with several of them.
    BadLabel,
    /// Prefix length out of range.
    BadPrefix,
    Multipath(NetAddr),
    Metrics(NetAddr),
    /// Label stack which is too long or has no end.
    LabelStack(NetAddr),
}
impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RouteError::BadLabel => f.write_str("Received strange MPLS route"),
            RouteError::BadPrefix => f.write_str("Received route with invalid prefix length"),
            RouteError::Multipath(n) => write!(f, "Received strange multipath route {n}"),
            RouteError::Metrics(n) => write!(f, "Received route {n} with strange RTA_METRICS attribute"),
            RouteError::LabelStack(_) => f.write_str("Too long MPLS stack received, ignoring"),
        }
    }
}

/// Operation of a request (`NL_OP_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RouteOp {
    /// Add a route, there must be none with the same destination and metric.
    Add,
    /// Add a route or replace the one with the same destination and metric.
    Replace,
    /// Add it to others with the same metric, before them for IPv4.
    Prepend,
}

/// Request to dump routes of one table, or of all tables and families
/// (`nl_request_dump_route`).
pub fn dump_routes(table: Option<(Family, u32)>) -> Request {
    let (family, table) = table.map_or((0, 0), |(f, t)| (f.code(), t));
    let mut h = [0; ROUTE_HEADER];
    h[0] = family;
    h[4] = u8::try_from(table).unwrap_or(0);
    let mut r = Request::new(libc::RTM_GETROUTE, libc::NLM_F_DUMP, &h);
    r.missing_is_empty = table != 0;
    if table > 255 {
        r.attr_u32(libc::RTA_TABLE, table);
    }
    r
}

impl Route {
    /// Empty unicast route.
    pub fn new(net: NetAddr, table: u32) -> Route {
        Route {
            net,
            table,
            protocol: RTPROT_BIRD,
            scope: libc::RT_SCOPE_UNIVERSE,
            ty: libc::RTN_UNICAST,
            tos: 0,
            cloned: false,
            iif: None,
            priority: 0,
            prefsrc: None,
            realm: 0,
            metrics: Metrics::new(),
            nexthops: RouteNexthops::new(),
            nh_id: None,
            replace: false,
            append: false,
        }
    }
    pub fn family(&self) -> Option<Family> {
        Family::of(&self.net)
    }
    /// Is it the same route, but possibly to another network?
    pub fn is_like(&self, o: &Route) -> bool {
        let numbers = |r: &Route| (r.table, r.protocol, r.scope, r.ty, r.tos, r.cloned, r.iif);
        numbers(self) == numbers(o)
            && (self.priority, self.realm, self.nh_id) == (o.priority, o.realm, o.nh_id)
            && self.nexthops == o.nexthops
            && self.prefsrc == o.prefsrc
            && self.metrics == o.metrics
    }

    /// Ask for the FIB entry used to forward to the prefix address.
    /// This follows policy rules. The caller must check the actual table
    /// and prefix, and cannot infer absence from a different reply.
    pub fn lookup_request(&self) -> Option<Request> {
        // RTM_F_FIB_MATCH is absent from some versions of libc.
        const FIB_MATCH: u32 = 0x2000;
        if self.ty != libc::RTN_UNICAST || self.table != libc::RT_TABLE_MAIN as u32 {
            return None;
        }
        let mut h = [0; ROUTE_HEADER];
        h[0] = self.family()?.code();
        h[1] = match self.net {
            NetAddr::Ip4 { .. } => 32,
            NetAddr::Ip6 { .. } => 128,
            _ => return None,
        };
        h[8..12].copy_from_slice(&FIB_MATCH.to_ne_bytes());
        let mut r = Request::new(libc::RTM_GETROUTE, 0, &h);
        r.attr_ip(libc::RTA_DST, self.net.prefix());
        Some(r)
    }

    /// Request to install the route (`nl_send_route`).
    pub fn install_request(&self, op: RouteOp) -> Request {
        let flags = libc::NLM_F_CREATE
            | match op {
                RouteOp::Add => libc::NLM_F_EXCL,
                RouteOp::Replace => libc::NLM_F_REPLACE,
                RouteOp::Prepend => 0,
            };
        let mpls = self.family() == Some(Family::Mpls);
        let single = (self.nexthops.len() == 1).then(|| &self.nexthops[0]);
        let onlink = !mpls && single.is_some_and(|n| n.onlink);
        let mut r = self.start_request(libc::RTM_NEWROUTE, flags, self.scope, self.ty, onlink, self.priority);
        // MPLS code of the kernel refuses these attributes. Metrics and weights are left out by
        // whoever makes the route, as it depends on the module.
        if !mpls {
            if let Some(a) = self.prefsrc {
                r.attr_ip(libc::RTA_PREFSRC, a);
            }
            if self.realm != 0 {
                r.attr_u32(libc::RTA_FLOW, self.realm);
            }
        }
        if !self.metrics.is_empty() {
            r.nest(libc::RTA_METRICS, |r| self.put_metrics(r));
        }
        self.put_nexthops(&mut r, self.realm);
        r
    }

    /// Request to delete routes to the same network. Routes with any metric
    /// match when `priority` is zero.
    pub fn delete_request(&self) -> Request {
        self.start_request(libc::RTM_DELROUTE, 0, libc::RT_SCOPE_NOWHERE, 0, false, self.priority)
    }
    /// Request to delete just this route, as received from the kernel, and not
    /// another one with the same metric.
    pub fn delete_exact_request(&self) -> Request {
        // Zero metric is a wildcard, but such routes are the first ones.
        let mut r =
            self.start_request(libc::RTM_DELROUTE, 0, libc::RT_SCOPE_NOWHERE, self.ty, false, self.priority);
        // The kernel compares next hops one by one, so they need their order. An
        // object is compared only by its number.
        match self.nh_id {
            Some(id) => drop(r.attr_u32(RTA_NH_ID, id)),
            // Every next hop may have its own realm.
            None => self.put_nexthops(&mut r, 0),
        }
        r
    }

    /// Header and attributes which identify the route.
    fn start_request(&self, ty: u16, flags: i32, scope: u8, rtype: u8, onlink: bool, prio: u32) -> Request {
        let mpls = self.family() == Some(Family::Mpls);
        let mut h = [0; ROUTE_HEADER];
        h[0] = self.family().map_or(0, Family::code);
        h[1] = self.net.pxlen();
        if let NetAddr::Ip6Sadr(n) = &self.net {
            h[2] = n.src_len;
        }
        h[4] = u8::try_from(self.table).unwrap_or(0);
        h[5] = self.protocol;
        // MPLS wants these values even in requests to delete a route.
        h[6] = if mpls { libc::RT_SCOPE_UNIVERSE } else { scope };
        h[7] = if mpls && rtype == 0 { libc::RTN_UNICAST } else { rtype };
        h[8..12].copy_from_slice(&(if onlink { RTNH_F_ONLINK as u32 } else { 0 }).to_ne_bytes());
        let mut r = Request::new(ty, flags | libc::NLM_F_ACK, &h);
        match &self.net {
            NetAddr::Mpls { label } => r.attr_mpls(libc::RTA_DST, &[*label]),
            NetAddr::Ip6Sadr(n) => {
                r.attr_ip6(libc::RTA_DST, n.dst);
                r.attr_ip6(libc::RTA_SRC, n.src)
            }
            NetAddr::Ip6 { prefix, .. } => r.attr_ip6(libc::RTA_DST, *prefix),
            n => r.attr_ip(libc::RTA_DST, n.prefix()),
        };
        if self.table > 255 {
            r.attr_u32(libc::RTA_TABLE, self.table);
        }
        if prio != 0 && !mpls {
            r.attr_u32(libc::RTA_PRIORITY, prio);
        }
        r
    }
    fn put_metrics(&self, r: &mut Request) {
        for (id, v) in &self.metrics {
            match v {
                Metric::Num(n) => r.attr_u32(*id as u16, *n),
                Metric::Text(s) => r.attr_str(*id as u16, s),
            };
        }
    }
    fn put_nexthops(&self, r: &mut Request, realm: u32) {
        if self.ty != libc::RTN_UNICAST {
            return;
        }
        // The kernel takes the next hops from the object.
        if let Some(id) = self.nh_id {
            r.attr_u32(RTA_NH_ID, id);
            return;
        }
        let family = self.family().unwrap_or(Family::Ip4);
        match &self.nexthops[..] {
            [] => {}
            [n] => {
                r.attr_u32(libc::RTA_OIF, n.ifindex);
                n.put(r, family);
            }
            list => {
                r.nest(libc::RTA_MULTIPATH, |r| {
                    list.iter().for_each(|n| n.put_multipath(r, family, realm));
                });
            }
        }
    }

    /// Translate a notification or an item of a dump (`nl_parse_route`).
    /// Returns `None` for families which are not supported.
    pub fn parse(m: &Msg<'_>) -> Result<Option<Route>, super::EventError> {
        let mut r = Route::new(NetAddr::ip6(Ip6::NONE, 0), 0);
        Ok(r.read(m)?.then_some(r))
    }
    /// The same for many routes, which are written directly to their place in a list.
    pub fn parse_to(m: &Msg<'_>, list: &mut Vec<Route>) -> Result<(), super::EventError> {
        let end = list.len();
        list.push(Route::new(NetAddr::ip6(Ip6::NONE, 0), 0));
        let result = list[end].read(m);
        if !matches!(result, Ok(true)) {
            list.truncate(end);
        }
        result.map(|_| ())
    }
    /// Fill an empty route. Returns `false` for families which are not supported.
    fn read(&mut self, m: &Msg<'_>) -> Result<bool, super::EventError> {
        let r = self;
        let (h, attrs) = split_header(m.data, ROUTE_HEADER)?;
        let Some(family) = Family::from_code(h[0]) else { return Ok(false) };
        let flags = get_u32(h, 8).unwrap_or(0);
        let nh_flags = flags as u8;

        let (mut dst, mut src) = (None, None);
        let (mut metrics, mut multipath, mut oif) = (None, None, None);
        let mut hop = NexthopAttrs::default();
        (r.tos, r.table, r.protocol, r.scope, r.ty) = (h[3], h[4] as u32, h[5], h[6], h[7]);
        r.cloned = flags & libc::RTM_F_CLONED != 0;
        r.replace = m.flags as i32 & libc::NLM_F_REPLACE != 0;
        r.append = m.flags as i32 & libc::NLM_F_APPEND != 0;
        for a in attrs {
            let a = a?;
            match a.ty {
                libc::RTA_DST => dst = Some(a),
                libc::RTA_SRC if family == Family::Ip6 => src = Some(a.ip6()?.to_ip6()),
                libc::RTA_IIF => r.iif = Some(a.u32()?),
                libc::RTA_OIF => oif = Some(a.u32()?),
                libc::RTA_PRIORITY => r.priority = a.u32()?,
                libc::RTA_PREFSRC => r.prefsrc = Some(family.ip(&a)?),
                libc::RTA_METRICS => metrics = Some(a),
                libc::RTA_MULTIPATH => multipath = Some(a),
                libc::RTA_TABLE => r.table = a.u32()?,
                RTA_NH_ID => r.nh_id = Some(a.u32()?),
                _ => hop.add(&a, family)?,
            }
        }
        r.net = parse_net(family, dst, h[1], src, h[2])?;
        if let Some(a) = metrics {
            r.metrics = parse_metrics(a.nested()).map_err(|_| RouteError::Metrics(r.net.clone()))?;
        }
        r.realm = hop.realm;
        if r.ty == libc::RTN_UNICAST {
            if let Some(a) = multipath {
                let strange = |_| RouteError::Multipath(r.net.clone());
                (r.nexthops, r.realm) = parse_multipath(a.data, family, r.realm).map_err(strange)?;
            } else if oif.is_some() || r.nh_id.is_none() {
                // An invalid index when there is no interface at all.
                let mut n = hop.nexthop(family, oif.unwrap_or(u32::MAX), nh_flags);
                n.weight = 0;
                r.nexthops.push(n);
            }
        }
        if hop.bad_stack {
            return Err(RouteError::LabelStack(r.net.clone()).into());
        }
        Ok(true)
    }

    /// Metric which the kernel will report for the route.
    pub fn reported_priority(&self) -> u32 {
        match self.family() {
            Some(Family::Mpls) => 0,
            Some(Family::Ip6) if self.priority == 0 => IP6_DEFAULT_METRIC,
            _ => self.priority,
        }
    }
    /// The route as the kernel will report it after installation, for
    /// comparison by [`Route::same_dest`] and [`Route::same_attrs`].
    pub fn as_reported(mut self) -> Route {
        if self.ty != libc::RTN_UNICAST {
            self.nexthops.clear();
        }
        let family = self.family();
        if family != Some(Family::Ip4) {
            self.scope = libc::RT_SCOPE_UNIVERSE;
            self.realm = 0;
        }
        if family == Some(Family::Mpls) {
            self.prefsrc = None;
            self.nexthops.iter_mut().for_each(|n| n.onlink = false);
        }
        self.priority = self.reported_priority();
        if let [n] = &mut self.nexthops[..] {
            n.weight = 0;
        }
        // Limits from ip_metrics_convert(). Zeros are not reported at all.
        self.metrics.retain_mut(|(id, v)| {
            if let Metric::Num(n) = v {
                *n = match *id {
                    RTAX_ADVMSS => (*n).min(65535 - 40),
                    RTAX_MTU => (*n).min(65535 - 15),
                    RTAX_HOPLIMIT => (*n).min(255),
                    _ => *n,
                };
            }
            *v != Metric::Num(0)
        });
        self
    }
    /// Do both routes send packets to the same place (`krt_same_dest`)? The order
    /// of next hops does not matter. The kernel need not tell the content of an object.
    pub fn same_dest(&self, o: &Route) -> bool {
        if let Some((a, b)) = self.nh_id.zip(o.nh_id) {
            return self.ty == o.ty && a == b;
        }
        fn same((a, b): (&RouteNexthop, &RouteNexthop)) -> bool {
            a.gw == b.gw
                && a.ifindex == b.ifindex
                && a.onlink == b.onlink
                && a.weight == b.weight
                && a.labels == b.labels
                && a.unknown_encap == b.unknown_encap
        }
        fn sorted(v: &[RouteNexthop]) -> Vec<&RouteNexthop> {
            let mut v: Vec<_> = v.iter().collect();
            v.sort();
            v
        }
        let (a, b) = (&self.nexthops, &o.nexthops);
        self.ty == o.ty
            && a.len() == b.len()
            && (a.iter().zip(b).all(same) || a.len() > 1 && sorted(a).into_iter().zip(sorted(b)).all(same))
    }
    /// Are other properties the same?
    pub fn same_attrs(&self, o: &Route) -> bool {
        self.scope == o.scope
            && self.prefsrc == o.prefsrc
            && self.realm == o.realm
            && self.metrics == o.metrics
    }
}

impl Family {
    /// Address of this family; MPLS uses either.
    fn ip(self, a: &Attr<'_>) -> ParseResult<IpAddr> {
        match self {
            Family::Ip4 => a.ip4(),
            Family::Ip6 => a.ip6(),
            Family::Mpls => a.ip(),
        }
    }
}

impl Request {
    /// IPv6 address, which may be a mapped IPv4 one.
    fn attr_ip6(&mut self, ty: u16, a: Ip6) -> &mut Request {
        self.attr(ty, &a.octets())
    }
}

fn parse_net(
    family: Family,
    dst: Option<Attr<'_>>,
    len: u8,
    src: Option<Ip6>,
    src_len: u8,
) -> Result<NetAddr, super::EventError> {
    let net = match family {
        Family::Mpls => match dst.map(|a| a.mpls()).transpose() {
            Ok(Some(l)) if l.len() == 1 => return Ok(NetAddr::Mpls { label: l[0] }),
            _ => return Err(RouteError::BadLabel.into()),
        },
        Family::Ip4 => {
            let dst = dst.map(|a| a.ip4()).transpose()?;
            NetAddr::ip4(dst.map_or(bird_lib::Ip4::NONE, IpAddr::to_ip4), len)
        }
        Family::Ip6 => {
            let dst = dst.map(|a| a.ip6()).transpose()?.map_or(Ip6::NONE, IpAddr::to_ip6);
            match src {
                Some(src) => NetAddr::sadr(dst, len, src, src_len),
                None => NetAddr::ip6(dst, len),
            }
        }
    };
    if net.validate() {
        Ok(net)
    } else {
        Err(RouteError::BadPrefix.into())
    }
}

/// `nl_parse_metrics`
fn parse_metrics(attrs: Attrs<'_>) -> ParseResult<Metrics> {
    let mut v = Metrics::new();
    for a in attrs {
        let a = a?;
        if a.ty == 0 || a.ty >= METRICS_MAX as u16 {
            continue;
        }
        let id = a.ty as u8;
        v.push((id, if id == RTAX_CC_ALGO { Metric::Text(a.str()?) } else { Metric::Num(a.u32()?) }));
    }
    if !v.is_sorted_by_key(|(id, _)| *id) {
        v.sort_by_key(|(id, _)| *id);
    }
    v.dedup_by_key(|(id, _)| *id);
    Ok(v)
}

/// Attributes of a next hop, which are found in a route, in an item of
/// `RTA_MULTIPATH` and, with other numbers, in a next hop object.
#[derive(Default)]
struct NexthopAttrs<'a> {
    gw: Option<IpAddr>,
    labels: Vec<u32>,
    encap_type: Option<u16>,
    encap: Option<Attr<'a>>,
    realm: u32,
    bad_stack: bool,
}
impl<'a> NexthopAttrs<'a> {
    fn add(&mut self, a: &Attr<'a>, family: Family) -> ParseResult<()> {
        match a.ty {
            libc::RTA_GATEWAY if family != Family::Mpls => self.gw = Some(family.ip(a)?),
            libc::RTA_VIA => self.gw = Some(a.via()?),
            libc::RTA_FLOW => self.realm = a.u32()?,
            libc::RTA_NEWDST if family == Family::Mpls => self.set_labels(Some(*a)),
            libc::RTA_ENCAP_TYPE => self.encap_type = Some(a.u16()?),
            libc::RTA_ENCAP => self.encap = Some(*a),
            _ => {}
        }
        Ok(())
    }
    fn set_labels(&mut self, a: Option<Attr<'_>>) {
        match a.map(|a| a.mpls()) {
            Some(Ok(l)) => self.labels = l,
            Some(Err(_)) => self.bad_stack = true,
            None => {}
        }
    }
    fn nexthop(&mut self, family: Family, ifindex: u32, flags: u8) -> RouteNexthop {
        let mut unknown_encap = None;
        if let (Some(ty), Some(a), true) = (self.encap_type, self.encap, family != Family::Mpls) {
            if ty == LWTUNNEL_ENCAP_MPLS {
                self.set_labels(a.nested().map_while(Result::ok).find(|a| a.ty == MPLS_IPTUNNEL_DST));
            } else {
                unknown_encap = Some(ty);
            }
        }
        RouteNexthop {
            gw: self.gw.unwrap_or(IpAddr::NONE),
            ifindex,
            onlink: flags & RTNH_F_ONLINK != 0,
            weight: 0,
            labels: std::mem::take(&mut self.labels),
            dead: flags & RTNH_F_DEAD != 0,
            unknown_encap,
        }
    }
}

/// Returns next hops and the last realm of them (`nl_parse_multipath`).
fn parse_multipath(mut data: &[u8], family: Family, mut realm: u32) -> ParseResult<(RouteNexthops, u32)> {
    let mut v = RouteNexthops::new();
    while !data.is_empty() {
        let len = get_u16(data, 0).ok_or(ParseError::Malformed)? as usize;
        let item = data.get(..len).ok_or(ParseError::Malformed)?;
        let (h, attrs) = split_header(item, NEXTHOP_HEADER)?;
        let mut hop = NexthopAttrs::default();
        for a in attrs {
            hop.add(&a?, family)?;
        }
        if hop.realm != 0 {
            realm = hop.realm;
        }
        let mut n = hop.nexthop(family, get_u32(h, 4).unwrap_or(0), h[2]);
        n.weight = h[3];
        if hop.bad_stack {
            return Err(ParseError::Malformed);
        }
        v.push(n);
        data = data.get(super::msg::align(len)..).unwrap_or_default();
    }
    if v.is_empty() {
        return Err(ParseError::Malformed);
    }
    Ok((v, realm))
}

impl RouteNexthop {
    /// Attributes for labels and the gateway (`nl_add_nexthop`).
    fn put(&self, r: &mut Request, family: Family) {
        if !self.labels.is_empty() {
            if family == Family::Mpls {
                r.attr_mpls(libc::RTA_NEWDST, &self.labels);
            } else {
                r.attr_u16(libc::RTA_ENCAP_TYPE, LWTUNNEL_ENCAP_MPLS);
                r.nest(libc::RTA_ENCAP, |r| {
                    r.attr_mpls(MPLS_IPTUNNEL_DST, &self.labels);
                });
            }
        }
        if self.gw.is_zero() {
            return;
        }
        match (family, self.gw.is_ip4()) {
            (Family::Ip4, true) | (Family::Ip6, false) => r.attr_ip(libc::RTA_GATEWAY, self.gw),
            _ => r.attr_via(libc::RTA_VIA, self.gw),
        };
    }
    /// Item of `RTA_MULTIPATH` (`nl_add_multipath`).
    fn put_multipath(&self, r: &mut Request, family: Family, realm: u32) {
        let mut h = [0; NEXTHOP_HEADER];
        // Flags are refused for MPLS routes.
        h[2] = if self.onlink && family != Family::Mpls { RTNH_F_ONLINK } else { 0 };
        h[3] = self.weight;
        h[4..8].copy_from_slice(&self.ifindex.to_ne_bytes());
        r.counted(&h, |r| {
            self.put(r, family);
            // The realm belongs to next hops in the kernel, but to the whole
            // route here.
            if realm != 0 && family != Family::Mpls {
                r.attr_u32(libc::RTA_FLOW, realm);
            }
        });
    }
}

/// Next hop object, which routes refer to by its number.
#[derive(Clone, PartialEq, Debug)]
pub enum NexthopObject {
    Blackhole,
    Single(RouteNexthop),
    /// Identifiers of other objects with their weights minus one.
    Group(Vec<(u32, u8)>),
    /// Objects for bridges and other unsupported ones.
    Other,
}

/// Request for one next hop object.
pub fn get_nexthop(id: u32) -> Request {
    let mut r = Request::new(RTM_GETNEXTHOP, 0, &[0; NHMSG_HEADER]);
    r.attr_u32(NHA_ID, id);
    r
}
/// Request to list all of them
pub fn dump_nexthops() -> Request {
    Request::new(RTM_GETNEXTHOP, libc::NLM_F_DUMP, &[0; NHMSG_HEADER])
}
pub fn delete_nexthop(id: u32) -> Request {
    let mut r = Request::new(RTM_DELNEXTHOP, libc::NLM_F_ACK, &[0; NHMSG_HEADER]);
    r.attr_u32(NHA_ID, id);
    r
}

/// Next hop object with what identifies it and tells who has created it
#[derive(Clone, PartialEq, Debug)]
pub struct Nexthop {
    pub id: u32,
    /// Routes of which family may use it. `None` for a group, which has members of its own.
    pub family: Option<Family>,
    /// `RTPROT_*`
    pub protocol: u8,
    pub object: NexthopObject,
}

impl Nexthop {
    /// Request to create the object. Its number must be free.
    pub fn create_request(&self) -> Request {
        let mut h = [0; NHMSG_HEADER];
        (h[0], h[2]) = (self.family.map_or(0, Family::code), self.protocol);
        if matches!(&self.object, NexthopObject::Single(n) if n.onlink) {
            h[4..8].copy_from_slice(&u32::from(RTNH_F_ONLINK).to_ne_bytes());
        }
        let flags = libc::NLM_F_CREATE | libc::NLM_F_EXCL | libc::NLM_F_ACK;
        let mut r = Request::new(RTM_NEWNEXTHOP, flags, &h);
        r.attr_u32(NHA_ID, self.id);
        match &self.object {
            NexthopObject::Single(n) => {
                r.attr_u32(NHA_OIF, n.ifindex);
                if !n.gw.is_zero() {
                    r.attr_ip(NHA_GATEWAY, n.gw);
                }
                if !n.labels.is_empty() {
                    r.attr_u16(NHA_ENCAP_TYPE, LWTUNNEL_ENCAP_MPLS);
                    // Unlike for routes, the kernel wants the flag here.
                    r.nest(NHA_ENCAP | libc::NLA_F_NESTED as u16, |r| {
                        r.attr_mpls(MPLS_IPTUNNEL_DST, &n.labels);
                    });
                }
            }
            NexthopObject::Group(members) => {
                let member = |(id, weight): &(u32, u8)| {
                    let mut m = [0; GROUP_MEMBER];
                    m[..4].copy_from_slice(&id.to_ne_bytes());
                    m[4] = *weight;
                    m
                };
                r.attr(NHA_GROUP, &members.iter().flat_map(member).collect::<Vec<_>>());
            }
            NexthopObject::Blackhole => _ = r.attr(NHA_BLACKHOLE, &[]),
            NexthopObject::Other => {}
        }
        r
    }

    /// Translate a message about an object. `None` when it has no number.
    pub fn parse(data: &[u8]) -> ParseResult<Option<Nexthop>> {
        let (h, attrs) = split_header(data, NHMSG_HEADER)?;
        let flags = get_u32(h, 4).unwrap_or(0) as u8;
        let family = Family::from_code(h[0]);
        let (mut id, mut oif, mut obj) = (None, 0, None);
        let mut hop = NexthopAttrs::default();
        for a in attrs {
            let a = a?;
            match a.ty {
                NHA_ID => id = Some(a.u32()?),
                NHA_GROUP => obj = Some(NexthopObject::Group(parse_group(a.data))),
                NHA_BLACKHOLE => obj = Some(NexthopObject::Blackhole),
                NHA_FDB => obj = Some(NexthopObject::Other),
                NHA_OIF => oif = a.u32()?,
                NHA_GATEWAY => hop.gw = Some(a.ip()?),
                NHA_ENCAP_TYPE => hop.encap_type = Some(a.u16()?),
                NHA_ENCAP => hop.encap = Some(a),
                _ => {}
            }
        }
        let single = hop.nexthop(family.unwrap_or(Family::Ip4), oif, flags);
        if hop.bad_stack {
            return Err(ParseError::Malformed);
        }
        let object = obj.unwrap_or(NexthopObject::Single(single));
        Ok(id.map(|id| Nexthop { id, family, protocol: h[2], object }))
    }
}
/// Array of `struct nexthop_grp`.
fn parse_group(data: &[u8]) -> Vec<(u32, u8)> {
    data.as_chunks::<GROUP_MEMBER>().0.iter().filter_map(|c| Some((get_u32(c, 0)?, c[4]))).collect()
}

#[cfg(test)]
mod tests {
    use super::super::msg::Msgs;
    use super::*;

    fn ip(s: &str) -> IpAddr {
        IpAddr::parse(s).unwrap()
    }
    fn hop(gw: &str, ifindex: u32) -> RouteNexthop {
        RouteNexthop { gw: ip(gw), ifindex, ..Default::default() }
    }
    fn net4(s: &str, len: u8) -> NetAddr {
        NetAddr::ip4(ip(s).to_ip4(), len)
    }
    fn hex(r: &mut Request) -> String {
        r.finish(1).unwrap().iter().map(|b| format!("{b:02x}")).collect()
    }
    fn parse(r: &mut Request) -> Result<Option<Route>, super::super::EventError> {
        let b = r.finish(1).unwrap().to_vec();
        let m = Msgs::new(&b).next().unwrap();
        Route::parse(&m)
    }
    /// What is sent is also what is understood.
    fn round_trip(r: &Route) {
        let got = parse(&mut r.install_request(RouteOp::Add)).unwrap().unwrap();
        assert_eq!(got, *r);
    }

    #[test]
    fn requests_round_trip() {
        let mut r = Route::new(net4("10.0.0.0", 8), 254);
        r.priority = 32;
        r.nexthops = vec![hop("192.168.0.1", 3)].into();
        r.nexthops[0].onlink = true;
        round_trip(&r);
        r.table = 100_000;
        r.nexthops = vec![hop("192.168.0.1", 3), hop("192.168.0.2", 4), hop("fe80::1", 4)].into();
        r.nexthops[1].weight = 7;
        r.nexthops[1].labels = vec![100, 200];
        r.realm = 5;
        r.prefsrc = Some(ip("192.168.0.9"));
        r.metrics = vec![(RTAX_MTU, Metric::Num(1400)), (RTAX_CC_ALGO, Metric::Text("bbr".into()))].into();
        round_trip(&r);
        let mut r = Route::new(NetAddr::sadr(ip("2001:db8::").to_ip6(), 32, ip("fd00::").to_ip6(), 8), 254);
        r.nexthops = vec![hop("::", 3)].into();
        r.nexthops[0].gw = IpAddr::NONE;
        round_trip(&r);
        r.nexthops.clear();
        r.ty = libc::RTN_BLACKHOLE;
        round_trip(&r);
    }

    #[test]
    fn many_labelled_nexthops_fit() {
        let mut r = Route::new(NetAddr::ip6(ip("2001:db8::").to_ip6(), 32), 254);
        r.realm = 1;
        r.nexthops = (0..255)
            .map(|i| RouteNexthop { labels: vec![i; 8], ..hop(&format!("fe80::{:x}", i + 1), 3) })
            .collect();
        round_trip(&r);
    }

    #[test]
    fn default_route_and_mapped_prefix_have_the_right_size() {
        let parse_dst = |n: NetAddr| {
            let mut r = Route::new(n, 254);
            r.ty = libc::RTN_BLACKHOLE;
            round_trip(&r)
        };
        parse_dst(NetAddr::ip6(Ip6::NONE, 0));
        parse_dst(net4("0.0.0.0", 0));
        parse_dst(NetAddr::ip6(ip("::ffff:0:0").to_ip6(), 96));
    }

    #[test]
    fn mpls_requests() {
        let mut r = Route::new(NetAddr::Mpls { label: 100 }, 254);
        r.priority = 32;
        r.nexthops = vec![RouteNexthop { labels: vec![200], onlink: true, ..hop("10.0.0.1", 3) }].into();
        // Scope, type and flags as required by the kernel, no metric.
        let text = hex(&mut r.install_request(RouteOp::Replace));
        assert_eq!(
            text,
            concat!(
                "40000000180005050100000000000000",
                "1c140000fe0c000100000000",
                "0800010000064100",
                "0800040003000000",
                "08001300000c8100",
                "0a00120002000a0000010000"
            )
            .replace(' ', "")
        );
        let text = hex(&mut r.delete_request());
        assert_eq!(
            text,
            "24000000190005000100000000000000 1c140000fe0c000100000000 0800010000064100".replace(' ', "")
        );
        // What only mpls-router-enhanced knows
        r.metrics = vec![(RTAX_MTU, Metric::Num(1400))].into();
        r.nexthops.push(RouteNexthop { weight: 3, onlink: true, ..hop("10.0.1.1", 4) });
        let got = parse(&mut r.install_request(RouteOp::Add)).unwrap().unwrap();
        assert!(got.same_dest(&r.clone().as_reported()) && got.same_attrs(&r.as_reported()));
        assert_eq!((got.nexthops[1].weight, &got.metrics[..]), (3, &[(RTAX_MTU, Metric::Num(1400))][..]));
    }

    /// The deepest stack gets to the kernel and back.
    #[test]
    fn deep_label_stack() {
        let labels: Vec<u32> = (100..100 + bird_lib::MAX_LABEL_STACK as u32).collect();
        let mut r = Request::new(0, 0, &[]);
        r.attr_mpls(libc::RTA_NEWDST, &labels);
        let sent = r.finish(0).unwrap()[16..].to_vec();
        let attr = Attrs(&sent).next().unwrap().unwrap();
        assert_eq!(attr.mpls().unwrap(), labels);
    }

    /// Requests recorded from the original, which the kernel used for testing
    /// cannot execute. Padding, not initialized by the original, is zeroed.
    #[test]
    fn labelled_routes_as_sent_by_the_original() {
        let labelled = |gw: &str, ifindex: u32, labels: &[u32]| RouteNexthop {
            labels: labels.to_vec(),
            ..hop(gw, ifindex)
        };
        let check = |net: NetAddr, nexthops: Vec<RouteNexthop>, want: &str| {
            let mut r = Route::new(net, 254);
            r.priority = 32;
            r.nexthops = nexthops.into();
            let sent = r.install_request(RouteOp::Add).finish(0).unwrap().to_vec();
            let text: String = sent.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(text, want.replace([' ', '\n'], ""), "{}", r.net);
        };
        let label = |label| NetAddr::Mpls { label };
        check(
            label(102),
            vec![labelled("10.0.0.2", 6, &[200, 300, 400])],
            "48000000180005060000000000000000 1c140000fe0c000100000000 0800010000066100 0800040006000000
             10001300000c80000012c00000190100 0a00120002000a0000020000",
        );
        check(
            label(103),
            vec![labelled("2001:db8::2", 6, &[201])],
            "4c000000180005060000000000000000 1c140000fe0c000100000000 0800010000067100 0800040006000000
             08001300000c9100 160012000a0020010db80000000000000000000000020000",
        );
        check(
            label(104),
            vec![hop("fe80::2", 7)],
            "44000000180005060000000000000000 1c140000fe0c000100000000 0800010000068100 0800040007000000
             160012000a00fe8000000000000000000000000000020000",
        );
        check(
            net4("10.2.0.0", 16),
            vec![labelled("10.0.0.2", 6, &[50, 51, 52, 53])],
            "5c000000180005060000000000000000 02100000fe0c000100000000 080001000a020000 0800060020000000
             0800040006000000 0600150001000000 180016001400010000032000000330000003400000035100
             080005000a000002",
        );
        check(
            net4("10.4.0.0", 16),
            vec![labelled("fe80::1", 6, &[70])],
            "60000000180005060000000000000000 02100000fe0c000100000000 080001000a040000 0800060020000000
             0800040006000000 0600150001000000 0c00160008000100 00046100
             160012000a00fe8000000000000000000000000000010000",
        );
        let mut hops =
            vec![labelled("10.0.0.2", 6, &[50]), hop("10.0.1.2", 7), labelled("10.0.1.3", 7, &[60, 61])];
        hops[0].weight = 1;
        check(
            net4("10.3.0.0", 16),
            hops,
            "8c000000180005060000000000000000 02100000fe0c000100000000 080001000a030000 0800060020000000
             60000900 2400000106000000 0600150001000000 0c0016000800010000032100 080005000a000002
             1000000007000000 080005000a000102
             2800000007000000 0600150001000000 10001600 0c0001000003c0000003d100 080005000a000103",
        );
        let mut hops = vec![labelled("2001:db8::2", 6, &[50, 16]), labelled("fe80::3", 7, &[3])];
        hops[0].weight = 1;
        check(
            NetAddr::ip6(ip("2001:db8:101::").to_ip6(), 48),
            hops,
            "a0000000180005060000000000000000 0a300000fe0c000100000000
             1400010020010db8010100000000000000000000 0800060020000000 68000900
             3400000106000000 0600150001000000 100016000c0001000003200000010100
             1400050020010db8000000000000000000000002
             3000000007000000 0600150001000000 0c0016000800010000003100
             14000500fe800000000000000000000000000003",
        );
    }

    #[test]
    fn deletion() {
        let mut r = Route::new(net4("10.0.0.0", 8), 254);
        r.nexthops = vec![hop("192.168.0.1", 3)].into();
        r.priority = 32;
        let d = parse(&mut r.delete_request()).unwrap().unwrap();
        assert_eq!((d.priority, d.scope, d.ty), (32, libc::RT_SCOPE_NOWHERE, 0));
        assert!(d.nexthops.is_empty());
        let d = parse(&mut r.delete_exact_request()).unwrap().unwrap();
        assert_eq!((d.priority, d.nexthops), (32, r.nexthops));
    }

    #[test]
    fn strange_routes() {
        let header = |family: i32, len: u8| {
            let mut h = [0; ROUTE_HEADER];
            (h[0], h[1], h[4], h[7]) = (family as u8, len, 254, libc::RTN_UNICAST);
            h
        };
        let new = |family, len| Request::new(libc::RTM_NEWROUTE, 0, &header(family, len));
        let dst = |r: &mut Request| {
            r.attr(libc::RTA_DST, &[10, 0, 0, 0]);
        };
        let err = |r: Result<_, super::super::EventError>| match r {
            Err(super::super::EventError::Route(e)) => e,
            r => panic!("{r:?}"),
        };

        // Route to nowhere gets an invalid interface.
        let r = parse(&mut new(libc::AF_INET, 0)).unwrap().unwrap();
        assert_eq!((r.net, r.nexthops[0].ifindex), (net4("0.0.0.0", 0), u32::MAX));
        assert_eq!(parse(&mut new(128, 0)), Ok(None));

        let mut r = new(libc::AF_INET, 33);
        dst(&mut r);
        assert_eq!(err(parse(&mut r)), RouteError::BadPrefix);
        let mut r = new(libc::AF_MPLS, 20);
        r.attr_mpls(libc::RTA_DST, &[16, 17]);
        assert_eq!(err(parse(&mut r)), RouteError::BadLabel);

        // Item of the multipath attribute longer or shorter than possible.
        for item in [&[0u8, 0, 0, 0, 1, 0, 0, 0][..], &[16, 0, 0, 0, 1, 0, 0, 0], &[8, 0], &[]] {
            let mut r = new(libc::AF_INET, 8);
            dst(&mut r);
            r.attr(libc::RTA_MULTIPATH, item);
            assert_eq!(err(parse(&mut r)), RouteError::Multipath(net4("10.0.0.0", 8)), "{item:?}");
        }
        let mut r = new(libc::AF_INET, 8);
        dst(&mut r);
        r.nest(libc::RTA_METRICS, |r| {
            r.attr_u16(RTAX_MTU as u16, 1);
        });
        assert_eq!(
            err(parse(&mut r)).to_string(),
            "Received route 10.0.0.0/8 with strange RTA_METRICS attribute"
        );
    }

    #[test]
    fn comparison_expects_changes_done_by_kernel() {
        let mut r = Route::new(NetAddr::ip6(ip("2001:db8::").to_ip6(), 32), 254);
        r.scope = libc::RT_SCOPE_LINK;
        r.realm = 4;
        r.metrics = vec![(RTAX_LOCK, Metric::Num(0)), (RTAX_MTU, Metric::Num(100_000))].into();
        r.nexthops = vec![RouteNexthop { weight: 5, ..hop("fe80::1", 3) }].into();
        let k = r.clone().as_reported();
        assert_eq!((k.scope, k.realm, k.priority), (0, 0, 1024));
        assert_eq!(k.metrics[..], [(RTAX_MTU, Metric::Num(65520))]);
        assert_eq!(k.nexthops[0].weight, 0);
        assert!(!k.same_attrs(&r));
        r.nexthops[0].weight = 0;
        assert!(k.same_dest(&r));
        r.nexthops[0].labels = vec![3];
        assert!(!k.same_dest(&r));
        r.nexthops.push(hop("fe80::2", 3));
        let mut other = r.clone();
        other.nexthops.reverse();
        assert!(r.same_dest(&other) && !r.same_dest(&k));
        other.nexthops[0].ifindex = 4;
        assert!(!r.same_dest(&other));
        r.ty = libc::RTN_BLACKHOLE;
        assert!(r.as_reported().nexthops.is_empty());
    }

    #[test]
    fn nexthop_objects() {
        let mut h = [0; NHMSG_HEADER];
        h[0] = libc::AF_INET6 as u8;
        h[4] = RTNH_F_ONLINK;
        let mut r = Request::new(RTM_NEWNEXTHOP, 0, &h);
        r.attr_u32(NHA_ID, 7).attr_u32(NHA_OIF, 3).attr_ip(NHA_GATEWAY, ip("fe80::1"));
        r.attr_u16(NHA_ENCAP_TYPE, LWTUNNEL_ENCAP_MPLS);
        r.nest(NHA_ENCAP, |r| {
            r.attr_mpls(MPLS_IPTUNNEL_DST, &[55]);
        });
        let want = RouteNexthop { onlink: true, labels: vec![55], ..hop("fe80::1", 3) };
        let parse = |r: &mut Request| Nexthop::parse(&r.finish(0).unwrap()[16..]).unwrap().unwrap();
        let get = |r: &mut Request| (parse(r).id, parse(r).object);
        assert_eq!(get(&mut r), (7, NexthopObject::Single(want)));
        let mut r = Request::new(RTM_NEWNEXTHOP, 0, &h);
        r.attr_u32(NHA_ID, 8).attr(NHA_GROUP, &[1, 0, 0, 0, 2, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(get(&mut r), (8, NexthopObject::Group(vec![(1, 2), (7, 0)])));
        let mut r = Request::new(RTM_NEWNEXTHOP, 0, &h);
        r.attr_u32(NHA_ID, 9).attr(NHA_BLACKHOLE, &[]);
        assert_eq!(get(&mut r), (9, NexthopObject::Blackhole));

        // What is sent is also what is understood.
        let labelled = |gw: &str, labels: &[u32]| RouteNexthop { labels: labels.to_vec(), ..hop(gw, 1) };
        let single = |family, n| (Some(family), NexthopObject::Single(n));
        for (family, object) in [
            single(Family::Ip4, RouteNexthop { gw: IpAddr::NONE, ..labelled("::", &[100007, 300]) }),
            single(Family::Ip6, RouteNexthop { onlink: true, ..labelled("fe80::1", &[16]) }),
            (None, NexthopObject::Group(vec![(1, 0), (7, 255)])),
            (Some(Family::Ip6), NexthopObject::Blackhole),
        ] {
            let n = Nexthop { id: 0x4200_0001, family, protocol: RTPROT_BIRD, object };
            assert_eq!(parse(&mut n.create_request()), n);
        }
    }

    /// A route which refers to an object is compared by its number. The kernel shows its content only
    /// with the setting `nexthop_compat_mode`.
    #[test]
    fn routes_by_objects() {
        let mut r = Route::new(net4("10.0.0.0", 8), 254);
        r.nexthops = vec![RouteNexthop { labels: vec![100], ..hop("::", 1) }].into();
        r.nh_id = Some(7);
        for op in [RouteOp::Add, RouteOp::Replace] {
            let sent = parse(&mut r.install_request(op)).unwrap().unwrap();
            assert_eq!((sent.nh_id, sent.nexthops.len()), (Some(7), 0));
            assert!(sent.same_dest(&r));
        }
        let other = |nh_id| Route { nh_id, ..r.clone() };
        assert!(!r.same_dest(&other(Some(8))) && r.same_dest(&other(None)));
    }
}
