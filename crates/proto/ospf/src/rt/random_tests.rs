//! Random databases of a border router with several areas. Its routes and LSAs are compared
//! with a slow and simple calculation, which follows RFC 2328 and RFC 3101 and shares
//! nothing with the real one. As the same router sees one database after another, this
//! verifies also what it remembers from the last calculation.

use crate::body::*;
use crate::config::GrMode;
use crate::iface::IfaceState;
use crate::lsa::*;
use crate::lsdb::{LsaKey, LsaMode};
use crate::neighbor::NeighState;
use crate::testnet::*;
use crate::*;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

struct Random(u64);
impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) as usize % n
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    fn metric(&mut self) -> u32 {
        1 + self.below(4) as u32
    }
}

/// Routers and networks (with a designated router) of an area, both numbered.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Node {
    Lan(u32),
    Router(u32),
}
use Node::{Lan, Router};

/// The tested router is the number 1.
const ME: u32 = 1;
const ROUTERS: u32 = 7;
const LANS: u32 = 3;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Normal,
    Stub,
    Nssa,
}

#[derive(Default)]
struct Area {
    flags: BTreeMap<u32, u32>,
    /// Metrics of links by both ends.
    links: BTreeMap<(Node, Node), u32>,
    stubs: BTreeMap<(u32, String), u32>,
    sum_nets: BTreeMap<(u32, String), u32>,
    sum_rts: BTreeMap<(u32, u32), u32>,
    nssa: BTreeMap<(u32, String), ExtLsa>,
}

/// Areas 0, 1, ... with these types; an area has our point-to-point interface to the
/// router 2 and an interface to the network 1.
struct Model {
    is_v2: bool,
    kinds: Vec<Kind>,
    /// Our interfaces in the area work.
    is_attached: Vec<bool>,
    /// Boundary routers. In each area, they have the same flag.
    asbrs: BTreeSet<u32>,
    /// Costs and weights of our interfaces
    costs: Vec<[u32; 2]>,
    weights: Vec<[u32; 2]>,
    has_summaries: bool,
    rfc1583: bool,
    /// Without it, just one of equal paths is used.
    ecmp: bool,
    merge_external: bool,
    discard_routes: bool,
    aggregate_equal: bool,
    /// Metric of default routes of type 2 which we announce to NSSAs, 1000 of type 1 without it.
    default_cost2: Option<u32>,
    /// Ranges with the flag `hidden` by areas, and those of external routes with tags.
    ranges: Vec<BTreeMap<&'static str, bool>>,
    ext_ranges: Vec<BTreeMap<&'static str, bool>>,
    areas: Vec<Area>,
    externals: BTreeMap<(u32, String), ExtLsa>,
}

// The model and the simple calculation use addresses of IPv4. In OSPFv3, each of them stands
// for a /64 network, so that 10.1.0.0/16 is 2001:db8:a01::/48. Link-local addresses are made
// of them, too.

fn six(a: IpAddr) -> IpAddr {
    let a = a.to_ip4().0;
    ip(&format!("2001:db8:{:x}:{:x}::", a >> 16, a & 0xffff))
}
fn link_local(a: &str) -> String {
    let a = ip(a).to_ip4().0;
    format!("fe80::{:x}:{:x}", a >> 16, a & 0xffff)
}
fn four(a: IpAddr) -> IpAddr {
    if a.is_ip4() || a.is_zero() {
        return a;
    }
    let octets = a.to_ip6().octets();
    let part = if a.is_link_local() { &octets[12..] } else { &octets[4..8] };
    Ip4(u32::from_be_bytes(part.try_into().expect("four octets"))).into()
}
/// Replace addresses of IPv6 in a text.
fn text_with_four(text: &str) -> String {
    let word = |w: &str| match w.split_once('/') {
        _ if !w.contains(':') => w.to_owned(),
        Some((_, "0")) => "0.0.0.0/0".to_owned(),
        Some((a, len)) => format!("{}/{}", four(ip(a)), len.parse::<u8>().expect("bad length") - 32),
        None => four(ip(w)).to_string(),
    };
    text.split(' ').map(word).collect::<Vec<_>>().join(" ")
}

const NETS: [&str; 8] = [
    "10.50.0.0/24",
    "10.50.1.0/24",
    "10.50.2.0/24",
    "10.50.4.0/24",
    "10.50.5.0/24",
    "10.50.0.0/22",
    "10.50.4.0/22",
    "10.50.1.0/25",
];
const RANGES: [&str; 3] = ["10.50.0.0/22", "10.50.4.0/22", "10.50.0.0/21"];
const EXT_NETS: [&str; 8] = [
    "172.16.0.0/24",
    "172.16.1.0/24",
    "172.16.4.0/24",
    "172.16.0.0/22",
    "172.16.4.0/22",
    // They compete with internal ones.
    "10.50.1.0/24",
    "10.50.0.0/22",
    "0.0.0.0/0",
];

impl Model {
    fn new(rnd: &mut Random) -> Model {
        let kinds = [Kind::Normal, Kind::Stub, Kind::Nssa];
        let mut list = vec![Kind::Normal];
        (0..rnd.below(4)).for_each(|_| list.push(kinds[rnd.below(3)]));
        let mut m = Model {
            is_v2: rnd.chance(50),
            costs: vec![],
            weights: vec![],
            has_summaries: false,
            rfc1583: rnd.chance(30),
            ecmp: false,
            merge_external: false,
            discard_routes: false,
            aggregate_equal: false,
            default_cost2: None,
            ranges: vec![],
            ext_ranges: vec![],
            areas: list.iter().map(|_| Area::default()).collect(),
            asbrs: BTreeSet::new(),
            externals: BTreeMap::new(),
            is_attached: vec![true; list.len()],
            kinds: list,
        };
        m.change_options(rnd);
        m
    }
    /// Choose options which can be changed without a restart.
    fn change_options(&mut self, rnd: &mut Random) {
        let mut ranges = |nets: &[&'static str], percent| -> Vec<BTreeMap<_, _>> {
            let mut choose = |_: &Kind| {
                let nets = nets.iter().filter(|_| rnd.chance(percent)).copied().collect::<Vec<_>>();
                nets.into_iter().map(|n| (n, rnd.chance(30))).collect()
            };
            self.kinds.iter().map(&mut choose).collect()
        };
        (self.ranges, self.ext_ranges) = (ranges(&RANGES, 40), ranges(&EXT_NETS[3..5], 40));
        let mut pairs = || self.kinds.iter().map(|_| [rnd.metric(), rnd.metric()]).collect();
        (self.costs, self.weights) = (pairs(), pairs());
        self.has_summaries = rnd.chance(70);
        self.ecmp = rnd.chance(70);
        self.merge_external = rnd.chance(50);
        self.discard_routes = rnd.chance(70);
        self.aggregate_equal = rnd.chance(20);
        self.default_cost2 = rnd.chance(50).then(|| rnd.metric());
    }
    /// Flags of a router in an area
    fn flags(&self, a: usize, router: u32) -> u32 {
        let boundary = if self.asbrs.contains(&router) { OPT_RT_E } else { 0 };
        self.areas[a].flags.get(&router).copied().unwrap_or(0) | boundary
    }
    fn is_abr(&self) -> bool {
        self.is_attached.iter().filter(|x| **x).count() > 1
    }
    /// The area whose summaries are used
    fn main_area(&self) -> usize {
        self.is_attached.iter().position(|x| *x).filter(|_| !self.is_abr()).unwrap_or(0)
    }
    /// A network and an address in the protocol
    fn net(&self, n: &str) -> NetAddr {
        let n = net(n);
        match (self.is_v2, n.pxlen()) {
            (true, _) => n,
            (_, 0) => net("::/0"),
            (_, len) => NetAddr::from_ipa(six(n.prefix()), len + 32),
        }
    }
    fn external(&self, e: &ExtLsa) -> ExtLsa {
        let fwaddr = if self.is_v2 || e.fwaddr.is_zero() { e.fwaddr } else { six(e.fwaddr) };
        ExtLsa { net: self.net(&e.net.to_string()), fwaddr, ..e.clone() }
    }
    fn config(&self) -> String {
        let mut text = format!("rfc1583compat {}; ", if self.rfc1583 { "yes" } else { "no" });
        text += if self.ecmp { "ecmp yes; " } else { "ecmp no; " };
        text += if self.merge_external { "merge external yes; " } else { "" };
        text += if self.discard_routes { "" } else { "discard routes no; " };
        for (a, kind) in self.kinds.iter().enumerate() {
            text += &format!("area {a} {{ ");
            text += ["", "stub; ", "nssa; translator; "][*kind as usize];
            if *kind != Kind::Normal {
                text += if self.has_summaries { "summary; " } else { "summary no; " };
            }
            if let (Kind::Nssa, true, Some(cost)) = (kind, self.has_summaries, self.default_cost2) {
                text += &format!("default cost2 {cost}; ");
            }
            let ranges = |list: &BTreeMap<&str, bool>, option: &str| -> String {
                list.iter()
                    .map(|(n, hidden)| {
                        format!("{} {}; ", self.net(n), if *hidden { "hidden" } else { option })
                    })
                    .collect()
            };
            text += &format!("networks {{ {} }}; ", ranges(&self.ranges[a], ""));
            text += if self.aggregate_equal { "aggregate equal networks; " } else { "" };
            text += &format!("external {{ {} }}; ", ranges(&self.ext_ranges[a], "tag 9"));
            for (i, ty) in ["ptp", "broadcast"].iter().enumerate() {
                let (cost, weight) = (self.costs[a][i], self.weights[a][i]);
                let n = 2 * a + 1 + i;
                text +=
                    &format!(r#"interface "eth{n}" {{ type {ty}; cost {cost}; ecmp weight {weight}; }}; "#);
            }
            text += "}; ";
        }
        text
    }

    /// Change something. Links are changed on one side, too, so there are many which do not
    /// lead back.
    fn change(&mut self, rnd: &mut Random) {
        let a = rnd.below(self.areas.len());
        let kind = self.kinds[a];
        let router = 2 + rnd.below(ROUTERS as usize - 1) as u32;
        let metric = rnd.metric();
        let is_removed = rnd.chance(35);
        let area = &mut self.areas[a];
        fn set<K: Ord, V>(map: &mut BTreeMap<K, V>, key: K, value: V, is_removed: bool) {
            match is_removed {
                true => _ = map.remove(&key),
                false => _ = map.insert(key, value),
            }
        }
        match rnd.below(16) {
            0..=3 => {
                let to = 1 + rnd.below(ROUTERS as usize) as u32;
                if to != router && (to != ME || router == 2) {
                    set(&mut area.links, (Router(router), Router(to)), metric, is_removed);
                    if to != ME && rnd.chance(80) {
                        set(&mut area.links, (Router(to), Router(router)), rnd.metric(), is_removed);
                    }
                }
            }
            4..=6 => {
                let lan = Lan(1 + rnd.below(LANS as usize) as u32);
                set(&mut area.links, (Router(router), lan), metric, is_removed);
                if rnd.chance(80) {
                    set(&mut area.links, (lan, Router(router)), 0, is_removed);
                }
            }
            7..=8 => {
                area.flags.insert(router, [0, OPT_RT_B, OPT_RT_B, OPT_RT_B | OPT_RT_V][rnd.below(4)]);
                if rnd.chance(70) {
                    _ = self.asbrs.insert(router)
                } else {
                    _ = self.asbrs.remove(&router)
                }
            }
            9 => set(&mut area.stubs, (router, NETS[rnd.below(8)].to_owned()), metric, is_removed),
            10 | 11 => {
                let metric = if rnd.chance(10) { LSINFINITY } else { metric };
                set(&mut area.sum_nets, (router, NETS[rnd.below(8)].to_owned()), metric, is_removed)
            }
            12 => {
                let to = 1 + rnd.below(ROUTERS as usize) as u32;
                if kind == Kind::Normal {
                    set(&mut area.sum_rts, (router, to), metric, is_removed)
                }
            }
            _ => {
                let net = EXT_NETS[rnd.below(EXT_NETS.len())];
                let fwaddrs = [
                    "10.50.1.9".to_owned(),
                    "10.50.1.200".to_owned(),
                    "10.50.4.9".to_owned(),
                    format!("10.{a}.1.77"),
                    format!("10.{a}.2.77"),
                    "10.99.0.1".to_owned(),
                ];
                let fwaddr =
                    if rnd.chance(40) { IpAddr::NONE } else { ip(&fwaddrs[rnd.below(fwaddrs.len())]) };
                let tag = [0, 0, 5][rnd.below(3)];
                let ext = if rnd.chance(50) { ext1(net, metric) } else { ext2(net, metric) };
                let ext = ExtLsa { fwaddr, tag, ..ext };
                // There is no rule for equal LSAs of a router in two areas.
                let router = match kind {
                    Kind::Nssa => 2 + (router + a as u32) % 2 * 3 + a as u32 % 3,
                    _ => router,
                };
                let key = (router, net.to_owned());
                match kind {
                    Kind::Nssa => {
                        let propagate = rnd.chance(70);
                        set(&mut area.nssa, key, ExtLsa { propagate, ..ext }, is_removed)
                    }
                    _ => set(&mut self.externals, key, ext, is_removed),
                }
            }
        }
    }

    // LSAs

    fn lsas(&self) -> BTreeMap<LsaKey, (u32, Vec<u8>)> {
        let mut all = BTreeMap::new();
        for (a, area) in self.areas.iter().enumerate() {
            let domain = a as u32;
            for router in 2..=ROUTERS {
                self.router_lsas(&mut all, a, router);
            }
            for lan in 1..=LANS {
                self.network_lsas(&mut all, a, lan);
            }
            for ((router, n), metric) in &area.sum_nets {
                let key = LsaKey { domain, ty: LsaType::SUM_NET, id: id_of(n), rt: r(*router) };
                all.insert(key, (OPT_E, sum_net_body(&self.net(n), *metric, self.is_v2).to_vec()));
            }
            for ((router, to), metric) in &area.sum_rts {
                let sum = SumRt { drid: r(*to), metric: *metric, options: 0 };
                let key = LsaKey { domain, ty: LsaType::SUM_RT, id: r(*to), rt: r(*router) };
                all.insert(key, (OPT_E, sum_rt_body(&sum, self.is_v2).to_vec()));
            }
            for ((router, n), ext) in &area.nssa {
                let key = LsaKey { domain, ty: LsaType::NSSA, id: id_of(n), rt: r(*router) };
                let body = self.external(ext).body(self.is_v2).to_vec();
                all.insert(key, (if ext.propagate { OPT_P } else { 0 }, body));
            }
        }
        for ((router, n), ext) in &self.externals {
            let key = LsaKey { domain: 0, ty: LsaType::EXT, id: id_of(n), rt: r(*router) };
            all.insert(key, (OPT_E, self.external(ext).body(self.is_v2).to_vec()));
        }
        all
    }
    /// Router-LSA, and prefix-LSA in OSPFv3
    fn router_lsas(&self, all: &mut BTreeMap<LsaKey, (u32, Vec<u8>)>, a: usize, router: u32) {
        let (area, domain, rt) = (&self.areas[a], a as u32, r(router));
        let mut links = vec![];
        for ((_, to), metric) in area.links.iter().filter(|((from, _), _)| *from == Router(router)) {
            let metric = *metric as u16;
            let own = |lan| format!("10.{a}.{lan}.{router}");
            links.push(match *to {
                Router(to) if self.is_v2 => ptp(r(to), &format!("10.9.{to}.{router}"), metric),
                Router(ME) => ptp3(r(ME), PTP_ID + ME, ptp_index(a), metric),
                Router(to) => ptp3(r(to), PTP_ID + to, PTP_ID + router, metric),
                Lan(lan) if self.is_v2 => transit(&format!("10.{a}.{lan}.254"), &own(lan), metric),
                Lan(lan) => {
                    RtLink { ty: LinkType::Net, ..ptp3(r(200 + lan), LAN_ID + lan, LAN_ID + lan, metric) }
                }
            });
        }
        let stubs = area.stubs.iter().filter(|((r, _), _)| *r == router);
        let stubs: Vec<_> = stubs.map(|((_, n), metric)| (n, *metric as u16)).collect();
        let head = if self.is_v2 {
            links.extend(stubs.iter().map(|(n, metric)| stub(n, *metric)));
            links.len() as u32
        } else {
            let list: Vec<_> =
                stubs.iter().map(|(n, metric)| px(&self.net(n).to_string(), *metric)).collect();
            let body = prefix_lsa_body(LsaType::RT, 0, rt, &list);
            all.insert(LsaKey { domain, ty: LsaType::PREFIX, id: 0, rt }, (0, body));
            OPT_V6 | OPT_R
        };
        let mut body = (self.flags(a, router) | head).to_be_bytes().to_vec();
        links.iter().for_each(|l| put_rt_link(&mut body, l, self.is_v2));
        let id = if self.is_v2 { rt } else { 0 };
        all.insert(LsaKey { domain, ty: LsaType::RT, id, rt }, (OPT_E, body));
    }
    /// Network-LSA, and prefix-LSA in OSPFv3. The designated router is not important.
    fn network_lsas(&self, all: &mut BTreeMap<LsaKey, (u32, Vec<u8>)>, a: usize, lan: u32) {
        let (domain, rt) = (a as u32, r(200 + lan));
        let (id, head) = match self.is_v2 {
            true => (ip(&format!("10.{a}.{lan}.254")).to_ip4().0, mask_of(24)),
            false => (LAN_ID + lan, OPT_V6 | OPT_R),
        };
        let members = self.areas[a].members(lan);
        let words = [head].into_iter().chain(members.iter().map(|m| r(*m)));
        let body = words.flat_map(u32::to_be_bytes).collect();
        all.insert(LsaKey { domain, ty: LsaType::NET, id, rt }, (OPT_E, body));
        if !self.is_v2 {
            let list = [px(&self.net(&format!("10.{a}.{lan}.0/24")).to_string(), 0)];
            let body = prefix_lsa_body(LsaType::NET, id, rt, &list);
            all.insert(LsaKey { domain, ty: LsaType::PREFIX, id, rt }, (0, body));
        }
    }
}
// Identifiers of interfaces of other routers in OSPFv3: the first ones with the number of the
// router on the other side, the second ones with that of the network.
const PTP_ID: u32 = 100;
const LAN_ID: u32 = 10;
/// Index of our point-to-point interface, the other one is next.
fn ptp_index(a: usize) -> u32 {
    2 * a as u32 + 1
}
/// Different for all networks.
fn id_of(n: &str) -> u32 {
    let n = net(n);
    n.prefix().to_ip4().0 + (32 - n.pxlen() as u32)
}
impl Area {
    /// Routers listed in the network-LSA. We are always there.
    fn members(&self, lan: u32) -> BTreeSet<u32> {
        let others = self.links.keys().filter_map(|(from, to)| match (from, to) {
            (Lan(l), Router(r)) if *l == lan => Some(*r),
            _ => None,
        });
        others.chain((lan == 1).then_some(ME)).collect()
    }
}

// The simple calculation

/// Interface and gateway
type Hops = BTreeSet<(u32, Option<IpAddr>)>;

#[derive(Clone, Debug)]
struct Route {
    /// 0 intra-area, 1 inter-area, 2 and 3 external
    kind: u32,
    metric1: u32,
    metric2: u32,
    tag: u32,
    hops: Hops,
    area: usize,
    /// Transit area
    transit: Option<usize>,
    ext: Option<ExtLsa>,
}

impl Route {
    fn discard(kind: u32) -> Route {
        let (metric1, metric2) = (LSINFINITY, if kind == 3 { LSINFINITY } else { 0 });
        Route { kind, metric1, metric2, tag: 0, hops: Hops::new(), area: 0, transit: None, ext: None }
    }
}

struct Oracle<'a> {
    m: &'a Model,
    /// Distances and next hops by areas
    nodes: Vec<BTreeMap<Node, (u32, Hops)>>,
    /// Border and boundary routers by areas, with flags
    routers: Vec<BTreeMap<u32, (u32, Route)>>,
    routes: BTreeMap<NetAddr, Route>,
    /// Own LSAs: networks and routers in summaries by areas, and external ones
    sum_nets: Vec<BTreeSet<String>>,
    sum_rts: Vec<BTreeSet<String>>,
    exts: BTreeSet<String>,
}

impl<'a> Oracle<'a> {
    fn new(m: &'a Model) -> Oracle<'a> {
        let count = m.areas.len();
        let mut o = Oracle {
            m,
            nodes: (0..count).map(|a| nodes_of(m, a)).collect(),
            routers: vec![BTreeMap::new(); count],
            routes: BTreeMap::new(),
            sum_nets: vec![BTreeSet::new(); count],
            sum_rts: vec![BTreeSet::new(); count],
            exts: BTreeSet::new(),
        };
        (0..count).for_each(|a| o.intra_area(a));
        o.inter_area();
        (1..count).for_each(|a| o.transit(a));
        let internal = o.routes.clone();
        if m.is_abr() {
            o.summaries(&internal);
        }
        o.externals();
        if m.is_abr() {
            o.translate();
        }
        o
    }
    fn is_better(new: &Route, old: &Route) -> std::cmp::Ordering {
        let key = |r: &Route| (Reverse(r.kind), Reverse(r.metric1), r.area);
        key(new).cmp(&key(old))
    }
    fn add(&mut self, n: NetAddr, new: Route) {
        match self.routes.get_mut(&n) {
            None => _ = self.routes.insert(n, new),
            Some(old) => match Self::is_better(&new, old) {
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => old.hops.extend(new.hops),
                std::cmp::Ordering::Greater => *old = new,
            },
        }
    }

    fn intra_area(&mut self, a: usize) {
        let (m, area) = (self.m, &self.m.areas[a]);
        let route = |metric1, hops| Route {
            kind: 0,
            metric1,
            metric2: 0,
            tag: 0,
            hops,
            area: a,
            transit: None,
            ext: None,
        };
        let device = |i: usize| Hops::from([((2 * a + i) as u32, None)]);
        if !m.is_attached[a] {
            return;
        }
        // The network 1 has a designated router always, see `connect`.
        self.add(net(&format!("10.{a}.111.0/24")), route(m.costs[a][0], device(1)));
        for (node, (dist, hops)) in self.nodes[a].clone() {
            match node {
                Lan(lan) => self.add(net(&format!("10.{a}.{lan}.0/24")), route(dist, hops)),
                Router(ME) => {}
                Router(router) => {
                    for ((_, n), metric) in area.stubs.iter().filter(|((r, _), _)| *r == router) {
                        self.add(net(n), route(dist + metric, hops.clone()));
                    }
                    let flags = m.flags(a, router);
                    if flags != 0 {
                        self.routers[a].insert(router, (flags, route(dist, hops)));
                    }
                }
            }
        }
    }
    fn inter_area(&mut self) {
        // The first one is the backbone, or the only area.
        let main = self.m.main_area();
        let area = &self.m.areas[main];
        let border: BTreeMap<_, _> = self.routers[main].clone();
        let through = |router: &u32, metric: u32| {
            let (flags, abr) = border.get(router)?;
            let is_usable = flags & OPT_RT_B != 0 && metric != LSINFINITY;
            is_usable.then(|| Route { kind: 1, metric1: abr.metric1 + metric, ..abr.clone() })
        };
        for ((router, n), metric) in &area.sum_nets {
            if let Some(route) = through(router, *metric) {
                self.add(net(n), route);
            }
        }
        for ((router, to), metric) in area.sum_rts.iter().filter(|((_, to), _)| *to != ME) {
            let Some(new) = through(router, *metric) else { continue };
            match self.routers[main].get_mut(to) {
                None => _ = self.routers[main].insert(*to, (OPT_RT_E, new)),
                Some((_, old)) => match Self::is_better(&new, old) {
                    std::cmp::Ordering::Less => {}
                    std::cmp::Ordering::Equal => old.hops.extend(new.hops),
                    std::cmp::Ordering::Greater => *old = new,
                },
            }
        }
    }
    fn is_transit(&self, a: usize) -> bool {
        self.routers[a].values().any(|(flags, r)| flags & OPT_RT_V != 0 && r.kind == 0)
    }
    /// 16.3 of RFC 2328 for one area
    fn transit(&mut self, a: usize) {
        if !self.is_transit(a) {
            return;
        }
        let area = &self.m.areas[a];
        let through = |o: &Self, router: &u32, metric: u32| {
            let (_, abr) = o.routers[a].get(router).filter(|_| metric != LSINFINITY)?;
            Some((abr.metric1 + metric, abr.hops.clone()))
        };
        let improve = |route: &mut Route, (metric, hops): (u32, Hops)| {
            if route.area != 0 {
                return;
            }
            if metric < route.metric1 {
                (route.metric1, route.hops, route.transit) = (metric, hops, Some(a));
            } else if metric == route.metric1 && route.transit == Some(a) {
                route.hops.extend(hops);
            }
        };
        for ((router, n), metric) in &area.sum_nets {
            let Some(path) = through(self, router, *metric) else { continue };
            self.routes.get_mut(&net(n)).into_iter().for_each(|r| improve(r, path.clone()));
        }
        for ((router, to), metric) in &area.sum_rts {
            let Some(path) = through(self, router, *metric) else { continue };
            self.routers[0].get_mut(to).into_iter().for_each(|r| improve(&mut r.1, path.clone()));
        }
    }

    /// Summary LSAs (12.4.3 of RFC 2328)
    fn summaries(&mut self, internal: &BTreeMap<NetAddr, Route>) {
        let m = self.m;
        // Metrics of ranges by their areas
        let mut ranges: BTreeMap<(usize, NetAddr), u32> = BTreeMap::new();
        let range_of = |n: &NetAddr, r: &Route| {
            let all = m.ranges[r.area].keys().map(|range| net(range)).filter(|range| n.is_in(range));
            all.max_by_key(NetAddr::pxlen).filter(|_| r.kind == 0)
        };
        for (n, r) in internal {
            if let Some(range) = range_of(n, r) {
                let metric = ranges.entry((r.area, range)).or_default();
                *metric = r.metric1.max(*metric);
            }
        }
        // A range replaces an inter-area route.
        for (_, range) in ranges.keys() {
            if self.routes.get(range).is_some_and(|r| r.kind == 1) {
                self.routes.remove(range);
            }
        }
        // Each range with a network inside (11.1), also when a more specific one has it
        for (a, list) in m.ranges.iter().enumerate().filter(|_| m.discard_routes) {
            for range in list.keys().map(|range| net(range)) {
                let is_active = internal.iter().any(|(n, r)| r.kind == 0 && r.area == a && n.is_in(&range));
                if is_active && self.routes.get(&range).is_none_or(|r| r.kind == 1) {
                    self.routes.insert(range, Route::discard(1));
                }
            }
        }
        for a in 0..m.areas.len() {
            let is_transit = self.is_transit(a);
            if m.kinds[a] == Kind::Stub || m.kinds[a] == Kind::Nssa && !m.has_summaries {
                self.sum_nets[a].insert("0.0.0.0/0 1000".into());
            }
            if m.kinds[a] != Kind::Normal && !m.has_summaries {
                continue;
            }
            let mut found: BTreeMap<NetAddr, u32> = BTreeMap::new();
            for ((source, range), metric) in &ranges {
                let is_hidden = m.ranges[*source].iter().any(|(n, hidden)| net(n) == *range && *hidden);
                if *source != a && !is_hidden && !(*source == 0 && is_transit) {
                    let old = found.entry(range.clone()).or_default();
                    *old = (*metric).max(*old);
                }
            }
            for (n, r) in &self.routes {
                let is_inside = range_of(n, r).is_some() && !(r.area == 0 && is_transit);
                let is_wanted = r.area != a
                    && r.transit != Some(a)
                    && !(r.kind == 1 && a == 0)
                    && r.metric1 != LSINFINITY;
                if is_wanted && !is_inside {
                    found.entry(n.clone()).or_insert(r.metric1);
                }
            }
            self.sum_nets[a].extend(found.iter().map(|(n, metric)| format!("{n} {metric}")));
        }
        // 16.4 (3): the best boundary routers of all areas
        let asbrs = self.asbrs();
        for a in (0..m.areas.len()).filter(|a| m.kinds[*a] == Kind::Normal) {
            let is_wanted = |r: &Route| r.area != a && r.transit != Some(a);
            let list = asbrs.iter().filter(|(_, r)| is_wanted(r));
            self.sum_rts[a] = list.map(|(id, x)| format!("{} {}", RouterId(r(*id)), x.metric1)).collect();
        }
    }
    fn asbrs(&self) -> BTreeMap<u32, Route> {
        let mut best: BTreeMap<u32, Route> = BTreeMap::new();
        for a in (0..self.routers.len()).filter(|a| self.m.kinds[*a] == Kind::Normal) {
            for (id, (_, new)) in self.routers[a].iter().filter(|(_, (flags, _))| flags & OPT_RT_E != 0) {
                let key = |r: &Route| (self.is_preferred(r), Reverse(r.metric1), r.area);
                if best.get(id).is_none_or(|old| key(new) > key(old)) {
                    best.insert(*id, new.clone());
                }
            }
        }
        best
    }
    /// 16.4.1 of RFC 2328
    fn is_preferred(&self, r: &Route) -> bool {
        !self.m.rfc1583 && r.kind == 0 && r.area != 0
    }

    /// 16.4 of RFC 2328, 2.5 of RFC 3101
    fn externals(&mut self) {
        let (m, internal, asbrs) = (self.m, self.routes.clone(), self.asbrs());
        let externals = m.externals.iter().map(|(key, ext)| (None, key, ext));
        let nssa = m
            .areas
            .iter()
            .enumerate()
            .flat_map(|(a, area)| area.nssa.iter().map(move |(key, ext)| (Some(a), key, ext)));
        let mut found: BTreeMap<NetAddr, Vec<Candidate>> = BTreeMap::new();
        // Default routes in NSSAs by areas, when we are a border router
        let mut defaults: BTreeMap<usize, Vec<Candidate>> = BTreeMap::new();
        for (nssa, (router, _), ext) in externals.chain(nssa) {
            let asbr = match nssa {
                None => asbrs.get(router),
                Some(a) => {
                    self.routers[a].get(router).filter(|(flags, _)| flags & OPT_RT_E != 0).map(|x| &x.1)
                }
            };
            let Some(asbr) = asbr else { continue };
            let mut path = asbr.clone();
            if !ext.fwaddr.is_zero() {
                let host = NetAddr::host(ext.fwaddr);
                let all = internal.iter().filter(|(n, _)| host.is_in(n));
                let Some((_, to_addr)) = all.max_by_key(|(n, _)| n.pxlen()) else { continue };
                // Packets to the forwarding address would be dropped.
                if to_addr.metric1 == LSINFINITY {
                    continue;
                }
                if nssa.is_some_and(|a| to_addr.kind != 0 || to_addr.area != a) {
                    continue;
                }
                if nssa.is_none() && m.kinds[to_addr.area] != Kind::Normal {
                    continue;
                }
                path = to_addr.clone();
                path.hops = path.hops.iter().map(|(i, gw)| (*i, gw.or(Some(ext.fwaddr)))).collect();
            }
            // 2.5 (6e) of RFC 3101
            let priority = match nssa {
                Some(_) if ext.propagate => 2,
                Some(_) => 0,
                None => 1,
            };
            let is_preferred = self.is_preferred(&path);
            let area = nssa.unwrap_or(0);
            let base = Route { area, tag: ext.tag, transit: None, ext: nssa.map(|_| ext.clone()), ..path };
            let route = match ext.ebit {
                true => Route { kind: 3, metric2: ext.metric, ..base },
                false => Route { kind: 2, metric1: base.metric1 + ext.metric, ..base },
            };
            let candidate = Candidate { route, is_preferred, order: (priority, *router) };
            match nssa.filter(|_| ext.net.pxlen() == 0 && m.is_abr()) {
                Some(a) => defaults.entry(a).or_default().push(candidate),
                None => found.entry(ext.net.clone()).or_default().push(candidate),
            }
        }
        // Only one with the P-bit is used, and just when nobody inside would send packets to a border
        // router instead, such as us with the distance zero.
        for list in defaults.into_values().filter(|_| m.has_summaries) {
            let key = |c: &Candidate| (c.route.kind, c.route.metric2, c.route.metric1);
            let own = m.default_cost2.map_or((2, 0, 1000), |cost| (3, cost, 0));
            let rivals = list.iter().filter(|c| c.order.0 == 0).map(key);
            let best = rivals.chain([own]).min().expect("there is our own");
            let usable = list.into_iter().filter(|c| c.order.0 == 2 && key(c) <= best);
            found.entry(net("0.0.0.0/0")).or_default().extend(usable);
        }
        found.retain(|_, list| !list.is_empty());
        found.retain(|n, _| !internal.contains_key(n));
        for (n, list) in found {
            let key = |c: &Candidate| {
                let r = &c.route;
                (Reverse((r.kind, r.metric2)), c.is_preferred, Reverse(r.metric1))
            };
            let best = list.iter().map(key).max().expect("no candidates");
            let equal: Vec<_> = list.iter().filter(|c| key(c) == best).collect();
            let first = equal.iter().max_by_key(|c| c.order).expect("no candidates");
            let mut route = first.route.clone();
            if m.merge_external && m.ecmp {
                route.hops = equal.iter().flat_map(|c| c.route.hops.clone()).collect();
                let is_common = equal.iter().all(|c| c.route.tag == route.tag);
                route.tag = if is_common { route.tag } else { 0 };
            }
            self.routes.insert(n, route);
        }
    }

    /// External LSAs translated from NSSA-LSAs (3.2 of RFC 3101)
    fn translate(&mut self) {
        // The worst metrics of ranges and whether they are of type 2
        let mut ranges: BTreeMap<NetAddr, (bool, u32)> = BTreeMap::new();
        // Those which contain something else than the same network
        let mut used: BTreeSet<NetAddr> = BTreeSet::new();
        let asbrs = self.asbrs();
        for (n, r) in &self.routes {
            let is_translatable = |e: &&ExtLsa| e.propagate && !e.fwaddr.is_zero();
            let Some(ext) = r.ext.as_ref().filter(is_translatable) else { continue };
            let all = self.m.ext_ranges[r.area].iter().filter(|(range, _)| n.is_in(&net(range)));
            let range = all.max_by_key(|(range, _)| net(range).pxlen());
            if range.is_some_and(|(_, is_hidden)| *is_hidden) {
                continue;
            }
            if let Some(range) = range.map(|(range, _)| net(range)) {
                let metric = if r.kind == 3 { (true, r.metric2 + 1) } else { (false, r.metric1) };
                let worst = ranges.entry(range.clone()).or_insert(metric);
                *worst = metric.max(*worst);
                if range != *n || self.m.aggregate_equal {
                    used.insert(range);
                    continue;
                }
            }
            // All others have a higher ID than we.
            let has_equal = |router: &u32| {
                let theirs = self.m.externals.get(&(*router, n.to_string()));
                theirs.is_some_and(|x| (x.fwaddr, x.metric, x.ebit) == (ext.fwaddr, ext.metric, ext.ebit))
            };
            let mut borders = self.routers[r.area].iter().filter(|(_, x)| x.0 & OPT_RT_B != 0);
            if !borders.any(|(id, _)| asbrs.contains_key(id) && has_equal(id)) {
                self.exts.insert(text_of_ext(n, ext.ebit, ext.metric, ext.fwaddr, ext.tag));
            }
        }
        if self.m.discard_routes {
            for range in &used {
                let is_ours = |r: &Route| r.kind < 2 || r.ext.is_some();
                if !self.routes.get(range).is_some_and(is_ours) {
                    self.routes.insert(range.clone(), Route::discard(3));
                }
            }
        }
        for (n, (ebit, metric)) in ranges.into_iter().filter(|(n, _)| used.contains(n)) {
            // The range replaces a route to the same network in another area.
            let is_same = |e: &String| e.starts_with(&format!("{n} "));
            self.exts.retain(|e| !is_same(e));
            self.exts.insert(text_of_ext(&n, ebit, metric, IpAddr::NONE, 9));
        }
    }
    fn routes(&self) -> Routes {
        let all = self.routes.iter().map(|(n, r)| {
            let hop = |(i, gw): &(u32, Option<IpAddr>)| {
                let weight = self.m.weights[(*i as usize - 1) / 2][(*i as usize - 1) % 2];
                text_of_hop(&format!("eth{i}"), gw.unwrap_or(IpAddr::NONE), weight)
            };
            let hops = r.hops.iter().map(hop);
            (text_of_route(n, r.kind, [r.metric1, r.metric2, r.tag]), hops.collect())
        });
        all.collect()
    }
}
/// External route which may be used
struct Candidate {
    route: Route,
    is_preferred: bool,
    order: (u32, u32),
}

/// Distances and next hops of nodes in an area
fn nodes_of(m: &Model, a: usize) -> BTreeMap<Node, (u32, Hops)> {
    let mut links = m.areas[a].links.clone();
    let (me, first) = (Router(ME), Lan(1));
    if m.is_attached[a] {
        links.insert((me, Router(2)), m.costs[a][0]);
        links.insert((me, first), m.costs[a][1]);
    }
    links.insert((first, me), 0);
    let links: Vec<_> = links.iter().filter(|((x, y), _)| links.contains_key(&(*y, *x))).collect();

    let mut dist = BTreeMap::from([(me, 0u32)]);
    loop {
        let old = dist.clone();
        for ((x, y), metric) in &links {
            let Some(new) = dist.get(x).map(|d| d + *metric) else { continue };
            let best = dist.entry(*y).or_insert(new);
            *best = new.min(*best);
        }
        if old == dist {
            break;
        }
    }
    // Only links from networks have no metric, and networks precede routers.
    let mut order: Vec<_> = dist.iter().map(|(node, d)| (*d, *node)).collect();
    order.sort();
    let mut nodes: BTreeMap<Node, (u32, Hops)> = BTreeMap::new();
    let (ptp, lan) = ((2 * a + 1) as u32, (2 * a + 2) as u32);
    for (d, y) in order {
        let mut hops = Hops::new();
        for ((x, _), _) in
            links.iter().filter(|((x, to), metric)| *to == y && dist.get(x).is_some_and(|x| x + *metric == d))
        {
            match (*x, y) {
                (Router(ME), Lan(_)) => _ = hops.insert((lan, None)),
                (Router(ME), Router(_)) => _ = hops.insert((ptp, Some(ip(&format!("10.{a}.111.2"))))),
                (x, _) => hops.extend(nodes[&x].1.iter().map(|(i, gw)| match (x, y) {
                    (Lan(l), Router(r)) => (*i, gw.or_else(|| Some(ip(&format!("10.{a}.{l}.{r}"))))),
                    _ => (*i, *gw),
                })),
            }
        }
        nodes.insert(y, (d, hops));
    }
    nodes
}

fn text_of_ext(n: &NetAddr, ebit: bool, metric: u32, fwaddr: IpAddr, tag: u32) -> String {
    let via = if fwaddr.is_zero() { String::new() } else { format!(" via {fwaddr}") };
    let tag = if tag > 0 { format!(" tag {tag}") } else { String::new() };
    format!("{n} {metric}{}{via}{tag}", if ebit { " E2" } else { "" })
}
fn text_of_hop(iface: &str, gw: IpAddr, weight: u32) -> String {
    if gw.is_zero() {
        format!("dev {iface}*{weight}")
    } else {
        format!("via {gw}%{iface}*{weight}")
    }
}
fn text_of_route(n: &NetAddr, kind: u32, numbers: [u32; 3]) -> String {
    format!("{n} {} {numbers:?}", ["Intra", "Inter", "Ext1", "Ext2"][kind as usize])
}
/// Texts of routes with those of their next hops
type Routes = BTreeMap<String, BTreeSet<String>>;

fn seen_routes(n: &mut TestNet) -> Routes {
    let table = n.lab.table(if n.proto().ospf2 { "master4" } else { "master6" });
    let routes = table.fib.iter().flat_map(|n| n.routes.iter().map(move |r| (&n.addr, r)));
    let text = |(n, r): (&NetAddr, &Rte)| {
        let a = &r.attrs;
        let kinds = [Rts::Ospf, Rts::OspfIa, Rts::OspfExt1, Rts::OspfExt2];
        let kind = kinds.iter().position(|k| *k == a.source).expect("route of OSPF");
        let numbers =
            [rt::OSPF_METRIC1, rt::OSPF_METRIC2, rt::OSPF_TAG].map(|code| a.eattrs.get_int(code, 0));
        let hop = |nh: &Nexthop| {
            text_of_hop(&nh.iface.as_ref().expect("no interface").name, four(nh.gw), nh.weight as u32 + 1)
        };
        (text_with_four(&text_of_route(n, kind as u32, numbers)), a.nh.iter().map(hop).collect())
    };
    routes.map(text).collect()
}

fn connect(m: &Model) -> TestNet {
    let mut n = if m.is_v2 { TestNet::v2(&m.config()) } else { TestNet::v3(&m.config()) };
    let gateway = |a: &str| if m.is_v2 { a.to_owned() } else { link_local(a) };
    for a in 0..m.areas.len() {
        let mut iface = |index, state, addr: &str, peer: u32, peer_addr: &str, peer_id| {
            let own = match m.is_v2 {
                true => vec![format!("{addr}/24")],
                false => vec!["fe80::1/64".to_owned(), format!("{}/56", six(ip(addr)))],
            };
            let ifa = n.iface_with(index, state, &own.iter().map(String::as_str).collect::<Vec<_>>());
            n.neighbor(ifa, r(peer), &gateway(peer_addr), peer_id);
            ifa
        };
        let ptp = [format!("10.{a}.111.1"), format!("10.{a}.111.2")];
        iface(ptp_index(a), IfaceState::Ptp, &ptp[0], 2, &ptp[1], PTP_ID + ME);
        let (addr, dr) = (format!("10.{a}.1.1"), format!("10.{a}.1.254"));
        let lan = iface(ptp_index(a) + 1, IfaceState::DrOther, &addr, 201, &dr, LAN_ID + 1);
        n.with(|p, _| {
            p.ifaces[lan].drip = ip(&gateway(&dr));
            p.ifaces[lan].drid = r(201);
            p.ifaces[lan].dr_iface_id = LAN_ID + 1;
        });
        for router in (2..=ROUTERS).filter(|_| !m.is_v2) {
            let addr = ip(&link_local(&format!("10.{a}.1.{router}")));
            let body = link_lsa_body(OPT_V6 | OPT_R, 1, addr.to_ip6(), &[]);
            let domain = n.proto().ifaces[lan].iface_id;
            n.lsa(LsaKey { domain, ty: LsaType::LINK, id: LAN_ID + 1, rt: r(router) }, 0, body);
        }
    }
    n.with(|p, _| p.rt.min_ls_interval = Btime(0));
    n
}

/// Interfaces of areas which are not attached are down.
fn set_states(n: &mut TestNet, m: &Model) {
    n.with(|p, _| {
        for ifa in p.iface_list.clone() {
            let i = &p.ifaces[ifa];
            let state = match (m.is_attached[p.areas[i.oa].id as usize], i.is_multiaccess()) {
                (false, _) => IfaceState::Down,
                (true, false) => IfaceState::Ptp,
                (true, true) => IfaceState::DrOther,
            };
            if i.state != state {
                p.notify_rt_lsa(p.ifaces[ifa].oa);
                p.ifaces[ifa].state = state;
            }
        }
    });
}

fn verify(n: &mut TestNet, m: &Model, what: &str) -> usize {
    let o = Oracle::new(m);
    let show = |list: &BTreeSet<String>| list.iter().map(|l| format!("  {l}\n")).collect::<String>();
    let compare = |seen: BTreeSet<String>, expected: &BTreeSet<String>, kind: &str| {
        let (more, less) = (&seen - expected, expected - &seen);
        assert!(seen == *expected, "{what}: {kind}\nwrong:\n{}missing:\n{}", show(&more), show(&less));
    };
    let (seen, expected) = (seen_routes(n), o.routes());
    compare(seen.keys().cloned().collect(), &expected.keys().cloned().collect(), "routes");
    for ((route, seen), all) in seen.iter().zip(expected.values()) {
        let is_one = seen.len() == 1 && seen.is_subset(all);
        let is_right = if m.ecmp { seen == all } else { is_one || all.is_empty() && seen.is_empty() };
        assert!(is_right, "{what}: next hops of {route}: {seen:?} instead of {all:?}");
    }
    let own = |domain, ty| n.own(domain, ty).iter().map(|t| text_with_four(t)).collect::<BTreeSet<_>>();
    for a in 0..m.areas.len() {
        compare(own(a as u32, LsaType::SUM_NET), &o.sum_nets[a], &format!("networks for the area {a}"));
        compare(own(a as u32, LsaType::SUM_RT), &o.sum_rts[a], &format!("routers for the area {a}"));
    }
    compare(own(0, LsaType::EXT), &o.exts, "translated routes");

    // Unused entries are removed, and their LSA IDs are free again.
    let rt = &n.proto().rt;
    assert!(rt.routes.iter().all(|r| r.is_used()), "{what}: unused entries");
    let with_id = rt.routes.slots().filter_map(|i| Some((rt.routes.slot(i)?.lsa_id?, i))).collect();
    let owners: BTreeMap<_, _> = rt.id_owners.iter().map(|(id, i)| (*id, *i)).collect();
    assert!(!m.is_v2 || owners == with_id, "{what}: {owners:?} instead of {with_id:?}");
    o.routes.len() + o.exts.len()
}

/// The router restarts gracefully, and its neighbors come back one after another. Others go on with what they know from it, so
/// until the last one is there, a route is the same as before, maybe with fewer next hops, or there is none.
fn verify_recovery(n: &mut TestNet, m: &Model, rnd: &mut Random, what: &str) -> usize {
    let before = seen_routes(n);
    let mut missing = n.with(|p, core| {
        // A change of the options has started it, and it would end the recovery.
        core.timer_stop(p.disp_timer);
        (p.gr_recovery, p.gr_mode) = (true, GrMode::Able);
        p.gr_timeout = core.now() + Btime::secs(p.gr_time.into());
        // Neighbors have sent us our own LSAs.
        let own: Vec<_> = p.lsdb.iter().filter(|(_, e)| e.lsa.rt == p.router_id).map(|(id, _)| id).collect();
        for id in own {
            let e = &mut p.lsdb[id];
            (e.mode, e.gr_dirty) = (LsaMode::Basic, true);
        }
        let ids = p.neighbors.ids();
        ids.iter().for_each(|x| p.neighbors[*x].state = NeighState::Loading);
        ids
    });
    let mut count = 0;
    loop {
        n.with(|p, core| p.rt_spf(core));
        n.lab.settle();
        let now = seen_routes(n);
        for (route, hops) in &now {
            // Without `ecmp`, it is any path of this cost. Discard routes lead nowhere.
            let is_right = before.get(route).is_some_and(|old| hops.is_subset(old) || !m.ecmp);
            assert!(
                is_right || hops.is_empty(),
                "{what}: {} neighbors are missing: {route} {hops:?}, before: {before:#?}",
                missing.len()
            );
        }
        count += now.len();
        if missing.is_empty() {
            let is_same = now == before || !m.ecmp && now.keys().eq(before.keys());
            assert!(is_same, "{what}: {now:#?} instead of {before:#?}");
            break;
        }
        let back = missing.swap_remove(rnd.below(missing.len()));
        n.with(|p, _| p.neighbors[back].state = NeighState::Full);
    }
    count
}

#[test]
fn random_areas() {
    // More of them can be run with BIRD_PROGRAMS.
    let count = std::env::var("BIRD_PROGRAMS").ok().and_then(|n| n.parse().ok()).unwrap_or(40);
    let first = std::env::var("BIRD_SEED").ok().and_then(|n| n.parse().ok()).unwrap_or(0);
    let (mut total, mut recovered) = (0, 0);
    for seed in first..first + count {
        let mut rnd = Random(seed);
        let mut m = Model::new(&mut rnd);
        (0..150).for_each(|_| m.change(&mut rnd));
        let mut n = connect(&m);
        let mut present: BTreeMap<LsaKey, (u32, Vec<u8>)> = BTreeMap::new();
        for step in 0..30 {
            (0..step % 4).for_each(|_| m.change(&mut rnd));
            let wanted = m.lsas();
            for (key, lsa) in wanted.iter().filter(|(key, lsa)| present.get(key) != Some(lsa)) {
                n.lsa(*key, lsa.0, lsa.1.clone());
            }
            for key in present.keys().filter(|k| !wanted.contains_key(k)) {
                let id = n.proto().lsdb.find(*key).unwrap();
                n.withdraw(id);
            }
            present = wanted;
            if rnd.chance(20) {
                let a = rnd.below(m.areas.len());
                m.is_attached[a] = rnd.chance(75);
            }
            set_states(&mut n, &m);
            if rnd.chance(20) {
                m.change_options(&mut rnd);
                n.reconfigure(&m.config());
            }
            n.tick();
            n.tick();
            total += verify(&mut n, &m, &format!("seed {seed}, step {step}, {}", m.config()));
        }
        // While an area is not there, nobody tells that it improves paths of the backbone, or that it has a network which is in
        // an area without summaries, too.
        let has_transit = m.areas.iter().any(|a| a.flags.values().any(|f| f & OPT_RT_V != 0));
        if !has_transit && (m.has_summaries || m.kinds.iter().all(|k| *k == Kind::Normal)) {
            let what = format!("seed {seed}, recovery, {}", m.config());
            recovered += verify_recovery(&mut n, &m, &mut rnd, &what);
        }
    }
    assert!(total > count as usize * 300, "{total} results are not enough");
    assert!(recovered > count as usize, "{recovered} results are not enough");
}
