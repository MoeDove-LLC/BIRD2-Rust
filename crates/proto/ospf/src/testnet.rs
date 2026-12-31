//! Router with a synthetic database for tests: a real instance with simulated
//! interfaces, whose neighbors and LSAs are put there by the test.

use crate::body::*;
use crate::iface::{IfaceId, IfaceState};
use crate::lsa::*;
use crate::lsdb::{LsaEntry, LsaId, LsaKey};
use crate::neighbor::NeighState;
use crate::proto::OspfProto;
use crate::*;
use bird_testkit::Lab;

/// ID of the router number `n`. The tested one has number 1.
pub fn r(n: u32) -> u32 {
    0x0a00_0000 + n
}
pub fn ip(s: &str) -> IpAddr {
    IpAddr::parse(s).expect("bad address")
}
pub fn net(s: &str) -> NetAddr {
    let (px, len) = s.split_once('/').expect("network without a length");
    NetAddr::from_ipa(ip(px), len.parse().expect("bad length"))
}
fn ip4(s: &str) -> u32 {
    ip(s).to_ip4().0
}

// Links of router-LSAs in OSPFv2

/// Point-to-point link to a router from our address (or from an interface when
/// it has no address).
pub fn ptp(to: u32, own: &str, metric: u16) -> RtLink {
    RtLink { ty: LinkType::Ptp, metric, id: to, data: ip4(own), lif: 0, nif: 0 }
}
pub fn vlink(to: u32, own: &str, metric: u16) -> RtLink {
    RtLink { ty: LinkType::Vlink, ..ptp(to, own, metric) }
}
/// Link to a network given by the address of its designated router.
pub fn transit(dr: &str, own: &str, metric: u16) -> RtLink {
    RtLink { ty: LinkType::Net, ..ptp(ip4(dr), own, metric) }
}
pub fn stub(n: &str, metric: u16) -> RtLink {
    let n = net(n);
    RtLink { ty: LinkType::Stub, metric, id: n.prefix().to_ip4().0, data: mask_of(n.pxlen()), lif: 0, nif: 0 }
}
/// Point-to-point link between interfaces in OSPFv3.
pub fn ptp3(to: u32, lif: u32, nif: u32, metric: u16) -> RtLink {
    RtLink { ty: LinkType::Ptp, metric, id: to, data: 0, lif, nif }
}
pub fn px(n: &str, metric: u16) -> Prefix {
    Prefix { net: net(n), opts: 0, rest: metric }
}

/// External route of type 2 without a forwarding address, a base for others.
pub fn ext2(n: &str, metric: u32) -> ExtLsa {
    ExtLsa {
        net: net(n),
        fwaddr: IpAddr::NONE,
        metric,
        ebit: true,
        tag: 0,
        propagate: false,
        downwards: false,
        pxopts: 0,
    }
}
pub fn ext1(n: &str, metric: u32) -> ExtLsa {
    ExtLsa { ebit: false, ..ext2(n, metric) }
}

pub struct TestNet {
    pub lab: Lab,
    ospf2: bool,
}

impl TestNet {
    /// Run OSPFv2 with these items of configuration.
    pub fn v2(items: &str) -> TestNet {
        TestNet::new(items, true)
    }
    pub fn v3(items: &str) -> TestNet {
        TestNet::new(items, false)
    }
    /// Time goes on only by [`TestNet::pass`], the dispatcher does not run.
    fn new(items: &str, ospf2: bool) -> TestNet {
        let mut lab = Lab::new(&[&OSPF, &bird_proto_static::STATIC]);
        lab.configure(&TestNet::config(items, ospf2));
        Self::from_lab(lab, ospf2)
    }
    /// Take over a configured instance named `o`, including one started with `-R`.
    pub fn from_lab(lab: Lab, ospf2: bool) -> TestNet {
        let mut net = TestNet { lab, ospf2 };
        net.with(|p, core| {
            core.timer_stop(p.disp_timer);
            p.rt.min_ls_interval = Btime::secs(5);
        });
        net
    }
    fn config(items: &str, ospf2: bool) -> String {
        let (version, family) = if ospf2 { ("v2", "ipv4") } else { ("v3", "ipv6") };
        let channel = if items.contains(family) { "" } else { "{ import all; };" };
        let channel = if channel.is_empty() { String::new() } else { format!("{family} {channel}") };
        format!("debug protocols all; protocol ospf {version} o {{ {channel} {items} }}")
    }
    pub fn reconfigure(&mut self, items: &str) {
        let text = TestNet::config(items, self.ospf2);
        self.lab.commit(&text, bird_core::conf::Reconfig::Hard);
        self.lab.settle();
    }
    pub fn with<R>(&mut self, f: impl FnOnce(&mut OspfProto, &mut Core) -> R) -> R {
        let pid = self.lab.proto("o").id;
        self.lab.run(|core| core.with_proto(pid, f)).expect("the protocol runs")
    }
    pub fn proto(&self) -> &OspfProto {
        self.lab.core.proto_ref(self.lab.proto("o").id).expect("the protocol runs")
    }

    /// Create an interface `eth<n>` in the given state. In OSPFv2, its address is
    /// 10.1.n.1/24; in OSPFv3, they are fe80::1 and 2001:db8:n::1/64.
    pub fn iface(&mut self, n: u32, state: IfaceState) -> IfaceId {
        let addrs = match self.ospf2 {
            true => vec![format!("10.1.{n}.1/24")],
            false => vec!["fe80::1/64".to_owned(), format!("2001:db8:{n}::1/64")],
        };
        self.iface_with(n, state, &addrs.iter().map(String::as_str).collect::<Vec<_>>())
    }
    pub fn iface_with(&mut self, n: u32, state: IfaceState, addrs: &[&str]) -> IfaceId {
        let dev = self.lab.iface(&format!("eth{n}"), n, addrs);
        self.with(|p, _| {
            let ifa = p.iface_find(&dev).expect("the interface is configured");
            // There is no socket, because tests do not have permissions for that.
            p.ifaces[ifa].state = state;
            p.ifaces[ifa].stub = false;
            let oa = p.ifaces[ifa].oa;
            p.notify_rt_lsa(oa);
            p.notify_link_lsa(ifa);
            p.notify_net_lsa(ifa);
            ifa
        })
    }
    /// Add a fully adjacent neighbor. In OSPFv3, its interface has the given
    /// identifier.
    pub fn neighbor(&mut self, ifa: IfaceId, rid: u32, addr: &str, iface_id: u32) {
        self.with(|p, core| {
            let n = p.neighbor_new(core, ifa, rid, ip(addr));
            p.neighbors[n].state = NeighState::Full;
            p.neighbors[n].iface_id = iface_id;
            p.notify_adjacency(ifa);
        })
    }

    /// Receive an LSA, a newer instance of the previous one with the same key.
    pub fn lsa(&mut self, key: LsaKey, options: u32, body: Vec<u8>) -> LsaId {
        self.install(key, options, body).0
    }
    pub fn flood(&mut self, key: LsaKey, options: u32, body: Vec<u8>) -> LsaId {
        let (id, changed) = self.install(key, options, body);
        self.with(|p, core| {
            p.flood_lsa(core, id, None, changed);
            p.flood_queued(core);
        });
        id
    }
    fn install(&mut self, key: LsaKey, options: u32, body: Vec<u8>) -> (LsaId, bool) {
        self.with(|p, core| {
            assert!(lsa_validate(key.ty, p.ospf2, &body), "wrong LSA {key:?}");
            let old = p.lsdb.find(key).map(|id| p.lsdb[id].lsa.sn);
            let mut h = LsaHeader {
                type_raw: if p.ospf2 { key.ty.to_v2() as u16 } else { key.ty.0 },
                id: key.id,
                rt: key.rt,
                sn: old.map_or(LSA_INITSEQNO, |sn| sn + 1),
                length: (LsaHeader::LEN + body.len()) as u16,
                ..LsaHeader::default()
            };
            if p.ospf2 {
                h.set_options(options as u8);
            }
            h.generate_checksum(&body);
            let id = p.lsdb.get_or_insert(key);
            let changed = p.install_lsa(core, id, &h, body.into());
            (id, changed)
        })
    }
    /// Receive an instance with the maximal age.
    pub fn withdraw(&mut self, id: LsaId) {
        self.with(|p, core| {
            let e = &p.lsdb[id];
            let h = LsaHeader { age: LSA_MAXAGE, sn: e.lsa.sn + 1, ..e.lsa };
            let body = e.body.clone();
            p.install_lsa(core, id, &h, body);
        })
    }
    /// Router-LSA, `flags` are `OPT_RT_*`.
    pub fn rt_lsa(&mut self, area: u32, rt: u32, flags: u32, links: &[RtLink]) -> LsaId {
        let count = if self.ospf2 { links.len() as u32 } else { OPT_V6 | OPT_R };
        let mut body = (flags | count).to_be_bytes().to_vec();
        links.iter().for_each(|l| put_rt_link(&mut body, l, self.ospf2));
        let id = if self.ospf2 { rt } else { 0 };
        self.lsa(LsaKey { domain: area, ty: LsaType::RT, id, rt }, OPT_E, body)
    }
    /// Network-LSA of OSPFv2, `dr` is an address with a length of the network.
    pub fn net_lsa(&mut self, area: u32, rt: u32, dr: &str, routers: &[u32]) -> LsaId {
        let (addr, _) = dr.split_once('/').expect("network without a length");
        let head = mask_of(net(dr).pxlen());
        let body = [head].iter().chain(routers).flat_map(|w| w.to_be_bytes()).collect();
        self.lsa(LsaKey { domain: area, ty: LsaType::NET, id: ip4(addr), rt }, OPT_E, body)
    }
    pub fn sum_net(&mut self, area: u32, rt: u32, n: &str, metric: u32) -> LsaId {
        let n = net(n);
        let id = if self.ospf2 { n.prefix().to_ip4().0 } else { rt ^ metric };
        let body = sum_net_body(&n, metric, self.ospf2);
        self.lsa(LsaKey { domain: area, ty: LsaType::SUM_NET, id, rt }, OPT_E, body.to_vec())
    }
    pub fn sum_rt(&mut self, area: u32, rt: u32, drid: u32, metric: u32) -> LsaId {
        let body = sum_rt_body(&SumRt { drid, metric, options: OPT_V6 | OPT_R | OPT_E }, self.ospf2);
        self.lsa(LsaKey { domain: area, ty: LsaType::SUM_RT, id: drid, rt }, OPT_E, body.to_vec())
    }
    pub fn ext(&mut self, rt: u32, e: ExtLsa) -> LsaId {
        self.ext_lsa(0, LsaType::EXT, rt, e)
    }
    pub fn nssa(&mut self, area: u32, rt: u32, e: ExtLsa) -> LsaId {
        self.ext_lsa(area, LsaType::NSSA, rt, e)
    }
    fn ext_lsa(&mut self, domain: u32, ty: LsaType, rt: u32, e: ExtLsa) -> LsaId {
        let id = if self.ospf2 { e.net.prefix().to_ip4().0 } else { e.metric };
        let options = if e.propagate { OPT_P } else { 0 };
        self.lsa(LsaKey { domain, ty, id, rt }, options, e.body(self.ospf2).to_vec())
    }
    /// Prefix-LSA of OSPFv3 for the router-LSA with the ID 0.
    pub fn prefixes(&mut self, area: u32, rt: u32, list: &[Prefix]) -> LsaId {
        let body = prefix_lsa_body(LsaType::RT, 0, rt, list);
        self.lsa(LsaKey { domain: area, ty: LsaType::PREFIX, id: 0, rt }, 0, body)
    }

    /// Let some time pass for the database.
    pub fn pass(&mut self, seconds: i64) {
        self.with(|p, _| {
            p.lsdb.let_time_pass(Btime::secs(seconds));
        })
    }
    /// What the dispatcher does: originate LSAs, maintain the database and calculate
    /// routes when it is needed.
    pub fn tick(&mut self) {
        self.with(|p, core| {
            p.update_topology(core);
            p.update_lsadb(core);
            if p.calcrt != proto::CalcRt::No {
                p.rt_spf(core);
            }
            p.ls_forget_returning(core);
        });
        self.lab.settle();
    }
    /// The same until postponed LSAs are originated and used.
    pub fn converge(&mut self) {
        for _ in 0..4 {
            self.pass(6);
            self.tick();
        }
    }

    /// Routes in the table of the core such as
    /// `10.2.0.0/16 Inter 20 via 10.1.1.2%eth1`.
    pub fn routes(&mut self) -> Vec<String> {
        let table = if self.ospf2 { "master4" } else { "master6" };
        let mut nets: Vec<_> = self.lab.table(table).fib.iter().collect();
        nets.sort_by(|a, b| a.addr.cmp(&b.addr));
        nets.iter().flat_map(|n| n.routes.iter().map(|r| describe(&n.addr, r))).collect()
    }
    /// Description of a route to one network.
    pub fn route(&mut self, n: &str) -> String {
        let all = self.routes();
        let found = all.iter().find_map(|r| r.strip_prefix(&format!("{n} ")));
        found.unwrap_or("none").to_owned()
    }
    /// Attribute of the best route to a network.
    pub fn router_id_of(&self, n: &str) -> u32 {
        let found = self.lab.table("master4").fib.find(&net(n)).and_then(|n| n.routes.first());
        found.map_or(0, |r| r.attrs.eattrs.get_int(rt::OSPF_ROUTER_ID, 0))
    }
    pub fn find(&self, key: LsaKey) -> Option<&LsaEntry> {
        let db = &self.proto().lsdb;
        db.find(key).map(|id| &db[id])
    }
    /// Own LSAs of a type which are not being flushed, as lines of `show ospf state`
    /// or as types.
    pub fn own(&self, domain: u32, ty: LsaType) -> Vec<String> {
        let p = self.proto();
        let is_wanted = |e: &LsaEntry| {
            e.lsa.rt == p.router_id && e.ty == ty && e.domain == domain && e.has_body() && !e.is_max_age()
        };
        let mut list: Vec<_> =
            p.lsdb.iter().filter(|(_, e)| is_wanted(e)).map(|(_, e)| text_of(p, e)).collect();
        list.sort();
        list
    }
}

fn describe(n: &NetAddr, r: &Rte) -> String {
    let a = &r.attrs;
    let kind = match a.source {
        Rts::Ospf => "Intra",
        Rts::OspfIa => "Inter",
        Rts::OspfExt1 => "Ext1",
        Rts::OspfExt2 => "Ext2",
        _ => "?",
    };
    let mut s = format!("{n} {kind} {}", a.eattrs.get_int(rt::OSPF_METRIC1, 0));
    if a.source == Rts::OspfExt2 {
        s += &format!("/{}", a.eattrs.get_int(rt::OSPF_METRIC2, 0));
    }
    if a.dest != Rtd::Unicast {
        s += &format!(" {}", a.dest.name());
    }
    for nh in a.nh.iter() {
        let dev = nh.iface.as_ref().map_or("?".into(), |i| i.name.clone());
        s += &if nh.gw.is_zero() { format!(" dev {dev}") } else { format!(" via {}%{dev}", nh.gw) };
        if nh.weight > 0 {
            s += &format!("*{}", nh.weight as u32 + 1);
        }
    }
    s
}
fn text_of(p: &OspfProto, e: &LsaEntry) -> String {
    match e.ty {
        LsaType::RT => {
            let links = rt_links(e.body(), p.ospf2);
            let links = links.map(|l| format!("{:?} {} {}", l.ty, RouterId(l.id), l.metric));
            links.collect::<Vec<_>>().join(", ")
        }
        LsaType::NET => net_routers(e.body()).map(|r| RouterId(r).to_string()).collect::<Vec<_>>().join(" "),
        LsaType::SUM_NET => {
            let s = parse_sum_net(&e.lsa, e.body(), p.ospf2, p.af);
            format!("{} {}", s.net, s.metric)
        }
        LsaType::SUM_RT => {
            let s = parse_sum_rt(&e.lsa, e.body(), p.ospf2);
            format!("{} {}", RouterId(s.drid), s.metric)
        }
        LsaType::EXT | LsaType::NSSA => {
            let s = ExtLsa::parse(&e.lsa, e.body(), p.ospf2, p.af);
            let via = if s.has_fwaddr() { format!(" via {}", s.fwaddr) } else { String::new() };
            let tag = if s.tag != 0 { format!(" tag {}", s.tag) } else { String::new() };
            let p = if s.propagate { " P" } else { "" };
            format!("{} {}{}{via}{tag}{p}", s.net, s.metric, if s.ebit { " E2" } else { "" })
        }
        LsaType::PREFIX => {
            let list = PrefixLsa::parse(e.body(), p.af).prefixes;
            list.map(|x| format!("{} {}", x.net, x.rest)).collect::<Vec<_>>().join(", ")
        }
        ty => format!("{:04x}", ty.0),
    }
}
