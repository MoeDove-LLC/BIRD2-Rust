//! Validation of flow specifications (RFC 8955 section 6, RFC 9117).

use super::*;
use crate::aspath;
use crate::attrs::{ea_code, EaType};
use crate::table::FlowValidation;
use bird_lib::flowspec::{FlowBuilder, FlowType};
use bird_lib::Ip6;

const AS_PATH: crate::attrs::EaCode = ea_code(ProtoClassId::Bgp, 0x02);
const ORIGINATOR_ID: crate::attrs::EaCode = ea_code(ProtoClassId::Bgp, 0x09);
const SEQUENCE: u8 = 2;

fn ip4(a: [u8; 4], len: u8) -> NetAddr {
    NetAddr::ip4(Ip4::from_bytes(a), len)
}
/// Rule for the given destination.
fn flow(dst: &NetAddr, offset: u8) -> NetAddr {
    let mut b = FlowBuilder::new(matches!(dst, NetAddr::Ip6 { .. }));
    b.set_type(FlowType::DstPrefix);
    assert!(b.add_prefix(dst, offset));
    let is_ip6 = b.is_ipv6();
    let f = Rc::new(b.finalize().unwrap());
    if is_ip6 {
        NetAddr::Flow6(f)
    } else {
        NetAddr::Flow4(f)
    }
}
/// Attributes of a route from the given neighbor.
fn bgp(neighbor: u32, path: &[u32]) -> Rta {
    let mut a = route(0, 1);
    (a.source, a.from) = (Rts::Bgp, gateway(neighbor));
    let path = path
        .iter()
        .rev()
        .fold(Default::default(), |p: crate::attrs::Adata, asn| aspath::prepend(&p, SEQUENCE, *asn));
    a.eattrs.set_data(AS_PATH, 0, EaType::AsPath, &path);
    a
}
fn with_originator(mut a: Rta, id: u32) -> Rta {
    a.eattrs.set_int(ORIGINATOR_ID, 0, EaType::RouterId, id);
    a
}

struct Setup {
    w: World,
    ip: TableId,
    flow: TableId,
    unicast: ChannelId,
}
impl Setup {
    fn new(trie: bool, ty: (NetType, NetType)) -> Setup {
        let mut w = World::new();
        let ip = w.table("master", ty.0, |o| o.trie_used = trie);
        let flow = w.table("flowtab", ty.1, |_| {});
        assert_eq!(w.core.tables[ip].trie.is_some(), trie);
        let unicast = w.source(ip, "unicast");
        Setup { w, ip, flow, unicast }
    }
    fn add(&mut self, n: &NetAddr, id: u64, a: Rta) {
        let src = self.w.src(self.unicast, id);
        self.w.core.rte_update(self.unicast, n, Some(Rte::new(a, &src)), &src);
    }
    fn check(&mut self, n: &NetAddr, a: &Rta, interior: bool) -> bool {
        self.w.core.rt_flowspec_check(self.ip, self.flow, n, a, interior)
    }
}

const IP4: (NetType, NetType) = (NetType::Ip4, NetType::Flow4);
const EBGP: bool = false;
const IBGP: bool = true;

#[test]
fn validation() {
    for trie in [false, true] {
        let mut s = Setup::new(trie, IP4);
        let dst = ip4([10, 1, 0, 0], 16);
        let rule = flow(&dst, 0);
        let received = bgp(1, &[100, 200]);
        assert!(!s.check(&rule, &received, EBGP), "no unicast route");

        // Best match is a shorter prefix.
        s.add(&ip4([10, 0, 0, 0], 8), 0, bgp(1, &[100, 300]));
        assert!(s.check(&rule, &received, EBGP));
        assert!(!s.check(&rule, &bgp(2, &[100, 200]), EBGP), "from another neighbor");
        assert!(!s.check(&rule, &bgp(1, &[101, 200]), EBGP), "from another AS");
        assert!(!s.check(&rule, &bgp(1, &[]), EBGP), "empty path from another AS");
        // RFC 9117 4.1 and 4.2
        assert!(s.check(&rule, &bgp(1, &[101, 200]), IBGP));
        assert!(s.check(&rule, &bgp(2, &[]), IBGP), "originated inside of the AS");

        // The longer prefix decides now.
        s.add(&dst, 0, bgp(2, &[100]));
        assert!(!s.check(&rule, &received, EBGP));
        assert!(s.check(&rule, &bgp(2, &[100]), EBGP));

        // More specific routes from the same AS, but another neighbor
        s.add(&ip4([10, 1, 2, 0], 24), 0, bgp(3, &[100, 7]));
        assert!(s.check(&rule, &bgp(2, &[100]), EBGP));
        s.add(&ip4([10, 1, 3, 0], 24), 0, bgp(2, &[500, 100]));
        assert!(!s.check(&rule, &bgp(2, &[100]), EBGP));
        assert!(!s.check(&rule, &bgp(2, &[100]), IBGP));
        // They do not matter for a destination without them,
        assert!(s.check(&flow(&ip4([10, 1, 2, 0], 24), 0), &bgp(3, &[100]), EBGP));
        // when they are not the best ones,
        s.add(&ip4([10, 1, 3, 0], 24), 1, bgp(2, &[100]));
        s.add(&ip4([10, 1, 3, 0], 24), 0, {
            let mut a = bgp(2, &[500]);
            a.igp_metric = 5;
            a
        });
        assert!(s.check(&rule, &bgp(2, &[100]), EBGP));
        // or not valid ones. Other than BGP routes are never accepted.
        s.w.core.channels[s.unicast].in_filter = FilterRef::Reject;
        s.w.core.channels[s.unicast].in_keep_filtered = true;
        s.add(&ip4([10, 1, 4, 0], 24), 0, route(0, 1));
        s.w.core.channels[s.unicast].in_filter = FilterRef::Accept;
        assert!(s.check(&rule, &bgp(2, &[100]), EBGP));
        s.add(&ip4([10, 1, 4, 0], 24), 0, route(0, 1));
        assert!(!s.check(&rule, &bgp(2, &[100]), EBGP));
        s.w.withdraw(s.unicast, &ip4([10, 1, 4, 0], 24), 0);
        s.add(&dst, 0, route(0, 1));
        assert!(!s.check(&rule, &bgp(2, &[100]), EBGP), "the best match is not from BGP");
    }
}

#[test]
fn originator() {
    let mut s = Setup::new(true, IP4);
    let dst = ip4([10, 1, 0, 0], 16);
    let rule = flow(&dst, 0);
    s.add(&dst, 0, with_originator(bgp(1, &[100]), 7));
    // The same originator through different route reflectors
    assert!(s.check(&rule, &with_originator(bgp(2, &[100]), 7), IBGP));
    assert!(!s.check(&rule, &with_originator(bgp(1, &[100]), 8), IBGP));
    assert!(!s.check(&rule, &bgp(1, &[100]), IBGP));
}

#[test]
fn destination() {
    let mut s = Setup::new(true, IP4);
    let mut b = FlowBuilder::new(false);
    b.set_type(FlowType::SrcPrefix);
    assert!(b.add_prefix(&ip4([10, 0, 0, 0], 8), 0));
    let rule = NetAddr::Flow4(Rc::new(b.finalize().unwrap()));
    s.add(&ip4([0, 0, 0, 0], 0), 0, bgp(1, &[100]));
    assert!(!s.check(&rule, &bgp(1, &[100]), EBGP), "without destination");
    // An error even inside of the AS
    assert!(!s.check(&rule, &bgp(1, &[]), IBGP));

    let mut s = Setup::new(true, (NetType::Ip6, NetType::Flow6));
    let n: NetAddr = NetAddr::ip6(Ip6::parse("2001:db8::").unwrap(), 32);
    s.add(&n, 0, bgp(1, &[100]));
    assert!(s.check(&flow(&n, 0), &bgp(1, &[100]), EBGP));
    assert!(!s.check(&flow(&n, 8), &bgp(1, &[100]), EBGP), "destination with an offset");
}

/// Received rules follow changes of unicast routes.
#[test]
fn revalidation() {
    let mut s = Setup::new(true, IP4);
    let (ip, tab) = (s.ip, s.flow);
    let l = s.w.listener(tab, RaMode::Optimal);
    let peer = s.w.source(tab, "peer");
    s.w.core.channels[peer].rt.flow_validation = Some(FlowValidation { base_table: ip, interior: false });
    s.w.core.rt_flowspec_link(ip, tab);
    s.w.core.rt_flowspec_link(ip, tab);

    let rule = flow(&ip4([10, 1, 0, 0], 16), 0);
    let src = s.w.src(peer, 0);
    let received = bgp(1, &[100]);
    let mut a = received.clone();
    a.nh.clear();
    a.dest = if s.check(&rule, &received, EBGP) { Rtd::None } else { Rtd::Unreachable };
    assert_eq!(a.dest, Rtd::Unreachable);
    s.w.core.rte_update(peer, &rule, Some(Rte::new(a, &src)), &src);
    s.w.core.run_deferred();
    l.log();

    let after = |s: &mut Setup, n: NetAddr, a: Option<Rta>| {
        match a {
            Some(a) => s.add(&n, 0, a),
            None => s.w.withdraw(s.unicast, &n, 0),
        }
        s.w.core.run_deferred();
        let is_scheduled = !s.w.core.tables[tab].nhu.is_idle();
        s.w.run_table(tab);
        let dest = s.w.core.tables[tab].fib.find(&rule).unwrap().routes[0].attrs.dest;
        (is_scheduled, l.log().len(), dest)
    };
    let (valid, invalid) = (Rtd::None, Rtd::Unreachable);
    let (longer, longest) = (ip4([10, 0, 0, 0], 12), ip4([10, 1, 1, 0], 24));
    assert_eq!(after(&mut s, ip4([10, 0, 0, 0], 8), Some(bgp(1, &[100]))), (true, 1, valid));
    // Networks which cannot change the result
    assert_eq!(after(&mut s, ip4([11, 0, 0, 0], 8), Some(bgp(2, &[200]))), (false, 0, valid));
    assert_eq!(after(&mut s, ip4([0, 0, 0, 0], 0), Some(bgp(2, &[200]))), (false, 0, valid));
    assert_eq!(after(&mut s, longest.clone(), Some(bgp(1, &[100]))), (true, 0, valid));
    assert_eq!(after(&mut s, longest.clone(), Some(bgp(1, &[200]))), (true, 1, invalid));
    assert_eq!(after(&mut s, longest, None), (true, 1, valid));
    assert_eq!(after(&mut s, longer.clone(), Some(bgp(2, &[100]))), (true, 1, invalid));
    assert_eq!(after(&mut s, longer, None), (true, 1, valid));

    // Both users of the link have to leave.
    let users = s.w.core.tables[ip].use_count;
    s.w.core.rt_flowspec_unlink(ip, tab);
    assert_eq!(s.w.core.tables[ip].flowspec_links.len(), 1);
    s.w.core.rt_flowspec_unlink(ip, tab);
    assert_eq!((s.w.core.tables[ip].flowspec_links.len(), s.w.core.tables[ip].use_count), (0, users - 1));
}
