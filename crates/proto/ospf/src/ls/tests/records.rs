//! What is published about routers and networks.

use super::*;
use crate::neighbor::NeighEvent;

const AREAS: &str = r#"area 0 { interface "eth1" { type broadcast; }; interface "eth2" { type ptp; }; }; area 1 { interface "eth3" { type ptp; }; };"#;
pub const ONE: &str = r#"area 0 { interface "eth1" { type ptp; }; };"#;

pub fn te_body(l: TeLink) -> Vec<u8> {
    crate::ls::te::link_body(&l)
}
pub fn te_ptp(to: u32, local: &str, remote: &str, metric: u32) -> TeLink {
    TeLink {
        is_ptp: true,
        id: to,
        local: [ip4(local)].into_iter().collect(),
        remote: [ip4(remote)].into_iter().collect(),
        attrs: TeAttrs { metric: Some(metric), ..TeAttrs::default() },
        ..TeLink::default()
    }
}
pub fn ext_link(ty: u8, id: u32, data: &str, sids: &[LinkSid]) -> Vec<u8> {
    link_body(&ExtLink { ty, id, data: ip4(data), sids: sids.to_vec(), max_depth: None })
}
pub fn label(neighbor: Option<u32>, l: u32) -> LinkSid {
    LinkSid { neighbor, flags: SidFlags::empty(), weight: 0, sid: SidValue::Label(l) }
}
/// eth1 is point-to-point to router 2, which has a link to router 3.
fn chain() -> TestNet {
    let mut n = router(ONE);
    let eth1 = n.iface(1, IfaceState::Ptp);
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    n.rt_lsa(0, r(2), 0, &[ptp(r(1), "10.1.1.2", 10), ptp(r(3), "10.2.0.2", 5), stub("192.0.2.2/32", 0)]);
    n.rt_lsa(0, r(3), 0, &[ptp(r(2), "10.2.0.3", 5)]);
    n.converge();
    n
}
fn node(n: &mut TestNet, rt: u32) -> Rc<LsNode> {
    record(n, 0, LsKey::Router(r(rt))).expect("the router is known")
}
/// Everything that depends on neighbors, router-LSAs and network-LSAs
fn links(n: &LsNode) -> Vec<String> {
    let name = |k: &LsKey| match k {
        LsKey::Router(id) => RouterId(*id).to_string(),
        LsKey::Network { dr, id } => format!("[{}-{}]", RouterId(*dr), RouterId(*id)),
    };
    n.links.iter().map(|l| format!("{} {} {} {}", name(&l.to), l.metric, l.local, l.local_id)).collect()
}

#[test]
fn routers_and_networks() {
    let mut n = router(AREAS);
    let (eth1, eth2) = (n.iface(1, IfaceState::DrOther), n.iface(2, IfaceState::Ptp));
    n.iface(3, IfaceState::Ptp);
    n.neighbor(eth1, r(5), "10.1.1.5", 0);
    n.with(|p, _| {
        (p.ifaces[eth1].drid, p.ifaces[eth1].drip) = (r(5), ip("10.1.1.5"));
    });
    n.neighbor(eth2, r(2), "10.1.2.2", 0);
    let dr = n.rt_lsa(0, r(5), 0, &[transit("10.1.1.5", "10.1.1.5", 1)]);
    n.net_lsa(0, r(5), "10.1.1.5/24", &[r(5), r(1)]);
    // Data of links without addresses are numbers of interfaces. Networks of hosts and virtual links
    // are no links on which something can be sent.
    n.rt_lsa(
        0,
        r(2),
        OPT_RT_B,
        &[ptp(r(1), "0.0.0.7", 0xffff), stub("10.2.0.0/16", 5), vlink(r(5), "10.1.3.2", 3)],
    );
    n.rt_lsa(1, r(2), OPT_RT_B, &[]);
    n.converge();
    let all: Vec<_> = records(&mut n, 0).iter().map(|x| (x.key, x.reachable)).collect();
    let network = LsKey::Network { dr: r(5), id: ip4("10.1.1.5") };
    let routers = [1, 2, 5].map(|i| (LsKey::Router(r(i)), true));
    assert_eq!(all, [&routers[..], &[(network, true)]].concat());
    assert_eq!(links(&node(&mut n, 1)), ["[10.0.0.5-10.1.1.5] 10 10.1.1.1 0", "10.0.0.2 10 10.1.2.1 0"]);
    assert_eq!(links(&node(&mut n, 2)), ["10.0.0.1 65535 :: 7"]);
    assert_eq!(links(&record(&mut n, 0, network).unwrap()), ["10.0.0.5 0 :: 0", "10.0.0.1 0 :: 0"]);
    let area1: Vec<_> = records(&mut n, 1).iter().map(|x| (x.key, x.reachable)).collect();
    assert_eq!(area1, [(LsKey::Router(r(1)), true), (LsKey::Router(r(2)), false)]);
    check(&mut n);

    // The network has another designated router with the same address, then none.
    let old = n.proto().lsdb.find(LsaKey { domain: 0, ty: LsaType::NET, id: ip4("10.1.1.5"), rt: r(5) });
    n.withdraw(old.unwrap());
    n.converge();
    assert_eq!(links(&node(&mut n, 1)), ["10.0.0.2 10 10.1.2.1 0"]);
    assert!(!node(&mut n, 5).reachable);
    check(&mut n);
    n.net_lsa(0, r(6), "10.1.1.5/24", &[r(5), r(1)]);
    n.converge();
    assert_eq!(links(&node(&mut n, 1))[0], "[10.0.0.6-10.1.1.5] 10 10.1.1.1 0");
    check(&mut n);
    // An older one is left, which routes do not use. Its records wait for the calculation of routes.
    n.net_lsa(0, r(7), "10.1.1.5/24", &[r(7)]);
    n.pass(1);
    n.net_lsa(0, r(6), "10.1.1.5/24", &[r(1), r(5)]);
    let stale = LsKey::Network { dr: r(7), id: ip4("10.1.1.5") };
    assert!(record(&mut n, 0, stale).is_none());
    n.converge();
    assert!(!record(&mut n, 0, stale).unwrap().reachable);
    assert_eq!(links(&node(&mut n, 1))[0], "[10.0.0.6-10.1.1.5] 10 10.1.1.1 0");
    check(&mut n);
    // Routers disappear with their LSAs.
    n.withdraw(dr);
    n.converge();
    assert!(record(&mut n, 0, LsKey::Router(r(5))).is_none());
    check(&mut n);
}

#[test]
fn attributes_for_traffic_engineering() {
    let mut n = chain();
    n.lab.log();
    // The link to 2 is there twice: that with the lower ID counts. One is not in the router-LSA.
    opaque(&mut n, LsaType::TE_AREA, 0, r(3), 7, te_body(te_ptp(r(2), "10.2.0.3", "10.2.0.2", 70)));
    let first =
        opaque(&mut n, LsaType::TE_AREA, 0, r(3), 4, te_body(te_ptp(r(2), "10.2.0.3", "10.2.0.2", 40)));
    opaque(&mut n, LsaType::TE_AREA, 0, r(3), 5, te_body(te_ptp(r(4), "10.2.0.3", "10.2.0.2", 50)));
    opaque(&mut n, LsaType::TE_AREA, 0, r(3), 6, crate::ls::te::router_address_body(ip4("192.0.2.3")));
    let metric = |n: &mut TestNet| node(n, 3).links[0].te.as_ref().and_then(|t| t.metric);
    // Another address of the router, and one which means nothing
    opaque(&mut n, LsaType::TE_AREA, 0, r(3), 8, crate::ls::te::router_address_body(ip4("192.0.2.4")));
    opaque(&mut n, LsaType::TE_AREA, 0, r(3), 0, crate::ls::te::router_address_body(0));
    let r3 = node(&mut n, 3);
    assert_eq!((r3.te_addr, r3.links[0].remote), (ip("192.0.2.3"), ip("10.2.0.2")));
    assert_eq!(metric(&mut n), Some(40));
    assert_eq!(node(&mut n, 2).links.iter().filter(|l| l.te.is_some()).count(), 0);
    check(&mut n);
    // One which cannot be read is as if it was not there.
    let broken = [te_body(te_ptp(r(2), "10.2.0.3", "10.2.0.2", 40)), octets("0002 0004 ffffffff")].concat();
    opaque(&mut n, LsaType::TE_AREA, 0, r(3), 4, broken);
    assert_eq!(metric(&mut n), Some(40), "the first TLV counts");
    let mut broken = te_body(te_ptp(r(2), "10.2.0.3", "10.2.0.2", 40));
    broken[7] = 3;
    opaque(&mut n, LsaType::TE_AREA, 0, r(3), 4, broken);
    assert_eq!(metric(&mut n), Some(70));
    n.withdraw(first);
    assert_eq!(metric(&mut n), Some(70));
    check(&mut n);
    let log = n.lab.log();
    let mistakes: Vec<_> = log.iter().filter(|l| l.contains("Mistake")).collect();
    assert_eq!(
        mistakes,
        ["o: Mistake in LSA (Type: a00a, Id: 1.0.0.4, Rt: 10.0.0.3) - wrong length of a TLV"]
    );
    // None of this concerns routes.
    assert!(!log.iter().any(|l| l.contains("routing table calculation")), "{log:?}");
}

/// Links are told apart by addresses, by numbers of interfaces, or by their order.
#[test]
fn parallel_links() {
    let mut n = chain();
    let plain = [
        ptp(r(4), "10.4.0.3", 1),
        ptp(r(4), "10.5.0.3", 1),
        ptp(r(4), "0.0.0.8", 1),
        ptp(r(4), "0.0.0.9", 1),
    ];
    n.rt_lsa(0, r(3), 0, &plain);
    n.converge();
    let by_id = |id, metric| TeLink {
        is_ptp: true,
        id: r(4),
        local_id: id,
        remote_id: id + 10,
        attrs: TeAttrs { metric: Some(metric), ..TeAttrs::default() },
        ..TeLink::default()
    };
    opaque(&mut n, LsaType::TE_AREA, 0, r(3), 1, te_body(by_id(9, 9)));
    let mut by_addr = te_ptp(r(4), "10.55.0.3", "10.5.0.4", 5);
    by_addr.local.push(ip4("10.5.0.3"));
    opaque(&mut n, LsaType::TE_AREA, 0, r(3), 2, te_body(by_addr));
    let what = |n: &mut TestNet| -> Vec<_> {
        let of = |l: &LsLink| (l.te.as_ref().and_then(|t| t.metric), l.local_id, l.remote_id);
        node(n, 3).links.iter().map(of).collect()
    };
    assert_eq!(what(&mut n), [(None, 0, 0), (Some(5), 0, 0), (None, 8, 0), (Some(9), 9, 19)]);
    let l = &node(&mut n, 3).links[1];
    assert_eq!((l.local, l.remote), (ip("10.5.0.3"), ip("10.5.0.4")));
    // Nothing tells which one is meant.
    opaque(&mut n, LsaType::TE_AREA, 0, r(3), 3, te_body(by_id(0, 1)));
    assert_eq!(what(&mut n).iter().map(|l| l.0.unwrap_or(0)).sum::<u32>(), 5 + 9 + 1);
    check(&mut n);
}

/// FRR tells the address of an interface in LSAs about links, although the router-LSA has its number.
#[test]
fn addresses_of_links_without_them() {
    let mut n = chain();
    let links = [
        ptp(r(4), "0.0.0.9", 1),
        ptp(r(4), "0.0.0.8", 2),
        ptp(r(4), "10.4.0.3", 3),
        ptp(r(2), "0.0.0.7", 4),
        ptp(r(4), "10.5.0.3", 5),
    ];
    n.rt_lsa(0, r(3), 0, &links);
    n.converge();
    opaque(&mut n, LsaType::RI_AREA, 0, r(3), 0, info_body(&info()));
    let te = |local, metric| te_body(te_ptp(r(4), local, "192.0.2.4", metric));
    let segment = |data, l| ext_link(1, r(4), data, &[label(None, l)]);
    // Those which have right names go first, whatever their IDs are.
    for (id, data, i) in
        [(1, "192.0.2.3", 1), (2, "192.0.2.3", 2), (3, "0.0.0.8", 3), (4, "10.4.0.3", 4), (5, "10.4.0.3", 5)]
    {
        opaque(&mut n, LsaType::TE_AREA, 0, r(3), id, te(data, i));
        opaque(&mut n, LsaType::EXT_LINK_AREA, 0, r(3), id, segment(data, 15000 + i));
    }
    let what = |l: &LsLink| {
        let metric = l.te.as_ref().and_then(|t| t.metric).unwrap_or(0);
        (l.metric, metric, l.sids.first().map_or(0, |s| s.label), l.local, l.local_id)
    };
    let (own, none) = (ip("192.0.2.3"), IpAddr::NONE);
    let expected = [
        (1, 1, 15001, own, 9),
        (2, 3, 15003, ip("0.0.0.8"), 8),
        (3, 4, 15004, ip("10.4.0.3"), 0),
        (4, 0, 0, none, 7),
        (5, 0, 0, ip("10.5.0.3"), 0),
    ];
    assert_eq!(node(&mut n, 3).links.iter().map(what).collect::<Vec<_>>(), expected);
    check(&mut n);
}

#[test]
fn segments() {
    let mut n = chain();
    let two = ptp(r(1), "10.1.1.2", 10);
    n.rt_lsa(
        0,
        r(2),
        0,
        &[two, ptp(r(3), "10.2.0.2", 5), transit("10.3.0.9", "10.3.0.2", 1), stub("192.0.2.2/32", 0)],
    );
    n.net_lsa(0, r(9), "10.3.0.9/24", &[r(9), r(2), r(8)]);
    n.converge();
    opaque(&mut n, LsaType::EXT_PREFIX_AREA, 0, r(2), 1, prefix_body(&prefix("192.0.2.2/32", 2)));
    opaque(&mut n, LsaType::EXT_LINK_AREA, 0, r(2), 1, ext_link(1, r(1), "10.1.1.2", &[label(None, 15001)]));
    let by_index = LinkSid { sid: SidValue::Index(5), ..label(Some(r(8)), 0) };
    let lan = [label(None, 15002), by_index, LinkSid { sid: SidValue::Index(9000), ..label(None, 0) }];
    opaque(&mut n, LsaType::EXT_LINK_AREA, 0, r(2), 2, ext_link(2, ip4("10.3.0.9"), "10.3.0.2", &lan));
    // Without the algorithms, the router does no segment routing.
    let x = node(&mut n, 2);
    assert!(x.sr.is_none() && x.prefixes.is_empty() && x.links.iter().all(|l| l.sids.is_empty()));
    let ri = opaque(&mut n, LsaType::RI_AREA, 0, r(2), 0, info_body(&info()));
    let x = node(&mut n, 2);
    assert_eq!(x.sr.as_deref(), Some(&info()));
    assert_eq!(
        x.prefixes.iter().map(|p| (p.net.clone(), p.sids[0].sid)).collect::<Vec<_>>(),
        [(net("192.0.2.2/32"), SidValue::Index(2))]
    );
    let sids: Vec<Vec<_>> =
        x.links.iter().map(|l| l.sids.iter().map(|s| (s.neighbor, s.label)).collect()).collect();
    // The label of an index is in the block of the router. An index which does not fit has none.
    assert_eq!(sids, [vec![(r(1), 15001)], vec![], vec![(r(9), 15002), (r(8), 16005)]]);
    check(&mut n);

    // An algorithm which the router does not announce
    let sids = [(false, index(3)), (false, PrefixSid { algorithm: 1, ..index(4) })].into_iter().collect();
    opaque(
        &mut n,
        LsaType::EXT_PREFIX_AREA,
        0,
        r(2),
        1,
        prefix_body(&ExtPrefix { sids, ..prefix("192.0.2.2/32", 0) }),
    );
    assert_eq!(node(&mut n, 2).prefixes[0].sids.to_vec(), [index(3)]);
    let caps = SrCaps { algorithms: [1].into_iter().collect(), ..info() };
    opaque(&mut n, LsaType::RI_AREA, 0, r(2), 0, info_body(&caps));
    assert_eq!(node(&mut n, 2).prefixes[0].sids.to_vec(), [PrefixSid { algorithm: 1, ..index(4) }]);
    // A wrong length anywhere makes the LSA useless (RFC 8665 9).
    opaque(
        &mut n,
        LsaType::RI_AREA,
        0,
        r(2),
        0,
        [info_body(&info()), octets("000f 0002 8000 0000")].concat(),
    );
    assert!(node(&mut n, 2).sr.is_none());
    check(&mut n);
    n.withdraw(ri);
    assert!(node(&mut n, 2).sr.is_none());
    check(&mut n);
}

/// RFC 8476 3 and 4
#[test]
fn limits_of_labels() {
    let mut n = chain();
    let caps = SrCaps { max_depth: Some(10), ..info() };
    opaque(&mut n, LsaType::RI_AREA, 0, r(2), 0, info_body(&caps));
    let limit = |to: u32, d: u8| {
        let mut b = ext_link(1, to, if to == r(1) { "10.1.1.2" } else { "10.2.0.2" }, &[]);
        b[3] += 8;
        b.extend([0, 6, 0, 2, 1, d, 0, 0]);
        b
    };
    // One of a link which is not there does not repeat anything.
    opaque(&mut n, LsaType::EXT_LINK_AREA, 0, r(2), 3, limit(r(9), 7));
    opaque(&mut n, LsaType::EXT_LINK_AREA, 0, r(2), 5, limit(r(1), 5));
    opaque(&mut n, LsaType::EXT_LINK_AREA, 0, r(2), 6, limit(r(3), 6));
    let limits = |n: &mut TestNet| node(n, 2).links.iter().map(|l| l.max_depth).collect::<Vec<_>>();
    assert_eq!(limits(&mut n), [Some(5), Some(6)]);
    assert!(!n.lab.log().iter().any(|l| l.contains("Mistake")));
    opaque(&mut n, LsaType::EXT_LINK_AREA, 0, r(2), 4, limit(r(3), 0));
    assert_eq!(limits(&mut n), [Some(5), Some(0)]);
    // It is said once.
    let count = |n: &mut TestNet| {
        let log = n.lab.log();
        log.iter().filter(|l| l.ends_with("- the limit of labels is in another LSA already")).count()
    };
    assert_eq!(count(&mut n), 1);
    n.with(|p, core| {
        p.ls_mark_area(p.area_list[0]);
        p.ls_publish(core);
    });
    // One without a limit does not repeat it.
    opaque(&mut n, LsaType::EXT_LINK_AREA, 0, r(2), 6, ext_link(1, r(3), "10.2.0.2", &[label(None, 15001)]));
    opaque(&mut n, LsaType::EXT_LINK_AREA, 0, r(2), 5, limit(r(1), 6));
    assert_eq!(limits(&mut n), [Some(6), Some(0)]);
    assert_eq!(count(&mut n), 0);
    assert_eq!(node(&mut n, 2).sr.as_ref().unwrap().max_depth, Some(10));
    check(&mut n);
}

/// RFC 7684 2 and 2.1: the first TLV for a prefix counts, and that of the LSA with the lowest ID.
#[test]
fn repeated_prefixes() {
    let mut n = chain();
    opaque(&mut n, LsaType::RI_AREA, 0, r(2), 0, info_body(&info()));
    let one = |i| prefix_body(&prefix("192.0.2.2/32", i));
    let index_of = |n: &mut TestNet| node(n, 2).prefixes.iter().map(|p| p.sids[0].sid).collect::<Vec<_>>();
    opaque(&mut n, LsaType::EXT_PREFIX_AREA, 0, r(2), 7, one(7));
    let first = opaque(&mut n, LsaType::EXT_PREFIX_AREA, 0, r(2), 5, [one(5), one(6)].concat());
    assert_eq!(index_of(&mut n), [SidValue::Index(5)]);
    assert!(n.lab.log().iter().any(|l| l.ends_with("Rt: 10.0.0.2) - the same prefix twice")));
    // A range is not the same as its first prefix, nor as another range.
    let range = |count| {
        let sids = [(true, PrefixSid { count, ..index(count) })].into_iter().collect();
        prefix_body(&ExtPrefix { range: Some(count), sids, ..prefix("192.0.2.2/32", 0) })
    };
    opaque(&mut n, LsaType::EXT_PREFIX_AREA, 0, r(2), 8, [range(2), range(3)].concat());
    assert_eq!(index_of(&mut n), [5, 2, 3].map(SidValue::Index));
    let mapped: Vec<_> =
        node(&mut n, 2).prefixes.iter().map(|p| p.flags.contains(PrefixFlags::MAPPED)).collect();
    assert_eq!(mapped, [false, true, true]);
    n.withdraw(first);
    assert_eq!(index_of(&mut n)[0], SidValue::Index(7));
    check(&mut n);
}

/// LSAs of the whole network: of routers in this area and elsewhere (RFC 5250 5).
#[test]
fn as_scope() {
    let mut n = router(AREAS);
    let eth2 = n.iface(2, IfaceState::Ptp);
    n.iface(3, IfaceState::Ptp);
    n.neighbor(eth2, r(2), "10.1.2.2", 0);
    let to_us = ptp(r(1), "10.1.2.2", 10);
    n.rt_lsa(0, r(2), OPT_RT_B, &[to_us]);
    n.converge();
    let server = SrCaps { server_preference: Some(7), ..info() };
    opaque(&mut n, LsaType::RI_AS, 0, r(2), 0, info_body(&server));
    opaque(&mut n, LsaType::RI_AS, 0, r(8), 0, info_body(&server));
    let first = record(&mut n, 1, LsKey::Router(r(8))).map(|x| (x.sr.is_some(), x.prefixes.len()));
    assert_eq!(first, Some((true, 0)));
    opaque(&mut n, LsaType::EXT_PREFIX_AS, 0, r(8), 0, prefix_body(&prefix("192.0.2.8/32", 8)));
    // Who does not call itself a boundary router does not originate them.
    assert!(node(&mut n, 2).sr.is_none());
    let state = |n: &mut TestNet, area| {
        record(n, area, LsKey::Router(r(8)))
            .map(|x| (x.reachable, x.prefixes.len(), x.sr.is_some(), x.links.len()))
    };
    for area in [0, 1] {
        assert_eq!(state(&mut n, area), Some((false, 1, true, 0)));
    }
    check(&mut n);
    let way = n.sum_rt(0, r(2), r(8), 5);
    n.rt_lsa(0, r(2), OPT_RT_B | OPT_RT_E, &[to_us]);
    n.converge();
    let text = n.lab.cli("show ospf state o");
    assert!(text.contains("other ASBRs") && text.contains("prefix 192.0.2.8/32 index 8"), "{text}");
    // In the area of the router, too: it does not matter how it is reached.
    assert!([0, 1].iter().all(|a| state(&mut n, *a).unwrap().0));
    // TLVs from the area go first (RFC 8665 3.1, 3.4).
    assert_eq!(node(&mut n, 2).sr.as_ref().unwrap().server_preference, Some(7));
    let own = SrCaps { server_preference: Some(9), max_depth: Some(3), ..info() };
    opaque(&mut n, LsaType::RI_AREA, 0, r(2), 1, info_body(&own));
    assert_eq!(node(&mut n, 2).sr.as_ref().unwrap().server_preference, Some(9));
    check(&mut n);
    n.withdraw(way);
    n.converge();
    assert!(!state(&mut n, 0).unwrap().0);
    assert!(!n.lab.cli("show ospf state o").contains("192.0.2.8"));
    check(&mut n);

    // They are not flooded to stub areas.
    n.reconfigure(&format!(
        "{} }} protocol static reader {{ ipv4;",
        AREAS.replace("area 1 {", "area 1 { stub;")
    ));
    n.converge();
    assert_eq!((state(&mut n, 0).is_some(), state(&mut n, 1)), (true, None));
    check(&mut n);
}

/// Any LSAs in any order, half of them damaged: the records are the same as those of a new reader.
#[test]
fn random_databases() {
    const COUNT: u64 = 80;
    let mut useful = 0;
    for seed in 1..=COUNT {
        let mut rnd = Random(seed);
        let mut n = router(AREAS);
        let (_, eth2) = (n.iface(1, IfaceState::DrOther), n.iface(2, IfaceState::Ptp));
        n.iface(3, IfaceState::Ptp);
        n.neighbor(eth2, r(2), "10.1.2.2", 0);
        for step in 0..150 {
            let (area, rt) = (rnd.pick(&[0, 0, 1]), r(rnd.pick(&[2, 3, 4])));
            let other = r(rnd.pick(&[1, 2, 3, 4]));
            let data = rnd.pick(&["10.1.2.2", "10.5.0.1", "0.0.0.7"]);
            let nets = ["10.7.0.1", "10.7.0.2"];
            let id = rnd.below(3) as u32;
            let mut opaque_lsa = |n: &mut TestNet, ty: LsaType, mut body: Vec<u8>| {
                if rnd.below(2) == 0 {
                    let at = rnd.below(body.len());
                    body[at] = rnd.pick(&[0, 1, 2, 4, 7, 8, 0xff]);
                }
                let domain = if ty.scope() == LsaScope::As { 0 } else { area };
                lsa_validate(ty, true, &body).then(|| opaque(n, ty, domain, rt, id, body))
            };
            let lsa = match step % 9 {
                0 | 1 => {
                    let links = [
                        ptp(other, data, 1),
                        transit(nets[0], data, 2),
                        transit(nets[1], data, 3),
                        ptp(r(1), "10.1.2.2", 4),
                    ];
                    let links: Vec<_> = links.into_iter().filter(|_| rnd.below(3) > 0).collect();
                    Some(n.rt_lsa(area, rt, rnd.pick(&[0, OPT_RT_E, OPT_RT_E | OPT_RT_B]), &links))
                }
                2 => Some(n.net_lsa(area, rt, &format!("{}/24", nets[rnd.below(2)]), &[rt, other])),
                3 => Some(n.sum_rt(area, rt, other, 5)),
                4 => opaque_lsa(&mut n, LsaType::TE_AREA, te_body(te_ptp(other, data, "10.1.2.1", step))),
                5 => opaque_lsa(&mut n, LsaType::RI_AREA, info_body(&info())),
                6 => opaque_lsa(
                    &mut n,
                    LsaType::RI_AS,
                    info_body(&SrCaps { server_preference: Some(1), ..info() }),
                ),
                7 => {
                    let ty = [LsaType::EXT_PREFIX_AREA, LsaType::EXT_PREFIX_AS][step as usize % 2];
                    let body = [
                        prefix_body(&prefix("192.0.2.2/32", step)),
                        prefix_body(&prefix("192.0.2.3/32", step)),
                    ];
                    opaque_lsa(&mut n, ty, body.concat())
                }
                _ => {
                    let sids = [label(None, 15000 + step), label(Some(other), 16000 + step)];
                    let (ty, id) = [(1, other), (2, ip4(nets[0]))][step as usize % 2];
                    opaque_lsa(&mut n, LsaType::EXT_LINK_AREA, ext_link(ty, id, data, &sids))
                }
            };
            if let Some(lsa) = lsa.filter(|_| rnd.below(4) == 0) {
                n.withdraw(lsa);
            }
            if rnd.below(3) == 0 {
                n.tick();
            }
            if rnd.below(10) == 0 {
                n.pass(6);
                n.tick();
                check(&mut n);
            }
        }
        n.converge();
        check(&mut n);
        let has_more = |x: &Rc<LsNode>| !x.prefixes.is_empty() || x.links.iter().any(|l| l.te.is_some());
        useful += records(&mut n, 0).iter().any(has_more) as u64;
    }
    assert!(useful > COUNT * 3 / 4, "{useful}");
}

/// Neighbors to which packets can be sent, with their addresses.
#[test]
fn neighbors() {
    let mut n = router(ONE);
    let eth1 = n.iface(1, IfaceState::Ptp);
    let dev = n.proto().ifaces[eth1].iface.clone().unwrap();
    let at = |n: &TestNet, a: &str| n.lab.core.ls_neighbor("o", &dev, ip(a));
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    let id = n.proto().neighbors.ids()[0];
    let change = |n: &mut TestNet, f: &dyn Fn(&mut OspfNeighbor), old: &str| {
        n.with(|p, core| {
            f(&mut p.neighbors[id]);
            p.ls_neighbor_changed(core, id, ip(old));
        });
    };
    change(&mut n, &|_| {}, "10.1.1.2");
    assert_eq!((at(&n, "10.1.1.2"), at(&n, "10.1.1.3")), (Some(r(2)), None));
    change(&mut n, &|x| x.ip = ip("10.1.1.3"), "10.1.1.2");
    assert_eq!((at(&n, "10.1.1.2"), at(&n, "10.1.1.3")), (None, Some(r(2))));
    // It is not lost while it restarts.
    change(&mut n, &|x| (x.state, x.gr_active) = (NeighState::Init, true), "10.1.1.3");
    assert_eq!(at(&n, "10.1.1.3"), Some(r(2)));
    change(&mut n, &|x| x.gr_active = false, "10.1.1.3");
    assert_eq!(at(&n, "10.1.1.3"), None);
    change(&mut n, &|x| x.state = NeighState::TwoWay, "10.1.1.3");
    assert_eq!(at(&n, "10.1.1.3"), Some(r(2)));
    // A new reader learns about it, too.
    check(&mut n);
    assert_eq!(at(&n, "10.1.1.3"), Some(r(2)));
    n.lab.iface_delete("eth1");
    assert_eq!(at(&n, "10.1.1.3"), None);
}

/// A neighbor which was started again does not know us in its first Hello. Readers hear of that only when our routes do not
/// lead there any more.
#[test]
fn neighbor_which_returns() {
    let mut n = router(ONE);
    let eth1 = n.iface(1, IfaceState::Ptp);
    let dev = n.proto().ifaces[eth1].iface.clone().unwrap();
    let is_there = |n: &TestNet| n.lab.core.ls_neighbor("o", &dev, ip("10.1.1.2")).is_some();
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    let id = n.proto().neighbors.ids()[0];
    let set = |n: &mut TestNet, state| {
        n.with(|p, core| {
            p.neighbors[id].state = state;
            p.ls_neighbor_changed(core, id, ip("10.1.1.2"));
        });
    };
    let event = |n: &mut TestNet, event| n.with(|p, core| p.neigh_sm(core, id, event));
    set(&mut n, NeighState::Full);
    n.converge();
    for returns in [true, false] {
        event(&mut n, NeighEvent::OneWayReceived);
        assert_eq!((n.proto().neighbors[id].state, is_there(&n)), (NeighState::Init, true));
        if returns {
            event(&mut n, NeighEvent::TwoWayReceived);
            assert!(!n.proto().neighbors[id].is_returning && n.proto().ls.has_returning);
        }
        n.tick();
        assert_eq!(is_there(&n), returns);
        assert!(!n.proto().ls.has_returning);
        check(&mut n);
        set(&mut n, NeighState::Full);
    }
    // It was not a neighbor yet, or its link fails.
    set(&mut n, NeighState::TwoWay);
    event(&mut n, NeighEvent::OneWayReceived);
    assert!(!is_there(&n));
    set(&mut n, NeighState::Full);
    event(&mut n, NeighEvent::OneWayReceived);
    n.lab.iface_delete("eth1");
    assert!(!is_there(&n));
}

/// A neighbor on a point-to-point link with another router ID has two entries until the old one ends.
#[test]
fn neighbor_with_new_id() {
    let mut n = router(ONE);
    let eth1 = n.iface(1, IfaceState::Ptp);
    let dev = n.proto().ifaces[eth1].iface.clone().unwrap();
    let addr = ip("10.1.1.2");
    let set = |n: &mut TestNet, i: usize, state| {
        n.with(|p, core| {
            let id = p.ifaces[eth1].neighbors[i];
            p.neighbors[id].state = state;
            p.ls_neighbor_changed(core, id, addr);
        });
        check(n);
        n.lab.core.ls_neighbor("o", &dev, addr)
    };
    n.neighbor(eth1, r(3), "10.1.1.2", 0);
    assert_eq!(set(&mut n, 0, NeighState::Full), Some(r(3)));
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    assert_eq!(set(&mut n, 1, NeighState::Init), Some(r(3)));
    assert_eq!(set(&mut n, 1, NeighState::Full), Some(r(2)));
    assert_eq!(set(&mut n, 0, NeighState::Down), Some(r(2)));
}

/// Areas appear and disappear with the configuration.
#[test]
fn changing_areas() {
    let mut n = router(AREAS);
    n.iface(3, IfaceState::Ptp);
    n.rt_lsa(1, r(2), 0, &[]);
    n.converge();
    assert_eq!((records(&mut n, 0).len(), records(&mut n, 1).len()), (1, 2));
    let areas = |n: &TestNet| n.lab.core.ls_areas().map(|(a, _)| a.area).collect::<Vec<_>>();
    let more = format!("{AREAS} area 2 {{ }}; }} protocol static reader {{ ipv4;");
    n.reconfigure(&more);
    n.converge();
    assert_eq!(areas(&n), [0, 1, 2]);
    assert_eq!(records(&mut n, 2).len(), 1);
    n.reconfigure(&more.replace("area 1 {", "area 3 {"));
    n.converge();
    assert_eq!(areas(&n), [0, 2, 3]);
    check(&mut n);
}

/// Nobody reads: nothing is stored and no timer runs.
#[test]
fn without_readers() {
    let mut n = TestNet::v2(ONE);
    let eth1 = n.iface(1, IfaceState::Ptp);
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    n.rt_lsa(0, r(2), 0, &[ptp(r(1), "10.1.1.2", 10)]);
    opaque(&mut n, LsaType::RI_AREA, 0, r(2), 0, octets("0009 0001 00000000"));
    n.converge();
    let ls = &n.proto().ls;
    assert!(ls.opaque.is_empty() && ls.changed.is_empty() && ls.changed_networks.is_empty());
    assert!(!n.lab.core.timer_active(ls.timer) && n.lab.core.ls_areas().count() == 0);
    assert!(!n.lab.log().iter().any(|l| l.contains("Mistake")));
    let own = n.proto().lsdb.iter().filter(|(_, e)| e.lsa.rt == r(1) && e.ty.is_opaque()).count();
    assert_eq!(own, 0);
    // The last reader leaves.
    let mut n = chain();
    opaque(&mut n, LsaType::RI_AREA, 0, r(2), 0, info_body(&info()));
    assert!(!n.proto().ls.opaque.is_empty());
    n.lab.command("disable reader");
    let ls = &n.proto().ls;
    assert!(ls.opaque.is_empty() && !ls.is_read && !n.lab.core.timer_active(ls.timer));
}
