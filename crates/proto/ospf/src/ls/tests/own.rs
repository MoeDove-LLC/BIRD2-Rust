//! Our own opaque LSAs.

use super::*;
use bird_core::linkstate;

const TE: &str = r#"traffic engineering; area 0 { interface "eth1" { type ptp; te metric 20; admin group 3, 40; srlg 100; };
    interface "eth2" { type broadcast; }; interface "lo" { stub; }; };"#;
const PLAIN: &str = r#"area 0 { interface "eth1" { type ptp; }; interface "eth2" { type broadcast; }; interface "lo" { stub; }; };"#;

/// Own opaque LSAs which are not being flushed: type, area, ID and words.
fn own(n: &TestNet) -> Vec<String> {
    let p = n.proto();
    let is_own = |e: &LsaEntry| e.lsa.rt == p.router_id && e.ty.is_opaque() && is_live(e);
    let mut list: Vec<_> = p
        .lsdb
        .iter()
        .filter(|(_, e)| is_own(e))
        .map(|(_, e)| {
            let words = describe(e).unwrap_or_default().join("; ");
            ((e.ty, e.domain, e.lsa.id), format!("{} {}: {words}", e.domain, RouterId(e.lsa.id)))
        })
        .collect();
    list.sort();
    list.into_iter().map(|(_, text)| text).collect()
}
/// eth1 leads to router 2, eth2 to a network with router 3, which is the designated one, and 4.
fn network(items: &str) -> (TestNet, [IfaceId; 2]) {
    let mut n = router(items);
    n.lab.iface("lo", 10, &["10.0.0.1/32", "192.0.2.1/32"]);
    let eth1 = n.iface(1, IfaceState::Ptp);
    let eth2 = n.iface(2, IfaceState::DrOther);
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    n.neighbor(eth2, r(3), "10.1.2.3", 0);
    n.neighbor(eth2, r(4), "10.1.2.4", 0);
    n.with(|p, core| {
        (p.ifaces[eth2].drid, p.ifaces[eth2].drip) = (r(3), ip("10.1.2.3"));
        let last = *p.ifaces[eth2].neighbors.last().unwrap();
        p.neighbors[last].state = NeighState::TwoWay;
        // The test has put them there without events.
        for x in p.neighbors.ids() {
            p.ls_neighbor_changed(core, x, p.neighbors[x].ip);
        }
    });
    n.converge();
    (n, [eth1, eth2])
}
/// Segments of all adjacencies and of the address 192.0.2.1
fn wish(n: &TestNet, ifaces: [IfaceId; 2]) -> SrWish {
    let dev = |i: usize| n.proto().ifaces[ifaces[i]].iface.clone().unwrap();
    let sid = |neighbor, label| AdjSid { neighbor, flags: SidFlags::empty(), weight: 0, label };
    let prefix =
        |text: &str, flags, i| LsPrefix { net: net(text), flags, sids: [index(i)].into_iter().collect() };
    SrWish {
        caps: info(),
        prefixes: vec![
            prefix("192.0.2.1/32", PrefixFlags::NODE, 1),
            // Not announced by this router
            prefix("192.0.2.77/32", PrefixFlags::NODE, 77),
        ],
        adjacencies: vec![
            (dev(0), ip("10.1.1.2"), sid(r(2), 15001)),
            (dev(1), ip("10.1.2.3"), sid(r(3), 15002)),
            (dev(1), ip("10.1.2.4"), sid(r(4), 15003)),
            // The neighbor has another router ID now.
            (dev(1), ip("10.1.2.4"), sid(r(9), 15004)),
        ],
        mappings: vec![],
    }
}
fn bandwidth(n: &mut TestNet, ifa: IfaceId, free: f32) {
    let dev = n.proto().ifaces[ifa].iface.clone().unwrap();
    let reader = n.lab.proto("reader").id;
    let bandwidth = Some(Bandwidth { maximum: 1000.0, reservable: 1000.0, unreserved: [free; 8] });
    n.lab.run(|core| core.ls_set_iface(reader, &dev, linkstate::IfaceState { ldp_ready: false, bandwidth }));
    n.lab.settle();
}

#[test]
fn traffic_engineering() {
    let (mut n, [eth1, eth2]) = network(TE);
    let link1 = "0 1.0.0.1: te link router 10.0.0.2 local 10.1.1.1 remote 10.1.1.2, te metric 20, groups 3 40, srlg 100";
    let link2 = "0 1.0.0.2: te link network 10.1.2.3 local 10.1.2.1";
    let address = "0 1.0.0.0: te address 10.0.0.1";
    assert_eq!(own(&n), [address, link1, link2]);
    n.net_lsa(0, r(3), "10.1.2.3/24", &[r(3), r(1)]);
    n.converge();
    let us = node(&mut n);
    assert_eq!(us.te_addr, ip("10.0.0.1"));
    let te = |l: &LsLink| (l.remote, l.te.as_ref().map(|t| t.srlg.clone()));
    assert_eq!(
        us.links.iter().map(te).collect::<Vec<_>>(),
        [(ip("10.1.1.2"), Some(vec![100])), (IpAddr::NONE, Some(vec![]))]
    );

    // Another designated router is another end of the same link.
    n.with(|p, _| {
        (p.ifaces[eth2].drid, p.ifaces[eth2].drip) = (r(4), ip("10.1.2.4"));
        p.neighbors.iter_mut().filter(|(_, x)| x.rid == r(4)).for_each(|(_, x)| x.state = NeighState::Full);
        p.notify_adjacency(eth2);
    });
    n.converge();
    let link2 = "0 1.0.0.2: te link network 10.1.2.4 local 10.1.2.1";
    assert_eq!(own(&n), [address, link1, link2]);
    // The other link loses its neighbor for some time, and is changed meanwhile.
    let set = |n: &mut TestNet, state| {
        n.with(|p, _| {
            p.neighbors.iter_mut().filter(|(_, x)| x.rid == r(2)).for_each(|(_, x)| x.state = state);
            p.notify_adjacency(eth1);
        });
        n.converge();
    };
    set(&mut n, NeighState::Init);
    assert_eq!(own(&n), [address, link2]);
    n.reconfigure(&format!(
        "{} }} protocol static reader {{ ipv4;",
        TE.replace("te metric 20; admin group 3, 40;", "te metric 7; cost 5;")
    ));
    set(&mut n, NeighState::Full);
    let link1 = "0 1.0.0.1: te link router 10.0.0.2 local 10.1.1.1 remote 10.1.1.2, te metric 7, srlg 100";
    assert_eq!(own(&n), [address, link1, link2]);
    n.reconfigure(&format!("{PLAIN} }} protocol static reader {{ ipv4;"));
    n.converge();
    assert_eq!(own(&n), [""; 0]);
    check(&mut n);
}
fn node(n: &mut TestNet) -> Rc<LsNode> {
    record(n, 0, LsKey::Router(r(1))).unwrap()
}

/// Without the router ID on any interface, a loopback goes before addresses of links.
#[test]
fn address_of_the_router() {
    let address = |addrs: &[&str]| {
        let mut n = router(TE);
        n.iface(1, IfaceState::Ptp);
        n.lab.iface("lo", 10, addrs);
        n.converge();
        own(&n)[0].clone()
    };
    assert_eq!(address(&["10.0.0.1/32", "192.0.2.1/32"]), "0 1.0.0.0: te address 10.0.0.1");
    assert_eq!(address(&["192.0.2.9/32", "192.0.2.1/32"]), "0 1.0.0.0: te address 192.0.2.1");
    assert_eq!(address(&[]), "0 1.0.0.0: te address 10.1.1.1");
    // Nobody announces the own address of such a link, not even when it is the router ID.
    let mut n = router(TE);
    n.iface_with(1, IfaceState::Ptp, &["10.0.0.1 peer 10.0.0.2/32"]);
    let eth2 = n.iface(2, IfaceState::Ptp);
    n.converge();
    assert_eq!(own(&n)[0], "0 1.0.0.0: te address 10.1.2.1");
    n.with(|p, _| {
        p.ifaces[eth2].state = IfaceState::Down;
        p.notify_rt_lsa(p.ifaces[eth2].oa);
    });
    n.converge();
    assert_eq!(own(&n)[0], "0 1.0.0.0: te address 10.0.0.1");
}

/// Links of a point-to-multipoint interface have an address and a SID each. A virtual link is not
/// announced, and a designated router may have its address as router ID.
#[test]
fn other_links() {
    let mut n = router(
        r#"traffic engineering; area 0 { };
            area 1 { interface "eth1" { type ptmp; }; interface "eth2" { type broadcast; }; virtual link 10.0.0.2; };"#,
    );
    let eth1 = n.iface_with(1, IfaceState::Ptp, &["10.1.1.1/32"]);
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    n.neighbor(eth1, r(3), "10.1.1.3", 0);
    let eth2 = n.iface(2, IfaceState::DrOther);
    n.neighbor(eth2, ip4("10.1.2.4"), "10.1.2.4", 0);
    n.with(|p, _| (p.ifaces[eth2].drid, p.ifaces[eth2].drip) = (ip4("10.1.2.4"), ip("10.1.2.4")));
    n.rt_lsa(1, r(2), OPT_RT_B, &[ptp(r(1), "10.1.1.2", 10)]);
    n.converge();
    let vlink = n.proto().iface_list.iter().copied().find(|i| n.proto().ifaces[*i].is_vlink()).unwrap();
    n.with(|p, _| p.ifaces[vlink].state = IfaceState::Ptp);
    n.neighbor(vlink, r(2), "10.1.1.2", 0);
    let dev = n.proto().ifaces[eth1].iface.clone().unwrap();
    let sid = |neighbor, label| AdjSid { neighbor, flags: SidFlags::empty(), weight: 0, label };
    let adjacencies =
        vec![(dev.clone(), ip("10.1.1.2"), sid(r(2), 15002)), (dev, ip("10.1.1.3"), sid(r(3), 15003))];
    set_wish(&mut n, Some(SrWish { adjacencies, ..SrWish::default() }));
    n.converge();
    assert_eq!(
        own(&n),
        [
            "0 1.0.0.0: te address 10.1.1.1",
            "1 1.0.0.0: te address 10.1.1.1",
            "1 1.0.0.1: te link router 10.0.0.2 local 10.1.1.1 remote 10.1.1.2",
            "1 1.0.0.2: te link router 10.0.0.3 local 10.1.1.1 remote 10.1.1.3",
            "1 1.0.0.3: te link network 10.1.2.4 local 10.1.2.1",
            "1 8.0.0.1: adjacency router 10.0.0.2 label 15002",
            "1 8.0.0.2: adjacency router 10.0.0.3 label 15003",
        ]
    );
    assert_eq!(n.own(0, LsaType::RT), ["Vlink 10.0.0.2 10"]);
}

/// RFC 4203 1.1 and 3: both ends tell the numbers of their interfaces.
#[test]
fn links_without_addresses() {
    let mut n = router(TE);
    let eth1 = n.iface_with(1, IfaceState::Ptp, &["192.0.2.1 peer 192.0.2.2/32"]);
    n.neighbor(eth1, r(2), "192.0.2.2", 0);
    n.converge();
    const LINK: &str = "0 1.0.0.1: te link router 10.0.0.2 local 192.0.2.1 remote 192.0.2.2 interface 1";
    const MORE: &str = ", te metric 20, groups 3 40, srlg 100";
    let lsas = own(&n);
    assert_eq!(
        lsas,
        ["1 1.0.0.0: te interface 1", "0 1.0.0.0: te address 192.0.2.1", &format!("{LINK}{MORE}")]
    );
    let key = LsaKey { domain: 1, ty: LsaType::TE_LINK, id: 1 << 24, rt: r(2) };
    let id = n.lsa(key, OPT_E, crate::ls::te::link_local_body(77));
    n.converge();
    assert_eq!(own(&n)[2], format!("{LINK} remote interface 77{MORE}"));
    let l = &node(&mut n).links[0];
    assert_eq!((l.local, l.remote, l.local_id, l.remote_id), (ip("192.0.2.1"), ip("192.0.2.2"), 1, 77));
    check(&mut n);
    n.withdraw(id);
    n.converge();
    assert_eq!(own(&n)[2], format!("{LINK}{MORE}"));

    // The router-LSA has the number instead of the address, too.
    n.reconfigure(&format!(
        "{} }} protocol static reader {{ ipv4;",
        TE.replace("type ptp;", "type ptp; ptp address no;")
    ));
    n.converge();
    assert_eq!(own(&n)[2], format!("0 1.0.0.1: te link router 10.0.0.2 interface 1{MORE}"));
    let l = &node(&mut n).links[0];
    assert_eq!((l.local, l.local_id, l.te.is_some()), (IpAddr::NONE, 1, true));
}

/// Two links with the same ends, which are the same in the router-LSA except for their metric: attributes
/// belong to the right one, whichever of them was there first.
#[test]
fn parallel_links_without_addresses() {
    for addr in ["192.0.2.1 peer 192.0.2.2/32", "192.0.2.1/32"] {
        let mut n = router(
            r#"traffic engineering; area 0 { interface "eth1" { type ptp; cost 11; te metric 1; };
                interface "eth2" { type ptp; cost 22; te metric 2; }; };"#,
        );
        let ifaces = [1, 2].map(|i| n.iface_with(i, IfaceState::Ptp, &[addr]));
        for i in [1, 0] {
            n.neighbor(ifaces[i], r(2), "192.0.2.2", 0);
            n.converge();
        }
        let what = |l: &LsLink| (l.metric, l.te.as_ref().and_then(|t| t.metric), l.local_id);
        let list: Vec<_> = node(&mut n).links.iter().map(what).collect();
        assert_eq!(list, [(11, Some(1), 1), (22, Some(2), 2)]);
        check(&mut n);
    }
}

/// Large changes of the bandwidth are announced at once, small ones after some time.
#[test]
fn changes_of_bandwidth() {
    let (mut n, [eth1, _]) = network(TE);
    let free = |n: &TestNet| {
        let text = own(n)[1].clone();
        text.split_once("free ").map(|(_, t)| t.to_owned())
    };
    let seconds = |n: &mut TestNet, s| {
        bird_testkit::Lab::skip_time(Btime::secs(s));
        n.lab.wait(Btime::millis(1));
        n.tick();
        n.lab.settle();
    };
    assert_eq!(free(&n), None);
    let announced = |n: &mut TestNet, x: f32| {
        bandwidth(n, eth1, x);
        seconds(n, 6);
        free(n)
    };
    let text = |x: f32| Some(format!("{} kbit", (x * 8.0).round() / 1000.0));
    assert_eq!(announced(&mut n, 1000.0), text(1000.0));
    assert_eq!(announced(&mut n, 800.0), text(800.0));
    n.lab.log();
    // Many small ones
    for i in 0..100 {
        bandwidth(&mut n, eth1, 799.0 - i as f32 / 10.0);
        n.tick();
    }
    assert_eq!(free(&n), text(800.0));
    seconds(&mut n, 24);
    assert_eq!(free(&n), text(800.0));
    seconds(&mut n, 7);
    assert_eq!(free(&n), text(789.1));
    // The same limit is a smaller number when less is left.
    assert_eq!(announced(&mut n, 100.0), text(100.0));
    assert_eq!(announced(&mut n, 95.0), text(100.0));
    assert_eq!(announced(&mut n, 85.0), text(85.0));
    // Another speed of the link
    let dev = n.proto().ifaces[eth1].iface.clone().unwrap();
    let reader = n.lab.proto("reader").id;
    let faster = Some(Bandwidth { maximum: 1001.0, reservable: 1000.0, unreserved: [85.0; 8] });
    n.lab.run(|core| {
        core.ls_set_iface(reader, &dev, linkstate::IfaceState { ldp_ready: false, bandwidth: faster })
    });
    n.lab.settle();
    seconds(&mut n, 6);
    assert!(own(&n)[1].contains("bandwidth 8.008 kbit"), "{}", own(&n)[1]);
    assert_eq!(announced(&mut n, 85.0), text(85.0));
    // Back to the announced value
    assert_eq!((announced(&mut n, 84.0), announced(&mut n, 85.0)), (text(85.0), text(85.0)));
    let log = n.lab.log();
    let count = log.iter().filter(|l| l.starts_with("o: Originating LSA: Type: a00a")).count();
    assert_eq!(count, 5);
    assert_eq!(announced(&mut n, 0.0), text(0.0));
    seconds(&mut n, 60);
    assert!(!n.lab.log().iter().any(|l| l.contains("routing table calculation")));
}

/// A small change waits while its link or the option disappears: nothing has to be done any more.
#[test]
fn bandwidth_of_a_lost_link() {
    for has_option in [true, false] {
        let (mut n, [eth1, _]) = network(TE);
        for free in [1000.0, 999.0] {
            bandwidth(&mut n, eth1, free);
            n.tick();
        }
        assert!(n.proto().ls.own.next_time() < Btime::INFINITY);
        if has_option {
            n.with(|p, _| {
                let x = p.ifaces[eth1].neighbors[0];
                p.neighbors[x].state = NeighState::Init;
                p.notify_adjacency(eth1);
            });
        } else {
            n.reconfigure(&format!("{PLAIN} }} protocol static reader {{ ipv4;"));
        }
        n.converge();
        assert_eq!(n.proto().ls.own.next_time(), Btime::INFINITY);
    }
}

#[test]
fn segments() {
    let (mut n, ifaces) = network(PLAIN);
    assert_eq!(own(&n), [""; 0]);
    let w = wish(&n, ifaces);
    set_wish(&mut n, Some(w.clone()));
    n.converge();
    // Router information begins with capabilities, also without the option for it.
    let info = "0 4.0.0.0: capabilities help with graceful restart, stub router; sr algorithms 0, global labels 16000-23999, local labels none";
    let prefix = "0 7.0.0.3: prefix 192.0.2.1/32 index 1 node";
    let link1 = "0 8.0.0.1: adjacency router 10.0.0.2 label 15001";
    let link2 = "0 8.0.0.2: adjacency network 10.1.2.3 label 15002; adjacency network 10.1.2.3 neighbor 10.0.0.4 label 15003";
    assert_eq!(own(&n), [info, prefix, link1, link2]);
    let us = node(&mut n);
    assert_eq!((us.sr.as_deref(), us.prefixes.len()), (Some(&w.caps), 1));
    let sids: Vec<_> = us.links.iter().flat_map(|l| &l.sids).map(|s| (s.neighbor, s.label)).collect();
    assert_eq!(sids, [(r(2), 15001)], "the network has no LSA");
    check(&mut n);

    n.converge();
    // RFC 8665 7.4: the neighbor is not even in the state 2-Way.
    n.with(|p, core| {
        let x = p.neighbors.ids()[2];
        p.neighbors[x].state = NeighState::Init;
        p.ls_neighbor_changed(core, x, p.neighbors[x].ip);
    });
    n.converge();
    assert_eq!(own(&n)[3], "0 8.0.0.2: adjacency network 10.1.2.3 label 15002");
    // Everything is withdrawn and comes back with the same numbers, whatever else is new.
    set_wish(&mut n, None);
    n.converge();
    assert_eq!(own(&n), [""; 0]);
    n.reconfigure(&format!("{TE} }} protocol static reader {{ ipv4;"));
    let again = SrWish { mappings: vec![mapping("10.9.0.0/24", 50)], ..w };
    set_wish(&mut n, Some(again));
    n.converge();
    let all = own(&n);
    let info = info.replace("stub router", "stub router, traffic engineering");
    assert_eq!([&all[3], &all[4], &all[6]], [&info, prefix, link1]);
    assert_eq!(all[5], "0 7.0.0.4: prefix range 10.9.0.0/24 index 200 size 50 mapped");
    // After an hour nobody remembers the old LSAs, and the numbers are free.
    set_wish(&mut n, None);
    n.converge();
    assert_eq!(n.proto().ls.own.count_numbers(), 4);
    n.pass(3600);
    n.tick();
    n.with(|p, _| p.ls.own.is_due = true);
    n.tick();
    assert_eq!(n.proto().ls.own.count_numbers(), 2);
}
fn mapping(first: &str, count: u32) -> LsPrefix {
    let sids = [PrefixSid { count, ..index(200) }].into_iter().collect();
    LsPrefix { net: net(first), flags: PrefixFlags::MAPPED, sids }
}

/// Which prefixes are announced, and how
#[test]
fn prefixes() {
    let (mut n, ifaces) = network(&PLAIN.replace("area 0 {", "area 0 { stubnet 10.77.0.0/16;"));
    let sids = |list: &[(u8, SidFlags)]| {
        list.iter()
            .map(|(algorithm, flags)| PrefixSid { algorithm: *algorithm, flags: *flags, ..index(5) })
            .collect()
    };
    let both = SidFlags::NO_PHP | SidFlags::EXPLICIT_NULL;
    let p = |text: &str, flags, s| LsPrefix { net: net(text), flags, sids: s };
    let list = [(2, 7), (1, 9)].map(|(count, i)| PrefixSid { count, ..index(i) });
    let two_ranges = LsPrefix { sids: list.into_iter().collect(), ..mapping("10.8.0.0/16", 1) };
    let w = SrWish {
        prefixes: vec![
            p(
                "192.0.2.1/32",
                PrefixFlags::NODE | PrefixFlags::ANYCAST,
                sids(&[(0, both), (1, SidFlags::NO_PHP)]),
            ),
            // A configured network, and one with a designated router
            p("10.77.0.0/16", PrefixFlags::empty(), sids(&[(0, SidFlags::empty())])),
            p("10.1.2.0/24", PrefixFlags::empty(), sids(&[(0, SidFlags::empty())])),
            p("2001:db8::/32", PrefixFlags::empty(), sids(&[(0, SidFlags::empty())])),
        ],
        mappings: vec![
            mapping("10.9.0.0/24", 70000),
            mapping("223.0.0.0/8", 2),
            mapping("223.0.0.0/8", 1),
            two_ranges,
        ],
        ..wish(&n, ifaces)
    };
    set_wish(&mut n, Some(w));
    n.converge();
    let mut list: Vec<_> =
        own(&n).into_iter().filter_map(|l| Some(l.split_once(": prefix ")?.1.to_owned())).collect();
    list.sort();
    let expected = [
        "10.1.2.0/24 index 5",
        "10.77.0.0/16 index 5",
        "192.0.2.1/32 index 5 no php explicit null index 5 algorithm 1 no php",
        "range 10.8.0.0/16 index 7 size 2 mapped",
        "range 10.8.0.0/16 index 9 mapped",
        "range 223.0.0.0/8 index 200 mapped",
    ];
    assert_eq!(list, expected);
}

/// Labels and capabilities of a router (RFC 7770), in more LSAs when they are large.
#[test]
fn router_information() {
    let items = format!("router information; graceful restart; {TE}");
    let (mut n, ifaces) = network(&items);
    let able = "0 4.0.0.0: capabilities graceful restart, help with graceful restart, stub router, traffic engineering";
    assert_eq!(own(&n)[3], able);
    let body = |n: &TestNet, i: u32| {
        let key = LsaKey { domain: 0, ty: LsaType::RI_AREA, id: 4 << 24 | i, rt: r(1) };
        n.find(key).filter(|e| is_live(e)).map(|e| (e.body().to_vec(), e.lsa.options()))
    };
    let first = octets("0001 0004 f0000000");
    assert_eq!(body(&n, 0), Some((first.clone(), OPT_E as u8)));
    let blocks =
        |first: u32| LabelBlocks::new((0..60).map(|i| LabelBlock { start: first + 20 * i, length: 10 }));
    let caps = SrCaps { global: blocks(16000), local: blocks(30000), max_depth: Some(5), ..info() };
    let w = SrWish { caps: caps.clone(), ..wish(&n, ifaces) };
    set_wish(&mut n, Some(w.clone()));
    n.converge();
    let lsas = [body(&n, 0).unwrap().0, body(&n, 1).unwrap().0];
    assert!(lsas[0].starts_with(&first) && lsas.iter().all(|b| b.len() <= 1400));
    assert_eq!(body(&n, 2), None);
    assert_eq!(node(&mut n).sr.as_deref(), Some(&caps));
    set_wish(&mut n, Some(SrWish { caps: info(), ..w.clone() }));
    n.converge();
    assert_eq!(body(&n, 1), None);
    assert_eq!(body(&n, 0), Some(([first.clone(), info_body(&info())].concat(), OPT_E as u8)));
    // Without algorithms, there is nothing to say about segment routing.
    set_wish(&mut n, Some(SrWish { caps: SrCaps { algorithms: Default::default(), ..caps }, ..w }));
    n.converge();
    assert_eq!(body(&n, 0), Some((first, OPT_E as u8)));
}

#[test]
fn stub_areas() {
    let mut n =
        router(r#"traffic engineering; area 0 { }; area 1 { stub; interface "eth1" { type ptp; }; };"#);
    let eth1 = n.iface(1, IfaceState::Ptp);
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    n.converge();
    let options = |ty| {
        let p = n.proto();
        let mut list: Vec<_> = p
            .lsdb
            .iter()
            .filter(|(_, e)| e.ty == ty && is_live(e))
            .map(|(_, e)| (e.domain, e.lsa.options()))
            .collect();
        list.sort();
        list
    };
    assert_eq!(options(LsaType::TE_AREA), [(0, OPT_E as u8), (1, 0), (1, 0)]);
}
