//! Behaviour which follows RFCs where the original does not, and options which give the old one.

use crate::body::*;
use crate::iface::{IfaceEvent, IfaceId, IfaceState::*};
use crate::lsa::LsaType;
use crate::lsdb::LsaKey;
use crate::testnet::*;
use crate::*;

/// We are a border router with the router 2 in the area 0 on eth1 (10.1.1.0/24) and the
/// router 3 in the area 1 on eth2 (10.1.2.0/24), whose LSAs are up to the test.
fn border_router(options: &str, area0: &str, area1: &str) -> TestNet {
    let mut n = TestNet::v2(&border_config(options, area0, area1));
    for i in [1, 2] {
        let eth = n.iface(i, Ptp);
        n.neighbor(eth, r(i + 1), &format!("10.1.{i}.2"), 0);
    }
    n
}
fn border_config(options: &str, area0: &str, area1: &str) -> String {
    format!(
        r#"{options} area 0 {{ {area0} interface "eth1" {{ type ptp; }}; }};
           area 1 {{ {area1} interface "eth2" {{ type ptp; }}; }};"#
    )
}

/// RFC 2328 C.1: of equal external routes, the nearest boundary router wins, although another one
/// is in an area which is not the backbone. OSPFv3 has no such parameter (RFC 5340 4.8.5).
#[test]
fn rfc1583_compatibility_by_default() {
    for (options, expected) in [
        ("", "Ext2 10/5 via 10.1.1.2%eth1"),
        ("rfc1583compat yes;", "Ext2 10/5 via 10.1.1.2%eth1"),
        ("rfc1583compat no;", "Ext2 17/5 via 10.1.2.2%eth2"),
    ] {
        let mut n = border_router(options, "", "");
        n.rt_lsa(0, r(2), OPT_RT_E, &[ptp(r(1), "10.1.1.2", 10)]);
        n.rt_lsa(1, r(3), 0, &[ptp(r(1), "10.1.2.2", 10), ptp(r(4), "10.9.0.3", 7)]);
        n.rt_lsa(1, r(4), OPT_RT_E, &[ptp(r(3), "10.9.0.4", 1)]);
        n.ext(r(2), ext2("172.16.0.0/16", 5));
        n.ext(r(4), ext2("172.16.0.0/16", 5));
        n.converge();
        assert_eq!(n.route("172.16.0.0/16"), expected, "{options}");
    }
    assert!(!TestNet::v3("area 0 { };").proto().rfc1583);
    assert!(TestNet::v3("rfc1583compat yes; area 0 { };").proto().rfc1583);
}

/// RFC 2328 9: the wait timer is RouterDeadInterval, whatever says that.
#[test]
fn wait_as_long_as_the_dead_interval() {
    for (options, wait, dead) in [
        ("", 40, 40),
        ("dead 15;", 15, 15),
        ("hello 5; dead count 3;", 15, 15),
        ("dead 15; dead count 3;", 15, 15),
        ("wait 40; dead 15;", 40, 15),
    ] {
        let mut n = TestNet::v2(&format!(r#"area 0 {{ interface "eth1" {{ {options} }}; }};"#));
        let ifa = n.iface(1, Waiting);
        let i = &n.proto().ifaces[ifa];
        assert_eq!((i.waitint, i.deadint), (wait, dead), "{options}");
    }
}

/// RFC 3101 2.4, 2.7: summaries are imported to an NSSA by default, and the default route is a type
/// 7 LSA without the P-bit. When they are not, it is a type 3 LSA, which protects traffic
/// inside of the autonomous system from default routes of others.
#[test]
fn default_routes_of_nssa() {
    let summaries = |more: &[&'static str]| [more, &["10.1.1.0/24 10", "10.20.0.0/24 11"]].concat();
    for (options, sum_nets, nssa) in [
        ("nssa;", summaries(&[]), vec!["0.0.0.0/0 1000"]),
        ("nssa; default cost2 7;", summaries(&[]), vec!["0.0.0.0/0 7 E2"]),
        ("nssa; summary;", summaries(&[]), vec!["0.0.0.0/0 1000"]),
        ("nssa; default nssa;", summaries(&[]), vec!["0.0.0.0/0 1000"]),
        ("nssa; summary no;", vec!["0.0.0.0/0 1000"], vec![]),
        // The old behaviour, which leaves the choice to the user
        ("nssa; summary; default nssa no;", summaries(&[]), vec![]),
        // Nothing has changed for a stub area.
        ("stub;", vec!["0.0.0.0/0 1000"], vec![]),
        ("stub; summary;", summaries(&["0.0.0.0/0 1000"]), vec![]),
    ] {
        let mut n = border_router("", "", options);
        n.rt_lsa(0, r(2), 0, &[ptp(r(1), "10.1.1.2", 10), stub("10.20.0.0/24", 1)]);
        n.rt_lsa(1, r(3), 0, &[ptp(r(1), "10.1.2.2", 10)]);
        n.converge();
        assert_eq!(n.own(1, LsaType::SUM_NET), sum_nets, "{options}");
        assert_eq!(n.own(1, LsaType::NSSA), nssa, "{options}");
    }
    // A change of the configuration without a restart
    let mut n = border_router("", "", "nssa;");
    n.converge();
    assert_eq!(n.own(1, LsaType::NSSA), ["0.0.0.0/0 1000"]);
    n.reconfigure(&border_config("", "", "nssa; summary no;"));
    n.converge();
    assert_eq!(n.own(1, LsaType::NSSA), [""; 0]);
    assert_eq!(n.own(1, LsaType::SUM_NET), ["0.0.0.0/0 1000"]);
}

/// RFC 2328 11.1: active ranges have discard routes, which are not announced to anybody and do not
/// replace anything more specific.
#[test]
fn discard_routes_of_ranges() {
    let ranges =
        "networks { 10.30.0.0/16; 10.31.0.0/16 hidden; 10.32.0.0/16; 10.33.0.0/16; 0.0.0.0/0 hidden; };";
    let discard = "Inter 16777215 unreachable";
    let net = |options: &str| {
        let mut n = border_router(options, "", &format!("{ranges} {}", "stub; summary;"));
        n.rt_lsa(0, r(2), OPT_RT_B | OPT_RT_E, &[ptp(r(1), "10.1.1.2", 10)]);
        let inside = [stub("10.30.1.0/24", 1), stub("10.31.1.0/24", 1), stub("10.33.0.0/16", 1)];
        n.rt_lsa(1, r(3), 0, &[&[ptp(r(1), "10.1.2.2", 10)], &inside[..]].concat());
        // Others have the same networks and less and more specific ones.
        for x in ["10.30.0.0/16", "10.30.2.0/24", "10.0.0.0/8"] {
            n.sum_net(0, r(2), x, 5);
        }
        for x in ["10.31.0.0/16", "10.31.2.0/24", "0.0.0.0/0"] {
            n.ext(r(2), ext2(x, 7));
        }
        // It cannot be reached through the discard route.
        n.ext(r(2), ExtLsa { fwaddr: ip("10.31.9.9"), ..ext2("172.16.0.0/16", 7) });
        n.converge();
        n
    };
    let mut n = net("");
    assert_eq!(n.route("10.30.0.0/16"), discard);
    assert_eq!(n.route("10.31.0.0/16"), discard);
    assert_eq!(n.route("172.16.0.0/16"), "none");
    // No network inside, and one which is the same
    assert_eq!(n.route("10.32.0.0/16"), "none");
    assert_eq!(n.route("10.33.0.0/16"), "Intra 11 via 10.1.2.2%eth2");
    assert_eq!(n.route("10.30.1.0/24"), "Intra 11 via 10.1.2.2%eth2");
    assert_eq!(n.route("10.30.2.0/24"), "Inter 15 via 10.1.1.2%eth1");
    assert_eq!(n.route("10.31.2.0/24"), "Ext2 10/7 via 10.1.1.2%eth1");
    assert_eq!(n.route("0.0.0.0/0"), "Ext2 10/7 via 10.1.1.2%eth1");
    // The range itself is announced, just as before.
    let summaries = ["10.30.0.0/16 11", "10.33.0.0/16 11"];
    assert_eq!(n.own(0, LsaType::SUM_NET), summaries);
    let to_stub = ["0.0.0.0/0 1000", "10.0.0.0/8 15", "10.1.1.0/24 10", "10.30.2.0/24 15"];
    assert_eq!(n.own(1, LsaType::SUM_NET), to_stub);

    // The range is not active without networks inside.
    n.rt_lsa(1, r(3), 0, &[ptp(r(1), "10.1.2.2", 10), stub("10.31.1.0/24", 1)]);
    n.converge();
    assert_eq!(n.route("10.30.0.0/16"), "Inter 15 via 10.1.1.2%eth1");
    assert_eq!(n.route("10.31.0.0/16"), discard);
    n.withdraw(n.proto().lsdb.find_rt(1, r(3)).unwrap());
    n.converge();
    assert_eq!(n.route("10.31.0.0/16"), "Ext2 10/7 via 10.1.1.2%eth1");

    let mut n = net("discard routes no;");
    assert!(!n.routes().iter().any(|r| r.contains("unreachable")), "{:?}", n.routes());
    assert_eq!(n.route("10.31.0.0/16"), "Ext2 10/7 via 10.1.1.2%eth1");
    assert_eq!(n.route("172.16.0.0/16"), "Ext2 15/7 via 10.1.1.2%eth1");
    assert_eq!(n.own(0, LsaType::SUM_NET), summaries);
}

/// RFC 2328 11.1, 16.2 (3): a range is also active when all of its networks belong to a more specific one. Nothing
/// is announced for it then.
#[test]
fn discard_routes_of_nested_ranges() {
    let (outer, inner, discard) = ("10.30.0.0/16", "10.30.0.0/20", "Inter 16777215 unreachable");
    let link = ptp(r(1), "10.1.2.2", 10);
    let net = |options: &str, hidden: &str| {
        let ranges = format!("networks {{ 10.0.0.0/8; {outer}; {inner}{hidden}; 0.0.0.0/0; }};");
        let mut n = border_router(options, "", &ranges);
        n.rt_lsa(0, r(2), OPT_RT_B | OPT_RT_E, &[ptp(r(1), "10.1.1.2", 10)]);
        n.rt_lsa(1, r(3), 0, &[link, stub("10.30.1.0/24", 1)]);
        n.sum_net(0, r(2), outer, 5);
        n.ext(r(2), ext2("0.0.0.0/0", 7));
        n.converge();
        n
    };
    for (hidden, summaries) in [("", vec!["10.30.0.0/20 11"]), (" hidden", vec![])] {
        let mut n = net("", hidden);
        for range in ["10.0.0.0/8", outer, inner] {
            assert_eq!(n.route(range), discard, "{range}{hidden}");
        }
        assert_eq!(n.route("10.30.1.0/24"), "Intra 11 via 10.1.2.2%eth2");
        assert_eq!(n.route("0.0.0.0/0"), "Ext2 10/7 via 10.1.1.2%eth1");
        // The range 0.0.0.0/0 has the network of the link, which is in 10.0.0.0/8.
        let announced: Vec<_> =
            n.own(0, LsaType::SUM_NET).into_iter().filter(|s| s != "10.0.0.0/8 10").collect();
        assert_eq!(announced, summaries);

        // None of them has a network now but the one with the link.
        n.rt_lsa(1, r(3), 0, &[link]);
        n.converge();
        assert_eq!([outer, inner].map(|x| n.route(x)), ["Inter 15 via 10.1.1.2%eth1", "none"]);
        assert_eq!(n.route("10.0.0.0/8"), discard);
    }
    // As before
    let mut n = net("discard routes no;", "");
    assert_eq!([outer, inner].map(|x| n.route(x)), ["Inter 15 via 10.1.1.2%eth1", "none"]);
}

/// A range is announced for its networks also when this router has no route to them: a configured stub network, or
/// next hops which are no neighbors. Packets which come for it must not return by a less specific route.
#[test]
fn discard_routes_of_ranges_without_routes() {
    let discard = "Inter 16777215 unreachable";
    let ranges = "stubnet 10.40.1.0/24 { cost 6; }; networks { 10.30.0.0/16; 10.40.0.0/16; };";
    let mut n = border_router("", "", ranges);
    let id = n.proto().neighbors.iter().find(|(_, x)| x.rid == r(3)).map(|(id, _)| id).unwrap();
    n.with(|p, _| p.neighbors[id].ip = ip("10.77.0.2"));
    n.rt_lsa(1, r(3), 0, &[ptp(r(1), "10.77.0.2", 10), stub("10.30.0.0/24", 1)]);
    n.converge();
    assert_eq!(n.own(0, LsaType::SUM_NET), ["10.1.2.0/24 10", "10.30.0.0/16 11", "10.40.0.0/16 6"]);
    assert_eq!(["10.30.0.0/24", "10.40.1.0/24"].map(|x| n.route(x)), ["none", "none"]);
    assert_eq!(["10.30.0.0/16", "10.40.0.0/16"].map(|x| n.route(x)), [discard, discard]);
}

fn iface_of_area(n: &TestNet, id: u32) -> IfaceId {
    let p = n.proto();
    let is_wanted = |ifa: &IfaceId| p.areas[p.ifaces[*ifa].oa].id == id;
    p.iface_list.iter().copied().find(is_wanted).expect("the area has an interface")
}
fn lose_link(n: &mut TestNet, area: u32) {
    let ifa = iface_of_area(n, area);
    n.with(|p, core| p.iface_sm(core, ifa, IfaceEvent::Loop));
    n.converge();
}
fn has_border_bit(n: &TestNet, area: u32) -> bool {
    let key = LsaKey { domain: area, ty: LsaType::RT, id: r(1), rt: r(1) };
    rt_options(n.find(key).expect("our router-LSA").body()) & OPT_RT_B != 0
}
/// The router 2 is a border router in the backbone and the router 3 in the area 1. Behind them are
/// the networks 10.5.0.0/16 and 172.16.0.0/16 of the boundary router 9.
fn with_border_routers(options: &str, area0: &str, area1: &str) -> TestNet {
    let mut n = border_router(options, area0, area1);
    let mut lsas = |i: u32| {
        n.rt_lsa(i - 2, r(i), OPT_RT_B, &[ptp(r(1), &format!("10.1.{}.2", i - 1), 10)]);
        n.sum_net(i - 2, r(i), "10.5.0.0/16", 5 * i);
        if i == 2 || area1.is_empty() {
            n.sum_rt(i - 2, r(i), r(9), 7);
        }
    };
    lsas(2);
    lsas(3);
    n.ext(r(9), ext2("172.16.0.0/16", 1));
    n.converge();
    n
}

/// RFC 2328 12.4.1, 16.2: only a router with active attachments to more areas is a border router
/// and needs summaries from the backbone. When its backbone is down, it uses those of the only
/// area which remains.
#[test]
fn border_router_without_backbone() {
    let mut n = with_border_routers("", "", "");
    let summaries = ["10.1.1.0/24 10", "10.5.0.0/16 20"];
    let through_backbone = |n: &mut TestNet| {
        assert_eq!(n.route("10.5.0.0/16"), "Inter 20 via 10.1.1.2%eth1");
        assert_eq!(n.route("172.16.0.0/16"), "Ext2 17/1 via 10.1.1.2%eth1");
        assert!(has_border_bit(n, 0) && has_border_bit(n, 1));
        assert_eq!(n.own(1, LsaType::SUM_NET), summaries);
        assert_eq!(n.own(1, LsaType::SUM_RT), ["10.0.0.9 17"]);
    };
    through_backbone(&mut n);
    lose_link(&mut n, 0);
    assert_eq!(n.route("10.5.0.0/16"), "Inter 25 via 10.1.2.2%eth2");
    assert_eq!(n.route("172.16.0.0/16"), "Ext2 17/1 via 10.1.2.2%eth2");
    assert!(!has_border_bit(&n, 1));
    // It would attract traffic which goes through others now.
    assert_eq!(n.own(1, LsaType::SUM_NET), [""; 0]);
    assert_eq!(n.own(1, LsaType::SUM_RT), [""; 0]);

    // Back again
    let ifa = iface_of_area(&n, 0);
    n.with(|p, core| p.iface_chstate(core, ifa, Ptp));
    n.neighbor(ifa, r(2), "10.1.1.2", 0);
    n.converge();
    through_backbone(&mut n);
}

/// With two other areas, it is still a border router, so RFC 2328 does not allow anything but
/// summaries from the backbone. The same is true when a host is attached to the backbone.
#[test]
fn border_router_of_other_areas() {
    for (options, area0) in
        [("area 2 { interface \"eth3\" { type ptp; }; };", ""), ("", "stubnet 10.7.0.0/16;")]
    {
        let mut n = with_border_routers(options, area0, "");
        if !options.is_empty() {
            n.iface(3, Ptp);
        }
        lose_link(&mut n, 0);
        assert!(has_border_bit(&n, 1));
        assert_eq!(n.route("10.5.0.0/16"), "none");
        let own = if options.is_empty() { "10.7.0.0/16 10" } else { "10.1.3.0/24 10" };
        assert!(n.own(1, LsaType::SUM_NET).contains(&own.to_owned()), "{:?}", n.own(1, LsaType::SUM_NET));
    }
    // The old behaviour
    let mut n = with_border_routers("count inactive areas;", "", "");
    lose_link(&mut n, 0);
    assert!(has_border_bit(&n, 1));
    assert_eq!((n.route("10.5.0.0/16"), n.route("172.16.0.0/16")), ("none".into(), "none".into()));
}

/// A stub area or an NSSA gets a default route just from border routers.
#[test]
fn default_routes_without_backbone() {
    for (area1, ty) in [("stub;", LsaType::SUM_NET), ("nssa;", LsaType::NSSA)] {
        let mut n = with_border_routers("", "", area1);
        assert_eq!(n.route("172.16.0.0/16"), "Ext2 17/1 via 10.1.1.2%eth1");
        let default = n.own(1, ty).into_iter().filter(|l| l.starts_with("0.0.0.0/0")).count();
        assert_eq!(default, 1);
        // The other border router has one, too.
        match ty {
            LsaType::NSSA => {
                n.rt_lsa(1, r(3), OPT_RT_B | OPT_RT_E, &[ptp(r(1), "10.1.2.2", 10)]);
                n.nssa(1, r(3), ext1("0.0.0.0/0", 8))
            }
            _ => n.sum_net(1, r(3), "0.0.0.0/0", 8),
        };
        n.converge();
        assert_eq!(n.route("0.0.0.0/0"), "none");
        lose_link(&mut n, 0);
        assert_eq!(n.own(1, ty), [""; 0]);
        assert!(n.route("0.0.0.0/0").ends_with(" 18 via 10.1.2.2%eth2"), "{}", n.route("0.0.0.0/0"));
        // External LSAs from the backbone, whose boundary router would seem to be here
        n.rt_lsa(1, r(9), OPT_RT_E, &[ptp(r(3), "10.9.0.1", 1)]);
        n.rt_lsa(1, r(3), OPT_RT_B, &[ptp(r(1), "10.1.2.2", 10), ptp(r(9), "10.9.0.2", 1)]);
        n.converge();
        assert_eq!(n.route("172.16.0.0/16"), "none");
    }
}

/// Our OSPF exports these static routes.
fn exporting(version: u32, areas: &str, routes: &str) -> TestNet {
    let export = |ty| format!("{ty} {{ export all; }};");
    let mut n = match version {
        2 => TestNet::v2(&format!("{} {areas}", export("ipv4"))),
        _ => TestNet::v3(&format!("{} {areas}", export("ipv6"))),
    };
    set_routes(&mut n, version, areas, routes);
    n
}
fn set_routes(n: &mut TestNet, version: u32, areas: &str, routes: &str) {
    let ty = if version == 2 { "ipv4" } else { "ipv6" };
    let text = format!(
        "protocol static static1 {{ {ty}; {routes} }}
         protocol ospf v{version} o {{ {ty} {{ export all; }}; {areas} }}"
    );
    n.lab.commit(&text, bird_core::conf::Reconfig::Hard);
    n.lab.settle();
}

/// RFC 2328 12.4.1.1, option 1: the address of the other end of a point-to-point link is announced,
/// so others can use it as a forwarding address. One which nobody announces is not used.
#[test]
fn addresses_of_peers() {
    let area = |options: &str, more: &str| {
        format!(r#"area 0 {{ interface "eth1" {{ type ptp; cost 7; {options} }}; {more} }};"#)
    };
    let peer = "10.2.0.1 peer 10.2.0.2/32";
    let to_peer = "route 172.16.0.0/16 via 10.2.0.2;";
    for (options, more, links, lsa) in [
        ("", "", "Stub 10.2.0.2 7", "172.16.0.0/16 10000 E2 via 10.2.0.2"),
        ("ptp peer no;", "", "", "172.16.0.0/16 10000 E2"),
        ("ptp peer no; stub;", "", "Stub 10.2.0.2 7", "172.16.0.0/16 10000 E2 via 10.2.0.2"),
        // An interface of another type has addresses of routers only.
        ("type ptmp;", "", "", "172.16.0.0/16 10000 E2"),
        // It is hidden, or a part of something else.
        ("", "stubnet 10.2.0.0/24 { hidden; summary; };", "", "172.16.0.0/16 10000 E2"),
        (
            "",
            "stubnet 10.2.0.0/24 { summary; cost 3; };",
            "Stub 10.2.0.0 3",
            "172.16.0.0/16 10000 E2 via 10.2.0.2",
        ),
    ] {
        let mut n = exporting(2, &area(options, more), to_peer);
        n.iface_with(1, Ptp, &[peer]);
        n.converge();
        assert_eq!(n.own(0, LsaType::RT), [links], "{options} {more}");
        assert_eq!(n.own(0, LsaType::EXT), [lsa], "{options} {more}");
    }
    // The link has gone. As any other, the network is not announced then.
    let mut n = exporting(2, &area("", ""), to_peer);
    let ifa = n.iface_with(1, Ptp, &[peer]);
    n.converge();
    assert_eq!(n.route("10.2.0.2/32"), "Intra 7 dev eth1");
    n.with(|p, core| p.iface_sm(core, ifa, IfaceEvent::Loop));
    n.converge();
    assert_eq!(n.own(0, LsaType::RT), [""]);
    // The option can be changed without a restart.
    let mut n = exporting(2, &area("", ""), to_peer);
    n.iface_with(1, Ptp, &[peer]);
    n.converge();
    set_routes(&mut n, 2, &area("ptp peer no;", ""), to_peer);
    n.converge();
    assert_eq!(
        (n.own(0, LsaType::RT), n.own(0, LsaType::EXT)),
        (vec!["".into()], vec!["172.16.0.0/16 10000 E2".into()])
    );
}

/// The same in OSPFv3 (RFC 5340 4.4.3.9), where the prefix is not an address of this router. A
/// gateway outside of all networks is not known to others.
#[test]
fn addresses_of_peers_in_ospf3() {
    let routes = "route 2001:db8:f1::/48 via 2001:db8::2; route 2001:db8:f2::/48 via 2001:db8:1::9;
                  route 2001:db8:f3::/48 via 2001:db8:77::9%eth1 onlink;";
    let addrs = ["fe80::1/64", "2001:db8:1::1/64", "2001:db8::1 peer 2001:db8::2/128"];
    let ext = |n: &TestNet| n.own(0, LsaType::EXT);
    for (options, prefixes, via) in [
        ("", "2001:db8:1::/64 7, 2001:db8::2/128 7", " via 2001:db8::2"),
        ("ptp peer no;", "2001:db8:1::/64 7", ""),
    ] {
        let area = format!(r#"area 0 {{ interface "eth1" {{ type ptp; cost 7; {options} }}; }};"#);
        let mut n = exporting(3, &area, routes);
        n.iface_with(1, Ptp, &addrs);
        n.converge();
        assert_eq!(n.own(0, LsaType::PREFIX), [prefixes]);
        let expected = [
            format!("2001:db8:f1::/48 10000 E2{via}"),
            "2001:db8:f2::/48 10000 E2 via 2001:db8:1::9".into(),
            "2001:db8:f3::/48 10000 E2".into(),
        ];
        assert_eq!(ext(&n), expected);
        let key = LsaKey { domain: 0, ty: LsaType::PREFIX, id: 0, rt: r(1) };
        let list = PrefixLsa::parse(n.find(key).unwrap().body(), NetType::Ip6).prefixes;
        assert!(list.into_iter().all(|p| p.opts & OPT_PX_LA == 0));
    }
}

/// RFC 3101 2.3, 2.4: the P-bit says whether a route may leave the NSSA, which is up to the export
/// filter. Without it, the forwarding address is not necessary.
#[test]
fn propagation_from_nssa() {
    let area = r#"area 1 { nssa; interface "eth*" { type ptp; }; };"#;
    let routes = "route 172.16.0.0/16 blackhole;
         route 172.17.0.0/16 blackhole { ospf_propagate = false; };
         route 172.18.0.0/16 blackhole { ospf_propagate = true; };
         route 172.19.0.0/16 via 10.1.1.9 { ospf_propagate = false; };";
    let mut n = exporting(2, area, routes);
    // There is no address yet.
    let local = "172.17.0.0/16 10000 E2";
    assert_eq!(n.own(1, LsaType::NSSA), [local]);
    n.iface(1, Ptp);
    n.converge();
    let lsas = [
        "172.16.0.0/16 10000 E2 via 10.1.1.1 P",
        local,
        "172.18.0.0/16 10000 E2 via 10.1.1.1 P",
        "172.19.0.0/16 10000 E2 via 10.1.1.9",
    ];
    assert_eq!(n.own(1, LsaType::NSSA), lsas);
    let bits = "2001:db8:f0::/48";
    let route = |v| format!("route {bits} blackhole {{ ospf_propagate = {v}; }};");
    let mut n = exporting(3, area, &route(false));
    n.iface(1, Ptp);
    n.converge();
    assert_eq!(n.own(1, LsaType::NSSA), [format!("{bits} 10000 E2")]);
    set_routes(&mut n, 3, area, &route(true));
    n.converge();
    assert_eq!(n.own(1, LsaType::NSSA), [format!("{bits} 10000 E2 via 2001:db8:1::1 P")]);
}

/// RFC 3101 2.4: a border router which originates an external LSA with a forwarding address in an
/// NSSA announces the route there, too. The P-bit is clear, so nobody translates it.
#[test]
fn external_routes_of_border_routers() {
    let areas = |area1: &str| {
        format!(
            r#"area 0 {{ interface "eth1" {{ type ptp; }}; }};
               area 1 {{ {area1} interface "eth2" {{ type ptp; }}; }};
               area 2 {{ nssa; interface "eth3" {{ type ptp; }}; }};"#
        )
    };
    let routes = "route 172.16.0.0/16 via 10.1.1.9; route 172.17.0.0/16 blackhole;
         route 172.18.0.0/16 via 10.1.2.9 { ospf_metric1 = 5; ospf_tag = 3; };
         route 172.19.0.0/16 via 10.1.3.9 { ospf_propagate = true; };";
    let external = [
        "172.16.0.0/16 10000 E2 via 10.1.1.9",
        "172.17.0.0/16 10000 E2",
        "172.18.0.0/16 5 via 10.1.2.9 tag 3",
        "172.19.0.0/16 10000 E2 via 10.1.3.9",
    ];
    let default = "0.0.0.0/0 1000";
    let mut n = exporting(2, &areas("nssa;"), routes);
    (1..=3).for_each(|i| _ = n.iface(i, Ptp));
    n.converge();
    assert_eq!(n.own(0, LsaType::EXT), external);
    assert_eq!(n.own(1, LsaType::NSSA), [default, external[2]]);
    assert_eq!(n.own(2, LsaType::NSSA), [default, external[3]]);

    // The next hop moves to another area.
    let moved = routes.replace("10.1.2.9", "10.1.3.8");
    set_routes(&mut n, 2, &areas("nssa;"), &moved);
    n.converge();
    let changed = "172.18.0.0/16 5 via 10.1.3.8 tag 3";
    assert_eq!(n.own(1, LsaType::NSSA), [default]);
    assert_eq!(n.own(2, LsaType::NSSA), [default, changed, external[3]]);
    // The type of the area changes and returns, and the option gives the old behaviour.
    for (area1, expected) in [
        ("", vec![]),
        ("nssa;", vec![default, external[2]]),
        ("nssa; import external no;", vec![default]),
        ("nssa; import external;", vec![default, external[2]]),
    ] {
        set_routes(&mut n, 2, &areas(area1), routes);
        n.iface(2, Ptp);
        n.converge();
        assert_eq!(n.own(1, LsaType::NSSA), expected);
        assert_eq!(n.own(0, LsaType::EXT), external);
    }
    // The route is withdrawn.
    set_routes(&mut n, 2, &areas("nssa;"), "");
    n.converge();
    for (area, ty, expected) in
        [(0, LsaType::EXT, vec![]), (1, LsaType::NSSA, vec![default]), (2, LsaType::NSSA, vec![default])]
    {
        assert_eq!(n.own(area, ty), expected);
    }
    // An exported default route does not replace that of the border router.
    let through = "0.0.0.0/0 10000 E2 via 10.1.2.9";
    for (area1, inside, outside) in
        [("nssa;", default, "0.0.0.0/0 10000 E2"), ("nssa; default nssa no;", through, through)]
    {
        set_routes(&mut n, 2, &areas(area1), "route 0.0.0.0/0 via 10.1.2.9;");
        n.converge();
        assert_eq!(n.own(1, LsaType::NSSA), [inside]);
        assert_eq!(n.own(0, LsaType::EXT), [outside]);
    }
}

/// Routers of a stub area do not know external LSAs. A border router would send packets to a
/// forwarding address there through routers which return them, so it is not used.
#[test]
fn forwarding_addresses_in_stub_areas() {
    for (area1, via) in [
        ("stub;", ""),
        ("stub; summary;", ""),
        ("nssa;", " via 10.1.2.9"),
        ("nssa; import external no;", " via 10.1.2.9"),
        ("", " via 10.1.2.9"),
    ] {
        let areas = format!(
            r#"area 0 {{ interface "eth1" {{ type ptp; }}; }}; area 1 {{ {area1} interface "eth2" {{ type ptp; }}; }};"#
        );
        let mut n = exporting(2, &areas, "route 172.16.0.0/16 via 10.1.2.9;");
        (1..=2).for_each(|i| _ = n.iface(i, Ptp));
        n.converge();
        assert_eq!(n.own(0, LsaType::EXT), [format!("172.16.0.0/16 10000 E2{via}")], "{area1}");
    }
    // RFC 3101 2.5 (3): the same for an LSA of somebody else
    for (area1, expected) in [("stub;", "none"), ("nssa;", "none"), ("", "Ext2 11/5 via 10.1.2.2%eth2")] {
        let mut n = border_router("", "", area1);
        n.rt_lsa(0, r(2), OPT_RT_E | OPT_RT_B, &[ptp(r(1), "10.1.1.2", 10)]);
        n.rt_lsa(1, r(3), 0, &[ptp(r(1), "10.1.2.2", 10), stub("10.30.0.0/24", 1)]);
        n.ext(r(2), ExtLsa { fwaddr: ip("10.30.0.9"), ..ext2("172.16.0.0/16", 5) });
        n.converge();
        assert_eq!(n.route("172.16.0.0/16"), expected, "{area1}");
    }
}

/// RFC 3101 2.5 (3): a border router may use a default route of a router in the NSSA when it has the
/// P-bit. It does so only when others in the NSSA prefer it to those of border routers, too,
/// otherwise they would return packets.
#[test]
fn default_routes_from_inside_of_nssa() {
    let inside =
        |metric, propagate| ExtLsa { fwaddr: ip("10.30.0.3"), propagate, ..ext2("0.0.0.0/0", metric) };
    let through = "via 10.1.2.2%eth2";
    for (area1, metric, other, expected) in [
        // Ours is of type 1.
        ("nssa;", 5, None, "none".to_owned()),
        ("nssa; default nssa no;", 5, None, format!("Ext2 11/5 {through}")),
        ("nssa; default cost2 6;", 5, None, format!("Ext2 11/5 {through}")),
        ("nssa; default cost2 5;", 5, None, "none".into()),
        // Another border router
        ("nssa; default cost2 9;", 5, Some(4), "none".into()),
        ("nssa; default cost2 9;", 5, Some(6), format!("Ext2 11/5 {through}")),
        ("nssa; summary no;", 5, None, "none".into()),
    ] {
        let mut n = border_router("", "", area1);
        n.rt_lsa(0, r(2), 0, &[ptp(r(1), "10.1.1.2", 10)]);
        let links = [ptp(r(1), "10.1.2.2", 10), stub("10.30.0.0/24", 1), ptp(r(4), "10.9.0.3", 1)];
        n.rt_lsa(1, r(3), OPT_RT_E, &links);
        n.rt_lsa(1, r(4), OPT_RT_E | OPT_RT_B, &[ptp(r(3), "10.9.0.4", 1)]);
        n.nssa(1, r(3), inside(metric, true));
        if let Some(metric) = other {
            n.nssa(1, r(4), ext2("0.0.0.0/0", metric));
        }
        n.converge();
        assert_eq!(n.route("0.0.0.0/0"), expected, "{area1} {other:?}");
        let translated: &[&str] = if expected == "none" { &[] } else { &["0.0.0.0/0 5 E2 via 10.30.0.3"] };
        assert_eq!(n.own(0, LsaType::EXT), translated, "{area1} {other:?}");
        // Without the P-bit, it is never used by a border router, but by an internal one.
        n.nssa(1, r(3), inside(metric, false));
        n.converge();
        assert_eq!(n.route("0.0.0.0/0"), "none", "{area1}");
        lose_link(&mut n, 0);
        let is_best = other.is_none_or(|other| other > metric);
        let best = if is_best { format!("Ext2 11/5 {through}") } else { format!("Ext2 11/4 {through}") };
        assert_eq!(n.route("0.0.0.0/0"), best, "{area1}");
    }
}

/// We are a border router of the NSSA 1, where the router 3 has these external networks (with
/// metrics of type 2) and a forwarding address 11 away.
fn translator(area1: &str, networks: &[(&str, u32)]) -> TestNet {
    let mut n = border_router("", "", &format!("nssa; {area1}"));
    let links = [ptp(r(1), "10.1.2.2", 10), stub("10.30.0.0/24", 1)];
    n.rt_lsa(1, r(3), OPT_RT_E, &links);
    for (net, metric) in networks {
        n.nssa(1, r(3), ExtLsa { fwaddr: ip("10.30.0.3"), propagate: true, tag: 1, ..ext2(net, *metric) });
    }
    n.converge();
    n
}

/// RFC 3101 3.2 (3): a range is not used when there is only the same network in it.
#[test]
fn translation_of_a_network_equal_to_a_range() {
    let range = |options: &str| format!("external {{ 172.16.0.0/16 {options}; }};");
    let equal = ("172.16.0.0/16", 5);
    let inside = ("172.16.3.0/24", 4);
    let translated = "172.16.0.0/16 5 E2 via 10.30.0.3 tag 1";
    for (area1, networks, expected) in [
        (range("tag 8"), vec![equal], vec![translated]),
        (range("tag 8"), vec![equal, inside], vec!["172.16.0.0/16 6 E2 tag 8"]),
        (range("tag 8"), vec![inside], vec!["172.16.0.0/16 5 E2 tag 8"]),
        (range("hidden"), vec![equal], vec![]),
        // The best match of a network is what matters.
        (
            "external { 172.16.0.0/16 tag 8; 172.16.3.0/24 tag 9; };".into(),
            vec![equal, inside],
            vec![translated, "172.16.3.0/24 4 E2 via 10.30.0.3 tag 1"],
        ),
        // The old behaviour
        (
            format!("{} aggregate equal networks;", range("tag 8")),
            vec![equal],
            vec!["172.16.0.0/16 6 E2 tag 8"],
        ),
    ] {
        let n = translator(&area1, &networks);
        assert_eq!(n.own(0, LsaType::EXT), expected, "{area1} {networks:?}");
    }
    // Networks come and go.
    let mut n = translator(&range("tag 8"), &[equal]);
    let id = n.nssa(1, r(3), ExtLsa { fwaddr: ip("10.30.0.3"), propagate: true, ..ext1("172.16.9.0/24", 3) });
    n.converge();
    assert_eq!(n.own(0, LsaType::EXT), ["172.16.0.0/16 6 E2 tag 8"]);
    n.withdraw(id);
    n.converge();
    assert_eq!(n.own(0, LsaType::EXT), [translated]);
}

/// Unused addresses of an announced range are unreachable here, otherwise packets to them would
/// return by a default route or from another router which announces the same range.
#[test]
fn discard_routes_of_external_ranges() {
    let discard = "Ext2 16777215/16777215 unreachable";
    let inside = ("172.16.3.0/24", 4);
    for (options, networks, expected) in [
        ("external { 172.16.0.0/16; };", vec![inside], discard),
        // The range is not announced, or not used.
        ("external { 172.16.0.0/16 hidden; };", vec![inside], "Ext2 17/9 via 10.1.1.2%eth1"),
        ("external { 172.16.0.0/16; };", vec![], "Ext2 17/9 via 10.1.1.2%eth1"),
        ("external { 172.16.0.0/16; };", vec![("172.16.0.0/16", 5)], "Ext2 11/5 via 10.1.2.2%eth2"),
        // The same network is there, too.
        ("external { 172.16.0.0/16; };", vec![("172.16.0.0/16", 5), inside], "Ext2 11/5 via 10.1.2.2%eth2"),
    ] {
        let mut n = translator(options, &networks);
        // An equal range of another translator
        n.rt_lsa(0, r(2), 0, &[ptp(r(1), "10.1.1.2", 10), ptp(r(0), "10.8.0.2", 7)]);
        n.rt_lsa(0, r(0), OPT_RT_B | OPT_RT_E, &[ptp(r(2), "10.8.0.5", 1)]);
        n.ext(r(0), ext2("172.16.0.0/16", 9));
        n.converge();
        assert_eq!(n.route("172.16.0.0/16"), expected, "{options} {networks:?}");
    }
    let mut n = translator("external { 172.16.0.0/16; };", &[inside]);
    n.reconfigure(&border_config("discard routes no;", "", "nssa; external { 172.16.0.0/16; };"));
    n.converge();
    assert_eq!(n.route("172.16.0.0/16"), "none");
    assert_eq!(n.own(0, LsaType::EXT), ["172.16.0.0/16 5 E2"]);
}

/// A range waits for the end of an exported route to the same network.
#[test]
fn range_after_an_exported_route() {
    let areas = r#"area 0 { interface "eth1" { type ptp; }; };
        area 1 { nssa; external { 172.16.0.0/16; }; interface "eth2" { type ptp; }; };"#;
    let mut n = exporting(2, areas, "route 172.16.0.0/16 blackhole;");
    for i in [1, 2] {
        let eth = n.iface(i, Ptp);
        n.neighbor(eth, r(i + 1), &format!("10.1.{i}.2"), 0);
    }
    n.rt_lsa(1, r(3), OPT_RT_E, &[ptp(r(1), "10.1.2.2", 10), stub("10.30.0.0/24", 1)]);
    n.nssa(1, r(3), ExtLsa { fwaddr: ip("10.30.0.3"), propagate: true, ..ext2("172.16.3.0/24", 4) });
    n.converge();
    assert_eq!(n.own(0, LsaType::EXT), ["172.16.0.0/16 10000 E2"]);
    // Another protocol withdraws it.
    n.with(|p, core| p.ospf_rt_notify(core, &net("172.16.0.0/16"), None));
    n.converge();
    assert_eq!(n.own(0, LsaType::EXT), ["172.16.0.0/16 5 E2"]);
}

/// RFC 3101 3.2 (1): LSAs which cannot be translated have no influence on a range.
#[test]
fn ranges_of_translatable_networks() {
    let mut n = translator("external { 172.16.0.0/16; };", &[("172.16.3.0/24", 4)]);
    n.nssa(1, r(3), ExtLsa { propagate: true, ..ext2("172.16.4.0/24", 90) });
    n.nssa(1, r(3), ExtLsa { fwaddr: ip("10.30.0.3"), ..ext2("172.16.5.0/24", 91) });
    n.converge();
    assert_eq!(n.own(0, LsaType::EXT), ["172.16.0.0/16 5 E2"]);
}

/// RFC 3101 3.2 (2): of translators, just that with the highest router ID originates equal LSAs.
/// Others take over when it is not reachable.
#[test]
fn equal_translations() {
    let networks = [("172.16.0.0/16", 5), ("172.17.0.0/16", 5), ("172.18.0.0/16", 5)];
    let all = [
        "172.16.0.0/16 5 E2 via 10.30.0.3 tag 1",
        "172.17.0.0/16 5 E2 via 10.30.0.3 tag 1",
        "172.18.0.0/16 5 E2 via 10.30.0.3 tag 1",
    ];
    let mut n = translator("translator;", &networks);
    assert_eq!(n.own(0, LsaType::EXT), all);
    let fwaddr = ip("10.30.0.3");
    // Another router has equal LSAs for the first one, but not for others.
    let connect = |n: &mut TestNet, rid, flags| {
        n.rt_lsa(0, r(2), 0, &[ptp(r(1), "10.1.1.2", 10), ptp(rid, "10.8.0.2", 1)]);
        n.rt_lsa(0, rid, flags, &[ptp(r(2), "10.8.0.5", 1)]);
        let links = [ptp(r(1), "10.1.2.2", 10), stub("10.30.0.0/24", 1), ptp(rid, "10.9.0.3", 1)];
        n.rt_lsa(1, r(3), OPT_RT_E, &links);
        n.rt_lsa(1, rid, OPT_RT_B | OPT_RT_E, &[ptp(r(3), "10.9.0.5", 1)]);
        for ext in [
            ExtLsa { fwaddr, ..ext2("172.16.0.0/16", 5) },
            ExtLsa { fwaddr, ..ext2("172.17.0.0/16", 6) },
            ext2("172.18.0.0/16", 5),
        ] {
            n.ext(rid, ext);
        }
        n.converge();
    };
    connect(&mut n, r(5), OPT_RT_B | OPT_RT_E);
    assert_eq!(n.own(0, LsaType::EXT), all[1..]);
    // It does not lead to the rest of the network any more.
    n.rt_lsa(0, r(5), OPT_RT_B | OPT_RT_E, &[]);
    n.converge();
    assert_eq!(n.own(0, LsaType::EXT), all);

    // Our ID is higher.
    let mut n = translator("translator;", &networks);
    connect(&mut n, r(0), OPT_RT_B | OPT_RT_E);
    assert_eq!(n.own(0, LsaType::EXT), all);
}
