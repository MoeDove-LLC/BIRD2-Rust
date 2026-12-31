//! Calculation of routes from synthetic databases.

use crate::body::*;
use crate::iface::IfaceState::*;
use crate::lsa::LsaType;
use crate::lsdb::LsaKey;
use crate::rt::OSPF_METRIC1;
use crate::testnet::*;
use crate::*;
use std::collections::{BTreeMap, BTreeSet};

/// We (10.0.0.1) are connected to the router 2 by a point-to-point link on eth1
/// with the cost 10.
fn with_neighbor(items: &str) -> TestNet {
    let mut n = TestNet::v2(items);
    let eth1 = n.iface(1, Ptp);
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    n
}
const PTP: &str = r#"interface "*" { type ptp; }; "#;

/// A full policy reload waits for SPF. Both stubs stay in the same
/// router-LSA while the import limit and the eligible networks change.
#[test]
fn limited_reload() {
    let config = |limit, filter: &str| {
        format!(
            "ipv4 {{ import limit {limit} action disable; import where {filter}; }};
             area 0 {{ {PTP} }};"
        )
    };
    let both = "net ~ 10.2.0.0/15";
    let mut n = with_neighbor(&config(2, both));
    n.rt_lsa(0, r(2), 0, &[ptp(r(1), "10.1.1.2", 10), stub("10.2.0.0/16", 5), stub("10.3.0.0/16", 5)]);
    n.converge();
    assert_eq!(n.routes().len(), 2);
    for net in ["10.2.0.0/16", "10.3.0.0/16", "10.2.0.0/16"] {
        n.reconfigure(&config(1, &format!("net = {net}")));
        n.lab.advance(Btime::secs(1));
        assert_eq!(n.routes(), [format!("{net} Intra 15 via 10.1.1.2%eth1")]);
    }
    n.reconfigure(&config(2, both));
    n.lab.advance(Btime::secs(1));
    assert_eq!(n.routes().len(), 2);
    // A changed filter can also leave both routes eligible.
    n.reconfigure(&config(1, "net.len = 16"));
    n.lab.advance(Btime::secs(1));
    assert_eq!(n.lab.state("o"), "down");
}

#[test]
fn intra_area_routes() {
    let mut n = with_neighbor(&format!("area 0 {{ {PTP} }};"));
    n.rt_lsa(
        0,
        r(2),
        0,
        &[
            ptp(r(1), "10.1.1.2", 10),
            stub("10.1.1.0/24", 10),
            stub("10.2.0.0/16", 5),
            ptp(r(3), "10.9.0.2", 7),
        ],
    );
    n.rt_lsa(0, r(3), 0, &[ptp(r(2), "10.9.0.3", 9), stub("10.3.0.0/16", 1)]);
    // This one says that it is connected to the router 3, but it is not true.
    n.rt_lsa(0, r(4), 0, &[ptp(r(3), "10.9.1.4", 1), stub("10.4.0.0/16", 1)]);
    n.converge();
    assert_eq!(
        n.routes(),
        [
            "10.1.1.0/24 Intra 10 dev eth1",
            "10.2.0.0/16 Intra 15 via 10.1.1.2%eth1",
            "10.3.0.0/16 Intra 18 via 10.1.1.2%eth1",
        ]
    );
    // The link back is announced now.
    let links = [ptp(r(2), "10.9.0.3", 9), ptp(r(4), "10.9.1.3", 100), stub("10.3.0.0/16", 1)];
    n.rt_lsa(0, r(3), 0, &links);
    n.tick();
    assert_eq!(n.route("10.4.0.0/16"), "Intra 118 via 10.1.1.2%eth1");
}

/// A link to a router needs one in the opposite direction. A network with the address which
/// is the ID of the other router is not that.
#[test]
fn links_in_one_direction() {
    let mut n = with_neighbor(&format!("area 0 {{ {PTP} }};"));
    n.rt_lsa(0, r(2), 0, &[ptp(r(1), "10.1.1.2", 10), ptp(r(3), "10.9.0.1", 1)]);
    let networks = [stub("10.0.0.2/32", 1), stub("10.3.0.0/16", 1)];
    n.rt_lsa(0, r(3), 0, &networks);
    n.converge();
    assert_eq!(n.route("10.3.0.0/16"), "none");
    n.rt_lsa(0, r(3), 0, &[&networks[..], &[ptp(r(2), "10.9.0.2", 7)]].concat());
    n.tick();
    assert_eq!(n.route("10.3.0.0/16"), "Intra 12 via 10.1.1.2%eth1");
}

#[test]
fn unreachable_metrics() {
    let mut n = with_neighbor(&format!("area 0 {{ {PTP} }};"));
    // A chain of routers with the highest metric of a link. The sum of metrics to the
    // last one is just below the infinity, or equal to it.
    let is_last_reachable = |n: &mut TestNet, metric| {
        for i in 2..=259 {
            let next = if i == 258 { metric } else { 0xffff };
            let own = stub(&format!("10.{}.{}.0/24", 100 + i / 256, i % 256), 0);
            n.rt_lsa(0, r(i), 0, &[ptp(r(i - 1), "10.1.1.2", 1), own, ptp(r(i + 1), "10.1.1.2", next)]);
        }
        n.converge();
        assert_eq!(n.route("10.100.3.0/24"), "Intra 65545 via 10.1.1.2%eth1");
        assert_eq!(n.route("10.101.2.0/24"), format!("Intra {} via 10.1.1.2%eth1", 10 + 256 * 0xffff));
        n.route("10.101.3.0/24") != "none"
    };
    assert!(is_last_reachable(&mut n, 244));
    assert!(!is_last_reachable(&mut n, 245));
}

/// Two parallel paths with the same cost through routers 2 and 3 to the router 4.
fn with_two_paths(options: &str) -> TestNet {
    let mut n = TestNet::v2(&format!(
        r#"{options} area 0 {{ interface "eth1" {{ type ptp; ecmp weight 3; }}; {PTP} }};"#
    ));
    for i in [1, 2] {
        let eth = n.iface(i, Ptp);
        n.neighbor(eth, r(i + 1), &format!("10.1.{i}.2"), 0);
        let addr = format!("10.1.{i}.2");
        n.rt_lsa(0, r(i + 1), 0, &[ptp(r(1), &addr, 10), ptp(r(4), "10.9.0.1", 10)]);
    }
    n.rt_lsa(0, r(4), 0, &[ptp(r(2), "10.9.0.2", 10), ptp(r(3), "10.9.0.3", 10), stub("10.4.0.0/16", 0)]);
    n.converge();
    n
}

#[test]
fn more_next_hops() {
    let mut n = with_two_paths("");
    assert_eq!(n.route("10.4.0.0/16"), "Intra 20 via 10.1.1.2%eth1*3 via 10.1.2.2%eth2");
    let mut n = with_two_paths("ecmp yes limit 256;");
    assert_eq!(n.route("10.4.0.0/16"), "Intra 20 via 10.1.1.2%eth1*3 via 10.1.2.2%eth2");
    let mut n = with_two_paths("ecmp yes limit 1;");
    assert_eq!(n.route("10.4.0.0/16"), "Intra 20 via 10.1.1.2%eth1*3");
    let mut n = with_two_paths("ecmp no;");
    assert_eq!(n.route("10.4.0.0/16").matches("via").count(), 1);
}

#[test]
fn broadcast_networks() {
    let mut n = TestNet::v2("area 0 { interface \"*\" { type broadcast; }; };");
    let eth1 = n.iface(1, DrOther);
    n.with(|p, _| {
        p.ifaces[eth1].drip = ip("10.1.1.2");
        p.ifaces[eth1].drid = r(2);
    });
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    n.net_lsa(0, r(2), "10.1.1.2/24", &[r(1), r(2), r(3), r(4)]);
    let link = |own| transit("10.1.1.2", own, 10);
    n.rt_lsa(0, r(2), 0, &[link("10.1.1.2")]);
    n.rt_lsa(0, r(3), 0, &[link("10.1.1.3"), stub("10.3.0.0/16", 1), ptp(r(5), "10.9.0.3", 5)]);
    n.rt_lsa(0, r(4), 0, &[link("10.1.1.4"), stub("10.3.0.0/16", 1), ptp(r(5), "10.9.1.4", 5)]);
    // Router 6 is listed in no network-LSA, so it is not there.
    n.rt_lsa(0, r(6), 0, &[link("10.1.1.6"), stub("10.6.0.0/16", 1)]);
    n.rt_lsa(0, r(5), 0, &[ptp(r(3), "10.9.0.5", 5), ptp(r(4), "10.9.1.5", 5), stub("10.5.0.0/16", 0)]);
    n.converge();
    assert_eq!(
        n.routes(),
        [
            "10.1.1.0/24 Intra 10 dev eth1",
            "10.3.0.0/16 Intra 11 via 10.1.1.3%eth1 via 10.1.1.4%eth1",
            "10.5.0.0/16 Intra 15 via 10.1.1.3%eth1 via 10.1.1.4%eth1",
        ]
    );
}

#[test]
fn router_connected_twice_to_a_network() {
    // Router 3 has two addresses in the network; both of them are next hops.
    let mut n = TestNet::v2("area 0 { interface \"*\" { type broadcast; }; };");
    let eth1 = n.iface(1, DrOther);
    n.with(|p, _| {
        p.ifaces[eth1].drip = ip("10.1.1.2");
        p.ifaces[eth1].drid = r(2);
    });
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    n.net_lsa(0, r(2), "10.1.1.2/24", &[r(1), r(2), r(3)]);
    n.rt_lsa(0, r(2), 0, &[transit("10.1.1.2", "10.1.1.2", 10)]);
    let links =
        [transit("10.1.1.2", "10.1.1.3", 10), transit("10.1.1.2", "10.1.1.4", 10), stub("10.3.0.0/16", 1)];
    n.rt_lsa(0, r(3), 0, &links);
    n.converge();
    assert_eq!(n.route("10.3.0.0/16"), "Intra 11 via 10.1.1.3%eth1 via 10.1.1.4%eth1");
}

/// Next hops which are not in any network of the interface are left out; other
/// ones stay in use.
#[test]
fn unusable_next_hop() {
    let mut n = with_two_paths("");
    n.lab.log();
    let addr = n.with(|p, _| {
        // The address of the router 2 changed without our knowledge.
        let id = p.lsdb.find_rt(0, r(2)).unwrap();
        (id, p.lsdb[id].body.clone())
    });
    assert!(!addr.1.is_empty());
    let links = [ptp(r(1), "10.77.0.2", 10), ptp(r(4), "10.9.0.1", 10)];
    // Networks with nothing but the wrong next hop
    let stubs = [stub("10.21.0.0/16", 1), stub("10.22.0.0/16", 1), stub("10.23.0.0/16", 1)];
    n.rt_lsa(0, r(2), 0, &[&links[..], &stubs].concat());
    n.with(|p, _| {
        let id = p.neighbors.iter().find(|(_, x)| x.rid == r(2)).map(|(id, _)| id).unwrap();
        p.neighbors[id].ip = ip("10.77.0.2");
    });
    n.tick();
    assert_eq!(n.route("10.4.0.0/16"), "Intra 20 via 10.1.2.2%eth2");
    assert!(["10.21.0.0/16", "10.22.0.0/16", "10.23.0.0/16"].iter().all(|net| n.route(net) == "none"));
    let log = n.lab.log();
    assert!(log.iter().any(|l| l.contains("Invalid next hop")), "{log:#?}");
}

// Areas

fn with_two_areas(area0: &str, area1: &str) -> TestNet {
    let mut n = TestNet::v2(&format!(
        r#"area 0 {{ {area0} interface "eth1" {{ type ptp; }}; }};
           area 1 {{ {area1} interface "eth2" {{ type ptp; }}; }};"#
    ));
    for i in [1, 2] {
        let eth = n.iface(i, Ptp);
        n.neighbor(eth, r(i + 1), &format!("10.1.{i}.2"), 0);
    }
    n.rt_lsa(0, r(2), 0, &[ptp(r(1), "10.1.1.2", 10), stub("10.20.0.0/24", 1), stub("10.20.1.0/24", 9)]);
    n.rt_lsa(1, r(3), 0, &[ptp(r(1), "10.1.2.2", 10), stub("10.30.0.0/24", 1), stub("10.30.1.0/24", 9)]);
    n
}

#[test]
fn summaries_of_a_border_router() {
    let mut n = with_two_areas("", "networks { 10.30.0.0/16; 10.1.2.0/24 hidden; };");
    n.converge();
    // An internal route and aggregates of the area 1 in the backbone
    assert_eq!(n.own(0, LsaType::SUM_NET), ["10.30.0.0/16 19"]);
    assert_eq!(n.own(1, LsaType::SUM_NET), ["10.1.1.0/24 10", "10.20.0.0/24 11", "10.20.1.0/24 19"]);
    // There is no route to the aggregate, so packets to the rest of it are dropped.
    assert_eq!(n.route("10.30.0.0/16"), DISCARD);
    assert_eq!(n.route("10.30.1.0/24"), "Intra 19 via 10.1.2.2%eth2");

    // It is removed with the last network inside.
    n.rt_lsa(1, r(3), 0, &[ptp(r(1), "10.1.2.2", 10)]);
    n.converge();
    assert_eq!(n.own(0, LsaType::SUM_NET), [""; 0]);
}

#[test]
fn stub_area_gets_a_default_route() {
    let mut n = with_two_areas("", "stub; default cost 55;");
    n.converge();
    assert_eq!(n.own(1, LsaType::SUM_NET), ["0.0.0.0/0 55"]);
    assert_eq!(n.route("0.0.0.0/0"), "none");
    let mut n = with_two_areas("", "stub; summary; default cost 55;");
    n.converge();
    let expected = ["0.0.0.0/0 55", "10.1.1.0/24 10", "10.20.0.0/24 11", "10.20.1.0/24 19"];
    assert_eq!(n.own(1, LsaType::SUM_NET), expected);
}

const DISCARD: &str = "Inter 16777215 unreachable";

/// Advertise each detail in its most specific group, but protect every
/// enclosing range while a usable detail remains in the area.
#[test]
fn nested_area_ranges() {
    let outer = "10.30.0.0/16";
    let inner = "10.30.0.0/20";
    let link = ptp(r(1), "10.1.2.2", 10);
    let detail = stub("10.30.1.0/24", 9);
    for visibility in ["", " hidden"] {
        let area = format!("networks {{ {outer}; {inner}{visibility}; 10.1.2.0/24 hidden; }};");
        let mut n = with_two_areas("", &area);
        n.rt_lsa(0, r(2), OPT_RT_B, &[ptp(r(1), "10.1.1.2", 10)]);
        n.sum_net(0, r(2), outer, 1);
        n.rt_lsa(1, r(3), 0, &[link, detail, stub("10.30.32.0/24", 3)]);
        n.converge();
        let mut summaries = vec!["10.30.0.0/16 13"];
        if visibility.is_empty() {
            summaries.push("10.30.0.0/20 19");
        }
        assert_eq!(n.own(0, LsaType::SUM_NET), summaries);
        n.rt_lsa(1, r(3), 0, &[link, detail]);
        n.converge();
        assert_eq!(n.own(0, LsaType::SUM_NET), summaries[1..]);
        assert_eq!(n.route("10.30.1.0/24"), "Intra 19 via 10.1.2.2%eth2");
        assert_eq!(n.route(inner), DISCARD);
        assert_eq!(n.route(outer), DISCARD);
        n.rt_lsa(1, r(3), 0, &[link]);
        n.converge();
        assert_eq!(n.route(inner), "none");
        assert_eq!(n.route(outer), "Inter 11 via 10.1.1.2%eth1");

        // Losing the backbone stops summary origination, not local protection.
        n.rt_lsa(1, r(3), 0, &[link, detail]);
        n.converge();
        n.lab.iface_delete("eth1");
        n.converge();
        assert!(n.own(0, LsaType::SUM_NET).is_empty());
        assert_eq!(n.route(inner), DISCARD);
        assert_eq!(n.route(outer), DISCARD);
    }
}

#[test]
fn range_in_two_areas() {
    let range = "networks { 10.30.0.0/16; };";
    let mut n = with_two_areas(range, range);
    n.converge();
    assert_eq!(n.own(0, LsaType::SUM_NET), ["10.1.2.0/24 10", "10.30.0.0/16 19"]);
    let prefix = "10.30.0.0/16";
    let link = ptp(r(1), "10.1.1.2", 10);
    n.rt_lsa(0, r(2), 0, &[link, stub(prefix, 5)]);
    n.converge();
    assert_eq!(n.route(prefix), "Intra 15 via 10.1.1.2%eth1");
    n.rt_lsa(0, r(2), 0, &[link, stub("10.30.8.0/24", 5)]);
    n.converge();
    assert_eq!(n.route(prefix), DISCARD);
    n.rt_lsa(1, r(3), 0, &[ptp(r(1), "10.1.2.2", 10)]);
    n.converge();
    assert_eq!(n.route(prefix), DISCARD);
    n.rt_lsa(0, r(2), 0, &[link]);
    n.converge();
    assert_eq!(n.route(prefix), "none");
}

/// The configured stubnet can contribute to a summary, but neither it nor
/// a path with an unusable next hop may attract traffic to a discard.
#[test]
fn ranges_without_forwarding_paths() {
    let mut n =
        with_two_areas("", "stubnet 10.40.1.0/24 { cost 6; }; networks { 10.30.0.0/16; 10.40.0.0/16; };");
    n.converge();
    assert_eq!(n.own(0, LsaType::SUM_NET), ["10.1.2.0/24 10", "10.30.0.0/16 19", "10.40.0.0/16 6"]);
    assert_eq!(n.route("10.40.0.0/16"), "none");
    assert_eq!(n.route("10.30.0.0/16"), DISCARD);
    n.with(|p, _| {
        let id = p.neighbors.iter().find(|(_, x)| x.rid == r(3)).map(|(id, _)| id).unwrap();
        p.neighbors[id].ip = ip("10.77.0.2");
    });
    n.rt_lsa(1, r(3), 0, &[ptp(r(1), "10.77.0.2", 10), stub("10.30.0.0/24", 1)]);
    n.converge();
    assert_eq!(n.route("10.30.0.0/24"), "none");
    assert_eq!(n.route("10.30.0.0/16"), "none");
}

#[test]
fn unreachable_networks_are_not_aggregated() {
    let mut n = with_two_areas("", "networks { 10.30.0.0/16; 10.31.0.0/16; };");
    n.rt_lsa(
        1,
        r(3),
        0,
        &[ptp(r(1), "10.1.2.2", 10), stub("10.30.0.0/24", 7), ptp(r(4), "10.9.0.3", 0xffff)],
    );
    // The sum of metrics from the router 4 is over the limit.
    n.rt_lsa(1, r(4), OPT_RT_B, &[ptp(r(3), "10.9.0.4", 1), stub("10.31.0.0/24", 3)]);
    n.converge();
    assert_eq!(n.own(0, LsaType::SUM_NET), ["10.1.2.0/24 10", "10.30.0.0/16 17", "10.31.0.0/16 65548"]);
}

#[test]
fn inter_area_routes() {
    let mut n = with_neighbor(&format!("area 1 {{ {PTP} }};"));
    n.rt_lsa(
        1,
        r(2),
        OPT_RT_B,
        &[ptp(r(1), "10.1.1.2", 10), ptp(r(3), "10.9.0.2", 1), stub("10.2.0.0/16", 90)],
    );
    n.rt_lsa(1, r(3), 0, &[ptp(r(2), "10.9.0.3", 1)]);
    n.sum_net(1, r(2), "10.2.0.0/16", 1);
    n.sum_net(1, r(2), "10.5.0.0/16", 20);
    n.sum_net(1, r(2), "10.6.0.0/16", 0xff_ffff);
    // Router 3 is not a border one and router 4 does not exist.
    n.sum_net(1, r(3), "10.7.0.0/16", 20);
    n.sum_net(1, r(4), "10.8.0.0/16", 20);
    n.converge();
    assert_eq!(
        n.routes(),
        [
            "10.1.1.0/24 Intra 10 dev eth1",
            // An internal route is preferred regardless of the metric.
            "10.2.0.0/16 Intra 100 via 10.1.1.2%eth1",
            "10.5.0.0/16 Inter 30 via 10.1.1.2%eth1",
        ]
    );
}

/// Equal summaries of two border routers
#[test]
fn inter_area_next_hops() {
    let mut n = with_two_paths("");
    for i in [2, 3] {
        n.rt_lsa(
            0,
            r(i),
            OPT_RT_B,
            &[ptp(r(1), &format!("10.1.{}.2", i - 1), 10), ptp(r(4), "10.9.0.1", 10)],
        );
        n.sum_net(0, r(i), "10.5.0.0/16", 20);
    }
    n.sum_net(0, r(3), "10.6.0.0/16", 20);
    n.sum_net(0, r(2), "10.6.0.0/16", 21);
    n.converge();
    assert_eq!(n.route("10.5.0.0/16"), "Inter 30 via 10.1.1.2%eth1*3 via 10.1.2.2%eth2");
    assert_eq!(n.route("10.6.0.0/16"), "Inter 30 via 10.1.2.2%eth2");
}

/// A border router ignores summaries from other areas than the backbone, and does
/// not announce routes of the backbone back.
#[test]
fn border_router_uses_the_backbone() {
    let mut n = with_two_areas("", "");
    n.rt_lsa(1, r(3), OPT_RT_B, &[ptp(r(1), "10.1.2.2", 10)]);
    n.rt_lsa(0, r(2), OPT_RT_B, &[ptp(r(1), "10.1.1.2", 10)]);
    n.sum_net(1, r(3), "10.5.0.0/16", 1);
    n.sum_net(0, r(2), "10.5.0.0/16", 100);
    n.sum_net(1, r(3), "10.6.0.0/16", 1);
    n.converge();
    assert_eq!(n.route("10.5.0.0/16"), "Inter 110 via 10.1.1.2%eth1");
    assert_eq!(n.route("10.6.0.0/16"), "none");
    assert_eq!(n.own(0, LsaType::SUM_NET), ["10.1.2.0/24 10"]);
    assert_eq!(n.own(1, LsaType::SUM_NET), ["10.1.1.0/24 10", "10.5.0.0/16 110"]);
}

// External routes

#[test]
fn external_routes() {
    let mut n = with_two_paths("");
    for i in [2, 3] {
        let links = [ptp(r(1), &format!("10.1.{}.2", i - 1), 10), ptp(r(4), "10.9.0.1", 10)];
        n.rt_lsa(0, r(i), OPT_RT_E, &links);
    }
    // Type 1 is preferred, then the lower sum of metrics.
    n.ext(r(2), ext2("172.16.0.0/16", 1));
    n.ext(r(3), ext1("172.16.0.0/16", 1000));
    n.ext(r(2), ext1("172.17.0.0/16", 5));
    n.ext(r(3), ext1("172.17.0.0/16", 6));
    // Type 2: the metric, then the distance.
    n.ext(r(2), ext2("172.18.0.0/16", 20));
    n.ext(r(3), ext2("172.18.0.0/16", 10));
    n.ext(r(2), ExtLsa { tag: 7, ..ext2("172.19.0.0/16", 5) });
    // Router 4 is not a boundary router and the last one is unreachable.
    n.ext(r(4), ext2("172.20.0.0/16", 5));
    n.ext(r(2), ext2("172.21.0.0/16", 0xff_ffff));
    // Internal routes win.
    n.ext(r(2), ext1("10.4.0.0/16", 1));
    n.converge();
    assert_eq!(
        n.routes(),
        [
            "10.1.1.0/24 Intra 10 dev eth1*3",
            "10.1.2.0/24 Intra 10 dev eth2",
            "10.4.0.0/16 Intra 20 via 10.1.1.2%eth1*3 via 10.1.2.2%eth2",
            "172.16.0.0/16 Ext1 1010 via 10.1.2.2%eth2",
            "172.17.0.0/16 Ext1 15 via 10.1.1.2%eth1*3",
            "172.18.0.0/16 Ext2 10/10 via 10.1.2.2%eth2",
            "172.19.0.0/16 Ext2 10/5 via 10.1.1.2%eth1*3",
        ]
    );
}

#[test]
fn merging_of_external_routes() {
    for (options, count) in [("", 1), ("merge external;", 2)] {
        let mut n = with_two_paths(options);
        for i in [2, 3] {
            let links = [ptp(r(1), &format!("10.1.{}.2", i - 1), 10), ptp(r(4), "10.9.0.1", 10)];
            n.rt_lsa(0, r(i), OPT_RT_E, &links);
            n.ext(r(i), ext2("172.16.0.0/16", 3));
        }
        n.converge();
        let route = n.route("172.16.0.0/16");
        assert!(route.starts_with("Ext2 10/3") && route.matches("via").count() == count, "{route}");
    }
}

#[test]
fn forwarding_addresses() {
    for is_reversed in [false, true] {
        let mut n = with_neighbor(&format!("area 0 {{ {PTP} }};"));
        let links = [ptp(r(1), "10.1.1.2", 10), stub("10.2.0.0/16", 5), stub("10.1.1.0/24", 10)];
        n.rt_lsa(0, r(2), OPT_RT_E, &links);
        let to = |n: &str, a: &str| ExtLsa { fwaddr: ip(a), ..ext2(n, 1) };
        let mut list = vec![
            to("172.16.0.0/16", "10.2.0.9"),
            // In our own network
            to("172.17.0.0/16", "10.1.1.77"),
            // Reachable just by an external route, which RFC 2328 does not allow.
            to("172.18.0.0/16", "172.16.0.9"),
            to("172.19.0.0/16", "10.99.0.1"),
        ];
        if is_reversed {
            list.reverse();
        }
        for e in list {
            n.ext(r(2), e);
        }
        n.converge();
        assert_eq!(n.route("172.16.0.0/16"), "Ext2 15/1 via 10.1.1.2%eth1");
        assert_eq!(n.route("172.17.0.0/16"), "Ext2 10/1 via 10.1.1.77%eth1");
        assert_eq!(n.route("172.18.0.0/16"), "none");
        assert_eq!(n.route("172.19.0.0/16"), "none");
    }
}

/// Boundary routers of other areas are known from ASBR-summary-LSAs.
#[test]
fn boundary_routers_of_other_areas() {
    let mut n = with_neighbor(&format!("area 1 {{ {PTP} }};"));
    n.rt_lsa(1, r(2), OPT_RT_B, &[ptp(r(1), "10.1.1.2", 10)]);
    n.sum_rt(1, r(2), r(9), 33);
    n.ext(r(9), ext1("172.16.0.0/16", 1));
    n.converge();
    assert_eq!(n.route("172.16.0.0/16"), "Ext1 44 via 10.1.1.2%eth1");
}

// NSSA

fn nssa_net(area1: &str) -> TestNet {
    let mut n = with_two_areas("", &format!("nssa; {area1}"));
    let links = [ptp(r(1), "10.1.2.2", 10), stub("10.30.0.0/24", 1)];
    n.rt_lsa(1, r(3), OPT_RT_E, &links);
    let fw = ip("10.30.0.3");
    n.nssa(1, r(3), ExtLsa { fwaddr: fw, propagate: true, ..ext1("172.16.0.0/24", 5) });
    n.nssa(1, r(3), ExtLsa { fwaddr: fw, propagate: true, tag: 3, ..ext1("172.16.1.0/24", 7) });
    n.nssa(1, r(3), ExtLsa { fwaddr: fw, propagate: false, ..ext2("172.17.0.0/24", 5) });
    n.nssa(1, r(3), ExtLsa { fwaddr: fw, propagate: true, ..ext2("172.18.0.0/24", 5) });
    n.converge();
    n
}

#[test]
fn translation_of_nssa_routes() {
    let n = nssa_net("");
    assert_eq!(
        n.own(0, LsaType::EXT),
        [
            "172.16.0.0/24 5 via 10.30.0.3",
            "172.16.1.0/24 7 via 10.30.0.3 tag 3",
            "172.18.0.0/24 5 E2 via 10.30.0.3"
        ]
    );
    // Aggregates have the metric of the most distant route and no forwarding address.
    let n = nssa_net("external { 172.16.0.0/16 tag 8; 172.18.0.0/16 hidden; };");
    assert_eq!(n.own(0, LsaType::EXT), ["172.16.0.0/16 18 tag 8"]);
}

/// An exported route has its own external LSA. When it is withdrawn, that of the NSSA is
/// translated instead.
#[test]
fn translation_replaced_by_an_exported_route() {
    let mut n = nssa_net("");
    let translated = "172.16.0.0/24 5 via 10.30.0.3";
    assert_eq!(n.own(0, LsaType::EXT)[0], translated);
    export(&mut n, "172.16.0.0/24", true);
    assert_eq!(n.own(0, LsaType::EXT)[0], "172.16.0.0/24 77");
    assert_eq!(n.own(0, LsaType::EXT).len(), 3);
    export(&mut n, "172.16.0.0/24", false);
    assert_eq!(n.own(0, LsaType::EXT)[0], translated);
    assert_eq!(n.own(0, LsaType::EXT).len(), 3);
}
/// Announce a route of another protocol, or withdraw it.
fn export(n: &mut TestNet, network: &str, is_there: bool) {
    n.with(|p, core| {
        let mut a = Rta::new(Rts::Static, Scope::Universe, Rtd::Blackhole);
        a.eattrs.set_int(OSPF_METRIC1, 0, EaType::Int, 77);
        let src = core.protos[p.id].main_source.clone().expect("the protocol has a source");
        let route = Rte::new(core.rta_intern(a), &src);
        p.ospf_rt_notify(core, &net(network), is_there.then_some(&route));
    });
    n.converge();
}

/// The same for a range, which waits for the end of the exported route.
#[test]
fn range_replaced_by_an_exported_route() {
    let mut n = nssa_net("external { 172.16.0.0/16 tag 8; 172.18.0.0/16 hidden; };");
    let range = ["172.16.0.0/16 18 tag 8"];
    assert_eq!(n.own(0, LsaType::EXT), range);
    export(&mut n, "172.16.0.0/16", true);
    // The route is there when routes are calculated the next time.
    n.sum_net(0, r(2), "10.50.0.0/16", 1);
    n.converge();
    assert_eq!(n.own(0, LsaType::EXT), ["172.16.0.0/16 77"]);
    export(&mut n, "172.16.0.0/16", false);
    assert_eq!(n.own(0, LsaType::EXT), range);
}

#[test]
fn routes_in_nssa() {
    let mut n = nssa_net("");
    assert_eq!(n.route("172.16.1.0/24"), "Ext1 18 via 10.1.2.2%eth2");
    assert_eq!(n.route("172.17.0.0/24"), "Ext2 11/5 via 10.1.2.2%eth2");
}

/// The border router with the highest ID translates, unless another one has to do
/// that always. The replaced one goes on for some time.
#[test]
fn election_of_the_translator() {
    let mut n = nssa_net("translator stability 1;");
    // Router 5 is the second border router, which has to be in the backbone too.
    let r2 = [ptp(r(1), "10.1.1.2", 10), ptp(r(5), "10.8.0.2", 1)];
    let to_r2 = [ptp(r(2), "10.8.0.5", 1)];
    n.rt_lsa(0, r(2), 0, &r2);
    n.rt_lsa(0, r(5), OPT_RT_B | OPT_RT_E, &to_r2);
    let r3 = [ptp(r(1), "10.1.2.2", 10), stub("10.30.0.0/24", 1), ptp(r(5), "10.9.0.3", 1)];
    n.rt_lsa(1, r(3), OPT_RT_E, &r3);
    n.rt_lsa(1, r(5), OPT_RT_B | OPT_RT_E, &[ptp(r(3), "10.9.0.5", 1)]);
    n.converge();
    let translation = |n: &TestNet| {
        let p = n.proto();
        p.areas[p.find_area(1).unwrap()].rt.translation
    };
    assert_eq!(translation(&n), rt::Translation::Ending);
    assert_eq!(n.own(0, LsaType::EXT).len(), 3);
    n.lab.wait(Btime::millis(1100));
    n.converge();
    assert_eq!(translation(&n), rt::Translation::Off);
    assert_eq!(n.own(0, LsaType::EXT), [""; 0]);

    // The option `translator` is stronger than the ID.
    let mut n = nssa_net("translator;");
    n.rt_lsa(0, r(2), 0, &r2);
    n.rt_lsa(0, r(5), OPT_RT_B | OPT_RT_E, &to_r2);
    n.rt_lsa(1, r(3), OPT_RT_E, &r3);
    n.rt_lsa(1, r(5), OPT_RT_B | OPT_RT_E, &[ptp(r(3), "10.9.0.5", 1)]);
    n.converge();
    assert_eq!(translation(&n), rt::Translation::On);

    // Another router with the option is preferred to higher IDs.
    let mut n = nssa_net("translator stability 1;");
    n.rt_lsa(0, r(2), 0, &[ptp(r(1), "10.1.1.2", 10), ptp(r(0), "10.8.0.2", 1)]);
    n.rt_lsa(0, r(0), OPT_RT_B | OPT_RT_E, &to_r2);
    n.rt_lsa(1, r(3), OPT_RT_E, &[ptp(r(1), "10.1.2.2", 10), ptp(r(0), "10.9.0.3", 1)]);
    n.rt_lsa(1, r(0), OPT_RT_B | OPT_RT_E, &[ptp(r(3), "10.9.0.5", 1)]);
    n.converge();
    assert_eq!(translation(&n), rt::Translation::On);
    n.rt_lsa(1, r(0), OPT_RT_B | OPT_RT_E | OPT_RT_NT, &[ptp(r(3), "10.9.0.5", 1)]);
    n.converge();
    assert_eq!(translation(&n), rt::Translation::Ending);
}

// Virtual links

#[test]
fn virtual_links() {
    let mut n = TestNet::v2(
        r#"area 0 { };
           area 1 { interface "*" { type ptp; }; virtual link 10.0.0.2; };
           area 2 { };"#,
    );
    let eth1 = n.iface(1, Ptp);
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    n.rt_lsa(1, r(2), OPT_RT_B, &[ptp(r(1), "10.1.1.2", 10), stub("10.1.1.0/24", 10)]);
    n.converge();
    // The peer was found, although its link is a point-to-point one.
    let vifa = n.with(|p, _| p.iface_list.iter().copied().find(|i| p.ifaces[*i].is_vlink()).unwrap());
    let v = &n.proto().ifaces[vifa];
    assert_eq!((v.vip, v.cost, v.vifa), (ip("10.1.1.2"), 10, Some(eth1)));

    n.with(|p, _| p.ifaces[vifa].state = Ptp);
    n.neighbor(vifa, r(2), "10.1.1.2", 0);
    n.rt_lsa(0, r(2), OPT_RT_B, &[vlink(r(1), "10.1.1.2", 10), stub("10.20.0.0/16", 5)]);
    n.sum_net(1, r(2), "10.20.0.0/16", 5);
    n.converge();
    assert_eq!(n.own(0, LsaType::RT), ["Vlink 10.0.0.2 10"]);
    // Routes of the backbone use next hops in the transit area.
    assert_eq!(n.route("10.20.0.0/16"), "Intra 15 via 10.1.1.2%eth1");
    let p = n.proto();
    assert!(p.areas[p.find_area(1).unwrap()].rt.is_transit);

    // Routers 3 and 4 behind the virtual link have an equal path, and that in the transit area
    // is used. The router ID does not depend on the order of LSAs.
    for (net, routers) in [("10.21.0.0/16", [3, 4]), ("10.22.0.0/16", [4, 3])] {
        for i in routers {
            n.rt_lsa(0, r(i), OPT_RT_B, &[ptp(r(2), "10.9.0.1", 1)]);
            n.sum_net(0, r(i), net, 7);
        }
        n.sum_net(1, r(2), net, 8);
    }
    let (to_r3, to_r4) = (ptp(r(3), "10.9.0.2", 1), ptp(r(4), "10.9.0.2", 1));
    n.rt_lsa(0, r(2), OPT_RT_B, &[vlink(r(1), "10.1.1.2", 10), stub("10.20.0.0/16", 5), to_r3, to_r4]);
    n.converge();
    for net in ["10.21.0.0/16", "10.22.0.0/16"] {
        assert_eq!(n.route(net), "Inter 18 via 10.1.1.2%eth1");
        assert_eq!(n.router_id_of(net), r(4));
    }

    // It ends together with the path.
    n.rt_lsa(1, r(2), OPT_RT_B, &[]);
    n.converge();
    assert_eq!(n.route("10.20.0.0/16"), "none");
    assert_eq!(n.proto().ifaces[vifa].state, Down);
}

/// The path leads through the second OSPF interface on a device, whose address is used.
#[test]
fn virtual_link_over_a_secondary_address() {
    let mut n = TestNet::v2(
        r#"area 0 { };
           area 1 { interface "*" { type ptp; secondary; }; virtual link 10.0.0.2; };"#,
    );
    n.iface_with(1, Ptp, &["10.1.1.1/24", "10.1.2.1/24"]);
    let second = n.with(|p, _| {
        let found = p.iface_list.iter().copied().find(|i| p.ifaces[*i].ip() == ip("10.1.2.1"));
        let second = found.expect("there are two interfaces");
        p.ifaces[second].state = Ptp;
        p.ifaces[second].stub = false;
        second
    });
    n.neighbor(second, r(2), "10.1.2.2", 0);
    n.rt_lsa(1, r(2), OPT_RT_B, &[ptp(r(1), "10.1.2.2", 10)]);
    n.converge();
    let p = n.proto();
    let (_, v) = p.ifaces.iter().find(|(_, i)| i.is_vlink()).expect("the virtual link");
    assert_eq!((v.vip, v.vifa, v.ip()), (ip("10.1.2.2"), Some(second), ip("10.1.2.1")));
}

// OSPFv3

#[test]
fn routes_of_ospf3() {
    let mut n = TestNet::v3("area 0 { interface \"*\" { type ptp; }; };");
    let eth1 = n.iface(1, Ptp);
    n.neighbor(eth1, r(2), "fe80::2", 7);
    n.rt_lsa(0, r(2), 0, &[ptp3(r(1), 7, 1, 10), ptp3(r(3), 8, 4, 3)]);
    // The router-LSA of the router 3 has more parts.
    n.rt_lsa(0, r(3), 0, &[ptp3(r(2), 4, 8, 3)]);
    n.prefixes(0, r(2), &[px("2001:db8:2::/48", 5)]);
    n.prefixes(0, r(3), &[px("2001:db8:3::/48", 1), Prefix { opts: OPT_PX_NU, ..px("2001:db8:4::/48", 1) }]);
    n.sum_net(0, r(3), "2001:db8:5::/48", 1);
    n.converge();
    assert_eq!(
        n.routes(),
        [
            "2001:db8:1::/64 Intra 10 dev eth1",
            "2001:db8:2::/48 Intra 15 via fe80::2%eth1",
            "2001:db8:3::/48 Intra 14 via fe80::2%eth1",
        ]
    );
    // Now it is a border router.
    let first = n.rt_lsa(0, r(3), OPT_RT_B, &[ptp3(r(2), 4, 8, 3)]);
    n.converge();
    assert_eq!(n.route("2001:db8:5::/48"), "Inter 14 via fe80::2%eth1");
    // Its LSA is replaced by one with another identifier. The old one, where the link led in
    // the last calculation, is still in the database.
    let body = rt_body(OPT_V6 | OPT_R, &[ptp3(r(2), 4, 8, 3)], false);
    n.with(|p, _| p.padj = 1);
    n.withdraw(first);
    n.lsa(LsaKey { domain: 0, ty: LsaType::RT, id: 5, rt: r(3) }, OPT_E, body);
    n.tick();
    assert!(n.proto().lsdb.get(first).is_some_and(|e| e.has_body()));
    assert_eq!(n.route("2001:db8:3::/48"), "Intra 14 via fe80::2%eth1");
    n.with(|p, _| p.padj = 0);
}

/// Links of a router may be in several LSAs, those which lead to others as well as those back.
#[test]
fn divided_router_lsas() {
    let mut n = TestNet::v3("area 0 { interface \"*\" { type ptp; }; };");
    let eth1 = n.iface(1, Ptp);
    n.neighbor(eth1, r(2), "fe80::2", 7);
    let part = |n: &mut TestNet, rt, id, links: &[RtLink]| {
        let body = rt_body(OPT_V6 | OPT_R, links, false);
        n.lsa(LsaKey { domain: 0, ty: LsaType::RT, id, rt }, OPT_E, body)
    };
    part(&mut n, r(2), 0, &[ptp3(r(1), 7, 1, 10)]);
    let second = part(&mut n, r(2), 1, &[ptp3(r(3), 8, 4, 3)]);
    part(&mut n, r(3), 0, &[ptp3(r(9), 1, 1, 1)]);
    part(&mut n, r(3), 3, &[ptp3(r(2), 4, 8, 3), ptp3(r(4), 5, 6, 1)]);
    part(&mut n, r(4), 0, &[ptp3(r(3), 6, 5, 1)]);
    n.prefixes(0, r(3), &[px("2001:db8:3::/48", 1)]);
    n.prefixes(0, r(4), &[px("2001:db8:4::/48", 1)]);
    n.converge();
    assert_eq!(n.route("2001:db8:3::/48"), "Intra 14 via fe80::2%eth1");
    assert_eq!(n.route("2001:db8:4::/48"), "Intra 15 via fe80::2%eth1");
    n.withdraw(second);
    n.tick();
    assert_eq!((n.route("2001:db8:3::/48"), n.route("2001:db8:4::/48")), ("none".into(), "none".into()));
}

#[test]
fn unreachable_routes_are_withdrawn() {
    let mut n = with_neighbor(&format!("area 0 {{ {PTP} }};"));
    let id = n.rt_lsa(0, r(2), 0, &[ptp(r(1), "10.1.1.2", 10), stub("10.2.0.0/16", 5)]);
    n.converge();
    assert_eq!(n.route("10.2.0.0/16"), "Intra 15 via 10.1.1.2%eth1");
    n.withdraw(id);
    n.tick();
    assert_eq!(n.route("10.2.0.0/16"), "none");
}

/// Changes are announced in more parts, which must not be noticed.
#[test]
fn many_changes() {
    let mut n = with_neighbor(&format!("area 0 {{ {PTP} }};"));
    let asbr = |n: &mut TestNet, flags| n.rt_lsa(0, r(2), flags, &[ptp(r(1), "10.1.1.2", 10)]);
    asbr(&mut n, OPT_RT_E);
    for i in 0..2500 {
        n.ext(r(2), ext2(&format!("172.{}.{}.0/24", 16 + i / 256, i % 256), 1));
    }
    n.converge();
    assert_eq!(n.routes().len(), 2501);
    assert_eq!(n.route("172.16.0.0/24"), "Ext2 10/1 via 10.1.1.2%eth1");
    assert_eq!(n.proto().rt.routes.len(), 2501);
    // The boundary router lost its role, and its LSAs are not usable.
    asbr(&mut n, 0);
    n.converge();
    assert_eq!(n.routes(), ["10.1.1.0/24 Intra 10 dev eth1"]);
    assert_eq!(n.proto().rt.routes.len(), 1);
}

/// Random topology of the routers 2 to 9 with stub networks and external routes.
#[derive(Default)]
struct Topology {
    random: u64,
    /// Metrics by routers on both ends, zero for no link.
    links: [[u16; 10]; 10],
    /// Position where the list of links begins. In OSPFv3, all links before it are in
    /// another LSA; the first one is missing when it would have no links.
    start: [usize; 10],
    is_boundary: [bool; 10],
    /// Metrics by routers and networks, zero for none.
    networks: [[u16; 10]; 10],
    externals: [[u16; 10]; 10],
}
impl Topology {
    fn below(&mut self, n: usize) -> usize {
        self.random = self.random.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.random >> 33) as usize % n
    }
    fn change(&mut self) {
        let (a, b) = (2 + self.below(8), self.below(10));
        // There are many equal paths.
        let metric = self.below(5) as u16;
        match self.below(8) {
            0..=3 if a != b && b >= 2 => {
                self.links[a][b] = metric;
                self.links[b][a] = if metric > 0 { 1 + self.below(3) as u16 } else { 0 };
            }
            4 => self.start[a] = b,
            5 => self.is_boundary[a] = b > 2,
            6 => self.networks[a][b] = metric,
            _ => self.externals[a][b] = metric,
        }
    }
    fn lsas(&self, is_v2: bool) -> BTreeMap<LsaKey, Vec<u8>> {
        let mut all = BTreeMap::new();
        let numbers =
            |list: &[u16; 10]| list.iter().copied().enumerate().filter(|x| x.1 > 0).collect::<Vec<_>>();
        for a in 2..10usize {
            let rt = r(a as u32);
            let mut add = |ty, id, body| all.insert(LsaKey { domain: 0, ty, id, rt }, body);
            let mut links: Vec<_> = numbers(&self.links[a]);
            links.extend((a == 2).then_some((1, 10)));
            let networks = numbers(&self.networks[a]);
            let link = |&(b, metric): &(usize, u16)| match is_v2 {
                true => ptp(r(b as u32), &format!("10.9.{a}.{b}"), metric),
                // Our interface has the number 1.
                false => ptp3(r(b as u32), b as u32, if b == 1 { 1 } else { a as u32 }, metric),
            };
            let (rest, first) = links.split_at(self.start[a].min(links.len()));
            let flags = if self.is_boundary[a] { OPT_RT_E } else { 0 };
            if is_v2 {
                let mut list: Vec<_> = first.iter().map(link).collect();
                list.extend(networks.iter().map(|(n, m)| stub(&format!("10.{}.0.0/16", 20 + n), *m)));
                list.extend(rest.iter().map(link));
                add(LsaType::RT, rt, rt_body(flags | list.len() as u32, &list, true));
            } else {
                let options = flags | OPT_V6 | OPT_R;
                for (id, part) in [(0, first), (7, rest)].into_iter().filter(|x| !x.1.is_empty()) {
                    add(LsaType::RT, id, rt_body(options, &part.iter().map(link).collect::<Vec<_>>(), false));
                }
                let list: Vec<_> =
                    networks.iter().map(|(n, m)| px(&format!("2001:db8:{n}::/48"), *m)).collect();
                add(LsaType::PREFIX, 0, prefix_lsa_body(LsaType::RT, 0, rt, &list));
            }
            for (i, metric) in numbers(&self.externals[a]) {
                let n = if is_v2 { format!("172.{}.0.0/16", 16 + i) } else { format!("2001:db9:{i}::/48") };
                let id = if is_v2 { net(&n).prefix().to_ip4().0 } else { i as u32 };
                all.insert(
                    LsaKey { domain: 0, ty: LsaType::EXT, id, rt },
                    ext2(&n, metric.into()).body(is_v2).to_vec(),
                );
            }
        }
        all
    }
}
fn rt_body(head: u32, links: &[RtLink], is_v2: bool) -> Vec<u8> {
    let mut body = head.to_be_bytes().to_vec();
    links.iter().for_each(|l| put_rt_link(&mut body, l, is_v2));
    body
}

/// Results remembered from the last calculation are used just when they are still valid:
/// the routes are the same as those of a router which has never seen another topology.
#[test]
fn repeated_calculations() {
    for is_v2 in [true, false] {
        let new_net = || {
            let items = format!("area 0 {{ {PTP} }};");
            let mut n = if is_v2 { TestNet::v2(&items) } else { TestNet::v3(&items) };
            let eth1 = n.iface(1, Ptp);
            n.neighbor(eth1, r(2), if is_v2 { "10.1.1.2" } else { "fe80::2" }, 1);
            n
        };
        let mut topology = Topology::default();
        (0..80).for_each(|_| topology.change());
        let (mut n, mut present) = (new_net(), BTreeMap::new());
        n.converge();
        let mut seen = BTreeSet::new();
        for step in 0..300 {
            // Sometimes, more things change at once.
            (0..1 + step % 3).for_each(|_| topology.change());
            let wanted = topology.lsas(is_v2);
            for (key, body) in &wanted {
                if present.get(key) != Some(body) {
                    n.lsa(*key, OPT_E, body.clone());
                }
            }
            for key in present.keys().filter(|k| !wanted.contains_key(k)) {
                let id = n.proto().lsdb.find(*key).unwrap();
                n.withdraw(id);
            }
            // No time passes, otherwise LSAs would be too old at the end.
            n.tick();
            n.tick();
            let mut fresh = new_net();
            wanted.iter().for_each(|(key, body)| _ = fresh.lsa(*key, OPT_E, body.clone()));
            fresh.converge();
            let routes = n.routes();
            assert_eq!(routes, fresh.routes(), "step {step}, version 2: {is_v2}");
            seen.insert(routes);
            present = wanted;
        }
        // The test is worth something.
        assert!(seen.len() > 100 && seen.last().unwrap().len() > 5, "{} results", seen.len());
        assert!(seen.iter().any(|r| r.len() > 15));
    }
}
