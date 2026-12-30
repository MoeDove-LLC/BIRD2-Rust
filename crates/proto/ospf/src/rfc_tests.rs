//! Behaviour which follows RFCs where the original does not, and options which give the old one.

use crate::iface::IfaceState::*;
use crate::lsa::LsaType;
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
