//! Commands. Their whole outputs are compared with the original by scenarios of
//! `tests/interop`.

use super::*;
use crate::iface::IfaceState::*;
use crate::lsdb::LsaKey;
use crate::testnet::*;

/// LS IDs and routers of LSAs in the reply.
fn listed(n: &mut TestNet, args: &str) -> Vec<String> {
    let out = n.lab.cli(&format!("show ospf lsadb {args}"));
    let row = |l: &str| {
        let words: Vec<_> = l.split_whitespace().collect();
        let is_row = words.len() >= 6 && words[0].len() <= 5 && words[1].contains('.');
        is_row.then(|| format!("{} {} {}", words[0].trim_start_matches("1017-"), words[1], words[2]))
    };
    out.lines().filter_map(row).collect()
}
fn network() -> TestNet {
    let mut n = TestNet::v2(r#"area 0 { interface "*" { type ptp; }; }; area 1 { };"#);
    let eth1 = n.iface(1, Ptp);
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    n.rt_lsa(0, r(2), OPT_RT_E, &[ptp(r(1), "10.1.1.2", 10), stub("10.2.0.0/16", 5)]);
    n.ext(r(2), ext2("0.0.0.0/0", 1));
    n.ext(r(2), ext2("172.16.0.0/16", 1));
    // Over 2^31 from other addresses
    n.ext(0xc0a8_0001, ext2("172.17.0.0/16", 1));
    n.converge();
    n
}

#[test]
fn filters_of_the_database() {
    let mut n = network();
    let externals = ["0005 0.0.0.0 10.0.0.2", "0005 172.16.0.0 10.0.0.2", "0005 172.17.0.0 192.168.0.1"];
    assert_eq!(listed(&mut n, "global"), externals);
    assert_eq!(listed(&mut n, "type 5"), externals);
    assert_eq!(listed(&mut n, "type 0x4005 router 10.0.0.2"), externals[..2]);
    assert_eq!(listed(&mut n, "area 0"), ["0001 10.0.0.1 10.0.0.1", "0001 10.0.0.2 10.0.0.2"]);
    assert_eq!(listed(&mut n, "area 1 self"), listed(&mut n, "area 1"));
    // Zero is a value as any other one.
    assert_eq!(listed(&mut n, "lsid 0.0.0.0"), externals[..1]);
    assert_eq!(listed(&mut n, "router 0.0.0.0"), [""; 0]);
    assert_eq!(listed(&mut n, "type 0"), [""; 0]);
    assert_eq!(listed(&mut n, "link"), [""; 0]);
    let all = listed(&mut n, "o");
    assert!(all.len() > 5 && listed(&mut n, "") == all);
    assert!(n.lab.cli("show ospf lsadb x").contains("x"));
}

#[test]
fn unreachable_nodes() {
    let mut n = network();
    let reachable = n.lab.cli("show ospf state");
    assert!(reachable.contains("router 10.0.0.2") && !reachable.contains("192.168.0.1"), "{reachable}");
    let all = n.lab.cli("show ospf state all");
    assert!(all.contains("other ASBRs") && all.contains("external 172.17.0.0/16 metric2 1"), "{all}");
    let topology = n.lab.cli("show ospf topology all");
    assert!(!topology.contains("external") && !topology.contains("stubnet"), "{topology}");
}

#[test]
fn not_running() {
    let mut n = network();
    n.lab.command("disable o");
    assert_eq!(n.lab.cli("show ospf o").lines().next(), Some("1014-o: is not up"));
    for c in ["show ospf state", "show ospf lsadb", "show ospf topology all"] {
        // Running protocols are searched for when there is no name.
        assert!(n.lab.cli(c).contains("There is no OSPF protocol running"), "{c}");
        assert!(n.lab.cli(&format!("{c} o")).contains("o: is not up"), "{c}");
    }
}

/// Prefixes which refer neither to a router nor to a network do not belong to any
/// of them.
#[test]
fn unknown_references_of_prefixes() {
    let mut n = TestNet::v3(r#"area 0 { interface "*" { type ptp; }; };"#);
    n.iface(1, Ptp);
    n.converge();
    for (id, ref_type) in [(5, LsaType::RT), (6, LsaType::LINK)] {
        let body = prefix_lsa_body(ref_type, 0, r(1), &[px(&format!("2001:db8:{id}::/48"), 1)]);
        n.lsa(LsaKey { domain: 0, ty: LsaType::PREFIX, id, rt: r(2) }, 0, body);
    }
    let out = n.lab.cli("show ospf state all");
    assert!(out.contains("stubnet 2001:db8:5::/48 metric 1"), "{out}");
    assert!(!out.contains("2001:db8:6::"), "{out}");
}

/// The output does not depend on the order in which LSAs have come.
#[test]
fn more_prefix_lsas_of_a_router() {
    let mut n = TestNet::v3(r#"area 0 { interface "*" { type ptp; }; };"#);
    n.rt_lsa(0, r(2), 0, &[]);
    for id in [3, 1, 2] {
        let body = prefix_lsa_body(LsaType::RT, 0, r(2), &[px(&format!("2001:db8:{id}::/48"), 1)]);
        n.lsa(LsaKey { domain: 0, ty: LsaType::PREFIX, id, rt: r(2) }, 0, body);
    }
    let out = n.lab.cli("show ospf state all");
    let nets: Vec<_> = out.lines().filter_map(|l| l.split_once("stubnet ")).map(|(_, n)| n).collect();
    assert_eq!(nets, ["2001:db8:1::/48 metric 1", "2001:db8:2::/48 metric 1", "2001:db8:3::/48 metric 1"]);
}
