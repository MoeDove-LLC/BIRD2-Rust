//! `gateway indirect`: next hops of received routes get local labels from protocol `indirect`.

use super::{update, Wire};
use bird_core::prelude::*;
use bird_proto_indirect::INDIRECT;
use bird_proto_static::STATIC;
use bird_testkit::path::PATHS;

const TABLES: &str = "ipv4 table lsp4; ipv4 table igp4; ipv4 table t1; ipv4 table t2; vpn4 table v4;
    mpls domain md; mpls table mt;";
const PROTOCOL: &str = "protocol indirect i { mpls { table mt; }; }";
/// Attributes up to the next hop, the next hop 192.0.2.9, and a route of a VPN with it: 1:1 10.2.0.0/16 with the
/// label 200
const ORIGIN: &str = "40010100 400200 40050400000064";
const NEXT_HOP: &str = "4003 04 c0000209";
const VPN: &str = "900e001f 000180 0c 0000000000000000 c0000209 00 68 000c81 0000000100000001 0a02";

fn config(gateway: &str, metric: u32, gw: u8, more: &str) -> String {
    format!(
        "{TABLES} {more}
         protocol paths ldp1 {{ ipv4 {{ table lsp4; }}; path 192.0.2.9/32 via 10.0.0.{gw} mpls 100 metric {metric}; }}
         protocol static igp1 {{ ipv4 {{ table igp4; }}; route 192.0.2.0/24 via 10.0.1.7 {{ igp_metric = 30; }}; }}
         protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001; multihop;
           ipv4 {{ table t1; igp table lsp4, igp4; {gateway} import all; export none; }};
           vpn4 mpls {{ table v4; igp table lsp4; {gateway} import all; export none; }};
           mpls {{ table mt; label policy prefix; }}; }}"
    )
}
fn wire(config: &str) -> Wire {
    let mut w = Wire::new(&[&INDIRECT, &STATIC, &PATHS], config);
    let flags = IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::LOOPBACK;
    w.lab.iface_flags("lo", 9, flags, &["192.0.2.200/32"]);
    w
}
fn routes(w: &mut Wire) -> [String; 2] {
    ["t1", "v4"].map(|t| w.show(&format!("table {t}")).join("|"))
}
fn receive_both(w: &mut Wire) {
    w.receive("b1", &update("", &format!("{ORIGIN}{NEXT_HOP}"), "100a01")).unwrap();
    w.receive("b1", &update("", &format!("{ORIGIN}{VPN}"), "")).unwrap();
}

/// Routes know the metric of the path and nothing else of it. Labels of the route stay below that of the
/// router, also in the route for a label which BGP gives to others.
#[test]
fn moved_path() {
    let indirect = |metric, gw| config("gateway indirect;", metric, gw, PROTOCOL);
    let mut w = wire(&indirect(20, 7));
    receive_both(&mut w);
    let expected = |metric: u32| {
        [
            format!("10.1.0.0/16          unicast [b1 from 10.0.0.2] * (100/{metric}) [i]|\tdev lo mpls 1000"),
            format!("1:1 10.2.0.0/16 mpls 1002 unicast [b1 from 10.0.0.2] * (100/{metric}) [i]|\tdev lo mpls 1001/200"),
        ]
    };
    assert_eq!(routes(&mut w), expected(20));
    let labels = |w: &Wire| w.lab.routes("mt");
    let expected_labels = |gw: &str| {
        let of_router = |l| format!("{l} unicast 10.0.0.{gw}%eth0 mpls 100 [i]");
        [of_router(1000), of_router(1001), "1002 unicast %lo mpls 1001/200 [b1]".into()]
    };
    assert_eq!(labels(&w), expected_labels("7"));
    let changed = w.lab.table("t1").last_rt_change;
    bird_testkit::Lab::skip_time(Btime::secs(1));
    w.lab.configure(&indirect(20, 8));
    assert_eq!(w.lab.table("t1").last_rt_change, changed);
    assert_eq!((routes(&mut w), labels(&w)), (expected(20), expected_labels("8").into()));
    // The choice of the best route needs another metric.
    w.lab.configure(&indirect(25, 8));
    assert_eq!(routes(&mut w), expected(25));
}

/// Two paths to a network by ADD-PATH, over different routers
#[test]
fn several_routes_of_a_network() {
    let text = config("gateway indirect;", 20, 7, PROTOCOL)
        .replace("ipv4 { table t1;", "ipv4 { table t1; add paths;");
    let mut w = wire(&text);
    w.receive("b1", &update("", &format!("{ORIGIN}{NEXT_HOP}"), "00000001 100a01")).unwrap();
    // This one is reached by a plain route.
    w.receive("b1", &update("", &format!("{ORIGIN} 4003 04 c0000208"), "00000002 100a01")).unwrap();
    let list = w.lab.routes("t1");
    assert_eq!(list, ["10.1.0.0/16 unicast %lo mpls 1000 [b1]", "10.1.0.0/16 unicast %lo mpls 1001 [b1]"]);
    assert!(
        w.show("table t1").concat().contains("(100/20)") && w.show("table t1").concat().contains("(100/30)")
    );
    assert_eq!(w.lab.routes("mt")[1], "1001 unicast 10.0.1.7%eth1 [i]");
}

/// Neighbors get our address: the label is known to this router only.
#[test]
fn announced_next_hops() {
    let more = "protocol bgp b2 { local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65002;
           ipv4 { table t1; import none; export all; }; }
         protocol bgp b3 { local 10.0.0.3 as 65002; neighbor 10.0.0.1 as 65001; router id 10.0.0.3; multihop;
           ipv4 { table t2; import all; export none; }; }";
    let mut w = wire(&config("gateway indirect;", 20, 7, &format!("{PROTOCOL} {more}")));
    receive_both(&mut w);
    w.pass("b2", "b3");
    assert!(
        w.show("table t2 all").contains(&"\tBGP.next_hop: 10.0.0.1".into()),
        "{:?}",
        w.show("table t2 all")
    );
}

/// The option changes without a new session: the neighbor is asked for its routes, and those which are there
/// are used until then.
#[test]
fn reconfiguration() {
    let mut w = wire(&config("gateway recursive;", 20, 7, PROTOCOL));
    // As in a session whose neighbor can do it
    w.with("b1", |p, core| {
        p.route_refresh = true;
        p.channels.iter().for_each(|c| core.channels[c.id].reloadable = true);
    });
    receive_both(&mut w);
    let usual = routes(&mut w);
    assert!(usual[0].ends_with("via 10.0.0.7 on eth0 mpls 100"), "{usual:?}");
    for (gateway, way) in [("indirect", "dev lo mpls 10"), ("recursive", "via 10.0.0.7 on eth0 mpls 100")] {
        w.lab.log();
        let before = routes(&mut w);
        w.lab.configure(&config(&format!("gateway {gateway};"), 20, 7, PROTOCOL));
        let log = w.lab.log();
        assert!(!log.iter().any(|m| m.contains("Restarting protocol b1")), "{log:?}");
        assert_eq!(routes(&mut w), before);
        receive_both(&mut w);
        assert!(routes(&mut w).iter().all(|r| r.contains(way)), "{:?}", routes(&mut w));
    }
    // Without the protocol, it is the same as `recursive`.
    w.lab.configure(&config("gateway indirect;", 20, 7, ""));
    receive_both(&mut w);
    assert_eq!(routes(&mut w)[0], usual[0]);
}

#[test]
fn errors() {
    let mut w = wire(&config("", 20, 7, ""));
    let mut error = |channels: &str| {
        let text = "protocol bgp { local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001; multihop;";
        w.lab.config_error(&format!(
            "eth table e1; evpn table e2; flow4 table f; ipv4 table s4 sorted; {text} {channels} }}"
        ))
    };
    let limited = "Indirect gateway mode limited to IP, VPN and labelled channels";
    assert_eq!(error("evpn { table e2; gateway indirect; };"), limited);
    assert_eq!(error("flow4 { table f; gateway indirect; };"), limited);
    assert_eq!(
        error("ipv4 { table s4; gateway indirect; };"),
        "BGP in recursive mode prohibits sorted table"
    );
}
