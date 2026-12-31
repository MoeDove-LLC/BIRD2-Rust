//! Label switched paths: next hops of received routes which are looked for in several tables, and paths
//! which are announced to neighbors.

use super::{update, Wire};
use crate::config::bgp_channels;
use bird_core::prelude::*;
use bird_proto_static::STATIC;
use bird_testkit::path::PATHS;

const TABLES: &str =
    "ipv4 table lsp4; ipv4 table igp4; ipv4 table t1; ipv4 table t2; vpn4 table v4; ipv6 table lsp6;
    mpls domain md; mpls table mt;";

/// Plain routes go to the next hop with labels, or without them when there is no path. Those of a
/// VPN need a path.
#[test]
fn next_hops_in_several_tables() {
    let config = |paths: &str, igp: &str| {
        format!(
            "{TABLES}
             protocol paths ldp1 {{ ipv4 {{ table lsp4; }}; {paths} }}
             protocol static igp1 {{ ipv4 {{ table igp4; }}; {igp} }}
             protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001; multihop;
               ipv4 {{ table t1; igp table lsp4, igp4; import all; export none; }};
               vpn4 mpls {{ table v4; igp table lsp4; import all; export none; }};
               mpls {{ table mt; label policy prefix; }}; }}"
        )
    };
    let (path, igp) = (
        "path 192.0.2.9/32 via 10.0.0.7 mpls 100 metric 20;",
        "route 192.0.2.0/24 via 10.0.1.7 { igp_metric = 30; };",
    );
    let mut w = Wire::new(&[&STATIC, &PATHS], &config(path, igp));
    let (origin, base) = ("40010100 400200 40050400000064", "4003 04 c0000209");
    w.receive("b1", &update("", &format!("{origin}{base}"), "100a01")).unwrap();
    // 1:1 10.2.0.0/16 with the label 200
    let vpn = "900e001f 000180 0c 0000000000000000 c0000209 00 68 000c81 0000000100000001 0a02";
    w.receive("b1", &update("", &format!("{origin}{vpn}"), "")).unwrap();
    let routes = |w: &mut Wire| ["t1", "v4", "mt"].map(|t| w.show(&format!("table {t}")).join("|"));
    let is = |w: &mut Wire, expected: [&str; 3]| assert_eq!(routes(w), expected);
    let through_path = [
        "10.1.0.0/16          unicast [b1 from 10.0.0.2] * (100/20) [i]|\tvia 10.0.0.7 on eth0 mpls 100",
        "1:1 10.2.0.0/16 mpls 1000 unicast [b1 from 10.0.0.2] * (100/20) [i]|\tvia 10.0.0.7 on eth0 mpls 100/200",
        "1000                 unicast [b1] * (0/20) []|\tvia 10.0.0.7 on eth0 mpls 100/200",
    ];
    is(&mut w, through_path);
    w.lab.configure(&config("", igp));
    let lost = "unreachable [b1 from 10.0.0.2] (100) [i]|\tnot used: next hop 192.0.2.9 is not reachable in";
    let vpn_lost = format!("1:1 10.2.0.0/16 mpls 1000 {lost} table lsp4");
    is(
        &mut w,
        [
            "10.1.0.0/16          unicast [b1 from 10.0.0.2] * (100/30) [i]|\tvia 10.0.1.7 on eth1",
            &vpn_lost,
            "1000                 unreachable [b1] * (0) []",
        ],
    );
    w.lab.configure(&config("", ""));
    assert_eq!(routes(&mut w)[..2], [format!("10.1.0.0/16          {lost} tables lsp4, igp4"), vpn_lost]);
    w.lab.configure(&config(path, ""));
    is(&mut w, through_path);
}

/// Names of the tables for next hops of both families, for each channel.
fn igp_tables(l: &bird_testkit::Lab, proto: &str) -> Vec<String> {
    let cf = l.proto(proto).cf.clone();
    let names = |list: &[Rc<TableConfig>]| list.iter().map(|t| t.name.clone()).collect::<Vec<_>>().join(" ");
    let text = |c: &crate::config::BgpChannelConfig| {
        format!("{}: {} | {}", c.desc.name, names(&c.igp_tables.ip4), names(&c.igp_tables.ip6))
    };
    bgp_channels(&cf).map(|(_, c)| text(c)).collect()
}

#[test]
fn lists_of_tables() {
    let config = |channels: &str| {
        format!("{TABLES} protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001; multihop; {channels} }}")
    };
    let mut w = Wire::new(&[&STATIC], &config("ipv4;"));
    let mut lists = |channels: &str| {
        w.lab.configure(&config(channels));
        igp_tables(&w.lab, "b1")
    };
    assert_eq!(lists("ipv4;"), ["ipv4: master4 | "]);
    // Tables of the other family do not replace those given before, others of the same family do.
    assert_eq!(
        lists("ipv4 { extended next hop; igp table lsp4, lsp6, igp4, master6; igp table master4; igp table igp4, lsp4; };"),
        ["ipv4: igp4 lsp4 | lsp6 master6"]
    );
    // The channel of the other family has the same tables, unless it has its own.
    assert_eq!(
        lists("ipv4 { extended next hop; igp table lsp4, igp4, lsp6; }; ipv6 { extended next hop; igp table master4; };"),
        ["ipv4: lsp4 igp4 | lsp6", "ipv6: master4 | master6"]
    );
    assert_eq!(
        lists("ipv4 { table t1; extended next hop; igp table lsp4, igp4; }; ipv6 { extended next hop; };"),
        ["ipv4: lsp4 igp4 | master6", "ipv6: lsp4 igp4 | master6"]
    );
    let mut error = |channels: &str| w.lab.config_error(&config(channels));
    assert_eq!(error("ipv4 { igp table lsp4, lsp6; };"), "Mismatched IGP table type");
    assert_eq!(error("ipv4 { igp table lsp4, v4; };"), "Mismatched IGP table type");
    assert_eq!(error("ipv4 { igp table lsp4, igp4, lsp4; };"), "IGP table lsp4 is given twice");
    assert!(error("ipv4 { igp table lsp4,; };").contains("syntax error"));
}

/// Every change of the list needs another session, as the routes have entries for the old one.
#[test]
fn changed_lists() {
    let config = |list: &str| {
        format!(
            "{TABLES} protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001; multihop;
               ipv4 {{ table t1; igp table {list}; }}; }}"
        )
    };
    let mut w = Wire::new(&[], &config("lsp4, igp4"));
    let mut is_restarted = |list: &str| {
        w.lab.log();
        w.lab.configure(&config(list));
        w.lab.log().iter().any(|m| m.contains("Restarting protocol b1"))
    };
    let lists = ["lsp4, igp4", "igp4, lsp4", "igp4", "igp4", "igp4, master4", "igp4, master4"];
    assert_eq!(lists.map(&mut is_restarted), [false, true, true, false, true, false]);
}
