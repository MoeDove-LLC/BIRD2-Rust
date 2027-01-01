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

/// The gateway of a path knows neither our routes nor labels which it has given to others, so neighbors get
/// our address and our label. RFC 8277 3.2.2: a label belongs to the next hop.
#[test]
fn paths_are_not_passed_on() {
    let announced = |source: &str, asn: u32, channel: &str, options: &str| {
        let family = channel.split(' ').collect::<Vec<_>>();
        let config = format!(
            "{TABLES} mpls domain m2; mpls table mt2;
             protocol paths ldp2 {{ ipv4 {{ table lsp4; }};
               path 192.0.2.9/32 via 10.0.0.7 mpls 100; path 192.0.2.8/32 via 10.0.0.8; }}
             {source}
             protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as {asn};
               {channel} {{ table t1; import none; export all; {options} }}; mpls {{ table mt; domain md; }}; }}
             protocol bgp b2 {{ local 10.0.0.2 as {asn}; neighbor 10.0.0.1 as 65001; router id 10.0.0.2; multihop;
               {channel} {{ table t2; import all; export none; allow unresolved next hop; }}; mpls {{ table mt2; domain m2; }}; }}"
        );
        assert!(family.len() <= 2);
        let mut w = Wire::new(&[&STATIC, &PATHS], &config);
        w.pass("b1", "b2");
        let text = w.show("table t2 all").join("\n");
        let of =
            |name: &str| text.lines().find_map(|a| a.trim().strip_prefix(name)).unwrap_or("none").to_string();
        (of("BGP.next_hop: "), of("BGP.mpls_label_stack: "))
    };
    let is = |nh: &str, label: &str| (nh.to_string(), label.to_string());
    let fixed = |route: &str| {
        format!(
            "protocol static s1 {{ ipv4 {{ table t1; }}; mpls {{ table mt; domain md; }}; igp table lsp4, igp4; {route} }}
             protocol static igp1 {{ ipv4 {{ table igp4; }}; route 192.0.2.0/24 via 10.0.0.9; }}"
        )
    };
    let paths = |path: &str| {
        format!("protocol paths ldp1 {{ ipv4 {{ table t1; }}; path 192.0.2.9/32 via 10.0.0.7 {path}; }}")
    };
    for asn in [65001, 65002] {
        // A path itself, also when the next router is its end
        for path in ["mpls 100", ""] {
            assert_eq!(
                announced(&paths(&format!("{path} metric 5 label 17")), asn, "ipv4 mpls", ""),
                is("10.0.0.1", "17")
            );
        }
        // A route which goes over a path to its next hop
        let route = fixed("route 10.1.0.0/16 recursive 192.0.2.9;");
        assert_eq!(announced(&route, asn, "ipv4 mpls", ""), is("10.0.0.1", "1000"));
        assert_eq!(announced(&route, asn, "ipv4", ""), is("10.0.0.1", "none"));
        // Without labels, or with those of the route only, the gateway is right as before.
        for (route, nh, label) in [
            ("recursive 192.0.2.8 mpls 77", "10.0.0.8", "77"),
            ("recursive 192.0.2.7", "10.0.0.9", "3"),
            ("recursive 192.0.2.7 mpls 77", "10.0.0.9", "77"),
            ("via 10.0.0.9 mpls 77", "10.0.0.9", "77"),
        ] {
            let route = fixed(&format!("route 10.1.0.0/16 {route};"));
            assert_eq!(announced(&route, asn, "ipv4 mpls", ""), is(nh, label));
            // The gateway does not know packets without its label.
            let plain = if label == "3" { nh } else { "10.0.0.1" };
            assert_eq!(announced(&route, asn, "ipv4", ""), is(plain, "none"));
        }
    }
}

/// RFC 8277 3.2.2: a route with our address has our label. Without one, packets would come with what is below and get to
/// our own table, so the route is not sent when we cannot send the gateway because it leads over a path. That happens to
/// routes of a VPN without the channel `mpls`, and to paths when there are no free labels.
#[test]
fn routes_without_own_label() {
    let sent = |channel: &str, source: &str, options: &str| {
        let table = if channel.starts_with("vpn4") { "v4" } else { "t1" };
        let config = format!(
            "{TABLES}
             protocol paths ldp1 {{ ipv4 {{ table lsp4; }};
               path 192.0.2.9/32 via 10.0.0.7 mpls 100; path 192.0.2.8/32 via 10.0.0.8; }}
             {source}
             protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001;
               {channel} {{ table {table}; import none; export all; {options} }}; }}"
        );
        let mut w = Wire::new(&[&STATIC, &PATHS], &config);
        let msgs = w.sent("b1").concat();
        // Next hop and label. The last one is implicit null.
        let known = ["0a000001 003e81", "0a000008 0012c1", "0a000009 0012c1", "0a000001 000031"];
        let found = known.iter().position(|text| {
            let (nh, label) = text.split_once(' ').unwrap();
            let text = match table {
                "v4" => format!("{nh} 00 68 {label} 00000001 00000001 0a01"),
                _ => format!("{nh} 00 38 {label} c0000207"),
            };
            let text = super::hex(&text);
            msgs.windows(text.len()).any(|x| x == text)
        });
        let refused = "b1: This router has no MPLS label for the route";
        (found, w.lab.log().iter().any(|m| m == refused))
    };
    let vpn = |mpls: &str, via: &str, options: &str| {
        let route = format!("route 1:1 10.1.0.0/16 {via} mpls 300;");
        let source = format!("protocol static s1 {{ vpn4 {{ table v4; }}; {mpls} igp table lsp4; {route} }}");
        sent("vpn4 mpls", &source, options)
    };
    let (own, none) = ("mpls { table mt; domain md; };", "");
    let gateways = ["recursive 192.0.2.9", "recursive 192.0.2.8", "via 10.0.0.9"];
    let (is_sent, is_refused) = (|place| (Some(place), false), (None, true));
    assert_eq!(gateways.map(|g| vpn(own, g, "")), [0, 1, 2].map(is_sent));
    assert_eq!(gateways.map(|g| vpn(own, g, "next hop self;")), [0; 3].map(is_sent));
    // The label of the static route belongs to the next hop itself.
    assert_eq!(gateways.map(|g| vpn(none, g, "")), [is_refused, is_sent(1), is_sent(2)]);
    // Without a path, implicit null is sent as the original does.
    assert_eq!(gateways.map(|g| vpn(none, g, "next hop self;")), [is_refused, is_sent(3), is_sent(3)]);

    // A path of our own for another provider, with our label 1000 or without one. It may lead to the very next router.
    let path = |path: &str| {
        let source = format!("protocol paths ldp2 {{ ipv4 {{ table t1; }}; path 192.0.2.7/32 {path}; }}");
        sent("ipv4 mpls", &source, "next hop self;")
    };
    assert_eq!(path("via 10.0.0.7 mpls 100 label 1000"), is_sent(0));
    assert_eq!(["via 10.0.0.7 mpls 100", "via 10.0.0.7"].map(path), [is_refused; 2]);
    // Packets to a usual network have no labels below ours, whether it is here or behind a path. Our table adds those of the path
    // then. One which has a label itself may be the way to a service.
    let usual = |route: &str| {
        let route = format!("route 192.0.2.7/32 {route};");
        let source = format!("protocol static s2 {{ ipv4 {{ table t1; }}; igp table lsp4; {route} }}");
        sent("ipv4 mpls", &source, "next hop self;")
    };
    assert_eq!(["blackhole", "recursive 192.0.2.9", "recursive 192.0.2.8"].map(usual), [is_sent(3); 3]);
    assert_eq!(usual("recursive 192.0.2.9 mpls 300"), is_refused);
}

/// The same for routes from another neighbor: one of a labelled family is a path, also with implicit null, and one without labels is not.
#[test]
fn received_routes_without_own_label() {
    let sent = |family: &str, nlri: &str| {
        let config = format!(
            "{TABLES}
             protocol paths ldp1 {{ ipv4 {{ table lsp4; }}; path 192.0.2.9/32 via 10.0.0.7 mpls 100; }}
             protocol bgp b0 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65001; multihop;
               {family} {{ table t1; igp table lsp4; import all; export none; }}; }}
             protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
               ipv4 mpls {{ table t1; import none; export all; }}; }}"
        );
        let mut w = Wire::new(&[&PATHS], &config);
        let base = "40010100 400200 40050400000064";
        let update = match family {
            "ipv4" => update("", &format!("{base} 400304 c0000209"), nlri),
            _ => update("", &format!("{base} 900e000f 000104 04 c0000209 00 {nlri}"), ""),
        };
        w.receive("b0", &update).unwrap();
        let msgs = w.sent("b1").concat();
        // Our address and implicit null
        let text = super::hex("0a000001 00 28 000031 0a01");
        msgs.windows(text.len()).any(|x| x == text)
    };
    assert!(sent("ipv4", "10 0a01"));
    assert!(!sent("ipv4 mpls", "28 0012c1 0a01") && !sent("ipv4 mpls", "28 000031 0a01"));
}

/// A path which loses its label is withdrawn from the neighbor, and announced again when it has one.
#[test]
fn a_label_which_comes_and_goes() {
    for options in ["", "add paths tx;"] {
        let config = |label: &str| {
            format!(
                "{TABLES} protocol paths p {{ ipv4 {{ table t1; }}; path 192.0.2.7/32 via 10.0.0.7 mpls 100 {label}; }}
                 protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
                   ipv4 mpls {{ table t1; import none; export all; {options} }}; }}"
            )
        };
        let mut w = Wire::new(&[&PATHS], &config("label 1000"));
        let text = |w: &mut Wire| {
            let msgs = w.sent("b1");
            // Type code of MP_REACH_NLRI or MP_UNREACH_NLRI, with the number of the family
            let has = |code: u8| {
                msgs.iter().any(|m| m.windows(7).any(|x| (x[0], x[1], &x[4..]) == (0x90, code, &[0, 1, 4])))
            };
            let has_label = |l: &str| msgs.concat().windows(3).any(|x| x == super::hex(l));
            (has(14), has(15), has_label("003e81"), has_label("000031"))
        };
        assert_eq!(text(&mut w), (true, false, true, false), "{options}");
        w.lab.configure(&config(""));
        assert_eq!(text(&mut w), (false, true, false, false), "{options}");
        w.lab.configure(&config("label 1000"));
        assert_eq!(text(&mut w), (true, false, true, false), "{options}");
    }
}
