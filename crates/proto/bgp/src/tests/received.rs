//! Received messages and routes made from them.

use bird_core::prelude::*;
use super::{hex, update, Wire};

const BASE: &str = "40010100 40020602010000fdea 4003040a000002";
const TABLES: &str = "ipv4 table master4 { trie; }; ipv6 table master6; vpn4 table v4; flow4 table f4; evpn table ev; mpls domain md; mpls table mt;";

/// One external session with the given channels.
fn external(channels: &str) -> Wire {
    let config = format!(
        "{TABLES} protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; {channels} }}"
    );
    Wire::new(&[], &config)
}
fn ipv4() -> Wire {
    external("ipv4 { import all; export none; };")
}
/// Attribute with networks of another family.
fn reach(af: &str, next_hop: &str, nets: &str) -> String {
    let (nh, nets) = (hex(next_hop), hex(nets));
    let body = [&hex(af)[..], &[nh.len() as u8], &nh, &[0], &nets].concat();
    let text: String = body.iter().map(|b| format!("{b:02x}")).collect();
    format!("900e{:04x}{text}", body.len())
}

#[test]
fn announcement_and_withdrawal() {
    let mut w = ipv4();
    assert_eq!(w.receive("b1", &update("", BASE, "180a0102 180a0103")), Ok(()));
    let route = |net: &str| format!("{net} unicast 10.0.0.2%eth0 [b1]");
    assert_eq!(w.lab.routes("master4"), [route("10.1.2.0/24"), route("10.1.3.0/24")]);
    // One is withdrawn, one replaced.
    let other = BASE.replace("0a000002", "0a000003");
    assert_eq!(w.receive("b1", &update("180a0102", &other, "180a0103")), Ok(()));
    assert_eq!(w.lab.routes("master4"), ["10.1.3.0/24 unicast 10.0.0.3%eth0 [b1]"]);
    // Present in both parts: it is announced.
    assert_eq!(w.receive("b1", &update("180a0103 180a0104", BASE, "180a0103")), Ok(()));
    assert_eq!(w.lab.routes("master4"), [route("10.1.3.0/24")]);
    assert!(w.lab.log().is_empty());

    // Text of a route
    let show = w.show("all");
    let text = show.join("\n");
    assert!(show[0].contains("[b1] * (100) [AS65002i]"), "{text}");
    for line in ["BGP.origin: IGP", "BGP.as_path: 65002", "BGP.next_hop: 10.0.0.2", "BGP.local_pref: 100"] {
        assert!(text.contains(line), "{line}: {text}");
    }
}

/// A network may come by several families of one session to the same table.
#[test]
fn families_with_a_common_table() {
    for (options, nlri, id) in [("", "180a0102", 0), ("add paths rx;", "00000007 180a0102", 7)] {
        let mut w = external(&format!(
            "ipv4 {{ import all; export none; {options} }};
             ipv4 multicast {{ import where bgp_next_hop = 10.0.0.3; export none; {options} }};"
        ));
        let unicast = "10.1.2.0/24 unicast 10.0.0.2%eth0 [b1]";
        let multicast = "10.1.2.0/24 unicast 10.0.0.3%eth0 [b1]";
        let receive = |w: &mut Wire, body: &[u8], expected: &[&str]| {
            w.receive("b1", body).unwrap();
            let routes = w.lab.routes("master4");
            assert_eq!(routes, expected);
            // Each route is accounted to the channel which has imported it.
            for (name, route) in [("ipv4", unicast), ("ipv4-mc", multicast)] {
                let ch = w.lab.core.proto_find_channel_by_name(w.lab.proto("b1").id, name).unwrap();
                let count = routes.iter().filter(|r| *r == route).count();
                assert_eq!(w.lab.core.channels[ch].stats.imp_routes, count as u32, "{name}");
            }
        };
        let mp = |hop: &str| update("", &format!("{} 40010100 40020602010000fdea", reach("000102", hop, nlri)), "");
        receive(&mut w, &update("", BASE, nlri), &[unicast]);
        receive(&mut w, &mp("0a000003"), &[unicast, multicast]);
        let ids = w.lab.table("master4").fib.iter().flat_map(|n| n.routes.iter()).map(|r| r.src.path_id());
        assert!(ids.eq([id, id]));
        // Rejected by the filter
        receive(&mut w, &mp("0a000004"), &[unicast]);
        receive(&mut w, &mp("0a000003"), &[unicast, multicast]);
        receive(&mut w, &update(nlri, "", ""), &[multicast]);
    }
}

/// The number before `L` in traces is the path identifier of the neighbor, as in the original, not the
/// number of the source.
#[test]
fn traces_of_families_with_a_common_table() {
    let mut w = external(
        "debug all; ipv4 { import all; export none; }; ipv4 multicast { import all; export none; };",
    );
    w.lab.log();
    let more = format!("{} 40010100 40020602010000fdea", reach("000102", "0a000003", "180a0102"));
    w.receive("b1", &update("", &more, "")).unwrap();
    let log = w.lab.log();
    let added: Vec<_> = log.iter().filter(|l| l.contains("added [best] 10.1.2.0/24")).collect();
    assert!(added.len() == 1 && added[0].contains("10.1.2.0/24 0L "), "{added:?}");
}

/// The same in `show damping`, whose column has ten characters.
#[test]
fn damping_of_families_with_a_common_table() {
    let mut w = external(
        "ipv4 { import all; export none; }; ipv4 multicast { import all; export none; import damping; };",
    );
    let more = format!("{} 40010100 40020602010000fdea", reach("000102", "0a000003", "180a0102"));
    w.receive("b1", &update("", &more, "")).unwrap();
    w.receive("b1", &update("", "800f07 000102 180a0102", "")).unwrap();
    let shown = w.lab.cli("show damping");
    let row = shown.lines().find(|l| l.contains("10.1.2.0/24")).unwrap();
    assert_eq!(row.split_whitespace().nth(1), Some("0"), "{shown}");
}

#[test]
fn malformed_messages() {
    let mut w = ipv4();
    let good = update("", BASE, "180a0102");
    for (body, code) in [
        // Lengths of parts
        (hex("0005 180a0102 0000"), 1),
        (hex("0000 0005 40010100"), 1),
        // Networks
        (update("210a01020300", "", ""), 10),
        (update("180a01", "", ""), 1),
        (update("", BASE, "180a01"), 1),
        // An error without announced networks
        (update("180a0102", "40010103", ""), 1),
    ] {
        assert_eq!(w.receive("b1", &good), Ok(()));
        assert_eq!(w.receive("b1", &body), Err(code), "{body:02x?}");
    }
    w.lab.log();
    // Too short for both lengths
    assert_eq!(w.receive("b1", &[0, 0, 0]), Err(2));

    // Wrong attributes withdraw networks.
    assert_eq!(w.receive("b1", &update("", &format!("{BASE}80040100"), "180a0102")), Ok(()));
    assert_eq!(w.lab.routes("master4"), [""; 0]);
    assert_eq!(
        w.lab.log(),
        [
            "b1: Malformed MULTI_EXIT_DISC attribute - invalid length (1)",
            "b1: Invalid route 10.1.2.0/24 withdrawn"
        ]
    );
    // Loops do it silently.
    assert_eq!(w.receive("b1", &good), Ok(()));
    let own = BASE.replace("40020602010000fdea", "40020a02020000fdea0000fde9");
    assert_eq!(w.receive("b1", &update("", &own, "180a0102")), Ok(()));
    assert_eq!((w.lab.routes("master4").len(), w.lab.log().len()), (0, 0));
    // An unknown family
    assert_eq!(w.receive("b1", &update("", &reach("0002 80", "", ""), "")), Ok(()));
    let text = format!("{BASE}{}", reach("0002 80", &"00".repeat(24), "00"));
    assert_eq!(w.receive("b1", &update("", &text, "180a0102")), Ok(()));
    assert_eq!(w.lab.log(), ["b1: Unexpected AF <2/128> in UPDATE"]);
    assert_eq!(w.lab.routes("master4").len(), 1);
}

/// Networks which do not belong to a table of routes are refused by the core.
#[test]
fn unusual_networks() {
    let mut w = ipv4();
    // 224.0.0.0/8, 127.0.0.0/8
    assert_eq!(w.receive("b1", &update("", BASE, "08e0 087f 080b")), Ok(()));
    assert_eq!(w.lab.routes("master4"), ["11.0.0.0/8 unicast 10.0.0.2%eth0 [b1]"]);
    assert_eq!(
        w.lab.log(),
        [
            "Ignoring bogus route 224.0.0.0/8 received via b1",
            "Ignoring bogus route 127.0.0.0/8 received via b1"
        ]
    );
}

#[test]
fn next_hops() {
    let mut w = external("ipv4 { import all; export none; }; ipv6 { import all; export none; };");
    let mut check = |attrs: &str, nets: &str, expected: &[&str], log: &[&str]| {
        w.lab.log();
        assert_eq!(w.receive("b1", &update("", attrs, nets)), Ok(()), "{attrs}");
        let routes = [w.lab.routes("master4"), w.lab.routes("master6")].concat();
        assert_eq!(
            (&routes[..], &w.lab.log()[..]),
            (
                &expected.iter().map(|s| s.to_string()).collect::<Vec<_>>()[..],
                &log.iter().map(|s| s.to_string()).collect::<Vec<_>>()[..]
            ),
            "{attrs}"
        );
        // Clean up.
        w.receive("b1", &update("180a0102", "800f08 000201 2020010db8", "")).unwrap();
    };
    let nh = |a: &str| BASE.replace("0a000002", a);
    let withdrawn = "b1: Invalid route 10.1.2.0/24 withdrawn";
    let bad = |a: &str, why: &str| (nh(a), format!("b1: Invalid NEXT_HOP attribute - {why}"));
    for (attrs, log) in [
        bad("0a000101", "address 10.0.1.1 is local"),
        bad("0a000001", "address 10.0.0.1 is local"),
        bad("0a020001", "address 10.2.0.1 not directly reachable"),
        bad("00000000", "zero address"),
        bad("e0000001", "invalid address 224.0.0.1"),
        bad("7f000001", "invalid address 127.0.0.1"),
        bad("0a0000ff", "address 10.0.0.255 not directly reachable"),
    ] {
        check(&attrs, "180a0102", &[], &[&log, withdrawn]);
    }
    // On another interface
    check(&nh("0a000105"), "180a0102", &["10.1.2.0/24 unicast 10.0.1.5%eth1 [b1]"], &[]);

    let path = "40010100 40020602010000fdea";
    let v6 = |nh: &str| format!("{path}{}", reach("0002 01", nh, "2020010db8"));
    let g = "20010db8000000000000000000000002";
    let ll = "fe800000000000000000000000000002";
    let route = |gw: &str| format!("2001:db8::/32 unicast {gw}%eth0 [b1]");
    check(&v6(g), "", &[&route("2001:db8::2")], &[]);
    check(&v6(&format!("{g}{ll}")), "", &[&route("2001:db8::2")], &[]);
    check(&v6(ll), "", &[&route("fe80::2")], &[]);
    check(
        &v6("0a000002"),
        "",
        &[],
        &[
            "b1: Invalid NEXT_HOP attribute - mismatched address family (10.0.0.2 for ipv6)",
            "b1: Invalid route 2001:db8::/32 withdrawn",
        ],
    );
    // An error of one family applies to the following one too.
    check(
        &format!("{}{}", nh("00000000"), reach("0002 01", g, "2020010db8")),
        "180a0102",
        &[],
        &[
            "b1: Invalid NEXT_HOP attribute - zero address",
            withdrawn,
            "b1: Invalid route 2001:db8::/32 withdrawn",
        ],
    );
}

#[test]
fn otc_and_aigp() {
    let run = |options: &str, attrs: &str| {
        let config =
            format!("{TABLES} protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 {options}; }}");
        let mut w = Wire::new(&[], &config);
        w.with("b1", |p, core| {
            p.remote_as = 65002;
            p.publish_info(core);
        });
        w.lab.log();
        w.receive("b1", &update("", &format!("{BASE}{attrs}"), "180a0102")).unwrap();
        let text = w.show("all").join("\n");
        let otc = text.lines().find_map(|l| l.trim().strip_prefix("BGP.otc: ")).unwrap_or("").to_string();
        (w.lab.routes("master4").len(), otc, w.lab.log().first().cloned().unwrap_or_default())
    };
    let ch = "ipv4 { import all; export none; }";
    let as_role = |role: &str, attrs: &str| run(&format!("as 65002; local role {role}; {ch}"), attrs);
    let otc = |asn: u32| format!("c02304{asn:08x}");
    let leak = "b1: Route leak detected - OTC attribute from downstream".to_string();
    assert_eq!(as_role("provider", &otc(1)), (0, "".into(), leak.clone()));
    assert_eq!(as_role("rs_server", &otc(1)), (0, "".into(), leak));
    assert_eq!(as_role("provider", ""), (1, "".into(), "".into()));
    assert_eq!(as_role("customer", ""), (1, "65002".into(), "".into()));
    assert_eq!(as_role("customer", &otc(7)), (1, "7".into(), "".into()));
    assert_eq!(as_role("peer", ""), (1, "65002".into(), "".into()));
    let mismatch = "b1: Route leak detected - OTC attribute with mismatched ASN (7)".to_string();
    assert_eq!(as_role("peer", &otc(7)), (0, "".into(), mismatch));
    // The AS number of the neighbor is known just from its OPEN.
    let external = run(&format!("external; local role peer; {ch}"), &otc(65002));
    assert_eq!(external, (1, "65002".into(), "".into()));
    let ignored =
        run("as 65002; local role provider; ipv4 { import all; export none; ignore otc; }", &otc(1));
    assert_eq!(ignored, (1, "1".into(), "".into()));

    let aigp = "801a0b01000b0000000000000005";
    let (count, _, log) = run(&format!("as 65002; {ch}"), aigp);
    assert_eq!((count, log.as_str()), (1, "b1: Discarding AIGP attribute received on non-AIGP session"));
    let (count, _, log) = run("as 65002; ipv4 { import all; export none; aigp; }", aigp);
    assert_eq!((count, log.as_str()), (1, ""));
}

/// Every route has its own labels and next hop, whatever is before it.
#[test]
fn labels() {
    let nine = format!("e8{}000641 0a", "000640".repeat(8)).replace("e8", "e0");
    let path = "40010100 40020602010000fdea";
    let nets = format!("20 000641 0d {nine} 20 000031 0b 38 000640 000c81 0c 20 000071 0e 20 000001 0f");
    let msg = update("", &format!("{path}{}", reach("0001 04", "0a000002", &nets)), "");
    let mut w =
        external("ipv4 mpls { table master4; import all; export none; }; mpls { label policy prefix; };");
    assert_eq!(w.receive("b1", &msg), Ok(()));
    assert_eq!(
        w.lab.routes("master4"),
        [
            "10.0.0.0/8 unreachable [b1]",
            "11.0.0.0/8 unicast 10.0.0.2%eth0 [b1]",
            "12.0.0.0/8 unicast 10.0.0.2%eth0 mpls 100/200 [b1]",
            "13.0.0.0/8 unicast 10.0.0.2%eth0 mpls 100 [b1]",
            "14.0.0.0/8 unreachable [b1]",
            // Explicit null
            "15.0.0.0/8 unicast 10.0.0.2%eth0 mpls 0 [b1]",
        ]
    );
    assert_eq!(w.lab.log(), ["b1: Too many MPLS labels (9)", "b1: Reserved MPLS label (7)"]);
    let text = w.show("all").join("\n");
    assert!(text.contains("BGP.mpls_label_stack: 100/200"), "{text}");
}

#[test]
fn evpn_with_recursive_next_hop() {
    let rd = "0000fde800000001";
    let esi = "00112233445566778899";
    let mac = format!("0221{rd}{esi}0000000530020000000001000 0000a").replace(' ', "");
    let imet = format!("0311{rd}00000005200a000009");
    let config = format!(
        "{TABLES} protocol static {{ ipv4 {{ table master4; }}; route 10.9.0.0/16 via 10.0.0.7; }}
         protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001; multihop;
           evpn {{ import all; export none; igp table master4; }}; }}"
    );
    for nets in [format!("{mac}{imet}"), format!("{imet}{mac}")] {
        let mut w = Wire::new(&[&bird_proto_static::STATIC], &config);
        let path = "40010100 400200 40050400000064";
        let msg = update("", &format!("{path}{}", reach("0019 46", "0a090001", &nets)), "");
        assert_eq!(w.receive("b1", &msg), Ok(()));
        assert_eq!(
            w.lab.routes("ev"),
            [
                "evpn mac 65000:1 5 02:00:00:00:00:01 * unicast 10.0.0.7%eth0 mpls 10 [b1]",
                "evpn imet 65000:1 5 10.0.0.9 unicast 10.0.0.7%eth0 [b1]",
            ]
        );
    }
}

/// Validation of flow specifications, RFC 8955 6.
#[test]
fn flowspec_validation() {
    let config = format!(
        "{TABLES}
         protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
           ipv4 {{ import all; export none; }};
           flow4 {{ import all; export none; validate; base table master4; }}; }}
         protocol bgp b2 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003;
           flow4 {{ import none; export all; }}; }}"
    );
    let mut w = Wire::new(&[], &config);
    let flow = |prefix: &str| {
        let path = "40010100 40020602010000fdea";
        update("", &format!("{path}{}", reach("0001 85", "", &format!("08 0118{prefix}038106"))), "")
    };
    assert_eq!(w.receive("b1", &update("", BASE, "100a01")), Ok(()));
    assert_eq!(w.receive("b1", &flow("0a0102")), Ok(()));
    assert_eq!(w.receive("b1", &flow("0a0202")), Ok(()));
    let valid = "flow4 { dst 10.1.2.0/24; proto 6; }";
    let invalid = "flow4 { dst 10.2.2.0/24; proto 6; }";
    assert_eq!(w.lab.routes("f4"), [format!("{valid} [b1]"), format!("{invalid} unreachable [b1]")]);
    // Only the valid one goes further.
    let n = w.sent("b2").len();
    assert_eq!(n, 1, "{} {}", w.lab.cli("show protocols all b2"), w.show("all").join("\n"));

    // Unicast routes and rules for them in messages which are processed together: the rule is
    // right from the beginning, not after another validation.
    let dest = |core: &Core, prefix: &str| {
        let f4 = core.tables.iter().find(|(_, t)| t.name == "f4").unwrap().1;
        let is_wanted = |n: &&Net| format!("{}", n.addr).contains(prefix);
        f4.fib.iter().find(is_wanted).map(|n| n.routes[0].attrs.dest)
    };
    for (body, wanted) in [(update("", BASE, "100a02"), Rtd::None), (update("100a02", "", ""), Rtd::Unreachable)] {
        let found = w.with("b1", |p, core| {
            for m in [&body, &flow("0a0203")] {
                p.rx_update(core, &Wire::packet(m)).unwrap();
            }
            core.rte_updates_done();
            dest(core, "10.2.3.0/24")
        });
        assert_eq!(found, Some(wanted));
    }
}

/// Parts of attributes which are just shown by BIRD 2.20.
#[test]
fn attributes_in_filters() {
    let rd = "0000fde800000001";
    let esi = "00".repeat(10);
    let config = "ipv4 table master4; evpn table e;
        template bgp t { local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
            ipv4 { import filter {
                print bgp_aggregator_asn, \" \", bgp_aggregator_id, \" \", bgp_aigp_metric, \" \", bgp_pmsi_type;
                bgp_aggregator_asn = 70000;
                if ! defined(bgp_aigp_metric) then bgp_aggregator_id = 1.2.3.4;
                if bgp_aigp_metric > 7 then bgp_aigp_metric = 7; else bgp_aigp_metric = 9;
                accept;
            }; export none; aigp; };
            evpn { table e; export none; import filter {
                print net.evpn_type = NET_EVPN_PREFIX, \" \", net.dst, \" \", net.ip, \" \", net.len, \" \", net.evpn_tag;
                print evpn_gateway, \" \", bgp_pmsi_type, \" \", bgp_pmsi_label, \" \", bgp_pmsi_endpoint;
                evpn_gateway = 10.0.0.77;
                accept;
            }; };
        }
        protocol bgp b1 from t {}";
    let mut w = Wire::new(&[], config);
    let mut received = |attrs: &str, nets: &str| {
        w.lab.log();
        assert_eq!(w.receive("b1", &update("", &format!("{BASE}{attrs}"), nets)), Ok(()));
        let log = w.lab.log();
        let mut attrs = w.show("all table all");
        attrs.retain_mut(|l| {
            *l = l.trim().to_string();
            ["BGP.ag", "BGP.ai", "evpn_g"].iter().any(|n| l.starts_with(n))
        });
        (log, attrs)
    };
    let (log, attrs) = received("c007080000fdea0a000009 801a0b01000b0000000000000008", "180a0102");
    assert_eq!(log, ["65002 10.0.0.9 8 (void)"]);
    assert_eq!(attrs, ["BGP.aggregator: 10.0.0.9 AS70000", "BGP.aigp: 7"]);
    // Nothing is received, both are created.
    let (log, attrs) = received("", "180a0102");
    assert_eq!(log, ["(void) (void) (void) (void)"]);
    assert_eq!(attrs, ["BGP.aggregator: 1.2.3.4 AS70000", "BGP.aigp: 9"]);
    // The metric has 64 bits.
    let (log, attrs) = received("801a0b01000b00000001000000ff", "180a0102");
    assert_eq!(log, ["(void) (void) 4294967295 (void)"]);
    assert_eq!(attrs, ["BGP.aggregator: 0.0.0.0 AS70000", "BGP.aigp: 7"]);

    let net = format!("0522{rd}{esi}00000005 18 0a010200 0a000001 000064");
    let pmsi = "c0160900060000640a000003";
    let (log, attrs) = received(&format!("{pmsi}{}", reach("0019 46", "0a000002", &net)), "");
    assert_eq!(log, ["TRUE 10.1.2.0/24 10.1.2.0 24 5", "10.0.0.1 6 100 10.0.0.3"]);
    assert_eq!(attrs[2..], ["evpn_gateway: 10.0.0.77"]);
    let error = w.lab.config_error(&config.replace("evpn_gateway =", "bgp_pmsi_endpoint ="));
    assert!(error.contains("This attribute is read-only."), "{error}");
}
