//! Received messages and routes made from them.

use bird_core::prelude::*;
use super::{hex, update, Wire};
use bird_proto_static::STATIC;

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
        external("ipv4 mpls { table master4; import all; export none; multiple labels always; }; mpls { label policy prefix; };");
    assert_eq!(w.receive("b1", &msg), Ok(()));
    assert_eq!(
        w.lab.routes("master4"),
        [
            // More than BIRD 2.20 accepts
            "10.0.0.0/8 unicast 10.0.0.2%eth0 mpls 100/100/100/100/100/100/100/100/100 [b1]",
            "11.0.0.0/8 unicast 10.0.0.2%eth0 [b1]",
            "12.0.0.0/8 unicast 10.0.0.2%eth0 mpls 100/200 [b1]",
            "13.0.0.0/8 unicast 10.0.0.2%eth0 mpls 100 [b1]",
            "14.0.0.0/8 unreachable [b1]",
            // Explicit null
            "15.0.0.0/8 unicast 10.0.0.2%eth0 mpls 0 [b1]",
        ]
    );
    assert_eq!(w.lab.log(), ["b1: Reserved MPLS label (7)"]);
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

/// Which IP prefix routes tell how to forward packets, by table 1 in RFC 9136 3.2.
#[test]
fn evpn_ip_prefix() {
    let config = format!(
        "{TABLES} protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001;
           evpn {{ import all; export none; }}; }}"
    );
    let mut w = Wire::new(&[], &config);
    let mut check = |ip6: bool,
                     (esi, gateway, label): (bool, bool, &str),
                     more: &str,
                     error: Option<&str>| {
        let msg = |esi: bool, gateway: bool, label: &str, more: &str| {
            let esi = if esi { "00112233445566778899" } else { "00000000000000000000" };
            let head = format!("0000fde800000001 {esi} 00000005").replace(' ', "");
            let (len, net, router) = match ip6 {
                true => ("3a", "3020010db8000100000000000000000000", "20010db8000000000000000000000009"),
                false => ("22", "180a010200", "0a000009"),
            };
            let router = if gateway { router } else { &"0".repeat(router.len()) };
            let nets = format!("05{len}{head}{net}{router}{label}");
            let base = "40010100 400200 40050400000064";
            update("", &format!("{base}{}{more}", reach("0019 46", "0a000002", &nets)), "")
        };
        // It replaces a good one.
        assert_eq!(w.receive("b1", &msg(false, false, "000640", "")), Ok(()));
        assert_eq!((w.lab.routes("ev").len(), w.lab.log()), (1, vec![]));
        assert_eq!(w.receive("b1", &msg(esi, gateway, label, more)), Ok(()));
        let net = if ip6 { "2001:db8:1::/48" } else { "10.1.2.0/24" };
        let error = error.map(|e| format!("b1: Invalid route evpn prefix 65000:1 5 {net} withdrawn - {e}"));
        assert_eq!(w.lab.routes("ev").len(), usize::from(error.is_none()), "{ip6} {esi} {gateway} {more}");
        assert_eq!(w.lab.log(), Vec::from_iter(error));
    };
    let mac = |mac: &str| format!("c01008 0603{mac}");
    let (no_mac, unicast, zero) = (String::new(), mac("020000000001"), mac("000000000000"));
    let (multicast, broadcast) = (mac("01005e000001"), mac("ffffffffffff"));
    let (nothing, two) = (Some("neither label nor overlay index"), Some("both gateway and ESI"));
    let bad = |mac: &str| format!("invalid MAC address {mac} of the router");
    let (bad_1, bad_2) = (bad("01:00:5e:00:00:01"), bad("ff:ff:ff:ff:ff:ff"));
    // The last label is the VNI 1.
    for (ip6, label) in [false, true].into_iter().flat_map(|i| ["000000", "000640", "000001"].map(|l| (i, l)))
    {
        let without = nothing.filter(|_| label == "000000");
        for (esi, gateway, more, error) in [
            (true, false, &no_mac, None),
            (true, false, &unicast, None),
            (true, false, &multicast, Some(&bad_1[..])),
            (false, true, &no_mac, None),
            // The MAC address does not matter with a gateway.
            (false, true, &unicast, None),
            (false, true, &broadcast, None),
            (false, false, &unicast, None),
            (false, false, &no_mac, without),
            (false, false, &zero, without),
            (false, false, &multicast, Some(&bad_1[..])),
            (false, false, &broadcast, Some(&bad_2[..])),
            (true, true, &no_mac, two),
            (true, true, &unicast, two),
        ] {
            check(ip6, (esi, gateway, label), more, error);
        }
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

/// RFC 4271 9.1.2: a route is not used and not announced until its next hop is resolvable.
#[test]
fn unresolved_next_hop() {
    let config = |option: &str| {
        format!(
            "ipv4 table master4; ipv4 table ti;
             protocol static s1 {{ ipv4 {{ table ti; }}; route 10.9.0.0/24 via 10.0.0.9; }}
             protocol static s2 {{ ipv4 {{ preference 50; }}; route 10.1.3.0/24 blackhole; }}
             protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
                ipv4 {{ gateway recursive; igp table ti; import all; export none; {option} }}; }}
             protocol bgp b2 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003;
                ipv4 {{ import none; export all; }}; }}"
        )
    };
    let mut w = Wire::new(&[&STATIC], &config(""));
    w.lab.command("disable s1");
    w.sent("b2");
    let lines = |w: &mut Wire| {
        let lines = w.show("where proto = \"b1\"");
        let mut routes: Vec<String> = lines.chunks(2).map(|l| l.join("\n")).collect();
        routes.sort();
        routes
    };
    let msg = update("", &BASE.replace("0a000002", "0a090001"), "180a0102 180a0103");
    w.receive("b1", &msg).unwrap();
    let reason = "[b1 from 10.0.0.2] (100) [AS65002i]\n\tnot used: next hop 10.9.0.1 is not reachable in table ti";
    assert_eq!(
        lines(&mut w),
        [
            format!("10.1.2.0/24          unreachable {reason}"),
            format!("10.1.3.0/24          unreachable {reason}")
        ]
    );
    assert_eq!(w.show("primary"), ["10.1.3.0/24          blackhole [s2] * (50)"]);
    let info = w.lab.cli("show protocols all b1");
    assert!(info.contains("2 imported, 0 exported, 0 preferred"), "{info}");
    assert!(info.contains("Not used:       2 without a reachable next hop"), "{info}");
    assert_eq!(w.sent("b2"), [[0u8; 0]; 0]);

    // The way appears and disappears.
    w.lab.command("enable s1");
    let used = ["10.1.2.0/24 unicast 10.0.0.9%eth0 [b1]", "10.1.3.0/24 unicast 10.0.0.9%eth0 [b1]"];
    assert_eq!(w.lab.routes("master4")[..2], used);
    assert_eq!(w.show("primary").iter().filter(|l| l.contains("[b1 from 10.0.0.2] *")).count(), 2);
    assert!(!w.lab.cli("show protocols all b1").contains("Not used"));
    assert_eq!(w.sent("b2").len(), 1);
    w.lab.command("disable s1");
    // 10.1.3.0/24 has another route.
    let sent = w.sent("b2");
    assert!(sent.contains(&update("180a0102", "", "")) && sent.len() == 2, "{sent:02x?}");

    // The old behaviour
    w.lab.configure(&config("allow unresolved next hop;"));
    w.lab.command("disable s1");
    let mut primary = w.show("primary");
    primary.sort();
    assert!(primary[0].starts_with("10.1.2.0/24          unreachable [b1 from 10.0.0.2] *"), "{primary:?}");
    assert_eq!(primary.len(), 2);
    assert!(!w.sent("b2").is_empty());
    w.lab.configure(&config(""));
    w.lab.command("disable s1");
    assert_eq!(w.show("primary").len(), 1);
}

/// RFC 1812 5.3.12.3: a next hop on another interface than that of the session is lost with
/// it.
#[test]
fn next_hop_on_another_interface() {
    for option in ["", "import table;"] {
        next_hop_elsewhere(option);
    }
}
fn next_hop_elsewhere(option: &str) {
    let mut w = Wire::new(
        &[],
        &format!("protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; ipv4 {{ import all; export none; {option} }}; }}"),
    );
    // Routes from the import table are the same as if they were received now.
    let reload = |w: &mut Wire| {
        if !option.is_empty() {
            let reply = w.lab.command("reload in b1");
            assert!(reply.contains("reloading"), "{reply}");
        }
    };
    w.receive("b1", &update("", &BASE.replace("0a000002", "0a000105"), "180a0102")).unwrap();
    w.receive("b1", &update("", BASE, "180a0103")).unwrap();
    let used = |w: &mut Wire| w.show("primary").iter().filter(|l| l.contains("[b1")).count();
    assert_eq!(used(&mut w), 2);
    reload(&mut w);
    w.lab.iface_delete("eth1");
    assert_eq!(used(&mut w), 1);
    let text = w.show("10.1.2.0/24").join("\n");
    assert!(text.ends_with("via 10.0.1.5 on eth1\n\tnot used: next hop 10.0.1.5 is not reachable"), "{text}");
    reload(&mut w);
    assert_eq!(used(&mut w), 1);
    w.lab.iface("eth1", 2, &["10.0.1.1/24"]);
    assert_eq!(used(&mut w), 2);
    // This is another interface now, although it has the same name.
    reload(&mut w);
    assert_eq!(used(&mut w), 2);
    // The interface stays, but the address is not connected.
    w.lab.iface("eth1", 2, &["10.0.7.1/24"]);
    assert_eq!(used(&mut w), 1);
    reload(&mut w);
    assert_eq!(used(&mut w), 1);
    w.lab.iface("eth2", 3, &["10.0.1.1/24"]);
    reload(&mut w);
    assert_eq!(used(&mut w), 2);
    assert!(w.lab.routes("master4")[0].contains("10.0.1.5%eth2"), "{:?}", w.lab.routes("master4"));
}

/// The option `check link` concerns the link of any next hop. It is not for sessions with `multihop`.
#[test]
fn link_of_next_hops() {
    let direct = "gateway direct; import all;";
    let filter = "import filter { gw = bgp_next_hop; accept; };";
    for (option, channel, expected) in [
        ("", direct, 1),
        ("check link off;", direct, 2),
        ("check link off;", filter, 2),
        ("multihop;", filter, 1),
    ] {
        let mut w = Wire::new(
            &[],
            &format!(
                "protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; {option}
                   ipv4 {{ {channel} export none; }}; }}"
            ),
        );
        w.receive("b1", &update("", &BASE.replace("0a000002", "0a000105"), "180a0102")).unwrap();
        w.receive("b1", &update("", BASE, "180a0103")).unwrap();
        assert_eq!(w.show("primary").iter().filter(|l| l.contains("[b1")).count(), 2);
        w.lab.iface_flags("eth1", 2, IfFlags::ADMIN_UP, &["10.0.1.1/24"]);
        assert_eq!(w.show("primary").iter().filter(|l| l.contains("[b1")).count(), expected, "{option}");
    }
}

/// RFC 6811 2, RFC 8481 4: our AS is the origin of routes whose path does not leave it.
#[test]
fn validation_of_own_routes() {
    let config = |session: &str, asn: u32| {
        format!(
            "ipv4 table master4; roa4 table r4;
             protocol static roas {{ roa4 {{ table r4; }}; route 10.1.0.0/16 max 24 as {asn}; }}
             protocol static own {{ ipv4 {{ export none; }}; route 10.1.9.0/24 blackhole; }}
             filter mark {{
                case roa_check(r4) {{ ROA_VALID: preference = 110; ROA_INVALID: preference = 120; }}
                accept;
             }}
             protocol bgp b1 {{ {session} allow as sets;
                ipv4 {{ import filter mark; export none; allow unresolved next hop; }}; }}
             protocol bgp b2 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003;
                ipv4 {{ import none; export where source = RTS_STATIC && roa_check(r4) = ROA_VALID; }}; }}"
        )
    };
    let internal = "local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001;";
    let external = "local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;";
    let member = "local 10.0.0.1 as 65011; neighbor 10.0.0.2 as 65012; confederation 65001; confederation member yes;";
    let same_member = member.replace("65012", "65011");
    // 65007, a set with it, and AS_CONFED_SEQUENCE with 65012
    let (empty, sequence, set) = ("400200", "40020602010000fdef", "40020c02010000000701010000fdef");
    let confed = "40020603010000fdf4";
    // The option `enforce first as` is off, so an external neighbor may send an empty path.
    for (session, path, asn, preference) in [
        (internal, empty, 65001, 110),
        (internal, empty, 65002, 120),
        (internal, sequence, 65007, 110),
        (internal, set, 65007, 120),
        (external, empty, 65001, 120),
        (external, sequence, 65007, 110),
        (&same_member, empty, 65001, 110),
        (member, confed, 65001, 110),
        (member, confed, 65012, 120),
    ] {
        let mut w = Wire::new(&[&STATIC], &config(session, asn));
        let local_pref = if session == external { "" } else { "40050400000064" };
        w.receive("b1", &update("", &format!("40010100 {path} 4003040a000002 {local_pref}"), "180a0102")).unwrap();
        let text = w.show("10.1.2.0/24").join("\n");
        assert!(text.contains(&format!("({preference}")), "{session} {path} {asn}: {text} {:?}", w.lab.log());
        // Routes of other protocols, which have no path
        assert_eq!(w.sent("b2").len(), (asn == 65001) as usize, "{:?}", w.lab.log());
        let exported = w.show("export b2").len();
        assert_eq!(exported, (asn == 65001) as usize);
    }
}

/// A label stays while the next hop of its route is not resolvable, so neighbors get the same one
/// when it is again.
#[test]
fn labels_of_unresolved_routes() {
    let config = format!(
        "{TABLES} protocol static igp1 {{ ipv4 {{ table master4; }}; route 10.9.0.0/16 via 10.0.0.7; }}
         protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001; multihop;
           vpn4 mpls {{ table v4; import all; export none; igp table master4; }};
           mpls {{ table mt; label policy prefix; }}; }}"
    );
    let mut w = Wire::new(&[&STATIC], &config);
    w.lab.command("disable igp1");
    // 65000:1 10.1.2.0/24 with the label 100
    let net = "70000641 0000fde800000001 0a0102";
    let path = "40010100 400200 40050400000064";
    let msg = update("", &format!("{path}{}", reach("0001 80", "00000000000000000a090001", net)), "");
    w.receive("b1", &msg).unwrap();
    let label = |w: &Wire| {
        let route = w.lab.table("v4").fib.iter().next()?.routes.first()?.clone();
        Some((route.attrs.eattrs.find(EA_MPLS_LABEL)?.val.int(), route.is_valid()))
    };
    let (first, is_valid) = label(&w).unwrap();
    assert!(!is_valid && w.lab.table("v4").rt_count == 1);
    for _ in 0..2 {
        w.lab.command("enable igp1");
        assert_eq!(label(&w), Some((first, true)));
        assert_eq!(w.lab.routes("mt"), [format!("{first} unicast 10.0.0.7%eth0 mpls 100 [b1]")]);
        w.lab.command("disable igp1");
        assert_eq!(label(&w), Some((first, false)));
    }
    let gone = update("", &format!("800f{:02x}0001 80{net}", 3 + 15).replace(' ', ""), "");
    w.receive("b1", &gone).unwrap();
    assert_eq!((w.lab.routes("v4").len(), w.lab.routes("mt").len()), (0, 0), "{:?}", w.lab.log());
}
