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

/// One observation can replace an interface without an intervening
/// withdrawal. Re-evaluate every path that used the old interface.
#[test]
fn replacement_rechecks_all_imported_gateways() {
    let mut w = external(
        "ipv4 { import table; export none;
             import filter {
                 gw = 192.0.2.9;
                 if ifindex = 4 || net = 10.1.4.0/24 then accept;
                 reject;
             };
         };",
    );
    w.lab.iface("exit0", 4, &["192.0.2.1/24"]);
    w.receive("b1", &update("", BASE, "180a0102 180a0103 180a0104")).unwrap();
    let accepted = [
        "10.1.2.0/24 unicast 192.0.2.9%exit0 [b1]",
        "10.1.3.0/24 unicast 192.0.2.9%exit0 [b1]",
        "10.1.4.0/24 unicast 192.0.2.9%exit0 [b1]",
    ];
    assert_eq!(w.lab.routes("master4"), accepted);
    w.lab.iface("exit0", 5, &["192.0.2.1/24"]);
    assert_eq!(w.lab.routes("master4"), accepted[2..]);
    w.lab.iface("exit0", 4, &["192.0.2.1/24"]);
    w.lab.command("reload in b1");
    assert_eq!(w.lab.routes("master4"), accepted);
}

/// A refusal can occur after the begin marker. A new import filter takes
/// effect locally even while the request for missing input must wait.
#[test]
fn receive_limit_relaxation_during_refresh() {
    use crate::af::Afi;
    use crate::caps::Caps;
    use crate::proto::{ChanPending, ConnState, Side};
    let config = |limit, filter| {
        format!(
            "protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
             ipv4 multicast {{ import table; receive limit {limit}; import {filter}; export none; }}; }}"
        )
    };
    let mut w = Wire::new(&[], &config("1 action block", "all"));
    let mut peer = Caps { announced: true, route_refresh: true, enhanced_refresh: true, ..Caps::default() };
    peer.family_mut(Afi::IPV4_MC).ready = true;
    w.peer_caps("b1", peer);
    w.with("b1", |p, core| {
        p.conns[Side::Out].local_caps = p.prepare_caps(core);
        let conn = &mut p.conns[Side::Out];
        conn.state = ConnState::Established;
        p.route_refresh = conn.remote_caps.route_refresh;
        p.enhanced_refresh = conn.local_caps.enhanced_refresh && conn.remote_caps.enhanced_refresh;
        p.refresh_begin(core, 0);
        let ch = p.channels[0].id;
        let src = core.rt_get_source(p.id, RteSrc::bgp_source_key(1, 2, None));
        let a = core.rta_intern(Rta::new(Rts::Bgp, Scope::Universe, Rtd::Blackhole));
        for ip in [0x0a00_0001, 0x0a00_0002] {
            core.rte_update(ch, &NetAddr::host(Ip4(ip).into()), Some(Rte::new(a.clone(), &src)), &src);
        }
        assert_eq!(core.channels[ch].input_state, InputState::Limited);
    });
    assert_eq!(w.lab.table("master4").rt_count, 1);
    let id = w.lab.proto("b1").id;
    w.lab.configure(&config("off", "none"));
    assert_eq!(w.lab.proto("b1").id, id);
    assert_eq!(w.lab.table("master4").rt_count, 0);
    w.with("b1", |p, core| {
        let requests = ChanPending::ROUTE_REFRESH | ChanPending::REFILL;
        assert!(!p.channels[0].pending.intersects(requests));
        p.refresh_end(core, 0);
        let pending = p.channels[0].pending & requests;
        assert!(!pending.is_empty() && p.take_refresh_request(core, 0, pending));
    });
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

#[test]
fn families_sharing_a_table() {
    for (options, nlri) in [("", "180a0102"), ("add paths rx;", "00000000 180a0102")] {
        let mut w = external(&format!(
            "ipv4 {{ import all; export none; {options} }};
             ipv4 multicast {{ import where bgp_next_hop = 10.0.0.3; export none; {options} }};
             flow4 {{ import all; export none; }};"
        ));
        let multicast = |hop| {
            let mp = reach("000102", hop, nlri);
            update("", &format!("{mp} 40010100 40020602010000fdea"), "")
        };
        let counts = |w: &Wire| {
            let channels = &w.lab.proto("b1").channels;
            ["ipv4", "ipv4-mc"].map(|name| {
                let mut by_id = channels.iter().map(|id| &w.lab.core.channels[*id]);
                by_id.find(|c| c.name == name).unwrap().stats.imp_routes
            })
        };
        w.receive("b1", &update("", BASE, nlri)).unwrap();
        w.receive("b1", &flow4("0a0102", "40020602010000fdea")).unwrap();
        w.receive("b1", &multicast("0a000003")).unwrap();
        assert_eq!(w.lab.routes("master4").len(), 2);
        assert_eq!(counts(&w), [1, 1]);
        w.receive("b1", &multicast("0a000004")).unwrap();
        assert_eq!(w.lab.routes("master4"), ["10.1.2.0/24 unicast 10.0.0.2%eth0 [b1]"]);
        assert_eq!(counts(&w), [1, 0]);
        assert!(!w.show("table f4 primary").is_empty());
        w.receive("b1", &multicast("0a000003")).unwrap();
        let withdrawn = format!("800f{:02x} 000102 {nlri}", 3 + hex(nlri).len());
        w.receive("b1", &update("", &withdrawn, "")).unwrap();
        assert_eq!(counts(&w), [1, 0]);
        assert!(!w.show("table f4 primary").is_empty());
        w.receive("b1", &multicast("0a000003")).unwrap();
        w.receive("b1", &update(nlri, "", "")).unwrap();
        assert_eq!(w.lab.routes("master4"), ["10.1.2.0/24 unicast 10.0.0.3%eth0 [b1]"]);
        assert_eq!(counts(&w), [0, 1]);
        assert!(w.show("table f4 primary").is_empty());
    }
}

#[test]
fn vpn_multicast_is_not_a_unicast_path() {
    use bird_core::conf::{CommitResult, Reconfig};
    use bird_proto_l3vpn::L3VPN;

    let config = format!(
        "{TABLES} vpn4 table umh;
         protocol l3vpn site {{ ipv4; vpn4 {{ table v4; }}; mpls {{ table mt; domain md; }};
                               rd 1:2; route target (rt,1,1); }}
         protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
             vpn4 mpls {{ table v4; import all; export none; }};
             vpn4 multicast {{ table umh; import all; import table; export none; preference 200; }}; }}"
    );
    let mut w = Wire::new(&[&L3VPN], &config);
    let attrs = "40010100 40020602010000fdea c01010 0002000100000001 010b0a0000020001";
    let announce = |family, nlri| {
        let mp = reach(family, "0000000000000000 0a000002", nlri);
        update("", &format!("{mp} {attrs}"), "")
    };
    let both = |w: &mut Wire| {
        w.receive("b1", &announce("000180", "68 000641 0000000100000001 0a01")).unwrap();
        w.receive("b1", &announce("000181", "50 0000000100000001 0a01")).unwrap();
    };
    let unicast = ["10.1.0.0/16 unicast 10.0.0.2%eth0 mpls 100 [site]"];
    both(&mut w);
    assert_eq!(w.lab.routes("master4"), unicast);
    w.receive("b1", &update("", "800f11 000180 68 800000 0000000100000001 0a01", "")).unwrap();
    assert!(w.lab.routes("master4").is_empty());
    assert_eq!(w.lab.routes("umh").len(), 1);
    let shared = config.replace("table umh; import", "table v4; import");
    let error = w.lab.config_error(&shared);
    assert!(error.contains("SAFI 129"), "{error}");

    // Transit is fine. Switching the same table to VRF use must first
    // reapply the import filter, or the multicast path remains preferred.
    let transit = shared.replace("vpn4 { table v4;", "vpn4 { table v4; export none;");
    let mut w = Wire::new(&[&L3VPN], &transit);
    both(&mut w);
    assert_eq!(w.lab.routes("v4").len(), 2);
    let vrf = shared.replace("import all; import table;", "import none; import table;");
    assert_eq!(w.lab.commit(&vrf, Reconfig::Soft), CommitResult::Rejected);
    assert!(w.lab.routes("master4").is_empty());
    w.lab.configure(&vrf);
    assert_eq!(w.lab.routes("master4"), unicast);
}

#[test]
fn multicast_vpn_paths_follow_import_policy() {
    let mut l = bird_testkit::Lab::new(&[
        &crate::BGP,
        &bird_proto_pipe::PIPE,
        &bird_proto_l3vpn::L3VPN,
        &bird_proto_aggregator::AGGREGATOR,
    ]);
    let config = "vpn6 table video; vpn6 table transit; vpn6 table clients;
        mpls domain md; mpls table mt;
        template bgp upstream { local as 65001; neighbor range 10.0.0.0/24 as 65002;
          vpn6 multicast { table video; import all; export none; }; }
        protocol bgp group1 from upstream { disabled; }
        protocol pipe { table transit; peer table clients; }
        protocol pipe { table transit; peer table video; import none; }
        protocol l3vpn site { ipv6; vpn6 { table clients; }; mpls;
          rd 1:2; route target (rt,1,1); }";
    l.configure(config);
    let merge = "protocol aggregator { table video; peer table transit; export all;
                 aggregate on net, gw, bgp_ext_community; merge by { accept; }; }";
    let merged = config.replace("protocol pipe { table transit; peer table video; import none; }", merge);
    for cf in [config.replace("import none;", "import all;"), merged] {
        let error = l.config_error(&cf);
        assert!(error.contains("SAFI 129") && error.contains("clients"), "{error}");
        l.configure(&cf.replace("route target", "import target none; export target"));
    }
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
fn otc_policy_depends_on_safi() {
    let mut w = external(
        "ipv4 { import filter { unset(bgp_otc); accept; }; export none; };
         ipv4 multicast { import filter { unset(bgp_otc); accept; }; export none; };",
    );
    let mp = reach("000102", "0a000003", "180a0102");
    let message = update("", &format!("{mp} {BASE} c0230400000007"), "180a0102");
    w.receive("b1", &message).unwrap();
    assert_eq!(w.lab.routes("master4"), ["10.1.2.0/24 unicast 10.0.0.3%eth0 [b1]"]);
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
    let mut lab = bird_testkit::Lab::new(&[&crate::BGP]);
    let error = lab.config_error(
        "protocol bgp { local as 65001; neighbor 10.0.0.2 as 65002; local role provider;
         ipv4 { import all; export none; ignore otc; }; }",
    );
    assert!(error.contains("ignore OTC"), "{error}");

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
    // The failed route is retained but cannot be selected.
    let primary = w.show("primary").join("\n");
    assert!(!primary.contains("14.0.0.0/8") && primary.contains("15.0.0.0/8"), "{primary}");
    let text = w.show("all").join("\n");
    assert!(text.contains("BGP.mpls_label_stack: 100/200"), "{text}");
    // A direct next hop on a different interface is watched. It cannot
    // make a reserved label usable either.
    let other = reach("0001 04", "0a000102", "20 000071 0e");
    w.receive("b1", &update("", &format!("{path}{other}"), "")).unwrap();
    assert!(!w.show("primary").join("\n").contains("14.0.0.0/8"));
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

fn flow4(prefix: &str, attrs: &str) -> Vec<u8> {
    let mp = reach("0001 85", "", &format!("08 0118{prefix}038106"));
    update("", &format!("{mp} 40010100 {attrs}"), "")
}

/// A transparent route server changes only the received unicast AS. Neither
/// side's post-policy AS or source address can be used for validation.
#[test]
fn flowspec_received_attributes() {
    let mut w = external(
        "ipv4 { import filter { bgp_path.empty; bgp_path.prepend(65002); accept; }; export none; };
         flow4 { import filter { bgp_path.empty; from = 10.0.0.42; accept; }; export none; };",
    );
    w.receive("b1", &flow4("0a0102", "40020602010000fdea")).unwrap();
    for (asn, valid) in [(65002, true), (65003, false), (65002, true)] {
        let attrs = format!("40010100 4002060201{asn:08x} 4003040a000002");
        w.receive("b1", &update("", &attrs, "100a01")).unwrap();
        assert!(w.show("table master4 all").join("\n").contains("BGP.as_path: 65002"));
        assert_eq!(!w.show("table f4 primary").is_empty(), valid, "AS{asn}");
    }

    // A rule reflected through an internal neighbor is not locally originated
    // just because policy deletes the ORIGINATOR_ID and empties the AS_PATH.
    let config = format!(
        "{TABLES}
         protocol bgp rr {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001; direct;
           ipv4 {{ import all; export none; }};
           flow4 {{ validate; import table; export none;
             import filter {{ bgp_path.empty; unset(bgp_originator_id); accept; }}; }}; }}"
    );
    let mut w = Wire::new(&[], &config);
    let attrs = "40020602010000fdea 40050400000064 80090409090909";
    w.receive("rr", &flow4("0a0102", attrs)).unwrap();
    for (id, valid) in [("08080808", false), ("09090909", true), ("08080808", false)] {
        let unicast = format!("{BASE} 40050400000064 800904{id}");
        w.receive("rr", &update("", &unicast, "100a01")).unwrap();
        assert_eq!(!w.show("table f4 primary").is_empty(), valid, "{id}");
    }
}

/// The local AS of an internal covering route counts for the subnet
/// check but cannot supply a missing leftmost AS (RFC 9117 section 4.2).
#[test]
fn flowspec_external_needs_two_leftmost_ases() {
    let config = format!(
        "{TABLES}
         protocol bgp edge {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
           ipv4 {{ import all; export none; }};
           flow4 {{ import all; export none; }}; }}
         protocol bgp rr {{ local 10.0.0.1 as 65002; neighbor 10.0.0.3 as 65002; direct;
           ipv4 {{ import all; export none; }}; }}"
    );
    let mut w = Wire::new(&[], &config);
    w.receive("edge", &update("", BASE, "080a")).unwrap();
    let rule = flow4("0a0102", "40020602010000fdea");
    w.receive("edge", &rule).unwrap();
    assert!(!w.show("table f4 primary").is_empty());
    // The same originator and AS 65002, but an empty received AS_PATH.
    let local = "40010100 400200 4003040a000003 40050400000064 8009040a000002";
    w.receive("rr", &update("", local, "190a010200")).unwrap();
    assert!(!w.show("table f4 primary").is_empty());
    w.receive("rr", &update("", local, "100a01")).unwrap();
    assert_eq!(w.lab.routes("master4").len(), 3);
    assert!(w.show("table f4 primary").is_empty());
    w.receive("edge", &flow4("0a0103", "40020602010000fdea")).unwrap();
    assert!(w.show("table f4 primary").is_empty());
    w.receive("rr", &update("100a01", "", "")).unwrap();
    assert_eq!(w.show("table f4 primary").len(), 2);
}

/// Only the unicast SAFI contributes a covering path or a conflicting subnet.
#[test]
fn flowspec_mixed_table() {
    let mut w = external(
        "ipv4 { import all; export none; };
         ipv4 multicast { preference 120; import all; export none; };
         ipv4 mpls { table master4; import all; export none; };
         mpls { label policy prefix; };
         flow4 { import all; export none; };",
    );
    let announce = |af, nets| {
        let mp = reach(af, "0a000002", nets);
        update("", &format!("{mp} 40010100 40020602010000fdea"), "")
    };
    w.receive("b1", &announce("000102", "180a0102")).unwrap();
    w.receive("b1", &announce("000104", "30 000641 0a0102")).unwrap();
    assert_eq!(w.lab.routes("master4").len(), 2);
    w.receive("b1", &flow4("0a0102", "40020602010000fdea")).unwrap();
    assert!(w.show("table f4 primary").is_empty());
    w.receive("b1", &update("", BASE, "100a01")).unwrap();
    assert!(!w.show("table f4 primary").is_empty());
    for (af, net) in [("000102", "190a010200"), ("000104", "31 000641 0a010200")] {
        let mp = reach(af, "0a000002", net);
        w.receive("b1", &update("", &format!("{mp} 40010100 40020602010000fdeb"), "")).unwrap();
        assert!(!w.show("table f4 primary").is_empty());
    }
    w.receive("b1", &update("100a01", "", "")).unwrap();
    assert!(w.show("table f4 primary").is_empty());
}

/// A concrete parent must not pin its default base table to a child which
/// imports the matching unicast family into another table.
#[test]
fn flowspec_base_table() {
    for (parent, options, selected) in [
        ("protocol", "", true),
        ("protocol", "base table red;", false),
        ("template", "", true),
        ("template", "base table red;", false),
    ] {
        let config = format!(
            "ipv4 table red; ipv4 table blue; flow4 table f4;
             {parent} bgp prev {{ disabled; local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
               flow4 {{ import all; export none; {options} }};
               ipv4 {{ table red; import all; export none; }}; }}
             protocol bgp child from prev {{ disabled no; ipv4 {{ table blue; }}; }}"
        );
        let mut w = Wire::new(&[], &config);
        w.receive("child", &flow4("0a0102", "40020602010000fdea")).unwrap();
        assert!(w.show("table f4 primary").is_empty());
        w.receive("child", &update("", BASE, "100a01")).unwrap();
        assert_eq!(!w.show("table f4 primary").is_empty(), selected, "{parent} {options}");
    }
}

#[test]
fn flowspec_trie_defaults() {
    let config = |options: &str| {
        format!(
            "flow4 table f4;
            protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
              flow4 {{ import all; export none; base table master4; {options} }};
              ipv4 {{ import all; export none; }}; }}"
        )
    };
    let off = "ipv4 table master4 { trie off; };";
    let on = "ipv4 table master4 { trie; };";
    let mut w = Wire::new(&[], &format!("{off} {}", config("validate off;")));
    for options in ["", "validate;"] {
        let cf = config(options);
        for bad in [format!("{off} {cf}"), format!("{on} {cf} {off}")] {
            let err = w.lab.config_error(&bad);
            assert!(err.contains("master4") && err.contains("trie"), "{err}");
        }
        let mut w = Wire::new(&[], &format!("{off} {cf} {on}"));
        w.receive("b1", &update("", BASE, "100a01")).unwrap();
        w.receive("b1", &flow4("0a0102", "40020602010000fdea")).unwrap();
        assert!(!w.show("table f4 primary").is_empty());
    }
}

/// An invalid rule cannot displace a valid one, even with higher preference.
/// Check the selected route at an independent receiver after each transition.
#[test]
fn flowspec_fallback() {
    let config = format!(
        "{TABLES}
         ipv4 table blue {{ trie; }};
         protocol bgp a {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
           ipv4 {{ import all; export none; }};
           flow4 {{ import all; export none; base table master4; }}; }}
         protocol bgp parent {{ disabled; local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003;
           ipv4 {{ import all; export none; }};
           flow4 {{ preference 101; import all; export none; }}; }}
         protocol bgp b from parent {{ disabled off; ipv4 {{ table blue; }}; }}
         protocol bgp c {{ local 10.0.0.1 as 65001; neighbor 10.0.0.4 as 65004;
           ipv4 {{ table blue; preference 80; import table; import where bgp_next_hop = 10.0.0.4;
                   import keep filtered; export none; }}; }}
         protocol bgp sink {{ local 10.0.0.1 as 65001; neighbor 10.0.0.5 as 65005;
           flow4 {{ import none; export all; validate off; }}; }}"
    );
    let mut w = Wire::new(&[], &config);
    let mut sink = Wire::new(
        &[],
        "flow4 table f4;
        protocol bgp upstream { local 10.0.0.1 as 65005; neighbor 10.0.0.5 as 65001;
          flow4 { import all; export none; validate off; }; }",
    );
    let rule = |asn: u32| flow4("0a0102", &format!("4002060201{asn:08x}"));
    let cover = update("", "40010100 40020602010000fdeb 4003040a000003", "100a01");
    let withdraw = update("100a01", "", "");
    let mut expect = |w: &mut Wire, asn: Option<u32>| {
        for msg in w.sent("sink") {
            sink.receive("upstream", &msg).unwrap();
        }
        let routes = sink.show("table f4 primary all");
        assert_eq!(routes.is_empty(), asn.is_none(), "sender {:?}, sink {routes:?}", w.show("table f4"));
        if let Some(asn) = asn {
            assert!(routes.join("\n").contains(&format!("BGP.as_path: 65001 {asn}")), "{routes:?}");
        }
    };
    w.receive("a", &update("", BASE, "100a01")).unwrap();
    w.receive("a", &rule(65002)).unwrap();
    expect(&mut w, Some(65002));
    w.receive("b", &rule(65003)).unwrap();
    expect(&mut w, Some(65002));
    w.receive("b", &cover).unwrap();
    expect(&mut w, Some(65003));
    // The /25 winner never changes. Only its eligible backup conflicts.
    let subnet = "190a010200";
    w.receive("b", &update("", "40010100 40020602010000fdeb 4003040a000003", subnet)).unwrap();
    // A second, unrelated /24 puts these changes in a batch.
    let batch = format!("{subnet} 18c63364");
    let backup = |hop| update("", &format!("40010100 40020602010000fdec 4003040a0000{hop:02x}"), &batch);
    w.receive("c", &backup(5)).unwrap();
    expect(&mut w, Some(65003));
    w.receive("c", &backup(4)).unwrap();
    expect(&mut w, Some(65002));
    w.receive("c", &update(&batch, "", "")).unwrap();
    expect(&mut w, Some(65003));
    w.receive("b", &withdraw).unwrap();
    expect(&mut w, Some(65002));
    w.receive("a", &withdraw).unwrap();
    expect(&mut w, None);
    w.receive("b", &cover).unwrap();
    expect(&mut w, Some(65003));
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
    let flow = |prefix: &str| flow4(prefix, "40020602010000fdea");
    assert_eq!(w.receive("b1", &update("", BASE, "100a01")), Ok(()));
    assert_eq!(w.receive("b1", &flow("0a0102")), Ok(()));
    assert_eq!(w.receive("b1", &flow("0a0202")), Ok(()));
    let valid = "flow4 { dst 10.1.2.0/24; proto 6; }";
    let invalid = "flow4 { dst 10.2.2.0/24; proto 6; }";
    let shown = w.show("table f4");
    assert!(shown.iter().any(|line| line.starts_with(invalid) && !line.contains('*')));
    assert!(shown.iter().any(|line| line.contains("FlowSpec validation failed")));
    let primary = w.show("table f4 primary");
    assert!(matches!(&primary[..], [line] if line.starts_with(valid)));
    // Only the valid one goes further.
    let n = w.sent("b2").len();
    assert_eq!(n, 1, "{} {}", w.lab.cli("show protocols all b2"), w.show("all").join("\n"));

    // Unicast routes and rules for them in messages which are processed together: the rule is
    // right from the beginning, not after another validation.
    let selected = |core: &Core, prefix: &str| {
        let f4 = core.tables.iter().find(|(_, t)| t.name == "f4").unwrap().1;
        let is_wanted = |n: &&Net| format!("{}", n.addr).contains(prefix);
        f4.fib.iter().find(is_wanted).map(|n| n.best().is_some())
    };
    for (body, wanted) in [(update("", BASE, "100a02"), true), (update("100a02", "", ""), false)] {
        let found = w.with("b1", |p, core| {
            for m in [&body, &flow("0a0203")] {
                p.rx_update(core, &Wire::packet(m)).unwrap();
            }
            core.rte_updates_done();
            selected(core, "10.2.3.0/24")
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

    // The third party can also use the session interface. Losing just
    // its subnet must leave the session and the route via the peer up.
    w.lab.iface("eth0", 1, &["10.0.0.1/24", "10.0.2.1/24"]);
    w.receive("b1", &update("", &BASE.replace("0a000002", "0a000205"), "180a0102")).unwrap();
    assert_eq!(used(&mut w), 2);
    w.lab.iface("eth0", 1, &["10.0.0.1/24"]);
    assert_eq!(used(&mut w), 1);
    w.lab.iface("eth0", 1, &["10.0.0.1/24", "10.0.2.1/24"]);
    assert_eq!(used(&mut w), 2);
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

/// A label stays while the next hop of its route is not resolvable, so neighbors get the same one
/// when it is again.
#[test]
fn labels_of_unresolved_routes() {
    let config = format!(
        "{TABLES}
         protocol static plain {{ ipv4; route 10.9.0.0/16 via 10.0.0.7; }}
         protocol static igp1 {{ ipv4; route 10.9.0.1/32 via 10.0.0.7 mpls 200 via 10.0.1.8; }}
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
    // IP reachability to a remote PE is insufficient. The service label
    // belongs to that PE and must not be exposed to an intermediate hop.
    assert!(!is_valid && w.lab.table("v4").rt_count == 1);
    for _ in 0..2 {
        w.lab.command("enable igp1");
        assert_eq!(label(&w), Some((first, true)));
        assert_eq!(w.lab.routes("mt"), [format!("{first} unicast 10.0.0.7%eth0 mpls 200/100 [b1]")]);
        w.lab.command("disable igp1");
        assert_eq!(label(&w), Some((first, false)));
        assert_eq!(w.lab.routes("mt"), [format!("{first} unreachable [b1]")]);
    }
    let gone = update("", &format!("800f{:02x}0001 80{net}", 3 + 15).replace(' ', ""), "");
    w.receive("b1", &gone).unwrap();
    assert_eq!((w.lab.routes("v4").len(), w.lab.routes("mt").len()), (0, 0), "{:?}", w.lab.log());

    // A reflector which forwards no traffic does not need this LSP.
    let mut rr =
        Wire::new(&[&STATIC], &config.replace("mpls { table mt; label policy prefix; };", "rr client;"));
    rr.lab.command("disable igp1");
    rr.receive("b1", &msg).unwrap();
    assert!(rr.lab.table("v4").fib.iter().any(|n| n.best().is_some()));
}

/// RFC 4659 §3.2.1.2 and RFC 4364 §5. The IPv4-mapped next hop names
/// the adjacent PE itself, so a service label alone suffices.
#[test]
fn ipv6_vpn_at_the_penultimate_hop() {
    let config = format!(
        "{TABLES} vpn6 table v6;
         protocol static pe {{ ipv4; route 10.0.0.7/32 via 10.0.0.7; route 10.0.1.0/24 via \"eth1\"; }}
         protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001; multihop;
           vpn6 mpls {{ table v6; import all; export none; }};
           mpls {{ table mt; label policy prefix; }}; }}"
    );
    let mut w = Wire::new(&[&STATIC], &config);
    let net = "78 000641 0000000100000002 20010db8";
    let nh = "0000000000000000 00000000000000000000ffff0a000007";
    let path = "40010100 400200 40050400000064";
    w.receive("b1", &update("", &format!("{path}{}", reach("0002 80", nh, net)), "")).unwrap();
    let up = |w: &Wire| w.lab.table("v6").fib.iter().any(|n| n.best().is_some());
    assert!(up(&w));
    assert!(w.lab.routes("mt")[0].contains("10.0.0.7%eth0 mpls 100"));
    w.lab.command("disable pe");
    assert!(!up(&w));
    w.lab.command("enable pe");
    assert!(up(&w));
    let direct = reach("0002 80", &nh.replace("0a000007", "0a000107"), net);
    w.receive("b1", &update("", &format!("{path}{direct}"), "")).unwrap();
    assert!(up(&w));
    assert!(w.lab.routes("mt")[0].contains("%eth1 mpls 100"));
}
