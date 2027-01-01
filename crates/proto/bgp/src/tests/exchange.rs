//! Exported routes: attributes, next hops and transmission.

mod aggregate;

use super::{update, Wire};
use bird_core::prelude::*;
use bird_proto_aggregator::AGGREGATOR;
use bird_proto_l3vpn::L3VPN;
use bird_proto_static::STATIC;

/// Attributes of the only route in a table, without the prefix `BGP.`.
fn attrs(w: &mut Wire, table: &str) -> Vec<String> {
    let text = w.show(&format!("table {table} all"));
    text.iter().filter_map(|l| l.trim().strip_prefix("BGP.")).map(|l| l.to_string()).collect()
}

/// A route received by `src` and passed to `b1`, whose neighbor `b2` has the table
/// `t2`. Options of `src` begin with those of the neighbor.
fn forwarded(src: &str, b1: &str, received: &str) -> (Vec<String>, Vec<String>) {
    let options = match b1 {
        _ if b1.starts_with("as 65001") => "as 65001; neighbor 10.0.0.1 as 65001; confederation 65000",
        _ if b1.contains("member yes") => {
            "as 65012; neighbor 10.0.0.1 as 65001; confederation 65000; confederation member yes"
        }
        _ => "as 65002; neighbor 10.0.0.1 as 65001",
    };
    let config = format!(
        "ipv4 table t2;
         protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 {src}; }}
         protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 {b1}; }}
         protocol bgp b2 {{ local 10.0.0.2 {options}; router id 10.0.0.2;
           allow bgp_local_pref; multihop; ipv4 {{ table t2; import all; export none; gateway recursive; aigp; }}; }}"
    );
    let mut w = Wire::new(&[], &config);
    w.lab.log();
    w.receive("src", &update("", received, "180a0102")).unwrap();
    w.pass("b1", "b2");
    let log = w.lab.log();
    (attrs(&mut w, "t2"), log)
}
const CH: &str = "ipv4 { import all; export all; }";
/// Attributes with AS_PATH `65003`, next hop 10.0.0.3, MED 7
const FROM_3: &str = "40010100 40020602010000fdeb 4003040a000003 80040400000007";

/// The best exit D is always rejected. A is also rejected, but its lower
/// MED puts B behind C in the table even though B has the lower IGP metric.
#[test]
fn secondary_after_vpn_reordering() {
    let mut w = Wire::new(
        &[&STATIC, &L3VPN],
        "ipv4 table vr sorted; ipv4 table received; vpn4 table vpn; mpls table mt; mpls domain md;
         protocol l3vpn l {
           ipv4 { table vr; }; vpn4 { table vpn; }; mpls { table mt; domain md; };
           rd 5:6; import target (rt,1,1); export target none;
         }
         protocol static fixed {
           vpn4 { table vpn; };
           route 65000:2 10.1.0.0/16 blackhole { bgp_ext_community.add((rt,1,1));
             bgp_path.prepend(65001); bgp_med = 2; igp_metric = 10; };
           route 65000:3 10.1.0.0/16 blackhole { bgp_ext_community.add((rt,1,1));
             bgp_path.prepend(65002); bgp_med = 0; igp_metric = 20; };
           route 65000:4 10.1.0.0/16 blackhole { bgp_ext_community.add((rt,1,1));
             bgp_path.prepend(65003); bgp_med = 0; igp_metric = 1; };
         }
         protocol static extra {
           disabled; vpn4 { table vpn; };
           route 65000:1 10.1.0.0/16 blackhole { bgp_ext_community.add((rt,1,1));
             bgp_path.prepend(65001); bgp_med = 1; igp_metric = 30; };
         }
         protocol static spare {
           disabled; vpn4 { table vpn; };
           route 65000:5 10.1.0.0/16 blackhole { bgp_ext_community.add((rt,1,1));
             bgp_path.prepend(65004); igp_metric = 50; };
         }
         protocol bgp b1 { local 10.0.0.1 as 65101; neighbor 10.0.0.2 as 65102; direct;
           ipv4 { table vr; import none; secondary; export where igp_metric ~ [10, 20]; }; }
         protocol bgp b2 { local 10.0.0.2 as 65102; neighbor 10.0.0.1 as 65101; router id 10.0.0.2;
           multihop; ipv4 { table received; import all; export none; }; }",
    );
    for (change, asn) in [(None, 65001), (Some("enable extra"), 65002), (Some("disable extra"), 65001)] {
        if let Some(cmd) = change {
            w.lab.command(cmd);
        }
        assert_eq!(w.pass("b1", "b2"), 1, "{change:?}");
        assert!(attrs(&mut w, "received").contains(&format!("as_path: 65101 {asn}")), "{change:?}");
    }
    // A route behind the exported one must not cause a duplicate UPDATE.
    for cmd in ["enable spare", "disable spare"] {
        w.lab.command(cmd);
        assert_eq!(w.pass("b1", "b2"), 0, "{cmd}");
    }
    w.lab.command("reload out b1");
    assert_eq!(w.pass("b1", "b2"), 1);
}

#[test]
fn external_neighbors() {
    let (a, log) = forwarded(&format!("as 65003; {CH}"), &format!("as 65002; {CH}"), FROM_3);
    // The next hop is kept on the same interface, MED is not.
    assert_eq!(a, ["origin: IGP", "as_path: 65001 65003", "next_hop: 10.0.0.3", "local_pref: 100"]);
    assert_eq!(log, [""; 0]);
    let (a, _) = forwarded(
        &format!("as 65003; {CH}"),
        "as 65002; ipv4 { import all; export filter { bgp_med = 9; bgp_origin = ORIGIN_EGP; accept; }; next hop self; }",
        FROM_3,
    );
    assert_eq!(a, ["origin: EGP", "as_path: 65001 65003", "next_hop: 10.0.0.1", "med: 9", "local_pref: 100"]);
    // Route server
    let (a, _) = forwarded(
        &format!("as 65003; rs client; {CH}"),
        &format!("as 65002; rs client; allow bgp_med; {CH}"),
        FROM_3,
    );
    assert_eq!(a[1..3], ["as_path: 65003", "next_hop: 10.0.0.3"]);
    // Next hop chosen by the filter: not usable for the neighbor
    let (a, log) = forwarded(
        &format!("as 65003; {CH}"),
        "as 65002; ipv4 { import all; export filter { bgp_next_hop = 10.0.0.2; accept; }; }",
        FROM_3,
    );
    assert_eq!(a, [""; 0]);
    assert!(log.iter().any(|msg| msg.contains("Invalid NEXT_HOP attribute - neighbor address")));
}

/// Attributes of own routes set together with them are for neighbors, too.
#[test]
fn attributes_of_own_routes() {
    let mut w = Wire::new(
        &[&STATIC],
        "ipv4 table t2;
         protocol static {
           ipv4;
           route 10.5.0.0/16 blackhole { bgp_med = 5; };
           route 10.6.0.0/16 blackhole { bgp_med = 6; bgp_community.add((65535,65282)); };
           route 10.7.0.0/16 blackhole {
             bgp_next_hop = 10.0.0.77; bgp_local_pref = 1; bgp_community.add((65535,65282));
           };
         }
         protocol bgp b1 { local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
           ipv4 { import none; export filter { if net = 10.7.0.0/16 then unset(bgp_community); accept; }; }; }
         protocol bgp b2 { local 10.0.0.2 as 65002; neighbor 10.0.0.1 as 65001; router id 10.0.0.2;
           multihop; ipv4 { table t2; import all; export none; }; }",
    );
    w.pass("b1", "b2");
    let mut of = |n: &str, name: &str| {
        let list = attrs(&mut w, &format!("t2 {n}"));
        list.iter().find_map(|a| a.strip_prefix(name)).map(str::to_string)
    };
    assert_eq!(of("10.5.0.0/16", "med: ").as_deref(), Some("5"));
    assert_eq!(of("10.6.0.0/16", "med: ").as_deref(), Some("6"));
    assert_eq!(of("10.6.0.0/16", "community: ").as_deref(), Some("(65535,65282)"));
    assert_eq!(of("10.7.0.0/16", "community: "), None);
    assert_eq!(of("10.5.0.0/16", "next_hop: ").as_deref(), Some("10.0.0.1"));
    assert_eq!(of("10.7.0.0/16", "next_hop: ").as_deref(), Some("10.0.0.77"));
}

#[test]
fn confederation() {
    let member = "confederation 65000; confederation member yes;";
    // AS_CONFED_SEQUENCE 65011, AS_SEQUENCE 65003
    let path = "40010100 40020c 0301 0000fdf3 0201 0000fdeb 4003040a000003 40050400000032";
    let src = format!("as 65011; {member} {CH}");
    let (a, _) = forwarded(&src, &format!("as 65012; {member} {CH}"), path);
    assert_eq!(
        a[..4],
        ["origin: IGP", "as_path: (65001 65011) 65003", "next_hop: 10.0.0.3", "local_pref: 50"]
    );
    // Segments of the confederation do not leave it, not even on a route server.
    let (a, _) = forwarded(&src, &format!("as 65002; confederation 65000; {CH}"), path);
    assert_eq!(a[1], "as_path: 65000 65003");
    let (a, _) = forwarded(&src, &format!("as 65002; confederation 65000; rs client; {CH}"), path);
    assert_eq!(a[1], "as_path: 65000 65003");
    // Internal neighbors get the path as it is, also when the option is missing.
    for b1 in ["as 65001; confederation 65000;", "as 65001;"] {
        let (a, _) = forwarded(&src, &format!("{b1} {CH}"), path);
        assert_eq!(a[1], "as_path: (65011) 65003", "{b1}");
    }
}

#[test]
fn confederation_otc() {
    // The path through members 65011 and 65010 is removed by import policy.
    // Neither member ASN can go outside as OTC. The public origin still can.
    let path = "40010100 400210 0302 0000fdf3 0000fdf2 0201 0000fdeb 4003040a000003 40050400000032";
    let src = "as 65011; confederation 65000; confederation member yes;
               ipv4 { import filter { bgp_path = +empty+; accept; }; export none; }";
    let outside = format!("as 65002; confederation 65000; local role provider; {CH}");
    let inside = format!("as 65012; confederation 65000; confederation member yes; {CH}");
    let send = |dst: &str, asn| forwarded(src, dst, &format!("{path} c02304{asn:08x}")).0;
    assert!(forwarded(src, &outside, path).0.iter().any(|a| a == "otc: 65000"));
    for asn in [65001, 65011, 65010] {
        assert!(send(&outside, asn).is_empty(), "{asn}");
        assert!(send(&inside, asn).contains(&format!("otc: {asn}")), "{asn}");
    }
    for asn in [65000, 65003] {
        assert!(send(&outside, asn).contains(&format!("otc: {asn}")), "{asn}");
    }
}

// AS_CONFED_SEQUENCE 65011 65010, AS_SEQUENCE 64496
const MEMBER_PATH: &str =
    "40010100 400210 0302 0000fdf3 0000fdf2 0201 0000fbf0 4003040a000003 40050400000032";

/// RFC 9234 section 5 also covers OTC first set after receipt. Even after
/// clearing the path, only member numbers must stay inside the confederation.
#[test]
fn confederation_otc_after_policy() {
    let outside = format!("as 65002; confederation 65000; local role provider; {CH}");
    let inside = format!("as 65012; confederation 65000; confederation member yes; {CH}");
    for asn in [65000, 64496, 64497, 65011, 65010, 65001] {
        let src = format!(
            "as 65011; confederation 65000; confederation member yes;
             ipv4 {{ import filter {{ bgp_path = +empty+; bgp_otc = {asn}; accept; }}; export none; }}"
        );
        let otc = format!("otc: {asn}");
        assert!(forwarded(&src, &inside, MEMBER_PATH).0.contains(&otc), "{asn}");
        let exported = forwarded(&src, &outside, MEMBER_PATH).0;
        if matches!(asn, 65011 | 65010 | 65001) {
            assert!(exported.is_empty(), "{asn}: {exported:?}");
        } else {
            assert!(exported.contains(&otc), "{asn}: {exported:?}");
        }
    }
}

/// An OTC first attached on egress must identify the confederation,
/// even when the external session has no configured role.
#[test]
fn confederation_otc_on_egress() {
    let src = format!("as 65011; confederation 65000; confederation member yes; {CH}");
    for asn in [65000, 64496, 64497, 65011, 65010, 65001] {
        let dst = format!(
            "as 65002; confederation 65000;
             ipv4 {{ import none; export filter {{ bgp_otc = {asn}; accept; }}; }}"
        );
        let sent = forwarded(&src, &dst, MEMBER_PATH).0;
        assert_eq!(!sent.is_empty(), asn == 65000, "{asn}: {sent:?}");
        // Reassigning the same value does not turn a received OTC into a new one.
        let received = forwarded(&src, &dst, &format!("{MEMBER_PATH} c02304{asn:08x}")).0;
        assert_eq!(!received.is_empty(), matches!(asn, 65000 | 64496 | 64497), "{asn}: {received:?}");
        if !received.is_empty() {
            assert!(received.contains(&format!("otc: {asn}")));
        }
    }
}

#[test]
fn confederation_otc_after_merge() {
    let config = format!(
        "{} protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65011;
               confederation 65000; confederation member yes;
               ipv4 {{ table t1; import all; export none; }}; }}
         protocol bgp dst {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
               confederation 65000; local role provider;
               ipv4 {{ table t2; import none; export all; }}; }}",
        merge("aggregate on net; merge by { for route r in routes do bgp_otc = r.bgp_med; accept; }")
    );
    let mut w = Wire::new(&[&AGGREGATOR], &config);
    // Same input path, varying MED. The merge drops AS_PATH and supplies OTC.
    let send = |w: &mut Wire, med: u32| {
        w.receive("src", &update("", &format!("{MEMBER_PATH} 800404{med:08x}"), "180a0102")).unwrap();
        assert_eq!(w.lab.routes("t2").len(), 1);
        w.sent("dst")
    };
    let before = send(&mut w, 64497);
    assert_eq!(super::find_attr(&before[0], 35), Some(super::hex("c023040000fbf1")));
    assert_eq!(send(&mut w, 65010), [update("180a0102", "", "")]);
    assert_eq!(send(&mut w, 64497), before);
}

/// Two confederations reuse member AS 65010. A merge takes the OTC from
/// one input. Adding the other must not switch export to the lower ID.
#[test]
fn confederation_otc_overlapping_members() {
    let project = merge(
        "aggregate to length 8; aggregate on net; merge by {
        for route r in routes do if r.from = 10.0.0.3 then bgp_otc = r.bgp_local_pref;
        accept; }",
    );
    let config = format!(
        "{project}
         protocol bgp src1 {{ local 10.0.0.1 as 65021; neighbor 10.0.0.3 as 65011;
           confederation 65020; confederation member yes; ipv4 {{ table t1; import all; export none; }}; }}
         protocol bgp src2 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.5 as 65011;
           confederation 65000; confederation member yes; ipv4 {{ table t1; import all; export none; }}; }}
         protocol bgp dst1 {{ local 10.0.0.1 as 65021; neighbor 10.0.0.2 as 65012;
           confederation 65020; confederation member yes; ipv4 {{ table t2; import none; export all; }}; }}
         protocol bgp dst2 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.4 as 65012;
           confederation 65000; confederation member yes; ipv4 {{ table t2; import none; export all; }}; }}"
    );
    let mut w = Wire::new(&[&AGGREGATOR], &config);
    let first = MEMBER_PATH.replace("00000032", "0000fdf2");
    w.receive("src1", &update("", &first, "180a0101")).unwrap();
    let before = w.sent("dst1");
    assert_eq!(super::find_attr(&before[0], 35), Some(super::hex("c023040000fdf2")));
    assert!(w.sent("dst2").is_empty());
    let second = MEMBER_PATH.replace("0a000003", "0a000005");
    w.receive("src2", &update("", &second, "180a0102")).unwrap();
    assert_eq!(w.lab.routes("t2").len(), 1);
    assert_eq!(w.sent("dst1"), [update("080a", "", "")]);
    let other = w.sent("dst2");
    assert!(other.is_empty(), "{other:02x?}");
    w.receive("src2", &update("180a0102", "", "")).unwrap();
    assert_eq!(w.sent("dst1"), before);
    assert!(w.sent("dst2").is_empty());
}

/// A different member session supplies the only evidence for AS 65012.
/// Changing that session must revisit exports without another input.
#[test]
fn confederation_otc_configured_members() {
    let config = |confed| {
        format!(
            "protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65011;
               confederation 65000; confederation member; {CH}; }}
             protocol bgp dst {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
               confederation 65000; ipv4 {{ import none; export all; export table; }}; }}
             protocol bgp sibling {{ local 10.0.0.1 as 65001; neighbor 10.0.0.4 as 65012;
               confederation {confed}; confederation member; {CH}; }}"
        )
    };
    let mut w = Wire::new(&[], &config(65020));
    w.receive("src", &update("", &format!("{MEMBER_PATH} c023040000fdf4"), "180a0102")).unwrap();
    let original = w.sent("dst");
    assert_eq!(super::find_attr(&original[0], 35), Some(super::hex("c023040000fdf4")));
    w.lab.configure(&config(65030));
    assert!(w.sent("dst").is_empty());
    w.lab.configure(&config(65000));
    assert_eq!(w.sent("dst"), [update("180a0102", "", "")]);
    assert!(w.show("export dst").is_empty());
    assert!(w.show("export table dst.ipv4").is_empty());
    w.lab.configure(&config(65020));
    assert_eq!(w.sent("dst"), original);
}

/// The only evidence for member AS 65012 is a sibling of the input.
/// A different confederation must honour it even after a change of source.
#[test]
fn confederation_otc_derived_sources() {
    let pipe = "ipv4 table t1; ipv4 table t2;
                protocol pipe { table t1; peer table t2; import none; export all; }";
    let supplied = merge("aggregate on net; merge by { bgp_otc = 65012; accept; }");
    let otc = "c023040000fdf4";
    for (way, mark) in [(pipe.to_string(), otc), (vpns(), otc), (supplied, "")] {
        for peer in ["as 65021; confederation 65020", "as 64497"] {
            let config = |confed| {
                format!(
                    "{way}
                     protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65011;
                       confederation 65000; confederation member;
                       ipv4 {{ table t1; import filter {{ bgp_path = +empty+; accept; }}; export none; }}; }}
                     protocol bgp sibling {{ local 10.0.0.1 as 65001; neighbor 10.0.0.4 as 65012;
                       confederation {confed}; confederation member; {CH}; }}
                     protocol bgp dst {{ local 10.0.0.1 as 65021; neighbor 10.0.0.2 {peer};
                       ipv4 {{ table t2; import none; export all; export table; }}; }}"
                )
            };
            let mut w = Wire::new(&[&L3VPN, &AGGREGATOR, &bird_proto_pipe::PIPE], &config(65030));
            w.receive("src", &update("", &format!("{MEMBER_PATH} {mark}"), "180a0102")).unwrap();
            let before = w.sent("dst");
            assert_eq!(super::find_attr(&before[0], 35), Some(super::hex(otc)));
            w.lab.configure(&config(65000));
            assert_eq!(w.sent("dst"), [update("180a0102", "", "")]);
            assert!(w.show("export table dst.ipv4").is_empty());
            w.lab.configure(&config(65030));
            assert_eq!(w.sent("dst"), before);
        }
    }
}

/// An internal session may omit its confederation. A session explicitly
/// belonging to a different one cannot receive a member's OTC.
#[test]
fn confederation_otc_internal_sessions() {
    for (asn, confed, allowed) in [
        (65001, "", true),
        (65021, "", true),
        (65001, "confederation 65000;", true),
        (65021, "confederation 65020;", false),
    ] {
        let mut w = Wire::new(
            &[],
            &format!(
                "protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65011;
                   confederation 65000; confederation member;
                   ipv4 {{ import filter {{ bgp_path = +empty+; accept; }}; export none; }}; }}
                 protocol bgp dst {{ local 10.0.0.1 as {asn}; neighbor 10.0.0.2 as {asn}; {confed} {CH}; }}"
            ),
        );
        for (otc, send) in [(64497, true), (65010, allowed)] {
            let attr = format!("c02304{otc:08x}");
            w.receive("src", &update("", &format!("{MEMBER_PATH} {attr}"), "180a0102")).unwrap();
            let sent = w.sent("dst");
            if send {
                assert_eq!(super::find_attr(&sent[0], 35), Some(super::hex(&attr)));
            } else {
                assert_eq!(sent, [update("180a0102", "", "")]);
            }
        }
    }
}

#[test]
fn reflection_and_communities() {
    let from_ibgp = "40010100 40020602010000fdeb 4003040a000003 40050400000032";
    // There is no IGP route to the next hop.
    let ch = CH.replace("ipv4 {", "ipv4 { allow unresolved next hop;");
    let run = |src: &str, b1: &str, more: &str| {
        let (src, b1) = (format!("as 65001; {src} {ch}"), format!("as 65001; {b1} {ch}"));
        forwarded(&src, &b1, &format!("{from_ibgp}{more}")).0
    };
    assert_eq!(run("", "", ""), [""; 0], "no reflector");
    let a = run("rr client;", "", "");
    assert_eq!(
        a,
        [
            "origin: IGP",
            "as_path: 65003",
            "next_hop: 10.0.0.3",
            "local_pref: 50",
            "originator_id: 10.0.0.3",
            "cluster_list: 10.0.0.1"
        ]
    );
    let a = run(
        "rr client; rr cluster id 1.1.1.1;",
        "rr client; rr cluster id 2.2.2.2;",
        "80090409090909800a0405050505",
    );
    assert_eq!(a[4..], ["originator_id: 9.9.9.9", "cluster_list: 2.2.2.2 1.1.1.1 5.5.5.5"]);
    assert_eq!(
        run("rr client; rr cluster id 1.1.1.1;", "rr client; rr cluster id 2.2.2.2;", "800a0402020202"),
        [""; 0]
    );

    // To an external neighbor, or to an internal one with a reflector
    let community = |value: &str, to: &str| {
        let more = format!("{from_ibgp} c00804{value}");
        !forwarded(&format!("as 65001; rr client; {ch}"), &format!("{to}; {ch}"), &more).0.is_empty()
    };
    let to = ["as 65001", "as 65012; confederation 65000; confederation member yes", "as 65002"];
    let test = |value: &str| to.map(|t| community(value, t));
    assert_eq!(test("fde80001"), [true, true, true]);
    assert_eq!(test("ffffff01"), [true, true, false], "no-export");
    assert_eq!(test("ffffff02"), [false, false, false], "no-advertise");
    assert_eq!(test("ffffff03"), [true, false, false], "no-export-subconfed");
    assert!(community("ffffff01", "as 65002; interpret communities off"));
    // LLGR_STALE needs a neighbor which knows about it.
    assert!(!community("ffff0006", "as 65002"));
}

#[test]
fn roles() {
    let otc = |to: &str, more: &str| {
        let to = format!("as 65002; local role {to}; {CH}");
        let a = forwarded(&format!("as 65003; {CH}"), &to, &format!("{FROM_3}{more}")).0;
        let otc = a.iter().find_map(|l| l.strip_prefix("otc: ")).unwrap_or("none").to_string();
        (!a.is_empty()).then_some(otc)
    };
    let with = "c0230400000007";
    for role in ["provider", "peer", "rs_server"] {
        assert_eq!(otc(role, "").as_deref(), Some("65001"), "{role}");
    }
    for role in ["customer", "rs_client"] {
        assert_eq!(otc(role, "").as_deref(), Some("none"), "{role}");
    }
    for role in ["customer", "peer", "rs_client"] {
        assert_eq!(otc(role, with), None, "{role}");
    }
    assert_eq!(otc("provider", with).as_deref(), Some("7"));
}

#[test]
fn llgr_forwarding_requires_awareness_but_not_retention() {
    use crate::af::Afi;
    use crate::caps::Caps;
    let config = format!(
        "protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003;
           ipv4 {{ import filter {{ unset(bgp_community); accept; }}; export none; }}; }}
         protocol bgp dst {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; interpret communities off; {CH}; }}"
    );
    for (gr, family) in [(false, None), (true, None), (true, Some(Afi::IPV6)), (true, Some(Afi::IPV4))] {
        let mut w = Wire::new(&[], &config);
        let mut caps = Caps { gr_aware: gr, llgr_aware: true, ..Caps::default() };
        if let Some(af) = family {
            caps.family_mut(af).llgr_able = true;
        }
        w.peer_caps("dst", caps);
        w.receive("src", &update("", &format!("{FROM_3} c00804ffff0006"), "180a0102")).unwrap();
        let sent = w.sent("dst");
        assert_eq!(!sent.is_empty(), gr, "{family:?}");
        if gr {
            assert_eq!(
                super::find_attr(&sent[0], crate::attrs::BA_COMMUNITY),
                Some(super::hex("c00804ffff0006"))
            );
        }
    }
}

#[test]
fn restrictions_survive_policy() {
    let plain = format!("as 65002; {CH}");
    let import = "as 65003; ipv4 { import filter { unset(bgp_community); accept; }; export none; }";
    for c in ["ffffff01", "ffffff02", "ffffff03", "ffff0006"] {
        let incoming = format!("{FROM_3} c00804{c}");
        assert!(forwarded(import, &plain, &incoming).0.is_empty(), "{c}");
    }
    // Even a permitted internal hop must carry the restriction onward.
    let inside = format!("as 65001; {CH}");
    let a = forwarded(import, &inside, &format!("{FROM_3} c00804ffffff01")).0;
    assert!(a.iter().any(|l| l == "community: (65535,65281)"), "{a:?}");
    // Policy may add a first-hop instruction to the outgoing announcement.
    let add = |pair| {
        format!("as 65002; ipv4 {{ import none; export filter {{ bgp_community.add({pair}); accept; }}; }}")
    };
    let src = format!("as 65003; {CH}");
    let tagged = add("(65535,65282)");
    assert!(!forwarded(&src, &tagged, FROM_3).0.is_empty());
    assert!(forwarded(import, &tagged, &format!("{FROM_3} c00804ffffff02")).0.is_empty());
    assert!(forwarded(&src, &add("(65535,6)"), FROM_3).0.is_empty());
    let off = format!("as 65002; interpret communities off; {CH}");
    assert!(forwarded(&src, &off, &format!("{FROM_3} c00804ffff0006")).0.is_empty());
}

#[test]
fn otc_survives_unicast_policy() {
    let options = |direction, action| {
        let ch =
            CH.replace(&format!("{direction} all"), &format!("{direction} filter {{ {action}; accept; }}"));
        format!("as {}; {ch}", if direction == "import" { 65003 } else { 65002 })
    };
    let with = format!("{FROM_3} c0230400000007");
    for action in ["unset(bgp_otc)", "bgp_otc = 8"] {
        let src = options("import", action);
        assert!(forwarded(&src, &format!("as 65002; {CH}"), &with).0.is_empty());
        let out = options("export", action);
        assert!(forwarded(&format!("as 65003; {CH}"), &out, &with).0.is_empty());
    }
    let out = options("export", "bgp_otc = 8").replace("ipv4", "local role provider; ipv4");
    assert!(forwarded(&format!("as 65003; {CH}"), &out, FROM_3).0.is_empty());
}

/// Two VRFs of one VPN with the tables `t1` and `t2`
fn vpns() -> String {
    let vpn = |name: &str| {
        format!(
            "ipv4 table {name}; protocol l3vpn l{name} {{ ipv4 {{ table {name}; }}; vpn4 {{ table v4; }};
             mpls {{ table mt; domain md; }}; rd auto; route target (rt,1,1); }}"
        )
    };
    format!("vpn4 table v4; mpls table mt; mpls domain md; {} {}", vpn("t1"), vpn("t2"))
}
/// Routes of `t1` merged to `t2`
fn merge(options: &str) -> String {
    format!(
        "ipv4 table t1; ipv4 table t2; protocol aggregator {{ table t1; peer table t2; export all; {options}; }}"
    )
}
/// A route of `t1`, received from a neighbor with the attributes `more` or given by the option `own`, comes
/// by one of the ways above to `t2`. Is it announced to the neighbor of `b1`?
fn is_passed(way: &str, import: &str, to: &str, more: &str, own: &str) -> bool {
    let config = format!(
        "{way} protocol static {{ ipv4 {{ table t1; }}; {own} }}
         protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003; ipv4 {{ table t1; import {import}; export none; }}; }}
         protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 {to}; ipv4 {{ table t2; import none; export all; }}; }}"
    );
    let mut w = Wire::new(&[&STATIC, &L3VPN, &AGGREGATOR], &config);
    if !more.is_empty() {
        w.receive("src", &update("", &format!("{FROM_3} {more}"), "180a0102")).unwrap();
    }
    w.lab.settle();
    assert_eq!(w.lab.routes("t2").len(), 1, "{:?}", w.lab.log());
    !w.sent("b1").is_empty()
}

/// Neither VPN conversion nor a merge proves local origination.
#[test]
fn converted_routes() {
    let vpns = vpns();
    let copy =
        "merge by { for route r in routes do bgp_community = bgp_community.add(r.bgp_community); accept; }";
    let copied = merge(&format!("aggregate to 10.0.0.0/8; aggregate on net; {copy}"));
    let by_key = merge("aggregate to 10.0.0.0/8; aggregate on net, bgp_community; merge by { accept; }");
    let chosen = "bgp_community.add((65535, 65281)); bgp_community.add((9, 9));";
    let set = merge(&format!("aggregate to 10.0.0.0/8; aggregate on net; merge by {{ {chosen} accept; }}"));
    let run = |way: &str, to: &str, more: &str, own: &str| is_passed(way, "all", to, more, own);
    let (inside, outside) = ("as 65001", "as 65002");
    let community = |value: &str| format!("c00804{value}");
    let (none, no_export, no_advertise) =
        (community("fde80001"), community("ffffff01"), community("ffffff02"));
    for way in [&vpns, &copied, &by_key] {
        let test = |value: &str| [inside, outside].map(|to| run(way, to, value, ""));
        assert_eq!(test(&none), [true, true], "{way}");
        assert_eq!(test(&no_export), [true, false], "{way}");
        assert_eq!(test(&no_advertise), [false, false], "{way}");
        assert!(run(way, "as 65002; interpret communities off", &no_advertise, ""), "{way}");
    }
    let own = &format!("route 10.1.2.0/24 blackhole {{ {chosen} }};");
    for way in [&vpns, &copied, &by_key, &set] {
        assert!(!run(way, outside, "", own), "{way}");
    }
    assert!(!run(&set, outside, &none, ""));

    // Only To Customer
    let otc = "c0230400000007";
    let by_key = merge("aggregate to 10.0.0.0/8; aggregate on net, bgp_otc; merge by { accept; }");
    for way in [&vpns, &by_key] {
        let test = |role: &str, more: &str| run(way, &format!("as 65002; local role {role}"), more, "");
        for role in ["customer", "peer", "rs_client"] {
            assert_eq!([test(role, "c00804fde80001"), test(role, otc)], [true, false], "{role} {way}");
        }
        assert!(test("provider", otc));
    }
    let own = "route 10.1.2.0/24 blackhole { bgp_otc = 7; };";
    assert!(!run(&vpns, "as 65002; local role peer", "", own));
}

/// Filters on the way do not change who has given NO_EXPORT to the route.
#[test]
fn converted_routes_and_filters() {
    let to_8 = "aggregate to 10.0.0.0/8; aggregate on net";
    let no_export = "bgp_community.add((65535, 65281));";
    let all = "for route r in routes do bgp_community = bgp_community.add(r.bgp_community);";
    let vpns = vpns();
    let run = |way: &str, import: &str, more: &str| is_passed(way, import, "as 65002", more, "");
    // Set by the import filter: the origin, the path and other communities
    let import = |more: &str| {
        format!("filter {{ bgp_origin = ORIGIN_IGP; bgp_path.prepend(65003); bgp_community.add((65001, 1)); {more} accept; }}")
    };
    for way in [&vpns, &merge(&format!("{to_8}; merge by {{ {all} accept; }}"))] {
        assert!(run(way, &import(""), "c00804fde80001"));
        assert!(!run(way, &import(""), "c00804ffffff01"), "{way}");
        assert!(!run(way, &import("unset(bgp_origin);"), "c00804ffffff01"), "{way}");
        // It was taken into our routes with the community, as without the VPN.
        assert!(!run(way, &import(no_export), "c00804fde80001"), "{way}");
    }
    let stripped = merge(&format!(
        "{to_8}; merge by {{ {all} accept; }}; import filter {{ unset(bgp_community); accept; }}"
    ));
    assert!(run(&stripped, "all", "c00804fde80001"));
    assert!(!run(&stripped, "all", "c00804ffffff01"));
    // A merge script is not the final BGP export filter.
    for keys in ["", ", bgp_origin", ", bgp_path", ", bgp_community", ", bgp_origin, bgp_community"] {
        let way = merge(&format!("{to_8}{keys}; merge by {{ {no_export} accept; }}"));
        assert!(!run(&way, "all", "c00804fde80001"), "{keys}");
        assert!(!run(&way, "all", "c00804ffffff01"), "{keys}");
    }
    let shutdown = merge(&format!("{to_8}; merge by {{ {all} {no_export} accept; }}"));
    assert!(!run(&shutdown, "all", "c00804ffff0000"));
}

/// An aggregate says that it lacks something of its components, and who has made it (RFC 4271 5.1.6,
/// 5.1.7 and 9.2.2.2, RFC 1997).
#[test]
fn aggregates() {
    let exported = |options: &str, merge: &str, routes: &[(&str, &str)], is_old: bool, export: &str| {
        let (old, our_as) = if is_old { ("enable as4 off;", 23456) } else { ("", 70001) };
        let config = format!(
            "ipv4 table t1; ipv4 table t2; ipv4 table t3;
             protocol aggregator {{ table t1; peer table t2; export all; {options} merge by {{ {merge} accept; }}; }}
             protocol bgp src {{ local 10.0.0.1 as 70001; neighbor 10.0.0.3 as 65003; ipv4 {{ table t1; import all; export none; }}; }}
             protocol bgp b1 {{ local 10.0.0.1 as 70001; neighbor 10.0.0.2 as 65002; {old} ipv4 {{ table t2; import none; export {export}; }}; }}
             protocol bgp b2 {{ local 10.0.0.2 as 65002; neighbor 10.0.0.1 as {our_as}; router id 10.0.0.2; multihop; {old}
               ipv4 {{ table t3; import all; export none; gateway recursive; igp table master4; }}; }}"
        );
        let mut w = Wire::new(&[&AGGREGATOR], &config);
        for (net, more) in routes {
            let msg = |path| update("", &format!("40010100 {path} 4003040a000003 {more}"), net);
            w.receive("src", &msg("40020e02030000fdeb0000fdec0000fded")).unwrap();
        }
        w.lab.settle();
        w.pass("b1", "b2");
        let a = attrs(&mut w, "t3");
        assert!(a.iter().any(|a| a.starts_with("next_hop")), "{a:?} {:?}", w.lab.log());
        let is_wanted = |a: &&String| a.starts_with("atomic") || a.starts_with("aggr");
        a.iter().filter(is_wanted).cloned().collect::<Vec<_>>()
    };
    let run = |options: &str, merge: &str, routes: &[(&str, &str)], is_old: bool| {
        exported(options, merge, routes, is_old, "all")
    };
    let (to_8, on_net) = ("aggregate to 10.0.0.0/8;", "aggregate to 10.0.0.0/8; aggregate on net;");
    let two = [("100a01", ""), ("100a02", "")];
    let ours = ["atomic_aggr:", "aggregator: 10.0.0.1 AS70001"];
    assert_eq!(run(on_net, "", &two, false), ours);
    // Over a session without AS numbers of 32 bits
    assert_eq!(run(on_net, "", &two, true), ours);
    // The whole path is there, or a part of it.
    let copy = "for route r in routes do bgp_path = r.bgp_path;";
    assert_eq!(run(on_net, copy, &two, false), [""; 0]);
    let cut = format!("{copy} bgp_path.delete(65004);");
    assert_eq!(run(on_net, &cut, &two, false), ours);
    let by_path = format!("{to_8} aggregate on net, bgp_path;");
    assert_eq!(run(&by_path, "", &two, false), [""; 0]);

    // A component has the attributes already. AGGREGATOR is about that one only.
    let marked = [("100a01", ""), ("100a02", "400600 c00708000000070a090909")];
    assert_eq!(run(on_net, copy, &marked, false), ours);
    assert_eq!(run(&by_path, "", &marked[1..], false), ours);
    let by_aggregator = format!("{to_8} aggregate on net, bgp_path, bgp_aggregator;");
    assert_eq!(run(&by_aggregator, "", &marked[1..], false), ours);
    // Somebody else has aggregated a route when its network does not change here.
    assert_eq!(run("aggregate on net, bgp_atomic_aggr;", "", &marked[1..], false), ours[..1]);
    // Lost communities
    let tagged = [("100a01", "c00804fde80001"), ("100a02", "")];
    assert_eq!(run(on_net, copy, &tagged, false), ours);
    let all = format!("{copy} for route r in routes do bgp_community = bgp_community.add(r.bgp_community);");
    assert_eq!(run(on_net, &all, &tagged, false), [""; 0]);

    // The filter decides.
    assert_eq!(run(on_net, "unset(bgp_atomic_aggr);", &two, false), [""; 0]);
    let own = "bgp_aggregator_asn = 5; bgp_aggregator_id = 1.2.3.4;";
    assert_eq!(run(on_net, own, &two, false), ["atomic_aggr:", "aggregator: 1.2.3.4 AS5"]);
    let export = |f: &str| exported(on_net, "", &two, false, &format!("filter {{ {f} accept; }}"));
    assert_eq!(export("unset(bgp_aggregator);"), ours[..1]);
    assert_eq!(export("unset(bgp_atomic_aggr);"), [""; 0]);
    // Nothing is aggregated when the network does not change.
    assert_eq!(run("aggregate on net;", "", &two[..1], false), [""; 0]);
    assert_eq!(run("aggregate to 10.1.0.0/16; aggregate on net;", "", &two[..1], false), [""; 0]);
}

/// RFC 4271 9.2.2.2: the least certain origin of the components
#[test]
fn origin_of_aggregates() {
    let run = |options: &str, filter: &str, origins: &[u8]| {
        let config = format!(
            "{} ipv4 table t3;
             protocol static {{ ipv4 {{ table t1; }}; route 10.9.0.0/16 blackhole; }}
             protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003; ipv4 {{ table t1; import all; export none; }}; }}
             protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001; ipv4 {{ table t2; import none; export all; }}; }}
             protocol bgp b2 {{ local 10.0.0.2 as 65001; neighbor 10.0.0.1 as 65001; router id 10.0.0.2; multihop;
               ipv4 {{ table t3; import all; export none; gateway recursive; igp table master4; }}; }}",
            merge(&format!("{options}; merge by {{ {filter} accept; }}"))
        );
        let mut w = Wire::new(&[&STATIC, &AGGREGATOR], &config);
        for (i, origin) in origins.iter().enumerate() {
            let attrs = format!("400101{origin:02x} 40020602010000fdeb 4003040a000003");
            w.receive("src", &update("", &attrs, &format!("180a01{i:02x}"))).unwrap();
        }
        w.lab.settle();
        w.pass("b1", "b2");
        attrs(&mut w, "t3")[0].clone()
    };
    let to_8 = "aggregate to 10.0.0.0/8; aggregate on net";
    for (origins, expected) in [
        (&[0, 0][..], "origin: IGP"),
        (&[0, 1, 0], "origin: EGP"),
        (&[2, 1, 0], "origin: Incomplete"),
        (&[0, 1, 2], "origin: Incomplete"),
        (&[], "origin: IGP"),
    ] {
        assert_eq!(run(to_8, "", origins), expected);
        let changed = if origins.contains(&2) { "origin: Incomplete" } else { "origin: EGP" };
        assert_eq!(run(to_8, "bgp_origin = ORIGIN_EGP;", origins), changed);
        assert_eq!(run(to_8, "unset(bgp_origin);", origins), expected);
    }
}

/// A restored NO_EXPORT is no evidence that a local route came from BGP.
#[test]
fn aggregate_community_and_origin() {
    use super::{find_attr, hex};
    use crate::attrs::{BA_COMMUNITY, BA_LARGE_COMMUNITY, BA_ORIGIN};

    for keys in ["", ", bgp_community"] {
        let config = format!(
            "{} protocol static {{ ipv4 {{ table t1; }};
                 route 10.1.1.0/24 blackhole {{ bgp_community.add((65535,65281)); }}; }}
             protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65011;
                 confederation 65000; confederation member yes;
                 ipv4 {{ table t1; import all; export none; }}; }}
             protocol bgp inside {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001;
                 ipv4 {{ table t2; import none;
                   export filter {{ bgp_large_community.add((1,2,3)); accept; }}; }}; }}
             protocol bgp outside {{ local 10.0.0.1 as 65001; neighbor 10.0.0.4 as 64497;
                 confederation 65000; ipv4 {{ table t2; import none; export all; }}; }}",
            merge(&format!("aggregate to length 8; aggregate on net{keys}; merge by {{ accept; }}"))
        );
        let mut w = Wire::new(&[&STATIC, &AGGREGATOR], &config);
        let check = |w: &mut Wire, origin| {
            let messages = w.sent("inside");
            let [msg] = messages.as_slice() else { panic!("{keys}: {messages:?}") };
            assert_eq!(find_attr(msg, BA_ORIGIN), Some(hex(origin)), "{keys}");
            assert_eq!(find_attr(msg, BA_COMMUNITY), Some(hex("c00804ffffff01")));
            assert_eq!(find_attr(msg, BA_LARGE_COMMUNITY), Some(hex("c0200c000000010000000200000003")));
            assert!(w.sent("outside").is_empty());
        };
        check(&mut w, "40010100");
        let input =
            "40010102 40020c 0301 0000fdf3 0201 0000fbf0 4003040a000003 40050400000032 c00804ffffff01";
        w.receive("src", &update("", input, "180a0102")).unwrap();
        check(&mut w, "40010102");
        w.receive("src", &update("180a0102", "", "")).unwrap();
        check(&mut w, "40010100");
    }
}

/// VPN conversion preserves the distinction between learned and local
/// attributes even if the import filter removed ORIGIN (RFC 4271 §5).
#[test]
fn unknown_attributes_of_converted_routes() {
    use super::{find_attr, hex};
    use crate::attrs::{BA_COMMUNITY, BA_ORIGIN};

    let (unknown, partial) = ("c0fa0401020304", "e0fa0401020304");
    let way = vpns();
    let sent = |import: &str, more: &str, own: &str, code| {
        let config = format!(
            "{way} attribute bgp 0xfb bytestring known; protocol static {{ ipv4 {{ table t1; }}; {own} }}
             protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003; ipv4 {{ table t1; import {import}; export none; }}; }}
             protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001; ipv4 {{ table t2; import none;
               export filter {{ bgp_community.add((1,2)); accept; }}; }}; }}"
        );
        let mut w = Wire::new(&[&STATIC, &L3VPN], &config);
        if own.is_empty() {
            w.receive("src", &update("", &format!("{FROM_3} {more}"), "180a0102")).unwrap();
        }
        w.lab.settle();
        let messages = w.sent("b1");
        let attr = |code| messages.iter().find_map(|msg| find_attr(msg, code)).unwrap();
        (attr(BA_ORIGIN), attr(code), attr(BA_COMMUNITY))
    };
    let strip = "filter { unset(bgp_origin); accept; }";
    for input in [unknown, partial] {
        assert_eq!(sent("all", input, "", 0xfa), (hex("40010100"), hex(partial), hex("e0080400010002")));
    }
    assert_eq!(sent(strip, unknown, "", 0xfa), (hex("40010102"), hex(partial), hex("e0080400010002")));
    // A locally originated attribute on a new route stays complete.
    let own = "route 10.1.2.0/24 blackhole { known = hex:01020304; };";
    assert_eq!(sent("all", "", own, 0xfb), (hex("40010100"), hex("c0fb0401020304"), hex("c0080400010002")));
}

/// Next hops of VPN routes: the router with the site for its own ones, RFC 4364 4.3.2, and what other
/// routers have announced behind a reflector and at the border of an AS (RFC 4364 4.3.3 and 10 b).
#[test]
fn next_hops_of_vpn_routes() {
    let next_hop = |own: &str, from: &str, to: &str, options: &str| {
        let config = format!(
            "ipv4 table t1; ipv4 table t2; vpn4 table v4; vpn4 table w4; mpls table mt; mpls domain md;
             protocol static {{ ipv4 {{ table t1; }}; {own} }}
             protocol l3vpn l {{ ipv4 {{ table t1; }}; vpn4 {{ table v4; }}; mpls {{ table mt; domain md; }};
               rd 1:1; route target (rt,1,1); }}
             protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as {from};
               vpn4 mpls {{ table v4; import all; export none; gateway recursive; igp table master4;
                 allow unresolved next hop; }};
               mpls {{ table mt; domain md; }}; ipv4 {{ import all; export none; }}; }}
             protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as {to};
               vpn4 mpls {{ table v4; import none; export all; {options} }}; mpls {{ table mt; domain md; }}; }}
             protocol bgp b2 {{ local 10.0.0.2 as {to}; neighbor 10.0.0.1 as 65001; router id 10.0.0.2; multihop;
               vpn4 mpls {{ table w4; import all; export none; gateway recursive; igp table t2; }}; }}"
        );
        let mut w = Wire::new(&[&STATIC, &L3VPN], &config);
        if own.is_empty() {
            // With the label 200 and without any target
            let path = "40010100 400200 40050400000064";
            let nlri = "70 000c81 0000000100000002 0a0201";
            let nlri: String = nlri.split(' ').collect();
            let reach = format!("900e0020 000180 0c 0000000000000000 0a000003 00 {nlri}");
            let path = if from == "65001" { path } else { "40010100 40020602010000fdeb" };
            w.receive("src", &update("", &format!("{path}{reach}"), "")).unwrap();
        }
        w.lab.settle();
        w.pass("b1", "b2");
        let a = attrs(&mut w, "w4");
        let of = |name: &str| a.iter().find_map(|a| a.strip_prefix(name)).unwrap_or("none").to_string();
        assert_eq!(w.lab.log_level(bird_core::log::Level::Err), [""; 0]);
        (of("next_hop: "), of("mpls_label_stack: "))
    };
    let is = |nh: &str, label: &str| (nh.to_string(), label.to_string());
    let (this, site) = (is("10.0.0.1", "1000"), "route 10.1.0.0/16 via 10.0.1.9;");
    let labelled = "route 10.1.0.0/16 via 10.0.0.9 mpls 77;";
    // Customers are behind this router, whatever way leads to them.
    for own in [site, "route 10.1.0.0/16 via 10.0.0.9;", labelled, "route 10.1.0.0/16 blackhole;"] {
        for options in ["", "next hop self;"] {
            assert_eq!(next_hop(own, "65001", "65001", options), this, "{own} {options}");
            assert_eq!(next_hop(own, "65001", "65002", options), this, "{own} {options}");
        }
        assert_eq!(next_hop(own, "65001", "65001; rr client", ""), this, "{own}");
    }
    // A router which only distributes routes
    assert_eq!(next_hop(site, "65001", "65001", "next hop keep;"), is("10.0.1.9", "3"));
    assert_eq!(next_hop(labelled, "65001", "65001", "next hop keep;"), is("10.0.0.9", "77"));

    let theirs = is("10.0.0.3", "200");
    // Reflector, and routes from the other AS as they are
    assert_eq!(next_hop("", "65001; rr client", "65001", ""), theirs);
    assert_eq!(next_hop("", "65003", "65001", ""), theirs);
    // The border of an AS, with an own label
    assert_eq!(next_hop("", "65003", "65001", "next hop self;"), this);
    assert_eq!(next_hop("", "65001", "65002", "next hop self;"), this);
}

#[test]
fn accumulated_igp_metric() {
    let run = |b1: &str, more: &str| {
        let src = "as 65003; ipv4 { import all; export none; cost 20; aigp; }";
        let a = forwarded(
            src,
            &format!("as 65002; ipv4 {{ import all; export all; {b1} }}"),
            &format!("{FROM_3}{more}"),
        );
        a.0.iter().find_map(|l| l.strip_prefix("aigp: ")).map(|s| s.to_string())
    };
    let aigp = "801a0b01000b0000000000000005";
    assert_eq!(run("aigp; next hop self;", aigp).as_deref(), Some("25"));
    // The next hop is not ours, so the metric is not changed.
    assert_eq!(run("aigp;", aigp).as_deref(), Some("5"));
    assert_eq!(run("aigp off; next hop self;", aigp), None);
    assert_eq!(run("aigp originate; next hop self;", ""), None, "not for routes of BGP");
}

/// Local routes, sent to neighbors with and without support of long AS numbers.
#[test]
fn local_routes() {
    let run = |options: &str, export: &str| {
        let config = format!(
            "protocol static {{ ipv4; route 10.1.2.0/24 via 10.0.0.9; }}
             protocol bgp b1 {{ local 10.0.0.1 {options}; ipv4 {{ import all; {export}; }}; }}"
        );
        let mut w = Wire::new(&[&STATIC], &config);
        let msgs = w.sent("b1");
        assert!(msgs.len() <= 1);
        (msgs.into_iter().next().unwrap_or_default(), w.lab.log())
    };
    let msg = |attrs: &str| (update("", attrs, "180a0102"), vec![]);
    // The gateway is a neighbor on the same network.
    assert_eq!(
        run("as 65001; neighbor 10.0.0.2 as 65002", "export all"),
        msg("40010100 40020602010000fde9 4003040a000009")
    );
    assert_eq!(
        run("as 65001; neighbor 10.0.0.2 as 65001", "export all; next hop self"),
        msg("40010100 400200 4003040a000001 40050400000064")
    );
    assert_eq!(
        run(
            "as 65001; neighbor 10.0.0.2 as 65002",
            "aigp originate; next hop self; export filter { igp_metric = 30; accept; }"
        ),
        msg("40010100 40020602010000fde9 4003040a000001 801a0b01000b000000000000001e")
    );
    // An old neighbor
    assert_eq!(
        run("as 100000; neighbor 10.0.0.2 as 65002; enable as4 off", "export all"),
        msg("40010100 40020402015ba0 4003040a000009 c011060201000186a0")
    );
    // Attributes from filters
    assert_eq!(
        run(
            "as 65001; neighbor 10.0.0.2 as 65002",
            "export filter { bgp_community.add((2,2)); bgp_community.add((1,1)); bgp_local_pref = 5;
               bgp_ext_community.add((rt, 1, 1)); bgp_large_community.add((1,2,3)); accept; }"
        ),
        msg("40010100 40020602010000fde9 4003040a000009 c008080001000100020002 c010080002000100000001
             c0200c000000010000000200000003")
    );
}

/// Flag Partial, RFC 4271 5: an optional transitive attribute was not attached by
/// the origin of the route.
#[test]
fn partial_flag() {
    let config = format!(
        "protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003; {CH}; }}
         protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; ipv4 {{ import all;
           export filter {{ bgp_large_community.add((1,2,3)); accept; }}; }}; }}"
    );
    let mut w = Wire::new(&[], &config);
    w.receive("src", &update("", &format!("{FROM_3}c00804fde80001 c0630101"), "180a0102")).unwrap();
    let expected = "40010100 40020a02020000fde90000fdeb 4003040a000003 c00804fde80001
        e0200c000000010000000200000003 e0630101";
    assert_eq!(w.sent("b1"), [update("", expected, "180a0102")]);
}

// Transmission

/// Session with static routes and options of its channel.
fn sender(routes: &str, channel: &str) -> Wire {
    let config = format!(
        "protocol static st {{ ipv4 {{ export none; }}; {routes} }}
         protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
           ipv4 {{ import all; export all; {channel} }}; }}"
    );
    Wire::new(&[&STATIC], &config)
}

#[test]
fn many_networks() {
    let routes: String =
        (0..3000).map(|i| format!("route 11.{}.{}.0/24 via 10.0.0.9;", i / 256, i % 256)).collect();
    let mut w = sender(&routes, "");
    let msgs = w.sent("b1");
    // Each network has 4 octets.
    let expected = (3000 * 4_usize).div_ceil(4096 - 19 - 4 - 20 - 3);
    assert_eq!(msgs.len(), expected);
    let count: usize = msgs.iter().map(|m| m.len() - 4 - 20).sum();
    assert_eq!(count, 3000 * 4);
    assert_eq!(w.sent("b1").len(), 0);
    // All of them are withdrawn.
    w.lab.command("disable st");
    let msgs = w.sent("b1");
    assert_eq!(msgs.iter().map(|m| m.len() - 4).sum::<usize>(), 3000 * 4);
    assert_eq!(msgs.len(), 3);
}

/// Once the announcement has gone, the old source can be held solely by
/// a withdrawal. A different source must not replace that withdrawal.
#[test]
fn withdrawal_until_sent() {
    use crate::txqueue::Next;
    let mut w = sender("", "add paths tx;");
    let st = w.lab.proto("st");
    let (pid, ch) = (st.id, st.main_channel.unwrap());
    let n = NetAddr::host(Ip4(0xc000_0201).into());
    let announce = |w: &mut Wire, private| {
        let src = w.lab.core.rt_get_source(pid, private);
        let route = Rte::new(Rta::new(Rts::Static, Scope::Universe, Rtd::Blackhole), &src);
        w.lab.core.rte_update(ch, &n, Some(route), &src);
        src
    };
    let old = announce(&mut w, 10);
    let id = old.global_id;
    assert_eq!(w.sent("b1").len(), 1);
    w.lab.core.rte_update(ch, &n, None, &old);
    let queued = w.with("b1", |p, _| p.channels[0].tx.peek(Next::Withdraw));
    assert_eq!(queued, Some((n.clone(), id)));
    drop(old);
    w.lab.core.rt_prune_sources();
    let new = announce(&mut w, 20);
    w.with("b1", |p, core| {
        let tx = &mut p.channels[0].tx;
        assert_eq!(tx.select(), Some(Next::Withdraw));
        assert_eq!(tx.peek(Next::Withdraw), Some((n.clone(), id)));
        tx.pop(Next::Withdraw);
        core.rt_prune_sources();
        assert!(core.rt_find_source(pid, 10).is_none());
        assert_ne!(new.global_id, id);
        assert_eq!(tx.select(), Some(Next::Announce));
        assert_eq!(tx.peek(Next::Announce), Some((n, new.global_id)));
    });
}

/// More paths of one network
#[test]
fn additional_paths() {
    let config = "ipv4 table t2;
         protocol static s1 { ipv4; route 10.1.2.0/24 via 10.0.0.8; }
         protocol static s2 { ipv4 { preference 50; }; route 10.1.2.0/24 via 10.0.0.9; }
         protocol bgp b1 { local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
           ipv4 { import all; export all; add paths tx; }; }
         protocol bgp b2 { local 10.0.0.2 as 65002; neighbor 10.0.0.1 as 65001; multihop;
           ipv4 { table t2; import all; export none; add paths rx; gateway recursive; }; }";
    let mut w = Wire::new(&[&STATIC], config);
    assert_eq!(w.pass("b1", "b2"), 2);
    let hops = |w: &mut Wire| {
        let mut v: Vec<_> = attrs(w, "t2").into_iter().filter(|a| a.starts_with("next_hop")).collect();
        v.sort();
        v
    };
    assert_eq!(hops(&mut w), ["next_hop: 10.0.0.8", "next_hop: 10.0.0.9"]);
    w.lab.command("disable s1");
    assert_eq!(w.pass("b1", "b2"), 1);
    assert_eq!(hops(&mut w), ["next_hop: 10.0.0.9"]);
    let info = w.with("b2", |p, _| p.info.clone());
    assert_eq!(info.remote_as, 65001);
}

/// Keep more sources waiting than the reflector caches at once. The clients
/// share an address, a received path ID and attributes, but have distinct router IDs.
#[test]
fn reflection_of_waiting_paths() {
    use super::{assert_distinct_ports, find_attr, hex, update_sections, BgpProto};
    use crate::export::Origins;
    use std::collections::{BTreeMap, BTreeSet};

    let mut config = String::from(
        "protocol bgp dst { local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001;
           ipv4 { import none; export all; add paths tx; }; }",
    );
    let mut clients: Vec<_> = (1..=Origins::MAX as u32 + 1).collect();
    for i in &clients {
        config.push_str(&format!(
            "protocol bgp src{i} {{
               local 10.0.0.1 port {port} as 65001; neighbor 10.0.0.3 port {port} as 65001;
               rr client; direct; ipv4 {{ gateway direct; import all; export none; add paths rx; }}; }}",
            port = 2000 + i,
        ));
    }
    let nlri = "00000007 180a0102";
    let announce = update("", "40010100 400200 4003040a000003 40050400000064", nlri);
    let withdraw = update(nlri, "", "");
    for _ in 0..2 {
        let mut w = Wire::new(&[], &config);
        assert_distinct_ports(&w.lab, clients.iter().map(|i| format!("src{i}")));
        let dst = w.lab.proto("dst").id;
        let mut waiting = BTreeSet::new();
        for &i in &clients {
            let name = format!("src{i}");
            let id = w.with(&name, |p, core| {
                p.remote_id = 0xc000_0200 + i;
                p.stats.established_transitions = 1;
                p.publish_info(core);
                p.id
            });
            w.receive(&name, &announce).unwrap();
            assert!(waiting.insert(id));
            if waiting.len() < Origins::MAX {
                continue;
            }

            // The cache fills and then loses earlier origins while all paths still wait.
            let c = &w.lab.core.proto_ref::<BgpProto>(dst).unwrap().channels[0];
            assert_eq!(c.tx.len(), waiting.len());
            let cached: BTreeSet<_> = c.origins.protocols().collect();
            if waiting.len() == Origins::MAX {
                assert_eq!(cached, waiting);
            } else {
                assert!(cached.contains(&id));
                assert!(cached.len() < waiting.len());
            }
        }
        let mut paths = BTreeMap::new();
        for msg in w.sent("dst") {
            let (gone, _, net) = update_sections(&msg);
            assert!(gone.is_empty());
            assert_eq!(net.len(), 8);
            assert_eq!(net[4..], [24, 10, 1, 2]);
            let originator = find_attr(&msg, 9).unwrap();
            assert!(paths.insert(originator, net.to_vec()).is_none());
        }
        assert_eq!(paths.values().collect::<BTreeSet<_>>().len(), clients.len());

        // Each received withdrawal must remove the path sent for that client.
        for &i in &clients {
            w.receive(&format!("src{i}"), &withdraw).unwrap();
            let originator = hex(&format!("800904 {:08x}", 0xc000_0200 + i));
            let sent = w.sent("dst");
            assert_eq!(sent.len(), 1);
            let (gone, attrs, announced) = update_sections(&sent[0]);
            assert_eq!(gone, paths.remove(&originator).unwrap());
            assert!(attrs.is_empty() && announced.is_empty());
        }
        assert!(paths.is_empty());
        clients.reverse();
    }
}

fn large_update(count: u32, extra: &str, nets: &str) -> Vec<u8> {
    let mut a = format!("40010100 400200 4003040a000003 40050400000064 {extra} d008{:04x}", count * 4);
    for i in 0..count {
        a.push_str(&format!("{:08x}", 0x0001_0000 + i));
    }
    update("", &a, nets)
}

fn size_config(mode: &str) -> String {
    format!(
        "ipv4 table master4 sorted;
         protocol static backup {{ ipv4 {{ preference 50; }}; route 10.1.2.0/24 via 10.0.0.9; }}
         protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65001;
             direct; enable extended messages; ipv4 {{ import all; export none; gateway direct; }}; }}
         protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
             enable extended messages; ipv4 {{ import none; export all; export table; {mode} }}; }}"
    )
}

/// 19 header + 4 lengths + ORIGIN, AS_PATH, NEXT_HOP (4 + 9 + 7)
/// + 4 community header + data + 4 NLRI. No fixed reserve is needed.
#[test]
fn update_size_decides_export() {
    let attrs = |count| large_update(count, "", "180a0102");
    for mode in ["", "secondary;", "add paths tx;"] {
        let mut w = Wire::new(&[&STATIC], &size_config(mode));
        w.peer_caps("src", crate::caps::Caps { ext_messages: true, ..Default::default() });
        w.sent("b1");
        w.receive("src", &attrs(1000)).unwrap();
        let msgs = w.sent("b1");
        assert_eq!(msgs.len(), 1);
        let add_path = mode == "add paths tx;";
        assert_eq!(msgs[0].len() + 19, if add_path { 4055 } else { 4051 });
        w.receive("src", &attrs(1012)).unwrap();
        let sent = w.sent("b1");
        if add_path {
            // The backup stays announced. Only the path ID from the
            // previous UPDATE is withdrawn.
            let announced = &msgs[0][msgs[0].len() - 8..];
            assert_eq!(sent, [[&[0, 8][..], announced, &[0, 0]].concat()]);
        } else if mode.is_empty() {
            assert_eq!(sent, [update("180a0102", "", "")]);
        } else {
            assert_eq!(sent, [update("", "40010100 40020602010000fde9 4003040a000009", "180a0102")]);
        }
        for cmd in ["show route export b1", "show route exported b1", "show route export table b1.ipv4"] {
            let shown = w.lab.cli(cmd);
            assert!(!shown.contains("[src "), "{shown}");
            assert_eq!(shown.contains("[backup "), !mode.is_empty(), "{shown}");
        }
        assert_eq!(w.lab.channel("b1").stats.exp_routes, u32::from(!mode.is_empty()));
        assert!(w.sent("b1").is_empty());
        w.receive("src", &attrs(1000)).unwrap();
        assert_eq!(w.sent("b1"), msgs);
    }
    let mut w = Wire::new(&[&STATIC], &size_config(""));
    for peer in ["src", "b1"] {
        w.peer_caps(peer, crate::caps::Caps { ext_messages: true, ..Default::default() });
    }
    w.sent("b1");
    w.receive("src", &attrs(1012)).unwrap();
    let sent = w.sent_limited("b1", 65535);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].len() + 19, 4099);
}

/// A reduced copy is valid only for the current prefix and peer.
#[test]
fn reduce_learned_aggregator() {
    let aggr = "c00708 00010001 0a000003";
    let (short, long) = ("080b", "180a0102");
    let cfg = size_config("")
        + "protocol bgp wide { local 10.0.0.1 as 65001; neighbor 10.0.0.4 as 65002;
        enable extended messages; ipv4 { import none; export all; }; }";
    for nets in [format!("{short}{long}"), format!("{long}{short}")] {
        let mut w = Wire::new(&[&STATIC], &cfg);
        for peer in ["src", "wide"] {
            w.peer_caps(peer, crate::caps::Caps { ext_messages: true, ..Default::default() });
        }
        w.sent("wide");
        w.sent("b1");
        w.receive("src", &large_update(1009, aggr, &nets)).unwrap();
        let mut sent = w.sent("b1");
        sent.sort_by_key(Vec::len);
        assert_eq!(sent.iter().map(|m| m.len() + 19).collect::<Vec<_>>(), [4087, 4096]);
        let contains = |m: &[u8]| super::find_attr(m, 7) == Some(super::hex(aggr));
        assert!(sent[0].ends_with(&super::hex(long)) && !contains(&sent[0]));
        assert!(sent[1].ends_with(&super::hex(short)) && contains(&sent[1]));
        let wide = w.sent_limited("wide", 65535);
        assert_eq!(wide.len(), 1);
        assert!(contains(&wide[0]));
        assert_eq!(wide[0].len() + 19, 4100);
    }

    // A two-octet peer must not get an orphan AS4_AGGREGATOR. Removing
    // AGGREGATOR must leave the independent ATOMIC_AGGREGATE untouched.
    for (options, size) in [("", 4090), ("enable as4 off;", 4091)] {
        let (input_attrs, expected) = if options.is_empty() {
            (aggr.to_owned(), None)
        } else {
            (format!("400600 {aggr}"), Some(super::hex("400600")))
        };
        let cfg = size_config("")
            .replace("neighbor 10.0.0.2 as 65002;", &format!("neighbor 10.0.0.2 as 65002; {options}"));
        let mut w = Wire::new(&[&STATIC], &cfg);
        w.peer_caps("src", crate::caps::Caps { ext_messages: true, ..Default::default() });
        w.sent("b1");
        w.receive("src", &large_update(1010, &input_attrs, "100c01")).unwrap();
        let sent = w.sent("b1");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].len() + 19, size);
        assert_eq!(super::find_attr(&sent[0], 6), expected);
        for code in [7, 18] {
            assert_eq!(super::find_attr(&sent[0], code), None);
        }
    }
}

/// Rules which fill whole messages or are longer than them
#[test]
fn long_flowspec_rules() {
    let config = "flow4 table f4;
         protocol bgp b1 { local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
           flow4 { import all; export all; add paths tx; validate off; }; }";
    let mut w = Wire::new(&[], config);
    let rule = |first: u8, ports: usize| {
        let mut body = vec![1, 24, 10, 1, first, 4];
        for i in 0..ports {
            let end = if i + 1 == ports { 0x80 } else { 0 };
            body.extend([end | 0x11, (i / 256) as u8, i as u8]);
        }
        NetAddr::Flow4(Rc::new(bird_core::lib::flowspec::FlowSpec::decode(false, &body).unwrap()))
    };
    let queue = |w: &mut Wire, rules: Vec<NetAddr>, attrs: bool| {
        w.with("b1", |p, _| {
            let mut l = EaList::new();
            crate::attrs::set_int(&mut l, crate::attrs::BA_ORIGIN, 0, 0);
            for n in &rules {
                p.channels[0].tx.set(n, 5, attrs.then(|| l.clone()));
            }
        });
    };
    // Rules of about 1500 octets
    let rules: Vec<_> = (0..10).map(|i| rule(i, 500)).collect();
    for attrs in [true, false] {
        queue(&mut w, rules.clone(), attrs);
        let msgs = w.sent("b1");
        assert_eq!(msgs.len(), 5);
        let mut found = vec![];
        for m in &msgs {
            // MP_REACH_NLRI without a next hop, or MP_UNREACH_NLRI
            let start = if attrs { 4 + 4 + 5 } else { 4 + 4 + 3 };
            let len = u16::from_be_bytes([m[6], m[7]]) as usize;
            let nlri = &m[start..8 + len];
            let af = crate::af::Afi::FLOW4.desc().unwrap();
            found.extend(crate::nlri::NlriReader::new(af, nlri, true, attrs).map(|n| n.unwrap().net));
        }
        assert_eq!(found, rules);
    }
    // A rule of 4000 octets fits only without attributes, a longer one never does.
    let longer = rule(1, 1360);
    let text = longer.to_string();
    for attrs in [true, false] {
        queue(&mut w, vec![longer.clone(), rule(2, 1)], attrs);
        let msgs = w.sent("b1");
        assert_eq!(msgs.len(), 1, "no message without networks");
        let expected = format!("b1: Route {text} does not fit into a message");
        // An announcement is changed to a withdrawal at first.
        assert_eq!(w.lab.log(), vec![expected; if attrs { 2 } else { 1 }]);
    }
}

/// Announcements wait for the next round, withdrawals do not.
#[test]
fn advertisement_interval() {
    let route = "route 11.0.0.0/24 via 10.0.0.9;";
    let mut w = sender(route, "advertisement interval 1000;");
    let next = |w: &mut Wire| {
        w.with("b1", |p, core| {
            let mut buf = vec![];
            p.create_update(core, 0, &mut buf, 4000).then_some(buf)
        })
    };
    let is_withdraw = |m: &[u8]| m[..2] != [0, 0];
    // The initial transfer
    assert!(!is_withdraw(&next(&mut w).unwrap()));
    assert_eq!(next(&mut w), None);

    w.lab.command("disable st");
    assert!(is_withdraw(&next(&mut w).unwrap()));
    w.lab.command("enable st");
    w.lab.settle();
    assert_eq!(next(&mut w), None);
    let left = w.with("b1", |p, core| {
        assert_eq!(p.channels[0].tx.len(), 1);
        core.timer_remains(p.channels[0].advertising.timer())
    });
    assert!((Btime::secs(740)..=Btime::secs(1000)).contains(&left), "{left:?}");
    // Only the last state is sent.
    w.lab.command("disable st");
    assert!(is_withdraw(&next(&mut w).unwrap()));
    assert_eq!(next(&mut w), None);

    let mut w = sender(route, "advertisement interval 50 ms;");
    assert!(next(&mut w).is_some());
    assert_eq!(next(&mut w), None);
    w.lab.command("restart st");
    w.lab.settle();
    w.lab.wait(Btime::millis(60));
    assert!(!is_withdraw(&next(&mut w).unwrap()));
    // The end of a session
    w.with("b1", |p, core| p.reset_advertising(core, 0));
    assert!(w.with("b1", |p, _| p.channels[0].advertising.timer() == TimerId::NONE));
}

/// Whatever code an unknown attribute has, it is sent further.
#[test]
fn unknown_attributes() {
    let codes: Vec<u8> = (0..=255).filter(|c| crate::attrs::attr_desc(*c).is_none()).collect();
    assert!([0, 11, 254, 255].iter().all(|c| codes.contains(c)));
    let unknown: String = codes.iter().map(|c| format!("c0{c:02x}0107")).collect();
    let optional: String = codes.iter().map(|c| format!("80{c:02x}0107")).collect();
    let base = "40010100 40020a02020000fdea00000007 4003040a000002";
    let mut w = Wire::new(
        &[],
        "protocol bgp b1 { local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; ipv4 { import all; export none; }; }
         protocol bgp b2 { local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003; ipv4 { import none; export all; }; }",
    );
    w.receive("b1", &update("", &format!("{base}{unknown}"), "180a0102")).unwrap();
    let [msg] = &w.sent("b2")[..] else { panic!("one message") };
    let sent: Vec<u8> = msg.windows(4).filter(|a| a[0] == 0xe0 && a[2..] == [1, 7]).map(|a| a[1]).collect();
    assert_eq!(sent, codes);
    // Optional attributes which are not transitive are not.
    w.receive("b1", &update("", &format!("{base}{optional}"), "180a0102")).unwrap();
    let [msg] = &w.sent("b2")[..] else { panic!("one message") };
    assert!(!msg.windows(4).any(|a| a[2..] == [1, 7]), "{msg:02x?}");
}

/// Attributes made once for many networks are not used after a change of options.
#[test]
fn options_changed_during_transmission() {
    let config = |options: &str| {
        format!(
            "protocol static st {{ ipv4; route 10.1.2.0/24 via 10.0.0.9; route 10.1.3.0/24 via 10.0.0.9; }}
             protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; ipv4 {{ import none; export all; {options} }}; }}"
        )
    };
    let mut w = Wire::new(&[&STATIC], &config("next hop keep;"));
    assert_eq!(w.with("b1", |p, _| p.channels[0].tx.len()), 2);
    w.lab.configure(&config("next hop self;"));
    w.lab.settle();
    assert_eq!(w.lab.state("b1"), "up");
    let msgs = w.sent("b1").concat();
    let has = |hop: &str| msgs.windows(7).any(|a| a == super::hex(hop));
    assert!(has("4003040a000001") && !has("4003040a000009"), "{msgs:02x?}");
}

/// Attributes made once are used for other networks with the same ones, unless something
/// else has changed in the meantime.
#[test]
fn origins_of_waiting_routes() {
    type Change = fn(&mut Wire);
    let changes: [(Change, &str, &str); 5] = [
        (|_| {}, "", ""),
        // The next hop is sent when both neighbors are on the same link. Otherwise, it is
        // the gateway when that is on the link of the receiver.
        (|w| w.with("b2", |p, _| drop(p.neigh.as_ref().unwrap().iface.take())), "0a000008", "fde9"),
        (|w| w.with("b1", |p, _| drop(p.neigh.as_ref().unwrap().iface.take())), "0a000001", "fde9"),
        (
            |w| {
                let id = w.with("b2", |p, _| p.id);
                w.lab.core.protos[id].state = PState::Down;
            },
            "0a000008",
            "fde9",
        ),
        (
            |w| {
                w.with("b1", |p, core| {
                    p.public_as = 7;
                    p.publish_info(core);
                })
            },
            "0a000009",
            "0007",
        ),
    ];
    for (i, (change, hop, asn)) in changes.into_iter().enumerate() {
        let mut w = Wire::new(
            &[],
            "protocol bgp b1 { local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; ipv4 { import none; export all; }; }
             protocol bgp b2 { local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003;
               ipv4 { import filter { gw = 10.0.0.8; accept; }; export none; }; }",
        );
        let receive = |w: &mut Wire, net: &str| {
            let attrs = "40010100 40020602010000fdeb 4003040a000009";
            w.receive("b2", &update("", attrs, net)).unwrap();
        };
        receive(&mut w, "180a0102");
        change(&mut w);
        receive(&mut w, "180a0103");
        let path = |asn: &str| format!("40010100 40020a0202 0000{asn} 0000fdeb");
        let sent = |hop: &str, asn: &str, nets: &str| update("", &format!("{} 400304{hop}", path(asn)), nets);
        let expected = match hop {
            "" => vec![sent("0a000009", "fde9", "180a0102 180a0103")],
            _ => vec![sent("0a000009", "fde9", "180a0102"), sent(hop, asn, "180a0103")],
        };
        assert_eq!(w.sent("b1"), expected, "case {i}");
    }
}

/// Routes with the same direct next hop share it as long as its interface is the same.
#[test]
fn shared_next_hops() {
    let mut w = sender("", "");
    w.with("b1", |p, core| {
        let (x, y) = (IpAddr::parse("10.0.0.8").unwrap(), IpAddr::parse("10.0.0.9").unwrap());
        let (eth0, eth1) = (core.if_find_by_name("eth0"), core.if_find_by_name("eth1"));
        let cache = &p.channels[0].direct_next_hop;
        let first = cache.list(x, eth0.clone(), false);
        assert!(first.as_ptr() == cache.list(x, eth0.clone(), false).as_ptr());
        assert_eq!((first[0].gw, cache.list(y, eth0.clone(), false)[0].gw), (x, y));
        // The neighbor has moved.
        let moved = cache.list(y, eth1.clone(), false);
        assert!(eth0.is_some() && eth1.is_some() && moved[0].iface.as_ref().unwrap().name == eth1.unwrap().name);
        assert!(cache.list(y, None, false)[0].iface.is_none() && cache.list(y, None, true)[0].onlink);
    });
}

/// A neighbor can cause a message by a few octets.
#[test]
fn messages_about_received_data_are_limited() {
    // Messages which may be logged at once are saved up since the start of the computer.
    bird_testkit::Lab::skip_time(Btime::secs(1000));
    let mut w = sender("", "");
    w.lab.log();
    // An unknown address family
    let refused = update("", "800f03 0007 07", "");
    for _ in 0..3000 {
        w.receive("b1", &refused).unwrap();
    }
    let log = w.lab.log();
    assert_eq!(log[0], "b1: Unexpected AF <7/7> in UPDATE");
    assert!((1000..1100).contains(&log.len()), "{} messages", log.len());
}

/// Next hops of received routes do not stay in the cache of neighbors, as there may be any
/// number of them.
#[test]
fn next_hops_are_not_neighbors() {
    let mut w = sender("", "");
    let count = |w: &Wire| w.lab.core.neighbors.iter().count();
    let before = count(&w);
    for i in 20..120 {
        let attrs = format!("40010100 40020602010000fdea 4003040a0000{i:02x}");
        w.receive("b1", &update("", &attrs, "180a0103")).unwrap();
        assert!(w.lab.cli("show route 10.1.3.0/24").contains(&format!("via 10.0.0.{i} on eth0")));
    }
    assert_eq!(count(&w), before);
}

/// Labels of EVPN are kept when the next hop is ours, also those longer than labels of
/// MPLS and those with a special meaning there.
#[test]
fn virtual_networks() {
    let config = "evpn table ev;
         template bgp t { local 10.0.0.1 as 65001; evpn { import all; export all; next hop self; }; }
         protocol bgp b1 from t { neighbor 10.0.0.2 as 65002; }
         protocol bgp b2 from t { neighbor 10.0.0.3 as 65003; }
         protocol bgp b3 from t { neighbor 10.0.0.4 as 65001; }";
    let mac = |vni: &str, last: &str| {
        format!("0221 0000fde800000001 {} 00000005 30 0200000000{last} 00 {vni}", "00".repeat(10))
    };
    let nets = [mac("abcdef", "01"), mac("000003", "02"), mac("000007", "03")];
    let list = super::hex(&nets.concat());
    let reach = |hop: &str| format!("900e {:04x} 0019 46 04 {hop} 00 {}", 9 + list.len(), nets.concat());
    let mut w = Wire::new(&[], config);
    let path = "40010100 40020602010000fdea";
    w.receive("b1", &update("", &format!("{path}{}", reach("0a000002")), "")).unwrap();
    assert_eq!(w.lab.log(), [""; 0]);
    for peer in ["b2", "b3"] {
        let msg = w.sent(peer).concat();
        for net in &nets {
            let net = super::hex(net);
            assert!(msg.windows(net.len()).any(|x| x == net), "{peer}: {net:02x?} not in {msg:02x?}");
        }
        let hop = super::hex("001946040a000001");
        assert!(msg.windows(hop.len()).any(|x| x == hop), "{peer}: {msg:02x?}");
    }
}

/// RFC 9234 §5 leaves identification of private networks behind a public
/// ASN to the deployment. Only the dedicated iBGP feed represents that network.
#[test]
fn private_network_at_an_internet_edge() {
    let mut w = Wire::new(
        &[],
        r#"define edge_as = 64496;
           ipv4 table master4 sorted;
           ipv4 table received;
           protocol bgp fabric {
             local 10.0.0.1 as edge_as; neighbor 10.0.0.3 internal; direct;
             ipv4 { preference 150; import all; export none; };
           }
           protocol bgp transit {
             local 10.0.0.1 as edge_as; neighbor 10.0.0.4 as 64498; local role customer;
             ipv4 { import all; export none; };
           }
           protocol bgp edge {
             local 10.0.0.1 as edge_as; neighbor 10.0.0.2 as 64497; local role provider;
             ipv4 { import none; secondary; export filter {
               if proto = "fabric" && defined(bgp_otc) && bgp_otc != edge_as then reject;
               accept;
             }; };
           }
           protocol bgp sink {
             local 10.0.0.2 as 64497; neighbor 10.0.0.1 as edge_as; router id 10.0.0.2;
             ipv4 { table received; import all; export none; };
           }"#,
    );
    let fabric = "40010100 400200 4003040a000003 40050400000064";
    let transit = "40010100 40020602010000fbf2 4003040a000004";
    let announce = |w: &mut Wire, from: &str, attrs: &str, otc: Option<u32>| {
        let mark = otc.map(|asn| format!("c02304{asn:08x}")).unwrap_or_default();
        w.receive(from, &update("", &format!("{attrs} {mark}"), "18c00002")).unwrap();
        w.pass("edge", "sink");
    };
    announce(&mut w, "fabric", fabric, Some(64496));
    assert!(attrs(&mut w, "received").contains(&"otc: 64496".into()));
    announce(&mut w, "fabric", fabric, Some(65080));
    assert!(attrs(&mut w, "master4").contains(&"otc: 65080".into()));
    assert!(w.lab.routes("received").is_empty());

    // The identical OTC on an ordinary upstream route must survive unchanged.
    announce(&mut w, "transit", transit, Some(65080));
    assert!(attrs(&mut w, "received").contains(&"otc: 65080".into()));
    announce(&mut w, "fabric", fabric, None);
    assert!(attrs(&mut w, "received").contains(&"otc: 64496".into()));
    announce(&mut w, "fabric", fabric, Some(65080));
    let selected = attrs(&mut w, "received");
    assert!(selected.contains(&"as_path: 64496 64498".into()));
    assert!(selected.contains(&"otc: 65080".into()));
}

/// Previewing a backup must not make an unrelated membership change
/// activate a soft export policy on the advertised static route.
#[test]
fn confederation_otc_preview() {
    let config = |confed, policy| {
        format!(
            "ipv4 table tab sorted;
             protocol static preferred {{ ipv4 {{ table tab; }}; route 10.1.2.0/24 blackhole; }}
             protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65011;
               confederation 65000; confederation member;
               ipv4 {{ table tab; import all; export none; }}; }}
             protocol bgp sibling {{ local 10.0.0.1 as 65001; neighbor 10.0.0.4 as 65012;
               confederation {confed}; confederation member; {CH}; }}
             protocol bgp dst {{ local 10.0.0.1 as 65021; neighbor 10.0.0.2 as 64497;
               ipv4 {{ table tab; import none; secondary; export {policy}; }}; }}"
        )
    };
    for inspect in [false, true] {
        let mut w = Wire::new(&[&STATIC], &config(65030, "all"));
        assert_eq!(w.sent("dst").len(), 1);
        w.receive("src", &update("", &format!("{MEMBER_PATH} c023040000fdf4"), "180a0102")).unwrap();
        assert!(w.sent("dst").is_empty());
        if inspect {
            w.show("noexport dst");
        }
        w.lab.commit(&config(65000, "none"), bird_core::conf::Reconfig::Soft);
        w.lab.settle();
        let update = w.sent("dst");
        assert!(update.is_empty(), "inspect {inspect} changed the wire {update:02x?}");
    }
}
