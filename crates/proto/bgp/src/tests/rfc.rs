//! Behaviour required by RFCs where BIRD 2.20 has another one.

use super::{find_attr, hex, update, Wire};
use crate::attrs::*;
use crate::caps::Caps;
use crate::proto::LabelStacks;
use bird_core::prelude::*;
use bird_proto_static::STATIC;

/// RFC 8212. Policies must be configured for the actual neighbor, on every family.
#[test]
fn inherited_ebgp_policy() {
    let config = |policy| {
        format!(
            "protocol bgp b0 {{ disabled; local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001;
                ipv4 {{ {policy} }}; ipv6 {{ import none; export all; }}; }}
             template bgp t from b0 {{ }}
             protocol bgp b1 from t {{ disabled off; neighbor as 65002; }}"
        )
    };
    let mut w = Wire::new(&[], &config("import all; export none;"));
    for (policy, missing) in [("export none;", "import"), ("import all;", "export")] {
        let e = w.lab.config_error(&config(policy));
        assert_eq!(e, format!("EBGP requires explicit {missing} policy"));
    }
    w.receive("b1", &update("", "40010100 40020602010000fdea 4003040a000002", "180a0102")).unwrap();
    assert_eq!(w.lab.routes("master4"), ["10.1.2.0/24 unicast 10.0.0.2%eth0 [b1]"]);
}

/// Lines of `show route all` about attributes of BGP, without the prefix `BGP.`.
fn attrs(w: &mut Wire, args: &str) -> Vec<String> {
    let text = w.show(&format!("{args} all"));
    text.iter().filter_map(|l| l.trim().strip_prefix("BGP.")).map(|l| l.to_string()).collect()
}

/// RFC 7607 2: a route with AS 0 in its path is withdrawn, other attributes are discarded.
#[test]
fn as_zero_received() {
    let base = "40010100 4003040a000002";
    let new = "neighbor 10.0.0.2 as 65002";
    let old = "neighbor 10.0.0.2 as 65002; enable as4 off";
    let path = |asns: &str| format!("4002{:02x}02{:02x}{asns}", 2 + asns.len() / 2, asns.len() / 8);
    let old_path = "400206 0202 fdea5ba0";
    let malformed = |name: &str| format!("b1: Malformed {name} attribute - reserved AS number (0)");
    let withdrawn = "b1: Invalid route 10.1.2.0/24 withdrawn";
    // Session, attributes, those of the route, messages
    let cases = [
        (new, path("0000fdea00000000"), None, vec![malformed("AS_PATH") + " at 0", withdrawn.into()]),
        // In the second segment
        (
            new,
            "40020c 02010000fdea 020100000000".into(),
            None,
            vec![malformed("AS_PATH") + " at 6", withdrawn.into()],
        ),
        (old, "400206 0202 fdea0000".into(), None, vec![malformed("AS_PATH") + " at 0", withdrawn.into()]),
        (
            new,
            path("0000fdea") + "c00708000000000a000009",
            Some("as_path: 65002"),
            vec![malformed("AGGREGATOR")],
        ),
        (
            old,
            "400204 0201 fdea c0070600000a000009".into(),
            Some("as_path: 65002"),
            vec![malformed("AGGREGATOR")],
        ),
        // RFC 6793 6: what the old attributes say is used
        (
            old,
            format!("{old_path} c0110a02020000fdea00000000"),
            Some("as_path: 65002 23456"),
            vec![malformed("AS4_PATH") + " at 0"],
        ),
        (
            old,
            format!("{old_path} c007065ba00a000009 c01208000000000a000009"),
            Some("as_path: 65002 23456; aggregator: 10.0.0.9 AS23456"),
            vec![malformed("AS4_AGGREGATOR")],
        ),
        // Zero octets of other numbers
        (
            new,
            path("0000fd0000010000") + "c00708000100000a000009",
            Some("as_path: 64768 65536; aggregator: 10.0.0.9 AS65536"),
            vec![],
        ),
    ];
    for (session, more, expected, log) in cases {
        let config = format!(
            "protocol bgp b1 {{ local 10.0.0.1 as 65001; {session}; ipv4 {{ import all; export none; }}; }}"
        );
        let mut w = Wire::new(&[], &config);
        w.lab.log();
        w.receive("b1", &update("", &format!("{base}{more}"), "180a0102")).unwrap();
        assert_eq!(w.lab.log(), log, "{more}");
        let mut found = attrs(&mut w, "");
        found.retain(|a| a.starts_with("as_path") || a.starts_with("aggr"));
        assert_eq!(found.join("; "), expected.unwrap_or(""), "{more}");
    }
}

/// Filters can set AS 0, but neighbors do not get it.
#[test]
fn as_zero_sent() {
    let run = |options: &str, filter: &str| {
        let config = format!(
            "protocol static {{ ipv4; route 10.1.2.0/24 via 10.0.0.9; }}
             protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; {options}
               ipv4 {{ import none; export filter {{ {filter} accept; }}; }}; }}"
        );
        let mut w = Wire::new(&[&STATIC], &config);
        w.lab.settle();
        let mut log = w.lab.log();
        // Attributes are made again by a check of debug builds.
        log.dedup();
        (w.sent("b1"), log)
    };
    let route = |attrs: &str| vec![update("", attrs, "180a0102")];
    let (msgs, log) = run("", "bgp_path.prepend(0);");
    // The peer never saw the rejected route, so there is nothing to withdraw.
    assert!(msgs.is_empty());
    assert!(log.iter().any(|m| m.contains("reserved AS number (0)")), "{log:?}");
    let discarded = ["b1: Discarding AGGREGATOR attribute with reserved AS number (0)".to_string()];
    let (msgs, log) = run("", "bgp_aggregator_id = 1.2.3.4;");
    assert_eq!((msgs, &log[..]), (route("40010100 40020602010000fde9 4003040a000009"), &discarded[..]));
    let (msgs, log) = run("enable as4 off;", "bgp_aggregator_id = 1.2.3.4;");
    assert_eq!((msgs, &log[..]), (route("40010100 4002040201fde9 4003040a000009"), &discarded[..]));
    let (msgs, log) = run("", "bgp_aggregator_id = 1.2.3.4; bgp_aggregator_asn = 7;");
    assert_eq!(
        (msgs, log.len()),
        (route("40010100 40020602010000fde9 4003040a000009 c00708 00000007 01020304"), 0)
    );
}

/// RFC 4456 8: a route which has been in our cluster is ignored, whoever sends it.
#[test]
fn own_cluster() {
    // Options of the neighbor which is not a client, and of a client
    let accepts = |options: &str, client: &str, cluster: &str| {
        let config = format!(
            "protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001; {options} ipv4 {{ import all; export none; }}; }}
             protocol bgp b2 {{ local 10.0.0.1 as {client} ipv4 {{ import none; export none; }}; }}"
        );
        let mut w = Wire::new(&[], &config);
        w.lab.log();
        let attrs = format!("40010100 400200 4003040a000002 40050400000064 800a0801010101{cluster}");
        w.receive("b1", &update("", &attrs, "180a0102")).unwrap();
        // Loops are silent.
        assert_eq!(w.lab.log(), [""; 0]);
        w.lab.routes("master4").len() == 1
    };
    let (router_id, other) = ("0a000001", "07070707");
    let client = "65001; neighbor 10.0.0.3 as 65001; rr client;";
    assert!(!accepts("", client, router_id));
    assert!(accepts("", client, other));
    let with_id = format!("{client} rr cluster id 7.7.7.7;");
    assert!(!accepts("", &with_id, other));
    assert!(accepts("", &with_id, router_id));
    assert!(accepts("allow local cluster id;", &with_id, other));
    // Those who are not reflectors have no cluster, and those of another AS do not matter.
    assert!(accepts("", "65001; neighbor 10.0.0.3 as 65001;", router_id));
    assert!(accepts("", "65009; neighbor 10.0.0.3 as 65009; rr client;", router_id));
    // Clients
    for option in ["", "allow local cluster id;"] {
        let options = format!("rr client; rr cluster id 7.7.7.7; {option}");
        assert!(!accepts(&options, "65001; neighbor 10.0.0.3 as 65001;", other), "{option}");
    }
}

/// A non-client's own configuration is unchanged. Its input still depends
/// on the other sessions of this reflector, even with an import table.
#[test]
fn changing_reflector_clusters() {
    let config = |cluster: &str, other: &str| {
        format!(
            "protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001;
             ipv4 {{ import all; import table; export none; }}; }}
         protocol bgp b2 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65001;
             rr client; rr cluster id {cluster}; ipv4 {{ import none; export none; }}; }}
         protocol bgp b3 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.4 as 65001;
             rr client; rr cluster id {other}; router id 9.9.9.9; ipv4 {{ import none; export none; }}; }}"
        )
    };
    let mut w = Wire::new(&[], &config("2.2.2.2", "3.3.3.3"));
    let path = "40010100 400200 4003040a000002 40050400000064 800a0407070707";
    let route = update("", path, "180a0102");
    w.receive("b1", &route).unwrap();
    assert_eq!(w.lab.routes("master4").len(), 1);
    w.lab.configure(&config("2.2.2.2", "7.7.7.7"));
    assert_eq!(w.lab.routes("master4").len(), 1);
    w.lab.configure(&config("7.7.7.7", "7.7.7.7"));
    assert!(w.lab.routes("master4").is_empty());
    w.receive("b1", &route).unwrap();
    assert!(w.lab.routes("master4").is_empty());
    w.lab.configure(&config("2.2.2.2", "3.3.3.3"));
    w.receive("b1", &route).unwrap();
    assert_eq!(w.lab.routes("master4").len(), 1);
}

/// RFC 5004 3: older routes are preferred only when they are from outside of the confederation.
#[test]
fn older_routes_in_a_confederation() {
    let best = |options: &str, path: &str, more: &str| {
        let session = |host: u32| {
            format!(
                "protocol bgp b{host} {{ local 10.0.0.1 as 65001; neighbor 10.0.0.{host} as 6501{host}; prefer older;
                   confederation 65000; {options} ipv4 {{ import all; export none; }}; }}\n"
            )
        };
        let mut w = Wire::new(&[], &(session(2) + &session(3)));
        // The other one would be chosen by its router ID.
        for host in [3, 2] {
            let attrs = format!("40010100 400206 {path}01 0000fdf{host} 4003040a00000{host} {more}");
            w.receive(&format!("b{host}"), &update("", &attrs, "180a0102")).unwrap();
        }
        let routes = w.lab.routes("master4");
        assert_eq!(routes.len(), 2, "{:?}", w.lab.log());
        routes[0][routes[0].find('[').unwrap()..].to_string()
    };
    assert_eq!(best("", "02", ""), "[b3]");
    assert_eq!(best("confederation member;", "03", "40050400000064"), "[b2]");
}

/// RFC 8092 3: repeated large communities are removed on receipt and never sent.
#[test]
fn repeated_large_communities() {
    let config = "protocol bgp b1 { local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; ipv4 { import all; export none; }; }
         protocol bgp b2 { local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003; ipv4 { import none; export all; }; }";
    let mut w = Wire::new(&[], config);
    let c = |n: u32| format!("{n:08x}0000000100000002");
    let list = |items: &[u32]| {
        let body: String = items.iter().map(|n| c(*n)).collect();
        format!("c020{:02x}{body}", body.len() / 2)
    };
    let base = "40010100 40020602010000fdea 4003040a000002";
    w.receive("b1", &update("", &format!("{base}{}", list(&[7, 5, 7, 6, 5])), "180a0102")).unwrap();
    assert_eq!(attrs(&mut w, "")[4], "large_community: (7, 1, 2) (5, 1, 2) (6, 1, 2)");
    let sent = "40010100 40020a02020000fde90000fdea 4003040a000002";
    assert_eq!(w.sent("b2"), [update("", &format!("{sent}{}", list(&[5, 6, 7])), "180a0102")]);
    // Whatever is in the route
    let mut l = EaList::new();
    let repeated = super::hex(&list(&[5, 5, 6]))[3..].to_vec();
    set_data(&mut l, BA_LARGE_COMMUNITY, 0, repeated);
    normalize_exported(&w.info("b2"), &mut l, false, None, false).unwrap();
    let mut out = vec![];
    encode_attrs(&mut out, &l, true, false);
    assert_eq!(out, super::hex(&list(&[5, 6])));
}

/// RFC 4271 5.1.6: an aggregate without some AS numbers of its parts has ATOMIC_AGGREGATE, which
/// filters can set.
#[test]
fn atomic_aggregate() {
    let config = |export: &str| {
        format!(
            "protocol static {{ ipv4; route 10.8.0.0/16 blackhole {{ bgp_atomic_aggr = true; }}; }}
             protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; ipv4 {{ import all; export none; }}; }}
             protocol bgp b2 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003;
               ipv4 {{ import none; export filter {{ print defined(bgp_atomic_aggr), \" \", bgp_atomic_aggr; {export} accept; }}; }}; }}"
        )
    };
    let path = "40010100 40020a02020000fde90000fdea 4003040a000002";
    // Export filter, attribute received, values which the filter has seen, attribute sent
    for (export, is_received, log, is_sent) in [
        ("", false, "FALSE (void)", false),
        ("", true, "TRUE TRUE", true),
        ("bgp_atomic_aggr = true;", false, "FALSE (void)", true),
        ("bgp_atomic_aggr = true;", true, "TRUE TRUE", true),
        ("bgp_atomic_aggr = false;", true, "TRUE TRUE", false),
        ("bgp_atomic_aggr = false;", false, "FALSE (void)", false),
        ("unset(bgp_atomic_aggr);", true, "TRUE TRUE", false),
    ] {
        let mut w = Wire::new(&[&STATIC], &config(export));
        w.sent("b2");
        w.lab.log();
        let base = "40010100 40020602010000fdea 4003040a000002";
        let atomic = |is_there: bool| if is_there { "400600" } else { "" };
        w.receive("b1", &update("", &format!("{base}{}", atomic(is_received)), "180a0102")).unwrap();
        assert_eq!(w.lab.log(), [log], "{export}");
        let sent = format!("{path}{}", atomic(is_sent));
        assert_eq!(w.sent("b2"), [update("", &sent, "180a0102")], "{export} {is_received}");
    }
    // Set together with an own route
    let mut w = Wire::new(&[&STATIC], &config(""));
    assert_eq!(attrs(&mut w, "10.8.0.0/16"), ["atomic_aggr:"]);
    let own = "40010100 40020602010000fde9 4003040a000001 400600";
    assert_eq!(w.sent("b2"), [update("", own, "100a08")]);
}

/// RFC 7947 2.2.4: a route server does not act on communities, which are for its clients, and
/// passes also attributes which are not transitive.
#[test]
fn route_server() {
    // MED, OVS, link bandwidth, and two unknown attributes.
    let with_ovs = "80040400000005 c01010 4300000000000002 4004fdea4b800000 80630107 c0640107";
    // Options of the neighbor which sends the route, and of the one which should get it
    let send = |from: &str, to: &str, more: &str, caps: Caps| {
        let config = format!(
            "protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; {from} ipv4 {{ import all; export none; }}; }}
             protocol bgp b2 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003; multihop; {to}
               ipv4 {{ import none; export filter {{
                 if defined(bgp_ext_community) then bgp_ext_community.add((generic,0x43000000,1));
                 accept;
               }}; }};
             }}"
        );
        let mut w = Wire::new(&[], &config);
        w.peer_caps("b2", caps);
        let base = "40010100 40020602010000fdea 4003040a000002";
        w.receive("b1", &update("", &format!("{base}{more}"), "180a0102")).unwrap();
        if more == with_ovs {
            let input = attrs(&mut w, "table master4").join(" ");
            assert!(!input.contains("43000000"), "{input}");
            assert!(input.contains("0x4004"), "{input}");
        }
        let mut msgs = w.sent("b2");
        assert!(msgs.len() <= 1);
        msgs.pop()
    };
    let run = |from: &str, to: &str, more: &str| send(from, to, more, Caps::default());
    let (rs, none) = ("rs client;", "");
    let community = |c: &str| format!("c00804{c}");
    for c in ["ffffff01", "ffffff02", "ffffff03"] {
        let c = community(c);
        assert_eq!(find_attr(&run(rs, rs, &c).unwrap(), BA_COMMUNITY), Some(hex(&c)));
        assert_eq!(run(rs, "rs client; interpret communities;", &c), None);
        assert_eq!(run(rs, none, &c), None);
        // It is not for clients when it is not from one of them.
        assert_eq!(run(none, rs, &c), None);
        assert!(run(rs, "interpret communities off;", &c).is_some());
    }
    // It is our own mark, whose meaning does not depend on the kind of the neighbor, RFC 9494 4.3.
    let stale = community("ffff0006");
    let peer = |llgr_aware| Caps { announced: true, gr_aware: true, llgr_aware, ..Caps::default() };
    for to in [rs, none] {
        assert!(send(rs, to, &stale, peer(true)).is_some());
        assert_eq!(send(rs, to, &stale, peer(false)), None);
    }
    assert_eq!(send(rs, "rs client; interpret communities off;", &stale, peer(false)), None);

    // The eBGP ingress strips OVS (RFC 8097 section 2). Export policy
    // re-adds it so a missing egress check cannot hide behind ingress.
    for (from, to) in [(rs, rs), (rs, none), (none, rs)] {
        let transparent = from == rs && to == rs;
        let sent = run(from, to, with_ovs).unwrap();
        let attr = |code| find_attr(&sent, code);
        let path = if transparent { "40020602010000fdea" } else { "40020a02020000fde90000fdea" };
        let hop = if transparent { "4003040a000002" } else { "4003040a000001" };
        assert_eq!(attr(BA_AS_PATH), Some(hex(path)));
        assert_eq!(attr(BA_NEXT_HOP), Some(hex(hop)));
        assert_eq!(attr(BA_MULTI_EXIT_DISC), transparent.then(|| hex("80040400000005")));
        assert_eq!(attr(BA_EXT_COMMUNITY), transparent.then(|| hex("c010084004fdea4b800000")));
        assert_eq!(attr(99), transparent.then(|| hex("80630107")));
        assert_eq!(attr(100), Some(hex("e0640107")));
        let rt = "c010080002000100000002";
        assert_eq!(find_attr(&run(from, to, rt).unwrap(), BA_EXT_COMMUNITY), Some(hex(rt)));
    }
}

/// RFC 8097 section 2 applies to eBGP between member ASes too.
/// Keep other non-transitive communities within the confederation.
#[test]
fn origin_validation_in_a_confederation() {
    for (from_member, to_member) in [(false, false), (true, false), (false, true)] {
        let src = if from_member { "65011; confederation member" } else { "65001; rr client" };
        let dst = if to_member { "65012; confederation member" } else { "65001" };
        let config = format!(
            "protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as {src};
               direct; confederation 65000; ipv4 {{ import all; export none; }}; }}
             protocol bgp dst {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as {dst};
               direct; confederation 65000; ipv4 {{ import none; export all; }}; }}"
        );
        let mut w = Wire::new(&[], &config);
        let path = if from_member { "40020603010000fdf3" } else { "400200" };
        let communities = "c01010 4004fdea4b800000 4300000000000002";
        let attrs_in = format!("40010100 {path} 4003040a000002 40050400000064 {communities}");
        w.receive("src", &update("", &attrs_in, "180a0102")).unwrap();
        let input = attrs(&mut w, "table master4").join(" ");
        assert!(input.contains("0x4004"), "{input}");
        assert_eq!(input.contains("43000000"), !from_member, "{input}");
        let expected = if from_member || to_member { "c01008 4004fdea4b800000" } else { communities };
        assert_eq!(find_attr(&w.sent("dst")[0], BA_EXT_COMMUNITY), Some(hex(expected)), "{src} to {dst}");
    }
}

/// RFC 8955 6: flow specifications from external neighbors are validated without any option.
#[test]
fn flowspec_is_validated() {
    let config = |others: &str, flow: &str| {
        let unicast = "ipv4 { import all; export none; };";
        format!(
            "flow4 table f4;
             protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; {unicast} {flow} }}
             protocol bgp b2 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003; {unicast} }}
             {others}"
        )
    };
    let flow4 = |options: &str| format!("flow4 {{ table f4; import all; export none; {options} }};");
    let path = "40010100 40020602010000fdea";
    // Rules for 10.1.2.0/24 and 10.1.3.0/24
    let rules = "0801180a0102038106 0801180a0103038106";
    let rules = update("", &format!("800e17 0001 85 00 00 {rules} {path}"), "");
    let run = |others: &str, flow: &str, receiver: &str| {
        let mut w = Wire::new(&[], &config(others, flow));
        // The more specific route is from another AS.
        w.receive("b1", &update("", &format!("{path} 4003040a000002"), "100a01")).unwrap();
        w.receive("b2", &update("", "40010100 40020602010000fdeb 4003040a000003", "190a010300")).unwrap();
        w.receive(receiver, &rules).unwrap();
        w
    };
    let shown = |w: &Wire, validity: [bool; 2]| {
        let mut rules: Vec<_> = w.lab.table("f4").fib.iter().collect();
        rules.sort_by_key(|n| &n.addr);
        assert_eq!(rules.iter().map(|n| n.best().is_some()).collect::<Vec<_>>(), validity);
    };
    let mut w = run("", &flow4(""), "b1");
    shown(&w, [true, false]);
    // Another best route decides.
    w.receive("b2", &update("190a010300", "", "")).unwrap();
    w.lab.settle();
    shown(&w, [true, true]);
    shown(&run("", &flow4("validate off;"), "b1"), [true, true]);

    // Internal neighbors have validated them at the border of the AS.
    let internal =
        format!("protocol bgp b3 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.4 as 65001; {} }}", flow4(""));
    shown(&run(&internal, "", "b3"), [true, true]);
    // Without unicast routes from the neighbor, nothing is valid.
    let alone =
        format!("protocol bgp b3 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.4 as 65004; {} }}", flow4(""));
    let mut w = run(&alone, "", "b3");
    shown(&w, [false, false]);
    assert!(w.lab.log().iter().any(|line| line.contains("b3.flow4: No matching unicast channel")));

    // The first channel comes to a running daemon, whose routes stay.
    w = run("", "", "b1");
    let routes = w.lab.routes("master4");
    w.lab.configure(&config(&alone, ""));
    w.lab.settle();
    assert_eq!(w.lab.routes("master4"), routes);
    assert_eq!(w.lab.state("b3"), "up");
}

/// RFC 8277 2: without the capability of both neighbors, a network has one label.
#[test]
fn numbers_of_labels() {
    use crate::config::MultipleLabels::{Always, Negotiated, Off};
    let new = |conf, local, remote| {
        let l = LabelStacks::new(conf, local, remote);
        (l.are_used, l.rx, l.tx)
    };
    assert_eq!(new(Negotiated(8), 8, 0), (false, 1, 1));
    assert_eq!(new(Off, 0, 4), (false, 1, 1));
    assert_eq!(new(Negotiated(8), 8, 3), (true, 8, 3));
    assert_eq!(new(Negotiated(8), 8, 255), (true, 8, usize::MAX));
    assert_eq!(new(Always, 0, 3), (true, usize::MAX, usize::MAX));

    let config = |options: &str| {
        format!(
            "vpn4 table v; mpls domain d; mpls table m;
             protocol static {{ ipv4; route 10.7.0.0/16 via 10.0.0.9 mpls 100/200; route 10.8.0.0/16 via 10.0.0.9 mpls 300; }}
             protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; mpls {{ label policy prefix; }};
               ipv4 mpls {{ table master4; import all; export where source = RTS_STATIC; {options} }};
               vpn4 mpls {{ table v; import all; export none; {options} }}; }}"
        )
    };
    let path = "40010100 40020602010000fdea";
    let reach = |af: &str, hop: &str, nets: &str| {
        let len = |t: &str| super::hex(t).len();
        let sizes = (5 + len(hop) + len(nets), len(hop));
        update("", &format!("{path} 800e{:02x} {af} {:02x} {hop} 00 {nets}", sizes.0, sizes.1), "")
    };
    let ipv4 = |nets: &str| reach("0001 04", "0a000002", nets);
    let vpn4 = |nets: &str| reach("0001 80", "00000000000000000a000002", nets);
    let routes = |w: &Wire, table: &str| -> Vec<String> {
        let list = w.lab.routes(table).into_iter().filter(|r| r.contains("[b1]"));
        list.map(|r| r.replace(" unicast 10.0.0.2%eth0", "").replace(" [b1]", "")).collect()
    };
    // Which of networks with two labels and with one are announced
    let sent = |w: &mut Wire| {
        let msgs = w.sent("b1").concat();
        ["40 000640 000c81 0a07", "28 0012c1 0a08"].map(|net| {
            let net = super::hex(net);
            msgs.windows(net.len()).any(|x| x == net)
        })
    };

    // The bottom-of-stack bit is ignored, in every family.
    let mut w = Wire::new(&[&STATIC], &config("multiple labels off;"));
    assert_eq!(sent(&mut w), [false, true]);
    let log = w.lab.log();
    assert!(log.iter().any(|m| m.contains("Too many MPLS labels for the neighbor")), "{log:?}");
    assert_eq!(w.receive("b1", &ipv4("30 000640 0a0102 30 000651 0a0103 20 00064e 0b")), Ok(()));
    assert_eq!(
        routes(&w, "master4"),
        ["10.1.2.0/24 mpls 100", "10.1.3.0/24 mpls 101", "11.0.0.0/8 mpls 100"]
    );
    assert_eq!(w.receive("b1", &vpn4("70 000640 0000fde800000001 0a0102")), Ok(()));
    assert_eq!(routes(&w, "v"), ["65000:1 10.1.2.0/24 mpls 100"]);
    // Any value in withdrawals
    for label in ["800000", "000000", "000640"] {
        w.receive("b1", &ipv4("30 000640 0a0102")).unwrap();
        w.receive("b1", &update("", &format!("800f0a 0001 04 30 {label} 0a0102"), "")).unwrap();
        assert_eq!(routes(&w, "master4").len(), 2, "{label}");
    }

    // Up to three labels with the capability
    let mut w = Wire::new(&[&STATIC], &config("multiple labels 3;"));
    assert_eq!(sent(&mut w), [true, true]);
    assert_eq!(w.receive("b1", &ipv4("48 000640 000c81 0a0102 30 000651 0a0103")), Ok(()));
    assert_eq!(routes(&w, "master4"), ["10.1.2.0/24 mpls 100/200", "10.1.3.0/24 mpls 101"]);
    // More labels withdraw all networks of the message.
    w.lab.log();
    assert_eq!(w.receive("b1", &ipv4("30 000651 0a0102 78 000640 000640 000640 000641 0a0103")), Ok(()));
    assert_eq!(routes(&w, "master4"), [""; 0]);
    assert_eq!(
        w.lab.log(),
        [
            "b1: Too many MPLS labels (4)",
            "b1: Invalid route 10.1.2.0/24 withdrawn",
            "b1: Invalid route 10.1.3.0/24 withdrawn"
        ]
    );
    // The last label has no mark, so it is not known where the network begins.
    assert_eq!(w.receive("b1", &ipv4("30 000640 0a0102")), Err(1));

    // As BIRD 2.20 without the capability
    let mut w = Wire::new(&[&STATIC], &config("multiple labels always;"));
    assert_eq!(sent(&mut w), [true, true]);
    assert_eq!(w.receive("b1", &ipv4("78 000640 000640 000640 000641 0a0103")), Ok(()));
    assert_eq!(routes(&w, "master4"), ["10.1.3.0/24 mpls 100/100/100/100"]);
}
