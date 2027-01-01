//! Protocol `static` in a running daemon.

use bird_core::bfd::{BfdEvent, BfdRequestId, BfdState, BfdStatus};
use bird_core::prelude::*;
use bird_proto_static::STATIC;
use bird_testkit::Lab;
use std::cell::Cell;

fn lab(text: &str) -> Lab {
    let mut lab = Lab::new(&[&STATIC]);
    lab.configure(text);
    lab
}
/// Protocol `s` with IPv4 routes.
fn v4(routes: &str) -> String {
    format!("protocol static s {{ ipv4; {routes} }}")
}
const UP: IfFlags = IfFlags::ADMIN_UP.union(IfFlags::LINK_UP).union(IfFlags::MULTICAST);

#[test]
fn destinations() {
    let mut l = lab(&v4("
        route 10.1.0.0/16 blackhole;
        route 10.2.0.0/16 drop;
        route 10.3.0.0/16 reject;
        route 10.4.0.0/16 unreachable;
        route 10.5.0.0/16 prohibit;"));
    assert_eq!(l.state("s"), "up");
    assert_eq!(
        l.routes("master4"),
        [
            "10.1.0.0/16 blackhole [s]",
            "10.2.0.0/16 blackhole [s]",
            "10.3.0.0/16 unreachable [s]",
            "10.4.0.0/16 unreachable [s]",
            "10.5.0.0/16 prohibited [s]",
        ]
    );
    assert_eq!(
        l.cli("show static"),
        "1009-10.1.0.0/16\tblackhole\n 10.2.0.0/16\tblackhole\n 10.3.0.0/16\tunreachable\n \
         10.4.0.0/16\tunreachable\n 10.5.0.0/16\tprohibited\n0000 \n"
    );
    l.command("disable s");
    assert!(l.routes("master4").is_empty());
}

/// A way announced just before is used at once. Otherwise others would hear about an
/// unreachable network first.
#[test]
fn recursive_route_after_its_way() {
    let mut l = lab("protocol static s { disabled; ipv4; debug { routes };
        route 10.1.0.0/16 blackhole; route 10.2.0.0/16 recursive 10.1.0.1; }");
    l.log();
    l.command("enable s");
    let log: Vec<String> = l.log().into_iter().filter(|m| m.contains("10.2.0.0/16")).collect();
    assert_eq!(log, ["s.ipv4 > added [best] 10.2.0.0/16 0L 1G blackhole"]);
}

#[test]
fn types_of_networks() {
    let one = |cf: &str, table: &str| lab(cf).routes(table);
    assert_eq!(
        one("protocol static s { ipv6; route 2001:db8::/32 blackhole; }", "master6"),
        ["2001:db8::/32 blackhole [s]"]
    );
    assert_eq!(
        one(
            "ipv6 sadr table t; protocol static s { ipv6 sadr; route 2001::/16 from 2002::/16 unreachable; }",
            "t"
        ),
        ["2001::/16 from 2002::/16 unreachable [s]"]
    );
    assert_eq!(
        one("vpn4 table t; protocol static s { vpn4; route 1:2 10.0.0.0/8 prohibit; }", "t"),
        ["1:2 10.0.0.0/8 prohibited [s]"]
    );
    assert_eq!(
        one("roa4 table t; protocol static s { roa4; route 10.0.0.0/8 max 24 as 5; }", "t"),
        ["10.0.0.0/8-24 AS5 [s]"]
    );
    assert_eq!(
        one("flow4 table t; protocol static s { flow4; route flow4 { dst 10.0.0.0/8; proto = 6; }; }", "t"),
        ["flow4 { dst 10.0.0.0/8; proto 6; } [s]"]
    );
    assert_eq!(
        one("mpls table t; protocol static s { mpls; route mpls 200 unreachable; }", "t"),
        ["200 unreachable [s]"]
    );
}

#[test]
fn policy_retries_only_missing_inputs() {
    let config = r#"protocol static s {
        ipv4 { import filter {
            if net = 10.1.0.0/16 then gw = 192.0.2.9;
            if ifname = "detour" then reject;
            accept;
        }; };
        route 10.1.0.0/16 blackhole;
        route 10.2.0.0/16 blackhole { ifname = "exit0"; };
        route 10.3.0.0/16 blackhole { reject; };
        route 10.4.0.0/16 prohibit;
    }"#;
    let mut l = lab(config);
    let unaffected = "10.4.0.0/16 prohibited [s]";
    let through = ["10.1.0.0/16 unicast 192.0.2.9%exit0 [s]", "10.2.0.0/16 unicast %exit0 [s]", unaffected];
    assert_eq!(l.routes("master4"), [unaffected]);
    l.iface("exit0", 2, &["192.0.2.1/24"]);
    assert_eq!(l.routes("master4"), through);
    // Recovery on a different link must run the rest of the filter.
    l.iface("exit0", 2, &[]);
    l.iface("detour", 5, &["192.0.2.1/24"]);
    assert_eq!(l.routes("master4"), [through[1], unaffected]);
    l.iface_delete("detour");
    l.iface("exit0", 2, &["192.0.2.1/24"]);
    assert_eq!(l.routes("master4"), [through[1], unaffected]);
    l.iface_delete("exit0");
    l.command("reload in s");
    l.iface("exit0", 3, &["192.0.2.1/24"]);
    assert_eq!(l.routes("master4"), through);
    l.iface_delete("exit0");
    l.command("reload in s");
    l.configure(
        &config
            .replace("route 10.1.0.0/16 blackhole;", "")
            .replace("ifname = \"exit0\"", "dest = RTD_UNREACHABLE"),
    );
    l.iface("exit0", 4, &["192.0.2.1/24"]);
    assert_eq!(l.routes("master4"), ["10.2.0.0/16 unreachable [s]", unaffected]);
}

#[test]
fn policy_gateway_released_by_subnet_removal() {
    let mut l = Lab::new(&[&STATIC]);
    l.iface("wide", 1, &["10.0.1.1/16"]);
    l.iface("near", 2, &["10.0.2.1/23", "10.0.3.2/24"]);
    l.configure(
        r#"protocol static s {
        ipv4;
        route 192.0.2.1/32 blackhole { gw = 10.0.3.0; };
        route 192.0.2.2/32 blackhole { gw = 10.0.3.0; if ifname = "near" then reject; };
    }"#,
    );
    assert_eq!(
        l.routes("master4"),
        ["192.0.2.1/32 unicast 10.0.3.0%wide [s]", "192.0.2.2/32 unicast 10.0.3.0%wide [s]"]
    );
    // The /24 network address becomes a host on the /23, which beats the /16.
    l.iface("near", 2, &["10.0.2.1/23"]);
    let moved = l.routes("master4");
    l.command("reload in s");
    assert_eq!(l.routes("master4"), ["192.0.2.1/32 unicast 10.0.3.0%near [s]"]);
    assert_eq!(moved, l.routes("master4"));
}

#[test]
fn policy_gateway_follows_the_best_ipv6_prefix() {
    let mut l = Lab::new(&[&STATIC]);
    l.iface("eth0", 1, &["2001:db8::1/64"]);
    l.configure(
        "protocol static s { vrf default;
        ipv6 { import filter { gw = 2001:db8::9; accept; }; };
        route 2001:db8:1::/48 blackhole;
    }",
    );
    let through = |l: &Lab, iface: &str| {
        assert_eq!(l.routes("master6"), [format!("2001:db8:1::/48 unicast 2001:db8::9%{iface} [s]")]);
    };
    l.iface_flags("red", 3, UP | IfFlags::VRF, &["2001:db8::3/112"]);
    through(&l, "eth0");
    l.iface("eth1", 2, &["2001:db8::2/80"]);
    through(&l, "eth1");
    l.iface("eth1", 2, &[]);
    through(&l, "eth0");
}

#[test]
fn next_hops_follow_interfaces() {
    let mut l = lab(&v4("check link off;
        route 10.1.0.0/16 via 10.0.0.2;
        route 10.2.0.0/16 via 10.0.0.2 via 10.0.1.2 weight 3;
        route 10.3.0.0/16 via \"eth1\";
        route 10.4.0.0/16 via 8.8.8.8 dev \"eth1\" onlink;
        route 10.5.0.0/16 via 10.0.1.2%eth0;"));
    assert!(l.routes("master4").is_empty());
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    assert_eq!(
        l.routes("master4"),
        ["10.1.0.0/16 unicast 10.0.0.2%eth0 [s]", "10.2.0.0/16 unicast 10.0.0.2%eth0 [s]"]
    );
    l.iface("eth1", 2, &["10.0.1.1/24"]);
    assert_eq!(
        l.routes("master4"),
        [
            "10.1.0.0/16 unicast 10.0.0.2%eth0 [s]",
            // A higher weight goes first.
            "10.2.0.0/16 unicast 10.0.1.2%eth1 10.0.0.2%eth0 [s]",
            "10.3.0.0/16 unicast %eth1 [s]",
            "10.4.0.0/16 unicast 8.8.8.8%eth1 [s]",
        ]
    );
    assert_eq!(
        l.cli("show static s"),
        "1009-10.1.0.0/16\n \tvia 10.0.0.2\n 10.2.0.0/16\n \tvia 10.0.0.2\n \tvia 10.0.1.2 weight 3\n \
         10.3.0.0/16\n \tdev eth1\n 10.4.0.0/16\n \tvia 8.8.8.8%eth1 onlink\n \
         10.5.0.0/16\n \tvia 10.0.1.2%eth0 (dormant)\n0000 \n"
    );
    // Without a check, the state of the link does not matter.
    l.iface_flags("eth0", 1, UP - IfFlags::LINK_UP, &["10.0.0.1/24"]);
    assert_eq!(l.routes("master4").len(), 4);
    l.iface_delete("eth0");
    assert_eq!(
        l.routes("master4"),
        [
            "10.2.0.0/16 unicast 10.0.1.2%eth1 [s]",
            "10.3.0.0/16 unicast %eth1 [s]",
            "10.4.0.0/16 unicast 8.8.8.8%eth1 [s]",
        ]
    );
}

#[test]
fn check_link() {
    let mut l = Lab::new(&[&STATIC]);
    let addr = &["10.0.0.1/24"];
    l.iface_flags("eth0", 1, UP - IfFlags::LINK_UP, addr);
    let route = "route 10.1.0.0/16 via 10.0.0.2;";
    l.configure(&v4(&format!("check link; {route}")));
    assert!(l.routes("master4").is_empty());
    l.iface("eth0", 1, addr);
    assert_eq!(l.routes("master4").len(), 1);
    l.iface_flags("eth0", 1, UP - IfFlags::LINK_UP, addr);
    assert!(l.routes("master4").is_empty());
    // The option alone may change the set of usable next hops. RFC 1812 5.3.12.3 wants the check.
    for option in ["check link yes;", ""] {
        l.configure(&v4(&format!("check link off; {route}")));
        assert_eq!(l.routes("master4").len(), 1);
        l.configure(&v4(&format!("{option} {route}")));
        assert!(l.routes("master4").is_empty());
    }
}

#[test]
fn bfd() {
    let mut l = lab(&v4("route 10.1.0.0/16 via 10.0.0.2 bfd via 10.0.0.3; route 10.2.0.0/16 via 10.0.0.1 bfd;"));
    // Session of the only instance of BFD, which exists just for the test.
    let (bfd, session) = (ProtoId::NONE, Rc::new(Cell::new(BfdState::Down)));
    let state = session.clone();
    l.core.bfd_add_handler(
        bfd,
        Rc::new(move |core, ev| {
            if let BfdEvent::Added(id) = ev {
                core.bfd.requests[id].session = Some((bfd, 7));
                core.bfd_notify(id, BfdStatus { state: state.get(), ..BfdStatus::default() });
            }
        }),
    );
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    // No session is needed with an own address.
    let list: Vec<_> = l.core.bfd.requests.iter().map(|(id, r)| (id, r.addr.to_string(), r.local.to_string())).collect();
    assert_eq!(list.len(), 1);
    assert_eq!((&*list[0].1, &*list[0].2), ("10.0.0.2", "10.0.0.1"));
    let id: BfdRequestId = list[0].0;
    assert_eq!(
        l.routes("master4"),
        ["10.1.0.0/16 unicast 10.0.0.3%eth0 [s]", "10.2.0.0/16 unicast 10.0.0.1%eth0 [s]"]
    );
    assert!(l.cli("show static").contains("\tvia 10.0.0.2 (bfd) (dormant)\n"));

    let set = |l: &mut Lab, id, state| {
        session.set(state);
        l.run(|core| core.bfd_notify(id, BfdStatus { state, ..BfdStatus::default() }));
        l.settle();
    };
    set(&mut l, id, BfdState::Up);
    assert_eq!(l.routes("master4")[0], "10.1.0.0/16 unicast 10.0.0.2%eth0 10.0.0.3%eth0 [s]");

    // A new request joins the session, so the route does not flap.
    let changes = l.channel("s").stats.imp_updates_accepted;
    l.configure(&v4("route 10.1.0.0/16 via 10.0.0.2 bfd via 10.0.0.3; route 10.3.0.0/16 blackhole;"));
    assert_eq!(l.routes("master4")[0], "10.1.0.0/16 unicast 10.0.0.2%eth0 10.0.0.3%eth0 [s]");
    assert_eq!(l.channel("s").stats.imp_updates_accepted, changes + 1);
    let ids: Vec<_> = l.core.bfd.requests.iter().map(|(id, _)| id).collect();
    assert_eq!(ids.len(), 1);

    set(&mut l, ids[0], BfdState::Down);
    assert_eq!(l.routes("master4")[0], "10.1.0.0/16 unicast 10.0.0.3%eth0 [s]");
    l.command("disable s");
    assert_eq!(l.core.bfd.requests.iter().count(), 0);
}

/// Next hops of routes in Ethernet tables are remote ends of tunnels, which are
/// not in networks of the interface.
#[test]
fn bfd_of_tunnels() {
    let mut l = Lab::new(&[&STATIC]);
    l.iface("vx0", 1, &["10.0.0.1/24"]);
    l.configure("eth table et; protocol static s { eth { table et; };
        route eth 02:00:00:00:00:01 via 10.7.7.7 dev \"vx0\" bfd; }");
    let (_, r) = l.core.bfd.requests.iter().next().expect("no request");
    assert_eq!((r.addr.to_string(), r.local.to_string()), ("10.7.7.7".into(), "10.0.0.1".into()));
    assert!(l.routes("et").is_empty());
}

#[test]
fn recursive() {
    let mut l = Lab::new(&[&STATIC]);
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    let cf = |igp: &str| {
        format!("ipv4 table ti; protocol static i {{ ipv4 {{ table ti; }}; {igp} }}
            protocol static s {{ ipv4; igp table ti; route 10.1.0.0/16 recursive 172.16.0.1;
                route 10.2.0.0/16 recursive 172.16.0.1 mpls 100/200; }}")
    };
    l.configure(&cf("route 172.16.0.0/24 via 10.0.0.2;"));
    assert_eq!(
        l.routes("master4"),
        [
            "10.1.0.0/16 unicast 10.0.0.2%eth0 [s]",
            "10.2.0.0/16 unicast 10.0.0.2%eth0 mpls 100/200 [s]"
        ]
    );
    assert!(l.cli("show static s").contains("10.2.0.0/16\trecursive 172.16.0.1 mpls 100/200\n"));
    l.configure(&cf("route 172.16.0.0/24 via 10.0.0.3;"));
    assert_eq!(l.routes("master4")[0], "10.1.0.0/16 unicast 10.0.0.3%eth0 [s]");
    l.configure(&cf("route 172.16.0.0/24 blackhole;"));
    assert_eq!(l.routes("master4")[0], "10.1.0.0/16 blackhole [s]");
    l.configure(&cf(""));
    assert_eq!(l.routes("master4")[0], "10.1.0.0/16 unreachable [s]");
}

#[test]
fn commands_of_a_route() {
    let mut l = lab(&v4("
        route 10.1.0.0/16 blackhole { preference = 50; igp_metric = 7; };
        route 10.2.0.0/16 blackhole { if net.len = 16 then reject; };
        route 10.3.0.0/16 blackhole { accept; preference = 9; };"));
    assert_eq!(l.routes("master4"), ["10.1.0.0/16 blackhole [s]", "10.3.0.0/16 blackhole [s]"]);
    let show = l.cli("show route");
    assert!(show.contains("(50/7)"), "{show}");
    assert!(show.contains("(200)"), "{show}");
    // Only a different block is a change.
    let updates = |l: &Lab| l.channel("s").stats.imp_updates_received;
    let before = updates(&l);
    l.configure(&v4("
        route 10.1.0.0/16 blackhole { preference = 50; igp_metric = 7; };
        route 10.2.0.0/16 blackhole;
        route 10.3.0.0/16 blackhole { accept; preference = 9; };"));
    assert_eq!(updates(&l), before + 1);
    assert_eq!(l.routes("master4").len(), 3);
}

#[test]
fn several_routes_of_a_network() {
    let mut l = lab(&v4("
        route 10.1.0.0/16 blackhole { preference = 50; };
        route 10.1.0.0/16 unreachable { preference = 60; };
        route 10.1.0.0/16 prohibit { preference = 55; };"));
    let routes = l.routes("master4");
    assert_eq!((routes.len(), &*routes[0]), (3, "10.1.0.0/16 unreachable [s]"));
    l.configure(&v4("route 10.1.0.0/16 blackhole { preference = 50; };"));
    assert_eq!(l.routes("master4"), ["10.1.0.0/16 blackhole [s]"]);
}

/// The first protocol which has something to announce is the first one to do it,
/// even when it gets more work meanwhile. The first of equal routes is the best.
#[test]
fn order_of_protocols() {
    let mut l = lab("protocol static s1 { ipv4; route 10.5.0.0/16 via 10.0.0.2; route 10.6.0.0/16 via 10.0.1.2; }
        protocol static s2 { ipv4; route 10.5.0.0/16 via 10.0.0.2; }");
    // The second neighbor of s1 is notified as the last one from now on.
    l.iface("eth0", 1, &["10.0.1.1/24"]);
    l.iface("eth0", 1, &[]);
    assert_eq!(l.routes("master4"), [""; 0]);
    l.iface("eth0", 1, &["10.0.0.1/23"]);
    let senders: Vec<_> = l.routes("master4").iter().map(|r| r[..9].to_string() + &r[r.len() - 5..]).collect();
    assert_eq!(senders, ["10.5.0.0/ [s1]", "10.5.0.0/ [s2]", "10.6.0.0/ [s1]"]);
}

#[test]
fn reconfiguration_announces_differences() {
    let mut l = lab(&v4("
        route 10.1.0.0/16 blackhole;
        route 10.2.0.0/16 blackhole;
        route 10.3.0.0/16 blackhole;"));
    let stats = |l: &Lab| {
        let s = &l.channel("s").stats;
        (s.imp_updates_received, s.imp_withdraws_received)
    };
    assert_eq!(stats(&l), (3, 0));
    // The order does not matter.
    l.configure(&v4("
        route 10.3.0.0/16 blackhole;
        route 10.1.0.0/16 blackhole;
        route 10.2.0.0/16 blackhole;"));
    assert_eq!(stats(&l), (3, 0));
    l.configure(&v4("
        route 10.0.0.0/16 blackhole;
        route 10.1.0.0/16 blackhole;
        route 10.3.0.0/16 unreachable;
        route 10.4.0.0/16 blackhole;"));
    assert_eq!(stats(&l), (6, 1));
    assert_eq!(
        l.routes("master4"),
        [
            "10.0.0.0/16 blackhole [s]",
            "10.1.0.0/16 blackhole [s]",
            "10.3.0.0/16 unreachable [s]",
            "10.4.0.0/16 blackhole [s]"
        ]
    );
    // Neighbors work after it, too.
    l.configure(&v4("route 10.1.0.0/16 via 10.0.0.2; route 10.2.0.0/16 blackhole;"));
    l.configure(&v4("route 10.2.0.0/16 blackhole; route 10.1.0.0/16 via 10.0.0.2;"));
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    assert_eq!(l.routes("master4")[0], "10.1.0.0/16 unicast 10.0.0.2%eth0 [s]");
    l.configure(&v4(""));
    assert!(l.routes("master4").is_empty());
}

#[test]
fn reload() {
    let mut l = lab(&v4("route 10.1.0.0/16 blackhole; route 10.2.0.0/16 via 10.9.9.9;"));
    let cf = "protocol static s { ipv4 { preference 10; }; route 10.1.0.0/16 blackhole; route 10.2.0.0/16 via 10.9.9.9; }";
    l.configure(cf);
    assert!(l.cli("show route").contains("(10)"));
    assert_eq!(l.channel("s").stats.imp_updates_received, 2);
    l.command("reload in s");
    assert_eq!(l.channel("s").stats.imp_updates_received, 3);
    assert_eq!(l.channel("s").stats.imp_updates_ignored, 1);
}

#[test]
fn aspa() {
    let cf = |p: &str| format!("aspa table t; protocol static s {{ aspa; {p} }}");
    let mut l = lab(&cf("route aspa 5 providers 1, 2; route aspa 6 transit; route aspa 7;"));
    assert_eq!(l.routes("t"), ["AS5 [s]", "AS6 [s]"].map(|s| s.replace("AS", "")));
    assert!(l
        .log()
        .contains(&"s: ASPA 7 configured with no provider list, ignoring the whole rule".to_owned()));
    assert_eq!(l.cli("show static"), "1009-5\tproviders 1, 2\n 6\ttransit\n 7\t\n0000 \n");
    // The daemon in C crashed when the list was removed or added.
    l.configure(&cf("route aspa 5; route aspa 6 transit; route aspa 7 providers 3;"));
    assert_eq!(l.routes("t").len(), 2);
    l.configure(&cf("route aspa 5 providers 1, 3; route aspa 6 transit; route aspa 7 providers 3;"));
    assert_eq!(l.routes("t").len(), 3);
}

#[test]
fn errors() {
    let mut l = Lab::new(&[&STATIC]);
    let mut err = |body: &str| l.config_error(&format!("roa4 table r; protocol static s {{ {body} }}"));
    assert_eq!(err("route 10.0.0.0/8 blackhole;"), "Channel not specified");
    assert_eq!(err("ipv6; route 10.0.0.0/8 blackhole;"), "Route 10.0.0.0/8 incompatible with channel type");
    assert_eq!(err("ipv4; route 10.0.0.0/8;"), "Unexpected or missing nexthop/type");
    assert_eq!(err("roa4 { table r; }; route 10.0.0.0/8 max 9 as 1 drop;"), "Unexpected or missing nexthop/type");
    assert_eq!(err("ipv4; route 10.0.0.0/8 transit;"), "Transit settings available only for ASPA");
    assert_eq!(err("ipv4; route 10.0.0.0/8 providers 1;"), "Provider settings available only for ASPA");
    assert_eq!(
        err("ipv4; route 10.0.0.0/8 via 1.1.1.1 bfd onlink;"),
        "Options 'bfd' and 'onlink' cannot be combined"
    );
    assert_eq!(err("ipv4; route 10.0.0.0/8 via 1.1.1.1 weight 257;"), "Weight must be in range 1-256");
    assert_eq!(
        err("ipv4; route 10.0.0.0/8 mpls 5 drop;"),
        "Route 10.0.0.0/8 has MPLS label, but MPLS channel not specified"
    );
    assert_eq!(err("ipv4; route 10.0.0.0/8 mpls 1048576 drop;"), "MPLS label must be less than 2^20");
}

/// A start with more routes than are announced at once.
#[test]
fn many_routes() {
    let mut l = Lab::new(&[&STATIC]);
    let routes: String = (0..2500).map(|i| format!("route 10.{}.{}.0/24 blackhole; ", i / 256, i % 256)).collect();
    l.configure(&format!("protocol static s {{ ipv4; {routes} }}"));
    assert_eq!(l.routes("master4").len(), 2500);
    l.command("disable s");
    assert!(l.routes("master4").is_empty());
    l.command("enable s");
    assert_eq!(l.routes("master4").len(), 2500);
}

/// Following routes to the same place have the same attributes, which are made again after
/// any change.
#[test]
fn attributes_of_consecutive_routes() {
    let routes = "route 10.1.0.0/16 via 10.0.0.2; route 10.2.0.0/16 via 10.0.0.2; route 10.3.0.0/16 via 10.0.0.3;
        route 10.4.0.0/16 via 10.0.0.3 via 10.0.0.2; route 10.5.0.0/16 blackhole; route 10.6.0.0/16 blackhole;
        route 10.7.0.0/16 unreachable; route 10.8.0.0/16 via 10.0.1.2; route 10.9.0.0/16 via 10.0.1.2;";
    let config = |preference| format!("protocol static s {{ ipv4 {{ preference {preference}; }}; {routes} }}");
    let mut l = Lab::new(&[&STATIC]);
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    l.configure(&config(200));
    let attrs = |l: &Lab, i: u8| -> Option<Rc<Rta>> {
        let net = NetAddr::ip4(Ip4::new(10, i, 0, 0), 16);
        Some(l.table("master4").fib.find(&net)?.best()?.attrs.clone())
    };
    let same = |l: &Lab, i, j| Rc::ptr_eq(&attrs(l, i).unwrap(), &attrs(l, j).unwrap());
    let gw = |l: &Lab, i| attrs(l, i).unwrap().nh[0].gw.to_string();
    assert!(same(&l, 1, 2) && same(&l, 5, 6) && !same(&l, 2, 3) && !same(&l, 3, 4) && !same(&l, 6, 7));
    assert_eq!([gw(&l, 2), gw(&l, 3), gw(&l, 4)], ["10.0.0.2", "10.0.0.3", "10.0.0.2"]);
    assert_eq!((attrs(&l, 8), attrs(&l, 9)), (None, None));

    l.iface("eth1", 2, &["10.0.1.1/24"]);
    assert!(same(&l, 8, 9) && gw(&l, 8) == "10.0.1.2");
    l.configure(&config(100));
    assert!((1..=9).all(|i| attrs(&l, i).unwrap().pref == 100));
    // The network moves to another interface.
    l.iface_delete("eth0");
    assert_eq!(attrs(&l, 1), None);
    l.iface("eth2", 3, &["10.0.0.1/24"]);
    let iface = |l: &Lab, i| attrs(l, i).unwrap().nh[0].iface.as_ref().unwrap().name.clone();
    assert!((1..=4).all(|i| iface(&l, i) == "eth2") && iface(&l, 8) == "eth1");
}

/// Routes changed by a filter get to tables before the next protocol is started.
#[test]
fn order_of_reconfiguration() {
    let text = |import: &str, second: &str| {
        format!(
            "debug protocols {{ routes }}; protocol static a {{ ipv4 {{ import {import}; }};
                route 10.1.0.0/16 via 10.0.0.2; }} {second}"
        )
    };
    let mut l = lab(&text("all", ""));
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    l.settle();
    assert_eq!(l.routes("master4"), ["10.1.0.0/16 unicast 10.0.0.2%eth0 [a]"]);
    l.log();
    l.configure(&text("none", "protocol static b { ipv4; route 10.2.0.0/16 recursive 10.1.0.1; }"));
    assert_eq!(l.routes("master4"), ["10.2.0.0/16 unreachable [b]"]);
    let changes: Vec<String> = l.log().into_iter().filter(|m| m.contains(" > ")).collect();
    assert_eq!(changes.len(), 2, "{changes:?}");
}

/// Next hops of unchanged routes work after a reconfiguration, wherever the routes are.
#[test]
fn unchanged_routes_follow_neighbors() {
    let config = |options: &str, first: &str, last: &str| {
        format!(
            "protocol static s {{ ipv4; {options} {first} route 10.2.0.0/16 via 10.0.0.2;
              route 10.3.0.0/16 via 10.0.1.2 via 10.0.0.2; {last} }}"
        )
    };
    let added = "route 10.1.0.0/16 via 10.0.0.2;";
    for (options, first, last) in [("", "", ""), ("", "", added), ("", added, ""), ("check link off;", "", "")] {
        let mut l = Lab::new(&[&STATIC]);
        l.iface("eth0", 1, &["10.0.0.1/24"]);
        l.iface("eth1", 2, &["10.0.1.1/24"]);
        l.configure(&config("", "", ""));
        // The second one tells whether anything is left from the first one.
        for _ in 0..2 {
            l.configure(&config(options, first, last));
        }
        let extra = usize::from(!first.is_empty() || !last.is_empty());
        assert_eq!(l.routes("master4").len(), 2 + extra);
        let flags = IfFlags::ADMIN_UP | IfFlags::MULTICAST;
        l.iface_flags("eth0", 1, flags, &["10.0.0.1/24"]);
        let checks_link = options.is_empty();
        assert_eq!(l.routes("master4").len(), if checks_link { 1 } else { 2 + extra }, "{options}");
        l.iface_delete("eth0");
        assert_eq!(l.routes("master4"), ["10.3.0.0/16 unicast 10.0.1.2%eth1 [s]"]);
        l.iface("eth0", 1, &["10.0.0.1/24"]);
        assert_eq!(l.routes("master4").len(), 2 + extra);
    }
}

/// Routes refused by a limit are asked for by `configure` as soon as there is space, also
/// when it is there because other routes are gone, and not because the limit was raised.
#[test]
fn routes_refused_by_a_limit() {
    let mut l = Lab::new(&[&STATIC]);
    let config = |routes: &[u32]| {
        let routes: String = routes.iter().map(|i| format!("route 10.{i}.0.0/16 blackhole;")).collect();
        format!("protocol static s {{ ipv4 {{ import limit 2 action block; }}; {routes} }}")
    };
    let nets = |l: &Lab| l.routes("master4").iter().map(|r| r[..4].to_string()).collect::<Vec<_>>();
    l.configure(&config(&[1, 2, 3]));
    let known = nets(&l);
    assert_eq!(known.len(), 2);
    // One which was accepted is gone. There is no space yet when the channel is reconfigured.
    let gone: u32 = known[0][3..].parse().unwrap();
    let rest: Vec<u32> = (1..4).filter(|i| *i != gone).collect();
    l.configure(&config(&rest));
    l.configure(&config(&rest));
    assert_eq!(nets(&l).len(), 2, "{:?} without {gone}", nets(&l));
    // Nothing is asked for when there is no space.
    l.configure(&config(&[1, 2, 3]));
    let known = nets(&l);
    l.log();
    l.configure(&config(&[1, 2, 3]));
    assert_eq!((nets(&l), l.channel("s").stats.imp_routes), (known, 2));
}

#[test]
fn relaxing_a_limit_retries_missing_routes() {
    use bird_core::conf::Reconfig;

    for direction in ["receive", "import"] {
        let config = |limit| {
            format!(
                "protocol static s {{ ipv4 {{ {direction} limit {limit}; }};
                     route 10.1.0.0/16 blackhole; route 10.2.0.0/16 unreachable; }}"
            )
        };
        let expected = ["10.1.0.0/16 blackhole [s]", "10.2.0.0/16 unreachable [s]"];
        for limit in ["1 action warn", "off", "2 action block"] {
            let mut l = lab(&config("1 action block"));
            assert_eq!(l.routes("master4"), expected[..1]);
            l.configure(&config(limit));
            assert_eq!(l.routes("master4"), expected, "{direction} {limit}");
        }

        let mut l = lab(&config("1 action block"));
        l.commit(&config("off"), Reconfig::Soft);
        l.settle();
        assert_eq!(l.routes("master4"), expected[..1]);
        l.command("reload in s");
        assert_eq!(l.routes("master4"), expected);
    }
}
