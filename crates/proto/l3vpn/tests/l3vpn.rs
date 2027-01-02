//! Protocol `l3vpn` in a running daemon, with static routes instead of BGP.

use bird_core::prelude::*;
use bird_proto_l3vpn::L3VPN;
use bird_proto_static::STATIC;
use bird_testkit::{Lab, BGP_ATTRS};

const TABLES: &str =
    "vpn4 table v4; vpn6 table v6; mpls table mt; mpls domain md; ipv4 table t4; ipv6 table t6;";

/// Routes of a VRF.
const SITE: &str = "protocol static site { ipv4 { table t4; };
    route 10.1.0.0/16 via 192.0.2.9;
    route 10.2.0.0/16 via 192.0.2.9 { bgp_ext_community.add((rt,9,9)); bgp_ext_community.add((ro,1,1));
        bgp_next_hop = 1.2.3.4; };
    route 10.3.0.0/16 blackhole; }";

/// VPN routes, the last number of distinguishers and targets is the same.
const REMOTE: &str = "protocol static remote { vpn4 { table v4; };
    route 7:1 10.11.0.0/16 via 192.0.2.8 mpls 100 { bgp_ext_community.add((rt,1,1)); };
    route 7:2 10.12.0.0/16 via 192.0.2.8 mpls 100 { bgp_ext_community.add((rt,1,2)); };
    route 7:3 10.12.0.0/16 via 192.0.2.8 mpls 100 { bgp_ext_community.add((rt,1,3)); igp_metric = 5; }; }";

fn lab() -> Lab {
    let mut lab = Lab::new(&[&L3VPN, &STATIC, &BGP_ATTRS]);
    lab.iface("eth0", 1, &["192.0.2.1/24"]);
    lab.iface_flags("vrf1", 2, IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::VRF, &[]);
    lab
}
/// Instance `l` with IPv4 channels.
fn vpn(options: &str) -> String {
    format!("protocol l3vpn l {{ ipv4 {{ table t4; }}; vpn4 {{ table v4; }}; {options} }}")
}
const MPLS: &str = "mpls { table mt; domain md; };";

/// The best route of a VRF depends only on routes which are there, not on their history.
#[test]
fn selection_by_med() {
    // Neighboring AS, MED and metric. The first route is better than the second one by MED. They
    // and the third one are better than each other in a circle, when pairs are compared.
    const ROUTES: [(u32, u32, u32); 5] = [(1, 1, 30), (1, 2, 10), (2, 0, 20), (1, 1, 15), (3, 9, 12)];
    let best = |active: &[usize]| {
        let is_first = |i: &&usize| {
            let (asn, med, _) = ROUTES[**i];
            !active.iter().any(|j| ROUTES[*j].0 == asn && ROUTES[*j].1 < med)
        };
        let best = active.iter().filter(is_first).min_by_key(|i| ROUTES[**i].2);
        best.map(|i| format!("10.1.0.0/16 unicast 192.0.2.{}%eth0 [l]", 10 + i))
    };
    let route = |(i, (asn, med, metric)): (usize, &(u32, u32, u32))| {
        format!(
            "protocol static pe{i} {{ disabled; vpn4 {{ table v4; }};
            route 7:{i} 10.1.0.0/16 via 192.0.2.{} {{
                bgp_ext_community.add((rt,1,1)); bgp_path.prepend({asn}); bgp_med = {med}; igp_metric = {metric};
            }}; }}",
            10 + i
        )
    };
    let routes: String = ROUTES.iter().enumerate().map(route).collect();
    let mut l = lab();
    configure(&mut l, &format!("{} {routes}", vpn(&format!("{MPLS} rd 1:1; import target (rt,1,1); export target none;"))));
    let mut active = vec![];
    let mut random = 1_u32;
    for _ in 0..300 {
        random = random.wrapping_mul(1_103_515_245).wrapping_add(12345);
        let i = (random >> 16) as usize % ROUTES.len();
        if active.contains(&i) {
            active.retain(|j| *j != i);
            l.command(&format!("disable pe{i}"));
        } else {
            active.push(i);
            l.command(&format!("enable pe{i}"));
        }
        assert_eq!(l.routes("t4").first(), best(&active).as_ref(), "{active:?}");
    }
}

/// The same with routes which change, which have other preferences and longer paths.
#[test]
fn random_selection_by_med() {
    // Neighboring AS, MED, metric, local preference, length of the path; `None` is no route.
    type Version = Option<(u32, u32, u32, u32, u32)>;
    let best = |versions: &[Version]| {
        let active = || versions.iter().enumerate().filter_map(|(i, v)| Some((i, (*v)?)));
        let key = |v: &(u32, u32, u32, u32, u32)| (std::cmp::Reverse(v.3), v.4);
        let top = active().map(|(_, v)| key(&v)).min()?;
        let top: Vec<_> = active().filter(|(_, v)| key(v) == top).collect();
        let is_first = |v: &(u32, u32, u32, u32, u32)| !top.iter().any(|(_, o)| o.0 == v.0 && o.1 < v.1);
        let best = top.iter().filter(|(_, v)| is_first(v)).min_by_key(|(_, v)| v.2);
        best.map(|(i, _)| format!("10.1.0.0/16 unicast 192.0.2.{}%eth0 [l]", 10 + i))
    };
    let route = |(i, v): (usize, &Version)| {
        let Some((asn, med, metric, pref, len)) = *v else { return String::new() };
        let more = ".prepend(77)".repeat(len as usize);
        format!(
            "protocol static pe{i} {{ vpn4 {{ table v4; }};
            route 7:{i} 10.1.0.0/16 via 192.0.2.{} {{ bgp_ext_community.add((rt,1,1)); {}
                bgp_path.prepend({asn}); bgp_med = {med}; igp_metric = {metric}; bgp_local_pref = {pref}; }}; }}",
            10 + i,
            if len > 0 { format!("bgp_path = +empty+{more};") } else { String::new() }
        )
    };
    let mut l = lab();
    let vpn = vpn(&format!("{MPLS} rd 1:1; import target (rt,1,1); export target none;"));
    let mut versions: Vec<Version> = vec![None; 6];
    let mut random = 7_u64;
    let mut next = |n: u64| {
        random = random.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((random >> 33) % n) as u32
    };
    for step in 0..600 {
        for _ in 0..1 + next(2) {
            let i = next(6) as usize;
            // Different metrics, so there are no equal routes.
            let metric = 6 * next(8) + i as u32 + 1;
            let v = (1 + next(3), next(3), metric, 100 + next(8) / 7, next(8) / 7);
            versions[i] = (next(4) > 0).then_some(v);
        }
        let routes: String = versions.iter().enumerate().map(route).collect();
        configure(&mut l, &format!("{vpn} {routes}"));
        assert_eq!(l.routes("t4").first(), best(&versions).as_ref(), "{step}: {versions:?}");
    }
}

fn configure(l: &mut Lab, text: &str) {
    l.configure(&format!("{TABLES} {text}"));
}
/// Text of a table from `show route all`, without times.
fn details(l: &mut Lab, table: &str) -> Vec<String> {
    let text = l.cli(&format!("show route table {table} all"));
    text.lines().map(|s| s.trim().to_string()).collect()
}
fn networks(l: &Lab, table: &str) -> Vec<String> {
    let mut nets: Vec<_> = l.table(table).fib.iter().map(|n| n.addr.clone()).collect();
    nets.sort();
    nets.iter().map(|n| n.to_string()).collect()
}
fn best<'a>(l: &'a Lab, table: &str, net: &str) -> &'a Rte {
    let mut nets = l.table(table).fib.iter();
    nets.find(|n| n.addr.to_string() == net).unwrap_or_else(|| panic!("no {net} in {table}")).best().unwrap()
}
fn communities(r: &Rte) -> Vec<String> {
    let list = r.attrs.eattrs.get_data(ea_code(ProtoClassId::Bgp, 16)).cloned().unwrap_or_default();
    bird_core::sets::iter(&list).map(bird_core::sets::format_ec).collect()
}

#[test]
fn export_to_vpn() {
    let mut l = lab();
    let options = format!("{MPLS} rd 5:6; import target none; export target [(rt,1,3), (rt,1,1)];");
    configure(&mut l, &format!("{SITE} {}", vpn(&options)));
    assert_eq!(l.state("l"), "up");
    assert_eq!(
        l.routes("v4"),
        [
            "5:6 10.1.0.0/16 unicast 192.0.2.9%eth0 [l]",
            "5:6 10.2.0.0/16 unicast 192.0.2.9%eth0 [l]",
            "5:6 10.3.0.0/16 blackhole [l]"
        ]
    );
    let r = best(&l, "v4", "5:6 10.2.0.0/16");
    assert_eq!(communities(r), ["(ro, 1, 1)", "(rt, 1, 1)", "(rt, 1, 3)"]);
    assert_eq!(r.attrs.pref, 120);
    assert_eq!(r.attrs.source, Rts::L3vpn);
    assert!(r.attrs.eattrs.find(ea_code(ProtoClassId::Bgp, 3)).is_none());
    // Every route has its label, given in the order in which the table is fed.
    let mut labels: Vec<_> =
        networks(&l, "v4").iter().map(|n| best(&l, "v4", n).attrs.eattrs.get_int(EA_MPLS_LABEL, 0)).collect();
    let of_first = labels[0];
    labels.sort();
    assert_eq!(labels, [1000, 1001, 1002]);
    assert!(l.routes("mt").contains(&format!("{of_first} unicast 192.0.2.9%eth0 [l]")));
    assert!(details(&mut l, "v4")
        .iter()
        .any(|s| s.contains(&format!("5:6 10.1.0.0/16 mpls {of_first} unicast")) && s.ends_with("(120/0)")));

    l.command("disable site");
    assert!(l.routes("v4").is_empty() && l.routes("mt").is_empty());
}

#[test]
fn import_by_targets() {
    let mut l = lab();
    let with = |target: &str| {
        format!("{REMOTE} {}", vpn(&format!("{MPLS} rd 5:6; {target} export target (rt,1,1);")))
    };
    configure(&mut l, &with("import target (rt,1,1);"));
    assert_eq!(l.routes("t4"), ["10.11.0.0/16 unicast 192.0.2.8%eth0 mpls 100 [l]"]);
    let r = best(&l, "t4", "10.11.0.0/16");
    assert_eq!((r.attrs.pref, r.attrs.source), (80, Rts::L3vpn));
    // Imported routes are not exported back.
    assert_eq!(l.routes("v4").len(), 3);
    assert!(l.routes("mt").is_empty());

    // Changes without a restart
    l.log();
    configure(&mut l, &with("debug all; import target (rt,1,2..3);"));
    let log = l.log();
    assert!(log.iter().any(|m| m == "l: Import target changed"), "{log:#?}");
    assert!(!log.iter().any(|m| m.contains("Shutting down")), "{log:#?}");
    let both = "10.12.0.0/16 unicast 192.0.2.8%eth0 mpls 100 [l]";
    assert_eq!(l.routes("t4"), [both, both]);
    // The route without a metric is the better one.
    assert_eq!(best(&l, "t4", "10.12.0.0/16").src.private_id, 7 << 32 | 2);
    assert!(details(&mut l, "t4").iter().any(|s| s.ends_with("(80/5)")));
    for (target, count) in
        [("import target all;", 3), ("import target none;", 0), ("import target [(rt,1,1), (rt,1,3)];", 2)]
    {
        configure(&mut l, &with(target));
        assert_eq!(l.routes("t4").len(), count, "{target}");
        l.command("restart remote");
        assert_eq!(l.routes("t4").len(), count, "{target}");
    }
}

/// The table does not ask the protocol about routes without its targets, but they are counted
/// as refused.
#[test]
fn statistics_of_refused_routes() {
    let mut l = lab();
    let options = format!("{MPLS} rd 5:6; import target (rt,1,1); export target none;");
    configure(&mut l, &format!("{} {}", REMOTE.replace("remote {", "remote { disabled;"), vpn(&options)));
    let counts = |l: &mut Lab, commands: &[&str]| {
        commands.iter().for_each(|c| _ = l.command(c));
        let text = l.cli("show protocols all l");
        let vpn = text.split("Channel vpn4").nth(1).unwrap().to_owned();
        let row = |name: &str| {
            let row = vpn.lines().find_map(|r| r.trim().strip_prefix(name)).unwrap();
            row.split_whitespace().map(|n| n.parse().ok()).collect::<Vec<Option<u32>>>()
        };
        let (updates, withdraws) = (row("Export updates:"), row("Export withdraws:"));
        ([updates[0], updates[1], updates[4]].map(Option::unwrap), [withdraws[0], withdraws[4]].map(Option::unwrap))
    };
    assert_eq!(counts(&mut l, &[]), ([0; 3], [0; 2]));
    assert_eq!(counts(&mut l, &["enable remote"]), ([3, 2, 1], [0, 0]));
    assert_eq!(counts(&mut l, &["disable remote"]), ([3, 2, 1], [3, 1]));
    // Repeated export of three routes, one of which was exported already
    assert_eq!(counts(&mut l, &["enable remote", "reload out l"]), ([9, 6, 3], [3, 1]));
    assert_eq!(counts(&mut l, &["restart l"]), ([3, 2, 1], [0, 0]));
}

#[test]
fn changes_of_export() {
    let mut l = lab();
    let with = |options: &str| format!("{SITE} {}", vpn(&format!("{MPLS} import target none; {options}")));
    configure(&mut l, &with("rd 5:6; export target (rt,1,1);"));
    let labels = |l: &Lab| best(l, "v4", "5:6 10.1.0.0/16").attrs.eattrs.get_int(EA_MPLS_LABEL, 0);
    let label = labels(&l);
    configure(&mut l, &with("rd 5:6; export target (rt,1,2);"));
    assert_eq!(communities(best(&l, "v4", "5:6 10.1.0.0/16")), ["(rt, 1, 2)"]);
    assert_eq!(labels(&l), label);
    // Origin of routes, unless they have one already
    configure(&mut l, &with("rd 5:6; export target (rt,1,2); route origin (ro,8,8);"));
    assert_eq!(communities(best(&l, "v4", "5:6 10.1.0.0/16")), ["(rt, 1, 2)", "(ro, 8, 8)"]);
    assert_eq!(communities(best(&l, "v4", "5:6 10.2.0.0/16")), ["(ro, 1, 1)", "(rt, 1, 2)"]);
    // Another distinguisher makes other networks.
    configure(&mut l, &with("rd 5:7; export target (rt,1,2);"));
    assert_eq!(networks(&l, "v4"), ["5:7 10.1.0.0/16", "5:7 10.2.0.0/16", "5:7 10.3.0.0/16"]);
}

/// With one address family, the original crashes during a reload of the MPLS
/// channel.
#[test]
fn reload() {
    let mut l = lab();
    let options = "rd 5:6; import target (rt,1,1); export target (rt,1,1);";
    configure(&mut l, &format!("{SITE} {REMOTE} {}", vpn(&format!("{MPLS} {options}"))));
    let pid = l.proto("l").id;
    let channels = ["ipv4", "vpn4", "mpls"].map(|c| l.core.proto_find_channel_by_name(pid, c).unwrap());
    let counts = |l: &Lab| channels.map(|ch| l.core.channels[ch].stats.imp_updates_received);
    assert_eq!(counts(&l)[..2], [1, 3]);
    for (ch, expected) in channels.into_iter().zip([[2, 3], [2, 6], [2, 9]]) {
        l.run(|core| core.channel_request_reload(ch));
        l.settle();
        assert_eq!(counts(&l)[..2], expected);
    }
    l.command("reload in l");
    assert_eq!(counts(&l)[..2], [3, 12]);
    assert_eq!(l.routes("mt").len(), 3);
    // One label for the common next hop, and one for the blackhole
    configure(
        &mut l,
        &format!(
            "{SITE} {REMOTE} {}",
            vpn(&format!("mpls {{ table mt; domain md; label policy aggregate; }}; {options}"))
        ),
    );
    assert_eq!(l.routes("mt").len(), 2);
    assert_eq!(networks(&l, "v4").len(), 6);
}

#[test]
fn both_families() {
    let mut l = lab();
    configure(&mut l, "protocol static s4 { ipv4 { table t4; }; route 10.1.0.0/16 blackhole; }
        protocol static s6 { ipv6 { table t6; }; route 2001:db8:1::/48 blackhole; }
        protocol static r6 { vpn6 { table v6; }; route 7:1 2001:db8:2::/48 blackhole { bgp_ext_community.add((rt,1,1)); }; }
        protocol l3vpn l { ipv4 { table t4; }; vpn4 { table v4; }; ipv6 { table t6; }; vpn6 { table v6; };
            mpls { table mt; domain md; }; rd 5:6; route target (rt,1,1); }");
    assert_eq!(l.routes("v4"), ["5:6 10.1.0.0/16 blackhole [l]"]);
    assert_eq!(l.routes("v6"), ["5:6 2001:db8:1::/48 blackhole [l]", "7:1 2001:db8:2::/48 blackhole [r6]"]);
    assert_eq!(l.routes("t6"), ["2001:db8:1::/48 blackhole [s6]", "2001:db8:2::/48 blackhole [l]"]);
}

/// Two instances exchange routes through the VPN table.
#[test]
fn leaking_between_vrfs() {
    let mut l = lab();
    let text = |target: &str| {
        format!("ipv4 table u4; {SITE} {}
        protocol l3vpn m {{ ipv4 {{ table u4; }}; vpn4 {{ table v4; }}; {MPLS} rd auto; import target {target}; export target none; }}",
        vpn(&format!("{MPLS} rd auto; import target none; export target (rt,1,1);")))
    };
    configure(&mut l, &text("(rt,1,1)"));
    assert_eq!(
        l.routes("u4"),
        [
            "10.1.0.0/16 unicast 192.0.2.9%eth0 [m]",
            "10.2.0.0/16 unicast 192.0.2.9%eth0 [m]",
            "10.3.0.0/16 blackhole [m]"
        ]
    );
    assert_eq!(networks(&l, "v4")[0], "10.0.0.1:1 10.1.0.0/16");
    let info = l.cli("show protocols all m");
    assert!(info.contains("  Route distinguisher: 10.0.0.1:2\n"), "{info}");
    // Distinguishers do not change as long as instances exist.
    l.command("restart l");
    assert_eq!(networks(&l, "v4")[0], "10.0.0.1:1 10.1.0.0/16");
    configure(&mut l, &text("(rt,1,2)"));
    assert!(l.routes("u4").is_empty());
}

/// An automatic distinguisher stays as long as the configuration has the protocol.
#[test]
fn automatic_distinguisher_is_kept() {
    let mut l = lab();
    let first = format!("protocol l3vpn first {{ {MPLS} rd auto; route target (rt,1,1); }}");
    let site = |rd: &str| format!("{SITE} {}", vpn(&format!("{MPLS} rd {rd}; route target (rt,1,1);")));
    let base = site("auto");
    configure(&mut l, &format!("{first} {base}"));
    let used = |l: &Lab| networks(l, "v4")[0].replace(" 10.1.0.0/16", "");
    assert_eq!(used(&l), "10.0.0.1:2");
    // The lower number is free now, and another table needs a restart.
    configure(&mut l, &base);
    configure(&mut l, &base.replace("t4", "other").replace("protocol static", "ipv4 table other; protocol static"));
    assert_eq!(used(&l), "10.0.0.1:2");
    // The same when it does not run for a while
    l.command("disable l");
    configure(&mut l, &base);
    assert_eq!(used(&l), "10.0.0.1:2");
    configure(&mut l, &base.replace("rd auto", "disabled; rd auto"));
    configure(&mut l, &format!("{first} {base}"));
    assert_eq!(used(&l), "10.0.0.1:2");
    assert!(l.cli("show protocols all first").contains("Route distinguisher: 10.0.0.1:1\n"));
    // One which was configured is not automatic.
    configure(&mut l, &site("7:7"));
    assert_eq!(used(&l), "7:7");
    configure(&mut l, &base);
    assert_eq!(used(&l), "10.0.0.1:1");
}

/// Automatic distinguishers begin with the router ID, and another router may get the old one. When the
/// instance is replaced together with that, it has to get a new one.
#[test]
fn automatic_distinguisher_of_another_router() {
    let mut l = lab();
    let site =
        |id| format!("{SITE} {}", vpn(&format!("router id {id}; {MPLS} rd auto; route target (rt,1,1);")));
    configure(&mut l, &site("10.0.0.1"));
    assert_eq!(networks(&l, "v4")[0], "10.0.0.1:1 10.1.0.0/16");
    let other = site("10.0.0.2")
        .replace("t4", "other")
        .replace("protocol static", "ipv4 table other; protocol static");
    configure(&mut l, &other);
    assert_eq!(networks(&l, "v4")[0], "10.0.0.2:1 10.1.0.0/16");
}

/// All packets of the VRF have one label and are routed by its table.
#[test]
fn label_policy_vrf() {
    let mut l = lab();
    let with = |options: &str| {
        let mpls = "mpls { table mt; domain md; label policy vrf; };";
        format!(
            "{SITE} {}",
            vpn(&format!("{mpls} rd 5:6; import target none; export target (rt,1,1); {options}"))
        )
    };
    configure(&mut l, &with("vrf \"vrf1\";"));
    assert_eq!(l.routes("mt"), ["1000 unicast %vrf1 [l]"]);
    let shown = l.cli("show mpls labels 1000");
    assert!(shown.contains("1000    l                VRF vrf1, 3 routes\n \tdev vrf1\n"), "{shown}");
    for n in networks(&l, "v4") {
        assert_eq!(best(&l, "v4", &n).attrs.eattrs.get_int(EA_MPLS_LABEL, 0), 1000);
    }
    assert_eq!(l.routes("v4")[2], "5:6 10.3.0.0/16 unicast %vrf1 [l]");
    l.command("disable site");
    assert!(l.routes("mt").is_empty());
    l.command("enable site");
    assert_eq!(l.routes("mt").len(), 1);

    l.log();
    configure(&mut l, &with(""));
    let log = l.log();
    assert!(log.contains(&"l: Label policy vrf without a VRF, VPN routes have no label".into()), "{log:#?}");
    assert_eq!(l.routes("v4").len(), 3);
    assert!(l.routes("mt").is_empty());
}

/// A blackhole cannot be reached by MPLS, the VRF drops packets for it.
#[test]
fn next_hops_without_address() {
    let mut l = lab();
    let options = format!("{MPLS} rd 5:6; import target none; export target (rt,1,1); vrf \"vrf1\";");
    let routes = "route 10.4.0.0/16 via \"eth0\"; route 10.5.0.0/16 via \"ppp0\";";
    l.iface_flags("ppp0", 3, IfFlags::ADMIN_UP | IfFlags::LINK_UP, &[]);
    l.iface_flags("eth0", 1, IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::MULTIACCESS, &["192.0.2.1/24"]);
    configure(
        &mut l,
        &format!("{SITE} protocol static direct {{ ipv4 {{ table t4; }}; {routes} }} {}", vpn(&options)),
    );
    assert_eq!(
        l.routes("v4"),
        [
            "5:6 10.1.0.0/16 unicast 192.0.2.9%eth0 [l]",
            "5:6 10.2.0.0/16 unicast 192.0.2.9%eth0 [l]",
            "5:6 10.3.0.0/16 unicast %vrf1 [l]",
            "5:6 10.4.0.0/16 unicast %vrf1 [l]",
            "5:6 10.5.0.0/16 unicast %ppp0 [l]"
        ]
    );
}

/// Large tables are walked in the order of insertion, but a limit accepts the first routes in
/// the order of the original. The order in the other table is another one, as networks have no
/// route distinguisher there.
#[test]
fn order_with_limit() {
    let mut l = lab();
    let route = |i: u32| format!("route 7:1 10.{}.{}.0/24 blackhole {{ bgp_ext_community.add((rt,1,1)); }};", i >> 8, i & 255);
    let routes: String = (0..5000).map(route).collect();
    configure(
        &mut l,
        &format!(
            "protocol static remote {{ vpn4 {{ table v4; }}; {routes} }}
            protocol l3vpn l {{ disabled; ipv4 {{ table t4; import limit 3 action block; }}; vpn4 {{ table v4; }};
                {MPLS} rd 5:6; import target (rt,1,1); export target none; }}"
        ),
    );
    l.command("enable l");
    let mut first = |table: &str| -> Vec<String> {
        let text = l.cli(&format!("show route table {table}"));
        let nets = text.split_whitespace().filter(|w| w.ends_with("/24"));
        let mut nets: Vec<_> = nets.take(3).map(str::to_string).collect();
        nets.sort();
        nets
    };
    let accepted = first("t4");
    assert_eq!(accepted.len(), 3);
    assert_eq!(accepted, first("v4"));
}

/// The same attributes give another result when an interface has changed.
#[test]
fn changed_interface() {
    let mut l = lab();
    let options = format!("{MPLS} rd 5:6; import target none; export target (rt,1,1); vrf \"vrf1\";");
    let routes = "protocol static direct { ipv4 { table t4; }; route 10.4.0.0/16 via \"eth0\"; }";
    configure(&mut l, &format!("{routes} {}", vpn(&options)));
    assert_eq!(l.routes("v4"), ["5:6 10.4.0.0/16 unicast %eth0 [l]"]);
    let flags = IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::MULTICAST | IfFlags::MULTIACCESS;
    l.iface_flags("eth0", 1, flags, &["192.0.2.1/24"]);
    l.command("reload in l");
    assert_eq!(l.routes("v4"), ["5:6 10.4.0.0/16 unicast %vrf1 [l]"]);
}

/// The choice among routes of several sites follows the rules of BGP.
#[test]
fn best_route() {
    let mut l = lab();
    let route = |rd: u32, attrs: &str| {
        format!("route 7:{rd} 10.1.0.0/16 via 192.0.2.{rd} {{ bgp_ext_community.add((rt,1,1)); {attrs} }};")
    };
    let mut choose = |a: &str, b: &str| {
        configure(
            &mut l,
            &format!(
                "protocol static remote {{ vpn4 {{ table v4; }}; {} {} }} {}",
                route(1, a),
                route(2, b),
                vpn(&format!("{MPLS} rd 5:6; route target (rt,1,1);"))
            ),
        );
        assert_eq!(l.routes("t4").len(), 2);
        best(&l, "t4", "10.1.0.0/16").src.private_id - (7 << 32)
    };
    assert_eq!(choose("igp_metric = 1;", "igp_metric = 2;"), 1);
    assert_eq!(choose("igp_metric = 2;", "igp_metric = 1;"), 2);
    assert_eq!(choose("igp_metric = 1;", "igp_metric = 2; bgp_local_pref = 110;"), 2);
    assert_eq!(choose("igp_metric = 1; bgp_path.prepend(1);", "igp_metric = 2;"), 2);
    assert_eq!(choose("igp_metric = 1; bgp_med = 5;", "igp_metric = 2; bgp_med = 4;"), 2);
}

/// A site connected to two routers: the route of one whose next hop is lost, or whose session is
/// down, is used only when there is no other.
#[test]
fn best_usable_route() {
    let mut l = lab();
    let route = |rd: u32, dest: &str, attrs: &str| {
        format!("route 7:{rd} 10.1.0.0/16 {dest} {{ bgp_ext_community.add((rt,1,1)); {attrs} }};")
    };
    let mut choose = |a: String, b: String| {
        let vpn = vpn(&format!("{MPLS} rd 5:6; route target (rt,1,1);"));
        configure(&mut l, &format!("protocol static remote {{ vpn4 {{ table v4; }}; {a} {b} }} {vpn}"));
        assert_eq!(l.routes("t4").len(), 2);
        let r = best(&l, "t4", "10.1.0.0/16");
        (r.src.private_id - (7 << 32), r.attrs.dest)
    };
    let (via, stale) = ("via 192.0.2.8", "bgp_community.add((65535, 6));");
    let better = "bgp_local_pref = 200;";
    assert_eq!(choose(route(1, "unreachable", better), route(2, via, "")), (2, Rtd::Unicast));
    assert_eq!(choose(route(1, via, &format!("{stale} {better}")), route(2, via, "")), (2, Rtd::Unicast));
    // A path which works is better than a new one which does not.
    assert_eq!(choose(route(1, via, stale), route(2, "unreachable", better)), (1, Rtd::Unicast));
    assert_eq!(choose(route(1, "unreachable", ""), route(2, "unreachable", better)), (2, Rtd::Unreachable));
}

/// A VPN route of BGP whose next hop is not resolvable does not get to a VRF, so another PE is
/// used, RFC 4271 9.1.2.
#[test]
fn lost_next_hop_of_a_pe() {
    let mut l = lab();
    let target = "bgp_ext_community.add((rt,1,1));";
    let route = |i: u32| format!("route 7:{i} 10.11.0.0/16 recursive 10.9.{i}.1 mpls 100 {{ {target} }};");
    let config = format!(
        "ipv4 table ti;
         protocol static pe1 {{ ipv4 {{ table ti; }}; route 10.9.1.0/24 via 192.0.2.7; }}
         protocol static pe2 {{ ipv4 {{ table ti; }}; route 10.9.2.0/24 via 192.0.2.8; }}
         protocol static remote {{ disabled; vpn4 {{ table v4; }}; igp table ti; {} {} }} {}",
        route(1),
        route(2),
        vpn(&format!("{MPLS} rd 5:6; import target (rt,1,1); export target none;"))
    );
    configure(&mut l, &config);
    // Static routes stand for those of BGP.
    let remote = l.core.protos.iter().find(|(_, p)| &*p.name == "remote").unwrap().1.main_channel.unwrap();
    l.core.channel_set_needs_next_hop(remote, true);
    l.command("enable remote");
    let gateways = |l: &Lab| {
        let last = |r: &String| r.split_once("192.0.2.").unwrap().1[..1].to_string();
        let mut found: Vec<_> = l.routes("t4").iter().map(last).collect();
        found.sort();
        found.concat()
    };
    assert_eq!(gateways(&l), "78");
    for (command, expected) in [
        ("disable pe1", "8"),
        ("disable pe2", ""),
        ("enable pe1", "7"),
        ("enable pe2", "78"),
        ("disable pe2", "7"),
    ] {
        l.command(command);
        assert_eq!(gateways(&l), expected, "{command}");
    }
}
