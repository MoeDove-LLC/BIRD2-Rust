//! Protocol `l3vpn` in a running daemon, with static routes instead of BGP.

use bird_core::conf::{CommitResult, Reconfig};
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

/// The imported prefix covers its own PE. Losing the /32 must invalidate
/// the path, even though the VRF still sees the covering prefix.
#[test]
fn imported_route_cannot_resolve_its_own_endpoint() {
    let mut l = lab();
    let endpoint = "
        protocol static root { ipv4 { table t4; }; route 192.0.2.7/32 via 192.0.2.7; }
        protocol static site { vpn4 { table v4; }; igp table t4;
            route 7:1 192.0.2.0/24 recursive 192.0.2.7 { bgp_ext_community.add((rt,1,1)); };
        }";
    let attach = vpn(&format!("{MPLS} rd 5:6; import target (rt,1,1); export target (rt,1,1);"));
    configure(&mut l, &format!("{endpoint} {attach}"));
    let vrf = |l: &Lab| best(l, "t4", "192.0.2.0/24").attrs.dest;
    assert_eq!(vrf(&l), Rtd::Unicast);
    l.command("disable root");
    assert_eq!(vrf(&l), Rtd::Unreachable);
    l.command("enable root");
    assert_eq!(vrf(&l), Rtd::Unicast);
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

/// A VRF device is no substitute for a failed site lookup. Explicit
/// discard routes still belong to the VRF, even with a live alternative.
#[test]
fn site_export_tracks_the_usable_path() {
    let mut l = lab();
    let share = vpn(&format!("{MPLS} rd 5:6; import target none; export target (rt,1,1); vrf \"vrf1\";"));
    let sites = "
        protocol static root { ipv4; route 10.8.0.0/24 via 192.0.2.9; }
        protocol static leaf { ipv4 { table t4; }; igp table master4;
            route 10.1.0.0/16 recursive 10.8.0.1;
            route 10.2.0.0/16 unreachable;
        }
        protocol static spare { ipv4 { table t4; preference 50; };
            route 10.1.0.0/16 via 192.0.2.8;
            route 10.2.0.0/16 via 192.0.2.8;
        }";
    configure(&mut l, &format!("{sites} {share}"));
    let direct = "5:6 10.1.0.0/16 unicast 192.0.2.9%eth0 [l]";
    let discard = "5:6 10.2.0.0/16 unicast %vrf1 [l]";
    assert_eq!(l.routes("v4"), [direct, discard]);
    l.command("disable root");
    assert_eq!(l.routes("v4"), ["5:6 10.1.0.0/16 unicast 192.0.2.8%eth0 [l]", discard]);
    l.command("disable spare");
    assert_eq!(l.routes("v4"), [discard]);
    l.command("enable root");
    assert_eq!(l.routes("v4"), [direct, discard]);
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

/// The lowest free number must not depend on when the disabled owners start.
#[test]
fn fixed_rds_before_auto() {
    let auto = vpn(&format!("{MPLS} rd auto; route target (rt,1,1);"));
    let fixed = format!("protocol l3vpn b {{ disabled; {MPLS} rd 10.0.0.1:1; route target (rt,1,1); }}");
    let shared = fixed.replace("l3vpn b", "l3vpn c");
    for pair in [format!("{auto} {fixed} {shared}"), format!("{fixed} {shared} {auto}")] {
        let mut l = lab();
        configure(&mut l, &format!("{SITE} {pair}"));
        assert_eq!(networks(&l, "v4")[0], "10.0.0.1:2 10.1.0.0/16");
    }
}

#[test]
fn rd_survives_replacement_and_undo() {
    let mut l = lab();
    let base = format!("{TABLES} {SITE} {}", vpn(&format!("{MPLS} rd auto; route target (rt,1,1);")));
    let first = format!("protocol l3vpn first {{ {MPLS} rd auto; route target (rt,1,1); }}");
    let initial = base.replace("protocol l3vpn l", &format!("{first} protocol l3vpn l"));
    let prefix = "10.0.0.1:2 10.1.0.0/16";
    l.configure(&initial);
    assert_eq!(networks(&l, "v4")[0], prefix);
    l.configure(&base);
    l.command("restart l");
    assert_eq!(networks(&l, "v4")[0], prefix);

    // Switch both the site and its VPN to an equivalent table. The lower RD is free.
    let moved = base.replace("t4", "other");
    l.configure(&moved);
    assert_eq!(networks(&l, "v4")[0], prefix);
    l.command("configure undo");
    assert_eq!(networks(&l, "v4")[0], prefix);

    let disabled = base.replace("rd auto", "disabled; rd auto");
    l.configure(&format!("router id 10.0.0.9; {disabled}"));
    l.command("enable l");
    assert_eq!(networks(&l, "v4")[0], prefix);
    l.command("disable l");
    l.configure(&base);
    assert_eq!(networks(&l, "v4")[0], prefix);
}

#[test]
fn fixed_rd_cannot_displace_an_automatic_owner() {
    let mut l = lab();
    let auto = vpn(&format!("{MPLS} rd auto; route target (rt,1,1);"));
    let claim = format!("protocol l3vpn b {{ {MPLS} rd 10.0.0.1:1; route target (rt,1,1); }}");
    let config = format!("{TABLES} {SITE} {auto}");
    let collision = format!("{config} {claim}");
    // Cold parsing can reserve the fixed RD first. The same candidate must
    // fail if the automatic owner got that number before it was committed.
    let pending = l.run(|core| core.config_parse_str("pending", &collision)).unwrap();
    l.configure(&config);
    let error = l.config_error(&collision);
    for word in ["10.0.0.1:1", "l", "b"] {
        assert!(error.split_whitespace().any(|s| s == word), "{error}");
    }
    let result = l.run(|core| core.config_commit(pending, Reconfig::Hard, Btime::secs(1)));
    assert_eq!(result, CommitResult::Rejected);
    assert_eq!(l.core.config_status(), (CommitResult::Done, None));
    l.command("restart l");
    assert_eq!(networks(&l, "v4")[0], "10.0.0.1:1 10.1.0.0/16");

    // Wait for the original routes to be withdrawn before handing over the number.
    l.commit(&format!("{TABLES} {SITE}"), Reconfig::Hard);
    let takeover = format!("{TABLES} {claim}");
    assert!(l.config_error(&takeover).contains("10.0.0.1:1"));
    l.settle();
    assert!(l.routes("v4").is_empty());
    l.configure(&takeover);
    assert_eq!(l.state("b"), "up");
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

/// A limit accepts the first routes in VPN table order. A nonbinding
/// downstream limit must not change which prefixes reach the VRF.
#[test]
fn order_with_limit() {
    let route = |i: u32| {
        format!("route 7:1 10.{}.{}.0/24 blackhole {{ bgp_ext_community.add((rt,1,1)); }};", i >> 8, i & 255)
    };
    let routes: String = (0..1500).map(route).collect();
    let export = "export limit 3 action block;";
    for (source, destination) in
        [("", "import limit 3 action block;"), (export, ""), (export, "import limit 10000 action block;")]
    {
        let mut l = lab();
        configure(
            &mut l,
            &format!(
                "protocol static remote {{ vpn4 {{ table v4; }}; {routes} }}
                 protocol l3vpn l {{ disabled; ipv4 {{ table t4; {destination} }}; vpn4 {{ table v4; {source} }};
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
        let expected = first("v4");
        assert_eq!(first("t4"), expected, "{source} {destination}");
        assert_eq!(l.routes("t4").len(), 3);
    }
}

fn limited_vrf(export: &str, import: &str) -> String {
    format!(
        "protocol static remote {{ vpn4 {{ table v4; }};
             route 7:1 10.0.1.0/24 blackhole {{ preference = 1; bgp_ext_community.add((rt,1,1)); }};
             route 7:1 10.0.2.0/24 blackhole {{ preference = 2; bgp_ext_community.add((rt,1,1)); }};
         }}
         protocol l3vpn l {{
             ipv4 {{ table t4; {import} }};
             vpn4 {{ table v4; export {export}; }};
             {MPLS} rd 5:6; import target (rt,1,1); export target none;
         }}"
    )
}

/// The VPN side keeps exporting both networks. The import policy of the
/// VRF may release the only place, even in a commit that lowers the limit.
#[test]
fn recheck_vrf_imports() {
    let config = |limit, filter: &str| {
        let import = format!("import {filter}; import limit {limit} action disable;");
        limited_vrf("all; export limit 2 action block", &import)
    };
    for tighten in [true, false] {
        let mut l = lab();
        configure(&mut l, &config(2, "all"));
        assert_eq!(networks(&l, "t4"), ["10.0.1.0/24", "10.0.2.0/24"]);
        if tighten {
            for n in ["10.0.1.0/24", "10.0.2.0/24", "10.0.1.0/24"] {
                configure(&mut l, &config(1, &format!("where net = {n}")));
                Lab::skip_time(Btime::secs(1));
                l.settle();
                assert_eq!(networks(&l, "t4"), [n]);
            }
        }
        configure(&mut l, &config(1, "all"));
        Lab::skip_time(Btime::secs(1));
        l.settle();
        assert_eq!(l.state("l"), "down");
    }
}

/// Both VPN networks remain available. The only route in the VRF is
/// initially filtered and still counts towards the receive limit.
#[test]
fn replace_filtered_vrf_input() {
    let config = |export: &str, import: &str| {
        limited_vrf(export, &format!("receive limit 1 action disable; {import}"))
    };
    for (old, new) in [(1, 2), (2, 1)] {
        let mut l = lab();
        let filter = format!("where preference = {old}");
        configure(&mut l, &config(&filter, "import keep filtered; import none;"));
        assert_eq!(l.routes("t4"), [format!("10.0.{old}.0/24 blackhole [l] filtered")]);
        configure(&mut l, &config("all", &format!("import where net = 10.0.{new}.0/24;")));
        Lab::skip_time(Btime::secs(1));
        l.settle();
        assert_eq!(l.routes("t4"), [format!("10.0.{new}.0/24 blackhole [l]")]);
    }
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
    let missing = "recursive 203.0.113.3";
    assert_eq!(choose(route(1, missing, better), route(2, via, "")), (2, Rtd::Unicast));
    // An explicit policy discard keeps its preference.
    assert_eq!(choose(route(1, "unreachable", better), route(2, via, "")), (1, Rtd::Unreachable));
    assert_eq!(choose(route(1, via, &format!("{stale} {better}")), route(2, via, "")), (2, Rtd::Unicast));
    // A path which works is better than a new one which does not.
    assert_eq!(choose(route(1, via, stale), route(2, missing, better)), (1, Rtd::Unicast));
    assert_eq!(choose(route(1, missing, ""), route(2, missing, better)), (2, Rtd::Unreachable));
}

/// Prefer another PE while available. If none remain, protect the prefix
/// locally until the path recovers or is withdrawn.
#[test]
fn lost_next_hop_of_a_pe() {
    let mut l = lab();
    let target = "bgp_ext_community.add((rt,1,1));";
    let route = |i: u32| format!("route 7:{i} 10.11.0.0/16 recursive 10.9.{i}.1 mpls 100 {{ {target} }};");
    let config = format!(
        "ipv4 table ti;
         protocol static pe1 {{ ipv4 {{ table ti; }}; route 10.9.1.0/24 via 192.0.2.7 mpls 101; }}
         protocol static pe2 {{ ipv4 {{ table ti; }}; route 10.9.2.0/24 via 192.0.2.8 mpls 102; }}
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
        let last = |r: &String| Some(r.split_once("192.0.2.")?.1[..1].to_string());
        let mut found: Vec<_> = l.routes("t4").iter().filter_map(last).collect();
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
        assert_eq!(l.routes("t4")[0].contains("unreachable"), expected.is_empty(), "{command}");
    }
    l.command("disable pe1");
    l.command("restart l");
    assert!(l.routes("t4")[0].contains("unreachable"));
    l.command("disable remote");
    assert!(l.routes("t4").is_empty());
}
