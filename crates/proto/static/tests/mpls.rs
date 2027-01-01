//! Allocation of MPLS labels for static routes.

use bird_core::prelude::*;
use bird_proto_static::STATIC;
use bird_testkit::Lab;

const TABLES: &str = "mpls table mt; vpn4 table vt;";

fn lab() -> Lab {
    let mut lab = Lab::new(&[&STATIC]);
    lab.iface("eth0", 1, &["10.0.0.1/24"]);
    lab
}
/// Protocol `s` with IPv4 routes, their labels are assigned by the policy.
fn v4(mpls: &str, routes: &str) -> String {
    format!("{TABLES} protocol static s {{ ipv4; mpls {{ table mt; {mpls} }}; {routes} }}")
}
/// Networks with their labels.
fn labels(l: &Lab, table: &str) -> Vec<String> {
    let mut nets: Vec<_> = l.table(table).fib.iter().collect();
    nets.sort_by(|a, b| a.addr.cmp(&b.addr));
    let label = |r: &Rte| r.attrs.eattrs.get_int(EA_MPLS_LABEL, 0);
    nets.iter().map(|n| format!("{} {}", n.addr, label(&n.routes[0]))).collect()
}

#[test]
fn label_per_prefix() {
    let mut l = lab();
    l.configure(&v4("label policy prefix;", "
        route 10.1.0.0/16 via 10.0.0.2;
        route 10.2.0.0/16 via 10.0.0.2;
        route 10.3.0.0/16 via 10.0.0.3 mpls 77;"));
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 1000", "10.2.0.0/16 1001", "10.3.0.0/16 1002"]);
    assert_eq!(
        l.routes("mt"),
        [
            "1000 unicast 10.0.0.2%eth0 [s]",
            "1001 unicast 10.0.0.2%eth0 [s]",
            "1002 unicast 10.0.0.3%eth0 mpls 77 [s]"
        ]
    );
    // The label of a changed route is kept; one of a removed route is free.
    l.configure(&v4("label policy prefix;", "
        route 10.1.0.0/16 via 10.0.0.9;
        route 10.3.0.0/16 via 10.0.0.3 mpls 77;"));
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 1000", "10.3.0.0/16 1002"]);
    assert_eq!(l.routes("mt")[0], "1000 unicast 10.0.0.9%eth0 [s]");
    assert_eq!(l.routes("mt").len(), 2);
    l.command("disable s");
    assert!(l.routes("mt").is_empty());
    l.command("enable s");
    assert_eq!(l.routes("mt").len(), 2);
}

/// Labels of routes which were not announced again in a refresh cycle are free, although
/// the protocol goes on.
#[test]
fn stale_routes_release_labels() {
    let mut l = lab();
    l.configure(&v4("label policy prefix;", "
        route 10.1.0.0/16 via 10.0.0.2;
        route 10.2.0.0/16 via 10.0.0.2;
        route 10.3.0.0/16 via 10.0.0.3;"));
    let ch = l.table("master4").fib.iter().next().unwrap().routes[0].sender(&l.core);
    let t = l.core.channels[ch].table;
    l.core.rt_refresh_begin(t, ch);
    l.core.rt_refresh_end(t, ch);
    l.settle();
    assert!(l.routes("master4").is_empty());
    assert_eq!(l.routes("mt"), [""; 0]);
    let (_, d) = l.core.mpls_domains.iter().next().unwrap();
    assert_eq!(d.ranges().map(|r| r.label_count).sum::<u32>(), 0);
}

#[test]
fn label_per_next_hop() {
    let mut l = lab();
    l.configure(&v4("label policy aggregate;", "
        route 10.1.0.0/16 via 10.0.0.2;
        route 10.2.0.0/16 via 10.0.0.2;
        route 10.3.0.0/16 via 10.0.0.3;"));
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 1000", "10.2.0.0/16 1000", "10.3.0.0/16 1001"]);
    assert_eq!(l.routes("mt"), ["1000 unicast 10.0.0.2%eth0 [s]", "1001 unicast 10.0.0.3%eth0 [s]"]);
}

#[test]
fn static_labels() {
    let mut l = lab();
    l.configure(&v4("label policy prefix;", "
        route 10.1.0.0/16 mpls 20 via 10.0.0.2;
        route 10.2.0.0/16 via 10.0.0.2;
        route 10.3.0.0/16 mpls 20 via 10.0.0.2;"));
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 20", "10.2.0.0/16 1000", "10.3.0.0/16 20"]);
    assert_eq!(l.routes("mt").len(), 2);
    assert!(l.cli("show static").contains("10.1.0.0/16 (label 20)\n"));
    // Another label
    l.configure(&v4("label policy prefix;", "route 10.1.0.0/16 mpls 21 via 10.0.0.2;"));
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 21"]);
    assert_eq!(l.routes("mt"), ["21 unicast 10.0.0.2%eth0 [s]"]);
}

/// `show mpls labels` tells what classes of routes are for.
#[test]
fn meaning_of_labels() {
    let routes = "route 10.1.0.0/16 via 10.0.0.2; route 10.2.0.0/16 via 10.0.0.2 { mpls_class = 5; };
        route 10.3.0.0/16 via 10.0.0.2; route 10.4.0.0/16 mpls 20 via 10.0.0.3 mpls 77;";
    let mut l = lab();
    let head = "2030-Label   Protocol         Meaning\n1030-20      s                static, 1 route\n \
        \tvia 10.0.0.3 on eth0 mpls 77\n";
    let row = |label: u32, text: &str| format!(" {label:<7} s                {text}\n \tvia 10.0.0.2 on eth0\n");
    l.configure(&v4("label policy prefix;", routes));
    let rows = [row(1000, "10.1.0.0/16"), row(1001, "10.2.0.0/16"), row(1002, "10.3.0.0/16")].concat();
    assert_eq!(l.cli("show mpls labels"), format!("{head}{rows}0000 \n"));
    l.configure(&v4("label policy aggregate;", routes));
    let all = l.cli("show mpls labels");
    for text in ["next hop, 2 routes", "next hop, class 5, 1 route"] {
        assert!(all.lines().any(|l| l.ends_with(text)), "{all}");
    }
    assert_eq!(all.lines().count(), 8);
}

#[test]
fn change_of_policy() {
    let routes = "route 10.1.0.0/16 via 10.0.0.2; route 10.2.0.0/16 via 10.0.0.2;";
    let mut l = lab();
    l.configure(&v4("label policy prefix;", routes));
    assert_eq!(l.routes("mt").len(), 2);
    l.configure(&v4("label policy aggregate;", routes));
    assert_eq!(l.state("s"), "up");
    let list = labels(&l, "master4");
    assert_eq!(list[0].split(' ').next_back(), list[1].split(' ').next_back(), "{list:?}");
    assert_eq!(l.routes("mt").len(), 1);
    l.configure(&v4("label policy static;", routes));
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 0", "10.2.0.0/16 0"]);
    assert!(l.routes("mt").is_empty());
}

/// There may be one for each route from a neighbor.
#[test]
fn warnings_are_limited() {
    let routes: String = (0..100).map(|i| format!("route 10.1.{i}.0/24 via 10.0.0.2;")).collect();
    let mut l = lab();
    let range = "mpls domain md { label range r1 { start 500; length 2; }; };";
    l.configure(&format!("{range} {}", v4("domain md; label range r1; label policy prefix;", &routes)));
    assert_eq!(l.channel("s").stats.imp_updates_invalid, 98);
    let count = l.log().iter().filter(|m| m.contains("Label allocation")).count();
    assert!((1..10).contains(&count), "{count} messages");
}

#[test]
fn ranges() {
    let cf = |range: &str| {
        format!("mpls domain md {{ label range r1 {{ {range} }}; }}; {}", v4("domain md; label range r1; label policy prefix;", "
            route 10.1.0.0/16 via 10.0.0.2;
            route 10.2.0.0/16 via 10.0.0.2;
            route 10.3.0.0/16 via 10.0.0.2;"))
    };
    let mut l = lab();
    l.configure(&cf("start 500; length 2;"));
    // No label for the third one
    assert_eq!(l.routes("mt").len(), 2);
    assert!(l.log().contains(&"Label allocation in range r1 failed for 10.3.0.0/16 from s".into()));
    assert_eq!(l.channel("s").stats.imp_updates_invalid, 1);
    assert_eq!(
        l.cli("show mpls ranges"),
        "1026-MPLS domain md:\n \
         Range         Start  Length     End  Labels    Last\n \
         static           16     984    1000       0     501\n \
         dynamic        1000    9000   10000       0       0\n \
         r1              500       2     502       2     501\n\
         0000 \n"
    );
    l.configure(&cf("start 500; length 100;"));
    // It is tried again.
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 500", "10.2.0.0/16 501", "10.3.0.0/16 502"]);
    l.configure(&cf("start 700; length 100;"));
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 700", "10.2.0.0/16 701", "10.3.0.0/16 702"]);
    assert_eq!(l.routes("mt").len(), 3);
}

#[test]
fn reserved_labels() {
    let mut l = lab();
    let routes = "route 10.0.0.0/16 mpls 5 via 10.0.0.2;
        route 10.1.0.0/16 mpls 3 via 10.0.0.2;";
    l.configure(&v4("", routes));
    // Implicit null is allowed, but it is not a label of this router.
    assert_eq!(labels(&l, "master4"), ["10.0.0.0/16 0", "10.1.0.0/16 3"]);
    assert!(l.routes("mt").is_empty());
    assert!(l.log().iter().any(|m| m.contains("Ignoring reserved label 5")));
}

#[test]
fn static_label_conflicts() {
    let mut l = lab();
    let first = "route 10.1.0.0/16 mpls 20 via 10.0.0.2;";
    for other in ["via 10.0.0.3", "via 10.0.0.2 mpls 81", "blackhole"] {
        let routes = format!("{first} route 10.2.0.0/16 mpls 20 {other};");
        assert!(l.config_error(&v4("", &routes)).contains("label 20"));
    }
    let config = format!("{} protocol static other {{ ipv4; mpls {{ table mt; }}; {first} }}", v4("", first));
    assert!(l.config_error(&config).contains("label 20"));
    let direct = format!("{} protocol static other {{ mpls; route mpls 20 via 10.0.0.2; }}", v4("", first));
    assert!(l.config_error(&direct).contains("label 20"));
    let domains = direct.replace(
        "protocol static other { mpls;",
        "mpls domain other_d; protocol static other { mpls { domain other_d; };",
    );
    assert!(l.config_error(&domains).contains("label 20"));
    l.configure(&v4(
        "",
        "route 10.1.0.0/16 mpls 20 via 10.0.0.2 via 10.0.0.3;
        route 10.2.0.0/16 mpls 20 via 10.0.0.3 via 10.0.0.2;",
    ));
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 20", "10.2.0.0/16 20"]);
}

/// An import policy can change one member even when both configured next hops
/// agree. Whichever member changes, traffic for the other must keep its next hop.
#[test]
fn shared_label_diverges() {
    let config = |index: u8, label: u32| {
        let routes = format!(
            "route 10.{index}.0.0/16 mpls {label} via 10.0.0.2;
            route 10.{}.0.0/16 mpls 20 via 10.0.0.2;",
            3 - index
        );
        let filter = "ipv4 { import filter { if net = 10.1.0.0/16 then gw = 10.0.0.3; accept; }; };";
        v4("", &routes).replace("ipv4;", filter)
    };
    for order in [1, 2] {
        let mut l = lab();
        let split = config(order, 20);
        l.configure(&split.replace("10.0.0.3", "10.0.0.2"));
        assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 20", "10.2.0.0/16 20"]);
        l.configure(&split);
        assert_eq!(labels(&l, "master4"), ["10.2.0.0/16 20"]);
        assert_eq!(l.routes("mt"), ["20 unicast 10.0.0.2%eth0 [s]"]);
        assert!(l.log().iter().any(|m| m.contains("label 20")));
        l.configure(&config(1, 21));
        assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 21", "10.2.0.0/16 20"]);
        assert_eq!(l.routes("mt"), ["20 unicast 10.0.0.2%eth0 [s]", "21 unicast 10.0.0.3%eth0 [s]"]);
    }
}

/// Both members change together. The first one cannot overwrite the second
/// one's next hop, but must be retried when the second one has caught up.
#[test]
fn shared_label_moves() {
    let mut l = lab();
    let both = "route 10.1.0.0/16 mpls 20 via 10.0.0.2;
        route 10.2.0.0/16 mpls 20 via 10.0.0.2;";
    l.configure(&v4("", both));
    l.configure(&v4("", &both.replace("10.0.0.2", "10.0.0.3")));
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 20", "10.2.0.0/16 20"]);
    assert_eq!(l.routes("mt"), ["20 unicast 10.0.0.3%eth0 [s]"]);
}

/// A direct MPLS route and an IP route with a generated label use a
/// single incoming label space, independently of protocol order.
#[test]
fn direct_labels_and_dynamic_pool() {
    let pool = "mpls domain d { label range dynamic { start 1000; length 1; }; };";
    let direct = "protocol static direct1 { mpls { table mt; }; route mpls 1000 via 10.0.0.9; }";
    let dynamic = "protocol static s { ipv4; mpls { table mt; }; route 10.1.0.0/16 via 10.0.0.2; }";
    for (a, b) in [(direct, dynamic), (dynamic, direct)] {
        let mut l = lab();
        l.configure(&format!("{pool} {TABLES} {a} {b}"));
        assert!(l.routes("master4").is_empty());
        assert_eq!(l.routes("mt"), ["1000 unicast 10.0.0.9%eth0 [direct1]"]);
        l.command("disable direct1");
        assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 1000"]);
        // Late activation cannot take a live binding away.
        l.command("enable direct1");
        assert_eq!(l.routes("mt"), ["1000 unicast 10.0.0.2%eth0 [s]"]);
        l.command("disable s");
        assert_eq!(l.routes("mt"), ["1000 unicast 10.0.0.9%eth0 [direct1]"]);
    }
    // An unusable next hop still reserves its label until it is removed.
    let mut l = lab();
    l.configure(&format!("{TABLES} {} {dynamic}", direct.replace("10.0.0.9", "10.9.0.9")));
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 1001"]);
    let dynamic = dynamic.replace("10.1.0.0/16", "10.2.0.0/16");
    l.configure(&format!("{TABLES} protocol static direct1 {{ mpls {{ table mt; }}; }} {dynamic}"));
    assert_eq!(labels(&l, "master4"), ["10.2.0.0/16 1000"]);
}

#[test]
fn overlapping_domains_retry_when_free() {
    for (shutdown, label) in [(true, ""), (false, "mpls 20")] {
        let mut l = lab();
        l.iface("eth1", 2, &["10.0.1.1/24"]);
        l.configure(&format!(
            "{TABLES}
             mpls domain da {{ label range dynamic {{ start 20; length 1; }}; }};
             mpls domain db {{ label range dynamic {{ start 20; length 1; }}; }};
             protocol static a {{ ipv4; mpls {{ table mt; domain da; }}; route 10.1.0.0/16 via 10.0.1.2; }}
             protocol static b {{ disabled; ipv4; mpls {{ table mt; domain db; }};
                 route 10.2.0.0/16 {label} via 10.0.0.3;
             }}"
        ));
        l.command("enable b");
        assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 20"]);
        if shutdown {
            l.command("disable a");
        } else {
            l.iface_delete("eth1");
        }
        assert_eq!(labels(&l, "master4"), ["10.2.0.0/16 20"]);
        assert_eq!(l.routes("mt"), ["20 unicast 10.0.0.3%eth0 [b]"]);
    }
}

#[test]
fn direct_alternatives() {
    for policy in ["import all;", "import filter { accept; };"] {
        let mut l = lab();
        l.iface("eth1", 2, &["10.0.1.1/24"]);
        l.configure(&format!(
            "{TABLES} protocol static s {{ mpls {{ {policy} }};
                route mpls 1000 via 10.0.0.8;
                route mpls 1000 via 10.0.1.9;
            }}"
        ));
        let routes = l.routes("mt");
        assert_eq!(routes.len(), 2);
        l.iface_delete(if routes[0].contains("%eth0") { "eth0" } else { "eth1" });
        assert_eq!(l.routes("mt"), &routes[1..]);
    }
}

/// Local withdrawal does not indicate whether peers have stopped using a label.
#[test]
fn retired_label() {
    let mut l = lab();
    let original = v4("", "route 10.1.0.0/16 mpls 20 via 10.0.0.2;");
    l.configure(&original);
    l.run(|core| core.mpls_label_advertised(20));
    l.configure(&v4("", ""));
    l.configure(&v4("", "route 10.2.0.0/16 mpls 20 via 10.0.0.3;"));
    assert!(l.routes("mt").is_empty());
    assert!(l.routes("master4").is_empty());
    // An ordinary address update preserves the device.
    l.iface("eth0", 1, &["10.0.0.1/24", "10.9.0.1/24"]);
    l.configure(&original);
    assert_eq!(l.routes("mt"), ["20 unicast 10.0.0.2%eth0 [s]"]);
    // A replacement device can have both the same name and kernel index.
    // It does not prove that the retired forwarding action is unchanged.
    l.configure(&v4("", ""));
    l.iface_delete("eth0");
    l.settle();
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    l.configure(&original);
    assert!(l.routes("mt").is_empty());
}

#[test]
fn retired_dynamic_label() {
    let mut l = lab();
    let config = |route: &str| {
        let domain = "mpls domain d { label range pool { start 500; length 1; }; };";
        format!("{domain} {}", v4("label range pool;", route))
    };
    let first = config("route 10.1.0.0/16 via 10.0.0.2;");
    l.configure(&first);
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 500"]);
    l.run(|core| core.mpls_label_advertised(500));
    l.configure(&config(""));
    l.configure(&config("route 10.2.0.0/16 via 10.0.0.3;"));
    assert!(l.routes("mt").is_empty());
    l.configure(&first);
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 500"]);
}

#[test]
fn another_range_or_domain() {
    let cf = |mpls: &str| {
        format!(
            "mpls domain da {{ label range ra {{ start 100; length 10; }}; label range rb {{ start 200; length 10; }}; }};
            mpls domain db {{ label range rc {{ start 300; length 10; }}; }};
            {}",
            v4(mpls, "route 10.1.0.0/16 via 10.0.0.2; route 10.2.0.0/16 mpls 20 via 10.0.0.3;")
        )
    };
    let mut l = lab();
    l.configure(&cf("domain da; label range ra;"));
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 100", "10.2.0.0/16 20"]);
    let id = l.proto("s").id;
    l.configure(&cf("domain da; label range rb;"));
    assert_eq!(l.proto("s").id, id);
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 200", "10.2.0.0/16 20"]);
    assert_eq!(l.routes("mt").len(), 2);
    // A label of the old range is free.
    let ranges = l.cli("show mpls ranges da");
    let unused = ranges.lines().find(|l| l.starts_with(" ra ")).unwrap().split_whitespace().nth(4);
    assert_eq!(unused, Some("0"), "{ranges}");
    // Another domain needs a restart.
    l.configure(&cf("domain db; label range rc;"));
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 300", "10.2.0.0/16 20"]);
    // A domain can be removed when nobody uses it.
    l.configure(&v4("", "route 10.1.0.0/16 via 10.0.0.2;"));
    assert_eq!(labels(&l, "master4"), ["10.1.0.0/16 1000"]);
    assert_eq!(l.core.mpls_domains.iter().count(), 1);
}

#[test]
fn errors() {
    let mut l = lab();
    let mut err = |text: &str| l.config_error(&format!("{TABLES} {text} protocol static s {{ ipv4; }}"));
    for (text, msg) in [
        ("label range a { start 100; };", "MPLS label range start and length must be specified"),
        ("label range a { start 1048576; length 10; };", "MPLS label range start must be less than 2^20"),
        ("label range a { start 9; length 1048576; };", "MPLS label range length must be less than 2^20"),
        ("label range a { start 9; length 0; };", "MPLS label range length must be nonzero"),
        ("label range a { start 1048570; length 10; };", "MPLS label range end must be less than 2^20"),
    ] {
        assert_eq!(err(&format!("mpls domain d {{ {text} }};")), msg);
    }
}

/// Every labelled route has an MPLS route with the same next hops and no label is
/// lost, whatever the history was.
#[test]
fn labels_match_routes() {
    let mut state = 1u64;
    let mut below = move |n: u64| {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (state >> 33) % n
    };
    let mut l = lab();
    let mut total = 0;
    for round in 0..400 {
        let policy = ["prefix", "aggregate", "static"][below(3) as usize];
        let range = ["ra", "rb"][below(2) as usize];
        let len = [5, 300][below(2) as usize];
        let mut routes = String::new();
        for net in 0..12 {
            // Networks with the same static label have the same next hop.
            let hop = below(3);
            routes += &match below(4) {
                0 => String::new(),
                1 => format!("route 10.{net}.0.0/16 mpls {} via 10.0.0.{};", 20 + hop, 2 + hop),
                2 => format!("route 10.{net}.0.0/16 via 10.0.0.{} mpls {};", 2 + hop, 50 + below(2)),
                _ => format!("route 10.{net}.0.0/16 via 10.0.0.{};", 2 + hop),
            };
        }
        let cf = format!(
            "mpls domain d {{ label range ra {{ start 100; length {len}; }}; label range rb {{ start 500; length 100; }}; }}; {}",
            v4(&format!("domain d; label range {range}; label policy {policy};"), &routes)
        );
        l.commit(&cf, bird_core::conf::Reconfig::Hard);
        match below(6) {
            0 => drop(l.cli("restart s")),
            1 => drop(l.cli("reload s")),
            2 => l.iface_delete("eth0"),
            _ => {}
        }
        if below(4) > 0 {
            continue;
        }
        l.settle();
        l.iface("eth0", 1, &["10.0.0.1/24"]);

        let hops = |r: &Rte| r.attrs.nh.iter().map(|h| (h.gw, h.labels.to_vec())).collect::<Vec<_>>();
        let mut used = std::collections::BTreeSet::new();
        for n in l.table("master4").fib.iter() {
            let label = n.routes[0].attrs.eattrs.get_int(EA_MPLS_LABEL, 0);
            if label != 0 {
                let m = l.table("mt").fib.find(&NetAddr::Mpls { label });
                let m = m.unwrap_or_else(|| panic!("round {round}: no route for label {label}\n{cf}"));
                assert_eq!(hops(&n.routes[0]), hops(&m.routes[0]), "round {round}: {} {label}\n{cf}", n.addr);
                used.insert(label);
            }
        }
        assert_eq!(l.table("mt").fib.len(), used.len(), "round {round}\n{cf}");
        let (_, d) = l.core.mpls_domains.iter().next().unwrap();
        let counts: u32 = d.ranges().map(|r| r.label_count).sum();
        assert_eq!(counts as usize, used.len(), "round {round}\n{cf}");
        total += used.len();
    }
    assert!(total > 200, "{total}");
    l.command("disable s");
    let (_, d) = l.core.mpls_domains.iter().next().unwrap();
    assert_eq!(d.ranges().map(|r| r.label_count).sum::<u32>(), 0);
}

/// Repair, policy and service together may need more than the eight labels of BIRD 2.20.
#[test]
fn deep_label_stack() {
    let stack: Vec<String> = (101..=116).map(|l: u32| l.to_string()).collect();
    let conf = |stack: &str| format!("protocol static s {{ ipv4; route 10.1.0.0/16 via 10.0.0.2 mpls {stack}; }}");
    let mut l = lab();
    l.configure(&conf(&stack.join("/")));
    assert_eq!(l.routes("master4"), [format!("10.1.0.0/16 unicast 10.0.0.2%eth0 mpls {} [s]", stack.join("/"))]);
    let error = l.config_error(&conf(&format!("{}/117", stack.join("/"))));
    assert!(error.contains("Too many labels in stack"), "{error}");
}
