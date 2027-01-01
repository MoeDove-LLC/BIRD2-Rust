//! Protocol `pipe` in a running daemon.

use bird_core::prelude::*;
use bird_proto_pipe::PIPE;
use bird_proto_static::STATIC;
use bird_testkit::Lab;

const STATICS: &str = "ipv4 table t1; ipv4 table t2; ipv4 table t3;
    protocol static s1 { ipv4 { table t1; }; route 10.1.0.0/16 blackhole; route 10.2.0.0/16 unreachable; }
    protocol static s2 { ipv4 { table t2; }; route 10.3.0.0/16 blackhole; }";

fn lab(text: &str) -> Lab {
    let mut lab = Lab::new(&[&PIPE, &STATIC]);
    lab.configure(&format!("{STATICS} {text}"));
    lab
}
fn configure(l: &mut Lab, text: &str) {
    l.configure(&format!("{STATICS} {text}"));
}

#[test]
fn policy_recovery_uses_the_opposite_input_in_each_direction() {
    let mut l = lab(r#"protocol pipe p {
        table t1; peer table t2;
        import filter { ifname = "exit0"; accept; };
        export filter { gw = 192.0.2.2; accept; };
    }"#);
    let a = "10.1.0.0/16 blackhole [s1]";
    let b = "10.2.0.0/16 unreachable [s1]";
    let c = "10.3.0.0/16 blackhole [s2]";
    assert_eq!(l.routes("t1"), [a, b]);
    assert_eq!(l.routes("t2"), [c]);
    for index in [1, 2] {
        l.iface("exit0", index, &["192.0.2.1/24"]);
        assert_eq!(l.routes("t1"), [a, b, "10.3.0.0/16 unicast %exit0 [s2]"]);
        assert_eq!(
            l.routes("t2"),
            ["10.1.0.0/16 unicast 192.0.2.2%exit0 [s1]", "10.2.0.0/16 unicast 192.0.2.2%exit0 [s1]", c,]
        );
        l.iface_delete("exit0");
        // Re-evaluation now fails although these routes were previously exported.
        l.command("reload out p");
        assert_eq!(l.routes("t1"), [a, b]);
        assert_eq!(l.routes("t2"), [c]);
    }
}

#[test]
fn policy_recovery_runs_the_current_filter_only_for_waiting_paths() {
    use bird_core::conf::Reconfig;

    let config = |extra, gw, other| {
        format!(
            "ipv4 table t;
        protocol static s {{ ipv4; route 192.0.2.0/24 blackhole; route 10.1.0.0/16 blackhole; {extra} }}
        protocol pipe p {{ table master4; peer table t; import none;
            export filter {{ if net.len = 16 then {{ gw = {gw}; accept; }} {other}; }};
        }}"
        )
    };
    let mut l = Lab::new(&[&PIPE, &STATIC]);
    let control = "192.0.2.0/24 blackhole [s]";
    l.configure(&config("route 10.2.0.0/16 blackhole;", "192.0.2.2", "accept"));
    assert_eq!(l.routes("t"), [control]);
    l.configure(&config("", "192.0.2.2", "accept"));
    // A broad refeed would also rewrite the control route. Inspecting it
    // while its new gateway is missing must not subscribe it to recovery.
    l.commit(&config("", "192.0.2.3", "gw = 192.0.2.4; accept"), Reconfig::Soft);
    l.settle();
    let shown = l.cli("show route table master4 noexport p");
    assert!(shown.contains("192.0.2.0/24"), "{shown}");
    l.iface("exit0", 1, &["192.0.2.1/24"]);
    assert_eq!(l.routes("t"), ["10.1.0.0/16 unicast 192.0.2.3%exit0 [s]", control]);
    l.command("reload out p");
    assert_eq!(
        l.routes("t"),
        ["10.1.0.0/16 unicast 192.0.2.3%exit0 [s]", "192.0.2.0/24 unicast 192.0.2.4%exit0 [s]",]
    );
}

#[test]
fn policy_recovery_of_a_backup_keeps_the_existing_quota_occupant() {
    let expected = ["10.1.0.0/16 unreachable [s2]", "10.1.0.0/16 unicast 192.0.2.2%exit0 [s1]"];
    for limit in [1, 2] {
        let mut l = Lab::new(&[&PIPE, &STATIC]);
        l.configure(&format!(
            "ipv4 table t;
            protocol static s1 {{ ipv4 {{ preference 150; }}; route 10.1.0.0/16 blackhole; }}
            protocol static s2 {{ ipv4 {{ preference 200; }}; route 10.1.0.0/16 unreachable; }}
            protocol pipe p {{ table master4; peer table t; import none;
                export limit {limit} action block;
                export filter {{ if preference = 150 then gw = 192.0.2.2; accept; }};
            }}"
        ));
        assert_eq!(l.routes("t"), expected[..1]);
        l.iface("exit0", 1, &["192.0.2.1/24"]);
        assert_eq!(l.routes("t"), expected[..limit]);
    }
}

#[test]
fn policy_recovery_rechecks_the_new_egress_before_forwarding() {
    let mut l = Lab::new(&[&PIPE, &STATIC]);
    l.iface("exit0", 1, &["192.0.2.1/24"]);
    l.configure(
        r#"ipv4 table t;
        protocol static s { ipv4; route 10.1.0.0/16 blackhole; }
        protocol pipe p { table master4; peer table t; import none;
            export filter { gw = 192.0.2.2; if ifname = "exit0" then accept; reject; };
        }"#,
    );
    assert_eq!(l.routes("t"), ["10.1.0.0/16 unicast 192.0.2.2%exit0 [s]"]);
    l.iface_delete("exit0");
    l.iface("exit1", 2, &["192.0.2.1/24"]);
    assert!(l.routes("t").is_empty(), "{:?}", l.routes("t"));
}

#[test]
fn policy_rechecks_replacement_with_the_same_name() {
    let mut l = Lab::new(&[&PIPE, &STATIC]);
    l.iface("exit0", 4, &["192.0.2.1/24"]);
    l.configure(
        "ipv4 table t;
         protocol static s { ipv4;
             route 10.1.0.0/16 blackhole { gw = 192.0.2.9; if ifindex != 4 then reject; };
             route 10.2.0.0/16 blackhole;
         }
         protocol pipe p { table master4; peer table t; import none;
             export filter {
                 if net != 10.2.0.0/16 then reject;
                 gw = 192.0.2.9;
                 if ifindex = 4 then accept;
                 reject;
             };
         }",
    );
    let direct = "10.2.0.0/16 blackhole [s]";
    assert_eq!(l.routes("master4"), ["10.1.0.0/16 unicast 192.0.2.9%exit0 [s]", direct]);
    assert_eq!(l.routes("t"), ["10.2.0.0/16 unicast 192.0.2.9%exit0 [s]"]);
    l.iface("exit0", 5, &["192.0.2.1/24"]);
    assert_eq!(l.routes("master4"), [direct]);
    assert!(l.routes("t").is_empty());
}

#[test]
fn inherited_next_hop_changes_only_with_the_source() {
    let mut l = Lab::new(&[&PIPE, &STATIC]);
    l.iface("good", 4, &["192.0.2.1/24"]);
    let config = r#"ipv4 table a; ipv4 table b; ipv4 table c;
        protocol static s { ipv4 { table a; import filter {
            gw = 192.0.2.9;
            if ifname = "bad" then reject;
            accept;
        }; }; route 10.1.0.0/16 blackhole; }
        protocol pipe copy1 { table a; peer table b; import none; export all; }
        protocol pipe probe { table b; peer table c; import none; export where ifname = "bad"; }"#;
    l.configure(config);
    assert_eq!(l.routes("b"), ["10.1.0.0/16 unicast 192.0.2.9%good [s]"]);
    l.iface("bad", 5, &["192.0.2.2/28"]);
    assert!(l.routes("b").is_empty());
    // A transient export followed by immediate withdrawal is a leak too.
    assert_eq!(l.channel("probe").stats.exp_updates_accepted, 0);
    l.configure(&config.replace("then reject", "then accept"));
    assert_eq!(l.routes("c"), ["10.1.0.0/16 unicast 192.0.2.9%bad [s]"]);
}

#[test]
fn both_directions() {
    let mut l = lab("protocol pipe p { table t1; peer table t2; import all; export all; }");
    assert_eq!(l.state("p"), "up");
    let all = ["10.1.0.0/16 blackhole [s1]", "10.2.0.0/16 unreachable [s1]", "10.3.0.0/16 blackhole [s2]"];
    assert_eq!(l.routes("t1"), all);
    assert_eq!(l.routes("t2"), all);

    // Everything passes by default.
    configure(&mut l, "protocol pipe p { table t1; peer table t2; import none; }");
    assert_eq!(l.routes("t1"), all[..2]);
    assert_eq!(l.routes("t2"), all);
    // Filters on both sides
    configure(&mut l, "protocol pipe p { table t1; peer table t2; import none; export where net = 10.1.0.0/16; }");
    assert_eq!(l.routes("t1"), all[..2]);
    assert_eq!(l.routes("t2"), [all[0], all[2]]);

    l.command("disable p");
    assert_eq!(l.routes("t2"), all[2..]);
    l.command("enable p");
    assert_eq!(l.routes("t2"), [all[0], all[2]]);
}

#[test]
fn changes_are_passed_on() {
    let mut l = lab("protocol pipe p { table t1; peer table t2; export all; }");
    l.command("disable s1");
    assert_eq!(l.routes("t2"), ["10.3.0.0/16 blackhole [s2]"]);
    l.command("enable s1");
    assert_eq!(l.routes("t2").len(), 3);
    // Attributes set by the filter do not reach the source table.
    configure(&mut l, "protocol pipe p { table t1; peer table t2; export filter { preference = 33; accept; }; }");
    assert!(l.cli("show route table t2 10.1.0.0/16").contains("(33)"));
    assert!(l.cli("show route table t1 10.1.0.0/16").contains("(200)"));
}

#[test]
fn chain_and_cycle() {
    let chain = "protocol pipe p1 { table t1; peer table t2; import none; export all; }
        protocol pipe p2 { table t2; peer table t3; import none; export all; }";
    let mut l = lab(chain);
    assert_eq!(l.routes("t3").len(), 3);
    assert_eq!(l.routes("t1").len(), 2);
    l.log();
    // Routes do not run around forever.
    configure(&mut l, &format!("{chain} protocol pipe p3 {{ table t3; peer table t1; import none; export all; }}"));
    let all = ["10.1.0.0/16 blackhole [s1]", "10.2.0.0/16 unreachable [s1]", "10.3.0.0/16 blackhole [s2]"];
    for t in ["t1", "t2", "t3"] {
        assert_eq!(l.routes(t), all, "{t}");
    }
    let log = l.log();
    assert!(log.iter().any(|m| m.starts_with("Pipe collision detected")), "{log:#?}");
    // Withdrawals go through too.
    l.command("disable s1");
    for t in ["t1", "t2", "t3"] {
        assert_eq!(l.routes(t), all[2..], "{t}");
    }
    l.command("enable s1");
    l.command("restart p2");
    for t in ["t1", "t2", "t3"] {
        assert_eq!(l.routes(t), all, "{t}");
    }
}

#[test]
fn parallel_pipes() {
    let mut l = lab("protocol pipe p1 { table t1; peer table t2; import none; export all; }
        protocol pipe p2 { table t1; peer table t2; import none; export all; }");
    // One route from each of them, but of the same source.
    let log = l.log();
    assert!(log.iter().any(|m| m.starts_with("Pipe collision detected")), "{log:#?}");
    assert_eq!(l.routes("t2").len(), 3);
    // The other one replaces it.
    l.command("disable p1");
    assert_eq!(l.routes("t2").len(), 3);
    l.command("enable p1");
    l.command("disable p2");
    assert_eq!(l.routes("t2").len(), 3);
    l.command("disable s1");
    assert_eq!(l.routes("t2").len(), 1);
}

#[test]
fn replaced_pipe() {
    let mut l = lab("protocol pipe old { table t1; peer table t2; }");
    configure(&mut l, "protocol pipe new { table t1; peer table t2; }");
    // Routes of the old pipe were still there when the new one started.
    assert_eq!((l.routes("t1").len(), l.routes("t2").len()), (3, 3));
}

/// Another table needs a restart, and the log tells which channel is the reason.
#[test]
fn changed_table() {
    let mut l = lab("protocol pipe p { table t1; peer table t2; }");
    for (tables, channel) in [("table t1; peer table t3", "sec"), ("table t2; peer table t3", "pri")] {
        l.log();
        configure(&mut l, &format!("protocol pipe p {{ {tables}; }}"));
        l.settle();
        let log = l.log();
        assert!(log.contains(&format!("Cannot reconfigure channel p.{channel}")), "{log:?}");
        assert!(log.contains(&"Restarting protocol p".to_string()), "{log:?}");
        assert_eq!(l.state("p"), "up");
    }
}

#[test]
fn reload() {
    let mut l = lab("protocol pipe p { table t1; peer table t2; export all; }");
    let stats = |l: &Lab| -> Vec<u32> {
        let p = l.proto("p");
        p.channels.iter().map(|c| l.core.channels[*c].stats.imp_updates_received).collect()
    };
    assert_eq!(stats(&l), [1, 2]);
    // Both directions, since import of one table is export of the other.
    l.command("reload in p");
    assert_eq!(stats(&l), [2, 4]);
    l.command("reload out p");
    assert_eq!(stats(&l), [3, 6]);
    l.command("reload p");
    assert_eq!(stats(&l), [4, 8]);
    // Changed filters, too
    configure(&mut l, "protocol pipe p { table t1; peer table t2; export where net = 10.2.0.0/16; }");
    assert_eq!(l.routes("t2").len(), 2);
    assert_eq!(l.state("p"), "up");
}

#[test]
fn reload_when_an_empty_list_becomes_defined() {
    for (ty, empty, clear) in [
        ("clist", "-empty-", ".add((1,1)).delete((1,1))"),
        ("eclist", "--empty--", ".add((rt,1,1)).delete((rt,1,1))"),
        ("lclist", "---empty---", ".add((1,2,3)).delete((1,2,3))"),
        ("bgppath", "+empty+", ".prepend(1).delete(1)"),
    ] {
        let mut l = Lab::new(&[&PIPE, &STATIC]);
        // The pipe exports the fixed route of s2, independently of the import by s.
        for suffix in ["", clear, ""] {
            let text = format!(
                "function maker() -> {ty} {{ return {empty}{suffix}; }}
                 function known() -> bool {{ return defined(maker()); }}
                 filter named {{ if known() then accept; reject; }}
                 protocol static s {{ ipv4 {{ import filter named; }}; route 10.0.0.0/16 blackhole; }}
                 protocol pipe p {{ table t2; peer table t3; import none; export where known(); }}"
            );
            configure(&mut l, &text);
            assert_eq!(l.cli(&format!("eval maker() = {empty}")), "0023 TRUE\n");
            let n = usize::from(!suffix.is_empty());
            assert_eq!(l.routes("master4"), ["10.0.0.0/16 blackhole [s]"][..n], "{ty}");
            assert_eq!(l.routes("t3"), ["10.3.0.0/16 blackhole [s2]"][..n], "{ty}");
            let updates = |l: &Lab| {
                (l.channel("s").stats.imp_updates_received, l.channel("p").stats.exp_updates_received)
            };
            let before = updates(&l);
            configure(&mut l, &text);
            assert_eq!(updates(&l), before, "{ty}");
        }
    }
}

#[test]
fn limits() {
    use bird_core::conf::Reconfig;

    let directions = [("t1", "t2", "export", "import"), ("t2", "t1", "import", "export")];
    for (from, to, direction, reverse) in directions {
        let pipe = |limit: &str, back: &str| {
            format!(
                "protocol pipe p {{ table {from}; peer table {to}; {direction} all; {reverse} {back};
                    {direction} limit {limit}; }}"
            )
        };
        let blocked = "1 action block";
        let expected =
            ["10.1.0.0/16 blackhole [s1]", "10.2.0.0/16 unreachable [s1]", "10.3.0.0/16 blackhole [s2]"];
        for limit in ["1 action warn", "off", "2 action block"] {
            let mut l = lab(&pipe(blocked, "all"));
            assert_eq!(l.routes("t1"), expected);
            assert_eq!(l.routes("t2").len(), 2);
            assert!(l.cli("show protocols all p").contains("1 [HIT]"));
            // A replay in the other direction would now withdraw the route of s2.
            l.commit(&format!("{STATICS} {}", pipe(blocked, "none")), Reconfig::Soft);
            l.settle();
            configure(&mut l, &pipe(limit, "none"));
            assert_eq!(l.routes("t2"), expected, "{direction} {limit}");
            assert_eq!(l.routes("t1"), expected);
            l.command("reload p");
            assert_eq!(l.routes("t1"), expected[..2]);
        }

        let mut l = lab(&pipe(blocked, "all"));
        let limited = l.routes("t2");
        let text = pipe("off", "all");
        l.commit(&format!("{STATICS} {text}"), Reconfig::Soft);
        l.settle();
        assert_eq!(l.routes("t2"), limited);
        configure(&mut l, &text);
        assert_eq!(l.routes("t2"), limited);
        l.command("reload p");
        assert_eq!(l.routes("t2"), expected);
    }
}

/// Large tables are walked quicker in the order of insertion, but limits accept the first
/// routes in the order of the original.
#[test]
fn order_with_limits() {
    let routes: String = (0..5000).map(|i| format!("route 10.{}.{}.0/24 blackhole;", i >> 8, i & 255)).collect();
    let first = |l: &mut Lab, table: &str| -> Vec<String> {
        let text = l.cli(&format!("show route table {table}"));
        let nets = text.lines().filter(|l| l.contains("blackhole"));
        nets.take(3).map(|l| l.split_whitespace().next().unwrap().to_string()).collect()
    };
    let pipe = |limits: [&str; 2]| {
        format!(
            "ipv4 table t1; ipv4 table t2; ipv4 table t3;
            protocol static s {{ ipv4 {{ table t1; }}; {routes} }}
            protocol pipe p1 {{ disabled; table t1; peer table t2; import none; export all; {} }}
            protocol pipe p2 {{ table t2; peer table t3; import none; export all; {} }}",
            limits[0], limits[1]
        )
    };
    let limit = "export limit 3 action block;";
    // The limit of the pipe itself, and that of another one behind it
    for (limits, table) in [([limit, ""], "t2"), (["", limit], "t3")] {
        let mut l = Lab::new(&[&PIPE, &STATIC]);
        l.configure(&pipe(limits));
        l.command("enable p1");
        assert_eq!(l.routes(table).len(), 3);
        assert_eq!(first(&mut l, table), first(&mut l, "t1"));
    }
    // Nothing depends on the order without them.
    let mut l = Lab::new(&[&PIPE, &STATIC]);
    l.configure(&pipe(["", ""]));
    l.command("enable p1");
    assert_eq!(l.routes("t3"), l.routes("t1"));
    l.command("disable s");
    assert_eq!(l.routes("t3").len(), 0);
}

#[test]
fn output() {
    let mut l = lab("protocol pipe p { table t1; peer table t2; export where net = 10.1.0.0/16; }");
    let text = l.cli("show protocols all p");
    let rest: Vec<_> = text.lines().skip(2).collect();
    // The same as from the daemon in C, including counters.
    assert_eq!(
        rest,
        [
            "1006-  Channel main",
            "     Table:          t1",
            "     Peer table:     t2",
            "     Import state:   up",
            "     Export state:   up",
            "     Import filter:  ACCEPT",
            "     Export filter:  (unnamed)",
            "   Routes:         1 imported, 1 exported",
            "   Route change stats:     received   rejected   filtered    ignored   accepted",
            "     Import updates:              3          2          0          0          1",
            "     Import withdraws:            0          0        ---          0          0",
            "     Export updates:              3          1          1          0          1",
            "     Export withdraws:            0          0        ---          0          0",
            " ",
            "0000 "
        ],
        "{text}"
    );
    assert!(text.contains("p          Pipe       ---        up "), "{text}");
    assert!(text.lines().nth(1).unwrap().ends_with("t1 <=> t2"), "{text}");
}

#[test]
fn errors() {
    let mut l = Lab::new(&[&PIPE]);
    let mut err = |body: &str| {
        l.config_error(&format!("ipv4 table t1; ipv4 table t2; ipv6 table t6; protocol pipe p {{ {body} }}"))
    };
    assert_eq!(err("peer table t1;"), "Primary routing table not specified");
    assert_eq!(err("table t1;"), "Secondary routing table not specified");
    assert_eq!(err("table t1; peer table t1;"), "Primary table and peer table must be different");
    assert_eq!(err("table t1; peer table t6;"), "Primary table and peer table must have the same type");
    assert_eq!(
        err("table t1; peer table t2; receive limit 5;"),
        "Pipe protocol does not support receive limits"
    );
    assert_eq!(
        err("table t1; peer table t2; import keep filtered;"),
        "Pipe protocol prohibits keeping filtered routes"
    );
}

/// RFC 4271 9.1.2.1: a route which gets to the IGP table is not a way to its own next hop.
#[test]
fn recursive_routes() {
    let text = "ipv4 table first; ipv4 table middle; ipv4 table last;
        protocol static igp1 { ipv4 { table last; }; route 10.9.0.0/24 via 192.168.0.2; route 0.0.0.0/0 via 192.168.0.3; }
        protocol static igp2 { ipv4 { table last; }; route 10.8.0.0/24 via 192.168.0.4; }
        protocol static bgp1 { ipv4 { table first; }; igp table last;
            route 10.9.0.0/16 recursive 10.9.0.1; route 10.1.0.0/16 recursive 10.8.0.1; }
        protocol pipe p1 { table first; peer table middle; import none; export all; }
        protocol pipe p2 { table middle; peer table last; import none; export all; }";
    let mut l = Lab::new(&[&PIPE, &STATIC]);
    l.iface("eth0", 1, &["192.168.0.1/24"]);
    l.configure(text);
    let copies =
        |l: &Lab| -> Vec<String> { l.routes("last").into_iter().filter(|r| r.contains("bgp1")).collect() };
    assert_eq!(
        copies(&l),
        ["10.1.0.0/16 unicast 192.168.0.4%eth0 [bgp1]", "10.9.0.0/16 unicast 192.168.0.2%eth0 [bgp1]"]
    );
    l.configure(&text.replace("route 10.9.0.0/24 via 192.168.0.2;", ""));
    assert_eq!(copies(&l)[1], "10.9.0.0/16 unicast 192.168.0.3%eth0 [bgp1]");
    l.configure(&text.replace("route 10.9.0.0/24 via 192.168.0.2; route 0.0.0.0/0 via 192.168.0.3;", ""));
    assert_eq!(copies(&l)[1], "10.9.0.0/16 unreachable [bgp1]");
}

/// Each copy through near and far uses the very same chain. At the
/// 128-entry limit the two lookups add two entries, not two chains.
#[test]
fn shared_lookup_chain() {
    for width in [126, 127] {
        let mut l = Lab::new(&[&PIPE, &STATIC]);
        l.iface("lan", 1, &["192.168.0.1/24"]);
        let tables = (1..=width).map(|i| format!("ipv4 table u{i};")).collect::<String>();
        let chain = (1..=width).map(|i| format!("u{i}")).collect::<Vec<_>>().join(", ");
        l.configure(&format!("{tables}
            ipv4 table src; ipv4 table near; ipv4 table far; ipv4 table mid; ipv4 table last;
            protocol static anchor {{ ipv4 {{ table u{width}; }}; route 10.0.0.0/24 via 192.168.0.2; }}
            protocol static branch {{ ipv4 {{ table src; }}; igp table {chain}; route 10.0.1.0/24 recursive 10.0.0.1; }}
            protocol pipe p1 {{ table src; peer table near; import none; export all; }}
            protocol pipe p2 {{ table src; peer table far; import none; export all; }}
            protocol static joiner {{ ipv4 {{ table mid; }}; igp table near, far; route 10.0.2.0/24 recursive 10.0.1.1; }}
            protocol pipe p3 {{ table mid; peer table last; import none; export all; }}
            protocol static leaf {{ ipv4; igp table last; route 192.0.2.0/24 recursive 10.0.2.1; }}"));
        let reached = |l: &Lab| l.routes("master4") == ["192.0.2.0/24 unicast 192.168.0.2%lan [leaf]"];
        assert_eq!(reached(&l), width == 126);
        l.command("disable p1");
        assert_eq!(reached(&l), width == 126);
        l.command("disable anchor");
        assert!(!reached(&l));
        l.command("enable anchor");
        assert_eq!(reached(&l), width == 126);
    }
}

/// Copies of recursive routes may stay for longer than the table which resolves the original.
#[test]
fn removal_of_the_igp_table() {
    for names in [["a", "z"], ["z", "a"]] {
        let [first, last] = names;
        let mut l = Lab::new(&[&PIPE, &STATIC]);
        l.iface("eth0", 1, &["192.168.0.1/24"]);
        l.configure(&format!(
            "ipv4 table t1; ipv4 table t2; ipv4 table t3;
             protocol static s1 {{ ipv4 {{ table t3; }}; route 10.9.0.0/24 via 192.168.0.2; }}
             protocol pipe {first} {{ table t1; peer table t2; import none; export all; }}
             protocol static {last} {{ ipv4 {{ table t1; }}; igp table t3; route 10.1.0.0/16 recursive 10.9.0.1; }}"
        ));
        assert_eq!(l.routes("t2"), [format!("10.1.0.0/16 unicast 192.168.0.2%eth0 [{last}]")]);
        l.configure("protocol static x { ipv4; }");
        assert_eq!(l.core.tables.iter().count(), 2);
        assert_eq!(l.log_level(bird_core::log::Level::Err), [""; 0]);
    }
}

/// RFC 1812 5.3.12.3: routes through an interface which has failed are not used, also when their
/// next hop was chosen by a filter, of a protocol, of a route or of a pipe.
#[test]
fn next_hops_of_filters() {
    const UP: IfFlags = IfFlags::ADMIN_UP.union(IfFlags::LINK_UP);
    let mut l = Lab::new(&[&PIPE, &STATIC]);
    l.iface("eth0", 1, &["192.168.0.1/24"]);
    l.iface("eth1", 2, &["192.168.1.1/24"]);
    let config =
        "ipv4 table t1; ipv4 table t2; ipv4 table t3;
         protocol static s1 { ipv4 { table t1; import filter {
                if net.len = 24 then gw = 192.168.1.2;
                if net.len = 25 then ifname = \"eth1\";
                accept;
            }; };
            route 10.1.0.0/24 unreachable; route 10.2.0.0/25 unreachable; route 10.3.0.0/16 via 192.168.0.2;
            route 10.4.0.0/16 blackhole { gw = 192.168.1.4; }; }
         protocol pipe p1 { table t1; peer table t2; import none; export where net.len > 16; }
         protocol pipe p2 { table t1; peer table t3; import none;
            export filter { if net = 10.3.0.0/16 then { gw = 192.168.1.3; accept; } reject; }; }";
    l.configure(config);
    let used = |l: &mut Lab, t: &str| -> Vec<String> {
        let text = l.cli(&format!("show route table {t} primary"));
        let lines = text.lines().filter(|s| s.contains("10.") && !s.contains("via"));
        let first = |s: &str| s.trim_start_matches("1007-").split_whitespace().next().unwrap().to_string();
        let mut nets: Vec<_> = lines.map(first).collect();
        nets.sort();
        nets
    };
    let all = ["10.1.0.0/24", "10.2.0.0/25", "10.3.0.0/16", "10.4.0.0/16"];
    let check = |l: &mut Lab, is_lost: bool| {
        assert_eq!(used(l, "t1"), if is_lost { &all[2..3] } else { &all[..] });
        assert_eq!(used(l, "t2"), if is_lost { &all[..0] } else { &all[..2] });
        assert_eq!(used(l, "t3"), if is_lost { &all[..0] } else { &all[2..3] });
    };
    check(&mut l, false);
    // A more specific prefix wins while the first one is still present.
    // The pipe's filter uses the original protocol's lookup context.
    l.iface("eth2", 3, &["192.168.1.5/28"]);
    assert!(l.routes("t1")[0].contains("192.168.1.2%eth2"));
    assert!(l.routes("t2")[0].contains("192.168.1.2%eth2"));
    assert!(l.routes("t3")[0].contains("192.168.1.3%eth2"));
    assert!(l.routes("t1")[1].contains("%eth1"));
    l.iface_delete("eth2");
    assert!(l.routes("t3")[0].contains("192.168.1.3%eth1"));
    // The interface disappears, fails, loses its link or its address.
    l.iface_delete("eth1");
    check(&mut l, true);
    let text = l.cli("show route table t1 10.1.0.0/24");
    assert!(text.contains("via 192.168.1.2 on eth1\n \tnot used: next hop 192.168.1.2 is not reachable"), "{text}");
    let text = l.cli("show route table t1 10.2.0.0/25");
    assert!(text.contains("dev eth1\n \tnot used: next hop is not reachable"), "{text}");
    l.iface("eth1", 2, &["192.168.1.1/24"]);
    check(&mut l, false);
    for flags in [IfFlags::empty(), IfFlags::ADMIN_UP, IfFlags::LINK_UP] {
        l.iface_flags("eth1", 2, flags, &["192.168.1.1/24"]);
        check(&mut l, true);
        l.iface_flags("eth1", 2, UP, &["192.168.1.1/24"]);
        check(&mut l, false);
    }
    // The option of the protocol concerns next hops of its filter, too.
    l.iface_flags("eth1", 2, IfFlags::ADMIN_UP, &["192.168.1.1/24"]);
    l.configure(&config.replace("s1 {", "s1 { check link off;"));
    check(&mut l, false);
    l.configure(config);
    check(&mut l, true);
    l.iface_flags("eth1", 2, UP, &["192.168.7.1/24"]);
    assert_eq!(used(&mut l, "t1"), all[1..3]);

    // The gateway is found elsewhere.
    l.iface("eth2", 3, &["192.168.1.1/24"]);
    check(&mut l, false);
    let of = |l: &Lab, t: &str, i: usize| l.routes(t)[i].clone();
    assert_eq!(of(&l, "t1", 0), "10.1.0.0/24 unicast 192.168.1.2%eth2 [s1]");
    assert_eq!(of(&l, "t2", 0), "10.1.0.0/24 unicast 192.168.1.2%eth2 [s1]");
    assert_eq!(of(&l, "t3", 0), "10.3.0.0/16 unicast 192.168.1.3%eth2 [s1]");
    // A route which comes while the link is down waits, too.
    l.iface_flags("eth1", 2, IfFlags::ADMIN_UP, &["192.168.7.1/24"]);
    l.command("reload in s1");
    assert_eq!(used(&mut l, "t1"), [all[0], all[2], all[3]]);
    l.iface_flags("eth1", 2, UP, &["192.168.7.1/24"]);
    check(&mut l, false);
}

/// A single authorization change can release one place and fill it with
/// another prefix. A genuine excess must still stop the limited protocol.
#[test]
fn replace_an_authorized_prefix() {
    let (a, b) = ("198.51.100.0/24", "203.0.113.0/24");
    let check = "where roa_check(auth, net, 65001) = ROA_VALID";
    for (import, first, second) in [(true, a, b), (true, b, a), (false, a, b), (false, b, a)] {
        let (inbound, outbound, limited) = if import {
            (format!("{check}; import limit 1 action disable"), "all".into(), "s")
        } else {
            ("all".into(), format!("{check}; export limit 1 action disable"), "p")
        };
        let config = |auth: &[&str]| {
            let roas: String = auth.iter().map(|n| format!("route {n} max 24 as 65001;")).collect();
            format!(
                "roa4 table auth {{ min settle time 1 ms; max settle time 2 ms; }}
                 protocol static vrps {{ roa4 {{ table auth; }}; {roas} }}
                 protocol static s {{ ipv4 {{ import {inbound}; }};
                     route {first} blackhole; route {second} blackhole;
                 }}
                 ipv4 table sink;
                 protocol pipe p {{ table master4; peer table sink; import none; export {outbound}; }}"
            )
        };
        let mut l = Lab::new(&[&STATIC, &PIPE]);
        for prefix in [a, b, a] {
            l.configure(&config(&[prefix]));
            Lab::skip_time(Btime::secs(1));
            l.settle();
            assert_eq!(l.state(limited), "up");
            assert_eq!(l.routes("sink"), [format!("{prefix} blackhole [s]")], "{limited}");
            if import {
                assert_eq!(l.routes("master4"), l.routes("sink"));
            } else {
                assert_eq!(l.routes("master4").len(), 2);
            }
        }
        l.configure(&config(&[a, b]));
        Lab::skip_time(Btime::secs(1));
        l.settle();
        assert_eq!(l.state(limited), "down");
    }
}

/// A single new address can move one gateway and make another reachable.
/// Only a real excess should disable the channel, in either prefix order.
#[test]
fn gateway_recovery_releases_an_import_slot() {
    let routes = "route 10.1.0.0/16 blackhole; route 10.2.0.0/16 blackhole;";
    for pipe in [false, true] {
        for old in [1, 2] {
            for excess in [false, true] {
                let reject = if excess { "" } else { r#"if ifname = "near" then reject;"# };
                let policy = format!(
                    "import limit 1 action disable;
                     import filter {{
                         if net = 10.{old}.0.0/16 then {{ gw = 192.0.2.6; {reject} }}
                         else gw = 192.0.2.8;
                         accept;
                     }};"
                );
                let config = if pipe {
                    format!(
                        "ipv4 table raw;
                         protocol static originator {{ ipv4 {{ table raw; }}; {routes} }}
                         protocol pipe p {{ table master4; peer table raw; {policy} export none; }}"
                    )
                } else {
                    format!("protocol static originator {{ ipv4 {{ {policy} }}; {routes} }}")
                };
                let mut l = Lab::new(&[&STATIC, &PIPE]);
                // .8 is the network address of the /30 on wide.
                l.iface("wide", 1, &["192.0.2.1/24", "192.0.2.9/30"]);
                l.iface("near", 2, &["203.0.113.1/24"]);
                l.configure(&config);
                let before = format!("10.{old}.0.0/16 unicast 192.0.2.6%wide [originator]");
                assert_eq!(l.routes("master4"), [before]);
                l.iface("near", 2, &["203.0.113.1/24", "192.0.2.2/28"]);
                let name = if pipe { "p" } else { "originator" };
                if excess {
                    assert_eq!(l.state(name), "down");
                } else {
                    assert_eq!(l.state(name), "up");
                    let after = format!("10.{}.0.0/16 unicast 192.0.2.8%near [originator]", 3 - old);
                    assert_eq!(l.routes("master4"), [after]);
                }
            }
        }
    }
}
