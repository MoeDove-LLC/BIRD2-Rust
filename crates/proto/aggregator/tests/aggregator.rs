//! Protocol `aggregator` in a running daemon.

use bird_core::log::Level;
use bird_core::prelude::*;
use bird_proto_aggregator::AGGREGATOR;
use bird_proto_static::STATIC;
use bird_testkit::{Lab, BGP_ATTRS};

const DEFS: &str = "attribute int color; attribute string mark; attribute clist sum; ipv4 table t;";

fn lab() -> Lab {
    let mut lab = Lab::new(&[&AGGREGATOR, &STATIC, &BGP_ATTRS]);
    lab.iface("eth0", 1, &["192.0.2.1/24"]);
    lab.iface("eth1", 2, &["198.51.100.1/24"]);
    lab
}
fn configure(l: &mut Lab, text: &str) {
    l.configure(&format!("{DEFS} {text}"));
}
/// Static protocols `s1`, `s2`.. with the given routes.
fn sources(routes: &[&str]) -> String {
    let all = routes.iter().enumerate();
    all.map(|(i, r)| format!("protocol static s{} {{ ipv4; {r} }} ", i + 1)).collect()
}
/// Aggregator `a` from `master4` to `t`.
fn aggregator(options: &str) -> String {
    format!("protocol aggregator a {{ table master4; peer table t; export all; {options} }}")
}
/// Merged route has colors of all routes from the newest one, in `sum`.
const LIST: &str = "merge by { for route r in routes do sum = sum.add((0, r.color)); accept; };";

/// Routes of a table with the list of merged colors.
fn merged(l: &Lab, table: &str) -> Vec<String> {
    let mut nets: Vec<_> = l.table(table).fib.iter().collect();
    nets.sort_by_key(|n| n.addr.clone());
    let show = |n: &Net| n.routes.iter().map(|r| format!("{} {}", n.addr, show_route(r))).collect::<Vec<_>>();
    nets.into_iter().flat_map(show).collect()
}
fn show_route(r: &Rte) -> String {
    let list = r.attrs.eattrs.iter().filter(|e| e.ty == EaType::IntSet).find_map(|e| e.val.adata());
    let colors = list.into_iter().flat_map(|l| bird_core::sets::iter::<u32>(l));
    format!("[{}] {}", r.src.proto_name.borrow(), colors.map(|c| c.to_string()).collect::<Vec<_>>().join("+"))
}

/// A newer member resolves through this very group. Its arrival cannot
/// displace an independent way to the same gateway, nor can it replace it.
#[test]
fn last_independent_next_hop() {
    for exit in ["via 192.0.2.7", "recursive 10.1.0.7"] {
        let mut l = lab();
        let merge = aggregator("aggregate on net, gw; merge by { accept; };");
        configure(
            &mut l,
            &format!(
                "
            protocol static gate {{ ipv4 {{ table t; }}; route 10.1.0.7/32 via 192.0.2.7; }}
            protocol static root {{ ipv4; igp table t; route 10.0.0.0/24 {exit}; }}
            protocol static leaf {{ disabled; ipv4; igp table t; route 10.0.0.0/24 recursive 10.0.0.7; }}
            {merge}"
            ),
        );
        l.command("enable leaf");
        let resolved =
            |l: &Lab| l.routes("master4").iter().any(|r| r == "10.0.0.0/24 unicast 192.0.2.7%eth0 [leaf]");
        assert!(resolved(&l));
        l.command("disable root");
        assert_eq!(l.routes("master4"), ["10.0.0.0/24 unreachable [leaf]"]);
        l.command("enable root");
        assert!(resolved(&l));
    }
}

#[test]
fn groups() {
    let mut l = lab();
    let config = |second: &str| {
        let list = sources(&[
            "route 10.0.0.0/8 blackhole { color = 1; mark = \"x\"; }; route 11.0.0.0/8 blackhole { color = 1; };",
            second,
            "route 10.0.0.0/8 unreachable { color = 4; mark = \"y\"; };",
        ]);
        format!("{list} {}", aggregator(&format!("aggregate on net, mark; {LIST}")))
    };
    let second = "route 10.0.0.0/8 prohibit { color = 2; mark = \"x\"; };";
    configure(&mut l, &config(second));
    let sorted = |l: &Lab| {
        let mut m = merged(l, "t");
        m.sort();
        m
    };
    assert_eq!(sorted(&l), ["10.0.0.0/8 [a] 2+1", "10.0.0.0/8 [a] 4", "11.0.0.0/8 [a] 1"]);

    // The route moves to another group and makes it newer.
    configure(&mut l, &config(&second.replace("\"x\"", "\"y\"")));
    assert_eq!(sorted(&l), ["10.0.0.0/8 [a] 1", "10.0.0.0/8 [a] 2+4", "11.0.0.0/8 [a] 1"]);
    // Groups become empty
    l.command("disable s2");
    l.command("disable s3");
    assert_eq!(sorted(&l), ["10.0.0.0/8 [a] 1", "11.0.0.0/8 [a] 1"]);
    l.command("disable s1");
    assert!(merged(&l, "t").is_empty());
    l.command("enable s2");
    assert_eq!(merged(&l, "t"), ["10.0.0.0/8 [a] 2"]);
    l.command("restart a");
    assert_eq!(merged(&l, "t"), ["10.0.0.0/8 [a] 2"]);
    assert_eq!(l.log_level(Level::Err), [""; 0]);
}

/// Example from the documentation, which does not have parentheses.
#[test]
fn length_of_path() {
    let mut l = lab();
    let path = |asns: &str| {
        let hops: String = asns.split(' ').map(|a| format!("bgp_path.prepend({a}); ")).collect();
        format!("route 10.0.0.0/8 blackhole {{ {hops} bgp_community.add(({},1)); }};", asns.len())
    };
    let text = sources(&[&path("5 6"), &path("7 8"), &path("1 2 3")]);
    let options = "aggregate on net, bgp_path.len; merge by {
        for route r in routes do {
            if ! defined(bgp_path) then { bgp_path = r.bgp_path; }
            bgp_community = bgp_community.add(r.bgp_community);
        }
        accept; };";
    configure(&mut l, &(text + &aggregator(options)));
    let text = l.cli("show route table t all");
    let all: Vec<_> = text.lines().filter(|l| l.contains("BGP.")).map(|l| l.trim().to_string()).collect();
    assert_eq!(all.len(), 4, "{text}");
    for a in ["BGP.02: 8 7", "BGP.08: (3,1)", "BGP.02: 3 2 1", "BGP.08: (5,1)"] {
        assert!(all.iter().any(|l| l.ends_with(a)), "{a} not in {all:?}");
    }
}

/// Each task owns each of its groups, even when several tasks share a table.
#[test]
fn sources_of_merged_routes() {
    let mut l = lab();
    let text =
        sources(&["route 10.0.0.0/8 blackhole { color = 1; };", "route 10.0.0.0/8 prohibit { color = 2; };"]);
    let same = aggregator(&format!("aggregate on net; {LIST} preference 500;"))
        .replace("peer table t", "peer table master4");
    configure(&mut l, &format!("{text} {same}"));
    assert_eq!(
        l.routes("master4"),
        ["10.0.0.0/8 unreachable [a]", "10.0.0.0/8 blackhole [s1]", "10.0.0.0/8 prohibited [s2]"]
    );
    l.command("disable s1");
    assert_eq!(merged(&l, "master4"), ["10.0.0.0/8 [a] 2", "10.0.0.0/8 [s2] "]);
    l.command("disable s2");
    assert!(merged(&l, "master4").is_empty());

    // Two aggregators with the same table and overlapping groups.
    let mut l = lab();
    let first = aggregator(&format!("aggregate on net; {LIST}"));
    let second =
        aggregator(&format!("aggregate on net, color; {LIST}")).replace("aggregator a", "aggregator b");
    configure(&mut l, &format!("{text} {first} {second}"));
    let mut all = merged(&l, "t");
    all.sort();
    assert_eq!(all, ["10.0.0.0/8 [a] 2+1", "10.0.0.0/8 [b] 1", "10.0.0.0/8 [b] 2"]);
    l.command("disable s2");
    let mut all = merged(&l, "t");
    all.sort();
    assert_eq!(all, ["10.0.0.0/8 [a] 1", "10.0.0.0/8 [b] 1"]);
    assert_eq!(l.log_level(Level::Err), [""; 0]);
}

/// Aggregated routes are not aggregated again.
#[test]
fn chain() {
    let mut l = lab();
    let first = aggregator(&format!("aggregate on net; {LIST}"));
    let second = "ipv4 table t2; protocol aggregator b { table t; peer table t2; export all; aggregate on net; merge by { accept; }; }";
    configure(
        &mut l,
        &format!("{} {first} {second}", sources(&["route 10.0.0.0/8 blackhole { color = 1; };"])),
    );
    assert_eq!((merged(&l, "t").len(), merged(&l, "t2").len()), (1, 0));
    let log = l.log_level(Level::Err);
    let msg = "Multiple aggregations of the same route not supported in BIRD 2.";
    assert!(!log.is_empty() && log.iter().all(|m| m == msg), "{log:?}");
}

#[test]
fn results_of_merge() {
    let mut l = lab();
    let config = |merge: &str| {
        let text = sources(&[
            "route 10.0.0.0/8 blackhole { color = 1; };",
            "route 10.0.0.0/8 prohibit { color = 2; };",
        ]);
        format!("{text} filter named {{ if color = 7 then reject; for route r in routes do sum = sum.add((0, r.color)); accept; }}
            {}", aggregator(&format!("aggregate on net; merge by {merge};")))
    };
    configure(&mut l, &config("filter named"));
    assert_eq!(merged(&l, "t"), ["10.0.0.0/8 [a] 2+1"]);
    // The filter has changed: buckets are merged again without a restart.
    configure(&mut l, &config("{ sum = sum.add((0,5)); accept; }"));
    assert_eq!(merged(&l, "t"), ["10.0.0.0/8 [a] 5"]);
    configure(&mut l, &config("{ reject; }"));
    assert!(merged(&l, "t").is_empty());
    configure(&mut l, &config("filter named"));
    assert_eq!(merged(&l, "t"), ["10.0.0.0/8 [a] 2+1"]);
    configure(&mut l, &config("filter named").replace("color = 7", "color != 7"));
    assert!(merged(&l, "t").is_empty());
    assert_eq!(l.log_level(Level::Err), [""; 0]);

    // The original ends with an assertion here.
    configure(&mut l, &config("{ sum = sum.add((0,5)); }"));
    assert!(merged(&l, "t").is_empty());
    let log = l.log_level(Level::Err);
    assert_eq!(log, ["Filter (unnamed) did not return accept nor reject. Make up your mind"]);
}

/// Expressions which have no usable value do not separate routes.
#[test]
fn bad_expressions() {
    let mut l = lab();
    let text = "function modify() -> int { color = 5; return 3; }".to_string()
        + &sources(&[
            "route 10.0.0.0/8 blackhole { color = 1; };",
            "route 10.0.0.0/8 prohibit { color = 2; };",
        ]);
    for (e, msg) in [
        ("[1, 2]", "s1.ipv4: Expression evaluated to type set unsupported by aggregator. Store this value as a custom attribute instead"),
        ("modify()", "Aggregator rule modifies the route, reverting"),
        ("bgp_med + 1", "s1.ipv4: Wrong number of items left on stack after evaluation of aggregation list"),
    ] {
        configure(&mut l, &format!("{text} {}", aggregator(&format!("aggregate on net, {e}; {LIST}"))));
        assert_eq!(merged(&l, "t"), ["10.0.0.0/8 [a] 2+1"], "{e}");
        let log = l.log_level(Level::Warn);
        assert_eq!(log[0], msg);
    }
}

/// Keep both paths in the source table while changing either policy.
#[test]
fn limited_remerge() {
    let text = sources(&["route 10.0.0.0/8 blackhole;", "route 11.0.0.0/8 blackhole;"]);
    for source in [false, true] {
        let config = |limit, filter: &str| {
            let (import, export) = if source { ("all", filter) } else { (filter, "all") };
            format!(
                "{text} protocol aggregator a {{ table master4; peer table t; aggregate on net;
                 merge by {{ accept; }}; import limit {limit} action disable;
                 import {import}; export {export}; }}"
            )
        };
        let mut l = lab();
        configure(&mut l, &config(2, "all"));
        let both = ["10.0.0.0/8 unreachable [a]", "11.0.0.0/8 unreachable [a]"];
        assert_eq!(l.routes("t"), both);
        for n in ["10.0.0.0/8", "11.0.0.0/8", "10.0.0.0/8"] {
            configure(&mut l, &config(1, &format!("where net = {n}")));
            Lab::skip_time(Btime::secs(1));
            l.settle();
            assert_eq!(l.routes("t"), [format!("{n} unreachable [a]")], "source {source}");
        }
        // Lower the limit again, but this time both groups remain eligible.
        configure(&mut l, &config(2, "all"));
        assert_eq!(l.routes("t"), both);
        configure(&mut l, &config(1, "where net ~ 10.0.0.0/7"));
        Lab::skip_time(Btime::secs(1));
        l.settle();
        assert_eq!(l.state("a"), "down");
    }
}

/// A policy reading the destination cannot be reordered. Its lowered
/// limit still applies to the result of the whole remerge.
#[test]
fn remerge_reading_the_destination() {
    let mut l = lab();
    let config = |limit, filter: &str| {
        format!(
            "roa4 table authority; roa4 table grouped;
             protocol static s {{ roa4 {{ table authority; }};
                 route 10.0.0.0/8 max 24 as 65001; route 10.0.0.0/24 max 24 as 65002; }}
             protocol aggregator a {{ table authority; peer table grouped; aggregate on net;
                 export where roa_check(grouped, 10.0.0.0/8, 65001) != ROA_INVALID;
                 merge by {{ accept; }}; rpki reload off;
                 import limit {limit} action disable; import {filter}; }}"
        )
    };
    configure(&mut l, &config(2, "all"));
    assert_eq!(l.routes("grouped").len(), 2);
    let filter = "where net.asn = 65001 && roa_check(grouped, 10.0.0.0/8, 65001) = ROA_VALID";
    configure(&mut l, &config(1, filter));
    Lab::skip_time(Btime::secs(1));
    l.settle();
    assert_eq!(l.routes("grouped"), ["10.0.0.0/8-24 AS65001 [a]"]);
    // The export filter isn't evaluated when only the import filter
    // changes. Its read of the destination must not block a slot swap.
    for (asn, length) in [(65002, 24), (65001, 8)] {
        configure(&mut l, &config(1, &format!("where net.asn = {asn}")));
        Lab::skip_time(Btime::secs(1));
        l.settle();
        assert_eq!(l.routes("grouped"), [format!("10.0.0.0/{length}-24 AS{asn} [a]")]);
    }
}

/// The first source route still sees the last route in the destination.
/// Only an independent policy may release the old export slot first.
#[test]
fn export_limit_and_validation_order() {
    let config = |limit, test: &str| {
        format!(
            "roa4 table authority; roa4 table grouped;
             protocol static vrps {{ roa4 {{ table authority; }};
                 route 10.0.0.0/8 max 24 as 65001; route 10.0.0.0/8 max 24 as 65002; }}
             protocol aggregator a {{ table authority; peer table grouped; aggregate on net;
                 export limit {limit} action block; export where {test}; rpki reload off;
                 merge by {{ accept; }}; import all; }}"
        )
    };
    let mut l = lab();
    configure(&mut l, &config(10, "false"));
    let (first, last) = {
        let mut order = l.table("authority").fib.iter().map(|net| match net.addr {
            NetAddr::Roa4 { asn, .. } => asn,
            _ => unreachable!(),
        });
        (order.next().unwrap(), order.next().unwrap())
    };
    let check = format!(" && roa_check(grouped, 10.0.0.0/8, {last}) = ROA_VALID");
    for (limit, extra) in [(1, ""), (10, check.as_str())] {
        configure(&mut l, &config(limit, &format!("net.asn = {last}")));
        assert_eq!(l.routes("grouped"), [format!("10.0.0.0/8-24 AS{last} [a]")]);
        configure(&mut l, &config(limit, &format!("net.asn = {first}{extra}")));
        assert_eq!(l.routes("grouped"), [format!("10.0.0.0/8-24 AS{first} [a]")], "limit {limit}");
    }
}

/// Both routes change group in the same feed. When only the first
/// member has moved, the old group still holds the sole import slot.
#[test]
fn change_group_with_one_slot() {
    let mut l = lab();
    let text = sources(&["route 10.0.0.0/8 blackhole;", "route 10.0.0.0/8 prohibit;"]);
    for color in [1, 2, 1] {
        let config = format!(
            "{text} protocol aggregator a {{ table master4; peer table t;
                aggregate on net, color; {LIST} import limit 1 action disable;
                export filter {{ color = {color}; accept; }}; }}"
        );
        configure(&mut l, &config);
        Lab::skip_time(Btime::secs(1));
        l.settle();
        assert_eq!(merged(&l, "t"), [format!("10.0.0.0/8 [a] {color}")]);
    }
}

#[test]
fn retry_a_refused_group_after_source_withdrawal() {
    let mut l = lab();
    let text = sources(&["route 10.0.0.0/8 blackhole;", "route 11.0.0.0/8 prohibit;"]);
    let config = |export: &str| {
        format!(
            "{text} protocol aggregator a {{ table master4; peer table t;
             aggregate on net; merge by {{ accept; }}; import limit 1 action block; export {export}; }}"
        )
    };
    configure(&mut l, &config("all"));
    let routes = l.routes("t");
    assert_eq!(routes.len(), 1);
    let other = if routes[0].starts_with("10.") { "11.0.0.0/8" } else { "10.0.0.0/8" };
    configure(&mut l, &config(&format!("where net = {other}")));
    assert_eq!(l.routes("t"), [format!("{other} unreachable [a]")]);
}

/// Each replacement changes both the group and the shared MED. The
/// previous group must leave before a recycled slot can take its place.
#[test]
fn last_member_changes_group_with_one_slot() {
    for limit in ["import", "receive"] {
        let mut l = lab();
        let options = format!("aggregate on net, color; {LIST} {limit} limit 1 action disable;");
        for color in [1, 2, 3] {
            let route = format!("route 10.0.0.0/8 blackhole {{ color = {color}; bgp_med = {color}; }};");
            configure(&mut l, &format!("{} {}", sources(&[&route]), aggregator(&options)));
            l.advance(Btime::secs(1));
            assert_eq!(merged(&l, "t"), [format!("10.0.0.0/8 [a] {color}")], "{limit}");
        }
    }
}

/// Options of import belong to the peer table.
#[test]
fn import_options() {
    let mut l = lab();
    let text =
        sources(&["route 10.0.0.0/8 blackhole; route 11.0.0.0/8 blackhole; route 12.0.0.0/8 blackhole;"]);
    let mut show = |options: &str| {
        let merge = "aggregate on net; merge by { accept; };";
        configure(&mut l, &format!("{text} {}", aggregator(&format!("{merge} {options}"))));
        let mut nets: Vec<_> = l.table("t").fib.iter().collect();
        nets.sort_by_key(|n| n.addr.clone());
        let routes =
            nets.iter().filter_map(|n| n.best().map(|r| (n.addr.pxlen(), n.addr.to_string(), r.attrs.pref)));
        routes.map(|r| format!("{} {}", r.1, r.2)).collect::<Vec<_>>()
    };
    assert_eq!(show(""), ["10.0.0.0/8 0", "11.0.0.0/8 0", "12.0.0.0/8 0"]);
    assert_eq!(show("preference 1;"), ["10.0.0.0/8 1", "11.0.0.0/8 1", "12.0.0.0/8 1"]);
    assert_eq!(show("preference 9; import where net ~ 10.0.0.0/7;"), ["10.0.0.0/8 9", "11.0.0.0/8 9"]);
    assert_eq!(
        show("import filter { preference = 3; accept; };"),
        ["10.0.0.0/8 3", "11.0.0.0/8 3", "12.0.0.0/8 3"]
    );
    assert_eq!(show("export where net ~ 12.0.0.0/8;"), ["12.0.0.0/8 0"]);
    show("import limit 1 action block;");
    l.command("restart a");
    assert_eq!(l.table("t").fib.iter().filter(|n| n.best().is_some()).count(), 1);
}

/// Attributes given by keys do not depend on their order.
#[test]
fn next_hops() {
    let mut l = lab();
    let text = sources(&[
        "route 10.0.0.0/8 via 192.0.2.7 weight 3 mpls 100 { color = 1; };",
        "route 10.0.0.0/8 via 192.0.2.7 weight 3 mpls 100 { color = 2; };
         route 11.0.0.0/8 via \"eth1\" { color = 2; }; route 12.0.0.0/8 blackhole { color = 3; };",
    ]);
    let mut show = |keys: &str| {
        let options = format!("aggregate on {keys}; {LIST}");
        configure(&mut l, &format!("{text} {}", aggregator(&options)));
        l.routes("t")
    };
    for keys in [
        "net, ifname, gw, gw_mpls",
        "gw_mpls, gw, dest, net",
        "gw_mpls_stack, dest, onlink, net, ifindex, source, gw, proto = \"\"",
    ] {
        assert_eq!(
            show(keys),
            [
                "10.0.0.0/8 unicast 192.0.2.7%eth0 mpls 100 [a]",
                "11.0.0.0/8 unicast %eth1 [a]",
                if keys.contains("dest") { "12.0.0.0/8 blackhole [a]" } else { "12.0.0.0/8 unreachable [a]" }
            ],
            "{keys}"
        );
    }
    // The address of a next hop is not known, so there is none.
    assert_eq!(show("net, dest")[0], "10.0.0.0/8 unreachable [a]");
    assert_eq!(show("net, proto").len(), 4);
}

/// Text of a route with colors sorted, since networks are exported in any order.
fn in_order(route: &str) -> String {
    let (begin, colors) = route.rsplit_once(' ').unwrap();
    let mut colors: Vec<_> = colors.split('+').collect();
    colors.sort();
    format!("{begin} {}", colors.join("+"))
}

/// Aggregation of longer prefixes
#[test]
fn networks() {
    let mut l = lab();
    let text = sources(&[
        "route 10.1.0.0/16 blackhole { color = 1; }; route 10.2.1.0/24 blackhole { color = 2; };
         route 10.0.0.0/8 blackhole { color = 3; }; route 10.0.0.0/7 blackhole { color = 4; };",
        "route 10.2.2.0/24 blackhole { color = 5; }; route 20.1.2.0/24 blackhole { color = 6; };
         route 20.1.3.0/24 blackhole { color = 7; }; route 20.0.0.0/8 blackhole { color = 8; };",
    ]);
    let mut show = |options: &str| {
        configure(&mut l, &format!("{text} {}", aggregator(&format!("aggregate on net; {LIST} {options}"))));
        merged(&l, "t").iter().map(|r| in_order(r)).collect::<Vec<_>>()
    };
    assert_eq!(show("").len(), 8);
    assert_eq!(
        show("aggregate to 10.0.0.0/8, 10.2.0.0/16, 30.0.0.0/8;"),
        [
            "10.0.0.0/7 [a] 4",
            "10.0.0.0/8 [a] 1+3",
            "10.2.0.0/16 [a] 2+5",
            "20.0.0.0/8 [a] 8",
            "20.1.2.0/24 [a] 6",
            "20.1.3.0/24 [a] 7"
        ]
    );
    assert_eq!(
        show("aggregate to 10.0.0.0/8, length 16;"),
        ["10.0.0.0/7 [a] 4", "10.0.0.0/8 [a] 1+2+3+5", "20.0.0.0/8 [a] 8", "20.1.0.0/16 [a] 6+7"]
    );
    l.command("disable s2");
    let routes: Vec<_> = merged(&l, "t").iter().map(|r| in_order(r)).collect();
    assert_eq!(routes, ["10.0.0.0/7 [a] 4", "10.0.0.0/8 [a] 1+2+3"]);
    l.command("disable a");
    assert!(merged(&l, "t").is_empty());
}

/// Report the prefix each time the merge filter runs and include the member count
/// in its result.
const COUNT: &str = r#"merge by {
    int n = 0;
    for route r in routes do n = n + 1;
    sum = sum.add((0, n));
    print "merge ", net;
    accept;
};"#;

fn merges(l: &mut Lab) -> Vec<String> {
    l.log().into_iter().filter(|line| line.starts_with("merge ")).collect()
}

fn finish_merges(l: &mut Lab) {
    Lab::skip_time(Btime::secs(2));
    l.settle();
}

/// Many different prefixes go into one group, then all but one disappear.
#[test]
fn large_group() {
    let mut l = lab();
    let routes: String =
        (0..5000).map(|i| format!("route 10.{}.{}.0/24 blackhole;", i / 256, i % 256)).collect();
    let config = |routes: &str| {
        let options = format!("aggregate on net; aggregate to 10.0.0.0/8; {COUNT}");
        format!("{} {}", sources(&[routes]), aggregator(&options))
    };
    configure(&mut l, &config(&routes));
    finish_merges(&mut l);
    assert_eq!(merged(&l, "t"), ["10.0.0.0/8 [a] 5000"]);
    configure(&mut l, &config("route 10.0.1.0/24 blackhole;"));
    finish_merges(&mut l);
    assert_eq!(merged(&l, "t"), ["10.0.0.0/8 [a] 1"]);
}

/// Change paths to one network in a single turn, without running timers or queued merges.
fn paths(l: &mut Lab, prefix: u8, ids: impl IntoIterator<Item = u64>, add: bool) {
    let (pid, ch) = (l.proto("s").id, l.proto("s").channels[0]);
    let net = NetAddr::ip4(Ip4::new(prefix, 0, 0, 0), 24);
    l.run(|core| {
        for id in ids {
            let src = core.rt_get_source(pid, id);
            let route = add.then(|| Rte::new(Rta::new(Rts::Static, Scope::Universe, Rtd::Blackhole), &src));
            core.rte_update(ch, &net, route, &src);
        }
        core.run_deferred();
    });
}

/// A burst of paths to a large group is merged once. Another group of the same
/// network is not influenced.
#[test]
fn many_paths_to_a_network() {
    let mut l = lab();
    let config = "protocol static s { ipv4; route 10.0.0.0/24 blackhole { color = 0; }; }
        protocol static x { ipv4; route 10.0.0.0/24 prohibit { color = 9; }; }";
    let options = format!("aggregate on net, color > 8; {COUNT}");
    configure(&mut l, &format!("{config} {}", aggregator(&options)));
    let result = |l: &Lab| {
        let mut all = merged(l, "t");
        all.sort();
        all
    };
    let initial = ["10.0.0.0/24 [a] 1", "10.0.0.0/24 [a] 1"];
    assert_eq!(result(&l), initial);
    paths(&mut l, 10, 1..=1000, true);
    finish_merges(&mut l);
    l.log();
    paths(&mut l, 10, 1001..5000, true);
    finish_merges(&mut l);
    assert_eq!(merges(&mut l), ["merge 10.0.0.0/24"]);
    assert_eq!(result(&l), ["10.0.0.0/24 [a] 1", "10.0.0.0/24 [a] 5000"]);
    paths(&mut l, 10, 1..5000, false);
    finish_merges(&mut l);
    assert_eq!(result(&l), initial);
}

fn group(projection: &str, members: u64) -> Lab {
    let mut l = lab();
    let options = format!("aggregate on net; {projection} {COUNT}");
    configure(&mut l, &format!("protocol static s {{ ipv4; }} {}", aggregator(&options)));
    paths(&mut l, 10, 1..=members, true);
    finish_merges(&mut l);
    assert_eq!(merged(&l, "t").len(), 1);
    l
}

#[test]
fn source_survives_member_replacement_and_batching() {
    let mut l = group("", 999);
    let source = |l: &Lab| l.table("t").fib.iter().next().unwrap().best().unwrap().src.global_id;
    let id = source(&l);
    for (member, add) in [(1000, true), (1001, true), (999, false), (1000, false)] {
        paths(&mut l, 10, [member], add);
        finish_merges(&mut l);
        assert_eq!(source(&l), id);
    }
}

#[test]
fn reload() {
    let mut l = group("", 1);
    assert_eq!(merges(&mut l), ["merge 10.0.0.0/24"]);
    l.command("reload in a");
    assert_eq!(merges(&mut l), ["merge 10.0.0.0/24"]);
    l.command("reload out a");
    assert!(merges(&mut l).is_empty());
}

/// A synchronous merge supersedes a queued reload. Growing again before that
/// event runs must not let the old event deliver the new merge early.
#[test]
fn reload_while_membership_changes() {
    for limit in ["", "import limit 1 action disable;"] {
        let mut l = group(limit, 1001);
        l.cli("reload in a");
        paths(&mut l, 10, [1001, 1000], false);
        paths(&mut l, 10, [1000, 1001], true);
        // Repeating the reload while the group is rate limited must not
        // cause another merge before the timer.
        l.cli("reload in a");
        l.log();
        l.run(|core| core.run_once(Btime::ZERO));
        assert!(merges(&mut l).is_empty());
        finish_merges(&mut l);
        assert_eq!(merges(&mut l), ["merge 10.0.0.0/24"]);
        assert_eq!(merged(&l, "t"), ["10.0.0.0/24 [a] 1001"]);
    }
}

/// The last path withdraws the result even when a merge is pending. Neither
/// that event nor the timer may run the filter for a new, unrelated group.
fn last_contributor(projection: &str, replacement: &str) {
    for size in [999, 1000, 1001] {
        let mut l = group(projection, size);
        paths(&mut l, 10, (1..=size).rev(), false);
        assert!(merged(&l, "t").is_empty(), "{projection} {size}");
        l.log();
        paths(&mut l, 11, [1], true);
        finish_merges(&mut l);
        assert_eq!(merges(&mut l), [format!("merge {replacement}")], "{projection} {size}");
        assert_eq!(merged(&l, "t").len(), 1);
    }
}

#[test]
fn withdraw_last_path() {
    last_contributor("", "11.0.0.0/24");
}

#[test]
fn withdraw_last_path_with_aggregate_to() {
    last_contributor("aggregate to length 8;", "11.0.0.0/8");
}

#[test]
fn reconfiguration() {
    let mut l = lab();
    let text = sources(&["route 10.0.0.0/8 blackhole { color = 1; };"]);
    let base = format!("{text} {}", aggregator(&format!("aggregate on net; {LIST}")));
    configure(&mut l, &base);
    l.log();
    for (new, is_restart) in [
        (base.clone(), false),
        (base.replace("export all;", "export all; import limit 5;"), false),
        (base.replace("(0, r.color)", "(1, r.color)"), false),
        (base.replace("aggregate on net", "aggregate on net, color"), true),
        (base.replace("aggregate on net", "aggregate to length 4; aggregate on net"), true),
        (base.replace("peer table t;", "peer table master4;"), true),
        (base.clone(), true),
    ] {
        configure(&mut l, &new);
        let log = l.log();
        assert_eq!(log.iter().any(|m| m.contains("Restarting protocol a")), is_restart, "{new}: {log:?}");
    }
    assert_eq!(merged(&l, "t"), ["10.0.0.0/8 [a] 1"]);
}

/// Small generator of random numbers (xorshift).
struct Random(u64);
impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
    fn pick<'a>(&mut self, list: &[&'a str]) -> &'a str {
        list[self.below(list.len() as u64) as usize]
    }
}

/// Routes come, change, move to other groups and go in any order. The result is the
/// same as in a daemon which starts with the last configuration.
#[test]
fn random_changes() {
    const NETS: [&str; 6] =
        ["10.0.0.0/8", "10.1.0.0/16", "10.1.1.0/24", "10.1.2.0/24", "10.2.0.0/16", "11.0.0.0/8"];
    let list = LIST.replace("(0, r.color)", "(r.net.len, r.color)");
    let mut r = Random(5);
    let mut routes = [[None::<u64>; NETS.len()]; 3];
    let mut options = String::new();
    let mut l = lab();
    let result = |l: &Lab| {
        let mut all: Vec<_> = merged(l, "t").iter().map(|r| in_order(r)).collect();
        all.sort();
        all
    };
    for step in 0..400 {
        for _ in 0..r.below(4) {
            let route = &mut routes[r.below(3) as usize][r.below(NETS.len() as u64) as usize];
            *route = Some(r.below(5)).filter(|color| *color != 0);
        }
        if step % 8 == 0 {
            let keys = r.pick(&["net", "net, color", "net, color > 2"]);
            let to = r.pick(&["", "", "aggregate to 10.0.0.0/8;", "aggregate to 10.1.0.0/16, length 8;"]);
            let filter = r.pick(&["all", "where color != 2", "filter { color = color / 2; accept; }"]);
            options = format!("export {filter}; aggregate on {keys}; {to} {list}");
        }
        let text = routes.each_ref().map(|list| {
            let list = NETS.iter().zip(list).filter_map(|(n, color)| Some((n, (*color)?)));
            list.map(|(n, color)| format!("route {n} blackhole {{ color = {color}; }};")).collect::<String>()
        });
        let text = sources(&text.each_ref().map(|s| s.as_str()));
        let text = format!("{text} {}", aggregator(&options).replace("export all;", ""));
        configure(&mut l, &text);
        let mut fresh = lab();
        configure(&mut fresh, &text);
        assert_eq!(result(&l), result(&fresh), "step {step}: {text}");
    }
    assert!(!result(&l).is_empty());
}
