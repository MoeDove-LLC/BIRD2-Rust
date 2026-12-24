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
