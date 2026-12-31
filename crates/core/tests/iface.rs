//! Interfaces, neighbors and order of notifications about them.

mod common;

use bird_core::prelude::*;
use common::{hooks, hooks_with, FakeConfig, Lab, FAKE};

fn lab(text: &str) -> Lab {
    let mut l = Lab::new(&[&FAKE]);
    l.configure(text);
    l
}
const UP: IfFlags = IfFlags::ADMIN_UP.union(IfFlags::LINK_UP).union(IfFlags::MULTICAST);

#[test]
fn order_of_notifications() {
    let mut l = lab("protocol fake f { ipv4; interfaces; neighbor 10.0.0.2 sticky; neighbor 10.0.0.1 sticky; }");
    assert_eq!(hooks_with("neighbor"), ["f: neighbor 10.0.0.2 lost", "f: neighbor 10.0.0.1 lost"]);
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    assert_eq!(
        hooks(),
        [
            // The preferred address is chosen before the interface comes up.
            "f: iface eth0 addr4",
            "f: iface eth0 up",
            "f: addr 10.0.0.1 up",
            "f: neighbor 10.0.0.2 Site on eth0",
            "f: neighbor 10.0.0.1 Host on eth0",
        ]
    );
    // Everything in the opposite direction. Own addresses are always reachable.
    l.iface_flags("eth0", 1, IfFlags::empty(), &["10.0.0.1/24"]);
    assert_eq!(
        hooks(),
        [
            "f: neighbor 10.0.0.2 lost",
            "f: addr 10.0.0.1 down",
            "f: iface eth0 down",
        ]
    );
}

/// Neighbors which went down return after those which have been down longer.
#[test]
fn order_of_returning_neighbors() {
    let mut l = lab("protocol fake f { ipv4; neighbor 10.0.0.2 sticky; neighbor 10.0.1.2 sticky; }");
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    l.iface("eth0", 1, &[]);
    hooks();
    l.iface("eth1", 2, &["10.0.0.1/23"]);
    assert_eq!(
        hooks_with("neighbor"),
        ["f: neighbor 10.0.1.2 Site on eth1", "f: neighbor 10.0.0.2 Site on eth1"]
    );
}

#[test]
fn changes_of_addresses() {
    let mut l = lab("protocol fake f { ipv4; interfaces; neighbor 10.0.0.2 sticky; }");
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    hooks();
    // Another address in the same network keeps the neighbor.
    l.iface("eth0", 1, &["10.0.0.1/24", "10.0.0.7/24"]);
    assert_eq!(hooks(), ["f: addr 10.0.0.7 up+create"]);
    l.iface("eth0", 1, &["10.0.0.7/24"]);
    assert_eq!(
        hooks(),
        [
            // Its local address has changed.
            "f: neighbor 10.0.0.2 Site on eth0",
            "f: addr 10.0.0.1 down",
            "f: iface eth0 addr4"
        ]
    );
    l.iface("eth0", 1, &[]);
    assert_eq!(hooks(), ["f: neighbor 10.0.0.2 lost", "f: addr 10.0.0.7 down", "f: iface eth0 addr4"]);
    // The neighbor moves to a longer prefix on another interface.
    l.iface("eth0", 1, &["10.0.0.1/8"]);
    hooks();
    l.iface("eth1", 2, &["10.0.0.9/24"]);
    assert_eq!(
        hooks_with("neighbor"),
        ["f: neighbor 10.0.0.2 lost", "f: neighbor 10.0.0.2 Site on eth1"]
    );
    l.iface_delete("eth1");
    assert_eq!(
        hooks_with("neighbor"),
        ["f: neighbor 10.0.0.2 lost", "f: neighbor 10.0.0.2 Site on eth0"]
    );
}

#[test]
fn neighbor_loses_its_longest_prefix() {
    let mut l = lab("protocol fake f { ipv4; vrf default; }");
    let pid = l.proto("f").id;
    let eth0 = l.iface("eth0", 1, &["10.0.0.1/28", "10.0.0.129/24"]);
    l.iface("eth1", 2, &["10.0.0.33/26"]);
    l.iface_flags("red", 10, UP | IfFlags::VRF, &["10.0.0.6/29"]);
    let gateway = IpAddr::parse("10.0.0.2").unwrap();
    let sticky = l.core.neigh_find(pid, gateway, None, NeighFlags::STICKY).unwrap();
    let pinned = l.core.neigh_find(pid, gateway, Some(&eth0), NeighFlags::STICKY).unwrap();
    let transient = |l: &mut Lab| {
        l.core.neigh_find(pid, IpAddr::parse("10.0.0.3").unwrap(), None, NeighFlags::empty()).unwrap()
    };
    let old = transient(&mut l);
    assert_eq!(sticky.iface().unwrap().name, "eth0");
    assert_eq!(old.iface().unwrap().name, "eth0");

    // The gateway is still on eth0, but eth1 now has a better match.
    l.iface("eth0", 1, &["10.0.0.129/24"]);
    assert_eq!(sticky.iface().unwrap().name, "eth1");
    assert_eq!(pinned.iface().unwrap().name, "eth0");
    assert!(!old.is_reachable());
    assert_eq!(transient(&mut l).iface().unwrap().name, "eth1");

    // Our own address takes precedence even on the shorter prefix.
    l.iface("eth0", 1, &["10.0.0.129/24", "10.0.0.2/24"]);
    assert_eq!(sticky.scope.get(), Some(Scope::Host));
    l.iface("eth0", 1, &["10.0.0.129/24"]);
    assert_eq!(sticky.iface().unwrap().name, "eth1");
    device(&mut l, "eth1", 2, UP, 10);
    assert_eq!(sticky.iface().unwrap().name, "eth0");
}

#[test]
fn neighbors_on_overlapping_subnets() {
    let subnet = "10.0.3.2/24";
    // Only the second endpoint is reserved by the /24 broadcast route.
    let endpoints = [("10.0.3.0", "10.0.3.1/31", true), ("10.0.3.255", "10.0.3.254/31", false)];
    for (host, link, reachable) in endpoints {
        for addrs in [[subnet, link], [link, subnet]] {
            let mut l = lab("protocol fake f { ipv4; }");
            let pid = l.proto("f").id;
            l.iface("eth0", 1, &addrs);
            let addr = IpAddr::parse(host).unwrap();
            let n = l.core.neigh_find(pid, addr, None, NeighFlags::STICKY).unwrap();
            assert_eq!(n.is_reachable(), reachable, "{host} on {addrs:?}");
            l.iface("eth0", 1, &[link]);
            assert!(n.is_reachable());
            l.iface("eth0", 1, &[link, subnet]);
            assert_eq!(n.is_reachable(), reachable);
            l.iface("eth0", 1, &[subnet, "10.0.3.3/24", "10.0.2.1/16"]);
            assert!(!n.is_reachable());
            l.iface("eth0", 1, &["10.0.3.3/24", "10.0.2.1/16"]);
            assert!(!n.is_reachable());
            l.iface("eth0", 1, &["10.0.2.1/16"]);
            assert!(n.is_reachable());
        }
    }
}

#[test]
fn own_address_follows_vrf_while_down() {
    let mut l = lab("protocol fake f { ipv4; vrf default; }");
    let pid = l.proto("f").id;
    let gateway = IpAddr::parse("10.0.0.2").unwrap();
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    l.iface_flags("eth1", 2, IfFlags::empty(), &["10.0.0.2/32"]);
    device(&mut l, "red", 10, UP | IfFlags::VRF, 0);
    let sticky = l.core.neigh_find(pid, gateway, None, NeighFlags::STICKY).unwrap();
    assert_eq!(sticky.scope.get(), Some(Scope::Host));
    device(&mut l, "eth1", 2, IfFlags::empty(), 10);
    assert_eq!(sticky.iface().unwrap().name, "eth0");
    device(&mut l, "eth1", 2, IfFlags::empty(), 0);
    assert_eq!(sticky.scope.get(), Some(Scope::Host));
    l.iface_flags("eth1", 2, IfFlags::empty(), &[]);
    assert_eq!(sticky.iface().unwrap().name, "eth0");
    l.iface_flags("eth1", 2, IfFlags::empty(), &["10.0.0.2/32"]);
    assert_eq!(sticky.scope.get(), Some(Scope::Host));
}

#[test]
fn neighbors_of_a_starting_protocol() {
    let mut l = Lab::new(&[&FAKE]);
    l.iface("eth0", 1, &["10.0.0.1/24", "fe80::1/64"]);
    l.iface("eth1", 2, &["192.168.0.1/30"]);
    l.configure("protocol fake f { ipv4;
        neighbor 10.0.0.2;
        neighbor 10.0.0.1;
        neighbor 10.0.0.255;
        neighbor 10.0.0.0;
        neighbor 10.1.0.0;
        neighbor 127.0.0.1;
        neighbor 224.0.0.5;
        neighbor fe80::2%eth0;
        neighbor fe80::2%eth1;
        neighbor fe80::2;
        neighbor 8.8.8.8 dev \"eth1\" onlink;
        neighbor 8.8.8.8 onlink;
        neighbor 10.0.0.2 dev \"eth1\";
        neighbor :: dev \"eth1\";
        neighbor :: dev \"eth9\" sticky;
    }");
    let found = hooks_with("neighbor");
    let found: Vec<_> = found.iter().map(|h| h.strip_prefix("f: neighbor ").unwrap()).collect();
    assert_eq!(
        found,
        [
            "10.0.0.2 Site on eth0",
            "10.0.0.1 Host on eth0",
            // Broadcast address and address of the network
            "10.0.0.255 none",
            "10.0.0.0 none",
            "10.1.0.0 none",
            "127.0.0.1 none",
            "224.0.0.5 none",
            "fe80::2 Link on eth0",
            "fe80::2 none",
            "fe80::2 none",
            "8.8.8.8 Universe on eth1",
            "8.8.8.8 none",
            "10.0.0.2 none",
            ":: Host on eth1",
            ":: lost",
        ]
    );
}

#[test]
fn link_state() {
    let mut l = lab("protocol fake f { ipv4; interfaces; neighbor 10.0.0.2 sticky; }");
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    hooks();
    l.iface_flags("eth0", 1, UP - IfFlags::LINK_UP, &["10.0.0.1/24"]);
    // The neighbor stays, its user checks the link itself.
    assert_eq!(hooks(), ["f: iface eth0 link", "f: neighbor 10.0.0.2 Site on eth0"]);
}

#[test]
fn interface_with_another_index() {
    let mut l = lab("protocol fake f { ipv4; interfaces; }");
    let old = l.iface("eth0", 1, &["10.0.0.1/24"]);
    hooks();
    let new = l.iface("eth0", 5, &["10.0.0.1/24"]);
    assert!(Rc::ptr_eq(&old, &new));
    let h = hooks_with("iface");
    assert_eq!(h, ["f: iface eth0 down", "f: iface eth0 up"], "{h:?}");
    assert!(l.core.if_find_by_index(1).is_none());
    assert_eq!(l.core.if_find_by_index(5).unwrap().name, "eth0");
}

#[test]
fn feed_of_a_starting_protocol() {
    let mut l = Lab::new(&[&FAKE]);
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    l.iface_flags("eth1", 2, IfFlags::empty(), &["10.1.0.1/24"]);
    l.configure("protocol fake f { ipv4; interfaces; }");
    let h: Vec<_> = hooks().into_iter().filter(|h| h.contains("eth") || h.contains("addr")).collect();
    assert_eq!(h, ["f: iface eth0 up+create", "f: addr 10.0.0.1 up+create", "f: iface eth1 create"]);
}

/// Interface with a master, or another VRF.
fn device(l: &mut Lab, name: &str, index: u32, flags: IfFlags, master_index: u32) {
    l.run(|core| {
        let i = core.if_update(IfaceUpdate {
            name: name.into(),
            index,
            flags,
            mtu: 1500,
            master_index,
            lladdr: MacAddr::default(),
            attrs: None,
        });
        core.if_end_partial_update(&i);
    });
    l.settle();
}

#[test]
fn vrf() {
    let mut l = Lab::new(&[&FAKE]);
    l.configure("protocol fake a { ipv4; interfaces; vrf \"red\"; }
        protocol fake b { ipv4; interfaces; vrf default; }
        protocol fake c { ipv4; interfaces; }");
    hooks();
    device(&mut l, "red", 10, UP | IfFlags::VRF, 0);
    device(&mut l, "eth0", 1, UP, 10);
    device(&mut l, "eth1", 2, UP, 0);
    let h = hooks_with("iface");
    assert_eq!(
        h,
        [
            "a: iface red up",
            "c: iface red up",
            "a: iface eth0 up",
            "c: iface eth0 up",
            "b: iface eth1 up",
            "c: iface eth1 up"
        ]
    );
    assert!(l.cli("show protocols all a").contains("  VRF:            red\n"));
    assert!(l.cli("show protocols all b").contains("  VRF:            default\n"));
}

/// A given interface may be outside of the VRF, for example in a static route
/// which leaks to another one.
#[test]
fn neighbors_on_an_interface_of_another_vrf() {
    let mut l = Lab::new(&[&FAKE]);
    device(&mut l, "red", 10, UP | IfFlags::VRF, 0);
    device(&mut l, "eth0", 1, UP, 0);
    l.configure("protocol fake f { ipv4; vrf \"red\";
        neighbor :: dev \"eth0\" sticky;
        neighbor 10.0.0.2 dev \"eth0\" onlink sticky;
        neighbor :: dev \"eth1\" sticky; }");
    let up = |name: &str| vec![format!("f: neighbor :: Host on {name}")];
    let both_up = vec!["f: neighbor :: Host on eth0".to_owned(), "f: neighbor 10.0.0.2 Site on eth0".to_owned()];
    assert_eq!(hooks_with("neighbor"), [both_up.clone(), vec!["f: neighbor :: lost".to_owned()]].concat());
    device(&mut l, "eth0", 1, IfFlags::empty(), 0);
    assert_eq!(hooks_with("neighbor"), ["f: neighbor :: lost", "f: neighbor 10.0.0.2 lost"]);
    device(&mut l, "eth0", 1, UP, 0);
    assert_eq!(hooks_with("neighbor"), both_up);
    // It appears later, and then it moves.
    device(&mut l, "eth1", 2, UP, 0);
    assert_eq!(hooks_with("neighbor"), up("eth1"));
    device(&mut l, "eth1", 2, UP, 10);
    assert_eq!(hooks_with("neighbor").last(), up("eth1").first());
    device(&mut l, "eth1", 2, UP, 0);
    assert_eq!(hooks_with("neighbor").last(), up("eth1").first());
}

#[test]
fn listing() {
    let mut l = lab("protocol fake f { ipv4; }");
    l.iface("eth0", 1, &["10.0.0.1/24", "10.0.1.1/24", "2001:db8::1/64", "fe80::1/64"]);
    l.iface_flags("eth1", 2, IfFlags::ADMIN_UP, &[]);
    assert_eq!(
        l.cli("show interfaces"),
        "1001-eth0 up (index=1)\n\
         1004-\tPtP Multicast AdminUp LinkUp MTU=1500\n\
         1003-\t10.0.0.1/24 (Preferred, scope site)\n \
         \t10.0.1.1/24 (scope site)\n \
         \t2001:db8::1/64 (Preferred, scope univ)\n \
         \tfe80::1/64 (Preferred, scope link)\n\
         1001-eth1 up (index=2)\n\
         1004-\tPtP AdminUp LinkDown MTU=1500\n\
         0000 \n"
    );
    assert_eq!(
        l.cli("show interfaces summary"),
        "2005-Interface  State  IPv4 address       IPv6 address\n\
         1005-eth0       up     10.0.0.1/24        2001:db8::1/64\n \
         eth1       up                        \n\
         0000 \n"
    );
}

#[test]
fn dumps() {
    let mut l = lab("protocol fake f { ipv4; neighbor 10.0.0.2 sticky; neighbor 10.9.0.2 sticky; }");
    l.iface("eth0", 1, &["10.0.0.1/24", "10.0.1.1/32"]);
    let out = Dump::text(|out| {
        l.core.if_dump_all(out);
        l.core.neigh_dump_all(out);
    });
    assert_eq!(
        out,
        "Known network interfaces:\n\
         IF1: eth0 UP ADMIN-UP LINK-UP MC MTU=1500\n\
         \t10.0.0.1, net 10.0.0.0/24 bc 10.0.0.255 -> :: PRIMARY\n\
         \t10.0.1.1, net 10.0.1.1/32 bc :: -> :: HOST\n\
         Router ID: 0a000001\n\
         Known neighbors:\n\
         10.0.0.2 eth0 [] f scope site STICKY\n\
         10.9.0.2 [] [] f scope ? STICKY\n\
         \n"
    );
}

/// Interfaces chosen by a list of patterns, the first match decides.
#[test]
fn patterns() {
    let mut l = lab("protocol fake f { ipv4; }");
    let eth0 = l.iface("eth0", 1, &["10.0.0.1/24", "192.168.1.1/24"]);
    let eth1 = l.iface("eth1.5", 2, &["2001:db8::1/64"]);
    let (addrs, addrs6) = (eth0.addrs.borrow().clone(), eth1.addrs.borrow().clone());
    for (text, i, a, found) in [
        ("\"eth0\"", &eth0, None, Some(0)),
        ("\"eth*\"", &eth1, None, Some(0)),
        ("\"eth?\"", &eth1, None, None),
        ("-\"eth0\", \"*\"", &eth0, None, None),
        ("-\"eth0\", \"*\"", &eth1, None, Some(0)),
        // A prefix needs an address.
        ("192.168.0.0/16", &eth0, None, None),
        ("192.168.0.0/16", &eth0, Some(&addrs[0]), None),
        ("192.168.0.0/16", &eth0, Some(&addrs[1]), Some(0)),
        ("\"eth1*\" 192.168.0.0/16", &eth0, Some(&addrs[1]), None),
        ("-192.168.0.0/16, \"eth0\"", &eth0, Some(&addrs[1]), None),
        ("-192.168.0.0/16, \"eth0\"", &eth0, Some(&addrs[0]), Some(0)),
        ("\"x\"; \"eth0\"; \"*\"", &eth0, None, Some(1)),
        // This is not a restriction, not even to the family.
        ("0.0.0.0/0", &eth0, None, Some(0)),
        ("0.0.0.0/0", &eth1, Some(&addrs6[0]), Some(0)),
        ("-\"eth1*\" ::/0, 0.0.0.0/0", &eth0, Some(&addrs[0]), Some(0)),
        ("-\"eth1*\" ::/0, 0.0.0.0/0", &eth1, None, None),
        ("\"x\"; \"eth0\"; \"*\"", &eth1, None, Some(2)),
    ] {
        let patts: String = text.split(';').map(|t| format!("pattern {t}; ")).collect();
        l.configure(&format!("protocol fake f {{ ipv4; {patts} }}"));
        let cf = l.proto("f").cf.clone();
        let patts = &cf.spec::<FakeConfig>().patterns;
        assert_eq!(patts.iter().position(|p| p.matches(i, a.map(|a| &**a))), found, "{text} {}", i.name);
    }
}
