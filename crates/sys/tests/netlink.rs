//! Exchange of messages with the real kernel, in a network namespace.

use bird_lib::{IpAddr, NetAddr};
use bird_sys::netlink::bridge::{dump_fdb, dump_vlans, update_vlan, FdbOp, VlanState};
use bird_sys::netlink::link::{dump_addrs, dump_links};
use bird_sys::netlink::route::{
    delete_nexthop, dump_nexthops, dump_routes, get_nexthop, RTAX_MTU, RTPROT_BIRD,
};
use bird_sys::netlink::*;
use bird_sys::netns_tests;
use bird_sys::testns::{cmd, try_cmd};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

fn socket() -> NlSocket {
    let s = NlSocket::open().unwrap();
    s.set_strict_check().unwrap();
    s
}
fn dump(s: &mut NlSocket, r: Request) -> Vec<Event> {
    let mut v = vec![];
    s.dump(r, |m| v.extend(Event::parse(m).unwrap())).unwrap();
    assert!(s.take_warnings().is_empty());
    v
}
fn links(s: &mut NlSocket) -> Vec<Link> {
    let link = |e| match e {
        Event::Link { new: true, link } => link,
        e => panic!("{e:?}"),
    };
    dump(s, dump_links()).into_iter().map(link).collect()
}
fn index(name: &str) -> u32 {
    links(&mut socket()).iter().find(|l| l.name == name).unwrap_or_else(|| panic!("no {name}")).index
}
fn routes(s: &mut NlSocket, family: Family, table: u32) -> Vec<Route> {
    let route = |e| match e {
        Event::Route { new: true, route } => route,
        e => panic!("{e:?}"),
    };
    dump(s, dump_routes(Some((family, table)))).into_iter().map(route).collect()
}
fn ip(s: &str) -> IpAddr {
    IpAddr::parse(s).unwrap()
}
fn net(s: &str) -> NetAddr {
    let (a, l) = s.split_once('/').unwrap();
    match ip(a) {
        a if a.is_ip4() => NetAddr::ip4(a.to_ip4(), l.parse().unwrap()),
        a => NetAddr::ip6(a.to_ip6(), l.parse().unwrap()),
    }
}
fn via(gw: &str, ifindex: u32) -> RouteNexthop {
    RouteNexthop { gw: ip(gw), ifindex, ..Default::default() }
}
fn route(n: &str, table: u32, priority: u32, nexthops: Vec<RouteNexthop>) -> Route {
    Route { priority, nexthops: nexthops.into(), ..Route::new(net(n), table) }
}
/// The kernel must have just this route in its table.
#[track_caller]
fn check_only(s: &mut NlSocket, want: &Route) {
    let got = routes(s, want.family().unwrap(), want.table);
    let want = want.clone().as_reported();
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].same_dest(&want) && got[0].same_attrs(&want), "\n got {:?}\nwant {want:?}", got[0]);
    assert_eq!((&got[0].net, got[0].priority), (&want.net, want.priority));
    assert_eq!(got[0].protocol, bird_sys::netlink::route::RTPROT_BIRD);
}
/// Notifications in the order in which they come
struct Listener {
    socket: EventSocket,
    /// Received together with the last one
    waiting: VecDeque<Event>,
}
impl Listener {
    fn new(groups: &[u32]) -> Listener {
        let socket = EventSocket::open().unwrap();
        groups.iter().for_each(|g| socket.join(*g).unwrap());
        Listener { socket, waiting: VecDeque::new() }
    }
}
/// The next notification of the kind.
#[track_caller]
fn wait_for(l: &mut Listener, what: impl Fn(&Event) -> bool) -> Event {
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        while let Some(e) = l.waiting.pop_front() {
            if what(&e) {
                return e;
            }
        }
        match l.socket.receive() {
            Events::Msgs(msgs) => l.waiting.extend(msgs.filter_map(|m| Event::parse(&m).unwrap())),
            Events::None => std::thread::sleep(Duration::from_millis(5)),
            e => panic!("{e:?}"),
        }
    }
    panic!("no notification");
}

netns_tests! {

fn links_and_addresses() {
    let mut events = Listener::new(&[libc::RTNLGRP_LINK, libc::RTNLGRP_IPV4_IFADDR, libc::RTNLGRP_IPV6_IFADDR]);
    cmd("ip link add red type vrf table 100");
    cmd("ip link add d0 address 02:00:00:00:00:01 mtu 1400 type dummy");
    cmd("ip link set d0 master red up");
    cmd("ip link add br0 type bridge vlan_filtering 1");
    cmd("ip link add vx0 type vxlan id 77 local 192.0.2.1 dstport 4789 nolearning");
    cmd("ip addr add 10.0.0.1/24 brd + dev d0");
    cmd("ip addr add 10.1.0.1 peer 10.1.0.2 dev d0");
    cmd("ip -6 addr add 2001:db8::1/64 dev d0 nodad");

    let mut s = socket();
    let list = links(&mut s);
    let find = |n: &str| list.iter().find(|l| l.name == n).unwrap();
    let d0 = find("d0");
    assert_eq!((d0.mtu, d0.master, &d0.kind), (1400, find("red").index, &LinkKind::Other));
    assert_eq!(d0.mac.unwrap().0, [2, 0, 0, 0, 0, 1]);
    assert_ne!(d0.flags & libc::IFF_UP as u32, 0);
    assert_eq!(find("lo").mac, None);
    assert_eq!(find("red").kind, LinkKind::Vrf);
    assert_eq!(find("br0").kind, LinkKind::Bridge { vlan_filtering: Some(true), default_pvid: Some(1) });
    let vxlan = VxlanInfo { id: Some(77), learning: Some(false), local: Some(ip("192.0.2.1")) };
    assert_eq!(find("vx0").kind, LinkKind::Vxlan(vxlan));

    let mut addrs = dump(&mut s, dump_addrs(true));
    addrs.extend(dump(&mut s, dump_addrs(false)));
    let has = |local: &str, address: &str, brd: Option<&str>, prefix_len| {
        addrs.iter().any(|e| match e {
            Event::Addr { new: true, addr: a } => {
                a.index == d0.index
                    // Local address is missing when it is the same.
                    && a.local.or(a.address) == Some(ip(local))
                    && a.address == Some(ip(address))
                    && a.broadcast == brd.map(ip)
                    && a.prefix_len == prefix_len
            }
            e => panic!("{e:?}"),
        })
    };
    assert!(has("10.0.0.1", "10.0.0.1", Some("10.0.0.255"), 24), "{addrs:?}");
    assert!(has("10.1.0.1", "10.1.0.2", None, 32), "{addrs:?}");
    assert!(has("2001:db8::1", "2001:db8::1", None, 64), "{addrs:?}");

    let e = wait_for(&mut events, |e| matches!(e, Event::Link { link, .. } if link.name == "vx0"));
    assert_eq!(e, Event::Link { new: true, link: find("vx0").clone() });
    wait_for(&mut events, |e| matches!(e, Event::Addr { new: true, addr } if !addr.v4));
    cmd("ip addr del 10.0.0.1/24 dev d0");
    wait_for(&mut events, |e| matches!(e, Event::Addr { new: false, addr } if addr.v4));
    cmd("ip link del d0");
    wait_for(&mut events, |e| matches!(e, Event::Link { new: false, link } if link.name == "d0"));
}

fn ipv4_routes() {
    cmd("ip link add d0 type dummy");
    cmd("ip link add d1 type dummy");
    cmd("ip addr add 10.0.0.1/24 dev d0");
    cmd("ip addr add 10.0.1.1/24 dev d1");
    cmd("ip link set d0 up");
    cmd("ip link set d1 up");
    let (d0, d1) = (index("d0"), index("d1"));
    let mut s = socket();

    let mut r = route("192.0.2.0/24", 1000, 32, vec![via("10.0.0.2", d0)]);
    s.request(r.install_request(RouteOp::Add)).unwrap();
    check_only(&mut s, &r);
    assert_eq!(s.request(r.install_request(RouteOp::Add)).unwrap_err().errno, libc::EEXIST);

    r.nexthops = vec![via("10.0.1.2", d1), RouteNexthop { weight: 4, ..via("10.0.0.2", d0) }].into();
    r.nexthops.push(RouteNexthop { onlink: true, ..via("172.16.0.1", d1) });
    r.metrics = vec![(RTAX_MTU, Metric::Num(1300)), (16, Metric::Text("reno".into()))].into();
    r.prefsrc = Some(ip("10.0.0.1"));
    r.realm = 9;
    s.request(r.install_request(RouteOp::Replace)).unwrap();
    check_only(&mut s, &r);

    r.metrics = vec![(RTAX_MTU, Metric::Num(1_000_000)), (10, Metric::Num(64))].into();
    (r.ty, r.scope) = (libc::RTN_UNREACHABLE, libc::RT_SCOPE_LINK);
    s.request(r.install_request(RouteOp::Replace)).unwrap();
    check_only(&mut s, &r);

    // Another metric is another route.
    let other = route("192.0.2.0/24", 1000, 33, vec![via("10.0.0.3", d0)]);
    s.request(other.install_request(RouteOp::Replace)).unwrap();
    assert_eq!(routes(&mut s, Family::Ip4, 1000).len(), 2);
    s.request(r.delete_request()).unwrap();
    check_only(&mut s, &other);
    assert_eq!(s.request(r.delete_request()).unwrap_err().errno, libc::ESRCH);
    // The other table is separate.
    assert!(routes(&mut s, Family::Ip4, 1001).is_empty());

    // One of routes with the same metric.
    cmd("ip route append 192.0.2.0/24 via 10.0.0.4 dev d0 metric 33 table 1000 proto static");
    let list = routes(&mut s, Family::Ip4, 1000);
    assert_eq!(list.len(), 2);
    let foreign = list.iter().find(|r| r.nexthops[0].gw == ip("10.0.0.4")).unwrap();
    s.request(foreign.delete_exact_request()).unwrap();
    check_only(&mut s, &other);
}

/// The kernel compares next hops one after another in their order.
fn deletion_of_any_received_route() {
    cmd("ip link add d0 type dummy");
    cmd("ip link add d1 type dummy");
    cmd("ip addr add 10.0.0.1/24 dev d0");
    cmd("ip addr add 10.0.1.1/24 dev d1");
    cmd("ip link set d0 up");
    cmd("ip link set d1 up");
    let mut added = vec![
        ("192.0.2.0/24", "nexthop via 10.0.1.2 dev d1 weight 5 nexthop via 10.0.0.2 dev d0"),
        ("192.0.2.0/25", "nexthop via 10.0.0.2 realm 3 dev d0 nexthop via 10.0.1.2 realm 4 dev d1"),
        ("192.0.2.0/26", "nexthop via 10.0.1.2 dev d1 onlink nexthop dev d0 nexthop via inet6 fe80::1 dev d0"),
        ("192.0.2.0/27", "dev d0 realm 7 mtu 1400 src 10.0.1.1"),
        ("prohibit 192.0.2.0/28", ""),
        ("throw 192.0.2.0/29", ""),
        ("2001:db8::/48", "nexthop via fe80::2 dev d1 weight 5 nexthop via fe80::1 dev d0"),
        ("blackhole 2001:db8:1::/48", ""),
    ];
    if try_cmd("ip nexthop add id 1 via 10.0.0.2 dev d0").0 {
        cmd("ip nexthop add id 2 via 10.0.1.2 dev d1");
        cmd("ip nexthop add id 10 group 2,5/1");
        cmd("ip nexthop add id 3 via fe80::1 dev d0");
        added.extend([("192.0.2.0/30", "nhid 1"), ("192.0.2.0/31", "nhid 10"), ("2001:db8:2::/48", "nhid 3")]);
    }
    let mut s = socket();
    for (net, how) in added {
        cmd(&format!("ip route add {net} metric 32 table 1000 proto bird {how}"));
        let family = if net.contains(':') { Family::Ip6 } else { Family::Ip4 };
        let list = routes(&mut s, family, 1000);
        assert_eq!(list.len(), 1, "{net}");
        let result = s.request(list[0].delete_exact_request());
        assert!(result.is_ok() && routes(&mut s, family, 1000).is_empty(), "{net}: {result:?}\n{list:?}");
    }
}

fn ipv6_routes() {
    cmd("ip link add d0 type dummy");
    cmd("ip link set d0 up");
    let d0 = index("d0");
    let mut s = socket();
    let mut r = route("2001:db8:1::/48", 1000, 32, vec![via("fe80::1", d0)]);
    s.request(r.install_request(RouteOp::Add)).unwrap();
    check_only(&mut s, &r);
    r.nexthops = vec![via("fe80::3", d0), RouteNexthop { weight: 2, ..via("fe80::2", d0) }].into();
    r.metrics = vec![(RTAX_MTU, Metric::Num(1300))].into();
    s.request(r.install_request(RouteOp::Replace)).unwrap();
    check_only(&mut s, &r);
    s.request(r.delete_request()).unwrap();
    assert!(routes(&mut s, Family::Ip6, 1000).is_empty());

    // Default metric.
    let mut r = route("::/0", 1000, 0, vec![]);
    r.ty = libc::RTN_BLACKHOLE;
    s.request(r.install_request(RouteOp::Add)).unwrap();
    check_only(&mut s, &r);
    s.request(r.delete_request()).unwrap();
    assert!(routes(&mut s, Family::Ip6, 1000).is_empty());

    let sadr = NetAddr::sadr(ip("2001:db8:1::").to_ip6(), 48, ip("2001:db8:2::").to_ip6(), 64);
    let r = Route { nexthops: vec![via("fe80::1", d0)].into(), ..Route::new(sadr, 1000) };
    match s.request(r.install_request(RouteOp::Add)) {
        Ok(()) => {
            check_only(&mut s, &r);
            s.request(r.delete_request()).unwrap();
            assert!(routes(&mut s, Family::Ip6, 1000).is_empty());
        }
        // Kernel without CONFIG_IPV6_SUBTREES.
        Err(e) => assert_eq!(e.errno, libc::EINVAL, "{e}"),
    }
}

fn errors_are_explained() {
    cmd("ip link set lo up");
    let mut s = socket();
    let r = route("192.0.2.0/24", 254, 32, vec![via("10.99.0.2", 1)]);
    let e = s.request(r.install_request(RouteOp::Add)).unwrap_err();
    assert_eq!((e.errno, e.to_string().as_str()), (libc::ENETUNREACH, "Nexthop has invalid gateway"));
    // The answer to the next request is not confused with the previous one.
    let mut r = route("192.0.2.0/24", 254, 32, vec![]);
    r.ty = libc::RTN_BLACKHOLE;
    s.request(r.install_request(RouteOp::Add)).unwrap();
    assert!(s.take_warnings().is_empty());
}

fn own_changes_of_routes_are_not_reported() {
    for c in ["ip link set lo up", "ip link add d0 type dummy", "ip link set d0 up"] {
        cmd(c);
    }
    let mut events = Listener::new(&[libc::RTNLGRP_IPV4_ROUTE, libc::RTNLGRP_IPV6_ROUTE, libc::RTNLGRP_LINK]);
    let mut s = socket();
    events.socket.ignore_own_changes(s.port(), RTPROT_BIRD, &[(Family::Ip4, 254), (Family::Ip6, 254)]).unwrap();
    let mut r = route("192.0.2.0/24", 254, 32, vec![]);
    r.ty = libc::RTN_BLACKHOLE;
    s.request(r.install_request(RouteOp::Add)).unwrap();
    s.request(r.delete_request()).unwrap();
    // Our routes changed by somebody else
    cmd("ip route add blackhole 203.0.113.0/24 proto bird");
    cmd("ip route del blackhole 203.0.113.0/24");
    // The kernel makes routes for the addresses of the new interface, sometimes as late as now.
    let of_bird = |e: &Event| matches!(e, Event::Route { route, .. } if route.protocol == RTPROT_BIRD);
    for is_new in [true, false] {
        let e = wait_for(&mut events, of_bird);
        assert!(matches!(&e, Event::Route { new, route } if *new == is_new && route.net == net("203.0.113.0/24")), "{e:?}");
    }
    // The kernel removes routes of an interface, which is known already.
    cmd("ip -6 route add 2001:db8:1::/48 dev d0 proto bird");
    cmd("ip -6 route add 2001:db8:2::/48 dev d0 proto static");
    cmd("ip link set d0 down");
    let of_docs = |e: &Event| matches!(e, Event::Route { route, .. } if route.net.to_string().starts_with("2001:db8:"));
    let mut seen = vec![];
    while seen.len() < 3 {
        match wait_for(&mut events, of_docs) {
            Event::Route { new, route } => seen.push((new, route.net.to_string())),
            _ => unreachable!(),
        }
    }
    let text = |new, n: &str| (new, n.to_string());
    assert_eq!(seen, [text(true, "2001:db8:1::/48"), text(true, "2001:db8:2::/48"), text(false, "2001:db8:2::/48")]);
    // Other messages caused by anybody pass.
    cmd("ip link set lo down");
    wait_for(&mut events, |e| matches!(e, Event::Link { .. }));
}

/// Another daemon with its own tables is not heard, but other programs are heard as always.
fn routes_of_other_daemons_are_not_reported() {
    cmd("ip link set lo up");
    let mut events = Listener::new(&[libc::RTNLGRP_IPV4_ROUTE, libc::RTNLGRP_IPV6_ROUTE]);
    let change = |n: &str, table: u32, protocol: &str| {
        let family = if n.contains(':') { "-6" } else { "-4" };
        cmd(&format!("ip {family} route add blackhole {n} table {table} proto {protocol}"));
        (n.to_string(), table)
    };
    let mut mark = 10;
    let mut watch = |tables: &[(Family, u32)], list: &[(&str, u32)]| {
        events.socket.ignore_own_changes(socket().port(), RTPROT_BIRD, tables).unwrap();
        for (n, table) in list {
            change(n, *table, "bird");
        }
        // A new route of another program, which is always heard
        mark += 1;
        let last = change("192.0.2.0/24", mark, "static");
        let mut seen = vec![];
        loop {
            match wait_for(&mut events, |e| matches!(e, Event::Route { .. })) {
                Event::Route { route, .. } => seen.push((route.net.to_string(), route.table)),
                _ => unreachable!(),
            }
            if seen.last() == Some(&last) {
                seen.pop();
                return seen;
            }
        }
    };
    let found = |n: &str, table| (n.to_string(), table);
    assert_eq!(watch(&[], &[("10.1.0.0/16", 254)]), []);
    let list = [("10.2.0.0/16", 254), ("10.3.0.0/16", 100), ("3000:2::/32", 254), ("3000:3::/32", 100), ("10.4.0.0/16", 1000)];
    let tables = [(Family::Ip4, 254), (Family::Ip6, 100), (Family::Ip6, 1000)];
    assert_eq!(watch(&tables, &list), [found("10.2.0.0/16", 254), found("3000:3::/32", 100)]);
    // Large numbers look the same.
    let list = [("10.5.0.0/16", 1000), ("10.6.0.0/16", 2000), ("10.7.0.0/16", 253), ("3000:7::/32", 1000)];
    assert_eq!(watch(&[(Family::Ip4, 1000)], &list), [found("10.5.0.0/16", 1000), found("10.6.0.0/16", 2000)]);
    // As many as can be told apart, and more
    let many = |n: u32| (1..=n).map(|i| (Family::Ip6, i)).collect::<Vec<_>>();
    assert_eq!(watch(&many(200), &[("10.8.0.0/16", 254), ("3000:8::/32", 200)]), [found("3000:8::/32", 200)]);
    assert_eq!(watch(&many(201), &[("10.9.0.0/16", 254)]), [found("10.9.0.0/16", 254)]);
}

fn own_entries_of_bridges_are_not_reported() {
    for c in ["ip link add br0 type bridge", "ip link add d0 type dummy", "ip link set d0 master br0 up"] {
        cmd(c);
    }
    let mut events = EventSocket::open().unwrap();
    events.join(libc::RTNLGRP_NEIGH).unwrap();
    events.ignore_own_changes(socket().port(), RTPROT_BIRD, &[]).unwrap();
    for what in ["add", "del"] {
        cmd(&format!("/sbin/bridge fdb {what} 02:00:00:00:00:01 dev d0 master extern_learn"));
        // The database of the device itself
        cmd(&format!("/sbin/bridge fdb {what} 02:00:00:00:00:02 dev d0 self"));
        cmd(&format!("ip neigh {what} 192.0.2.1 lladdr 02:00:00:00:00:03 dev d0"));
        cmd(&format!("/sbin/bridge fdb {what} 02:00:00:00:00:04 dev d0 master static"));
        let e = match events.receive() {
            Events::Msgs(mut msgs) => Event::parse(&msgs.next().unwrap()).unwrap(),
            _ => panic!("nothing was received"),
        };
        assert!(matches!(&e, Some(Event::Fdb { new, fdb }) if *new == (what == "add") && fdb.mac.0[5] == 4), "{e:?}");
        while !matches!(events.receive(), Events::None) {}
    }
}

fn batches_of_requests() {
    cmd("ip link set lo up");
    let mut s = socket();
    let blackhole = |i: u32| {
        let mut r = route(&format!("10.0.{i}.0/24"), 254, 32, vec![]);
        r.ty = libc::RTN_BLACKHOLE;
        r
    };
    let mut batch = Batch::default();
    assert_eq!(s.request_all(&mut batch), []);
    for i in [1, 2, 1, 3] {
        batch.push(blackhole(i).install_request(RouteOp::Add)).unwrap();
    }
    batch.push(blackhole(9).delete_request()).unwrap();
    assert_eq!((batch.len(), batch.size() % 4), (5, 0));
    let errors: Vec<_> = s.request_all(&mut batch).iter().map(|(i, e)| (*i, e.errno)).collect();
    assert_eq!(errors, [(2, libc::EEXIST), (4, libc::ESRCH)]);
    assert!(batch.is_empty());
    // The last one is done, and a request of its own gets the right answer.
    batch.push(blackhole(9).delete_request()).unwrap();
    batch.push(blackhole(4).install_request(RouteOp::Add)).unwrap();
    assert_eq!(s.request_all(&mut batch).len(), 1);
    assert_eq!(s.request(blackhole(4).install_request(RouteOp::Add)).unwrap_err().errno, libc::EEXIST);
    s.request(blackhole(4).delete_request()).unwrap();
    // More than fits to the memory for answers of the kernel
    for i in 10..210 {
        batch.push(blackhole(i).install_request(RouteOp::Add)).unwrap();
    }
    assert_eq!(s.request_all(&mut batch), []);
    assert!(s.take_warnings().is_empty());
    assert_eq!(cmd("ip route show table main").lines().count(), 203);
}

fn overrun_is_reported() {
    cmd("ip link set lo up");
    let mut events = Listener::new(&[libc::RTNLGRP_IPV4_ROUTE]);
    // The limit of the system cannot be exceeded in a user namespace, but smaller sizes can be set.
    if let Err(e) = events.socket.set_rx_buffer(1 << 28) {
        assert_eq!(e.raw_os_error(), Some(libc::EPERM));
    }
    events.socket.set_rx_buffer(8192).unwrap();
    let mut s = socket();
    let request = |s: &mut NlSocket, i: u32, add: bool| {
        let mut r = route("10.0.0.0/32", 254, i + 1, vec![]);
        r.ty = libc::RTN_BLACKHOLE;
        s.request(if add { r.install_request(RouteOp::Add) } else { r.delete_request() }).unwrap();
    };
    let mut overrun = false;
    for i in 0..200 {
        request(&mut s, i, true);
    }
    loop {
        match events.socket.receive() {
            Events::Msgs(_) => {}
            Events::Overrun => overrun = true,
            Events::None => break,
            e => panic!("{e:?}"),
        }
    }
    assert!(overrun);
    // Later notifications are received again.
    request(&mut s, 0, false);
    wait_for(&mut events, |e| matches!(e, Event::Route { new: false, .. }));
}

fn routes_with_nexthop_objects() {
    cmd("ip link set lo up");
    cmd("ip link add d0 type dummy");
    cmd("ip addr add 10.0.0.1/24 dev d0");
    cmd("ip link set d0 up");
    let d0 = index("d0");
    let mut events = Listener::new(&[libc::RTNLGRP_NEXTHOP]);
    if !try_cmd("ip nexthop add id 1 via 10.0.0.2 dev d0").0 {
        eprintln!("the kernel does not support next hop objects");
        return;
    }
    cmd("ip nexthop add id 2 via 10.0.0.3 dev d0");
    cmd("ip nexthop add id 3 blackhole");
    cmd("ip nexthop add id 10 group 1,5/2");
    cmd("ip route add 192.0.2.0/24 nhid 10");
    let mut s = socket();
    let mut get = |id| s.get(get_nexthop(id), |m| Event::parse(m).unwrap());
    let obj = |id, obj| Ok(Some(Event::Nexthop { id, obj: Some(obj) }));
    assert_eq!(get(1), obj(1, NexthopObject::Single(via("10.0.0.2", d0))));
    assert_eq!(get(3), obj(3, NexthopObject::Blackhole));
    assert_eq!(get(10), obj(10, NexthopObject::Group(vec![(1, 4), (2, 0)])));
    assert_eq!(get(99).unwrap_err().errno, libc::ENOENT);
    let r = routes(&mut s, Family::Ip4, 254).into_iter().find(|r| r.nh_id.is_some()).unwrap();
    assert_eq!((r.nh_id, r.net), (Some(10), net("192.0.2.0/24")));
    cmd("ip nexthop del id 1");
    wait_for(&mut events, |e| *e == Event::Nexthop { id: 1, obj: None });
}

/// Objects made by requests of ours, and routes which refer to them
fn own_nexthop_objects() {
    cmd("ip link set lo up");
    if !try_cmd("ip nexthop add id 1 dev lo").0 {
        eprintln!("the kernel does not support next hop objects");
        return;
    }
    let mut s = socket();
    let mut events = Listener::new(&[libc::RTNLGRP_NEXTHOP]);
    events.socket.ignore_own_changes(s.port(), RTPROT_BIRD, &[]).unwrap();
    let lo = RouteNexthop { ifindex: index("lo"), ..RouteNexthop::default() };
    let object = |id, family, object| Nexthop { id, family, protocol: RTPROT_BIRD, object };
    let single = |id, family| object(id, Some(family), NexthopObject::Single(lo.clone()));
    let group = object(1001, None, NexthopObject::Group(vec![(1, 4), (1000, 0)]));
    let ours = [single(1000, Family::Ip4), group, single(1002, Family::Ip6)];
    for n in &ours {
        s.request(n.create_request()).unwrap();
        assert_eq!(s.request(n.create_request()).unwrap_err().errno, libc::EEXIST);
    }
    let mut list = vec![];
    s.dump(dump_nexthops(), |m| list.extend(Nexthop::parse(m.data).unwrap())).unwrap();
    assert_eq!(list.iter().filter(|n| n.protocol == RTPROT_BIRD).cloned().collect::<Vec<_>>(), ours);
    assert!(list.len() == 4 && list[0].id == 1, "{list:?}");

    // One request replaces a route by another object, and the kernel shows the number in both modes.
    for (n, family, ids) in [("192.0.2.0/24", Family::Ip4, [1000, 1001]), ("2001:db8::/32", Family::Ip6, [1002, 1002])] {
        for (mode, id) in ids.into_iter().enumerate() {
            std::fs::write("/proc/sys/net/ipv4/nexthop_compat_mode", mode.to_string()).unwrap();
            let r = Route { nh_id: Some(id), ..route(n, 254, 32, vec![]) };
            s.request(r.install_request(if mode == 0 { RouteOp::Add } else { RouteOp::Replace })).unwrap();
            let got: Vec<_> = routes(&mut s, family, 254).into_iter().filter(|g| g.net == r.net).collect();
            assert!(got.len() == 1 && got[0].same_dest(&r) && got[0].nh_id == Some(id), "{got:?}");
        }
    }
    // The kernel removes the routes together with the object.
    for n in ours.iter().rev() {
        s.request(delete_nexthop(n.id)).unwrap();
        assert_eq!(s.request(delete_nexthop(n.id)).unwrap_err().errno, libc::ENOENT);
    }
    assert!(routes(&mut s, Family::Ip4, 254).is_empty());
    // Only changes of others are reported.
    cmd("ip nexthop del id 1");
    assert_eq!(wait_for(&mut events, |_| true), Event::Nexthop { id: 1, obj: None });
}

fn bridges() {
    cmd("ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0");
    cmd("ip link add d0 address 02:00:00:00:00:03 type dummy");
    cmd("ip link add vx0 type vxlan dstport 4789 nolearning external");
    cmd("ip link set d0 master br0 up");
    cmd("ip link set vx0 master br0 up");
    cmd("ip link set dev vx0 type bridge_slave vlan_tunnel on");
    cmd("ip link set br0 up");
    let (br0, d0, vx0) = (index("br0"), index("d0"), index("vx0"));
    let mut events = Listener::new(&[libc::RTNLGRP_NEIGH, libc::RTNLGRP_LINK]);
    let mut s = socket();

    let mut set_vlan = |port, vid, old, new| {
        for r in update_vlan(port, vid, old, new) {
            s.request(r.request).unwrap();
        }
    };
    let none = VlanState::default();
    let tunnel = |vni| VlanState { member: Some(0), vni: Some(vni) };
    (10..13).for_each(|v| set_vlan(d0, v, none, VlanState { member: Some(0), vni: None }));
    set_vlan(vx0, 10, none, tunnel(1000));
    set_vlan(vx0, 10, tunnel(1000), tunnel(1001));
    let ports = dump(&mut s, dump_vlans());
    let port = |i| {
        let p = ports.iter().find_map(|e| match e {
            Event::Vlans { new: true, port } if port.ifindex == i => Some(port.clone()),
            _ => None,
        });
        p.unwrap_or_else(|| panic!("{ports:?}"))
    };
    assert_eq!(port(d0).master, br0);
    assert_eq!(port(d0).vlans.iter().map(|v| v.vid).collect::<Vec<_>>(), [10, 11, 12]);
    assert_eq!(port(vx0).tunnels.iter().map(|t| (t.vid, t.vni)).collect::<Vec<_>>(), [(10, 1001)]);
    wait_for(&mut events, |e| matches!(e, Event::Vlans { new: true, port } if port.ifindex == vx0 && !port.tunnels.is_empty()));

    let mac = |b| bird_lib::MacAddr([2, 0, 0, 0, 0, b]);
    let mut port_entry = Fdb {
        mac: mac(1),
        vid: 10,
        ifindex: d0,
        master: None,
        own: false,
        kind: FdbKind::External,
        dst: None,
        vni: None,
        src_vni: None,
        nh_id: None,
    };
    let tunnel_entry = Fdb {
        mac: mac(2),
        vid: 0,
        ifindex: vx0,
        own: true,
        dst: Some(ip("192.0.2.9")),
        vni: Some(1001),
        src_vni: Some(1001),
        ..port_entry.clone()
    };
    s.request(port_entry.request(FdbOp::Add)).unwrap();
    s.request(tunnel_entry.request(FdbOp::Add)).unwrap();
    let fdb: Vec<Fdb> = dump(&mut s, dump_fdb(br0))
        .into_iter()
        .map(|e| match e {
            Event::Fdb { new: true, fdb } => fdb,
            e => panic!("{e:?}"),
        })
        .collect();
    port_entry.master = Some(br0);
    assert!(fdb.contains(&port_entry), "{fdb:#?}");
    assert!(fdb.iter().any(|f| f.mac == mac(3) && f.vid == 0 && f.kind == FdbKind::Local));
    let own = fdb.iter().find(|f| f.mac == mac(2)).unwrap_or_else(|| panic!("{fdb:#?}"));
    assert_eq!((own.dst, own.own, own.kind), (tunnel_entry.dst, true, FdbKind::External));

    s.request(port_entry.request(FdbOp::Delete)).unwrap();
    wait_for(&mut events, |e| matches!(e, Event::Fdb { new: false, fdb } if fdb.mac == mac(1)));
}

}
