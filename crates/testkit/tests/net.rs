//! Tests of the simulated network with protocols which exist: RIP uses UDP, OSPF raw sockets and
//! BGP connections. Labels come from static routes.

use bird_core::lib::{Btime, IpAddr};
use bird_testkit::net::{Fault, FaultKind, Net, NodeId, Quality};

const RIP: &bird_core::proto::ProtoClass = &bird_proto_rip::RIP;
const OSPF: &bird_core::proto::ProtoClass = &bird_proto_ospf::OSPF;
const BGP: &bird_core::proto::ProtoClass = &bird_proto_bgp::BGP;
const STATIC: &bird_core::proto::ProtoClass = &bird_proto_static::STATIC;

fn minutes(n: i64) -> Btime {
    Btime::secs(60 * n)
}

// Labels

/// Paths in the table `lsp4` and label routes
fn labels(paths: &str, label_routes: &str) -> String {
    format!(
        "ipv4 table lsp4; mpls domain labels; mpls table mtab;
         protocol static paths {{ ipv4 {{ table lsp4; }}; {paths} }}
         protocol static swaps {{ mpls {{ table mtab; }}; {label_routes} }}"
    )
}
/// a - b - c with paths from a to c and back
fn chain() -> (Net, [NodeId; 3]) {
    let mut net = Net::new(1);
    let nodes = [(); 3].map(|()| net.node(&[STATIC]));
    let [a, b, c] = nodes;
    let (ab, bc) = (net.link(&[a, b]), net.link(&[b, c]));
    let (to_a, to_b, to_c, back_to_b) =
        (net.addr_on(a, ab), net.addr_on(b, ab), net.addr_on(c, bc), net.addr_on(b, bc));
    let (addr_a, addr_b, addr_c) = (net.addr(a), net.addr(b), net.addr(c));
    // The next router gets no label, as it wants implicit null.
    let near = format!("route {addr_b}/32 via {to_b};");
    net.configure(a, &labels(&format!("{near} route {addr_c}/32 via {to_b} mpls 100;"), ""));
    net.configure(b, &labels("", &format!("route mpls 100 via {to_c}; route mpls 200 via {to_a};")));
    net.configure(c, &labels(&format!("route {addr_a}/32 via {back_to_b} mpls 200;"), ""));
    (net, nodes)
}
fn fault(r: Result<usize, Fault>) -> (FaultKind, NodeId) {
    let f = r.unwrap_err();
    (f.kind, f.at)
}

#[test]
fn right_paths() {
    let (mut net, [a, b, c]) = chain();
    assert_eq!(net.check_paths("lsp4"), 3);
    assert_eq!(net.walk_path(a, "lsp4", net.addr(c)).unwrap(), 3);
    assert_eq!(net.walk(a, &[], net.addr_on(b, 0)).unwrap(), b);
    // The last router may want explicit null or a label of its own, too.
    for (last, own) in [
        ("mpls 0", ""),
        ("mpls 300", "route mpls 300 via \"lo\";"),
        ("mpls 0/300", "route mpls 300 via \"lo\";"),
    ] {
        let (to_a, to_c) = (net.addr_on(a, 0), net.addr_on(c, 1));
        net.configure(
            b,
            &labels("", &format!("route mpls 100 via {to_c} {last}; route mpls 200 via {to_a};")),
        );
        net.configure(c, &labels("", own));
        assert_eq!(net.walk_path(a, "lsp4", net.addr(c)).unwrap(), 3, "{last}");
    }
    // Many routes may share a label of the first router, which leads to the path.
    let (addr_c, to_b) = (net.addr(c), net.addr_on(b, 0));
    let label = format!("route mpls 500 via {to_b} mpls 100;");
    net.configure(a, &labels(&format!("route {addr_c}/32 via \"lo\" mpls 500;"), &label));
    assert_eq!(net.walk_path(a, "lsp4", addr_c).unwrap(), 3);
}

/// A mistake in the name of a table is not taken for a network without faults.
#[test]
#[should_panic(expected = "no table lsp5")]
fn unknown_table() {
    chain().0.check_paths("lsp5");
}

#[test]
fn wrong_paths() {
    let (mut net, [a, b, c]) = chain();
    let (addr_c, to_a, to_c) = (net.addr(c), net.addr_on(a, 0), net.addr_on(c, 1));
    let path = |net: &Net| net.walk_path(a, "lsp4", addr_c);

    // Labels lead back, in a circle and in one where the stack grows.
    net.configure(b, &labels("", &format!("route mpls 100 via {to_a} mpls 101;")));
    net.lab_mut(a).configure(&labels(
        &format!("route {addr_c}/32 via 10.0.0.2 mpls 100;"),
        "route mpls 101 via 10.0.0.2 mpls 100;",
    ));
    let f = path(&net).unwrap_err();
    assert_eq!((f.kind, f.at), (FaultKind::Loop, b));
    let way = "192.0.2.1 [] -> 192.0.2.2 [100 service] -> 192.0.2.1 [101 service] -> 192.0.2.2 [100 service]";
    assert_eq!(f.to_string(), format!("Loop at the end of {way}"));
    net.lab_mut(a).configure(&labels(
        &format!("route {addr_c}/32 via 10.0.0.2 mpls 100;"),
        "route mpls 101 via 10.0.0.2 mpls 100/5000;",
    ));
    assert_eq!(fault(path(&net)).0, FaultKind::Loop);

    // The label is taken off too early.
    let (mut net, _) = chain();
    net.configure(b, &labels("", "route mpls 100 via \"lo\";"));
    assert_eq!(fault(path(&net)), (FaultKind::WrongEnd, b));
    // It would be all right for a packet of IP, which has a route from there.
    net.configure(
        b,
        &format!(
            "{} protocol static {{ ipv4; route {addr_c}/32 via {to_c}; }}",
            labels("", "route mpls 100 via \"lo\";")
        ),
    );
    assert_eq!(net.walk(a, &[], net.addr_on(b, 0)).unwrap(), b);
    assert_eq!(net.walk(b, &[100], addr_c).unwrap(), c);
    assert_eq!(fault(path(&net)), (FaultKind::WrongEnd, b));

    // A label is left which the last router does not know.
    net.configure(b, &labels("", &format!("route mpls 100 via {to_c} mpls 300;")));
    assert_eq!(fault(path(&net)), (FaultKind::UnknownLabel(300), c));
    // The same in the middle, and a route which drops packets
    net.configure(b, &labels("", ""));
    assert_eq!(fault(path(&net)), (FaultKind::UnknownLabel(100), b));
    net.configure(b, &labels("", "route mpls 100 unreachable;"));
    assert_eq!(fault(path(&net)), (FaultKind::Refused("unreachable"), b));

    // Nobody, no link and no route
    net.configure(b, &labels("", "route mpls 100 via 10.0.1.77;"));
    assert_eq!(fault(path(&net)), (FaultKind::NoNeighbor(IpAddr::parse("10.0.1.77").unwrap()), b));
    assert_eq!(net.walk_path(b, "lsp4", addr_c).unwrap_err().kind, FaultKind::NoRoute);
    net.configure(b, &labels("", &format!("route mpls 100 via {to_c};")));
    net.set_quality(1, Quality { loss: 100, ..Quality::default() });
    assert_eq!(fault(path(&net)), (FaultKind::LinkDown, b));
}

/// All equal ways are followed, and one wrong of them is enough.
#[test]
fn equal_paths() {
    let mut net = Net::new(1);
    let [a, b, c, d] = [(); 4].map(|()| net.node(&[STATIC]));
    let (ab, ac, bd, cd) = (net.link(&[a, b]), net.link(&[a, c]), net.link(&[b, d]), net.link(&[c, d]));
    let addr = net.addr(d);
    let (via_b, via_c) = (net.addr_on(b, ab), net.addr_on(c, ac));
    net.configure(a, &labels(&format!("route {addr}/32 via {via_b} mpls 100 via {via_c} mpls 200;"), ""));
    net.configure(b, &labels("", &format!("route mpls 100 via {};", net.addr_on(d, bd))));
    net.configure(c, &labels("", &format!("route mpls 200 via {};", net.addr_on(d, cd))));
    assert_eq!(net.walk_path(a, "lsp4", addr).unwrap(), 4);
    net.configure(c, &labels("", "route mpls 200 via \"lo\";"));
    assert_eq!(fault(net.walk_path(a, "lsp4", addr)), (FaultKind::WrongEnd, c));
    // The kernel does not use a next hop with a dead link.
    net.cut(ac, true);
    assert_eq!(net.walk_path(a, "lsp4", addr).unwrap(), 3);
}

#[test]
#[should_panic(
    expected = "192.0.2.3/32: WrongEnd at the end of 192.0.2.1 [] -> 192.0.2.2 [100 service] -> 192.0.2.2 [service]"
)]
fn wrong_path_of_a_table() {
    let (mut net, [_, b, _]) = chain();
    net.configure(b, &labels("", "route mpls 100 via \"lo\"; route mpls 200 via 10.0.0.1;"));
    net.check_paths("lsp4");
}

// Protocols

const FAST_RIP: &str = "protocol rip r { ipv4 { import all; export all; };
    interface \"l*\" { update time 5; timeout time 20; garbage time 10; }; interface \"lo\" { passive; }; }";

fn all_reach(net: &Net, count: usize) -> bool {
    (0..count).all(|from| (0..count).all(|to| net.walk(from, &[], net.addr(to)) == Ok(to)))
}

/// Datagrams to a group, over a lossy network of several routers
#[test]
fn rip() {
    let mut net = Net::new(2);
    let nodes: Vec<_> = (0..4).map(|_| net.node(&[RIP, STATIC])).collect();
    let lan = net.link(&nodes);
    let far = net.node(&[RIP, STATIC]);
    let link = net.link(&[nodes[3], far]);
    for l in [lan, link] {
        net.set_quality(l, Quality { loss: 30, delay: 10..200 });
    }
    for n in 0..5 {
        let own = format!("protocol static {{ ipv4; route {}/32 via \"lo\"; }}", net.addr(n));
        net.configure(n, &format!("{own} {FAST_RIP}"));
    }
    let time = net.run_until("routes to all", minutes(5), |net| all_reach(net, 5));
    assert!(time < minutes(2), "{time}");
    net.restart(far);
    assert!(!all_reach(&net, 5));
    net.run_until("routes to all after a restart", minutes(5), |net| all_reach(net, 5));
}

/// Both versions of OSPF. The third one does not use a loopback without a link-local address.
fn ospf(net: &Net, n: NodeId, more: &str) -> String {
    let area = |more: &str| {
        format!(
            "tick 1; area 0 {{ {more} interface \"lo\" {{ stub; }};
             interface \"l*\" {{ hello 1; dead count 4; retransmit 2; wait 2; }}; }};"
        )
    };
    let (v2, v3) = (area(""), area(&format!("stubnet {}/128;", net.addr6(n))));
    format!(
        "protocol ospf v2 o2 {{ ipv4 {{ import all; }}; {v2} }}
         protocol ospf v3 o3 {{ ipv6 {{ import all; }}; {v3} }} {more}"
    )
}
fn all_reach6(net: &Net, count: usize) -> bool {
    (0..count).all(|from| (0..count).all(|to| net.walk(from, &[], net.addr6(to)) == Ok(to)))
}

/// Raw sockets for both versions: a ring where links and a router fail
#[test]
fn ospf_ring() {
    let mut net = Net::new(3);
    let nodes: Vec<_> = (0..4).map(|_| net.node(&[OSPF])).collect();
    let links: Vec<_> = (0..4).map(|i| net.link(&[nodes[i], nodes[(i + 1) % 4]])).collect();
    for n in 0..4 {
        let text = ospf(&net, n, "");
        net.configure(n, &text);
    }
    let all = |net: &Net| all_reach(net, 4) && all_reach6(net, 4);
    net.run_until("routes to all", minutes(1), all);
    // LSAs are not changed again for some seconds.
    net.run(Btime::secs(20));
    // With the carrier lost, new ways are there at once; without a notice, after the dead time.
    net.cut(links[0], true);
    let time = net.run_until("another way", minutes(1), all);
    assert!(time < Btime::secs(3), "{time}");
    net.cut(links[0], false);
    net.run(Btime::secs(20));
    net.set_quality(links[2], Quality { loss: 100, ..Quality::default() });
    assert!(!all(&net));
    let time = net.run_until("another way", minutes(1), all);
    assert!((Btime::secs(3)..Btime::secs(8)).contains(&time), "{time}");
    net.restart(nodes[1]);
    net.run_until("routes to all", minutes(2), all);
}

/// Failures at random; when all is repaired, everybody reaches everybody.
#[test]
fn random_networks() {
    let number =
        |name: &str, default| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
    let seed = number("SEED", 0);
    for seed in seed..seed + number("COUNT", 4) {
        let mut net = Net::new(seed);
        let count = 3 + seed as usize % 5;
        for _ in 0..count {
            net.node(&[OSPF]);
        }
        // A tree and some more links, one of them for three routers
        for n in 1..count {
            net.link(&[n, (n * 7 + seed as usize) % n]);
        }
        net.link(&[0, 1, 2]);
        net.link(&[count - 1, 0]);
        for n in 0..count {
            let text = ospf(&net, n, "");
            net.configure(n, &text);
        }
        for _ in 0..number("ROUNDS", 2) {
            for _ in 0..6 {
                net.random_event();
                net.run(Btime::secs(5));
            }
            net.repair();
            net.run_until("routes to all", minutes(3), |net| all_reach(net, count) && all_reach6(net, count));
        }
    }
}

// Connections

fn is_up(net: &Net, n: NodeId) -> bool {
    net.lab(n).state("b") == "up"
}
/// BGP between loopbacks of the ends of a chain, which know the way by OSPF
struct Session {
    net: Net,
    ends: [NodeId; 2],
}
impl Session {
    fn new(middle: usize, routes: usize) -> Session {
        let mut net = Net::new(4);
        let nodes: Vec<_> = (0..middle + 2).map(|_| net.node(&[OSPF, BGP, STATIC])).collect();
        for n in nodes.windows(2) {
            net.link(n);
        }
        let ends = [nodes[0], nodes[middle + 1]];
        for n in &nodes[1..=middle] {
            let text = ospf(&net, *n, "");
            net.configure(*n, &text);
        }
        let list: String =
            (0..routes).map(|i| format!("route 10.{}.{}.0/24 blackhole;", 100 + i / 256, i % 256)).collect();
        for (own, other, routes) in [(ends[0], ends[1], list), (ends[1], ends[0], String::new())] {
            let bgp = format!(
                "protocol static {{ ipv4; {routes} }}
                 protocol bgp b {{ local {} as 65000; neighbor {} as 65000; hold time 60; connect delay time 1; connect retry time 5; error wait time 1, 5;
                    ipv4 {{ import all; export where source = RTS_STATIC; }}; }}",
                net.addr(own),
                net.addr(other)
            );
            let text = ospf(&net, own, &bgp);
            net.configure(own, &text);
        }
        Session { net, ends }
    }
    fn is_up(&self) -> bool {
        self.ends.iter().all(|n| is_up(&self.net, *n))
    }
    /// Routes received by the second end
    fn routes(net: &Net, n: NodeId) -> usize {
        net.lab(n).routes("master4").iter().filter(|r| r.contains("[b]")).count()
    }
}

#[test]
fn bgp_over_two_routers() {
    let mut s = Session::new(2, 5000);
    let end = s.ends[1];
    for l in 0..3 {
        s.net.set_quality(l, Quality { loss: 20, delay: 10..100 });
    }
    s.net.run_until("all routes", minutes(5), |net| Session::routes(net, end) == 5000);
    assert!(s.is_up());
    // A short failure of the way does not matter.
    s.net.repair();
    s.net.run(minutes(1));
    s.net.lab_mut(end).log();
    s.net.cut(1, true);
    s.net.run(Btime::secs(8));
    s.net.cut(1, false);
    s.net.run(Btime::secs(40));
    assert!(s.is_up());
    let log = s.net.lab_mut(end).log();
    assert!(!log.iter().any(|m| m.contains("b: ")), "{log:?}");
    // A longer one ends the session.
    s.net.cut(1, true);
    s.net.run(minutes(2));
    assert!(!s.is_up());
    s.net.cut(1, false);
    s.net.run_until("all routes again", minutes(5), |net| Session::routes(net, end) == 5000);
}

#[test]
fn ends_of_connections() {
    let mut s = Session::new(1, 10);
    let [a, b] = s.ends;
    s.net.run_until("a session", minutes(2), |net| is_up(net, a) && is_up(net, b));
    // Closed by one side after a message
    s.net.lab_mut(b).log();
    s.net.lab_mut(a).command("disable b");
    s.net.run(Btime::secs(1));
    let log = s.net.lab_mut(b).log();
    assert!(log.iter().any(|m| m.contains("Administrative shutdown")), "{log:?}");
    // Nobody waits for connections now, so they are refused.
    s.net.run(Btime::secs(10));
    let state = s.net.cli(b, "show protocols all b");
    assert!(state.contains("Connection refused"), "{state}");
    s.net.lab_mut(a).command("enable b");
    s.net.run_until("a session again", minutes(2), |net| is_up(net, a) && is_up(net, b));
    // After a loss of power, the other side finds out when it sends something.
    s.net.lab_mut(b).log();
    s.net.restart(a);
    let time = s.net.run_until("the end of the old session", minutes(2), |net| !is_up(net, b));
    assert!(time < Btime::secs(65), "{time}");
    s.net.run_until("a session with the new daemon", minutes(2), |net| is_up(net, a) && is_up(net, b));
}
