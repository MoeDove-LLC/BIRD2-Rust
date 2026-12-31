//! Link states in networks of several daemons: everybody has the same records of an area, and they are
//! those which a new reader would get, whatever has happened before.

use bird_core::lib::{Btime, IpAddr};
use bird_core::linkstate::{LsKey, LsNode, SidValue};
use bird_core::proto::ProtoClass;
use bird_testkit::net::{Net, NodeId};
use bird_testkit::segments::{Segments, SEGMENTS};
use std::collections::BTreeMap;
use std::rc::Rc;

const CLASSES: &[&ProtoClass] = &[&bird_proto_ospf::OSPF, &SEGMENTS];

type Records = BTreeMap<(u32, LsKey), Rc<LsNode>>;

fn seconds(n: i64) -> Btime {
    Btime::secs(n)
}

/// `areas` has interfaces of areas; `more` are options of OSPF.
fn config(net: &Net, n: NodeId, areas: &str, more: &str, segments: &str) -> String {
    let i = n + 1;
    format!(
        "protocol ospf v2 o {{ tick 1; traffic engineering; {more} {areas} }}
         protocol segments s {{ igp \"o\"; global labels {} size 1000; local labels 15000 size 100;
             adjacency labels 15000; prefix {}/32 index {i}; bandwidth {}; {segments} }}",
        16000 + 1000 * i,
        net.addr(n),
        1000 * i,
    )
}
const TIMERS: &str = "hello 1; dead count 4; retransmit 2; wait 2;";
fn area(id: u32, ifaces: &str) -> String {
    format!(
        "area {id} {{ interface \"lo\" {{ stub; }}; interface {ifaces} {{ {TIMERS} te metric {}; }}; }};",
        id + 7
    )
}

fn records(net: &Net, n: NodeId) -> Records {
    let areas = net.lab(n).core.ls_areas();
    areas.flat_map(|(a, t)| t.nodes().map(move |x| ((a.area, x.key), x.clone()))).collect()
}
/// Neighbors by areas, interfaces and addresses
fn neighbors(net: &Net, n: NodeId) -> BTreeMap<(u32, String, IpAddr), u32> {
    let areas = net.lab(n).core.ls_areas();
    areas.flat_map(|(a, t)| t.neighbors().map(move |(i, x, r)| ((a.area, i.name.clone(), x), r))).collect()
}
/// What the reader has made of the messages about changes
fn told(net: &Net, n: NodeId) -> Records {
    let core = &net.lab(n).core;
    core.proto_ref::<Segments>(net.lab(n).proto("s").id).expect("the reader runs").records.clone()
}
fn of_area(records: &Records, area: u32) -> Vec<Rc<LsNode>> {
    records.iter().filter(|(k, _)| k.0 == area).map(|(_, n)| n.clone()).collect()
}
/// Differences between two sets of records in words
fn difference(a: &[Rc<LsNode>], b: &[Rc<LsNode>]) -> String {
    let only = |a: &[Rc<LsNode>], b: &[Rc<LsNode>]| {
        a.iter().filter(|x| !b.contains(x)).map(|x| format!("{x:#?}\n")).collect::<String>()
    };
    format!("only here:\n{}only there:\n{}", only(a, b), only(b, a))
}
fn assert_same(what: &str, a: &[Rc<LsNode>], b: &[Rc<LsNode>], net: &Net) {
    assert!(a == b, "{what}\n{}\n{}", difference(a, b), net.events());
}

/// The records are those which new readers get, and those which readers were told.
fn check_history(net: &mut Net, count: usize) {
    let list = |r: Records| r.into_values().collect::<Vec<_>>();
    let old: Vec<_> = (0..count).map(|n| list(records(net, n))).collect();
    let old_neighbors: Vec<_> = (0..count).map(|n| neighbors(net, n)).collect();
    for (n, old) in old.iter().enumerate() {
        assert_same(&format!("messages of router {n}"), &list(told(net, n)), old, net);
        net.lab_mut(n).command("disable s");
        assert_eq!(net.lab(n).core.ls_areas().count(), 0);
    }
    net.run(seconds(10));
    // Their wishes come back, too.
    (0..count).for_each(|n| _ = net.lab_mut(n).command("enable s"));
    net.run(seconds(30));
    for (n, old) in old.iter().enumerate() {
        assert_same(&format!("new records of router {n}"), &list(records(net, n)), old, net);
        assert_eq!(neighbors(net, n), old_neighbors[n], "router {n}\n{}", net.events());
    }
}
/// Everybody has the same records of an area.
fn check_all(net: &mut Net, members: &[(u32, Vec<NodeId>)]) {
    let all: Vec<_> = (0..count(members)).map(|n| records(net, n)).collect();
    for (area, nodes) in members {
        let first = of_area(&all[nodes[0]], *area);
        for n in nodes {
            assert_same(
                &format!("area {area} of routers {} and {n}", nodes[0]),
                &first,
                &of_area(&all[*n], *area),
                net,
            );
        }
    }
}
fn count(members: &[(u32, Vec<NodeId>)]) -> usize {
    members.iter().flat_map(|(_, m)| m).max().map_or(0, |n| n + 1)
}

/// A chain and a network with a designated router. All that is announced comes back in the records.
#[test]
fn everything_is_announced() {
    let mut net = Net::new(1);
    let nodes: Vec<_> = (0..4).map(|_| net.node(CLASSES)).collect();
    let (ptp, lan) = (net.link(&[0, 1]), net.link(&[1, 2, 3]));
    for n in 0..4 {
        let more = if n == 3 { "mapping 10.9.0.0/24 index 200 size 50; stack limit 5;" } else { "" };
        let text = config(&net, n, &area(0, "\"l*\""), "", more);
        net.configure(n, &text);
    }
    net.run(seconds(40));
    let members = [(0, nodes.clone())];
    check_all(&mut net, &members);
    let all = of_area(&records(&net, 0), 0);
    assert_eq!(all.len(), 5);
    let addrs: Vec<_> = (0..4).map(|n| net.addr(n).to_ip4().0).collect();
    let router = |n: usize| addrs[n];
    let of = |n: usize| all.iter().find(|x| x.key == LsKey::Router(router(n))).unwrap();
    let LsKey::Network { dr, id } = all[4].key else { panic!("{:?}", all[4].key) };
    let dr = (1..4).find(|n| router(*n) == dr).unwrap();
    assert_eq!(id, net.addr_on(dr, lan).to_ip4().0);
    for n in &nodes {
        let x = of(*n);
        assert!(x.reachable && x.te_addr == net.addr(*n));
        let sr = x.sr.as_ref().unwrap();
        assert_eq!(sr.global.label(1), Some(17001 + 1000 * *n as u32));
        assert_eq!(sr.max_depth, (*n == 3).then_some(5));
        let own = x.prefixes.iter().find(|p| p.net.prefix() == net.addr(*n)).unwrap();
        assert_eq!(own.sids[0].sid, SidValue::Index(*n as u32 + 1));
        assert_eq!(x.prefixes.len(), if *n == 3 { 2 } else { 1 });
        for l in &x.links {
            let te = l.te.as_ref().unwrap();
            assert_eq!((te.metric, te.bandwidth.unreserved[7]), (Some(7), 1000.0 * (*n as f32 + 1.0)));
        }
        // A label for each neighbor, wherever it is
        let ends: Vec<_> = x.links.iter().flat_map(|l| &l.sids).map(|s| s.neighbor).collect();
        let mut expected: Vec<_> = match n {
            0 => vec![1],
            1 => vec![0, 2, 3],
            2 => vec![1, 3],
            _ => vec![1, 2],
        };
        expected.sort_by_key(|e| ends.iter().position(|x| *x == router(*e)));
        assert_eq!(ends, expected.iter().map(|e| router(*e)).collect::<Vec<_>>());
    }
    assert_eq!((of(0).links[0].local, of(0).links[0].remote), (net.addr_on(0, ptp), net.addr_on(1, ptp)));
    check_history(&mut net, 4);

    // Neighbors can be found by the gateways of routes.
    let core = &net.lab(2).core;
    let dev = core.if_find_by_name(&net.iface(lan)).unwrap();
    for n in [1, 3] {
        assert_eq!(core.ls_neighbor("o", &dev, net.addr_on(n, lan)), Some(router(n)));
    }
    assert_eq!(core.ls_neighbor("o", &dev, net.addr_on(0, ptp)), None);
}

/// A router which fails without a word stays in the database for an hour, but it is not reachable.
#[test]
fn failed_router() {
    let mut net = Net::new(1);
    (0..3).for_each(|_| _ = net.node(CLASSES));
    let links = [net.link(&[0, 1]), net.link(&[1, 2])];
    for n in 0..3 {
        let text = config(&net, n, &area(0, "\"l*\""), "", "");
        net.configure(n, &text);
    }
    net.run(seconds(20));
    let key = |net: &Net| (0, LsKey::Router(net.addr(2).to_ip4().0));
    assert!(records(&net, 0)[&key(&net)].reachable);
    net.cut(links[1], true);
    net.run(seconds(20));
    for n in [0, 1] {
        let r = &records(&net, n)[&key(&net)];
        assert!(!r.reachable && r.sr.is_some(), "{r:?}");
    }
    check_history(&mut net, 2);
    net.run(seconds(3700));
    assert!(!records(&net, 0).contains_key(&key(&net)));
    check_history(&mut net, 2);
}

/// Border routers have the same records of an area as routers inside.
#[test]
fn more_areas() {
    let mut net = Net::new(1);
    (0..4).for_each(|_| _ = net.node(CLASSES));
    // 0 -(1)- 1 -(0)- 2 -(2)- 3
    (0..3).for_each(|i| _ = net.link(&[i, i + 1]));
    let areas = [
        area(1, "\"l0\""),
        area(0, "\"l1\"") + &area(1, "\"l0\""),
        area(0, "\"l1\"") + &area(2, "\"l2\"").replace("{ inter", "{ nssa; inter"),
        area(2, "\"l2\"").replace("{ inter", "{ nssa; inter"),
    ];
    for (n, areas) in areas.iter().enumerate() {
        let text = config(&net, n, areas, "", "");
        net.configure(n, &text);
    }
    net.run(seconds(30));
    let members = [(0, vec![1, 2]), (1, vec![0, 1]), (2, vec![2, 3])];
    check_all(&mut net, &members);
    assert_eq!(
        members.iter().map(|(a, m)| of_area(&records(&net, m[0]), *a).len()).collect::<Vec<_>>(),
        [2, 2, 2]
    );
    // The loopback of a border router is in the backbone, which is the first area there.
    for ((a, m), expected) in members.iter().zip([[1, 1], [1, 0], [0, 1]]) {
        let prefixes: Vec<_> = of_area(&records(&net, m[0]), *a).iter().map(|n| n.prefixes.len()).collect();
        assert_eq!(prefixes, expected, "area {a}");
    }
    check_history(&mut net, 4);
}

/// Links and routers fail at random, options change and readers come and go. When everything is quiet
/// again, all records are right.
#[test]
fn random_changes() {
    let number =
        |name: &str, default| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
    let first = number("SEED", 0);
    for seed in first..first + number("COUNT", 6) {
        let mut net = Net::new(seed);
        let count = 3 + seed as usize % 5;
        for _ in 0..count {
            net.node(CLASSES);
        }
        for n in 1..count {
            net.link(&[n, (n * 7 + seed as usize) % n]);
        }
        net.link(&[0, 1, 2]);
        net.link(&[count - 1, 0]);
        // Two links between the same routers
        net.link(&[count - 1, 0]);
        let variant = |net: &Net, n: NodeId, i: u64| {
            let areas = area(0, "\"l*\"").replace(
                "te metric",
                ["te metric", "admin group 1, 40; srlg 5, 6; te metric", "ptp address no; te metric"]
                    [i as usize % 3],
            );
            let more = ["", "router information;", "graceful restart;", "stub router;"][i as usize / 2 % 4];
            let segments =
                ["", "mapping 10.9.0.0/24 index 200 size 50;", "stack limit 3;"][i as usize / 8 % 3];
            let text = config(net, n, &areas, more, segments);
            if i % 5 == 4 {
                text.replace("traffic engineering;", "")
            } else {
                text
            }
        };
        for n in 0..count {
            let text = variant(&net, n, seed);
            net.configure(n, &text);
        }
        let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut below = |n: u64| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            (random >> 16) % n
        };
        for _ in 0..number("ROUNDS", 4) {
            for _ in 0..6 {
                let n = below(count as u64) as usize;
                match below(4) {
                    0 => {
                        let text = variant(&net, n, below(120));
                        net.configure(n, &text);
                    }
                    1 => {
                        _ = net.lab_mut(n).command(["disable s", "enable s", "restart o"][below(3) as usize])
                    }
                    _ => net.random_event(),
                }
                net.run(Btime::millis(below(8000) as i64));
            }
            net.repair();
            for n in 0..count {
                net.lab_mut(n).command("enable s");
            }
            // The dead interval, and LSAs which must not change more often than every 5 seconds
            net.run(seconds(60));
            check_all(&mut net, &[(0, (0..count).collect())]);
            let all = records(&net, 0);
            assert!(all.values().all(|n| n.reachable), "seed {seed}: {all:#?}\n{}", net.events());
            assert_eq!(all.keys().filter(|(_, k)| matches!(k, LsKey::Router(_))).count(), count);
            check_history(&mut net, count);
        }
    }
}

/// Many reservations: LSAs are originated rarely, and nobody calculates routes.
#[test]
fn many_reservations() {
    let mut net = Net::new(1);
    (0..2).for_each(|_| _ = net.node(CLASSES));
    let link = net.link(&[0, 1]);
    for n in 0..2 {
        let text = format!("debug protocols all; {}", config(&net, n, &area(0, "\"l*\""), "", ""));
        net.configure(n, &text);
    }
    net.run(seconds(30));
    let _ = (net.lab_mut(0).log(), net.lab_mut(1).log());
    let reader = net.lab(0).proto("s").id;
    let free = |net: &Net| {
        let r = records(net, 1);
        let x = &r[&(0, LsKey::Router(net.addr(0).to_ip4().0))];
        x.links[0].te.as_ref().unwrap().bandwidth.unreserved[0]
    };
    // One of 1 octet per second is made every 100 ms.
    for i in 0..600 {
        let name = net.iface(link);
        net.lab_mut(0).run(|core| {
            let dev = core.if_find_by_name(&name).unwrap();
            let mut state = core.ls_iface(&dev);
            state.bandwidth.as_mut().unwrap().unreserved = [1000.0 - i as f32; 8];
            core.ls_set_iface(reader, &dev, state);
        });
        net.run(Btime::millis(100));
        assert!((free(&net) - (1000.0 - i as f32)).abs() < 201.0, "{i}: {}", free(&net));
    }
    net.run(seconds(31));
    assert_eq!(free(&net), 401.0);
    let count = |log: &[String], text: &str| log.iter().filter(|l| l.contains(text)).count();
    let (log0, log1) = (net.lab_mut(0).log(), net.lab_mut(1).log());
    let originated = count(&log0, "Originating LSA: Type: a00a");
    assert!((3..=12).contains(&originated), "{originated}");
    assert_eq!(count(&log0, "routing table calculation") + count(&log1, "routing table calculation"), 0);
}

/// A router restarts gracefully: its neighbors keep all they know, and it announces the same again.
#[test]
fn graceful_restart() {
    let mut net = Net::new(1);
    (0..3).for_each(|_| _ = net.node(CLASSES));
    (0..2).for_each(|i| _ = net.link(&[i, i + 1]));
    for n in 0..3 {
        let text = config(&net, n, &area(0, "\"l*\""), "graceful restart;", "");
        net.configure(n, &text);
    }
    // The first link of the router comes up as the last one, so its LSAs do not have the first numbers.
    net.cut(0, true);
    net.run(seconds(20));
    net.cut(0, false);
    net.run(seconds(30));
    let (old, iface) = (records(&net, 0), net.iface(0));
    let is_neighbor = |net: &Net| {
        let core = &net.lab(0).core;
        let dev = core.if_find_by_name(&iface).unwrap();
        core.ls_neighbor("o", &dev, net.addr_on(1, 0)).is_some()
    };
    net.restart_gracefully(1);
    let is_same = |net: &Net| records(net, 0) == old && is_neighbor(net);
    for i in 0..3000 {
        assert!(is_same(&net), "{i}: {}", difference(&of_area(&old, 0), &of_area(&records(&net, 0), 0)));
        net.run(Btime::millis(20));
    }
    check_all(&mut net, &[(0, vec![0, 1, 2])]);
    check_history(&mut net, 3);
}
