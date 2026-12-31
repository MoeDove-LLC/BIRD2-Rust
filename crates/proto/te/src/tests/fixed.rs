//! Single rules, and records which nobody should send.

use super::*;
use std::time::{Duration, Instant};

fn router(id: u32) -> LsKey {
    LsKey::Router(id)
}
/// Router with links given by the other router and the metric.
fn node(id: u32, links: &[(u32, u32)]) -> LsNode {
    let links = links.iter().map(|(to, metric)| LsLink::new(router(*to), *metric)).collect();
    LsNode { links, te_addr: loopback(id), ..LsNode::new(router(id)) }
}
/// Links with the same metric in both directions
fn network(links: &[(u32, u32, u32)]) -> Vec<LsNode> {
    let last = links.iter().map(|l| l.0.max(l.1)).max().unwrap();
    let of = |id: u32| {
        let ours = links.iter().filter(|l| l.0 == id || l.1 == id);
        ours.map(|l| (l.0 + l.1 - id, l.2)).collect::<Vec<_>>()
    };
    (1..=last).map(|id| node(id, &of(id))).collect()
}
fn world(nodes: Vec<LsNode>) -> World {
    let mut w = World::new();
    w.put(nodes);
    w
}
fn ix(g: &Graph, id: u32) -> NodeIx {
    g.find(router(id)).unwrap()
}
fn find(g: &Graph, from: u32, to: u32, change: impl FnOnce(&mut Demand<'_>)) -> Result<Vec<u32>, NoPath> {
    let (avoid, groups) = Default::default();
    let mut demand = demand(ix(g, from), ix(g, to), &groups, &avoid);
    change(&mut demand);
    let path = g.path(&demand)?;
    let id = |n| match g.key(n) {
        Some(LsKey::Router(id)) => id,
        other => panic!("{other:?}"),
    };
    Ok(g.hops(&path).map(|h| id(h.router)).collect())
}

/// The other direction of each link of the router 1, by the place in the record of the router 2.
fn twins(ours: &[(&str, &str, u32, u32)], theirs: &[(&str, &str, u32, u32)]) -> Vec<Option<u32>> {
    let make = |id: u32, to: u32, list: &[(&str, &str, u32, u32)]| {
        let mut n = node(id, &vec![(to, 1); list.len()]);
        for (l, (local, remote, local_id, remote_id)) in n.links.iter_mut().zip(list) {
            (l.local, l.remote, l.local_id, l.remote_id) = (ip(local), ip(remote), *local_id, *remote_id);
        }
        n
    };
    // The routers come in both orders.
    let find = |order: [usize; 2]| {
        let mut w = World::new();
        let nodes = [make(1, 2, ours), make(2, 1, theirs)];
        order.iter().for_each(|i| drop(w.put([nodes[*i].clone()])));
        let g = w.graph.borrow();
        let twins: Vec<_> = g.links(ix(&g, 1)).map(|l| (l, g.twin(l))).collect();
        assert_eq!(twins.len(), ours.len(), "each link has some way back");
        assert!(twins.iter().all(|(l, t)| t.is_none_or(|t| g.twin(t) == Some(*l))));
        twins.into_iter().map(|t| t.1.map(|t| t.place)).collect::<Vec<_>>()
    };
    let [found, other] = [[0, 1], [1, 0]].map(find);
    assert_eq!(found, other);
    found
}

#[test]
fn directions_of_parallel_links() {
    let none = "::";
    // The order of addresses decides when nobody knows the other end.
    let ours = [("10.0.2.1", none, 0, 0), ("10.0.1.1", none, 0, 0)];
    assert_eq!(twins(&ours, &[("10.0.1.2", none, 0, 0), ("10.0.2.2", none, 0, 0)]), [Some(1), Some(0)]);
    // One side knows both ends.
    let theirs = [("10.0.9.9", "10.0.1.1", 7, 0), ("10.0.1.2", none, 0, 0)];
    assert_eq!(twins(&[ours[1], ours[0]], &theirs), [Some(0), Some(1)]);
    let known = [("10.0.1.1", "10.0.1.2", 0, 0), ("10.0.2.1", "10.0.2.2", 0, 0)];
    assert_eq!(twins(&known, &[("10.0.2.2", none, 0, 0)]), [None, Some(0)]);
    // Only one of two links is known to one side.
    let theirs = [("10.0.1.2", "10.0.1.1", 0, 0), ("10.0.2.2", none, 0, 0)];
    assert_eq!(twins(&[ours[1], ours[0]], &theirs), [Some(0), Some(1)]);
    // Two links failed in one direction each.
    assert_eq!(twins(&known[..1], &[("10.0.2.2", "10.0.2.1", 0, 0)]), [None]);
    // Without addresses, or with one address for all of them
    let numbers = [(none, none, 5, 8), (none, none, 6, 9)];
    assert_eq!(twins(&numbers, &[(none, none, 9, 6), (none, none, 8, 5)]), [Some(1), Some(0)]);
    assert_eq!(twins(&numbers, &[(none, none, 9, 6)]), [None, Some(0)]);
    let same = [("10.9.9.1", "10.9.9.2", 5, 8), ("10.9.9.1", "10.9.9.2", 6, 9)];
    let theirs = [("10.9.9.2", "10.9.9.1", 9, 6), ("10.9.9.2", "10.9.9.1", 8, 5)];
    assert_eq!(twins(&same, &theirs), [Some(1), Some(0)]);
    assert_eq!(twins(&[(none, none, 5, 0)], &[(none, none, 8, 0)]), [Some(0)]);
}

/// Fewer hops, then lower router IDs and addresses.
#[test]
fn choice_of_equal_paths() {
    let w = world(network(&[(1, 2, 1), (2, 5, 1), (1, 3, 1), (3, 5, 1), (1, 4, 1), (4, 5, 1)]));
    assert_eq!(find(&w.graph.borrow(), 1, 5, |_| {}), Ok(vec![2, 5]));
    let w = world(network(&[(1, 2, 1), (2, 3, 1), (3, 5, 1), (1, 4, 2), (4, 5, 1)]));
    assert_eq!(find(&w.graph.borrow(), 1, 5, |_| {}), Ok(vec![4, 5]));
    let mut nodes = network(&[(1, 2, 3), (1, 2, 3)]);
    for (n, side) in nodes.iter_mut().zip(1..) {
        n.links[0].local = ip(&format!("10.0.2.{side}"));
        n.links[1].local = ip(&format!("10.0.1.{side}"));
    }
    let w = world(nodes);
    let g = w.graph.borrow();
    let demand = |to| {
        let mut path = None;
        find(&g, 1, to, |d| path = g.path(d).ok()).unwrap();
        g.hops(&path.unwrap()).map(|h| h.addr).collect::<Vec<_>>()
    };
    assert_eq!(demand(2), [ip("10.0.1.2")]);
}

/// The same for two networks between two routers. The better one gets a higher number in the graph,
/// so the way through it is found when the router was already reached.
#[test]
fn choice_of_equal_networks() {
    let lan = |n: u32| LsKey::Network { dr: 2, id: n };
    let router = |id| LsNode { links: [9, 5].map(|n| LsLink::new(lan(n), 1)).to_vec(), ..node(id, &[]) };
    let mut w = World::new();
    w.put([router(2)]);
    w.put([router(1)]);
    w.put([9, 5].map(|n| LsNode {
        links: [1, 2].map(|r| LsLink::new(LsKey::Router(r), 0)).to_vec(),
        ..LsNode::new(lan(n))
    }));
    let g = w.graph.borrow();
    let mut first = None;
    find(&g, 1, 2, |d| first = g.end(g.path(d).unwrap().links[0])).unwrap();
    assert_eq!(first.and_then(|n| g.key(n)), Some(lan(5)));
}

#[test]
fn effects_of_changes() {
    let nodes = network(&[(1, 2, 10), (2, 3, 10), (3, 1, 30)]);
    let mut w = world(nodes.clone());
    assert_eq!(find(&w.graph.borrow(), 1, 3, |_| {}), Ok(vec![2, 3]));
    let mut n = nodes[1].clone();
    n.links[0].te = Some(Box::new(TeAttrs { metric: Some(100), ..TeAttrs::default() }));
    n.links[1].te = n.links[0].te.clone();
    assert_eq!(w.put([n.clone()]), [Effect::Values]);
    assert_eq!(find(&w.graph.borrow(), 1, 3, |d| d.metric = Metric::Te), Ok(vec![3]));
    assert_eq!(find(&w.graph.borrow(), 1, 3, |_| {}), Ok(vec![2, 3]));
    // The same record is not even published.
    assert_eq!(w.put([n.clone()]), []);
    n.links[1].metric = 50;
    assert_eq!(w.put([n.clone()]), [Effect::Topology]);
    assert_eq!(find(&w.graph.borrow(), 1, 3, |_| {}), Ok(vec![3]));
    n.reachable = false;
    assert_eq!(w.put([n]), [Effect::Topology]);
    assert_eq!(find(&w.graph.borrow(), 1, 2, |_| {}), Err(NoPath::Unreachable));
    assert_eq!(w.remove(router(2)), [Effect::Topology]);
    assert_eq!(find(&w.graph.borrow(), 1, 2, |_| {}), Err(NoPath::UnknownRouter));
    // Records of a router whose changes cancel each other
    let area = w.area;
    w.lab.core.ls_put(area, router(3), None);
    assert_eq!(w.put([nodes[2].clone()]), [Effect::Nothing]);
    w.lab.core.ls_remove_area(area);
    w.lab.settle();
    assert_eq!(w.effects.take(), [Effect::Topology]);
    assert_eq!(w.graph.borrow().find(router(1)), None);
}

/// Somebody floods LSAs of routers which do not exist, with links to others.
#[test]
fn memory_of_unknown_routers() {
    let mut w = world(network(&[(1, 2, 10)]));
    for i in 0..1000 {
        w.put([node(1, &[(2, 10), (100 + i, 1)]), node(5000 + i, &[(9000 + i, 1), (1, 1)])]);
        w.remove(router(5000 + i));
    }
    w.put([node(1, &[(2, 10)])]);
    let g = w.graph.borrow();
    assert!(g.nodes.len() < 10, "{}", g.nodes.len());
    assert_eq!(find(&g, 1, 2, |_| {}), Ok(vec![2]));
    assert!(g.find(router(9000)).is_none() && g.find(router(100)).is_none());
}

#[test]
fn senseless_links() {
    // Links between networks could make a circle which costs nothing.
    let lan = |n: u32| LsKey::Network { dr: 1, id: n };
    let to = |key, links: &[LsKey]| LsNode {
        links: links.iter().map(|k| LsLink::new(*k, 0)).collect(),
        ..LsNode::new(key)
    };
    let nodes = [
        to(router(1), &[lan(1), router(1)]),
        to(lan(1), &[lan(2), router(1), lan(1)]),
        to(lan(2), &[lan(1), router(2)]),
        to(router(2), &[lan(2)]),
    ];
    let w = world(nodes.to_vec());
    let g = w.graph.borrow();
    assert_eq!(find(&g, 1, 2, |_| {}), Err(NoPath::Unreachable));
    let tree = g.tree(ix(&g, 1), Metric::Igp, &Avoid::default());
    assert_eq!(tree.cost(g.find(lan(1)).unwrap()), Some(1));
    assert_eq!(tree.cost(g.find(lan(2)).unwrap()), None);
    // Numbers which belong to another graph
    let far = NodeIx(1000);
    let l = LinkIx { from: far, place: 3 };
    assert_eq!((g.key(far), g.end(l), g.twin(l)), (None, None, None));
    assert_eq!(g.tree(far, Metric::Igp, &Avoid { links: vec![l], ..Avoid::default() }).cost(ix(&g, 1)), None);
    assert_eq!(find(&g, 1, 2, |d| d.to = far), Err(NoPath::UnknownRouter));
}

/// Thousands of links between two routers, or in one of them.
#[test]
fn large_records() {
    const LINKS: u32 = 5000;
    let start = Instant::now();
    let parallel = |id: u32, to: u32| {
        let mut n = node(id, &vec![(to, 1); LINKS as usize]);
        n.links.iter_mut().for_each(|l| l.local = ip("10.0.0.1"));
        n
    };
    let mut w = world(vec![parallel(1, 2), parallel(2, 1)]);
    w.put([parallel(1, 2), node(2, &[(1, 1)]), parallel(2, 1)]);
    let tree = w.graph.borrow().tree(NodeIx(0), Metric::Igp, &Avoid::default());
    assert_eq!(tree.links(NodeIx(1)).count(), LINKS as usize);

    let star: Vec<_> = (2..LINKS).map(|i| (1, i, 1)).collect();
    let hub = node(1, &star.iter().map(|l| (l.1, 1)).collect::<Vec<_>>());
    let spokes = (2..LINKS).map(|i| node(i, &[(1, 1)]));
    let w = world(spokes.chain([hub]).collect());
    assert_eq!(find(&w.graph.borrow(), 2, 9, |_| {}), Ok(vec![1, 9]));
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
}

/// More hops than any protocol allows, and more than fit to 16 bits.
#[test]
fn long_chain() {
    const LENGTH: u32 = 70_000;
    let chain = (1..=LENGTH).map(|i| match i {
        1 => node(i, &[(2, u32::MAX)]),
        LENGTH => node(i, &[(i - 1, u32::MAX)]),
        _ => node(i, &[(i - 1, u32::MAX), (i + 1, u32::MAX)]),
    });
    let w = world(chain.collect());
    let g = w.graph.borrow();
    assert_eq!(find(&g, 1, 256, |_| {}).map(|p| p.len()), Ok(255));
    assert_eq!(find(&g, 1, 257, |_| {}), Err(NoPath::Hops));
    assert_eq!(find(&g, 1, LENGTH, |_| {}), Err(NoPath::Hops));
    let tree = g.tree(ix(&g, 1), Metric::Igp, &Avoid::default());
    assert_eq!(tree.cost(ix(&g, LENGTH)), Some((LENGTH as u64 - 1) * (u32::MAX as u64 - 1)));
}

/// Bandwidth is rounded to 24 bits in LSAs, and it may be no number at all.
#[test]
fn enough_bandwidth() {
    let free = |free: f32, wanted: f64| {
        let mut nodes = network(&[(1, 2, 1)]);
        let bandwidth =
            Bandwidth { unreserved: [free, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], ..Bandwidth::default() };
        nodes[0].links[0].te = Some(Box::new(TeAttrs { bandwidth, ..TeAttrs::default() }));
        find(&world(nodes).graph.borrow(), 1, 2, |d| d.bandwidth = Some(wanted))
    };
    const GBIT: f64 = 1e9 / 8.0;
    let left = (0..9).fold(GBIT, |left, _| left - 0.1 * GBIT) as f32;
    assert_eq!(free(left, 0.1 * GBIT), Ok(vec![2]));
    let odd = (1 << 24) as f64 + 1.0;
    assert!((odd as f32 as f64) < odd);
    assert_eq!(free(odd as f32, odd), Ok(vec![2]));
    assert_eq!(free((0.3 * GBIT) as f32, 0.3001 * GBIT), Err(NoPath::Bandwidth));
    assert_eq!(free(f32::NAN, 1.0), Err(NoPath::Bandwidth));
    assert_eq!(free(f32::NEG_INFINITY, 1.0), Err(NoPath::Bandwidth));
    assert_eq!(free(f32::NAN, 0.0), Ok(vec![2]));
}

/// A router which does not know traffic engineering is a missing piece of its topology.
#[test]
fn reservations_need_announced_links() {
    let mut nodes = network(&[(1, 2, 1), (2, 4, 1), (1, 3, 5), (3, 4, 5)]);
    for n in [0, 2, 3] {
        nodes[n].links.iter_mut().for_each(|l| l.te = Some(Default::default()));
    }
    let w = world(nodes.clone());
    let g = w.graph.borrow();
    assert_eq!(find(&g, 1, 4, |_| {}), Ok(vec![2, 4]));
    assert_eq!(find(&g, 1, 4, |d| d.bandwidth = Some(0.0)), Ok(vec![3, 4]));
    assert_eq!(find(&g, 1, 4, |d| d.bandwidth = Some(1.0)), Err(NoPath::Bandwidth));
    assert_eq!(find(&g, 2, 4, |d| d.bandwidth = Some(0.0)), Err(NoPath::Reservations));
}

#[test]
fn addresses_of_routers() {
    let mut nodes = network(&[(1, 2, 1), (2, 3, 1)]);
    // The address of the third router is the router ID of the second one.
    nodes[1].key = router(0x0a00_0001);
    nodes[0].links[0].to = nodes[1].key;
    nodes[2].links[0].to = nodes[1].key;
    nodes[2].te_addr = ip("10.0.0.1");
    nodes[1].links[1].local = ip("10.0.5.2");
    let sid = PrefixSid { algorithm: 0, flags: SidFlags::empty(), sid: SidValue::Index(1), count: 1 };
    let prefix =
        |net: &str, flags| LsPrefix { net: NetAddr::host(ip(net)), flags, sids: [sid].into_iter().collect() };
    nodes[0].prefixes = vec![
        prefix("192.0.2.100", PrefixFlags::NODE | PrefixFlags::ANYCAST),
        prefix("192.0.2.101", PrefixFlags::NODE),
        prefix("192.0.2.102", PrefixFlags::empty()),
    ];
    let w = world(nodes.clone());
    let g = w.graph.borrow();
    let of = |a: &str| g.find_router(ip(a)).and_then(|n| g.key(n));
    assert_eq!(of("10.0.0.1"), Some(router(3)));
    assert_eq!(of("192.0.2.2"), Some(nodes[1].key));
    assert_eq!(of("0.0.0.1"), Some(router(1)));
    assert_eq!(of("10.0.5.2"), Some(nodes[1].key));
    assert_eq!(of("192.0.2.101"), Some(router(1)));
    assert_eq!([of("192.0.2.100"), of("192.0.2.102"), of("::")], [None; 3]);
    drop(g);

    // The second router has restarted with another router ID, and its old record is still there.
    let mut w = w;
    nodes[1].reachable = false;
    let new = LsNode { te_addr: nodes[1].te_addr, ..node(0x0b00_0001, &[]) };
    w.put([nodes[1].clone(), new]);
    let g = w.graph.borrow();
    let of = |a: &str| g.find_router(ip(a)).and_then(|n| g.key(n));
    assert_eq!(of("192.0.2.2"), Some(router(0x0b00_0001)));
    assert_eq!(of("10.0.5.2"), Some(nodes[1].key), "nobody else has it");
}

/// Only SIDs which surely lead along the path are used.
#[test]
fn usable_sids() {
    let mut nodes = network(&[(1, 2, 1), (2, 3, 1)]);
    let sid = |algorithm, sid| PrefixSid { algorithm, flags: SidFlags::empty(), sid, count: 1 };
    for n in &mut nodes {
        let global = LabelBlocks::new([LabelBlock { start: 16000, length: 100 }]);
        n.sr =
            Some(Box::new(SrCaps { algorithms: [0, 1].into_iter().collect(), global, ..SrCaps::default() }));
    }
    let net = NetAddr::host(ip("192.0.2.3"));
    let sids = [sid(1, SidValue::Index(9)), sid(0, SidValue::Label(5000)), sid(0, SidValue::Index(3))];
    nodes[2].prefixes = vec![LsPrefix { net, flags: PrefixFlags::NODE, sids: sids.into_iter().collect() }];
    let segments = |nodes: &[LsNode]| {
        let w = world(nodes.to_vec());
        let g = w.graph.borrow();
        let mut list = None;
        find(&g, 1, 3, |d| list = g.segments(&g.path(d).unwrap(), 5)).unwrap();
        let label = |s| match s {
            Segment::Node(n) => g.node_sid(n).unwrap().1,
            Segment::Adjacency(l, n) => g.adjacency_sid(l, n).unwrap().label,
        };
        list.map(|l| l.into_iter().map(label).collect::<Vec<_>>())
    };
    assert_eq!(segments(&nodes), Some(vec![3]));
    // A router on the way which does not know shortest paths
    nodes[1].sr.as_mut().unwrap().algorithms = [1].into_iter().collect();
    assert_eq!(segments(&nodes), None);

    let adjacency = |neighbor, flags, label| AdjSid { neighbor, flags, weight: 0, label };
    nodes[0].links[0].sids = [adjacency(2, SidFlags::GROUP, 21)].into_iter().collect();
    nodes[1].links[1].sids = [adjacency(3, SidFlags::PROTECTED, 31)].into_iter().collect();
    assert_eq!(segments(&nodes), None, "a group may have other links");
    nodes[0].links[0].sids.push(adjacency(9, SidFlags::empty(), 22));
    assert_eq!(segments(&nodes), None, "another router on the same network");
    nodes[0].links[0].sids.push(adjacency(2, SidFlags::empty(), 23));
    assert_eq!(segments(&nodes), Some(vec![23, 31]));
    nodes[1].links[1].sids.push(adjacency(3, SidFlags::empty(), 32));
    assert_eq!(segments(&nodes), Some(vec![23, 32]));
}
