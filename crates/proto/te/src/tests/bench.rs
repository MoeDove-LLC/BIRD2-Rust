//! Speed in large networks. Run it by
//! `cargo test --release -p bird-te bench -- --ignored --nocapture`

use super::*;
use std::time::{Duration, Instant};

/// Routers in a ring with additional links between random ones, 10.0.0.0/30 and so on.
fn network(routers: u32, links: u32) -> Vec<LsNode> {
    let mut nodes: Vec<_> = (1..=routers).map(|r| LsNode::new(LsKey::Router(r))).collect();
    let mut seed = 1u64;
    let mut random = |n: u32| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as u32 % n
    };
    for n in 0..links {
        let a = if n < routers { n } else { random(routers) };
        let b = if n < routers { (n + 1) % routers } else { (a + 1 + random(routers - 1)) % routers };
        let address = |side: u32| IpAddr::from(Ip4(0x0a00_0000 + n * 4 + side));
        for (x, y, side) in [(a, b, 1), (b, a, 2)] {
            let te = TeAttrs {
                metric: Some(1 + random(1000)),
                groups: [random(8)].into_iter().collect(),
                srlg: vec![n % 100],
                bandwidth: Bandwidth {
                    maximum: 1e9,
                    reservable: 1e9,
                    unreserved: [random(10) as f32 * 1e8; 8],
                },
                delay: Some(random(10_000)),
            };
            nodes[x as usize].links.push(LsLink {
                local: address(side),
                remote: address(3 - side),
                te: Some(Box::new(te)),
                ..LsLink::new(LsKey::Router(y + 1), 1 + random(100))
            });
        }
    }
    nodes
}

/// Routers in a row with shortcuts, where more hops are always cheaper. So the cheapest way to each
/// router is another one for every number of hops.
fn row(routers: u32) -> Vec<LsNode> {
    let mut nodes: Vec<_> = (1..=routers).map(|r| LsNode::new(LsKey::Router(r))).collect();
    for length in [1, 2, 4, 8, 16, 32, 64] {
        for a in 1..=routers.saturating_sub(length) {
            for (x, y) in [(a, a + length), (a + length, a)] {
                nodes[x as usize - 1].links.push(LsLink::new(LsKey::Router(y), length * length));
            }
        }
    }
    nodes
}

/// Mean time of different calculations in the best of several rounds.
fn time(name: &str, limit: Duration, mut f: impl FnMut(u32)) {
    const EACH: u32 = 20;
    let mut round = || {
        let start = Instant::now();
        (0..EACH).for_each(&mut f);
        start.elapsed() / EACH
    };
    let best = (0..10).map(|_| round()).min().unwrap();
    println!("{name:<38} {:>9.1} us", best.as_secs_f64() * 1e6);
    assert!(best < limit, "{name} is too slow: {best:?}");
}

/// Resident memory of the process in kB.
fn memory() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find_map(|l| l.strip_prefix("VmRSS:"));
    line.and_then(|l| l.split_whitespace().next()?.parse().ok()).unwrap_or(0)
}

/// The limits are rough and for a debug build on a busy computer.
fn run(routers: u32, links: u32) {
    println!("{routers} routers, {links} links");
    let limit = |us_of_router: u32| Duration::from_micros(us_of_router as u64 * routers as u64);
    let before = memory();
    let nodes = network(routers, links);
    let records = memory().saturating_sub(before);
    let mut world = World::new();
    world.put(nodes.iter().cloned());
    // The database gets copies of the records.
    println!("memory: records {records} kB, graph {} kB", memory().saturating_sub(before + 2 * records));
    let ix = |g: &Graph, n: u32| g.find(LsKey::Router(1 + n % routers)).unwrap();

    time("graph from the database", limit(50), |_| drop(Graph::new(world.topology())));
    let graph = world.graph.clone();
    let none = Avoid::default();
    time("tree", limit(20), |i| drop(graph.borrow().tree(ix(&graph.borrow(), i), Metric::Igp, &none)));
    time("reverse tree", limit(20), |i| {
        graph.borrow().reverse_tree(ix(&graph.borrow(), i), Metric::Igp, &none);
    });
    let mut world_of_row = World::new();
    world_of_row.put(row(routers));
    let row = world_of_row.graph.borrow();
    let any = GroupRules::default();
    let hard = demand(ix(&row, 0), ix(&row, routers - 1), &any, &none);
    let start = Instant::now();
    assert_eq!(row.path(&hard).map(|p| p.links.len()), Ok(255));
    let elapsed = start.elapsed();
    println!("{:<38} {:>9.1} us", "path with the hardest limit of hops", elapsed.as_secs_f64() * 1e6);
    assert!(elapsed < limit(1000), "a limit of hops is too slow: {elapsed:?}");

    let groups = GroupRules { exclude: [3].into_iter().collect(), ..GroupRules::default() };
    let path = |i: u32, bandwidth: f64, max_hops: u8| {
        let g = graph.borrow();
        let avoid = Avoid { srlg: vec![5], ..Avoid::default() };
        let (from, to) = (ix(&g, i), ix(&g, i * 7 + routers / 2));
        let plain = demand(from, to, &groups, &avoid);
        g.path(&Demand { metric: Metric::Te, bandwidth: Some(bandwidth), max_hops, ..plain })
    };
    let found = (0..20).filter(|i| path(*i, 2e8, 255).is_ok()).count();
    assert!(found > 15, "{found} paths");
    time("path with constraints", limit(20), |i| drop(path(i, 2e8, 255)));
    time("path with a short limit of hops", limit(100), |i| drop(path(i, 2e8, 5)));
    time("reason why there is no path", limit(20), |i| assert_eq!(path(i, 2e9, 255), Err(NoPath::Bandwidth)));
    time("list of segments", limit(20), |i| drop(path(i, 0.0, 255).map(|p| graph.borrow().segments(&p, 10))));

    // One link: another bandwidth, and a failure which both ends report.
    let area = world.area;
    let core = &mut world.lab.core;
    let mut change = |nodes: &[&LsNode], effect: Effect| {
        nodes.iter().for_each(|n| core.ls_put(area, n.key, Some(Rc::new((*n).clone()))));
        let changes = LsChanges { area, nodes: nodes.iter().map(|n| n.key).collect(), neighbors: false };
        let start = Instant::now();
        assert_eq!(graph.borrow_mut().update(core.ls_area(area), &changes), effect);
        start.elapsed()
    };
    let mut best = [Duration::MAX; 2];
    for i in 0..20 {
        let old = &nodes[i];
        let mut new = old.clone();
        new.links[0].te.as_mut().unwrap().bandwidth.unreserved[7] = i as f32;
        best[0] = best[0].min(change(&[&new], Effect::Values));
        // The first routers form a ring.
        let next = &nodes[i + 1];
        let mut other = next.clone();
        new.links.retain(|l| l.to != next.key);
        other.links.retain(|l| l.to != old.key);
        best[1] = best[1].min(change(&[&new, &other], Effect::Topology));
        change(&[old, next], Effect::Topology);
    }
    for (name, t) in ["update: bandwidth of a link", "update: a link fails"].iter().zip(best) {
        println!("{name:<38} {:>9.1} us", t.as_secs_f64() * 1e6);
        assert!(t < Duration::from_millis(1), "{name} is too slow: {t:?}");
    }
}

#[test]
fn time_in_a_network_of_500_routers() {
    run(500, 2000);
}
#[test]
#[ignore = "for measurements"]
fn bench() {
    run(500, 2000);
    run(5000, 20_000);
}
