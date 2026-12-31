//! Selection of the best route.

use super::{update, Wire};
use crate::compare::{better, mergable, modify};
use bird_core::prelude::*;
use bird_proto_static::STATIC;

/// Sessions `b2`, `b3`... with neighbors 10.0.0.2 and so on. Each item has the AS
/// number of the neighbor and options.
fn sessions(peers: &[(u32, &str)], channel: &str) -> Wire {
    let mut config = String::new();
    for (i, (asn, options)) in peers.iter().enumerate() {
        config += &format!(
            "protocol bgp b{0} {{ local 10.0.0.1 as 65001; neighbor 10.0.0.{0} as {asn}; {options}
               ipv4 {{ import all; export none; {channel} }}; }}\n",
            i + 2
        );
    }
    Wire::new(&[&STATIC], &config)
}
/// Attributes with a path, the next hop 10.0.0.`host` and others.
fn attrs(path: &[u32], host: u8, more: &str) -> String {
    let path: String = path.iter().map(|a| format!("{a:08x}")).collect();
    let segment = if path.is_empty() { String::new() } else { format!("02{:02x}{path}", path.len() / 8) };
    format!("40010100 4002{:02x}{segment} 4003040a0000{host:02x} {more}", segment.len() / 2)
}

/// Sources of routes in the table, the best one first.
fn order(w: &Wire) -> Vec<String> {
    w.lab.routes("master4").iter().map(|r| r[r.find('[').unwrap()..].to_string()).collect()
}

/// Two routes which differ in one property: the first one is better, whatever comes
/// first.
#[test]
fn criteria() {
    let (a, b) = (65002, 65003);
    let external = [(a, ""), (b, "")];
    let same_as = [(a, ""), (a, "")];
    let internal = [(65001, ""), (65001, "")];
    let mixed = [(b, ""), (65001, "")];
    let med_metric = [(a, "med metric;"), (b, "")];
    let lp = |v: u32| format!("400504{v:08x}");
    let med = |v: u32| format!("800404{v:08x}");
    let (both, first) = (|p: &[u32]| (p.to_vec(), p.to_vec()), String::new());
    type Case<'a> = (&'a [(u32, &'a str)], &'a str, (Vec<u32>, Vec<u32>), (String, String));
    let cases: Vec<Case> = vec![
        (&internal, "LOCAL_PREF", (vec![7, 7, 7], vec![7]), (lp(200), lp(100))),
        (&external, "path", (vec![a, 7], vec![b, 7, 8]), (med(9), first.clone())),
        (&external, "origin", both(&[a]), (String::new(), "origin".into())),
        (&same_as, "MED", both(&[a]), (med(1), med(2))),
        (&same_as, "missing MED", both(&[a]), (String::new(), med(2))),
        (&med_metric, "MED metric", (vec![a], vec![b]), (med(1), med(2))),
        (&mixed, "external", both(&[b]), (String::new(), lp(100))),
        (&internal, "ORIGINATOR_ID", both(&[7]), (lp(100) + "80090401000000", lp(100))),
        (
            &internal,
            "CLUSTER_LIST",
            both(&[7]),
            (lp(100) + "80090401000000 800a0401010101", lp(100) + "80090401000000 800a080101010102020202"),
        ),
        (&external, "router ID", (vec![a], vec![b]), (med(2), med(1))),
    ];
    for (peers, name, (path1, path2), (more1, more2)) in &cases {
        for is_swapped in [false, true] {
            let mut w = sessions(peers, "");
            let mut msgs = [
                ("b2", update("", &attrs(path1, 2, more1), "180a0102")),
                ("b3", update("", &attrs(path2, 3, more2.trim_start_matches("origin")), "180a0102")),
            ];
            if more2 == "origin" {
                // Behind both lengths and the header of the attribute
                msgs[1].1[4 + 3] = 1;
            }
            if is_swapped {
                msgs.reverse();
            }
            for (name, m) in &msgs {
                w.receive(name, m).unwrap();
            }
            assert_eq!(order(&w), ["[b2]", "[b3]"], "{name} {:?}", w.lab.log());
            let table = w.lab.table("master4");
            let net = table.fib.iter().next().unwrap();
            let (x, y) = (&net.routes[0], &net.routes[1]);
            let core = &w.lab.core;
            assert!(better(core, &net.addr, x, y) && !better(core, &net.addr, y, x), "{name}");
            // Only the last criteria do not matter for multipath routes.
            let is_tie = ["ORIGINATOR_ID", "CLUSTER_LIST", "router ID"].contains(name);
            assert_eq!([mergable(core, x, y), mergable(core, y, x)], [is_tie; 2], "{name}");
        }
    }
}

#[test]
fn older_routes_and_aigp() {
    // RFC 5004: the route which is already there wins over the router ID.
    let mut w = sessions(&[(65002, "prefer older;"), (65003, "")], "");
    w.receive("b3", &update("", &attrs(&[65003], 3, ""), "180a0102")).unwrap();
    w.receive("b2", &update("", &attrs(&[65002], 2, ""), "180a0102")).unwrap();
    assert_eq!(order(&w), ["[b3]", "[b2]"]);

    // The metric behind the next hop counts too. Such routes are not mergable.
    let mut w = sessions(&[(65002, ""), (65003, "")], "aigp; cost 10;");
    let aigp = |m: u32| format!("801a0b01000b00000000{m:08x}");
    w.receive("b2", &update("", &attrs(&[65002], 2, &aigp(6)), "180a0102")).unwrap();
    w.receive("b3", &update("", &attrs(&[65003], 3, &aigp(5)), "180a0102")).unwrap();
    assert_eq!(order(&w), ["[b3]", "[b2]"]);
    let text = w.show("")[0].clone();
    assert!(text.ends_with("[b3] * (100/15) [AS65003i]"), "{text}");
    let routes = &w.lab.table("master4").fib.iter().next().unwrap().routes;
    assert!(!mergable(&w.lab.core, &routes[0], &routes[1]));
}

/// The best route has to be the same as with a complete selection in two levels,
/// whatever changes came before.
#[test]
fn deterministic_med() {
    let options = "deterministic med;";
    let peers: Vec<_> = [65002, 65002, 65003, 65003, 65001, 65001].map(|a| (a, options)).into();
    let config = "import keep filtered; import filter { if bgp_med = 5 then reject; accept; };";
    let mut w = sessions(&peers, config);
    let mut seed = 5u32;
    let mut random = |n: u32| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (seed >> 16) % n
    };
    let mut changes = 0;
    let mut last = None;
    for step in 0..3000 {
        let i = random(6) as usize;
        let name = format!("b{}", i + 2);
        let msg = if random(4) == 0 {
            update("180a0102", "", "")
        } else {
            let first = if i < 4 { peers[i].0 } else { 65002 + random(3) };
            let mut path = vec![first];
            path.extend((0..random(2)).map(|_| 7));
            let more = format!("800404{:08x}", random(6)) + if i < 4 { "" } else { "40050400000064" };
            update("", &attrs(&path, i as u8 + 2, &more), "180a0102")
        };
        w.receive(&name, &msg).unwrap();
        let table = w.lab.table("master4");
        let Some(net) = table.fib.iter().next() else { continue };
        let best = net.best().map(|r| r.src.global_id);
        assert_eq!(best, expected(&w.lab.core, net).map(|r| r.src.global_id), "step {step}: {:?}", order(&w));
        changes += usize::from(last != best);
        last = best;
    }
    assert!(changes > 200, "{changes}");
}
/// The same when next hops come and go, those of several routes at once.
#[test]
fn deterministic_med_and_next_hops() {
    let mut config = "ipv4 table ti;".to_string();
    for i in 0..3 {
        config +=
            &format!("protocol static s{i} {{ ipv4 {{ table ti; }}; route 10.9.{i}.0/24 via 10.0.0.9; }}\n");
    }
    for i in 0..7 {
        config += &format!(
            "protocol bgp b{i} {{ local 10.0.0.1 as 65001; neighbor 10.0.0.{} as {}; deterministic med;
               ipv4 {{ gateway recursive; igp table ti; import all; export none; }}; }}\n",
            i + 2,
            65002 + i / 4
        );
    }
    let mut w = Wire::new(&[&STATIC], &config);
    let mut seed = 7u32;
    let mut random = |n: u32| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (seed >> 16) % n
    };
    let mut counts = [0; 8];
    for step in 0..600 {
        for _ in 0..=random(3) {
            let i = random(7);
            match random(8) {
                0 => {
                    w.lab.cli(&format!("disable s{}", i % 3));
                }
                1 | 2 => {
                    w.lab.cli(&format!("enable s{}", i % 3));
                }
                3 => w.receive(&format!("b{i}"), &update("180a0102", "", "")).unwrap(),
                _ => {
                    let base = attrs(&[65002 + i / 4], 2, &format!("800404{:08x}", random(3)));
                    let base = base.replace("0a000002", &format!("0a09{:02x}01", random(3)));
                    w.receive(&format!("b{i}"), &update("", &base, "180a0102")).unwrap();
                }
            }
        }
        w.lab.settle();
        let Some(net) = w.lab.table("master4").fib.iter().next() else { continue };
        let best = net.best().map(|r| r.src.global_id);
        assert_eq!(best, expected(&w.lab.core, net).map(|r| r.src.global_id), "step {step}: {:?}", order(&w));
        counts[net.routes.iter().filter(|r| r.attrs.dest == Rtd::Unicast).count()] += 1;
    }
    assert!(counts.iter().all(|c| *c > 5), "{counts:?}");
}
/// Paths of a network from several sessions. After each change, the same routes are suppressed as
/// after a complete selection: those which are worse than some other one of their group.
#[test]
fn deterministic_med_with_many_paths() {
    // The one with the best MED may come from an internal session and lose against another group.
    let options = "deterministic med; direct;";
    let peers = [(65002, options), (65003, options), (65001, options), (65001, options)];
    let mut w = sessions(&peers, "add paths rx; import keep filtered; import where bgp_med != 5;");
    let mut seed = 3u32;
    let mut random = |n: u32| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (seed >> 16) % n
    };
    let (mut suppressed, mut equal) = (0, 0);
    for step in 0..6000 {
        let i = random(4);
        let id = random(4);
        // There are few paths for a while, and then many of them.
        let msg = if random(8) < if step / 100 % 2 == 0 { 2 } else { 6 } {
            update(&format!("{id:08x} 180a0102"), "", "")
        } else {
            let mut path = vec![if i < 2 { peers[i as usize].0 } else { 65002 + random(2) }];
            path.extend((0..random(2)).map(|_| 7));
            let more = format!("800404{:08x}", random(6)) + if i < 2 { "" } else { "40050400000064" };
            update("", &attrs(&path, i as u8 + 2, &more), &format!("{id:08x} 180a0102"))
        };
        w.receive(&format!("b{}", i + 2), &msg).unwrap();
        let Some(net) = w.lab.table("master4").fib.iter().next() else { continue };
        let core = &w.lab.core;
        let is_better = |a: &Rte, b: &Rte| better(core, &net.addr, a, b);
        let clean = |r: &Rte| Rte { pflags: 0, ..r.clone() };
        // Two paths of one neighbor may be equal in everything.
        let (best, wanted) = (net.best().map(clean), expected(core, net));
        assert_eq!(best.is_some(), wanted.is_some());
        if let (Some(best), Some(wanted)) = (&best, &wanted) {
            assert!(!is_better(wanted, best) && !is_better(best, wanted), "step {step}: {:?}", order(&w));
        }
        for r in net.valid() {
            let (marked, r) = (r.pflags != 0, clean(r));
            let mut others = net.valid().filter(|o| group(o) == group(&r)).map(clean);
            let is_worse = others.any(|o| is_better(&o, &r) && !mergable(core, &o, &r));
            assert_eq!(marked, is_worse, "step {step}: {r:?}");
            suppressed += usize::from(is_worse);
            equal += usize::from(!is_worse);
        }
    }
    assert!(suppressed > 5000 && equal > 5000, "{suppressed} {equal}");
}

/// A neighbor may send any number of paths of one network. The option costs little more for them.
#[test]
fn time_of_many_paths() {
    const PATHS: u32 = 6000;
    for order in ["equal", "worse", "better"] {
        let time = |options: &str| {
            let mut w = sessions(&[(65002, options)], "add paths rx;");
            let msg = |id: u32| {
                let med = match order {
                    "equal" => 0,
                    "worse" => id,
                    _ => PATHS - id,
                };
                let more = format!("800404{med:08x}");
                update("", &attrs(&[70001 + id % 2], 2, &more), &format!("{id:08x} 180a0102"))
            };
            let messages: Vec<_> = (0..PATHS).map(msg).collect();
            let start = std::time::Instant::now();
            messages.iter().for_each(|m| w.receive("b2", m).unwrap());
            start.elapsed()
        };
        let (usual, deterministic) = (time(""), time("deterministic med;"));
        assert!(deterministic < 10 * usual, "{order}: {deterministic:?} instead of {usual:?}");
    }
}

/// First AS number of the path
fn group(r: &Rte) -> Option<Vec<u8>> {
    r.attrs.eattrs.get_data(crate::attrs::EA_AS_PATH).map(|p| p[2..6].to_vec())
}
/// The best route of each group and then the best one of them.
fn expected(core: &Core, net: &Net) -> Option<Rte> {
    let mut routes: Vec<Rte> = net.routes.iter().filter(|r| r.is_valid()).cloned().collect();
    routes.iter_mut().for_each(|r| r.pflags = 0);
    let best = |list: Vec<&Rte>| {
        list.into_iter().reduce(|a, b| if better(core, &net.addr, b, a) { b } else { a }).cloned()
    };
    let mut groups: Vec<_> = routes.iter().map(group).collect();
    groups.sort();
    groups.dedup();
    let winners: Vec<Rte> =
        groups.iter().filter_map(|g| best(routes.iter().filter(|r| group(r) == *g).collect())).collect();
    best(winners.iter().collect())
}

/// Routes of other protocols with the same preference
#[test]
fn deterministic_med_and_other_protocols() {
    let config = "protocol static st { ipv4 { preference 100; }; route 10.1.2.0/24 via 10.0.0.9; }
         protocol bgp b2 { local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; deterministic med;
           ipv4 { import all; export none; }; }
         protocol bgp b3 { local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65002; deterministic med;
           ipv4 { import all; export none; }; }";
    let mut w = Wire::new(&[&STATIC], config);
    let med = |m: u32, host| update("", &attrs(&[65002], host, &format!("800404{m:08x}")), "180a0102");
    w.receive("b2", &med(2, 2)).unwrap();
    let first = order(&w)[0].clone();
    w.receive("b3", &med(1, 3)).unwrap();
    w.receive("b2", &med(3, 2)).unwrap();
    // The order of classes does not depend on the history.
    assert_eq!(order(&w)[0] == "[st]", first == "[st]");
    w.lab.command("disable st");
    assert_eq!(order(&w), ["[b3]", "[b2]"]);
    let text = w.show("all").join("\n");
    assert!(text.contains("[b2] (100-) [AS65002i]"), "{text}");
}

/// Routes of a neighbor which is restarting for a long time, RFC 9494
#[test]
fn stale_routes() {
    let mut w = sessions(&[(65002, ""), (65003, "")], "");
    let community = |v: &str| format!("c008{:02x}{v}", v.len() / 2);
    w.receive("b2", &update("", &attrs(&[65002], 2, &community("fde80001")), "180a0102")).unwrap();
    w.receive("b3", &update("", &attrs(&[65003, 7], 3, &community("ffff0006")), "180a0102")).unwrap();
    // A stale route is worse than a longer path.
    assert_eq!(order(&w), ["[b2]", "[b3]"]);
    let net = w.lab.table("master4").fib.iter().next().unwrap();
    let core = &w.lab.core;
    let stale = modify(core, &net.routes[0]).unwrap();
    let text = |r: &Rte| r.attrs.eattrs.iter().flat_map(|a| core.ea_format(a)).collect::<Vec<_>>().join(" ");
    assert!(text(&stale).contains("(65000,1) (65535,6)"), "{}", text(&stale));
    // Now the shorter path decides.
    assert!(better(core, &net.addr, &stale, &net.routes[1]));
    // Another call changes nothing.
    assert_eq!(text(&modify(core, &stale).unwrap()), text(&stale));

    w.receive("b2", &update("", &attrs(&[65002], 2, &community("ffff0007")), "180a0102")).unwrap();
    let net = w.lab.table("master4").fib.iter().next().unwrap();
    let route = net.routes.iter().find(|r| &**r.src.proto_name.borrow() == "b2").unwrap();
    assert!(modify(&w.lab.core, route).is_none(), "no-llgr");
}
