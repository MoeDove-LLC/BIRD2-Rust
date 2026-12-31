//! Selection of the best route.

use super::{update, Wire};
use crate::compare::{better, mergable, modify};
use bird_core::prelude::*;
use bird_core::proto::rte_better;
use bird_proto_static::STATIC;

/// Sessions `b2`, `b3`... with neighbors 10.0.0.2 and so on. Each item has the AS
/// number of the neighbor and options. There is no IGP route to next hops of internal ones.
fn sessions(peers: &[(u32, &str)], channel: &str) -> Wire {
    let mut config = String::new();
    for (i, (asn, options)) in peers.iter().enumerate() {
        config += &format!(
            "protocol bgp b{0} {{ local 10.0.0.1 as 65001; neighbor 10.0.0.{0} as {asn}; {options}
               ipv4 {{ import all; export none; allow unresolved next hop; {channel} }}; }}\n",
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
/// A lower MED can suppress another peer's next hop without replacing the global
/// best or contributing a next hop itself. Observe what a comparing exporter gets.
#[test]
fn deterministic_med_merged_exports() {
    use bird_core::{proto::Wants, table::RaMode};

    #[derive(Debug)]
    struct Export {
        id: ProtoId,
        last: Vec<u8>,
    }
    impl Proto for Export {
        proto_common!();
        fn rt_notify(
            &mut self,
            _: &mut Core,
            _: ChannelId,
            _: &NetAddr,
            new: Option<&Rte>,
            old: Option<&Rte>,
        ) {
            let hops = |r: Option<&Rte>| {
                let mut ids: Vec<_> =
                    r.into_iter().flat_map(|r| &r.attrs.nh).map(|h| h.gw.to_ip4().0 as u8).collect();
                ids.sort_unstable();
                ids
            };
            assert_eq!(hops(old), self.last, "previously exported next hops");
            self.last = hops(new);
        }
    }
    static MERGED: ProtoClass = ProtoClass {
        postconfig: |_, cf| {
            let channel = Rc::make_mut(&mut cf.channels[0]);
            channel.ra_mode = RaMode::Merged;
            channel.merge_limit = 4;
            Ok(())
        },
        init: |core, id, cf| {
            core.protos[id].wants |= Wants::ROUTES;
            let ch = core.proto_add_channel(id, &cf.channels[0]);
            core.channels[ch].compares = true;
            Box::new(Export { id, last: vec![] })
        },
        ..bird_testkit::DUMMY
    };

    for cost in [30, 20] {
        let mut config = "protocol dummy all_hops { ipv4 { export all; }; }
            protocol dummy filtered { ipv4 { export where bgp_med != 1; }; }"
            .to_string();
        let peers = [(2, 65003, 20, 0), (3, 65002, 20, 2), (4, 65002, cost, 1)];
        for (i, asn, metric, _) in peers {
            config += &format!(
                "protocol bgp b{i} {{ local 10.0.0.1 as 65001; neighbor 10.0.0.{i} as {asn};
                   deterministic med; ipv4 {{ import all; export none; cost {metric}; }}; }}"
            );
        }
        let mut w = Wire::new(&[&MERGED], &config);
        for (i, asn, _, med) in peers {
            let path = attrs(&[asn], i, &format!("800404{med:08x}"));
            w.receive(&format!("b{i}"), &update("", &path, "180a0102")).unwrap();
        }
        let check = |w: &mut Wire, name: &str, hops: &[u8]| {
            let pid = w.lab.core.find_proto(name).unwrap();
            w.lab
                .run(|core| core.with_proto(pid, |e: &mut Export, _| assert_eq!(e.last, hops, "{name}")))
                .unwrap();
        };
        check(&mut w, "all_hops", if cost == 20 { &[2, 4] } else { &[2] });
        check(&mut w, "filtered", &[2]);
        w.receive("b4", &update("180a0102", "", "")).unwrap();
        for name in ["all_hops", "filtered"] {
            check(&mut w, name, &[2, 3]);
        }
    }
}

/// The same when next hops come and go, those of several routes at once.
#[test]
fn deterministic_med_and_next_hops() {
    med_and_next_hops(false);
    med_and_next_hops(true);
}
fn med_and_next_hops(uses_unresolved: bool) {
    let option = if uses_unresolved { "allow unresolved next hop;" } else { "" };
    let mut config = "ipv4 table ti;".to_string();
    for i in 0..3 {
        config += &format!("protocol static s{i} {{ ipv4 {{ table ti; }}; route 10.9.{i}.0/24 via 10.0.0.9; }}\n");
    }
    for i in 0..7 {
        config += &format!(
            "protocol bgp b{i} {{ local 10.0.0.1 as 65001; neighbor 10.0.0.{} as {}; deterministic med;
               ipv4 {{ gateway recursive; igp table ti; import all; export none; {option} }}; }}\n",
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
        assert!(net.routes.iter().all(|r| uses_unresolved || r.is_valid() == r.attrs.is_reachable()));
        counts[net.valid().count()] += 1;
    }
    assert!(uses_unresolved || counts.iter().all(|c| *c > 10), "{counts:?}");
}
/// The best route of each group and then the best one of them.
fn expected(core: &Core, net: &Net) -> Option<Rte> {
    let asn = |r: &Rte| r.attrs.eattrs.get_data(crate::attrs::EA_AS_PATH).map(|p| p[2..6].to_vec());
    let mut routes: Vec<Rte> = net.routes.iter().filter(|r| r.is_valid()).cloned().collect();
    routes.iter_mut().for_each(|r| r.pflags = 0);
    let best = |list: Vec<&Rte>| {
        list.into_iter().reduce(|a, b| if better(core, &net.addr, b, a) { b } else { a }).cloned()
    };
    let mut groups: Vec<_> = routes.iter().map(asn).collect();
    groups.sort();
    groups.dedup();
    let winners: Vec<Rte> =
        groups.iter().filter_map(|g| best(routes.iter().filter(|r| asn(r) == *g).collect())).collect();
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
    // No group is needed for one neighboring AS.
    let text = w.show("all").join("\n");
    assert!(text.contains("[b2] (100) [AS65002i]"), "{text}");
}

/// By default, the best route does not depend on the order of changes, and routes are suppressed
/// when MED decides in a group and there is another group.
#[test]
fn med_by_default() {
    use crate::compare::{is_group_needed, SUPPRESSED};
    let peers: Vec<_> = [65002, 65002, 65002, 65003, 65004, 65001, 65001].map(|a| (a, "")).into();
    let mut seed = 77u32;
    let mut random = |n: u32| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (seed >> 16) % n
    };
    let (mut shown, mut linear, mut quick) = (0, 0, 0);
    // Values of MED of external and internal neighbors
    for (step, medium) in [(1, [0, 0, 0, 1]), (2, [0, 0, 1, 2]), (3, [1, 2, 3, 4])] {
        let mut w =
            sessions(&peers, "import filter { if bgp_med = 4 then reject; accept; }; import keep filtered;");
        let mut last: Vec<u32> = vec![];
        for i in 0..1500 {
            let j = random(peers.len() as u32) as usize;
            // Often without some neighbors
            let msg = if random(3) == 0 || i % 500 > 400 && j < 3 {
                update("180a0102", "", "")
            } else {
                let asn = if j < 5 { peers[j].0 } else { [65002, 65003, 65005][random(3) as usize] };
                let med = medium[random(4) as usize];
                let more = if med != 0 { format!("800404{med:08x}") } else { String::new() };
                let internal = if j < 5 { "" } else { "40050400000064" };
                let path: Vec<u32> = [asn].into_iter().chain((0..random(5) / 4).map(|_| 7)).collect();
                update("", &attrs(&path, j as u8 + 2, &(more + internal)), "180a0102")
            };
            w.receive(&format!("b{}", j + 2), &msg).unwrap();
            let table = w.lab.table("master4");
            let Some(net) = table.fib.iter().next() else { continue };
            let best = net.best().map(|r| r.src.global_id);
            let wanted = expected(&w.lab.core, net).map(|r| r.src.global_id);
            assert_eq!(best, wanted, "{step} {i}: {:?}", order(&w));

            /// Neighboring AS, MED and the mark of a suppressed route
            type Shown = (Vec<u8>, u32, bool);
            let valid: Vec<Shown> = net
                .valid()
                .map(|r| {
                    let path = r.attrs.eattrs.get_data(crate::attrs::EA_AS_PATH).unwrap();
                    let med = r.attrs.eattrs.get_int(crate::attrs::bgp_ea(4), 0);
                    (path[2..6].to_vec(), med, r.pflags & SUPPRESSED != 0)
                })
                .collect();
            let is_pair = |f: fn(&Shown, &Shown) -> bool| valid.iter().any(|a| valid.iter().any(|b| f(a, b)));
            let has_conflict = is_pair(|a, b| a.0 != b.0) && is_pair(|a, b| a.0 == b.0 && a.1 != b.1);
            let is_marked = valid.iter().any(|v| v.2);
            assert!(is_marked || !has_conflict, "{step} {i}: {}", w.show("").join("\n"));
            // Marks may be left from a former conflict, but their routes are worse anyway.
            for (marked, v) in net.valid().zip(&valid).filter(|(_, v)| v.2) {
                let clean = |r: &Rte| Rte { pflags: 0, ..r.clone() };
                let mut group = net.valid().zip(&valid).filter(|(_, x)| x.0 == v.0).map(|(r, _)| clean(r));
                let is_worse = group.any(|r| {
                    let marked = clean(marked);
                    better(&w.lab.core, &net.addr, &r, &marked) && !mergable(&w.lab.core, &r, &marked)
                });
                assert!(is_worse, "{step} {i}: {:#?}", net.routes);
            }
            shown += usize::from(has_conflict);
            linear += usize::from(!has_conflict);
            let mut routes = net.routes.clone();
            quick += usize::from(!is_group_needed(&mut routes, None, None));
            last = net.routes.iter().map(|r| r.src.global_id).collect();
        }
        assert!(!last.is_empty());
    }
    assert!(shown > 500 && linear > 1500 && quick > 1500, "{shown} {linear} {quick}");
}

/// The same with more paths from each neighbor, preferences set by filters, other protocols, and
/// sessions which come and go. Routes used together with the best one are the right ones, too.
#[test]
fn med_with_many_paths() {
    let peers = [65002, 65002, 65003, 65003, 65001, 65001, 65001];
    let mut config = String::new();
    for (name, preference) in [("s1", 100), ("s2", 90)] {
        config += &format!(
            "protocol static {name} {{ ipv4 {{ preference {preference}; }}; route 10.1.2.0/24 via 10.0.0.9; }}\n"
        );
    }
    for (i, asn) in peers.iter().enumerate() {
        config += &format!(
            "protocol bgp b{0} {{ local 10.0.0.1 as 65001; neighbor 10.0.0.{0} as {asn}; default bgp_med {1};
               ipv4 {{ export none; add paths rx; import keep filtered; import filter {{
                 if bgp_med = 4 then reject; if (7,7) ~ bgp_community then preference = 90; accept; }}; }}; }}\n",
            i + 2,
            [2, 0, 0, 1, 0, 3, 0][i]
        );
    }
    let mut w = Wire::new(&[&STATIC], &config);
    let mut seed = 1u32;
    let mut random = |n: usize| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (seed >> 16) as usize % n
    };
    /// Those of a group can be compared, others are alone.
    fn group(r: &Rte) -> (u32, u32, Vec<u8>) {
        if r.src.class.id != ProtoClassId::Bgp {
            return (r.src.global_id, 0, vec![]);
        }
        let path = r.attrs.eattrs.get_data(crate::attrs::EA_AS_PATH).unwrap();
        (0, r.attrs.pref.into(), path.get(2..6).map_or(65001u32.to_be_bytes().to_vec(), <[u8]>::to_vec))
    }
    let (mut paths, mut withdrawals, mut most, mut suppressed) = (1, 0, 0, 0);
    for step in 0..30_000 {
        if step % 300 == 0 {
            (paths, withdrawals) = (1 + random(4), 15 + random(40));
        }
        let i = random(peers.len());
        let name = format!("b{}", i + 2);
        let nlri = format!("{:08x} 180a0102", random(paths));
        match random(60) {
            0 | 1 => {
                let name = ["s1", "s2", &name][random(3)];
                w.lab.command(&format!("{} {name}", ["enable", "disable"][random(2)]));
                w.lab.settle();
            }
            _ if w.lab.state(&name) != "up" => {}
            n if n < withdrawals => w.receive(&name, &update(&nlri, "", "")).unwrap(),
            _ => {
                let is_internal = peers[i] == 65001;
                let mut path = if is_internal {
                    [vec![], vec![65002], vec![65003], vec![65005]][random(4)].clone()
                } else {
                    vec![peers[i]]
                };
                path.extend((0..random(6) / 5).map(|_| 7));
                let mut more = String::new();
                if random(3) > 0 {
                    more += &format!("800404{:08x}", random(5));
                }
                if is_internal {
                    more += &format!("40050400000064 800904{:08x}", 1 + random(9));
                }
                more += ["c0080400070007", "c00804ffff0006", "", "", "", ""][random(6)];
                w.receive(&name, &update("", &attrs(&path, i as u8 + 2, &more), &nlri)).unwrap();
            }
        }
        let (core, table) = (&w.lab.core, w.lab.table("master4"));
        let Some((net, found)) = table.fib.iter().next().and_then(|net| Some((net, net.best()?))) else {
            continue;
        };
        let clean = |r: &Rte| Rte { pflags: 0, ..r.clone() };
        let routes: Vec<Rte> = net.valid().map(clean).collect();
        let is_better = |a: &Rte, b: &Rte| rte_better(core, &net.addr, a, Some(b));
        let best_of =
            |list: Vec<&Rte>| list.into_iter().reduce(|a, b| if is_better(b, a) { b } else { a }).cloned();
        let mut groups: Vec<_> = routes.iter().map(group).collect();
        groups.sort();
        groups.dedup();
        let members = |g| routes.iter().filter(move |r| group(r) == g);
        let winners: Vec<Rte> = groups.into_iter().filter_map(|g| best_of(members(g).collect())).collect();
        let best = best_of(winners.iter().collect()).unwrap();
        // Paths of one neighbor may be equal.
        let is_same = !is_better(&best, &clean(found)) && !is_better(&clean(found), &best);
        assert!(is_same, "step {step}: {best:?} {:#?}", net.routes);

        let ids = |list: &mut dyn Iterator<Item = &Rte>| {
            let mut ids: Vec<u32> = list.map(|r| r.id).collect();
            ids.sort_unstable();
            ids
        };
        let is_used = |r: &&Rte| r.attrs.pref == best.attrs.pref && mergable(core, r, &best);
        let used =
            winners.iter().filter(is_used).flat_map(|w| members(group(w)).filter(|r| mergable(core, r, w)));
        let mut shown = net.valid().filter(|r| r.attrs.pref == found.attrs.pref && mergable(core, r, found));
        assert_eq!(ids(&mut shown), ids(&mut used.into_iter()), "step {step}: {:#?}", net.routes);
        most = most.max(routes.len());
        suppressed += net.valid().filter(|r| r.pflags & crate::compare::SUPPRESSED != 0).count();
    }
    assert!(most > 12 && suppressed > 5000, "{most} {suppressed}");
}

/// The best route gets a better MED, but it is worse in what decides against another group. MED
/// is not different among present routes, just between both versions.
#[test]
fn new_version_of_the_best_route() {
    let mut w = sessions(&[(65001, ""), (65001, "")], "");
    let route = |asn: u32, host: u8, med: u32, originator: u32| {
        let more = format!("800404{med:08x} 40050400000064 800904{originator:08x}");
        update("", &attrs(&[asn], host, &more), "180a0102")
    };
    w.receive("b2", &route(65002, 2, 10, 1)).unwrap();
    w.receive("b3", &route(65003, 3, 10, 5)).unwrap();
    assert_eq!(order(&w), ["[b2]", "[b3]"]);
    w.receive("b2", &route(65002, 2, 5, 9)).unwrap();
    assert_eq!(order(&w), ["[b3]", "[b2]"]);
}

/// A neighbor may send any number of paths of one network. Most of them are not the best ones of
/// their groups, and their changes do not cost a selection among all of them.
#[test]
fn changes_of_worse_paths() {
    use crate::compare::is_group_needed;
    let mut w = sessions(&[(65002, "")], "add paths rx;");
    let route = |id: u32, asn: u32, med: u32| {
        let more = format!("800404{med:08x}");
        update("", &attrs(&[asn], 2, &more), &format!("{id:08x} 180a0102"))
    };
    let routes = [(70001, 1), (70001, 5), (70001, 6), (70002, 3), (70002, 4)];
    for (id, (asn, med)) in routes.into_iter().enumerate() {
        w.receive("b2", &route(id as u32, asn, med)).unwrap();
    }
    let table = w.lab.table("master4");
    let net = &table.fib.iter().next().unwrap().routes;
    let place = |id: u32| net.iter().position(|r| r.src.bgp_path_id() == Some(id)).unwrap();
    // The old version, the new one, and the source of the one whose attributes it gets
    let is_needed = |old: Option<u32>, new: Option<u32>| {
        let mut new = new.map(|id| net[place(id)].clone());
        is_group_needed(&mut net.clone(), old.map(place), new.as_mut())
    };
    // The best one of the first group is lost or becomes worse, or another one gets better.
    assert!(is_needed(Some(0), None) && is_needed(Some(0), Some(1)) && is_needed(Some(3), None));
    let mut better = Rte { attrs: net[place(0)].attrs.clone(), ..net[place(1)].clone() };
    std::rc::Rc::make_mut(&mut better.attrs).eattrs.set_int(crate::attrs::bgp_ea(4), 0, EaType::Int, 0);
    assert!(is_group_needed(&mut net.clone(), Some(place(1)), Some(&mut better)));
    // The others do not matter.
    assert!(!is_needed(Some(1), None) && !is_needed(Some(1), Some(2)) && !is_needed(Some(4), Some(4)));
    assert!(!is_needed(None, Some(2)));
    // Next hops have changed.
    assert!(is_needed(None, None));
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

/// RFC 9494 section 4.4 applies before configured preference and protocol rank.
#[test]
fn stale_preference() {
    let mut w = Wire::new(
        &[&STATIC],
        "protocol static localnet { ipv4 { preference 110; };
            route 10.1.2.0/24 via 10.0.0.9 { bgp_community.add((65535,6)); }; }
         protocol bgp b2 { local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
           ipv4 { preference 150; import all; export none; }; }
         protocol bgp b3 { local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003;
           ipv4 { preference 100; import all; export none; }; }",
    );
    let route = |marked| {
        let community = if marked { "c00804ffff0006" } else { "" };
        update("", &attrs(&[65002], 2, community), "180a0102")
    };
    w.receive("b2", &route(true)).unwrap();
    w.receive("b3", &update("", &attrs(&[65003], 3, ""), "180a0102")).unwrap();
    assert_eq!(order(&w)[0], "[localnet]");
    w.lab.command("disable localnet");
    assert_eq!(order(&w)[0], "[b3]");
    w.receive("b2", &route(false)).unwrap();
    assert_eq!(order(&w)[0], "[b2]");
    w.receive("b2", &route(true)).unwrap();
    assert_eq!(order(&w)[0], "[b3]");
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

/// Groups are selected again when next hops of their routes change.
#[test]
fn deterministic_med_and_igp_metrics() {
    let hops = |n: u32| {
        format!(
            "protocol static h{n} {{ ipv4 {{ table hops; }}; route 10.9.{n}.0/24 via 10.0.0.7 {{ igp_metric = {}; }}; }}
             protocol static o{n} {{ ipv4 {{ table hops; preference 250; }}; route 10.9.{n}.0/24 via 10.0.0.8 {{ igp_metric = {}; }}; }}\n",
            10 * n,
            40 - 9 * n
        )
    };
    let mut config = format!("ipv4 table hops; {}{}{}", hops(1), hops(2), hops(3));
    for i in 2..8 {
        config += &format!(
            "protocol bgp b{i} {{ local 10.0.0.1 as 65001; neighbor 10.0.0.{i} as 65001; multihop;
               ipv4 {{ import all; export none; igp table hops; }}; }}\n"
        );
    }
    let mut w = Wire::new(&[&STATIC], &config);
    let mut seed = 5u32;
    let mut random = |n: u32| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (seed >> 16) % n
    };
    let (mut changes, mut last) = (0, None);
    for step in 0..1000 {
        let by_hops = random(2) == 0;
        if by_hops {
            let verb = ["enable", "disable"][random(2) as usize];
            let name = [["h", "o"][random(2) as usize], ["1", "2", "3"][random(3) as usize]].concat();
            w.lab.command(&format!("{verb} {name}"));
            w.lab.settle();
        } else {
            let more = format!("800404{:08x} 40050400000064", random(3));
            let path = attrs(&[65002 + random(2)], 9, &more);
            let path = path.replace("0a000009", &format!("0a090{}01", 1 + random(3)));
            w.receive(&format!("b{}", 2 + random(6)), &update("", &path, "180a0102")).unwrap();
        }
        let table = w.lab.table("master4");
        let Some(net) = table.fib.iter().next() else { continue };
        let best = net.best().map(|r| r.src.global_id);
        assert_eq!(best, expected(&w.lab.core, net).map(|r| r.src.global_id), "{step}: {:?}", w.show(""));
        changes += usize::from(by_hops && last != best);
        last = best;
    }
    assert!(changes > 50, "{changes}");
}
