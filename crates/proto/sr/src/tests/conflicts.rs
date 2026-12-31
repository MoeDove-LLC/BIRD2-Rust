//! Conflicts of SIDs (RFC 8660 2.5 and 2.6).

use super::model::{adjacency_value, prefix_value};
use super::*;
use crate::conflicts::{AdjacencyFec, PrefixFec};

/// All orders of a list.
fn orders<T: Clone>(list: &[T]) -> Vec<Vec<T>> {
    if list.is_empty() {
        return vec![vec![]];
    }
    let mut all = vec![];
    for i in 0..list.len() {
        let mut rest = list.to_vec();
        let first = rest.remove(i);
        all.extend(orders(&rest).into_iter().map(|o| [&[first.clone()][..], &o].concat()));
    }
    all
}

/// Two prefixes with the same index and what follows from it: one keeps the label, the other is plain IP.
/// Which one comes first makes no difference.
fn winner(a: LsPrefix, b: LsPrefix) -> NetAddr {
    let records = [record(8, OURS, vec![a]), record(9, OURS, vec![b])];
    let results = orders(&records).into_iter().map(|records| {
        let mut lab = Lab::with_neighbors();
        for r in records {
            lab.speaker.set_route(&r.prefixes[0].net, Some(&via(&[hop(1, 1)])));
            lab.record(r);
            lab.settle();
        }
        let conflicts = lab.speaker.conflicts();
        let [Conflict::Index { index, used, others }] = &conflicts[..] else { panic!("{conflicts:?}") };
        let label = 16000 + index;
        assert_eq!(lab.speaker.label(label), Some(Meaning::Prefix(used.clone())));
        // RFC 8660 2.6: no path with labels for the others.
        assert_eq!((others.len(), lab.path(&others[0])), (1, None));
        assert_eq!(lab.speaker.class(&others[0]).unwrap().label, None);
        used.clone()
    });
    let results: Vec<_> = results.collect();
    assert_eq!(results[0], results[1]);
    results[0].clone()
}
fn sid(text: &str, index: u32) -> LsPrefix {
    prefix(net(text), index, SidFlags::empty())
}

/// Examples 6 to 8, 11 and 12 of RFC 8660 A.2. In examples 1, 2, 9 and 10 two instances or topologies meet, which
/// one speaker does not have. The adjacencies of 3 and 5 cannot have labels of the global block, and 4,
/// 13 and 14 are about policies.
#[test]
fn examples_of_rfc_8660() {
    let wins = |a: LsPrefix, b: LsPrefix| assert_eq!(winner(a.clone(), b), a.net);
    wins(sid("203.0.113.111/32", 11), sid("2001:db8:1000::11/128", 11));
    wins(sid("203.0.113.128/30", 12), sid("203.0.113.112/32", 12));
    wins(sid("203.0.113.113/32", 13), sid("203.0.113.213/32", 13));
    // The one from a mapping server is not worse than the other here.
    wins(mapped(net("203.0.113.17/32"), 17), sid("203.0.113.117/32", 17));

    let mut other = sid("203.0.113.116/32", 16);
    other.sids[0].algorithm = 22;
    let mut lab = Lab::with_neighbors();
    lab.record(record(9, OURS, vec![sid("203.0.113.116/32", 16), other.clone()]));
    lab.speaker.set_route(&net("203.0.113.116/32"), Some(&via(&[hop(1, 1)])));
    lab.settle();
    assert_eq!(lab.speaker.label(16016), Some(Meaning::Prefix(net("203.0.113.116/32"))));
    // A SID with an algorithm which we do not have wins, so nobody gets the label: others send packets
    // for that algorithm with it.
    other.net = net("203.0.113.115/32");
    lab.record(record(9, OURS, vec![sid("203.0.113.116/32", 16), other]));
    lab.settle();
    assert_eq!((lab.entry(16016), lab.path(&net("203.0.113.116/32"))), (None, None));
    let taken = Unused::Taken { index: 16, net: net("203.0.113.115/32") };
    assert_eq!(lab.unused(9, &net("203.0.113.116/32")), Some(taken));
}

/// The order of the types is that of the numbers in RFC 8660 2.5.1.
#[test]
fn order_is_numerical() {
    let mut random = Random(1);
    let prefixes: Vec<_> = (0..200)
        .map(|_| {
            let text = random.pick(&["10.0.0.0", "10.0.0.1", "192.0.2.0", "0.0.0.0", "255.0.0.0"]);
            let mut n = NetAddr::from_ipa(ip(text), random.pick(&[0, 8, 30, 32]));
            if random.chance(50) {
                let text = random.pick(&["::", "::1", "2001:db8::", "fe80::1", "::ffff:1:0:0"]);
                n = NetAddr::from_ipa(ip(text), random.pick(&[0, 8, 30, 32, 128]));
            }
            n.normalize();
            (n, random.pick(&[0, 1, 128]))
        })
        .collect();
    for (n, a) in &prefixes {
        for (m, b) in &prefixes {
            let order = PrefixFec::new(n, *a).cmp(&PrefixFec::new(m, *b));
            assert_eq!(order, prefix_value(n, *a).cmp(&prefix_value(m, *b)), "{n} {a}, {m} {b}");
        }
        assert_eq!(PrefixFec::new(n, *a).net(), *n);
    }
    let links: Vec<Vec<NextHop>> = (0..200)
        .map(|_| {
            let count = 1 + random.below(3);
            (0..count)
                .map(|_| NextHop {
                    iface: random.below(3) as u32,
                    address: gateway(random.below(3) as u32, 1),
                })
                .collect()
        })
        .collect();
    let value = |l: &[NextHop]| adjacency_value(&l.iter().map(|l| (l.iface, l.address)).collect::<Vec<_>>());
    for a in &links {
        for b in &links {
            let order = AdjacencyFec::new(a).cmp(&AdjacencyFec::new(b));
            assert_eq!(order, value(a).cmp(&value(b)), "{a:?} {b:?}");
        }
    }
}

/// Five routers with contradictions about prefixes and about indexes, and their records in all orders of
/// coming, one of them going again. The result is that of the end, always.
#[test]
fn all_orders() {
    let nets =
        [net("192.0.2.128/25"), net("198.51.100.1/32"), net("198.51.100.2/32"), net("198.51.100.3/32")];
    let p = |i: usize, index| prefix(nets[i].clone(), index, SidFlags::empty());
    let records = [
        // The lowest router ID decides about the prefixes 1 and 2.
        record(5, OURS, vec![p(1, 51), p(2, 52)]),
        record(6, OURS, vec![p(1, 52), p(3, 53)]),
        record(7, OURS, vec![p(2, 51)]),
        // The shorter prefix takes the index of prefix 3.
        record(8, OURS, vec![p(0, 53), p(3, 54)]),
        record(9, OURS, vec![p(2, 52), mapped(nets[3].clone(), 57)]),
    ];
    let start = || {
        let mut lab = Lab::with_neighbors();
        nets.iter().for_each(|n| lab.speaker.set_route(n, Some(&via(&[hop(1, 1), hop(2, 2)]))));
        lab.settle();
        lab
    };
    let tables = |lab: &Lab| (lab.tables.clone(), lab.speaker.conflicts());
    let mut results: BTreeMap<BTreeSet<LsKey>, _> = BTreeMap::new();
    let everybody: BTreeSet<_> = records.iter().map(|r| r.key).collect();
    for order in orders(&records) {
        let mut lab = start();
        let mut there = BTreeSet::new();
        for r in order.iter().chain(&order[..2]) {
            // The first two go again at the end.
            if there.insert(r.key) {
                lab.record(r.clone());
            } else {
                there.remove(&r.key);
                lab.speaker.set_record(r.key, None);
            }
            lab.settle();
            let result = results.entry(there.clone()).or_insert_with(|| tables(&lab));
            assert_eq!(*result, tables(&lab), "{there:?}");
        }
        // All of them at once
        let mut lab = start();
        order.iter().for_each(|r| lab.record(r.clone()));
        lab.settle();
        assert_eq!(results[&everybody], tables(&lab));
    }
    let (tables, conflicts) = &results[&everybody];
    let texts: Vec<_> = conflicts.iter().map(Conflict::to_string).collect();
    let expected = [
        "198.51.100.1/32: index 51 from 192.0.2.5 is used, not 52 from 192.0.2.6",
        "198.51.100.2/32: index 52 from 192.0.2.5 is used, not 51 from 192.0.2.7",
        "198.51.100.3/32: index 53 from 192.0.2.6 is used, not 54 from 192.0.2.8",
        "index 53: 192.0.2.128/25 has it, not 198.51.100.3/32",
    ];
    assert_eq!(texts, expected);
    let paths = tables.paths.keys().filter(|n| nets.contains(n));
    assert!(paths.eq([&nets[1], &nets[2]]));
}

/// A prefix whose SIDs contradict each other, and whose index belongs to somebody else. The log says first why it
/// has no label.
#[test]
fn two_problems() {
    let mut lab = Lab::with_neighbors();
    lab.record(record(7, OURS, vec![sid("192.0.2.128/25", 50)]));
    lab.settle();
    lab.record(record(8, OURS, vec![sid("198.51.100.1/32", 50)]));
    lab.record(record(9, OURS, vec![sid("198.51.100.1/32", 51)]));
    lab.settle();
    lab.speaker.set_record(LsKey::Router(router(7)), None);
    lab.settle();
    let expected = [
        "SID of 198.51.100.1/32 from 192.0.2.8 is not used: index 50 belongs to 192.0.2.128/25",
        "SID of 198.51.100.1/32 from 192.0.2.9 is not used: 192.0.2.8 announces index 50 for the prefix",
    ];
    assert_eq!(lab.reports.iter().map(Report::to_string).collect::<Vec<_>>(), expected);
}

/// After a mistake with thousands of prefixes there is one line in the log.
#[test]
fn few_reports() {
    let mut lab = Lab::with_neighbors();
    let host = |i: u32| NetAddr::host(Ip4(0x0b00_0000 + i).into());
    let all = |first| (0..1000).map(|i| prefix(host(i), first + i, SidFlags::empty())).collect();
    lab.record(record(8, OURS, all(100)));
    lab.settle();
    assert_eq!(lab.reports, []);
    lab.record(record(9, OURS, all(200)));
    lab.settle();
    let texts: Vec<_> = lab.reports.iter().map(Report::to_string).collect();
    let [text] = &texts[..] else { panic!("{texts:?}") };
    assert!(text.ends_with(" for the prefix (and 999 more prefixes with problems)"), "{text}");
    // Nothing new
    lab.speaker.set_route(&host(1), Some(&via(&[hop(1, 1)])));
    lab.settle();
    assert_eq!(lab.reports.len(), 1);
}
