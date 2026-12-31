//! Records which nobody should send. They come through the parser of the IGP, so they are not damaged, but
//! they can be large and senseless. What takes too long with quadratic work would run for hours here.

use super::*;

const MANY: u32 = 60_000;

fn host(i: u32) -> NetAddr {
    NetAddr::host(Ip4(0x0b00_0000 + i).into())
}
fn with_index(index: impl Fn(u32) -> u32) -> Vec<LsPrefix> {
    (0..MANY).map(|i| prefix(host(i), index(i), SidFlags::empty())).collect()
}

/// The same index for everything, two for each index, and the same prefix from everybody.
#[test]
fn equal_indexes_and_prefixes() {
    let mut lab = Lab::with_neighbors();
    let before = lab.tables.clone();
    // The index of our neighbor, which has a higher address and loses its label.
    lab.record(record(9, OURS, with_index(|_| 1)));
    lab.settle();
    assert_eq!(lab.path(&loopback(1)), None);
    assert_eq!(lab.unused(1, &loopback(1)), Some(Unused::Taken { index: 1, net: host(0) }));
    let [Conflict::Index { others, .. }] = &lab.speaker.conflicts()[..] else { panic!() };
    assert_eq!(others.len(), MANY as usize);
    // The owner of the index changes with each of them.
    for first in [10, 20, 30_000] {
        lab.record(record(9, OURS, with_index(|_| 1).split_off(first)));
        lab.settle();
        assert_eq!(lab.unused(1, &loopback(1)), Some(Unused::Taken { index: 1, net: host(first as u32) }));
    }
    lab.record(record(9, OURS, with_index(|i| i / 2)));
    lab.settle();
    assert_eq!(lab.speaker.conflicts().len(), MANY as usize / 2);

    for r in 0..MANY {
        let id = LsKey::Router(0x0a00_0000 + r);
        lab.record(LsNode {
            key: id,
            ..record(9, OURS, vec![prefix(host(7), 100_000 + r, SidFlags::empty())])
        });
    }
    lab.settle();
    for r in 0..MANY {
        lab.speaker.set_record(LsKey::Router(0x0a00_0000 + r), None);
    }
    lab.speaker.set_record(LsKey::Router(router(9)), None);
    lab.settle();
    assert_eq!(lab.tables, before);
    assert_eq!(lab.speaker.conflicts(), []);
}

/// A router with more SIDs than anybody needs: the first 65536 are used.
#[test]
fn too_many_sids() {
    let mut lab = Lab::with_neighbors();
    let far = |i: u32| prefix(host(i), i + 10, SidFlags::empty());
    let mut list: Vec<_> = (0..70_000).map(far).collect();
    list.push(prefix(host(0), 10, SidFlags::empty()));
    lab.record(record(9, OURS, list.clone()));
    lab.settle();
    let unused = lab.speaker.sids().filter(|s| s.label == Err(Unused::TooMany)).count();
    assert_eq!(unused, 70_001 - 65_536);
    // The one behind the limit repeats the first one, but nobody looks at it.
    assert_eq!(lab.unused(9, &host(0)), None);
    // Everything is there twice, in the same record.
    list.truncate(30_000);
    lab.record(record(9, OURS, [&list[..], &list].concat()));
    lab.settle();
    assert_eq!(lab.speaker.sids().filter(|s| s.label == Err(Unused::Repeated)).count(), 60_000);
}

/// Ranges of prefixes and indexes at the ends of their numbers, and huge ranges.
#[test]
fn extreme_numbers() {
    let mut lab = Lab::with_neighbors();
    let mut list = vec![];
    for (i, index) in [0, 7999, 8000, 1 << 20, u32::MAX].into_iter().enumerate() {
        for (k, count) in [0, 1, 0xffff, u32::MAX].into_iter().enumerate() {
            for flags in [PrefixFlags::empty(), PrefixFlags::MAPPED] {
                let mut p = prefix(
                    host((8 * i + 2 * k) as u32 + u32::from(flags.is_empty())),
                    index,
                    SidFlags::all(),
                );
                (p.sids[0].count, p.flags) = (count, flags);
                list.push(p);
            }
        }
    }
    list.push(prefix(net("0.0.0.0/0"), 100, SidFlags::empty()));
    list.push(prefix(net("::/0"), 101, SidFlags::empty()));
    let whole = &[(16, (1 << 20) - 16)][..];
    lab.record(record(1, whole, list));
    for i in 0..60 {
        lab.speaker.set_route(&host(i), Some(&via(&[hop(1, 1)])));
    }
    lab.settle();
    let used = lab.speaker.sids().filter(|s| s.router == router(1) && s.label.is_ok()).count();
    // The indexes 0 and 7999, once each, and both default routes.
    assert_eq!(used, 4);
}

/// A next router with as many blocks as its LSA can hold, for all networks. Each question for a label
/// would go through all of them.
#[test]
fn many_blocks() {
    let mut lab = Lab::with_neighbors();
    lab.record(record(9, OURS, with_index(|i| 7000 - i % 1000).split_off(59_000)));
    (59_000..MANY).for_each(|i| lab.speaker.set_route(&host(i), Some(&via(&[hop(1, 1)]))));
    lab.settle();
    let small = |first: u32| -> Vec<(u32, u32)> { (0..7001).map(|i| (first + 2 * i, 1)).collect() };
    for first in 0..50 {
        lab.record(record(1, &small(20_000 + first), vec![]));
        lab.settle();
        let label = 20_000 + first + 2 * 7000;
        assert_eq!(lab.path(&host(59_000)).unwrap(), [out(1, 1, label)]);
    }
    assert_eq!(lab.speaker.network_at(router(1), 20_049 + 2 * 7000), Some(host(59_000)));
    assert_eq!(lab.speaker.network_at(router(1), 20_050 + 2 * 7000), None);
}

/// There are tens of thousands of them.
#[test]
fn size_of_a_class() {
    assert!(size_of::<crate::database::Class>() <= 136);
}
