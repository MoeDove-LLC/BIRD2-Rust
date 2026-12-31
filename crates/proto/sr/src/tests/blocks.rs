//! Changes of our own blocks while neighbors use labels of the old ones. The simulation does this in networks.

use super::*;

fn change(lab: &mut Lab, global: &[(u32, u32)], local: &[(u32, u32)]) -> Vec<Action> {
    let options = crate::Options::new(router(WE), blocks(global), blocks(local));
    assert_eq!(options.check(), Ok(()));
    assert!(lab.speaker.reconfigure(lab.now, options));
    lab.settle()
}
fn global(lab: &Lab) -> LabelBlocks {
    lab.tables.announced.as_ref().unwrap().caps.global.clone()
}
/// Label of the path to router 1.
fn own_label(lab: &Lab) -> Option<u32> {
    lab.tables.paths[&loopback(1)].1
}

/// A block elsewhere: both labels lead to the network until all neighbors know the new one.
#[test]
fn another_block() {
    let mut lab = Lab::with_neighbors();
    let first = lab.entry(16001).cloned();
    let actions = change(&mut lab, &[(40000, 8000)], LOCAL);
    assert!(matches!(actions.last(), Some(Action::Announce(Some(_)))));
    assert_eq!((lab.entry(40001).cloned(), lab.entry(16001).cloned()), (first.clone(), first));
    assert_eq!((global(&lab), own_label(&lab)), (blocks(&[(40000, 8000)]), Some(40001)));
    assert_eq!((lab.speaker.block_change(), &lab.reports[..]), (Some(secs(30)), &[][..]));

    // Routes and SIDs change for both of them.
    lab.speaker.set_route(&loopback(1), Some(&via(&[hop(2, 2)])));
    lab.record(record(3, OURS, vec![prefix(loopback(3), 33, SidFlags::empty())]));
    lab.settle();
    let both = [40001, 16001].map(|l| lab.entry(l).cloned());
    assert_eq!(both, [forward(&[out(2, 2, 16001)]), forward(&[out(2, 2, 16001)])]);
    let labels: Vec<_> = lab.tables.entries.keys().copied().filter(|l| *l > 15000).collect();
    assert_eq!(labels, [16001, 16002, 16033, 40001, 40002, 40033]);
    lab.pass(secs(30));
    assert_eq!((lab.entry(16001), lab.speaker.block_change()), (None, None));
    assert_eq!(lab.tables.entries.len(), 3 + 3);
}

/// More labels behind the old ones change nothing for anybody.
#[test]
fn larger_block() {
    let mut lab = Lab::with_neighbors();
    let far = record(9, OURS, vec![prefix(loopback(9), 8005, SidFlags::empty())]);
    lab.record(far);
    lab.record(record(1, &[(16000, 9000)], vec![prefix(loopback(1), 1, SidFlags::empty())]));
    lab.speaker.set_route(&loopback(9), Some(&via(&[hop(1, 1)])));
    lab.settle();
    assert_eq!(lab.path(&loopback(9)), None);
    let actions = change(&mut lab, &[(16000, 8000), (50000, 10)], LOCAL);
    let is_new = |a: &Action| matches!(a, Action::Entry { label: 50005, .. });
    assert!(is_new(&actions[0]) && actions.len() == 3, "{actions:?}");
    lab.pass(secs(30));
    assert_eq!(own_label(&lab), Some(16001));
}

/// Labels which get another meaning: neighbors hear that we have no block, and get the new one later. Until
/// then the old labels keep their entries, and paths go on without a label of ours.
#[test]
fn block_with_other_meanings() {
    let mut lab = Lab::with_neighbors();
    let hops = lab.path(&loopback(1)).unwrap().to_vec();
    change(&mut lab, &[(16001, 8000)], LOCAL);
    assert_eq!(lab.speaker.label(16002), Some(Meaning::Prefix(loopback(2))));
    assert_eq!((global(&lab), own_label(&lab)), (LabelBlocks::default(), None));
    assert_eq!(lab.path(&loopback(1)).unwrap(), hops);
    assert_eq!(lab.unused(1, &loopback(1)), Some(Unused::BlockChange));
    let report = "Labels get another meaning, so none are announced for 30 s";
    assert_eq!(lab.reports.iter().map(Report::to_string).collect::<Vec<_>>(), [report]);
    lab.pass(secs(29));
    assert_eq!(lab.speaker.label(16002), Some(Meaning::Prefix(loopback(2))));
    lab.pass(secs(1));
    assert_eq!(lab.speaker.label(16002), Some(Meaning::Prefix(loopback(1))));
    assert_eq!((global(&lab), own_label(&lab)), (blocks(&[(16001, 8000)]), Some(16002)));

    // The user returns to the old block before the time is over.
    lab.pass(secs(100));
    change(&mut lab, OURS, LOCAL);
    lab.pass(secs(10));
    let actions = change(&mut lab, &[(16001, 8000)], LOCAL);
    assert!(actions.iter().all(|a| !matches!(a, Action::Entry { .. })), "{actions:?}");
    assert_eq!((global(&lab), own_label(&lab)), (blocks(&[(16001, 8000)]), Some(16002)));
    lab.pass(secs(100));
    assert_eq!(global(&lab), blocks(&[(16001, 8000)]));
}

/// A new global block over the old local one: SIDs of adjacencies must be gone before.
#[test]
fn global_block_over_the_local_one() {
    let mut lab = Lab::with_neighbors();
    lab.speaker.set_interface(1, InterfaceOptions { adjacency_label: Some(15001) });
    lab.settle();
    assert!(lab.entry(15001).is_some());
    change(&mut lab, &[(15000, 1000)], &[(16000, 100)]);
    // The adjacency has a dynamic label meanwhile.
    assert!(lab.entry(15001).is_none());
    assert_eq!(lab.speaker.adjacencies().filter(|(.., sid)| sid.is_some()).count(), 3);
    lab.pass(secs(29));
    assert!(lab.entry(15001).is_none());
    lab.pass(secs(1));
    assert_eq!(lab.speaker.label(15001), Some(Meaning::Prefix(loopback(1))));
    // The first label of the old global block means an adjacency now.
    lab.speaker.set_interface(1, InterfaceOptions { adjacency_label: Some(16001) });
    lab.settle();
    assert_eq!(lab.speaker.label(16001), Some(Meaning::Adjacency { router: router(1) }));
}
