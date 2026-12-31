//! SIDs of adjacencies (RFC 8402 3.4, RFC 8665 6).

use super::*;

/// The SID of the adjacency with router r on an interface.
fn sid(lab: &Lab, r: u32, iface: u32) -> Option<AdjSid> {
    let is_it = |at: &NextHop| *at == NextHop { iface, address: gateway(r, iface) };
    let announced = lab.tables.announced.iter().flat_map(|a| &a.adjacencies);
    announced.into_iter().find(|(at, _)| is_it(at)).map(|(_, sid)| *sid)
}
fn label(lab: &Lab, r: u32, iface: u32) -> u32 {
    sid(lab, r, iface).unwrap().label
}
fn configure(lab: &mut Lab, iface: u32, label: impl Into<Option<u32>>) {
    lab.speaker.set_interface(iface, InterfaceOptions { adjacency_label: label.into() });
}

/// Labels stay while the adjacency is the same, whatever else changes.
#[test]
fn dynamic_labels_stay() {
    let mut lab = Lab::new();
    lab.connect(1, 1);
    // A network with several routers: each of them has a SID (RFC 8665 6.2).
    [2, 3, 4].iter().for_each(|r| lab.connect(*r, 2));
    lab.settle();
    let labels = |lab: &Lab| [(1, 1), (2, 2), (3, 2), (4, 2)].map(|(r, i)| label(lab, r, i));
    let first = labels(&lab);
    assert_eq!(BTreeSet::from(first).len(), 4);
    for (r, iface) in [(1, 1), (2, 2), (3, 2), (4, 2)] {
        let s = sid(&lab, r, iface).unwrap();
        assert_eq!((s.neighbor, s.flags, s.weight), (router(r), SidFlags::empty(), 0));
        assert_eq!(lab.entry(s.label).cloned(), forward(&[out(r, iface, None)]));
        assert_eq!(lab.speaker.label(s.label), Some(Meaning::Adjacency { router: router(r) }));
    }

    // Another configuration, another neighbor, and one which goes and comes back before anybody looks
    let prefixes =
        vec![OwnPrefix { net: loopback(WE), index: 5, egress_label: EgressLabel::Implicit, anycast: false }];
    let options = crate::Options { prefixes, global: blocks(&[(16000, 100)]), ..Lab::options() };
    assert!(lab.speaker.reconfigure(lab.now, options));
    lab.connect(5, 2);
    lab.speaker.set_neighbor(2, gateway(3, 2), None);
    lab.connect(3, 2);
    lab.settle();
    assert_eq!(labels(&lab), first);

    // Another router with the same address, and one which was lost for a while
    lab.speaker.set_neighbor(2, gateway(3, 2), Some(router(6)));
    lab.speaker.set_neighbor(1, gateway(1, 1), None);
    let actions = lab.settle();
    assert_eq!(sid(&lab, 1, 1), None);
    let free = |label| actions.contains(&Action::FreeLabel { label, rest: secs(30) });
    assert!(free(first[0]) && free(first[2]) && !free(first[1]));
    lab.connect(1, 1);
    lab.settle();
    let new = labels(&lab);
    assert_eq!([new[1], new[3]], [first[1], first[3]]);
    assert!(!first.contains(&new[0]) && !first.contains(&new[2]));
}

/// Configured labels are persistent. Links to one router with the same label share the traffic (RFC 8402 3.4.1).
#[test]
fn configured_labels() {
    let mut lab = Lab::new();
    [(1, 1), (1, 2), (2, 3)].iter().for_each(|(r, i)| lab.connect(*r, *i));
    configure(&mut lab, 1, 15001);
    lab.settle();
    let one = sid(&lab, 1, 1).unwrap();
    assert_eq!((one.label, one.flags), (15001, SidFlags::PERSISTENT));
    let dynamic = label(&lab, 1, 2);

    configure(&mut lab, 2, 15001);
    let actions = lab.settle();
    let group = SidFlags::PERSISTENT | SidFlags::GROUP;
    for iface in [1, 2] {
        let s = sid(&lab, 1, iface).unwrap();
        assert_eq!((s.label, s.flags), (15001, group));
    }
    assert_eq!(lab.entry(15001).cloned(), forward(&[out(1, 1, None), out(1, 2, None)]));
    assert_eq!(actions.last(), Some(&Action::FreeLabel { label: dynamic, rest: secs(30) }));
    assert_eq!(lab.speaker.conflicts(), []);

    // One link fails: the label stays.
    lab.speaker.set_neighbor(1, gateway(1, 1), None);
    lab.settle();
    assert_eq!(sid(&lab, 1, 2).map(|s| (s.label, s.flags)), Some((15001, SidFlags::PERSISTENT)));
    assert_eq!(lab.entry(15001).cloned(), forward(&[out(1, 2, None)]));

    // A label which is not in the local block is not used, and so is none when there is no configuration.
    configure(&mut lab, 3, 14999);
    configure(&mut lab, 2, None);
    lab.settle();
    assert!(label(&lab, 1, 2) >= DYNAMIC && label(&lab, 1, 2) < 15000);
    assert!(label(&lab, 2, 3) < 14999);
}

/// One label for several routers: the lowest adjacency gets it, a single one before parallel links (RFC 8660
/// 2.5.1). All orders of events have the same result.
#[test]
fn one_label_for_several_routers() {
    let links = [(3, 1), (2, 1), (4, 1), (1, 2), (1, 3)];
    for shift in 0..links.len() {
        let mut lab = Lab::new();
        [1, 2, 3].iter().for_each(|i| configure(&mut lab, *i, 15001));
        let order = links.iter().cycle().skip(shift).take(links.len());
        order.for_each(|(r, iface)| lab.connect(*r, *iface));
        lab.settle();
        assert_eq!((label(&lab, 2, 1), lab.speaker.adjacencies().count()), (15001, 5));
        let others = [(3, 1), (4, 1), (1, 2), (1, 3)].map(|(r, i)| label(&lab, r, i));
        assert!(BTreeSet::from(others).len() == 4 && !others.contains(&15001));
        let conflicts = lab.speaker.conflicts();
        let text = "label 15001: 192.0.2.2 has it, configured for 192.0.2.2, 192.0.2.3, 192.0.2.4, 192.0.2.1";
        assert_eq!(conflicts.iter().map(Conflict::to_string).collect::<Vec<_>>(), [text]);

        // Its label may still be in use elsewhere, so nobody else gets it at once.
        lab.speaker.set_neighbor(1, gateway(2, 1), None);
        lab.settle();
        assert_eq!((lab.entry(15001), label(&lab, 3, 1)), (None, others[0]));
        assert_eq!(lab.speaker.next_time(), secs(30));
        lab.pass(secs(29));
        assert_eq!(lab.entry(15001), None);
        lab.pass(secs(1));
        assert_eq!((label(&lab, 3, 1), lab.speaker.next_time()), (15001, Btime::INFINITY));
        // When the first one comes back, it is lower again.
        lab.connect(2, 1);
        lab.settle();
        assert_eq!(lab.entry(15001), None);
        lab.pass(secs(30));
        assert_eq!(label(&lab, 2, 1), 15001);
    }
}

/// Without labels, adjacencies have no SIDs until there are some.
#[test]
fn shortage() {
    let mut lab = Lab::new();
    lab.world.limit = 1;
    lab.connect(1, 1);
    lab.connect(2, 2);
    lab.settle();
    assert_eq!((lab.tables.entries.len(), &lab.reports[..]), (1, &[Report::NoLabels][..]));
    lab.pass(secs(20));
    assert_eq!((sid(&lab, 2, 2), lab.reports.len()), (None, 1));
    lab.world.limit = 2;
    lab.pass(secs(5));
    assert!(sid(&lab, 2, 2).is_some());
    assert_eq!(lab.speaker.next_time(), Btime::INFINITY);
}
