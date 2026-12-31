//! One test for each rule about labels, entries and paths.

use super::*;

const NP: SidFlags = SidFlags::NO_PHP;
const FAR: u32 = 9;

fn explicit_null() -> SidFlags {
    SidFlags::NO_PHP | SidFlags::EXPLICIT_NULL
}

/// The network of RFC 8660 A.1 as R2 sees it: SRGB [1000,5000], R3 behind two links, R8 behind R3, and an
/// anycast loopback of R4 and R5, of which only R4 announces the SID.
#[test]
fn figures_1_and_2_of_rfc_8660() {
    let block = &[(1000, 4001)][..];
    let options = crate::Options::new(router(2), blocks(block), blocks(LOCAL));
    let mut lab = Lab::with(options);
    lab.world.next_label = 9000;
    let anycast = net("198.51.100.9/32");
    for (r, ifaces) in [(1, &[1][..]), (3, &[2, 3, 4]), (4, &[5]), (5, &[6])] {
        let sids = match r {
            4 => {
                vec![
                    prefix(loopback(4), 4, SidFlags::empty()),
                    prefix(anycast.clone(), 1009, SidFlags::empty()),
                ]
            }
            5 => vec![],
            _ => vec![prefix(loopback(r), r, SidFlags::empty())],
        };
        lab.record(record(r, block, sids));
        ifaces.iter().for_each(|i| lab.connect(r, *i));
        let hops: Vec<_> = ifaces.iter().map(|i| hop(r, *i)).collect();
        lab.speaker.set_route(&loopback(r), Some(&via(&hops)));
    }
    lab.record(record(8, block, vec![prefix(loopback(8), 8, SidFlags::empty())]));
    lab.speaker.set_route(&loopback(8), Some(&via(&[hop(3, 2), hop(3, 3)])));
    lab.speaker.set_route(&anycast, Some(&via(&[hop(4, 5), hop(5, 6)])));
    lab.settle();

    // CONTINUE on both links to R3, and NEXT as the penultimate hop.
    assert_eq!(lab.entry(1008).cloned(), forward(&[out(3, 2, 1008), out(3, 3, 1008)]));
    assert_eq!(lab.entry(1001).cloned(), forward(&[out(1, 1, None)]));
    // R5 has the address, but does not say what it wants. It knows the label from R4.
    assert_eq!(lab.entry(2009).cloned(), forward(&[out(4, 5, None), out(5, 6, 2009)]));
    assert_eq!(lab.path(&anycast).unwrap(), [out(4, 5, None), out(5, 6, 2009)]);
    assert_eq!(lab.speaker.conflicts(), []);
    // R5 announced no SID for itself.
    assert_eq!(lab.path(&loopback(5)), None);
    // One SID for each link, also to the same neighbor (RFC 8402 3.4)
    let sids: BTreeSet<_> = lab.speaker.adjacencies().map(|(.., sid)| sid.unwrap().label).collect();
    assert_eq!(sids, (9001..=9006).collect());

    // R3 announces no SID any more: the owner of the prefix is a different router.
    lab.record(record(3, block, vec![]));
    lab.settle();
    assert_eq!((lab.entry(1003), lab.path(&loopback(3))), (None, None));
    assert_eq!(lab.entry(1008).cloned(), forward(&[out(3, 2, 1008), out(3, 3, 1008)]));
}

/// The four rules of docs/LABELS.md with each value of the flags, for a prefix of the next router.
#[test]
fn flags_of_the_next_router() {
    let mut lab = Lab::with_neighbors();
    let p = loopback(1);
    let block = &[(20000, 100)][..];
    for (flags, label) in [
        (SidFlags::empty(), None),
        // The other flag means nothing then.
        (SidFlags::EXPLICIT_NULL, None),
        (explicit_null(), Some(0)),
        (NP, Some(20001)),
    ] {
        lab.record(record(1, block, vec![prefix(p.clone(), 1, flags)]));
        lab.settle();
        assert_eq!(lab.entry(16001).cloned(), forward(&[out(1, 1, label)]), "{flags:?}");
        assert_eq!(lab.path(&p).unwrap(), [out(1, 1, label)], "{flags:?}");
    }
    // Without a block, just the last one of them needs a label.
    lab.record(record(1, &[], vec![prefix(p.clone(), 1, explicit_null())]));
    lab.settle();
    assert_eq!(lab.path(&p).unwrap(), [out(1, 1, 0)]);
    lab.record(record(1, &[], vec![prefix(p.clone(), 1, NP)]));
    lab.settle();
    assert_eq!((lab.entry(16001), lab.path(&p)), (None, None));

    // Flags of others do not matter, only those of the next router (RFC 8665 5).
    let far = net("198.51.100.1/32");
    lab.record(record(FAR, OURS, vec![prefix(far.clone(), 50, explicit_null())]));
    lab.speaker.set_route(&far, Some(&via(&[hop(2, 2)])));
    lab.settle();
    assert_eq!(lab.path(&far).unwrap(), [out(2, 2, 16050)]);
    // They matter also when the route goes elsewhere behind it.
    lab.record(record(2, OURS, vec![prefix(far.clone(), 50, explicit_null())]));
    lab.settle();
    assert_eq!(lab.path(&far).unwrap(), [out(2, 2, 0)]);
}

/// IPv6 has a null label of its own.
#[test]
fn null_label_of_ip6() {
    let mut lab = Lab::with_neighbors();
    let p = net("2001:db8::1/128");
    lab.record(record(1, OURS, vec![prefix(p.clone(), 70, explicit_null())]));
    lab.speaker.set_route(&p, Some(&via(&[hop(1, 1)])));
    lab.settle();
    assert_eq!(lab.path(&p).unwrap(), [out(1, 1, 2)]);
}

/// SIDs of mapping servers (RFC 8661 3.2): the router itself goes before them, then comes the preference,
/// and flags mean nothing.
#[test]
fn mapping_servers() {
    let mut lab = Lab::with_neighbors();
    let p = loopback(FAR);
    let server = |r, index, preference| {
        let mut n = record(r, OURS, vec![mapped(p.clone(), index)]);
        n.prefixes[0].sids[0].flags = explicit_null();
        n.sr.as_mut().unwrap().server_preference = preference;
        n
    };
    lab.speaker.set_route(&p, Some(&via(&[hop(1, 1)])));
    lab.record(server(20, 60, None));
    lab.settle();
    assert_eq!(lab.path(&p).unwrap(), [out(1, 1, 16060)]);
    // 128 is meant without a preference, and 0 means that nobody should use it.
    for (preference, index) in [(Some(127), 60), (Some(128), 60), (Some(129), 61), (Some(0), 60)] {
        lab.record(server(21, 61, preference));
        lab.settle();
        assert_eq!(lab.path(&p).unwrap(), [out(1, 1, 16000 + index)], "{preference:?}");
    }
    assert_eq!(lab.unused(21, &p), Some(Unused::UnwantedServer));
    lab.record(record(FAR, OURS, vec![prefix(p.clone(), 9, NP)]));
    lab.settle();
    assert_eq!(lab.path(&p).unwrap(), [out(1, 1, 16009)]);
    // That is no conflict.
    assert_eq!(lab.speaker.conflicts(), []);
    lab.speaker.set_record(LsKey::Router(router(FAR)), None);

    // The next router does not do segment routing. It gets packets without a label when the prefix is its
    // own, but not when it only has its router ID as an address and belongs to somebody behind it.
    lab.connect(FAR, 4);
    for (origin, expected) in [(None, None), (Some(1), None), (Some(FAR), Some(&[out(FAR, 4, None)][..]))] {
        let hops = [hop(FAR, 4)].into_iter().collect();
        lab.speaker.set_route(&p, Some(&Route::Via { hops, metric: 10, origin: origin.map(router) }));
        lab.settle();
        assert_eq!(lab.path(&p), expected, "{origin:?}");
    }
    // One which does it gets no label either (RFC 8665 5), unless it asks for it with a SID of its own.
    for (sids, label) in [(vec![], None), (vec![prefix(p.clone(), 9, NP)], Some(16009))] {
        lab.record(record(FAR, OURS, sids));
        lab.settle();
        assert_eq!(lab.path(&p).unwrap(), [out(FAR, 4, label)]);
    }
    lab.speaker.set_record(LsKey::Router(router(FAR)), None);

    // Two servers of the same rank contradict each other.
    lab.record(server(22, 63, None));
    lab.settle();
    assert_eq!(lab.path(&p).unwrap(), [out(FAR, 4, None)]);
    assert_eq!(lab.speaker.conflicts().len(), 1);
}

/// Next routers without labels: that of LDP is used in the MPLS table, otherwise they are left out (RFC 8660
/// 2.10.1).
#[test]
fn next_routers_without_labels() {
    let mut lab = Lab::with_neighbors();
    let p = loopback(FAR);
    lab.record(record(FAR, OURS, vec![prefix(p.clone(), 9, SidFlags::empty())]));
    lab.speaker.set_route(&p, Some(&via(&[hop(1, 1), hop(2, 2), hop(3, 3), hop(4, 4)])));
    lab.record(record(2, &[(30000, 9)], vec![]));
    let foreign = LsNode::new(LsKey::Router(router(3)));
    lab.record(foreign.clone());
    lab.settle();
    let states = |lab: &Lab| -> Vec<HopState> {
        lab.speaker.class(&loopback(FAR)).unwrap().next_hops.iter().map(|(_, s)| s.unwrap()).collect()
    };
    assert_eq!(lab.entry(16009).cloned(), forward(&[out(1, 1, 16009)]));
    let first = HopState::Labelled { router: router(1), label: 16009 };
    let small = HopState::SmallBlock { router: router(2) };
    let reasons = [first, small, HopState::NoSegments { router: router(3) }, HopState::NotNeighbor];
    assert_eq!(states(&lab), reasons);
    let texts = ["label 16009 of 192.0.2.1", "192.0.2.2 has no label for the index"];
    assert_eq!(reasons.map(|s| s.to_string())[..2], texts);

    lab.world.ldp = [(2, 700), (3, 3), (4, 900)].map(|(r, l)| ((p.clone(), gateway(r, r)), l)).into();
    lab.speaker.label_changed(&p);
    let actions = lab.settle();
    let all = [out(1, 1, 16009), out(2, 2, 700), out(3, 3, None), out(4, 4, 900)];
    assert_eq!(lab.entry(16009).cloned(), forward(&all));
    // The path has only labels which are ours to give, so it has not changed.
    assert_eq!((lab.path(&p).unwrap(), actions.len()), (&all[..1], 1));
    assert_eq!(states(&lab)[2], HopState::Ldp { label: 3 });

    // Those of segment routing go before labels of LDP.
    lab.record(record(2, &[(30000, 10)], vec![]));
    lab.settle();
    assert_eq!(lab.path(&p).unwrap(), [out(1, 1, 16009), out(2, 2, 30009)]);

    // Nothing remains but LDP: the MPLS table has an entry, and there is no path.
    lab.speaker.set_route(&p, Some(&via(&[hop(3, 3), hop(4, 4)])));
    lab.settle();
    assert_eq!((lab.path(&p), lab.entry(16009).cloned()), (None, forward(&all[2..])));
    lab.world.ldp.clear();
    lab.speaker.label_changed(&p);
    lab.settle();
    assert_eq!(lab.entry(16009), None);

    // The algorithm is missing, or the router is unreachable.
    let mut strict = record(3, OURS, vec![]);
    strict.sr.as_mut().unwrap().algorithms = [1].into_iter().collect();
    lab.record(strict);
    lab.settle();
    assert_eq!(states(&lab)[0], HopState::NoSegments { router: router(3) });
    lab.record(LsNode { reachable: false, ..record(3, OURS, vec![]) });
    lab.settle();
    assert_eq!(states(&lab)[0], HopState::NoSegments { router: router(3) });
    lab.record(record(3, OURS, vec![]));
    lab.settle();
    assert_eq!(lab.path(&p).unwrap(), [out(3, 3, 16009)]);
}

/// Our own SIDs: what is announced, and entries of those which are on this router. Neighbors remove the label
/// or not, the entry is always there (RFC 8402 3.1.2).
#[test]
fn own_prefixes() {
    let own = |net: &str, index, egress_label, anycast| OwnPrefix {
        net: super::net(net),
        index,
        egress_label,
        anycast,
    };
    let prefixes = vec![
        own("192.0.2.0/32", 10, EgressLabel::Implicit, false),
        own("198.51.100.1/32", 11, EgressLabel::Explicit, true),
        own("203.0.113.0/24", 12, EgressLabel::Own, false),
        own("198.51.100.2/32", 13, EgressLabel::Own, false),
    ];
    let options = crate::Options { prefixes, max_depth: Some(10), ..Lab::options() };
    assert_eq!(options.check(), Ok(()));
    let mut lab = Lab::with(options);
    for p in ["192.0.2.0/32", "198.51.100.1/32", "203.0.113.0/24"] {
        lab.speaker.set_route(&net(p), Some(&Route::Local));
    }
    lab.settle();
    let entries: Vec<_> = lab.tables.entries.iter().collect();
    assert_eq!(entries, [(&16010, &Entry::Local), (&16011, &Entry::Local), (&16012, &Entry::Local)]);
    assert!(lab.tables.paths.is_empty());
    let announced = lab.tables.announced.clone().unwrap();
    let flags: Vec<_> = announced.prefixes.iter().map(|p| (p.flags, p.sids[0].flags)).collect();
    let (node, anycast) = (PrefixFlags::NODE, PrefixFlags::ANYCAST);
    let empty = SidFlags::empty();
    assert_eq!(flags, [(node, empty), (anycast, explicit_null()), (PrefixFlags::empty(), NP)]);
    assert_eq!(announced.caps.algorithms[..], [0]);
    let caps = announced.caps;
    assert_eq!((caps.global, caps.local, caps.max_depth), (blocks(OURS), blocks(LOCAL), Some(10)));
    // Nobody hears of a network which is not here, as there is no entry, so we do not use its SID either.
    assert_eq!(lab.unused(WE, &net("198.51.100.2/32")), Some(Unused::NotOurs));
    let other = prefix(net("198.51.100.2/32"), 14, empty);
    lab.record(record(1, OURS, vec![other]));
    lab.speaker.set_route(&net("198.51.100.2/32"), Some(&via(&[hop(1, 1)])));
    lab.connect(1, 1);
    lab.settle();
    assert_eq!(lab.path(&net("198.51.100.2/32")).unwrap(), [out(1, 1, None)]);
    // It comes: first the entry, then others hear of it. When it goes, it is the other way round.
    lab.speaker.set_route(&net("198.51.100.2/32"), Some(&Route::Local));
    let actions = lab.settle();
    let entry = actions.iter().position(|a| matches!(a, Action::Entry { label: 16013, entry: Some(_) }));
    let announce = actions.iter().position(|a| matches!(a, Action::Announce(_)));
    assert!(entry.is_some() && entry < announce, "{actions:?}");
    assert_eq!(lab.tables.announced.as_ref().unwrap().prefixes.len(), 4);
    lab.speaker.set_route(&net("198.51.100.2/32"), None);
    let actions = lab.settle();
    assert_eq!(actions.last(), Some(&Action::Entry { label: 16013, entry: None }));
    assert_eq!(lab.tables.announced.as_ref().unwrap().prefixes.len(), 3);

    // Our record in the database may be older than our options.
    lab.record(record(WE, &[], vec![prefix(loopback(1), 14, empty)]));
    assert_eq!(lab.settle(), []);

    // Somebody else announces a SID for a network which is here, too: packets with it end here.
    lab.speaker.set_route(&net("198.51.100.77/32"), Some(&Route::Local));
    lab.record(record(2, OURS, vec![prefix(net("198.51.100.77/32"), 77, empty)]));
    lab.settle();
    assert_eq!(lab.entry(16077), Some(&Entry::Local));
}

/// A label is changed before it is announced, and removed after everything else.
#[test]
fn order_of_actions() {
    let mut lab = Lab::with_neighbors();
    let own = |index| OwnPrefix { net: loopback(WE), index, egress_label: EgressLabel::Own, anycast: false };
    lab.speaker.set_route(&loopback(WE), Some(&Route::Local));
    let options = crate::Options { prefixes: vec![own(40)], ..Lab::options() };
    assert!(lab.speaker.reconfigure(lab.now, options));
    let actions = lab.settle();
    assert!(matches!(actions[..], [Action::Entry { label: 16040, .. }, Action::Announce(_)]), "{actions:?}");

    let options = crate::Options { prefixes: vec![own(41)], ..Lab::options() };
    assert!(lab.speaker.reconfigure(lab.now, options));
    let actions = lab.settle();
    let [Action::Entry { label: 16041, .. }, Action::Announce(_), Action::Entry { label: 16040, entry: None }] =
        &actions[..]
    else {
        panic!("{actions:?}")
    };
    // The path has our label only after the entry (see `Lab::apply`).
    lab.record(record(1, OURS, vec![prefix(loopback(1), 42, SidFlags::empty())]));
    let actions = lab.settle();
    let [Action::Entry { label: 16042, .. }, Action::Path { label: Some(16042), .. }, Action::Entry { label: 16001, entry: None }] =
        &actions[..]
    else {
        panic!("{actions:?}")
    };
    // Another router ID is another router.
    assert!(!lab.speaker.reconfigure(lab.now, crate::Options { router_id: 1, ..Lab::options() }));
}

/// Two prefixes change their indexes at once. Nobody may be told that a label leads to the wrong one, which
/// `Lab::apply` checks.
#[test]
fn exchanged_indexes() {
    let mut lab = Lab::with_neighbors();
    for turn in 0..2 {
        let (a, b) = [(2, 1), (1, 2)][turn];
        lab.record(record(1, OURS, vec![prefix(loopback(1), a, SidFlags::empty())]));
        lab.record(record(2, OURS, vec![prefix(loopback(2), b, SidFlags::empty())]));
        lab.settle();
        for (r, index) in [(1, a), (2, b)] {
            assert_eq!(lab.speaker.label(16000 + index), Some(Meaning::Prefix(loopback(r))));
            assert_eq!(lab.tables.paths[&loopback(r)].1, Some(16000 + index));
        }
        assert_eq!(lab.speaker.conflicts(), []);
    }
}

/// A route which changes twice before anybody looks. Both ends have the same label, but not the same next hop.
#[test]
fn two_changes_at_once() {
    let mut lab = Lab::with_neighbors();
    let p = loopback(FAR);
    lab.record(record(FAR, OURS, vec![prefix(p.clone(), 9, SidFlags::empty())]));
    for r in 4..=6 {
        lab.connect(r, r);
        lab.record(record(r, OURS, vec![]));
    }
    lab.speaker.set_route(&p, Some(&via(&[hop(4, 4)])));
    lab.settle();
    lab.speaker.set_route(&p, Some(&via(&[hop(5, 5)])));
    lab.speaker.set_route(&p, Some(&via(&[hop(6, 6)])));
    lab.settle();
    assert_eq!(lab.path(&p).unwrap(), [out(6, 6, 16009)]);
    // And back to the same
    lab.speaker.set_route(&p, None);
    lab.speaker.set_route(&p, Some(&via(&[hop(6, 6)])));
    assert_eq!(lab.settle(), []);
}

/// Reasons why SIDs are not used, those which are in the record already.
#[test]
fn unused_sids() {
    let mut lab = Lab::with_neighbors();
    let of = |net: u32, sid: PrefixSid| LsPrefix {
        sids: [sid].into_iter().collect(),
        ..prefix(loopback(net), 0, NP)
    };
    let sid = |index| PrefixSid { algorithm: 0, flags: NP, sid: SidValue::Index(index), count: 1 };
    let list = vec![
        of(100, PrefixSid { sid: SidValue::Label(16100), ..sid(0) }),
        of(101, PrefixSid { count: 2, ..sid(1) }),
        of(102, PrefixSid { algorithm: 1, ..sid(2) }),
        // Two for one prefix, in one TLV or in two (RFC 8665 5)
        LsPrefix { sids: [sid(3), sid(30)].into_iter().collect(), ..prefix(loopback(103), 0, NP) },
        of(104, sid(4)),
        of(104, sid(4)),
        of(105, sid(8000)),
        of(106, sid(6)),
        // The same prefix once more, but for another algorithm
        of(106, PrefixSid { algorithm: 1, ..sid(7) }),
    ];
    lab.record(record(FAR, OURS, list));
    lab.settle();
    let states: Vec<_> = lab.speaker.sids().filter(|s| s.router == router(FAR)).map(|s| s.label).collect();
    let repeated = || Err(Unused::Repeated);
    let expected = [
        Err(Unused::LocalLabel),
        Err(Unused::Range),
        Err(Unused::Algorithm(1)),
        repeated(),
        repeated(),
        repeated(),
        repeated(),
        Err(Unused::OutsideBlock { index: 8000 }),
        Ok(16006),
        Err(Unused::Algorithm(1)),
    ];
    assert_eq!(states, expected);
    let report =
        "SID of 192.0.2.105/32 from 192.0.2.9 is not used: index 8000 is outside of our global block";
    assert_eq!(lab.reports.iter().map(Report::to_string).collect::<Vec<_>>(), [report]);

    lab.speaker.set_record(
        LsKey::Router(router(FAR)),
        Some(&Rc::new(LsNode { reachable: false, ..record(FAR, OURS, vec![of(106, sid(6))]) })),
    );
    lab.settle();
    assert_eq!(lab.unused(FAR, &loopback(106)), Some(Unused::Unreachable));
}

/// Mistakes in a configuration.
#[test]
fn checks_of_options() {
    let own = |net: &str, index| OwnPrefix {
        net: super::net(net),
        index,
        egress_label: EgressLabel::Implicit,
        anycast: false,
    };
    let with = |prefixes| crate::Options { prefixes, ..Lab::options() }.check().unwrap_err();
    let two = with(vec![own("192.0.2.1/32", 1), own("192.0.2.2/32", 1)]);
    assert_eq!(two, "Two networks have the index 1");
    assert_eq!(with(vec![own("192.0.2.1/32", 1), own("192.0.2.1/32", 2)]), "192.0.2.1/32 has two SIDs");
    let large = with(vec![own("192.0.2.1/32", 8000)]);
    assert_eq!(large, "Index 8000 of 192.0.2.1/32 is not below 8000, the size of the global block");
    let of = |global, local| crate::Options::new(1, blocks(global), blocks(local)).check();
    assert!(of(&[(16000, 100), (16050, 100)], LOCAL).is_err());
    assert!(of(OURS, &[(23999, 1)]).is_err());
    assert_eq!(of(OURS, &[(24000, 1)]), Ok(()));
    // RFC 8660 A.2.3 has a label of the global block for an adjacency. That is refused here.
    let options = Lab::options();
    assert_eq!((options.check_label(15001), options.check_label(16007).is_err()), (Ok(()), true));
}
