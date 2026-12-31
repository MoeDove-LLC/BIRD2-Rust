//! LSPs of others: at routers on the way and at the egress.

use super::*;

/// The LSP of x to the egress behind a, which has given it the label 500.
fn transit() -> Lab {
    let mut lab = Lab::new();
    lab.receive(X, &TestPath::new(1).from(X));
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    assert_eq!(lab.log(), ["a: Path 1", "x: Resv 1=100"]);
    lab
}
fn forward(hop: NextHop, label: u32) -> Entry {
    Entry::Forward(Hop { to: hop, label: Some(label).filter(|l| *l != IMPLICIT_NULL) })
}
impl Lab {
    fn entry(&self, label: u32) -> Option<Entry> {
        self.world.entries.get(&label).map(|(_, _, e)| *e)
    }
}

#[test]
fn from_the_beginning_to_the_end() {
    let mut lab = Lab::new();
    let steps =
        route(&[Step::strict(ip4("10.0.9.2")), Step::strict(ip4("10.0.1.2")), Step::loose(ip4("192.0.2.9"))]);
    let path = TestPath {
        route: Some(steps.clone()),
        record: Some(record(&["10.0.9.1"])),
        flags: Some(Attribute::SHARED | Attribute::LABEL_RECORDING),
        ..TestPath::new(1)
    };
    lab.receive(X, &path.from(X));
    // Everything but the hop, the routes and the TTL is as it was.
    let (to, m) = lab.one();
    let p = get!(Path, &m);
    assert_eq!((to, p.ttl, p.refresh), (A, 254, 30_000));
    assert_eq!(p.hop, RsvpHop { address: ip4("10.0.1.1"), handle: 2 });
    assert_eq!((p.route, p.record), (Some(&steps[8..]), Some(&*record(&["10.0.1.1", "10.0.9.1"]))));
    let original = path.from(X);
    let o = get!(Path, &original);
    assert_eq!((p.session, p.sender, p.traffic, p.attribute), (o.session, o.sender, o.traffic, o.attribute));
    assert!(lab.world.entries.is_empty());

    let behind = record(&["10.0.1.2", "192.0.2.9"]);
    let resv = TestResv { record: Some(behind.clone()), ..TestResv::new(&[(1, 500)]) };
    lab.receive(A, &resv.from(A));
    assert_eq!(lab.entry(100), Some(forward(A, 500)));
    let (to, m) = lab.one();
    let r = get!(Resv, &m);
    assert_eq!((to, r.style, r.refresh), (X, Style::Shared, 30_000));
    // The handle of the previous hop comes back, and our label is behind our address (RFC 3209 4.4.3).
    assert_eq!(r.hop, RsvpHop { address: ip4("10.0.9.2"), handle: 77 });
    let mut records: Vec<Record> = Records::new(r.filters[0].record.unwrap()).unwrap().collect();
    assert_eq!(records.remove(1), Record::Label { label: 100, flags: Record::GLOBAL_LABEL });
    assert_eq!(records[0], Record::Address { address: ip4("10.0.9.2"), flags: 0 });
    assert_eq!(records.len(), 3);
    assert_eq!((r.filters[0].label, r.filters[0].flow), (Some(100), &*flow(1000.0)));

    // Nothing follows from messages which say nothing new.
    let changes = lab.world.changes;
    lab.receive(X, &path.from(X));
    lab.receive(A, &resv.from(A));
    assert_eq!((lab.log().len(), lab.world.changes), (0, changes));
    let view = &lab.speaker.lsps()[0];
    assert_eq!((view.from[0], view.to, view.label), ((X, Some(100)), Some(A), Some(500)));
    let bad_name = Attribute { name: b"a\n0001 \x1b[2J", ..Attribute::NONE }.encode();
    let mut other = Lab::new();
    other.receive(X, &Path { attribute: Some(&bad_name), ..get!(Path, &original) }.encode());
    assert_eq!(other.speaker.lsps()[0].name, "a?0001 ?[2J");
    assert_eq!(
        (view.name.as_str(), view.bandwidth, view.before.len(), view.behind.len()),
        ("test", 1000.0, 1, 2)
    );

    // Our label is in the next Path, as the ingress has asked for labels.
    lab.pass(secs(2));
    let paths: Vec<Vec<u8>> = lab.sent().into_iter().filter(|(to, _)| *to == A).map(|(_, m)| m).collect();
    let records: Vec<Record> = Records::new(get!(Path, &paths[0]).record.unwrap()).unwrap().collect();
    assert_eq!(records[1], Record::Label { label: 100, flags: Record::GLOBAL_LABEL });

    lab.receive(X, &path.tear(X));
    let (to, m) = lab.one();
    let t = get!(PathTear, &m);
    assert_eq!((to, t.hop, t.sender), (A, p.hop, sender(1)));
    lab.no_lsps();
    // Nobody has a use for what comes late.
    lab.receive(X, &path.tear(X));
    lab.receive(A, &resv.tear(A));
    assert_eq!(lab.log().len(), 0);
}

/// While the socket is full, changes cost nothing: each state is sent once, as it is then, and tears are
/// in the right place between them. Nobody hears the end of what he has not heard of.
#[test]
fn full_socket() {
    let mut lab = transit();
    lab.world.space = 0;
    for rate in 1..=10 {
        lab.receive(X, &TestPath { rate: rate as f32, ..TestPath::new(1) }.from(X));
        lab.receive(A, &TestResv { rate: rate as f32, ..TestResv::new(&[(1, 500 + rate)]) }.from(A));
    }
    // The end of the reservation, and a new one
    lab.receive(A, &TestResv::new(&[(1, 510)]).tear(A));
    lab.receive(A, &TestResv { rate: 5.0, ..TestResv::new(&[(1, 520)]) }.from(A));
    lab.receive(X, &TestPath::new(2).from(X));
    lab.receive(X, &TestPath::new(2).tear(X));
    lab.receive(X, &TestPath { rate: 7.0, ..TestPath::new(2) }.from(X));
    lab.receive(X, &TestPath::new(3).from(X));
    lab.receive(X, &TestPath::new(3).tear(X));
    lab.world.space = 2;
    lab.settle();
    let mut sent = lab.sent();
    lab.world.space = usize::MAX;
    lab.settle();
    sent.extend(lab.sent());
    let texts: Vec<_> = sent.iter().map(|(_, m)| short(&decode(m).unwrap())).collect();
    // Those for a, then those for x
    assert_eq!(texts, ["Path 1", "Path 2", "ResvTear 1", "Resv 1=101"]);
    assert_eq!(get!(Path, &sent[0].1).traffic, traffic(10.0));
    assert_eq!(get!(Path, &sent[1].1).traffic, traffic(7.0));
}

/// Each interface has a socket of its own. One which is full does not hold up others.
#[test]
fn one_full_socket() {
    let mut lab = Lab::new();
    lab.world.full = vec![A.iface];
    lab.receive(X, &TestPath::new(1).from(X));
    let end = Session { endpoint: ip4(WE), ..session() };
    lab.receive(X, &TestPath { session: end, ..TestPath::new(2) }.from(X));
    assert_eq!(lab.log(), ["x: Resv 2=3"]);
    lab.world.full.clear();
    lab.settle();
    assert_eq!(lab.log(), ["a: Path 1"]);
    // What waits for an interface goes away with it.
    lab.world.full = vec![A.iface];
    lab.receive(X, &TestPath::new(3).from(X));
    assert_eq!(lab.speaker.waiting(), 1);
    lab.speaker.set_interface(lab.now, &mut lab.world, A.iface, None);
    lab.world.full.clear();
    lab.settle();
    assert_eq!((lab.speaker.waiting(), lab.log().iter().any(|m| m.starts_with("a: "))), (0, false));
    lab.speaker.check_ifaces();
}

/// Whatever neighbors do while it is full, the memory for messages has a limit.
#[test]
fn full_socket_for_long() {
    let mut lab = transit();
    lab.world.space = 0;
    let confirm = Some(ip4("192.0.2.9"));
    for _ in 0..3 {
        lab.receive(A, &TestResv::new(&[(1, 500)]).tear(A));
        lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    }
    for i in 0..30_000 {
        lab.receive(X, &TestPath::new(1).tear(X));
        lab.receive(X, &TestPath::new(1).from(X));
        lab.receive(A, &TestResv { confirm, ..TestResv::new(&[(1, 500)]) }.from(A));
        lab.receive(A, &TestResv::new(&[(1, 500)]).tear(A));
        lab.receive(A, &TestResv { confirm, ..TestResv::new(&[(1, 500)]) }.from(A));
        lab.receive(X, &TestPath { route: Some(vec![]), ..TestPath::new(2) }.from(X));
        lab.receive(X, &Hello { ttl: 1, is_request: true, source: 5, destination: 0 }.encode());
        // Labels rest for half a minute.
        lab.now += Btime::millis(if i % 40 == 0 { 31_000 } else { 0 });
    }
    assert!(lab.speaker.waiting() <= 4 * 10_010, "{}", lab.speaker.waiting());
    lab.world.space = usize::MAX;
    lab.settle();
    let sent = lab.sent();
    assert!(sent.len() <= 10_010, "{}", sent.len());
    // The ends which count are there, once.
    let count =
        |kind: &str| sent.iter().filter(|(_, m)| short(&decode(m).unwrap()).starts_with(kind)).count();
    assert_eq!(["PathTear", "Path ", "ResvTear", "Resv "].map(count), [1; 4]);
}

/// A message of others which becomes longer here than a packet can be. It is not sent.
#[test]
fn huge_messages() {
    let mut lab = Lab::new();
    // Parameters which we do not know, in the general service of the TSPEC
    let mut long = traffic(1000.0);
    let words = 1750u16;
    long.extend([&[200, 0][..], &words.to_be_bytes(), &[0; 7000]].concat());
    let length = |octets: usize, minus: u16| ((octets / 4) as u16 - minus).to_be_bytes();
    let size = long.len();
    long[..2].copy_from_slice(&(size as u16).to_be_bytes());
    long[6..8].copy_from_slice(&length(size, 2));
    long[10..12].copy_from_slice(&length(size, 3));
    let path = TestPath::new(1).from(X);
    lab.receive(X, &Path { traffic: &long, ..get!(Path, &path) }.encode());
    assert_eq!(lab.log(), ["a: Path 1"]);
    let unknown = [&[4, 0, 0xe0, 1][..], &[0; 1020]].concat();
    for (count, expected) in [(10, 1), (63, 0)] {
        let passed = unknown.repeat(count);
        let e = path_err(Error::NO_ROUTE, 0);
        lab.receive(A, &PathErr { passed: Objects::new(&passed), ..get!(PathErr, &e) }.encode());
        assert_eq!(lab.log().len(), expected, "{count}");
    }
}

/// The previous hop gets Resv at once when something has changed which comes from its Path: the handle of its
/// interface (RFC 2205 3.6), or what it wants to have recorded.
#[test]
fn resv_follows_path() {
    let behind = record(&["10.0.1.2"]);
    let mut lab = transit();
    lab.receive(A, &TestResv { record: Some(behind), ..TestResv::new(&[(1, 500)]) }.from(A));
    lab.log();
    let record = Some(record(&["10.0.9.1"]));
    let paths = [
        TestPath { handle: 78, ..TestPath::new(1) },
        TestPath { handle: 78, record: record.clone(), ..TestPath::new(1) },
        TestPath { handle: 78, record, flags: Some(Attribute::LABEL_RECORDING), ..TestPath::new(1) },
        TestPath { handle: 78, ..TestPath::new(1) },
    ];
    // Items of the recorded route: none, this router and the next one, and its label
    for (path, items) in paths.iter().zip([0, 2, 3, 0]) {
        lab.receive(X, &path.from(X));
        let sent = lab.sent();
        let resv = sent.iter().find(|(to, _)| *to == X).expect("no Resv");
        let r = get!(Resv, &resv.1);
        let count = r.filters[0].record.map_or(0, |r| Records::new(r).unwrap().count());
        assert_eq!((r.hop.handle, count, r.filters[0].label), (78, items, Some(100)));
    }
    // Other changes do not matter for it.
    lab.receive(X, &TestPath { rate: 5.0, ..paths[3].clone() }.from(X));
    assert_eq!(lab.log(), ["a: Path 1"]);
}

/// A label which the next router changes goes to the entry, not to the previous hop.
#[test]
fn another_label() {
    let mut lab = transit();
    lab.receive(A, &TestResv::new(&[(1, 501)]).from(A));
    assert_eq!((lab.entry(100), lab.log()), (Some(forward(A, 501)), vec!["x: Resv 1=100".into()]));
    lab.receive(A, &TestResv::new(&[(1, 3)]).from(A));
    assert_eq!(lab.entry(100), Some(forward(A, 3)));
    for label in [0, 2, 16, 0xfffff] {
        lab.receive(A, &TestResv::new(&[(1, label)]).from(A));
        assert_eq!(lab.entry(100), Some(forward(A, label)));
    }
    lab.log();
    for label in [1, 4, 15, 0x100000, u32::MAX] {
        lab.receive(A, &TestResv::new(&[(1, label)]).from(A));
        assert_eq!(lab.log(), ["a: ResvErr 1 24/6"], "{label}");
        assert_eq!(lab.entry(100), Some(forward(A, 0xfffff)));
    }
}

#[test]
fn at_the_egress() {
    let own = [EgressLabel::Implicit, EgressLabel::Explicit, EgressLabel::Own];
    for (label, l3pid, expected) in [
        (own[0], L3_IP4, Ok(3)),
        (own[0], 0, Ok(3)),
        (own[1], L3_IP4, Ok(0)),
        (own[1], L3_IP6, Ok(2)),
        (own[2], L3_IP4, Ok(100)),
        (own[0], 0x1234, Err(Error::BAD_L3PID)),
    ] {
        let mut lab = Lab::with(crate::Options { egress_label: label, ..Lab::options() }, |_| {});
        let session = Session { endpoint: ip4(WE), ..session() };
        let path = TestPath { session, l3pid, record: Some(record(&["10.0.9.1"])), ..TestPath::new(1) };
        lab.receive(X, &path.from(X));
        let (to, m) = lab.one();
        assert_eq!(to, X);
        match expected {
            Ok(label) => {
                let r = get!(Resv, &m);
                let f = &r.filters[0];
                assert_eq!((f.sender, f.label), (sender(1), Some(label)));
                assert_eq!((f.flow, f.record), (&*flow(1000.0), Some(&*record(&["10.0.9.2"]))));
                assert_eq!(lab.entry(100), (label == 100).then_some(Entry::Local));
                // The ingress does not want the route any more (RFC 3209 4.4.3).
                lab.receive(X, &TestPath { record: None, ..path.clone() }.from(X));
                assert_eq!(get!(Resv, &lab.one().1).filters[0].record, None);
                lab.receive(X, &path.tear(X));
                assert_eq!(lab.log().len(), 0);
            }
            Err(e) => assert_eq!(get!(PathErr, &m).error.error, e),
        }
        lab.no_lsps();
    }
}

/// The ingress says which style it wants, but a session has just one of them.
#[test]
fn styles_at_the_egress() {
    let session = Session { endpoint: ip4(WE), ..session() };
    for (flags, style) in
        [(Some(Attribute::SHARED), Style::Shared), (Some(0), Style::Fixed), (None, Style::Fixed)]
    {
        let mut lab = Lab::new();
        lab.receive(X, &TestPath { session, flags, ..TestPath::new(1) }.from(X));
        assert_eq!(get!(Resv, &lab.one().1).style, style);
        for flags in [None, Some(Attribute::SHARED)] {
            lab.receive(X, &TestPath { session, flags, ..TestPath::new(2) }.from(X));
            assert_eq!(get!(Resv, &lab.one().1).style, style);
            lab.receive(X, &TestPath { session, ..TestPath::new(2) }.tear(X));
            lab.log();
        }
    }
}

/// The ingress has not recorded itself, as freeRtr does it.
#[test]
fn empty_recorded_route() {
    let mut lab = Lab::new();
    lab.receive(X, &TestPath { record: Some(vec![]), ..TestPath::new(1) }.from(X));
    let (_, m) = lab.one();
    assert_eq!(get!(Path, &m).record, Some(&*record(&["10.0.1.1"])));
    let session = Session { endpoint: ip4(WE), ..session() };
    lab.receive(X, &TestPath { session, record: Some(vec![]), ..TestPath::new(2) }.from(X));
    let (_, m) = lab.one();
    assert_eq!(get!(Resv, &m).filters[0].record, Some(&*record(&["10.0.9.2"])));
}

/// Other protocols than IPv4 are possible, and the advertised services are brought up to date (RFC 2210 3.3).
#[test]
fn advertised_services() {
    let mut lab = Lab::with(Lab::options(), |i| i.mtu = 1400);
    let adspec = |hops: u8, mtu: u16, breaks: u8| {
        let mtu = mtu.to_be_bytes();
        let mut o = vec![0, 32, 13, 2, 0, 0, 0, 6, 1, 0, 0, 4, 4, 0, 0, 1, 0, 0, 0, hops];
        o.extend([10, 0, 0, 1, 0, 0, mtu[0], mtu[1], 2, breaks, 0, 0]);
        o
    };
    let path = TestPath { adspec: Some(adspec(1, 1500, 0)), l3pid: L3_IP6, ..TestPath::new(1) };
    lab.receive(X, &path.from(X));
    let (_, m) = lab.one();
    let p = get!(Path, &m);
    assert_eq!((p.adspec, p.l3pid), (Some(&*adspec(2, 1400, 0x80)), L3_IP6));
    // The egress reserves for packets which fit.
    let session = Session { endpoint: ip4(WE), ..session() };
    lab.receive(X, &TestPath { session, adspec: Some(adspec(1, 1300, 0)), ..path }.from(X));
    let (_, m) = lab.one();
    assert_eq!(Flow::parse(get!(Resv, &m).filters[0].flow).unwrap().bucket.max_packet, 1300);
}

/// Unknown objects of the kind 11bbbbbb go through in both directions, also when states are repeated (RFC
/// 2205 3.10).
#[test]
fn unknown_objects() {
    let unknown = |n: u8| vec![0, 8, 0xe0, n, 1, 2, 3, 4];
    let policy = vec![0, 8, 14, 1, 1, 2, 3, 4];
    let mut lab = Lab::new();
    let both = [unknown(1), policy.clone()].concat();
    let path = TestPath { passed: both.clone(), ..TestPath::new(1) };
    lab.receive(X, &path.from(X));
    assert!(get!(Path, &lab.one().1).passed.is(&both));
    let resv = TestResv { common: unknown(2), passed: unknown(3), ..TestResv::new(&[(1, 500)]) };
    lab.receive(A, &resv.from(A));
    let (_, m) = lab.one();
    let r = get!(Resv, &m);
    assert!(r.passed.is(&unknown(2)) && r.filters[0].passed.is(&unknown(3)));

    lab.pass(secs(60));
    for (_, m) in lab.sent() {
        match decode(&m).unwrap() {
            Message::Path(p) => assert!(p.passed.is(&both)),
            Message::Resv(r) => assert!(r.passed.is(&unknown(2)) && r.filters[0].passed.is(&unknown(3))),
            other => panic!("{other:?}"),
        }
    }
    // Both LSPs of a session have the same object, which is sent once, and one has another one.
    lab.receive(X, &TestPath::new(2).from(X));
    let more = [unknown(2), unknown(4)].concat();
    lab.receive(A, &TestResv { common: more.clone(), ..TestResv::new(&[(2, 501)]) }.from(A));
    let sent = lab.sent();
    assert!(get!(Resv, &sent[1].1).passed.is(&more));

    lab.receive(A, &TestResv { common: unknown(5), ..TestResv::new(&[(2, 501)]) }.tear(A));
    assert!(get!(ResvTear, &lab.sent()[0].1).passed.is(&unknown(5)));
    lab.receive(X, &TestPath { passed: unknown(6), ..TestPath::new(2) }.tear(X));
    assert!(get!(PathTear, &lab.one().1).passed.is(&unknown(6)));
    // Errors are forwarded at once with everything they have.
    let e = PathErr {
        ttl: 255,
        session: session(),
        error: ErrorSpec { node: ip4("192.0.2.9"), flags: 0, error: Error { code: 77, value: 5 } },
        passed: Objects::new(&both),
        sender: sender(1),
        traffic: Objects::default(),
    };
    lab.receive(A, &e.encode());
    let (to, m) = lab.one();
    let forwarded = get!(PathErr, &m);
    assert_eq!((to, forwarded.error, forwarded.passed), (X, e.error, e.passed));
}

// Time

/// Messages are repeated after a half to three halves of the time, and soon after a change (RFC 2205 3.7).
#[test]
fn times_of_refreshes() {
    let mut lab = Lab::new();
    lab.receive(X, &TestPath { refresh: 10_000_000, ..TestPath::new(1) }.from(X));
    lab.log();
    let start = lab.now;
    let mut times = vec![lab.now];
    while lab.now < start + secs(30_000) {
        lab.now = lab.speaker.next_time();
        lab.speaker.timeout(lab.now, &mut lab.world);
        lab.settle();
        let (_, m) = lab.one();
        assert_eq!(get!(Path, &m).refresh, 30_000);
        times.push(lab.now);
    }
    let pauses: Vec<f64> = times.windows(2).map(|t| (t[1] - t[0]).0 as f64 / 1e6).collect();
    // Nobody answers, so the first ones come sooner.
    for (pause, usual) in pauses.iter().zip([0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 16.0]) {
        assert!((usual * 0.5..=usual * 1.5 + 0.05).contains(pause), "{pause} instead of {usual}");
    }
    let later = &pauses[7..];
    assert!(later.iter().all(|p| (15.0..=45.05).contains(p)));
    // All of this range is used, evenly.
    for part in 0..3 {
        let from = 15.0 + 10.0 * f64::from(part);
        let count = later.iter().filter(|p| (from..from + 10.0).contains(*p)).count();
        assert!((250..450).contains(&count), "{count} of {} from {from}", later.len());
    }
    // Changed contents begin again.
    lab.receive(X, &TestPath { refresh: 10_000_000, rate: 5.0, ..TestPath::new(1) }.from(X));
    lab.log();
    assert!(lab.speaker.next_time() < lab.now + secs(2));

    // An answer does not cost more messages than without this.
    let mut lab = Lab::new();
    lab.receive(X, &TestPath { refresh: 10_000_000, ..TestPath::new(1) }.from(X));
    lab.receive(A, &TestResv { refresh: 10_000_000, ..TestResv::new(&[(1, 500)]) }.from(A));
    lab.log();
    let mut times = vec![lab.now];
    while times.len() < 6 {
        lab.pass(Btime::millis(50));
        let paths = lab.log().iter().filter(|m| m.starts_with("a: Path")).count();
        times.extend(std::iter::repeat_n(lab.now, paths));
    }
    let pauses = times.windows(2).map(|t| (t[1] - t[0]).0 as f64 / 1e6);
    for (pause, usual) in pauses.zip([0.25, 2.0, 4.0, 8.0, 16.0]) {
        assert!((usual * 0.5..=usual * 1.5 + 0.1).contains(&pause), "{pause} instead of {usual}");
    }

    // Without early ones
    let mut lab = Lab::with(crate::Options { first_refresh: Btime::ZERO, ..Lab::options() }, |_| {});
    lab.receive(X, &TestPath { refresh: 10_000_000, ..TestPath::new(1) }.from(X));
    lab.pass(secs(14));
    assert_eq!(lab.log().len(), 1);
    lab.pass(secs(3000));
    assert!((80..=130).contains(&lab.log().len()));
}

/// Neighbors know a new time between messages late, so it grows by at most 30 percent each time.
#[test]
fn growing_time() {
    let mut lab = Lab::new();
    lab.receive(X, &TestPath { refresh: 100_000_000, ..TestPath::new(1) }.from(X));
    lab.pass(secs(100));
    lab.log();
    let slow = InterfaceOptions { refresh: secs(300), ..Lab::iface(1) };
    lab.speaker.set_interface(lab.now, &mut lab.world, 1, Some(slow));
    let (mut last, mut before) = (30_000, lab.now);
    while last < 300_000 {
        lab.pass(secs(1));
        for (_, m) in lab.sent() {
            let refresh = get!(Path, &m).refresh;
            assert!(refresh <= last * 13 / 10, "{refresh} after {last}");
            // The next router would have waited for this time.
            assert!(lab.now - before <= Btime::millis(i64::from(last) * 21 / 4));
            (last, before) = (refresh, lab.now);
        }
    }
    // A shorter one counts at once.
    lab.speaker.set_interface(lab.now, &mut lab.world, 1, Some(Lab::iface(1)));
    lab.pass(secs(450));
    assert_eq!(get!(Path, &lab.sent()[0].1).refresh, 30_000);
}

/// States live for (K + 0.5) * 1.5 * R, and their ends are told in both directions (RFC 2205 2.4, 3.7).
#[test]
fn expiry() {
    // 3.5 * 1.5 * 30 s
    let life = Btime::millis(157_500);
    let mut lab = transit();
    let is_there = |lab: &Lab| (lab.world.entries.len(), lab.speaker.lsps().len());
    lab.pass(secs(150));
    // Two of three messages were lost.
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    lab.receive(X, &TestPath::new(1).from(X));
    lab.pass(secs(100));
    lab.receive(X, &TestPath::new(1).from(X));
    lab.log();
    lab.pass(secs(57));
    assert_eq!(is_there(&lab), (1, 1));
    lab.log();
    lab.pass(secs(1));
    assert_eq!((is_there(&lab), lab.log()), ((0, 1), vec!["x: ResvTear 1".into()]));
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    lab.log();
    lab.pass(secs(100) + Btime::millis(-600));
    assert_eq!(is_there(&lab), (1, 1));
    lab.log();
    lab.pass(secs(1));
    assert_eq!(lab.log(), ["a: PathTear 1"]);
    lab.no_lsps();

    // The time of the neighbor counts, not ours.
    for (refresh, expected) in [
        (1000, Btime::millis(5250)),
        // No sense, so ours is taken.
        (0, life),
        // Nobody lives for years.
        (u32::MAX, secs(24 * 3600) * 21 / 4),
    ] {
        let mut lab = Lab::new();
        lab.receive(X, &TestPath { refresh, ..TestPath::new(1) }.from(X));
        lab.pass(expected - secs(1));
        assert_eq!(lab.speaker.lsps().len(), 1, "{refresh}");
        lab.pass(secs(1));
        assert_eq!(lab.speaker.lsps().len(), 0, "{refresh}");
    }
    // A neighbor which has announced a very long time is content with a shorter one now.
    let mut lab = Lab::new();
    for refresh in [u32::MAX, 30_000] {
        lab.receive(X, &TestPath { refresh, ..TestPath::new(1) }.from(X));
    }
    lab.pass(life + secs(1));
    lab.no_lsps();
    // A larger K for links which lose much
    let mut lab = Lab::with(Lab::options(), |i| i.keep = 7);
    lab.receive(X, &TestPath::new(1).from(X));
    lab.pass(secs(337));
    assert_eq!(lab.speaker.lsps().len(), 1);
    lab.pass(secs(1));
    lab.no_lsps();
}

// Tears

/// ResvTear has to fit to the reservation (RFC 2205 3.1.6).
#[test]
fn end_of_reservations() {
    let mut lab = transit();
    let resv = TestResv::new(&[(1, 500)]);
    for wrong in [
        TestResv { style: Style::Fixed, ..resv.clone() }.tear(A),
        TestResv { lsps: vec![(2, 0)], ..resv.clone() }.tear(A),
        TestResv { handle: Some(5), ..resv.clone() }.tear(A),
        TestResv { session: Session { tunnel: 2, ..session() }, ..resv.clone() }.tear(A),
        // From another router
        resv.tear(NextHop { address: ip4("10.0.1.3"), ..A }),
    ] {
        lab.receive(A, &wrong);
        assert_eq!((lab.log().len(), lab.world.entries.len()), (0, 1));
    }
    lab.receive(A, &resv.tear(A));
    assert_eq!(lab.log(), ["x: ResvTear 1"]);
    // The path is still there, and the next reservation gets another label.
    assert_eq!((lab.speaker.lsps().len(), lab.world.entries.len()), (1, 0));
    lab.receive(A, &resv.from(A));
    assert_eq!(lab.log(), ["x: Resv 1=101"]);
}

/// PathTear has to come from the previous hop.
#[test]
fn end_of_paths() {
    let mut lab = transit();
    let other = NextHop { address: ip4("10.0.9.3"), ..X };
    for wrong in [
        TestPath::new(1).tear(other),
        TestPath::new(2).tear(X),
        TestPath { session: Session { extended: 8, ..session() }, ..TestPath::new(1) }.tear(X),
    ] {
        lab.receive(X, &wrong);
        assert_eq!((lab.log().len(), lab.world.entries.len()), (0, 1));
    }
    lab.speaker.shutdown(lab.now, &mut lab.world);
    lab.settle();
    assert_eq!(lab.log(), ["x: ResvTear 1", "a: PathTear 1"]);
    lab.no_lsps();
}

// Several LSPs of a session

/// One Resv has all LSPs with the same previous hop, and the largest flowspec (RFC 3209 4.6.4).
#[test]
fn shared_reservations() {
    let mut lab = transit();
    lab.receive(X, &TestPath { rate: 3000.0, ..TestPath::new(2) }.from(X));
    lab.receive(A, &TestResv { rate: 3000.0, ..TestResv::new(&[(1, 500), (2, 501)]) }.from(A));
    let sent = lab.sent();
    let last = get!(Resv, &sent.last().unwrap().1);
    let senders: BTreeSet<_> = last.filters.iter().map(|f| (f.sender.lsp, f.label)).collect();
    assert_eq!(senders, [(1, Some(100)), (2, Some(101))].into());
    assert!(last.filters.iter().all(|f| *f.flow == *flow(3000.0)));
    // Different flowspecs are merged for the previous hop.
    lab.receive(A, &TestResv { rate: 1000.0, ..TestResv::new(&[(1, 500)]) }.from(A));
    let (_, m) = lab.one();
    let r = get!(Resv, &m);
    assert_eq!((r.filters.len(), r.filters[0].flow), (2, &*flow(3000.0)));
    // Both are repeated together.
    lab.pass(secs(300));
    let resvs: Vec<_> = lab.log().into_iter().filter(|m| m.starts_with("x: Resv ")).collect();
    assert!((5..=20).contains(&resvs.len()), "{resvs:?}");

    // One with another previous hop has a message of its own.
    let mut lab = transit();
    lab.receive(B, &TestPath::new(2).from(B));
    lab.receive(A, &TestResv::new(&[(1, 500), (2, 501)]).from(A));
    assert_eq!(lab.log(), ["a: Path 2", "b: Resv 2=101"]);
    // The end of one does not end the other, but the rest may be smaller.
    let mut lab = transit();
    lab.receive(X, &TestPath { rate: 3000.0, ..TestPath::new(2) }.from(X));
    lab.receive(A, &TestResv { rate: 3000.0, ..TestResv::new(&[(2, 501)]) }.from(A));
    lab.log();
    lab.receive(A, &TestResv::new(&[(2, 501)]).tear(A));
    let sent = lab.sent();
    let texts: Vec<String> = sent.iter().map(|(_, m)| short(&decode(m).unwrap())).collect();
    assert_eq!(texts, ["ResvTear 2", "Resv 1=100"]);
    assert_eq!(get!(Resv, &sent[1].1).filters[0].flow, &*flow(1000.0));
}

/// The previous hop has two logical interfaces on this link. A message has one handle, so it is for LSPs of
/// one of them (RFC 2205 3.3).
#[test]
fn shared_by_two_interfaces() {
    let mut lab = Lab::new();
    let lsps = [(1, 77), (2, 78), (3, 77)];
    for (lsp, handle) in lsps {
        lab.receive(X, &TestPath { handle, ..TestPath::new(lsp) }.from(X));
    }
    lab.receive(A, &TestResv::new(&[(1, 501), (2, 502), (3, 503)]).from(A));
    lab.pass(secs(100));
    let mut seen = BTreeSet::new();
    for (_, m) in lab.sent().iter().filter(|(to, _)| *to == X) {
        let r = get!(Resv, m);
        seen.extend(r.filters.iter().map(|f| (f.sender.lsp, r.hop.handle)));
    }
    assert_eq!(seen, lsps.into());
}

/// Style FF: each LSP has its own message and flowspec.
#[test]
fn fixed_reservations() {
    let mut lab = Lab::new();
    for (lsp, rate) in [(1, 1000.0), (2, 3000.0)] {
        lab.receive(X, &TestPath { rate, flags: Some(0), ..TestPath::new(lsp) }.from(X));
        let resv = TestResv { rate, style: Style::Fixed, ..TestResv::new(&[(lsp, 500 + u32::from(lsp))]) };
        lab.receive(A, &resv.from(A));
        let sent = lab.sent();
        let r = get!(Resv, &sent[1].1);
        assert_eq!((r.style, r.filters.len(), r.filters[0].flow), (Style::Fixed, 1, &*flow(rate)));
    }
}

/// More LSPs than fit into a packet
#[test]
fn many_sharers() {
    let mut lab = Lab::with(Lab::options(), |i| i.mtu = 300);
    for lsp in 1..=30 {
        lab.receive(X, &TestPath::new(lsp).from(X));
        lab.receive(A, &TestResv::new(&[(lsp, 500 + u32::from(lsp))]).from(A));
    }
    lab.sent();
    lab.pass(secs(150));
    let mut seen = BTreeSet::new();
    for (to, m) in lab.sent().into_iter().filter(|(to, _)| *to == X) {
        assert_eq!(to, X);
        assert!(m.len() + 20 <= 300, "{}", m.len());
        seen.extend(get!(Resv, &m).filters.iter().map(|f| f.sender.lsp));
    }
    assert_eq!(seen, (1..=30).collect());
}

// Errors of Resv

#[test]
fn refused_reservations() {
    let mut lab = transit();
    lab.receive(X, &TestPath::new(2).from(X));
    lab.log();
    let resv = TestResv::new(&[(1, 500)]);
    let answer = |lab: &mut Lab, m: &TestResv| {
        lab.receive(A, &m.from(A));
        lab.log()
    };
    let other = Session { tunnel: 9, ..session() };
    assert_eq!(answer(&mut lab, &TestResv { session: other, ..resv.clone() }), ["a: ResvErr 1 3/0"]);
    // An unknown sender alone, beside a known one, and in style FF
    assert_eq!(answer(&mut lab, &TestResv::new(&[(7, 500), (8, 501)])), ["a: ResvErr 7 8 4/0"]);
    assert_eq!(answer(&mut lab, &TestResv::new(&[(7, 500), (1, 500)])).len(), 0);
    // All of a shared reservation are refused together, and the unknown one does not matter.
    lab.world.capacity.insert(1, 10.0);
    assert_eq!(
        answer(&mut lab, &TestResv::new(&[(1, 501), (7, 502), (2, 503)])),
        ["a: ResvErr 1 1/2", "a: ResvErr 2 1/2"]
    );
    lab.world.capacity.clear();
    // The style of the session is SE, whose bits are the value.
    let fixed = TestResv { style: Style::Fixed, ..TestResv::new(&[(2, 500)]) };
    assert_eq!(answer(&mut lab, &fixed), ["a: ResvErr 2 5/18"]);
    lab.receive(A, &resv.tear(A));
    lab.log();
    let fixed = TestResv { lsps: vec![(2, 500), (7, 501), (8, 502)], ..fixed };
    assert_eq!(answer(&mut lab, &fixed), ["x: Resv 2=101", "a: ResvErr 7 4/0", "a: ResvErr 8 4/0"]);
    // The answer has our address, the handle which came, and the flow descriptor.
    lab.receive(A, &TestResv { handle: Some(1), ..TestResv::new(&[(1, 5)]) }.from(A));
    let (_, m) = lab.one();
    let e = get!(ResvErr, &m);
    assert_eq!((e.hop, e.error.node), (RsvpHop { address: ip4("10.0.1.1"), handle: 1 }, ip4("10.0.1.1")));
}

/// Other flowspecs than usual go through unchanged, bad ones do not.
#[test]
fn flowspecs() {
    let mut lab = transit();
    let message = |flow: &[u8]| {
        let filter =
            Filter { flow, sender: sender(1), label: Some(500), record: None, passed: Objects::default() };
        Resv {
            ttl: 255,
            session: session(),
            hop: RsvpHop { address: A.address, handle: 1 },
            refresh: 30_000,
            confirm: None,
            passed: Objects::default(),
            style: Style::Shared,
            filters: vec![filter],
        }
        .encode()
    };
    let bucket = Bucket { rate: 1.0, burst: 1.0, peak: 1.0, min_packet: 20, max_packet: 1500 };
    for service in [Service::Null, Service::Guaranteed { rate: 5.0, slack: 1 }] {
        let flow = Flow { service, bucket: Bucket { min_packet: 0, ..bucket } }.encode();
        lab.receive(A, &message(&flow));
        assert_eq!(get!(Resv, &lab.one().1).filters[0].flow, flow);
    }
    let bad = Flow { service: Service::ControlledLoad, bucket: Bucket { rate: -1.0, ..bucket } }.encode();
    lab.receive(A, &message(&bad));
    assert_eq!(lab.log(), ["a: ResvErr 1 21/3"]);
    // A service which nobody knows
    let mut other = flow(1000.0);
    other[8] = 99;
    lab.receive(A, &message(&other));
    assert_eq!(lab.log(), ["a: ResvErr 1 21/2"]);
    // Services of one session cannot be merged.
    lab.receive(X, &TestPath::new(2).from(X));
    lab.log();
    lab.receive(A, &TestResv::new(&[(2, 501)]).from(A));
    assert_eq!(lab.log(), ["a: ResvErr 2 21/1"]);
}

/// The handle says where a reservation belongs to, also when it comes from elsewhere (RFC 2205 3.3).
#[test]
fn handles() {
    let begin = || {
        let mut lab = Lab::new();
        lab.receive(X, &TestPath::new(1).from(X));
        let handle = get!(Path, &lab.one().1).hop.handle;
        (lab, handle)
    };
    let resv = |handle| TestResv { handle: Some(handle), ..TestResv::new(&[(1, 500)]) };
    let (mut lab, handle) = begin();
    lab.receive(B, &resv(handle).from(B));
    assert_eq!(lab.entry(100), Some(forward(A, 500)));
    lab.receive(B, &resv(handle).tear(B));
    assert_eq!(lab.entry(100), None);
    // Without a useful handle, the address counts.
    let (mut lab, _) = begin();
    for other in [B, NextHop { address: ip4("10.0.1.3"), ..A }] {
        lab.receive(other, &resv(0).from(other));
        assert_eq!(lab.log(), [format!("{}: ResvErr 1 4/0", name(other))]);
    }
    for handle in [0, 77, u32::MAX] {
        lab.receive(A, &resv(handle).from(A));
        assert_eq!(lab.entry(100), Some(forward(A, 500)));
    }
    // The last one counts for the end.
    lab.receive(A, &resv(77).tear(A));
    assert_eq!(lab.entry(100), Some(forward(A, 500)));
    lab.receive(A, &resv(u32::MAX).tear(A));
    assert_eq!(lab.entry(100), None);
}

// Errors which others have found

fn path_err(error: Error, flags: u8) -> Vec<u8> {
    let error = ErrorSpec { node: ip4("192.0.2.9"), flags, error };
    let traffic = traffic(1000.0);
    let (passed, traffic) = (Objects::default(), Objects::new(&traffic));
    PathErr { ttl: 255, session: session(), error, passed, sender: sender(1), traffic }.encode()
}
fn resv_err(error: Error, flags: u8, rate: f32, lsps: &[u16]) -> Vec<u8> {
    let flow = flow(rate);
    let filter = |lsp: &u16| Filter {
        flow: &flow,
        sender: sender(*lsp),
        label: None,
        record: None,
        passed: Objects::default(),
    };
    ResvErr {
        ttl: 255,
        session: session(),
        hop: RsvpHop { address: X.address, handle: 77 },
        error: ErrorSpec { node: ip4("192.0.2.100"), flags, error },
        passed: Objects::default(),
        style: Style::Shared,
        filters: lsps.iter().map(filter).collect(),
    }
    .encode()
}

/// PathErr changes nothing on its way. We never say that our state is gone while it is there (RFC 3473 4.4).
#[test]
fn passing_path_err() {
    let mut lab = transit();
    lab.receive(A, &path_err(Error::NO_ROUTE, ErrorSpec::STATE_REMOVED));
    let (to, m) = lab.one();
    let e = get!(PathErr, &m);
    assert_eq!((to, e.error.error, e.error.flags, e.error.node), (X, Error::NO_ROUTE, 0, ip4("192.0.2.9")));
    assert_eq!(lab.world.entries.len(), 1);
    let unknown = PathErr { sender: sender(9), ..get!(PathErr, &path_err(Error::LOOP, 0)) }.encode();
    lab.receive(A, &unknown);
    assert_eq!(lab.log().len(), 0);
}

/// ResvErr goes down to those which are responsible, and a refused flowspec waits (RFC 2205 3.5).
#[test]
fn passing_resv_err() {
    let mut lab = transit();
    lab.receive(X, &resv_err(Error::BAD_LABEL, 0, 1000.0, &[1]));
    let (to, m) = lab.one();
    let e = get!(ResvErr, &m);
    assert_eq!((to, e.error.error, e.error.node), (A, Error::BAD_LABEL, ip4("192.0.2.100")));
    assert_eq!((e.hop, e.filters[0].flow), (RsvpHop { address: ip4("10.0.1.1"), handle: 2 }, &*flow(1000.0)));
    // From somebody who is not the previous hop
    lab.receive(B, &resv_err(Error::BAD_LABEL, 0, 1000.0, &[2]));
    assert_eq!(lab.log().len(), 0);

    // A second LSP wants more than there is. The first one is in place, and its router is not told.
    lab.receive(X, &TestPath { rate: 5000.0, ..TestPath::new(2) }.from(X));
    lab.receive(A, &TestResv { rate: 5000.0, ..TestResv::new(&[(2, 501)]) }.from(A));
    assert_eq!(lab.log(), ["a: Path 2", "x: Resv 2=101 1=100"]);
    lab.receive(X, &resv_err(Error::NO_BANDWIDTH, ErrorSpec::IN_PLACE, 5000.0, &[2, 1]));
    let sent = lab.sent();
    let texts: Vec<_> =
        sent.iter().map(|(to, m)| format!("{}: {}", name(*to), short(&decode(m).unwrap()))).collect();
    // The smaller reservation goes without the refused one.
    assert_eq!(texts, ["a: ResvErr 2 1/2", "x: Resv 1=100"]);
    assert_eq!(get!(Resv, &sent[1].1).filters[0].flow, &*flow(1000.0));
    // After three times the time between messages, all of it is tried again.
    lab.pass(secs(88));
    assert!(lab.log().iter().filter(|m| m.starts_with("x: ")).all(|m| m == "x: Resv 1=100"));
    lab.receive(X, &TestPath::new(1).from(X));
    lab.receive(X, &TestPath { rate: 5000.0, ..TestPath::new(2) }.from(X));
    lab.receive(A, &TestResv { rate: 5000.0, ..TestResv::new(&[(2, 501)]) }.from(A));
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    lab.pass(secs(60));
    assert!(lab.log().iter().any(|m| m.contains("2=101")));

    // The flowspec of all was refused, but the error names just the small one. It goes without the large
    // one, and the same error once more changes nothing.
    let mut lab = transit();
    lab.receive(X, &TestPath { rate: 5000.0, ..TestPath::new(2) }.from(X));
    lab.receive(A, &TestResv { rate: 5000.0, ..TestResv::new(&[(2, 501)]) }.from(A));
    lab.log();
    // This one says that nothing was refused (the bit "u" in RFC 2205 appendix B).
    lab.receive(X, &resv_err(Error { code: 1, value: 0x2002 }, 0, 5000.0, &[1]));
    assert_eq!(lab.log(), ["a: ResvErr 1 1/8194"]);
    for expected in [&["a: ResvErr 1 1/2", "x: Resv 1=100"][..], &["a: ResvErr 1 1/2"]] {
        lab.receive(X, &resv_err(Error::NO_BANDWIDTH, 0, 5000.0, &[1]));
        assert_eq!(lab.log(), expected);
    }
    // Nor does one which comes late, after a smaller one was refused.
    lab.receive(X, &resv_err(Error::NO_BANDWIDTH, 0, 1000.0, &[1]));
    lab.receive(X, &resv_err(Error::NO_BANDWIDTH, 0, 5000.0, &[1]));
    assert_eq!(lab.log(), ["a: ResvErr 1 1/2", "a: ResvErr 1 1/2"]);

    // While all are refused, all are tried. When the time of the small one is over, it goes alone again,
    // although errors of the large one have come all the time.
    let begin = lab.now;
    while !lab.log().contains(&"x: Resv 1=100".into()) {
        lab.receive(X, &resv_err(Error::NO_BANDWIDTH, 0, 5000.0, &[1, 2]));
        lab.receive(X, &TestPath::new(1).from(X));
        lab.receive(X, &TestPath { rate: 5000.0, ..TestPath::new(2) }.from(X));
        lab.receive(A, &TestResv { rate: 5000.0, ..TestResv::new(&[(2, 501)]) }.from(A));
        lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
        assert!(lab.now < begin + secs(100));
        lab.pass(secs(10));
    }
    assert!(lab.now > begin + secs(80));

    // Alone, a refused one is repeated as usual, but not at once.
    let mut lab = transit();
    lab.receive(X, &resv_err(Error::NO_BANDWIDTH, 0, 1000.0, &[1]));
    assert_eq!(lab.log(), ["a: ResvErr 1 1/2"]);
    lab.pass(secs(45));
    assert!(lab.log().contains(&"x: Resv 1=100".into()));
}

/// Who asks for a confirmation gets it from the ingress, or here from a router whose request is not the
/// first one.
#[test]
fn confirmations() {
    let mut lab = Lab::new();
    let receiver = ip4("192.0.2.9");
    lab.receive(X, &TestPath::new(1).from(X));
    lab.receive(A, &TestResv { confirm: Some(receiver), ..TestResv::new(&[(1, 500)]) }.from(A));
    let sent = lab.sent();
    assert_eq!(get!(Resv, &sent[1].1).confirm, Some(receiver));
    // The wish is passed on once.
    lab.pass(secs(60));
    assert!(lab.sent().iter().filter(|(to, _)| *to == X).all(|(_, m)| get!(Resv, m).confirm.is_none()));
    let flow = flow(1000.0);
    let filter =
        Filter { flow: &flow, sender: sender(1), label: None, record: None, passed: Objects::default() };
    let conf = ResvConf {
        ttl: 255,
        session: session(),
        error: ErrorSpec { node: ip4("192.0.2.100"), flags: 0, error: Error::CONFIRMATION },
        confirm: receiver,
        passed: Objects::default(),
        style: Style::Shared,
        filters: vec![filter],
    };
    lab.receive(X, &conf.encode());
    let (to, m) = lab.one();
    let c = get!(ResvConf, &m);
    assert_eq!((to, c.confirm, c.error.node), (A, receiver, ip4("192.0.2.100")));
    // For somebody else, and for us, who have not asked
    lab.receive(X, &ResvConf { session: Session { tunnel: 5, ..session() }, ..conf.clone() }.encode());
    lab.receive(X, &ResvConf { confirm: ip4(WE), ..conf }.encode());
    assert_eq!(lab.log().len(), 0);
}

// Errors of Path

#[test]
fn refused_paths() {
    let mut lab = Lab::new();
    let path = TestPath::new(1);
    let answer = |lab: &mut Lab, p: &TestPath| {
        lab.receive(X, &p.from(X));
        let (to, m) = lab.one();
        let e = get!(PathErr, &m);
        assert_eq!((to, e.error.node, e.error.flags, e.sender), (X, ip4("10.0.9.2"), 0, sender(1)));
        assert!(e.traffic.is(&traffic(1000.0)));
        lab.no_lsps();
        e.error.error
    };
    let with = |steps: &[Step]| TestPath { route: Some(route(steps)), ..path.clone() };
    let us = Step::strict(ip4("10.0.9.2"));
    assert_eq!(answer(&mut lab, &with(&[Step::strict(NOWHERE)])), Error::BAD_FIRST_NODE);
    assert_eq!(answer(&mut lab, &with(&[us, Step::strict(NOWHERE)])), Error::BAD_STRICT_NODE);
    assert_eq!(answer(&mut lab, &with(&[])), Error::BAD_ROUTE);
    let looping = TestPath { record: Some(record(&["10.0.9.1", "10.0.2.1"])), ..path.clone() };
    assert_eq!(answer(&mut lab, &looping), Error::LOOP);
    lab.world.ways.remove(&Prefix::new(Ip4::NONE, 0));
    assert_eq!(answer(&mut lab, &path), Error::NO_ROUTE);
    assert_eq!(answer(&mut lab, &with(&[us, Step::loose(NOWHERE)])), Error::BAD_LOOSE_NODE);
    // Back to where it came from
    lab.world.ways.insert(host("192.0.2.9"), (X, false));
    assert_eq!(answer(&mut lab, &path), Error::NO_ROUTE);
    // An interface without RSVP
    let other = NextHop { iface: 5, address: ip4("10.0.5.2") };
    lab.world.ways.insert(host("192.0.2.9"), (other, false));
    assert_eq!(answer(&mut lab, &path), Error::NO_ROUTE);

    // The rest of the route from an unknown step on (RFC 3209 4.3.6)
    let mut steps = route(&[us]);
    let rest = [&[77, 4, 0, 0][..], &route(&[us])].concat();
    steps.extend(&rest);
    lab.receive(X, &TestPath { route: Some(steps), ..path.clone() }.from(X));
    let (_, m) = lab.one();
    let e = get!(PathErr, &m);
    assert!(e.error.error == Error::BAD_ROUTE && e.passed.is(&explicit_route(&rest)));
}

/// A Path which becomes wrong does not end the LSP at once: the ingress hears it, and nothing refreshes
/// the state.
#[test]
fn path_becomes_wrong() {
    let mut lab = transit();
    let bad = TestPath { route: Some(route(&[Step::strict(ip4("10.0.9.9"))])), ..TestPath::new(1) };
    lab.receive(X, &bad.from(X));
    assert_eq!((lab.log(), lab.world.entries.len()), (vec!["x: PathErr 1 24/4".into()], 1));
    lab.pass(secs(150));
    lab.receive(X, &bad.from(X));
    lab.log();
    lab.pass(secs(8));
    assert!(lab.log().contains(&"a: PathTear 1".into()));
    lab.no_lsps();
}

/// Our own LSP comes back without a recorded route.
#[test]
fn own_sender() {
    let mut lab = Lab::new();
    lab.world.ways.insert(host("192.0.2.100"), (X, true));
    lab.speaker.set_address(lab.now, ip4("192.0.2.100"), true);
    lab.receive(X, &TestPath::new(1).from(X));
    assert_eq!(lab.log(), ["x: PathErr 1 24/7"]);
}

/// A router without RSVP has taken one from the TTL (RFC 2205 3.8), and at the end nothing is left of it.
#[test]
fn ttl() {
    let mut lab = Lab::new();
    lab.receive_with_ttl(X, 254, &TestPath::new(1).from(X));
    assert_eq!(lab.log(), ["x: PathErr 1 24/8"]);
    let path = |ttl| TestPath { ttl, ..TestPath::new(1) }.from(X);
    lab.receive_with_ttl(X, 2, &path(2));
    let (_, m) = lab.one();
    assert_eq!(get!(Path, &m).ttl, 1);
    lab.receive_with_ttl(X, 1, &path(1));
    lab.pass(secs(100));
    assert_eq!(lab.log().len(), 0);
}

#[test]
fn limits() {
    let mut lab = Lab::with(crate::Options { max_lsps: 2, ..Lab::options() }, |_| {});
    for lsp in 1..=3 {
        lab.receive(X, &TestPath::new(lsp).from(X));
    }
    assert_eq!(lab.log(), ["a: Path 1", "a: Path 2", "x: PathErr 3 2/4"]);
    assert_eq!(std::mem::take(&mut lab.world.reports), [Report::TooMany]);
    // Known ones go on.
    lab.receive(X, &TestPath { rate: 1.0, ..TestPath::new(2) }.from(X));
    lab.receive(X, &TestPath::new(1).tear(X));
    lab.receive(X, &TestPath::new(3).from(X));
    assert_eq!(lab.log(), ["a: Path 2", "a: PathTear 1", "a: Path 3"]);
    // So are those of one session.
    let mut few = Lab::with(crate::Options { max_per_session: 2, ..Lab::options() }, |_| {});
    let other = TestPath { session: Session { tunnel: 2, ..session() }, ..TestPath::new(4) };
    (1..=3).for_each(|lsp| few.receive(X, &TestPath::new(lsp).from(X)));
    few.receive(X, &other.from(X));
    assert_eq!(few.log(), ["a: Path 1", "a: Path 2", "x: PathErr 3 2/4", "a: Path 4"]);
    // What has to be kept for one state is limited, too.
    let huge = vec![0, 0xe0, 0xe0, 1].into_iter().chain([0; 220]).collect::<Vec<u8>>().repeat(40);
    lab.receive(X, &TestPath { passed: huge.clone(), ..TestPath::new(2) }.from(X));
    assert_eq!(lab.log(), ["x: PathErr 2 23/0"]);
    lab.receive(A, &TestResv { common: huge, ..TestResv::new(&[(3, 500)]) }.from(A));
    assert_eq!(lab.log(), ["a: ResvErr 3 23/0"]);
}

/// Without a label, the ingress hears it, and we try again when the next message comes (RFC 3209 4.2.4).
#[test]
fn no_labels() {
    let mut lab = Lab::new();
    lab.world = World { ways: std::mem::take(&mut lab.world.ways), ..World::new(100..101) };
    for lsp in 1..=2 {
        lab.receive(X, &TestPath::new(lsp).from(X));
        lab.receive(A, &TestResv::new(&[(lsp, 500)]).from(A));
    }
    assert_eq!(lab.log(), ["a: Path 1", "x: Resv 1=100", "a: Path 2", "x: PathErr 2 24/9"]);
    assert_eq!(lab.world.reports, [Report::NoLabels]);
    lab.receive(A, &TestResv::new(&[(2, 500)]).from(A));
    assert_eq!(lab.log(), ["x: PathErr 2 24/9"]);
    lab.receive(X, &TestPath::new(1).tear(X));
    lab.log();
    // The label rests for a while.
    lab.receive(A, &TestResv::new(&[(2, 500)]).from(A));
    assert_eq!(lab.log(), ["x: PathErr 2 24/9"]);
    lab.pass(secs(31));
    lab.log();
    lab.receive(A, &TestResv::new(&[(2, 500)]).from(A));
    assert_eq!(lab.log(), ["x: Resv 2=100"]);
}

// Recorded routes which are too large (RFC 3209 4.4.3)

#[test]
fn large_routes() {
    let mut lab = Lab::with(Lab::options(), |i| i.mtu = 400);
    let long = record(&["10.0.9.1"; 35]);
    let path = TestPath { record: Some(long.clone()), ..TestPath::new(1) };
    lab.receive(X, &path.from(X));
    let count = |lab: &mut Lab, time| {
        lab.pass(time);
        let sent = lab.sent();
        let paths = sent.iter().filter(|(to, _)| *to == A);
        paths.for_each(|(_, m)| assert_eq!(get!(Path, m).record, None));
        let errors = sent.iter().filter(|(to, m)| *to == X && matches!(decode(m), Ok(Message::PathErr(_))));
        errors.map(|(_, m)| assert_eq!(get!(PathErr, m).error.error, Error::RECORD_TOO_LARGE)).count()
    };
    assert_eq!(count(&mut lab, Btime::ZERO), 1);
    // Once in 30 s, although messages are sent more often at the beginning
    assert_eq!(count(&mut lab, secs(10)), 0);
    lab.receive(X, &TestPath { rate: 5.0, ..path.clone() }.from(X));
    assert_eq!(count(&mut lab, secs(19)), 0);
    assert!((2..=4).contains(&count(&mut lab, secs(121))));

    // In the other direction, the routers behind us hear it.
    let mut lab = Lab::with(Lab::options(), |i| i.mtu = 400);
    lab.receive(X, &TestPath { record: Some(record(&["10.0.9.1"])), ..TestPath::new(1) }.from(X));
    lab.receive(
        A,
        &TestResv { record: Some(record(&["10.0.1.2"; 45])), ..TestResv::new(&[(1, 500)]) }.from(A),
    );
    let sent = lab.sent();
    assert_eq!(get!(Resv, &sent[1].1).filters[0].record, None);
    let e = get!(ResvErr, &sent[2].1);
    assert_eq!((sent[2].0, e.error.error), (A, Error::RECORD_TOO_LARGE));
    // The egress sends it on to the ingress.
    let mut lab = Lab::new();
    let session = Session { endpoint: ip4(WE), ..session() };
    lab.receive(X, &TestPath { session, ..TestPath::new(1) }.from(X));
    lab.log();
    let data = resv_err(Error::RECORD_TOO_LARGE, 0, 1000.0, &[1]);
    let e = ResvErr { session, ..get!(ResvErr, &data) }.encode();
    lab.receive(X, &e);
    assert_eq!(lab.log(), ["x: PathErr 1 25/2"]);
}

/// A loop in the route of Resv: the message is dropped, and nobody hears it.
#[test]
fn loop_in_resv() {
    let mut lab = Lab::new();
    lab.receive(X, &TestPath::new(1).from(X));
    lab.log();
    lab.receive(
        A,
        &TestResv { record: Some(record(&["10.0.1.2", WE])), ..TestResv::new(&[(1, 500)]) }.from(A),
    );
    assert_eq!((lab.log().len(), lab.world.entries.len()), (0, 0));
}

// Admission

#[test]
fn bandwidth() {
    let mut lab = Lab::new();
    lab.world.capacity.insert(1, 4000.0);
    lab.receive(X, &TestPath { rate: 5000.0, ..TestPath::new(1) }.from(X));
    assert_eq!(lab.log(), ["x: PathErr 1 1/2"]);
    let path = |lsp, rate| TestPath { rate, ..TestPath::new(lsp) };
    let resv = |lsp, rate| TestResv { rate, ..TestResv::new(&[(lsp, 500 + u32::from(lsp))]) };
    for (lsp, rate) in [(1, 3000.0), (2, 4000.0)] {
        lab.receive(X, &path(lsp, rate).from(X));
        lab.receive(A, &resv(lsp, rate).from(A));
    }
    // LSPs of one session share.
    assert_eq!((lab.world.entries.len(), lab.world.load(1, None)), (2, 4000.0));
    lab.log();
    // Another session gets nothing, and an increase leaves the old reservation (RFC 2205 3.1.8).
    let other = Session { tunnel: 2, ..session() };
    lab.receive(X, &TestPath { session: other, ..path(1, 1000.0) }.from(X));
    lab.log();
    lab.receive(A, &TestResv { session: other, ..resv(1, 1000.0) }.from(A));
    assert_eq!(get!(ResvErr, &lab.one().1).error.flags, 0);
    lab.receive(A, &resv(2, 4500.0).from(A));
    let (_, m) = lab.one();
    let e = get!(ResvErr, &m);
    assert_eq!((e.error.error, e.error.flags), (Error::NO_BANDWIDTH, ErrorSpec::IN_PLACE));
    assert_eq!((lab.world.entries.len(), lab.world.load(1, None)), (2, 4000.0));
    // An LSP which is there is not asked for again when something else has changed.
    lab.world.capacity.insert(1, 1.0);
    lab.receive(X, &TestPath { record: Some(record(&["10.0.9.1"])), ..path(1, 3000.0) }.from(X));
    assert_eq!(lab.log(), ["a: Path 1", "x: Resv 1=100 2=101"]);
    lab.receive(X, &path(1, 3001.0).from(X));
    assert_eq!(lab.log(), ["x: PathErr 1 1/2"]);
    lab.world.capacity.insert(1, 4000.0);
    // Everything comes back.
    lab.receive(A, &resv(2, 4000.0).tear(A));
    assert_eq!(lab.world.load(1, None), 3000.0);
    lab.receive(X, &path(1, 3000.0).tear(X));
    assert_eq!(lab.world.load(1, None), 0.0);
}

/// The reservation which is in place stays there as long as the next router asks for more than there is.
#[test]
fn refused_increase() {
    let mut lab = transit();
    lab.world.capacity.insert(1, 4000.0);
    for _ in 0..20 {
        lab.receive(X, &TestPath::new(1).from(X));
        lab.receive(A, &TestResv { rate: 5000.0, ..TestResv::new(&[(1, 501)]) }.from(A));
        assert!(lab.log().contains(&"a: ResvErr 1 1/2".into()));
        lab.pass(secs(30));
        assert_eq!((lab.entry(100), lab.world.load(1, None)), (Some(forward(A, 500)), 1000.0));
    }
    lab.pass(secs(130));
    assert_eq!(lab.world.entries.len(), 0);
}
