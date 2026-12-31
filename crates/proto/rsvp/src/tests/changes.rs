//! Changes of routes, previous hops and links, and neighbors which fail.

use super::*;

fn transit() -> Lab {
    transit_with(Lab::new())
}
fn transit_with(mut lab: Lab) -> Lab {
    lab.receive(X, &TestPath::new(1).from(X));
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    let states = lab.log().into_iter().filter(|l| !l.contains("Hello"));
    assert_eq!(states.collect::<Vec<_>>(), ["a: Path 1", "x: Resv 1=100"]);
    lab
}
fn next_hop(lab: &Lab, label: u32) -> (NextHop, Option<u32>) {
    match lab.world.entries[&label].2 {
        Entry::Forward(hop) => (hop.to, hop.label),
        Entry::Local => panic!(),
    }
}
impl Lab {
    /// The IGP has another way to everything.
    fn reroute(&mut self, hop: Option<NextHop>) {
        let all = Prefix::new(Ip4::NONE, 0);
        match hop {
            Some(hop) => drop(self.world.ways.insert(all, (hop, false))),
            None => drop(self.world.ways.remove(&all)),
        }
        self.speaker.routes_changed(self.now, all);
        self.settle();
    }
}

// The previous hop

/// The path comes from another router now: the reservation goes there at once, with the same label (RFC 2205
/// 3.6). The end of the old one concerns nobody else (3.1.5).
#[test]
fn other_previous_hop() {
    let mut lab = transit();
    let changes = lab.world.changes;
    lab.receive(B, &TestPath { handle: 5, ..TestPath::new(1) }.from(B));
    let sent = lab.sent();
    assert_eq!((sent[0].0, get!(Resv, &sent[0].1).filters[0].label), (B, Some(100)));
    assert_eq!(get!(Resv, &sent[0].1).hop, RsvpHop { address: ip4("10.0.2.1"), handle: 5 });
    // The next router hears what is new in the message.
    assert_eq!((sent[1].0, short(&decode(&sent[1].1).unwrap())), (A, "Path 1".into()));
    assert_eq!(lab.world.changes, changes);
    // Both are refreshed.
    lab.pass(secs(60));
    let log = lab.log();
    assert!(log.contains(&"x: Resv 1=100".into()) && log.contains(&"b: Resv 1=100".into()));
    lab.receive(X, &TestPath::new(1).tear(X));
    lab.receive(X, &TestPath::new(1).tear(X));
    assert_eq!((lab.log().len(), lab.world.changes), (0, changes));
    lab.receive(B, &TestPath::new(1).tear(B));
    assert_eq!(lab.log(), ["a: PathTear 1"]);
    lab.no_lsps();
}

/// The new previous hop is forgotten first: the next router gets again what the old one says.
#[test]
fn previous_hop_comes_back() {
    let mut lab = transit();
    lab.receive(B, &TestPath { rate: 5.0, ..TestPath::new(1) }.from(B));
    lab.log();
    lab.receive(B, &TestPath::new(1).tear(B));
    let (to, m) = lab.one();
    assert_eq!((to, get!(Path, &m).traffic), (A, &*traffic(1000.0)));
}

/// Errors go to the previous hops whose Path went there, not to others, and a few of them in a second.
#[test]
fn errors_with_several_previous_hops() {
    let mut lab = Lab::new();
    let steps = |all: &[&str]| Some(route(&all.iter().map(|a| Step::strict(ip4(a))).collect::<Vec<_>>()));
    lab.receive(X, &TestPath { route: steps(&["10.0.9.2", "10.0.1.2"]), ..TestPath::new(1) }.from(X));
    lab.receive(A, &TestPath { route: steps(&["10.0.1.1", "10.0.2.2"]), ..TestPath::new(1) }.from(A));
    lab.log();
    let error = ErrorSpec { node: ip4("192.0.2.9"), flags: 0, error: Error::LOOP };
    let (passed, traffic) = (Objects::default(), Objects::default());
    let e = PathErr { ttl: 255, session: session(), error, passed, sender: sender(1), traffic }.encode();
    lab.receive(B, &e);
    assert_eq!(lab.log(), ["a: PathErr 1 24/7"]);
    lab.receive(A, &e);
    assert_eq!(lab.log(), ["x: PathErr 1 24/7"]);
    // From a neighbor to which it does not lead
    lab.receive(X, &e);
    assert_eq!(lab.log().len(), 0);
    // From an address which we do not know: to all
    lab.receive(NextHop { address: ip4("10.0.2.9"), ..B }, &e);
    assert_eq!(lab.log(), ["x: PathErr 1 24/7", "a: PathErr 1 24/7"]);
    (0..10).for_each(|_| lab.receive(A, &e));
    assert_eq!(lab.log().len(), 2);
    lab.pass(secs(1));
    lab.log();
    lab.receive(A, &e);
    assert_eq!(lab.log().len(), 1);
}

/// The path visits us twice on a strict route, and both visits have labels of their own.
#[test]
fn two_ways() {
    let mut lab = Lab::new();
    let steps = |all: &[&str]| Some(route(&all.iter().map(|a| Step::strict(ip4(a))).collect::<Vec<_>>()));
    let first = TestPath { route: steps(&["10.0.9.2", "10.0.1.2"]), ..TestPath::new(1) };
    let second = TestPath { route: steps(&["10.0.1.1", "10.0.2.2"]), ..TestPath::new(1) };
    lab.receive(X, &first.from(X));
    lab.receive(A, &second.from(A));
    assert_eq!(lab.log(), ["a: Path 1", "b: Path 1"]);
    lab.receive(B, &TestResv::new(&[(1, 600)]).from(B));
    assert_eq!(lab.log(), ["a: Resv 1=100"]);
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    assert_eq!(lab.log(), ["x: Resv 1=101"]);
    assert_eq!((next_hop(&lab, 100), next_hop(&lab, 101)), ((B, Some(600)), (A, Some(500))));
    // An error of one reservation goes to the router which has made it.
    let flow = flow(1000.0);
    let filter =
        Filter { flow: &flow, sender: sender(1), label: None, record: None, passed: Objects::default() };
    for (from, to) in [(A, "b: ResvErr 1 24/6"), (X, "a: ResvErr 1 24/6")] {
        let hop = RsvpHop { address: from.address, handle: 77 };
        let error = ErrorSpec { node: from.address, flags: 0, error: Error::BAD_LABEL };
        let (passed, filters) = (Objects::default(), vec![filter.clone()]);
        let e = ResvErr { ttl: 255, session: session(), hop, error, passed, style: Style::Shared, filters };
        lab.receive(from, &e.encode());
        assert_eq!(lab.log(), [to]);
    }
    // One label, until their ways are different ones
    let mut lab = Lab::new();
    lab.receive(X, &first.from(X));
    lab.receive(B, &TestPath { route: steps(&["10.0.2.1", "10.0.1.2"]), ..TestPath::new(1) }.from(B));
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    assert_eq!(lab.world.entries.len(), 1);
    lab.log();
    let other = NextHop { address: ip4("10.0.1.3"), ..A };
    lab.world.ways.insert(Prefix::host(other.address), (other, true));
    lab.receive(B, &TestPath { route: steps(&["10.0.2.1", "10.0.1.3"]), ..TestPath::new(1) }.from(B));
    assert_eq!(lab.log(), ["10.0.1.3%1: Path 1", "b: ResvTear 1"]);
    // Both next routers are on the same interface.
    lab.receive(other, &TestResv::new(&[(1, 700)]).from(other));
    assert_eq!(lab.log(), ["b: Resv 1=101"]);
    assert_eq!((next_hop(&lab, 100), next_hop(&lab, 101)), ((A, Some(500)), (other, Some(700))));
}

/// Two previous hops share a label until one of them wants to go where a third one goes already. It gets the
/// label of that one, as packets with the old one still go the old way.
#[test]
fn from_one_way_to_another() {
    let mut lab = Lab::new();
    let other = NextHop { address: ip4("10.0.1.3"), ..A };
    let more = [X, B, NextHop { address: ip4("10.0.9.3"), ..X }];
    lab.world.ways.insert(Prefix::host(other.address), (other, true));
    let path = |from: NextHop, to: NextHop| {
        let route = route(&[Step::strict(our_address(from.iface)), Step::strict(to.address)]);
        TestPath { route: Some(route), ..TestPath::new(1) }.from(from)
    };
    for (from, to) in more.into_iter().zip([A, A, other]) {
        lab.receive(from, &path(from, to));
    }
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    lab.receive(other, &TestResv::new(&[(1, 700)]).from(other));
    let labels = |lab: &Lab| lab.speaker.lsps()[0].from.clone();
    assert_eq!(labels(&lab), more.into_iter().zip([Some(100), Some(100), Some(101)]).collect::<Vec<_>>());
    lab.log();
    lab.receive(B, &path(B, other));
    assert!(labels(&lab).contains(&(B, Some(101))) && labels(&lab).contains(&(X, Some(100))));
    assert_eq!((next_hop(&lab, 100), next_hop(&lab, 101)), ((A, Some(500)), (other, Some(700))));
    assert!(lab.log().contains(&"b: Resv 1=101".into()));
}

/// The path visits us twice and wants to go to the same router both times, but not to the same ones
/// behind it. That router has one state for an LSP from us, so this is impossible.
#[test]
fn twice_to_the_same_router() {
    let steps = |all: &[Step]| Some(route(all));
    let (us, end) = (Step::strict(ip4("10.0.9.2")), Step::loose(ip4("192.0.2.9")));
    let first = [us, Step::strict(A.address), Step::strict(ip4("10.0.3.2")), end];
    let second = [Step::strict(ip4("10.0.2.1")), Step::strict(A.address), end];
    let mut lab = Lab::new();
    lab.receive(X, &TestPath { route: steps(&first), ..TestPath::new(1) }.from(X));
    lab.log();
    lab.receive(B, &TestPath { route: steps(&second), ..TestPath::new(1) }.from(B));
    assert_eq!(lab.log(), ["b: PathErr 1 24/7"]);
    lab.receive(X, &TestPath::new(1).tear(X));
    lab.log();
    lab.receive(B, &TestPath { route: steps(&second), ..TestPath::new(1) }.from(B));
    assert_eq!(lab.log(), ["a: Path 1"]);
}

/// The same when the IGP leads one of them there. It stays where it is while it works there. Otherwise it
/// ends, as both would get the same label and packets would go round.
#[test]
fn route_to_the_same_router() {
    let steps = |all: &[Step]| Some(route(all));
    let (us, end) = (Step::strict(ip4("10.0.9.2")), Step::loose(ip4("192.0.2.9")));
    let first = [us, Step::strict(A.address), Step::strict(ip4("10.0.3.2")), end];
    let other = NextHop { address: ip4("10.0.1.3"), ..A };
    let begin = || {
        let mut lab = Lab::new();
        lab.reroute(Some(other));
        lab.receive(X, &TestPath { route: steps(&first), ..TestPath::new(1) }.from(X));
        let route = steps(&[Step::strict(ip4("10.0.2.1")), end]);
        lab.receive(B, &TestPath { route, ..TestPath::new(1) }.from(B));
        lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
        lab
    };
    let mut lab = begin();
    lab.receive(other, &TestResv::new(&[(1, 700)]).from(other));
    lab.reroute(Some(A));
    lab.log();
    lab.pass(secs(3));
    assert!(lab.log().iter().all(|m| m.contains("Path 1") || m.contains("Resv 1=")));
    assert_eq!((next_hop(&lab, 100), next_hop(&lab, 101)), ((A, Some(500)), (other, Some(700))));

    let mut lab = begin();
    lab.reroute(Some(A));
    lab.log();
    lab.pass(Btime::millis(2100));
    let log = lab.log();
    assert!(log.contains(&"b: PathErr 1 24/7".into()), "{log:?}");
    assert!(log.contains(&"10.0.1.3%1: PathTear 1".into()) && !log.iter().any(|m| m.starts_with("b: Resv")));
    assert_eq!((next_hop(&lab, 100), lab.world.entries.len()), ((A, Some(500)), 1));
}

/// The second visit would go where the first one goes already, with the same rest of the route. Its packets
/// would come back here again and again, so it stays on its way, whoever wants the change.
#[test]
fn second_visit_follows_the_first() {
    let end = Step::loose(ip4("192.0.2.9"));
    let path = |steps: &[Step], ttl| TestPath { route: Some(route(steps)), ttl, ..TestPath::new(1) };
    let first = path(&[Step::strict(ip4("10.0.9.2")), Step::strict(A.address), end], 255);
    let second = path(&[Step::strict(ip4("10.0.2.1")), end], 250);
    let third = path(&[Step::strict(ip4("10.0.2.1")), Step::strict(A.address), end], 250);
    let other = NextHop { address: ip4("10.0.1.3"), ..A };
    let mut lab = Lab::new();
    lab.reroute(Some(other));
    lab.receive(X, &first.from(X));
    lab.receive_with_ttl(B, 250, &second.from(B));
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    lab.receive(other, &TestResv::new(&[(1, 700)]).from(other));
    let check = |lab: &Lab| {
        assert_eq!((next_hop(lab, 100), next_hop(lab, 101)), ((A, Some(500)), (other, Some(700))));
    };
    check(&lab);
    lab.reroute(Some(A));
    lab.pass(secs(3));
    check(&lab);
    lab.log();
    lab.receive_with_ttl(B, 250, &third.from(B));
    assert_eq!(lab.log(), ["b: PathErr 1 24/7"]);
    check(&lab);
    // The first one may follow the second one, as that leads away from here.
    lab.world.ways.insert(Prefix::host(other.address), (other, true));
    lab.receive(X, &path(&[Step::strict(ip4("10.0.9.2")), Step::strict(other.address), end], 255).from(X));
    assert_eq!((next_hop(&lab, 100), next_hop(&lab, 101)), ((other, Some(700)), (other, Some(700))));
}

/// One of them leaves a router, but its packets still go there. The other one cannot go there in the meantime,
/// as the router would send its packets the way of the first one.
#[test]
fn way_which_is_being_left() {
    let steps = |all: &[Step]| Some(route(all));
    let (us, end) = (Step::strict(ip4("10.0.9.2")), Step::loose(ip4("192.0.2.9")));
    let mut lab = Lab::new();
    let first = TestPath {
        route: steps(&[us, Step::strict(A.address), Step::strict(ip4("10.0.3.2"))]),
        ..TestPath::new(1)
    };
    lab.receive(X, &first.from(X));
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    let other = NextHop { address: ip4("10.0.1.3"), ..A };
    lab.world.ways.insert(Prefix::host(other.address), (other, true));
    lab.receive(
        X,
        &TestPath { route: steps(&[us, Step::strict(other.address)]), ..TestPath::new(1) }.from(X),
    );
    assert_eq!(next_hop(&lab, 100), (A, Some(500)));
    lab.log();
    let second = TestPath { route: steps(&[Step::strict(ip4("10.0.2.1")), end]), ..TestPath::new(1) };
    lab.receive(B, &second.from(B));
    assert_eq!(lab.log(), ["b: PathErr 1 24/7"]);
    lab.receive(other, &TestResv::new(&[(1, 700)]).from(other));
    lab.log();
    lab.receive(B, &second.from(B));
    assert_eq!(lab.log(), ["a: Path 1"]);
}

/// Without a recorded route, a longer way cannot be distinguished from a loop: so it waits for the end of
/// the present one. With a route, or at the egress, or when it is not longer, it does not.
#[test]
fn longer_way() {
    let send = |lab: &mut Lab, hop, ttl, record: Option<Vec<u8>>| {
        lab.receive_with_ttl(hop, ttl, &TestPath { ttl, record, ..TestPath::new(1) }.from(hop));
        lab.log()
    };
    for (ttl, route, waits) in
        [(253, None, true), (254, Some(record(&["10.0.2.2"])), false), (255, None, false)]
    {
        let mut lab = transit();
        let log = send(&mut lab, B, ttl, route);
        assert_eq!(log.contains(&"b: Resv 1=100".into()), !waits, "{ttl} {log:?}");
        assert_eq!(log.contains(&"a: Path 1".into()), !waits, "{ttl} {log:?}");
        lab.receive(X, &TestPath::new(1).tear(X));
        let expected: Vec<String> =
            if waits { vec!["a: Path 1".into(), "b: Resv 1=100".into()] } else { vec![] };
        assert_eq!(lab.log(), expected);
        assert_eq!(next_hop(&lab, 100), (A, Some(500)));
    }
    // The present one has the longer way: it was there before the other one, so it is not a loop.
    let mut lab = transit();
    let path = TestPath { ttl: 200, rate: 5.0, ..TestPath::new(1) };
    lab.receive_with_ttl(X, 200, &path.from(X));
    lab.log();
    let log = send(&mut lab, B, 250, None);
    assert!(log.contains(&"b: Resv 1=100".into()) && !log.contains(&"x: ResvTear 1".into()), "{log:?}");
}

// Routes

/// After a while, the LSP moves to the new way, and the old one is used until that is ready (RFC 2205 3.6).
#[test]
fn another_way() {
    let mut lab = transit();
    lab.reroute(Some(B));
    lab.pass(Btime::millis(1900));
    assert!(lab.log().iter().all(|m| !m.starts_with("b:")));
    lab.pass(Btime::millis(200));
    assert!(lab.log().contains(&"b: Path 1".into()));
    assert!(lab.speaker.lsps()[0].is_moving);
    assert_eq!(next_hop(&lab, 100), (A, Some(500)));
    // Messages about the old way have no answer.
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    assert_eq!(lab.log().len(), 0);
    lab.receive(B, &TestResv::new(&[(1, 600)]).from(B));
    assert_eq!(
        (next_hop(&lab, 100), lab.log()),
        ((B, Some(600)), vec!["x: Resv 1=100".into(), "a: PathTear 1".into()])
    );
    assert!(!lab.speaker.lsps()[0].is_moving);
}

/// The route changes again and again, and the LSP uses its first way until one of the others is ready. When
/// there is no route at last, it stays there.
#[test]
fn many_ways() {
    let other = NextHop { address: ip4("10.0.1.3"), ..A };
    let mut lab = transit();
    for hop in [B, other, B, other] {
        lab.reroute(Some(hop));
        lab.pass(Btime::millis(2100));
        assert!(lab.log().contains(&format!("{}: Path 1", name(hop))));
        assert_eq!(next_hop(&lab, 100), (A, Some(500)));
    }
    lab.receive(other, &TestResv::new(&[(1, 700)]).from(other));
    assert_eq!((next_hop(&lab, 100), lab.speaker.lsps()[0].is_moving), ((other, Some(700)), false));

    let mut lab = transit();
    for hop in [Some(B), None] {
        lab.reroute(hop);
        lab.pass(Btime::millis(2100));
    }
    assert!(lab.log().contains(&"b: PathTear 1".into()));
    assert_eq!((next_hop(&lab, 100), lab.speaker.lsps()[0].is_moving), ((A, Some(500)), false));
}

/// After a change of routes, messages which say something new do not move the LSP before the time.
#[test]
fn news_after_a_change() {
    let mut lab = transit();
    lab.reroute(Some(B));
    lab.receive(X, &TestPath { rate: 5.0, ..TestPath::new(1) }.from(X));
    assert_eq!(lab.log(), ["a: Path 1"]);
    lab.pass(secs(3));
    assert!(lab.log().contains(&"b: Path 1".into()));
}

/// Nobody asks for bandwidth again on the link where an LSP is already.
#[test]
fn same_way_on_a_full_link() {
    let mut lab = Lab::new();
    lab.receive(X, &TestPath::new(1).from(X));
    lab.world.capacity.insert(1, 1.0);
    lab.reroute(Some(A));
    lab.pass(secs(3));
    assert!(lab.log().iter().all(|m| m == "a: Path 1"));
}

/// The route comes back before the time, or before the new way is ready.
#[test]
fn short_change() {
    let mut lab = transit();
    lab.reroute(Some(B));
    lab.pass(secs(1));
    lab.reroute(Some(A));
    lab.pass(secs(5));
    assert!(lab.log().iter().all(|m| !m.starts_with("b:")));

    lab.reroute(Some(B));
    lab.pass(secs(3));
    lab.reroute(Some(A));
    lab.log();
    lab.pass(Btime::millis(2100));
    let log = lab.log();
    assert!(log.contains(&"b: PathTear 1".into()) && log.contains(&"a: Path 1".into()), "{log:?}");
    assert_eq!((next_hop(&lab, 100), lab.speaker.lsps()[0].is_moving), ((A, Some(500)), false));
}

/// The new way gets no label, or its routers refuse it: then the LSP returns to the old one, and nobody
/// before us hears about that.
#[test]
fn new_way_fails() {
    let e = |error| {
        let error = ErrorSpec { node: ip4("192.0.2.9"), flags: 0, error };
        let (passed, traffic) = (Objects::default(), Objects::default());
        PathErr { ttl: 255, session: session(), error, passed, sender: sender(1), traffic }.encode()
    };
    let mut lab = transit();
    lab.reroute(Some(B));
    lab.pass(secs(21));
    assert!(lab.speaker.lsps()[0].is_moving);
    lab.log();
    lab.pass(secs(2));
    let log: Vec<String> =
        lab.log().into_iter().filter(|m| m != "b: Path 1" && m != "x: Resv 1=100").collect();
    assert_eq!(log[..2], ["a: Path 1", "b: PathTear 1"]);
    assert_eq!((next_hop(&lab, 100), lab.speaker.lsps()[0].is_moving), ((A, Some(500)), false));

    lab.reroute(Some(B));
    lab.pass(Btime::millis(2100));
    lab.log();
    // News are passed on, but not errors of the old way.
    lab.receive(B, &e(Error::RECORD_TOO_LARGE));
    assert_eq!(lab.log(), ["x: PathErr 1 25/1"]);
    lab.receive(A, &e(Error::NO_ROUTE));
    assert_eq!(lab.log().len(), 0);
    lab.receive(B, &e(Error::NO_ROUTE));
    assert_eq!(lab.log(), ["a: Path 1", "b: PathTear 1"]);
    // The same error once more comes from a way which was left already.
    lab.receive(B, &e(Error::NO_ROUTE));
    assert_eq!((lab.log().len(), next_hop(&lab, 100)), (0, (A, Some(500))));
    // The old one has failed in the meantime.
    lab.reroute(Some(B));
    lab.pass(Btime::millis(2100));
    lab.log();
    lab.receive(A, &TestResv::new(&[(1, 500)]).tear(A));
    assert_eq!(lab.log(), ["a: PathTear 1", "x: ResvTear 1"]);
    lab.receive(B, &e(Error::NO_ROUTE));
    assert_eq!(lab.log(), ["x: PathErr 1 24/5"]);

    // There is no way at all, but the old one works. Before there is a reservation, it does not.
    let mut lab = transit();
    lab.reroute(None);
    lab.pass(secs(3));
    assert_eq!((lab.world.entries.len(), lab.speaker.lsps()[0].is_moving), (1, false));
    lab.receive(A, &TestResv::new(&[(1, 500)]).tear(A));
    lab.log();
    lab.reroute(None);
    lab.pass(secs(3));
    let log: Vec<String> = lab.log().into_iter().filter(|m| m != "a: Path 1").collect();
    assert_eq!(log, ["x: PathErr 1 24/5", "a: PathTear 1"]);
    lab.no_lsps();
}

/// The ingress has changed the route itself. When the new one fails, the LSP does not return to the old one,
/// and the ingress hears the error.
#[test]
fn new_route_fails() {
    let steps = |hop: NextHop| route(&[Step::strict(ip4("10.0.9.2")), Step::strict(hop.address)]);
    let mut lab = Lab::new();
    lab.receive(X, &TestPath { route: Some(steps(A)), ..TestPath::new(1) }.from(X));
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    lab.receive(X, &TestPath { route: Some(steps(B)), ..TestPath::new(1) }.from(X));
    lab.log();
    // The old way still works until the ingress decides.
    assert_eq!((next_hop(&lab, 100), lab.speaker.lsps()[0].is_moving), ((A, Some(500)), true));
    let error = ErrorSpec { node: ip4("192.0.2.9"), flags: 0, error: Error::NO_ROUTE };
    let (passed, traffic) = (Objects::default(), Objects::default());
    lab.receive(
        B,
        &PathErr { ttl: 255, session: session(), error, passed, sender: sender(1), traffic }.encode(),
    );
    assert_eq!(lab.log(), ["x: PathErr 1 24/5"]);
    assert!(lab.speaker.lsps()[0].is_moving);
}

/// Steps which name a router do not follow the IGP (RFC 5710 2.1).
#[test]
fn strict_steps_stay() {
    let mut lab = Lab::new();
    let steps = [Step::strict(ip4("10.0.9.2")), Step::strict(ip4("10.0.1.2")), Step::loose(ip4("192.0.2.9"))];
    lab.receive(X, &TestPath { route: Some(route(&steps)), ..TestPath::new(1) }.from(X));
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    lab.log();
    lab.reroute(Some(B));
    lab.pass(secs(5));
    assert!(lab.log().iter().all(|m| !m.starts_with("b:")));
    assert_eq!(next_hop(&lab, 100), (A, Some(500)));
}

/// Only LSPs which depend on the changed network are looked at.
#[test]
fn which_networks_matter() {
    let is_looked_at = |net: &str, len, steps: Option<&[Step]>| {
        let mut lab = Lab::new();
        let route = steps.map(|s| route(&[&[Step::strict(ip4("10.0.9.2"))], s].concat()));
        lab.receive(X, &TestPath { route, ..TestPath::new(1) }.from(X));
        lab.log();
        lab.world.ways.insert(Prefix::new(Ip4::NONE, 0), (B, false));
        lab.speaker.routes_changed(lab.now, Prefix::new(ip4(net), len));
        lab.pass(secs(3));
        lab.log().contains(&"b: Path 1".into())
    };
    for (net, len, expected) in [
        ("192.0.2.9", 32, true),
        ("192.0.2.0", 24, true),
        ("0.0.0.0", 0, true),
        ("192.0.2.8", 32, false),
        ("192.0.2.10", 32, false),
        ("192.0.3.0", 24, false),
        ("10.0.0.0", 8, false),
    ] {
        assert_eq!(is_looked_at(net, len, None), expected, "{net}/{len}");
    }
    let wide = [Step::Node { to: Prefix::new(ip4("198.51.0.0"), 16), loose: true }];
    for (net, len, expected) in [
        ("198.51.100.0", 24, true),
        ("198.51.0.0", 16, true),
        ("198.51.0.0", 24, true),
        ("198.51.255.255", 32, true),
        ("198.50.0.0", 15, true),
        ("198.52.0.0", 16, false),
        ("192.0.2.9", 32, false),
    ] {
        assert_eq!(is_looked_at(net, len, Some(&wide)), expected, "{net}/{len}");
    }
}

/// Among equal ways, the first one which works is taken. Another one which comes later changes nothing.
#[test]
fn equal_ways() {
    let mut lab = Lab::new();
    lab.world.equal = vec![B];
    lab.speaker.set_interface(lab.now, &mut lab.world, 1, None);
    lab.receive(X, &TestPath::new(1).from(X));
    assert_eq!(lab.log(), ["b: Path 1"]);
    lab.receive(B, &TestResv::new(&[(1, 500)]).from(B));
    assert_eq!(lab.log(), ["x: Resv 1=100"]);
    lab.speaker.set_interface(lab.now, &mut lab.world, 1, Some(Lab::iface(1)));
    lab.speaker.routes_changed(lab.now, host("192.0.2.9"));
    lab.settle();
    lab.pass(secs(3));
    assert!(lab.log().iter().all(|m| !m.starts_with("a: ")));
    // It is not among them any more.
    lab.world.equal.clear();
    lab.speaker.routes_changed(lab.now, host("192.0.2.9"));
    lab.pass(secs(3));
    assert!(lab.log().contains(&"a: Path 1".into()));
}

/// An address of ours appears or goes away.
#[test]
fn endpoint_moves() {
    let mut lab = transit();
    lab.speaker.set_address(lab.now, session().endpoint, true);
    lab.pass(Btime::ZERO);
    assert_eq!(lab.log(), ["x: Resv 1=3", "a: PathTear 1"]);
    assert!(lab.world.entries.is_empty());
    lab.speaker.set_address(lab.now, session().endpoint, false);
    lab.pass(Btime::ZERO);
    assert_eq!(lab.log(), ["a: Path 1", "x: ResvTear 1"]);
}

// Loss

#[test]
fn interfaces_go_away() {
    // The one behind us
    let mut lab = transit();
    lab.speaker.set_interface(lab.now, &mut lab.world, 1, None);
    lab.settle();
    assert_eq!(lab.log(), ["x: PathErr 1 24/5", "x: ResvTear 1"]);
    lab.no_lsps();
    assert_eq!(lab.speaker.neighbors().len(), 1);
    // The one before us
    let mut lab = transit();
    lab.speaker.set_interface(lab.now, &mut lab.world, 9, None);
    lab.settle();
    assert_eq!(lab.log(), ["a: PathTear 1"]);
    lab.no_lsps();
    // Messages from there are ignored.
    lab.receive(X, &TestPath::new(1).from(X));
    lab.no_lsps();
    // Another address is another interface for neighbors, other times are not.
    let mut lab = transit();
    let options = InterfaceOptions { refresh: secs(10), ..Lab::iface(1) };
    lab.speaker.set_interface(lab.now, &mut lab.world, 1, Some(options));
    lab.settle();
    assert_eq!((lab.log().len(), lab.world.entries.len()), (0, 1));
    let options = InterfaceOptions { address: ip4("10.0.1.9"), ..options };
    lab.speaker.set_interface(lab.now, &mut lab.world, 1, Some(options));
    lab.settle();
    lab.no_lsps();
}

/// What BFD says. The router gets no new LSPs until it is back.
#[test]
fn failed_neighbor() {
    let mut lab = transit();
    let set = |lab: &mut Lab, hop, on| {
        lab.speaker.set_neighbor_usable(lab.now, &mut lab.world, hop, on);
        lab.settle();
    };
    assert_eq!(lab.world.neighbors, [X, A].into());
    set(&mut lab, A, false);
    assert_eq!(lab.log(), ["x: PathErr 1 24/5", "x: ResvTear 1"]);
    assert_eq!(std::mem::take(&mut lab.world.reports), [Report::NeighborLost { address: A }]);
    lab.receive(X, &TestPath::new(1).from(X));
    assert_eq!(lab.log(), ["x: PathErr 1 24/5"]);
    // Its BFD session goes on until it is back.
    assert_eq!(lab.world.neighbors, [A].into());
    set(&mut lab, A, true);
    assert!(lab.world.neighbors.is_empty());
    lab.receive(X, &TestPath::new(1).from(X));
    assert_eq!(lab.log(), ["a: Path 1"]);
    // Hellos change nothing as long as BFD says that it has failed.
    set(&mut lab, A, false);
    lab.hello(A, true, 5, 0);
    lab.log();
    lab.receive(X, &TestPath::new(1).from(X));
    assert_eq!(lab.log(), ["x: PathErr 1 24/5"]);
    set(&mut lab, A, true);
    lab.receive(X, &TestPath::new(1).from(X));
    assert_eq!(lab.log(), ["a: Path 1"]);
    lab.world.reports.clear();
    // Failures again, of one before us, and of one whom nobody knows
    set(&mut lab, X, false);
    set(&mut lab, X, false);
    set(&mut lab, B, false);
    assert_eq!((lab.log(), lab.world.reports.len()), (vec!["a: PathTear 1".into()], 1));
    // After a while, it is forgotten.
    lab.pass(secs(601));
    assert_eq!((lab.speaker.neighbors(), lab.world.neighbors.len()), (vec![], 0));
}

// Hello (RFC 3209 5.3)

impl Lab {
    fn hello(&mut self, from: NextHop, is_request: bool, source: u32, destination: u32) {
        self.receive(from, &Hello { ttl: 1, is_request, source, destination }.encode());
    }
    /// Our Hellos since the last call: for whom, request or not, our number and that of the neighbor.
    fn hellos(&mut self) -> Vec<(NextHop, bool, u32, u32)> {
        let sent = self.sent().into_iter().filter_map(|(to, m)| match decode(&m) {
            Ok(Message::Hello(h)) => Some((to, h.is_request, h.source, h.destination)),
            _ => None,
        });
        sent.collect()
    }
}

/// Everybody gets an answer, from the address which was asked. Nothing is remembered of those with whom
/// we share no state.
#[test]
fn answers_to_hellos() {
    let mut lab = Lab::new();
    lab.hello(X, true, 5, 0);
    let sent = lab.sent.pop().unwrap();
    assert_eq!((header_of(&sent).ttl, sent.to, header_of(&sent).source), (1, X, ip4("10.0.9.2")));
    let first = get!(Hello, &message_of(&sent));
    assert_eq!((first.is_request, first.destination), (false, 5));
    assert_ne!(first.source, 0);
    let at = Arrival { iface: 9, from: X.address, to: ip4(WE), ttl: 1 };
    let request = Hello { ttl: 1, is_request: true, source: 6, destination: 77 };
    lab.speaker.receive(lab.now, &mut lab.world, &at, &request.encode());
    lab.settle();
    assert_eq!(header_of(&lab.sent.pop().unwrap()).source, ip4(WE));
    lab.hello(X, false, 5, first.source);
    assert_eq!((lab.speaker.neighbors(), lab.sent.len()), (vec![], 0));

    // The number stays the same when we begin to know the neighbor, and is another one after a restart.
    let mut lab = transit_with(lab);
    lab.hello(X, true, 6, first.source);
    assert_eq!(lab.hellos(), [(X, false, first.source, 6)]);
    let mut other = Lab::with(Lab::options(), |_| {});
    other.speaker = Speaker::new(Lab::options(), 8);
    let iface = Lab::iface(9);
    other.speaker.set_interface(other.now, &mut other.world, 9, Some(iface));
    other.hello(X, true, 5, 0);
    assert_ne!(other.hellos()[0].2, first.source);
}

/// A link was down for a moment, and the neighbor has not seen it. Our new number says that we have forgotten
/// everything (RFC 3209 5.2). On other links, nothing has happened.
#[test]
fn number_after_a_failure() {
    let mut lab = transit();
    let ask = |lab: &mut Lab, hop, destination| {
        lab.hello(hop, true, 5, destination);
        lab.hellos().pop().unwrap().2
    };
    let (x, a, b) = (ask(&mut lab, X, 0), ask(&mut lab, A, 0), ask(&mut lab, B, 0));
    for options in [None, Some(Lab::iface(9))] {
        lab.speaker.set_interface(lab.now, &mut lab.world, 9, options);
        lab.settle();
    }
    assert_ne!(ask(&mut lab, X, x), x);
    assert_eq!((ask(&mut lab, A, a), ask(&mut lab, B, b)), (a, b));
}

/// Neighbors without common states are remembered, but not any number of them.
#[test]
fn many_neighbors() {
    let mut lab = Lab::new();
    let mut hops = (0..1100).map(|i| NextHop { iface: 9, address: Ip4(X.address.0 + 256 + i) });
    let mut come_and_go = |lab: &mut Lab, count| {
        hops.by_ref().take(count).for_each(|hop| {
            lab.receive(hop, &TestPath::new(1).from(hop));
            lab.receive(hop, &TestPath::new(1).tear(hop));
        });
        lab.speaker.neighbors().len()
    };
    // One of them is a.
    assert_eq!(come_and_go(&mut lab, 900), 901);
    assert_eq!(come_and_go(&mut lab, 200), 1000);
}

/// A new number of the neighbor means that it has forgotten everything.
#[test]
fn neighbor_restarts() {
    for (source, destination) in [(6, 0), (0, 0)] {
        let mut lab = transit();
        lab.hello(A, true, 5, 0);
        let ours = lab.hellos()[0].2;
        lab.hello(A, true, 5, ours);
        assert_eq!(lab.world.entries.len(), 1);
        lab.log();
        lab.hello(A, true, source, destination);
        lab.no_lsps();
        // The answer has a new number of ours. The neighbor is alive and can be used at once.
        let sent = lab.sent();
        let texts: Vec<_> = sent.iter().map(|(_, m)| short(&decode(m).unwrap())).collect();
        assert_eq!(texts, ["PathErr 1 24/5", "ResvTear 1", "Hello answer"]);
        let h = get!(Hello, &sent[2].1);
        assert!(h.source != ours && h.destination == source);
        lab.receive(X, &TestPath::new(1).from(X));
        assert_eq!(lab.log(), ["a: Path 1"]);
    }
}

/// The first message for a neighbor is a Hello. A router which begins a new life has another number there, so the
/// neighbor forgets what it knows of the old one. It must not get anything new before.
#[test]
fn question_comes_first() {
    let mut lab = Lab::with(Lab::options(), |i| i.hello = Some(secs(9)));
    lab.receive(X, &TestPath::new(1).from(X));
    assert_eq!(lab.log(), ["x: Hello request", "a: Hello request", "a: Path 1"]);
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    assert_eq!(lab.log(), ["x: Resv 1=100"]);
    // The next questions come at their time.
    lab.pass(secs(8));
    assert!(!lab.log().iter().any(|l| l.contains("Hello")));
    lab.pass(secs(1));
    assert_eq!(lab.log().iter().filter(|l| l.contains("Hello request")).count(), 2);
}

/// The neighbor has changed its number because ours has changed. If we answered this by another change,
/// it would never end.
#[test]
fn change_after_a_change() {
    let mut lab = transit();
    lab.hello(A, true, 5, 0);
    lab.hello(A, true, 6, 0);
    let second = lab.hellos()[1].2;
    lab.receive(X, &TestPath::new(1).from(X));
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    // Its first question about the new states shows its number, whatever that was before.
    lab.hello(A, true, 6, second);
    lab.log();
    lab.hello(A, true, 7, second);
    lab.no_lsps();
    assert_eq!(lab.hellos(), [(A, false, second, 7)]);
}

/// An answer to our last Hello before a loss comes after it, still with our old number. That is not another
/// loss.
#[test]
fn late_answer() {
    let mut lab = transit();
    lab.hello(A, true, 5, 0);
    let first = lab.hellos()[0].2;
    lab.hello(A, true, 6, 0);
    lab.receive(X, &TestPath::new(1).from(X));
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    lab.hello(A, false, 6, first);
    assert_eq!(lab.world.entries.len(), 1);
    lab.hello(A, false, 6, first.wrapping_add(2));
    lab.no_lsps();
}

/// We have begun a new life, and a question of the neighbor to the old one comes after that. When the neighbor
/// hears our new number, it changes its own one, too. That is not another life of the neighbor.
#[test]
fn late_question() {
    let mut lab = transit();
    lab.hello(A, true, 5, 77);
    let ours = lab.hellos()[0].2;
    lab.hello(A, false, 6, ours);
    assert_eq!(lab.world.entries.len(), 1);
    // The same after a loss, which begins another life of ours for this neighbor
    lab.hello(A, false, 6, 99);
    lab.no_lsps();
    lab.receive(X, &TestPath::new(1).from(X));
    lab.receive(A, &TestResv::new(&[(1, 500)]).from(A));
    lab.hello(A, true, 6, ours);
    let second = lab.hellos()[0].2;
    assert_ne!(second, ours);
    lab.hello(A, false, 8, second);
    assert_eq!(lab.world.entries.len(), 1);
    // This one is.
    lab.hello(A, true, 9, 0);
    lab.no_lsps();
}

/// A neighbor which does not know our number has lost us. Requests may have crossed our answers, so a few are
/// allowed.
#[test]
fn wrong_reflection() {
    let mut lab = transit();
    lab.hello(A, true, 5, 0);
    for _ in 0..2 {
        lab.hello(A, true, 5, 99);
    }
    assert_eq!(lab.world.entries.len(), 1);
    lab.hello(A, true, 5, 99);
    lab.no_lsps();
    let mut lab = transit();
    lab.hello(A, true, 5, 0);
    lab.hello(A, false, 5, 99);
    lab.no_lsps();
    // We do not know its number then (RFC 3209 5.3).
    let hello = |i: &mut InterfaceOptions| i.hello = Some(secs(9));
    let mut lab = transit_with(Lab::with(Lab::options(), hello));
    lab.hello(A, false, 5, 99);
    lab.receive(X, &TestPath::new(1).from(X));
    lab.sent();
    lab.pass(secs(10));
    let asked = lab.hellos();
    assert!(asked.iter().any(|h| h.0 == A) && asked.iter().all(|h| h.3 == 0), "{asked:?}");
}

/// We ask neighbors with common states, unless they have asked us. Silence of 3.5 times the interval is
/// the end, but not for those who have never answered.
#[test]
fn silence() {
    let hello = |i: &mut InterfaceOptions| i.hello = Some(secs(9));
    let mut lab = transit_with(Lab::with(Lab::options(), hello));
    lab.receive(X, &TestPath { refresh: 1_000_000, ..TestPath::new(1) }.from(X));
    lab.receive(A, &TestResv { refresh: 1_000_000, ..TestResv::new(&[(1, 500)]) }.from(A));
    lab.pass(secs(100));
    let asked = lab.hellos();
    // The first questions were there already.
    assert_eq!(asked.len(), 2 * 11, "{asked:?}");
    assert_eq!((lab.world.entries.len(), &lab.world.reports), (1, &vec![]));
    let ours = asked.iter().find(|h| h.0 == A).unwrap().2;
    // a asks itself.
    for _ in 0..5 {
        lab.hello(A, true, 5, ours);
        lab.pass(secs(8));
        assert_eq!(lab.hellos().iter().filter(|h| h.0 == A && h.1).count(), 0);
    }
    // And does not any more.
    lab.pass(secs(23));
    assert_eq!(lab.world.entries.len(), 1);
    assert_eq!(lab.hellos().iter().rfind(|h| h.0 == A).unwrap().3, 5);
    lab.pass(secs(1));
    lab.no_lsps();
    assert_eq!(lab.world.reports, [Report::NeighborLost { address: A }]);
    // We go on asking, with another number and without one of the neighbor, and it gets no LSPs.
    lab.hellos();
    lab.receive(X, &TestPath::new(1).from(X));
    assert_eq!(lab.log(), ["x: PathErr 1 24/5"]);
    lab.pass(secs(10));
    let asked = lab.hellos();
    assert!(
        asked.iter().all(|h| h.0 == A && h.1 && h.2 != ours && h.3 == 0) && !asked.is_empty(),
        "{asked:?}"
    );
    lab.hello(A, false, 7, asked[0].2);
    lab.receive(X, &TestPath::new(1).from(X));
    assert_eq!(lab.log(), ["x: Hello request", "a: Hello request", "a: Path 1"]);
    // Without common states, nobody is asked.
    lab.receive(X, &TestPath::new(1).tear(X));
    lab.log();
    lab.pass(secs(30));
    assert_eq!(lab.hellos().len(), 0);
}

/// This router stood still, so it has asked nobody. A neighbor is not lost by that, but by silence after it.
#[test]
fn own_delay() {
    let mut lab = transit_with(Lab::with(Lab::options(), |i| i.hello = Some(secs(1))));
    lab.receive(X, &TestPath { refresh: 1_000_000, ..TestPath::new(1) }.from(X));
    lab.receive(A, &TestResv { refresh: 1_000_000, ..TestResv::new(&[(1, 500)]) }.from(A));
    lab.pass(secs(1));
    let ours = lab.hellos().iter().find(|h| h.0 == A).unwrap().2;
    lab.hello(A, false, 5, ours);
    for _ in 0..3 {
        lab.now += secs(60);
        lab.pass(secs(3));
        assert_eq!((lab.world.entries.len(), &lab.world.reports), (1, &vec![]));
        assert_eq!(lab.hellos().iter().filter(|h| h.0 == A && h.1).count(), 4);
        lab.hello(A, false, 5, ours);
    }
    lab.now += secs(60);
    lab.pass(secs(4));
    lab.no_lsps();
}

/// The router which was silent has been replaced by one which does not know Hellos. It is used again when we do
/// not ask any more, or when it has an LSP for us.
#[test]
fn silence_ends_without_a_hello() {
    let silent = || {
        let mut lab = transit_with(Lab::with(Lab::options(), |i| i.hello = Some(secs(1))));
        lab.pass(secs(1));
        let asked = lab.hellos();
        lab.hello(A, false, 5, asked.iter().find(|h| h.0 == A).unwrap().2);
        lab.pass(secs(4));
        lab.sent();
        lab.receive(X, &TestPath::new(1).from(X));
        assert_eq!(lab.log(), ["x: PathErr 1 24/5"]);
        lab
    };
    let mut lab = silent();
    lab.speaker.set_interface(lab.now, &mut lab.world, A.iface, Some(Lab::iface(A.iface)));
    lab.settle();
    lab.receive(X, &TestPath::new(1).from(X));
    assert_eq!(lab.log(), ["x: Hello request", "a: Path 1"]);

    let mut lab = silent();
    let session = Session { endpoint: ip4(WE), ..session() };
    lab.receive(A, &TestPath { session, ..TestPath::new(2) }.from(A));
    lab.log();
    lab.receive(X, &TestPath::new(1).from(X));
    assert_eq!(lab.log(), ["x: Hello request", "a: Path 1"]);
}
