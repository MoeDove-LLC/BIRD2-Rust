//! Help for neighbors which restart (RFC 3478 3.3).

use super::*;

const NETS: [&str; 3] = ["192.0.2.71/32", "192.0.2.72/32", "192.0.2.73/32"];

impl Lab {
    fn restarting(&self, reconnect: i64, recovery: i64) -> Init {
        let ms = |s: i64| s as u32 * 1000;
        Init { restart: Some(Restart { reconnect: ms(reconnect), recovery: ms(recovery) }), ..self.init() }
    }
    /// Neighbor 1 with three labels, which keeps its entries for so many seconds.
    fn with_labels(reconnect: i64) -> (Lab, ConnId) {
        let mut lab = Lab::new();
        let conn = lab.up_with(1, lab.restarting(reconnect, 0));
        for (i, n) in NETS.iter().enumerate() {
            lab.route(n, Some(via(&[1])));
            lab.send_label(conn, 1, mapping(n, 701 + i as u32));
        }
        assert_eq!(lab.paths(), 3);
        (lab, conn)
    }
    pub(super) fn paths(&self) -> usize {
        self.outside.paths.len()
    }
    /// The neighbor comes back.
    fn back(&mut self, recovery: i64) -> ConnId {
        self.hello(1);
        while self.connects.is_empty() {
            self.pass(secs(1));
        }
        let (conn, _) = self.connects.pop().unwrap();
        self.speaker.connected(self.now, conn);
        self.settle();
        let init = Body::Init(self.restarting(100, recovery));
        self.send_all(conn, 1, &[init, Body::KeepAlive]);
        conn
    }
}

/// What ends a session decides about the labels.
#[test]
fn which_ends_are_restarts() {
    for i in 0..7 {
        let (mut lab, conn) = Lab::with_labels(100);
        let changes = lab.outside.changes;
        match i {
            0 => lab.speaker.closed(lab.now, conn),
            // No KeepAlives, and no Hellos
            1 => lab.pass_with_hellos(181, &[1]),
            2 => lab.pass(secs(16)),
            // It does not answer to TCP.
            3 => lab.speaker.stop_because(lab.now, conn, Cause::Silent),
            // It says why it ends, it sends rubbish, and we do not want it any more
            4 => assert!(lab.send(conn, 1, notification(Status::SHUTDOWN)) > 0),
            5 => assert_eq!(lab.speaker.receive(lab.now, conn, &[0, 9]), 2),
            _ => lab.speaker.set_interface(lab.now, 1, None),
        }
        lab.settle();
        assert_ne!(lab.state(1), Some(State::Operational), "{i}");
        let stays = i < 4;
        assert_eq!(lab.paths(), if stays { 3 } else { 0 }, "{i}");
        assert!(!stays || lab.outside.changes == changes, "entries were not touched");
    }
    // Who does not keep its entries gets no help.
    let (mut lab, conn) = Lab::with_labels(0);
    lab.speaker.closed(lab.now, conn);
    lab.settle();
    assert_eq!(lab.paths(), 0);
}

/// The shorter one of its time and ours, also when it says nothing any more
#[test]
fn neighbor_does_not_return() {
    for (reconnect, expected) in [(30, 30), (3600, 120)] {
        let (mut lab, conn) = Lab::with_labels(reconnect);
        lab.speaker.closed(lab.now, conn);
        lab.pass(secs(expected - 1));
        assert_eq!(lab.paths(), 3);
        assert_eq!(lab.speaker.neighbors().next().unwrap().links, [1]);
        lab.pass(secs(1));
        assert_eq!(lab.paths(), 0);
        assert_eq!(lab.speaker.neighbors().count(), 0, "nothing is left of it");
    }
}

#[test]
fn neighbor_has_lost_its_entries() {
    let (mut lab, conn) = Lab::with_labels(100);
    lab.speaker.closed(lab.now, conn);
    lab.pass(secs(20));
    lab.back(0);
    assert_eq!(lab.paths(), 0);
}

/// Labels which are announced again stay, others go at the end.
#[test]
fn neighbor_returns() {
    for says_end in [true, false] {
        let (mut lab, conn) = Lab::with_labels(100);
        lab.speaker.closed(lab.now, conn);
        lab.pass(secs(20));
        let changes = lab.outside.changes;
        let conn = lab.back(50);
        lab.take();
        lab.send_all(
            conn,
            1,
            &[
                addresses(false, &[gateway(1)]),
                Body::Label(mapping(NETS[0], 701)),
                Body::Label(mapping(NETS[1], 802)),
            ],
        );
        assert_eq!(lab.outside.changes - changes, 2, "an entry and a path of the new label");
        assert_eq!(lab.path(NETS[1]), Some(&hops(&[(1, Some(802))])[..]));
        // The old label is not given back: the neighbor does not remember that we have it.
        assert_eq!(lab.take_labels(), [] as [&str; 0]);
        if says_end {
            let end = Notification::from(Event::from(Status::END_OF_LIB));
            let fec = Some(Fec::Family(Family::Ip4));
            assert_eq!(lab.paths(), 3);
            lab.send(conn, 1, Body::Notification(Notification { fec, ..end }));
        } else {
            lab.pass_with_hellos(49, &[1]);
            assert_eq!(lab.paths(), 3);
            lab.pass_with_hellos(1, &[1]);
        }
        assert_eq!((lab.paths(), lab.path(NETS[2])), (2, None));
        assert_eq!(lab.speaker.neighbors().next().unwrap().stale_until, None);
    }
}

/// It announces none of its addresses again, so it is not the next hop any more.
#[test]
fn addresses_are_stale_too() {
    let (mut lab, conn) = Lab::with_labels(100);
    lab.speaker.closed(lab.now, conn);
    lab.settle();
    let conn = lab.back(50);
    lab.send_label(conn, 1, mapping(NETS[0], 701));
    assert_eq!(lab.paths(), 3);
    lab.pass_with_hellos(50, &[1]);
    assert_eq!(lab.paths(), 0);
}

/// LDP is switched off on the interface while the neighbor restarts.
#[test]
fn link_is_removed() {
    let (mut lab, conn) = Lab::with_labels(100);
    lab.speaker.closed(lab.now, conn);
    lab.pass(secs(20));
    assert_eq!(lab.paths(), 3);
    lab.speaker.set_interface(lab.now, 1, None);
    lab.settle();
    assert_eq!(lab.paths(), 0);
}

/// The last Hellos of the neighbor have come at different times on two links.
#[test]
fn links_end_one_by_one() {
    let (mut lab, conn) = Lab::with_labels(100);
    lab.speaker.set_interface(lab.now, 7, Some(HelloTimes::LINK));
    lab.pass(secs(5));
    let second = Arrival { iface: 7, from: ip("10.0.7.2"), is_multicast: true };
    lab.hear(1, hello(1), second).unwrap();
    lab.speaker.closed(lab.now, conn);
    for adjacencies in [2, 1, 0] {
        assert_eq!((lab.speaker.adjacencies().count(), lab.paths()), (adjacencies, 3));
        lab.pass(secs(11));
    }
}

/// Its first Hello comes on another link. The old one is used until the end of the recovery, unless the
/// neighbor was heard there and is not any more.
#[test]
fn links_return_one_by_one() {
    for is_heard in [false, true] {
        let (mut lab, conn) = Lab::with_labels(100);
        lab.speaker.set_interface(lab.now, 7, Some(HelloTimes::LINK));
        lab.speaker.closed(lab.now, conn);
        lab.pass(secs(20));
        let second = Arrival { iface: 7, from: ip("10.0.7.2"), is_multicast: true };
        if is_heard {
            lab.hello(1);
        }
        lab.hear(1, hello(1), second).unwrap();
        let (conn, _) = lab.connects.pop().unwrap();
        lab.speaker.connected(lab.now, conn);
        let init = Body::Init(lab.restarting(100, 50));
        lab.send_all(conn, 1, &[init, Body::KeepAlive, addresses(false, &[gateway(1)])]);
        for n in NETS {
            lab.send_label(conn, 1, mapping(n, 900));
        }
        assert_eq!(lab.paths(), 3);
        for left in [38, 25, 14, 1] {
            lab.pass(secs(12));
            lab.hear(1, hello(1), second).unwrap();
            assert_eq!(lab.paths(), if is_heard && left < 35 { 0 } else { 3 }, "{is_heard} {left}");
        }
        lab.pass(secs(2));
        assert_eq!(lab.paths(), 0);
    }
}

/// A connection of the neighbor comes before its first Hello after the restart.
#[test]
fn connection_before_hello() {
    let mut lab = Lab::new();
    let conn = lab.up_with(9, lab.restarting(100, 0));
    lab.speaker.closed(lab.now, conn);
    lab.pass(secs(20));
    let conn = lab.speaker.accept(lab.now, transport(9)).unwrap();
    lab.send(conn, 9, Body::Init(lab.restarting(100, 50)));
    assert_eq!((lab.state(9), lab.closed.contains(&conn)), (None, false));
    lab.hello(9);
    assert_eq!(lab.state(9), Some(State::OpenRec));
}

/// It withdraws an address which it had before its restart, and never announced it again.
#[test]
fn old_address_is_withdrawn() {
    let (mut lab, conn) = Lab::with_labels(100);
    lab.speaker.closed(lab.now, conn);
    lab.settle();
    let conn = lab.back(50);
    assert_eq!(lab.paths(), 3);
    lab.send(conn, 1, addresses(true, &[gateway(1)]));
    assert_eq!(lab.paths(), 0);
}

/// A second failure during the recovery
#[test]
fn neighbor_fails_again() {
    let (mut lab, conn) = Lab::with_labels(100);
    lab.speaker.closed(lab.now, conn);
    lab.pass(secs(5));
    let conn = lab.back(50);
    lab.send_label(conn, 1, mapping(NETS[0], 801));
    lab.speaker.closed(lab.now, conn);
    lab.settle();
    assert_eq!(lab.paths(), 3);
    lab.back(0);
    assert_eq!((lab.paths(), lab.speaker.classes().map(|c| c.labels.len()).sum::<usize>()), (0, 0));
}

/// A label which was announced to such a neighbor rests longer (RFC 3478 3.3).
#[test]
fn labels_rest() {
    let used = |lab: &mut Lab, n: u32| {
        let n = format!("198.51.100.{n}/32");
        lab.route(&n, Some(via(&[3])));
        lab.speaker.class(&net(&n)).unwrap().label.unwrap()
    };
    // It is up, it is just restarting, and it would like to have weeks.
    for (reconnect, is_up, rest) in [(100, true, 100), (100, false, 100), (1_000_000, true, 600)] {
        let (mut lab, conn) = Lab::with_labels(reconnect);
        lab.route("192.0.2.78/32", Some(via(&[3])));
        let old = lab.speaker.class(&net("192.0.2.78/32")).unwrap().label.unwrap();
        lab.route("192.0.2.78/32", None);
        if is_up {
            lab.send_label(conn, 1, message(LabelKind::Release, "192.0.2.78/32", Some(old)));
        } else {
            lab.speaker.closed(lab.now, conn);
            lab.settle();
        }
        let all: Vec<u32> = (0..96).map(|i| used(&mut lab, i)).collect();
        assert!(!all.contains(&old));
        lab.pass(secs(rest) - Btime(1));
        lab.route("198.51.100.97/32", Some(via(&[3])));
        assert_eq!(lab.speaker.class(&net("198.51.100.97/32")).unwrap().label, None);
        lab.pass(secs(5));
        assert_eq!(used(&mut lab, 97), old, "{reconnect} {is_up}");
    }
}
