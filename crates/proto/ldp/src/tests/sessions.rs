//! Discovery, roles, the state machine of sessions, and what each error does to them.

use super::*;
use bird_lib::bytes::parse_hex;

fn at(iface: u32, from: &str) -> Arrival {
    Arrival { iface, from: ip(from), is_multicast: true }
}
fn view(lab: &Lab, k: u32) -> NeighborView {
    lab.speaker.neighbors().find(|n| n.router == id(k)).unwrap()
}

/// What we send and when (RFC 5036 3.5.2).
#[test]
fn hellos() {
    let mut lab = Lab::new();
    let times = HelloTimes { interval: secs(5), hold: 15 };
    lab.speaker.set_interface(lab.now, 1, Some(times));
    lab.speaker.set_target(lab.now, transport(9), Some(HelloTimes::TARGETED));
    lab.pass(secs(1));
    let (place, link) = lab.hellos[0].clone();
    assert_eq!(place, Place::Link(1));
    let expected = Hello { ttl_security: true, sequence: Some(1000), ..hello(OURS) };
    assert_eq!(link, expected);
    let (place, target) = lab.hellos[1].clone();
    assert_eq!(place, Place::Target(transport(9)));
    assert_eq!(target, Hello { hold: 45, targeted: true, request: true, ttl_security: false, ..expected });
    lab.pass(secs(58));
    let on_link = lab.hellos.iter().filter(|(p, _)| *p == Place::Link(1)).count();
    assert_eq!((on_link, lab.hellos.len() - on_link), (12, 4));
    lab.hello_with(1, |_| {}).unwrap();
    lab.pass(Btime(0));
    // When a neighbor wants a short hold time, it gets three of them in this time, others hear it as well.
    lab.hellos.clear();
    lab.hello_with(1, |h| h.hold = 6).unwrap();
    lab.pass(secs(5));
    assert_eq!(lab.hellos.iter().filter(|(p, _)| *p == Place::Link(1)).count(), 2);
    lab.pass(secs(1));
    assert_eq!(lab.hellos.iter().filter(|(p, _)| *p == Place::Link(1)).count(), 3);
    // Another configuration has another number, also when a new instance has it.
    assert!(lab.speaker.reconfigure(lab.now, Lab::options()));
    assert!(lab.speaker.reconfigure(lab.now, Lab::options()));
    let number = |speaker: &mut Speaker, now| {
        speaker.set_interface(now, 1, Some(times));
        speaker.timeout(now);
        match speaker.next_action(now, &mut || None) {
            Some(Action::SendHello { data, .. }) => decode(&data).1.remove(0).body,
            other => panic!("{other:?}"),
        }
    };
    let is_it = |body: Body, n: u32| matches!(body, Body::Hello(h) if h.sequence == Some(n));
    assert_eq!(lab.now, secs(1065));
    assert!(is_it(number(&mut lab.speaker, lab.now), 1066));
    let mut next = Speaker::new(secs(1070), Lab::options());
    assert!(is_it(number(&mut next, secs(1070)), 1070));
}

/// A new neighbor gets a Hello at once, as it may connect to us now.
#[test]
fn first_hello() {
    let mut lab = Lab::new();
    lab.speaker.set_interface(lab.now, 9, Some(HelloTimes::LINK));
    lab.pass(secs(1));
    for expected in [1, 0] {
        lab.hellos.clear();
        lab.hello_with(9, |_| {}).unwrap();
        lab.pass(Btime(0));
        assert_eq!(lab.hellos.len(), expected);
    }
}

/// FRR connects when it hears a Hello. So it gets one a second after the end of a session, at once after its own first
/// Hello since then, and a second after others when there is no connection.
#[test]
fn hello_for_a_connection() {
    let mut lab = Lab::new();
    lab.speaker.set_interface(lab.now, 9, Some(HelloTimes::LINK));
    let conn = lab.up(9);
    lab.pass(secs(1));
    lab.hellos.clear();
    lab.hello_with(9, |_| {}).unwrap();
    lab.pass(secs(1));
    assert_eq!(lab.hellos.len(), 0);
    lab.speaker.closed(lab.now, conn);
    lab.pass(secs(1));
    assert_eq!(lab.hellos.len(), 1);
    lab.pass(secs(1));
    lab.hello_with(9, |_| {}).unwrap();
    lab.pass(Btime(0));
    assert_eq!(lab.hellos.len(), 2);
    lab.pass(secs(1));
    lab.hello_with(9, |_| {}).unwrap();
    lab.pass(Btime::millis(999));
    assert_eq!(lab.hellos.len(), 2);
    lab.pass(Btime::millis(1));
    assert_eq!(lab.hellos.len(), 3);
}

/// The smaller proposal is used. Zero is the usual value, 0xffff never ends.
#[test]
fn hold_times() {
    for (ours, theirs, expected) in [
        (15, 15, 15),
        (15, 6, 6),
        (6, 15, 6),
        (0, 0, 15),
        (0, 40, 15),
        (40, 0, 15),
        (0xffff, 30, 30),
        (30, 0xffff, 30),
    ] {
        let mut lab = Lab::new();
        lab.speaker.set_interface(lab.now, 1, Some(HelloTimes { interval: secs(5), hold: ours }));
        lab.hello_with(1, |h| h.hold = theirs).unwrap();
        lab.pass(secs(expected) - Btime(1));
        assert_eq!(lab.speaker.neighbors().count(), 1, "{ours} {theirs}");
        lab.pass(Btime(1));
        assert_eq!(lab.speaker.neighbors().count(), 0, "{ours} {theirs}");
    }
    let mut lab = Lab::new();
    lab.speaker.set_interface(lab.now, 1, Some(HelloTimes { interval: secs(5), hold: 0xffff }));
    lab.hello_with(1, |h| h.hold = 0xffff).unwrap();
    lab.pass(secs(100_000));
    assert_eq!(lab.speaker.neighbors().count(), 1);
}

/// Who may become a neighbor (RFC 5036 3.5.2.1 and 5.1).
#[test]
fn accepted_hellos() {
    let mut lab = Lab::new();
    assert!(lab.hello_with(1, |_| {}).is_err(), "the interface is not configured");
    lab.speaker.set_interface(lab.now, 1, Some(HelloTimes::LINK));
    let arrival = Arrival { iface: 1, from: gateway(1), is_multicast: true };
    let good = Hello { hold: 0, transport: None, sequence: None, ..hello(1) };
    let mut hear = |sender: LdpId, h: &Hello, arrival: Arrival| {
        lab.speaker.receive_hello(lab.now, &arrival, &datagram(sender, &Body::Hello(h.clone())))
    };
    let sender = LdpId::platform(id(1));
    let unicast = Arrival { is_multicast: false, ..arrival };
    assert!(hear(sender, &good, unicast).is_err(), "a link Hello from elsewhere");
    assert!(hear(sender, &Hello { targeted: true, ..good.clone() }, arrival).is_err());
    assert!(hear(sender, &Hello { targeted: true, request: true, ..good.clone() }, unicast).is_err());
    assert!(hear(LdpId { space: 1, ..sender }, &good, arrival).is_err());
    assert!(hear(LdpId::platform(0), &good, arrival).is_err());
    assert!(hear(LdpId::platform(id(OURS)), &good, arrival).is_err(), "our own ID");
    for bad in ["0.0.0.0", "127.0.0.1", "224.0.0.2", "192.0.2.5"] {
        let h = Hello { transport: Some(ip(bad).to_ip4()), ..good.clone() };
        assert!(hear(sender, &h, arrival).is_err(), "{bad}");
    }
    assert_eq!(hear(sender, &good, arrival), Ok(()));
    for data in ["", "0001", "0001 0012 c0000201 0000 0100 0008 00000001 0400 0000"] {
        let data = parse_hex(data).unwrap();
        assert!(lab.speaker.receive_hello(lab.now, &arrival, &data).is_err());
    }
    // Without the parameter, the source of the packet counts.
    assert_eq!(view(&lab, 1).transport, gateway(1));
}

/// Everybody on a link can invent routers. Others elsewhere have their places nevertheless.
#[test]
fn invented_routers() {
    let mut lab = Lab::with(Options { accept_targeted: vec![net("10.0.0.0/8")], ..Lab::options() });
    (1..=20).for_each(|i| lab.speaker.set_interface(lab.now, i, Some(HelloTimes::LINK)));
    // On an interface, or to our address
    let mut hear = |iface: Option<u32>, k: u32| {
        let router = 0x0a00_0001 + k;
        let from = Ip4(router).into();
        let hello = Hello { targeted: iface.is_none(), transport: None, ..hello(1) };
        let arrival = Arrival { iface: iface.unwrap_or(1), from, is_multicast: iface.is_some() };
        let data = datagram(LdpId::platform(router), &Body::Hello(hello));
        lab.speaker.receive_hello(lab.now, &arrival, &data).is_ok()
    };
    let mut accepted = |iface| (0..5000).filter(|k| hear(iface, *k)).count();
    assert_eq!((accepted(Some(1)), accepted(Some(1))), (256, 256), "those who are known stay");
    assert_eq!((accepted(None), accepted(Some(2))), (1024, 256));
    assert_eq!((3..=20).map(|i| accepted(Some(i))).sum::<usize>(), 4096 - 2 * 256 - 1024);
}

/// Only routers from the list get answers, as long as they ask (RFC 5036 3.5.2).
#[test]
fn answers_to_targeted_hellos() {
    let accept =
        |all: &[&str]| Options { accept_targeted: all.iter().map(|n| net(n)).collect(), ..Lab::options() };
    let mut lab = Lab::with(accept(&["192.0.2.1/32"]));
    let targeted = |request: bool| {
        move |h: &mut Hello| {
            h.targeted = true;
            h.request = request;
        }
    };
    assert!(lab.hello_with(2, targeted(true)).is_err());
    assert!(lab.hello_with(1, targeted(false)).is_ok());
    lab.pass(secs(20));
    assert!(lab.hellos.is_empty(), "nobody has asked");
    lab.hello_with(1, targeted(true)).unwrap();
    lab.pass(secs(1));
    let (place, h) = lab.hellos.pop().unwrap();
    assert_eq!((place, h.targeted, h.request), (Place::Target(transport(1)), true, false));
    lab.hello_with(1, targeted(false)).unwrap();
    lab.hellos.clear();
    lab.pass(secs(44));
    assert!(lab.hellos.is_empty(), "it does not ask any more");
    // It is gone without a word.
    lab.hello_with(1, targeted(true)).unwrap();
    lab.pass(secs(45));
    lab.hellos.clear();
    lab.pass(secs(100));
    assert!(lab.hellos.is_empty() && lab.speaker.next_time() == Btime::INFINITY);
    // Somebody who is taken from the list is forgotten.
    lab.hello_with(1, targeted(true)).unwrap();
    assert_eq!(lab.speaker.neighbors().count(), 1);
    assert!(lab.speaker.reconfigure(lab.now, accept(&[])));
    lab.settle();
    assert_eq!(lab.speaker.neighbors().count(), 0);
}

/// The higher transport address connects (RFC 5036 2.5.2).
#[test]
fn roles() {
    for (theirs, is_active) in
        [("192.0.2.4", true), ("192.0.2.6", false), ("10.255.255.255", true), ("193.0.0.0", false)]
    {
        let mut lab = Lab::new();
        lab.speaker.set_interface(lab.now, 1, Some(HelloTimes::LINK));
        lab.hello_with(1, |h| h.transport = Some(ip(theirs).to_ip4())).unwrap();
        lab.pass(secs(3));
        assert_eq!(!lab.connects.is_empty(), is_active, "{theirs}");
        assert_eq!(view(&lab, 1).is_active, is_active);
        assert_eq!(lab.outside.neighbors[&id(1)], ip(theirs));
        if is_active {
            assert_eq!(lab.connects[0].1, ip(theirs));
        }
    }
}

/// The table of RFC 5036 2.5.4: every message in every state. `None` as the new state is the end of the
/// session.
#[test]
fn state_machine() {
    let lab = Lab::new();
    let init = Body::Init(lab.init());
    let label = Body::Label(mapping("192.0.2.9/32", 77));
    use State::*;
    // Neighbor 1 is passive, so our states begin with OPENSENT, neighbor 9 is active.
    let paths = [
        (1, OpenSent, vec![]),
        (1, OpenRec, vec![init.clone()]),
        (1, Operational, vec![init.clone(), Body::KeepAlive]),
        (9, Initialized, vec![]),
        (9, OpenRec, vec![init.clone()]),
        (9, Operational, vec![init.clone(), Body::KeepAlive]),
    ];
    let messages = |k| {
        [
            init.clone(),
            Body::KeepAlive,
            addresses(false, &[gateway(k)]),
            label.clone(),
            Body::Capability(vec![]),
            Body::Hello(hello(k)),
            notification(Status::NO_ROUTE),
            notification(Status::SHUTDOWN),
            notification(Status::BAD_MAX_PDU),
        ]
    };
    for (k, state, before) in &paths {
        for (i, m) in messages(*k).into_iter().enumerate() {
            let mut lab = Lab::new();
            lab.hello(*k);
            let conn = match lab.connects.pop() {
                Some((conn, _)) => {
                    lab.speaker.connected(lab.now, conn);
                    lab.settle();
                    conn
                }
                None => lab.speaker.accept(lab.now, transport(*k)).unwrap(),
            };
            lab.send_all(conn, *k, before);
            if *state != Initialized {
                assert_eq!(lab.state(*k), Some(*state));
            }
            lab.sent.clear();
            lab.send(conn, *k, m.clone());
            let new = match (state, i) {
                // Notifications
                (_, 6) => Some(*state),
                (_, 7 | 8) => None,
                (OpenSent | Initialized, 0) => Some(OpenRec),
                (OpenRec, 1) => Some(Operational),
                (Operational, _) => Some(Operational),
                _ => None,
            };
            let is_closed = lab.closed.contains(&conn);
            assert_eq!(is_closed, new.is_none(), "{k} {state:?} {m:?}");
            let new = new.filter(|s| *s != Initialized);
            assert_eq!(lab.state(*k), new, "{k} {state:?} {m:?}");
            let sent = lab.take();
            match (state, i) {
                (OpenSent, 0) => assert_eq!(sent, [Body::KeepAlive]),
                (Initialized, 0) => {
                    assert!(matches!(&sent[..], [Body::Init(_), Body::KeepAlive]), "{sent:?}");
                }
                // The answer to a shutdown is another one, all others are just closed.
                (_, 8) => assert_eq!(sent, []),
                _ if is_closed => assert_eq!(sent, [notification(Status::SHUTDOWN)]),
                _ => {}
            }
        }
    }
}

/// What we propose and what we accept (RFC 5036 3.5.3).
#[test]
fn negotiation() {
    let connect = |change: &dyn Fn(&mut Init), options: Options| {
        let mut lab = Lab::with(options);
        lab.hello(9);
        let conn = lab.speaker.accept(lab.now, transport(9)).unwrap();
        let mut init = lab.init();
        change(&mut init);
        lab.send(conn, 9, Body::Init(init));
        lab
    };
    let status = |change: &dyn Fn(&mut Init)| connect(change, Lab::options()).last_status();
    let mut lab = connect(&|_| {}, Lab::options());
    let expected = Init {
        receiver: LdpId::platform(id(9)),
        restart: Some(Restart { reconnect: 0, recovery: 0 }),
        capabilities: vec![Capability::Dynamic, Capability::TypedWildcard, Capability::UnknownNotification],
        ..lab.init()
    };
    assert_eq!(lab.take(), [Body::Init(expected.clone()), Body::KeepAlive]);

    assert_eq!(status(&|i| i.keepalive = 0), Some(Status::BAD_KEEPALIVE_TIME));
    assert_eq!(status(&|i| i.receiver.router = 1), Some(Status::NO_HELLO));
    assert_eq!(status(&|i| i.receiver.space = 1), Some(Status::NO_HELLO));
    // Labels on demand become unsolicited.
    assert_eq!(status(&|i| i.on_demand = true), None);
    assert_eq!(status(&|i| i.max_pdu = 256), None);

    // Long path vectors need long PDUs.
    let detects = Options { path_limit: Some(100), ..Lab::options() };
    let mut lab = connect(&|i| i.max_pdu = 1000, detects.clone());
    let sent = lab.take();
    let Body::Init(i) = &sent[0] else { panic!("{sent:?}") };
    assert_eq!((i.loop_detection, i.path_limit), (true, 100));
    assert_eq!(connect(&|i| i.max_pdu = 300, detects.clone()).last_status(), Some(Status::BAD_MAX_PDU));
    assert_eq!(connect(&|i| i.max_pdu = 255, detects).last_status(), None);

    // The shorter KeepAlive time, and the shorter PDU after the negotiation only.
    let mut lab = connect(
        &|i| {
            i.keepalive = 30;
            i.max_pdu = 300;
        },
        Lab::options(),
    );
    let conn = lab.sent[0].0;
    lab.send(conn, 9, Body::KeepAlive);
    assert_eq!(view(&lab, 9).keepalive, Some(secs(30)));
    let mut long = datagram(LdpId::platform(id(9)), &Body::KeepAlive);
    long[2..4].copy_from_slice(&301u16.to_be_bytes());
    lab.speaker.receive(lab.now, conn, &long);
    lab.settle();
    assert_eq!(lab.last_status(), Some(Status::BAD_PDU_LENGTH));
}

/// Errors in what an operational neighbor sends: the status which it gets, and whether the session
/// survives (RFC 5036 3.5.1.2).
#[test]
fn errors_during_a_session() {
    let sender = "c0000209 0000";
    let fec = "0100 0008 02 0001 20 c000020a";
    let message = |kind: &str, contents: &str| {
        let contents: String = contents.split_whitespace().collect();
        let len = contents.len() / 2 + 4;
        format!("0001 {:04x} {sender} {kind} {len:04x} 00000007 {contents}", len + 10)
    };
    let cases = [
        ("0001 000e c0000208 0000 0201 0004 00000001".to_string(), Some(Status::BAD_LDP_ID), false),
        (format!("0002 000e {sender} 0201 0004 00000001"), Some(Status::BAD_VERSION), false),
        (format!("0001 000d {sender} 0201 0003 000000"), Some(Status::BAD_PDU_LENGTH), false),
        (format!("0001 1001 {sender}"), Some(Status::BAD_PDU_LENGTH), false),
        (format!("0001 000e {sender} 0201 0005 00000001"), Some(Status::BAD_MESSAGE_LENGTH), false),
        (message("0299", ""), Some(Status::UNKNOWN_MESSAGE), true),
        (message("8299", ""), None, true),
        (message("0201", "3e00 0000"), Some(Status::UNKNOWN_TLV), true),
        (message("0201", "be00 0000"), None, true),
        (message("0201", "be00 0001"), Some(Status::BAD_TLV_LENGTH), false),
        (message("0400", &format!("{fec} 0200 0004 00000001")), Some(Status::MALFORMED_TLV), false),
        (message("0400", fec), Some(Status::MISSING_PARAMETERS), true),
        (message("0400", "0100 0001 80 0200 0004 00000010"), Some(Status::UNKNOWN_FEC), true),
        (message("0400", "0100 0004 02 0009 00 0200 0004 00000010"), Some(Status::UNSUPPORTED_FAMILY), true),
        // IPv6 is understood, but we have no labels for it.
        (message("0400", "0100 0004 02 0002 00 0200 0004 00000010"), Some(Status::UNSUPPORTED_FAMILY), true),
        (message("0401", "0100 0005 05 02 02 0002"), Some(Status::UNSUPPORTED_FAMILY), true),
        (
            message("0300", "0101 0012 0002 20010db8000000000000000000000001"),
            Some(Status::UNSUPPORTED_FAMILY),
            true,
        ),
        (message("0202", "0999 0001 80"), Some(Status::UNSUPPORTED_CAPABILITY), false),
        (message("0202", "8999 0001 80"), None, true),
        (message("0202", "850b 0001 80 850b 0001 80"), Some(Status::MALFORMED_TLV), false),
    ];
    for (text, status, survives) in cases {
        let mut lab = Lab::new();
        let conn = lab.up(9);
        let data = parse_hex(&text.split_whitespace().collect::<String>()).unwrap();
        assert_eq!(lab.speaker.receive(lab.now, conn, &data), data.len(), "{text}");
        lab.settle();
        assert_eq!(lab.last_status(), status, "{text}");
        assert_eq!(lab.state(9).is_some(), survives, "{text}");
        assert_eq!(lab.closed.is_empty(), survives, "{text}");
        if let (Some(Body::Notification(n)), true) = (lab.take().pop(), survives) {
            // Advice says which message it is about, and returns what was not understood (RFC 5561 8).
            assert_eq!((n.event.message, format!("{:04x}", n.event.kind)), (7, text[24..28].to_string()));
            let expected = (n.event.status == Status::UNKNOWN_TLV).then(|| vec![0x3e, 0, 0, 0]);
            assert_eq!(n.tlvs, expected);
        }
    }
}

/// Errors before the session is operational end it always (RFC 5036 2.5.3, RFC 5561 6).
#[test]
fn errors_during_the_initialization() {
    let cases = [
        ("0299 0004 00000001", Status::SHUTDOWN),
        ("8299 0004 00000001", Status::SHUTDOWN),
        ("0200 0004 00000001", Status::MISSING_PARAMETERS),
        (
            "0200 001b 00000001 0500 000e 0001 00b4 0000 1000 c0000205 0000 0999 0001 80",
            Status::UNSUPPORTED_CAPABILITY,
        ),
        ("0200 0016 00000001 0500 000e 0002 00b4 0000 1000 c0000205 0000", Status::BAD_VERSION),
    ];
    for (message, expected) in cases {
        for k in [1, 9] {
            let mut lab = Lab::new();
            lab.hello(k);
            let conn = match lab.connects.pop() {
                Some((conn, _)) => {
                    lab.speaker.connected(lab.now, conn);
                    conn
                }
                None => lab.speaker.accept(lab.now, transport(k)).unwrap(),
            };
            let message = message.split_whitespace().collect::<String>();
            let text = format!("0001{:04x}{:08x}0000{message}", message.len() / 2 + 6, id(k));
            lab.speaker.receive(lab.now, conn, &parse_hex(&text).unwrap());
            lab.settle();
            assert_eq!(lab.last_status(), Some(expected), "{message}");
            assert_eq!(lab.closed, [conn]);
        }
    }
}

/// What every status of a neighbor does to an operational session, and when we try again.
#[test]
fn received_statuses() {
    for status in Status::ALL {
        let mut lab = Lab::new();
        let conn = lab.up(1);
        lab.send(conn, 1, notification(*status));
        assert_eq!(lab.state(1).is_none(), status.is_fatal(), "{status}");
        if !status.is_fatal() {
            continue;
        }
        let answer = if *status == Status::SHUTDOWN { vec![notification(Status::SHUTDOWN)] } else { vec![] };
        assert_eq!(lab.take(), answer, "{status}");
        // A neighbor which stops is no problem, but an error would come again.
        let is_end = [Status::SHUTDOWN, Status::HOLD_EXPIRED, Status::KEEPALIVE_EXPIRED].contains(status);
        let delay = view(&lab, 1).connect_at.map(|t| t - lab.now);
        assert_eq!(delay, Some(secs(if is_end { 1 } else { 15 })), "{status}");
        let last = lab.outside.reports.last().unwrap();
        let cause = Cause::Received(*status);
        assert_eq!(*last, Report::Down { router: id(1), cause, was_up: true, delay });
        assert_eq!(view(&lab, 1).last_end, Some(cause));
        assert!(last.to_string().starts_with("Session with 192.0.2.1 is down: neighbor says: "), "{last}");
    }
    // Codes which are newer than this program
    let mut lab = Lab::new();
    let conn = lab.up(1);
    lab.send(conn, 1, notification(Status(0x123)));
    assert_eq!(lab.state(1), Some(State::Operational));
    lab.send(conn, 1, notification(Status(1 << 31 | 0x123)));
    assert_eq!(lab.state(1), None);
}

/// Attempts after refusals: 15, 30, 60, and then every 120 seconds (RFC 5036 2.5.3).
#[test]
fn backoff() {
    let mut lab = Lab::new();
    lab.hello(1);
    let refuse = |lab: &mut Lab| {
        let (conn, _) = lab.connects.pop().unwrap();
        lab.speaker.connected(lab.now, conn);
        lab.settle();
        lab.send(conn, 1, notification(Status::BAD_MAX_PDU));
    };
    let wait = |lab: &mut Lab| {
        let start = lab.now;
        while lab.connects.is_empty() {
            lab.pass_with_hellos(1, &[1]);
        }
        (lab.now - start).to_s()
    };
    refuse(&mut lab);
    for expected in [15, 30, 60, 120, 120] {
        assert_eq!(wait(&mut lab), expected);
        refuse(&mut lab);
    }
    // The neighbor has a new configuration. It could say so all the time, which costs four attempts in a second.
    let soon = Btime::millis(250);
    for i in 2..30 {
        lab.hello_with(1, |h| h.sequence = Some(i)).unwrap();
        assert_eq!((lab.connects.len(), view(&lab, 1).connect_at), (0, Some(lab.now + soon)));
        lab.pass(soon);
        refuse(&mut lab);
    }
    lab.hello_with(1, |h| h.sequence = Some(29)).unwrap();
    assert_eq!(view(&lab, 1).connect_at, Some(lab.now + secs(15)));
    // So have we.
    assert!(lab.speaker.reconfigure(lab.now, Lab::options()));
    lab.settle();
    assert_eq!(lab.connects.len(), 1);
    // A session begins the sequence again.
    refuse(&mut lab);
    refuse_after(&mut lab, 15);
    let conn = lab.up_again(1);
    lab.send(conn, 1, notification(Status::MALFORMED_TLV));
    assert_eq!(view(&lab, 1).connect_at, Some(lab.now + secs(15)));
    refuse_after(&mut lab, 15);
    refuse(&mut lab);
    assert_eq!(view(&lab, 1).connect_at, Some(lab.now + secs(30)));
}
/// A new way to the neighbor is no reason to try earlier, another password for it is one.
#[test]
fn backoff_with_new_adjacency() {
    let mut lab = Lab::new();
    lab.hello(1);
    let refuse = |lab: &mut Lab| {
        let (conn, _) = lab.connects.pop().unwrap();
        lab.speaker.connected(lab.now, conn);
        lab.send(conn, 1, notification(Status::BAD_MAX_PDU));
        assert_eq!(view(lab, 1).last_end, Some(Cause::Received(Status::BAD_MAX_PDU)));
    };
    refuse(&mut lab);
    lab.speaker.set_target(lab.now, transport(1), Some(HelloTimes::TARGETED));
    lab.hello_with(1, |h| h.targeted = true).unwrap();
    lab.pass_with_hellos(14, &[1]);
    assert!(lab.connects.is_empty());
    lab.speaker.restart_session(lab.now, id(1));
    lab.settle();
    refuse(&mut lab);
    assert_eq!(view(&lab, 1).connect_at, Some(lab.now + secs(15)));
    // The same while the connection is being opened: it had the old password.
    refuse_after(&mut lab, 15);
    let (old, _) = lab.connects[0];
    lab.speaker.restart_session(lab.now, id(1));
    lab.settle();
    assert_ne!(lab.connects[0].0, old);
    assert_eq!((lab.connects.len(), view(&lab, 1).last_end), (1, Some(Cause::Stopped)));
}
fn refuse_after(lab: &mut Lab, seconds: i64) {
    lab.pass_with_hellos(seconds, &[1]);
    assert_eq!(lab.connects.len(), 1);
}
impl Lab {
    /// The connection which is asked for becomes a session.
    fn up_again(&mut self, k: u32) -> ConnId {
        let (conn, _) = self.connects.pop().unwrap();
        self.speaker.connected(self.now, conn);
        self.send_all(conn, k, &[Body::Init(self.init()), Body::KeepAlive]);
        assert_eq!(self.state(k), Some(State::Operational));
        conn
    }
}

/// A connection which cannot be opened is tried every second. This is no reason for Hellos, as all routers of a link hear
/// them, but the connection is one when it is there in the end.
#[test]
fn connection_fails() {
    let mut lab = Lab::new();
    lab.hello(1);
    lab.pass(Btime(0));
    lab.hellos.clear();
    for _ in 0..4 {
        let (conn, _) = lab.connects.pop().unwrap();
        lab.speaker.closed(lab.now, conn);
        lab.settle();
        assert_eq!(lab.state(1), None);
        lab.pass_with_hellos(1, &[1]);
        assert_eq!((lab.connects.len(), lab.hellos.len()), (1, 0));
    }
    let (conn, _) = lab.connects.pop().unwrap();
    lab.speaker.connected(lab.now, conn);
    lab.pass(Btime(0));
    assert_eq!(lab.hellos.len(), 1);
    // There is no answer at all: one attempt follows another, and they become longer up to 2 s.
    let mut lab = Lab::new();
    lab.hello(1);
    let began = lab.now;
    let mut ends = vec![];
    while lab.now < began + Btime::millis(9750) {
        lab.pass(Btime::millis(50));
        if !std::mem::take(&mut lab.closed).is_empty() {
            assert_eq!((lab.connects.len(), view(&lab, 1).last_end), (1, Some(Cause::NoAnswer)));
            ends.push((lab.now - began).to_ms());
        }
    }
    assert_eq!(ends, [250, 750, 1750, 3750, 5750, 7750, 9750]);
    // Only the last two are worth a message.
    let is_silence = |r: &&Report| matches!(r, Report::Down { cause: Cause::NoAnswer, .. });
    assert_eq!(lab.outside.reports.iter().filter(is_silence).count(), 2);
    // It closes the connection without a word. Soon after the last session, it may still have that one, later this is
    // like a refusal.
    let since = view(&lab, 1).since;
    let close = |lab: &mut Lab, pause| {
        let (conn, _) = lab.connects.pop().unwrap();
        lab.speaker.connected(lab.now, conn);
        lab.speaker.closed(lab.now, conn);
        assert_eq!(view(lab, 1).connect_at, Some(lab.now + pause));
    };
    lab.pass_with_hellos(29 - (lab.now - since).to_s(), &[1]);
    lab.pass(since + secs(29) - lab.now);
    close(&mut lab, secs(2));
    lab.pass(secs(2));
    close(&mut lab, secs(15));
    // The first pauses are shorter, as after a restart.
    let mut lab = Lab::new();
    let conn = lab.up(1);
    lab.pass(secs(1));
    lab.send(conn, 1, notification(Status::SHUTDOWN));
    lab.pass(secs(1));
    for pause in [250, 500, 1000, 2000, 2000] {
        close(&mut lab, Btime::millis(pause));
        lab.pass(Btime::millis(pause));
    }
}

/// Many routers on a link hear each other, but have no routes to each other yet, or their connections are blocked. Every Hello
/// goes to all of them, so it must not cause others.
#[test]
fn many_routers_without_connections() {
    const COUNT: u32 = 20;
    for has_route in [false, true] {
        let begin = secs(1000);
        let (mut now, mut hellos) = (begin, 0);
        let mut on_link: Vec<(Btime, u32, Vec<u8>)> = vec![];
        let mut all: Vec<Speaker> =
            (0..COUNT).map(|k| Speaker::new(now, Options::new(id(k), transport(k)))).collect();
        for (k, s) in all.iter_mut().enumerate() {
            s.set_interface(now + Btime::millis(k as i64 * 1237 % 5000), 1, Some(HelloTimes::LINK));
        }
        while now < begin + secs(60) {
            let (due, rest) = on_link.into_iter().partition(|(t, ..)| *t <= now);
            on_link = rest;
            for (k, s) in (0..).zip(&mut all) {
                for (_, from, data) in due.iter().filter(|(_, from, _)| *from != k) {
                    let from = Ip4(0x0a00_0001 + from).into();
                    s.receive_hello(now, &Arrival { iface: 1, from, is_multicast: true }, data).unwrap();
                }
                s.timeout(now);
                while let Some(action) = s.next_action(now, &mut || None) {
                    match action {
                        Action::SendHello { data, .. } => {
                            hellos += u32::from(now >= begin + secs(10));
                            // Not all at the same time
                            let delay = Btime::millis(i64::from((k * 7 + hellos * 3) % 20));
                            on_link.push((now + delay, k, data));
                        }
                        Action::Connect { conn, .. } if !has_route => s.closed(now, conn),
                        _ => {}
                    }
                }
            }
            now += Btime::millis(1);
        }
        // The usual ones are 200, and each router with a higher neighbor waits for a connection and asks for it.
        assert!((200..1500).contains(&hellos), "{hellos} Hellos, route: {has_route}");
    }
}

/// A neighbor comes back after the end of a session. The active side connects with its first Hello, and the passive one
/// sends a Hello, as the other one may not know it yet. Another number of the configuration is news again.
#[test]
fn neighbor_returns() {
    for k in [1, 9] {
        let mut lab = Lab::new();
        let conn = lab.up(k);
        lab.pass(secs(1));
        lab.send(conn, k, notification(Status::SHUTDOWN));
        for (number, is_news) in [(1, true), (1, false), (2, true)] {
            let before = lab.connects.clone();
            lab.hellos.clear();
            lab.hello_with(k, |h| h.sequence = Some(number)).unwrap();
            lab.pass(Btime(0));
            assert_eq!(lab.hellos.len(), usize::from(is_news), "{k} {number}");
            assert_eq!(lab.connects.len(), usize::from(k == 1));
            assert_eq!(lab.connects != before, is_news && k == 1, "{k} {number}");
            lab.pass(Btime::millis(260));
        }
        lab.hellos.clear();
        // It cannot cause more than four attempts in a second, whatever it sends.
        for i in 3..100 {
            for (conn, _) in std::mem::take(&mut lab.connects) {
                lab.speaker.closed(lab.now, conn);
            }
            lab.hello_with(k, |h| h.sequence = Some(i)).unwrap();
            lab.pass(Btime::millis(10));
            assert!(
                lab.hellos.len() <= 1 + i as usize / 25,
                "{k}: {} Hellos after {i}0 ms",
                lab.hellos.len()
            );
        }
    }
}

/// The neighbor accepts one of several attempts: it has started just now, and refuses us without a Hello. It may not
/// hear the first ones.
#[test]
fn hello_with_a_connection() {
    let mut lab = Lab::new();
    lab.hello(1);
    lab.pass(Btime::millis(300));
    lab.hellos.clear();
    let (conn, _) = lab.connects.pop().unwrap();
    lab.speaker.connected(lab.now, conn);
    for expected in 1..4 {
        lab.pass(Btime(0));
        assert_eq!(lab.hellos.len(), expected);
        lab.pass(Btime::millis(999));
        assert_eq!(lab.hellos.len(), expected);
        lab.pass(Btime::millis(1));
    }
    lab.hellos.clear();
    lab.send(conn, 1, Body::Init(lab.init()));
    lab.pass(secs(4));
    assert_eq!(lab.hellos.len(), 0);
}

/// The first Hello after a restart often comes before the last words of the old session. That is no reason to wait.
#[test]
fn neighbor_returns_first() {
    for (k, is_new) in [(1, true), (1, false), (9, true), (9, false)] {
        let mut lab = Lab::new();
        let conn = lab.up(k);
        lab.pass(secs(1));
        lab.hellos.clear();
        lab.sent.clear();
        lab.hello_with(k, |h| h.sequence = Some(if is_new { 2 } else { 1 })).unwrap();
        lab.settle();
        // It has to answer to something, in case that its last words were lost.
        let probes = lab.take().into_iter().filter(|b| *b == Body::KeepAlive).count();
        assert_eq!(probes, usize::from(is_new));
        lab.send(conn, k, notification(Status::SHUTDOWN));
        lab.pass(Btime(0));
        let expected = (usize::from(is_new), usize::from(is_new && k == 1));
        assert_eq!((lab.hellos.len(), lab.connects.len()), expected, "{k} {is_new}");
    }
}

/// An interface loses its carrier or its address for a moment. The session goes on, unless it takes longer. Without a
/// carrier, the active side ends it, as its neighbor may have done that, too.
#[test]
fn interface_down() {
    for (k, has_carrier, seconds, survives) in [
        (1, true, 14, true),
        (1, true, 15, false),
        (1, false, 0, false),
        (9, true, 14, true),
        (9, false, 14, true),
    ] {
        let mut lab = Lab::new();
        let conn = lab.up(k);
        lab.send(conn, k, addresses(false, &[gateway(k)]));
        lab.send_label(conn, k, mapping("192.0.2.77/32", 77));
        lab.route("192.0.2.77/32", Some(via(&[k])));
        assert_eq!(lab.paths(), 1);
        lab.speaker.interface_down(lab.now, k, has_carrier);
        lab.settle();
        // Nothing is sent there, neither Hellos nor packets with labels.
        assert_eq!(lab.paths(), 0);
        assert!(lab.speaker.neighbors().all(|n| n.links.is_empty()));
        lab.hellos.clear();
        lab.pass(secs(seconds));
        assert_eq!((lab.hellos.len(), lab.state(k).is_some()), (0, survives), "{k} {has_carrier} {seconds}");
        lab.speaker.set_interface(lab.now, k, Some(HelloTimes::LINK));
        lab.pass(Btime(0));
        lab.settle();
        assert_eq!((lab.hellos.len(), lab.paths()), (1, usize::from(survives)));
    }
    // Another link of the neighbor does not bring the one back which is down.
    let mut lab = Lab::new();
    lab.up(9);
    lab.speaker.interface_down(lab.now, 9, false);
    lab.speaker.set_interface(lab.now, 7, Some(HelloTimes::LINK));
    lab.hear(9, hello(9), at(7, "10.0.7.2")).unwrap();
    assert_eq!(view(&lab, 9).links, [7]);
    // Also when Hellos count for ever
    let mut lab = Lab::new();
    lab.speaker.set_interface(lab.now, 1, Some(HelloTimes { interval: secs(5), hold: 0xffff }));
    lab.up_with(1, lab.init());
    lab.hello_with(1, |h| h.hold = 0xffff).unwrap();
    lab.speaker.interface_down(lab.now, 1, true);
    lab.pass(secs(15));
    assert_eq!(lab.speaker.neighbors().count(), 0);
}

/// One of two routers learns the way to the other one later than the other. The session comes up then, and not
/// with the next attempt.
#[test]
fn new_way() {
    let ms = Btime::millis;
    let mut lab = Lab::new();
    lab.hello(1);
    lab.pass(ms(4000));
    let attempt = |lab: &Lab| lab.connects.iter().map(|(c, _)| *c).collect::<Vec<_>>();
    let changed = |lab: &mut Lab, k: u32| {
        lab.hellos.clear();
        lab.speaker.way_changed(lab.now, id(k));
        lab.pass(Btime(0));
    };
    // Our own way
    let before = attempt(&lab);
    changed(&mut lab, 1);
    assert!(attempt(&lab).len() == 1 && attempt(&lab) != before);
    assert_eq!(lab.hellos.len(), 1);
    // That of the neighbor, which sends a Hello then. It is just one, also when more of them come.
    let before = attempt(&lab);
    lab.hello(1);
    assert_eq!(attempt(&lab), before);
    lab.pass(ms(250));
    let before = attempt(&lab);
    lab.pass(ms(250));
    lab.hello(1);
    let hurried = attempt(&lab);
    assert_ne!(hurried, before);
    lab.pass(ms(300));
    lab.hello(1);
    assert_eq!(attempt(&lab), hurried);
    // The passive side sends the Hello, with a new number, as it would be one of many otherwise.
    lab.hello(9);
    lab.pass(ms(100));
    let number = |lab: &Lab| lab.hellos.last().unwrap().1.sequence;
    let before = number(&lab);
    changed(&mut lab, 9);
    assert_eq!((lab.hellos.len(), attempt(&lab)), (1, hurried));
    assert!(number(&lab) > before);
    // The same after a refusal, whose delay is only for the side which connects.
    let refused = lab.speaker.accept(lab.now, transport(9)).unwrap();
    lab.send_all(refused, 9, &[Body::Init(lab.init()), notification(Status::BAD_MAX_PDU)]);
    lab.pass(ms(100));
    changed(&mut lab, 9);
    assert_eq!(lab.hellos.len(), 1);
    // Such a Hello comes just after the beginning of an attempt, which could last for 2 s.
    lab.pass(ms(4000));
    let old = attempt(&lab);
    while attempt(&lab) == old {
        lab.pass(ms(50));
    }
    let early = attempt(&lab);
    lab.hello_with(1, |h| h.sequence = Some(2)).unwrap();
    lab.pass(ms(100));
    assert_eq!(attempt(&lab), early);
    lab.pass(ms(150));
    assert_ne!(attempt(&lab), early);
    // Our Initialization or the answer was lost, and TCP would repeat it much later. The same with a session which is
    // up here, but not on the other side, as nothing has come since then.
    let connected = |lab: &mut Lab, bodies: &[Body]| {
        let (conn, _) = lab.connects.pop().unwrap();
        lab.speaker.connected(lab.now, conn);
        lab.send_all(conn, 1, bodies);
        conn
    };
    let old = connected(&mut lab, &[]);
    assert_eq!(lab.state(1), Some(State::OpenSent));
    changed(&mut lab, 1);
    assert!(lab.closed.contains(&old) && lab.connects.len() == 1);
    let up = [Body::Init(lab.init()), Body::KeepAlive];
    let old = connected(&mut lab, &up);
    assert_eq!(lab.state(1), Some(State::Operational));
    changed(&mut lab, 1);
    assert!(lab.closed.contains(&old) && lab.connects.len() == 1);
    let is_it = |r: &&Report| matches!(r, Report::Down { cause: Cause::NoAnswer, was_up: true, .. });
    assert_eq!(lab.outside.reports.iter().filter(is_it).count(), 1);
    // A session which works stays, and so does the delay after a refusal.
    let conn = connected(&mut lab, &up);
    lab.send(conn, 1, addresses(false, &[gateway(1)]));
    changed(&mut lab, 1);
    assert_eq!(lab.state(1), Some(State::Operational));
    lab.speaker.closed(lab.now, conn);
    lab.pass(secs(1));
    let conn = connected(&mut lab, &[]);
    lab.send(conn, 1, notification(Status::BAD_MAX_PDU));
    changed(&mut lab, 1);
    assert_eq!(view(&lab, 1).connect_at, Some(lab.now + secs(15)));
}

/// The KeepAlive time: we send at a third of it, any PDU of the neighbor counts, and silence is the end
/// (RFC 5036 2.5.6 and 3.5.4.1).
#[test]
fn keepalives() {
    let mut lab = Lab::new();
    lab.hello(9);
    lab.pass(secs(1));
    let conn = lab.up_with(9, Init { keepalive: 30, ..lab.init() });
    let start = lab.now;
    lab.sent.clear();
    let count = |lab: &mut Lab| lab.take().iter().filter(|b| **b == Body::KeepAlive).count();
    lab.pass_with_hellos(29, &[9]);
    assert_eq!((count(&mut lab), view(&lab, 9).since), (2, start));
    lab.send(conn, 9, addresses(false, &[]));
    lab.pass_with_hellos(29, &[9]);
    assert_eq!(count(&mut lab), 3);
    lab.pass_with_hellos(1, &[9]);
    assert_eq!(lab.last_status(), Some(Status::KEEPALIVE_EXPIRED));
    assert_eq!((lab.state(9), view(&lab, 9).since), (None, lab.now));
    // When something else was sent, the next one is needed 10 seconds later.
    let mut lab = Lab::new();
    lab.up_with(9, Init { keepalive: 30, ..lab.init() });
    lab.pass_with_hellos(8, &[9]);
    lab.route("192.0.2.10/32", Some(Route::Local));
    lab.sent.clear();
    lab.pass_with_hellos(9, &[9]);
    assert_eq!(count(&mut lab), 0);
    lab.pass_with_hellos(1, &[9]);
    assert_eq!(count(&mut lab), 1);

    // A neighbor which does not answer during the initialization
    for k in [1, 9] {
        let mut lab = Lab::new();
        lab.hello(k);
        let conn = match lab.connects.pop() {
            Some((conn, _)) => {
                lab.speaker.connected(lab.now, conn);
                conn
            }
            None => {
                let conn = lab.speaker.accept(lab.now, transport(k)).unwrap();
                lab.send(conn, k, Body::Init(lab.init()));
                conn
            }
        };
        lab.pass_with_hellos(14, &[k]);
        assert!(lab.closed.is_empty());
        lab.pass_with_hellos(1, &[k]);
        assert_eq!((lab.closed.clone(), lab.last_status()), (vec![conn], Some(Status::KEEPALIVE_EXPIRED)));
    }
}

/// A socket without space does not collect KeepAlives.
#[test]
fn keepalives_do_not_pile_up() {
    let mut lab = Lab::new();
    let conn = lab.up_with(9, Init { keepalive: 30, ..lab.init() });
    lab.sent.clear();
    lab.blocked.push(conn);
    for _ in 0..10 {
        lab.send(conn, 9, Body::KeepAlive);
        lab.pass_with_hellos(20, &[9]);
    }
    lab.unblock(conn);
    assert_eq!(lab.take(), [Body::KeepAlive]);
}

/// What was not sent before the end of the session is not sent any more, only the reason.
#[test]
fn last_words() {
    for status in [None, Some(Status::SHUTDOWN), Some(Status::BAD_MAX_PDU)] {
        let mut lab = Lab::new();
        let conn = lab.up(9);
        lab.blocked.push(conn);
        lab.send_label(conn, 9, message(LabelKind::Withdraw, "192.0.2.77/32", Some(55)));
        let expected = match status {
            None => {
                lab.speaker.receive(lab.now, conn, &[0, 9]);
                vec![notification(Status::BAD_VERSION)]
            }
            Some(status) => {
                lab.send(conn, 9, notification(status));
                [notification(Status::SHUTDOWN)].into_iter().filter(|_| status == Status::SHUTDOWN).collect()
            }
        };
        lab.settle();
        assert_eq!((lab.take(), lab.closed.clone()), (expected, vec![conn]));
    }
}

/// PDUs for a neighbor are not longer than it wants, and TLVs which are too long are not returned.
#[test]
fn short_pdus() {
    let mut lab = Lab::new();
    let conn = lab.up_with(9, Init { max_pdu: 256, ..lab.init() });
    (0..50).for_each(|i| lab.speaker.set_route(&NetAddr::ip4(Ip4(0x0b00_0000 + i), 32), Some(&Route::Local)));
    lab.blocked.push(conn);
    lab.settle();
    let data = lab.speaker.transmit(lab.now, conn);
    let mut rest = &data[..];
    while let Some((_, len)) = first_pdu(rest, 256).unwrap() {
        rest = &rest[len..];
    }
    assert!(data.len() > 50 * 28 && rest.is_empty());
    lab.unblock(conn);
    for (len, is_returned) in [(196, true), (197, false)] {
        lab.sent.clear();
        let mut data = datagram(LdpId::platform(id(9)), &Body::KeepAlive);
        data.extend([0x3e, 0, 0, len]);
        data.extend(vec![0; len.into()]);
        data[3] += len + 4;
        data[13] += len + 4;
        lab.speaker.receive(lab.now, conn, &data);
        lab.settle();
        let Some(Body::Notification(n)) = lab.take().pop() else { panic!("no answer") };
        assert_eq!((n.event.status, n.tlvs.is_some()), (Status::UNKNOWN_TLV, is_returned));
    }
}

/// A session needs one adjacency of several (RFC 5036 2.5.5).
#[test]
fn several_adjacencies() {
    let mut lab = Lab::new();
    let conn = lab.up(1);
    lab.speaker.set_interface(lab.now, 7, Some(HelloTimes::LINK));
    lab.pass(secs(10));
    lab.hear(1, hello(1), at(7, "10.0.7.2")).unwrap();
    assert_eq!(view(&lab, 1).links, [1, 7]);
    let all: Vec<_> =
        lab.speaker.adjacencies().map(|(place, r, a)| (place, r, a.expires - lab.now)).collect();
    assert_eq!(all, [(Place::Link(1), id(1), secs(5)), (Place::Link(7), id(1), secs(15))]);
    lab.pass(secs(14));
    assert_eq!(view(&lab, 1).links, [7]);
    assert!(lab.closed.is_empty());
    lab.pass(secs(1));
    assert_eq!((lab.last_status(), lab.closed.clone()), (Some(Status::HOLD_EXPIRED), vec![conn]));
    assert_eq!(lab.speaker.neighbors().count(), 0);
    assert!(lab.outside.neighbors.is_empty());

    // An interface which is not configured any more
    let mut lab = Lab::new();
    lab.up(1);
    lab.speaker.set_interface(lab.now, 1, None);
    lab.settle();
    assert_eq!(lab.last_status(), Some(Status::SHUTDOWN));
    assert_eq!(lab.speaker.neighbors().count(), 0);
    let why = |r: &Report| matches!(r, Report::Down { cause: Cause::NoLink, was_up: true, .. });
    assert!(lab.outside.reports.iter().any(why), "{:?}", lab.outside.reports);
    // There is nobody to say it to when the connection is not open yet.
    let mut lab = Lab::new();
    lab.hello(1);
    let (conn, _) = lab.connects.pop().unwrap();
    lab.speaker.set_interface(lab.now, 1, None);
    lab.settle();
    assert_eq!((lab.sent.len(), lab.closed.clone()), (0, vec![conn]));
}

/// BFD finds that a neighbor is dead before its hold time is over.
#[test]
fn adjacency_fails() {
    let mut lab = Lab::new();
    let conn = lab.up(1);
    let place = Place::Link(1);
    assert_eq!(lab.outside.adjacencies, [((place, id(1)), gateway(1))].into());
    lab.speaker.adjacency_failed(lab.now, Place::Link(2), id(1));
    lab.speaker.adjacency_failed(lab.now, place, id(2));
    lab.settle();
    assert_eq!(lab.state(1), Some(State::Operational));
    lab.speaker.adjacency_failed(lab.now, place, id(1));
    lab.settle();
    assert_eq!((lab.last_status(), lab.closed.clone()), (Some(Status::HOLD_EXPIRED), vec![conn]));
    assert!(lab.outside.adjacencies.is_empty() && lab.outside.neighbors.is_empty());
    // The router has another address on the link now.
    lab.hello(1);
    lab.route("192.0.2.77/32", Some(via(&[1])));
    assert_eq!(lab.entry("192.0.2.77/32"), None);
    lab.pass(secs(14));
    lab.hear(1, hello(1), at(1, "10.0.1.3")).unwrap();
    lab.pass(secs(1));
    assert_eq!(lab.outside.adjacencies, [((place, id(1)), ip("10.0.1.3"))].into());
    assert!(lab.entry("192.0.2.77/32").is_some(), "nobody at the old address speaks LDP");
}

/// Connections of routers whose Hello has not come yet, and of others (RFC 5036 2.5.3, 5.3).
#[test]
fn strangers() {
    let mut lab = Lab::new();
    let init = Body::Init(lab.init());
    // The Hello comes in time.
    let conn = lab.speaker.accept(lab.now, transport(9)).unwrap();
    lab.send(conn, 9, init.clone());
    lab.pass(Btime::millis(4999));
    assert!(lab.sent.is_empty() && lab.closed.is_empty());
    lab.hello(9);
    // Now it has the usual time for its answer.
    lab.pass(secs(14));
    assert_eq!(lab.state(9), Some(State::OpenRec));
    // It does not come.
    let conn = lab.speaker.accept(lab.now, transport(8)).unwrap();
    lab.send(conn, 8, init.clone());
    lab.pass(secs(5));
    assert_eq!((lab.last_status(), lab.closed.pop()), (Some(Status::NO_HELLO), Some(conn)));
    let refusal = Report::Refused { from: transport(8), status: Status::NO_HELLO };
    assert_eq!(lab.outside.reports.last(), Some(&refusal));
    // Another label space of the neighbor, which has said nothing about that
    lab.hello(9);
    let conn = lab.speaker.accept(lab.now, transport(9)).unwrap();
    let mut data = datagram(LdpId { router: id(9), space: 1 }, &init);
    data[14..18].copy_from_slice(&[0, 0, 0, 1]);
    lab.speaker.receive(lab.now, conn, &data);
    lab.pass(secs(5));
    assert_eq!((lab.last_status(), lab.closed.pop()), (Some(Status::NO_HELLO), Some(conn)));
    // Somebody else says that it is the neighbor.
    lab.hello(9);
    let conn = lab.speaker.accept(lab.now, ip("192.0.2.77")).unwrap();
    lab.send(conn, 9, init.clone());
    lab.pass(secs(5));
    assert_eq!((lab.last_status(), lab.closed.pop()), (Some(Status::NO_HELLO), Some(conn)));
    // A router which should wait for our connection
    lab.hello(1);
    let conn = lab.speaker.accept(lab.now, transport(1)).unwrap();
    lab.send(conn, 1, init.clone());
    lab.pass(secs(5));
    assert_eq!((lab.last_status(), lab.closed.pop()), (Some(Status::NO_HELLO), Some(conn)));
    // Nothing after the initialization is allowed.
    let conn = lab.speaker.accept(lab.now, transport(8)).unwrap();
    lab.send_all(conn, 8, &[init.clone(), init]);
    assert_eq!((lab.last_status(), lab.closed.pop()), (Some(Status::SHUTDOWN), Some(conn)));

    // One address has one place, and there are not many of them.
    let mut lab = Lab::new();
    for _ in 0..100 {
        assert!(lab.speaker.accept(lab.now, transport(8)).is_some());
    }
    lab.settle();
    assert_eq!(lab.closed.len(), 99);
    lab.hello(9);
    let accept = |lab: &mut Lab, i: u32| lab.speaker.accept(lab.now, Ip4(0x0a00_0000 + i).into()).is_some();
    assert_eq!((0..1000).filter(|i| accept(&mut lab, *i)).count(), 255);
    assert!(lab.speaker.accept(lab.now, transport(9)).is_some(), "a neighbor is no stranger");
    lab.pass(secs(15));
    assert!(accept(&mut lab, 0));
}

/// A router with another transport address than before, whose connection comes before its Hello
#[test]
fn another_transport_address() {
    let mut lab = Lab::new();
    lab.hello(9);
    let conn = lab.speaker.accept(lab.now, ip("192.0.2.200")).unwrap();
    lab.send(conn, 9, Body::Init(lab.init()));
    assert_eq!(lab.state(9), None);
    lab.hello_with(9, |h| h.transport = Some(Ip4::new(192, 0, 2, 200))).unwrap();
    assert_eq!(lab.state(9), Some(State::OpenRec));
    assert_eq!(lab.outside.neighbors[&id(9)], ip("192.0.2.200"));
    // Now we would be the active side, but not before the session has ended.
    lab.hello_with(9, |h| h.transport = Some(Ip4::new(192, 0, 2, 2))).unwrap();
    assert!(lab.connects.is_empty());
    lab.speaker.closed(lab.now, conn);
    lab.hello_with(9, |h| h.transport = Some(Ip4::new(192, 0, 2, 2))).unwrap();
    assert_eq!(lab.connects.pop().map(|c| c.1), Some(ip("192.0.2.2")));
    // While we try to reach it there, it moves once more.
    lab.hello_with(9, |h| h.transport = Some(Ip4::new(192, 0, 2, 3))).unwrap();
    lab.pass(secs(1));
    assert_eq!(lab.connects.pop().map(|c| c.1), Some(ip("192.0.2.3")));
}

/// The neighbor was started again before we know that the old connection is dead.
#[test]
fn second_connection_replaces_the_first() {
    let mut lab = Lab::new();
    let old = lab.up(9);
    let new = lab.speaker.accept(lab.now, transport(9)).unwrap();
    assert_eq!(lab.state(9), Some(State::Operational), "nobody has said anything there yet");
    lab.send(new, 9, Body::Init(lab.init()));
    assert_eq!(lab.closed, [old]);
    lab.send(new, 9, Body::KeepAlive);
    assert_eq!(lab.state(9), Some(State::Operational));
    // The old one is not interesting any more.
    assert_eq!(lab.speaker.receive(lab.now, old, &[1, 2, 3]), 3);
    lab.speaker.closed(lab.now, old);
    assert_eq!(lab.state(9), Some(State::Operational));
}

/// RFC 6720 2.2: both sides have to want it, and only on links.
#[test]
fn ttl_security() {
    let options = |ttl_security| {
        let neighbor = NeighborOptions { has_password: false, ttl_security };
        Options { neighbors: [(id(9), neighbor)].into(), ..Lab::options() }
    };
    for (ours, theirs) in [(true, true), (true, false), (false, true)] {
        let mut lab = Lab::with(options(ours));
        lab.speaker.set_interface(lab.now, 9, Some(HelloTimes::LINK));
        lab.hello_with(9, |h| h.ttl_security = theirs).unwrap();
        let conn = lab.speaker.accept(lab.now, transport(9)).unwrap();
        lab.send(conn, 9, Body::Init(lab.init()));
        assert_eq!(!lab.protected.is_empty(), ours && theirs);
        // The neighbor must not check our segments when we do not want it.
        lab.pass(secs(1));
        assert_eq!(lab.hellos.last().unwrap().1.ttl_security, ours);
    }
    let mut lab = Lab::with(options(true));
    lab.speaker.set_target(lab.now, transport(1), Some(HelloTimes::TARGETED));
    lab.hello_with(1, |h| (h.targeted, h.ttl_security) = (true, true)).unwrap();
    assert_eq!((lab.connects.len(), lab.protected.len()), (1, 0));
    // On a link the neighbor wants it, although its targeted Hellos do not say so (RFC 6720 3, case c).
    let mut lab = Lab::with(options(true));
    lab.speaker.set_target(lab.now, transport(9), Some(HelloTimes::TARGETED));
    lab.speaker.set_interface(lab.now, 9, Some(HelloTimes::LINK));
    lab.hello_with(9, |h| h.targeted = true).unwrap();
    lab.hello_with(9, |h| h.ttl_security = true).unwrap();
    let conn = lab.speaker.accept(lab.now, transport(9)).unwrap();
    lab.send(conn, 9, Body::Init(lab.init()));
    assert_eq!(lab.protected, [conn]);
}

/// RFC 5036 2.9.2, as an option
#[test]
fn passwords() {
    let neighbor = NeighborOptions { has_password: true, ttl_security: true };
    let options =
        Options { password_required: true, neighbors: [(id(1), neighbor)].into(), ..Lab::options() };
    let mut lab = Lab::with(options.clone());
    lab.speaker.set_interface(lab.now, 1, Some(HelloTimes::LINK));
    lab.speaker.set_interface(lab.now, 2, Some(HelloTimes::LINK));
    assert!(lab.hello_with(1, |_| {}).is_ok());
    assert!(lab.hello_with(2, |_| {}).is_err());
    // The password is taken away.
    assert!(lab.speaker.reconfigure(lab.now, Options { neighbors: [].into(), ..options.clone() }));
    lab.settle();
    assert_eq!(lab.speaker.neighbors().count(), 0);
    // That of the other neighbor is known by the address.
    let options = Options { password_addresses: vec![transport(2)], ..options };
    assert!(lab.speaker.reconfigure(lab.now, options));
    assert!(lab.hello_with(2, |_| {}).is_ok());
}

#[test]
fn other_options() {
    let mut lab = Lab::new();
    lab.up(1);
    // These would need new sessions for all.
    for options in [
        Options { keepalive: 60, ..Lab::options() },
        Options { transport: transport(77), ..Lab::options() },
        Options { path_limit: Some(32), ..Lab::options() },
        Options { restart_help: None, ..Lab::options() },
    ] {
        assert!(!lab.speaker.reconfigure(lab.now, options));
    }
    assert!(lab.speaker.reconfigure(lab.now, Lab::options()));
    assert_eq!(lab.state(1), Some(State::Operational));
    // A session with another password, and the end of all
    lab.speaker.restart_session(lab.now, id(1));
    lab.settle();
    assert_eq!((lab.last_status(), lab.state(1)), (Some(Status::SHUTDOWN), None));
    lab.pass_with_hellos(1, &[1]);
    lab.up_again(1);
    // Everything is said once more.
    lab.route("192.0.2.9/32", Some(via(&[3])));
    lab.settle();
    let (entries, before) = (lab.outside.entries.clone(), lab.outside.changes);
    assert_eq!(entries.len(), 1);
    lab.speaker.repeat_routes();
    lab.settle();
    assert!(lab.outside.changes > before);
    assert_eq!(lab.outside.entries, entries);

    lab.speaker.shutdown(lab.now);
    lab.settle();
    assert_eq!((lab.last_status(), lab.state(1)), (Some(Status::SHUTDOWN), None));
    assert_eq!((lab.outside.entries.len(), lab.outside.labels_in_use()), (0, 0));
}
