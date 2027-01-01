//! Labels: what becomes of routes and of messages of neighbors, one rule at a time.

use super::*;

const N: &str = "192.0.2.77/32";

/// The table in docs/LABELS.md: from labels of next hops to entries.
#[test]
fn entries() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    let b = lab.up(2);
    // Our own network has a null label and needs no entry.
    lab.route("192.0.2.5/32", Some(Route::Local));
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.5/32 3", "Mapping 192.0.2.5/32 3"]);
    assert_eq!(lab.outside.changes, 0);

    // No next hop speaks LDP: the label ends here.
    lab.route(N, Some(via(&[3, 4])));
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.77/32 100", "Mapping 192.0.2.77/32 100"]);
    assert_eq!(lab.entry(N), Some(&Entry::Forward(hops(&[(3, None), (4, None)]))));
    assert_eq!(lab.path(N), None);
    // One of them is a neighbor without a label: packets with labels are dropped.
    lab.route(N, Some(via(&[1, 3])));
    assert_eq!((lab.entry(N), lab.path(N)), (None, None));
    // It has a label, others are left out.
    lab.send_label(a, 1, mapping(N, 777));
    assert_eq!(lab.entry(N), Some(&Entry::Forward(hops(&[(1, Some(777))]))));
    assert_eq!(
        lab.outside.paths[&net(N)],
        Path { metric: 10, label: Some(100), hops: hops(&[(1, Some(777))]) }
    );
    // Both have labels, one of them is implicit null.
    lab.route(N, Some(via(&[1, 2])));
    lab.send_label(b, 2, mapping(N, IMPLICIT_NULL));
    assert_eq!(lab.path(N), Some(&hops(&[(1, Some(777)), (2, None)])[..]));
    // An explicit one is pushed.
    lab.send_label(b, 2, mapping(N, EXPLICIT_NULL));
    assert_eq!(lab.path(N), Some(&hops(&[(1, Some(777)), (2, Some(0))])[..]));
    // The address of the next hop is ours now. The label stays, so nobody has to be told.
    lab.take();
    lab.route(N, Some(Route::Local));
    assert_eq!((lab.entry(N), lab.path(N)), (Some(&Entry::Local), None));
    assert_eq!(lab.take_labels(), [] as [&str; 0]);
    // No route: everybody has to forget the label.
    lab.route(N, None);
    assert_eq!((lab.entry(N), lab.path(N)), (None, None));
    assert_eq!(lab.take_labels(), ["Withdraw 192.0.2.77/32 100", "Withdraw 192.0.2.77/32 100"]);
}

/// A route without next hops is none.
#[test]
fn route_without_next_hops() {
    let mut lab = Lab::new();
    let nothing = Route::Via { hops: Default::default(), metric: 10 };
    lab.route(N, Some(nothing.clone()));
    assert_eq!(lab.speaker.classes().count(), 0);
    lab.route(N, Some(via(&[1])));
    lab.route(N, Some(nothing));
    assert_eq!((lab.speaker.classes().count(), lab.outside.labels_in_use()), (0, 0));
}

/// A network which is not a host gets an entry but no path.
#[test]
fn networks() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.route("10.7.0.0/16", Some(via(&[1])));
    lab.send_label(a, 1, mapping("10.7.0.0/16", 777));
    assert!(lab.entry("10.7.0.0/16").is_some());
    assert_eq!(lab.path("10.7.0.0/16"), None);
    // The label is used for exactly this network (RFC 5036 3.5.7.1).
    lab.send_label(a, 1, mapping(N, 778));
    lab.route("192.0.2.0/24", Some(via(&[1])));
    assert_eq!((lab.path(N), lab.entry("192.0.2.0/24")), (None, None));
    // It was kept, so there is a path as soon as there is a route.
    lab.take();
    lab.route(N, Some(via(&[1])));
    assert_eq!(lab.path(N), Some(&hops(&[(1, Some(778))])[..]));
}

/// Next hops are found by addresses of neighbors, in any order of messages (RFC 5036 2.7), and only
/// on links where they send Hellos (2.5.5).
#[test]
fn addresses_of_neighbors() {
    let mut lab = Lab::new();
    let a = lab.up_with(1, lab.init());
    let at = |iface, gateway: &str| {
        let hop = RouteHop { gateway: ip(gateway), iface, weight: 0, onlink: false };
        Some(Route::Via { hops: smallvec::smallvec![hop], metric: 10 })
    };
    lab.route(N, at(1, "10.0.1.99"));
    lab.send_label(a, 1, mapping(N, 777));
    // Nobody has this address. When we have just begun to listen, the Hello of a neighbor may still be missing. To send
    // it packets without a label would be wrong then, as it might take what is below for a label of its own.
    assert_eq!((lab.path(N), lab.entry(N)), (None, None));
    assert_eq!(lab.speaker.class(&net(N)).unwrap().next_hops[0].1, HopState::Unknown);
    lab.pass_with_hellos(16, &[1]);
    assert_eq!((lab.path(N), lab.entry(N).is_some()), (None, true));
    assert_eq!(lab.speaker.class(&net(N)).unwrap().next_hops[0].1, HopState::NotNeighbor);
    // Twice is the same as once, and an unknown one can be withdrawn.
    lab.send(a, 1, addresses(false, &[ip("10.0.1.99")]));
    lab.send(a, 1, addresses(false, &[ip("10.0.1.99"), ip("10.0.8.1")]));
    lab.send(a, 1, addresses(true, &[ip("10.0.8.2")]));
    let to = RouteHop { gateway: ip("10.0.1.99"), iface: 1, weight: 0, onlink: false };
    assert_eq!(lab.path(N), Some(&[Hop { to, label: Some(777) }][..]));
    // The same neighbor behind an interface without LDP
    lab.route(N, at(8, "10.0.8.1"));
    assert_eq!((lab.path(N), lab.entry(N)), (None, None));
    lab.route(N, at(1, "10.0.1.99"));
    assert!(lab.path(N).is_some());
    lab.send(a, 1, addresses(true, &[ip("10.0.1.99")]));
    assert_eq!(lab.path(N), None);

    // The gateway of the Hello speaks LDP, but there is no session.
    let mut lab = Lab::new();
    lab.route(N, Some(via(&[1])));
    lab.pass(secs(15));
    assert!(lab.entry(N).is_some());
    lab.hello(1);
    assert_eq!(lab.entry(N), None);

    // Two neighbors say that they have the address: the one on this link has it.
    let mut lab = Lab::new();
    let a = lab.up(1);
    let b = lab.up(2);
    lab.send(a, 1, addresses(false, &[gateway(2)]));
    lab.send_label(a, 1, mapping(N, 701));
    lab.send_label(b, 2, mapping(N, 702));
    lab.route(N, Some(via(&[2])));
    assert_eq!(lab.path(N), Some(&hops(&[(2, Some(702))])[..]));
}

/// Our addresses come before all labels (RFC 5036 3.5.5.1), and then only changes.
#[test]
fn our_addresses() {
    let mut lab = Lab::new();
    lab.route(N, Some(via(&[3])));
    for a in ["10.0.1.1", "10.0.2.1"] {
        lab.speaker.set_address(ip(a).to_ip4(), true);
    }
    let conn = lab.up_with(1, lab.init());
    let sent = lab.take();
    let position = |f: &dyn Fn(&Body) -> bool| sent.iter().position(f).unwrap();
    let first = position(&|b| *b == addresses(false, &[ip("10.0.1.1"), ip("10.0.2.1")]));
    assert!(first < position(&|b| matches!(b, Body::Label(_))));
    // An address which comes and goes while the neighbor does not read
    lab.blocked.push(conn);
    lab.speaker.set_address(ip("10.0.3.1").to_ip4(), true);
    lab.settle();
    lab.speaker.set_address(ip("10.0.3.1").to_ip4(), false);
    lab.speaker.set_address(ip("10.0.1.1").to_ip4(), false);
    lab.speaker.set_address(ip("10.0.4.1").to_ip4(), true);
    lab.speaker.set_address(ip("10.0.4.1").to_ip4(), true);
    lab.settle();
    lab.unblock(conn);
    assert_eq!(lab.take(), [addresses(true, &[ip("10.0.1.1")]), addresses(false, &[ip("10.0.4.1")])]);
    // More of them than one message has space for
    (0..3000).for_each(|i| lab.speaker.set_address(Ip4(0x0b00_0000 + i), true));
    lab.settle();
    let sizes: Vec<usize> = lab
        .take()
        .iter()
        .map(|b| match b {
            Body::Address(a) => a.addresses.len(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(sizes.iter().sum::<usize>(), 3000);
    assert_eq!(sizes.len(), 3);
}

/// A new label takes the place of the old one, which is given back (RFC 5036 A.1.2, LMp.10a).
#[test]
fn another_label() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.route(N, Some(via(&[1])));
    lab.send_label(a, 1, mapping(N, 777));
    lab.take();
    let changes = lab.outside.changes;
    lab.send_label(a, 1, mapping(N, 777));
    assert_eq!(lab.outside.changes, changes, "nothing is new");
    lab.send_label(a, 1, mapping(N, 778));
    assert_eq!(lab.take_labels(), ["Release 192.0.2.77/32 777"]);
    assert_eq!(lab.path(N), Some(&hops(&[(1, Some(778))])[..]));
}

/// Every withdrawal has an answer (RFC 5036 3.5.10.1), and wildcards mean what they say.
#[test]
fn withdrawals() {
    let withdraw = |fec: Fec, label| LabelMessage::new(LabelKind::Withdraw, fec, label);
    let nets = ["192.0.2.71/32", "192.0.2.72/32", "192.0.2.73/32"];
    let cases: [(LabelMessage, &str, &[usize]); 8] = [
        (withdraw(net(nets[0]).into(), Some(701)), "Release 192.0.2.71/32 701", &[1, 2]),
        (withdraw(net(nets[0]).into(), None), "Release 192.0.2.71/32", &[1, 2]),
        // Another label than the one which we have, and an unknown class
        (withdraw(net(nets[0]).into(), Some(700)), "Release 192.0.2.71/32 700", &[0, 1, 2]),
        (withdraw(net("192.0.2.99/32").into(), Some(700)), "Release 192.0.2.99/32 700", &[0, 1, 2]),
        // Classes 0 and 1 have the same label.
        (withdraw(Fec::All, Some(701)), "Release all 701", &[2]),
        (withdraw(Fec::Family(Family::Ip4), Some(701)), "Release Ip4 701", &[2]),
        (withdraw(Fec::All, None), "Release all", &[]),
        (withdraw(Fec::Family(Family::Ip4), None), "Release Ip4", &[]),
    ];
    for (m, answer, remaining) in cases {
        let mut lab = Lab::new();
        let a = lab.up(1);
        nets.iter().for_each(|n| lab.route(n, Some(via(&[1]))));
        let both = Fec::Nets([net(nets[0]), net(nets[1])].into_iter().collect());
        lab.send_label(a, 1, LabelMessage::new(LabelKind::Mapping, both, Some(701)));
        lab.send_label(a, 1, mapping(nets[2], 703));
        assert_eq!(lab.outside.paths.len(), 3);
        lab.take();
        lab.send_label(a, 1, m);
        assert_eq!(lab.take_labels(), [answer]);
        let paths: Vec<usize> = (0..3).filter(|i| lab.path(nets[*i]).is_some()).collect();
        assert_eq!(paths, remaining, "{answer}");
    }
}

/// Our label is not used again before all have released it, and a new one waits for that, too
/// (RFC 5036 A.1.14).
#[test]
fn releases() {
    let release = |label| message(LabelKind::Release, N, label);
    let mut lab = Lab::new();
    let a = lab.up(1);
    let b = lab.up(2);
    lab.route(N, Some(via(&[3])));
    lab.route(N, None);
    lab.take();
    lab.send_label(a, 1, release(Some(100)));
    assert_eq!(lab.outside.labels_in_use(), 1);
    // Others get another label meanwhile.
    lab.route("192.0.2.78/32", Some(via(&[3])));
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.78/32 101", "Mapping 192.0.2.78/32 101"]);
    // The route returns: the first neighbor hears it at once, the second one when it has answered.
    lab.route(N, Some(via(&[3])));
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.77/32 100"]);
    // This is not the answer.
    lab.send_label(b, 2, release(Some(99)));
    assert_eq!(lab.take_labels(), [] as [&str; 0]);
    lab.send_label(b, 2, release(Some(100)));
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.77/32 100"]);
    // Without a label, all of them are meant.
    lab.route(N, None);
    lab.send_label(a, 1, release(None));
    assert_eq!(lab.outside.labels_in_use(), 2);
    lab.send_label(b, 2, LabelMessage::new(LabelKind::Release, Fec::All, Some(100)));
    assert_eq!(lab.outside.labels_in_use(), 1);
    assert!(lab.speaker.class(&net(N)).is_none(), "nothing is left");
}

/// The end of a session is a release of everything.
#[test]
fn end_of_a_session() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.send_label(a, 1, mapping(N, 777));
    lab.route(N, Some(via(&[1])));
    lab.route("192.0.2.78/32", Some(via(&[3])));
    lab.route("192.0.2.78/32", None);
    assert_eq!((lab.outside.labels_in_use(), lab.outside.paths.len()), (2, 1));
    lab.speaker.closed(lab.now, a);
    lab.settle();
    assert_eq!((lab.outside.labels_in_use(), lab.outside.paths.len()), (1, 0));
    // It is still a router with LDP, so labels do not end here.
    assert_eq!(lab.entry(N), None);
    lab.pass(secs(15));
    assert_eq!(lab.entry(N), Some(&Entry::Forward(hops(&[(1, None)]))));
}

/// Who gives a label back by itself gets it when it asks (RFC 5036 A.1.4 note 1).
#[test]
fn released_without_a_reason() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.route(N, Some(via(&[3])));
    lab.send_label(a, 1, message(LabelKind::Release, N, Some(100)));
    lab.take();
    lab.route(N, Some(Route::Local));
    lab.route(N, Some(via(&[4])));
    assert_eq!(lab.take_labels(), [] as [&str; 0]);
    let id = lab.send_label(a, 1, message(LabelKind::Request, N, None));
    assert_eq!(lab.take_labels(), [format!("Mapping 192.0.2.77/32 100 for {id}")]);
    // A class which comes back is a new one.
    lab.send_label(a, 1, message(LabelKind::Release, N, Some(100)));
    lab.route(N, None);
    // The release could have been about an older announcement of the label.
    assert_eq!(lab.take_labels(), ["Withdraw 192.0.2.77/32 100"]);
    lab.send_label(a, 1, message(LabelKind::Release, N, Some(100)));
    lab.route(N, Some(via(&[3])));
    assert_eq!(lab.take_labels().len(), 1);
}

/// It gives the label back and has asked for it before, so it is about an older one than the answer.
#[test]
fn released_before_the_answer() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.route(N, Some(Route::Local));
    lab.take();
    lab.blocked.push(a);
    lab.send_label(a, 1, message(LabelKind::Request, N, None));
    lab.send_label(a, 1, message(LabelKind::Release, N, Some(3)));
    lab.unblock(a);
    assert_eq!(lab.take_labels().len(), 1);
    lab.route(N, Some(via(&[3])));
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.77/32 100"]);
}

/// The neighbor refuses a mapping, while the next one is on its way to it. When it accepts that one,
/// it has the label.
#[test]
fn late_refusal() {
    let mut lab = Lab::with(Options { path_limit: Some(32), ..Lab::options() });
    let a = lab.up(1);
    let b = lab.up(2);
    lab.route(N, Some(via(&[2])));
    lab.send_label(b, 2, LabelMessage { hops: Some(1), ..mapping(N, 777) });
    let sent = |lab: &mut Lab| -> Vec<u32> {
        let sent = std::mem::take(&mut lab.sent);
        sent.iter()
            .filter(|(conn, m)| *conn == a && matches!(m.body, Body::Label(_)))
            .map(|(_, m)| m.id)
            .collect()
    };
    let ids = sent(&mut lab);
    assert_eq!(ids.len(), 2);
    let refuse = |id| {
        let event =
            Some(Event { status: Status::LOOP_DETECTED, message: id, kind: LabelKind::Mapping.number() });
        LabelMessage { event, ..message(LabelKind::Release, N, Some(100)) }
    };
    lab.send_label(a, 1, refuse(ids[0]));
    lab.send_label(b, 2, LabelMessage { hops: Some(2), ..mapping(N, 777) });
    let ids = sent(&mut lab);
    assert_eq!(ids.len(), 1, "it still hears what is new");
    // Without the identifier, the last one is meant.
    lab.send_label(a, 1, refuse(0));
    lab.send_label(b, 2, LabelMessage { hops: Some(3), ..mapping(N, 777) });
    assert_eq!(sent(&mut lab).len(), 0);

    // The first mapping of a class which has come back is the last one, too. The refusal of a mapping before
    // is not the answer to the withdrawal.
    lab.route(N, None);
    assert_eq!(sent(&mut lab).len(), 1);
    lab.send_label(a, 1, refuse(ids[0]));
    lab.route(N, Some(via(&[2])));
    assert_eq!(sent(&mut lab).len(), 0);
    lab.send_label(a, 1, message(LabelKind::Release, N, Some(100)));
    let ids = sent(&mut lab);
    assert_eq!(ids.len(), 1);
    lab.send_label(a, 1, refuse(ids[0]));
    lab.send_label(b, 2, LabelMessage { hops: Some(4), ..mapping(N, 777) });
    assert_eq!(sent(&mut lab).len(), 0);
}

/// Answers to requests (RFC 5036 3.5.8.1 and A.1.1)
#[test]
fn requests() {
    let request = |n: &str| message(LabelKind::Request, n, None);
    let mut lab = Lab::new();
    let a = lab.up(1);
    let id = lab.send_label(a, 1, request(N));
    assert_eq!(lab.take_labels(), [format!("No route about {id}")]);
    // A longer network does not count.
    lab.route("192.0.2.0/24", Some(via(&[3])));
    lab.take();
    let id = lab.send_label(a, 1, request(N));
    assert_eq!(lab.take_labels(), [format!("No route about {id}")]);
    // We have learned it from the neighbor itself, or it is the next hop.
    lab.send_label(a, 1, mapping(N, 777));
    let id = lab.send_label(a, 1, request(N));
    assert_eq!(lab.take_labels(), [format!("No route about {id}")]);
    lab.route(N, Some(via(&[3, 1])));
    lab.take();
    let id = lab.send_label(a, 1, request(N));
    assert_eq!(lab.take_labels(), [format!("Loop detected about {id}")]);
    // An answer, also when the label is known already
    lab.route(N, Some(via(&[3])));
    for _ in 0..2 {
        let id = lab.send_label(a, 1, request(N));
        assert_eq!(lab.take_labels(), [format!("Mapping 192.0.2.77/32 101 for {id}")]);
    }
    // The same message once more is a mistake (A.1.1, LRq.7).
    lab.blocked.push(a);
    let id = lab.send_label(a, 1, request(N));
    lab.next_id -= 1;
    lab.send_label(a, 1, request(N));
    lab.unblock(a);
    assert_eq!(lab.take_labels(), [format!("Mapping 192.0.2.77/32 101 for {id}")]);
    // A request which has gone round
    let id = lab.send_label(a, 1, LabelMessage { hops: Some(255), ..request(N) });
    assert_eq!(lab.take_labels(), [format!("Loop detected about {id}")]);
    // Nothing is left of all this.
    lab.route(N, None);
    lab.send_label(a, 1, message(LabelKind::Release, N, None));
    lab.send_label(a, 1, message(LabelKind::Withdraw, N, None));
    assert!(lab.speaker.class(&net(N)).is_none());
}

/// A request waits while the old label is not released. It can be aborted then (RFC 5036 3.5.9.1).
#[test]
fn aborted_requests() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.route(N, Some(via(&[3])));
    lab.route(N, None);
    lab.route(N, Some(via(&[3])));
    lab.take();
    let ids = [(); 2].map(|()| lab.send_label(a, 1, message(LabelKind::Request, N, None)));
    assert_eq!(lab.take_labels(), [] as [&str; 0]);
    let abort = |id| LabelMessage { request: Some(id), ..message(LabelKind::Abort, N, None) };
    lab.send_label(a, 1, abort(ids[0]));
    assert_eq!(lab.take_labels(), [format!("Label request aborted for {}", ids[0])]);
    lab.send_label(a, 1, message(LabelKind::Release, N, Some(100)));
    assert_eq!(lab.take_labels(), [format!("Mapping 192.0.2.77/32 100 for {}", ids[1])]);
    // It was answered, so there is nothing to abort.
    lab.send_label(a, 1, abort(ids[1]));
    assert_eq!(lab.take_labels(), [] as [&str; 0]);
}

/// Without labels, requests get a notification, and another one when there are labels again (RFC 5036
/// 3.5.8.1). Neighbors get the label then without asking.
#[test]
fn no_labels() {
    let mut lab = Lab::new();
    lab.outside = Outside::new(100..102);
    let a = lab.up(1);
    let nets = [1, 2, 3, 4].map(|i| format!("192.0.2.{}/32", 70 + i));
    nets.iter().for_each(|n| lab.route(n, Some(via(&[3]))));
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.71/32 100", "Mapping 192.0.2.72/32 101"]);
    assert_eq!(lab.outside.reports.iter().filter(|r| **r == Report::NoLabels).count(), 1);
    let id = lab.send_label(a, 1, message(LabelKind::Request, &nets[2], None));
    assert_eq!(lab.take_labels(), [format!("No label resources about {id}")]);
    // Paths do not need a label of ours.
    lab.send_label(a, 1, mapping(&nets[2], 777));
    lab.route(&nets[2], Some(via(&[1])));
    assert_eq!(lab.outside.paths[&net(&nets[2])].label, None);

    lab.route(&nets[0], None);
    lab.send_label(a, 1, message(LabelKind::Release, &nets[0], Some(100)));
    lab.take();
    lab.pass(secs(5));
    assert_eq!(lab.take_labels(), ["Label resources available", "Mapping 192.0.2.73/32 100"]);
    assert_eq!(lab.outside.paths[&net(&nets[2])].label, Some(100));
    // Nobody needs the last one any more.
    lab.route(&nets[3], None);
    lab.pass_with_hellos(20, &[1]);
    assert!(lab.speaker.next_time() > lab.now);
}

/// A null label becomes a real one when the network is not ours any more.
#[test]
fn null_labels() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.route(N, Some(Route::Local));
    lab.route(N, Some(via(&[3])));
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.77/32 3", "Mapping 192.0.2.77/32 100"]);
    // The neighbor gives the old one back, which is not about the new one.
    lab.send_label(a, 1, message(LabelKind::Release, N, Some(3)));
    lab.route(N, None);
    assert_eq!(lab.take_labels(), ["Withdraw 192.0.2.77/32 100"]);

    // The route is gone before the neighbor heard of the real label.
    let mut lab = Lab::with(Options { explicit_null: true, ..Lab::options() });
    let a = lab.up(1);
    lab.route(N, Some(Route::Local));
    lab.blocked.push(a);
    lab.route(N, Some(via(&[3])));
    lab.route(N, None);
    lab.unblock(a);
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.77/32 0", "Withdraw 192.0.2.77/32 0"]);
    lab.send_label(a, 1, message(LabelKind::Release, N, Some(0)));
    assert_eq!((lab.outside.labels_in_use(), lab.speaker.classes().count()), (0, 0));
}

/// A label is not sent before its entry was given to the outside, however early somebody asks.
#[test]
fn entries_before_messages() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.route("192.0.2.78/32", Some(via(&[3])));
    lab.route(N, Some(via(&[3])));
    lab.take();
    lab.blocked.push(a);
    let id = lab.send_label(a, 1, message(LabelKind::Request, N, None));
    lab.route("192.0.2.79/32", Some(via(&[3])));
    // The routes change, and the actions are not taken yet.
    lab.speaker.set_route(&net("192.0.2.79/32"), Some(&via(&[4])));
    lab.speaker.set_route(&net(N), None);
    lab.blocked.clear();
    lab.write(a);
    assert_eq!(lab.take_labels(), [] as [&str; 0]);
    lab.settle();
    let expected =
        [format!("No route about {id}"), format!("Withdraw {N} 101"), "Mapping 192.0.2.79/32 102".into()];
    assert_eq!(lab.take_labels(), expected);
}

/// A neighbor which does not read gets the last state, however often it has changed.
#[test]
fn slow_neighbor() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.blocked.push(a);
    for _ in 0..10 {
        lab.route(N, Some(via(&[3])));
        lab.route(N, None);
    }
    lab.unblock(a);
    assert_eq!(lab.take_labels(), [] as [&str; 0]);
    lab.blocked.push(a);
    for _ in 0..10 {
        lab.route(N, None);
        lab.route(N, Some(via(&[3])));
    }
    lab.unblock(a);
    assert_eq!(lab.take_labels().len(), 1);
}

/// End-of-LIB (RFC 5919 4): after all labels, also when there are none, and only to those who
/// ignore codes which they do not know.
#[test]
fn end_of_lib() {
    let mut lab = Lab::new();
    lab.up_with(1, lab.init());
    assert_eq!(lab.take_labels(), ["End of LIB Ip4"]);
    lab.route(N, Some(via(&[3])));
    lab.route("192.0.2.78/32", Some(Route::Local));
    lab.up_with(9, lab.init());
    let expected = ["Mapping 192.0.2.77/32 100", "Mapping 192.0.2.78/32 3", "End of LIB Ip4"];
    assert_eq!(lab.take_labels()[2..], expected);
    lab.up_with(8, Init { capabilities: vec![], ..lab.init() });
    assert_eq!(lab.take_labels(), expected[..2]);
}

/// Everything once more for a neighbor which asks for it, with the identifier of its request (RFC 5036 3.5.7),
/// also what it has given back, and then the end (RFC 5919 5.3).
#[test]
fn request_for_all_labels() {
    let mut lab = Lab::new();
    let other = "192.0.2.78/32";
    lab.route(N, Some(via(&[3])));
    lab.route(other, Some(Route::Local));
    let a = lab.up(1);
    let b = lab.up_with(2, Init { capabilities: vec![], ..lab.init() });
    let all = LabelMessage::new(LabelKind::Request, Fec::Family(Family::Ip4), None);
    lab.take();
    lab.send_label(a, 1, message(LabelKind::Release, N, Some(100)));
    let id = lab.send_label(a, 1, all.clone());
    let expected = |id| [format!("Mapping {N} 100 for {id}"), format!("Mapping {other} 3 for {id}")];
    let sent = lab.take_labels();
    assert_eq!((&sent[..2], &sent[2..]), (&expected(id)[..], &["End of LIB Ip4".to_string()][..]));
    let id = lab.send_label(b, 2, all.clone());
    assert_eq!(lab.take_labels(), expected(id));
    // Later labels are not an answer.
    lab.route("192.0.2.79/32", Some(Route::Local));
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.79/32 3"; 2]);
    // Many requests at once have one answer.
    lab.blocked.push(a);
    let ids = [(); 5].map(|()| lab.send_label(a, 1, all.clone()));
    lab.unblock(a);
    let sent = lab.take_labels();
    assert_eq!((sent.len(), &sent[0]), (4, &expected(ids[4])[0]));
}

/// When the labels of the neighbor are complete: it says so, or nothing has come for 60 seconds.
#[test]
fn complete_labels() {
    let complete = |lab: &Lab| lab.outside.reports.contains(&Report::Complete { router: id(1) });
    let end = |fec| {
        let e = Notification::from(Event::from(Status::END_OF_LIB));
        Body::Notification(Notification { fec: Some(fec), ..e })
    };
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.send(a, 1, end(Fec::Family(Family::Ip6)));
    assert!(!complete(&lab));
    lab.send(a, 1, end(Fec::Family(Family::Ip4)));
    assert!(complete(&lab));

    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.pass_with_hellos(50, &[1]);
    lab.send_label(a, 1, mapping(N, 777));
    lab.pass_with_hellos(59, &[1]);
    assert!(!complete(&lab));
    lab.pass_with_hellos(1, &[1]);
    assert!(complete(&lab));
    // It comes too late (RFC 5919 4.1).
    lab.outside.reports.clear();
    lab.send(a, 1, end(Fec::Family(Family::Ip4)));
    assert!(!complete(&lab));
}

/// Hop counts are passed on with one more hop, when the next hop has one (RFC 5036 3.4.4.1).
#[test]
fn hop_counts() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    let b = lab.up(2);
    lab.up(9);
    lab.route(N, Some(via(&[1, 2])));
    let mut hear = |conn, k, label, hops| {
        lab.sent.clear();
        lab.send_label(conn, k, LabelMessage { hops, ..mapping(N, label) });
        let mut sent = lab.take_labels();
        sent.sort();
        sent.dedup();
        sent
    };
    assert_eq!(hear(a, 1, 777, None), [] as [&str; 0]);
    assert_eq!(hear(a, 1, 777, Some(3)), ["Mapping 192.0.2.77/32 100 hops 4"]);
    // Several next hops: the farthest one counts, and one which is not known makes all unknown.
    assert_eq!(hear(b, 2, 778, Some(6)), ["Mapping 192.0.2.77/32 100 hops 7"]);
    assert_eq!(hear(b, 2, 778, Some(0)), ["Mapping 192.0.2.77/32 100 hops 0"]);
    assert_eq!(hear(b, 2, 778, Some(254)), ["Mapping 192.0.2.77/32 100 hops 255"]);
    // The limit is there without loop detection, too.
    assert_eq!(
        hear(b, 2, 778, Some(255)),
        ["Mapping 192.0.2.77/32 100 hops 4", "Release 192.0.2.77/32 778 (Loop detected)"]
    );
    assert_eq!(lab.path(N), Some(&hops(&[(1, Some(777))])[..]));
}

/// The label was given back because of a loop. We ask for it when it is needed: after a second,
/// two seconds and so on, and at once when the route is new (RFC 5036 A.1.11, A.1.15).
#[test]
fn asking_again() {
    let loops = |label| LabelMessage { hops: Some(255), ..mapping(N, label) };
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.send_label(a, 1, loops(777));
    assert_eq!(lab.take_labels(), ["Release 192.0.2.77/32 777 (Loop detected)"]);
    lab.pass_with_hellos(100, &[1]);
    assert_eq!(lab.take_labels(), [] as [&str; 0], "nobody needs it");
    lab.route(N, Some(via(&[1])));
    let is_request =
        |(_, m): &&(ConnId, Message)| matches!(&m.body, Body::Label(l) if l.kind == LabelKind::Request);
    let request = |lab: &Lab| lab.sent.iter().find(is_request).map(|(_, m)| m.id);
    let id = request(&lab).unwrap();
    lab.sent.clear();
    let mut refusal = Notification::from(Event::from(Status::LOOP_DETECTED));
    let mut id = id;
    for wait in [1, 2, 4, 8, 16, 32, 60, 60] {
        refusal.event.message = id;
        lab.send(a, 1, Body::Notification(refusal.clone()));
        lab.pass_with_hellos(wait - 1, &[1]);
        assert_eq!(request(&lab), None, "{wait}");
        lab.pass_with_hellos(1, &[1]);
        id = request(&lab).unwrap();
        lab.sent.clear();
    }
    lab.send_label(a, 1, LabelMessage { request: Some(id), hops: Some(2), ..mapping(N, 778) });
    assert_eq!(lab.path(N), Some(&hops(&[(1, Some(778))])[..]));

    // After the success, the times begin again.
    lab.send_label(a, 1, loops(778));
    assert_eq!(lab.path(N), None);
    lab.sent.clear();
    lab.pass_with_hellos(1, &[1]);
    let id = request(&lab).unwrap();
    // The next hop is another one, and the first one again. A second question would be too much.
    lab.sent.clear();
    lab.route(N, Some(via(&[3])));
    lab.route(N, Some(via(&[1])));
    assert_eq!(request(&lab), None);
    refusal.event.message = id;
    lab.send(a, 1, Body::Notification(refusal.clone()));
    lab.route(N, Some(via(&[3])));
    assert_eq!(request(&lab), None);
    lab.route(N, Some(via(&[1])));
    let id = request(&lab).unwrap();
    // It has no labels: we wait until it has.
    refusal.event = Event { status: Status::NO_LABELS, message: id, kind: LabelKind::Request.number() };
    lab.send(a, 1, Body::Notification(refusal));
    lab.sent.clear();
    lab.pass_with_hellos(50, &[1]);
    assert_eq!(request(&lab), None);
    lab.send(a, 1, notification(Status::LABELS_AVAILABLE));
    assert!(request(&lab).is_some());

    // When the neighbor has withdrawn the label, it will announce the next one by itself.
    for fec in [net(N).into(), Fec::All, Fec::Family(Family::Ip4)] {
        let mut lab = Lab::new();
        let a = lab.up(1);
        lab.send_label(a, 1, loops(777));
        lab.send_label(a, 1, LabelMessage::new(LabelKind::Withdraw, fec, None));
        assert_eq!(lab.speaker.classes().count(), 0);
        lab.route(N, Some(via(&[1])));
        assert_eq!(request(&lab), None);
    }
}

/// Loop detection by path vectors (RFC 5036 2.8), an option
#[test]
fn path_vectors() {
    let detects = Options { path_limit: Some(4), ..Lab::options() };
    let mut lab = Lab::with(detects);
    let a = lab.up(1);
    let with = |hops, path: &[u32], label| LabelMessage {
        hops: Some(hops),
        path: Some(path.iter().map(|k| id(*k)).collect()),
        ..mapping(N, label)
    };
    // The egress has one hop, and a class without a label of the next hop an unknown number.
    lab.route("192.0.2.5/32", Some(Route::Local));
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.5/32 3 hops 1"]);
    lab.route(N, Some(via(&[1])));
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.77/32 100 hops 0 path [5]"]);
    lab.send_label(a, 1, with(2, &[1, 7], 777));
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.77/32 100 hops 3 path [5, 1, 7]"]);
    // The same mapping changes nothing, another way does.
    lab.send_label(a, 1, with(2, &[1, 7], 777));
    assert_eq!(lab.take_labels(), [] as [&str; 0]);
    lab.send_label(a, 1, with(2, &[1, 8], 777));
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.77/32 100 hops 3 path [5, 1, 8]"]);
    // We are in the path, or it is too long.
    for path in [&[1, 5][..], &[1, 2, 3, 4]] {
        lab.send_label(a, 1, with(2, path, 777));
        let refusal = "Release 192.0.2.77/32 777 (Loop detected)";
        assert_eq!(lab.take_labels(), [refusal, "Mapping 192.0.2.77/32 100 hops 0 path [5]"]);
        assert_eq!(lab.path(N), None);
        lab.send_label(a, 1, with(2, &[1, 8], 777));
        assert!(lab.path(N).is_some());
        lab.take();
    }
    // The label before the loop was replaced by the other one.
    lab.send_label(a, 1, with(2, &[1, 5], 778));
    assert_eq!(lab.path(N), None);
    let releases = ["Release 192.0.2.77/32 777", "Release 192.0.2.77/32 778 (Loop detected)"];
    assert_eq!(lab.take_labels()[..2], releases);
    // All requests which we send are those of an ingress (A.2.7).
    lab.pass_with_hellos(1, &[1]);
    assert_eq!(lab.take_labels(), ["Request 192.0.2.77/32 hops 1"]);
    // Without the option, paths mean nothing.
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.route(N, Some(via(&[1])));
    lab.send_label(a, 1, with(2, &[1, 5], 777));
    assert!(lab.path(N).is_some());
    lab.take();
    let changes = lab.outside.changes;
    lab.send_label(a, 1, with(2, &[1, 7], 777));
    assert_eq!((lab.outside.changes, lab.take_labels().len()), (changes, 0));
}

/// Unknown TLVs with the bits U and F are passed on, when all next hops have them (RFC 5036 A.2.8).
#[test]
fn unknown_tlvs() {
    let tlv = |last| vec![0xc6, 1, 0, 2, 5, last];
    let mut lab = Lab::new();
    let a = lab.up(1);
    let b = lab.up(2);
    lab.up(9);
    lab.route(N, Some(via(&[1, 2])));
    lab.take();
    lab.send_label(a, 1, LabelMessage { unknown: tlv(1), ..mapping(N, 777) });
    let sent = lab.take_labels();
    assert_eq!(sent, ["Mapping 192.0.2.77/32 100 unknown c6:01:00:02:05:01"; 3]);
    lab.send_label(b, 2, LabelMessage { unknown: tlv(2), ..mapping(N, 778) });
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.77/32 100"; 3]);
    lab.send_label(b, 2, LabelMessage { unknown: tlv(1), ..mapping(N, 778) });
    assert_eq!(lab.take_labels().len(), 3);
    // Too many of them are not worth it.
    let long = [&[0xc6, 1, 0, 64][..], &[0; 64]].concat();
    lab.send_label(b, 2, LabelMessage { unknown: long, ..mapping(N, 778) });
    assert_eq!(lab.take_labels(), ["Mapping 192.0.2.77/32 100"; 3]);
}

/// There is a limit of classes which come from neighbors only. We ask when we need a label.
#[test]
fn too_many_classes() {
    let mut lab = Lab::with(Options { max_classes: 3, ..Lab::options() });
    let a = lab.up(1);
    for i in 1..=5 {
        lab.send_label(a, 1, mapping(&format!("192.0.2.{i}/32"), 700 + i));
    }
    assert_eq!(lab.take_labels(), ["Release 192.0.2.4/32 704", "Release 192.0.2.5/32 705"]);
    assert_eq!(lab.outside.reports.iter().filter(|r| **r == Report::TooMany { router: id(1) }).count(), 1);
    // The class is gone before the answer. Another one with its number has a question of its own.
    lab.route("192.0.2.6/32", Some(via(&[1])));
    lab.route("192.0.2.6/32", None);
    lab.send_label(a, 1, message(LabelKind::Release, "192.0.2.6/32", Some(100)));
    lab.take();
    lab.route("192.0.2.4/32", Some(via(&[1])));
    let sent = lab.take_labels();
    assert_eq!(sent, ["Request 192.0.2.4/32", "Mapping 192.0.2.4/32 101"]);
    lab.send_label(a, 1, mapping("192.0.2.4/32", 804));
    assert!(lab.path("192.0.2.4/32").is_some());

    let all: Vec<IpAddr> = (0..20_000).map(|i| Ip4(0x0b00_0000 + i).into()).collect();
    let mut lab = Lab::new();
    let a = lab.up(1);
    for part in all.chunks(1000) {
        lab.send(a, 1, addresses(false, part));
    }
    assert_eq!(lab.speaker.neighbors().next().unwrap().addresses.len(), 1 << 14);
    assert_eq!(lab.outside.reports.iter().filter(|r| **r == Report::TooMany { router: id(1) }).count(), 1);
}

/// Somebody who asks and asks but does not read is not read either.
#[test]
fn congestion() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.blocked.push(a);
    let withdraw = Body::Label(message(LabelKind::Withdraw, N, Some(55)));
    let mut data = Vec::new();
    while data.len() < 60_000 {
        data.extend(datagram(LdpId::platform(id(1)), &withdraw));
    }
    let mut total = 0;
    while lab.reading.is_empty() {
        total += lab.speaker.receive(lab.now, a, &data);
        lab.settle();
        assert!(total < 5_000_000);
    }
    assert_eq!(lab.reading, [(a, false)]);
    assert_eq!(lab.speaker.receive(lab.now, a, &data), 0);
    lab.unblock(a);
    assert_eq!(lab.reading, [(a, false), (a, true)]);
    assert_eq!(lab.speaker.receive(lab.now, a, &data), data.len());

    // Requests wait for the socket, too.
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.route(N, Some(via(&[3])));
    lab.blocked.push(a);
    let mut sent = 0;
    while lab.reading.is_empty() {
        lab.send_label(a, 1, message(LabelKind::Request, N, None));
        sent += 1;
        assert!(sent < 100_000);
    }
    assert_eq!(sent, (1 << 16) + 1);
    lab.unblock(a);
    assert_eq!(lab.reading, [(a, false), (a, true)]);
}

/// Many labels for a neighbor are not made at once.
#[test]
fn many_labels() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.blocked.push(a);
    for i in 0..10_000 {
        lab.speaker.set_route(&NetAddr::ip4(Ip4(0x0b00_0000 + i), 32), Some(&Route::Local));
    }
    lab.settle();
    let mut sizes = vec![];
    loop {
        match lab.speaker.transmit(lab.now, a).len() {
            0 => break,
            n => sizes.push(n),
        }
    }
    assert!(sizes.len() > 3 && sizes.iter().all(|n| *n < 70_000), "{sizes:?}");
}

/// A stream may be cut anywhere.
#[test]
fn stream_in_pieces() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.route(N, Some(via(&[1])));
    let mut data = datagram(LdpId::platform(id(1)), &Body::KeepAlive);
    data.extend(datagram(LdpId::platform(id(1)), &Body::Label(mapping(N, 777))));
    let mut buffer = vec![];
    for octet in data {
        buffer.push(octet);
        let used = lab.speaker.receive(lab.now, a, &buffer);
        buffer.drain(..used);
    }
    lab.settle();
    assert!(buffer.is_empty() && lab.path(N).is_some());
}

/// Advice about our messages is reported.
#[test]
fn complaints() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    for status in [Status::UNKNOWN_TLV, Status::NO_ROUTE, Status(0x55)] {
        lab.send(a, 1, notification(status));
    }
    let complaints: Vec<String> = lab.outside.reports.iter().skip(1).map(|r| r.to_string()).collect();
    assert_eq!(complaints, ["Neighbor 192.0.2.1 has not accepted a message: Unknown TLV"]);
}

/// What the commands will show
#[test]
fn views() {
    let mut lab = Lab::new();
    let a = lab.up(1);
    lab.up(2);
    lab.send_label(a, 1, mapping(N, 777));
    lab.route(N, Some(via(&[1, 2, 3])));
    lab.hello(4);
    lab.route(N, Some(via(&[1, 2, 3, 4])));
    let class = lab.speaker.class(&net(N)).unwrap();
    let states: Vec<HopState> = class.next_hops.iter().map(|(_, s)| *s).collect();
    let expected = [
        HopState::Labelled { router: id(1), label: 777 },
        HopState::NoLabel { router: id(2) },
        HopState::NotNeighbor,
        HopState::NoSession,
    ];
    assert_eq!(states, expected);
    assert_eq!((class.label, class.labels), (Some(100), vec![(id(1), 777)]));
    let first = lab.speaker.neighbors().next().unwrap();
    assert_eq!((first.labels, &first.addresses[..], &first.links[..]), (1, &[gateway(1)][..], &[1][..]));
}
