//! Tunnels which begin here.

use super::*;

const END: &str = "192.0.2.9";

/// A lab with a tunnel through a, and with another path through b.
fn with_tunnel(change: impl Fn(&mut TunnelOptions)) -> Lab {
    let mut lab = Lab::new();
    lab.set_tunnel(1, Some(change), None);
    lab
}
fn via(hop: &str) -> Vec<Step> {
    vec![Step::strict(ip4(hop)), Step::loose(ip4(END))]
}
impl Lab {
    fn set_tunnel(&mut self, id: u16, change: Option<impl Fn(&mut TunnelOptions)>, end: Option<&str>) {
        let options = change.map(|change| {
            let mut o = TunnelOptions::new("test", ip4(end.unwrap_or(END)));
            change(&mut o);
            o
        });
        self.world.now = self.now;
        self.speaker.set_tunnel(self.now, &mut self.world, id, options);
        self.settle();
        self.pass(Btime::ZERO);
    }
    /// The only message, a Path with its LSP ID.
    fn path(&mut self, hop: NextHop) -> u16 {
        let (to, m) = self.one();
        assert_eq!(to, hop);
        get!(Path, &m).sender.lsp
    }
    /// The next router has a label for an LSP of ours.
    fn label(&mut self, hop: NextHop, tunnel: u16, lsp: u16, label: u32) {
        self.receive(hop, &resv_of(self, hop, tunnel, lsp, label, 1000.0));
    }
    fn error(&mut self, hop: NextHop, lsp: u16, error: Error) {
        let session = Session { endpoint: ip4(END), tunnel: 1, extended: ip4(WE).0 };
        let sender = Sender { address: ip4(WE), lsp };
        let error = ErrorSpec { node: ip4(END), flags: 0, error };
        let (passed, traffic) = (Objects::default(), Objects::default());
        self.receive(hop, &PathErr { ttl: 255, session, error, passed, sender, traffic }.encode());
    }
    /// Next hops and labels to an egress router.
    fn hops(&self, to: &str) -> Vec<(NextHop, Option<u32>)> {
        let hops = self.world.paths.get(&ip4(to));
        hops.into_iter().flatten().map(|h| (h.hop.to, h.hop.label)).collect()
    }
    fn reports(&mut self) -> Vec<String> {
        std::mem::take(&mut self.world.reports).iter().map(|r| r.to_string()).collect()
    }
}
fn resv_of(lab: &Lab, hop: NextHop, tunnel: u16, lsp: u16, label: u32, rate: f32) -> Vec<u8> {
    let t = lab.speaker.tunnels().into_iter().find(|t| t.id == tunnel).unwrap();
    let flow = flow(rate);
    let filter = Filter {
        flow: &flow,
        sender: Sender { address: ip4(WE), lsp },
        label: Some(label),
        record: None,
        passed: Objects::default(),
    };
    Resv {
        ttl: 255,
        session: Session { endpoint: t.options.endpoint, tunnel, extended: ip4(WE).0 },
        hop: RsvpHop { address: hop.address, handle: hop.iface },
        refresh: 30_000,
        confirm: None,
        passed: Objects::default(),
        style: Style::Shared,
        filters: vec![filter],
    }
    .encode()
}

#[test]
fn from_the_beginning_to_the_end() {
    let mut lab = with_tunnel(|o| {
        o.paths = vec![via("10.0.1.2")];
        (o.bandwidth, o.setup, o.hold, o.record_labels) = (5000.0, 5, 3, true);
    });
    let (to, m) = lab.one();
    let p = get!(Path, &m);
    assert_eq!((to, p.ttl, p.refresh, p.l3pid), (A, 255, 30_000, L3_IP4));
    assert_eq!(p.session, Session { endpoint: ip4(END), tunnel: 1, extended: ip4(WE).0 });
    assert_eq!(p.sender.address, ip4(WE));
    // The route begins with the next router, and our address on the link is recorded.
    assert_eq!((p.route, p.record), (Some(&*route(&via("10.0.1.2"))), Some(&*record(&["10.0.1.1"]))));
    let a = Attribute::parse(p.attribute.unwrap()).unwrap();
    assert_eq!((a.setup, a.hold, a.flags, a.name), (5, 3, 6, &b"test"[..]));
    let b = Bucket::parse(p.traffic).unwrap();
    assert_eq!((b.rate, b.burst, b.peak, b.max_packet), (5000.0, 5000.0, f32::INFINITY, 1500));
    // One router up to now, and the MTU of our link: the egress learns that of the path (RFC 2210 2.3.2).
    assert_eq!(p.adspec, advertise(&first_advertisement(), 1500).as_deref());
    let flow = Flow::answer(p.traffic, advertise(p.adspec.unwrap(), 1400).as_deref()).unwrap();
    assert_eq!(flow.bucket.max_packet, 1400);
    let lsp = p.sender.lsp;

    lab.label(A, 1, lsp, 500);
    let hop = Hop { to: A, label: Some(500) };
    let expected = TunnelHop { tunnel: 1, hop, weight: 0, mtu: 1500 };
    assert_eq!(lab.world.paths, [(ip4(END), vec![expected])].into());
    assert_eq!((lab.reports(), lab.log().len()), (vec!["Tunnel 1 is up, path 1".into()], 0));
    let view = &lab.speaker.tunnels()[0];
    let (path, since, l) = view.active.as_ref().unwrap();
    assert_eq!((*path, *since, l.label, view.attempt_at), (0, lab.now, Some(500), None));
    // Without a label, and with another one
    lab.label(A, 1, lsp, 3);
    assert_eq!(lab.hops(END), [(A, None)]);
    lab.label(A, 1, lsp, 501);
    assert_eq!(lab.hops(END), [(A, Some(501))]);

    lab.set_tunnel(1, None::<fn(&mut TunnelOptions)>, None);
    assert_eq!(lab.log(), [format!("a: PathTear {lsp}")]);
    lab.no_lsps();
    assert_eq!(lab.speaker.next_time() > lab.now + secs(500), lab.speaker.neighbors().len() == 1);
}

/// Paths are tried in order, and all of them again after growing times.
#[test]
fn attempts() {
    let mut lab = with_tunnel(|o| {
        let nowhere = vec![Step::strict(NOWHERE)];
        o.paths = vec![via("10.0.1.2"), nowhere, via("10.0.2.2"), vec![]];
    });
    let first = lab.path(A);
    lab.error(A, first, Error::NO_BANDWIDTH);
    assert_eq!(lab.log(), [format!("a: PathTear {first}")]);
    // The second path is not possible in this router.
    lab.pass(Btime::ZERO);
    let second = lab.path(B);
    assert_ne!(first, second);
    assert_eq!(
        lab.reports(),
        [
            "Path 1 of tunnel 1 cannot be used: Not enough bandwidth (from 192.0.2.9)",
            "Path 2 of tunnel 1 cannot be used: Bad strict node in the explicit route (from 192.0.2.1)"
        ]
    );
    // No answer. There is another path, so the traffic does not wait for long.
    lab.pass(Btime::millis(4900));
    assert!(lab.reports().is_empty());
    lab.log();
    lab.pass(Btime::millis(100));
    let log = lab.log();
    assert_eq!(log.len(), 2);
    assert_eq!(log[0], format!("b: PathTear {second}"));
    assert_eq!(lab.reports(), ["Path 3 of tunnel 1 cannot be used: No answer"]);

    // After the last one, all begin again.
    let mut pauses = vec![];
    for _ in 0..12 {
        loop {
            let t = &lab.speaker.tunnels()[0];
            if let Some((_, l)) = &t.next {
                let (lsp, to) = (l.sender.lsp, l.to.unwrap());
                lab.error(to, lsp, Error::NO_ROUTE);
            }
            let at = lab.speaker.tunnels()[0].attempt_at.unwrap();
            if at > lab.now {
                pauses.push((at - lab.now).0 as f64 / 1e6);
                lab.pass(at - lab.now);
                break;
            }
            lab.pass(Btime::ZERO);
        }
    }
    for (pause, usual) in pauses.iter().zip([1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0, 60.0]) {
        assert!((usual / 2.0..=usual * 1.5).contains(pause), "{pauses:?}");
    }
    assert!(lab.reports().iter().any(|r| r.contains("next attempt in ")));
}

/// The last path gets more time, and one which is tried beside another one in use, too. Until then, Path is sent again
/// soon: the next router may be starting.
#[test]
fn silence() {
    let mut lab = with_tunnel(|o| o.paths = vec![via("10.0.1.2"), via("10.0.2.2")]);
    let wait = |lab: &mut Lab, hop: &str| {
        lab.log();
        let start = lab.now;
        let mut last = lab.now;
        while !lab.reports().iter().any(|r| r.ends_with("No answer") || r.contains("No answer, next")) {
            lab.pass(Btime::millis(100));
            if lab.log().iter().any(|l| l.starts_with(&format!("{hop}: Path "))) {
                last = lab.now;
            }
            assert!(lab.now - last <= Btime::millis(6100));
        }
        (lab.now - start).to_ms()
    };
    let near = |time: i64, usual: i64| (usual - 200..=usual + 200).contains(&time);
    let time = wait(&mut lab, "a");
    assert!(near(time, 5000), "{time}");
    let time = wait(&mut lab, "b");
    assert!(near(time, 20_000), "{time}");
    lab.pass(secs(2));
    let lsp = lab.speaker.tunnels()[0].next.as_ref().unwrap().1.sender.lsp;
    lab.error(A, lsp, Error::NO_ROUTE);
    lab.pass(Btime::ZERO);
    let lsp = lab.speaker.tunnels()[0].next.as_ref().unwrap().1.sender.lsp;
    lab.label(B, 1, lsp, 600);
    lab.pass(lab.speaker.tunnels()[0].attempt_at.unwrap() - lab.now);
    lab.reports();
    let time = wait(&mut lab, "a");
    assert!(near(time, 20_000), "{time}");
}

/// The better path gets the traffic when it is possible again, without a gap.
#[test]
fn return_to_the_first_path() {
    let mut lab = with_tunnel(|o| o.paths = vec![via("10.0.1.2"), via("10.0.2.2")]);
    let first = lab.path(A);
    lab.error(A, first, Error::NO_ROUTE);
    lab.pass(Btime::ZERO);
    lab.log();
    let second = lab.speaker.tunnels()[0].next.as_ref().unwrap().1.sender.lsp;
    lab.label(B, 1, second, 600);
    assert_eq!(lab.hops(END), [(B, Some(600))]);
    let at = lab.speaker.tunnels()[0].attempt_at.unwrap();
    lab.pass(at - lab.now);
    let third = lab.speaker.tunnels()[0].next.as_ref().unwrap().1.sender.lsp;
    assert!(lab.log().contains(&format!("a: Path {third}")));
    lab.label(A, 1, third, 500);
    // Routers on the path may need some time until they forward packets.
    lab.pass(Btime::millis(4900));
    assert_eq!(lab.hops(END), [(B, Some(600))]);
    lab.log();
    lab.pass(Btime::millis(200));
    assert_eq!(lab.hops(END), [(A, Some(500))]);
    assert!(!lab.log().contains(&format!("b: PathTear {second}")));
    lab.pass(secs(2));
    assert!(lab.log().contains(&format!("b: PathTear {second}")));
    let view = &lab.speaker.tunnels()[0];
    assert_eq!((view.active.as_ref().unwrap().0, view.attempt_at), (0, None));
    // One attempt for a better path which fails does not touch the present one.
    assert_eq!(lab.speaker.lsps().len(), 1);
}

/// The first path fails: the next one is tried at once, however short the first one was in use. Two paths which fail
/// again and again do not go round without a pause.
#[test]
fn next_path_after_a_failure() {
    let mut lab = with_tunnel(|o| o.paths = vec![via("10.0.1.2"), via("10.0.2.2")]);
    let first = lab.path(A);
    lab.label(A, 1, first, 500);
    lab.pass(Btime::millis(10));
    lab.log();
    lab.error(A, first, Error::NO_ROUTE);
    lab.pass(Btime::ZERO);
    let second = lab.speaker.tunnels()[0].next.as_ref().unwrap().1.sender.lsp;
    assert!(lab.log().contains(&format!("b: Path {second}")));
    lab.label(B, 1, second, 600);
    assert_eq!(lab.hops(END), [(B, Some(600))]);
    lab.error(B, second, Error::NO_ROUTE);
    lab.pass(Btime::ZERO);
    let view = &lab.speaker.tunnels()[0];
    assert!(view.active.is_none() && view.next.is_none() && view.attempt_at.unwrap() > lab.now);
}

/// Other options need another LSP. It shares the reservation with the old one, which goes on until then.
#[test]
fn make_before_break() {
    let mut lab = Lab::new();
    lab.world.capacity.insert(1, 4000.0);
    lab.set_tunnel(1, Some(|o: &mut TunnelOptions| o.bandwidth = 3000.0), None);
    let old = lab.path(A);
    lab.receive(A, &resv_of(&lab, A, 1, old, 500, 3000.0));
    lab.set_tunnel(1, Some(|o: &mut TunnelOptions| o.bandwidth = 4000.0), None);
    let new = lab.path(A);
    assert_eq!(new, old.wrapping_add(1));
    lab.receive(A, &resv_of(&lab, A, 1, new, 501, 4000.0));
    assert_eq!((lab.hops(END), lab.world.reserved.len()), (vec![(A, Some(500))], 2));
    lab.pass(secs(8));
    assert_eq!((lab.hops(END), lab.world.reserved.len()), (vec![(A, Some(501))], 1));
    // More than there is: the present one stays.
    lab.set_tunnel(1, Some(|o: &mut TunnelOptions| o.bandwidth = 5000.0), None);
    lab.pass(secs(30));
    assert_eq!(lab.hops(END), [(A, Some(501))]);
    assert!(lab.reports().iter().any(|r| r.contains("Not enough bandwidth")));
    // The same options change nothing.
    let changes = lab.world.changes;
    lab.set_tunnel(1, Some(|o: &mut TunnelOptions| o.bandwidth = 5000.0), None);
    lab.log();
    assert_eq!(lab.world.changes, changes);
    // Another endpoint is another tunnel.
    lab.world.capacity.clear();
    lab.set_tunnel(1, Some(|o: &mut TunnelOptions| o.bandwidth = 1.0), Some("192.0.2.8"));
    assert_eq!((lab.hops(END).len(), lab.speaker.lsps().len()), (0, 1));
}

/// Everything which ends an LSP that was in use: its tunnel is down until another one is there.
#[test]
fn failures() {
    type End = fn(&mut Lab, u16);
    let ends: [(&str, End); 5] = [
        ("Reservation was withdrawn", |lab, lsp| {
            let resv = resv_of(lab, A, 1, lsp, 500, 1000.0);
            let r = get!(Resv, &resv);
            let (session, hop, style) = (r.session, r.hop, r.style);
            let filters = vec![Filter { flow: &[], label: None, ..r.filters[0].clone() }];
            let tear = ResvTear { ttl: 255, session, hop, passed: Objects::default(), style, filters };
            lab.receive(A, &tear.encode());
        }),
        ("Reservation was withdrawn", |lab, _| lab.pass(secs(158))),
        ("Preempted by an LSP with a higher priority (from 192.0.2.9)", |lab, lsp| {
            lab.error(A, lsp, Error::PREEMPTED)
        }),
        ("Next router was lost", |lab, _| {
            lab.speaker.set_interface(lab.now, &mut lab.world, 1, None);
            lab.settle();
        }),
        ("Next router was lost", |lab, _| {
            lab.speaker.set_neighbor_usable(lab.now, &mut lab.world, A, false);
            lab.settle();
        }),
    ];
    for (text, end) in ends {
        let mut lab = with_tunnel(|o| o.paths = vec![via("10.0.1.2"), via("10.0.2.2")]);
        let lsp = lab.path(A);
        lab.label(A, 1, lsp, 500);
        lab.pass(secs(20));
        lab.label(A, 1, lsp, 500);
        lab.reports();
        end(&mut lab, lsp);
        let down = lab.reports().into_iter().find(|r| r.contains("is down"));
        assert_eq!(down, Some(format!("Tunnel 1 is down: {text}")));
        assert_eq!(lab.hops(END).len(), 0);
        assert!(lab.speaker.lsps().iter().all(|l| l.sender.lsp != lsp));
        // It has worked for a while, so the next attempt begins at once.
        lab.pass(Btime::ZERO);
        assert!(lab.speaker.tunnels()[0].next.is_some());
    }
    // One which ends soon after its beginning waits.
    let mut lab = with_tunnel(|_| {});
    let lsp = lab.path(A);
    lab.label(A, 1, lsp, 500);
    lab.error(A, lsp, Error::PREEMPTED);
    assert!(lab.speaker.tunnels()[0].attempt_at.unwrap() >= lab.now + Btime::millis(500));
    // News without consequences
    let mut lab = with_tunnel(|_| {});
    let lsp = lab.path(A);
    lab.label(A, 1, lsp, 500);
    // The last one has the bit which says that nothing was refused (RFC 2205 appendix B).
    for error in [
        Error::REPAIRED,
        Error::LINK_MAINTENANCE,
        Error { code: 34, value: 1 },
        Error { code: 1, value: 0x2002 },
    ] {
        lab.error(A, lsp, error);
    }
    assert_eq!((lab.hops(END).len(), lab.log().len()), (1, 0));
}

/// The next router or the link to it was lost, and is back before the time of the next attempt, which grows
/// with each failure: nobody waits for that.
#[test]
fn next_router_comes_back() {
    type Change = fn(&mut Lab, bool);
    let bfd: Change = |lab, is_there| {
        lab.speaker.set_neighbor_usable(lab.now, &mut lab.world, A, is_there);
    };
    let link: Change = |lab, is_there| {
        lab.speaker.set_interface(lab.now, &mut lab.world, 1, is_there.then(|| Lab::iface(1)));
    };
    for (change, has_label) in [(bfd, true), (bfd, false), (link, true), (link, false)] {
        let mut lab = with_tunnel(|o| o.paths = vec![via("10.0.1.2")]);
        // They fail too soon to count as stable, so the pause gets longer.
        for _ in 0..5 {
            let lsp = lab.path(A);
            if has_label {
                lab.label(A, 1, lsp, 500);
                assert_eq!(lab.hops(END), [(A, Some(500))]);
            }
            change(&mut lab, false);
            lab.settle();
            lab.pass(Btime::ZERO);
            let view = &lab.speaker.tunnels()[0];
            assert!(view.active.is_none() && view.next.is_none() && view.attempt_at.unwrap() > lab.now);
            lab.log();
            change(&mut lab, true);
            lab.settle();
            lab.pass(Btime::ZERO);
        }
    }
}

/// The new LSP takes over at once when the old one fails while it waits.
#[test]
fn failure_before_the_switch() {
    let mut lab = with_tunnel(|_| {});
    let old = lab.path(A);
    lab.label(A, 1, old, 500);
    lab.set_tunnel(1, Some(|o: &mut TunnelOptions| o.bandwidth = 5.0), None);
    let new = lab.path(A);
    lab.label(A, 1, new, 501);
    lab.error(A, old, Error::PREEMPTED);
    assert_eq!(lab.hops(END), [(A, Some(501))]);
    // Also while it is not complete
    lab.set_tunnel(1, Some(|o: &mut TunnelOptions| o.bandwidth = 6.0), None);
    let last = lab.speaker.tunnels()[0].next.as_ref().unwrap().1.sender.lsp;
    lab.error(A, new, Error::PREEMPTED);
    assert_eq!(lab.hops(END).len(), 0);
    lab.label(A, 1, last, 502);
    assert_eq!(lab.hops(END), [(A, Some(502))]);
    // The end of the new one leaves the old one alone (RFC 3209 2.5).
    lab.set_tunnel(1, Some(|o: &mut TunnelOptions| o.bandwidth = 7.0), None);
    let next = lab.speaker.tunnels()[0].next.as_ref().unwrap().1.sender.lsp;
    lab.label(A, 1, next, 503);
    lab.error(A, next, Error::PREEMPTED);
    assert_eq!(lab.hops(END), [(A, Some(502))]);
}

/// A tunnel without steps follows the IGP, with a new LSP beside the old one. Attempts which have failed
/// in this router are repeated when routes change.
#[test]
fn routes() {
    let mut lab = with_tunnel(|_| {});
    let old = lab.path(A);
    lab.label(A, 1, old, 500);
    let all = Prefix::new(Ip4::NONE, 0);
    lab.world.ways.insert(all, (B, false));
    lab.speaker.routes_changed(lab.now, all);
    lab.pass(secs(1));
    assert!(lab.log().iter().all(|m| !m.starts_with("b:")));
    lab.pass(Btime::millis(1100));
    let new = lab.speaker.tunnels()[0].next.as_ref().unwrap().1.sender.lsp;
    lab.label(B, 1, new, 600);
    assert_eq!(lab.hops(END), [(A, Some(500))]);
    lab.pass(secs(8));
    assert_eq!((lab.hops(END), lab.speaker.lsps().len()), (vec![(B, Some(600))], 1));

    // No route at all. The LSP works as long as its reservation is refreshed.
    lab.world.ways.remove(&all);
    lab.speaker.routes_changed(lab.now, all);
    lab.pass(secs(100));
    assert_eq!(lab.hops(END), [(B, Some(600))]);
    lab.pass(secs(60));
    assert_eq!((lab.hops(END).len(), lab.speaker.lsps().len()), (0, 0));
    assert!(lab.reports().iter().any(|r| r.contains("No route to the destination (from 192.0.2.1)")));
    lab.log();
    lab.world.ways.insert(all, (A, false));
    lab.speaker.routes_changed(lab.now, all);
    lab.pass(Btime::millis(2100));
    assert!(lab.log()[0].starts_with("a: Path"));
}

/// Another way of the IGP is not forgotten when it comes during an attempt for a better path which fails.
#[test]
fn routes_during_an_attempt() {
    let mut lab = with_tunnel(|o| o.paths = vec![via("10.0.2.2"), vec![]]);
    let first = lab.path(B);
    lab.error(B, first, Error::NO_ROUTE);
    lab.pass(Btime::ZERO);
    let next = |lab: &Lab| {
        let t = &lab.speaker.tunnels()[0];
        t.next.as_ref().map(|(path, l)| (*path, l.to.unwrap(), l.sender.lsp))
    };
    let (path, hop, lsp) = next(&lab).unwrap();
    assert_eq!((path, hop), (1, A));
    lab.label(A, 1, lsp, 500);
    lab.pass(lab.speaker.tunnels()[0].attempt_at.unwrap() - lab.now);
    let all = Prefix::new(Ip4::NONE, 0);
    lab.world.ways.insert(all, (B, false));
    lab.speaker.routes_changed(lab.now, all);
    lab.pass(secs(3));
    let (path, _, lsp) = next(&lab).unwrap();
    assert_eq!((path, lab.hops(END)), (0, vec![(A, Some(500))]));
    lab.error(B, lsp, Error::NO_ROUTE);
    lab.pass(Btime::ZERO);
    let (path, hop, _) = next(&lab).unwrap();
    assert_eq!((path, hop), (1, B));
}

/// The IGP changes the way of an LSP which is being set up: it begins again there, and that is not a failure.
#[test]
fn routes_during_the_setup() {
    let nowhere = vec![Step::strict(NOWHERE)];
    let mut lab = with_tunnel(|o| o.paths = vec![nowhere.clone(), vec![], nowhere.clone()]);
    let first = lab.path(A);
    lab.reports();
    let all = Prefix::new(Ip4::NONE, 0);
    lab.world.ways.insert(all, (B, false));
    lab.speaker.routes_changed(lab.now, all);
    lab.pass(Btime::millis(2100));
    let log = lab.log();
    assert!(
        log.contains(&format!("a: PathTear {first}")) && log.last().unwrap().starts_with("b: Path "),
        "{log:?}"
    );
    let (path, lsp) = lab.speaker.tunnels()[0].next.clone().unwrap();
    assert_eq!((path, lab.reports()), (1, vec![]));
    lab.label(B, 1, lsp.sender.lsp, 600);
    assert_eq!(lab.hops(END), [(B, Some(600))]);
}

/// Other options come at the very time when a new LSP would get the traffic: they count, not that one.
#[test]
fn options_at_the_switch() {
    let mut lab = with_tunnel(|_| {});
    for (bandwidth, label) in [(1.0, 500), (2.0, 501)] {
        lab.set_tunnel(1, Some(|o: &mut TunnelOptions| o.bandwidth = bandwidth), None);
        let lsp = lab.speaker.tunnels()[0].next.as_ref().unwrap().1.sender.lsp;
        lab.label(A, 1, lsp, label);
    }
    let at = lab.now + secs(5);
    assert_eq!(lab.speaker.next_time().min(at), lab.speaker.next_time());
    // The timer is late.
    lab.now = at;
    lab.set_tunnel(1, Some(|o: &mut TunnelOptions| o.bandwidth = 3.0), None);
    let lsp = lab.speaker.tunnels()[0].next.as_ref().unwrap().1.sender.lsp;
    assert_eq!(lab.hops(END), [(A, Some(500))]);
    lab.label(A, 1, lsp, 502);
    lab.pass(secs(6));
    assert_eq!((lab.hops(END), lab.speaker.tunnels()[0].is_outdated), (vec![(A, Some(502))], false));
}

/// Or a label for the LSP with the old options comes before the timer runs.
#[test]
fn options_before_a_label() {
    let mut lab = with_tunnel(|_| {});
    let old = lab.path(A);
    let options = TunnelOptions { bandwidth: 5.0, ..TunnelOptions::new("test", ip4(END)) };
    lab.speaker.set_tunnel(lab.now, &mut lab.world, 1, Some(options));
    lab.label(A, 1, old, 500);
    assert_eq!(lab.hops(END), []);
    lab.sent();
    lab.pass(Btime::ZERO);
    let (to, m) = lab.one();
    let p = get!(Path, &m);
    assert_eq!((to, Bucket::parse(p.traffic).unwrap().rate), (A, 5.0));
}

/// Each change of a route costs the same, however many tunnels wait.
#[test]
fn many_waiting_tunnels() {
    let mut lab = Lab::new();
    lab.world.ways.clear();
    for id in 1..=2000 {
        let options = TunnelOptions::new("test", Ip4(0xc633_6400 + u32::from(id)));
        lab.speaker.set_tunnel(lab.now, &mut lab.world, id, Some(options));
    }
    lab.speaker.timeout(lab.now, &mut lab.world);
    let start = std::time::Instant::now();
    for i in 0..10_000 {
        lab.speaker.routes_changed(lab.now, Prefix::new(Ip4(0x1400_0000 + (i << 8)), 24));
    }
    assert!(start.elapsed().as_millis() < 1000);
}

/// Tunnels which have failed in this router wait for the first change of a route, and for the next one after
/// another failure.
#[test]
fn many_changes_of_routes() {
    let mut lab = Lab::new();
    lab.world.ways.clear();
    lab.set_tunnel(1, Some(|_: &mut TunnelOptions| {}), None);
    lab.pass(secs(200));
    let net = Prefix::new(ip4("198.51.100.0"), 24);
    for _ in 0..2 {
        let start = lab.now;
        // The next attempt would be later by itself.
        lab.pass(lab.speaker.tunnels()[0].attempt_at.unwrap() - lab.now);
        assert!(lab.speaker.tunnels()[0].attempt_at.unwrap() > lab.now + secs(25), "{start}");
        for _ in 0..3 {
            lab.speaker.routes_changed(lab.now, net);
            lab.pass(Btime::millis(500));
        }
        assert_eq!(lab.speaker.tunnels()[0].attempt_at, Some(lab.now + Btime::millis(500)));
        lab.pass(Btime::millis(500));
        assert!(lab.speaker.tunnels()[0].attempt_at.unwrap() > lab.now + secs(25));
    }
}

/// A router far away had no route to the end. When ours changes, that of the other one probably has changed as well,
/// so the tunnel does not wait for its time.
#[test]
fn route_of_another_router() {
    let mut lab = with_tunnel(|_| {});
    for _ in 0..6 {
        let lsp = lab.path(A);
        lab.error(A, lsp, Error::NO_ROUTE);
        lab.log();
        lab.pass(lab.speaker.tunnels()[0].attempt_at.unwrap() - lab.now);
    }
    let lsp = lab.path(A);
    lab.error(A, lsp, Error::NO_ROUTE);
    lab.log();
    let at = lab.speaker.tunnels()[0].attempt_at.unwrap();
    assert!(at > lab.now + secs(25));
    let change = |lab: &mut Lab, net| lab.speaker.routes_changed(lab.now, net);
    change(&mut lab, host("192.0.2.8"));
    assert_eq!(lab.speaker.tunnels()[0].attempt_at, Some(at));
    change(&mut lab, Prefix::new(ip4("192.0.2.0"), 24));
    lab.pass(secs(2));
    let lsp = lab.path(A);
    // A tunnel which is up has no reason to hurry.
    lab.label(A, 1, lsp, 500);
    change(&mut lab, host(END));
    assert_eq!(lab.speaker.tunnels()[0].attempt_at, None);
}

/// The pause before the next attempt grows with every short life of a tunnel. What has failed before the first one,
/// for example while the IGP was not ready, does not count.
#[test]
fn short_lives() {
    let mut lab = with_tunnel(|_| {});
    let next = |lab: &mut Lab| {
        let pause = lab.speaker.tunnels()[0].attempt_at.unwrap() - lab.now;
        lab.log();
        lab.pass(pause);
        pause.to_ms()
    };
    for _ in 0..6 {
        let lsp = lab.path(A);
        lab.error(A, lsp, Error::NO_ROUTE);
        next(&mut lab);
    }
    for pause in [1000, 2000, 4000] {
        let lsp = lab.path(A);
        lab.label(A, 1, lsp, 500);
        lab.log();
        lab.pass(Btime::millis(500));
        lab.error(A, lsp, Error::PREEMPTED);
        let real = next(&mut lab);
        assert!((pause / 2..=pause * 3 / 2).contains(&real), "{real} instead of {pause}");
    }
}

/// One of two equal ways does not work, for example as the router there does not speak RSVP. The next attempt goes over
/// the other one.
#[test]
fn equal_ways_take_turns() {
    let mut lab = Lab::new();
    lab.world.equal = vec![B];
    lab.set_tunnel(1, Some(|_: &mut TunnelOptions| {}), None);
    for hop in [A, B, A, B] {
        let lsp = lab.path(hop);
        lab.error(hop, lsp, Error::NO_ROUTE);
        lab.log();
        lab.pass(lab.speaker.tunnels()[0].attempt_at.unwrap() - lab.now);
    }
    let lsp = lab.path(A);
    lab.label(A, 1, lsp, 500);
    lab.pass(secs(11));
    lab.log();
    // Also when one has worked for a while
    lab.error(A, lsp, Error::PREEMPTED);
    lab.log();
    lab.pass(Btime::ZERO);
    let lsp = lab.path(B);
    lab.label(B, 1, lsp, 600);
    assert_eq!(lab.hops(END), [(B, Some(600))]);
}

/// Several tunnels to one router are one route with weights.
#[test]
fn weights() {
    let mut lab = Lab::new();
    let weights = |lab: &Lab| -> Vec<u8> {
        lab.world.paths.get(&ip4(END)).map_or(vec![], |hops| hops.iter().map(|h| h.weight).collect())
    };
    let mut add = |id: u16, bandwidth: f32| {
        lab.set_tunnel(id, Some(|o: &mut TunnelOptions| o.bandwidth = bandwidth), None);
        let t = &lab.speaker.tunnels()[usize::from(id) - 1];
        let lsp = t.next.as_ref().unwrap().1.sender.lsp;
        lab.label(A, id, lsp, 500 + u32::from(id));
        weights(&lab)
    };
    assert_eq!(add(1, 1000.0), [0]);
    assert_eq!(add(2, 3000.0), [0, 2]);
    assert_eq!(add(3, 0.0), [0, 2, 0]);
    assert_eq!(add(4, 256_000.0), [0, 2, 0, 255]);
    assert_eq!(add(5, 2_560_000.0), [0, 0, 0, 25, 255]);
}

/// Recorded routes become too large somewhere: the ingress does not want them any more (RFC 3209 4.4.3).
#[test]
fn routes_too_large() {
    for error in [Error::RECORD_TOO_LARGE, Error::RECORD_NOTIFICATION] {
        let mut lab = with_tunnel(|_| {});
        let lsp = lab.path(A);
        lab.label(A, 1, lsp, 500);
        lab.error(A, lsp, error);
        let (_, m) = lab.one();
        assert_eq!(get!(Path, &m).record, None);
        assert_eq!(lab.hops(END).len(), 1);
        // Nor do later LSPs, until the options change.
        lab.error(A, lsp, Error::PREEMPTED);
        lab.log();
        lab.pass(secs(2));
        assert_eq!(get!(Path, &lab.sent()[0].1).record, None);
        lab.set_tunnel(1, Some(|o: &mut TunnelOptions| o.setup = 3), None);
        let sent = lab.sent();
        assert!(get!(Path, &sent.last().unwrap().1).record.is_some());
    }
}

/// The ingress confirms a reservation (RFC 2205 3.1.9).
#[test]
fn confirmation() {
    let mut lab = with_tunnel(|_| {});
    let lsp = lab.path(A);
    let resv = resv_of(&lab, A, 1, lsp, 500, 1000.0);
    let receiver = ip4(END);
    lab.receive(A, &Resv { confirm: Some(receiver), ..get!(Resv, &resv) }.encode());
    let (to, m) = lab.one();
    let c = get!(ResvConf, &m);
    assert_eq!((to, c.confirm, c.error.node, c.filters[0].sender.lsp), (A, receiver, ip4(WE), lsp));
}

/// LSP IDs go round and leave out those which are in use.
#[test]
fn lsp_ids() {
    let mut lab = with_tunnel(|_| {});
    let first = lab.path(A);
    lab.label(A, 1, first, 500);
    let mut last = first;
    for i in 0..70_000u32 {
        let change = |o: &mut TunnelOptions| o.bandwidth = if i % 2 == 0 { 1.0 } else { 2.0 };
        lab.set_tunnel(1, Some(change), None);
        lab.sent.clear();
        let id = lab.speaker.tunnels()[0].next.as_ref().unwrap().1.sender.lsp;
        assert_ne!(id, first);
        let step = id.wrapping_sub(last);
        assert!(step == 1 || step == 2 && last.wrapping_add(1) == first, "{id} after {last}");
        last = id;
    }
}
