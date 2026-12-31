//! Neighbors which send any messages in any order, right and wrong ones. The speaker is compared
//! with a simple model: labels which it should have from them, and labels which they should have
//! from it.

use super::*;

struct Random(u64);
impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % n
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

const NETS: u32 = 6;
fn class(i: u32) -> NetAddr {
    NetAddr::ip4(Ip4(0x0b00_0000 + (i << 8)), if i == 5 { 24 } else { 32 })
}

/// A neighbor as it should be.
#[derive(Default)]
struct Peer {
    conn: Option<ConnId>,
    /// Labels which it has announced.
    announced: BTreeMap<NetAddr, u32>,
    /// Labels which it has from the speaker, and withdrawn ones without an answer.
    knows: BTreeMap<NetAddr, u32>,
    withdrawn: Vec<(NetAddr, u32)>,
    /// It has given these back by itself. Has it asked for them since then, or are they new ones?
    returned: BTreeMap<NetAddr, bool>,
    requests: Vec<u32>,
}

struct Test {
    lab: Lab,
    /// Path vectors are checked.
    detects_loops: bool,
    random: Random,
    peers: Vec<Peer>,
    routes: Vec<Option<Route>>,
    log: Vec<String>,
}

impl Test {
    fn new(seed: u64) -> Test {
        let mut random = Random(seed);
        let path_limit = random.chance(30).then_some(5);
        let options = crate::Options { path_limit, max_classes: 5, ..Lab::options() };
        let mut lab = Lab::with(options);
        if random.chance(30) {
            lab.outside = Outside::new(100..103);
        }
        (1..=3).for_each(|k| lab.hello(k));
        let routes = vec![None; NETS as usize];
        let mut test =
            Test { lab, detects_loops: path_limit.is_some(), random, peers: vec![], routes, log: vec![] };
        test.peers.resize_with(3, Peer::default);
        test
    }

    fn connect(&mut self, i: usize) {
        let k = i as u32 + 1;
        let Lab { connects, closed, .. } = &mut self.lab;
        connects.retain(|(conn, _)| !closed.contains(conn));
        let Some(at) = connects.iter().rposition(|(_, to)| *to == transport(k)) else {
            return self.lab.pass_with_hellos(5, &[1, 2, 3]);
        };
        let (conn, _) = connects.swap_remove(at);
        self.lab.speaker.connected(self.lab.now, conn);
        let restart = self.random.chance(50).then_some(Restart { reconnect: 300_000, recovery: 300_000 });
        let init = Body::Init(Init { restart, ..self.lab.init() });
        self.lab.send_all(conn, k, &[init, Body::KeepAlive, addresses(false, &[gateway(k)])]);
        self.peers[i] = Peer { conn: Some(conn), ..Peer::default() };
        self.log.push(format!("neighbor {k} connects"));
    }

    fn random_message(&mut self, i: usize) -> LabelMessage {
        let kind = [
            LabelKind::Mapping,
            LabelKind::Mapping,
            LabelKind::Withdraw,
            LabelKind::Release,
            LabelKind::Request,
            LabelKind::Abort,
        ][self.random.below(6)];
        let net = class(self.random.below(NETS as usize) as u32);
        let known = self.peers[i].knows.get(&net).copied();
        let label = match kind {
            LabelKind::Mapping => Some([3, 1000, 1001, 1002][self.random.below(4)]),
            LabelKind::Withdraw => [None, Some(1000), Some(1001), Some(3)][self.random.below(4)],
            LabelKind::Release => [None, known, known, Some(100)][self.random.below(4)],
            LabelKind::Request | LabelKind::Abort => None,
        };
        let fec = match kind {
            LabelKind::Withdraw | LabelKind::Release if self.random.chance(10) => Fec::All,
            LabelKind::Withdraw | LabelKind::Release | LabelKind::Request if self.random.chance(10) => {
                Fec::Family(Family::Ip4)
            }
            _ => net.into(),
        };
        let mut m = LabelMessage::new(kind, fec, label);
        if kind == LabelKind::Mapping {
            m.hops = [None, Some(0), Some(1), Some(7), Some(255)][self.random.below(5)];
            m.path = match self.random.below(4) {
                0 => Some(vec![id(OURS), 7]),
                1 => Some(vec![7; 1 + self.random.below(6)]),
                _ => None,
            };
        }
        if kind == LabelKind::Abort {
            let ids = &self.peers[i].requests;
            m.request = Some(if ids.is_empty() { 5 } else { ids[self.random.below(ids.len())] });
        }
        m
    }
    /// What the message means for the labels.
    fn note(&mut self, i: usize, m: &LabelMessage) {
        let detects = self.detects_loops;
        let is_full = self.lab.speaker.classes().count() >= 5;
        let peer = &mut self.peers[i];
        let is_meant = |net: &NetAddr| match &m.fec {
            Fec::Nets(nets) => nets.contains(net),
            _ => true,
        };
        match m.kind {
            LabelKind::Mapping => {
                let path = m.path.as_deref().unwrap_or(&[]);
                let is_loop = m.hops == Some(255) || detects && (path.len() >= 5 || path.contains(&id(OURS)));
                let Fec::Nets(nets) = &m.fec else { return };
                for net in nets {
                    if is_loop || is_full && self.lab.speaker.class(net).is_none() {
                        peer.announced.remove(net);
                    } else {
                        peer.announced.insert(net.clone(), m.label.unwrap());
                    }
                }
            }
            LabelKind::Withdraw => {
                peer.announced.retain(|net, l| !is_meant(net) || m.label.is_some_and(|label| label != *l));
            }
            LabelKind::Release => {
                let has_label = |l: u32| m.label.is_none_or(|label| label == l);
                let gone: Vec<_> = peer.knows.iter().filter(|(n, l)| is_meant(n) && has_label(**l)).collect();
                let gone: Vec<NetAddr> = gone.into_iter().map(|(n, _)| n.clone()).collect();
                for net in gone {
                    peer.knows.remove(&net);
                    peer.returned.insert(net, false);
                }
                // This also answers withdrawals.
                peer.withdrawn.retain(|(net, l)| !is_meant(net) || !has_label(*l));
            }
            // Who is the next hop is refused and has to ask again.
            LabelKind::Request => {
                let router = id(i as u32 + 1);
                let is_it = |s: &HopState| match s {
                    HopState::Labelled { router: r, .. } | HopState::NoLabel { router: r } => *r == router,
                    _ => false,
                };
                let speaker = &self.lab.speaker;
                let is_next_hop = |net: &NetAddr| {
                    speaker.class(net).is_some_and(|c| c.next_hops.iter().any(|(_, s)| is_it(s)))
                };
                let is_typed = matches!(m.fec, Fec::Family(_));
                for (net, is_asked) in &mut peer.returned {
                    *is_asked |= is_meant(net) && (is_typed || !is_next_hop(net));
                }
            }
            LabelKind::Abort => {}
        }
    }
    /// Labels which the speaker has sent.
    fn hear(&mut self) {
        for (conn, m) in std::mem::take(&mut self.lab.sent) {
            let Some(peer) = self.peers.iter_mut().find(|p| p.conn == Some(conn)) else { continue };
            let Body::Label(m) = m.body else { continue };
            let Fec::Nets(nets) = &m.fec else { continue };
            let net = &nets[0];
            match (m.kind, m.label) {
                (LabelKind::Mapping, Some(label)) => {
                    let is_waiting = peer.withdrawn.iter().any(|(n, _)| n == net);
                    assert!(
                        !is_waiting,
                        "a new label before the old one was released\n{}",
                        self.log.join("\n")
                    );
                    let is_wanted = peer.returned.remove(net).unwrap_or(true);
                    assert!(
                        is_wanted || m.request.is_some(),
                        "{net} was not wanted\n{}",
                        self.log.join("\n")
                    );
                    peer.knows.insert(net.clone(), label);
                }
                (LabelKind::Withdraw, Some(label)) => {
                    // Also one which it has given back by itself.
                    let known = peer.knows.remove(net);
                    let was_returned = peer.returned.remove(net).is_some();
                    let is_right = known == Some(label) || known.is_none() && was_returned;
                    assert!(is_right, "{net} {known:?}\n{}", self.log.join("\n"));
                    peer.withdrawn.push((net.clone(), label));
                }
                _ => {}
            }
        }
        // A class without a route is forgotten, also that somebody did not want it. Who does not read will
        // hear later that the label was withdrawn.
        let Lab { speaker, blocked, .. } = &self.lab;
        for peer in &mut self.peers {
            let is_blocked = peer.conn.is_some_and(|c| blocked.contains(&c));
            peer.returned.retain(|net, is_wanted| {
                let has_label = speaker.class(net).is_some_and(|c| c.label.is_some());
                *is_wanted |= !has_label;
                has_label || is_blocked
            });
        }
    }

    fn step(&mut self) {
        let i = self.random.below(3);
        let k = i as u32 + 1;
        match (self.random.below(20), self.peers[i].conn) {
            (0, Some(conn)) => {
                self.log.push(format!("neighbor {k} is lost"));
                self.lab.speaker.closed(self.lab.now, conn);
                self.lab.settle();
                self.peers[i] = Peer::default();
            }
            (_, None) => self.connect(i),
            (1..=5, _) => {
                let r = self.random.below(NETS as usize);
                let route = match self.random.below(4) {
                    0 => None,
                    1 => Some(Route::Local),
                    _ => {
                        let first = 1 + self.random.below(4) as u32;
                        Some(via(&[first, 1 + first % 4][..1 + self.random.below(2)]))
                    }
                };
                self.log.push(format!("route to {}: {route:?}", class(r as u32)));
                self.lab.speaker.set_route(&class(r as u32), route.as_ref());
                self.routes[r] = route;
                self.lab.settle();
            }
            (6..=9, Some(conn)) => {
                // The answer to a withdrawal
                if let Some((net, label)) = self.peers[i].withdrawn.pop() {
                    self.log.push(format!("neighbor {k} releases {net} {label}"));
                    let m = LabelMessage::new(LabelKind::Release, net.into(), Some(label));
                    self.lab.send_label(conn, k, m);
                }
            }
            (10, Some(conn)) => {
                let status = Status::ALL[self.random.below(Status::ALL.len())];
                if !status.is_fatal() {
                    let mut n = Notification::from(Event::from(status));
                    n.event.message = self.random.below(30) as u32;
                    self.lab.send(conn, k, Body::Notification(n));
                }
            }
            (11, _) => {
                self.lab.pass_with_hellos(3, &[1, 2, 3]);
            }
            // Its socket has no space, or has some again.
            (12, Some(conn)) => {
                let is_blocked = self.lab.blocked.contains(&conn);
                self.log.push(format!("neighbor {k} reads: {is_blocked}"));
                match is_blocked {
                    true => self.unblock(conn),
                    false => self.lab.blocked.push(conn),
                }
            }
            (_, Some(conn)) => {
                let m = self.random_message(i);
                self.log.push(format!("neighbor {k}: {}", short(&Body::Label(m.clone())).unwrap()));
                self.note(i, &m);
                let is_request = m.kind == LabelKind::Request;
                let id = self.lab.send_label(conn, k, m);
                if is_request {
                    self.peers[i].requests.push(id);
                }
            }
        }
        self.keep_alive();
        self.hear();
        self.check();
    }
    fn unblock(&mut self, conn: ConnId) {
        self.lab.blocked.retain(|c| *c != conn);
        self.lab.write(conn);
        self.lab.settle();
    }
    fn keep_alive(&mut self) {
        for i in 0..3 {
            if let Some(conn) = self.peers[i].conn {
                if self.lab.state(i as u32 + 1) == Some(State::Operational) {
                    self.lab.send(conn, i as u32 + 1, Body::KeepAlive);
                } else {
                    self.peers[i] = Peer::default();
                }
            }
        }
    }
    /// The speaker has the labels of neighbors which it should have.
    fn check(&self) {
        for (i, peer) in self.peers.iter().enumerate() {
            let router = id(i as u32 + 1);
            let is_restarting =
                self.lab.speaker.neighbors().any(|n| n.router == router && n.stale_until.is_some());
            if is_restarting {
                continue;
            }
            for c in (0..NETS).map(class) {
                let labels = self.lab.speaker.class(&c).map_or(vec![], |c| c.labels);
                let label = labels.iter().find(|(r, _)| *r == router).map(|(_, l)| *l);
                assert_eq!(label, peer.announced.get(&c).copied(), "{c} {i}\n{}", self.log.join("\n"));
            }
        }
    }
    /// Everybody answers. Then neighbors have all labels, and without routes nothing is left.
    fn finish(&mut self) {
        for conn in self.lab.blocked.clone() {
            self.unblock(conn);
        }
        self.hear();
        for i in 0..3 {
            while let (Some((net, label)), Some(conn)) = (self.peers[i].withdrawn.pop(), self.peers[i].conn) {
                self.lab.send_label(
                    conn,
                    i as u32 + 1,
                    LabelMessage::new(LabelKind::Release, net.into(), Some(label)),
                );
                self.hear();
            }
        }
        self.lab.pass_with_hellos(10, &[1, 2, 3]);
        self.hear();
        for peer in self.peers.iter().filter(|p| p.conn.is_some()) {
            for c in (0..NETS).map(class) {
                let label = self.lab.speaker.class(&c).and_then(|c| c.label);
                // It has not asked for it, or has aborted that.
                let label = label.filter(|_| !peer.returned.contains_key(&c));
                assert_eq!(peer.knows.get(&c).copied(), label, "{c}\n{}", self.log.join("\n"));
            }
        }
        for i in 0..3 {
            if let Some(conn) = self.peers[i].conn {
                self.lab.send(conn, i as u32 + 1, notification(Status::SHUTDOWN));
            }
        }
        (0..NETS).for_each(|r| self.lab.speaker.set_route(&class(r), None));
        self.lab.settle();
        // Labels of neighbors which could have been restarting are kept for this time.
        self.lab.pass(secs(130));
        assert_eq!(self.lab.speaker.classes().count(), 0, "{}", self.log.join("\n"));
        assert_eq!((self.lab.outside.labels_in_use(), self.lab.speaker.neighbors().count()), (0, 0));
        assert!(self.lab.outside.entries.is_empty() && self.lab.outside.paths.is_empty());
    }
}

#[test]
fn random_messages() {
    let number =
        |name: &str, default: u64| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
    let seed = number("SEED", 0);
    for s in seed..seed + number("COUNT", 100) {
        let mut test = Test::new(s);
        (0..300).for_each(|_| test.step());
        test.finish();
    }
}

/// Damaged messages: some are refused, some end the session, and others mean something else.
#[test]
fn damaged_messages() {
    let mut ends = 0;
    for seed in 0..40 {
        let mut test = Test::new(seed);
        for r in 0..NETS {
            test.lab.speaker.set_route(&class(r), Some(&via(&[1 + r % 3])));
        }
        for _ in 0..300 {
            let i = test.random.below(3);
            let k = i as u32 + 1;
            let Some(conn) = test.peers[i].conn.filter(|_| test.lab.state(k) == Some(State::Operational))
            else {
                test.connect(i);
                continue;
            };
            let body = Body::Label(test.random_message(i));
            let mut data = datagram(LdpId::platform(id(k)), &body);
            for _ in 0..1 + test.random.below(2) {
                // Behind the lengths in most cases
                let first = if test.random.chance(10) { 0 } else { 18 };
                let at = first + test.random.below(data.len() - first);
                data[at] ^= 1 << test.random.below(8);
            }
            test.lab.speaker.receive(test.lab.now, conn, &data);
            test.lab.settle();
            if test.lab.state(k) != Some(State::Operational) {
                test.peers[i] = Peer::default();
                ends += 1;
            }
        }
        (1..=3).for_each(|k| test.lab.speaker.set_interface(test.lab.now, k, None));
        (0..NETS).for_each(|r| test.lab.speaker.set_route(&class(r), None));
        test.lab.settle();
        test.lab.pass(secs(130));
        assert_eq!((test.lab.speaker.classes().count(), test.lab.outside.labels_in_use()), (0, 0));
    }
    assert!(ends > 100, "{ends}");
}
