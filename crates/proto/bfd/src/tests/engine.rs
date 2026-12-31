//! Sessions with real sockets on the loopback interface. The other side is a
//! pair of sockets in the hands of the test.

use super::{header, key, unleak};
use crate::engine::{Engine, Event, Listen, Params, Path, Report};
use crate::packet::{AuthType, Flags, Header, TxAuth};
use crate::session::Options;
use crate::socket::{new_batch, RxKey, TxOptions};
use bird_core::bfd::BfdState::{self, *};
use bird_core::lib::{Btime, IpAddr};
use bird_core::log::{log_capture, Level};
use bird_core::sys::sock::{self, Af, Endpoint, IfRef, SkFlags, SockKind, SockSpec};
use bird_core::sys::testns::cmd;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;

fn ip(s: &str) -> IpAddr {
    IpAddr::parse(s).unwrap()
}
fn lo() -> Option<IfRef> {
    Some(IfRef { name: "lo".into(), index: 1 })
}
fn direct(local: &str, addr: &str) -> Path {
    Path { addr: ip(addr), local: ip(local), iface: lo(), is_ptp: false, vrf: None }
}
fn multihop(local: &str, addr: &str) -> Path {
    Path { iface: None, ..direct(local, addr) }
}
fn params(session: Options) -> Params {
    Params { session, tx: TxOptions { ttl: Some(255), ..TxOptions::default() }, min_ttl: 255 }
}
fn multihop_params() -> Params {
    Params { session: Options::default(), tx: TxOptions::default(), min_ttl: 0 }
}

struct Peer {
    addr: IpAddr,
    port: u16,
    rx: OwnedFd,
}

impl Peer {
    fn new(addr: &str, port: u16) -> Peer {
        let mut s = SockSpec::new(SockKind::Udp, Af::Ip4);
        s.saddr = ip(addr);
        s.sport = port;
        s.flags = SkFlags::BIND | SkFlags::TTL_RX;
        Peer { addr: ip(addr), port, rx: sock::open(&mut s).unwrap().fd }
    }
    fn send(&self, to: &str, ttl: u8, data: &[u8]) {
        let mut s = SockSpec::new(SockKind::Udp, Af::Ip4);
        (s.saddr, s.ttl, s.flags) = (self.addr, Some(ttl), SkFlags::BIND);
        let tx = sock::open(&mut s).unwrap().fd;
        let to = Endpoint::new(ip(to), self.port, 0);
        sock::send_datagram(tx.as_fd(), Af::Ip4, data, &to, None).unwrap();
    }
    /// Source port of all packets received until now.
    fn received_port(&self) -> u16 {
        let mut buf = [0; 100];
        let received = std::iter::from_fn(|| sock::recv_datagram(self.rx.as_fd(), &mut buf).ok());
        let mut ports: Vec<_> = received.map(|(_, info)| info.fport).collect();
        ports.dedup();
        assert_eq!(ports.len(), 1, "{ports:?}");
        ports[0]
    }
    /// Packets received until now.
    fn received(&self) -> Vec<Header> {
        let mut buf = [0; 100];
        let mut list = vec![];
        while let Ok((n, info)) = sock::recv_datagram(self.rx.as_fd(), &mut buf) {
            assert!((49152..=65535).contains(&info.fport), "source port {}", info.fport);
            assert_eq!(info.ttl == 255, self.port == 3784);
            list.push(Header::parse(&buf[..n]).unwrap().0);
        }
        list
    }
}

struct Lab {
    e: Engine,
    now: Btime,
    events: Receiver<Event>,
}

fn all_kinds() -> Listen {
    let kinds = vec![(Af::Ip4, false), (Af::Ip4, true), (Af::Ip6, false), (Af::Ip6, true)];
    Listen { kinds, ..Listen::default() }
}

impl Lab {
    fn new() -> Lab {
        let (tx, events) = channel();
        let mut e = Engine::new("bfd1", 0, None, Box::new(move |ev| _ = tx.send(ev)));
        let now = Btime::secs(1000);
        e.listen(now, all_kinds());
        assert_eq!(e.socket_errors(), Vec::<String>::new());
        Lab { e, now, events }
    }
    fn read(&mut self, sockets: &[(RxKey, Arc<OwnedFd>)]) {
        let mut batch = new_batch();
        for (key, fd) in sockets {
            while self.e.read(self.now, key, fd, &mut batch) {}
        }
    }
    /// Do what the thread would do now.
    fn step(&mut self) {
        let sockets = self.e.descriptors();
        self.read(&sockets);
        if self.e.run_timers(self.now) {
            self.check_suspects();
        }
    }
    fn check_suspects(&mut self) {
        let sockets = self.e.suspect_sockets();
        self.read(&sockets);
        self.e.check_suspects(self.now);
    }
    fn wait(&mut self, ms: i64) {
        for _ in 0..ms / 10 {
            self.now += Btime::millis(10);
            self.step();
        }
    }
    /// States reported since the last call.
    fn states(&mut self) -> Vec<BfdState> {
        let state = |ev| match ev {
            Event::State(_, r) => Some(r.state),
            Event::Stopped => None,
        };
        self.events.try_iter().filter_map(state).collect()
    }
    /// Establish a session with a neighbor whose discriminator is 77.
    fn bring_up(&mut self, id: u32, peer: &Peer, to: &str) {
        peer.send(to, 255, &header(Down, 0).build(None));
        self.step();
        peer.send(to, 255, &header(Init, id).build(None));
        self.step();
        assert_eq!(self.states(), [Init, Up]);
        peer.received();
    }
}

bird_core::sys::netns_tests! {
    fn session_and_its_end() {
        cmd("ip link set lo up");
        let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 3784));
        let id = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(Options::default()));
        lab.step();
        let first = peer.received();
        assert_eq!(first.len(), 1);
        assert_eq!((first[0].state, first[0].my_disc, first[0].your_disc), (Down, id, 0));
        assert_eq!((first[0].des_min_tx_int, first[0].req_min_rx_int), (1_000_000, 10_000));
        lab.bring_up(id, &peer, "127.0.0.2");
        lab.wait(200);
        let p = *peer.received().last().unwrap();
        assert_eq!((p.state, p.your_disc, p.des_min_tx_int), (Up, 77, 100_000));

        // The end is announced several times and then forgotten.
        lab.e.remove(lab.now, id);
        lab.wait(1000);
        let last = peer.received();
        assert_eq!(last.len(), 3);
        assert!(last.iter().all(|p| (p.state, p.diag, p.your_disc) == (AdminDown, 7, 77)));
        assert!(lab.e.view(id).is_none());
        assert_eq!(lab.states(), []);

        // More of them, but only one per second, are sent when the neighbor would find out later.
        let slow = Options { min_tx_int: 1_000_000, multiplier: 3, ..Options::default() };
        let id = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(slow.clone()));
        lab.bring_up(id, &peer, "127.0.0.2");
        lab.e.remove(lab.now, id);
        lab.wait(2900);
        assert_eq!(peer.received().len(), 6);
        assert!(lab.e.view(id).is_some());
        lab.wait(200);
        assert!(lab.e.view(id).is_none());
        // There is a limit, as protocols wait for that.
        let id = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(Options { multiplier: 255, ..slow }));
        lab.bring_up(id, &peer, "127.0.0.2");
        lab.e.remove(lab.now, id);
        lab.wait(5100);
        assert!(lab.e.view(id).is_none());
        peer.received();

        // A neighbor which has reacted already does not get more packets.
        let id = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(Options::default()));
        lab.bring_up(id, &peer, "127.0.0.2");
        assert!(lab.e.stop(lab.now));
        lab.step();
        assert_eq!(lab.events.try_iter().count(), 0);
        peer.send("127.0.0.2", 255, &Header { diag: 3, ..header(Down, id) }.build(None));
        lab.step();
        assert_eq!(peer.received().len(), 1);
        lab.wait(50);
        assert_eq!(lab.events.try_iter().collect::<Vec<_>>(), [Event::Stopped]);
        assert_eq!(peer.received().len(), 0);

        // Nobody has to be told about a session without a neighbor.
        lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(Options::default()));
        assert!(!lab.e.stop(lab.now));
    }

    /// A session which is requested again soon after its end.
    fn session_replaced() {
        cmd("ip link set lo up");
        // The thread may have had time to say that the old session ends, or not.
        for has_time in [true, false] {
            let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 3784));
            let path = direct("127.0.0.2", "127.0.0.3");
            let old = lab.e.add(lab.now, path.clone(), params(Options::default()));
            lab.bring_up(old, &peer, "127.0.0.2");
            lab.e.remove(lab.now, old);
            if has_time {
                lab.step();
            }
            let new = lab.e.add(lab.now, path, params(Options::default()));
            assert_ne!(old, new);
            assert!(lab.e.view(old).is_none());
            lab.wait(1000);
            let sent = peer.received();
            assert_eq!((sent[0].state, sent[0].my_disc), (AdminDown, old));
            assert!(sent.len() > 1 && sent[1..].iter().all(|p| p.my_disc == new && p.state == Down));
        }
    }

    /// A neighbor which asks for a packet per hour, and then for a hundred per second.
    fn intervals_changed_often() {
        cmd("ip link set lo up");
        let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 3784));
        let id = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(Options::default()));
        lab.bring_up(id, &peer, "127.0.0.2");
        for _ in 0..1500 {
            for int in [3_600_000_000, 10_000] {
                let h = Header { des_min_tx_int: int, req_min_rx_int: int, ..header(Up, id) };
                peer.send("127.0.0.2", 255, &h.build(None));
                lab.wait(20);
            }
        }
        assert!(lab.e.timer_count() < 100, "{}", lab.e.timer_count());
        // Nothing is forgotten with old items.
        peer.received();
        lab.wait(1000);
        assert!(!peer.received().is_empty());
        assert_eq!(lab.states(), [Down]);
    }

    /// Every packet which is not valid is refused for the right reason.
    fn refused_packets() {
        cmd("ip link set lo up");
        let auth = Options { auth_type: AuthType::KeyedMd5, passwords: vec![key(1, "a")].into(), ..Options::default() };
        type Case<'a> = (&'a str, u16, u8, &'a dyn Fn(u32) -> Vec<u8>, &'a str);
        let h = |state, id| header(state, id).build(None).to_vec();
        let cases: &[Case] = &[
            ("127.0.0.3", 3784, 254, &|id| h(Up, id), "Bad packet from 127.0.0.3 - wrong TTL (254)"),
            ("127.0.0.3", 3784, 255, &|_| vec![0x20; 10], "Bad packet from 127.0.0.3 - too short (10)"),
            ("127.0.0.3", 3784, 255, &|id| h(Up, id ^ 1), "Bad packet from 127.0.0.3 - unknown session id (ID)"),
            // The multihop port has no check of TTL.
            ("127.0.0.3", 4784, 64, &|id| h(Up, id), "Bad packet from 127.0.0.3 - session of another type (ID)"),
            ("127.0.0.3", 3784, 255, &|_| h(Init, 0), "Bad packet from 127.0.0.3 - invalid init state (2)"),
            ("127.0.0.4", 3784, 255, &|_| h(Down, 0), "Packet from 127.0.0.4 does not belong to any session"),
            ("127.0.0.3", 4784, 255, &|_| h(Down, 0), "Packet from 127.0.0.3 does not belong to any session"),
        ];
        for (from, port, ttl, data, expected) in cases {
            let peer = Peer::new("127.0.0.3", 3784);
            let mut lab = Lab::new();
            let id = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(Options::default()));
            lab.bring_up(id, &peer, "127.0.0.2");
            Peer::new(from, *port).send("127.0.0.2", *ttl, &data(id));
            let ((), log) = log_capture(|| lab.step());
            let expected = expected.replace("(ID)", &format!("({})", if expected.contains("unknown") { id ^ 1 } else { id }));
            assert_eq!(log, [(Level::Remote, format!("bfd1: {expected}"))]);
            assert_eq!(lab.states(), []);
        }

        let mut lab = Lab::new();
        let peer = Peer::new("127.0.0.3", 3784);
        lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(auth));
        peer.send("127.0.0.2", 255, &h(Down, 0));
        let bad = key(1, "b");
        peer.send("127.0.0.2", 255, &header(Down, 0).build(Some(&TxAuth { ty: AuthType::KeyedMd5, key: &bad, csn: 1 })));
        let ((), log) = log_capture(|| lab.step());
        let texts = ["authentication method mismatch (0)", "wrong authentication code (1)"];
        assert_eq!(log, texts.map(|t| (Level::Auth, format!("bfd1: Authentication failed for 127.0.0.3 - {t}"))));
        assert_eq!(lab.states(), []);
        // There are not too many messages.
        (0..50).for_each(|_| peer.send("127.0.0.2", 255, &h(Down, 0)));
        let ((), log) = log_capture(|| lab.step());
        assert!(log.len() <= 5, "{log:?}");
    }

    /// Packets with a lower TTL are accepted for sessions which want them.
    fn session_without_ttl_security() {
        cmd("ip link set lo up");
        let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 3784));
        let lax = Params { min_ttl: 0, ..params(Options::default()) };
        let a = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), lax);
        lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.4"), params(Options::default()));
        let down = header(Down, 0).build(None);
        peer.send("127.0.0.2", 64, &down);
        // Kept, as packets to it would come back to the engine otherwise.
        let other = Peer::new("127.0.0.4", 3784);
        other.send("127.0.0.2", 64, &down);
        let ((), log) = log_capture(|| lab.step());
        assert_eq!(log, [(Level::Remote, "bfd1: Bad packet from 127.0.0.4 - wrong TTL (64)".into())]);
        assert_eq!(lab.states(), [Init]);
        // When the option changes, so does the check.
        lab.e.configure(lab.now, a, params(Options::default()));
        peer.send("127.0.0.2", 64, &header(Init, a).build(None));
        let ((), log) = log_capture(|| lab.step());
        assert_eq!(log, [(Level::Remote, "bfd1: Bad packet from 127.0.0.3 - wrong TTL (64)".into())]);
    }

    /// Two paths to one router.
    fn multihop_sessions() {
        cmd("ip link set lo up");
        let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 4784));
        let a = lab.e.add(lab.now, multihop("127.0.0.1", "127.0.0.3"), multihop_params());
        let b = lab.e.add(lab.now, multihop("127.0.0.2", "127.0.0.3"), multihop_params());
        peer.send("127.0.0.2", 60, &header(Down, 0).build(None));
        lab.step();
        let state = |lab: &Lab, id| lab.e.view(id).unwrap().session.loc_state;
        assert_eq!((state(&lab, a), state(&lab, b)), (Down, Init));
        peer.send("127.0.0.1", 60, &Header { my_disc: 78, ..header(Down, 0) }.build(None));
        lab.step();
        assert_eq!((state(&lab, a), state(&lab, b)), (Init, Init));
        for _ in 0..10 {
            peer.send("127.0.0.1", 60, &Header { my_disc: 78, ..header(Down, 0) }.build(None));
            peer.send("127.0.0.2", 60, &header(Down, 0).build(None));
            lab.wait(100);
        }
        let mut ids: Vec<_> = peer.received().iter().filter(|p| p.state == Init).map(|p| (p.my_disc, p.your_disc)).collect();
        ids.sort_unstable();
        ids.dedup();
        let mut expected = [(a, 78), (b, 77)];
        expected.sort_unstable();
        assert_eq!(ids, expected);

        // A packet to another address belongs to a session when there is just one
        // which has no neighbor yet.
        let mut lab = Lab::new();
        let a = lab.e.add(lab.now, multihop("127.0.0.1", "127.0.0.3"), multihop_params());
        peer.send("127.0.0.2", 60, &header(Down, 0).build(None));
        lab.step();
        assert_eq!(state(&lab, a), Init);
        peer.send("127.0.0.2", 60, &Header { my_disc: 78, ..header(Down, 0) }.build(None));
        let ((), log) = log_capture(|| lab.step());
        assert_eq!(log, [(Level::Remote, "bfd1: Packet from 127.0.0.3 does not belong to any session".into())]);
        let limited = Params { min_ttl: 250, ..multihop_params() };
        lab.e.configure(lab.now, a, limited);
        peer.send("127.0.0.1", 249, &header(Init, a).build(None));
        peer.send("127.0.0.1", 250, &header(Init, a).build(None));
        let ((), log) = log_capture(|| lab.step());
        assert_eq!(log, [(Level::Remote, "bfd1: Bad packet from 127.0.0.3 - wrong TTL (249)".into())]);
        assert_eq!(state(&lab, a), Up);

        // Anybody could send this, so it does not end the session.
        lab.states();
        peer.send("127.0.0.1", 255, &Header { my_disc: 78, ..header(Down, 0) }.build(None));
        let ((), log) = log_capture(|| lab.step());
        assert_eq!(log, [(Level::Remote, "bfd1: Bad packet from 127.0.0.3 - mismatched remote id (78)".into())]);
        assert_eq!(lab.states(), []);
    }

    /// A neighbor on a link which has started again does not know our discriminator and has
    /// another one. The session belongs to it anyway (RFC 5881 3).
    fn restarted_neighbor() {
        cmd("ip link set lo up");
        let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 3784));
        let id = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(Options::default()));
        lab.bring_up(id, &peer, "127.0.0.2");
        let restarted = Header { my_disc: 78, ..header(Down, 0) };
        peer.send("127.0.0.2", 254, &restarted.build(None));
        lab.step();
        assert_eq!(lab.states(), []);
        for state in [Down, Init] {
            peer.send("127.0.0.2", 255, &restarted.build(None));
            lab.step();
            assert_eq!(lab.states(), [state]);
        }
        assert_eq!(lab.e.view(id).unwrap().session.rem_id, 78);
    }

    /// The first packet on a point-to-point link may have any source address, but ours are sent
    /// to the configured one (RFC 5881 6).
    fn addresses_on_a_ptp_link() {
        cmd("ip link set lo up");
        let ptp = |addr| Path { is_ptp: true, ..direct("127.0.0.2", addr) };
        let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 3784));
        let other = Peer::new("127.0.0.4", 3784);
        let id = lab.e.add(lab.now, ptp("127.0.0.3"), params(Options::default()));
        let down = |my_disc| Header { my_disc, ..header(Down, 0) }.build(None);
        // Rules for others apply to it, too.
        other.send("127.0.0.2", 254, &down(77));
        lab.step();
        assert_eq!(lab.states(), []);
        lab.bring_up(id, &other, "127.0.0.2");
        lab.wait(100);
        assert!(!peer.received().is_empty());
        assert_eq!(other.received(), []);

        // Somebody else, when the neighbor is known
        let stranger = "bfd1: Packet from 127.0.0.5 does not belong to any session";
        let third = Peer::new("127.0.0.5", 3784);
        third.send("127.0.0.2", 255, &down(78));
        let ((), log) = log_capture(|| lab.step());
        assert_eq!(log, [(Level::Remote, stranger.into())]);
        assert_eq!(lab.states(), []);
        // When it is not heard any more, it may have got another address.
        lab.wait(600);
        assert_eq!(lab.states(), [Down]);
        third.send("127.0.0.2", 255, &down(78));
        lab.step();
        assert_eq!(lab.states(), [Init]);
        lab.wait(600);
        assert_eq!(lab.states(), [Down]);

        // With two sessions, only their addresses can tell them apart.
        let second = lab.e.add(lab.now, ptp("127.0.0.4"), params(Options::default()));
        third.send("127.0.0.2", 255, &down(78));
        lab.step();
        assert_eq!(lab.states(), []);
        other.send("127.0.0.2", 255, &down(79));
        lab.step();
        assert_eq!(lab.e.view(second).unwrap().session.rem_id, 79);
        lab.e.remove(lab.now, id);
        lab.wait(600);
        lab.states();
        third.send("127.0.0.2", 255, &down(80));
        lab.step();
        assert_eq!(lab.e.view(second).unwrap().session.rem_id, 80);
    }

    /// A neighbor for which two addresses of this router are two routers has two sessions, but
    /// there is just one here. The second one does not end it.
    fn neighbor_with_two_sessions() {
        cmd("ip link set lo up");
        for (first, second) in [("127.0.0.1", "127.0.0.2"), ("127.0.0.2", "127.0.0.1")] {
            let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 3784));
            let id = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(Options::default()));
            let down = |my_disc| Header { my_disc, ..header(Down, 0) }.build(None);
            // Both begin at the same time.
            peer.send(first, 255, &down(77));
            peer.send(second, 255, &down(78));
            lab.step();
            peer.send(first, 255, &header(Init, id).build(None));
            lab.step();
            assert_eq!(lab.states(), [Init, Up]);
            peer.send(second, 255, &down(78));
            let ((), log) = log_capture(|| lab.step());
            assert_eq!(log, [(Level::Remote, "bfd1: Bad packet from 127.0.0.3 - mismatched remote id (78)".into())]);
            assert_eq!(lab.states(), []);
            // The first one has started again.
            peer.send(first, 255, &down(79));
            lab.step();
            assert_eq!(lab.states(), [Down]);
        }
    }

    /// On a point-to-point link, a session belongs to the address to which packets are sent.
    fn sessions_of_two_addresses_on_a_ptp_link() {
        cmd("ip link set lo up");
        let ptp = |local, addr| Path { is_ptp: true, ..direct(local, addr) };
        let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.4", 3784));
        let down = |my_disc| Header { my_disc, ..header(Down, 0) }.build(None);
        let a = lab.e.add(lab.now, ptp("127.0.0.1", "127.0.0.3"), params(Options::default()));
        // For example of another protocol, which has no session here
        peer.send("127.0.0.2", 255, &down(77));
        lab.step();
        assert_eq!(lab.states(), []);
        let b = lab.e.add(lab.now, ptp("127.0.0.2", "127.0.0.5"), params(Options::default()));
        peer.send("127.0.0.1", 255, &down(78));
        peer.send("127.0.0.2", 255, &down(79));
        lab.step();
        let rem_id = |lab: &Lab, id| lab.e.view(id).unwrap().session.rem_id;
        assert_eq!((rem_id(&lab, a), rem_id(&lab, b)), (78, 79));
        // The neighbor has started again.
        peer.send("127.0.0.1", 255, &header(Init, a).build(None));
        lab.step();
        assert_eq!(lab.states(), [Init, Init, Up]);
        peer.send("127.0.0.1", 255, &down(80));
        lab.step();
        assert_eq!((lab.states(), rem_id(&lab, a)), (vec![Down], 80));
    }

    /// A neighbor which has ended the session does not have to be waited for.
    fn end_after_the_neighbor() {
        cmd("ip link set lo up");
        let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 3784));
        let id = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(Options::default()));
        lab.bring_up(id, &peer, "127.0.0.2");
        peer.send("127.0.0.2", 255, &Header { diag: 7, ..header(AdminDown, id) }.build(None));
        lab.step();
        // It does not react, but its last packets are not those of a stranger.
        assert!(lab.e.stop(lab.now));
        lab.wait(200);
        assert!(lab.e.view(id).is_some());
        lab.wait(800);
        assert!(lab.e.view(id).is_none());
    }

    /// The address does not exist yet, as an IPv6 address which is tentative.
    fn socket_opened_later() {
        cmd("ip link set lo up");
        let mut lab = Lab::new();
        let peer = Peer::new("127.0.0.3", 3784);
        let (id, log) = log_capture(|| lab.e.add(lab.now, direct("10.9.9.1", "127.0.0.3"), params(Options::default())));
        let error = "bind: Cannot assign requested address";
        assert_eq!(log, [(Level::Err, format!("bfd1: Socket error: {error}"))]);
        assert_eq!(lab.e.view(id).unwrap().error.as_deref(), Some(error));
        let ((), log) = log_capture(|| lab.wait(3000));
        assert_eq!(log, []);
        cmd("ip addr add 10.9.9.1/32 dev lo");
        let ((), log) = log_capture(|| lab.wait(5000));
        assert_eq!(log, [(Level::Info, "bfd1: Socket for 10.9.9.1 opened".into())]);
        assert_eq!(lab.e.view(id).unwrap().error, None);
        assert!(!peer.received().is_empty());

        // The main thread may ask for an attempt at once.
        let id = lab.e.add(lab.now, direct("10.9.9.2", "127.0.0.3"), params(Options::default()));
        cmd("ip addr add 10.9.9.2/32 dev lo");
        lab.e.retry_sockets(lab.now, true);
        assert_eq!(lab.e.view(id).unwrap().error, None);
    }

    fn failures_to_send() {
        cmd("ip link set lo up");
        cmd("ip link add d0 type dummy");
        cmd("ip addr add 10.0.0.1/24 dev d0");
        cmd("ip link set d0 up");
        let index: u32 = cmd("ip -o link show d0").split(':').next().unwrap().parse().unwrap();
        let mut lab = Lab::new();
        let path = Path { iface: Some(IfRef { name: "d0".into(), index }), ..direct("10.0.0.1", "10.0.0.2") };
        let fast = Options { idle_tx_int: 100_000, ..Options::default() };
        let id = lab.e.add(lab.now, path, params(fast));
        let ((), log) = log_capture(|| lab.wait(1000));
        assert_eq!(log, []);
        cmd("ip link set d0 down");
        let ((), log) = log_capture(|| lab.wait(10_000));
        let error = lab.e.view(id).unwrap().error.unwrap();
        assert_eq!(log[0], (Level::Err, format!("bfd1: Socket error: {error}")));
        assert!(log.len() <= 7, "{log:?}");
        cmd("ip link set d0 up");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let ((), log) = log_capture(|| lab.wait(1000));
        assert_eq!(log, [(Level::Info, "bfd1: Socket for 10.0.0.1 works again".into())]);
        assert_eq!(lab.e.view(id).unwrap().error, None);
    }

    /// Sessions end because the link is down, so it is no news that nobody can be told.
    fn end_without_link() {
        cmd("ip link set lo up");
        let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 3784));
        let id = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(Options::default()));
        lab.bring_up(id, &peer, "127.0.0.2");
        cmd("ip link set lo down");
        let ((), log) = log_capture(|| {
            lab.e.remove(lab.now, id);
            lab.step();
        });
        assert_eq!(log, []);
        assert!(lab.e.view(id).is_none());
    }

    /// Without the sysctl `udp_l3mdev_accept`, packets of a VRF are received only
    /// by sockets bound to it.
    fn session_in_vrf() {
        cmd("ip link set lo up");
        cmd("ip link add vrf1 type vrf table 10");
        cmd("ip link set vrf1 up");
        cmd("ip addr add 10.1.1.1/32 dev vrf1");
        cmd("ip addr add 10.1.1.2/32 dev vrf1");
        // The same addresses exist outside of it. The kernel prefers them unless
        // the order of tables is changed.
        cmd("ip rule add pref 32765 table local");
        cmd("ip rule del pref 0");
        cmd("ip addr add 10.1.1.1/32 dev lo");
        cmd("ip addr add 10.1.1.2/32 dev lo");
        let vrf = Some("vrf1".to_string());
        let path = |vrf: &Option<String>| Path { vrf: vrf.clone(), ..multihop("10.1.1.1", "10.1.1.2") };
        let inner = |vrf: Option<String>| {
            let (tx, events) = channel();
            let mut e = Engine::new("bfd2", 0, vrf.clone(), Box::new(move |ev| _ = tx.send(ev)));
            e.listen(Btime::secs(1000), all_kinds());
            Lab { e, now: Btime::secs(1000), events }
        };
        for in_vrf in [None, vrf.clone()] {
            let mut lab = inner(in_vrf.clone());
            let id = lab.e.add(lab.now, path(&vrf), multihop_params());
            let other = in_vrf.is_none().then(|| lab.e.add(lab.now, path(&None), multihop_params()));
            let mut s = SockSpec::new(SockKind::Udp, Af::Ip4);
            (s.saddr, s.flags, s.vrf) = (ip("10.1.1.2"), SkFlags::BIND, vrf.clone());
            let tx = sock::open(&mut s).unwrap().fd;
            let to = Endpoint::new(ip("10.1.1.1"), 4784, 0);
            sock::send_datagram(tx.as_fd(), Af::Ip4, &header(Down, 0).build(None), &to, None).unwrap();
            lab.step();
            assert_eq!(lab.e.view(id).unwrap().session.loc_state, Init);
            if let Some(o) = other {
                assert_eq!(lab.e.view(o).unwrap().session.loc_state, Down);
            }
        }
    }

    /// Only sockets which are affected by a new configuration are closed.
    fn changed_sockets() {
        cmd("ip link set lo up");
        let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 3784));
        let id = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(Options::default()));
        lab.bring_up(id, &peer, "127.0.0.2");
        let find = |lab: &mut Lab, multihop| {
            let list = lab.e.descriptors();
            let fd = list.iter().find(|(k, _)| k.af == Af::Ip4 && k.multihop == multihop).map(|x| x.1.clone());
            (list.len(), fd)
        };
        let (count, before) = find(&mut lab, false);
        assert_eq!(count, 4);
        lab.e.listen(lab.now, Listen { kinds: vec![(Af::Ip4, false)], ..Listen::default() });
        let (count, after) = find(&mut lab, false);
        assert_eq!(count, 1);
        assert!(std::sync::Arc::ptr_eq(&before.unwrap(), &after.unwrap()));
        assert!(find(&mut lab, true).1.is_none());

        // The session goes on with another socket.
        lab.e.listen(lab.now, Listen { strict_bind: true, ..all_kinds() });
        assert_eq!(find(&mut lab, false).0, 1);
        peer.send("127.0.0.2", 255, &header(Up, id).build(None));
        lab.wait(450);
        assert_eq!(lab.states(), []);
        lab.wait(100);
        assert_eq!(lab.states(), [Down]);
        lab.e.remove(lab.now, id);
        lab.wait(1500);
        assert_eq!(lab.e.descriptors().len(), 0);
    }

    /// Reports carry what clients need to tell a failure from a decision.
    fn reports() {
        cmd("ip link set lo up");
        let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 3784));
        let id = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(Options::default()));
        lab.bring_up(id, &peer, "127.0.0.2");
        peer.send("127.0.0.2", 255, &Header { diag: 7, ..header(AdminDown, id) }.build(None));
        lab.step();
        let r = |state, diag, by_neighbor| Event::State(id, Report { state, diag, by_neighbor });
        assert_eq!(lab.events.try_iter().collect::<Vec<_>>(), [r(Down, 3, true)]);
        lab.bring_up(id, &peer, "127.0.0.2");
        lab.wait(600);
        assert_eq!(lab.events.try_iter().collect::<Vec<_>>(), [r(Down, 1, false)]);
        assert_eq!(unleak("x"), "x");
        // Quick changes are not merged.
        for (state, disc) in [(Down, 0), (Init, id), (Down, id), (Down, id), (Init, id)] {
            peer.send("127.0.0.2", 255, &header(state, disc).build(None));
        }
        lab.step();
        assert_eq!(lab.states(), [Init, Up, Down, Init, Up]);
    }

    /// A thread which had to wait for a processor finds both an expired detection time and
    /// packets which came meanwhile. They say that the neighbor is alive.
    fn delayed_thread() {
        cmd("ip link set lo up");
        let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 3784));
        let id = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(Options::default()));
        lab.bring_up(id, &peer, "127.0.0.2");
        let wake_late = |lab: &mut Lab| {
            lab.now += Btime::secs(2);
            assert!(lab.e.run_timers(lab.now));
            assert_eq!(lab.states(), []);
            assert_eq!(lab.e.suspect_sockets().len(), 1);
            lab.check_suspects();
            lab.states()
        };
        // More packets than are read together
        (0..50).for_each(|_| peer.send("127.0.0.2", 255, b"garbage"));
        peer.send("127.0.0.2", 255, &header(Up, id).build(None));
        assert_eq!(wake_late(&mut lab), []);
        assert!(!lab.e.run_timers(lab.now + Btime::millis(499)));
        assert_eq!(wake_late(&mut lab), [Down]);
    }

    /// A session keeps its source port when properties of its packets change (RFC 5881 4).
    fn source_port() {
        cmd("ip link set lo up");
        let peers = [3, 4].map(|i| Peer::new(&format!("127.0.0.{i}"), 3784));
        let mut lab = Lab::new();
        let old = params(Options::default());
        let ids = [3, 4].map(|i| lab.e.add(lab.now, direct("127.0.0.2", &format!("127.0.0.{i}")), old.clone()));
        lab.step();
        let port = peers[0].received_port();
        assert_eq!(peers[1].received_port(), port);
        let new = Params { tx: TxOptions { tos: 0, ..old.tx.clone() }, ..old.clone() };
        for (id, params) in [(ids[0], &new), (ids[1], &new), (ids[0], &old)] {
            lab.e.configure(lab.now, id, params.clone());
            lab.wait(1000);
            assert_eq!([peers[0].received_port(), peers[1].received_port()], [port; 2]);
        }
    }

    /// Requests for a renamed interface come before those for the old name are cancelled.
    fn renamed_interface() {
        cmd("ip link set lo up");
        let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 3784));
        let path = direct("127.0.0.2", "127.0.0.3");
        let old_name = Some(IfRef { name: "old".into(), index: 1 });
        let old = lab.e.add(lab.now, Path { iface: old_name, ..path.clone() }, params(Options::default()));
        let id = lab.e.add(lab.now, path, params(Options::default()));
        lab.e.remove(lab.now, old);
        lab.bring_up(id, &peer, "127.0.0.2");
    }

    fn polls_are_answered() {
        cmd("ip link set lo up");
        let (mut lab, peer) = (Lab::new(), Peer::new("127.0.0.3", 3784));
        let id = lab.e.add(lab.now, direct("127.0.0.2", "127.0.0.3"), params(Options::default()));
        lab.bring_up(id, &peer, "127.0.0.2");
        peer.send("127.0.0.2", 255, &Header { flags: Flags::POLL, ..header(Up, id) }.build(None));
        lab.step();
        assert_eq!(peer.received().iter().filter(|p| p.flags == Flags::FINAL).count(), 1);
    }
}
