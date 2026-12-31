use crate::packet::{diag, AuthError, AuthType, Flags, Header, RxAuth, TxAuth};
use crate::session::{Change, Due, Options, Session};
use bird_core::bfd::BfdState::{self, *};
use bird_core::lib::Btime;
use bird_core::password::Password;

mod engine;
mod proto;

const MS: i64 = 1000;

fn key(id: u32, text: &str) -> Password {
    Password {
        key: text.as_bytes().into(),
        id,
        alg: None,
        accept_from: Btime::ZERO,
        accept_to: Btime::ZERO,
        generate_from: Btime::ZERO,
        generate_to: Btime::ZERO,
    }
}

/// Packet of a neighbor with common intervals.
fn header(state: BfdState, your_disc: u32) -> Header {
    Header {
        diag: 0,
        state,
        flags: Flags::empty(),
        detect_mult: 5,
        my_disc: 77,
        your_disc,
        des_min_tx_int: 100_000,
        req_min_rx_int: 10_000,
    }
}

// Packets

#[test]
fn header_octets() {
    let h = Header {
        diag: 7,
        state: Up,
        flags: Flags::POLL | Flags::DEMAND,
        detect_mult: 5,
        my_disc: 0x0102_0304,
        your_disc: 0x0506_0708,
        des_min_tx_int: 100_000,
        req_min_rx_int: 10_000,
    };
    let p = h.build(None);
    let expected =
        [0x27, 0xe2, 5, 24, 1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 0x86, 0xa0, 0, 0, 0x27, 0x10, 0, 0, 0, 0];
    assert_eq!(p[..], expected);
    assert_eq!(Header::parse(&p).unwrap(), (h, &p[..]));
    // Rest of the datagram is ignored.
    let long = [&p[..], &[1, 2, 3]].concat();
    assert_eq!(Header::parse(&long).unwrap(), (h, &p[..]));
}

#[test]
fn malformed_headers() {
    let good = header(Up, 5).build(None);
    let check = |change: &[(usize, u8)], len: usize, what: &str, val: u32| {
        let mut p = good.clone();
        change.iter().for_each(|(i, v)| p[*i] = *v);
        p.resize(len, 0);
        assert_eq!(Header::parse(&p).unwrap_err(), (what, val));
    };
    check(&[], 0, "too short", 0);
    check(&[], 23, "too short", 23);
    check(&[(0, 0x00)], 24, "version mismatch", 0);
    check(&[(0, 0x40)], 24, "version mismatch", 2);
    check(&[(3, 23)], 24, "length mismatch", 23);
    check(&[(3, 25)], 24, "length mismatch", 25);
    check(&[(2, 0)], 24, "invalid detect mult", 0);
    check(&[(1, 0xc1)], 24, "invalid flags", 0xc1);
    check(&[(1, 0xf0)], 24, "invalid flags", 0xf0);
    check(&[(4, 0), (5, 0), (6, 0), (7, 0)], 24, "invalid my discriminator", 0);
}

#[test]
fn letters_of_flags() {
    assert_eq!(Flags::empty().to_string(), "");
    assert_eq!((Flags::FINAL | Flags::AUTH).to_string(), " FA");
    assert_eq!(Flags::all().to_string(), " PFCADM");
}

const AUTH_TYPES: [AuthType; 5] = [
    AuthType::Simple,
    AuthType::KeyedMd5,
    AuthType::MeticulousKeyedMd5,
    AuthType::KeyedSha1,
    AuthType::MeticulousKeyedSha1,
];

fn check(
    ty: AuthType,
    keys: &[Password],
    last_csn: Option<u32>,
    pkt: &[u8],
) -> Result<Option<u32>, AuthError> {
    let (h, pkt) = Header::parse(pkt).unwrap();
    RxAuth { ty, keys, last_csn, now_real: Btime::secs(1000) }.check(&h, pkt)
}

/// Digests computed by hashlib of Python.
#[test]
fn authentication_octets() {
    let build = |ty, text: &str| {
        let k = key(3, text);
        header(Up, 5).build(Some(&TxAuth { ty, key: &k, csn: 0x1234_5678 }))[24..].to_vec()
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(hex(&build(AuthType::Simple, "secret")), "010903736563726574");
    // The limit of simple passwords is 16 octets.
    assert_eq!(hex(&build(AuthType::Simple, "0123456789abcdefgh")), "01130330313233343536373839616263646566");
    let md5 = "02180300123456785efbaeee26f04d10cf547b1c98a5b2d0";
    let sha = "041c03001234567801adf0dff3b5d2978063b20583a5a42a44fd74b0";
    assert_eq!(hex(&build(AuthType::KeyedMd5, "secret")), md5);
    assert_eq!(hex(&build(AuthType::KeyedSha1, "secret")), sha);
}

#[test]
fn authentication_round_trip() {
    // Shorter than all fields, exactly as long as some, and longer.
    let texts =
        ["a", "sixteen octets..", "twenty octets of key", "a password longer than any field of a packet"];
    for ty in AUTH_TYPES {
        for text in texts {
            let k = key(9, text);
            let p = header(Up, 5).build(Some(&TxAuth { ty, key: &k, csn: 100 }));
            let csn = ty.hash().map(|_| 100);
            assert_eq!(check(ty, &[key(1, "x"), k.clone()], None, &p), Ok(csn), "{ty:?} {text}");

            let wrong = |keys: &[Password], what: &str, val: u32| {
                assert_eq!(
                    check(ty, keys, None, &p),
                    Err(AuthError::Failed((unleak(what), val))),
                    "{ty:?} {text}"
                );
            };
            let bad = if ty == AuthType::Simple { "wrong password" } else { "wrong authentication code" };
            wrong(&[key(9, "b")], bad, 9);
            wrong(&[key(8, text)], "no suitable password found", 9);
            // Expired.
            wrong(&[Password { accept_to: Btime::secs(999), ..k.clone() }], "no suitable password found", 9);

            // Everything is protected except for simple authentication.
            if ty != AuthType::Simple {
                for i in [1, 2, 12, 23, 31, p.len() - 1] {
                    let mut q = p.clone();
                    q[i] ^= 0x08;
                    assert!(check(ty, std::slice::from_ref(&k), None, &q).is_err(), "{ty:?} octet {i}");
                }
            }
        }
    }
}
/// Texts of errors are static, so tests need one too.
fn unleak(s: &str) -> &'static str {
    Box::leak(s.to_string().into_boxed_str())
}

#[test]
fn authentication_methods_and_lengths() {
    let k = [key(9, "secret")];
    let with = |ty| header(Up, 5).build(Some(&TxAuth { ty, key: &k[0], csn: 100 }));
    let failed = |what, val| Err(AuthError::Failed((what, val)));
    let plain = header(Up, 5).build(None);
    assert_eq!(check(AuthType::None, &[], None, &plain), Ok(None));
    assert_eq!(check(AuthType::KeyedSha1, &k, None, &plain), failed("authentication method mismatch", 0));
    let sha = with(AuthType::KeyedSha1);
    assert_eq!(check(AuthType::None, &k, None, &sha), failed("authentication method mismatch", 4));
    assert_eq!(check(AuthType::KeyedMd5, &k, None, &sha), failed("authentication method mismatch", 4));

    let changed = |p: &[u8], change: &[(usize, u8)], len: usize| {
        let mut p = p.to_vec();
        change.iter().for_each(|(i, v)| p[*i] = *v);
        p.truncate(len);
        p
    };
    // The section does not fit to the packet.
    let p = changed(&plain, &[(1, 0xc4)], 24);
    assert_eq!(check(AuthType::None, &[], None, &p), failed("packet length mismatch", 24));
    let p = changed(&sha, &[(3, 51)], 51);
    assert_eq!(check(AuthType::KeyedSha1, &k, None, &p), failed("packet length mismatch", 51));
    let p = changed(&sha, &[(24, 0)], 52);
    assert_eq!(check(AuthType::KeyedSha1, &k, None, &p), failed("reserved authentication type", 0));
    let p = changed(&sha, &[(25, 27)], 52);
    assert_eq!(check(AuthType::KeyedSha1, &k, None, &p), failed("wrong authentication length", 27));
    let simple = with(AuthType::Simple);
    let p = changed(&simple, &[(3, 26), (25, 2)], 26);
    assert_eq!(check(AuthType::Simple, &k, None, &p), failed("wrong authentication length", 2));
    let p = changed(&simple, &[(25, 8)], 33);
    assert_eq!(check(AuthType::Simple, &k, None, &p), failed("wrong password", 9));
}

#[test]
fn sequence_numbers() {
    let k = [key(1, "secret")];
    let mut h = header(Up, 5);
    let mut run = |ty, mult, last: u32, csn: u32| {
        h.detect_mult = mult;
        check(ty, &k, Some(last), &h.build(Some(&TxAuth { ty, key: &k[0], csn })))
    };
    let (basic, meticulous) = (AuthType::KeyedMd5, AuthType::MeticulousKeyedMd5);
    // The window depends on the multiplier of the sender.
    for (mult, last) in [(5, 1000), (1, 1000), (10, u32::MAX - 3)] {
        let at = |step: u32| last.wrapping_add(step);
        let limit = 3 * mult as u32;
        assert_eq!(run(basic, mult, last, last), Ok(Some(last)));
        assert_eq!(run(basic, mult, last, at(limit)), Ok(Some(at(limit))));
        assert_eq!(run(basic, mult, last, at(limit + 1)), Err(AuthError::Sequence(at(limit + 1), last)));
        assert_eq!(run(basic, mult, last, last - 1), Err(AuthError::Sequence(last - 1, last)));
        assert_eq!(run(meticulous, mult, last, last), Err(AuthError::Sequence(last, last)));
        assert_eq!(run(meticulous, mult, last, at(1)), Ok(Some(at(1))));
        assert_eq!(run(meticulous, mult, last, at(limit)), Ok(Some(at(limit))));
    }
    assert_eq!(AuthError::Sequence(1, 2).to_string(), "wrong sequence number (rcv 1, old 2)");
}

// Sessions

/// A session with its time, driven without delays.
struct Sim {
    s: Session,
    now: Btime,
    /// Flags of sent packets with the time.
    sent: Vec<(Btime, Flags)>,
    changes: Vec<Change>,
    /// The neighbor sends periodic packets.
    neighbor: Option<(Header, Btime)>,
}

impl Sim {
    fn new(opts: Options) -> Sim {
        let now = Btime::secs(1000);
        Sim { s: Session::new(now, 5, opts), now, sent: vec![], changes: vec![], neighbor: None }
    }
    /// Session which is up with a neighbor sending packets every 80 ms.
    fn up(opts: Options) -> Sim {
        let mut sim = Sim::new(opts);
        sim.packet(header(Down, 0));
        sim.packet(header(Init, 5));
        // The neighbor answers a poll with the new interval, and another one in demand mode.
        for _ in 0..2 {
            sim.run(1);
            sim.packet(Header { flags: Flags::FINAL, ..header(Up, 5) });
        }
        sim.neighbor = Some((header(Up, 5), sim.now + Btime(80 * MS)));
        assert_eq!(sim.s.loc_state, Up);
        sim.run(500);
        sim.sent.clear();
        sim.changes.clear();
        sim
    }
    fn packet(&mut self, h: Header) {
        self.changes.extend(self.s.receive(self.now, &h));
        if h.flags.contains(Flags::POLL) {
            self.send(true);
        }
    }
    fn send(&mut self, is_final: bool) {
        let (flags, _) = self.s.packet(self.now, Btime::now_real(), is_final).unwrap();
        self.sent.push((self.now, flags));
    }
    /// Let the time pass, in milliseconds.
    fn run(&mut self, ms: i64) {
        let end = self.now + Btime(ms * MS);
        loop {
            let timer = self.s.deadline().unwrap_or(Btime::INFINITY);
            let packet = self.neighbor.map_or(Btime::INFINITY, |n| n.1);
            let next = timer.min(packet);
            if next > end {
                break;
            }
            self.now = self.now.max(next);
            if packet <= timer {
                let (h, t) = self.neighbor.unwrap();
                self.neighbor = Some((h, t + Btime(80 * MS)));
                self.packet(h);
                continue;
            }
            while let Some(d) = self.s.due(self.now) {
                match d {
                    Due::Transmit => self.send(false),
                    Due::Expire => self.changes.extend(self.s.expire(self.now)),
                }
            }
        }
        self.now = end;
    }
    fn count(&self, flags: Flags) -> usize {
        self.sent.iter().filter(|s| s.1 == flags).count()
    }
    fn intervals(&self) -> Vec<i64> {
        self.sent.windows(2).map(|w| (w[1].0 - w[0].0).0).collect()
    }
}

/// Table from RFC 5880 6.8.6: state after a packet with each remote state.
#[test]
fn state_table() {
    // Rows are local states, columns are remote ones.
    let table = [(Down, [Down, Init, Up, Down]), (Init, [Down, Init, Up, Up]), (Up, [Down, Down, Up, Up])];
    for (local, row) in table {
        for (remote, expected) in [AdminDown, Down, Init, Up].into_iter().zip(row) {
            let mut s = Session::new(Btime::secs(1), 5, Options::default());
            s.loc_state = local;
            let change = s.receive(Btime::secs(2), &header(remote, 5));
            assert_eq!(s.loc_state, expected, "{local:?} {remote:?}");
            assert_eq!(change, (local != expected).then_some(Change { old: local, new: expected }));
            if change.is_some() {
                let d = if expected == Down { diag::NEIGHBOR_DOWN } else { diag::NOTHING };
                assert_eq!((s.loc_diag, s.last_state_change), (d, Btime::secs(2)));
            }
        }
    }
    let mut s = Session::new(Btime::secs(1), 5, Options::default());
    s.admin_down(Btime::secs(1));
    assert_eq!(s.receive(Btime::secs(2), &header(Up, 5)), None);
    assert_eq!((s.loc_state, s.loc_diag, s.deadline().is_some()), (AdminDown, diag::ADMIN_DOWN, true));
}

#[test]
fn intervals_and_jitter() {
    let mut sim = Sim::new(Options::default());
    sim.run(100_000);
    // The first packet is sent at once, others in 75 % to 90 % of a second.
    assert_eq!(sim.sent[0].0, Btime::secs(1000));
    let ints = sim.intervals();
    assert!(ints.iter().all(|i| (750 * MS..=900 * MS).contains(i)), "{ints:?}");
    assert!(ints.iter().min() < ints.iter().max());

    let mut sim = Sim::up(Options::default());
    sim.run(20_000);
    let ints = sim.intervals();
    assert!(ints.iter().all(|i| (75 * MS..=90 * MS).contains(i)), "{ints:?}");
    assert_eq!(sim.changes, []);

    // The neighbor wants fewer packets.
    sim.neighbor = Some((Header { req_min_rx_int: 400_000, ..header(Up, 5) }, sim.now));
    sim.run(1000);
    sim.sent.clear();
    sim.run(20_000);
    let ints = sim.intervals();
    assert!(ints.iter().all(|i| (300 * MS..=360 * MS).contains(i)), "{ints:?}");
    // ... or none.
    sim.neighbor = Some((Header { req_min_rx_int: 0, ..header(Up, 5) }, sim.now));
    sim.run(200);
    sim.sent.clear();
    sim.run(5000);
    assert_eq!(sim.sent, []);
}

/// A session which is not up sends about one packet per second, whatever the
/// configuration says (RFC 5880 6.8.3). When it is up, the time is as wanted.
#[test]
fn tiny_intervals() {
    let mut sim = Sim::new(Options { idle_tx_int: 1, min_tx_int: 200, ..Options::default() });
    sim.run(100_000);
    let ints = sim.intervals();
    assert!(ints.iter().all(|i| (750 * MS..=900 * MS).contains(i)), "{ints:?}");
    // The neighbor sees that in packets.
    assert_eq!(sim.s.packet(sim.now, Btime::ZERO, false).unwrap().1[12..16], 1_000_000_u32.to_be_bytes());
    let mut sim = Sim::up(Options { idle_tx_int: 1, min_tx_int: 200, ..Options::default() });
    sim.neighbor = Some((Header { req_min_rx_int: 200, ..header(Up, 5) }, sim.now));
    sim.run(100);
    assert!(sim.sent.len() > 500, "{}", sim.sent.len());
}

/// A late timer neither sends more packets at once nor shifts others.
#[test]
fn delayed_timer() {
    let mut s = Session::new(Btime::secs(1000), 5, Options::default());
    assert_eq!(s.due(Btime::secs(1000)), Some(Due::Transmit));
    let next = s.deadline().unwrap();
    let late = next + Btime(5 * MS);
    assert_eq!(s.due(late), Some(Due::Transmit));
    assert!(s.deadline().unwrap() <= next + Btime(900 * MS));
    let late = Btime::secs(1100);
    assert_eq!(s.due(late), Some(Due::Transmit));
    assert_eq!(s.due(late), None);
    assert!(s.deadline().unwrap() >= late + Btime(750 * MS));
}

#[test]
fn detection_of_failure() {
    let mut sim = Sim::up(Options::default());
    let last = sim.neighbor.take().unwrap().1 - Btime(80 * MS);
    // The interval of the neighbor, 100 ms, applies with its multiplier 5.
    sim.run((last - sim.now).0 / MS + 499);
    assert_eq!(sim.s.loc_state, Up);
    sim.run(2);
    assert_eq!(sim.changes, [Change { old: Up, new: Down }]);
    assert_eq!((sim.s.loc_diag, sim.s.rem_id, sim.s.rem_state), (diag::TIMEOUT, 0, Down));
    // Packets are sent slowly then, without a poll as nobody would answer.
    sim.sent.clear();
    sim.run(10_000);
    let ints = sim.intervals();
    assert!(ints.iter().all(|i| (750 * MS..=900 * MS).contains(i)), "{ints:?}");
    assert_eq!(sim.count(Flags::empty()), sim.sent.len());
    assert_eq!(sim.changes.len(), 1);
}

#[test]
fn poll_sequence_when_up() {
    let mut sim = Sim::new(Options::default());
    sim.packet(header(Down, 0));
    sim.packet(header(Init, 5));
    // The faster interval is used at once and announced by a poll.
    assert_eq!((sim.s.des_min_tx_int, sim.s.loc_state), (100_000, Up));
    sim.neighbor = Some((header(Up, 5), sim.now + Btime(80 * MS)));
    sim.run(300);
    assert!(sim.count(Flags::POLL) >= 3, "{:?}", sim.sent);
    sim.packet(Header { flags: Flags::FINAL, ..header(Up, 5) });
    sim.sent.clear();
    sim.run(300);
    assert_eq!(sim.count(Flags::POLL), 0);
    // A poll of the neighbor is answered.
    sim.sent.clear();
    sim.packet(Header { flags: Flags::POLL, ..header(Up, 5) });
    assert_eq!(sim.count(Flags::FINAL), 1);
}

/// Changes which would make the other side wait for packets too shortly are done
/// after the end of the poll sequence (RFC 5880 6.8.3).
#[test]
fn changes_of_intervals() {
    let mut sim = Sim::up(Options { min_rx_int: 50_000, ..Options::default() });
    let slower = Options { min_rx_int: 200_000, min_tx_int: 300_000, ..Options::default() };
    sim.s.configure(sim.now, slower);
    assert_eq!((sim.s.des_min_tx_int, sim.s.req_min_rx_int), (100_000, 200_000));
    // An answer to nothing changes nothing.
    sim.packet(Header { flags: Flags::FINAL, ..header(Up, 5) });
    assert_eq!(sim.s.des_min_tx_int, 100_000);
    sim.run(1);
    assert_eq!(sim.count(Flags::POLL), 1);
    // One packet has told about both changes, so one answer is enough.
    sim.packet(Header { flags: Flags::FINAL, ..header(Up, 5) });
    assert_eq!(sim.s.des_min_tx_int, 300_000);
    sim.sent.clear();
    sim.run(3000);
    assert_eq!(sim.count(Flags::POLL), 0);

    let mut sim = Sim::up(Options { min_rx_int: 200_000, ..Options::default() });
    sim.s.configure(sim.now, Options { min_rx_int: 50_000, min_tx_int: 20_000, ..Options::default() });
    assert_eq!((sim.s.des_min_tx_int, sim.s.req_min_rx_int), (20_000, 200_000));
    sim.run(1);
    sim.packet(Header { flags: Flags::FINAL, ..header(Up, 5) });
    assert_eq!(sim.s.req_min_rx_int, 50_000);

    // The neighbor is lost before it answers.
    let mut sim = Sim::up(Options { min_rx_int: 200_000, ..Options::default() });
    sim.neighbor = None;
    let new = Options { min_rx_int: 50_000, min_tx_int: 300_000, idle_tx_int: 300_000, ..Options::default() };
    sim.s.configure(sim.now, new);
    assert_eq!((sim.s.des_min_tx_int, sim.s.req_min_rx_int), (100_000, 200_000));
    sim.run(2000);
    assert_eq!(sim.s.loc_state, Down);
    assert_eq!((sim.s.des_min_tx_int, sim.s.req_min_rx_int), (1_000_000, 50_000));

    // The neighbor says that the session is down before it answers.
    let mut sim = Sim::up(Options { min_rx_int: 200_000, ..Options::default() });
    sim.neighbor = None;
    sim.s.configure(sim.now, Options { min_rx_int: 50_000, min_tx_int: 1_000_000, ..Options::default() });
    assert_eq!((sim.s.des_min_tx_int, sim.s.req_min_rx_int), (100_000, 200_000));
    sim.packet(header(Down, 5));
    assert_eq!((sim.s.des_min_tx_int, sim.s.req_min_rx_int), (1_000_000, 50_000));
    assert_eq!(sim.s.hold_deadline(), Some(sim.now + Btime(500 * MS)));
    sim.sent.clear();
    sim.run(490);
    assert!(sim.sent.len() <= 1, "{:?}", sim.sent);
}

/// Answers which come late are not taken for those to the next poll sequence (RFC 5880 6.8.3).
#[test]
fn late_answers_to_polls() {
    let answer = Header { flags: Flags::FINAL, ..header(Up, 5) };
    let with = |min_rx_int| Options { min_rx_int, ..Options::default() };
    let mut sim = Sim::up(with(200_000));
    sim.s.configure(sim.now, with(100_000));
    // An answer needs 250 ms, so more packets are sent meanwhile. Later ones need a bit less, as
    // the next sequence may begin at the time when the last one would come.
    sim.run(250);
    let sent: Vec<_> = sim.sent.iter().filter(|s| s.1 == Flags::POLL).map(|s| s.0).collect();
    assert!(sent.len() >= 3, "{sent:?}");
    sim.packet(answer);
    assert_eq!(sim.s.req_min_rx_int, 100_000);
    sim.s.configure(sim.now, with(50_000));
    sim.sent.clear();
    for t in &sent[1..] {
        sim.run((*t - sent[0]).0 / MS - (sim.now - sent[0]).0 / MS + 249);
        sim.packet(answer);
        assert_eq!(sim.s.req_min_rx_int, 100_000);
    }
    // The change was told at once, and the poll began when no more answers could come.
    assert_eq!(sim.sent[0].1, Flags::empty());
    sim.run(100);
    assert!(sim.count(Flags::POLL) >= 1, "{:?}", sim.sent);
    sim.packet(answer);
    assert_eq!(sim.s.req_min_rx_int, 50_000);
}

/// Everything what a packet tells is told at once when it changes (RFC 5880 6.8.7).
#[test]
fn changes_are_told_at_once() {
    let mut sim = Sim::new(Options::default());
    sim.run(100);
    for (state, own) in [(Down, Init), (Init, Up), (Down, Down), (Down, Init)] {
        sim.sent.clear();
        sim.packet(header(state, if state == Down { 0 } else { 5 }));
        assert_eq!(sim.s.loc_state, own);
        sim.run(1);
        assert_eq!(sim.sent.len(), 1, "{state:?}");
    }
    let mut sim = Sim::up(Options::default());
    sim.s.configure(sim.now, Options { multiplier: 7, ..Options::default() });
    sim.run(1);
    // The neighbor does not have to confirm it.
    assert_eq!(sim.sent, [(sim.now - Btime(MS), Flags::empty())]);
    sim.s.configure(sim.now, Options { multiplier: 7, ..Options::default() });
    sim.run(1);
    assert_eq!(sim.sent.len(), 1);
}

#[test]
fn passive_session() {
    let mut sim = Sim::new(Options { passive: true, ..Options::default() });
    sim.run(5000);
    assert_eq!(sim.sent, []);
    sim.packet(header(Down, 0));
    sim.run(100);
    assert_eq!((sim.sent.len(), sim.s.loc_state), (1, Init));
    sim.run(10_000);
    // Lost again.
    assert_eq!(sim.s.loc_state, Down);
    sim.sent.clear();
    sim.run(10_000);
    assert_eq!(sim.sent, []);
}

#[test]
fn neighbor_in_demand_mode() {
    let mut sim = Sim::up(Options::default());
    let h = Header { flags: Flags::DEMAND, ..header(Up, 5) };
    sim.neighbor = Some((h, sim.now));
    sim.run(100);
    sim.sent.clear();
    sim.run(5000);
    assert_eq!(sim.sent, []);
    // It verifies the path and we do so with a change of parameters.
    sim.packet(Header { flags: Flags::DEMAND | Flags::POLL, ..header(Up, 5) });
    assert_eq!(sim.count(Flags::FINAL), 1);
    sim.s.configure(sim.now, Options { min_tx_int: 50_000, ..Options::default() });
    sim.run(200);
    assert!(sim.count(Flags::POLL) >= 2);
    sim.packet(Header { flags: Flags::DEMAND | Flags::FINAL, ..header(Up, 5) });
    sim.run(200);
    // It has to confirm any change, as it hears nothing else (RFC 5880 6.6).
    sim.sent.clear();
    sim.s.configure(sim.now, Options { min_tx_int: 50_000, multiplier: 9, ..Options::default() });
    sim.run(200);
    assert!(sim.count(Flags::POLL) >= 2 && sim.count(Flags::POLL) == sim.sent.len(), "{:?}", sim.sent);
    sim.packet(Header { flags: Flags::DEMAND | Flags::FINAL, ..header(Up, 5) });
    sim.sent.clear();
    sim.run(2000);
    assert_eq!(sim.sent, []);
}

/// We are in demand mode and the neighbor is not. Polls are then flags of packets which are sent
/// anyway (RFC 5880 6.5), and the neighbor has the detection time after the first one (6.8.4).
#[test]
fn polls_in_periodic_packets() {
    let mut sim = Sim::up(Options { demand: true, multiplier: 2, ..Options::default() });
    sim.neighbor = None;
    for _ in 0..200 {
        let before = sim.sent.len();
        sim.run(10);
        if sim.sent[before..].iter().any(|s| s.1.contains(Flags::POLL)) {
            assert_eq!(sim.s.hold_deadline(), Some(sim.sent.last().unwrap().0 + Btime(200 * MS)));
            sim.packet(Header { flags: Flags::FINAL, ..header(Up, 5) });
        }
    }
    let polls: Vec<_> = sim.sent.iter().filter(|s| s.1 == Flags::POLL | Flags::DEMAND).collect();
    assert!((2..=3).contains(&polls.len()), "{polls:?}");
    let ints = sim.intervals();
    assert!(ints.iter().all(|i| (75 * MS..=90 * MS).contains(i)), "{ints:?}");
    assert_eq!(sim.changes, []);

    // Other intervals while a poll waits for the next packet are not a reason for a failure.
    let with = |min_tx_int, min_rx_int| Options {
        demand: true,
        idle_tx_int: 300_000,
        min_tx_int,
        min_rx_int,
        ..Options::default()
    };
    let mut sim = Sim::up(with(1_000_000, 10_000));
    sim.neighbor = Some((Header { req_min_rx_int: 10_000, ..header(Up, 5) }, sim.now));
    let poll = Flags::POLL | Flags::DEMAND;
    while sim.s.hold_deadline().is_none() || sim.count(poll) > 0 {
        sim.packet(Header { flags: Flags::FINAL, req_min_rx_int: 10_000, ..header(Up, 5) });
        sim.sent.clear();
        sim.run(1);
    }
    sim.run(100);
    assert_eq!((sim.sent.len(), sim.changes.len()), (0, 0));
    sim.s.configure(sim.now, with(10_000, 50_000));
    sim.run(1);
    assert_eq!((sim.count(poll), sim.changes.len()), (1, 0));
}

#[test]
fn local_demand_mode() {
    let demand = Options { demand: true, ..Options::default() };
    let mut sim = Sim::up(demand);
    assert!(sim.s.is_demand_active());
    // The neighbor becomes silent, but answers polls, which come every second.
    sim.neighbor = None;
    let mut polls = 0;
    for _ in 0..100 {
        sim.sent.clear();
        sim.run(100);
        if sim.count(Flags::POLL | Flags::DEMAND) > 0 {
            polls += 1;
            sim.packet(Header { flags: Flags::FINAL, ..header(Up, 5) });
        }
    }
    assert!((8..=11).contains(&polls), "{polls}");
    assert_eq!(sim.changes, []);
    // It is lost when it does not answer for five of our intervals after the poll,
    // which begins a second after the last packet.
    sim.packet(Header { flags: Flags::FINAL, ..header(Up, 5) });
    sim.run(100);
    sim.packet(Header { flags: Flags::FINAL, ..header(Up, 5) });
    let last = sim.now;
    sim.run(400);
    while sim.changes.is_empty() {
        sim.run(1);
    }
    assert!((sim.now - last).0 <= 1501 * MS, "{}", sim.now - last);
    assert!((sim.now - last).0 >= 500 * MS, "{}", sim.now - last);
    assert_eq!(sim.changes, [Change { old: Up, new: Down }]);
    assert_eq!(sim.s.loc_diag, diag::TIMEOUT);
}

/// The neighbor needs time to begin sending again.
#[test]
fn demand_mode_turned_off() {
    let mut sim = Sim::up(Options { demand: true, idle_tx_int: 10_000_000, ..Options::default() });
    sim.neighbor = None;
    sim.run(3000);
    sim.s.configure(sim.now, Options::default());
    sim.run(300);
    assert_eq!(sim.changes, []);
    assert!(sim.sent.iter().rev().take(2).all(|s| s.1 == Flags::POLL), "{:?}", sim.sent);
    sim.neighbor = Some((header(Up, 5), sim.now));
    sim.run(3000);
    assert_eq!(sim.changes, []);
}

/// Sequence numbers are remembered for twice the detection time.
#[test]
fn age_of_sequence_numbers() {
    let ty = AuthType::KeyedSha1;
    let opts = Options { auth_type: ty, passwords: vec![key(1, "secret")].into(), ..Options::default() };
    let mut s = Session::new(Btime::secs(1000), 5, opts);
    let mut receive = |now: Btime, csn: u32| {
        let h = Header { flags: Flags::AUTH, ..header(Down, 0) };
        let p = h.build(Some(&TxAuth { ty, key: &key(1, "secret"), csn }));
        let r = s.authenticate(now, Btime::now_real(), &h, &p);
        if r.is_ok() {
            s.receive(now, &h);
        }
        r
    };
    let t = Btime::secs(1000);
    assert_eq!(receive(t, 500), Ok(()));
    // The detection time is 500 ms.
    assert_eq!(receive(t + Btime(999 * MS), 400), Err(AuthError::Sequence(400, 500)));
    assert_eq!(receive(t + Btime(1000 * MS), 400), Ok(()));
}

#[test]
fn sent_sequence_numbers() {
    let csn_after = |ty, times: &[i64]| {
        let opts = Options { auth_type: ty, passwords: vec![key(1, "secret")].into(), ..Options::default() };
        let mut s = Session::new(Btime::secs(1000), 5, opts);
        let start = s.tx_csn;
        times.iter().for_each(|t| assert!(s.packet(Btime(*t), Btime::now_real(), false).is_some()));
        s.tx_csn.wrapping_sub(start)
    };
    let second = 1 << 20;
    let times = [5 * second, 5 * second + 1, 6 * second - 1, 6 * second, 9 * second];
    assert_eq!(csn_after(AuthType::KeyedMd5, &times), 3);
    assert_eq!(csn_after(AuthType::MeticulousKeyedMd5, &times), 5);

    // An old packet with another state cannot be used again.
    let opts = Options {
        auth_type: AuthType::KeyedMd5,
        passwords: vec![key(1, "secret")].into(),
        ..Options::default()
    };
    let mut s = Session::new(Btime::secs(1000), 5, opts);
    let csn = |s: &mut Session| {
        s.packet(Btime::secs(1000), Btime::now_real(), false);
        s.tx_csn
    };
    let first = csn(&mut s);
    assert_eq!(csn(&mut s), first);
    s.receive(Btime::secs(1000), &header(Down, 0));
    assert_eq!(csn(&mut s), first.wrapping_add(1));
}

#[test]
fn no_valid_key() {
    let old = Password { generate_to: Btime::secs(100), ..key(1, "secret") };
    for ty in AUTH_TYPES {
        let opts = Options { auth_type: ty, passwords: vec![old.clone()].into(), ..Options::default() };
        let mut s = Session::new(Btime::secs(1000), 5, opts);
        assert!(s.packet(Btime::secs(1000), Btime::now_real(), false).is_none());
        let (flags, p) = s.packet(Btime::secs(1000), Btime::secs(50), false).unwrap();
        assert_eq!((flags, p[1] & 0x3f), (Flags::AUTH, Flags::AUTH.bits()));
    }
}

/// Times of packets are rounded to be common for many sessions, but they stay within the
/// allowed jitter and remain random.
#[test]
fn rounded_times_of_packets() {
    use crate::session::random_time;
    for interval in [1, 9, 100, 3_300, 10_000, 50_000, 1_000_000] {
        let range = Btime(interval * 15 / 100);
        let mut times = std::collections::BTreeSet::new();
        for i in 0..3000 {
            // Sessions which differ in the last time a bit
            let first = Btime(7_000_000 + i % 7);
            let t = random_time(first, range);
            assert!(t >= first && t <= first + range, "{t:?} for {interval}");
            times.insert(t);
        }
        assert!(times.len() >= 3 || range.0 < 3, "{} times for {interval}", times.len());
        // One wakeup is enough for many packets.
        if interval >= 10_000 {
            let limit = range.0 / if interval >= 20_000 { 1000 } else { 500 } + 2;
            assert!(times.len() as i64 <= limit, "{} times for {interval}", times.len());
        }
    }
}

/// Two sessions connected by a link with a delay, whose options change all the time. Without
/// losses, that is never a reason for a failure. Soon after the last change and the last loss, both
/// are up and use what is configured.
#[test]
fn changes_on_both_sides() {
    use bird_core::sys::random::random_upto;
    const DELAY: Btime = Btime(3 * MS);
    let pick = |list: &[u32]| list[random_upto(list.len() as u64 - 1) as usize];
    let options = || Options {
        min_rx_int: pick(&[10_000, 50_000, 300_000]),
        min_tx_int: pick(&[10_000, 100_000, 1_000_000]),
        multiplier: pick(&[2, 3, 5]) as u8,
        demand: pick(&[0, 0, 1]) == 1,
        ..Options::default()
    };
    for round in 0..200 {
        let has_losses = round % 2 == 1;
        let start = Btime::secs(1000);
        let (end_of_changes, end) = (start + Btime::secs(6), start + Btime::secs(20));
        let (mut now, mut next_change) = (start, start + Btime::secs(2));
        let mut sides = [5, 6].map(|id| Session::new(now, id, options()));
        // Packets on the way: time of arrival, receiver and contents
        let mut link: Vec<(Btime, usize, Header)> = vec![];
        let mut history = vec![];
        let mut sent = [0; 2];
        while now < end {
            let first = link.iter().map(|p| p.0).chain(sides.iter().filter_map(Session::deadline));
            now = first.chain([next_change]).min().unwrap().max(now);
            if now >= next_change {
                let (i, opts) = (random_upto(1) as usize, options());
                history.push(format!("{} side {i} {opts:?}", now - start));
                sides[i].configure(now, opts);
                next_change += Btime(random_upto(400) as i64 * MS);
                if next_change >= end_of_changes {
                    next_change = Btime::INFINITY;
                }
            }
            for i in 0..2 {
                let mut packets = vec![];
                let s = &mut sides[i];
                for h in link.extract_if(.., |p| p.0 <= now && p.1 == i).map(|p| p.2) {
                    history.push(format!("{} side {i} got {:?} {}", now - start, h.state, h.flags));
                    let change = s.receive(now, &h);
                    assert!(has_losses || change.is_none_or(|c| c.new != Down), "{history:#?}");
                    packets.extend(h.flags.contains(Flags::POLL).then(|| s.packet(now, Btime::ZERO, true)));
                }
                while let Some(due) = s.due(now) {
                    if due == Due::Expire {
                        assert!(has_losses, "{} side {i} expired {history:#?}", now - start);
                        s.expire(now);
                    } else {
                        packets.push(s.packet(now, Btime::ZERO, false));
                    }
                }
                for p in packets {
                    sent[i] += (now > end - Btime::secs(2)) as u32;
                    if !has_losses || now > end_of_changes || random_upto(3) > 0 {
                        link.push((now + DELAY, 1 - i, Header::parse(&p.unwrap().1).unwrap().0));
                    }
                }
            }
        }
        for (i, s) in sides.iter().enumerate() {
            let (own, other) = (&s.opts, &sides[1 - i].opts);
            assert_eq!(s.loc_state, Up, "{history:#?}");
            assert_eq!(s.des_min_tx_int, own.min_tx_int, "{history:#?}");
            assert_eq!(s.req_min_rx_int, own.min_rx_int, "{history:#?}");
            let int = own.min_tx_int.max(other.min_rx_int);
            // In two seconds. Polls and answers to them verify the path in demand mode.
            let (least, most) =
                if other.demand { (0, 6) } else { (2_000_000 / int - 1, 8_000_000 / int / 3 + 2) };
            let (answers, sent) = (if own.demand || other.demand { 6 } else { 0 }, sent[i]);
            assert!((least..=most + answers).contains(&sent), "side {i} sent {sent} {own:?} {other:?}");
        }
    }
}
