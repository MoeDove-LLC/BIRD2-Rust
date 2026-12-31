//! Neighbors which send any messages in any order, right, wrong and damaged ones. [`World`] and [`Lab`]
//! check that labels, entries and reservations fit together after each of them, and at the end nothing
//! may be left.

use super::*;
use crate::random::Random;

struct Test {
    lab: Lab,
    random: Random,
}

impl Test {
    fn new(seed: u64) -> Test {
        let mut random = Random::new(seed);
        let options = crate::Options {
            max_lsps: 12,
            egress_label: [EgressLabel::Implicit, EgressLabel::Own][(random.next() % 2) as usize],
            retry: (secs(1), secs(5)),
            ..Lab::options()
        };
        let hello = random.next().is_multiple_of(2).then_some(secs(9));
        let mut lab = Lab::with(options, |i| {
            i.hello = hello;
            i.mtu = 600;
        });
        lab.world = World { ways: std::mem::take(&mut lab.world.ways), ..World::new(100..108) };
        lab.world.capacity.insert(1, 3000.0);
        Test { lab, random }
    }
    fn below(&mut self, n: usize) -> usize {
        (self.random.next() >> 33) as usize % n
    }
    fn one<T: Clone>(&mut self, all: &[T]) -> T {
        all[self.below(all.len())].clone()
    }

    /// Our tunnel, one which goes through or ends here, and a stranger.
    fn session(&mut self) -> Session {
        let ours = Session { endpoint: ip4("192.0.2.9"), tunnel: 1, extended: ip4(WE).0 };
        let here = Session { endpoint: ip4(WE), ..session() };
        self.one(&[session(), session(), Session { tunnel: 2, ..session() }, here, ours])
    }
    fn message(&mut self) -> Vec<u8> {
        let session = self.session();
        let hop = self.one(&[X, X, A, B]);
        let lsp = self.below(4) as u16;
        let steps = [Step::strict(our_address(hop.iface)), Step::strict(A.address), Step::strict(B.address)];
        let steps =
            [&steps[..], &[Step::loose(ip4("192.0.2.9")), Step::strict(ip4("198.51.100.1"))]].concat();
        let count = self.below(4);
        let route = (count > 0).then(|| {
            let more: Vec<Step> = (1..count).map(|_| self.one(&steps)).collect();
            super::route(&[&steps[..1], &more].concat())
        });
        let records =
            [None, None, Some(record(&["10.0.9.1"])), Some(record(&["10.0.9.1"; 50])), Some(record(&[WE]))];
        let unknown = [vec![], vec![0, 8, 0xe0, lsp as u8, 1, 2, 3, 4]];
        let path = TestPath {
            session,
            lsp,
            route,
            refresh: self.one(&[0, 100, 1000, 30_000, u32::MAX]),
            flags: self.one(&[None, Some(0), Some(Attribute::SHARED | Attribute::LABEL_RECORDING)]),
            passed: self.one(&unknown),
            rate: self.one(&[0.0, 1000.0, 2000.0, 5000.0]),
            record: self.one(&records),
            handle: self.below(3) as u32,
            ..TestPath::new(lsp)
        };
        let labels: Vec<(u16, u32)> =
            (0..1 + self.below(3)).map(|i| (lsp + i as u16, self.one(&[3, 0, 500, 501, 7]))).collect();
        let resv = TestResv {
            session,
            refresh: path.refresh,
            style: self.one(&[Style::Shared, Style::Shared, Style::Fixed]),
            rate: path.rate,
            record: path.record.clone(),
            common: path.passed.clone(),
            confirm: self.one(&[None, Some(ip4("192.0.2.9"))]),
            handle: self.one(&[None, None, Some(1), Some(2), Some(77)]),
            ..TestResv::new(&labels)
        };
        match self.below(12) {
            0..=3 => path.from(hop),
            4..=6 => resv.from(hop),
            7 => path.tear(hop),
            8 => resv.tear(hop),
            9 => self.error(session, lsp, hop),
            10 => {
                let source = self.one(&[1, 1, 1, 2, 0]);
                let destination = self.one(&[0, 1, 2]);
                Hello { ttl: 1, is_request: self.below(2) == 0, source, destination }.encode()
            }
            _ => self.lab.sent.last().map_or(vec![], octets_of),
        }
    }
    fn error(&mut self, session: Session, lsp: u16, hop: NextHop) -> Vec<u8> {
        let all =
            [Error::NO_BANDWIDTH, Error::NO_ROUTE, Error::RECORD_TOO_LARGE, Error::REPAIRED, Error::LOOP];
        let flags = self.below(6) as u8;
        let error = ErrorSpec { node: hop.address, flags, error: self.one(&all) };
        let flow = flow(self.one(&[1000.0, 2000.0]));
        let (passed, sender) = (Objects::default(), sender(lsp));
        if self.below(2) == 0 {
            return PathErr { ttl: 255, session, error, passed, sender, traffic: Objects::default() }
                .encode();
        }
        let filters =
            vec![Filter { flow: &flow, sender, label: None, record: None, passed: Objects::default() }];
        let hop = RsvpHop { address: hop.address, handle: 0 };
        ResvErr { ttl: 255, session, hop, error, passed, style: Style::Shared, filters }.encode()
    }

    fn step(&mut self, damage: usize) {
        match self.below(40) {
            0..=2 => {
                let time = self.one(&[50, 1000, 5000, 60_000]);
                self.lab.pass(Btime::millis(time));
            }
            3 => {
                let hop = self.one(&[Some(A), Some(B), None]);
                let all = Prefix::new(Ip4::NONE, 0);
                match hop {
                    Some(hop) => drop(self.lab.world.ways.insert(all, (hop, false))),
                    None => drop(self.lab.world.ways.remove(&all)),
                }
                self.lab.speaker.routes_changed(self.lab.now, all);
            }
            4 => {
                let iface = self.one(&[1, 2, 9]);
                let options = self.one(&[Some(Lab::iface(iface)), Some(Lab::iface(iface)), None]);
                self.lab.speaker.set_interface(self.lab.now, &mut self.lab.world, iface, options);
            }
            5 => {
                let mut options = TunnelOptions::new("t", ip4("192.0.2.9"));
                options.paths = self.one(&[vec![vec![]], vec![vec![Step::strict(A.address)], vec![]]]);
                options.bandwidth = self.one(&[0.0, 1000.0]);
                let options = self.one(&[Some(options.clone()), Some(options), None]);
                self.lab.world.now = self.lab.now;
                self.lab.speaker.set_tunnel(self.lab.now, &mut self.lab.world, 1, options);
            }
            6 => {
                let (hop, on) = (self.one(&[A, B, X]), self.below(3) > 0);
                self.lab.speaker.set_neighbor_usable(self.lab.now, &mut self.lab.world, hop, on);
            }
            // Its socket is full, or has space again.
            7 => self.lab.world.space = self.one(&[0, 1, 5, usize::MAX, usize::MAX]),
            _ => {
                let mut m = self.message();
                if self.below(100) < damage && !m.is_empty() {
                    for _ in 0..1 + self.below(3) {
                        let at = self.below(m.len());
                        m[at] ^= 1 << self.below(8);
                    }
                    if self.below(4) > 0 && m.len() >= 8 {
                        // The checksum hides nothing.
                        m[2..4].fill(0);
                    }
                }
                let from = self.one(&[X, X, A, A, B]);
                let ttl = self.one(&[255, 255, 255, 254, 2]);
                self.lab.receive_with_ttl(from, ttl, &m);
                // Only the last ones are of interest.
                let len = self.lab.sent.len();
                self.lab.sent.drain(..len.saturating_sub(20));
            }
        }
        self.lab.settle();
    }
    /// Without tunnels and refreshes, everything ends.
    fn finish(mut self) {
        self.lab.world.space = usize::MAX;
        self.lab.speaker.set_tunnel(self.lab.now, &mut self.lab.world, 1, None);
        self.lab.settle();
        self.lab.pass(secs(200));
        let left = self.lab.speaker.lsps();
        if self.random.next().is_multiple_of(2) {
            // Those which would live for days, as their neighbors have said
            self.lab.speaker.shutdown(self.lab.now, &mut self.lab.world);
            self.lab.settle();
        } else {
            self.lab.pass(secs(6 * 24 * 3600));
        }
        assert_eq!(self.lab.speaker.lsps(), [], "{left:?}");
        self.lab.no_lsps();
        self.lab.pass(secs(700));
        assert_eq!(self.lab.speaker.neighbors(), []);
    }
}

fn run(count: u64, damage: usize) {
    let number =
        |name: &str, default: u64| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
    let seed = number("SEED", 0);
    for s in seed..seed + number("COUNT", count) {
        let result = std::panic::catch_unwind(|| {
            let mut test = Test::new(s);
            (0..400).for_each(|_| test.step(damage));
            test.finish();
        });
        assert!(result.is_ok(), "SEED={s} COUNT=1");
    }
}
#[test]
fn random_messages() {
    run(100, 0);
}
#[test]
fn damaged_messages() {
    run(100, 50);
}
