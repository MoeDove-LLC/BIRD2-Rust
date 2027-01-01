//! Time and memory of many labels: one router with many neighbors, each of which has a label
//! for every class. `cargo run --release -p bird-proto-ldp --example ldp_load -- 20000 20`
//!
//! Prints time and memory of each step.

use bird_lib::{Btime, Ip4, IpAddr, NetAddr};
use bird_proto_ldp::packet::*;
use bird_proto_ldp::*;
use bird_sys::alloc::MiMalloc;
use std::time::Instant;

#[global_allocator]
static ALLOCATOR: MiMalloc = MiMalloc;

const NOW: Btime = Btime::secs(1);
/// Next hops of each route.
const WAYS: u32 = 2;

/// Resident memory in MB.
fn memory() -> f64 {
    let sizes = std::fs::read_to_string("/proc/self/statm").expect("no /proc");
    let pages: f64 = sizes.split(' ').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0.0);
    pages * 4096.0 / 1e6
}

/// Router ID and transport address of a neighbor, and its address on interface k.
fn router(k: u32) -> u32 {
    0xc000_0300 + k
}
fn gateway(k: u32) -> IpAddr {
    Ip4(0x0a00_0002 + (k << 8)).into()
}
fn class(i: u32) -> NetAddr {
    NetAddr::ip4(Ip4(0x0b00_0000 + i), 32)
}

struct Load {
    speaker: Speaker,
    conns: Vec<ConnId>,
    next_label: u32,
    /// Changes of entries and paths, and octets for neighbors.
    changes: usize,
    sent: usize,
}

impl Load {
    fn settle(&mut self) {
        let next_label = &mut self.next_label;
        let mut new_label = || {
            *next_label += 1;
            Some(*next_label)
        };
        while let Some(a) = self.speaker.next_action(NOW, &mut new_label) {
            match a {
                Action::Path { .. } | Action::Entry { .. } => self.changes += 1,
                Action::Write { conn } => loop {
                    let data = self.speaker.transmit(NOW, conn);
                    if data.is_empty() {
                        break;
                    }
                    self.sent += data.len();
                },
                _ => {}
            }
        }
    }
    /// A session with neighbor k, which has a label for each class.
    fn connect(&mut self, k: u32, data: &[u8]) {
        let transport = Ip4(router(k));
        let hello = Hello {
            hold: INFINITE_HOLD,
            targeted: false,
            request: false,
            ttl_security: false,
            transport: Some(transport),
            transport6: None,
            sequence: None,
        };
        let hello = datagram(LdpId::platform(router(k)), &Body::Hello(hello));
        let arrival = Arrival { iface: k, from: gateway(k), is_multicast: true };
        self.speaker.receive_hello(NOW, &arrival, &hello).expect("a good Hello");
        let conn = self.speaker.accept(NOW, transport.into()).expect("a connection");
        let mut used = 0;
        // As much as is received at once from a socket
        for end in (0..data.len()).step_by(1 << 16).skip(1).chain([data.len()]) {
            used += self.speaker.receive(NOW, conn, &data[used..end]);
        }
        assert_eq!(used, data.len());
        self.conns.push(conn);
        self.settle();
    }
    /// Routes through neighbors, beginning with this one.
    fn set_routes(&mut self, classes: u32, neighbors: u32, first: u32) {
        for i in 0..classes {
            let hops = (0..WAYS.min(neighbors)).map(|w| {
                let k = (i + w + first) % neighbors + 1;
                RouteHop { gateway: gateway(k), iface: k, weight: 0, onlink: false }
            });
            self.speaker.set_route(&class(i), Some(&Route::Via { hops: hops.collect(), metric: 10 }));
        }
        self.settle();
    }
}

/// Everything which a neighbor sends.
fn messages(classes: u32, k: u32) -> Vec<u8> {
    let mut w = Writer::new(LdpId::platform(router(k)));
    w.push(&Body::Init(Init {
        keepalive: 180,
        on_demand: false,
        loop_detection: false,
        path_limit: 0,
        max_pdu: MAX_PDU,
        receiver: LdpId::platform(router(0)),
        restart: None,
        capabilities: vec![],
    }));
    w.push(&Body::KeepAlive);
    w.push(&Body::Address(AddressMessage {
        withdraw: false,
        family: Family::Ip4,
        addresses: vec![gateway(k)],
    }));
    for i in 0..classes {
        w.push(&Body::Label(LabelMessage::new(LabelKind::Mapping, class(i).into(), Some(1000 + i))));
    }
    w.take()
}

/// A neighbor which means all of its labels, all of ours and all once more, again and again.
fn wildcards(k: u32) -> Vec<u8> {
    let mut w = Writer::new(LdpId::platform(router(k)));
    for _ in 0..1000 {
        for kind in [LabelKind::Withdraw, LabelKind::Release, LabelKind::Request] {
            w.push(&Body::Label(LabelMessage::new(kind, Fec::Family(Family::Ip4), None)));
        }
    }
    w.take()
}

fn main() {
    let mut args = std::env::args().skip(1).map(|a| a.parse().expect("a number"));
    let (classes, neighbors) = (args.next().unwrap_or(20_000), args.next().unwrap_or(20));
    let mut load = Load {
        speaker: Speaker::new(NOW, Options::new(router(0), Ip4(router(0)).into())),
        conns: vec![],
        next_label: 100_000,
        changes: 0,
        sent: 0,
    };
    (1..=neighbors).for_each(|k| load.speaker.set_interface(NOW, k, Some(HelloTimes::LINK)));
    let data: Vec<Vec<u8>> = (1..=neighbors).map(|k| messages(classes, k)).collect();
    let (mut last, start) = (Instant::now(), memory());
    let mut step = |name: &str, load: &mut Load| {
        let time = last.elapsed().as_secs_f64() * 1e3;
        let (changes, sent) = (load.changes, load.sent as f64 / 1e6);
        println!(
            "{name:26} {time:7.1} ms {:6.1} MB, {changes:6} entries, {sent:5.1} MB sent",
            memory() - start
        );
        (load.changes, load.sent) = (0, 0);
        last = Instant::now();
    };
    load.set_routes(classes, neighbors, 0);
    step("routes", &mut load);
    (1..=neighbors).for_each(|k| load.connect(k, &data[k as usize - 1]));
    step("all sessions", &mut load);
    for _ in 0..2 {
        let conn = load.conns.remove(0);
        load.speaker.closed(NOW, conn);
        load.settle();
        step("one session ends", &mut load);
        load.connect(1, &data[0]);
        let conn = load.conns.pop().expect("the new connection");
        load.conns.insert(0, conn);
        step("it comes back", &mut load);
    }
    for first in [WAYS, 0] {
        load.set_routes(classes, neighbors, first);
        step("all next hops change", &mut load);
    }
    let conn = load.conns[0];
    load.speaker.receive(NOW, conn, &wildcards(1));
    load.settle();
    step("3000 wildcards", &mut load);
    (0..classes).for_each(|i| load.speaker.set_route(&class(i), None));
    load.settle();
    step("no routes", &mut load);
}
