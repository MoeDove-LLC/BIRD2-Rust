//! Time and memory of many LSPs which go through one router. `cargo run --release -p bird-proto-rsvp
//! --example load -- 10000 20`
//!
//! Half of the neighbors are before us and half of them behind us. Each LSP has a recorded route with
//! labels, an explicit route and a session of its own. Prints time and memory of each step.

use bird_lib::{Btime, Ip4};
use bird_proto_rsvp::packet::*;
use bird_proto_rsvp::*;
use bird_sys::alloc::MiMalloc;
use std::time::Instant;

#[global_allocator]
static ALLOCATOR: MiMalloc = MiMalloc;

/// Resident memory in MB.
fn memory() -> f64 {
    let sizes = std::fs::read_to_string("/proc/self/statm").expect("no /proc");
    let pages: f64 = sizes.split(' ').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0.0);
    pages * 4096.0 / 1e6
}

/// Interface k has the network 10.k.0.0/30, where we have the first address and the neighbor the second one.
fn ours(k: u32) -> Ip4 {
    Ip4(0x0a00_0001 + (k << 16))
}
fn neighbor(k: u32) -> NextHop {
    NextHop { iface: k, address: Ip4(0x0a00_0002 + (k << 16)) }
}
fn session(i: u32) -> Session {
    Session { endpoint: Ip4(0xc633_6401 + i % 100), tunnel: i as u16, extended: 0xc612_0000 + i / 100 }
}
fn sender(i: u32) -> Sender {
    Sender { address: Ip4(0xc612_0000 + i / 100), lsp: 1 }
}

/// Steps lead over the links, so there are no other routes.
struct Links {
    next_label: u32,
}
impl Outside for Links {
    fn new_label(&mut self) -> Option<u32> {
        self.next_label += 1;
        Some(self.next_label)
    }
    fn ways(&mut self, to: Prefix) -> NextHops {
        let k = (to.address.0 >> 16) & 0xff;
        Some(neighbor(k)).into_iter().filter(|n| n.address == to.address).collect()
    }
    fn neighbors(&mut self, to: Prefix) -> NextHops {
        self.ways(to)
    }
}

struct Load {
    speaker: Speaker,
    links: Links,
    now: Btime,
    neighbors: u32,
    /// Changes of entries, messages, and octets for neighbors.
    changes: usize,
    messages: usize,
    sent: usize,
}

impl Load {
    fn settle(&mut self) {
        while let Some(a) = self.speaker.next_action() {
            match a {
                Action::Entry { .. } => self.changes += 1,
                Action::Write { iface } => {
                    while let Some(d) = self.speaker.transmit(self.now, iface) {
                        self.messages += 1;
                        self.sent += match d.packet {
                            Packet::Message(m) => m.len(),
                            Packet::Whole(p) => p.iter().map(Vec::len).sum(),
                        };
                    }
                }
                _ => {}
            }
        }
    }
    /// Messages from their neighbors, about as many at once as a socket has.
    fn receive(&mut self, messages: &[(u32, Vec<u8>)]) {
        for part in messages.chunks(100) {
            for (k, m) in part {
                let at = Arrival { iface: *k, from: neighbor(*k).address, to: ours(*k), ttl: 255 };
                self.speaker.receive(self.now, &mut self.links, &at, m);
            }
            self.settle();
        }
    }
    fn pass(&mut self, time: Btime) {
        let end = self.now + time;
        while self.speaker.next_time() <= end {
            self.now = self.now.max(self.speaker.next_time());
            self.speaker.timeout(self.now, &mut self.links);
            self.settle();
        }
        self.now = end;
    }
    /// The neighbor before LSP i, and that behind it.
    fn from(&self, i: u32) -> u32 {
        1 + i % (self.neighbors / 2)
    }
    fn to(&self, i: u32) -> u32 {
        1 + self.neighbors / 2 + i / 7 % (self.neighbors / 2)
    }
    fn paths(&self, lsps: u32) -> Vec<(u32, Vec<u8>)> {
        let attribute = Attribute {
            flags: Attribute::SHARED | Attribute::LABEL_RECORDING,
            name: b"a tunnel",
            ..Attribute::NONE
        };
        let bucket = Bucket { rate: 1e6, burst: 1e6, peak: f32::INFINITY, min_packet: 20, max_packet: 1500 };
        let (attribute, traffic) = (attribute.encode(), bucket.encode());
        let path = |i: u32| {
            let (from, mut route, mut record) = (self.from(i), vec![], vec![]);
            let steps = [ours(from), neighbor(self.to(i)).address];
            steps.iter().for_each(|a| Step::strict(*a).push(&mut route));
            (0..3).for_each(|k| Step::strict(Ip4(0x0b00_0000 + k)).push(&mut route));
            Record::Address { address: neighbor(from).address, flags: 0 }.push(&mut record);
            Record::Label { label: 1000 + i, flags: Record::GLOBAL_LABEL }.push(&mut record);
            let m = Path {
                ttl: 255,
                session: session(i),
                hop: RsvpHop { address: neighbor(from).address, handle: 7 },
                refresh: 30_000,
                route: Some(&route),
                l3pid: L3_IP4,
                attribute: Some(&attribute),
                passed: Objects::default(),
                sender: sender(i),
                traffic: &traffic,
                adspec: None,
                record: Some(&record),
            };
            (from, m.encode())
        };
        (0..lsps).map(path).collect()
    }
    fn resvs(&self, lsps: u32) -> Vec<(u32, Vec<u8>)> {
        let bucket = Bucket { rate: 1e6, burst: 1e6, peak: f32::INFINITY, min_packet: 20, max_packet: 1500 };
        let flow = Flow { service: Service::ControlledLoad, bucket }.encode();
        let resv = |i: u32| {
            let (to, mut record) = (self.to(i), vec![]);
            for k in 0..3 {
                Record::Address { address: Ip4(0x0b00_0000 + k), flags: 0 }.push(&mut record);
                Record::Label { label: 2000 + i, flags: Record::GLOBAL_LABEL }.push(&mut record);
            }
            let filter = Filter {
                flow: &flow,
                sender: sender(i),
                label: Some(100_000 + i),
                record: Some(&record),
                passed: Objects::default(),
            };
            let m = Resv {
                ttl: 255,
                session: session(i),
                hop: RsvpHop { address: neighbor(to).address, handle: to },
                refresh: 30_000,
                confirm: None,
                passed: Objects::default(),
                style: Style::Shared,
                filters: vec![filter],
            };
            (to, m.encode())
        };
        (0..lsps).map(resv).collect()
    }
}

fn main() {
    let mut args = std::env::args().skip(1).map(|a| a.parse().expect("a number"));
    let (lsps, neighbors) = (args.next().unwrap_or(10_000), args.next().unwrap_or(20));
    let options = Options { max_lsps: lsps as usize, ..Options::new(Ip4::new(192, 0, 2, 1)) };
    let mut load = Load {
        speaker: Speaker::new(options, 1),
        links: Links { next_label: 100_000 },
        now: Btime::secs(1000),
        neighbors,
        changes: 0,
        messages: 0,
        sent: 0,
    };
    for k in 1..=neighbors {
        load.speaker.set_address(load.now, ours(k), true);
        let options = InterfaceOptions::new(ours(k));
        load.speaker.set_interface(load.now, &mut load.links, k, Some(options));
    }
    let (paths, resvs) = (load.paths(lsps), load.resvs(lsps));
    let (mut last, start) = (Instant::now(), memory());
    let mut step = |name: &str, load: &mut Load| {
        let time = last.elapsed().as_secs_f64() * 1e3;
        let (changes, messages, sent) = (load.changes, load.messages, load.sent as f64 / 1e6);
        let used = memory() - start;
        let messages = format!("{messages:6} messages, {sent:5.1} MB");
        println!("{name:32} {time:7.1} ms {used:6.1} MB, {changes:6} entries, {messages}");
        (load.changes, load.messages, load.sent) = (0, 0, 0);
        last = Instant::now();
    };
    load.receive(&paths);
    step("all Path", &mut load);
    load.receive(&resvs);
    step("all Resv", &mut load);
    assert_eq!(load.speaker.lsps().iter().filter(|l| l.label.is_some()).count(), lsps as usize);
    step("(all LSPs as for a command)", &mut load);
    load.pass(Btime::secs(60));
    step("early repetitions of 60 s", &mut load);
    for _ in 0..2 {
        load.receive(&paths);
        load.receive(&resvs);
        step("refreshes of all neighbors", &mut load);
        load.pass(Btime::secs(30));
        step("our refreshes of 30 s", &mut load);
    }
    let set = |load: &mut Load, k, on| {
        load.speaker.set_neighbor_usable(load.now, &mut load.links, neighbor(k), on);
        load.settle();
    };
    set(&mut load, neighbors, false);
    step("one neighbor behind us is lost", &mut load);
    set(&mut load, neighbors, true);
    load.receive(&paths);
    load.receive(&resvs);
    step("its LSPs come again", &mut load);
    set(&mut load, 1, false);
    step("one neighbor before us is lost", &mut load);
    set(&mut load, 1, true);
    load.receive(&paths);
    load.receive(&resvs);
    step("its LSPs come again", &mut load);
    load.speaker.shutdown(load.now, &mut load.links);
    load.settle();
    step("the end", &mut load);
    assert_eq!(load.speaker.lsps().len(), 0);
}
