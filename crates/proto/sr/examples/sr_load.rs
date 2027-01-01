//! Time and memory of a large area, and of what one evil router can do.
//! `cargo run --release -p bird-proto-sr --example sr_load -- 5000 4`: routers, and SIDs of each of them.
//!
//! Prints time and memory of each step. The database of the IGP exists before, so its records do not count.

use bird_core::lib::{Btime, Ip4, IpAddr, NetAddr};
use bird_core::linkstate::*;
use bird_proto_sr::*;
use bird_sys::alloc::MiMalloc;
use std::rc::Rc;
use std::time::Instant;

#[global_allocator]
static ALLOCATOR: MiMalloc = MiMalloc;

/// Neighbors, and equal next hops of each route. So each neighbor is used by a quarter of all routes.
const NEIGHBORS: u32 = 16;
const WAYS: u32 = 4;
const OURS: u32 = 0xc0a8_0001;

/// Resident memory in MB.
fn memory() -> f64 {
    let sizes = std::fs::read_to_string("/proc/self/statm").expect("no /proc");
    let pages: f64 = sizes.split(' ').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0.0);
    pages * 4096.0 / 1e6
}

fn blocks(start: u32, length: u32) -> LabelBlocks {
    LabelBlocks::new([LabelBlock { start, length }])
}
fn router(r: u32) -> LsKey {
    LsKey::Router(0xc000_0000 + r)
}
fn network(i: u32) -> NetAddr {
    NetAddr::ip4(Ip4(0x0b00_0000 + i), 32)
}
fn gateway(k: u32) -> IpAddr {
    Ip4(0x0a00_0002 + (k << 8)).into()
}
fn prefix(i: u32, index: u32) -> LsPrefix {
    let sid = PrefixSid { algorithm: 0, flags: SidFlags::empty(), sid: SidValue::Index(index), count: 1 };
    LsPrefix { net: network(i), flags: PrefixFlags::NODE, sids: [sid].into_iter().collect() }
}
fn record(r: u32, global: LabelBlocks, prefixes: Vec<LsPrefix>) -> Rc<LsNode> {
    let sr = SrCaps { algorithms: [0].into_iter().collect(), global, ..SrCaps::default() };
    Rc::new(LsNode { prefixes, sr: Some(Box::new(sr)), ..LsNode::new(router(r)) })
}

struct Labels(u32);
impl Outside for Labels {
    fn new_label(&mut self) -> Option<u32> {
        self.0 += 1;
        Some(self.0)
    }
}

struct Load {
    speaker: Speaker,
    labels: Labels,
    changes: usize,
    now: Btime,
}
impl Load {
    fn settle(&mut self) {
        while let Some(a) = self.speaker.next_action(self.now, &mut self.labels) {
            self.changes += usize::from(matches!(a, Action::Entry { .. } | Action::Path { .. }));
        }
    }
    /// Routes to all networks which go through this neighbor, or through all, without the lost one.
    fn set_routes(&mut self, networks: u32, through: Option<u32>, lost: Option<u32>) {
        for i in 0..networks {
            let ways = (0..WAYS).map(|w| (i + w * NEIGHBORS / WAYS) % NEIGHBORS);
            if through.is_some_and(|k| !ways.clone().any(|w| w == k)) {
                continue;
            }
            let hops = ways.filter(|k| Some(*k) != lost);
            let hops = hops.map(|k| RouteHop { gateway: gateway(k), iface: k + 1, weight: 0, onlink: false });
            self.speaker
                .set_route(&network(i), Some(&Route::Via { hops: hops.collect(), metric: 10, origin: None }));
        }
    }
    fn set_record(&mut self, record: &Rc<LsNode>) {
        self.speaker.set_record(record.key, Some(record));
    }
}

fn main() {
    let mut args = std::env::args().skip(1).map(|a| a.parse().expect("a number"));
    let (routers, sids) = (args.next().unwrap_or(5000), args.next().unwrap_or(4));
    let networks: u32 = routers * sids;
    let global = blocks(100_000, 200_000);
    // Neighbors have other blocks than we.
    let block = |r: u32| blocks(100_000 + r % NEIGHBORS, 200_000);
    let own = |r: u32| (r * sids..(r + 1) * sids).map(|i| prefix(i, i)).collect::<Vec<_>>();
    let records: Vec<_> = (0..routers).map(|r| record(r, block(r), own(r))).collect();
    let evil = |index: fn(u32) -> u32| {
        record(routers, global.clone(), (0..1 << 16).map(|i| prefix((1 << 20) + i, index(i))).collect())
    };
    let small_blocks = LabelBlocks::new((0..5000).map(|i| LabelBlock { start: 16 + 2 * i, length: 1 }));

    let options = Options::new(OURS, global.clone(), blocks(15_000, 1000));
    let mut load = Load {
        speaker: Speaker::new(Btime::ZERO, options),
        labels: Labels(500_000),
        changes: 0,
        now: Btime(1),
    };
    let start = memory();
    let step = |name: &str, load: &mut Load, event: &dyn Fn(&mut Load)| {
        let begin = Instant::now();
        event(load);
        load.settle();
        let time = begin.elapsed().as_secs_f64() * 1e3;
        println!("{name:42} {time:8.3} ms {:6.1} MB, {:6} changes", memory() - start, load.changes);
        load.changes = 0;
    };

    step("records, neighbors and routes", &mut load, &|l| {
        records.iter().for_each(|r| l.set_record(r));
        for k in 0..NEIGHBORS {
            let LsKey::Router(id) = router(k) else { return };
            l.speaker.set_neighbor(k + 1, gateway(k), Some(id));
        }
        l.set_routes(networks, None, None);
    });
    for _ in 0..2 {
        step("one next hop is lost", &mut load, &|l| {
            l.speaker.set_neighbor(1, gateway(0), None);
            l.set_routes(networks, Some(0), Some(0));
        });
        step("it comes back", &mut load, &|l| {
            let LsKey::Router(id) = router(0) else { return };
            l.speaker.set_neighbor(1, gateway(0), Some(id));
            l.set_routes(networks, Some(0), None);
        });
    }
    for new in [blocks(400_000, 200_000), block(1)] {
        step("another block of a neighbor", &mut load, &|l| l.set_record(&record(1, new.clone(), own(1))));
    }
    let far = routers - 1;
    let last = far * sids;
    for index in [150_000, last] {
        step("another SID of a router", &mut load, &|l| {
            let mut prefixes = own(far);
            prefixes[0] = prefix(last, index);
            l.set_record(&record(far, block(far), prefixes));
        });
    }
    step("another attribute of a router", &mut load, &|l| {
        l.set_record(&Rc::new(LsNode { te_addr: gateway(99), ..(*records[far as usize]).clone() }));
    });
    let moved = |start| Options::new(OURS, blocks(start, 200_000), blocks(15_000, 1000));
    step("our block moves", &mut load, &|l| assert!(l.speaker.reconfigure(l.now, moved(600_000))));
    load.now = load.speaker.next_time();
    step("the old labels are removed", &mut load, &|l| l.speaker.timeout(l.now));

    println!("\nOne evil router");
    step("65536 SIDs with the index of somebody", &mut load, &|l| l.set_record(&evil(|_| 5)));
    step("no records of it", &mut load, &|l| l.speaker.set_record(router(routers), None));
    step("65536 SIDs, two for each index", &mut load, &|l| l.set_record(&evil(|i| i / 2)));
    step("no records of it", &mut load, &|l| l.speaker.set_record(router(routers), None));
    step("a neighbor with 5000 small blocks", &mut load, &|l| {
        l.set_record(&record(1, small_blocks.clone(), own(1)));
    });
    step("everything ends", &mut load, &|l| l.speaker.shutdown());
}
