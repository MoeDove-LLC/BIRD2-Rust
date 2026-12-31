//! Speed of tables with a million networks. Run it by
//! `cargo test --release -p bird-core table::tests::bench -- --ignored --nocapture`

use super::*;
use crate::hostcache::rta_apply_hostentry;
use std::time::{Duration, Instant};

/// Number of networks; the variable `NETS` changes it.
fn nets() -> u32 {
    std::env::var("NETS").ok().and_then(|n| n.parse().ok()).unwrap_or(1_000_000)
}
const SOURCES: usize = 4;
const EA_MED: crate::attrs::EaCode = crate::attrs::ea_code(ProtoClassId::Bgp, 0x04);
/// Networks with the same attributes, as in one BGP update.
const GROUP: u32 = 5;

/// Protocol which only counts changes.
struct Counter {
    id: ProtoId,
    changes: Rc<Cell<u32>>,
}
impl Proto for Counter {
    crate::proto_common!();

    fn rt_notify(&mut self, _: &mut Core, _: ChannelId, _: &NetAddr, _: Option<&Rte>, _: Option<&Rte>) {
        self.changes.set(self.changes.get() + 1);
    }
}

struct Bench {
    w: World,
    t: TableId,
    changes: Rc<Cell<u32>>,
}
impl Bench {
    fn listener(&mut self, mode: RaMode) -> Listener {
        let changes = self.changes.clone();
        let p = add_proto(&mut self.w.core, &FAKE, "counter", |id| Box::new(Counter { id, changes }));
        Listener { ch: add_channel(&mut self.w.core, p, self.t, mode), record: Default::default() }
    }
    /// Run a phase and print its duration; `ops` changes should take less than
    /// `limit` each. The limit is rough, it is to find a quadratic behaviour.
    fn phase(&mut self, name: &str, ops: u32, limit: Duration, f: impl FnOnce(&mut Bench)) {
        self.changes.set(0);
        let start = Instant::now();
        f(self);
        let time = start.elapsed();
        println!(
            "{name:<34} {:>7.2} s {:>6} ns/op {:>9} announced, {:>5} MB",
            time.as_secs_f64(),
            time.as_nanos() / ops as u128,
            self.changes.get(),
            memory()
        );
        assert!(time < limit * ops, "{name} is too slow");
    }
}
/// Resident memory of the process in MB.
fn memory() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find_map(|l| l.strip_prefix("VmRSS:"));
    line.and_then(|l| l.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0) / 1024
}
/// Mostly /24, scattered over the address space.
fn prefix(i: u32) -> NetAddr {
    let len = if i.is_multiple_of(3) { 22 } else { 24 };
    NetAddr::ip4(Ip4(0x0100_0000 + (i << 10)), len)
}

fn run(sorted: bool, mode: RaMode) {
    let count = nets();
    const SLOW: Duration = Duration::from_micros(40);
    println!("\nsorted: {sorted}, mode {mode:?}");
    let mut w = World::new();
    let igp = w.table("igp", NetType::Ip4, |_| {});
    let t = w.table("master4", NetType::Ip4, |o| (o.sorted, o.trie) = (sorted, Some(true)));
    let ospf = w.source(igp, "ospf");
    let sources: Vec<ChannelId> = (0..SOURCES).map(|i| w.source(t, &format!("bgp{i}"))).collect();
    let mut b = Bench { w, t, changes: Default::default() };
    let first = b.listener(mode);
    b.w.start_export(&first);
    b.w.finish_feed(&first);
    for i in 0..SOURCES as u32 {
        b.w.update(ospf, &NetAddr::host(gateway(i)), 0, i + 1);
    }

    let load = |b: &mut Bench, metric: u32| {
        for (s, ch) in sources.iter().enumerate() {
            let he = b.w.core.rt_get_hostentry(igp, gateway(s as u32), IpAddr::NONE, t);
            let src = b.w.src(*ch, 0);
            for i in 0..count / GROUP {
                let mut a = route(0, 0);
                rta_apply_hostentry(&mut a, &he, &[]);
                a.eattrs.set_int(EA_MED, 0, crate::attrs::EaType::Int, i + metric);
                let a = Rc::new(a);
                for j in 0..GROUP {
                    let r = Rte { attrs: a.clone(), ..Rte::new(route(0, 0), &src) };
                    b.w.core.rte_update(*ch, &prefix(i * GROUP + j), Some(r), &src);
                }
                // As the hook of a socket does.
                b.w.core.run_deferred();
            }
        }
    };
    let all = count * SOURCES as u32;
    b.phase("load", all, SLOW, |b| load(b, 0));
    assert_eq!(b.w.core.tables[t].fib.len(), count as usize);
    assert_eq!(b.w.core.tables[t].rt_count, all);
    b.phase("the same updates", all, SLOW, |b| load(b, 0));
    b.phase("changed updates", all, SLOW, |b| load(b, 1));
    b.phase("feed of another channel", count, SLOW, |b| {
        let second = b.listener(mode);
        b.w.start_export(&second);
        b.w.finish_feed(&second);
        b.w.core.channel_set_export_state(second.ch, ExportState::Down);
    });
    b.phase("change of a next hop", all, SLOW, |b| {
        b.w.update(ospf, &NetAddr::host(gateway(0)), 0, 9);
        b.w.run_table(igp);
        b.w.run_table(t);
    });
    b.phase("refresh of one source", count, SLOW, |b| {
        b.w.core.rt_refresh_begin(t, sources[1]);
        b.w.core.rt_refresh_end(t, sources[1]);
        b.w.run_table(t);
    });
    assert_eq!(b.w.core.tables[t].rt_count, all - count);
    b.phase("withdraws of all", all, SLOW, |b| {
        for ch in &sources {
            let src = b.w.src(*ch, 0);
            for i in 0..count {
                b.w.core.rte_update(*ch, &prefix(i), None, &src);
                b.w.core.run_deferred();
            }
        }
    });
    assert!(b.w.core.tables[t].fib.is_empty());
}

#[test]
#[ignore = "takes long"]
fn million_networks() {
    run(false, RaMode::Optimal);
    run(false, RaMode::Any);
    run(true, RaMode::Accepted);
    run(false, RaMode::Merged);
}

/// Many routes for the same network do not happen, but they must not stop the
/// daemon.
#[test]
#[ignore = "takes long"]
fn many_routes_of_one_network() {
    const ROUTES: u32 = 20_000;
    for sorted in [false, true] {
        let mut w = World::new();
        let t = w.table("master4", NetType::Ip4, |o| o.sorted = sorted);
        let a = w.source(t, "a");
        let mut b = Bench { w, t, changes: Default::default() };
        let l = b.listener(RaMode::Optimal);
        b.w.start_export(&l);
        b.w.finish_feed(&l);
        b.phase("routes of one network", ROUTES, Duration::from_millis(1), |b| {
            for i in 0..ROUTES {
                b.w.update(a, &net(1), i as u64, ROUTES - i);
                b.w.core.run_deferred();
            }
        });
    }
}

/// Every route flaps so often that it is suppressed, and later all return at once.
#[test]
#[ignore = "takes long"]
fn flapping_routes() {
    const ROUTES: u32 = 500_000;
    const LIMIT: Duration = Duration::from_micros(40);
    for cf in [None, Some(crate::damping::DampingConfig::default())] {
        println!("\ndamping: {}", cf.is_some());
        let mut w = World::new();
        let t = w.ip4_table();
        let a = w.source(t, "a");
        w.core.damping_configure(a, cf.clone().map(Rc::new).as_ref());
        let mut b = Bench { w, t, changes: Default::default() };
        let l = b.listener(RaMode::Optimal);
        b.w.start_export(&l);
        b.w.finish_feed(&l);
        let src = b.w.src(a, 0);
        let announce = |b: &mut Bench| {
            for i in 0..ROUTES / GROUP {
                let mut attrs = route(0, 0);
                attrs.eattrs.set_int(EA_MED, 0, crate::attrs::EaType::Int, i);
                let attrs = Rc::new(attrs);
                for j in 0..GROUP {
                    let r = Rte::new(attrs.clone(), &src);
                    b.w.core.rte_update(a, &prefix(i * GROUP + j), Some(r), &src);
                }
            }
        };
        let withdraw = |b: &mut Bench| {
            (0..ROUTES).for_each(|i| b.w.core.rte_update(a, &prefix(i), None, &src));
        };
        b.phase("load", ROUTES, LIMIT, announce);
        b.phase("the same updates", ROUTES, LIMIT, announce);
        for i in 1..=7 {
            b.phase(&format!("withdraw {i}"), ROUTES, LIMIT, withdraw);
            b.phase(&format!("announcement {i}"), ROUTES, LIMIT, announce);
        }
        if cf.is_none() {
            continue;
        }
        let damped = b.w.stats(a).damp_routes;
        println!("{damped} routes suppressed");
        // They have flapped at slightly different times.
        for (what, hours) in [("release", 1), ("removal of histories", 2)] {
            b.w.core.evloop.now += Btime::secs(3600 * hours);
            let mut longest = Duration::ZERO;
            b.phase(what, ROUTES, LIMIT, |b| loop {
                let due = b.w.core.channels[a].damping.as_deref().and_then(|d| d.next_due());
                if due.is_none_or(|t| t > b.w.core.now()) {
                    break;
                }
                let start = Instant::now();
                b.w.core.damping_timer(a);
                longest = longest.max(start.elapsed());
            });
            println!("the longest step took {} us", longest.as_micros());
        }
        assert_eq!(b.w.stats(a).imp_routes, ROUTES);
    }
}
