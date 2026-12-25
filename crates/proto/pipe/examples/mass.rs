//! Costs of the core alone: many static routes go through a pipe to another
//! table. `cargo run --release -p bird-proto-pipe --example mass -- 200000`
//!
//! Prints processor time and memory of each step. For a comparison with the
//! original see `tests/perf`.

use bird_proto_pipe::PIPE;
use bird_proto_static::STATIC;
use bird_sys::alloc::MiMalloc;
use bird_testkit::Lab;
use std::fmt::Write;

#[global_allocator]
static ALLOCATOR: MiMalloc = MiMalloc;

/// Processor time in milliseconds and resident memory in MB.
fn usage() -> (f64, f64) {
    let read = |f: &str| std::fs::read_to_string(f).expect("no /proc");
    let stat = read("/proc/self/schedstat");
    let ns: f64 = stat.split(' ').next().and_then(|x| x.parse().ok()).unwrap_or(0.0);
    let pages: f64 = read("/proc/self/statm").split(' ').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0.0);
    (ns / 1e6, pages * 4096.0 / 1e6)
}

fn main() {
    let count: u32 = std::env::args().nth(1).map_or(200_000, |a| a.parse().expect("number of routes"));
    let rounds: u32 = std::env::args().nth(2).map_or(2, |a| a.parse().expect("number of rounds"));
    let mut cf = String::from(
        "ipv4 table t1; ipv4 table t2;
        protocol pipe p { table t1; peer table t2; import none; export all; }
        protocol static s { disabled; ipv4 { table t1; };\n",
    );
    for i in 0..count {
        let a = 0x0a00_0000 + (i << 8);
        writeln!(cf, "route {}/24 blackhole;", std::net::Ipv4Addr::from(a)).expect("a string");
    }
    cf.push('}');

    let mut lab = Lab::new(&[&PIPE, &STATIC]);
    let mut last = usage().0;
    let mut step = |name: &str, lab: &Lab, routes: u32| {
        let have = lab.table("t2").rt_count;
        assert_eq!(have, routes, "routes after {name}");
        let (cpu, mem) = usage();
        println!("{name:10} {:8.1} ms {mem:8.1} MB", cpu - last);
        last = cpu;
    };
    lab.configure(&cf);
    drop(cf);
    step("configure", &lab, 0);
    for _ in 0..rounds {
        lab.command("enable s");
        lab.settle();
        step("enable", &lab, count);
        lab.command("disable s");
        lab.settle();
        step("disable", &lab, 0);
    }
}
