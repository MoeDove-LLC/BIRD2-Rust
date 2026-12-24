//! Random sequences of reconfigurations and commands. Whatever has happened, the
//! result must be the same as of a daemon started with the last configuration.

use bird_core::conf::Reconfig;
use bird_core::prelude::*;
use bird_proto_pipe::PIPE;
use bird_proto_static::STATIC;
use bird_testkit::Lab;

/// Small generator of random numbers (xorshift).
struct Random(u64);
impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
    fn pick<'a>(&mut self, list: &[&'a str]) -> &'a str {
        list[self.below(list.len() as u64) as usize]
    }
}

const FILTERS: [&str; 5] =
    ["all", "none", "where net.len = 16", "where net ~ [10.0.0.0/14+]", "filter { preference = 7; accept; }"];
/// Tables connected by pipes; there is just one way between any two of them.
const PIPES: [(&str, &str); 3] = [("t1", "t2"), ("t2", "t3"), ("t2", "t4")];

fn config(r: &mut Random) -> String {
    let mut s = "ipv4 table t1; ipv4 table t2; ipv4 table t3; ipv4 table t4;".to_string();
    for (i, table) in ["t1", "t2", "t3", "t4"].iter().enumerate() {
        if r.one_in(5) {
            continue;
        }
        let options = r.pick(&["", "disabled;", "check link;", "", ""]);
        let import = r.pick(&FILTERS);
        s += &format!("protocol static st{i} {{ {options} ipv4 {{ table {table}; import {import}; }};\n");
        for _ in 0..r.below(6) {
            // The second octet tells the table, so sources of a network do not mix.
            let net = format!("10.{}.{}.0/{}", i, r.below(3), r.pick(&["24", "25"]));
            let dest = r.pick(&["blackhole", "via 192.168.0.2", "via 192.168.1.2", "via \"eth0\" via \"eth1\""]);
            s += &format!("route {net} {dest};\n");
        }
        s += &format!("route 10.{i}.0.0/16 unreachable; }}\n");
    }
    for (a, b) in PIPES {
        if r.one_in(4) {
            continue;
        }
        // The name is changed at times, which replaces the protocol.
        let name = format!("pipe_{a}_{b}_{}", r.below(2));
        let (a, b) = if r.one_in(4) { (b, a) } else { (a, b) };
        let (import, export) = (r.pick(&FILTERS), r.pick(&FILTERS));
        s += &format!("protocol pipe {name} {{ table {a}; peer table {b}; import {import}; export {export}; }}\n");
    }
    s + "protocol static always { ipv4; }"
}

fn tables(l: &Lab) -> Vec<Vec<String>> {
    let mut list: Vec<_> = ["t1", "t2", "t3", "t4"].iter().map(|t| l.routes(t)).collect();
    // The order of equal routes depends on history.
    list.iter_mut().for_each(|t| t.sort());
    list
}

fn new_lab() -> Lab {
    let mut l = Lab::new(&[&PIPE, &STATIC]);
    l.iface("eth0", 1, &["192.168.0.1/24"]);
    l.iface("eth1", 2, &["192.168.1.1/24"]);
    l
}

fn change(l: &mut Lab, r: &mut Random, last: &mut String) {
    match r.below(8) {
        0..=2 => {
            *last = config(r);
            l.commit(last, Reconfig::Hard);
        }
        3 => {
            let what = r.pick(&["disable", "enable", "restart", "reload", "reload in", "reload out"]);
            let which = r.pick(&["all", "\"st*\"", "\"pipe*\"", "\"*2*\""]);
            l.cli(&format!("{what} {which}"));
        }
        4 => l.iface_delete("eth1"),
        5 => {
            l.iface("eth1", 2, &["192.168.1.1/24"]);
        }
        _ => {}
    }
    for _ in 0..r.below(5) {
        l.run(|core| core.run_once(Btime::ZERO));
    }
}

#[test]
fn history_does_not_matter() {
    for seed in 1..=60u64 {
        let mut r = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut l = new_lab();
        let mut last = config(&mut r);
        l.commit(&last, Reconfig::Hard);
        for _ in 0..30 {
            change(&mut l, &mut r, &mut last);
        }
        l.settle();
        l.iface("eth1", 2, &["192.168.1.1/24"]);
        l.command("enable all");
        // Protocols disabled by the configuration
        l.configure("protocol static always { ipv4; }");
        l.configure(&last);

        let mut fresh = new_lab();
        fresh.configure(&last);
        assert_eq!(tables(&l), tables(&fresh), "seed {seed}\n{last}");
        assert_eq!(l.core.protos.iter().count(), fresh.core.protos.iter().count());
        assert_eq!(l.core.channels.iter().count(), fresh.core.channels.iter().count());
    }
}

/// The same with the last reconfiguration from an arbitrary state.
#[test]
fn reconfiguration_from_any_state() {
    for seed in 1..=60u64 {
        let mut r = Random(seed.wrapping_mul(0x6a09_e667_f3bc_c909));
        let mut l = new_lab();
        let mut last = config(&mut r);
        l.commit(&last, Reconfig::Hard);
        for _ in 0..20 {
            // Without commands, which have a lasting effect
            if r.one_in(3) {
                last = config(&mut r);
                l.commit(&last, Reconfig::Hard);
            }
            for _ in 0..r.below(6) {
                l.run(|core| core.run_once(Btime::ZERO));
            }
        }
        l.settle();

        let mut fresh = new_lab();
        fresh.configure(&last);
        assert_eq!(tables(&l), tables(&fresh), "seed {seed}\n{last}");
        let stats = |l: &Lab| -> Vec<(String, u32, u32)> {
            let list = l.core.protos_iter().flat_map(|p| &p.channels).map(|c| &l.core.channels[*c]);
            list.map(|c| (c.name.clone(), c.stats.imp_routes, c.stats.exp_routes)).collect()
        };
        assert_eq!(stats(&l), stats(&fresh), "seed {seed}\n{last}");
    }
}
