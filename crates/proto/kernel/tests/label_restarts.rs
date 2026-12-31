//! Label routes in a real kernel over many restarts, as `labels.rs` in the kernels of
//! `tools/testkernel`.

use bird_core::prelude::*;
use bird_core::sys::mpls::{self, LABEL_LIMIT};
use bird_core::sys::testns::cmd;
use bird_proto_kernel::KERNEL;
use bird_proto_static::STATIC;
use bird_testkit::Lab;
use std::collections::{BTreeMap, BTreeSet};

const UP: IfFlags = IfFlags::ADMIN_UP.union(IfFlags::LINK_UP).union(IfFlags::MULTIACCESS);
const NETS: usize = 8;

/// Labels with their gateways
type Routes = BTreeMap<u32, String>;

/// Routes of the origin `bird` in the kernel
fn installed() -> Routes {
    let route = |line: &str| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let gw = words.iter().find(|w| w.starts_with("10.0.0."))?;
        Some((words[0].parse().ok()?, gw.to_string()))
    };
    cmd("ip -color=never -f mpls route show proto 12").lines().filter_map(route).collect()
}

struct Random(u64);
impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((self.0 >> 33) % n as u64) as usize
    }
    fn is(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

/// A daemon which has started with `-R` after another one was killed
struct Restarted {
    l: Lab,
    /// Labels of the previous daemon
    found: BTreeSet<u32>,
    /// Routes which nobody but the kernel knows
    old: Routes,
    /// Labels chosen by the administrator
    given: BTreeSet<u32>,
    /// These, and others which had a route
    used: BTreeSet<u32>,
    /// The range had no others, so old labels were used again.
    is_small: bool,
    history: Vec<String>,
}

impl Restarted {
    fn new() -> Restarted {
        let mut l = Lab::new(&[&KERNEL, &STATIC]);
        let line = cmd("ip -o link show d0");
        l.iface_flags("d0", line.split(':').next().unwrap().parse().unwrap(), UP, &["10.0.0.1/24"]);
        l.core.params.graceful_recovery = true;
        let old = installed();
        Restarted {
            l,
            found: old.keys().copied().collect(),
            old,
            given: BTreeSet::new(),
            used: BTreeSet::new(),
            is_small: false,
            history: vec![],
        }
    }
    fn configure(&mut self, text: String, given: BTreeSet<u32>, has_other_kernel: bool) {
        if has_other_kernel {
            // It cannot tell routes of its predecessor from those of the previous daemon.
            (self.old, self.used) = (installed(), BTreeSet::new());
        }
        self.used.extend(&given);
        self.given.extend(given);
        self.l.configure(&text);
        self.history.push(text);
    }
    /// The best routes of the MPLS table
    fn wanted(&self) -> Routes {
        let mut routes = Routes::new();
        for line in self.l.routes("labels") {
            let words: Vec<&str> = line.split([' ', '%']).collect();
            routes.entry(words[0].parse().unwrap()).or_insert(words[2].to_owned());
        }
        routes
    }
    /// The kernel has all routes of the table, and old ones as long as neighbors may use them.
    fn check(&mut self) {
        self.l.wait(Btime::millis(5));
        let mut found = Routes::new();
        let wanted = self.wanted();
        self.used.extend(wanted.keys());
        let mut all = wanted.clone();
        if self.l.core.mpls_recovers() {
            let kept = self.old.iter().filter(|(l, _)| !self.used.contains(l));
            all.extend(kept.map(|(l, gw)| (*l, gw.clone())));
        }
        for _ in 0..200 {
            self.l.wait(Btime::millis(5));
            found = installed();
            // A label which was free again before its route was seen here
            found.retain(|l, gw| !self.is_small || all.contains_key(l) || self.old.get(l) != Some(gw));
            if found == all {
                break;
            }
        }
        let log = self.l.log_level(bird_core::log::Level::Warn);
        let why = |what: &str| format!("{what}, log {log:?}, old {:?}, {:#?}", self.old, self.history);
        assert_eq!(found, all, "{}", why("routes"));
        self.is_small |= log.iter().any(|m| m.contains("is too small for a restart"));
        let is_known = |m: &String| {
            ["too small for a restart", "Label allocation", "...", "I/O loop"]
                .iter()
                .any(|text| m.contains(text))
        };
        assert!(log.iter().all(is_known), "{}", why("errors"));
        if self.l.core.mpls_recovers() && !self.is_small {
            let again: Vec<_> =
                wanted.keys().filter(|l| self.found.contains(l) && !self.given.contains(l)).collect();
            assert!(again.is_empty(), "{}", why(&format!("{again:?} are used again")));
        }
    }
}

bird_core::sys::netns_tests! {
    /// Each daemon has other routes, in a range with more or less labels than needed.
    fn random_restarts() {
        if mpls::get(LABEL_LIMIT).is_none() {
            return eprintln!("SKIPPED: no MPLS in the kernel");
        }
        cmd("ip link add d0 type dummy");
        cmd("ip addr add 10.0.0.1/24 dev d0");
        cmd("ip link set d0 up");
        let mut random = Random(std::env::var("SEED").map_or(1, |s| s.parse().unwrap()));
        let rounds = std::env::var("COUNT").map_or(15, |s| s.parse().unwrap());
        let mut length = 0;
        for _ in 0..rounds {
            let mut r = Restarted::new();
            let mut kernel = 0;
            for step in 0..2 + random.below(8) {
                if step == 0 {
                    length = [3, NETS, 3 * NETS][random.below(3)];
                } else if random.is(25) {
                    Lab::skip_time(Btime::secs([20, 61][random.below(2)]));
                    r.history.push("time".into());
                    r.check();
                    continue;
                }
                let has_other_kernel = random.is(20);
                kernel += has_other_kernel as usize;
                let mut text = format!("mpls domain d {{ label range r {{ start 500; length {length}; }}; }}
                    mpls table labels; protocol kernel k{kernel} {{ mpls {{ export all; }}; scan time 1000; mpls setup; }}");
                text += "protocol static nets { ipv4; mpls { label range r; label policy prefix; };";
                for i in 0..NETS {
                    if random.is(50) {
                        text += &format!("route 10.5.{i}.0/24 via 10.0.0.{};", 2 + random.below(200));
                    }
                }
                text += "} protocol static given { mpls;";
                let given: BTreeSet<u32> = (0..random.below(5)).map(|_| 495 + random.below(length + 10) as u32).collect();
                for label in &given {
                    text += &format!("route mpls {label} via 10.0.0.{};", 2 + random.below(200));
                }
                r.configure(text + "}", given, has_other_kernel);
                r.check();
            }
        }
    }
}
