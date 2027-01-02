//! Reloads after changes of ROA tables while everything else changes too, in random order.
//!
//! What has to be true after each step, for each direction:
//! - Routes which have passed the filter since the last change of ROAs are what the filter makes of them now.
//! - Others follow as soon as the options allow it, which is known without any look into the daemon.
//! - Automatic reloads keep the distance given by `rpki reload interval`, and there is none without a change.

#[allow(dead_code, reason = "each test program uses a part of this module")]
mod common;

use bird_core::conf::{CommitResult, Reconfig};
use bird_core::prelude::*;
use common::{hooks, Lab, FAKE};
use std::collections::BTreeSet;

/// xorshift64*, so that failures are repeatable.
struct Random(u64);
impl Random {
    fn below(&mut self, n: u32) -> u32 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32 % n
    }
    fn one_of(&mut self, n: u32) -> bool {
        self.below(n) == 0
    }
}

const NETS: usize = 6;
/// Directions are numbers, as they are numbers of ROA tables: 0 is export with the table `e`, 1 is import with `i`.
const DIRS: [(&str, usize); 2] = [("e", 0), ("i", 1)];

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Plain,
    Inverted,
    Function,
    /// Uses the table of the other direction.
    Other,
    Both,
    /// Uses no table.
    Free,
}
impl Kind {
    const ALL: [Kind; 6] = [Kind::Plain, Kind::Inverted, Kind::Function, Kind::Other, Kind::Both, Kind::Free];

    fn tables(self, dir: usize) -> Vec<usize> {
        match self {
            Kind::Plain | Kind::Inverted | Kind::Function => vec![dir],
            Kind::Other => vec![1 - dir],
            Kind::Both => vec![0, 1],
            Kind::Free => vec![],
        }
    }
    fn text(self, dir: usize) -> String {
        let (own, other) = (DIRS[dir].0, DIRS[1 - dir].0);
        let bad = |t: &str| format!("roa_check({t}, net, 1) = ROA_INVALID");
        match self {
            Kind::Plain => format!("{{ if {} then reject; accept; }}", bad(own)),
            Kind::Inverted => format!("{{ if {} then accept; reject; }}", bad(own)),
            Kind::Function => format!("{{ if bad_{own}() then reject; accept; }}"),
            Kind::Other => format!("{{ if {} then reject; accept; }}", bad(other)),
            Kind::Both => format!("{{ if {} || {} then reject; accept; }}", bad(own), bad(other)),
            Kind::Free => "{ accept; }".into(),
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
struct Conf {
    filters: [Kind; 2],
    /// 0 when the option is not used
    interval: i64,
    is_on: bool,
    preference: u32,
    keep_filtered: bool,
    limit: u32,
    /// Tables which have got another type
    other_type: [bool; 2],
}
impl Conf {
    fn random(&self, r: &mut Random) -> Conf {
        let mut c = self.clone();
        for filter in &mut c.filters {
            if r.one_of(4) {
                *filter = Kind::ALL[r.below(6) as usize];
            }
        }
        if r.one_of(2) {
            c.interval = [0, 10, 100, 300][r.below(4) as usize];
        }
        if r.one_of(3) {
            c.is_on = !r.one_of(3);
        }
        if r.one_of(8) {
            c.preference = 1 + r.below(3);
        }
        if r.one_of(8) {
            c.keep_filtered = !c.keep_filtered;
        }
        if r.one_of(8) {
            c.limit = 50 + r.below(3);
        }
        c
    }
    fn text(&self, settle: i64) -> String {
        let ty = self.other_type.map(|o| if o { "roa6" } else { "roa4" });
        let quick = format!("min settle time {settle} s; max settle time {settle} s;");
        let interval = match self.interval {
            0 => String::new(),
            n => format!("rpki reload interval {n};"),
        };
        format!(
            "{} table e {{ {quick} }}; {} table i {{ {quick} }};
             function bad_e() -> bool {{ return roa_check(e, net, 1) = ROA_INVALID; }}
             function bad_i() -> bool {{ return roa_check(i, net, 1) = ROA_INVALID; }}
             protocol fake src {{ ipv4 {{ import filter {{ preference = 200; accept; }}; }}; routes {NETS}; }}
             protocol fake f1 {{ ipv4 {{ debug {{ states }}; import filter {}; export filter {}; {interval}
               rpki reload {}; preference {}; import keep filtered {}; import limit {} action block; }};
               routes {NETS}; }}
             protocol fake re {{ {} {{ table e; }}; }} protocol fake ri {{ {} {{ table i; }}; }}",
            ty[0],
            ty[1],
            self.filters[1].text(1),
            self.filters[0].text(0),
            self.is_on,
            self.preference,
            self.keep_filtered,
            self.limit,
            ty[0],
            ty[1],
        )
    }
}

/// A daemon and what the test knows about it
struct World {
    l: Lab,
    /// Time for which changes of tables settle, in seconds
    settle: i64,
    conf: Conf,
    /// What `configure undo` returns to, and how
    last: (Conf, Reconfig),
    /// Records by tables, networks and two AS numbers; the filters accept the first one.
    records: [[[bool; 2]; NETS]; 2],
    last_change: Btime,
    /// Networks exported to `f1`
    exported: BTreeSet<String>,
    /// By directions: time of the last automatic reload
    last_auto: [Option<Btime>; 2],
    /// It may have been before a restart, which ends the interval.
    is_last_unclear: [bool; 2],
    /// Something has changed since routes have passed the filter.
    is_dirty: [bool; 2],
    /// A change may have settled after a reload, so another one may follow.
    is_unclear: [bool; 2],
    /// A soft reconfiguration has changed the filter, so the user has to load the routes.
    is_users_task: [bool; 2],
    /// Several things were done at once, so their order is not known.
    is_racy: bool,
    steps: Vec<String>,
    /// Number of steps whose result was checked
    seen: usize,
    counts: [usize; 3],
}

impl World {
    fn new(seed: u64, settle: i64, conf: Conf) -> World {
        hooks();
        let mut l = Lab::new(&[&FAKE]);
        l.configure(&conf.text(settle));
        let mut w = World {
            l,
            settle,
            last: (conf.clone(), Reconfig::Hard),
            conf,
            records: Default::default(),
            last_change: Btime::ZERO,
            exported: BTreeSet::new(),
            last_auto: [None; 2],
            is_last_unclear: [false; 2],
            is_dirty: [false; 2],
            is_unclear: [false; 2],
            is_users_task: [false; 2],
            is_racy: false,
            steps: vec![],
            seen: 0,
            counts: [0; 3],
        };
        w.steps.push(format!("seed {seed}"));
        w.check();
        w
    }
    fn is_up(&self) -> bool {
        self.l.state("f1") == "up"
    }
    fn is_accepted(&self, dir: usize, net: usize) -> bool {
        let is_bad = |t: usize| self.records[t][net] == [false, true];
        match self.conf.filters[dir] {
            Kind::Plain | Kind::Function => !is_bad(dir),
            Kind::Inverted => is_bad(dir),
            Kind::Other => !is_bad(1 - dir),
            Kind::Both => !is_bad(0) && !is_bad(1),
            Kind::Free => true,
        }
    }
    fn expected(&self, dir: usize) -> BTreeSet<String> {
        (0..NETS).filter(|i| self.is_accepted(dir, *i)).map(|i| format!("10.{i}.0.0/16")).collect()
    }
    fn found(&self, dir: usize) -> BTreeSet<String> {
        match dir {
            0 => self.exported.clone(),
            _ => {
                let routes = self.l.routes("master4");
                let own = routes.iter().filter(|r| r.ends_with("[f1]"));
                own.map(|r| r.split(' ').next().unwrap().into()).collect()
            }
        }
    }

    fn change_record(&mut self, t: usize, net: usize, asn: usize) {
        if self.conf.other_type[t] {
            return;
        }
        let is_new = !self.records[t][net][asn];
        self.steps.push(format!("record {} 10.{net}.0.0/16 {} {is_new}", DIRS[t].0, asn + 1));
        self.records[t][net][asn] = is_new;
        let pid = self.l.proto(["re", "ri"][t]).id;
        self.l.run(|core| {
            let prefix = Ip4(0x0a00_0000 | (net as u32) << 16);
            let n = NetAddr::Roa4 { prefix, pxlen: 16, max_pxlen: 16, asn: asn as u32 + 1 };
            let a = is_new.then(|| Rta::new(Rts::Static, Scope::Universe, Rtd::None));
            core.rte_update_main(pid, &n, a);
        });
        self.table_changed(t);
    }
    fn table_changed(&mut self, t: usize) {
        self.last_change = Btime::now_mono();
        for dir in 0..2 {
            self.is_dirty[dir] |= self.conf.filters[dir].tables(dir).contains(&t);
        }
    }
    fn commit(&mut self, new: Conf, ty: Reconfig) {
        self.steps.push(format!("{ty:?} {new:?}"));
        self.l.commit(&new.text(self.settle), ty);
        self.switched(new, ty);
    }
    fn switched(&mut self, new: Conf, ty: Reconfig) {
        let old = std::mem::replace(&mut self.conf, new);
        let new = self.conf.clone();
        for t in 0..2 {
            if old.other_type[t] != new.other_type[t] {
                self.records[t] = Default::default();
                self.table_changed(t);
            }
        }
        for dir in 0..2 {
            let tables = new.filters[dir].tables(dir);
            let is_other = old.filters[dir] != new.filters[dir]
                || tables.iter().any(|t| old.other_type[*t] != new.other_type[*t])
                || dir == 1 && (old.preference != new.preference || old.keep_filtered != new.keep_filtered);
            self.is_users_task[dir] |= is_other && ty == Reconfig::Soft;
        }
        self.last = (old, ty);
    }
    fn undo(&mut self) {
        self.steps.push("undo".into());
        // Only the last configuration is known.
        if self.l.cli("configure undo").contains("Nothing to do") {
            return;
        }
        let (conf, ty) = self.last.clone();
        self.switched(conf, ty);
    }
    fn command(&mut self, command: &str) {
        self.steps.push(command.into());
        self.l.cli(command);
    }
    fn skip(&mut self, seconds: i64) {
        self.steps.push(format!("{seconds} s"));
        Lab::skip_time(Btime::secs(seconds));
        // The main loop has to see the new time, as in reality.
        self.l.run(|core| core.run_once(Btime::ZERO));
    }

    /// See what has happened and whether that is right.
    fn check(&mut self) {
        for _ in 0..3 {
            self.l.settle();
            self.l.wait(Btime::millis(1));
        }
        let (log, hooks) = (self.l.log(), hooks());
        let (now, interval) = (Btime::now_mono(), Btime::secs(self.conf.interval));
        let text = |what: &str| {
            let steps = &self.steps[self.steps.len().saturating_sub(25)..];
            format!("{}: {what}\nlog: {log:#?}\nhooks: {hooks:#?}\nsteps: {steps:#?}", self.steps[0])
        };
        if std::env::var_os("BIRD_TEST_SEED").is_some() {
            println!("{now:?} {:?} {log:?} {hooks:?}", &self.steps[self.seen..]);
            self.seen = self.steps.len();
        }
        assert_eq!(self.l.core.config_status().0, CommitResult::Done, "{}", text("reconfiguration"));
        let mut is_new = false;
        for h in &hooks {
            let words: Vec<_> = h.strip_prefix("f1: ipv4 ").unwrap_or("").split(' ').collect();
            match words[..] {
                ["add" | "update", net] => drop(self.exported.insert(net.into())),
                ["remove", net] => drop(self.exported.remove(net)),
                ["start" | "shutdown"] => {
                    self.exported.clear();
                    // There may have been one before.
                    is_new = true;
                    if !self.is_racy {
                        (self.is_dirty, self.is_users_task) = ([false; 2], [false; 2]);
                    }
                }
                _ => {}
            }
        }
        for dir in 0..2 {
            let name = ["export", "import"][dir];
            let trigger = ["Feeding triggered by RPKI change", "Reload triggered by RPKI change"][dir];
            let autos = log.iter().filter(|m| m.contains(trigger)).count();
            let loads = hooks
                .iter()
                .filter(|h| {
                    let h = h.strip_prefix("f1: ipv4 ").unwrap_or("");
                    if dir == 0 {
                        h == "refeed" || h == "feed"
                    } else {
                        h == "reload" || h == "start"
                    }
                })
                .count();
            self.counts[dir] += autos;
            if autos != 0 {
                assert!(self.conf.is_on || self.is_racy, "{}", text(&format!("{name}: option is off")));
                assert!(
                    self.is_dirty[dir] || self.is_unclear[dir] || self.is_racy || self.settle != 0,
                    "{}",
                    text(&format!("{name}: needless reload"))
                );
                if let Some(last) = self.last_auto[dir].filter(|_| !is_new && !self.is_last_unclear[dir]) {
                    let passed = now - last;
                    assert!(
                        passed + Btime::millis(50) >= interval || self.is_racy,
                        "{}",
                        text(&format!(
                            "{name}: {autos} reloads {passed:?} s after the last one, not {interval:?}"
                        ))
                    );
                }
                assert!(autos == 1 || interval == Btime::ZERO || self.is_racy, "{}", text(name));
                (self.last_auto[dir], self.is_last_unclear[dir]) = (Some(now), is_new);
            } else if is_new {
                self.last_auto[dir] = None;
            }
            self.is_unclear[dir] = self.is_racy || self.is_unclear[dir] && loads == 0;
            if loads != 0 {
                // Changes may have come after the routes.
                self.is_users_task[dir] &= self.is_racy;
                self.is_dirty[dir] &= self.is_racy;
            }
            if !self.is_up() || self.is_users_task[dir] {
                continue;
            }
            let has_settled =
                now > self.last_change + Btime::secs(self.settle) + Btime::millis(100) || self.settle == 0;
            let is_allowed = self.conf.is_on && self.last_auto[dir].is_none_or(|t| now >= t + interval);
            if !self.is_dirty[dir] || has_settled && is_allowed {
                let why = if self.is_dirty[dir] { "should have been loaded" } else { "have been loaded" };
                assert_eq!(self.found(dir), self.expected(dir), "{}", text(&format!("{name}: routes {why}")));
                self.counts[2] += 1;
                // Nothing may come later.
                self.is_dirty[dir] = false;
            }
        }
        self.is_racy = false;
    }
}

fn random_changes(seed: u64, steps: usize) -> [usize; 3] {
    let mut r = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let first = Conf {
        filters: [Kind::Plain; 2],
        interval: 100,
        is_on: true,
        preference: 1,
        keep_filtered: false,
        limit: 50,
        other_type: [false; 2],
    };
    let mut w = World::new(seed, if seed.is_multiple_of(3) { 5 } else { 0 }, first);
    for _ in 0..steps {
        let count = if r.one_of(5) { 2 + r.below(2) } else { 1 };
        for i in 0..count {
            match r.below(20) {
                0..8 => {
                    w.change_record(r.below(2) as usize, r.below(NETS as u32) as usize, r.below(2) as usize)
                }
                // Otherwise the time of earlier reloads would not be known.
                8..11 if i == 0 => w.skip([1, 9, 11, 60, 101, 301][r.below(6) as usize]),
                11..14 => {
                    let new = w.conf.random(&mut r);
                    w.commit(new, Reconfig::Hard);
                }
                14..16 => {
                    let new = w.conf.random(&mut r);
                    w.commit(new, Reconfig::Soft);
                }
                16 => w.command(["reload in f1", "reload out f1", "reload f1"][r.below(3) as usize]),
                17 => w.command(["restart f1", "disable f1", "enable f1", "enable f1"][r.below(4) as usize]),
                18 if count == 1 => w.undo(),
                // A table of another type replaces one of them for a while.
                19 if count == 1 => {
                    let t = r.below(2) as usize;
                    for is_other in [true, false] {
                        let mut new = w.conf.clone();
                        new.other_type[t] = is_other;
                        w.commit(new, if r.one_of(2) { Reconfig::Soft } else { Reconfig::Hard });
                        w.check();
                    }
                }
                _ => {}
            }
        }
        w.is_racy = count != 1;
        w.check();
    }
    // At the end, everything is as after a reload by the user.
    w.command("enable f1");
    w.commit(Conf { is_on: true, ..w.conf.clone() }, Reconfig::Hard);
    w.check();
    w.skip(301);
    w.check();
    let found = [0, 1].map(|d| (!w.is_users_task[d]).then(|| w.found(d)));
    w.command("reload f1");
    w.check();
    for (dir, before) in found.into_iter().enumerate() {
        assert_eq!(w.found(dir), w.expected(dir), "seed {seed}");
        assert!(before.is_none_or(|f| f == w.found(dir)), "seed {seed}");
    }
    w.skip(1000);
    w.check();
    w.counts
}

/// A quarter of seeds for each test, as they run side by side.
fn many(first: u64) {
    let (count, steps) = match std::env::var("BIRD_LONG_TESTS") {
        Ok(_) => (400, 200),
        Err(_) => (16, 80),
    };
    let only = std::env::var("BIRD_TEST_SEED").ok().map(|s| s.parse().expect("number"));
    let mut sum = [0; 3];
    for seed in (1 + first..=count).step_by(4) {
        let counts = random_changes(only.unwrap_or(seed), steps);
        (0..3).for_each(|i| sum[i] += counts[i]);
        if only.is_some() {
            break;
        }
    }
    println!("automatic reloads of exported and imported routes, comparisons: {sum:?}");
    assert!(sum.iter().all(|c| *c > 0) || only.is_some());
}

#[test]
fn random_changes_1() {
    many(0);
}
#[test]
fn random_changes_2() {
    many(1);
}
#[test]
fn random_changes_3() {
    many(2);
}
#[test]
fn random_changes_4() {
    many(3);
}

/// Two protocols with an interval of 100 s for changes of the table `e` used by the export filter of `f1`
fn exporting(options: &str, is_recovering: bool) -> Lab {
    hooks();
    let mut l = Lab::new(&[&FAKE]);
    l.core.params.graceful_recovery = is_recovering;
    l.configure(&exporting_config(options, 100));
    l
}
fn exporting_config(options: &str, interval: u32) -> String {
    let quick = "min settle time 0 ms; max settle time 0 ms;";
    format!(
        "graceful restart wait 50; roa4 table e {{ {quick} }}; protocol fake re {{ roa4; }}
         protocol fake s1 {{ ipv4; routes 600; }}
         protocol fake f1 {{ ipv4 {{ debug {{ states }}; export where roa_check(e, net, 1) != ROA_INVALID;
           rpki reload interval {interval}; }}; {options} }}"
    )
}
/// A new record, and how often `f1` was fed after it
fn feeds_after_a_record(l: &mut Lab, asn: u32) -> usize {
    let pid = l.proto("re").id;
    l.run(|core| {
        let n = NetAddr::Roa4 { prefix: Ip4(0x0a00_0000), pxlen: 16, max_pxlen: 16, asn };
        core.rte_update_main(pid, &n, Some(Rta::new(Rts::Static, Scope::Universe, Rtd::None)));
    });
    feeds(l, 0)
}
/// Number of feeds of `f1` in some time
fn feeds(l: &mut Lab, seconds: i64) -> usize {
    Lab::skip_time(Btime::secs(seconds));
    for _ in 0..3 {
        l.settle();
        l.wait(Btime::millis(1));
    }
    hooks().iter().filter(|h| *h == "f1: ipv4 feed" || *h == "f1: ipv4 refeed").count()
}

/// Nothing is exported before the recovery after a restart of the daemon is finished, and everything then. What
/// was waiting is not needed any more.
#[test]
fn waiting_reload_and_the_end_of_recovery() {
    for is_changed in [false, true] {
        let mut l = exporting("recover;", true);
        assert_eq!(l.channel("f1").export_state, ExportState::Down);
        assert_eq!((feeds_after_a_record(&mut l, 1), feeds_after_a_record(&mut l, 2)), (0, 0));
        assert_eq!(feeds(&mut l, 51), 1);
        assert_eq!(l.channel("f1").export_state, ExportState::Ready);
        if is_changed {
            assert_eq!(feeds_after_a_record(&mut l, 3), 1, "the first automatic feed");
        }
        assert_eq!(feeds(&mut l, 1000), 0, "routes have passed the filter since the last change");
    }
}

/// A change during a feed is followed after its end, and the next one not before the end of an interval after that.
#[test]
fn interval_after_a_postponed_feed() {
    let mut l = exporting("", false);
    assert_eq!(feeds(&mut l, 0), 1);
    let ch = l.proto("f1").channels[0];
    let pause = |l: &mut Lab, is_paused| l.run(|core| core.channel_pause_feeding(ch, is_paused));
    let triggers = |l: &mut Lab| l.log().iter().filter(|m| m.contains("triggered by RPKI change")).count();
    // The user has asked for a feed, and it is not finished.
    l.cli("reload out f1");
    l.run(|core| {
        core.run_once(Btime::ZERO);
    });
    pause(&mut l, true);
    assert_eq!(l.channel("f1").export_state, ExportState::Feeding);
    assert_eq!(hooks().iter().filter(|h| *h == "f1: ipv4 refeed").count(), 1);
    assert_eq!((feeds_after_a_record(&mut l, 1), triggers(&mut l)), (0, 1));
    // It is not asked for again when something else changes.
    l.configure(&exporting_config("", 0));
    assert_eq!((feeds(&mut l, 0), triggers(&mut l)), (0, 0));
    l.configure(&exporting_config("", 100));
    assert_eq!(feeds(&mut l, 95), 0);
    pause(&mut l, false);
    assert_eq!(feeds(&mut l, 0), 1, "the one for the change");
    assert_eq!(feeds_after_a_record(&mut l, 2), 0);
    assert_eq!(feeds(&mut l, 50), 0, "the last automatic feed was 50 s ago");
    assert_eq!(feeds(&mut l, 51), 1);

    // One which cannot begin yet. It is for all changes before its begin, and the interval is counted from there.
    for (first, is_followed) in [(3, false), (5, true)] {
        assert_eq!(feeds(&mut l, 1000), 0);
        pause(&mut l, true);
        assert_eq!((feeds_after_a_record(&mut l, first), feeds_after_a_record(&mut l, first + 1)), (0, 0));
        assert_eq!(feeds(&mut l, 95), 0);
        pause(&mut l, false);
        assert_eq!(feeds(&mut l, 0), 1);
        if is_followed {
            assert_eq!(feeds_after_a_record(&mut l, 7), 0);
        }
        assert_eq!((feeds(&mut l, 98), feeds(&mut l, 3)), (0, usize::from(is_followed)));
    }
    assert_eq!(feeds(&mut l, 1000), 0);
}

/// Time for one change of a ROA table which is used by filters of many channels, when reloads are off.
#[test]
#[ignore = "a measurement"]
fn cost_of_a_change_without_reloads() {
    for count in [0, 500, 1000, 2000, 4000] {
        let mut text =
            "roa4 table e { min settle time 0 ms; max settle time 0 ms; }; protocol fake re { roa4; }"
                .to_string();
        for i in 0..count {
            let check = "where roa_check(e, net, 1) != ROA_INVALID";
            text += &format!(
                " protocol fake f{i} {{ ipv4 {{ rpki reload off; import {check}; export {check}; }}; }}"
            );
        }
        let mut l = Lab::new(&[&FAKE]);
        l.configure(&text);
        let pid = l.proto("re").id;
        let mut times = vec![];
        for asn in 0..31 {
            let n = NetAddr::Roa4 { prefix: Ip4(0x0a00_0000), pxlen: 16, max_pxlen: 16, asn };
            let start = std::time::Instant::now();
            l.run(|core| {
                core.rte_update_main(pid, &n, Some(Rta::new(Rts::Static, Scope::Universe, Rtd::None)));
                // The change, and the timer after it
                (0..2).for_each(|_| core.run_once(Btime::ZERO));
            });
            times.push(start.elapsed());
        }
        times.sort();
        println!("{count} channels: {:?}", times[15]);
    }
}
