//! Reloads after changes of ROA tables with a neighbor, in random order with everything else: changes of the
//! configuration, restarts of the neighbor, refreshes asked for by both sides, time.
//!
//! The neighbor is played here. It answers requests for its routes sooner or later.

use super::*;
use std::collections::BTreeSet;
use std::os::linux::net::TcpStreamExt;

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

const NETS: u32 = 5;
const DIRS: [&str; 2] = ["export", "import"];

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Plain,
    Inverted,
    Free,
}

#[derive(Clone, PartialEq, Debug)]
struct Conf {
    /// Of export with the table `e`, of import with the table `i`
    filters: [Kind; 2],
    interval: i64,
    is_on: bool,
    /// Export and import tables
    tables: [bool; 2],
    other: u32,
}
impl Conf {
    fn random(&self, r: &mut Random) -> Conf {
        let mut c = self.clone();
        for dir in 0..2 {
            if r.one_of(5) {
                c.filters[dir] = [Kind::Plain, Kind::Inverted, Kind::Free][r.below(3) as usize];
            }
            if r.one_of(12) {
                c.tables[dir] = !c.tables[dir];
            }
        }
        if r.one_of(2) {
            c.interval = [0, 10, 100, 300][r.below(4) as usize];
        }
        if r.one_of(3) {
            c.is_on = !r.one_of(3);
        }
        c.other = r.below(3);
        c
    }
    fn text(&self) -> String {
        let filter = |dir: usize| {
            let bad = ["roa_check(e, net, 1) = ROA_INVALID", "roa_check(i, net, 65002) = ROA_INVALID"][dir];
            match self.filters[dir] {
                Kind::Plain => format!("filter {{ if {bad} then reject; accept; }}"),
                Kind::Inverted => format!("filter {{ if {bad} then accept; reject; }}"),
                Kind::Free => "filter { accept; }".into(),
            }
        };
        // Explicit, as another default would be possible for filters with ROAs.
        let table = |dir: usize| format!("{} table {};", DIRS[dir], self.tables[dir]);
        let interval = match self.interval {
            0 => String::new(),
            n => format!("rpki reload interval {n};"),
        };
        let channel = format!(
            "debug {{ states }}; next hop address 10.0.0.1; {} {} {interval} rpki reload {}; import limit {}; import {}; export {};",
            table(0),
            table(1),
            self.is_on,
            50 + self.other,
            filter(1),
            filter(0)
        );
        let routes: String = (0..NETS).map(|i| format!("route 10.{}.0.0/16 blackhole;", i + 100)).collect();
        let quick = "min settle time 0 ms; max settle time 0 ms;";
        format!(
            "roa4 table i {{ {quick} }}; roa4 table e {{ {quick} }};
             protocol static re {{ roa4 {{ table e; }}; }} protocol static ri {{ roa4 {{ table i; }}; }}
             protocol static src {{ ipv4; {routes} }} {}",
            passive("graceful restart; min graceful restart time 4095; max graceful restart time 4095; graceful restart stale time 0;", &channel)
                .replace("import all; export none;", "")
        )
    }
    /// Are changes of a direction followed now?
    fn is_followed(&self, dir: usize) -> bool {
        self.is_on && (self.interval != 0 || self.tables[dir])
    }
}

struct World {
    net: Net,
    conf: Conf,
    peer: Option<Peer>,
    is_enhanced: bool,
    /// Routes which the neighbor announces
    announced: BTreeSet<u32>,
    /// Routes of the neighbor which are in our tables
    known: BTreeSet<u32>,
    /// It was asked for its routes and has not answered yet.
    owes: bool,
    /// Routes announced since the begin of a refresh which has not ended
    refreshing: Option<BTreeSet<u32>>,
    /// Routes we have sent
    received: BTreeSet<u32>,
    /// By directions, networks and AS numbers: the right one and another one
    records: [[[bool; 2]; NETS as usize]; 2],
    /// When the last automatic reload began
    last_auto: [Option<Btime>; 2],
    /// One from the import table begins at the end of a refresh.
    is_postponed: bool,
    /// Something has changed since routes have passed the filter.
    is_dirty: [bool; 2],
    /// A reload from the import table may follow although it is not needed.
    is_unclear: bool,
    /// A soft reconfiguration has changed the filter, so the user has to load the routes.
    is_users_task: [bool; 2],
    /// Seconds until the end of a restart of the neighbor
    time_left: i64,
    steps: Vec<String>,
    counts: [usize; 4],
}

fn caps(is_enhanced: bool) -> String {
    format!("{CAPS} {GR} {}", if is_enhanced { "4600" } else { "" })
}
fn nlri(nets: impl IntoIterator<Item = u32>) -> String {
    nets.into_iter().map(|i| format!("10 0a{i:02x} ")).collect()
}

impl World {
    fn new(seed: u64, is_enhanced: bool, conf: Conf) -> World {
        let mut w = World {
            net: Net::new(&conf.text()),
            conf,
            peer: None,
            is_enhanced,
            announced: (0..NETS).collect(),
            known: BTreeSet::new(),
            owes: false,
            refreshing: None,
            received: BTreeSet::new(),
            records: Default::default(),
            last_auto: [None; 2],
            is_postponed: false,
            is_dirty: [false; 2],
            is_unclear: false,
            is_users_task: [false; 2],
            time_left: 0,
            steps: vec![format!("seed {seed}")],
            counts: [0; 4],
        };
        w.connect();
        w.check();
        w
    }
    fn text(&self, what: &str) -> String {
        let steps = &self.steps[self.steps.len().saturating_sub(60)..];
        format!("{}: {what}\nsteps: {steps:#?}", self.steps[0])
    }
    fn step(&mut self, text: String) {
        self.steps.push(text);
    }

    // The neighbor

    fn connect(&mut self) {
        if self.peer.is_some() {
            return;
        }
        self.step("the neighbor connects".into());
        let mut p = self.net.establish(&open_msg(65002, 0, [2, 2, 2, 2], &caps(self.is_enhanced)));
        if !self.announced.is_empty() {
            p.send(UPDATE, &update("", ATTRS, &nlri(self.announced.clone())));
        }
        p.end_of_rib();
        self.peer = Some(p);
        self.known = self.announced.clone();
        self.received.clear();
        (self.owes, self.refreshing) = (false, None);
        // All routes have come again, but the daemon does not count that as a reload from the import table.
        self.is_unclear = self.conf.tables[1] && (self.is_dirty[1] || self.is_unclear);
        (self.is_dirty, self.is_users_task) = ([false; 2], [false; 2]);
    }
    /// The connection is lost, and the neighbor keeps its routes.
    fn disconnect(&mut self) {
        if self.peer.take().is_none() {
            return;
        }
        self.step("the neighbor restarts".into());
        self.time_left = 4000;
        self.net.wait_state("start");
        self.session_ended();
    }
    fn session_ended(&mut self) {
        (self.owes, self.refreshing) = (false, None);
        self.received.clear();
        self.last_auto[0] = None;
        if !self.conf.tables[1] {
            self.last_auto[1] = None;
        }
    }
    fn change_route(&mut self, i: u32) {
        let is_new = !self.announced.remove(&i);
        if is_new {
            self.announced.insert(i);
        }
        let Some(p) = &mut self.peer else { return };
        if is_new {
            p.send(UPDATE, &update("", ATTRS, &nlri([i])));
            self.known.insert(i);
            self.refreshing.iter_mut().for_each(|r| r.extend([i]));
        } else {
            p.send(UPDATE, &update(&nlri([i]), "", ""));
            self.known.remove(&i);
        }
        self.step(format!("the neighbor changes {i} {is_new}"));
    }
    /// The neighbor announces all its routes again, perhaps in two steps with other things between.
    fn answer(&mut self, r: Option<&mut Random>) {
        let Some(p) = &mut self.peer else { return };
        if self.is_enhanced && self.refreshing.is_none() {
            p.send(ROUTE_REFRESH, &[0, 1, 1, 1]);
            self.refreshing = Some(BTreeSet::new());
            self.owes = false;
        }
        let part: BTreeSet<u32> = match r {
            Some(r) if self.is_enhanced => self.announced.iter().copied().filter(|_| r.one_of(2)).collect(),
            _ => self.announced.clone(),
        };
        let is_all = part == self.announced;
        if !part.is_empty() {
            p.send(UPDATE, &update("", ATTRS, &nlri(part.clone())));
        }
        if let Some(r) = &mut self.refreshing {
            r.extend(part);
            if is_all {
                p.send(ROUTE_REFRESH, &[0, 1, 2, 1]);
                self.refreshing = None;
            }
        } else {
            self.owes = false;
        }
        self.step(format!("the neighbor announces routes again, all: {is_all}"));
    }

    // The daemon

    fn change_record(&mut self, dir: usize, i: usize, asn: usize) {
        let is_new = !self.records[dir][i][asn];
        self.step(format!("record for {} {i} {} {is_new}", DIRS[dir], ["right", "wrong"][asn]));
        self.records[dir][i][asn] = is_new;
        self.is_dirty[dir] |= self.conf.filters[dir] != Kind::Free;
        let pid = self.net.lab.proto(["re", "ri"][dir]).id;
        let asn = [[1, 7], [65002, 7]][dir][asn];
        let net = [100, 0][dir] + i as u32;
        self.net.lab.run(|core| {
            let n = NetAddr::Roa4 { prefix: Ip4(0x0a00_0000 | net << 16), pxlen: 16, max_pxlen: 16, asn };
            let a = is_new.then(|| Rta::new(Rts::Static, Scope::Universe, Rtd::None));
            core.rte_update_main(pid, &n, a);
        });
    }
    fn commit(&mut self, new: Conf, ty: Reconfig) {
        self.step(format!("{ty:?} {new:?}"));
        self.net.commit(&new.text(), ty);
        let old = std::mem::replace(&mut self.conf, new);
        if old.tables != self.conf.tables {
            self.restarted();
            return;
        }
        for dir in 0..2 {
            self.is_users_task[dir] |= old.filters[dir] != self.conf.filters[dir] && ty == Reconfig::Soft;
        }
    }
    /// The protocol has been restarted, so nothing is left.
    fn restarted(&mut self) {
        self.net.lab.settle();
        self.net.wait_state("start");
        self.peer = None;
        self.session_ended();
        (self.last_auto, self.is_postponed) = ([None; 2], false);
        self.known.clear();
        (self.is_dirty, self.is_users_task) = ([false; 2], [false; 2]);
        self.is_unclear = false;
        self.net.lab.log();
    }
    fn command(&mut self, command: &str) {
        self.step(command.into());
        self.net.lab.cli(command);
    }
    fn skip(&mut self, seconds: i64) {
        // The neighbor is back in time.
        if self.peer.is_none() {
            self.time_left -= seconds;
            if self.time_left < 0 {
                return;
            }
        }
        self.step(format!("{seconds} s"));
        Lab::skip_time(Btime::secs(seconds));
    }

    /// Messages for the neighbor
    fn receive(&mut self) -> bool {
        let Some(p) = &mut self.peer else { return false };
        // The daemon does not send the next small message before the last one is acknowledged, which would take 40 ms.
        p.stream.set_quickack(true).unwrap();
        let mut data = [0; 65536];
        match p.stream.read(&mut data) {
            Ok(0) => panic!("{}", self.text("closed")),
            Ok(n) => p.buf.extend(&data[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => panic!("{e}"),
        }
        p.stream.set_quickack(true).unwrap();
        let mut is_any = false;
        while p.buf.len() >= 19 {
            let len = u16::from_be_bytes([p.buf[16], p.buf[17]]) as usize;
            if p.buf.len() < len {
                break;
            }
            let msg: Vec<u8> = p.buf.drain(..len).collect();
            is_any = true;
            let body = &msg[19..];
            if std::env::var_os("BIRD_TEST_SEED").is_some() {
                println!("  message {} {body:x?}", msg[18]);
            }
            match msg[18] {
                UPDATE => {
                    let count = |at: usize| u16::from_be_bytes([body[at], body[at + 1]]) as usize;
                    let withdrawn = 2 + count(0);
                    let nets = withdrawn + 2 + count(withdrawn);
                    let list =
                        |b: &[u8]| b.chunks(3).map(|n| (n[0], u32::from(n[2]) - 100)).collect::<Vec<_>>();
                    for (len, i) in list(&body[2..withdrawn]) {
                        assert_eq!(len, 16);
                        self.received.remove(&i);
                    }
                    for (len, i) in list(&body[nets..]) {
                        assert_eq!(len, 16);
                        self.received.insert(i);
                    }
                }
                ROUTE_REFRESH if body[2] == 0 => self.owes = true,
                ROUTE_REFRESH | KEEPALIVE => {}
                ty => panic!("{}", self.text(&format!("message {ty} {body:?}"))),
            }
        }
        is_any
    }
    fn expected(&self, dir: usize) -> BTreeSet<u32> {
        let nets = if dir == 0 { (0..NETS).collect() } else { self.known.clone() };
        let is_bad = |i: &u32| self.records[dir][*i as usize] == [false, true];
        nets.into_iter()
            .filter(|i| match self.conf.filters[dir] {
                Kind::Plain => !is_bad(i),
                Kind::Inverted => is_bad(i),
                Kind::Free => true,
            })
            .collect()
    }
    fn found(&self, dir: usize) -> BTreeSet<u32> {
        if dir == 0 {
            return self.received.clone();
        }
        let routes = self.net.lab.routes("master4");
        let own = routes.iter().filter(|r| r.contains("[b1]"));
        own.map(|r| r.split('.').nth(1).unwrap().parse().unwrap()).collect()
    }
    fn check(&mut self) {
        let mut rounds = 0;
        while rounds < 4 {
            self.net.lab.settle();
            self.net.lab.wait(Btime::millis(1));
            rounds = if self.receive() { 0 } else { rounds + 1 };
        }
        let log = self.net.lab.log();
        let (now, interval) = (Btime::now_mono(), Btime::secs(self.conf.interval));
        if std::env::var_os("BIRD_TEST_SEED").is_some() {
            println!("{now:?} {} {log:?}", self.steps.last().unwrap());
        }
        for dir in 0..2 {
            let name = DIRS[dir];
            let count = |text: &str| log.iter().filter(|m| m.contains(text)).count();
            let autos = count(["Feeding triggered by RPKI", "Reload triggered by RPKI"][dir]);
            let loads = count(["b1.ipv4: Feeding requested", "b1.ipv4: Reload requested"][dir]);
            self.counts[dir] += autos;
            if autos != 0 {
                let is_unclear = dir == 1 && self.is_unclear;
                assert!(
                    self.conf.is_followed(dir),
                    "{}",
                    self.text(&format!("{name}: not allowed {log:#?}"))
                );
                assert!(
                    self.is_dirty[dir] || is_unclear,
                    "{}",
                    self.text(&format!("{name}: needless {log:#?}"))
                );
                if let Some(last) = self.last_auto[dir] {
                    let passed = now - last;
                    let text = format!("{name}: reload {passed:?} s after the last one {log:#?}");
                    assert!(passed + Btime::millis(50) >= interval, "{}", self.text(&text));
                }
                assert!(autos == 1, "{}", self.text(&format!("{name}: {autos} {log:#?}")));
                self.last_auto[dir] = Some(now);
                self.is_postponed |= dir == 1 && self.conf.tables[1];
            }
            if dir == 1 && self.refreshing.is_none() && std::mem::take(&mut self.is_postponed) {
                self.last_auto[1] = Some(now);
            }
            if loads != 0 {
                (self.is_dirty[dir], self.is_users_task[dir]) = (false, false);
                self.is_unclear &= dir == 0;
            }
            let is_up = self.peer.is_some();
            // Without the import table, just the neighbor has the routes.
            let has_routes = is_up || dir == 1 && self.conf.tables[1];
            let is_calm = dir == 0 || !self.owes && self.refreshing.is_none();
            if !has_routes || !is_calm || self.is_users_task[dir] {
                continue;
            }
            let is_allowed =
                self.conf.is_followed(dir) && self.last_auto[dir].is_none_or(|t| now >= t + interval);
            if !self.is_dirty[dir] || is_allowed {
                let text = || self.text(&format!("{name}: dirty: {} {log:#?}", self.is_dirty[dir]));
                assert_eq!(self.found(dir), self.expected(dir), "{}", text());
                self.counts[2 + dir] += 1;
            }
        }
    }
}

fn random_changes(seed: u64, steps: usize) -> [usize; 4] {
    let mut r = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let conf = Conf {
        filters: [Kind::Plain; 2],
        interval: 100,
        is_on: true,
        tables: [r.one_of(2), !r.one_of(3)],
        other: 0,
    };
    let mut w = World::new(seed, seed.is_multiple_of(2), conf);
    for _ in 0..steps {
        match r.below(24) {
            0..9 => w.change_record(r.below(2) as usize, r.below(NETS) as usize, r.below(2) as usize),
            9..12 => w.skip([1, 9, 11, 60, 101, 301][r.below(6) as usize]),
            12..15 => {
                let new = w.conf.random(&mut r);
                let ty = if r.one_of(3) { Reconfig::Soft } else { Reconfig::Hard };
                w.commit(new, ty);
            }
            15 => w.command(["reload in b1", "reload out b1", "reload b1"][r.below(3) as usize]),
            16 if r.one_of(4) => {
                w.command("restart b1");
                w.restarted();
            }
            17 => w.disconnect(),
            18 => w.change_route(r.below(NETS)),
            19..21 => w.connect(),
            // Also when nobody has asked for it
            21 => w.answer(Some(&mut r)),
            22 => {
                if let Some(p) = &mut w.peer {
                    p.send(ROUTE_REFRESH, &[0, 1, 0, 1]);
                    w.step("the neighbor asks for routes".into());
                }
            }
            _ if w.owes || w.refreshing.is_some() => w.answer(None),
            _ => {}
        }
        w.check();
    }
    // At the end, everything is as after a reload by the user.
    w.commit(Conf { is_on: true, interval: 10, ..w.conf.clone() }, Reconfig::Hard);
    w.check();
    w.connect();
    w.check();
    for _ in 0..2 {
        w.skip(301);
        w.check();
        w.answer(None);
        w.check();
    }
    let found = [0, 1].map(|d| (!w.is_users_task[d]).then(|| w.found(d)));
    w.command("reload b1");
    w.check();
    w.answer(None);
    w.check();
    for (dir, before) in found.into_iter().enumerate() {
        assert_eq!(w.found(dir), w.expected(dir), "{}", w.text(DIRS[dir]));
        assert!(before.is_none_or(|f| f == w.found(dir)), "{}", w.text(DIRS[dir]));
    }
    w.counts
}

/// A quarter of seeds for each test, as they run side by side.
fn many(first: u64) {
    let (count, steps) = match std::env::var("BIRD_LONG_TESTS") {
        Ok(_) => (200, 200),
        Err(_) => (16, 80),
    };
    let only = std::env::var("BIRD_TEST_SEED").ok().map(|s| s.parse().expect("number"));
    let mut sum = [0; 4];
    for seed in (1 + first..=count).step_by(4) {
        let counts = random_changes(only.unwrap_or(seed), steps);
        (0..4).for_each(|i| sum[i] += counts[i]);
        if only.is_some() {
            break;
        }
    }
    println!("automatic reloads of exported and imported routes, comparisons of both: {sum:?}");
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

/// A reload from the import table waits for the end of a refresh, and the next one is counted from there.
#[test]
fn interval_after_a_postponed_reload() {
    let conf = Conf {
        filters: [Kind::Free, Kind::Plain],
        interval: 100,
        is_on: true,
        tables: [false, true],
        other: 0,
    };
    let mut w = World::new(0, true, conf);
    let all = [0, 1, 2, 3, 4];
    w.peer.as_mut().unwrap().send(ROUTE_REFRESH, &[0, 1, 1, 1]);
    w.refreshing = Some(BTreeSet::new());
    w.check();
    w.change_record(1, 0, 1);
    for (seconds, change, routes) in [
        (0, None, &all[..]),
        (90, None, &all),
        // The refresh ends, and something else changes.
        (0, Some(1), &all[1..]),
        (99, None, &all[1..]),
        (2, None, &all[2..]),
        (1000, None, &all[2..]),
    ] {
        w.skip(seconds);
        if w.refreshing.is_some() && change.is_some() {
            w.answer(None);
            w.check();
        }
        change.into_iter().for_each(|i| w.change_record(1, i, 1));
        w.check();
        assert_eq!(w.found(1), routes.iter().copied().collect(), "{}", w.text("routes"));
    }
    assert_eq!(w.counts[1], 2);
}

/// The user is told when a filter uses ROAs whose changes are not followed, unless this is what the configuration asks
/// for.
#[test]
fn warnings() {
    let conf = Conf { filters: [Kind::Plain; 2], interval: 0, is_on: true, tables: [false; 2], other: 0 };
    for (new, expected) in [
        (conf.clone(), vec!["import", "export"]),
        (Conf { is_on: false, ..conf.clone() }, vec![]),
        (Conf { interval: 9, ..conf.clone() }, vec![]),
        (Conf { tables: [false, true], ..conf.clone() }, vec!["export"]),
        (Conf { tables: [true, false], ..conf.clone() }, vec!["import"]),
        (Conf { filters: [Kind::Plain, Kind::Free], ..conf.clone() }, vec!["export"]),
    ] {
        let mut net = Net::new(&new.text());
        let _p = net.establish(&standard_open());
        net.lab.settle();
        let warnings = |net: &mut Net| -> Vec<String> {
            let log = net.lab.log();
            let list =
                log.iter().filter_map(|m| m.strip_prefix("b1.ipv4: Automatic RPKI reload not active for "));
            list.map(String::from).collect()
        };
        assert_eq!(warnings(&mut net), expected, "{new:?}");
        // Again when the option is removed
        if !new.is_on {
            net.configure(&conf.text());
            assert_eq!(warnings(&mut net), ["import", "export"]);
        }
    }
}
