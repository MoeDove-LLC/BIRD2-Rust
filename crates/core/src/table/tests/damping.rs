//! Route flap damping of a channel compared with a simple model: random histories of
//! routes with a simulated clock, changes of parameters, losses of the session and
//! refreshes. Listeners must never see a suppressed route and always get it back.

use super::model::{check_listener, check_table, Random};
use super::*;
use crate::attrs::{EaType, Eattr, EA_DAMPING};
use crate::channel::{Limit, LimitAction};
use crate::damping::{DampingConfig, DampingSelect};

const NETS: u32 = 12;
const PATHS: u32 = 3;

/// Metric of the route and whether a filter would exempt it.
type Version = (u32, bool);

/// What is known about the past of a route. The penalty is kept as the list of flaps,
/// so nothing is shared with the way in which it is computed by the daemon.
#[derive(Clone, Default)]
struct Past {
    /// Time in seconds and the penalty.
    flaps: Vec<(f64, f64)>,
    suppressed: bool,
    withdrawn: bool,
    /// Time of the last event which prolongs the history.
    last: f64,
}

#[derive(Clone, Default)]
struct Path {
    /// The route in the table.
    route: Option<Version>,
    /// It was rejected by the filter.
    is_rejected: bool,
    /// Version with which the next announcement is compared.
    seen: Option<Version>,
    past: Option<Past>,
}

struct Model {
    cf: Option<DampingConfig>,
    now: f64,
    paths: BTreeMap<(u32, u64), Path>,
}

/// Exact sum of decayed penalties, limited as in the daemon.
fn penalty(cf: &DampingConfig, p: &Past, now: f64) -> f64 {
    let half_life = cf.half_life.0 as f64 / 1e6;
    let ceiling = cf.reuse as f64 * (cf.max_suppress_time.0 as f64 / 1e6 / half_life).exp2();
    let (mut sum, mut time) = (0.0, now);
    for (t, value) in &p.flaps {
        sum = (sum * ((time - t) / half_life).exp2() + value).min(ceiling);
        time = *t;
    }
    sum * ((time - now) / half_life).exp2()
}

impl Path {
    /// Let the time pass.
    fn age(&mut self, cf: &DampingConfig, now: f64) {
        let Some(p) = &mut self.past else { return };
        let value = penalty(cf, p, now);
        if p.suppressed {
            p.suppressed = value > cf.reuse as f64;
            if !p.suppressed {
                // It is remembered further from the moment of the release.
                let half_life = cf.half_life.0 as f64 / 1e6;
                p.last = p.last.max(now - half_life * (cf.reuse as f64 / value).log2());
            }
        }
        if !p.suppressed && value < cf.reuse as f64 / 2.0 && now >= p.last + cf.half_life.0 as f64 / 1e6 {
            self.past = None;
        }
    }
    fn flap(&mut self, cf: &DampingConfig, now: f64, value: u32, is_withdraw: bool) {
        let is_kept = is_withdraw && cf.readvertise_penalty > 0;
        if value > 0 || is_kept {
            let p = self.past.get_or_insert_default();
            p.last = now;
            if value > 0 {
                // The sum is compared before it is limited.
                let sum = penalty(cf, p, now) + value as f64;
                p.suppressed |= sum > cf.suppress as f64;
                p.flaps.push((now, value as f64));
            }
        }
    }
}

impl Model {
    fn age(&mut self) {
        if let Some(cf) = &self.cf {
            self.paths.values_mut().for_each(|p| p.age(cf, self.now));
        }
    }
    /// The history does not depend on the filter, which decides just what is in the table.
    fn announce(&mut self, key: (u32, u64), v: Version, is_rejected: bool, is_kept: bool) {
        let now = self.now;
        let p = self.paths.entry(key).or_default();
        (p.route, p.is_rejected) = (Some(v).filter(|_| is_kept || !is_rejected), is_rejected);
        let Some(cf) = &self.cf else { return };
        p.age(cf, now);
        if v.1 {
            (p.past, p.seen) = (None, None);
            return;
        }
        let was_withdrawn = p.past.as_mut().is_some_and(|p| std::mem::take(&mut p.withdrawn));
        let value = match p.seen.replace(v) {
            Some(old) if old != v => cf.change_penalty,
            None if was_withdrawn => cf.readvertise_penalty,
            _ => 0,
        };
        p.flap(cf, now, value, false);
    }
    fn withdraw(&mut self, key: (u32, u64)) {
        let now = self.now;
        let p = self.paths.entry(key).or_default();
        p.route = None;
        let Some(cf) = &self.cf else { return };
        p.age(cf, now);
        if p.seen.take().is_some() {
            p.flap(cf, now, cf.withdraw_penalty, true);
        }
        if let Some(p) = &mut p.past {
            p.withdrawn = true;
        }
    }
    /// The next announcement of any route is not a flap.
    fn forget_announcements(&mut self) {
        self.paths.values_mut().for_each(|p| p.seen = None);
    }
    fn configure(&mut self, cf: Option<DampingConfig>) {
        self.age();
        for p in self.paths.values_mut() {
            match (&self.cf, &cf, &mut p.past) {
                (Some(old), Some(new), Some(past)) if old != new => {
                    past.flaps = vec![(self.now, penalty(old, past, self.now))];
                    past.last = self.now;
                    p.age(new, self.now);
                }
                (_, None, _) => (p.past, p.seen) = (None, None),
                _ => {}
            }
        }
        self.cf = cf;
    }
}

struct Sim {
    w: World,
    t: TableId,
    ch: ChannelId,
    listeners: Vec<Listener>,
    model: Model,
    rnd: Random,
}

impl Sim {
    fn new(seed: u64) -> Sim {
        let mut w = World::new();
        let is_sorted = seed % 2 == 1;
        let t = w.table("master4", NetType::Ip4, |o| o.sorted = is_sorted);
        let (ch, other) = (w.source(t, "a"), w.source(t, "b"));
        w.core.channels[ch].in_keep_filtered = seed % 4 < 2;
        // A worse route which can replace a suppressed one
        (0..NETS / 2).for_each(|i| w.update(other, &net(i), 9, 30));
        let modes = [RaMode::Optimal, RaMode::Any, RaMode::Merged, RaMode::Accepted];
        // The last one needs a sorted table.
        let listeners = modes[..3 + is_sorted as usize].iter().map(|m| w.listener(t, *m)).collect();
        let model = Model { cf: None, now: 0.0, paths: BTreeMap::new() };
        Sim { w, t, ch, listeners, model, rnd: Random(seed) }
    }
    fn damping(&self) -> Option<&crate::damping::Damping> {
        self.w.core.channels[self.ch].damping.as_deref()
    }
    /// The clock moves; the timer runs late sometimes, as in a busy daemon.
    fn sleep(&mut self) {
        let max = [1, 60_000, 600_000, 4_000_000][self.rnd.below(4) as usize];
        let ms = self.rnd.below(max) as i64 + 1;
        self.w.core.evloop.now += Btime::millis(ms);
        self.model.now += ms as f64 / 1e3;
    }
    fn run_timer(&mut self) {
        while self.damping().and_then(|d| d.next_due()).is_some_and(|t| t <= self.w.core.now()) {
            self.w.core.damping_timer(self.ch);
        }
    }
    fn key(&mut self) -> (u32, u64) {
        (self.rnd.below(NETS), self.rnd.below(PATHS) as u64)
    }
    fn announce(&mut self, key: (u32, u64), v: Version) {
        let src = self.w.src(self.ch, key.1);
        let mut a = route(v.0, key.1 as u32);
        // Visible to damping, unlike the metric.
        a.eattrs.set(Eattr::int(0x0404, 0, EaType::Int, v.0));
        if v.1 {
            a.eattrs.set(Eattr::int(EA_DAMPING, 0, EaType::Bitfield, 0));
        }
        let is_rejected = self.rnd.below(12) == 0;
        let c = &mut self.w.core.channels[self.ch];
        c.in_filter = if is_rejected { FilterRef::Reject } else { FilterRef::Accept };
        let is_kept = c.in_keep_filtered;
        self.w.core.rte_update(self.ch, &net(key.0), Some(Rte::new(a, &src)), &src);
        self.model.announce(key, v, is_rejected, is_kept);
    }
    fn withdraw(&mut self, key: (u32, u64)) {
        self.w.withdraw(self.ch, &net(key.0), key.1);
        self.model.withdraw(key);
    }
    fn version(&mut self) -> Version {
        (self.rnd.below(3) * 10, self.rnd.below(40) == 0)
    }
    /// Announce a random part of known routes with random changes, and then remove others.
    fn refresh(&mut self, is_announced: bool) {
        self.w.core.damping_refresh(self.ch);
        self.model.forget_announcements();
        self.w.core.rt_refresh_begin(self.t, self.ch);
        let known: Vec<_> = self.model.paths.iter().filter_map(|(k, p)| Some((*k, p.route?))).collect();
        for (key, v) in known {
            match self.rnd.below(5) {
                0 => self.model.paths.get_mut(&key).unwrap().route = None,
                1 if is_announced => {
                    let v = self.version();
                    self.announce(key, v)
                }
                _ => self.announce(key, v),
            }
        }
        self.w.core.rt_refresh_end(self.t, self.ch);
        self.w.run_table(self.t);
    }
    fn lose_session(&mut self) {
        let pid = self.w.core.channels[self.ch].proto;
        // Keep the protocol from going down with its last channel.
        self.w.core.protos[pid].active_channels = 5;
        self.w.core.channel_close(self.ch);
        self.w.run_table(self.t);
        self.w.core.channel_open(self.ch);
        self.w.core.run_deferred();
        self.model.paths.values_mut().for_each(|p| p.route = None);
        self.model.forget_announcements();
    }
    fn configure(&mut self) {
        let mut cf = DampingConfig {
            half_life: Btime::secs([60, 900, 2000][self.rnd.below(3) as usize]),
            reuse: [300, 750, 1500][self.rnd.below(3) as usize],
            suppress: [1600, 2500, 6000][self.rnd.below(3) as usize],
            withdraw_penalty: [0, 200, 1000][self.rnd.below(3) as usize],
            readvertise_penalty: [0, 0, 700][self.rnd.below(3) as usize],
            change_penalty: [0, 400, 500][self.rnd.below(3) as usize],
            ..DampingConfig::default()
        };
        cf.max_suppress_time = Btime(cf.half_life.0 * (3 + self.rnd.below(3) as i64));
        let cf = Some(cf).filter(|cf| cf.validate().is_ok());
        self.w.core.damping_configure(self.ch, cf.clone().map(Rc::new).as_ref());
        self.model.configure(cf);
    }
    fn step(&mut self) {
        // The timer does not run between both, as in a busy daemon.
        if self.rnd.below(5) == 0 {
            self.sleep();
        }
        match self.rnd.below(980) {
            0..350 => {
                let (key, v) = (self.key(), self.version());
                self.announce(key, v)
            }
            350..600 => {
                let key = self.key();
                self.withdraw(key)
            }
            // One route flaps more than others.
            600..800 => {
                let v = self.version();
                self.withdraw((0, 0));
                self.announce((0, 0), v);
            }
            800..805 => self.refresh(true),
            805..810 => self.lose_session(),
            810..820 => self.configure(),
            820..825 => {
                let cli = crate::cli::Cli::detached();
                let sel = DampingSelect { net: Some(net(0)), ..DampingSelect::default() };
                self.w.core.clear_damping(&cli, sel);
                for id in 0..PATHS as u64 {
                    self.model.paths.entry((0, id)).or_default().past = None;
                }
            }
            _ => self.sleep(),
        }
        self.w.core.run_deferred();
    }
    fn check(&mut self) {
        self.run_timer();
        self.w.core.run_deferred();
        self.model.age();
        let now = self.w.core.now();
        let mut damped = 0;
        for i in 0..NETS {
            for id in 0..PATHS as u64 {
                let path = self.model.paths.get(&(i, id)).cloned().unwrap_or_default();
                let src = self.w.src(self.ch, id);
                let net = net(i);
                let stored = self.w.core.tables[self.t].fib.find(&net);
                let stored = stored.and_then(|n| n.find_src(&src));
                assert_eq!(stored.map(|r| r.attrs.igp_metric), path.route.map(|v| v.0), "{net} {id}");
                let is_suppressed = path.past.as_ref().is_some_and(|p| p.suppressed);
                assert_eq!(stored.is_some_and(Rte::is_filtered), stored.is_some() && path.is_rejected);
                let is_damped = is_suppressed && stored.is_some_and(|r| !r.is_filtered());
                assert_eq!(stored.is_some_and(Rte::is_damped), is_damped, "{net} {id}");
                damped += stored.is_some_and(Rte::is_damped) as u32;
                let status = self.damping().and_then(|d| d.status(now, &net, &src));
                match (&path.past, status) {
                    (Some(p), Some(s)) => {
                        let want = penalty(self.model.cf.as_ref().unwrap(), p, self.model.now);
                        assert!((s.penalty - want).abs() < 1e-3, "{net} {id}: {s:?} instead of {want}");
                        assert_eq!((s.suppressed, s.announced), (is_suppressed, path.seen.is_some()));
                    }
                    (Some(p), None) => panic!("{net} {id}: missing history {:?}", p.flaps),
                    // It is going to be removed.
                    (None, Some(s)) => assert!(!s.suppressed && s.penalty < 750.0, "{net} {id}: {s:?}"),
                    (None, None) => {}
                }
            }
        }
        assert_eq!(self.w.stats(self.ch).damp_routes, damped);
        check_table(&self.w.core, self.t, &[self.ch]);
        self.listeners.iter().for_each(|l| check_listener(&self.w.core, self.t, l, false));
    }
}

/// Returns the highest number of suppressed routes.
fn random_history(seed: u64) -> u32 {
    let mut s = Sim::new(seed);
    s.configure();
    let mut damped = 0;
    for _ in 0..600 {
        s.step();
        s.check();
        damped = damped.max(s.w.stats(s.ch).damp_routes);
    }
    // Whatever has happened, every route is used again after some time without a flap.
    s.w.core.evloop.now += Btime::secs(20_000);
    s.model.now += 20_000.0;
    s.check();
    let announced = s.model.paths.values().filter(|p| p.route.is_some() && !p.is_rejected).count();
    assert_eq!((s.w.stats(s.ch).damp_routes, s.w.stats(s.ch).imp_routes as usize), (0, announced));
    damped
}

/// More of them with the variable `BIRD_PROGRAMS`.
#[test]
fn random_histories() {
    let number = |name: &str| std::env::var(name).ok()?.parse::<u64>().ok();
    let first = number("BIRD_SEED").unwrap_or(1);
    let mut damped = 0;
    for seed in first..first + number("BIRD_PROGRAMS").unwrap_or(60) {
        let r = std::panic::catch_unwind(|| random_history(seed));
        damped += r.unwrap_or_else(|_| panic!("seed {seed}"));
    }
    assert!(damped > 40, "routes were hardly ever suppressed");
}

/// A neighbor cannot use memory by routes which a limit refuses, and flaps of those are
/// not counted.
#[test]
fn routes_refused_by_limits() {
    for is_import in [false, true] {
        let mut w = World::new();
        let t = w.ip4_table();
        let a = w.source(t, "a");
        w.core.damping_configure(a, Some(&Rc::new(DampingConfig::default())));
        let l = Limit { action: LimitAction::Block, limit: 2, ..Limit::default() };
        if is_import {
            w.core.channels[a].in_limit = l;
        } else {
            w.core.channels[a].rx_limit = l;
        }
        (0..100).for_each(|i| w.update(a, &net(i), 0, 1));
        let count = |w: &World| {
            let d = w.core.channels[a].damping.as_deref().unwrap();
            (d.announced_routes(), d.histories())
        };
        assert_eq!((count(&w), w.stats(a).imp_routes), ((2, 0), 2));
        (0..100).for_each(|i| w.withdraw(a, &net(i), 0));
        assert_eq!((count(&w), w.stats(a).imp_routes), ((0, 2), 0));
    }
}
