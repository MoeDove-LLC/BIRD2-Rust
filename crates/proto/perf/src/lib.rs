//! Protocol `perf`: measurement of the speed of tables (`proto/perf`).
//!
//! In the mode `import`, it announces and withdraws 2^exp random routes and logs
//! how long that took, for growing `exp`. In the mode `export`, it measures how long
//! it takes to export the whole table to a protocol.
//!
//! Consequences of an import, such as exports to other protocols, are processed
//! after the hook which has caused them. The protocol therefore works in batches
//! and lets all their consequences finish before it takes the time.

mod random;

use bird_core::prelude::*;
use random::Random;
use std::time::Instant;

/// Class to be registered in the core.
pub static PERF: ProtoClass = ProtoClass {
    name: "Perf",
    template: "perf",
    id: ProtoClassId::Perf,
    preference: 0,
    channel_mask: &[NetType::Ip4, NetType::Ip6],
    start_keywords: &["perf"],
    keywords: &[
        "perf",
        "exp",
        "from",
        "to",
        "repeat",
        "threshold",
        "min",
        "max",
        "keep",
        "mode",
        "import",
        "export",
        "attributes",
    ],
    attrs: &[],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(PerfConfig::default());
        Ok(())
    },
    parse_item,
    postconfig,
    init: |core, pid, cf| Box::new(Perf::new(core, pid, cf)),
    rte: RteHooks {
        better: None,
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
        route_info: None,
        attr_text: None,
    },
    commands: &[],
    parse_global: None,
    with_copy: None,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Import,
    Export,
}

#[derive(Clone, Debug)]
struct PerfConfig {
    /// Binary logarithm of the number of routes.
    from: u32,
    to: u32,
    repeat: u32,
    /// Do not log faster imports.
    threshold_min: Btime,
    /// Do not try more routes after a slower import.
    threshold_max: Btime,
    /// Look up the block of attributes once for so many routes, zero means for each.
    attrs_per_rte: u32,
    /// Do not withdraw the routes.
    keep: bool,
    mode: Mode,
}
impl Default for PerfConfig {
    fn default() -> PerfConfig {
        PerfConfig {
            from: 10,
            to: 20,
            repeat: 4,
            threshold_min: Btime::millis(1),
            threshold_max: Btime::millis(500),
            attrs_per_rte: 0,
            keep: false,
            mode: Mode::Import,
        }
    }
}

fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<PerfConfig>();
    let exponent = |p: &mut Parser<'_>| p.expr_range(0, 31, "Exponent must be less than 32");
    if p.eat_kws(&["exp", "from"])? {
        c.from = exponent(p)?;
    } else if p.eat_kws(&["exp", "to"])? {
        c.to = exponent(p)?;
    } else if p.eat_kw("repeat")? {
        c.repeat = p.expr_range(1, u32::MAX, "Number of repetitions must not be zero")?;
    } else if p.eat_kws(&["threshold", "min"])? {
        c.threshold_min = p.expr_us()?;
    } else if p.eat_kws(&["threshold", "max"])? {
        c.threshold_max = p.expr_us()?;
    } else if p.eat_kw("attributes")? {
        c.attrs_per_rte = p.expr()?;
    } else if p.eat_kw("keep")? {
        c.keep = p.bool()?;
    } else if p.eat_kw("mode")? {
        c.mode = match p.one_of(&["import", "export"])? {
            Some(0) => Mode::Import,
            Some(_) => Mode::Export,
            None => return p.expected("IMPORT or EXPORT"),
        };
    } else {
        let is_common = p.proto_item(cf)?;
        cf.net_type = cf.channels.first().map(|c| c.net_type);
        return Ok(is_common);
    }
    Ok(true)
}

fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    match cf.net_type {
        Some(_) => Ok(()),
        None => p.err("Channel not specified"),
    }
}

/// Routes imported in one batch.
const BATCH: usize = 256;

/// One measurement of import.
struct Run {
    routes: Vec<(NetAddr, Rc<Rta>)>,
    /// How many of them were announced or withdrawn.
    done: usize,
    begin: Instant,
    generated: Instant,
    updated: Instant,
}

struct Perf {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    /// Address used for next hops.
    ifa: Option<Rc<Ifa>>,
    random: Random,
    exp: u32,
    /// Finished measurements with this exponent, or finished feeds.
    runs: u32,
    /// No measurement with this exponent was fast enough to try more routes.
    stop: bool,
    finished: bool,
    run: Option<Run>,
    event: EventId,
    /// Begin of a feed and the number of exported routes.
    feed: Option<Instant>,
    exported: u64,
}

macro_rules! plog {
    ($core:expr, $p:expr, $($a:tt)*) => {
        log_info!("Perf {} {} {}", bird_core::VERSION, $core.protos[$p.id].name, format_args!($($a)*))
    };
}

impl Perf {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Perf {
        if let Some(c) = cf.main_channel() {
            core.proto_add_channel(id, c);
        }
        core.protos[id].wants = match cf.spec::<PerfConfig>().mode {
            Mode::Import => Wants::ADDRS,
            Mode::Export => Wants::ROUTES,
        };
        Perf {
            id,
            cf: cf.clone(),
            ifa: None,
            random: Random::default(),
            exp: 0,
            runs: 0,
            stop: true,
            finished: false,
            run: None,
            event: EventId::NONE,
            feed: None,
            exported: 0,
        }
    }
    fn config(&self) -> &PerfConfig {
        self.cf.spec()
    }

    /// Begin a measurement (`perf_loop`).
    fn begin(&mut self, core: &mut Core) {
        let (Some(ifa), Some(ch)) = (&self.ifa, core.protos[self.id].main_channel) else { return };
        let Some(iface) = ifa.iface.upgrade() else { return };
        let ip6 = !ifa.ip.is_ip4();
        let gw = self.random.address(&ifa.prefix);
        let mut attrs = Rta::new(Rts::Perf, Scope::Universe, Rtd::Unicast);
        attrs.pref = core.channels[ch].preference;
        attrs.nh.push(Nexthop { iface: Some(iface), gw, ..Nexthop::default() });

        let (count, group) = (1 << self.exp, self.config().attrs_per_rte as usize);
        let begin = Instant::now();
        let mut last = Rc::new(attrs.clone());
        let mut routes = Vec::with_capacity(count);
        for i in 0..count {
            let n = if ip6 { self.random.net_ip6() } else { self.random.net_ip4() };
            if group == 0 || i % group == 0 {
                last = core.rta_lookup(Rc::new(attrs.clone()));
            }
            routes.push((n, last.clone()));
        }
        let now = Instant::now();
        self.run = Some(Run { routes, done: 0, begin, generated: now, updated: now });
        self.announce(core);
    }
    /// Import the next batch of routes, or withdraw it.
    fn import(&mut self, core: &mut Core, withdraw: bool) {
        let (Some(run), Some(ch)) = (&mut self.run, core.protos[self.id].main_channel) else { return };
        let Some(src) = core.protos[self.id].main_source.clone() else { return };
        let end = run.routes.len().min(run.done + BATCH);
        for (n, attrs) in &run.routes[run.done..end] {
            let new = (!withdraw).then(|| Rte::new(attrs.clone(), &src));
            core.rte_update(ch, n, new, &src);
        }
        run.done = end;
    }
    fn announce(&mut self, core: &mut Core) {
        self.import(core, false);
        let keep = self.config().keep;
        self.after_consequences(core, move |p, core| {
            let Some(run) = p.run.as_mut() else { return };
            if run.done < run.routes.len() {
                return p.announce(core);
            }
            run.updated = Instant::now();
            run.done = 0;
            if keep {
                p.finish(core);
            } else {
                p.withdraw(core);
            }
        });
    }
    fn withdraw(&mut self, core: &mut Core) {
        self.import(core, true);
        self.after_consequences(core, |p, core| match &p.run {
            Some(run) if run.done < run.routes.len() => p.withdraw(core),
            _ => p.finish(core),
        });
    }
    /// Go on when all consequences of imports are processed.
    fn after_consequences(&self, core: &mut Core, f: impl FnOnce(&mut Perf, &mut Core) + 'static) {
        core.defer_proto(self.id, move |p, core| {
            if let Some(p) = p.as_any_mut().downcast_mut() {
                f(p, core);
            }
        });
    }
    /// The rest of `perf_loop` after a measurement.
    fn finish(&mut self, core: &mut Core) {
        let Some(run) = self.run.take() else { return };
        let end = Instant::now();
        let update = run.updated - run.generated;
        let elapsed = Btime::micros(update.as_micros().try_into().unwrap_or(i64::MAX));
        let c = self.cf.spec::<PerfConfig>();
        if elapsed >= c.threshold_min {
            plog!(
                core,
                self,
                "exp={} times: gen={} update={} withdraw={}",
                self.exp,
                (run.generated - run.begin).as_nanos(),
                update.as_nanos(),
                (end - run.updated).as_nanos()
            );
        }
        self.stop &= elapsed >= c.threshold_max;
        self.runs += 1;
        if elapsed < c.threshold_min || self.runs >= c.repeat {
            if self.stop || self.exp >= c.to {
                plog!(core, self, "done with exp={}", self.exp);
                self.finished = true;
                return;
            }
            self.exp += 1;
            (self.runs, self.stop) = (0, true);
        }
        if let Some(ch) = core.protos[self.id].main_channel {
            core.rt_schedule_prune(core.channels[ch].table);
        }
        core.event_schedule(self.event);
    }
}

impl Proto for Perf {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        self.exp = self.config().from;
        (self.runs, self.stop, self.finished) = (0, true, false);
        (self.ifa, self.run) = (None, None);
        self.event = core.event_new(Owner::Proto(self.id), proto_hook(self.id, Perf::begin));
        PState::Up
    }
    fn shutdown(&mut self, _: &mut Core) -> PState {
        self.run = None;
        PState::Down
    }

    fn ifa_notify(&mut self, core: &mut Core, change: IfChange, a: &Rc<Ifa>) {
        if a.flags.get().contains(IfFlags::IA_SECONDARY) || Some(a.prefix.net_type()) != self.cf.net_type {
            return;
        }
        if change.contains(IfChange::DOWN) && self.ifa.as_ref().is_some_and(|i| Rc::ptr_eq(i, a)) {
            self.ifa = None;
            core.event_postpone(self.event);
        } else if change.contains(IfChange::UP) && self.ifa.is_none() && !self.finished {
            self.ifa = Some(a.clone());
            core.event_schedule(self.event);
            plog!(core, self, "starting");
        }
    }

    fn rt_notify(&mut self, _: &mut Core, _: ChannelId, _: &NetAddr, _: Option<&Rte>, _: Option<&Rte>) {
        self.exported += 1;
    }
    fn feed_begin(&mut self, _: &mut Core, _: ChannelId, _initial: bool) {
        self.runs += 1;
        self.exported = 0;
        self.feed = Some(Instant::now());
    }
    fn feed_end(&mut self, core: &mut Core, ch: ChannelId) {
        let Some(begin) = self.feed.take() else { return };
        plog!(core, self, "feed n={} time={}", self.exported, begin.elapsed().as_nanos());
        if self.runs < self.config().repeat {
            core.channel_request_feeding(ch);
        } else {
            plog!(core, self, "feed done");
        }
    }
}
