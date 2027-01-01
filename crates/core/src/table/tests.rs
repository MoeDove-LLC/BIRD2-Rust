//! Tests of tables with fake protocols.

mod bench;
mod chains;
mod damping;
mod discard;
mod flow;
mod gateway;
mod lookups;
mod model;
mod nexthops;
mod reactive;
mod targets;
mod twins;
mod updates;

use super::*;
use crate::attrs::{Nexthop, Rtd, Rts};
use crate::channel::{ChState, ExportState};
use crate::filter::FilterRef;
use crate::proto::*;
use crate::testutil::{add_channel, add_proto, table_config, DUMMY};
use bird_lib::{Ip4, IpAddr, MacAddr, Scope};
use std::collections::BTreeMap;

/// Class whose routes with lower `igp_metric` are better, and equal ones can be
/// merged.
static FAKE: ProtoClass = ProtoClass {
    name: "Fake",
    rte: FAKE_HOOKS,
    ..DUMMY
};
const FAKE_HOOKS: RteHooks = RteHooks {
    better: Some(|_, _, a, b| a.attrs.igp_metric < b.attrs.igp_metric),
    mergable: Some(|_, a, b| a.attrs.igp_metric == b.attrs.igp_metric),
    // The new version of a stale route is worse, a route with metric over 100
    // is dropped.
    modify: Some(|_, r| {
        let mut r = r.clone();
        r.attrs_mut().igp_metric += 50;
        (r.attrs.igp_metric <= 100).then_some(r)
    }),
    igp_metric: Some(|r| r.attrs.igp_metric),
    ..crate::testutil::DUMMY_CLASS.rte
};
static PIPE: ProtoClass = ProtoClass { name: "Pipe", id: ProtoClassId::Pipe, ..DUMMY };

/// Private identifier of routes made by [`Fake::derive`].
const DERIVED: u64 = 7;

/// What a protocol knows about routes of a network: by the private identifier of
/// the source in the mode `Any`, otherwise by zero.
type Known = BTreeMap<(String, u64), String>;

#[derive(Default)]
struct Record {
    known: Known,
    log: Vec<String>,
    refills: Vec<ChannelId>,
}

/// Protocol which checks and records what it is told.
struct Fake {
    id: ProtoId,
    record: Rc<RefCell<Record>>,
    /// Refuse routes with an odd metric.
    only_even: bool,
    /// Refuse routes without extended communities in these intervals.
    targets: Option<Vec<(u64, u64)>>,
    /// Number of routes about which `preexport` was asked
    asked: usize,
    /// For pipes: channels to which routes are passed.
    peers: Vec<(ChannelId, ChannelId)>,
    /// Originate routes derived from exported ones in the same table, as an
    /// aggregator does: a network with a route causes a route to another one.
    derive: Option<fn(&NetAddr) -> Option<NetAddr>>,
    /// Another action after a notification.
    react: Option<fn(&mut Core, ChannelId, &NetAddr)>,
    /// Networks in the table and in the record at the time of shutdown.
    shutdown_state: Rc<Cell<Option<(usize, usize)>>>,
}

fn describe(r: &Rte) -> String {
    let gws: Vec<String> = r.attrs.nh.iter().map(|nh| nh.gw.to_string()).collect();
    format!("{} m{} {}", r.src.private_id, r.attrs.igp_metric, gws.join("+"))
}

impl Proto for Fake {
    crate::proto_common!();

    fn refill_routes(&mut self, _: &mut Core, ch: ChannelId) {
        self.record.borrow_mut().refills.push(ch);
    }

    fn preexport(&mut self, core: &mut Core, _ch: ChannelId, _n: &NetAddr, r: &Rte) -> PreExport {
        self.asked += 1;
        let is_own = r.sender_proto(core) == self.id;
        let is_foreign = self.targets.as_ref().is_some_and(|targets| {
            let list = r.attrs.eattrs.get_data(crate::attrs::EA_BGP_EXT_COMMUNITY).map_or(&[][..], |l| l);
            let is_wanted = |ec: u64| targets.iter().any(|(from, to)| (*from..=*to).contains(&ec));
            !crate::sets::iter(list).any(is_wanted)
        });
        if is_own || is_foreign || self.only_even && r.attrs.igp_metric % 2 == 1 {
            PreExport::Reject
        } else {
            PreExport::Process
        }
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        let t = core.channels[core.protos[self.id].channels[0]].table;
        self.shutdown_state.set(Some((core.tables[t].fib.len(), self.record.borrow().known.len())));
        PState::Down
    }
    fn rt_notify(
        &mut self,
        core: &mut Core,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
    ) {
        if let Some((_, to)) = self.peers.iter().find(|p| p.0 == ch) {
            let src = new.or(old).unwrap().src.clone();
            let new = new.map(|r| Rte::new(r.attrs.clone(), &r.src));
            return core.rte_update(*to, n, new, &src);
        }
        if let Some(target) = self.derive.and_then(|f| f(n)) {
            let src = core.rt_get_source(self.id, DERIVED);
            let new = new.map(|r| Rte::new(route(r.attrs.igp_metric / 2, DERIVED as u32), &src));
            core.rte_update(ch, &target, new, &src);
        }
        let rec = &mut *self.record.borrow_mut();
        let key = |r: &Rte| match core.channels[ch].ra_mode.for_net(n) {
            RaMode::Any => (n.to_string(), r.src.private_id),
            _ => (n.to_string(), 0),
        };
        let place = key(new.or(old).unwrap());
        // The core has to know exactly what it has exported.
        let known = rec.known.get(&place);
        assert_eq!(known.is_some(), old.is_some(), "{n}: {new:?} instead of {old:?}");
        // It hears about the best route before the change instead of the merged one unless it wants more.
        let c = &core.channels[ch];
        let compares = c.compares && c.export_state == ExportState::Ready && new.is_some();
        if c.ra_mode != RaMode::Merged || compares {
            assert_eq!(known, old.map(describe).as_ref(), "{n}: other route was exported before");
        }
        match new {
            Some(new) => {
                rec.log.push(format!("{n} {}", describe(new)));
                rec.known.insert(place, describe(new));
            }
            None => {
                rec.log.push(format!("{n} -"));
                rec.known.remove(&place);
            }
        }
        if let Some(react) = self.react {
            react(core, ch, n);
        }
    }
}

struct World {
    core: Core,
}

impl World {
    /// Changes will be announced by `run_deferred`, as when a hook of some
    /// listener is running.
    fn postpone_announcements(&mut self) {
        self.core.defer(|_| ());
    }
    fn new() -> World {
        let mut core = Core::new(vec![]);
        // Not zero, which stands for an inactive timer.
        core.evloop.now = Btime::secs(1000);
        // The main loop reads the clock, which may be behind that on a computer started a moment ago.
        if Btime::now_mono() < core.evloop.now {
            bird_lib::time::test_clock::advance(core.evloop.now);
        }
        // Some tests set debug flags directly.
        core.note_debug(u32::MAX);
        World { core }
    }
    fn table(&mut self, name: &str, ty: NetType, change: impl FnOnce(&mut TableOpts)) -> TableId {
        let t = self.core.rt_setup(&table_config(name, ty, change));
        self.core.rt_lock_table(t);
        t
    }
    fn ip4_table(&mut self) -> TableId {
        self.table("master4", NetType::Ip4, |_| {})
    }
    fn proto(&mut self, class: &'static ProtoClass, name: &str) -> (ProtoId, Rc<RefCell<Record>>) {
        let record = Rc::new(RefCell::new(Record::default()));
        let rec = record.clone();
        let make = |id| -> Box<dyn Proto> {
            Box::new(Fake {
                id,
                record: rec,
                only_even: false,
                targets: None,
                asked: 0,
                peers: vec![],
                derive: None,
                react: None,
                shutdown_state: Default::default(),
            })
        };
        (add_proto(&mut self.core, class, name, make), record)
    }
    /// Protocol importing routes.
    fn source(&mut self, t: TableId, name: &str) -> ChannelId {
        let (p, _) = self.proto(&FAKE, name);
        add_channel(&mut self.core, p, t, RaMode::Undef)
    }
    /// Protocol with a running export.
    fn listener(&mut self, t: TableId, mode: RaMode) -> Listener {
        let (p, record) = self.proto(&FAKE, &format!("listener{mode:?}"));
        let l = Listener { ch: add_channel(&mut self.core, p, t, mode), record };
        self.start_export(&l);
        self.finish_feed(&l);
        l
    }
    /// The same for all routes received, even those without a next hop.
    fn monitor(&mut self, t: TableId) -> Listener {
        let (p, record) = self.proto(&FAKE, "monitor");
        let l = Listener { ch: add_channel(&mut self.core, p, t, RaMode::Any), record };
        self.core.channels[l.ch].rt.hears_unresolved = true;
        self.start_export(&l);
        self.finish_feed(&l);
        l
    }
    fn start_export(&mut self, l: &Listener) {
        self.core.channel_set_export_state(l.ch, ExportState::Feeding);
        self.core.rt_export_started(l.ch);
    }
    /// One run of the feeding event, as the event of a channel does it.
    fn feed(&mut self, l: &Listener) {
        self.core.run_deferred();
        if self.core.rt_feed_channel(l.ch) {
            self.core.channel_set_export_state(l.ch, ExportState::Ready);
            self.core.channels[l.ch].refeeding = false;
        }
        self.core.run_deferred();
    }
    fn finish_feed(&mut self, l: &Listener) {
        while self.core.channels[l.ch].export_state == ExportState::Feeding {
            self.feed(l);
        }
    }
    /// Change the fake protocol of a channel.
    fn fake<R>(&mut self, ch: ChannelId, f: impl FnOnce(&mut Fake) -> R) -> R {
        let pid = self.core.channels[ch].proto;
        self.core.with_proto::<Fake, _>(pid, |p, _| f(p)).unwrap()
    }
    fn stop_export(&mut self, l: &Listener) {
        self.core.channel_set_export_state(l.ch, ExportState::Down);
        let c = &mut self.core.channels[l.ch];
        (c.feed_active, c.refeeding) = (None, false);
        c.export_map.reset();
        c.stats.exp_routes = 0;
        l.record.borrow_mut().known.clear();
    }

    /// Announce a route with the given private identifier of its source.
    fn update(&mut self, ch: ChannelId, n: &NetAddr, id: u64, metric: u32) {
        let src = self.src(ch, id);
        let r = Rte::new(route(metric, id as u32), &src);
        self.core.rte_update(ch, n, Some(r), &src);
    }
    fn withdraw(&mut self, ch: ChannelId, n: &NetAddr, id: u64) {
        let src = self.src(ch, id);
        self.core.rte_update(ch, n, None, &src);
    }
    fn src(&mut self, ch: ChannelId, id: u64) -> Rc<RteSrc> {
        let pid = self.core.channels[ch].proto;
        self.core.rt_get_source(pid, id)
    }
    /// Run background work of a table until there is none.
    fn run_table(&mut self, t: TableId) {
        self.core.run_deferred();
        for _ in 0..100_000 {
            let tab = &self.core.tables[t];
            if !tab.hcu_scheduled && tab.nhu.is_idle() && tab.prune.is_idle() && tab.refused.is_settled() {
                return;
            }
            self.core.rt_event(t);
            self.core.run_deferred();
        }
        panic!("background work of a table does not end");
    }
    fn stats(&self, ch: ChannelId) -> crate::channel::ChannelStats {
        self.core.channels[ch].stats
    }
    /// Routes of a network as texts, from the best one; invalid ones in brackets.
    fn routes(&self, t: TableId, n: &NetAddr) -> Vec<String> {
        let show = |r: &Rte| if r.is_valid() { describe(r) } else { format!("({})", describe(r)) };
        self.core.tables[t].fib.find(n).map_or(vec![], |net| net.routes.iter().map(show).collect())
    }
}

struct Listener {
    ch: ChannelId,
    record: Rc<RefCell<Record>>,
}
impl Listener {
    fn log(&self) -> Vec<String> {
        std::mem::take(&mut self.record.borrow_mut().log)
    }
}

fn net(i: u32) -> NetAddr {
    NetAddr::ip4(Ip4(0x0a00_0000 | i << 8), 24)
}
fn gateway(i: u32) -> IpAddr {
    Ip4(0xc000_0200 | i).into()
}
fn route(metric: u32, gw: u32) -> Rta {
    let mut a = Rta::new(Rts::Static, Scope::Universe, Rtd::Unicast);
    a.pref = 100;
    a.igp_metric = metric;
    a.nh.push(Nexthop { gw: gateway(gw), ..Nexthop::default() });
    a
}
