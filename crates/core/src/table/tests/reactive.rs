//! Protocols which change tables, their channels and next hops from inside of
//! notifications, in the real main loop. Whatever they do, everybody has to know
//! the final content of tables and no change may be told in a wrong order.

use super::model::Random;
use super::*;
use crate::channel::{ChannelConfig, Limit, LimitAction};
use crate::hostcache::rta_apply_hostentry;
use std::collections::HashSet;

/// Protocol with several channels.
static ACTOR: ProtoClass = ProtoClass { name: "Actor", rte: FAKE_HOOKS, ..DUMMY };
/// The same whose instance is replaced by a copy when it runs, like a real pipe.
static COPIED: ProtoClass = ProtoClass {
    name: "Copied",
    id: ProtoClassId::Pipe,
    with_copy: Some(|core, id, f| {
        let copy = PIPES.with_borrow(|p| p.get(&id).cloned());
        if let Some(mut p) = copy {
            f(&mut p, core)
        }
    }),
    ..DUMMY
};
thread_local! {
    static PIPES: RefCell<HashMap<ProtoId, Actor>> = RefCell::default();
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Role {
    /// Just listens.
    Quiet,
    /// Passes routes between its two channels.
    Pipe,
    /// Imports to the second channel a route made from those exported to the first one.
    Merge,
    /// Opens its other channels.
    Opener,
    /// Does random things.
    Restless,
}

/// What a protocol was told: channel, network and source of a route.
type Told = BTreeMap<(ChannelId, NetAddr, u32), String>;

struct Script {
    rnd: Random,
    /// Number of networks.
    nets: u32,
    /// Actions allowed until the next step of the test.
    budget: u32,
    is_quiet: bool,
    log: Vec<String>,
    /// Routes made as an answer to those which came through pipes. They are not
    /// allowed to return to the same tables.
    derived: HashSet<(NetAddr, u32)>,
    /// Routes are passed to the core together when that is possible, and these wait now.
    is_batched: bool,
    waiting: HashSet<(NetAddr, u32)>,
}

#[derive(Clone)]
struct Actor {
    id: ProtoId,
    role: Role,
    only_even: bool,
    told: Rc<RefCell<Told>>,
    /// Channels between their hooks `channel_start` and `channel_shutdown`.
    started: Rc<RefCell<HashSet<ChannelId>>>,
    /// Channels in a refresh cycle, which must not be reloaded.
    refreshed: Rc<RefCell<HashSet<ChannelId>>>,
    script: Rc<RefCell<Script>>,
    hosts: Rc<Vec<IpAddr>>,
    /// Table where next hops are resolved.
    igp: TableId,
}

fn text(r: &Rte) -> String {
    format!("{} {}", describe(r), r.attrs.dest.name())
}

impl Actor {
    fn roll(&self, max: u32) -> u32 {
        self.script.borrow_mut().rnd.below(max)
    }
    fn nets(&self) -> u32 {
        self.script.borrow().nets
    }
    fn note(&self, core: &Core, what: String) {
        self.script.borrow_mut().log.push(format!("{}: {what}", core.protos[self.id].name));
    }
    fn channels(&self, core: &Core) -> Vec<ChannelId> {
        core.protos[self.id].channels.clone()
    }
    /// Change a random own route.
    fn change_route(&self, core: &mut Core, near: Option<&NetAddr>) {
        let chans = self.channels(core);
        let i = self.roll(chans.len() as u32) as usize;
        let ch = chans[i];
        let n = near.filter(|_| self.roll(2) == 0).cloned().unwrap_or_else(|| net(self.roll(self.nets())));
        // Routes in different tables must not be the same for pipes.
        let src = core.rt_get_source(self.id, self.roll(2) as u64 + 2 * i as u64);
        let new = (self.roll(5) < 3).then(|| {
            let mut a = route(self.roll(6), self.roll(200));
            if self.roll(3) == 0 {
                let host = self.hosts[self.roll(self.hosts.len() as u32) as usize];
                let he = core.rt_get_hostentry(self.igp, host, IpAddr::NONE, core.channels[ch].table);
                rta_apply_hostentry(&mut a, &he, &[]);
            }
            Rte::new(a, &src)
        });
        self.note(core, format!("{} {n} {}", core.channels[ch].name, new.as_ref().map_or("-".into(), text)));
        self.import(core, ch, &n, new, &src);
    }
    fn import(&self, core: &mut Core, ch: ChannelId, n: &NetAddr, new: Option<Rte>, src: &Rc<RteSrc>) {
        let key = (n.clone(), src.global_id);
        // The content of the table is needed below.
        if self.script.borrow().waiting.contains(&key) {
            self.finish(core);
        }
        let stored = core.tables[core.channels[ch].table].fib.find(n).and_then(|net| net.find_src(src));
        let is_changed = stored.map(|r| &*r.attrs) != new.as_ref().map(|r| &*r.attrs);
        // A stale route which is not in the import table any more stays until the table is
        // pruned, even if it is withdrawn.
        let is_received = |t: TableId| core.tables[t].fib.find(n).is_some_and(|net| net.find_src(src).is_some());
        let is_known = core.channels[ch].in_table.is_none_or(is_received);
        let mut script = self.script.borrow_mut();
        let derived = &mut script.derived;
        if new.is_none() {
            if is_known {
                derived.remove(&key);
            }
        } else if is_changed && !matches!(core.rt.trail, PipeTrail::Empty) {
            derived.insert(key);
        } else if stored.map(text) != new.as_ref().map(text) {
            // Pipes do not see other changes. A route refused once is not tried again.
            derived.remove(&key);
        }
        if script.is_batched && matches!(core.rt.trail, PipeTrail::Empty) {
            script.waiting.insert((n.clone(), src.global_id));
            drop(script);
            return core.rte_update_later(ch, n.clone(), new, src.clone());
        }
        drop(script);
        core.rte_update(ch, n, new, src);
    }
    fn finish(&self, core: &mut Core) {
        self.script.borrow_mut().waiting.clear();
        core.rte_updates_done();
    }
    fn act(&self, core: &mut Core, near: Option<&NetAddr>) {
        let chans = self.channels(core);
        let ch = chans[self.roll(chans.len() as u32) as usize];
        let (t, it) = (core.channels[ch].table, core.channels[ch].in_table);
        match self.roll(40) {
            0 | 7 => core.channel_request_feeding(ch),
            1 if core.channels[ch].state == ChState::Up => {
                self.note(core, format!("close {}", core.channels[ch].name));
                core.channel_close(ch);
                self.told.borrow_mut().retain(|k, _| k.0 != ch);
                self.refreshed.borrow_mut().remove(&ch);
            }
            2 if core.channels[ch].state == ChState::Down => {
                self.note(core, format!("open {}", core.channels[ch].name));
                open(core, ch);
            }
            3 => {
                self.refreshed.borrow_mut().insert(ch);
                core.channel_abort_reload(ch);
                it.into_iter().for_each(|it| core.rt_refresh_begin(it, ch));
                core.rt_refresh_begin(t, ch)
            }
            4 => {
                self.refreshed.borrow_mut().remove(&ch);
                it.into_iter().for_each(|it| core.rt_prune_sync(it, false));
                core.rt_refresh_end(t, ch)
            }
            5 if it.is_none() => core.rt_modify_stale(t, ch),
            6 | 8 => core.run_announcements(),
            9 if !self.refreshed.borrow().contains(&ch) => core.channel_schedule_reload(ch),
            _ => self.change_route(core, near),
        }
    }
    fn notified(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, new: Option<&Rte>, old: Option<&Rte>) {
        assert!(self.started.borrow().contains(&ch), "notified before the start of the channel");
        let mode = core.channels[ch].ra_mode;
        let key = |r: &Rte| (ch, n.clone(), if mode == RaMode::Any { r.src.global_id } else { 0 });
        let place = key(new.or(old).unwrap());
        self.note(core, format!("{} heard {n} {:?} {:?}", core.channels[ch].name, new.map(text), old.map(text)));
        {
            let mut told = self.told.borrow_mut();
            let known = told.get(&place).cloned();
            let name = &core.protos[self.id].name;
            assert_eq!(known.is_some(), old.is_some(), "{name} {n}: new {new:?}, old {old:?}, known {known:?}");
            let compares = core.channels[ch].compares && core.channels[ch].export_state == ExportState::Ready;
            if mode != RaMode::Merged || compares && new.is_some() {
                assert_eq!(known, old.map(text), "{name} {n}: other route was exported before");
            }
            match new {
                Some(new) => told.insert(place, text(new)),
                None => told.remove(&place),
            };
        }
        match self.role {
            Role::Quiet => {}
            Role::Pipe => {
                let chans = self.channels(core);
                let other = if ch == chans[0] { chans[1] } else { chans[0] };
                let src = new.or(old).unwrap().src.clone();
                let new = new.map(|r| Rte::new(r.attrs.clone(), &src));
                if self.script.borrow().is_batched {
                    core.rte_update_later(other, n.clone(), new, src);
                } else {
                    core.rte_update(other, n, new, &src);
                }
            }
            Role::Merge => {
                let chans = self.channels(core);
                if ch != chans[0] {
                    return;
                }
                let new = self.merged(ch, n).map(|m| route(m, 250));
                let src = core.rt_get_source(self.id, 0);
                let new = new.map(|a| Rte::new(a, &src));
                self.import(core, *chans.last().unwrap(), n, new, &src);
                self.finish(core);
            }
            Role::Opener => {
                let others = self.channels(core).into_iter().filter(|c| *c != ch);
                others.for_each(|c| core.channel_open(c));
            }
            Role::Restless => {
                while !self.script.borrow().is_quiet && self.script.borrow().budget > 0 && self.roll(3) == 0 {
                    self.script.borrow_mut().budget -= 1;
                    self.act(core, Some(n));
                }
                self.finish(core);
            }
        }
    }
    /// Metric of the route made by [`Role::Merge`].
    fn merged(&self, ch: ChannelId, n: &NetAddr) -> Option<u32> {
        let told = self.told.borrow();
        let of_net = told.range((ch, n.clone(), 0)..=(ch, n.clone(), u32::MAX));
        let list: Vec<u32> = of_net
            .map(|(_, r)| r.split(' ').nth(1).unwrap()[1..].parse().unwrap())
            .collect();
        (!list.is_empty()).then(|| list.iter().sum::<u32>() % 7)
    }
}

impl Proto for Actor {
    crate::proto_common!();
    fn preexport(&mut self, core: &mut Core, _: ChannelId, _: &NetAddr, r: &Rte) -> PreExport {
        if r.sender_proto(core) == self.id || self.only_even && r.attrs.igp_metric % 2 == 1 {
            PreExport::Reject
        } else {
            PreExport::Process
        }
    }
    fn rt_notify(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, new: Option<&Rte>, old: Option<&Rte>) {
        self.notified(core, ch, n, new, old)
    }
    fn channel_start(&mut self, _: &mut Core, ch: ChannelId) {
        assert!(self.started.borrow_mut().insert(ch));
    }
    fn channel_shutdown(&mut self, _: &mut Core, ch: ChannelId) {
        assert!(self.started.borrow_mut().remove(&ch));
    }
}

/// Open a channel with its private tables.
fn open(core: &mut Core, ch: ChannelId) {
    let options = core.channels[ch].cf.merge_limit;
    if options & IMPORT_TABLE != 0 {
        core.channel_setup_in_table(ch);
    }
    if options & EXPORT_TABLE != 0 {
        core.channel_setup_out_table(ch);
    }
    core.channel_open(ch);
}
/// Options of channels, kept in an unused field of their configuration.
const IMPORT_TABLE: u8 = 0x80;
const EXPORT_TABLE: u8 = 0x40;

struct Stage {
    core: Core,
    tables: Vec<TableId>,
    igp: TableId,
    actors: Vec<Actor>,
    igp_source: ChannelId,
    script: Rc<RefCell<Script>>,
    hosts: Rc<Vec<IpAddr>>,
    /// Protocols which are being removed and wait for the end of their channels.
    leaving: Vec<ProtoId>,
}

impl Stage {
    fn new(seed: u64, sorted: bool) -> Stage {
        PIPES.take();
        let mut w = World::new();
        let tables = (0..3)
            .map(|i| w.table(&format!("t{i}"), NetType::Ip4, |o| (o.sorted, o.trie_used) = (sorted, i == 0)))
            .collect();
        let igp = w.table("igp", NetType::Ip4, |_| {});
        let igp_source = w.source(igp, "igp");
        let script = Script { rnd: Random(seed), nets: [1, 2, 4][seed as usize / 2 % 3], budget: 0, is_quiet: false, log: vec![], derived: HashSet::new(), is_batched: false, waiting: HashSet::new() };
        let hosts = Rc::new((1..5).map(|i| IpAddr::from(Ip4(0xac10_0001 | i << 8))).collect());
        Stage {
            core: w.core,
            tables,
            igp,
            actors: vec![],
            igp_source,
            script: Rc::new(RefCell::new(script)),
            hosts,
            leaving: vec![],
        }
    }
    fn actor(&mut self, name: &str, role: Role, chans: &[(usize, RaMode)]) {
        let class = if role == Role::Pipe { &COPIED } else { &ACTOR };
        let (told, started, refreshed) = Default::default();
        let (script, hosts, igp) = (self.script.clone(), self.hosts.clone(), self.igp);
        let only_even = role == Role::Quiet && self.script.borrow_mut().rnd.below(3) == 0;
        let new = |id| Actor { id, role, only_even, told, started, refreshed, script, hosts, igp };
        let mut actor = None;
        let pid = add_proto(&mut self.core, class, name, |id| {
            actor = Some(new(id));
            Box::new(actor.clone().unwrap())
        });
        let actor = actor.unwrap();
        if role == Role::Pipe {
            PIPES.with_borrow_mut(|p| p.insert(pid, actor.clone()));
        }
        self.core.protos[pid].rejects_own = role != Role::Pipe;
        self.core.protos[pid].any_order = self.roll(2) == 0;
        self.core.protos[pid].just_listens = role == Role::Quiet && self.roll(2) == 0;
        self.actors.push(actor);
        for (t, mode) in chans {
            let mut merge_limit = 16;
            let block = |limit| Limit { limit, action: LimitAction::Block, ..Limit::default() };
            let (mut in_limit, mut out_limit) = (Limit::default(), Limit::default());
            match (role, self.roll(8)) {
                (Role::Restless, 0 | 1) => merge_limit |= IMPORT_TABLE,
                (Role::Restless, 2) => in_limit = block(2),
                (Role::Restless | Role::Quiet, 3) => out_limit = block(2),
                (Role::Quiet, 4) => merge_limit |= EXPORT_TABLE,
                _ => {}
            }
            let cf = ChannelConfig {
                name: format!("c{t}"),
                net_type: NetType::Ip4,
                table: Some(self.core.tables[self.tables[*t]].config.clone()),
                in_filter: FilterRef::Accept,
                out_filter: FilterRef::Accept,
                rx_limit: Limit::default(),
                in_limit,
                out_limit,
                ra_mode: *mode,
                preference: 100,
                debug: 0,
                merge_limit,
                in_keep_filtered: false,
                rpki_reload: false,
                rpki_interval: Btime::ZERO,
                bmp_hack: false,
                copy: false,
                damping: None,
                spec: None,
            };
            let ch = self.core.proto_add_channel(pid, &Rc::new(cf));
            self.core.channels[ch].compares = *mode == RaMode::Merged;
            let rt = &mut self.core.channels[ch].rt;
            rt.needs_next_hop = role == Role::Restless && pid.index() % 2 == 0;
            rt.hears_unresolved = role == Role::Quiet && *mode == RaMode::Any && pid.index() % 2 == 0;
            open(&mut self.core, ch);
        }
    }
    fn roll(&self, max: u32) -> u32 {
        self.script.borrow_mut().rnd.below(max)
    }
    fn step(&mut self) {
        self.script.borrow_mut().budget = 12;
        let a = &self.actors[self.roll(self.actors.len() as u32) as usize];
        let is_active = matches!(a.role, Role::Restless | Role::Merge);
        match self.roll(10) {
            // From a hook of the protocol
            0..5 if is_active => {
                // Sometimes more than what is processed at once
                let is_batched = self.script.borrow().is_batched;
                let max = match is_batched {
                    true if self.roll(8) == 0 => 80,
                    true => 12,
                    false => 3,
                };
                let (a, count) = (a.clone(), 1 + self.roll(max));
                self.core.with_inst(a.id, |_, core| {
                    (0..count).for_each(|_| if a.role == Role::Restless { a.act(core, None) });
                    a.finish(core);
                });
            }
            5 | 6 => {
                let n = NetAddr::ip4(Ip4(0xac10_0000 | (1 + self.roll(4)) << 8), 24);
                let id = self.roll(2) as u64;
                let src = self.core.rt_get_source(self.core.channels[self.igp_source].proto, id);
                let new = (self.roll(3) > 0).then(|| Rte::new(route(self.roll(6), self.roll(200)), &src));
                self.core.rte_update(self.igp_source, &n, new, &src);
            }
            7 => self.core.run_deferred(),
            8 => self.core.run_once(Btime(0)),
            _ => {
                let chans = a.channels(&self.core);
                let ch = chans[self.roll(chans.len() as u32) as usize];
                self.core.channel_request_feeding(ch);
            }
        }
        if self.roll(3) > 0 {
            self.core.run_deferred();
        }
    }
    /// Remove a protocol, whatever waits for it, and add another one.
    fn replace_protocol(&mut self, modes: &[RaMode]) {
        let i = self.roll(self.actors.len() as u32) as usize;
        let role = self.actors[i].role;
        if !matches!(role, Role::Quiet | Role::Restless) {
            return;
        }
        let a = self.actors.remove(i);
        a.note(&self.core, "removed".into());
        for ch in a.channels(&self.core) {
            if self.core.channels[ch].state == ChState::Up {
                self.core.channel_close(ch);
            }
        }
        self.leaving.push(a.id);
        self.remove_leaving();
        let (t, mode) = (self.roll(3) as usize, modes[self.roll(modes.len() as u32) as usize]);
        self.actor("new", role, &[(t, mode)]);
    }
    fn remove_leaving(&mut self) {
        let core = &mut self.core;
        self.leaving.retain(|pid| {
            let chans = core.protos[*pid].channels.clone();
            if chans.iter().any(|c| core.channels[*c].state != ChState::Down) {
                return true;
            }
            chans.into_iter().for_each(|c| core.proto_remove_channel(*pid, c));
            core.protos.remove(*pid);
            false
        });
    }
    fn settle(&mut self) {
        self.script.borrow_mut().is_quiet = true;
        for _ in 0..10_000 {
            self.core.run_once(Btime(0));
            self.remove_leaving();
            for ch in self.actors.iter().flat_map(|a| a.channels(&self.core)).collect::<Vec<_>>() {
                if self.core.channels[ch].state == ChState::Down {
                    open(&mut self.core, ch);
                }
            }
            if self.core.is_idle() {
                self.script.borrow_mut().is_quiet = false;
                return;
            }
        }
        panic!("changes do not settle");
    }
    fn check(&self) {
        let core = &self.core;
        for t in self.tables.iter().chain([&self.igp]) {
            super::model::check_table(core, *t, &core.tables[*t].channels);
        }
        for a in &self.actors {
            for ch in a.channels(core) {
                let c = &core.channels[ch];
                assert_eq!((c.state, c.export_state), (ChState::Up, ExportState::Ready));
                assert_eq!(c.rt.waiting, 0);
                let (told, mut want) = (a.told.borrow(), Told::new());
                let name = &core.protos[a.id].name;
                let is_ok =
                    |r: &&Rte| r.sender_proto(core) != a.id && !(a.only_even && r.attrs.igp_metric % 2 == 1);
                for net in core.tables[c.table].fib.iter() {
                    let n = &net.addr;
                    match c.ra_mode {
                        RaMode::Optimal => {
                            want.extend(net.best().filter(is_ok).map(|r| ((ch, n.clone(), 0), text(r))))
                        }
                        RaMode::Accepted => want
                            .extend(net.valid().find(is_ok).map(|r| ((ch, n.clone(), 0), text(r)))),
                        RaMode::Any => want.extend(
                            net.routes
                                .iter()
                                .filter(|r| r.is_valid() || c.rt.hears_unresolved && r.is_unresolved())
                                .filter(is_ok)
                                .map(|r| ((ch, n.clone(), r.src.global_id), text(r))),
                        ),
                        _ => {
                            let Some(best) = net.best().filter(is_ok) else { continue };
                            let mut gws: Vec<IpAddr> = net
                                .valid()
                                .filter(is_ok)
                                .filter(|r| {
                                    r.attrs.igp_metric == best.attrs.igp_metric
                                        && r.attrs.dest == Rtd::Unicast
                                        && best.attrs.dest == Rtd::Unicast
                                })
                                .flat_map(|r| &r.attrs.nh)
                                .map(|nh| nh.gw)
                                .collect();
                            gws.sort();
                            gws.dedup();
                            let mut r = best.clone();
                            r.attrs_mut().nh =
                                gws.into_iter().map(|gw| Nexthop { gw, ..Nexthop::default() }).collect();
                            want.insert((ch, n.clone(), 0), text(&r));
                        }
                    }
                }
                let known: Told =
                    told.iter().filter(|(k, _)| k.0 == ch).map(|(k, v)| (k.clone(), v.clone())).collect();
                if c.out_limit.action == LimitAction::None {
                    assert_eq!(known, want, "{name}.{} in mode {:?}", c.name, c.ra_mode);
                } else {
                    let is_right = known.iter().all(|(k, v)| want.get(k) == Some(v));
                    assert!(is_right && known.len() <= 2, "{name}.{}: {known:?} of {want:?}", c.name);
                }
                assert_eq!(c.stats.exp_routes as usize, known.len());
                if let Some(t) = c.out_table {
                    let routes = core.tables[t].fib.iter().flat_map(|n| n.routes.iter().map(move |r| (n, r)));
                    let id = |r: &Rte| if c.ra_mode == RaMode::Any { r.src.global_id } else { 0 };
                    let stored: Told = routes.map(|(n, r)| ((ch, n.addr.clone(), id(r)), text(r))).collect();
                    assert_eq!(stored, known, "export table of {name}.{}", c.name);
                }
                if let Some(t) = c.in_table {
                    let of = |t: TableId| -> Told {
                        let routes = core.tables[t].fib.iter().flat_map(|n| n.routes.iter().map(move |r| (n, r)));
                        let own = routes.filter(|(_, r)| r.sender == ch);
                        own.map(|(n, r)| ((ch, n.addr.clone(), r.src.global_id), r.lastmod().to_string())).collect()
                    };
                    assert!(of(t).keys().eq(of(c.table).keys()), "import table of {name}.{}", c.name);
                }
                // The own route follows from others.
                if a.role == Role::Merge && ch == a.channels(core)[0] {
                    let to = *a.channels(core).last().unwrap();
                    let src = core.rt_find_source(a.id, 0);
                    for i in 0..a.nets() {
                        let own = core.tables[core.channels[to].table].fib.find(&net(i));
                        let own = own.zip(src.as_ref()).and_then(|(n, s)| n.find_src(s));
                        assert_eq!(own.map(|r| r.attrs.igp_metric), a.merged(ch, &net(i)), "{name} {}", net(i));
                    }
                }
                if a.role == Role::Pipe {
                    self.check_pipe(a, ch);
                }
            }
        }
    }
    /// Routes from one side of a pipe are on the other one, and no others.
    fn check_pipe(&self, a: &Actor, ch: ChannelId) {
        let core = &self.core;
        let other = *a.channels(core).iter().find(|c| **c != ch).unwrap();
        let [from, to] = [ch, other].map(|c| &core.tables[core.channels[c].table].fib);
        for net in from.iter() {
            for r in net.valid().filter(|r| r.sender_proto(core) != a.id) {
                let copy = to.find(&net.addr).and_then(|n| n.find_src(&r.src));
                let is_derived = self.script.borrow().derived.contains(&(net.addr.clone(), r.src.global_id));
                match copy {
                    None => assert!(is_derived, "{} {} is not there", net.addr, text(r)),
                    Some(copy) if copy.sender == other => assert_eq!(text(copy), text(r)),
                    Some(_) => {}
                }
            }
        }
        for net in to.iter() {
            for r in net.routes.iter().filter(|r| r.sender == other) {
                let orig = from.find(&net.addr).and_then(|n| n.find_src(&r.src)).filter(|r| r.is_valid());
                assert!(orig.is_some_and(|o| text(o) == text(r)), "{} {} should not be there", net.addr, text(r));
            }
        }
    }
}

fn play(seed: u64, steps: u32, is_batched: bool) {
    play_with(seed, steps, is_batched, false)
}
/// With `are_replaced`, protocols are removed and added all the time.
fn play_with(seed: u64, steps: u32, is_batched: bool, are_replaced: bool) {
    let mut s = Stage::new(seed, seed % 2 == 1);
    let modes = [RaMode::Optimal, RaMode::Any, RaMode::Merged, RaMode::Accepted];
    let mut modes = &modes[..if seed % 2 == 1 { 4 } else { 3 }];
    if is_batched {
        // Tracing and channels which need all routes prevent that.
        s.script.borrow_mut().is_batched = true;
        s.core.traces_routes = false;
        modes = &modes[..2];
    }
    let links = [&[][..], &[(0, 1)], &[(0, 1), (1, 2)], &[(0, 1), (1, 2), (2, 0)]][s.roll(4) as usize];
    let mut merged = false;
    for (i, _) in (0..3 + s.roll(5)).enumerate() {
        let mode = |s: &Stage| modes[s.roll(modes.len() as u32) as usize];
        let t = s.roll(3) as usize;
        match s.roll(6) {
            0 | 1 => {
                let m = mode(&s);
                s.actor(&format!("quiet{i}"), Role::Quiet, &[(t, m)]);
            }
            // Two of them could go on for ever.
            2 | 3 if !merged => {
                merged = true;
                let to = if s.roll(2) == 0 { t } else { s.roll(3) as usize };
                // Sources of routes going back would be own ones.
                let to = if links.is_empty() { to } else { t };
                let m = [(t, RaMode::Any), (to, RaMode::Optimal)];
                s.actor(&format!("merge{i}"), Role::Merge, if t == to { &m[..1] } else { &m });
            }
            _ => {
                let (m1, m2, t2) = (mode(&s), mode(&s), s.roll(3) as usize);
                let chans = if t2 == t { vec![(t, m1)] } else { vec![(t, m1), (t2, m2)] };
                s.actor(&format!("restless{i}"), Role::Restless, &chans);
            }
        }
        if i < links.len() {
            let (a, b) = links[i];
            s.actor(&format!("pipe{i}"), Role::Pipe, &[(a, RaMode::Any), (b, RaMode::Any)]);
        }
    }
    s.actor("restless", Role::Restless, &[(0, RaMode::Optimal), (1, RaMode::Any)]);
    s.settle();
    s.check();
    for i in 0..steps {
        s.script.borrow_mut().log.clear();
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for _ in 0..1 + s.roll(6) {
                s.step();
                if are_replaced && s.roll(3) == 0 {
                    s.replace_protocol(modes);
                }
            }
            s.settle();
            s.check();
        }));
        if ok.is_err() {
            let names: Vec<_> = s
                .actors
                .iter()
                .map(|a| {
                    let chans = a.channels(&s.core).into_iter().map(|c| {
                        let c = &s.core.channels[c];
                        format!("{} {:?}", c.name, c.ra_mode)
                    });
                    format!("{} {:?} {}", s.core.protos[a.id].name, chans.collect::<Vec<_>>(), a.only_even)
                })
                .collect();
            panic!("seed {seed} step {i}: {names:#?}\n{}", s.script.borrow().log.join("\n"));
        }
    }
}

/// The variable `SEEDS` selects other games than usual: the first one, their count and
/// number of steps. About one of 5000 with all three pipes fails: a new route is refused as a
/// collision with an older copy of itself, which still goes around the cycle, and nobody
/// tries it again. Such a configuration is wrong. A failure without `pipe2` is a defect.
#[test]
fn reactions() {
    let run = || match std::env::var("SEEDS") {
        Ok(s) => {
            let s: Vec<u64> = s.split(',').map(|x| x.parse().unwrap()).collect();
            (s[0]..s[0] + s[1]).for_each(|seed| [false, true].iter().for_each(|b| play(seed, s[2] as u32, *b)));
        }
        Err(_) => {
            (0..40).for_each(|seed| [false, true].iter().for_each(|b| play(seed, 30, *b)));
            // These have found something rare.
            for (seed, steps) in [(138, 10), (420, 6), (1145, 40), (305_062, 40)] {
                play(seed, steps, false);
            }
            // Changes caused by a feed wait for its end, and changes of a table go in order.
            for seed in [1201, 1536, 1842, 311, 1050, 1291, 1_005_474] {
                [false, true].iter().for_each(|b| play(seed, 40, *b));
            }
            play(301_048, 10, true);
            play(604_360, 40, true);
            play(604_360, 40, false);
        }
    };
    let (_, messages) = crate::log::log_capture(run);
    let is_expected = |m: &str| ["Pipe ", "Next hop", "Protocol "].iter().any(|s| m.starts_with(s));
    assert!(messages.iter().all(|m| is_expected(&m.1)), "{messages:?}");
}

/// The same with protocols which are removed when changes wait for them and their
/// routes are in all tables. The variable `REPLACED` is like `SEEDS`.
#[test]
fn replaced_protocols() {
    let games = std::env::var("REPLACED").unwrap_or("0,40,20".into());
    let games: Vec<u64> = games.split(',').map(|x| x.parse().unwrap()).collect();
    let run = || {
        for seed in games[0]..games[0] + games[1] {
            [false, true].iter().for_each(|b| play_with(seed, games[2] as u32, *b, true));
        }
    };
    let (_, messages) = crate::log::log_capture(run);
    let is_expected = |m: &str| ["Pipe ", "Next hop", "Protocol "].iter().any(|s| m.starts_with(s));
    assert!(messages.iter().all(|m| is_expected(&m.1)), "{messages:?}");
}

/// A protocol is not told about routes in a new channel before its hook
/// `channel_start`, even if the channel was opened in the middle of other hooks.
#[test]
fn channel_opened_by_hook() {
    let mut s = Stage::new(0, false);
    s.actor("source", Role::Quiet, &[(0, RaMode::Optimal), (1, RaMode::Optimal)]);
    s.actor("opener", Role::Opener, &[(0, RaMode::Any), (1, RaMode::Any)]);
    s.actor("copy", Role::Merge, &[(0, RaMode::Any), (1, RaMode::Optimal)]);
    let actors = s.actors.clone();
    let [source, opener] = [0, 1].map(|i| (actors[i].id, actors[i].channels(&s.core)));
    let idle = |core: &mut Core| {
        while !core.is_idle() {
            core.run_once(Btime(0));
        }
    };
    let import = |core: &mut Core, pid, ch, i| {
        let src = core.rt_get_source(pid, 0);
        core.rte_update(ch, &net(i), Some(Rte::new(route(1, 1), &src)), &src);
    };
    for is_opener_running in [false, true] {
        idle(&mut s.core);
        s.core.channel_close(opener.1[1]);
        actors[1].told.borrow_mut().retain(|k, _| k.0 != opener.1[1]);
        idle(&mut s.core);
        if is_opener_running {
            // The change waits until the channel is open. Then another protocol
            // changes the other table, too.
            s.core.defer(|_| ());
            s.core.with_inst(opener.0, |_, core| {
                import(core, opener.0, opener.1[0], 2);
                core.channel_open(opener.1[1]);
            });
        } else {
            s.core.with_inst(source.0, |_, core| {
                import(core, source.0, source.1[0], 0);
                import(core, source.0, source.1[1], 1);
            });
        }
        assert_eq!(s.core.channels[opener.1[1]].state, ChState::Up);
        idle(&mut s.core);
        s.check();
    }
}
