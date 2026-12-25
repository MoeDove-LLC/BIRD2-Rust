//! The same changes processed together and one by one: contents of tables, what every
//! channel hears, in which order, and all statistics have to be equal.

use super::model::Random;
use super::*;
use crate::channel::{ChannelConfig, Limit, LimitAction};
use crate::damping::DampingConfig;

type Heard = Rc<RefCell<BTreeMap<ChannelId, Vec<(NetAddr, String)>>>>;

/// Protocol which remembers what it has heard.
#[derive(Clone)]
struct Plain {
    id: ProtoId,
    heard: Heard,
    role: Role,
    /// Which twin it belongs to
    together: bool,
}
#[derive(Clone, Copy, PartialEq, Debug)]
enum Role {
    Source,
    Quiet,
    Pipe,
    /// Every route to one half of networks makes another one in the other half.
    Derive,
}
static PLAIN: ProtoClass = ProtoClass { name: "Plain", rte: FAKE_HOOKS, ..DUMMY };
static COPIED: ProtoClass = ProtoClass {
    name: "Copied",
    id: ProtoClassId::Pipe,
    with_copy: Some(|core, id, f| {
        let copy = PIPES.with_borrow(|p| p.iter().find(|p| p.id == id && p.together != core.traces_routes).cloned());
        if let Some(mut p) = copy {
            f(&mut p, core)
        }
    }),
    ..DUMMY
};
thread_local! {
    static PIPES: RefCell<Vec<Plain>> = RefCell::default();
}
const NETS: u32 = 40;

impl Proto for Plain {
    crate::proto_common!();
    fn preexport(&mut self, core: &mut Core, _: ChannelId, _: &NetAddr, r: &Rte) -> PreExport {
        if r.sender_proto(core) == self.id {
            PreExport::Reject
        } else {
            PreExport::Process
        }
    }
    fn rt_notify(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, new: Option<&Rte>, old: Option<&Rte>) {
        let text = |r: Option<&Rte>| r.map_or("-".into(), describe);
        let what = format!("{} instead of {}", text(new), text(old));
        self.heard.borrow_mut().entry(ch).or_default().push((n.clone(), what));
        let Some(r) = new.or(old) else { return };
        match self.role {
            Role::Source | Role::Quiet => {}
            Role::Pipe => {
                let to = core.protos[self.id].channels.iter().copied().find(|c| *c != ch).unwrap();
                let new = new.map(|r| Rte::new(r.attrs.clone(), &r.src));
                core.rte_update_later(to, n.clone(), new, r.src.clone());
            }
            Role::Derive => {
                let target = (0..NETS / 2).find(|i| net(*i) == *n).map(|i| net(i + NETS / 2));
                if let Some(target) = target {
                    let src = core.rt_get_source(self.id, 0);
                    let new = new.map(|r| Rte::new(route(r.attrs.igp_metric + 1, 200), &src));
                    core.rte_update_later(ch, target, new, src);
                }
            }
        }
    }
}

struct Twin {
    core: Core,
    tables: Vec<TableId>,
    sources: Vec<ChannelId>,
    others: Vec<ChannelId>,
    heard: Heard,
}

/// Options of channels, given by the first random numbers of the game.
fn build(seed: u64, together: bool) -> Twin {
    let mut rnd = Random(seed);
    let mut w = World::new();
    w.core.traces_routes = !together;
    let sorted = seed % 2 == 1;
    let has_derived = rnd.below(3) == 0;
    let tables: Vec<TableId> = (0..3)
        .map(|i| w.table(&format!("t{i}"), NetType::Ip4, |o| (o.sorted, o.trie_used) = (sorted, i == 1)))
        .collect();
    let mut twin = Twin { core: w.core, tables, sources: vec![], others: vec![], heard: Default::default() };
    let modes = [RaMode::Optimal, RaMode::Any, RaMode::Merged, RaMode::Accepted];
    let mode = |rnd: &mut Random| match rnd.below(10) {
        0 => modes[if sorted { 3 } else { 2 }],
        i => modes[i as usize % 2],
    };
    for i in 0..3 + rnd.below(3) {
        let (t, m) = (rnd.below(2) as usize, mode(&mut rnd));
        let ch = twin.add(&mut rnd, Role::Source, &format!("source{i}"), &[(t, m)], !has_derived);
        twin.sources.extend(ch);
    }
    for i in 0..2 + rnd.below(4) {
        let (t, m) = (rnd.below(3) as usize, mode(&mut rnd));
        let ch = twin.add(&mut rnd, Role::Quiet, &format!("quiet{i}"), &[(t, m)], !has_derived);
        twin.others.extend(ch);
        if i < rnd.below(3) {
            let t = i as usize;
            twin.add(&mut rnd, Role::Pipe, &format!("pipe{i}"), &[(t, RaMode::Any), (t + 1, RaMode::Any)], !has_derived);
        }
    }
    if has_derived {
        let t = rnd.below(3) as usize;
        twin.add(&mut rnd, Role::Derive, "derive", &[(t, RaMode::Optimal)], false);
    }
    twin.settle();
    twin
}

fn open(core: &mut Core, ch: ChannelId) {
    let options = core.channels[ch].cf.merge_limit;
    if options & 1 != 0 {
        core.channel_setup_in_table(ch);
    }
    if options & 2 != 0 {
        core.channel_setup_out_table(ch);
    }
    core.channel_open(ch);
}

impl Twin {
    fn add(&mut self, rnd: &mut Random, role: Role, name: &str, chans: &[(usize, RaMode)], has_limits: bool) -> Vec<ChannelId> {
        let mut inst = None;
        let class = if role == Role::Pipe { &COPIED } else { &PLAIN };
        let (heard, together) = (self.heard.clone(), !self.core.traces_routes);
        let pid = add_proto(&mut self.core, class, name, |id| {
            inst = Some(Plain { id, heard, role, together });
            Box::new(inst.clone().unwrap())
        });
        if role == Role::Pipe {
            PIPES.with_borrow_mut(|p| p.push(inst.unwrap()));
        }
        let p = &mut self.core.protos[pid];
        p.any_order = rnd.below(2) == 0;
        p.rejects_own = role != Role::Pipe && rnd.below(3) > 0;
        p.just_listens = matches!(role, Role::Quiet | Role::Source) && rnd.below(2) == 0;
        let mut added = vec![];
        for (t, ra_mode) in chans {
            let limit = |rnd: &mut Random, max: u32| match rnd.below(6) {
                0 if has_limits => Limit { limit: 1 + rnd.below(max), action: LimitAction::Block, ..Limit::default() },
                1 if has_limits => Limit { limit: 1 + rnd.below(max), action: LimitAction::Warn, ..Limit::default() },
                _ => Limit::default(),
            };
            let is_source = role == Role::Source;
            let damping = DampingConfig { suppress: 1400, ..DampingConfig::default() };
            let cf = ChannelConfig {
                name: format!("c{t}"),
                net_type: NetType::Ip4,
                table: Some(self.core.tables[self.tables[*t]].config.clone()),
                in_filter: FilterRef::Accept,
                out_filter: FilterRef::Accept,
                rx_limit: if is_source { limit(rnd, 30) } else { Limit::default() },
                in_limit: if role != Role::Quiet { limit(rnd, 20) } else { Limit::default() },
                out_limit: if role != Role::Pipe { limit(rnd, 20) } else { Limit::default() },
                ra_mode: *ra_mode,
                preference: 100,
                debug: 0,
                merge_limit: (is_source && rnd.below(3) == 0) as u8 | ((role != Role::Pipe && rnd.below(4) == 0) as u8) << 1,
                in_keep_filtered: is_source && rnd.below(3) == 0,
                rpki_reload: false,
                rpki_interval: Btime::ZERO,
                bmp_hack: false,
                copy: false,
                damping: (is_source && rnd.below(4) == 0).then(|| Rc::new(damping)),
                spec: None,
            };
            let ch = self.core.proto_add_channel(pid, &Rc::new(cf));
            open(&mut self.core, ch);
            added.push(ch);
        }
        added
    }
    fn settle(&mut self) {
        for _ in 0..10_000 {
            self.core.run_once(Btime(0));
            if self.core.is_idle() {
                return;
            }
        }
        panic!("changes do not settle");
    }
    /// Changes made by one hook of the source.
    fn updates(&mut self, ch: ChannelId, list: &[(u32, u64, Option<u32>)], is_late: bool) {
        let pid = self.core.channels[ch].proto;
        self.core.with_inst(pid, |_, core| {
            if is_late {
                core.defer(|_| ());
            }
            for (i, id, metric) in list {
                let src = core.rt_get_source(pid, *id);
                let new = metric.map(|m| Rte::new(route(m, 1 + *id as u32), &src));
                core.rte_update_later(ch, net(*i), new, src);
            }
            core.rte_updates_done();
        });
    }
    /// Everything which has to be equal. With derived routes only the order of changes of
    /// one network is given.
    fn state(&self) -> String {
        let mut text = String::new();
        let mut line = |l: String| text += &(l + "\n");
        let mut all = self.tables.clone();
        for (ch, c) in self.core.channels.iter() {
            all.extend(c.in_table.into_iter().chain(c.out_table));
            line(format!("{} {:?} {:?}", self.core.protos[c.proto].name, c.state, c.stats));
            if let Some(list) = self.heard.borrow_mut().get_mut(&ch) {
                if self.core.protos.iter().any(|(_, p)| &*p.name == "derive") {
                    list.sort_by_key(|(n, _)| n.to_string());
                }
                list.drain(..).for_each(|(n, what)| line(format!("  {n}: {what}")));
            }
        }
        for t in all {
            let tab = &self.core.tables[t];
            line(format!("{} {}", tab.name, tab.rt_count));
            for n in tab.fib.iter() {
                let show = |r: &Rte| format!("{} {:?}", describe(r), r.flags);
                line(format!("  {} {:?}", n.addr, n.routes.iter().map(show).collect::<Vec<_>>()));
            }
        }
        text
    }
}

fn play(seed: u64, steps: u32) {
    PIPES.take();
    let mut twins = [true, false].map(|together| build(seed, together));
    let mut rnd = Random(!seed);
    let mut log = vec![];
    for step in 0..steps {
        let i = rnd.below(twins[0].sources.len() as u32) as usize;
        let j = rnd.below(twins[0].others.len() as u32) as usize;
        let state = twins[0].core.channels[twins[0].sources[i]].state;
        let mut list = vec![];
        let action = rnd.below(25);
        if action > 10 {
            let (nets, most) = ([2, 10, NETS / 2][rnd.below(3) as usize], [3, 40, 90][rnd.below(3) as usize]);
            for _ in 0..1 + rnd.below(most) {
                let metric = (rnd.below(3) > 0).then(|| rnd.below(5));
                list.push((rnd.below(nets), rnd.below(2) as u64 + 10 * i as u64, metric));
            }
        }
        let is_settled = rnd.below(4) > 0;
        log.push(format!("{step}: action {action} of {i}/{j} {list:?} {is_settled}"));
        for w in &mut twins {
            let (ch, other) = (w.sources[i], w.others[j]);
            let (t, core) = (w.core.channels[ch].table, &mut w.core);
            match action {
                0 => {
                    let f = &mut core.channels[ch].in_filter;
                    *f = if matches!(f, FilterRef::Accept) { FilterRef::Reject } else { FilterRef::Accept };
                }
                1 if core.channels[ch].damping.is_none() => core.rt_refresh_begin(t, ch),
                2 => core.rt_refresh_end(t, ch),
                3 if core.channels[ch].in_table.is_none() => core.rt_modify_stale(t, ch),
                4 if state == ChState::Up => core.channel_close(ch),
                4 | 5 if state == ChState::Down => open(core, ch),
                6 => core.channel_request_feeding(other),
                7 => core.channel_schedule_reload(ch),
                9 => match core.channels[other].state {
                    ChState::Up => core.channel_close(other),
                    ChState::Down => open(core, other),
                    _ => {}
                },
                10 => core.channels[ch].in_keep_filtered ^= true,
                11.. => w.updates(ch, &list, action > 20),
                _ => {}
            }
            // As after every hook, but events may come later.
            w.core.run_deferred();
            if is_settled {
                w.settle();
            }
        }
        if is_settled {
            let [a, b] = [0, 1].map(|i| twins[i].state());
            if a != b {
                let (x, y) = a.lines().zip(b.lines()).find(|(x, y)| x != y).unwrap_or(("", "more"));
                let last = &log[log.len().saturating_sub(4)..];
                panic!("seed {seed}, step {step}: together\n{x}\none by one\n{y}\n{}\n--\n{a}\n--\n{b}", last.join("\n"));
            }
        }
    }
}

/// The variable `TWINS` selects other games than usual: the first one and their count.
#[test]
fn changes_together_and_one_by_one() {
    let (first, count) = match std::env::var("TWINS") {
        Ok(s) => s.split_once(',').map(|(a, b)| (a.parse().unwrap(), b.parse().unwrap())).unwrap(),
        Err(_) => (0, 60),
    };
    crate::log::log_capture(|| (first..first + count).for_each(|seed| play(seed, 60)));
}
