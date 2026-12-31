//! Packets have to go the same way with `gateway indirect` as without it. A daemon with it is compared
//! with one which has usual recursive next hops.

use bird_core::conf::Reconfig;
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_testkit::path::PATHS;
use bird_testkit::{Lab, DUMMY};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;

const CLASSES: &[&ProtoClass] = &[
    &bird_proto_indirect::INDIRECT,
    &bird_proto_l3vpn::L3VPN,
    &bird_proto_pipe::PIPE,
    &bird_proto_static::STATIC,
    &PATHS,
    &SINK,
];

/// Stands for protocol `kernel`: routes are there from the moment when it hears about them. All instances
/// have one kernel, in which no packet may meet a label without a route.
static SINK: ProtoClass = ProtoClass {
    name: "Sink",
    template: "sink",
    start_keywords: &["sink"],
    init: |core, id, cf| {
        cf.channels.iter().for_each(|c| _ = core.proto_add_channel(id, c));
        Box::new(Sink { id })
    },
    ..DUMMY
};
struct Sink {
    id: ProtoId,
}
#[derive(Default)]
struct Installed {
    /// Routes for labels, also those which lead nowhere at the moment
    labels: BTreeSet<u32>,
    /// Labels for `lo` in other routes, by table and network
    users: HashMap<(TableId, NetAddr), Vec<u32>>,
    /// Number of users of each label
    uses: HashMap<u32, usize>,
    errors: Vec<String>,
}
impl Installed {
    fn set_label(&mut self, label: u32, is_there: bool) {
        if is_there {
            self.labels.insert(label);
            return;
        }
        self.labels.remove(&label);
        let count = self.uses.get(&label).copied().unwrap_or(0);
        if count > 0 {
            self.errors.push(format!("the route of label {label} ends, which {count} routes need"));
        }
    }
    fn set_user(&mut self, place: (TableId, NetAddr), labels: Vec<u32>) {
        for l in self.users.remove(&place).into_iter().flatten() {
            *self.uses.entry(l).or_default() -= 1;
        }
        for l in &labels {
            *self.uses.entry(*l).or_default() += 1;
            if !self.labels.contains(l) {
                self.errors.push(format!("{} needs label {l}, which has no route", place.1));
            }
        }
        if !labels.is_empty() {
            self.users.insert(place, labels);
        }
    }
}
thread_local! {
    static INSTALLED: RefCell<Installed> = RefCell::default();
}
impl Proto for Sink {
    proto_common!();
    fn rt_notify(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, new: Option<&Rte>, _: Option<&Rte>) {
        INSTALLED.with_borrow_mut(|k| {
            let hops = || new.iter().flat_map(|r| r.attrs.nh.iter());
            let label = |nh: &Nexthop| {
                nh.labels.first().copied().filter(|_| nh.iface.as_ref().is_some_and(|i| *i.name == *"lo"))
            };
            if let NetAddr::Mpls { label } = n {
                k.set_label(*label, new.is_some());
            }
            k.set_user((core.channels[ch].table, n.clone()), hops().filter_map(label).collect());
        });
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let id = self.id;
        core.proto_configure_channels(self, id, new)
    }
}
/// Interfaces, gateways and labels of a next hop, in one text
type Ways = BTreeSet<String>;

fn lab() -> Lab {
    let mut lab = Lab::new(CLASSES);
    lab.iface_flags("lo", 1, IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::LOOPBACK, &["192.0.2.200/32"]);
    for i in 1..=3 {
        lab.iface(&format!("eth{i}"), 1 + i, &[&format!("10.0.{i}.1/24")]);
    }
    lab
}

/// Where packets go in the end: labels of `lo` are looked up in the MPLS table.
fn ways(lab: &Lab, hops: &[Nexthop], depth: usize) -> Ways {
    let mut found = Ways::new();
    for nh in hops {
        let name = nh.iface.as_ref().map_or("?", |i| &*i.name);
        let Some((first, rest)) = nh.labels.split_first().filter(|_| name == "lo") else {
            found.insert(format!("{}%{name} {:?}", nh.gw, &nh.labels[..]));
            continue;
        };
        assert!(depth < 8, "packets go round");
        let net = lab.table("mtab").fib.find(&NetAddr::Mpls { label: *first });
        let route = net.and_then(|n| n.best()).unwrap_or_else(|| panic!("no route for label {first}"));
        assert!(route.attrs.is_reachable(), "label {first} leads nowhere");
        let more = |nh: &Nexthop| {
            let labels = nh.labels.iter().chain(rest).copied().collect();
            Nexthop { labels, ..nh.clone() }
        };
        found.extend(ways(lab, &route.attrs.nh.iter().map(more).collect::<Vec<_>>(), depth + 1));
    }
    found
}
/// All routes of the tables with their real ways, the best one of a network first
fn all_ways(lab: &Lab, tables: &[&str]) -> Vec<String> {
    let mut list = vec![];
    for t in tables {
        let mut nets: Vec<_> = lab.table(t).fib.iter().collect();
        nets.sort_by(|a, b| a.addr.cmp(&b.addr));
        for r in nets.iter().flat_map(|n| n.routes.iter().map(|r| (&n.addr, r))) {
            let (n, a) = (r.0, &r.1.attrs);
            let ways = if a.is_reachable() { ways(lab, &a.nh, 0) } else { Ways::new() };
            let metric = if a.is_reachable() { a.igp_metric } else { 0 };
            list.push(format!("{t} {n} {} {metric} {ways:?} {}", a.dest.name(), r.1.src.proto_name.borrow()));
        }
    }
    list
}
/// Labels for egress routers in routes of the tables
fn used_labels(lab: &Lab, tables: &[&str]) -> usize {
    let nets = tables.iter().flat_map(|t| lab.table(t).fib.iter());
    let hops = nets.flat_map(|n| n.routes.iter()).flat_map(|r| r.attrs.nh.iter());
    hops.filter(|nh| nh.iface.as_ref().is_some_and(|i| *i.name == *"lo")).count()
}

struct Random(u64);
impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }
    fn one_of(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

/// Routers `192.0.2.1` to `.6`. Everything has a random state, which changes by small steps.
const ROUTERS: usize = 6;
const SERVICES: usize = 10;
struct Network {
    /// Labelled unicast may lead back to the same router, otherwise to one with a higher number.
    has_loops: bool,
    /// Routes of the IGP, paths, and labelled unicast
    igp: Vec<Option<String>>,
    paths: Vec<Option<String>>,
    unicast: Vec<Option<String>>,
    services: Vec<Option<String>>,
    has_labels: bool,
    range: usize,
    /// So many networks have each route of a service.
    copies: usize,
    /// Another value makes new versions of all routes which decide about ways.
    version: usize,
}
impl Network {
    fn new(has_loops: bool, copies: usize, rnd: &mut Random) -> Network {
        let mut net = Network {
            has_loops,
            igp: vec![None; ROUTERS],
            paths: vec![None; ROUTERS],
            unicast: vec![None; ROUTERS],
            services: vec![None; SERVICES],
            has_labels: true,
            range: 100,
            copies,
            version: 0,
        };
        (0..20).for_each(|_| net.change(rnd));
        net
    }
    fn change(&mut self, rnd: &mut Random) {
        let (h, to) = (rnd.below(ROUTERS), rnd.below(3) + 1);
        let metric = 10 * (1 + rnd.below(3));
        match rnd.below(13) {
            0..=2 => {
                let len = if rnd.one_of(4) { "0/24" } else { &format!("{}/32", h + 1) };
                let dest = match rnd.below(10) {
                    0 => "unreachable".into(),
                    1 => "blackhole".into(),
                    2 | 3 => format!("via 10.0.{to}.2 via 10.0.{}.3", rnd.below(3) + 1),
                    _ => format!("via 10.0.{to}.2"),
                };
                // Several routers may be reached by the same network, whose best route is always the same one.
                let options = format!("igp_metric = {metric}; preference = {}; version = VERSION;", 200 + h);
                let text = format!("route 192.0.2.{len} {dest} {{ {options} }};");
                self.igp[h] = (!rnd.one_of(4)).then_some(text);
            }
            3..=5 => {
                let text = format!(
                    "path 192.0.2.{}/32 via 10.0.{to}.2 mpls {} metric {metric};",
                    h + 1,
                    100 * to + h
                );
                self.paths[h] = (!rnd.one_of(3)).then_some(text);
            }
            6 | 7 if self.has_loops || h + 1 < ROUTERS => {
                let first = if self.has_loops { 0 } else { h + 1 };
                let over = first + rnd.below(ROUTERS - first);
                let text = format!(
                    "route 192.0.2.{}/32 recursive 192.0.2.{} mpls {} {{ version = VERSION; }};",
                    h + 1,
                    over + 1,
                    500 + over
                );
                self.unicast[h] = (!rnd.one_of(3)).then_some(text);
            }
            6..=10 => {
                let k = rnd.below(SERVICES);
                let label = if rnd.one_of(2) { format!("mpls {}", 700 + k) } else { String::new() };
                let text = format!("route 198.51.{}.0/24 recursive 192.0.2.{} {label};", k / 2, h + 1);
                self.services[k] = (!rnd.one_of(4)).then_some(text);
            }
            11 => self.has_labels = !rnd.one_of(3),
            _ => self.range = [1, 2, 4, 100][rnd.below(4)],
        }
    }
    fn config(&self, is_indirect: bool) -> String {
        let list =
            |routes: &[Option<String>]| routes.iter().flatten().cloned().collect::<Vec<_>>().join("\n");
        let gateway = if is_indirect { "gateway indirect;" } else { "" };
        let services = |of: usize| {
            let routes = self.services.iter().skip(of).step_by(2).flatten();
            let copies = |r: &String| {
                let copy = |i| r.replace("route 198.51.", &format!("route 198.{}.", 51 + i));
                (0..self.copies).map(copy).collect::<Vec<_>>()
            };
            routes.flat_map(copies).collect::<Vec<_>>().join("\n")
        };
        let mut text = format!(
            "define VERSION = {}; attribute int version;
             mpls domain d {{ label range few {{ start 2000; length {}; }}; }}
             mpls table mtab; ipv4 table lsp4; ipv4 table lu4; ipv4 table svc4;
             protocol static core {{ ipv4; {} }}
             protocol paths {{ ipv4 {{ table lsp4; }}; {} }}
             protocol static lu {{ ipv4 {{ table lu4; }}; igp table lsp4; {gateway} {} }}
             protocol pipe {{ table lu4; peer table lsp4; import none; export all; }}
             protocol static s1 {{ ipv4 {{ table svc4; }}; igp table lsp4, master4; {gateway} {} }}
             protocol static s2 {{ ipv4 {{ table svc4; }}; igp table master4; {gateway} {} }}",
            self.version,
            self.range,
            list(&self.igp),
            list(&self.paths),
            list(&self.unicast),
            services(0),
            services(1),
        );
        if is_indirect {
            for (ty, table) in [("ipv4", "master4"), ("ipv4", "svc4"), ("ipv4", "lu4"), ("mpls", "mtab")] {
                let _ = write!(text, "protocol sink {{ {ty} {{ table {table}; export all; }}; }}");
            }
        }
        if is_indirect && self.has_labels {
            let _ = write!(text, "protocol indirect {{ mpls {{ table mtab; label range few; }}; }}");
        }
        text
    }
}

#[test]
fn random_networks() {
    random_changes(false, &[]);
}
#[test]
fn random_loops() {
    // Next hops changed forever in these when a label was taken for the end of a way.
    random_changes(true, &[944, 1199, 1472]);
}
fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| v.parse().unwrap())
}
/// Changes come while the daemon still works on those before. In the end, everything is as usual, and nothing is
/// left when all protocols go away.
#[test]
fn changes_without_rest() {
    const TABLES: [&str; 4] = ["svc4", "lu4", "lsp4", "master4"];
    let (first, count) = (number("SEED", 1), number("COUNT", 60).div_ceil(6));
    for seed in first..first + count {
        let mut rnd = Random(seed);
        let mut net = Network::new(rnd.one_of(2), 100, &mut rnd);
        let mut labs = [lab(), lab()];
        INSTALLED.set(Installed::default());
        for _ in 0..20 {
            (0..1 + rnd.below(3)).for_each(|_| net.change(&mut rnd));
            labs[0].commit(&net.config(true), Reconfig::Hard);
            if rnd.one_of(4) {
                Lab::skip_time(Btime::secs(11));
            }
            let rounds = rnd.below(20);
            labs[0].run(|core| (0..rounds).for_each(|_| core.run_once(Btime::ZERO)));
        }
        labs[0].settle();
        labs[1].configure(&net.config(false));
        let errors = INSTALLED.with_borrow_mut(|k| std::mem::take(&mut k.errors));
        assert!(errors.is_empty(), "seed {seed}\n{errors:#?}");
        // Which one of equal routes is the best depends on what was before.
        let ways = |l: &Lab| BTreeSet::from_iter(all_ways(l, &TABLES));
        let (with, without) = (ways(&labs[0]), ways(&labs[1]));
        let others: Vec<_> = with.symmetric_difference(&without).collect();
        // So do the ways of routers which lead over each other.
        assert!(others.is_empty() || net.has_loops, "seed {seed}: {others:#?}");
        labs[0].log();
        labs[0].commit("protocol static { ipv4; }", Reconfig::Hard);
        let is_empty = |core: &Core| core.tables.iter().filter(|(_, t)| !t.internal).count() == 2;
        labs[0].run_until("the end of tables", is_empty);
        assert_eq!(labs[0].log_level(Level::Err), [""; 0], "seed {seed}");
    }
}
/// `SEED` and `COUNT` of networks for longer tests
fn random_changes(has_loops: bool, more: &[u64]) {
    let (first, count) = (number("SEED", 1), number("COUNT", 60));
    let tables = ["svc4", "lu4", "lsp4", "master4"];
    let (mut labels, mut others) = (0, 0);
    for seed in (first..first + count).chain(more.iter().copied()) {
        let mut rnd = Random(seed);
        let mut net = Network::new(has_loops, 1, &mut rnd);
        let mut labs = [lab(), lab()];
        INSTALLED.set(Installed::default());
        for step in 0..40 {
            (0..1 + rnd.below(3)).for_each(|_| net.change(&mut rnd));
            for (lab, is_indirect) in labs.iter_mut().zip([true, false]) {
                lab.configure(&net.config(is_indirect));
            }
            if rnd.one_of(4) {
                // Labels which nobody needs any more go back.
                Lab::skip_time(Btime::secs(11));
                labs.iter_mut().for_each(|l| l.wait(Btime::millis(1)));
                labs.iter_mut().for_each(Lab::settle);
            }
            let errors = INSTALLED.with_borrow_mut(|k| std::mem::take(&mut k.errors));
            assert!(errors.is_empty(), "seed {seed}, step {step}\n{errors:#?}\n{}", net.config(true));
            let ways = |labs: &[Lab; 2]| [&labs[0], &labs[1]].map(|l| all_ways(l, &tables));
            let found = ways(&labs);
            if has_loops && found[0] != found[1] {
                // Routers which lead over each other may have several states, and the order of changes decides which
                // one they get to. Each of them has to stay as it is when all ways are looked for again.
                net.version += 1;
                for (lab, is_indirect) in labs.iter_mut().zip([true, false]) {
                    lab.configure(&net.config(is_indirect));
                }
                assert_eq!(found, ways(&labs), "seed {seed}, step {step}\n{}", net.config(true));
                others += 1;
            } else {
                assert_eq!(found[0], found[1], "seed {seed}, step {step}\n{}", net.config(true));
            }
            assert_eq!(used_labels(&labs[1], &tables), 0);
            labels += used_labels(&labs[0], &tables);
        }
    }
    assert!(labels as u64 > 40 * count, "labels were used just {labels} times");
    // Two daemons in different states keep them for some steps.
    assert!(others <= 40 + count / 10, "{others} of {} states are others", 40 * count);
}
