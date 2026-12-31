//! Next hops which are looked for in several tables, one after another.

use super::model::Random;
use super::nexthops::{host, hosts, messages, pipe};
use super::*;
use crate::hostcache::{rta_apply_hostentry, HostEntry, Via};
use crate::iface::{Ifa, Iface};
use crate::log::log_capture;

/// Tables with recursive routes, and routes of others which resolve them.
struct Chains {
    w: World,
    tables: Vec<TableId>,
    bgp: Vec<ChannelId>,
    ospf: Vec<ChannelId>,
}

impl Chains {
    fn new(count: usize, sorted: bool) -> Chains {
        let mut w = World::new();
        w.core.traces_routes = false;
        let new = |w: &mut World, i| w.table(&format!("t{i}"), NetType::Ip4, |o| o.sorted = sorted);
        let tables: Vec<_> = (0..count).map(|i| new(&mut w, i)).collect();
        let mut sources = |name: &str| tables.iter().map(|t| w.source(*t, name)).collect();
        let (bgp, ospf) = (sources("bgp"), sources("ospf"));
        Chains { w, tables, bgp, ospf }
    }
    fn via(&self, tables: &[usize]) -> Via {
        Via { tables: tables.iter().map(|i| self.tables[*i]).collect(), indirect: false }
    }
    fn entry(&mut self, i: usize, h: IpAddr, via: &[usize]) -> Rc<HostEntry> {
        let via = self.via(via);
        self.w.core.rt_get_hostentry_via(&via, h, IpAddr::NONE, self.tables[i]).unwrap()
    }
    /// Recursive route in the table with number `i`, whose next hop is looked for in the others.
    fn update(&mut self, i: usize, n: &NetAddr, id: u64, h: IpAddr, via: &[usize]) {
        let he = self.entry(i, h, via);
        let mut a = route(0, 0);
        rta_apply_hostentry(&mut a, &he, &[]);
        let src = self.w.src(self.bgp[i], id);
        self.w.core.rte_update(self.bgp[i], n, Some(Rte::new(a, &src)), &src);
    }
    fn withdraw(&mut self, i: usize, n: &NetAddr, id: u64) {
        self.w.withdraw(self.bgp[i], n, id);
    }
    /// Route of another protocol
    fn resolve(&mut self, i: usize, n: &NetAddr, gw: u32, change: impl FnOnce(&mut Rta)) {
        let mut a = route(10 * (i as u32 + 1), gw);
        change(&mut a);
        let src = self.w.src(self.ospf[i], 0);
        self.w.core.rte_update(self.ospf[i], n, Some(Rte::new(a, &src)), &src);
    }
    fn lose(&mut self, i: usize, n: &NetAddr) {
        self.w.withdraw(self.ospf[i], n, 0);
    }
    /// Background work until there is none. With `is_mixed`, tables take turns after each step.
    fn run(&mut self, is_mixed: bool) {
        for _ in 0..500 {
            for t in &self.tables {
                if is_mixed {
                    self.w.core.rt_event(*t);
                } else {
                    self.w.run_table(*t);
                }
            }
            self.w.core.run_deferred();
            let is_done = |t: &Table| !t.hcu_scheduled && t.nhu.is_idle();
            if self.tables.iter().all(|t| is_done(&self.w.core.tables[*t])) {
                return;
            }
        }
        panic!("next hops change forever");
    }
    fn routes(&self, i: usize, n: &NetAddr) -> Vec<String> {
        self.w.routes(self.tables[i], n)
    }
    /// All routes with their networks, and the number of the table before each
    fn all_routes(&self) -> Vec<(usize, &NetAddr, &Rte)> {
        let mut all = vec![];
        for (i, t) in self.tables.iter().enumerate() {
            let nets = self.w.core.tables[*t].fib.iter();
            all.extend(nets.flat_map(|n| n.routes.iter().map(move |r| (i, &n.addr, r))));
        }
        all
    }
}

fn nowhere(dest: Rtd) -> impl Fn(&mut Rta) {
    move |a| (a.dest, a.nh) = (dest, Default::default())
}

/// The first table with a way is used, whatever the others have.
#[test]
fn order_of_tables() {
    let mut s = Chains::new(3, false);
    let l = s.w.listener(s.tables[0], RaMode::Optimal);
    s.w.core.channel_set_needs_next_hop(s.bgp[0], true);
    s.update(0, &net(1), 0, host(1), &[1, 2]);
    s.run(false);
    assert_eq!(s.routes(0, &net(1)), ["(0 m0 )"]);
    let next = |s: &mut Chains| {
        s.run(false);
        l.log()
    };
    s.resolve(2, &hosts(0, 24), 2, |_| {});
    assert_eq!(next(&mut s), ["10.0.1.0/24 0 m30 192.0.2.2"]);
    // A longer network of a later table is not better, and nothing there matters now.
    s.resolve(1, &hosts(0, 8), 1, |_| {});
    assert_eq!(next(&mut s), ["10.0.1.0/24 0 m20 192.0.2.1"]);
    s.resolve(2, &hosts(1, 32), 3, |_| {});
    assert_eq!(next(&mut s), [""; 0]);
    // A route to nowhere is no way, but another destination is a purpose.
    s.resolve(1, &hosts(0, 24), 1, nowhere(Rtd::Unreachable));
    assert_eq!(next(&mut s), ["10.0.1.0/24 0 m30 192.0.2.3"]);
    // A local guard prevents forwarding even through a fallback table.
    s.resolve(1, &hosts(0, 24), 1, |a| *a = Rta::new_discard(Rts::Static));
    assert_eq!(next(&mut s), ["10.0.1.0/24 -"]);
    s.resolve(1, &hosts(0, 24), 1, nowhere(Rtd::Blackhole));
    assert_eq!(next(&mut s), ["10.0.1.0/24 0 m20 "]);
    s.lose(1, &hosts(0, 24));
    s.lose(1, &hosts(0, 8));
    s.lose(2, &hosts(1, 32));
    assert_eq!(next(&mut s), ["10.0.1.0/24 0 m30 192.0.2.2"]);
    s.lose(2, &hosts(0, 24));
    assert_eq!(next(&mut s), ["10.0.1.0/24 -"]);
}

/// Changes in a table do not cost a walk through the routes while the tables before it have ways.
#[test]
fn changes_which_nobody_asks_for() {
    let mut s = Chains::new(3, false);
    s.resolve(1, &hosts(0, 28), 1, |_| {});
    s.update(0, &net(1), 0, host(1), &[1, 2]);
    s.run(false);
    let is_walked = |s: &mut Chains, i: usize| {
        s.w.core.run_deferred();
        assert!(s.w.core.tables[s.tables[i]].hcu_scheduled);
        s.w.core.rt_event(s.tables[i]);
        let is_walked = !s.w.core.tables[s.tables[0]].nhu.is_idle();
        s.run(false);
        is_walked
    };
    for gw in [2, 3] {
        s.resolve(2, &hosts(0, 28), gw, |_| {});
        assert!(!is_walked(&mut s, 2));
    }
    // They count when there is no way before, and when a route has only this table.
    s.lose(1, &hosts(0, 28));
    assert!(is_walked(&mut s, 1));
    assert_eq!(s.routes(0, &net(1)), ["0 m30 192.0.2.3"]);
    s.resolve(2, &hosts(0, 28), 4, |_| {});
    assert!(is_walked(&mut s, 2));
    assert_eq!(s.routes(0, &net(1)), ["0 m30 192.0.2.4"]);
    s.resolve(1, &hosts(0, 28), 1, |_| {});
    assert!(is_walked(&mut s, 1));
    s.update(0, &net(2), 0, host(1), &[2]);
    s.resolve(2, &hosts(0, 28), 5, |_| {});
    assert!(is_walked(&mut s, 2));
    assert_eq!([1, 2].map(|i| s.routes(0, &net(i))), [["0 m20 192.0.2.1"], ["0 m30 192.0.2.5"]]);
}

/// Interface which has this address
fn iface_with(s: &mut Chains, ip: IpAddr) -> Rc<Iface> {
    let i = s.w.core.if_get_by_name("eth0");
    let own = Ifa {
        iface: Rc::downgrade(&i),
        prefix: hosts(0, 24),
        ip,
        brd: host(255),
        opposite: IpAddr::NONE,
        scope: Scope::Universe,
        flags: Default::default(),
    };
    i.addrs.borrow_mut().push(Rc::new(own));
    i
}
/// Route to a network on the link
fn on_link(i: &Rc<Iface>) -> impl Fn(&mut Rta) + '_ {
    |a| (a.source, a.nh[0].gw, a.nh[0].iface) = (Rts::Device, IpAddr::NONE, Some(i.clone()))
}

/// Our own address is not looked for in the next table, which may have a default route.
#[test]
fn own_address() {
    let mut s = Chains::new(3, false);
    let i = iface_with(&mut s, host(200));
    s.resolve(1, &hosts(0, 24), 0, on_link(&i));
    s.resolve(2, &hosts(0, 1), 2, |_| {});
    let log = messages(|| {
        s.update(0, &net(1), 0, host(200), &[1, 2]);
        s.update(0, &net(2), 0, host(201), &[1, 2]);
    });
    assert_eq!(log, ["Next hop address 198.51.100.200 is a local address of iface eth0"]);
    assert_eq!([1, 2].map(|i| s.routes(0, &net(i))), [["0 m0 "], ["0 m0 ::"]]);

    // The address, or the route to its network, comes and goes while nothing else changes.
    s.withdraw(0, &net(2), 0);
    s.w.core.rt_update_hostcache(s.tables[1]);
    for _ in 0..2 {
        s.lose(1, &hosts(0, 24));
        s.run(false);
        assert_eq!(s.routes(0, &net(1)), ["0 m30 192.0.2.2"]);
        s.resolve(1, &hosts(0, 24), 0, on_link(&i));
        messages(|| s.run(false));
        assert_eq!(s.routes(0, &net(1)), ["0 m0 "]);
    }
}

/// Lists of tables which end in the same way share entries. Those which nobody uses are dropped.
#[test]
fn shared_entries() {
    let mut s = Chains::new(4, false);
    let count = |s: &Chains| {
        [1, 2, 3].map(|i| s.w.core.tables[s.tables[i]].hostcache.as_ref().map_or(0, |h| h.len()))
    };
    let h = host(1);
    let single = s.w.core.rt_get_hostentry(s.tables[2], h, IpAddr::NONE, s.tables[0]);
    let chain = s.entry(0, h, &[1, 2]);
    assert!(Rc::ptr_eq(&single, chain.next.as_ref().unwrap()));
    assert!(Rc::ptr_eq(&single, &s.entry(0, h, &[2])) && Rc::ptr_eq(&chain, &s.entry(0, h, &[1, 2])));
    let others = [&[2, 1][..], &[1, 3], &[1]].map(|via| s.entry(0, h, via));
    assert!(others.iter().all(|he| !Rc::ptr_eq(he, &chain)));
    assert_eq!(count(&s), [3, 2, 1]);
    assert!(s.w.core.rt_get_hostentry_via(&Via::default(), h, IpAddr::NONE, s.tables[0]).is_none());

    // The same tables for routes in another one
    let copy = s.w.core.rt_copy_hostentry(&chain, s.tables[3]);
    assert_eq!((copy.via(), copy.addr, copy.dep), (chain.via(), h, s.tables[3]));
    assert!(!Rc::ptr_eq(&copy, &chain) && Rc::ptr_eq(&copy, &s.entry(3, h, &[1, 2])));
    assert_eq!(count(&s), [4, 3, 1]);

    // The command shows lists which routes have, and not their ends.
    drop((single, others));
    let used: Vec<_> = s.w.core.rt_used_hostentries(h).iter().map(|he| (he.via(), he.dep)).collect();
    assert_eq!(used, [0, 3].map(|i| (s.via(&[1, 2]), s.tables[i])));

    // An entry goes when the one before it in its chain is gone.
    drop((chain, copy));
    for _ in 0..2 {
        s.tables.iter().for_each(|t| s.w.core.rt_update_hostcache(*t));
    }
    assert_eq!(count(&s), [0; 3]);
}

/// A route which covers its own next hop gets to the last of the tables through a pipe. It may not
/// support itself there when the way in the first table is lost.
#[test]
fn loop_across_tables() {
    for is_mixed in [false, true] {
        let mut s = Chains::new(3, false);
        pipe(&mut s.w, s.tables[0], s.tables[2]);
        s.w.core.channel_set_needs_next_hop(s.bgp[0], true);
        // One to its own next hop, and two each of which leads to that of the other
        let nets = [hosts(0, 28), hosts(16, 28), hosts(32, 28)];
        s.resolve(1, &hosts(0, 24), 1, |_| {});
        s.resolve(2, &hosts(0, 8), 2, |_| {});
        for (n, h) in nets.iter().zip([1, 33, 17]) {
            s.update(0, n, 0, host(h), &[1, 2]);
        }
        // It is looked for in the last table only.
        s.update(0, &net(1), 0, host(1), &[2]);
        s.run(is_mixed);
        let all = |s: &Chains| [&nets[0], &nets[1], &nets[2], &net(1)].map(|n| s.routes(0, n).concat());
        assert_eq!(all(&s), ["0 m20 192.0.2.1", "0 m20 192.0.2.1", "0 m20 192.0.2.1", "0 m30 192.0.2.2"]);
        s.lose(1, &hosts(0, 24));
        s.run(is_mixed);
        assert_eq!(all(&s), ["0 m30 192.0.2.2"; 4]);
        s.lose(2, &hosts(0, 8));
        let log = messages(|| s.run(is_mixed));
        assert!(
            log.iter().all(|m| m.contains("resolvable through recursive route for 198.51.100.")),
            "{log:?}"
        );
        assert_eq!(all(&s), ["(0 m0 )"; 4]);
        assert!(nets.iter().all(|n| s.routes(2, n).is_empty()));
        s.resolve(1, &hosts(0, 24), 3, |_| {});
        s.run(is_mixed);
        assert_eq!(all(&s)[..3], ["0 m20 192.0.2.3"; 3]);
        assert_eq!(s.routes(2, &nets[0]), ["0 m20 192.0.2.3"]);
    }
}

/// A copy made by a pipe changes later than the way to its next hop. Meanwhile the metric of the way counts, and
/// the copy does not change at all when that is as before in the end.
#[test]
fn metric_of_an_outdated_copy() {
    let mut s = Chains::new(4, false);
    pipe(&mut s.w, s.tables[0], s.tables[1]);
    let far = hosts(16, 28);
    s.resolve(2, &far, 1, |_| {});
    s.update(0, &hosts(0, 28), 0, host(17), &[2]);
    s.update(3, &net(1), 0, host(1), &[1]);
    s.run(false);
    assert_eq!(s.routes(3, &net(1)), ["0 m30 192.0.2.1"]);
    let event = |s: &mut Chains, i: usize| {
        s.w.core.run_deferred();
        s.w.core.rt_event(s.tables[i]);
    };
    s.resolve(2, &far, 1, |a| a.igp_metric = 50);
    event(&mut s, 2);
    // Something else happens in the table before the copy is updated.
    s.resolve(1, &hosts(1, 32), 2, |_| {});
    s.lose(1, &hosts(1, 32));
    event(&mut s, 1);
    event(&mut s, 3);
    assert_eq!(
        (s.routes(1, &hosts(0, 28)), s.routes(3, &net(1))),
        (vec!["0 m30 192.0.2.1".into()], vec!["0 m50 192.0.2.1".into()])
    );
    // The table of the copy is told about the way itself.
    s.resolve(2, &far, 1, |_| {});
    event(&mut s, 2);
    s.run(false);
    assert_eq!(s.routes(3, &net(1)), ["0 m30 192.0.2.1"]);
}

/// The present metrics decide between copies of several routes to one network, too.
#[test]
fn best_of_outdated_copies() {
    let mut s = Chains::new(4, false);
    pipe(&mut s.w, s.tables[0], s.tables[1]);
    let far = [hosts(16, 28), hosts(32, 28)];
    let set = |s: &mut Chains, metrics: [u32; 2]| {
        for (i, metric) in metrics.into_iter().enumerate() {
            s.resolve(2, &far[i], i as u32 + 1, |a| a.igp_metric = metric);
        }
    };
    set(&mut s, [30, 40]);
    for (id, h) in [(0, 17), (1, 33)] {
        s.update(0, &hosts(0, 28), id, host(h), &[2]);
    }
    s.update(3, &net(1), 0, host(1), &[1]);
    s.run(false);
    assert_eq!(s.routes(3, &net(1)), ["0 m30 192.0.2.1"]);
    set(&mut s, [50, 40]);
    // The table with the copies looks for the way before they are updated.
    for i in [2, 1, 3] {
        s.w.core.run_deferred();
        s.w.core.tables[s.tables[1]].hcu_scheduled = true;
        s.w.core.rt_event(s.tables[i]);
    }
    assert_eq!(s.routes(1, &hosts(0, 28)), ["0 m30 192.0.2.1", "1 m40 192.0.2.2"]);
    assert_eq!(s.routes(3, &net(1)), ["0 m40 192.0.2.2"]);
    s.run(false);
    assert_eq!(s.routes(1, &hosts(0, 28))[0], "1 m40 192.0.2.2");
    assert_eq!(s.routes(3, &net(1)), ["0 m40 192.0.2.2"]);
}

/// Lists of tables against a plain search in each of them.
#[test]
fn random_chains() {
    for seed in 0..200 {
        let mut rnd = Random(seed);
        let mut s = Chains::new(4, seed % 2 == 0);
        let lists = [&[1][..], &[1, 2], &[2, 1], &[3, 1], &[1, 2, 3], &[3, 2, 1]];
        let mut hosts_of = BTreeMap::new();
        let own = rnd.below(64);
        let link = iface_with(&mut s, host(own));
        for round in 0..40 {
            for _ in 0..=rnd.below(4) {
                let (i, pxlen) = (1 + rnd.below(3) as usize, 24 + rnd.below(9) as u8);
                let x = if rnd.below(3) == 0 { own } else { rnd.below(64) };
                let n = hosts(x, pxlen);
                match rnd.below(7) {
                    0..=1 => {
                        let list = lists[rnd.below(6) as usize];
                        let (k, h) = (rnd.below(20), host(x));
                        s.update(0, &net(k), 0, h, list);
                        hosts_of.insert(net(k).to_string(), (h, list));
                    }
                    2 => s.lose(i, &n),
                    3 => s.resolve(i, &n, 0, nowhere(Rtd::Unreachable)),
                    4 => s.resolve(i, &n, 0, on_link(&link)),
                    _ => s.resolve(i, &n, rnd.below(8), |_| {}),
                }
            }
            log_capture(|| s.run(rnd.below(2) == 0));
            for (_, n, r) in s.all_routes().into_iter().filter(|r| r.0 == 0) {
                let (h, list) = hosts_of[&n.to_string()];
                let nothing = || (Rtd::Unreachable, 0, Default::default());
                let mut found = list.iter().filter_map(|i| {
                    let a = &s.w.core.tables[s.tables[*i]].route(&NetAddr::host(h))?.best()?.attrs;
                    let is_on_link = a.source == Rts::Device;
                    let metric = if is_on_link { 0 } else { a.igp_metric };
                    let way = || (a.dest, metric, a.nh.clone());
                    (a.dest != Rtd::Unreachable).then(|| {
                        if is_on_link && h == host(own) {
                            nothing()
                        } else {
                            way()
                        }
                    })
                });
                let expected = found.next().unwrap_or_else(nothing);
                let metric = if r.attrs.is_reachable() { r.attrs.igp_metric } else { 0 };
                assert_eq!(
                    (r.attrs.dest, metric, r.attrs.nh.clone()),
                    expected,
                    "seed {seed}, round {round}"
                );
            }
        }
    }
}

/// Recursive routes in all tables, with all kinds of lists and pipes: nothing changes forever, no change
/// is missed, and every way ends with a route from another protocol. `SEEDS=1000-90000` is for long tests.
#[test]
fn random_loops_across_tables() {
    let seeds = std::env::var("SEEDS").ok().and_then(|s| {
        let (from, to) = s.split_once('-')?;
        Some(from.parse().ok()?..to.parse().ok()?)
    });
    // Outdated metrics decided in the first of the others, so next hops changed forever, or a change was missed.
    // In the last one a way had more entries than were examined.
    let usual = || (0..400).chain([24242, 35638, 43112, 68840, 71114, 155944]).collect();
    for seed in seeds.map_or_else(usual, |s: std::ops::Range<u64>| s.collect::<Vec<_>>()) {
        assert!(std::panic::catch_unwind(|| random_loops(seed)).is_ok(), "seed {seed}");
    }
}
fn random_loops(seed: u64) {
    const PREFIXES: u32 = 6;
    let mut rnd = Random(seed);
    let mut s = Chains::new(4, seed.is_multiple_of(2));
    let tables = s.tables.clone();
    // Pipes lead to later tables, and there is one way at most from one to another.
    let mut ways = [[false; 4]; 4];
    for _ in 0..rnd.below(5) {
        let to = 1 + rnd.below(3) as usize;
        let from = rnd.below(to as u32) as usize;
        let before = |i: usize| i == from || ways[i][from];
        let after = |i: usize| i == to || ways[to][i];
        let new: Vec<_> = (0..16).map(|k| (k / 4, k % 4)).filter(|(i, j)| before(*i) && after(*j)).collect();
        if new.iter().all(|(i, j)| !ways[*i][*j]) {
            new.iter().for_each(|(i, j)| ways[*i][*j] = true);
            pipe(&mut s.w, tables[from], tables[to]);
        }
    }
    let lists: Vec<Vec<usize>> = (0..3)
        .map(|_| {
            let mut list: Vec<usize> = (0..4).collect();
            (0..4).for_each(|i| list.swap(i, rnd.below(4) as usize));
            list.truncate(1 + rnd.below(3) as usize);
            list
        })
        .collect();
    for ch in s.bgp.clone() {
        s.w.core.channel_set_needs_next_hop(ch, seed % 4 > 1);
    }
    // Tables with routes of other protocols
    let sources = 1 + rnd.below(4);
    let is_mixed = seed.is_multiple_of(3);
    let content = |s: &Chains| -> BTreeMap<_, _> {
        let text = |r: &Rte| format!("{} {:?} {}", describe(r), r.attrs.dest, r.is_valid());
        s.all_routes().iter().map(|(i, n, r)| ((*i, n.to_string(), r.src.global_id), text(r))).collect()
    };
    for _ in 0..40 {
        for _ in 0..=rnd.below(3) {
            let i = rnd.below(PREFIXES);
            let n = hosts(i * 16, 24 + rnd.below(5) as u8);
            let (k, id) = (rnd.below(4) as usize, rnd.below(2) as u64);
            let source = 3 - rnd.below(sources) as usize;
            match rnd.below(6) {
                0..=2 => {
                    let h = host(rnd.below(PREFIXES) * 16 + 1);
                    log_capture(|| s.update(k, &n, id, h, &lists[rnd.below(3) as usize]));
                }
                3 => s.withdraw(k, &n, id),
                4 => {
                    let pref = 99 + rnd.below(3) as u16;
                    s.resolve(source, &n, rnd.below(4), |a| a.pref = pref);
                }
                _ => s.lose(source, &n),
            }
        }
        log_capture(|| s.run(is_mixed));
        let before = content(&s);
        tables.iter().for_each(|t| s.w.core.tables[*t].hcu_scheduled = true);
        log_capture(|| s.run(is_mixed));
        assert_eq!(content(&s), before, "some change was missed");
        let all = s.all_routes();
        let ends = all.iter().filter(|r| r.2.attrs.hostentry.is_none());
        let known: Vec<IpAddr> = ends.map(|r| r.2.attrs.nh[0].gw).collect();
        for (_, n, r) in &all {
            assert!(r.attrs.nh.iter().all(|nh| known.contains(&nh.gw)), "{n}: {}", describe(r));
        }
    }
}
