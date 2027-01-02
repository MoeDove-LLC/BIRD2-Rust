//! Recursive next hops, their resolution and the update of dependent routes.

use super::model::{check_listener, check_table, Random};
use crate::channel::{Limit, LimitAction};
use super::*;
use crate::hostcache::{rta_apply_hostentry, HostEntry};
use crate::iface::{IfFlags, IfaUpdate, Iface, IfaceUpdate};
use crate::log::log_capture;
use bird_lib::{MacAddr, MAX_LABEL_STACK};

/// Table `igp` for resolution of next hops of routes in the table `t`.
struct Setup {
    w: World,
    igp: TableId,
    t: TableId,
    ospf: ChannelId,
    bgp: ChannelId,
}

const HOST: u32 = 1;

/// Address of a next hop to be resolved, 198.51.100.x
pub(super) fn host(i: u32) -> IpAddr {
    Ip4(0xc633_6400 | i).into()
}
pub(super) fn hosts(i: u32, pxlen: u8) -> NetAddr {
    let mask = u32::MAX << (32 - pxlen);
    NetAddr::ip4(Ip4((0xc633_6400 | i) & mask), pxlen)
}
pub(super) fn messages(f: impl FnOnce()) -> Vec<String> {
    log_capture(f).1.into_iter().map(|m| m.1).collect()
}

impl Setup {
    fn new(sorted: bool) -> Setup {
        let mut w = World::new();
        let igp = w.table("igp", NetType::Ip4, |_| {});
        let t = w.table("master4", NetType::Ip4, |o| o.sorted = sorted);
        let (ospf, bgp) = (w.source(igp, "ospf"), w.source(t, "bgp"));
        Setup { w, igp, t, ospf, bgp }
    }
    fn hostentry(&mut self, addr: IpAddr, link: IpAddr) -> Rc<HostEntry> {
        self.w.core.rt_get_hostentry(self.igp, addr, link, self.t)
    }
    fn update_with(&mut self, n: &NetAddr, id: u64, addr: IpAddr, link: IpAddr, labels: &[u32]) {
        let he = self.hostentry(addr, link);
        let mut a = route(0, 0);
        rta_apply_hostentry(&mut a, &he, labels);
        let src = self.w.src(self.bgp, id);
        self.w.core.rte_update(self.bgp, n, Some(Rte::new(a, &src)), &src);
    }
    fn update(&mut self, n: &NetAddr, id: u64, h: u32) {
        self.update_with(n, id, host(h), IpAddr::NONE, &[]);
    }
    /// Route of the table for resolution.
    fn resolve(&mut self, n: &NetAddr, change: impl FnOnce(&mut Rta)) {
        let src = self.w.src(self.ospf, 0);
        let mut a = route(10, 1);
        change(&mut a);
        self.w.core.rte_update(self.ospf, n, Some(Rte::new(a, &src)), &src);
    }
    fn run(&mut self) {
        // A pipe may return routes to the table for resolution.
        for _ in 0..100 {
            self.w.run_table(self.igp);
            self.w.run_table(self.t);
            if !self.w.core.tables[self.igp].hcu_scheduled {
                return;
            }
        }
        panic!("next hops change forever");
    }
    fn attrs(&self, n: &NetAddr) -> Rc<Rta> {
        self.w.core.tables[self.t].fib.find(n).unwrap().routes[0].attrs.clone()
    }
    fn iface(&mut self, flags: IfFlags) -> Rc<Iface> {
        let core = &mut self.w.core;
        let i = core.if_update(IfaceUpdate {
            name: "eth0".into(),
            index: 1,
            flags: flags | IfFlags::ADMIN_UP | IfFlags::LINK_UP,
            mtu: 1500,
            master_index: 0,
            lladdr: MacAddr::default(),
            attrs: None,
        });
        core.ifa_update(
            &i,
            IfaUpdate {
                prefix: hosts(0, 24),
                ip: host(200),
                brd: host(255),
                opposite: IpAddr::NONE,
                scope: Scope::Universe,
                flags: IfFlags::empty(),
            },
        );
        core.if_end_partial_update(&i);
        core.run_deferred();
        i
    }
}

fn device(i: &Rc<Iface>) -> impl Fn(&mut Rta) {
    let nh = Nexthop { iface: Some(i.clone()), ..Nexthop::default() };
    move |a| {
        a.source = Rts::Device;
        a.nh = [nh.clone()].into_iter().collect();
    }
}

#[test]
fn changing_next_hop() {
    let mut s = Setup::new(false);
    let l = s.w.listener(s.t, RaMode::Optimal);
    s.resolve(&hosts(0, 24), |_| {});
    s.update(&net(1), 0, HOST);
    s.run();
    assert_eq!(l.log(), ["10.0.1.0/24 0 m10 192.0.2.1"]);

    s.resolve(&hosts(0, 24), |a| a.nh[0].gw = gateway(2));
    s.run();
    assert_eq!(l.log(), ["10.0.1.0/24 0 m10 192.0.2.2"]);
    // A more specific route appears and leaves.
    s.resolve(&hosts(0, 28), |a| a.igp_metric = 5);
    s.run();
    assert_eq!(l.log(), ["10.0.1.0/24 0 m5 192.0.2.1"]);
    // Neither a shorter prefix nor one without the host matters.
    s.resolve(&hosts(0, 24), |a| a.igp_metric = 7);
    s.resolve(&hosts(16, 28), |a| a.igp_metric = 7);
    assert!(!s.w.core.tables[s.igp].hcu_scheduled);
    s.w.withdraw(s.ospf, &hosts(0, 28), 0);
    s.run();
    assert_eq!(l.log(), ["10.0.1.0/24 0 m7 192.0.2.1"]);

    // The route stays, but it is unreachable.
    s.w.withdraw(s.ospf, &hosts(0, 24), 0);
    s.run();
    assert_eq!(l.log(), ["10.0.1.0/24 0 m0 "]);
    assert_eq!(s.attrs(&net(1)).dest, Rtd::Unreachable);
    s.resolve(&hosts(0, 16), |_| {});
    s.run();
    assert_eq!(l.log(), ["10.0.1.0/24 0 m10 192.0.2.1"]);
    // An unreachable resolving route is the same as none.
    s.resolve(&hosts(0, 16), |a| (a.dest, a.nh) = (Rtd::Unreachable, Default::default()));
    s.run();
    assert_eq!(l.log(), ["10.0.1.0/24 0 m10 "]);
    s.w.withdraw(s.ospf, &hosts(0, 16), 0);
    s.run();
    assert_eq!(l.log(), [""; 0]);
    // The resolving route has other destination than a next hop.
    s.resolve(&hosts(0, 16), |a| (a.dest, a.nh) = (Rtd::Blackhole, Default::default()));
    s.run();
    assert_eq!((l.log().len(), s.attrs(&net(1)).dest), (1, Rtd::Blackhole));
}

/// The resolving route changes, but the resolved one does not.
#[test]
fn unchanged_next_hop() {
    let mut s = Setup::new(false);
    let l = s.w.listener(s.t, RaMode::Any);
    s.resolve(&hosts(0, 24), |_| {});
    s.update(&net(1), 0, HOST);
    s.run();
    l.log();
    s.resolve(&hosts(0, 24), |a| a.pref = 101);
    assert!(s.w.core.tables[s.igp].hcu_scheduled);
    s.w.core.rt_event(s.igp);
    assert!(!s.w.core.tables[s.t].nhu.is_idle(), "dependent table was not updated");
    s.run();
    assert_eq!(l.log(), [""; 0]);
}

/// Entries without routes are forgotten with the next change.
#[test]
fn unused_entries() {
    let mut s = Setup::new(false);
    s.update(&net(1), 0, HOST);
    s.update(&net(2), 0, HOST);
    let entry = Rc::downgrade(&s.hostentry(host(HOST), IpAddr::NONE));
    s.w.withdraw(s.bgp, &net(1), 0);
    s.resolve(&hosts(0, 24), |_| {});
    s.run();
    assert!(entry.upgrade().is_some());
    s.w.withdraw(s.bgp, &net(2), 0);
    s.w.core.run_deferred();
    s.resolve(&hosts(0, 24), |a| a.igp_metric = 1);
    assert!(s.w.core.tables[s.igp].hcu_scheduled);
    s.run();
    assert!(entry.upgrade().is_none(), "unused entry stays in the cache");
    s.resolve(&hosts(0, 24), |a| a.igp_metric = 2);
    assert!(!s.w.core.tables[s.igp].hcu_scheduled);
}

/// They are also forgotten when there are too many of them, without any change of the table
/// which resolves them.
#[test]
fn entries_do_not_accumulate() {
    let mut s = Setup::new(false);
    s.resolve(&hosts(0, 8), |_| {});
    for i in 0..20_000 {
        let host = |i: u32| Ip4(0xc600_0000 | i).into();
        s.update_with(&net(1), 0, host(i), IpAddr::NONE, &[]);
        s.update_with(&net(2 + i % 700), 0, host(i % 700), IpAddr::NONE, &[]);
        s.run();
    }
    assert!(s.attrs(&net(1)).dest == Rtd::Unicast);
    let count = s.w.core.tables[s.igp].hostcache.as_ref().unwrap().len();
    assert!((700..2000).contains(&count), "{count} entries");
}

#[test]
fn recursion_through_recursive_route() {
    let mut s = Setup::new(false);
    s.igp = s.t;
    let ospf = s.w.source(s.t, "direct");
    s.ospf = ospf;
    s.resolve(&hosts(0, 24), |_| {});
    // This one is a recursive route for its own next hop.
    s.update(&hosts(0, 28), 0, HOST);
    // The next hop is resolved once more after the change of the route itself.
    let mut log = messages(|| s.run());
    log.dedup();
    assert_eq!(log, ["Next hop address 198.51.100.1 resolvable through recursive route for 198.51.100.0/28"]);
    assert_eq!(s.attrs(&hosts(0, 28)).dest, Rtd::Unreachable);
    // It does not matter once it is filtered, as it cannot be used.
    s.w.withdraw(s.bgp, &hosts(0, 28), 0);
    s.resolve(&hosts(0, 28), |_| {});
    s.w.core.channels[s.bgp].in_filter = FilterRef::Reject;
    s.w.core.channels[s.bgp].in_keep_filtered = true;
    s.update(&hosts(0, 28), 0, HOST);
    s.w.core.channels[s.bgp].in_filter = FilterRef::Accept;
    s.update(&net(1), 0, HOST);
    assert_eq!(messages(|| s.run()), [""; 0]);
    assert_eq!(s.w.routes(s.t, &net(1)), ["0 m10 192.0.2.1"]);
}

#[test]
fn hosts_on_link() {
    let mut s = Setup::new(false);
    let i = s.iface(IfFlags::MULTIACCESS);
    s.resolve(&hosts(0, 24), device(&i));
    s.update(&net(1), 0, HOST);
    let link = IpAddr::parse("fe80::1").unwrap();
    s.update_with(&net(2), 0, host(HOST), link, &[]);
    assert_eq!(s.w.routes(s.t, &net(1)), ["0 m0 198.51.100.1"]);
    assert_eq!(s.w.routes(s.t, &net(2)), ["0 m0 fe80::1"]);
    assert!(Rc::ptr_eq(s.attrs(&net(1)).nh[0].iface.as_ref().unwrap(), &i));

    // Our own address
    let log = messages(|| s.update(&net(3), 0, 200));
    assert_eq!(log, ["Next hop address 198.51.100.200 is a local address of iface eth0"]);
    assert_eq!(s.attrs(&net(3)).dest, Rtd::Unreachable);
    // It is resolved again once the address is not on the link.
    s.resolve(&hosts(0, 24), |_| {});
    s.run();
    for i in 1..=3 {
        assert_eq!(s.w.routes(s.t, &net(i)), ["0 m10 192.0.2.1"]);
    }

    // Point-to-point links need no gateway.
    let mut s = Setup::new(false);
    let i = s.iface(IfFlags::empty());
    s.resolve(&hosts(0, 24), device(&i));
    s.update(&net(1), 0, HOST);
    assert_eq!(s.attrs(&net(1)).nh[0].gw, IpAddr::NONE);
}

#[test]
fn labels() {
    let mut s = Setup::new(false);
    let own: Vec<u32> = (1..MAX_LABEL_STACK as u32).collect();
    let n = net(1);
    s.resolve(&hosts(0, 24), |a| a.nh[0].labels = [100].into_iter().collect());
    s.update_with(&n, 0, host(HOST), IpAddr::NONE, &own);
    assert_eq!(s.attrs(&n).nh[0].labels[..], [&[100], &own[..]].concat());
    assert_eq!(s.attrs(&n).nh[0].labels_orig, 15);
    // Too many labels
    s.resolve(&hosts(0, 24), |a| a.nh[0].labels = [100, 101].into_iter().collect());
    let log = messages(|| s.run());
    assert_eq!(
        log,
        [
            "Sum of label stack sizes 2 + 15 = 17 exceedes allowed maximum (16)",
            "No valid nexthop remaining, setting route unreachable"
        ]
    );
    assert_eq!(s.attrs(&n).dest, Rtd::Unreachable);
    // Its own labels are not forgotten.
    s.w.withdraw(s.ospf, &hosts(0, 24), 0);
    s.run();
    s.resolve(&hosts(0, 24), |_| {});
    s.run();
    assert_eq!((s.attrs(&n).dest, &s.attrs(&n).nh[0].labels[..]), (Rtd::Unicast, &own[..]));
}

/// Changes of the table for resolution are announced as changes of routes, in
/// the right order and in all modes.
fn random_resolution(sorted: bool, seed: u64) {
    // More than one run can update
    const NETS: u32 = 300;
    let mut rnd = Random(seed);
    let mut s = Setup::new(sorted);
    let mut modes = vec![RaMode::Optimal, RaMode::Any, RaMode::Merged];
    if sorted {
        modes.push(RaMode::Accepted);
    }
    let mut listeners: Vec<Listener> = modes.iter().map(|m| s.w.listener(s.t, *m)).collect();
    listeners.push(s.w.monitor(s.t));
    let needs_next_hop = !seed.is_multiple_of(3);
    s.w.core.channel_set_needs_next_hop(s.bgp, needs_next_hop);
    for i in 0..NETS {
        for id in 0..3 {
            s.update(&net(i), id, rnd.below(8) * 16 + 1);
        }
    }
    for round in 0..30 {
        for _ in 0..rnd.below(6) + 1 {
            let n = if rnd.below(5) == 0 { hosts(0, 25) } else { hosts(rnd.below(8) * 16, 28) };
            let (metric, gw) = (rnd.below(4), rnd.below(4));
            let set = |a: &mut Rta| {
                (a.igp_metric, a.nh[0].gw) = (metric, gateway(gw));
                if metric == 3 {
                    (a.dest, a.nh) = (Rtd::Unreachable, Default::default());
                }
            };
            match rnd.below(8) {
                0 | 1 => s.w.withdraw(s.ospf, &n, 0),
                2 => s.w.core.rt_event(s.igp),
                3 => s.w.core.rt_event(s.t),
                4 => s.update(&net(rnd.below(NETS)), rnd.below(3) as u64, rnd.below(8) * 16 + 1),
                5 => s.w.withdraw(s.bgp, &net(rnd.below(NETS)), rnd.below(3) as u64),
                _ => s.resolve(&n, set),
            }
        }
        s.run();
        for r in s.w.core.tables[s.t].fib.iter().flat_map(|n| &n.routes) {
            assert_eq!(r.is_valid(), !needs_next_hop || r.attrs.dest != Rtd::Unreachable, "round {round}");
            let addr = r.attrs.hostentry.as_ref().unwrap().addr;
            let via = s.w.core.tables[s.igp].route(&NetAddr::host(addr));
            let Some(via) = via else {
                assert_eq!((r.attrs.dest, r.attrs.nh.len()), (Rtd::Unreachable, 0), "round {round}");
                continue;
            };
            let a = &via.best().unwrap().attrs;
            let expected = (a.dest, a.igp_metric, a.nh.first().map(|nh| nh.gw));
            let got = (r.attrs.dest, r.attrs.igp_metric, r.attrs.nh.first().map(|nh| nh.gw));
            assert_eq!(got, expected, "round {round}");
        }
        check_table(&s.w.core, s.t, &[s.bgp]);
        listeners.iter().for_each(|l| check_listener(&s.w.core, s.t, l, false));
    }
}

#[test]
fn resolution_in_common_table() {
    (0..6).for_each(|seed| random_resolution(false, seed));
}
#[test]
fn resolution_in_sorted_table() {
    (0..6).for_each(|seed| random_resolution(true, seed));
}

/// The walk through a large table is divided, and what changes meanwhile is
/// not missed.
#[test]
fn change_during_update() {
    let mut s = Setup::new(false);
    s.resolve(&hosts(0, 24), |_| {});
    (0..1000).for_each(|i| s.update(&net(i), 0, HOST));
    s.run();
    let updated = |s: &Setup| {
        let routes = s.w.core.tables[s.t].fib.iter().map(|n| n.routes[0].attrs.nh[0].gw);
        routes.filter(|gw| *gw == gateway(3)).count()
    };
    s.resolve(&hosts(0, 24), |a| a.nh[0].gw = gateway(2));
    s.w.core.run_deferred();
    s.w.core.rt_event(s.igp);
    s.w.core.rt_event(s.t);
    s.w.core.run_deferred();
    s.resolve(&hosts(0, 24), |a| a.nh[0].gw = gateway(3));
    s.w.core.run_deferred();
    s.w.core.rt_event(s.igp);
    s.w.core.rt_event(s.t);
    s.w.core.run_deferred();
    assert!((1..1000).contains(&updated(&s)), "{} routes updated in one run", updated(&s));
    s.run();
    assert_eq!(updated(&s), 1000);
}

/// Routes in an import table have next hops as they were when received, so they
/// are resolved again before they get to the main table.
#[test]
fn reload_after_change() {
    let mut s = Setup::new(false);
    let it = s.w.core.rt_setup(&table_config("import", NetType::Ip4, |o| o.internal = true));
    s.w.core.channels[s.bgp].in_table = Some(it);
    s.w.core.channels[s.bgp].in_filter = FilterRef::Reject;
    s.resolve(&hosts(0, 24), |_| {});
    s.update(&net(1), 0, HOST);
    s.resolve(&hosts(0, 24), |a| a.nh[0].gw = gateway(2));
    s.run();
    s.w.core.channels[s.bgp].in_filter = FilterRef::Accept;
    assert!(s.w.core.rt_reload_channel(s.bgp));
    assert_eq!(s.w.routes(s.t, &net(1)), ["0 m10 192.0.2.2"]);
}

/// Pass all routes from one table to another one.
pub(super) fn pipe(w: &mut World, from: TableId, to: TableId) {
    let (p, _) = w.proto(&PIPE, "pipe");
    let [a, b] = [from, to].map(|t| add_channel(&mut w.core, p, t, RaMode::Any));
    w.fake(a, |p| p.peers = vec![(a, b)]);
    let l = Listener { ch: a, record: Default::default() };
    w.start_export(&l);
    w.finish_feed(&l);
}

/// RFC 4271 9.1.2.1: a route is not a way to its own next hop, not even when it gets to the
/// table for resolution through pipes.
#[test]
fn loop_through_pipes() {
    for has_middle in [false, true] {
        let mut s = Setup::new(false);
        let mut last = s.t;
        if has_middle {
            last = s.w.table("middle", NetType::Ip4, |_| {});
            pipe(&mut s.w, s.t, last);
        }
        pipe(&mut s.w, last, s.igp);
        let covering = hosts(0, 16);
        s.resolve(&hosts(0, 24), |_| {});
        s.update(&covering, 0, HOST);
        s.update(&net(1), 1, HOST);
        s.run();
        assert_eq!(s.w.routes(s.igp, &covering), ["0 m10 192.0.2.1"]);

        // The route could support itself now.
        s.w.withdraw(s.ospf, &hosts(0, 24), 0);
        let mut log = messages(|| s.run());
        log.dedup();
        assert_eq!(
            log,
            ["Next hop address 198.51.100.1 resolvable through recursive route for 198.51.0.0/16"]
        );
        assert_eq!([&covering, &net(1)].map(|n| s.attrs(n).dest), [Rtd::Unreachable; 2]);

        // A route to a shorter prefix is found behind it, and stays.
        s.resolve(&hosts(0, 8), |a| a.nh[0].gw = gateway(2));
        assert_eq!(messages(|| s.run()), [""; 0]);
        assert_eq!(s.w.routes(s.igp, &covering), ["0 m10 192.0.2.2"]);
        s.resolve(&hosts(0, 8), |a| a.nh[0].gw = gateway(3));
        s.run();
        assert_eq!(s.w.routes(s.t, &net(1)), ["1 m10 192.0.2.3"]);

        // Another route to the same network is a way, even when it is not the best one.
        let other = s.w.src(s.ospf, 1);
        let new = Rte::new(Rta { pref: 50, ..route(0, 4) }, &other);
        s.w.core.rte_update(s.ospf, &covering, Some(new), &other);
        s.run();
        assert_eq!(s.w.routes(s.igp, &covering).len(), 2);
        assert_eq!(s.w.routes(s.t, &net(1)), ["1 m0 192.0.2.4"]);
        s.w.withdraw(s.ospf, &covering, 1);
        s.w.withdraw(s.bgp, &covering, 0);
        s.run();
        assert_eq!(s.w.routes(s.t, &net(1)), ["1 m10 192.0.2.3"]);
    }
}

/// Routes which come through a pipe may resolve each other, but every way ends with a route
/// from another protocol, and nothing changes forever.
#[test]
fn random_loops_through_pipe() {
    const PREFIXES: u32 = 6;
    for seed in 0..1000 {
        let mut rnd = Random(seed);
        let mut s = Setup::new(seed % 2 == 0);
        s.w.core.traces_routes = false;
        pipe(&mut s.w, s.t, s.igp);
        let needs_next_hop = seed % 4 > 1;
        s.w.core.channel_set_needs_next_hop(s.bgp, needs_next_hop);
        for _ in 0..40 {
            for _ in 0..=rnd.below(3) {
                // Hosts and prefixes are in the same groups of 16 addresses.
                let i = rnd.below(PREFIXES);
                let n = hosts(i * 16, 24 + rnd.below(5) as u8);
                match rnd.below(6) {
                    0..=2 => s.update(&n, rnd.below(2) as u64, rnd.below(PREFIXES) * 16 + 1),
                    3 => s.w.withdraw(s.bgp, &n, rnd.below(2) as u64),
                    4 => {
                        let (pref, gw) = (99 + rnd.below(3) as u16, gateway(rnd.below(4)));
                        s.resolve(&n, |a| (a.pref, a.nh[0].gw) = (pref, gw));
                    }
                    _ => s.w.withdraw(s.ospf, &n, 0),
                }
            }
            log_capture(|| s.run());
            let igp = &s.w.core.tables[s.igp];
            let is_known = |gw: IpAddr| {
                let mut routes = igp.fib.iter().flat_map(|n| &n.routes);
                routes.any(|r| r.attrs.hostentry.is_none() && r.attrs.nh[0].gw == gw)
            };
            for r in s.w.core.tables[s.t].fib.iter().flat_map(|n| &n.routes) {
                let he = r.attrs.hostentry.as_ref().unwrap();
                assert_eq!(he.dest.get(), r.attrs.dest, "seed {seed}: the last change was missed");
                assert!(r.attrs.nh.iter().all(|nh| is_known(nh.gw)), "seed {seed}: {}", describe(r));
                if needs_next_hop {
                    let is_way = |n: &Net| NetAddr::host(he.addr).is_in(&n.addr);
                    let has_way = igp.fib.iter().any(is_way);
                    assert_eq!((r.is_valid(), r.attrs.is_reachable()), (has_way, has_way), "seed {seed}");
                }
            }
        }
    }
}

/// The same with two tables of routes and two tables for resolution, connected in several ways.
/// Copies of routes change later than what they depend on, in any order of the tables.
#[test]
fn random_loops_between_tables() {
    // Next hops changed forever in the last ones when copies which were unreachable just for a moment
    // were taken for ways.
    random_ways(false, (0..300).chain([6656, 11337]));
}
/// Recursive routes in the tables which resolve them, with and without copies from another one.
#[test]
fn random_loops_in_common_table() {
    // Next hops changed forever in the last ones when a route which waits for its next hop was not in
    // the way because of a copy which was no way.
    random_ways(true, (0..300).chain([123, 3367, 3746, 4083]));
}
fn random_ways(is_common: bool, seeds: impl Iterator<Item = u64>) {
    const PREFIXES: u32 = 6;
    for seed in seeds {
        let mut rnd = Random(seed);
        let mut w = World::new();
        w.core.traces_routes = false;
        let t = ["t1", "t2"].map(|n| w.table(n, NetType::Ip4, |o| o.sorted = seed % 2 == 0));
        let mut igp = ["igp1", "igp2"].map(|n| w.table(n, NetType::Ip4, |_| {}));
        if is_common {
            igp = [t[0], if seed % 3 == 0 { igp[1] } else { t[1] }];
        }
        // Tables which resolve next hops of routes in `t`, and pipes
        type Setup = ([TableId; 2], Vec<(TableId, TableId)>);
        let (owners, pipes): Setup = match seed / 2 % 5 {
            0 if is_common => ([t[0]; 2], vec![]),
            1 if is_common => ([t[0]; 2], vec![(t[1], t[0])]),
            2 if is_common => (t, vec![(t[1], t[0])]),
            3 if is_common => ([t[1], t[0]], vec![(t[1], t[0])]),
            0 => (igp, vec![(t[0], igp[1]), (t[1], igp[0])]),
            1 => ([igp[0]; 2], vec![(t[0], igp[0]), (t[1], igp[0])]),
            2 => (igp, vec![(t[0], igp[0]), (t[0], igp[1]), (t[1], igp[0]), (t[1], igp[1])]),
            3 => ([igp[0], t[0]], vec![(t[0], igp[0]), (t[1], igp[0])]),
            4 if !is_common => (igp, vec![(t[0], igp[0]), (igp[0], igp[1]), (t[1], igp[0])]),
            _ => ([t[1], t[0]], vec![]),
        };
        pipes.iter().for_each(|(from, to)| pipe(&mut w, *from, *to));
        let (bgp, ospf) = (t.map(|t| w.source(t, "bgp")), igp.map(|t| w.source(t, "ospf")));
        for ch in bgp {
            w.core.channel_set_needs_next_hop(ch, seed % 4 > 1);
        }

        let all = [t[0], t[1], igp[0], igp[1]];
        let run = |w: &mut World| {
            log_capture(|| {
                for _ in 0..500 {
                    for t in all {
                        if seed % 2 == 0 {
                            w.run_table(t);
                        } else {
                            w.core.rt_event(t);
                        }
                    }
                    w.core.run_deferred();
                    let is_done = |t: &Table| !t.hcu_scheduled && t.nhu.is_idle();
                    if all.iter().all(|t| is_done(&w.core.tables[*t])) {
                        return;
                    }
                }
                panic!("seed {seed}: next hops change forever");
            });
        };
        let content = |w: &World| -> BTreeMap<(usize, String, u32), String> {
            let nets = (0..).zip(all).flat_map(|(i, t)| w.core.tables[t].fib.iter().map(move |n| (i, n)));
            let text = |r: &Rte| format!("{} {:?} {}", describe(r), r.attrs.dest, r.is_valid());
            let key = |i: usize, n: &Net, r: &Rte| (i, n.addr.to_string(), r.src.global_id);
            nets.flat_map(|(i, n)| n.routes.iter().map(move |r| (key(i, n, r), text(r)))).collect()
        };
        for _ in 0..40 {
            for _ in 0..=rnd.below(3) {
                let i = rnd.below(PREFIXES);
                let n = hosts(i * 16, 24 + rnd.below(5) as u8);
                let k = rnd.below(2) as usize;
                match rnd.below(6) {
                    0..=2 => {
                        let src = w.src(bgp[k], rnd.below(2) as u64);
                        let addr = host(rnd.below(PREFIXES) * 16 + 1);
                        let he = w.core.rt_get_hostentry(owners[k], addr, IpAddr::NONE, t[k]);
                        let mut a = route(0, 0);
                        rta_apply_hostentry(&mut a, &he, &[]);
                        w.core.rte_update(bgp[k], &n, Some(Rte::new(a, &src)), &src);
                    }
                    3 => w.withdraw(bgp[k], &n, rnd.below(2) as u64),
                    4 => {
                        let mut a = route(10, 1);
                        (a.pref, a.nh[0].gw) = (99 + rnd.below(3) as u16, gateway(rnd.below(4)));
                        let src = w.src(ospf[k], 0);
                        w.core.rte_update(ospf[k], &n, Some(Rte::new(a, &src)), &src);
                    }
                    _ => w.withdraw(ospf[k], &n, 0),
                }
            }
            run(&mut w);
            // Nothing changes when all next hops are resolved once more.
            let before = content(&w);
            all.iter().for_each(|t| w.core.tables[*t].hcu_scheduled = true);
            run(&mut w);
            assert_eq!(content(&w), before, "seed {seed}: some change was missed");
            // Every way ends with a route from another protocol.
            let routes = |t: &TableId| w.core.tables[*t].fib.iter().flat_map(|n| &n.routes);
            let ends = igp.iter().flat_map(routes).filter(|r| r.attrs.hostentry.is_none());
            let known: Vec<IpAddr> = ends.map(|r| r.attrs.nh[0].gw).collect();
            for r in t.iter().flat_map(routes) {
                assert!(r.attrs.nh.iter().all(|nh| known.contains(&nh.gw)), "seed {seed}: {}", describe(r));
            }
        }
    }
}

/// RFC 4271 9.1.2: a route without a resolvable next hop waits until it has one.
#[test]
fn unresolved_routes_are_not_used() {
    let mut s = Setup::new(false);
    let [best, any] = [RaMode::Optimal, RaMode::Any].map(|m| s.w.listener(s.t, m));
    let monitor = s.w.monitor(s.t);
    s.w.core.channel_set_needs_next_hop(s.bgp, true);
    let n = net(1);
    s.update(&n, 0, HOST);
    s.run();
    assert_eq!(s.w.routes(s.t, &n), ["(0 m0 )"]);
    assert_eq!((best.log(), any.log()), (vec![], vec![]));
    assert_eq!(monitor.log(), ["10.0.1.0/24 0 m0 "]);
    let count = |s: &Setup| {
        let c = s.w.stats(s.bgp);
        (c.imp_routes, c.unresolved_routes, c.pref_routes, c.imp_updates_accepted)
    };
    assert_eq!(count(&s), (1, 1, 0, 1));

    // Any other route is better.
    s.resolve(&hosts(16, 28), |a| a.igp_metric = 50);
    s.update(&n, 1, 17);
    s.run();
    assert_eq!(s.w.routes(s.t, &n), ["1 m50 192.0.2.1", "(0 m0 )"]);
    assert_eq!((best.log(), any.log().len()), (vec!["10.0.1.0/24 1 m50 192.0.2.1".into()], 1));
    // It is used as soon as there is a way to the next hop, and only as long as there is one.
    s.resolve(&hosts(0, 28), |a| a.nh[0].gw = gateway(2));
    s.run();
    assert_eq!(s.w.routes(s.t, &n), ["0 m10 192.0.2.2", "1 m50 192.0.2.1"]);
    assert_eq!([best.log(), any.log()], [["10.0.1.0/24 0 m10 192.0.2.2"]; 2]);
    assert_eq!(count(&s), (2, 0, 1, 2));
    s.w.withdraw(s.ospf, &hosts(0, 28), 0);
    s.run();
    assert_eq!(s.w.routes(s.t, &n), ["1 m50 192.0.2.1", "(0 m0 )"]);
    assert_eq!([best.log(), any.log()], [["10.0.1.0/24 1 m50 192.0.2.1"], ["10.0.1.0/24 -"]]);
    s.w.withdraw(s.ospf, &hosts(16, 28), 0);
    s.run();
    assert_eq!([best.log(), any.log()], [["10.0.1.0/24 -"]; 2]);
    assert_eq!((count(&s), s.w.core.tables[s.t].rt_count), ((2, 2, 0, 2), 2));

    // Other destinations are intended. A route to nowhere is not a way to the next hop.
    s.resolve(&hosts(0, 24), |a| (a.dest, a.nh) = (Rtd::Unreachable, Default::default()));
    s.run();
    assert_eq!(s.w.routes(s.t, &n).len(), 2);
    assert!(s.w.routes(s.t, &n).iter().all(|r| r.starts_with('(')) && best.log().is_empty());
    s.resolve(&hosts(0, 24), |a| (a.dest, a.nh) = (Rtd::Blackhole, Default::default()));
    s.run();
    assert_eq!((best.log().len(), s.attrs(&n).dest), (1, Rtd::Blackhole));
    s.w.withdraw(s.ospf, &hosts(0, 24), 0);
    s.run();
    best.log();

    // The option can be changed.
    s.w.core.channel_set_needs_next_hop(s.bgp, false);
    s.run();
    assert_eq!((best.log().len(), count(&s)), (1, (2, 0, 1, 2)));
    s.w.core.channel_set_needs_next_hop(s.bgp, true);
    s.run();
    assert_eq!((best.log(), count(&s)), (vec!["10.0.1.0/24 -".to_string()], (2, 2, 0, 2)));
    s.w.withdraw(s.bgp, &n, 0);
    s.w.withdraw(s.bgp, &n, 1);
    s.run();
    assert_eq!((count(&s), s.w.core.tables[s.t].rt_count), ((0, 0, 0, 2), 0));
    assert!(monitor.record.borrow().known.is_empty());
}

/// Routes without a next hop are counted by limits, as they may be used at any time, and
/// a filtered or suppressed route does not become used by a new next hop.
#[test]
fn unresolved_and_refused() {
    let mut s = Setup::new(false);
    s.w.core.channel_set_needs_next_hop(s.bgp, true);
    s.w.core.channels[s.bgp].in_keep_filtered = true;
    s.w.core.channels[s.bgp].in_limit = Limit { limit: 2, action: LimitAction::Block, ..Limit::default() };
    log_capture(|| (0..4).for_each(|i| s.update(&net(i), 0, HOST)));
    let c = s.w.stats(s.bgp);
    assert_eq!((c.imp_routes, c.unresolved_routes, c.filt_routes), (2, 2, 2));
    s.w.core.channels[s.bgp].in_limit = Limit::default();
    s.w.core.channels[s.bgp].in_filter = FilterRef::Reject;
    s.update(&net(1), 0, HOST);
    let l = s.w.listener(s.t, RaMode::Optimal);
    s.resolve(&hosts(0, 24), |_| {});
    s.run();
    assert_eq!(l.log(), ["10.0.0.0/24 0 m10 192.0.2.1"]);
    let c = s.w.stats(s.bgp);
    assert_eq!((c.imp_routes, c.unresolved_routes, c.filt_routes), (1, 0, 3));
}

/// Routes in the table which resolves them: one to its own next hop does not come and go, as
/// it is in the way even when it is not used.
#[test]
fn unresolved_in_the_same_table() {
    let mut s = Setup::new(false);
    s.igp = s.t;
    let ospf = s.w.source(s.t, "direct");
    s.ospf = ospf;
    s.w.core.channel_set_needs_next_hop(s.bgp, true);
    let l = s.w.listener(s.t, RaMode::Optimal);
    s.resolve(&hosts(0, 8), |_| {});
    s.update(&net(1), 0, HOST);
    s.run();
    assert_eq!(s.w.routes(s.t, &net(1)), ["0 m10 192.0.2.1"]);
    l.log();
    log_capture(|| {
        s.update(&hosts(0, 28), 0, HOST);
        s.run();
    });
    assert_eq!(l.log(), ["198.51.100.0/28 0 m10 192.0.2.1", "198.51.100.0/28 -", "10.0.1.0/24 -"]);
    // The others are used again when it is gone.
    s.w.withdraw(s.bgp, &hosts(0, 28), 0);
    s.run();
    assert_eq!(l.log(), ["10.0.1.0/24 0 m10 192.0.2.1"]);
}

/// A recursive route with the same preference could replace the best one, so nothing is resolved
/// through its network. This ends with the route although the best one does not change.
#[test]
fn recursive_route_beside_the_best_one() {
    let mut s = Setup::new(false);
    s.igp = s.t;
    let ospf = s.w.source(s.t, "direct");
    s.ospf = ospf;
    s.w.core.channel_set_needs_next_hop(s.bgp, true);
    s.resolve(&hosts(0, 28), |_| {});
    s.resolve(&hosts(16, 28), |a| a.igp_metric = 50);
    s.update(&net(1), 0, HOST);
    s.run();
    let is_used = |s: &Setup| s.w.core.tables[s.t].fib.find(&net(1)).unwrap().best().is_some();
    assert!(is_used(&s));
    for _ in 0..2 {
        log_capture(|| {
            s.update(&hosts(0, 28), 1, 17);
            s.run();
        });
        assert!(!is_used(&s));
        s.w.withdraw(s.bgp, &hosts(0, 28), 1);
        s.run();
        assert!(is_used(&s));
    }
}

/// Tables are examined after changes of interfaces only when they have routes which depend on them.
#[test]
fn watched_interfaces() {
    let mut s = Setup::new(false);
    let eth0 = s.iface(IfFlags::MULTIACCESS);
    s.resolve(&hosts(0, 24), device(&eth0));
    s.update(&net(1), 0, HOST);
    let set = |s: &mut Setup, flags: IfFlags| {
        s.iface(flags);
        let is_examined = !s.w.core.tables[s.t].nhu.is_idle();
        s.run();
        is_examined
    };
    s.run();
    let flags = [IfFlags::MULTIACCESS, IfFlags::MULTIACCESS | IfFlags::MULTICAST];
    assert_eq!(flags.map(|f| set(&mut s, f)), [false; 2]);
    // One route which is marked
    let src = s.w.src(s.bgp, 1);
    let mut a = route(0, 0);
    device(&eth0)(&mut a);
    let marked = Rte { flags: RteFlags::WATCHED, ..Rte::new(a, &src) };
    s.w.core.rte_update(s.bgp, &net(2), Some(marked), &src);
    assert_eq!(flags.map(|f| set(&mut s, f)), [true; 2]);
    assert!(s.w.core.tables[s.igp].nhu.is_idle());
    s.w.withdraw(s.bgp, &net(2), 1);
    assert_eq!(flags.map(|f| set(&mut s, f)), [true, false], "nothing is watched any more");
}

/// Routes of one network may belong to several protocols which choose the best one in groups, and
/// a next hop may be common to them. Each protocol knows just its own groups.
#[test]
fn groups_of_several_protocols() {
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
    static CALLS: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];
    fn select<const I: usize>(_: &mut Routes, _: Option<usize>) -> bool {
        CALLS[I].fetch_add(1, Relaxed);
        true
    }
    const fn hooks(select: crate::proto::SelectInGroups) -> RteHooks {
        RteHooks { recalculate: Some(Recalculate { is_needed: |_, _, _| true, select }), ..FAKE_HOOKS }
    }
    static FIRST: ProtoClass = ProtoClass { rte: hooks(select::<0>), ..DUMMY };
    static SECOND: ProtoClass = ProtoClass { id: ProtoClassId::Bgp, rte: hooks(select::<1>), ..DUMMY };
    let mut s = Setup::new(false);
    s.resolve(&hosts(0, 24), |_| {});
    for (class, name) in [(&FIRST, "first"), (&SECOND, "second")] {
        let (p, _) = s.w.proto(class, name);
        s.bgp = add_channel(&mut s.w.core, p, s.t, RaMode::Undef);
        (0..2).for_each(|id| s.update(&net(1), id, HOST));
    }
    s.run();
    CALLS.iter().for_each(|c| c.store(0, Relaxed));
    s.resolve(&hosts(0, 24), |a| a.nh[0].gw = gateway(2));
    s.run();
    assert_eq!(CALLS.each_ref().map(|c| c.load(Relaxed)), [1, 1]);
}
