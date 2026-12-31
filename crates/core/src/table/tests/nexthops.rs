//! Recursive next hops, their resolution and the update of dependent routes.

use super::model::{check_listener, check_table, pipe, Random};
use super::*;
use crate::hostcache::{rta_apply_hostentry, HostEntry};
use crate::iface::{IfFlags, IfaUpdate, Iface, IfaceUpdate};
use crate::log::log_capture;
use bird_lib::MacAddr;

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
fn host(i: u32) -> IpAddr {
    Ip4(0xc633_6400 | i).into()
}
fn hosts(i: u32, pxlen: u8) -> NetAddr {
    let mask = u32::MAX << (32 - pxlen);
    NetAddr::ip4(Ip4((0xc633_6400 | i) & mask), pxlen)
}
fn messages(f: impl FnOnce()) -> Vec<String> {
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
        self.w.run_table(self.igp);
        self.w.run_table(self.t);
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

/// A recursive route with the same preference could replace the best one, so nothing is resolved
/// through its network. This ends with the route, although the best one does not change.
#[test]
fn recursive_route_beside_the_best_one() {
    let mut s = Setup::new(false);
    s.igp = s.t;
    s.ospf = s.w.source(s.t, "direct");
    let n = hosts(0, 28);
    s.resolve(&n, |_| {});
    // A higher metric is worse, so the recursive route is never the best one.
    s.resolve(&hosts(16, 28), |a| a.igp_metric = 50);
    s.update(&net(1), 0, HOST);
    assert_eq!(s.w.routes(s.t, &net(1)), ["0 m10 192.0.2.1"]);
    // The route is withdrawn, refused by a filter, or gets a lower preference.
    let ends: [fn(&mut Setup); 3] = [
        |s| s.w.withdraw(s.bgp, &hosts(0, 28), 1),
        |s| {
            s.w.core.channels[s.bgp].in_filter = FilterRef::Reject;
            s.update(&hosts(0, 28), 1, 17);
            s.w.core.channels[s.bgp].in_filter = FilterRef::Accept;
        },
        |s| {
            let he = s.hostentry(host(17), IpAddr::NONE);
            let mut a = Rta { pref: 99, ..route(0, 0) };
            rta_apply_hostentry(&mut a, &he, &[]);
            let src = s.w.src(s.bgp, 1);
            s.w.core.rte_update(s.bgp, &hosts(0, 28), Some(Rte::new(a, &src)), &src);
        },
    ];
    for (i, end) in ends.iter().enumerate() {
        let log = messages(|| {
            s.update(&n, 1, 17);
            // It is noticed with the next change of the best route.
            s.resolve(&n, |a| a.igp_metric = 1 + i as u32);
            s.run();
        });
        let refused = "Next hop address 198.51.100.1 resolvable through recursive route for 198.51.100.0/28";
        assert!(log.contains(&refused.to_string()), "{log:?}");
        assert_eq!(s.attrs(&net(1)).dest, Rtd::Unreachable);
        end(&mut s);
        s.run();
        assert_eq!(s.w.routes(s.t, &net(1)), [format!("0 m{} 192.0.2.1", 1 + i)], "end {i}");
    }
    // When nothing was refused, other routes than the best one do not matter.
    s.update(&n, 2, 17);
    s.w.withdraw(s.bgp, &n, 2);
    assert!(!s.w.core.tables[s.t].hcu_scheduled);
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
    let own = [1, 2, 3, 4, 5, 6, 7];
    let n = net(1);
    s.resolve(&hosts(0, 24), |a| a.nh[0].labels = [100].into_iter().collect());
    s.update_with(&n, 0, host(HOST), IpAddr::NONE, &own);
    assert_eq!(s.attrs(&n).nh[0].labels[..], [100, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(s.attrs(&n).nh[0].labels_orig, 7);
    // Too many labels
    s.resolve(&hosts(0, 24), |a| a.nh[0].labels = [100, 101].into_iter().collect());
    let log = messages(|| s.run());
    assert_eq!(
        log,
        [
            "Sum of label stack sizes 2 + 7 = 9 exceedes allowed maximum (8)",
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
    let listeners: Vec<Listener> = modes.iter().map(|m| s.w.listener(s.t, *m)).collect();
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
    (0..3).for_each(|seed| random_resolution(false, seed));
}
#[test]
fn resolution_in_sorted_table() {
    (0..3).for_each(|seed| random_resolution(true, seed));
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

/// Table of recursive routes with a pipe to the table which resolves their next hops
fn setup_with_pipe(sorted: bool) -> Setup {
    let mut s = Setup::new(sorted);
    pipe(&mut s.w, "pipe", s.t, s.igp);
    s
}
/// Do all background work of both tables. Tells whether some changes were ignored.
fn settle(s: &mut Setup) -> bool {
    let run = || {
        for _ in 0..400 {
            for t in [s.igp, s.t] {
                s.w.core.rt_event(t);
                s.w.core.run_deferred();
            }
            let is_done = |t: TableId| !s.w.core.tables[t].hcu_scheduled && s.w.core.tables[t].nhu.is_idle();
            if is_done(s.igp) && is_done(s.t) {
                return;
            }
        }
        panic!("next hops change for ever");
    };
    messages(run).iter().any(|m| m.starts_with("Next hops depend on each other through routes for "))
}

/// Copies of two routes become the ways to next hops of each other. They exchanged their own next
/// hops then, again and again.
#[test]
fn routes_which_resolve_each_other() {
    let mut s = setup_with_pipe(false);
    let l = s.w.listener(s.t, RaMode::Any);
    for (i, h) in [(1, 1), (2, 17)] {
        s.resolve(&hosts(h, 28), |a| a.nh[0].gw = gateway(i));
        s.update(&net(i), 0, h);
    }
    s.update(&hosts(0, 29), 0, 17);
    s.update(&hosts(16, 29), 0, 1);
    assert!(settle(&mut s), "no message");
    l.log();
    // Another change is followed. It ends the cycle.
    s.w.withdraw(s.bgp, &hosts(16, 29), 0);
    s.resolve(&hosts(16, 28), |a| a.nh[0].gw = gateway(3));
    assert!(!settle(&mut s));
    let gateways = |s: &Setup, n: &NetAddr| s.attrs(n).nh.iter().map(|nh| nh.gw).collect::<Vec<_>>();
    for n in [net(1), net(2), hosts(0, 29)] {
        assert_eq!(gateways(&s, &n), [gateway(3)], "{n}");
    }
}

/// The same with many routes, so an update of them has several parts. Another change, which comes at any
/// moment near the end, is followed, although changes caused by routes of the cycle are not any more.
#[test]
fn change_beside_routes_which_resolve_each_other() {
    // Groups of 16 hosts, in the order in which routes to a half of each group are visited
    let mut groups: Vec<u32> = (0..240).step_by(16).collect();
    groups.sort_by_key(|g| hosts(*g, 29).order_hash());
    let (a, b, last, next) = (groups[12], groups[13], groups[14], groups[0]);
    let is_before_the_end = |moment: u32| {
        let mut s = setup_with_pipe(false);
        for (i, group) in [(1, a), (2, b)] {
            s.resolve(&hosts(group, 28), |a| a.nh[0].gw = gateway(i));
        }
        (0..400).for_each(|i| s.update(&net(i), 0, [a, b][i as usize % 2] + 1));
        // A route in the last part is the way to the next hop of another one.
        s.resolve(&hosts(next, 28), |_| {});
        s.update(&hosts(last, 29), 0, next + 1);
        s.update(&net(400), 0, last + 1);
        s.update(&hosts(a, 29), 0, b + 1);
        s.update(&hosts(b, 29), 0, a + 1);
        s.w.core.run_deferred();
        let mut late_steps = 0;
        for t in [s.igp, s.t].into_iter().cycle() {
            let nhu = &s.w.core.tables[s.t].nhu;
            late_steps += u32::from(nhu.rounds >= 32);
            if late_steps > moment || nhu.is_idle() && nhu.rounds > 32 {
                break;
            }
            s.w.core.rt_event(t);
            s.w.core.run_deferred();
        }
        s.resolve(&hosts(next, 28), |a| a.nh[0].gw = gateway(5));
        assert!(settle(&mut s));
        for n in [hosts(last, 29), net(400)] {
            assert_eq!(s.attrs(&n).nh[0].gw, gateway(5), "{n} {moment}");
        }
        late_steps > moment
    };
    let moments = (0..).take_while(|m| is_before_the_end(*m)).count();
    assert!(moments > 5, "{moments}");
}

/// The work ends also in random networks with such routes. Otherwise all changes are followed,
/// so nothing is new when all next hops are resolved once more.
#[test]
fn random_routes_which_resolve_each_other() {
    const PREFIXES: u32 = 6;
    let (mut ignored, mut followed) = (0, 0);
    for seed in 0..600 {
        let mut rnd = Random(seed);
        let mut s = setup_with_pipe(seed % 2 == 0);
        s.w.core.traces_routes = false;
        let has_labels = seed % 3 == 0;
        for _ in 0..40 {
            for _ in 0..=rnd.below(3) {
                // Hosts and prefixes are in the same groups of 16 addresses.
                let n = hosts(rnd.below(PREFIXES) * 16, 24 + rnd.below(5) as u8);
                match rnd.below(6) {
                    0..=2 => {
                        let label = [16 + rnd.below(3)];
                        let labels = &label[..usize::from(has_labels)];
                        let addr = host(rnd.below(PREFIXES) * 16 + 1);
                        s.update_with(&n, rnd.below(2) as u64, addr, IpAddr::NONE, labels);
                    }
                    3 => s.w.withdraw(s.bgp, &n, rnd.below(2) as u64),
                    4 => {
                        let (pref, gw) = (99 + rnd.below(3) as u16, gateway(rnd.below(4)));
                        s.resolve(&n, |a| (a.pref, a.nh[0].gw) = (pref, gw));
                    }
                    _ => s.w.withdraw(s.ospf, &n, 0),
                }
            }
            if settle(&mut s) {
                ignored += 1;
                break;
            }
            let content = |s: &Setup| -> Vec<String> {
                let nets = s.w.core.tables[s.t].fib.iter();
                nets.flat_map(|n| n.routes.iter().map(|r| format!("{} {}", n.addr, describe(r)))).collect()
            };
            let before = content(&s);
            s.w.core.tables[s.igp].hcu_scheduled = true;
            assert!(!settle(&mut s));
            assert_eq!(content(&s), before, "seed {seed}: some change was missed");
            followed += 1;
        }
    }
    assert!(ignored > 3 && followed > 20_000, "{ignored} {followed}");
}
