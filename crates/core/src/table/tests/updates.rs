//! Import, announcements in all modes, limits, refresh cycles, private tables,
//! damping and the life cycle of tables.

use super::model::{pipe, Random};
use super::*;
use crate::channel::{ChannelLimit, Limit, LimitAction};
use crate::krt::{Accepted, InstalledRoute};
use crate::log::{log_capture, Level};
use bird_sys::netlink::{Route, RouteOp};

/// Traces of routes logged by the function.
fn traces(w: &mut World, ch: ChannelId, f: impl FnOnce(&mut World)) -> Vec<String> {
    w.core.channels[ch].debug = D_ROUTES | D_FILTERS;
    let ((), log) = log_capture(|| f(w));
    w.core.channels[ch].debug = 0;
    log.into_iter().filter(|m| m.0 == Level::Trace).map(|m| m.1).collect()
}
fn messages(f: impl FnOnce()) -> Vec<String> {
    log_capture(f).1.into_iter().map(|m| m.1).collect()
}

#[test]
fn import_traces_and_statistics() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, b) = (w.source(t, "a"), w.source(t, "b"));
    let n = net(1);
    let log = traces(&mut w, a, |w| {
        w.update(a, &n, 0, 5);
        w.update(a, &n, 0, 5);
        w.update(b, &n, 0, 3);
        w.update(a, &n, 0, 6);
        w.update(a, &n, 0, 1);
        w.withdraw(a, &n, 0);
        w.withdraw(a, &n, 0);
        w.withdraw(b, &n, 0);
        w.update(a, &n, 0, 2);
        w.withdraw(a, &n, 0);
    });
    let id = w.src(a, 0).global_id;
    let line = |msg: &str| format!("a.ipv4 > {msg} 10.0.1.0/24 0L {id}G unicast");
    assert_eq!(
        log,
        [
            "added [best]",
            "ignored",
            "added",
            "added [best]",
            "removed [replaced]",
            "added [best]",
            "removed [sole]"
        ]
        .map(line)
    );
    let s = w.stats(a);
    assert_eq!((s.imp_updates_received, s.imp_updates_accepted, s.imp_updates_ignored), (5, 4, 1));
    assert_eq!((s.imp_withdraws_received, s.imp_withdraws_accepted, s.imp_withdraws_ignored), (3, 2, 1));
    assert_eq!((s.imp_routes, s.pref_routes), (0, 0));

    // Not the best route
    w.update(b, &n, 0, 1);
    let log = traces(&mut w, a, |w| {
        w.update(a, &n, 0, 5);
        w.withdraw(a, &n, 0);
    });
    assert_eq!(log, ["added", "removed"].map(line));
}

#[test]
fn filtered_routes() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Optimal));
    let n = net(1);
    w.update(a, &n, 0, 5);
    w.core.channels[a].in_filter = FilterRef::Reject;
    // A rejected update removes the old route, but it is not a withdraw.
    w.update(a, &n, 0, 6);
    w.core.run_deferred();
    assert_eq!(l.log(), ["10.0.1.0/24 0 m5 192.0.2.0", "10.0.1.0/24 -"]);
    assert_eq!(w.routes(t, &n), [""; 0]);
    let s = w.stats(a);
    assert_eq!((s.imp_updates_filtered, s.imp_withdraws_accepted, s.imp_withdraws_ignored), (1, 0, 0));

    // Kept filtered routes are visible, but never exported or preferred.
    w.core.channels[a].in_keep_filtered = true;
    w.update(a, &n, 0, 6);
    w.update(a, &n, 1, 1);
    // The newest one goes first as long as there is nothing else, as in C.
    assert_eq!(w.routes(t, &n), ["(1 m1 192.0.2.1)", "(0 m6 192.0.2.0)"]);
    w.core.channels[a].in_filter = FilterRef::Accept;
    w.update(a, &n, 2, 9);
    w.core.run_deferred();
    assert_eq!(w.routes(t, &n), ["2 m9 192.0.2.2", "(1 m1 192.0.2.1)", "(0 m6 192.0.2.0)"]);
    assert_eq!(l.log(), ["10.0.1.0/24 2 m9 192.0.2.2"]);
    let s = w.stats(a);
    assert_eq!((s.imp_routes, s.filt_routes, s.pref_routes), (1, 2, 1));
    // The same route accepted now is a change.
    w.update(a, &n, 1, 1);
    w.core.run_deferred();
    assert_eq!(l.log(), ["10.0.1.0/24 1 m1 192.0.2.1"]);
}

#[test]
fn invalid_routes() {
    let mut w = World::new();
    let t = w.ip4_table();
    let a = w.source(t, "a");
    let mut send = |n: NetAddr, change: fn(&mut Rta)| {
        // Every message counts against the limit of their frequency.
        w.core.evloop.now += Btime::secs(10);
        let src = w.src(a, 0);
        let mut attrs = route(1, 1);
        change(&mut attrs);
        messages(|| w.core.rte_update(a, &n, Some(Rte::new(attrs, &src)), &src))
    };
    let ip4 = |a: [u8; 4], len| NetAddr::ip4(Ip4::from_bytes(a), len);
    assert_eq!(send(ip4([10, 0, 0, 1], 8), |_| {}), ["Ignoring bogus prefix 10.0.0.1/8 received via a"]);
    assert_eq!(send(ip4([127, 0, 0, 0], 8), |_| {}), ["Ignoring bogus route 127.0.0.0/8 received via a"]);
    assert_eq!(send(ip4([224, 0, 0, 0], 8), |_| {}), ["Ignoring bogus route 224.0.0.0/8 received via a"]);
    assert_eq!(
        send(net(1), |a| a.dest = Rtd::None),
        ["Ignoring route 10.0.1.0/24 with invalid dest 0 received via a"]
    );
    let unsorted = |a: &mut Rta| a.nh.push(Nexthop { gw: gateway(0), ..Nexthop::default() });
    assert_eq!(send(net(1), unsorted), ["Ignoring unsorted multipath route 10.0.1.0/24 received via a"]);
    assert_eq!(send(net(1), |_| {}), [""; 0]);
    assert_eq!((w.stats(a).imp_updates_invalid, w.stats(a).imp_routes), (5, 1));
    // An invalid update withdraws the previous route.
    let src = w.src(a, 0);
    let mut bad = route(1, 1);
    bad.dest = Rtd::None;
    messages(|| w.core.rte_update(a, &net(1), Some(Rte::new(bad, &src)), &src));
    assert!(w.core.tables[t].fib.is_empty());
}

#[test]
fn announcements_by_mode() {
    let mut w = World::new();
    let t = w.table("t", NetType::Ip4, |o| o.sorted = true);
    let a = w.source(t, "a");
    let l = [RaMode::Optimal, RaMode::Any, RaMode::Accepted, RaMode::Merged].map(|m| w.listener(t, m));
    l.iter().for_each(|l| w.fake(l.ch, |p| p.only_even = true));
    let mut step = |f: &dyn Fn(&mut World)| {
        f(&mut w);
        w.core.run_deferred();
        [0, 1, 2, 3]
            .map(|i| l[i].log().iter().map(|s| s.replace("10.0.1.0/24 ", "")).collect::<Vec<_>>().join(", "))
    };
    let n = &net(1);
    let (one, two) = ("1 m4 192.0.2.1", "2 m4 192.0.2.2");
    let both = "1 m4 192.0.2.1+192.0.2.2";
    assert_eq!(step(&|w| w.update(a, n, 1, 4)), [one, one, one, one]);
    // An equal route is just merged.
    assert_eq!(step(&|w| w.update(a, n, 2, 4)), ["", two, "", both]);
    // A better, but refused one hides others for modes which regard the best one.
    assert_eq!(step(&|w| w.update(a, n, 3, 3)), ["-", "", "", "-"]);
    // The accepted route is changed, although it is not the best one.
    assert_eq!(step(&|w| w.update(a, n, 1, 6)), ["", "1 m6 192.0.2.1", two, ""]);
    // The refused one leaves.
    assert_eq!(step(&|w| w.withdraw(a, n, 3)), [two, "", "", two]);
    assert_eq!(step(&|w| w.update(a, n, 3, 5)), ["", "", "", ""]);
    assert_eq!(step(&|w| w.withdraw(a, n, 2)), ["-", "-", "1 m6 192.0.2.1", "-"]);
    assert_eq!(step(&|w| w.withdraw(a, n, 1)), ["", "-", "-", ""]);
}

#[test]
fn accepted_after_incumbent_is_displaced() {
    static RETAIN: ProtoClass = ProtoClass {
        rte: RteHooks {
            retain_best: Some(|old, new| old.attrs.igp_metric == 4 && new.attrs.igp_metric == 2),
            ..FAKE_HOOKS
        },
        ..FAKE
    };
    let mut w = World::new();
    let t = w.table("t", NetType::Ip4, |o| o.sorted = true);
    let (p, _) = w.proto(&RETAIN, "source");
    let ch = add_channel(&mut w.core, p, t, RaMode::Undef);
    let l = w.listener(t, RaMode::Accepted);
    w.fake(l.ch, |p| p.only_even = true);
    for metric in [4, 2, 1] {
        w.update(ch, &net(1), metric.into(), metric);
        w.core.run_deferred();
    }
    // The final winner is rejected. The two unchanged paths switched order.
    assert_eq!(l.log(), ["10.0.1.0/24 4 m4 192.0.2.4", "10.0.1.0/24 2 m2 192.0.2.2"]);
}

#[test]
fn merge_limit_keeps_next_hops_of_the_best_route() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Merged));
    w.core.channels[l.ch].merge_limit = 2;
    // The best route has the last next hop in the canonical order.
    for id in [9, 3, 1] {
        w.update(a, &net(1), id, 4);
    }
    w.core.run_deferred();
    assert_eq!(l.log().last().unwrap(), "10.0.1.0/24 9 m4 192.0.2.1+192.0.2.9");
    // The same next hop of another route takes no place.
    let src = w.src(a, 1);
    w.core.rte_update(a, &net(1), Some(Rte::new(route(4, 9), &src)), &src);
    w.withdraw(a, &net(1), 3);
    w.update(a, &net(1), 10, 4);
    w.core.run_deferred();
    assert_eq!(l.log().last().unwrap(), "10.0.1.0/24 9 m4 192.0.2.9+192.0.2.10");
}

/// Not all next hops of many paths are collected, but the result is the same.
#[test]
fn merge_limit_with_many_paths() {
    for (limit, best) in [(4, 77), (4, 2), (1, 77), (255, 77)] {
        let mut w = World::new();
        let t = w.ip4_table();
        let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Merged));
        w.core.channels[l.ch].merge_limit = limit;
        w.update(a, &net(1), best, 4);
        // Each next hop is used by two paths.
        for id in (1..200).map(|i| 1 + i * 83 % 199).filter(|id| *id != best) {
            w.update(a, &net(1), id, 4);
            let src = w.src(a, 1000 + id);
            w.core.rte_update(a, &net(1), Some(Rte::new(route(4, id as u32), &src)), &src);
        }
        w.core.run_deferred();
        let others = (1..200).filter(|id| *id != best).take(limit as usize - 1);
        let mut expected: Vec<_> = others.chain([best]).collect();
        expected.sort();
        let expected: Vec<_> = expected.iter().map(|id| format!("192.0.2.{id}")).collect();
        assert_eq!(l.log().last().unwrap(), &format!("10.0.1.0/24 {best} m4 {}", expected.join("+")));
    }
}

#[test]
fn export_traces_and_filter() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Optimal));
    let id = w.src(a, 0).global_id;
    w.fake(l.ch, |p| p.only_even = true);
    let log = traces(&mut w, l.ch, |w| {
        for metric in [2, 4, 3] {
            w.update(a, &net(1), 0, metric);
        }
        w.core.run_deferred();
        w.core.channels[l.ch].out_filter = FilterRef::Reject;
        w.update(a, &net(1), 0, 8);
        w.core.run_deferred();
    });
    assert_eq!(
        log,
        ["added", "replaced", "rejected by protocol", "removed", "filtered out"]
            .map(|m| format!("listenerOptimal.ipv4 < {m} 10.0.1.0/24 0L {id}G unicast"))
    );
    let s = w.stats(l.ch);
    assert_eq!((s.exp_updates_received, s.exp_updates_accepted), (4, 2));
    assert_eq!((s.exp_updates_rejected, s.exp_updates_filtered, s.exp_withdraws_accepted), (1, 1, 1));
    // A filter which was not resolved must not let anything through.
    w.core.channels[l.ch].out_filter = FilterRef::Undef;
    w.update(a, &net(1), 0, 10);
    w.core.run_deferred();
    assert!(l.record.borrow().known.is_empty());
}

fn limit(limit: u32, action: LimitAction) -> ChannelLimit {
    Limit { limit, action }.into()
}

#[test]
fn import_limit() {
    let mut w = World::new();
    let t = w.ip4_table();
    let a = w.source(t, "a");
    w.core.channels[a].in_limit = limit(2, LimitAction::Block);
    let log = messages(|| (0..4).for_each(|i| w.update(a, &net(i), 0, 1)));
    assert_eq!(log, ["Protocol a hits route import limit (2), action: block"]);
    assert_eq!((w.stats(a).imp_routes, w.stats(a).imp_updates_ignored), (2, 2));
    // Known routes may still change.
    w.update(a, &net(0), 0, 7);
    assert_eq!(w.routes(t, &net(0)), ["0 m7 192.0.2.0"]);
    // Excessive routes may be kept as filtered ones.
    w.core.channels[a].in_keep_filtered = true;
    w.update(a, &net(9), 0, 7);
    assert_eq!(w.routes(t, &net(9)), ["(0 m7 192.0.2.0)"]);
    // The receive limit counts also these.
    w.core.channels[a].rx_limit = limit(3, LimitAction::Block);
    messages(|| w.update(a, &net(10), 0, 7));
    assert_eq!(w.routes(t, &net(10)), [""; 0]);
}

#[test]
fn export_limit() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Optimal));
    w.core.channels[l.ch].out_limit = limit(2, LimitAction::Block);
    let log = messages(|| {
        (0..4).for_each(|i| w.update(a, &net(i), 0, 1));
        w.core.run_deferred();
    });
    assert_eq!(log, ["Protocol listenerOptimal hits route export limit (2), action: block"]);
    assert_eq!((w.stats(l.ch).exp_routes, w.stats(l.ch).exp_updates_rejected), (2, 2));
    // Withdraws of routes which were not exported are not announced.
    l.log();
    (1..4).for_each(|i| w.withdraw(a, &net(i), 0));
    w.core.run_deferred();
    assert_eq!(l.log(), ["10.0.1.0/24 -"]);
}

/// On refeed an old occupant is filtered out and an eligible path takes its
/// place. Both walk orders must produce a single withdrawal and addition.
#[test]
fn swap_limited_exports() {
    for (old, new) in [(0, 1), (1, 0)] {
        let mut w = World::new();
        let t = w.ip4_table();
        let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Optimal));
        w.core.channels[l.ch].out_limit = limit(1, LimitAction::Block);
        w.update(a, &net(old), 0, 1);
        w.update(a, &net(new), 0, 2);
        w.core.run_deferred();
        assert_eq!(l.log(), [format!("{} 0 m1 192.0.2.0", net(old))]);
        w.fake(l.ch, |p| p.only_even = true);
        w.core.channel_request_feeding(l.ch);
        w.finish_feed(&l);
        assert_eq!(l.log(), [format!("{} -", net(old)), format!("{} 0 m2 192.0.2.0", net(new))]);
    }
}

#[test]
fn refresh_cycle() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, b, l) = (w.source(t, "a"), w.source(t, "b"), w.listener(t, RaMode::Optimal));
    (0..3).for_each(|i| w.update(a, &net(i), 0, 1));
    w.update(b, &net(5), 0, 1);
    w.core.run_deferred();
    l.log();
    w.core.rt_refresh_begin(t, a);
    w.update(a, &net(0), 0, 1);
    w.update(a, &net(1), 0, 2);
    w.core.rt_refresh_end(t, a);
    w.run_table(t);
    assert_eq!(l.log(), ["10.0.1.0/24 0 m2 192.0.2.0", "10.0.2.0/24 -"]);
    assert_eq!(w.core.tables[t].rt_count, 3);

    // Stale routes get worse, those which are bad already disappear. Filtered ones
    // are only waiting for the end of the cycle.
    w.core.channels[a].in_keep_filtered = true;
    w.core.channels[a].in_filter = FilterRef::Reject;
    w.update(a, &net(7), 0, 1);
    w.core.channels[a].in_filter = FilterRef::Accept;
    w.update(a, &net(0), 0, 90);
    w.core.run_deferred();
    l.log();
    w.core.rt_refresh_begin(t, a);
    w.core.rt_modify_stale(t, a);
    w.run_table(t);
    assert_eq!(l.log(), ["10.0.0.0/24 -", "10.0.1.0/24 0 m52 192.0.2.0"]);
    assert_eq!(w.routes(t, &net(7)), ["(0 m1 192.0.2.0)"]);
    // They are still stale.
    w.core.rt_refresh_end(t, a);
    w.run_table(t);
    assert_eq!(l.log(), ["10.0.1.0/24 -"]);
    assert_eq!((w.stats(a).imp_routes, w.stats(a).filt_routes, w.stats(b).imp_routes), (0, 0, 1));
}

/// Bridges need all destinations of flooded traffic, but one for an address.
#[test]
fn flood_mode() {
    let mut w = World::new();
    let t = w.table("eth", NetType::Eth, |_| {});
    let a = w.source(t, "a");
    let eth = |mac: [u8; 6]| NetAddr::Eth { mac: MacAddr(mac), vid: 5 };
    let (flood, one) = (eth([0; 6]), eth([2, 0, 0, 0, 0, 1]));
    w.update(a, &flood, 1, 10);
    w.update(a, &one, 1, 10);
    w.core.run_deferred();
    // Routes are fed in the same way as they are announced later.
    let l = w.listener(t, RaMode::Flood);
    assert_eq!(l.log().len(), 2);
    let keys = |l: &Listener| l.record.borrow().known.keys().map(|k| k.1).collect::<Vec<_>>();
    w.update(a, &flood, 2, 20);
    w.update(a, &one, 2, 20);
    w.core.run_deferred();
    assert_eq!(l.log(), [format!("{flood} 2 m20 192.0.2.2")]);
    assert_eq!(keys(&l), [1, 2, 0]);
    w.withdraw(a, &flood, 1);
    w.withdraw(a, &one, 1);
    w.core.run_deferred();
    assert_eq!(l.log(), [format!("{flood} -"), format!("{one} 2 m20 192.0.2.2")]);
    assert_eq!(keys(&l), [2, 0]);
}

/// A flushed channel goes down after all its routes were withdrawn.
#[test]
fn flushing_channel() {
    const NETS: u32 = 5000;
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, b, l) = (w.source(t, "a"), w.source(t, "b"), w.listener(t, RaMode::Any));
    for i in 0..NETS {
        w.update(a, &net(i), 1, 1);
        w.update(b, &net(i), 2, 1);
    }
    w.core.run_deferred();
    w.core.protos[w.core.channels[a].proto].active_channels = 1;
    w.core.channel_set_state(a, ChState::Flushing);
    // More than one run is needed.
    w.core.rt_event(t);
    w.core.run_deferred();
    assert_eq!(w.core.channels[a].state, ChState::Flushing);
    // The protocol does not come back to flushed parts.
    w.update(a, &net(0), 1, 1);
    let errors = messages(|| w.run_table(t));
    assert_eq!(errors, [""; 0]);
    assert_eq!(w.core.channels[a].state, ChState::Down);
    assert!(!w.core.tables[t].channels.contains(&a));
    assert_eq!((w.core.tables[t].rt_count, l.record.borrow().known.len()), (NETS, NETS as usize));
}

/// The channel hears about changes caused by the feed before it is fed with the
/// networks, so it never gets back to an older state.
#[test]
fn feed_with_consequences() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Optimal));
    w.stop_export(&l);
    (0..3).for_each(|i| w.update(a, &net(i), 0, 4));
    w.fake(l.ch, |p| {
        p.react = Some(|core, _, n| {
            if *n == net(0) {
                let ch = core.channels.iter().find(|c| c.1.name == "ipv4").unwrap().0;
                let src = core.rt_get_source(core.channels[ch].proto, 0);
                for metric in [6, 8] {
                    core.rte_update(ch, &net(1), Some(Rte::new(route(metric, 0), &src)), &src);
                }
                core.rte_update(ch, &net(2), None, &src);
            }
        })
    });
    w.start_export(&l);
    w.finish_feed(&l);
    // The feed repeats the current state, as in C.
    let expected = [(0, 4), (1, 6), (1, 8), (1, 8)].map(|(n, m)| format!("10.0.{n}.0/24 0 m{m} 192.0.2.0"));
    assert_eq!(l.log(), expected);
}

/// A feed may be stopped or requested again by a hook in the middle of it.
#[test]
fn feed_aborted_by_hook() {
    for mode in [RaMode::Optimal, RaMode::Any] {
        let mut w = World::new();
        let t = w.ip4_table();
        let (a, l) = (w.source(t, "a"), w.listener(t, mode));
        w.stop_export(&l);
        (0..3).for_each(|i| w.update(a, &net(i), 0, 4));
        w.update(a, &net(1), 1, 4);
        // Close the channel when the second network comes.
        w.fake(l.ch, |p| {
            p.react = Some(|core, ch, n| {
                if *n == net(1) {
                    core.channel_set_export_state(ch, ExportState::Down);
                    core.channels[ch].feed_active = None;
                }
            })
        });
        w.start_export(&l);
        assert!(!w.core.rt_feed_channel(l.ch));
        assert_eq!(l.log().len(), 2, "{mode:?}: fed after the export was stopped");
        assert_eq!(w.core.channels[l.ch].feed_active, None);

        // Request another feed there.
        w.stop_export(&l);
        w.fake(l.ch, |p| {
            p.react = Some(|core, ch, n| {
                let c = &mut core.channels[ch];
                if *n == net(1) && !c.refeeding {
                    (c.feed_active, c.refeeding) = (None, true);
                }
            })
        });
        w.start_export(&l);
        w.finish_feed(&l);
        let first = l.log().iter().filter(|s| s.starts_with("10.0.0.0/24")).count();
        assert_eq!(first, 2, "{mode:?}: the feed did not start again");
    }
}

/// Listeners know about a change at once. Only one which works with other
/// instances is told later.
#[test]
fn immediate_announcements() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Optimal));
    w.update(a, &net(0), 0, 1);
    assert_eq!(l.log().len(), 1);
    w.withdraw(a, &net(0), 0);
    assert_eq!(l.log(), ["10.0.0.0/24 -"]);

    let late = w.listener(t, RaMode::Optimal);
    let pid = w.core.channels[late.ch].proto;
    w.core.protos[pid].uses_others = true;
    w.update(a, &net(1), 0, 1);
    w.withdraw(a, &net(1), 0);
    let log = l.log();
    assert_eq!((log.len(), late.log().len()), (2, 0));
    w.core.run_deferred();
    assert_eq!((l.log(), late.log()), (vec![], log));
}

/// A protocol which listens to the table where it imports routes, as BGP does.
/// Others do not wait until it finishes its hook.
#[test]
fn listener_which_imports() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (own, l) = (w.listener(t, RaMode::Optimal), w.listener(t, RaMode::Optimal));
    let pid = w.core.channels[own.ch].proto;
    w.core.protos[pid].rejects_own = true;
    let b = w.source(t, "b");
    let rejected = |w: &World| w.stats(own.ch).exp_updates_rejected;
    let in_hook = |w: &mut World, f: &dyn Fn(&mut World)| {
        let inst = w.core.protos[pid].inst.take();
        f(w);
        w.core.protos[pid].inst = inst;
    };

    // The protocol would refuse its own route, so it is not told at all.
    in_hook(&mut w, &|w| {
        w.update(own.ch, &net(0), 0, 5);
        assert_eq!((l.log().len(), rejected(w)), (1, 1));
        assert!(w.core.tables[t].waiting.is_empty());
    });
    // It has to get a better route of another one, and to forget it.
    w.update(b, &net(0), 0, 1);
    assert_eq!((l.log().len(), own.log().len()), (1, 1));
    in_hook(&mut w, &|w| {
        w.update(own.ch, &net(0), 0, 0);
        w.withdraw(own.ch, &net(0), 0);
        w.update(own.ch, &net(1), 0, 0);
        assert_eq!(l.log().len(), 3, "others know about everything");
        assert_eq!(own.log(), [""; 0]);
        assert_eq!(w.core.tables[t].waiting.len(), 3, "the last one keeps the order");
    });
    w.core.run_deferred();
    let log = own.log();
    assert_eq!((log.len(), log[0].as_str()), (2, "10.0.0.0/24 -"));
    assert_eq!((l.log(), rejected(&w)), (vec![], 3));
    assert_eq!(w.core.channels[own.ch].rt.waiting, 0);
}

/// The same with random changes. It makes no difference whether the core knows that
/// a protocol rejects its own routes, others hear about them at once anyway.
#[test]
fn own_routes_of_listeners() {
    for mode in [RaMode::Optimal, RaMode::Any, RaMode::Accepted] {
        let run = |rejects_own: bool| {
            let mut w = World::new();
            let t = w.table("t", NetType::Ip4, |o| o.sorted = mode == RaMode::Accepted);
            let l: Vec<_> = (0..3).map(|_| w.listener(t, mode)).collect();
            let pids: Vec<_> = l.iter().map(|l| w.core.channels[l.ch].proto).collect();
            pids.iter().for_each(|p| w.core.protos[*p].rejects_own = rejects_own);
            let mut random = Random(7);
            let (mut logs, mut at_once) = (vec![], 0);
            for _ in 0..3000 {
                // The last one does not import.
                let who = random.below(2) as usize;
                let id = 10 * who as u64 + u64::from(random.below(2));
                let (n, metric) = (net(random.below(4)), random.below(5));
                let src = w.core.rt_get_source(pids[who], id);
                let new = (random.below(3) > 0).then(|| Rte::new(route(metric, 10 * who as u32 + 1), &src));
                w.core.with_proto::<Fake, _>(pids[who], |_, core| core.rte_update(l[who].ch, &n, new, &src));
                let direct: Vec<_> = l.iter().map(|l| l.log()).collect();
                at_once += direct[2].len();
                w.core.run_deferred();
                logs.extend(direct.into_iter().zip(&l).map(|(d, l)| [d, l.log()].concat()));
            }
            let stats: Vec<_> = l.iter().map(|l| format!("{:?}", w.stats(l.ch))).collect();
            (at_once, (logs, stats))
        };
        let (direct, queued) = (run(true), run(false));
        assert_eq!(direct.1, queued.1);
        assert!(direct.0 > 500 && direct.0 == queued.0, "{} {}", direct.0, queued.0);
    }
}

/// Code running in the same hook, such as a scan of the kernel table, compares
/// identifiers with the export map before it is updated.
#[test]
fn identifiers_are_not_reused_too_early() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Optimal));
    w.update(a, &net(0), 0, 1);
    w.core.run_deferred();
    w.postpone_announcements();
    w.withdraw(a, &net(0), 0);
    w.update(a, &net(1), 0, 1);
    let id = w.core.tables[t].fib.find(&net(1)).unwrap().routes[0].id;
    assert!(!w.core.channels[l.ch].export_map.test(id), "a new route looks as exported");
    w.core.run_deferred();
    w.withdraw(a, &net(1), 0);
    w.core.run_deferred();
    assert_eq!(w.core.tables[t].id_map.first_zero(), 1);
}

#[test]
fn import_table() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Optimal));
    let it = w.core.rt_setup(&table_config("import", NetType::Ip4, |o| o.internal = true));
    w.core.channels[a].in_table = Some(it);
    w.core.channels[a].in_filter = FilterRef::Reject;
    (0..200).for_each(|i| w.update(a, &net(i), 0, 1));
    assert_eq!((w.core.tables[it].rt_count, w.core.tables[t].rt_count), (200, 0));
    // Repeated updates end in the import table.
    w.update(a, &net(0), 0, 1);
    assert_eq!((w.stats(a).imp_updates_filtered, w.stats(a).imp_updates_ignored), (200, 1));

    // After a change of the filter
    w.core.channels[a].in_filter = FilterRef::Accept;
    assert!((0..=200).any(|_| w.core.rt_reload_channel(a)));
    w.core.run_deferred();
    assert_eq!((l.log().len(), w.core.tables[t].rt_count), (200, 200));

    // A refresh cycle in both tables
    w.core.rt_refresh_begin(it, a);
    w.core.rt_refresh_begin(t, a);
    (1..200).for_each(|i| w.update(a, &net(i), 0, 1));
    w.core.rt_prune_sync(it, false);
    w.core.rt_refresh_end(t, a);
    w.run_table(t);
    assert_eq!((w.core.tables[it].rt_count, l.log()), (199, vec!["10.0.0.0/24 -".to_string()]));

    w.core.channels[a].rx_limit = limit(199, LimitAction::Block);
    messages(|| w.update(a, &net(0), 0, 1));
    assert_eq!((w.core.tables[it].rt_count, w.core.tables[t].rt_count), (199, 199));
    w.withdraw(a, &net(1), 0);
    w.withdraw(a, &net(1), 0);
    assert_eq!((w.core.tables[it].rt_count, w.core.tables[t].rt_count), (198, 198));
    w.core.rt_prune_sync(it, true);
    assert!(w.core.tables[it].fib.is_empty());
    assert_eq!(w.core.tables[it].id_map.first_zero(), 1);
}

#[test]
fn confirmation_during_limited_replay() {
    let mut w = World::new();
    let t = w.ip4_table();
    let a = w.source(t, "a");
    w.core.channel_setup_in_table(a);
    let input = w.core.channels[a].in_table.unwrap();
    w.core.channels[a].in_limit = limit(1, LimitAction::Block);
    w.core.channels[a].in_filter = FilterRef::Reject;
    // The candidate comes first. Keep enough other input for a confirmation
    // to arrive while the old occupant is still waiting for revalidation.
    for i in 0..1024 {
        w.update(a, &net(i), 0, 10);
    }
    w.core.channels[a].in_filter = FilterRef::Accept;
    w.update(a, &net(1024), 0, 10);
    for table in [t, input] {
        w.core.rt_refresh_begin(table, a);
    }
    let policy = "router id 1; protocol dummy { ipv4 { import where net = 10.0.0.0/24; }; }";
    let cf = Core::new(vec![&DUMMY]).config_parse_str("test", policy).unwrap();
    w.core.channels[a].in_filter = cf.protos[0].channels[0].in_filter.clone();
    assert!(!w.core.rt_reload_channel(a));
    assert_eq!(w.routes(t, &net(1024)), ["0 m10 192.0.2.0"]);
    w.update(a, &net(0), 0, 10);
    assert!((0..=2 * w.core.tables[input].rt_count).any(|_| w.core.rt_reload_channel(a)));
    w.core.rt_discard_stale(a, |_, _| true);
    assert_eq!(w.routes(t, &net(0)), ["0 m10 192.0.2.0"]);
    assert_eq!((w.stats(a).imp_routes, w.core.tables[input].rt_count), (1, 1));
}

/// A peer confirmation can arrive while a limited replay still runs.
/// It starts the comparison for the next change, even if repeated.
#[test]
fn damping_during_limited_replay() {
    let mut w = World::new();
    let t = w.ip4_table();
    let a = w.source(t, "a");
    w.core.channel_setup_in_table(a);
    let input = w.core.channels[a].in_table.unwrap();
    w.core.channels[a].in_limit = limit(200, LimitAction::Block);
    let policy = "router id 1; protocol dummy { ipv4 { import filter {
        if gw = 192.0.2.1 then damping = false;
        accept;
    }; }; }";
    let config = Core::new(vec![&DUMMY]).config_parse_str("test", policy).unwrap();
    w.core.channels[a].in_filter = config.protos[0].channels[0].in_filter.clone();
    let cf = crate::damping::DampingConfig { suppress: 1500, change_penalty: 1800, ..Default::default() };
    w.core.damping_configure(a, Some(&Rc::new(cf)));
    for i in 0..128 {
        w.update(a, &net(i), 0, 10);
    }
    let n = net(0);
    w.update(a, &n, 1, 10);
    w.core.damping_refresh(a);
    for table in [t, input] {
        w.core.rt_refresh_begin(table, a);
    }
    assert!(!w.core.rt_reload_channel(a));
    for id in [0, 1] {
        w.update(a, &n, id, 10);
        w.update(a, &n, id, 10);
    }
    assert!((0..256).any(|_| w.core.rt_reload_channel(a)));
    w.core.rt_discard_stale(a, |_, _| true);
    assert_eq!((w.stats(a).imp_routes, w.stats(a).damp_routes), (2, 0));
    // The same change suppresses only the path whose first announcement
    // was not exempted by the filter.
    for id in [0, 1] {
        let src = w.src(a, id);
        let changed = Rte::new(route(10, 2), &src);
        w.core.rte_update(a, &n, Some(changed), &src);
        assert_eq!(w.core.channel_input(a, &n, &src).unwrap().is_damped(), id == 0);
    }
}

/// A peer can confirm a route after its local replay, between two
/// batches of the damping timer. The release must reach the main table.
#[test]
fn damping_release_during_limited_replay() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Optimal));
    w.core.channel_setup_in_table(a);
    let input = w.core.channels[a].in_table.unwrap();
    w.core.channels[a].in_limit = limit(320, LimitAction::Block);
    let cf = crate::damping::DampingConfig { suppress: 1500, change_penalty: 1800, ..Default::default() };
    w.core.damping_configure(a, Some(&Rc::new(cf)));
    // Leave one occupant. The last suppressed path is released in the second batch.
    let src = w.src(a, 0);
    let changed = || Rte::new(route(10, 1), &src);
    for i in 0..320 {
        w.update(a, &net(i), 0, 10);
        if i != 319 {
            w.core.rte_update(a, &net(i), Some(changed()), &src);
        }
    }
    assert_eq!((w.stats(a).imp_routes, w.stats(a).damp_routes), (1, 319));
    w.core.damping_refresh(a);
    for table in [t, input] {
        w.core.rt_refresh_begin(table, a);
    }
    let initial = w.stats(a).imp_updates_received;
    while w.stats(a).imp_updates_received < initial + 320 {
        assert!(!w.core.rt_reload_channel(a));
    }
    l.log();
    w.core.damping_shift_time(a, Btime::secs(-1300));
    w.core.run_once(Btime::ZERO);
    let n = net(318);
    assert!(w.core.channel_input(a, &n, &src).unwrap().is_damped());
    w.core.rte_update(a, &n, Some(changed()), &src);
    assert!(w.core.rt_reload_channel(a));
    w.core.run_once(Btime::ZERO);
    assert_eq!(w.core.channels[a].damping.as_ref().unwrap().suppressed(), 0);
    assert_eq!((w.stats(a).imp_routes, w.stats(a).damp_routes), (320, 0));
    assert_eq!(l.log().len(), 319);
    w.core.rt_discard_stale(a, |_, _| true);
    assert!(w.core.channel_input(a, &n, &src).unwrap().is_valid());
}

#[test]
fn only_peer_updates_confirm_paths() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, b) = (w.source(t, "a"), w.source(t, "b"));
    w.core.channel_setup_in_table(a);
    let input = w.core.channels[a].in_table.unwrap();
    let n = net(0);
    for id in 0..3 {
        w.update(a, &n, id, 10);
    }
    w.update(b, &n, 0, 20);

    for confirm in [true, false] {
        for table in [input, t] {
            w.core.rt_refresh_begin(table, a);
        }
        if confirm {
            // Even an identical update rejected by policy confirms the raw path.
            w.core.channels[a].in_filter = FilterRef::Reject;
            w.update(a, &n, 0, 10);
            w.withdraw(a, &n, 2);
            assert_eq!(w.stats(a).imp_routes, 1);
            w.core.channels[a].in_filter = FilterRef::Accept;
        }
        assert!((0..=3).any(|_| w.core.rt_reload_channel(a)));
        w.core.rt_prune_sync(input, false);
        w.core.rt_refresh_end(t, a);
        w.run_table(t);
        for table in [input, t] {
            for id in 0..3 {
                let src = w.src(a, id);
                let path = w.core.tables[table].fib.find(&n).and_then(|n| n.find_src(&src));
                assert_eq!(path.is_some(), confirm && id == 0, "path {id} in {table:?}");
            }
        }
        assert_eq!(w.stats(b).imp_routes, 1);
    }
}

/// Routes of a channel with an import table have the same results when they come
/// together.
#[test]
fn import_table_and_updates_together() {
    let run = |is_together: bool, max: u32, action: LimitAction| {
        let mut w = World::new();
        w.core.traces_routes = false;
        let t = w.ip4_table();
        let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Any));
        let it = w.core.rt_setup(&table_config("import", NetType::Ip4, |o| o.internal = true));
        w.core.channels[a].in_table = Some(it);
        w.core.channels[a].rx_limit = limit(max, action);
        let src = w.src(a, 0);
        messages(|| {
            // Repeated and changed routes and withdrawals, some of them without a route
            for i in 0..100 {
                let n = net(i * 7 % 45);
                let new = (i % 5 != 4).then(|| Rte::new(route(i % 5 / 2, 0), &src));
                match is_together {
                    true => w.core.rte_update_later(a, n, new, src.clone()),
                    false => w.core.rte_update(a, &n, new, &src),
                }
            }
            w.core.rte_updates_done();
            w.core.run_deferred();
        });
        let tables = [it, t].map(|t| {
            let mut nets: Vec<_> =
                (0..45).map(|i| w.core.tables[t].fib.find(&net(i)).map(|_| w.routes(t, &net(i)))).collect();
            nets.push(Some(vec![w.core.tables[t].rt_count.to_string()]));
            nets
        });
        let s = w.stats(a);
        let received = (s.imp_updates_received, s.imp_updates_ignored, s.imp_updates_accepted);
        let withdrawn = (s.imp_withdraws_received, s.imp_withdraws_ignored, s.imp_withdraws_accepted);
        let mut log = l.log();
        log.sort();
        (tables, received, withdrawn, log)
    };
    for (max, action) in [(1000, LimitAction::Warn), (20, LimitAction::Block)] {
        let (one_by_one, together) = (run(false, max, action), run(true, max, action));
        assert!(one_by_one.1 .1 > 0 && one_by_one.2 .1 > 0, "{:?}", (one_by_one.1, one_by_one.2));
        assert_eq!(together, one_by_one);
    }
}

/// The listener restarts policy replay after admitting the first path. The
/// second path must wait for that replay even on the same network.
#[test]
fn restart_reload_between_paths() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, listener) = (w.source(t, "a"), w.listener(t, RaMode::Any));
    let it = w.core.rt_setup(&table_config("import", NetType::Ip4, |o| o.internal = true));
    w.core.channels[a].in_table = Some(it);
    w.core.channels[a].in_filter = FilterRef::Reject;
    for id in 1..=2 {
        w.update(a, &net(0), id, 10);
    }
    w.core.channels[a].in_filter = FilterRef::Accept;
    w.fake(listener.ch, |p| {
        p.react = Some(|core, ch, n| {
            let table = &core.tables[core.channels[ch].table];
            let from = table.fib.find(n).unwrap().best().unwrap().sender(core);
            core.defer(move |core| core.channel_schedule_reload(from));
        });
    });
    assert!(!w.core.rt_reload_channel(a));
    assert_eq!(w.stats(a).imp_routes, 1);
    w.fake(listener.ch, |p| p.react = None);
    assert!(w.core.rt_reload_channel(a));
    assert_eq!(w.stats(a).imp_routes, 2);
    assert_eq!(listener.log().len(), 2);
}

/// Import tables give memory back although they are never pruned.
#[test]
fn memory_of_import_table() {
    const COUNT: u32 = 20_000;
    let mut w = World::new();
    let t = w.ip4_table();
    let a = w.source(t, "a");
    let it = w.core.rt_setup(&table_config("import", NetType::Ip4, |o| o.internal = true));
    w.core.channels[a].in_table = Some(it);
    (0..COUNT).for_each(|i| w.update(a, &net(i), 0, 1));
    let full = w.core.tables[it].fib.mem_size();
    (0..COUNT).for_each(|i| w.withdraw(a, &net(i), 0));
    let empty = w.core.tables[it].fib.mem_size();
    assert!(empty < full / 4, "{full} octets before, {empty} after");
    // It can be filled again.
    (0..COUNT).for_each(|i| w.update(a, &net(i), 0, 1));
    assert_eq!(w.core.tables[it].rt_count, COUNT);
}

/// Changes of an import table are announced, for BMP.
#[test]
fn import_table_with_channel() {
    let mut w = World::new();
    let t = w.ip4_table();
    let a = w.source(t, "a");
    let it = w.core.rt_setup(&table_config("import", NetType::Ip4, |o| o.internal = true));
    w.core.channels[a].in_table = Some(it);
    let l = w.listener(it, RaMode::Any);
    w.update(a, &net(0), 0, 1);
    w.update(a, &net(0), 0, 2);
    w.core.rt_prune_sync(it, true);
    w.core.run_deferred();
    assert_eq!(l.log(), ["10.0.0.0/24 0 m1 192.0.2.0", "10.0.0.0/24 0 m2 192.0.2.0", "10.0.0.0/24 -"]);
    // It lives as long as somebody uses it.
    w.core.rt_drop_internal(it);
    assert!(w.core.tables.contains(it));
    w.core.rt_unlock_table(it);
    assert!(!w.core.tables.contains(it));
}

#[test]
fn export_table() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Optimal));
    let ot = w.core.rt_setup(&table_config("export", NetType::Ip4, |o| o.internal = true));
    w.core.channels[l.ch].out_table = Some(ot);
    w.update(a, &net(0), 0, 1);
    w.update(a, &net(1), 0, 1);
    w.core.run_deferred();
    l.log();
    // An unchanged route is not exported again, unless in a new feed.
    let r = w.core.tables[t].fib.find(&net(0)).unwrap().routes[0].clone();
    assert!(!w.core.rte_update_out(l.ch, &net(0), Some(&r), Some(&r), false));
    assert!(w.core.rte_update_out(l.ch, &net(0), Some(&r), Some(&r), true));
    w.withdraw(a, &net(0), 0);
    w.core.run_deferred();
    assert_eq!((l.log(), w.core.tables[ot].rt_count), (vec!["10.0.0.0/24 -".to_string()], 1));
    assert!(!w.core.rte_update_out(l.ch, &net(0), None, Some(&r), false));
}

#[test]
fn damped_route() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, b, l) = (w.source(t, "a"), w.source(t, "b"), w.listener(t, RaMode::Optimal));
    w.core.damping_configure(a, Some(&Rc::new(crate::damping::DampingConfig::default())));
    let n = net(1);
    w.update(b, &n, 1, 8);
    while w.core.tables[t].fib.find(&n).unwrap().routes.iter().all(|r| !r.is_damped()) {
        w.withdraw(a, &n, 0);
        w.update(a, &n, 0, 1);
        assert!(w.stats(a).imp_updates_received < 50, "never suppressed");
    }
    w.core.run_deferred();
    // It is behind the valid route and not exported.
    assert_eq!(w.routes(t, &n), ["1 m8 192.0.2.1", "(0 m1 192.0.2.0)"]);
    assert_eq!(l.log().last().unwrap(), "10.0.1.0/24 1 m8 192.0.2.1");
    assert_eq!((w.stats(a).imp_routes, w.stats(a).damp_routes, w.stats(a).pref_routes), (0, 1, 0));

    // A withdraw of a suppressed route is not exported.
    w.withdraw(a, &n, 0);
    w.core.run_deferred();
    assert_eq!((l.log().len(), w.stats(a).damp_routes), (0, 0));
    w.update(a, &n, 0, 1);

    let src = w.src(a, 0);
    let log = traces(&mut w, a, |w| w.core.rte_release_damped(a, &n, &src));
    assert_eq!(log.len(), 2);
    assert!(log[1].contains("> added [best] 10.0.1.0/24"), "{log:?}");
    w.core.run_deferred();
    assert_eq!(l.log(), ["10.0.1.0/24 0 m1 192.0.2.0"]);
    assert_eq!((w.stats(a).imp_routes, w.stats(a).damp_routes), (1, 0));
    // Nothing happens to a valid route.
    let ignored = w.stats(a).imp_updates_ignored;
    w.core.rte_release_damped(a, &n, &src);
    assert_eq!(w.stats(a).imp_updates_ignored, ignored);
    w.core.run_deferred();
    assert_eq!(l.log(), [""; 0]);
}

/// A route released from damping is subject to the import limit.
#[test]
fn damped_route_and_limit() {
    let mut w = World::new();
    let t = w.ip4_table();
    let a = w.source(t, "a");
    w.core.damping_configure(a, Some(&Rc::new(crate::damping::DampingConfig::default())));
    (0..20).for_each(|_| {
        w.update(a, &net(1), 0, 1);
        w.withdraw(a, &net(1), 0)
    });
    w.update(a, &net(1), 0, 1);
    assert_eq!(w.stats(a).damp_routes, 1);
    w.update(a, &net(2), 0, 1);
    w.core.channels[a].in_limit = limit(1, LimitAction::Block);
    let src = w.src(a, 0);
    messages(|| w.core.rte_release_damped(a, &net(1), &src));
    assert_eq!((w.stats(a).imp_routes, w.stats(a).damp_routes, w.core.tables[t].rt_count), (1, 0, 1));
}

/// Identifiers of routes about which nobody is told are free again, too.
#[test]
fn identifiers_of_filtered_routes() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, _) = (w.source(t, "a"), w.listener(t, RaMode::Optimal));
    // Without it, routes are removed one by one.
    w.core.traces_routes = false;
    w.core.channels[a].in_keep_filtered = true;
    w.core.channels[a].in_filter = FilterRef::Reject;
    (0..5).for_each(|i| w.update(a, &net(i), 0, 1));
    assert_eq!((w.stats(a).filt_routes, w.core.tables[t].id_map.first_zero()), (5, 6));
    let pid = w.core.channels[a].proto;
    w.core.protos[pid].active_channels = 1;
    w.core.channel_close(a);
    while !w.core.is_idle() {
        w.core.run_once(Btime(0));
    }
    assert_eq!((w.core.tables[t].rt_count, w.core.tables[t].id_map.first_zero()), (0, 1));
}

/// Others do not hear about routes which would be the best ones just until the next step.
#[test]
fn removal_of_more_routes_of_a_network() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, b, l) = (w.source(t, "a"), w.source(t, "b"), w.listener(t, RaMode::Optimal));
    for i in 0..3 {
        w.update(a, &net(0), i as u64, i);
        w.update(a, &net(1), i as u64, i);
    }
    w.update(b, &net(1), 0, 9);
    l.log();
    let pid = w.core.channels[a].proto;
    w.core.protos[pid].active_channels = 1;
    w.core.channel_close(a);
    while !w.core.is_idle() {
        w.core.run_once(Btime(0));
    }
    let log = l.log();
    assert_eq!((log.len(), w.core.tables[t].rt_count), (2, 1), "{log:?}");
}

/// When all routes of a table are forgotten together, no identifier stays which would
/// be released later, as another route may have it then.
#[test]
fn identifiers_of_forgotten_routes() {
    let mut w = World::new();
    let t = w.core.rt_setup(&table_config("import", NetType::Ip4, |o| o.internal = true));
    let a = w.source(t, "a");
    (0..3).for_each(|i| w.update(a, &net(i), 0, 1));
    let tab = &mut w.core.tables[t];
    // Removed while others are being told about it
    tab.announcing = true;
    tab.release_id(2);
    tab.announcing = false;
    w.core.rt_prune_sync(t, true);
    (0..3).for_each(|i| w.update(a, &net(i), 0, 1));
    w.core.tables[t].reuse_released_ids();
    assert_eq!((w.core.tables[t].rt_count, w.core.tables[t].id_map.first_zero()), (3, 4));
}

/// Many routes whose suppression ends at once are released in parts, with other work of
/// the main loop between them.
#[test]
fn release_of_many_damped_routes() {
    let mut w = World::new();
    let t = w.ip4_table();
    let a = w.source(t, "a");
    w.core.damping_configure(a, Some(&Rc::new(crate::damping::DampingConfig::default())));
    for i in 0..1000 {
        (0..8).for_each(|_| {
            w.update(a, &net(i), 0, 1);
            w.withdraw(a, &net(i), 0)
        });
        w.update(a, &net(i), 0, 1);
    }
    assert_eq!(w.stats(a).damp_routes, 1000);
    // The time has passed.
    w.core.damping_shift_time(a, Btime::secs(-7200));
    let mut left = vec![];
    while w.stats(a).damp_routes > 0 {
        w.core.run_once(Btime::secs(1));
        left.push(w.stats(a).damp_routes);
    }
    assert_eq!(left, [744, 488, 232, 0]);
    assert_eq!(w.stats(a).imp_routes, 1000);
}

#[test]
fn pipe_loop() {
    let mut w = World::new();
    let t = [0, 1].map(|i| w.table(&format!("t{i}"), NetType::Ip4, |_| {}));
    let a = w.source(t[0], "a");
    pipe(&mut w, "one", t[0], t[1]);
    let second = pipe(&mut w, "two", t[0], t[1]);
    // Both changes are made before the first one is announced. The update must not
    // get back to the first table, which is empty already.
    w.postpone_announcements();
    w.update(a, &net(0), 0, 1);
    w.withdraw(a, &net(0), 0);
    let log = messages(|| w.core.run_deferred());
    assert_eq!(
        log,
        [
            // The update
            "Pipe loop detected when sending 10.0.0.0/24 to table t0",
            "Pipe collision detected when sending 10.0.0.0/24 to table t1",
            // The withdraw
            "Pipe loop detected when sending 10.0.0.0/24 to table t0"
        ]
    );
    let s = w.stats(second[0]);
    assert_eq!((s.imp_updates_received, s.imp_updates_accepted), (0, 0));
    assert!(t.iter().all(|t| w.core.tables[*t].fib.is_empty()));
}

#[test]
fn settled_changes() {
    let mut w = World::new();
    let t = w.ip4_table();
    let a = w.source(t, "a");
    let count = Rc::new(Cell::new(0));
    let hook = |c: &Rc<Cell<u32>>| -> Hook {
        let c = c.clone();
        Rc::new(move |_| c.set(c.get() + 1))
    };
    let id = w.core.rt_subscribe(t, Owner::Core, hook(&count));
    let start = w.core.now();
    let timer = w.core.tables[t].settle_timer;
    let at = |w: &mut World, secs, update| {
        w.core.evloop.now = start + Btime::secs(secs);
        if update {
            w.update(a, &net(1000 + secs as u32), 0, 1);
        }
        w.core.rt_settle_timer(t);
        count.get()
    };
    assert_eq!(at(&mut w, 0, true), 0);
    // Notified a second after the last change
    let half = Btime::millis(500);
    w.core.evloop.now = start + half;
    w.update(a, &net(100), 0, 1);
    assert_eq!(at(&mut w, 1, false), 0);
    assert_eq!(w.core.timer_expires(timer), start + half + Btime::secs(1));
    assert_eq!(at(&mut w, 2, false), 1);
    assert_eq!(at(&mut w, 3, false), 1);
    // but not later than in 20 seconds, even if changes go on.
    for s in 100..120 {
        assert_eq!(at(&mut w, s, true), 1);
    }
    assert_eq!(at(&mut w, 120, true), 2);
    // An ordinary table still changes when the routes are actually removed.
    w.core.rt_refresh_begin(t, a);
    w.core.rt_refresh_end(t, a);
    assert!(w.core.tables[t].base_settle_time.is_none());
    w.run_table(t);
    assert!(w.core.tables[t].base_settle_time.is_some());
    let users = w.core.tables[t].use_count;
    w.core.rt_unsubscribe(t, id);
    w.core.rt_unsubscribe(t, id);
    assert_eq!(w.core.tables[t].use_count, users - 1);
}

#[test]
fn settled_authorizations() {
    let mut w = World::new();
    let t = w.table("roa", NetType::Roa4, |_| {});
    let ch = w.source(t, "cache");
    let src = w.src(ch, 0);
    let roa = NetAddr::Roa4 { prefix: Ip4(10 << 24), pxlen: 8, max_pxlen: 24, asn: 1 };
    let publish = |w: &mut World| {
        let r = Rte::new(Rta::new(Rts::Rpki, Scope::Universe, Rtd::None), &src);
        w.core.rte_update(ch, &roa, Some(r), &src);
    };
    publish(&mut w);
    let seen = Rc::new(RefCell::new(vec![]));
    let log = seen.clone();
    let hook = Rc::new(move |core: &mut Core| log.borrow_mut().push(core.tables[t].roa_check(&net(0), 1)));
    w.core.rt_subscribe(t, Owner::Core, hook);
    let timer = w.core.tables[t].settle_timer;
    let expire = |w: &mut World, ms| {
        assert_eq!(w.core.timer_expires(timer), w.core.now() + Btime::millis(ms));
        w.core.evloop.now += Btime::millis(ms);
        w.core.timer_stop(timer);
        w.core.rt_settle_timer(t);
    };

    // Confirming a stale route does not change any answer.
    w.core.evloop.now += Btime::secs(2);
    w.core.rt_refresh_begin(t, ch);
    publish(&mut w);
    w.core.rt_refresh_end(t, ch);
    assert!(!w.core.timer_active(timer));

    // Both changes can settle before the prune runs.
    w.core.rt_refresh_begin(t, ch);
    w.core.rt_refresh_end(t, ch);
    expire(&mut w, 1000);
    assert_eq!(*seen.borrow(), [Roa::Unknown]);
    w.core.rt_refresh_begin(t, ch);
    w.core.rt_refresh_end(t, ch);
    assert!(!w.core.timer_active(timer));
    publish(&mut w);
    expire(&mut w, 1000);
    assert_eq!(*seen.borrow(), [Roa::Unknown, Roa::Valid]);

    // A quicker recovery moves the deadline and coalesces both changes.
    w.core.rt_refresh_begin(t, ch);
    w.core.rt_refresh_end(t, ch);
    w.core.evloop.now += Btime::millis(500);
    publish(&mut w);
    expire(&mut w, 500);
    assert_eq!(seen.borrow().len(), 2);
    expire(&mut w, 500);
    assert_eq!(*seen.borrow(), [Roa::Unknown, Roa::Valid, Roa::Valid]);

    // Reclaiming a discarded route does not start another settling window.
    w.core.rt_refresh_begin(t, ch);
    w.core.rt_refresh_end(t, ch);
    let changed = w.core.now();
    expire(&mut w, 1000);
    w.run_table(t);
    assert_eq!(w.core.tables[t].last_rt_change, changed);
    assert!(!w.core.timer_active(timer));

    // A kept, filtered route never authorized the prefix.
    w.core.channels[ch].in_filter = FilterRef::Reject;
    w.core.channels[ch].in_keep_filtered = true;
    publish(&mut w);
    assert_eq!(w.stats(ch).filt_routes, 1);
    w.core.rt_refresh_begin(t, ch);
    w.core.rt_refresh_end(t, ch);
    publish(&mut w);
    assert!(!w.core.timer_active(timer));
}

/// Before a protocol is stopped, it learns about all changes.
#[test]
fn shutdown_after_announcements() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Optimal));
    (0..2).for_each(|i| w.update(a, &net(i), 0, 1));
    w.core.run_deferred();
    let state = w.fake(l.ch, |p| p.shutdown_state.clone());
    let pid = w.core.channels[l.ch].proto;
    w.withdraw(a, &net(0), 0);
    w.core.protos[pid].disabled = true;
    w.core.proto_rethink_goal(pid);
    assert_eq!(state.get(), Some((1, 1)), "networks in the table and those known by the protocol");
}

#[test]
fn garbage_collection_timer() {
    let mut w = World::new();
    let t = w.table("t", NetType::Ip4, |o| {
        o.gc_threshold = 3;
        o.gc_period = Btime::secs(100);
    });
    let a = w.source(t, "a");
    let timer = w.core.tables[t].prune_timer;
    for i in 0..3 {
        assert!(!w.core.timer_active(timer));
        w.update(a, &net(i), 0, 1);
        w.withdraw(a, &net(i), 0);
    }
    let rest = w.core.timer_remains(timer);
    assert!((Btime::secs(50)..=Btime::secs(150)).contains(&rest), "{rest:?}");
    w.core.rt_prune_timer(t);
    w.run_table(t);
    assert_eq!(w.core.tables[t].gc_counter, 0);
}

/// Memory of a table which has lost nearly all networks is not kept until the cleanup, even
/// if the last one of them stays.
#[test]
fn deserted_table() {
    let mut w = World::new();
    let t = w.table("t", NetType::Ip4, |o| (o.gc_period, o.trie) = (Btime::secs(100), Some(true)));
    let a = w.source(t, "a");
    let update = |w: &mut World, range: std::ops::Range<u32>| range.for_each(|i| w.update(a, &net(i), 0, 1));
    let memory = |w: &World| {
        let t = &w.core.tables[t];
        (t.fib.mem_size(), t.trie.as_ref().unwrap().mem_size())
    };
    update(&mut w, 0..10_000);
    let full = memory(&w);
    (100..9_999).for_each(|i| w.withdraw(a, &net(i), 0));
    w.run_table(t);
    let rest = memory(&w);
    assert!(rest.0 < full.0 / 8 && rest.1 < full.1 / 8, "{rest:?} of {full:?}");
    let tab = &w.core.tables[t];
    for i in (0..100).chain([9_999]) {
        assert!(tab.fib.find(&net(i)).is_some() && tab.trie.as_ref().unwrap().match_net(&net(i)));
    }
    // Tables of a stable size have nothing to do.
    update(&mut w, 100..200);
    w.withdraw(a, &net(5), 0);
    assert!(w.core.tables[t].prune.is_idle());
}

/// Tables follow the configuration.
#[test]
fn commit() {
    let mut w = World::new();
    w.core = Core::new(vec![&DUMMY]);
    let mut parse = |tables: &str| {
        let text = format!("router id 1; {tables} protocol dummy {{}}");
        Rc::new(w.core.config_parse_str("test", &text).unwrap())
    };
    let one = parse("ipv4 table a; ipv4 table b; ipv6 table c;");
    let two = parse("ipv4 table a { gc threshold 7; }; ipv4 table b sorted; ipv4 table c;");
    let find = |w: &World, name: &str| {
        let found: Vec<_> =
            w.core.table_order.iter().filter(|t| w.core.tables[**t].name == name).copied().collect();
        found
    };
    w.core.rt_commit(&one, None);
    let (a, b, c) = (find(&w, "a")[0], find(&w, "b")[0], find(&w, "c")[0]);
    // The second table is used by somebody.
    w.core.rt_lock_table(b);
    w.core.rt_commit(&two, Some(&one));
    assert_eq!(find(&w, "a"), [a]);
    assert_eq!(w.core.tables[a].config.opts.borrow().gc_threshold, 7);
    // A changed type needs a new table; the old one lives until it is unused.
    assert!(!w.core.tables.contains(c));
    assert_eq!((find(&w, "c").len(), find(&w, "b").len(), one.obstacles.get()), (1, 2, 1));
    assert!(w.core.tables[b].deleted.is_some());
    w.core.rt_unlock_table(b);
    assert_eq!((find(&w, "b").len(), one.obstacles.get()), (1, 0));
    assert!(w.core.tables[find(&w, "b")[0]].sorted);
    // Undo
    w.core.rt_commit(&one, Some(&two));
    assert_eq!(find(&w, "a"), [a]);
    assert!(!w.core.tables[find(&w, "b")[0]].sorted);
    assert!(one.tables.iter().all(|t| w.core.tables.contains(t.table.get())));
}

/// A withdraw may name another source than the route has, as for `aggregator`.
#[test]
fn route_with_another_source() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Optimal));
    let (first, second) = (w.src(a, 1), w.src(a, 2));
    w.core.rte_update(a, &net(0), Some(Rte::new(route(1, 1), &first)), &first);
    // Replaces the route of the first source
    w.core.rte_update(a, &net(0), Some(Rte::new(route(1, 1), &second)), &first);
    w.core.run_deferred();
    assert_eq!(w.routes(t, &net(0)), ["2 m1 192.0.2.1"]);
    assert_eq!(l.log(), ["10.0.0.0/24 1 m1 192.0.2.1", "10.0.0.0/24 2 m1 192.0.2.1"]);
    w.core.rte_update(a, &net(0), None, &second);
    assert!(w.core.tables[t].fib.is_empty());
}

/// Consequences of a queued call come before the next one, as if they were nested.
#[test]
fn order_of_queue() {
    let mut core = Core::new(vec![]);
    let log = Rc::new(RefCell::new(vec![]));
    let add = |log: &Rc<RefCell<Vec<&'static str>>>, s| {
        let log = log.clone();
        move |_: &mut Core| log.borrow_mut().push(s)
    };
    let (first, second) = (add(&log, "a1"), add(&log, "a2"));
    let a = add(&log, "a");
    core.defer(move |core| {
        a(core);
        core.defer(first);
        core.defer(second);
    });
    core.defer(add(&log, "b"));
    core.run_deferred();
    assert_eq!(*log.borrow(), ["a", "a1", "a2", "b"]);
}

#[test]
fn traces_of_table() {
    let mut w = World::new();
    let t = w.table("tab", NetType::Ip4, |o| o.debug = D_ROUTES | D_EVENTS);
    let (a, b) = (w.source(t, "a"), w.source(t, "b"));
    let ids = [a, b].map(|ch| w.src(ch, 0).global_id);
    let log = messages(|| {
        w.update(a, &net(1), 0, 3);
        w.update(b, &net(1), 0, 4);
        w.withdraw(a, &net(1), 0);
        w.core.rt_refresh_begin(t, b);
        w.core.rt_refresh_end(t, b);
        w.run_table(t);
        w.core.rt_schedule_nhu(t);
        w.run_table(t);
    });
    let expected = [
        format!("tab: best route to 10.0.1.0/24 0L {}G unicast from a", ids[0]),
        format!("tab: best route to 10.0.1.0/24 0L {}G unicast from b", ids[1]),
        "tab: no route to 10.0.1.0/24".into(),
        "tab: Pruned, 1 routes changed".into(),
        "tab: Next hops updated, 0 routes changed".into(),
    ];
    assert_eq!(log, expected);
}

/// A table may be removed while its last changes wait.
#[test]
fn removal_with_waiting_changes() {
    let mut w = World::new();
    let t = w.ip4_table();
    let a = w.source(t, "a");
    let it = w.core.rt_setup(&table_config("import", NetType::Ip4, |o| o.internal = true));
    w.core.channels[a].in_table = Some(it);
    let l = w.listener(it, RaMode::Any);
    w.postpone_announcements();
    w.update(a, &net(0), 0, 1);
    assert_eq!(w.core.tables[it].waiting.len(), 1);
    w.core.channels[a].in_table = None;
    w.stop_export(&l);
    w.core.rt_drop_internal(it);
    w.core.rt_unlock_table(it);
    assert!(!w.core.tables.contains(it));
    w.core.run_deferred();
    assert_eq!(l.log(), [""; 0]);
}

/// The length of a chain of pipes is not limited by the stack.
#[test]
fn long_chain_of_pipes() {
    const COUNT: usize = 3000;
    let mut w = World::new();
    let tables: Vec<TableId> =
        (0..=COUNT).map(|i| w.table(&format!("t{i}"), NetType::Ip4, |_| {})).collect();
    let a = w.source(tables[0], "a");
    for i in 0..COUNT {
        pipe(&mut w, &format!("p{i}"), tables[i], tables[i + 1]);
    }
    let last = w.listener(tables[COUNT], RaMode::Any);
    w.update(a, &net(0), 0, 1);
    w.core.run_deferred();
    w.withdraw(a, &net(0), 0);
    w.core.run_deferred();
    assert_eq!(last.log(), ["10.0.0.0/24 0 m1 192.0.2.0", "10.0.0.0/24 -"]);
    assert!(tables.iter().all(|t| w.core.tables[*t].fib.is_empty()));
}

/// A hook called by `run_announcements` calls it, too.
#[test]
fn nested_run_announcements() {
    let mut w = World::new();
    let tables = [0, 1].map(|i| w.table(&format!("t{i}"), NetType::Ip4, |_| {}));
    let sources = tables.map(|t| w.source(t, "a"));
    let listeners = tables.map(|t| w.listener(t, RaMode::Any));
    w.fake(listeners[0].ch, |p| p.react = Some(|core, _, _| core.run_announcements()));
    w.postpone_announcements();
    sources.iter().for_each(|ch| w.update(*ch, &net(0), 0, 1));
    w.core.run_announcements();
    assert_eq!(listeners.map(|l| l.log().len()), [1, 1]);
    w.core.run_deferred();
    assert_eq!(w.core.kept, 0);
}

/// Routes updated together: one channel is told about all of them before another one,
/// and what a protocol has postponed for itself is not overtaken.
#[test]
fn updates_together() {
    thread_local!(static LOG: RefCell<Vec<String>> = RefCell::default());
    let note = |text: String| LOG.with_borrow_mut(|l| l.push(text));
    let mut w = World::new();
    w.core.traces_routes = false;
    let t = w.ip4_table();
    let a = w.source(t, "a");
    let (first, second) = (w.listener(t, RaMode::Any), w.listener(t, RaMode::Optimal));
    w.fake(second.ch, |p| {
        p.react = Some(|core, ch, n| {
            LOG.with_borrow_mut(|l| l.push(format!("heard {n}")));
            let (pid, n) = (core.channels[ch].proto, n.clone());
            core.defer_for(pid, move |_| LOG.with_borrow_mut(|l| l.push(format!("call after {n}"))));
        })
    });
    let src = w.src(a, 0);
    for i in 0..3 {
        w.core.rte_update_later(a, net(i), Some(Rte::new(route(i, 0), &src)), src.clone());
    }
    assert!(w.core.tables[t].fib.is_empty() && first.log().is_empty());
    w.core.rte_updates_done();
    assert_eq!(w.core.tables[t].fib.len(), 3);
    assert_eq!(first.log().len(), 3);
    note("done".into());
    w.core.run_deferred();
    let expected = [
        "heard 10.0.0.0/24",
        "done",
        "call after 10.0.0.0/24",
        "heard 10.0.1.0/24",
        "call after 10.0.1.0/24",
        "heard 10.0.2.0/24",
        "call after 10.0.2.0/24",
    ];
    assert_eq!(LOG.take(), expected);

    // The same network more times, and removals
    for (i, metric) in [(0, Some(5)), (0, None), (1, None), (0, Some(6)), (7, None)] {
        let new = metric.map(|m| Rte::new(route(m, 0), &src));
        w.core.rte_update_later(a, net(i), new, src.clone());
    }
    w.core.rte_updates_done();
    w.core.run_deferred();
    assert_eq!(w.routes(t, &net(0)), ["0 m6 192.0.2.0"]);
    assert_eq!(first.log().len(), 4);
    let s = w.stats(a);
    assert_eq!((s.imp_updates_received, s.imp_withdraws_received, s.imp_withdraws_ignored), (5, 3, 1));
    assert_eq!((s.imp_routes, s.imp_updates_accepted, s.imp_withdraws_accepted), (2, 5, 2));
    // Identifiers are free again after the announcements.
    let ids = (1..10).filter(|i| w.core.tables[t].id_map.test(*i)).count();
    assert_eq!((ids, w.core.tables[t].released_ids.len()), (2, 0));
}

/// Work for everybody which a hook has postponed goes before the rest of updates
/// received together, also for other channels.
#[test]
fn common_work_between_updates_together() {
    thread_local!(static LOG: RefCell<Vec<String>> = RefCell::default());
    let mut w = World::new();
    w.core.traces_routes = false;
    let t = w.ip4_table();
    let a = w.source(t, "a");
    let (first, second) = (w.listener(t, RaMode::Any), w.listener(t, RaMode::Any));
    w.fake(first.ch, |p| {
        p.react = Some(|core, _, n| {
            LOG.with_borrow_mut(|l| l.push(format!("first {n}")));
            if *n == net(1) {
                core.defer(|_| LOG.with_borrow_mut(|l| l.push("work".into())));
            }
        })
    });
    w.fake(second.ch, |p| p.react = Some(|_, _, n| LOG.with_borrow_mut(|l| l.push(format!("second {n}")))));
    let src = w.src(a, 0);
    for i in 0..3 {
        w.core.rte_update_later(a, net(i), Some(Rte::new(route(i, 0), &src)), src.clone());
    }
    w.core.rte_updates_done();
    w.core.run_deferred();
    let log = LOG.take();
    let place = |text: &str| log.iter().position(|l| l == text).unwrap_or_else(|| panic!("{text}: {log:?}"));
    assert_eq!(log.len(), 7, "{log:?}");
    assert!(place("first 10.0.1.0/24") < place("work"));
    // Both channels must see the effects by the next update. The second
    // channel may already have heard earlier changes.
    for late in ["first 10.0.2.0/24", "second 10.0.2.0/24"] {
        assert!(place("work") < place(late), "{late}: {log:?}");
    }
}

/// Counters of a channel are right in the middle of the removal of its routes, which are
/// the only ones of their networks or not.
#[test]
fn counters_of_flushed_channel() {
    // More than what is removed in one step
    const COUNT: u32 = 8000;
    for is_traced in [true, false] {
        let mut w = World::new();
        w.core.traces_routes = is_traced;
        let t = w.ip4_table();
        let (a, b, l) = (w.source(t, "a"), w.source(t, "b"), w.listener(t, RaMode::Optimal));
        for i in 0..COUNT {
            w.update(a, &net(i), 1, 1);
            if i % 4 == 0 {
                w.update(b, &net(i), 2, i % 8);
            }
        }
        w.core.channels[a].in_keep_filtered = true;
        w.core.channels[a].in_filter = FilterRef::Reject;
        w.update(a, &net(COUNT), 1, 1);
        w.core.run_deferred();
        w.core.protos[w.core.channels[a].proto].active_channels = 1;
        w.core.channel_set_state(a, ChState::Flushing);
        let mut steps = 0;
        while w.core.channels[a].state == ChState::Flushing {
            w.core.rt_event(t);
            w.core.run_deferred();
            super::model::check_table(&w.core, t, &[a, b]);
            steps += 1;
        }
        assert!((3..1000).contains(&steps), "{steps}");
        let left = COUNT / 4;
        assert_eq!((w.stats(b).imp_routes, w.stats(b).pref_routes), (left, left));
        assert_eq!((w.core.tables[t].rt_count, l.record.borrow().known.len() as u32), (left, left));
    }
}

/// A cleanup removes one route of a network and changes another one. Channels learn
/// about it in this order, also when changes of a cleanup are announced together.
#[test]
fn cleanup_with_removed_and_changed_routes() {
    for is_traced in [true, false] {
        let mut w = World::new();
        w.core.traces_routes = is_traced;
        let t = w.ip4_table();
        let (a, b) = (w.source(t, "a"), w.source(t, "b"));
        let (best, all) = (w.listener(t, RaMode::Optimal), w.listener(t, RaMode::Any));
        for i in 0..3 {
            w.update(a, &net(i), 1, 1);
            w.update(b, &net(i), 2, 20);
        }
        w.core.run_deferred();
        best.log();
        all.log();
        w.core.rt_refresh_begin(t, a);
        w.core.rt_refresh_end(t, a);
        w.core.rt_refresh_begin(t, b);
        w.core.rt_modify_stale(t, b);
        w.run_table(t);
        for i in 0..3 {
            let expected = ["2 m20 192.0.2.2", "2 m70 192.0.2.2"].map(|r| format!("10.0.{i}.0/24 {r}"));
            let of_net = |l: &[String]| l.iter().filter(|x| x.contains(&format!("10.0.{i}.0"))).cloned().collect::<Vec<_>>();
            assert_eq!(of_net(&best.record.borrow().log), expected, "traced: {is_traced}");
            assert_eq!(w.routes(t, &net(i)), ["2 m70 192.0.2.2"]);
        }
        let ids = (1..20).filter(|i| w.core.tables[t].id_map.test(*i)).count();
        assert_eq!((ids, w.core.tables[t].released_ids.len()), (3, 0));
    }
}

/// Channels which have begun or ended the export since the last change
#[test]
fn updates_together_for_new_listeners() {
    let mut w = World::new();
    w.core.traces_routes = false;
    let t = w.ip4_table();
    let a = w.source(t, "a");
    let first = w.listener(t, RaMode::Any);
    let update_two = |w: &mut World, metric| {
        let src = w.src(a, 0);
        for i in 0..2 {
            w.core.rte_update_later(a, net(i), Some(Rte::new(route(metric, 0), &src)), src.clone());
        }
        w.core.rte_updates_done();
        w.core.run_deferred();
    };
    update_two(&mut w, 1);
    assert_eq!(first.log().len(), 2);
    let second = w.listener(t, RaMode::Any);
    w.core.run_deferred();
    second.log();
    update_two(&mut w, 2);
    assert_eq!((first.log().len(), second.log().len()), (2, 2));
    w.core.channel_set_state(first.ch, crate::channel::ChState::Flushing);
    update_two(&mut w, 3);
    assert_eq!((first.log().len(), second.log().len()), (0, 2));
}

/// The same preference in different protocols, with results of BIRD 2.20.1
#[test]
fn order_of_protocols() {
    use ProtoClassId::*;
    static DIRECT: ProtoClass = ProtoClass { id: Direct, ..DUMMY };
    static KERNEL: ProtoClass = ProtoClass { id: Kernel, ..DUMMY };
    static BGP: ProtoClass = ProtoClass { id: Bgp, ..DUMMY };
    static BABEL: ProtoClass = ProtoClass { id: Babel, ..DUMMY };
    let mut w = World::new();
    let t = w.table("t", NetType::Ip4, |o| o.sorted = true);
    for (i, class) in [&BGP, &DIRECT, &BABEL, &DUMMY, &KERNEL].into_iter().enumerate() {
        let (p, _) = w.proto(class, class.name);
        let ch = add_channel(&mut w.core, p, t, RaMode::Undef);
        w.update(ch, &net(0), i as u64, 1);
    }
    let order: Vec<_> = w.core.tables[t].find_valid(&net(0)).unwrap().routes.iter().map(|r| r.src.class.id).collect();
    assert_eq!(order, [Direct, Static, Babel, Kernel, Bgp]);
}

/// Updates of a postponed call do not wait for the next event, which may come late.
#[test]
fn updates_of_postponed_call() {
    let mut w = World::new();
    let t = w.ip4_table();
    let (a, l) = (w.source(t, "a"), w.listener(t, RaMode::Any));
    let src = w.src(a, 0);
    w.core.defer(move |core| core.rte_update_later(a, net(1), Some(Rte::new(route(1, 0), &src)), src.clone()));
    w.core.run_deferred();
    assert_eq!((w.core.tables[t].fib.len(), l.log().len()), (1, 1));
}

/// A cleanup may cause changes of another table before it announces its own ones, as when
/// it withdraws labels of removed routes. They must not get mixed.
#[test]
fn updates_during_a_cleanup() {
    let mut w = World::new();
    w.core.traces_routes = false;
    let tables = [0, 1].map(|i| w.table(&format!("t{i}"), NetType::Ip4, |_| {}));
    let sources = tables.map(|t| w.source(t, "a"));
    let listeners = tables.map(|t| w.listener(t, RaMode::Any));
    w.update(sources[0], &net(0), 0, 1);
    listeners[0].log();

    w.core.tables[tables[0]].announcing = true;
    let slot = w.core.tables[tables[0]].fib.find_slot(&net(0)).unwrap();
    w.core.rte_discard_at(tables[0], slot, 0, true);
    let src = w.src(sources[1], 0);
    for i in 1..3 {
        w.core.rte_update_later(sources[1], net(i), Some(Rte::new(route(i, 0), &src)), src.clone());
    }
    w.core.rte_updates_done();
    assert_eq!((listeners[0].log().len(), listeners[1].log().len()), (0, 2));
    w.core.tables[tables[0]].announcing = false;
    w.core.announce_recorded(tables[0]);
    assert_eq!((listeners[0].log().len(), listeners[1].log().len()), (1, 0));
}

/// Lists of waiting changes do not keep their memory after a peak.
#[test]
fn memory_of_waiting_changes() {
    const COUNT: u32 = 20_000;
    let mut w = World::new();
    w.core.traces_routes = false;
    let t = w.ip4_table();
    let (a, _l) = (w.source(t, "a"), w.listener(t, RaMode::Any));
    for new in [true, false] {
        w.postpone_announcements();
        for i in 0..COUNT {
            if new { w.update(a, &net(i), 0, 1) } else { w.withdraw(a, &net(i), 0) }
        }
        assert_eq!(w.core.tables[t].waiting.len() as u32, COUNT);
        w.core.run_deferred();
    }
    // One network with many routes, all removed by a cleanup
    (0..3000).for_each(|i| w.update(a, &net(0), i, 1));
    w.core.run_deferred();
    w.core.rt_refresh_begin(t, a);
    w.core.rt_refresh_end(t, a);
    w.run_table(t);
    assert!(w.core.tables[t].fib.is_empty());
    let tab = &w.core.tables[t];
    let kept = [tab.waiting.capacity(), tab.released_ids.capacity(), w.core.deferred.capacity(), w.core.unfinished.capacity()];
    assert!(kept.iter().all(|c| *c <= 1024), "{kept:?}");
    assert!(w.core.batch.kept() <= 2048, "{}", w.core.batch.kept());
}

/// Two channels are fed at the same time, and the first one is a pipe which fills the table
/// of the second one. It hears about every route once.
#[test]
fn feeds_of_connected_tables() {
    const COUNT: u32 = 2000;
    let mut w = World::new();
    let [t1, t2] = ["t1", "t2"].map(|name| w.table(name, NetType::Ip4, |_| {}));
    let a = w.source(t1, "a");
    (0..COUNT).for_each(|i| w.update(a, &net(i), 0, 1));
    let (p, _) = w.proto(&PIPE, "pipe");
    let chans = [t1, t2].map(|t| add_channel(&mut w.core, p, t, RaMode::Any));
    w.fake(chans[0], |p| p.peers = vec![(chans[0], chans[1])]);
    let (q, record) = w.proto(&FAKE, "listener");
    let last = Listener { ch: add_channel(&mut w.core, q, t2, RaMode::Any), record };
    let first = Listener { ch: chans[0], record: Default::default() };
    [&first, &last].iter().for_each(|l| w.start_export(l));
    while w.core.channels[first.ch].export_state == ExportState::Feeding {
        w.feed(&first);
        if w.core.channels[last.ch].export_state == ExportState::Feeding {
            w.feed(&last);
        }
    }
    w.finish_feed(&last);
    assert_eq!(last.record.borrow().known.len() as u32, COUNT);
    // Those of its first run come twice, as in the original.
    assert!(last.log().len() as u32 <= COUNT + 256 + 16);
}

/// A route may be replaced by one from another source, as `aggregator` does. Receivers of all
/// routes forget the old one.
#[test]
fn replaced_by_another_source() {
    for way in 0..3 {
        let mut w = World::new();
        let t = w.ip4_table();
        let (a, l, best) = (w.source(t, "a"), w.listener(t, RaMode::Any), w.listener(t, RaMode::Optimal));
        w.update(a, &net(0), 1, 4);
        w.update(a, &net(1), 1, 4);
        let (old, new) = (w.src(a, 1), w.src(a, 2));
        let route = Rte::new(route(6, 2), &new);
        match way {
            0 => w.core.rte_update(a, &net(0), Some(route), &old),
            1 => {
                // Two of them are announced together.
                w.core.rte_update_later(a, net(0), Some(route.clone()), old.clone());
                w.core.rte_update_later(a, net(1), Some(route), old.clone());
                w.core.rte_updates_done();
            }
            _ => {
                w.postpone_announcements();
                w.core.rte_update(a, &net(0), Some(route), &old);
                w.core.run_deferred();
            }
        }
        let known = |l: &Listener| -> Vec<u64> {
            let r = l.record.borrow();
            r.known.keys().filter(|(n, _)| *n == net(0).to_string()).map(|(_, id)| *id).collect()
        };
        assert_eq!((known(&l), known(&best)), (vec![2], vec![0]), "way {way}");
        assert_eq!(w.core.channels[l.ch].stats.exp_routes, 2);
        w.core.rte_update(a, &net(0), None, &new);
        w.core.run_deferred();
        assert!(known(&l).is_empty() && known(&best).is_empty());
        // A withdrawal is not lost among other changes for those who know just the best route.
        assert_eq!(best.log().iter().filter(|x| x.starts_with("10.0.0.0/24")).count(), 3);
    }
}

/// RFC 4271 9.1.3: routes which the kernel has refused are kept from channels which do not want
/// them, until they are installed.
#[test]
fn routes_refused_by_the_kernel() {
    for mode in [RaMode::Optimal, RaMode::Any, RaMode::Accepted, RaMode::Merged] {
        let mut w = World::new();
        let t = w.table("master4", NetType::Ip4, |o| o.sorted = mode == RaMode::Accepted);
        let a = w.source(t, "a");
        let [k1, k2] = ["k1", "k2"].map(|name| w.proto(&FAKE, name).0);
        let (kernel, bgp) = (w.listener(t, RaMode::Optimal), w.listener(t, mode));
        w.core.channels[bgp.ch].rt.needs_installed = true;
        let n = net(1);
        let count = if mode == RaMode::Any { 2 } else { 1 };
        let known = |l: &Listener| l.record.borrow().known.len();
        w.update(a, &n, 0, 1);
        w.update(a, &n, 1, 3);
        assert_eq!((known(&kernel), known(&bgp)), (1, count));
        w.core.rt_set_refused(t, &n, k1, true);
        w.run_table(t);
        assert_eq!((known(&kernel), known(&bgp)), (1, 0), "{mode:?}");
        // A new version may be refused as well.
        w.update(a, &n, 0, 2);
        assert_eq!((known(&kernel), known(&bgp)), (1, 0));
        assert_eq!(w.stats(bgp.ch).exp_routes, 0);
        // One of two kernel tables is not enough.
        w.core.rt_set_refused(t, &n, k2, true);
        w.core.rt_set_refused(t, &n, k1, false);
        w.run_table(t);
        assert_eq!(known(&bgp), 0);
        bgp.log();
        w.core.rt_forget_refused(t, k2);
        w.run_table(t);
        assert_eq!((known(&bgp), bgp.log().len()), (count, count), "{mode:?}");
        // Nobody hears about something which has changed for a moment.
        w.core.rt_set_refused(t, &n, k1, true);
        w.core.rt_set_refused(t, &n, k1, false);
        w.run_table(t);
        assert_eq!(bgp.log(), [""; 0]);
        w.core.rt_set_refused(t, &n, k1, true);
        w.withdraw(a, &n, 0);
        w.withdraw(a, &n, 1);
        w.core.rt_set_refused(t, &n, k1, false);
        w.run_table(t);
        assert_eq!((known(&bgp), w.stats(bgp.ch).exp_routes), (0, 0));
        assert!(!w.core.rt_has_refused(t));
    }
}

/// The answer of the kernel comes after other changes made in the same step.
#[test]
fn late_refusal() {
    let mut w = World::new();
    let t = w.table("master4", NetType::Ip4, |_| {});
    let a = w.source(t, "a");
    let kernel = w.listener(t, RaMode::Optimal);
    // There is no connection to the kernel, so all requests fail.
    let install = |w: &mut World, n: &NetAddr| {
        let id = w.core.tables[t].fib.find(n).unwrap().routes[0].id;
        let route = Route::new(n.clone(), 254);
        let request = route.install_request(RouteOp::Add);
        let r = InstalledRoute {
            accepted: Default::default(),
            id,
            net: n.clone(),
            channel: kernel.ch,
            retry: None,
        };
        w.core.krt_request_later(request, Some(Accepted::Route(r)), false);
        id
    };
    let is_refused = |w: &World, n: &NetAddr| w.core.tables[t].refused.contains(n);
    w.update(a, &net(1), 0, 1);
    install(&mut w, &net(1));
    log_capture(|| w.core.krt_flush());
    assert!(is_refused(&w, &net(1)));
    w.core.rt_set_refused(t, &net(1), w.core.channels[kernel.ch].proto, false);

    // The route is gone before the answer. Another one gets its identifier.
    let id = install(&mut w, &net(1));
    w.withdraw(a, &net(1), 0);
    w.update(a, &net(2), 0, 1);
    assert_eq!(install(&mut w, &net(2)), id);
    log_capture(|| w.core.krt_flush());
    assert_eq!([1, 2].map(|i| is_refused(&w, &net(i))), [false, true]);
    // An old success cannot confirm the reused ID, or clear a refusal
    // belonging to the current winner of the same prefix.
    let stale =
        InstalledRoute { accepted: Default::default(), id, net: net(1), channel: kernel.ch, retry: None };
    w.update(a, &net(1), 0, 2);
    let by = w.core.channels[kernel.ch].proto;
    w.core.rt_set_refused(t, &net(1), by, true);
    w.core.rt_note_installation(&stale, false);
    assert!(is_refused(&w, &net(1)));
    assert!(!stale.accepted.borrow().test(id));
    w.core.rt_set_refused(t, &net(1), by, false);
    // Nothing is remembered when the last one is gone.
    w.core.rt_set_refused(t, &net(2), w.core.channels[kernel.ch].proto, false);
    assert!(!w.core.rt_has_refused(t));
}
