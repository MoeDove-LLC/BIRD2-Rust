//! Random changes of routes and channels compared with a simple model: when the
//! work is done, every protocol has to know exactly what follows from the
//! content of the table. The fake protocol checks also each single announcement.

use super::*;

/// Deterministic sequence of numbers (splitmix64).
pub(super) struct Random(pub(super) u64);
impl Random {
    pub(super) fn below(&mut self, max: u32) -> u32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % max as u64) as u32
    }
}

/// What a protocol should know about the table.
fn expected(core: &Core, t: TableId, c: &Channel, only_even: bool) -> Known {
    let mode = c.ra_mode;
    let mut known = Known::new();
    let is_ok = |r: &&Rte| !only_even || r.attrs.igp_metric.is_multiple_of(2);
    let is_known = |n: &&Net| !(c.rt.needs_installed && core.tables[t].refused.contains(&n.addr));
    for net in core.tables[t].fib.iter().filter(is_known) {
        let n = net.addr.to_string();
        let best = net.valid().next();
        match mode.for_net(&net.addr) {
            RaMode::Undef | RaMode::Flood => {}
            RaMode::Optimal => {
                known.extend(best.filter(is_ok).map(|r| ((n, 0), describe(r))));
            }
            RaMode::Any => {
                let hears = |r: &&Rte| r.is_valid() || c.rt.hears_unresolved && r.is_unresolved();
                let routes = net.routes.iter().filter(hears).filter(is_ok);
                known.extend(routes.map(|r| ((n.clone(), r.src.private_id), describe(r))))
            }
            RaMode::Accepted => {
                known.extend(net.valid().find(is_ok).map(|r| ((n, 0), describe(r))));
            }
            RaMode::Merged => {
                let Some(best) = best.filter(is_ok) else { continue };
                let is_same =
                    |r: &&Rte| r.attrs.igp_metric == best.attrs.igp_metric && r.attrs.dest == best.attrs.dest;
                let same = net.valid().filter(is_same).flat_map(|r| &r.attrs.nh);
                let mut gws: Vec<IpAddr> = same.map(|nh| nh.gw).collect();
                gws.sort();
                gws.dedup();
                let gws: Vec<String> = gws.iter().map(|g| g.to_string()).collect();
                let text = format!("{} m{} {}", best.src.private_id, best.attrs.igp_metric, gws.join("+"));
                known.insert((n, 0), text);
            }
        }
    }
    known
}

pub(super) fn check_table(core: &Core, t: TableId, sources: &[ChannelId]) {
    let tab = &core.tables[t];
    let count =
        |f: &dyn Fn(&Rte) -> bool| tab.fib.iter().flat_map(|n| &n.routes).filter(|r| f(r)).count() as u32;
    for net in tab.fib.iter() {
        let valid: Vec<&Rte> = net.valid().collect();
        assert!(!net.routes.is_empty(), "empty network");
        assert!(net.routes.iter().skip(valid.len()).all(|r| !r.is_valid()), "invalid routes are not at the end");
        for (i, r) in valid.iter().enumerate().skip(1) {
            let better_than = if tab.sorted { i - 1 } else { 0 };
            assert!(!rte_better(core, &net.addr, r, Some(valid[better_than])), "wrong order of routes");
        }
    }
    let mut ids: Vec<u32> = tab.fib.iter().flat_map(|n| &n.routes).map(|r| r.id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len() as u32, tab.rt_count, "count or identifiers of routes");
    assert!(tab.waiting.is_empty());
    assert!(ids.iter().all(|id| tab.id_map.test(*id)));
    // No identifier has been lost: all lower than the first free one are used.
    let used = ids.iter().take_while(|id| **id < tab.id_map.first_zero()).count() as u32;
    assert_eq!(used + 1, tab.id_map.first_zero());

    for ch in sources {
        let s = core.channels[*ch].stats;
        assert_eq!(s.imp_routes, count(&|r| r.sender == *ch && r.is_imported()));
        assert_eq!(s.unresolved_routes, count(&|r| r.sender == *ch && r.is_unresolved()));
        assert_eq!(s.filt_routes, count(&|r| r.sender == *ch && r.is_filtered()));
        let best = tab.fib.iter().filter_map(|n| n.best()).filter(|r| r.sender == *ch).count();
        assert_eq!(s.pref_routes as usize, best);
    }
}

pub(super) fn check_listener(core: &Core, t: TableId, l: &Listener, only_even: bool) {
    let c = &core.channels[l.ch];
    let rec = l.record.borrow();
    if c.export_state == ExportState::Ready {
        let mut want = expected(core, t, c, only_even);
        // The aggregator, the only source with this number, refuses its own routes.
        let is_aggregator = core.rt_find_source(c.proto, DERIVED).is_some();
        want.retain(|_, r| !(is_aggregator && r.starts_with(&format!("{DERIVED} "))));
        for (k, v) in &want {
            assert_eq!(rec.known.get(k), Some(v), "{k:?} in mode {:?}", c.ra_mode);
        }
        assert_eq!(rec.known.len(), want.len(), "surplus routes in mode {:?}", c.ra_mode);
    }
    assert_eq!(c.stats.exp_routes as usize, rec.known.len());
}

/// Routes of four protocols in one table change while channels of all modes
/// start and stop their export and are fed again.
fn random_changes(sorted: bool, seed: u64) {
    // More than one run of a feed can process.
    const NETS: u32 = 600;
    let mut rnd = Random(seed);
    let mut w = World::new();
    let t = w.table("master4", NetType::Ip4, |o| {
        o.sorted = sorted;
        o.trie = Some(true);
    });
    let sources: Vec<ChannelId> = (0..4).map(|i| w.source(t, &format!("source{i}"))).collect();
    for ch in &sources {
        w.core.channels[*ch].in_keep_filtered = true;
    }
    let mut listeners = vec![];
    for mode in [RaMode::Optimal, RaMode::Any, RaMode::Accepted, RaMode::Merged] {
        if mode == RaMode::Accepted && !sorted {
            continue;
        }
        for only_even in [false, true] {
            let l = w.listener(t, mode);
            w.fake(l.ch, |p| p.only_even = only_even);
            w.core.channels[l.ch].compares = mode == RaMode::Merged || only_even;
            w.core.channels[l.ch].rt.needs_installed = listeners.len() % 2 == 1;
            listeners.push((l, only_even));
            // The kernel refuses routes to some networks.
            let l = w.listener(t, mode);
            w.core.channels[l.ch].rt.needs_installed = true;
            listeners.push((l, false));
        }
    }

    // Every change of one half of networks causes a change in the other one.
    let aggregator = w.listener(t, RaMode::Optimal);
    let derive = |n: &NetAddr| match n {
        NetAddr::Ip4 { prefix, .. } if (prefix.0 >> 8 & 0xffff) < NETS / 2 => {
            Some(net((prefix.0 >> 8 & 0xffff) + NETS / 2))
        }
        _ => None,
    };
    w.fake(aggregator.ch, |p| p.derive = Some(derive));

    for _ in 0..25 {
        for _ in 0..800 {
            let ch = sources[rnd.below(4) as usize];
            // Some networks change often, even several times before the
            // announcement of the first change.
            let n = match rnd.below(4) {
                0 | 1 => net(rnd.below(NETS)),
                2 => net(rnd.below(5)),
                _ => net(rnd.below(5) + NETS / 2),
            };
            let id = rnd.below(3) as u64;
            let i = rnd.below(listeners.len() as u32) as usize;
            let state = w.core.channels[listeners[i].0.ch].export_state;
            if rnd.below(12) == 0 {
                let by = w.core.channels[sources[rnd.below(2) as usize]].proto;
                w.core.rt_set_refused(t, &n, by, rnd.below(2) == 0);
            }
            match rnd.below(100) {
                0..50 => w.update(ch, &n, id * 10 + ch.index() as u64, rnd.below(6)),
                50..80 => w.withdraw(ch, &n, id * 10 + ch.index() as u64),
                80..86 => {
                    w.core.channels[ch].in_filter = FilterRef::Reject;
                    w.update(ch, &n, id * 10 + ch.index() as u64, rnd.below(6));
                    w.core.channels[ch].in_filter = FilterRef::Accept;
                }
                86..88 => w.core.run_deferred(),
                88..90 => w.postpone_announcements(),
                90..92 if state != ExportState::Down => w.stop_export(&listeners[i].0),
                92..95 if state == ExportState::Down => w.start_export(&listeners[i].0),
                95..96 if state == ExportState::Ready => {
                    w.core.channel_set_export_state(listeners[i].0.ch, ExportState::Feeding);
                    w.core.channels[listeners[i].0.ch].refeeding = true;
                }
                96.. if state == ExportState::Feeding => w.feed(&listeners[i].0),
                _ => {}
            }
        }
        w.run_table(t);
        for (l, only_even) in &listeners {
            w.finish_feed(l);
            check_listener(&w.core, t, l, *only_even);
        }
        check_listener(&w.core, t, &aggregator, false);
        check_table(&w.core, t, &sources);
    }

    // Everything disappears.
    for i in 0..NETS {
        for ch in &sources {
            for id in 0..3 {
                w.withdraw(*ch, &net(i), id * 10 + ch.index() as u64);
            }
        }
    }
    w.core.run_deferred();
    assert!(w.core.tables[t].fib.is_empty() && w.core.tables[t].trie.as_ref().unwrap().is_empty());
    assert_eq!(w.core.tables[t].id_map.first_zero(), 1);
    for (l, _) in &listeners {
        assert!(l.record.borrow().known.is_empty());
    }
}

#[test]
fn changes_in_common_table() {
    (0..2).for_each(|seed| random_changes(false, seed));
}
#[test]
fn changes_in_sorted_table() {
    (0..2).for_each(|seed| random_changes(true, 100 + seed));
}

/// Connect two tables by a pipe.
pub(super) fn pipe(w: &mut World, name: &str, a: TableId, b: TableId) -> [ChannelId; 2] {
    let (p, _) = w.proto(&PIPE, name);
    let chans = [a, b].map(|t| add_channel(&mut w.core, p, t, RaMode::Any));
    w.fake(chans[0], |p| p.peers = vec![(chans[0], chans[1]), (chans[1], chans[0])]);
    for ch in chans {
        let l = Listener { ch, record: Default::default() };
        w.start_export(&l);
        w.finish_feed(&l);
    }
    chans
}

/// All networks with sources and metrics of their routes.
fn content(core: &Core, t: TableId) -> Vec<String> {
    let nets = core.tables[t].fib.iter();
    let mut list: Vec<String> =
        nets.flat_map(|n| n.routes.iter().map(|r| format!("{} {}", n.addr, describe(r)))).collect();
    list.sort();
    list
}

/// Changes pass through chains, cycles and parallel pipes. They reach all tables
/// and do not circulate.
#[test]
fn changes_through_pipes() {
    for (seed, links) in [
        &[(0, 1), (1, 2)][..],
        &[(0, 1), (0, 1)],
        &[(0, 1), (1, 2), (2, 0)],
        &[(0, 1), (1, 2), (2, 3), (3, 0), (0, 2)],
        &[(0, 1), (1, 2), (2, 3), (3, 1)],
        &[(2, 3), (1, 3), (1, 2), (0, 3), (0, 2), (0, 1)],
    ]
    .iter()
    .enumerate()
    {
        let mut rnd = Random(seed as u64);
        let mut w = World::new();
        let tables = [0, 1, 2, 3].map(|i| w.table(&format!("t{i}"), NetType::Ip4, |_| {}));
        let (sources, messages) = crate::log::log_capture(|| {
            for (i, (a, b)) in links.iter().enumerate() {
                pipe(&mut w, &format!("pipe{i}"), tables[*a], tables[*b]);
            }
            let sources = [w.source(tables[0], "a"), w.source(tables[0], "b")];
            for _ in 0..300 {
                for _ in 0..rnd.below(30) {
                    let (i, n) = (rnd.below(2) as usize, net(rnd.below(3)));
                    if rnd.below(10) == 0 {
                        w.postpone_announcements();
                    }
                    if rnd.below(3) < 2 {
                        w.update(sources[i], &n, i as u64, rnd.below(5));
                    } else {
                        w.withdraw(sources[i], &n, i as u64);
                    }
                }
                w.core.run_deferred();
                let first = content(&w.core, tables[0]);
                let last = links.iter().map(|l| l.0.max(l.1)).max().unwrap();
                for t in &tables[1..=last] {
                    assert_eq!(content(&w.core, *t), first, "{links:?}");
                }
            }
            sources
        });
        assert!(messages.iter().all(|m| m.1.starts_with("Pipe ")), "{messages:?}");
        for i in 0..4 {
            w.withdraw(sources[0], &net(i), 0);
            w.withdraw(sources[1], &net(i), 1);
        }
        w.core.run_deferred();
        assert!(tables.iter().all(|t| w.core.tables[*t].fib.is_empty()));
    }
}
