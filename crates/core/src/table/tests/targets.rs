//! Channels told by route targets have to know the same, in the same order and with the same
//! statistics as when their protocols are asked about each change.

use super::model::Random;
use super::*;
use crate::attrs::{EaType, EaVal, Eattr, EA_BGP_EXT_COMMUNITY};
use crate::channel::ChannelStats;

thread_local! {
    /// Channels in the order in which they were told
    static TOLD: RefCell<Vec<u32>> = const { RefCell::new(vec![]) };
}

const TARGETS: u32 = 8;

fn random_targets(rnd: &mut Random) -> Vec<u64> {
    (0..rnd.below(4)).map(|_| rnd.below(TARGETS) as u64).collect()
}

struct Vrfs {
    w: World,
    t: TableId,
    listeners: Vec<Listener>,
    /// The core knows targets of channels.
    is_indexed: bool,
}

impl Vrfs {
    fn new(modes: &[RaMode], is_indexed: bool) -> Vrfs {
        let mut w = World::new();
        w.core.traces_routes = false;
        let t = w.ip4_table();
        let listeners: Vec<_> = modes.iter().map(|m| w.listener(t, *m)).collect();
        for l in &listeners {
            w.fake(l.ch, |p| p.react = Some(|_, ch, _| TOLD.with_borrow_mut(|t| t.push(ch.index()))));
        }
        TOLD.take();
        Vrfs { w, t, listeners, is_indexed }
    }
    fn want(&mut self, i: usize, targets: Option<Vec<(u64, u64)>>) {
        let ch = self.listeners[i].ch;
        self.w.fake(ch, |p| p.targets = targets.clone());
        if self.is_indexed {
            self.w.core.channel_want_targets(ch, targets.map(Rc::from));
        } else {
            self.w.core.channel_request_feeding(ch);
        }
    }
    fn update(&mut self, ch: ChannelId, i: u32, id: u64, new: Option<(u32, Vec<u64>)>) {
        let src = self.w.src(ch, id);
        let new = new.map(|(metric, targets)| {
            let mut a = route(metric, id as u32);
            let value = EaVal::from(crate::sets::from_iter(targets));
            a.eattrs.set(Eattr::new(EA_BGP_EXT_COMMUNITY, 0, EaType::EcSet, value));
            Rte::new(a, &src)
        });
        self.w.core.rte_update_later(ch, net(i), new, src);
    }
    fn is_told_by_targets(&mut self, i: usize) -> bool {
        let ch = self.listeners[i].ch;
        self.w.core.rt_listeners(self.t).items.iter().any(|l| l.ch == ch && l.by_targets)
    }
    fn stats(&self) -> Vec<ChannelStats> {
        self.listeners.iter().map(|l| self.w.core.channel_stats(l.ch)).collect()
    }
}

/// Returns what was announced, in the order of announcements, and statistics.
fn random_targets_and_changes(seed: u64, is_indexed: bool) -> (Vec<u32>, Vec<Vec<String>>, Vec<String>) {
    const NETS: u32 = 40;
    let mut rnd = Random(seed);
    let modes = [RaMode::Any, RaMode::Optimal, RaMode::Any, RaMode::Any, RaMode::Optimal, RaMode::Any];
    let mut v = Vrfs::new(&modes, is_indexed);
    let sources = [v.w.source(v.t, "a"), v.w.source(v.t, "b")];
    let (mut stats, mut used) = (vec![], 0);
    // The last channel wants everything.
    for i in 0..modes.len() - 1 {
        v.want(i, Some(random_targets(&mut rnd).into_iter().map(|t| (t, t)).collect()));
        v.w.finish_feed(&v.listeners[i]);
    }
    for step in 0..3000 {
        let i = rnd.below(modes.len() as u32) as usize;
        let state = v.w.core.channels[v.listeners[i].ch].export_state;
        match rnd.below(100) {
            0..74 => {
                let new = (rnd.below(3) > 0).then(|| (rnd.below(4), random_targets(&mut rnd)));
                let id = rnd.below(4);
                v.update(sources[id as usize / 2], rnd.below(NETS), id as u64, new);
            }
            74..82 => {
                v.w.core.rte_updates_done();
                v.w.core.run_deferred();
            }
            82..85 => v.w.postpone_announcements(),
            85..86 if i < modes.len() - 1 => {
                let to = |from: u64, rnd: &mut Random| if rnd.below(4) == 0 { from + 1 } else { from };
                let targets = random_targets(&mut rnd).into_iter().map(|t| (t, to(t, &mut rnd))).collect();
                v.w.core.rte_updates_done();
                v.w.core.run_deferred();
                v.want(i, Some(targets));
            }
            86..87 if state != ExportState::Down => v.w.stop_export(&v.listeners[i]),
            87..90 if state == ExportState::Down => v.w.start_export(&v.listeners[i]),
            90.. if state == ExportState::Feeding => v.w.feed(&v.listeners[i]),
            _ => {}
        }
        if step % 100 == 0 {
            v.w.core.rte_updates_done();
            v.w.core.run_deferred();
            used += (0..modes.len() - 1).any(|i| v.is_told_by_targets(i)) as u32;
            stats.extend(v.stats().iter().map(|s| format!("{s:?}")));
        }
    }
    v.w.core.rte_updates_done();
    v.w.core.run_deferred();
    if is_indexed {
        assert!(used > 20, "the index was used only {used} times of 30");
    }
    stats.extend(v.stats().iter().map(|s| format!("{s:?}")));
    (TOLD.take(), v.listeners.iter().map(Listener::log).collect(), stats)
}

#[test]
fn same_announcements_with_index_of_targets() {
    for seed in 0..12 {
        let [plain, indexed] = [false, true].map(|is_indexed| random_targets_and_changes(seed, is_indexed));
        assert!(plain.0.len() > 1000);
        assert_eq!(plain.1, indexed.1, "announcements, {seed}");
        assert_eq!(plain.0, indexed.0, "order of channels, {seed}");
        assert_eq!(plain.2, indexed.2, "statistics, {seed}");
    }
}

/// A route replaced by one from another source is a withdrawal and an update for channels which
/// get all routes, also when they are not told about it.
#[test]
fn statistics_with_another_source() {
    let stats = [false, true].map(|is_indexed| {
        let mut v = Vrfs::new(&[RaMode::Any, RaMode::Optimal, RaMode::Any], is_indexed);
        let a = v.w.source(v.t, "a");
        for i in 0..2 {
            v.want(i, Some(vec![(1, 1)]));
            v.w.finish_feed(&v.listeners[i]);
        }
        v.update(a, 1, 0, Some((1, vec![2])));
        v.w.core.rte_updates_done();
        let [old, new] = [0, 1].map(|id| v.w.src(a, id));
        v.w.core.rte_update(a, &net(1), Some(Rte::new(route(2, 1), &new)), &old);
        v.stats().iter().map(|s| (s.exp_updates_received, s.exp_withdraws_received)).collect::<Vec<_>>()
    });
    assert_eq!(stats, [vec![(2, 1), (2, 0), (2, 1)], vec![(2, 1), (2, 0), (2, 1)]]);
}

/// The protocol is not asked about routes without its targets, but it is until its feed is
/// finished, about all routes when some of them are traced, and with intervals of targets.
#[test]
fn channels_told_by_targets() {
    let mut v = Vrfs::new(&[RaMode::Any, RaMode::Any], true);
    let a = v.w.source(v.t, "a");
    v.want(0, Some(vec![(1, 1)]));
    assert!(!v.is_told_by_targets(0));
    v.w.finish_feed(&v.listeners[0]);
    assert!(v.is_told_by_targets(0) && !v.is_told_by_targets(1));

    let asked = |v: &mut Vrfs, targets: Vec<u64>| {
        let ch = v.listeners[0].ch;
        v.w.fake(ch, |p| p.asked = 0);
        v.update(a, 1, 0, Some((1, targets)));
        v.w.core.rte_updates_done();
        v.w.core.run_deferred();
        v.w.fake(ch, |p| p.asked)
    };
    assert_eq!((asked(&mut v, vec![2]), asked(&mut v, vec![1, 2])), (0, 1));
    // The withdrawal of the exported route is announced.
    assert_eq!(asked(&mut v, vec![3]), 1);
    assert_eq!(v.listeners[0].log().len(), 2);
    let s = v.stats()[0];
    assert_eq!((s.exp_updates_received, s.exp_updates_rejected, s.exp_updates_accepted), (3, 2, 1));

    v.w.core.traces_routes = true;
    assert_eq!(asked(&mut v, vec![2]), 1);
    v.w.core.traces_routes = false;
    v.want(0, Some(vec![(1, 1), (3, 5)]));
    v.w.finish_feed(&v.listeners[0]);
    assert!(!v.is_told_by_targets(0));
    assert_eq!(asked(&mut v, vec![4]), 1);
    assert_eq!(v.listeners[0].log().len(), 1);
}
