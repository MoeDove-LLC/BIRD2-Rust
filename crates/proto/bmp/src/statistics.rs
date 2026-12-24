//! Periodic reports: RFC 7854 4.8, RFC 8671 6.2, RFC 9972.

use crate::message;
use crate::monitor::Source;
use crate::Bmp;
use bird_core::prelude::*;

impl Bmp {
    /// Apply the option `statistics interval`.
    pub(crate) fn start_statistics(&self, core: &mut Core) {
        let interval = Btime::secs(self.config().statistics_interval.into());
        core.timer_stop(self.statistics_timer);
        core.timer_set_recurrent(self.statistics_timer, interval);
        if interval != Btime::ZERO && self.conn.is_established() {
            core.timer_start(self.statistics_timer, interval);
        }
    }

    pub(crate) fn report_statistics(&mut self, core: &mut Core) {
        let now = core.now_real();
        for pid in self.peers.keys().copied().collect::<Vec<_>>() {
            let p = &self.peers[&pid];
            let channels: Vec<_> = p
                .channels
                .iter()
                .filter_map(|(ch, afi)| Some((*afi, core.channels.get(*ch)?, *ch)))
                .collect();
            // Received routes are known all when there is an import table, otherwise
            // without those refused by the import filter and not kept.
            let accepted = |c: &Channel| c.stats.imp_routes + c.stats.damp_routes;
            let received = |c: &Channel| match c.in_table.and_then(|t| core.tables.get(t)) {
                Some(t) => t.rt_count,
                None => accepted(c) + c.stats.filt_routes,
            };
            // Number of routes in the view of candidates for export
            let candidates = |ch: ChannelId| {
                let mut monitors = p.streams.iter().filter(|(_, key)| *key == ch).map(|(m, _)| m);
                let m = monitors
                    .find(|m| self.monitors.get(*m).is_some_and(|m| m.source == Source::Candidates))?;
                core.channels.get(*m).map(|c| c.stats.exp_routes)
            };
            message::statistics(&mut self.message, &p.id, now, |s| {
                let total = |f: &dyn Fn(&Channel) -> u32| -> u64 {
                    channels.iter().map(|(_, c, _)| u64::from(f(c))).sum()
                };
                let sum = |f: fn(&ChannelStats) -> u32| total(&|c| f(&c.stats));
                let counter = |f| sum(f) as u32;
                // Rejected prefixes, duplicate advertisements and withdrawals
                s.counter(0, counter(|s| s.imp_updates_filtered));
                s.counter(1, counter(|s| s.imp_updates_ignored));
                s.counter(2, counter(|s| s.imp_withdraws_ignored));
                // Routes in Adj-RIBs-In, in Loc-RIB, both also by families. The first
                // number has another type for the same.
                s.gauge(7, total(&received));
                s.gauge(18, total(&received));
                s.gauge(8, sum(|s| s.pref_routes));
                for (afi, c, _) in &channels {
                    s.family_gauge(9, *afi, received(c).into());
                    s.family_gauge(19, *afi, received(c).into());
                    s.family_gauge(10, *afi, c.stats.pref_routes.into());
                }
                // Routes in Adj-RIB-Out before and after the filter
                let before: Vec<_> =
                    channels.iter().filter_map(|(afi, _, ch)| Some((*afi, candidates(*ch)?))).collect();
                if !before.is_empty() {
                    s.gauge(14, before.iter().map(|(_, n)| u64::from(*n)).sum());
                    before.iter().for_each(|(afi, n)| s.family_gauge(16, *afi, (*n).into()));
                }
                s.gauge(15, sum(|s| s.exp_routes));
                s.gauge(20, total(&accepted));
                for (afi, c, _) in &channels {
                    s.family_gauge(17, *afi, c.stats.exp_routes.into());
                    s.family_gauge(21, *afi, accepted(c).into());
                    if c.in_keep_filtered || c.in_table.is_some() {
                        s.family_gauge(22, *afi, received(c).saturating_sub(accepted(c)).into());
                    }
                    if c.damping.is_some() {
                        s.family_gauge(26, *afi, c.stats.damp_routes.into());
                    }
                }
            });
            self.send(core);
        }
        for i in 0..self.instances.len() {
            let i = &self.instances[i];
            let count = |ch: &ChannelId| core.channels.get(*ch).map_or(0, |c| u64::from(c.stats.exp_routes));
            message::statistics(&mut self.message, &i.peer, now, |s| {
                s.gauge(8, i.monitors.iter().map(count).sum());
                for (f, ch) in i.families.iter().zip(&i.monitors) {
                    s.family_gauge(10, f.afi, count(ch));
                }
            });
            self.send(core);
        }
    }
}
