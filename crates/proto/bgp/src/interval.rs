//! Minimum route advertisement interval, RFC 4271 9.2.1.1: the channel option
//! `advertisement interval`, which BIRD 2.20 does not have.
//!
//! Announcements are sent in rounds. A round lasts until the queue is empty; the
//! next one starts when the interval has passed since. Meanwhile changes are
//! collected in the queue, where just the last state of a network is kept.
//! Withdrawals never wait, and neither does a feed, so the initial transfer and its
//! end mark are not delayed.

use crate::proto::{BgpProto, FeedState};
use bird_core::channel::ExportState;
use bird_core::prelude::*;
use bird_core::sys::random::random_upto;

/// State of the interval in a channel.
#[derive(Default)]
pub(crate) struct Advertising {
    timer: TimerId,
    /// The next round starts at this time.
    next: Btime,
    /// Something was announced in this round.
    has_sent: bool,
}
#[cfg(test)]
impl Advertising {
    pub fn timer(&self) -> TimerId {
        self.timer
    }
}

impl BgpProto {
    fn is_limited(&self, core: &Core, i: usize) -> bool {
        let c = &self.channels[i];
        !c.conf.adv_interval.is_zero()
            && c.feed_state == FeedState::None
            && core.channels[c.id].export_state != ExportState::Feeding
    }
    /// Is it too early to announce networks? The channel is scheduled again then
    /// when the time comes.
    pub(crate) fn announcements_wait(&mut self, core: &mut Core, i: usize) -> bool {
        let next = self.channels[i].advertising.next;
        if core.now() >= next || !self.is_limited(core, i) {
            return false;
        }
        if self.channels[i].advertising.timer == TimerId::NONE {
            let afi = self.channels[i].afi;
            let hook = proto_hook(self.id, move |p: &mut BgpProto, core| {
                if let Some(i) = p.channel_index(afi) {
                    p.schedule_update(core, i);
                }
            });
            let timer = core.timer_new(Owner::Proto(self.id), Btime::ZERO, Btime::ZERO, hook);
            self.channels[i].advertising.timer = timer;
        }
        core.timer_set(self.channels[i].advertising.timer, next);
        true
    }
    pub(crate) fn announcement_sent(&mut self, i: usize) {
        self.channels[i].advertising.has_sent = true;
    }
    /// The queue is empty.
    pub(crate) fn announcements_done(&mut self, core: &mut Core, i: usize) {
        if !std::mem::take(&mut self.channels[i].advertising.has_sent) || !self.is_limited(core, i) {
            return;
        }
        // Up to a quarter less, RFC 4271 10
        let interval = self.channels[i].conf.adv_interval;
        let less = random_upto(interval.0 as u64 / 4) as i64;
        self.channels[i].advertising.next = core.now() + interval - Btime(less);
    }
    /// The session is over.
    pub(crate) fn reset_advertising(&mut self, core: &mut Core, i: usize) {
        let timer = std::mem::take(&mut self.channels[i].advertising).timer;
        core.timer_free(timer);
    }
}
