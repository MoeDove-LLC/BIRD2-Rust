//! Delay of the calculation of routes after a change (RFC 8405).
//!
//! The first change is processed soon. When more of them come, the delay grows, and
//! it is short again after a quiet time.

use crate::config::SpfDelayConfig;
use crate::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Quiet,
    /// More changes are expected, they may belong to the same event.
    ShortWait,
    /// The network is not stable.
    LongWait,
}

/// The state machine. Its timers are just times to be compared with the current one.
#[derive(Debug)]
pub struct SpfDelay {
    state: State,
    learn_end: Btime,
    holddown_end: Btime,
    /// Planned time of the calculation.
    due: Option<Btime>,
}
impl Default for SpfDelay {
    fn default() -> Self {
        SpfDelay { state: State::Quiet, learn_end: Btime::ZERO, holddown_end: Btime::ZERO, due: None }
    }
}

impl SpfDelay {
    /// The topology has changed. Returns the time of the calculation, unless it is
    /// planned already.
    pub fn change(&mut self, cf: &SpfDelayConfig, now: Btime) -> Option<Btime> {
        if now >= self.holddown_end {
            self.state = State::Quiet;
        } else if self.state == State::ShortWait && now >= self.learn_end {
            self.state = State::LongWait;
        }
        let delay = match self.state {
            State::Quiet => {
                self.state = State::ShortWait;
                self.learn_end = now + cf.learn;
                cf.initial
            }
            State::ShortWait => cf.short,
            State::LongWait => cf.long,
        };
        self.holddown_end = now + cf.holddown;
        if self.due.is_some() {
            return None;
        }
        self.due = Some(now + delay);
        self.due
    }
    /// Whether to calculate now. The plan is fulfilled then.
    pub fn take_due(&mut self, now: Btime) -> bool {
        self.due.take_if(|due| *due <= now).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays() {
        let cf = SpfDelayConfig::default();
        let mut d = SpfDelay::default();
        let ms = |x| Btime::secs(100) + Btime::millis(x);
        let mut change = |d: &mut SpfDelay, at| d.change(&cf, ms(at)).map(|t| (t - ms(at)).to_ms());

        // The initial delay, which is not prolonged by the second change.
        assert_eq!(change(&mut d, 0), Some(50));
        assert_eq!(change(&mut d, 20), None);
        assert!(!d.take_due(ms(49)) && d.take_due(ms(50)) && !d.take_due(ms(51)));
        // More changes of the same event.
        assert_eq!(change(&mut d, 499), Some(200));
        assert!(d.take_due(ms(700)));
        // It takes too long.
        assert_eq!(change(&mut d, 800), Some(5000));
        assert_eq!(change(&mut d, 5000), None);
        assert!(!d.take_due(ms(5799)) && d.take_due(ms(5800)));
        // Changes keep it so until there is a quiet time.
        assert_eq!(change(&mut d, 14_999), Some(5000));
        assert!(d.take_due(ms(20_000)));
        assert_eq!(change(&mut d, 24_999), Some(50));
    }
}
