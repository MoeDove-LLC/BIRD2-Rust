//! Dampening of sessions which go down again and again. Each failure adds a
//! penalty, which decays in time as that of flapping routes
//! ([`bird_core::damping`]). A session with a high penalty is not reported as up
//! until the penalty is low again. A failure is always reported at once.

use bird_core::damping::DampingConfig;
use bird_core::lib::Btime;
use std::rc::Rc;

pub struct Dampening {
    cf: Rc<DampingConfig>,
    /// Penalty at the time `updated`.
    penalty: f64,
    updated: Btime,
    suppressed: bool,
}

/// Values for output.
pub struct Status {
    pub penalty: f64,
    /// Time until the session may be reported as up.
    pub remains: Option<Btime>,
}

impl Dampening {
    pub fn new(cf: &Rc<DampingConfig>) -> Dampening {
        Dampening { cf: cf.clone(), penalty: 0.0, updated: Btime::ZERO, suppressed: false }
    }
    /// Change parameters, keeping the penalty.
    pub fn configure(this: &mut Option<Dampening>, cf: Option<&Rc<DampingConfig>>) {
        match (this.as_mut(), cf) {
            (Some(d), Some(cf)) => d.cf = cf.clone(),
            _ => *this = cf.map(Dampening::new),
        }
    }
    fn current(&self, now: Btime) -> f64 {
        self.cf.decay(self.penalty, now - self.updated)
    }
    /// Account a failure. Returns whether the session becomes suppressed by it.
    pub fn failure(&mut self, now: Btime) -> bool {
        let was_suppressed = self.is_suppressed(now);
        let sum = self.current(now) + self.cf.withdraw_penalty as f64;
        self.suppressed |= sum > self.cf.suppress as f64;
        self.penalty = sum.min(self.cf.ceiling());
        self.updated = now;
        self.suppressed && !was_suppressed
    }
    pub fn is_suppressed(&mut self, now: Btime) -> bool {
        self.suppressed &= now < self.release_time();
        self.suppressed
    }
    /// When a suppressed session is released.
    pub fn release_time(&self) -> Btime {
        self.updated + self.cf.time_to(self.penalty, self.cf.reuse as f64)
    }
    pub fn status(&self, now: Btime) -> Status {
        let remains = self.release_time() - now;
        Status { penalty: self.current(now), remains: (self.suppressed && remains.0 > 0).then_some(remains) }
    }
}
