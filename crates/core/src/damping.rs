//! Route flap damping, RFC 2439 with parameters recommended by RFC 7196.
//!
//! Damping is a property of the import side of a channel. For every route
//! (network and source) which has flapped, a figure of merit is kept: a penalty
//! which grows with each flap and decays exponentially. A route is suppressed
//! when its penalty exceeds the suppress threshold and is released when the
//! penalty falls below the reuse threshold.
//!
//! A suppressed route stays in the table with [`RteFlags::DAMPED`] set, so it
//! is visible in the CLI (`show route damped`), but it is never selected and
//! never exported.
//!
//! What counts as a flap:
//!  - withdraw of a route (`withdraw penalty`),
//!  - announcement of a route which was withdrawn (`readvertise penalty`),
//!  - change of received attributes (`attribute change penalty`), detected
//!    on attributes before the import filter, so a reload with a new filter is
//!    not a flap.
//!
//! Loss of the session, end of a refresh cycle, reconfiguration and limits are
//! not flaps of a route and leave the history intact.
//!
//! [`RteFlags::DAMPED`]: crate::table::RteFlags::DAMPED

use crate::attrs::RteSrc;
use crate::evloop::TimerId;
use bird_lib::{Btime, NetAddr};
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

/// Options of `import damping { ... }`.
#[derive(Clone, PartialEq, Debug)]
pub struct DampingConfig {
    pub half_life: Btime,
    pub reuse: u32,
    pub suppress: u32,
    pub max_suppress_time: Btime,
    pub withdraw_penalty: u32,
    pub readvertise_penalty: u32,
    pub change_penalty: u32,
}

impl Default for DampingConfig {
    /// RFC 7196 section 6: suppress threshold 6000, other values as commonly
    /// used by vendors.
    fn default() -> Self {
        DampingConfig {
            half_life: Btime::secs(15 * 60),
            reuse: 750,
            suppress: 6000,
            max_suppress_time: Btime::secs(60 * 60),
            withdraw_penalty: 1000,
            readvertise_penalty: 0,
            change_penalty: 500,
        }
    }
}

impl DampingConfig {
    /// Highest penalty, from which a route decays to the reuse threshold in
    /// `max_suppress_time`.
    pub fn ceiling(&self) -> f64 {
        self.reuse as f64 * 2f64.powf(self.max_suppress_time.0 as f64 / self.half_life.0 as f64)
    }
    /// Check consistency; the error is a message for the configuration parser.
    pub fn validate(&self) -> Result<(), &'static str> {
        todo!()
    }
}

/// History of one route.
#[derive(Clone, Debug)]
pub struct DampingEntry {
    /// Figure of merit at `updated`.
    pub penalty: f64,
    pub updated: Btime,
    pub suppressed: bool,
    /// Beginning of the current suppression.
    pub since: Btime,
    pub flaps: u32,
    /// The route is currently announced by the neighbor.
    pub present: bool,
    /// Hash of attributes before the import filter.
    pub attr_hash: u64,
}

/// State of damping of one channel.
pub struct Damping {
    pub cf: Rc<DampingConfig>,
    pub entries: HashMap<(NetAddr, u64), DampingEntry>,
    /// Times when entries should be reconsidered: release from suppression or
    /// removal of the history.
    pub(crate) queue: BTreeSet<(Btime, NetAddr, u64)>,
    pub(crate) timer: TimerId,
    pub suppressed: u32,
}

/// What happened with a route, as seen by [`crate::Core::rte_update`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FlapEvent {
    Announce { attr_hash: u64 },
    Withdraw,
}

#[allow(unused_variables)]
impl Damping {
    /// Account an event and return whether the route is to be suppressed.
    pub fn update(&mut self, now: Btime, n: &NetAddr, src: &RteSrc, ev: FlapEvent) -> bool {
        todo!()
    }
    /// Current penalty and remaining time of suppression, for the CLI.
    pub fn status(&self, now: Btime, n: &NetAddr, src: &RteSrc) -> Option<(DampingEntry, Btime)> {
        todo!()
    }
}
