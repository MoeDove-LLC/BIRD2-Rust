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
//!  - change of received attributes (`change penalty`), detected on attributes
//!    before the import filter, so a reload with a new filter is not a flap.
//!
//! A lost Babel route is replaced by an unreachable one before it is withdrawn. The
//! former counts as the withdraw then, the latter does not matter.
//!
//! Loss of the session, end of a refresh cycle, reconfiguration and limits are
//! not flaps of a route and leave the history intact. The first announcement of
//! a route in a session is therefore compared with nothing.
//!
//! # Interface for the rest of the core
//!
//! | Caller | Call |
//! |---|---|
//! | parser, after `import damping` | [`parse_damping`] |
//! | channel created, reconfigured (`Some`/`None`) or removed (`None`) | [`Core::damping_configure`] |
//! | channel is leaving the state `Up` | [`Core::damping_channel_down`] |
//! | import path, before the filter | [`Core::damping_event`] |
//! | import path, after the filter and before MPLS, even for rejected routes | [`Core::damping_import`] |
//! | import path, withdraw by the protocol | [`Core::damping_withdraw`] |
//! | import path, new route refused by a limit | [`Core::damping_refused`] |
//! | `show protocols all` | [`Core::damping_show_info`] |
//! | `show damping`, `clear damping` | [`Core::show_damping`], [`Core::clear_damping`] |
//!
//! In the other direction the table is asked by
//! [`Core::rte_release_damped`](crate::Core::rte_release_damped) to use a route
//! again.
//!
//! [`RteFlags::DAMPED`]: crate::table::RteFlags::DAMPED

use crate::attrs::{ea_code, EaCode, Rta, RteSrc, Rtd, Rts, EA_DAMPING};
use crate::channel::{ChState, ChannelId};
use crate::cli::CliRef;
use crate::conf::{CfResult, Parser};
use crate::evloop::{Owner, TimerId};
use crate::log::RateLimit;
use crate::proto::{ProtoClassId, ProtoId};
use crate::table::{Rte, RteFlags};
use crate::{cli_msg, log_warn, Core};
use bird_lib::{Btime, NetAddr};
use std::collections::hash_map::{DefaultHasher, RandomState};
use std::collections::BTreeSet;
use std::hash::{BuildHasher, Hash, Hasher};
use std::rc::Rc;

/// The sequence number of a Babel route changes without any change of the route.
const EA_BABEL_SEQNO: EaCode = ea_code(ProtoClassId::Babel, 2);
/// Upper bound of routes with a history in one channel. A neighbor could
/// otherwise exhaust memory by flapping with ever new prefixes.
const MAX_HISTORY: usize = 1 << 19;
/// Upper bound of announced routes remembered in one channel, for the same reason. They
/// fill a hash table of 2^24 places.
const MAX_ANNOUNCED: usize = 7 << 21;
/// Routes released by one run of the timer; the rest follows in the next
/// iteration of the main loop.
const RELEASE_BATCH: usize = 256;
/// Histories removed together with one released route; this is much cheaper.
const EXPIRIES_PER_RELEASE: usize = 4;
/// Removal of old histories is not visible, so it may be done in bulk.
const EXPIRY_SLACK: Btime = Btime::secs(5);
/// Histories printed by one step of `show damping`.
const SHOW_BATCH: usize = 64;

/// Reply codes of `show damping` and `clear damping`.
const CODE_ROW: i32 = 1029;
const CODE_HEADER: i32 = 2029;
const CODE_CLEARED: i32 = 30;

// Configuration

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
        self.reuse as f64 * libm::exp2(self.max_suppress_time.0 as f64 / self.half_life.0 as f64)
    }
    /// Check consistency; the error is a message for the configuration parser.
    pub fn validate(&self) -> Result<(), String> {
        if !(Btime::secs(1)..=Btime::secs(24 * 3600)).contains(&self.half_life) {
            return Err("Damping half life must be in range 1 s - 24 h".into());
        }
        if !(Btime::secs(1)..=Btime::secs(7 * 24 * 3600)).contains(&self.max_suppress_time) {
            return Err("Damping max suppress time must be in range 1 s - 7 days".into());
        }
        if self.reuse == 0 {
            return Err("Damping reuse threshold must be positive".into());
        }
        if self.reuse >= self.suppress {
            return Err("Damping reuse threshold must be lower than suppress threshold".into());
        }
        // The penalty is kept at or below the ceiling, so that a higher
        // threshold would never be reached.
        if self.suppress as f64 > self.ceiling() {
            return Err(format!(
                "Damping suppress threshold {} is above maximum penalty {:.0}, \
                 which results from reuse, max suppress time and half life",
                self.suppress,
                self.ceiling()
            ));
        }
        if self.withdraw_penalty == 0 && self.readvertise_penalty == 0 && self.change_penalty == 0 {
            return Err("Damping without any penalty".into());
        }
        Ok(())
    }
    /// `penalty` after the given time.
    pub fn decay(&self, penalty: f64, time: Btime) -> f64 {
        penalty * libm::exp2(-(time.0.max(0) as f64) / self.half_life.0 as f64)
    }
    /// Time in which `penalty` decays to `target`.
    pub fn time_to(&self, penalty: f64, target: f64) -> Btime {
        if penalty <= target {
            return Btime::ZERO;
        }
        Btime((self.half_life.0 as f64 * libm::log2(penalty / target)).ceil() as i64)
    }
    /// How long a history with the penalty is worth keeping: until the penalty
    /// falls below half of the reuse threshold, but at least for one half life.
    /// Penalties which are not much higher than that would never add up otherwise.
    fn time_to_forget(&self, penalty: f64) -> Btime {
        self.time_to(penalty, self.reuse as f64 / 2.0).max(self.half_life)
    }
}

/// Channel option after the keywords `import damping`: a switch, or a block of
/// parameters. `off` cancels a setting inherited from a template.
pub fn parse_damping(p: &mut Parser<'_>) -> CfResult<Option<Rc<DampingConfig>>> {
    if !p.at("{") {
        return Ok(p.bool()?.then(Default::default));
    }
    let mut cf = DampingConfig::default();
    p.block(|p| {
        if p.eat_kws(&["half", "life"])? {
            cf.half_life = p.expr_s_or_us()?;
        } else if p.eat_kws(&["max", "suppress", "time"])? {
            cf.max_suppress_time = p.expr_s_or_us()?;
        } else if p.eat_kw("reuse")? {
            cf.reuse = p.expr()?;
        } else if p.eat_kw("suppress")? {
            cf.suppress = p.expr()?;
        } else if p.eat_kws(&["withdraw", "penalty"])? {
            cf.withdraw_penalty = p.expr()?;
        } else if p.eat_kws(&["readvertise", "penalty"])? {
            cf.readvertise_penalty = p.expr()?;
        } else if p.eat_kws(&["change", "penalty"])? {
            cf.change_penalty = p.expr()?;
        } else {
            return p.syntax_error();
        }
        Ok(())
    })?;
    match cf.validate() {
        Ok(()) => Ok(Some(Rc::new(cf))),
        Err(msg) => p.err(msg),
    }
}

// Engine

/// Identity of a route in a channel. The identifier of the source object is not
/// used, because sources without routes are recycled while the history stays.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub(crate) struct Key {
    net: NetAddr,
    proto: ProtoId,
    private_id: u64,
    // The protocol can disappear before a pipe's history is displayed.
    class: ProtoClassId,
}

impl Key {
    fn new(n: &NetAddr, src: &RteSrc) -> Key {
        Key { net: n.clone(), proto: src.proto, private_id: src.private_id, class: src.class.id }
    }
}

/// History of one route which has flapped.
#[derive(Clone, Debug)]
struct History {
    key: Key,
    /// Figure of merit at `updated`.
    penalty: f64,
    updated: Btime,
    /// Time of release or removal, as stored in the respective queue.
    due: Btime,
    flaps: u32,
    suppressed: bool,
    /// The last event was a withdraw by the neighbor, so the next announcement
    /// is a readvertisement.
    withdrawn: bool,
}

/// What happened with a route, as seen by [`crate::Core::rte_update`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FlapEvent {
    Announce { attr_hash: u64 },
    Withdraw,
}

/// State of a route for the CLI.
#[derive(Clone, PartialEq, Debug)]
pub struct DampingStatus {
    /// Penalty at the time of the query.
    pub penalty: f64,
    pub flaps: u32,
    pub suppressed: bool,
    /// The route is announced by the neighbor now.
    pub announced: bool,
    /// Remaining time of suppression, zero when not suppressed.
    pub reuse_in: Btime,
}

/// Set of announced routes with hashes of their attributes. It has an item for
/// every route of the channel, therefore only the hash of the key is stored: a
/// collision could at worst cause one wrong penalty.
#[derive(Default)]
struct Announced(hashbrown::HashTable<(u64, u64)>);

impl Announced {
    fn contains(&self, key_hash: u64) -> bool {
        self.0.find(key_hash, |e| e.0 == key_hash).is_some()
    }
    /// Store and return the previous attributes. A new route which does not fit is
    /// added to `missed`.
    fn insert(&mut self, key_hash: u64, attr_hash: u64, missed: &mut u64) -> Option<u64> {
        if let Some(e) = self.0.find_mut(key_hash, |e| e.0 == key_hash) {
            return Some(std::mem::replace(&mut e.1, attr_hash));
        }
        if self.0.len() < MAX_ANNOUNCED {
            self.0.insert_unique(key_hash, (key_hash, attr_hash), |e| e.0);
        } else {
            *missed += 1;
        }
        None
    }
    fn remove(&mut self, key_hash: u64) -> bool {
        let is_known = self.0.find_entry(key_hash, |e| e.0 == key_hash).map(|e| e.remove()).is_ok();
        // Return the memory when the neighbor has withdrawn most of its routes.
        if self.0.capacity() > 1024 && self.0.len() < self.0.capacity() / 8 {
            self.0.shrink_to(2 * self.0.len(), |e| e.0);
        }
        is_known
    }
}

/// Histories of routes. There may be hundreds of thousands of them, so the index and the
/// queues refer to them by numbers of their places.
#[derive(Default)]
struct Histories {
    places: Vec<Option<History>>,
    free: Vec<u32>,
    /// Places by the hash of the key.
    index: hashbrown::HashTable<u32>,
    hasher: RandomState,
    /// Suppressed routes by the time of their release.
    release: BTreeSet<(Btime, u32)>,
    /// Other histories by the time of their removal.
    expiry: BTreeSet<(Btime, u32)>,
}

impl Histories {
    fn hash(&self, k: &Key) -> u64 {
        self.hasher.hash_one(k)
    }
    fn len(&self) -> usize {
        self.index.len()
    }
    fn iter(&self) -> impl Iterator<Item = &History> {
        self.places.iter().flatten()
    }
    fn get(&self, place: u32) -> Option<&History> {
        self.places.get(place as usize)?.as_ref()
    }
    fn get_mut(&mut self, place: u32) -> Option<&mut History> {
        self.places.get_mut(place as usize)?.as_mut()
    }
    fn find(&self, k: &Key) -> Option<&History> {
        self.get(self.place(self.hash(k), k)?)
    }
    fn place(&self, key_hash: u64, k: &Key) -> Option<u32> {
        if self.index.is_empty() {
            return None;
        }
        let is_it = |place: &u32| self.get(*place).is_some_and(|h| h.key == *k);
        self.index.find(key_hash, is_it).copied()
    }
    /// Add a history, which is not in any queue until [`Histories::enqueue`].
    fn insert(&mut self, key_hash: u64, h: History) -> u32 {
        let place = self.free.pop().unwrap_or(self.places.len() as u32);
        match self.places.get_mut(place as usize) {
            Some(p) => *p = Some(h),
            None => self.places.push(Some(h)),
        }
        let (places, hasher) = (&self.places, &self.hasher);
        let hash = |p: &u32| places[*p as usize].as_ref().map_or(0, |h| hasher.hash_one(&h.key));
        self.index.insert_unique(key_hash, place, hash);
        place
    }
    fn remove(&mut self, place: u32) -> Option<History> {
        self.unqueue(place);
        let h = self.places.get_mut(place as usize)?.take()?;
        if let Ok(e) = self.index.find_entry(self.hasher.hash_one(&h.key), |p| *p == place) {
            e.remove();
        }
        self.free.push(place);
        if self.index.is_empty() {
            // Return the memory after a storm.
            (self.places, self.free, self.index) = Default::default();
        }
        Some(h)
    }

    fn queue(&mut self, suppressed: bool) -> &mut BTreeSet<(Btime, u32)> {
        if suppressed {
            &mut self.release
        } else {
            &mut self.expiry
        }
    }
    fn unqueue(&mut self, place: u32) {
        let Some((due, suppressed)) = self.get(place).map(|h| (h.due, h.suppressed)) else { return };
        self.queue(suppressed).remove(&(due, place));
    }
    /// Plan the release or the removal of a history.
    fn enqueue(&mut self, place: u32, cf: &DampingConfig) {
        let Some(h) = self.get_mut(place) else { return };
        let time = match h.suppressed {
            true => cf.time_to(h.penalty, cf.reuse as f64),
            false => cf.time_to_forget(h.penalty),
        };
        h.due = h.updated + time;
        let (due, suppressed) = (h.due, h.suppressed);
        self.queue(suppressed).insert((due, place));
    }
}

/// State of damping of one channel.
pub struct Damping {
    pub cf: Rc<DampingConfig>,
    histories: Histories,
    announced: Announced,
    /// Routes whose flaps could not be remembered, because there were too many.
    missed: u64,
    miss_log: RateLimit,
    timer: TimerId,
}

impl Damping {
    pub(crate) fn new(cf: Rc<DampingConfig>, timer: TimerId) -> Damping {
        Damping {
            cf,
            histories: Histories::default(),
            announced: Announced::default(),
            missed: 0,
            miss_log: RateLimit::log_default(),
            timer,
        }
    }

    /// Account an event and return whether the route is to be suppressed.
    /// Outside of this module use [`Core::damping_import`], which also takes
    /// care of the timer.
    pub fn update(&mut self, now: Btime, n: &NetAddr, src: &RteSrc, ev: FlapEvent) -> bool {
        let key = Key::new(n, src);
        let key_hash = self.histories.hash(&key);
        let mut place = self.catch_up(now, key_hash, &key);
        let is_withdraw = ev == FlapEvent::Withdraw;
        let history = place.and_then(|p| self.histories.get_mut(p));
        let was_withdrawn = history.is_some_and(|h| std::mem::replace(&mut h.withdrawn, is_withdraw));

        // When the return is a flap, the withdraw has to be remembered even if it is none.
        let mut is_kept = false;
        let penalty = match ev {
            FlapEvent::Announce { attr_hash } => {
                match self.announced.insert(key_hash, attr_hash, &mut self.missed) {
                    Some(old) if old != attr_hash => self.cf.change_penalty,
                    Some(_) => 0,
                    None if was_withdrawn => self.cf.readvertise_penalty,
                    None => 0,
                }
            }
            FlapEvent::Withdraw if self.announced.remove(key_hash) => {
                is_kept = self.cf.readvertise_penalty != 0;
                self.cf.withdraw_penalty
            }
            FlapEvent::Withdraw => 0,
        };
        if penalty != 0 || is_kept {
            place = place.or_else(|| self.begin_history(now, key_hash, key, is_withdraw));
            if let Some(p) = place {
                self.charge(now, p, penalty);
            }
        }
        place.and_then(|p| self.histories.get(p)).is_some_and(|h| h.suppressed)
    }

    /// Find a history after doing what is due for it and was not done by the timer yet.
    fn catch_up(&mut self, now: Btime, key_hash: u64, key: &Key) -> Option<u32> {
        let place = self.histories.place(key_hash, key)?;
        while let Some(h) = self.histories.get(place).filter(|h| h.due <= now) {
            if !h.suppressed {
                self.histories.remove(place);
                return None;
            }
            self.unsuppress(place);
        }
        Some(place)
    }

    /// Start a history, if necessary at the expense of the least important one.
    /// Suppressed routes are never dropped.
    fn begin_history(&mut self, now: Btime, key_hash: u64, key: Key, withdrawn: bool) -> Option<u32> {
        if self.histories.len() >= MAX_HISTORY {
            self.missed += 1;
            let (_, place) = *self.histories.expiry.first()?;
            self.histories.remove(place);
        }
        let h = History { key, penalty: 0.0, updated: now, due: now, flaps: 0, suppressed: false, withdrawn };
        Some(self.histories.insert(key_hash, h))
    }
    /// Add a penalty to a history, zero for an event which is not a flap.
    fn charge(&mut self, now: Btime, place: u32, penalty: u32) {
        self.histories.unqueue(place);
        let Some(h) = self.histories.get_mut(place) else { return };
        // Compared before the limitation to the ceiling, as the threshold may
        // be equal to it.
        let sum = self.cf.decay(h.penalty, now - h.updated) + penalty as f64;
        h.suppressed |= penalty != 0 && sum > self.cf.suppress as f64;
        h.penalty = sum.min(self.cf.ceiling());
        h.updated = now;
        h.flaps = h.flaps.saturating_add((penalty != 0).into());
        self.histories.enqueue(place, &self.cf);
    }
    /// End of the suppression. The history goes on from the planned time of it, no matter
    /// how late this is called.
    fn unsuppress(&mut self, place: u32) {
        self.histories.unqueue(place);
        if let Some(h) = self.histories.get_mut(place) {
            h.penalty = self.cf.decay(h.penalty, h.due - h.updated);
            h.updated = h.due;
            h.suppressed = false;
            self.histories.enqueue(place, &self.cf);
        }
    }

    fn is_suppressed(&self, n: &NetAddr, src: &RteSrc) -> bool {
        self.histories.find(&Key::new(n, src)).is_some_and(|h| h.suppressed)
    }

    /// Forget everything about a route, as it is exempt from damping.
    fn exempt(&mut self, n: &NetAddr, src: &RteSrc) {
        let key = Key::new(n, src);
        let key_hash = self.histories.hash(&key);
        self.announced.remove(key_hash);
        if let Some(place) = self.histories.place(key_hash, &key) {
            self.histories.remove(place);
        }
    }
    /// Do not wait for a withdraw or a change of a route, which was not stored.
    fn forget_announcement(&mut self, n: &NetAddr, src: &RteSrc) {
        self.announced.remove(self.histories.hash(&Key::new(n, src)));
    }

    /// Process histories whose time has come and return routes to be released.
    /// At most `max` routes are released at once.
    pub(crate) fn run_due(&mut self, now: Btime, max: usize) -> Vec<Key> {
        let first = |queue: &BTreeSet<(Btime, u32)>| Some(queue.first().filter(|(t, _)| *t <= now)?.1);
        let mut released = vec![];
        while released.len() < max {
            let Some(place) = first(&self.histories.release) else { break };
            let Some(h) = self.histories.get(place) else { break };
            released.push(h.key.clone());
            self.unsuppress(place);
        }
        // After the releases, as a history may end long before a late call.
        for _ in 0..max.saturating_mul(EXPIRIES_PER_RELEASE) {
            let Some(place) = first(&self.histories.expiry) else { break };
            self.histories.remove(place);
        }
        released
    }
    /// When [`Damping::run_due`] should be called again.
    pub(crate) fn next_due(&self) -> Option<Btime> {
        let release = self.histories.release.first().map(|(t, _)| *t);
        let expiry = self.histories.expiry.first().map(|(t, _)| *t + EXPIRY_SLACK);
        release.into_iter().chain(expiry).min()
    }

    /// Switch to other parameters. Histories are kept with penalties of the
    /// present moment; returns routes whose suppression is over.
    pub(crate) fn reconfigure(&mut self, now: Btime, cf: Rc<DampingConfig>) -> Vec<Key> {
        if *cf == *self.cf {
            return vec![];
        }
        // What was to be done until now belongs to the old ones.
        let mut released = self.run_due(now, usize::MAX);
        let old = std::mem::replace(&mut self.cf, cf);
        for place in 0..self.histories.places.len() as u32 {
            self.histories.unqueue(place);
            if let Some(h) = self.histories.get_mut(place) {
                h.penalty = old.decay(h.penalty, now - h.updated).min(self.cf.ceiling());
                h.updated = now;
                self.histories.enqueue(place, &self.cf);
            }
        }
        released.extend(self.run_due(now, usize::MAX));
        released
    }
    /// Remove selected histories and return suppressed routes among them.
    fn clear(&mut self, sel: impl Fn(&Key) -> bool) -> (usize, Vec<Key>) {
        let is_selected = |p: &u32| self.histories.get(*p).is_some_and(|h| sel(&h.key));
        let selected: Vec<u32> = (0..self.histories.places.len() as u32).filter(is_selected).collect();
        let removed = selected.iter().filter_map(|p| self.histories.remove(*p));
        let mut keys: Vec<Key> = removed.filter(|h| h.suppressed).map(|h| h.key).collect();
        keys.sort_unstable();
        (selected.len(), keys)
    }
    /// The session is down and all routes are being flushed. This is not a flap
    /// of any of them; the next announcement of a route is taken as the first
    /// one.
    pub(crate) fn session_down(&mut self) {
        self.announced = Announced::default();
    }

    /// Current state of a route with a history.
    pub fn status(&self, now: Btime, n: &NetAddr, src: &RteSrc) -> Option<DampingStatus> {
        self.key_status(now, &Key::new(n, src))
    }
    fn key_status(&self, now: Btime, key: &Key) -> Option<DampingStatus> {
        let h = self.histories.find(key)?;
        Some(DampingStatus {
            penalty: self.cf.decay(h.penalty, now - h.updated),
            flaps: h.flaps,
            suppressed: h.suppressed,
            announced: self.announced.contains(self.histories.hash(key)),
            reuse_in: if h.suppressed { (h.due - now).max(Btime::ZERO) } else { Btime::ZERO },
        })
    }
    /// Number of suppressed routes, including those which are withdrawn now.
    pub fn suppressed(&self) -> usize {
        self.histories.release.len()
    }
    /// Memory taken by the state, for `show memory`.
    pub(crate) fn mem_size(&self) -> usize {
        let h = &self.histories;
        size_of::<Damping>()
            + self.announced.0.allocation_size()
            + h.index.allocation_size()
            + h.places.capacity() * size_of::<Option<History>>()
            + h.free.capacity() * size_of::<u32>()
            + (h.release.len() + h.expiry.len()) * size_of::<(Btime, u32)>()
    }
    #[cfg(test)]
    pub(crate) fn announced_routes(&self) -> usize {
        self.announced.0.len()
    }
    /// Number of routes with a history.
    pub fn histories(&self) -> usize {
        self.histories.len()
    }
}

/// Hash of attributes as announced by the neighbor. Properties which the router
/// adds itself are left out: a change of a recursive next hop, of the IGP metric, of
/// the configured preference or of the validity of a flow specification is not a flap.
fn attr_hash(a: &Rta) -> u64 {
    let mut h = DefaultHasher::new();
    (a.source, a.scope, a.from).hash(&mut h);
    match &a.hostentry {
        Some(he) => {
            (he.addr, he.link).hash(&mut h);
            // Labels of the route itself are the last ones in the stack.
            if let Some(nh) = a.nh.first() {
                let own = nh.labels.len().min(nh.labels_orig as usize);
                nh.labels[nh.labels.len() - own..].hash(&mut h);
            }
        }
        None => {
            a.dest.hash(&mut h);
            for nh in &a.nh {
                (nh.gw, nh.onlink, nh.weight, &nh.labels[..]).hash(&mut h);
                // By name, for an interface may be created again.
                nh.iface.as_ref().map(|i| &i.name).hash(&mut h);
            }
        }
    }
    for e in a.eattrs.iter().filter(|e| !e.undef && e.id != EA_BABEL_SEQNO) {
        (e.id, e.flags, e.ty, e.val.int(), e.val.data()).hash(&mut h);
    }
    h.finish()
}

// Glue to channels, tables and the CLI

/// Which histories a command works with.
#[derive(Clone, Debug, Default)]
pub struct DampingSelect {
    pub proto: Option<ProtoId>,
    /// Narrower than `proto`.
    pub channel: Option<ChannelId>,
    /// Just this network.
    pub net: Option<NetAddr>,
}

impl Core {
    /// Bring damping of a channel in accord with its configuration: start it for
    /// a new channel, change parameters, or stop it, which releases all routes.
    pub fn damping_configure(&mut self, ch: ChannelId, cf: Option<&Rc<DampingConfig>>) {
        let now = self.now();
        let released = match (self.channels[ch].damping.as_deref_mut(), cf) {
            (Some(d), Some(cf)) => d.reconfigure(now, cf.clone()),
            (None, Some(cf)) => {
                // Owned by the core, as the history outlives sessions.
                let hook = Rc::new(move |core: &mut Core| core.damping_timer(ch));
                let timer = self.timer_new(Owner::Core, Btime::ZERO, Btime::ZERO, hook);
                self.channels[ch].damping = Some(Box::new(Damping::new(cf.clone(), timer)));
                vec![]
            }
            (Some(d), None) => {
                let (timer, (_, released)) = (d.timer, d.clear(|_| true));
                self.timer_free(timer);
                self.channels[ch].damping = None;
                released
            }
            (None, None) => return,
        };
        self.damping_release(ch, released);
        self.damping_arm(ch);
    }
    /// The channel has left the state `Up`.
    pub fn damping_channel_down(&mut self, ch: ChannelId) {
        if let Some(d) = self.channels[ch].damping.as_deref_mut() {
            d.session_down();
        }
    }

    /// The protocol is going to announce all its routes again and may have modified
    /// them itself, so the next announcement of each of them is not a flap.
    pub fn damping_refresh(&mut self, ch: ChannelId) {
        self.damping_channel_down(ch);
    }

    /// A local policy retry can change attributes before the route reaches
    /// the importing channel. Start a new comparison for just that path,
    /// keeping the accumulated penalty and its release time.
    pub fn damping_refresh_route(&mut self, ch: ChannelId, n: &NetAddr, src: &RteSrc) {
        let Some(d) = self.channels[ch].damping.as_deref_mut() else { return };
        let key = Key::new(n, src);
        let hash = d.histories.hash(&key);
        d.announced.remove(hash);
        // A replacement blocked by a missing gateway may have withdrawn
        // the old version. Resolving that gateway is not a readvertisement.
        if let Some(h) = d.histories.place(hash, &key).and_then(|p| d.histories.get_mut(p)) {
            h.withdrawn = false;
        }
    }

    /// What an announcement of a route means for [`Core::damping_import`], `None`
    /// for a channel without damping. To be called before the import filter.
    pub(crate) fn damping_event(&self, ch: ChannelId, r: &Rte) -> Option<FlapEvent> {
        self.channels[ch].damping.as_ref()?;
        if r.attrs.source == Rts::Babel && r.attrs.dest == Rtd::Unreachable {
            // The route is lost and will be withdrawn after a while.
            return Some(FlapEvent::Withdraw);
        }
        Some(FlapEvent::Announce { attr_hash: attr_hash(&r.attrs) })
    }
    /// Account an announcement of a route by the protocol and mark the route
    /// when it is to be suppressed. A local replay has no event and must
    /// not restore an announcement cleared on restart or refresh.
    pub(crate) fn damping_import(
        &mut self,
        ch: ChannelId,
        n: &NetAddr,
        r: &mut Rte,
        event: Option<FlapEvent>,
    ) {
        let now = self.now();
        let Some(d) = self.channels[ch].damping.as_deref_mut() else { return };
        // `damping = false` in the import filter.
        if r.attrs.eattrs.get_int(EA_DAMPING, 1) == 0 {
            d.exempt(n, &r.src);
        } else {
            let suppressed = match event {
                Some(event) => {
                    // An unreachable route has to be used if the lost one was.
                    let may_suppress = event != FlapEvent::Withdraw || d.is_suppressed(n, &r.src);
                    d.update(now, n, &r.src, event) && may_suppress
                }
                None => d.is_suppressed(n, &r.src),
            };
            if suppressed && !r.is_filtered() {
                r.flags |= RteFlags::DAMPED;
            }
        }
        self.damping_arm(ch);
    }
    /// Account a withdraw of a route by the protocol, whether the route is in the
    /// table or not.
    pub(crate) fn damping_withdraw(&mut self, ch: ChannelId, n: &NetAddr, src: &RteSrc) {
        let now = self.now();
        let Some(d) = self.channels[ch].damping.as_deref_mut() else { return };
        d.update(now, n, src, FlapEvent::Withdraw);
        self.damping_arm(ch);
    }

    /// A route announced by the neighbor was refused by a limit. It is not remembered,
    /// as the limit protects the memory.
    #[cold]
    pub(crate) fn damping_refused(&mut self, ch: ChannelId, n: &NetAddr, src: &RteSrc) {
        if let Some(d) = self.channels[ch].damping.as_deref_mut() {
            d.forget_announcement(n, src);
        }
    }

    pub(crate) fn damping_timer(&mut self, ch: ChannelId) {
        let now = self.now();
        let Some(d) = self.channels.get_mut(ch).and_then(|c| c.damping.as_deref_mut()) else { return };
        let released = d.run_due(now, RELEASE_BATCH);
        self.damping_release(ch, released);
        self.damping_arm(ch);
    }
    /// Set the timer to the nearest release or removal.
    fn damping_arm(&mut self, ch: ChannelId) {
        let now = self.now();
        let c = &mut self.channels[ch];
        let Some(d) = c.damping.as_deref_mut() else { return };
        // A timer which is due already would be run again in the same iteration of the main
        // loop.
        let (timer, due) = (d.timer, d.next_due().map(|t| t.max(now + Btime::micros(1))));
        if std::mem::take(&mut d.missed) > 0 && !d.miss_log.limit(now) {
            log_warn!(
                "{}.{}: Too many routes for damping, it has forgotten some of them",
                self.protos[c.proto].name,
                c.name
            );
        }
        match due {
            Some(t) if self.timer_active(timer) && self.timer_expires(timer) == t => {}
            Some(t) => self.timer_set(timer, t),
            None => self.timer_stop(timer),
        }
    }
    /// Move all planned times.
    #[cfg(test)]
    pub(crate) fn damping_shift_time(&mut self, ch: ChannelId, by: Btime) {
        let Some(d) = self.channels[ch].damping.as_deref_mut() else { return };
        for h in d.histories.places.iter_mut().flatten() {
            (h.due, h.updated) = (h.due + by, h.updated + by);
        }
        for queue in [&mut d.histories.release, &mut d.histories.expiry] {
            *queue = std::mem::take(queue).into_iter().map(|(t, p)| (t + by, p)).collect();
        }
        self.damping_arm(ch);
    }
    fn damping_release(&mut self, ch: ChannelId, keys: Vec<Key>) {
        // Routes of a channel going down are being removed. Those of a channel which
        // returned to `Start` for a graceful restart are still in use.
        if matches!(self.channels[ch].state, ChState::Flushing | ChState::Down) {
            return;
        }
        for k in keys {
            if let Some(src) = self.rt_find_source(k.proto, k.private_id) {
                self.rte_release_damped(ch, &k.net, &src);
            }
        }
    }

    /// Lines about damping of a channel in `show protocols all`; nothing when it
    /// is not enabled.
    pub fn damping_show_info(&self, cli: &CliRef, ch: ChannelId) {
        let Some(d) = self.channels[ch].damping.as_deref() else { return };
        let cf = &d.cf;
        cli_msg!(
            cli,
            -1006,
            "    Damping:        {} suppressed, {} with history",
            d.suppressed(),
            d.histories()
        );
        cli_msg!(
            cli,
            -1006,
            "      Thresholds:   suppress {}, reuse {}, maximum {:.0}",
            cf.suppress,
            cf.reuse,
            cf.ceiling()
        );
        cli_msg!(
            cli,
            -1006,
            "      Times:        half life {:.0} s, max suppress {:.0} s",
            cf.half_life,
            cf.max_suppress_time
        );
        cli_msg!(
            cli,
            -1006,
            "      Penalties:    withdraw {}, readvertise {}, change {}",
            cf.withdraw_penalty,
            cf.readvertise_penalty,
            cf.change_penalty
        );
    }
    /// Line about a route with a history in `show route all`.
    pub(crate) fn damping_show_route(&self, cli: &CliRef, n: &NetAddr, r: &Rte) {
        let damping = self.channels.get(r.sender(self)).and_then(|c| c.damping.as_deref());
        let Some(s) = damping.and_then(|d| d.status(self.now(), n, &r.src)) else { return };
        if s.suppressed {
            cli_msg!(
                cli,
                -1012,
                "\tdamping: suppressed, penalty {:.0}, {} flaps, reuse in {:.0} s",
                s.penalty,
                s.flaps,
                s.reuse_in
            );
        } else {
            cli_msg!(cli, -1012, "\tdamping: penalty {:.0}, {} flaps", s.penalty, s.flaps);
        }
    }

    fn damping_channels(&self, sel: &DampingSelect) -> Vec<ChannelId> {
        let protos = self.proto_order.iter().filter(|p| sel.proto.is_none_or(|s| s == **p));
        protos
            .flat_map(|p| self.protos.get(*p).map_or(&[][..], |p| &p.channels))
            .copied()
            .filter(|c| sel.channel.is_none_or(|s| s == *c))
            .filter(|c| self.channels.get(*c).is_some_and(|c| c.damping.is_some()))
            .collect()
    }

    /// `show damping`: all routes with a history, sorted by network.
    pub fn show_damping(&mut self, cli: &CliRef, sel: DampingSelect) {
        let mut rows = vec![];
        let channels = self.damping_channels(&sel);
        if channels.is_empty() {
            return cli_msg!(cli, 8003, "No channels with damping match");
        }
        for ch in channels {
            let Some(d) = self.channels[ch].damping.as_deref() else { continue };
            let keys = d.histories.iter().map(|h| &h.key);
            let keys = keys.filter(|k| sel.net.as_ref().is_none_or(|n| *n == k.net));
            rows.extend(keys.map(|k| (k.clone(), ch)));
        }
        rows.sort_unstable();
        cli_msg!(
            cli,
            -CODE_HEADER,
            "{:<20} {:<10} {:<16} {:>8} {:>6} {:>8}  State",
            "Network",
            "Source",
            "Protocol",
            "Penalty",
            "Flaps",
            "Reuse"
        );
        let mut rows = rows.into_iter();
        cli.set_cont(Box::new(move |core, cli| {
            for (key, ch) in rows.by_ref().take(SHOW_BATCH) {
                core.show_damping_row(cli, &key, ch);
            }
            let done = rows.len() == 0;
            if done {
                cli.end();
            }
            done
        }));
    }
    fn show_damping_row(&self, cli: &CliRef, key: &Key, ch: ChannelId) {
        // Anything may have changed since the command was entered.
        let Some(c) = self.channels.get(ch) else { return };
        let Some(s) = c.damping.as_deref().and_then(|d| d.key_status(self.now(), key)) else { return };
        let state = match (s.suppressed, s.announced) {
            (true, true) => "suppressed",
            (true, false) => "suppressed, withdrawn",
            (false, true) => "history",
            (false, false) => "history, withdrawn",
        };
        let reuse = if s.suppressed { format!("{:.0}", s.reuse_in) } else { "---".into() };
        cli_msg!(
            cli,
            -CODE_ROW,
            "{:<20} {:<10} {:<16} {:>8.0} {:>6} {:>8}  {}",
            key.net,
            RteSrc::source_number(key.class, key.private_id),
            format!("{}.{}", self.protos[c.proto].name, c.name),
            s.penalty,
            s.flaps,
            reuse,
            state
        );
    }

    /// `clear damping`: forget histories and release suppressed routes.
    pub fn clear_damping(&mut self, cli: &CliRef, sel: DampingSelect) {
        if cli.access_restricted() {
            return;
        }
        let channels = self.damping_channels(&sel);
        if channels.is_empty() {
            return cli_msg!(cli, 8003, "No channels with damping match");
        }
        let (mut cleared, mut released) = (0, 0);
        for ch in channels {
            let Some(d) = self.channels[ch].damping.as_deref_mut() else { continue };
            let (n, keys) = d.clear(|k| sel.net.as_ref().is_none_or(|n| *n == k.net));
            cleared += n;
            released += keys.len();
            self.damping_release(ch, keys);
            self.damping_arm(ch);
        }
        cli_msg!(cli, CODE_CLEARED, "{} histories cleared, {} routes released", cleared, released);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::attrs::{EaType, Eattr, Nexthop};
    use bird_lib::{Ip4, IpAddr, Scope};
    use std::cell::RefCell;

    const HALF_LIFE: i64 = 900;

    fn net(i: u32) -> NetAddr {
        NetAddr::ip4(Ip4(0x0a00_0000 | i << 8), 24)
    }
    fn source(private_id: u64) -> RteSrc {
        RteSrc {
            proto: ProtoId::NONE,
            class: &crate::testutil::DUMMY,
            private_id,
            global_id: 1,
            info: RefCell::default(),
            proto_name: RefCell::new("test".into()),
        }
    }

    /// Damping of one channel with a simulated clock.
    struct Sim {
        d: Damping,
        now: Btime,
        src: RteSrc,
    }

    impl Sim {
        fn new(change: impl FnOnce(&mut DampingConfig)) -> Sim {
            Sim { d: Damping::new(config(change), TimerId::NONE), now: Btime::secs(1_000_000), src: source(0) }
        }
        fn sleep(&mut self, seconds: i64) -> Vec<Key> {
            self.now += Btime::secs(seconds);
            self.d.run_due(self.now, usize::MAX)
        }
        fn announce(&mut self, i: u32, attr_hash: u64) -> bool {
            self.d.update(self.now, &net(i), &self.src, FlapEvent::Announce { attr_hash })
        }
        fn withdraw(&mut self, i: u32) -> bool {
            self.d.update(self.now, &net(i), &self.src, FlapEvent::Withdraw)
        }
        /// Withdraw and announce without a change of attributes.
        fn flap(&mut self, i: u32) -> bool {
            self.withdraw(i);
            self.announce(i, 1)
        }
        fn status(&self, i: u32) -> Option<DampingStatus> {
            self.d.status(self.now, &net(i), &self.src)
        }
        #[track_caller]
        fn assert_penalty(&self, i: u32, want: f64) {
            let p = self.status(i).expect("history is missing").penalty;
            assert!((p - want).abs() < 0.01, "penalty {p}, expected {want}");
        }
    }

    fn config(change: impl FnOnce(&mut DampingConfig)) -> Rc<DampingConfig> {
        let mut cf = DampingConfig::default();
        change(&mut cf);
        assert_eq!(cf.validate(), Ok(()));
        Rc::new(cf)
    }

    #[test]
    fn stable_routes_have_no_history() {
        let mut s = Sim::new(|_| {});
        for _ in 0..100 {
            assert!(!s.announce(1, 7));
            s.sleep(1);
        }
        assert_eq!((s.d.histories(), s.status(1)), (0, None));
        // Neither has a withdraw of an unknown route.
        s.withdraw(2);
        assert_eq!(s.d.histories(), 0);
        assert_eq!(s.d.next_due(), None);
    }

    #[test]
    fn penalties_of_events() {
        let mut s = Sim::new(|c| c.readvertise_penalty = 300);
        s.announce(1, 1);
        s.withdraw(1);
        s.assert_penalty(1, 1000.0);
        s.withdraw(1);
        s.assert_penalty(1, 1000.0);
        s.announce(1, 1);
        s.assert_penalty(1, 1300.0);
        s.announce(1, 1);
        s.assert_penalty(1, 1300.0);
        s.announce(1, 2);
        s.assert_penalty(1, 1800.0);
        assert_eq!(s.status(1).unwrap().flaps, 3);
        assert_eq!(s.d.suppressed(), 0);
    }

    #[test]
    fn exponential_decay() {
        let mut s = Sim::new(|_| {});
        s.announce(1, 1);
        s.flap(1);
        s.flap(1);
        s.assert_penalty(1, 2000.0);
        s.sleep(HALF_LIFE / 2);
        s.assert_penalty(1, 2000.0 / 2f64.sqrt());
        s.sleep(HALF_LIFE / 2);
        s.assert_penalty(1, 1000.0);
        // The penalty is computed from the last event, not from the last query.
        s.flap(1);
        s.assert_penalty(1, 2000.0);
        s.sleep(2 * HALF_LIFE);
        s.assert_penalty(1, 500.0);
    }

    #[test]
    fn suppression_and_release_time() {
        let mut s = Sim::new(|_| {});
        s.announce(1, 1);
        s.announce(2, 1);
        for i in 1..=6 {
            assert!(!s.flap(1), "flap {i}");
        }
        s.assert_penalty(1, 6000.0);
        // The threshold must be exceeded, not only reached.
        assert_eq!(s.d.suppressed(), 0);
        assert!(s.flap(1));
        s.assert_penalty(1, 7000.0);
        assert!(!s.announce(2, 1), "another route is not affected");

        // 7000 decays to 750 in log2(7000 / 750) half lives, 2900.153 s.
        let st = s.status(1).unwrap();
        let expected = HALF_LIFE as f64 * (7000f64 / 750.0).log2();
        assert!((expected - 2900.153).abs() < 0.001);
        assert!((st.reuse_in.0 as f64 / 1e6 - expected).abs() < 1e-3);
        assert_eq!(s.d.next_due(), Some(s.now + st.reuse_in));

        assert!(s.sleep(2900).is_empty());
        assert!(s.status(1).unwrap().suppressed);
        assert!(s.announce(1, 1), "still suppressed, though nothing has changed");
        assert_eq!(s.sleep(1), [Key::new(&net(1), &s.src)]);
        let st = s.status(1).unwrap();
        assert!(!st.suppressed && st.penalty <= 750.0 && st.penalty > 749.0);
        assert!(!s.announce(1, 1));
    }

    #[test]
    fn ceiling_limits_time_of_suppression() {
        let mut s = Sim::new(|_| {});
        assert_eq!(s.d.cf.ceiling(), 12000.0);
        s.announce(1, 1);
        for _ in 0..1000 {
            s.flap(1);
        }
        s.assert_penalty(1, 12000.0);
        assert_eq!(s.status(1).unwrap().reuse_in, Btime::secs(3600));
        assert!(s.sleep(3599).is_empty());
        assert_eq!(s.sleep(1).len(), 1);
    }

    #[test]
    fn threshold_equal_to_ceiling_is_usable() {
        let mut s = Sim::new(|c| c.suppress = 12000);
        s.announce(1, 1);
        for _ in 0..12 {
            assert!(!s.flap(1));
        }
        assert!(s.flap(1));
        s.assert_penalty(1, 12000.0);
    }

    #[test]
    fn history_is_removed_below_half_of_reuse_threshold() {
        let mut s = Sim::new(|_| {});
        s.announce(1, 1);
        s.flap(1);
        // 1000 decays to 375 in log2(1000 / 375) half lives, 1273.53 s.
        s.sleep(1273);
        assert!(s.status(1).is_some());
        s.sleep(1);
        assert_eq!(s.status(1), None);
        assert_eq!((s.d.histories.expiry.len(), s.d.histories.release.len(), s.d.next_due()), (0, 0, None));
        // The route itself is still known as announced.
        s.withdraw(1);
        s.assert_penalty(1, 1000.0);
    }

    #[test]
    fn old_history_is_forgotten_without_the_timer() {
        let mut s = Sim::new(|_| {});
        s.announce(1, 1);
        for _ in 0..7 {
            s.flap(1);
        }
        s.now += Btime::secs(2901);
        assert!(!s.announce(1, 1), "release was due before the event");
        s.now += Btime::secs(2 * HALF_LIFE);
        s.flap(1);
        s.assert_penalty(1, 1000.0);
        assert_eq!(s.status(1).unwrap().flaps, 1);
        assert!(s.sleep(1).is_empty());
    }

    #[test]
    fn low_penalties_accumulate() {
        let mut s = Sim::new(|c| c.change_penalty = 100);
        for i in 0..70 {
            s.announce(1, i);
        }
        s.assert_penalty(1, 6900.0);
        assert_eq!(s.d.suppressed(), 1);
        s.announce(2, 0);
        s.announce(2, 1);
        s.sleep(HALF_LIFE - 1);
        assert!(s.status(2).is_some());
        s.sleep(1);
        assert_eq!(s.status(2), None);
    }

    #[test]
    fn small_flaps_add_up_when_frequent() {
        // 400 falls below half of the reuse threshold in 84 s, before the next flap.
        let mut s = Sim::new(|c| c.change_penalty = 400);
        s.announce(1, 0);
        for i in 1..46 {
            s.sleep(85);
            assert!(!s.announce(1, i), "flap {i}");
        }
        s.sleep(85);
        // The sum of 400 * 2^(-85 / 900 * i) approaches 6313.
        assert!(s.announce(1, 46));
    }

    /// The penalty may be above the threshold already after a change of the configuration.
    #[test]
    fn only_a_flap_suppresses() {
        fn events(c: &mut DampingConfig) {
            (c.withdraw_penalty, c.readvertise_penalty) = (0, 1000);
        }
        let mut s = Sim::new(events);
        s.announce(1, 1);
        for _ in 0..3 {
            s.flap(1);
        }
        let lower = config(|c| {
            events(c);
            c.suppress = 2000;
        });
        s.d.reconfigure(s.now, lower);
        assert!(!s.withdraw(1), "a withdraw without a penalty");
        assert!(s.announce(1, 1));
    }

    #[test]
    fn late_timer_does_not_prolong_histories() {
        for is_reconfigured in [false, true] {
            let mut s = Sim::new(|_| {});
            s.announce(1, 1);
            for _ in 0..7 {
                s.flap(1);
            }
            // The release is due in 2901 s and the history ends one half life later.
            s.now += Btime::secs(2901 + HALF_LIFE + 1);
            let released = match is_reconfigured {
                true => s.d.reconfigure(s.now, config(|c| c.reuse = 700)),
                false => s.d.run_due(s.now, usize::MAX),
            };
            assert_eq!((released.len(), s.status(1)), (1, None), "{is_reconfigured}");
        }
    }

    #[test]
    fn history_continues_while_withdrawn() {
        let mut s = Sim::new(|_| {});
        s.announce(1, 1);
        for _ in 0..7 {
            s.flap(1);
        }
        s.withdraw(1);
        let st = s.status(1).unwrap();
        assert!(st.suppressed && !st.announced);
        s.sleep(60);
        assert!(s.announce(1, 1), "still suppressed when it comes back");
        assert!(s.status(1).unwrap().announced);
    }

    #[test]
    fn session_restart_is_not_a_flap() {
        let mut s = Sim::new(|c| c.readvertise_penalty = 1000);
        s.announce(1, 1);
        s.announce(2, 1);
        for _ in 0..4 {
            s.flap(1);
        }
        s.assert_penalty(1, 8000.0);
        for _ in 0..10 {
            s.d.session_down();
            assert!(!s.status(1).unwrap().announced);
            // Suppression survives the session.
            assert!(s.announce(1, 1));
            assert!(!s.announce(2, 1));
        }
        s.assert_penalty(1, 8000.0);
        assert_eq!(s.status(2), None);
        // A withdraw before the end of the session is a flap.
        s.withdraw(2);
        s.d.session_down();
        s.announce(2, 1);
        s.assert_penalty(2, 2000.0);
    }

    #[test]
    fn exempt_route_has_no_history() {
        let mut s = Sim::new(|_| {});
        s.announce(1, 1);
        for _ in 0..7 {
            s.flap(1);
        }
        assert_eq!(s.d.suppressed(), 1);
        s.d.exempt(&net(1), &s.src);
        assert_eq!((s.d.histories(), s.d.suppressed(), s.d.next_due()), (0, 0, None));
    }

    #[test]
    fn routes_of_different_sources_are_independent() {
        let mut s = Sim::new(|_| {});
        s.announce(1, 1);
        for _ in 0..7 {
            s.flap(1);
        }
        s.src = source(5);
        assert!(!s.announce(1, 1));
        s.withdraw(1);
        s.assert_penalty(1, 1000.0);
    }

    #[test]
    fn reconfiguration_keeps_history() {
        let mut s = Sim::new(|_| {});
        s.announce(1, 1);
        s.announce(2, 1);
        for _ in 0..8 {
            s.flap(1);
        }
        s.flap(2);
        s.sleep(HALF_LIFE);
        s.assert_penalty(1, 4000.0);
        assert!(s.d.reconfigure(s.now, config(|_| {})).is_empty());

        // Another half life applies from now on.
        let half = config(|c| {
            c.half_life = Btime::secs(300);
            c.max_suppress_time = Btime::secs(3000);
        });
        assert!(s.d.reconfigure(s.now, half).is_empty());
        s.assert_penalty(1, 4000.0);
        let want = 300.0 * (4000f64 / 750.0).log2();
        assert!((s.status(1).unwrap().reuse_in.0 as f64 / 1e6 - want).abs() < 1e-3);
        s.assert_penalty(2, 500.0);
        s.sleep(300);
        s.assert_penalty(1, 2000.0);
        assert_eq!(s.status(2), None, "250 is below half of the reuse threshold");

        // A lower ceiling applies at once.
        s.d.reconfigure(s.now, config(|c| {
            c.suppress = 1400;
            c.max_suppress_time = Btime::secs(HALF_LIFE);
        }));
        s.assert_penalty(1, 1500.0);
        assert!(s.status(1).unwrap().suppressed);

        // A reuse threshold above the penalty releases the route.
        let released = s.d.reconfigure(s.now, config(|c| c.reuse = 1500));
        assert_eq!(released, [Key::new(&net(1), &s.src)]);
        assert!(!s.status(1).unwrap().suppressed);
        assert_eq!(s.d.histories.release.len() + s.d.histories.expiry.len(), s.d.histories());
    }

    #[test]
    fn clearing() {
        let mut s = Sim::new(|_| {});
        for i in 1..=4 {
            s.announce(i, 1);
            for _ in 0..5 + i {
                s.flap(i);
            }
        }
        assert_eq!((s.d.histories(), s.d.suppressed()), (4, 3));
        let (n, released) = s.d.clear(|k| k.net == net(1) || k.net == net(4));
        assert_eq!((n, released), (2, vec![Key::new(&net(4), &s.src)]));
        let (n, released) = s.d.clear(|_| true);
        assert_eq!((n, released.len()), (2, 2));
        assert_eq!((s.d.histories(), s.d.suppressed(), s.d.next_due()), (0, 0, None));
        assert!(!s.flap(4), "the beginning of a new history");
        s.assert_penalty(4, 1000.0);
    }

    #[test]
    fn releases_are_limited_per_run_and_ordered() {
        let mut s = Sim::new(|_| {});
        for i in 0..10 {
            s.announce(i, 1);
            for _ in 0..10 {
                s.flap(i);
            }
            s.now += Btime::secs(1);
        }
        s.now += Btime::secs(3600);
        let first = s.d.run_due(s.now, 4);
        assert_eq!(first, (0..4).map(|i| Key::new(&net(i), &s.src)).collect::<Vec<_>>());
        assert!(s.d.next_due().unwrap() <= s.now, "the rest must be done soon");
        assert_eq!(s.d.run_due(s.now, 100).len(), 6);
    }

    #[test]
    fn number_of_histories_is_bounded() {
        let mut s = Sim::new(|_| {});
        s.announce(0, 1);
        for _ in 0..7 {
            s.flap(0);
        }
        let n = MAX_HISTORY as u32 + 1000;
        for i in 1..n {
            let net = NetAddr::ip4(Ip4(i), 32);
            s.now += Btime(1);
            s.d.update(s.now, &net, &s.src, FlapEvent::Announce { attr_hash: 1 });
            s.d.update(s.now, &net, &s.src, FlapEvent::Withdraw);
        }
        assert_eq!(s.d.histories(), MAX_HISTORY);
        let size = s.d.mem_size() / MAX_HISTORY;
        assert!((50..300).contains(&size), "{size} octets for a history");
        assert_eq!(s.d.histories.expiry.len() + s.d.histories.release.len(), MAX_HISTORY);
        assert!(s.status(0).unwrap().suppressed, "suppressed routes are not forgotten");
        // The oldest history with the lowest penalty was dropped.
        assert_eq!(s.d.status(s.now, &NetAddr::ip4(Ip4(1), 32), &s.src), None);
        assert!(s.d.status(s.now, &NetAddr::ip4(Ip4(n - 1), 32), &s.src).is_some());
    }

    #[test]
    fn announced_routes_need_no_memory_later() {
        let (mut set, mut missed) = (Announced::default(), 0);
        (0..100_000).for_each(|i| assert_eq!(set.insert(i, i, &mut missed), None));
        let full = set.0.allocation_size();
        (0..99_000).for_each(|i| assert!(set.remove(i)));
        assert!(set.0.allocation_size() < full / 10);
        assert!((99_000..100_000).all(|i| set.contains(i)) && !set.contains(0) && missed == 0);
    }

    #[test]
    fn configuration_is_checked() {
        let check = |f: fn(&mut DampingConfig)| {
            let mut cf = DampingConfig::default();
            f(&mut cf);
            cf.validate().unwrap_err()
        };
        assert!(check(|c| c.reuse = 6000).contains("lower than suppress"));
        assert!(check(|c| c.reuse = 0).contains("positive"));
        assert!(check(|c| c.half_life = Btime(0)).contains("half life"));
        assert!(check(|c| c.max_suppress_time = Btime(0)).contains("max suppress time"));
        assert!(check(|c| c.suppress = 12001).contains("threshold 12001 is above maximum penalty 12000"));
        assert!(check(|c| (c.withdraw_penalty, c.change_penalty) = (0, 0)).contains("without any penalty"));
        // Extreme but valid values must not break anything.
        let mut s = Sim::new(|c| {
            c.half_life = Btime::secs(1);
            c.max_suppress_time = Btime::secs(7 * 24 * 3600);
            c.withdraw_penalty = u32::MAX;
            c.suppress = u32::MAX;
        });
        s.announce(1, 1);
        s.flap(1);
        assert!(s.flap(1));
        assert!(s.status(1).unwrap().reuse_in < Btime::secs(60));
    }

    #[test]
    fn restricted_session_cannot_clear() {
        let mut core = Core::new(vec![]);
        let cli = crate::cli::Cli::detached();
        let sel = || DampingSelect { proto: None, channel: None, net: None };
        core.clear_damping(&cli, sel());
        assert_eq!(cli.take_output(), "8003 No channels with damping match\n");
        cli.restricted.set(true);
        core.clear_damping(&cli, sel());
        assert_eq!(cli.take_output(), "8007 Access denied\n");
    }

    #[test]
    fn hash_covers_received_attributes_only() {
        let mut a = Rta::new(Rts::Bgp, Scope::Universe, Rtd::Unicast);
        a.from = IpAddr::parse("10.0.0.1").unwrap();
        a.nh.push(Nexthop { gw: a.from, ..Nexthop::default() });
        a.eattrs.set(Eattr::int(0x0404, 0x80, EaType::Int, 5));
        let h = attr_hash(&a);
        let changed = |f: fn(&mut Rta)| {
            let mut b = a.clone();
            f(&mut b);
            attr_hash(&b) != h
        };
        assert!(!changed(|_| {}));
        assert!(!changed(|a| a.pref = 200));
        assert!(!changed(|a| a.igp_metric = 200));
        assert!(changed(|a| a.eattrs.set_int(0x0404, 0x80, EaType::Int, 6)));
        assert!(changed(|a| a.eattrs.set_int(0x0405, 0x80, EaType::Int, 6)));
        assert!(changed(|a| drop(a.eattrs.remove(0x0404))));
        assert!(changed(|a| a.nh[0].gw = IpAddr::parse("10.0.0.2").unwrap()));
        assert!(changed(|a| a.nh[0].labels.push(100)));
        assert!(!changed(|a| a.eattrs.set_int(EA_BABEL_SEQNO, 0, EaType::Int, 6)));
    }

    #[test]
    fn hash_ignores_resolution_of_recursive_next_hops() {
        use crate::hostcache::HostEntry;
        use crate::table::TableId;
        let entry = |addr: &str| {
            let addr = IpAddr::parse(addr).unwrap();
            Rc::new(HostEntry::new([addr, addr], TableId::NONE, TableId::NONE, None))
        };
        let mut a = Rta::new(Rts::Bgp, Scope::Universe, Rtd::Unicast);
        a.hostentry = Some(entry("192.0.2.1"));
        a.nh.push(Nexthop { labels: [500, 16].as_slice().into(), labels_orig: 1, ..Nexthop::default() });
        let h = attr_hash(&a);

        let mut b = a.clone();
        b.hostentry = Some(entry("192.0.2.1"));
        b.igp_metric = 70;
        b.nh[0].labels[0] = 600;
        b.nh[0].gw = IpAddr::parse("10.0.0.2").unwrap();
        assert_eq!(attr_hash(&b), h);
        b.dest = Rtd::Unreachable;
        assert_eq!(attr_hash(&b), h);
        b.nh[0].labels[1] = 17;
        assert_ne!(attr_hash(&b), h, "own label");
        a.hostentry = Some(entry("192.0.2.2"));
        assert_ne!(attr_hash(&a), h, "next hop");
    }
}
