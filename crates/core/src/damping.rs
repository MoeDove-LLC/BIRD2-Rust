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
//! | import path, before the filter | [`Core::damping_attr_hash`] |
//! | import path, after the filter and before MPLS, even for rejected routes | [`Core::damping_import`] |
//! | import path, withdraw by the protocol | [`Core::damping_withdraw`] |
//! | `show protocols all` | [`Core::damping_show_info`] |
//! | `show damping`, `clear damping` | [`Core::show_damping`], [`Core::clear_damping`] |
//!
//! In the other direction the table is asked by
//! [`Core::rte_release_damped`](crate::Core::rte_release_damped) to use a route
//! again.
//!
//! [`RteFlags::DAMPED`]: crate::table::RteFlags::DAMPED

use crate::attrs::{Rta, RteSrc, EA_DAMPING};
use crate::channel::{ChState, ChannelId};
use crate::cli::CliRef;
use crate::conf::{CfResult, Parser};
use crate::evloop::{Owner, TimerId};
use crate::log::RateLimit;
use crate::proto::ProtoId;
use crate::table::{Rte, RteFlags};
use crate::{cli_msg, log_warn, Core};
use bird_lib::{Btime, NetAddr};
use std::collections::hash_map::{DefaultHasher, RandomState};
use std::collections::{BTreeSet, HashMap};
use std::hash::{BuildHasher, Hash, Hasher};
use std::rc::Rc;

/// Upper bound of routes with a history in one channel. A neighbor could
/// otherwise exhaust memory by flapping with ever new prefixes.
const MAX_HISTORY: usize = 1 << 19;
/// Routes released by one run of the timer; the rest follows in the next
/// iteration of the main loop.
const RELEASE_BATCH: usize = 256;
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
        self.reuse as f64 * 2f64.powf(self.max_suppress_time.0 as f64 / self.half_life.0 as f64)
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
    fn decay(&self, penalty: f64, time: Btime) -> f64 {
        penalty * 2f64.powf(-(time.0.max(0) as f64) / self.half_life.0 as f64)
    }
    /// Time in which `penalty` decays to `target`.
    fn time_to(&self, penalty: f64, target: f64) -> Btime {
        if penalty <= target {
            return Btime::ZERO;
        }
        Btime((self.half_life.0 as f64 * (penalty / target).log2()).ceil() as i64)
    }
    /// How long a history with the penalty is worth keeping: until the penalty
    /// falls below half of the reuse threshold. Penalties configured lower than
    /// that would never add up, therefore they are kept for one half life.
    fn time_to_forget(&self, penalty: f64) -> Btime {
        let limit = self.reuse as f64 / 2.0;
        if penalty <= limit {
            self.half_life
        } else {
            self.time_to(penalty, limit)
        }
    }
}

/// Keywords of [`parse_damping`].
pub const KEYWORDS: &[&str] = &[
    "damping",
    "half",
    "life",
    "reuse",
    "suppress",
    "max",
    "time",
    "withdraw",
    "readvertise",
    "change",
    "penalty",
];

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
}

impl Key {
    fn new(n: &NetAddr, src: &RteSrc) -> Key {
        Key { net: n.clone(), proto: src.proto, private_id: src.private_id }
    }
}

/// History of one route which has flapped.
#[derive(Clone, Debug)]
struct History {
    /// Figure of merit at `updated`.
    penalty: f64,
    updated: Btime,
    suppressed: bool,
    flaps: u32,
    /// The last event was a withdraw by the neighbor, so the next announcement
    /// is a readvertisement.
    withdrawn: bool,
    /// Time of release or removal, as stored in the respective queue.
    due: Btime,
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
struct Announced {
    table: hashbrown::HashTable<(u64, u64)>,
    hasher: RandomState,
}

impl Announced {
    fn hash(&self, k: &Key) -> u64 {
        self.hasher.hash_one(k)
    }
    fn contains(&self, k: &Key) -> bool {
        let h = self.hash(k);
        self.table.find(h, |e| e.0 == h).is_some()
    }
    /// Store and return the previous attributes.
    fn insert(&mut self, k: &Key, attr_hash: u64) -> Option<u64> {
        let h = self.hash(k);
        if let Some(e) = self.table.find_mut(h, |e| e.0 == h) {
            return Some(std::mem::replace(&mut e.1, attr_hash));
        }
        self.table.insert_unique(h, (h, attr_hash), |e| e.0);
        None
    }
    fn remove(&mut self, k: &Key) -> bool {
        let h = self.hash(k);
        self.table.find_entry(h, |e| e.0 == h).map(|e| e.remove()).is_ok()
    }
}

/// State of damping of one channel.
pub struct Damping {
    pub cf: Rc<DampingConfig>,
    history: HashMap<Key, History>,
    announced: Announced,
    /// Suppressed routes by the time of their release.
    release: BTreeSet<(Btime, Key)>,
    /// Other histories by the time of their removal.
    expiry: BTreeSet<(Btime, Key)>,
    /// Histories dropped because there were too many of them.
    evicted: u64,
    evict_log: RateLimit,
    timer: TimerId,
}

impl Damping {
    pub(crate) fn new(cf: Rc<DampingConfig>, timer: TimerId) -> Damping {
        Damping {
            cf,
            history: HashMap::new(),
            announced: Announced::default(),
            release: BTreeSet::new(),
            expiry: BTreeSet::new(),
            evicted: 0,
            evict_log: RateLimit::log_default(),
            timer,
        }
    }

    /// Account an event and return whether the route is to be suppressed.
    /// Outside of this module use [`Core::damping_import`], which also takes
    /// care of the timer.
    pub fn update(&mut self, now: Btime, n: &NetAddr, src: &RteSrc, ev: FlapEvent) -> bool {
        let key = Key::new(n, src);
        self.catch_up(now, &key);

        let penalty = match ev {
            FlapEvent::Announce { attr_hash } => {
                let was_withdrawn = self
                    .history
                    .get_mut(&key)
                    .is_some_and(|h| std::mem::replace(&mut h.withdrawn, false));
                match self.announced.insert(&key, attr_hash) {
                    Some(old) if old != attr_hash => self.cf.change_penalty,
                    Some(_) => 0,
                    None if was_withdrawn => self.cf.readvertise_penalty,
                    None => 0,
                }
            }
            FlapEvent::Withdraw if self.announced.remove(&key) => self.cf.withdraw_penalty,
            FlapEvent::Withdraw => 0,
        };
        if penalty != 0 {
            self.charge(now, &key, penalty);
        }
        match self.history.get_mut(&key) {
            Some(h) => {
                h.withdrawn |= ev == FlapEvent::Withdraw;
                h.suppressed
            }
            None => false,
        }
    }

    /// Do what is due for one route and was not done by the timer yet.
    fn catch_up(&mut self, now: Btime, key: &Key) {
        let Some(h) = self.history.get(key).filter(|h| h.due <= now) else { return };
        if h.suppressed {
            self.unsuppress(now, key);
        } else {
            self.forget_history(key);
        }
    }

    fn charge(&mut self, now: Btime, key: &Key, penalty: u32) {
        let mut h = match self.unqueue(key) {
            Some(h) => h,
            None if self.make_room() => {
                History { penalty: 0.0, updated: now, suppressed: false, flaps: 0, withdrawn: false, due: now }
            }
            None => return,
        };
        // Compared before the limitation to the ceiling, as the threshold may
        // be equal to it.
        let sum = self.cf.decay(h.penalty, now - h.updated) + penalty as f64;
        h.suppressed |= sum > self.cf.suppress as f64;
        h.penalty = sum.min(self.cf.ceiling());
        h.updated = now;
        h.flaps = h.flaps.saturating_add(1);
        self.enqueue(key.clone(), h);
    }

    /// Take a history out together with its item in a queue.
    fn unqueue(&mut self, key: &Key) -> Option<History> {
        let (key, h) = self.history.remove_entry(key)?;
        let queue = if h.suppressed { &mut self.release } else { &mut self.expiry };
        queue.remove(&(h.due, key));
        Some(h)
    }
    fn enqueue(&mut self, key: Key, mut h: History) {
        let (queue, time) = if h.suppressed {
            (&mut self.release, self.cf.time_to(h.penalty, self.cf.reuse as f64))
        } else {
            (&mut self.expiry, self.cf.time_to_forget(h.penalty))
        };
        h.due = h.updated + time;
        queue.insert((h.due, key.clone()));
        self.history.insert(key, h);
    }
    /// Ensure space for another history at the expense of the least important
    /// one. Suppressed routes are never dropped.
    fn make_room(&mut self) -> bool {
        if self.history.len() < MAX_HISTORY {
            return true;
        }
        self.evicted += 1;
        let Some((_, key)) = self.expiry.pop_first() else { return false };
        self.history.remove(&key);
        true
    }
    fn unsuppress(&mut self, now: Btime, key: &Key) {
        if let Some(mut h) = self.unqueue(key) {
            h.penalty = self.cf.decay(h.penalty, now - h.updated);
            h.updated = now;
            h.suppressed = false;
            self.enqueue(key.clone(), h);
        }
    }
    fn forget_history(&mut self, key: &Key) -> bool {
        self.unqueue(key).is_some_and(|h| h.suppressed)
    }

    /// Forget everything about a route, as it is exempt from damping.
    fn exempt(&mut self, n: &NetAddr, src: &RteSrc) {
        let key = Key::new(n, src);
        self.announced.remove(&key);
        self.forget_history(&key);
    }

    /// Process histories whose time has come and return routes to be released.
    /// At most `max` routes are released at once.
    pub(crate) fn run_due(&mut self, now: Btime, max: usize) -> Vec<Key> {
        while self.expiry.first().is_some_and(|(t, _)| *t <= now) {
            if let Some((_, key)) = self.expiry.pop_first() {
                self.history.remove(&key);
            }
        }
        let due: Vec<Key> =
            self.release.iter().take_while(|(t, _)| *t <= now).take(max).map(|(_, k)| k.clone()).collect();
        due.iter().for_each(|k| self.unsuppress(now, k));
        due
    }
    /// When [`Damping::run_due`] should be called again.
    pub(crate) fn next_due(&self) -> Option<Btime> {
        let release = self.release.first().map(|(t, _)| *t);
        let expiry = self.expiry.first().map(|(t, _)| *t + EXPIRY_SLACK);
        release.into_iter().chain(expiry).min()
    }

    /// Switch to other parameters. Histories are kept with penalties of the
    /// present moment; returns routes whose suppression is over.
    pub(crate) fn reconfigure(&mut self, now: Btime, cf: Rc<DampingConfig>) -> Vec<Key> {
        let old = std::mem::replace(&mut self.cf, cf);
        if *old == *self.cf {
            return vec![];
        }
        self.release.clear();
        self.expiry.clear();
        for (key, mut h) in std::mem::take(&mut self.history) {
            h.penalty = old.decay(h.penalty, now - h.updated).min(self.cf.ceiling());
            h.updated = now;
            self.enqueue(key, h);
        }
        self.run_due(now, usize::MAX)
    }
    /// Remove selected histories and return suppressed routes among them.
    fn clear(&mut self, sel: impl Fn(&Key) -> bool) -> (usize, Vec<Key>) {
        let mut keys: Vec<Key> = self.history.keys().filter(|k| sel(k)).cloned().collect();
        let n = keys.len();
        keys.retain(|k| self.forget_history(k));
        keys.sort_unstable();
        (n, keys)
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
        let h = self.history.get(key)?;
        Some(DampingStatus {
            penalty: self.cf.decay(h.penalty, now - h.updated),
            flaps: h.flaps,
            suppressed: h.suppressed,
            announced: self.announced.contains(key),
            reuse_in: if h.suppressed { (h.due - now).max(Btime::ZERO) } else { Btime::ZERO },
        })
    }
    /// Number of suppressed routes, including those which are withdrawn now.
    pub fn suppressed(&self) -> usize {
        self.release.len()
    }
    /// Number of routes with a history.
    pub fn histories(&self) -> usize {
        self.history.len()
    }
}

/// Hash of attributes as announced by the neighbor. Properties which the router
/// adds itself are left out: a change of a recursive next hop, of the IGP metric
/// or of the configured preference is not a flap.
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
    for e in a.eattrs.iter().filter(|e| !e.undef) {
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

    /// Hash of received attributes for [`Core::damping_import`], `None` for a
    /// channel without damping. To be called before the import filter.
    pub(crate) fn damping_attr_hash(&self, ch: ChannelId, r: &Rte) -> Option<u64> {
        self.channels[ch].damping.is_some().then(|| attr_hash(&r.attrs))
    }
    /// Account an announcement of a route by the protocol and mark the route
    /// when it is to be suppressed. Repeated import of the same route, as during
    /// a reload, has no effect on the history. Routes rejected by the filter are
    /// accounted too, as the neighbor announces them, but never marked.
    pub(crate) fn damping_import(&mut self, ch: ChannelId, n: &NetAddr, r: &mut Rte, attr_hash: u64) {
        let now = self.now();
        let Some(d) = self.channels[ch].damping.as_deref_mut() else { return };
        // `damping = false` in the import filter.
        if r.attrs.eattrs.get_int(EA_DAMPING, 1) == 0 {
            d.exempt(n, &r.src);
        } else if d.update(now, n, &r.src, FlapEvent::Announce { attr_hash }) && !r.is_filtered() {
            r.flags |= RteFlags::DAMPED;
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

    fn damping_timer(&mut self, ch: ChannelId) {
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
        let (timer, due) = (d.timer, d.next_due());
        if std::mem::take(&mut d.evicted) > 0 && !d.evict_log.limit(now) {
            log_warn!(
                "{}.{}: Too many flapping routes, damping has forgotten some of them",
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
    fn damping_release(&mut self, ch: ChannelId, keys: Vec<Key>) {
        // Without a session there are no routes in the table.
        if self.channels[ch].state != ChState::Up {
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
        let damping = self.channels.get(r.sender).and_then(|c| c.damping.as_deref());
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
            let keys = d.history.keys().filter(|k| sel.net.as_ref().is_none_or(|n| *n == k.net));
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
            key.private_id,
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
