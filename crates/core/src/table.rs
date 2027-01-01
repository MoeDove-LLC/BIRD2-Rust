//! Routing tables (`nest/rt-table.c`).
//!
//! A change of a table is applied at once, but channels learn about it from
//! an [`Announce`] processed through the deferred queue. This replaces nested
//! synchronous announcements of the C code: a protocol can call
//! [`Core::rte_update`] from any of its hooks. The visible order of changes is
//! the same.

mod announce;
mod batch;
mod flowspec;
mod lengths;
mod lookup;
mod maintenance;
mod policy;
mod refused;
mod replay;
mod routes;
mod targets;
#[cfg(test)]
mod tests;
mod update;
mod watched;

pub(crate) use policy::PolicyDecision;
pub use policy::{InputRefresh, MissingHop};
pub use routes::Routes;
pub use targets::WantedTargets;
pub(crate) use update::groups_of;
pub use update::LaterUpdates;

use crate::arena::{Id, ShortId};
use crate::attrs::{Rta, RteSrc};
use crate::channel::{Channel, ChannelId};
use crate::conf::Config;
use crate::evloop::{EventId, Hook, Owner, TimerId};
use crate::fib::{Fib, FibCursor, FibNode, Vacancy};
use crate::hostcache::HostCache;
use crate::log::RateLimit;
use crate::proto::{ProtoId, WithCopy, D_STATES};
use crate::trie::Trie;
use crate::{log_err, log_trace, Core};
pub(crate) use announce::Change;
pub(crate) use batch::Batch;
use bird_lib::{bits::Hmap, time::ShortTime, Btime, NetAddr, NetType};
pub(crate) use maintenance::NETS_PER_RUN;
use lengths::LengthIndex;
use targets::{Heard, TargetIndex};
use refused::Refused;
use watched::WatchedHops;
use smallvec::SmallVec;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

bitflags::bitflags! {
    /// `REF_*`; copy-on-write is handled by the type system.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct RteFlags: u8 {
        /// Kept for revalidation against unicast routes.
        const FLOW_INVALID = 1;
        /// Rejected by the import filter and kept.
        const FILTERED = 2;
        /// Not refreshed yet in a refresh cycle.
        const STALE = 4;
        /// Scheduled for removal.
        const DISCARD = 8;
        /// Scheduled for modification.
        const MODIFY = 16;
        /// Suppressed by route damping.
        const DAMPED = 32;
        /// The next hop cannot be reached, so the route waits until it can be.
        const UNRESOLVED = 64;
        /// The next hop was chosen by a filter or by a neighbor, so its interface is not watched
        /// by the protocol but by the table.
        const WATCHED = 128;
        /// All reasons why a route is not used.
        const INVALID = Self::FILTERED.bits() | Self::DAMPED.bits() | Self::UNRESOLVED.bits()
            | Self::FLOW_INVALID.bits();
    }
}

/// A route of some network. The network itself is always passed along.
#[derive(Clone, Debug)]
pub struct Rte {
    pub attrs: Rc<Rta>,
    pub src: Rc<RteSrc>,
    /// Channel which imported the route, `NONE` for temporary ones.
    pub sender: ShortId<Channel>,
    /// Identifier unique in the table.
    pub id: u32,
    pub lastmod: ShortTime,
    pub flags: RteFlags,
    /// Protocol-specific flags. Those in [`Rte::NET_FLAGS`] are about the network. They are
    /// valid in its first route, which passes them to the next first one.
    pub pflags: u8,
}

impl Rte {
    pub const NET_FLAGS: u8 = 0xf0;

    /// Take flags of the network from a route which is not the first one any more.
    pub(crate) fn set_net_flags(&mut self, from: u8) {
        self.pflags = self.pflags & !Rte::NET_FLAGS | from & Rte::NET_FLAGS;
    }
    /// New route to be passed to [`Core::rte_update`] (`rte_get_temp`).
    pub fn new(attrs: impl Into<Rc<Rta>>, src: &Rc<RteSrc>) -> Rte {
        Rte {
            attrs: attrs.into(),
            src: src.clone(),
            sender: ShortId::NONE,
            id: 0,
            lastmod: ShortTime::default(),
            flags: RteFlags::empty(),
            pflags: 0,
        }
    }
    /// Protocol which imported the route, `NONE` for temporary ones.
    pub fn sender_proto(&self, core: &Core) -> ProtoId {
        core.channels.get(self.sender(core)).map_or(ProtoId::NONE, |c| c.proto)
    }
    /// Channel which imported the route, `NONE` for temporary ones or when it is gone.
    #[inline]
    pub fn sender(&self, core: &Core) -> ChannelId {
        core.channels.id_of(self.sender)
    }
    /// Time of the last change in a table.
    pub fn lastmod(&self) -> Btime {
        self.lastmod.into()
    }
    /// Usable for propagation (`rte_is_valid`).
    pub fn is_valid(&self) -> bool {
        !self.flags.intersects(RteFlags::INVALID)
    }
    /// Counted by the import limit even while waiting for a next hop or validation.
    pub fn is_imported(&self) -> bool {
        !self.flags.intersects(RteFlags::FILTERED | RteFlags::DAMPED)
    }
    /// Just the next hop is missing.
    pub fn is_unresolved(&self) -> bool {
        self.flags.intersection(RteFlags::INVALID) == RteFlags::UNRESOLVED
    }
    pub fn is_filtered(&self) -> bool {
        self.flags.contains(RteFlags::FILTERED)
    }
    pub fn is_damped(&self) -> bool {
        self.flags.contains(RteFlags::DAMPED)
    }
    /// The same version of a route already in a table. Attributes there are
    /// interned and an update without a change does not make a new version.
    pub fn is_same_version(&self, o: &Rte) -> bool {
        self.id == o.id
            && Rc::ptr_eq(&self.attrs, &o.attrs)
            && Rc::ptr_eq(&self.src, &o.src)
            && self.flags == o.flags
    }
    /// A filter may reject a local protection route. Changing the gateway
    /// or scope cannot make a missing VPN path usable or exportable.
    pub fn protect_vpn(&mut self) {
        self.flags.remove(RteFlags::WATCHED);
        if !self.attrs.is_vpn_protection() {
            self.attrs_mut().protect_vpn();
        }
    }
    /// Attributes for modification; copies them when shared.
    pub fn attrs_mut(&mut self) -> &mut Rta {
        Rta::make_mut(&mut self.attrs)
    }
}

// There may be many millions of them.
const _: () = assert!(size_of::<Rte>() == 32 && size_of::<Net>() == 64);

/// Network with its routes; the best route is the first one, invalid routes
/// are at the end.
#[repr(C)]
pub struct Net {
    pub addr: NetAddr,
    pub routes: Routes,
}
impl Net {
    /// The best route if there is a valid one.
    pub fn best(&self) -> Option<&Rte> {
        self.routes.first().filter(|r| r.is_valid())
    }
    /// Valid routes, from the best one.
    pub fn valid(&self) -> impl Iterator<Item = &Rte> + Clone {
        self.routes.valid()
    }
    pub fn find_src(&self, src: &Rc<RteSrc>) -> Option<&Rte> {
        self.routes.iter().find(|r| Rc::ptr_eq(&r.src, src))
    }
}
impl FibNode for Net {
    fn addr(&self) -> &NetAddr {
        &self.addr
    }
    fn prefetch(&self, step: u32) {
        self.routes.prefetch(step)
    }
}

/// Configuration of a table (`struct rtable_config`).
#[derive(Debug)]
pub struct TableConfig {
    pub name: String,
    pub addr_type: NetType,
    pub opts: RefCell<TableOpts>,
    /// Table created from this configuration.
    pub table: Cell<TableId>,
    /// Kernel protocol attached to the table, by name.
    pub krt_attached: RefCell<Vec<String>>,
}

impl TableConfig {
    /// Compare references within a configuration. They share a declaration
    /// before publication and a table ID afterwards. For a pending reload
    /// use [`Table::can_reconfigure`] against the current live table.
    pub(crate) fn same_table(&self, other: &Self) -> bool {
        std::ptr::eq(self, other) || self.is_bound_to(other.table.get())
    }

    /// Whether this declaration has been bound to the given table.
    pub fn is_bound_to(&self, id: TableId) -> bool {
        !id.is_none() && self.table.get() == id
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct TableOpts {
    pub gc_threshold: u32,
    pub gc_period: Btime,
    pub debug: u32,
    pub sorted: bool,
    pub internal: bool,
    /// Only an explicit choice overrides the needs of protocols.
    pub trie: Option<bool>,
    /// Some protocol needs a trie, although the user has not asked for it.
    pub trie_needed: bool,
    pub min_settle_time: Btime,
    pub max_settle_time: Btime,
}

impl TableOpts {
    pub(crate) fn needs_trie(&self) -> bool {
        self.trie.unwrap_or(self.trie_needed)
    }
}

/// Mode of route announcements to a channel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum RaMode {
    Undef = 0,
    Optimal = 1,
    Accepted = 2,
    Any = 3,
    Merged = 4,
    /// All routes to the zero MAC address, which stand for destinations of flooded
    /// traffic, and the best ones to other networks.
    Flood = 5,
}
impl RaMode {
    /// Mode for one network, which is never `Flood`.
    #[inline]
    pub fn for_net(self, n: &NetAddr) -> RaMode {
        if self == RaMode::Flood { RaMode::for_flooding(n) } else { self }
    }
    /// Does the channel need all routes of a changed network?
    fn needs_routes(self) -> bool {
        matches!(self, RaMode::Accepted | RaMode::Merged)
    }
    #[inline(never)]
    fn for_flooding(n: &NetAddr) -> RaMode {
        match n {
            NetAddr::Eth { mac, .. } if mac.is_zero() => RaMode::Any,
            _ => RaMode::Optimal,
        }
    }
}

/// Change of a table waiting for processing by its channels.
///
/// For one changed route, `new_best` and `old_best` tell its effect. Group selection
/// may also change which other routes can be merged, so `before` can hold the
/// previous candidates. For a change of several routes at once, each is announced
/// separately with `ty` of `Any` and without best routes, and finally the best
/// routes are announced with `before` but without `new` and `old`.
///
/// Only valid routes are here; others are the same as none. Changes of unresolved routes are
/// announced separately to channels which want them.
#[derive(Clone, Debug)]
pub struct Announce {
    pub table: TableId,
    /// `Undef` for changes announced in all modes at once.
    pub ty: RaMode,
    pub net: NetAddr,
    pub new: Option<Rte>,
    pub old: Option<Rte>,
    pub new_best: Option<Rte>,
    pub old_best: Option<Rte>,
    /// All routes before the change, when more of them than `new` and `old`
    /// have changed at once.
    pub before: Option<Box<Routes>>,
    /// All routes right after the change; present when the table has channels in
    /// `Accepted` or `Merged` mode.
    pub routes: Option<Box<Routes>>,
    /// Number of the change in its table.
    pub(crate) seq: u64,
    /// Pipes passed by the route within the current chain of announcements.
    pub(crate) trail: PipeTrail,
    /// Channels which do not know about the change yet.
    to: Listeners,
}

/// Channel which exports routes, with what is needed for each of them.
#[derive(Clone, Copy)]
struct Listener {
    ch: ChannelId,
    proto: ProtoId,
    mode: RaMode,
    with_copy: Option<WithCopy>,
    /// It hears just about routes with its targets, see [`targets`].
    by_targets: bool,
    /// See [`ChannelRt::hears_unresolved`].
    hears_unresolved: bool,
}
#[derive(Default)]
struct ListenerList {
    items: Vec<Listener>,
    /// Some of them get all routes of a changed network.
    needs_routes: bool,
    /// Some of them hear about routes without a next hop.
    needs_unresolved: bool,
    /// More than one listener may pass updates on to another table.
    multiple_writers: bool,
    index: TargetIndex,
}
type Listeners = SmallVec<[ChannelId; 4]>;

/// Source tables of pipes through which a change got to some table. A pipe never
/// returns the change to any of them (`pipe_busy`).
#[derive(Clone, Default, Debug)]
pub(crate) enum PipeTrail {
    #[default]
    Empty,
    One(TableId),
    More(Rc<(TableId, PipeTrail)>),
}

/// State of a channel related to routing tables.
#[derive(Clone, Default, Debug)]
pub struct ChannelRt {
    /// Paths for which a gateway decision needs a fresh input from the peer.
    gateway_gaps: Option<Box<policy::GatewayGaps>>,
    pub(crate) input_generation: u64,
    /// A request sent before this loss does not prove input coverage.
    last_input_gap: u64,
    pub(crate) reload_pass: Option<Box<replay::Replay>>,
    pub(crate) feed_pass: Option<Box<replay::Replay>>,
    /// Protocol is still revalidating locally generated routes in batches.
    pub(crate) import_pending: bool,
    /// The last change of the table before the export has started. The channel
    /// does not hear about older changes, its feed contains their result.
    pub(crate) export_start: u64,
    /// Number of changes in the queue which the channel has to get.
    waiting: u32,
    /// The channel does not hear about routes without them, see [`Core::channel_want_targets`].
    wanted_targets: Option<WantedTargets>,
    /// Those of [`Table::announced`] which were not kept from the channel
    heard: Heard,
    /// Validate flowspec routes imported by the channel.
    pub flow_validation: Option<FlowValidation>,
    /// Imported routes are used only when their recursive next hop can be reached, RFC 4271
    /// 9.1.2. See [`Core::channel_set_needs_next_hop`].
    pub(crate) needs_next_hop: bool,
    /// In mode `Any`, also report paths waiting for resolution to monitoring.
    /// In mode `Optimal`, allow VPN importers to protect an otherwise missing
    /// prefix locally. Unresolved paths stay ineligible for normal selection.
    pub hears_unresolved: bool,
    /// The channel gets only routes which the kernel has not refused, RFC 4271 9.1.3. A change needs
    /// a new feed.
    pub needs_installed: bool,
}

/// Validation of flowspec routes against unicast routes, set by BGP when a
/// channel starts. The core repeats it after changes of the base table linked by
/// [`Core::rt_flowspec_link`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FlowValidation {
    pub base_table: TableId,
    /// The neighbor is in the same AS or confederation.
    pub interior: bool,
}

/// State of the module.
pub(crate) struct RtState {
    policy: policy::Policy,
    /// Table whose change is being announced or fed to a protocol now.
    source: Option<TableId>,
    /// Number of nested announcements.
    depth: u32,
    /// Pipes passed by routes imported now.
    trail: PipeTrail,
    last_subscription: SubscriptionId,
    /// Number of changes of ways to recursive next hops
    pub(crate) way_changes: u64,
    /// Channel whose export filter is running.
    pub(crate) export_to: Cell<ChannelId>,
    invalid_log: RateLimit,
    policy_log: RateLimit,
    pipe_log: RateLimit,
    pub(crate) hostcache_log: RateLimit,
}
impl Default for RtState {
    fn default() -> Self {
        RtState {
            policy: policy::Policy::default(),
            source: None,
            depth: 0,
            trail: PipeTrail::Empty,
            last_subscription: 0,
            way_changes: 0,
            export_to: Cell::new(ChannelId::NONE),
            invalid_log: RateLimit::log_default(),
            policy_log: RateLimit::log_default(),
            pipe_log: RateLimit::log_default(),
            hostcache_log: RateLimit::log_default(),
        }
    }
}

/// Log a message unless there are too many of them.
macro_rules! log_limited {
    ($core:expr, $limit:ident, $log:ident, $($a:tt)*) => {{
        let now = $core.now();
        if !$core.rt.$limit.limit(now) {
            $crate::$log!($($a)*);
        }
    }};
}
pub(crate) use log_limited;

/// Queues do not keep memory for more items when they are empty.
pub(crate) const QUEUE_KEPT: usize = 1024;

/// Walk through a table in the background, in parts of limited size.
#[derive(Default, Debug)]
pub(crate) struct Walk {
    /// Position of the running walk.
    pub(crate) cursor: Option<FibCursor>,
    /// Another walk should begin after the running one.
    pub(crate) scheduled: bool,
    /// Routes changed by the last walk.
    pub(crate) changed: usize,
}

pub struct Table {
    pub name: String,
    pub addr_type: NetType,
    pub config: Rc<TableConfig>,
    /// Networks, only those with some routes.
    pub fib: Fib<Net>,
    /// Trie of prefixes in `fib`, when enabled.
    pub trie: Option<Trie>,
    /// Number of networks for a prefix in the trie, when there may be more.
    trie_refs: HashMap<NetAddr, u32>,
    /// For searches of covering prefixes without the trie
    lengths: LengthIndex,
    /// Channels in the order of their start, which is the order of
    /// announcements.
    pub channels: Vec<ChannelId>,
    /// Those of them which export routes. Shared, as it is walked during every
    /// announcement.
    listeners: Rc<ListenerList>,
    /// The list is out of date.
    listeners_changed: bool,
    /// Changes of which channels were told by targets of routes, since the list was made
    announced: Heard,
    pub debug: u32,
    /// Routes are ordered completely, not just the best one.
    pub sorted: bool,
    pub use_count: u32,
    pub rt_count: u32,
    /// Private table of a protocol, such as an import table.
    pub internal: bool,
    /// Full clears invalidate readers even while they hold a table lock.
    pub(crate) clear_seq: u64,
    pub id_map: Hmap,
    /// Identifiers of removed routes, free once nothing is waiting.
    released_ids: Vec<u32>,
    /// Number of the last change.
    change_seq: u64,
    /// Waiting announcements, including the one being processed.
    waiting: VecDeque<Announce>,
    /// A change is being announced.
    announcing: bool,
    pub hostcache: Option<Box<HostCache>>,
    /// Configuration in which the table was removed.
    pub deleted: Option<Rc<Config>>,
    /// Internal table to be removed by the last user.
    dropped: bool,
    pub last_rt_change: Btime,
    /// Beginning of the interval after which subscribers are notified.
    base_settle_time: Option<Btime>,
    pub gc_time: Btime,
    pub gc_counter: u32,
    pub(crate) rt_event: EventId,
    prune_timer: TimerId,
    settle_timer: TimerId,
    prune: Walk,
    /// Channels which will be down after the running prune.
    flushing: Vec<ChannelId>,
    /// Channels some routes of which were refused as a pipe collision. They try
    /// it again when routes of another channel are flushed.
    collided: Vec<ChannelId>,
    pub(crate) hcu_scheduled: bool,
    pub(crate) nhu: Walk,
    /// Changes of ways to next hops which all routes know, and those which they will know after the running
    /// walk ([`Core::rt_note_way`])
    pub(crate) known_ways: (u64, u64),
    /// Interfaces of routes with the flag `WATCHED`.
    watched: WatchedHops,
    refused: Refused,
    subscribers: Vec<(SubscriptionId, Owner, Hook)>,
    /// Flowspec tables validated against this one, with use counts.
    flowspec_links: Vec<(TableId, u32)>,
    /// Prefixes which affect validity of flowspec routes in this table.
    pub(crate) flowspec_trie: Option<Trie>,
}
pub type TableId = Id<Table>;
pub type SubscriptionId = u64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Roa {
    Unknown = 0,
    Valid = 1,
    Invalid = 2,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Aspa {
    Unknown = 0,
    Valid = 1,
    Invalid = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TableChange {
    Reuse,
    AddTrie,
    DropTrie,
    Replace,
}

impl Table {
    /// Whether this live table will be reused for a candidate declaration.
    /// The candidate has no table ID yet, or may have a stale one on undo.
    pub fn can_reconfigure(&self, new: &TableConfig) -> bool {
        self.change_for(new) != TableChange::Replace
    }
    fn change_for(&self, new: &TableConfig) -> TableChange {
        let opts = new.opts.borrow();
        if self.deleted.is_some()
            || self.name != new.name
            || self.addr_type != new.addr_type
            || self.sorted != opts.sorted
            || self.config.opts.borrow().trie.unwrap_or(false) != opts.trie.unwrap_or(false)
        {
            return TableChange::Replace;
        }
        // Old channels may still validate rules while they are retiring.
        let needed = opts.needs_trie() || !self.flowspec_links.is_empty();
        match (self.trie.is_some(), needed) {
            (false, true) => TableChange::AddTrie,
            (true, false) => TableChange::DropTrie,
            _ => TableChange::Reuse,
        }
    }
    pub fn is_ip(&self) -> bool {
        self.addr_type.is_ip()
    }
    pub fn is_flow(&self) -> bool {
        self.addr_type.is_flow()
    }
    /// Add a network with its first route.
    fn net_insert(&mut self, place: Vacancy, n: &NetAddr, routes: Routes) {
        self.fib.insert(place, Net { addr: n.clone(), routes });
        self.lengths.add(|| lookup::ip_part(n), self.fib.len());
        let Some(trie) = &mut self.trie else { return };
        if let Some(p) = lookup::ip_part(n) {
            trie.add_net(&p);
            if !self.addr_type.is_ip() {
                *self.trie_refs.entry(p).or_insert(0) += 1;
            }
        }
    }
    /// Remove a network which has lost its last route.
    fn net_delete(&mut self, slot: u32) -> Option<Net> {
        let net = self.fib.remove_slot(slot)?;
        self.lengths.remove(self.fib.len());
        let Some(trie) = &mut self.trie else { return Some(net) };
        if let Some(p) = lookup::ip_part(&net.addr) {
            if let Some(refs) = self.trie_refs.get_mut(&p) {
                *refs -= 1;
                if *refs > 0 {
                    return Some(net);
                }
                self.trie_refs.remove(&p);
            }
            trie.remove_net(&p);
        }
        Some(net)
    }
    /// Make a trie of present networks, or remove it.
    fn use_trie(&mut self, is_used: bool) {
        if self.trie.is_some() == is_used {
            return;
        }
        (self.trie, self.trie_refs) = (None, HashMap::new());
        if is_used {
            let mut trie = Trie::new();
            for p in self.fib.iter().filter_map(|net| lookup::ip_part(&net.addr)) {
                trie.add_net(&p);
                if !self.addr_type.is_ip() {
                    *self.trie_refs.entry(p).or_insert(0) += 1;
                }
            }
            self.trie = Some(trie);
        }
    }
    /// Release memory after removal of many networks; returns `true` if there was a lot of
    /// it.
    fn compact(&mut self) -> bool {
        if let Some(trie) = &mut self.trie {
            trie.compact();
        }
        if crate::is_sparse(self.trie_refs.len(), self.trie_refs.capacity()) {
            self.trie_refs.shrink_to_fit();
        }
        self.fib.compact()
    }
    /// The walk through all routes begins, which finds out again what they depend on.
    pub(crate) fn begin_next_hop_update(&mut self, way_changes: u64) {
        self.known_ways = (self.known_ways.1, way_changes);
        self.watched.begin_update();
        if let Some(trie) = &mut self.flowspec_trie {
            // Repeated validation of all routes fills it again.
            *trie = Trie::new();
        }
    }
    /// Number for another change.
    fn next_seq(&mut self) -> u64 {
        self.change_seq += 1;
        self.change_seq
    }
    /// Somebody else than channels has to know about changes.
    fn is_watched(&self) -> bool {
        self.debug != 0
            || self.hostcache.is_some()
            || !self.flowspec_links.is_empty()
            || !self.subscribers.is_empty()
    }
    /// Remove all routes at once, unless somebody has to know about each of them.
    /// Channels are not considered.
    fn forget_routes(&mut self) -> bool {
        if self.is_watched() || self.announcing || !self.waiting.is_empty() {
            return false;
        }
        (self.fib, self.rt_count) = (Fib::default(), 0);
        (self.trie, self.lengths) = (self.trie.is_some().then(Trie::new), LengthIndex::default());
        self.trie_refs.clear();
        self.id_map = Hmap::new();
        self.id_map.set(0);
        self.watched = WatchedHops::default();
        self.released_ids.clear();
        true
    }
    /// Lowest free identifier of a route.
    fn alloc_id(&mut self) -> u32 {
        let id = self.id_map.first_zero();
        self.id_map.set(id);
        id
    }
    /// The identifier of a removed route may be used again as soon as all channels
    /// know about the removal.
    fn release_id(&mut self, id: u32) {
        self.watched.forget(id);
        if self.waiting.is_empty() && !self.announcing {
            self.id_map.clear(id);
        } else {
            self.released_ids.push(id);
        }
    }
    fn reuse_released_ids(&mut self) {
        if self.waiting.is_empty() && !self.announcing {
            self.released_ids.drain(..).for_each(|id| self.id_map.clear(id));
            // Both lists may have been long.
            if self.released_ids.capacity().max(self.waiting.capacity()) > QUEUE_KEPT {
                self.released_ids.shrink_to(QUEUE_KEPT);
                self.waiting.shrink_to(QUEUE_KEPT);
            }
        }
    }
}

/// Life cycle of tables.
impl Core {
    /// Create a table; it starts with zero use count (`rt_setup`).
    pub fn rt_setup(&mut self, cf: &Rc<TableConfig>) -> TableId {
        let opts = cf.opts.borrow().clone();
        let now = self.now();
        let mut id_map = Hmap::new();
        // Zero means a route which is not in a table.
        id_map.set(0);
        let t = self.tables.insert(Table {
            name: cf.name.clone(),
            addr_type: cf.addr_type,
            config: cf.clone(),
            fib: Fib::default(),
            trie: opts.needs_trie().then(Trie::new),
            trie_refs: HashMap::new(),
            lengths: LengthIndex::default(),
            channels: vec![],
            debug: opts.debug,
            sorted: opts.sorted,
            use_count: 0,
            rt_count: 0,
            internal: opts.internal,
            clear_seq: 0,
            id_map,
            released_ids: vec![],
            change_seq: 0,
            listeners: Default::default(),
            listeners_changed: false,
            announced: Heard::default(),
            waiting: VecDeque::new(),
            announcing: false,
            hostcache: None,
            deleted: None,
            dropped: false,
            last_rt_change: now,
            base_settle_time: None,
            gc_time: now,
            gc_counter: 0,
            rt_event: EventId::NONE,
            prune_timer: TimerId::NONE,
            settle_timer: TimerId::NONE,
            prune: Walk::default(),
            flushing: vec![],
            collided: vec![],
            hcu_scheduled: false,
            nhu: Walk::default(),
            known_ways: (0, 0),
            watched: WatchedHops::default(),
            refused: Refused::default(),
            subscribers: vec![],
            flowspec_links: vec![],
            flowspec_trie: (cf.addr_type.is_flow() && !opts.internal).then(Trie::new),
        });
        cf.table.set(t);
        if !opts.internal {
            let hook = |f: fn(&mut Core, TableId)| -> Hook { Rc::new(move |core| f(core, t)) };
            let ev = self.event_new(Owner::Core, hook(Core::rt_event));
            let prune = self.timer_new(Owner::Core, Btime::ZERO, Btime::ZERO, hook(Core::rt_prune_timer));
            let settle = self.timer_new(Owner::Core, Btime::ZERO, Btime::ZERO, hook(Core::rt_settle_timer));
            let tab = &mut self.tables[t];
            (tab.rt_event, tab.prune_timer, tab.settle_timer) = (ev, prune, settle);
        }
        t
    }
    pub fn rt_lock_table(&mut self, t: TableId) {
        self.tables[t].use_count += 1;
    }
    /// Release the table and remove it when unused and deconfigured.
    pub fn rt_unlock_table(&mut self, t: TableId) {
        let tab = &mut self.tables[t];
        tab.use_count = tab.use_count.checked_sub(1).expect("table is not locked");
        self.rt_remove_unused(t);
    }
    fn rt_remove_unused(&mut self, t: TableId) {
        let tab = &self.tables[t];
        if tab.use_count > 0 || (tab.deleted.is_none() && !tab.dropped) {
            return;
        }
        // Announcements still in the queue have no receiver, as every channel
        // locks its table.
        let Some(tab) = self.tables.remove(t) else { return };
        self.event_free(tab.rt_event);
        self.timer_free(tab.prune_timer);
        self.timer_free(tab.settle_timer);
        if tab.config.is_bound_to(t) {
            tab.config.table.set(TableId::NONE);
        }
        if tab.internal {
            return;
        }
        table_trace(&tab, D_STATES, format_args!("Removed"));
        self.table_order.retain(|x| *x != t);
        if tab.hostcache.as_ref().is_some_and(|hc| self.rt_is_hostcache_used(hc)) {
            log_err!("Hostcache is not empty in table {}", tab.name);
        }
        // Somebody may have waited for its next hops.
        self.egress_settle();
        if let Some(cf) = &tab.deleted {
            self.config_del_obstacle(cf);
        }
    }
    /// Remove an internal table, such as an import table, or let the last user do
    /// it when it is still locked.
    pub(crate) fn rt_drop_internal(&mut self, t: TableId) {
        let Some(tab) = self.tables.get_mut(t) else { return };
        tab.dropped = true;
        self.rt_remove_unused(t);
    }

    /// Create, reconfigure and remove tables (`rt_commit`). A table missing in the
    /// new configuration is removed when all protocols have disconnected from
    /// it.
    pub(crate) fn rt_commit(&mut self, new: &Rc<Config>, old: Option<&Rc<Config>>) {
        let names: HashMap<&str, &Rc<TableConfig>> = match new.shutdown {
            true => HashMap::new(),
            false => new.tables.iter().map(|c| (&*c.name, c)).collect(),
        };
        for (old, o) in old.into_iter().flat_map(|c| c.tables.iter().map(move |t| (c, t))) {
            let t = o.table.get();
            if self.tables.get(t).is_none_or(|t| t.deleted.is_some()) {
                continue;
            }
            if names.get(&*o.name).is_some_and(|n| self.rt_reconfigure(t, n)) {
                continue;
            }
            table_trace(&self.tables[t], D_STATES, format_args!("Scheduled for removal"));
            self.tables[t].deleted = Some(old.clone());
            self.config_add_obstacle(old);
            self.rt_remove_unused(t);
        }
        for cf in &new.tables {
            // A configuration returning by undo may refer to a removed table.
            if self.tables.get(cf.table.get()).is_none_or(|t| t.deleted.is_some()) {
                let t = self.rt_setup(cf);
                self.table_order.push(t);
                table_trace(&self.tables[t], D_STATES, format_args!("Created"));
            }
        }
    }
    /// Use new options for an existing table; `false` when it cannot be changed.
    fn rt_reconfigure(&mut self, t: TableId, new: &Rc<TableConfig>) -> bool {
        let tab = &mut self.tables[t];
        match tab.change_for(new) {
            TableChange::Replace => return false,
            TableChange::AddTrie => tab.use_trie(true),
            TableChange::DropTrie => tab.use_trie(false),
            TableChange::Reuse => {}
        }
        new.table.set(t);
        tab.name = new.name.clone();
        tab.debug = new.opts.borrow().debug;
        // The old configuration still refers to the table too, because filters of
        // protocols being stopped may need it.
        tab.config = new.clone();
        true
    }
}

/// Trace message about a table, controlled by its option `debug`.
pub(crate) fn table_trace(t: &Table, flag: u32, msg: std::fmt::Arguments<'_>) {
    if t.debug & flag != 0 {
        log_trace!("{}: {msg}", t.name);
    }
}
