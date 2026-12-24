//! Routing tables (`nest/rt-table.c`).
//!
//! A change of a table is applied at once, but channels learn about it from
//! an [`Announce`] processed through the deferred queue. This replaces nested
//! synchronous announcements of the C code: a protocol can call
//! [`Core::rte_update`] from any of its hooks. The visible order of changes is
//! the same.

use crate::arena::Id;
use crate::attrs::{Rta, RteSrc};
use crate::channel::ChannelId;
use crate::evloop::{EventId, Hook, Owner, TimerId};
use crate::fib::{Fib, FibCursor, FibNode};
use crate::hostcache::HostCache;
use crate::proto::ProtoId;
use crate::trie::Trie;
use crate::Core;
use bird_lib::{bits::Hmap, Btime, NetAddr, NetType};
use smallvec::SmallVec;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

bitflags::bitflags! {
    /// `REF_*`; copy-on-write is handled by the type system.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct RteFlags: u8 {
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
    }
}

/// A route of some network. The network itself is always passed along.
#[derive(Clone, Debug)]
pub struct Rte {
    pub attrs: Rc<Rta>,
    pub src: Rc<RteSrc>,
    /// Channel which imported the route, `NONE` for temporary ones.
    pub sender: ChannelId,
    pub sender_proto: ProtoId,
    /// Identifier unique in the table.
    pub id: u32,
    pub flags: RteFlags,
    /// Protocol-specific flags.
    pub pflags: u8,
    pub lastmod: Btime,
}

impl Rte {
    /// New route to be passed to [`Core::rte_update`] (`rte_get_temp`).
    pub fn new(attrs: impl Into<Rc<Rta>>, src: &Rc<RteSrc>) -> Rte {
        Rte {
            attrs: attrs.into(),
            src: src.clone(),
            sender: ChannelId::NONE,
            sender_proto: ProtoId::NONE,
            id: 0,
            flags: RteFlags::empty(),
            pflags: 0,
            lastmod: Btime(0),
        }
    }
    /// Usable for propagation (`rte_is_valid`).
    pub fn is_valid(&self) -> bool {
        !self.flags.intersects(RteFlags::FILTERED | RteFlags::DAMPED)
    }
    pub fn is_filtered(&self) -> bool {
        self.flags.contains(RteFlags::FILTERED)
    }
    pub fn is_damped(&self) -> bool {
        self.flags.contains(RteFlags::DAMPED)
    }
    /// Attributes for modification; copies them when shared.
    pub fn attrs_mut(&mut self) -> &mut Rta {
        Rc::make_mut(&mut self.attrs)
    }
}

pub type Routes = SmallVec<[Rte; 1]>;

/// Network with its routes; the best route is the first one, invalid routes
/// are at the end.
pub struct Net {
    pub addr: NetAddr,
    pub routes: Routes,
}
impl Net {
    /// The best route if there is a valid one.
    pub fn best(&self) -> Option<&Rte> {
        self.routes.first().filter(|r| r.is_valid())
    }
    pub fn find_src(&self, src: &Rc<RteSrc>) -> Option<&Rte> {
        self.routes.iter().find(|r| Rc::ptr_eq(&r.src, src))
    }
}
impl FibNode for Net {
    fn addr(&self) -> &NetAddr {
        &self.addr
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
#[derive(Clone, PartialEq, Debug)]
pub struct TableOpts {
    pub gc_threshold: u32,
    pub gc_period: Btime,
    pub debug: u32,
    pub sorted: bool,
    pub internal: bool,
    pub trie_used: bool,
    pub min_settle_time: Btime,
    pub max_settle_time: Btime,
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
}

/// Change of a table waiting for processing by its channels.
///
/// Either one route has changed and `new_best` and `old_best` tell its effect, or
/// several routes of the network have changed at once (`bulk`). In the latter
/// case each of them is announced separately with `ty` of `Any` and without best
/// routes, and finally the best routes are announced without `new` and `old`.
///
/// Only valid routes are here; others are the same as none.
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
    /// More routes than `new` and `old` have changed.
    pub bulk: bool,
    /// All routes right after the change; present when the table has channels in
    /// `Accepted` or `Merged` mode or with [`ChannelRt::needs_routes`].
    pub routes: Option<Routes>,
    /// Number of the change in its table.
    pub(crate) seq: u64,
    /// Pipes passed by the route within the current chain of announcements.
    pub(crate) trail: Option<Rc<PipeTrail>>,
}

/// Source tables of pipes through which a change got to some table. A pipe never
/// returns the change to any of them (`pipe_busy`).
#[derive(Debug)]
pub(crate) struct PipeTrail {
    table: TableId,
    previous: Option<Rc<PipeTrail>>,
}

/// State of a channel related to routing tables.
#[derive(Clone, Default, Debug)]
pub struct ChannelRt {
    /// The last change of the table before the export has started. The channel
    /// does not hear about older changes, its feed contains their result.
    pub(crate) export_start: u64,
    /// `rt_notify` of the protocol uses [`Announce::routes`].
    pub needs_routes: bool,
    /// Validate flowspec routes imported by the channel.
    pub flow_validation: Option<FlowValidation>,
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
#[derive(Default)]
pub(crate) struct RtState {}

pub struct Table {
    pub name: String,
    pub addr_type: NetType,
    pub config: Rc<TableConfig>,
    pub fib: Fib<Net>,
    /// Trie of prefixes in `fib`, when enabled.
    pub trie: Option<Trie>,
    pub channels: Vec<ChannelId>,
    pub debug: u32,
    pub use_count: u32,
    pub rt_count: u32,
    pub internal: bool,
    pub id_map: Hmap,
    pub hostcache: Option<Box<HostCache>>,
    /// Configuration in which the table was removed.
    pub deleted: Option<Rc<crate::conf::Config>>,
    pub last_rt_change: Btime,
    pub base_settle_time: Btime,
    pub gc_time: Btime,
    pub gc_counter: u32,
    pub(crate) rt_event: EventId,
    pub(crate) prune_timer: TimerId,
    pub(crate) settle_timer: TimerId,
    pub(crate) prune_state: u8,
    pub(crate) prune_cursor: FibCursor,
    pub(crate) hcu_scheduled: bool,
    pub(crate) nhu_state: u8,
    pub(crate) nhu_cursor: FibCursor,
    pub(crate) subscribers: Vec<(SubscriptionId, Owner, Hook)>,
    /// Flowspec tables validated against this one, with use counts.
    pub(crate) flowspec_links: Vec<(TableId, u32)>,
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

/// Lookups which do not modify the table.
#[allow(unused_variables)]
impl Table {
    pub fn is_ip(&self) -> bool {
        matches!(self.addr_type, NetType::Ip4 | NetType::Ip6)
    }
    /// `net_find_valid`
    pub fn find_valid(&self, n: &NetAddr) -> Option<&Net> {
        self.fib.find(n).filter(|n| n.best().is_some())
    }
    /// Longest match with a valid route (`net_route`).
    pub fn route(&self, n: &NetAddr) -> Option<&Net> {
        todo!()
    }
    /// Route origin validation (`net_roa_check`).
    pub fn roa_check(&self, n: &NetAddr, asn: u32) -> Roa {
        todo!()
    }
    /// `aspa_check`
    pub fn aspa_check(&self, path: &[u8], force_upstream: bool) -> Aspa {
        todo!()
    }
}

#[allow(unused_variables)]
impl Core {
    /// Create a table; it starts with zero use count (`rt_setup`).
    pub fn rt_setup(&mut self, cf: &Rc<TableConfig>) -> TableId {
        todo!()
    }
    pub fn rt_lock_table(&mut self, t: TableId) {
        self.tables[t].use_count += 1;
    }
    /// Release the table and remove it when unused and deconfigured.
    pub fn rt_unlock_table(&mut self, t: TableId) {
        todo!()
    }
    /// Create, reconfigure and remove tables (`rt_commit`).
    pub(crate) fn rt_commit(&mut self, new: &Rc<crate::conf::Config>, old: Option<&Rc<crate::conf::Config>>) {
        todo!()
    }

    /// Import a new version of a route, or withdraw it with `None`: import
    /// table, filter, MPLS label, limits, damping, selection of the best route
    /// and announcement (`rte_update3`).
    pub fn rte_update(&mut self, ch: ChannelId, n: &NetAddr, new: Option<Rte>, src: &Rc<RteSrc>) {
        todo!()
    }
    /// The same for the main channel and the main source of a protocol
    /// (`rte_update`).
    pub fn rte_update_main(&mut self, pid: ProtoId, n: &NetAddr, new: Option<Rta>) {
        let (ch, src) = {
            let s = &self.protos[pid];
            let src = s.main_source.clone().expect("protocol without the main source");
            (s.main_channel.expect("protocol without the main channel"), src)
        };
        let rte = new.map(|a| Rte::new(a, &src));
        self.rte_update(ch, n, rte, &src)
    }
    /// Use a route which was suppressed by damping until now: clear `DAMPED` and
    /// recalculate the net, as if the route has just been imported. Does nothing
    /// when there is no such route or it is not suppressed.
    pub(crate) fn rte_release_damped(&mut self, ch: ChannelId, n: &NetAddr, src: &Rc<RteSrc>) {
        todo!()
    }
    /// Announce one queued change to all channels of the table.
    pub(crate) fn rt_process_announce(&mut self, a: &Announce) {
        todo!()
    }

    /// Mark all routes of a channel stale (`rt_refresh_begin`).
    pub fn rt_refresh_begin(&mut self, t: TableId, ch: ChannelId) {
        todo!()
    }
    /// Remove routes which are still stale (`rt_refresh_end`).
    pub fn rt_refresh_end(&mut self, t: TableId, ch: ChannelId) {
        todo!()
    }
    /// Pass stale routes to `rte_modify` (`rt_modify_stale`).
    pub fn rt_modify_stale(&mut self, t: TableId, ch: ChannelId) {
        todo!()
    }
    pub fn rt_schedule_prune(&mut self, t: TableId) {
        todo!()
    }
    /// Re-evaluate routes using next hops of a changed hostentry.
    pub(crate) fn rt_schedule_nhu(&mut self, t: TableId) {
        todo!()
    }

    /// Get notified after changes, once they settle down (`rt_subscribe`).
    pub fn rt_subscribe(&mut self, t: TableId, owner: Owner, hook: Hook) -> SubscriptionId {
        todo!()
    }
    pub fn rt_unsubscribe(&mut self, t: TableId, id: SubscriptionId) {
        todo!()
    }
    /// Revalidate flowspec routes of `dst` after changes of `src`.
    pub fn rt_flowspec_link(&mut self, src: TableId, dst: TableId) {
        todo!()
    }
    pub fn rt_flowspec_unlink(&mut self, src: TableId, dst: TableId) {
        todo!()
    }
    /// RFC 8955 and RFC 9117 validation (`rt_flowspec_check`).
    pub fn rt_flowspec_check(
        &mut self,
        tab_ip: TableId,
        tab_flow: TableId,
        n: &NetAddr,
        a: &Rta,
        interior: bool,
    ) -> bool {
        todo!()
    }

    /// Whether the best route to `n` would be accepted by the `preexport` hook of
    /// the given instance and by `filter` (`rt_examine`).
    pub fn rt_examine(
        &mut self,
        inst: &mut dyn crate::proto::Proto,
        t: TableId,
        n: &NetAddr,
        ch: ChannelId,
        filter: &crate::filter::FilterRef,
    ) -> bool {
        todo!()
    }
    /// Best route with next hops of others merged (`rt_export_merged`).
    pub fn rt_export_merged(
        &mut self,
        inst: &mut dyn crate::proto::Proto,
        ch: ChannelId,
        n: &NetAddr,
        routes: &[Rte],
        silent: bool,
    ) -> Option<Rte> {
        todo!()
    }
    /// To be called when `export_state` of a channel changes from `Down` to
    /// `Feeding`.
    pub(crate) fn rt_export_started(&mut self, ch: ChannelId) {
        todo!()
    }
    /// Remove an internal table, such as an import table, or let the last user do
    /// it when it is still locked.
    pub(crate) fn rt_drop_internal(&mut self, t: TableId) {
        todo!()
    }
    /// Remove all routes from an import or export table, or just those which are
    /// stale after a refresh cycle (`rt_prune_sync`).
    pub fn rt_prune_sync(&mut self, t: TableId, all: bool) {
        todo!()
    }
    /// Feed a part of the table to a channel, returning `true` at the end. Must be
    /// called from an event of the core. An unfinished feed has the position in
    /// `Channel::feed_active`; to abort it, set that to `None`.
    pub(crate) fn rt_feed_channel(&mut self, ch: ChannelId) -> bool {
        todo!()
    }
    /// Reload a part of the import table, returning `true` at the end. The
    /// position is in `Channel::reload_active`.
    pub(crate) fn rt_reload_channel(&mut self, ch: ChannelId) -> bool {
        todo!()
    }
    /// Update the export table; `false` when nothing changed
    /// (`rte_update_out`).
    pub fn rte_update_out(
        &mut self,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
        refeed: bool,
    ) -> bool {
        todo!()
    }
    /// IGP metric of a route (`rt_get_igp_metric`).
    pub fn rt_get_igp_metric(&self, n: &NetAddr, r: &Rte) -> u32 {
        todo!()
    }
}
