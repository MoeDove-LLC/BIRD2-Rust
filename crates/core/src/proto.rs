//! Routing protocols: classes, instances and their state machine
//! (`nest/protocol.h`, `nest/proto.c`).

mod cmds;
mod recovery;
mod state;

pub use cmds::{ProtoCmd, ProtoPatt, ReloadDir};
pub use state::ProtoState;

use crate::dump::Dump;
use crate::arena::Id;
use crate::attrs::{Eattr, Rta, RteSrc};
use crate::channel::{ChannelConfig, ChannelId};
use crate::cli::{CliCommand, CliRef};
use crate::conf::{CfResult, IfaceRef, Parser, ProtoConfig};
use crate::evloop::EventId;
use crate::filter::{AttrDef, FilterRef};
use crate::iface::{IfChange, Ifa, Iface};
use crate::neighbor::Neighbor;
use crate::table::{Routes, Rte, TableId};
use crate::Core;
use bird_lib::ip::RouterId;
use bird_lib::{Btime, IpAddr, NetAddr, NetType};
use std::any::Any;
use std::borrow::Cow;
use std::cmp::Ordering;
use std::rc::Rc;

/// `enum protocol_class`; the numbers are part of attribute codes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
#[repr(u8)]
pub enum ProtoClassId {
    None = 0,
    Aggregator = 1,
    Babel = 2,
    Bfd = 3,
    Bgp = 4,
    Bmp = 5,
    Bridge = 6,
    Device = 7,
    Direct = 8,
    Evpn = 9,
    Kernel = 10,
    L3vpn = 11,
    Ospf = 12,
    Mrt = 13,
    Perf = 14,
    Pipe = 15,
    Radv = 16,
    Rip = 17,
    Rpki = 18,
    Static = 19,
    // Not in BIRD 2.20, whose later protocols get the next numbers. Codes of attributes have
    // seven bits for them.
    Ldp = 64,
    Rsvp = 65,
    Sr = 66,
    Srv6 = 67,
    Indirect = 68,
}

impl ProtoClassId {
    /// Does it make label switched paths to routers, whose sources are [`Rts::is_path`]?
    pub fn makes_paths(self) -> bool {
        matches!(self, ProtoClassId::Ldp | ProtoClassId::Rsvp | ProtoClassId::Sr)
    }
    /// Which of routes with the same preference from different protocols is better: the
    /// one with the higher number. The original compares addresses of its structures, this
    /// is their order in a usual build.
    fn rank(self) -> u8 {
        use ProtoClassId::*;
        match self {
            None => 0,
            Device => 1,
            Pipe => 2,
            Bgp => 3,
            Kernel => 4,
            Aggregator => 5,
            Bfd => 6,
            Babel => 7,
            Bmp => 8,
            Bridge => 9,
            Evpn => 10,
            L3vpn => 11,
            Mrt => 12,
            Ospf => 13,
            Perf => 14,
            Radv => 15,
            Rip => 16,
            Rpki => 17,
            Static => 18,
            Direct => 19,
            Indirect => 20,
            Srv6 => 21,
            Ldp => 22,
            Sr => 23,
            Rsvp => 24,
        }
    }
}

/// Debug flags (`D_*`).
pub const D_STATES: u32 = 1;
pub const D_ROUTES: u32 = 2;
pub const D_FILTERS: u32 = 4;
pub const D_IFACES: u32 = 8;
pub const D_EVENTS: u32 = 16;
pub const D_PACKETS: u32 = 32;
/// MRTDump flags.
pub const MD_STATES: u32 = 1;
pub const MD_MESSAGES: u32 = 2;

/// Default preferences.
pub const DEF_PREF_DIRECT: u16 = 240;
pub const DEF_PREF_STATIC: u16 = 200;
pub const DEF_PREF_OSPF: u16 = 150;
pub const DEF_PREF_BABEL: u16 = 130;
pub const DEF_PREF_RIP: u16 = 120;
pub const DEF_PREF_BGP: u16 = 100;
pub const DEF_PREF_RPKI: u16 = 100;
pub const DEF_PREF_L3VPN_IMPORT: u16 = 80;
pub const DEF_PREF_L3VPN_EXPORT: u16 = 120;
pub const DEF_PREF_INHERITED: u16 = 10;
/// Paths are better than routes of an IGP. LDP goes before SR, as RFC 8661 6.1 asks.
pub const DEF_PREF_RSVP: u16 = 180;
pub const DEF_PREF_SR_POLICY: u16 = 170;
pub const DEF_PREF_LDP: u16 = 160;
pub const DEF_PREF_SR: u16 = 155;

/// State of a protocol (`PS_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord, Default)]
#[repr(u8)]
pub enum PState {
    #[default]
    Down = 0,
    Start = 1,
    Up = 2,
    Stop = 3,
}
impl PState {
    pub fn name(self) -> &'static str {
        ["DOWN", "START", "UP", "STOP"][self as usize]
    }
}

bitflags::bitflags! {
    /// Notifications a protocol wants to get. All by default; `init` of a
    /// protocol which does not implement a hook clears its flag in
    /// [`ProtoSlot::wants`]. This corresponds to null hooks in C: they are
    /// neither traced nor is anything exported to such protocol.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Wants: u8 {
        /// `rt_notify`
        const ROUTES = 1;
        /// `if_notify`
        const IFACES = 2;
        /// `ifa_notify`
        const ADDRS = 4;
    }
}

/// Reason of a shutdown (`PDC_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum DownCode {
    #[default]
    None = 0,
    CfRemove = 0x01,
    CfDisable = 0x02,
    CfRestart = 0x03,
    CmdDisable = 0x11,
    CmdRestart = 0x12,
    CmdShutdown = 0x13,
    CmdGrDown = 0x14,
    RxLimitHit = 0x21,
    InLimitHit = 0x22,
    OutLimitHit = 0x23,
}

/// Result of [`Proto::preexport`] (`RIC_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PreExport {
    Accept,
    /// Go on with the export filter.
    Process,
    Reject,
    /// Reject without counting and tracing.
    Drop,
}
impl PreExport {
    /// The verdict of an IGP. A path is for this router only: others would send packets for the
    /// router at its end to us, although they know the way from the IGP or have paths of their own.
    pub fn of_igp(r: &Rte) -> PreExport {
        if r.attrs.source.is_path() { PreExport::Reject } else { PreExport::Process }
    }
}

/// Text of an attribute (`GA_*`).
pub enum AttrText {
    Unknown,
    Name(Cow<'static, str>),
    Full(String),
    Hidden,
}

/// Compare the published and candidate declarations. The ID belongs to
/// the published instance, if it is running. A retiring one cannot supply
/// input for a later change.
pub type SoftCheck =
    fn(&Core, &ProtoConfig, &ProtoConfig, Option<ProtoId>, Option<SoftUndo<'_>>) -> Result<(), String>;

/// Additional checks for a new timed soft configuration. The old policy
/// must still have the inputs it needs when the timer expires.
#[derive(Clone, Copy)]
pub struct SoftUndo<'a> {
    /// Candidate declarations and global defaults, before publication.
    pub protos: &'a [Rc<ProtoConfig>],
    pub router_id: u32,
    pub hostname: &'a str,
    /// A restart or stop is already known before protocol-specific checks.
    pub restart: bool,
}

/// A running instance of a protocol.
///
/// Methods are called with the instance taken out of `core.protos`; the shared
/// data stay in [`ProtoSlot`]. Core functions never call back into the
/// instance synchronously, notifications are delivered through the deferred
/// queue after the current hook returns.
#[allow(unused_variables)]
pub trait Proto: Any {
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;

    /// Begin operation; returns `Start` or `Up`. In the latter case, channels
    /// are opened by the core.
    fn start(&mut self, core: &mut Core) -> PState {
        PState::Up
    }
    /// Stop operation; returns `Stop` or `Down`.
    fn shutdown(&mut self, core: &mut Core) -> PState {
        PState::Down
    }
    /// The protocol is down and all channels are flushed. Timers, events, sockets,
    /// locks and BFD requests of the protocol were freed already when it went
    /// down.
    fn cleanup(&mut self, core: &mut Core) {}
    /// Try to switch to a new configuration; `false` asks for a restart. The
    /// instance is responsible for its channels, see
    /// [`Core::proto_configure_channel`].
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        false
    }

    /// Text for the last column of `show protocols`.
    fn get_status(&self, core: &Core) -> String {
        String::new()
    }
    /// Protocol part of `show protocols all`. The default shows all channels.
    fn show_proto_info(&self, core: &Core, cli: &CliRef) {
        core.show_channels(cli, self.id());
    }
    fn id(&self) -> ProtoId;
    fn dump(&self, core: &Core, out: &mut Dump<'_>) {}
    /// [`ProtoSlot::debug`] was changed by a command. For protocols which keep a
    /// copy of it for another thread.
    fn debug_changed(&mut self, core: &mut Core) {}

    /// Visit the protocol-specific interface references used by this instance.
    /// The core visits the common VRF option separately.
    fn visit_ifaces(&self, visit: &mut dyn FnMut(&Rc<IfaceRef>)) {}
    fn if_notify(&mut self, core: &mut Core, change: IfChange, i: &Rc<Iface>) {}
    fn ifa_notify(&mut self, core: &mut Core, change: IfChange, a: &Rc<Ifa>) {}
    fn neigh_notify(&mut self, core: &mut Core, n: &Rc<Neighbor>) {}

    /// A route accepted by the export filter has changed. At least one of `new`
    /// and `old` is present; attributes of `new` are not interned. Usually, `old` is just the
    /// route in the table, without changes made by the filter, see [`Channel::compares`].
    ///
    /// [`Channel::compares`]: crate::channel::Channel::compares
    fn rt_notify(
        &mut self,
        core: &mut Core,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
    ) {
    }
    /// Changes of these routes, which are the new ones or removed ones, will be announced to
    /// a channel at once. A protocol with a large table of its own may load what it needs for
    /// them to the cache of the processor. Some of them may be rejected by the export filter.
    fn prefetch(&self, ch: ChannelId, routes: &mut dyn Iterator<Item = (&NetAddr, &Rte)>) {}
    /// Is it sure that `preexport` will reject the route? A feed asks before the route is copied,
    /// as there may be hundreds of protocols each of which uses a few routes of a large table.
    fn is_unwanted(&self, ch: ChannelId, n: &NetAddr, r: &Rte) -> bool {
        false
    }
    /// First step of an export, which may modify the route.
    fn preexport(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, r: &Rte) -> PreExport {
        PreExport::Process
    }
    /// A real export may depend on future changes, even for a candidate
    /// rejected before the filter. Previews use `preexport` directly.
    fn preexport_update(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, r: &Rte) -> PreExport {
        self.preexport(core, ch, n, r)
    }
    /// Can this candidate be sent after the export filter? This runs before
    /// choosing a secondary path, recording an export or charging its limit.
    /// A silent check is a preview and must not stage a notification.
    fn postexport(&mut self, core: &Core, ch: ChannelId, n: &NetAddr, r: &Rte, silent: bool) -> bool {
        true
    }
    /// A private attribute of the prepared candidate for the export table.
    /// Called only after the export limit has accepted the route.
    fn export_table_attr(&self, ch: ChannelId, r: &Rte) -> Option<Eattr> {
        None
    }
    /// Paired channel importing these exports in a local table. A complete
    /// feed can release places under the import limit of this channel.
    fn feed_destination(&self, core: &Core, ch: ChannelId) -> Option<ChannelId> {
        None
    }
    /// Where can an exported ROA or ASPA be written, and which validation
    /// tables can the protocol consult on the way between the two filters?
    fn validation_destination(
        &self,
        core: &Core,
        ch: ChannelId,
        reads: &mut Vec<Rc<crate::table::TableConfig>>,
    ) -> Option<ChannelId> {
        self.feed_destination(core, ch)
    }
    /// Which path occupies a place at the destination? Protocols translating
    /// the route key must look up the translated key without creating it.
    fn input_at<'a>(&self, core: &'a Core, dst: ChannelId, n: &NetAddr, r: &Rte) -> Option<&'a Rte> {
        core.channel_input(dst, n, &r.src)
    }
    /// Announce all routes of a channel again. Called only when
    /// [`Channel::reloadable`] is set, which is up to the protocol.
    ///
    /// [`Channel::reloadable`]: crate::channel::Channel::reloadable
    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {}
    /// Request missing peer input without a local reload or reopening limits.
    fn refill_routes(&mut self, core: &mut Core, ch: ChannelId) {}
    /// Recompute selected configured routes whose policy can now set a next hop.
    fn retry_routes(&mut self, core: &mut Core, paths: &dyn Fn(&NetAddr, u64) -> bool) {}
    /// The route was exported to this kernel protocol, but it is missing in the
    /// kernel (`krt_get_sync_error`). Asked by `show route` for protocols listed
    /// in `TableConfig::krt_attached`.
    fn sync_error(&self, core: &Core, r: &Rte) -> bool {
        false
    }
    /// Export of all routes begins, repeated ones unless `initial`.
    fn feed_begin(&mut self, core: &mut Core, ch: ChannelId, initial: bool) {}
    fn feed_end(&mut self, core: &mut Core, ch: ChannelId) {}

    /// Protocol-specific part of [`Core::channel_reconfigure`]: compare
    /// `core.channels[ch].cf` with `new` and report what has changed. `false`
    /// asks for a restart.
    fn channel_reconfigure(
        &mut self,
        core: &mut Core,
        ch: ChannelId,
        new: &Rc<ChannelConfig>,
        import_changed: &mut bool,
        export_changed: &mut bool,
    ) -> bool {
        true
    }
    /// State changes of a channel, delivered through the deferred queue: it is
    /// not down any more, it is being flushed, and it is down. Not called for MPLS
    /// channels.
    ///
    /// Routes imported in the same hook as the change of state come before
    /// `channel_start`. A protocol which does that has to prepare the channel, for
    /// example its import table, before it opens it.
    fn channel_start(&mut self, core: &mut Core, ch: ChannelId) {}
    fn channel_shutdown(&mut self, core: &mut Core, ch: ChannelId) {}
    fn channel_cleanup(&mut self, core: &mut Core, ch: ChannelId) {}

    /// What a label allocated by this protocol is for, for `show mpls labels`.
    fn label_describe(&self, core: &Core, label: u32) -> Option<String> {
        None
    }
    /// What this protocol knows about a path to the address, for `show mpls path`.
    fn path_describe(&self, core: &Core, a: IpAddr) -> Option<String> {
        None
    }
}

/// Implements the boilerplate of [`Proto`] for a type with a field `id`.
#[macro_export]
macro_rules! proto_common {
    () => {
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
            self
        }
        fn id(&self) -> $crate::proto::ProtoId {
            self.id
        }
    };
}

/// Hooks for routes of a protocol class. They work without the instance, using
/// just route attributes and the object published in [`RteSrc::info`].
#[allow(clippy::type_complexity)]
#[derive(Clone, Copy, Default)]
pub struct RteHooks {
    /// Is the first route better? Called for routes of the same class with equal
    /// preference (`rte_better`).
    pub better: Option<fn(&Core, &NetAddr, &Rte, &Rte) -> bool>,
    /// True only if the second route normally wins but the first should be
    /// retained as incumbent. Both are valid and have equal class and preference.
    pub retain_best: Option<fn(&Rte, &Rte) -> bool>,
    pub mergable: Option<fn(&Core, &Rte, &Rte) -> bool>,
    pub recalculate: Option<Recalculate>,
    /// New version of a stale route, `None` to drop it (`rte_modify`).
    pub modify: Option<fn(&Core, &Rte) -> Option<Rte>>,
    pub igp_metric: Option<fn(&Rte) -> u32>,
    /// Append the text at the end of the route line of `show route`
    /// (`get_route_info`). More lines may follow, which begin with a tabulator.
    pub route_info: Option<fn(&Core, &Rte, &mut String)>,
    /// Local origin of the receiving session, or effective origin when
    /// exporting the given candidate to this session (RFC 8893).
    pub roa_origin: Option<fn(&RteSrc, Option<&Rte>) -> Option<u32>>,
    /// Text of a dynamic attribute (`get_attr`).
    pub attr_text: Option<fn(&Core, &Eattr) -> AttrText>,
}
impl RteHooks {
    /// Default for protocol classes with no route-specific behavior.
    pub const EMPTY: Self = Self {
        better: None,
        retain_best: None,
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
        route_info: None,
        roa_origin: None,
        attr_text: None,
    };
}

/// Protocol-specific selection when a pairwise comparison is insufficient.
#[derive(Clone, Copy)]
pub enum Recalculate {
    Groups(GroupSelection),
    /// Order the valid routes of a class and preference as a set. The first
    /// slot must hold the winner. Sorted tables also require the full order.
    Order(fn(&mut [&mut Rte], bool)),
}

/// Selection of the best route in two levels: among routes of one group and then among the
/// best ones of groups, as for deterministic MED.
#[derive(Clone, Copy)]
pub struct GroupSelection {
    /// Are groups needed after a change of one route? Otherwise its comparison with the best
    /// one is enough, as for others. Gets routes of the network before the change, the index
    /// of the old version and the new one. It is called for every change, except for
    /// networks with a single route, so it has to be quick. It uses [`Rte::pflags`], which
    /// are zero in a new route, and [`Rte::NET_FLAGS`] of the first one.
    pub is_needed: fn(&mut Routes, Option<usize>, Option<&mut Rte>) -> bool,
    pub select: SelectInGroups,
}
/// Prepare the selection when it is needed (`rte_recalculate`). Gets routes of the net after
/// the change and the index of the new one, which may be anywhere among other routes, even
/// behind invalid ones. Sets [`Rte::NET_FLAGS`] of all routes, as any of them may be the first
/// one then. Returns whether the best route must be selected from scratch.
pub type SelectInGroups = fn(&mut Routes, Option<usize>) -> bool;

/// Class of protocols (`struct protocol`).
pub struct ProtoClass {
    /// As shown by `show protocols`, e.g. `BGP`.
    pub name: &'static str,
    /// Prefix of automatic names, e.g. `bgp` for `bgp1`.
    pub template: &'static str,
    pub id: ProtoClassId,
    pub preference: u16,
    /// Accepted channel types.
    pub channel_mask: &'static [NetType],
    /// Keywords after `protocol` which start this class.
    pub start_keywords: &'static [&'static str],
    /// Route attributes available in filters.
    pub attrs: &'static [AttrDef],
    /// Create the configuration of a new instance; the start keyword was
    /// consumed already. Fills in `spec`, `net_type` and similar.
    pub parse_start: fn(&mut Parser<'_>, &mut ProtoConfig, &str) -> CfResult<()>,
    /// Parse one item of the protocol block without the final semicolon.
    /// Returns `false` without consuming anything when the item is not specific
    /// to the class, common items are tried then.
    pub parse_item: fn(&mut Parser<'_>, &mut ProtoConfig) -> CfResult<bool>,
    /// Finish and check the configuration at the end of the block
    /// (`proto_postconfig` and the `postconfig` hook).
    pub postconfig: fn(&mut Parser<'_>, &mut ProtoConfig) -> CfResult<()>,
    /// Create an instance (`init`).
    pub init: fn(&mut Core, ProtoId, &Rc<ProtoConfig>) -> Box<dyn Proto>,
    pub rte: RteHooks,
    /// CLI commands of the class.
    pub commands: &'static [CliCommand],
    /// Parse a top-level statement of the class, such as `mrtdump`. Returns
    /// `false` when it is not one.
    pub parse_global: Option<fn(&mut Parser<'_>) -> CfResult<bool>>,
    /// Call a function with a copy of an instance whose hooks do not change it.
    /// Announcements get to such a protocol even if it is already running, which is
    /// the usual state of a pipe: a change of one of its tables causes a change of
    /// the other one.
    pub with_copy: Option<WithCopy>,
}
pub type WithCopy = fn(&mut Core, ProtoId, &mut dyn FnMut(&mut dyn Proto, &mut Core));

impl std::fmt::Debug for ProtoClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name)
    }
}

impl ProtoSlot {
    /// Can the protocol be told about a change of a table now, while some hook may
    /// be running?
    pub(crate) fn may_be_notified(&self) -> bool {
        !self.uses_others
            && self.own_calls == 0
            && (self.inst.is_some() || self.class.with_copy.is_some())
    }
}

/// Our AS in a BGP session, which is the origin of routes whose path does not leave it. It is the
/// one which other autonomous systems see.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct OwnAs {
    /// Zero for other protocols.
    pub asn: u32,
    /// The neighbor belongs to it, too. Another one has to add its own AS to the path.
    pub is_interior: bool,
}

/// Shared state of a protocol instance (`struct proto`).
pub struct ProtoSlot {
    pub id: ProtoId,
    pub class: &'static ProtoClass,
    pub name: Rc<str>,
    pub cf: Rc<ProtoConfig>,
    /// Configuration to switch to after shutdown.
    pub cf_new: Option<Rc<ProtoConfig>>,
    /// Old configuration which cannot be forgotten until the shutdown is
    /// complete.
    pub(crate) obstacle: Option<Rc<crate::conf::Config>>,
    /// The instance, absent while one of its hooks is running.
    pub inst: Option<Box<dyn Proto>>,
    pub channels: Vec<ChannelId>,
    pub main_channel: Option<ChannelId>,
    pub main_source: Option<Rc<RteSrc>>,
    /// Object for new sources, see [`Core::rt_publish_info`].
    pub(crate) src_info: Option<Rc<dyn Any>>,
    pub vrf: Option<Rc<Iface>>,
    pub vrf_set: bool,
    pub mpls_channel: Option<ChannelId>,
    pub mpls_map: Option<Box<crate::mpls::FecMap>>,
    pub debug: u32,
    pub mrtdump: u32,
    /// Set by BGP.
    pub own_as: OwnAs,
    /// See [`Core::proto_set_check_link`].
    pub(crate) checks_link: bool,
    pub active_channels: u32,
    pub net_type: Option<NetType>,
    pub wants: Wants,
    /// `rt_notify` or `preexport` works with instances of other protocols. They
    /// are not available when they are running a hook, for example one which has
    /// just changed the table. The hooks are always called from the queue then.
    pub uses_others: bool,
    /// Calls postponed by hooks of this protocol for itself, such as `channel_start`
    /// of a channel opened by the hook. Nothing else may overtake them.
    pub(crate) own_calls: u32,
    /// Routes may be announced in any order when there are many of them. Walks through
    /// tables have a better one then.
    pub any_order: bool,
    /// Neither `rt_notify` nor `preexport` changes any table before it returns.
    pub just_listens: bool,
    /// `preexport` rejects all routes imported by this protocol. Such
    /// changes do not have to wait until it finishes its hook.
    pub rejects_own: bool,
    pub disabled: bool,
    pub state: PState,
    /// From start to cleanup.
    pub active: bool,
    pub(crate) do_start: bool,
    pub(crate) do_stop: bool,
    pub reconfiguring: bool,
    /// Being stopped just to be started again.
    pub(crate) is_restarting: bool,
    pub gr_recovery: bool,
    pub(crate) down_sched: Option<DownSched>,
    pub down_code: DownCode,
    pub last_state_change: Btime,
    pub(crate) last_state_announced: Option<&'static str>,
    /// Reason of the last state change, shown in the CLI.
    pub message: Option<String>,
    pub(crate) event: EventId,
}
pub type ProtoId = Id<ProtoSlot>;

/// `PDS_*`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DownSched {
    Disable,
    Restart,
}

impl Core {
    /// Run a function with the instance taken out of its slot. Returns `None`
    /// when the protocol does not exist or has another type.
    ///
    /// # Panics
    /// When the instance is in use already, which means that a hook was called
    /// synchronously instead of through the deferred queue.
    pub fn with_proto<P: Proto, R>(
        &mut self,
        pid: ProtoId,
        f: impl FnOnce(&mut P, &mut Core) -> R,
    ) -> Option<R> {
        self.with_inst(pid, |p, core| p.as_any_mut().downcast_mut::<P>().map(|p| f(p, core))).flatten()
    }
    pub fn with_inst<R>(
        &mut self,
        pid: ProtoId,
        f: impl FnOnce(&mut dyn Proto, &mut Core) -> R,
    ) -> Option<R> {
        let slot = self.protos.get_mut(pid)?;
        let Some(mut inst) = slot.inst.take() else {
            panic!("hook of {} called recursively", slot.name);
        };
        let r = f(&mut *inst, self);
        if let Some(slot) = self.protos.get_mut(pid) {
            slot.inst = Some(inst);
        }
        Some(r)
    }
    /// Shared access to an instance which is not running a hook.
    pub fn proto_ref<P: Proto>(&self, pid: ProtoId) -> Option<&P> {
        self.protos.get(pid)?.inst.as_ref()?.as_any().downcast_ref()
    }

    /// Router ID valid for a protocol (`proto_get_router_id`).
    pub fn proto_router_id(&self, cf: &ProtoConfig) -> u32 {
        if cf.router_id != 0 {
            cf.router_id
        } else {
            self.config.as_ref().map_or(0, |c| c.router_id.get())
        }
    }
    pub fn proto_hostname(&self, cf: &ProtoConfig) -> String {
        cf.hostname.clone().or_else(|| self.config.as_ref()?.hostname.borrow().clone()).unwrap_or_default()
    }
}

/// A path marked LLGR_STALE loses to every fresh alternative for this
/// prefix (RFC 9494 section 4.4). A local static route may set communities
/// just for export. A pipe preserves the source of a learned path.
pub(crate) fn rte_preference(r: &Rte) -> (bool, u16) {
    let stale = matches!(r.src.class.id, ProtoClassId::Bgp | ProtoClassId::L3vpn | ProtoClassId::Aggregator)
        && r.attrs.eattrs.llgr_stale();
    (!stale, r.attrs.pref)
}

/// Ordinary ranking (`rte_better`). The table applies [`RteHooks::retain_best`]
/// separately when comparing with the previous winner.
pub fn rte_better(core: &Core, n: &NetAddr, new: &Rte, old: Option<&Rte>) -> bool {
    let Some(old) = old.filter(|r| r.is_valid()) else { return new.is_valid() };
    if !new.is_valid() {
        return false;
    }
    // Equal-preference BGP paths already compare these criteria in the
    // protocol hook, which reads all the relevant attributes in one pass.
    if new.src.class.id == ProtoClassId::Bgp
        && old.src.class.id == ProtoClassId::Bgp
        && new.attrs.pref == old.attrs.pref
    {
        return new.src.class.rte.better.is_some_and(|f| f(core, n, new, old));
    }
    // Only failed lookups yield to any usable path. An explicit discard
    // is a valid policy choice with its configured preference.
    if new.attrs.resolution_failed != old.attrs.resolution_failed {
        return !new.attrs.resolution_failed;
    }
    match rte_preference(new).cmp(&rte_preference(old)) {
        Ordering::Greater => return true,
        Ordering::Less => return false,
        Ordering::Equal => {}
    }
    if new.src.class.id != old.src.class.id {
        return new.src.class.id.rank() > old.src.class.id.rank();
    }
    new.src.class.rte.better.is_some_and(|f| f(core, n, new, old))
}

/// Arguments of a table lookup used by several protocols.
pub type TableRef = (TableId, NetType);
/// Attributes of a new route, before interning.
pub type NewRta = Rta;
