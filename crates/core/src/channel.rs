//! Channels between protocols and tables (channel part of `nest/proto.c`).

mod config;
mod state;

use crate::arena::Id;
use crate::conf::ProtoConfig;
use crate::damping::{Damping, DampingConfig};
use crate::evloop::{EventId, TimerId};
use crate::fib::FibCursor;
use crate::filter::FilterRef;
use crate::mpls::MplsChannel;
use crate::proto::{PState, Proto, ProtoId};
use crate::table::{RaMode, SubscriptionId, TableConfig, TableId};
use crate::{cli_msg, Core};
use bird_lib::{bits::Bmap, Btime, NetType};
use std::any::Any;
use std::rc::Rc;

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
#[repr(u8)]
pub enum ChState {
    Down = 0,
    Start = 1,
    Up = 2,
    Flushing = 3,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
#[repr(u8)]
pub enum ExportState {
    Down = 0,
    Feeding = 1,
    Ready = 2,
}

/// Direction of a limit (`PLD_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LimitDir {
    Rx = 0,
    In = 1,
    Out = 2,
}
/// Action of a limit (`PLA_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum LimitAction {
    #[default]
    None = 0,
    Warn = 1,
    Block = 2,
    Restart = 4,
    Disable = 5,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LimitState {
    #[default]
    Initial,
    Active,
    Blocked,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Limit {
    pub limit: u32,
    pub action: LimitAction,
    pub state: LimitState,
    /// Some routes may have been refused and were not requested again since then.
    pub(crate) has_refused: bool,
}

/// Protocol-specific part of a channel configuration, such as BGP address
/// family options or an MPLS label policy.
pub trait ChannelSpec: Any {
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
    fn clone_spec(&self) -> Box<dyn ChannelSpec>;
}
impl<T: Any + Clone> ChannelSpec for T {
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
    fn clone_spec(&self) -> Box<dyn ChannelSpec> {
        Box::new(self.clone())
    }
}

/// `struct channel_config`
pub struct ChannelConfig {
    /// Name such as `ipv4` or `ipv4-mpls`.
    pub name: String,
    pub net_type: NetType,
    pub table: Option<Rc<TableConfig>>,
    pub in_filter: FilterRef,
    pub out_filter: FilterRef,
    pub rx_limit: Limit,
    pub in_limit: Limit,
    pub out_limit: Limit,
    pub ra_mode: RaMode,
    pub preference: u16,
    pub debug: u32,
    /// Number of merged next hops for `RaMode::Merged`.
    pub merge_limit: u8,
    pub in_keep_filtered: bool,
    pub rpki_reload: bool,
    /// Shortest time between reloads caused by changes of RPKI data, zero for no
    /// limit. With a limit, BGP may use route refresh.
    pub rpki_interval: Btime,
    /// Do not flush imported routes, for BMP.
    pub bmp_hack: bool,
    /// Copied from a template and not touched in this protocol yet.
    pub copy: bool,
    pub damping: Option<Rc<DampingConfig>>,
    pub spec: Option<Box<dyn ChannelSpec>>,
}

impl Clone for ChannelConfig {
    fn clone(&self) -> Self {
        ChannelConfig {
            name: self.name.clone(),
            net_type: self.net_type,
            table: self.table.clone(),
            in_filter: self.in_filter.clone(),
            out_filter: self.out_filter.clone(),
            rx_limit: self.rx_limit,
            in_limit: self.in_limit,
            out_limit: self.out_limit,
            ra_mode: self.ra_mode,
            preference: self.preference,
            debug: self.debug,
            merge_limit: self.merge_limit,
            in_keep_filtered: self.in_keep_filtered,
            rpki_reload: self.rpki_reload,
            rpki_interval: self.rpki_interval,
            bmp_hack: self.bmp_hack,
            copy: self.copy,
            damping: self.damping.clone(),
            spec: self.spec.as_ref().map(|s| (**s).clone_spec()),
        }
    }
}

impl ChannelConfig {
    /// Protocol-specific options of a known type.
    #[track_caller]
    pub fn spec<T: 'static>(&self) -> &T {
        self.spec_opt().expect("channel options of an unexpected type")
    }
    pub fn spec_opt<T: 'static>(&self) -> Option<&T> {
        (**self.spec.as_ref()?).as_any().downcast_ref()
    }
    #[track_caller]
    pub fn spec_mut<T: 'static>(&mut self) -> &mut T {
        let s = self.spec.as_mut().expect("channel without options");
        (**s).as_any_mut().downcast_mut().expect("channel options of an unexpected type")
    }
}

/// `struct proto_stats`
#[derive(Clone, Copy, Default, Debug)]
pub struct ChannelStats {
    pub imp_routes: u32,
    pub filt_routes: u32,
    /// Routes in the table suppressed by damping.
    pub damp_routes: u32,
    pub pref_routes: u32,
    pub imp_updates_received: u32,
    pub imp_updates_invalid: u32,
    pub imp_updates_filtered: u32,
    pub imp_updates_ignored: u32,
    pub imp_updates_accepted: u32,
    pub imp_withdraws_received: u32,
    pub imp_withdraws_invalid: u32,
    pub imp_withdraws_ignored: u32,
    pub imp_withdraws_accepted: u32,
    pub exp_routes: u32,
    pub exp_updates_received: u32,
    pub exp_updates_rejected: u32,
    pub exp_updates_filtered: u32,
    pub exp_updates_accepted: u32,
    pub exp_withdraws_received: u32,
    pub exp_withdraws_accepted: u32,
}

/// `struct channel`
pub struct Channel {
    pub name: String,
    pub proto: ProtoId,
    pub cf: Rc<ChannelConfig>,
    pub table: TableId,
    pub in_filter: FilterRef,
    pub out_filter: FilterRef,
    /// Identifiers of routes which passed the export filter.
    pub export_map: Bmap,
    pub rx_limit: Limit,
    pub in_limit: Limit,
    pub out_limit: Limit,
    pub stats: ChannelStats,
    pub refeed_count: u32,
    pub net_type: NetType,
    pub ra_mode: RaMode,
    pub preference: u16,
    pub debug: u32,
    pub merge_limit: u8,
    pub in_keep_filtered: bool,
    pub disabled: bool,
    pub stale: bool,
    pub state: ChState,
    pub export_state: ExportState,
    pub refeeding: bool,
    /// The protocol implements `reload_routes` for this channel now. It is not
    /// set by default; protocols do so in `init` or whenever it becomes possible,
    /// for their MPLS channel too. Otherwise a change of the import filter
    /// restarts the protocol.
    pub reloadable: bool,
    /// Give the protocol the previous version of a route as it was exported, with changes made
    /// by the filter, and not as it is in the table. It may compare both versions then. The
    /// filter runs once more for that, so it has to be the one which was used before: what
    /// comes with a feed is not changed. For the modes `Optimal` and `Merged`.
    pub compares: bool,
    pub gr_lock: bool,
    pub gr_wait: bool,
    pub last_state_change: Btime,
    pub in_table: Option<TableId>,
    /// Some routes are missing in the import table because of the receive limit.
    pub(crate) in_table_lacks: bool,
    /// Number of routes in the import table which are left from before a graceful restart of the
    /// neighbor. They do not count for the receive limit.
    pub(crate) in_table_kept: u32,
    pub out_table: Option<TableId>,
    /// A reload from the import table was caused by a change of ROA tables and has not begun yet.
    pub reload_pending: bool,
    /// The same for a feed
    pub refeed_pending: bool,
    pub rpki_reload: bool,
    pub bmp_hack: bool,
    /// Keep export down although the channel is up.
    pub export_wait: bool,
    /// Do not continue feeding, see [`Core::channel_pause_feeding`].
    pub(crate) feed_paused: bool,
    pub damping: Option<Box<Damping>>,
    /// Label policy and range of an MPLS channel.
    pub mpls: Option<MplsChannel>,
    pub(crate) feed_event: EventId,
    pub(crate) feed_active: Option<FibCursor>,
    pub(crate) reload_event: EventId,
    pub(crate) reload_active: Option<FibCursor>,
    /// State kept by routing tables, `Default` in a new channel.
    pub rt: crate::table::ChannelRt,
    /// ROA tables used by filters: table, direction in, subscription.
    pub(crate) roa_subscriptions: Vec<(TableId, bool, SubscriptionId)>,
    /// Reloads of exported and imported routes after their changes.
    pub(crate) roa_delays: [RoaDelay; 2],
}
impl Channel {
    /// Is the number of imported routes limited?
    pub(crate) fn has_import_limit(&self) -> bool {
        self.rx_limit.action != LimitAction::None || self.in_limit.action != LimitAction::None
    }
}
pub type ChannelId = Id<Channel>;

/// State of reloads of one direction after changes of ROA tables.
#[derive(Default)]
pub(crate) struct RoaDelay {
    /// Routes have not passed the filter since the last change.
    pub is_due: bool,
    /// Begin of the last automatic reload, from which `rpki reload interval` is counted
    pub last: Option<Btime>,
    /// Set while a reload is waiting for the end of the interval.
    pub timer: Option<TimerId>,
}

/// Channel configurations of a protocol configuration.
impl ProtoConfig {
    pub fn channel(&self, ty: NetType) -> Option<&Rc<ChannelConfig>> {
        self.channels.iter().find(|c| c.net_type == ty)
    }
    /// `proto_cf_main_channel`
    pub fn main_channel(&self) -> Option<&Rc<ChannelConfig>> {
        self.channel(self.net_type?)
    }
    /// `proto_cf_mpls_channel`
    pub fn mpls_channel(&self) -> Option<&Rc<ChannelConfig>> {
        self.channel(NetType::Mpls).filter(|_| self.net_type != Some(NetType::Mpls))
    }
}
