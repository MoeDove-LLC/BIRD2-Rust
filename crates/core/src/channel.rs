//! Channels between protocols and tables (channel part of `nest/proto.c`).

use crate::arena::Id;
use crate::conf::ProtoConfig;
use crate::damping::{Damping, DampingConfig};
use crate::evloop::EventId;
use crate::fib::FibCursor;
use crate::filter::FilterRef;
use crate::proto::{Proto, ProtoId};
use crate::table::{RaMode, SubscriptionId, TableConfig, TableId};
use crate::Core;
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
    /// The protocol implements `reload_routes` for this channel now.
    pub reloadable: bool,
    pub gr_lock: bool,
    pub gr_wait: bool,
    pub last_state_change: Btime,
    pub in_table: Option<TableId>,
    pub out_table: Option<TableId>,
    pub reload_pending: bool,
    pub refeed_pending: bool,
    pub rpki_reload: bool,
    pub bmp_hack: bool,
    /// Keep export down although the channel is up.
    pub export_wait: bool,
    pub damping: Option<Box<Damping>>,
    pub(crate) feed_event: EventId,
    pub(crate) feed_active: Option<FibCursor>,
    pub(crate) reload_event: EventId,
    pub(crate) reload_active: Option<FibCursor>,
    /// State kept by routing tables, `Default` in a new channel.
    pub rt: crate::table::ChannelRt,
    /// ROA tables used by filters: table, direction in, subscription.
    pub(crate) roa_subscriptions: Vec<(TableId, bool, SubscriptionId)>,
}
pub type ChannelId = Id<Channel>;

#[allow(unused_variables)]
impl Core {
    /// Create a channel of a protocol being initialised (`proto_add_channel`).
    /// The first channel with the net type of the protocol becomes the main one.
    pub fn proto_add_channel(&mut self, pid: ProtoId, cf: &Rc<ChannelConfig>) -> ChannelId {
        todo!()
    }
    pub fn proto_remove_channel(&mut self, pid: ProtoId, ch: ChannelId) {
        todo!()
    }
    /// Bring an optional channel in accord with its new configuration: add,
    /// remove or reconfigure it. `false` means that a restart of the protocol is
    /// needed (`proto_configure_channel`).
    pub fn proto_configure_channel(
        &mut self,
        inst: &mut dyn Proto,
        pid: ProtoId,
        ch: &mut Option<ChannelId>,
        cf: Option<&Rc<ChannelConfig>>,
    ) -> bool {
        todo!()
    }
    /// `channel_reconfigure`
    pub fn channel_reconfigure(
        &mut self,
        inst: &mut dyn Proto,
        ch: ChannelId,
        cf: &Rc<ChannelConfig>,
    ) -> bool {
        todo!()
    }
    pub fn proto_find_channel_by_table(&self, pid: ProtoId, t: TableId) -> Option<ChannelId> {
        self.protos[pid].channels.iter().copied().find(|c| self.channels[*c].table == t)
    }
    pub fn proto_find_channel_by_name(&self, pid: ProtoId, name: &str) -> Option<ChannelId> {
        self.protos[pid].channels.iter().copied().find(|c| self.channels[*c].name == name)
    }

    /// `channel_set_state`
    pub fn channel_set_state(&mut self, ch: ChannelId, state: ChState) {
        todo!()
    }
    pub fn channel_init(&mut self, ch: ChannelId) {
        self.channel_set_state(ch, ChState::Start)
    }
    pub fn channel_open(&mut self, ch: ChannelId) {
        self.channel_set_state(ch, ChState::Up)
    }
    pub fn channel_close(&mut self, ch: ChannelId) {
        self.channel_set_state(ch, ChState::Flushing)
    }
    /// Export all routes again (`channel_request_feeding`).
    pub fn channel_request_feeding(&mut self, ch: ChannelId) {
        todo!()
    }
    /// Import all routes again, from the import table or from the protocol
    /// (`channel_request_reload`).
    pub fn channel_request_reload(&mut self, ch: ChannelId) {
        todo!()
    }
    pub fn channel_schedule_reload(&mut self, ch: ChannelId) {
        todo!()
    }
    /// `channel_setup_in_table`
    pub fn channel_setup_in_table(&mut self, ch: ChannelId) {
        todo!()
    }
    pub fn channel_setup_out_table(&mut self, ch: ChannelId) {
        todo!()
    }
    pub fn channel_disable_export(&mut self, ch: ChannelId) {
        todo!()
    }
    pub fn channel_enable_export(&mut self, ch: ChannelId) {
        todo!()
    }
    /// Take action of a limit which was reached (`channel_notify_limit`).
    pub fn channel_notify_limit(&mut self, ch: ChannelId, dir: LimitDir, count: u32) {
        todo!()
    }
    pub fn channel_graceful_restart_lock(&mut self, ch: ChannelId) {
        todo!()
    }
    pub fn channel_graceful_restart_unlock(&mut self, ch: ChannelId) {
        todo!()
    }
    /// Lines of `show protocols all` about a channel (`channel_show_info`).
    pub fn channel_show_info(&self, cli: &crate::cli::CliRef, ch: ChannelId) {
        todo!()
    }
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
