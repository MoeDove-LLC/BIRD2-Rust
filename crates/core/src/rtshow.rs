//! `show route` (`nest/rt-show.c`).

use crate::filter::FilterRef;
use crate::proto::ProtoId;
use crate::table::TableId;
use bird_lib::NetAddr;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AddrMode {
    Equal,
    For,
    In,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExportMode {
    None,
    Preexport,
    Export,
    Noexport,
    Exported,
}

/// Arguments of the command (`struct rt_show_data`).
#[derive(Clone)]
pub struct RtShow {
    pub addr: Option<(AddrMode, NetAddr)>,
    pub tables: Vec<TableId>,
    /// Tables were named explicitly, so show even empty ones.
    pub tables_set: bool,
    /// Only tables suitable for `addr`.
    pub need_net: bool,
    pub verbose: bool,
    pub filter: FilterRef,
    pub show_protocol: Option<ProtoId>,
    pub export_protocol: Option<ProtoId>,
    pub export_channel: Option<crate::channel::ChannelId>,
    pub export_mode: ExportMode,
    pub primary_only: bool,
    pub filtered: bool,
    /// Show routes suppressed by damping.
    pub damped: bool,
    /// 0 none, 1 stats, 2 count only.
    pub stats: u8,
}

#[allow(unused_variables)]
impl crate::Core {
    /// Start the command as a continuation of the session.
    pub fn rt_show(&mut self, cli: &crate::cli::CliRef, d: RtShow) {
        todo!()
    }
}
