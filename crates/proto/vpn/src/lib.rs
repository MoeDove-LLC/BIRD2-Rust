//! What VPN protocols have in common: route targets, route distinguishers and the
//! choice of the best route.

mod compare;
mod mobility;
mod rd;
mod targets;

pub use compare::{bgp_better, bgp_compare, flaws, format_metric, igp_metric, is_stale};
pub use mobility::Mobility;
pub use rd::{auto_rd, parse_rd, RdOption};
pub use targets::{parse_targets, replace_targets, Direction, Targets};

use bird_core::attrs::{ea_code, EaCode, EA_BGP_LABEL_STACK};
use bird_core::proto::ProtoClassId;

/// Attributes of BGP which are visible to VPN protocols.
pub const EA_BGP_ORIGIN: EaCode = ea_code(ProtoClassId::Bgp, 1);
pub const EA_BGP_AS_PATH: EaCode = ea_code(ProtoClassId::Bgp, 2);
pub const EA_BGP_NEXT_HOP: EaCode = ea_code(ProtoClassId::Bgp, 3);
pub const EA_BGP_MED: EaCode = ea_code(ProtoClassId::Bgp, 4);
pub const EA_BGP_LOCAL_PREF: EaCode = ea_code(ProtoClassId::Bgp, 5);
pub const EA_BGP_COMMUNITY: EaCode = ea_code(ProtoClassId::Bgp, 8);
pub const EA_BGP_ORIGINATOR_ID: EaCode = ea_code(ProtoClassId::Bgp, 9);
pub use bird_core::attrs::EA_BGP_EXT_COMMUNITY;
pub const EA_BGP_PMSI_TUNNEL: EaCode = ea_code(ProtoClassId::Bgp, 22);
/// Private attribute with labels received in or to be put into NLRI. No attribute
/// received by BGP has this code.
pub const EA_BGP_MPLS_LABEL_STACK: EaCode = EA_BGP_LABEL_STACK;

/// Community of routes of a neighbor which restarts for a long time, RFC 9494.
pub const COMM_LLGR_STALE: u32 = 0xffff_0006;

/// Flags of BGP attributes.
pub const BAF_OPTIONAL: u8 = 0x80;
pub const BAF_TRANSITIVE: u8 = 0x40;

/// Attribute of protocol `bridge` with the origin of an entry, `KBR_SRC_*`.
pub const EA_KBR_SOURCE: EaCode = ea_code(ProtoClassId::Bridge, 0);
/// The entry belongs to an interface of this computer.
pub const KBR_SRC_LOCAL: u32 = 1;
/// It was added by the administrator.
pub const KBR_SRC_STATIC: u32 = 2;
/// It was learned from traffic.
pub const KBR_SRC_DYNAMIC: u32 = 3;
