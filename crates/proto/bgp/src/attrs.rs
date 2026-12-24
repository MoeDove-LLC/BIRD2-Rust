//! Path attributes: definitions for filters, encoding, decoding and text output.

use bird_core::attrs::ea_code;
use bird_core::prelude::*;

/// Attribute codes.
pub const BA_ORIGIN: u8 = 1;
pub const BA_AS_PATH: u8 = 2;
pub const BA_NEXT_HOP: u8 = 3;
pub const BA_MULTI_EXIT_DISC: u8 = 4;
pub const BA_LOCAL_PREF: u8 = 5;
pub const BA_ATOMIC_AGGR: u8 = 6;
pub const BA_AGGREGATOR: u8 = 7;
pub const BA_COMMUNITY: u8 = 8;
pub const BA_ORIGINATOR_ID: u8 = 9;
pub const BA_CLUSTER_LIST: u8 = 10;
pub const BA_EXT_COMMUNITY: u8 = 16;
pub const BA_PMSI_TUNNEL: u8 = 22;
pub const BA_AIGP: u8 = 26;
pub const BA_LARGE_COMMUNITY: u8 = 32;
pub const BA_OTC: u8 = 35;

/// Flags of attributes.
pub const BAF_OPTIONAL: u8 = 0x80;
pub const BAF_TRANSITIVE: u8 = 0x40;
pub const BAF_PARTIAL: u8 = 0x20;
pub const BAF_EXT_LEN: u8 = 0x10;

/// Code of an attribute in lists of attributes of routes.
pub const fn bgp_ea(id: u8) -> EaCode {
    ea_code(ProtoClassId::Bgp, id)
}

const WELL_KNOWN: u8 = BAF_TRANSITIVE;
const OPT_TRANS: u8 = BAF_OPTIONAL | BAF_TRANSITIVE;

const fn attr(name: &'static str, ty: EaType, f_type: Ty, id: u8, flags: u8) -> AttrDef {
    AttrDef::new(name, ty, f_type, bgp_ea(id)).flags(flags)
}

/// Attributes available in filters.
pub static ATTRS: &[AttrDef] = &[
    attr("bgp_origin", EaType::Int, Ty::EnumBgpOrigin, BA_ORIGIN, WELL_KNOWN),
    attr("bgp_path", EaType::AsPath, Ty::Path, BA_AS_PATH, WELL_KNOWN),
    attr("bgp_next_hop", EaType::IpAddress, Ty::Ip, BA_NEXT_HOP, WELL_KNOWN),
    attr("bgp_med", EaType::Int, Ty::Int, BA_MULTI_EXIT_DISC, BAF_OPTIONAL),
    attr("bgp_local_pref", EaType::Int, Ty::Int, BA_LOCAL_PREF, WELL_KNOWN),
    attr("bgp_atomic_aggr", EaType::Opaque, Ty::EnumEmpty, BA_ATOMIC_AGGR, WELL_KNOWN),
    attr("bgp_aggregator", EaType::Opaque, Ty::EnumEmpty, BA_AGGREGATOR, OPT_TRANS),
    attr("bgp_community", EaType::IntSet, Ty::Clist, BA_COMMUNITY, OPT_TRANS),
    attr("bgp_originator_id", EaType::RouterId, Ty::Quad, BA_ORIGINATOR_ID, BAF_OPTIONAL),
    attr("bgp_cluster_list", EaType::IntSet, Ty::Clist, BA_CLUSTER_LIST, BAF_OPTIONAL),
    attr("bgp_ext_community", EaType::EcSet, Ty::Eclist, BA_EXT_COMMUNITY, OPT_TRANS),
    attr("bgp_pmsi_tunnel", EaType::Opaque, Ty::EnumEmpty, BA_PMSI_TUNNEL, OPT_TRANS),
    attr("bgp_aigp", EaType::Opaque, Ty::EnumEmpty, BA_AIGP, BAF_OPTIONAL),
    attr("bgp_large_community", EaType::LcSet, Ty::Lclist, BA_LARGE_COMMUNITY, OPT_TRANS),
    attr("bgp_otc", EaType::Int, Ty::Int, BA_OTC, OPT_TRANS),
];

pub fn route_info(_: &Core, _: &NetAddr, _: &Rte) -> String {
    String::new()
}
pub fn attr_text(_: &Core, _: &Eattr) -> AttrText {
    AttrText::Unknown
}
