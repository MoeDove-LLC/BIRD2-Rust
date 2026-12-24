//! Tests of filters without a running daemon. Those with routes, tables and the
//! test configuration of the original are in `crates/bird/tests/filters.rs`.

use super::*;
use crate::attrs::ea_code;
use crate::conf::Parser;
use crate::log::log_capture;
use crate::proto::{ProtoClass, ProtoClassId};
use crate::testutil::DUMMY;

mod eval;
mod lang;

const BGP: ProtoClassId = ProtoClassId::Bgp;

/// Attributes of protocols which are not a part of the core.
const BGP_ATTRS: &[AttrDef] = &[
    AttrDef::new("bgp_origin", EaType::Int, Ty::EnumBgpOrigin, ea_code(BGP, 1)).flags(0x40),
    AttrDef::new("bgp_path", EaType::AsPath, Ty::Path, ea_code(BGP, 2)).flags(0x40),
    AttrDef::new("bgp_next_hop", EaType::IpAddress, Ty::Ip, ea_code(BGP, 3)).flags(0x40),
    AttrDef::new("bgp_med", EaType::Int, Ty::Int, ea_code(BGP, 4)).flags(0x80),
    AttrDef::new("bgp_local_pref", EaType::Int, Ty::Int, ea_code(BGP, 5)).flags(0x40),
    AttrDef::new("bgp_atomic_aggr", EaType::Opaque, Ty::EnumEmpty, ea_code(BGP, 6)).flags(0x40),
    AttrDef::new("bgp_community", EaType::IntSet, Ty::Clist, ea_code(BGP, 8)).flags(0xc0),
    AttrDef::new("bgp_originator_id", EaType::RouterId, Ty::Quad, ea_code(BGP, 9)).flags(0x80),
    AttrDef::new("bgp_ext_community", EaType::EcSet, Ty::Eclist, ea_code(BGP, 16)).flags(0xc0),
    AttrDef::new("bgp_large_community", EaType::LcSet, Ty::Lclist, ea_code(BGP, 32)).flags(0xc0),
];
const OTHER_ATTRS: &[AttrDef] = &[
    AttrDef::new("rip_metric", EaType::Int, Ty::Int, ea_code(ProtoClassId::Rip, 0)),
    AttrDef::new("ospf_tag", EaType::Int, Ty::Int, ea_code(ProtoClassId::Ospf, 2)),
    AttrDef::new("krt_lock_mtu", EaType::Bitfield, Ty::Bool, ea_code(ProtoClassId::Kernel, 0x20)).bit(2),
    AttrDef::new("krt_lock_window", EaType::Bitfield, Ty::Bool, ea_code(ProtoClassId::Kernel, 0x20)).bit(3),
];

static CLASSES: [ProtoClass; 2] = [
    ProtoClass { id: BGP, attrs: BGP_ATTRS, ..DUMMY },
    ProtoClass { start_keywords: &["other"], keywords: &["other"], attrs: OTHER_ATTRS, ..DUMMY },
];

fn core() -> Core {
    Core::new(CLASSES.iter().collect())
}

/// Parse text with a protocol appended, as there must be one.
fn parse(core: &mut Core, text: &str) -> Result<Config, String> {
    core.config_parse_str("t.conf", &format!("{text}\nprotocol dummy {{}}")).map_err(|e| e.msg)
}

fn data_file(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/filter/testdata").join(name)
}
