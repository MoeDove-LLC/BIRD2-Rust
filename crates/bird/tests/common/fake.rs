//! Parts of protocols which are not available yet, needed by tests of filters.

use bird_core::attrs::{ea_code, EaType};
use bird_core::filter::{AttrDef, Ty};
use bird_core::prelude::*;

/// Attribute used by filters of the original.
pub static OSPF: ProtoClass = ProtoClass {
    name: "OSPF",
    template: "ospf",
    id: ProtoClassId::Ospf,
    preference: 150,
    channel_mask: &[],
    start_keywords: &["ospf"],
    keywords: &["ospf"],
    attrs: &[AttrDef::new("ospf_tag", EaType::Int, Ty::Int, ea_code(ProtoClassId::Ospf, 2))],
    parse_start: |_, _, _| Ok(()),
    parse_item: |_, _| Ok(false),
    postconfig: |_, _| Ok(()),
    init: |_, _, _| unreachable!(),
    rte: RteHooks {
        better: None,
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
        route_info: None,
        attr_text: None,
    },
    commands: &[],
    parse_global: None,
};
