//! Support for unit tests of the core, which cannot use real protocols.

use crate::proto::{ProtoClass, ProtoClassId, RteHooks};
use bird_lib::NetType;

/// Class of a protocol which does nothing.
pub(crate) static DUMMY: ProtoClass = DUMMY_CLASS;
/// For classes of other tests, which change some of its fields.
pub(crate) const DUMMY_CLASS: ProtoClass = ProtoClass {
    name: "Dummy",
    template: "dummy",
    id: ProtoClassId::Static,
    preference: 100,
    channel_mask: &NetType::ALL,
    start_keywords: &["dummy"],
    keywords: &["dummy"],
    attrs: &[],
    parse_start: |_, _, _| Ok(()),
    parse_item: |_, _| Ok(false),
    postconfig: |_, _| Ok(()),
    init: |_, _, _| unreachable!("the dummy protocol has no instances"),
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
