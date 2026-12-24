//! Calculation of routes (`rt.c`). Owner: ospf-rt.

use crate::config::{AreaConfig, OspfConfig};
use crate::iface::IfaceId;
use crate::lsdb::LsaId;
use crate::proto::{AreaId, OspfProto};
use crate::*;

/// Node of the shortest path tree, a part of [`crate::lsdb::LsaEntry`].
#[derive(Default)]
pub struct SpfNode {}

/// State of the calculation kept in an instance.
#[derive(Default)]
pub struct RtTable {}

/// State of the calculation kept in an area.
#[derive(Default)]
pub struct AreaRt {}

impl RtTable {
    pub fn new(_cf: &OspfConfig, _af: NetType) -> RtTable {
        RtTable::default()
    }
}
impl AreaRt {
    /// Aggregates come from the configuration (`add_area_nets`).
    pub fn new(_cf: &AreaConfig) -> AreaRt {
        AreaRt::default()
    }
}

/// Hooks for routes, called without the instance.
pub const RTE_HOOKS: RteHooks = RteHooks {
    better: None,
    mergable: None,
    recalculate: None,
    modify: None,
    igp_metric: None,
    route_info: None,
    attr_text: None,
};
pub const ATTRS: &[AttrDef] = &[];

impl OspfProto {
    /// Take over new aggregates of an area after a reconfiguration.
    pub fn area_reconfigure_nets(&mut self, _oa: AreaId) {
        todo!("ospf-rt")
    }
    /// The area is being removed: free its timer and other objects.
    pub fn area_remove_rt(&mut self, _core: &mut Core, _oa: AreaId) {
        todo!("ospf-rt")
    }
    /// Calculate routes and send them to the table (`ospf_rt_spf`). Sets
    /// `calcrt` to `No` before it begins, so that new requests are not lost.
    pub fn rt_spf(&mut self, _core: &mut Core) {
        todo!("ospf-rt")
    }
    /// `rt_find_iface`: the interface with the link at position `pos` of the own
    /// router-LSA; when we can restart gracefully, that with the link data (v2) or
    /// the interface identifier (v3).
    pub fn rt_find_iface(&self, _oa: AreaId, _pos: usize, _data: u32, _lif: u32) -> Option<IfaceId> {
        todo!("ospf-rt")
    }
    /// Whether `en` has a link back to `par` (`link_back`), with interface
    /// identifiers of the link in OSPFv3. No side effects are needed for graceful
    /// restart, for which this is used in `gr.rs`.
    pub fn has_link_back(&self, _oa: AreaId, _en: LsaId, _par: LsaId, _lif: u32, _nif: u32) -> bool {
        todo!("ospf-rt")
    }
}
