//! Comparison of routes (`bgp_rte_better` and related hooks). These functions work
//! without the instance, see [`crate::proto::SessionInfo`].

use bird_core::prelude::*;

pub fn better(_: &Core, _: &NetAddr, _: &Rte, _: &Rte) -> bool {
    false
}
pub fn mergable(_: &Core, _: &Rte, _: &Rte) -> bool {
    false
}
pub fn recalculate(_: &Core, _: &mut Net, _: Option<&Rte>, _: Option<&Rte>, _: Option<&Rte>) -> bool {
    false
}
/// Add the community LLGR_STALE to a route.
pub fn modify(_: &Core, r: &Rte) -> Option<Rte> {
    Some(r.clone())
}
pub fn igp_metric(r: &Rte) -> u32 {
    r.attrs.igp_metric
}
