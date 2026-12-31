//! Comparison of routes, both during the calculation and in tables of the core,
//! and route attributes.

use super::{OspfRoute, RouteKind, Via};
use crate::lsa::LSINFINITY;
use crate::proto::OspfProto;
use crate::*;
use std::cmp::Ordering;
use std::fmt::Write;

pub const OSPF_METRIC1: EaCode = ea_code(ProtoClassId::Ospf, 0);
pub const OSPF_METRIC2: EaCode = ea_code(ProtoClassId::Ospf, 1);
pub const OSPF_TAG: EaCode = ea_code(ProtoClassId::Ospf, 2);
pub const OSPF_ROUTER_ID: EaCode = ea_code(ProtoClassId::Ospf, 3);
/// Whether an exported route may leave an NSSA (the P-bit). It may when this is not set.
pub const OSPF_PROPAGATE: EaCode = ea_code(ProtoClassId::Ospf, 4);

pub const ATTRS: &[AttrDef] = &[
    AttrDef::new("ospf_metric1", EaType::Int, Ty::Int, OSPF_METRIC1),
    AttrDef::new("ospf_metric2", EaType::Int, Ty::Int, OSPF_METRIC2),
    AttrDef::new("ospf_tag", EaType::Int, Ty::Int, OSPF_TAG),
    AttrDef::new("ospf_router_id", EaType::RouterId, Ty::Quad, OSPF_ROUTER_ID),
    AttrDef::new("ospf_propagate", EaType::Bitfield, Ty::Bool, OSPF_PROPAGATE).bit(0),
];

/// Hooks for routes, called without the instance.
pub const RTE_HOOKS: RteHooks = RteHooks {
    better: Some(rte_better),
    mergable: None,
    recalculate: None,
    modify: None,
    igp_metric: Some(rte_igp_metric),
    route_info: Some(route_info),
    attr_text: Some(attr_text),
};

fn metric(r: &Rte, code: EaCode) -> u32 {
    r.attrs.eattrs.get_int(code, LSINFINITY)
}
/// Is the first route better? (`ospf_rte_better`)
fn rte_better(_: &Core, _: &NetAddr, new: &Rte, old: &Rte) -> bool {
    let metric1 = metric(new, OSPF_METRIC1);
    if metric1 == LSINFINITY {
        return false;
    }
    let metric2 = |r| if new.attrs.source == Rts::OspfExt2 { metric(r, OSPF_METRIC2) } else { 0 };
    let order = (new.attrs.source.cmp(&old.attrs.source))
        .then_with(|| metric2(new).cmp(&metric2(old)))
        .then_with(|| metric1.cmp(&metric(old, OSPF_METRIC1)));
    order == Ordering::Less
}
/// `ospf_rte_igp_metric`
fn rte_igp_metric(r: &Rte) -> u32 {
    if r.attrs.source == Rts::OspfExt2 {
        IGP_METRIC_UNKNOWN
    } else {
        metric(r, OSPF_METRIC1)
    }
}
/// Text in `show route` (`ospf_get_route_info`).
fn route_info(_: &Core, r: &Rte, out: &mut String) {
    let attrs = &r.attrs.eattrs;
    let (kind, is_external) = match r.attrs.source {
        Rts::Ospf => ("I", false),
        Rts::OspfIa => ("IA", false),
        Rts::OspfExt1 => ("E1", true),
        Rts::OspfExt2 => ("E2", true),
        _ => ("?", false),
    };
    let _ = write!(out, " {kind} ({}/{}", r.attrs.pref, metric(r, OSPF_METRIC1));
    if r.attrs.source == Rts::OspfExt2 {
        let _ = write!(out, "/{}", metric(r, OSPF_METRIC2));
    }
    out.push(')');
    if let Some(tag) = attrs.find(OSPF_TAG).map(|a| a.val.int()).filter(|t| is_external && *t > 0) {
        let _ = write!(out, " [{tag:x}]");
    }
    if let Some(rid) = attrs.find(OSPF_ROUTER_ID) {
        let _ = write!(out, " [{}]", RouterId(rid.val.int()));
    }
}
/// `ospf_get_attr`
fn attr_text(_: &Core, a: &Eattr) -> AttrText {
    match a.id {
        OSPF_METRIC1 => AttrText::Name("metric1".into()),
        OSPF_METRIC2 => AttrText::Name("metric2".into()),
        OSPF_TAG => AttrText::Full(format!("tag: 0x{:08x}", a.val.int())),
        OSPF_ROUTER_ID => AttrText::Name("router_id".into()),
        OSPF_PROPAGATE => AttrText::Full(format!("propagate: {}", a.val.int() & 1)),
        _ => AttrText::Unknown,
    }
}

impl OspfProto {
    fn area_id(&self, r: &OspfRoute) -> u32 {
        self.areas.get(r.oa).map_or(0, |a| a.id)
    }
    /// Is this path to a boundary router or forwarding address preferred for
    /// external routes according to 16.4.1 of RFC 2328? (`epath_preferred`)
    pub(super) fn is_preferred_path(&self, r: &OspfRoute) -> bool {
        r.kind == RouteKind::Intra && self.area_id(r) != 0
    }

    /// Compare internal routes and routers (`orta_compare`): `Greater` when the new
    /// one is better, `Equal` when their next hops should be merged.
    pub(super) fn compare_internal(&self, new: &OspfRoute, old: &OspfRoute) -> Ordering {
        let order = (old.kind.cmp(&new.kind))
            .then(old.metric1.cmp(&new.metric1))
            // Next hops from different areas should not be mixed. This does not
            // happen unless there is some mistake in the configuration.
            .then_with(|| self.area_id(new).cmp(&self.area_id(old)));
        if order.is_ne() {
            return order;
        }
        match (&new.via, &old.via) {
            // Configured stub networks are the best, virtual links the worst.
            (_, Via::Nowhere) => Ordering::Less,
            (Via::Nowhere, _) => Ordering::Greater,
            // The router ID remains when a real path is found.
            (Via::Vlink, Via::Vlink) => new.rid.cmp(&old.rid),
            (Via::Vlink, _) => Ordering::Less,
            (_, Via::Vlink) => Ordering::Greater,
            _ if self.ecmp > 0 => Ordering::Equal,
            // To be more deterministic
            _ if new.rid > old.rid => Ordering::Greater,
            _ => Ordering::Less,
        }
    }
    /// Is the new boundary router better, when they are from different areas?
    /// (`orta_compare_asbr`, RFC 2328 16.4 (3))
    pub(super) fn is_better_asbr(&self, new: &OspfRoute, old: &OspfRoute) -> bool {
        let preference = |r| !self.rfc1583 && self.is_preferred_path(r);
        (preference(new).cmp(&preference(old)))
            .then(old.metric1.cmp(&new.metric1))
            .then_with(|| self.area_id(new).cmp(&self.area_id(old)))
            .is_gt()
    }
    /// Compare external routes (`orta_compare_ext`, RFC 2328 16.4 (6), RFC 3101
    /// 2.5). Any internal route is better.
    pub(super) fn compare_external(&self, new: &OspfRoute, old: &OspfRoute) -> Ordering {
        let is_preferred = |r: &OspfRoute| !self.rfc1583 && r.ext.is_some_and(|e| e.is_preferred);
        let order = (old.kind.cmp(&new.kind))
            .then(old.metric2.cmp(&new.metric2))
            .then_with(|| is_preferred(new).cmp(&is_preferred(old)))
            .then(old.metric1.cmp(&new.metric1));
        if order.is_ne() || self.ecmp > 0 && self.merge_external {
            return order;
        }
        // This should be applied only to LSAs with the same forwarding address, but
        // we use it also to choose from other equal routes.
        match is_better_lsa(new, old) {
            true => Ordering::Greater,
            false => Ordering::Less,
        }
    }
}

/// RFC 3101 2.5 (6e): prefer NSSA-LSAs with the P-bit, then external LSAs, then a
/// higher router ID (`orta_prefer_lsa`).
pub(super) fn is_better_lsa(new: &OspfRoute, old: &OspfRoute) -> bool {
    let priority = |r: &OspfRoute| match r.ext {
        Some(e) if e.is_nssa && e.is_propagated => 2,
        Some(e) if !e.is_nssa => 1,
        _ => 0,
    };
    (priority(new), new.rid) > (priority(old), old.rid)
}
