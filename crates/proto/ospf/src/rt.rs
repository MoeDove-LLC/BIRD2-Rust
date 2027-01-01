//! Calculation of routes (`rt.c`): data structures and the main function. The
//! steps are in submodules in the order of RFC 2328, section 16:
//!
//! - [`spf`]: shortest path tree of an area and next hops,
//! - [`inter_area`]: summary LSAs, aggregation, own summary LSAs and virtual links,
//! - [`external`]: external and NSSA routes and translation between them,
//! - [`sync`]: update of the routing table.

mod aggregates;
mod compare;
mod external;
mod hops;
mod inter_area;
mod spf;
mod sync;

use crate::config::AreaConfig;
use crate::iface::IfaceId;
use crate::lsa::{LsaBody, LsaType, LSINFINITY};
use crate::lsdb::{LsaId, LsaMode};
use crate::proto::{AreaId, CalcRt, OspfProto};
use crate::topology::{Export, Subnet};
use crate::*;
use bird_core::fib::{Fib, FibNode};
use bird_core::lib::bits::Idm;
use bird_core::log::RateLimit;
use hashbrown::HashMap;
use std::collections::BTreeMap;

pub use aggregates::Aggregates;
pub use compare::{ATTRS, OSPF_METRIC1, OSPF_METRIC2, OSPF_PROPAGATE, OSPF_TAG, RTE_HOOKS};
#[cfg(test)]
pub use compare::OSPF_ROUTER_ID;
pub use hops::{Hop, Hops, Via};
pub use spf::SpfNode;
use sync::{Announced, Changes};

/// Kind of a route in the order of preference (`RTS_OSPF*`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum RouteKind {
    Intra,
    Inter,
    Ext1,
    Ext2,
}
impl RouteKind {
    fn source(self) -> Rts {
        match self {
            RouteKind::Intra => Rts::Ospf,
            RouteKind::Inter => Rts::OspfIa,
            RouteKind::Ext1 => Rts::OspfExt1,
            RouteKind::Ext2 => Rts::OspfExt2,
        }
    }
    /// Route inside of the autonomous system.
    fn is_internal(self) -> bool {
        self <= RouteKind::Inter
    }
}

/// Calculated route to a network or a router (`struct orta`).
#[derive(Clone, Debug)]
pub struct OspfRoute {
    pub kind: RouteKind,
    /// Flags of a router as in its router-LSA (`OPT_RT_*`). Just `OPT_RT_E` is
    /// known for boundary routers in other areas of OSPFv2.
    options: u32,
    pub metric1: u32,
    metric2: u32,
    tag: u32,
    /// ID of the advertising router.
    rid: u32,
    pub oa: AreaId,
    /// Transit area of the path, when it was improved by a summary LSA from there.
    voa: Option<AreaId>,
    via: Via,
    ext: Option<ExtInfo>,
}

/// What else is known about an external route.
#[derive(Clone, Copy, Debug)]
struct ExtInfo {
    /// The path to the boundary router or to the forwarding address is preferred
    /// according to 16.4.1 of RFC 2328, that is, it leads through one area which is
    /// not the backbone.
    is_preferred: bool,
    is_nssa: bool,
    /// The P-bit of an NSSA-LSA was set.
    is_propagated: bool,
    /// It has a forwarding address.
    has_fwaddr: bool,
    en: LsaId,
}

impl OspfRoute {
    /// Packets for a range which this router announces must not follow a less specific route. Nobody
    /// else hears about such a route, because it is unreachable.
    fn discard(kind: RouteKind, oa: AreaId, rid: u32) -> OspfRoute {
        OspfRoute {
            kind,
            options: 0,
            metric1: LSINFINITY,
            metric2: LSINFINITY,
            tag: 0,
            rid,
            oa,
            voa: None,
            via: Via::Discard,
            ext: None,
        }
    }
    pub fn is_nssa(&self) -> bool {
        self.ext.is_some_and(|e| e.is_nssa)
    }
    fn leads_through(&self, oa: AreaId) -> bool {
        self.oa == oa || self.voa == Some(oa)
    }
    fn is_boundary_router(&self) -> bool {
        self.options & OPT_RT_E != 0
    }
    fn is_border_router(&self) -> bool {
        self.options & OPT_RT_B != 0
    }
}

/// Entry of the routing table of OSPF (`struct ort`). Besides calculated routes,
/// there are entries of aggregates and exported routes, which keep LSA IDs.
pub struct Ort {
    pub net: NetAddr,
    pub route: Option<OspfRoute>,
    /// What is in the routing table of the core.
    announced: Option<Announced>,
    /// ID of LSAs originated for the network.
    pub lsa_id: Option<u32>,
    pub export: Option<Export>,
    /// An aggregate is announced to other areas, or the default route.
    pub is_aggregate: bool,
    /// The network of a configured stub network, which has no route.
    is_stubnet: bool,
}
impl FibNode for Ort {
    fn addr(&self) -> &NetAddr {
        &self.net
    }
}
impl Ort {
    fn new(net: &NetAddr) -> Ort {
        Ort {
            net: net.clone(),
            route: None,
            announced: None,
            lsa_id: None,
            export: None,
            is_aggregate: false,
            is_stubnet: false,
        }
    }
    fn is_used(&self) -> bool {
        self.route.is_some() || self.export.is_some() || self.is_aggregate || self.is_stubnet
    }
}

/// State of the calculation kept in an instance.
pub struct RtTable {
    pub routes: Fib<Ort>,
    /// LSA IDs of OSPFv3.
    pub ids: Idm,
    /// Slots of entries which use LSA IDs of OSPFv2.
    pub id_owners: HashMap<u32, u32>,
    /// Some LSA was not originated, because there was no free ID for it.
    pub has_suppressed: bool,
    has_released: bool,
    /// Address of this router for next hops of others on interfaces without their
    /// own one, see `update_loopback_addr`.
    pub loopback_addr: IpAddr,
    /// Address of this router used as the forwarding address in an NSSA.
    pub surrogate_fwaddr: IpAddr,
    /// Where next hops of exported routes may be used as forwarding addresses, in the order
    /// of devices.
    pub subnets: Vec<Subnet>,
    /// Some interface or address was added or removed since they were found.
    pub has_new_ifaces: bool,
    /// MinLSInterval, a variable for tests.
    pub min_ls_interval: Btime,
    log_nexthops: RateLimit,
    changes: Changes,
}
impl RtTable {
    pub fn new() -> RtTable {
        RtTable {
            routes: Fib::default(),
            ids: Idm::new(16),
            id_owners: HashMap::new(),
            has_suppressed: false,
            has_released: false,
            loopback_addr: IpAddr::NONE,
            surrogate_fwaddr: IpAddr::NONE,
            subnets: vec![],
            has_new_ifaces: false,
            min_ls_interval: MINLSINTERVAL,
            log_nexthops: RateLimit::log_default(),
            changes: Changes::default(),
        }
    }
    pub fn get_or_insert(&mut self, net: &NetAddr) -> u32 {
        self.routes.get_or_insert(net, || Ort::new(net))
    }
    /// The same for a network which was in the slot `hint` some time ago.
    fn get_or_insert_at(&mut self, hint: u32, net: &NetAddr) -> u32 {
        let is_there = self.routes.slot(hint).is_some_and(|r| r.net == *net);
        if is_there { hint } else { self.get_or_insert(net) }
    }
    fn entry(&mut self, net: &NetAddr) -> &mut Ort {
        let slot = self.get_or_insert(net);
        self.routes.slot_mut(slot).expect("entry was just found")
    }
    pub fn assign_id(&mut self, slot: u32, id: u32) {
        if let Some(r) = self.routes.slot_mut(slot) {
            r.lsa_id = Some(id);
            if r.net.net_type() == NetType::Ip4 {
                self.id_owners.insert(id, slot);
            }
        }
    }
    pub fn release_id(&mut self, slot: u32, ospf2: bool) {
        let Some(id) = self.routes.slot_mut(slot).and_then(|r| r.lsa_id.take()) else { return };
        if ospf2 {
            self.id_owners.remove(&id);
            self.has_released = true;
        } else {
            self.ids.free(id);
        }
    }
}

/// Does this border router translate NSSA-LSAs to external LSAs? (`TRANS_*`)
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Translation {
    #[default]
    Off,
    On,
    /// It was replaced by another router, but goes on for some time.
    Ending,
}

/// State of the calculation kept in an area.
#[derive(Default)]
pub struct AreaRt {
    /// Boundary and border routers by their IDs. In the backbone, there are the best
    /// boundary routers of all areas after the calculation.
    routers: BTreeMap<u32, OspfRoute>,
    pub nets: Aggregates,
    pub ext_nets: Aggregates,
    /// Transit capability: some virtual link uses the area.
    pub is_transit: bool,
    /// The last calculation has not found the way to a neighbor in our router-LSA.
    pub has_lost_hops: bool,
    pub translation: Translation,
    translator_timer: Option<TimerId>,
    /// Interfaces of links in the own router-LSA and of prefixes in its prefix-LSA.
    pub links: Positions,
    pub prefixes: Positions,
}
impl AreaRt {
    /// Aggregates come from the configuration (`add_area_nets`).
    pub fn new(cf: &AreaConfig) -> AreaRt {
        AreaRt {
            nets: Aggregates::new(&cf.networks),
            ext_nets: Aggregates::new(&cf.external),
            ..AreaRt::default()
        }
    }
    pub fn is_translating(&self) -> bool {
        self.translation != Translation::Off
    }
}

/// Which interface a part of an own LSA belongs to. The current instance and a
/// postponed one may differ, so owners are kept together with contents.
#[derive(Default)]
pub struct Positions(Vec<(LsaBody, Vec<Option<IfaceId>>)>);

impl Positions {
    /// Add a new LSA and keep that which is in use.
    pub fn updated(
        &self,
        current: Option<&LsaBody>,
        new: LsaBody,
        owners: Vec<Option<IfaceId>>,
    ) -> Positions {
        let is_used = |b: &LsaBody| *b != new && current == Some(b);
        let old = self.0.iter().filter(|(b, _)| is_used(b)).cloned();
        let mut list: Vec<_> = old.collect();
        list.push((new, owners));
        Positions(list)
    }
    /// Are these owners known for an LSA?
    pub fn has(&self, body: &LsaBody, owners: &[Option<IfaceId>]) -> bool {
        self.0.iter().any(|(b, o)| b == body && o == owners)
    }
    fn owner(&self, body: &LsaBody, pos: usize) -> Option<IfaceId> {
        let (_, owners) = self.0.iter().find(|(b, _)| b == body)?;
        *owners.get(pos)?
    }
}

/// LSAs used by the calculation, sorted by its phases.
#[derive(Default)]
struct SpfInput {
    nodes: Vec<LsaId>,
    prefixes: Vec<LsaId>,
    summaries: Vec<LsaId>,
    externals: Vec<LsaId>,
}

impl OspfProto {
    /// Take over new aggregates of an area after a reconfiguration.
    pub fn area_reconfigure_nets(&mut self, oa: AreaId) {
        let area = &mut self.areas[oa];
        area.rt.nets = Aggregates::new(&area.cf.networks);
        area.rt.ext_nets = Aggregates::new(&area.cf.external);
    }
    /// The area is being removed: free its timer and other objects.
    pub fn area_remove_rt(&mut self, core: &mut Core, oa: AreaId) {
        if let Some(t) = self.areas[oa].rt.translator_timer.take() {
            core.timer_free(t);
        }
    }

    /// Is there a path to a boundary router with this ID? (RFC 5250 5)
    pub fn has_boundary_router(&self, rid: u32) -> bool {
        self.areas.iter().any(|(_, a)| a.rt.routers.get(&rid).is_some_and(OspfRoute::is_boundary_router))
    }

    /// Reset results of the last calculation (`ospf_rt_reset`) and prepare lists of
    /// LSAs for the new one.
    fn rt_reset(&mut self) -> SpfInput {
        for r in self.rt.routes.iter_mut() {
            r.route = None;
            r.is_aggregate = false;
            r.is_stubnet = false;
        }
        for (_, area) in self.areas.iter_mut() {
            area.rt.routers.clear();
            area.rt.is_transit = false;
            area.rt.has_lost_hops = false;
            area.rt.nets.reset();
            area.rt.ext_nets.reset();
        }
        let mut input = SpfInput::default();
        self.lsdb.for_each(|id, en| {
            en.is_reachable = false;
            if let Some(node) = &mut en.node {
                node.reset();
            }
            if en.mode == LsaMode::RtCalc {
                en.mode = LsaMode::RtCalcStale;
            }
            if en.is_max_age() || !en.has_body() {
                return;
            }
            match en.ty {
                LsaType::RT | LsaType::NET => input.nodes.push(id),
                LsaType::PREFIX => input.prefixes.push(id),
                LsaType::SUM_NET | LsaType::SUM_RT => input.summaries.push(id),
                LsaType::EXT | LsaType::NSSA => input.externals.push(id),
                _ => {}
            }
        });
        input
    }

    /// Calculate routes and send them to the table (`ospf_rt_spf`). Requests which
    /// appear during the calculation are left for the next one.
    pub fn rt_spf(&mut self, core: &mut Core) {
        self.finish_sync(core);
        let request = std::mem::take(&mut self.calcrt);
        if self.area_list.is_empty() {
            return;
        }
        ptrace!(self, core, D_EVENTS, "Starting routing table calculation");
        let input = self.rt_reset();
        let areas = self.area_list.clone();
        for oa in &areas {
            self.spf_area(core, *oa, &input.prefixes);
        }
        if let Some(main) = self.main_area() {
            self.calc_summaries(core, main, &input.summaries);
        }
        for oa in &areas {
            if self.areas[*oa].rt.is_transit && self.areas[*oa].id != 0 {
                self.calc_transit_summaries(*oa, &input.summaries);
            }
        }
        if self.gr_recovery {
            self.leave_out_detours(core.now(), &input.summaries);
        }
        if self.is_abr() {
            self.update_border_networks(core);
        } else {
            // One of them may attach us to the backbone.
            self.check_vlinks(core);
        }
        self.calc_externals(core, &input.externals);
        if self.is_abr() {
            self.update_border_translation(core);
        } else {
            self.stop_translation(core);
        }
        self.sync_routes(core, request == CalcRt::Reload);
        self.ls_calculated(core);
        // Next hops are not needed any more.
        for id in input.nodes {
            if let Some(node) = self.lsdb.get_quietly(id).and_then(|e| e.node.as_mut()) {
                node.via = Via::default();
            }
        }
    }
}

#[cfg(test)]
mod random_tests;
#[cfg(test)]
mod tests;
