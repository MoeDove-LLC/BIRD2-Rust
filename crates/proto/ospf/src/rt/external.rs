//! External routes (RFC 2328 16.4) and those of not-so-stubby areas (RFC 3101)
//! with their translation to other areas.

use super::aggregates::{longest_match, prefix_lengths};
use super::compare::is_better_lsa;
use super::hops::with_gateway;
use super::{ExtInfo, Ort, OspfRoute, RouteKind, Translation};
use crate::body::*;
use crate::lsa::*;
use crate::lsdb::{LsaId, LsaMode};
use crate::proto::{AreaId, OspfProto};
use crate::*;
use hashbrown::HashMap;
use std::cmp::Ordering;

/// Paths to forwarding addresses of external LSAs, which are often the same.
#[derive(Default)]
struct ForwardingPaths {
    known: HashMap<IpAddr, Option<OspfRoute>>,
    /// Lengths of networks with internal routes, which do not change meanwhile. They are
    /// found when they are needed.
    lengths: Option<Vec<u8>>,
}

impl OspfProto {
    /// `ospf_ext_spf`
    pub(super) fn calc_externals(&mut self, core: &Core, externals: &[LsaId]) {
        ptrace!(self, core, D_EVENTS, "Starting routing table calculation for ext routes");
        let mut paths = ForwardingPaths::default();
        for id in externals {
            if let Some((net, route)) = self.external_route(*id, &mut paths) {
                let Some(e) = self.lsdb.get_quietly(*id) else { continue };
                e.is_reachable = true;
                e.route_slot = self.rt.get_or_insert_at(e.route_slot, &net);
                let slot = e.route_slot;
                self.install_external(slot, route);
            }
        }
    }
    /// Route according to an external or NSSA-LSA, `None` when it is not usable.
    fn external_route(&self, id: LsaId, paths: &mut ForwardingPaths) -> Option<(NetAddr, OspfRoute)> {
        let en = self.lsdb.get(id).filter(|e| !e.is_max_age() && e.lsa.rt != self.router_id)?;
        let lsa = ExtLsa::parse(&en.lsa, en.body(), self.ospf2, self.af);
        if !is_valid_prefix(&lsa.net) {
            self.log_invalid_prefix(id);
            return None;
        }
        // RFC 4576 4: LSAs with the DN-bit are not used on PE routers.
        let is_ignored = lsa.pxopts & OPT_PX_NU != 0 || self.vpn_pe && lsa.downwards;
        if lsa.metric == LSINFINITY || is_ignored {
            return None;
        }
        // 16.4 (3): the best boundary routers of all areas are in the backbone. NSSA-LSAs
        // belong to one area, and there are no external LSAs in stub areas and NSSAs, but some may
        // be left when a border router has lost the backbone.
        let is_nssa = en.ty == LsaType::NSSA;
        let main = || self.main_area().filter(|oa| self.areas[*oa].is_ext());
        let oa = if is_nssa { self.find_area(en.domain) } else { main() }?;
        let area = &self.areas[oa];
        let asbr = area.rt.routers.get(&en.lsa.rt).filter(|r| r.is_boundary_router())?;
        // A border router uses a default route only when it is propagated and summary
        // LSAs are imported (RFC 3101 2.5 (3)).
        let is_default = is_nssa && lsa.net.pxlen() == 0;
        if is_default && self.is_abr() && !(lsa.propagate && area.cf.summary) {
            return None;
        }
        let path = if lsa.has_fwaddr() {
            let path = self.forwarding_path(lsa.fwaddr, paths)?;
            let is_local = path.kind == RouteKind::Intra && path.oa == oa;
            if is_nssa && !is_local {
                return None;
            }
            path
        } else {
            asbr.clone()
        };
        let ext = ExtInfo {
            is_preferred: self.is_preferred_path(&path),
            is_nssa,
            is_propagated: is_nssa && lsa.propagate,
            en: id,
        };
        let (kind, metric1, metric2) = match lsa.ebit {
            true => (RouteKind::Ext2, path.metric1, lsa.metric),
            false => (RouteKind::Ext1, path.metric1.saturating_add(lsa.metric), 0),
        };
        let route = OspfRoute {
            kind,
            options: 0,
            metric1,
            metric2,
            tag: lsa.tag,
            rid: en.lsa.rt,
            oa,
            voa: None,
            via: path.via,
            ext: Some(ext),
        };
        Some((lsa.net, route))
    }
    /// Internal route to a forwarding address with next hops leading to it.
    fn forwarding_path(&self, addr: IpAddr, paths: &mut ForwardingPaths) -> Option<OspfRoute> {
        let ForwardingPaths { known, lengths } = paths;
        let find = || {
            let is_internal = |r: &Ort| r.route.as_ref().is_some_and(|n| n.kind.is_internal());
            let nets = self.rt.routes.nodes().filter(|r| is_internal(r)).map(|r| &r.net);
            let lengths = lengths.get_or_insert_with(|| prefix_lengths(nets));
            let found = longest_match(&self.rt.routes, lengths, &NetAddr::host(addr), is_internal)?;
            let route = found.route.as_ref()?;
            // Configured stub networks do not have any next hops.
            if route.via.hops().is_empty() {
                return None;
            }
            let via = route.via.resolve_devices(self.hop_limit(), |hop| vec![with_gateway(hop, addr)])?;
            Some(OspfRoute { via, ..route.clone() })
        };
        known.entry(addr).or_insert_with(find).clone()
    }
    /// `ri_install_ext`
    fn install_external(&mut self, slot: u32, new: OspfRoute) {
        let Some(r) = self.rt.routes.slot(slot) else { return };
        let order = r.route.as_ref().map_or(Ordering::Greater, |old| self.compare_external(&new, old));
        let limit = self.ecmp as usize;
        let Some(r) = self.rt.routes.slot_mut(slot) else { return };
        match (order, &mut r.route) {
            (Ordering::Less, _) => {}
            (Ordering::Equal, Some(old)) => merge_external(old, new, limit),
            _ => r.route = Some(new),
        }
    }

    /// The second part of the work for areas (`ospf_rt_abr2`): translation from NSSAs
    /// and summary LSAs for networks.
    pub(super) fn update_border_translation(&mut self, core: &mut Core) {
        for oa in self.area_list.clone() {
            if self.areas[oa].is_nssa() {
                let is_translator = self.is_elected_translator(oa);
                self.set_translation(core, oa, is_translator);
            }
        }
        self.activate_external_nets();
        self.announce_networks(core);
        self.translate_routes(core);
    }
    /// Election of the router which translates NSSA-LSAs (RFC 3101 3.1).
    fn is_elected_translator(&self, oa: AreaId) -> bool {
        let area = &self.areas[oa];
        if area.cf.translator {
            return true;
        }
        let Some(bb) = self.backbone() else { return true };
        // The Nt-bit or a higher router ID wins.
        let has_priority = |rid: u32| {
            let Some(en) = self.lsdb.find_rt(area.id, rid) else { return false };
            let has_nt_bit = rt_options(self.lsdb[en].body()) & OPT_RT_NT != 0;
            self.lsdb[en].is_reachable && (has_nt_bit || self.router_id < rid)
        };
        let is_in_backbone =
            |id: &u32| self.areas[bb].rt.routers.get(id).is_some_and(|r| r.is_border_router());
        let others = area.rt.routers.iter().filter(|(id, r)| r.is_border_router() && is_in_backbone(id));
        !others.into_iter().any(|(id, _)| has_priority(*id))
    }
    fn set_translation(&mut self, core: &mut Core, oa: AreaId, is_translator: bool) {
        let interval = Btime::secs(self.areas[oa].cf.transint as i64);
        let state = &mut self.areas[oa].rt;
        if is_translator {
            state.translation = Translation::On;
            state.translator_timer.iter().for_each(|t| core.timer_stop(*t));
        } else if state.translation == Translation::On {
            state.translation = Translation::Ending;
            let timer = *state.translator_timer.get_or_insert_with(|| {
                let hook = proto_hook(self.id, move |p: &mut OspfProto, core| p.end_translation(core, oa));
                core.timer_new(Owner::Proto(self.id), Btime(0), Btime(0), hook)
            });
            core.timer_start(timer, interval);
        }
    }
    /// We are not a border router any more (RFC 3101 3.1).
    pub(super) fn stop_translation(&mut self, core: &mut Core) {
        for (_, area) in self.areas.iter_mut() {
            area.rt.translation = Translation::Off;
            area.rt.translator_timer.iter().for_each(|t| core.timer_stop(*t));
        }
    }
    /// `translator_timer_hook`
    fn end_translation(&mut self, core: &mut Core, oa: AreaId) {
        let Some(area) = self.areas.get_mut(oa) else { return };
        if area.rt.translation == Translation::Ending {
            area.rt.translation = Translation::Off;
            self.schedule_rtcalc(core);
        }
    }

    /// Compute metrics of external aggregates and create their entries.
    fn activate_external_nets(&mut self) {
        for r in self.rt.routes.nodes() {
            let is_propagated = |n: &&OspfRoute| n.ext.is_some_and(|e| e.is_propagated);
            let Some(route) = r.route.as_ref().filter(is_propagated) else { continue };
            let metric = match route.kind {
                RouteKind::Ext1 => route.metric1,
                // It has to be worse than that of any network inside.
                _ => (route.metric2 + 1).min(LSINFINITY - 1) | LSA_EXT3_EBIT,
            };
            self.areas[route.oa].rt.ext_nets.include(&r.net, metric);
        }
        for net in self.active_aggregates(|a| &a.rt.ext_nets) {
            self.rt.entry(&net).is_aggregate = true;
        }
    }
    /// Translate NSSA-LSAs to external LSAs (RFC 3101 3.2, `check_nssa_lsa`).
    fn translate_routes(&mut self, core: &mut Core) {
        // Exported routes have their external LSAs already.
        let candidates = self.rt.routes.nodes().filter(|r| r.export.is_none());
        let list: Vec<ExtLsa> = candidates.filter_map(|r| self.translated_lsa(r)).collect();
        for ext in &list {
            self.originate_ext_lsa(core, None, LsaMode::RtCalc, ext);
        }
    }
    fn translated_lsa(&self, r: &Ort) -> Option<ExtLsa> {
        if r.is_aggregate {
            let areas = self.areas.iter().filter(|(_, a)| a.rt.is_translating());
            let found = areas.filter_map(|(_, a)| a.rt.ext_nets.find(&r.net));
            let worst = found.filter_map(|a| Some((a.visible_metric()?, a.tag))).max();
            if let Some((metric, tag)) = worst {
                return Some(ExtLsa {
                    net: r.net.clone(),
                    fwaddr: IpAddr::NONE,
                    metric: metric & LSA_METRIC_MASK,
                    ebit: metric & LSA_EXT3_EBIT != 0,
                    tag,
                    propagate: false,
                    downwards: false,
                    pxopts: 0,
                });
            }
        }
        // `decide_nssa_lsa`
        let route = r.route.as_ref()?;
        let ext = route.ext.filter(|e| e.is_nssa)?;
        let area = self.areas.get(route.oa).filter(|a| a.rt.is_translating())?;
        if area.rt.ext_nets.route(&r.net).is_some() {
            return None;
        }
        let en = self.lsdb.get(ext.en)?;
        let lsa = ExtLsa::parse(&en.lsa, en.body(), self.ospf2, self.af);
        let is_wanted = lsa.propagate && lsa.has_fwaddr();
        is_wanted.then_some(ExtLsa { propagate: false, downwards: false, pxopts: 0, ..lsa })
    }
}

/// `ort_merge_ext`
fn merge_external(old: &mut OspfRoute, new: OspfRoute, limit: usize) {
    old.via.merge(&new.via, limit);
    if old.tag != new.tag {
        old.tag = 0;
    }
    // Although there are more LSAs, just one is remembered for translation.
    if is_better_lsa(&new, old) {
        old.rid = new.rid;
        old.oa = new.oa;
        old.ext = new.ext;
    }
}
