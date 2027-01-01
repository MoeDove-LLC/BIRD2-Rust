//! External routes (RFC 2328 16.4) and those of not-so-stubby areas (RFC 3101)
//! with their translation to other areas.

use super::aggregates::{longest_match, prefix_lengths, Aggregate};
use super::compare::is_better_lsa;
use super::hops::with_gateway;
use super::{ExtInfo, Ort, OspfRoute, RouteKind, Translation, Via};
use crate::body::*;
use crate::lsa::*;
use crate::lsdb::{LsaEntry, LsaId, LsaMode};
use crate::proto::{AreaId, OspfProto};
use crate::*;
use hashbrown::{HashMap, HashSet};
use std::cmp::Ordering;

/// Paths to forwarding addresses of external LSAs, which are often the same.
#[derive(Default)]
struct ForwardingPaths {
    /// Area with the best boundary routers, `None` when there are no external LSAs in it.
    main: Option<AreaId>,
    known: HashMap<IpAddr, Option<OspfRoute>>,
    /// Lengths of networks with internal routes, which do not change meanwhile. They are
    /// found when they are needed.
    lengths: Option<Vec<u8>>,
}

/// What other translators of NSSAs have originated already.
struct Translations {
    routers: Vec<(AreaId, u32)>,
    /// Router, network, forwarding address and metric with its type
    lsas: HashSet<(u32, NetAddr, IpAddr, u32, bool)>,
}

impl OspfProto {
    /// `ospf_ext_spf`
    pub(super) fn calc_externals(&mut self, core: &Core, externals: &[LsaId]) {
        ptrace!(self, core, D_EVENTS, "Starting routing table calculation for ext routes");
        // Its boundary routers are not known, and they may be better.
        if self.area_list.iter().any(|oa| self.is_awaited(*oa)) {
            return;
        }
        // There are no external LSAs in stub areas and NSSAs, but some may be left when a border
        // router has lost the backbone.
        let main = self.main_area().filter(|oa| self.areas[*oa].is_ext());
        let mut paths = ForwardingPaths { main, ..ForwardingPaths::default() };
        let mut defaults = vec![];
        for id in externals {
            let Some((net, route)) = self.external_route(*id, &mut paths) else { continue };
            if net.pxlen() == 0 && route.is_nssa() && self.is_abr() {
                defaults.push((*id, net, route));
                continue;
            }
            self.use_external(*id, &net, route);
        }
        let usable: Vec<_> =
            defaults.iter().filter(|x| self.is_usable_default(&x.2, &defaults)).cloned().collect();
        for (id, net, route) in usable {
            self.use_external(id, &net, route);
        }
    }
    fn use_external(&mut self, id: LsaId, net: &NetAddr, route: OspfRoute) {
        let Some(e) = self.lsdb.get_quietly(id) else { return };
        e.is_reachable = true;
        e.route_slot = self.rt.get_or_insert_at(e.route_slot, net);
        let slot = e.route_slot;
        self.install_external(slot, route);
    }
    /// May this border router use a default route from an NSSA? RFC 3101 2.5 (3): only when it has
    /// the P-bit. That is not enough: when routers in the area prefer the default route of a
    /// border router, they would return our packets.
    fn is_usable_default(&self, r: &OspfRoute, all: &[(LsaId, NetAddr, OspfRoute)]) -> bool {
        let is_propagated = |r: &OspfRoute| r.ext.is_some_and(|e| e.is_propagated);
        let is_worse = |other: &OspfRoute| self.compare_external(r, other).is_lt();
        let cost = self.areas[r.oa].cf.default_cost;
        let (kind, metric1, metric2) = match cost & LSA_EXT3_EBIT != 0 {
            true => (RouteKind::Ext2, 0, cost & LSA_METRIC_MASK),
            false => (RouteKind::Ext1, cost, 0),
        };
        let ext = r.ext.map(|e| ExtInfo { is_propagated: false, is_preferred: true, ..e });
        let own = OspfRoute { kind, metric1, metric2, rid: self.router_id, ext, ..r.clone() };
        let mut others = all.iter().map(|x| &x.2).filter(|x| x.oa == r.oa && !is_propagated(x));
        is_propagated(r) && !(self.areas[r.oa].cf.default_nssa && is_worse(&own)) && !others.any(is_worse)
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
        // 16.4 (3): the best boundary routers of all areas are in the backbone. NSSA-LSAs belong
        // to one area.
        let is_nssa = en.ty == LsaType::NSSA;
        let oa = if is_nssa { self.find_area(en.domain) } else { paths.main }?;
        let area = &self.areas[oa];
        let asbr = area.rt.routers.get(&en.lsa.rt).filter(|r| r.is_boundary_router())?;
        // A border router uses a default route only when summary LSAs are imported (RFC 3101 2.5
        // (3)), see also `is_usable_default`.
        let is_default = is_nssa && lsa.net.pxlen() == 0;
        if is_default && self.is_abr() && !area.cf.summary {
            return None;
        }
        let path = if lsa.has_fwaddr() {
            let path = self.forwarding_path(lsa.fwaddr, paths)?;
            let is_usable = match is_nssa {
                true => path.kind == RouteKind::Intra && path.oa == oa,
                // Routers of a stub area or an NSSA do not know the external LSA, so they would
                // return packets.
                false => self.areas.get(path.oa).is_some_and(|a| a.is_ext()),
            };
            if !is_usable {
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
            has_fwaddr: lsa.has_fwaddr(),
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
        let ForwardingPaths { known, lengths, .. } = paths;
        let find = || {
            let is_internal = |r: &Ort| r.route.as_ref().is_some_and(|n| n.kind.is_internal());
            let nets = self.rt.routes.nodes().filter(|r| is_internal(r)).map(|r| &r.net);
            let lengths = lengths.get_or_insert_with(|| prefix_lengths(nets));
            let found = longest_match(&self.rt.routes, lengths, &NetAddr::host(addr), is_internal)?;
            let route = found.route.as_ref()?;
            // Configured stub networks do not have any next hops.
            if route.via.hops().is_empty() && !matches!(route.via, Via::Missing) {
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
        // The Nt-bit or a higher router ID wins.
        let has_priority = |rid: u32| {
            let Some(en) = self.lsdb.find_rt(area.id, rid) else { return false };
            let has_nt_bit = rt_options(self.lsdb[en].body()) & OPT_RT_NT != 0;
            self.lsdb[en].is_reachable && (has_nt_bit || self.router_id < rid)
        };
        !self.other_translators(oa).any(has_priority)
    }
    /// Other border routers of an NSSA which are reachable there and as boundary routers over other
    /// areas, too. The best ones of these are in the backbone, see `choose_boundary_routers`.
    fn other_translators(&self, oa: AreaId) -> impl Iterator<Item = u32> + '_ {
        let outside = self.backbone().map(|bb| &self.areas[bb].rt.routers);
        let is_outside = move |id: &u32| outside?.get(id).filter(|r| r.is_boundary_router()).map(|_| *id);
        let borders = self.areas[oa].rt.routers.iter().filter(|(_, r)| r.is_border_router());
        borders.filter_map(move |(id, _)| is_outside(id))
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
            // 3.2 (1) of RFC 3101
            let is_translatable = |n: &&OspfRoute| n.ext.is_some_and(|e| e.is_propagated && e.has_fwaddr);
            let Some(route) = r.route.as_ref().filter(is_translatable) else { continue };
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
        let others = self.translations_of_others();
        // Exported routes have their external LSAs already.
        let candidates = self.rt.routes.nodes().filter(|r| r.export.is_none());
        let list: Vec<ExtLsa> = candidates.filter_map(|r| self.translated_lsa(r, &others)).collect();
        for ext in &list {
            self.originate_ext_lsa(core, None, LsaMode::RtCalc, ext);
            if !ext.has_fwaddr() && ext.net.pxlen() > 0 && self.config().discard_routes {
                self.discard_rest(&ext.net);
            }
        }
    }
    /// Add a discard route for an announced range of external routes, which replaces that of others
    /// to the same range as 16.2 (3) of RFC 2328 says for areas. RFC 3101 does not ask for it, but
    /// packets to unused addresses would return by a default route or from another translator.
    fn discard_rest(&mut self, range: &NetAddr) {
        let Some(oa) = self.first_area() else { return };
        let discard = OspfRoute::discard(RouteKind::Ext2, oa, self.router_id);
        let route = &mut self.rt.entry(range).route;
        if route.as_ref().is_none_or(|n| !n.kind.is_internal() && !n.is_nssa()) {
            *route = Some(discard);
        }
    }
    /// External LSAs of other translators of our NSSAs which have a higher router ID.
    fn translations_of_others(&self) -> Translations {
        let areas = self.area_list.iter().filter(|oa| self.areas[**oa].rt.is_translating());
        let others = areas.flat_map(|oa| self.other_translators(*oa).map(move |rid| (*oa, rid)));
        let routers: Vec<_> = others.filter(|(_, rid)| *rid > self.router_id).collect();
        let mut lsas = HashSet::new();
        if !routers.is_empty() {
            let is_theirs = |e: &LsaEntry| e.ty == LsaType::EXT && routers.iter().any(|x| x.1 == e.lsa.rt);
            for (_, e) in self.lsdb.iter().filter(|(_, e)| is_theirs(e) && e.has_body() && !e.is_max_age()) {
                let lsa = ExtLsa::parse(&e.lsa, e.body(), self.ospf2, self.af);
                lsas.insert((e.lsa.rt, lsa.net, lsa.fwaddr, lsa.metric, lsa.ebit));
            }
        }
        Translations { routers, lsas }
    }
    /// LSA for an entry of the routing table, either an aggregate or a translated one.
    fn translated_lsa(&self, r: &Ort, others: &Translations) -> Option<ExtLsa> {
        if r.is_aggregate {
            let areas = self.areas.iter().filter(|(_, a)| a.rt.is_translating());
            let ranges = areas.filter_map(|(_, a)| Some((a.rt.ext_nets.find(&r.net)?, &a.cf)));
            let found: Vec<_> = ranges.filter_map(|(a, cf)| Some((a, cf, a.visible_metric()?))).collect();
            // 3.2 (3): an only network which is the same as the range is translated as if there
            // was no range.
            let is_used = found.iter().any(|(a, cf, _)| a.has_parts || cf.aggregate_equal);
            let worst = found.iter().map(|(a, _, metric)| (*metric, a.tag)).max();
            if let Some((metric, tag)) = worst.filter(|_| is_used) {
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
        let is_same = |a: &&Aggregate| a.net == r.net && !a.is_hidden && !a.has_parts;
        if area.rt.ext_nets.route(&r.net).is_some_and(|a| !is_same(&a)) {
            return None;
        }
        let en = self.lsdb.get(ext.en)?;
        let lsa = ExtLsa::parse(&en.lsa, en.body(), self.ospf2, self.af);
        // 3.2 (2): one of equal LSAs is enough.
        let is_there = |rid| others.lsas.contains(&(rid, lsa.net.clone(), lsa.fwaddr, lsa.metric, lsa.ebit));
        let is_duplicate = others.routers.iter().any(|(oa, rid)| *oa == route.oa && is_there(*rid));
        let is_wanted = lsa.propagate && lsa.has_fwaddr() && !is_duplicate;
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
