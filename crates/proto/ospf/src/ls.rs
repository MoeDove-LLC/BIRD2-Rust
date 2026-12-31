//! Link states for traffic engineering and segment routing, in OSPFv2. There are two directions:
//!
//! - [`publish`]: what routers of our areas say, as records in the database of the core
//!   ([`bird_core::linkstate`]). They are made while somebody reads them.
//! - [`own`]: opaque LSAs about this router, as options and wishes of other protocols ask for them.
//!
//! Formats are in [`te`] (RFC 3630) and [`sr`] (RFC 7684, 7770, 8665), and [`show`] tells them in words.
//!
//! A changed LSA marks the record of its router. Marked records are made anew after the calculation of
//! routes, which knows who is reachable, or after a short time when there is none, because opaque LSAs do
//! not change routes.

mod own;
mod publish;
mod show;
mod sr;
mod te;
mod tlv;

use crate::iface::IfaceId;
use crate::lsa::{LsaScope, LsaType};
use crate::lsdb::{LsaEntry, LsaId, LsaKey};
use crate::neighbor::{NeighId, NeighState, OspfNeighbor};
use crate::proto::{AreaId, CalcRt, OspfProto};
use crate::*;
use bird_core::linkstate::{LsArea, LsKey};
use own::OwnLsas;
use std::collections::BTreeSet;

pub use show::describe;
pub use sr::{link_subs, prefix_subs};

/// Changes which need no calculation of routes are collected for this time.
const DELAY: Btime = Btime::millis(50);

/// Kinds of LSAs with parts of the record of a router, besides its router-LSA. Router information for one
/// link is not among them: RFC 8665 3 wants that of an area, and others would not know it.
pub const USED: [LsaType; 6] = [
    LsaType::TE_AREA,
    LsaType::RI_AREA,
    LsaType::EXT_PREFIX_AREA,
    LsaType::EXT_LINK_AREA,
    LsaType::RI_AS,
    LsaType::EXT_PREFIX_AS,
];

pub struct LinkStates {
    pub own: OwnLsas,
    /// There may be neighbors which are [`OspfNeighbor::is_returning`].
    pub has_returning: bool,
    /// Somebody reads our records. The rest is empty otherwise.
    is_read: bool,
    /// Used opaque LSAs: router, type, area and ID.
    opaque: BTreeSet<(u32, LsaType, u32, u32)>,
    /// Records to be made anew, by areas.
    changed: BTreeSet<(u32, LsKey)>,
    /// Areas and IDs of changed network-LSAs. Links to them belong to the records of others.
    changed_networks: BTreeSet<(u32, u32)>,
    timer: TimerId,
}

impl LinkStates {
    pub fn new() -> LinkStates {
        LinkStates {
            own: OwnLsas::default(),
            has_returning: false,
            is_read: false,
            opaque: BTreeSet::new(),
            changed: BTreeSet::new(),
            changed_networks: BTreeSet::new(),
            timer: TimerId::NONE,
        }
    }
}

/// Is it neither empty nor being flushed?
fn is_live(e: &LsaEntry) -> bool {
    e.has_body() && !e.is_max_age()
}

impl OspfProto {
    /// The instance begins to run. OSPFv3 does not publish anything yet.
    pub fn ls_start(&mut self, core: &mut Core) {
        if self.ospf2 {
            let hook = proto_hook(self.id, OspfProto::ls_timer_expired);
            self.ls.timer = core.timer_new(Owner::Proto(self.id), Btime::ZERO, Btime::ZERO, hook);
            core.ls_watch_wishes(self.id, proto_hook(self.id, OspfProto::ls_review));
            self.ls_review(core);
        }
    }
    fn ls_area(&self, oa: AreaId) -> LsArea {
        LsArea { proto: self.id, area: self.areas[oa].id }
    }
    /// To be called when readers, their wishes or the list of areas have changed.
    pub fn ls_review(&mut self, core: &mut Core) {
        if !self.ospf2 {
            return;
        }
        self.ls.own.is_due = true;
        let was_read = self.ls.is_read;
        self.ls.is_read = core.ls_is_wanted(self.id);
        if !self.ls.is_read {
            let old = std::mem::replace(&mut self.ls, LinkStates::new());
            core.timer_stop(old.timer);
            let LinkStates { own, has_returning, timer, .. } = old;
            self.ls = LinkStates { own, has_returning, timer, ..LinkStates::new() };
            return;
        }
        if !was_read {
            for id in
                self.lsdb.iter().filter(|(_, e)| USED.contains(&e.ty)).map(|(id, _)| id).collect::<Vec<_>>()
            {
                self.ls_note_opaque(id);
            }
        }
        for oa in self.area_list.clone() {
            if core.ls_begin_area(self.ls_area(oa)) {
                self.ls_mark_area(oa);
                self.ls_publish_neighbors(core, oa);
            }
        }
        self.ls_plan(core);
    }
    /// An area is going to be removed, after its interfaces.
    pub fn ls_remove_area(&mut self, core: &mut Core, oa: AreaId) {
        core.ls_remove_area(self.ls_area(oa));
    }

    /// The content of an LSA has changed, or it is being flushed.
    pub fn ls_lsa_changed(&mut self, core: &mut Core, id: LsaId, ty: LsaType) {
        if ty == LsaType::TE_LINK {
            self.ls.own.is_due = true;
        }
        if !self.ls.is_read {
            return;
        }
        let LsaKey { domain, id: lsa_id, rt, .. } = self.lsdb[id].key();
        match ty {
            LsaType::RT => self.ls.mark(domain, LsKey::Router(rt)),
            LsaType::NET => {
                self.ls.mark(domain, LsKey::Network { dr: rt, id: lsa_id });
                self.ls.changed_networks.insert((domain, lsa_id));
            }
            _ if !USED.contains(&ty) => return,
            _ => {
                self.ls_note_opaque(id);
                match ty.scope() {
                    LsaScope::Area => self.ls.mark(domain, LsKey::Router(rt)),
                    _ => self.areas.iter().for_each(|(_, a)| self.ls.mark(a.id, LsKey::Router(rt))),
                }
            }
        }
        self.ls_plan(core);
    }
    /// Remember where an opaque LSA is, and complain about its mistakes.
    fn ls_note_opaque(&mut self, id: LsaId) {
        let e = &self.lsdb[id];
        let key = e.key();
        let entry = (key.rt, key.ty, key.domain, key.id);
        if !is_live(e) {
            self.ls.opaque.remove(&entry);
            return;
        }
        self.ls.opaque.insert(entry);
        if let Some(dsc) = publish::complaint(key.ty, e.body()) {
            self.ls_log_mistake(key, dsc);
        }
    }
    fn ls_log_mistake(&mut self, key: LsaKey, dsc: &str) {
        let (ty, id, rt) = (key.ty.0, RouterId(key.id), RouterId(key.rt));
        let text = format_args!("Mistake in LSA (Type: {ty:04x}, Id: {id}, Rt: {rt}) - {dsc}");
        log_rl!(&mut self.log_lsa, Remote, "{}: {text}", self.name);
    }
    /// Everything in an area has to be published again.
    pub fn ls_mark_area(&mut self, oa: AreaId) {
        if !self.ls.is_read {
            return;
        }
        let area = self.areas[oa].id;
        for (_, e) in self.lsdb.iter().filter(|(_, e)| e.domain == area && is_live(e)) {
            match e.ty {
                LsaType::RT => self.ls.mark(area, LsKey::Router(e.lsa.rt)),
                LsaType::NET => self.ls.mark(area, LsKey::Network { dr: e.lsa.rt, id: e.lsa.id }),
                _ => {}
            }
        }
        // Routers elsewhere
        let is_far = |k: &&(u32, LsaType, u32, u32)| k.1.scope() == LsaScope::As;
        let far: Vec<u32> = self.ls.opaque.iter().filter(is_far).map(|k| k.0).collect();
        far.into_iter().for_each(|rt| self.ls.mark(area, LsKey::Router(rt)));
    }

    /// Publish marked records soon.
    fn ls_plan(&mut self, core: &mut Core) {
        let is_marked = !self.ls.changed.is_empty() || !self.ls.changed_networks.is_empty();
        if is_marked && !core.timer_active(self.ls.timer) {
            core.timer_start(self.ls.timer, DELAY);
        }
    }
    fn ls_timer_expired(&mut self, core: &mut Core) {
        // Otherwise the next calculation of routes does it.
        if self.calcrt == CalcRt::No {
            self.ls_publish(core);
        }
    }
    /// Routes have been calculated, so it is known which routers are reachable.
    pub fn ls_calculated(&mut self, core: &mut Core) {
        if self.ls.is_read {
            self.ls_mark_reachability(core);
            self.ls_publish(core);
        }
    }

    /// The router can be the next hop of routes (RFC 8665 7.4.2: from the state 2-Way, also without an
    /// adjacency), or it will be soon after its restart.
    fn is_next_hop(n: &OspfNeighbor) -> bool {
        n.state >= NeighState::TwoWay || n.gr_active || n.is_returning
    }
    /// A neighbor which has just started again often is adjacent once more before anybody has noticed anything, and
    /// routes stay as they are. So readers do not hear of it before the routes are calculated without it.
    pub fn ls_forget_returning(&mut self, core: &mut Core) {
        if self.calcrt != CalcRt::No || !std::mem::take(&mut self.ls.has_returning) {
            return;
        }
        for n in self.neighbors.ids() {
            if std::mem::take(&mut self.neighbors[n].is_returning) {
                self.ls_neighbor_changed(core, n, self.neighbors[n].ip);
            }
        }
    }
    /// To be called when the state of a neighbor or its address changes, with the old address.
    pub fn ls_neighbor_changed(&mut self, core: &mut Core, n: NeighId, old: IpAddr) {
        let Some(x) = self.neighbors.get(n).filter(|_| self.ospf2) else { return };
        // Segments of links depend on the state, too.
        self.ls.own.is_due = true;
        let i = &self.ifaces[x.ifa];
        let Some(dev) = &i.iface else { return };
        let a = self.ls_area(i.oa);
        for addr in [old, x.ip] {
            core.ls_put_neighbor(a, dev, addr, self.router_at(x.ifa, addr));
        }
        core.ls_done(a);
    }
    /// The next hop with this address on an interface. After a change of its router ID, a neighbor on a
    /// point-to-point link is there twice for some time: the new one is behind the old one.
    fn router_at(&self, ifa: IfaceId, addr: IpAddr) -> Option<u32> {
        let at = self.neighbors_of(ifa).filter(|n| n.ip == addr && Self::is_next_hop(n));
        at.max_by_key(|n| n.state).map(|n| n.rid)
    }
    fn ls_publish_neighbors(&mut self, core: &mut Core, oa: AreaId) {
        let a = self.ls_area(oa);
        for (ifa, i) in self.ifaces.iter().filter(|(_, i)| i.oa == oa) {
            let Some(dev) = &i.iface else { continue };
            for n in self.neighbors_of(ifa) {
                core.ls_put_neighbor(a, dev, n.ip, self.router_at(ifa, n.ip));
            }
        }
    }
}

impl LinkStates {
    fn mark(&mut self, area: u32, key: LsKey) {
        self.changed.insert((area, key));
    }
    /// IDs of opaque LSAs of a router from the lowest one.
    fn opaque_of(&self, rt: u32, ty: LsaType, domain: u32) -> impl Iterator<Item = LsaKey> + '_ {
        let range = (rt, ty, domain, 0)..=(rt, ty, domain, u32::MAX);
        self.opaque.range(range).map(move |(.., id)| LsaKey { domain, ty, id: *id, rt })
    }
}

#[cfg(test)]
mod tests;
