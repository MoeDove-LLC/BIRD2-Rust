//! Life cycle of LSAs in the database: installation, origination, refresh,
//! aging and flushing (`topology.c`). Contents of own LSAs are prepared in
//! [`own`] and [`external`].

mod external;
mod own;

use crate::iface::IfaceId;
use crate::lsa::*;
use crate::lsdb::{LsaId, LsaKey, LsaMode, NextLsa};
use crate::proto::OspfProto;
use crate::*;

pub use external::{Export, Subnet};
pub use own::address_rank;

/// Specification of an LSA to be originated (`struct ospf_new_lsa` and the
/// buffer `lsab`).
#[derive(Clone, Copy, Debug)]
pub struct NewLsa<'a> {
    pub ty: LsaType,
    pub mode: LsaMode,
    pub domain: u32,
    pub id: u32,
    /// Options in the header of OSPFv2.
    pub opts: u8,
    pub body: &'a [u8],
}

impl lsdb::LsaEntry {
    fn same_content(&self, ospf2: bool, opts: u8, body: &[u8]) -> bool {
        !self.is_max_age() && *self.body == *body && (!ospf2 || self.lsa.options() == opts)
    }
}

impl OspfProto {
    /// Domain of an LSA type on an interface.
    pub fn lsa_domain(&self, ty: LsaType, ifa: IfaceId) -> u32 {
        match ty.scope() {
            LsaScope::Link => self.ifaces[ifa].iface_id,
            LsaScope::Area => self.areas[self.ifaces[ifa].oa].id,
            LsaScope::As | LsaScope::Reserved => 0,
        }
    }

    /// Install a received LSA (`ospf_install_lsa`). Return whether the instance
    /// to be flooded is a change rather than a refresh.
    ///
    /// Changes which require a new calculation of routes are described in 13.2 of
    /// RFC 2328. Opaque LSAs are not among them.
    pub fn install_lsa(&mut self, core: &mut Core, id: LsaId, lsa: &LsaHeader, body: LsaBody) -> bool {
        let en = &mut self.lsdb[id];
        let was_max_age = en.is_max_age();
        let is_changed = was_max_age != (lsa.age == LSA_MAXAGE)
            || !was_max_age && (en.lsa.type_raw != lsa.type_raw || en.body != body);

        en.body = body;
        en.lsa = *lsa;
        en.init_age = lsa.age;
        en.inst_time = core.now();
        en.gr_dirty = self.gr_recovery && lsa.rt == self.router_id;
        // The mode is not changed. It is `Basic`, unless the entry is local and
        // there is a postponed LSA which has set it.

        ptrace!(
            self,
            core,
            D_EVENTS,
            "Installing LSA: Type: {:04x}, Id: {}, Rt: {}, Seq: {:08x}, Age: {}",
            self.lsdb[id].ty.0,
            RouterId(lsa.id),
            RouterId(lsa.rt),
            lsa.sn,
            lsa.age
        );
        if is_changed {
            self.neigh_lsadb_changed(core, id);
            self.topology_changed(core, id);
        }
        is_changed
    }
    // Even LSAs produced by export or route calculation can end helper mode.
    // Only Basic LSAs need to schedule a new calculation below.
    fn flood_change(&mut self, core: &mut Core, id: LsaId) {
        self.neigh_lsadb_changed(core, id);
        self.flood_lsa(core, id, None, true);
    }
    fn topology_changed(&mut self, core: &mut Core, id: LsaId) {
        let ty = self.lsdb[id].ty;
        if ty.affects_routes() {
            self.schedule_rtcalc(core);
        }
        self.ls_lsa_changed(core, id, ty);
    }

    /// Handle a received unexpected self-originated LSA (`ospf_advance_lsa`, 13.4
    /// of RFC 2328): replace it by a newer instance of the local one, or flush it
    /// when there is none.
    pub fn advance_lsa(
        &mut self,
        core: &mut Core,
        en: Option<LsaId>,
        lsa: &LsaHeader,
        key: LsaKey,
        body: LsaBody,
    ) {
        let is_local = |id: &LsaId| !self.lsdb[*id].is_max_age() && self.lsdb[*id].lsa.rt == self.router_id;
        match en.filter(is_local) {
            Some(id) if lsa.sn != LSA_MAXSEQNO => {
                // MinLSInterval is not enforced, because a fast reaction is needed and
                // we are already limited by MinLSArrival.
                self.lsdb[id].lsa.sn = lsa.sn;
                self.renew_lsa(core, id);
                self.trace_lsa(core, id, "Advancing LSA:");
                self.flood_lsa(core, id, None, false);
            }
            Some(id) => {
                self.wrap_received(core, id, lsa, body);
                self.flood_change(core, id);
            }
            None => {
                // It has to be installed to secure retransmissions.
                let lsa = LsaHeader { age: LSA_MAXAGE, ..*lsa };
                let id = self.lsdb.get_or_insert(key);
                let changed = self.install_lsa(core, id, &lsa, body);
                self.flood_lsa(core, id, None, changed);
            }
        }
    }
    /// The received LSA has the highest sequence number, so we cannot override it.
    /// Flush it and originate our LSA again after that.
    fn wrap_received(&mut self, core: &Core, id: LsaId, lsa: &LsaHeader, body: LsaBody) {
        let ospf2 = self.ospf2;
        let en = &mut self.lsdb[id];
        let opts = if ospf2 { en.lsa.options() } else { 0 };
        let old = std::mem::replace(&mut en.body, body);
        if en.next.is_none() && !old.is_empty() {
            en.next = Some(Box::new(NextLsa { body: old, opts }));
        }
        en.lsa = LsaHeader { age: LSA_MAXAGE, ..*lsa };
        en.init_age = lsa.age;
        en.inst_time = core.now();
        self.trace_lsa(core, id, "Resetting LSA: ");
        self.trace_postponed(core, id);
    }
    fn trace_lsa(&self, core: &Core, id: LsaId, what: &str) {
        let e = &self.lsdb[id];
        let (rid, rt) = (RouterId(e.lsa.id), RouterId(e.lsa.rt));
        ptrace!(
            self,
            core,
            D_EVENTS,
            "{what} Type: {:04x}, Id: {rid}, Rt: {rt}, Seq: {:08x}",
            e.ty.0,
            e.lsa.sn
        );
    }
    fn trace_postponed(&self, core: &Core, id: LsaId) {
        let e = &self.lsdb[id];
        let (rid, rt) = (RouterId(e.lsa.id), RouterId(e.lsa.rt));
        ptrace!(self, core, D_EVENTS, "Postponing LSA: Type: {:04x}, Id: {rid}, Rt: {rt}", e.ty.0);
    }

    /// Next instance of an own LSA with the current body.
    fn renew_lsa(&mut self, core: &Core, id: LsaId) {
        let en = &mut self.lsdb[id];
        en.lsa.sn = en.lsa.sn.saturating_add(1);
        en.lsa.age = 0;
        en.init_age = 0;
        en.inst_time = core.now();
        en.lsa.generate_checksum(&en.body);
    }

    /// The last origination is more recent than MinLSInterval. That is not true for
    /// LSAs received from neighbors after a graceful restart. They have to be
    /// replaced immediately, otherwise the end of recovery would flush them.
    fn is_too_recent(&self, core: &Core, id: LsaId) -> bool {
        let en = &self.lsdb[id];
        en.init_age == 0 && en.inst_time.0 != 0 && core.now() - en.inst_time < self.rt.min_ls_interval
    }

    /// Originate a new instance now, or return `false` when it is not possible yet
    /// (`ospf_do_originate_lsa`).
    fn try_originate(&mut self, core: &mut Core, id: LsaId, new: &NextLsa) -> bool {
        if self.is_too_recent(core, id) || !self.wrap_sequence(core, id) {
            return false;
        }
        let ospf2 = self.ospf2;
        let en = &mut self.lsdb[id];
        // Reasserting a pre-restart LSA with unchanged content advances
        // its sequence number without invalidating a neighbor's restart.
        let refresh = en.gr_dirty && en.same_content(ospf2, new.opts, &new.body);
        if ospf2 {
            en.lsa.type_raw = en.ty.to_v2() as u16;
            en.lsa.set_options(new.opts);
        }
        en.body = new.body.clone();
        en.lsa.length = (LsaHeader::LEN + new.body.len()) as u16;
        en.gr_dirty = false;
        let is_basic = en.mode == LsaMode::Basic;
        self.renew_lsa(core, id);

        self.trace_lsa(core, id, "Originating LSA:");
        if refresh {
            self.flood_lsa(core, id, None, false);
            return true;
        }
        self.flood_change(core, id);
        if is_basic {
            self.topology_changed(core, id);
        }
        true
    }
    /// Handle a wrapping sequence number: the last instance has to be flushed before
    /// a new one may begin with the initial number. Returns whether that is done.
    fn wrap_sequence(&mut self, core: &mut Core, id: LsaId) -> bool {
        if self.lsdb[id].lsa.sn != LSA_MAXSEQNO {
            return true;
        }
        if !self.lsdb[id].is_max_age() {
            self.trace_lsa(core, id, "Resetting LSA: ");
            self.lsdb[id].lsa.age = LSA_MAXAGE;
            self.flood_change(core, id);
            return false;
        }
        if !self.is_flushed(id) {
            return false;
        }
        self.lsdb[id].lsa.sn = LSA_ZEROSEQNO;
        true
    }
    /// Has an LSA being flushed been acknowledged by all neighbors?
    fn is_flushed(&self, id: LsaId) -> bool {
        self.padj == 0 && self.lsdb[id].ret_count == 0
    }

    /// Install a new own LSA into the database and flood it (`ospf_originate_lsa`).
    ///
    /// When it cannot be originated now (because of MinLSInterval or a wrapping
    /// sequence number), it is scheduled for later. An LSA equal to the current one
    /// is skipped. The entry is returned in all these cases.
    pub fn originate_lsa(&mut self, core: &mut Core, lsa: NewLsa<'_>) -> Option<LsaId> {
        let length = LsaHeader::LEN + lsa.body.len();
        if length > 0xffff {
            log_err!(
                "{}: Failed to originate LSA (Type: {:04x}, Id: {}, Rt: {}) - too large ({length})",
                self.name,
                lsa.ty.0,
                RouterId(lsa.id),
                RouterId(self.router_id)
            );
            return None;
        }
        // RFC 3623 2 (1)
        if self.gr_recovery && lsa.ty.affects_routes() {
            return None;
        }
        // In OSPFv2, IDs of opaque LSAs consist of the type and the ID.
        let is_opaque = self.ospf2 && lsa.ty.is_opaque();
        let opaque_type = if is_opaque { (lsa.ty.opaque_type() as u32) << 24 } else { 0 };
        let key = LsaKey { domain: lsa.domain, ty: lsa.ty, id: lsa.id | opaque_type, rt: self.router_id };
        let id = self.lsdb.get_or_insert(key);
        let en = &mut self.lsdb[id];
        en.mode = lsa.mode;

        let opts = if self.ospf2 { lsa.opts } else { 0 };
        if en.next.as_ref().is_some_and(|n| n.opts == opts && *n.body == *lsa.body) {
            return Some(id);
        }
        en.next = None;
        if !en.gr_dirty && en.same_content(self.ospf2, opts, lsa.body) {
            return Some(id);
        }

        let new = NextLsa { body: lsa.body.into(), opts };
        if !self.try_originate(core, id, &new) {
            self.trace_postponed(core, id);
            self.lsdb[id].next = Some(Box::new(new));
        }
        Some(id)
    }

    /// Periodic refresh of an own LSA (`ospf_refresh_lsa`). There is no scheduled
    /// LSA, because the last origination is long ago.
    fn refresh_lsa(&mut self, core: &mut Core, id: LsaId) {
        self.trace_lsa(core, id, "Refreshing LSA:");
        let ospf2 = self.ospf2;
        let en = &mut self.lsdb[id];
        if en.lsa.sn == LSA_MAXSEQNO {
            // Originate it again after the flush.
            let opts = if ospf2 { en.lsa.options() } else { 0 };
            en.next = Some(Box::new(NextLsa { body: en.body.clone(), opts }));
            en.lsa.age = LSA_MAXAGE;
            self.flood_change(core, id);
        } else {
            self.renew_lsa(core, id);
            self.flood_lsa(core, id, None, false);
        }
    }

    /// Flush an LSA from the domain (`ospf_flush_lsa`). It remains in the database
    /// until neighbors acknowledge that. Cancels also a postponed origination.
    pub fn flush_lsa(&mut self, core: &mut Core, id: LsaId) {
        let en = &mut self.lsdb[id];
        en.gr_dirty = false;
        en.next = None;
        if en.is_max_age() {
            return;
        }
        en.lsa.age = LSA_MAXAGE;
        let mode = std::mem::take(&mut en.mode);
        self.trace_lsa(core, id, "Flushing LSA:");
        self.flood_change(core, id);
        if mode == LsaMode::Basic {
            self.topology_changed(core, id);
        }
    }
    /// `ospf_flush2_lsa` for one of the fields with own LSAs of an interface.
    pub fn flush_iface_lsa(
        &mut self,
        core: &mut Core,
        ifa: IfaceId,
        field: fn(&mut iface::OspfIface) -> &mut Option<LsaId>,
    ) {
        let en = field(&mut self.ifaces[ifa]).take();
        if let Some(en) = en.filter(|en| self.lsdb.get(*en).is_some()) {
            self.flush_lsa(core, en);
        }
    }

    /// Postponed origination, refresh, aging and removal, called periodically
    /// (`ospf_update_lsadb`).
    pub fn update_lsadb(&mut self, core: &mut Core) {
        for id in self.lsdb.take_due(core.now()) {
            if self.lsdb.get(id).is_some() {
                self.update_entry(core, id);
                self.plan_check(id);
            }
        }
    }
    /// Say when an entry has to be looked at again unless it is changed. Those waiting
    /// for something are checked every time.
    fn plan_check(&mut self, id: LsaId) {
        let Some(e) = self.lsdb.get(id) else { return };
        let is_own = e.lsa.rt == self.router_id;
        let age = if e.next.is_some() || e.is_max_age() && (e.has_body() || !is_own) {
            return;
        } else if e.is_max_age() {
            // Empty own entries just remember their sequence numbers.
            LSA_MAXAGE
        } else {
            // Memory is checked from time to time, and this includes the refresh and the
            // maximum age.
            (e.lsa.age / LSA_CHECKAGE + 1) * LSA_CHECKAGE
        };
        self.lsdb.set_check(id, e.time_of_age(age));
    }
    fn update_entry(&mut self, core: &mut Core, id: LsaId) {
        if let Some(next) = self.lsdb[id].next.take() {
            if !self.try_originate(core, id, &next) {
                self.lsdb[id].next = Some(next);
            }
        }
        let en = &self.lsdb[id];
        let is_own = en.lsa.rt == self.router_id;
        let age = en.age_at(core.now());

        if en.is_max_age() {
            return self.update_flushed(core, id, is_own && age < LSA_MAXAGE);
        }
        // Wait until recovery ends before reoriginating pre-restart topology.
        if is_own && age >= LSREFRESHTIME && !(self.gr_recovery && en.ty.affects_routes()) {
            return self.refresh_lsa(core, id);
        }
        if age >= LSA_MAXAGE {
            return self.flush_lsa(core, id);
        }
        // Detect damaged memory as advised in 14 of RFC 2328.
        let is_check_due = age / LSA_CHECKAGE > en.lsa.age / LSA_CHECKAGE;
        self.lsdb[id].lsa.age = age;
        if is_check_due && !self.has_valid_checksum(id) {
            self.report_damage(core, id);
        }
    }
    /// Continue in the process of flushing. A removed own entry would forget its
    /// sequence number, so it has to stay for some time (`keep`).
    fn update_flushed(&mut self, core: &Core, id: LsaId, keep: bool) {
        if self.lsdb[id].has_body() && self.is_flushed(id) {
            // Empty LSAs are hidden from users, so this is the removal for them.
            self.trace_lsa(core, id, "Removing LSA:");
            let en = &mut self.lsdb[id];
            if en.lsa.sn == LSA_MAXSEQNO {
                en.lsa.sn = LSA_ZEROSEQNO;
            }
            en.body = LsaBody::new();
        }
        let en = &self.lsdb[id];
        if !en.has_body() && en.next.is_none() && !keep {
            self.lsdb.remove(id);
        }
    }

    /// The last neighbor might have acknowledged a flush. Finish it immediately, as
    /// RFC 2328 14 requires, the dispatcher then removes the empty entry.
    pub fn lsa_flushed(&mut self, core: &Core, id: LsaId) {
        let is_due = self.lsdb.get(id).is_some_and(|e| e.is_max_age() && e.has_body());
        if is_due && self.is_flushed(id) {
            self.update_flushed(core, id, true);
        }
    }

    fn has_valid_checksum(&self, id: LsaId) -> bool {
        let en = &self.lsdb[id];
        checksum::fletcher16_verify(&[&en.lsa.to_bytes()[2..], en.body()])
    }
    fn report_damage(&mut self, core: &mut Core, id: LsaId) {
        let en = &self.lsdb[id];
        log_err!(
            "{}: LSA damaged in memory (Type: {:04x}, Id: {}, Rt: {}), restarting",
            self.name,
            en.ty.0,
            RouterId(en.lsa.id),
            RouterId(en.lsa.rt)
        );
        core.proto_schedule_down(self.id, true, DownCode::CmdRestart);
    }

    /// Own LSAs with one of the modes.
    fn lsas_with_mode(&self, mode: LsaMode) -> Vec<LsaId> {
        self.lsdb.iter().filter(|(_, e)| e.mode == mode).map(|(id, _)| id).collect()
    }
    /// Mark LSAs which have to be originated again; those which are not will be
    /// flushed by [`OspfProto::flush_with_mode`].
    pub(crate) fn change_mode(&mut self, from: LsaMode, to: LsaMode) {
        self.lsdb.for_each(|_, e| {
            if e.mode == from {
                e.mode = to;
            }
        });
    }
    pub(crate) fn flush_with_mode(&mut self, core: &mut Core, mode: LsaMode) {
        for id in self.lsas_with_mode(mode) {
            self.flush_lsa(core, id);
        }
    }
}

#[cfg(test)]
mod tests;
