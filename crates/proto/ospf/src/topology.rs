//! Origination, installation, aging and flushing of LSAs (`topology.c`).
//! Owner: ospf-rt.

use crate::iface::IfaceId;
use crate::lsa::{LsaBody, LsaHeader, LsaScope, LsaType};
use crate::lsdb::{LsaId, LsaKey, LsaMode};
use crate::proto::OspfProto;
use crate::*;

/// Specification of an LSA to be originated (`struct ospf_new_lsa` and the
/// buffer `lsab`).
#[derive(Clone, Debug)]
pub struct NewLsa {
    pub ty: LsaType,
    pub mode: LsaMode,
    pub domain: u32,
    pub id: u32,
    /// Options in the header of OSPFv2.
    pub opts: u8,
    /// Route of a summary or external LSA.
    pub net: Option<NetAddr>,
    pub body: Vec<u8>,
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
    /// Install a received LSA (`ospf_install_lsa`). Does not flood it.
    pub fn install_lsa(&mut self, _core: &mut Core, _lsa: &LsaHeader, _key: LsaKey, _body: LsaBody) -> LsaId {
        todo!("ospf-rt")
    }
    /// Handle a received unexpected self-originated LSA (`ospf_advance_lsa`).
    pub fn advance_lsa(
        &mut self,
        _core: &mut Core,
        _en: Option<LsaId>,
        _lsa: &LsaHeader,
        _key: LsaKey,
        _body: LsaBody,
    ) {
        todo!("ospf-rt")
    }
    /// `ospf_originate_lsa`
    pub fn originate_lsa(&mut self, _core: &mut Core, _lsa: NewLsa) -> Option<LsaId> {
        todo!("ospf-rt")
    }
    /// `ospf_flush_lsa`
    pub fn flush_lsa(&mut self, _core: &mut Core, _en: LsaId) {
        todo!("ospf-rt")
    }
    /// `ospf_flush2_lsa` for one of the fields with own LSAs of an interface.
    pub fn flush_iface_lsa(
        &mut self,
        core: &mut Core,
        ifa: IfaceId,
        field: fn(&mut iface::OspfIface) -> &mut Option<LsaId>,
    ) {
        if let Some(en) = field(&mut self.ifaces[ifa]).take() {
            self.flush_lsa(core, en);
        }
    }
    /// Originate and flush own topology LSAs whose update is wanted
    /// (`ospf_update_topology`).
    pub fn update_topology(&mut self, _core: &mut Core) {
        todo!("ospf-rt")
    }
    /// Postponed origination, refresh, aging and removal (`ospf_update_lsadb`).
    pub fn update_lsadb(&mut self, _core: &mut Core) {
        todo!("ospf-rt")
    }

    // Hooks of the protocol

    pub fn ospf_rt_notify(&mut self, _core: &mut Core, _n: &NetAddr, _new: Option<&Rte>) {
        todo!("ospf-rt")
    }
    pub fn ospf_feed_begin(&mut self, _core: &mut Core) {
        todo!("ospf-rt")
    }
    pub fn ospf_feed_end(&mut self, _core: &mut Core) {
        todo!("ospf-rt")
    }
}
