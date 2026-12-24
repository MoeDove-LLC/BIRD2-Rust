//! MPLS label domains and forwarding equivalence classes (`nest/mpls.c`).

use crate::attrs::{Rta, Rts};
use crate::channel::ChannelId;
use crate::iface::Iface;
use crate::proto::ProtoId;
use crate::table::Rte;
use crate::Core;
use bird_lib::{NetAddr, Scope};
use std::cell::RefCell;
use std::rc::Rc;

/// `MPLS_POLICY_*`
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum LabelPolicy {
    None = 0,
    Static = 1,
    #[default]
    Prefix = 2,
    Aggregate = 3,
    Vrf = 4,
}

#[derive(Debug)]
pub struct MplsDomainConfig {
    pub name: String,
    pub ranges: RefCell<Vec<Rc<MplsRangeConfig>>>,
}
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MplsRangeConfig {
    pub domain: String,
    pub name: String,
    pub start: Option<u32>,
    pub length: Option<u32>,
    pub implicit: bool,
}

/// Options of an MPLS channel.
#[derive(Clone, Debug)]
pub struct MplsChannelSpec {
    pub domain: Rc<MplsDomainConfig>,
    pub range: Option<Rc<MplsRangeConfig>>,
    pub label_policy: LabelPolicy,
}

pub struct MplsRange {
    pub cf: Rc<MplsRangeConfig>,
    pub lo: u32,
    pub hi: u32,
    pub label_count: u32,
    pub use_count: u32,
    pub removed: bool,
}

/// Allocator of labels.
pub struct MplsDomain {
    pub cf: Rc<MplsDomainConfig>,
    pub labels: bird_lib::bits::Bmap,
    pub label_count: u32,
    pub use_count: u32,
    pub removed: Option<Rc<crate::conf::Config>>,
    pub ranges: Vec<MplsRange>,
}
pub type DomainId = crate::arena::Id<MplsDomain>;

/// Labels of a protocol and their classes, private to this module.
pub struct FecMap {
    pub channel: ChannelId,
    pub domain: DomainId,
    pub rts: Rts,
    pub scope: Scope,
    pub vrf_iface: Option<Rc<Iface>>,
    // Private indexes are up to the implementation.
}

#[allow(unused_variables)]
impl Core {
    pub(crate) fn mpls_commit(
        &mut self,
        new: &Rc<crate::conf::Config>,
        old: Option<&Rc<crate::conf::Config>>,
    ) {
        todo!()
    }
    /// Assign a label to a route of the protocol according to its label policy
    /// and attributes `mpls_policy` and `mpls_class`, announce the respective
    /// MPLS route and store the label into `EA_MPLS_LABEL`
    /// (`mpls_handle_rte`). Does nothing without an MPLS channel.
    ///
    /// Called by [`Core::rte_update`] for routes accepted by the import filter
    /// and not suppressed, but never for the MPLS channel itself. The class is
    /// locked until [`Core::mpls_handle_rte_cleanup`], which gets the returned
    /// label. `Err` means that the route is invalid; the reason was logged.
    #[allow(clippy::result_unit_err)]
    pub(crate) fn mpls_handle_rte(&mut self, pid: ProtoId, n: &NetAddr, r: &mut Rte) -> Result<Option<u32>, ()> {
        todo!()
    }
    /// Unlock a class locked by [`Core::mpls_handle_rte`].
    pub(crate) fn mpls_handle_rte_cleanup(&mut self, pid: ProtoId, label: u32) {
        todo!()
    }
    /// Hooks called by the table for valid routes of protocols with a map of
    /// classes, `remove` of the old version before `insert` of the new one.
    pub(crate) fn mpls_rte_insert(&mut self, n: &NetAddr, r: &Rte) {
        todo!()
    }
    pub(crate) fn mpls_rte_remove(&mut self, n: &NetAddr, r: &Rte) {
        todo!()
    }
}

/// Label stack stored in `EA_MPLS_LABEL`, top label first.
pub fn mpls_label(a: &Rta) -> Option<u32> {
    a.eattrs.find(crate::attrs::EA_MPLS_LABEL).map(|e| e.val.int())
}
