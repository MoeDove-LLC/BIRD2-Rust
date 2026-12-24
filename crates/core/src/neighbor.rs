//! Neighbor cache (`nest/neighbor.c`).

use crate::iface::{Ifa, Iface};
use crate::proto::ProtoId;
use crate::Core;
use bird_lib::{IpAddr, Scope};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

bitflags::bitflags! {
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct NeighFlags: u8 {
        /// Keep the entry even if the neighbor is unreachable.
        const STICKY = 1;
        /// Reachable on the interface regardless of address ranges.
        const ONLINK = 2;
        /// Entry for a whole interface.
        const IFACE = 4;
    }
}

/// Neighbor entry. Compare by [`Rc::ptr_eq`].
///
/// Protocols keep their data in maps keyed by an index stored in `data`
/// instead of the `data` pointer and `aux` of the C code.
pub struct Neighbor {
    pub proto: ProtoId,
    pub addr: IpAddr,
    pub ifreq: Option<Rc<Iface>>,
    pub flags: NeighFlags,
    pub iface: RefCell<Option<Rc<Iface>>>,
    pub ifa: RefCell<Option<Rc<Ifa>>>,
    /// `None` for an unreachable neighbor (-1 in C), `Host` for own address.
    pub scope: Cell<Option<Scope>>,
    /// Free for use by the protocol.
    pub data: Cell<u64>,
}

impl Neighbor {
    pub fn iface(&self) -> Option<Rc<Iface>> {
        self.iface.borrow().clone()
    }
    pub fn is_reachable(&self) -> bool {
        self.scope.get().is_some()
    }
}

#[derive(Default)]
pub struct NeighCache {
    pub(crate) hash: std::collections::HashMap<(ProtoId, IpAddr), Vec<Rc<Neighbor>>>,
}

#[allow(unused_variables)]
impl Core {
    /// Find or create an entry (`neigh_find`). Changes are reported to
    /// `Proto::neigh_notify` through the deferred queue; the state of the entry
    /// may have changed again by the time the hook runs.
    pub fn neigh_find(
        &mut self,
        pid: ProtoId,
        a: IpAddr,
        iface: Option<&Rc<Iface>>,
        flags: NeighFlags,
    ) -> Option<Rc<Neighbor>> {
        todo!()
    }
    /// Drop entries of protocols which are down.
    pub fn neigh_prune(&mut self) {
        todo!()
    }
}
