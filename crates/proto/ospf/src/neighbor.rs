//! Neighbors, their state machine and DR election (`neighbor.c`).

use crate::iface::IfaceId;
use crate::lsdb::{LsaId, LsaKey, LsdbCursor};
use crate::proto::OspfProto;
use crate::*;
use bird_core::arena::Id;
use bird_core::bfd::BfdRequestId;

pub type NeighId = Id<OspfNeighbor>;

/// `NEIGHBOR_*`, the order matters.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum NeighState {
    Down = 0,
    Attempt = 1,
    Init = 2,
    TwoWay = 3,
    ExStart = 4,
    Exchange = 5,
    Loading = 6,
    Full = 7,
}

/// `struct ospf_neighbor`
pub struct OspfNeighbor {
    pub ifa: IfaceId,
    pub state: NeighState,
    /// Router ID.
    pub rid: u32,
    pub ip: IpAddr,
    pub priority: u8,
    pub options: u32,
    /// What the neighbor says about the designated router and its backup:
    /// addresses in OSPFv2, router IDs in OSPFv3.
    pub dr: u32,
    pub bdr: u32,
    /// Its interface identifier in OSPFv3.
    pub iface_id: u32,
    /// We help the neighbor to restart gracefully.
    pub gr_active: bool,
    /// It has our router-LSA from the time before our restart.
    pub got_my_rt_lsa: bool,
    // The rest is private to modules of packets.
}

impl OspfNeighbor {
    /// Fully adjacent for the purposes of LSAs and routes. That includes a
    /// neighbor which restarts gracefully, whatever its state is (RFC 3623 3.2).
    pub fn is_adjacent(&self) -> bool {
        self.state == NeighState::Full || self.gr_active
    }
}

impl OspfProto {
    /// Neighbors of an interface in the order of discovery.
    pub fn neighbors_of(&self, ifa: IfaceId) -> impl DoubleEndedIterator<Item = &OspfNeighbor> {
        self.ifaces[ifa].neighbors.iter().map(|n| &self.neighbors[*n])
    }
    /// `find_neigh`
    pub fn find_neigh(&self, ifa: IfaceId, rid: u32) -> Option<NeighId> {
        self.ifaces[ifa].neighbors.iter().copied().find(|n| self.neighbors[*n].rid == rid)
    }
    /// `find_neigh_by_ip`
    pub fn find_neigh_by_ip(&self, ifa: IfaceId, ip: IpAddr) -> Option<NeighId> {
        self.ifaces[ifa].neighbors.iter().copied().find(|n| self.neighbors[*n].ip == ip)
    }
}
