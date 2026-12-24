//! Interfaces and their state machine (`iface.c`).

use crate::config::{AuthType, IfaceType, OspfIfaceConfig};
use crate::lsdb::LsaId;
use crate::proto::{AreaId, OspfProto};
use crate::neighbor::NeighId;
use crate::*;
use bird_core::arena::Id;
use bird_core::locks::LockId;

pub type IfaceId = Id<OspfIface>;

/// `OSPF_IS_*`, the order matters.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum IfaceState {
    Down = 0,
    /// No link.
    Loop = 1,
    Waiting = 2,
    Ptp = 3,
    DrOther = 4,
    Backup = 5,
    Dr = 6,
}

/// `ISM_*`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IfaceEvent {
    Up,
    WaitTimer,
    BackupSeen,
    NeighborChange,
    Loop,
    Unloop,
    Down,
}

/// Configured neighbor of an NBMA or PtMP interface.
#[derive(Clone, Debug)]
pub struct NbmaNode {
    pub ip: IpAddr,
    pub eligible: bool,
    /// There is a neighbor with this address.
    pub found: bool,
}

/// `struct ospf_iface`
pub struct OspfIface {
    /// `None` for virtual links.
    pub iface: Option<Rc<Iface>>,
    /// Address the interface was created for. Virtual links have that of the
    /// interface they go through, `None` when they are down.
    pub addr: Option<Rc<Ifa>>,
    pub oa: AreaId,
    pub cf: Rc<OspfIfaceConfig>,
    pub name: String,
    pub ty: IfaceType,
    pub state: IfaceState,
    pub instance_id: u8,
    /// Identifier in OSPFv3 packets and the domain of LSAs of link scope, unique
    /// in the instance.
    pub iface_id: u32,

    /// In the order of discovery.
    pub neighbors: Vec<NeighId>,
    /// Number of fully adjacent neighbors, including those which restart
    /// gracefully.
    pub fadj: u32,
    pub nbma: Vec<NbmaNode>,

    /// Cost, more than 0xffff for an unusable virtual link.
    pub cost: u32,
    pub ecmp_weight: u8,
    pub priority: u8,
    pub helloint: u32,
    pub pollint: u32,
    pub waitint: u32,
    pub deadint: u32,
    pub rxmtint: u32,
    pub inftransdelay: u32,
    pub strictnbma: bool,
    pub check_link: bool,
    pub check_ttl: bool,
    pub ptp_netmask: bool,
    pub ptp_address: bool,
    pub link_lsa_suppression: bool,
    pub bfd: bool,

    /// Passive interface without a socket.
    pub stub: bool,
    pub sk: Option<SockId>,
    pub lock: Option<LockId>,
    /// Member of the group of designated routers.
    pub sk_dr: bool,
    pub tx_length: u32,
    /// Length of all headers and trailers of a packet.
    pub tx_hdrlen: u32,
    pub rxbuf: u32,
    pub autype: AuthType,
    /// Cryptographic sequence number of OSPFv2 and the time of its last use.
    pub csn: u32,
    pub csn_use: Btime,
    pub all_routers: IpAddr,
    /// `NONE` when there is no such address.
    pub des_routers: IpAddr,

    pub wait_timer: Option<TimerId>,
    pub hello_timer: Option<TimerId>,
    pub poll_timer: Option<TimerId>,

    /// Designated routers, both as addresses and as router IDs.
    pub drip: IpAddr,
    pub bdrip: IpAddr,
    pub drid: u32,
    pub bdrid: u32,
    /// Interface identifier of the designated router.
    pub dr_iface_id: u32,

    /// Transit area, peer and its address, and the interface a virtual link goes
    /// through.
    pub voa: AreaId,
    pub vid: u32,
    pub vip: IpAddr,
    pub vifa: Option<IfaceId>,

    /// LSAs waiting for flooding, each of them counted in `ret_count`.
    pub flood_queue: Vec<LsaId>,
    pub flood_queue_size: usize,

    /// Positions of links of this interface in the own router-LSA and of prefixes
    /// in its prefix-LSA, the end is exclusive.
    pub rt_pos: std::ops::Range<usize>,
    pub px_pos: std::ops::Range<usize>,
    pub link_lsa: Option<LsaId>,
    pub net_lsa: Option<LsaId>,
    pub pxn_lsa: Option<LsaId>,
    pub update_link_lsa: bool,
    pub update_net_lsa: bool,
    /// The link-LSA depends on the loopback address of the instance.
    pub loopback_addr_used: bool,

    pub marked: bool,
}

impl OspfIface {
    pub fn is_vlink(&self) -> bool {
        self.ty == IfaceType::Vlink
    }
    /// Broadcast or NBMA network, which has a designated router.
    pub fn is_multiaccess(&self) -> bool {
        matches!(self.ty, IfaceType::Bcast | IfaceType::Nbma)
    }
    /// Own address, `NONE` for a virtual link which is down.
    pub fn ip(&self) -> IpAddr {
        self.addr.as_ref().map_or(IpAddr::NONE, |a| a.ip)
    }
    /// Expected value of the link data in the router-LSA of OSPFv2
    /// (`ospf_iface_get_data`): the interface identifier for unnumbered links, the
    /// address otherwise.
    pub fn link_data(&self) -> u32 {
        if self.ty == IfaceType::Ptp && !self.ptp_address {
            self.iface_id
        } else {
            self.ip().to_ip4().0
        }
    }
}

impl OspfProto {
    /// First interface on a system interface (`ospf_iface_find`).
    pub fn iface_find(&self, i: &Rc<Iface>) -> Option<IfaceId> {
        self.iface_list.iter().copied().find(|x| same_iface(self.ifaces[*x].iface.as_ref(), Some(i)))
    }
    /// `ospf_iface_sm`
    pub fn iface_sm(&mut self, _core: &mut Core, _ifa: IfaceId, _event: IfaceEvent) {
        todo!("ospf-adj")
    }
}
