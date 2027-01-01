//! Address families (AFI/SAFI pairs) known to BGP.

use bird_core::prelude::NetType;
use std::fmt;

/// Pair of AFI and SAFI (`BGP_AF`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Afi(pub u32);

pub const AFI_IPV4: u16 = 1;
pub const AFI_IPV6: u16 = 2;
pub const AFI_L2VPN: u16 = 25;

pub const SAFI_UNICAST: u8 = 1;
pub const SAFI_MULTICAST: u8 = 2;
pub const SAFI_MPLS: u8 = 4;
pub const SAFI_EVPN: u8 = 70;
pub const SAFI_MPLS_VPN: u8 = 128;
pub const SAFI_VPN_MULTICAST: u8 = 129;
pub const SAFI_FLOW: u8 = 133;

impl Afi {
    pub const IPV4: Afi = Afi::new(AFI_IPV4, SAFI_UNICAST);
    pub const IPV6: Afi = Afi::new(AFI_IPV6, SAFI_UNICAST);
    pub const IPV4_MC: Afi = Afi::new(AFI_IPV4, SAFI_MULTICAST);
    pub const IPV6_MC: Afi = Afi::new(AFI_IPV6, SAFI_MULTICAST);
    pub const IPV4_MPLS: Afi = Afi::new(AFI_IPV4, SAFI_MPLS);
    pub const IPV6_MPLS: Afi = Afi::new(AFI_IPV6, SAFI_MPLS);
    pub const VPN4_MPLS: Afi = Afi::new(AFI_IPV4, SAFI_MPLS_VPN);
    pub const VPN6_MPLS: Afi = Afi::new(AFI_IPV6, SAFI_MPLS_VPN);
    pub const VPN4_MC: Afi = Afi::new(AFI_IPV4, SAFI_VPN_MULTICAST);
    pub const VPN6_MC: Afi = Afi::new(AFI_IPV6, SAFI_VPN_MULTICAST);
    pub const FLOW4: Afi = Afi::new(AFI_IPV4, SAFI_FLOW);
    pub const FLOW6: Afi = Afi::new(AFI_IPV6, SAFI_FLOW);
    pub const EVPN: Afi = Afi::new(AFI_L2VPN, SAFI_EVPN);

    pub const fn new(afi: u16, safi: u8) -> Afi {
        Afi((afi as u32) << 16 | safi as u32)
    }
    pub const fn afi(self) -> u16 {
        (self.0 >> 16) as u16
    }
    pub const fn safi(self) -> u8 {
        self.0 as u8
    }
    pub const fn is_ipv4(self) -> bool {
        self.afi() == AFI_IPV4
    }
    pub const fn is_ipv6(self) -> bool {
        self.afi() == AFI_IPV6
    }
    pub const fn is_flow(self) -> bool {
        self.safi() == SAFI_FLOW
    }
    pub(crate) const fn is_plain_ipv4(self) -> bool {
        matches!(self, Self::IPV4 | Self::IPV4_MC)
    }
    pub(crate) const fn is_plain_ipv6(self) -> bool {
        matches!(self, Self::IPV6 | Self::IPV6_MC)
    }
    /// NLRI families for the IPv6 next-hop capability (RFC 8950 §4).
    pub const fn supports_ext_next_hop(self) -> bool {
        self.is_plain_ipv4() || matches!(self, Self::IPV4_MPLS | Self::VPN4_MPLS | Self::VPN4_MC)
    }
    /// Roles and the attribute OTC are defined for unicast only, RFC 9234.
    pub fn is_role_applicable(self) -> bool {
        self == Afi::IPV4 || self == Afi::IPV6
    }

    /// AFI and SAFI in three octets, as in most capabilities and attributes.
    pub fn to_bytes3(self) -> [u8; 3] {
        let [a, b] = self.afi().to_be_bytes();
        [a, b, self.safi()]
    }
    /// With an octet between AFI and SAFI, which is reserved in the multiprotocol
    /// capability and a subtype in ROUTE-REFRESH.
    pub fn to_bytes4(self, middle: u8) -> [u8; 4] {
        let [a, b] = self.afi().to_be_bytes();
        [a, b, middle, self.safi()]
    }
    pub fn from_bytes3(b: [u8; 3]) -> Afi {
        Afi::new(u16::from_be_bytes([b[0], b[1]]), b[2])
    }
    pub fn from_bytes4(b: [u8; 4]) -> Afi {
        Afi::new(u16::from_be_bytes([b[0], b[1]]), b[3])
    }

    pub fn desc(self) -> Option<&'static AfDesc> {
        AF_TABLE.iter().find(|d| d.afi == self)
    }
}
impl fmt::Debug for Afi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.afi(), self.safi())
    }
}

/// Properties of an address family (`struct bgp_af_desc`).
#[derive(Debug)]
pub struct AfDesc {
    pub afi: Afi,
    /// Type of routes in the table.
    pub net: NetType,
    /// Prefixes have a label stack.
    pub mpls: bool,
    /// Next hops are not resolved, so there is no IGP table.
    pub no_igp: bool,
    /// Name of the channel.
    pub name: &'static str,
}

impl AfDesc {
    /// Networks begin with labels as described in RFC 8277. EVPN has fields of its own.
    pub fn is_labelled(&self) -> bool {
        self.mpls && self.afi != Afi::EVPN
    }
}

const fn af(afi: Afi, net: NetType, mpls: bool, name: &'static str) -> AfDesc {
    AfDesc { afi, net, mpls, no_igp: afi.is_flow(), name }
}

pub static AF_TABLE: [AfDesc; 13] = [
    af(Afi::IPV4, NetType::Ip4, false, "ipv4"),
    af(Afi::IPV4_MC, NetType::Ip4, false, "ipv4-mc"),
    af(Afi::IPV4_MPLS, NetType::Ip4, true, "ipv4-mpls"),
    af(Afi::IPV6, NetType::Ip6, false, "ipv6"),
    af(Afi::IPV6_MC, NetType::Ip6, false, "ipv6-mc"),
    af(Afi::IPV6_MPLS, NetType::Ip6, true, "ipv6-mpls"),
    af(Afi::VPN4_MPLS, NetType::Vpn4, true, "vpn4-mpls"),
    af(Afi::VPN6_MPLS, NetType::Vpn6, true, "vpn6-mpls"),
    af(Afi::VPN4_MC, NetType::Vpn4, false, "vpn4-mc"),
    af(Afi::VPN6_MC, NetType::Vpn6, false, "vpn6-mc"),
    af(Afi::FLOW4, NetType::Flow4, false, "flow4"),
    af(Afi::FLOW6, NetType::Flow6, false, "flow6"),
    af(Afi::EVPN, NetType::Evpn, true, "evpn"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        assert_eq!(Afi::VPN6_MPLS.to_bytes3(), [0, 2, 128]);
        assert_eq!(Afi::EVPN.to_bytes4(7), [0, 25, 7, 70]);
        assert_eq!(Afi::from_bytes3([0, 1, 133]), Afi::FLOW4);
        assert_eq!(Afi::from_bytes4([0, 2, 9, 4]), Afi::IPV6_MPLS);
        assert_eq!(Afi::IPV4_MC.desc().map(|d| d.name), Some("ipv4-mc"));
        assert!(Afi::new(9, 9).desc().is_none());
        assert_eq!(format!("{:?}", Afi::FLOW6), "2/133");
    }
}
