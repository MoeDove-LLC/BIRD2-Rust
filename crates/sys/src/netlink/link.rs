//! Interfaces and their addresses.

use super::msg::{get_u16, get_u32, split_header, Attr, Attrs, ParseResult, Request};
use bird_lib::{IpAddr, MacAddr};

/// Size of `struct ifinfomsg`.
pub(super) const LINK_HEADER: usize = 16;
/// Size of `struct ifaddrmsg`.
const ADDR_HEADER: usize = 8;

const IFLA_BR_VLAN_FILTERING: u16 = 7;
const IFLA_BR_VLAN_DEFAULT_PVID: u16 = 39;
const IFLA_VXLAN_ID: u16 = 1;
const IFLA_VXLAN_LOCAL: u16 = 4;
const IFLA_VXLAN_LEARNING: u16 = 7;
const IFLA_VXLAN_LOCAL6: u16 = 17;
const IFA_FLAGS: u16 = 8;

/// State of an interface (`nl_parse_link`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Link {
    pub index: u32,
    pub name: String,
    /// `IFF_*`
    pub flags: u32,
    pub mtu: u32,
    /// Index of the bridge, VRF or bond this interface belongs to, or zero.
    pub master: u32,
    /// Hardware address, only for Ethernet.
    pub mac: Option<MacAddr>,
    pub kind: LinkKind,
}

/// Types of virtual interfaces which are of interest.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LinkKind {
    Other,
    Vrf,
    Bridge {
        vlan_filtering: Option<bool>,
        /// VLAN of untagged frames received by new ports, zero for none.
        default_pvid: Option<u16>,
    },
    Vxlan(VxlanInfo),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct VxlanInfo {
    pub id: Option<u32>,
    pub learning: Option<bool>,
    pub local: Option<IpAddr>,
}

/// Fixed part of link requests.
pub(super) fn link_header(family: i32, index: u32) -> [u8; LINK_HEADER] {
    let mut h = [0; LINK_HEADER];
    h[0] = family as u8;
    h[4..8].copy_from_slice(&index.to_ne_bytes());
    h
}

/// Request to dump interfaces (`nl_request_dump_link`).
pub fn dump_links() -> Request {
    dump_links_with(libc::AF_UNSPEC, libc::RTEXT_FILTER_SKIP_STATS)
}
pub(super) fn dump_links_with(family: i32, ext_mask: i32) -> Request {
    let mut r = Request::new(libc::RTM_GETLINK, libc::NLM_F_DUMP, &link_header(family, 0));
    r.attr_u32(libc::IFLA_EXT_MASK, ext_mask as u32);
    r
}

impl Link {
    /// Returns `None` for messages which do not describe the interface.
    pub fn parse(data: &[u8]) -> Result<Option<Link>, super::EventError> {
        let (h, attrs) = split_header(data, LINK_HEADER)?;
        let (arp_type, index) = (get_u16(h, 2).unwrap_or(0), get_u32(h, 4).unwrap_or(0));
        let mut link = Link {
            index,
            name: String::new(),
            flags: get_u32(h, 8).unwrap_or(0),
            mtu: 0,
            master: 0,
            mac: None,
            kind: LinkKind::Other,
        };
        let (mut mtu, mut wireless) = (None, false);
        for a in attrs {
            let a = a?;
            match a.ty {
                libc::IFLA_IFNAME => link.name = a.str()?,
                libc::IFLA_MTU => mtu = Some(a.u32()?),
                libc::IFLA_MASTER => link.master = a.u32()?,
                // Other lengths belong to other link layers.
                libc::IFLA_ADDRESS if arp_type == libc::ARPHRD_ETHER => link.mac = a.mac().ok(),
                libc::IFLA_LINKINFO => link.kind = LinkKind::parse(a.nested())?,
                libc::IFLA_WIRELESS => wireless = true,
                _ => {}
            }
        }
        match mtu {
            Some(mtu) if !link.name.is_empty() => Ok(Some(Link { mtu, ..link })),
            // Events of wireless drivers have only the index.
            _ if wireless => Ok(None),
            _ => Err(super::EventError::BadLink),
        }
    }
}

impl LinkKind {
    fn parse(attrs: Attrs<'_>) -> ParseResult<LinkKind> {
        let (mut kind, mut data) = (None, None);
        for a in attrs {
            let a = a?;
            match a.ty {
                libc::IFLA_INFO_KIND => kind = Some(a.str()?),
                libc::IFLA_INFO_DATA => data = Some(a.nested()),
                _ => {}
            }
        }
        let list = data.map(|d| d.collect::<ParseResult<Vec<Attr>>>()).transpose()?;
        let find = |ty| list.iter().flatten().find(|a| a.ty == ty);
        let flag = |ty| find(ty).map(|a| Ok(a.u8()? != 0)).transpose();
        Ok(match kind.as_deref() {
            Some("vrf") => LinkKind::Vrf,
            Some("bridge") if data.is_some() => LinkKind::Bridge {
                vlan_filtering: flag(IFLA_BR_VLAN_FILTERING)?,
                default_pvid: find(IFLA_BR_VLAN_DEFAULT_PVID).map(Attr::u16).transpose()?,
            },
            Some("vxlan") if data.is_some() => LinkKind::Vxlan(VxlanInfo {
                id: find(IFLA_VXLAN_ID).map(Attr::u32).transpose()?,
                learning: flag(IFLA_VXLAN_LEARNING)?,
                local: match find(IFLA_VXLAN_LOCAL) {
                    Some(a) => Some(a.ip4()?),
                    None => find(IFLA_VXLAN_LOCAL6).map(Attr::ip6).transpose()?,
                },
            }),
            _ => LinkKind::Other,
        })
    }
}

/// Address of an interface as reported by the kernel (`nl_parse_addr`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Address {
    pub index: u32,
    pub v4: bool,
    pub prefix_len: u8,
    /// `IFA_F_*`
    pub flags: u32,
    /// Address of the peer for point-to-point interfaces.
    pub address: Option<IpAddr>,
    pub local: Option<IpAddr>,
    pub broadcast: Option<IpAddr>,
}

/// Request to dump addresses of one family (`nl_request_dump_addr`).
pub fn dump_addrs(v4: bool) -> Request {
    let mut h = [0; ADDR_HEADER];
    h[0] = if v4 { libc::AF_INET } else { libc::AF_INET6 } as u8;
    Request::new(libc::RTM_GETADDR, libc::NLM_F_DUMP, &h)
}

impl Address {
    /// Returns `None` for other families.
    pub fn parse(data: &[u8]) -> ParseResult<Option<Address>> {
        let (h, attrs) = split_header(data, ADDR_HEADER)?;
        let v4 = match h[0] as i32 {
            libc::AF_INET => true,
            libc::AF_INET6 => false,
            _ => return Ok(None),
        };
        let ip = |a: &Attr<'_>| if v4 { a.ip4() } else { a.ip6() }.map(Some);
        let mut addr = Address {
            index: get_u32(h, 4).unwrap_or(0),
            v4,
            prefix_len: h[1],
            flags: h[2] as u32,
            address: None,
            local: None,
            broadcast: None,
        };
        for a in attrs {
            let a = a?;
            match a.ty {
                libc::IFA_ADDRESS => addr.address = ip(&a)?,
                libc::IFA_LOCAL => addr.local = ip(&a)?,
                libc::IFA_BROADCAST if v4 => addr.broadcast = ip(&a)?,
                IFA_FLAGS => addr.flags = a.u32()?,
                _ => {}
            }
        }
        Ok(Some(addr))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Event, EventError, ParseError};
    use super::*;

    fn link(attrs: impl FnOnce(&mut Request)) -> Result<Option<Link>, EventError> {
        let mut h = link_header(libc::AF_UNSPEC, 7);
        h[2..4].copy_from_slice(&libc::ARPHRD_ETHER.to_ne_bytes());
        h[8..12].copy_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
        let mut r = Request::new(libc::RTM_NEWLINK, 0, &h);
        attrs(&mut r);
        Link::parse(&r.finish(0).unwrap()[16..])
    }

    #[test]
    fn links() {
        let l = link(|r| {
            r.attr_str(libc::IFLA_IFNAME, "vxlan0").attr_u32(libc::IFLA_MTU, 1450);
            r.attr(libc::IFLA_ADDRESS, &[2, 0, 0, 0, 0, 1]).attr_u32(libc::IFLA_MASTER, 3);
            r.nest(libc::IFLA_LINKINFO, |r| {
                r.attr_str(libc::IFLA_INFO_KIND, "vxlan").nest(libc::IFLA_INFO_DATA, |r| {
                    r.attr_u32(IFLA_VXLAN_ID, 100).attr_u8(IFLA_VXLAN_LEARNING, 0);
                    r.attr_ip(IFLA_VXLAN_LOCAL6, IpAddr::parse("2001:db8::1").unwrap());
                });
            });
        });
        let l = l.unwrap().unwrap();
        assert_eq!((l.index, l.name.as_str(), l.mtu, l.master, l.flags), (7, "vxlan0", 1450, 3, 1));
        assert_eq!(l.mac, Some(MacAddr([2, 0, 0, 0, 0, 1])));
        let LinkKind::Vxlan(v) = l.kind else { panic!("{l:?}") };
        assert_eq!((v.id, v.learning), (Some(100), Some(false)));
        assert_eq!(v.local.unwrap().to_string(), "2001:db8::1");
    }

    #[test]
    fn incomplete_links() {
        let named = |r: &mut Request| {
            r.attr_str(libc::IFLA_IFNAME, "eth0");
        };
        assert_eq!(link(named), Err(EventError::BadLink));
        assert_eq!(
            link(|r| {
                r.attr_str(libc::IFLA_IFNAME, "").attr_u32(libc::IFLA_MTU, 1);
            })
            .unwrap_err(),
            EventError::BadLink
        );
        assert_eq!(
            link(|r| {
                r.attr(libc::IFLA_WIRELESS, &[1, 2]);
            }),
            Ok(None)
        );
        let short = |r: &mut Request| {
            r.attr_str(libc::IFLA_IFNAME, "eth0").attr_u16(libc::IFLA_MTU, 1500);
        };
        assert_eq!(link(short), Err(ParseError::Malformed.into()));
        // The size of the attribute for VLAN filtering is one octet.
        let l = link(|r| {
            r.attr_str(libc::IFLA_IFNAME, "br0").attr_u32(libc::IFLA_MTU, 1500);
            r.nest(libc::IFLA_LINKINFO, |r| {
                r.attr_str(libc::IFLA_INFO_KIND, "bridge").nest(libc::IFLA_INFO_DATA, |r| {
                    r.attr_u8(IFLA_BR_VLAN_FILTERING, 1).attr_u16(IFLA_BR_VLAN_DEFAULT_PVID, 5);
                });
            });
        });
        assert_eq!(l.unwrap().unwrap().kind, LinkKind::Bridge { vlan_filtering: Some(true), default_pvid: Some(5) });
    }

    #[test]
    fn bridge_port_events_are_not_link_events() {
        let mut r = Request::new(libc::RTM_DELLINK, 0, &link_header(libc::AF_BRIDGE, 7));
        r.attr_str(libc::IFLA_IFNAME, "eth0").attr_u32(libc::IFLA_MTU, 1500);
        let bytes = r.finish(0).unwrap();
        let m = super::super::msg::Msgs::new(bytes).next().unwrap();
        assert!(!matches!(Event::parse(&m), Ok(Some(Event::Link { .. }))));
    }

    #[test]
    fn addresses() {
        let mut h = [0; ADDR_HEADER];
        (h[0], h[1], h[2], h[4]) = (libc::AF_INET as u8, 24, 0x80, 5);
        let mut r = Request::new(libc::RTM_NEWADDR, 0, &h);
        r.attr(libc::IFA_ADDRESS, &[10, 0, 0, 1]).attr(libc::IFA_LOCAL, &[10, 0, 0, 1]);
        r.attr_u32(IFA_FLAGS, 0x280);
        let a = Address::parse(&r.finish(0).unwrap()[16..]).unwrap().unwrap();
        assert_eq!((a.index, a.v4, a.prefix_len, a.flags), (5, true, 24, 0x280));
        assert_eq!((a.local, a.broadcast), (IpAddr::parse("10.0.0.1"), None));
        r.attr(libc::IFA_BROADCAST, &[10, 0]);
        assert_eq!(Address::parse(&r.finish(0).unwrap()[16..]), Err(ParseError::Malformed));
        assert_eq!(Address::parse(&[2, 24]), Err(ParseError::Underrun(6)));
    }
}
