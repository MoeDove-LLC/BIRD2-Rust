//! Network addresses of all types carried by routing tables (`lib/net.[ch]`).

use crate::evpn::{EvpnNet, MacAddr};
use crate::flowspec::FlowSpec;
use crate::ip::*;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::rc::Rc;

/// Network type, numerically equal to `NET_*`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum NetType {
    Ip4 = 1,
    Ip6 = 2,
    Vpn4 = 3,
    Vpn6 = 4,
    Roa4 = 5,
    Roa6 = 6,
    Flow4 = 7,
    Flow6 = 8,
    Ip6Sadr = 9,
    Eth = 10,
    Mpls = 11,
    Aspa = 12,
    Evpn = 13,
    Neighbor = 14,
}

pub const NET_MAX: usize = 15;

impl NetType {
    pub const ALL: [NetType; 14] = [
        NetType::Ip4,
        NetType::Ip6,
        NetType::Vpn4,
        NetType::Vpn6,
        NetType::Roa4,
        NetType::Roa6,
        NetType::Flow4,
        NetType::Flow6,
        NetType::Ip6Sadr,
        NetType::Eth,
        NetType::Mpls,
        NetType::Aspa,
        NetType::Evpn,
        NetType::Neighbor,
    ];

    /// Name used for channels and in messages (`net_label`).
    pub const fn label(self) -> &'static str {
        match self {
            NetType::Ip4 => "ipv4",
            NetType::Ip6 => "ipv6",
            NetType::Vpn4 => "vpn4",
            NetType::Vpn6 => "vpn6",
            NetType::Roa4 => "roa4",
            NetType::Roa6 => "roa6",
            NetType::Flow4 => "flow4",
            NetType::Flow6 => "flow6",
            NetType::Ip6Sadr => "ipv6-sadr",
            NetType::Eth => "eth",
            NetType::Mpls => "mpls",
            NetType::Aspa => "aspa",
            NetType::Evpn => "evpn",
            NetType::Neighbor => "neighbor",
        }
    }
    pub const fn mask(self) -> NetMask {
        NetMask(1 << self as u8)
    }
    pub const fn is_in(self, m: NetMask) -> bool {
        m.0 & (1 << self as u8) != 0
    }
    pub const fn is_ip(self) -> bool {
        self.is_in(NetMask::IP)
    }
    pub const fn is_vpn(self) -> bool {
        self.is_in(NetMask::VPN)
    }
    pub const fn is_roa(self) -> bool {
        self.is_in(NetMask::ROA)
    }
    pub const fn is_flow(self) -> bool {
        self.is_in(NetMask::FLOW)
    }
}

/// Set of network types (`NB_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct NetMask(pub u32);

impl NetMask {
    pub const NONE: NetMask = NetMask(0);
    pub const IP: NetMask = NetType::Ip4.mask().or(NetType::Ip6.mask());
    pub const VPN: NetMask = NetType::Vpn4.mask().or(NetType::Vpn6.mask());
    pub const ROA: NetMask = NetType::Roa4.mask().or(NetType::Roa6.mask());
    pub const FLOW: NetMask = NetType::Flow4.mask().or(NetType::Flow6.mask());
    /// Types whose routes have a destination.
    pub const DEST: NetMask = NetMask::IP
        .or(NetMask::VPN)
        .or(NetType::Ip6Sadr.mask())
        .or(NetType::Eth.mask())
        .or(NetType::Mpls.mask())
        .or(NetType::Evpn.mask());
    pub const ANY: NetMask = NetMask(!0);
    pub const fn or(self, o: NetMask) -> NetMask {
        NetMask(self.0 | o.0)
    }
}

/// A network, the key of a routing table.
///
/// Flowspec networks are behind `Rc` to keep this type small.
#[derive(Clone, PartialEq, Eq)]
pub enum NetAddr {
    Ip4 { prefix: Ip4, pxlen: u8 },
    Ip6 { prefix: Ip6, pxlen: u8 },
    Vpn4 { rd: Rd, prefix: Ip4, pxlen: u8 },
    Vpn6 { rd: Rd, prefix: Ip6, pxlen: u8 },
    Roa4 { prefix: Ip4, pxlen: u8, max_pxlen: u8, asn: u32 },
    Roa6 { prefix: Ip6, pxlen: u8, max_pxlen: u8, asn: u32 },
    Flow4(Rc<FlowSpec>),
    Flow6(Rc<FlowSpec>),
    Ip6Sadr(Box<SadrNet>),
    Eth { mac: MacAddr, vid: u16 },
    Mpls { label: u32 },
    Aspa { asn: u32 },
    Evpn(Rc<EvpnNet>),
    Neighbor { addr: IpAddr, ifindex: u32 },
}

/// Source-specific IPv6 network.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct SadrNet {
    pub dst: Ip6,
    pub dst_len: u8,
    pub src: Ip6,
    pub src_len: u8,
}

impl NetAddr {
    pub fn ip4(prefix: Ip4, pxlen: u8) -> NetAddr {
        NetAddr::Ip4 { prefix, pxlen }
    }
    pub fn ip6(prefix: Ip6, pxlen: u8) -> NetAddr {
        NetAddr::Ip6 { prefix, pxlen }
    }
    pub fn sadr(dst: Ip6, dst_len: u8, src: Ip6, src_len: u8) -> NetAddr {
        NetAddr::Ip6Sadr(Box::new(SadrNet { dst, dst_len, src, src_len }))
    }
    /// IPv4 or IPv6 network by the family of `a` (`net_fill_ipa`).
    pub fn from_ipa(a: IpAddr, pxlen: u8) -> NetAddr {
        if a.is_ip4() {
            NetAddr::ip4(a.to_ip4(), pxlen)
        } else {
            NetAddr::ip6(a.to_ip6(), pxlen)
        }
    }
    /// Host network of `a` (`net_fill_ip_host`).
    pub fn host(a: IpAddr) -> NetAddr {
        NetAddr::from_ipa(a, a.max_pxlen())
    }

    pub fn net_type(&self) -> NetType {
        match self {
            NetAddr::Ip4 { .. } => NetType::Ip4,
            NetAddr::Ip6 { .. } => NetType::Ip6,
            NetAddr::Vpn4 { .. } => NetType::Vpn4,
            NetAddr::Vpn6 { .. } => NetType::Vpn6,
            NetAddr::Roa4 { .. } => NetType::Roa4,
            NetAddr::Roa6 { .. } => NetType::Roa6,
            NetAddr::Flow4(_) => NetType::Flow4,
            NetAddr::Flow6(_) => NetType::Flow6,
            NetAddr::Ip6Sadr(_) => NetType::Ip6Sadr,
            NetAddr::Eth { .. } => NetType::Eth,
            NetAddr::Mpls { .. } => NetType::Mpls,
            NetAddr::Aspa { .. } => NetType::Aspa,
            NetAddr::Evpn(_) => NetType::Evpn,
            NetAddr::Neighbor { .. } => NetType::Neighbor,
        }
    }

    /// Prefix length as stored in `net_addr.pxlen`, including the fixed values
    /// used by types without a prefix.
    pub fn pxlen(&self) -> u8 {
        match self {
            NetAddr::Ip4 { pxlen, .. }
            | NetAddr::Ip6 { pxlen, .. }
            | NetAddr::Vpn4 { pxlen, .. }
            | NetAddr::Vpn6 { pxlen, .. }
            | NetAddr::Roa4 { pxlen, .. }
            | NetAddr::Roa6 { pxlen, .. } => *pxlen,
            NetAddr::Flow4(f) | NetAddr::Flow6(f) => f.pxlen,
            NetAddr::Ip6Sadr(n) => n.dst_len,
            NetAddr::Eth { .. } => 48,
            NetAddr::Mpls { .. } => 20,
            NetAddr::Aspa { .. } => 32,
            NetAddr::Evpn(e) => e.subtype(),
            NetAddr::Neighbor { .. } => 0,
        }
    }

    /// The (destination) prefix, or [`IpAddr::NONE`] for types without one.
    pub fn prefix(&self) -> IpAddr {
        match self {
            NetAddr::Ip4 { prefix, .. } | NetAddr::Vpn4 { prefix, .. } | NetAddr::Roa4 { prefix, .. } => {
                (*prefix).into()
            }
            NetAddr::Ip6 { prefix, .. } | NetAddr::Vpn6 { prefix, .. } | NetAddr::Roa6 { prefix, .. } => {
                (*prefix).into()
            }
            NetAddr::Flow4(f) | NetAddr::Flow6(f) => f.prefix,
            NetAddr::Ip6Sadr(n) => n.dst.into(),
            NetAddr::Neighbor { addr, .. } => *addr,
            NetAddr::Eth { .. } | NetAddr::Mpls { .. } | NetAddr::Aspa { .. } | NetAddr::Evpn(_) => {
                IpAddr::NONE
            }
        }
    }

    pub fn pxmask(&self) -> IpAddr {
        match self.family() {
            Some(true) => Ip4::mkmask(self.pxlen()).into(),
            Some(false) => Ip6::mkmask(self.pxlen()).into(),
            None => IpAddr::NONE,
        }
    }

    /// `Some(true)` for types based on IPv4 prefixes, `Some(false)` for IPv6
    /// ones, `None` for the rest.
    fn family(&self) -> Option<bool> {
        match self.net_type() {
            NetType::Ip4 | NetType::Vpn4 | NetType::Roa4 | NetType::Flow4 => Some(true),
            NetType::Ip6 | NetType::Vpn6 | NetType::Roa6 | NetType::Flow6 | NetType::Ip6Sadr => Some(false),
            _ => None,
        }
    }

    /// Route distinguisher, zero for types without it.
    pub fn rd(&self) -> Rd {
        match self {
            NetAddr::Vpn4 { rd, .. } | NetAddr::Vpn6 { rd, .. } => *rd,
            NetAddr::Evpn(e) => e.rd(),
            _ => Rd::NONE,
        }
    }

    /// Whether prefix lengths are in range and no host bits are set
    /// (`net_validate`).
    pub fn validate(&self) -> bool {
        let v4 = |p: Ip4, l: u8| l <= 32 && p.and(Ip4::mkmask(l).not()).is_zero();
        let v6 = |p: Ip6, l: u8| l <= 128 && p.and(Ip6::mkmask(l).not()).is_zero();
        match self {
            NetAddr::Ip4 { prefix, pxlen } | NetAddr::Vpn4 { prefix, pxlen, .. } => v4(*prefix, *pxlen),
            NetAddr::Ip6 { prefix, pxlen } | NetAddr::Vpn6 { prefix, pxlen, .. } => v6(*prefix, *pxlen),
            NetAddr::Roa4 { prefix, pxlen, max_pxlen, .. } => {
                v4(*prefix, *pxlen) && pxlen <= max_pxlen && *max_pxlen <= 32
            }
            NetAddr::Roa6 { prefix, pxlen, max_pxlen, .. } => {
                v6(*prefix, *pxlen) && pxlen <= max_pxlen && *max_pxlen <= 128
            }
            NetAddr::Flow4(f) => f.prefix.is_ip4() && v4(f.prefix.to_ip4(), f.pxlen),
            NetAddr::Flow6(f) => v6(f.prefix.to_ip6(), f.pxlen),
            NetAddr::Ip6Sadr(n) => v6(n.dst, n.dst_len) && v6(n.src, n.src_len),
            NetAddr::Eth { vid, .. } => *vid < 1 << 12,
            NetAddr::Mpls { label } => *label < 1 << 20,
            NetAddr::Aspa { asn } => *asn > 0,
            NetAddr::Evpn(_) => true,
            NetAddr::Neighbor { addr, .. } => !addr.is_zero(),
        }
    }

    /// Clear host bits of the prefix (`net_normalize`).
    pub fn normalize(&mut self) {
        match self {
            NetAddr::Ip4 { prefix, pxlen }
            | NetAddr::Vpn4 { prefix, pxlen, .. }
            | NetAddr::Roa4 { prefix, pxlen, .. } => *prefix = prefix.and(Ip4::mkmask(*pxlen)),
            NetAddr::Ip6 { prefix, pxlen }
            | NetAddr::Vpn6 { prefix, pxlen, .. }
            | NetAddr::Roa6 { prefix, pxlen, .. } => *prefix = prefix.and(Ip6::mkmask(*pxlen)),
            NetAddr::Ip6Sadr(n) => {
                n.dst = n.dst.and(Ip6::mkmask(n.dst_len));
                n.src = n.src.and(Ip6::mkmask(n.src_len));
            }
            _ => {}
        }
    }

    /// `net_classify`; the default route is a universe network.
    pub fn classify(&self) -> Classified {
        let p = self.prefix();
        match self.family() {
            Some(true) if p.to_ip4().is_zero() => Some((AddrClass::Host, Scope::Universe)),
            Some(false) if p.is_zero() => Some((AddrClass::Host, Scope::Universe)),
            Some(_) => p.classify(),
            None => Some((AddrClass::Host, Scope::Universe)),
        }
    }

    /// Whether the address is inside of the network (`ipa_in_netX`).
    pub fn contains(&self, a: IpAddr) -> bool {
        match self.family() {
            Some(true) => a.is_ip4() && a.to_ip4().in_net(self.prefix().to_ip4(), self.pxlen()),
            Some(false) => !a.is_ip4() && a.to_ip6().in_net(self.prefix().to_ip6(), self.pxlen()),
            None => false,
        }
    }

    /// Whether `self` is equal to or more specific than `n` (`net_in_netX`).
    pub fn is_in(&self, n: &NetAddr) -> bool {
        self.net_type() == n.net_type() && n.pxlen() <= self.pxlen() && n.contains(self.prefix())
    }
}

impl Hash for NetAddr {
    fn hash<H: Hasher>(&self, h: &mut H) {
        (self.net_type() as u8).hash(h);
        match self {
            NetAddr::Ip4 { prefix, pxlen } => (prefix, pxlen).hash(h),
            NetAddr::Ip6 { prefix, pxlen } => (prefix, pxlen).hash(h),
            NetAddr::Vpn4 { rd, prefix, pxlen } => (rd, prefix, pxlen).hash(h),
            NetAddr::Vpn6 { rd, prefix, pxlen } => (rd, prefix, pxlen).hash(h),
            NetAddr::Roa4 { prefix, pxlen, max_pxlen, asn } => (prefix, pxlen, max_pxlen, asn).hash(h),
            NetAddr::Roa6 { prefix, pxlen, max_pxlen, asn } => (prefix, pxlen, max_pxlen, asn).hash(h),
            NetAddr::Flow4(f) | NetAddr::Flow6(f) => f.hash(h),
            NetAddr::Ip6Sadr(n) => n.hash(h),
            NetAddr::Eth { mac, vid } => (mac, vid).hash(h),
            NetAddr::Mpls { label } => label.hash(h),
            NetAddr::Aspa { asn } => asn.hash(h),
            NetAddr::Evpn(e) => e.hash(h),
            NetAddr::Neighbor { addr, ifindex } => (addr, ifindex).hash(h),
        }
    }
}

/// Order of `net_compare`: by type, then by the most significant fields.
impl Ord for NetAddr {
    fn cmp(&self, o: &Self) -> Ordering {
        use NetAddr::*;
        match (self, o) {
            (Ip4 { prefix: a, pxlen: b }, Ip4 { prefix: c, pxlen: d }) => (a, b).cmp(&(c, d)),
            (Ip6 { prefix: a, pxlen: b }, Ip6 { prefix: c, pxlen: d }) => (a, b).cmp(&(c, d)),
            (Vpn4 { rd: r, prefix: a, pxlen: b }, Vpn4 { rd: s, prefix: c, pxlen: d }) => {
                (r, a, b).cmp(&(s, c, d))
            }
            (Vpn6 { rd: r, prefix: a, pxlen: b }, Vpn6 { rd: s, prefix: c, pxlen: d }) => {
                (r, a, b).cmp(&(s, c, d))
            }
            (
                Roa4 { prefix: a, pxlen: b, max_pxlen: m, asn: x },
                Roa4 { prefix: c, pxlen: d, max_pxlen: n, asn: y },
            ) => (a, b, m, x).cmp(&(c, d, n, y)),
            (
                Roa6 { prefix: a, pxlen: b, max_pxlen: m, asn: x },
                Roa6 { prefix: c, pxlen: d, max_pxlen: n, asn: y },
            ) => (a, b, m, x).cmp(&(c, d, n, y)),
            (Flow4(a), Flow4(b)) | (Flow6(a), Flow6(b)) => {
                let k = |f: &FlowSpec| (f.prefix, f.pxlen, f.data().len());
                k(a).cmp(&k(b)).then_with(|| a.data().cmp(b.data()))
            }
            (Ip6Sadr(a), Ip6Sadr(b)) => a.cmp(b),
            (Eth { mac: a, vid: b }, Eth { mac: c, vid: d }) => (b, a).cmp(&(d, c)),
            (Mpls { label: a }, Mpls { label: b }) => a.cmp(b),
            (Aspa { asn: a }, Aspa { asn: b }) => a.cmp(b),
            (Evpn(a), Evpn(b)) => a.cmp(b),
            (Neighbor { addr: a, ifindex: b }, Neighbor { addr: c, ifindex: d }) => (a, b).cmp(&(c, d)),
            _ => self.net_type().cmp(&o.net_type()),
        }
    }
}
impl PartialOrd for NetAddr {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl fmt::Display for NetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use NetAddr::*;
        let s = match self {
            Ip4 { prefix, pxlen } => format!("{prefix}/{pxlen}"),
            Ip6 { prefix, pxlen } => format!("{prefix}/{pxlen}"),
            Vpn4 { rd, prefix, pxlen } => format!("{rd} {prefix}/{pxlen}"),
            Vpn6 { rd, prefix, pxlen } => format!("{rd} {prefix}/{pxlen}"),
            Roa4 { prefix, pxlen, max_pxlen, asn } => format!("{prefix}/{pxlen}-{max_pxlen} AS{asn}"),
            Roa6 { prefix, pxlen, max_pxlen, asn } => format!("{prefix}/{pxlen}-{max_pxlen} AS{asn}"),
            Flow4(x) | Flow6(x) => x.to_string(),
            Ip6Sadr(n) => format!("{}/{} from {}/{}", n.dst, n.dst_len, n.src, n.src_len),
            Eth { mac, vid: 0 } => format!("{mac}"),
            Eth { mac, vid } => format!("{mac} vlan {vid}"),
            Mpls { label } => label.to_string(),
            Aspa { asn } => asn.to_string(),
            Evpn(e) => e.to_string(),
            Neighbor { addr, ifindex } => format!("{addr}%{ifindex}"),
        };
        f.pad(&s)
    }
}
impl fmt::Debug for NetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n4(s: &str, l: u8) -> NetAddr {
        NetAddr::ip4(Ip4::parse(s).unwrap(), l)
    }

    #[test]
    fn containment() {
        assert!(n4("10.1.0.0", 16).is_in(&n4("10.0.0.0", 8)));
        assert!(!n4("10.0.0.0", 8).is_in(&n4("10.1.0.0", 16)));
        assert!(n4("10.0.0.0", 8).contains(IpAddr::parse("10.2.3.4").unwrap()));
        assert!(!n4("0.0.0.0", 0).contains(IpAddr::parse("::1").unwrap()));
    }

    #[test]
    fn validity() {
        assert!(n4("10.0.0.0", 8).validate());
        assert!(!n4("10.0.0.1", 8).validate());
        assert!(!n4("10.0.0.0", 33).validate());
    }

    #[test]
    fn classes() {
        let host = |s| Some((AddrClass::Host, s));
        assert_eq!(n4("0.0.0.0", 0).classify(), host(Scope::Universe));
        assert_eq!(n4("10.0.0.0", 8).classify(), host(Scope::Site));
        assert_eq!(n4("0.1.0.0", 16).classify(), None);
        assert_eq!(NetAddr::ip6(Ip6::NONE, 0).classify(), host(Scope::Universe));
        assert_eq!(NetAddr::ip6(Ip6::parse("::ffff:0:0").unwrap(), 96).classify(), None);
        assert_eq!(NetAddr::Mpls { label: 5 }.classify(), host(Scope::Universe));
    }

    #[test]
    fn text() {
        let rd = Rd(10 << 32 | 20);
        let p6 = Ip6::parse("2001:db8::").unwrap();
        for (n, s) in [
            (NetAddr::Vpn4 { rd, prefix: Ip4(0x0a000000), pxlen: 8 }, "10:20 10.0.0.0/8"),
            (
                NetAddr::Roa6 { prefix: p6, pxlen: 32, max_pxlen: 48, asn: 65000 },
                "2001:db8::/32-48 AS65000",
            ),
            (NetAddr::sadr(p6, 32, Ip6::NONE, 0), "2001:db8::/32 from ::/0"),
            (NetAddr::Eth { mac: MacAddr([0, 1, 2, 3, 4, 0xff]), vid: 0 }, "00:01:02:03:04:ff"),
            (NetAddr::Eth { mac: MacAddr([0, 1, 2, 3, 4, 0xff]), vid: 7 }, "00:01:02:03:04:ff vlan 7"),
            (NetAddr::Aspa { asn: 5 }, "5"),
            (NetAddr::Neighbor { addr: Ip4(0x0a000001).into(), ifindex: 3 }, "10.0.0.1%3"),
        ] {
            assert_eq!(n.to_string(), s);
        }
    }

    #[test]
    fn size_stays_small() {
        assert!(std::mem::size_of::<NetAddr>() <= 40);
    }
}
