//! Network addresses of all types carried by routing tables (`lib/net.[ch]`).

use crate::evpn::{EvpnNet, MacAddr};
use crate::flowspec::FlowSpec;
use crate::ip::*;
use crate::digits::Short;
use std::cmp::Ordering;
use std::fmt::{self, Write};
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

/// The only limit of label stacks, in configuration, received routes and next hops. BIRD 2.20 has 8
/// (`MPLS_MAX_LABEL_STACK`); the kernel accepts 30.
pub const MAX_LABEL_STACK: usize = 16;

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
    /// Tables queried by `roa_check` or `aspa_check` in policy.
    pub const fn is_validation(self) -> bool {
        self.is_roa() || matches!(self, NetType::Aspa)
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
/// Large networks are behind `Rc` to keep this type small: every network of a table has one.
#[derive(Clone, PartialEq, Eq)]
pub enum NetAddr {
    Ip4 { prefix: Ip4, pxlen: u8 },
    Ip6 { prefix: Ip6, pxlen: u8 },
    Vpn4 { rd: Rd, prefix: Ip4, pxlen: u8 },
    Vpn6(Rc<Vpn6Net>),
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

/// IPv6 network of a VPN.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Vpn6Net {
    pub rd: Rd,
    pub prefix: Ip6,
    pub pxlen: u8,
}

/// Source-specific IPv6 network.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct SadrNet {
    pub dst: Ip6,
    pub dst_len: u8,
    pub src: Ip6,
    pub src_len: u8,
}

// Hash functions of the original

const HASH_PARAM: u32 = 2_902_958_171;

fn hash_u32(v: u32) -> u32 {
    v.wrapping_mul(HASH_PARAM)
}
fn mix(acc: u64, v: u32) -> u64 {
    acc.wrapping_add(v as u64).wrapping_mul(HASH_PARAM as u64)
}
fn mix_ip6(a: Ip6) -> u64 {
    a.words().into_iter().fold(0, mix)
}
pub(crate) fn fold(h: u64) -> u32 {
    h as u32 ^ (h >> 32) as u32
}

impl NetAddr {
    pub fn ip4(prefix: Ip4, pxlen: u8) -> NetAddr {
        NetAddr::Ip4 { prefix, pxlen }
    }
    pub fn ip6(prefix: Ip6, pxlen: u8) -> NetAddr {
        NetAddr::Ip6 { prefix, pxlen }
    }
    pub fn vpn6(rd: Rd, prefix: Ip6, pxlen: u8) -> NetAddr {
        NetAddr::Vpn6(Rc::new(Vpn6Net { rd, prefix, pxlen }))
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

    /// Hash which gives the order of networks in the output of the original
    /// (`net_hash`). It is easy to find networks with the same value, so it
    /// must not be used where that would do harm.
    pub fn order_hash(&self) -> u32 {
        let px = |h: u32, pxlen: u8| h ^ (pxlen as u32) << 26;
        // The length is a signed number there.
        let vpn = |h: u64, pxlen: u8, rd: &Rd| {
            fold(mix(mix(h ^ ((pxlen as i32) << 26) as u64, rd.0 as u32), (rd.0 >> 32) as u32))
        };
        match self {
            NetAddr::Ip4 { prefix, pxlen } | NetAddr::Roa4 { prefix, pxlen, .. } => px(hash_u32(prefix.0), *pxlen),
            NetAddr::Ip6 { prefix, pxlen } | NetAddr::Roa6 { prefix, pxlen, .. } => px(fold(mix_ip6(*prefix)), *pxlen),
            NetAddr::Vpn4 { rd, prefix, pxlen } => vpn(mix(0, prefix.0), *pxlen, rd),
            NetAddr::Vpn6(n) => vpn(mix_ip6(n.prefix), n.pxlen, &n.rd),
            NetAddr::Flow4(f) => px(hash_u32(f.prefix.to_ip4().0), f.pxlen),
            NetAddr::Flow6(f) => px(fold(mix_ip6(f.prefix.to_ip6())), f.pxlen),
            NetAddr::Ip6Sadr(n) => px(fold(mix_ip6(n.dst)), n.dst_len),
            NetAddr::Eth { mac, vid } => {
                let m = mac.0;
                let hi = u32::from(m[4]) | u32::from(m[5]) << 8 | u32::from(*vid) << 16;
                fold(mix(mix(0, u32::from_le_bytes([m[0], m[1], m[2], m[3]])), hi))
            }
            NetAddr::Mpls { label } => hash_u32(*label),
            NetAddr::Aspa { asn } => hash_u32(*asn),
            NetAddr::Evpn(e) => e.order_hash(),
            NetAddr::Neighbor { addr, ifindex } => fold(mix_ip6(addr.to_ip6())) ^ hash_u32(*ifindex),
        }
    }

    #[inline]
    pub fn net_type(&self) -> NetType {
        match self {
            NetAddr::Ip4 { .. } => NetType::Ip4,
            NetAddr::Ip6 { .. } => NetType::Ip6,
            NetAddr::Vpn4 { .. } => NetType::Vpn4,
            NetAddr::Vpn6(_) => NetType::Vpn6,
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
    #[inline]
    pub fn pxlen(&self) -> u8 {
        match self {
            NetAddr::Ip4 { pxlen, .. }
            | NetAddr::Ip6 { pxlen, .. }
            | NetAddr::Vpn4 { pxlen, .. }
            | NetAddr::Roa4 { pxlen, .. }
            | NetAddr::Roa6 { pxlen, .. } => *pxlen,
            NetAddr::Vpn6(n) => n.pxlen,
            NetAddr::Flow4(f) | NetAddr::Flow6(f) => f.pxlen,
            NetAddr::Ip6Sadr(n) => n.dst_len,
            NetAddr::Eth { .. } => 48,
            NetAddr::Mpls { .. } => 20,
            NetAddr::Aspa { .. } => 32,
            NetAddr::Evpn(e) => e.subtype(),
            NetAddr::Neighbor { .. } => 0,
        }
    }

    /// Are the networks equal, except for the AS number and the maximum length of ROA and for
    /// the source of source-specific networks?
    #[inline]
    pub fn has_prefix_of(&self, o: &NetAddr) -> bool {
        match (self, o) {
            (NetAddr::Roa4 { prefix: a, pxlen: m, .. }, NetAddr::Roa4 { prefix: b, pxlen: n, .. }) => a == b && m == n,
            (NetAddr::Roa6 { prefix: a, pxlen: m, .. }, NetAddr::Roa6 { prefix: b, pxlen: n, .. }) => a == b && m == n,
            (NetAddr::Ip6Sadr(a), NetAddr::Ip6Sadr(b)) => (a.dst, a.dst_len) == (b.dst, b.dst_len),
            _ => self == o,
        }
    }

    /// The (destination) prefix, or [`IpAddr::NONE`] for types without one.
    #[inline]
    pub fn prefix(&self) -> IpAddr {
        match self {
            NetAddr::Ip4 { prefix, .. } | NetAddr::Vpn4 { prefix, .. } | NetAddr::Roa4 { prefix, .. } => {
                (*prefix).into()
            }
            NetAddr::Ip6 { prefix, .. } | NetAddr::Roa6 { prefix, .. } => (*prefix).into(),
            NetAddr::Vpn6(n) => n.prefix.into(),
            NetAddr::Flow4(f) | NetAddr::Flow6(f) => f.prefix,
            NetAddr::Ip6Sadr(n) => n.dst.into(),
            NetAddr::Neighbor { addr, .. } => *addr,
            NetAddr::Eth { .. } | NetAddr::Mpls { .. } | NetAddr::Aspa { .. } | NetAddr::Evpn(_) => {
                IpAddr::NONE
            }
        }
    }

    /// The (destination) prefix as an IP network, `None` for types without one and for
    /// flowspec rules about any destination.
    pub fn ip_net(&self) -> Option<NetAddr> {
        match self {
            NetAddr::Flow4(f) | NetAddr::Flow6(f) => f.dst_net(),
            _ => self.family().map(|_| NetAddr::from_ipa(self.prefix(), self.pxlen())),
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
            NetAddr::Vpn4 { rd, .. } => *rd,
            NetAddr::Vpn6(n) => n.rd,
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
            NetAddr::Ip6 { prefix, pxlen } => v6(*prefix, *pxlen),
            NetAddr::Vpn6(n) => v6(n.prefix, n.pxlen),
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
            NetAddr::Ip6 { prefix, pxlen } | NetAddr::Roa6 { prefix, pxlen, .. } => {
                *prefix = prefix.and(Ip6::mkmask(*pxlen))
            }
            NetAddr::Vpn6(n) => {
                let n = Rc::make_mut(n);
                n.prefix = n.prefix.and(Ip6::mkmask(n.pxlen));
            }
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
    #[inline]
    pub fn is_in(&self, n: &NetAddr) -> bool {
        if let (NetAddr::Ip4 { prefix, pxlen }, NetAddr::Ip4 { prefix: p, pxlen: len }) = (self, n) {
            return len <= pxlen && (prefix.0 ^ p.0).checked_shr(32 - *len as u32).unwrap_or(0) == 0;
        }
        self.net_type() == n.net_type() && n.pxlen() <= self.pxlen() && n.contains(self.prefix())
    }
}

impl Hash for NetAddr {
    #[inline]
    fn hash<H: Hasher>(&self, h: &mut H) {
        // Tables consist mostly of these, so as few numbers as possible are hashed.
        let head = |pxlen: u8| (self.net_type() as u64) << 40 | (pxlen as u64) << 32;
        match self {
            NetAddr::Ip4 { prefix, pxlen } => h.write_u64(head(*pxlen) | prefix.0 as u64),
            NetAddr::Ip6 { prefix, pxlen } => {
                h.write_u128(prefix.to_u128());
                h.write_u64(head(*pxlen));
            }
            _ => self.hash_other(h),
        }
    }
}
impl NetAddr {
    fn hash_other<H: Hasher>(&self, h: &mut H) {
        (self.net_type() as u8).hash(h);
        match self {
            NetAddr::Ip4 { .. } | NetAddr::Ip6 { .. } => {}
            NetAddr::Vpn4 { rd, prefix, pxlen } => (rd, prefix, pxlen).hash(h),
            NetAddr::Vpn6(n) => n.hash(h),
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
            (Vpn6(a), Vpn6(b)) => a.cmp(b),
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

impl NetAddr {
    /// Text of the most usual networks.
    fn ip_text(&self) -> Option<Short<43>> {
        let mut s = Short::new();
        match self {
            NetAddr::Ip4 { prefix, .. } => prefix.write(&mut s),
            NetAddr::Ip6 { prefix, .. } => prefix.write(&mut s),
            _ => return None,
        }
        s.push(b'/');
        s.push_num(self.pxlen().into());
        Some(s)
    }
    /// Append the text, as `write!` does.
    pub fn push_to(&self, out: &mut String) {
        match self.ip_text() {
            Some(s) => out.push_str(s.as_str()),
            None => {
                let _ = write!(out, "{self}");
            }
        }
    }
}
impl fmt::Display for NetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use NetAddr::*;
        if let Some(s) = self.ip_text() {
            return f.pad(s.as_str());
        }
        let s = match self {
            Ip4 { prefix, pxlen } => format!("{prefix}/{pxlen}"),
            Ip6 { prefix, pxlen } => format!("{prefix}/{pxlen}"),
            Vpn4 { rd, prefix, pxlen } => format!("{rd} {prefix}/{pxlen}"),
            Vpn6(n) => format!("{} {}/{}", n.rd, n.prefix, n.pxlen),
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

    /// Values computed by a program made from the headers of the original.
    #[test]
    fn order_hashes() {
        let ip4 = Ip4::parse("10.1.2.0").unwrap();
        let host = Ip4::parse("192.0.2.1").unwrap();
        let a = Ip6::build(0x2001_0db8, 0x0001_0002, 0, 0);
        let b = Ip6::build(0xfe80_0000, 0x1234_5678, 0x9abc_def0, 0x89ab_cdef);
        let rd = Rd(0x0002_0001_89ab_cdef);
        let mac = MacAddr([0x02, 0x11, 0x22, 0x33, 0xf4, 0xf5]);
        let esi = crate::EvpnEsi([1, 2, 3, 4, 5, 6, 7, 8, 0xf9, 0xfa]);
        let evpn = |n| NetAddr::Evpn(Rc::new(n));
        let tag = 77;
        let nets = [
            (NetAddr::ip4(ip4, 24), 0x5d9b_b600),
            (NetAddr::ip4(host, 32), 0x7c48_565b),
            (NetAddr::ip6(a, 64), 0x323e_27e8),
            (NetAddr::ip6(b, 128), 0xdddf_0c52),
            (NetAddr::Vpn4 { rd, prefix: ip4, pxlen: 24 }, 0xdec0_d3a6),
            (NetAddr::Vpn4 { rd, prefix: host, pxlen: 32 }, 0x59e1_72ab),
            (NetAddr::vpn6(rd, a, 48), 0xc4ed_1b9d),
            (NetAddr::vpn6(rd, b, 100), 0x9131_aa03),
            (NetAddr::Roa4 { prefix: ip4, pxlen: 24, max_pxlen: 28, asn: 65000 }, 0x5d9b_b600),
            (NetAddr::Roa6 { prefix: a, pxlen: 48, max_pxlen: 64, asn: 65000 }, 0xf23e_27e8),
            (NetAddr::sadr(a, 64, b, 128), 0x323e_27e8),
            (NetAddr::Eth { mac, vid: 0x0f23 }, 0x1776_f755),
            (NetAddr::Mpls { label: 1000 }, 0xe5ca_6378),
            (NetAddr::Aspa { asn: 65000 }, 0x5863_4178),
            (NetAddr::Neighbor { addr: IpAddr(b), ifindex: 7 }, 0x66ea_6e2f),
            (NetAddr::Neighbor { addr: ip4.into(), ifindex: 7 }, 0xad79_64c1),
            (evpn(EvpnNet::Ead { rd, tag, esi }), 0x39d4_6e72),
            (evpn(EvpnNet::Mac { rd, tag, mac, ip: None }), 0x8ba4_408b),
            (evpn(EvpnNet::Mac { rd, tag, mac, ip: Some(ip4.into()) }), 0x3e11_6bff),
            (evpn(EvpnNet::Imet { rd, tag, rtr: IpAddr(b) }), 0x6e66_7eca),
            (evpn(EvpnNet::Es { rd, esi, rtr: IpAddr(b) }), 0xb8ee_9037),
            (evpn(EvpnNet::Raw { subtype: 9, rd, data: Box::new([1, 2, 0x83, 0x84, 0x85, 6]) }), 0x1168_5a47),
        ];
        for (n, h) in nets {
            assert_eq!(n.order_hash(), h, "{n}: {:#x}", n.order_hash());
        }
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
            (NetAddr::Roa6 { prefix: p6, pxlen: 32, max_pxlen: 48, asn: 65000 }, "2001:db8::/32-48 AS65000"),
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
    fn networks_with_the_same_prefix() {
        let p6 = Ip6::parse("2001:db8::").unwrap();
        let roa4 = |p, pxlen, max_pxlen, asn| NetAddr::Roa4 { prefix: Ip4(p), pxlen, max_pxlen, asn };
        let roa6 = |pxlen, max_pxlen, asn| NetAddr::Roa6 { prefix: p6, pxlen, max_pxlen, asn };
        let vpn = |rd| NetAddr::Vpn4 { rd: Rd(rd), prefix: Ip4(1 << 24), pxlen: 8 };
        for (a, b, same) in [
            (roa4(1 << 24, 8, 8, 1), roa4(1 << 24, 8, 24, 2), true),
            (roa4(1 << 24, 8, 8, 1), roa4(1 << 24, 9, 8, 1), false),
            (roa4(1 << 24, 8, 8, 1), roa4(2 << 24, 8, 8, 1), false),
            (roa6(32, 48, 1), roa6(32, 32, 0), true),
            (roa6(32, 48, 1), roa6(33, 48, 1), false),
            (roa4(0, 0, 0, 0), NetAddr::Roa6 { prefix: Ip6::NONE, pxlen: 0, max_pxlen: 0, asn: 0 }, false),
            (NetAddr::sadr(p6, 32, Ip6::NONE, 0), NetAddr::sadr(p6, 32, p6, 32), true),
            (NetAddr::sadr(p6, 32, Ip6::NONE, 0), NetAddr::sadr(p6, 48, Ip6::NONE, 0), false),
            (vpn(1), vpn(1), true),
            (vpn(1), vpn(2), false),
        ] {
            assert_eq!((a.has_prefix_of(&b), b.has_prefix_of(&a)), (same, same), "{a} {b}");
        }
    }

    #[test]
    fn size_stays_small() {
        assert_eq!(std::mem::size_of::<NetAddr>(), 24);
    }
}
