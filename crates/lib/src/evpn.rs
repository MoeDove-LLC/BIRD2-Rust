//! MAC addresses, Ethernet segment identifiers and EVPN networks (`lib/evpn.[ch]`).

use crate::bytes::Hex;
use crate::ip::{IpAddr, Rd};
use std::cmp::Ordering;
use std::fmt;

pub const EVPN_TAG_MAX: u32 = 0xffff_ffff;
pub const EVPN_VNI_MAX: u32 = 0x00ff_ffff;
pub const EVPN_VID_MAX: u32 = 0xfff;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const NONE: MacAddr = MacAddr([0; 6]);
    pub fn is_zero(self) -> bool {
        self == Self::NONE
    }
    pub fn is_unicast(self) -> bool {
        self.0[0] & 1 == 0
    }
    pub fn to_u64(self) -> u64 {
        self.0.iter().fold(0, |a, b| a << 8 | *b as u64)
    }
    pub fn from_u64(v: u64) -> MacAddr {
        let b = v.to_be_bytes();
        MacAddr(b[2..].try_into().unwrap())
    }
}

/// Ethernet segment identifier; octet 0 is the type.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct EvpnEsi(pub [u8; 10]);

impl EvpnEsi {
    pub const NONE: EvpnEsi = EvpnEsi([0; 10]);
    pub fn is_zero(self) -> bool {
        self == Self::NONE
    }
    pub fn kind(self) -> u8 {
        self.0[0]
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Hex(&self.0).fmt(f)
    }
}
impl fmt::Display for EvpnEsi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Hex(&self.0).fmt(f)
    }
}
impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
impl fmt::Debug for EvpnEsi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// EVPN network.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum EvpnNet {
    Ead {
        rd: Rd,
        tag: u32,
        esi: EvpnEsi,
    },
    /// `ip` is `None` for a MAC-only route.
    Mac {
        rd: Rd,
        tag: u32,
        mac: MacAddr,
        ip: Option<IpAddr>,
    },
    Imet {
        rd: Rd,
        tag: u32,
        rtr: IpAddr,
    },
    Es {
        rd: Rd,
        esi: EvpnEsi,
        rtr: IpAddr,
    },
    /// IP prefix, RFC 9136. BIRD 2.20 has no such type and keeps it as `Raw`.
    Prefix {
        rd: Rd,
        tag: u32,
        prefix: IpAddr,
        pxlen: u8,
    },
    /// Route type unknown to us, kept as an opaque value.
    Raw {
        subtype: u8,
        rd: Rd,
        data: Box<[u8]>,
    },
}

impl EvpnNet {
    pub fn subtype(&self) -> u8 {
        match self {
            EvpnNet::Ead { .. } => 1,
            EvpnNet::Mac { .. } => 2,
            EvpnNet::Imet { .. } => 3,
            EvpnNet::Es { .. } => 4,
            EvpnNet::Prefix { .. } => 5,
            EvpnNet::Raw { subtype, .. } => *subtype,
        }
    }
    /// See [`NetAddr::order_hash`](crate::NetAddr::order_hash). The original
    /// hashes the structure in memory as native words.
    pub(crate) fn order_hash(&self) -> u32 {
        let rd = self.rd().0;
        let mut h = 0x0010_47d5_4778_bcaf;
        let mut mix = |v: u64| h = 0xb38b_c09a_6120_2731_u64.wrapping_mul(h).wrapping_add(v);
        for w in [self.tag(), (rd >> 32) as u32, rd as u32] {
            mix(w as u64);
        }
        let mut bytes = |b: &[u8]| {
            let mut words = b.chunks_exact(4);
            for w in &mut words {
                mix(u32::from_ne_bytes([w[0], w[1], w[2], w[3]]) as u64);
            }
            for b in words.remainder() {
                // `char` has a sign on x86, but not on ARM.
                mix(*b as std::ffi::c_char as u64);
            }
        };
        let (mac, esi, ip) = match self {
            EvpnNet::Ead { esi, .. } => (None, Some(esi), None),
            EvpnNet::Mac { mac, ip, .. } => (Some(mac), None, *ip),
            EvpnNet::Imet { rtr, .. } => (None, None, Some(*rtr)),
            EvpnNet::Es { esi, rtr, .. } => (None, Some(esi), Some(*rtr)),
            EvpnNet::Prefix { prefix, pxlen, .. } => {
                bytes(&[*pxlen]);
                (None, None, Some(*prefix))
            }
            EvpnNet::Raw { data, .. } => {
                bytes(data);
                (None, None, None)
            }
        };
        if let Some(MacAddr(m)) = mac {
            bytes(&[m[0], m[1], m[2], m[3], m[4], m[5], 0, 0]);
        }
        if let Some(EvpnEsi(e)) = esi {
            let mut padded = [0; 16];
            padded[..10].copy_from_slice(e);
            bytes(&padded);
        }
        for w in ip.into_iter().flat_map(|a| a.to_ip6().words()) {
            bytes(&w.to_ne_bytes());
        }
        crate::net::fold(h)
    }
    pub fn rd(&self) -> Rd {
        match self {
            EvpnNet::Ead { rd, .. }
            | EvpnNet::Mac { rd, .. }
            | EvpnNet::Imet { rd, .. }
            | EvpnNet::Es { rd, .. }
            | EvpnNet::Prefix { rd, .. }
            | EvpnNet::Raw { rd, .. } => *rd,
        }
    }
    pub fn tag(&self) -> u32 {
        match self {
            EvpnNet::Ead { tag, .. }
            | EvpnNet::Mac { tag, .. }
            | EvpnNet::Imet { tag, .. }
            | EvpnNet::Prefix { tag, .. } => *tag,
            EvpnNet::Es { .. } | EvpnNet::Raw { .. } => 0,
        }
    }
}

/// Order of `net_compare_evpn`: subtype, RD, tag, length and then the
/// remaining data.
impl Ord for EvpnNet {
    fn cmp(&self, o: &Self) -> Ordering {
        use EvpnNet::*;
        let head = |n: &EvpnNet| (n.subtype(), n.rd(), n.tag());
        head(self).cmp(&head(o)).then_with(|| match (self, o) {
            (Ead { esi: a, .. }, Ead { esi: b, .. }) => a.cmp(b),
            (Mac { mac: a, ip: i, .. }, Mac { mac: b, ip: j, .. }) => {
                (i.is_some(), a, i).cmp(&(j.is_some(), b, j))
            }
            (Imet { rtr: a, .. }, Imet { rtr: b, .. }) => a.cmp(b),
            (Es { esi: a, rtr: i, .. }, Es { esi: b, rtr: j, .. }) => (a, i).cmp(&(b, j)),
            (Prefix { prefix: a, pxlen: i, .. }, Prefix { prefix: b, pxlen: j, .. }) => (a, i).cmp(&(b, j)),
            (Raw { data: a, .. }, Raw { data: b, .. }) => (a.len(), a).cmp(&(b.len(), b)),
            // Equal subtypes mean equal variants, unless `Raw` is misused for a
            // known type.
            (Raw { .. }, _) => Ordering::Greater,
            _ => Ordering::Less,
        })
    }
}
impl PartialOrd for EvpnNet {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl fmt::Display for EvpnNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvpnNet::Ead { rd, tag, esi } => write!(f, "evpn ead {rd} {tag} {esi}"),
            EvpnNet::Mac { rd, tag, mac, ip: None } => write!(f, "evpn mac {rd} {tag} {mac} *"),
            EvpnNet::Mac { rd, tag, mac, ip: Some(ip) } => write!(f, "evpn mac {rd} {tag} {mac} {ip}"),
            EvpnNet::Imet { rd, tag, rtr } => write!(f, "evpn imet {rd} {tag} {rtr}"),
            EvpnNet::Es { rd, esi, rtr } => write!(f, "evpn es {rd} {esi} {rtr}"),
            EvpnNet::Prefix { rd, tag, prefix, pxlen } => {
                write!(f, "evpn prefix {rd} {tag} {prefix}/{pxlen}")
            }
            EvpnNet::Raw { subtype, rd, data } => write!(f, "evpn type {subtype} {rd} {}", Hex(data)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RD: Rd = Rd(10 << 32 | 20);
    const MAC: MacAddr = MacAddr([0, 0x11, 0x22, 0x33, 0x44, 0x55]);

    #[test]
    fn text() {
        let ip = IpAddr::parse("10.0.0.1").unwrap();
        let esi = EvpnEsi([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        for (n, s) in [
            (EvpnNet::Ead { rd: RD, tag: 5, esi }, "evpn ead 10:20 5 00:01:02:03:04:05:06:07:08:09"),
            (EvpnNet::Mac { rd: RD, tag: 0, mac: MAC, ip: None }, "evpn mac 10:20 0 00:11:22:33:44:55 *"),
            (
                EvpnNet::Mac { rd: RD, tag: 0, mac: MAC, ip: Some(ip) },
                "evpn mac 10:20 0 00:11:22:33:44:55 10.0.0.1",
            ),
            (EvpnNet::Imet { rd: RD, tag: 7, rtr: ip }, "evpn imet 10:20 7 10.0.0.1"),
            (EvpnNet::Es { rd: RD, esi, rtr: ip }, "evpn es 10:20 00:01:02:03:04:05:06:07:08:09 10.0.0.1"),
            (EvpnNet::Prefix { rd: RD, tag: 7, prefix: ip, pxlen: 32 }, "evpn prefix 10:20 7 10.0.0.1/32"),
            (EvpnNet::Raw { subtype: 9, rd: Rd::NONE, data: [1, 2].into() }, "evpn type 9 0:0 01:02"),
        ] {
            assert_eq!(n.to_string(), s);
        }
    }

    #[test]
    fn order() {
        let ip = IpAddr::parse("10.0.0.1");
        let low = MacAddr([0; 6]);
        let v = [
            EvpnNet::Raw { subtype: 0, rd: Rd::NONE, data: [9].into() },
            EvpnNet::Mac { rd: RD, tag: 0, mac: MAC, ip: None },
            EvpnNet::Mac { rd: RD, tag: 0, mac: low, ip },
            EvpnNet::Mac { rd: RD, tag: 0, mac: MAC, ip },
            EvpnNet::Mac { rd: RD, tag: 1, mac: low, ip: None },
            EvpnNet::Prefix { rd: RD, tag: 0, prefix: ip.unwrap(), pxlen: 31 },
            EvpnNet::Prefix { rd: RD, tag: 0, prefix: ip.unwrap(), pxlen: 32 },
            EvpnNet::Prefix { rd: RD, tag: 1, prefix: IpAddr::NONE, pxlen: 0 },
            EvpnNet::Raw { subtype: 6, rd: Rd::NONE, data: [9].into() },
            EvpnNet::Raw { subtype: 6, rd: Rd::NONE, data: [1, 2].into() },
        ];
        assert!(v.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn mac_numbers() {
        assert_eq!(MAC.to_u64(), 0x1122334455);
        assert_eq!(MacAddr::from_u64(0x1122334455), MAC);
    }
}
