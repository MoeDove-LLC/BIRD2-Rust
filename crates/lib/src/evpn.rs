//! MAC addresses, Ethernet segment identifiers and EVPN networks (`lib/evpn.[ch]`).

use crate::bytes::Hex;
use crate::ip::{IpAddr, Rd};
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

/// EVPN network. Variant order equals the order of `NET_EVPN_*` subtypes, so
/// the derived ordering sorts by subtype first.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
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
            EvpnNet::Raw { subtype, .. } => *subtype,
        }
    }
    pub fn rd(&self) -> Rd {
        match self {
            EvpnNet::Ead { rd, .. }
            | EvpnNet::Mac { rd, .. }
            | EvpnNet::Imet { rd, .. }
            | EvpnNet::Es { rd, .. }
            | EvpnNet::Raw { rd, .. } => *rd,
        }
    }
    pub fn tag(&self) -> u32 {
        match self {
            EvpnNet::Ead { tag, .. } | EvpnNet::Mac { tag, .. } | EvpnNet::Imet { tag, .. } => *tag,
            EvpnNet::Es { .. } | EvpnNet::Raw { .. } => 0,
        }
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
            EvpnNet::Raw { subtype, rd, data } => write!(f, "evpn type {subtype} {rd} {}", Hex(data)),
        }
    }
}
