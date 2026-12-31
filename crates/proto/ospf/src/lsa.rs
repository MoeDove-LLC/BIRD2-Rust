//! Link state advertisements: types, header, checksum and comparison
//! (`lsalib.c`).
//!
//! Bodies are kept in network byte order as [`LsaBody`], so flooding needs no
//! conversion and an LSA is shared by the database and by packets.

use bird_core::lib::list::SharedBytes;
use bird_core::prelude::*;
use std::cmp::Ordering;

pub const LSA_MAXAGE: u16 = 3600;
pub const LSA_CHECKAGE: u16 = 300;
pub const LSA_MAXAGEDIFF: u16 = 900;
pub const LSA_ZEROSEQNO: i32 = i32::MIN;
/// The first instance of an LSA.
#[cfg(test)]
pub const LSA_INITSEQNO: i32 = LSA_ZEROSEQNO + 1;
pub const LSA_MAXSEQNO: i32 = i32::MAX;
/// Metric of unreachable destinations.
pub const LSINFINITY: u32 = 0xff_ffff;
pub const LSA_METRIC_MASK: u32 = 0xff_ffff;
pub const LSA_OPTIONS_MASK: u32 = 0xff_ffff;
/// External metric of type 2.
pub const LSA_EXT2_EBIT: u32 = 0x8000_0000;
pub const LSA_EXT3_EBIT: u32 = 0x0400_0000;
pub const LSA_EXT3_FBIT: u32 = 0x0200_0000;
pub const LSA_EXT3_TBIT: u32 = 0x0100_0000;

/// TLVs of Grace-LSAs.
pub const LSA_GR_PERIOD: u16 = 1;
pub const LSA_GR_REASON: u16 = 2;
pub const LSA_GR_ADDRESS: u16 = 3;
/// TLV with capabilities in router information LSAs.
pub const LSA_RI_RIC: u16 = 1;

/// Body of an LSA without the header, in network byte order.
pub type LsaBody = SharedBytes;

/// Type of an LSA in the numbering of OSPFv3, which is used for both versions
/// (`LSA_T_*`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default)]
pub struct LsaType(pub u16);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum LsaScope {
    Link = 0,
    Area = 1,
    As = 2,
    Reserved = 3,
}

const LSA_UBIT: u16 = 0x8000;
const LSA_SCOPE_MASK: u16 = 0x6000;

/// Opaque types of OSPFv2 with their functions; others have that of `OPAQUE_*`.
const OPAQUE_TYPES: [(u8, u16); 5] = [(1, 0x000A), (3, 0x000B), (4, 0x000C), (7, 0x1FF7), (8, 0x1FF8)];

impl LsaType {
    pub const RT: LsaType = LsaType(0x2001);
    pub const NET: LsaType = LsaType(0x2002);
    pub const SUM_NET: LsaType = LsaType(0x2003);
    pub const SUM_RT: LsaType = LsaType(0x2004);
    pub const EXT: LsaType = LsaType(0x4005);
    pub const NSSA: LsaType = LsaType(0x2007);
    pub const LINK: LsaType = LsaType(0x0008);
    pub const PREFIX: LsaType = LsaType(0x2009);
    pub const GR: LsaType = LsaType(0x000B);
    pub const RI_LINK: LsaType = LsaType(0x800C);
    pub const RI_AREA: LsaType = LsaType(0xA00C);
    pub const RI_AS: LsaType = LsaType(0xC00C);
    /// Traffic engineering (RFC 3630, RFC 4203). OSPFv3 has the number for an LSA with the same meaning.
    pub const TE_LINK: LsaType = LsaType(0x800A);
    pub const TE_AREA: LsaType = LsaType(0xA00A);
    /// Attributes of prefixes and links (RFC 7684), only in OSPFv2. The numbers are not used by OSPFv3.
    pub const EXT_PREFIX_AREA: LsaType = LsaType(0xBFF7);
    pub const EXT_PREFIX_AS: LsaType = LsaType(0xDFF7);
    pub const EXT_LINK_AREA: LsaType = LsaType(0xBFF8);
    pub const OPAQUE_LINK: LsaType = LsaType(0x9FFF);
    pub const OPAQUE_AREA: LsaType = LsaType(0xBFFF);
    pub const OPAQUE_AS: LsaType = LsaType(0xDFFF);

    pub fn function(self) -> u16 {
        self.0 & 0x1fff
    }
    pub fn scope(self) -> LsaScope {
        match self.0 & LSA_SCOPE_MASK {
            0x0000 => LsaScope::Link,
            0x2000 => LsaScope::Area,
            0x4000 => LsaScope::As,
            _ => LsaScope::Reserved,
        }
    }
    /// LSAs with topology and routes, which must not change during a graceful
    /// restart.
    pub fn is_topology(self) -> bool {
        self.function() <= LsaType::NSSA.function()
    }
    /// Does the calculation of routes use such LSAs? Others are just stored and flooded: opaque
    /// ones, those about routers and restarts, and unknown types.
    pub fn affects_routes(self) -> bool {
        const USED: [LsaType; 8] = [
            LsaType::RT,
            LsaType::NET,
            LsaType::SUM_NET,
            LsaType::SUM_RT,
            LsaType::EXT,
            LsaType::NSSA,
            LsaType::LINK,
            LsaType::PREFIX,
        ];
        USED.contains(&self)
    }
    /// Is it an opaque LSA in OSPFv2? (`lsa_is_opaque`)
    pub fn is_opaque(self) -> bool {
        self.opaque_type() != 0 || self.function() == Self::OPAQUE_LINK.function()
    }
    /// Opaque type in OSPFv2, zero when unknown (`lsa_get_opaque_type`).
    pub fn opaque_type(self) -> u8 {
        OPAQUE_TYPES.iter().find(|(_, function)| *function == self.function()).map_or(0, |(ty, _)| *ty)
    }
    /// `lsa_get_type_domain_` without the domain. For OSPFv2 the result is zero
    /// for unknown types.
    pub fn from_wire(raw: u32, id: u32, ospf2: bool) -> LsaType {
        if ospf2 {
            return Self::from_v2(raw as u8, id);
        }
        // The upper half of the type in requests is reserved.
        let t = LsaType(raw as u16);
        // The scope of unknown LSAs without the U-bit is the link.
        if !t.is_known_v3() && t.0 & LSA_UBIT == 0 {
            return LsaType(t.0 & !LSA_SCOPE_MASK);
        }
        t
    }
    fn is_known_v3(self) -> bool {
        self.affects_routes() || [LsaType::RI_LINK, LsaType::RI_AREA, LsaType::RI_AS].contains(&self)
    }
    fn from_v2(raw: u8, id: u32) -> LsaType {
        let t = match raw {
            1 => Self::RT,
            2 => Self::NET,
            3 => Self::SUM_NET,
            4 => Self::SUM_RT,
            5 => Self::EXT,
            7 => Self::NSSA,
            9 => Self::OPAQUE_LINK,
            10 => Self::OPAQUE_AREA,
            11 => Self::OPAQUE_AS,
            _ => return LsaType(0),
        };
        let known = OPAQUE_TYPES.iter().find(|(ty, _)| raw >= 9 && *ty as u32 == id >> 24);
        let Some((_, code)) = known else { return t };
        let known = LsaType(code | LSA_UBIT | t.0 & LSA_SCOPE_MASK);
        // Grace-LSAs do not have the U-bit.
        if known.0 == Self::GR.0 | LSA_UBIT {
            Self::GR
        } else {
            known
        }
    }
    /// Value of the header field in OSPFv2 without options.
    pub fn to_v2(self) -> u8 {
        if self.is_opaque() {
            9 + self.scope() as u8
        } else {
            self.0 as u8
        }
    }
}

/// `struct ospf_lsa_header`
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LsaHeader {
    pub age: u16,
    /// Type as in the packet, mixed with options in OSPFv2.
    pub type_raw: u16,
    pub id: u32,
    /// Advertising router.
    pub rt: u32,
    pub sn: i32,
    pub checksum: u16,
    /// Including the header.
    pub length: u16,
}

impl LsaHeader {
    pub const LEN: usize = 20;

    /// `None` when there is not enough data.
    #[inline]
    pub fn decode(buf: &[u8]) -> Option<LsaHeader> {
        // The known length makes checks of bounds needless.
        let b = buf.first_chunk::<{ Self::LEN }>()?;
        let word = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        Some(LsaHeader {
            age: (word(0) >> 16) as u16,
            type_raw: word(0) as u16,
            id: word(4),
            rt: word(8),
            sn: word(12) as i32,
            checksum: (word(16) >> 16) as u16,
            length: word(16) as u16,
        })
    }
    #[inline]
    pub fn to_bytes(self) -> [u8; Self::LEN] {
        let halves = |a: u16, b: u16| (a as u32) << 16 | b as u32;
        let words = [
            halves(self.age, self.type_raw),
            self.id,
            self.rt,
            self.sn as u32,
            halves(self.checksum, self.length),
        ];
        let mut b = [0; Self::LEN];
        for (i, w) in words.into_iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
        }
        b
    }
    /// Options of OSPFv2.
    pub fn options(&self) -> u8 {
        (self.type_raw >> 8) as u8
    }
    pub fn set_options(&mut self, options: u8) {
        self.type_raw = self.type_raw & 0xff | (options as u16) << 8;
    }
    /// Type field as shown in messages (`lsa_get_etype`).
    pub fn etype(&self, ospf2: bool) -> u16 {
        if ospf2 {
            self.type_raw & 0xff
        } else {
            self.type_raw
        }
    }
    /// Set the checksum according to the rest and the body
    /// (`lsa_generate_checksum`).
    pub fn generate_checksum(&mut self, body: &[u8]) {
        self.checksum = 0;
        // The age is not covered.
        self.checksum = checksum::fletcher16(&[&self.to_bytes()[2..], body], 14);
    }
}

/// Check the checksum of a whole LSA in the packet (`lsa_verify_checksum`).
pub fn lsa_verify_checksum(lsa: &[u8]) -> bool {
    lsa.len() > 2 && checksum::fletcher16_verify(&[&lsa[2..]])
}

/// `Greater` when `a` is newer than `b` (`lsa_comp`).
pub fn lsa_compare(a: &LsaHeader, b: &LsaHeader) -> Ordering {
    let is_max = |l: &LsaHeader| l.age == LSA_MAXAGE;
    a.sn.cmp(&b.sn).then(a.checksum.cmp(&b.checksum)).then(is_max(a).cmp(&is_max(b))).then_with(|| {
        if a.age.abs_diff(b.age) > LSA_MAXAGEDIFF {
            b.age.cmp(&a.age)
        } else {
            Ordering::Equal
        }
    })
}
