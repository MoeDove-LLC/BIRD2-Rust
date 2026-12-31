//! IPv4 / IPv6 addresses and route distinguishers (`lib/ip.[ch]`).
//!
//! [`IpAddr`] holds either family in one 128-bit value, with IPv4 stored in
//! mapped form, exactly like `ip_addr` in the C code. All zeros
//! ([`IpAddr::NONE`]) means "no address" and is distinct from mapped `0.0.0.0`.

use crate::digits::Short;
use std::fmt;

pub const IP4_MAX_PREFIX_LENGTH: u8 = 32;
pub const IP6_MAX_PREFIX_LENGTH: u8 = 128;
pub const IP4_MIN_MTU: u32 = 576;
pub const IP6_MIN_MTU: u32 = 1280;
pub const IP4_HEADER_LENGTH: u32 = 20;
pub const IP6_HEADER_LENGTH: u32 = 40;
pub const UDP_HEADER_LENGTH: u32 = 8;
pub const IP_PREC_INTERNET_CONTROL: i32 = 0xc0;
pub const MPLS_NULL: u32 = 3;
pub const AFI_IPV4: u16 = 1;
pub const AFI_IPV6: u16 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Ip4(pub u32);

/// IPv6 address. Ordering is lexicographic by octets.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Ip6 {
    hi: u64,
    lo: u64,
}

/// Either address family; IPv4 is kept in mapped form.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct IpAddr(pub Ip6);

/// Address scope, numerically equal to `SCOPE_*`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum Scope {
    Host = 0,
    Link = 1,
    Site = 2,
    Organization = 3,
    Universe = 4,
    Undefined = 5,
}

impl Scope {
    pub fn from_u8(v: u8) -> Scope {
        match v {
            0 => Scope::Host,
            1 => Scope::Link,
            2 => Scope::Site,
            3 => Scope::Organization,
            4 => Scope::Universe,
            _ => Scope::Undefined,
        }
    }
    /// Text used in CLI output (`ip_scope_text`).
    pub fn text(self) -> &'static str {
        ["host", "link", "site", "org", "univ", "undef"][self as usize]
    }
}

/// Class of an address (`IADDR_HOST`, `IADDR_BROADCAST`, `IADDR_MULTICAST`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AddrClass {
    Host,
    Broadcast,
    Multicast,
}

/// `None` stands for `IADDR_INVALID`.
pub type Classified = Option<(AddrClass, Scope)>;

impl Ip4 {
    pub const NONE: Ip4 = Ip4(0);
    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Ip4 {
        Ip4(u32::from_be_bytes([a, b, c, d]))
    }
    #[inline]
    pub const fn from_bytes(b: [u8; 4]) -> Ip4 {
        Ip4(u32::from_be_bytes(b))
    }
    #[inline]
    pub const fn octets(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }
    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
    #[inline]
    pub const fn mkmask(len: u8) -> Ip4 {
        Ip4(if len == 0 {
            0
        } else if len >= 32 {
            !0
        } else {
            !0 << (32 - len)
        })
    }
    /// Length of a contiguous mask, or `None` when it is not contiguous.
    #[inline]
    pub fn masklen(self) -> Option<u8> {
        let n = self.0.leading_ones() as u8;
        (Ip4::mkmask(n) == self).then_some(n)
    }
    pub const fn and(self, o: Ip4) -> Ip4 {
        Ip4(self.0 & o.0)
    }
    pub const fn or(self, o: Ip4) -> Ip4 {
        Ip4(self.0 | o.0)
    }
    pub const fn xor(self, o: Ip4) -> Ip4 {
        Ip4(self.0 ^ o.0)
    }
    pub const fn not(self) -> Ip4 {
        Ip4(!self.0)
    }
    /// Bit `pos` counted from the most significant one.
    pub const fn bit(self, pos: u8) -> bool {
        (self.0 >> (31 - pos)) & 1 != 0
    }
    pub const fn in_net(self, prefix: Ip4, len: u8) -> bool {
        (self.0 ^ prefix.0) & Ip4::mkmask(len).0 == 0
    }
    pub const fn is_unicast(self) -> bool {
        self.0 < 0xe000_0000
    }
    /// Length of the common prefix (32 for equal addresses).
    pub const fn common_len(self, o: Ip4) -> u8 {
        (self.0 ^ o.0).leading_zeros() as u8
    }
    #[inline]
    pub fn classify(self) -> Classified {
        use {
            AddrClass::*,
            Scope::{Link, Site, Universe},
        };
        let a = self.0;
        Some(match a >> 24 {
            0 => return None,
            127 => (Host, HOST_SCOPE),
            10 => (Host, Site),
            0..=0xdf if a & 0xffff_0000 == 0xc0a8_0000 || a & 0xfff0_0000 == 0xac10_0000 => (Host, Site),
            1..=0xdf => (Host, Universe),
            0xe0..=0xef => (Multicast, Universe),
            _ if a == !0 => (Broadcast, Link),
            _ => (Host, Site),
        })
    }
    /// Natural network length, before accounting for host bits.
    pub const fn natural_len(self) -> u8 {
        match self.0 {
            0 => 0,
            1..=0x7fff_ffff => 8,
            0x8000_0000..=0xbfff_ffff => 16,
            _ => 24,
        }
    }
    /// Natural mask of a classful network or a host mask (`ip4_class_mask`).
    pub fn class_mask(self) -> Ip4 {
        let mask = Ip4::mkmask(self.natural_len());
        if self.and(mask) == self {
            mask
        } else {
            Ip4(!0)
        }
    }
    /// The other host of a /31 network.
    pub const fn opposite_m1(self) -> Ip4 {
        Ip4(self.0 ^ 1)
    }
    /// The other host of a /30 network.
    pub const fn opposite_m2(self) -> Ip4 {
        Ip4(self.0 ^ 3)
    }
    /// Four decimal numbers; leading zeros are ignored, as in `ip4_pton`.
    pub fn parse(s: &str) -> Option<Ip4> {
        let mut rest = s.as_bytes();
        let mut addr = 0;
        for i in 0..4 {
            if i > 0 {
                rest = rest.strip_prefix(b".")?;
            }
            let mut octet = None;
            while let [c @ b'0'..=b'9', tail @ ..] = rest {
                let n = octet.unwrap_or(0) * 10 + (c - b'0') as u32;
                octet = Some(n).filter(|n| *n <= 255);
                octet?;
                rest = tail;
            }
            addr = addr << 8 | octet?;
        }
        rest.is_empty().then_some(Ip4(addr))
    }
}

/// `Host` names an address class where scopes are matched.
const HOST_SCOPE: Scope = Scope::Host;

impl Ip6 {
    pub const NONE: Ip6 = Ip6 { hi: 0, lo: 0 };
    pub const fn from_u128(v: u128) -> Ip6 {
        Ip6 { hi: (v >> 64) as u64, lo: v as u64 }
    }
    pub const fn to_u128(self) -> u128 {
        (self.hi as u128) << 64 | self.lo as u128
    }
    /// Build from four 32-bit words, like `ip6_build`.
    #[inline]
    pub const fn build(a: u32, b: u32, c: u32, d: u32) -> Ip6 {
        Ip6 { hi: (a as u64) << 32 | b as u64, lo: (c as u64) << 32 | d as u64 }
    }
    /// 32-bit word `i` (0 is the most significant).
    #[inline]
    pub const fn word(self, i: usize) -> u32 {
        (self.to_u128() >> (96 - 32 * i)) as u32
    }
    /// All 32-bit words, the most significant one first.
    pub fn words(self) -> [u32; 4] {
        std::array::from_fn(|i| self.word(i))
    }
    #[inline]
    pub const fn from_bytes(b: [u8; 16]) -> Ip6 {
        Ip6::from_u128(u128::from_be_bytes(b))
    }
    #[inline]
    pub const fn octets(self) -> [u8; 16] {
        self.to_u128().to_be_bytes()
    }
    #[inline]
    pub const fn is_zero(self) -> bool {
        self.hi == 0 && self.lo == 0
    }
    #[inline]
    pub const fn mkmask(len: u8) -> Ip6 {
        Ip6::from_u128(if len == 0 {
            0
        } else if len >= 128 {
            !0
        } else {
            !0 << (128 - len)
        })
    }
    #[inline]
    pub fn masklen(self) -> Option<u8> {
        let n = self.to_u128().leading_ones() as u8;
        (Ip6::mkmask(n) == self).then_some(n)
    }
    pub const fn and(self, o: Ip6) -> Ip6 {
        Ip6 { hi: self.hi & o.hi, lo: self.lo & o.lo }
    }
    pub const fn or(self, o: Ip6) -> Ip6 {
        Ip6 { hi: self.hi | o.hi, lo: self.lo | o.lo }
    }
    pub const fn xor(self, o: Ip6) -> Ip6 {
        Ip6 { hi: self.hi ^ o.hi, lo: self.lo ^ o.lo }
    }
    pub const fn not(self) -> Ip6 {
        Ip6 { hi: !self.hi, lo: !self.lo }
    }
    pub const fn bit(self, pos: u8) -> bool {
        (self.to_u128() >> (127 - pos)) & 1 != 0
    }
    pub const fn in_net(self, prefix: Ip6, len: u8) -> bool {
        self.xor(prefix).and(Ip6::mkmask(len)).is_zero()
    }
    pub const fn common_len(self, o: Ip6) -> u8 {
        self.xor(o).to_u128().leading_zeros() as u8
    }
    #[inline]
    pub const fn is_link_local(self) -> bool {
        self.hi >> 54 == 0x3fa
    }
    #[inline]
    pub const fn is_v4mapped(self) -> bool {
        self.hi == 0 && self.lo >> 32 == 0xffff
    }
    #[inline]
    pub fn classify(self) -> Classified {
        use {
            AddrClass::*,
            Scope::{Link, Organization, Site, Undefined, Universe},
        };
        let x = self.word(0);
        if x & 0xe000_0000 == 0x2000_0000 {
            return Some((Host, Universe));
        }
        if x & 0xffc0_0000 == 0xfe80_0000 {
            return Some((Host, Link));
        }
        if x & 0xffc0_0000 == 0xfec0_0000 || x & 0xfe00_0000 == 0xfc00_0000 {
            return Some((Host, Site));
        }
        if x & 0xff00_0000 == 0xff00_0000 {
            return Some((
                Multicast,
                match (x >> 16) & 0xf {
                    1 => HOST_SCOPE,
                    2 => Link,
                    5 => Site,
                    8 => Organization,
                    14 => Universe,
                    _ => Undefined,
                },
            ));
        }
        if self.hi == 0 {
            let (a2, a3) = (self.word(2), self.word(3));
            return match a2 {
                0 if a3 == 1 => Some((Host, HOST_SCOPE)),
                0 | 0xffff => Ip4(a3).classify(),
                _ => None,
            };
        }
        Some((Host, Undefined))
    }
    pub const fn opposite_m1(self) -> Ip6 {
        Ip6 { hi: self.hi, lo: self.lo ^ 1 }
    }
    pub const fn opposite_m2(self) -> Ip6 {
        Ip6 { hi: self.hi, lo: self.lo ^ 3 }
    }
    /// Shift towards the most significant bits; 128 and more give zero.
    pub const fn shift_left(self, bits: u8) -> Ip6 {
        if bits >= 128 {
            return Ip6::NONE;
        }
        Ip6::from_u128(self.to_u128() << bits)
    }
    pub const fn shift_right(self, bits: u8) -> Ip6 {
        if bits >= 128 {
            return Ip6::NONE;
        }
        Ip6::from_u128(self.to_u128() >> bits)
    }
    /// Accepts the same textual forms as `ip6_pton`, including an IPv4 address
    /// at the end and `::` which stands for no group at all.
    pub fn parse(s: &str) -> Option<Ip6> {
        let words = match s.split_once("::") {
            None => parse_groups(s, true).filter(|w| w.len() == 8)?,
            Some((head, tail)) => {
                let mut w = parse_groups(head, false)?;
                let tail = parse_groups(tail, true)?;
                let gap = 8usize.checked_sub(w.len() + tail.len())?;
                w.extend(std::iter::repeat_n(0, gap));
                w.extend(tail);
                w
            }
        };
        Some(Ip6::from_u128(words.iter().fold(0, |a, w| a << 16 | *w as u128)))
    }
}

/// Colon separated groups of one side of `::`; an empty string has none.
fn parse_groups(s: &str, allow_ip4: bool) -> Option<Vec<u16>> {
    let mut words = Vec::with_capacity(8);
    if s.is_empty() {
        return Some(words);
    }
    let mut it = s.split(':').peekable();
    while let Some(g) = it.next() {
        if allow_ip4 && it.peek().is_none() && g.contains('.') {
            let a = Ip4::parse(g)?.0;
            words.extend([(a >> 16) as u16, a as u16]);
        } else if (1..=4).contains(&g.len()) && g.bytes().all(|c| c.is_ascii_hexdigit()) {
            words.push(u16::from_str_radix(g, 16).ok()?);
        } else {
            return None;
        }
    }
    Some(words)
}

impl IpAddr {
    pub const NONE: IpAddr = IpAddr(Ip6::NONE);
    /// Mapped 0.0.0.0 (`IPA_NONE4`).
    pub const NONE4: IpAddr = IpAddr::from_ip4(Ip4(0));

    #[inline]
    pub const fn from_ip4(a: Ip4) -> IpAddr {
        IpAddr(Ip6 { hi: 0, lo: 0xffff_0000_0000 | a.0 as u64 })
    }
    pub const fn from_ip6(a: Ip6) -> IpAddr {
        IpAddr(a)
    }
    /// 16 octets with IPv4 in mapped form.
    #[inline]
    pub const fn octets(self) -> [u8; 16] {
        self.0.octets()
    }
    pub const fn from_octets(b: [u8; 16]) -> IpAddr {
        IpAddr(Ip6::from_bytes(b))
    }
    pub const fn is_ip4(self) -> bool {
        self.0.is_v4mapped()
    }
    pub const fn is_ip6(self) -> bool {
        !self.is_ip4()
    }
    /// Low 32 bits; meaningful only when [`is_ip4`](Self::is_ip4).
    #[inline]
    pub const fn to_ip4(self) -> Ip4 {
        Ip4(self.0.lo as u32)
    }
    #[inline]
    pub const fn to_ip6(self) -> Ip6 {
        self.0
    }
    /// True only for [`IpAddr::NONE`]; mapped 0.0.0.0 is not zero.
    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0.is_zero()
    }
    /// `ipa_zero2`: true for the zero address of either family.
    #[inline]
    pub const fn is_zero2(self) -> bool {
        self.0.hi == 0 && (self.0.lo == 0 || self.0.lo == 0xffff_0000_0000)
    }
    #[inline]
    pub const fn is_link_local(self) -> bool {
        self.0.is_link_local()
    }
    #[inline]
    pub fn classify(self) -> Classified {
        self.0.classify()
    }
    /// `ipa_classify_net`: like classify, but 0.0.0.0 and :: are universe.
    pub fn classify_net(self) -> Classified {
        if self.is_zero2() {
            Some((AddrClass::Host, Scope::Universe))
        } else {
            self.classify()
        }
    }
    /// Scope of a host address, `None` when it is not a valid host address.
    pub fn host_scope(self) -> Option<Scope> {
        match self.classify() {
            Some((AddrClass::Host, s)) => Some(s),
            _ => None,
        }
    }
    pub fn is_multicast(self) -> bool {
        matches!(self.classify(), Some((AddrClass::Multicast, _)))
    }
    /// The other end of a link with a /31 or /127 network.
    pub const fn opposite_m1(self) -> IpAddr {
        IpAddr(self.0.opposite_m1())
    }
    /// The other end of a link with a /30 network.
    pub const fn opposite_m2(self) -> IpAddr {
        IpAddr(self.0.opposite_m2())
    }
    /// Equality where a zero address matches anything.
    pub fn equal_wildcard(self, o: IpAddr) -> bool {
        self.is_zero() || o.is_zero() || self == o
    }
    pub const fn max_pxlen(self) -> u8 {
        if self.is_ip4() {
            32
        } else {
            128
        }
    }
    pub fn parse(s: &str) -> Option<IpAddr> {
        if s.contains(':') {
            Ip6::parse(s).map(IpAddr)
        } else {
            Ip4::parse(s).map(IpAddr::from_ip4)
        }
    }
    pub fn to_std(self) -> std::net::IpAddr {
        if self.is_ip4() {
            std::net::IpAddr::V4(self.to_ip4().octets().into())
        } else {
            std::net::IpAddr::V6(self.0.octets().into())
        }
    }
    pub fn from_std(a: std::net::IpAddr) -> IpAddr {
        match a {
            std::net::IpAddr::V4(a) => Ip4::from_bytes(a.octets()).into(),
            std::net::IpAddr::V6(a) => Ip6::from_bytes(a.octets()).into(),
        }
    }
}

impl From<Ip4> for IpAddr {
    fn from(a: Ip4) -> IpAddr {
        IpAddr::from_ip4(a)
    }
}
impl From<Ip6> for IpAddr {
    fn from(a: Ip6) -> IpAddr {
        IpAddr(a)
    }
}

impl Ip4 {
    /// Append the text to a buffer.
    pub(crate) fn write<const N: usize>(self, s: &mut Short<N>) {
        for (i, x) in self.octets().into_iter().enumerate() {
            if i > 0 {
                s.push(b'.');
            }
            s.push_num(x.into());
        }
    }
}
impl fmt::Display for Ip4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = Short::<15>::new();
        self.write(&mut s);
        f.pad(s.as_str())
    }
}

impl Ip6 {
    /// Append the text to a buffer.
    pub(crate) fn write<const N: usize>(self, s: &mut Short<N>) {
        let w: [u16; 8] = std::array::from_fn(|i| (self.to_u128() >> (112 - 16 * i)) as u16);
        // The longest run of zero words, the first one if there are more.
        let (mut best, mut best_len, mut cur, mut cur_len) = (0, 0, 0, 0);
        for (i, x) in w.iter().enumerate() {
            if *x != 0 {
                cur_len = 0;
                continue;
            }
            if cur_len == 0 {
                cur = i;
            }
            cur_len += 1;
            if cur_len > best_len {
                (best, best_len) = (cur, cur_len);
            }
        }
        if best_len >= 2 && best == 0 && ((best_len == 5 && self.word(2) == 0xffff) || best_len == 6) {
            let start: &[u8] = if self.word(2) != 0 { b"::ffff:" } else { b"::" };
            start.iter().for_each(|c| s.push(*c));
            return Ip4(self.word(3)).write(s);
        }
        let mut i = 0;
        while i < 8 {
            if best_len >= 2 && i == best {
                i += best_len;
                s.push(b':');
                if i == 8 {
                    s.push(b':');
                }
                continue;
            }
            if i > 0 {
                s.push(b':');
            }
            s.push_hex(w[i].into());
            i += 1;
        }
    }
}
impl fmt::Display for Ip6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = Short::<IP6_TEXT_MAX>::new();
        self.write(&mut s);
        f.pad(s.as_str())
    }
}
/// Longest text of an IPv6 address
const IP6_TEXT_MAX: usize = 39;

impl fmt::Display for IpAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_ip4() {
            self.to_ip4().fmt(f)
        } else {
            self.0.fmt(f)
        }
    }
}

macro_rules! debug_as_display {
    ($($t:ty),*) => { $(impl fmt::Debug for $t {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
    })* };
}
debug_as_display!(Ip4, Ip6, IpAddr, Rd);

/// Router ID formatting (`%R`): dotted quad of a 32-bit number.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RouterId(pub u32);

impl fmt::Display for RouterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Ip4(self.0).fmt(f)
    }
}
impl fmt::Debug for RouterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Ip4(self.0).fmt(f)
    }
}

/// 64-bit router ID, printed as eight octets (`%lR`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RouterId64(pub u64);

impl fmt::Display for RouterId64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::bytes::Hex(&self.0.to_be_bytes()).fmt(f)
    }
}
debug_as_display!(RouterId64);

/// VPN route distinguisher, stored as its 64-bit wire value.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Rd(pub u64);

impl Rd {
    pub const NONE: Rd = Rd(0);
    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
}

impl fmt::Display for Rd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rd = self.0;
        match rd >> 48 {
            0 => write!(f, "{}:{}", (rd >> 32) as u32, rd as u32),
            1 => write!(f, "{}:{}", Ip4((rd >> 16) as u32), rd as u16),
            2 if (rd >> 16) as u32 >> 16 != 0 => write!(f, "{}:{}", (rd >> 16) as u32, rd as u16),
            2 => write!(f, "2:{}:{}", (rd >> 16) as u32, rd as u16),
            _ => write!(f, "X:{:08x}:{:08x}", (rd >> 32) as u32, rd as u32),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip6_text() {
        for (s, want) in [
            ("::", "::"),
            ("::1", "::1"),
            ("2001:db8::", "2001:db8::"),
            ("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
            ("::ffff:192.168.1.1", "::ffff:192.168.1.1"),
            ("::192.168.1.1", "::192.168.1.1"),
            ("fe80:0:0:0:1:2:3:4", "fe80::1:2:3:4"),
            ("1:2:3:4:5:6:0:0", "1:2:3:4:5:6::"),
            ("1:0:3:4:5:6:7:8", "1:0:3:4:5:6:7:8"),
        ] {
            assert_eq!(Ip6::parse(s).unwrap().to_string(), want);
        }
    }

    fn ip6(s: &str) -> Ip6 {
        Ip6::parse(s).unwrap()
    }

    /// `t_ip4_pton`, `t_ip4_ntop`
    #[test]
    fn ip4_text() {
        for (s, a) in [
            ("192.168.1.128", Ip4::new(192, 168, 1, 128)),
            ("255.255.255.255", Ip4(!0)),
            ("0.0.0.0", Ip4(0)),
            ("0.0.0.1", Ip4(1)),
        ] {
            assert_eq!(Ip4::parse(s), Some(a));
            assert_eq!(a.to_string(), s);
        }
        assert_eq!(Ip4::parse("010.000000000000.1.1"), Some(Ip4::new(10, 0, 1, 1)));
        for s in ["", "1.2.3", "1.2.3.4.5", "1.2.3.256", "1.2.3.", "1..2.3", "+1.2.3.4", "1.2.3.4 "] {
            assert_eq!(Ip4::parse(s), None, "{s}");
        }
    }

    /// `t_ip6_pton`
    #[test]
    fn ip6_parsing() {
        let a = Some(Ip6::build(0x20010db8, 0, 0, 0x142857ab));
        for s in [
            "2001:0db8:0000:0000:0000:0000:1428:57ab",
            "2001:0db8:0000:0000:0000::1428:57ab",
            "2001:0db8::1428:57ab",
            "2001:db8::1428:57AB",
        ] {
            assert_eq!(Ip6::parse(s), a, "{s}");
        }
        assert_eq!(Ip6::parse("2605:2700:0:3::4713:93e3"), Some(Ip6::build(0x26052700, 3, 0, 0x471393e3)));
        assert_eq!(Ip6::parse("1:2:3:4:5:6:7:8::"), Ip6::parse("1:2:3:4:5:6:7:8"));
        assert_eq!(Ip6::parse("1:2:3:4:5:6:1.2.3.4"), Ip6::parse("1:2:3:4:5:6:102:304"));
        for s in [
            "2605:2700:0:3:4713:93e3",
            "2",
            "",
            ":",
            ":::",
            "1::2::3",
            "1:2:3:4:5:6:7:8:9",
            "1:2:3:4:5:6:7::8:9",
            "1:2:3:4:5:6:7:",
            ":1:2:3:4:5:6:7",
            "12345::",
            "::1.2.3.4:5",
            "1.2.3.4::",
            "1:2:3:4:5:6:7:1.2.3.4",
            "::g",
            "::+1",
        ] {
            assert_eq!(Ip6::parse(s), None, "{s}");
        }
    }

    /// `t_ip4_prefix_equal`, `t_ip6_prefix_equal`
    #[test]
    fn prefixes() {
        for (a, b, n, r) in [
            (0x12345678, 0x1234ffff, 16, true),
            (0x12345678, 0x1234ffff, 17, false),
            (0x12345678, 0x12345000, 21, true),
            (0x12345678, 0x12345000, 22, false),
            (0, 0xffffffff, 0, true),
            (0x12345678, 0x12345678, 32, true),
            (0x12345678, 0x12345679, 32, false),
            (0x12345678, 0x92345678, 32, false),
        ] {
            assert_eq!(Ip4(a).in_net(Ip4(b), n), r, "{a:x} {b:x} {n}");
        }
        let a = Ip6::build(0x20010db8, 0x12345678, 0x10101010, 0x20202020);
        for (b, n, r) in [
            (Ip6::build(0x20010db8, 0x1234ffff, 0xfefefefe, 0xdcdcdcdc), 48, true),
            (Ip6::build(0x20010db8, 0x1234ffff, 0xfefefefe, 0xdcdcdcdc), 49, false),
            (Ip6::build(0x20020db8, 0x12345678, 0xfefefefe, 0xdcdcdcdc), 48, false),
            (Ip6::build(0x20010db8, 0x12345678, 0xfefefefe, 0xdcdcdcdc), 64, true),
            (Ip6::build(0x20010db8, 0x1234567e, 0xfefefefe, 0xdcdcdcdc), 64, false),
            (Ip6::build(0x20010db8, 0x12345678, 0x10101010, 0x20002020), 106, true),
            (Ip6::build(0x20010db8, 0x12345678, 0x10101010, 0x20002020), 107, false),
            (Ip6::build(0xfeef0db8, 0x87654321, 0, 0), 0, true),
            (a, 128, true),
            (Ip6::build(0x20010db8, 0x12345678, 0x10101010, 0x20202021), 128, false),
        ] {
            assert_eq!(a.in_net(b, n), r, "{b} {n}");
        }
        assert_eq!(ip6("2001:db8::").common_len(ip6("2001:db9::")), 31);
        assert_eq!(a.common_len(a), 128);
    }

    /// `t_ip6_shift_left`, `t_ip6_shift_right`
    #[test]
    fn shifts() {
        let a = Ip6::build(0x8d0d8bdc, 0x1f04db92, 0xe5117673, 0x70e54449);
        for (n, l, r) in [
            (0, a, a),
            (
                9,
                Ip6::build(0x1b17b83e, 0x09b725ca, 0x22ece6e1, 0xca889200),
                Ip6::build(0x004686c5, 0xee0f826d, 0xc97288bb, 0x39b872a2),
            ),
            (
                36,
                Ip6::build(0xf04db92e, 0x51176737, 0x0e544490, 0),
                Ip6::build(0, 0x08d0d8bd, 0xc1f04db9, 0x2e511767),
            ),
            (63, Ip6::build(0x7288bb39, 0xb872a224, 0x80000000, 0), Ip6::build(0, 1, 0x1a1b17b8, 0x3e09b725)),
            (99, Ip6::build(0x872a2248, 0, 0, 0), Ip6::build(0, 0, 0, 0x11a1b17b)),
            (126, Ip6::build(0x40000000, 0, 0, 0), Ip6::build(0, 0, 0, 2)),
            (128, Ip6::NONE, Ip6::NONE),
        ] {
            assert_eq!(a.shift_left(n), l, "{n}");
            assert_eq!(a.shift_right(n), r, "{n}");
        }
    }

    #[test]
    fn router_ids() {
        assert_eq!(RouterId(0xf0e0d0c0).to_string(), "240.224.208.192");
        assert_eq!(RouterId64(0x0102030405060708).to_string(), "01:02:03:04:05:06:07:08");
    }

    #[test]
    fn classify() {
        use {AddrClass::*, Scope as S};
        let c = |s: &str| IpAddr::parse(s).unwrap().classify();
        assert_eq!(c("127.0.0.1"), Some((Host, S::Host)));
        assert_eq!(c("192.168.1.1"), Some((Host, S::Site)));
        assert_eq!(c("172.31.0.1"), Some((Host, S::Site)));
        assert_eq!(c("0.1.2.3"), None);
        assert_eq!(c("255.255.255.255"), Some((Broadcast, S::Link)));
        assert_eq!(c("8.8.8.8"), Some((Host, S::Universe)));
        assert_eq!(c("224.0.0.5"), Some((Multicast, S::Universe)));
        assert_eq!(c("fe80::1"), Some((Host, S::Link)));
        assert_eq!(c("ff02::5"), Some((Multicast, S::Link)));
        assert_eq!(c("::1"), Some((Host, S::Host)));
    }

    #[test]
    fn masks_and_rd() {
        assert_eq!(Ip4::mkmask(24).masklen(), Some(24));
        assert_eq!(Ip4(0xff00ff00).masklen(), None);
        assert_eq!(Ip6::mkmask(65).masklen(), Some(65));
        assert_eq!(Rd(10 << 32 | 20).to_string(), "10:20");
        assert_eq!(Rd(1 << 48 | 0x0a000001 << 16 | 5).to_string(), "10.0.0.1:5");
        assert_eq!(Rd(2 << 48 | 100 << 16 | 5).to_string(), "2:100:5");
        assert_eq!(Rd(2 << 48 | 100000 << 16 | 5).to_string(), "100000:5");
    }
}
