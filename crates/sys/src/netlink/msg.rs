//! Messages and attributes of netlink.
//!
//! Integers are in the byte order of the host except for addresses and MPLS
//! labels. Everything is aligned to four octets.

use bird_lib::{Ip4, Ip6, IpAddr, MacAddr};
use std::fmt;

/// Size of `struct nlmsghdr`.
pub const HEADER: usize = 16;
/// Size of `struct rtattr`.
const ATTR_HEADER: usize = 4;
/// Bits of an attribute type which are flags (`NLA_F_*`).
const TYPE_FLAGS: u16 = 0xc000;

pub(crate) const fn align(n: usize) -> usize {
    (n + 3) & !3
}

/// Message does not have the expected structure.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ParseError {
    /// Missing octets of the fixed header.
    Underrun(usize),
    /// An attribute has a wrong size or content.
    Malformed,
    /// Octets which do not form an attribute.
    Remnant(usize),
}
impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Underrun(n) => write!(f, "nl_checkin: underrun by {n} bytes"),
            ParseError::Malformed => f.write_str("nl_parse_attrs: Malformed attribute received"),
            ParseError::Remnant(n) => write!(f, "nl_parse_attrs: remnant of size {n}"),
        }
    }
}
pub type ParseResult<T> = Result<T, ParseError>;

/// One received message.
#[derive(Clone, Copy, Debug)]
pub struct Msg<'a> {
    pub ty: u16,
    pub flags: u16,
    pub seq: u32,
    /// Port of the socket which caused the message, zero for the kernel.
    pub pid: u32,
    pub data: &'a [u8],
}

/// Messages in one datagram. Stops at the first incomplete one.
#[derive(Clone, Debug)]
pub struct Msgs<'a>(&'a [u8]);

impl<'a> Msgs<'a> {
    pub fn new(buf: &'a [u8]) -> Msgs<'a> {
        Msgs(buf)
    }
    /// Octets not consumed yet; nonzero at the end means a broken datagram.
    pub fn remnant(&self) -> usize {
        self.0.len()
    }
}
impl<'a> Iterator for Msgs<'a> {
    type Item = Msg<'a>;
    fn next(&mut self) -> Option<Msg<'a>> {
        let len = get_u32(self.0, 0)? as usize;
        if len < HEADER || len > self.0.len() {
            return None;
        }
        let m = Msg {
            ty: get_u16(self.0, 4)?,
            flags: get_u16(self.0, 6)?,
            seq: get_u32(self.0, 8)?,
            pid: get_u32(self.0, 12)?,
            data: &self.0[HEADER..len],
        };
        self.0 = self.0.get(align(len)..).unwrap_or_default();
        Some(m)
    }
}

/// Split a payload into its fixed part and attributes (`nl_checkin`).
pub(crate) fn split_header(data: &[u8], len: usize) -> ParseResult<(&[u8], Attrs<'_>)> {
    if data.len() < len {
        return Err(ParseError::Underrun(len - data.len()));
    }
    let (h, _) = data.split_at(len);
    Ok((h, Attrs(data.get(align(len)..).unwrap_or_default())))
}

// Fields of fixed structures in the host byte order.
pub(crate) fn get_u16(b: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(pos..pos + 2)?.try_into().ok()?))
}
pub(crate) fn get_u32(b: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(pos..pos + 4)?.try_into().ok()?))
}

/// Sequence of attributes.
#[derive(Clone, Copy, Debug)]
pub struct Attrs<'a>(pub &'a [u8]);

impl<'a> Iterator for Attrs<'a> {
    type Item = ParseResult<Attr<'a>>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let head = get_u16(self.0, 0).zip(get_u16(self.0, 2));
        match head.map(|(len, ty)| (len as usize, ty)) {
            Some((len, ty)) if len >= ATTR_HEADER && len <= self.0.len() => {
                let data = &self.0[ATTR_HEADER..len];
                self.0 = self.0.get(align(len)..).unwrap_or_default();
                Some(Ok(Attr { ty: ty & !TYPE_FLAGS, data }))
            }
            _ => {
                let rest = std::mem::take(&mut self.0);
                Some(Err(ParseError::Remnant(rest.len())))
            }
        }
    }
}

/// One attribute. Typed reads fail when the size is not the expected one.
#[derive(Clone, Copy, Debug)]
pub struct Attr<'a> {
    pub ty: u16,
    pub data: &'a [u8],
}

impl<'a> Attr<'a> {
    fn array<const N: usize>(&self) -> ParseResult<[u8; N]> {
        self.data.try_into().map_err(|_| ParseError::Malformed)
    }
    pub fn u8(&self) -> ParseResult<u8> {
        self.array::<1>().map(|b| b[0])
    }
    pub fn u16(&self) -> ParseResult<u16> {
        self.array().map(u16::from_ne_bytes)
    }
    pub fn u32(&self) -> ParseResult<u32> {
        self.array().map(u32::from_ne_bytes)
    }
    pub fn ip4(&self) -> ParseResult<IpAddr> {
        self.array().map(|b| Ip4::from_bytes(b).into())
    }
    pub fn ip6(&self) -> ParseResult<IpAddr> {
        self.array().map(|b| Ip6::from_bytes(b).into())
    }
    /// Address of either family, depending on the size.
    pub fn ip(&self) -> ParseResult<IpAddr> {
        self.ip4().or_else(|_| self.ip6())
    }
    pub fn mac(&self) -> ParseResult<MacAddr> {
        self.array().map(MacAddr)
    }
    /// Text terminated by zero.
    pub fn str(&self) -> ParseResult<String> {
        match self.data.split_last() {
            Some((0, s)) => {
                let s = s.split(|c| *c == 0).next().unwrap_or_default();
                Ok(bird_lib::text::decode(s).into_owned())
            }
            _ => Err(ParseError::Malformed),
        }
    }
    pub fn nested(&self) -> Attrs<'a> {
        Attrs(self.data)
    }
    /// `struct rtvia`: address of any family.
    pub fn via(&self) -> ParseResult<IpAddr> {
        let family = get_u16(self.data, 0).ok_or(ParseError::Malformed)?;
        let addr = Attr { ty: 0, data: &self.data[2..] };
        match family as i32 {
            libc::AF_INET => addr.ip4(),
            libc::AF_INET6 => addr.ip6(),
            _ => Ok(IpAddr::NONE),
        }
    }
    /// Stack of MPLS labels, ended by the bottom of stack bit (`mpls_get`).
    pub fn mpls(&self) -> ParseResult<Vec<u32>> {
        let mut stack = vec![];
        for w in self.data.as_chunks::<4>().0.iter().take(bird_lib::MAX_LABEL_STACK) {
            let w = u32::from_be_bytes(*w);
            stack.push(w >> 12);
            if w & 0x100 != 0 {
                return Ok(stack);
            }
        }
        Err(ParseError::Malformed)
    }
}

/// Request under construction.
#[derive(Clone, Debug)]
pub struct Request {
    buf: Vec<u8>,
    /// Some attribute is longer than its 16-bit length allows.
    overflow: bool,
    /// A missing routing table is a successful, empty dump.
    pub(super) missing_is_empty: bool,
}

impl Request {
    /// Message with the given fixed part, a structure in the host byte order.
    pub fn new(ty: u16, flags: i32, fixed: &[u8]) -> Request {
        // Enough for most requests.
        let mut buf = Vec::with_capacity(128);
        buf.resize(HEADER, 0);
        buf[4..6].copy_from_slice(&ty.to_ne_bytes());
        buf[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | flags) as u16).to_ne_bytes());
        let mut r = Request { buf, overflow: false, missing_is_empty: false };
        r.raw(fixed);
        r
    }
    /// Append octets and padding.
    pub(crate) fn raw(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        self.buf.resize(align(self.buf.len()), 0);
    }
    pub fn attr(&mut self, ty: u16, data: &[u8]) -> &mut Request {
        let len = ATTR_HEADER + data.len();
        self.overflow |= len > u16::MAX as usize;
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.raw(data);
        self
    }
    pub fn attr_u8(&mut self, ty: u16, v: u8) -> &mut Request {
        self.attr(ty, &[v])
    }
    pub fn attr_u16(&mut self, ty: u16, v: u16) -> &mut Request {
        self.attr(ty, &v.to_ne_bytes())
    }
    pub fn attr_u32(&mut self, ty: u16, v: u32) -> &mut Request {
        self.attr(ty, &v.to_ne_bytes())
    }
    /// Text with a terminating zero.
    pub fn attr_str(&mut self, ty: u16, s: &str) -> &mut Request {
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        self.attr(ty, &b)
    }
    pub fn attr_ip(&mut self, ty: u16, a: IpAddr) -> &mut Request {
        if a.is_ip4() {
            self.attr(ty, &a.to_ip4().octets())
        } else {
            self.attr(ty, &a.to_ip6().octets())
        }
    }
    /// `struct rtvia`
    pub fn attr_via(&mut self, ty: u16, a: IpAddr) -> &mut Request {
        let family = if a.is_ip4() { libc::AF_INET } else { libc::AF_INET6 };
        let mut b = (family as u16).to_ne_bytes().to_vec();
        if a.is_ip4() {
            b.extend_from_slice(&a.to_ip4().octets());
        } else {
            b.extend_from_slice(&a.to_ip6().octets());
        }
        self.attr(ty, &b)
    }
    /// Stack of MPLS labels (`mpls_put`).
    pub fn attr_mpls(&mut self, ty: u16, labels: &[u32]) -> &mut Request {
        let last = labels.len().saturating_sub(1);
        let bos = |i| if i == last { 0x100 } else { 0 };
        let b: Vec<u8> =
            labels.iter().enumerate().flat_map(|(i, l)| (l << 12 | bos(i)).to_be_bytes()).collect();
        self.attr(ty, &b)
    }
    /// Attribute containing attributes added by `f`.
    pub fn nest(&mut self, ty: u16, f: impl FnOnce(&mut Request)) -> &mut Request {
        let start = self.buf.len();
        self.attr(ty, &[]);
        f(self);
        self.close(start);
        self
    }
    /// Structure starting with its 16-bit length, such as `struct rtnexthop`,
    /// followed by attributes added by `f`.
    pub(crate) fn counted(&mut self, fixed: &[u8], f: impl FnOnce(&mut Request)) {
        let start = self.buf.len();
        self.raw(fixed);
        f(self);
        self.close(start);
    }
    fn close(&mut self, start: usize) {
        let len = self.buf.len() - start;
        self.overflow |= len > u16::MAX as usize;
        self.buf[start..start + 2].copy_from_slice(&(len as u16).to_ne_bytes());
    }
    /// Complete message with a sequence number, or `None` when it cannot be
    /// expressed.
    pub fn finish(&mut self, seq: u32) -> Option<&[u8]> {
        if self.overflow {
            return None;
        }
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        Some(&self.buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_round_trip() {
        let mut r = Request::new(24, libc::NLM_F_ACK, &[1, 2, 3, 4]);
        r.attr_u16(1, 7).nest(2, |r| {
            r.attr_str(3, "eth0").attr_mpls(4, &[16, 1048575]);
        });
        r.attr_via(5, IpAddr::parse("10.0.0.1").unwrap());
        let bytes = r.finish(9).unwrap().to_vec();
        let mut it = Msgs::new(&bytes);
        let m = it.next().unwrap();
        assert_eq!((m.ty, m.seq, m.flags as i32), (24, 9, libc::NLM_F_REQUEST | libc::NLM_F_ACK));
        assert!(it.next().is_none() && it.remnant() == 0);
        let (h, attrs) = split_header(m.data, 4).unwrap();
        assert_eq!(h, [1, 2, 3, 4]);
        let a: Vec<Attr> = attrs.map(Result::unwrap).collect();
        assert_eq!((a[0].ty, a[0].u16()), (1, Ok(7)));
        assert_eq!(a[0].u32(), Err(ParseError::Malformed));
        let n: Vec<Attr> = a[1].nested().map(Result::unwrap).collect();
        assert_eq!(n[0].str().unwrap(), "eth0");
        assert_eq!(n[1].mpls().unwrap(), [16, 1048575]);
        assert_eq!(a[2].via().unwrap().to_string(), "10.0.0.1");
    }

    #[test]
    fn broken_input_is_an_error() {
        // Truncated attribute, zero length attribute, lone octet.
        for b in [&[8u8, 0, 1, 0, 5][..], &[0, 0, 1, 0], &[4]] {
            let v: Vec<_> = Attrs(b).collect();
            assert_eq!(v.len(), 1);
            assert!(matches!(v[0], Err(ParseError::Remnant(_))), "{b:?}");
        }
        let at = |data| Attr { ty: 0, data };
        assert_eq!(at(&b""[..]).str(), Err(ParseError::Malformed));
        assert_eq!(at(b"x").str(), Err(ParseError::Malformed));
        assert_eq!(at(&[2]).via(), Err(ParseError::Malformed));
        assert_eq!(at(&[2, 0, 1]).via(), Err(ParseError::Malformed));
        // No bottom of stack.
        assert_eq!(at(&[0, 1, 0, 0]).mpls(), Err(ParseError::Malformed));
        assert_eq!(at(&[0; 64]).mpls(), Err(ParseError::Malformed));
        // Message longer than the datagram.
        let mut m = Msgs::new(&[200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(m.next().is_none() && m.remnant() == 16);
        assert_eq!(split_header(&[0; 3], 8).unwrap_err(), ParseError::Underrun(5));
    }

    #[test]
    fn too_long_attribute_is_refused() {
        let mut r = Request::new(24, 0, &[]);
        r.nest(1, |r| {
            for _ in 0..70 {
                r.attr(2, &[0; 1000]);
            }
        });
        assert!(r.finish(1).is_none());
    }
}
