//! Reading and writing of network byte order fields, and hex formatting.

use std::fmt;

/// Colon separated lowercase hex, as printed by `%b`.
pub struct Hex<'a>(pub &'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(":")?;
            }
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Parse pairs of hex digits (`bstrhextobin`). Characters ` -.:` may be anywhere
/// between octets.
pub fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut high = None;
    for c in s.chars() {
        match (c.to_digit(16), high) {
            (Some(d), None) => high = Some(d as u8),
            (Some(d), Some(h)) => {
                out.push(h << 4 | d as u8);
                high = None;
            }
            (None, None) if " -.:".contains(c) => {}
            _ => return None,
        }
    }
    high.is_none().then_some(out)
}

/// Reads of big-endian fields. All panic when out of range, so callers check
/// lengths first; use [`Reader`] for input of unknown length.
#[inline]
pub fn get_u16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
#[inline]
pub fn get_u24(b: &[u8]) -> u32 {
    u32::from_be_bytes([0, b[0], b[1], b[2]])
}
#[inline]
pub fn get_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
#[inline]
pub fn get_u64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[..8].try_into().unwrap())
}
#[inline]
pub fn put_u16(b: &mut [u8], v: u16) {
    b[..2].copy_from_slice(&v.to_be_bytes())
}
#[inline]
pub fn put_u24(b: &mut [u8], v: u32) {
    b[..3].copy_from_slice(&v.to_be_bytes()[1..])
}
#[inline]
pub fn put_u32(b: &mut [u8], v: u32) {
    b[..4].copy_from_slice(&v.to_be_bytes())
}
#[inline]
pub fn put_u64(b: &mut [u8], v: u64) {
    b[..8].copy_from_slice(&v.to_be_bytes())
}

/// Appending of big-endian fields to a buffer.
pub trait PutBytes {
    fn put(&mut self, b: &[u8]);
    fn p8(&mut self, v: u8) {
        self.put(&[v])
    }
    fn p16(&mut self, v: u16) {
        self.put(&v.to_be_bytes())
    }
    fn p24(&mut self, v: u32) {
        self.put(&v.to_be_bytes()[1..])
    }
    fn p32(&mut self, v: u32) {
        self.put(&v.to_be_bytes())
    }
    fn p64(&mut self, v: u64) {
        self.put(&v.to_be_bytes())
    }
    fn p_ip4(&mut self, a: crate::Ip4) {
        self.put(&a.octets())
    }
    fn p_ip6(&mut self, a: crate::Ip6) {
        self.put(&a.octets())
    }
}
impl PutBytes for Vec<u8> {
    #[inline]
    fn put(&mut self, b: &[u8]) {
        self.extend_from_slice(b)
    }
}

/// Input ended before the requested field.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Short;

/// Bounds-checked cursor over received data. Parsers of untrusted packets
/// should use this instead of indexing.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    pub fn pos(&self) -> usize {
        self.pos
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }
    /// Data not consumed yet.
    pub fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], Short> {
        let r = self.rest().get(..n).ok_or(Short)?;
        self.pos += n;
        Ok(r)
    }
    /// A sub-reader over the next `n` octets, which are consumed here.
    pub fn sub(&mut self, n: usize) -> Result<Reader<'a>, Short> {
        self.bytes(n).map(Reader::new)
    }
    pub fn skip(&mut self, n: usize) -> Result<(), Short> {
        self.bytes(n).map(|_| ())
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Short> {
        Ok(self.bytes(N)?.try_into().unwrap())
    }
    pub fn u8(&mut self) -> Result<u8, Short> {
        Ok(self.bytes(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, Short> {
        self.array().map(u16::from_be_bytes)
    }
    pub fn u24(&mut self) -> Result<u32, Short> {
        self.bytes(3).map(get_u24)
    }
    pub fn u32(&mut self) -> Result<u32, Short> {
        self.array().map(u32::from_be_bytes)
    }
    pub fn u64(&mut self) -> Result<u64, Short> {
        self.array().map(u64::from_be_bytes)
    }
    pub fn ip4(&mut self) -> Result<crate::Ip4, Short> {
        self.array().map(crate::Ip4::from_bytes)
    }
    pub fn ip6(&mut self) -> Result<crate::Ip6, Short> {
        self.array().map(crate::Ip6::from_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex() {
        assert_eq!(parse_hex("00:1f:Ab"), Some(vec![0, 0x1f, 0xab]));
        assert_eq!(parse_hex("001fab"), Some(vec![0, 0x1f, 0xab]));
        assert_eq!(parse_hex(""), Some(vec![]));
        assert_eq!(parse_hex("0"), None);
        assert_eq!(parse_hex("0:0"), None);
        assert_eq!(parse_hex("xyz"), None);
        assert_eq!(parse_hex("::1234"), Some(vec![0x12, 0x34]));
        assert_eq!(parse_hex("-ab cd.EF:"), Some(vec![0xab, 0xcd, 0xef]));
        assert_eq!(Hex(&[1, 0xff]).to_string(), "01:ff");
    }

    #[test]
    fn reader_is_bounded() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert_eq!(r.u16(), Ok(0x102));
        assert_eq!(r.u16(), Err(Short));
        assert_eq!(r.u8(), Ok(3));
        assert!(r.is_empty());
    }
}
