//! Values of TLVs in opaque LSAs. A TLV of a wrong length makes the whole LSA useless (RFC 8665 9), so
//! readers return the reason of the first mistake. Unknown TLVs are left out.

use crate::body::{tlvs, validate_tlvs};

/// Content, or what is wrong.
pub type Parsed<T> = Result<T, &'static str>;

const WRONG_LENGTH: &str = "wrong length of a TLV";

/// TLVs which fill the data.
pub fn items(b: &[u8]) -> Parsed<impl Iterator<Item = (u16, &[u8])>> {
    if validate_tlvs(b) {
        Ok(tlvs(b))
    } else {
        Err("TLVs do not fit")
    }
}
/// Value of exactly this length.
pub fn array<const N: usize>(v: &[u8]) -> Parsed<[u8; N]> {
    v.try_into().map_err(|_| WRONG_LENGTH)
}
pub fn number(v: &[u8]) -> Parsed<u32> {
    array(v).map(u32::from_be_bytes)
}
/// List of numbers with 32 bits.
pub fn numbers(v: &[u8]) -> Parsed<impl Iterator<Item = u32> + '_> {
    let (words, rest) = v.as_chunks::<4>();
    if rest.is_empty() {
        Ok(words.iter().map(|w| u32::from_be_bytes(*w)))
    } else {
        Err(WRONG_LENGTH)
    }
}
/// Fixed part of a value and the TLVs behind it.
pub fn head<const N: usize>(v: &[u8]) -> Parsed<(&[u8; N], &[u8])> {
    v.split_first_chunk().ok_or(WRONG_LENGTH)
}
pub fn check(is_right: bool) -> Parsed<()> {
    if is_right {
        Ok(())
    } else {
        Err(WRONG_LENGTH)
    }
}

/// Which types of TLVs have been there, for those of which just the first one counts.
#[derive(Default)]
pub struct Seen(u32);
impl Seen {
    /// Is it the first one? Types from 32 are not known to any LSA which uses this.
    pub fn is_first(&mut self, ty: u16) -> bool {
        let bit = 1u32.checked_shl(ty as u32).unwrap_or(0);
        let is_new = self.0 & bit == 0;
        self.0 |= bit;
        is_new
    }
}
