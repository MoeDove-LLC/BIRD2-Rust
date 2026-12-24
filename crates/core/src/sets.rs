//! Community lists (`nest/a-set.c`): arrays of big endian 32-bit words, one per
//! community, two per extended and three per large community.

use crate::attrs::Adata;

/// Kind of an extended community in filter syntax.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
pub enum EcKind {
    Rt = 0x0002,
    Ro = 0x0003,
    Generic = 0xffff,
}

pub const EC_TBIT: u32 = 0x4000_0000;

pub const fn ec_as2(kind: EcKind, key: u64, val: u64) -> u64 {
    (kind as u64) << 48 | key << 32 | val
}
pub const fn ec_as4(kind: EcKind, key: u64, val: u64) -> u64 {
    (kind as u64 | 0x0200) << 48 | key << 16 | val
}
pub const fn ec_ip4(kind: EcKind, key: u64, val: u64) -> u64 {
    (kind as u64 | 0x0100) << 48 | key << 16 | val
}
pub const fn ec_generic(key: u64, val: u64) -> u64 {
    key << 32 | val
}
/// `ec_type_is_rt`
pub const fn ec_type_is_rt(ty: u16) -> bool {
    matches!(ty, 0x0002 | 0x0102 | 0x0202)
}

/// Large community.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct Lc {
    pub asn: u32,
    pub ldp1: u32,
    pub ldp2: u32,
}

/// Element of a community list.
pub trait SetItem: Copy + Ord {
    const LEN: usize;
    fn get(d: &[u8]) -> Self;
    fn put(self, out: &mut Vec<u8>);
}
impl SetItem for u32 {
    const LEN: usize = 4;
    fn get(d: &[u8]) -> u32 {
        u32::from_be_bytes(d[..4].try_into().unwrap())
    }
    fn put(self, out: &mut Vec<u8>) {
        out.extend(self.to_be_bytes())
    }
}
impl SetItem for u64 {
    const LEN: usize = 8;
    fn get(d: &[u8]) -> u64 {
        u64::from_be_bytes(d[..8].try_into().unwrap())
    }
    fn put(self, out: &mut Vec<u8>) {
        out.extend(self.to_be_bytes())
    }
}
impl SetItem for Lc {
    const LEN: usize = 12;
    fn get(d: &[u8]) -> Lc {
        Lc { asn: u32::get(d), ldp1: u32::get(&d[4..]), ldp2: u32::get(&d[8..]) }
    }
    fn put(self, out: &mut Vec<u8>) {
        self.asn.put(out);
        self.ldp1.put(out);
        self.ldp2.put(out);
    }
}

pub fn iter<'a, T: SetItem + 'a>(
    set: &'a [u8],
) -> impl DoubleEndedIterator<Item = T> + ExactSizeIterator + 'a {
    set.chunks_exact(T::LEN).map(T::get)
}
pub fn from_iter<T: SetItem>(it: impl IntoIterator<Item = T>) -> Adata {
    let mut v = Vec::new();
    it.into_iter().for_each(|x| x.put(&mut v));
    v.into()
}
pub fn contains<T: SetItem>(set: &[u8], val: T) -> bool {
    iter::<T>(set).any(|x| x == val)
}
/// Append unless present (`int_set_add` and others).
pub fn add<T: SetItem>(set: &Adata, val: T) -> Adata {
    if contains(set, val) {
        return set.clone();
    }
    from_iter(iter(set).chain([val]))
}
/// Prepend unless present (`int_set_prepend`).
pub fn prepend<T: SetItem>(set: &Adata, val: T) -> Adata {
    if contains(set, val) {
        return set.clone();
    }
    from_iter([val].into_iter().chain(iter(set)))
}
pub fn del<T: SetItem>(set: &Adata, val: T) -> Adata {
    if !contains(set, val) {
        return set.clone();
    }
    from_iter(iter(set).filter(|x: &T| *x != val))
}
/// First list followed by items present only in the second one.
pub fn union<T: SetItem>(a: &Adata, b: &Adata) -> Adata {
    from_iter(iter::<T>(a).chain(iter(b).filter(|x| !contains(a, *x))))
}
pub fn sorted<T: SetItem>(set: &[u8]) -> Adata {
    let mut v: Vec<T> = iter(set).collect();
    v.sort_unstable();
    from_iter(v)
}
/// Drop non-transitive extended communities (`ec_set_del_nontrans`).
pub fn ec_del_nontrans(set: &[u8]) -> Adata {
    from_iter(iter::<u64>(set).filter(|e| (e >> 32) as u32 & EC_TBIT == 0))
}

/// `(65000,100)`
pub fn format_community(c: u32) -> String {
    format!("({},{})", c >> 16, c & 0xffff)
}
/// `(rt, 65000, 100)` or `(generic, 0x..., 0x...)` (`ec_format`).
pub fn format_ec(ec: u64) -> String {
    let _ = ec;
    todo!()
}
/// `(65000, 1, 2)`
pub fn format_lc(c: Lc) -> String {
    format!("({}, {}, {})", c.asn, c.ldp1, c.ldp2)
}
