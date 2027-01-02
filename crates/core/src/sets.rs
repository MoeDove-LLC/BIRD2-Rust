//! Community lists (`nest/a-set.c`): arrays of big endian 32-bit words, one per
//! community, two per extended and three per large community.

use crate::attrs::Adata;
use bird_lib::digits::push_num;
use bird_lib::Ip4;
use smallvec::SmallVec;
use std::fmt::Write;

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

/// List under construction. Usual ones need no memory from the heap.
pub type SetBuffer = SmallVec<[u8; 128]>;

/// Element of a community list.
pub trait SetItem: Copy + Ord {
    const LEN: usize;
    /// Array of that length
    type Bytes: AsRef<[u8]>;
    fn get(d: &[u8]) -> Self;
    fn bytes(self) -> Self::Bytes;
    /// Is the item written at the beginning of the data? This is quicker than to read it.
    fn is_at(self, d: &[u8]) -> bool;
    fn put(self, out: &mut SetBuffer) {
        out.extend_from_slice(self.bytes().as_ref())
    }
}
impl SetItem for u32 {
    const LEN: usize = 4;
    type Bytes = [u8; 4];
    fn get(d: &[u8]) -> u32 {
        u32::from_be_bytes(d[..4].try_into().unwrap())
    }
    fn bytes(self) -> Self::Bytes {
        self.to_be_bytes()
    }
    #[inline]
    fn is_at(self, d: &[u8]) -> bool {
        d.first_chunk().is_some_and(|b| u32::from_ne_bytes(*b) == self.to_be())
    }
}
impl SetItem for u64 {
    const LEN: usize = 8;
    type Bytes = [u8; 8];
    fn get(d: &[u8]) -> u64 {
        u64::from_be_bytes(d[..8].try_into().unwrap())
    }
    fn bytes(self) -> Self::Bytes {
        self.to_be_bytes()
    }
    #[inline]
    fn is_at(self, d: &[u8]) -> bool {
        d.first_chunk().is_some_and(|b| u64::from_ne_bytes(*b) == self.to_be())
    }
}
impl SetItem for Lc {
    const LEN: usize = 12;
    type Bytes = [u8; 12];
    fn get(d: &[u8]) -> Lc {
        Lc { asn: u32::get(d), ldp1: u32::get(&d[4..]), ldp2: u32::get(&d[8..]) }
    }
    fn bytes(self) -> [u8; 12] {
        let mut all = [0; 12];
        all[..4].copy_from_slice(&self.asn.to_be_bytes());
        all[4..8].copy_from_slice(&self.ldp1.to_be_bytes());
        all[8..].copy_from_slice(&self.ldp2.to_be_bytes());
        all
    }
    fn is_at(self, d: &[u8]) -> bool {
        [self.asn, self.ldp1, self.ldp2].iter().zip(d.chunks_exact(4)).all(|(n, x)| n.is_at(x))
    }
}

pub fn iter<'a, T: SetItem + 'a>(
    set: &'a [u8],
) -> impl DoubleEndedIterator<Item = T> + ExactSizeIterator + 'a {
    set.chunks_exact(T::LEN).map(T::get)
}
pub fn from_iter<T: SetItem>(it: impl IntoIterator<Item = T>) -> Adata {
    let mut v = SetBuffer::new();
    it.into_iter().for_each(|x| x.put(&mut v));
    v[..].into()
}
pub fn contains<T: SetItem>(set: &[u8], val: T) -> bool {
    // Parts of long lists are examined without jumps, so the processor does it for several
    // items at once.
    let mut parts = set.chunks_exact(8 * T::LEN);
    parts.any(|p| p.chunks_exact(T::LEN).fold(false, |found, x| found | val.is_at(x)))
        || parts.remainder().chunks_exact(T::LEN).any(|x| val.is_at(x))
}
/// Append unless present (`int_set_add` and others).
pub fn add<T: SetItem>(set: &Adata, val: T) -> Adata {
    if contains(set, val) {
        return set.clone();
    }
    Adata::concat([set, val.bytes().as_ref()])
}
/// Prepend unless present (`int_set_prepend`).
pub fn prepend<T: SetItem>(set: &Adata, val: T) -> Adata {
    if contains(set, val) {
        return set.clone();
    }
    Adata::concat([val.bytes().as_ref(), set])
}
pub fn del<T: SetItem>(set: &Adata, val: T) -> Adata {
    if !contains(set, val) {
        return set.clone();
    }
    from_iter(iter(set).filter(|x: &T| *x != val))
}
/// First list followed by items present only in the second one. It is the first list itself
/// when there are none, so a defined empty list stays defined.
pub fn union<T: SetItem>(a: &Adata, b: &Adata) -> Adata {
    if iter::<T>(b).all(|x| contains(a, x)) {
        return a.clone();
    }
    from_iter(iter::<T>(a).chain(iter(b).filter(|x| !contains(a, *x))))
}
/// Sorted list, usually the same one.
pub fn sorted<T: SetItem>(set: &Adata) -> Adata {
    if iter::<T>(set).is_sorted() {
        return set.clone();
    }
    let mut v: Vec<T> = iter(set).collect();
    v.sort_unstable();
    from_iter(v)
}
/// The list with the first one of equal items only, `None` when all are different.
pub fn without_repeated<T: SetItem>(set: &[u8]) -> Option<Adata> {
    if iter::<T>(set).is_sorted_by(|a, b| a < b) {
        return None;
    }
    let mut items: SmallVec<[(T, usize); 16]> = iter(set).enumerate().map(|(i, x)| (x, i)).collect();
    items.sort_unstable();
    items.dedup_by_key(|x| x.0);
    if items.len() * T::LEN == set.len() {
        return None;
    }
    items.sort_unstable_by_key(|x| x.1);
    Some(from_iter(items.into_iter().map(|x| x.0)))
}
/// Drop non-transitive extended communities which are not allowed (`ec_set_del_nontrans`).
pub fn ec_del_nontrans(set: &Adata, is_allowed: impl Fn(u64) -> bool) -> Adata {
    let is_transitive = |e: u64| (e >> 32) as u32 & EC_TBIT == 0;
    ec_retain(set, |e| is_transitive(e) || is_allowed(e)).unwrap_or_else(|| set.clone())
}
/// Keep some extended communities. `None` when these are all.
pub fn ec_retain(set: &[u8], is_kept: impl Fn(u64) -> bool) -> Option<Adata> {
    let is_whole = iter::<u64>(set).all(&is_kept);
    (!is_whole).then(|| from_iter(iter::<u64>(set).filter(|e| is_kept(*e))))
}

/// Lowest item (`int_set_min` and others).
pub fn min<T: SetItem>(set: &[u8]) -> Option<T> {
    iter(set).min()
}
pub fn max<T: SetItem>(set: &[u8]) -> Option<T> {
    iter(set).max()
}

/// Append `(65000,100)`.
pub fn push_community(out: &mut String, c: u32) {
    out.push('(');
    push_num(out, c >> 16);
    out.push(',');
    push_num(out, c & 0xffff);
    out.push(')');
}
pub fn format_community(c: u32) -> String {
    text(c, push_community)
}
/// Append `(rt, 65000, 100)` or `(generic, 0x..., 0x...)` (`ec_format`).
pub fn push_ec(out: &mut String, ec: u64) {
    let ty = (ec >> 48) as u16;
    // The low bits of the high octet say how the key is encoded.
    let unknown;
    let kind = match ty & 0xf0ff {
        k if k == EcKind::Rt as u16 => "rt",
        k if k == EcKind::Ro as u16 => "ro",
        _ => {
            unknown = format!("unknown 0x{ty:x}");
            &unknown
        }
    };
    let (high, low) = ((ec >> 32) as u32, ec as u32);
    let (key, val) = ((ec >> 16) as u32, ec & 0xffff);
    let _ = match ty >> 8 {
        0x00 | 0x40 => write!(out, "({kind}, {}, {low})", high & 0xffff),
        0x01 | 0x41 => write!(out, "({kind}, {}, {val})", Ip4(key)),
        0x02 | 0x42 => write!(out, "({kind}, {key}, {val})"),
        _ => write!(out, "(generic, 0x{high:x}, 0x{low:x})"),
    };
}
pub fn format_ec(ec: u64) -> String {
    text(ec, push_ec)
}
/// Append `(65000, 1, 2)`.
pub fn push_lc(out: &mut String, c: Lc) {
    for (n, before) in [(c.asn, "("), (c.ldp1, ", "), (c.ldp2, ", ")] {
        out.push_str(before);
        push_num(out, n);
    }
    out.push(')');
}
pub fn format_lc(c: Lc) -> String {
    text(c, push_lc)
}
fn text<T>(item: T, push: fn(&mut String, T)) -> String {
    let mut out = String::new();
    push(&mut out, item);
    out
}
/// Items separated by spaces (`int_set_format` and others). The C functions
/// return parts of long lists, as they write to a buffer of limited size.
pub fn format<T: SetItem>(set: &[u8], item: impl Fn(T) -> String) -> String {
    iter(set).map(item).collect::<Vec<_>>().join(" ")
}

/// Port of `nest/a-set_test.c`
#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: u32 = 10;

    fn sequence<T: SetItem>(range: std::ops::Range<u32>, item: fn(u32) -> T) -> Adata {
        range.fold([].into(), |set, i| add(&set, item(i)))
    }
    fn size<T: SetItem>(set: &[u8]) -> u32 {
        iter::<T>(set).len() as u32
    }

    fn check<T: SetItem + std::fmt::Debug>(item: fn(u32) -> T) {
        let set = sequence(0..SIZE, item);
        assert_eq!(set.len(), SIZE as usize * T::LEN);
        assert!((0..SIZE).all(|i| contains(&set, item(i))));
        assert!(!contains(&set, item(!0)));
        assert!(!contains(&set, item(SIZE)));
        assert!(iter::<T>(&set).eq((0..SIZE).map(item)));

        assert!(union::<T>(&set, &sequence(2..SIZE, item)).ptr_eq(&set));
        let both = union::<T>(&set, &sequence(SIZE..2 * SIZE, item));
        assert_eq!(both, sequence(0..2 * SIZE, item));

        let mut rest = set.clone();
        for i in 0..SIZE {
            rest = del(&rest, item(i));
            assert_eq!(size::<T>(&rest), SIZE - 1 - i);
        }
        assert_eq!(size::<T>(&set), SIZE);
        assert_eq!(del(&set, item(SIZE)), set);

        let reversed = (0..SIZE).fold(Adata::from([]), |set, i| prepend(&set, item(i)));
        assert!(iter::<T>(&reversed).eq((0..SIZE).rev().map(item)));
        assert_eq!(prepend(&reversed, item(3)), reversed);
        assert_eq!(sorted::<T>(&reversed), set);
        assert!(sorted::<T>(&set).ptr_eq(&set));
        assert!(without_repeated::<T>(&set).is_none() && without_repeated::<T>(&reversed).is_none());
        let repeated = from_iter([5, 3, 5, 5, 4, 3, 0].map(item));
        assert_eq!(without_repeated::<T>(&repeated), Some(from_iter([5, 3, 4, 0].map(item))));
        assert_eq!((min::<T>(&reversed), max::<T>(&reversed)), (Some(item(0)), Some(item(SIZE - 1))));
        assert_eq!(min::<T>(&[]), None);

        // Every place in lists of all lengths up to several parts of them
        for size in 0..40 {
            let set = from_iter((0..size).map(item));
            assert!((0..45).all(|i| contains(&set, item(i)) == (i < size)));
        }
    }

    #[test]
    fn operations() {
        check(|i| i);
        check(|i| i as u64);
        check(|i| Lc { asn: i, ldp1: 0, ldp2: 1 });
        check(|i| Lc { asn: 1, ldp1: 2, ldp2: i });
    }

    #[test]
    fn community_text() {
        let set = sequence(0..SIZE, |i| i);
        assert_eq!(
            format(&set, |i: u32| Ip4(i).to_string()),
            "0.0.0.0 0.0.0.1 0.0.0.2 0.0.0.3 0.0.0.4 0.0.0.5 0.0.0.6 0.0.0.7 0.0.0.8 0.0.0.9"
        );
        assert_eq!(
            format(&set, format_community),
            "(0,0) (0,1) (0,2) (0,3) (0,4) (0,5) (0,6) (0,7) (0,8) (0,9)"
        );
        assert_eq!(format(&set, |i: u32| i.to_string()), "0 1 2 3 4 5 6 7 8 9");
        assert_eq!(format_community(65000 << 16 | 65535), "(65000,65535)");
        let lc = sequence(0..2, |i| Lc { asn: 65000, ldp1: !0, ldp2: i });
        assert_eq!(format(&lc, format_lc), "(65000, 4294967295, 0) (65000, 4294967295, 1)");
    }

    #[test]
    fn extended_community_text() {
        let set = sequence(0..SIZE, |i| {
            let kind = [EcKind::Rt, EcKind::Ro][i as usize % 2];
            i as u64 + if i == 0 { 0 } else { (kind as u64) << 48 }
        });
        assert_eq!(
            format(&set, format_ec),
            "(unknown 0x0, 0, 0) (ro, 0, 1) (rt, 0, 2) (ro, 0, 3) (rt, 0, 4) (ro, 0, 5) (rt, 0, 6) \
             (ro, 0, 7) (rt, 0, 8) (ro, 0, 9)"
        );
        for (ec, s) in [
            (ec_as2(EcKind::Rt, 65000, 1 << 24), "(rt, 65000, 16777216)"),
            (ec_as4(EcKind::Ro, 200000, 65535), "(ro, 200000, 65535)"),
            (ec_ip4(EcKind::Rt, 0x0a000001, 5), "(rt, 10.0.0.1, 5)"),
            (ec_as2(EcKind::Rt, 1, 2) | (EC_TBIT as u64) << 32, "(unknown 0x4002, 1, 2)"),
            (ec_generic(0x03001234, 0xabcdef), "(generic, 0x3001234, 0xabcdef)"),
            (0x0106_0a00_0001_0002, "(unknown 0x106, 10.0.0.1, 2)"),
        ] {
            assert_eq!(format_ec(ec), s);
        }
    }

    #[test]
    fn nontransitive() {
        let set = from_iter([ec_as2(EcKind::Rt, 1, 2), 0x4002_0001_0000_0002, ec_generic(0x80000000, 1)]);
        let rest = from_iter([ec_as2(EcKind::Rt, 1, 2), ec_generic(0x80000000, 1)]);
        assert_eq!(*ec_del_nontrans(&set, |_| false), *rest);
        assert_eq!(*ec_del_nontrans(&set, |e| e >> 48 == 0x4002), *set);
    }
}
