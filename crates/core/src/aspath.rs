//! AS paths (`nest/a-path.c`): sequences of segments with 4-octet AS numbers in
//! network order.

use crate::attrs::Adata;
use crate::filter::{PathMask, Tree};

pub const AS_PATH_SET: u8 = 1;
pub const AS_PATH_SEQUENCE: u8 = 2;
pub const AS_PATH_CONFED_SEQUENCE: u8 = 3;
pub const AS_PATH_CONFED_SET: u8 = 4;
pub const AS_PATH_MAXLEN: usize = 10000;
pub const AS_TRANS: u32 = 23456;

/// Segments of a valid path: type and AS numbers.
pub fn segments(
    path: &[u8],
) -> impl Iterator<Item = (u8, impl DoubleEndedIterator<Item = u32> + ExactSizeIterator + '_)> + '_ {
    let mut rest = path;
    std::iter::from_fn(move || {
        let (&[ty, n], tail) = rest.split_first_chunk::<2>()?;
        let (seg, tail) = tail.split_at(n as usize * 4);
        rest = tail;
        Some((ty, seg.chunks_exact(4).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))))
    })
}

macro_rules! path_fns {
    ($($(#[$m:meta])* fn $name:ident($($a:ident: $t:ty),*) $(-> $r:ty)?;)*) => {
        $($(#[$m])* pub fn $name($($a: $t),*) $(-> $r)? { $(let _ = $a;)* todo!() })*
    };
}

path_fns! {
    /// Check a received path with AS numbers of `bs` octets. `sets` and
    /// `confed` allow the respective segments (`as_path_valid`).
    fn valid(data: &[u8], bs: usize, sets: bool, confed: bool) -> Result<(), String>;
    fn from_16(data: &[u8]) -> Vec<u8>;
    fn to_16(path: &[u8]) -> Vec<u8>;
    fn contains_as4(path: &[u8]) -> bool;
    fn contains_confed(path: &[u8]) -> bool;
    fn contains_set(path: &[u8]) -> bool;
    fn strip_confed(path: &[u8]) -> Adata;
    /// Prepend to a segment of type `seq` (`as_path_prepend2`).
    fn prepend(path: &[u8], seq: u8, asn: u32) -> Adata;
    /// Replace 4-octet AS numbers by `AS_TRANS` (`as_path_to_old`).
    fn to_old(path: &[u8]) -> Adata;
    /// Keep the first `num` AS numbers (`as_path_cut`).
    fn cut(path: &[u8], num: u32) -> Adata;
    fn merge(p1: &[u8], p2: &[u8]) -> Adata;
    /// Text such as `1 2 {3 4} (5)`.
    fn format(path: &[u8]) -> String;
    /// Length for route selection.
    fn len(path: &[u8]) -> u32;
    fn first(path: &[u8]) -> Option<u32>;
    fn first_regular(path: &[u8]) -> Option<u32>;
    fn last(path: &[u8]) -> Option<u32>;
    fn last_nonaggregated(path: &[u8]) -> u32;
    fn contains(path: &[u8], asn: u32, min: u32) -> bool;
    fn match_set(path: &[u8], set: &Tree) -> bool;
    fn matches(path: &[u8], mask: &PathMask) -> bool;
    /// Keep (`pos`) or delete AS numbers matching the set or number.
    fn filter(path: &[u8], set: &crate::filter::Val, pos: bool) -> Adata;
    fn compare(p1: &[u8], p2: &[u8]) -> std::cmp::Ordering;
}
