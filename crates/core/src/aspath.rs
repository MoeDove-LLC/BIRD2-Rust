//! AS paths (`nest/a-path.c`): sequences of segments with 4-octet AS numbers in
//! network order.
//!
//! Paths are checked by [`valid`] when they enter the daemon. The other
//! functions ignore everything after a damaged segment.

use crate::attrs::Adata;
use crate::filter::{Intervals, PathMask, PathMaskItem, Ty, Val};
use bird_lib::digits::push_num;
use std::cmp::Ordering;

pub const AS_PATH_SET: u8 = 1;
pub const AS_PATH_SEQUENCE: u8 = 2;
pub const AS_PATH_CONFED_SEQUENCE: u8 = 3;
pub const AS_PATH_CONFED_SET: u8 = 4;
pub const AS_PATH_MAXLEN: usize = 10000;
pub const AS_TRANS: u32 = 23456;

/// Segments as slices with their headers; AS numbers have `bs` octets.
fn raw_segments(path: &[u8], bs: usize) -> impl Iterator<Item = &[u8]> {
    let mut rest = path;
    std::iter::from_fn(move || {
        let len = 2 + bs * *rest.get(1)? as usize;
        let (seg, tail) = rest.split_at_checked(len)?;
        rest = tail;
        Some(seg)
    })
}

/// Segments of a valid path: type and AS numbers.
pub fn segments(
    path: &[u8],
) -> impl Iterator<Item = (u8, impl DoubleEndedIterator<Item = u32> + ExactSizeIterator + Clone + '_)> + '_ {
    raw_segments(path, 4).map(|seg| (seg[0], seg[2..].as_chunks().0.iter().map(|c| u32::from_be_bytes(*c))))
}

/// All AS numbers regardless of segments (`as_path_walk`).
#[inline]
pub fn asns(path: &[u8]) -> Asns<'_> {
    Asns { segment: [].iter(), rest: path }
}
/// See [`asns`]. Nearly all paths have one segment.
#[derive(Clone)]
pub struct Asns<'a> {
    segment: std::slice::Iter<'a, [u8; 4]>,
    rest: &'a [u8],
}
impl Iterator for Asns<'_> {
    type Item = u32;
    #[inline]
    fn next(&mut self) -> Option<u32> {
        loop {
            if let Some(a) = self.segment.next() {
                return Some(u32::from_be_bytes(*a));
            }
            let len = 2 + 4 * *self.rest.get(1)? as usize;
            let (segment, rest) = self.rest.split_at_checked(len)?;
            (self.segment, self.rest) = (segment[2..].as_chunks().0.iter(), rest);
        }
    }
}

/// Another step of a walk through all AS numbers, for those which cannot keep a borrowed
/// iterator. `state` is zero at the beginning; it has the position in the path and, in
/// the lowest octet, how many AS numbers of the segment are left there.
pub fn next(path: &[u8], state: &mut u32) -> Option<u32> {
    let (mut pos, mut left) = ((*state >> 8) as usize, *state as u8);
    while left == 0 {
        left = *path.get(pos + 1)?;
        pos += 2;
        path.get(pos..pos + 4 * left as usize)?;
    }
    let asn = path.get(pos..)?.first_chunk()?;
    *state = u32::try_from(pos + 4).ok()? << 8 | u32::from(left - 1);
    Some(u32::from_be_bytes(*asn))
}

fn is_set(ty: u8) -> bool {
    matches!(ty, AS_PATH_SET | AS_PATH_CONFED_SET)
}

fn is_confed(ty: u8) -> bool {
    matches!(ty, AS_PATH_CONFED_SEQUENCE | AS_PATH_CONFED_SET)
}

/// Contribution of a segment with `n` AS numbers to the path length.
fn metric(ty: u8, n: usize) -> u32 {
    match ty {
        AS_PATH_SET => 1,
        AS_PATH_SEQUENCE => n as u32,
        _ => 0,
    }
}

/// Check a received path with AS numbers of `bs` octets. `sets` and `confed`
/// allow the respective segments (`as_path_valid`).
pub fn valid(data: &[u8], bs: usize, sets: bool, confed: bool) -> Result<(), String> {
    let mut rest = data;
    let mut zero = None;
    while !rest.is_empty() {
        let bad = |what: &str, val: usize| Err(format!("{what} ({val}) at {}", data.len() - rest.len()));
        let [ty, n, ..] = *rest else { return bad("segment framing error", 0) };
        let Some((_, tail)) = rest.split_at_checked(2 + bs * n as usize) else {
            return bad("segment framing error", rest.len());
        };
        let ty_num = ty as usize;
        match ty {
            AS_PATH_SET if !sets => return bad("AS_SET segment", ty_num),
            AS_PATH_CONFED_SEQUENCE if !confed => return bad("AS_CONFED_SEQUENCE segment", ty_num),
            AS_PATH_CONFED_SET if !sets || !confed => return bad("AS_CONFED_SET segment", ty_num),
            AS_PATH_SET | AS_PATH_SEQUENCE | AS_PATH_CONFED_SEQUENCE | AS_PATH_CONFED_SET => {}
            _ => return bad("unknown segment", ty_num),
        }
        if n == 0 {
            return bad("zero-length segment", ty_num);
        }
        let asns = &rest[2..rest.len() - tail.len()];
        let has_zero = match bs {
            4 => asns.as_chunks().0.contains(&[0; 4]),
            _ => asns.as_chunks().0.contains(&[0; 2]),
        };
        if has_zero {
            zero.get_or_insert(data.len() - rest.len());
        }
        rest = tail;
    }
    // RFC 7607 2
    zero.map_or(Ok(()), |pos| Err(format!("reserved AS number (0) at {pos}")))
}

/// Path with 4-octet AS numbers from one with 2-octet ones (`as_path_16to32`).
pub fn from_16(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 * data.len());
    for seg in raw_segments(data, 2) {
        out.extend(&seg[..2]);
        seg[2..].as_chunks().0.iter().for_each(|[a, b]| out.extend([0, 0, *a, *b]));
    }
    out
}

/// Path with 2-octet AS numbers (`as_path_32to16`). It should go through
/// [`to_old`] first, as higher AS numbers are cut.
pub fn to_16(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    for seg in raw_segments(path, 4) {
        out.extend(&seg[..2]);
        seg[2..].as_chunks().0.iter().for_each(|[_, _, a, b]| out.extend([*a, *b]));
    }
    out
}

pub fn contains_as4(path: &[u8]) -> bool {
    asns(path).any(|a| a > 0xffff)
}

pub fn contains_confed(path: &[u8]) -> bool {
    segments(path).any(|(ty, _)| is_confed(ty))
}

pub fn contains_set(path: &[u8]) -> bool {
    segments(path).any(|(ty, _)| is_set(ty))
}

/// Remove confederation segments (`as_path_strip_confed`).
pub fn strip_confed(path: &[u8]) -> Adata {
    raw_segments(path, 4).filter(|seg| !is_confed(seg[0])).collect::<Vec<_>>().concat().into()
}

/// Prepend to a segment of type `seq` (`as_path_prepend2`).
pub fn prepend(path: &[u8], seq: u8, asn: u32) -> Adata {
    let (n, rest) = match path {
        [ty, n, rest @ ..] if *ty == seq && *n < 255 => (n + 1, rest),
        _ => (1, path),
    };
    Adata::concat([&[seq, n], &asn.to_be_bytes(), rest])
}

/// Replace 4-octet AS numbers by `AS_TRANS` (`as_path_to_old`).
pub fn to_old(path: &[u8]) -> Adata {
    let mut out = Vec::with_capacity(path.len());
    for (ty, asns) in segments(path) {
        out.extend([ty, asns.len() as u8]);
        asns.for_each(|a| out.extend((if a > 0xffff { AS_TRANS } else { a }).to_be_bytes()));
    }
    out.into()
}

/// Cut the path to the length `num` in the usual metric (`as_path_cut`).
/// Confederation segments at the end are kept.
pub fn cut(path: &[u8], num: u32) -> Adata {
    let mut left = num;
    let mut out = Vec::with_capacity(path.len());
    for seg in raw_segments(path, 4) {
        let n = metric(seg[0], seg[1] as usize);
        if left < n {
            // Only a sequence may be longer than one.
            if left > 0 {
                out.extend([seg[0], left as u8]);
                out.extend(&seg[2..2 + 4 * left as usize]);
            }
            break;
        }
        left -= n;
        out.extend(seg);
    }
    out.into()
}

/// Concatenate paths (`as_path_merge`).
pub fn merge(p1: &[u8], p2: &[u8]) -> Adata {
    Adata::concat([p1, p2])
}

/// Text such as `1 2 {3 4} (5)`.
pub fn format(path: &[u8]) -> String {
    let mut out = String::new();
    push(&mut out, path);
    out
}
/// Append the text of a path.
pub fn push(out: &mut String, path: &[u8]) {
    for (i, (ty, asns)) in segments(path).enumerate() {
        let (open, close) = match ty {
            AS_PATH_SET => ("{", "}"),
            AS_PATH_CONFED_SEQUENCE => ("(", ")"),
            AS_PATH_CONFED_SET => ("({", "})"),
            _ => ("", ""),
        };
        out.push_str(if i > 0 { " " } else { "" });
        out.push_str(open);
        for (j, a) in asns.enumerate() {
            out.push_str(if j > 0 { " " } else { "" });
            push_num(out, a);
        }
        out.push_str(close);
    }
}

/// Length for route selection, where a set counts as one and confederation
/// segments are free (`as_path_getlen`).
pub fn len(path: &[u8]) -> u32 {
    segments(path).map(|(ty, asns)| metric(ty, asns.len())).sum()
}

/// The leftmost AS number, unless it is in a set or a confederation segment
/// (`as_path_get_first`).
pub fn first(path: &[u8]) -> Option<u32> {
    let (ty, mut asns) = segments(path).next()?;
    if ty == AS_PATH_SEQUENCE {
        asns.next()
    } else {
        None
    }
}

/// Like [`first`], but behind confederation segments
/// (`as_path_get_first_regular`).
pub fn first_regular(path: &[u8]) -> Option<u32> {
    let (ty, mut asns) = segments(path).find(|(ty, _)| !is_confed(*ty))?;
    if ty == AS_PATH_SEQUENCE {
        asns.next()
    } else {
        None
    }
}

/// The rightmost AS number, unless it is in a set (`as_path_get_last`).
pub fn last(path: &[u8]) -> Option<u32> {
    let (ty, mut asns) = segments(path).filter(|(_, asns)| asns.len() > 0).last()?;
    if is_set(ty) {
        None
    } else {
        asns.next_back()
    }
}

/// Origin of a route according to its path, RFC 6811 2.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Origin {
    As(u32),
    /// The path does not leave our AS or confederation.
    Own,
    /// Several numbers in a set
    Unknown,
}
/// The path decides by its last segment.
pub fn origin(path: &[u8]) -> Origin {
    match segments(path).filter(|(_, asns)| asns.len() > 0).last() {
        Some((ty, _)) if is_confed(ty) => Origin::Own,
        Some((AS_PATH_SEQUENCE, mut asns)) => asns.next_back().map_or(Origin::Own, Origin::As),
        Some(_) => Origin::Unknown,
        None => Origin::Own,
    }
}

/// The last AS number before the first set, or zero
/// (`as_path_get_last_nonaggregated`).
pub fn last_nonaggregated(path: &[u8]) -> u32 {
    let nonempty = segments(path).filter(|(_, asns)| asns.len() > 0);
    let last = nonempty.take_while(|(ty, _)| !is_set(*ty)).last();
    last.and_then(|(_, mut asns)| asns.next_back()).unwrap_or(0)
}

/// Whether the AS number occurs at least `min` times.
pub fn contains(path: &[u8], asn: u32, min: u32) -> bool {
    asns(path).filter(|a| *a == asn).take(min as usize).count() == min as usize
}

pub fn match_set(path: &[u8], set: &Intervals) -> bool {
    set.ty() == Ty::Int && asns(path).any(|a| set.contains_word(a))
}

/// Keep (`pos`) or delete AS numbers matching the set or number. Segments which
/// become empty are removed.
pub fn filter(path: &[u8], set: &Val, pos: bool) -> Adata {
    let matches = |a: u32| match set {
        Val::Int(i) => a == *i,
        Val::Set(Some(t)) => t.ty() == Ty::Int && t.contains_word(a),
        _ => false,
    };
    let mut out = Vec::with_capacity(path.len());
    for (ty, asns) in segments(path) {
        let kept: Vec<u32> = asns.filter(|a| matches(*a) == pos).collect();
        if !kept.is_empty() {
            out.extend([ty, kept.len() as u8]);
            kept.iter().for_each(|a| out.extend(a.to_be_bytes()));
        }
    }
    out.into()
}

/// Order by AS numbers; a path precedes its continuations. Paths which differ
/// just in segments are ordered by them.
pub fn compare(p1: &[u8], p2: &[u8]) -> Ordering {
    asns(p1).cmp(asns(p2)).then_with(|| p1.cmp(p2))
}

impl PathMaskItem {
    /// Does the item stand for one AS number?
    #[inline]
    fn matches(&self, asn: u32) -> bool {
        match self {
            PathMaskItem::Question => true,
            PathMaskItem::Asn(a) => *a == asn,
            PathMaskItem::Range(from, to) => (*from..=*to).contains(&asn),
            PathMaskItem::Set(Some(t)) => t.contains_word(asn),
            PathMaskItem::Set(None) | PathMaskItem::Asterisk | PathMaskItem::Loop => false,
        }
    }
}

/// State of the matching: one AS number of a sequence, or a whole set.
enum Position {
    Asn(u32),
    Set(Vec<u32>),
}

impl Position {
    fn matches(&self, item: &PathMaskItem) -> bool {
        match self {
            Position::Asn(a) => item.matches(*a),
            Position::Set(s) => s.iter().any(|a| item.matches(*a)),
        }
    }
}

fn positions(path: &[u8]) -> Vec<Position> {
    let mut out = Vec::with_capacity(path.len() / 4);
    for (ty, asns) in segments(path) {
        if is_set(ty) {
            out.push(Position::Set(asns.collect()));
        } else {
            out.extend(asns.map(Position::Asn));
        }
    }
    out
}

/// Match a path with a mask (`as_path_match`).
pub fn matches(path: &[u8], mask: &PathMask) -> bool {
    if path.len() < 4 * u64::BITS as usize && !contains_set(path) {
        matches_sequence(path, mask)
    } else {
        matches_any(path, mask)
    }
}

/// The same for paths without sets which are not extremely long: walks through the
/// automaton of [`matches_any`] with states in bits of a word.
fn matches_sequence(path: &[u8], mask: &PathMask) -> bool {
    // The state `i` is behind the first `i` AS numbers.
    let mut marked = 1u64;
    let mut repeat = false;
    for item in mask {
        match item {
            PathMaskItem::Loop => {
                repeat = true;
                continue;
            }
            // All bits from the lowest one up
            PathMaskItem::Asterisk => marked |= marked.wrapping_neg(),
            _ => {
                let matching = asns(path).enumerate().fold(0, |m, (i, a)| m | u64::from(item.matches(a)) << i);
                let mut next = (marked & matching) << 1;
                while repeat && (next & matching) << 1 & !next != 0 {
                    next |= (next & matching) << 1;
                }
                marked = next;
            }
        }
        repeat = false;
    }
    marked >> asns(path).count() & 1 != 0
}

/// The general case.
///
/// A set in the path may stand for any sequence of its AS numbers, so it is a
/// kind of a pattern as well. The path is therefore handled as a
/// nondeterministic automaton: its positions are states and items of the mask
/// are the input. A state is marked when some walk through the automaton leads
/// to it. The mask matches if the state behind the last position is marked at
/// the end. The mask has loops (`+`) in front of the repeated item.
fn matches_any(path: &[u8], mask: &PathMask) -> bool {
    let path = positions(path);
    let mut marked = vec![false; path.len() + 1];
    marked[0] = true;
    let mut repeat = false;
    for item in mask {
        match item {
            PathMaskItem::Loop => {
                repeat = true;
                continue;
            }
            PathMaskItem::Asterisk => {
                let Some(low) = marked.iter().position(|m| *m) else { return false };
                marked[low..].fill(true);
            }
            _ => marked = step(&path, &marked, item, repeat),
        }
        repeat = false;
    }
    marked[path.len()]
}

/// States reachable from the marked ones by the item, or by its repetition.
fn step(path: &[Position], marked: &[bool], item: &PathMaskItem, repeat: bool) -> Vec<bool> {
    let mut next = vec![false; marked.len()];
    for (i, pos) in path.iter().enumerate() {
        // All walks go forward, so `next[i]` is already final here.
        if !(marked[i] || repeat && next[i]) || !pos.matches(item) {
            continue;
        }
        let mut end = i;
        if let Position::Set(_) = pos {
            // The set may continue and the sets behind it may be skipped.
            while let Some(Position::Set(_)) = path.get(end) {
                next[end] = true;
                end += 1;
            }
        } else {
            end += 1;
        }
        next[end] = true;
    }
    next
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::Interval;
    use PathMaskItem::{Asn, Asterisk, Loop, Question, Range};

    /// Segments `(type, AS numbers)`
    fn path(segs: &[(u8, &[u32])]) -> Vec<u8> {
        let seg = |(ty, a): &(u8, &[u32])| {
            [vec![*ty, a.len() as u8], a.iter().flat_map(|a| a.to_be_bytes()).collect()].concat()
        };
        segs.iter().flat_map(seg).collect()
    }
    fn seq(a: &[u32]) -> Vec<u8> {
        path(&[(AS_PATH_SEQUENCE, a)])
    }
    fn mixed() -> Vec<u8> {
        path(&[
            (AS_PATH_CONFED_SEQUENCE, &[65001, 65002]),
            (AS_PATH_CONFED_SET, &[65003]),
            (AS_PATH_SEQUENCE, &[1, 2, 200000]),
            (AS_PATH_SET, &[4, 5]),
        ])
    }

    struct Random(u32);
    impl Random {
        fn next(&mut self) -> u32 {
            self.0 = self.0.wrapping_mul(1664525).wrapping_add(1013904223);
            self.0.rotate_left(16)
        }
    }
    const LENGTH: usize = 1000;

    fn random_path(rnd: &mut Random) -> (Adata, Vec<u32>) {
        let mut p: Adata = [].into();
        let mut asns: Vec<u32> = (0..LENGTH).map(|_| rnd.next()).collect();
        for a in &asns {
            p = prepend(&p, AS_PATH_SEQUENCE, *a);
        }
        asns.reverse();
        (p, asns)
    }

    /// `t_as_path_match`
    #[test]
    fn long_paths() {
        let mut rnd = Random(1);
        for _ in 0..30 {
            let (p, list) = random_path(&mut rnd);
            assert_eq!(valid(&p, 4, false, false), Ok(()));
            assert_eq!(segments(&p).count(), LENGTH.div_ceil(255));
            assert_eq!(len(&p), LENGTH as u32);
            assert!(asns(&p).eq(list.iter().copied()));
            let mut state = 0;
            assert!(std::iter::from_fn(|| next(&p, &mut state)).eq(list.iter().copied()));
            let mut mask: PathMask = list.iter().map(|a| Asn(*a)).collect();
            assert!(matches(&p, &mask));
            mask[LENGTH / 2] = Asn(list[LENGTH / 2] ^ 1);
            assert!(!matches(&p, &mask));
            assert_eq!((first(&p), last(&p)), (Some(list[0]), Some(list[LENGTH - 1])));
        }
    }

    /// `t_path_format`
    #[test]
    fn text() {
        let p = (4294967285..=4294967294).fold(Adata::from([]), |p, a| prepend(&p, AS_PATH_SEQUENCE, a));
        assert_eq!(format(&[]), "");
        assert_eq!(
            format(&p),
            "4294967294 4294967293 4294967292 4294967291 4294967290 4294967289 4294967288 4294967287 \
             4294967286 4294967285"
        );
        assert_eq!(format(&mixed()), "(65001 65002) ({65003}) 1 2 200000 {4 5}");
    }

    /// `t_path_include`
    #[test]
    fn inclusion() {
        let mut rnd = Random(2);
        let (p, list) = random_path(&mut rnd);
        for a in &list {
            let n = list.iter().filter(|x| *x == a).count();
            assert!(contains(&p, *a, n as u32));
            assert!(!contains(&p, *a, n as u32 + 1));
            assert_eq!(len(&filter(&p, &Val::Int(*a), true)), n as u32);
            assert_eq!(len(&filter(&p, &Val::Int(*a), false)), (LENGTH - n) as u32);
        }
        for _ in 0..1000 {
            let a = rnd.next();
            assert_eq!(contains(&p, a, 1), list.contains(&a));
        }
    }

    #[test]
    fn validation() {
        assert_eq!(valid(&mixed(), 4, true, true), Ok(()));
        assert_eq!(valid(&[], 4, false, false), Ok(()));
        assert_eq!(valid(&[2, 1, 0, 1], 2, false, false), Ok(()));
        let long = [seq(&[1]), vec![2, 2, 0, 0, 0, 1]].concat();
        let empty = [seq(&[1]), vec![2, 0]].concat();
        for (data, sets, confed, err) in [
            (&[2u8][..], true, true, "segment framing error (0) at 0"),
            (&long, true, true, "segment framing error (6) at 6"),
            (&mixed(), true, false, "AS_CONFED_SEQUENCE segment (3) at 0"),
            (&mixed(), false, true, "AS_CONFED_SET segment (4) at 10"),
            (&path(&[(2, &[1]), (1, &[2])]), false, true, "AS_SET segment (1) at 6"),
            (&path(&[(5, &[1])]), true, true, "unknown segment (5) at 0"),
            (&empty, true, true, "zero-length segment (2) at 6"),
        ] {
            assert_eq!(valid(data, 4, sets, confed), Err(err.into()));
        }
    }

    #[test]
    fn conversions() {
        let old = to_old(&mixed());
        assert_eq!(format(&old), "(65001 65002) ({65003}) 1 2 23456 {4 5}");
        assert!(contains_as4(&mixed()) && !contains_as4(&old));
        let short = to_16(&old);
        assert_eq!(short[..6], [3, 2, 0xfd, 0xe9, 0xfd, 0xea]);
        assert_eq!(from_16(&short), *old);

        assert_eq!(format(&strip_confed(&mixed())), "1 2 200000 {4 5}");
        assert!(contains_confed(&mixed()) && !contains_confed(&strip_confed(&mixed())));
        assert!(contains_set(&mixed()) && !contains_set(&seq(&[1])));
        assert_eq!(format(&merge(&seq(&[1]), &seq(&[2]))), "1 2");
    }

    #[test]
    fn prepending() {
        assert_eq!(*prepend(&seq(&[2, 3]), AS_PATH_SEQUENCE, 1), *seq(&[1, 2, 3]));
        assert_eq!(format(&prepend(&seq(&[2]), AS_PATH_CONFED_SEQUENCE, 1)), "(1) 2");
        let full = seq(&[7; 255]);
        assert_eq!(*prepend(&full, AS_PATH_SEQUENCE, 1), *[seq(&[1]), full.clone()].concat());
    }

    #[test]
    fn cutting() {
        let p = path(&[(2, &[1, 2]), (1, &[3, 4]), (3, &[5]), (2, &[6, 7])]);
        for (n, s) in [
            (0, ""),
            (1, "1"),
            (2, "1 2"),
            (3, "1 2 {3 4} (5)"),
            (4, "1 2 {3 4} (5) 6"),
            (9, "1 2 {3 4} (5) 6 7"),
        ] {
            assert_eq!(format(&cut(&p, n)), s);
            assert_eq!(len(&cut(&p, n)), n.min(5));
        }
    }

    #[test]
    fn ends() {
        assert_eq!(first(&mixed()), None);
        assert_eq!(first_regular(&mixed()), Some(1));
        assert_eq!(last(&mixed()), None);
        // Sets of confederations count as well.
        assert_eq!(last_nonaggregated(&mixed()), 65002);
        assert_eq!(last_nonaggregated(&strip_confed(&mixed())), 200000);
        let p = path(&[(1, &[1, 2]), (2, &[3]), (3, &[4, 5])]);
        assert_eq!((first(&p), first_regular(&p)), (None, None));
        assert_eq!((last(&p), last_nonaggregated(&p)), (Some(5), 0));
        // An empty segment does not count, except at the beginning.
        let p = path(&[(2, &[1]), (1, &[])]);
        assert_eq!((last(&p), last_nonaggregated(&p)), (Some(1), 1));
        assert_eq!(first(&path(&[(2, &[]), (2, &[1])])), None);
        for f in [first, first_regular, last] {
            assert_eq!(f(&[]), None);
        }
    }

    /// RFC 6811 2
    #[test]
    fn origins() {
        let one = |ty| origin(&path(&[(2, &[7]), (ty, &[1, 2])]));
        assert_eq!([1, 2, 3, 4].map(one), [Origin::Unknown, Origin::As(2), Origin::Own, Origin::Own]);
        assert_eq!((origin(&[]), origin(&path(&[(2, &[])]))), (Origin::Own, Origin::Own));
        // An empty segment does not count.
        assert_eq!(origin(&path(&[(2, &[1]), (1, &[])])), Origin::As(1));
    }

    #[test]
    fn filtering() {
        let p = path(&[(2, &[1, 2, 1]), (1, &[1]), (2, &[3, 1])]);
        assert_eq!(format(&filter(&p, &Val::Int(1), false)), "2 3");
        assert_eq!(format(&filter(&p, &Val::Int(1), true)), "1 1 {1} 1");
        assert_eq!(*filter(&p, &Val::Set(None), false), *p);
        assert_eq!(*filter(&p, &Val::Set(None), true), []);
    }

    #[test]
    fn numbers_from_a_set() {
        let item = |a, b| Interval::new(Val::Int(a), Val::Int(b));
        let set = Intervals::build(vec![item(2, 2), item(10, 20), item(64512, 65534)], false);
        let numbers = set.as_deref().unwrap();
        let p = path(&[(2, &[1, 2, 65000]), (1, &[9, 20]), (2, &[3])]);
        assert!(match_set(&p, numbers));
        assert!(match_set(&path(&[(2, &[1]), (1, &[9, 10])]), numbers));
        assert!(!match_set(&path(&[(2, &[1]), (1, &[9, 21])]), numbers));
        assert!(!match_set(&[], numbers));
        assert_eq!(format(&filter(&p, &Val::Set(set.clone()), true)), "2 65000 {20}");
        assert_eq!(format(&filter(&p, &Val::Set(set.clone()), false)), "1 {9} 3");

        let in_set = || PathMaskItem::Set(set.clone());
        let ok = |mask: PathMask| matches(&p, &mask);
        assert!(ok(vec![Asn(1), Loop, in_set(), Asn(3)]));
        assert!(ok(vec![Asn(1), in_set(), in_set(), in_set(), Asn(3)]));
        assert!(!ok(vec![Asn(1), in_set(), in_set(), Asn(3)]));
        assert!(!ok(vec![Loop, in_set(), Asterisk]));
    }

    #[test]
    fn ordering() {
        let list = [
            path(&[]),
            seq(&[1]),
            seq(&[1, 2]),
            path(&[(1, &[1, 2, 3])]),
            seq(&[1, 2, 3]),
            path(&[(3, &[1, 2, 3])]),
            seq(&[2]),
        ];
        for (i, a) in list.iter().enumerate() {
            for (j, b) in list.iter().enumerate() {
                assert_eq!(compare(a, b), i.cmp(&j), "{} {}", format(a), format(b));
            }
        }
    }

    #[test]
    fn masks() {
        let p = seq(&[1, 2, 3, 3, 3, 4]);
        let ok = |mask: PathMask| matches(&p, &mask);
        assert!(ok(vec![Asterisk]));
        assert!(ok(vec![Asn(1), Asterisk]));
        assert!(ok(vec![Asterisk, Asn(4)]));
        assert!(ok(vec![Asterisk, Asn(1), Asterisk, Asn(4), Asterisk]));
        assert!(ok(vec![Asn(1), Question, Range(2, 3), Asterisk, Asn(3), Question]));
        assert!(!ok(vec![]));
        assert!(!ok(vec![Asn(1)]));
        assert!(!ok(vec![Asterisk, Asn(3)]));
        assert!(!ok(vec![Asterisk, Asn(2), Asn(4), Asterisk]));
        assert!(!ok(vec![Question; 5]));
        assert!(ok(vec![Question; 6]));
        assert!(!ok(vec![Question; 7]));
        assert!(!ok(vec![Asn(9), Asterisk]));

        // 1 2 3+ 4
        assert!(ok(vec![Asn(1), Asn(2), Loop, Asn(3), Asn(4)]));
        assert!(ok(vec![Loop, Question]));
        assert!(ok(vec![Loop, Asn(1), Loop, Range(2, 3), Loop, Range(3, 4)]));
        assert!(!ok(vec![Asn(1), Asn(2), Loop, Asn(3)]));
        assert!(!ok(vec![Loop, Asn(2), Asterisk]));
        assert!(!ok(vec![Asn(1), Asn(2), Loop, PathMaskItem::Set(None), Asterisk]));
        // Repetition of `*` does not concern the next item.
        assert!(!ok(vec![Loop, Asterisk, Asn(2), Asn(4)]));

        let empty = |mask: PathMask| matches(&[], &mask);
        assert!(empty(vec![]) && empty(vec![Asterisk]) && empty(vec![Asterisk, Asterisk]));
        assert!(!empty(vec![Question]));
        assert!(!empty(vec![Loop, Question]));
    }

    /// Both ways of matching agree for all masks of three items and short paths.
    #[test]
    fn quick_matching() {
        let set = Intervals::build(vec![Interval::new(Val::Int(1), Val::Int(1))], true);
        let mut items = vec![vec![Asterisk]];
        for i in [Asn(1), Question, Range(2, 3), PathMaskItem::Set(set), PathMaskItem::Set(None)] {
            items.extend([vec![i.clone()], vec![Loop, i]]);
        }
        let mut counts = [0, 0];
        for n in 0..items.len().pow(3) {
            let mask = [n, n / items.len(), n / items.len().pow(2)].map(|i| items[i % items.len()].clone()).concat();
            for p in [&[][..], &[1], &[1, 1], &[2, 1, 1], &[1, 2, 2, 1], &[3, 1, 2, 2]] {
                // The second one has two segments.
                for p in [seq(p), path(&[(2, &p[..p.len() / 2]), (3, &p[p.len() / 2..])])] {
                    let expected = matches_any(&p, &mask);
                    assert_eq!(matches(&p, &mask), expected, "{mask:?} {}", format(&p));
                    counts[usize::from(expected)] += 1;
                }
            }
        }
        assert!(counts.iter().all(|c| *c > 1000));
        // The longest path matched this way, and one which is too long
        for n in [62, 63, 64, 65] {
            let p = seq(&vec![7; n]);
            assert!(matches(&p, &vec![Question; n]) && !matches(&p, &vec![Question; n - 1]));
            assert!(matches(&p, &vec![Loop, Asn(7)]) && !matches(&p, &vec![Loop, Asn(7), Asn(8)]));
            assert!(matches(&p, &vec![Asterisk, Asn(7), Asterisk]) && !matches(&p, &vec![Asterisk, Asn(8)]));
        }
    }

    #[test]
    fn masks_with_sets() {
        let p = path(&[(2, &[1]), (1, &[2, 3]), (2, &[4])]);
        let ok = |mask: PathMask| matches(&p, &mask);
        // The set stands for one or more of its members.
        assert!(ok(vec![Asn(1), Asn(2), Asn(4)]));
        assert!(ok(vec![Asn(1), Asn(3), Asn(2), Asn(3), Asn(4)]));
        assert!(ok(vec![Asn(1), Loop, Asn(3), Asn(4)]));
        assert!(!ok(vec![Asn(1), Asn(4)]));
        assert!(!ok(vec![Asn(1), Asn(5), Asn(4)]));
        assert!(ok(vec![Question; 7]));
        assert!(!ok(vec![Question; 2]));
        let sets = path(&[(1, &[1]), (4, &[2]), (2, &[3])]);
        assert!(matches(&sets, &vec![Asn(1), Asn(3)]));
        assert!(matches(&sets, &vec![Asn(1), Asn(2), Asn(3)]));
        assert!(!matches(&sets, &vec![Asn(2), Asn(3)]));
    }

    #[test]
    fn damaged_paths() {
        let p = [seq(&[1, 2]), vec![2, 200, 0]].concat();
        assert_eq!(format(&p), "1 2");
        assert_eq!((len(&p), last(&p)), (2, Some(2)));
        for d in [&p[..1], &p[..5], &[1, 0], &[9, 1, 0, 0, 0, 1]] {
            let _ = (first(d), last(d), first_regular(d), last_nonaggregated(d), cut(d, 1), to_old(d));
            let _ = (prepend(d, 2, 1), strip_confed(d), matches(d, &vec![Question]), from_16(d), to_16(d));
            let mut state = 0;
            assert!(std::iter::from_fn(|| next(d, &mut state)).eq(asns(d)));
        }
    }
}
