//! Sets of values as sorted lists of intervals (`filter/tree.c`).
//!
//! The original has balanced trees of nodes. Arrays need a tenth of the memory, and a
//! search in a large set does not wait for the memory so often.

use super::{Ty, Val};
use crate::sets::Lc;
use std::cmp::Ordering;
use std::rc::Rc;

/// Item of a set or label of a `case`.
#[derive(Clone, Debug)]
pub struct Interval {
    pub from: Val,
    pub to: Val,
    /// Number of the branch of a `case`, zero in sets.
    pub branch: u32,
}
impl Interval {
    pub fn new(from: Val, to: Val) -> Interval {
        Interval { from, to, branch: 0 }
    }
    pub fn contains(&self, v: &Val) -> bool {
        // Quads and IPv4 addresses are interchangeable.
        matches!(self.from.compare(v), Some(Ordering::Less | Ordering::Equal))
            && matches!(self.to.compare(v), Some(Ordering::Greater | Ordering::Equal))
    }
}

/// Set of values of one type, or labels of a `case`. Never empty.
#[derive(Debug)]
pub struct Intervals {
    ty: Ty,
    ends: Ends,
    /// Numbers of branches of a `case`, nothing for a set.
    branches: Box<[u32]>,
}

/// Disjoint intervals in ascending order.
#[derive(Debug)]
enum Ends {
    /// Numbers, pairs, quads and enumerations
    Word(Box<[(u32, u32)]>),
    Ec(Box<[(u64, u64)]>),
    Lc(Box<[(Lc, Lc)]>),
    Other(Box<[(Val, Val)]>),
}

/// Index of the interval with the value.
#[inline]
fn find<T: Ord>(ends: &[(T, T)], v: &T) -> Option<usize> {
    let i = ends.partition_point(|(from, _)| from <= v).checked_sub(1)?;
    (*v <= ends[i].1).then_some(i)
}

fn word(v: &Val) -> Option<u32> {
    match v {
        Val::Int(w) | Val::Pair(w) | Val::Quad(w) | Val::Enum(_, w) => Some(*w),
        _ => None,
    }
}
impl Ends {
    fn new(items: &[Interval]) -> Ends {
        fn all<T>(items: &[Interval], f: impl Fn(&Val) -> Option<T>) -> Option<Box<[(T, T)]>> {
            items.iter().map(|i| Some((f(&i.from)?, f(&i.to)?))).collect()
        }
        let ec = |v: &Val| if let Val::Ec(e) = v { Some(*e) } else { None };
        let lc = |v: &Val| if let Val::Lc(l) = v { Some(*l) } else { None };
        (all(items, word).map(Ends::Word))
            .or_else(|| all(items, ec).map(Ends::Ec))
            .or_else(|| all(items, lc).map(Ends::Lc))
            .unwrap_or_else(|| Ends::Other(items.iter().map(|i| (i.from.clone(), i.to.clone())).collect()))
    }
}

impl Intervals {
    /// Set of the given items of one type, optionally with overlapping ones merged
    /// (`build_tree`). Overlapping intervals which should not be merged result in
    /// `None`, like an empty list.
    pub fn build(mut items: Vec<Interval>, merge: bool) -> Option<Rc<Intervals>> {
        items.sort_by(|a, b| a.from.compare(&b.from).unwrap_or(Ordering::Equal));
        let mut kept: Vec<Interval> = Vec::with_capacity(items.len());
        for i in items {
            match kept.last_mut() {
                Some(last) if last.to.compare(&i.from) != Some(Ordering::Less) => {
                    if !merge {
                        return None;
                    }
                    if last.to.compare(&i.to) == Some(Ordering::Less) {
                        last.to = i.to;
                    }
                }
                _ => kept.push(i),
            }
        }
        let has_branches = kept.iter().any(|i| i.branch != 0);
        let branches = kept.iter().map(|i| i.branch).filter(|_| has_branches).collect();
        Some(Rc::new(Intervals { ty: kept.first()?.from.ty(), ends: Ends::new(&kept), branches }))
    }

    /// Type of elements.
    #[inline]
    pub fn ty(&self) -> Ty {
        self.ty
    }

    /// Index of the interval containing the value (`find_tree`). A value of another
    /// type is not in the set; the C code returns an arbitrary interval for it.
    fn position(&self, v: &Val) -> Option<usize> {
        // Quads and IPv4 addresses are interchangeable.
        let converted = v.convert(self.ty);
        let v = converted.as_ref().unwrap_or(v);
        if v.ty() != self.ty {
            return None;
        }
        match (&self.ends, v) {
            (Ends::Word(e), v) => find(e, &word(v)?),
            (Ends::Ec(e), Val::Ec(v)) => find(e, v),
            (Ends::Lc(e), Val::Lc(v)) => find(e, v),
            (Ends::Other(e), v) => {
                let i = e.partition_point(|i| i.0.compare(v) != Some(Ordering::Greater)).checked_sub(1)?;
                (v.compare(&e[i].1) != Some(Ordering::Greater)).then_some(i)
            }
            _ => None,
        }
    }
    pub fn contains(&self, v: &Val) -> bool {
        self.position(v).is_some()
    }
    /// Branch of a `case` for the value.
    pub fn branch(&self, v: &Val) -> Option<u32> {
        self.position(v).map(|i| self.branches.get(i).copied().unwrap_or(0))
    }
    /// The same as `contains` for the content of a number, pair, quad or
    /// enumeration, whose type the caller has checked.
    #[inline]
    pub fn contains_word(&self, v: u32) -> bool {
        matches!(&self.ends, Ends::Word(e) if find(e, &v).is_some())
    }
    #[inline]
    pub fn contains_ec(&self, v: u64) -> bool {
        matches!(&self.ends, Ends::Ec(e) if find(e, &v).is_some())
    }
    #[inline]
    pub fn contains_lc(&self, v: Lc) -> bool {
        matches!(&self.ends, Ends::Lc(e) if find(e, &v).is_some())
    }

    /// `same_tree`
    pub fn same(a: Option<&Rc<Intervals>>, b: Option<&Rc<Intervals>>) -> bool {
        match (a, b) {
            (None, None) => true,
            (Some(a), Some(b)) => Rc::ptr_eq(a, b) || a.is_same(b),
            _ => false,
        }
    }
    fn is_same(&self, o: &Intervals) -> bool {
        self.ty == o.ty
            && self.branches == o.branches
            && match (&self.ends, &o.ends) {
                (Ends::Word(a), Ends::Word(b)) => a == b,
                (Ends::Ec(a), Ends::Ec(b)) => a == b,
                (Ends::Lc(a), Ends::Lc(b)) => a == b,
                (Ends::Other(a), Ends::Other(b)) => {
                    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.0.same(&b.0) && a.1.same(&b.1))
                }
                _ => false,
            }
    }

    /// All intervals in ascending order (`tree_walk`).
    pub fn iter(&self) -> impl Iterator<Item = (Val, Val)> + '_ {
        let ty = self.ty;
        let word = move |w: u32| match ty {
            Ty::Pair => Val::Pair(w),
            Ty::Quad => Val::Quad(w),
            t if t.is_enum() => Val::Enum(t, w),
            _ => Val::Int(w),
        };
        let count = match &self.ends {
            Ends::Word(e) => e.len(),
            Ends::Ec(e) => e.len(),
            Ends::Lc(e) => e.len(),
            Ends::Other(e) => e.len(),
        };
        (0..count).map(move |i| match &self.ends {
            Ends::Word(e) => (word(e[i].0), word(e[i].1)),
            Ends::Ec(e) => (Val::Ec(e[i].0), Val::Ec(e[i].1)),
            Ends::Lc(e) => (Val::Lc(e[i].0), Val::Lc(e[i].1)),
            Ends::Other(e) => e[i].clone(),
        })
    }

    /// `[1, 2..3]`
    pub fn format(t: Option<&Rc<Intervals>>) -> String {
        let text = |(from, to): (Val, Val)| if from.same(&to) { from.to_string() } else { format!("{from}..{to}") };
        let items: Vec<String> = t.iter().flat_map(|t| t.iter()).map(text).collect();
        format!("[{}]", items.join(", "))
    }
}

/// Tests from `filter/tree_test.c`.
#[cfg(test)]
mod tests {
    use super::*;

    const MAX_HEIGHT: u32 = 13;

    fn random(state: &mut u64) -> u32 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state >> 16) as u32
    }
    fn range(from: u32, to: u32) -> Interval {
        Interval::new(Val::Int(from), Val::Int(to))
    }
    fn build(ranges: &[(u32, u32)], merge: bool) -> Option<Rc<Intervals>> {
        Intervals::build(ranges.iter().map(|&(a, b)| range(a, b)).collect(), merge)
    }

    #[test]
    fn order_of_items_does_not_matter() {
        let mut state = 1;
        for height in 1..MAX_HEIGHT {
            let count = (2 << height) - 1;
            let mut items: Vec<_> = (0..count).map(|i| (i, i)).collect();
            let expected = build(&items, true).unwrap();
            assert!(expected.iter().map(|i| i.0.to_string()).eq((0..count).map(|i| i.to_string())));
            for _ in 0..3 {
                for i in (1..items.len()).rev() {
                    items.swap(i, random(&mut state) as usize % (i + 1));
                }
                assert!(Intervals::same(build(&items, false).as_ref(), Some(&expected)));
            }
        }
    }

    #[test]
    fn finding() {
        for height in 1..MAX_HEIGHT {
            let count = (2 << height) - 1;
            let items: Vec<_> = (0..count).map(|i| Interval { branch: 3 * i, ..range(i, i) }).collect();
            let t = Intervals::build(items, false).unwrap();
            for i in 0..count {
                assert_eq!(t.branch(&Val::Int(i)), Some(3 * i));
            }
            assert_eq!(t.branch(&Val::Int(count)), None);
        }
    }

    #[test]
    fn finding_in_ranges() {
        let mut state = 2;
        for count in [1u32, 3, 100, 5000] {
            let mut next = 0u32;
            let mut ranges = Vec::new();
            for _ in 0..count {
                let from = next + random(&mut state) % 3 + 1;
                next = from + random(&mut state) % (u32::MAX / count / 2);
                ranges.push((from, next));
            }
            let t = build(&ranges, true).unwrap();
            for (i, &(a, b)) in ranges.iter().enumerate() {
                for v in [a, b, a + (b - a) / 2] {
                    let n = t.position(&Val::Int(v)).unwrap();
                    let (from, to) = t.iter().nth(n).unwrap();
                    assert!(from.same(&Val::Int(a)) && to.same(&Val::Int(b)) && t.contains_word(v));
                }
                let gap = i == 0 || ranges[i - 1].1 < a - 1;
                assert_eq!(t.contains(&Val::Int(a - 1)), !gap);
            }
        }
    }

    #[test]
    fn merging() {
        let text = |t: Option<Rc<Intervals>>| Intervals::format(t.as_ref());
        let v = [(5, 9), (1, 3), (2, 6), (20, 30), (22, 24), (10, 10)];
        assert_eq!(text(build(&v, true)), "[1..9, 10, 20..30]");
        assert!(build(&v, false).is_none());
        assert_eq!(text(build(&[(4, 5), (1, 3)], false)), "[1..3, 4..5]");
        assert_eq!(text(build(&[], true)), "[]");
    }

    #[test]
    fn foreign_values() {
        let t = build(&[(1, 1), (5, 5)], true).unwrap();
        assert!(!t.contains(&Val::Pair(1)) && !t.contains(&Val::Bool(true)) && !t.contains(&Val::Void));
        let ip = |a, b, c, d| Val::Ip(bird_lib::Ip4::new(a, b, c, d).into());
        let item = Interval::new(ip(1, 2, 3, 0), ip(1, 2, 3, 255));
        let t = Intervals::build(vec![item.clone()], true).unwrap();
        for (v, expected) in
            [(Val::Quad(0x01020304), true), (Val::Quad(0x01020404), false), (Val::Int(0x01020304), false)]
        {
            assert_eq!((t.contains(&v), item.contains(&v)), (expected, expected));
        }
    }

    /// Every representation gives the same items back and finds their ends.
    #[test]
    fn types_of_values() {
        let lc = |n| Val::Lc(Lc { asn: 1, ldp1: n, ldp2: 7 });
        let ip6 = |n: u128| Val::Ip(bird_lib::Ip6::from_u128(0x2001 << 112 | n).into());
        let kinds: [&dyn Fn(u32) -> Val; 9] = [
            &Val::Int,
            &Val::Pair,
            &Val::Quad,
            &|n| Val::Enum(Ty::EnumRts, n),
            &|n| Val::Ec(5 << 32 | n as u64),
            &lc,
            &|n| ip6(n.into()),
            &|n| Val::Rd(bird_lib::Rd(n.into())),
            &|n| Val::Mac(bird_lib::MacAddr([1, 2, 3, 4, 5, n as u8])),
        ];
        for value in kinds {
            let items = [(30, 40), (10, 20)].map(|(a, b)| Interval::new(value(a), value(b)));
            let t = Intervals::build(items.into(), true).unwrap();
            assert_eq!(t.ty(), value(0).ty());
            let expected = format!("[{}..{}, {}..{}]", value(10), value(20), value(30), value(40));
            assert_eq!(Intervals::format(Some(&t)), expected);
            for n in 0..50 {
                assert_eq!(t.contains(&value(n)), matches!(n, 10..=20 | 30..=40), "{}", value(n));
            }
        }
    }
}
