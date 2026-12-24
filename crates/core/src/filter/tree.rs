//! Sets of values as balanced trees of intervals (`filter/tree.c`).

use super::{Ty, Val};
use std::cmp::Ordering;
use std::rc::Rc;

/// Node of an interval tree: a set, or labels of a `case`.
#[derive(Clone, Debug)]
pub struct Tree {
    pub left: Option<Rc<Tree>>,
    pub right: Option<Rc<Tree>>,
    pub from: Val,
    pub to: Val,
    /// Number of the branch of a `case`, zero in sets.
    pub branch: u32,
}

impl Tree {
    /// Interval to be put into a tree.
    pub fn item(from: Val, to: Val) -> Tree {
        Tree { left: None, right: None, from, to, branch: 0 }
    }

    /// Build a balanced tree from intervals of one type, optionally merging
    /// overlapping ones (`build_tree`). Overlapping intervals which should not
    /// be merged result in `None`, like an empty list.
    pub fn build(mut items: Vec<Tree>, merge: bool) -> Option<Rc<Tree>> {
        items.sort_by(|a, b| a.from.compare(&b.from).unwrap_or(Ordering::Equal));
        let mut out: Vec<Option<Tree>> = Vec::with_capacity(items.len());
        for i in items {
            match out.last_mut() {
                Some(Some(last)) if last.to.compare(&i.from) != Some(Ordering::Less) => {
                    if !merge {
                        return None;
                    }
                    if last.to.compare(&i.to) == Some(Ordering::Less) {
                        last.to = i.to;
                    }
                }
                _ => out.push(Some(i)),
            }
        }

        fn balance(items: &mut [Option<Tree>]) -> Option<Rc<Tree>> {
            let mid = items.len() / 2;
            let mut n = items.get_mut(mid)?.take()?;
            n.left = balance(&mut items[..mid]);
            n.right = balance(&mut items[mid + 1..]);
            Some(Rc::new(n))
        }
        balance(&mut out)
    }

    /// Type of elements.
    pub fn ty(&self) -> Ty {
        self.from.ty()
    }

    /// Interval containing the value (`find_tree`). A value of another type is
    /// not in the set; the C code returns an arbitrary interval for it.
    pub fn find(&self, v: &Val) -> Option<&Tree> {
        // Quads and IPv4 addresses are interchangeable
        let converted = v.convert(self.ty());
        let v = converted.as_ref().unwrap_or(v);
        let mut t = self;
        loop {
            let next = match v.compare(&t.from)? {
                Ordering::Less => &t.left,
                _ if v.compare(&t.to)? == Ordering::Greater => &t.right,
                _ => return Some(t),
            };
            t = next.as_ref()?;
        }
    }

    /// `same_tree`
    pub fn same(a: Option<&Rc<Tree>>, b: Option<&Rc<Tree>>) -> bool {
        match (a, b) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                Rc::ptr_eq(a, b)
                    || a.from.ty() == b.from.ty()
                        && a.from.same(&b.from)
                        && a.to.same(&b.to)
                        && a.branch == b.branch
                        && Tree::same(a.left.as_ref(), b.left.as_ref())
                        && Tree::same(a.right.as_ref(), b.right.as_ref())
            }
            _ => false,
        }
    }

    /// Call `f` for all intervals in ascending order (`tree_walk`).
    pub fn for_each<'a>(&'a self, f: &mut impl FnMut(&'a Tree)) {
        if let Some(l) = &self.left {
            l.for_each(f);
        }
        f(self);
        if let Some(r) = &self.right {
            r.for_each(f);
        }
    }

    /// `[1, 2..3]`
    pub fn format(t: Option<&Rc<Tree>>) -> String {
        let mut items = Vec::new();
        if let Some(t) = t {
            t.for_each(&mut |n| {
                items.push(if n.from.same(&n.to) {
                    n.from.to_string()
                } else {
                    format!("{}..{}", n.from, n.to)
                })
            });
        }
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

    fn single(i: u32) -> Tree {
        Tree::item(Val::Int(i), Val::Int(i))
    }

    /// Tree of all numbers below 2^(height+1) - 1.
    fn full(height: u32, middle: u32) -> Option<Rc<Tree>> {
        let mut t = single(middle);
        if height > 0 {
            let half = 1 << (height - 1);
            t.left = full(height - 1, middle - half);
            t.right = full(height - 1, middle + half);
        }
        Some(Rc::new(t))
    }

    #[test]
    fn balancing() {
        let mut state = 1;
        for height in 1..MAX_HEIGHT {
            let count = (2 << height) - 1;
            let expected = full(height, count / 2);
            let mut items: Vec<_> = (0..count).map(single).collect();
            assert!(Tree::same(Tree::build(items.clone(), true).as_ref(), expected.as_ref()));
            for _ in 0..3 {
                for i in (1..items.len()).rev() {
                    items.swap(i, random(&mut state) as usize % (i + 1));
                }
                assert!(Tree::same(Tree::build(items.clone(), false).as_ref(), expected.as_ref()));
            }
        }
    }

    #[test]
    fn finding() {
        for height in 1..MAX_HEIGHT {
            let count = (2 << height) - 1;
            let t = full(height, count / 2).unwrap();
            for i in 0..count {
                assert!(t.find(&Val::Int(i)).unwrap().from.same(&Val::Int(i)));
            }
            assert!(t.find(&Val::Int(count)).is_none());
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
            let t = Tree::build(
                ranges.iter().map(|&(a, b)| Tree::item(Val::Int(a), Val::Int(b))).collect(),
                true,
            );
            let t = t.unwrap();
            for (i, &(a, b)) in ranges.iter().enumerate() {
                for v in [a, b, a + (b - a) / 2] {
                    let n = t.find(&Val::Int(v)).unwrap();
                    assert!(n.from.same(&Val::Int(a)) && n.to.same(&Val::Int(b)));
                }
                let gap = i == 0 || ranges[i - 1].1 < a - 1;
                assert_eq!(t.find(&Val::Int(a - 1)).is_none(), gap);
            }
        }
    }

    #[test]
    fn merging() {
        let r = |v: &[(u32, u32)]| {
            v.iter().map(|&(a, b)| Tree::item(Val::Int(a), Val::Int(b))).collect::<Vec<_>>()
        };
        let text = |t: Option<Rc<Tree>>| Tree::format(t.as_ref());
        let v = [(5, 9), (1, 3), (2, 6), (20, 30), (22, 24), (10, 10)];
        assert_eq!(text(Tree::build(r(&v), true)), "[1..9, 10, 20..30]");
        assert!(Tree::build(r(&v), false).is_none());
        assert_eq!(text(Tree::build(r(&[(4, 5), (1, 3)]), false)), "[1..3, 4..5]");
        assert_eq!(text(Tree::build(vec![], true)), "[]");
    }

    #[test]
    fn foreign_values() {
        let t = Tree::build(vec![single(1), single(5)], true).unwrap();
        assert!(t.find(&Val::Pair(1)).is_none());
        assert!(t.find(&Val::Bool(true)).is_none());
        let ip = |a, b, c, d| Val::Ip(bird_lib::Ip4::new(a, b, c, d).into());
        let t = Tree::build(vec![Tree::item(ip(1, 2, 3, 0), ip(1, 2, 3, 255))], true).unwrap();
        assert!(t.find(&Val::Quad(0x01020304)).is_some());
        assert!(t.find(&Val::Quad(0x01020404)).is_none());
        assert!(t.find(&Val::Int(0x01020304)).is_none());
    }
}
