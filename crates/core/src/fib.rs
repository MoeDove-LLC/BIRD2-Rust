//! Forwarding information base: networks of a table (`nest/rt-fib.c`).

use bird_lib::NetAddr;
use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hash, Hasher};

/// Item of a [`Fib`].
pub trait FibNode {
    fn addr(&self) -> &NetAddr;
}

/// Hash table of networks which allows modification during asynchronous
/// iteration. An iteration visits every node which existed all the time exactly
/// once; nodes added meanwhile may be missed. It always ends, even if nodes are
/// added all the time.
///
/// Nodes are visited in the order of the original, which is given by its hash
/// function. This is not only for equal output: the kernel is very slow in
/// removing many IPv4 routes in ascending order, which is the usual order of
/// their insertion.
///
/// That hash is not used for searching, because anybody can find many networks
/// with the same value.
pub struct Fib<T> {
    index: hashbrown::HashTable<u32>,
    /// Slots of nodes in the order of iteration, see [`order`].
    order: BTreeMap<u64, u32>,
    slots: Vec<Option<T>>,
    free: Vec<u32>,
    hasher: hashbrown::DefaultHashBuilder,
}

/// Position in a [`Fib`]: the lowest key which was not visited yet.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct FibCursor(u64);

/// Key of a node in the order of iteration: by hash and then, as in the
/// original, new nodes before old ones. (That is not so when they reuse slots.)
fn order(a: &NetAddr, slot: u32) -> u64 {
    // The highest number is never used, so there is always one behind the last key.
    (a.order_hash() as u64) << 32 | (u32::MAX - 1 - slot) as u64
}

impl<T> Default for Fib<T> {
    fn default() -> Self {
        Fib {
            index: Default::default(),
            order: Default::default(),
            slots: vec![],
            free: vec![],
            hasher: Default::default(),
        }
    }
}

impl<T: FibNode> Fib<T> {
    fn hash(&self, a: &NetAddr) -> u64 {
        self.hasher.hash_one(PrefixHash(a))
    }
    pub fn len(&self) -> usize {
        self.index.len()
    }
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
    pub fn find_slot(&self, a: &NetAddr) -> Option<u32> {
        self.index.find(self.hash(a), |i| self.node(*i).addr() == a).copied()
    }
    pub fn find(&self, a: &NetAddr) -> Option<&T> {
        self.find_slot(a).map(|i| self.node(i))
    }
    pub fn find_mut(&mut self, a: &NetAddr) -> Option<&mut T> {
        let i = self.find_slot(a)?;
        self.slots[i as usize].as_mut()
    }
    /// All nodes with the same prefix as `a` (`fib_get_chain`). They may differ in
    /// AS number and maximum length for ROA, and in the source prefix for
    /// source-specific networks.
    pub fn find_prefix<'a, 'b>(&'a self, a: &'b NetAddr) -> impl Iterator<Item = &'a T> + use<'a, 'b, T> {
        let same = move |n: &NetAddr| {
            n.net_type() == a.net_type()
                && n.pxlen() == a.pxlen()
                && n.prefix() == a.prefix()
                && n.rd() == a.rd()
        };
        self.index.iter_hash(self.hash(a)).map(|i| self.node(*i)).filter(move |n| same(n.addr()))
    }
    fn node(&self, i: u32) -> &T {
        self.slots[i as usize].as_ref().expect("indexed slot is used")
    }
    /// Node in a slot, `None` for a free one.
    pub fn slot(&self, i: u32) -> Option<&T> {
        self.slots.get(i as usize)?.as_ref()
    }
    pub fn slot_mut(&mut self, i: u32) -> Option<&mut T> {
        self.slots.get_mut(i as usize)?.as_mut()
    }
    /// Find or insert a node (`fib_get`), returning its slot.
    pub fn get_or_insert(&mut self, a: &NetAddr, new: impl FnOnce() -> T) -> u32 {
        if let Some(i) = self.find_slot(a) {
            return i;
        }
        let i = self.free.pop().unwrap_or_else(|| {
            self.slots.push(None);
            (self.slots.len() - 1) as u32
        });
        self.slots[i as usize] = Some(new());
        self.order.insert(order(a, i), i);
        let h = self.hash(a);
        let (slots, hasher) = (&self.slots, &self.hasher);
        self.index.insert_unique(h, i, |i| {
            hasher.hash_one(PrefixHash(slots[*i as usize].as_ref().expect("indexed slot is used").addr()))
        });
        i
    }
    pub fn remove_slot(&mut self, i: u32) -> Option<T> {
        let addr = self.slot(i)?.addr();
        let (h, key) = (self.hash(addr), order(addr, i));
        self.order.remove(&key);
        if let Ok(e) = self.index.find_entry(h, |j| *j == i) {
            e.remove();
        }
        self.free.push(i);
        self.slots[i as usize].take()
    }
    /// Advance the cursor over the next node and return its slot.
    pub fn next(&self, c: &mut FibCursor) -> Option<u32> {
        let (key, slot) = self.order.range(c.0..).next()?;
        c.0 = key + 1;
        Some(*slot)
    }
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.order.values().map(|i| self.node(*i))
    }
    /// All nodes in no particular order.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.slots.iter_mut().flatten()
    }
    /// Release memory after removal of many nodes; returns `true` if there was a
    /// lot of it. No node is moved, so cursors stay valid.
    pub fn compact(&mut self) -> bool {
        if self.free.len() < 1024 || self.free.len() < self.slots.len() / 4 {
            return false;
        }
        while self.slots.last().is_some_and(|s| s.is_none()) {
            self.slots.pop();
        }
        let len = self.slots.len() as u32;
        self.free.retain(|i| *i < len);
        // Prefer low slots, so that the end becomes free over time.
        self.free.sort_unstable_by(|a, b| b.cmp(a));
        let shrink = self.slots.capacity() / 2 > self.slots.len();
        if shrink {
            self.slots.shrink_to_fit();
            self.free.shrink_to_fit();
        }
        if self.index.capacity() / 4 > self.index.len() {
            let (slots, hasher) = (&self.slots, &self.hasher);
            self.index.shrink_to(0, |i| {
                hasher.hash_one(PrefixHash(slots[*i as usize].as_ref().expect("indexed slot is used").addr()))
            });
        }
        shrink
    }
    pub fn mem_size(&self) -> usize {
        self.slots.capacity() * std::mem::size_of::<Option<T>>()
            + self.index.capacity() * 5
            // Nodes of the tree are about two thirds full.
            + self.order.len() * 19
            + self.free.capacity() * 4
    }
}

/// Hash of the part of an address shared by nodes found by
/// [`Fib::find_prefix`].
struct PrefixHash<'a>(&'a NetAddr);
impl Hash for PrefixHash<'_> {
    fn hash<H: Hasher>(&self, h: &mut H) {
        match self.0 {
            NetAddr::Roa4 { prefix, pxlen, .. } => (prefix, pxlen).hash(h),
            NetAddr::Roa6 { prefix, pxlen, .. } => (prefix, pxlen).hash(h),
            NetAddr::Ip6Sadr(n) => (n.dst, n.dst_len).hash(h),
            n => n.hash(h),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_lib::{Ip4, Ip6};

    struct Node(NetAddr, u32);
    impl FibNode for Node {
        fn addr(&self) -> &NetAddr {
            &self.0
        }
    }

    /// Deterministic sequence of numbers (splitmix64).
    struct Random(u64);
    impl Random {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        /// Networks of random length and prefix (`bt_random_net`).
        fn net(&mut self, ip4: bool) -> NetAddr {
            let mut n = if ip4 {
                NetAddr::ip4(Ip4(self.next() as u32), (self.next() % 25 + 8) as u8)
            } else {
                let p = (self.next() as u128) << 64 | self.next() as u128;
                NetAddr::ip6(Ip6::from_u128(p), (self.next() % 105 + 24) as u8)
            };
            n.normalize();
            n
        }
    }

    const PREFIXES: usize = 40_000;

    /// `t_match_random_net`
    #[test]
    fn match_random_net() {
        for ip4 in [true, false] {
            let mut rnd = Random(ip4 as u64);
            let nets: Vec<NetAddr> = (0..PREFIXES).map(|_| rnd.net(ip4)).collect();
            let mut f = Fib::default();
            for (pos, n) in nets.iter().enumerate() {
                let i = f.get_or_insert(n, || Node(n.clone(), 0));
                assert_eq!(f.slot(i).unwrap().addr(), n);
                f.slot_mut(i).unwrap().1 = pos as u32;
            }
            let known: std::collections::HashSet<_> = nets.iter().collect();
            assert_eq!(f.len(), known.len());
            // Mostly negative matches
            for _ in 0..PREFIXES {
                let n = rnd.net(ip4);
                assert_eq!(f.find(&n).is_some(), known.contains(&n));
            }
            for n in &nets {
                assert_eq!(&nets[f.find(n).unwrap().1 as usize], n);
            }
        }
    }

    /// `t_fib_walk`
    #[test]
    fn walk_visits_all_once() {
        for ip4 in [true, false] {
            let mut rnd = Random(2 + ip4 as u64);
            let mut f = Fib::default();
            let mut marks = vec![0; PREFIXES];
            for pos in 0..PREFIXES {
                let n = rnd.net(ip4);
                let i = f.get_or_insert(&n, || Node(n.clone(), u32::MAX));
                let old = std::mem::replace(&mut f.slot_mut(i).unwrap().1, pos as u32);
                if old != u32::MAX {
                    marks[old as usize] += 1; // duplicate
                }
            }
            f.iter().for_each(|n| marks[n.1 as usize] += 1);
            assert!(marks.iter().all(|m| *m == 1));
        }
    }

    fn net(i: u32) -> NetAddr {
        NetAddr::ip4(Ip4(i << 8), 24)
    }
    fn walk(f: &Fib<Node>) -> Vec<u32> {
        let mut c = FibCursor::default();
        std::iter::from_fn(|| f.next(&mut c)).map(|i| f.slot(i).unwrap().1).collect()
    }

    /// Nodes with the same hash are in the order of the original too, and none
    /// of them is missed when the visited ones are removed.
    #[test]
    fn equal_hashes() {
        let roa = |asn| NetAddr::Roa4 { prefix: Ip4(10 << 24), pxlen: 8, max_pxlen: 24, asn };
        let mut f = Fib::default();
        for i in 0..100 {
            f.get_or_insert(&roa(i), || Node(roa(i), i));
        }
        let newest_first: Vec<u32> = (0..100).rev().collect();
        assert_eq!(walk(&f), newest_first);
        assert_eq!(f.iter().map(|n| n.1).collect::<Vec<_>>(), newest_first);
        let (mut c, mut seen) = (FibCursor::default(), vec![]);
        while let Some(i) = f.next(&mut c) {
            seen.push(f.remove_slot(i).unwrap().1);
        }
        assert_eq!(seen, newest_first);
    }

    /// A walk ends even if each step adds a node.
    #[test]
    fn walk_is_finite() {
        let mut f = Fib::default();
        f.get_or_insert(&net(0), || Node(net(0), 0));
        let mut c = FibCursor::default();
        let mut n = 0;
        while f.next(&mut c).is_some() {
            n += 1;
            f.get_or_insert(&net(n), || Node(net(n), n));
        }
        assert!(n < 1000, "{n}");
    }

    #[test]
    fn insert_find_remove_iterate() {
        let mut f = Fib::default();
        for i in 0..5000 {
            f.get_or_insert(&net(i), || Node(net(i), i));
        }
        let mut c = FibCursor::default();
        let mut seen = 0;
        while let Some(i) = f.next(&mut c) {
            let v = f.slot(i).unwrap().1;
            seen += 1;
            if v % 2 == 0 {
                f.remove_slot(i);
            }
        }
        assert_eq!((seen, f.len()), (5000, 2500));
        assert!((0..5000).all(|i| f.find(&net(i)).map(|n| n.1) == (i % 2 == 1).then_some(i)));
        let i = f.get_or_insert(&net(2), || Node(net(2), 9));
        assert_eq!(f.slot(i).unwrap().1, 9);
        assert_eq!(f.iter().count(), 2501);
    }

    /// An iteration interrupted by changes and compaction still visits every
    /// node which was there all the time exactly once.
    #[test]
    fn iteration_survives_changes() {
        let mut rnd = Random(7);
        let mut f = Fib::default();
        for i in 0..20_000 {
            f.get_or_insert(&net(i), || Node(net(i), 0));
        }
        let mut c = FibCursor::default();
        let mut removed = std::collections::HashSet::new();
        while let Some(i) = f.next(&mut c) {
            f.slot_mut(i).unwrap().1 += 1;
            for _ in 0..3 {
                let k = (rnd.next() % 20_000) as u32;
                if k % 8 != 0 {
                    if let Some(i) = f.find_slot(&net(k)) {
                        f.remove_slot(i);
                        removed.insert(k);
                    }
                }
            }
            if i % 1000 == 0 {
                f.compact();
                let k = 100_000 + i;
                f.get_or_insert(&net(k), || Node(net(k), 0));
            }
        }
        for k in (0..20_000).filter(|k| !removed.contains(k)) {
            assert_eq!(f.find(&net(k)).unwrap().1, 1);
        }
        assert_eq!(f.iter().count(), f.len());
    }

    #[test]
    fn compaction_shrinks() {
        let mut f = Fib::default();
        for i in 0..100_000 {
            f.get_or_insert(&net(i), || Node(net(i), i));
        }
        let full = f.mem_size();
        for i in 100..100_000 {
            let s = f.find_slot(&net(i)).unwrap();
            f.remove_slot(s);
        }
        assert!(f.compact());
        assert!(!f.compact());
        assert!(f.mem_size() < full / 50, "{} of {full}", f.mem_size());
        assert!((0..200).all(|i| f.find(&net(i)).is_some() == (i < 100)));
        assert_eq!(f.get_or_insert(&net(100), || Node(net(100), 0)), 100);
    }

    #[test]
    fn same_prefix() {
        let roa =
            |prefix, pxlen, max_pxlen, asn| NetAddr::Roa4 { prefix: Ip4(prefix), pxlen, max_pxlen, asn };
        let mut f = Fib::default();
        for n in
            [roa(10 << 24, 8, 8, 1), roa(10 << 24, 8, 24, 2), roa(10 << 24, 9, 9, 3), roa(11 << 24, 8, 8, 4)]
        {
            f.get_or_insert(&n, || Node(n.clone(), 0));
        }
        assert_eq!(f.len(), 4);
        let mut found: Vec<String> =
            f.find_prefix(&roa(10 << 24, 8, 0, 0)).map(|n| n.0.to_string()).collect();
        found.sort();
        assert_eq!(found, ["10.0.0.0/8-24 AS2", "10.0.0.0/8-8 AS1"]);
    }
}
