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
/// A node keeps its slot for the whole life. Slots are in blocks, so that a
/// growing table is not copied and does not need more memory for a while.
pub struct Fib<T> {
    blocks: Vec<Box<[Option<T>]>>,
    /// Slots which were used at some time are below this number.
    end: u32,
    /// Unused slots below `end`, the last one is used first.
    free: Vec<u32>,
    len: usize,
    index: Index,
}

const BLOCK_BITS: u32 = 8;
const BLOCK: usize = 1 << BLOCK_BITS;

/// How to find nodes.
enum Index {
    Sorted(Sorted),
    /// It is easy to find many networks with the same hash, and rules of a flow
    /// specification for one destination have it by design. A table with many of
    /// them uses a hash function which nobody can predict.
    Robust(Box<Robust>),
}

/// Sorted keys with gaps between them. The hash of a key says where it should be
/// (its home), it is there or a bit further when the place is taken. All places
/// between are used.
///
/// A search reads a few neighboring keys and then the wanted node only, and the
/// size is changed without reading nodes at all. That is why it is faster than
/// lists of nodes in the original.
struct Sorted {
    keys: Vec<u64>,
    /// Homes are below this number, `keys` may be longer.
    size: usize,
}
#[derive(Default)]
struct Robust {
    slots: hashbrown::HashTable<u32>,
    hasher: hashbrown::DefaultHashBuilder,
    order: BTreeMap<u64, u32>,
}

/// Key of a node in the order of iteration: by hash and then, as in the
/// original, new nodes before old ones. (That is not so when they reuse slots.)
fn key(hash: u32, slot: u32) -> u64 {
    // The slot with the highest number is never used, so there is always a key
    // behind the last one.
    (hash as u64) << 32 | (u32::MAX - 1 - slot) as u64
}
fn slot_of(key: u64) -> u32 {
    u32::MAX - 1 - key as u32
}
fn hash_of(key: u64) -> u32 {
    (key >> 32) as u32
}
const EMPTY: u64 = u64::MAX;

const MIN_SIZE: usize = 64;
/// Nodes with the same hash or keys passed by one search.
const MANY_NODES: usize = 64;
const MANY_KEYS: usize = 1024;

impl Sorted {
    fn new(size: usize) -> Sorted {
        Sorted { keys: vec![EMPTY; size + 16], size }
    }
    /// Size for `len` keys. At most three quarters are used.
    fn size_for(len: usize) -> usize {
        (len * 2).max(MIN_SIZE)
    }
    fn is_full(&self, len: usize) -> bool {
        len >= self.size / 4 * 3
    }
    fn home(&self, hash: u32) -> usize {
        ((hash as u64 * self.size as u64) >> 32) as usize
    }
    /// Keys from the home of some hash up to a gap.
    fn from(&self, hash: u32) -> impl Iterator<Item = u64> + use<'_> {
        self.keys[self.home(hash)..].iter().copied().take_while(|k| *k != EMPTY)
    }
    fn insert(&mut self, key: u64) {
        let mut i = self.home(hash_of(key));
        while self.keys[i] < key {
            i += 1;
        }
        // Move the rest up to a gap. There must be one at the end.
        let mut moved = key;
        while moved != EMPTY {
            moved = std::mem::replace(&mut self.keys[i], moved);
            i += 1;
        }
        if i == self.keys.len() {
            self.keys.push(EMPTY);
        }
    }
    fn remove(&mut self, key: u64) {
        let home = self.home(hash_of(key));
        let Some(mut i) = self.keys[home..].iter().position(|k| *k >= key).map(|i| home + i) else { return };
        if self.keys[i] != key {
            return;
        }
        // Following keys which are not at home move back.
        while let Some(&next) = self.keys.get(i + 1).filter(|k| **k != EMPTY) {
            if self.home(hash_of(next)) == i + 1 {
                break;
            }
            self.keys[i] = next;
            i += 1;
        }
        self.keys[i] = EMPTY;
    }
    fn resize(&mut self, size: usize) {
        let old = std::mem::replace(self, Sorted::new(size));
        let mut end = 0;
        for key in old.keys.into_iter().filter(|k| *k != EMPTY) {
            let i = self.home(hash_of(key)).max(end);
            end = i + 1;
            if end >= self.keys.len() {
                self.keys.resize(end + 16, EMPTY);
            }
            self.keys[i] = key;
        }
    }
    /// The first key which is not lower.
    fn next(&self, key: u64) -> Option<u64> {
        self.keys[self.home(hash_of(key))..].iter().copied().find(|k| *k >= key && *k != EMPTY)
    }
}

/// Position in a [`Fib`]: the lowest key which was not visited yet.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct FibCursor(u64);

/// Result of a search which has not found the node, for [`Fib::insert`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Vacancy {
    hash: u32,
    /// The search took too long.
    is_crowded: bool,
}

impl<T> Default for Fib<T> {
    fn default() -> Self {
        Fib { blocks: vec![], end: 0, free: vec![], len: 0, index: Index::Sorted(Sorted::new(MIN_SIZE)) }
    }
}

impl<T: FibNode> Fib<T> {
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Node in a slot, `None` for a free one.
    #[inline]
    pub fn slot(&self, i: u32) -> Option<&T> {
        self.blocks.get((i >> BLOCK_BITS) as usize)?[i as usize % BLOCK].as_ref()
    }
    #[inline]
    pub fn slot_mut(&mut self, i: u32) -> Option<&mut T> {
        self.blocks.get_mut((i >> BLOCK_BITS) as usize)?[i as usize % BLOCK].as_mut()
    }
    fn node(&self, i: u32) -> &T {
        self.slot(i).expect("indexed slot is used")
    }

    /// Slot of a node, or information for [`Fib::insert`].
    pub fn probe(&self, a: &NetAddr) -> Result<u32, Vacancy> {
        let hash = a.order_hash();
        match &self.index {
            Index::Sorted(s) => {
                let (mut nodes, mut keys) = (0, 0);
                for k in s.from(hash) {
                    if hash_of(k) >= hash {
                        if hash_of(k) > hash {
                            break;
                        }
                        let slot = slot_of(k);
                        if self.node(slot).addr() == a {
                            return Ok(slot);
                        }
                        nodes += 1;
                    }
                    keys += 1;
                }
                Err(Vacancy { hash, is_crowded: nodes > MANY_NODES || keys > MANY_KEYS })
            }
            Index::Robust(r) => {
                let found = r.slots.find(r.hash(a), |i| self.node(*i).addr() == a);
                found.copied().ok_or(Vacancy { hash, is_crowded: false })
            }
        }
    }
    pub fn find_slot(&self, a: &NetAddr) -> Option<u32> {
        self.probe(a).ok()
    }
    pub fn find(&self, a: &NetAddr) -> Option<&T> {
        self.find_slot(a).map(|i| self.node(i))
    }
    pub fn find_mut(&mut self, a: &NetAddr) -> Option<&mut T> {
        let i = self.find_slot(a)?;
        self.slot_mut(i)
    }
    /// All nodes with the same prefix as `a` (`fib_get_chain`). They may differ in
    /// AS number and maximum length for ROA, and in the source prefix for
    /// source-specific networks.
    pub fn find_prefix<'a, 'b>(&'a self, a: &'b NetAddr) -> impl Iterator<Item = &'a T> + use<'a, 'b, T> {
        let (sorted, robust) = match &self.index {
            Index::Sorted(s) => {
                let hash = a.order_hash();
                let same = move |k: &u64| hash_of(*k) <= hash;
                let keys = s.from(hash).take_while(same).filter(move |k| hash_of(*k) == hash);
                (Some(keys.map(slot_of)), None)
            }
            Index::Robust(r) => (None, Some(r.slots.iter_hash(r.hash(a)).copied())),
        };
        let slots = sorted.into_iter().flatten().chain(robust.into_iter().flatten());
        slots.map(|i| self.node(i)).filter(move |n| {
            let n = n.addr();
            n.net_type() == a.net_type()
                && n.pxlen() == a.pxlen()
                && n.prefix() == a.prefix()
                && n.rd() == a.rd()
        })
    }

    /// Slot of a node, which is inserted when it is not there (`fib_get`).
    pub fn get_or_insert(&mut self, a: &NetAddr, new: impl FnOnce() -> T) -> u32 {
        self.probe(a).unwrap_or_else(|v| self.insert(v, new()))
    }
    /// Insert a node which was not found. There must be no change in between.
    pub fn insert(&mut self, v: Vacancy, node: T) -> u32 {
        debug_assert_eq!(self.probe(node.addr()), Err(v));
        if v.is_crowded {
            self.make_robust();
        }
        let i = self.free.pop().unwrap_or_else(|| {
            if self.end as usize == self.blocks.len() * BLOCK {
                self.blocks.push((0..BLOCK).map(|_| None).collect());
            }
            self.end += 1;
            self.end - 1
        });
        match &mut self.index {
            Index::Sorted(s) => {
                if s.is_full(self.len) {
                    s.resize(Sorted::size_for(self.len));
                }
                s.insert(key(v.hash, i));
            }
            Index::Robust(r) => r.insert(&self.blocks, v.hash, i, node.addr()),
        }
        self.blocks[(i >> BLOCK_BITS) as usize][i as usize % BLOCK] = Some(node);
        self.len += 1;
        i
    }
    fn make_robust(&mut self) {
        let mut r = Robust::default();
        for i in 0..self.end {
            if let Some(n) = self.slot(i) {
                r.insert(&self.blocks, n.addr().order_hash(), i, n.addr());
            }
        }
        self.index = Index::Robust(Box::new(r));
    }

    pub fn remove_slot(&mut self, i: u32) -> Option<T> {
        let node = self.blocks.get_mut((i >> BLOCK_BITS) as usize)?[i as usize % BLOCK].take()?;
        let key = key(node.addr().order_hash(), i);
        self.free.push(i);
        self.len -= 1;
        match &mut self.index {
            Index::Sorted(s) => s.remove(key),
            Index::Robust(r) => {
                r.order.remove(&key);
                if let Ok(e) = r.slots.find_entry(r.hash(node.addr()), |j| *j == i) {
                    e.remove();
                }
            }
        }
        Some(node)
    }

    /// Advance the cursor over the next node and return its slot.
    pub fn next(&self, c: &mut FibCursor) -> Option<u32> {
        let key = match &self.index {
            Index::Sorted(s) => s.next(c.0)?,
            Index::Robust(r) => *r.order.range(c.0..).next()?.0,
        };
        c.0 = key + 1;
        Some(slot_of(key))
    }
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        let mut c = FibCursor::default();
        std::iter::from_fn(move || self.next(&mut c)).map(|i| self.node(i))
    }
    /// All nodes in no particular order.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.blocks.iter_mut().flat_map(|b| b.iter_mut()).filter_map(|n| n.as_mut())
    }

    /// Release memory after removal of many nodes; returns `true` if there was a
    /// lot of it. No node is moved, so cursors stay valid.
    pub fn compact(&mut self) -> bool {
        let unused = self.end as usize - self.len;
        if unused < 1024 || unused < self.end as usize / 4 {
            return false;
        }
        let blocks = self.blocks.len();
        while self.blocks.last().is_some_and(|b| b.iter().all(|n| n.is_none())) {
            self.blocks.pop();
        }
        self.end = self.end.min((self.blocks.len() * BLOCK) as u32);
        // Prefer low slots, so that blocks at the end become free over time.
        self.free = (0..self.end).rev().filter(|i| self.slot(*i).is_none()).collect();
        match &mut self.index {
            Index::Sorted(s) if s.size > 2 * Sorted::size_for(self.len) => s.resize(Sorted::size_for(self.len)),
            Index::Robust(_) if self.len == 0 => self.index = Index::Sorted(Sorted::new(MIN_SIZE)),
            _ => {}
        }
        blocks / 2 > self.blocks.len()
    }
    pub fn mem_size(&self) -> usize {
        let index = match &self.index {
            Index::Sorted(s) => s.keys.capacity() * 8,
            // Nodes of the tree are about two thirds full.
            Index::Robust(r) => r.slots.capacity() * 5 + r.order.len() * 19,
        };
        self.blocks.len() * BLOCK * std::mem::size_of::<Option<T>>() + self.free.capacity() * 4 + index
    }
}

impl Robust {
    fn hash(&self, a: &NetAddr) -> u64 {
        self.hasher.hash_one(PrefixHash(a))
    }
    fn insert<T: FibNode>(&mut self, blocks: &[Box<[Option<T>]>], order: u32, i: u32, a: &NetAddr) {
        self.order.insert(key(order, i), i);
        let (hash, hasher) = (self.hash(a), &self.hasher);
        self.slots.insert_unique(hash, i, |i| {
            let node = blocks[(i >> BLOCK_BITS) as usize][*i as usize % BLOCK].as_ref();
            hasher.hash_one(PrefixHash(node.expect("indexed slot is used").addr()))
        });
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

    /// Keys are always sorted and reachable from their homes, even if hashes are
    /// bad.
    #[test]
    fn sorted_keys() {
        for spread in [1, 1 << 10, 1 << 26, 1 << 31] {
            let mut rnd = Random(spread);
            let (mut s, mut known) = (Sorted::new(MIN_SIZE), std::collections::BTreeSet::new());
            for step in 0..20_000 {
                let hash = u32::MAX - (rnd.next() % spread) as u32 * (rnd.next() % 2) as u32;
                let k = key(hash, (rnd.next() % 1000) as u32);
                // Growing and shrinking take turns.
                if rnd.next() % 5 < 2 + step / 5000 % 2 && known.len() < 700 {
                    if s.is_full(known.len()) {
                        s.resize(Sorted::size_for(known.len()));
                    }
                    if known.insert(k) {
                        s.insert(k);
                    }
                } else if let Some(k) = known.range(k..).next().or(known.first()).copied() {
                    known.remove(&k);
                    s.remove(k);
                }
                s.remove(k ^ 1 << 63);
                known.remove(&(k ^ 1 << 63));
                if step % 500 == 0 {
                    s.resize(Sorted::size_for(known.len()) + step as usize % 7);
                }
                assert_eq!(s.next(k), known.range(k..).next().copied());
                if step % 50 == 0 {
                    assert!(s.keys.iter().filter(|k| **k != EMPTY).eq(&known));
                    assert!(known.iter().all(|k| s.from(hash_of(*k)).any(|x| x == *k)));
                    assert_eq!(s.keys.last(), Some(&EMPTY));
                }
            }
        }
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
                if !k.is_multiple_of(8) {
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
