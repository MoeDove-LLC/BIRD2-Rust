//! Forwarding information base: networks of a table (`nest/rt-fib.c`).

mod buckets;

use bird_lib::prefetch::prefetch;
use bird_lib::NetAddr;
use buckets::Buckets;
use std::collections::BTreeMap;
use std::hash::BuildHasher;

/// Item of a [`Fib`].
pub trait FibNode {
    fn addr(&self) -> &NetAddr;
    /// Load data of the node to the cache of the processor. Each step needs the previous one.
    fn prefetch(&self, _step: u32) {}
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
/// growing table is not copied and does not need more memory for a while. The first block
/// grows, as there may be hundreds of tables with a few nodes each.
pub struct Fib<T> {
    /// A block is empty when it has no memory, see `vacant`.
    blocks: Vec<Box<[Option<T>]>>,
    /// Slots which were used at some time are below this number.
    end: u32,
    /// Unused slots below `end` in blocks with memory, the last one is used first.
    free: Vec<u32>,
    /// Blocks which have lost their memory, as only some later ones are in use.
    vacant: Vec<u32>,
    compacted: Compacted,
    len: usize,
    /// Number of insertions, for walks which have to know about reused slots.
    inserted: u32,
    index: Index,
}

/// State right after the last compaction.
#[derive(Default)]
struct Compacted {
    room: usize,
    len: usize,
    inserted: u32,
}

const BLOCK_BITS: u32 = 8;
const BLOCK: usize = 1 << BLOCK_BITS;

/// How to find nodes.
enum Index {
    /// A search reads several neighboring keys and then the wanted node only. The
    /// index grows without reading nodes at all. That is why it is faster than lists
    /// of nodes in the original.
    Sorted(Buckets),
    /// It is easy to find many networks with the same or a similar hash, and rules of a flow
    /// specification for one destination have it by design. A table with many of
    /// them uses a hash function which nobody can predict.
    Robust(Box<Robust>),
}

#[derive(Default)]
struct Robust {
    /// By the hash of the whole address
    slots: hashbrown::HashTable<u32>,
    hasher: hashbrown::DefaultHashBuilder,
    /// In the order of iteration, where nodes with the same prefix are together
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
/// Different nodes with the same hash passed by one search.
const MANY_NODES: usize = 64;

/// Position in a [`Fib`]. The default one is the beginning in the order of hashes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct FibCursor {
    /// The lowest key, or slot, which was not visited yet
    next: u64,
    /// End of a walk in the order of slots
    end: Option<u32>,
}
impl FibCursor {
    fn at(next: u64) -> FibCursor {
        FibCursor { next, end: None }
    }
}

const BATCH: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Depth {
    /// Routes and the beginning of their attributes
    #[default]
    Routes,
    /// Also all attributes of the best route
    Attributes,
}
impl Depth {
    fn steps(self) -> std::ops::Range<u32> {
        0..if self == Depth::Attributes { 4 } else { 2 }
    }
}

/// Slots of several nodes of a walk.
#[derive(Default)]
pub struct FibBatch {
    slots: [u32; BATCH],
    len: usize,
}
impl FibBatch {
    pub(crate) fn single(slot: Option<u32>) -> Self {
        let mut batch = Self::default();
        if let Some(slot) = slot {
            batch.slots[0] = slot;
            batch.len = 1;
        }
        batch
    }
}
impl std::ops::Deref for FibBatch {
    type Target = [u32];
    fn deref(&self) -> &[u32] {
        &self.slots[..self.len]
    }
}

/// Walk which may be interrupted after any node, see [`Fib::next_node`].
#[derive(Default)]
pub struct FibWalk {
    cursor: FibCursor,
    batch: FibBatch,
    /// Visited nodes of the batch.
    done: usize,
    /// Number of insertions to the table before the batch.
    inserted: u32,
    just_addresses: bool,
    depth: Depth,
}
impl FibWalk {
    /// Walk which needs nothing but the address of most nodes.
    pub fn of_addresses() -> FibWalk {
        FibWalk { just_addresses: true, ..FibWalk::default() }
    }
    pub fn of_attributes() -> FibWalk {
        FibWalk { depth: Depth::Attributes, ..FibWalk::default() }
    }
}

/// Result of a search which has not found the node, for [`Fib::insert`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Vacancy {
    hash: u32,
    /// There are too many nodes with the same hash.
    is_crowded: bool,
}

impl<T> Default for Fib<T> {
    fn default() -> Self {
        Fib {
            blocks: vec![],
            end: 0,
            free: vec![],
            vacant: vec![],
            compacted: Compacted::default(),
            len: 0,
            inserted: 0,
            index: Index::Sorted(Buckets::default()),
        }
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
        self.blocks.get((i >> BLOCK_BITS) as usize)?.get(i as usize % BLOCK)?.as_ref()
    }
    #[inline]
    pub fn slot_mut(&mut self, i: u32) -> Option<&mut T> {
        self.blocks.get_mut((i >> BLOCK_BITS) as usize)?.get_mut(i as usize % BLOCK)?.as_mut()
    }
    fn node(&self, i: u32) -> &T {
        self.slot(i).expect("indexed slot is used")
    }

    /// Slot of a node, or information for [`Fib::insert`].
    pub fn probe(&self, a: &NetAddr) -> Result<u32, Vacancy> {
        let hash = a.order_hash();
        match &self.index {
            Index::Sorted(s) => {
                let (mut found, mut others) = (None, 0);
                s.visit((hash as u64) << 32, |k| {
                    if hash_of(k) != hash {
                        return false;
                    }
                    if self.node(slot_of(k)).addr() == a {
                        found = Some(slot_of(k));
                        return false;
                    }
                    others += 1;
                    true
                });
                found.ok_or(Vacancy { hash, is_crowded: others > MANY_NODES })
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
        let hash = a.order_hash();
        let first = (hash as u64) << 32;
        let (sorted, robust) = match &self.index {
            Index::Sorted(s) => (Some(s.from(first).take_while(move |k| hash_of(*k) == hash).map(slot_of)), None),
            Index::Robust(r) => (None, Some(r.order.range(first..=first | u64::from(u32::MAX)).map(|(_, i)| *i))),
        };
        let slots = sorted.into_iter().flatten().chain(robust.into_iter().flatten());
        slots.map(|i| self.node(i)).filter(move |n| n.addr().has_prefix_of(a))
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
        let i = self.free_slot();
        let mut is_slow = false;
        match &mut self.index {
            Index::Sorted(s) => is_slow = s.insert(key(v.hash, i)),
            Index::Robust(r) => r.insert(&self.blocks, v.hash, i, node.addr()),
        }
        self.blocks[(i >> BLOCK_BITS) as usize][i as usize % BLOCK] = Some(node);
        self.len += 1;
        self.inserted = self.inserted.wrapping_add(1);
        if is_slow {
            self.make_robust();
        }
        i
    }
    fn free_slot(&mut self) -> u32 {
        let new_block = || std::iter::repeat_with(|| None).take(BLOCK).collect();
        if let Some(i) = self.free.pop() {
            return i;
        }
        if let Some(b) = self.vacant.pop() {
            self.blocks[b as usize] = new_block();
            let first = b << BLOCK_BITS;
            self.free.extend((first + 1..first + BLOCK as u32).rev());
            return first;
        }
        match &mut self.blocks[..] {
            [] => self.blocks.push(Box::default()),
            [first] if first.len() < BLOCK => {}
            blocks if self.end as usize == blocks.len() * BLOCK => self.blocks.push(new_block()),
            _ => {}
        }
        if self.end as usize == self.blocks[0].len() {
            grow(&mut self.blocks[0]);
        }
        self.end += 1;
        self.end - 1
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
        let node = self.blocks.get_mut((i >> BLOCK_BITS) as usize)?.get_mut(i as usize % BLOCK)?.take()?;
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

    /// Beginning of a walk in the order of slots. Networks inserted together are there
    /// together, and they often have the same attributes. Use it only where the order
    /// of the original does not matter.
    pub fn cursor_of_slots(&self) -> FibCursor {
        FibCursor { next: 0, end: Some(self.end) }
    }
    /// Fill the list with following slots of such a walk and return their number. Those
    /// which were added since its beginning may be missed.
    fn next_slots(&self, c: &mut FibCursor, end: u32, out: &mut [u32]) -> usize {
        let mut count = 0;
        while count < out.len() && c.next < end.min(self.end).into() {
            let slot = c.next as u32;
            c.next += 1;
            if self.slot(slot).is_some() {
                out[count] = slot;
                count += 1;
            } else if self.blocks[(slot >> BLOCK_BITS) as usize].is_empty() {
                c.next = u64::from((slot >> BLOCK_BITS) + 1) << BLOCK_BITS;
            }
        }
        count
    }

    /// Advance the cursor over the next node and return its slot.
    pub fn next(&self, c: &mut FibCursor) -> Option<u32> {
        if let Some(end) = c.end {
            let mut slot = [0];
            return (self.next_slots(c, end, &mut slot) == 1).then_some(slot[0]);
        }
        let key = match &self.index {
            Index::Sorted(s) => {
                let mut next = [0];
                (s.next(c.next, &mut next) == 1).then_some(next[0])?
            }
            Index::Robust(r) => *r.order.range(c.next..).next()?.0,
        };
        *c = FibCursor::at(key + 1);
        Some(slot_of(key))
    }
    /// Advance the cursor over several nodes and load them to the cache of the
    /// processor. It is for walks which do some work with every node. When that
    /// changes the table, a slot may be empty or used by a new node at its turn.
    pub fn next_batch(&self, c: &mut FibCursor, depth: Depth) -> FibBatch {
        let b = self.next_places(c);
        self.prefetch(&b);
        for step in depth.steps() {
            b.iter().for_each(|i| self.node(*i).prefetch(step));
        }
        b
    }
    fn next_places(&self, c: &mut FibCursor) -> FibBatch {
        let mut b = FibBatch::default();
        if let Some(end) = c.end {
            b.len = self.next_slots(c, end, &mut b.slots);
            return b;
        }
        let mut keys = [0; BATCH];
        match &self.index {
            Index::Sorted(s) => b.len = s.next(c.next, &mut keys),
            Index::Robust(r) => {
                for (place, (k, _)) in keys.iter_mut().zip(r.order.range(c.next..)) {
                    *place = *k;
                    b.len += 1;
                }
            }
        }
        for (slot, k) in b.slots.iter_mut().zip(&keys[..b.len]) {
            *slot = slot_of(*k);
            *c = FibCursor::at(k + 1);
        }
        b
    }
    fn prefetch(&self, b: &FibBatch) {
        // Data of the first nodes come while requests for others are made.
        b.iter().for_each(|i| self.prefetch_slot(*i));
    }
    #[inline]
    fn prefetch_slot(&self, i: u32) {
        let node = &raw const self.blocks[(i >> BLOCK_BITS) as usize][i as usize % BLOCK];
        prefetch(node);
        // It may be in two lines of the cache.
        prefetch(node.wrapping_add(1).cast::<u8>().wrapping_sub(1));
    }
    /// Load networks to the cache of the processor before they are searched.
    pub fn prefetch_nets<'a>(&self, nets: impl Iterator<Item = &'a NetAddr>, depth: Depth) {
        /// Smaller tables are there anyway.
        const MIN: usize = 4096;
        let Index::Sorted(s) = &self.index else { return };
        if self.len < MIN {
            return;
        }
        let (mut keys, mut count) = ([0; 32], 0);
        for (n, key) in nets.zip(&mut keys) {
            *key = (n.order_hash() as u64) << 32;
            s.prefetch(*key);
            count += 1;
        }
        let (mut slots, mut found) = ([0; 32], 0);
        for key in &keys[..count] {
            s.visit(*key, |k| {
                if k >> 32 == key >> 32 {
                    slots[found] = slot_of(k);
                    self.prefetch_slot(slots[found]);
                    found += 1;
                }
                false
            });
        }
        for step in depth.steps() {
            slots[..found].iter().for_each(|i| self.node(*i).prefetch(step));
        }
    }
    /// The next node of a walk with its slot.
    pub fn next_node(&self, w: &mut FibWalk) -> Option<(u32, &T)> {
        loop {
            if w.done == w.batch.len() {
                (w.inserted, w.done) = (self.inserted, 0);
                w.batch = if w.just_addresses {
                    let b = self.next_places(&mut w.cursor);
                    self.prefetch(&b);
                    b
                } else {
                    self.next_batch(&mut w.cursor, w.depth)
                };
            }
            let slot = *w.batch.get(w.done)?;
            w.done += 1;
            // The slot may be used by another node meanwhile. If its place is after
            // the batch, the walk gets there later.
            let is_same = w.inserted == self.inserted || w.cursor.end.is_some();
            let is_due = |n: &&T| is_same || key(n.addr().order_hash(), slot) < w.cursor.next;
            if let Some(n) = self.slot(slot).filter(is_due) {
                return Some((slot, n));
            }
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        let mut c = FibCursor::default();
        std::iter::from_fn(move || self.next(&mut c)).map(|i| self.node(i))
    }
    /// Numbers of all slots, used and free ones.
    pub fn slots(&self) -> std::ops::Range<u32> {
        0..self.end
    }
    /// Sort used slots in the order of iteration, and leave out free ones.
    pub fn sort_slots(&self, slots: &mut Vec<u32>) {
        let key_of = |i: &u32| Some(key(self.slot(*i)?.addr().order_hash(), *i));
        let mut keys: Vec<u64> = slots.iter().filter_map(key_of).collect();
        keys.sort_unstable();
        slots.clear();
        slots.extend(keys.into_iter().map(slot_of));
    }
    /// All nodes in the order of slots, which is the fastest one.
    pub fn nodes(&self) -> impl Iterator<Item = &T> {
        self.blocks.iter().flat_map(|b| b.iter()).flatten()
    }
    /// The same for changes of nodes.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.blocks.iter_mut().flat_map(|b| b.iter_mut()).filter_map(|n| n.as_mut())
    }
    /// The same with slots.
    pub fn iter_mut_slots(&mut self) -> impl Iterator<Item = (u32, &mut T)> {
        let blocks = (0..).step_by(BLOCK).zip(&mut self.blocks);
        blocks.flat_map(|(first, b)| (first..).zip(b.iter_mut())).filter_map(|(slot, n)| Some((slot, n.as_mut()?)))
    }

    /// Slots which have memory and were used at some time.
    fn room(&self) -> usize {
        self.end as usize - self.vacant.len() * BLOCK
    }
    /// Has the table just become small for its memory? It is so a few times during a
    /// removal of all nodes: with an eighth of the slots in use at most and a number of
    /// nodes which is a power of two or zero. It is not when nothing can be done about it,
    /// because the rest is scattered.
    #[inline]
    pub fn is_deserted(&self) -> bool {
        let room = self.room();
        self.len & self.len.wrapping_sub(1) == 0 && room >= 4096 && self.len <= room / 8 && !self.is_scattered(room)
    }
    /// The last compaction could not release more memory, and it is still so: neither are
    /// most of the nodes from that time gone, nor was there another peak.
    fn is_scattered(&self, room: usize) -> bool {
        let last = &self.compacted;
        let inserted = self.inserted.wrapping_sub(last.inserted) as usize;
        room == last.room && 4 * self.len > last.len && inserted < room / 8
    }
    /// Release memory after removal of many nodes; returns `true` if there was a
    /// lot of it. No node is moved, so cursors stay valid. That is worth it for tables of
    /// several blocks too, as there may be hundreds of them, one in each protocol.
    pub fn compact(&mut self) -> bool {
        let room = self.room();
        let unused = room - self.len;
        if unused == 0 || self.len > 0 && (unused < BLOCK || unused < room / 4) {
            return false;
        }
        for b in self.blocks.iter_mut().filter(|b| b.iter().all(|n| n.is_none())) {
            *b = Box::default();
        }
        while self.blocks.last().is_some_and(|b| b.is_empty()) {
            self.blocks.pop();
        }
        self.end = self.end.min((self.blocks.len() * BLOCK) as u32);
        // Prefer low slots, so that other blocks become free over time.
        let numbers = (0..self.blocks.len() as u32).rev();
        let (vacant, used): (Vec<u32>, Vec<u32>) = numbers.partition(|b| self.blocks[*b as usize].is_empty());
        let slots = used.iter().flat_map(|b| (b << BLOCK_BITS..(b + 1) << BLOCK_BITS).rev());
        self.free = slots.filter(|i| *i < self.end && self.slot(*i).is_none()).collect();
        self.vacant = vacant;
        match &mut self.index {
            Index::Sorted(s) => s.compact(),
            Index::Robust(_) if self.len == 0 => self.index = Index::Sorted(Buckets::default()),
            Index::Robust(r) => r.compact(&self.blocks),
        }
        self.compacted = Compacted { room: self.room(), len: self.len, inserted: self.inserted };
        room >= 1024 && room / 2 > self.compacted.room
    }
    pub fn mem_size(&self) -> usize {
        let index = match &self.index {
            Index::Sorted(s) => s.mem_size(),
            // Nodes of the tree are about two thirds full.
            Index::Robust(r) => r.slots.capacity() * 5 + r.order.len() * 19,
        };
        let slots: usize = self.blocks.iter().map(|b| b.len()).sum();
        slots * std::mem::size_of::<Option<T>>() + self.free.capacity() * 4 + index
    }
}

/// Enlarge the first block by a quarter.
fn grow<T>(b: &mut Box<[Option<T>]>) {
    let mut slots = std::mem::take(b).into_vec();
    let size = (slots.len() / 4).max(4).next_multiple_of(8).min(BLOCK - slots.len());
    slots.reserve_exact(size);
    slots.resize_with(slots.len() + size, || None);
    *b = slots.into_boxed_slice();
}

impl Robust {
    fn hash(&self, a: &NetAddr) -> u64 {
        self.hasher.hash_one(a)
    }
    fn insert<T: FibNode>(&mut self, blocks: &[Box<[Option<T>]>], order: u32, i: u32, a: &NetAddr) {
        self.order.insert(key(order, i), i);
        let (hash, hasher) = (self.hash(a), &self.hasher);
        self.slots.insert_unique(hash, i, |i| hash_of_slot(blocks, hasher, *i));
    }
    /// Release memory after removal of many keys.
    fn compact<T: FibNode>(&mut self, blocks: &[Box<[Option<T>]>]) {
        self.slots.shrink_to_fit(|i| hash_of_slot(blocks, &self.hasher, *i));
    }
}

fn hash_of_slot<T: FibNode>(blocks: &[Box<[Option<T>]>], hasher: &hashbrown::DefaultHashBuilder, i: u32) -> u64 {
    let node = blocks[(i >> BLOCK_BITS) as usize][i as usize % BLOCK].as_ref();
    hasher.hash_one(node.expect("indexed slot is used").addr())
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
        for mut c in [FibCursor::default(), f.cursor_of_slots()] {
            let mut n = 0;
            while f.next(&mut c).is_some() {
                n += 1;
                f.get_or_insert(&net(n), || Node(net(n), n));
            }
            assert!(n < 1000, "{n}");
        }
    }

    /// Walks interrupted by random changes: nodes which are there all the time are
    /// visited exactly once, others at most once.
    #[test]
    fn walks_during_changes() {
        let mut rnd = Random(11);
        for round in 0..480 {
            let mut f = Fib::default();
            let count = 100 + round % 240 * 3;
            for i in 0..count {
                f.get_or_insert(&net(i), || Node(net(i), i));
            }
            let first = if round < 240 { FibCursor::default() } else { f.cursor_of_slots() };
            let mut c = first;
            let (mut seen, mut changed) = (vec![0; count as usize], vec![false; count as usize]);
            let mut walk = FibWalk { cursor: first, ..FibWalk::default() };
            let is_batched = round % 2 == 1;
            loop {
                let next = if is_batched {
                    let next = f.next_node(&mut walk).map(|(_, n)| n.1);
                    c = walk.cursor;
                    next
                } else {
                    f.next(&mut c).map(|i| f.slot(i).unwrap().1)
                };
                let Some(visited) = next else { break };
                seen[visited as usize] += 1;
                for _ in 0..rnd.next() % [4, 4, 40, 40][round as usize % 4] {
                    // Neighbors of the present place are the most interesting ones.
                    let i = match rnd.next() % 3 {
                        0 => visited,
                        1 => f.next(&mut c.clone()).map_or(visited, |s| f.slot(s).unwrap().1),
                        _ => (rnd.next() % count as u64) as u32,
                    };
                    changed[i as usize] = true;
                    match f.find_slot(&net(i)) {
                        Some(s) => drop(f.remove_slot(s)),
                        None => _ = f.get_or_insert(&net(i), || Node(net(i), i)),
                    }
                }
            }
            for (seen, changed) in seen.iter().zip(&changed) {
                assert!(*seen == 1 || *changed, "{seen} in round {round}");
            }
        }
    }

    #[test]
    fn walk_in_the_order_of_slots() {
        let mut f = Fib::default();
        (0..100).for_each(|i| _ = f.get_or_insert(&net(i), || Node(net(i), i)));
        (0..100).step_by(3).for_each(|i| _ = f.remove_slot(i));
        let mut c = f.cursor_of_slots();
        let seen: Vec<u32> = std::iter::from_fn(|| f.next(&mut c)).map(|i| f.slot(i).unwrap().1).collect();
        assert!(seen.into_iter().eq((0..100).filter(|i| i % 3 != 0)));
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
        // The counter overflows on the way.
        let mut f = Fib { inserted: u32::MAX - 20_005, ..Fib::default() };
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
    fn slots_in_the_order_of_iteration() {
        let mut f = Fib::default();
        for i in 0..1000 {
            f.get_or_insert(&net(i), || Node(net(i), 0));
        }
        f.remove_slot(7);
        let mut slots: Vec<u32> = f.slots().collect();
        f.sort_slots(&mut slots);
        let sorted: Vec<_> = slots.iter().map(|i| &f.slot(*i).unwrap().0).collect();
        assert_eq!(sorted, f.iter().map(|n| &n.0).collect::<Vec<_>>());
        assert!(slots.len() == 999 && !slots.is_sorted());
        let expected: Vec<_> = (0..1000).filter(|i| *i != 7).map(net).collect();
        assert_eq!(f.nodes().map(|n| n.0.clone()).collect::<Vec<_>>(), expected);
    }

    /// A small table has little more memory than it needs, and its nodes stay in their slots.
    #[test]
    fn growth_of_small_tables() {
        let mut f = Fib::default();
        for i in 0..600u32 {
            assert_eq!(f.get_or_insert(&net(i), || Node(net(i), i)), i);
            let room: usize = f.blocks.iter().map(|b| b.len()).sum();
            assert!(room <= if i < 256 { (i + 1) as usize * 5 / 4 + 8 } else { (i / 256 + 1) as usize * 256 });
            if i % 50 == 0 || i.abs_diff(256) < 3 {
                assert!((0..=i).all(|j| f.slot(j).unwrap().1 == j) && f.slot(i + 1).is_none());
                assert!(f.iter_mut_slots().all(|(slot, n)| slot == n.1));
                assert_eq!((f.nodes().count(), f.iter().count()), (i as usize + 1, i as usize + 1));
            }
        }
        // Released slots are used before the block grows.
        let mut f = Fib::default();
        (0..20).for_each(|i| _ = f.get_or_insert(&net(i), || Node(net(i), i)));
        (5..15).for_each(|i| _ = f.remove_slot(i));
        (30..40).for_each(|i| _ = f.get_or_insert(&net(i), || Node(net(i), i)));
        assert_eq!((f.end, f.free.len(), f.blocks[0].len()), (20, 0, 24));
    }

    #[test]
    fn compaction_of_small_tables() {
        let mut f = Fib::default();
        (0..700).for_each(|i| _ = f.get_or_insert(&net(i), || Node(net(i), i)));
        let full = f.mem_size();
        (0..200).for_each(|i| _ = f.remove_slot(i));
        assert!(!f.compact());
        (200..690).for_each(|i| _ = f.remove_slot(i));
        // It is not so much that the system should get it at once.
        assert!(!f.compact());
        assert!(f.mem_size() < full / 2, "{} of {full}", f.mem_size());
        assert!((0..700).all(|i| f.find(&net(i)).is_some() == (i >= 690)));
        (690..700).for_each(|i| _ = f.remove_slot(i));
        assert!(!f.compact());
        assert!(f.mem_size() < full / 20, "{} of {full}", f.mem_size());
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

    /// A few nodes which stay do not keep memory for others, wherever they are, and it is
    /// not tried again and again.
    #[test]
    fn compaction_with_scattered_nodes() {
        const COUNT: u32 = 100_000;
        let is_kept = |i: &u32| matches!(i, 0 | 40_000 | 40_001 | 99_999);
        let mut f = Fib::default();
        (0..COUNT).for_each(|i| _ = f.get_or_insert(&net(i), || Node(net(i), i)));
        let full = f.mem_size();
        let mut deserted = 0;
        for i in (0..COUNT).filter(|i| !is_kept(i)) {
            f.remove_slot(i);
            deserted += f.is_deserted() as u32;
        }
        assert!(deserted > 0 && f.is_deserted());
        assert!(f.compact());
        assert!(!f.is_deserted() && f.mem_size() < full / 50, "{} of {full}", f.mem_size());
        let kept: Vec<u32> = (0..COUNT).filter(is_kept).collect();
        let by_slots = |f: &Fib<Node>| {
            let mut c = f.cursor_of_slots();
            std::iter::from_fn(|| f.next(&mut c)).map(|i| f.slot(i).unwrap().1).collect::<Vec<_>>()
        };
        assert_eq!(by_slots(&f), kept);
        assert!(f.iter_mut_slots().all(|(slot, n)| slot == n.1));
        assert_eq!(f.iter().count(), 4);
        // All free places are used again before new ones.
        for i in COUNT..2 * COUNT {
            let slot = f.get_or_insert(&net(i), || Node(net(i), i));
            assert_eq!(f.slot(slot).unwrap().1, i);
        }
        assert_eq!((f.len(), f.end), (COUNT as usize + 4, COUNT + 4));
        assert!(f.vacant.is_empty() && f.free.is_empty());
        let mut all = by_slots(&f);
        all.sort_unstable();
        assert!(all.into_iter().eq(kept.into_iter().chain(COUNT..2 * COUNT)));
        assert!((COUNT..2 * COUNT).all(|i| f.find(&net(i)).unwrap().1 == i));
    }

    /// Memory for nodes which are too scattered is released when they are gone later, and after
    /// another peak for which it was enough.
    #[test]
    fn repeated_compaction() {
        const COUNT: u32 = 60_000;
        let mut f = Fib::default();
        let add = |f: &mut Fib<Node>| (0..COUNT).for_each(|i| _ = f.get_or_insert(&net(i), || Node(net(i), i)));
        // Removes nodes as a table does it, and returns the number of compactions.
        let remove = |f: &mut Fib<Node>, is_removed: &dyn Fn(u32) -> bool| {
            let mut count = 0;
            for i in (0..COUNT).filter(|i| is_removed(*i)) {
                let Some(slot) = f.find_slot(&net(i)) else { continue };
                f.remove_slot(slot);
                if f.is_deserted() {
                    f.compact();
                    count += 1;
                    assert!(!f.is_deserted());
                }
            }
            count
        };
        add(&mut f);
        let full = f.mem_size();
        // One node of each block is left.
        assert!(remove(&mut f, &|i| i % 256 != 7) > 0);
        assert!(f.len() == 235 && f.mem_size() > full / 2);
        assert!(remove(&mut f, &|i| i > 10_000) > 0);
        assert!(f.len() == 40 && f.mem_size() < full / 3, "{} of {full}", f.mem_size());

        // When some of them come and go, it is not tried each time.
        let mut f = Fib::default();
        add(&mut f);
        remove(&mut f, &|i| i % 256 != 7);
        let mut count = 0;
        for _ in 0..200 {
            count += remove(&mut f, &|i| i % 256 == 7 && i > COUNT / 2);
            (0..COUNT).filter(|i| i % 256 == 7).for_each(|i| _ = f.get_or_insert(&net(i), || Node(net(i), i)));
        }
        assert!(count <= 10, "{count}");

        // Another peak has place in the same blocks, and its rest is not scattered.
        let mut f = Fib::default();
        add(&mut f);
        remove(&mut f, &|i| i % 256 != 7);
        let room = f.room();
        add(&mut f);
        assert_eq!(f.room(), room);
        assert!(remove(&mut f, &|i| i >= 200) > 0);
        assert!(f.len() == 200 && f.mem_size() < full / 20, "{} of {full}", f.mem_size());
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

        // The same with many of them, which come and go
        let find = |f: &Fib<Node>, prefix, pxlen| {
            let mut found: Vec<u32> = f.find_prefix(&roa(prefix, pxlen, 0, 0)).map(|n| n.1).collect();
            found.sort();
            found
        };
        for i in 100..5000 {
            let n = roa(10 << 24, 8 + (i % 2) as u8, 24, i);
            f.get_or_insert(&n, || Node(n.clone(), i));
        }
        assert!(matches!(f.index, Index::Robust(_)));
        for i in (100..5000).filter(|i| i % 3 == 0) {
            let slot = f.find_slot(&roa(10 << 24, 8 + (i % 2) as u8, 24, i)).unwrap();
            assert_eq!(f.remove_slot(slot).unwrap().1, i);
            assert_eq!(f.find_slot(&roa(10 << 24, 8 + (i % 2) as u8, 24, i)), None);
        }
        let left = |odd| (100..5000).filter(move |i| i % 3 != 0 && i % 2 == odd);
        assert!(find(&f, 10 << 24, 8).into_iter().eq([0, 0].into_iter().chain(left(0))));
        assert!(find(&f, 10 << 24, 9).into_iter().eq([0].into_iter().chain(left(1))));
        let size = f.mem_size();
        for i in (200..5000).filter(|i| i % 3 != 0) {
            let slot = f.find_slot(&roa(10 << 24, 8 + (i % 2) as u8, 24, i)).unwrap();
            f.remove_slot(slot);
        }
        f.compact();
        assert!(matches!(&f.index, Index::Robust(r) if r.slots.capacity() < 200));
        assert!(f.mem_size() < size / 10, "{} of {size}", f.mem_size());
        let left = |odd| (100..200).filter(move |i| i % 3 != 0 && i % 2 == odd);
        assert!(find(&f, 10 << 24, 8).into_iter().eq([0, 0].into_iter().chain(left(0))));
        assert_eq!((find(&f, 11 << 24, 8), find(&f, 12 << 24, 8)), (vec![0], vec![]));
    }
}
