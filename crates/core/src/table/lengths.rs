//! Which lengths may prefixes containing an address have? It makes searches for the
//! longest match and for all covering networks quicker in tables without a trie, which
//! would have to look for a network of every length.

use bird_lib::NetAddr;
use std::cell::{Cell, OnceCell};

/// Lengths of prefixes in a part of the address space, bit N for the length N.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(super) struct LengthSet(u128);

impl LengthSet {
    /// Lengths up to the given one.
    pub fn up_to(len: u8) -> LengthSet {
        LengthSet(u128::MAX >> (127 - len.min(127)))
    }
    /// Take the longest one.
    pub fn pop_longest(&mut self) -> Option<u8> {
        let len = self.0.checked_ilog2()?;
        self.0 ^= 1 << len;
        Some(len as u8)
    }
}

/// Lengths of a table, known when there were enough searches. There may be hundreds of
/// tables, and to read a large one for a single search takes much longer than the search.
#[derive(Default)]
pub(super) struct LengthIndex {
    /// All networks of the table are there.
    lengths: OnceCell<Lengths>,
    /// Searches without it
    searches: Cell<u32>,
}

/// To read that many networks takes as long as a search for a network of every length.
const NETWORKS_PER_SEARCH: usize = 128;

impl LengthIndex {
    /// Lengths of prefixes which may contain the network, see [`Lengths::of`]. The table has
    /// `count` networks, whose prefixes are given by `nets`.
    pub fn of<I: Iterator<Item = NetAddr>>(&self, n: &NetAddr, count: usize, nets: impl FnOnce() -> I) -> (LengthSet, bool) {
        if self.lengths.get().is_none() && (self.searches.get() as usize) < count / NETWORKS_PER_SEARCH {
            self.searches.set(self.searches.get() + 1);
            return (LengthSet::up_to(n.pxlen()), n.pxlen() == 128);
        }
        self.lengths.get_or_init(|| Lengths::new(nets(), count, matches!(n, NetAddr::Ip4 { .. }))).of(n)
    }
    /// A network with this prefix was added and there are `count` of them now.
    pub fn add(&mut self, n: impl FnOnce() -> Option<NetAddr>, count: usize) {
        let Some(l) = self.lengths.get_mut() else { return };
        n().iter().for_each(|n| l.add(n));
        if l.is_outgrown(count) {
            self.lengths.take();
        }
    }
    /// A network was removed and there are `rest` of them now.
    pub fn remove(&mut self, rest: usize) {
        if self.lengths.get_mut().is_some_and(|l| l.remove(rest)) {
            *self = LengthIndex::default();
        }
    }
}

/// They are not worth the memory in smaller tables, where a length is present everywhere.
const MANY_NETWORKS: usize = 128;
/// Blocks of addresses which are distinguished: about one for a network, up to blocks /16.
const BLOCK_BITS: std::ops::RangeInclusive<u32> = 8..=16;

/// Lengths of prefixes of a table by blocks of addresses. An IPv4 prefix which is shorter than
/// a block belongs to all blocks in it. For IPv6, a block is /32 and more of them may share an
/// item. It is never a mistake to have more lengths here, so removed networks stay until there
/// are too many of them.
struct Lengths {
    /// Bit N is for the length N + `base`.
    blocks: Box<[u32]>,
    /// The number of blocks is this power of two.
    bits: u32,
    base: u8,
    /// Prefixes which do not have a bit in blocks, everywhere
    others: LengthSet,
    has_longest: bool,
    removed: usize,
}

impl Lengths {
    /// `nets` are IP prefixes of one family, at least all those of a table with `count` of
    /// them.
    pub fn new(nets: impl Iterator<Item = NetAddr>, count: usize, is_ip4: bool) -> Lengths {
        let base = if is_ip4 { 1 } else { 32 };
        let bits = count.max(1).ilog2().clamp(*BLOCK_BITS.start(), *BLOCK_BITS.end());
        let blocks = if count < MANY_NETWORKS { vec![] } else { vec![0; 1 << bits] }.into();
        let mut all = Lengths { blocks, bits, base, others: LengthSet(0), has_longest: false, removed: 0 };
        nets.for_each(|n| all.add(&n));
        all
    }
    pub fn add(&mut self, n: &NetAddr) {
        let len = n.pxlen();
        let bit = len.checked_sub(self.base).filter(|b| *b < 32 && !self.blocks.is_empty());
        let Some(bit) = bit else {
            self.others.0 |= 1u128.checked_shl(len.into()).unwrap_or(0);
            self.has_longest |= len == 128;
            return;
        };
        let first = self.block(n);
        // Only IPv4 prefixes may be shorter than a block.
        let count = 1 << if self.base == 1 { self.bits.saturating_sub(len.into()) } else { 0 };
        self.blocks.iter_mut().skip(first).take(count).for_each(|b| *b |= 1 << bit);
    }
    /// The table has `count` networks now. Returns `true` when it is time to begin again with
    /// more blocks.
    fn is_outgrown(&self, count: usize) -> bool {
        match self.blocks.len() {
            0 => count >= MANY_NETWORKS,
            n => self.bits < *BLOCK_BITS.end() && count >= 8 * n,
        }
    }
    /// A network was removed. Returns `true` when it is time to forget everything.
    pub fn remove(&mut self, rest: usize) -> bool {
        self.removed += 1;
        self.removed > rest + 1024
    }
    /// Lengths of prefixes which may contain the network, and whether it may be there
    /// itself with the length 128, which the set does not have.
    pub fn of(&self, n: &NetAddr) -> (LengthSet, bool) {
        let len = n.pxlen();
        let in_block = u128::from(self.blocks.get(self.block(n)).copied().unwrap_or(0)) << self.base;
        // Networks shorter than a block of IPv6 are in `others`.
        let all = self.others.0 | in_block;
        (LengthSet(all & LengthSet::up_to(len).0), len == 128 && self.has_longest)
    }
    /// Block with the beginning of a network
    fn block(&self, n: &NetAddr) -> usize {
        let number = match n {
            NetAddr::Ip4 { prefix, .. } => prefix.0,
            NetAddr::Ip6 { prefix, .. } => ((prefix.to_u128() >> 96) as u32).wrapping_mul(0x9e37_79b1),
            _ => 0,
        };
        (number >> (32 - self.bits)) as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_lib::{Ip4, Ip6};

    /// Every prefix which contains the network has its length there, and most of others do
    /// not.
    #[test]
    fn lengths_of_covering_prefixes() {
        let mut seed = 1u64;
        let mut random = move || {
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            seed >> 32
        };
        for is_ip4 in [true, false] {
            let mut net = |min: u8, max: u8| {
                let len = min + (random() % (max - min + 1) as u64) as u8;
                let mut n = if is_ip4 {
                    NetAddr::ip4(Ip4((random() as u32) & 0x3fff_ffff), len)
                } else {
                    let high = 0x2001_0000 | (random() as u32) & 0xff;
                    NetAddr::ip6(
                        Ip6::from_u128((high as u128) << 96 | (random() as u128) << 64 | random() as u128),
                        len,
                    )
                };
                n.normalize();
                n
            };
            let max = if is_ip4 { 32 } else { 128 };
            let mut nets: Vec<NetAddr> = (0..3000).map(|_| net(if is_ip4 { 12 } else { 24 }, max)).collect();
            nets.extend((0..=max).step_by(7).map(|len| net(len, len)));
            for count in [0, 200, 3000, 1_000_000] {
                let mut all = Lengths::new(nets[1000..].iter().cloned(), count, is_ip4);
                nets[..1000].iter().for_each(|n| all.add(n));
                assert_eq!((all.blocks.len(), all.is_outgrown(5000)), match count {
                    0 => (0, true),
                    200 => (256, true),
                    3000 => (2048, false),
                    _ => (65536, false),
                });
                let mut found = 0;
                for _ in 0..3000 {
                    let n = net(8, max);
                    let (mut set, longest) = all.of(&n);
                    let mut lengths: Vec<u8> = std::iter::from_fn(|| set.pop_longest()).collect();
                    assert!(lengths.is_sorted_by(|a, b| a > b) && lengths.iter().all(|l| *l <= n.pxlen()));
                    lengths.extend(longest.then_some(128));
                    found += lengths.len();
                    let mut covering = nets.iter().filter(|x| n.is_in(x));
                    assert!(covering.all(|x| lengths.contains(&x.pxlen())), "{n}");
                }
                assert!(count < 3000 || found < if is_ip4 { 3000 * 8 } else { 3000 * 75 }, "{count}: {found}");
            }
        }
    }

    /// The table is read when there were enough searches, and again after many changes.
    #[test]
    fn single_searches_do_not_read_the_table() {
        let net = |i: u32| NetAddr::ip4(Ip4(i << 16), 16);
        let mut index = LengthIndex::default();
        let reads = Cell::new(0);
        let search = |index: &LengthIndex, i, count: u32| {
            let before = reads.get();
            let (mut set, _) = index.of(&net(i), count as usize, || {
                reads.set(reads.get() + 1);
                (0..count).map(net)
            });
            assert_eq!(set.pop_longest(), Some(16));
            reads.get() > before
        };
        assert_eq!((0..100).position(|i| search(&index, i, 10_000)), Some(78));
        index.add(|| Some(net(10_000)), 10_001);
        assert!(!search(&index, 10_000, 10_001));
        (0..5600).for_each(|i| index.remove(10_000 - i));
        assert_eq!((0..100).position(|i| search(&index, i, 4400)), Some(34));
        // A small table
        assert!(search(&LengthIndex::default(), 1, 100));
        // One which has grown
        let mut index = LengthIndex::default();
        assert!(search(&index, 1, 127));
        index.add(|| Some(net(127)), 128);
        assert!(!search(&index, 127, 128) && search(&index, 127, 128));
    }

    #[test]
    fn removed_networks_are_forgotten_later() {
        let mut all = Lengths::new(std::iter::empty(), 0, true);
        assert_eq!((0..5000).position(|_| all.remove(10)), Some(1034));
    }
}
