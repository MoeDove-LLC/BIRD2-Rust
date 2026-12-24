//! Which lengths may prefixes containing an address have? It makes searches for the
//! longest match and for all covering networks quicker in tables without a trie, which
//! would have to look for a network of every length.

use bird_lib::NetAddr;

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

/// Blocks of addresses which are distinguished
const BLOCKS: usize = 1 << 16;
/// They are not worth the memory in smaller tables, where a length is present everywhere.
pub(super) const MANY_NETWORKS: usize = 1000;

/// Lengths of prefixes of a table by blocks of addresses: blocks /16 for IPv4, where a
/// shorter prefix belongs to all blocks in it, and blocks /32 for IPv6, more of which may
/// share an item. It is never a mistake to have more lengths here, so removed networks stay
/// until there are too many of them.
pub(super) struct Lengths {
    /// Bit N is for the length N + `base`.
    blocks: Box<[u32]>,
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
        let blocks = if count < MANY_NETWORKS { vec![] } else { vec![0; BLOCKS] }.into();
        let mut all = Lengths { blocks, base, others: LengthSet(0), has_longest: false, removed: 0 };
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
        let first = block(n);
        // Only IPv4 prefixes may be shorter than a block.
        let count = 1 << 16u8.saturating_sub(if self.base == 1 { len } else { 16 });
        self.blocks.iter_mut().skip(first).take(count).for_each(|b| *b |= 1 << bit);
    }
    /// A network was added and there are `count` of them now. Returns `true` when it is
    /// time to begin again with blocks.
    pub fn is_outgrown(&self, count: usize) -> bool {
        self.blocks.is_empty() && count >= MANY_NETWORKS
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
        let in_block = u128::from(self.blocks.get(block(n)).copied().unwrap_or(0)) << self.base;
        // Networks shorter than a block of IPv6 are in `others`.
        let all = self.others.0 | in_block;
        (LengthSet(all & LengthSet::up_to(len).0), len == 128 && self.has_longest)
    }
}

/// Block with the beginning of a network
fn block(n: &NetAddr) -> usize {
    match n {
        NetAddr::Ip4 { prefix, .. } => (prefix.0 >> 16) as usize,
        NetAddr::Ip6 { prefix, .. } => {
            let high = (prefix.to_u128() >> 96) as u32;
            (high.wrapping_mul(0x9e37_79b1) >> 16) as usize
        }
        _ => 0,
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
            for count in [0, 10_000] {
                let mut all = Lengths::new(nets[1000..].iter().cloned(), count, is_ip4);
                nets[..1000].iter().for_each(|n| all.add(n));
                assert_eq!(all.is_outgrown(5000), count == 0);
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
                assert!(count == 0 || found < if is_ip4 { 3000 * 8 } else { 3000 * 75 }, "{found}");
            }
        }
    }

    #[test]
    fn removed_networks_are_forgotten_later() {
        let mut all = Lengths::new(std::iter::empty(), 0, true);
        assert_eq!((0..5000).position(|_| all.remove(10)), Some(1034));
    }
}
