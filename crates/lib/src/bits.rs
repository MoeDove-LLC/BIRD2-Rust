//! Bitmaps (`lib/bitmap.[ch]`) and small integer helpers.

/// Growable bitmap indexed by `u32` (`struct bmap`). With the searches in a
/// range it also serves for MPLS labels (`struct lmap`).
#[derive(Clone, Default, Debug)]
pub struct Bmap {
    words: Vec<u64>,
}

impl Bmap {
    pub fn new() -> Bmap {
        Bmap::default()
    }
    pub fn test(&self, n: u32) -> bool {
        self.words.get(n as usize / 64).is_some_and(|w| w >> (n % 64) & 1 != 0)
    }
    pub fn set(&mut self, n: u32) {
        let i = n as usize / 64;
        if i >= self.words.len() {
            self.words.resize(i + 1, 0);
        }
        self.words[i] |= 1 << (n % 64);
    }
    pub fn clear(&mut self, n: u32) {
        if let Some(w) = self.words.get_mut(n as usize / 64) {
            *w &= !(1 << (n % 64));
        }
    }
    pub fn reset(&mut self) {
        self.words.clear();
    }
    /// Is every number which is set here also set in the other map?
    pub fn is_subset(&self, o: &Bmap) -> bool {
        let others = o.words.iter().copied().chain(std::iter::repeat(0));
        self.words.iter().zip(others).all(|(a, b)| a & !b == 0)
    }
    /// Set numbers, the lowest one first.
    pub fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        let words = self.words.iter().enumerate().filter(|(_, w)| **w != 0);
        words.flat_map(|(i, w)| (0..64).filter(move |bit| w >> bit & 1 != 0).map(move |bit| i as u32 * 64 + bit))
    }
    /// The lowest number in `lo..hi` which is not set, or `hi`
    /// (`lmap_first_zero_in_range`).
    pub fn first_zero_in_range(&self, lo: u32, hi: u32) -> u32 {
        let mut n = lo;
        while n < hi {
            let word = self.words.get(n as usize / 64).copied().unwrap_or(0);
            let run = (word >> (n % 64)).trailing_ones();
            if run == 0 {
                return n;
            }
            n = n.saturating_add(run);
        }
        hi
    }
    /// The highest number in `lo..hi` which is set (`lmap_last_one_in_range`).
    pub fn last_one_in_range(&self, lo: u32, hi: u32) -> Option<u32> {
        let mut end = (hi as u64).min(self.words.len() as u64 * 64);
        while end > lo as u64 {
            let (i, below) = ((end - 1) / 64, (end - 1) % 64);
            let word = self.words[i as usize] << (63 - below);
            if word != 0 {
                let n = end - 1 - word.leading_zeros() as u64;
                return (n >= lo as u64).then_some(n as u32);
            }
            end = i * 64;
        }
        None
    }
    pub fn mem_size(&self) -> usize {
        self.words.capacity() * 8
    }
}

/// Bitmap which finds its first zero bit quickly (`struct hmap`), used for
/// allocation of the lowest free ID.
#[derive(Clone, Default, Debug)]
pub struct Hmap {
    /// Level 0 holds the bits; bit `i` of level `k + 1` says that word `i` of
    /// level `k` is full.
    levels: Vec<Vec<u64>>,
}

impl Hmap {
    pub fn new() -> Hmap {
        Hmap { levels: vec![vec![0]] }
    }
    pub fn test(&self, n: u32) -> bool {
        self.levels[0].get(n as usize / 64).is_some_and(|w| w >> (n % 64) & 1 != 0)
    }
    pub fn set(&mut self, n: u32) {
        let mut n = n as usize;
        let mut lev = 0;
        loop {
            if lev == self.levels.len() {
                self.levels.push(Vec::new());
            }
            let l = &mut self.levels[lev];
            let w = n / 64;
            if w >= l.len() {
                l.resize(w + 1, 0);
            }
            l[w] |= 1 << (n % 64);
            if l[w] != !0 {
                return;
            }
            (n, lev) = (w, lev + 1);
        }
    }
    pub fn clear(&mut self, n: u32) {
        let mut n = n as usize;
        for l in &mut self.levels {
            let Some(w) = l.get_mut(n / 64) else { return };
            let was_full = *w == !0;
            *w &= !(1 << (n % 64));
            if !was_full {
                return;
            }
            n /= 64;
        }
    }
    /// The lowest number which is not set.
    pub fn first_zero(&self) -> u32 {
        let mut n = 0usize;
        for l in self.levels.iter().rev() {
            // At every level the wanted word is the first one not marked full
            // above; words past the end are empty.
            n = n * 64 + l.get(n).map_or(0, |w| w.trailing_ones() as usize);
        }
        n as u32
    }
    pub fn mem_size(&self) -> usize {
        self.levels.iter().map(|l| l.capacity() * 8).sum()
    }
}

/// Allocator of small nonzero numbers (`struct idm`). It goes on from the place
/// of the last allocation, so freed numbers are not reused immediately.
#[derive(Clone, Debug)]
pub struct Idm {
    words: Vec<u32>,
    pos: usize,
    used: usize,
}

impl Idm {
    /// `size` is the initial number of 32-bit words.
    pub fn new(size: usize) -> Idm {
        let mut words = vec![0; size.max(1)];
        words[0] = 1; // 0 is reserved
        Idm { words, pos: 0, used: 1 }
    }
    pub fn alloc(&mut self) -> u32 {
        let free = |w: &u32| *w != !0;
        let after = self.words[self.pos..].iter().position(free).map(|i| i + self.pos);
        let i = after.unwrap_or_else(|| {
            // Go back to the start only when at least 1/8 is free.
            let size = self.words.len();
            let wrapped = self.words[..self.pos].iter().position(free).filter(|_| self.used <= size * 28);
            wrapped.unwrap_or_else(|| {
                self.words.resize(size * 2, 0);
                size
            })
        });
        let bit = self.words[i].trailing_ones();
        self.words[i] |= 1 << bit;
        self.pos = i;
        self.used += 1;
        i as u32 * 32 + bit
    }
    pub fn free(&mut self, id: u32) {
        let (i, bit) = (id as usize / 32, 1 << (id % 32));
        match self.words.get_mut(i) {
            Some(w) if *w & bit != 0 && id != 0 => {
                *w &= !bit;
                self.used -= 1;
            }
            _ => debug_assert!(false, "ID {id} is not allocated"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic sequence of numbers for tests (splitmix64).
    struct Random(u64);
    impl Random {
        fn below(&mut self, max: u32) -> u32 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            ((z ^ (z >> 31)) % max as u64) as u32
        }
    }

    const MAX: u32 = 1 << 17;

    /// `t_bmap_set_clear_random`, `t_hmap_set_clear_random`
    #[test]
    fn iteration() {
        let mut b = Bmap::new();
        assert_eq!(b.iter().next(), None);
        let all = [0, 1, 63, 64, 200, 511];
        all.iter().rev().for_each(|n| b.set(*n));
        b.set(300);
        b.clear(300);
        assert_eq!(b.iter().collect::<Vec<_>>(), all);
    }

    #[test]
    fn random_sets_and_clears() {
        let mut rnd = Random(1);
        let (mut b, mut h) = (Bmap::new(), Hmap::new());
        let mut want = vec![false; MAX as usize];
        for _ in 0..MAX / 2 {
            let n = rnd.below(MAX);
            b.set(n);
            h.set(n);
            want[n as usize] = true;
        }
        for _ in 0..MAX / 4 {
            let n = rnd.below(MAX);
            b.clear(n);
            h.clear(n);
            want[n as usize] = false;
        }
        for n in 0..MAX {
            assert_eq!(b.test(n), want[n as usize], "{n}");
            assert_eq!(h.test(n), want[n as usize], "{n}");
        }
        let mut from = 0;
        loop {
            let n = h.first_zero();
            assert!(want[from as usize..n as usize].iter().all(|x| *x));
            if n == MAX {
                break;
            }
            assert!(!want[n as usize]);
            h.set(n);
            from = n + 1;
        }
    }

    /// `t_lmap_set_clear_fill`
    #[test]
    fn range_searches() {
        let mut rnd = Random(2);
        let mut b = Bmap::new();
        let mut want = vec![false; MAX as usize + 2000];
        for _ in 0..200 {
            let lo = rnd.below(MAX);
            let hi = lo + 2000;
            for _ in 0..rnd.below(1000) {
                let n = b.first_zero_in_range(lo, hi);
                assert!((lo..=hi).contains(&n));
                assert!(want[lo as usize..n as usize].iter().all(|x| *x));
                if n == hi {
                    break;
                }
                assert!(!want[n as usize]);
                b.set(n);
                want[n as usize] = true;
            }
            for _ in 0..rnd.below(500) {
                let n = lo + rnd.below(1000);
                b.clear(n);
                want[n as usize] = false;
            }
            let last = (lo..hi).rev().find(|n| want[*n as usize]);
            assert_eq!(b.last_one_in_range(lo, hi), last);
        }
        assert_eq!(b.last_one_in_range(MAX * 2, MAX * 3), None);
        assert_eq!(b.first_zero_in_range(MAX * 2, MAX * 3), MAX * 2);
        assert_eq!(b.first_zero_in_range(7, 7), 7);
    }

    #[test]
    fn subsets() {
        let map = |list: &[u32]| {
            let mut m = Bmap::new();
            list.iter().for_each(|n| m.set(*n));
            m
        };
        let (a, b) = (map(&[1, 70, 200]), map(&[1, 5, 70, 200, 700]));
        assert!(a.is_subset(&a) && a.is_subset(&b) && !b.is_subset(&a) && Bmap::new().is_subset(&a));
        assert!(!a.is_subset(&Bmap::new()) && !a.is_subset(&map(&[1, 70])));
        // Zeros at the end do not matter.
        let mut c = b.clone();
        c.clear(700);
        c.clear(5);
        assert!(c.is_subset(&a));
    }

    #[test]
    fn id_allocation() {
        let mut m = Idm::new(2);
        let ids: Vec<u32> = (0..40).map(|_| m.alloc()).collect();
        assert_eq!(ids, (1..=40).collect::<Vec<_>>());
        // Freed numbers in earlier words wait until the search wraps around.
        m.free(5);
        assert_eq!(m.alloc(), 41);
        m.free(33);
        assert_eq!(m.alloc(), 33);
        for want in 42..=63 {
            assert_eq!(m.alloc(), want);
        }
        // Nearly full, so the map grows instead.
        assert_eq!(m.alloc(), 64);
        assert!((0..10_000).map(|_| m.alloc()).all(|id| id > 64));
        for id in 100..5000 {
            m.free(id);
        }
        let mut seen = std::collections::HashSet::new();
        assert!((0..4900).all(|_| seen.insert(m.alloc())));
    }

    #[test]
    fn hmap_allocates_lowest() {
        let mut h = Hmap::new();
        for i in 0..70_000 {
            assert_eq!(h.first_zero(), i);
            h.set(i);
        }
        for i in [69_999, 64, 4096, 5, 63] {
            h.clear(i);
            assert!(!h.test(i));
            assert_eq!(h.first_zero(), i);
            h.set(i);
            assert_eq!(h.first_zero(), 70_000);
        }
        h.clear(4100);
        h.clear(130);
        assert_eq!(h.first_zero(), 130);
        h.set(130);
        assert_eq!(h.first_zero(), 4100);
    }
}
