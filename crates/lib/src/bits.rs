//! Bitmaps (`lib/bitmap.[ch]`) and small integer helpers.

/// Growable bitmap indexed by `u32` (`struct bmap`).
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

#[cfg(test)]
mod tests {
    use super::*;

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
