//! Hash table of shared attribute blocks.

use super::Rta;
use bird_lib::prefetch::prefetch;
use std::rc::Weak;

/// Blocks by their hashes, in an array where an item is at its home or at one of the
/// next places. It does what a table from a library does, and in addition, items can
/// be loaded to the cache of the processor before a search.
#[derive(Default)]
pub(crate) struct AttrIndex {
    /// Unused places have a zero hash. Their number is a power of two, or zero.
    slots: Vec<Slot>,
    len: usize,
}
#[derive(Clone, Default)]
struct Slot {
    hash: u64,
    rta: Weak<Rta>,
}

const MIN_SLOTS: usize = 64;

impl AttrIndex {
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn iter(&self) -> impl Iterator<Item = &Weak<Rta>> {
        self.slots.iter().filter(|s| s.hash != 0).map(|s| &s.rta)
    }
    pub fn mem_size(&self) -> usize {
        self.slots.capacity() * size_of::<Slot>()
    }
    #[inline]
    fn home(&self, hash: u64) -> usize {
        hash as usize & (self.slots.len() - 1)
    }
    /// Places of items with the given hash.
    #[inline]
    fn places(&self, hash: u64) -> impl Iterator<Item = usize> + '_ {
        let mask = self.slots.len().wrapping_sub(1);
        let first = hash as usize & mask;
        let used = (0..self.slots.len()).map(move |i| (first + i) & mask).take_while(|i| self.slots[*i].hash != 0);
        used.filter(move |i| self.slots[*i].hash == hash)
    }
    #[inline]
    pub fn find(&self, hash: u64, is_wanted: impl Fn(&Weak<Rta>) -> bool) -> Option<&Weak<Rta>> {
        self.places(hash).map(|i| &self.slots[i].rta).find(|r| is_wanted(r))
    }
    /// Add an item, which has to be a new one.
    pub fn insert(&mut self, hash: u64, rta: Weak<Rta>) {
        debug_assert_ne!(hash, 0);
        // A third of places is always free, so items are near their homes.
        if 3 * (self.len + 1) > 2 * self.slots.len() {
            self.resize(2 * self.slots.len());
        }
        self.len += 1;
        self.put(Slot { hash, rta });
    }
    fn put(&mut self, slot: Slot) {
        let mask = self.slots.len() - 1;
        let mut i = self.home(slot.hash);
        while self.slots[i].hash != 0 {
            i = (i + 1) & mask;
        }
        self.slots[i] = slot;
    }
    fn resize(&mut self, size: usize) {
        let size = size.max(MIN_SLOTS).next_power_of_two();
        let old = std::mem::replace(&mut self.slots, vec![Slot::default(); size]);
        old.into_iter().filter(|s| s.hash != 0).for_each(|s| self.put(s));
    }
    /// Remove an item with the given hash.
    pub fn remove(&mut self, hash: u64, is_wanted: impl Fn(&Weak<Rta>) -> bool) {
        let place = self.places(hash).find(|i| is_wanted(&self.slots[*i].rta));
        let Some(mut free) = place else { return };
        let mask = self.slots.len() - 1;
        self.len -= 1;
        self.slots[free] = Slot::default();
        // Following items move back unless they would get before their home.
        let mut i = free;
        loop {
            i = (i + 1) & mask;
            if self.slots[i].hash == 0 {
                return;
            }
            let home = self.home(self.slots[i].hash);
            if i.wrapping_sub(home) & mask >= i.wrapping_sub(free) & mask {
                self.slots[free] = std::mem::take(&mut self.slots[i]);
                free = i;
            }
        }
    }
    /// Is much more memory in use than needed, after a removal of many items?
    pub fn is_sparse(&self) -> bool {
        self.slots.len() > MIN_SLOTS && 8 * self.len < self.slots.len()
    }
    /// Forget dropped blocks and release memory which is not needed anymore.
    pub fn sweep(&mut self) {
        let old = std::mem::take(&mut self.slots);
        let count = old.iter().filter(|s| s.rta.strong_count() > 0).count();
        self.len = count;
        if count == 0 {
            return;
        }
        let size = if 8 * count < old.len() { 2 * count } else { old.len() };
        self.slots = vec![Slot::default(); size.max(MIN_SLOTS).next_power_of_two()];
        old.into_iter().filter(|s| s.rta.strong_count() > 0).for_each(|s| self.put(s));
    }

    /// Load blocks which may be found later to the cache of the processor. All of them
    /// come at once instead of one after another.
    pub fn prefetch(&self, hashes: &[u64]) {
        /// Smaller tables are there anyway.
        const MIN: usize = 1024;
        if self.len < MIN {
            return;
        }
        let used = || hashes.iter().filter(|h| **h != 0);
        used().for_each(|h| prefetch(&self.slots[self.home(*h)]));
        let mut found: smallvec::SmallVec<[&Weak<Rta>; 32]> = smallvec::SmallVec::new();
        for h in used() {
            if let Some(r) = self.find(*h, |_| true) {
                // Counters of references are before the block.
                prefetch(r.as_ptr().cast::<u8>().wrapping_sub(16));
                prefetch(r.as_ptr().cast::<u8>().wrapping_add(size_of::<Rta>() - 1));
                found.push(r);
            }
        }
        let blocks: smallvec::SmallVec<[_; 32]> = found.iter().filter_map(|r| r.upgrade()).collect();
        blocks.iter().for_each(|a| a.eattrs.0.prefetch());
        for a in &blocks {
            a.eattrs.iter().filter_map(|e| e.val.adata()).for_each(|d| d.prefetch());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attrs::{Rtd, Rts};
    use bird_lib::Scope;
    use std::rc::Rc;

    #[test]
    fn random_changes() {
        // Bad hashes make long chains, also over the end of the array.
        for spread in [1, 50, u64::MAX] {
            let mut x = spread;
            let mut rnd = move || {
                x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
                x ^ x >> 32
            };
            let mut index = AttrIndex::default();
            let mut known: Vec<(u64, Rc<Rta>)> = vec![];
            for step in 0..20_000 {
                if rnd() % 5 < 2 + step / 2000 % 2 {
                    let (hash, a) = (((rnd() % spread).wrapping_sub(20)).max(1), Rc::new(Rta::new(Rts::None, Scope::Universe, Rtd::None)));
                    index.insert(hash, Rc::downgrade(&a));
                    known.push((hash, a));
                } else if !known.is_empty() {
                    let (hash, a) = known.swap_remove(rnd() as usize % known.len());
                    if rnd() % 50 == 0 {
                        drop(a);
                        index.sweep();
                    } else {
                        index.remove(hash, |r| r.as_ptr() == Rc::as_ptr(&a));
                    }
                }
                assert_eq!(index.len(), known.len());
                if let Some((hash, a)) = known.get(rnd() as usize % known.len().max(1)) {
                    assert!(index.find(*hash, |r| r.as_ptr() == Rc::as_ptr(a)).is_some());
                    assert!(index.find(*hash, |_| false).is_none());
                }
                if step % 1000 == 0 {
                    assert_eq!(index.iter().count(), known.len());
                    let found = |k: &(u64, Rc<Rta>)| index.find(k.0, |r| r.as_ptr() == Rc::as_ptr(&k.1)).is_some();
                    assert!(known.iter().all(found));
                    index.prefetch(&[1, 0, 5, u64::MAX]);
                }
            }
            known.clear();
            index.sweep();
            assert_eq!((index.len(), index.mem_size()), (0, 0));
            assert!(index.find(1, |_| true).is_none());
        }
    }
}
