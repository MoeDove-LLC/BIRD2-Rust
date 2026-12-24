//! Forwarding information base: networks of a table (`nest/rt-fib.c`).

use bird_lib::NetAddr;
use std::hash::{BuildHasher, Hash};

/// Item of a [`Fib`].
pub trait FibNode {
    fn addr(&self) -> &NetAddr;
}

/// Hash table of networks which allows modification during asynchronous
/// iteration: nodes keep their slot numbers for the whole life, so a cursor is
/// just a slot number. An iteration visits every node which existed all the
/// time exactly once; nodes added meanwhile may be missed.
pub struct Fib<T> {
    index: hashbrown::HashTable<u32>,
    slots: Vec<Option<T>>,
    free: Vec<u32>,
    hasher: hashbrown::DefaultHashBuilder,
}

/// Position in a [`Fib`], starting at zero.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct FibCursor(pub u32);

impl<T> Default for Fib<T> {
    fn default() -> Self {
        Fib { index: Default::default(), slots: vec![], free: vec![], hasher: Default::default() }
    }
}

impl<T: FibNode> Fib<T> {
    fn hash(&self, a: &NetAddr) -> u64 {
        self.hasher.hash_one(HashNet(a))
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
        let h = self.hash(a);
        let (slots, hasher) = (&self.slots, &self.hasher);
        self.index.insert_unique(h, i, |i| {
            hasher.hash_one(HashNet(slots[*i as usize].as_ref().expect("indexed slot is used").addr()))
        });
        i
    }
    pub fn remove_slot(&mut self, i: u32) -> Option<T> {
        let h = self.hash(self.slot(i)?.addr());
        if let Ok(e) = self.index.find_entry(h, |j| *j == i) {
            e.remove();
        }
        self.free.push(i);
        self.slots[i as usize].take()
    }
    /// Advance the cursor to the next used slot at or after it.
    pub fn next(&self, c: &mut FibCursor) -> Option<u32> {
        while (c.0 as usize) < self.slots.len() {
            let i = c.0;
            c.0 += 1;
            if self.slots[i as usize].is_some() {
                return Some(i);
            }
        }
        None
    }
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.slots.iter().flatten()
    }
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.slots.iter_mut().flatten()
    }
    pub fn mem_size(&self) -> usize {
        self.slots.capacity() * std::mem::size_of::<Option<T>>() + self.index.capacity() * 5
    }
}

struct HashNet<'a>(&'a NetAddr);
impl Hash for HashNet<'_> {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        self.0.hash(h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct N(NetAddr, u32);
    impl FibNode for N {
        fn addr(&self) -> &NetAddr {
            &self.0
        }
    }
    fn net(i: u32) -> NetAddr {
        NetAddr::Ip4 { prefix: bird_lib::Ip4(i << 8), pxlen: 24 }
    }

    #[test]
    fn insert_find_remove_iterate() {
        let mut f = Fib::default();
        for i in 0..5000 {
            f.get_or_insert(&net(i), || N(net(i), i));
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
        let i = f.get_or_insert(&net(2), || N(net(2), 9));
        assert_eq!(f.slot(i).unwrap().1, 9);
        assert_eq!(f.iter().count(), 2501);
    }
}
