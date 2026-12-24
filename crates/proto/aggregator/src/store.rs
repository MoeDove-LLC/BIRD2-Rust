//! Storage for many small objects.
//!
//! Objects have small numbers as names. They are in blocks which are allocated when they
//! are needed and freed when they are empty, so nothing has to be copied when their number
//! grows, and no memory stays after it falls.

use std::array;
use std::collections::BTreeSet;
use std::ops::{Index, IndexMut};

const BLOCK: u32 = 64;

struct Block<T> {
    /// Bits of used places.
    used: u64,
    items: [Option<T>; BLOCK as usize],
}

/// Values for given numbers. Without many gaps among them, this takes less time and space
/// than a hash table.
pub struct Blocks<T>(Vec<Option<Box<Block<T>>>>);

fn position(i: u32) -> (usize, usize) {
    ((i / BLOCK) as usize, (i % BLOCK) as usize)
}

impl<T> Blocks<T> {
    pub fn new() -> Blocks<T> {
        Blocks(vec![])
    }
    pub fn get(&self, i: u32) -> Option<&T> {
        let (block, place) = position(i);
        self.0.get(block)?.as_ref()?.items[place].as_ref()
    }
    pub fn get_mut(&mut self, i: u32) -> Option<&mut T> {
        let (block, place) = position(i);
        self.0.get_mut(block)?.as_mut()?.items[place].as_mut()
    }
    pub fn set(&mut self, i: u32, val: T) {
        let (block, place) = position(i);
        if block >= self.0.len() {
            self.0.resize_with(block + 1, || None);
        }
        let new = || Box::new(Block { used: 0, items: array::from_fn(|_| None) });
        let b = self.0[block].get_or_insert_with(new);
        b.used |= 1 << place;
        b.items[place] = Some(val);
    }
    pub fn take(&mut self, i: u32) -> Option<T> {
        let (block, place) = position(i);
        let b = self.0.get_mut(block)?.as_mut()?;
        let val = b.items[place].take()?;
        b.used &= !(1 << place);
        if b.used == 0 {
            self.0[block] = None;
            while self.0.last().is_some_and(Option::is_none) {
                self.0.pop();
            }
        }
        Some(val)
    }
    /// Bits of used places of a block.
    fn used(&self, block: u32) -> u64 {
        self.0.get(block as usize).and_then(Option::as_ref).map_or(0, |b| b.used)
    }
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (u32, &mut T)> {
        let blocks = self.0.iter_mut().zip((0..).step_by(BLOCK as usize));
        let items = blocks.filter_map(|(b, i)| Some(b.as_mut()?.items.iter_mut().zip(i..)));
        items.flatten().filter_map(|(t, i)| Some((i, t.as_mut()?)))
    }
}

/// Values whose numbers are chosen by the storage, the lowest free one always.
pub struct Store<T> {
    blocks: Blocks<T>,
    /// Blocks with a free place, except for those which have never existed.
    vacant: BTreeSet<u32>,
    /// Number of blocks which have existed.
    count: u32,
}

impl<T> Store<T> {
    pub fn new() -> Store<T> {
        Store { blocks: Blocks::new(), vacant: BTreeSet::new(), count: 0 }
    }
    pub fn get(&self, i: u32) -> Option<&T> {
        self.blocks.get(i)
    }
    pub fn get_mut(&mut self, i: u32) -> Option<&mut T> {
        self.blocks.get_mut(i)
    }
    pub fn insert(&mut self, val: T) -> u32 {
        let block = self.vacant.first().copied().unwrap_or_else(|| {
            self.vacant.insert(self.count);
            self.count += 1;
            self.count - 1
        });
        let i = block * BLOCK + self.blocks.used(block).trailing_ones();
        self.blocks.set(i, val);
        if self.blocks.used(block) == u64::MAX {
            self.vacant.remove(&block);
        }
        i
    }
    pub fn remove(&mut self, i: u32) -> Option<T> {
        let block = i / BLOCK;
        let was_full = self.blocks.used(block) == u64::MAX;
        let val = self.blocks.take(i)?;
        if was_full {
            self.vacant.insert(block);
        }
        Some(val)
    }
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (u32, &mut T)> {
        self.blocks.iter_mut()
    }
}

impl<T> Index<u32> for Store<T> {
    type Output = T;
    fn index(&self, i: u32) -> &T {
        self.get(i).expect("the object exists")
    }
}
impl<T> IndexMut<u32> for Store<T> {
    fn index_mut(&mut self, i: u32) -> &mut T {
        self.get_mut(i).expect("the object exists")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_used_again() {
        let mut s = Store::new();
        let all: Vec<u32> = (0..200).map(|i| s.insert(i)).collect();
        assert_eq!(all, (0..200).collect::<Vec<_>>());
        for i in [70, 3, 199, 64] {
            assert_eq!(s.remove(i), Some(i));
            assert_eq!((s.remove(i), s.get(i)), (None, None));
        }
        assert_eq!([s.insert(7), s.insert(8), s.insert(9), s.insert(10), s.insert(11)], [3, 64, 70, 199, 200]);
        *s.get_mut(64).unwrap() += 1;
        assert_eq!((s.get(3), s.get(64), s.get(201)), (Some(&7), Some(&9), None));
        assert_eq!(s.iter_mut().count(), 201);
        assert!(s.iter_mut().all(|(i, v)| i == *v || [3, 64, 70, 199, 200].contains(&i)));
    }

    #[test]
    fn memory_is_returned() {
        let mut s = Store::new();
        (0..1000).for_each(|i| assert_eq!(s.insert(i), i));
        for i in (0..1000).filter(|i| *i != 500) {
            s.remove(i);
        }
        assert_eq!(s.blocks.0.iter().flatten().count(), 1);
        s.remove(500);
        assert!(s.blocks.0.is_empty());
        assert_eq!([s.insert(1), s.insert(2)], [0, 1]);
        assert_eq!(s.vacant.len(), 16);
    }
}
