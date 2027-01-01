//! Objects with numbers, by which the state machines of path protocols refer to them: arrays and bitmaps by numbers need
//! little memory, and nothing has to be searched.

use bird_lib::bits::Bmap;
use hashbrown::{DefaultHashBuilder, HashTable};
use std::collections::VecDeque;
use std::hash::{BuildHasher, Hash};

/// Objects by their numbers. The number of one which is gone is used again.
pub struct Slab<T> {
    list: Vec<Option<T>>,
    free: Vec<u32>,
}
impl<T> Default for Slab<T> {
    fn default() -> Slab<T> {
        Slab { list: vec![], free: vec![] }
    }
}
impl<T> Slab<T> {
    pub fn len(&self) -> usize {
        self.list.len() - self.free.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// All numbers are lower than this one.
    pub fn end(&self) -> u32 {
        self.list.len() as u32
    }
    #[inline]
    pub fn get(&self, n: u32) -> Option<&T> {
        self.list.get(n as usize)?.as_ref()
    }
    #[inline]
    pub fn get_mut(&mut self, n: u32) -> Option<&mut T> {
        self.list.get_mut(n as usize)?.as_mut()
    }
    pub fn add(&mut self, value: T) -> u32 {
        match self.free.pop() {
            Some(n) => {
                self.list[n as usize] = Some(value);
                n
            }
            None => {
                self.list.push(Some(value));
                self.list.len() as u32 - 1
            }
        }
    }
    pub fn remove(&mut self, n: u32) -> Option<T> {
        let value = self.list.get_mut(n as usize)?.take()?;
        self.free.push(n);
        Some(value)
    }
    pub fn iter(&self) -> impl Iterator<Item = (u32, &T)> {
        self.list.iter().enumerate().filter_map(|(n, v)| Some((n as u32, v.as_ref()?)))
    }
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.list.iter_mut().flatten()
    }
    pub fn into_values(self) -> impl Iterator<Item = T> {
        self.list.into_iter().flatten()
    }
    pub fn numbers(&self) -> Vec<u32> {
        self.iter().map(|(n, _)| n).collect()
    }
}

/// An object which contains what it is found by.
pub trait Keyed {
    type Key: Hash + Eq;
    fn key(&self) -> &Self::Key;
}
/// Numbers of the objects in a [`Slab`] by their keys, which are only there.
#[derive(Default)]
pub struct KeyIndex {
    table: HashTable<u32>,
    hasher: DefaultHashBuilder,
}
impl KeyIndex {
    pub fn find<T: Keyed>(&self, all: &Slab<T>, key: &T::Key) -> Option<u32> {
        let is_it = |n: &u32| all.get(*n).is_some_and(|x| x.key() == key);
        self.table.find(self.hasher.hash_one(key), is_it).copied()
    }
    /// Add an object whose key nobody else has.
    pub fn add<T: Keyed>(&mut self, all: &mut Slab<T>, value: T) -> u32 {
        let hash = self.hasher.hash_one(value.key());
        let n = all.add(value);
        let KeyIndex { table, hasher } = self;
        table.insert_unique(hash, n, |n| all.get(*n).map_or(0, |x| hasher.hash_one(x.key())));
        n
    }
    pub fn remove<T: Keyed>(&mut self, all: &mut Slab<T>, n: u32) -> Option<T> {
        let value = all.remove(n)?;
        if let Ok(entry) = self.table.find_entry(self.hasher.hash_one(value.key()), |other| *other == n) {
            entry.remove();
        }
        Some(value)
    }
}

/// Numbers of objects to be looked at, each of them once, in the order in which they came.
#[derive(Default)]
pub struct WorkList {
    list: VecDeque<u32>,
    is_there: Bmap,
}
impl WorkList {
    #[inline]
    pub fn add(&mut self, n: u32) {
        if !self.is_there.test(n) {
            self.is_there.set(n);
            self.list.push_back(n);
        }
    }
    pub fn has(&self, n: u32) -> bool {
        self.is_there.test(n)
    }
    pub fn take_next(&mut self) -> Option<u32> {
        let n = self.list.pop_front()?;
        self.is_there.clear(n);
        Some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Keyed for (u32, char) {
        type Key = u32;
        fn key(&self) -> &u32 {
            &self.0
        }
    }

    #[test]
    fn objects_by_numbers_and_keys() {
        let (mut all, mut index) = (Slab::default(), KeyIndex::default());
        // More of them than the first tables have places for
        let numbers: Vec<_> = (0..1000).map(|k| index.add(&mut all, (k, 'a'))).collect();
        assert!((0..1000).all(|k| index.find(&all, &k) == Some(numbers[k as usize])));
        for k in (0..1000).filter(|k| k % 3 == 0) {
            assert_eq!(index.remove(&mut all, numbers[k as usize]), Some((k, 'a')));
            assert_eq!(index.remove(&mut all, numbers[k as usize]), None);
        }
        assert_eq!((index.find(&all, &3), index.find(&all, &4), all.len()), (None, Some(numbers[4]), 666));
        let n = index.add(&mut all, (5000, 'b'));
        assert!(n < all.end() && all.end() == 1000 && all.get(n) == Some(&(5000, 'b')));
        assert_eq!((index.find(&all, &5000), all.iter().count()), (Some(n), 667));
    }

    #[test]
    fn work_in_order() {
        let mut list = WorkList::default();
        [5, 1, 5, 70, 1].into_iter().for_each(|n| list.add(n));
        assert!(list.has(70) && !list.has(2));
        assert_eq!([list.take_next(), list.take_next()], [Some(5), Some(1)]);
        list.add(5);
        assert_eq!([(); 3].map(|()| list.take_next()), [Some(70), Some(5), None]);
    }
}
