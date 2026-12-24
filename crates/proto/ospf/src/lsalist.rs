//! Lists of LSAs kept for each neighbor: those to be requested and those waiting
//! for an acknowledgement.

use crate::lsdb::{LsaId, LsaKey};
use hashbrown::{DefaultHashBuilder, HashTable};
use std::collections::VecDeque;
use std::hash::BuildHasher;
use std::ops::RangeInclusive;

/// Identification of an item.
pub trait ListKey: Copy + Eq {
    /// `keys` makes the hash unpredictable where others choose the values.
    fn hash(self, keys: &DefaultHashBuilder) -> u64;
}
impl ListKey for LsaKey {
    fn hash(self, keys: &DefaultHashBuilder) -> u64 {
        keys.hash_one(self)
    }
}
impl ListKey for LsaId {
    /// Neighboring LSAs are close to each other in the hash table, as they are usually
    /// flooded and acknowledged together. The table looks also at the highest bits.
    fn hash(self, _: &DefaultHashBuilder) -> u64 {
        let i = self.index() as u64;
        i | i << 57
    }
}

/// LSAs in the order of insertion with positions, which grow.
pub struct LsaList<K, V> {
    /// Lower halves of positions.
    index: HashTable<u32>,
    keys: DefaultHashBuilder,
    /// The first item is always valid. Removed ones are left out later.
    items: VecDeque<Option<(K, V)>>,
    /// Position of the first item.
    first: u64,
    /// Positions remembered by the user of the list. They are adjusted when
    /// positions of items change.
    pub marks: [u64; 2],
}

impl<K, V> Default for LsaList<K, V> {
    fn default() -> Self {
        LsaList {
            index: HashTable::new(),
            keys: DefaultHashBuilder::default(),
            items: VecDeque::new(),
            first: 1,
            marks: [0; 2],
        }
    }
}

impl<K: ListKey, V: Copy> LsaList<K, V> {
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
    fn offset(first: u64, position: u32) -> usize {
        position.wrapping_sub(first as u32) as usize
    }
    fn find(&self, k: K) -> Option<usize> {
        if self.is_empty() {
            return None;
        }
        let is_there = |p: &u32| matches!(&self.items[Self::offset(self.first, *p)], Some(x) if x.0 == k);
        Some(Self::offset(self.first, *self.index.find(k.hash(&self.keys), is_there)?))
    }
    pub fn contains(&self, k: K) -> bool {
        self.find(k).is_some()
    }
    pub fn get(&self, k: K) -> Option<&V> {
        self.items[self.find(k)?].as_ref().map(|x| &x.1)
    }
    pub fn get_mut(&mut self, k: K) -> Option<&mut V> {
        let i = self.find(k)?;
        self.items[i].as_mut().map(|x| &mut x.1)
    }
    /// Add an LSA which is not there.
    pub fn insert(&mut self, k: K, v: V) {
        self.items.push_back(Some((k, v)));
        self.add_to_index(k, self.last());
    }
    fn add_to_index(&mut self, k: K, position: u64) {
        let (items, keys, first) = (&self.items, &self.keys, self.first);
        let hash_at = |p: &u32| items[Self::offset(first, *p)].as_ref().map_or(0, |x| x.0.hash(keys));
        self.index.insert_unique(k.hash(keys), position as u32, hash_at);
    }
    /// Returns the position of the removed LSA and its value.
    pub fn remove(&mut self, k: K) -> Option<(u64, V)> {
        let (items, first) = (&self.items, self.first);
        let is_there = |p: &u32| matches!(&items[Self::offset(first, *p)], Some(x) if x.0 == k);
        let found = self.index.find_entry(k.hash(&self.keys), is_there).ok()?;
        let i = Self::offset(first, found.remove().0);
        let (_, v) = self.items[i].take()?;
        if self.index.is_empty() {
            self.clear();
        }
        while let Some(None) = self.items.front() {
            self.items.pop_front();
            self.first += 1;
        }
        if self.items.len() > 2 * self.index.len() + 64 {
            self.compact();
        }
        Some((first + i as u64, v))
    }
    /// Forget everything and release memory used for a large database. Positions
    /// continue.
    fn clear(&mut self) {
        self.first += self.items.len() as u64;
        self.items.clear();
        if self.index.capacity() > 64 {
            (self.index, self.items) = Default::default();
        }
    }
    /// Leave out removed items.
    fn compact(&mut self) {
        let old = self.first;
        let is_valid = |x: &Option<(K, V)>| x.is_some();
        // The new number of the last valid item which is not behind the mark.
        self.marks = self.marks.map(|m| match m.checked_sub(old) {
            Some(i) => old + self.items.iter().take(i as usize + 1).filter(|x| is_valid(x)).count() as u64 - 1,
            None => m,
        });
        self.items.retain(is_valid);
        self.index.clear();
        for i in 0..self.items.len() {
            if let Some((k, _)) = self.items[i] {
                self.add_to_index(k, old + i as u64);
            }
        }
    }
    /// Items with their positions.
    pub fn iter(&self) -> impl Iterator<Item = (u64, K, &V)> {
        self.range(self.first..=u64::MAX)
    }
    /// Position of the first item.
    pub fn first(&self) -> Option<u64> {
        (!self.is_empty()).then_some(self.first)
    }
    /// Items with positions in a range.
    pub fn range(&self, range: RangeInclusive<u64>) -> impl Iterator<Item = (u64, K, &V)> + '_ {
        let (first, len) = (self.first, self.items.len());
        let index = |position: u64| (position.saturating_sub(first) as usize).min(len);
        let start = index(*range.start());
        let end = index(range.end().saturating_add(1)).max(start);
        self.items.range(start..end).enumerate().filter_map(move |(i, x)| {
            let (k, v) = x.as_ref()?;
            Some((first + (start + i) as u64, *k, v))
        })
    }
    /// Position behind which there is nothing.
    pub fn last(&self) -> u64 {
        self.first + self.items.len() as u64 - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl ListKey for char {
        /// All of them collide.
        fn hash(self, _: &DefaultHashBuilder) -> u64 {
            7
        }
    }
    type List = LsaList<char, u32>;

    fn keys(l: &List) -> String {
        l.iter().map(|x| x.1).collect()
    }

    #[test]
    fn order_and_positions() {
        let mut l = List::default();
        assert!(l.is_empty() && l.first().is_none() && l.get('a').is_none());
        "abc".chars().zip(1..).for_each(|(k, v)| l.insert(k, v));
        *l.get_mut('a').unwrap() = 4;
        assert_eq!((l.get('a'), l.get('c'), l.contains('d')), (Some(&4), Some(&3), false));
        assert_eq!((keys(&l), l.first(), l.last()), ("abc".into(), Some(1), 3));
        assert_eq!((l.remove('a'), l.remove('a')), (Some((1, 4)), None));
        assert_eq!((keys(&l), l.first()), ("bc".into(), Some(2)));
        l.insert('a', 5);
        // Added again before items behind it are removed
        assert_eq!(l.remove('c'), Some((3, 3)));
        l.insert('c', 6);
        assert_eq!((keys(&l), l.first(), l.last()), ("bac".into(), Some(2), 5));
        let range = |r| l.range(r).map(|x| (x.0, x.1)).collect::<Vec<_>>();
        assert_eq!((range(3..=4), range(0..=2)), (vec![(4, 'a')], vec![(2, 'b')]));
        assert_eq!((range(4..=100), range(6..=7), range(7..=6)), (vec![(4, 'a'), (5, 'c')], vec![], vec![]));
        assert_eq!((l.remove('c'), l.remove('b'), l.first()), (Some((5, 6)), Some((2, 2)), Some(4)));
        assert_eq!((l.remove('a'), l.first(), l.is_empty()), (Some((4, 5)), None, true));
        l.insert('x', 0);
        assert_eq!((l.first(), l.last()), (Some(6), 6));
    }

    /// One item is never removed, so others would make the list longer and longer.
    #[test]
    fn many_changes_behind_an_old_item() {
        let mut l = List::default();
        "ab".chars().for_each(|k| l.insert(k, 0));
        l.marks = [1, 2];
        for i in 0..1000 {
            l.insert('d', i);
            assert_eq!(l.remove('d').map(|x| x.1), Some(i));
            assert!(l.items.len() < 100);
            let before = |m| l.range(0..=m).map(|x| x.1).collect::<String>();
            assert_eq!(l.marks.map(before), ["a", "ab"], "{i}");
        }
        assert_eq!((keys(&l), l.get('b')), ("ab".into(), Some(&0)));
        l.insert('e', 1);
        l.marks[0] = l.last();
        l.remove('b');
        (0..1000).for_each(|i| {
            l.insert('d', i);
            l.remove('d');
        });
        assert_eq!(l.range(0..=l.marks[0]).map(|x| x.1).collect::<String>(), "ae");
        assert!(l.range(l.marks[0] + 1..=l.last()).next().is_none());
    }

    /// The table behind is large, so its memory is released at the end.
    #[test]
    fn many_items() {
        let mut db = crate::lsdb::Lsdb::new(true);
        let ty = crate::lsa::LsaType::EXT;
        let ids: Vec<_> = (0..10_000).map(|id| db.insert(LsaKey { domain: 0, ty, id, rt: 1 })).collect();
        let mut l = LsaList::default();
        for round in 0..2 {
            ids.iter().for_each(|id| l.insert(*id, round));
            assert!(ids.iter().rev().step_by(3).all(|id| l.remove(*id) .is_some_and(|x| x.1 == round)));
            assert!(ids.iter().enumerate().all(|(i, id)| l.contains(*id) == (i % 3 != 0)));
            assert_eq!(l.iter().count(), 6666);
            ids.iter().for_each(|id| _ = l.remove(*id));
            assert!(l.is_empty() && l.index.capacity() == 0 && l.items.capacity() == 0);
        }
    }
}
