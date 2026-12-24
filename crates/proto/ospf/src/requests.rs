//! LSAs to be requested from a neighbor.

use crate::lsa::LsaHeader;
use crate::lsdb::LsaKey;
use hashbrown::{DefaultHashBuilder, HashTable};
use std::collections::VecDeque;

/// Headers of LSAs in the order of insertion with their positions, which grow.
pub struct RequestList {
    /// Lower halves of positions.
    index: HashTable<u32>,
    hasher: DefaultHashBuilder,
    /// The first item is always valid. Removed ones are left out later.
    items: VecDeque<Option<(LsaKey, LsaHeader)>>,
    /// Position of the first item.
    first: u64,
    /// Items up to this position are in the last request sent.
    requested: u64,
}

impl Default for RequestList {
    fn default() -> Self {
        RequestList {
            index: HashTable::new(),
            hasher: DefaultHashBuilder::default(),
            items: VecDeque::new(),
            first: 1,
            requested: 0,
        }
    }
}

impl RequestList {
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
    /// Index of an item with the given lower half of its position.
    fn offset(first: u64, position: u32) -> usize {
        position.wrapping_sub(first as u32) as usize
    }
    fn find(&self, k: LsaKey) -> Option<usize> {
        if self.is_empty() {
            return None;
        }
        let is_there = |p: &u32| matches!(&self.items[Self::offset(self.first, *p)], Some(x) if x.0 == k);
        Some(Self::offset(self.first, *self.index.find(k.hash(&self.hasher), is_there)?))
    }
    pub fn get(&self, k: LsaKey) -> Option<&LsaHeader> {
        self.items[self.find(k)?].as_ref().map(|x| &x.1)
    }
    /// Add an LSA, or replace its header without moving it.
    pub fn insert(&mut self, k: LsaKey, lsa: LsaHeader) {
        if let Some(i) = self.find(k) {
            self.items[i] = Some((k, lsa));
            return;
        }
        self.items.push_back(Some((k, lsa)));
        self.add_to_index(k, self.items.len() - 1);
    }
    fn add_to_index(&mut self, k: LsaKey, i: usize) {
        let (items, hasher, first) = (&self.items, &self.hasher, self.first);
        let hash_at = |p: &u32| items[Self::offset(first, *p)].as_ref().map_or(0, |x| x.0.hash(hasher));
        self.index.insert_unique(k.hash(hasher), (first + i as u64) as u32, hash_at);
    }
    /// Returns whether it was there.
    pub fn remove(&mut self, k: LsaKey) -> bool {
        let Some(i) = self.find(k) else { return false };
        let position = (self.first + i as u64) as u32;
        if let Ok(item) = self.index.find_entry(k.hash(&self.hasher), |p| *p == position) {
            item.remove();
        }
        self.items[i] = None;
        while let Some(None) = self.items.front() {
            self.items.pop_front();
            self.first += 1;
        }
        if self.is_empty() && self.index.capacity() > 64 {
            // Release memory after an exchange of a large database.
            (self.index, self.items) = Default::default();
        }
        if self.items.len() > 2 * self.index.len() + 64 {
            self.compact();
        }
        true
    }
    /// Leave out removed items.
    fn compact(&mut self) {
        let is_valid = |x: &Option<_>| x.is_some();
        // Valid items which were requested
        let count = (self.requested + 1).saturating_sub(self.first) as usize;
        let requested = self.items.iter().take(count).filter(|x| is_valid(x)).count();
        self.requested = self.first + requested as u64 - 1;
        self.items.retain(is_valid);
        self.index.clear();
        for i in 0..self.items.len() {
            if let Some((k, _)) = self.items[i] {
                self.add_to_index(k, i);
            }
        }
    }

    /// Start a new request with the first LSAs, `count` at most.
    pub fn next_request(&mut self, count: usize) -> impl Iterator<Item = &LsaHeader> {
        let mut left = count;
        let mut end = 0;
        while left > 0 && end < self.items.len() {
            left -= self.items[end].is_some() as usize;
            end += 1;
        }
        self.requested = self.first + end as u64 - 1;
        self.items.range(..end).flatten().map(|x| &x.1)
    }
    /// Everything from the last request was received, but there is more.
    pub fn is_request_done(&self) -> bool {
        !self.is_empty() && self.first > self.requested
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lsa::LsaType;

    fn key(id: u32) -> LsaKey {
        LsaKey { domain: 0, ty: LsaType::EXT, id, rt: 1 }
    }
    fn add(l: &mut RequestList, id: u32, sn: i32) {
        l.insert(key(id), LsaHeader { id, sn, ..LsaHeader::default() });
    }
    fn next(l: &mut RequestList, count: usize) -> Vec<u32> {
        l.next_request(count).map(|lsa| lsa.id).collect()
    }

    #[test]
    fn requests_in_parts() {
        let mut l = RequestList::default();
        assert!(l.is_empty() && !l.is_request_done() && l.get(key(1)).is_none());
        (1..=5).for_each(|i| add(&mut l, i, 1));
        assert!(l.is_request_done());
        assert_eq!(next(&mut l, 2), [1, 2]);
        assert!(l.remove(key(1)) && !l.remove(key(1)) && !l.is_request_done());
        // A newer instance is on the same place.
        add(&mut l, 2, 3);
        assert_eq!(l.get(key(2)).map(|lsa| lsa.sn), Some(3));
        assert!(l.remove(key(2)) && l.is_request_done());
        assert_eq!(next(&mut l, 2), [3, 4]);
        assert!(l.remove(key(4)) && !l.is_request_done());
        assert_eq!(next(&mut l, 9), [3, 5]);
        add(&mut l, 1, 1);
        assert_eq!(next(&mut l, 9), [3, 5, 1]);
        assert!([3, 5, 1].iter().all(|i| l.remove(key(*i))) && l.is_empty() && !l.is_request_done());
    }

    /// The neighbor does not send one of the first LSAs, so others make the list longer
    /// and longer.
    #[test]
    fn many_changes_behind_an_old_item() {
        let mut l = RequestList::default();
        (1..=3).for_each(|i| add(&mut l, i, 0));
        assert_eq!(next(&mut l, 2), [1, 2]);
        for i in 0..1000 {
            add(&mut l, 9, i);
            assert_eq!(l.get(key(9)).map(|lsa| lsa.sn), Some(i));
            assert!(l.remove(key(9)) && l.items.len() < 100);
        }
        assert!(l.remove(key(2)) && !l.is_request_done());
        assert!(l.remove(key(1)) && l.is_request_done());
        assert_eq!(next(&mut l, 2), [3]);
        // Memory is released at the end.
        (100..10_000).for_each(|i| add(&mut l, i, 0));
        assert!((100..10_000).chain([3]).all(|i| l.remove(key(i))) && l.index.capacity() == 0);
    }
}
