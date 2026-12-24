//! Routes to be merged into one.

use bird_core::filter::KeyBytes;
use bird_core::prelude::*;
use smallvec::SmallVec;

/// What routes of a group have in common.
#[derive(PartialEq, Eq, Hash)]
pub struct Key {
    /// Network of the merged route
    pub net: NetAddr,
    pub values: KeyBytes,
}

/// Route with its number, or an empty place after it.
type Slot = (u64, Option<(NetAddr, Rte)>);

/// Set of routes, which remembers the order of their arrival.
///
/// A group of an aggregated network may be large, therefore a removed route just
/// leaves an empty slot at first.
#[derive(Default)]
pub struct Routes {
    /// Sorted by the first item.
    slots: SmallVec<[Slot; 1]>,
    count: usize,
}

impl Routes {
    pub fn len(&self) -> usize {
        self.count
    }
    /// Add a route. Its number has to be higher than all previous ones.
    pub fn push(&mut self, number: u64, n: NetAddr, r: Rte) {
        self.slots.push((number, Some((n, r))));
        self.count += 1;
    }
    fn position(&self, number: u64) -> Option<usize> {
        self.slots.binary_search_by_key(&number, |s| s.0).ok()
    }
    pub fn get(&self, number: u64) -> Option<&Rte> {
        self.slots[self.position(number)?].1.as_ref().map(|r| &r.1)
    }
    pub fn remove(&mut self, number: u64) {
        let slot = self.position(number).and_then(|i| self.slots[i].1.take());
        self.count -= usize::from(slot.is_some());
        if self.slots.len() > 2 * self.count {
            self.slots.retain(|s| s.1.is_some());
        }
    }
    /// Routes from the newest one.
    pub fn iter(&self) -> impl Iterator<Item = &(NetAddr, Rte)> {
        self.slots.iter().rev().filter_map(|s| s.1.as_ref())
    }
}
