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

/// Values for routes by their identifiers in a table. The identifiers are small
/// numbers, so an array takes less time and space than a hash table.
pub struct ById<T> {
    blocks: Vec<Option<Box<[Option<T>; BLOCK]>>>,
}
const BLOCK: usize = 256;

impl<T: Copy> ById<T> {
    pub fn new() -> ById<T> {
        ById { blocks: vec![] }
    }
    pub fn get(&self, id: u32) -> Option<T> {
        self.blocks.get(id as usize / BLOCK)?.as_ref()?[id as usize % BLOCK]
    }
    pub fn set(&mut self, id: u32, val: Option<T>) {
        let i = id as usize / BLOCK;
        if i >= self.blocks.len() {
            self.blocks.resize_with(i + 1, || None);
        }
        self.blocks[i].get_or_insert_with(|| Box::new([None; BLOCK]))[id as usize % BLOCK] = val;
    }
}

/// Set of routes, which remembers the order of their arrival.
///
/// A group of an aggregated network may be large, therefore a removed route just
/// leaves an empty slot at first.
#[derive(Default)]
pub struct Routes {
    /// Routes with their numbers, sorted by them. `None` is an empty slot.
    slots: SmallVec<[(u64, Option<Rte>); 1]>,
    /// Their networks, unless all of them have that of the group.
    nets: Vec<NetAddr>,
    count: usize,
}

impl Routes {
    pub fn len(&self) -> usize {
        self.count
    }
    /// Add a route. Its number has to be higher than all previous ones. Either all
    /// routes come with a network, or none does.
    pub fn push(&mut self, number: u64, n: Option<NetAddr>, r: Rte) {
        // Small groups are frequent and do not grow much.
        if self.slots.len() == self.slots.capacity() && self.slots.len() < 8 {
            self.slots.reserve_exact(1);
        }
        self.slots.push((number, Some(r)));
        self.nets.extend(n);
        self.count += 1;
    }
    fn position(&self, number: u64) -> Option<usize> {
        self.slots.binary_search_by_key(&number, |s| s.0).ok()
    }
    pub fn get(&self, number: u64) -> Option<&Rte> {
        self.slots[self.position(number)?].1.as_ref()
    }
    pub fn remove(&mut self, number: u64) {
        let slot = self.position(number).and_then(|i| self.slots[i].1.take());
        self.count -= usize::from(slot.is_some());
        if self.slots.len() > 2 * self.count {
            let mut slots = self.slots.iter();
            self.nets.retain(|_| slots.next().is_some_and(|s| s.1.is_some()));
            self.slots.retain(|s| s.1.is_some());
        }
    }
    pub fn newest(&self) -> Option<&Rte> {
        self.slots.iter().rev().find_map(|s| s.1.as_ref())
    }
    /// Routes from the newest one, with the network `n` unless they have their own.
    pub fn list(&self, n: &NetAddr) -> Rc<[(NetAddr, Rte)]> {
        let net = |i| self.nets.get(i).unwrap_or(n).clone();
        let slots = self.slots.iter().enumerate().rev();
        slots.filter_map(|(i, s)| Some((net(i), s.1.clone()?))).collect()
    }
}
