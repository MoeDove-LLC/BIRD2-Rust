//! Slab storage with generation-checked identifiers.
//!
//! Objects which the C code links by raw pointers (protocols, channels, tables,
//! sockets, timers) live in arenas of [`crate::Core`] and are referenced by
//! small `Copy` identifiers. An identifier of a removed object never matches an
//! object created later in the same slot.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::ops::{Index, IndexMut};

pub struct Id<T> {
    idx: u32,
    gen: u32,
    _p: PhantomData<fn() -> T>,
}

impl<T> Id<T> {
    /// An identifier which never refers to anything.
    pub const NONE: Id<T> = Id { idx: u32::MAX, gen: 0, _p: PhantomData };
    pub fn is_none(self) -> bool {
        self == Self::NONE
    }
    /// Process-local identity, including the generation when a slot is reused.
    pub fn identity(self) -> u64 {
        (u64::from(self.gen) << 32) | u64::from(self.idx)
    }
    /// Slot number, for diagnostics.
    pub fn index(self) -> u32 {
        self.idx
    }
}
impl<T> Clone for Id<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for Id<T> {}
impl<T> PartialEq for Id<T> {
    #[inline]
    fn eq(&self, o: &Self) -> bool {
        self.idx == o.idx && self.gen == o.gen
    }
}
impl<T> Eq for Id<T> {}
impl<T> Hash for Id<T> {
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.idx.hash(h);
        self.gen.hash(h);
    }
}
impl<T> PartialOrd for Id<T> {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl<T> Ord for Id<T> {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        (self.idx, self.gen).cmp(&(o.idx, o.gen))
    }
}
impl<T> fmt::Debug for Id<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}.{}", self.idx, self.gen)
    }
}
impl<T> Default for Id<T> {
    fn default() -> Self {
        Self::NONE
    }
}

/// Identifier in four octets, for routes, which exist in millions. It has only a part of the
/// generation, so it must not outlive many objects in the same slot. [`Arena::id_of`]
/// returns the whole one.
pub struct ShortId<T> {
    number: u32,
    _p: PhantomData<fn() -> T>,
}
const SHORT_INDEX_BITS: u32 = 24;

impl<T> ShortId<T> {
    pub const NONE: ShortId<T> = ShortId { number: u32::MAX, _p: PhantomData };
}
impl<T> From<Id<T>> for ShortId<T> {
    #[inline]
    fn from(id: Id<T>) -> Self {
        if id.is_none() {
            return Self::NONE;
        }
        assert!(id.idx < (1 << SHORT_INDEX_BITS) - 1, "too many objects");
        ShortId { number: id.gen << SHORT_INDEX_BITS | id.idx, _p: PhantomData }
    }
}
impl<T> Clone for ShortId<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for ShortId<T> {}
impl<T> PartialEq for ShortId<T> {
    #[inline]
    fn eq(&self, o: &Self) -> bool {
        self.number == o.number
    }
}
impl<T> PartialEq<Id<T>> for ShortId<T> {
    #[inline]
    fn eq(&self, o: &Id<T>) -> bool {
        *self == ShortId::from(*o)
    }
}
impl<T> fmt::Debug for ShortId<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}.{}", self.number & ((1 << SHORT_INDEX_BITS) - 1), self.number >> SHORT_INDEX_BITS)
    }
}

struct Slot<T> {
    gen: u32,
    val: Option<T>,
}

pub struct Arena<T> {
    slots: Vec<Slot<T>>,
    free: Vec<u32>,
    len: usize,
}

impl<T> Default for Arena<T> {
    fn default() -> Self {
        Arena { slots: Vec::new(), free: Vec::new(), len: 0 }
    }
}

impl<T> Arena<T> {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn insert(&mut self, val: T) -> Id<T> {
        self.insert_with(|_| val)
    }
    /// Insert an object which needs to know its own identifier.
    pub fn insert_with(&mut self, f: impl FnOnce(Id<T>) -> T) -> Id<T> {
        let idx = self.free.pop().unwrap_or_else(|| {
            if self.slots.len() == self.slots.capacity() {
                // Objects stay long, so there should not be much unused memory.
                self.slots.reserve_exact((self.slots.len() / 4).max(4));
            }
            self.slots.push(Slot { gen: 0, val: None });
            (self.slots.len() - 1) as u32
        });
        let slot = &mut self.slots[idx as usize];
        let id = Id { idx, gen: slot.gen, _p: PhantomData };
        slot.val = Some(f(id));
        self.len += 1;
        id
    }
    pub fn remove(&mut self, id: Id<T>) -> Option<T> {
        let slot = self.slots.get_mut(id.idx as usize).filter(|s| s.gen == id.gen)?;
        let val = slot.val.take()?;
        slot.gen = slot.gen.wrapping_add(1);
        self.free.push(id.idx);
        self.len -= 1;
        Some(val)
    }
    #[inline]
    pub fn contains(&self, id: Id<T>) -> bool {
        self.get(id).is_some()
    }
    #[inline]
    pub fn get(&self, id: Id<T>) -> Option<&T> {
        self.slots.get(id.idx as usize).filter(|s| s.gen == id.gen)?.val.as_ref()
    }
    #[inline]
    pub fn get_mut(&mut self, id: Id<T>) -> Option<&mut T> {
        self.slots.get_mut(id.idx as usize).filter(|s| s.gen == id.gen)?.val.as_mut()
    }
    /// The whole identifier of an object, [`Id::NONE`] when it is gone.
    #[inline]
    pub fn id_of(&self, short: ShortId<T>) -> Id<T> {
        let idx = short.number & ((1 << SHORT_INDEX_BITS) - 1);
        let id = self.slots.get(idx as usize).filter(|s| s.val.is_some()).map(|s| Id { idx, gen: s.gen, _p: PhantomData });
        id.filter(|id| short == *id).unwrap_or(Id::NONE)
    }
    pub fn iter(&self) -> impl Iterator<Item = (Id<T>, &T)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| Some((Id { idx: i as u32, gen: s.gen, _p: PhantomData }, s.val.as_ref()?)))
    }
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (Id<T>, &mut T)> {
        self.slots
            .iter_mut()
            .enumerate()
            .filter_map(|(i, s)| Some((Id { idx: i as u32, gen: s.gen, _p: PhantomData }, s.val.as_mut()?)))
    }
    /// Snapshot of all identifiers, for loops which modify the arena.
    pub fn ids(&self) -> Vec<Id<T>> {
        self.iter().map(|(i, _)| i).collect()
    }
}

impl<T> Index<Id<T>> for Arena<T> {
    type Output = T;
    #[track_caller]
    #[inline]
    fn index(&self, id: Id<T>) -> &T {
        self.get(id).expect("stale identifier")
    }
}
impl<T> IndexMut<Id<T>> for Arena<T> {
    #[track_caller]
    #[inline]
    fn index_mut(&mut self, id: Id<T>) -> &mut T {
        self.get_mut(id).expect("stale identifier")
    }
}

const BLOCK: usize = 256;

/// Arena for many objects. Its slots are in blocks, so a growing one is not copied
/// and does not need more memory for a while.
pub struct BlockArena<T> {
    /// All of them have the same length, the last one is not full.
    blocks: Vec<Vec<Slot<T>>>,
    free: Vec<u32>,
    len: usize,
}

impl<T> Default for BlockArena<T> {
    fn default() -> Self {
        BlockArena { blocks: vec![], free: vec![], len: 0 }
    }
}

impl<T> BlockArena<T> {
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    fn slot(&self, idx: u32) -> Option<&Slot<T>> {
        self.blocks.get(idx as usize / BLOCK)?.get(idx as usize % BLOCK)
    }
    fn slot_mut(&mut self, idx: u32) -> Option<&mut Slot<T>> {
        self.blocks.get_mut(idx as usize / BLOCK)?.get_mut(idx as usize % BLOCK)
    }
    pub fn insert(&mut self, val: T) -> Id<T> {
        self.len += 1;
        if let Some(idx) = self.free.pop() {
            let slot = &mut self.blocks[idx as usize / BLOCK][idx as usize % BLOCK];
            slot.val = Some(val);
            return Id { idx, gen: slot.gen, _p: PhantomData };
        }
        if self.blocks.last().is_none_or(|b| b.len() == BLOCK) {
            self.blocks.push(Vec::with_capacity(BLOCK));
        }
        let number = self.blocks.len() - 1;
        let block = &mut self.blocks[number];
        block.push(Slot { gen: 0, val: Some(val) });
        Id { idx: (number * BLOCK + block.len() - 1) as u32, gen: 0, _p: PhantomData }
    }
    pub fn remove(&mut self, id: Id<T>) -> Option<T> {
        let slot = self.slot_mut(id.idx).filter(|s| s.gen == id.gen)?;
        let val = slot.val.take()?;
        slot.gen = slot.gen.wrapping_add(1);
        self.free.push(id.idx);
        self.len -= 1;
        Some(val)
    }
    #[inline]
    pub fn get(&self, id: Id<T>) -> Option<&T> {
        self.slot(id.idx).filter(|s| s.gen == id.gen)?.val.as_ref()
    }
    #[inline]
    pub fn get_mut(&mut self, id: Id<T>) -> Option<&mut T> {
        self.slot_mut(id.idx).filter(|s| s.gen == id.gen)?.val.as_mut()
    }
    /// All objects in the order of their slots.
    pub fn iter(&self) -> impl Iterator<Item = (Id<T>, &T)> {
        let id = |b: usize, i: usize, gen| Id { idx: (b * BLOCK + i) as u32, gen, _p: PhantomData };
        self.blocks.iter().enumerate().flat_map(move |(b, block)| {
            block.iter().enumerate().filter_map(move |(i, s)| Some((id(b, i, s.gen), s.val.as_ref()?)))
        })
    }
    /// Call a function for all objects in the order of their slots.
    #[inline]
    pub fn for_each_mut(&mut self, mut f: impl FnMut(Id<T>, &mut T)) {
        for (b, block) in self.blocks.iter_mut().enumerate() {
            for (i, s) in block.iter_mut().enumerate() {
                if let Some(val) = &mut s.val {
                    f(Id { idx: (b * BLOCK + i) as u32, gen: s.gen, _p: PhantomData }, val);
                }
            }
        }
    }
    /// The first object in the given slot or behind it, for walks which survive
    /// changes. Objects added later may be missed.
    pub fn next_from(&self, idx: u32) -> Option<Id<T>> {
        let end = (self.blocks.len() * BLOCK) as u32;
        (idx..end).find_map(|i| {
            let s = self.slot(i).filter(|s| s.val.is_some())?;
            Some(Id { idx: i, gen: s.gen, _p: PhantomData })
        })
    }
}

impl<T> Index<Id<T>> for BlockArena<T> {
    type Output = T;
    #[track_caller]
    #[inline]
    fn index(&self, id: Id<T>) -> &T {
        self.get(id).expect("stale identifier")
    }
}
impl<T> IndexMut<Id<T>> for BlockArena<T> {
    #[track_caller]
    #[inline]
    fn index_mut(&mut self, id: Id<T>) -> &mut T {
        self.get_mut(id).expect("stale identifier")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks() {
        let mut a = BlockArena::default();
        let ids: Vec<_> = (0..1000).map(|i| a.insert(i)).collect();
        assert!(ids.iter().enumerate().all(|(i, id)| a[*id] == i && id.index() == i as u32));
        assert_eq!((a.remove(ids[300]), a.remove(ids[300]), a.len()), (Some(300), None, 999));
        assert_eq!((a.next_from(300), a.next_from(999), a.next_from(1000)), (Some(ids[301]), Some(ids[999]), None));
        assert!(a.iter().map(|x| x.0).eq(ids.iter().copied().filter(|id| *id != ids[300])));
        let new = a.insert(5);
        assert!(new.index() == 300 && new != ids[300] && a.get(ids[300]).is_none());
        a.for_each_mut(|id, x| *x = id.index() as usize + 1);
        assert_eq!((a[new], a.iter().map(|x| x.1).sum::<usize>()), (301, 1000 * 1001 / 2));
    }

    #[test]
    fn stale_ids_do_not_match() {
        let mut a = Arena::new();
        let x = a.insert(1);
        let y = a.insert(2);
        assert_eq!(a.remove(x), Some(1));
        let z = a.insert(3);
        assert_eq!(z.index(), x.index());
        assert!(!a.contains(x));
        assert_eq!((a[y], a[z], a.len()), (2, 3, 2));
        assert_eq!(a.remove(x), None);
        assert!(!a.contains(Id::NONE));
    }
    #[test]
    fn short_ids() {
        let mut a = Arena::new();
        let ids = [a.insert(1), a.insert(2)];
        let [x, y] = ids.map(ShortId::from);
        assert_eq!([a.id_of(x), a.id_of(y), a.id_of(ShortId::NONE)], [ids[0], ids[1], Id::NONE]);
        assert!(x == ids[0] && x != ids[1] && ShortId::NONE == Id::<i32>::NONE && x != Id::NONE);
        // Neither a removed object nor its successor is found.
        a.remove(ids[0]);
        assert!(a.id_of(x).is_none());
        for _ in 0..255 {
            let new = a.insert(3);
            assert!(new.index() == 0 && a.id_of(x).is_none() && a.id_of(new.into()) == new);
            a.remove(new);
        }
    }
}
