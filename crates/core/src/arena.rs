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

#[cfg(test)]
mod tests {
    use super::*;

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
}
