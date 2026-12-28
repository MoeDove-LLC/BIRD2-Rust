//! Lists for objects which exist in millions: the handle is one pointer, empty
//! lists need no memory at all and the header has eight octets.

use crate::prefetch::prefetch;
mod packed;

pub use packed::{NumberOrBytes, NumberOrBytesRef};
use std::alloc::{alloc, dealloc, handle_alloc_error, realloc, Layout};
use std::cell::Cell;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::rc::Rc;

/// Beginning of a block of memory, followed by items.
#[repr(C, align(8))]
struct Header {
    len: Cell<u32>,
    /// Capacity of [`CompactVec`], number of handles of [`SharedList`].
    extra: Cell<u32>,
}

/// Block for `cap` items.
fn layout<T>(cap: usize) -> Layout {
    const { assert!(align_of::<T>() <= align_of::<Header>()) };
    let size = size_of::<T>().checked_mul(cap).and_then(|n| n.checked_add(size_of::<Header>()));
    let layout = size.and_then(|n| Layout::from_size_align(n, align_of::<Header>()).ok());
    layout.expect("list too long")
}
/// New block with the given header and no items yet.
fn allocate<T>(cap: usize, len: u32, extra: u32) -> NonNull<Header> {
    let layout = layout::<T>(cap);
    // SAFETY: the size is that of the header at least.
    let block = NonNull::new(unsafe { alloc(layout) }.cast::<Header>());
    let block = block.unwrap_or_else(|| handle_alloc_error(layout));
    // SAFETY: the block is new, large and aligned enough.
    unsafe { block.write(Header { len: Cell::new(len), extra: Cell::new(extra) }) };
    block
}
/// First item of a block.
fn items<T>(block: NonNull<Header>) -> NonNull<T> {
    // SAFETY: items begin behind the header in the same block. The size of the
    // header is a multiple of their alignment.
    unsafe { block.add(1).cast() }
}
fn number(n: usize) -> u32 {
    u32::try_from(n).expect("list too long")
}
fn sum(a: usize, b: usize) -> usize {
    a.checked_add(b).expect("list too long")
}

/// Growable array like `Vec`. It is expected to stay for a long time, therefore it
/// grows by one item, or an eighth when it is longer, not to double size.
pub struct CompactVec<T> {
    block: Option<NonNull<Header>>,
    marker: PhantomData<T>,
}

// SAFETY: it owns the items like `Vec`.
unsafe impl<T: Send> Send for CompactVec<T> {}

impl<T> CompactVec<T> {
    pub const fn new() -> Self {
        CompactVec { block: None, marker: PhantomData }
    }
    #[inline]
    fn header(&self) -> Option<&Header> {
        // SAFETY: the block belongs to this object, and the header is never borrowed
        // for changes.
        self.block.map(|b| unsafe { b.as_ref() })
    }
    #[inline]
    pub fn capacity(&self) -> usize {
        self.header().map_or(0, |h| h.extra.get() as usize)
    }
    fn set_len(&mut self, len: usize) {
        if let Some(h) = self.header() {
            h.len.set(len as u32);
        }
    }
    /// Change the size of the block; `cap` must not be lower than the length.
    fn set_capacity(&mut self, cap: usize) {
        assert!(cap >= self.len());
        let extra = number(cap);
        let new = match self.block {
            _ if cap == self.capacity() => return,
            None => allocate::<T>(cap, 0, extra),
            Some(b) if cap == 0 => {
                // SAFETY: there are no items, and the block was allocated with this
                // layout.
                unsafe { dealloc(b.as_ptr().cast(), layout::<T>(self.capacity())) };
                self.block = None;
                return;
            }
            // An allocator may leave a block where it is until less than a half is used.
            Some(b) if 4 * layout::<T>(cap).size() <= 3 * layout::<T>(self.capacity()).size() => {
                let new = allocate::<T>(cap, self.len() as u32, extra);
                // SAFETY: both blocks have at least `len` places. Items are moved to the
                // new one, and the old one was allocated with this layout.
                unsafe {
                    items::<T>(b).copy_to_nonoverlapping(items::<T>(new), self.len());
                    dealloc(b.as_ptr().cast(), layout::<T>(self.capacity()));
                }
                new
            }
            Some(b) => {
                let new = layout::<T>(cap);
                // SAFETY: the block was allocated with the layout of the present
                // capacity, and the new size is not zero.
                let p = unsafe { realloc(b.as_ptr().cast(), layout::<T>(self.capacity()), new.size()) };
                NonNull::new(p.cast::<Header>()).unwrap_or_else(|| handle_alloc_error(new))
            }
        };
        self.block = Some(new);
        if let Some(h) = self.header() {
            h.extra.set(extra);
        }
    }
    /// Load the beginning of the list to the cache of the processor.
    #[inline]
    pub fn prefetch(&self) {
        if let Some(b) = self.block {
            prefetch(b.as_ptr());
        }
    }
    /// Make room for that many items without spare space.
    pub fn reserve_exact(&mut self, more: usize) {
        let needed = sum(self.len(), more);
        if needed > self.capacity() {
            self.set_capacity(needed);
        }
    }
    /// Release unused space.
    pub fn shrink_to_fit(&mut self) {
        self.set_capacity(self.len());
    }
    pub fn insert(&mut self, i: usize, item: T) {
        let len = self.len();
        assert!(i <= len);
        if len == self.capacity() {
            self.set_capacity(len + 1 + len / 8);
        }
        let Some(block) = self.block else { return };
        // SAFETY: there is a place for one more item. The gap made by moving of the
        // rest is filled before anything else can happen.
        unsafe {
            let p = items::<T>(block).add(i);
            p.copy_to(p.add(1), len - i);
            p.write(item);
        }
        self.set_len(len + 1);
    }
    pub fn push(&mut self, item: T) {
        let len = self.len();
        if len == self.capacity() {
            self.set_capacity(len + 1 + len / 8);
        }
        let Some(block) = self.block else { return };
        // SAFETY: there is a place for one more item.
        unsafe { items::<T>(block).add(len).write(item) };
        self.set_len(len + 1);
    }
    /// # Panics
    /// When there is no such item.
    pub fn remove(&mut self, i: usize) -> T {
        let len = self.len();
        assert!(i < len);
        let block = self.block.expect("the list has an item");
        self.set_len(len - 1);
        // SAFETY: the item exists. It is moved out and the following ones over it.
        unsafe {
            let p = items::<T>(block).add(i);
            let item = p.read();
            p.copy_from(p.add(1), len - 1 - i);
            item
        }
    }
    pub fn pop(&mut self) -> Option<T> {
        self.len().checked_sub(1).map(|i| self.remove(i))
    }
    pub fn truncate(&mut self, len: usize) {
        while self.len() > len {
            self.pop();
        }
    }
    pub fn clear(&mut self) {
        if let Some(b) = self.block {
            let len = self.len();
            self.set_len(0);
            // SAFETY: these are all items, and the list does not have them anymore.
            unsafe { std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(items::<T>(b).as_ptr(), len)) };
        }
    }
    /// Keep only some items.
    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        // Those to be removed are moved to the end.
        let mut kept = 0;
        for i in 0..self.len() {
            if keep(&self[i]) {
                if kept < i {
                    self.swap(kept, i);
                }
                kept += 1;
            }
        }
        self.truncate(kept);
    }
    pub fn into_vec(mut self) -> Vec<T> {
        let len = self.len();
        let mut v = Vec::with_capacity(len);
        if let Some(b) = self.block {
            self.set_len(0);
            // SAFETY: items are moved to the vector, which has space for them, and
            // the list does not have them anymore.
            unsafe {
                std::ptr::copy_nonoverlapping(items::<T>(b).as_ptr(), v.as_mut_ptr(), len);
                v.set_len(len);
            }
        }
        v
    }
}
impl<T> Drop for CompactVec<T> {
    #[inline]
    fn drop(&mut self) {
        if self.block.is_some() {
            self.clear();
            self.set_capacity(0);
        }
    }
}
impl<T> Deref for CompactVec<T> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        match self.block {
            None => &[],
            // SAFETY: the header tells the number of initialised items, which are not
            // changed while this object is borrowed.
            Some(b) => unsafe { std::slice::from_raw_parts(items(b).as_ptr(), b.as_ref().len.get() as usize) },
        }
    }
}
impl<T> DerefMut for CompactVec<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        match self.block {
            None => &mut [],
            // SAFETY: as above, and the borrow is exclusive.
            Some(b) => unsafe {
                std::slice::from_raw_parts_mut(items(b).as_ptr(), b.as_ref().len.get() as usize)
            },
        }
    }
}
impl<T> Default for CompactVec<T> {
    #[inline]
    fn default() -> Self {
        CompactVec::new()
    }
}
impl<T: Clone> Clone for CompactVec<T> {
    fn clone(&self) -> Self {
        let mut v = CompactVec::new();
        v.copy_from(self, 0);
        v
    }
}
impl<T: Clone> CompactVec<T> {
    /// Replace the content by a copy of another one, with place for some more items.
    /// The present memory is used when it is large enough.
    pub fn copy_from(&mut self, from: &[T], more: usize) {
        self.clear();
        self.reserve_exact(sum(from.len(), more));
        let Some(block) = self.block else { return };
        for (i, x) in from.iter().enumerate() {
            let x = x.clone();
            // SAFETY: there is a place for all items. Those which are not counted yet
            // would just be forgotten if the next clone panicked.
            unsafe { items::<T>(block).add(i).write(x) };
        }
        self.set_len(from.len());
    }
}
impl<T> Extend<T> for CompactVec<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, it: I) {
        let it = it.into_iter();
        self.reserve_exact(it.size_hint().0);
        it.for_each(|x| self.push(x));
    }
}
impl<T> FromIterator<T> for CompactVec<T> {
    fn from_iter<I: IntoIterator<Item = T>>(it: I) -> Self {
        let mut v = CompactVec::new();
        v.extend(it);
        v
    }
}
impl<T, const N: usize> From<[T; N]> for CompactVec<T> {
    fn from(items: [T; N]) -> Self {
        items.into_iter().collect()
    }
}
impl<T> IntoIterator for CompactVec<T> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;
    fn into_iter(self) -> Self::IntoIter {
        self.into_vec().into_iter()
    }
}

/// Reference-counted array like `Rc<[T]>`, for data which are shared by many
/// objects and seldom changed. A change makes an own copy, unless there is no other
/// user.
#[repr(transparent)]
pub struct SharedList<T> {
    block: Option<NonNull<Header>>,
    /// As in `Rc`, neither `Send` nor `Sync`.
    marker: PhantomData<Rc<[T]>>,
}
/// Shared octets.
pub type SharedBytes = SharedList<u8>;

impl<T> SharedList<T> {
    /// Load the beginning of the list to the cache of the processor.
    #[inline]
    pub fn prefetch(&self) {
        if let Some(b) = self.block {
            prefetch(b.as_ptr());
        }
    }
    pub const fn new() -> Self {
        SharedList { block: None, marker: PhantomData }
    }
    /// Empty list which is not null, for those who distinguish them.
    pub fn empty() -> Self {
        SharedList { block: Some(allocate::<T>(0, 0, 1)), marker: PhantomData }
    }
    /// Is it the list made by [`SharedList::new`]? Empty lists from other sources are
    /// null usually, too.
    #[inline]
    pub fn is_null(&self) -> bool {
        self.block.is_none()
    }
    #[inline]
    fn header(&self) -> Option<&Header> {
        // SAFETY: the block exists as long as there is a handle, and the header is
        // never borrowed for changes.
        self.block.map(|b| unsafe { b.as_ref() })
    }
    /// Both handles share one copy of the data.
    #[inline]
    pub fn ptr_eq(&self, o: &Self) -> bool {
        self.block == o.block
    }
    #[cold]
    fn free(&mut self, block: NonNull<Header>) {
        let len = self.len();
        // SAFETY: this was the last handle. The block was allocated with this layout,
        // as the length never changes.
        unsafe {
            std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(items::<T>(block).as_ptr(), len));
            dealloc(block.as_ptr().cast(), layout::<T>(len));
        }
    }
}
impl<T: Copy> SharedList<T> {
    /// The same as `From<&[T]>` for simple data, in one step.
    fn copy(data: &[T]) -> Self {
        if data.is_empty() {
            return SharedList::new();
        }
        let block = allocate::<T>(data.len(), number(data.len()), 1);
        // SAFETY: the block is new and has place for the data.
        unsafe { items::<T>(block).copy_from_nonoverlapping(NonNull::from(data).cast(), data.len()) };
        SharedList { block: Some(block), marker: PhantomData }
    }
    /// Joined parts, written directly to their place.
    pub fn concat<const N: usize>(parts: [&[T]; N]) -> Self {
        let len = parts.iter().map(|p| p.len()).sum();
        if len == 0 {
            return SharedList::new();
        }
        let block = allocate::<T>(len, number(len), 1);
        let mut end = items::<T>(block);
        for p in parts {
            // SAFETY: the block is new and has place for all parts.
            unsafe {
                end.copy_from_nonoverlapping(NonNull::from(p).cast(), p.len());
                end = end.add(p.len());
            }
        }
        SharedList { block: Some(block), marker: PhantomData }
    }
}
impl<T: Clone> SharedList<T> {
    /// Change the list by means of a vector.
    pub fn modify<R>(&mut self, f: impl FnOnce(&mut Vec<T>) -> R) -> R {
        let mut v = self.to_vec();
        let r = f(&mut v);
        *self = v.into();
        r
    }
    pub fn push(&mut self, item: T) {
        self.modify(|v| v.push(item))
    }
    pub fn insert(&mut self, i: usize, item: T) {
        self.modify(|v| v.insert(i, item))
    }
    pub fn retain(&mut self, keep: impl FnMut(&T) -> bool) {
        self.modify(|v| v.retain(keep))
    }
    pub fn truncate(&mut self, len: usize) {
        self.modify(|v| v.truncate(len))
    }
    pub fn clear(&mut self) {
        *self = SharedList::new();
    }
}
impl<T> Clone for SharedList<T> {
    #[inline]
    fn clone(&self) -> Self {
        if let Some(h) = self.header() {
            // More handles would not fit into memory of usual computers, but leaked
            // ones could make it.
            h.extra.set(h.extra.get().checked_add(1).unwrap_or_else(|| std::process::abort()));
        }
        SharedList { block: self.block, marker: PhantomData }
    }
}
impl<T> Drop for SharedList<T> {
    #[inline]
    fn drop(&mut self) {
        let Some(h) = self.header() else { return };
        match (h.extra.get(), self.block) {
            (1, Some(b)) => self.free(b),
            (n, _) => h.extra.set(n - 1),
        }
    }
}
impl<T> Deref for SharedList<T> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        match self.block {
            None => &[],
            // SAFETY: the header tells the number of initialised items. They are changed
            // only by `deref_mut`, which needs an exclusive borrow of the only handle.
            Some(b) => unsafe { std::slice::from_raw_parts(items(b).as_ptr(), b.as_ref().len.get() as usize) },
        }
    }
}
impl<T: Clone> DerefMut for SharedList<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        if self.header().is_some_and(|h| h.extra.get() > 1) {
            *self = self.to_vec().into();
        }
        match self.block {
            None => &mut [],
            // SAFETY: there is no other handle.
            Some(b) => unsafe {
                std::slice::from_raw_parts_mut(items(b).as_ptr(), b.as_ref().len.get() as usize)
            },
        }
    }
}
impl<T> Default for SharedList<T> {
    #[inline]
    fn default() -> Self {
        SharedList::new()
    }
}
impl<T> From<Vec<T>> for SharedList<T> {
    fn from(mut v: Vec<T>) -> Self {
        if v.is_empty() {
            return SharedList::new();
        }
        let block = allocate::<T>(v.len(), number(v.len()), 1);
        // SAFETY: the block is new and has place for the items. The vector gives them
        // up.
        unsafe {
            items::<T>(block).copy_from_nonoverlapping(NonNull::from(&mut v[..]).cast(), v.len());
            v.set_len(0);
        }
        SharedList { block: Some(block), marker: PhantomData }
    }
}
impl<T: Copy> From<&[T]> for SharedList<T> {
    fn from(d: &[T]) -> Self {
        SharedList::copy(d)
    }
}
impl<T: Copy, const N: usize> From<&[T; N]> for SharedList<T> {
    fn from(d: &[T; N]) -> Self {
        SharedList::copy(d)
    }
}
impl<T, const N: usize> From<[T; N]> for SharedList<T> {
    fn from(d: [T; N]) -> Self {
        Vec::from(d).into()
    }
}
impl From<Rc<[u8]>> for SharedBytes {
    fn from(d: Rc<[u8]>) -> Self {
        SharedList::copy(&d)
    }
}
impl<T> FromIterator<T> for SharedList<T> {
    fn from_iter<I: IntoIterator<Item = T>>(it: I) -> Self {
        it.into_iter().collect::<Vec<_>>().into()
    }
}
impl<T: Clone> Extend<T> for SharedList<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, it: I) {
        self.modify(|v| v.extend(it))
    }
}

macro_rules! common_traits {
    ($type:ident) => {
        impl<'a, T> IntoIterator for &'a $type<T> {
            type Item = &'a T;
            type IntoIter = std::slice::Iter<'a, T>;
            fn into_iter(self) -> Self::IntoIter {
                self.iter()
            }
        }
        impl<T: Eq> Eq for $type<T> {}
        impl<T: std::hash::Hash> std::hash::Hash for $type<T> {
            fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
                (**self).hash(h)
            }
        }
        impl<T: std::fmt::Debug> std::fmt::Debug for $type<T> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                (**self).fmt(f)
            }
        }
    };
}
common_traits!(CompactVec);
common_traits!(SharedList);

impl<T: PartialEq> PartialEq for CompactVec<T> {
    fn eq(&self, o: &Self) -> bool {
        **self == **o
    }
}
impl<T: Eq> PartialEq for SharedList<T> {
    #[inline]
    fn eq(&self, o: &Self) -> bool {
        self.ptr_eq(o) || **self == **o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Item which counts living copies.
    #[derive(PartialEq, Eq, Debug)]
    struct Item(u32, Rc<Cell<i32>>);
    impl Clone for Item {
        fn clone(&self) -> Self {
            self.1.set(self.1.get() + 1);
            Item(self.0, self.1.clone())
        }
    }
    impl Drop for Item {
        fn drop(&mut self) {
            self.1.set(self.1.get() - 1);
        }
    }
    struct Random(u64);
    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (self.0 >> 33) as usize % n
        }
    }

    /// Random operations have the same results as those of `Vec`, and every item is
    /// dropped once.
    #[test]
    fn compact_vec_is_like_vec() {
        let living = Rc::new(Cell::new(0));
        let new = |n: usize| {
            living.set(living.get() + 1);
            Item(n as u32, living.clone())
        };
        let mut rnd = Random(1);
        // The interpreter `miri` checks the unsafe code, but slowly.
        for _ in 0..if cfg!(miri) { 4 } else { 200 } {
            let (mut a, mut b) = (CompactVec::new(), Vec::new());
            for n in 0..100 {
                match rnd.below(12) {
                    0..3 => {
                        let i = rnd.below(b.len() + 1);
                        a.insert(i, new(n));
                        b.insert(i, new(n));
                    }
                    3 => {
                        a.push(new(n));
                        b.push(new(n));
                    }
                    4 | 5 if !b.is_empty() => {
                        let i = rnd.below(b.len());
                        assert_eq!(a.remove(i), b.remove(i));
                    }
                    6 => assert_eq!(a.pop(), b.pop()),
                    7 => {
                        a.retain(|x| x.0 % 5 != 0);
                        b.retain(|x| x.0 % 5 != 0);
                    }
                    8 => {
                        if n % 2 == 0 {
                            a = a.clone();
                        } else {
                            let from = a.clone();
                            a.truncate(3);
                            a.copy_from(&from, n % 5);
                        }
                        a.extend([new(n), new(n + 1)]);
                        b.extend([new(n), new(n + 1)]);
                    }
                    9 => {
                        a.shrink_to_fit();
                        assert_eq!(a.capacity(), a.len());
                    }
                    10 if n % 3 == 0 => {
                        a.truncate(2);
                        b.truncate(2);
                    }
                    _ => {
                        a.reverse();
                        b.reverse();
                    }
                }
                assert_eq!(*a, *b);
                assert!(a.capacity() <= a.len().max(100) && a.capacity() >= a.len());
            }
            assert_eq!(living.get() as usize, 2 * b.len());
            let c = a.clone().into_vec();
            assert_eq!((c.len(), a.into_iter().count()), (b.len(), b.len()));
        }
        assert_eq!(living.get(), 0);
    }

    #[test]
    fn growth_is_slow() {
        let mut v = CompactVec::new();
        for i in 0..8 {
            v.push(i);
            assert_eq!(v.capacity(), i + 1);
        }
        (8..1000).for_each(|i| v.push(i));
        assert!(v.capacity() < 1130 && v.iter().copied().eq(0..1000));
        assert_eq!((size_of_val(&v), size_of::<Option<CompactVec<u64>>>()), (8, 16));
    }

    #[test]
    fn sharing() {
        let a = SharedBytes::from(vec![1, 2, 3]);
        let mut b = a.clone();
        assert!(a.ptr_eq(&b));
        b[0] = 7;
        assert_eq!((&*a, &*b), (&[1, 2, 3][..], &[7, 2, 3][..]), "a change concerns one handle");
        let before = b.as_ptr();
        b[1] = 8;
        assert_eq!(b.as_ptr(), before, "no copy is needed");
        let c = SharedBytes::from([1, 2, 3]);
        assert!(!a.ptr_eq(&c) && a == c && c != SharedBytes::default());
        assert_eq!(format!("{c:?}"), "[1, 2, 3]");
        assert!(SharedBytes::default().is_empty() && SharedBytes::from(&[]).ptr_eq(&SharedBytes::new()));
    }

    #[test]
    fn shared_items_are_dropped_once() {
        let living = Rc::new(Cell::new(0));
        let new = |n: u32| {
            living.set(living.get() + 1);
            Item(n, living.clone())
        };
        let mut a: SharedList<Item> = (0..5).map(new).collect();
        let copies = vec![a.clone(); 3];
        assert_eq!(living.get(), 5);
        a.push(new(5));
        a.insert(0, new(9));
        a.retain(|x| x.0 != 2);
        assert_eq!(a.iter().map(|x| x.0).collect::<Vec<_>>(), [9, 0, 1, 3, 4, 5]);
        assert_eq!(living.get(), 11);
        a.truncate(1);
        a.clear();
        assert_eq!((a.len(), living.get()), (0, 5));
        drop(copies);
        assert_eq!(living.get(), 0);
    }

    #[test]
    fn all_lengths() {
        for len in 0..300 {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            for cut in [0, 1, len / 2, len] {
                let (a, b) = data.split_at(cut.min(len));
                assert_eq!(*SharedBytes::concat([a, &[], b]), data);
            }
            let s: SharedBytes = data.iter().copied().collect();
            let copies = vec![s.clone(); 3];
            drop(s);
            assert!(copies.iter().all(|c| **c == data));
        }
    }
}
