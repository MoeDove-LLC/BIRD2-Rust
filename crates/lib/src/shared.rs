//! Shared immutable octets.

use std::alloc::{alloc, dealloc, handle_alloc_error, Layout};
use std::cell::Cell;
use std::marker::PhantomData;
use std::ops::Deref;
use std::ptr::NonNull;
use std::rc::Rc;

/// Reference-counted octets, like `Rc<[u8]>` but smaller: the handle is one
/// pointer and the header of the data has eight octets instead of sixteen. Routing
/// tables have millions of them.
pub struct SharedBytes {
    header: NonNull<Header>,
    /// As in `Rc`, neither `Send` nor `Sync`.
    marker: PhantomData<Rc<[u8]>>,
}

/// Followed by the octets.
#[repr(C)]
struct Header {
    /// Number of handles.
    count: Cell<u32>,
    len: u32,
}

impl SharedBytes {
    /// # Panics
    /// When there are more than `u32::MAX` octets.
    pub fn new(data: &[u8]) -> SharedBytes {
        let len = u32::try_from(data.len()).expect("too many octets");
        let layout = Self::layout(data.len());
        // SAFETY: the layout has the size of the header at least.
        let header = NonNull::new(unsafe { alloc(layout) }.cast::<Header>());
        let header = header.unwrap_or_else(|| handle_alloc_error(layout));
        // SAFETY: the block is new, it is aligned for the header and there is a
        // place for `len` octets behind it.
        unsafe {
            header.write(Header { count: Cell::new(1), len });
            header.add(1).cast::<u8>().copy_from_nonoverlapping(NonNull::from(data).cast(), data.len());
        }
        SharedBytes { header, marker: PhantomData }
    }
    fn layout(len: usize) -> Layout {
        let size = size_of::<Header>() + len;
        Layout::from_size_align(size, align_of::<Header>()).expect("too many octets")
    }
    #[inline]
    fn header(&self) -> &Header {
        // SAFETY: the block exists as long as there is a handle, and nobody has a
        // unique reference to it.
        unsafe { self.header.as_ref() }
    }
    /// Both handles share one copy of the data.
    pub fn ptr_eq(&self, o: &SharedBytes) -> bool {
        self.header == o.header
    }
}

impl Clone for SharedBytes {
    #[inline]
    fn clone(&self) -> Self {
        let count = &self.header().count;
        // More handles would not fit into memory of usual computers, but leaked
        // ones could make it.
        count.set(count.get().checked_add(1).unwrap_or_else(|| std::process::abort()));
        SharedBytes { header: self.header, marker: PhantomData }
    }
}
impl Drop for SharedBytes {
    #[inline]
    fn drop(&mut self) {
        let (count, len) = (&self.header().count, self.header().len as usize);
        match count.get() {
            // SAFETY: this was the last handle, and the block was allocated with the
            // same layout.
            1 => unsafe { dealloc(self.header.cast().as_ptr(), Self::layout(len)) },
            n => count.set(n - 1),
        }
    }
}
impl Deref for SharedBytes {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        let len = self.header().len as usize;
        // SAFETY: `len` initialised octets follow the header. They are never changed
        // and live as long as this handle.
        unsafe { std::slice::from_raw_parts(self.header.add(1).cast().as_ptr(), len) }
    }
}

impl From<&[u8]> for SharedBytes {
    fn from(d: &[u8]) -> Self {
        SharedBytes::new(d)
    }
}
impl<const N: usize> From<[u8; N]> for SharedBytes {
    fn from(d: [u8; N]) -> Self {
        SharedBytes::new(&d)
    }
}
impl<const N: usize> From<&[u8; N]> for SharedBytes {
    fn from(d: &[u8; N]) -> Self {
        SharedBytes::new(d)
    }
}
impl From<Vec<u8>> for SharedBytes {
    fn from(d: Vec<u8>) -> Self {
        SharedBytes::new(&d)
    }
}
impl From<Rc<[u8]>> for SharedBytes {
    fn from(d: Rc<[u8]>) -> Self {
        SharedBytes::new(&d)
    }
}
impl FromIterator<u8> for SharedBytes {
    fn from_iter<I: IntoIterator<Item = u8>>(it: I) -> Self {
        SharedBytes::new(&it.into_iter().collect::<Vec<_>>())
    }
}
impl Default for SharedBytes {
    fn default() -> Self {
        SharedBytes::new(&[])
    }
}
impl PartialEq for SharedBytes {
    fn eq(&self, o: &Self) -> bool {
        self.ptr_eq(o) || **self == **o
    }
}
impl Eq for SharedBytes {}
impl std::hash::Hash for SharedBytes {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        (**self).hash(h)
    }
}
impl std::fmt::Debug for SharedBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        (**self).fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharing() {
        let a = SharedBytes::from(vec![1, 2, 3]);
        let b = a.clone();
        assert!(a.ptr_eq(&b) && a.header().count.get() == 2);
        drop(a);
        assert_eq!((&*b, b.header().count.get()), (&[1, 2, 3][..], 1));
        let c = SharedBytes::from([1, 2, 3]);
        assert!(!b.ptr_eq(&c) && b == c && c != SharedBytes::default());
        assert_eq!(format!("{c:?}"), "[1, 2, 3]");
        assert!(SharedBytes::default().is_empty());
    }

    #[test]
    fn all_lengths() {
        for len in 0..300 {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let s: SharedBytes = data.iter().copied().collect();
            let copies = vec![s.clone(); 3];
            drop(s);
            assert!(copies.iter().all(|c| **c == data));
        }
    }

    #[test]
    fn size() {
        assert_eq!(size_of::<Option<SharedBytes>>(), 8);
    }
}
