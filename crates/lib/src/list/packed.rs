//! Number or shared octets in one pointer.

use super::{Header, SharedBytes};
use std::fmt;
use std::mem::ManuallyDrop;

/// Number or shared octets, for attributes of routes. A pointer to a block is aligned,
/// so its lowest bit is never set. A number has it set and its value in the upper half.
#[cfg(target_pointer_width = "64")]
#[repr(transparent)]
pub struct NumberOrBytes(*mut Header, std::marker::PhantomData<SharedBytes>);

/// Content of [`NumberOrBytes`].
#[derive(PartialEq, Eq, Debug)]
pub enum NumberOrBytesRef<'a> {
    Number(u32),
    Bytes(&'a SharedBytes),
}

#[cfg(target_pointer_width = "64")]
impl NumberOrBytes {
    #[inline]
    fn is_number(&self) -> bool {
        self.0.addr() & 1 != 0
    }
    #[inline]
    pub fn get(&self) -> NumberOrBytesRef<'_> {
        if self.is_number() {
            return NumberOrBytesRef::Number((self.0.addr() >> 32) as u32);
        }
        // SAFETY: `SharedBytes` is a transparent wrapper of the same pointer, which is
        // null for an empty list. It was made from a valid one in this case.
        NumberOrBytesRef::Bytes(unsafe { &*(&raw const self.0).cast::<SharedBytes>() })
    }
}
#[cfg(target_pointer_width = "64")]
impl From<u32> for NumberOrBytes {
    #[inline]
    fn from(n: u32) -> Self {
        let word = (n as usize) << 32 | 1;
        NumberOrBytes(std::ptr::without_provenance_mut(word), std::marker::PhantomData)
    }
}
#[cfg(target_pointer_width = "64")]
impl From<SharedBytes> for NumberOrBytes {
    #[inline]
    fn from(d: SharedBytes) -> Self {
        // The handle goes on in this object.
        let block = ManuallyDrop::new(d).block;
        NumberOrBytes(block.map_or(std::ptr::null_mut(), |b| b.as_ptr()), std::marker::PhantomData)
    }
}
#[cfg(target_pointer_width = "64")]
impl Drop for NumberOrBytes {
    #[inline]
    fn drop(&mut self) {
        if !self.is_number() && !self.0.is_null() {
            // SAFETY: as in `get`, and this object is not used any more.
            unsafe { std::ptr::drop_in_place((&raw mut self.0).cast::<SharedBytes>()) };
        }
    }
}

/// There is no space to save on other computers.
#[cfg(not(target_pointer_width = "64"))]
pub enum NumberOrBytes {
    Number(u32),
    Bytes(SharedBytes),
}
#[cfg(not(target_pointer_width = "64"))]
impl NumberOrBytes {
    pub fn get(&self) -> NumberOrBytesRef<'_> {
        match self {
            NumberOrBytes::Number(n) => NumberOrBytesRef::Number(*n),
            NumberOrBytes::Bytes(d) => NumberOrBytesRef::Bytes(d),
        }
    }
}
#[cfg(not(target_pointer_width = "64"))]
impl From<u32> for NumberOrBytes {
    fn from(n: u32) -> Self {
        NumberOrBytes::Number(n)
    }
}
#[cfg(not(target_pointer_width = "64"))]
impl From<SharedBytes> for NumberOrBytes {
    fn from(d: SharedBytes) -> Self {
        NumberOrBytes::Bytes(d)
    }
}

impl Clone for NumberOrBytes {
    #[inline]
    fn clone(&self) -> Self {
        match self.get() {
            NumberOrBytesRef::Number(n) => n.into(),
            NumberOrBytesRef::Bytes(d) => d.clone().into(),
        }
    }
}
impl PartialEq for NumberOrBytes {
    #[inline]
    fn eq(&self, o: &Self) -> bool {
        self.get() == o.get()
    }
}
impl Eq for NumberOrBytes {}
impl fmt::Debug for NumberOrBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.get() {
            NumberOrBytesRef::Number(n) => n.fmt(f),
            NumberOrBytesRef::Bytes(d) => d.fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values() {
        let number = |v: &NumberOrBytes| match v.get() {
            NumberOrBytesRef::Number(n) => Some(n),
            NumberOrBytesRef::Bytes(_) => None,
        };
        for n in [0, 1, 7, 1 << 31, u32::MAX] {
            let v = NumberOrBytes::from(n);
            assert_eq!((number(&v), number(&v.clone())), (Some(n), Some(n)));
            assert_eq!(v, NumberOrBytes::from(n));
            assert_ne!(v, NumberOrBytes::from(n ^ 1));
        }
        assert!(size_of::<NumberOrBytes>() == 8);
    }

    #[test]
    fn octets_are_shared_and_released() {
        for data in [&[][..], &[1, 2, 3], &[0; 1000]] {
            let d = SharedBytes::from(data);
            let v = NumberOrBytes::from(d.clone());
            let copy = v.clone();
            let NumberOrBytesRef::Bytes(x) = v.get() else { panic!("a number") };
            assert!(x.ptr_eq(&d) && **x == *data && copy == v);
            assert_ne!(v, NumberOrBytes::from(0));
            assert_ne!(v, NumberOrBytes::from(SharedBytes::from([9, 9])));
            assert_eq!(v, NumberOrBytes::from(SharedBytes::from(data)));
            assert_eq!(format!("{v:?}"), format!("{data:?}"));
            drop(v);
            let mut kept = d.clone();
            drop((d, copy));
            // The last handle is changed in place.
            let before = kept.as_ptr();
            assert!(kept.iter_mut().all(|x| {
                *x ^= 1;
                true
            }));
            assert_eq!(kept.as_ptr(), before);
        }
    }
}
