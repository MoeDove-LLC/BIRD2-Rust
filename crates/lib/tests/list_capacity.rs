use bird_lib::list::CompactVec;
use std::alloc::{GlobalAlloc, Layout, System};
use std::panic::{catch_unwind, AssertUnwindSafe};

struct Limited;
const LIMIT: usize = u32::MAX as usize;

// SAFETY: everything is done by the allocator of the system, or null is returned.
unsafe impl GlobalAlloc for Limited {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= LIMIT {
            return std::ptr::null_mut();
        }
        System.alloc(layout)
    }
    unsafe fn realloc(&self, block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if size >= LIMIT {
            return std::ptr::null_mut();
        }
        System.realloc(block, layout, size)
    }
    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        System.dealloc(block, layout);
    }
}
#[global_allocator]
static ALLOCATOR: Limited = Limited;

fn is_refused(f: impl FnOnce()) -> bool {
    let e = catch_unwind(AssertUnwindSafe(f)).unwrap_err();
    let text = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()));
    text.is_some_and(|s| s.contains("list too long"))
}

#[test]
#[cfg(target_pointer_width = "64")]
fn capacity_over_32_bits() {
    let mut v: CompactVec<u8> = [1].into();
    assert!(is_refused(|| v.reserve_exact(LIMIT)));
    assert_eq!((&v[..], v.capacity()), (&[1][..], 1));
}

#[test]
fn sum_of_lengths() {
    let mut v: CompactVec<u8> = [1].into();
    assert!(is_refused(|| v.reserve_exact(usize::MAX)));
    assert_eq!((&v[..], v.capacity()), (&[1][..], 1));
    assert!(is_refused(|| v.copy_from(&[1, 2, 3], usize::MAX - 1)));
}
