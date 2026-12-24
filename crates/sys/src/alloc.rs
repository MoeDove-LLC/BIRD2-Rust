//! The allocator mimalloc. It is faster than that of the C library, needs less
//! memory for small blocks and returns memory more readily.
//!
//! Huge pages are off, a small daemon would occupy a multiple of what it needs.

use libmimalloc_sys as mi;
use std::alloc::{GlobalAlloc, Layout};

struct MiMalloc;
#[global_allocator]
static ALLOCATOR: MiMalloc = MiMalloc;

/// All blocks have this alignment. The functions with an explicit alignment are
/// slower, and nearly all blocks are for objects which contain just pointers.
const MIN_ALIGN: usize = 8;

// SAFETY: these are the functions of an allocator with the same meaning. Blocks from
// all of them may be passed to `mi_free` and to both functions for a change of size.
unsafe impl GlobalAlloc for MiMalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() <= MIN_ALIGN {
            mi::mi_malloc(l.size()).cast()
        } else {
            mi::mi_malloc_aligned(l.size(), l.align()).cast()
        }
    }
    #[inline]
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        if l.align() <= MIN_ALIGN {
            mi::mi_zalloc(l.size()).cast()
        } else {
            mi::mi_zalloc_aligned(l.size(), l.align()).cast()
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, _: Layout) {
        mi::mi_free(p.cast())
    }
    #[inline]
    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        if l.align() <= MIN_ALIGN {
            mi::mi_realloc(p.cast(), size).cast()
        } else {
            mi::mi_realloc_aligned(p.cast(), size, l.align()).cast()
        }
    }
}

/// Return everything unused to the system.
pub fn collect() {
    // SAFETY: it has no conditions.
    unsafe { mi::mi_collect(true) }
}

#[cfg(test)]
mod tests {
    #[test]
    fn alignment() {
        // Sizes of all small classes
        let blocks: Vec<Vec<u64>> = (1..200).map(Vec::with_capacity).collect();
        assert!(blocks.iter().all(|b| (b.as_ptr() as usize).is_multiple_of(8)));
        #[repr(align(64))]
        struct Large([u8; 64]);
        let blocks: Vec<Box<Large>> = (0..100).map(|i| Box::new(Large([i; 64]))).collect();
        assert!(blocks.iter().all(|b| (&**b as *const Large as usize).is_multiple_of(64) && b.0[63] == b.0[0]));
    }
}
