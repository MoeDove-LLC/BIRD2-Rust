//! The allocator mimalloc. It is faster than that of the C library, needs less
//! memory for small blocks and returns memory more readily.
//!
//! Huge pages are off, a small daemon would occupy a multiple of what it needs.

use libmimalloc_sys as mi;
use std::alloc::{GlobalAlloc, Layout};
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

/// The daemon uses it as its global allocator. Clients do not: they need little memory, and
/// that of the C library has it already.
pub struct MiMalloc;
#[cfg(test)]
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

static ON_FAILURE: OnceLock<fn() -> !> = OnceLock::new();
/// Memory released before the function above runs, so that it has some. It is never written:
/// allocations fail because of a limit for addresses or promised memory, not for used pages.
static RESERVE: Mutex<Vec<u8>> = Mutex::new(vec![]);
const RESERVE_SIZE: usize = 1 << 18;

/// Set a function which is called once when an allocation has failed.
pub fn on_failure(f: fn() -> !) {
    if let Ok(mut r) = RESERVE.lock() {
        r.reserve_exact(RESERVE_SIZE);
    }
    let _ = ON_FAILURE.set(f);
    // SAFETY: the function stays valid and does not use its argument.
    unsafe { mi::mi_register_error(Some(failed), std::ptr::null_mut()) }
}
unsafe extern "C" fn failed(errno: libc::c_int, _: *mut c_void) {
    // Without the reserve it is the second failure, which is handled as usual: the
    // program is aborted with a message on the terminal.
    let reserve = RESERVE.try_lock().map(|mut r| std::mem::take(&mut *r)).unwrap_or_default();
    if let (libc::ENOMEM, false, Some(f)) = (errno, reserve.capacity() == 0, ON_FAILURE.get()) {
        drop(reserve);
        f()
    }
}

/// Number of the option "purge delay", which the crate has no name for
const PURGE_DELAY: mi::mi_option_t = 15;

/// Return unused pages to the system after a hundredth of a second instead of a second. A
/// table or a list which grows moves to larger blocks, and all blocks left behind within
/// the delay would add up to the peak. The variable of the environment for the same
/// option still has precedence.
pub fn return_memory_early() {
    // SAFETY: the option is a number of milliseconds.
    unsafe { mi::mi_option_set_default(PURGE_DELAY, 10) }
}

/// Return everything unused to the system.
pub fn collect() {
    // SAFETY: it has no conditions.
    unsafe { mi::mi_collect(true) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The number of the option is not a part of the interface of the crate, but no other
    /// option has this value unless it is set by the environment.
    #[test]
    fn delay() {
        // SAFETY: these functions have no conditions.
        let options = || (0..mi::_mi_option_last).map(|o| unsafe { mi::mi_option_get(o) }).collect::<Vec<_>>();
        let before = options();
        let seconds: Vec<_> = (0..).zip(&before).filter(|(_, v)| **v == 1000).map(|(i, _)| i).collect();
        assert_eq!(seconds, [PURGE_DELAY]);
        return_memory_early();
        let changed: Vec<_> = (0..).zip(before.iter().zip(options())).filter(|(_, (a, b))| **a != *b).collect();
        assert_eq!(changed, [(PURGE_DELAY, (&1000, 10))]);
    }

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
