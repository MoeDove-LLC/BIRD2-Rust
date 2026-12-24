//! Loading of data to the cache of the processor in advance.

/// Begin to load an object which will be needed soon. A walk through a large table
/// spends most of its time by waiting for memory otherwise. It has no effect except
/// for speed.
#[inline]
pub fn prefetch<T>(object: *const T) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: the instruction is available everywhere and does nothing for wrong
    // addresses.
    unsafe {
        use std::arch::x86_64::{_mm_prefetch, _MM_HINT_T0};
        _mm_prefetch::<_MM_HINT_T0>(object.cast());
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = object;
}
