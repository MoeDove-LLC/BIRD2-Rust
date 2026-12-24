//! Random numbers (`sysdep/unix/random.c`).

use std::cell::Cell;

/// Fill the buffer by unpredictable data, usable for keys and nonces.
///
/// # Panics
/// When the system has no source of randomness.
pub fn random_bytes(buf: &mut [u8]) {
    let mut done = 0;
    while done < buf.len() {
        let rest = &mut buf[done..];
        // SAFETY: the buffer has the length passed to the call.
        let n = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
        if n > 0 {
            done += n as usize;
        } else {
            let e = std::io::Error::last_os_error();
            assert!(crate::is_temporary(&e), "Cannot get random bytes: {e}");
        }
    }
}

thread_local! {
    static STATE: Cell<u64> = Cell::new({
        let mut seed = [0; 8];
        random_bytes(&mut seed);
        u64::from_ne_bytes(seed)
    });
}

/// Fast random number for jitter and similar purposes, not for secrets
/// (`brandom`). SplitMix64.
pub fn random_u64() -> u64 {
    let s = STATE.get().wrapping_add(0x9E37_79B9_7F4A_7C15);
    STATE.set(s);
    let z = (s ^ (s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
pub fn random_u32() -> u32 {
    (random_u64() >> 32) as u32
}
/// Random number from zero to `max` inclusive.
pub fn random_upto(max: u64) -> u64 {
    match max.checked_add(1) {
        Some(n) => random_u64() % n,
        None => random_u64(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_differ_and_stay_in_range() {
        let mut a = [0u8; 300];
        random_bytes(&mut a);
        assert!(a.iter().any(|x| *x != a[0]));
        assert_ne!(random_u64(), random_u64());
        let seen: std::collections::HashSet<u64> = (0..1000).map(|_| random_upto(3)).collect();
        assert_eq!(seen.len(), 4);
        assert!(seen.iter().all(|x| *x <= 3));
        random_upto(u64::MAX);
    }
}
