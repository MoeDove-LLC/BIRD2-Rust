//! Thin wrappers of system calls. All `unsafe` code related to the operating
//! system is in this crate.

#[cfg(feature = "mimalloc")]
pub mod alloc;
pub mod mpls;
pub mod netlink;
pub mod poll;
pub mod proc;
pub mod random;
pub mod resolve;
pub mod signal;
pub mod sock;
pub mod start;
pub mod sysctl;
pub mod syslog;
pub mod tcp_auth;
#[cfg(feature = "test-net")]
pub mod test_net;
#[doc(hidden)]
pub mod testns;
pub mod tty;
pub mod unix;

use std::io;

/// Text of an errno value.
pub fn strerror(errno: i32) -> String {
    std::io::Error::from_raw_os_error(errno)
        .to_string()
        .split(" (os error")
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// Errno of a failed operation; `EIO` for errors which did not come from the
/// system.
pub fn errno_of(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

/// Errno of the last failed system call.
pub(crate) fn errno() -> i32 {
    errno_of(&io::Error::last_os_error())
}

/// Result of a system call returning -1 on failure.
pub(crate) fn check(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// Is it just a temporary condition of a non-blocking or interrupted call?
pub fn is_temporary(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::EINTR))
}
