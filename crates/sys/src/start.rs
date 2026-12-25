//! Start of programs without the runtime of Rust.
//!
//! The runtime reads the map of memory of the process, just to print a message when the stack
//! overflows. For a client which runs one command it is a quarter of all its work.

use crate::poll::{poll, pollfd, POLLNVAL};
use std::fs::OpenOptions;
use std::os::fd::IntoRawFd;
use std::time::Duration;

/// Do the rest of what the runtime does: standard descriptors are open, so that no other file
/// can get their numbers, and writing to a closed pipe is an error, not a signal.
pub fn prepare() {
    let mut fds = [0, 1, 2].map(|fd| pollfd(fd, 0));
    if poll(&mut fds, Some(Duration::ZERO)).is_ok_and(|n| n > 0) {
        for _ in fds.iter().filter(|f| f.revents & POLLNVAL != 0) {
            // It gets the lowest number which is free.
            let _ = OpenOptions::new().read(true).write(true).open("/dev/null").map(IntoRawFd::into_raw_fd);
        }
    }
    crate::signal::ignore_broken_pipes();
}

/// Define `main` of a program, which calls the given function and exits with its result. The
/// crate needs the attribute `#![cfg_attr(all(not(test), target_env = "gnu"), no_main)]`.
///
/// Other libraries of C do not pass arguments to anybody but the runtime.
#[macro_export]
macro_rules! program {
    ($run:path) => {
        #[cfg(all(not(test), target_env = "gnu"))]
        #[no_mangle]
        pub extern "C" fn main() -> std::ffi::c_int {
            $crate::start::prepare();
            std::process::exit($run())
        }
        #[cfg(not(all(not(test), target_env = "gnu")))]
        fn main() {
            std::process::exit($run())
        }
    };
}
