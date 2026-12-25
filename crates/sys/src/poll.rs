//! Waiting for descriptors and waking the waiting thread.

use crate::check;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

pub const POLLIN: i16 = libc::POLLIN;
pub const POLLOUT: i16 = libc::POLLOUT;
pub const POLLERR: i16 = libc::POLLERR;
pub const POLLHUP: i16 = libc::POLLHUP;
pub const POLLNVAL: i16 = libc::POLLNVAL;

/// Descriptor to wait for.
pub type PollFd = libc::pollfd;

pub fn pollfd(fd: RawFd, events: i16) -> PollFd {
    PollFd { fd, events, revents: 0 }
}

/// Wait until some descriptor is ready or the time runs out; `None` waits
/// forever. Returns the number of ready ones. An interrupting signal is
/// reported as nothing being ready.
pub fn poll(fds: &mut [PollFd], timeout: Option<Duration>) -> io::Result<usize> {
    let ts = timeout.map(|t| libc::timespec {
        tv_sec: t.as_secs().min(i32::MAX as u64) as libc::time_t,
        tv_nsec: t.subsec_nanos() as _,
    });
    let ts_ptr = ts.as_ref().map_or(std::ptr::null(), |t| t as *const _);
    // SAFETY: the slice is valid for its length and the time is either NULL or
    // a live local variable.
    let r = unsafe { libc::ppoll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ts_ptr, std::ptr::null()) };
    match check(r) {
        Ok(n) => Ok(n as usize),
        Err(e) if crate::is_temporary(&e) => {
            fds.iter_mut().for_each(|f| f.revents = 0);
            Ok(0)
        }
        Err(e) => Err(e),
    }
}

/// Is there anything to read, or an error to be reported by a read?
pub fn readable(fd: RawFd) -> bool {
    let mut p = [pollfd(fd, POLLIN)];
    poll(&mut p, Some(Duration::ZERO)).is_ok_and(|n| n > 0)
}

/// Has the other end been closed or broken? A stream closed only for writing there does
/// not count.
pub fn hung_up(fd: RawFd) -> bool {
    // Both conditions are reported always.
    poll(&mut [pollfd(fd, 0)], Some(Duration::ZERO)).is_ok_and(|n| n > 0)
}

/// Interrupts [`poll`] of another thread, which has to include [`Waker::fd`]
/// in the set of descriptors and call [`Waker::clear`] when it is readable.
#[derive(Clone, Debug)]
pub struct Waker(Arc<OwnedFd>);

impl Waker {
    pub fn new() -> io::Result<Waker> {
        // SAFETY: the call has no memory arguments and the result is a new
        // descriptor owned by nobody else.
        let fd = unsafe {
            let fd = check(libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC))?;
            OwnedFd::from_raw_fd(fd)
        };
        Ok(Waker(Arc::new(fd)))
    }
    pub fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
    pub fn wake(&self) {
        wake_fd(self.fd());
    }
    /// Forget all previous wakeups.
    pub fn clear(&self) {
        let mut buf = [0u8; 8];
        // SAFETY: the buffer has the length passed to the call.
        unsafe { libc::read(self.fd(), buf.as_mut_ptr().cast(), buf.len()) };
    }
}

/// Add one to an eventfd. Async-signal-safe. A failure means that the counter
/// is at its maximum, so the thread wakes up anyway.
pub(crate) fn wake_fd(fd: RawFd) {
    let one = 1u64.to_ne_bytes();
    // SAFETY: the buffer has the length passed to the call.
    unsafe { libc::write(fd, one.as_ptr().cast(), one.len()) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn waker_interrupts_poll_of_another_thread() {
        let w = Waker::new().unwrap();
        let mut fds = [pollfd(w.fd(), POLLIN)];
        assert_eq!(poll(&mut fds, Some(Duration::ZERO)).unwrap(), 0);
        let w2 = w.clone();
        let t = std::thread::spawn(move || {
            w2.wake();
            w2.wake();
        });
        let start = Instant::now();
        assert_eq!(poll(&mut fds, Some(Duration::from_secs(10))).unwrap(), 1);
        assert!(start.elapsed() < Duration::from_secs(5));
        t.join().unwrap();
        w.clear();
        assert!(!readable(w.fd()));
    }

    #[test]
    fn timeout_is_precise() {
        let start = Instant::now();
        assert_eq!(poll(&mut [], Some(Duration::from_micros(2500))).unwrap(), 0);
        assert!(start.elapsed() >= Duration::from_micros(2500));
    }
}
