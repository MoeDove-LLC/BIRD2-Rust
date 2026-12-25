//! Asynchronous signals turned to flags.

use crate::check;
use crate::poll::{wake_fd, Waker};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering::SeqCst};

/// Requests delivered to the daemon by signals.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Request {
    /// `SIGHUP`
    Configure = 0,
    /// `SIGUSR1`
    Dump = 1,
    /// `SIGTERM` and `SIGINT`
    Shutdown = 2,
}

static FLAGS: [AtomicBool; 3] = [const { AtomicBool::new(false) }; 3];
static WAKE_FD: AtomicI32 = AtomicI32::new(-1);

fn raise(r: Request) {
    FLAGS[r as usize].store(true, SeqCst);
    let fd = WAKE_FD.load(SeqCst);
    if fd >= 0 {
        wake_fd(fd);
    }
}

/// Everything done here is async-signal-safe.
extern "C" fn handler(sig: libc::c_int) {
    // SAFETY: the location of errno is always valid in a running thread.
    let errno = unsafe { *libc::__errno_location() };
    match sig {
        libc::SIGHUP => raise(Request::Configure),
        libc::SIGUSR1 => raise(Request::Dump),
        libc::SIGTERM | libc::SIGINT => raise(Request::Shutdown),
        _ => {}
    }
    // SAFETY: as above.
    unsafe { *libc::__errno_location() = errno };
}

fn install(sig: libc::c_int, handler: libc::sighandler_t, flags: libc::c_int) -> io::Result<()> {
    // SAFETY: a zeroed `sigaction` is valid and the handler is either a
    // constant or an `extern "C"` function living forever.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler;
        sa.sa_flags = flags;
        libc::sigemptyset(&mut sa.sa_mask);
        check(libc::sigaction(sig, &sa, std::ptr::null_mut()))?;
    }
    Ok(())
}

/// Install handlers of all signals used. Every signal wakes the main loop
/// through `waker`, which must live until the end of the process.
///
/// The second `SIGINT` has the default effect, so a stuck shutdown can be
/// interrupted from the terminal.
pub fn signal_init(waker: Waker) -> io::Result<()> {
    WAKE_FD.store(waker.fd(), SeqCst);
    // The handler may run at any time, so the descriptor must stay open.
    std::mem::forget(waker);
    let h = handler as extern "C" fn(libc::c_int) as libc::sighandler_t;
    for sig in [libc::SIGHUP, libc::SIGUSR1, libc::SIGTERM] {
        install(sig, h, libc::SA_RESTART)?;
    }
    install(libc::SIGINT, h, libc::SA_RESTART | libc::SA_RESETHAND)?;
    install(libc::SIGPIPE, libc::SIG_IGN, 0)
}

/// Writing to a pipe which nobody reads fails instead of ending the program.
pub(crate) fn ignore_broken_pipes() {
    // SAFETY: the call has no memory arguments.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
}

/// Whether the request came since the last call. The flag is cleared before
/// the request is handled, so a signal coming meanwhile is not lost.
pub fn take(r: Request) -> bool {
    FLAGS[r as usize].swap(false, SeqCst)
}

/// Pretend that a signal came, for tests and internal use.
pub fn inject(r: Request) {
    raise(r);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_set_flags_and_wake() {
        let w = Waker::new().unwrap();
        signal_init(w.clone()).unwrap();
        assert!(!take(Request::Configure));
        // SAFETY: the signal has a handler installed above.
        unsafe { libc::raise(libc::SIGHUP) };
        assert!(crate::poll::readable(w.fd()));
        assert!(take(Request::Configure));
        assert!(!take(Request::Configure));
        assert!(!take(Request::Dump));
    }
}
