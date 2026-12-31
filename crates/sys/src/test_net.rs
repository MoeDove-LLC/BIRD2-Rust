//! Place for a simulated network, which is `bird_testkit::net::Net`. It is there only with the feature
//! `test-net`, so programs do not know about it.
//!
//! While a network is set for the current thread, functions of [`crate::sock`] ask it instead of
//! the system. A simulated socket is one end of a pair of local sockets, so it can be waited for,
//! read, written and closed as any other.

use crate::sock::{Endpoint, Opened, RxInfo, SkResult, SockSpec};
use std::cell::RefCell;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::rc::Rc;

/// What the system does for sockets. The functions correspond to those of [`crate::sock`].
pub trait TestNet {
    fn open(&self, spec: &mut SockSpec) -> SkResult<Opened>;
    /// `setsockopt`; the result is errno, zero for success.
    fn set_option(&self, fd: BorrowedFd<'_>, level: i32, option: i32, value: &[u8]) -> i32;
    fn connect(&self, fd: BorrowedFd<'_>) -> io::Result<()>;
    fn accept(&self, fd: BorrowedFd<'_>) -> io::Result<(OwnedFd, Option<Endpoint>)>;
    fn local_addr(&self, fd: BorrowedFd<'_>) -> io::Result<Endpoint>;
    fn receive(&self, fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<(usize, RxInfo)>;
    fn send(
        &self,
        fd: BorrowedFd<'_>,
        data: &[u8],
        to: &Endpoint,
        source: Option<Endpoint>,
    ) -> io::Result<usize>;
}

thread_local! {
    static NET: RefCell<Option<Rc<dyn TestNet>>> = const { RefCell::new(None) };
}

/// Use a network in this thread, or the system again. Returns the previous one.
pub fn replace(net: Option<Rc<dyn TestNet>>) -> Option<Rc<dyn TestNet>> {
    NET.replace(net)
}

pub(crate) fn current() -> Option<Rc<dyn TestNet>> {
    NET.with_borrow(Clone::clone)
}
