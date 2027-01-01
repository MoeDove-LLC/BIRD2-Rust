//! Unix domain sockets.

use crate::sock::{SkError, SkResult};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Longest path of a socket.
pub const MAX_PATH: usize = 107;

fn socket(path: &Path) -> io::Result<(OwnedFd, libc::sockaddr_un, libc::socklen_t)> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    if bytes.len() > MAX_PATH {
        return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
    }
    // SAFETY: the address consists entirely of integers.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as _;
    for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = *src as _;
    }
    let ty = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    // SAFETY: no memory arguments. A successful call returns a new descriptor.
    let fd = unsafe {
        let raw = crate::check(libc::socket(libc::AF_UNIX, ty, 0))?;
        OwnedFd::from_raw_fd(raw)
    };
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    Ok((fd, addr, len as _))
}

/// Bind exclusively. The caller can claim the directory entry and set its
/// permissions before the first connection is queued.
pub fn bind(path: &Path) -> io::Result<OwnedFd> {
    let (fd, addr, len) = socket(path)?;
    // SAFETY: the address contains the entire path and its terminating zero.
    crate::check(unsafe { libc::bind(fd.as_raw_fd(), (&raw const addr).cast(), len) })?;
    Ok(fd)
}

/// A full listen queue must neither block startup nor look like a stale socket.
pub fn is_served(path: &Path) -> io::Result<bool> {
    let (fd, addr, len) = socket(path)?;
    // SAFETY: the address contains the entire path and its terminating zero.
    let rc = unsafe { libc::connect(fd.as_raw_fd(), (&raw const addr).cast(), len) };
    served(crate::check(rc))
}

fn served(result: io::Result<i32>) -> io::Result<bool> {
    match result {
        Ok(_) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::ECONNREFUSED) => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn start_listening(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: no memory arguments.
    crate::check(unsafe { libc::listen(fd.as_raw_fd(), 128) }).map(drop)
}

pub fn listen(path: &Path) -> SkResult<OwnedFd> {
    let fd = bind(path).map_err(|e| SkError::io("bind", &e))?;
    start_listening(fd.as_fd()).map_err(|e| SkError::io("listen", &e))?;
    Ok(fd)
}

/// After privilege drop the daemon has no capability to change another
/// user's files. A change to one of the owner's groups is still possible.
pub fn check_permissions(owner: u32, change: Option<(u32, u32)>) -> io::Result<()> {
    let denied = || io::Error::from_raw_os_error(libc::EPERM);
    // SAFETY: these calls have no memory arguments.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if uid == 0 {
        return Ok(());
    }
    if uid != owner {
        return Err(denied());
    }
    let Some((to_uid, to_gid)) = change else { return Ok(()) };
    if to_uid != uid {
        return Err(denied());
    }
    if to_gid != gid {
        // SAFETY: size zero queries only the number of groups.
        let n = crate::check(unsafe { libc::getgroups(0, std::ptr::null_mut()) })?;
        let mut groups = vec![0; n as usize];
        // SAFETY: the buffer has room for n group IDs.
        let used = crate::check(unsafe { libc::getgroups(n, groups.as_mut_ptr()) })?;
        if !groups.iter().take(used as usize).any(|g| *g == to_gid) {
            return Err(denied());
        }
    }
    Ok(())
}

pub fn chown(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    std::os::unix::fs::chown(path, Some(uid), Some(gid))
}
pub fn chmod(path: &Path, mode: u32) -> io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_refused_connection_identifies_a_stale_socket() {
        let failed = |errno| served(Err(io::Error::from_raw_os_error(errno)));
        assert!(served(Ok(0)).unwrap());
        assert!(!failed(libc::ECONNREFUSED).unwrap());
        for errno in
            [libc::EAGAIN, libc::EINPROGRESS, libc::EINTR, libc::EACCES, libc::ENOENT, libc::EPROTOTYPE]
        {
            assert_eq!(failed(errno).unwrap_err().raw_os_error(), Some(errno));
        }
    }
}
