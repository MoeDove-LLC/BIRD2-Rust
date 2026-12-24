//! Unix domain sockets.

use crate::sock::{SkError, SkResult};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

/// Longest path of a socket.
pub const MAX_PATH: usize = 107;

/// Listen on a socket, replacing whatever has the same name.
pub fn listen(path: &Path) -> SkResult<OwnedFd> {
    if path.as_os_str().len() > MAX_PATH {
        return Err(SkError { what: "bind", errno: libc::ENAMETOOLONG });
    }
    let _ = std::fs::remove_file(path);
    let err = |what| move |e: io::Error| SkError { what, errno: crate::errno_of(&e) };
    let l = UnixListener::bind(path).map_err(err("bind"))?;
    l.set_nonblocking(true).map_err(err("O_NONBLOCK"))?;
    Ok(l.into())
}

pub fn chown(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    std::os::unix::fs::chown(path, Some(uid), Some(gid))
}
pub fn chmod(path: &Path, mode: u32) -> io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// Does somebody listen on the socket? (`test_old_bird`)
pub fn is_served(path: &Path) -> bool {
    UnixStream::connect(path).is_ok()
}
