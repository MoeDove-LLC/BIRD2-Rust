//! Netlink sockets: requests, dumps and notifications.

use super::msg::{align, get_u32, Attrs, Msg, Msgs, Request, HEADER};
use std::fmt;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// `NL_RX_SIZE`; the kernel fills larger buffers with more messages, but never
/// uses more than this.
const RX_SIZE: usize = 32768;
/// Protection against waiting forever. The kernel answers at once, unless it is
/// completely out of memory.
const RX_TIMEOUT: libc::timeval = libc::timeval { tv_sec: 10, tv_usec: 0 };

const NLMSGERR_ATTR_MSG: u16 = 1;

/// Request refused by the kernel or not delivered.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NlError {
    pub errno: i32,
    /// Explanation from the kernel (extended ACK).
    pub msg: Option<String>,
}
impl NlError {
    pub fn new(errno: i32) -> NlError {
        NlError { errno, msg: None }
    }
}
impl From<io::Error> for NlError {
    fn from(e: io::Error) -> NlError {
        NlError::new(e.raw_os_error().unwrap_or(libc::EIO))
    }
}
impl fmt::Display for NlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.msg {
            Some(m) => f.write_str(m),
            None => f.write_str(&crate::strerror(self.errno)),
        }
    }
}

/// Dump which did not give a complete result.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum DumpError {
    /// Dumped objects have changed meanwhile (`NLM_F_DUMP_INTR`), so some could
    /// be missing. All messages were passed nevertheless.
    Interrupted,
    Failed(NlError),
}
impl fmt::Display for DumpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DumpError::Interrupted => f.write_str("Dump interrupted by changes"),
            DumpError::Failed(e) => e.fmt(f),
        }
    }
}

fn open_socket(flags: i32) -> io::Result<OwnedFd> {
    // SAFETY: plain system call, the result is checked before use.
    let fd = unsafe {
        libc::socket(libc::PF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC | flags, libc::NETLINK_ROUTE)
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn set_option<T>(fd: RawFd, level: i32, opt: i32, val: &T) -> io::Result<()> {
    // SAFETY: the pointer and the size describe a live value.
    let r = unsafe {
        libc::setsockopt(fd, level, opt, (val as *const T).cast(), size_of::<T>() as libc::socklen_t)
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Bind to a port chosen by the kernel and return the port.
fn bind(fd: RawFd) -> io::Result<u32> {
    // SAFETY: sockaddr_nl is a plain structure for which zeros are valid; the
    // pointers and sizes describe this local variable.
    unsafe {
        let mut sa: libc::sockaddr_nl = std::mem::zeroed();
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let mut len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        if libc::bind(fd, (&raw const sa).cast(), len) < 0
            || libc::getsockname(fd, (&raw mut sa).cast(), &mut len) < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(sa.nl_pid)
    }
}

/// Receive one datagram from the kernel; others are dropped. The result is
/// `None` for a datagram which did not fit to the buffer.
fn receive(fd: RawFd, buf: &mut [u8]) -> io::Result<Option<usize>> {
    loop {
        // SAFETY: all structures are plain data for which zeros are valid; the
        // buffers are live and their sizes are given.
        let (r, flags, pid) = unsafe {
            let mut sa: libc::sockaddr_nl = std::mem::zeroed();
            let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
            let mut m: libc::msghdr = std::mem::zeroed();
            m.msg_name = (&raw mut sa).cast();
            m.msg_namelen = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            m.msg_iov = &mut iov;
            m.msg_iovlen = 1;
            let r = libc::recvmsg(fd, &mut m, 0);
            (r, m.msg_flags, sa.nl_pid)
        };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if pid != 0 {
            continue;
        }
        return Ok((flags & libc::MSG_TRUNC == 0).then_some(r as usize));
    }
}

/// Error reported by a `NLMSG_ERROR` message, `Ok` for a positive ACK
/// (`nl_error`).
fn ack_result(m: &Msg<'_>) -> Result<(), NlError> {
    let Some(code) = get_u32(m.data, 0) else {
        return Err(NlError { errno: libc::ENOBUFS, msg: Some("Truncated error message received".into()) });
    };
    let errno = (code as i32).saturating_neg();
    if errno == 0 {
        return Ok(());
    }
    Err(NlError { errno, msg: extended_ack(m) })
}

/// Text attached to an error, after the header of the request or the whole
/// request.
fn extended_ack(m: &Msg<'_>) -> Option<String> {
    if m.flags as i32 & libc::NLM_F_ACK_TLVS == 0 {
        return None;
    }
    let request = if m.flags as i32 & libc::NLM_F_CAPPED != 0 {
        HEADER
    } else {
        align((get_u32(m.data, 4)? as usize).min(m.data.len()))
    };
    ack_text(m.data.get(4..)?.get(request..)?)
}
fn ack_text(attrs: &[u8]) -> Option<String> {
    let text = Attrs(attrs).map_while(Result::ok).find(|a| a.ty == NLMSGERR_ATTR_MSG)?;
    text.str().ok().filter(|s| !s.is_empty())
}

/// Result at the end of a dump. Older kernels do not report any.
fn done_result(m: &Msg<'_>) -> Result<(), NlError> {
    match get_u32(m.data, 0).map(|c| c as i32) {
        Some(code) if code < 0 => {
            let with_text = m.flags as i32 & libc::NLM_F_ACK_TLVS != 0;
            let msg = m.data.get(4..).filter(|_| with_text).and_then(ack_text);
            Err(NlError { errno: code.saturating_neg(), msg })
        }
        _ => Ok(()),
    }
}

/// Blocking socket for requests and dumps.
pub struct NlSocket {
    fd: OwnedFd,
    seq: u32,
    port: u32,
    buf: Vec<u8>,
    warnings: Vec<String>,
}

impl NlSocket {
    pub fn open() -> io::Result<NlSocket> {
        let fd = open_socket(0)?;
        let port = bind(fd.as_raw_fd())?;
        // Older kernels do not know these; errors are just less detailed then.
        let _ = set_option(fd.as_raw_fd(), libc::SOL_NETLINK, libc::NETLINK_CAP_ACK, &1i32);
        let _ = set_option(fd.as_raw_fd(), libc::SOL_NETLINK, libc::NETLINK_EXT_ACK, &1i32);
        let _ = set_option(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, &RX_TIMEOUT);
        let seq = bird_lib::Btime::now_mono().0 as u32 / 1_000_000;
        Ok(NlSocket { fd, seq, port, buf: vec![0; RX_SIZE], warnings: vec![] })
    }
    /// Let the kernel check headers of dump requests and use them as a filter.
    /// Without it, a dump of routes contains all tables.
    pub fn set_strict_check(&self) -> io::Result<()> {
        set_option(self.fd.as_raw_fd(), libc::SOL_NETLINK, libc::NETLINK_GET_STRICT_CHK, &1i32)
    }
    /// Address of the socket, found in notifications about its changes.
    pub fn port(&self) -> u32 {
        self.port
    }
    /// Irregularities noticed since the last call, to be logged.
    pub fn take_warnings(&mut self) -> Vec<String> {
        std::mem::take(&mut self.warnings)
    }

    fn send(&mut self, req: &mut Request) -> Result<(), NlError> {
        self.seq = self.seq.wrapping_add(1);
        let data = req.finish(self.seq).ok_or(NlError::new(libc::EMSGSIZE))?;
        loop {
            // SAFETY: the buffer is live and its size is given.
            let r = unsafe { libc::send(self.fd.as_raw_fd(), data.as_ptr().cast(), data.len(), 0) };
            if r >= 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e.into());
            }
        }
    }

    /// Pass replies to the last request to `f` until it returns a result.
    fn replies<R>(&mut self, mut f: impl FnMut(&Msg<'_>) -> Option<R>) -> Result<R, NlError> {
        loop {
            let Some(len) = receive(self.fd.as_raw_fd(), &mut self.buf)? else {
                self.warnings.push("nl_get_reply: got truncated reply".into());
                self.buf.resize(self.buf.len() * 2, 0);
                return Err(NlError::new(libc::EMSGSIZE));
            };
            let mut msgs = Msgs::new(&self.buf[..len]);
            for m in &mut msgs {
                if m.seq != self.seq {
                    self.warnings.push(format!(
                        "nl_get_reply: Ignoring out of sequence netlink packet ({:x} != {:x})",
                        m.seq, self.seq
                    ));
                } else if let Some(r) = f(&m) {
                    return Ok(r);
                }
            }
            if msgs.remnant() > 0 {
                self.warnings.push(format!("nl_get_reply: Found packet remnant of size {}", msgs.remnant()));
            }
        }
    }

    /// Send a request and wait for its acknowledgement (`nl_exchange`).
    pub fn request(&mut self, mut req: Request) -> Result<(), NlError> {
        self.send(&mut req)?;
        self.replies(|m| (m.ty as i32 == libc::NLMSG_ERROR).then(|| ack_result(m)))?
    }

    /// Ask for one object; `parse` is called with the answer.
    pub fn get<R>(&mut self, mut req: Request, parse: impl Fn(&Msg<'_>) -> R) -> Result<R, NlError> {
        self.send(&mut req)?;
        self.replies(|m| {
            Some(match m.ty as i32 {
                libc::NLMSG_ERROR => Err(ack_result(m).err().unwrap_or(NlError::new(libc::ENOENT))),
                _ => Ok(parse(m)),
            })
        })?
    }

    /// Request a list of objects and pass them to `f` as they come. A routing
    /// table which does not exist yet is the same as an empty one.
    pub fn dump(&mut self, mut req: Request, mut f: impl FnMut(&Msg<'_>)) -> Result<(), DumpError> {
        let mut interrupted = false;
        let result = self.send(&mut req).and_then(|()| {
            self.replies(|m| {
                interrupted |= m.flags as i32 & libc::NLM_F_DUMP_INTR != 0;
                match m.ty as i32 {
                    libc::NLMSG_DONE => Some(done_result(m)),
                    libc::NLMSG_ERROR => Some(ack_result(m)),
                    _ => {
                        f(m);
                        None
                    }
                }
            })?
        });
        match result {
            Err(e) if e.errno != libc::ENOENT => return Err(DumpError::Failed(e)),
            _ => {}
        }
        if interrupted {
            Err(DumpError::Interrupted)
        } else {
            Ok(())
        }
    }
}

/// What a [`EventSocket`] has received.
#[derive(Debug)]
pub enum Events<'a> {
    /// Messages, usually a single one.
    Msgs(Msgs<'a>),
    /// Nothing is waiting.
    None,
    /// Some notifications were lost.
    Overrun,
    /// A message did not fit to the buffer.
    Truncated,
    Failed(io::Error),
}

/// Nonblocking socket receiving notifications about changes.
pub struct EventSocket {
    fd: OwnedFd,
    buf: Vec<u8>,
}

impl EventSocket {
    pub fn open() -> io::Result<EventSocket> {
        let fd = open_socket(libc::SOCK_NONBLOCK)?;
        bind(fd.as_raw_fd())?;
        Ok(EventSocket { fd, buf: vec![0; RX_SIZE] })
    }
    /// Subscribe to a multicast group, one of `RTNLGRP_*`.
    pub fn join(&self, group: u32) -> io::Result<()> {
        set_option(self.fd.as_raw_fd(), libc::SOL_NETLINK, libc::NETLINK_ADD_MEMBERSHIP, &group)
    }
    /// Size of the receive buffer in the kernel, above system limits.
    pub fn set_rx_buffer(&self, size: u32) -> io::Result<()> {
        set_option(self.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &size)
    }

    /// Do not receive notifications about changes of routes which were made
    /// through the socket with the given port. They would only fill the buffer
    /// during export of many routes.
    pub fn ignore_routes_from(&self, port: u32) -> io::Result<()> {
        // Loads from the packet convert from the network order, hence to_be().
        const LOAD_WORD: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
        const LOAD_HALF: u32 = libc::BPF_LD | libc::BPF_H | libc::BPF_ABS;
        const JUMP_EQ: u32 = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
        const RETURN: u32 = libc::BPF_RET | libc::BPF_K;
        let op = |code: u32, jt, jf, k| libc::sock_filter { code: code as u16, jt, jf, k };
        let mut prog = [
            op(LOAD_WORD, 0, 0, 12), // nlmsg_pid
            op(JUMP_EQ, 0, 3, port.to_be()),
            op(LOAD_HALF, 0, 0, 4), // nlmsg_type
            op(JUMP_EQ, 2, 0, libc::RTM_NEWROUTE.to_be() as u32),
            op(JUMP_EQ, 1, 0, libc::RTM_DELROUTE.to_be() as u32),
            op(RETURN, 0, 0, u32::MAX),
            op(RETURN, 0, 0, 0),
        ];
        let prog = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_mut_ptr() };
        set_option(self.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &prog)
    }

    pub fn receive(&mut self) -> Events<'_> {
        match receive(self.fd.as_raw_fd(), &mut self.buf) {
            Ok(Some(len)) => Events::Msgs(Msgs::new(&self.buf[..len])),
            Ok(None) => Events::Truncated,
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => Events::Overrun,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Events::None,
            Err(e) => Events::Failed(e),
        }
    }
}
impl AsRawFd for EventSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(flags: i32, data: &[u8]) -> Msg<'_> {
        Msg { ty: libc::NLMSG_ERROR as u16, flags: flags as u16, seq: 1, pid: 0, data }
    }

    #[test]
    fn acknowledgements() {
        let code = |e: i32| (-e).to_ne_bytes().to_vec();
        let mut d = code(0);
        d.extend([0; 16]);
        assert_eq!(ack_result(&msg(0, &d)), Ok(()));
        let e = ack_result(&msg(0, &[1, 2])).unwrap_err();
        assert_eq!((e.errno, e.to_string().as_str()), (libc::ENOBUFS, "Truncated error message received"));

        // Capped: header of the request only.
        let mut text = Request::new(0, 0, &[]);
        text.attr_str(NLMSGERR_ATTR_MSG, "Nexthop has invalid gateway");
        let text = text.finish(0).unwrap()[HEADER..].to_vec();
        let mut d = code(libc::EINVAL);
        d.extend([0; 16]);
        d.extend(&text);
        let e = ack_result(&msg(libc::NLM_F_CAPPED | libc::NLM_F_ACK_TLVS, &d)).unwrap_err();
        assert_eq!((e.errno, e.to_string().as_str()), (libc::EINVAL, "Nexthop has invalid gateway"));
        assert_eq!(ack_result(&msg(0, &d)).unwrap_err().to_string(), "Invalid argument");

        // With the whole request of 22 octets, padded.
        let mut d = code(libc::EINVAL);
        d.extend(22u32.to_ne_bytes());
        d.extend([0; 12 + 8]);
        d.extend(&text);
        let e = ack_result(&msg(libc::NLM_F_ACK_TLVS, &d)).unwrap_err();
        assert_eq!(e.msg.as_deref(), Some("Nexthop has invalid gateway"));
        // Nonsense length of the request.
        d[4..8].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(ack_result(&msg(libc::NLM_F_ACK_TLVS, &d)).unwrap_err().msg, None);
    }
}
