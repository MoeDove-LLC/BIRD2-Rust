//! Netlink sockets: requests, dumps and notifications.

use super::msg::{align, get_u32, Attrs, Msg, Msgs, Request, HEADER};
use super::route::{RTM_DELNEXTHOP, RTM_NEWNEXTHOP};
use crate::sock::get_int;
use smallvec::SmallVec;
use std::fmt;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};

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
        Some(0) => Ok(()),
        None if m.data.is_empty() => Ok(()),
        _ => Err(NlError::new(libc::EPROTO)),
    }
}

struct Dump {
    interrupted: bool,
    missing_is_empty: bool,
}

impl Dump {
    fn reply(&mut self, m: &Msg<'_>, f: &mut impl FnMut(&Msg<'_>)) -> Option<Result<(), DumpError>> {
        self.interrupted |= m.flags as i32 & libc::NLM_F_DUMP_INTR != 0;
        let result = match m.ty as i32 {
            libc::NLMSG_DONE => done_result(m),
            // A positive ACK only confirms receipt of the request.
            libc::NLMSG_ERROR => Err(ack_result(m).err()?),
            libc::NLMSG_OVERRUN => Err(NlError::new(libc::ENOBUFS)),
            libc::NLMSG_NOOP => return None,
            _ => {
                self.missing_is_empty = false;
                f(m);
                return None;
            }
        };
        if let Err(e) = result {
            if !(self.missing_is_empty && e.errno == libc::ENOENT) {
                return Some(Err(DumpError::Failed(e)));
            }
        }
        Some(if self.interrupted { Err(DumpError::Interrupted) } else { Ok(()) })
    }
}

/// Requests which the kernel gets at once. It is much cheaper than to send one after
/// another and to wait for every answer.
#[derive(Default)]
pub struct Batch {
    buf: Vec<u8>,
    /// Beginnings of messages.
    starts: Vec<usize>,
}
impl Batch {
    pub fn len(&self) -> usize {
        self.starts.len()
    }
    pub fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }
    /// Octets of all messages.
    pub fn size(&self) -> usize {
        self.buf.len()
    }
    /// Append a request, unless it cannot be expressed.
    pub fn push(&mut self, mut req: Request) -> Result<(), NlError> {
        let data = req.finish(0).ok_or(NlError::new(libc::EMSGSIZE))?;
        self.starts.push(self.buf.len());
        self.buf.extend_from_slice(data);
        self.buf.resize(align(self.buf.len()), 0);
        Ok(())
    }
    /// Each result must come from the kernel, including successful writes.
    fn finish(&mut self, seq: u32) {
        const ACK: u16 = libc::NLM_F_ACK as u16;
        for (i, start) in self.starts.iter().enumerate() {
            let head = &mut self.buf[*start..*start + HEADER];
            let flags = u16::from_ne_bytes([head[6], head[7]]);
            head[6..8].copy_from_slice(&(flags | ACK).to_ne_bytes());
            head[8..12].copy_from_slice(&seq.wrapping_add(i as u32).to_ne_bytes());
        }
    }
    fn clear(&mut self) {
        self.buf.clear();
        self.starts.clear();
    }
}

/// Keep acknowledgements small enough for the default receive buffer.
const ACK_WINDOW: usize = 64;

type Ack = Option<Result<(), NlError>>;

/// Each synchronous batch has a consecutive range of sequence numbers. A
/// late message or an ACK for the last request cannot fill in a missing one.
fn note_acks(first: u32, replies: &mut [Ack], data: &[u8]) -> Result<(), NlError> {
    let mut msgs = Msgs::new(data);
    for m in &mut msgs {
        let i = m.seq.wrapping_sub(first) as usize;
        if m.ty as i32 == libc::NLMSG_ERROR {
            if let Some(slot) = replies.get_mut(i) {
                *slot = Some(ack_result(&m));
            }
        }
    }
    if msgs.remnant() == 0 {
        Ok(())
    } else {
        Err(NlError::new(libc::EMSGSIZE))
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
        self.send_data(req.finish(self.seq).ok_or(NlError::new(libc::EMSGSIZE))?)
    }
    fn send_data(&self, data: &[u8]) -> Result<(), NlError> {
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
            let mut reply = None;
            for m in &mut msgs {
                if m.seq != self.seq {
                    self.warnings.push(format!(
                        "nl_get_reply: Ignoring out of sequence netlink packet ({:x} != {:x})",
                        m.seq, self.seq
                    ));
                } else if reply.is_none() {
                    reply = f(&m);
                } else {
                    return Err(NlError::new(libc::EPROTO));
                }
            }
            if msgs.remnant() > 0 {
                self.warnings.push(format!("nl_get_reply: Found packet remnant of size {}", msgs.remnant()));
                return Err(NlError::new(libc::EMSGSIZE));
            }
            if let Some(r) = reply {
                return Ok(r);
            }
        }
    }

    /// Send a request and wait for its acknowledgement (`nl_exchange`).
    pub fn request(&mut self, mut req: Request) -> Result<(), NlError> {
        self.send(&mut req)?;
        self.replies(|m| (m.ty as i32 == libc::NLMSG_ERROR).then(|| ack_result(m)))?
    }

    /// Send all requests of a batch, which is empty then. Returns errors with positions of
    /// the requests, in their order. The kernel does the others even if some fail.
    pub fn request_all(&mut self, batch: &mut Batch) -> Vec<(usize, NlError)> {
        let count = batch.len();
        if count == 0 {
            return vec![];
        }
        let first = self.seq.wrapping_add(1);
        batch.finish(first);
        self.seq = first.wrapping_add(count as u32 - 1);
        let mut errors = vec![];
        for start in (0..count).step_by(ACK_WINDOW) {
            let stop = count.min(start + ACK_WINDOW);
            let end = batch.starts.get(stop).copied().unwrap_or(batch.buf.len());
            let data = &batch.buf[batch.starts[start]..end];
            let mut replies: [Ack; ACK_WINDOW] = std::array::from_fn(|_| None);
            let replies = &mut replies[..stop - start];
            let seq = first.wrapping_add(start as u32);
            let result = self.send_data(data).and_then(|()| self.batch_replies(seq, replies));
            let missing = result.err().unwrap_or_else(|| NlError::new(libc::ENOMSG));
            for (i, reply) in replies.iter_mut().enumerate() {
                if let Err(e) = reply.take().unwrap_or_else(|| Err(missing.clone())) {
                    errors.push((start + i, e));
                }
            }
        }
        batch.clear();
        errors
    }
    fn batch_replies(&mut self, first: u32, replies: &mut [Ack]) -> Result<(), NlError> {
        while replies.last().is_some_and(Option::is_none) {
            let Some(len) = receive(self.fd.as_raw_fd(), &mut self.buf)? else {
                self.warnings.push("nl_get_reply: got truncated reply".into());
                self.buf.resize(self.buf.len() * 2, 0);
                return Err(NlError::new(libc::EMSGSIZE));
            };
            note_acks(first, replies, &self.buf[..len])?;
        }
        Ok(())
    }

    /// Ask for one object; `parse` is called with the answer.
    pub fn get<R>(&mut self, mut req: Request, parse: impl Fn(&Msg<'_>) -> R) -> Result<R, NlError> {
        self.send(&mut req)?;
        self.replies(|m| {
            Some(match m.ty as i32 {
                libc::NLMSG_ERROR => Err(ack_result(m).err().unwrap_or(NlError::new(libc::EPROTO))),
                _ => Ok(parse(m)),
            })
        })?
    }

    /// Request a list of objects and pass them to `f` as they come. A routing
    /// table which does not exist yet is the same as an empty one.
    pub fn dump(&mut self, mut req: Request, mut f: impl FnMut(&Msg<'_>)) -> Result<(), DumpError> {
        self.send(&mut req).map_err(DumpError::Failed)?;
        let mut dump = Dump { interrupted: false, missing_is_empty: req.missing_is_empty };
        self.replies(|m| dump.reply(m, &mut f)).map_err(DumpError::Failed)?
    }
}

/// Notifications received by one call of the system
const DATAGRAMS: usize = 8;

/// What a [`EventSocket`] has received.
#[derive(Debug)]
pub enum Events<'a> {
    Msgs(Datagrams<'a>),
    /// Nothing is waiting.
    None,
    /// Some notifications were lost.
    Overrun,
    Failed(io::Error),
}

/// Messages of several datagrams, usually one in each.
#[derive(Debug)]
pub struct Datagrams<'a> {
    /// Received data, and where the messages of the current datagram are.
    list: SmallVec<[&'a [u8]; DATAGRAMS]>,
    next: usize,
    current: Msgs<'a>,
    is_full: bool,
    /// The number of messages which did not fit to the buffer
    pub truncated: usize,
    /// Octets of broken datagrams passed so far
    pub remnant: usize,
}
impl Datagrams<'_> {
    /// There may be more of them in the socket.
    pub fn is_full(&self) -> bool {
        self.is_full
    }
}
impl<'a> Iterator for Datagrams<'a> {
    type Item = Msg<'a>;
    fn next(&mut self) -> Option<Msg<'a>> {
        loop {
            if let Some(m) = self.current.next() {
                return Some(m);
            }
            self.remnant += self.current.remnant();
            self.current = Msgs::new(self.list.get(self.next)?);
            self.next += 1;
        }
    }
}

/// Nonblocking socket receiving notifications about changes.
pub struct EventSocket {
    fd: OwnedFd,
    /// Place for all datagrams. It is never read before it was written, so only what was
    /// received at some time occupies memory.
    buf: Vec<u8>,
}

impl EventSocket {
    pub fn open() -> io::Result<EventSocket> {
        let fd = open_socket(libc::SOCK_NONBLOCK)?;
        bind(fd.as_raw_fd())?;
        Ok(EventSocket { fd, buf: Vec::with_capacity(DATAGRAMS * RX_SIZE) })
    }
    /// Subscribe to a multicast group, one of `RTNLGRP_*`.
    pub fn join(&self, group: u32) -> io::Result<()> {
        set_option(self.fd.as_raw_fd(), libc::SOL_NETLINK, libc::NETLINK_ADD_MEMBERSHIP, &group)
    }
    /// Set the size of the receive buffer, above system limits if the process is allowed to.
    /// Fails when the buffer is smaller than wanted.
    pub fn set_rx_buffer(&self, size: u32) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        set_option(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &size).or_else(|e| {
            // The root of a user namespace has just the usual means.
            set_option(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &size)?;
            let got = get_int(self.fd.as_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, "SO_RCVBUF");
            // The system doubles the value to have place for its structures.
            let is_enough = got.is_ok_and(|got| got as u32 / 2 >= size);
            if is_enough { Ok(()) } else { Err(e) }
        })
    }

    /// Do not receive notifications about changes which were made by this daemon. They would
    /// only fill the buffer during many changes and wake up the daemon. These are routes and next
    /// hop objects changed through the socket with the given port, and externally learned
    /// forwarding database entries. Other writers can use the same route protocol.
    /// Neighbors which are not in the database of a bridge are left out too.
    pub fn ignore_own_changes(&self, port: u32) -> io::Result<()> {
        // Loads from the packet convert from the network order, hence to_be().
        const LOAD_WORD: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
        const LOAD_HALF: u32 = libc::BPF_LD | libc::BPF_H | libc::BPF_ABS;
        const LOAD_BYTE: u32 = libc::BPF_LD | libc::BPF_B | libc::BPF_ABS;
        const JUMP_EQ: u32 = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
        const JUMP_SET: u32 = libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K;
        const RETURN: u32 = libc::BPF_RET | libc::BPF_K;
        let op = |code: u32, jt, jf, k| libc::sock_filter { code: code as u16, jt, jf, k };
        let is = |ty: u16, jt| op(JUMP_EQ, jt, 0, ty.to_be().into());
        let mut prog = [
            op(LOAD_HALF, 0, 0, 4), // nlmsg_type
            is(libc::RTM_NEWROUTE, 6),
            is(libc::RTM_DELROUTE, 5),
            is(RTM_NEWNEXTHOP, 4),
            is(RTM_DELNEXTHOP, 3),
            is(libc::RTM_NEWNEIGH, 4),
            is(libc::RTM_DELNEIGH, 3),
            op(RETURN, 0, 0, u32::MAX),
            op(LOAD_WORD, 0, 0, 12), // nlmsg_pid
            op(JUMP_EQ, 4, 5, port.to_be()),
            op(LOAD_BYTE, 0, 0, HEADER as u32), // ndm_family
            op(JUMP_EQ, 0, 2, libc::AF_BRIDGE as u32),
            op(LOAD_BYTE, 0, 0, HEADER as u32 + 10), // ndm_flags
            op(JUMP_SET, 0, 1, (libc::NTF_SELF | libc::NTF_EXT_LEARNED).into()),
            op(RETURN, 0, 0, 0),
            op(RETURN, 0, 0, u32::MAX),
        ];
        let prog = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_mut_ptr() };
        set_option(self.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &prog)
    }

    /// Receive what is waiting, up to a limit.
    pub fn receive(&mut self) -> Events<'_> {
        match self.receive_datagrams() {
            Ok(d) => Events::Msgs(d),
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => Events::Overrun,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Events::None,
            Err(e) => Events::Failed(e),
        }
    }
    fn receive_datagrams(&mut self) -> io::Result<Datagrams<'_>> {
        let start = self.buf.as_mut_ptr();
        // SAFETY: zeros are valid for all of these plain structures.
        let mut names: [libc::sockaddr_nl; DATAGRAMS] = unsafe { std::mem::zeroed() };
        // SAFETY: the same
        let mut headers: [libc::mmsghdr; DATAGRAMS] = unsafe { std::mem::zeroed() };
        let mut places: [libc::iovec; DATAGRAMS] = std::array::from_fn(|i| libc::iovec {
            // SAFETY: the buffer has the capacity for all of them.
            iov_base: unsafe { start.add(i * RX_SIZE) }.cast(),
            iov_len: RX_SIZE,
        });
        for ((h, name), place) in headers.iter_mut().zip(&mut names).zip(&mut places) {
            h.msg_hdr.msg_name = (&raw mut *name).cast();
            h.msg_hdr.msg_namelen = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            h.msg_hdr.msg_iov = place;
            h.msg_hdr.msg_iovlen = 1;
        }
        let fd = self.fd.as_raw_fd();
        let count = loop {
            // SAFETY: headers point to live names and to parts of the buffer with the given
            // sizes.
            let r = unsafe { libc::recvmmsg(fd, headers.as_mut_ptr(), DATAGRAMS as _, 0, std::ptr::null_mut()) };
            if r >= 0 {
                break r;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        };
        let received = &headers[..count as usize];
        let mut truncated = 0;
        let mut list = SmallVec::new();
        // Only the kernel is trusted.
        for (i, h) in received.iter().enumerate().filter(|(i, _)| names[*i].nl_pid == 0) {
            if h.msg_hdr.msg_flags & libc::MSG_TRUNC != 0 {
                truncated += 1;
            } else {
                // SAFETY: the system has written so many octets there, and the buffer is not
                // changed as long as it is borrowed.
                list.push(unsafe { std::slice::from_raw_parts(start.add(i * RX_SIZE), h.msg_len as usize) });
            }
        }
        let is_full = received.len() == DATAGRAMS;
        Ok(Datagrams { list, next: 0, current: Msgs::new(&[]), is_full, truncated, remnant: 0 })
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
    fn batch_requests_each_ack() {
        let mut batch = Batch::default();
        for _ in 0..3 {
            batch.push(Request::new(libc::RTM_NEWROUTE, 0, &[])).unwrap();
        }
        batch.finish(u32::MAX);
        let acks = Msgs::new(&batch.buf)
            .filter(|m| m.flags as i32 & libc::NLM_F_ACK != 0)
            .map(|m| m.seq)
            .collect::<Vec<_>>();
        assert_eq!(acks, [u32::MAX, 0, 1]);

        let mut replies = [None, None, None];
        let mut ack = |seq, code: i32| {
            let mut r = Request::new(libc::NLMSG_ERROR as u16, 0, &(-code).to_ne_bytes());
            note_acks(u32::MAX, &mut replies, r.finish(seq).unwrap()).unwrap();
        };
        ack(u32::MAX - 1, 0);
        ack(0, libc::EEXIST);
        ack(1, 0);
        assert_eq!(replies, [None, Some(Err(NlError::new(libc::EEXIST))), Some(Ok(()))]);
    }

    #[test]
    fn dump_completion() {
        let mut discard = |_: &Msg<'_>| {};
        let mut dump = Dump { interrupted: false, missing_is_empty: false };
        let ack = msg(0, &[0; 4]);
        let done = Msg { ty: libc::NLMSG_DONE as u16, ..ack };
        let interrupted = libc::NLM_F_DUMP_INTR as u16;
        assert_eq!(dump.reply(&ack, &mut discard), None);
        assert_eq!(
            dump.reply(&Msg { flags: interrupted, ..done }, &mut discard),
            Some(Err(DumpError::Interrupted))
        );
        let row = Msg { ty: libc::RTM_NEWROUTE, flags: interrupted, ..ack };
        let errno = (-libc::ENOENT).to_ne_bytes();
        let missing = msg(0, &errno);
        for (specific, with_row) in [(false, false), (true, false), (true, true)] {
            let mut dump = Dump { interrupted: false, missing_is_empty: specific };
            if with_row {
                assert_eq!(dump.reply(&row, &mut discard), None);
            }
            let result = dump.reply(&missing, &mut discard).unwrap();
            assert_eq!(result.is_ok(), specific && !with_row);
        }
        let mut dump = Dump { interrupted: false, missing_is_empty: false };
        assert_eq!(dump.reply(&row, &mut discard), None);
        assert_eq!(dump.reply(&done, &mut discard), Some(Err(DumpError::Interrupted)));
    }

    #[test]
    fn dump_status() {
        for data in [&[0; 3][..], &[1, 0, 0, 0]] {
            assert!(done_result(&msg(0, data)).is_err());
        }
        assert!(done_result(&msg(0, &[])).is_ok());
        assert!(done_result(&msg(0, &0i32.to_ne_bytes())).is_ok());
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
