//! Sockets served by the main loop (`lib/socket.h`, `sysdep/unix/io.c`). The
//! part which waits for them and moves data is in [`sched`].
//!
//! For use in other threads, there are functions in [`bird_sys::sock`].

mod sched;

use crate::dump::Dump;
use crate::arena::Id;
use crate::evloop::Owner;
use crate::iface::Iface;
use crate::proto::{Proto, ProtoId};
use crate::Core;
use bird_lib::{Btime, IpAddr, NetAddr};
use bird_sys::sock::{self as sys, Endpoint, IfRef, SockKind, SockSpec, Unanswered};
use bird_sys::tcp_auth::{self, AoKeyIds, AoKeySpec};
use bird_sys::{errno_of, is_temporary};
use std::fmt::Write;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::rc::Rc;

pub(crate) use sched::Sched;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SkType {
    TcpPassive,
    /// Becomes `Tcp` when connected, which is reported by the `tx` hook.
    TcpActive,
    Tcp,
    Udp,
    Ip,
    /// Any descriptor of the caller. Hooks are called on readiness only, with
    /// no data and with no transfer done by the core. An error condition is
    /// passed to the `err` hook and does not disable the socket, as an overrun
    /// of a netlink socket is just temporary.
    Magic,
    UnixPassive,
    Unix,
}

pub use bird_sys::sock::{Af, RxInfo, SkError, SkFlags, SkResult};
pub use bird_sys::tcp_auth::{AoInfo, AoKeyInfo};

/// Priority for control traffic, suggested value of [`SockParams::priority`].
pub const SK_PRIORITY_CONTROL: i32 = 7;
/// Default DSCP (CS6) of packets of routing protocols.
pub const IP_PREC_INTERNET_CONTROL: u8 = 0xc0;

/// Key for TCP Authentication Option, RFC 5925.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AoKey {
    pub send_id: u8,
    pub recv_id: u8,
    pub key: Rc<[u8]>,
    pub algorithm: bird_lib::mac::MacAlg,
    /// Negative for deprecated keys.
    pub preference: i32,
}

impl AoKey {
    fn spec(&self) -> AoKeySpec {
        AoKeySpec {
            send_id: self.send_id,
            recv_id: self.recv_id,
            key: self.key.to_vec(),
            algorithm: self.algorithm,
        }
    }
    fn ids(&self) -> AoKeyIds {
        (self.send_id, self.recv_id)
    }
}

/// Called with received data. For stream sockets the data are everything not
/// consumed yet and the result says how many octets were consumed; the rest is
/// kept and passed again together with following data. A message longer than
/// the receive buffer thus ends by the error `EMSGSIZE`.
///
/// For datagrams the result is ignored. Data from raw IPv4 sockets are without
/// the IP header; packets with a malformed one are dropped.
pub type RxHook = Rc<dyn Fn(&mut Core, SockId, &[u8], &RxInfo) -> usize>;
/// Called when all data were sent after [`SkSend::Sleep`], when an active
/// connection is established and, for `Magic`, when writable.
pub type TxHook = Rc<dyn Fn(&mut Core, SockId)>;
/// Called with errno or zero on end of file. A stream socket is not usable any
/// more and the hook is expected to close it, except that sending is still
/// possible after end of file. Datagram, passive and `Magic` sockets continue to
/// work. A stream socket without this hook is closed.
pub type ErrHook = Rc<dyn Fn(&mut Core, SockId, i32)>;
/// Called for a passive socket with a new connection as the last argument. It
/// has the owner and options of the passive one, but no hooks: they have to be
/// set by [`Core::sk_set_hooks`]. Nothing is received until then.
pub type AcceptHook = Rc<dyn Fn(&mut Core, SockId, SockId)>;

#[derive(Clone, Default)]
pub struct SockHooks {
    /// `None` turns receiving off.
    pub rx: Option<RxHook>,
    pub tx: Option<TxHook>,
    pub err: Option<ErrHook>,
    pub accept: Option<AcceptHook>,
}

pub fn proto_rx<P: Proto>(
    pid: ProtoId,
    f: impl Fn(&mut P, &mut Core, SockId, &[u8], &RxInfo) -> usize + 'static,
) -> Option<RxHook> {
    Some(Rc::new(move |core: &mut Core, sk, data: &[u8], info: &RxInfo| {
        core.with_proto::<P, _>(pid, |p, core| f(p, core, sk, data, info)).unwrap_or(data.len())
    }))
}
pub fn proto_tx<P: Proto>(pid: ProtoId, f: impl Fn(&mut P, &mut Core, SockId) + 'static) -> Option<TxHook> {
    Some(Rc::new(move |core: &mut Core, sk| {
        core.with_proto::<P, _>(pid, |p, core| f(p, core, sk));
    }))
}
pub fn proto_err<P: Proto>(
    pid: ProtoId,
    f: impl Fn(&mut P, &mut Core, SockId, i32) + 'static,
) -> Option<ErrHook> {
    Some(Rc::new(move |core: &mut Core, sk, err| {
        core.with_proto::<P, _>(pid, |p, core| f(p, core, sk, err));
    }))
}

pub fn proto_accept<P: Proto>(
    pid: ProtoId,
    f: impl Fn(&mut P, &mut Core, SockId, SockId) + 'static,
) -> Option<AcceptHook> {
    Some(Rc::new(move |core: &mut Core, sk, new| {
        // Nobody else would close the connection.
        if core.with_proto::<P, _>(pid, |p, core| f(p, core, sk, new)).is_none() {
            core.sk_close(new);
        }
    }))
}

/// Everything needed to open a socket. Unspecified values have the defaults of
/// `sk_new`.
#[derive(Clone)]
pub struct SockParams {
    pub ty: SkType,
    /// Address family when it does not follow from the addresses.
    pub af: Option<Af>,
    pub saddr: IpAddr,
    pub daddr: IpAddr,
    pub sport: u16,
    /// Port, or the protocol number for `SkType::Ip`.
    pub dport: u16,
    pub tos: Option<u8>,
    pub priority: Option<i32>,
    pub ttl: Option<u8>,
    /// Least TTL of received packets for `TcpActive`, also of the first answer. For others, there is
    /// [`Core::sk_set_min_ttl`].
    pub min_ttl: Option<u8>,
    pub flags: SkFlags,
    pub iface: Option<Rc<Iface>>,
    pub vrf: Option<Rc<Iface>>,
    /// Size of the receive buffer, zero for a default one.
    pub rbsize: usize,
    /// Wanted size of the queue of received packets in the system, for protocols
    /// whose neighbors send many packets at once. The system may limit it.
    pub rx_queue: usize,
    /// Expected size of transmitted data; the buffer grows as needed.
    pub tbsize: usize,
    /// Serve before other sockets.
    pub fast_rx: bool,
    /// TCP-MD5 password for `TcpActive`.
    pub password: Option<Rc<str>>,
    /// TCP-AO keys for `TcpActive`.
    pub ao_keys: Vec<Rc<AoKey>>,
    /// Path for `UnixPassive`.
    pub path: Option<std::path::PathBuf>,
    /// Descriptor for `Magic` or an already connected socket. It stays with the
    /// caller for `Magic`, others belong to the new socket and are closed with it.
    pub fd: Option<i32>,
    pub hooks: SockHooks,
}

/// Queue of received packets for protocols whose neighbors send thousands of routes at once.
/// Packets which do not fit there are lost, and the same ones again after each period when
/// neighbors send at the same moments.
pub const RX_QUEUE: usize = 1 << 20;

impl SockParams {
    pub fn new(ty: SkType) -> SockParams {
        SockParams {
            ty,
            af: None,
            saddr: IpAddr::NONE,
            daddr: IpAddr::NONE,
            sport: 0,
            dport: 0,
            tos: None,
            priority: None,
            ttl: None,
            min_ttl: None,
            flags: SkFlags::empty(),
            iface: None,
            vrf: None,
            rbsize: 0,
            rx_queue: 0,
            tbsize: 0,
            fast_rx: false,
            password: None,
            ao_keys: vec![],
            path: None,
            fd: None,
            hooks: SockHooks::default(),
        }
    }
}

pub struct Sock {
    pub owner: Owner,
    /// Current parameters; `ty` changes from active to connected.
    pub par: SockParams,
    /// Number of the descriptor owned by `handle`.
    pub fd: i32,
    handle: OwnedFd,
    af: Af,
    /// Position in the order of creation.
    seq: u64,
    /// Received data not consumed by the hook yet. Everything is read into one buffer
    /// shared by all sockets, as there may be many of them and usually nothing is
    /// left.
    rbuf: Vec<u8>,
    /// Data to be passed to the `rx` hook again without waiting for more.
    rx_again: bool,
    rx_paused: bool,
    tbuf: Vec<u8>,
    /// Number of octets of `tbuf` sent already.
    tpos: usize,
    /// The `tx` hook has to be called when everything is sent.
    tx_wait: bool,
    /// Destination of a datagram waiting in `tbuf`.
    tdst: (IpAddr, u16),
    /// How the connection ended.
    end: End,
    /// Do not accept connections before this time.
    accept_after: Btime,
}
pub type SockId = Id<Sock>;

/// Longer buffers of sockets are released when they are not needed.
const BUFFER_KEPT: usize = 4096;

/// End of a stream.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum End {
    Open,
    /// The other side sends no more data.
    Eof,
    Failed,
}

/// Result of sending.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SkSend {
    /// Everything was passed to the kernel.
    Done,
    /// Data are buffered, the `tx` hook will be called when they are sent. Until
    /// that, a new datagram replaces the waiting one. A datagram is dropped when
    /// it cannot be sent at once and there is no `tx` hook.
    Sleep,
    /// The `err` hook was scheduled. It means the end of a stream, but datagram
    /// sockets are still usable.
    Error,
}

/// `sk_log_error`
pub fn sk_log_error(who: &str, err: &SkError) {
    crate::log_err!("{who}: Socket error: {err}");
}

impl SockParams {
    fn spec(&self, kind: SockKind, af: Af) -> SockSpec {
        let iface = |i: &Rc<Iface>| IfRef { name: i.name.clone(), index: i.index.get() };
        SockSpec {
            kind,
            af,
            saddr: self.saddr,
            daddr: self.daddr,
            sport: self.sport,
            dport: self.dport,
            tos: self.tos,
            priority: self.priority,
            ttl: self.ttl,
            min_ttl: self.min_ttl,
            flags: self.flags,
            iface: self.iface.as_ref().map(iface),
            vrf: self.vrf.as_ref().map(|v| v.name.clone()),
            rcvbuf: self.rbsize.max(self.rx_queue),
            password: self.password.as_deref().map(str::to_owned),
            ao_keys: self.ao_keys.iter().map(|k| k.spec()).collect(),
        }
    }
}

impl SkType {
    fn is_stream(self) -> bool {
        matches!(self, SkType::TcpActive | SkType::Tcp | SkType::Unix)
    }
    fn is_datagram(self) -> bool {
        matches!(self, SkType::Udp | SkType::Ip)
    }
    fn is_passive(self) -> bool {
        matches!(self, SkType::TcpPassive | SkType::UnixPassive)
    }
    /// Name used in dumps.
    fn name(self) -> &'static str {
        match self {
            SkType::TcpPassive => "TCP<",
            SkType::TcpActive => "TCP>",
            SkType::Tcp => "TCP",
            SkType::Udp => "UDP",
            SkType::Ip => "IP",
            SkType::Magic => "MAGIC",
            SkType::UnixPassive => "UNIX<",
            SkType::Unix => "UNIX",
        }
    }
}

impl Sock {
    fn borrow_fd(&self) -> BorrowedFd<'_> {
        self.handle.as_fd()
    }
    fn ifindex(&self) -> u32 {
        self.par.iface.as_ref().map_or(0, |i| i.index.get())
    }
    /// Index of the interface multicast needs.
    fn mcast_index(&self, what: &'static str) -> SkResult<u32> {
        match self.ifindex() {
            0 => Err(SkError { what, errno: libc::ENODEV }),
            i => Ok(i),
        }
    }
    fn endpoint(&self, addr: IpAddr, port: u16, iface: Option<&Rc<Iface>>) -> Endpoint {
        Endpoint::new(addr, port, iface.map_or_else(|| self.ifindex(), |i| i.index.get()))
    }
    fn rx_size(&self) -> usize {
        match self.par.rbsize {
            0 if self.par.ty.is_datagram() => 65536,
            0 => 4096,
            n => n,
        }
    }
    fn pending(&self) -> usize {
        self.tbuf.len() - self.tpos
    }
    fn reset_tx(&mut self) {
        self.tbuf.clear();
        // Transmission is not blocked often, but then there may be a lot of data.
        self.tbuf.shrink_to(BUFFER_KEPT);
        self.tpos = 0;
    }

    /// Send as much of the buffered stream as possible. Returns whether
    /// everything was sent.
    fn flush_stream(&mut self) -> Result<bool, i32> {
        while self.pending() > 0 {
            match sys::write(self.handle.as_fd(), &self.tbuf[self.tpos..]) {
                Ok(n) => self.tpos += n,
                Err(e) if is_temporary(&e) => return Ok(false),
                Err(e) => {
                    self.reset_tx();
                    // This is just a closed connection found when sending.
                    let errno = errno_of(&e);
                    return Err(if errno == libc::EPIPE { 0 } else { errno });
                }
            }
        }
        self.reset_tx();
        Ok(true)
    }

    fn send_datagram(&self, data: &[u8], (to, port): (IpAddr, u16)) -> std::io::Result<usize> {
        let source = self
            .par
            .flags
            .contains(SkFlags::PKTINFO)
            .then(|| Endpoint { addr: self.par.saddr, port: 0, scope: self.ifindex() });
        // The port of raw sockets is a protocol number and must not be used.
        let port = if self.par.ty == SkType::Ip { 0 } else { port };
        sys::send_datagram(self.borrow_fd(), self.af, data, &self.endpoint(to, port, None), source)
    }

    fn dump(&self, out: &mut Dump<'_>) {
        let opt = |v: Option<u8>| v.map_or(-1, i32::from);
        let p = &self.par;
        let _ = writeln!(
            out,
            "({}, ud=0x{:x}, sa={}, sp={}, da={}, dp={}, tos={}, ttl={}, if={})",
            p.ty.name(),
            self.fd,
            p.saddr,
            p.sport,
            p.daddr,
            p.dport,
            opt(p.tos),
            opt(p.ttl),
            p.iface.as_ref().map_or("none", |i| &i.name)
        );
    }
}

impl Core {
    /// Open a socket. A connection of `TcpActive` is finished later, as is the
    /// report of its failure.
    pub fn sk_open(&mut self, owner: Owner, mut par: SockParams) -> SkResult<SockId> {
        let af = par.af.unwrap_or_else(|| Af::of(par.saddr, par.daddr));
        let kind = match par.ty {
            _ if par.fd.is_some() => None,
            SkType::TcpPassive => Some(SockKind::TcpPassive),
            SkType::TcpActive => Some(SockKind::TcpActive),
            SkType::Udp => Some(SockKind::Udp),
            SkType::Ip => Some(SockKind::Ip(par.dport as u8)),
            SkType::UnixPassive => None,
            SkType::Magic | SkType::Tcp | SkType::Unix => {
                return Err(SkError { what: "socket", errno: libc::EINVAL })
            }
        };
        let handle = if let Some(kind) = kind {
            let mut spec = par.spec(kind, af);
            let opened = sys::open(&mut spec)?;
            par.flags = spec.flags;
            opened.warnings.iter().for_each(|w| crate::log_warn!("Socket error: {w}"));
            opened.fd
        } else if let Some(fd) = par.fd {
            let fd = if par.ty == SkType::Magic { sys::duplicate(fd)? } else { sys::adopt(fd)? };
            sys::set_nonblocking(fd.as_fd())?;
            fd
        } else {
            let path = par.path.as_ref().ok_or(SkError { what: "bind", errno: libc::EINVAL })?;
            bird_sys::unix::listen(path)?
        };
        Ok(self.sk_insert(owner, par, af, handle))
    }

    fn sk_insert(&mut self, owner: Owner, par: SockParams, af: Af, handle: OwnedFd) -> SockId {
        let seq = self.sched.new_seq();
        let id = self.socks.insert(Sock {
            owner,
            par,
            fd: handle.as_raw_fd(),
            handle,
            af,
            seq,
            rbuf: Vec::new(),
            rx_again: false,
            rx_paused: false,
            tbuf: Vec::new(),
            tpos: 0,
            tx_wait: false,
            tdst: (IpAddr::NONE, 0),
            end: End::Open,
            accept_after: Btime(0),
        });
        self.sched.add(seq, id);
        self.note_socket_owner(owner, id);
        id
    }

    /// Close and forget; a stale identifier is ignored (`rfree`).
    pub fn sk_close(&mut self, id: SockId) {
        if let Some(s) = self.socks.remove(id) {
            self.sched.remove(s.seq);
        }
    }

    /// Forget the socket, but keep its descriptor open for the caller, for example
    /// another thread. Buffered data are lost. `None` for a stale identifier.
    pub fn sk_detach(&mut self, id: SockId) -> Option<OwnedFd> {
        let s = self.socks.remove(id)?;
        self.sched.remove(s.seq);
        Some(s.handle)
    }

    /// Report an error of a sending operation after the current hook.
    fn sk_defer_error(&mut self, id: SockId, errno: i32) -> SkSend {
        self.defer(move |core| core.sk_report_error(id, errno));
        SkSend::Error
    }

    /// Send data, appending to those not sent yet for stream sockets.
    /// Datagrams go to the destination given by the parameters of the socket or
    /// the last [`Core::sk_send_to`]. Data given to `TcpActive` wait for the
    /// connection.
    pub fn sk_send(&mut self, id: SockId, data: &[u8]) -> SkSend {
        let Some(s) = self.socks.get_mut(id) else { return SkSend::Error };
        if s.par.ty.is_datagram() {
            let to = (s.par.daddr, s.par.dport);
            return self.sk_send_to(id, data, to.0, to.1);
        }
        if !s.par.ty.is_stream() || s.end == End::Failed {
            return SkSend::Error;
        }
        let mut rest = data;
        if s.pending() == 0 && s.par.ty != SkType::TcpActive {
            // The usual case, which needs no copying.
            while !rest.is_empty() {
                match sys::write(s.handle.as_fd(), rest) {
                    Ok(n) => rest = &rest[n..],
                    Err(e) if is_temporary(&e) => break,
                    Err(e) => {
                        let errno = errno_of(&e);
                        s.end = End::Failed;
                        return self.sk_defer_error(id, if errno == libc::EPIPE { 0 } else { errno });
                    }
                }
            }
            if rest.is_empty() {
                return SkSend::Done;
            }
        }
        // Do not let the sent part grow.
        if s.tpos > 0 && s.tpos >= s.pending() {
            s.tbuf.drain(..s.tpos);
            s.tpos = 0;
        }
        s.tbuf.reserve(rest.len().max(s.par.tbsize.saturating_sub(s.tbuf.len())));
        s.tbuf.extend_from_slice(rest);
        s.tx_wait = true;
        SkSend::Sleep
    }

    /// Send a datagram. Zero port means the last one used.
    pub fn sk_send_to(&mut self, id: SockId, data: &[u8], to: IpAddr, port: u16) -> SkSend {
        let Some(s) = self.socks.get_mut(id) else { return SkSend::Error };
        if !s.par.ty.is_datagram() {
            return SkSend::Error;
        }
        s.par.daddr = to;
        if port != 0 {
            s.par.dport = port;
        }
        let dst = (to, s.par.dport);
        s.reset_tx();
        s.tx_wait = false;
        match s.send_datagram(data, dst) {
            Ok(_) => SkSend::Done,
            Err(e) if is_temporary(&e) => {
                if s.par.hooks.tx.is_some() {
                    s.tbuf.extend_from_slice(data);
                    s.tdst = dst;
                    s.tx_wait = true;
                }
                SkSend::Sleep
            }
            Err(e) => self.sk_defer_error(id, errno_of(&e)),
        }
    }
    pub fn sk_tx_buffer_empty(&self, id: SockId) -> bool {
        self.sk_tx_pending(id) == 0
    }
    /// Octets waiting in the transmit buffer.
    pub fn sk_tx_pending(&self, id: SockId) -> usize {
        self.socks.get(id).map_or(0, |s| s.pending())
    }

    /// Whether a stream was not broken yet. End of file does not matter.
    pub fn sk_can_send(&self, id: SockId) -> bool {
        self.socks.get(id).is_some_and(|s| s.end != End::Failed)
    }

    /// Replace all hooks. Data received but not consumed are passed to the new
    /// `rx` hook.
    pub fn sk_set_hooks(&mut self, id: SockId, hooks: SockHooks) {
        if let Some(s) = self.socks.get_mut(id) {
            s.rx_again = !s.rbuf.is_empty();
            s.par.hooks = hooks;
        }
    }
    pub fn sk_set_owner(&mut self, id: SockId, owner: Owner) {
        if let Some(s) = self.socks.get_mut(id) {
            s.owner = owner;
            self.note_socket_owner(owner, id);
        }
    }
    /// Stop receiving for a while, or continue. Unconsumed data are passed to the
    /// `rx` hook again then.
    pub fn sk_pause_rx(&mut self, id: SockId, pause: bool) {
        if let Some(s) = self.socks.get_mut(id) {
            s.rx_again |= s.rx_paused && !pause && !s.rbuf.is_empty();
            s.rx_paused = pause;
        }
    }
    /// For the `rx` hook which leaves some data: pass them to it again after others had their
    /// turn, without waiting for more.
    pub fn sk_rx_later(&mut self, id: SockId) {
        if let Some(s) = self.socks.get_mut(id) {
            s.rx_again = true;
        }
    }
    /// Whether received data are waiting in the kernel (`sk_rx_ready`).
    pub fn sk_rx_ready(&self, id: SockId) -> bool {
        self.socks.get(id).is_some_and(|s| bird_sys::poll::readable(s.fd))
    }
    /// Whether nobody can receive what is sent.
    pub fn sk_is_hung_up(&self, id: SockId) -> bool {
        self.socks.get(id).is_some_and(|s| bird_sys::poll::hung_up(s.fd))
    }
    /// Change the size of the receive buffer; data in it are kept.
    pub fn sk_set_rbsize(&mut self, id: SockId, size: usize) {
        let Some(s) = self.socks.get_mut(id) else { return };
        if s.par.rbsize == size {
            return;
        }
        s.par.rbsize = size;
        if s.par.ty.is_datagram() {
            if let Err(e) = sys::set_min_rcvbuf(s.borrow_fd(), size) {
                crate::log_warn!("Socket error: {e}");
            }
        }
    }
    pub fn sk_set_tbsize(&mut self, id: SockId, size: usize) {
        if let Some(s) = self.socks.get_mut(id) {
            s.par.tbsize = size;
        }
    }
    pub fn sk_is_ipv4(&self, id: SockId) -> bool {
        self.socks.get(id).is_some_and(|s| s.af == Af::Ip4)
    }

    /// The socket for an operation which may fail anyway.
    fn sk_get(&self, id: SockId) -> SkResult<&Sock> {
        self.socks.get(id).ok_or(SkError { what: "socket", errno: libc::EBADF })
    }

    /// Prepare sending of multicast packets. The socket must have an interface
    /// and a TTL.
    pub fn sk_setup_multicast(&mut self, id: SockId) -> SkResult {
        let s = self.sk_get(id)?;
        let index = s.mcast_index("IP_MULTICAST_IF")?;
        sys::setup_multicast(s.borrow_fd(), s.af, index, s.par.ttl.unwrap_or(1))
    }
    pub fn sk_setup_broadcast(&mut self, id: SockId) -> SkResult {
        sys::setup_broadcast(self.sk_get(id)?.borrow_fd())
    }
    pub fn sk_join_group(&mut self, id: SockId, group: IpAddr) -> SkResult {
        let s = self.sk_get(id)?;
        sys::join_group(s.borrow_fd(), s.af, s.mcast_index("IP_ADD_MEMBERSHIP")?, group)
    }
    pub fn sk_leave_group(&mut self, id: SockId, group: IpAddr) -> SkResult {
        let s = self.sk_get(id)?;
        sys::leave_group(s.borrow_fd(), s.af, s.mcast_index("IP_DROP_MEMBERSHIP")?, group)
    }
    pub fn sk_set_ttl(&mut self, id: SockId, ttl: u8) -> SkResult {
        let s = self.socks.get_mut(id).ok_or(SkError { what: "socket", errno: libc::EBADF })?;
        s.par.ttl = Some(ttl);
        sys::set_ttl(s.borrow_fd(), s.af, ttl)
    }
    pub fn sk_set_min_ttl(&mut self, id: SockId, ttl: u8) -> SkResult {
        let s = self.sk_get(id)?;
        sys::set_min_ttl(s.borrow_fd(), s.af, ttl)
    }
    /// What TCP knows about data of ours which the other side has not acknowledged.
    pub fn sk_unanswered(&self, id: SockId) -> SkResult<Unanswered> {
        sys::unanswered(self.sk_get(id)?.borrow_fd())
    }
    /// End a stream in our direction. Everything has to be sent before, see [`Core::sk_tx_buffer_empty`].
    pub fn sk_shutdown(&self, id: SockId) -> SkResult {
        sys::shutdown(self.sk_get(id)?.borrow_fd())
    }
    /// Let TCP send at once what it could not send before, because a route is there now.
    pub fn sk_push(&self, id: SockId) -> SkResult {
        sys::push(self.sk_get(id)?.borrow_fd())
    }
    /// Set or, with `None`, remove a TCP-MD5 key (`sk_set_md5_auth`) for an
    /// address or a prefix. For a connection to be opened, it is enough to set
    /// [`SockParams::password`].
    pub fn sk_set_md5(
        &mut self,
        id: SockId,
        remote: IpAddr,
        pxlen: Option<u8>,
        iface: Option<&Rc<Iface>>,
        password: Option<&str>,
    ) -> SkResult {
        let s = self.sk_get(id)?;
        tcp_auth::set_md5(s.borrow_fd(), s.af, s.endpoint(remote, 0, iface), pxlen, password)
    }
    pub fn sk_get_ao_info(&self, id: SockId) -> SkResult<AoInfo> {
        tcp_auth::get_ao_info(self.sk_get(id)?.borrow_fd())
    }
    /// Add a key for peers in a prefix, which is needed for listening sockets
    /// with several peers.
    #[allow(clippy::too_many_arguments)]
    pub fn sk_add_ao_key(
        &mut self,
        id: SockId,
        prefix: IpAddr,
        pxlen: u8,
        iface: Option<&Rc<Iface>>,
        key: &AoKey,
        current: bool,
        rnext: bool,
    ) -> SkResult {
        let s = self.sk_get(id)?;
        let prefix = s.endpoint(prefix, 0, iface);
        tcp_auth::add_ao_key(s.borrow_fd(), s.af, prefix, Some(pxlen), &key.spec(), current, rnext)
    }
    /// Remove a key and optionally set keys which will be used instead of it.
    /// Accepted sockets have the same prefix as the listening one.
    #[allow(clippy::too_many_arguments)]
    pub fn sk_delete_ao_key(
        &mut self,
        id: SockId,
        prefix: IpAddr,
        pxlen: u8,
        iface: Option<&Rc<Iface>>,
        key: &AoKey,
        current: Option<&AoKey>,
        rnext: Option<&AoKey>,
    ) -> SkResult {
        let s = self.sk_get(id)?;
        let prefix = s.endpoint(prefix, 0, iface);
        let (cur, rnext) = (current.map(AoKey::ids), rnext.map(AoKey::ids));
        tcp_auth::delete_ao_key(s.borrow_fd(), s.af, prefix, Some(pxlen), key.ids(), cur, rnext)
    }
    pub fn sk_set_rnext_ao_key(&mut self, id: SockId, key: &AoKey) -> SkResult {
        tcp_auth::set_rnext_ao_key(self.sk_get(id)?.borrow_fd(), key.ids())
    }
    /// Compare keys installed in the kernel with expected ones, logging
    /// differences and errors (`sk_check_ao_keys`). Keys of an accepted socket
    /// are copied from the listening one, whose keys may have changed since the
    /// connection was made.
    pub fn sk_check_ao_keys(&self, id: SockId, keys: &[Rc<AoKey>], name: &str) -> SkResult<bool> {
        let found = tcp_auth::get_ao_keys(self.sk_get(id)?.borrow_fd())
            .inspect_err(|e| sk_log_error(name, e))?;
        let mut missing: Vec<&AoKey> = keys.iter().map(|k| &**k).collect();
        let mut ok = true;
        for f in &found {
            match missing.iter().position(|k| k.ids() == (f.send_id, f.recv_id)) {
                Some(i) => drop(missing.remove(i)),
                None => {
                    let (s, r) = (f.send_id, f.recv_id);
                    crate::log_warn!("{name}: Unexpected TCP-AO key {s}/{r} found on socket");
                    ok = false;
                }
            }
        }
        for k in &missing {
            let (s, r) = k.ids();
            crate::log_warn!("{name}: Expected TCP-AO key {s}/{r} not found on socket");
        }
        Ok(ok && missing.is_empty())
    }
    /// Let the kernel verify and fill the checksum at `offset` of packets of a
    /// raw IPv6 socket. Not needed for ICMPv6.
    pub fn sk_set_ipv6_checksum(&mut self, id: SockId, offset: i32) -> SkResult {
        sys::set_ipv6_checksum(self.sk_get(id)?.borrow_fd(), offset)
    }
    /// Receive only the two given ICMPv6 types.
    pub fn sk_set_icmp6_filter(&mut self, id: SockId, t1: u8, t2: u8) -> SkResult {
        sys::set_icmp6_filter(self.sk_get(id)?.borrow_fd(), &[t1, t2])
    }
    /// Local address and port of a connected or bound socket.
    pub fn sk_local_addr(&self, id: SockId) -> (IpAddr, u16) {
        match self.sk_get(id).map(|s| sys::local_addr(s.borrow_fd())) {
            Ok(Ok(e)) => (e.addr, e.port),
            _ => (IpAddr::NONE, 0),
        }
    }

    /// Text for `dump sockets` (`sk_dump_all`).
    pub fn sk_dump_all(&self, out: &mut Dump<'_>) {
        *out += "Open sockets:\n";
        for (_, id) in self.sched.iter() {
            if let Some(s) = self.socks.get(id) {
                let _ = write!(out, "{id:?} ");
                s.dump(out);
            }
        }
        *out += "\n";
    }

    /// Text for `dump ao keys` (`sk_dump_ao_all`). It contains secrets.
    pub fn sk_dump_ao_all(&self, out: &mut Dump<'_>) {
        *out += "TCP-AO sockets:\n";
        for (_, id) in self.sched.iter() {
            let Some(s) = self.socks.get(id) else { continue };
            // Skip sockets which do not use it.
            let Ok(info) = tcp_auth::get_ao_info(s.borrow_fd()) else { continue };
            let _ = write!(out, "\n{id:?} ");
            s.dump(out);
            let key = |k: Option<u8>| k.map_or(-1, i32::from);
            let _ = writeln!(
                out,
                "TCP-AO on socket fd {}: current key {}, rnext key {}, good packets {}, bad packets {}",
                s.fd,
                key(info.current_key),
                key(info.rnext_key),
                info.pkt_good,
                info.pkt_bad
            );
            match tcp_auth::get_ao_keys(s.borrow_fd()) {
                Ok(keys) => dump_ao_keys(s.fd, &keys, out),
                Err(e) => drop(writeln!(out, "Socket error: {e}")),
            }
        }
    }
}

fn dump_ao_keys(fd: i32, keys: &[AoKeyInfo], out: &mut Dump<'_>) {
    let _ = writeln!(out, "TCP-AO on socket fd {fd} has {} keys", keys.len());
    for k in keys {
        let secret: Vec<_> = k.key.iter().map(|b| format!("{b:02x}")).collect();
        let _ = writeln!(
            out,
            "Key {}/{} for {}: {}{}algo {}, secret {}",
            k.send_id,
            k.recv_id,
            NetAddr::from_ipa(k.prefix, k.pxlen),
            if k.is_current { "current, " } else { "" },
            if k.is_rnext { "rnext, " } else { "" },
            k.algorithm,
            secret.join(":")
        );
    }
}
