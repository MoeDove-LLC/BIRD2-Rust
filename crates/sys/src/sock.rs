//! IP sockets (`sysdep/linux/sysio.h` and the related parts of
//! `sysdep/unix/io.c`). Usable from any thread; sockets served by the main
//! loop are in `bird_core::sock`, which is built on this module.

use crate::proc::max_files;
use crate::random::random_upto;
use crate::tcp_auth::{add_ao_key, set_md5, AoKeySpec};
use crate::{check, errno, errno_of};
use bird_lib::{Btime, Ip4, Ip6, IpAddr};
use std::io;
use std::mem::{size_of, zeroed};
use std::ops::RangeInclusive;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

/// Connections which may wait until they are accepted. The kernel ignores further ones, and their
/// next attempts come after a second or later, which matters when hundreds of neighbors
/// connect at once.
const BACKLOG: i32 = 1024;

/// Failure of a socket operation: what failed and errno, zero when the text
/// says everything. Printed as `%s%#m`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkError {
    pub what: &'static str,
    pub errno: i32,
}

impl SkError {
    /// Error of the last system call.
    pub(crate) fn last(what: &'static str) -> SkError {
        SkError { what, errno: errno() }
    }
    pub const fn msg(what: &'static str) -> SkError {
        SkError { what, errno: 0 }
    }
    pub fn io(what: &'static str, e: &io::Error) -> SkError {
        SkError { what, errno: errno_of(e) }
    }
}

impl std::fmt::Display for SkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.what)?;
        if self.errno != 0 {
            write!(f, ": {}", crate::strerror(self.errno))?;
        }
        Ok(())
    }
}
impl std::error::Error for SkError {}
pub type SkResult<T = ()> = Result<T, SkError>;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Af {
    Ip4,
    Ip6,
}

impl Af {
    /// Family following from the addresses of a socket. Unspecified addresses
    /// mean IPv6, as in BIRD.
    pub fn of(a: IpAddr, b: IpAddr) -> Af {
        if a.is_ip4() || b.is_ip4() {
            Af::Ip4
        } else {
            Af::Ip6
        }
    }
    /// Can the address, possibly an unspecified one, be used in this family?
    pub fn accepts(self, a: IpAddr) -> bool {
        a.is_zero() || a.is_ip4() == (self == Af::Ip4)
    }
    pub(crate) fn raw(self) -> libc::c_int {
        match self {
            Af::Ip4 => libc::AF_INET,
            Af::Ip6 => libc::AF_INET6,
        }
    }
    fn level(self) -> libc::c_int {
        match self {
            Af::Ip4 => libc::SOL_IP,
            Af::Ip6 => libc::SOL_IPV6,
        }
    }
}

bitflags::bitflags! {
    /// `SKF_*`
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct SkFlags: u32 {
        /// Kept for compatibility, IPv6 sockets never accept IPv4.
        const V6ONLY = 0x02;
        /// Report local address and interface of received datagrams.
        const LADDR_RX = 0x04;
        /// Report TTL of received datagrams.
        const TTL_RX = 0x08;
        /// Bind a datagram socket to the source address.
        const BIND = 0x10;
        /// Prefer a port from the dynamic range of IANA, 49152-65535, when a
        /// datagram socket without a source port is bound. Linux by itself uses
        /// a different range.
        const HIGH_PORT = 0x20;
        const FREEBIND = 0x40;
        /// Connect a datagram socket.
        const CONNECT = 0x80;
        /// Set the source address of every datagram. Implied by a source
        /// address without `BIND`.
        const PKTINFO = 0x800;
        /// Accept UDP datagrams without a checksum over IPv6.
        const UDP6_NO_CSUM_RX = 0x1000;
        /// A raw IPv4 socket also gets packets for others which this router would forward when they have
        /// the option router alert (RFC 2113). They are not forwarded then.
        const ROUTER_ALERT = 0x2000;
        /// Packets given to a raw IPv4 socket have an IP header already. They are sent to the given address as
        /// the next hop, which need not be their destination.
        const HDRINCL = 0x4000;
    }
}

/// Addresses of a received datagram.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RxInfo {
    pub faddr: IpAddr,
    pub fport: u16,
    /// Valid with [`SkFlags::LADDR_RX`].
    pub laddr: IpAddr,
    pub lifindex: u32,
    /// Valid with [`SkFlags::TTL_RX`], -1 if unknown.
    pub ttl: i32,
    /// The datagram did not fit into the buffer.
    pub truncated: bool,
}

/// Address of one side of a connection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Endpoint {
    pub addr: IpAddr,
    pub port: u16,
    /// Interface index, used for link-local addresses only.
    pub scope: u32,
}

impl Endpoint {
    pub fn new(addr: IpAddr, port: u16, scope: u32) -> Endpoint {
        Endpoint { addr, port, scope: if addr.is_link_local() { scope } else { 0 } }
    }
}

/// Socket address in the form for system calls.
#[derive(Clone, Copy)]
pub(crate) struct RawAddr {
    pub storage: libc::sockaddr_storage,
    pub len: libc::socklen_t,
}

impl RawAddr {
    fn empty() -> RawAddr {
        // SAFETY: all-zero `sockaddr_storage` is valid.
        RawAddr { storage: unsafe { zeroed() }, len: size_of::<libc::sockaddr_storage>() as _ }
    }
    /// `sockaddr_fill`
    pub fn new(af: Af, e: &Endpoint) -> RawAddr {
        let mut a = RawAddr::empty();
        let p: *mut libc::sockaddr_storage = &mut a.storage;
        // SAFETY: `sockaddr_storage` is large and aligned enough for the
        // address of any family.
        unsafe {
            match af {
                Af::Ip4 => {
                    let sa = &mut *p.cast::<libc::sockaddr_in>();
                    sa.sin_family = libc::AF_INET as _;
                    sa.sin_port = e.port.to_be();
                    sa.sin_addr = in4(e.addr);
                    a.len = size_of::<libc::sockaddr_in>() as _;
                }
                Af::Ip6 => {
                    let sa = &mut *p.cast::<libc::sockaddr_in6>();
                    sa.sin6_family = libc::AF_INET6 as _;
                    sa.sin6_port = e.port.to_be();
                    sa.sin6_addr = in6(e.addr);
                    sa.sin6_scope_id = e.scope;
                    a.len = size_of::<libc::sockaddr_in6>() as _;
                }
            }
        }
        a
    }
    /// `sockaddr_read`; `None` for another family.
    pub fn read(&self) -> Option<Endpoint> {
        let p: *const libc::sockaddr_storage = &self.storage;
        // SAFETY: as in `new`; the family says which type is stored.
        unsafe {
            match self.storage.ss_family as libc::c_int {
                libc::AF_INET => {
                    let sa = &*p.cast::<libc::sockaddr_in>();
                    let addr = IpAddr::from_ip4(Ip4(u32::from_be(sa.sin_addr.s_addr)));
                    Some(Endpoint { addr, port: u16::from_be(sa.sin_port), scope: 0 })
                }
                libc::AF_INET6 => {
                    let sa = &*p.cast::<libc::sockaddr_in6>();
                    let addr = IpAddr::from_ip6(Ip6::from_bytes(sa.sin6_addr.s6_addr));
                    Some(Endpoint::new(addr, u16::from_be(sa.sin6_port), sa.sin6_scope_id))
                }
                _ => None,
            }
        }
    }
    fn ptr(&self) -> *const libc::sockaddr {
        (&raw const self.storage).cast()
    }
}

fn in4(a: IpAddr) -> libc::in_addr {
    libc::in_addr { s_addr: a.to_ip4().0.to_be() }
}
fn in6(a: IpAddr) -> libc::in6_addr {
    libc::in6_addr { s6_addr: a.octets() }
}

/// `setsockopt` with a value of a plain C type.
pub(crate) fn set_opt<T: Copy>(
    fd: BorrowedFd<'_>,
    level: libc::c_int,
    opt: libc::c_int,
    val: &T,
    what: &'static str,
) -> SkResult {
    #[cfg(feature = "test-net")]
    if let Some(net) = crate::test_net::current() {
        // SAFETY: the same object. Structures for options have no padding.
        let value = unsafe { std::slice::from_raw_parts((val as *const T).cast(), size_of::<T>()) };
        return match net.set_option(fd, level, opt, value) {
            0 => Ok(()),
            errno => Err(SkError { what, errno }),
        };
    }
    // SAFETY: the pointer and the length describe a live object.
    let r = unsafe {
        libc::setsockopt(fd.as_raw_fd(), level, opt, (val as *const T).cast(), size_of::<T>() as _)
    };
    if r < 0 {
        Err(SkError::last(what))
    } else {
        Ok(())
    }
}

pub(crate) fn set_int(
    fd: BorrowedFd<'_>,
    level: libc::c_int,
    opt: libc::c_int,
    val: libc::c_int,
    what: &'static str,
) -> SkResult {
    set_opt(fd, level, opt, &val, what)
}

pub(crate) fn get_int(fd: BorrowedFd<'_>, level: libc::c_int, opt: libc::c_int, what: &'static str) -> SkResult<i32> {
    let mut val: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the buffer is a live integer of the given length.
    let r = unsafe { libc::getsockopt(fd.as_raw_fd(), level, opt, (&raw mut val).cast(), &mut len) };
    if r < 0 {
        Err(SkError::last(what))
    } else {
        Ok(val)
    }
}

/// Interface a socket is related to.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct IfRef {
    pub name: String,
    pub index: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SockKind {
    TcpPassive,
    TcpActive,
    /// Accepted connection.
    Tcp,
    Udp,
    /// Raw socket for a protocol number.
    Ip(u8),
}

impl SockKind {
    pub fn is_datagram(self) -> bool {
        matches!(self, SockKind::Udp | SockKind::Ip(_))
    }
}

/// Everything needed to open an IP socket.
#[derive(Clone, Debug)]
pub struct SockSpec {
    pub kind: SockKind,
    pub af: Af,
    pub saddr: IpAddr,
    pub daddr: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub tos: Option<u8>,
    pub priority: Option<i32>,
    pub ttl: Option<u8>,
    /// Least TTL of received packets, for `TcpActive` from the first answer on. See [`set_min_ttl`].
    pub min_ttl: Option<u8>,
    pub flags: SkFlags,
    pub iface: Option<IfRef>,
    /// Bind to this VRF device unless `iface` is given.
    pub vrf: Option<String>,
    /// Least size of the receive buffer in the kernel.
    pub rcvbuf: usize,
    /// TCP-MD5 password for `TcpActive`.
    pub password: Option<String>,
    /// TCP-AO keys for `TcpActive`, the first one is used for sending. They
    /// take precedence over the password.
    pub ao_keys: Vec<AoKeySpec>,
}

impl SockSpec {
    pub fn new(kind: SockKind, af: Af) -> SockSpec {
        SockSpec {
            kind,
            af,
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
            rcvbuf: 0,
            password: None,
            ao_keys: vec![],
        }
    }
    fn ifindex(&self) -> u32 {
        self.iface.as_ref().map_or(0, |i| i.index)
    }
    /// Remote side.
    pub fn peer(&self) -> Endpoint {
        Endpoint::new(self.daddr, self.dport, self.ifindex())
    }
    /// Source to be set for every datagram.
    pub fn pktinfo(&self) -> Option<Endpoint> {
        self.flags.contains(SkFlags::PKTINFO).then(|| Endpoint {
            addr: self.saddr,
            port: 0,
            scope: self.ifindex(),
        })
    }
}

/// A new socket and failures of its less important settings.
#[derive(Debug)]
pub struct Opened {
    pub fd: OwnedFd,
    pub warnings: Vec<SkError>,
}

/// Descriptors which are left for clients and files. The daemon could not be controlled
/// otherwise when its protocols need more sockets than there may be.
const RESERVED_FILES: usize = 16;

/// Open and bind a socket (`sk_open`). For `TcpActive`, a connection attempt is
/// begun; its result is found by [`connect`] when the socket is writable. The
/// flag `PKTINFO` of `spec` is updated.
pub fn open(spec: &mut SockSpec) -> SkResult<Opened> {
    #[cfg(feature = "test-net")]
    if let Some(net) = crate::test_net::current() {
        return net.open(spec);
    }
    let (ty, proto) = match spec.kind {
        SockKind::TcpPassive | SockKind::TcpActive => (libc::SOCK_STREAM, libc::IPPROTO_TCP),
        SockKind::Udp => (libc::SOCK_DGRAM, libc::IPPROTO_UDP),
        SockKind::Ip(p) => (libc::SOCK_RAW, p as libc::c_int),
        SockKind::Tcp => return Err(SkError { what: "socket", errno: libc::EINVAL }),
    };
    if !spec.af.accepts(spec.saddr) || !spec.af.accepts(spec.daddr) {
        return Err(SkError { what: "socket", errno: libc::EAFNOSUPPORT });
    }
    // SAFETY: no memory arguments; the result is a new descriptor.
    let fd = unsafe {
        match check(libc::socket(spec.af.raw(), ty | libc::SOCK_CLOEXEC, proto)) {
            Ok(fd) => OwnedFd::from_raw_fd(fd),
            Err(e) => return Err(SkError::io("socket", &e)),
        }
    };
    // It is the lowest free number.
    if fd.as_raw_fd() as usize + RESERVED_FILES >= max_files() {
        return Err(SkError { what: "socket", errno: libc::EMFILE });
    }
    let mut warnings = Vec::new();
    setup(fd.as_fd(), spec, &mut warnings)?;
    bind(fd.as_fd(), spec, &mut warnings)?;
    if spec.kind == SockKind::TcpActive {
        for (i, k) in spec.ao_keys.iter().enumerate() {
            add_ao_key(fd.as_fd(), spec.af, spec.peer(), None, k, i == 0, i == 0)?;
        }
        if let Some(p) = spec.password.as_ref().filter(|_| spec.ao_keys.is_empty()) {
            set_md5(fd.as_fd(), spec.af, spec.peer(), None, Some(p))?;
        }
    }
    match spec.kind {
        SockKind::TcpActive => match connect(fd.as_fd(), spec.af, &spec.peer()) {
            // These are found again, and reported, when the main loop asks for
            // the result.
            Ok(()) => {}
            Err(e) if is_connect_failure(errno_of(&e)) => {}
            Err(e) => return Err(SkError::io("connect", &e)),
        },
        SockKind::TcpPassive => {
            // SAFETY: no memory arguments.
            if unsafe { libc::listen(fd.as_raw_fd(), BACKLOG) } < 0 {
                return Err(SkError::last("listen"));
            }
        }
        SockKind::Udp if spec.flags.contains(SkFlags::CONNECT) => {
            connect(fd.as_fd(), spec.af, &spec.peer()).map_err(|e| SkError::io("connect", &e))?;
        }
        _ => {}
    }
    Ok(Opened { fd, warnings })
}

/// Result of a connection attempt which is not an error of its parameters.
fn is_connect_failure(errno: i32) -> bool {
    matches!(
        errno,
        libc::EINTR
            | libc::EAGAIN
            | libc::EINPROGRESS
            | libc::ECONNREFUSED
            | libc::EHOSTUNREACH
            | libc::ENETUNREACH
    )
}

/// Set options of a new or accepted socket (`sk_setup`).
pub fn setup(fd: BorrowedFd<'_>, spec: &mut SockSpec, warnings: &mut Vec<SkError>) -> SkResult {
    set_nonblocking(fd)?;
    if !spec.saddr.is_zero2() && !spec.flags.contains(SkFlags::BIND) {
        spec.flags |= SkFlags::PKTINFO;
    }
    if let Some(i) = &spec.iface {
        bind_to_device(fd, &i.name)?;
        set_int(fd, libc::SOL_SOCKET, libc::SO_DONTROUTE, 1, "SO_DONTROUTE")?;
    } else if let Some(vrf) = spec.vrf.as_ref().filter(|_| spec.kind != SockKind::Tcp) {
        // Accepted sockets inherit it from the listening one.
        bind_to_device(fd, vrf)?;
    }

    let level = spec.af.level();
    let (pktinfo, rx_ttl, mtu_disc) = match spec.af {
        Af::Ip4 => (
            (libc::IP_PKTINFO, "IP_PKTINFO"),
            (libc::IP_RECVTTL, "IP_RECVTTL"),
            (libc::IP_MTU_DISCOVER, "IP_MTU_DISCOVER"),
        ),
        Af::Ip6 => (
            (libc::IPV6_RECVPKTINFO, "IPV6_RECVPKTINFO"),
            (libc::IPV6_RECVHOPLIMIT, "IPV6_RECVHOPLIMIT"),
            (libc::IPV6_MTU_DISCOVER, "IPV6_MTU_DISCOVER"),
        ),
    };
    if spec.af == Af::Ip6 && !matches!(spec.kind, SockKind::Tcp | SockKind::Ip(_)) {
        set_int(fd, level, libc::IPV6_V6ONLY, 1, "IPV6_V6ONLY")?;
    }
    if spec.flags.contains(SkFlags::LADDR_RX) {
        set_int(fd, level, pktinfo.0, 1, pktinfo.1)?;
    }
    if spec.flags.contains(SkFlags::TTL_RX) {
        set_int(fd, level, rx_ttl.0, 1, rx_ttl.1)?;
    }
    if spec.flags.contains(SkFlags::ROUTER_ALERT) {
        set_int(fd, libc::SOL_IP, libc::IP_ROUTER_ALERT, 1, "IP_ROUTER_ALERT")?;
    }
    if spec.flags.contains(SkFlags::HDRINCL) {
        set_int(fd, libc::SOL_IP, libc::IP_HDRINCL, 1, "IP_HDRINCL")?;
    }
    if spec.kind.is_datagram() {
        // `IP_PMTUDISC_DONT` and its IPv6 counterpart have the same value.
        set_int(fd, level, mtu_disc.0, libc::IP_PMTUDISC_DONT, mtu_disc.1)?;
    }
    if let Some(ttl) = spec.ttl {
        set_ttl(fd, spec.af, ttl)?;
    }
    if let Some(ttl) = spec.min_ttl {
        set_min_ttl(fd, spec.af, ttl)?;
    }
    if let Some(tos) = spec.tos {
        let (opt, what) = match spec.af {
            Af::Ip4 => (libc::IP_TOS, "IP_TOS"),
            Af::Ip6 => (libc::IPV6_TCLASS, "IPV6_TCLASS"),
        };
        set_int(fd, level, opt, tos as _, what)?;
    }
    if spec.af == Af::Ip6 && spec.kind == SockKind::Udp && spec.flags.contains(SkFlags::UDP6_NO_CSUM_RX) {
        set_int(fd, libc::SOL_UDP, libc::UDP_NO_CHECK6_RX, 1, "UDP_NO_CHECK6_RX")?;
    }
    // Must be after the TOS, as setting it also changes the priority.
    if let Some(prio) = spec.priority {
        set_int(fd, libc::SOL_SOCKET, libc::SO_PRIORITY, prio, "SO_PRIORITY")?;
    }
    if spec.kind.is_datagram() {
        warnings.extend(set_min_rcvbuf(fd, spec.rcvbuf).err());
    }
    Ok(())
}

/// Dynamic ports according to RFC 6335.
const HIGH_PORTS: RangeInclusive<u16> = 49152..=65535;
/// When so many random ports are used by others, the kernel chooses.
const HIGH_PORT_TRIES: u32 = 64;

fn bind(fd: BorrowedFd<'_>, spec: &SockSpec, warnings: &mut Vec<SkError>) -> SkResult {
    let by_flag = if spec.flags.contains(SkFlags::BIND) { spec.saddr } else { IpAddr::NONE };
    let (addr, port, wanted) = match spec.kind {
        SockKind::Ip(_) => (by_flag, 0, !by_flag.is_zero2()),
        SockKind::Udp => (by_flag, spec.sport, true),
        _ => (spec.saddr, spec.sport, spec.sport != 0 || !spec.saddr.is_zero2()),
    };
    if !wanted {
        return Ok(());
    }
    if port != 0 {
        set_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1, "SO_REUSEADDR")?;
    }
    if spec.flags.contains(SkFlags::FREEBIND) {
        let (opt, what) = match spec.af {
            Af::Ip4 => (libc::IP_FREEBIND, "IP_FREEBIND"),
            Af::Ip6 => (libc::IPV6_FREEBIND, "IPV6_FREEBIND"),
        };
        warnings.extend(set_int(fd, spec.af.level(), opt, 1, what).err());
    }
    let bind_to = |port| {
        let sa = RawAddr::new(spec.af, &Endpoint::new(addr, port, spec.ifindex()));
        // SAFETY: the address is a live object of the given length.
        match unsafe { libc::bind(fd.as_raw_fd(), sa.ptr(), sa.len) } {
            0 => Ok(()),
            _ => Err(SkError::last("bind")),
        }
    };
    if port == 0 && spec.flags.contains(SkFlags::HIGH_PORT) {
        for _ in 0..HIGH_PORT_TRIES {
            let span = u64::from(HIGH_PORTS.end() - HIGH_PORTS.start());
            match bind_to(HIGH_PORTS.start() + random_upto(span) as u16) {
                Err(e) if e.errno == libc::EADDRINUSE => {}
                r => return r,
            }
        }
    }
    bind_to(port)
}

pub fn set_nonblocking(fd: BorrowedFd<'_>) -> SkResult {
    // SAFETY: no memory arguments.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return Err(SkError::last("O_NONBLOCK"));
    }
    Ok(())
}

fn bind_to_device(fd: BorrowedFd<'_>, name: &str) -> SkResult {
    let mut buf = [0u8; libc::IFNAMSIZ];
    if name.len() >= buf.len() {
        return Err(SkError { what: "SO_BINDTODEVICE", errno: libc::ENODEV });
    }
    buf[..name.len()].copy_from_slice(name.as_bytes());
    set_opt(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, &buf, "SO_BINDTODEVICE")
}

/// Enlarge the receive buffer in the kernel when it is smaller, above system limits if the
/// process is allowed to.
pub fn set_min_rcvbuf(fd: BorrowedFd<'_>, size: usize) -> SkResult {
    let size = i32::try_from(size.next_multiple_of(64)).unwrap_or(i32::MAX);
    if get_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, "SO_RCVBUF")? >= size {
        return Ok(());
    }
    set_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, size, "SO_RCVBUFFORCE")
        .or_else(|_| set_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, size, "SO_RCVBUF"))
}

/// Begin to connect or ask for the result. Success means a finished connection,
/// `EINPROGRESS` one which is not finished yet.
pub fn connect(fd: BorrowedFd<'_>, af: Af, to: &Endpoint) -> io::Result<()> {
    #[cfg(feature = "test-net")]
    if let Some(net) = crate::test_net::current() {
        return net.connect(fd);
    }
    let sa = RawAddr::new(af, to);
    // SAFETY: the address is a live object of the given length.
    match check(unsafe { libc::connect(fd.as_raw_fd(), sa.ptr(), sa.len) }) {
        Err(e) if e.raw_os_error() == Some(libc::EISCONN) => Ok(()),
        r => r.map(drop),
    }
}

/// Accept a connection. The address is absent for other than IP sockets.
pub fn accept(fd: BorrowedFd<'_>) -> io::Result<(OwnedFd, Option<Endpoint>)> {
    #[cfg(feature = "test-net")]
    if let Some(net) = crate::test_net::current() {
        return net.accept(fd);
    }
    let mut sa = RawAddr::empty();
    let flags = libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    // SAFETY: the address buffer has the length passed; the result is a new
    // descriptor.
    let new = unsafe {
        let n = check(libc::accept4(fd.as_raw_fd(), (&raw mut sa.storage).cast(), &mut sa.len, flags))?;
        OwnedFd::from_raw_fd(n)
    };
    Ok((new, sa.read()))
}

/// Local side of a socket.
pub fn local_addr(fd: BorrowedFd<'_>) -> io::Result<Endpoint> {
    #[cfg(feature = "test-net")]
    if let Some(net) = crate::test_net::current() {
        return net.local_addr(fd);
    }
    let mut sa = RawAddr::empty();
    // SAFETY: the address buffer has the length passed.
    check(unsafe { libc::getsockname(fd.as_raw_fd(), (&raw mut sa.storage).cast(), &mut sa.len) })?;
    sa.read().ok_or_else(|| io::Error::from_raw_os_error(libc::EAFNOSUPPORT))
}

/// Port of a UDP socket. Another one can be opened with it from now on.
pub fn share_port(fd: BorrowedFd<'_>) -> io::Result<u16> {
    set_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1, "SO_REUSEADDR")
        .map_err(|e| io::Error::from_raw_os_error(e.errno))?;
    Ok(local_addr(fd)?.port)
}

/// Get and reset the pending error of a socket.
pub fn take_error(fd: BorrowedFd<'_>) -> io::Result<i32> {
    get_int(fd, libc::SOL_SOCKET, libc::SO_ERROR, "SO_ERROR")
        .map_err(|e| io::Error::from_raw_os_error(e.errno))
}

pub fn read(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: the buffer has the length passed.
    let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

/// Send a part of a stream.
pub fn write(fd: BorrowedFd<'_>, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: the buffer has the length passed.
    let n = unsafe { libc::send(fd.as_raw_fd(), buf.as_ptr().cast(), buf.len(), libc::MSG_NOSIGNAL) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

/// Buffer for control messages, aligned as their header.
#[repr(C, align(8))]
struct CmsgBuf([u8; 128]);

/// Receive a datagram with its addresses (`sk_recvmsg`).
pub fn recv_datagram(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<(usize, RxInfo)> {
    #[cfg(feature = "test-net")]
    if let Some(net) = crate::test_net::current() {
        return net.receive(fd, buf);
    }
    let mut sa = RawAddr::empty();
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    let mut cbuf = CmsgBuf([0; 128]);
    // SAFETY: all pointers in the header refer to live buffers of the given
    // lengths; control messages are read only as far as the kernel says.
    unsafe {
        let mut msg: libc::msghdr = zeroed();
        msg.msg_name = (&raw mut sa.storage).cast();
        msg.msg_namelen = sa.len;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.0.as_mut_ptr().cast();
        msg.msg_controllen = cbuf.0.len() as _;
        let n = libc::recvmsg(fd.as_raw_fd(), &mut msg, 0);
        let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        Ok((n, read_info(&msg, &sa)))
    }
}

/// Information about a received message.
///
/// # Safety
/// The message must have been filled by the kernel and its control buffer must exist.
unsafe fn read_info(msg: &libc::msghdr, sa: &RawAddr) -> RxInfo {
    let from = sa.read().unwrap_or(Endpoint { addr: IpAddr::NONE, port: 0, scope: 0 });
    let mut info = RxInfo {
        faddr: from.addr,
        fport: from.port,
        laddr: IpAddr::NONE,
        lifindex: 0,
        ttl: -1,
        truncated: msg.msg_flags & libc::MSG_TRUNC != 0,
    };
    let mut cm = libc::CMSG_FIRSTHDR(msg);
    while !cm.is_null() {
        read_cmsg(cm, &mut info);
        cm = libc::CMSG_NXTHDR(msg, cm);
    }
    info
}

/// Buffers for more datagrams received by one call.
pub struct RxBatch {
    /// Maximum length of a datagram.
    length: usize,
    // These lists are never changed, except for their items, because headers have
    // pointers to them.
    data: Vec<u8>,
    addrs: Vec<RawAddr>,
    _controls: Vec<CmsgBuf>,
    _parts: Vec<libc::iovec>,
    headers: Vec<libc::mmsghdr>,
    /// Number of headers filled by the last call.
    received: usize,
}

impl RxBatch {
    /// Space for `count` datagrams. Longer ones than `length`, which is not zero, are cut.
    pub fn new(count: usize, length: usize) -> RxBatch {
        let mut data = vec![0; count * length];
        let mut addrs = vec![RawAddr::empty(); count];
        let mut controls: Vec<_> = (0..count).map(|_| CmsgBuf([0; 128])).collect();
        let start = data.as_mut_ptr();
        let part = |i| libc::iovec { iov_base: start.wrapping_add(i * length).cast(), iov_len: length };
        let mut parts: Vec<_> = (0..count).map(part).collect();
        let (addr, control, part) = (addrs.as_mut_ptr(), controls.as_mut_ptr(), parts.as_mut_ptr());
        let header = |i| {
            // SAFETY: an all-zero header is valid, and `i` is an index in all lists.
            unsafe {
                let mut h: libc::mmsghdr = zeroed();
                h.msg_hdr.msg_name = (&raw mut (*addr.add(i)).storage).cast();
                h.msg_hdr.msg_iov = part.add(i);
                h.msg_hdr.msg_iovlen = 1;
                h.msg_hdr.msg_control = control.add(i).cast();
                h
            }
        };
        let headers = (0..count).map(header).collect();
        RxBatch { length, data, addrs, _controls: controls, _parts: parts, headers, received: count }
    }
    /// Receive datagrams which are waiting. Returns their number, which is lower than the
    /// size of the batch when there are no more of them.
    pub fn receive(&mut self, fd: BorrowedFd<'_>) -> io::Result<usize> {
        for h in &mut self.headers[..self.received] {
            h.msg_hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
            h.msg_hdr.msg_controllen = size_of::<CmsgBuf>() as _;
        }
        self.received = 0;
        let (headers, count) = (self.headers.as_mut_ptr(), self.headers.len());
        // SAFETY: all pointers in headers refer to buffers of the given lengths which belong
        // to this object.
        let n = unsafe {
            libc::recvmmsg(fd.as_raw_fd(), headers, count as _, libc::MSG_DONTWAIT as _, std::ptr::null_mut())
        };
        self.received = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        Ok(self.received)
    }
    /// Datagrams from the last call.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], RxInfo)> {
        let used = self.headers.iter().zip(&self.addrs).take(self.received);
        used.zip(self.data.chunks_exact(self.length)).map(|((h, addr), data)| {
            let length = (h.msg_len as usize).min(data.len());
            // SAFETY: the kernel has filled the header, and the control buffer is a part of
            // this object.
            (&data[..length], unsafe { read_info(&h.msg_hdr, addr) })
        })
    }
}

/// # Safety
/// `cm` must be a complete control message received from the kernel.
// Types of some fields depend on the C library.
#[allow(clippy::unnecessary_cast)]
unsafe fn read_cmsg(cm: *const libc::cmsghdr, info: &mut RxInfo) {
    /// # Safety
    /// As above. `T` must be a plain C type.
    unsafe fn data<T: Copy>(cm: *const libc::cmsghdr) -> Option<T> {
        let fits = (*cm).cmsg_len as usize >= libc::CMSG_LEN(size_of::<T>() as _) as usize;
        fits.then(|| libc::CMSG_DATA(cm).cast::<T>().read_unaligned())
    }
    match ((*cm).cmsg_level, (*cm).cmsg_type) {
        (libc::SOL_IP, libc::IP_PKTINFO) => {
            if let Some(pi) = data::<libc::in_pktinfo>(cm) {
                info.laddr = IpAddr::from_ip4(Ip4(u32::from_be(pi.ipi_addr.s_addr)));
                info.lifindex = pi.ipi_ifindex as u32;
            }
        }
        (libc::SOL_IPV6, libc::IPV6_PKTINFO) => {
            if let Some(pi) = data::<libc::in6_pktinfo>(cm) {
                info.laddr = IpAddr::from_ip6(Ip6::from_bytes(pi.ipi6_addr.s6_addr));
                info.lifindex = pi.ipi6_ifindex as u32;
            }
        }
        (libc::SOL_IP, libc::IP_TTL) | (libc::SOL_IPV6, libc::IPV6_HOPLIMIT) => {
            if let Some(ttl) = data::<libc::c_int>(cm) {
                info.ttl = ttl;
            }
        }
        _ => {}
    }
}

/// Send a datagram (`sk_sendmsg`). `source` sets its source address and
/// interface, see [`SockSpec::pktinfo`].
pub fn send_datagram(
    fd: BorrowedFd<'_>,
    af: Af,
    data: &[u8],
    to: &Endpoint,
    source: Option<Endpoint>,
) -> io::Result<usize> {
    #[cfg(feature = "test-net")]
    if let Some(net) = crate::test_net::current() {
        return net.send(fd, data, to, source);
    }
    let sa = RawAddr::new(af, to);
    let mut iov = libc::iovec { iov_base: data.as_ptr().cast_mut().cast(), iov_len: data.len() };
    let mut cbuf = CmsgBuf([0; 128]);
    // SAFETY: all pointers in the header refer to live buffers of the given
    // lengths, which the call only reads; the control buffer is large enough
    // for one message.
    let n = unsafe {
        let mut msg: libc::msghdr = zeroed();
        msg.msg_name = sa.ptr().cast_mut().cast();
        msg.msg_namelen = sa.len;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if let Some(src) = source {
            msg.msg_control = cbuf.0.as_mut_ptr().cast();
            msg.msg_controllen = cbuf.0.len() as _;
            msg.msg_controllen = write_pktinfo(&msg, af, &src) as _;
        }
        libc::sendmsg(fd.as_raw_fd(), &msg, libc::MSG_NOSIGNAL)
    };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

/// Put the source of a datagram to the control buffer and return its length.
///
/// # Safety
/// `msg` must have a zeroed control buffer with space for the message.
unsafe fn write_pktinfo(msg: &libc::msghdr, af: Af, src: &Endpoint) -> usize {
    /// # Safety
    /// As above.
    unsafe fn put<T: Copy>(msg: &libc::msghdr, level: libc::c_int, ty: libc::c_int, val: T) -> usize {
        let cm = libc::CMSG_FIRSTHDR(msg);
        (*cm).cmsg_level = level;
        (*cm).cmsg_type = ty;
        (*cm).cmsg_len = libc::CMSG_LEN(size_of::<T>() as _) as _;
        libc::CMSG_DATA(cm).cast::<T>().write_unaligned(val);
        libc::CMSG_SPACE(size_of::<T>() as _) as usize
    }
    match af {
        Af::Ip4 => {
            let pi = libc::in_pktinfo {
                ipi_ifindex: src.scope as _,
                ipi_spec_dst: in4(src.addr),
                ipi_addr: in4(IpAddr::NONE),
            };
            put(msg, libc::SOL_IP, libc::IP_PKTINFO, pi)
        }
        Af::Ip6 => {
            let pi = libc::in6_pktinfo { ipi6_addr: in6(src.addr), ipi6_ifindex: src.scope as _ };
            put(msg, libc::SOL_IPV6, libc::IPV6_PKTINFO, pi)
        }
    }
}

/// Payload of a packet received by a raw IPv4 socket, which includes the IP
/// header. `None` for a malformed one.
pub fn skip_ip_header(pkt: &[u8]) -> Option<&[u8]> {
    let first = *pkt.first()?;
    let hlen = (first & 0x0f) as usize * 4;
    if first >> 4 != 4 || hlen < 20 {
        return None;
    }
    pkt.get(hlen..)
}

/// Prepare sending of multicast packets (`sk_setup_multicast`).
pub fn setup_multicast(fd: BorrowedFd<'_>, af: Af, ifindex: u32, ttl: u8) -> SkResult {
    match af {
        Af::Ip4 => {
            let l = libc::SOL_IP;
            set_opt(fd, l, libc::IP_MULTICAST_IF, &mreq4(IpAddr::NONE, ifindex), "IP_MULTICAST_IF")?;
            set_int(fd, l, libc::IP_MULTICAST_TTL, ttl as _, "IP_MULTICAST_TTL")?;
            set_int(fd, l, libc::IP_MULTICAST_LOOP, 0, "IP_MULTICAST_LOOP")
        }
        Af::Ip6 => {
            let l = libc::SOL_IPV6;
            set_int(fd, l, libc::IPV6_MULTICAST_IF, ifindex as _, "IPV6_MULTICAST_IF")?;
            set_int(fd, l, libc::IPV6_MULTICAST_HOPS, ttl as _, "IPV6_MULTICAST_HOPS")?;
            set_int(fd, l, libc::IPV6_MULTICAST_LOOP, 0, "IPV6_MULTICAST_LOOP")
        }
    }
}

fn mreq4(group: IpAddr, ifindex: u32) -> libc::ip_mreqn {
    libc::ip_mreqn { imr_multiaddr: in4(group), imr_address: in4(IpAddr::NONE), imr_ifindex: ifindex as _ }
}

pub fn join_group(fd: BorrowedFd<'_>, af: Af, ifindex: u32, group: IpAddr) -> SkResult {
    let mr6 = libc::ipv6_mreq { ipv6mr_multiaddr: in6(group), ipv6mr_interface: ifindex };
    match af {
        Af::Ip4 => {
            let mr = mreq4(group, ifindex);
            set_opt(fd, libc::SOL_IP, libc::IP_ADD_MEMBERSHIP, &mr, "IP_ADD_MEMBERSHIP")
        }
        Af::Ip6 => set_opt(fd, libc::SOL_IPV6, libc::IPV6_ADD_MEMBERSHIP, &mr6, "IPV6_JOIN_GROUP"),
    }
}

pub fn leave_group(fd: BorrowedFd<'_>, af: Af, ifindex: u32, group: IpAddr) -> SkResult {
    let mr6 = libc::ipv6_mreq { ipv6mr_multiaddr: in6(group), ipv6mr_interface: ifindex };
    match af {
        Af::Ip4 => {
            let mr = mreq4(group, ifindex);
            set_opt(fd, libc::SOL_IP, libc::IP_DROP_MEMBERSHIP, &mr, "IP_DROP_MEMBERSHIP")
        }
        Af::Ip6 => set_opt(fd, libc::SOL_IPV6, libc::IPV6_DROP_MEMBERSHIP, &mr6, "IPV6_LEAVE_GROUP"),
    }
}

/// Allow broadcast packets (`sk_setup_broadcast`).
pub fn setup_broadcast(fd: BorrowedFd<'_>) -> SkResult {
    set_int(fd, libc::SOL_SOCKET, libc::SO_BROADCAST, 1, "SO_BROADCAST")
}

pub fn set_ttl(fd: BorrowedFd<'_>, af: Af, ttl: u8) -> SkResult {
    match af {
        Af::Ip4 => set_int(fd, libc::SOL_IP, libc::IP_TTL, ttl as _, "IP_TTL"),
        Af::Ip6 => set_int(fd, libc::SOL_IPV6, libc::IPV6_UNICAST_HOPS, ttl as _, "IPV6_UNICAST_HOPS"),
    }
}

/// Drop received packets with a lower TTL.
pub fn set_min_ttl(fd: BorrowedFd<'_>, af: Af, ttl: u8) -> SkResult {
    let (level, opt, what, missing) = match af {
        Af::Ip4 => (libc::SOL_IP, libc::IP_MINTTL, "IP_MINTTL", "Kernel does not support IPv4 TTL security"),
        Af::Ip6 => (
            libc::SOL_IPV6,
            libc::IPV6_MINHOPCOUNT,
            "IPV6_MINHOPCOUNT",
            "Kernel does not support IPv6 TTL security",
        ),
    };
    set_int(fd, level, opt, ttl as _, what).map_err(|e| unsupported(e, missing))
}

/// Data on a TCP connection which the other side has not acknowledged. One which does not read still does so.
#[derive(Clone, Copy, Debug)]
pub struct Unanswered {
    /// How often TCP has repeated them, zero when there are none
    pub repetitions: u8,
    /// Time since it has sent something the last time
    pub age: Btime,
}
pub fn unanswered(fd: BorrowedFd<'_>) -> SkResult<Unanswered> {
    let mut info = std::mem::MaybeUninit::<libc::tcp_info>::zeroed();
    let mut len = size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: the buffer is a live structure of the given length, for which any value is valid.
    let info = unsafe {
        let p = info.as_mut_ptr().cast();
        if libc::getsockopt(fd.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_INFO, p, &mut len) < 0 {
            return Err(SkError::last("TCP_INFO"));
        }
        info.assume_init()
    };
    let age = Btime::millis(info.tcpi_last_data_sent.into());
    Ok(Unanswered { repetitions: info.tcpi_retransmits, age })
}

/// End a stream in our direction, after everything which was written. The other side may still send.
pub fn shutdown(fd: BorrowedFd<'_>) -> SkResult {
    // SAFETY: the function gets no pointer.
    match unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_WR) } {
        0 => Ok(()),
        _ => Err(SkError::last("shutdown")),
    }
}

/// Send at once what TCP could not send because there was no route. It would try that later and later. The option is
/// about something else, but Linux does this whenever it is set, too.
pub fn push(fd: BorrowedFd<'_>) -> SkResult {
    set_int(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1, "TCP_NODELAY")
}

/// Replace the error of an option unknown to the kernel by a better text.
pub(crate) fn unsupported(e: SkError, text: &'static str) -> SkError {
    if e.errno == libc::ENOPROTOOPT {
        SkError::msg(text)
    } else {
        e
    }
}

/// Let the kernel check and fill the checksum at the given offset of packets of
/// a raw IPv6 socket.
pub fn set_ipv6_checksum(fd: BorrowedFd<'_>, offset: i32) -> SkResult {
    set_int(fd, libc::SOL_IPV6, libc::IPV6_CHECKSUM, offset, "IPV6_CHECKSUM")
}

/// Receive only the given ICMPv6 types.
pub fn set_icmp6_filter(fd: BorrowedFd<'_>, pass: &[u8]) -> SkResult {
    const ICMP6_FILTER: libc::c_int = 1;
    // A set bit blocks the type.
    let mut filter = [!0u32; 8];
    for t in pass {
        filter[(t >> 5) as usize] &= !(1 << (t & 31));
    }
    set_opt(fd, libc::SOL_ICMPV6, ICMP6_FILTER, &filter, "ICMP6_FILTER")
}

/// Take over the ownership of a descriptor, which must not be used by anybody
/// else any more. Fails when it is not open.
pub fn adopt(fd: RawFd) -> SkResult<OwnedFd> {
    // SAFETY: the first call has no memory arguments; the descriptor is open and
    // the caller gave up its ownership.
    unsafe {
        if fd < 0 || libc::fcntl(fd, libc::F_GETFD) < 0 {
            return Err(SkError { what: "socket", errno: libc::EBADF });
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// Another descriptor of the same open file, for one which stays with the
/// caller.
pub fn duplicate(fd: RawFd) -> SkResult<OwnedFd> {
    // SAFETY: no memory arguments; the new descriptor belongs to nobody else.
    unsafe {
        let new = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3);
        if new < 0 {
            return Err(SkError::io("socket", &io::Error::last_os_error()));
        }
        Ok(OwnedFd::from_raw_fd(new))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poll::{poll, pollfd, POLLIN, POLLOUT};
    use std::time::Duration;

    fn ip(s: &str) -> IpAddr {
        IpAddr::parse(s).unwrap()
    }
    fn wait(fd: &OwnedFd, events: i16) {
        let n = poll(&mut [pollfd(fd.as_raw_fd(), events)], Some(Duration::from_secs(5))).unwrap();
        assert_eq!(n, 1, "timeout");
    }
    fn open_ok(spec: &mut SockSpec) -> OwnedFd {
        let o = open(spec).unwrap();
        assert_eq!(o.warnings, vec![]);
        o.fd
    }

    fn udp_pair(af: Af, addr: IpAddr) {
        let mut a = SockSpec::new(SockKind::Udp, af);
        a.flags = SkFlags::LADDR_RX | SkFlags::TTL_RX;
        a.rcvbuf = 1 << 16;
        let a = open_ok(&mut a);
        let port = local_addr(a.as_fd()).unwrap().port;

        let mut b = SockSpec::new(SockKind::Udp, af);
        b.saddr = addr;
        b.ttl = Some(77);
        b.tos = Some(0xc0);
        b.priority = Some(6);
        let bfd = open_ok(&mut b);
        // The source address is set in each datagram, not by bind.
        assert_eq!(b.pktinfo(), Some(Endpoint { addr, port: 0, scope: 0 }));
        let to = Endpoint::new(addr, port, 0);
        assert_eq!(send_datagram(bfd.as_fd(), af, b"hello", &to, b.pktinfo()).unwrap(), 5);
        wait(&a, POLLIN);
        let mut buf = [0u8; 3];
        let (n, info) = recv_datagram(a.as_fd(), &mut buf).unwrap();
        assert_eq!((n, &buf), (3, b"hel"));
        assert_eq!((info.faddr, info.laddr, info.ttl, info.truncated), (addr, addr, 77, true));
        assert_eq!(info.fport, local_addr(bfd.as_fd()).unwrap().port);
        assert_eq!(info.lifindex, 1);
        let e = recv_datagram(a.as_fd(), &mut buf).unwrap_err();
        assert!(crate::is_temporary(&e));

        // More of them at once
        let mut batch = RxBatch::new(3, 4);
        for text in ["one", "second", "3", "four"] {
            send_datagram(bfd.as_fd(), af, text.as_bytes(), &to, b.pktinfo()).unwrap();
        }
        wait(&a, POLLIN);
        for expected in [vec![("one", false), ("seco", true), ("3", false)], vec![("four", false)]] {
            assert_eq!(batch.receive(a.as_fd()).unwrap(), expected.len());
            let list: Vec<_> = batch.iter().collect();
            let texts = list.iter().map(|(d, i)| (std::str::from_utf8(d).unwrap(), i.truncated));
            assert_eq!(texts.collect::<Vec<_>>(), expected);
            assert!(list.iter().all(|(_, i)| (i.faddr, i.laddr, i.ttl, i.lifindex) == (addr, addr, 77, 1)));
        }
        assert!(crate::is_temporary(&batch.receive(a.as_fd()).unwrap_err()) && batch.iter().count() == 0);
    }

    #[test]
    fn udp4() {
        udp_pair(Af::Ip4, ip("127.0.0.1"));
    }
    #[test]
    fn udp6() {
        udp_pair(Af::Ip6, ip("::1"));
    }

    #[test]
    fn dynamic_ports() {
        let mut spec = SockSpec::new(SockKind::Udp, Af::Ip4);
        spec.saddr = ip("127.0.0.1");
        spec.flags = SkFlags::BIND | SkFlags::HIGH_PORT;
        let fds: Vec<_> = (0..300).map(|_| open_ok(&mut spec)).collect();
        let mut ports: Vec<_> = fds.iter().map(|fd| local_addr(fd.as_fd()).unwrap().port).collect();
        assert!(ports.iter().all(|p| HIGH_PORTS.contains(p)), "{ports:?}");
        ports.sort_unstable();
        ports.dedup();
        assert_eq!(ports.len(), 300);
        // Another socket gets one of them just when it is wanted.
        spec.sport = local_addr(fds[7].as_fd()).unwrap().port;
        assert_eq!(open(&mut spec).err().map(|e| e.errno), Some(libc::EADDRINUSE));
        assert_eq!(share_port(fds[7].as_fd()).unwrap(), spec.sport);
        assert_eq!(local_addr(open_ok(&mut spec).as_fd()).unwrap().port, spec.sport);
    }

    #[test]
    fn many_connections_wait() {
        let mut l = SockSpec::new(SockKind::TcpPassive, Af::Ip4);
        l.saddr = ip("127.0.0.1");
        let l = open_ok(&mut l);
        let mut c = SockSpec::new(SockKind::TcpActive, Af::Ip4);
        (c.daddr, c.dport) = (l_addr(&l).addr, l_addr(&l).port);
        let fds: Vec<_> = (0..100).map(|_| open_ok(&mut c)).collect();
        fds.iter().for_each(|fd| wait(fd, POLLOUT));
        for _ in fds {
            wait(&l, POLLIN);
            accept(l.as_fd()).unwrap();
        }
    }
    fn l_addr(fd: &OwnedFd) -> Endpoint {
        local_addr(fd.as_fd()).unwrap()
    }

    #[test]
    fn tcp_connection_and_refusal() {
        let addr = ip("127.0.0.1");
        let mut l = SockSpec::new(SockKind::TcpPassive, Af::Ip4);
        l.saddr = addr;
        let l = open_ok(&mut l);
        let port = local_addr(l.as_fd()).unwrap().port;

        let mut c = SockSpec::new(SockKind::TcpActive, Af::Ip4);
        c.daddr = addr;
        c.dport = port;
        let cfd = open_ok(&mut c);
        wait(&cfd, POLLOUT);
        connect(cfd.as_fd(), Af::Ip4, &c.peer()).unwrap();
        wait(&l, POLLIN);
        let (s, peer) = accept(l.as_fd()).unwrap();
        assert_eq!(peer, Some(local_addr(cfd.as_fd()).unwrap()));
        assert_eq!(write(s.as_fd(), b"abc").unwrap(), 3);
        wait(&cfd, POLLIN);
        let mut buf = [0; 10];
        assert_eq!(read(cfd.as_fd(), &mut buf).unwrap(), 3);
        drop(s);
        drop(l);
        wait(&cfd, POLLIN);
        assert_eq!(read(cfd.as_fd(), &mut buf).unwrap(), 0);

        let cfd = open_ok(&mut c);
        wait(&cfd, POLLOUT);
        let e = connect(cfd.as_fd(), Af::Ip4, &c.peer()).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ECONNREFUSED));
    }

    #[test]
    fn wrong_parameters_are_errors() {
        let mut s = SockSpec::new(SockKind::TcpActive, Af::Ip6);
        s.daddr = ip("127.0.0.1");
        assert_eq!(open(&mut s).unwrap_err().errno, libc::EAFNOSUPPORT);
        let mut s = SockSpec::new(SockKind::Udp, Af::Ip4);
        s.iface = Some(IfRef { name: "no-such-iface".into(), index: 1000 });
        let e = open(&mut s).unwrap_err();
        assert_eq!((e.what, e.errno), ("SO_BINDTODEVICE", libc::ENODEV));
        assert_eq!(e.to_string(), "SO_BINDTODEVICE: No such device");
        s.iface = Some(IfRef { name: "a-name-too-long-for-linux".into(), index: 1000 });
        assert_eq!(open(&mut s).unwrap_err().errno, libc::ENODEV);
        let mut s = SockSpec::new(SockKind::TcpActive, Af::Ip4);
        s.daddr = ip("127.0.0.1");
        s.password = Some("x".repeat(81));
        assert_eq!(open(&mut s).unwrap_err().to_string(), "The password for TCP MD5 Signature is too long");
        assert_eq!(adopt(-1).unwrap_err().errno, libc::EBADF);
        assert_eq!(adopt(9999).unwrap_err().errno, libc::EBADF);
        assert_eq!(duplicate(9999).unwrap_err().errno, libc::EBADF);
    }

    #[test]
    fn ip_header() {
        let mut pkt = vec![0x46u8; 30];
        assert_eq!(skip_ip_header(&pkt).unwrap().len(), 6);
        pkt[0] = 0x4f;
        assert_eq!(skip_ip_header(&pkt), None);
        pkt[0] = 0x44;
        assert_eq!(skip_ip_header(&pkt), None);
        pkt[0] = 0x65;
        assert_eq!(skip_ip_header(&pkt), None);
        assert_eq!(skip_ip_header(&[]), None);
    }
}
