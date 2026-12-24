//! Sockets served by the main loop (`lib/socket.h`, `sysdep/unix/io.c`).

use crate::arena::Id;
use crate::evloop::Owner;
use crate::iface::Iface;
use crate::proto::{Proto, ProtoId};
use crate::Core;
use bird_lib::IpAddr;
use std::rc::Rc;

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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Af {
    Ip4,
    Ip6,
}

bitflags::bitflags! {
    /// `SKF_*`
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct SkFlags: u32 {
        const V6ONLY = 0x02;
        /// Report local address and interface of received datagrams.
        const LADDR_RX = 0x04;
        /// Report TTL of received datagrams.
        const TTL_RX = 0x08;
        /// Bind a datagram socket to the source address.
        const BIND = 0x10;
        const HIGH_PORT = 0x20;
        const FREEBIND = 0x40;
        /// Connect a datagram socket.
        const CONNECT = 0x80;
        const HDRINCL = 0x400;
        const PKTINFO = 0x800;
        const UDP6_NO_CSUM_RX = 0x1000;
    }
}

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

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct AoInfo {
    pub current_key: Option<u8>,
    pub rnext_key: Option<u8>,
    pub pkt_good: u64,
    pub pkt_bad: u64,
}

/// Addresses of a received datagram.
#[derive(Clone, Copy, Debug)]
pub struct RxInfo {
    pub faddr: IpAddr,
    pub fport: u16,
    /// Valid with [`SkFlags::LADDR_RX`].
    pub laddr: IpAddr,
    pub lifindex: u32,
    /// Valid with [`SkFlags::TTL_RX`], -1 if unknown.
    pub ttl: i32,
    pub truncated: bool,
}

/// Called with received data. For stream sockets the data are everything not
/// consumed yet and the result says how many octets were consumed; the rest is
/// kept and passed again together with following data. The result is ignored
/// for datagrams.
pub type RxHook = Rc<dyn Fn(&mut Core, SockId, &[u8], &RxInfo) -> usize>;
/// Called when all data were sent after [`SkSend::Sleep`], when an active
/// connection is established and, for `Magic`, when writable.
pub type TxHook = Rc<dyn Fn(&mut Core, SockId)>;
/// Called with errno or zero on end of file. The socket receives no more
/// events; the hook is expected to close it.
pub type ErrHook = Rc<dyn Fn(&mut Core, SockId, i32)>;
/// Called for a passive socket with a new connection, which has no hooks and
/// has the owner of the passive one.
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
    pub flags: SkFlags,
    pub iface: Option<Rc<Iface>>,
    pub vrf: Option<Rc<Iface>>,
    pub rbsize: usize,
    pub tbsize: usize,
    /// Serve before other sockets.
    pub fast_rx: bool,
    /// TCP-MD5 password for `TcpActive`.
    pub password: Option<Rc<str>>,
    /// TCP-AO keys for `TcpActive`.
    pub ao_keys: Vec<Rc<AoKey>>,
    /// Path for `UnixPassive`.
    pub path: Option<std::path::PathBuf>,
    /// Descriptor for `Magic` or an already connected socket.
    pub fd: Option<i32>,
    pub hooks: SockHooks,
}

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
            flags: SkFlags::empty(),
            iface: None,
            vrf: None,
            rbsize: 0,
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
    pub fd: i32,
    pub(crate) rbuf: Vec<u8>,
    pub(crate) rlen: usize,
    pub(crate) tbuf: Vec<u8>,
    pub(crate) tpos: usize,
    /// Destination of a datagram waiting in `tbuf`.
    pub(crate) tdst: (IpAddr, u16),
}
pub type SockId = Id<Sock>;

/// Failure of a socket operation: what failed and errno.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkError {
    pub what: &'static str,
    pub errno: i32,
}
impl std::fmt::Display for SkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.what, bird_sys::strerror(self.errno))
    }
}
pub type SkResult<T = ()> = Result<T, SkError>;

/// Result of sending.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SkSend {
    /// Everything was passed to the kernel.
    Done,
    /// Data are buffered, the `tx` hook will be called when they are sent. For
    /// datagrams, nothing may be sent before that.
    Sleep,
    /// The `err` hook was scheduled; the socket must not be used any more.
    Error,
}

#[allow(unused_variables)]
impl Core {
    pub fn sk_open(&mut self, owner: Owner, par: SockParams) -> SkResult<SockId> {
        todo!()
    }
    /// Close and forget; a stale identifier is ignored (`rfree`).
    pub fn sk_close(&mut self, id: SockId) {
        todo!()
    }
    /// Send data, appending to those not sent yet for stream sockets.
    pub fn sk_send(&mut self, id: SockId, data: &[u8]) -> SkSend {
        todo!()
    }
    pub fn sk_send_to(&mut self, id: SockId, data: &[u8], to: IpAddr, port: u16) -> SkSend {
        todo!()
    }
    pub fn sk_tx_buffer_empty(&self, id: SockId) -> bool {
        todo!()
    }
    /// Octets waiting in the transmit buffer.
    pub fn sk_tx_pending(&self, id: SockId) -> usize {
        todo!()
    }
    pub fn sk_set_hooks(&mut self, id: SockId, hooks: SockHooks) {
        self.socks[id].par.hooks = hooks;
    }
    pub fn sk_set_owner(&mut self, id: SockId, owner: Owner) {
        self.socks[id].owner = owner;
    }
    /// Whether received data are waiting in the kernel (`sk_rx_ready`).
    pub fn sk_rx_ready(&self, id: SockId) -> bool {
        todo!()
    }
    pub fn sk_set_rbsize(&mut self, id: SockId, size: usize) {
        todo!()
    }
    pub fn sk_set_tbsize(&mut self, id: SockId, size: usize) {
        todo!()
    }
    pub fn sk_is_ipv4(&self, id: SockId) -> bool {
        todo!()
    }
    pub fn sk_setup_multicast(&mut self, id: SockId) -> SkResult {
        todo!()
    }
    pub fn sk_setup_broadcast(&mut self, id: SockId) -> SkResult {
        todo!()
    }
    pub fn sk_join_group(&mut self, id: SockId, group: IpAddr) -> SkResult {
        todo!()
    }
    pub fn sk_leave_group(&mut self, id: SockId, group: IpAddr) -> SkResult {
        todo!()
    }
    pub fn sk_set_ttl(&mut self, id: SockId, ttl: u8) -> SkResult {
        todo!()
    }
    pub fn sk_set_min_ttl(&mut self, id: SockId, ttl: u8) -> SkResult {
        todo!()
    }
    /// Set or, with `None`, remove a TCP-MD5 key (`sk_set_md5_auth`). `setkey`
    /// is kept for BSD compatibility and has no effect on Linux.
    pub fn sk_set_md5(
        &mut self,
        id: SockId,
        remote: IpAddr,
        pxlen: Option<u8>,
        iface: Option<&Rc<Iface>>,
        password: Option<&str>,
    ) -> SkResult {
        todo!()
    }
    pub fn sk_get_ao_info(&self, id: SockId) -> SkResult<AoInfo> {
        todo!()
    }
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
        todo!()
    }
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
        todo!()
    }
    pub fn sk_set_rnext_ao_key(&mut self, id: SockId, key: &AoKey) -> SkResult {
        todo!()
    }
    /// Compare keys installed in the kernel with expected ones, logging
    /// differences (`sk_check_ao_keys`).
    pub fn sk_check_ao_keys(&self, id: SockId, keys: &[Rc<AoKey>], name: &str) -> SkResult<bool> {
        todo!()
    }
    /// Let the kernel verify and fill an ICMPv6/OSPFv3 checksum at `offset`.
    pub fn sk_set_ipv6_checksum(&mut self, id: SockId, offset: i32) -> SkResult {
        todo!()
    }
    /// Receive only the two given ICMPv6 types.
    pub fn sk_set_icmp6_filter(&mut self, id: SockId, t1: u8, t2: u8) -> SkResult {
        todo!()
    }
    /// Local address and port of a connected socket.
    pub fn sk_local_addr(&self, id: SockId) -> (IpAddr, u16) {
        todo!()
    }
}
