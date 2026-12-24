//! Authentication of TCP connections: the MD5 signature option (RFC 2385) and
//! the Authentication Option (TCP-AO, RFC 5925, `sysdep/linux/tcp-ao.h`).

use crate::sock::{set_opt, unsupported, Af, Endpoint, RawAddr, SkError, SkResult};
use bird_lib::mac::MacAlg;
use bird_lib::IpAddr;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, BorrowedFd};

const TCP_MD5SIG_EXT: libc::c_int = 32;
const TCP_MD5SIG_FLAG_PREFIX: u8 = 1;
/// Longest password or key of both options.
pub const MAX_KEY_LENGTH: usize = 80;

const TCP_AO_ADD_KEY: libc::c_int = 38;
const TCP_AO_DEL_KEY: libc::c_int = 39;
const TCP_AO_INFO: libc::c_int = 40;
const TCP_AO_GET_KEYS: libc::c_int = 41;

#[repr(C)]
#[derive(Clone, Copy)]
struct TcpMd5Sig {
    addr: libc::sockaddr_storage,
    flags: u8,
    prefixlen: u8,
    keylen: u16,
    ifindex: i32,
    key: [u8; MAX_KEY_LENGTH],
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct TcpAoAdd {
    addr: libc::sockaddr_storage,
    alg_name: [u8; 64],
    ifindex: i32,
    /// Bits `set_current` and `set_rnext`.
    set: u32,
    reserved: u16,
    prefix: u8,
    sndid: u8,
    rcvid: u8,
    maclen: u8,
    keyflags: u8,
    keylen: u8,
    key: [u8; MAX_KEY_LENGTH],
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct TcpAoDel {
    addr: libc::sockaddr_storage,
    ifindex: i32,
    /// Bits `set_current` and `set_rnext`.
    set: u32,
    reserved: u16,
    prefix: u8,
    sndid: u8,
    rcvid: u8,
    current_key: u8,
    rnext: u8,
    keyflags: u8,
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Default)]
struct TcpAoInfo {
    /// Bits `set_current` and `set_rnext`.
    set: u32,
    reserved: u16,
    current_key: u8,
    rnext: u8,
    pkt_good: u64,
    pkt_bad: u64,
    pkt_key_not_found: u64,
    pkt_ao_required: u64,
    pkt_dropped_icmp: u64,
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct TcpAoGet {
    addr: libc::sockaddr_storage,
    alg_name: [u8; 64],
    key: [u8; MAX_KEY_LENGTH],
    nkeys: u32,
    /// Bits `is_current`, `is_rnext` and `get_all`.
    flags: u16,
    sndid: u8,
    rcvid: u8,
    prefix: u8,
    maclen: u8,
    keyflags: u8,
    keylen: u8,
    ifindex: i32,
    pkt_good: u64,
    pkt_bad: u64,
}

// The layout is given by the kernel headers.
const _: () = {
    assert!(size_of::<TcpMd5Sig>() == 216);
    assert!(size_of::<TcpAoAdd>() == 288);
    assert!(size_of::<TcpAoDel>() == 144);
    assert!(size_of::<TcpAoInfo>() == 48);
    assert!(size_of::<TcpAoGet>() == 304);
};

/// Bit field number `n` as allocated by C compilers.
const fn bit32(n: u32) -> u32 {
    if cfg!(target_endian = "little") {
        1 << n
    } else {
        1 << (31 - n)
    }
}
const fn bit16(n: u32) -> u16 {
    if cfg!(target_endian = "little") {
        1 << n
    } else {
        1 << (15 - n)
    }
}
const CURRENT: u32 = 0;
const RNEXT: u32 = 1;
const GET_ALL: u32 = 2;

/// Key for TCP-AO.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AoKeySpec {
    pub send_id: u8,
    pub recv_id: u8,
    pub key: Vec<u8>,
    pub algorithm: MacAlg,
}

/// State of TCP-AO of a connection.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct AoInfo {
    /// `send_id` of the key used for sending.
    pub current_key: Option<u8>,
    /// `recv_id` of the key which the peer should use.
    pub rnext_key: Option<u8>,
    pub pkt_good: u64,
    pub pkt_bad: u64,
}

/// Key installed in the kernel.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AoKeyInfo {
    pub prefix: IpAddr,
    pub pxlen: u8,
    pub send_id: u8,
    pub recv_id: u8,
    pub is_current: bool,
    pub is_rnext: bool,
    pub algorithm: String,
    pub key: Vec<u8>,
}

/// Name used by the kernel; `None` for algorithms not usable for TCP-AO.
pub fn ao_alg_name(alg: MacAlg) -> Option<&'static str> {
    Some(match alg {
        MacAlg::CmacAes128Ao => "cmac(aes128)",
        MacAlg::HmacMd5 => "hmac(md5)",
        MacAlg::HmacSha1 => "hmac(sha1)",
        MacAlg::HmacSha224 => "hmac(sha224)",
        MacAlg::HmacSha256 => "hmac(sha256)",
        MacAlg::HmacSha384 => "hmac(sha384)",
        MacAlg::HmacSha512 => "hmac(sha512)",
        _ => return None,
    })
}

fn max_pxlen(af: Af) -> u8 {
    match af {
        Af::Ip4 => 32,
        Af::Ip6 => 128,
    }
}

/// Set or, without a password, remove the MD5 key for a peer
/// (`sk_set_md5_auth`). The port of `remote` is ignored. A key for a prefix
/// requires a newer kernel than a key for one address.
pub fn set_md5(
    fd: BorrowedFd<'_>,
    af: Af,
    remote: Endpoint,
    pxlen: Option<u8>,
    password: Option<&str>,
) -> SkResult {
    let password = &*bird_lib::text::encode(password.unwrap_or(""));
    if password.len() > MAX_KEY_LENGTH {
        return Err(SkError::msg("The password for TCP MD5 Signature is too long"));
    }
    let mut md5 = TcpMd5Sig {
        addr: RawAddr::new(af, &Endpoint { port: 0, ..remote }).storage,
        flags: 0,
        prefixlen: 0,
        keylen: password.len() as u16,
        ifindex: 0,
        key: [0; MAX_KEY_LENGTH],
    };
    md5.key[..password.len()].copy_from_slice(password);
    let Some(pxlen) = pxlen else {
        return set_opt(fd, libc::IPPROTO_TCP, libc::TCP_MD5SIG, &md5, "TCP_MD5SIG")
            .map_err(|e| unsupported(e, "Kernel does not support TCP MD5 signatures"));
    };
    md5.flags = TCP_MD5SIG_FLAG_PREFIX;
    md5.prefixlen = pxlen;
    set_opt(fd, libc::IPPROTO_TCP, TCP_MD5SIG_EXT, &md5, "TCP_MD5SIG_EXT")
        .map_err(|e| unsupported(e, "Kernel does not support extended TCP MD5 signatures"))
}

/// Add a key for peers in a prefix, optionally switching to it
/// (`sk_add_ao_key`).
pub fn add_ao_key(
    fd: BorrowedFd<'_>,
    af: Af,
    prefix: Endpoint,
    pxlen: Option<u8>,
    key: &AoKeySpec,
    current: bool,
    rnext: bool,
) -> SkResult {
    let Some(name) = ao_alg_name(key.algorithm) else {
        return Err(SkError::msg("Unknown TCP-AO algorithm"));
    };
    if key.key.len() > MAX_KEY_LENGTH {
        return Err(SkError::msg("The key for TCP-AO is too long"));
    }
    let mut ao = TcpAoAdd {
        addr: RawAddr::new(af, &Endpoint { port: 0, ..prefix }).storage,
        alg_name: [0; 64],
        ifindex: 0,
        set: if current { bit32(CURRENT) } else { 0 } | if rnext { bit32(RNEXT) } else { 0 },
        reserved: 0,
        prefix: pxlen.unwrap_or(max_pxlen(af)),
        sndid: key.send_id,
        rcvid: key.recv_id,
        maclen: 0,
        keyflags: 0,
        keylen: key.key.len() as u8,
        key: [0; MAX_KEY_LENGTH],
    };
    ao.alg_name[..name.len()].copy_from_slice(name.as_bytes());
    ao.key[..key.key.len()].copy_from_slice(&key.key);
    set_opt(fd, libc::IPPROTO_TCP, TCP_AO_ADD_KEY, &ao, "TCP_AO_ADD_KEY")
        .map_err(|e| unsupported(e, "Kernel does not support TCP-AO signatures"))
}

/// Identifiers of a key: `send_id` and `recv_id`.
pub type AoKeyIds = (u8, u8);

/// Remove a key (`sk_delete_ao_key`). Keys to be used instead of it may be set
/// in the same step, as a key in use cannot be removed.
pub fn delete_ao_key(
    fd: BorrowedFd<'_>,
    af: Af,
    prefix: Endpoint,
    pxlen: Option<u8>,
    key: AoKeyIds,
    current: Option<AoKeyIds>,
    rnext: Option<AoKeyIds>,
) -> SkResult {
    let ao = TcpAoDel {
        addr: RawAddr::new(af, &Endpoint { port: 0, ..prefix }).storage,
        ifindex: 0,
        set: current.map_or(0, |_| bit32(CURRENT)) | rnext.map_or(0, |_| bit32(RNEXT)),
        reserved: 0,
        prefix: pxlen.unwrap_or(max_pxlen(af)),
        sndid: key.0,
        rcvid: key.1,
        current_key: current.map_or(0, |k| k.0),
        rnext: rnext.map_or(0, |k| k.1),
        keyflags: 0,
    };
    set_opt(fd, libc::IPPROTO_TCP, TCP_AO_DEL_KEY, &ao, "TCP_AO_DEL_KEY")
}

/// Ask the peer to use another key, which was added before. Not for listening
/// sockets.
pub fn set_rnext_ao_key(fd: BorrowedFd<'_>, key: AoKeyIds) -> SkResult {
    let ao = TcpAoInfo { set: bit32(RNEXT), rnext: key.1, ..TcpAoInfo::default() };
    set_opt(fd, libc::IPPROTO_TCP, TCP_AO_INFO, &ao, "TCP_AO_INFO")
}

pub fn get_ao_info(fd: BorrowedFd<'_>) -> SkResult<AoInfo> {
    let mut info = TcpAoInfo::default();
    let mut len = size_of::<TcpAoInfo>() as libc::socklen_t;
    // SAFETY: the buffer is a live structure of the given length.
    let r = unsafe {
        libc::getsockopt(fd.as_raw_fd(), libc::IPPROTO_TCP, TCP_AO_INFO, (&raw mut info).cast(), &mut len)
    };
    if r < 0 {
        return Err(SkError::last("TCP_AO_INFO"));
    }
    Ok(AoInfo {
        current_key: (info.set & bit32(CURRENT) != 0).then_some(info.current_key),
        rnext_key: (info.set & bit32(RNEXT) != 0).then_some(info.rnext),
        pkt_good: info.pkt_good,
        pkt_bad: info.pkt_bad,
    })
}

/// Read keys to an array, whose first item holds parameters of the request.
/// Returns the number of keys the socket has.
fn get_raw_keys(fd: BorrowedFd<'_>, keys: &mut [TcpAoGet]) -> SkResult<usize> {
    keys[0].nkeys = keys.len() as u32;
    keys[0].flags = bit16(GET_ALL);
    // The kernel wants the size of one item here, not of the array.
    let mut len = size_of::<TcpAoGet>() as libc::socklen_t;
    // SAFETY: the kernel writes at most `nkeys` items.
    let r = unsafe {
        let p = keys.as_mut_ptr().cast();
        libc::getsockopt(fd.as_raw_fd(), libc::IPPROTO_TCP, TCP_AO_GET_KEYS, p, &mut len)
    };
    if r < 0 {
        return Err(SkError::last("TCP_AO_GET_KEYS"));
    }
    Ok(keys[0].nkeys as usize)
}

/// All keys of a socket. Contains secrets.
pub fn get_ao_keys(fd: BorrowedFd<'_>) -> SkResult<Vec<AoKeyInfo>> {
    // SAFETY: all-zero is a valid value of this plain structure.
    let empty: TcpAoGet = unsafe { zeroed() };
    let num = get_raw_keys(fd, &mut [empty])?;
    if num == 0 {
        return Ok(vec![]);
    }
    let mut keys = vec![empty; num];
    // Keys may have been removed meanwhile.
    let found = get_raw_keys(fd, &mut keys)?.min(num);
    Ok(keys[..found].iter().map(parse_key).collect())
}

fn parse_key(k: &TcpAoGet) -> AoKeyInfo {
    let name_len = k.alg_name.iter().position(|c| *c == 0).unwrap_or(k.alg_name.len());
    let addr = RawAddr { storage: k.addr, len: 0 };
    AoKeyInfo {
        prefix: addr.read().map_or(IpAddr::NONE, |e| e.addr),
        pxlen: k.prefix,
        send_id: k.sndid,
        recv_id: k.rcvid,
        is_current: k.flags & bit16(CURRENT) != 0,
        is_rnext: k.flags & bit16(RNEXT) != 0,
        algorithm: String::from_utf8_lossy(&k.alg_name[..name_len]).into_owned(),
        key: k.key[..(k.keylen as usize).min(MAX_KEY_LENGTH)].to_vec(),
    }
}
