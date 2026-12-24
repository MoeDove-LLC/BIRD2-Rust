//! Control packets and their authentication, RFC 5880 sections 4 and 6.7
//! (`proto/bfd/packets.c`).

use bird_core::bfd::BfdState;
use bird_core::lib::bytes::{get_u32, put_u32};
use bird_core::lib::mac::{mac_compute, mac_verify, secret_eq, MacAlg};
use bird_core::lib::Btime;
use bird_core::password::{password_find_by_id, Password};
use smallvec::SmallVec;
use std::fmt;

/// Length of a packet without authentication.
pub const BASE_LEN: usize = 24;
/// Space for the longest packet.
pub const MAX_LEN: usize = 64;
/// Packet to be sent.
pub type PacketBuf = SmallVec<[u8; MAX_LEN]>;
/// Longer passwords are cut by simple authentication.
const MAX_PASSWORD_LENGTH: usize = 16;
/// Header of the section of simple and of cryptographic authentication.
const SIMPLE_HEADER: usize = 3;
const CRYPTO_HEADER: usize = 8;

bitflags::bitflags! {
    /// `BFD_FLAG_*`
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct Flags: u8 {
        const MULTIPOINT = 0x01;
        const DEMAND = 0x02;
        /// An authentication section is present.
        const AUTH = 0x04;
        /// Control plane independent.
        const CPI = 0x08;
        const FINAL = 0x10;
        const POLL = 0x20;
    }
}

/// Letters of flags after a space, for traces (`bfd_format_flags`).
impl fmt::Display for Flags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const LETTERS: [(Flags, &str); 6] = [
            (Flags::POLL, "P"),
            (Flags::FINAL, "F"),
            (Flags::CPI, "C"),
            (Flags::AUTH, "A"),
            (Flags::DEMAND, "D"),
            (Flags::MULTIPOINT, "M"),
        ];
        if !self.is_empty() {
            f.write_str(" ")?;
        }
        LETTERS.iter().filter(|l| self.contains(l.0)).try_for_each(|l| f.write_str(l.1))
    }
}

pub fn state_name(s: BfdState) -> &'static str {
    match s {
        BfdState::AdminDown => "AdminDown",
        BfdState::Down => "Down",
        BfdState::Init => "Init",
        BfdState::Up => "Up",
    }
}

/// `BFD_DIAG_*`
pub mod diag {
    pub const NOTHING: u8 = 0;
    pub const TIMEOUT: u8 = 1;
    pub const NEIGHBOR_DOWN: u8 = 3;
    pub const ADMIN_DOWN: u8 = 7;
}

/// `bfd_diag_name`
pub fn diag_name(d: u8) -> String {
    const NAMES: [&str; 9] = [
        "None",
        "Time expired",
        "Echo failed",
        "Neighbor down",
        "Fwd plane reset",
        "Path down",
        "Concat path down",
        "Admin down",
        "Rev concat path down",
    ];
    NAMES.get(d as usize).map_or_else(|| format!("Error #{d}"), |n| n.to_string())
}

/// Type of authentication (`BFD_AUTH_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum AuthType {
    #[default]
    None = 0,
    Simple = 1,
    KeyedMd5 = 2,
    MeticulousKeyedMd5 = 3,
    KeyedSha1 = 4,
    MeticulousKeyedSha1 = 5,
}

impl AuthType {
    /// Type by its number in packets and in options of requests.
    pub fn from_u8(v: u8) -> AuthType {
        match v {
            1 => AuthType::Simple,
            2 => AuthType::KeyedMd5,
            3 => AuthType::MeticulousKeyedMd5,
            4 => AuthType::KeyedSha1,
            5 => AuthType::MeticulousKeyedSha1,
            _ => AuthType::None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            AuthType::None => "None",
            AuthType::Simple => "Simple",
            AuthType::KeyedMd5 => "Keyed MD5",
            AuthType::MeticulousKeyedMd5 => "Meticulous keyed MD5",
            AuthType::KeyedSha1 => "Keyed SHA1",
            AuthType::MeticulousKeyedSha1 => "Meticulous keyed SHA1",
        }
    }
    /// Hash function of the types with sequence numbers.
    pub fn hash(self) -> Option<MacAlg> {
        match self {
            AuthType::None | AuthType::Simple => None,
            AuthType::KeyedMd5 | AuthType::MeticulousKeyedMd5 => Some(MacAlg::Md5),
            AuthType::KeyedSha1 | AuthType::MeticulousKeyedSha1 => Some(MacAlg::Sha1),
        }
    }
    /// Sequence numbers increase with every packet.
    pub fn is_meticulous(self) -> bool {
        matches!(self, AuthType::MeticulousKeyedMd5 | AuthType::MeticulousKeyedSha1)
    }
}

/// Mandatory part of a control packet. Times are in microseconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub diag: u8,
    pub state: BfdState,
    pub flags: Flags,
    pub detect_mult: u8,
    pub my_disc: u32,
    pub your_disc: u32,
    pub des_min_tx_int: u32,
    pub req_min_rx_int: u32,
}

/// Reason for dropping a packet: text and a related number.
pub type Reject = (&'static str, u32);

impl Header {
    /// Check and read a received packet, whose length is in `buf`. The rest is
    /// the authentication section, if there is any.
    pub fn parse(buf: &[u8]) -> Result<(Header, &[u8]), Reject> {
        if buf.len() < BASE_LEN {
            return Err(("too short", buf.len() as u32));
        }
        let version = buf[0] >> 5;
        if version != 1 {
            return Err(("version mismatch", version as u32));
        }
        let len = buf[3] as usize;
        if len < BASE_LEN || len > buf.len() {
            return Err(("length mismatch", len as u32));
        }
        if buf[2] == 0 {
            return Err(("invalid detect mult", 0));
        }
        let flags = Flags::from_bits_truncate(buf[1]);
        if flags.contains(Flags::MULTIPOINT) || flags.contains(Flags::POLL | Flags::FINAL) {
            return Err(("invalid flags", buf[1] as u32));
        }
        let h = Header {
            diag: buf[0] & 0x1f,
            state: match buf[1] >> 6 {
                0 => BfdState::AdminDown,
                1 => BfdState::Down,
                2 => BfdState::Init,
                _ => BfdState::Up,
            },
            flags,
            detect_mult: buf[2],
            my_disc: get_u32(&buf[4..]),
            your_disc: get_u32(&buf[8..]),
            des_min_tx_int: get_u32(&buf[12..]),
            req_min_rx_int: get_u32(&buf[16..]),
        };
        if h.my_disc == 0 {
            return Err(("invalid my discriminator", 0));
        }
        Ok((h, &buf[..len]))
    }

    /// Packet with the given authentication.
    pub fn build(&self, auth: Option<&TxAuth>) -> PacketBuf {
        let mut p = PacketBuf::from_slice(&[0; BASE_LEN]);
        p[0] = 1 << 5 | self.diag;
        p[1] = (self.state as u8) << 6 | self.flags.bits();
        p[2] = self.detect_mult;
        p[3] = BASE_LEN as u8;
        put_u32(&mut p[4..], self.my_disc);
        put_u32(&mut p[8..], self.your_disc);
        put_u32(&mut p[12..], self.des_min_tx_int);
        put_u32(&mut p[16..], self.req_min_rx_int);
        if let Some(a) = auth {
            a.append_to(&mut p);
        }
        p
    }
}

/// Password in a field of fixed length, cut or padded by zeros (`memcpy0`).
fn pad_key(key: &[u8], len: usize) -> Vec<u8> {
    let mut k = key[..key.len().min(len)].to_vec();
    k.resize(len, 0);
    k
}

/// Authentication of a packet to be sent (`bfd_fill_authentication`).
pub struct TxAuth<'a> {
    pub ty: AuthType,
    pub key: &'a Password,
    /// Sequence number, not used by simple authentication.
    pub csn: u32,
}

impl TxAuth<'_> {
    fn append_to(&self, p: &mut PacketBuf) {
        p[1] |= Flags::AUTH.bits();
        let id = self.key.id as u8;
        let Some(alg) = self.ty.hash() else {
            let pass = &self.key.key[..self.key.key.len().min(MAX_PASSWORD_LENGTH)];
            p.extend([self.ty as u8, (SIMPLE_HEADER + pass.len()) as u8, id]);
            p.extend_from_slice(pass);
            p[3] = p.len() as u8;
            return;
        };
        p.extend([self.ty as u8, (CRYPTO_HEADER + alg.length()) as u8, id, 0]);
        p.extend(self.csn.to_be_bytes());
        p[3] = (p.len() + alg.length()) as u8;
        let code = mac_compute(alg, &[], &[p, &pad_key(&self.key.key, alg.length())]);
        p.extend(code);
    }
}

/// Expected authentication of received packets.
pub struct RxAuth<'a> {
    pub ty: AuthType,
    pub keys: &'a [Password],
    /// Last sequence number, unless it is too old.
    pub last_csn: Option<u32>,
    pub now_real: Btime,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    Failed(Reject),
    /// Received and last sequence number.
    Sequence(u32, u32),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::Failed((what, val)) => write!(f, "{what} ({val})"),
            AuthError::Sequence(new, old) => write!(f, "wrong sequence number (rcv {new}, old {old})"),
        }
    }
}

impl RxAuth<'_> {
    /// Check a packet with a valid header, which has the length of `pkt`. The
    /// result is its sequence number if it has one
    /// (`bfd_check_authentication`).
    pub fn check(&self, h: &Header, pkt: &[u8]) -> Result<Option<u32>, AuthError> {
        let fail = |what, val| Err(AuthError::Failed((what, val)));
        let mut auth: &[u8] = &[];
        let mut ty = 0;
        if h.flags.contains(Flags::AUTH) {
            match pkt.get(BASE_LEN..BASE_LEN + 2) {
                Some(a) if BASE_LEN + a[1] as usize <= pkt.len() => {
                    (ty, auth) = (a[0], &pkt[BASE_LEN..]);
                }
                _ => return fail("packet length mismatch", pkt.len() as u32),
            }
            // Zero is reserved, here it means no authentication.
            if ty == 0 {
                return fail("reserved authentication type", 0);
            }
        }
        if ty != self.ty as u8 {
            return fail("authentication method mismatch", ty as u32);
        }
        match (self.ty, self.ty.hash()) {
            (AuthType::None, _) => Ok(None),
            (_, None) => self.check_simple(auth).map(|()| None),
            (_, Some(alg)) => self.check_hash(h, alg, pkt).map(Some),
        }
    }
    fn key(&self, id: u8) -> Result<&Password, AuthError> {
        password_find_by_id(self.keys, id as u32, self.now_real)
            .ok_or(AuthError::Failed(("no suitable password found", id as u32)))
    }
    fn check_simple(&self, auth: &[u8]) -> Result<(), AuthError> {
        let len = auth[1] as usize;
        if len < SIMPLE_HEADER {
            return Err(AuthError::Failed(("wrong authentication length", len as u32)));
        }
        let pass = self.key(auth[2])?;
        let text = &pass.key[..pass.key.len().min(MAX_PASSWORD_LENGTH)];
        if secret_eq(text, &auth[SIMPLE_HEADER..len]) {
            Ok(())
        } else {
            Err(AuthError::Failed(("wrong password", pass.id)))
        }
    }
    fn check_hash(&self, h: &Header, alg: MacAlg, pkt: &[u8]) -> Result<u32, AuthError> {
        let auth = &pkt[BASE_LEN..];
        let code_end = CRYPTO_HEADER + alg.length();
        if auth[1] as usize != code_end {
            return Err(AuthError::Failed(("wrong authentication length", auth[1] as u32)));
        }
        let pass = self.key(auth[2])?;
        // Sequence numbers are in a circular space.
        let csn = get_u32(&auth[4..]);
        if let Some(old) = self.last_csn {
            let step = csn.wrapping_sub(old);
            if step > 3 * h.detect_mult as u32 || (step == 0 && self.ty.is_meticulous()) {
                return Err(AuthError::Sequence(csn, old));
            }
        }
        // The code is computed from the packet with the key in place of it. The
        // packet may be longer than its authentication section.
        let (head, rest) = pkt.split_at(BASE_LEN + CRYPTO_HEADER);
        let (code, tail) = rest.split_at(alg.length());
        if !mac_verify(alg, &[], &[head, &pad_key(&pass.key, alg.length()), tail], code) {
            return Err(AuthError::Failed(("wrong authentication code", pass.id)));
        }
        Ok(csn)
    }
}
