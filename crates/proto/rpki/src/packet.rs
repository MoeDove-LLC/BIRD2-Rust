//! PDUs of the RPKI-to-Router protocol: RFC 6810 (version 0), RFC 8210
//! (version 1) and draft-ietf-sidrops-8210bis-32 (version 2).

use bird_core::prelude::*;
use bird_lib::bytes::{get_u32, Hex, PutBytes, Reader};
use std::fmt::{self, Write};

pub const MAX_VERSION: u8 = 2;
pub const HEADER_LEN: usize = 8;
/// Longest accepted PDU.
pub const MAX_LEN: usize = 65536;
/// Longest PDU sent (`RPKI_TX_BUFFER_SIZE`).
const MAX_SENT_LEN: usize = 4096;
/// Header and both length fields of an Error Report.
const ERROR_LEN: usize = 16;
const ANNOUNCE: u8 = 1;

/// Error codes used by this side.
pub mod code {
    pub const CORRUPT_DATA: u16 = 0;
    pub const NO_DATA: u16 = 2;
    pub const UNSUPPORTED_VERSION: u16 = 4;
    pub const UNSUPPORTED_PDU: u16 = 5;
    pub const UNKNOWN_RECORD: u16 = 6;
    pub const DUPLICATE_RECORD: u16 = 7;
    pub const UNEXPECTED_VERSION: u16 = 8;
    pub const ASPA_PROVIDERS: u16 = 9;
    pub const TRANSPORT_FAILURE: u16 = 10;
    pub const CACHE_RESTART: u16 = 12;
    pub const CACHE_SHUTDOWN: u16 = 13;

    /// draft-ietf-sidrops-8210bis-32 §13. An unknown code is itself an error.
    pub fn fatal_v2(code: u16) -> bool {
        !matches!(code, NO_DATA | UNSUPPORTED_VERSION | TRANSPORT_FAILURE | CACHE_RESTART)
    }
}
/// `str_pdu_error_type`
pub fn error_name(code: u16) -> &'static str {
    match code {
        0 => "Corrupt-Data",
        1 => "Internal-Error",
        2 => "No-Data-Available",
        3 => "Invalid-Request",
        4 => "Unsupported-Protocol-Version",
        5 => "Unsupported-PDU-Type",
        6 => "Withdrawal-Of-Unknown-Record",
        7 => "Duplicate-Announcement",
        8 => "Unexpected-Protocol-Version",
        9 => "ASPA-Provider-List-Error",
        10 => "Transport-Error",
        11 => "Ordering-Error",
        12 => "Cache-Restart",
        13 => "Cache-Shutdown",
        32 => "PDU-Too-Big",
        _ => "Unknown error type",
    }
}

const SERIAL_NOTIFY: u8 = 0;
const SERIAL_QUERY: u8 = 1;
const RESET_QUERY: u8 = 2;
const CACHE_RESPONSE: u8 = 3;
const IPV4_PREFIX: u8 = 4;
const IPV6_PREFIX: u8 = 6;
const END_OF_DATA: u8 = 7;
const CACHE_RESET: u8 = 8;
const ROUTER_KEY: u8 = 9;
const ERROR: u8 = 10;
const ASPA: u8 = 11;

/// `str_pdu_type`
fn type_name(ty: u8) -> &'static str {
    match ty {
        SERIAL_NOTIFY => "Serial Notify",
        SERIAL_QUERY => "Serial Query",
        RESET_QUERY => "Reset Query",
        CACHE_RESPONSE => "Cache Response",
        IPV4_PREFIX => "IPv4 Prefix",
        5 => "Reserved",
        IPV6_PREFIX => "IPv6 Prefix",
        END_OF_DATA => "End of Data",
        CACHE_RESET => "Cache Reset",
        ROUTER_KEY => "Router Key",
        ERROR => "Error",
        ASPA => "ASPA",
        _ => "Unknown packet type",
    }
}

/// Fields common to all PDUs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub version: u8,
    ty: u8,
    /// Whole length including the header.
    pub len: u32,
}

impl Header {
    /// `None` when the header is not complete.
    pub fn read(data: &[u8]) -> Option<Header> {
        let h = data.get(..HEADER_LEN)?;
        Some(Header { version: h[0], ty: h[1], len: get_u32(&h[4..]) })
    }
    pub fn is_length_valid(&self) -> bool {
        let max = if self.version == 2 { u16::MAX as usize } else { MAX_LEN };
        (HEADER_LEN..=max).contains(&(self.len as usize))
    }
    pub fn is_error(&self) -> bool {
        self.ty == ERROR
    }
    pub fn is_notify(&self) -> bool {
        self.ty == SERIAL_NOTIFY
    }
}

/// A PDU after basic validation.
#[derive(Clone, PartialEq, Debug)]
pub enum Pdu<'a> {
    SerialNotify {
        session: u16,
        serial: u32,
    },
    SerialQuery {
        session: u16,
        serial: u32,
    },
    ResetQuery,
    CacheResponse {
        session: u16,
    },
    /// `net` is a ROA. Its lengths need not be valid.
    Prefix {
        announce: bool,
        net: NetAddr,
    },
    EndOfData {
        session: u16,
        serial: u32,
        intervals: Option<Intervals>,
    },
    CacheReset,
    RouterKey {
        announce: bool,
        ski: &'a [u8],
        asn: u32,
        key: &'a [u8],
    },
    Error(ErrorReport<'a>),
    Aspa {
        announce: bool,
        customer: u32,
        /// Sequence of AS numbers in network byte order.
        providers: &'a [u8],
    },
}

/// Intervals suggested by the cache, in seconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Intervals {
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
}

#[derive(Clone, PartialEq, Debug)]
pub struct ErrorReport<'a> {
    pub code: u16,
    /// Contents, unless their lengths are wrong.
    pub content: Result<(&'a [u8], &'a [u8]), &'static str>,
}

/// An error to be reported to the cache.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Fault {
    pub code: u16,
    pub text: String,
    pub repair: Repair,
    /// The wrong PDU, unless it is the last one received
    pub pdu: Option<Vec<u8>>,
}
/// What follows after an error
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Repair {
    /// Another connection after the retry interval
    Wait,
    /// All data are requested by another connection at once.
    Restart,
    /// The same, and old data are of no use.
    Flush,
}
impl Fault {
    pub fn new(code: u16, text: impl Into<String>) -> Fault {
        Fault { code, text: text.into(), repair: Repair::Wait, pdu: None }
    }
    /// The cache is in another session than the router.
    pub fn other_session(text: String) -> Fault {
        Fault { repair: Repair::Flush, ..Fault::corrupt(text) }
    }
    /// The cache wants to add a record which is known already, or to remove an unknown one.
    pub fn record(version: u8, net: &NetAddr, is_announced: bool) -> Fault {
        let (code, text) = match is_announced {
            true => (code::DUPLICATE_RECORD, format!("Received {net} which is known already")),
            false => (code::UNKNOWN_RECORD, format!("Received withdrawal of unknown {net}")),
        };
        let pdu = Some(record(version, net, is_announced));
        Fault { repair: Repair::Restart, pdu, ..Fault::new(code, text) }
    }
    pub fn corrupt(text: impl Into<String>) -> Fault {
        Fault::new(code::CORRUPT_DATA, text)
    }
}

/// Parse a complete PDU of the length given by its header
/// (`rpki_check_receive_packet` without the check of the version).
pub fn decode(data: &[u8]) -> Result<Pdu<'_>, Fault> {
    let short = |_| Fault::corrupt("PDU without a complete header");
    let mut r = Reader::new(data);
    let (version, ty) = (r.u8().map_err(short)?, r.u8().map_err(short)?);
    let field = r.u16().map_err(short)?;
    r.skip(4).map_err(short)?;
    if ty > ASPA || ty == 5 || (version < 1 && ty == ROUTER_KEY) || (version < 2 && ty == ASPA) {
        return Err(Fault::new(code::UNSUPPORTED_PDU, format!("Unsupported PDU type {ty} received")));
    }
    let min_len = match ty {
        SERIAL_NOTIFY | SERIAL_QUERY | ASPA => 12,
        END_OF_DATA if version == 0 => 12,
        END_OF_DATA => 24,
        IPV4_PREFIX => 20,
        IPV6_PREFIX => 32,
        // Even an empty key has a tag and a length.
        ROUTER_KEY => 8 + 20 + 4 + 2,
        ERROR => ERROR_LEN,
        _ => HEADER_LEN,
    };
    let len = data.len();
    let too_short = |_| {
        let name = type_name(ty);
        Fault::corrupt(format!(
            "Received {name} packet with {len} bytes, but expected at least {min_len} bytes"
        ))
    };
    if len < min_len {
        return Err(too_short(bird_lib::bytes::Short));
    }
    if version == 2 && len != min_len && !matches!(ty, ERROR | ROUTER_KEY | ASPA) {
        return Err(Fault::corrupt(format!("Invalid {} length {len}", type_name(ty))));
    }
    // Flags of types with 16 bits of zeros in the header.
    let announce_in_header = field.to_be_bytes()[0] & ANNOUNCE != 0;
    Ok(match ty {
        SERIAL_NOTIFY => Pdu::SerialNotify { session: field, serial: r.u32().map_err(too_short)? },
        SERIAL_QUERY => Pdu::SerialQuery { session: field, serial: r.u32().map_err(too_short)? },
        RESET_QUERY => Pdu::ResetQuery,
        CACHE_RESPONSE => Pdu::CacheResponse { session: field },
        IPV4_PREFIX | IPV6_PREFIX => {
            let [flags, pxlen, max_pxlen, _] = r.array().map_err(too_short)?;
            let net = if ty == IPV4_PREFIX {
                let (prefix, asn) = (r.ip4().map_err(too_short)?, r.u32().map_err(too_short)?);
                NetAddr::Roa4 { prefix, pxlen, max_pxlen, asn }
            } else {
                let (prefix, asn) = (r.ip6().map_err(too_short)?, r.u32().map_err(too_short)?);
                NetAddr::Roa6 { prefix, pxlen, max_pxlen, asn }
            };
            Pdu::Prefix { announce: flags & ANNOUNCE != 0, net }
        }
        END_OF_DATA => {
            let serial = r.u32().map_err(too_short)?;
            let mut next = || r.u32().map_err(too_short);
            let intervals = if version > 0 {
                Some(Intervals { refresh: next()?, retry: next()?, expire: next()? })
            } else {
                None
            };
            Pdu::EndOfData { session: field, serial, intervals }
        }
        CACHE_RESET => Pdu::CacheReset,
        ROUTER_KEY => {
            let ski = r.bytes(20).map_err(too_short)?;
            let asn = r.u32().map_err(too_short)?;
            let key = r.rest();
            if !is_der_sequence(key) {
                return Err(Fault::corrupt("Received Router Key packet with malformed key"));
            }
            Pdu::RouterKey { announce: announce_in_header, ski, asn, key }
        }
        ERROR => Pdu::Error(ErrorReport { code: field, content: error_content(r.rest()) }),
        _ => {
            let customer = r.u32().map_err(too_short)?;
            let providers = r.rest();
            if !providers.len().is_multiple_of(4) {
                return Err(Fault::corrupt(format!("Received ASPA packet with invalid length {len}")));
            }
            if announce_in_header {
                let mut previous = None;
                if providers.is_empty()
                    || providers.chunks_exact(4).any(|bytes| {
                        let asn = get_u32(bytes);
                        asn == customer
                            || (asn == 0 && providers.len() != 4)
                            || previous.replace(asn).is_some_and(|p| p >= asn)
                    })
                {
                    return Err(Fault::new(code::ASPA_PROVIDERS, "Invalid ASPA provider list"));
                }
            } else if !providers.is_empty() {
                return Err(Fault::corrupt("ASPA withdrawal with providers"));
            }
            Pdu::Aspa { announce: announce_in_header, customer, providers }
        }
    })
}

/// Is it one DER sequence of the length of the data, as `SubjectPublicKeyInfo` is?
fn is_der_sequence(data: &[u8]) -> bool {
    const SEQUENCE: u8 = 0x30;
    let [SEQUENCE, first, rest @ ..] = data else { return false };
    match *first {
        n @ 0..=0x7f => rest.len() == n as usize,
        0x81 => rest.split_first().is_some_and(|(n, rest)| *n >= 0x80 && rest.len() == *n as usize),
        0x82 => rest.split_first_chunk().is_some_and(|(n, rest)| {
            let n = u16::from_be_bytes(*n);
            n >= 0x100 && rest.len() == n as usize
        }),
        _ => false,
    }
}

/// Erroneous PDU and text from the body of an Error Report.
fn error_content(body: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    let mut r = Reader::new(body);
    let mut part = || {
        let len = r.u32()? as usize;
        r.bytes(len)
    };
    let pdu = part().map_err(|_| "malformed encapsulated PDU length")?;
    let text = part().map_err(|_| "malformed size")?;
    if r.is_empty() {
        Ok((pdu, text))
    } else {
        Err("malformed size")
    }
}

impl Pdu<'_> {
    pub fn name(&self) -> &'static str {
        type_name(match self {
            Pdu::SerialNotify { .. } => SERIAL_NOTIFY,
            Pdu::SerialQuery { .. } => SERIAL_QUERY,
            Pdu::ResetQuery => RESET_QUERY,
            Pdu::CacheResponse { .. } => CACHE_RESPONSE,
            Pdu::Prefix { net: NetAddr::Roa4 { .. }, .. } => IPV4_PREFIX,
            Pdu::Prefix { .. } => IPV6_PREFIX,
            Pdu::EndOfData { .. } => END_OF_DATA,
            Pdu::CacheReset => CACHE_RESET,
            Pdu::RouterKey { .. } => ROUTER_KEY,
            Pdu::Error(_) => ERROR,
            Pdu::Aspa { .. } => ASPA,
        })
    }
}

/// Contents for trace messages (`rpki_log_packet`).
impl fmt::Display for Pdu<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Pdu::SerialNotify { session, serial } | Pdu::SerialQuery { session, serial } => {
                write!(f, "(session id: {session}, serial number: {serial})")
            }
            Pdu::ResetQuery | Pdu::CacheReset => Ok(()),
            Pdu::CacheResponse { session } => write!(f, "(session id: {session})"),
            Pdu::Prefix { net, .. } => match net {
                NetAddr::Roa4 { prefix, pxlen, max_pxlen, asn } => {
                    write!(f, "({prefix}/{pxlen}-{max_pxlen} AS{asn})")
                }
                NetAddr::Roa6 { prefix, pxlen, max_pxlen, asn } => {
                    write!(f, "({prefix}/{pxlen}-{max_pxlen} AS{asn})")
                }
                _ => Ok(()),
            },
            Pdu::EndOfData { session, serial, intervals } => {
                write!(f, "(session id: {session}, serial number: {serial}")?;
                if let Some(i) = intervals {
                    write!(f, ", refresh: {}s, retry: {}s, expire: {}s", i.refresh, i.retry, i.expire)?;
                }
                f.write_char(')')
            }
            Pdu::RouterKey { ski, asn, .. } => write!(f, "(AS{asn}, key {}, ignored)", Hex(ski)),
            Pdu::Error(e) => write!(f, "({e})"),
            Pdu::Aspa { customer, providers, .. } => {
                write!(f, "{customer}")?;
                for (i, p) in providers.chunks_exact(4).enumerate() {
                    write!(f, "{}{}", if i == 0 { " (providers " } else { ", " }, get_u32(p))?;
                }
                f.write_str(if providers.is_empty() { "" } else { ")" })
            }
        }
    }
}

impl fmt::Display for ErrorReport<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(error_name(self.code))?;
        let (pdu, text) = match self.content {
            Ok(c) => c,
            Err(e) => return write!(f, ", {e}"),
        };
        // The original sends a terminating zero.
        let text = text.strip_suffix(&[0]).unwrap_or(text);
        if !text.is_empty() {
            write!(f, ": '{}'", clean(text))?;
        }
        if let Some(ty) = pdu.get(1) {
            write!(f, ", {} packet:", type_name(*ty))?;
            const SHOWN: usize = 64;
            pdu.iter().take(SHOWN).try_for_each(|b| write!(f, " {b:02X}"))?;
            if pdu.len() > SHOWN {
                f.write_str(" ...")?;
            }
        }
        Ok(())
    }
}

/// Text received from the network without control characters and too long rest.
fn clean(text: &[u8]) -> String {
    const SHOWN: usize = 256;
    let text = String::from_utf8_lossy(text);
    let mut out: String = text.chars().take(SHOWN).map(|c| if c.is_control() { ' ' } else { c }).collect();
    if text.chars().nth(SHOWN).is_some() {
        out.push_str("...");
    }
    out
}

fn build(version: u8, ty: u8, field: u16, body: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut b = vec![version, ty];
    b.p16(field);
    b.p32(0);
    body(&mut b);
    let len = b.len() as u32;
    bird_lib::bytes::put_u32(&mut b[4..], len);
    b
}
pub fn serial_query(version: u8, session: u16, serial: u32) -> Vec<u8> {
    build(version, SERIAL_QUERY, session, |b| b.p32(serial))
}
pub fn reset_query(version: u8) -> Vec<u8> {
    build(version, RESET_QUERY, 0, |_| {})
}
/// Prefix PDU, or a withdrawal of an ASPA record
fn record(version: u8, net: &NetAddr, is_announced: bool) -> Vec<u8> {
    let flags = if is_announced { ANNOUNCE } else { 0 };
    match *net {
        NetAddr::Roa4 { prefix, pxlen, max_pxlen, asn } => build(version, IPV4_PREFIX, 0, |b| {
            b.put(&[flags, pxlen, max_pxlen, 0]);
            b.p32(prefix.0);
            b.p32(asn);
        }),
        NetAddr::Roa6 { prefix, pxlen, max_pxlen, asn } => build(version, IPV6_PREFIX, 0, |b| {
            b.put(&[flags, pxlen, max_pxlen, 0]);
            b.put(&prefix.octets());
            b.p32(asn);
        }),
        NetAddr::Aspa { asn } => build(version, ASPA, u16::from_be_bytes([flags, 0]), |b| b.p32(asn)),
        _ => vec![],
    }
}
/// Error Report about `pdu`, which is cut when it is too long
/// (`rpki_send_error_pdu`).
pub fn error_report(version: u8, fault: &Fault, pdu: &[u8]) -> Vec<u8> {
    let text = fault.text.as_bytes();
    let max_len = (MAX_SENT_LEN - ERROR_LEN).saturating_sub(text.len()) & !3;
    let pdu = &pdu[..pdu.len().min(max_len)];
    build(version, ERROR, fault.code, |b| {
        b.p32(pdu.len() as u32);
        b.put(pdu);
        b.p32(text.len() as u32);
        b.put(text);
    })
}

/// Does `new` follow after `old` in the serial number arithmetic of RFC 1982?
/// The undefined case counts as new.
pub fn is_newer(new: u32, old: u32) -> bool {
    new != old && new.wrapping_sub(old) <= 1 << 31
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Message with a body written in hexadecimal digits.
    fn pdu(version: u8, ty: u8, field: u16, body: &str) -> Vec<u8> {
        let body = bird_lib::bytes::parse_hex(body).unwrap();
        build(version, ty, field, |b| b.put(&body))
    }
    fn text(data: &[u8]) -> String {
        match decode(data) {
            Ok(p) => format!("{} {p}", p.name()),
            Err(e) => format!("{}: {}", error_name(e.code), e.text),
        }
    }

    #[test]
    fn valid_messages() {
        let cases = [
            (pdu(0, 0, 5, "00000102"), "Serial Notify (session id: 5, serial number: 258)"),
            (serial_query(1, 7, 9), "Serial Query (session id: 7, serial number: 9)"),
            (reset_query(2), "Reset Query "),
            (pdu(1, 3, 65535, ""), "Cache Response (session id: 65535)"),
            (pdu(1, 4, 0, "01101800 0a000000 0000fde8"), "IPv4 Prefix (10.0.0.0/16-24 AS65000)"),
            (
                pdu(1, 6, 0, "00203000 20010db8000000000000000000000000 0000fde8"),
                "IPv6 Prefix (2001:db8::/32-48 AS65000)",
            ),
            (pdu(0, 7, 5, "00000003"), "End of Data (session id: 5, serial number: 3)"),
            (
                pdu(1, 7, 5, "00000003 00000e10 00000258 00001c20"),
                "End of Data (session id: 5, serial number: 3, refresh: 3600s, retry: 600s, expire: 7200s)",
            ),
            (pdu(1, 8, 0, ""), "Cache Reset "),
            (
                pdu(1, 9, 0x100, "0102030405060708090a0b0c0d0e0f1011121314 0000fde8 3003010203"),
                "Router Key (AS65000, key 01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14, ignored)",
            ),
            (pdu(2, 11, 0x100, "0000fde8 00000001 fffffffe"), "ASPA 65000 (providers 1, 4294967294)"),
            (pdu(2, 11, 0, "0000fde8"), "ASPA 65000"),
        ];
        for (data, expected) in cases {
            assert_eq!(text(&data), expected);
        }
    }

    #[test]
    fn invalid_messages() {
        let cases = [
            (pdu(1, 5, 0, ""), "Unsupported-PDU-Type: Unsupported PDU type 5 received"),
            (pdu(1, 200, 0, ""), "Unsupported-PDU-Type: Unsupported PDU type 200 received"),
            (pdu(0, 9, 0, ""), "Unsupported-PDU-Type: Unsupported PDU type 9 received"),
            (pdu(1, 11, 0, "00000001"), "Unsupported-PDU-Type: Unsupported PDU type 11 received"),
            (
                pdu(1, 4, 0, "01101800"),
                "Corrupt-Data: Received IPv4 Prefix packet with 12 bytes, but expected at least 20 bytes",
            ),
            (
                pdu(1, 7, 0, "00000001"),
                "Corrupt-Data: Received End of Data packet with 12 bytes, but expected at least 24 bytes",
            ),
            (
                pdu(1, 9, 0, "0102030405060708090a0b0c0d0e0f1011121314 0000fde8 30040102"),
                "Corrupt-Data: Received Router Key packet with malformed key",
            ),
            (pdu(2, 11, 0x100, "0000fde8 0001"), "Corrupt-Data: Received ASPA packet with invalid length 14"),
        ];
        for (data, expected) in cases {
            assert_eq!(text(&data), expected);
        }
    }

    #[test]
    fn no_panic_for_damaged_data() {
        // Every type with every length, versions and random contents.
        let mut seed = 1u32;
        for ty in 0..14 {
            for len in 0..70usize {
                for version in 0..4 {
                    let mut data: Vec<u8> = (0..len)
                        .map(|_| {
                            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                            (seed >> 16) as u8 & if seed & 1 == 0 { 0xff } else { 0x07 }
                        })
                        .collect();
                    if let Some(b) = data.get_mut(..2) {
                        b.copy_from_slice(&[version, ty]);
                    }
                    let _ = text(&data);
                }
            }
        }
    }

    #[test]
    fn error_reports() {
        let query = serial_query(1, 7, 9);
        let r = error_report(1, &Fault::corrupt("Příliš dlouhé"), &query);
        assert_eq!(
            text(&r),
            "Error (Corrupt-Data: 'Příliš dlouhé', Serial Query packet: 01 01 00 07 00 00 00 0C 00 00 00 09)"
        );
        assert_eq!(r.len(), ERROR_LEN + query.len() + "Příliš dlouhé".len());
        // Text of the original with its final zero, control characters.
        let r = error_report(1, &Fault::new(9, "a\nb\u{1b}[0m\0"), &[]);
        assert_eq!(text(&r), "Error (ASPA-Provider-List-Error: 'a b [0m')");
        let r = error_report(1, &Fault::new(77, ""), &[0; 5000]);
        assert_eq!(r.len(), MAX_SENT_LEN);
        assert!(text(&r).starts_with("Error (Unknown error type, Serial Notify packet: 00 00"));
        assert_eq!(
            text(&pdu(1, 10, 4, "000000ff 00000000")),
            "Error (Unsupported-Protocol-Version, malformed encapsulated PDU length)"
        );
        assert_eq!(
            text(&pdu(1, 10, 4, "00000000 00000001")),
            "Error (Unsupported-Protocol-Version, malformed size)"
        );
        assert_eq!(
            text(&pdu(1, 10, 4, "00000000 00000000 00")),
            "Error (Unsupported-Protocol-Version, malformed size)"
        );
    }

    #[test]
    fn der_lengths() {
        let long = |head: &[u8], n: usize| [head, &vec![0; n]].concat();
        assert!(is_der_sequence(&long(&[0x30, 0x7f], 127)));
        assert!(is_der_sequence(&long(&[0x30, 0x81, 0x80], 128)));
        assert!(is_der_sequence(&long(&[0x30, 0x82, 0x01, 0x00], 256)));
        assert!(!is_der_sequence(&long(&[0x30, 0x81, 0x7f], 127)));
        assert!(!is_der_sequence(&long(&[0x30, 0x82, 0x01, 0x00], 255)));
        assert!(!is_der_sequence(&[0x31, 0]) && !is_der_sequence(&[0x30, 0x80]) && !is_der_sequence(&[0x30]));
    }

    #[test]
    fn serial_numbers() {
        assert!(is_newer(2, 1) && is_newer(0, u32::MAX) && is_newer(1 << 31, 0));
        assert!(!is_newer(1, 1) && !is_newer(1, 2) && !is_newer(u32::MAX, 0));
    }
}
