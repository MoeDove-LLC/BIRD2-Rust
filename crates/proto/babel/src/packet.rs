//! Encoding of packets (RFC 8966, section 4).
//!
//! A packet is a sequence of TLVs. Some of them, like the router ID, only set
//! the state for those which follow. This is hidden here: a [`Message`]
//! contains everything and the [`Writer`] adds what is needed.

use bird_core::lib::bytes::{put_u16, PutBytes, Reader, Short};
use bird_core::lib::ip::{IP4_MAX_PREFIX_LENGTH, IP6_MAX_PREFIX_LENGTH};
use bird_core::prelude::*;

pub const HEADER_LENGTH: usize = 4;
const MAGIC: u8 = 42;
const VERSION: u8 = 2;

/// Metric of an unreachable network.
pub const INFINITY: u16 = 0xffff;

/// Times are sent in hundredths of a second.
const TIME_UNIT: Btime = Btime::millis(10);
/// The shortest and the longest interval which can be sent.
pub const MIN_INTERVAL: Btime = TIME_UNIT;
pub const MAX_INTERVAL: Btime = Btime::millis(10 * 0xffff);

pub mod tlv {
    /// Padding of one octet, without a length.
    pub const PAD1: u8 = 0;
    pub const ACK_REQUEST: u8 = 2;
    pub const ACK: u8 = 3;
    pub const HELLO: u8 = 4;
    pub const IHU: u8 = 5;
    pub const ROUTER_ID: u8 = 6;
    pub const NEXT_HOP: u8 = 7;
    pub const UPDATE: u8 = 8;
    pub const ROUTE_REQUEST: u8 = 9;
    pub const SEQNO_REQUEST: u8 = 10;
    pub const MAC: u8 = 16;
    pub const PC: u8 = 17;
    pub const CHALLENGE_REQUEST: u8 = 18;
    pub const CHALLENGE_REPLY: u8 = 19;
}
mod subtlv {
    pub const TIMESTAMP: u8 = 3;
    /// Without understanding of such ones, the whole TLV has to be ignored. Others
    /// are optional, like the diversity (type 2), which is not used here.
    pub const MANDATORY: u8 = 128;
    pub const SOURCE_PREFIX: u8 = 128;
}
/// Encodings of addresses.
mod ae {
    pub const WILDCARD: u8 = 0;
    pub const IP4: u8 = 1;
    pub const IP6: u8 = 2;
    pub const IP6_LL: u8 = 3;
    /// Network of a route with an IPv6 next hop (RFC 9229).
    pub const IP4_VIA_IP6: u8 = 4;
}

const HELLO_UNICAST: u16 = 0x8000;
/// Length of an update without the prefix.
const UPDATE_HEADER_LENGTH: usize = 10;
const UPDATE_DEFAULT_PREFIX: u8 = 0x80;
const UPDATE_ROUTER_ID: u8 = 0x40;

/// Number of a version, compared modulo 2^16 (RFC 1982).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Seqno(pub u16);

impl Seqno {
    pub fn next(self) -> Seqno {
        Seqno(self.0.wrapping_add(1))
    }
    /// `gt_mod64k`
    pub fn is_newer(self, o: Seqno) -> bool {
        self != o && self.is_at_least(o)
    }
    /// `ge_mod64k`
    pub fn is_at_least(self, o: Seqno) -> bool {
        self.0.wrapping_sub(o.0) < 0x8000
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum Message {
    AckRequest {
        nonce: u16,
        interval: Btime,
    },
    Ack {
        nonce: u16,
    },
    Hello {
        is_unicast: bool,
        seqno: Seqno,
        /// Zero when no other one is planned.
        interval: Btime,
        /// Clock of the sender in microseconds.
        timestamp: Option<u32>,
    },
    /// I heard you.
    Ihu {
        /// Who was heard, `None` for everybody.
        to: Option<IpAddr>,
        rxcost: u16,
        interval: Btime,
        /// Timestamp of the last hello and the time when it was received.
        timestamps: Option<(u32, u32)>,
    },
    Update(Update),
    /// `None` for all routes.
    RouteRequest(Option<NetAddr>),
    SeqnoRequest {
        net: NetAddr,
        router_id: u64,
        seqno: Seqno,
        hop_count: u8,
    },
    ChallengeRequest(Vec<u8>),
    ChallengeReply(Vec<u8>),
}

#[derive(Clone, PartialEq, Debug)]
pub struct Update {
    /// `None` for all networks, whose routes are retracted.
    pub net: Option<NetAddr>,
    pub interval: Btime,
    pub seqno: Seqno,
    pub metric: u16,
    /// Meaningless for retractions.
    pub router_id: u64,
    pub next_hop: IpAddr,
}

fn octets_of(pxlen: u8) -> usize {
    pxlen.div_ceil(8).into()
}

// Reading

/// Why a TLV is not used, with its type and its position from the start of the packet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    /// It is longer than its container, so nothing behind it can be read.
    Framing(u8, usize),
    Parse(u8, usize),
}

#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub ty: u8,
    /// From the start of the packet.
    pub pos: usize,
    pub value: &'a [u8],
}
/// Type and length.
const TLV_HEADER_LENGTH: usize = 2;

/// Iterator over TLVs or sub-TLVs; it ends by the first damaged one.
pub struct Tlvs<'a> {
    reader: Reader<'a>,
    start: usize,
}

impl<'a> Tlvs<'a> {
    /// `data` begins at the position `start` of the packet.
    pub fn new(data: &'a [u8], start: usize) -> Tlvs<'a> {
        Tlvs { reader: Reader::new(data), start }
    }
}
impl<'a> Iterator for Tlvs<'a> {
    type Item = Result<Tlv<'a>, Fault>;

    fn next(&mut self) -> Option<Self::Item> {
        let r = &mut self.reader;
        loop {
            let pos = self.start + r.pos();
            let ty = r.u8().ok()?;
            if ty == tlv::PAD1 {
                continue;
            }
            let value = r.u8().and_then(|len| r.bytes(len.into()));
            if value.is_err() {
                *r = Reader::new(&[]);
            }
            return Some(value.map(|value| Tlv { ty, pos, value }).map_err(|_| Fault::Framing(ty, pos)));
        }
    }
}

/// Reason why a TLV does not give a message.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Refusal {
    /// It is not for us, or it was used already.
    Ignore,
    Error,
    SubTlv(Fault),
}
impl From<Short> for Refusal {
    fn from(_: Short) -> Refusal {
        Refusal::Error
    }
}
type Parsed<T> = Result<T, Refusal>;

/// Data of a packet and its trailer.
pub struct Body<'a> {
    pub body: &'a [u8],
    pub trailer: &'a [u8],
}

pub enum HeaderError {
    /// With a wrong magic number or version.
    Strange(u8, u8),
    /// The length it should have.
    Length(usize),
}

/// The packet has at least [`HEADER_LENGTH`] octets.
pub fn split_packet(pkt: &[u8]) -> Result<Body<'_>, HeaderError> {
    let &[magic, version, l1, l2, ref rest @ ..] = pkt else {
        return Err(HeaderError::Length(HEADER_LENGTH));
    };
    if (magic, version) != (MAGIC, VERSION) {
        return Err(HeaderError::Strange(magic, version));
    }
    let length: usize = u16::from_be_bytes([l1, l2]).into();
    let (body, trailer) = rest.split_at_checked(length).ok_or(HeaderError::Length(HEADER_LENGTH + length))?;
    Ok(Body { body, trailer })
}

/// State of reading of one packet (RFC 8966, section 4.5). It is updated by every TLV which
/// establishes something, also when the TLV is ignored for any reason. When it cannot be read,
/// that part of the state is not known, and routes which need it are ignored instead of
/// getting an older value.
pub struct Parser {
    /// Convert IPv6 networks to source-specific ones.
    is_sadr: bool,
    // Zero when not known
    next_hop4: IpAddr,
    next_hop6: IpAddr,
    router_id: Option<u64>,
    // Prefixes whose first octets may be omitted.
    prefix4: Option<[u8; 4]>,
    prefix4_via6: Option<[u8; 4]>,
    prefix6: Option<[u8; 16]>,
    has_hello_timestamp: bool,
}

impl Parser {
    pub fn new(sender: IpAddr, is_sadr: bool) -> Parser {
        Parser {
            is_sadr,
            next_hop4: IpAddr::NONE,
            next_hop6: sender,
            router_id: None,
            prefix4: None,
            prefix4_via6: None,
            prefix6: None,
            has_hello_timestamp: false,
        }
    }

    /// Read messages. Every TLV has its length, so one which is damaged, or which has to be
    /// ignored, is left out and does not affect others. Faults are passed to `log`.
    pub fn parse(&mut self, body: &[u8], mut log: impl FnMut(Fault)) -> Vec<Message> {
        let mut out = vec![];
        for t in Tlvs::new(body, HEADER_LENGTH) {
            let t = match t {
                Ok(t) => t,
                Err(f) => {
                    log(f);
                    break;
                }
            };
            match self.read_tlv(&t) {
                Ok(m) => out.push(m),
                Err(Refusal::Ignore) => {}
                Err(e) => {
                    if let Refusal::SubTlv(f) = e {
                        log(f);
                    }
                    log(Fault::Parse(t.ty, t.pos));
                }
            }
        }
        out
    }

    /// `babel_read_tlv`
    fn read_tlv(&mut self, t: &Tlv<'_>) -> Parsed<Message> {
        let r = &mut Reader::new(t.value);
        let mut m = match t.ty {
            tlv::ACK_REQUEST => {
                r.skip(2)?;
                Message::AckRequest { nonce: r.u16()?, interval: read_interval(r)? }
            }
            tlv::ACK => Message::Ack { nonce: r.u16()? },
            tlv::HELLO => {
                let (flags, seqno, time) = (r.u16()?, Seqno(r.u16()?), r.u16()?);
                Message::Hello {
                    is_unicast: flags & HELLO_UNICAST != 0,
                    seqno,
                    interval: TIME_UNIT * i64::from(time),
                    timestamp: None,
                }
            }
            tlv::IHU => read_ihu(r)?,
            tlv::ROUTER_ID => {
                self.router_id = None;
                r.skip(2)?;
                self.router_id = valid_router_id(r.u64()?);
                return Err(self.router_id.map_or(Refusal::Error, |_| Refusal::Ignore));
            }
            tlv::NEXT_HOP => return Err(self.read_next_hop(r).err().unwrap_or(Refusal::Ignore)),
            tlv::UPDATE => Message::Update(self.read_update(r)?),
            tlv::ROUTE_REQUEST => {
                let (ae, pxlen) = (r.u8()?, r.u8()?);
                match ae {
                    ae::WILDCARD if pxlen > 0 => return Err(Refusal::Error),
                    ae::WILDCARD => Message::RouteRequest(None),
                    _ => Message::RouteRequest(Some(self.read_net(r, ae, pxlen)?)),
                }
            }
            tlv::SEQNO_REQUEST => {
                let (ae, pxlen, seqno, hop_count) = (r.u8()?, r.u8()?, Seqno(r.u16()?), r.u8()?);
                r.skip(1)?;
                let router_id = valid_router_id(r.u64()?).ok_or(Refusal::Error)?;
                if hop_count == 0 || ae == ae::WILDCARD {
                    return Err(Refusal::Error);
                }
                Message::SeqnoRequest { net: self.read_net(r, ae, pxlen)?, router_id, seqno, hop_count }
            }
            _ => return Err(Refusal::Ignore),
        };
        let start = t.pos + TLV_HEADER_LENGTH + r.pos();
        self.read_subtlvs(r.rest(), start, &mut m)?;
        Ok(m)
    }

    /// `babel_read_next_hop`
    fn read_next_hop(&mut self, r: &mut Reader<'_>) -> Parsed<()> {
        let ae = r.u8()?;
        r.skip(1)?;
        let (next_hop, addr) = match ae {
            ae::IP4 => (&mut self.next_hop4, r.ip4().map(IpAddr::from)),
            ae::IP6 => (&mut self.next_hop6, r.ip6().map(IpAddr::from)),
            ae::IP6_LL => (&mut self.next_hop6, read_link_local(r)),
            ae::WILDCARD | ae::IP4_VIA_IP6 => return Err(Refusal::Error),
            _ => return Ok(()),
        };
        *next_hop = IpAddr::NONE;
        *next_hop = addr?;
        Ok(())
    }

    /// `babel_read_update`
    fn read_update(&mut self, r: &mut Reader<'_>) -> Parsed<Update> {
        let Ok(head) = r.bytes(UPDATE_HEADER_LENGTH) else {
            // It could have established anything.
            (self.router_id, self.prefix6) = (None, None);
            (self.prefix4, self.prefix4_via6) = (None, None);
            return Err(Refusal::Error);
        };
        let h = &mut Reader::new(head);
        let (ae, flags, pxlen, omitted) = (h.u8()?, h.u8()?, h.u8()?, h.u8()?);
        let (interval, seqno, metric) = (read_interval(h)?, Seqno(h.u16()?), h.u16()?);
        if flags & UPDATE_ROUTER_ID != 0 {
            self.router_id = None;
        }
        // The router ID is in the last octets of the first address of the network.
        let (net, next_hop, router_id) = match ae {
            ae::WILDCARD => (None, IpAddr::NONE, 0),
            ae::IP4 | ae::IP4_VIA_IP6 => {
                let (default, next_hop) = if ae == ae::IP4 {
                    (&mut self.prefix4, self.next_hop4)
                } else {
                    (&mut self.prefix4_via6, self.next_hop6)
                };
                let prefix = Ip4::from_bytes(complete_prefix(default, r, flags, pxlen, omitted)?);
                (Some(NetAddr::ip4(prefix, pxlen)), next_hop, u64::from(prefix.0))
            }
            ae::IP6 => {
                let prefix = Ip6::from_bytes(complete_prefix(&mut self.prefix6, r, flags, pxlen, omitted)?);
                (Some(self.net6(prefix, pxlen)), self.next_hop6, interface_id(prefix))
            }
            ae::IP6_LL if omitted > 0 => return Err(Refusal::Error),
            ae::IP6_LL => {
                let prefix = Ip6::from_bytes(read_link_local_prefix(r, pxlen)?);
                (Some(self.net6(prefix, pxlen)), self.next_hop6, interface_id(prefix))
            }
            _ => return Err(Refusal::Ignore),
        };
        if flags & UPDATE_ROUTER_ID != 0 {
            self.router_id = valid_router_id(router_id);
        }
        if ae == ae::IP6_LL {
            // Nobody announces such networks.
            return Err(Refusal::Ignore);
        }
        let is_complete = match net {
            None => pxlen == 0 && omitted == 0 && metric == INFINITY,
            // A retraction does not need anything else.
            Some(_) => metric == INFINITY || self.router_id.is_some() && !next_hop.is_zero(),
        };
        if !is_complete {
            return Err(Refusal::Error);
        }
        let router_id = self.router_id.unwrap_or(0);
        Ok(Update { net, interval, seqno, metric, router_id, next_hop })
    }

    /// Network of a request. Both encodings of IPv4 networks mean the same there
    /// (RFC 9229, section 2.3).
    fn read_net(&self, r: &mut Reader<'_>, ae: u8, pxlen: u8) -> Parsed<NetAddr> {
        let mut net = match ae {
            ae::IP4 | ae::IP4_VIA_IP6 if pxlen <= IP4_MAX_PREFIX_LENGTH => {
                NetAddr::ip4(Ip4::from_bytes(read_prefix(r, pxlen)?), pxlen)
            }
            ae::IP6 if pxlen <= IP6_MAX_PREFIX_LENGTH => {
                self.net6(Ip6::from_bytes(read_prefix(r, pxlen)?), pxlen)
            }
            ae::IP6_LL => self.net6(Ip6::from_bytes(read_link_local_prefix(r, pxlen)?), pxlen),
            ae::IP4 | ae::IP4_VIA_IP6 | ae::IP6 => return Err(Refusal::Error),
            _ => return Err(Refusal::Ignore),
        };
        net.normalize();
        Ok(net)
    }
    fn net6(&self, prefix: Ip6, pxlen: u8) -> NetAddr {
        if self.is_sadr {
            NetAddr::sadr(prefix, pxlen, Ip6::NONE, 0)
        } else {
            NetAddr::ip6(prefix, pxlen)
        }
    }

    /// `babel_read_subtlvs`
    fn read_subtlvs(&mut self, data: &[u8], start: usize, m: &mut Message) -> Parsed<()> {
        for t in Tlvs::new(data, start) {
            let t = t.map_err(Refusal::SubTlv)?;
            let r = &mut Reader::new(t.value);
            match t.ty {
                // Without the whole time, just the sub-TLV is ignored (RFC 9616, section 6).
                subtlv::TIMESTAMP => _ = self.read_timestamp(r, m),
                subtlv::SOURCE_PREFIX => read_source_prefix(r, m)?,
                ty if ty >= subtlv::MANDATORY => return Err(Refusal::Ignore),
                _ => {}
            }
        }
        Ok(())
    }
    /// `babel_read_timestamp`
    fn read_timestamp(&mut self, r: &mut Reader<'_>, m: &mut Message) -> Result<(), Short> {
        match m {
            Message::Hello { timestamp, .. } => {
                *timestamp = Some(r.u32()?);
                self.has_hello_timestamp = true;
            }
            Message::Ihu { timestamps, .. } => {
                let received = (r.u32()?, r.u32()?);
                // A round trip time is computed from both messages of one packet.
                if self.has_hello_timestamp {
                    *timestamps = Some(received);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// All zeros and all ones are not allowed (RFC 8966, section 4.1.3).
fn valid_router_id(id: u64) -> Option<u64> {
    (!matches!(id, 0 | u64::MAX)).then_some(id)
}
fn interface_id(a: Ip6) -> u64 {
    let [_, _, high, low] = a.words();
    u64::from(high) << 32 | u64::from(low)
}

/// Zero means nothing for this interval, so it is the shortest one.
fn read_interval(r: &mut Reader<'_>) -> Result<Btime, Short> {
    Ok((TIME_UNIT * i64::from(r.u16()?)).max(MIN_INTERVAL))
}
fn read_link_local(r: &mut Reader<'_>) -> Result<IpAddr, Short> {
    Ok(Ip6::build(0xfe80_0000, 0, r.u32()?, r.u32()?).into())
}
fn read_prefix<const N: usize>(r: &mut Reader<'_>, pxlen: u8) -> Parsed<[u8; N]> {
    let mut b = [0; N];
    let part = r.bytes(octets_of(pxlen))?;
    b.get_mut(..part.len()).ok_or(Refusal::Error)?.copy_from_slice(part);
    Ok(b)
}
/// The first half of the prefix, fe80::/64, is not in the packet.
fn read_link_local_prefix(r: &mut Reader<'_>, pxlen: u8) -> Parsed<[u8; 16]> {
    const HALF: u8 = 64;
    let id: [u8; 8] = read_prefix(r, pxlen.checked_sub(HALF).ok_or(Refusal::Error)?)?;
    let mut b = [0; 16];
    b[..2].copy_from_slice(&[0xfe, 0x80]);
    b[8..].copy_from_slice(&id);
    clear_host_bits(&mut b, pxlen)?;
    Ok(b)
}
/// Prefix of an update. Its first octets may be omitted by the sender, then they are the same as
/// in the default prefix, which is that of the last update with a flag.
fn complete_prefix<const N: usize>(
    default: &mut Option<[u8; N]>,
    r: &mut Reader<'_>,
    flags: u8,
    pxlen: u8,
    omitted: u8,
) -> Parsed<[u8; N]> {
    let is_default = flags & UPDATE_DEFAULT_PREFIX != 0;
    let old = if is_default { default.take() } else { *default };
    let (end, omitted) = (octets_of(pxlen), omitted.into());
    let part = r.bytes(end.checked_sub(omitted).ok_or(Refusal::Error)?)?;
    let mut b = match old {
        None if omitted > 0 => return Err(Refusal::Error),
        old => old.unwrap_or([0; N]),
    };
    b.get_mut(omitted..end).ok_or(Refusal::Error)?.copy_from_slice(part);
    clear_host_bits(&mut b, pxlen)?;
    if is_default {
        *default = Some(b);
    }
    Ok(b)
}
fn clear_host_bits(b: &mut [u8], pxlen: u8) -> Parsed<()> {
    let (prefix, rest) = b.split_at_mut_checked(octets_of(pxlen)).ok_or(Refusal::Error)?;
    rest.fill(0);
    if let (Some(last), bits @ 1..) = (prefix.last_mut(), pxlen % 8) {
        *last &= 0xff << (8 - bits);
    }
    Ok(())
}

/// `babel_read_ihu`
fn read_ihu(r: &mut Reader<'_>) -> Parsed<Message> {
    let ae = r.u8()?;
    r.skip(1)?;
    let (rxcost, interval) = (r.u16()?, read_interval(r)?);
    let to = match ae {
        ae::WILDCARD => None,
        ae::IP4 => Some(r.ip4()?.into()),
        ae::IP6 => Some(r.ip6()?.into()),
        ae::IP6_LL => Some(read_link_local(r)?),
        ae::IP4_VIA_IP6 => return Err(Refusal::Error),
        _ => return Err(Refusal::Ignore),
    };
    Ok(Message::Ihu { to, rxcost, interval, timestamps: None })
}

/// `babel_read_source_prefix` (RFC 9079)
fn read_source_prefix(r: &mut Reader<'_>, m: &mut Message) -> Parsed<()> {
    let pxlen = r.u8()?;
    if !(1..=IP6_MAX_PREFIX_LENGTH).contains(&pxlen) {
        return Err(Refusal::Error);
    }
    let prefix = Ip6::from_bytes(read_prefix(r, pxlen)?);
    let net = match m {
        Message::Update(u) => u.net.as_mut(),
        Message::RouteRequest(net) => net.as_mut(),
        Message::SeqnoRequest { net, .. } => Some(net),
        _ => return Err(Refusal::Error),
    };
    // Such wildcards and repeated prefixes shall be ignored, as well as
    // source-specific networks when there is no table for them.
    let Some(NetAddr::Ip6Sadr(n)) = net else { return Err(Refusal::Ignore) };
    if n.src_len > 0 {
        return Err(Refusal::Ignore);
    }
    (n.src, n.src_len) = (prefix, pxlen);
    if let Some(net) = net {
        net.normalize();
    }
    Ok(())
}

// Writing

/// What the receiver knows from previous TLVs of the packet.
#[derive(Clone, Copy)]
struct Sent {
    router_id: Option<u64>,
    next_hop4: IpAddr,
    next_hop6: IpAddr,
    prefix6: [u8; 16],
    pxlen6: u8,
}

/// A packet being created, whose length is limited.
pub struct Writer {
    buf: Vec<u8>,
    limit: usize,
    sent: Sent,
    /// The interval of the last update, also as it is written.
    interval: (Btime, [u8; 2]),
}

impl Writer {
    /// `limit` is the maximum length of the packet, `sender` its source address
    /// and `buf` a buffer to be used.
    pub fn new(mut buf: Vec<u8>, limit: usize, sender: IpAddr) -> Writer {
        buf.clear();
        buf.put(&[MAGIC, VERSION, 0, 0]);
        let (router_id, next_hop4) = (None, IpAddr::NONE);
        Writer {
            buf,
            limit,
            sent: Sent { router_id, next_hop4, next_hop6: sender, prefix6: [0; 16], pxlen6: 0 },
            interval: (Btime::ZERO, [0; 2]),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.buf.len() <= HEADER_LENGTH
    }
    /// Allow a message for which there was a reserve.
    pub fn extend_limit(&mut self, by: usize) {
        self.limit += by;
    }
    /// Add a message, `false` when there is not enough space.
    pub fn push(&mut self, m: &Message) -> bool {
        self.push_with(|w| w.write(m))
    }
    pub fn push_update(&mut self, u: &Update) -> bool {
        self.push_with(|w| w.write_update(u))
    }
    fn push_with(&mut self, write: impl FnOnce(&mut Writer)) -> bool {
        let (length, sent) = (self.buf.len(), self.sent);
        write(self);
        let fits = self.buf.len() <= self.limit;
        if !fits {
            self.buf.truncate(length);
            self.sent = sent;
        }
        fits
    }
    /// Add data for which a space outside of the limit is reserved.
    pub fn append(&mut self, write: impl FnOnce(&mut Vec<u8>)) {
        write(&mut self.buf);
    }
    /// The packet with a final header.
    pub fn finish(mut self) -> Vec<u8> {
        let length = self.buf.len() - HEADER_LENGTH;
        put_u16(&mut self.buf[2..], length as u16);
        self.buf
    }

    fn write(&mut self, m: &Message) {
        match m {
            Message::AckRequest { nonce, interval } => put_tlv(&mut self.buf, tlv::ACK_REQUEST, |b| {
                b.p16(0);
                b.p16(*nonce);
                put_interval(b, *interval);
            }),
            Message::Ack { nonce } => put_tlv(&mut self.buf, tlv::ACK, |b| b.p16(*nonce)),
            Message::Hello { is_unicast, seqno, interval, timestamp } => {
                put_tlv(&mut self.buf, tlv::HELLO, |b| {
                    b.p16(if *is_unicast { HELLO_UNICAST } else { 0 });
                    b.p16(seqno.0);
                    put_interval(b, *interval);
                    if let Some(t) = timestamp {
                        put_tlv(b, subtlv::TIMESTAMP, |b| b.p32(*t));
                    }
                })
            }
            Message::Ihu { to, rxcost, interval, timestamps } => put_tlv(&mut self.buf, tlv::IHU, |b| {
                let to = to.map(IpAddr::octets);
                let (ae, addr) = to.as_ref().map_or((ae::WILDCARD, &[][..]), encoded_ip6);
                b.put(&[ae, 0]);
                b.p16(*rxcost);
                put_interval(b, *interval);
                b.put(addr);
                if let Some((hello, received)) = timestamps {
                    put_tlv(b, subtlv::TIMESTAMP, |b| {
                        b.p32(*hello);
                        b.p32(*received);
                    });
                }
            }),
            Message::Update(u) => self.write_update(u),
            Message::RouteRequest(net) => put_tlv(&mut self.buf, tlv::ROUTE_REQUEST, |b| match net {
                None => b.put(&[ae::WILDCARD, 0]),
                Some(net) => {
                    b.put(&[ae_of(net), destination(net).1]);
                    put_prefix(b, net);
                    put_source_prefix(b, net);
                }
            }),
            Message::SeqnoRequest { net, router_id, seqno, hop_count } => {
                put_tlv(&mut self.buf, tlv::SEQNO_REQUEST, |b| {
                    b.put(&[ae_of(net), destination(net).1]);
                    b.p16(seqno.0);
                    b.put(&[*hop_count, 0]);
                    b.p64(*router_id);
                    put_prefix(b, net);
                    put_source_prefix(b, net);
                })
            }
            Message::ChallengeRequest(nonce) => {
                put_tlv(&mut self.buf, tlv::CHALLENGE_REQUEST, |b| b.put(nonce));
            }
            Message::ChallengeReply(nonce) => {
                put_tlv(&mut self.buf, tlv::CHALLENGE_REPLY, |b| b.put(nonce));
            }
        }
    }

    /// `babel_write_update`
    fn write_update(&mut self, u: &Update) {
        let (buf, sent) = (&mut self.buf, &mut self.sent);
        if u.metric < INFINITY {
            if sent.router_id != Some(u.router_id) {
                put_tlv(buf, tlv::ROUTER_ID, |b| {
                    b.p16(0);
                    b.p64(u.router_id);
                });
                sent.router_id = Some(u.router_id);
            }
            put_next_hop(buf, sent, u.next_hop);
        }
        if self.interval.0 != u.interval {
            self.interval = (u.interval, interval_octets(u.interval));
        }
        let interval = self.interval.1;
        put_tlv(buf, tlv::UPDATE, |b| {
            let (mut ae, mut flags, mut omitted) = (ae::WILDCARD, 0, 0);
            let (addr, pxlen) = u.net.as_ref().map_or(([0; 16], 0), destination);
            let mut prefix = &addr[..octets_of(pxlen)];
            if let Some(net) = &u.net {
                ae = ae_of(net);
                if ae == ae::IP6 {
                    omitted = common_octets(sent, &addr, pxlen);
                    prefix = &prefix[omitted..];
                    if omitted == 0 {
                        flags = UPDATE_DEFAULT_PREFIX;
                        (sent.prefix6, sent.pxlen6) = (addr, pxlen);
                    }
                } else if !u.next_hop.is_zero() && u.next_hop.is_ip6() {
                    ae = ae::IP4_VIA_IP6;
                }
            }
            let ([s1, s2], [m1, m2]) = (u.seqno.0.to_be_bytes(), u.metric.to_be_bytes());
            b.put(&[ae, flags, pxlen, omitted as u8, interval[0], interval[1], s1, s2, m1, m2]);
            b.put(prefix);
            if let Some(net) = &u.net {
                put_source_prefix(b, net);
            }
        });
    }
}

/// Write a TLV or a sub-TLV with contents written by `value`.
pub fn put_tlv(buf: &mut Vec<u8>, ty: u8, value: impl FnOnce(&mut Vec<u8>)) {
    buf.put(&[ty, 0]);
    let start = buf.len();
    value(buf);
    buf[start - 1] = (buf.len() - start) as u8;
}
fn interval_octets(t: Btime) -> [u8; 2] {
    let units = (t.to_us() / TIME_UNIT.to_us()).clamp(0, u16::MAX.into());
    (units as u16).to_be_bytes()
}
fn put_interval(b: &mut Vec<u8>, t: Btime) {
    b.put(&interval_octets(t));
}

/// Encoding of an address of a router. The one for link-local addresses is recommended, and
/// it is shorter (RFC 8966, section 4.6.8).
fn encoded_ip6(a: &[u8; 16]) -> (u8, &[u8]) {
    match a.split_at(8) {
        ([0xfe, 0x80, 0, 0, 0, 0, 0, 0], id) => (ae::IP6_LL, id),
        _ => (ae::IP6, a),
    }
}
/// `babel_write_next_hop`
fn put_next_hop(buf: &mut Vec<u8>, sent: &mut Sent, addr: IpAddr) {
    if addr.is_ip4() && addr != sent.next_hop4 {
        put_tlv(buf, tlv::NEXT_HOP, |b| {
            b.put(&[ae::IP4, 0]);
            b.p_ip4(addr.to_ip4());
        });
        sent.next_hop4 = addr;
    } else if addr.is_ip6() && !addr.is_zero() && addr != sent.next_hop6 {
        put_tlv(buf, tlv::NEXT_HOP, |b| {
            let octets = addr.octets();
            let (ae, addr) = encoded_ip6(&octets);
            b.put(&[ae, 0]);
            b.put(addr);
        });
        sent.next_hop6 = addr;
    }
}

/// First octets known to the receiver.
fn common_octets(sent: &Sent, addr: &[u8; 16], pxlen: u8) -> usize {
    let limit = pxlen.min(sent.pxlen6) / 8;
    let differences = u128::from_be_bytes(*addr) ^ u128::from_be_bytes(sent.prefix6);
    (differences.leading_zeros() as usize / 8).min(limit.into())
}

fn ae_of(net: &NetAddr) -> u8 {
    if net.net_type() == NetType::Ip4 {
        ae::IP4
    } else {
        ae::IP6
    }
}
/// The destination prefix, from the first octet, and its length.
fn destination(net: &NetAddr) -> ([u8; 16], u8) {
    match net {
        NetAddr::Ip4 { prefix, pxlen } => {
            let mut b = [0; 16];
            b[..4].copy_from_slice(&prefix.octets());
            (b, *pxlen)
        }
        NetAddr::Ip6Sadr(n) => (n.dst.octets(), n.dst_len),
        net => (net.prefix().octets(), net.pxlen()),
    }
}
fn put_prefix(b: &mut Vec<u8>, net: &NetAddr) {
    let (prefix, pxlen) = destination(net);
    b.put(&prefix[..octets_of(pxlen)]);
}
/// `babel_write_source_prefix`
fn put_source_prefix(b: &mut Vec<u8>, net: &NetAddr) {
    // The default prefix is not written.
    if let NetAddr::Ip6Sadr(n) = net {
        if n.src_len > 0 {
            put_tlv(b, subtlv::SOURCE_PREFIX, |b| {
                b.p8(n.src_len);
                b.put(&n.src.octets()[..octets_of(n.src_len)]);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_core::lib::bytes::parse_hex;

    const ROUTER: u64 = 0x0102_0304_0506_0708;

    fn ip(s: &str) -> IpAddr {
        IpAddr::parse(s).unwrap()
    }
    fn net4(s: &str, len: u8) -> NetAddr {
        NetAddr::ip4(ip(s).to_ip4(), len)
    }
    fn net6(s: &str, len: u8) -> NetAddr {
        NetAddr::ip6(ip(s).to_ip6(), len)
    }
    fn sadr(dst: &str, dst_len: u8, src: &str, src_len: u8) -> NetAddr {
        NetAddr::sadr(ip(dst).to_ip6(), dst_len, ip(src).to_ip6(), src_len)
    }
    fn update(net: NetAddr, metric: u16, next_hop: &str) -> Message {
        Message::Update(Update {
            net: Some(net),
            interval: Btime::secs(16),
            seqno: Seqno(7),
            metric,
            router_id: ROUTER,
            next_hop: ip(next_hop),
        })
    }
    const SENDER: &str = "fe80::1";

    fn write(messages: &[Message]) -> Vec<u8> {
        let mut w = Writer::new(vec![], 1000, ip(SENDER));
        assert!(w.is_empty());
        messages.iter().for_each(|m| assert!(w.push(m)));
        w.finish()
    }
    fn parse(pkt: &[u8], is_sadr: bool) -> (Vec<Message>, Vec<Fault>) {
        let mut faults = vec![];
        let Ok(b) = split_packet(pkt) else { panic!("invalid header") };
        let messages = Parser::new(ip(SENDER), is_sadr).parse(b.body, |f| faults.push(f));
        (messages, faults)
    }
    /// Read TLVs given by hexadecimal digits.
    fn parse_body(hex: &str) -> (Vec<Message>, Vec<Fault>) {
        let mut faults = vec![];
        let body = parse_hex(hex).unwrap();
        (Parser::new(ip(SENDER), false).parse(&body, |f| faults.push(f)), faults)
    }

    fn all_messages() -> Vec<Message> {
        let interval = Btime::millis(4000);
        vec![
            Message::AckRequest { nonce: 0xabcd, interval },
            Message::Ack { nonce: 0x1234 },
            Message::Hello { is_unicast: false, seqno: Seqno(5), interval, timestamp: Some(77) },
            Message::Hello { is_unicast: true, seqno: Seqno(6), interval: Btime::ZERO, timestamp: None },
            Message::Ihu { to: Some(ip("fe80::2")), rxcost: 96, interval, timestamps: Some((1, 2)) },
            Message::Ihu { to: None, rxcost: INFINITY, interval, timestamps: None },
            Message::Ihu { to: Some(ip("fe80:1::2")), rxcost: 96, interval, timestamps: None },
            update(net6("2001:db8:1::", 48), 0, SENDER),
            update(net6("2001:db8:1:8000::", 49), 100, "fe80::9"),
            update(net6("2001:db8::", 32), 100, "2001:db8:f::9"),
            update(net6("::", 0), 100, "fe80::9"),
            update(net4("10.0.0.0", 8), 1, "192.0.2.1"),
            update(net4("10.1.2.3", 32), 1, "fe80::9"),
            update(net4("0.0.0.0", 0), INFINITY, "192.0.2.1"),
            Message::RouteRequest(None),
            Message::RouteRequest(Some(net4("10.128.0.0", 9))),
            Message::SeqnoRequest {
                net: net6("2001:db8::", 32),
                router_id: ROUTER,
                seqno: Seqno(0xffff),
                hop_count: 255,
            },
        ]
    }
    fn sadr_messages() -> Vec<Message> {
        vec![
            update(sadr("2001:db8:1::", 48, "2001:db8:2::", 47), 5, SENDER),
            update(sadr("2001:db8:1::", 48, "::", 0), 5, SENDER),
            Message::RouteRequest(Some(sadr("::", 0, "2001:db8:2::", 48))),
            Message::SeqnoRequest {
                net: sadr("2001:db8:1::", 48, "2001:db8:2::", 48),
                router_id: ROUTER,
                seqno: Seqno(1),
                hop_count: 1,
            },
        ]
    }

    #[test]
    fn round_trip() {
        let list = all_messages();
        assert_eq!(parse(&write(&list), false), (list, vec![]));
        let list = sadr_messages();
        assert_eq!(parse(&write(&list), true), (list, vec![]));
    }

    #[test]
    fn wildcard_retraction() {
        let m = Message::Update(Update {
            net: None,
            interval: Btime::secs(1),
            seqno: Seqno(1),
            metric: INFINITY,
            router_id: 0,
            next_hop: IpAddr::NONE,
        });
        let pkt = write(std::slice::from_ref(&m));
        assert_eq!(pkt, parse_hex("2a02 000c 080a 0000 0000 0064 0001 ffff").unwrap());
        assert_eq!(parse(&pkt, true), (vec![m], vec![]));
    }

    /// Encoding of updates: common data are not repeated.
    #[test]
    fn compression() {
        let pkt = write(&[
            update(net6("2001:db8:1::", 48), 2, SENDER),
            update(net6("2001:db8:2::", 48), 2, "fe80::9"),
            update(net4("10.0.0.0", 8), INFINITY, "::"),
            update(net4("10.0.0.0", 8), INFINITY, "fe80::9"),
        ]);
        let expected = "2a02 0051
            060a 0000 0102030405060708
            0810 0280 3000 0640 0007 0002 20010db80001
            070a 0300 0000000000000009
            080b 0200 3005 0640 0007 0002 02
            080b 0100 0800 0640 0007 ffff 0a
            080b 0400 0800 0640 0007 ffff 0a";
        let expected: String = expected.split_whitespace().collect();
        assert_eq!(pkt, parse_hex(&expected).unwrap());
    }

    #[test]
    fn length_limit() {
        let list =
            [update(net4("10.0.0.0", 8), 1, "192.0.2.1"), update(net4("10.1.0.0", 16), 1, "192.0.2.1")];
        let whole = write(&list);
        for limit in 0..whole.len() {
            let mut w = Writer::new(vec![], limit, ip(SENDER));
            let count = list.iter().take_while(|m| w.push(m)).count();
            assert!(count < 2);
            let pkt = w.finish();
            assert!(pkt.len() <= limit.max(HEADER_LENGTH));
            assert_eq!(parse(&pkt, false), (list[..count].to_vec(), vec![]));
        }
        // A message which did not fit has no influence.
        let mut w = Writer::new(vec![], 30, ip(SENDER));
        assert!(!w.push(&list[0]));
        w.extend_limit(100);
        assert!(w.push(&list[0]) && w.push(&list[1]));
        assert_eq!(w.finish(), whole);
    }

    #[test]
    fn next_hops_and_router_ids() {
        // A router ID can be taken from a prefix of both families.
        let router = |m: &Message| if let Message::Update(u) = m { u.router_id } else { 0 };
        let (m, f) = parse_body("0706 0100 c0000201 080e 0140 2000 0064 0001 0002 0a010203");
        assert_eq!((router(&m[0]), f), (0x0a01_0203, vec![]));
        let (m, _) = parse_body("081a 0240 8000 0064 0001 0002 20010db8000000000102030405060708");
        assert_eq!(router(&m[0]), ROUTER);
        // Without a router ID, only a retraction is possible.
        let (m, f) = parse_body("080a 0200 0000 0064 0001 0002");
        assert_eq!((m, f), (vec![], vec![Fault::Parse(8, 4)]));
        assert_eq!(parse_body("080a 0200 0000 0064 0001 ffff").0.len(), 1);
        // The same holds for a next hop of IPv4 networks.
        let id = "060a 0000 0102030405060708";
        assert_eq!(parse_body(&format!("{id} 080a 0100 0000 0064 0001 0002")).1, [Fault::Parse(8, 16)]);
        assert_eq!(parse_body(&format!("{id} 080a 0400 0000 0064 0001 0002")).0.len(), 1);
        assert_eq!(parse_body(&format!("{id} 080a 0100 0000 0064 0001 ffff")).0.len(), 1);
    }

    #[test]
    fn prefixes() {
        let net = |m: &Message| match m {
            Message::Update(u) => u.net.clone(),
            Message::RouteRequest(n) => n.clone(),
            _ => None,
        };
        // Bits behind the prefix length are ignored.
        let (m, _) = parse_body("0904 010b 0aff 0904 0109 0aff");
        let nets: Vec<_> = m.iter().map(net).collect();
        assert_eq!(nets, [Some(net4("10.224.0.0", 11)), Some(net4("10.128.0.0", 9))]);
        // Omitted octets come from the last prefix with the flag and the same encoding.
        let rest = "0064 0001 ffff";
        let (m, f) = parse_body(&format!(
            "080c 0180 1000 {rest} 0a01  080c 0100 1801 {rest} 0203  080b 0100 1001 {rest} 09"
        ));
        let nets: Vec<_> = m.iter().map(net).collect();
        let expected = [net4("10.1.0.0", 16), net4("10.2.3.0", 24), net4("10.9.0.0", 16)].map(Some);
        assert_eq!((nets, f), (expected.to_vec(), vec![]));
        let (_, f) = parse_body(&format!("080c 0180 1000 {rest} 0a01  080b 0400 1001 {rest} 09"));
        assert_eq!(f, [Fault::Parse(8, 18)]);
    }

    #[test]
    fn unknown_tlvs() {
        // Padding, an unknown type and sub-TLV, and an unknown encoding.
        let (m, f) = parse_body("00 0102 0000 7f01 00 0306 0001 00 7f01 00 0902 0900 0302 0002");
        assert_eq!((m, f), (vec![Message::Ack { nonce: 1 }, Message::Ack { nonce: 2 }], vec![]));
        // The TLV is ignored because of a mandatory sub-TLV, but not its effects.
        let prefix = "080d 0180 0800 0064 0001 ffff 0a ff00";
        let (m, f) = parse_body(&format!("{prefix} 0302 0002 080b 0100 1001 0064 0001 ffff 01"));
        assert_eq!((m.len(), f), (2, vec![]));
        assert!(matches!(&m[1], Message::Update(u) if u.net == Some(net4("10.1.0.0", 16))));
        // Timestamps in IHU need a hello.
        let (m, _) = parse_body("0510 0000 0060 0064 0308 00000001 00000002");
        assert!(matches!(m[0], Message::Ihu { timestamps: None, .. }));
        // Source-specific networks are ignored without a table for them.
        assert_eq!(parse_body("0905 0200 8001 08"), (vec![], vec![Fault::Parse(9, 4)]));
        assert_eq!(parse_body("0906 0200 8002 0820"), (vec![], vec![]));
    }

    #[test]
    fn damaged_tlvs() {
        let faults = |hex| parse_body(hex).1;
        // Those before the damaged one are used.
        let (m, f) = parse_body("0302 0001 0303 0001");
        assert_eq!((m.len(), f), (1, vec![Fault::Framing(3, 8)]));
        assert_eq!(faults("00 03"), [Fault::Framing(3, 5)]);
        assert_eq!(faults("0409 0000 0001 0001 030400"), [Fault::Framing(3, 12), Fault::Parse(4, 4)]);
        let parse = |ty| vec![Fault::Parse(ty, 4)];
        assert_eq!(faults("0301 00 0302 0001"), parse(3));
        assert_eq!(faults("0205 0000 0001 00"), parse(2));
        assert_eq!(faults("0405 0000 0001 00"), parse(4));
        assert_eq!(faults("0506 0400 0060 0064"), parse(5));
        assert_eq!(faults("0506 0300 0060 0064"), parse(5));
        assert_eq!(faults("0702 0100"), parse(7));
        assert_eq!(faults("0702 0000"), parse(7));
        assert_eq!(faults("080a 0100 2100 0064 0001 ffff"), parse(8));
        assert_eq!(faults("080a 0000 0100 0064 0001 ffff"), parse(8));
        assert_eq!(faults("080a 0000 0000 0064 0001 0001"), parse(8));
        assert_eq!(faults("080a 0100 0801 0064 0001 ffff"), parse(8));
        assert_eq!(faults("080a 0100 0802 0064 0001 ffff"), parse(8));
        assert_eq!(faults("080a ffff ffff ffff ffff ffff"), []);
        assert_eq!(faults("0902 0001"), parse(9));
        assert_eq!(faults("0902 0108"), parse(9));
        assert_eq!(faults("0902 0300"), parse(9));
        assert_eq!(faults("0a0e 0100 0001 0000 0102030405060708"), parse(10));
        assert_eq!(faults("0a0e 0000 0001 ff00 0102030405060708"), parse(10));
        assert_eq!(faults("0408 0000 0001 0001 0300"), []);
        assert_eq!(faults("0308 0001 0304 00000001"), []);
        assert_eq!(faults("080a 0301 2001 0064 0001 ffff"), parse(8));
        assert_eq!(faults("0902 0340"), []);
        // Router IDs of zeros or ones
        assert_eq!(faults("060a 0000 0000000000000000"), parse(6));
        assert_eq!(faults("060a 0000 ffffffffffffffff"), parse(6));
        assert_eq!(faults("0a0e 0100 0001 0100 0000000000000000"), parse(10));
        assert_eq!(faults("0a0e 0100 0001 0100 ffffffffffffffff"), parse(10));
    }

    /// TLVs which are refused, with a fault or silently.
    const REFUSED: [&str; 35] = [
        // Acknowledgments and requests for them
        "0205 0000 0001 00",
        "0301 00",
        "0304 0001 ff00",
        // Hello
        "0405 0000 0001 00",
        "0408 0000 0001 0001 ff00",
        "0407 0000 0001 0001 03",
        // IHU: too short, with a wrong or an unknown encoding
        "0505 0000 0060 00",
        "0506 0100 0060 0064",
        "0506 0400 0060 0064",
        "0506 0900 0060 0064",
        "0508 0000 0060 0064 8000",
        // Next hop without a family, with a wrong or an unknown one
        "0700",
        "0702 0000",
        "0706 0400 c0000209",
        "0706 0900 c0000209",
        // Updates: wildcards, too long prefixes, unknown and unusual encodings, wrong sub-TLVs
        "080a 0000 0000 0064 0001 0001",
        "080a 0000 0800 0064 0001 ffff",
        "080a 0000 0001 0064 0001 ffff",
        "080f 0100 2100 0064 0001 ffff 0000000000",
        "080a 0100 0802 0064 0001 ffff",
        "080b 0100 0a00 0064 0001 ffff 0a",
        "080a 0900 ff00 0064 0001 ffff",
        "080a 0300 4000 0064 0001 ffff",
        "080c 0100 0800 0064 0001 ffff 0a80",
        "080e 0100 0800 0064 0001 ffff 0a80 0108",
        // Requests
        "0901 00",
        "0902 0008",
        "0902 0920",
        "0902 0108",
        "0905 0108 0a ff00",
        "0a0d 0100 0001 0100 0102030405060700",
        "0a0e 0000 0001 0100 0102030405060708",
        "0a0e 0100 0001 0000 0102030405060708",
        // Damaged sub-TLV, and an unknown TLV
        "0408 0000 0001 0001 0109",
        "6301 00",
    ];

    /// One bad TLV does not matter for those behind it, and does not change what they mean.
    #[test]
    fn refused_tlvs_do_not_affect_others() {
        // A router ID, a next hop and a default prefix, which are used by the last update.
        let before = "060a 0000 0102030405060708 0706 0100 c0000201 080c 0180 1000 0064 0001 0002 0a01";
        let after = "080b 0100 1802 0064 0001 0003 07 0302 0002";
        let expected = {
            let route = |net: NetAddr, metric| {
                let Message::Update(u) = update(net, metric, "192.0.2.1") else { unreachable!() };
                Message::Update(Update { interval: Btime::secs(1), seqno: Seqno(1), ..u })
            };
            vec![route(net4("10.1.0.0", 16), 2), route(net4("10.1.7.0", 24), 3), Message::Ack { nonce: 2 }]
        };
        for bad in REFUSED {
            let (m, f) = parse_body(&format!("{before} {bad} {after}"));
            assert_eq!(m, expected, "{bad}");
            assert!(f.len() <= 2, "{bad}: {f:?}");
        }
        // The end of a TLV which is longer than the rest is not known.
        assert_eq!(parse_body(&format!("{before} 03ff 0001 {after}")).0.len(), 1);
    }

    /// What a TLV establishes is used although the TLV itself is ignored. When it is damaged,
    /// the old value is not used any more.
    #[test]
    fn state_of_ignored_tlvs() {
        let last = |body: &str| {
            let (m, _) = parse_body(body);
            let mut used = m.into_iter().rev().filter_map(|m| match m {
                Message::Update(u) => Some((u.net.unwrap().to_string(), u.router_id, u.next_hop.to_string())),
                _ => None,
            });
            let last = used.next();
            last.filter(|u| u.0 != "10.1.0.0/16")
        };
        let state = "060a 0000 0102030405060708 0706 0100 c0000201 080c 0180 1000 0064 0001 ffff 0a01";
        let (route, short) = ("080d 0100 1800 0064 0001 0003 0a0107", "080b 0100 1802 0064 0001 0003 07");
        let by = |changes: &str, update: &str| last(&format!("{state} {changes} {update}"));
        let usual = Some(("10.1.7.0/24".to_string(), ROUTER, "192.0.2.1".to_string()));
        assert_eq!([by("", route), by("", short)], [usual.clone(), usual.clone()]);
        let id = |id| usual.clone().map(|(net, _, hop)| (net, id, hop));

        // An unknown mandatory sub-TLV
        assert_eq!(by("060c 0000 0000000000000009 ff00", route), id(9));
        assert_eq!(by("0708 0100 c0000209 ff00", route).unwrap().2, "192.0.2.9");
        assert_eq!(by("080e 0180 1000 0064 0001 0002 0a02 ff00", short).unwrap().0, "10.2.7.0/24");
        assert_eq!(by("0810 0140 2000 0064 0001 0002 0a010203 ff00", route), id(0x0a01_0203));
        // A missing next hop, and a wildcard with a finite metric
        let no_hop = "0706 0100 00000000 080e 01c0 2000 0064 0001 0002 0a020203 0706 0100 c0000201";
        assert_eq!(by(no_hop, short).unwrap(), ("10.2.7.0/24".into(), 0x0a02_0203, "192.0.2.1".into()));
        assert_eq!(by("080a 0040 0000 0064 0001 0002", route), None);
        // A network of link-local addresses, with the router ID in its octets
        assert_eq!(by("0812 0340 8000 0064 0001 0002 0000000000000077", route), id(0x77));
        // The first address of the network counts, not other bits which were sent.
        assert_eq!(
            by("080e 01c0 1f00 0064 0001 ffff 0a0301ff", short).unwrap(),
            ("10.3.7.0/24".into(), 0x0a03_01fe, "192.0.2.1".into())
        );

        // Damaged ones: router IDs, next hops and updates
        for bad in ["0609 0000 01020304050607", "060a 0000 0000000000000000", "0705 0100 c00002"] {
            assert_eq!(by(bad, route), None, "{bad}");
        }
        for bad in [
            "0809 0180 1000 0064 0001 ff",
            "080a 0180 1000 0064 0001 ffff",
            "080c 0140 1800 0064 0001 ffff 0a01",
            "080a 0940 0000 0064 0001 ffff",
        ] {
            assert_eq!(by(bad, short), None, "{bad}");
        }
        // A retraction needs none of them.
        assert_eq!(
            by("0601 00 0705 0100 c00002", "080d 0100 1800 0064 0001 ffff 0a0107").unwrap().0,
            "10.1.7.0/24"
        );
    }

    #[test]
    fn headers() {
        assert!(matches!(split_packet(&[42, 2, 0]), Err(HeaderError::Length(4))));
        assert!(matches!(split_packet(&[42, 2, 0, 1]), Err(HeaderError::Length(5))));
        assert!(matches!(split_packet(&[42, 1, 0, 0]), Err(HeaderError::Strange(42, 1))));
        let Ok(b) = split_packet(&[42, 2, 0, 1, 0, 9, 8]) else { panic!() };
        assert_eq!((b.body, b.trailer), (&[0][..], &[9, 8][..]));
    }

    #[test]
    fn numbers_modulo() {
        assert!(Seqno(0).is_newer(Seqno(0xffff)) && Seqno(1).is_newer(Seqno(0)));
        assert!(!Seqno(0xffff).is_newer(Seqno(0)) && !Seqno(5).is_newer(Seqno(5)));
        assert!(Seqno(5).is_at_least(Seqno(5)) && Seqno(0x7fff).is_at_least(Seqno(0)));
        assert!(!Seqno(0x8000).is_at_least(Seqno(0)));
        assert_eq!(Seqno(0xffff).next(), Seqno(0));
    }

    /// The parser never panics, and what it accepts can be written and read again.
    #[test]
    fn mutated_packets() {
        let mut seed = 1u64;
        let mut random = move |n: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % n
        };
        for (messages, is_sadr) in [(all_messages(), false), (sadr_messages(), true)] {
            let valid = write(&messages);
            for _ in 0..20_000 {
                let mut pkt = valid.clone();
                for _ in 0..1 + random(4) {
                    let i = HEADER_LENGTH + random(pkt.len() - HEADER_LENGTH);
                    match random(4) {
                        0 => pkt[i] = random(256) as u8,
                        1 => pkt[i] ^= 1 << random(8),
                        2 => _ = pkt.remove(i),
                        _ => pkt.insert(i, random(256) as u8),
                    }
                }
                let body = &pkt[HEADER_LENGTH..];
                let mut p = Parser::new(ip(SENDER), is_sadr);
                for m in p.parse(body, |_| ()) {
                    let again = parse(&write(std::slice::from_ref(&m)), is_sadr);
                    assert_eq!(again.1, [], "{m:?}");
                    let is_exact = !matches!(m, Message::Ihu { .. } | Message::Update(_));
                    assert!(!is_exact || again.0 == [m]);
                }
            }
        }
    }
}
