//! Messages of BMP version 3: RFC 7854, RFC 8671, RFC 9069 and RFC 9972.

use bird_core::bgpwatch::BgpDownReason;
use bird_core::lib::bytes::{put_u16, PutBytes};
use bird_core::lib::text::encode;
use bird_core::prelude::*;
use bird_proto_bgp::af::Afi;
use bird_proto_bgp::proto::HEADER_LENGTH;

const VERSION: u8 = 3;

/// Types of messages.
pub const ROUTE_MONITORING: u8 = 0;
pub const STATISTICS: u8 = 1;
const PEER_DOWN: u8 = 2;
const PEER_UP: u8 = 3;
const INITIATION: u8 = 4;
const TERMINATION: u8 = 5;
const ROUTE_MIRRORING: u8 = 6;

/// Types of peers.
pub const PEER_GLOBAL: u8 = 0;
pub const PEER_RD: u8 = 1;
pub const PEER_LOCAL: u8 = 2;
pub const PEER_LOC_RIB: u8 = 3;

/// Flags of peers.
pub const FLAG_IPV6: u8 = 0x80;
pub const FLAG_POST_POLICY: u8 = 0x40;
/// AS_PATH has AS numbers of 2 octets.
pub const FLAG_AS2: u8 = 0x20;
pub const FLAG_OUT: u8 = 0x10;

/// Types of additional information.
const INFO_SYS_DESCR: u16 = 1;
const INFO_SYS_NAME: u16 = 2;
const INFO_TABLE_NAME: u16 = 3;

/// Session administratively closed.
const TERM_ADMIN: u16 = 0;

/// Types of BGP messages.
pub const BGP_OPEN: u8 = 1;
const BGP_UPDATE: u8 = 2;
const BGP_NOTIFICATION: u8 = 3;

/// What identifies a peer, or an instance of Loc-RIB (`struct bmp_peer_hdr_info`).
#[derive(Clone, Debug, PartialEq)]
pub struct PeerId {
    pub ty: u8,
    pub distinguisher: u64,
    pub address: IpAddr,
    pub asn: u32,
    pub id: u32,
}

impl PeerId {
    /// Per-peer header (`bmp_put_per_peer_hdr`).
    fn write(&self, b: &mut Vec<u8>, flags: u8, time: Btime) {
        let is_ip6 = self.ty != PEER_LOC_RIB && !self.address.is_ip4();
        b.p8(self.ty);
        b.p8(flags | if is_ip6 { FLAG_IPV6 } else { 0 });
        b.p64(self.distinguisher);
        write_addr(b, self.address);
        b.p32(self.asn);
        b.p32(self.id);
        b.put(&time_octets(time));
    }
}
/// Seconds and microseconds.
fn time_octets(time: Btime) -> [u8; 8] {
    let (s, us) = (time.0.div_euclid(1_000_000) as u32, time.0.rem_euclid(1_000_000) as u32);
    (u64::from(s) << 32 | u64::from(us)).to_be_bytes()
}
/// IPv4 addresses are at the end after zeros.
fn write_addr(b: &mut Vec<u8>, a: IpAddr) {
    if a.is_ip4() {
        b.put(&[0; 12]);
        b.p_ip4(a.to_ip4());
    } else {
        b.put(&a.octets());
    }
}
fn write_info(b: &mut Vec<u8>, ty: u16, data: &[u8]) {
    let data = &data[..data.len().min(u16::MAX.into())];
    b.p16(ty);
    b.p16(data.len() as u16);
    b.put(data);
}
/// A BGP message; its length is filled in.
pub fn write_bgp(b: &mut Vec<u8>, ty: u8, body: impl FnOnce(&mut Vec<u8>)) {
    let start = b.len();
    b.put(&[0xff; 16]);
    b.p16(0);
    b.p8(ty);
    debug_assert_eq!(b.len() - start, HEADER_LENGTH);
    body(b);
    let len = (b.len() - start) as u16;
    put_u16(&mut b[start + 16..], len);
}

/// Replace contents of the buffer by a message.
fn write(b: &mut Vec<u8>, ty: u8, body: impl FnOnce(&mut Vec<u8>)) {
    b.clear();
    b.p8(VERSION);
    b.p32(0);
    b.p8(ty);
    body(b);
    let len = (b.len() as u32).to_be_bytes();
    b[1..5].copy_from_slice(&len);
}

pub fn initiation(b: &mut Vec<u8>, description: &str, name: &str) {
    write(b, INITIATION, |b| {
        write_info(b, INFO_SYS_DESCR, &encode(description));
        write_info(b, INFO_SYS_NAME, &encode(name));
    });
}
pub fn termination(b: &mut Vec<u8>) {
    write(b, TERMINATION, |b| write_info(b, 1, &TERM_ADMIN.to_be_bytes()));
}

/// Ends of a TCP connection.
#[derive(Default)]
pub struct Ends {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_port: u16,
}

/// Both OPEN messages are complete. The name belongs to an instance of Loc-RIB.
pub fn peer_up(
    b: &mut Vec<u8>,
    peer: &PeerId,
    ends: &Ends,
    sent: &[u8],
    received: &[u8],
    name: Option<&str>,
) {
    write(b, PEER_UP, |b| {
        peer.write(b, 0, Btime::ZERO);
        write_addr(b, ends.local_ip);
        b.p16(ends.local_port);
        b.p16(ends.remote_port);
        b.put(sent);
        b.put(received);
        if let Some(name) = name {
            write_info(b, INFO_TABLE_NAME, &encode(name));
        }
    });
}

/// Reasons given in the message Peer Down.
pub enum DownReason<'a> {
    Bgp(&'a BgpDownReason),
    /// The peer is not monitored any more.
    Deconfigured,
    /// End of an instance of Loc-RIB with its name.
    LocRib(&'a str),
}
pub fn peer_down(b: &mut Vec<u8>, peer: &PeerId, reason: DownReason) {
    write(b, PEER_DOWN, |b| {
        peer.write(b, 0, Btime::ZERO);
        let (code, n) = match reason {
            DownReason::Bgp(BgpDownReason::Sent(n)) => (1, n),
            DownReason::Bgp(BgpDownReason::Closed(event)) => {
                b.p8(2);
                return b.p16(*event);
            }
            DownReason::Bgp(BgpDownReason::Received(n)) => (3, n),
            DownReason::Bgp(BgpDownReason::Lost) => return b.p8(4),
            DownReason::Deconfigured => return b.p8(5),
            DownReason::LocRib(name) => {
                b.p8(6);
                return write_info(b, INFO_TABLE_NAME, &encode(name));
            }
        };
        b.p8(code);
        write_bgp(b, BGP_NOTIFICATION, |b| {
            b.p8(n.code);
            b.p8(n.subcode);
            b.put(&n.data);
        });
    });
}

/// Beginning of all messages Route Monitoring of a stream, up to the body of the UPDATE.
/// Only lengths and times differ.
pub struct RouteHeader([u8; RouteHeader::LENGTH]);

impl RouteHeader {
    const COMMON: usize = 6;
    const PEER: usize = 42;
    /// Position of the time, which is the last in the header of the peer
    const TIME: usize = Self::COMMON + Self::PEER - 8;
    const UPDATE: usize = Self::COMMON + Self::PEER;
    const LENGTH: usize = Self::UPDATE + HEADER_LENGTH;

    pub fn new(peer: &PeerId, flags: u8) -> RouteHeader {
        let mut b = vec![];
        write(&mut b, ROUTE_MONITORING, |b| {
            peer.write(b, flags, Btime::ZERO);
            write_bgp(b, BGP_UPDATE, |_| {});
        });
        let mut header = [0; Self::LENGTH];
        header.copy_from_slice(&b);
        RouteHeader(header)
    }
    /// Replace contents of the buffer by a message. The function appends the body and
    /// tells whether that was possible.
    pub fn message(&self, b: &mut Vec<u8>, time: Btime, body: impl FnOnce(&mut Vec<u8>) -> bool) -> bool {
        b.clear();
        b.extend_from_slice(&self.0);
        let is_ok = body(b);
        let (len, update_len) = (b.len() as u32, (b.len() - Self::UPDATE) as u16);
        let (head, tail) = b.split_at_mut(Self::UPDATE);
        head[1..5].copy_from_slice(&len.to_be_bytes());
        head[Self::TIME..].copy_from_slice(&time_octets(time));
        put_u16(&mut tail[16..], update_len);
        is_ok
    }
}
/// Copy of a received message.
pub fn route_mirroring(b: &mut Vec<u8>, peer: &PeerId, time: Btime, data: &[u8]) {
    write(b, ROUTE_MIRRORING, |b| {
        peer.write(b, 0, time);
        write_info(b, 0, data);
    });
}

/// Statistics of one peer.
pub struct Statistics<'a> {
    b: &'a mut Vec<u8>,
    count: u32,
}
impl Statistics<'_> {
    pub fn counter(&mut self, ty: u16, value: u32) {
        write_info(self.b, ty, &value.to_be_bytes());
        self.count += 1;
    }
    pub fn gauge(&mut self, ty: u16, value: u64) {
        write_info(self.b, ty, &value.to_be_bytes());
        self.count += 1;
    }
    /// Gauge of an address family.
    pub fn family_gauge(&mut self, ty: u16, afi: Afi, value: u64) {
        self.b.p16(ty);
        self.b.p16(11);
        self.b.put(&afi.to_bytes3());
        self.b.p64(value);
        self.count += 1;
    }
}
pub fn statistics(b: &mut Vec<u8>, peer: &PeerId, time: Btime, body: impl FnOnce(&mut Statistics)) {
    write(b, STATISTICS, |b| {
        peer.write(b, 0, time);
        let pos = b.len();
        b.p32(0);
        let mut s = Statistics { b, count: 0 };
        body(&mut s);
        let count = s.count;
        b[pos..pos + 4].copy_from_slice(&count.to_be_bytes());
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_core::bgpwatch::BgpNotification;

    fn peer() -> PeerId {
        PeerId {
            ty: PEER_RD,
            distinguisher: 0x0001_0a00_0001_0007,
            address: IpAddr::parse("192.0.2.1").unwrap(),
            asn: 65001,
            id: 0x01020304,
        }
    }

    #[test]
    fn headers() {
        let mut b = vec![1, 2, 3];
        let header = RouteHeader::new(&peer(), FLAG_POST_POLICY);
        header.message(&mut b, Btime(9_000_001), |_| true);
        header.message(&mut b, Btime(1_500_000), |b| {
            b.put(&[0; 4]);
            true
        });
        assert_eq!(b.len(), 6 + 42 + 23);
        assert_eq!(b[..6], [3, 0, 0, 0, 71, 0]);
        assert_eq!(b[6..16], [1, 0x40, 0, 1, 10, 0, 0, 1, 0, 7]);
        assert_eq!(b[16..32], [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1]);
        assert_eq!(b[32..48], [0, 0, 0xfd, 0xe9, 1, 2, 3, 4, 0, 0, 0, 1, 0, 7, 0xa1, 0x20]);
        assert_eq!(b[48..], [&[0xff; 16][..], &[0, 23, 2, 0, 0, 0, 0]].concat());
    }

    #[test]
    fn reasons_of_the_end() {
        let n = BgpNotification { code: 6, subcode: 2, data: [9][..].into() };
        let mut b = vec![];
        let mut reason = |r: DownReason| {
            peer_down(&mut b, &peer(), r);
            b[48..].to_vec()
        };
        let message = [&[0xff; 16][..], &[0, 22, 3, 6, 2, 9]].concat();
        assert_eq!(reason(DownReason::Bgp(&BgpDownReason::Sent(n.clone()))), [&[1], &message[..]].concat());
        assert_eq!(reason(DownReason::Bgp(&BgpDownReason::Received(n))), [&[3], &message[..]].concat());
        assert_eq!(reason(DownReason::Bgp(&BgpDownReason::Closed(29))), [2, 0, 29]);
        assert_eq!(reason(DownReason::Bgp(&BgpDownReason::Lost)), [4]);
        assert_eq!(reason(DownReason::Deconfigured), [5]);
        assert_eq!(reason(DownReason::LocRib("t1")), [6, 0, 3, 0, 2, b't', b'1']);
    }

    #[test]
    fn statistics_are_counted() {
        let mut b = vec![];
        statistics(&mut b, &peer(), Btime::ZERO, |s| {
            s.counter(0, 5);
            s.family_gauge(9, Afi::IPV6, 6);
            s.gauge(7, 7);
        });
        let want = [
            &[0, 0, 0, 3][..],
            &[0, 0, 0, 4, 0, 0, 0, 5],
            &[0, 9, 0, 11, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 6],
            &[0, 7, 0, 8, 0, 0, 0, 0, 0, 0, 0, 7],
        ];
        assert_eq!(b[48..], want.concat());
    }
}
