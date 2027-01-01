//! Format of packets, without authentication.

use bird_core::lib::bytes::{PutBytes, Reader, Short};
use bird_core::lib::ip::{AddrClass, IP6_MAX_PREFIX_LENGTH};
use bird_core::prelude::*;

/// Version of the header of RFC 2091.
const UPDATE_VERSION: u8 = 1;
const HEADER_LENGTH: usize = 4;
const UPDATE_HEADER_LENGTH: usize = 4;
/// Length of every item after headers: a route, a next hop or authentication.
pub const BLOCK_LENGTH: usize = 20;

const AF_IPV4: u16 = 2;
/// Metric of a RIPng block with a next hop.
const NEXT_HOP_METRIC: u8 = 0xff;

pub mod cmd {
    pub const REQUEST: u8 = 1;
    pub const RESPONSE: u8 = 2;
    // For demand circuits, RFC 2091.
    pub const UPDATE_REQUEST: u8 = 9;
    pub const UPDATE_RESPONSE: u8 = 10;
    pub const UPDATE_ACK: u8 = 11;
}

/// Reason to ignore a packet and a number for the message.
pub type Refusal = (&'static str, u32);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub command: u8,
    pub version: u8,
    /// Present in packets for demand circuits.
    pub update: Option<UpdateHeader>,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct UpdateHeader {
    /// The sender forgot everything it has sent before.
    pub flush: bool,
    pub seq: u16,
}

impl Header {
    pub fn length(&self) -> usize {
        HEADER_LENGTH + if self.update.is_some() { UPDATE_HEADER_LENGTH } else { 0 }
    }
    pub fn write(&self, out: &mut Vec<u8>) {
        out.p8(self.command);
        out.p8(self.version);
        out.p16(0);
        if let Some(u) = self.update {
            out.p8(UPDATE_VERSION);
            out.p8(u.flush.into());
            out.p16(u.seq);
        }
    }
    /// `only` is the required version.
    pub fn parse(pkt: &[u8], only: Option<u8>) -> Result<Header, Refusal> {
        let short = |_: Short| ("too short", pkt.len() as u32);
        let mut r = Reader::new(pkt);
        let (command, version) = (r.u8().map_err(short)?, r.u8().map_err(short)?);
        r.skip(2).map_err(short)?;
        if version == 0 || only.is_some_and(|v| v != version) {
            return Err(("wrong version", version.into()));
        }
        let mut h = Header { command, version, update: None };
        if matches!(command, cmd::UPDATE_REQUEST | cmd::UPDATE_RESPONSE | cmd::UPDATE_ACK) {
            let u: [u8; UPDATE_HEADER_LENGTH] = r.array().map_err(short)?;
            if u[0] != UPDATE_VERSION {
                return Err(("wrong update header version", u[0].into()));
            }
            if u[1] > 1 {
                return Err(("wrong flush value", u[1].into()));
            }
            h.update = Some(UpdateHeader { flush: u[1] == 1, seq: u16::from_be_bytes([u[2], u[3]]) });
        }
        Ok(h)
    }
}

/// Route of RIPv1 and RIPv2 as it is in packets.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Block4 {
    pub family: u16,
    pub tag: u16,
    pub network: Ip4,
    pub netmask: Ip4,
    pub next_hop: Ip4,
    pub metric: u32,
}
/// Route of RIPng.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Block6 {
    pub prefix: Ip6,
    pub tag: u16,
    pub pxlen: u8,
    pub metric: u8,
}

/// How to interpret a missing IPv4 mask in this packet.
#[derive(Clone, Copy)]
pub enum Masks {
    V1,
    /// Local address and prefix length on the link to the sender, if known.
    V2(Option<(Ip4, u8)>),
}

impl Block4 {
    fn parse(b: &[u8; BLOCK_LENGTH]) -> Block4 {
        let word = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        Block4 {
            family: (word(0) >> 16) as u16,
            tag: word(0) as u16,
            network: Ip4(word(4)),
            netmask: Ip4(word(8)),
            next_hop: Ip4(word(12)),
            metric: word(16),
        }
    }
    fn to_bytes(self) -> [u8; BLOCK_LENGTH] {
        let head = (self.family as u32) << 16 | self.tag as u32;
        let words = [head, self.network.0, self.netmask.0, self.next_hop.0, self.metric];
        let mut b = [0; BLOCK_LENGTH];
        for (i, w) in words.into_iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
        }
        b
    }
    /// The mask according to the class of the address, for RIPv1.
    pub fn class_length(&self) -> u8 {
        self.network.class_mask().masklen().unwrap_or(32)
    }
    /// Zero means no mask in RIPv2 (RFC 2453 section 4.3). Infer the
    /// prefix before normalization, using the same rules for queries.
    fn length(&self, masks: Masks) -> Result<u8, &'static str> {
        const AMBIGUOUS: &str = "cannot infer subnet mask";
        if !self.netmask.is_zero() || self.network.is_zero() {
            return self.netmask.masklen().ok_or("invalid prefix length");
        }
        let Masks::V2(subnet) = masks else { return Ok(self.class_length()) };
        let (local, length) = subnet.ok_or(AMBIGUOUS)?;
        if !self.network.is_unicast() {
            return Err(AMBIGUOUS);
        }
        // Only within our own subnetted network can we distinguish hosts
        // from subnets. Elsewhere accept only aligned classful networks.
        let class = self.network.natural_len();
        let subnetted = length > class && self.network.in_net(local, class);
        let len = if subnetted { length } else { class };
        if self.network.and(Ip4::mkmask(len)) == self.network {
            Ok(len)
        } else if subnetted {
            Ok(32)
        } else {
            Err(AMBIGUOUS)
        }
    }
    /// Without fields missing in RIPv1.
    pub fn into_v1(self) -> Block4 {
        Block4 { tag: 0, netmask: Ip4::default(), next_hop: Ip4::default(), ..self }
    }
}
impl Block6 {
    fn parse(b: &[u8; BLOCK_LENGTH]) -> Block6 {
        let (prefix, rest) = (std::array::from_fn(|i| b[i]), [b[16], b[17], b[18], b[19]]);
        Block6 {
            prefix: Ip6::from_bytes(prefix),
            tag: u16::from_be_bytes([rest[0], rest[1]]),
            pxlen: rest[2],
            metric: rest[3],
        }
    }
    fn to_bytes(self) -> [u8; BLOCK_LENGTH] {
        let mut b = [0; BLOCK_LENGTH];
        b[..16].copy_from_slice(&self.prefix.octets());
        b[16..18].copy_from_slice(&self.tag.to_be_bytes());
        (b[18], b[19]) = (self.pxlen, self.metric);
        b
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Block {
    V4(Block4),
    V6(Block6),
}

impl Block {
    /// Item asking for the whole table.
    pub fn whole_table(ng: bool, infinity: u32) -> Block {
        if ng {
            Block::V6(Block6 { metric: infinity as u8, ..Block6::default() })
        } else {
            Block::V4(Block4 { metric: infinity, ..Block4::default() })
        }
    }
    pub fn is_whole_table(&self, infinity: u32) -> bool {
        match self {
            Block::V4(b) => b.family == 0 && b.metric == infinity,
            Block::V6(b) => b.prefix.is_zero() && b.pxlen == 0 && u32::from(b.metric) == infinity,
        }
    }
    /// Route for a packet; the next hop of RIPng is sent separately.
    pub fn route(net: &NetAddr, tag: u16, next_hop: IpAddr, metric: u32) -> Block {
        match *net {
            NetAddr::Ip6 { prefix, pxlen } => Block::V6(Block6 { prefix, tag, pxlen, metric: metric as u8 }),
            _ => Block::V4(Block4 {
                family: AF_IPV4,
                tag,
                network: net.prefix().to_ip4(),
                netmask: Ip4::mkmask(net.pxlen()),
                next_hop: next_hop.to_ip4(),
                metric,
            }),
        }
    }
    /// Next hop of following routes of RIPng.
    pub fn next_hop(a: IpAddr) -> Block {
        Block::V6(Block6 { prefix: a.to_ip6(), metric: NEXT_HOP_METRIC, ..Block6::default() })
    }
    pub fn is_next_hop(&self) -> bool {
        matches!(self, Block::V6(b) if b.metric == NEXT_HOP_METRIC)
    }
    /// Is this a route? Other blocks of RIPv2 are used for authentication.
    pub fn is_route(&self) -> bool {
        match self {
            Block::V4(b) => b.family == AF_IPV4,
            Block::V6(_) => !self.is_next_hop(),
        }
    }
    /// Network of a valid route.
    pub fn network(&self, masks: Masks) -> Option<NetAddr> {
        let mut net = match self {
            _ if !self.is_route() => return None,
            Block::V4(b) => NetAddr::Ip4 { prefix: b.network, pxlen: b.length(masks).ok()? },
            Block::V6(b) if b.pxlen > IP6_MAX_PREFIX_LENGTH => return None,
            Block::V6(b) => NetAddr::Ip6 { prefix: b.prefix, pxlen: b.pxlen },
        };
        net.normalize();
        Some(net)
    }
    pub fn set_metric(&mut self, metric: u32) {
        match self {
            Block::V4(b) => b.metric = metric,
            Block::V6(b) => b.metric = metric as u8,
        }
    }
    pub fn write(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&match self {
            Block::V4(b) => b.to_bytes(),
            Block::V6(b) => b.to_bytes(),
        });
    }
    /// All blocks of a packet after its headers; an incomplete one is ignored.
    pub fn parse_all(data: &[u8], ng: bool) -> impl Iterator<Item = Block> + '_ {
        let blocks = data.as_chunks::<BLOCK_LENGTH>().0.iter();
        blocks.map(move |b| if ng { Block::V6(Block6::parse(b)) } else { Block::V4(Block4::parse(b)) })
    }
}

/// Words of a block with a route which has everything but the network. Usually, routes in a
/// packet do not differ in anything else.
pub struct RouteTemplate([u32; BLOCK_LENGTH / 4]);

impl RouteTemplate {
    /// As [`Block::route`]
    #[inline]
    pub fn new(ng: bool, tag: u16, next_hop: IpAddr, metric: u32) -> RouteTemplate {
        let tag = u32::from(tag);
        RouteTemplate(match ng {
            true => [0, 0, 0, 0, tag << 16 | metric & 0xff],
            false => [u32::from(AF_IPV4) << 16 | tag, 0, 0, next_hop.to_ip4().0, metric],
        })
    }
    #[inline]
    pub fn write(&self, net: &NetAddr, out: &mut Vec<u8>) {
        let mut words = self.0;
        match *net {
            NetAddr::Ip6 { prefix, pxlen } => {
                let RouteTemplate([.., last]) = self;
                let [a, b, c, d] = prefix.words();
                words = [a, b, c, d, last | u32::from(pxlen) << 8];
            }
            NetAddr::Ip4 { prefix, pxlen } => (words[1], words[2]) = (prefix.0, Ip4::mkmask(pxlen).0),
            // Channels of the protocol do not have others.
            _ => return,
        }
        let mut b = [0; BLOCK_LENGTH];
        for (to, word) in b.as_chunks_mut().0.iter_mut().zip(words) {
            *to = word.to_be_bytes();
        }
        out.extend_from_slice(&b);
    }
}

/// Checked route from a response.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RxRoute {
    pub net: NetAddr,
    pub tag: u16,
    /// Zero for the sender.
    pub next_hop: IpAddr,
    /// From one to the infinity.
    pub metric: u32,
}

/// Decoder of routes in a response, which remembers the next hop of RIPng.
pub struct RouteReader {
    pub masks: Masks,
    /// Refuse nonzero values in fields which RIPv1 does not have.
    pub check_zero: bool,
    pub infinity: u32,
    pub next_hop: IpAddr,
}

impl RouteReader {
    /// `None` for a block which is not a route; errors contain the network for
    /// the message.
    pub fn read(&mut self, b: &Block) -> Option<Result<RxRoute, (NetAddr, &'static str)>> {
        if b.is_next_hop() {
            let Block::V6(b) = b else { return None };
            self.next_hop = if b.prefix.is_link_local() { IpAddr(b.prefix) } else { IpAddr::NONE };
            return None;
        }
        b.is_route().then(|| self.check(b))
    }
    fn check(&self, b: &Block) -> Result<RxRoute, (NetAddr, &'static str)> {
        // An invalid length is shown in the message.
        const INVALID: u8 = 255;
        let (mut net, mut tag, mut next_hop, metric) = match b {
            Block::V4(b) => {
                // RIPv1 has no mask, which is checked below.
                let pxlen = if matches!(self.masks, Masks::V1) {
                    b.netmask.masklen().unwrap_or(INVALID)
                } else {
                    b.length(self.masks).map_err(|why| (NetAddr::ip4(b.network, INVALID), why))?
                };
                (NetAddr::Ip4 { prefix: b.network, pxlen }, b.tag, IpAddr::from_ip4(b.next_hop), b.metric)
            }
            Block::V6(b) => {
                let pxlen = if b.pxlen <= IP6_MAX_PREFIX_LENGTH { b.pxlen } else { INVALID };
                (NetAddr::Ip6 { prefix: b.prefix, pxlen }, b.tag, self.next_hop, b.metric.into())
            }
        };
        if next_hop.is_zero2() {
            next_hop = IpAddr::NONE;
        }
        if let (Masks::V1, Block::V4(b)) = (self.masks, b) {
            if self.check_zero && (tag != 0 || !b.netmask.is_zero() || !next_hop.is_zero()) {
                return Err((net, "RIPv1 reserved field is nonzero"));
            }
            net = NetAddr::Ip4 { prefix: b.network, pxlen: b.class_length() };
            (tag, next_hop) = (0, IpAddr::NONE);
        }
        if net.pxlen() == INVALID {
            return Err((net, "invalid prefix length"));
        }
        net.normalize();
        // The class of zero is the one of the default route, but there are no such hosts.
        let is_zero = match &net {
            NetAddr::Ip4 { prefix, pxlen } => prefix.is_zero() && *pxlen >= 8,
            _ => net.prefix().is_zero() && net.pxlen() == IP6_MAX_PREFIX_LENGTH,
        };
        match net.classify() {
            Some((AddrClass::Host, scope)) if scope > Scope::Link && !is_zero => {}
            _ => return Err((net, "invalid prefix")),
        }
        if !(1..=self.infinity).contains(&metric) {
            return Err((net, "invalid metric"));
        }
        Ok(RxRoute { net, tag, next_hop, metric })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_core::lib::bytes::{parse_hex, Hex};

    fn hex(s: &str) -> Vec<u8> {
        parse_hex(&s.replace([' ', '\n'], "")).unwrap()
    }
    fn net(s: &str) -> NetAddr {
        let (a, len) = s.split_once('/').unwrap();
        NetAddr::from_ipa(IpAddr::parse(a).unwrap(), len.parse().unwrap())
    }
    fn ip(s: &str) -> IpAddr {
        IpAddr::parse(s).unwrap()
    }
    fn reader(v1: bool) -> RouteReader {
        let masks = if v1 { Masks::V1 } else { Masks::V2(Some((ip("10.0.1.1").to_ip4(), 24))) };
        RouteReader { masks, check_zero: true, infinity: 16, next_hop: IpAddr::NONE }
    }
    fn read(r: &mut RouteReader, pkt: &[u8], ng: bool) -> Vec<String> {
        let h = Header::parse(pkt, None).unwrap();
        let text = |x: Result<RxRoute, (NetAddr, &str)>| match x {
            Ok(r) => format!("{} tag {} via {} metric {}", r.net, r.tag, r.next_hop, r.metric),
            Err((n, e)) => format!("{n} {e}"),
        };
        Block::parse_all(&pkt[h.length()..], ng).filter_map(|b| r.read(&b)).map(text).collect()
    }

    #[test]
    fn routes_from_a_template() {
        let ng = [("::/0", 1), ("2001:db8::/32", 7), ("2001:db8:1:2:3:4:5:6/128", 16)];
        let v2 = [("0.0.0.0/0", 1), ("10.0.0.0/8", 7), ("192.0.2.129/32", 16)];
        for (is_ng, next_hop, nets) in [(true, "fe80::1", ng), (false, "192.0.2.1", v2)] {
            for (n, metric) in nets {
                for next_hop in [ip(next_hop), IpAddr::NONE] {
                    let (mut a, mut b) = (vec![], vec![]);
                    Block::route(&net(n), 0xabcd, next_hop, metric).write(&mut a);
                    RouteTemplate::new(is_ng, 0xabcd, next_hop, metric).write(&net(n), &mut b);
                    assert_eq!(a, b, "{n}");
                }
            }
        }
    }

    #[test]
    fn response_v2() {
        let pkt = hex("02020000 0002000a c0a80100 ffffff00 0a000001 00000003
             ffff0002 61626300 00000000 00000000 00000000
             00020000 0a000001 ff000000 00000000 00000010
             00020000 0a000000 ff00ff00 00000000 00000001
             00020000 7f000000 ff000000 00000000 00000001
             00020000 0a000000 ff000000 00000000 00000011");
        assert_eq!(
            read(&mut reader(false), &pkt, false),
            [
                "192.168.1.0/24 tag 10 via 10.0.0.1 metric 3",
                "10.0.0.0/8 tag 0 via :: metric 16",
                "10.0.0.0/255 invalid prefix length",
                "127.0.0.0/8 invalid prefix",
                "10.0.0.0/8 invalid metric",
            ]
        );
        let mut out = vec![];
        Header { command: cmd::RESPONSE, version: 2, update: None }.write(&mut out);
        Block::route(&net("192.168.1.0/24"), 10, ip("10.0.0.1"), 3).write(&mut out);
        assert_eq!(Hex(&out).to_string(), Hex(&pkt[..24]).to_string());
    }

    #[test]
    fn response_v1() {
        let pkt = hex("02010000 00020000 0a000000 00000000 00000000 00000001
             00020000 0a010203 00000000 00000000 00000001
             00020000 00000000 00000000 00000000 00000001
             00020001 0b000000 00000000 00000000 00000001
             00020000 0b000000 ff000000 00000000 00000001");
        assert_eq!(
            read(&mut reader(true), &pkt, false),
            [
                "10.0.0.0/8 tag 0 via :: metric 1",
                "10.1.2.3/32 tag 0 via :: metric 1",
                "0.0.0.0/0 tag 0 via :: metric 1",
                "11.0.0.0/0 RIPv1 reserved field is nonzero",
                "11.0.0.0/8 RIPv1 reserved field is nonzero",
            ]
        );
        let mut r = RouteReader { check_zero: false, ..reader(true) };
        assert_eq!(read(&mut r, &pkt, false)[3], "11.0.0.0/8 tag 0 via :: metric 1");
    }

    /// Entries without a mask, and others which RFC 2453 3.9.2 and RFC 2080 2.4.2 do not allow.
    #[test]
    fn validation() {
        let route = |a: &str, mask: &str, metric| {
            Block::V4(Block4 {
                family: AF_IPV4,
                tag: 7,
                network: ip(a).to_ip4(),
                netmask: ip(mask).to_ip4(),
                next_hop: ip("10.0.0.1").to_ip4(),
                metric,
            })
        };
        let check = |r: &mut RouteReader, b: Block| match r.read(&b).unwrap() {
            Ok(r) => format!("{} tag {} via {}", r.net, r.tag, r.next_hop),
            Err((n, e)) => format!("{n} {e}"),
        };
        for (a, mask, want) in [
            // The mask is not zero but missing (RFC 2453 4.3).
            ("10.0.0.0", "0.0.0.0", "10.0.0.0/24 tag 7 via 10.0.0.1"),
            ("172.16.0.0", "0.0.0.0", "172.16.0.0/16 tag 7 via 10.0.0.1"),
            ("10.1.2.3", "0.0.0.0", "10.1.2.3/32 tag 7 via 10.0.0.1"),
            ("127.0.0.0", "0.0.0.0", "127.0.0.0/8 invalid prefix"),
            ("0.0.0.0", "0.0.0.0", "0.0.0.0/0 tag 7 via 10.0.0.1"),
            ("0.0.0.0", "128.0.0.0", "0.0.0.0/1 tag 7 via 10.0.0.1"),
            ("0.0.0.0", "255.0.0.0", "0.0.0.0/8 invalid prefix"),
            ("0.0.0.0", "255.255.255.255", "0.0.0.0/32 invalid prefix"),
        ] {
            assert_eq!(check(&mut reader(false), route(a, mask, 1)), want);
        }
        let mut r = reader(true);
        r.check_zero = false;
        assert_eq!(check(&mut r, route("10.0.0.0", "255.255.0.0", 1)), "10.0.0.0/8 tag 0 via ::");
        // Without a matching local address, only defaults and explicit masks are safe.
        let masks = Masks::V2(None);
        assert_eq!(route("10.0.0.0", "0.0.0.0", 0).network(masks), None);
        assert_eq!(route("0.0.0.0", "0.0.0.0", 0).network(masks), Some(net("0.0.0.0/0")));
        assert_eq!(route("10.0.0.0", "255.0.0.0", 0).network(masks), Some(net("10.0.0.0/8")));

        for n in ["10.7.0.0/16", "2001:db8::/32"] {
            for (metric, is_valid) in [(0, false), (1, true), (16, true), (17, false)] {
                let result = reader(false).read(&Block::route(&net(n), 0, IpAddr::NONE, metric)).unwrap();
                assert_eq!(result.err(), (!is_valid).then(|| (net(n), "invalid metric")), "{metric}");
            }
        }
        let v6 = |n: &str| check(&mut reader(false), Block::route(&net(n), 0, IpAddr::NONE, 1));
        assert_eq!(v6("2001:db8::/0"), "::/0 tag 0 via ::");
        assert_eq!(v6("::/128"), "::/128 invalid prefix");
    }

    #[test]
    fn response_ng() {
        let next = |a: &str| Block::next_hop(ip(a));
        let route = |n: &str| Block::route(&net(n), 7, ip("fe80::9"), 2);
        let mut pkt = vec![];
        Header { command: cmd::RESPONSE, version: 1, update: None }.write(&mut pkt);
        let blocks = [
            route("2001:db8:1::/48"),
            next("fe80::1"),
            route("2001:db8:2::/48"),
            next("2001:db8::1"),
            route("2001:db8:3::/48"),
            route("fe80::/10"),
            Block::V6(Block6 { pxlen: 129, ..Block6::default() }),
        ];
        blocks.iter().for_each(|b| b.write(&mut pkt));
        assert_eq!(
            read(&mut reader(false), &pkt, true),
            [
                "2001:db8:1::/48 tag 7 via :: metric 2",
                "2001:db8:2::/48 tag 7 via fe80::1 metric 2",
                "2001:db8:3::/48 tag 7 via :: metric 2",
                "fe80::/10 invalid prefix",
                "::/255 invalid prefix length",
            ]
        );
    }

    #[test]
    fn headers() {
        let parse = |s: &str, only| Header::parse(&hex(s), only);
        assert_eq!(parse("0102", None), Err(("too short", 2)));
        assert_eq!(parse("01000000", None), Err(("wrong version", 0)));
        assert_eq!(parse("01010000", Some(2)), Err(("wrong version", 1)));
        assert_eq!(parse("01050000", None).map(|h| h.version), Ok(5));
        assert_eq!(parse("09020000 0100", None), Err(("too short", 6)));
        assert_eq!(parse("09020000 02000000", None), Err(("wrong update header version", 2)));
        assert_eq!(parse("09020000 01020000", None), Err(("wrong flush value", 2)));
        let h = parse("0b020000 01011234", None).unwrap();
        assert_eq!(h.update, Some(UpdateHeader { flush: true, seq: 0x1234 }));
        let mut out = vec![];
        h.write(&mut out);
        assert_eq!((Hex(&out).to_string(), h.length()), ("0b:02:00:00:01:01:12:34".into(), 8));
    }

    #[test]
    fn whole_table() {
        for ng in [false, true] {
            let b = Block::whole_table(ng, 16);
            let mut out = vec![];
            b.write(&mut out);
            assert_eq!(out.len(), BLOCK_LENGTH);
            assert_eq!(Block::parse_all(&out, ng).collect::<Vec<_>>(), [b]);
            assert!(b.is_whole_table(16) && !b.is_whole_table(17));
        }
        assert!(!Block::route(&net("0.0.0.0/0"), 0, IpAddr::NONE, 16).is_whole_table(16));
        assert!(!Block::route(&net("::/1"), 0, IpAddr::NONE, 16).is_whole_table(16));
    }

    /// Damaged packets give only valid routes and no panic.
    #[test]
    fn mutated_packets() {
        let mut pkt = vec![];
        Header {
            command: cmd::UPDATE_RESPONSE,
            version: 2,
            update: Some(UpdateHeader { flush: true, seq: 1 }),
        }
        .write(&mut pkt);
        Block::route(&net("192.168.1.0/24"), 10, ip("10.0.0.1"), 3).write(&mut pkt);
        Block::route(&net("2001:db8::/32"), 10, IpAddr::NONE, 3).write(&mut pkt);
        Block::next_hop(ip("fe80::1")).write(&mut pkt);
        let mut rng = Lcg(1);
        for _ in 0..100_000 {
            let mut p = pkt.clone();
            for _ in 0..rng.below(4) {
                let i = rng.below(p.len());
                p[i] = rng.below(256) as u8;
            }
            p.truncate(rng.below(p.len() + 1));
            let Ok(h) = Header::parse(&p, None) else { continue };
            for ng in [false, true] {
                let mut r = reader(p[1] == 1 && !ng);
                for b in Block::parse_all(&p[h.length()..], ng) {
                    if let Some(Ok(route)) = r.read(&b) {
                        assert!(route.net.validate() && route.metric <= 16, "{route:?}");
                    }
                }
            }
        }
    }

    /// Random numbers which are always the same.
    struct Lcg(u64);
    impl Lcg {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) as usize % n
        }
    }
}
