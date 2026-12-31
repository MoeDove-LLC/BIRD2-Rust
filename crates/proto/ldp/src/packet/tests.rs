//! Octets written from the figures of the RFCs, every kind of error, and random changes.

use super::*;
use bird_lib::bytes::parse_hex;

const OURS: u32 = 0xc000_0201;
/// Header of a PDU from 192.0.2.1:0 without its length.
const SENDER: &str = "c0000201 0000";

fn net(s: &str) -> NetAddr {
    let (a, len) = s.split_once('/').unwrap();
    NetAddr::from_ipa(IpAddr::parse(a).unwrap(), len.parse().unwrap())
}
fn nets(all: &[&str]) -> Fec {
    Fec::Nets(all.iter().map(|s| net(s)).collect())
}
fn mapping(fec: Fec, label: u32) -> LabelMessage {
    LabelMessage::new(LabelKind::Mapping, fec, Some(label))
}
fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    parse_hex(&s).unwrap()
}
/// A PDU with one message: type, identifier 7 and contents.
fn pdu(kind: u16, contents: &str) -> Vec<u8> {
    let contents = hex(contents);
    let message = contents.len() + 4;
    let header = format!("0001 {:04x} {SENDER} {kind:04x} {message:04x} 00000007", message + 10);
    [hex(&header), contents].concat()
}
fn decode_all(data: &[u8]) -> Vec<Result<Message, Fault>> {
    let (pdu, len) = first_pdu(data, MAX_PDU.into()).unwrap().unwrap();
    assert_eq!(len, data.len());
    pdu.collect()
}
/// What becomes of a message with these contents.
fn status(kind: u16, contents: &str) -> Option<Status> {
    let mut all = decode_all(&pdu(kind, contents));
    assert_eq!(all.len(), 1);
    let fault = all.remove(0).err()?;
    assert_eq!((fault.event.message, fault.event.kind), (7, kind & 0x7fff));
    Some(fault.event.status)
}

/// Every kind of message with every parameter.
fn samples() -> Vec<Body> {
    let event = |status, message, kind| Event { status, message, kind };
    let hello = Hello {
        hold: 15,
        targeted: false,
        request: false,
        ttl_security: true,
        transport: Some(Ip4(OURS)),
        transport6: None,
        sequence: Some(9),
    };
    let init = Init {
        keepalive: 180,
        on_demand: false,
        loop_detection: false,
        path_limit: 0,
        max_pdu: 4096,
        receiver: LdpId::platform(0xc000_0202),
        restart: None,
        capabilities: vec![],
    };
    let all = vec![Capability::Dynamic, Capability::TypedWildcard, Capability::UnknownNotification];
    let notification = Notification::from(event(Status::NO_ROUTE, 77, kind::REQUEST));
    let address = |withdraw, family, list: &[&str]| {
        let addresses = list.iter().map(|a| IpAddr::parse(a).unwrap()).collect();
        Body::Address(AddressMessage { withdraw, family, addresses })
    };
    let label = |kind, fec, label| LabelMessage::new(kind, fec, label);
    let one = || nets(&["192.0.2.9/32"]);
    vec![
        Body::Hello(hello.clone()),
        Body::Hello(Hello {
            targeted: true,
            request: true,
            ttl_security: false,
            sequence: None,
            ..hello.clone()
        }),
        Body::Hello(Hello { transport: None, transport6: Some(Ip6::parse("2001:db8::1").unwrap()), ..hello }),
        Body::Init(init.clone()),
        Body::Init(Init {
            on_demand: true,
            loop_detection: true,
            path_limit: 32,
            restart: Some(Restart { reconnect: 120_000, recovery: 60_000 }),
            capabilities: all.clone(),
            ..init
        }),
        Body::KeepAlive,
        Body::Capability(all),
        Body::Notification(notification.clone()),
        Body::Notification(Notification {
            extended: Some(5),
            pdu: Some(vec![1, 2, 3]),
            message: Some(vec![]),
            tlvs: Some(hex("7e00 0001 05")),
            ..Event::from(Status::UNKNOWN_TLV).into()
        }),
        Body::Notification(Notification { request: Some(77), ..notification }),
        Body::Notification(Notification {
            fec: Some(Fec::Family(Family::Ip4)),
            ..Event::from(Status::END_OF_LIB).into()
        }),
        address(false, Family::Ip4, &["10.0.0.1", "10.0.1.1"]),
        address(true, Family::Ip4, &["10.0.0.1"]),
        address(false, Family::Ip6, &["2001:db8::1", "fe80::1"]),
        address(false, Family::Ip4, &[]),
        Body::Label(mapping(one(), 100_007)),
        Body::Label(mapping(nets(&["0.0.0.0/0", "10.0.0.0/8", "10.128.0.0/9", "2001:db8:1::/48"]), 3)),
        Body::Label(LabelMessage {
            request: Some(5),
            hops: Some(3),
            path: Some(vec![1, 2, 3]),
            unknown: hex("c601 0002 05dc"),
            ..mapping(one(), LAST_LABEL)
        }),
        Body::Label(mapping(one(), EXPLICIT_NULL)),
        Body::Label(mapping(nets(&["2001:db8::9/128"]), EXPLICIT_NULL6)),
        Body::Label(LabelMessage { hops: Some(1), ..label(LabelKind::Request, one(), None) }),
        Body::Label(label(LabelKind::Request, Fec::Family(Family::Ip6), None)),
        Body::Label(label(LabelKind::Withdraw, one(), Some(16))),
        Body::Label(label(LabelKind::Withdraw, Fec::All, None)),
        Body::Label(label(LabelKind::Withdraw, Fec::Family(Family::Ip4), None)),
        Body::Label(label(LabelKind::Release, Fec::All, Some(17))),
        Body::Label(LabelMessage {
            event: Some(event(Status::LOOP_DETECTED, 8, kind::MAPPING)),
            ..label(LabelKind::Release, one(), Some(3))
        }),
        Body::Label(LabelMessage { request: Some(5), ..label(LabelKind::Abort, one(), None) }),
    ]
}

#[test]
fn everything_is_read_as_it_was_written() {
    let mut w = Writer::new(LdpId::platform(OURS));
    for (i, body) in samples().iter().enumerate() {
        let id = w.push(body);
        assert_eq!(id, i as u32 + 1);
    }
    let data = w.take();
    let mut rest = &data[..];
    let mut read = vec![];
    while let Some((pdu, len)) = first_pdu(rest, MAX_PDU.into()).unwrap() {
        assert_eq!(pdu.sender, LdpId::platform(OURS));
        read.extend(pdu.map(|m| m.unwrap()));
        rest = &rest[len..];
    }
    assert!(rest.is_empty());
    let expected = samples().into_iter().enumerate().map(|(i, body)| Message { id: i as u32 + 1, body });
    assert_eq!(read, expected.collect::<Vec<_>>());
}

/// The figures of RFC 5036 3.5, RFC 6720 2.1, RFC 3478 2, RFC 5561 9, RFC 5918 and RFC 5919.
#[test]
fn octets_of_messages() {
    let cases = [
        (0, "0100 001c", "0400 0004 000f 2000  0401 0004 c0000201  0402 0004 00000009"),
        (1, "0100 0014", "0400 0004 000f c000  0401 0004 c0000201"),
        (3, "0200 0016", "0500 000e 0001 00b4 00 00 1000 c0000202 0000"),
        (
            4,
            "0200 0035",
            "0500 000e 0001 00b4 c0 20 1000 c0000202 0000  8503 000c 0001 0000 0001d4c0 0000ea60
             8506 0001 80  850b 0001 80  8603 0001 80",
        ),
        (5, "0201 0004", ""),
        (7, "0001 0012", "0300 000a 0000000d 0000004d 0401"),
        (10, "0001 001b", "0300 000a 0000002f 00000000 0000  0100 0005 05 02 02 0001"),
        (11, "0300 0012", "0101 000a 0001 0a000001 0a000101"),
        (12, "0301 000e", "0101 0006 0001 0a000001"),
        (15, "0400 0018", "0100 0008 02 0001 20 c0000209  0200 0004 000186a7"),
        (
            16,
            "0400 0029",
            "0100 0019 02000100 02000108 0a 02000109 0a80 02000230 20010db80001  0200 0004 00000003",
        ),
        (
            17,
            "0400 003b",
            "0100 0008 02 0001 20 c0000209  0200 0004 000fffff  0600 0004 00000005  0103 0001 03
             0104 000c 00000001 00000002 00000003  c601 0002 05dc",
        ),
        (20, "0401 0015", "0100 0008 02 0001 20 c0000209  0103 0001 01"),
        (21, "0401 000d", "0100 0005 05 02 02 0002"),
        (23, "0402 0009", "0100 0001 01"),
        (25, "0403 0011", "0100 0001 01  0200 0004 00000011"),
        (
            26,
            "0403 0026",
            "0100 0008 02 0001 20 c0000209  0200 0004 00000003  8300 000a 0000000b 00000008 0400",
        ),
        (27, "0404 0018", "0100 0008 02 0001 20 c0000209  0600 0004 00000005"),
    ];
    for (i, header, contents) in cases {
        let body = &samples()[i];
        let data = datagram(LdpId::platform(OURS), body);
        let message = format!("{header} 00000001 {contents}");
        let len = hex(&message).len() + LDP_ID_LEN;
        assert_eq!(data, hex(&format!("0001 {len:04x} {SENDER} {message}")), "{body:?}");
    }
}

/// Header errors, which end every session (RFC 5036 3.5.1.2.1).
#[test]
fn headers() {
    let good = pdu(kind::KEEPALIVE, "");
    let check = |change: &[(usize, u8)]| {
        let mut data = good.clone();
        change.iter().for_each(|(i, v)| data[*i] = *v);
        first_pdu(&data, 300).map(|p| p.map(|(_, len)| len))
    };
    assert_eq!(check(&[]), Ok(Some(18)));
    assert_eq!(check(&[(1, 2)]), Err(Status::BAD_VERSION));
    assert_eq!(check(&[(0, 1)]), Err(Status::BAD_VERSION));
    assert_eq!(check(&[(3, 13)]), Err(Status::BAD_PDU_LENGTH));
    assert_eq!(check(&[(2, 1), (3, 45)]), Err(Status::BAD_PDU_LENGTH));
    assert_eq!(check(&[(2, 1), (3, 44)]), Ok(None));
    // An error is seen as soon as its octets are there.
    assert_eq!(first_pdu(&[0, 2], 300).err(), Some(Status::BAD_VERSION));
    assert_eq!(first_pdu(&[0, 1, 9, 0], 300).err(), Some(Status::BAD_PDU_LENGTH));
    for n in 0..good.len() {
        assert_eq!(first_pdu(&good[..n], 300).map(|p| p.is_none()), Ok(true));
    }
}

#[test]
fn lengths_of_messages() {
    let status = |message: &str| {
        let message = hex(message);
        let header = hex(&format!("0001 {:04x} {SENDER}", message.len() + LDP_ID_LEN));
        let all = decode_all(&[header, message].concat());
        all.into_iter().map(|m| m.map(|m| m.id).map_err(|f| f.event.status)).collect::<Vec<_>>()
    };
    let bad = Err(Status::BAD_MESSAGE_LENGTH);
    // Too long, too short for an identifier, no complete header; nothing is read after that.
    assert_eq!(status("0201 0005 00000001"), [bad]);
    assert_eq!(status("0201 0003 00000001"), [bad]);
    assert_eq!(status("0201 0004 00000001 0201 00"), [Ok(1), bad]);
    assert_eq!(status("0201 0004 00000001 0201 0004 00000002"), [Ok(1), Ok(2)]);
    // Other errors do not stop reading.
    assert_eq!(status("0299 0004 00000001 0201 0004 00000002"), [Err(Status::UNKNOWN_MESSAGE), Ok(2)]);
}

/// One line for every way in which contents are wrong.
#[test]
fn errors_of_contents() {
    use kind::*;
    let fec = "0100 0008 02 0001 20 c0000209";
    let label = "0200 0004 00000010";
    let session = "0500 000e 0001 00b4 00 00 1000 c0000202 0000";
    let ok = [
        (KEEPALIVE, String::new()),
        // Unknown TLVs with the bit U
        (KEEPALIVE, "be00 0000".into()),
        (HELLO, "0400 0004 ffff 1fff".into()),
        // Parameters in another order
        (MAPPING, format!("{label} {fec}")),
        // A typed wildcard hides other elements
        (WITHDRAW, "0100 000d 02 0001 20 c0000209 05 02 02 0001".into()),
        // The state bit of a capability does not matter here
        (INIT, format!("{session} 8506 0001 00")),
        // Fault tolerance of RFC 3479 does not concern us
        (INIT, format!("{session} 8503 000c 8000 0000 00000001 00000001")),
        (CAPABILITY, "8506 0001 80 8503 000c 0001 0000 00000001 00000001 8999 0001 80".into()),
    ];
    for (kind, contents) in ok {
        assert_eq!(status(kind, &contents), None, "{kind:04x} {contents}");
    }
    let bad = [
        (0x0299, String::new(), Status::UNKNOWN_MESSAGE),
        (0x3e01, "00000001".into(), Status::UNKNOWN_MESSAGE),
        (KEEPALIVE, "3e00 0000".into(), Status::UNKNOWN_TLV),
        (MAPPING, format!("{fec} {label} 0500 0000"), Status::UNKNOWN_TLV),
        (MAPPING, format!("{fec} 0201 0004 00010001"), Status::UNKNOWN_TLV),
        (KEEPALIVE, "be00 0001".into(), Status::BAD_TLV_LENGTH),
        (KEEPALIVE, "be00 00".into(), Status::BAD_TLV_LENGTH),
        (NOTIFICATION, "0300 0009 00000000 00000000 00".into(), Status::BAD_TLV_LENGTH),
        (NOTIFICATION, String::new(), Status::MISSING_PARAMETERS),
        (HELLO, "0401 0004 c0000201".into(), Status::MISSING_PARAMETERS),
        (HELLO, "0400 0003 000f 00".into(), Status::BAD_TLV_LENGTH),
        (INIT, String::new(), Status::MISSING_PARAMETERS),
        (INIT, session.replace("000e 0001", "000e 0002"), Status::BAD_VERSION),
        (INIT, "0500 000d 0001 00b4 00 00 1000 c0000202 00".into(), Status::BAD_TLV_LENGTH),
        (INIT, format!("{session} 0999 0001 80"), Status::UNSUPPORTED_CAPABILITY),
        (INIT, format!("{session} 8506 0001 80 8506 0001 80"), Status::MALFORMED_TLV),
        (INIT, format!("{session} 8506 0002 8000"), Status::BAD_TLV_LENGTH),
        // Parameters of links which we do not have
        (INIT, format!("{session} 0501 0004 00000000"), Status::UNSUPPORTED_CAPABILITY),
        (CAPABILITY, "0999 0001 80".into(), Status::UNSUPPORTED_CAPABILITY),
        (CAPABILITY, "850b 0001 80 850b 0001 00".into(), Status::MALFORMED_TLV),
        (ADDRESS, String::new(), Status::MISSING_PARAMETERS),
        (ADDRESS, "0101 0008 0019 0a000001 0000".into(), Status::UNSUPPORTED_FAMILY),
        (ADDRESS, "0101 0005 0001 0a0000".into(), Status::BAD_TLV_LENGTH),
        (ADDRESS, "0101 0001 00".into(), Status::BAD_TLV_LENGTH),
        (MAPPING, fec.into(), Status::MISSING_PARAMETERS),
        (MAPPING, label.into(), Status::MISSING_PARAMETERS),
        (ABORT, fec.into(), Status::MISSING_PARAMETERS),
        // Classes
        (MAPPING, format!("0100 0000 {label}"), Status::BAD_TLV_LENGTH),
        (MAPPING, format!("0100 0005 02 0001 21 c0 {label}"), Status::MALFORMED_TLV),
        (MAPPING, format!("0100 0009 02 0001 21 c000020900 {label}"), Status::MALFORMED_TLV),
        (MAPPING, format!("0100 0007 02 0001 20 c00002 {label}"), Status::BAD_TLV_LENGTH),
        (MAPPING, format!("0100 0004 02 0003 00 {label}"), Status::UNSUPPORTED_FAMILY),
        (MAPPING, format!("0100 0004 80 00050000 {label}").replace("0004", "0005"), Status::UNKNOWN_FEC),
        // Wildcards: just for messages which take labels away, alone, and typed for requests
        (MAPPING, format!("0100 0001 01 {label}"), Status::UNKNOWN_FEC),
        (REQUEST, "0100 0001 01".into(), Status::UNKNOWN_FEC),
        (MAPPING, format!("0100 0005 05 02 02 0001 {label}"), Status::UNKNOWN_FEC),
        (WITHDRAW, "0100 0009 01 02 0001 20 c0000209".into(), Status::MALFORMED_TLV),
        (WITHDRAW, "0100 0005 05 80 02 0001".into(), Status::UNKNOWN_FEC),
        (WITHDRAW, "0100 0005 05 02 02 0019".into(), Status::UNSUPPORTED_FAMILY),
        (WITHDRAW, "0100 0003 05 02 00".into(), Status::BAD_TLV_LENGTH),
        // More than one class
        (WITHDRAW, "0100 0008 02 0001 00 02 0001 00".into(), Status::MALFORMED_TLV),
        // Labels
        (MAPPING, format!("{fec} 0200 0003 000010"), Status::BAD_TLV_LENGTH),
        (MAPPING, format!("{fec} 0200 0004 00000001"), Status::MALFORMED_TLV),
        (MAPPING, format!("{fec} 0200 0004 0000000f"), Status::MALFORMED_TLV),
        (MAPPING, format!("{fec} 0200 0004 00100000"), Status::MALFORMED_TLV),
        (MAPPING, format!("{fec} 0200 0004 00000002"), Status::MALFORMED_TLV),
        (MAPPING, format!("0100 0004 02 0002 00 {}", "0200 0004 00000000"), Status::MALFORMED_TLV),
        (MAPPING, format!("{fec} {label} 0103 0002 0101"), Status::BAD_TLV_LENGTH),
        (MAPPING, format!("{fec} {label} 0104 0000"), Status::BAD_TLV_LENGTH),
        (MAPPING, format!("{fec} {label} 0104 0005 0101010101"), Status::BAD_TLV_LENGTH),
    ];
    for (kind, contents, expected) in bad {
        assert_eq!(status(kind, &contents), Some(expected), "{kind:04x} {contents}");
    }
}

/// Bits behind the length of a network mean nothing.
#[test]
fn host_bits() {
    let contents = "0100 000f 02 0001 09 0aff 02 0002 21 20010db8ff  0200 0004 00000010";
    let Ok(Message { body: Body::Label(m), .. }) = decode_all(&pdu(kind::MAPPING, contents)).remove(0) else {
        panic!("not a mapping")
    };
    assert_eq!(m.fec, nets(&["10.128.0.0/9", "2001:db8:8000::/33"]));
}

#[test]
fn what_the_neighbor_gets_back() {
    let fault = |kind, contents: &str| decode_all(&pdu(kind, contents)).remove(0).unwrap_err();
    let f = fault(kind::KEEPALIVE, "be00 0000 3e00 0001 05");
    assert_eq!((f.tlv, f.is_quiet), (Some(hex("3e00 0001 05")), false));
    let session = "0500 000e 0001 00b4 00 00 1000 c0000202 0000";
    let f = fault(kind::INIT, &format!("{session} 0999 0001 80"));
    assert_eq!(f.tlv, Some(hex("0999 0001 80")));
    let f = fault(kind::INIT, &format!("{session} 8506 0001 80 8506 0001 00"));
    assert_eq!(f.tlv, Some(hex("8506 0001 00")));
    // The sender of an unknown message says whether it wants an answer.
    assert!(!fault(0x0299, "").is_quiet);
    assert!(fault(0x8299, "").is_quiet);
}

/// The bits U and F of a mapping: unknown TLVs are kept only with both.
#[test]
fn unknown_tlvs_are_passed_on() {
    let contents = "0100 0008 02 0001 20 c0000209  0200 0004 00000010  be01 0001 01  fe02 0001 02  fe03 0000";
    let Ok(Message { body: Body::Label(m), .. }) = decode_all(&pdu(kind::MAPPING, contents)).remove(0) else {
        panic!("not a mapping")
    };
    assert_eq!(m.unknown, hex("fe02 0001 02 fe03 0000"));
}

/// Messages of different kinds are never together, and no PDU is longer than allowed.
#[test]
fn packing() {
    let mut w = Writer::new(LdpId::platform(OURS));
    w.set_max(300);
    let host = |i: u32| NetAddr::ip4(Ip4(0x0a00_0000 + i), 32);
    let one = |i: u32| Body::Label(mapping(host(i).into(), 100 + i));
    for i in 0..50 {
        w.push(&one(i));
    }
    w.push(&Body::KeepAlive);
    w.push(&one(50));
    w.push(&Body::Label(mapping(net("2001:db8::/32").into(), 5000)));
    w.push(&Body::Label(LabelMessage::new(LabelKind::Withdraw, Fec::Family(Family::Ip4), None)));
    w.push(&one(51));
    let data = w.take();
    let mut sizes = vec![];
    let mut rest = &data[..];
    while let Some((pdu, len)) = first_pdu(rest, 300).unwrap() {
        sizes.push(pdu.count());
        rest = &rest[len..];
    }
    // A mapping has 28 octets, so 10 of them fit.
    assert_eq!(sizes, [10, 10, 10, 10, 10, 1, 1, 1, 1, 1]);
    // The next message does not belong to a PDU which is on its way.
    assert!(w.is_empty());
    w.push(&one(52));
    assert_eq!(w.take(), datagram_with_id(56, &one(52)));
}
fn datagram_with_id(id: u8, body: &Body) -> Vec<u8> {
    let mut data = datagram(LdpId::platform(OURS), body);
    data[17] = id;
    data
}

struct Random(u64);
impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % n.max(1)
    }
    fn octet(&mut self) -> u8 {
        // Limits are more interesting than other values.
        match self.below(3) {
            0 => [0, 1, 2, 5, 0x7f, 0x80, 0xff, 0x20, 0x21][self.below(9)],
            _ => self.below(256) as u8,
        }
    }
    fn damage(&mut self, data: &mut Vec<u8>) {
        for _ in 0..=self.below(3) {
            let i = self.below(data.len());
            match self.below(6) {
                0 => data.truncate(i),
                1 => data.insert(i, self.octet()),
                2 if !data.is_empty() => drop(data.remove(i)),
                3 if !data.is_empty() => {
                    let end = (i + self.below(12)).min(data.len());
                    let part = data[i..end].to_vec();
                    data.splice(i..i, part);
                }
                4 if !data.is_empty() => data[i] ^= 1 << self.below(8),
                _ if !data.is_empty() => data[i] = self.octet(),
                _ => {}
            }
        }
    }
}

/// Read everything of a PDU. What is understood can be written and is understood in the same way.
fn read_and_repeat(data: &[u8]) -> usize {
    let Ok(Some((pdu, _))) = first_pdu(data, MAX_PDU.into()) else { return 0 };
    let mut understood = 0;
    for m in pdu {
        match m {
            Ok(m) => {
                let again = datagram(LdpId::platform(OURS), &m.body);
                let read = decode_all(&again);
                assert_eq!(read, [Ok(Message { id: 1, body: m.body })]);
                understood += 1;
            }
            Err(f) => assert_ne!(f.event.status, Status::SUCCESS),
        }
    }
    understood
}

/// Every message shortened at each place, with and without lengths which fit to it.
#[test]
fn shortened_messages() {
    for body in samples() {
        let data = datagram(LdpId::platform(OURS), &body);
        for n in 0..data.len() {
            assert_eq!(read_and_repeat(&data[..n]), 0);
            let mut short = data[..n].to_vec();
            if n >= 4 {
                bird_lib::bytes::put_u16(&mut short[2..], n as u16 - 4);
            }
            read_and_repeat(&short);
            if n >= 14 {
                bird_lib::bytes::put_u16(&mut short[12..], n as u16 - 14);
            }
            read_and_repeat(&short);
        }
    }
}

#[test]
fn damaged_messages() {
    let mut random = Random(0x1234_5678_9abc_def1);
    let mut understood = 0;
    for body in samples() {
        let data = datagram(LdpId::platform(OURS), &body);
        for i in 0..20_000 {
            // The header stays in most cases, so that the damage is behind it.
            let mut message = data[if i % 10 == 0 { 0 } else { 14 }..].to_vec();
            random.damage(&mut message);
            if i % 10 != 0 {
                message.splice(0..0, data[..14].iter().copied());
                let len = message.len();
                bird_lib::bytes::put_u16(&mut message[2..], len as u16 - 4);
                bird_lib::bytes::put_u16(&mut message[12..], len as u16 - 14);
            }
            understood += read_and_repeat(&message);
        }
    }
    assert!(understood > 40_000, "{understood}");
}
