//! Port of `lib/flowspec_test.c` with some more cases.

use super::*;

const DST: u8 = FlowType::DstPrefix as u8;
const SRC: u8 = FlowType::SrcPrefix as u8;
const PROTO: u8 = FlowType::IpProtocol as u8;
const PORT: u8 = FlowType::Port as u8;
const DPORT: u8 = FlowType::DstPort as u8;
const SPORT: u8 = FlowType::SrcPort as u8;
const ICMP_TYPE: u8 = FlowType::IcmpType as u8;
const ICMP_CODE: u8 = FlowType::IcmpCode as u8;
const TCP: u8 = FlowType::TcpFlags as u8;
const LENGTH: u8 = FlowType::PacketLength as u8;
const DSCP: u8 = FlowType::Dscp as u8;
const FRAGMENT: u8 = FlowType::Fragment as u8;
const LABEL: u8 = FlowType::Label as u8;

const NLRI4: [u8; 25] = [
    DST, 24, 5, 6, 7, //
    SRC, 32, 10, 11, 12, 13, //
    PROTO, 0x81, 0x06, //
    PORT, 0x03, 0x89, 0x45, 0x8b, 0x91, 0x1f, 0x90, //
    TCP, 0x80, 0x55,
];
const NLRI6: [u8; 27] = [
    DST, 103, 61, 0x01, 0x12, 0x34, 0x56, 0x78, 0xc0, //
    SRC, 8, 0, 0xc0, //
    PROTO, 0x81, 0x06, //
    PORT, 0x03, 0x89, 0x45, 0x8b, 0x91, 0x1f, 0x90, //
    LABEL, 0x80, 0x55,
];

fn decode(ipv6: bool, d: &[u8]) -> Result<Vec<u8>, FlowError> {
    FlowSpec::decode(ipv6, d).map(|f| f.components().to_vec())
}

/// `t_read_length`, `t_write_length`
#[test]
fn lengths() {
    for len in 0..=FLOW_MAX_LENGTH {
        let e = encode_length(len);
        match len {
            0..0xf0 => assert_eq!(e, [len as u8]),
            _ => assert_eq!(e, [0xf0 | (len >> 8) as u8, len as u8]),
        }
    }
    let mut long = vec![PORT];
    long.extend([0x01, 1].repeat(120));
    let n = long.len();
    long[n - 2] |= FLOW_OP_END;
    let f = FlowSpec::decode(false, &long).unwrap();
    assert_eq!(f.data()[..3], [0xf0, n as u8, PORT]);
    assert_eq!(f.components(), long);
    assert_eq!(FlowSpec::decode(false, &[0; 4096]), Err(FlowError::ExceedMaxLength));
}

/// `t_first_part`, `t_iterators4`, `t_iterators6`
#[test]
fn iterators() {
    let f = FlowSpec::decode(false, &NLRI4).unwrap();
    assert_eq!(f.data()[0], 25);
    let parts: Vec<_> = f.parts().collect();
    assert_eq!(
        parts,
        [
            (FlowType::DstPrefix, &NLRI4[0..5]),
            (FlowType::SrcPrefix, &NLRI4[5..11]),
            (FlowType::IpProtocol, &NLRI4[11..14]),
            (FlowType::Port, &NLRI4[14..22]),
            (FlowType::TcpFlags, &NLRI4[22..25]),
        ]
    );
    assert_eq!(f.part(FlowType::Port), Some(&NLRI4[14..22]));
    assert_eq!(f.part(FlowType::DstPort), None);

    let f = FlowSpec::decode(true, &NLRI6).unwrap();
    let lens: Vec<_> = f.parts().map(|(t, p)| (t as u8, p.len())).collect();
    assert_eq!(lens, [(DST, 9), (SRC, 4), (PROTO, 3), (PORT, 8), (LABEL, 3)]);

    let empty = FlowSpec::decode(false, &[]).unwrap();
    assert_eq!(empty.data(), [0]);
    assert_eq!(empty.parts().count(), 0);
}

/// `t_accessors4`, `t_accessors6`
#[test]
fn prefixes() {
    let ip4 = |a, b, c, d, l| Some(NetAddr::ip4(Ip4::new(a, b, c, d), l));
    let f = FlowSpec::decode(false, &NLRI4).unwrap();
    assert_eq!((f.prefix, f.pxlen), (Ip4::new(5, 6, 7, 0).into(), 24));
    assert_eq!(f.dst_net(), ip4(5, 6, 7, 0, 24));
    assert_eq!(f.src_net(), ip4(10, 11, 12, 13, 32));

    let d = [DST, 0x68, 0x40, 0x12, 0x34, 0x56, 0x78, 0x9a, SRC, 0x08, 0, 0xc0];
    let f = FlowSpec::decode(true, &d).unwrap();
    assert_eq!((f.prefix, f.pxlen), (Ip6::build(0, 0, 0x12345678, 0x9a000000).into(), 104));
    assert_eq!(f.dst_net(), None);
    assert_eq!(f.src_net(), Some(NetAddr::ip6(Ip6::build(0xc0000000, 0, 0, 0), 8)));

    let f = FlowSpec::decode(false, &[PROTO, 0x81, 6]).unwrap();
    assert_eq!((f.prefix, f.pxlen, f.dst_net(), f.src_net()), (IpAddr::NONE4, 0, None, None));
}

/// Rules cut at every position (`t_validation4`, `t_decoding4` and others).
#[test]
fn incomplete_rules() {
    for (ipv6, nlri, valid) in
        [(false, &NLRI4[..], &[0, 5, 11, 14, 22, 25][..]), (true, &NLRI6, &[0, 9, 13, 16, 24, 27])]
    {
        for len in 0..=nlri.len() {
            let want = if valid.contains(&len) { Ok(()) } else { Err(FlowError::NotComplete) };
            assert_eq!(validate(ipv6, &nlri[..len]), want, "{ipv6} {len}");
            assert_eq!(decode(ipv6, &nlri[..len]), want.map(|_| nlri[..len].to_vec()), "{ipv6} {len}");
        }
    }
}

#[test]
fn malformed_rules() {
    use FlowError::*;
    let v4 = false;
    let v6 = true;
    let cases: &[(bool, &[u8], FlowError)] = &[
        (v4, &[DST, 33, 5, 6, 7, 8, 9], ExceedMaxPrefixLength),
        (v4, &[DSCP, 0x91, 0, 63], ExceedMaxValueLength),
        (v4, &[SRC, 32, 10, 11, 12, 13, DST, 24, 5, 6, 7], BadTypeOrder),
        (v4, &[DST, 24, 5, 6, 7, DST, 24, 5, 6, 7], BadTypeOrder),
        (v4, &[DST, 24, 5, 6, 7, TCP, 0x80, 0x55, 14, 0x80, 0x55], UnknownComponent),
        (v4, &[DST, 24, 5, 6, 7, LABEL, 0xa0, 0, 0, 0, 0x55], UnknownComponent),
        (v4, &[0, 0x81, 1], BadTypeOrder),
        (v6, &[DST, 129, 64, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12], ExceedMaxPrefixLength),
        (v6, &[DST, 48, 64, 0x40, 0x12, 0x34], ExceedMaxPrefixOffset),
        // Accepted by the C version, but malformed according to RFC 8956.
        (v6, &[DST, 48, 48], ExceedMaxPrefixOffset),
        (v6, &[FRAGMENT, 0x91, 0, 0x0f], ExceedMaxValueLength),
        (v6, &[PROTO, 0x81, 0x06, SRC, 8, 0, 0xc0], BadTypeOrder),
        (v6, &[TCP, 0x80, 0x55, 14, 0x80, 0x55], UnknownComponent),
    ];
    for (ipv6, d, err) in cases {
        assert_eq!(validate(*ipv6, d), Err(*err), "{d:?}");
        assert_eq!(decode(*ipv6, d), Err(*err), "{d:?}");
    }
    assert_eq!(validate(v6, &[LABEL, 0xa0, 0, 0, 0, 0x55]), Ok(()));
    assert_eq!(validate(v6, &[DST, 0, 0]), Ok(()));
}

/// What `validate` refuses is normalized by `decode`.
#[test]
fn normalization() {
    use FlowError::*;
    let v4 = false;
    let v6 = true;
    let cases: &[(bool, &[u8], FlowError, &[u8])] = &[
        (
            v4,
            &[DST, 21, 5, 6, 0x7f, SRC, 24, 5, 6, 0x7f],
            NonzeroPadding,
            &[DST, 21, 5, 6, 0x78, SRC, 24, 5, 6, 0x7f],
        ),
        (v6, &[DST, 43, 16, 0x40, 0x12, 0x34, 0x7c], NonzeroPadding, &[DST, 43, 16, 0x40, 0x12, 0x34, 0x60]),
        (
            v4,
            &[PORT, 0x43, 0x89, 0x45, 0x8b, 0x91, 0x1f, 0x90],
            FirstAndBitSet,
            &[PORT, 0x03, 0x89, 0x45, 0x8b, 0x91, 0x1f, 0x90],
        ),
        (v4, &[PROTO, 0x89, 0x06], ZeroBitSet, &[PROTO, 0x81, 0x06]),
        (v4, &[FRAGMENT, 0x84, 0x03], ZeroBitSet, &[FRAGMENT, 0x80, 0x03]),
        (v6, &[FRAGMENT, 0x84, 0x02], ZeroBitSet, &[FRAGMENT, 0x80, 0x02]),
        (v4, &[TCP, 0x91, 0xff, 0x3a], InvalidTcpFlags, &[TCP, 0x91, 0x0f, 0x3a]),
        (v4, &[FRAGMENT, 0x81, 0xff], InvalidFragment, &[FRAGMENT, 0x81, 0x0f]),
        (v6, &[FRAGMENT, 0x81, 0xff], InvalidFragment, &[FRAGMENT, 0x81, 0x0e]),
    ];
    for (ipv6, d, err, normal) in cases {
        assert_eq!(validate(*ipv6, d), Err(*err), "{d:?}");
        assert_eq!(decode(*ipv6, d).as_deref(), Ok(*normal));
        assert_eq!(validate(*ipv6, normal), Ok(()));
    }
}

/// Random data must never panic, and whatever is decoded must be consistent.
#[test]
fn arbitrary_input() {
    let mut state = 1u64;
    let mut octet = move || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (state >> 33) as u8
    };
    let mut decoded = 0;
    for _ in 0..200_000 {
        let len = octet() % 16;
        // Make valid types and short prefixes more likely.
        let d: Vec<u8> = (0..len).map(|_| if octet() & 1 == 0 { octet() & 0xf } else { octet() }).collect();
        for ipv6 in [false, true] {
            let Ok(f) = FlowSpec::decode(ipv6, &d) else { continue };
            decoded += 1;
            assert_eq!(validate(ipv6, f.components()), Ok(()));
            assert_eq!(f.parts().map(|(_, p)| p.len()).sum::<usize>(), d.len());
            let _ = f.to_string();
            let _ = f.explicate(FlowType::Port);
        }
    }
    assert!(decoded > 10_000);
}

fn add_ops(b: &mut FlowBuilder, t: FlowType, ops: &[(u8, u32)]) {
    b.set_type(t);
    for (op, val) in ops {
        assert!(b.add_op_val(*op, *val));
    }
}

/// `t_builder4`
#[test]
fn builder4() {
    let want = [
        DST, 24, 5, 6, 7, //
        SRC, 32, 10, 11, 12, 13, //
        PROTO, 0x80, 0x06, //
        PORT, 0x03, 0x89, 0x45, 0x8b, 0x91, 0x1f, 0x90, //
        TCP, 0x80, 0x55,
    ];
    let dst = NetAddr::ip4(Ip4::new(5, 6, 7, 0), 24);
    let src = NetAddr::ip4(Ip4::new(10, 11, 12, 13), 32);
    let ports = [(0x03, 0x89), (0x45, 0x8b), (0x01, 0x1f90)];

    let mut b = FlowBuilder::new(false);
    b.set_type(FlowType::DstPrefix);
    assert!(b.add_prefix(&dst, 0));
    b.set_type(FlowType::SrcPrefix);
    assert!(b.add_prefix(&src, 0));
    add_ops(&mut b, FlowType::IpProtocol, &[(0, 6)]);
    add_ops(&mut b, FlowType::Port, &ports);
    // A component cannot come back later.
    b.set_type(FlowType::IpProtocol);
    assert!(!b.add_op_val(0, 6));
    assert!(!b.add_val_mask(0, 6, 7));
    add_ops(&mut b, FlowType::TcpFlags, &[(0, 0x55)]);
    let f = b.finalize().unwrap();
    assert_eq!(f.components(), want);
    assert_eq!((f.prefix, f.pxlen), (Ip4::new(5, 6, 7, 0).into(), 24));

    let mut b = FlowBuilder::new(false);
    add_ops(&mut b, FlowType::TcpFlags, &[(0, 0x55)]);
    add_ops(&mut b, FlowType::Port, &ports);
    add_ops(&mut b, FlowType::IpProtocol, &[(0, 6)]);
    b.set_type(FlowType::SrcPrefix);
    assert!(b.add_prefix(&src, 0));
    b.set_type(FlowType::DstPrefix);
    assert!(b.add_prefix(&dst, 0));
    assert_eq!(b.finalize().unwrap(), f);
}

/// `t_builder6`
#[test]
fn builder6() {
    let want = [
        DST, 103, 61, 0x22, 0x46, 0x8a, 0xcf, 0x13, 0x00, //
        SRC, 8, 0, 0xc0, //
        PROTO, 0x80, 0x06, //
        PORT, 0x03, 0x89, 0x45, 0x8b, 0x91, 0x1f, 0x90, //
        LABEL, 0xa0, 0x00, 0x00, 0x00, 0x55,
    ];
    let dst = NetAddr::ip6(Ip6::build(0, 1, 0x12345678, 0x98000000), 103);
    let src = NetAddr::ip6(Ip6::build(0xc0000000, 0, 0, 0), 8);
    let mut b = FlowBuilder::new(true);
    add_ops(&mut b, FlowType::Label, &[(0, 0x55)]);
    b.set_type(FlowType::DstPrefix);
    assert!(b.add_prefix(&dst, 61));
    assert!(!b.add_prefix(&dst, 61));
    b.set_type(FlowType::SrcPrefix);
    assert!(b.add_prefix(&src, 0));
    add_ops(&mut b, FlowType::Port, &[(0x03, 0x89), (0x45, 0x8b), (0x01, 0x1f90)]);
    add_ops(&mut b, FlowType::IpProtocol, &[(0, 6)]);
    assert_eq!(b.finalize().unwrap().components(), want);

    // Nothing of the prefix is left, so it matches everything.
    let mut b = FlowBuilder::new(true);
    b.set_type(FlowType::SrcPrefix);
    assert!(b.add_prefix(&src, 8));
    assert_eq!(b.finalize().unwrap().components(), [SRC, 0, 0]);
}

#[test]
fn builder_details() {
    // Repeated component right after itself.
    let mut b = FlowBuilder::new(false);
    add_ops(&mut b, FlowType::DstPort, &[(FLOW_OP_EQ, 80)]);
    add_ops(&mut b, FlowType::DstPort, &[(FLOW_OP_EQ, 81)]);
    assert_eq!(b.finalize().unwrap().to_string(), "flow4 { dport 80,81; }");

    // A mask is split to bits which are set and those which are not.
    let mut b = FlowBuilder::new(false);
    b.set_type(FlowType::TcpFlags);
    assert!(b.add_val_mask(0, 0, 0)); // no condition at all
    assert!(b.add_val_mask(FLOW_OP_AND, 0x3, 0xf));
    assert!(b.add_val_mask(FLOW_BIT_NOT, 0x100, 0x100));
    let f = b.finalize().unwrap();
    assert_eq!(f.components(), [TCP, 0x01, 0x03, 0x42, 0x0c, 0x93, 0x01, 0x00]);
    assert_eq!(f.to_string(), "flow4 { tcp flags 0x3/0x3 && 0x0/0xc || !0x100/0x100; }");

    let mut b = FlowBuilder::new(false);
    b.set_type(FlowType::PacketLength);
    assert!((0..1365).all(|_| b.add_op_val(FLOW_OP_EQ, 1000)));
    assert_eq!(b.finalize(), Err(FlowError::ExceedMaxLength));

    assert_eq!(FlowBuilder::new(true).finalize().unwrap().to_string(), "flow6 { }");
}

#[test]
fn argument_checks() {
    let mut b = FlowBuilder::new(false);
    for (t, val, err) in [
        (FlowType::IpProtocol, 256, "proto value 256 out of range (0-255)"),
        (FlowType::DstPort, 65536, "dport value 65536 out of range (0-65535)"),
        (FlowType::Dscp, 64, "dscp value 64 out of range (0-63)"),
        (FlowType::IcmpType, 300, "icmp type value 300 out of range (0-255)"),
    ] {
        b.set_type(t);
        assert_eq!(b.check_numeric(val), Err(err.into()));
        assert_eq!(b.check_numeric(if val == 300 { 255 } else { val - 1 }), Ok(()));
    }
    b.set_type(FlowType::TcpFlags);
    assert_eq!(b.check_bitmask(true, 1, 3), Err("For negation, value must be zero or bitmask".into()));
    assert_eq!(b.check_bitmask(true, 0, 3), Ok(()));
    assert_eq!(b.check_bitmask(false, 1, 0x1001), Err("Invalid mask 0x1001, must not exceed 0xfff".into()));
    assert_eq!(b.check_bitmask(false, 4, 3), Err("Value 0x4 outside bitmask 0x3".into()));
    b.set_type(FlowType::Fragment);
    assert_eq!(b.check_bitmask(false, 1, 0x11), Err("Invalid mask 0x11, must not exceed 0xf".into()));
    let mut b = FlowBuilder::new(true);
    b.set_type(FlowType::Fragment);
    assert_eq!(b.check_bitmask(false, 1, 1), Err("Invalid mask 0x1, must not exceed 0xe".into()));
    b.set_type(FlowType::IpProtocol);
    assert_eq!(b.check_numeric(256), Err("next header value 256 out of range (0-255)".into()));
}

fn text(ipv6: bool, d: &[u8]) -> String {
    FlowSpec::decode(ipv6, d).unwrap().to_string()
}

/// `t_formatting4`, `t_formatting6`
#[test]
fn formatting() {
    let long = [
        &[DST, 0x08, 10][..],
        &[PROTO, 0x81, 23],
        &[DPORT, 0x02, 24, 0x44, 30, 0x03, 40, 0x45, 50, 0x03, 60, 0x45, 70, 0x01, 80, 0xc3, 90],
        &[SPORT, 0x02, 24, 0x44, 0x1e, 0x01, 0x28, 0x01, 0x32, 0x03, 0x3c, 0x45, 0x46, 0x81, 0x50],
        &[ICMP_TYPE, 0x81, 0x50],
        &[ICMP_CODE, 0x81, 0x5a],
        &[TCP, 0x01, 0x03, 0xc2, 0x0c],
        &[LENGTH, 0x03, 0, 0xd5, 0xff, 0xff],
        &[DSCP, 0x81, 63],
        &[FRAGMENT, 0x01, 0x01, 0x82, 0x02],
    ]
    .concat();
    assert_eq!(
        text(false, &long),
        "flow4 { dst 10.0.0.0/8; proto 23; dport > 24 && < 30 || 40..50,60..70,80 && >= 90; \
         sport > 24 && < 30 || 40,50,60..70,80; icmp type 80; icmp code 90; tcp flags 0x3/0x3 && 0x0/0xc; \
         length 0..65535; dscp 63; fragment dont_fragment || !is_fragment; }"
    );
    // Examples of RFC 8955 section 4.3
    assert_eq!(
        text(false, &[1, 0x18, 0xc0, 0, 2, 3, 0x81, 6, 4, 0x81, 0x19]),
        "flow4 { dst 192.0.2.0/24; proto 6; port 25; }"
    );
    assert_eq!(
        text(false, &[1, 0x18, 0xc0, 0, 2, 2, 0x18, 0xcb, 0, 0x71, 4, 3, 0x89, 0x45, 0x8b, 0x91, 0x1f, 0x90]),
        "flow4 { dst 192.0.2.0/24; src 203.0.113.0/24; port 137..139,8080; }"
    );
    assert_eq!(
        text(false, &[1, 0x20, 0xc0, 0, 2, 1, 0x0c, 0x80, 5]),
        "flow4 { dst 192.0.2.1/32; fragment !0x0/0x5; }"
    );

    let long6 = [
        &[DST, 103, 61, 0x22, 0x46, 0x8a, 0xcf, 0x13, 0x00][..],
        &[SRC, 8, 0, 0xc0],
        &[PROTO, 0x81, 0x06],
        &[PORT, 0x03, 20, 0x45, 40, 0x91, 0x01, 0x11],
        &[LABEL, 0xa4, 0x00, 0x07, 0xa1, 0x20],
    ]
    .concat();
    assert_eq!(
        text(true, &long6),
        "flow6 { dst ::1:1234:5678:9800:0/103 offset 61; src c000::/8; next header 6; port 20..40,273; \
         label < 500000; }"
    );
    // Examples of RFC 8956 section 3.8
    assert_eq!(
        text(
            true,
            &[1, 0x20, 0, 0x20, 0x01, 0x0d, 0xb8, 2, 0x68, 0x40, 0x12, 0x34, 0x56, 0x78, 0x9a, 3, 0x81, 6]
        ),
        "flow6 { dst 2001:db8::/32; src ::1234:5678:9a00:0/104 offset 64; next header 6; }"
    );
    assert_eq!(
        text(true, &[1, 0x20, 0, 0x20, 0x01, 0x0d, 0xb8, 2, 0x68, 0x41, 0x24, 0x68, 0xac, 0xf1, 0x34]),
        "flow6 { dst 2001:db8::/32; src ::1234:5678:9a00:0/104 offset 65; }"
    );
}

/// Rules for which the C version prints text that its parser refuses.
#[test]
fn formatting_can_be_parsed() {
    for (d, s) in [
        // = 80 || >= 90
        (&[PORT, 0x01, 80, 0x83, 90][..], "port 80 || >= 90"),
        // <= 10 || = 20
        (&[PORT, 0x05, 10, 0x81, 20], "port <= 10 || 20"),
        // > 10 && = 20
        (&[PORT, 0x02, 10, 0xc1, 20], "port > 10 && = 20"),
        (&[PORT, 0x03, 10, 0x45, 20, 0x41, 15, 0x81, 30], "port 10..20 && = 15 || 30"),
        (&[PORT, 0x07, 0, 0xc0, 0], "port true 0 && false 0"),
        (&[FRAGMENT, 0x80, 0x02], "fragment is_fragment"),
        (&[FRAGMENT, 0x83, 0x02], "fragment !is_fragment"),
        (&[TCP, 0x80, 0x02], "tcp flags !0x0/0x2"),
        (&[TCP, 0x83, 0x06], "tcp flags !0x6/0x6"),
        // Values of 8 octets are zero in the C version.
        (&[PORT, 0xb1, 0, 0, 0, 0, 0, 0, 0x1f, 0x90], "port 8080"),
    ] {
        assert_eq!(text(false, d), format!("flow4 {{ {s}; }}"));
    }
}

#[test]
fn intervals() {
    const MAX: u64 = u64::MAX;
    let all = |d: &[u8]| {
        let d = [&[PORT][..], d].concat();
        FlowSpec::decode(false, &d).unwrap().explicate(FlowType::Port).unwrap()
    };
    assert_eq!(all(&[0x81, 80]), [(80, 80)]);
    // Touching and overlapping intervals are merged.
    assert_eq!(all(&[0x03, 10, 0x45, 20, 0x01, 21, 0x81, 5]), [(5, 5), (10, 21)]);
    assert_eq!(all(&[0x03, 10, 0x45, 20, 0x03, 15, 0xc5, 30]), [(10, 30)]);
    // > 10 && < 20 && != 15 && != 11 && != 19 && != 100
    assert_eq!(all(&[0x02, 10, 0x44, 20, 0x46, 15, 0x46, 11, 0x46, 19, 0xc6, 100]), [(12, 14), (16, 18)]);
    assert_eq!(all(&[0x86, 0]), [(1, MAX)]);
    assert_eq!(all(&[0x06, 5, 0x81, 5]), [(0, MAX)]);
    // Empty results: < 0, > 20 && < 10, false
    assert_eq!(all(&[0x84, 0]), []);
    assert_eq!(all(&[0x02, 20, 0xc4, 10]), []);
    assert_eq!(all(&[0x80, 0]), []);
    assert_eq!(all(&[0x87, 0]), [(0, MAX)]);
    // Bitmasks and prefixes have no intervals.
    let f = FlowSpec::decode(false, &NLRI4).unwrap();
    assert_eq!(f.explicate(FlowType::TcpFlags), None);
    assert_eq!(f.explicate(FlowType::DstPrefix), None);
}

/// Anything received is either refused or has a normal form which can be read again.
#[test]
fn random_data() {
    let mut x = 1u64;
    let mut rnd = |max: usize| {
        x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        (x >> 33) as usize % max
    };
    let mut accepted = 0;
    for step in 0..200_000 {
        let (ipv6, mut data) = (step % 2 == 0, vec![]);
        let mut ty = 0;
        for _ in 0..rnd(5) {
            // Mostly right components with a few wrong octets
            ty += 1 + rnd(4);
            data.push(ty as u8);
            if ty <= 2 {
                data.push(rnd(if ipv6 { 130 } else { 34 }) as u8);
                if ipv6 {
                    data.push([0, 0, 8, 64][rnd(4)]);
                }
                let len = (data[data.len() - if ipv6 { 2 } else { 1 }] as usize).div_ceil(8);
                data.extend((0..len).map(|_| rnd(256) as u8));
            } else {
                let count = 1 + rnd(3);
                for i in 0..count {
                    let len = [0, 0, 1, 2, 3][rnd(5)];
                    let end = if i + 1 == count { 0x80 } else { 0 };
                    data.push(end | ((len as u8) << 4) | (rnd(16) | (0x40 * rnd(2))) as u8);
                    data.extend((0..1 << len).map(|_| rnd(256) as u8));
                }
            }
        }
        if rnd(3) == 0 && !data.is_empty() {
            let i = rnd(data.len());
            data[i] = rnd(256) as u8;
        }
        if rnd(5) == 0 {
            data.truncate(rnd(data.len() + 1));
        }
        let Ok(f) = FlowSpec::decode(ipv6, &data) else { continue };
        accepted += 1;
        assert_eq!(validate(ipv6, f.components()), Ok(()), "{data:?}");
        assert_eq!(FlowSpec::decode(ipv6, f.components()).as_ref(), Ok(&f));
        assert_eq!(f.parts().map(|p| p.1.len()).sum::<usize>(), f.components().len());
        assert!(f.to_string().ends_with('}'));
        let _ = (f.dst_net(), f.src_net());
        for (ty, _) in f.parts() {
            let list = f.explicate(ty).unwrap_or_default();
            assert!(list.iter().all(|i| i.0 <= i.1) && list.windows(2).all(|w| w[0].1 < w[1].0));
        }
    }
    assert!(accepted > 20_000, "{accepted}");
}
