//! Octets written from the figures of the RFCs, every kind of error, and random changes. Messages made by
//! somebody else are compared in `crate::tests::neighbor`.

use super::*;
use bird_lib::bytes::{parse_hex, put_u16};
use bird_lib::checksum::ipsum;

/// Objects from their contents.
const SESSION: &str = "0010 0107 c0000209 0000 0007 c0000201";
const HOP: &str = "000c 0301 0a000101 00000005";
const TIME: &str = "0008 0501 00007530";
const ROUTE: &str = "001c 1401 01 08 0a000102 20 00  81 08 c0000200 18 00  a0 04 fde8  81 04 0000";
const LABEL_REQUEST: &str = "0008 1301 0000 0800";
const ATTRIBUTE: &str = "0010 cf07 05 03 06 05 7065392d 61000000";
const GROUPS: &str = "0014 cf01 00000001 00000002 00000004 07 07 00 00";
const SENDER: &str = "000c 0b07 c0000201 0000 0003";
/// 1000 octets per second, as much at once, infinite peak rate, packets of 20 to 1500 octets
const BUCKET: &str = "447a0000 447a0000 7f800000 00000014 000005dc";
const TSPEC: &str = "0024 0c02 0000 0007 01 00 0006 7f 00 0005 447a0000 447a0000 7f800000 00000014 000005dc";
const ADSPEC: &str = "0034 0d02 0000 000b 01 00 0008 04 00 0001 00000003 06 00 0001 4b189680 \
                      08 00 0001 00000064 0a 00 0001 000005dc 02 00 0000 05 00 0000";
/// What is said about the traffic of an LSP which has ended.
const ENDED_TSPEC: &str =
    "0024 0c02 0000 0007 01 00 0006 7f 00 0005 00000000 00000000 00000000 00000000 00000000";
const ENDED_ADSPEC: &str = "0030 0d02 0000 000a 01 00 0008 04 00 0001 00000000 06 00 0001 7f800000 \
                            08 00 0001 00000000 0a 00 0001 0000ffff 05 00 0000";
const RECORD: &str = "0014 1501 01 08 0a000101 20 00  03 08 01 01 00000064";
const POLICY: &str = "0008 0e01 01020304";
const UNKNOWN: &str = "0008 e001 01020304";
const RESV_HOP: &str = "000c 0301 0a000102 00000005";
const STYLE_SE: &str = "0008 0801 00 000012";
const STYLE_FF: &str = "0008 0801 00 00000a";
const FLOW: &str = "0024 0902 0000 0007 05 00 0006 7f 00 0005 447a0000 447a0000 7f800000 00000014 000005dc";
const FLOW_NULL: &str = "0014 0902 0000 0003 06 00 0002 80 00 0001 000005dc";
const FILTER: &str = "000c 0a07 c0000201 0000 0003";
const FILTER2: &str = "000c 0a07 c0000201 0000 0004";
const LABEL: &str = "0008 1001 00012345";
const LABEL2: &str = "0008 1001 00000003";
const CONFIRM: &str = "0008 0f01 c0000209";
const ERROR: &str = "000c 0601 0a000102 01 18 0007";

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    parse_hex(&s).unwrap()
}
/// Write length and checksum.
fn finish(mut m: Vec<u8>) -> Vec<u8> {
    let len = m.len() as u16;
    put_u16(&mut m[6..], len);
    put_u16(&mut m[2..], 0);
    let sum = ipsum(&[&m]);
    put_u16(&mut m[2..], sum);
    m
}
/// A message with the TTL 255.
fn message(kind: u8, objects: &[&str]) -> Vec<u8> {
    let objects: Vec<Vec<u8>> = objects.iter().map(|o| hex(o)).collect();
    finish([vec![0x10, kind, 0, 0, 255, 0, 0, 0], objects.concat()].concat())
}
fn path(more: &[&str]) -> Vec<u8> {
    message(kind::PATH, &[&[SESSION, HOP, TIME, LABEL_REQUEST, SENDER, TSPEC], more].concat())
}
fn resv(flows: &[&str]) -> Vec<u8> {
    message(kind::RESV, &[&[SESSION, RESV_HOP, TIME], flows].concat())
}
/// Every kind of message with every object, in the order in which we send them.
fn samples() -> Vec<Vec<u8>> {
    let all =
        [SESSION, HOP, TIME, ROUTE, LABEL_REQUEST, ATTRIBUTE, POLICY, UNKNOWN, SENDER, TSPEC, ADSPEC, RECORD];
    let shared = [STYLE_SE, FLOW, FILTER, LABEL, RECORD, UNKNOWN, FILTER2, LABEL2];
    let fixed = [STYLE_FF, FLOW, FILTER, LABEL, FLOW_NULL, FILTER2, LABEL2, RECORD];
    vec![
        message(kind::PATH, &all),
        message(kind::PATH, &[SESSION, HOP, TIME, LABEL_REQUEST, GROUPS, SENDER, TSPEC]),
        resv(&[&[CONFIRM, POLICY, UNKNOWN], &shared[..]].concat()),
        resv(&fixed),
        message(kind::PATH_ERR, &[SESSION, ERROR, POLICY, ROUTE, SENDER, TSPEC, ADSPEC]),
        message(kind::RESV_ERR, &[SESSION, HOP, ERROR, UNKNOWN, STYLE_SE, FLOW, FILTER, FILTER2]),
        message(kind::PATH_TEAR, &[SESSION, HOP, UNKNOWN, SENDER, ENDED_TSPEC, ENDED_ADSPEC]),
        message(kind::RESV_TEAR, &[SESSION, RESV_HOP, STYLE_FF, FILTER, FILTER2]),
        message(kind::RESV_CONF, &[SESSION, ERROR, CONFIRM, STYLE_SE, FLOW, FILTER]),
        message(kind::HELLO, &["000c 1601 00000001 00000002"]),
        message(kind::HELLO, &["000c 1602 00000001 00000000"]),
    ]
}

/// What is wrong with a message.
fn fault(data: &[u8]) -> Option<Error> {
    match decode(data) {
        Err(Fault::Refused(r)) => Some(r.error),
        Err(Fault::Malformed(_)) => None,
        Ok(m) => panic!("{m:?}"),
    }
}

#[test]
fn octets() {
    for data in samples() {
        let m = decode(&data).unwrap();
        assert_eq!(m.encode(), data, "{m:?}");
    }
}

#[test]
fn meaning_of_path() {
    let all = samples();
    let Ok(Message::Path(p)) = decode(&all[0]) else { panic!() };
    let router = |a, b, c, d| Ip4::new(a, b, c, d);
    let session = Session { endpoint: router(192, 0, 2, 9), tunnel: 7, extended: 0xc000_0201 };
    assert_eq!((p.ttl, p.session, p.refresh, p.l3pid), (255, session, 30_000, L3_IP4));
    assert_eq!(p.hop, RsvpHop { address: router(10, 0, 1, 1), handle: 5 });
    assert_eq!(p.sender, Sender { address: router(192, 0, 2, 1), lsp: 3 });
    let a = Attribute::parse(p.attribute.unwrap()).unwrap();
    assert_eq!((a.setup, a.hold, a.flags, a.name, a.groups), (5, 3, 6, &b"pe9-a"[..], None));
    let steps: Vec<Step> = Steps::new(p.route.unwrap()).unwrap().collect();
    let net = Prefix::new(router(192, 0, 2, 77), 24);
    assert_eq!(
        steps,
        [
            Step::strict(router(10, 0, 1, 2)),
            Step::Node { to: net, loose: true },
            // An autonomous system
            Step::Foreign { loose: true },
            Step::Unknown
        ]
    );
    let records: Vec<Record> = Records::new(p.record.unwrap()).unwrap().collect();
    let first = Record::Address { address: router(10, 0, 1, 1), flags: 0 };
    assert_eq!(records, [first, Record::Label { label: 100, flags: Record::GLOBAL_LABEL }]);
    assert!(p.passed.is(&hex(&[POLICY, UNKNOWN].concat())));
    let b = Bucket::parse(p.traffic).unwrap();
    let expected =
        Bucket { rate: 1000.0, burst: 1000.0, peak: f32::INFINITY, min_packet: 20, max_packet: 1500 };
    assert_eq!(b, expected);
    assert_eq!(b.encode(), hex(TSPEC));

    let Ok(Message::Path(p)) = decode(&all[1]) else { panic!() };
    let a = Attribute::parse(p.attribute.unwrap()).unwrap();
    assert_eq!((a.groups, a.name, a.encode()), (Some([1, 2, 4]), &b""[..], hex(GROUPS)));
}

/// Names of all lengths are padded, and their true length is there (RFC 3209 4.7.3).
#[test]
fn names() {
    for len in [0, 1, 3, 4, 5, 255] {
        let name = vec![b'x'; len];
        let a = Attribute { name: &name, ..Attribute::NONE };
        let octets = a.encode();
        assert_eq!((octets.len() % 4, Attribute::parse(&octets)), (0, Some(a)));
        assert!(octets.len() >= 8);
    }
    let long = [b'x'; 300];
    assert_eq!(
        Attribute::parse(&Attribute { name: &long, ..Attribute::NONE }.encode()).unwrap().name.len(),
        255
    );
}

/// What belongs to which sender in Resv
#[test]
fn meaning_of_resv() {
    let all = samples();
    let Ok(Message::Resv(shared)) = decode(&all[2]) else { panic!() };
    let Ok(Message::Resv(fixed)) = decode(&all[3]) else { panic!() };
    assert_eq!((shared.style, shared.confirm), (Style::Shared, Some(Ip4::new(192, 0, 2, 9))));
    let view = |r: &Resv<'_>| -> Vec<_> {
        r.filters.iter().map(|f| (f.sender.lsp, f.label, f.record.is_some(), f.passed.len())).collect()
    };
    assert_eq!(view(&shared), [(3, Some(0x12345), true, 8), (4, Some(3), false, 0)]);
    assert_eq!(view(&fixed), [(3, Some(0x12345), false, 0), (4, Some(3), true, 0)]);
    let services: Vec<_> = fixed.filters.iter().map(|f| Flow::parse(f.flow).unwrap().service).collect();
    assert_eq!(services, [Service::ControlledLoad, Service::Null]);
    // A flowspec which is not repeated counts for the next sender, too.
    let data = resv(&[STYLE_FF, FLOW, FILTER, LABEL, FILTER2, LABEL2]);
    let Ok(Message::Resv(r)) = decode(&data) else { panic!() };
    assert_eq!(r.filters[0].flow, r.filters[1].flow);
    assert_eq!(decode(&data).unwrap().encode(), data);
    // Only the first label and route of a sender count (RFC 3209 4.4).
    let other = "000c 1501 01 08 0a000109 20 00";
    let data = resv(&[STYLE_SE, FLOW, FILTER, LABEL, RECORD, LABEL2, other]);
    let Ok(Message::Resv(r)) = decode(&data) else { panic!() };
    assert_eq!((r.filters[0].label, r.filters[0].record), (Some(0x12345), Some(&hex(RECORD)[4..])));
}

/// Nobody is told about these (RFC 2205 B).
#[test]
fn malformed() {
    let good = path(&[]);
    assert!(decode(&good).is_ok());
    let changed = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut m = good.clone();
        f(&mut m);
        m
    };
    let with = |kind, objects: &[&str]| message(kind, objects);
    let bad = [
        ("nothing", vec![]),
        ("a part of the header", good[..7].to_vec()),
        ("another version", finish(changed(&|m| m[0] = 0x20))),
        ("too long", changed(&|m| m.extend([0; 4]))),
        ("too short", good[..good.len() - 4].to_vec()),
        ("a wrong checksum", changed(&|m| m[20] ^= 1)),
        ("an unknown message", finish(changed(&|m| m[1] = 99))),
        ("an object of 3 octets", path(&["0003e001"])),
        ("an object of 6 octets", path(&["0006 e001 0000"])),
        ("an object of 0 octets", path(&["0000 e001"])),
        ("an object behind the end", path(&["0010 e001 00000000"])),
        ("two octets", path(&["0000"])),
        (
            "a session with 8 octets",
            with(1, &["0008 0107 c0000209", HOP, TIME, LABEL_REQUEST, SENDER, TSPEC]),
        ),
        ("no session", with(1, &[HOP, TIME, LABEL_REQUEST, SENDER, TSPEC])),
        ("no hop", with(1, &[SESSION, TIME, LABEL_REQUEST, SENDER, TSPEC])),
        ("no time", with(1, &[SESSION, HOP, LABEL_REQUEST, SENDER, TSPEC])),
        ("no label request", with(1, &[SESSION, HOP, TIME, SENDER, TSPEC])),
        ("no sender", with(1, &[SESSION, HOP, TIME, LABEL_REQUEST, TSPEC])),
        ("no traffic", with(1, &[SESSION, HOP, TIME, LABEL_REQUEST, SENDER])),
        (
            "a multicast hop",
            with(1, &["000c 0301 e0000001 00000000", SESSION, TIME, LABEL_REQUEST, SENDER, TSPEC]),
        ),
        ("a long name", path(&["000c cf07 07070009 61626364"])),
        ("a damaged recorded route", path(&["0008 1501 01080a00"])),
        ("no style", resv(&[FLOW, FILTER, LABEL])),
        ("no flowspec", resv(&[STYLE_SE, FILTER, LABEL])),
        ("no filter", resv(&[STYLE_SE, FLOW])),
        ("no label", resv(&[STYLE_SE, FLOW, FILTER])),
        ("a label behind the wrong sender", resv(&[STYLE_SE, FLOW, FILTER, FILTER2, LABEL, LABEL2])),
        ("an unknown class in PathTear", with(5, &[SESSION, HOP, SENDER, "0004 7001"])),
        ("an unknown class in PathErr", with(3, &[SESSION, ERROR, SENDER, "0004 7001"])),
        ("an unknown class in ResvErr", with(4, &[SESSION, HOP, ERROR, STYLE_SE, FLOW, FILTER, "0004 7001"])),
        ("Hello without an object", with(20, &[])),
        // Without a hop, there is nobody to be told.
        ("an unknown class, but no hop", with(1, &[SESSION, "0004 7001"])),
    ];
    for (name, data) in bad {
        assert_eq!(fault(&data), None, "{name}");
    }
    // Zero stands for no checksum.
    assert!(decode(&changed(&|m| m[2..4].fill(0))).is_ok());
}

/// The first two bits of an unknown class say what happens (RFC 2205 3.10).
#[test]
fn unknown_objects() {
    let unknown = |kind: &str| format!("0008 {kind} 01020304");
    let decoded = |data: &[u8]| match decode(data) {
        Ok(Message::Path(p)) => Ok(p.passed.len()),
        Ok(Message::Resv(r)) => Ok(r.passed.len() + r.filters.iter().map(|f| f.passed.len()).sum::<usize>()),
        Err(Fault::Refused(r)) => Err((r.error.code, r.error.value)),
        other => panic!("{other:?}"),
    };
    for (kind, result) in [
        ("0009", Ok(0)),
        ("7001", Err((13, 0x7001))),
        ("0201", Err((13, 0x0201))),
        // Identifiers of messages, which we do not know yet (RFC 2961)
        ("1701", Err((13, 0x1701))),
        // Detours
        ("3f07", Err((13, 0x3f07))),
        ("8001", Ok(0)),
        ("bfff", Ok(0)),
        ("c001", Ok(8)),
        ("ff07", Ok(8)),
        // INTEGRITY and SCOPE have no use for us, POLICY_DATA is passed on.
        ("0401", Ok(0)),
        ("0701", Ok(0)),
        ("0e01", Ok(8)),
        ("cf09", Err((14, 0xcf09))),
        ("1304", Err((14, 0x1304))),
        ("0902", Ok(0)),
        ("0d05", Err((14, 0x0d05))),
    ] {
        assert_eq!(decoded(&path(&[&unknown(kind)])), result, "{kind} in Path");
        if kind != "0902" {
            let flows = [STYLE_SE, FLOW, FILTER, LABEL, &unknown(kind)];
            assert_eq!(decoded(&resv(&flows)), result, "{kind} in Resv");
        }
    }
    // The first one is reported.
    assert_eq!(fault(&path(&["0004 1409", "0004 7001"])), Some(Error { code: 14, value: 0x1409 }));
}

/// Answers have the objects of the message as they came, also of an unknown type.
#[test]
fn answers() {
    let node = Ip4::new(10, 0, 1, 2);
    let answer = |data: &[u8]| match decode(data) {
        Err(Fault::Refused(r)) => (r.from, r.answer(node, 255)),
        other => panic!("{other:?}"),
    };
    let udp = "000c 0101 c0000209 11 00 1388";
    let (to, m) = answer(&message(1, &[udp, HOP, TIME, LABEL_REQUEST, SENDER, TSPEC, ADSPEC]));
    assert_eq!(to, RsvpHop { address: Ip4::new(10, 0, 1, 1), handle: 5 });
    assert_eq!(m, message(3, &[udp, "000c 0601 0a000102 00 0e 0101", SENDER, TSPEC, ADSPEC]));

    let (_, m) = answer(&resv(&["0008 0801 00 000011", FLOW, FILTER, LABEL]));
    let ours = "000c 0301 0a000102 00000005";
    assert_eq!(
        m,
        message(4, &[SESSION, ours, "000c 0601 0a000102 00 06 0000", "0008 0801 00 000011", FLOW, FILTER])
    );
    // All senders of a shared reservation are affected by an unknown class, one flow descriptor of others.
    let error = "000c 0601 0a000102 00 0d 7001";
    let (_, m) = answer(&resv(&[STYLE_SE, FLOW, FILTER, LABEL, FILTER2, LABEL2, "0004 7001"]));
    assert_eq!(m, message(4, &[SESSION, ours, error, STYLE_SE, FLOW, FILTER, FILTER2]));
    let (_, m) = answer(&resv(&[STYLE_FF, FLOW, FILTER, LABEL, FILTER2, LABEL2, "0004 7001"]));
    assert_eq!(m, message(4, &[SESSION, ours, error, STYLE_FF, FLOW, FILTER]));
}

#[test]
fn refused_contents() {
    let bucket = |values: &str| format!("0024 0c02 0000 0007 01 00 0006 7f 00 0005 {values}");
    let with = |tspec: &str| message(1, &[SESSION, HOP, TIME, LABEL_REQUEST, SENDER, tspec]);
    for (what, values, is_good) in [
        ("as usual", BUCKET, true),
        ("nothing, with a minimum of zero", "00000000 00000000 00000000 00000000 000005dc", true),
        ("a negative rate", "c47a0000 447a0000 7f800000 00000014 000005dc", false),
        ("no number", "7fc00000 447a0000 7f800000 00000014 000005dc", false),
        ("an infinite rate", "7f800000 447a0000 7f800000 00000014 000005dc", false),
        ("a peak which is no number", "447a0000 447a0000 7fc00000 00000014 000005dc", false),
        ("a minimum above the maximum", "447a0000 447a0000 7f800000 000005dd 000005dc", false),
    ] {
        let data = with(&bucket(values));
        match is_good {
            true => assert!(decode(&data).is_ok(), "{what}"),
            false => assert_eq!(fault(&data), Some(Error::BAD_TSPEC), "{what}"),
        }
    }
    // Lengths inside of the object
    for tspec in ["0008 0c02 0000 0000", "0008 0c02 0000 0007", "0024 0c02 0000 0007 01 00 0007 7f 00 0005"] {
        let tspec = if tspec.starts_with("0024") { format!("{tspec} {BUCKET}") } else { tspec.into() };
        assert_eq!(fault(&with(&tspec)), Some(Error::BAD_TSPEC));
    }
    assert_eq!(fault(&path(&["0008 0d02 0000 0001"])), Some(Error::BAD_ADSPEC));
    // An explicit route has to be a list, but its steps are looked at later.
    assert_eq!(fault(&path(&["0008 1401 01100000"])), Some(Error::BAD_ROUTE));
    assert_eq!(fault(&path(&["0008 1401 01000000"])), Some(Error::BAD_ROUTE));
    assert!(decode(&path(&["0004 1401"])).is_ok());
    assert!(decode(&path(&["0008 1401 55040000"])).is_ok());
    // Ranges of labels for ATM and frame relay (RFC 3209 4.2.4)
    for request in ["0010 1302 0000 0800 00000020 0fffffff", "0010 1303 0000 0800 00000010 000003ff"] {
        assert_eq!(fault(&message(1, &[SESSION, HOP, TIME, request, SENDER, TSPEC])), Some(Error::NO_LABEL));
    }
}

/// Objects may come in any order, and only the first one of a kind counts.
#[test]
fn order() {
    let mut objects = [SESSION, HOP, TIME, ROUTE, LABEL_REQUEST, ATTRIBUTE, SENDER, TSPEC, RECORD];
    let first = message(1, &objects);
    let Ok(Message::Path(expected)) = decode(&first) else { panic!() };
    for _ in 0..objects.len() {
        objects.rotate_left(1);
        assert_eq!(decode(&message(1, &objects)), Ok(Message::Path(expected.clone())));
    }
    objects.reverse();
    assert_eq!(decode(&message(1, &objects)), Ok(Message::Path(expected.clone())));
    let more = ["0004 1401", "0008 cf07 00000000", "0008 1501 01080a00"];
    let twice = message(1, &[&objects[..], &more].concat());
    assert_eq!(decode(&twice), Ok(Message::Path(expected)));
}

#[test]
fn flowspecs() {
    // One is greater when it can fail while the other does not: more of the rate, and not less of the others.
    let flow = |rate, burst, peak| Flow {
        service: Service::ControlledLoad,
        bucket: Bucket { rate, burst, peak, min_packet: 20, max_packet: 1500 },
    };
    let small = flow(5.0, 5.0, 5.0);
    for (other, expected) in [
        (flow(6.0, 5.0, 5.0), true),
        (flow(5.0, 6.0, 6.0), false),
        (flow(6.0, 4.0, 5.0), false),
        (flow(6.0, 5.0, 4.0), false),
    ] {
        assert_eq!(other.is_greater(&small), expected, "{other:?}");
    }
    let flow = Flow::parse(&hex(FLOW)).unwrap();
    assert_eq!((flow.service, flow.bandwidth(), flow.encode()), (Service::ControlledLoad, 1000.0, hex(FLOW)));
    // RFC 2210 3.2.2, RFC 2997 4.4
    let guaranteed =
        format!("0030 0902 0000 000a 02 00 0009 7f 00 0005 {BUCKET} 82 00 0002 44fa0000 00000007");
    let g = Flow::parse(&hex(&guaranteed)).unwrap();
    assert_eq!((g.service, g.bandwidth()), (Service::Guaranteed { rate: 2000.0, slack: 7 }, 2000.0));
    let null = Flow::parse(&hex(FLOW_NULL)).unwrap();
    assert_eq!((null.service, null.bandwidth(), null.bucket.max_packet), (Service::Null, 0.0, 1500));
    assert_eq!((g.encode(), null.encode()), (hex(&guaranteed), hex(FLOW_NULL)));
    // Another service, and none
    assert_eq!(Flow::parse(&hex(&FLOW.replace("05 00 0006", "09 00 0006"))), None);
    assert_eq!(Flow::parse(&hex("0008 0902 0000 0000")), None);

    // RFC 2211 8
    let with = |rate, max_packet| Flow { bucket: Bucket { rate, max_packet, ..flow.bucket }, ..flow };
    let (a, b) = (with(1000.0, 1400), with(3000.0, 9000));
    let both = a.merge(&b).unwrap();
    assert_eq!((both.bucket.rate, both.bucket.max_packet, both.bucket.min_packet), (3000.0, 1400, 20));
    assert_eq!((a.merge(&g), a.merge(&null), g.merge(&g)), (None, None, Some(g)));
    assert!(b.is_greater(&a) && !a.is_greater(&b) && !a.is_greater(&a));

    // What an egress asks for
    let answer =
        |tspec: &str, adspec: Option<&str>| Flow::answer(&hex(tspec), adspec.map(hex).as_deref()).unwrap();
    assert_eq!(answer(TSPEC, None).encode(), hex(FLOW));
    let small = ADSPEC.replace("0a 00 0001 000005dc", "0a 00 0001 00000500");
    assert_eq!(answer(TSPEC, Some(&small)).bucket.max_packet, 0x500);
    let null = "0014 0c02 0000 0003 06 00 0002 80 00 0001 000005dc";
    assert_eq!(answer(null, None).encode(), hex(FLOW_NULL));
}

/// Each router counts itself, and says that it does not know bandwidth and delay (RFC 2215 3).
#[test]
fn advertisement() {
    let changed = "0034 0d02 0000 000b 01 00 0008 04 00 0001 00000004 06 00 0001 00000000 \
                   08 00 0001 ffffffff 0a 00 0001 00000578 02 80 0000 05 00 0000";
    assert_eq!(advertise(&hex(ADSPEC), 1400), Some(hex(changed)));
    // An unknown service with contents, and an own value of a known one
    let more = "0020 0d02 0000 0006 07 00 0002 01 00 0001 00000001 05 00 0002 0a 00 0001 000005dc";
    let changed = "0020 0d02 0000 0006 07 80 0002 01 00 0001 00000001 05 00 0002 0a 00 0001 00000578";
    assert_eq!(advertise(&hex(more), 1400), Some(hex(changed)));
    assert_eq!(advertise(&hex("000c 0d02 0000 0001 01 00 0001"), 1400), None);
    // The egress asks for packets which fit into the path of this service (RFC 2210 2.3.2).
    let mtu = |adspec: &str| Flow::answer(&hex(TSPEC), Some(&hex(adspec))).unwrap().bucket.max_packet;
    let general = "01 00 0002 0a 00 0001 00000578";
    assert_eq!(mtu(&format!("0018 0d02 0000 0004 {general} 05 00 0000")), 1400);
    assert_eq!(mtu(&format!("0020 0d02 0000 0006 {general} 05 00 0002 0a 00 0001 00000514")), 1300);
    assert_eq!(mtu(&format!("0020 0d02 0000 0006 {general} 02 00 0002 0a 00 0001 00000514")), 1400);
}

/// RFC 791, RFC 2113
#[test]
fn ip_headers() {
    let (source, destination) = (Ip4::new(192, 0, 2, 1), Ip4::new(192, 0, 2, 9));
    let message: Vec<u8> = (0..100).collect();
    let packets = ip_packets(source, destination, 254, 7, &message, 1500, true);
    let header = &packets[0][..24];
    let expected = "46 c0 007c 0007 0000 fe 2e 0000 c0000201 c0000209 94040000";
    let mut without_sum = header.to_vec();
    without_sum[10..12].fill(0);
    assert_eq!((packets.len(), without_sum, ipsum(&[header])), (1, hex(expected), 0));
    assert_eq!(packets[0][24..], message);

    let message: Vec<u8> = (0..4000).map(|i| i as u8).collect();
    for mtu in [4024, 4023, 1500, 576, 68, 32, 0] {
        let packets = ip_packets(source, destination, 254, 7, &message, mtu, true);
        assert_eq!(packets.len() == 1, mtu == 4024);
        let mut joined: Vec<u8> = vec![];
        for (i, p) in packets.iter().enumerate() {
            assert!(p.len() <= mtu.max(32), "{} above {mtu}", p.len());
            assert_eq!((ipsum(&[&p[..24]]), usize::from(bird_lib::bytes::get_u16(&p[2..]))), (0, p.len()));
            let place = bird_lib::bytes::get_u16(&p[6..]);
            assert_eq!(usize::from(place & 0x1fff) * 8, joined.len());
            assert_eq!(place & 0x2000 != 0, i + 1 < packets.len());
            assert_eq!(p[20..24], [0x94, 4, 0, 0]);
            joined.extend(&p[24..]);
        }
        assert_eq!(joined, message);
    }
}

/// Every message shortened, and with random changes behind correct lengths and checksums. What is still
/// understood can be written, and means the same then.
#[test]
fn damaged_messages() {
    let mut random = crate::random::Random::new(1);
    let mut understood = 0;
    let mut check = |data: &[u8]| {
        if let Ok(m) = decode(data) {
            understood += 1;
            let again = m.encode();
            assert_eq!(decode(&again).as_ref(), Ok(&m));
        }
        if let Err(Fault::Refused(r)) = decode(data) {
            let _ = r.answer(Ip4::new(10, 0, 0, 1), 255);
        }
    };
    for data in samples() {
        for len in 0..data.len() {
            check(&data[..len]);
            if len >= 8 {
                check(&finish(data[..len].to_vec()));
            }
        }
        for _ in 0..20_000 {
            let mut m = data.clone();
            for _ in 0..1 + random.next() % 3 {
                let at = random.next() as usize % m.len();
                m[at] = if random.next().is_multiple_of(2) {
                    random.next() as u8
                } else {
                    m[at] ^ 1 << (random.next() % 8)
                };
            }
            check(&finish(m));
        }
    }
    assert!(understood > 50_000, "{understood}");
}

/// The largest datagram with the smallest objects costs no more than its length.
#[test]
fn many_objects() {
    let count = (u16::MAX as usize - 8 - path(&[]).len()) / 4;
    let data = path(&vec!["0004 e001"; count]);
    let start = std::time::Instant::now();
    let Ok(Message::Path(p)) = decode(&data) else { panic!() };
    assert_eq!(p.passed.len(), 4 * count);
    assert!(start.elapsed().as_millis() < 500);
}

#[test]
fn errors() {
    let text = |code, value| Error { code, value }.to_string();
    assert_eq!(text(24, 7), "Routing loop");
    assert_eq!(text(13, 0x1701), "Unknown object class 23");
    assert_eq!(text(14, 0xcf09), "Unknown type 9 of the object class 207");
    assert_eq!(text(99, 5), "Error 99, value 5");
    // Which ones end an LSP
    let fatal = |e: Error| e.is_fatal();
    assert!([Error::NO_ROUTE, Error::NO_BANDWIDTH, Error::PREEMPTED].into_iter().all(fatal));
    assert!(![Error::RECORD_TOO_LARGE, Error::REPAIRED, Error::NODE_MAINTENANCE].into_iter().any(fatal));
}
