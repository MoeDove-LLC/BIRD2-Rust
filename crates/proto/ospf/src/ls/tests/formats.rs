//! Octets, written from the figures of the RFCs.

use super::super::tlv::Parsed;
use super::*;
use crate::ls::te;

fn sid(bits: u8, algorithm: u8, value: &[u8]) -> Vec<u8> {
    let mut b = vec![];
    put_tlv(&mut b, 2, &[&[bits, 0, 0, algorithm], value].concat());
    b
}
/// Extended Prefix TLV for 192.0.2.1/32 with the given sub-TLVs
fn prefix_with(subs: &[u8]) -> Vec<u8> {
    let mut b = vec![];
    put_tlv(&mut b, 1, &[&[1, 32, 0, 0x40, 192, 0, 2, 1], subs].concat());
    b
}
fn sids_of(body: &[u8]) -> Vec<(bool, PrefixSid)> {
    parse_prefixes(body).unwrap().into_iter().flat_map(|p| p.sids).collect()
}

/// RFC 3630 2.4 and 2.5, RFC 4203 1.1 and 1.3, RFC 7308 2.1
#[test]
fn traffic_engineering() {
    let address = octets("0001 0004 c0000201");
    assert_eq!(te::router_address_body(ip4("192.0.2.1")), address);
    let all = octets(
        "0002 0088
         0001 0001 01 000000                    # point-to-point
         0002 0004 0a000002                     # router ID of the neighbor
         0003 0004 0a010101
         0004 0004 0a010102
         0005 0004 00000014
         0006 0004 4cee6b28                     # 1 Gbit/s are 125000000 octets
         0007 0004 4cee6b28
         0008 0020 4cee6b28 4cee6b28 4cee6b28 4cee6b28 4c6e6b28 4c6e6b28 4c6e6b28 00000000
         0009 0004 80000009
         000b 0008 00000005 00000006
         0010 0008 00000064 000000c8
         001a 0008 80000009 00000001",
    );
    let bandwidth = Bandwidth {
        maximum: 125e6,
        reservable: 125e6,
        unreserved: [125e6, 125e6, 125e6, 125e6, 62.5e6, 62.5e6, 62.5e6, 0.0],
    };
    let link = TeLink {
        is_ptp: true,
        id: r(2),
        local: [ip4("10.1.1.1")].into_iter().collect(),
        remote: [ip4("10.1.1.2")].into_iter().collect(),
        local_id: 5,
        remote_id: 6,
        attrs: TeAttrs {
            metric: Some(20),
            groups: [0, 3, 31, 32].into_iter().collect(),
            srlg: vec![100, 200],
            bandwidth,
            delay: None,
        },
        has_wrong_groups: false,
    };
    assert_eq!(te::link_body(&link), all);
    assert_eq!(te::parse(&all).unwrap().link, Some(link));
    // FRR writes the address of the router to each LSA.
    let both = te::parse(&[address, all].concat()).unwrap();
    assert!(both.router_addr == Some(ip4("192.0.2.1")) && both.link.is_some());
    let two = te::parse(&octets("0001 0004 c0000201 0001 0004 c0000202")).unwrap();
    assert_eq!(two.router_addr, Some(ip4("192.0.2.1")), "the first one counts");

    // Groups which fit to the older sub-TLV
    let attrs = TeAttrs { groups: [1].into_iter().collect(), ..TeAttrs::default() };
    let body = octets("0002 0018 0001 0001 02 000000 0002 0004 00000000 0009 0004 00000002");
    assert_eq!(te::link_body(&TeLink { attrs, ..TeLink::default() }), body);
    // A network without any attributes
    let network = octets("0002 0018 0001 0001 02 000000 0002 0004 0a010103 0003 0004 0a010101");
    let link =
        TeLink { id: ip4("10.1.1.3"), local: [ip4("10.1.1.1")].into_iter().collect(), ..TeLink::default() };
    assert_eq!(te::link_body(&link), network);
    assert_eq!(te::parse(&network).unwrap().link, Some(link));

    // RFC 4203 3
    let local = octets("0004 0008 0001 0004 00000007");
    assert_eq!(te::link_local_body(7), local);
    assert_eq!(te::parse_link_local(&local), Ok(Some(7)));
}

#[test]
fn unusual_links() {
    let link = |subs: &str| {
        let mut b = vec![];
        put_tlv(&mut b, 2, &octets(&format!("0001 0001 01 000000 0002 0004 0a000002 {subs}")));
        te::parse(&b).map(|lsa| lsa.link.unwrap())
    };
    // RFC 3630 2.5.4: zero for networks; RFC 7471 4.1
    assert!(link("0004 0004 00000000").unwrap().remote.is_empty());
    assert_eq!(link("001b 0004 80000fa0").unwrap().attrs.delay, Some(4000));
    // The first one counts.
    assert_eq!(link("0005 0004 00000001 0005 0004 00000002").unwrap().attrs.metric, Some(1));
    // Not a number, less than zero, and infinity
    for bits in ["7fc00000", "c2c80000", "7f800000"] {
        assert_eq!(link(&format!("0006 0004 {bits}")).unwrap().attrs.bandwidth, Bandwidth::default());
    }
    // RFC 7308 2.3.1
    let l = link("001a 0008 00000004 00000001 0009 0004 00000002").unwrap();
    assert_eq!((l.attrs.groups.iter().collect::<Vec<_>>(), l.has_wrong_groups), (vec![1, 32], true));
    let l = link("001a 0008 00000004 00000001").unwrap();
    assert_eq!((l.attrs.groups.iter().collect::<Vec<_>>(), l.has_wrong_groups), (vec![2, 32], false));
    for wrong in
        ["0005 0002 0001 0000", "0003 0005 0a010101 01 000000", "0008 0004 00000000", "000b 0004 00000001"]
    {
        assert!(link(wrong).is_err(), "{wrong}");
    }
    // Both the type and the ID are necessary, and the type has to be known.
    for body in [
        "0002 0008 0001 0001 01000000",
        "0002 0008 0002 0004 0a000002",
        "0002 0010 0001 0001 03000000 0002 0004 0a000002",
    ] {
        assert_eq!(te::parse(&octets(body)).unwrap().link, None);
    }
}

/// RFC 8665 3 with the example of 3.2, RFC 8476 2
#[test]
fn router_information() {
    let block = |start, length| LabelBlock { start, length };
    let caps = SrCaps {
        algorithms: [0, 1].into_iter().collect(),
        global: LabelBlocks::new([block(100, 100), block(1000, 100), block(500, 100)]),
        local: LabelBlocks::new([block(15000, 1000)]),
        max_depth: Some(10),
        server_preference: Some(128),
    };
    let body = octets(
        "0008 0002 00 01 0000
         0009 000c 000064 00 0001 0003 000064 00
         0009 000c 000064 00 0001 0003 0003e8 00
         0009 000c 000064 00 0001 0003 0001f4 00
         000e 000c 0003e8 00 0001 0003 003a98 00
         000c 0002 01 0a 0000
         000f 0004 80 000000",
    );
    assert_eq!(info_body(&caps), body);
    let read = |body: &str| RouterInfo::parse(&octets(body)).map(RouterInfo::caps);
    assert_eq!(RouterInfo::parse(&body).unwrap().caps(), Some(caps));

    // Of several ones the first one counts, except for blocks. Without algorithms there is nothing.
    let c =
        read("0008 0001 00 000000 0008 0001 01 000000 000c 0004 02 07 01 03 000c 0002 01 09 0000").unwrap();
    assert_eq!(c.as_ref().map(|c| (c.algorithms.to_vec(), c.max_depth)), Some((vec![0], Some(3))));
    assert_eq!(read("000c 0002 01 0a 0000"), Ok(None));
    // A block with two labels, or with none, is left out. One of the size 0 makes all useless.
    const ONE: &str = "0008 0001 00 000000 0009 000c 000064 00 0001 0003 000064 00";
    let blocks = |more: &str| read(&format!("{ONE} {more}")).unwrap().unwrap().global.iter().count();
    assert_eq!(blocks("0009 0014 000064 00 0001 0003 0003e8 00 0001 0003 0007d0 00"), 1);
    assert_eq!(blocks("0009 0004 000064 00"), 1);
    assert_eq!(blocks("0009 000c 000064 00 0001 0004 000003e8"), 2, "a label in 4 octets");
    assert_eq!(blocks("0009 000c 000000 00 0001 0003 0003e8 00"), 0);
    // An overlap: RFC 8660 2.3
    assert_eq!(blocks("0009 000c 000064 00 0001 0003 000096 00"), 0);
    for wrong in [
        "0009 0002 0000 0000",
        "0009 000c 000064 00 0001 0002 03e8 0000",
        "000c 0001 01 000000",
        "000f 0003 800000 00",
        "0009 0008 000064 00 0001 0003",
    ] {
        assert!(read(wrong).is_err(), "{wrong}");
    }
}

/// All TLVs of a type come from the first LSA which has any (RFC 7770 3).
#[test]
fn router_information_in_more_lsas() {
    let read = |body: &str| RouterInfo::parse(&octets(body)).unwrap();
    let first = read("000c 0002 01 05 0000 0009 000c 000064 00 0001 0003 000064 00");
    let second = read("0008 0001 00 000000 0009 000c 000064 00 0001 0003 0003e8 00 000c 0002 01 09 0000");
    let caps = first.or(second).caps().unwrap();
    assert_eq!((caps.global.label(0), caps.global.label(100), caps.max_depth), (Some(100), None, Some(5)));
}

/// RFC 7684 2.1, RFC 8665 5
#[test]
fn prefixes() {
    let node = ExtPrefix { flags: PrefixFlags::NODE, ..prefix("192.0.2.1/32", 1) };
    let body = octets("0001 0014 01 20 00 40 c0000201 0002 0008 00 00 00 00 00000001");
    assert_eq!(prefix_body(&node), body);
    // The owner of a prefix in the area is attached to it.
    let read = ExtPrefix { flags: PrefixFlags::NODE | PrefixFlags::ATTACHED, ..node.clone() };
    assert_eq!(prefix_body(&read), body);
    assert_eq!(parse_prefixes(&body).unwrap(), [read]);
    // Prefix of another area with explicit null and a label, and the flags A and E
    let flags = PrefixFlags::INTER_AREA | PrefixFlags::ATTACHED | PrefixFlags::ENTROPY;
    let sid = PrefixSid {
        flags: SidFlags::NO_PHP | SidFlags::EXPLICIT_NULL,
        sid: SidValue::Label(15001),
        ..index(0)
    };
    let other = ExtPrefix { flags, sids: [(false, sid)].into_iter().collect(), ..prefix("10.9.0.0/16", 0) };
    let body = octets("0001 0014 03 10 00 a0 0a090000 0002 0007 5c 00 00 00 003a99 00");
    assert_eq!(prefix_body(&other), body);
    assert_eq!(parse_prefixes(&body).unwrap(), [other]);
    // The flag N is only for hosts, and bits behind the mask do not matter.
    let p = &parse_prefixes(&octets("0001 0008 01 18 00 40 0a090905")).unwrap()[0];
    assert_eq!((p.net.clone(), p.flags), (net("10.9.9.0/24"), PrefixFlags::ATTACHED));
    // Another address family, and a prefix which is too long
    let body = octets("0001 000c 01 20 01 40 20010db8 00000001 0001 0008 01 21 00 40 0a090905");
    assert_eq!(parse_prefixes(&body), Ok(vec![]));
}

/// Both examples of RFC 8665 5
#[test]
fn ranges() {
    for (net_text, count, i, head) in [
        ("192.0.2.1/32", 4, 1, "20 00 0004 00 000000 c0000201"),
        ("192.0.2.0/30", 7, 51, "1e 00 0007 00 000000 c0000200"),
    ] {
        let sid = PrefixSid { count, ..index(i) };
        let range = ExtPrefix {
            range: Some(count),
            sids: [(true, sid)].into_iter().collect(),
            ..prefix(net_text, 0)
        };
        let body = octets(&format!("0002 0018 {head} 0002 0008 20 00 00 00 {i:08x}"));
        assert_eq!(prefix_body(&range), body);
        assert_eq!(parse_prefixes(&body).unwrap(), [range]);
    }
    let count = |head: &str| parse_prefixes(&octets(&format!("0002 000c {head}"))).unwrap().len();
    // Up to the addresses of groups (RFC 8665 4)
    assert_eq!(count("08 00 00d6 80 000000 0a000000"), 1);
    assert_eq!(count("08 00 00d7 80 000000 0a000000"), 0);
    assert_eq!(count("20 00 0000 00 000000 0a000000"), 0);
    let p = &parse_prefixes(&octets("0002 000c 08 00 0001 80 000000 0a000000")).unwrap()[0];
    assert_eq!(p.flags, PrefixFlags::INTER_AREA);
}

#[test]
fn flags_of_sids() {
    let one = |bits, value: &[u8]| sids_of(&prefix_with(&sid(bits, 0, value)));
    let flags = |bits| one(bits, &[0, 0, 0, 1])[0].1.flags;
    assert_eq!(flags(0x40), SidFlags::NO_PHP);
    assert_eq!(flags(0x50), SidFlags::NO_PHP | SidFlags::EXPLICIT_NULL);
    assert_eq!(flags(0x10), SidFlags::empty(), "explicit null needs the other flag");
    // A mapping server cannot know them.
    assert_eq!(one(0x70, &[0, 0, 0, 1]), [(true, index(1))]);
    // Other bits are reserved.
    assert_eq!(one(0x83, &[0, 0, 0, 1]), [(false, index(1))]);
    // Only 20 bits belong to a label, and those below 16 are reserved.
    assert_eq!(one(0x0c, &[0xf0, 0, 16])[0].1.sid, SidValue::Label(16));
    assert_eq!(one(0x0c, &[0, 0, 3]), []);
    // Contradictions
    assert_eq!((one(0x08, &[0, 0, 100]), one(0x04, &[0, 0, 0, 1])), (vec![], vec![]));
}

/// RFC 8665 5: more SIDs for one algorithm are all ignored, those for others are not.
#[test]
fn repeated_sids() {
    let i = |n: u8| [0, 0, 0, n];
    let subs = [sid(0, 0, &i(1)), sid(0, 1, &i(2)), sid(0, 0, &i(3))].concat();
    assert_eq!(sids_of(&prefix_with(&subs)), [(false, PrefixSid { algorithm: 1, ..index(2) })]);
    // The second one belongs to another topology.
    let mut other = sid(0, 0, &i(2));
    other[6] = 1;
    assert_eq!(sids_of(&prefix_with(&[sid(0, 0, &i(1)), other].concat())), [(false, index(1))]);
}

/// RFC 7684 3.1, RFC 8665 6, RFC 8476 3
#[test]
fn links() {
    let sids = [
        LinkSid { neighbor: None, flags: SidFlags::PROTECTED, weight: 5, sid: SidValue::Label(15001) },
        LinkSid {
            neighbor: Some(r(4)),
            flags: SidFlags::GROUP | SidFlags::PERSISTENT,
            weight: 0,
            sid: SidValue::Index(7),
        },
    ];
    let link =
        ExtLink { ty: 2, id: ip4("10.1.1.3"), data: ip4("10.1.1.1"), sids: sids.to_vec(), max_depth: None };
    let body = octets(
        "0001 0028 02 000000 0a010103 0a010101
         0002 0007 e0 00 00 05 003a99 00
         0003 000c 18 00 00 00 0a000004 00000007",
    );
    assert_eq!(link_body(&link), body);
    assert_eq!(parse_link(&body), Ok(Some(link)));
    let read = |subs: &str| {
        let subs = octets(subs);
        let head = octets(&format!("0001 {:04x} 01 000000 0a000002 0a010101", 12 + subs.len()));
        parse_link(&[head, subs].concat()).map(Option::unwrap)
    };
    assert_eq!(read("0006 0002 01 05 0000").unwrap().max_depth, Some(5));
    assert_eq!(read("0006 0002 02 05 0000").unwrap().max_depth, None);
    for wrong in ["0002 0004 60000000", "0002 0001 00 000000", "0006 0001 01 000000"] {
        assert!(read(wrong).is_err(), "{wrong}");
    }
    // SIDs of another topology
    assert_eq!(read("0002 0007 60 00 01 00 003a99 00").unwrap().sids, []);
    // The first link counts.
    let two = [body.clone(), octets("0001 000c 01 000000 0a000002 0a010101")].concat();
    assert_eq!((parse_link(&two), count_links(&two)), (parse_link(&body), 2));
    assert_eq!(publish::complaint(LsaType::EXT_LINK_AREA, &two), Some("more than one link"));
    assert_eq!(publish::complaint(LsaType::EXT_LINK_AREA, &body), None);
}

/// RFC 7684 5: LSAs whose TLVs overrun something must not be stored. Only those with wrong lengths of
/// known TLVs are ignored by segment routing.
#[test]
fn broken_structure() {
    let prefix = octets("0001 0014 01 20 00 40 c0000201 0002 0008 00 00 00 00 00000001");
    let range = octets("0002 0018 20 00 0004 00 000000 c0000201 0002 0008 20 00 00 00 00000001");
    let link = octets("0001 0018 01 000000 0a000002 0a010101 0002 0007 60 00 00 00 003a99 00");
    for (ty, body, head) in [
        (LsaType::EXT_PREFIX_AREA, &prefix, 12),
        (LsaType::EXT_PREFIX_AS, &range, 16),
        (LsaType::EXT_LINK_AREA, &link, 16),
    ] {
        assert!(lsa_validate(ty, true, body));
        // The sub-TLV goes beyond the end of its TLV, or there is less than a header of another one.
        let mut long = body.clone();
        long[head + 3] = 13;
        assert!(!lsa_validate(ty, true, &long), "{ty:?}");
        let mut short = body.clone();
        short[head + 3] = 1;
        assert!(!lsa_validate(ty, true, &short) || body[head + 3] == 7, "{ty:?}");
        let mut outer = body.clone();
        outer[3] += 4;
        assert!(!lsa_validate(ty, true, &outer), "{ty:?}");
        assert!(!lsa_validate(ty, true, &body[..head]), "{ty:?}");
        // A wrong length of a known TLV which fits
        let mut wrong = body.clone();
        wrong[head + 3] = 5;
        assert!(lsa_validate(ty, true, &wrong), "{ty:?}");
        assert!(publish::complaint(ty, &wrong).is_some(), "{ty:?}");
        // OSPFv3 does not have them.
        assert!(lsa_validate(ty, false, &long));
    }
    // Neither unknown TLVs nor those of another address family have a known structure inside.
    for body in ["0003 0004 ffffffff", "0001 000c 01 20 01 40 20010db8 ffffffff", "0001 0004 01200000"] {
        assert!(lsa_validate(LsaType::EXT_PREFIX_AREA, true, &octets(body)), "{body}");
    }
}

fn read_all(b: &[u8]) -> [bool; 5] {
    let is_ok = |r: Parsed<()>| r.is_ok();
    [
        is_ok(te::parse(b).map(|_| ())),
        is_ok(te::parse_link_local(b).map(|_| ())),
        is_ok(RouterInfo::parse(b).map(|r| drop(r.caps()))),
        is_ok(parse_prefixes(b).map(|_| ())),
        is_ok(parse_link(b).map(|_| ())),
    ]
}

/// What is written is read as the same, and nothing which is shortened or damaged is a problem.
#[test]
fn random_lsas() {
    let mut rnd = Random(1);
    let nets = ["192.0.2.1/32", "10.0.0.0/8", "0.0.0.0/0", "10.9.0.128/25"].map(net);
    let mut good = 0;
    for _ in 0..3000 {
        let sid = |rnd: &mut Random| match rnd.below(2) {
            0 => SidValue::Index(rnd.pick(&[0, 1, 8000, u32::MAX])),
            _ => SidValue::Label(rnd.pick(&[16, 15000, 0xf_ffff])),
        };
        let prefix = {
            let algorithms = [0, 1, 128].into_iter().filter(|_| rnd.below(2) == 0).collect::<Vec<_>>();
            let range = (rnd.below(2) == 0).then(|| rnd.pick(&[1, 7, 65535]));
            let count = range.unwrap_or(1);
            let sids = |rnd: &mut Random| {
                let flags = rnd.pick(&[
                    SidFlags::empty(),
                    SidFlags::NO_PHP,
                    SidFlags::NO_PHP | SidFlags::EXPLICIT_NULL,
                ]);
                let is_mapped = rnd.below(3) == 0;
                let flags = if is_mapped { SidFlags::empty() } else { flags };
                (is_mapped, flags, sid(rnd))
            };
            let sids = algorithms.into_iter().map(|algorithm| {
                let (is_mapped, flags, sid) = sids(&mut rnd);
                (is_mapped, PrefixSid { algorithm, flags, sid, count })
            });
            let sids = sids.collect();
            ExtPrefix { net: nets[rnd.below(4)].clone(), range, flags: PrefixFlags::empty(), sids }
        };
        let body = prefix_body(&prefix);
        assert!(lsa_validate(LsaType::EXT_PREFIX_AREA, true, &body));
        let mut read = parse_prefixes(&body).unwrap();
        read.iter_mut().for_each(|p| p.flags.remove(PrefixFlags::ATTACHED));
        let is_valid = prefix.range.is_none_or(|c| is_range(&prefix.net, c));
        assert_eq!(read, if is_valid { vec![prefix] } else { vec![] });

        let sids = (0..rnd.below(4)).map(|i| LinkSid {
            neighbor: (i % 2 == 1).then_some(r(i as u32)),
            flags: rnd.pick(&[
                SidFlags::empty(),
                SidFlags::PROTECTED,
                SidFlags::GROUP | SidFlags::PERSISTENT,
            ]),
            weight: i as u8,
            sid: sid(&mut rnd),
        });
        let link = ExtLink { ty: 1, id: r(2), data: r(3), sids: sids.collect(), max_depth: None };
        let link_body = link_body(&link);
        assert!(lsa_validate(LsaType::EXT_LINK_AREA, true, &link_body));
        assert_eq!(parse_link(&link_body), Ok(Some(link)));

        for body in [
            body,
            link_body,
            info_body(&info()),
            te::link_body(&TeLink { is_ptp: true, id: 1, ..TeLink::default() }),
        ] {
            for n in 0..body.len() {
                read_all(&body[..n]);
            }
            for _ in 0..20 {
                let mut b = body.clone();
                for _ in 0..=rnd.below(3) {
                    let at = rnd.below(b.len());
                    b[at] = rnd.pick(&[0, 1, 2, 4, 5, 8, 0x7f, 0xff]);
                }
                good += read_all(&b).iter().filter(|ok| **ok).count();
                for ty in USED {
                    lsa_validate(ty, true, &b);
                    let _ = publish::complaint(ty, &b);
                }
            }
        }
    }
    assert!(good > 10_000, "{good}");
}
