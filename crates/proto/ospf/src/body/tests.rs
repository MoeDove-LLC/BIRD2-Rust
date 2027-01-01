use super::*;
use std::cmp::Ordering;

fn net(s: &str) -> NetAddr {
    let (a, l) = s.split_once('/').unwrap();
    NetAddr::from_ipa(IpAddr::parse(a).unwrap(), l.parse().unwrap())
}
fn header(sn: i32, checksum: u16, age: u16) -> LsaHeader {
    LsaHeader { sn, checksum, age, ..Default::default() }
}

#[test]
fn header_roundtrip() {
    let h = LsaHeader {
        age: 3,
        type_raw: 0x4201,
        id: 0x0a000001,
        rt: 0x0a000002,
        sn: LSA_INITSEQNO,
        checksum: 0x1234,
        length: 36,
    };
    let b = h.to_bytes();
    assert_eq!(b[..8], [0, 3, 0x42, 1, 10, 0, 0, 1]);
    assert_eq!(b[12..], [0x80, 0, 0, 1, 0x12, 0x34, 0, 36]);
    assert_eq!(LsaHeader::decode(&b), Some(h));
    assert_eq!(h.options(), 0x42);
    assert_eq!(LsaHeader::decode(&b[..19]), None);
}

#[test]
fn order_of_instances() {
    use Ordering::*;
    let old = header(LSA_INITSEQNO, 5, 10);
    // Sequence numbers are signed.
    assert_eq!(lsa_compare(&header(LSA_ZEROSEQNO, 9, 10), &old), Less);
    assert_eq!(lsa_compare(&header(-1, 5, 10), &old), Greater);
    assert_eq!(lsa_compare(&header(LSA_MAXSEQNO, 0, 10), &header(1, 5, 10)), Greater);
    assert_eq!(lsa_compare(&header(LSA_INITSEQNO, 0x8000, 10), &old), Greater);
    assert_eq!(lsa_compare(&header(LSA_INITSEQNO, 5, LSA_MAXAGE), &header(LSA_INITSEQNO, 5, 3599)), Greater);
    // Only a big difference of age matters, the younger one is newer then.
    assert_eq!(lsa_compare(&header(LSA_INITSEQNO, 5, 910), &old), Equal);
    assert_eq!(lsa_compare(&header(LSA_INITSEQNO, 5, 911), &old), Less);
    assert_eq!(lsa_compare(&old, &header(LSA_INITSEQNO, 5, 911)), Greater);
}

#[test]
fn types_and_scopes() {
    for (raw, id, want, scope) in [
        (0x4201, 0, LsaType::RT, LsaScope::Area),
        (0x0205, 0, LsaType::EXT, LsaScope::As),
        (9, 0x0300_0000, LsaType::GR, LsaScope::Link),
        (10, 0x0400_0001, LsaType::RI_AREA, LsaScope::Area),
        (11, 0x0400_0001, LsaType::RI_AS, LsaScope::As),
        (9, 0x0500_0000, LsaType::OPAQUE_LINK, LsaScope::Link),
        (9, 0x0100_0000, LsaType::TE_LINK, LsaScope::Link),
        (10, 0x0100_0001, LsaType::TE_AREA, LsaScope::Area),
        (10, 0x0700_0001, LsaType::EXT_PREFIX_AREA, LsaScope::Area),
        (11, 0x0700_0001, LsaType::EXT_PREFIX_AS, LsaScope::As),
        (10, 0x0800_0001, LsaType::EXT_LINK_AREA, LsaScope::Area),
        (10, 0, LsaType::OPAQUE_AREA, LsaScope::Area),
        (11, 0xff00_0000, LsaType::OPAQUE_AS, LsaScope::As),
    ] {
        let t = LsaType::from_wire(raw, id, true);
        assert_eq!((t, t.scope()), (want, scope), "{raw:04x}");
        assert_eq!(t.to_v2(), raw as u8);
        assert_eq!(t.is_opaque(), (9..=11).contains(&(raw & 0xff)));
    }
    for raw in [0, 6, 8, 12, 255] {
        assert_eq!(LsaType::from_wire(raw, 0, true), LsaType(0));
    }
    // Unknown types of OSPFv3 are flooded in their scope only with U-bit.
    for (raw, want) in [(0x2001, 0x2001), (0x200a, 0x000a), (0xa00a, 0xa00a), (0xe001, 0xe001), (0x6001, 1)] {
        assert_eq!(LsaType::from_wire(raw, 0, false), LsaType(want));
    }
    assert_eq!(LsaType(0xe001).scope(), LsaScope::Reserved);
    assert!(LsaType::NSSA.is_topology() && !LsaType::LINK.is_topology());
}

#[test]
fn checksum() {
    let mut lsa = vec![0, 1, 2, 1, 10, 0, 0, 1, 10, 0, 0, 1, 0x80, 0, 0, 1, 0, 0, 0, 36];
    lsa.extend([0, 0, 0, 1, 10, 1, 0, 0, 255, 255, 255, 0, 3, 0, 0, 10]);
    let mut h = LsaHeader::decode(&lsa).unwrap();
    h.generate_checksum(&lsa[LsaHeader::LEN..]);
    lsa[..LsaHeader::LEN].copy_from_slice(&h.to_bytes());
    assert!(lsa_verify_checksum(&lsa));
    lsa[0] = 9; // age is not covered
    assert!(lsa_verify_checksum(&lsa));
    lsa[30] ^= 1;
    assert!(!lsa_verify_checksum(&lsa));
    assert!(!lsa_verify_checksum(&[0]));
}

#[test]
fn router_links() {
    let link = |ty, id| RtLink { ty, metric: 10, id, data: 7, lif: 0, nif: 0 };
    let links = [link(LinkType::Ptp, 1), link(LinkType::Stub, 2)];
    let mut body = vec![2, 0, 0, 2];
    links.iter().for_each(|l| put_rt_link(&mut body, l, true));
    assert!(lsa_validate(LsaType::RT, true, &body));
    assert_eq!(rt_links(&body, true).collect::<Vec<_>>(), links);
    assert_eq!(rt_options(&body) & OPT_RT_E, OPT_RT_E);

    // Metrics for types of service are skipped.
    let mut tos = body.clone();
    tos[13] = 1;
    tos.splice(16..16, [1, 0, 0, 5]);
    assert!(lsa_validate(LsaType::RT, true, &tos));
    assert_eq!(rt_links(&tos, true).collect::<Vec<_>>(), links);

    let is_bad = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = body.clone();
        f(&mut b);
        !lsa_validate(LsaType::RT, true, &b)
    };
    assert!(is_bad(&|b| b[3] = 3));
    assert!(is_bad(&|b| b[12] = 5));
    assert!(is_bad(&|b| b[12] = 0));
    assert!(is_bad(&|b| b[25] = 1));
    assert!(is_bad(&|b| b.truncate(24)));
    assert!(is_bad(&|b| b.clear()));

    let l3 = RtLink { ty: LinkType::Net, metric: 3, id: 9, data: 0, lif: 4, nif: 5 };
    let mut body = vec![0, 0, 1, 0x33];
    put_rt_link(&mut body, &l3, false);
    assert!(lsa_validate(LsaType::RT, false, &body));
    assert_eq!(rt_links(&body, false).collect::<Vec<_>>(), [l3]);
    body[4] = 3; // no stub links
    assert!(!lsa_validate(LsaType::RT, false, &body));
}

#[test]
fn prefixes_of_all_lengths() {
    for pxlen in 0..=128 {
        let mut net = NetAddr::ip6(Ip6::from_u128(!0), pxlen);
        net.normalize();
        let p = Prefix { net, opts: 3, rest: 0x1234 };
        let mut b = vec![];
        put_prefix(&mut b, &p);
        assert_eq!(b.len(), prefix_space(pxlen));
        assert_eq!(b.len(), 4 + (pxlen as usize).div_ceil(32) * 4);
        b.push(77);
        assert_eq!(get_prefix(&b, NetType::Ip6), Some((p, &[77][..])));
        assert_eq!(get_prefix(&b[..b.len() - 2], NetType::Ip6), None);
    }
    // Host bits are cleared.
    let b = [8, 0, 0, 0, 10, 1, 2, 3];
    assert_eq!(get_prefix(&b, NetType::Ip4).unwrap().0.net, net("10.0.0.0/8"));
    // Too long for IPv4
    let b = [64, 0, 0, 0, 10, 1, 2, 3, 4, 5, 6, 7];
    assert!(!is_valid_prefix(&get_prefix(&b, NetType::Ip4).unwrap().0.net));
}

#[test]
fn summaries() {
    let h = LsaHeader { id: 0x0a0000ff, type_raw: 0x8003, ..Default::default() };
    let n = net("10.0.0.0/24");
    let b = sum_net_body(&n, 30, true);
    assert!(lsa_validate(LsaType::SUM_NET, true, &b));
    let want = SumNet { net: n.clone(), pxopts: OPT_PX_DN, metric: 30 };
    assert_eq!(parse_sum_net(&h, &b, true, NetType::Ip4), want);
    assert!(!lsa_validate(LsaType::SUM_NET, true, &sum_net_body(&n, 0x0100_0000, true)));

    let n = net("2001:db8::/48");
    let b = sum_net_body(&n, 30, false);
    assert!(lsa_validate(LsaType::SUM_NET, false, &b));
    assert_eq!(parse_sum_net(&h, &b, false, NetType::Ip6), SumNet { net: n, pxopts: 0, metric: 30 });
    assert!(!lsa_validate(LsaType::SUM_NET, false, &b[..b.len() - 4]));
    assert!(!lsa_validate(LsaType::SUM_NET, false, &[&b[..], &[0; 4]].concat()));

    for is_v2 in [true, false] {
        let r = SumRt { drid: h.id, metric: 5, options: if is_v2 { 0 } else { 0x33 } };
        let b = sum_rt_body(&r, is_v2);
        assert!(lsa_validate(LsaType::SUM_RT, is_v2, &b));
        assert_eq!(parse_sum_rt(&h, &b, is_v2), r);
    }

    // Networks with a wrong mask are detected later.
    let b = [255, 0, 255, 0, 0, 0, 0, 1];
    assert!(lsa_validate(LsaType::SUM_NET, true, &b));
    assert!(!is_valid_prefix(&parse_sum_net(&h, &b, true, NetType::Ip4).net));
}

#[test]
fn externals() {
    let base = ExtLsa {
        net: net("10.0.0.0/8"),
        fwaddr: IpAddr::NONE,
        metric: 1000,
        ebit: false,
        tag: 0,
        propagate: false,
        downwards: false,
        pxopts: 0,
    };
    let h = LsaHeader { id: 0x0aff_ffff, type_raw: 5, ..Default::default() };
    for bits in 0..8 {
        let (ebit, tag) = (bits & 1 != 0, bits & 2);
        let fwaddr = if bits & 4 != 0 { IpAddr::parse("192.0.2.1").unwrap() } else { IpAddr::NONE };
        let want = ExtLsa { ebit, tag, fwaddr, ..base.clone() };
        for is_v2 in [true, false] {
            let b = want.body(is_v2);
            assert!(lsa_validate(LsaType::EXT, is_v2, &b));
            assert_eq!(ExtLsa::parse(&h, &b, is_v2, NetType::Ip4), want);
            assert!(!lsa_validate(LsaType::NSSA, is_v2, &b[..b.len() - 4]));
        }
    }
    let want = ExtLsa { propagate: true, downwards: true, pxopts: OPT_PX_P | OPT_PX_DN, ..base };
    assert_eq!(ExtLsa::parse(&h, &want.body(false), false, NetType::Ip4), want);
    // Reference to another LSA
    let mut b = want.body(false).to_vec();
    b[6] = 0x20;
    assert!(!lsa_validate(LsaType::EXT, false, &b));
    b.extend([0; 4]);
    assert!(lsa_validate(LsaType::EXT, false, &b));
}

#[test]
fn lists_of_prefixes() {
    let px = |s, opts, rest| Prefix { net: net(s), opts, rest };
    let list = [px("2001:db8:1::/48", 0, 10), px("::/0", 1, 0), px("2001:db8::1/128", OPT_PX_LA, 0)];
    let ll = Ip6::parse("fe80::1").unwrap();

    let b = link_lsa_body(0x13, 1, ll, &list);
    assert!(lsa_validate(LsaType::LINK, false, &b));
    let l = LinkLsa::parse(&b, NetType::Ip6);
    assert_eq!((l.options, l.next_hop()), (0x13, Some(ll.into())));
    assert_eq!(b[0], 1, "priority");
    assert_eq!(l.prefixes.collect::<Vec<_>>(), list);
    assert_eq!(LinkLsa::parse(&link_lsa_body(0, 0, Ip6::NONE, &[]), NetType::Ip6).next_hop(), None);

    let b = prefix_lsa_body(LsaType::NET, 5, 6, &list);
    assert!(lsa_validate(LsaType::PREFIX, false, &b));
    let l = PrefixLsa::parse(&b, NetType::Ip6);
    assert_eq!((l.ref_type, l.ref_id, l.ref_rt), (LsaType::NET, 5, 6));
    assert_eq!(l.prefixes.collect::<Vec<_>>(), list);

    // The number of prefixes does not match
    for (ty, at, b) in [(LsaType::PREFIX, 1, b), (LsaType::LINK, 23, link_lsa_body(0, 0, ll, &list))] {
        for count in [2, 4, 255] {
            let mut b = b.clone();
            b[at] = count;
            assert!(!lsa_validate(ty, false, &b));
        }
    }
}

#[test]
fn type_length_values() {
    let mut b = vec![];
    put_tlv(&mut b, LSA_GR_PERIOD, &120u32.to_be_bytes());
    put_tlv(&mut b, LSA_GR_REASON, &[1]);
    put_tlv(&mut b, LSA_GR_ADDRESS, &[10, 0, 0, 1]);
    assert_eq!(b.len(), 24);
    assert!(lsa_validate(LsaType::GR, true, &b));
    assert_eq!(tlv_u32(&b, LSA_GR_PERIOD), 120);
    assert_eq!(tlv_u32(&b, LSA_GR_ADDRESS), 0x0a000001);
    assert_eq!(tlv_u32(&b, LSA_GR_REASON), 0); // wrong length
    assert_eq!(tlv_u32(&b, 9), 0);
    assert!(!lsa_validate(LsaType::GR, true, &b[..20]));
    assert!(!lsa_validate(LsaType::GR, false, &b[..2]));
    assert!(lsa_validate(LsaType::GR, true, &[]));
    // Contents of router information are not checked here.
    for ty in [LsaType::RI_LINK, LsaType::RI_AREA, LsaType::RI_AS] {
        assert!(lsa_validate(ty, true, &b[..20]) && lsa_validate(ty, false, &b[..2]));
    }
}

/// Nothing panics on garbage, whatever passes the validation or not.
#[test]
fn garbage() {
    let mut seed = 1u64;
    let mut random = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as u32
    };
    let types = [
        LsaType::RT,
        LsaType::NET,
        LsaType::SUM_NET,
        LsaType::SUM_RT,
        LsaType::EXT,
        LsaType::NSSA,
        LsaType::LINK,
        LsaType::PREFIX,
        LsaType::GR,
        LsaType::RI_AREA,
        LsaType(0x123),
    ];
    for i in 0..50_000 {
        let len = random() as usize % 60;
        let mask = if i % 2 == 0 { 0xff } else { 0x03 };
        let b: Vec<u8> = (0..len).map(|_| random() as u8 & mask).collect();
        let h = LsaHeader { id: random(), type_raw: random() as u16, ..Default::default() };
        for is_v2 in [true, false] {
            let af = if is_v2 || i % 3 == 0 { NetType::Ip4 } else { NetType::Ip6 };
            let _ = types.iter().filter(|t| lsa_validate(**t, is_v2, &b)).count();
            let _ = rt_links(&b, is_v2).count() + net_routers(&b).count() + tlvs(&b).count();
            let _ = is_valid_prefix(&net2_prefix(h.id, &b));
            let _ = parse_sum_net(&h, &b, is_v2, af).net.to_string();
            let _ = (parse_sum_rt(&h, &b, is_v2), ExtLsa::parse(&h, &b, is_v2, af).body(is_v2));
            let _ = LinkLsa::parse(&b, af).prefixes.count() + PrefixLsa::parse(&b, af).prefixes.count();
        }
    }
}

/// Opaque LSAs are flooded even if their opaque type is known only in another scope.
#[test]
fn opaque_types() {
    let tlv = [0, 1, 0, 4, 0, 0, 0, 5];
    let ty = |v2_type, opaque: u32| LsaType::from_wire(v2_type, opaque << 24, true);
    assert_eq!(ty(9, 3), LsaType::GR);
    assert!(!lsa_validate(ty(9, 3), true, &tlv[..6]));
    for (v2_type, opaque) in [(9, 3), (10, 3), (11, 3), (10, 4), (9, 77), (11, 77)] {
        assert!(lsa_validate(ty(v2_type, opaque), true, &tlv), "{v2_type} {opaque}");
    }
}
