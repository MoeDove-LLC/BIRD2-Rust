//! The attribute Prefix-SID: RFC 8669 and RFC 9252.

use super::{find_attr, hex, update, Wire};
use crate::af::Afi;
use crate::attrs::*;
use crate::prefix_sid::*;
use bird_core::lib::evpn::EvpnNet;
use bird_core::linkstate::LabelBlock;
use bird_core::prelude::*;
use bird_proto_l3vpn::L3VPN;
use bird_proto_static::STATIC;

/// TLV at any level, written as `type value`.
fn tlv(ty: u8, value: &str) -> String {
    let value: String = value.split_whitespace().collect();
    format!("{ty:02x}{:04x}{value}", value.len() / 2)
}
/// SID Information, RFC 9252 3.1. Reserved octets and flags are not zero, as they have to be ignored.
fn sid(addr: &str, behavior: u16, more: &str) -> String {
    let addr: String =
        addr.parse::<std::net::Ipv6Addr>().unwrap().octets().iter().map(|b| format!("{b:02x}")).collect();
    tlv(1, &format!("e1 {addr} e2 {behavior:04x} e3 {more}"))
}
/// SID Structure: block, node, function, argument, transposition length and offset.
fn structure(parts: [u8; 6]) -> String {
    tlv(1, &parts.map(|p| format!("{p:02x}")).concat())
}
fn l3(subs: &str) -> String {
    tlv(5, &format!("e4 {subs}"))
}
fn l2(subs: &str) -> String {
    tlv(6, &format!("e4 {subs}"))
}
/// The whole attribute with its header.
fn attr(tlvs: &str) -> String {
    let tlvs: String = tlvs.split_whitespace().collect();
    match tlvs.len() / 2 {
        n @ 256.. => format!("d028{n:04x}{tlvs}"),
        n => format!("c028{n:02x}{tlvs}"),
    }
}
const INDEX_20: &str = "01 0007 e1 e2e3 00000014";
const SRGB: &str = "03 000e 0000 003e80 001f40 0186a0 000010";
/// What bgpd of FRR 10.3 sends for a VRF: function 1 of the locator 2001:db8:a2::/48, which has 16 bits. They
/// are the upper ones of the label, which is 16.
const FRR: &str =
    "05 0022 00 01 001e 00 20010db800a200000000000000000000 00 0013 00 01 0006 20 10 10 00 10 30";
const FRR_LABEL: &str = "000103";

const TABLES: &str = "vpn4 table v4; vpn6 table v6; evpn table ev; ipv4 table l4; ipv4 table red4; mpls domain d; mpls table m;";
/// Session with the neighbor 10.0.0.HOST.
fn session(host: u32, asn: u32, options: &str, channel: &str) -> String {
    let families =
        [("ipv4", "ipv4"), ("ipv6", "ipv6"), ("l4", "ipv4 mpls"), ("v4", "vpn4 mpls"), ("ev", "evpn")];
    let families: String = families
        .iter()
        .map(|(table, f)| {
            let table = if table.starts_with("ipv") { String::new() } else { format!("table {table};") };
            format!("{f} {{ {table} import all; export all; {channel} }};\n")
        })
        .collect();
    format!(
        "protocol bgp b{host} {{ local 10.0.0.1 as 65001; neighbor 10.0.0.{host} as {asn}; direct; {options}
           mpls {{ label policy prefix; }}; {families} }}\n"
    )
}
fn wire(sessions: &str) -> Wire {
    let mut w = Wire::new(&[&STATIC, &L3VPN], &format!("{TABLES} {sessions}"));
    w.lab.log();
    w
}

/// Networks for tests of families: AFI and SAFI, NLRI and the table.
const PLAIN: (&str, &str, &str) = ("0001 01", "18 0a0102", "master4");
const LABELLED: (&str, &str, &str) = ("0001 04", "30 000641 0a0102", "l4");
const VPN: (&str, &str, &str) = ("0001 80", "70 000103 0000fde800000002 0a0102", "v4");
/// UPDATE of a neighbor in the same AS, or in AS 65002.
fn message(af: &str, nets: &str, is_internal: bool, more: &str) -> Vec<u8> {
    let path = if is_internal { "400200 40050400000064" } else { "40020602010000fdea" };
    let hop = if af.ends_with("80") { "0c 0000000000000000 0a000009" } else { "04 0a000009" };
    let body = format!("{af} {hop} 00 {nets}");
    let len = hex(&body).len();
    update("", &format!("900e{len:04x} {body} 40010100 {path} {more}"), "")
}
fn shown(w: &mut Wire, table: &str) -> String {
    let text = w.show(&format!("table {table} all"));
    let line = text.iter().find_map(|l| l.trim().strip_prefix("BGP.prefix_sid:"));
    line.map_or(String::new(), |l| l.trim().to_string())
}

#[test]
fn contents() {
    let data = hex(&format!("{INDEX_20} {SRGB} {} 63 0002 0102", FRR));
    assert_eq!(label_index(&data), Some(20));
    let blocks: Vec<_> = originator_srgb(&data).collect();
    assert_eq!(blocks, [LabelBlock { start: 16000, length: 8000 }, LabelBlock { start: 100000, length: 16 }]);
    assert_eq!(
        text(&data),
        "index 20, srgb 16000-23999, srgb 100000-100015, l3 2001:db8:a2:: End.DT4 structure 32/16/16/0 bits 48-63 in label, type 99"
    );
    let two = hex(&l2(&format!("{} {}", sid("2001:db8::7", 23, ""), sid("2001:db8::8", 64, ""))));
    assert_eq!(text(&two), "l2 2001:db8::7 End.DT2U, l2 2001:db8::8 End.DT46 with NEXT-CSID");
    assert_eq!((label_index(&two), originator_srgb(&two).count()), (None, 0));
    // Another index stays the first TLV, and everything else is kept.
    let changed = set_label_index(&data, 0x01020304);
    assert_eq!(changed, hex(&format!("01 0007 000000 01020304 {SRGB} {FRR} 63 0002 0102")));
    assert_eq!(set_label_index(&[], 5), hex("01 0007 000000 00000005"));
    for (code, name) in [
        (16, "End.DX6"),
        (24, "End.DT2M"),
        (25, "behavior 25"),
        (62, "End.DT6 with NEXT-CSID"),
        (119, "End.DT4 with REPLACE-CSID"),
        (125, "behavior 125"),
        (0xffff, "behavior 65535"),
    ] {
        assert_eq!(behavior_name(code), name);
    }
}

fn list(tlvs: &str, labels: &[u32]) -> EaList {
    let mut l = EaList::new();
    set_data(&mut l, BA_PREFIX_SID, 0, hex(tlvs));
    set_label_stack(&mut l, labels);
    l
}
fn vpn4() -> NetAddr {
    NetAddr::Vpn4 { rd: Rd(1), prefix: Ip4(0x0a010200), pxlen: 24 }
}
fn evpn(n: EvpnNet) -> NetAddr {
    NetAddr::Evpn(Rc::new(n))
}
fn addr(sid: Option<ServiceSid>) -> String {
    sid.map_or("none".into(), |s| s.addr.to_string())
}
/// The check of a received network with a service TLV in the attribute.
fn check_service(n: &NetAddr, labels: &[u32], attrs: &EaList) -> Result<(), String> {
    ServiceSids::read(Afi::EVPN, attrs).unwrap().check(n, labels, attrs)
}

/// Both parts of a SID are put together, and an announcement of the SID has the same ones.
#[test]
fn transposition() {
    let sid = service_sid(&vpn4(), &list(FRR, &[16]), Service::Ip).unwrap();
    assert_eq!((sid.addr.to_string().as_str(), sid.behavior), ("2001:db8:a2:1::", 19));
    assert_eq!(sid.structure, Some(SidStructure { block: 32, node: 16, function: 16, argument: 0 }));
    assert_eq!(sid.locator().unwrap().to_string(), "2001:db8:a2::/48");
    assert_eq!(sid.encode(Service::Ip, 20), (hex(FRR), 16));
    assert_eq!(service_sid(&vpn4(), &list(FRR, &[16]), Service::Ethernet), None);

    // The examples of 3.2.1: the whole function of 16 bits, and the last 20 of 24
    for (whole, parts, common, label) in [
        ("2001:db8:0:1:abcd::", [40, 24, 16, 0, 16, 64], "2001:db8:0:1::", 0xabcd0),
        ("2001:db8:0:1:abcd:ef00::", [40, 24, 24, 0, 20, 68], "2001:db8:0:1:a000::", 0xbcdef),
        // Nothing is transposed
        ("2001:db8:0:1:abcd::", [40, 24, 16, 0, 0, 0], "2001:db8:0:1:abcd::", 3),
        // The end of the address
        ("2001:db8::7", [64, 48, 16, 0, 16, 112], "2001:db8::", 0x00070),
        // Bits in the wrong place are not used.
        ("2001:db8:0:1:abcd::", [40, 24, 16, 0, 16, 64], "2001:db8:0:1:1111::", 0xabcd0),
    ] {
        let l = list(&l3(&super::prefix_sid::sid(common, 20, &structure(parts))), &[label]);
        let sid = service_sid(&vpn4(), &l, Service::Ip).unwrap();
        assert_eq!(sid.addr.to_string(), whole, "{parts:?}");
        if common.contains("1111") || parts[4] == 0 {
            continue;
        }
        let (data, field) = sid.encode(Service::Ip, 20);
        assert_eq!(field, label);
        assert_eq!(service_sid(&vpn4(), &list(&hex_of(&data), &[field]), Service::Ip), Some(sid));
        assert_eq!(incomplete_sid(&data, Service::Ip).unwrap().to_string(), common);
        // Without a field for them, no bits are transposed.
        let (data, field) = sid.encode(Service::Ip, 0);
        assert_eq!((incomplete_sid(&data, Service::Ip), field), (Some(sid.addr), 0));
    }
    // The neighbor does not tell the lengths.
    let l = list(&l3(&super::prefix_sid::sid("2001:db8::5", 18, "")), &[3]);
    let sid = service_sid(&vpn4(), &l, Service::Ip).unwrap();
    assert_eq!((addr(Some(sid)).as_str(), sid.structure, sid.locator()), ("2001:db8::5", None, None));
    assert_eq!(sid.encode(Service::Ip, 20).1, 3);
    assert_eq!(sid.encode(Service::Ethernet, 24).1, 0x30);
    // Lengths which make no sense do not end in a panic.
    let structure = Some(SidStructure { block: 255, node: 255, function: 255, argument: 255 });
    ServiceSid { structure, ..sid }.encode(Service::Ip, 20);
    ServiceSid { structure, ..sid }.locator();
}
fn hex_of(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every type of EVPN routes has its own place for a part of the SID, RFC 9252 6.
#[test]
fn evpn_types() {
    let (rd, tag, esi, ip) = (Rd(1), 0, EvpnEsi::NONE, IpAddr::from_ip4(Ip4(0x0a000001)));
    // The function 0xabcd of 16 bits, or an argument of this length
    let function = structure([32, 16, 16, 0, 16, 48]);
    let tlvs =
        format!("{} {}", l2(&sid("2001:db8:1::", 23, &function)), l3(&sid("2001:db8:2::", 20, &function)));
    let mut l = list(&tlvs, &[0xabcd00, 0xef0100]);
    set_data(&mut l, BA_PMSI_TUNNEL, 0, hex("00 06 123400 0a000001"));
    set_data(&mut l, BA_EXT_COMMUNITY, 0, hex("0002fde800000001 0601 00 0000 567800"));
    let sids = |n: EvpnNet, l: &EaList| {
        let n = evpn(n);
        [addr(service_sid(&n, l, Service::Ethernet)), addr(service_sid(&n, l, Service::Ip))]
    };
    let mac = MacAddr([2, 0, 0, 0, 0, 1]);
    assert_eq!(sids(EvpnNet::Ead { rd, tag: 5, esi }, &l), ["2001:db8:1:abcd::", "none"]);
    assert_eq!(sids(EvpnNet::Mac { rd, tag, mac, ip: None }, &l), ["2001:db8:1:abcd::", "2001:db8:2:ef01::"]);
    assert_eq!(sids(EvpnNet::Imet { rd, tag, rtr: ip }, &l), ["2001:db8:1:1234::", "none"]);
    assert_eq!(sids(EvpnNet::Prefix { rd, tag, prefix: ip, pxlen: 32 }, &l), ["none", "2001:db8:2:abcd::"]);
    assert_eq!(sids(EvpnNet::Es { rd, esi, rtr: ip }, &l), ["none", "none"]);
    // The route for a whole segment has just an argument.
    let segment = EvpnNet::Ead { rd, tag: u32::MAX, esi };
    assert_eq!(sids(segment.clone(), &l), ["none", "none"]);
    let argument = l2(&sid("::", 24, &structure([32, 16, 16, 16, 16, 64])));
    set_data(&mut l, BA_PREFIX_SID, 0, hex(&argument));
    assert_eq!(sids(segment, &l), ["::5678:0:0:0", "none"]);

    // Routes of one type are refused when there is no valid SID for them.
    let is_valid =
        |n: EvpnNet, labels: &[u32], tlvs: &str| check_service(&evpn(n), labels, &list(tlvs, &[])).is_ok();
    let mac_route = || EvpnNet::Mac { rd, tag, mac, ip: None };
    assert!(is_valid(mac_route(), &[1, 2], &tlvs));
    assert!(is_valid(mac_route(), &[1], &tlvs));
    // Without the second label there is no place for a part of its SID.
    let ip_only = l3(&sid("2001:db8:2::", 20, &function));
    assert!(is_valid(mac_route(), &[1, 2], &ip_only));
    assert!(!is_valid(mac_route(), &[1], &ip_only));
    assert!(is_valid(mac_route(), &[1], &l3(&sid("2001:db8:2::", 20, ""))));
    // One valid SID is enough.
    assert!(is_valid(
        mac_route(),
        &[1, 2],
        &format!("{} {ip_only}", l2(&sid("::", 999, &structure([8, 8, 8, 8, 0, 0]))))
    ));
    assert!(!is_valid(EvpnNet::Imet { rd, tag, rtr: ip }, &[], &ip_only));
    // There is no attribute with the tunnel.
    assert!(!is_valid(EvpnNet::Imet { rd, tag, rtr: ip }, &[], &tlvs));
    assert!(is_valid(EvpnNet::Es { rd, esi, rtr: ip }, &[], &ip_only));
    // 24 bits
    let long = |length| l3(&sid("2001:db8:2::", 20, &structure([32, 16, 32, 0, length, 48])));
    let prefix = || EvpnNet::Prefix { rd, tag, prefix: ip, pxlen: 32 };
    assert!(is_valid(prefix(), &[1], &long(24)));
    assert!(!is_valid(prefix(), &[1], &long(25)));
}

/// Which SIDs can be used, RFC 9252 7 and 3.2.1.
#[test]
fn valid_sids() {
    let check = |tlvs: &str| check_service(&vpn4(), &[16], &list(tlvs, &[])).err().unwrap_or_default();
    let one = |behavior, parts| l3(&sid("2001:db8::", behavior, &structure(parts)));
    for (behavior, parts, error) in [
        (19, [32, 16, 16, 0, 16, 48], ""),
        (19, [32, 16, 16, 0, 0, 0], ""),
        (19, [48, 40, 40, 0, 20, 108], ""),
        (19, [48, 40, 41, 0, 20, 108], "SID of 129 bits"),
        (24, [255, 255, 255, 255, 0, 0], "SID of 1020 bits"),
        (19, [32, 16, 16, 0, 0, 48], "transposition offset 48 without a length"),
        (19, [32, 16, 16, 0, 16, 49], "transposed bits behind the end of the SID (49 + 16)"),
        (19, [32, 16, 32, 0, 20, 48], ""),
        (19, [32, 16, 32, 0, 21, 48], "21 transposed bits where 20 are possible"),
        (19, [32, 16, 8, 0, 9, 40], "9 transposed bits where 8 are possible"),
        (19, [32, 16, 16, 16, 16, 48], "argument for End.DT4"),
        (24, [32, 16, 16, 16, 16, 48], ""),
        (63, [32, 16, 16, 64, 16, 48], ""),
        (120, [32, 16, 16, 64, 16, 48], ""),
        // Behaviors which nobody here knows are no error without an argument.
        (999, [32, 16, 16, 0, 16, 48], ""),
        (0xffff, [32, 16, 16, 0, 16, 48], ""),
        (999, [32, 16, 16, 1, 16, 48], "argument for behavior 999"),
        (0xffff, [32, 16, 16, 1, 16, 48], "argument for behavior 65535"),
    ] {
        assert_eq!(check(&one(behavior, parts)), error, "{behavior} {parts:?}");
    }
    let plain = "2001:db8::";
    assert_eq!(check(&l3(&sid(plain, 19, &tlv(1, "2010100010")))), "SID structure of 5 octets");
    assert_eq!(check(&l3(&sid(plain, 19, &tlv(1, "20101000103000")))), "SID structure of 7 octets");
    let two = structure([32, 16, 16, 0, 16, 48]) + &tlv(1, "20");
    assert_eq!(check(&l3(&sid(plain, 19, &two))), "");
    // Unknown elements at each level do not matter.
    assert_eq!(
        check(&format!(
            "{} {}",
            tlv(200, "01"),
            l3(&format!("{} {}", tlv(9, ""), sid(plain, 19, &tlv(7, "05"))))
        )),
        ""
    );
    for tlvs in [l3(""), l3(&tlv(2, "00")), l2(&sid(plain, 21, ""))] {
        assert_eq!(check(&tlvs), "no SID for this service over SRv6");
    }
    // The first valid one of several is used.
    let (bad, good) = (sid(plain, 999, &structure([32, 16, 0, 1, 0, 0])), sid("2001:db8::9", 19, ""));
    let l = list(&l3(&format!("{bad} {good} {}", sid("2001:db8::8", 19, ""))), &[16]);
    assert_eq!(addr(service_sid(&vpn4(), &l, Service::Ip)), "2001:db8::9");
    // Only the first TLV of a kind is used.
    assert_eq!(check(&format!("{} {}", l3(&bad), l3(&good))), "argument for behavior 999");
    assert_eq!(check(&format!("{} {}", l3(&good), l3(&bad))), "");
}

/// What happens with a wrong attribute depends on the family, RFC 8669 6 and RFC 9252 7.
#[test]
fn malformed() {
    let mut w = wire(&session(2, 65001, "", ""));
    let good_sid = sid("2001:db8::", 19, "");
    // Outcomes for plain, labelled and VPN networks: + is kept with the attribute, - without it, and none is
    // withdrawn.
    for (tlvs, plain, labelled, vpn) in [
        ("", '-', '-', ' '),
        // Too short for a header
        ("01", '-', '-', ' '),
        ("63 00", '-', '-', ' '),
        ("05", ' ', ' ', ' '),
        ("05 00", ' ', ' ', ' '),
        // Too long
        ("01 0008 000000 00000014", '-', '-', ' '),
        (&format!("{INDEX_20} 63 0002 01"), '-', '-', ' '),
        (&format!("{INDEX_20} 06 0002 01"), ' ', ' ', ' '),
        // Label index and SRGB are for labelled networks only.
        (INDEX_20, '+', '+', '+'),
        ("63 0000", '+', '-', '+'),
        (SRGB, '+', '-', '+'),
        ("01 0006 000000 000014", '+', '-', '+'),
        ("01 0008 000000 00000014 00", '+', '-', '+'),
        (&format!("{INDEX_20} {SRGB}"), '+', '+', '+'),
        (&format!("{INDEX_20} 03 0002 0000"), '+', '-', '+'),
        (&format!("{INDEX_20} 03 0007 0000 003e80 001f"), '+', '-', '+'),
        (&format!("{INDEX_20} 03 000a 0000 003e80 001f40 0186"), '+', '-', '+'),
        (&format!("{INDEX_20} 03 000e 0000 003e80 001f40 0186a0 0000"), '-', '-', ' '),
        // Services
        (FRR, ' ', '-', '+'),
        (&l3(&good_sid), '+', '-', '+'),
        (&format!("{INDEX_20} {}", l3(&good_sid)), '+', '+', '+'),
        ("05 0000", ' ', ' ', ' '),
        (&format!("{INDEX_20} 05 0000"), ' ', ' ', ' '),
        (&format!("{INDEX_20} 06 0000"), ' ', ' ', ' '),
        // The second one of the same kind
        (&format!("{INDEX_20} {} 05 0000", l3(&good_sid)), ' ', ' ', ' '),
        // Sub-TLVs
        (&format!("{INDEX_20} {}", l3("01")), ' ', ' ', ' '),
        (&format!("{INDEX_20} {}", l3("09 0002 01")), ' ', ' ', ' '),
        (&format!("{INDEX_20} {}", l3(&tlv(1, &"00".repeat(20)))), ' ', ' ', ' '),
        (&format!("{INDEX_20} {}", l3(&tlv(1, &"00".repeat(21)))), '+', '+', '+'),
        (&format!("{INDEX_20} {}", l3(&format!("{good_sid} {}", tlv(1, "")))), ' ', ' ', ' '),
        (&format!("{INDEX_20} {}", l3(&format!("{good_sid} {}", tlv(9, "")))), '+', '+', '+'),
        // Sub-sub-TLVs
        (&format!("{INDEX_20} {}", l3(&sid("::1", 19, "01"))), ' ', ' ', ' '),
        (&format!("{INDEX_20} {}", l3(&sid("::1", 19, "01 0007 201010001030"))), ' ', ' ', ' '),
        // No error in the format, but the SID cannot be used.
        (&format!("{INDEX_20} {}", l3(&sid("::1", 19, &tlv(1, "20")))), ' ', '+', ' '),
        // The rest of the attribute is lost, so it cannot be told what the label is.
        (&format!("{INDEX_20} {} 63", l3(&good_sid)), ' ', '-', ' '),
    ] {
        for ((af, nets, table), expected) in [(PLAIN, plain), (LABELLED, labelled), (VPN, vpn)] {
            assert_eq!(w.receive("b2", &message(af, nets, true, "")), Ok(()));
            w.lab.log();
            assert_eq!(w.receive("b2", &message(af, nets, true, &attr(tlvs))), Ok(()));
            let found = match (w.lab.routes(table).len(), shown(&mut w, table).is_empty()) {
                (0, _) => ' ',
                (_, true) => '-',
                _ => '+',
            };
            let log = w.lab.log();
            assert_eq!(found, expected, "{tlvs} {table} {log:?}");
            assert_eq!(log.is_empty(), expected == '+', "{tlvs} {table} {log:?}");
            assert!(log
                .iter()
                .all(|l| l.contains("Malformed PREFIX_SID attribute") || l.contains("withdrawn")));
        }
    }
    // Flags, RFC 7606 3 c
    let wrong = attr(INDEX_20).replacen("c0", "80", 1);
    w.receive("b2", &message(LABELLED.0, LABELLED.1, true, &wrong)).unwrap();
    assert_eq!(w.lab.routes("l4"), [""; 0]);
}

/// The first one of repeated attributes and TLVs is used, RFC 8669 6.
#[test]
fn repeated() {
    let mut w = wire(&(session(2, 65001, "rr client;", "") + &session(3, 65001, "", "")));
    let other = "01 0007 000000 00000015";
    let tlvs = format!("63 0001 07 {INDEX_20} {SRGB} {other} 03 0001 00 63 0001 07");
    let more = format!("{} {}", attr(&tlvs), attr(other));
    w.receive("b2", &message(LABELLED.0, LABELLED.1, true, &more)).unwrap();
    assert_eq!(w.lab.log(), ["b2: Discarding duplicate attribute (code 40)"]);
    let sent = w.sent("b3");
    // Unknown ones may be repeated.
    let expected = hex(&attr(&format!("63 0001 07 {INDEX_20} {SRGB} 63 0001 07")));
    assert_eq!(find_attr(&sent[0], 40), Some(expected));
    // The same for services, in any family
    let [one, two] = ["2001:db8::1", "2001:db8::2"].map(|a| sid(a, 19, ""));
    let tlvs = format!("{} {} {INDEX_20} {} 63 0000 {other} {}", l3(&one), l2(&two), l3(&two), l2(&one));
    let expected = hex(&attr(&format!("{} {} {INDEX_20} 63 0000", l3(&one), l2(&two))));
    for (af, nets, _) in [PLAIN, VPN] {
        w.receive("b2", &message(af, nets, true, &attr(&tlvs))).unwrap();
        assert_eq!(find_attr(&w.sent("b3")[0], 40), Some(expected.clone()));
        assert_eq!(w.lab.log(), [""; 0]);
    }
}

/// Interior neighbors get the attribute as it was received, with everything that is unknown.
#[test]
fn reflection() {
    let unknown = format!("{} {}", tlv(9, "0102"), sid("2001:db8:a2::", 999, &tlv(8, "03")));
    let service = tlv(5, &format!("e4 {unknown} {}", sid("::1", 19, &structure([32, 16, 16, 0, 16, 48]))));
    let everything = attr(&format!("{} {service} {INDEX_20} {SRGB}", tlv(99, &"07".repeat(250))));
    for (af, nets, table) in [PLAIN, LABELLED, VPN] {
        // The SID with transposed bits cannot be used without a label, but the first one can.
        let mut w = wire(&(session(2, 65001, "rr client;", "") + &session(3, 65001, "", "")));
        w.receive("b2", &message(af, nets, true, &everything)).unwrap();
        assert_eq!(w.lab.log(), [""; 0]);
        assert_eq!(w.lab.routes(table).len(), 1);
        let sent = w.sent("b3");
        assert_eq!(find_attr(&sent[0], 40), Some(hex(&everything)), "{table}");
    }
    // What FRR has sent, with the label
    let mut w = wire(&(session(2, 65001, "rr client;", "") + &session(3, 65001, "", "")));
    w.receive("b2", &message(VPN.0, VPN.1, true, &attr(FRR))).unwrap();
    let sent = w.sent("b3");
    let reach = find_attr(&sent[0], 14).unwrap();
    // Three bits of the traffic class are not used, RFC 8277 2.2.
    let nets = hex(&VPN.1.replace(FRR_LABEL, "000101"));
    assert!(reach.ends_with(&nets), "{reach:02x?}");
    assert!(reach.windows(4).any(|x| x == hex("0a000009")), "another next hop: {reach:02x?}");
}

/// A change of AS may cross the boundary of the AIGP and SR domains.
#[test]
fn inherited_attribute_policy() {
    let (af, nets, table) = LABELLED;
    let extra = format!("{} 801a0b 01000b 0000000000000005", attr(INDEX_20));
    for (parent, child, channel, allow) in [
        (65001, 65002, "", false),
        (65001, 65002, "prefix sid; aigp;", true),
        (65002, 65001, "", true),
        (65002, 65001, "prefix sid off; aigp off;", false),
    ] {
        let cfg = session(2, parent, "disabled;", &format!("{channel} next hop keep;"))
            + &format!("protocol bgp child from b2 {{ disabled off; neighbor as {child}; }}");
        let mut w = wire(&cfg);
        w.receive("child", &message(af, nets, child == 65001, &extra)).unwrap();
        assert_eq!(w.lab.routes(table).len(), 1);
        assert_eq!(!shown(&mut w, table).is_empty(), allow);
        assert_eq!(w.show("table l4 all").join("\n").contains("BGP.aigp: 5"), allow);

        let mut w = wire(&(session(3, 65001, "rr client;", "") + &cfg));
        w.receive("b3", &message(af, nets, true, &extra)).unwrap();
        let [sent] = &w.sent("child")[..] else { panic!("{cfg}") };
        assert_eq!(find_attr(sent, BA_PREFIX_SID).is_some(), allow);
        assert_eq!(find_attr(sent, BA_AIGP).is_some(), allow);
    }
}

/// Exterior neighbors do not belong to our domain unless they are allowed, RFC 8669 4, 5.1 and 8.
#[test]
fn kinds_of_neighbors() {
    let confederation = "confederation 65000; confederation member;";
    for (asn, options, channel, is_allowed) in [
        (65001, "", "", true),
        (65001, "rr client;", "", true),
        (65001, "", "prefix sid off;", false),
        (65002, confederation, "", true),
        (65002, "confederation 65000;", "", false),
        (65002, "", "", false),
        (65002, "rs client;", "", false),
        (65002, "", "prefix sid;", true),
        (65002, "rs client;", "prefix sid on;", true),
    ] {
        let case = format!("{asn} {options} {channel}");
        let is_internal = asn == 65001;
        let to_message = |af: &str, nets: &str, tlvs: &str| {
            let m = hex_of(&message(af, nets, is_internal, &attr(tlvs)));
            // The path begins with another segment in a confederation.
            let path = if options.contains("member") { "4002060301 0000fdea" } else { "4002060201 0000fdea" };
            hex(&m.replace("40020602010000fdea", &path.replace(' ', "")))
        };
        // Received
        let mut w = wire(&session(2, asn, options, channel));
        for ((af, nets, table), tlvs) in
            [(PLAIN, FRR), (PLAIN, INDEX_20), (LABELLED, INDEX_20), (VPN, INDEX_20)]
        {
            // The first one has a SID with bits in a label, which is not possible here.
            let is_withdrawn = is_allowed && (table, tlvs) == ("master4", FRR);
            w.receive("b2", &to_message(af, nets, tlvs)).unwrap();
            assert_eq!(w.lab.routes(table).is_empty(), is_withdrawn, "{case} {table}");
            assert_eq!(!shown(&mut w, table).is_empty(), is_allowed && !is_withdrawn, "{case} {table}");
            let log = w.lab.log();
            if !is_allowed {
                assert_eq!(
                    log,
                    ["b2: Discarding PREFIX_SID attribute received on channel without option prefix sid"]
                );
            }
        }
        // The label field of a VPN route has no label, so the route is lost without its SID. The same is true
        // when it cannot be told.
        for tlvs in [FRR, "63 0001"] {
            w.receive("b2", &to_message(VPN.0, VPN.1, tlvs)).unwrap();
            let is_there = is_allowed && tlvs == FRR;
            assert_eq!(!w.lab.routes("v4").is_empty(), is_there, "{case} {tlvs}");
            if !is_allowed {
                assert_eq!(
                    w.lab.log(),
                    [
                        "b2: Service over SRv6 received on channel without option prefix sid",
                        "b2: Invalid route 65000:2 10.1.2.0/24 withdrawn"
                    ]
                );
            }
        }

        // Sent. The next hop is kept.
        let sessions = session(3, 65001, "rr client;", "")
            + &session(2, asn, options, &format!("{channel} next hop keep;"));
        let mut w = wire(&sessions);
        let service = l3(&sid("2001:db8::", 19, ""));
        for ((af, nets, _), tlvs, is_service) in
            [(PLAIN, &*service, false), (LABELLED, INDEX_20, false), (VPN, INDEX_20, false), (VPN, FRR, true)]
        {
            w.receive("b3", &message(af, nets, true, &attr(tlvs))).unwrap();
            let [sent] = &w.sent("b2")[..] else { panic!("{case} {tlvs}") };
            if is_service && !is_allowed {
                // It was announced with an index, which is withdrawn.
                assert!(find_attr(sent, BA_MP_UNREACH_NLRI).is_some(), "{case} {tlvs}: {sent:02x?}");
            } else {
                assert!(find_attr(sent, BA_ORIGIN).is_some(), "{case} {tlvs}: {sent:02x?}");
                assert_eq!(find_attr(sent, 40), is_allowed.then(|| hex(&attr(tlvs))), "{case} {tlvs}");
            }
            assert_eq!(w.lab.log(), [""; 0]);
        }
    }
}

/// With another next hop packets come to us, and we have no SID for them (RFC 9252 2).
#[test]
fn another_next_hop() {
    let mut w = wire(&(session(2, 65001, "rr client;", "") + &session(3, 65001, "", "next hop self;")));
    let service = l3(&sid("2001:db8::", 19, ""));
    let both = format!("{service} {INDEX_20} {} 63 0000", l2(&sid("2001:db8::", 23, "")));
    for (net, tlvs, expected) in [
        // Plain networks are reached without SIDs.
        (PLAIN, &*service, None),
        (PLAIN, &*both, Some(format!("{INDEX_20} 63 0000"))),
        // RFC 8669 5: the index is passed on.
        (LABELLED, INDEX_20, Some(INDEX_20.into())),
        (VPN, INDEX_20, Some(INDEX_20.into())),
    ] {
        w.receive("b2", &message(net.0, net.1, true, &attr(tlvs))).unwrap();
        let sent = w.sent("b3");
        assert_eq!(find_attr(&sent[0], 40), expected.map(|t| hex(&attr(&t))), "{tlvs}");
        assert_eq!(w.lab.log(), [""; 0]);
    }
    w.receive("b2", &message(VPN.0, VPN.1, true, &attr(&service))).unwrap();
    assert!(find_attr(&w.sent("b3")[0], 15).is_some());
    assert!(w.lab.log().iter().any(|msg| msg.contains("Next hop of a service over SRv6 cannot be changed")));
    // A next hop chosen by a filter
    let filter = "export filter { bgp_next_hop = 10.0.0.9; accept; };";
    let mut w = wire(&(session(2, 65001, "rr client;", "") + &session(3, 65001, "", filter)));
    w.receive("b2", &message(PLAIN.0, PLAIN.1, true, &attr(&service))).unwrap();
    assert_eq!(find_attr(&w.sent("b3")[0], 40), None);
}

/// A route with a SID is in the table and is reflected, but packets are not sent by its label.
#[test]
fn not_an_mpls_route() {
    let vrf = "protocol l3vpn red { ipv4 { table red4; }; vpn4 { table v4; }; mpls; rd 65000:9; route target (rt, 65000, 1); }";
    let target = "c01008 0002fde800000001";
    let mut w = wire(&format!("{} {vrf}", session(2, 65001, "", "")));
    let mut receive = |label: &str, tlvs: &str| {
        let nets = VPN.1.replace(FRR_LABEL, label);
        let more = if tlvs.is_empty() { target.into() } else { format!("{target} {}", attr(tlvs)) };
        w.receive("b2", &message(VPN.0, &nets, true, &more)).unwrap();
        w.lab.settle();
        let text = w.show("table v4 all");
        assert_eq!(w.lab.log(), [""; 0]);
        let mut copy = w.show("table red4 all");
        copy.retain(|l| l.contains("prefix_sid"));
        let lines =
            text.iter().filter(|l| l.contains("via") || l.contains("not used") || l.contains("mpls_label:"));
        let lines: Vec<_> = lines.map(|l| l.trim().to_string()).collect();
        (lines.join("; "), w.lab.routes("red4").len(), w.lab.routes("m").len(), copy.len())
    };
    let label = "via 10.0.0.9 on eth0 mpls 100; mpls_label: 1000".to_string();
    let reason = "not used as an MPLS route: the service has an SRv6 SID; via 10.0.0.9 on eth0".to_string();
    assert_eq!(receive("000641", ""), (label.clone(), 1, 1, 0));
    // An index is ignored for a VPN (RFC 8669 3.1), and does not get into the VRF.
    assert_eq!(receive("000641", INDEX_20), (label.clone(), 1, 1, 0));
    // The label is given back, and the VRF loses the route.
    assert_eq!(receive("000641", FRR), (reason.clone(), 0, 0, 0));
    // Values which are not possible for a label, and no function in it
    for field in ["000011", "0000f1", "000001", "000031"] {
        assert_eq!(receive(field, FRR), (reason.clone(), 0, 0, 0));
    }
    assert_eq!(receive("000641", ""), (label, 1, 1, 0));

    // An own route of the VRF does not get the SID of another service.
    let bgp = session(2, 65001, "", "").replace("ipv4 { ", "ipv4 { table red4; ");
    let mut w = wire(&format!("{bgp} {vrf}"));
    let service = l3(&sid("2001:db8::", 19, ""));
    w.receive("b2", &message(PLAIN.0, PLAIN.1, true, &attr(&service))).unwrap();
    w.lab.settle();
    assert_eq!(shown(&mut w, "red4"), "l3 2001:db8:: End.DT4");
    assert!(!w.show("table red4").concat().contains("not used"));
    assert_eq!((w.lab.routes("v4").len(), shown(&mut w, "v4").as_str()), (1, ""));
}

/// EVPN routes in messages: the fields are kept as they are.
#[test]
fn evpn_routes() {
    let mut w = wire(&(session(2, 65001, "rr client;", "") + &session(3, 65001, "", "")));
    let function = structure([32, 16, 16, 0, 16, 48]);
    let l3_sid = attr(&l3(&sid("2001:db8:2::", 20, &function)));
    let rd = "0000fde800000002";
    let prefix =
        |field: &str| format!("05 22 {rd} {} 00000000 18 0a010200 00000000 {field}", "00".repeat(10));
    // Even without a function it can be used, unlike a VNI (RFC 9136 3.1).
    for field in ["abcd00", "000000"] {
        w.receive("b2", &message("0019 46", &prefix(field), true, &l3_sid)).unwrap();
        assert_eq!((w.lab.log(), w.lab.routes("ev").len()), (vec![], 1), "{field}");
        let sent = w.sent("b3");
        assert_eq!(find_attr(&sent[0], 40), Some(hex(&l3_sid)));
        assert!(find_attr(&sent[0], 14).unwrap().ends_with(&hex(&prefix(field))));
        assert!(w.show("table ev")[1].contains("not used as an MPLS route"));
    }
    // One route of a message has a SID for its type, the other has none.
    let imet = format!("03 11 {rd} 00000000 20 0a000009");
    let nets = format!("{} {imet}", prefix("abcd00"));
    w.receive("b2", &message("0019 46", &nets, true, &l3_sid)).unwrap();
    let [route] = &w.lab.routes("ev")[..] else { panic!("{:?}", w.lab.routes("ev")) };
    assert!(route.contains("10.1.2.0/24"), "{route}");
    let log = w.lab.log();
    assert!(log.len() == 1 && log[0].ends_with("withdrawn - no SID for this service over SRv6"), "{log:?}");
    // Networks without services are not concerned.
    let segment = format!("04 17 {rd} {} 20 0a000009", "11".repeat(10));
    w.receive("b2", &message("0019 46", &segment, true, &l3_sid)).unwrap();
    assert_eq!((w.lab.log(), w.lab.routes("ev").len()), (vec![], 2));
}

/// The attribute in filters, and a new attribute with an index.
#[test]
fn filters() {
    let print = "print defined(bgp_prefix_sid), \" \", bgp_prefix_sid_index, \" \", bgp_srv6_l3_sid, \" \", bgp_srv6_l2_sid;";
    let run = |tlvs: &str, commands: &str| {
        let more = format!("import filter {{ {print} {commands} accept; }};");
        let sessions =
            session(2, 65001, "rr client;", "").replace("import all;", &more) + &session(3, 65001, "", "");
        let mut w = wire(&sessions);
        let more = if tlvs.is_empty() { String::new() } else { attr(tlvs) };
        w.receive("b2", &message(LABELLED.0, LABELLED.1, true, &more)).unwrap();
        (w.lab.log().join("; "), find_attr(&w.sent("b3")[0], 40).map(|a| hex_of(&a)))
    };
    let ours = |tlvs: &str| Some(attr(tlvs));
    let hex_text = |tlvs: &str| tlvs.replace(' ', "");
    assert_eq!(run("", ""), ("FALSE (void) (void) (void)".into(), None));
    let service = format!("{INDEX_20} {}", l3(&sid("2001:db8::", 19, "")));
    assert_eq!(run(&service, ""), ("TRUE 20 2001:db8:: (void)".into(), ours(&hex_text(&service))));
    let service = format!("{INDEX_20} {}", l2(&sid("2001:db8::", 23, "")));
    assert_eq!(
        run(&service, "bgp_prefix_sid_index = 7;").1,
        ours(&hex_text(&service.replace("e1 e2e3 00000014", "00000000000007")))
    );
    assert_eq!(run(&service, "unset(bgp_prefix_sid);").1, None);
    // We have attached it to a route of another router, so not everybody on its way knows it (RFC 4271 5).
    let new = attr("01 0007 000000 00000007").replacen("c0", "e0", 1);
    assert_eq!(run("", "bgp_prefix_sid_index = 7;").1, Some(new));

    // Own routes, also with the attribute defined as for BIRD 2.20
    let config = format!(
        "attribute bgp 40 bytestring prefix_sid;
         protocol static {{ ipv4 {{ table l4; }}; route 10.7.0.0/16 blackhole {{ bgp_prefix_sid_index = 70; }};
           route 10.8.0.0/16 blackhole {{ prefix_sid = hex:01:00:07:00:00:00:00:00:00:50; }}; }} {}",
        session(3, 65001, "", "")
    );
    let mut w = wire(&config);
    let indexes = |w: &mut Wire| {
        let mut found: Vec<_> =
            w.sent("b3").iter().map(|m| find_attr(m, 40).map(|a| a[a.len() - 1])).collect();
        found.sort();
        found
    };
    assert_eq!(indexes(&mut w), [Some(70), Some(80)]);
    // The option holds for them, too.
    w.lab.configure(&format!("{TABLES} {}", config.replace("export all;", "export all; prefix sid off;")));
    assert_eq!(w.lab.state("b3"), "up");
    assert_eq!(indexes(&mut w), [None]);
    // It is up to the user which SID belongs to an own next hop.
    let service = l3(&sid("2001:db8::", 19, ""));
    let value: Vec<_> = hex(&service).iter().map(|b| format!("{b:02x}")).collect();
    let mut w = wire(&config.replace("01:00:07:00:00:00:00:00:00:50", &value.join(":")));
    let sent = w.sent("b3");
    assert!(sent.iter().any(|m| find_attr(m, 40) == Some(hex(&attr(&service)))), "{sent:02x?}");
}

/// Types of all TLVs.
fn types(data: &[u8]) -> Vec<u8> {
    let (mut rest, mut types) = (data, vec![]);
    while let [ty, a, b, ..] = *rest {
        types.push(ty);
        rest = &rest[3 + usize::from(u16::from_be_bytes([a, b]))..];
    }
    types
}

/// Shortened and random attributes do not cause a panic, and what is accepted can be used.
#[test]
fn random_attributes() {
    let seed: u64 = std::env::var("SEED").map_or(1, |s| s.parse().unwrap());
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut random = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    let mut w = wire(&(session(2, 65001, "rr client;", "") + &session(3, 65001, "", "")));
    let function = structure([32, 16, 16, 0, 16, 48]);
    let whole = hex(&format!(
        "{INDEX_20} {SRGB} {} {}",
        l3(&format!("{} {}", sid("2001:db8::", 19, &function), sid("2001:db8::1", 63, ""))),
        l2(&sid("2001:db8::", 24, &structure([32, 16, 16, 16, 16, 48])))
    ));
    let mac = "02 21 0000fde800000002 00000000000000000000 00000000 30 020000000001 00 abcd00";
    let nets = [PLAIN, LABELLED, VPN, ("0019 46", mac, "ev")];
    for round in 0..3000 {
        let mut data = whole.clone();
        if round < 4 * whole.len() {
            data.truncate(round / 4);
        } else {
            for _ in 0..=random(3) {
                let i = random(data.len());
                data[i] = if random(2) == 0 { random(8) as u8 } else { random(256) as u8 };
            }
        }
        let (af, net, table) = nets[round % 4];
        w.receive("b2", &message(af, net, true, &attr(&hex_of(&data)))).unwrap();
        let sent = w.sent("b3");
        shown(&mut w, table);
        if w.lab.routes(table).is_empty() {
            continue;
        }
        // Nothing is sent when it is the same as before.
        let Some(found) = sent.first().and_then(|m| find_attr(m, 40)) else { continue };
        // Nothing else has changed, unless one kind of TLV has become another one which is there already.
        let types = types(&data);
        if [1, 3, 5, 6].iter().all(|ty| types.iter().filter(|t| *t == ty).count() < 2) {
            assert_eq!(found, hex(&attr(&hex_of(&data))), "{table} {data:02x?}");
        }
        // Routes in tables have a SID when they need one.
        let t = w.lab.table(table);
        let (n, attrs) = t.fib.iter().map(|n| (n.addr.clone(), n.routes[0].attrs.clone())).next().unwrap();
        if has_service(Afi::from_bytes3(hex(af).try_into().unwrap()), &attrs.eattrs) {
            let sids = [Service::Ip, Service::Ethernet].map(|s| service_sid(&n, &attrs.eattrs, s));
            assert!(sids.iter().any(Option::is_some), "{table} {data:02x?}");
        }
    }
}
