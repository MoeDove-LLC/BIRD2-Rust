//! Attributes, next hops and networks in messages.

use super::{hex, Wire};
use crate::af::Afi;
use crate::attrs::*;
use crate::config::LlnhFormat;
use crate::nexthop::{matches_family, NextHop};
use crate::nlri::{write_nlri, LabelField, Nlri, NlriError, NlriReader};
use crate::proto::SessionInfo;
use crate::write::{create_end_mark, write_mrt_attrs, UpdateFormat};
use bird_core::prelude::*;

/// Network such as `10.0.0.0/8`.
fn prefix(text: &str) -> NetAddr {
    let (addr, len) = text.split_once('/').unwrap();
    NetAddr::from_ipa(IpAddr::parse(addr).unwrap(), len.parse().unwrap())
}

/// Properties of a session with the given options, and messages it logs.
struct Session {
    wire: Wire,
    info: Rc<SessionInfo>,
}
impl Session {
    fn new(options: &str) -> Session {
        let config = format!(
            "protocol bgp b1 {{ local 10.0.0.1 as 65001; {options}; ipv4 {{ import all; export all; }}; }}"
        );
        let mut wire = Wire::new(&[], &config);
        let info = wire.info("b1");
        Session { wire, info }
    }
    /// Decode attributes of a message, which also has an IPv4 network.
    fn decode(&mut self, attrs: &str) -> (Option<String>, Vec<String>) {
        self.wire.lab.log();
        let (info, data) = (self.info.clone(), hex(attrs));
        let text = self.wire.lab.run(|core| {
            let d = decode_attrs(&info, &data, true).ok()?;
            let list = d.attrs?;
            Some(list.iter().flat_map(|a| core.ea_format(a)).collect::<Vec<_>>().join("; "))
        });
        let log = self.wire.lab.log();
        (text, log.iter().map(|m| m.trim_start_matches("b1: ").to_string()).collect())
    }
}

const EBGP: &str = "neighbor 10.0.0.2 as 65002";
const IBGP: &str = "neighbor 10.0.0.2 as 65001";
/// ORIGIN, AS_PATH with AS 65002 and NEXT_HOP
const BASE: &str = "40010100 40020602010000fdea 4003040a000002";

/// Attributes and the result: the text of accepted ones, or `None` for a
/// withdrawal, and messages.
fn check(options: &str, cases: &[(&str, Option<&str>, &[&str])]) {
    let mut s = Session::new(options);
    for (attrs, expected, log) in cases {
        let (text, messages) = s.decode(&format!("{BASE} {attrs}"));
        let text = text.map(|t| {
            let rest = t.strip_prefix("BGP.origin: IGP; BGP.as_path: 65002; ").unwrap_or(&t);
            rest.replace("BGP.local_pref: 100", "").trim_matches([';', ' ']).to_string()
        });
        assert_eq!(
            (text.as_deref(), &messages[..]),
            (*expected, &log.iter().map(|s| s.to_string()).collect::<Vec<_>>()[..]),
            "{attrs}"
        );
    }
}

#[test]
fn external_attributes() {
    check(
        EBGP,
        &[
            ("", Some(""), &[]),
            ("80040400000007", Some("BGP.med: 7"), &[]),
            // Wrong lengths, RFC 7606 7
            ("80040300 0007", None, &["Malformed MULTI_EXIT_DISC attribute - invalid length (3)"]),
            ("c00803fde800", None, &["Malformed COMMUNITY attribute - invalid length (3)"]),
            ("c00800", None, &["Malformed COMMUNITY attribute - invalid length (0)"]),
            ("c0100400020001", None, &["Malformed EXT_COMMUNITY attribute - invalid length (4)"]),
            ("c0200400020001", None, &["Malformed LARGE_COMMUNITY attribute - invalid length (4)"]),
            ("c02303000001", None, &["Malformed OTC attribute - invalid length (3)"]),
            // These are just forgotten.
            ("40060101", Some(""), &["Malformed ATOMIC_AGGR attribute - invalid length (1)"]),
            ("c0070400010203", Some(""), &["Malformed AGGREGATOR attribute - invalid length (4)"]),
            // Attributes for the internal session only
            ("40050400000064", Some(""), &["Discarding LOCAL_PREF attribute received from EBGP neighbor"]),
            ("80090400000064", Some(""), &["Discarding ORIGINATOR_ID attribute received from EBGP neighbor"]),
            ("800a0400000064", Some(""), &["Discarding CLUSTER_LIST attribute received from EBGP neighbor"]),
            ("c01100", Some(""), &["Discarding AS4_PATH attribute received from AS4-aware neighbor"]),
            // Flags
            ("40040400000007", None, &["Malformed med attribute - conflicting flags (40)"]),
            ("e00804fde80001", Some("BGP.community: (65000,1)"), &[]),
            ("40070800000001 0a000001", None, &["Malformed aggregator attribute - conflicting flags (40)"]),
            // Unknown attributes
            ("40630101", None, &["Unknown attribute (code 99) - conflicting flags (40)"]),
            ("c0630101", Some("BGP.63 [t]: 01"), &[]),
            ("80630101", Some("BGP.63: 01"), &[]),
            // The code used for labels in C is not special.
            ("80fe020102", Some("BGP.fe: 01 02"), &[]),
            // It comes before the others.
            ("80000101", Some("BGP.00: 01; BGP.origin: IGP; BGP.as_path: 65002"), &[]),
            // Duplicates: the first one is used.
            (
                "80040400000007 80040400000008",
                Some("BGP.med: 7"),
                &["Discarding duplicate attribute (code 4)"],
            ),
            // The end of the list is missing.
            ("800404000007", None, &["Malformed attribute list - framing error (4/3) at 23"]),
            ("80", None, &["Malformed attribute list - framing error (0/1) at 20"]),
            ("9004", None, &["Malformed attribute list - framing error (0/0) at 22"]),
            // Tunnels
            ("c01605 00 00 000000", Some("BGP.pmsi_tunnel: no-info"), &[]),
            (
                "c01609 00 06 000064 0a000003",
                Some("BGP.pmsi_tunnel: ingress-replication 10.0.0.3 mpls 100"),
                &[],
            ),
            ("c01607 00 06 000064 0a00", None, &["Malformed PMSI_TUNNEL attribute - invalid length (7)"]),
            ("c01604 00 06 0000", None, &["Malformed PMSI_TUNNEL attribute - invalid length (4)"]),
            // AIGP is ignored when wrong.
            ("801a0b 01000b 0000000000000005", Some("BGP.aigp: 5"), &[]),
            (
                "801a0b 01000c 0000000000000005",
                Some(""),
                &["Malformed AIGP attribute - TLV framing error (12) at 0"],
            ),
            ("801a04 01000400", Some(""), &["Malformed AIGP attribute - Bad AIGP TLV length (4) at 0"]),
            ("801a03 020001", Some(""), &["Malformed AIGP attribute - Bad TLV length (1) at 0"]),
            (
                "c01a0b 01000b 0000000000000005",
                Some(""),
                &["Malformed AIGP attribute - conflicting flags (c0)"],
            ),
        ],
    );
}

#[test]
fn internal_attributes() {
    check(
        IBGP,
        &[
            ("40050400000007", Some("BGP.local_pref: 7"), &[]),
            ("400503000007", None, &["Malformed LOCAL_PREF attribute - invalid length (3)"]),
            ("80090400000007", Some("BGP.originator_id: 0.0.0.7"), &[]),
            ("800a0400000007", Some("BGP.cluster_list: 0.0.0.7"), &[]),
            ("800a00", None, &["Malformed CLUSTER_LIST attribute - invalid length (0)"]),
            // Our own route has returned.
            ("8009040a000001", None, &[]),
        ],
    );
}

#[test]
fn mandatory_attributes_and_paths() {
    let mut s = Session::new(&format!("{EBGP}; enforce first as"));
    let mut check = |attrs: &str, expected: Option<&str>, log: &[&str]| {
        let (text, messages) = s.decode(attrs);
        assert_eq!(
            (text.as_deref(), messages.iter().map(|m| &**m).collect::<Vec<_>>().as_slice()),
            (expected, log),
            "{attrs}"
        );
    };
    let (origin, path, nh) = ("40010100", "40020602010000fdea", "4003040a000002");
    check(&format!("{path}{nh}"), None, &["Missing mandatory ORIGIN attribute"]);
    check(&format!("{origin}{nh}"), None, &["Missing mandatory AS_PATH attribute"]);
    check(&format!("{origin}{path}"), None, &["Missing mandatory NEXT_HOP attribute"]);
    check(&format!("40010103{path}{nh}"), None, &["Malformed ORIGIN attribute - invalid value (3)"]);
    check(&format!("4001020000{path}{nh}"), None, &["Malformed ORIGIN attribute - invalid length (2)"]);
    // The path has to begin with the neighbor.
    let bad = format!("{origin}4002060201 0000fdeb{nh}");
    check(&bad, None, &["Malformed AS_PATH attribute - First AS differs from neigbor AS"]);
    let bad = format!("{origin}4002050201 0000fd{nh}");
    let (text, log) = s.decode(&bad);
    assert_eq!((text, log.len()), (None, 1));
    assert!(log[0].starts_with("Malformed AS_PATH attribute - "), "{log:?}");
    // Loops are silent.
    assert_eq!(s.decode(&format!("{origin}40020a02020000fdea0000fde9{nh}")), (None, vec![]));
}

#[test]
fn old_as_numbers() {
    let mut s = Session::new(&format!("{EBGP}; enable as4 off"));
    let mut check = |attrs: &str, expected: &str| {
        let (text, log) = s.decode(attrs);
        assert_eq!((text.as_deref(), log.len()), (Some(expected), 0), "{attrs}: {log:?}");
    };
    let nh = "4003040a000002";
    // 65002 23456 1
    let path = "4001010040020802 03 fdea 5ba0 0001";
    let tail = "BGP.local_pref: 100";
    check(&format!("{path}{nh}"), &format!("BGP.origin: IGP; BGP.as_path: 65002 23456 1; {tail}"));
    check(
        &format!("{path}{nh}c0110a0202 000186a0 00000001"),
        &format!("BGP.origin: IGP; BGP.as_path: 65002 100000 1; {tail}"),
    );
    // Both attributes are ignored when an old router has aggregated the route.
    check(
        &format!("{path}{nh} c00706 fdea 0a000009 c0110a0202 000186a0 00000001 c01208 000186a0 0a000009"),
        &format!("BGP.origin: IGP; BGP.as_path: 65002 23456 1; {tail}; BGP.aggregator: 10.0.0.9 AS65002"),
    );
    check(
        &format!("{path}{nh} c00706 5ba0 0a000009 c0110a0202 000186a0 00000001 c01208 000186a0 0a000009"),
        &format!("BGP.origin: IGP; BGP.as_path: 65002 100000 1; {tail}; BGP.aggregator: 10.0.0.9 AS100000"),
    );
    // A longer new path is ignored.
    check(
        &format!("{path}{nh} c011120204 000186a0 000186a0 000186a0 00000001"),
        &format!("BGP.origin: IGP; BGP.as_path: 65002 23456 1; {tail}"),
    );
}

#[test]
fn errors_which_reset_the_session() {
    let s = Session::new(EBGP);
    let code = |attrs: &str, has_nlri| decode_attrs(&s.info, &hex(attrs), has_nlri).err();
    let (reach, unreach) = ("800e0c 000201 04 0a000002 00 180a01", "800f05 000201 1820");
    // The same attribute twice, RFC 7606 3 (g)
    assert_eq!(code(&format!("{BASE}{reach}{reach}"), false), Some(1));
    assert_eq!(code(&format!("{unreach}{unreach}"), false), Some(1));
    assert_eq!(code(&format!("{BASE}{reach}{unreach}"), false), None);
    // Networks cannot be found.
    assert_eq!(code(&format!("{BASE}800e0400020104"), false), Some(9));
    assert_eq!(code("800f020002", false), Some(9));
    // An error in a message without announced networks
    assert_eq!(code("40010103", false), Some(1));
    assert_eq!(code("40010103", true), None);
}

#[test]
fn list_of_labels() {
    let mut l = EaList::new();
    set_label_stack(&mut l, &[100, 16]);
    assert_eq!(label_stack(l.get_data(EA_LABEL_STACK).unwrap()), [100, 16]);
    let ip4 = prefix("10.0.0.0/8");
    let vpn = NetAddr::vpn6(Rd(1), Ip6::NONE, 128);
    let check = |af: Afi, n: &NetAddr, labels: &[u32]| {
        let mut l = EaList::new();
        set_label_stack(&mut l, labels);
        check_labels(af.desc().unwrap(), n, &l).err().unwrap_or_default()
    };
    assert_eq!(check(Afi::IPV4, &ip4, &[1]), "Unexpected MPLS stack");
    assert_eq!(check(Afi::IPV4_MPLS, &ip4, &[]), "Malformed MPLS stack - empty");
    assert_eq!(check(Afi::IPV4_MPLS, &ip4, &[1 << 20]), "Malformed MPLS stack - invalid label (1048576)");
    assert_eq!(check(Afi::IPV4_MPLS, &ip4, &[1; 10]), "");
    assert_eq!(check(Afi::IPV4_MPLS, &ip4, &[1; 11]), "Malformed MPLS stack - too many labels (11)");
    assert_eq!(check(Afi::VPN6_MPLS, &vpn, &[1; 2]), "");
    assert_eq!(check(Afi::VPN6_MPLS, &vpn, &[1; 3]), "Malformed MPLS stack - too many labels (3)");
    // Numbers of virtual networks have 24 bits.
    let mac = NetAddr::Evpn(Rc::new(EvpnNet::Mac { rd: Rd(1), tag: 0, mac: MacAddr([2; 6]), ip: None }));
    assert_eq!(check(Afi::EVPN, &mac, &[0xff_ffff]), "");
}

#[test]
fn accumulated_metric() {
    let v = aigp_set_metric(&[], 5);
    assert_eq!((v.as_slice(), aigp_metric(&v)), (&hex("01000b0000000000000005")[..], Some(5)));
    // Other TLVs are kept in order.
    let v = hex("000003 020004ff");
    assert_eq!(aigp_metric(&v), None);
    let v = aigp_set_metric(&v, 6);
    assert_eq!(v, hex("000003 01000b0000000000000006 020004ff"));
    assert_eq!(aigp_set_metric(&v, 7), hex("000003 01000b0000000000000007 020004ff"));

    let mut a = Rta::new(Rts::Bgp, Scope::Universe, Rtd::Unicast);
    assert_eq!(total_aigp(&a), None);
    set_data(&mut a.eattrs, BA_AIGP, 0, v);
    a.igp_metric = 0;
    assert_eq!(total_aigp(&a), Some(7), "every step costs something");
    a.igp_metric = 10;
    assert_eq!(total_aigp(&a), Some(16));
    a.dest = Rtd::Blackhole;
    assert_eq!(total_aigp(&a), Some(16));
    a.igp_metric = IGP_METRIC_UNKNOWN;
    assert_eq!(total_aigp(&a), Some(u64::MAX));
    (a.igp_metric, a.dest) = (1, Rtd::Unreachable);
    assert_eq!(total_aigp(&a), Some(u64::MAX));
}

// Next hops

#[test]
fn next_hops() {
    let ip = |s: &str| IpAddr::parse(s).unwrap();
    let nh = |global: &str, link: &str| NextHop { global: ip(global), link: ip(link) };
    let g = "20010db8000000000000000000000002";
    let ll = "fe800000000000000000000000000002";
    let rd = "0000000000000000";
    // Family, message, next hop, message made from it
    let cases = [
        (Afi::IPV4, "0a000002", nh("10.0.0.2", "::"), None),
        (Afi::IPV4, g, nh("2001:db8::2", "::"), None),
        (Afi::IPV6, g, nh("2001:db8::2", "::"), None),
        (Afi::IPV6, &format!("{g}{ll}"), nh("2001:db8::2", "fe80::2"), None),
        // A sole link-local address has more forms.
        (Afi::IPV6, ll, nh("::", "fe80::2"), Some(format!("{}{ll}", "00".repeat(16)))),
        (Afi::IPV6, &format!("{ll}{ll}"), nh("::", "fe80::2"), Some(format!("{}{ll}", "00".repeat(16)))),
        (Afi::IPV6, "00000000000000000000ffff0a000002", nh("10.0.0.2", "::"), None),
        (Afi::IPV6, "0a000002", nh("10.0.0.2", "::"), Some("00000000000000000000ffff0a000002".into())),
        // The second address is not a link-local one.
        (Afi::IPV6, &format!("{g}{g}"), nh("2001:db8::2", "::"), Some(g.into())),
        (Afi::VPN4_MPLS, &format!("{rd}0a000002"), nh("10.0.0.2", "::"), None),
        (Afi::VPN6_MPLS, &format!("{rd}{g}{rd}{ll}"), nh("2001:db8::2", "fe80::2"), None),
        (Afi::EVPN, "0a000002", nh("10.0.0.2", "::"), None),
        (Afi::EVPN, g, nh("2001:db8::2", "::"), None),
    ];
    for (af, text, expected, encoded) in &cases {
        let (af, data) = (af.desc().unwrap(), hex(text));
        assert_eq!(NextHop::decode(&data, af.net.is_vpn()), Ok(*expected), "{text}");
        assert_eq!(NextHop::from_attr(&expected.to_attr()), *expected);
        let mut out = vec![];
        expected.encode(&mut out, af, LlnhFormat::Native);
        assert_eq!(out, encoded.as_ref().map_or(data, |t| hex(t)), "{text}");
    }
    for (vpn, text) in
        [(false, ""), (false, "0a0000"), (false, &g[..30]), (true, g), (true, "00000000000000010a000002")]
    {
        assert_eq!(NextHop::decode(&hex(text), vpn), Err(NlriError::Malformed(9)), "{text}");
    }

    let format = |f| {
        let mut out = vec![];
        nh("::", "fe80::2").encode(&mut out, Afi::IPV6.desc().unwrap(), f);
        out
    };
    assert_eq!(format(LlnhFormat::Single), hex(ll));
    assert_eq!(format(LlnhFormat::Double), hex(&format!("{ll}{ll}")));

    let (v4, v6) = (ip("10.0.0.2"), ip("2001:db8::2"));
    let families = [Afi::IPV4, Afi::VPN4_MPLS, Afi::IPV6, Afi::IPV6_MPLS, Afi::EVPN, Afi::FLOW4];
    let matches = |ext, a| families.map(|f| matches_family(f, ext, a));
    assert_eq!(matches(false, v4), [true, true, false, false, true, true]);
    assert_eq!(matches(false, v6), [false, false, true, true, true, false]);
    assert_eq!(matches(true, v4)[..5], [true; 5]);
    assert_eq!(matches(true, v6)[..5], [true; 5]);
}

// Networks

/// All networks of a message, or the subcode of an error at the end.
fn read_all(af: Afi, text: &str, add_path: bool, reach: bool) -> (Vec<Nlri>, Option<u8>) {
    let data = hex(text);
    let mut out = vec![];
    for n in NlriReader::new(af.desc().unwrap(), &data, add_path, reach) {
        match n {
            Ok(n) => out.push(n),
            Err(e) => return (out, Some(e.subcode())),
        }
    }
    (out, None)
}
fn own(n: &Nlri) -> &crate::nlri::OwnAttrs {
    n.own.as_deref().unwrap_or(&crate::nlri::OwnAttrs::NONE)
}
fn show(list: &[Nlri]) -> String {
    let show = |n: &Nlri| {
        let labels = own(n).labels.as_ref().map_or(String::new(), |l| format!(" {}", format_labels(l)));
        let id = if n.path_id != 0 { format!(" #{}", n.path_id) } else { String::new() };
        format!("{}{labels}{id}", n.net)
    };
    list.iter().map(show).collect::<Vec<_>>().join(", ")
}

#[test]
fn networks() {
    let rd = "0000fde800000001";
    let cases = [
        (Afi::IPV4, false, "00 080a 180a0102 200a010203", "0.0.0.0/0, 10.0.0.0/8, 10.1.2.0/24, 10.1.2.3/32"),
        (Afi::IPV4, true, "00000007 180a0102 00000008 180a0102", "10.1.2.0/24 #7, 10.1.2.0/24 #8"),
        (Afi::IPV6, false, "00 2020010db8", "::/0, 2001:db8::/32"),
        (Afi::IPV4_MPLS, false, "300006410a0102", "10.1.2.0/24 100"),
        (Afi::IPV4_MPLS, false, "480006400000c10a0102", "10.1.2.0/24 100/12"),
        (Afi::VPN4_MPLS, false, &format!("70000641{rd}0a0102"), "65000:1 10.1.2.0/24 100"),
        (Afi::VPN6_MPLS, false, &format!("78000641{rd}20010db8"), "65000:1 2001:db8::/32 100"),
    ];
    for (af, add_path, text, expected) in &cases {
        let (list, err) = read_all(*af, text, *add_path, true);
        assert_eq!((show(&list).as_str(), err), (*expected, None), "{text}");
        assert_eq!(write_all(*af, &list, *add_path), hex(text), "{text}");
    }
    // Bits behind the prefix are ignored.
    assert_eq!(show(&read_all(Afi::IPV4, "0f0a03", false, true).0), "10.2.0.0/15");

    let errors = [
        (Afi::IPV4, false, "180a0102 210a010203ff", 10),
        (Afi::IPV4, false, "180a0102 200a0102", 1),
        (Afi::IPV4, true, "000000", 1),
        (Afi::IPV6, false, &format!("81{}", "20".repeat(17)), 10),
        // No bottom of the stack
        (Afi::IPV4_MPLS, false, "30000640 0a0102", 1),
        (Afi::IPV4_MPLS, false, "17000641", 1),
        (Afi::VPN4_MPLS, false, "50000641 00000000 0000", 1),
    ];
    for (af, add_path, text, code) in &errors {
        assert_eq!(read_all(*af, text, *add_path, true).1, Some(*code), "{text}");
    }
}

/// Networks in the form of a message.
fn write_all(af: Afi, list: &[Nlri], add_path: bool) -> Vec<u8> {
    let mut out = vec![];
    for n in list {
        let mut ea = EaList::new();
        if !own(n).gateway.is_zero() {
            ea.set_data(EA_EVPN_GATEWAY, 0, EaType::IpAddress, &own(n).gateway.octets()[..]);
        }
        if !own(n).esi.is_zero() {
            ea.set_data(EA_EVPN_ESI, 0, EaType::Opaque, &own(n).esi.0[..]);
        }
        let labels = own(n).labels.clone().unwrap_or_default();
        let labels = if af.desc().unwrap().mpls { LabelField::Stack(&labels) } else { LabelField::None };
        assert!(write_nlri(&mut out, &n.net, add_path.then_some(n.path_id), labels, &ea, 5000));
    }
    out
}

#[test]
fn withdrawn_labels() {
    // Any value stands for one label, RFC 8277 2.4.
    for label in ["800000", "000000", "000641", "000640"] {
        let (list, err) = read_all(Afi::IPV4_MPLS, &format!("30{label}0a0102"), false, false);
        assert_eq!((show(&list).as_str(), err), ("10.1.2.0/24", None));
    }
    let mut out = vec![];
    let n = prefix("10.1.2.0/24");
    assert!(write_nlri(&mut out, &n, None, LabelField::Withdraw, &EaList::new(), 7));
    assert_eq!(out, hex("308000000a0102"));
}

#[test]
fn flowspec() {
    let ports = format!("01180a0102 04 {} 8101", "0101".repeat(119));
    let long = format!("f0f6 {ports}");
    let (list, err) = read_all(Afi::FLOW4, "08 01180a0102 038106", false, true);
    assert_eq!((show(&list).as_str(), err), ("flow4 { dst 10.1.2.0/24; proto 6; }", None));
    assert_eq!(write_all(Afi::FLOW4, &list, false), hex("08 01180a0102 038106"));
    // A length above 239 has two octets.
    let (list2, err) = read_all(Afi::FLOW4, &long, false, true);
    assert_eq!((list2.len(), err), (1, None));
    assert_eq!(write_all(Afi::FLOW4, &list2, false), hex(&long));
    // The declared length does not match.
    assert!(read_all(Afi::FLOW4, "09 01180a0102 038106", false, true).1.is_some());
    // Wrong order of components
    assert_eq!(read_all(Afi::FLOW4, "08 038106 01180a0102", false, true).1, Some(1));

    // Nothing is written when there is no place, not even the identifier.
    let mut out = vec![1];
    let n = &list[0].net;
    assert!(!write_nlri(&mut out, n, Some(5), LabelField::None, &EaList::new(), 12));
    assert_eq!(out, [1]);
    assert!(write_nlri(&mut out, n, Some(5), LabelField::None, &EaList::new(), 13));
}

#[test]
fn evpn() {
    let rd = "0000fde800000001";
    let esi = "00112233445566778899";
    let cases = [
        format!("0119 {rd}{esi}00000005 00000a"),
        format!("0221 {rd}{esi}00000005 30 020000000001 00 00000a"),
        // An address and two labels
        format!("0228 {rd}{esi}00000005 30 020000000001 20 0a000001 00000a ffffff"),
        format!("0231 {rd}{esi}00000005 30 020000000001 80 20010db8000000000000000000000001 ffffff"),
        format!("0311 {rd}00000005 20 0a000001"),
        format!("0417 {rd}{esi} 20 0a000001"),
        format!("0522 {rd}{esi}00000005 18 0a010200 0a000001 000064"),
        format!("053a {rd}{esi}00000005 20 20010db8000000000000000000000000 {} 000064", "00".repeat(16)),
        // Types without a structure known to us
        format!("060a {rd}0102"),
        "f0020102".into(),
    ];
    for text in &cases {
        let (list, err) = read_all(Afi::EVPN, text, false, true);
        assert_eq!((list.len(), err), (1, None), "{text}");
        assert_eq!(write_all(Afi::EVPN, &list, false), hex(text), "{text}");
    }
    let (list, _) = read_all(Afi::EVPN, &cases[2], false, true);
    assert_eq!(own(&list[0]).labels.as_deref(), Some(&[10, 0xff_ffff][..]));
    let (list, _) = read_all(Afi::EVPN, &cases[6], false, true);
    let gateway = own(&list[0]).gateway.to_string();
    assert_eq!(
        (show(&list).as_str(), gateway.as_str()),
        ("evpn prefix 65000:1 5 10.1.2.0/24 100", "10.0.0.1")
    );
    let bad = [
        (format!("0118 {rd}{esi}00000005 0000"), 1),
        // Length of the hardware address
        (format!("0221 {rd}{esi}00000005 28 020000000001 00 00000a"), 10),
        (format!("0311 {rd}00000005 18 0a000001"), 10),
        (format!("0522 {rd}{esi}00000005 21 0a010200 0a000001 000064"), 10),
        (format!("0523 {rd}{esi}00000005 18 0a010200 0a000001 000064ff"), 1),
        (format!("0312 {rd}00000005 20 0a000001ff"), 1),
        ("0602 0102".into(), 1),
    ];
    for (text, code) in &bad {
        assert_eq!(read_all(Afi::EVPN, text, false, true).1, Some(*code), "{text}");
    }
}

// Messages

fn sample_attrs(next_hop: &str) -> EaList {
    let mut l = EaList::new();
    set_int(&mut l, BA_ORIGIN, 0, 0);
    set_data(&mut l, BA_AS_PATH, 0, hex("02010000fdea"));
    set_data(&mut l, BA_NEXT_HOP, 0, NextHop::new(IpAddr::parse(next_hop).unwrap()).to_attr());
    l
}

/// Messages about single routes, as needed by BMP.
#[test]
fn single_routes() {
    let write = |af: Afi, net: &str, path_id: Option<u32>, attrs: Option<&EaList>| {
        let format = UpdateFormat { add_path: path_id.is_some(), ..UpdateFormat::new(af.desc().unwrap()) };
        let mut out = vec![];
        let net = prefix(net);
        assert!(format.write_route(&mut out, &net, path_id.unwrap_or(0), attrs));
        out
    };
    let a = sample_attrs("10.0.0.2");
    assert_eq!(
        write(Afi::IPV4, "10.1.2.0/24", None, Some(&a)),
        hex("0000 0014 40010100 40020602010000fdea 4003040a000002 180a0102")
    );
    assert_eq!(write(Afi::IPV4, "10.1.2.0/24", Some(7), None), hex("0008 00000007 180a0102 0000"));
    let a = sample_attrs("2001:db8::2");
    assert_eq!(
        write(Afi::IPV6, "2001:db8::/32", None, Some(&a)),
        hex("0000 002b 900e001a 000201 10 20010db8000000000000000000000002 00 2020010db8
             40010100 40020602010000fdea")
    );
    assert_eq!(write(Afi::IPV6, "2001:db8::/32", None, None), hex("0000 000c 900f0008 000201 2020010db8"));

    let mut out = vec![];
    create_end_mark(Afi::IPV4, &mut out);
    create_end_mark(Afi::IPV6, &mut out);
    assert_eq!(out, hex("00000000 00000006 800f03000201"));

    // Whole messages can be used. C has no more than about 3044 octets for the communities.
    for (af, next_hop, net, longest) in
        [(Afi::IPV4, "10.0.0.2", "10.1.2.0/24", 4045), (Afi::IPV6, "2001:db8::2", "2001:db8::/32", 4026)]
    {
        for (len, fits) in [(longest, true), (longest + 1, false), (longest + 20, false), (70_000, false)] {
            let mut a = sample_attrs(next_hop);
            set_data(&mut a, BA_COMMUNITY, 0, vec![0; len]);
            let mut out = vec![9];
            let format = UpdateFormat::new(af.desc().unwrap());
            assert_eq!(format.write_route(&mut out, &prefix(net), 0, Some(&a)), fits, "{af:?} {len}");
            assert_eq!(out.len(), if fits { 1 + 4096 - 19 } else { 1 });
        }
    }
}

/// A route is written if and only if its message is not longer than the limit, and then the lengths in it
/// are right. For all kinds of networks, next hops and optional parts.
#[test]
fn limit_of_single_routes() {
    let vpn4 = NetAddr::Vpn4 { rd: Rd(7), prefix: Ip4(0x0a01_0200), pxlen: 24 };
    let cases = [
        (Afi::IPV4, prefix("10.1.2.0/24"), "10.0.0.2"),
        (Afi::IPV4, prefix("0.0.0.0/0"), "10.0.0.2"),
        (Afi::IPV4, prefix("10.1.2.0/24"), "2001:db8::2"),
        (Afi::IPV4_MPLS, prefix("10.1.2.0/24"), "10.0.0.2"),
        (Afi::IPV6, prefix("2001:db8::/32"), "2001:db8::2"),
        (Afi::IPV6, prefix("::/0"), "2001:db8::2"),
        (Afi::VPN4_MPLS, vpn4, "10.0.0.2"),
    ];
    for (afi, net, next_hop) in &cases {
        let options = [(false, true, 4096), (true, false, 4096), (false, false, 65535), (true, true, 65535)];
        for (add_path, as4, max_length) in options {
            let format = UpdateFormat { add_path, as4, max_length, ..UpdateFormat::new(afi.desc().unwrap()) };
            let format = UpdateFormat { mp: format.mp || next_hop.contains(':'), ..format };
            for len in (0..90).map(|i| max_length - 19 - 4 * i) {
                // Many short attributes, which have short headers, or one long one
                for count in [1, 16] {
                    let mut a = sample_attrs(next_hop);
                    a.set_data(EA_LABEL_STACK, 0, EaType::IntSet, &100_u32.to_ne_bytes());
                    for i in 0..count {
                        a.set_data(bgp_ea(200 + i), 0xc0, EaType::Opaque, &vec![1; len / usize::from(count)]);
                    }
                    let write = |format: UpdateFormat| {
                        let mut out = vec![];
                        let fits = format.write_route(&mut out, net, 9, Some(&a));
                        (fits, out)
                    };
                    let (_, whole) = write(UpdateFormat { max_length: 1 << 20, ..format });
                    let (fits, out) = write(format);
                    assert_eq!(fits, whole.len() + 19 <= max_length, "{afi:?} {net} {len} {count}");
                    if !fits {
                        continue;
                    }
                    assert_eq!(out, whole);
                    let size = usize::from(u16::from_be_bytes([out[2], out[3]]));
                    let mut rest = &out[4..4 + size];
                    while !rest.is_empty() {
                        let (header, n) = match rest[0] & 0x10 {
                            0 => (3, usize::from(rest[2])),
                            _ => (4, usize::from(u16::from_be_bytes([rest[2], rest[3]]))),
                        };
                        rest = &rest[header + n..];
                    }
                    assert_eq!(out.len() > 4 + size, !format.mp);
                }
            }
        }
    }
}

#[test]
fn table_dumps() {
    let write = |next_hop, ipv4| {
        let mut out = vec![];
        write_mrt_attrs(&mut out, &sample_attrs(next_hop), ipv4);
        assert!(out.starts_with(&hex("40010100 40020602010000fdea")));
        out.split_off(13)
    };
    assert_eq!(write("10.0.0.2", true), hex("4003040a000002"));
    // The abbreviated form, RFC 6396 4.3.4
    let mp = hex("800e11 10 20010db8000000000000000000000002");
    assert_eq!(write("2001:db8::2", false), mp);
    assert_eq!(write("2001:db8::2", true), mp);
}
