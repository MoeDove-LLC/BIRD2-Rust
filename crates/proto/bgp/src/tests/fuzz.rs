//! Random changes of valid messages: nothing may panic, and whatever is accepted
//! can be sent further and is understood in the same way.

use super::{hex, update, Wire};
use crate::af::Afi;
use crate::nexthop::NextHop;
use crate::nlri::{write_nlri, LabelField, NlriReader, OwnAttrs};
use crate::update::find_family;
use bird_core::prelude::*;

/// Sequence of random numbers, always the same.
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
        match self.below(4) {
            0 => [0, 1, 0x7f, 0x80, 0xff, 0xf0, 0x20, 0x21][self.below(8)],
            _ => self.below(256) as u8,
        }
    }
    /// Change octets but not the length, so that most changes get behind the checks
    /// of lengths.
    fn mutate_values(&mut self, data: &mut [u8]) {
        for _ in 0..=self.below(2) {
            let pos = self.below(data.len());
            match self.below(2) {
                0 => data[pos] ^= 1 << self.below(8),
                _ => data[pos] = self.octet(),
            }
        }
    }
    fn mutate(&mut self, data: &mut Vec<u8>) {
        for _ in 0..=self.below(3) {
            let pos = self.below(data.len());
            match self.below(6) {
                0 => data.truncate(pos),
                1 => data.insert(pos.min(data.len()), self.octet()),
                2 if !data.is_empty() => drop(data.remove(pos)),
                3 if !data.is_empty() => data[pos] ^= 1 << self.below(8),
                4 if !data.is_empty() => {
                    let end = (pos + self.below(12)).min(data.len());
                    let part = data[pos..end].to_vec();
                    data.splice(pos..pos, part);
                }
                _ if !data.is_empty() => data[pos] = self.octet(),
                _ => {}
            }
        }
    }
}

const RD: &str = "0000fde800000001";
const ESI: &str = "00112233445566778899";

/// Families with their valid networks.
fn networks() -> Vec<(Afi, Vec<u8>)> {
    let flow =
        "01180a0102 02100a01 038106 04 1100 8135 05 03 0400 450bb8 0801 0901 818012 0a 9105dc 0b812e 0c8104";
    let flow = hex(flow);
    let flow4 = [&[flow.len() as u8][..], &flow].concat();
    let flow6 = hex("11 01 40 00 20010db800000001 038106 0d8105");
    vec![
        (Afi::IPV4, hex("00 080a 180a0102 200a010203")),
        (Afi::IPV6, hex("00 2020010db8 4020010db800000001")),
        (Afi::IPV4_MPLS, hex("300006410a0102 480006400000c10a0102")),
        (Afi::IPV6_MPLS, hex("380006412001 0db8")),
        (Afi::VPN4_MPLS, hex(&format!("70000641{RD}0a0102"))),
        (Afi::VPN6_MPLS, hex(&format!("78000641{RD}20010db8"))),
        (Afi::FLOW4, flow4),
        (Afi::FLOW6, flow6),
        (
            Afi::EVPN,
            hex(&format!(
                "0119{RD}{ESI}0000000500000a 0228{RD}{ESI}0000000530020000000001200a00000100000affffff
                 0311{RD}00000005200a000001 0417{RD}{ESI}200a000001 060a{RD}0102
                 0522{RD}{ESI}00000005180a0102000a000001000064 053a{RD}{ESI}0000000520 20010db8000000000000000000000000 20010db8000000000000000000000001 000064"
            )),
        ),
    ]
}

#[test]
fn changed_networks() {
    let mut random = Random(0x1234_5678_9abc_def1);
    let mut accepted = 0;
    for (af, data) in networks() {
        let af = af.desc().unwrap();
        assert!(NlriReader::new(af, &data, false, true).all(|n| n.is_ok()), "{}", af.name);
        for i in 0..6000 {
            let mut m = data.clone();
            random.mutate(&mut m);
            let (add_path, reach) = (i % 5 == 0, i % 7 != 0);
            for n in NlriReader::new(af, &m, add_path, reach).map_while(|n| n.ok()) {
                accepted += 1;
                let _ = n.net.to_string();
                let mut ea = EaList::new();
                let own = n.own.as_deref().unwrap_or(&OwnAttrs::NONE);
                ea.set_data(EA_EVPN_ESI, 0, EaType::Opaque, &own.esi.0[..]);
                ea.set_data(EA_EVPN_GATEWAY, 0, EaType::IpAddress, &own.gateway.octets()[..]);
                let labels = own.labels.clone().unwrap_or_default();
                let field = match (af.mpls, reach) {
                    (false, _) => LabelField::None,
                    (_, true) => LabelField::Stack(&labels),
                    _ => LabelField::Withdraw,
                };
                let mut out = vec![];
                assert!(write_nlri(&mut out, &n.net, add_path.then_some(n.path_id), field, &ea, 0xffff));
                let mut again = NlriReader::new(af, &out, add_path, reach);
                assert_eq!(again.next(), Some(Ok(n)), "{} {out:02x?}", af.name);
                assert_eq!(again.next(), None);
            }
        }
    }
    assert!(accepted > 20_000, "{accepted}");
}

#[test]
fn changed_next_hops() {
    let mut random = Random(77);
    for text in ["0a000002", "20010db8000000000000000000000002fe800000000000000000000000000002"] {
        for i in 0..2000 {
            let mut m = hex(text);
            random.mutate(&mut m);
            if let Ok(nh) = NextHop::decode(&m, i % 2 == 0) {
                assert_eq!(NextHop::from_attr(&nh.to_attr()), nh);
            }
        }
    }
}

/// Whole messages of all families go through tables to another neighbor.
#[test]
fn changed_messages() {
    let families = ["ipv4", "ipv6", "vpn4 mpls", "vpn6 mpls", "flow4", "flow6", "evpn"];
    let tables = |copy: &str| {
        let ty = |f: &str| f.split(' ').next().unwrap_or("").to_string();
        families.map(|f| format!("{0} table {copy}_{0}; ", ty(f))).concat()
    };
    let channels = |copy: &str, options: &str| {
        let table = |f: &str| format!("{copy}_{}", f.split(' ').next().unwrap_or(""));
        let validate = |f: &str| if f.starts_with("flow") { "validate off;" } else { "" };
        let channel =
            |f| format!("{f} {{ table {}; import all; export all; {options} {} }};", table(f), validate(f));
        families.map(channel).concat()
    };
    // The first one receives changed messages, others send its routes to copies of
    // tables.
    let config = format!(
        "{} {} {} mpls domain md;
         protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; {} }}
         protocol bgp b2 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003; enable as4 off; {} }}
         protocol bgp r2 {{ local 10.0.0.3 as 65003; neighbor 10.0.0.1 as 65001; enable as4 off; {} }}
         protocol bgp b3 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.4 as 65001; rr client; {} }}
         protocol bgp r3 {{ local 10.0.0.4 as 65001; neighbor 10.0.0.1 as 65001; {} }}",
        tables("t"),
        tables("t2"),
        tables("t3"),
        channels("t", ""),
        channels("t", "add paths;"),
        channels("t2", "add paths;"),
        channels("t", "extended next hop; next hop self;"),
        channels("t3", "extended next hop;"),
    );
    let mut wire = Wire::new(&[], &config);
    let base = "40010100 40020e02030000fdea0001000000000007";
    let more = "80040400000007 c007080000fdea0a000009 c00808fde80001fde80002 c0100800020001000000ff
         c0230400000001 801a0b01000b0000000000000005 c0630101 c0200c000000010000000200000003
         c0160900060000640a000003";
    let mut corpus = vec![update("180a0102", &format!("{base}4003040a000002{more}"), "180a0103 080b")];
    for (af, nets) in networks() {
        let nh = match af {
            _ if af.is_flow() => hex(""),
            Afi::VPN4_MPLS => hex("00000000000000000a000002"),
            Afi::VPN6_MPLS => hex("000000000000000020010db8000000000000000000000002"),
            _ if af.is_ipv6() => hex("20010db8000000000000000000000002"),
            _ => hex("0a000002"),
        };
        let mut reach = af.to_bytes3().to_vec();
        reach.push(nh.len() as u8);
        reach.extend(&nh);
        reach.push(0);
        reach.extend(&nets);
        let unreach = [&af.to_bytes3()[..], &nets].concat();
        let attr = |code: u8, v: &[u8]| [&[0x90, code][..], &(v.len() as u16).to_be_bytes(), v].concat();
        let attrs = [attr(14, &reach), hex(base), hex(more)].concat();
        for a in [attrs, attr(15, &unreach)] {
            corpus.push([&[0, 0][..], &(a.len() as u16).to_be_bytes(), &a].concat());
        }
    }

    let mut random = Random(0xfeed_beef);
    let (mut good, mut bad, mut sent) = (0, 0, 0);
    for round in 0..400 {
        for m in &corpus {
            let mut m = m.clone();
            match round {
                0 => {}
                r if r % 2 == 0 => random.mutate(&mut m),
                _ => random.mutate_values(&mut m),
            }
            let _ = find_family(&m);
            match wire.receive("b1", &m) {
                Ok(()) => good += 1,
                Err(_) => bad += 1,
            }
        }
        if round == 0 {
            assert_eq!(bad, 0, "{:?}", wire.lab.log());
        }
        for (from, to) in [("b2", "r2"), ("b3", "r3")] {
            for m in wire.sent(from) {
                sent += 1;
                assert!(find_family(&m).is_some());
                wire.lab.log();
                assert_eq!(wire.receive(to, &m), Ok(()), "{m:02x?}");
                let log = wire.lab.log();
                assert!(!log.iter().any(|l| l.contains("alformed")), "{log:?} {m:02x?}");
            }
        }
        wire.lab.cli("show route all");
    }
    assert!(good > 2000 && bad > 500 && sent > 2000, "{good} {bad} {sent}");
}
