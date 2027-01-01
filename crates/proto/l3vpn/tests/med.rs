//! Selection across distinguishers in a VRF. A beats B on MED, B beats C
//! on IGP cost and C beats A on IGP cost.
use bird_proto_l3vpn::L3VPN;
use bird_proto_static::STATIC;
use bird_testkit::{Lab, BGP_ATTRS};

// Neighbor AS, MED and IGP cost. Each index + 1 identifies a distinct RD and gateway.
const EXITS: [(u32, u32, u32); 6] = [
    (65001, 1, 30), // A
    (65001, 2, 10), // B
    (65002, 0, 20), // C
    (65003, 0, 1),  // D
    (65001, 1, 15), // equal MED to A
    (65002, 0, 20), // equal to C except RD
];

fn exits(sorted: bool) -> Lab {
    let mut l = Lab::new(&[&L3VPN, &STATIC, &BGP_ATTRS]);
    l.iface("eth0", 1, &["192.0.2.254/24"]);
    let order = if sorted { "sorted" } else { "" };
    let mut cfg = format!(
        "ipv4 table vr {order}; vpn4 table vpn; mpls table mt; mpls domain md;
        protocol l3vpn l {{
            ipv4 {{ table vr; }}; vpn4 {{ table vpn; }}; mpls {{ table mt; domain md; }};
            rd 5:6; import target (rt,1,1); export target none;
        }}
        protocol static localnet {{ disabled; ipv4 {{ table vr; }}; route 10.1.0.0/16 blackhole; }}"
    );
    for (i, (asn, med, igp)) in EXITS.iter().enumerate() {
        let id = i + 1;
        cfg.push_str(&format!(
            "protocol static pe{id} {{ disabled; vpn4 {{ table vpn; }};
                route 65000:{id} 10.1.0.0/16 via 192.0.2.{id} {{
                    bgp_ext_community.add((rt,1,1)); bgp_path.prepend({asn});
                    bgp_med = {med}; igp_metric = {igp};
                }};
            }}"
        ));
    }
    l.configure(&cfg);
    l
}

/// Pick a winner from scratch for each remaining subset.
fn reference(mut active: Vec<usize>) -> Vec<String> {
    let mut order = vec![];
    while !active.is_empty() {
        let eligible = active.iter().copied().filter(|&i| {
            let (asn, med, _) = EXITS[i - 1];
            !active.iter().any(|&j| EXITS[j - 1].0 == asn && EXITS[j - 1].1 < med)
        });
        let best = eligible.min_by_key(|&i| (EXITS[i - 1].2, i)).unwrap();
        order.push(format!("10.1.0.0/16 unicast 192.0.2.{best}%eth0 [l]"));
        active.retain(|&i| i != best);
    }
    order
}

#[test]
fn selection_and_withdrawals() {
    for sorted in [false, true] {
        for arrival in [[1, 2, 3], [1, 3, 2], [2, 1, 3], [2, 3, 1], [3, 1, 2], [3, 2, 1]] {
            let mut l = exits(sorted);
            let mut active = vec![];
            for rd in arrival.into_iter().chain([3, 3, 1, 1, 4, 5, 6, 4, 5, 6]) {
                if active.contains(&rd) {
                    l.command(&format!("disable pe{rd}"));
                    active.retain(|&i| i != rd);
                } else {
                    l.command(&format!("enable pe{rd}"));
                    active.push(rd);
                }
                let expected = reference(active.clone());
                let actual = l.routes("vr");
                let n = if sorted { expected.len() } else { 1 };
                assert_eq!(actual.len(), expected.len());
                assert_eq!(&actual[..n], &expected[..n], "sorted={sorted}, active={active:?}");
            }

            // An unrelated higher-preference source must not change the VPN winner.
            l.command("enable localnet");
            assert_eq!(l.routes("vr")[0], "10.1.0.0/16 blackhole [localnet]");
            l.command("disable localnet");
            assert_eq!(l.routes("vr")[0], reference(active)[0]);
        }
    }
}
