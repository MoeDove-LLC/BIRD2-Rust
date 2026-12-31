//! Commands `show te`.

use super::*;

/// Four routers in a square, with a network between the last two. The way over the router 2 is
/// shorter for the IGP and that over the router 3 for traffic engineering.
fn world() -> World {
    let router = |id: u32| {
        let global = LabelBlocks::new([LabelBlock { start: 16000, length: 8000 }]);
        let caps = SrCaps { algorithms: [0].into_iter().collect(), global, ..SrCaps::default() };
        let sid = PrefixSid { algorithm: 0, flags: SidFlags::NO_PHP, sid: SidValue::Index(id), count: 1 };
        let net = NetAddr::host(loopback(id));
        let prefix = LsPrefix { net, flags: PrefixFlags::NODE, sids: [sid].into_iter().collect() };
        let key = LsKey::Router(loopback(id).to_ip4().0);
        LsNode { te_addr: loopback(id), sr: Some(Box::new(caps)), prefixes: vec![prefix], ..LsNode::new(key) }
    };
    let mut nodes = [1, 2, 3, 4].map(router).to_vec();
    let lan = LsKey::Network { dr: loopback(4).to_ip4().0, id: Ip4(0x0a00_0504).0 };
    nodes.push(LsNode { links: (2..4).map(|i| LsLink::new(nodes[i].key, 0)).collect(), ..LsNode::new(lan) });
    let mut join = |from: u32, to: u32, metric: u32, te_metric: Option<u32>| {
        let net = 0x0a00_0000 + from.min(to) * 0x1000 + from.max(to) * 0x100;
        let key = if to == 5 { lan } else { nodes[to as usize - 1].key };
        let mbit = 1e6 / 8.0;
        let te = TeAttrs {
            metric: te_metric,
            groups: [to, 40].into_iter().collect(),
            srlg: vec![100 + from + to],
            bandwidth: Bandwidth {
                maximum: 1e3 * mbit,
                reservable: 800.0 * mbit,
                unreserved: [800.0, 800.0, 800.0, 800.0, 800.0, 200.5, 0.0, 0.0].map(|m| m * mbit),
            },
            delay: (from != 1).then_some(250),
        };
        let sid = AdjSid {
            neighbor: loopback(to).to_ip4().0,
            flags: SidFlags::empty(),
            weight: 0,
            label: 24000 + to,
        };
        nodes[from as usize - 1].links.push(LsLink {
            local: Ip4(net + from).into(),
            remote: if to == 5 { IpAddr::NONE } else { Ip4(net + to).into() },
            te: Some(Box::new(te)),
            sids: if to == 5 { Default::default() } else { [sid].into_iter().collect() },
            ..LsLink::new(key, metric)
        });
    };
    for (a, b, metric, te_metric) in [(1, 2, 10, Some(100)), (2, 4, 10, None), (1, 3, 15, Some(5))] {
        join(a, b, metric, te_metric);
        join(b, a, metric, te_metric);
    }
    join(3, 5, 10, None);
    join(4, 5, 10, None);
    let mut w = World::new();
    w.put(nodes);
    w
}

fn show(w: &mut World, command: &str) -> Vec<String> {
    let output = w.lab.command(command);
    output.lines().map(|l| l.strip_prefix("1035-").or(l.strip_prefix(' ')).unwrap_or(l).to_owned()).collect()
}

#[test]
fn topology() {
    let mut w = world();
    let mut old = LsNode::new(LsKey::Router(7));
    old.reachable = false;
    old.sr = Some(Box::new(SrCaps { max_depth: Some(6), ..SrCaps::default() }));
    let sids = [(1, SidValue::Label(5000), 1), (0, SidValue::Index(10), 50)];
    let sids =
        sids.map(|(algorithm, sid, count)| PrefixSid { algorithm, flags: SidFlags::empty(), sid, count });
    let net = NetAddr::ip4(Ip4(0x0a09_0000), 24);
    old.prefixes = vec![LsPrefix { net, flags: PrefixFlags::MAPPED, sids: sids.into_iter().collect() }];
    old.links =
        vec![LsLink { local_id: 3, remote_id: 4, max_depth: Some(3), ..LsLink::new(LsKey::Router(8), 1) }];
    w.put([old]);
    let lines = show(&mut w, "show te topology");
    let text = "ospf1, area 0.0.0.0

\trouter 0.0.0.7
\t\tunreachable
\t\tglobal labels none, local labels none, stack limit 6
\t\tprefix 10.9.0.0/24 label 5000 algorithm 1 index 10 size 50 mapped
\t\trouter 0.0.0.8 metric 1 interface 3 remote interface 4 stack limit 3

\trouter 192.0.2.1
\t\taddress 192.0.2.1
\t\tglobal labels 16000-23999, local labels none
\t\tprefix 192.0.2.1/32 index 1 no php node
\t\trouter 192.0.2.2 metric 10 local 10.0.18.1 remote 10.0.18.2
\t\t\tte metric 100, groups 2 40, srlg 103
\t\t\tbandwidth 1 gbit, reservable 800 mbit, free 800 mbit (priority 0-4), 200.5 mbit (priority 5), 0 kbit (priority 6-7)
\t\t\tadjacency 192.0.2.2 label 24002
\t\trouter 192.0.2.3 metric 15 local 10.0.19.1 remote 10.0.19.3";
    assert_eq!(lines[..text.lines().count()], text.lines().collect::<Vec<_>>());
    assert!(
        lines.contains(&"\t\tnetwork [192.0.2.4-10.0.5.4] metric 10 local 10.0.53.3".to_owned()),
        "{lines:#?}"
    );
    assert!(lines.contains(&"\t\t\tdelay 250 us, groups 5 40, srlg 108".to_owned()));
    assert_eq!(
        lines[lines.len() - 4..],
        [
            "\tnetwork [192.0.2.4-10.0.5.4]",
            "\t\trouter 192.0.2.3 metric 0",
            "\t\trouter 192.0.2.4 metric 0",
            "0000 "
        ]
    );
    assert_eq!(show(&mut w, "show te topology ospf1"), lines);
}

/// More routers than are shown in one step
#[test]
fn large_topology() {
    let mut w = World::new();
    w.put((1..=600).map(|id| LsNode::new(LsKey::Router(id))));
    let lines = show(&mut w, "show te topology");
    let routers: Vec<_> = lines.iter().filter(|l| l.starts_with("\trouter")).collect();
    let want: Vec<_> = (1..=600).map(|id| format!("\trouter {}", Ip4(id))).collect();
    assert_eq!(routers, want.iter().collect::<Vec<_>>());
}

#[test]
fn paths() {
    let mut w = world();
    let mut path = |arguments: &str| {
        let mut lines = show(&mut w, &format!("show te path from 192.0.2.1 to 192.0.2.4 {arguments}"));
        assert_eq!(lines.pop().as_deref(), Some("0000 "));
        lines
    };
    let short = [
        "ospf1, area 0.0.0.0: metric 20, hops 2",
        "\trouter 192.0.2.2 via 10.0.18.2",
        "\trouter 192.0.2.4 via 10.0.36.4",
        "\tsegments: node 192.0.2.4 index 4",
    ];
    let long = |cost: &str| {
        let title = format!("ospf1, area 0.0.0.0: {cost}, hops 2");
        [
            &title,
            "\trouter 192.0.2.3 via 10.0.19.3",
            "\trouter 192.0.2.4 via 10.0.69.4",
            "\tsegments: node 192.0.2.3 index 3, node 192.0.2.4 index 4",
        ]
        .map(str::to_owned)
    };
    assert_eq!(path(""), short);
    assert_eq!(path("bandwidth 200 mbit priority 5 metric igp hop limit 2 ospf1"), short);
    assert_eq!(path("metric te"), long("te metric 15"));
    assert_eq!(path("exclude router 192.0.2.2"), long("metric 25"));
    assert_eq!(path("exclude group 7, 2"), long("metric 25"));
    assert_eq!(path("exclude srlg 106 exclude srlg 5, 6"), long("metric 25"));
    assert_eq!(path("include any group 3, 5"), long("metric 25"));
    assert_eq!(
        path("include all group 40 include all group 3"),
        ["ospf1, area 0.0.0.0: no way with the wanted groups of links"]
    );
    for (arguments, reason) in [
        ("metric delay", "delay of links is not known"),
        ("exclude router 192.0.2.2 exclude router 192.0.2.3", "no way without excluded routers and links"),
        ("exclude router 192.0.2.9", "router 192.0.2.9 is not known"),
        ("exclude srlg 103, 104", "no way without excluded risk groups"),
        ("bandwidth 1 kbit", "not enough bandwidth"),
        ("bandwidth 1 gbit priority 0", "not enough bandwidth"),
        ("hop limit 1", "too many hops"),
    ] {
        assert_eq!(path(arguments), [format!("ospf1, area 0.0.0.0: {reason}")]);
    }
    let own = show(&mut w, "show te path from 192.0.2.1 to 192.0.2.1");
    assert_eq!(own, ["ospf1, area 0.0.0.0: metric 0, hops 0", "0000 "]);
    let unknown = show(&mut w, "show te path from 192.0.2.1 to 192.0.2.8");
    assert_eq!(unknown, ["ospf1, area 0.0.0.0: router 192.0.2.8 is not known", "0000 "]);

    // One router does not know traffic engineering.
    let mut plain = LsNode::clone(w.topology().node(LsKey::Router(loopback(2).to_ip4().0)).unwrap());
    plain.links.iter_mut().for_each(|l| l.te = None);
    w.put([plain]);
    let command = "show te path from 192.0.2.1 to 192.0.2.4";
    assert_eq!(show(&mut w, command)[..4], short);
    assert_eq!(show(&mut w, &format!("{command} bandwidth 0 kbit priority 0"))[..4], long("metric 25"));
    assert_eq!(
        show(&mut w, "show te path from 192.0.2.2 to 192.0.2.4 bandwidth 0 kbit")[0],
        "ospf1, area 0.0.0.0: no way with links which take reservations"
    );
}

#[test]
fn delay() {
    let mut w = world();
    let lines = show(&mut w, "show te path from 192.0.2.2 to 192.0.2.4 metric delay");
    assert_eq!(lines[0], "ospf1, area 0.0.0.0: delay 250 us, hops 1");
}

#[test]
fn wrong_commands() {
    let mut w = world();
    let mut error = |command: &str| show(&mut w, command).join("\n");
    for (arguments, message) in [
        ("", "FROM"),
        ("from 192.0.2.1", "TO"),
        ("from 192.0.2.1 to 192.0.2.2 metric bgp", "IGP or TE or DELAY"),
        ("from 192.0.2.1 to 192.0.2.2 bandwidth 5", "KBIT or MBIT or GBIT"),
        ("from 192.0.2.1 to 192.0.2.2 priority 8", "Priority must be in range 0-7"),
        ("from 192.0.2.1 to 192.0.2.2 exclude group 1024", "Group must be in range 0-1023"),
        ("from 192.0.2.1 to 192.0.2.2 hop limit 0", "Hop limit must be in range 1-255"),
    ] {
        let text = error(&format!("show te path {arguments}"));
        assert!(text.starts_with("9001 ") && text.contains(message), "{text}");
    }
    let none = "9001 No link states are known. They are collected while some protocol needs them.";
    assert_eq!(error("show te topology sr1"), none);
    assert_eq!(error("show te path from 192.0.2.1 to 192.0.2.4 sr1"), none);
    let area = LsArea { area: 1, ..w.area };
    w.lab.core.ls_remove_area(w.area);
    w.lab.core.ls_begin_area(area);
    assert_eq!(show(&mut w, "show te topology"), ["0000 "], "an area without records");
    w.lab.command("disable sr1");
    assert_eq!(show(&mut w, "show te topology"), [none]);
}

#[test]
fn units_of_bandwidth() {
    let texts =
        [0.0, 1.0, 125.0, 62_500.0, 124_999.0, 125_000.0, 1.5625e8, 1.25e11, f64::INFINITY].map(format_rate);
    let want = [
        "0 kbit",
        "0.008 kbit",
        "1 kbit",
        "500 kbit",
        "999.992 kbit",
        "1 mbit",
        "1.25 gbit",
        "1000 gbit",
        "inf gbit",
    ];
    assert_eq!(texts, want);
    assert_eq!(format_rate(f64::NAN), "NaN kbit");
}
