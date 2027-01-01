//! Networks of daemons with OSPF and segment routing in one process. After every event, the walker of the test
//! network follows labels from each router to each other one, as Linux would forward them.
//!
//! `SEED`, `COUNT` and `ROUNDS` are for longer runs of the random tests, `TRACE=1` prints events and logs.

use bird_core::conf::Reconfig;
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_testkit::kernel::FORWARDER;
use bird_testkit::net::{FaultKind, Net, NodeId, Quality, Random};
use bird_testkit::segments::SEGMENTS;
use bird_testkit::{show_route, Lab};
use std::collections::BTreeSet;

const SR: &ProtoClass = &bird_proto_sr::SR;
const LDP: &ProtoClass = &bird_proto_ldp::LDP;
const OSPF: &ProtoClass = &bird_proto_ospf::OSPF;
const STATIC: &ProtoClass = &bird_proto_static::STATIC;
const PIPE: &ProtoClass = &bird_proto_pipe::PIPE;
const CLASSES: &[&ProtoClass] = &[SR, LDP, OSPF, STATIC, PIPE, &FORWARDER];

fn secs(n: i64) -> Btime {
    Btime::secs(n)
}
fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// LDP beside segment routing, with the same table of paths. The end of a connection to a router which was started again is
/// noticed soon.
const WITH_LDP: &str = "protocol ldp l { ipv4 { table lsp4; }; mpls { table mtab; }; keepalive time 9;
    interface \"l*\" { hello 1; hold 3; }; }";

/// Labels of the global block of a router: they are others everywhere.
fn first_label(n: NodeId) -> u32 {
    16000 + 1000 * (n as u32 + 1)
}
/// What the options of a router in a test can be
#[derive(Clone)]
struct Options {
    /// Inside of the MPLS domain
    ranges: String,
    /// Options of OSPF, and its interfaces before those with a point-to-point link
    ospf: String,
    ifaces: String,
    /// Channel for paths, and other options of protocol `sr`
    channel: String,
    sr: String,
    more: String,
}
impl Options {
    /// Router n has the index n + 1.
    fn new(net: &Net, n: NodeId) -> Options {
        Options {
            ranges: format!("label range srgb {{ start {}; length 1000; }};", first_label(n)),
            ospf: String::new(),
            ifaces: String::new(),
            channel: "table lsp4;".into(),
            sr: format!("prefix sid {}/32 index {};", net.addr(n), n + 1),
            more: "protocol forwarder f { mpls { table mtab; export all; }; }".into(),
        }
    }
    fn text(&self) -> String {
        let Options { ranges, ospf, ifaces, channel, sr, more } = self;
        format!(
            "ipv4 table lsp4; mpls domain all_labels {{ {ranges} }} mpls table mtab;
             protocol ospf v2 o {{ {ospf} ipv4 {{ import all; }}; area 0 {{ interface \"lo\" {{ stub; }};
                 {ifaces} interface \"l*\" {{ type ptp; hello 2; dead 8; }}; }}; }}
             protocol sr s {{ ipv4 {{ {channel} }}; mpls {{ table mtab; }}; {sr} }} {more}"
        )
    }
    /// A link with more than two routers
    fn with_lan(mut self, lan: &str) -> Options {
        self.ifaces = format!("interface \"{lan}\" {{ type broadcast; hello 2; dead 8; wait 4; }};");
        self
    }
    fn with_sr(self, sr: &str) -> Options {
        Options { sr: sr.into(), ..self }
    }
    fn with_more(mut self, more: &str) -> Options {
        self.more += more;
        self
    }
}

fn has_path(net: &Net, from: NodeId, to: NodeId) -> bool {
    net.lab(from).table("lsp4").find_valid(&NetAddr::host(net.addr(to))).is_some()
}
/// What everybody knows, for messages of failed tests
fn state(net: &mut Net, nodes: &[NodeId]) -> String {
    let mut text = net.events();
    for n in nodes {
        for command in
            ["show ospf neighbors", "show sr nodes", "show sr sids", "show sr conflicts", "show route all"]
        {
            text += &format!("\nrouter {n}, {command}:\n{}", net.cli(*n, command));
        }
        text += &net.lab_mut(*n).log().join("\n");
    }
    text
}
/// Wait until every router has a path to all others.
fn wait_for_all(net: &mut Net, nodes: &[NodeId]) {
    for _ in 0..180 {
        if nodes.iter().all(|a| nodes.iter().all(|b| a == b || has_path(net, *a, *b))) {
            return;
        }
        net.run(secs(1));
    }
    panic!("paths are missing\n{}", state(net, nodes));
}
/// All paths lead to the right routers.
fn check_all(net: &mut Net, nodes: &[NodeId]) {
    for (a, b) in nodes.iter().flat_map(|a| nodes.iter().map(move |b| (*a, *b))).filter(|(a, b)| a != b) {
        if let Err(fault) = net.walk_path(a, "lsp4", net.addr(b)) {
            panic!("path from {a} to {b}: {fault:?}\n{}", state(net, nodes));
        }
    }
}
/// While something changes, packets may be lost, but nobody else gets them.
fn check_ends(net: &Net, nodes: &[NodeId]) {
    for (a, b) in nodes.iter().flat_map(|a| nodes.iter().map(move |b| (*a, *b))).filter(|(a, b)| a != b) {
        let fault = net.walk_path(a, "lsp4", net.addr(b)).err();
        if let Some(f) = fault.filter(|f| f.kind == FaultKind::WrongEnd) {
            panic!("path from {a} to {b}: {f}\n{}", net.events());
        }
    }
}
fn status(net: &Net, n: NodeId) -> String {
    let p = net.lab(n).proto("s");
    p.inst.as_ref().expect("it is running").get_status(&net.lab(n).core)
}
/// Labels of protocol `sr`
fn labels(net: &mut Net, n: NodeId) -> Vec<u32> {
    let text = net.cli(n, "show mpls labels");
    let of = |l: &str| l.split_whitespace().next()?.trim_start_matches("1030-").parse().ok();
    text.lines().filter(|l| l.contains(" s   ")).filter_map(of).collect()
}
fn no_bugs(net: &mut Net, n: NodeId, what: &str) {
    let bugs = net.lab_mut(n).log_level(Level::Bug);
    assert!(bugs.is_empty(), "{what}, router {n}: {bugs:?}");
}

/// Routers in a line
struct Chain {
    net: Net,
    nodes: Vec<NodeId>,
}
impl Chain {
    fn new(count: usize) -> Chain {
        Chain::with(count, |o| o)
    }
    /// The usual options are changed for all.
    fn with(count: usize, change: impl Fn(Options) -> Options) -> Chain {
        let mut net = Net::new(1);
        let nodes: Vec<_> = (0..count).map(|_| net.node(CLASSES)).collect();
        for w in nodes.windows(2) {
            net.link(w);
        }
        for n in &nodes {
            let text = change(Options::new(&net, *n)).text();
            net.configure(*n, &text);
        }
        let mut c = Chain { net, nodes };
        c.wait_for_paths();
        c
    }
    fn wait_for_paths(&mut self) {
        wait_for_all(&mut self.net, &self.nodes);
        self.check_paths();
    }
    /// There are paths from everybody to everybody, and they are right.
    fn check_paths(&self) {
        let count = self.nodes.len();
        assert_eq!(self.net.check_paths("lsp4"), count * (count - 1));
    }
    fn usual(&self, i: usize) -> Options {
        Options::new(&self.net, self.nodes[i])
    }
    fn cli(&mut self, i: usize, command: &str) -> String {
        self.net.cli(self.nodes[i], command)
    }
    fn configure(&mut self, i: usize, o: Options) {
        self.net.configure(self.nodes[i], &o.text());
    }
    fn log(&mut self, i: usize) -> Vec<String> {
        self.net.lab_mut(self.nodes[i]).log()
    }
    fn routes(&self, i: usize, table: &str) -> Vec<String> {
        self.net.lab(self.nodes[i]).routes(table)
    }
    /// The path of a router to another one, or nothing
    fn path(&self, from: usize, to: usize) -> String {
        let net = format!("{}/32 ", self.net.addr(self.nodes[to]));
        let route = self.routes(from, "lsp4").into_iter().find(|r| r.starts_with(&net));
        route.map(|r| r[net.len()..].to_string()).unwrap_or_default()
    }
}

/// Routers with other blocks: the labels on the way are those of the next router. All commands.
#[test]
fn chain() {
    let mut c = Chain::new(4);
    // The last but one takes the label off, and the metric is that of OSPF.
    let text = c.cli(0, "show route table lsp4 all");
    let path = text.split("192.0.2.4/32").nth(1).unwrap();
    assert!(path.contains("(155/30)") && path.contains("igp_metric: 30"), "{text}");
    assert!(path.contains("mpls_label: 17004") && path.contains("via 10.0.0.2 on l0 mpls 18004\n"), "{text}");
    assert_eq!(c.path(1, 3), "unicast 10.0.1.3%l1 mpls 19004 [s]");
    assert_eq!(c.path(2, 3), "unicast 10.0.2.4%l2 [s]");

    let text = c.cli(1, "show sr sids 192.0.2.4");
    let lines: Vec<_> = text.lines().map(str::trim).collect();
    let expected = [
        "1051-s:",
        "192.0.2.4/32: label 18004",
        "index 4 from 192.0.2.4",
        "via 10.0.1.3 on l1: label 19004 of 192.0.2.3",
    ];
    assert_eq!(lines[..4], expected);
    let text = c.cli(1, "show sr sids");
    assert!(text.contains("s: 4 networks") && text.contains("192.0.2.2/32: label 18002"), "{text}");
    assert!(text.contains("from 192.0.2.2\n \tends at this router"), "{text}");
    assert!(text.contains("via 10.0.0.1 on l0: implicit null of 192.0.2.1"), "{text}");
    assert!(text.contains("adjacency to 192.0.2.3 via 10.0.1.3 on l1: label 100"), "{text}");
    let text = c.cli(1, "show sr sids 192.0.2.77 s");
    assert!(text.contains("192.0.2.77/32: no label\n \tno router announces a SID"), "{text}");
    let text = c.cli(1, "show sr nodes");
    assert!(text.contains("192.0.2.2       18000-18999   15000-15999       1  this router"), "{text}");
    assert!(text.contains("  neighbor on l1, stack limit 16"), "{text}");
    assert!(text.contains("192.0.2.4       20000-20999   15000-15999       1  stack limit 16"), "{text}");
    assert!(c.cli(1, "show sr conflicts s").contains("No conflicts"));
    let text = c.cli(1, "show mpls labels 18004");
    assert!(text.contains("s                192.0.2.4/32\n \tvia 10.0.1.3 on l1 mpls 19004"), "{text}");
    let text = c.cli(1, "show mpls labels 1000");
    assert!(text.contains("s                adjacency to 192.0.2."), "{text}");
    let text = c.cli(1, "show protocols all s");
    for part in [
        "IGP:                o, area 0.0.0.0",
        "Router ID:          192.0.2.2",
        "Global block:       18000-18999 (srgb), 4 of 1000 used",
        "Local block:        15000-15999 (srlb), 0 of 1000 used",
        "Other labels:       2 of 9000 used",
        "Routers:            4, 4 with segment routing",
        "Prefix SIDs:        4, 0 not used",
        "Adjacencies:        2",
        "2 neighbors",
    ] {
        assert!(text.contains(part), "{part} is missing in {text}");
    }
    let text = c.cli(1, "show mpls path 192.0.2.4 table lsp4");
    assert!(text.contains("path in table lsp4"), "{text}");
    assert!(text.contains("s: 192.0.2.4/32: via 10.0.1.3 on l1: label 19004 of 192.0.2.3"), "{text}");
    // Labels are accepted from links with neighbors, and from ourselves, as long as they are there.
    c.net.run(secs(60));
    let core = &c.net.lab(1).core;
    let mut names: Vec<_> = core.mpls_used_ifaces().map(|(i, _)| i.name.clone()).collect();
    names.sort();
    assert_eq!(names, ["l0", "l1", "lo"]);
}

/// What the last router wants, and prefixes which several routers have
#[test]
fn flags() {
    let mut c = Chain::new(4);
    for (option, last, before) in
        [("php off", " mpls 20004", 1), ("explicit null", " mpls 0", 0), ("php on", "", 0)]
    {
        let sr = format!("prefix sid 192.0.2.4/32 index 4 {{ {option}; }};");
        let o = c.usual(3).with_sr(&sr);
        c.configure(3, o);
        c.net.run(secs(5));
        assert_eq!(c.path(2, 3), format!("unicast 10.0.2.4%l2{last} [s]"));
        c.check_paths();
        let notes = ["no php", "explicit null"].map(|n| c.cli(0, "show sr sids 192.0.2.4").contains(n));
        assert_eq!(notes, [before == 1, last == " mpls 0"]);
    }
    // Both ends have an address, and everybody uses the nearer one.
    let far = "prefix sid 192.0.2.77/32 index 77 { anycast; };";
    for i in [0, 3] {
        let o = c.usual(i);
        c.net.configure(
            i,
            &Options { sr: o.sr.clone() + far, ifaces: "stubnet 192.0.2.77/32;".into(), ..o }.text(),
        );
        let flags = c.net.lab(i).core.if_find_by_name("lo").unwrap().flags.get();
        let own = format!("192.0.2.{}/32", i + 1);
        c.net.lab_mut(i).iface_flags("lo", 1, flags, &[&own, "192.0.2.77/32"]);
    }
    c.net.run(secs(10));
    let route = |i: usize| c.routes(i, "lsp4").into_iter().find(|r| r.starts_with("192.0.2.77/32"));
    assert_eq!(route(1).as_deref(), Some("192.0.2.77/32 unicast 10.0.0.1%l0 [s]"));
    assert_eq!(route(2).as_deref(), Some("192.0.2.77/32 unicast 10.0.2.4%l2 [s]"));
    let text = c.cli(1, "show sr sids 192.0.2.77");
    assert!(text.contains("index 77 from 192.0.2.1\n \tindex 77 from 192.0.2.4\n"), "{text}");
    // OSPFv2 has no flag for that, so only the router itself knows it.
    assert!(c.cli(3, "show sr sids 192.0.2.77").contains("index 77 from 192.0.2.4, anycast\n"));
    assert!(c.cli(1, "show sr conflicts").contains("No conflicts"));
}

/// Failures at random; when all is repaired, everybody has right paths to everybody.
#[test]
fn random_networks() {
    let first = number("SEED", 0);
    for seed in first..first + number("COUNT", 4) {
        let mut net = Net::new(seed);
        let count = 3 + seed as usize % 5;
        let nodes: Vec<_> = (0..count).map(|_| net.node(CLASSES)).collect();
        // A tree and some more links, so there are several equal ways
        for n in 1..count {
            net.link(&[n, (n * 7 + seed as usize) % n]);
        }
        net.link(&[0, 1]);
        net.link(&[count - 1, 0]);
        let lan = net.link(&[count - 1, 1, 0]);
        let lan = net.iface(lan);
        for n in &nodes {
            let flags = ["", "{ php off; }", "{ explicit null; }"][(seed as usize + n) % 3];
            let sr = format!("prefix sid {}/32 index {} {flags};", net.addr(*n), n + 1);
            let text = Options::new(&net, *n).with_sr(&sr).with_lan(&lan).text();
            net.configure(*n, &text);
        }
        for _ in 0..number("ROUNDS", 2) {
            for _ in 0..6 {
                net.random_event();
                for _ in 0..10 {
                    net.run(Btime::millis(500));
                    check_ends(&net, &nodes);
                }
            }
            net.repair();
            wait_for_all(&mut net, &nodes);
            // Everything gets to rest: no old labels and no missing next hops.
            net.run(secs(40));
            check_all(&mut net, &nodes);
            for n in &nodes {
                let adjacencies = net.cli(*n, "show sr sids").matches("adjacency to").count();
                assert_eq!(labels(&mut net, *n).len(), count + adjacencies, "router {n}\n{}", net.events());
                // Each next hop of OSPF is one of the path.
                let hops = |table: &str| net.lab(*n).routes(table).join("\n").matches("10.0.").count();
                assert_eq!(hops("lsp4") + adjacencies, hops("mtab"), "router {n}\n{}", net.events());
                no_bugs(&mut net, *n, &format!("seed {seed}"));
            }
        }
    }
}

/// Other options, commands and failures at random. Whatever was there before, nothing is left of it when all have the
/// usual configuration again.
#[test]
fn random_configurations() {
    let first = number("SEED", 0);
    for seed in first..first + number("COUNT", 4) {
        let mut chance = Random(seed + 1);
        let mut net = Net::new(seed);
        let nodes: Vec<_> = (0..4).map(|_| net.node(CLASSES)).collect();
        for members in [&[0, 1][..], &[1, 2], &[2, 3], &[3, 0], &[0, 1, 2]] {
            net.link(members);
        }
        let usual = |net: &Net, n: NodeId| Options::new(net, n).with_lan("l4").text();
        nodes.iter().for_each(|n| net.configure(*n, &usual(&net, *n)));
        for _ in 0..number("ROUNDS", 40) {
            let n = chance.below(nodes.len());
            match chance.below(8) {
                0 => net.random_event(),
                1 => {
                    let commands = ["disable s", "enable s", "restart s", "reload in s", "restart o"];
                    net.lab_mut(n).command(chance.choose(&commands));
                }
                _ => {
                    let text = random_options(&mut chance, &net, n);
                    net.configure(n, &text);
                }
            }
            net.run(Btime::millis(chance.choose(&[0, 200, 1500, 6000, 40000])));
        }
        net.repair();
        for n in &nodes {
            net.configure(*n, &usual(&net, *n));
            net.lab_mut(*n).command("enable s");
        }
        wait_for_all(&mut net, &nodes);
        // The rest of old blocks and labels
        net.run(secs(70));
        check_all(&mut net, &nodes);
        for n in &nodes {
            let what = format!("seed {seed}, router {n}\n{}", net.events());
            let adjacencies = net.cli(*n, "show sr sids").matches("adjacency to").count();
            assert_eq!(labels(&mut net, *n).len(), 4 + adjacencies, "{what}");
            assert_eq!(net.lab(*n).routes("lsp4").len(), 3, "{what}");
            assert_eq!(net.lab(*n).routes("mtab").len(), 4 + adjacencies, "{what}");
            let ranges = net.cli(*n, "show mpls ranges");
            assert!(ranges.contains(&format!("srgb          {}    1000", first_label(*n))), "{what}{ranges}");
            no_bugs(&mut net, *n, &what);
        }
    }
}
fn random_options(chance: &mut Random, net: &Net, n: NodeId) -> String {
    let usual = Options::new(net, n);
    let start = chance.choose(&[first_label(n), first_label(n), first_label(n) + 5, 16000, 30000]);
    let length = chance.choose(&[1000, 1000, 100, 2000]);
    let dynamic = chance.choose(&["", "", "label range dynamic { start 2000; length 3; };"]);
    let local = chance.choose(&["", "", "label range srlb { start 29000; length 50; };"]);
    let table = chance.choose(&["lsp4", "lsp4", "master4"]);
    let filter = chance.choose(&["", "", "import none;", "export none;", "export all;", "preference 90;"]);
    let index = chance.choose(&[n + 1, n + 1, n + 1, 7, 99]);
    let flags = chance.choose(&["", "php off;", "explicit null;", "anycast;"]);
    let label = if local.is_empty() { 15001 } else { 29001 };
    let iface = chance.choose(&["l0", "l*", "l4", "lo"]);
    let pipe = "protocol pipe p { table lsp4; peer table master4; export all; import none; }";
    let statics = format!(
        "protocol static t {{ mpls {{ table mtab; }}; route mpls {} via \"l0\"; }}",
        first_label(n) + 1
    );
    let more = [String::new(), String::new(), WITH_LDP.into(), pipe.into(), statics];
    let more = more[chance.below(more.len())].clone();
    let o = Options {
        ranges: format!("label range srgb {{ start {start}; length {length}; }}; {dynamic} {local}"),
        channel: format!("table {table}; {filter}"),
        sr: format!(
            "prefix sid {}/32 index {index} {{ {flags} }}; interface \"{iface}\" {{ adjacency sid {label}; }};",
            net.addr(n)
        ),
        ..usual.with_more(&more)
    };
    // Labels below 25000 are not enough for some of the blocks.
    let limit = chance.choose(&["", "", "", "limit 25000;", "limit 0;"]);
    let text = o.with_lan("l4").text().replace("export all; }; }", &format!("export all; }}; {limit} }}"));
    if chance.below(10) == 0 {
        text.replace("protocol sr s {", "protocol sr s { disabled;")
    } else {
        text
    }
}

/// Some routers have LDP, too, and others nothing else than OSPF. Whoever does segment routing has right paths, as far as
/// labels go.
#[test]
fn networks_with_ldp() {
    let first = number("SEED", 0);
    for seed in first..first + number("COUNT", 6) {
        let mut chance = Random(seed + 1);
        let mut net = Net::new(seed);
        let count = 4 + seed as usize % 4;
        let nodes: Vec<_> = (0..count).map(|_| net.node(CLASSES)).collect();
        for n in 1..count {
            net.link(&[n, (n * 7 + seed as usize) % n]);
        }
        net.link(&[count - 1, 0]);
        // Both, both with LDP as the better one, segment routing, LDP, and none of them
        let kinds: Vec<_> = nodes.iter().map(|_| chance.choose(&[0, 0, 1, 2, 2, 3, 4])).collect();
        for n in &nodes {
            let o = Options::new(&net, *n);
            let text = match kinds[*n] {
                0 => {
                    Options { channel: "table lsp4; preference 165;".into(), ..o.with_more(WITH_LDP) }.text()
                }
                1 => o.with_more(WITH_LDP).text(),
                2 => o.text(),
                3 => without_sr(&o.with_more(WITH_LDP).text()),
                _ => without_sr(&o.text()),
            };
            net.configure(*n, &text);
        }
        for _ in 0..2 {
            for _ in 0..4 {
                net.random_event();
                net.run(secs(5));
            }
            net.repair();
            net.run(secs(120));
            for (a, b) in nodes.iter().flat_map(|a| nodes.iter().map(move |b| (*a, *b))) {
                if a == b || kinds[a] == 4 || !has_path(&net, a, b) {
                    continue;
                }
                let Err(fault) = net.walk_path(a, "lsp4", net.addr(b)) else { continue };
                // A next router without a way for a label is not known here, as with LDP (RFC 8660 leaves it to the
                // operator). LDP takes labels off before a router which does not speak it. Its labels and paths are
                // those below 16000. All other mistakes would be ours.
                let last_label =
                    fault.way.rsplit(" -> ").nth(1).and_then(|s| s.split(['[', ' ']).nth(2)?.parse().ok());
                let is_excused = match fault.kind {
                    FaultKind::UnknownLabel(_) => true,
                    FaultKind::WrongEnd => {
                        last_label.is_some_and(|l: u32| l < 16000) || is_of_ldp(&net, a, b)
                    }
                    _ => false,
                };
                let has_gap = kinds.iter().any(|k| *k > 1);
                assert!(
                    is_excused && has_gap,
                    "seed {seed} {kinds:?}, {a} to {b}: {fault}\n{}",
                    state(&mut net, &nodes)
                );
            }
        }
        // With both protocols everywhere, nothing is missing.
        if kinds.iter().all(|k| *k < 2) {
            check_all(&mut net, &nodes);
        }
    }
}
fn is_of_ldp(net: &Net, from: NodeId, to: NodeId) -> bool {
    let start = format!("{}/32 ", net.addr(to));
    net.lab(from).routes("lsp4").iter().find(|r| r.starts_with(&start)).is_some_and(|r| r.ends_with("[l]"))
}
fn without_sr(text: &str) -> String {
    text.replace("protocol sr s {", "protocol sr s { disabled;")
}

/// a - b - c - d, of which only a, b and d do segment routing, but b and c speak LDP: b passes packets for d on with the
/// label of c. For its own packets it has the path of LDP.
#[test]
fn labels_of_ldp() {
    let mut net = Net::new(1);
    let nodes: Vec<_> = (0..4).map(|_| net.node(CLASSES)).collect();
    nodes.windows(2).for_each(|w| _ = net.link(w));
    for n in &nodes {
        let o = Options::new(&net, *n);
        let o = if (1..4).contains(n) { o.with_more(WITH_LDP) } else { o };
        let text = if *n == 2 { without_sr(&o.text()) } else { o.text() };
        net.configure(*n, &text);
    }
    net.run_until("paths", secs(60), |net| has_path(net, 0, 3) && has_path(net, 1, 3));
    net.run(secs(10));
    let entry = |net: &Net| net.lab(1).routes("mtab").into_iter().find(|r| r.starts_with("18004 "));
    let of_ldp = net.lab(1).routes("lsp4").into_iter().find(|r| r.starts_with("192.0.2.4/32")).unwrap();
    assert!(of_ldp.ends_with("[l]"), "{of_ldp}");
    let label = of_ldp.split("mpls ").nth(1).unwrap().split(' ').next().unwrap().to_string();
    assert_eq!(entry(&net), Some(format!("18004 unicast 10.0.1.3%l1 mpls {label} [s]")));
    assert_eq!(net.walk_path(0, "lsp4", net.addr(3)).unwrap(), 4);
    let text = net.cli(1, "show sr sids 192.0.2.4");
    assert!(
        text.contains(&format!("via 10.0.1.3 on l1: label {label} of LDP, for packets with labels")),
        "{text}"
    );
    // Another label of LDP, and none
    net.lab_mut(2).command("restart l");
    net.run(secs(20));
    assert_ne!(entry(&net), Some(format!("18004 unicast 10.0.1.3%l1 mpls {label} [s]")));
    assert_eq!(net.walk_path(0, "lsp4", net.addr(3)).unwrap(), 4);
    net.lab_mut(2).command("disable l");
    net.run(secs(20));
    assert_eq!(entry(&net), None);
    let text = net.cli(1, "show sr sids 192.0.2.4");
    assert!(text.contains("via 10.0.1.3 on l1: 192.0.2.3 does not do segment routing"), "{text}");
    // Protocol sr has begun without LDP, which comes only then.
    net.lab_mut(2).command("enable l");
    let usual = Options::new(&net, 1);
    net.configure(1, &usual.text());
    net.lab_mut(1).command("restart s");
    net.run(secs(20));
    assert_eq!(entry(&net), None);
    net.configure(1, &usual.with_more(WITH_LDP).text());
    net.run_until("a label of LDP", secs(30), |net| entry(net).is_some());
    assert_eq!(net.walk_path(0, "lsp4", net.addr(3)).unwrap(), 4);
}

/// The path is in the table of the IGP, where it is better than the route on which it depends.
#[test]
fn paths_in_the_main_table() {
    let mut net = Net::new(2);
    let [a, b, c] = [(); 3].map(|()| net.node(CLASSES));
    let links = [net.link(&[a, b]), net.link(&[b, c]), net.link(&[a, c])];
    for n in [a, b, c] {
        let text = Options { channel: "table master4;".into(), ..Options::new(&net, n) }.text();
        net.configure(n, &text);
    }
    let nets = |net: &Net, to: NodeId| {
        let routes = net.lab(a).routes("master4");
        routes.into_iter().filter(|r| r.starts_with(&format!("{}/32 ", net.addr(to)))).collect::<Vec<_>>()
    };
    let is_there = |net: &Net| nets(net, c).len() == 2 && nets(net, b).len() == 2;
    net.run_until("paths", secs(60), is_there);
    net.run(secs(5));
    let found = nets(&net, c);
    assert!(found[0].ends_with("10.0.2.3%l2 [s]") && found[1].ends_with("10.0.2.3%l2 [o]"), "{found:?}");
    let changes = |net: &mut Net| {
        let text = net.cli(a, "show protocols all s");
        let updates = text.lines().filter(|l| l.contains("updates:"));
        updates.flat_map(|l| l.split_whitespace().nth(2).and_then(|n| n.parse::<u32>().ok())).sum::<u32>()
    };
    let before = changes(&mut net);
    net.cut(links[2], true);
    net.run_until("the other way", secs(60), |net| {
        nets(net, c).first().is_some_and(|r| r.contains("10.0.0.2%l0 mpls 18003 [s]"))
    });
    net.cut(links[1], true);
    net.run_until("no path", secs(60), |net| nets(net, c).is_empty());
    net.run(secs(20));
    assert!(nets(&net, c).is_empty());
    let count = changes(&mut net) - before;
    assert!(count < 60, "{count} changes");
    net.repair();
    net.run_until("paths again", secs(120), is_there);
}

/// Mistakes of the administrators: who loses, and what is said about it
#[test]
fn conflicts() {
    let mut c = Chain::new(4);
    // The index of the first router, and another one for a network of the third router
    let o = c.usual(3);
    let sr = "prefix sid 192.0.2.4/32 index 1; prefix sid 198.51.100.1/32 index 50; prefix sid 198.51.100.2/32 index 2000;";
    let net_of = |o: &Options| Options {
        ifaces: "stubnet 198.51.100.1/32; stubnet 198.51.100.2/32;".into(),
        ..o.clone()
    };
    let big = "label range srgb { start 20000; length 3000; };";
    c.configure(3, Options { ranges: big.into(), ..net_of(&o).with_sr(sr) });
    let o = c.usual(2);
    let sr = "prefix sid 192.0.2.3/32 index 3; prefix sid 198.51.100.1/32 index 60;";
    c.configure(2, net_of(&o).with_sr(sr));
    for i in [2, 3] {
        let flags = c.net.lab(i).core.if_find_by_name("lo").unwrap().flags.get();
        let own = format!("192.0.2.{}/32", i + 1);
        c.net.lab_mut(i).iface_flags("lo", 1, flags, &[&own, "198.51.100.1/32", "198.51.100.2/32"]);
    }
    c.net.run(secs(40));
    for i in 0..4 {
        assert_eq!(c.path(i, 3), "", "{i}");
        let text = c.cli(i, "show sr conflicts");
        let expected = [
            "198.51.100.1/32: index 60 from 192.0.2.3 is used, not 50 from 192.0.2.4",
            "\tthe lowest router ID counts",
            "index 1: 192.0.2.1/32 has it, not 192.0.2.4/32",
            "\tthe shorter prefix counts, then the lower address (RFC 8660 2.5.1)",
        ];
        assert!(expected.iter().all(|x| text.contains(x)), "{i}: {text}");
        let outside = "198.51.100.2/32: index 2000 from 192.0.2.4 is not used: index 2000 is outside of our global block";
        assert_eq!(text.contains(outside), i < 3, "{i}: {text}");
    }
    let text = c.cli(0, "show sr sids 192.0.2.4");
    assert!(
        text.contains("192.0.2.4/32: no label\n \tindex 1 from 192.0.2.4 is not used: index 1 belongs to"),
        "{text}"
    );
    let text = c.cli(0, "show mpls path 192.0.2.4 table lsp4");
    assert!(text.contains("s: 192.0.2.4/32: its SID is not used: index 1 belongs to 192.0.2.1/32"), "{text}");
    assert!(c.cli(0, "show protocols all s").contains("Prefix SIDs:        7, 3 not used"));
    let log = c.log(1);
    let warnings: Vec<_> = log.iter().filter(|m| m.contains("is not used")).collect();
    assert!(
        !warnings.is_empty() && warnings.iter().all(|m| m.ends_with(", see show sr conflicts")),
        "{log:?}"
    );
    c.net.check_paths("lsp4");
    // Everything is right again.
    for i in [2, 3] {
        let o = c.usual(i);
        c.configure(i, o);
    }
    c.net.run(secs(40));
    c.check_paths();
    assert!(c.cli(0, "show sr conflicts").contains("No conflicts"));
}

/// Other options in a running protocol: what is not concerned stays as it is, which its time of the last change shows.
#[test]
fn reconfiguration() {
    let mut c = Chain::new(3);
    c.net.run(secs(20));
    let entry = |c: &Chain, table: &str, net: &str| {
        let t = c.net.lab(1).table(table);
        let found = t.fib.iter().find(|n| n.addr.to_string() == net).and_then(|n| n.best());
        found.map(|r| (r.lastmod(), show_route(&net_of(net), r)))
    };
    fn net_of(net: &str) -> NetAddr {
        net.parse::<u32>()
            .map_or_else(|_| NetAddr::host(ip(net.trim_end_matches("/32"))), |label| NetAddr::Mpls { label })
    }
    let all = |c: &Chain| {
        let of = |table, nets: &[&str]| nets.iter().map(|n| entry(c, table, n)).collect::<Vec<_>>();
        (
            of("lsp4", &["192.0.2.1/32", "192.0.2.3/32"]),
            of("mtab", &["18001", "18002", "18003", "1000", "1001"]),
        )
    };
    let before = all(&c);
    assert!(before.0.iter().chain(&before.1).all(Option::is_some), "{before:?}");
    let usual = c.usual(1);
    let own = "prefix sid 192.0.2.2/32 index 2;";
    let extend = |by: &str| Options { ranges: format!("{} {by}", usual.ranges), ..usual.clone() };
    for o in [
        Options { ranges: usual.ranges.replace("1000", "3000"), ..usual.clone() },
        usual.clone().with_sr(&format!("{own} prefix sid 198.51.100.1/32 index 9;")),
        usual.clone().with_sr("prefix sid 192.0.2.2/32 index 2 { php off; };"),
        usual.clone().with_sr(&format!("{own} interface \"l7\" {{ adjacency sid 15009; }};")),
        extend("label range srlb { start 40000; length 10; };"),
        extend("label range dynamic { start 1000; length 14000; };"),
        Options { ranges: usual.ranges.replace("18000", "17500").replace("1000", "2000"), ..usual.clone() }
            .clone(),
    ] {
        let is_moved = o.ranges.contains("17500");
        c.configure(1, o);
        for _ in 0..40 {
            c.net.run(secs(1));
            if !is_moved {
                assert_eq!(all(&c), before);
            }
        }
        c.check_paths();
        c.configure(1, usual.clone());
        c.net.run(secs(80));
        if !is_moved {
            assert_eq!(all(&c), before);
        }
        c.check_paths();
    }
    let before = all(&c);
    // One index is another one, and just that label.
    let o = c.usual(2).with_sr("prefix sid 192.0.2.3/32 index 33;");
    c.configure(2, o);
    c.net.run(secs(10));
    let after = all(&c);
    assert_eq!((&after.0[0], &after.1[..2], &after.1[3..]), (&before.0[0], &before.1[..2], &before.1[3..]));
    assert_eq!(after.1[2], None);
    assert!(entry(&c, "mtab", "18033").is_some());
    c.check_paths();
    // A label of an adjacency which is configured for the interface
    c.configure(1, usual.clone().with_sr(&format!("{own} interface \"l1\" {{ adjacency sid 15009; }};")));
    c.net.run(secs(5));
    let now = all(&c);
    assert_eq!((&now.0, &now.1[..2]), (&after.0, &after.1[..2]));
    let text = c.cli(0, "show sr sids");
    assert!(!text.contains("15009"), "{text}");
    let text = c.cli(1, "show sr sids");
    assert!(text.contains("adjacency to 192.0.2.3 via 10.0.1.3 on l1: label 15009, configured"), "{text}");
    // Dynamic labels come from another range, while others keep theirs.
    c.configure(1, extend("label range dynamic { start 50000; length 100; };"));
    c.net.run(secs(5));
    assert_eq!(all(&c).0, now.0);
    let dynamic: Vec<u32> = labels(&mut c.net, 1).into_iter().filter(|l| *l < 16000 || *l >= 50000).collect();
    assert_eq!(dynamic, [50000, 50001]);
    c.check_paths();
    // Entries come back when a filter takes them again.
    let entries = labels(&mut c.net, 1);
    let text = extend("label range dynamic { start 50000; length 100; };").text();
    c.net.configure(
        1,
        &text.replace("mpls { table mtab; }; prefix", "mpls { table mtab; import none; }; prefix"),
    );
    assert!(c.routes(1, "mtab").is_empty() && labels(&mut c.net, 1) == entries);
    c.net.configure(1, &text);
    assert_eq!(c.routes(1, "mtab").len(), entries.len());
    // The preference is applied by a reload, and so is a filter.
    c.configure(
        1,
        Options { channel: "table lsp4; preference 165; import where net != 192.0.2.1/32;".into(), ..usual },
    );
    c.net.run(secs(1));
    assert!(c.cli(1, "show route table lsp4").contains("(165/10)"));
    assert_eq!((c.path(1, 0), c.path(1, 2)), (String::new(), "unicast 10.0.1.3%l1 [s]".into()));
    assert_eq!(c.net.walk_path(0, "lsp4", c.net.addr(2)).unwrap(), 3);
}

/// The global block moves: to other labels, and to the same ones with another meaning. Routers which have heard
/// of it and those which have not are never sent to a wrong place, and paths are missing just in the second case.
#[test]
fn changed_blocks() {
    let mut c = Chain::new(4);
    let block = |start, length| format!("label range srgb {{ start {start}; length {length}; }};");
    for (i, (start, length, has_gap)) in
        [(40000, 1000, false), (40000, 500, false), (39998, 1000, true), (18000, 1000, false)]
            .iter()
            .enumerate()
    {
        c.net.run(secs(40));
        c.log(1);
        let o = Options { ranges: block(*start, *length), ..c.usual(1) };
        c.configure(1, o);
        let mut missing = 0;
        for _ in 0..80 {
            let pairs = (0..4).flat_map(|a| (0..4).map(move |b| (a, b))).filter(|(a, b)| a != b);
            let results = pairs.map(|(a, b)| c.net.walk_path(a, "lsp4", c.net.addr(b)).err().map(|f| f.kind));
            let faults: Vec<_> = results.flatten().collect();
            // Routers behind the next one do not know that it has no way without our labels.
            let is_lost = |k: &FaultKind| matches!(k, FaultKind::NoRoute | FaultKind::UnknownLabel(_));
            assert!(faults.iter().all(is_lost), "{i}: {faults:?}");
            missing += usize::from(!faults.is_empty());
            c.net.run(Btime::millis(500));
        }
        assert_eq!(missing > 0, *has_gap, "{i}: {missing}");
        // For 30 s and the time in which others hear about it
        assert!(missing < 70, "{i}: {missing}");
        let log = c.log(1);
        assert_eq!(
            log.iter().any(|m| m.contains("Labels get another meaning, so none are announced for 30 s")),
            *has_gap
        );
        assert_eq!(c.path(0, 3), format!("unicast 10.0.0.2%l0 mpls {} [s]", start + 4));
        let labels = labels(&mut c.net, 1);
        assert_eq!(labels.len(), 6, "{labels:?}");
    }
    let o = Options { ranges: block(60000, 1000), ..c.usual(1) };
    c.configure(1, o);
    let text = c.cli(1, "show protocols all s");
    assert!(text.contains("Global block:       60000-60999 (srgb), 4 of 1000 used"), "{text}");
    assert!(text.contains("Old blocks:         labels stay for "), "{text}");
}

/// The same change together with a restart. The new instance does not know which labels neighbors still use, so it waits.
#[test]
fn moved_block_and_restart() {
    let restarts: [fn(&mut Chain, Options); 3] = [
        |c, o| c.configure(1, Options { ospf: "router id 192.0.2.99;".into(), ..o }),
        |c, o| c.net.configure(1, &o.text().replace("protocol sr s {", "protocol sr s2 {")),
        |c, o| {
            c.net.lab_mut(1).command("disable s");
            c.configure(1, o);
            c.net.lab_mut(1).command("enable s");
        },
    ];
    for (i, restart) in restarts.into_iter().enumerate() {
        let mut c = Chain::new(5);
        c.net.run(secs(40));
        // Each label gets the meaning of another one.
        let o = Options { ranges: c.usual(1).ranges.replace("18000", "17997"), ..c.usual(1) };
        restart(&mut c, o);
        for step in 0..500 {
            for (a, b) in (0..5).flat_map(|a| (0..5).map(move |b| (a, b))).filter(|(a, b)| a != b) {
                let fault = c.net.walk_path(a, "lsp4", c.net.addr(b)).err();
                let is_lost = |k: &FaultKind| matches!(k, FaultKind::NoRoute | FaultKind::UnknownLabel(_));
                assert!(fault.iter().all(|f| is_lost(&f.kind)), "{i}, step {step}: {}", fault.unwrap());
            }
            c.net.run(Btime::millis(if step < 300 { 10 } else { 200 }));
        }
        assert!(c.log(1).iter().any(|m| m.ends_with(" of range srgb was used just now")), "{i}");
        c.wait_for_paths();
        assert_eq!(c.path(0, 2), "unicast 10.0.0.2%l0 mpls 18000 [s]");
    }
}

/// Without a loopback, there is no way for packets which end here. It comes later, as in a new network namespace.
#[test]
fn late_loopback() {
    let mut c = Chain::new(2);
    let flags = |c: &Chain, name| c.net.lab(0).core.if_find_by_name(name).unwrap().flags.get();
    let (up, link) = (flags(&c, "lo"), flags(&c, "l0"));
    let down = up - (IfFlags::UP | IfFlags::ADMIN_UP | IfFlags::LINK_UP);
    c.log(0);
    c.net.lab_mut(0).iface_flags("lo", 1, down, &[]);
    c.net.lab_mut(0).iface_flags("x9", 99, link, &["192.0.2.1/32"]);
    let o = Options { ifaces: "interface \"x9\" { stub; };".into(), ..c.usual(0) };
    c.configure(0, o);
    c.net.run(secs(10));
    let entry = |c: &Chain| c.routes(0, "mtab").into_iter().find(|r| r.starts_with("17001 "));
    let warning = "s: Packets with label 17001 are lost, as no loopback is up";
    assert_eq!((entry(&c), c.log(0).iter().filter(|m| *m == warning).count()), (None, 1));
    let is_used = |c: &Chain| c.net.lab(0).core.mpls_used_ifaces().any(|(i, _)| *i.name == *"lo");
    assert!(!is_used(&c));
    c.net.lab_mut(0).iface_flags("lo", 1, up, &[]);
    c.net.run(secs(1));
    assert_eq!(entry(&c).as_deref(), Some("17001 unicast %lo [s]"));
    assert!(is_used(&c));
}

/// Labels of the new block belong to somebody else, who gives them back.
#[test]
fn blocks_of_others() {
    let mut c = Chain::new(3);
    let dynamic = |start: u32| format!("label range dynamic {{ start {start}; length 5000; }};");
    let ranges = |c: &Chain, start: u32, dynamic: &str| {
        format!("{dynamic} {}", c.usual(1).ranges.replace("18000", &start.to_string()))
    };
    let before = Options { ranges: ranges(&c, 18000, &dynamic(20000)), ..c.usual(1).with_more(WITH_LDP) };
    c.configure(1, before.clone());
    c.net.run(secs(20));
    assert!(c.cli(1, "show mpls labels").contains("20002 "));
    c.log(1);
    // LDP starts again, and its old labels rest. Ours for adjacencies are taken from the other range at once.
    let after = Options { ranges: ranges(&c, 20000, &dynamic(30000)), ..before.clone() };
    c.configure(1, after.clone());
    let log = c.log(1);
    let is_told =
        |m: &&String| m.contains("of range srgb") && m.contains("so our blocks stay as they were until then");
    // Each reason once: LDP uses the labels at first. When it has ended, they rest.
    let told: Vec<_> = log.iter().filter(is_told).collect();
    let reasons: BTreeSet<_> = told.iter().collect();
    assert!(told[0].contains(" is still used by l") && reasons.len() == told.len(), "{log:?}");
    let text = c.cli(1, "show protocols all s");
    assert!(text.contains("Global block:       18000-18999 (srgb)"), "{text}");
    assert!(text.contains("New blocks:         waiting, Label 200"), "{text}");
    c.check_paths();
    c.net.run_until("the new block", secs(60), |net| {
        net.lab(0).routes("lsp4").iter().any(|r| r.contains("mpls 20003"))
    });
    c.check_paths();
    c.net.run(secs(40));
    assert!(labels(&mut c.net, 1).iter().all(|l| *l > 20000), "{:?}", labels(&mut c.net, 1));
    // The same for a protocol which begins only then. While our labels of the block rest, LDP takes none of them, so
    // it has to begin again after that.
    c.configure(1, before);
    c.net.run(secs(20));
    let of_ldp = |c: &mut Chain| {
        let text = c.cli(1, "show mpls labels");
        let rows = text.lines().filter(|m| m.contains(" l "));
        let label = |m: &str| m.trim_start_matches("1030-").split_whitespace().next()?.parse::<u32>().ok();
        rows.filter_map(label).collect::<Vec<_>>()
    };
    assert!(of_ldp(&mut c).iter().all(|l| *l >= 21000), "{:?}", of_ldp(&mut c));
    c.net.run(secs(60));
    c.net.lab_mut(1).command("restart l");
    c.net.run(secs(20));
    assert!(of_ldp(&mut c).iter().all(|l| *l < 21000), "{:?}", of_ldp(&mut c));
    c.net.lab_mut(1).command("disable s");
    c.net.run(secs(1));
    c.log(1);
    c.configure(1, after);
    c.net.lab_mut(1).command("enable s");
    let waiting = status(&c.net, 1);
    assert!(waiting.starts_with("Label 200") && waiting.contains(" of range srgb "), "{waiting}");
    assert!(c.cli(1, "show protocols").contains(&waiting));
    c.net.run_until("the block", secs(60), |net| has_path(net, 0, 2) && has_path(net, 1, 0));
    c.net.run(secs(5));
    c.check_paths();
}

/// A block is free for another instance when the first one does not need it any more.
#[test]
fn returned_blocks() {
    let mut c = Chain::new(2);
    let ranges = "label range g5 { start 30000; length 100; }; label range l5 { start 31000; length 100; };";
    let usual = c.usual(1);
    let o = Options { ranges: format!("{} {ranges}", usual.ranges), ..usual };
    let first = o.clone().with_sr(&format!("{} global block g5; local block l5;", o.sr));
    c.configure(1, first);
    c.net.run(secs(40));
    assert_eq!(c.path(0, 1), "unicast 10.0.0.2%l0 [s]");
    assert!(c.cli(0, "show sr nodes").contains("192.0.2.2       30000-30099   31000-31099"));
    let second = "ipv4 table igp5; protocol ospf v2 o5 { ipv4 { table igp5; }; area 0 { interface \"none\"; }; }
        protocol sr s5 { igp o5; ipv4 { table lsp4; igp table igp5; }; mpls { table mtab; }; global block g5; local block l5; }";
    let o = o.with_more(second);
    let sr = format!("igp o; {}", o.sr);
    c.configure(1, o.with_sr(&sr));
    let state = |c: &Chain| (c.net.lab(1).state("s"), c.net.lab(1).state("s5"));
    assert_eq!(state(&c), ("up", "start"));
    assert!(c.cli(1, "show protocols s5").contains("Label range g5 is used by s"));
    c.net.run(secs(80));
    assert_eq!(state(&c), ("up", "up"));
}

/// Two instances exchange their blocks. Each of them keeps its own until it can have the other one, so the log tells the
/// administrator what to do.
#[test]
fn exchanged_blocks() {
    let mut c = Chain::new(2);
    let config = |c: &Chain, of_s: &str, of_s5: &str| {
        let more = format!(
            "ipv4 table igp5; protocol ospf v2 o5 {{ ipv4 {{ table igp5; }}; area 0 {{ interface \"none\"; }}; }}
             protocol sr s5 {{ igp o5; ipv4 {{ table lsp4; igp table igp5; }}; mpls {{ table mtab; }};
               global block {of_s5}; local block l5; }}"
        );
        let o = c.usual(1).with_more(&more);
        let sr = format!("igp o; {} global block {of_s};", o.sr);
        let ranges =
            "label range ga { start 30000; length 100; }; label range gb { start 31000; length 100; };
            label range l5 { start 32000; length 100; };";
        Options { ranges: format!("{} {ranges}", o.ranges), ..o.with_sr(&sr) }
    };
    let o = config(&c, "ga", "gb");
    c.configure(1, o);
    c.net.run(secs(80));
    assert!(c.cli(0, "show sr nodes").contains("30000-30099"));
    c.log(1);
    let o = config(&c, "gb", "ga");
    c.configure(1, o);
    c.net.run(secs(80));
    let message = "s: Label range gb is used by s5, which waits for one of ours: restart one of them, so our blocks stay as they were \
                   until then";
    let log = c.log(1);
    assert_eq!(log.iter().filter(|m| *m == message).count(), 1, "{log:?}");
    c.net.lab_mut(1).command("restart s5");
    c.net.run(secs(80));
    assert!(c.cli(0, "show sr nodes").contains("31000-31099"));
    assert_eq!((c.net.lab(1).state("s"), c.net.lab(1).state("s5")), ("up", "up"));
    c.check_paths();
}

/// An instance gets one of its blocks and has to wait for the other one. It does not keep the first one meanwhile, so
/// another instance can have that.
#[test]
fn block_of_a_waiting_instance() {
    let mut c = Chain::new(2);
    let config = |c: &Chain, ranges: &str, of_s: &str, of_s5: &str| {
        let more = format!(
            "{WITH_LDP} ipv4 table igp5; protocol ospf v2 o5 {{ ipv4 {{ table igp5; }}; area 0 {{ interface \"none\"; }}; }}
             protocol sr s5 {{ igp o5; ipv4 {{ table lsp4; igp table igp5; }}; mpls {{ table mtab; }}; {of_s5} }}"
        );
        let o = c.usual(1).with_more(&more);
        let sr = format!("igp o; {} {of_s}", o.sr);
        Options { ranges: format!("{} {ranges}", o.ranges), ..o.with_sr(&sr) }
    };
    let blocks = |dynamic: u32| {
        format!(
            "label range dynamic {{ start {dynamic}; length 100; }}; label range g5 {{ start 50000; length 100; }};
             label range g6 {{ start 60000; length 100; }}; label range l5 {{ start {}; length 100; }};",
            if dynamic == 30000 { 40000 } else { 30000 }
        )
    };
    let o = config(&c, &blocks(30000), "", "global block g5; local block l5;");
    c.configure(1, o);
    c.net.run(secs(20));
    assert_eq!(c.net.lab(1).state("s5"), "up");
    // LDP had labels of the new local block until now.
    let o = config(&c, &blocks(40000), "", "global block g5; local block l5; description \"again\";");
    c.configure(1, o);
    c.net.lab_mut(1).command("restart s5");
    c.net.run(secs(1));
    let text = c.cli(1, "show protocols s5");
    assert!(text.contains("start") && text.contains(" of range l5 "), "{text}");
    let o = config(&c, &blocks(40000), "global block g5;", "global block g6; local block l5;");
    c.configure(1, o);
    c.net.run(secs(1));
    assert!(c.cli(1, "show protocols all s").contains("Global block:       50000-50099 (g5)"));
    assert_eq!(c.net.lab(1).state("s5"), "start");
}

/// The block changes twice in a short time while no label is used, so the domain does not know the labels before the
/// first change any more. Entries for them come when they are ours again.
#[test]
fn two_changes_at_once() {
    let mut c = Chain::new(3);
    let options = |c: &Chain, start: u32, export: &str| {
        let ranges = format!("label range srgb {{ start {start}; length 1000; }};");
        Options { ranges, channel: format!("table lsp4; {export}"), ..c.usual(1).with_sr("") }
    };
    for (start, export) in [(30000, "export none;"), (20000, "export none;"), (20000, "")] {
        let o = options(&c, start, export);
        c.configure(1, o);
        c.net.run(if start == 30000 { secs(80) } else { secs(1) });
    }
    // Labels of the first block are somewhere else for all we know.
    let entries = |c: &Chain| {
        let labels = c.routes(1, "mtab").into_iter().filter_map(|r| r.split(' ').next()?.parse().ok());
        let mut labels: Vec<u32> = labels.filter(|l| *l >= 16000).collect();
        labels.sort_unstable();
        labels
    };
    assert_eq!(entries(&c), [20001, 20003]);
    let o = options(&c, 30000, "");
    c.configure(1, o);
    c.net.run(secs(80));
    assert_eq!(entries(&c), [30001, 30003]);
}

/// Two next hops, of which one has a label of segment routing and the other one a label of LDP. The path of LDP is not
/// the best one, but its label is needed for packets which come with a label.
#[test]
fn next_hops_of_two_kinds() {
    let mut net = Net::new(1);
    let nodes: Vec<_> = (0..4).map(|_| net.node(CLASSES)).collect();
    for members in [[0, 1], [1, 3], [0, 2], [2, 3]] {
        net.link(&members);
    }
    for n in &nodes {
        let o = Options { channel: "table lsp4; preference 165;".into(), ..Options::new(&net, *n) };
        let text = match n {
            1 => o.text(),
            2 => without_sr(&o.with_more(WITH_LDP).text()),
            _ => o.with_more(WITH_LDP).text(),
        };
        net.configure(*n, &text);
    }
    net.run(secs(40));
    let entry = |net: &Net| net.lab(0).routes("mtab").into_iter().find(|r| r.starts_with("17004 ")).unwrap();
    let path =
        |net: &Net| net.lab(0).routes("lsp4").into_iter().find(|r| r.starts_with("192.0.2.4/32")).unwrap();
    assert_eq!(path(&net), "192.0.2.4/32 unicast 10.0.0.2%l0 mpls 18004 [s]");
    let label = |net: &Net| {
        let (first, second) =
            entry(net).split_once("10.0.2.3%l2 mpls ").map(|(a, b)| (a.to_string(), b.to_string())).unwrap();
        assert!(first.contains("10.0.0.2%l0 mpls 18004"), "{first}");
        second.split(' ').next().unwrap().parse::<u32>().unwrap()
    };
    let before = label(&net);
    net.lab_mut(2).command("restart l");
    net.run(secs(20));
    assert!(before < 16000 && label(&net) != before, "{before}");
    assert_eq!(net.walk(0, &[17004], net.addr(3)), Ok(3));
    // Both next hops have labels of LDP only, each its own one.
    let o = Options::new(&net, 1).with_more(WITH_LDP);
    net.configure(1, &without_sr(&o.text()));
    net.lab_mut(2).command("restart l");
    net.run(secs(40));
    let hops = |route: String| {
        let mut parts: Vec<_> = route.split(' ').map(|w| w.trim_matches(',').to_string()).collect();
        parts.retain(|w| w.contains('%') || w.parse::<u32>().is_ok_and(|l| l < 16000));
        parts
    };
    let (of_entry, of_path) = (hops(entry(&net)), hops(path(&net)));
    assert!(of_entry.len() == 4 && of_entry[1] != of_entry[3], "{of_entry:?}");
    assert_eq!((of_entry, path(&net).ends_with("[l]")), (of_path, true));
    assert_eq!(net.walk(0, &[17004], net.addr(3)), Ok(3));
}

/// Routes with labels of others and those which drop packets are not followed, however good they are.
#[test]
fn followed_routes() {
    let mut c = Chain::new(3);
    let statics = |route: &str| format!(" protocol static t {{ ipv4; route 192.0.2.3/32 {route}; }}");
    let path = c.path(0, 2);
    let o = c.usual(0).with_more(&statics("via 10.0.0.2 mpls 77"));
    c.configure(0, o);
    assert_eq!(c.path(0, 2), path);
    assert!(c.cli(0, "show route table lsp4").contains("(155/20)"));
    let o = c.usual(0).with_more(&statics("blackhole"));
    c.configure(0, o);
    assert_eq!(c.path(0, 2), "");
    let o = c.usual(0).with_more(&statics("via 10.0.0.2"));
    c.configure(0, o);
    assert_eq!(c.path(0, 2), path);
    // Addresses in a VRF, and on an interface which is down, do not make a path end here.
    let flags = c.net.lab(0).core.if_find_by_name("l0").unwrap().flags.get();
    let down = flags - (IfFlags::UP | IfFlags::ADMIN_UP | IfFlags::LINK_UP);
    for (name, index, flags) in [("red", 90, flags | IfFlags::VRF), ("x9", 99, down)] {
        c.net.lab_mut(0).iface_flags(name, index, flags, &["192.0.2.3/32"]);
        c.net.run(secs(1));
        assert_eq!(c.path(0, 2), path, "{name}");
    }
}

/// The kernel does not take labels, or not enough of them. Nobody hears of our SIDs before it does.
#[test]
fn limits_of_the_kernel() {
    let mut c = Chain::new(3);
    let with_limit = |c: &Chain, limit: u32| {
        let o = c.usual(1);
        Options {
            more: format!("protocol forwarder f {{ mpls {{ table mtab; export all; }}; limit {limit}; }}"),
            ..o
        }
    };
    let set = |c: &mut Chain, limit: u32| {
        let o = with_limit(c, limit);
        c.configure(1, o);
        c.net.run(secs(10));
        (c.net.lab(1).state("s"), status(&c.net, 1), has_path(&c.net, 0, 1), c.log(1))
    };
    let (state, text, has_path, _) = set(&mut c, 0);
    assert_eq!((state, text.as_str(), has_path), ("start", "Kernel has no MPLS", false));
    assert!(c.routes(1, "mtab").is_empty() && c.routes(1, "lsp4").is_empty());
    assert!(!c.cli(0, "show sr sids").contains("192.0.2.2/32"));
    assert!(c.cli(0, "show sr nodes").contains("neighbor on l0, no segment routing"));
    let (state, text, has_path, log) = set(&mut c, 10000);
    assert_eq!((state, text.as_str(), has_path), ("start", "Kernel accepts only labels below 10000", false));
    let why = "s: Kernel accepts only labels below 10000. Protocol kernel has logged the command";
    assert_eq!(log.iter().filter(|m| *m == why).count(), 1, "{log:?}");
    assert_eq!(c.net.lab(1).core.mpls_needed_labels(), 19000);
    let (state, text, has_path, _) = set(&mut c, 19000);
    assert_eq!((state, text.as_str(), has_path), ("up", "2 neighbors", true));
    c.check_paths();
    // The block moves beyond the limit, so the old one stays until the kernel takes the new labels.
    let moved = |c: &Chain, limit: u32| {
        let far = " label range far { start 40000; length 1000; };";
        let sr = "global block far; prefix sid 192.0.2.2/32 index 2 { php off; };";
        let o = with_limit(c, limit).with_sr(sr);
        Options { ranges: o.ranges + far, ..o }
    };
    let o = moved(&c, 19000);
    c.configure(1, o);
    c.net.run(secs(40));
    let why = "s: Kernel accepts only labels below 19000, so our blocks stay as they were until then. \
               Protocol kernel has logged the command";
    let log = c.log(1);
    assert_eq!(log.iter().filter(|m| *m == why).count(), 1, "{log:?}");
    assert_eq!(c.net.lab(1).core.mpls_needed_labels(), 41000);
    let text = c.cli(1, "show protocols all s");
    assert!(text.contains("New blocks:         waiting, Kernel accepts only labels below 19000"), "{text}");
    assert!(text.contains("Global block:       18000-18999 (srgb), 3 of 1000 used"), "{text}");
    // Other options do not wait for that.
    let paths = |c: &Chain| [1, 2].map(|i| c.path(0, i));
    let of_block = |start: u32| [2, 3].map(|i| format!("unicast 10.0.0.2%l0 mpls {} [s]", start + i));
    assert_eq!(paths(&c), of_block(18000));
    c.check_paths();
    let o = moved(&c, 41000);
    c.configure(1, o);
    c.net.run(secs(5));
    assert_eq!(paths(&c), of_block(40000));
    c.check_paths();
    set(&mut c, 19000);
    c.net.run(secs(40));
    c.check_paths();
    // It waits for the kernel with a high block, and then the configuration has a lower one.
    c.net.lab_mut(1).command("disable s");
    let high = moved(&c, 19000);
    c.configure(1, high);
    c.net.lab_mut(1).command("enable s");
    c.net.run(secs(5));
    assert_eq!(status(&c.net, 1), "Kernel accepts only labels below 19000");
    set(&mut c, 19000);
    c.net.run(secs(30));
    c.check_paths();
    // An interface or an option changes while it waits.
    set(&mut c, 0);
    let o = with_limit(&c, 0);
    c.configure(1, o.with_sr("prefix sid 192.0.2.2/32 index 22;"));
    c.net.cut(0, true);
    c.net.run(secs(1));
    c.net.cut(0, false);
    c.net.run(secs(20));
    assert_eq!(c.net.lab(1).state("s"), "start");
    let o = with_limit(&c, 1 << 20);
    c.configure(1, o.with_sr("prefix sid 192.0.2.2/32 index 22;"));
    c.net.run(secs(10));
    c.check_paths();
    assert_eq!(c.path(2, 1), "unicast 10.0.1.2%l1 [s]");
    assert!(c.cli(2, "show sr sids 192.0.2.2").contains("index 22 from 192.0.2.2"));
}

/// It turns out when we need labels that the kernel does not accept them, although protocol `kernel` may change its
/// settings, as in a container. Nobody hears of a block before that.
#[test]
fn settings_cannot_be_changed() {
    let mut c = Chain::new(3);
    let text = |c: &Chain, limit: &str, start: u32| {
        let more = format!("protocol forwarder f {{ mpls {{ table mtab; export all; }}; limit {limit}; }}");
        let ranges = format!("label range srgb {{ start {start}; length 1000; }};");
        Options { more, ranges, ..c.usual(1) }
    };
    let igp = c.net.lab(1).proto("o").id;
    let wish = |c: &Chain| c.net.lab(1).core.ls_wish(igp).map(|w| w.caps.global.to_string());
    let refusals = |log: &[String]| {
        let (start, end) =
            ("s: Kernel accepts only labels below ", ". Protocol kernel has logged the command");
        log.iter().filter(|m| m.starts_with(start) && m.ends_with(end)).count()
    };
    // At the beginning
    c.configure(1, text(&c, "0", 18000));
    c.net.run(secs(40));
    for (present, why) in [(0, "Kernel has no MPLS"), (10000, "Kernel accepts only labels below 10000")] {
        c.log(1);
        c.configure(1, text(&c, &format!("1000000; read only {present}"), 18000));
        for _ in 0..50 {
            c.net.run(Btime::millis(100));
            assert_eq!((c.net.lab(1).state("s"), status(&c.net, 1).as_str(), wish(&c)), ("start", why, None));
        }
        assert_eq!(refusals(&c.log(1)), usize::from(present > 0), "limit {present}");
    }
    c.configure(1, text(&c, "19000", 18000));
    c.wait_for_paths();
    c.net.run(secs(5));
    // Another block. Everybody goes on with the old one, until the administrator has entered the command.
    c.log(1);
    c.configure(1, text(&c, "1000000; read only 19000", 40000));
    for _ in 0..100 {
        c.net.run(Btime::millis(100));
        assert_eq!((c.net.lab(1).state("s"), wish(&c)), ("up", Some("18000-18999".into())));
        c.check_paths();
    }
    let log = c.log(1);
    assert!(
        refusals(&log) == 1 && log.iter().any(|m| m.contains("so our blocks stay as they were")),
        "{log:?}"
    );
    c.configure(1, text(&c, "41000", 40000));
    c.net.run(secs(40));
    assert_eq!(wish(&c), Some("40000-40999".into()));
    c.check_paths();
}

/// The kernel accepts the blocks, but not all labels of adjacencies. These get lower ones or none, and the rest works.
#[test]
fn labels_of_adjacencies_beyond_the_limit() {
    let mut c = Chain::new(3);
    let text = |c: &Chain, limit: u32| {
        let more = format!("protocol forwarder f {{ mpls {{ table mtab; export all; }}; limit {limit}; }}");
        let ranges = format!("{} label range dynamic {{ start 30000; length 100; }};", c.usual(1).ranges);
        Options { more, ranges, ..c.usual(1) }
    };
    let adjacencies = |c: &mut Chain| {
        let labels = labels(&mut c.net, 1).into_iter().filter(|l| *l >= 30000);
        let used: BTreeSet<_> = labels.collect();
        let entries = c.routes(1, "mtab").into_iter().filter(|r| r.starts_with("300")).count();
        (used.into_iter().collect::<Vec<_>>(), entries)
    };
    c.configure(1, text(&c, 1 << 20));
    c.net.run(secs(40));
    assert_eq!(adjacencies(&mut c), (vec![30000, 30001], 2));
    c.log(1);
    // Others get no label which the kernel would drop.
    c.configure(1, text(&c, 30001));
    c.net.run(secs(70));
    assert_eq!(adjacencies(&mut c), (vec![30000], 1));
    let why = "s: Kernel accepts only labels below 30001, some adjacencies have none. Protocol kernel has logged the command";
    let log = c.log(1);
    assert!(
        log.iter().filter(|m| *m == why).count() == 1 && !log.iter().any(|m| m.contains("our labels")),
        "{log:?}"
    );
    assert!(c.cli(1, "show sr sids").contains("no label, there is no free one"));
    c.check_paths();
    c.configure(1, text(&c, 1 << 20));
    c.net.run(secs(70));
    assert_eq!(adjacencies(&mut c).1, 2);
}

/// A restart of protocol `kernel`, or another name for it, is no news: who waits goes on waiting, and who is up says
/// nothing.
#[test]
fn restarts_of_the_kernel() {
    let mut c = Chain::new(3);
    let text = |c: &Chain, limit: u32, name: &str| {
        let more =
            format!("protocol forwarder {name} {{ mpls {{ table mtab; export all; }}; limit {limit}; }}");
        Options { more, ..c.usual(1) }
    };
    for (limit, is_up) in [(19000, true), (18999, false), (0, false)] {
        c.configure(1, text(&c, limit, "f"));
        c.net.run(secs(20));
        for change in ["restart", "f2", "f", "interface"] {
            c.log(1);
            if change.starts_with('f') {
                c.configure(1, text(&c, limit, change));
            } else {
                c.net.lab_mut(1).command("restart f");
            }
            if change == "interface" {
                // Something else changes in this moment.
                c.net.lab_mut(1).cli("restart f");
                let flags = c.net.lab(1).core.if_find_by_name("l0").unwrap().flags.get();
                c.net.lab_mut(1).iface_flags("l0", 2, flags, &["10.0.0.2/24", "10.7.0.1/24"]);
            }
            for _ in 0..50 {
                c.net.run(Btime::millis(100));
                assert_eq!(c.net.lab(1).state("s") == "up", is_up, "limit {limit}, {change}");
                assert_eq!(has_path(&c.net, 0, 2), is_up, "limit {limit}, {change}");
            }
            let log: Vec<_> = c.log(1).into_iter().filter(|l| l.starts_with("s: ")).collect();
            assert!(log.is_empty(), "limit {limit}, {change}: {log:?}");
        }
    }
    // Nobody can answer any more.
    let o = Options { more: String::new(), ..c.usual(1) };
    c.configure(1, o);
    c.wait_for_paths();
}

/// Log what the IGP is asked to announce, from now on.
fn log_wishes(c: &mut Chain, i: usize) {
    let igp = c.net.lab(i).proto("o").id;
    c.net.lab_mut(i).run(|core| {
        let hook = move |core: &mut Core| {
            let count = core.ls_wish(igp).map(|w| w.prefixes.len());
            log_info!("wish: {count:?}");
        };
        core.ls_watch_wishes(igp, Rc::new(hook));
    });
    c.log(i);
}
/// The log before the first wish with so many prefixes
fn before_wish(log: &[String], prefixes: usize) -> &[String] {
    let wish = format!("wish: Some({prefixes})");
    &log[..log.iter().position(|m| *m == wish).unwrap_or_else(|| panic!("no {wish} in {log:?}"))]
}

/// Everybody uses our labels as soon as they are announced, so their entries are in the kernel before.
#[test]
fn entries_come_before_announcements() {
    let pipe = "protocol pipe p { table lsp4; peer table master4; export all; import none; }";
    for (table, more) in [("lsp4", ""), ("master4", ""), ("lsp4", pipe)] {
        let mut c = Chain::new(2);
        c.net.run(secs(10));
        log_wishes(&mut c, 0);
        let o = c.usual(0);
        let nets: Vec<u8> = (1..=50).collect();
        let sids: String =
            nets.iter().map(|i| format!("prefix sid 198.51.100.{i}/32 index {}; ", 100 + i)).collect();
        let stubs: String = nets.iter().map(|i| format!("stubnet 198.51.100.{i}/32; ")).collect();
        let o = Options {
            channel: format!("table {table};"),
            ifaces: stubs,
            sr: o.sr.clone() + &sids,
            ..o.with_more(more)
        };
        c.configure(0, o);
        let flags = c.net.lab(0).core.if_find_by_name("lo").unwrap().flags.get();
        let own: Vec<String> =
            nets.iter().map(|i| format!("198.51.100.{i}/32")).chain(["192.0.2.1/32".into()]).collect();
        c.net.lab_mut(0).iface_flags("lo", 1, flags, &own.iter().map(String::as_str).collect::<Vec<_>>());
        c.net.run_until("paths", secs(30), |net| net.lab(1).routes("lsp4").len() == 51);
        let log = c.log(0);
        let before = before_wish(&log, 51);
        for i in &nets {
            let entry = format!("installed label {}", 17100 + u32::from(*i));
            assert!(before.contains(&entry), "{table}: {entry} comes later: {log:?}");
        }
    }
    // After a start, nobody hears of our block before we know what to do with labels of others.
    let mut c = Chain::new(3);
    let statics: String =
        (0..2000).map(|i| format!("route 11.0.{}.{}/32 blackhole; ", i >> 8, i & 255)).collect();
    let o = c.usual(1).with_more(&format!(" protocol static t {{ ipv4; {statics} }}"));
    c.configure(1, o);
    c.net.lab_mut(1).command("disable s");
    log_wishes(&mut c, 1);
    c.net.lab_mut(1).command("enable s");
    // The IGP makes its records in a short time.
    c.net.run(Btime::millis(300));
    let log = c.log(1);
    for label in [18001, 18002, 18003] {
        let entry = format!("installed label {label}");
        assert!(before_wish(&log, 1).contains(&entry), "{entry} comes later: {log:?}");
    }
}

/// The IGP restarts, and comes back with another router ID. The protocol stays.
#[test]
fn restarts_of_the_igp() {
    let mut c = Chain::new(3);
    c.log(1);
    c.net.lab_mut(1).command("restart o");
    c.net.run_until("the end", secs(20), |net| !has_path(net, 1, 0));
    c.wait_for_paths();
    c.net.lab_mut(1).command("disable o");
    c.net.run(secs(20));
    assert_eq!(status(&c.net, 1), "Waiting for o");
    // Our own SID is still there, but nobody else is known.
    assert_eq!(labels(&mut c.net, 1), [18002]);
    assert!(c.routes(1, "lsp4").is_empty());
    let text = c.cli(1, "show protocols all s");
    assert!(
        text.contains("IGP:                o\n") && text.contains("Routers:            1, 1 with"),
        "{text}"
    );
    c.net.lab_mut(1).command("enable o");
    c.wait_for_paths();
    // The interface accepts labels again, and that does not end.
    let used = |c: &Chain| c.net.lab(1).core.mpls_used_ifaces().count();
    assert_eq!(used(&c), 3);
    c.net.run(secs(60));
    assert_eq!(used(&c), 3);
    c.net.lab_mut(1).command("restart o");
    c.wait_for_paths();
    c.net.run(secs(60));
    assert_eq!(used(&c), 3);
    // The interface is made anew with the same number.
    let index = c.net.lab(1).core.if_find_by_name("l1").unwrap().index.get();
    c.net.lab_mut(1).iface_delete("l1");
    c.net.cut(1, true);
    c.net.cut(1, false);
    c.wait_for_paths();
    let i = c.net.lab(1).core.if_find_by_name("l1").unwrap();
    assert_eq!(i.index.get(), index);
    assert!(c.net.lab(1).core.mpls_used_ifaces().any(|(used, _)| Rc::ptr_eq(used, &i)));
    c.net.run(secs(60));
    assert_eq!(used(&c), 3);
    // It stops to do that some time after the neighbor is lost.
    c.net.cut(1, true);
    c.net.run(secs(20));
    assert_eq!(used(&c), 3);
    c.net.run(secs(20));
    assert_eq!(used(&c), 2);
    c.net.cut(1, false);
    c.wait_for_paths();
    assert!(!c.log(1).iter().any(|m| m.contains("protocol s")));

    // SIDs belong to the router ID of the IGP.
    let o = c.usual(1);
    c.configure(1, Options { ospf: "router id 192.0.2.99;".into(), ..o });
    c.net.run(secs(80));
    c.check_paths();
    assert!(c.cli(0, "show sr sids 192.0.2.2").contains("index 2 from 192.0.2.99\n"));
    assert!(c
        .cli(1, "show sr nodes")
        .contains("192.0.2.99      18000-18999   15000-15999       1  this router"));
}

/// While the protocol starts again, others hear nothing of it: an LSA which was withdrawn cannot come back for some seconds.
/// Whoever is told to stop, or cannot begin again, withdraws everything.
#[test]
fn announcements_over_a_restart() {
    let mut c = Chain::new(3);
    let igp = c.net.lab(1).proto("o").id;
    let wish = |c: &Chain| c.net.lab(1).core.ls_wish(igp).map(|w| w.caps.global.to_string());
    let usual = Some("18000-18999".to_string());
    assert_eq!(wish(&c), usual);
    // Another table restarts it, too.
    let usual_limit = 1 << 20;
    let configure = |c: &mut Chain, channel: &str, limit: u32| {
        let more = format!("protocol forwarder f {{ mpls {{ table mtab; export all; }}; limit {limit}; }}");
        let o = Options { channel: channel.into(), more, ..c.usual(1) };
        c.net.configure(1, &format!("ipv4 table other; {}", o.text()));
    };
    // One of these restarts would come together with a calculation of OSPF, once in a second.
    for i in 0..20 {
        if i % 2 == 0 {
            c.net.lab_mut(1).command("restart s");
        } else {
            configure(&mut c, if i % 4 == 1 { "table other;" } else { "table lsp4;" }, usual_limit);
        }
        let is_there = |c: &Chain| has_path(&c.net, 0, 2) && c.net.lab(0).routes("lsp4").len() == 2;
        for step in 0..15 {
            assert_eq!((wish(&c), is_there(&c)), (usual.clone(), true), "{i}, {step}");
            c.net.run(Btime::millis(71));
        }
    }
    c.configure(1, c.usual(1));
    c.wait_for_paths();
    c.net.lab_mut(1).command("disable s");
    assert_eq!(wish(&c), None);
    c.net.lab_mut(1).command("enable s");
    c.wait_for_paths();
    assert_eq!(wish(&c), usual);
    // It has to wait for the kernel.
    configure(&mut c, "table other;", 1000);
    c.net.run(Btime::millis(900));
    assert_eq!((status(&c.net, 1).as_str(), wish(&c)), ("Kernel accepts only labels below 1000", usual));
    let text = c.cli(1, "show mpls path 192.0.2.3");
    assert!(
        text.contains("s: 192.0.2.3/32: not started yet, Kernel accepts only labels below 1000"),
        "{text}"
    );
    c.net.run(Btime::millis(200));
    assert_eq!(wish(&c), None);
    // Another one says something else, and the old wish does not come back.
    c.configure(1, c.usual(1));
    c.wait_for_paths();
    c.net.lab_mut(1).command("restart s");
    let mut o = c.usual(1);
    o.ranges = "label range srgb { start 50000; length 1000; };".into();
    c.configure(1, o);
    c.net.run(secs(3));
    assert_eq!(wish(&c), Some("50000-50999".into()));
    c.wait_for_paths();
}

/// The area gets another number. Records of the old one and of the new one have the same routers.
#[test]
fn another_area() {
    let mut c = Chain::new(3);
    for area in [7, 0] {
        for i in 0..3 {
            let text = c.usual(i).text().replace("area 0 ", &format!("area {area} "));
            c.net.configure(i, &text);
        }
        assert!(c.cli(1, "show protocols all s").contains(&format!("o, area 0.0.0.{area}\n")));
        c.net.run(secs(60));
        c.check_paths();
        assert_eq!(labels(&mut c.net, 1).len(), 5);
    }
}

/// The daemon is upgraded: neighbors keep all they know about it, and it announces the same again.
#[test]
fn graceful_restart() {
    let mut c = Chain::with(3, |o| Options { ospf: "graceful restart;".into(), ..o });
    // One of the networks is on a usual interface, so we know only from OSPF that it is ours. Another one is not here.
    let sr = format!(
        "{} prefix sid 198.51.100.0/24 index 50; prefix sid 203.0.113.0/24 index 51;
         interface \"l*\" {{ adjacency sid 15001; }};",
        c.usual(1).sr
    );
    let site = "interface \"x9\" { stub; };".into();
    let o = Options { ospf: "graceful restart;".into(), ifaces: site, ..c.usual(1).with_sr(&sr) };
    c.configure(1, o);
    let flags = c.net.lab(1).core.if_find_by_name("l0").unwrap().flags.get();
    let add_site = |c: &mut Chain| c.net.lab_mut(1).iface_flags("x9", 99, flags, &["198.51.100.1/24"]);
    add_site(&mut c);
    c.net.run(secs(30));
    let known = |c: &mut Chain| {
        let texts = ["show sr nodes", "show sr sids", "show mpls labels"].map(|t| c.cli(0, t));
        texts.join("") + &c.routes(0, "lsp4").join("\n")
    };
    let before = known(&mut c);
    assert!(before.contains("198.51.100.0/24: label 17050"), "{before}");
    let wanted = |c: &Chain| {
        let lab = c.net.lab(1);
        lab.core.ls_wish(lab.proto("o").id).map(|w| w.prefixes.len())
    };
    assert_eq!(wanted(&c), Some(2));
    c.net.restart_gracefully(1);
    add_site(&mut c);
    assert_eq!(wanted(&c), Some(3));
    let mut steps_with_paths = 0;
    for i in 0..2000 {
        assert_eq!(known(&mut c), before, "{i}");
        c.net.run(Btime::millis(20));
        let has_paths = c.routes(1, "lsp4").len() == 2;
        if c.cli(1, "show status").contains("Graceful restart recovery in progress") {
            steps_with_paths += usize::from(has_paths);
        } else {
            // Services find their paths before everything unknown is removed from the kernel.
            assert!(has_paths, "{i}");
        }
    }
    assert!((40..200).contains(&steps_with_paths), "{steps_with_paths}");
    assert_eq!(wanted(&c), Some(2));
    c.check_paths();
}

/// A neighbor is slower than the others when we come back. Entries of the previous daemon over it are still right, and those
/// neighbors who help us count on them (RFC 3623 2.1), so nobody changes them. That does not depend on where OSPF has its routes.
#[test]
fn slow_neighbor_in_a_recovery() {
    for has_pipe in [false, true] {
        let ring = |net: &Net, n| {
            let o = Options { ospf: "graceful restart;".into(), ..Options::new(net, n) };
            if !has_pipe {
                return o.text();
            }
            let o = Options {
                sr: format!("igp o; {}", o.sr),
                channel: "table lsp4; igp table master4;".into(),
                ..o
            };
            let pipe = " protocol pipe p { table master4; peer table igp4; import all; export none; }";
            let text = o.with_more(pipe).text();
            format!(
                "ipv4 table igp4; {}",
                text.replace("ipv4 { import all; };", "ipv4 { table igp4; import all; };")
            )
        };
        let mut net = Net::new(5);
        let nodes: Vec<_> = (0..4).map(|_| net.node(CLASSES)).collect();
        let links: Vec<_> = (0..4).map(|i| net.link(&[nodes[i], nodes[(i + 1) % 4]])).collect();
        for n in &nodes {
            let text = ring(&net, *n);
            net.configure(*n, &text);
        }
        wait_for_all(&mut net, &nodes);
        net.run(secs(20));
        let before = net.lab(1).routes("mtab");
        let to_neighbor = |routes: &[String]| routes.iter().find(|r| r.starts_with("18003 ")).cloned();
        assert!(to_neighbor(&before).is_some_and(|r| r.contains("10.0.1.3%")), "{before:?}");

        net.restart_gracefully(1);
        net.set_quality(links[1], Quality { loss: 100, delay: 10..11 });
        let (mut wrong, mut steps) = (vec![], 0);
        while net.cli(1, "show status").contains("Graceful restart recovery in progress") {
            steps += 1;
            assert!(steps < 1000, "the recovery does not end");
            if steps == 60 {
                net.set_quality(links[1], Quality::default());
            }
            net.run(Btime::millis(100));
            let routes = net.lab(1).routes("mtab");
            wrong.extend(to_neighbor(&routes).filter(|r| !r.contains("10.0.1.3%")));
        }
        assert!(steps > 60, "{steps}");
        wrong.dedup();
        assert!(wrong.is_empty(), "{wrong:?}");
        assert_eq!(net.lab(1).routes("mtab"), before);
        check_all(&mut net, &nodes);
    }
}

/// The IGP recovers, but a neighbor does not come back: one of this IGP, or one of another with routes in the same table. Entries for
/// others do not wait for it. They are necessary, as the kernel has none after a start of the computer, and changes count.
#[test]
fn lost_neighbor_in_a_recovery() {
    for has_other in [false, true] {
        // A triangle, and router 3 behind router 1
        let mut net = Net::new(3);
        let nodes: Vec<_> = (0..4).map(|_| net.node(CLASSES)).collect();
        [[0, 1], [1, 2], [2, 0], [1, 3]].iter().for_each(|link| _ = net.link(link));
        let second = "protocol ospf v2 q { graceful restart; ipv4; area 0 { interface \"l3\" { type ptp; hello 2; dead 8; }; }; }";
        for n in &nodes {
            let o = Options { ospf: "graceful restart;".into(), ..Options::new(&net, *n) };
            let sr = format!("igp o; {}", o.sr);
            let of_triangle =
                |text: String| text.replace("\"l*\" { type ptp", "\"l0\", \"l1\", \"l2\" { type ptp");
            let text = match *n {
                1 if has_other => of_triangle(o.with_more(second).with_sr(&sr).text()),
                3 if has_other => second.into(),
                _ => o.text(),
            };
            net.configure(*n, &text);
        }
        net.run(secs(40));
        let entry = |net: &Net| {
            net.lab(1).routes("mtab").into_iter().find(|r| r.starts_with("18001 ")).unwrap_or_default()
        };
        assert!(entry(&net).contains("10.0.0.1%"), "{}", entry(&net));
        net.restart_gracefully(1);
        net.set_quality(3, Quality { loss: 100, delay: 10..11 });
        let recovers =
            |net: &mut Net| net.cli(1, "show status").contains("Graceful restart recovery in progress");
        net.run(secs(5));
        assert!(entry(&net).contains("10.0.0.1%") && has_path(&net, 1, 0), "{has_other}: {:?}", entry(&net));
        assert!(recovers(&mut net));
        if has_other {
            net.run(secs(15));
            net.cut(0, true);
            net.run(secs(10));
            assert!(entry(&net).contains("10.0.1.3%"), "{}", entry(&net));
            assert!(recovers(&mut net));
        }
    }
}

/// The computer of router 1 starts again, and its link to router 0 is broken then. The kernel has nothing from before, so OSPF waits for the
/// neighbor just for the dead interval, which is 8 s here, and not for the grace period of 120 s. The path to the other neighbor is there
/// before that.
#[test]
fn lost_neighbor_after_a_start_of_the_computer() {
    let mut net = Net::new(5);
    let nodes: Vec<_> = (0..3).map(|_| net.node(CLASSES)).collect();
    [[0, 1], [1, 2], [2, 0]].iter().for_each(|link| _ = net.link(link));
    for n in &nodes {
        let o = Options { ospf: "graceful restart;".into(), ..Options::new(&net, *n) };
        net.configure(*n, &o.text());
    }
    wait_for_all(&mut net, &nodes);
    net.run(secs(20));
    net.restart_gracefully(1);
    net.set_quality(0, Quality { loss: 100, delay: 10..11 });
    // What protocol `kernel` says at its start
    net.lab_mut(1).core.params.is_new_start = true;
    net.lab_mut(1).run(|core| core.graceful_restart_note_kept(false));
    let time = net.run_until("the path to router 2", secs(200), |net| has_path(net, 1, 2));
    assert!(time < secs(4), "{time}");
    let time = net.run_until("the way over router 2", secs(200), |net| has_path(net, 1, 0));
    assert!(time < secs(8), "{time}");
    // Router 0 has kept its old path until it heard that the link is gone.
    net.run(secs(3));
    check_all(&mut net, &nodes);
}

/// The same with LDP, which has labels for the table of paths. Its routes are read before we begin, also in a recovery.
#[test]
fn graceful_restart_beside_ldp() {
    let change = |o: Options| Options { ospf: "graceful restart;".into(), ..o.with_more(WITH_LDP) };
    let mut c = Chain::with(3, change);
    c.net.run(secs(30));
    c.net.restart_gracefully(1);
    let has_paths = |net: &Net| net.lab(1).routes("lsp4").iter().filter(|r| r.ends_with("[s]")).count() == 2;
    c.net.run_until("paths", secs(5), has_paths);
    c.net.run(secs(3));
    assert!(!c.cli(1, "show status").contains("Graceful restart recovery in progress"));
    c.check_paths();
}

/// Nothing is left of a protocol which is disabled, and it comes back with the same labels.
#[test]
fn end_and_beginning() {
    let mut c = Chain::new(3);
    let before = labels(&mut c.net, 1);
    c.net.lab_mut(1).command("disable s");
    assert!(c.routes(1, "lsp4").is_empty() && c.routes(1, "mtab").is_empty());
    assert!(labels(&mut c.net, 1).is_empty());
    let text = c.cli(1, "show mpls labels 18003");
    assert!(text.contains("returned, free in "), "{text}");
    c.net.run(secs(5));
    assert!(!has_path(&c.net, 0, 2) && has_path(&c.net, 0, 0) == has_path(&c.net, 1, 0));
    let text = c.cli(1, "show protocols all s");
    assert!(text.contains("Router ID:          192.0.2.2") && !text.contains("Global block"), "{text}");
    c.net.lab_mut(1).command("enable s");
    c.wait_for_paths();
    let after = labels(&mut c.net, 1);
    let of_block = |l: &[u32]| l.iter().copied().filter(|l| *l >= 16000).collect::<Vec<_>>();
    assert_eq!(of_block(&before), of_block(&after));
    assert_eq!(c.net.lab(1).core.mpls_used_ifaces().count(), 3);
    // Those of adjacencies are other ones, as they do not say what they are for.
    assert!(before[..2].iter().all(|l| !after.contains(l)), "{before:?} {after:?}");
    c.net.lab_mut(1).command("restart s");
    c.wait_for_paths();
    // Our own address needs no IGP.
    c.net.lab_mut(1).command("disable o");
    c.net.lab_mut(1).command("restart s");
    c.net.run(secs(5));
    assert_eq!(labels(&mut c.net, 1), [18002]);
    c.net.lab_mut(1).command("enable o");
    c.wait_for_paths();
    // Without the protocol in the configuration, and with it again
    let o = c.usual(1);
    let text = o.text();
    c.net.configure(1, &text.replace("protocol sr s {", "protocol sr other {"));
    c.net.run(secs(10));
    c.check_paths();
    c.configure(1, o);
    c.wait_for_paths();
    no_bugs(&mut c.net, 1, "the end");
}

/// SIDs of adjacencies with several links and neighbors
#[test]
fn adjacencies() {
    let mut net = Net::new(3);
    let [a, b, d] = [(); 3].map(|()| net.node(CLASSES));
    let links = [net.link(&[a, b]), net.link(&[a, b]), net.link(&[a, b, d])];
    let lan = net.iface(links[2]);
    for n in [a, b, d] {
        let own = format!("prefix sid {}/32 index {};", net.addr(n), n + 1);
        let sr = own
            + "interface \"l0\", \"l1\" { adjacency sid 15001; }; interface \"l2\" { adjacency sid 15002; };";
        let text = Options::new(&net, n).with_lan(&lan).with_sr(&sr).text();
        net.configure(n, &text);
    }
    net.run(secs(60));
    let text = net.cli(a, "show sr sids");
    // One label for both links to a router, and one of the two neighbors on the other link gets its label.
    for line in [
        "adjacency to 192.0.2.2 via 10.0.0.2 on l0: label 15001, configured",
        "adjacency to 192.0.2.2 via 10.0.1.2 on l1: label 15001, configured",
        "adjacency to 192.0.2.2 via 10.0.2.2 on l2: label 15002, configured",
        "adjacency to 192.0.2.3 via 10.0.2.3 on l2: label 1000\n",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
    let text = net.cli(a, "show sr conflicts");
    let conflict =
        "label 15002: 192.0.2.2 has it, configured for 192.0.2.2, 192.0.2.3\n \tone link counts before";
    assert!(text.contains(conflict), "{text}");
    // A packet to the neighbor over the link which was chosen
    let entry = |net: &Net, label: &str| {
        net.lab(a).routes("mtab").into_iter().find(|r| r.starts_with(label)).unwrap()
    };
    assert_eq!(entry(&net, "15002 "), "15002 unicast 10.0.2.2%l2 [s]");
    assert!(entry(&net, "15001 ").contains("10.0.0.2%l0") && entry(&net, "15001 ").contains("10.0.1.2%l1"));
    assert_eq!(net.walk(a, &[1000], net.addr(d)), Ok(d));
    net.cut(links[0], true);
    net.run(secs(5));
    assert_eq!(entry(&net, "15001 "), "15001 unicast 10.0.1.2%l1 [s]");
    assert_eq!(net.walk(a, &[15001], net.addr(b)), Ok(b));
}

/// What administrators may forget, and what is said about it
#[test]
fn hints() {
    let mut c = Chain::new(2);
    // An address which OSPF does not announce, and one which is not here
    let o = c.usual(0);
    let sr = o.sr.clone() + "prefix sid 198.51.100.1/32 index 8; prefix sid 198.51.100.2/32 index 9;";
    c.configure(0, o.with_sr(&sr));
    let flags = c.net.lab(0).core.if_find_by_name("l0").unwrap().flags.get();
    // The interface is there before its second address.
    for addresses in [&["198.51.100.200/32"][..], &["198.51.100.200/32", "198.51.100.1/32"]] {
        c.net.lab_mut(0).iface_flags("x9", 99, flags | IfFlags::LOOPBACK, addresses);
        c.net.run(secs(1));
    }
    c.net.run(secs(10));
    let text = c.cli(0, "show sr sids 198.51.100.1");
    let hint =
        "index 8 from 192.0.2.1, not announced: the network is not in the area of o\n \tends at this router";
    assert!(text.contains(hint), "{text}");
    let text = c.cli(0, "show sr conflicts");
    assert!(
        text.contains(
            "198.51.100.2/32: index 9 from 192.0.2.1 is not used: the network is not on this router"
        ),
        "{text}"
    );
    // Others do not hear of them, and nobody looks at commands before something is missing.
    c.net.run(secs(20));
    let mut log = c.net.lab_mut(0).log_level(Level::Warn);
    log.retain(|m| m.starts_with("s: "));
    let expected = "s: SID of 198.51.100.1/32 is not announced: the network is not in the area of o (and 1 more), see show sr sids";
    assert_eq!(log, [expected]);
    // It has one of these addresses in its area, but no route to it.
    let o = Options { ifaces: "stubnet 198.51.100.1/32;".into(), ..c.usual(0).with_sr(&sr) };
    c.configure(0, o);
    c.net.lab_mut(0).iface_flags("x9", 99, flags, &["198.51.100.1/24"]);
    c.net.run(secs(10));
    let text = c.cli(0, "show sr sids 198.51.100.1");
    assert!(text.contains("index 8 from 192.0.2.1\n \tends at this router"), "{text}");
    assert!(c.cli(1, "show sr sids 198.51.100.1").contains("via 10.0.0.1 on l0: implicit null of 192.0.2.1"));
    // The IGP has no route to a prefix.
    let text =
        c.usual(0).text().replace("ipv4 { import all; }", "ipv4 { import where net != 192.0.2.2/32; }");
    c.net.configure(0, &text);
    c.net.run(secs(10));
    let text = c.cli(0, "show mpls path 192.0.2.2 table lsp4");
    assert!(text.contains("s: 192.0.2.2/32: no route in master4\n"), "{text}");
    // Our own filters refuse it.
    let describe = |c: &mut Chain| {
        let text = c.cli(0, "show sr sids 192.0.2.2");
        c.cli(0, "show mpls path 192.0.2.2 table lsp4") + &text
    };
    for (filter, hint) in [
        ("export none;", "the export filter refuses its routes in master4"),
        ("import none;", "implicit null of 192.0.2.2; the import filter refuses the path"),
    ] {
        c.configure(0, Options { channel: format!("table lsp4; {filter}"), ..c.usual(0) });
        c.net.run(secs(1));
        let text = describe(&mut c);
        assert!(text.contains(hint) && !text.contains("no route in"), "{text}");
        assert!(text.contains(&format!("\t{}\n", hint.rsplit("; ").next().unwrap())), "{text}");
    }
    // It is not there any more, but OSPF still has what it has said.
    c.net.cut(0, true);
    c.net.run(secs(1));
    c.configure(0, c.usual(0));
    c.net.run(secs(3));
    let text = describe(&mut c);
    assert!(text.contains("s: 192.0.2.2/32: its SID is not used: the router is unreachable"), "{text}");
    c.net.cut(0, false);
    c.wait_for_paths();
    // A label route of the configuration is in the way.
    c.log(0);
    let o = c.usual(0).with_more(" protocol static t { mpls { table mtab; }; route mpls 17002 via \"l0\"; }");
    c.configure(0, o);
    c.net.run(secs(1));
    c.net.lab_mut(0).command("reload in s");
    c.net.run(secs(1));
    let log = c.log(0);
    assert!(
        log.iter().any(|m| m == "s: Label 17002 has a route of t too, so one of them is not used"),
        "{log:?}"
    );
}

/// Two instances for two IGPs, each with labels of its own
#[test]
fn two_instances() {
    let mut net = Net::new(3);
    let [a, b, d] = [(); 3].map(|()| net.node(CLASSES));
    net.link(&[b, a]);
    net.link(&[b, d]);
    for n in [a, d] {
        let text = Options::new(&net, n).text();
        net.configure(n, &text);
    }
    let instance = |i: usize, table: &str, ranges: &str| {
        format!(
            "protocol ospf v2 o{i} {{ ipv4 {{ table {table}; import all; }}; area 0 {{ interface \"lo\" {{ stub; }};
                 interface \"l{i}\" {{ type ptp; hello 2; dead 8; }}; }}; }}
             protocol sr s{i} {{ igp o{i}; ipv4 {{ table lsp4; igp table {table}; }}; mpls {{ table mtab; }};
                 prefix sid 192.0.2.2/32 index 2; {ranges} }}"
        )
    };
    let text = format!(
        "ipv4 table lsp4; ipv4 table igp5;
         mpls domain all_labels {{ label range g5 {{ start 30000; length 100; }}; label range l5 {{ start 31000; length 100; }}; }}
         mpls table mtab; protocol forwarder f {{ mpls {{ table mtab; export all; }}; }} {} {}",
        instance(0, "master4", ""),
        instance(1, "igp5", "global block g5; local block l5;")
    );
    let config = text;
    net.configure(b, &config);
    net.run(secs(30));
    let paths = net.lab(b).routes("lsp4");
    assert!(
        paths.len() == 2
            && paths.iter().any(|r| r.ends_with("[s0]"))
            && paths.iter().any(|r| r.ends_with("[s1]"))
    );
    let text = net.cli(b, "show sr nodes");
    assert!(text.contains("s0:\n") && text.contains("s1:\n") && text.contains("30000-30099"), "{text}");
    assert!(!net.cli(b, "show sr nodes s1").contains("s0:"));
    // Both know a way to one address, and the shorter one is used.
    let far = "prefix sid 192.0.2.77/32 index 77 { anycast; };";
    for (n, cost) in [(a, 1), (d, 1), (a, 90)] {
        let o = Options::new(&net, n);
        let sr = o.sr.clone() + far;
        let o = Options { ifaces: format!("stubnet 192.0.2.77/32 {{ cost {cost}; }};"), ..o.with_sr(&sr) };
        net.configure(n, &o.text());
        net.lab_mut(n).iface_flags(
            "x9",
            99,
            IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::UP,
            &["192.0.2.77/32"],
        );
        net.run(secs(20));
        let best = net.lab(b).routes("lsp4").into_iter().find(|r| r.starts_with("192.0.2.77/32")).unwrap();
        assert!(best.ends_with(if cost == 90 { "[s1]" } else { "[s0]" }), "{cost}: {best}");
    }
    for n in [a, d] {
        net.configure(n, &Options::new(&net, n).text());
        net.lab_mut(n).iface_delete("x9");
    }
    net.run(secs(10));
    net.lab_mut(b).command("disable s0");
    assert_eq!(net.lab(b).routes("lsp4").len(), 1);
    // The second one gets the IGP of the first one, whose routes are in another table.
    let other = config.replace("protocol sr s0 { igp o0;", "protocol sr s0 { disabled; igp o0;");
    let other = other.replace("igp o1; ipv4 { table lsp4; igp table igp5; }", "igp o0; ipv4 { table lsp4; }");
    net.configure(b, &other);
    net.run(secs(10));
    let paths = net.lab(b).routes("lsp4");
    assert!(paths.len() == 1 && paths[0].starts_with("192.0.2.1/32"), "{paths:?}");
    assert!(net.cli(a, "show sr nodes").contains("192.0.2.2       30000-30099"));
    assert!(net.cli(d, "show sr nodes").contains("neighbor on l1, no segment routing"));
}

/// The option `igp` names another protocol, whose routes are in the same table.
#[test]
fn another_igp() {
    let mut net = Net::new(3);
    let [a, b, d] = [(); 3].map(|()| net.node(CLASSES));
    net.link(&[b, a]);
    net.link(&[b, d]);
    for n in [a, d] {
        let text = Options::new(&net, n).text();
        net.configure(n, &text);
    }
    let usual = Options::new(&net, b);
    let second = "protocol ospf v2 o1 { ipv4; area 0 { interface \"lo\" { stub; }; interface \"l1\" { type ptp; hello 2; }; }; }";
    let text = usual.clone().with_more(second).with_sr(&format!("igp o; {}", usual.sr)).text();
    let text = text.replace("interface \"l*\" { type ptp; hello 2", "interface \"l0\" { type ptp; hello 2");
    for (igp, neighbor) in [("o", a), ("o1", d), ("o", a)] {
        net.configure(b, &text.replace("igp o;", &format!("igp {igp};")));
        net.run(secs(30));
        let paths = net.lab(b).routes("lsp4");
        assert!(
            paths.len() == 1 && paths[0].starts_with(&net.addr(neighbor).to_string()),
            "{igp}: {paths:?}"
        );
        assert_eq!(status(&net, b), "1 neighbor");
        assert!(net.cli(neighbor, "show sr nodes").contains("18000-18999"));
    }
}

/// The first announcement of a daemon which was started by `-R` is that of the previous one, before the IGP speaks.
#[test]
fn first_wish_of_a_recovery() {
    for is_graceful in [true, false] {
        let mut lab = Lab::new(&[SR, OSPF]);
        lab.core.params.graceful_recovery = is_graceful;
        lab.commit(
            "ipv4 table lsp4; mpls domain all_labels; mpls table mtab; protocol ospf v2 o { ipv4; area 0 { }; graceful restart; }
             protocol sr s { ipv4 { table lsp4; }; mpls { table mtab; }; prefix sid 192.0.2.1/32 index 1; }",
            Reconfig::Hard,
        );
        let igp = lab.proto("o").id;
        let wish = lab.core.ls_wish(igp).map(|w| (w.prefixes.len(), w.caps.global.to_string()));
        assert_eq!(wish, is_graceful.then(|| (1, "16000-23999".to_string())));
    }
}

/// It takes a while until all routes of a large table are known: those of the IGP, or paths with labels of LDP. Before
/// that, entries for others are missing.
#[test]
fn slow_table() {
    let mut c = Chain::new(3);
    let o = c.usual(1).with_more(WITH_LDP);
    c.configure(1, o);
    let igp = c.net.lab(1).proto("o").id;
    for i in [0, 1] {
        c.net.lab_mut(1).command("disable s");
        c.net.run(secs(1));
        let channel = c.net.lab(1).proto("s").channels[i];
        c.net.lab_mut(1).run(|core| core.channel_pause_feeding(channel, true));
        c.net.lab_mut(1).command("enable s");
        c.net.run(secs(5));
        assert!(c.net.lab(1).core.ls_wish(igp).is_none() && !has_path(&c.net, 1, 0), "{i}");
        c.net.lab_mut(1).run(|core| core.channel_pause_feeding(channel, false));
        c.net.run(secs(1));
        assert!(c.net.lab(1).core.ls_wish(igp).is_some() && has_path(&c.net, 1, 0), "{i}");
    }
}

/// Another program is a mapping server for a router without segment routing. That one gets packets without a label, as
/// OSPF says that the prefix is its own one.
#[test]
fn foreign_mapping_server() {
    let mut net = Net::new(3);
    let nodes: Vec<_> = (0..4).map(|_| net.node(&[SR, LDP, OSPF, STATIC, &FORWARDER, &SEGMENTS])).collect();
    nodes.windows(2).for_each(|w| _ = net.link(w));
    // The third router also has a network which does not belong to the area.
    let external = |o: Options| {
        let text = o.with_more(" protocol static t { ipv4; route 198.51.100.7/32 via \"lo\"; }").text();
        without_sr(
            &text.replace("ipv4 { import all; }", "ipv4 { import all; export where source = RTS_STATIC; }"),
        )
    };
    let usual = Options::new(&net, 2);
    let (without_ldp, with_ldp) = (external(usual.clone()), external(usual.with_more(WITH_LDP)));
    for n in &nodes {
        let text = Options::new(&net, *n).text();
        let without = without_sr(&text);
        let server =
            "protocol segments m { igp \"o\"; global labels 16000 size 1000; mapping 192.0.2.3/32 index 33;
            mapping 192.0.2.4/32 index 34; mapping 198.51.100.7/32 index 35; }";
        // The last two do no segment routing, and the first one is the server, too.
        net.configure(*n, &[format!("{without} {server}"), text, without_ldp.clone(), without][*n]);
    }
    net.run(secs(40));
    let routes = net.lab(1).routes("lsp4");
    assert_eq!(routes, ["192.0.2.3/32 unicast 10.0.1.3%l1 [s]"]);
    let text = net.cli(1, "show sr sids 192.0.2.3");
    assert!(
        text.contains("index 33 from 192.0.2.1, from a mapping server\n \tvia 10.0.1.3 on l1: implicit null"),
        "{text}"
    );
    // OSPF does not say to whom the last one belongs, but LDP does.
    for net_of_others in ["192.0.2.4", "198.51.100.7"] {
        let text = net.cli(1, &format!("show sr sids {net_of_others}"));
        assert!(text.contains("via 10.0.1.3 on l1: 192.0.2.3 does not do segment routing"), "{text}");
    }
    for (n, text) in [(1, Options::new(&net, 1).with_more(WITH_LDP).text()), (2, with_ldp)] {
        net.configure(n, &text);
    }
    net.run(secs(20));
    let entry = net.lab(1).routes("mtab").into_iter().find(|r| r.starts_with("18035 "));
    assert_eq!(entry.as_deref(), Some("18035 unicast 10.0.1.3%l1 [s]"));
    let text = net.cli(1, "show sr sids 198.51.100.7");
    assert!(text.contains("via 10.0.1.3 on l1: implicit null of LDP, for packets with labels"), "{text}");
}

fn ip(s: &str) -> IpAddr {
    IpAddr::parse(s).expect("bad address")
}
