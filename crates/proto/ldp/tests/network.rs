//! Networks of daemons with OSPF and LDP in one process. After every event, the walker of the test network
//! follows labels from each router to each other one, as Linux would forward them.
//!
//! `SEED`, `COUNT` and `ROUNDS` are for longer runs of `random_networks`, `TRACE=1` prints events and logs.

use bird_core::log::Level;
use bird_core::prelude::*;
use bird_testkit::kernel::FORWARDER;
use bird_testkit::net::{FaultKind, Net, NodeId, Quality};
use bird_testkit::Lab;

const LDP: &ProtoClass = &bird_proto_ldp::LDP;
const OSPF: &ProtoClass = &bird_proto_ospf::OSPF;
const STATIC: &ProtoClass = &bird_proto_static::STATIC;
const PIPE: &ProtoClass = &bird_proto_pipe::PIPE;

fn secs(n: i64) -> Btime {
    Btime::secs(n)
}

/// OSPF on links between two routers, and tables for LDP
const COMMON: &str = "ipv4 table lsp4; mpls domain labels; mpls table mtab;
    protocol ospf v2 o { ipv4 { import all; };
        area 0 { interface \"lo\" { stub; }; interface \"l*\" { type ptp; hello 2; dead 8; }; }; }";

fn ldp(channel: &str, options: &str) -> String {
    format!(
        "{COMMON} protocol ldp l {{ ipv4 {{ {channel} }}; mpls {{ table mtab; }};
            interface \"l*\" {{ hello 1; hold 3; }}; {options} }}"
    )
}
/// The end of a connection to a router which was started again is noticed soon, also when packets are lost.
const KEEPALIVE: &str = "keepalive time 9;";
fn usual() -> String {
    ldp("table lsp4; import all;", KEEPALIVE)
}

/// A configuration where a link has more than two routers
fn with_lan(text: &str, lan: &str) -> String {
    let broadcast = format!("interface \"{lan}\" {{ type broadcast; hello 2; dead 8; wait 4; }};");
    text.replace("interface \"l*\" { type", &format!("{broadcast} interface \"l*\" {{ type"))
}

fn has_path(net: &Net, from: NodeId, to: NodeId) -> bool {
    net.lab(from).table("lsp4").find_valid(&NetAddr::host(net.addr(to))).is_some()
}
/// Every router has a path to all others.
fn all_have_paths(net: &Net, nodes: &[NodeId]) -> bool {
    nodes.iter().all(|a| nodes.iter().all(|b| a == b || has_path(net, *a, *b)))
}
/// What everybody knows, for messages of failed tests
fn state(net: &mut Net, nodes: &[NodeId]) -> String {
    let mut text = net.events();
    for n in nodes {
        for command in [
            "show ospf neighbors",
            "show ospf state all",
            "show route table master4",
            "show ldp neighbors",
            "show ldp interfaces",
            "show ldp bindings",
        ] {
            text += &format!("\nrouter {n}, {command}:\n{}", net.cli(*n, command));
        }
        text += &net.lab_mut(*n).log().join("\n");
    }
    text
}
/// Wait until every router has a path to all others.
fn wait_for_all(net: &mut Net, nodes: &[NodeId]) {
    for _ in 0..180 {
        if all_have_paths(net, nodes) {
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
/// Sessions of a router which are up, and its neighbors
fn sessions(net: &Net, n: NodeId) -> String {
    let pid = net.lab(n).core.find_proto("l").expect("no protocol l");
    net.lab(n).core.protos[pid].inst.as_ref().expect("it is running").get_status(&net.lab(n).core)
}
fn labels_in_use(net: &mut Net, n: NodeId) -> usize {
    net.cli(n, "show mpls labels").lines().filter(|l| l.contains(" l ")).count()
}

/// Routers in a line, of which all are configured in the same way
struct Chain {
    net: Net,
    nodes: Vec<NodeId>,
}
impl Chain {
    fn new(count: usize, config: &str) -> Chain {
        let mut net = Net::new(1);
        let nodes: Vec<_> = (0..count).map(|_| net.node(&[LDP, OSPF, STATIC, PIPE, &FORWARDER])).collect();
        for w in nodes.windows(2) {
            net.link(w);
        }
        for n in &nodes {
            net.configure(*n, config);
        }
        let mut c = Chain { net, nodes };
        c.wait_for_paths();
        c
    }
    fn wait_for_paths(&mut self) {
        wait_for_all(&mut self.net, &self.nodes);
        let count = self.nodes.len();
        assert_eq!(self.net.check_paths("lsp4"), count * (count - 1));
    }
    fn addr(&self, i: usize) -> IpAddr {
        self.net.addr(self.nodes[i])
    }
    fn cli(&mut self, i: usize, command: &str) -> String {
        self.net.cli(self.nodes[i], command)
    }
    fn configure(&mut self, i: usize, text: &str) {
        self.net.configure(self.nodes[i], text);
    }
    fn log(&mut self, i: usize) -> Vec<String> {
        self.net.lab_mut(self.nodes[i]).log()
    }
    fn routes(&self, i: usize, table: &str) -> Vec<String> {
        self.net.lab(self.nodes[i]).routes(table)
    }
}

#[test]
fn chain() {
    let mut c = Chain::new(4, &usual());
    // The last but one takes the label off, and the metric is that of OSPF.
    let text = c.cli(0, "show route table lsp4 all");
    let path = text.split("192.0.2.4/32").nth(1).unwrap();
    assert!(path.contains("(160/30)") && path.contains("igp_metric: 30"), "{text}");
    let own =
        c.cli(0, "show ldp bindings 192.0.2.4").lines().nth(1).unwrap().replace("192.0.2.4/32: label ", "");
    assert!(path.contains(&format!("mpls_label: {}", own.trim())), "{own}: {path}");
    let text = c.cli(2, "show route table mtab");
    assert!(text.contains("via 10.0.2.4 on l2\n"), "{text}");
    // Who has a label for what
    let text = c.cli(1, "show ldp bindings 192.0.2.4");
    let lines: Vec<_> = text.lines().collect();
    assert!(lines[0].contains("l: 4 networks") && lines[1].contains("192.0.2.4/32: label 1"), "{text}");
    assert!(lines[2].contains("from 192.0.2.1: label 1") && lines[3].contains("from 192.0.2.3: label 1"));
    assert!(lines[4].contains("via 10.0.1.3 on l1: label 1") && lines[4].ends_with(" of 192.0.2.3"));
    let text = c.cli(3, "show ldp bindings 192.0.2.4/32 l");
    assert!(text.contains("192.0.2.4/32: implicit null"), "{text}");
    let text = c.cli(0, "show ldp bindings 192.0.2.77");
    assert!(text.contains("192.0.2.77/32: no route in master4"), "{text}");
    let text = c.cli(1, "show ldp neighbors");
    assert!(text.contains("192.0.2.1       192.0.2.1       Up  "), "{text}");
    let text = c.cli(1, "show ldp interfaces l");
    assert!(text.contains("192.0.2.3 from 10.0.1.3, expires in"), "{text}");
    let text = c.cli(1, "show mpls labels");
    assert!(text.contains("192.0.2.4/32") && !text.contains("no route"), "{text}");
    let text = c.cli(1, "show protocols all l");
    assert!(text.contains("LDP identifier:     192.0.2.2:0") && text.contains("2 of 2 sessions"), "{text}");
    assert!(text.contains("3 of 9000 used") && text.contains("4, all hosts except those of BGP"), "{text}");
}

/// Failures at random; when all is repaired, everybody has right paths to everybody.
#[test]
fn random_networks() {
    let number =
        |name: &str, default| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
    let seed = number("SEED", 0);
    for seed in seed..seed + number("COUNT", 4) {
        let mut net = Net::new(seed);
        let count = 3 + seed as usize % 5;
        let nodes: Vec<_> = (0..count).map(|_| net.node(&[LDP, OSPF])).collect();
        // A tree and some more links, so there are several equal ways
        for n in 1..count {
            net.link(&[n, (n * 7 + seed as usize) % n]);
        }
        net.link(&[0, 1]);
        net.link(&[count - 1, 0]);
        // Next hops on this one are found by their addresses, as three routers send Hellos there.
        let lan = net.link(&[count - 1, 1, 0]);
        let lan = net.iface(lan);
        let text = with_lan(&usual(), &lan);
        nodes.iter().for_each(|n| net.configure(*n, &text));
        for _ in 0..number("ROUNDS", 2) {
            for _ in 0..6 {
                net.random_event();
                net.run(secs(5));
            }
            net.repair();
            wait_for_all(&mut net, &nodes);
            // Everything gets to rest: no old labels and no missing next hops.
            net.run(secs(30));
            check_all(&mut net, &nodes);
            for n in &nodes {
                assert_eq!(labels_in_use(&mut net, *n), count - 1, "router {n}\n{}", net.events());
                let hops = |table: &str| net.lab(*n).routes(table).join("\n").matches("10.0.").count();
                // Each next hop of OSPF is one of the path.
                assert_eq!(hops("lsp4"), hops("mtab"), "router {n}\n{}", net.events());
            }
        }
    }
}

/// The same with other configurations and commands at random. Whatever was there before, nothing is left of it when
/// all have the usual configuration again.
#[test]
fn random_configurations() {
    let number =
        |name: &str, default| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
    let seed = number("SEED", 0);
    for seed in seed..seed + number("COUNT", 4) {
        let mut chance = Random(seed + 1);
        let mut net = Net::new(seed);
        let nodes: Vec<_> = (0..4).map(|_| net.node(&[LDP, OSPF, STATIC, PIPE, &FORWARDER])).collect();
        for members in [&[0, 1][..], &[1, 2], &[2, 3], &[3, 0], &[0, 1, 2]] {
            net.link(members);
        }
        let usual = with_lan(&usual(), "l4");
        nodes.iter().for_each(|n| net.configure(*n, &usual));
        for _ in 0..number("ROUNDS", 40) {
            let n = nodes[chance.below(nodes.len())];
            match chance.below(8) {
                0 => net.random_event(),
                1 => {
                    let command = chance.choose(&["disable l", "enable l", "restart l", "reload in l"]);
                    net.lab_mut(n).command(command);
                }
                _ => {
                    let text = with_lan(&chance.config(&net), "l4");
                    net.configure(n, &text);
                }
            }
            net.run(Btime::millis(chance.choose(&[0, 200, 1500, 6000])));
        }
        net.repair();
        for n in &nodes {
            net.configure(*n, &usual);
            net.lab_mut(*n).command("enable l");
        }
        wait_for_all(&mut net, &nodes);
        net.run(secs(30));
        check_all(&mut net, &nodes);
        for n in &nodes {
            assert_eq!(labels_in_use(&mut net, *n), 3, "seed {seed}, router {n}\n{}", net.events());
            assert_eq!(net.lab(*n).routes("lsp4").len(), 3, "seed {seed}, router {n}");
            assert_eq!(net.lab(*n).routes("mtab").len(), 3, "seed {seed}, router {n}");
            let bugs = net.lab_mut(*n).log_level(Level::Bug);
            assert!(bugs.is_empty(), "seed {seed}, router {n}: {bugs:?}");
        }
    }
}
struct Random(u64);
impl Random {
    fn below(&mut self, n: usize) -> usize {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ z >> 31) % n as u64) as usize
    }
    fn choose<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }
    fn config(&mut self, net: &Net) -> String {
        let table = self.choose(&["lsp4", "lsp4", "master4"]);
        let filter = self.choose(&["", "", "import none;", "export none;", "export all;", "preference 90;"]);
        let ifaces = self.choose(&["l*", "l*", "l0", "l4", "none"]);
        let times = self.choose(&["hello 1; hold 3;", "hello 1; hold 9;", "hold 65535;"]);
        let other = net.addr(self.below(4));
        let targeted = format!("accept targeted 192.0.2.0/24; targeted {other} {{ hello 1; hold 3; }};");
        let neighbor = format!("neighbor {other} {{ ttl security off; }};");
        let options = [
            "",
            "explicit null;",
            "keepalive time 3;",
            "loop detection;",
            "hop count limit 2;",
            "graceful restart off;",
            "transport address 192.0.2.99;",
            &targeted,
            &neighbor,
        ];
        let options = self.choose(&options).to_string() + self.choose(&options);
        let range = self.choose(&["", "", "label range dynamic { start 2000; length 2; };"]);
        let pipe = "protocol pipe p { table lsp4; peer table master4; export all; import none; }";
        let more = self.choose(&["", "protocol forwarder { mpls { table mtab; export all; }; }", pipe]);
        let ldp = format!(
            "protocol ldp l {{ ipv4 {{ table {table}; {filter} }}; mpls {{ table mtab; }};
             interface \"{ifaces}\" {{ {times} }}; {options} }}"
        );
        let ldp = if self.below(10) == 0 { "" } else { &ldp };
        format!(
            "{} {ldp} {more}",
            COMMON.replace("mpls domain labels", &format!("mpls domain labels {{ {range} }}"))
        )
    }
}

/// Packets are lost, repeated and overtaken.
#[test]
fn bad_links() {
    let mut c = Chain::new(3, &ldp("table lsp4; import all;", &format!("interface \"x\"; {KEEPALIVE}")));
    for l in 0..2 {
        c.net.set_quality(l, Quality { loss: 15, delay: 10..300 });
    }
    c.net.restart(1);
    c.wait_for_paths();
}

/// A path in the table which LDP follows is better than the route below it. When that is withdrawn, the path must
/// not stay, and the two must not go round in circles.
#[test]
fn paths_in_the_main_table() {
    // The IGP refuses paths by itself.
    let text =
        ldp("table master4;", "").replace("ipv4 { import all; };", "ipv4 { import all; export all; };");
    let mut net = Net::new(2);
    let [a, b, c] = [(); 3].map(|()| net.node(&[LDP, OSPF]));
    let links = [net.link(&[a, b]), net.link(&[b, c]), net.link(&[a, c])];
    [a, b, c].iter().for_each(|n| net.configure(*n, &text));
    let nets = |net: &Net, to: NodeId| {
        let routes = net.lab(a).routes("master4");
        routes.into_iter().filter(|r| r.starts_with(&format!("{}/32 ", net.addr(to)))).collect::<Vec<_>>()
    };
    let is_there = |net: &Net| nets(net, c).len() == 2 && nets(net, b).len() == 2;
    net.run_until("paths", secs(60), is_there);
    net.run(secs(5));
    let found = nets(&net, c);
    assert!(found[0].ends_with("10.0.2.3%l2 [l]") && found[1].ends_with("10.0.2.3%l2 [o]"), "{found:?}");
    let state = net.cli(b, "show ospf state all");
    assert!(state.contains("router 192.0.2.3") && !state.contains("external"), "{state}");
    // Those to others and to ourselves
    assert_eq!(net.check_paths("master4"), 3 * 3);
    let changes = |net: &mut Net| {
        let text = net.cli(a, "show protocols all l");
        let updates = text.lines().filter(|l| l.contains("updates:"));
        updates.flat_map(|l| l.split_whitespace().nth(2).and_then(|n| n.parse::<u32>().ok())).sum::<u32>()
    };
    let before = changes(&mut net);
    // The direct link to c fails, and there is the way through b.
    net.cut(links[2], true);
    net.run_until("the other way", secs(60), |net| {
        nets(net, c).first().is_some_and(|r| r.contains("10.0.0.2%l0 mpls "))
    });
    // Then there is none.
    net.cut(links[1], true);
    net.run_until("no path", secs(60), |net| nets(net, c).is_empty());
    net.run(secs(20));
    assert!(nets(&net, c).is_empty());
    let count = changes(&mut net) - before;
    assert!(count < 60, "{count} changes");
    net.repair();
    net.run_until("paths again", secs(120), is_there);
}

/// Pipes bring paths back to the table of the IGP, where nobody follows them.
#[test]
fn paths_which_come_back() {
    let pipe = "protocol pipe p { table lsp4; peer table master4; export all; import none; }";
    let mut c = Chain::new(3, &format!("{} {pipe}", usual()));
    let routes = c.routes(0, "master4");
    let to_c: Vec<_> = routes.iter().filter(|r| r.starts_with("192.0.2.3/32")).collect();
    assert!(to_c.len() == 2 && to_c[0].contains("mpls") && to_c[0].ends_with("[l]"), "{to_c:?}");
    c.net.cut(1, true);
    let nodes = c.nodes.clone();
    c.net.run_until("no path", secs(60), |net| !has_path(net, nodes[0], nodes[2]));
    c.net.run(secs(20));
    assert!(!c.routes(0, "master4").iter().any(|r| r.starts_with("192.0.2.3/32")));
    c.net.cut(1, false);
    c.wait_for_paths();
}

/// The option `export` chooses networks, and what BGP or others with labels have announced is never followed.
#[test]
fn chosen_networks() {
    let statics = "protocol static s { ipv4; route 198.51.100.1/32 via 10.0.0.2; route 198.51.100.0/24 via 10.0.0.2;
        route 10.0.0.1/32 via 10.0.0.2;
        route 198.51.100.2/32 via 10.0.0.2 mpls 77; route 198.51.100.3/32 blackhole; route 198.51.100.4/32 via \"l0\"; }";
    let text = |export: &str| format!("{} {statics}", ldp(&format!("table lsp4; {export}"), ""));
    let mut c = Chain::new(2, &usual());
    c.configure(0, &text(""));
    c.net.run(secs(5));
    let bindings = |c: &mut Chain, net: &str| {
        let text = c.cli(0, &format!("show ldp bindings {net}"));
        text.lines().nth(1).unwrap().trim().to_string()
    };
    assert!(bindings(&mut c, "198.51.100.1").contains("198.51.100.1/32: label "));
    let refused = "the export filter refuses its routes in master4";
    let no_host = "198.51.100.0/24: only hosts have one without the option 'export'";
    assert_eq!(bindings(&mut c, "198.51.100.0/24"), no_host);
    let foreign = "198.51.100.2/32: only routes of BGP, with a recursive next hop or with labels of others are in master4";
    assert_eq!(bindings(&mut c, "198.51.100.2"), foreign);
    // A network of ours has a null label, and so has an address of ours, whatever others say. One which drops packets
    // has none.
    assert_eq!(bindings(&mut c, "198.51.100.4"), "198.51.100.4/32: implicit null");
    assert_eq!(bindings(&mut c, "10.0.0.1"), "10.0.0.1/32: implicit null");
    let dropped = "198.51.100.3/32: packets are dropped by the route in master4";
    assert_eq!(bindings(&mut c, "198.51.100.3"), dropped);
    // Other networks have labels for transit, but they are no paths.
    c.configure(0, &text("export all;"));
    c.net.run(secs(5));
    assert!(bindings(&mut c, "198.51.100.0/24").contains("/24: label "));
    assert!(bindings(&mut c, "10.0.0.0/24").ends_with("implicit null"));
    // The neighbor speaks LDP and has no label for them, so packets with ours are dropped.
    assert_eq!(c.routes(0, "mtab").len(), 1);
    assert!(c.routes(0, "lsp4").iter().all(|r| r.starts_with("192.0.2.2/32")), "{:?}", c.routes(0, "lsp4"));
    // Our own address has a label whatever the filter says.
    c.configure(0, &text("export none;"));
    c.net.run(secs(5));
    assert_eq!(c.cli(0, "show mpls labels").lines().count(), 2);
    assert_eq!(bindings(&mut c, "192.0.2.1"), "192.0.2.1/32: implicit null");
    assert!(has_path(&c.net, c.nodes[1], c.nodes[0]) && !has_path(&c.net, c.nodes[0], c.nodes[1]));
    // That holds for addresses of the loopback only, also when they were elsewhere before.
    let set = |c: &mut Chain, name: &str, index, addrs: &[&str]| {
        let flags = c.net.lab(0).core.if_find_by_name(name).unwrap().flags.get();
        c.net.lab_mut(0).iface_flags(name, index, flags, addrs);
        c.net.run(secs(1));
    };
    set(&mut c, "l0", 2, &["10.0.0.1/24", "192.0.2.77/32"]);
    assert!(bindings(&mut c, "192.0.2.77").ends_with(refused));
    set(&mut c, "lo", 1, &["192.0.2.1/32", "192.0.2.77/32"]);
    assert_eq!(bindings(&mut c, "192.0.2.77"), "192.0.2.77/32: implicit null");
}

/// Other options apply to a running session where that is possible.
#[test]
fn reconfiguration() {
    let text = |channel: &str, options: &str, range: &str| {
        format!(
            "ipv4 table lsp4; mpls domain labels {{ {range} }}; mpls table mtab;
             {} protocol ldp l {{ ipv4 {{ table lsp4; {channel} }}; mpls {{ table mtab; }}; {options} }}",
            COMMON.split_once("mtab;").unwrap().1
        )
    };
    let link = "interface \"l*\" { hello 1; hold 3; };";
    let mut c = Chain::new(3, &text("", link, ""));
    c.log(1);
    let kept = [
        text("", "interface \"l0\" { hello 1; hold 9; }; interface \"l1\" { hello 2; };", ""),
        text("preference 170;", link, ""),
        text("import where net.len = 32; export where net.len = 32;", link, ""),
        text(
            "",
            &format!("{link} neighbor 192.0.2.1 {{ }}; accept targeted 192.0.2.0/24; targeted 192.0.2.77;"),
            "",
        ),
        text("", &format!("{link} reconnect time 60; recovery time 60 s;"), ""),
        text("", link, "label range dynamic { start 1000; length 500; };"),
    ];
    for t in &kept {
        c.configure(1, t);
        c.net.run(secs(5));
        let log = c.log(1);
        assert!(!log.iter().any(|m| m.contains("Session")), "{log:?}\n{t}");
        assert_eq!(c.net.check_paths("lsp4"), 6);
    }
    c.configure(1, &kept[1]);
    c.net.run(secs(1));
    assert!(c.cli(1, "show route table lsp4").contains("(170/10)"));
    c.configure(1, &text("", link, "").replace("mpls { table mtab; }", "mpls { table mtab; import none; }"));
    c.net.run(secs(1));
    assert!(c.routes(1, "mtab").is_empty() && c.routes(1, "lsp4").len() == 2);
    // A neighbor hears about another hold time.
    c.configure(1, &text("", "interface \"l*\" { hello 500 ms; hold 2; };", ""));
    for _ in 0..5 {
        c.net.run(Btime::millis(1300));
        let text = c.cli(0, "show ldp interfaces");
        assert!(text.contains("expires in 2 s") || text.contains("expires in 1 s"), "{text}");
    }
    // A filter of paths does not concern labels for others.
    c.configure(1, &text("import none;", link, ""));
    c.net.run(secs(1));
    assert!(c.routes(1, "lsp4").is_empty() && c.routes(1, "mtab").len() == 2);
    assert!(!c.log(1).iter().any(|m| m.contains("Session")));
    // One neighbor has a new session, or all of them have.
    c.configure(1, &text("", &format!("{link} neighbor 192.0.2.1 {{ ttl security off; }};"), ""));
    c.net.run(secs(5));
    let log = c.log(1);
    let is_up = |log: &[String], router: &str| log.iter().any(|m| m.contains(&format!("{router} is up")));
    assert!(is_up(&log, "192.0.2.1") && !is_up(&log, "192.0.2.3"), "{log:?}");
    for t in [
        text("", &format!("{link} keepalive time 60;"), ""),
        text("", &format!("{link} explicit null;"), ""),
        text("", &format!("{link} transport address 10.0.0.2;"), ""),
        text("", link, ""),
        text("", link, "label range dynamic { start 2000; length 100; };"),
    ] {
        c.configure(1, &t);
        c.net.run(secs(20));
        let log = c.log(1);
        assert!(is_up(&log, "192.0.2.1") && is_up(&log, "192.0.2.3"), "{log:?}\n{t}");
        assert_eq!(c.net.check_paths("lsp4"), 6, "{t}");
    }
    assert!(c.routes(1, "mtab").iter().all(|r| r.starts_with("20")), "{:?}", c.routes(1, "mtab"));
    // An interface is taken away.
    c.configure(1, &text("", "interface \"l0\" { hello 1; hold 3; };", ""));
    c.net.run(secs(10));
    assert_eq!(sessions(&c.net, c.nodes[1]), "1 of 1 sessions");
    let text = c.cli(1, "show ldp bindings 192.0.2.3");
    assert!(text.contains("via 10.0.1.3 on l1: l1 is not an interface of l"), "{text}");
}

/// Hellos to an address make a session between routers which are not on one link. Such a neighbor is never a next
/// hop.
#[test]
fn targeted_neighbors() {
    let mut c = Chain::new(4, &usual());
    let (first, last) = (c.addr(0), c.addr(3));
    c.configure(0, &ldp("table lsp4;", &format!("targeted {last} {{ hello 1; hold 3; }};")));
    c.net.run(secs(5));
    assert!(!c.cli(3, "show ldp neighbors").contains(&first.to_string()));
    c.configure(3, &ldp("table lsp4;", "accept targeted 192.0.2.0/30;"));
    c.net.run_until("a session", secs(20), |net| sessions(net, 0) == "2 of 2 sessions");
    c.net.run(secs(1));
    let text = c.cli(0, "show ldp interfaces");
    assert!(text.contains(&format!("{last} from {last}")), "{text}");
    assert!(c.cli(0, "show ldp bindings 192.0.2.4").contains("from 192.0.2.4: implicit null"));
    assert_eq!(c.net.check_paths("lsp4"), 12);
    // We ask others now, and then nobody any more.
    let sockets = |c: &Chain| {
        let all = c.net.lab(c.nodes[0]).core.socks.iter();
        all.filter(|(_, s)| s.par.ty == SkType::Udp).count()
    };
    let before = sockets(&c);
    c.configure(0, &ldp("table lsp4;", "targeted 192.0.2.77;"));
    c.net.run_until("its end", secs(20), |net| sessions(net, 3) == "1 of 1 sessions");
    assert_eq!(sockets(&c), before);
    c.configure(0, &usual());
    assert_eq!(sockets(&c), before - 1);
}

/// The end of our connections is there later than the protocol, is removed, and comes again.
#[test]
fn transport_address() {
    let mut c = Chain::new(2, &usual());
    let n = c.nodes[0];
    c.configure(0, &ldp("table lsp4;", "transport address 192.0.2.77;"));
    assert_eq!(sessions(&c.net, n), "Waiting for address 192.0.2.77");
    let log = c.log(0);
    let warnings = log.iter().filter(|m| m.contains("192.0.2.77 is not an address of this router"));
    assert_eq!(warnings.count(), 1, "{log:?}");
    assert!(c.cli(0, "show protocols all l").contains("Transport address:  192.0.2.77"));
    c.net.run(secs(5));
    let lo = |c: &mut Chain, addrs: &[&str]| {
        let flags = c.net.lab(n).core.if_find_by_name("lo").unwrap().flags.get();
        c.net.lab_mut(n).iface_flags("lo", 1, flags, addrs);
    };
    let nodes = c.nodes.clone();
    lo(&mut c, &["192.0.2.1/32", "192.0.2.77/32"]);
    c.net.run_until("paths", secs(60), |net| all_have_paths(net, &nodes));
    // Both addresses of the loopback are ends of paths.
    assert!(c.cli(1, "show ldp bindings 192.0.2.77").contains("from 192.0.2.1: implicit null"));
    lo(&mut c, &["192.0.2.1/32"]);
    c.net.run_until("the end", secs(20), |net| sessions(net, n) == "Waiting for address 192.0.2.77");
    assert!(c.routes(0, "lsp4").is_empty() && c.routes(0, "mtab").is_empty());
    c.net.run_until("the end at the neighbor", secs(20), |net| sessions(net, 1) != "1 of 1 sessions");
    lo(&mut c, &["192.0.2.1/32", "192.0.2.77/32"]);
    c.net.run_until("paths", secs(60), |net| all_have_paths(net, &nodes));
}

/// Two instances with the same address: each has neighbors of its own, and they share the port for connections.
#[test]
fn two_instances() {
    let two = "ipv4 table lsp4; ipv4 table lsp5; mpls domain labels; mpls table mtab;
        protocol ospf v2 o { ipv4 { import all; };
            area 0 { interface \"lo\" { stub; }; interface \"l*\" { type ptp; hello 2; dead 8; }; }; }
        protocol ldp l { ipv4 { table lsp4; }; mpls { table mtab; }; interface \"l0\" { hello 1; hold 3; }; }
        protocol ldp l2 { ipv4 { table lsp5; }; mpls { table mtab; }; interface \"l1\" { hello 1; hold 3; }; }";
    let mut net = Net::new(3);
    let [a, b, c] = [(); 3].map(|()| net.node(&[LDP, OSPF]));
    // The one in the middle waits for connections of one neighbor, and connects to the other one.
    net.link(&[b, a]);
    net.link(&[b, c]);
    net.configure(a, &usual());
    net.configure(b, two);
    net.configure(c, &usual());
    let paths = |net: &Net, table: &str| net.lab(b).routes(table).len();
    net.run_until("paths of both", secs(60), |net| paths(net, "lsp4") == 1 && paths(net, "lsp5") == 1);
    assert!(net.lab(b).routes("lsp4")[0].starts_with("192.0.2.1/32"));
    assert!(net.lab(b).routes("lsp5")[0].starts_with("192.0.2.3/32"));
    let text = net.cli(b, "show ldp bindings 192.0.2.1");
    let headings: Vec<_> = text.lines().filter(|l| l.contains("networks")).collect();
    assert!(headings.len() == 2 && headings[0].contains("l: 3 networks"), "{text}");
    // The end of one does not concern the other one.
    net.lab_mut(b).log();
    net.lab_mut(b).command("disable l");
    net.run(secs(10));
    assert_eq!((paths(&net, "lsp4"), paths(&net, "lsp5")), (0, 1));
    net.restart(c);
    net.run_until("the neighbor of the other one", secs(60), |net| {
        paths(net, "lsp5") == 1 && sessions(net, c) == "1 of 1 sessions"
    });
    net.lab_mut(b).command("enable l");
    net.run_until("paths of both again", secs(60), |net| paths(net, "lsp4") == 1 && paths(net, "lsp5") == 1);
}

/// A neighbor uses a label as soon as it knows it. So the entry is in the kernel before, wherever paths go.
#[test]
fn entries_come_before_labels() {
    let pipe = "protocol pipe p { table lsp4; peer table master4; export all; import none; }";
    for (table, more) in [("lsp4", ""), ("master4", ""), ("lsp4", pipe)] {
        let mut net = Net::new(4);
        let [a, b, c] = [(); 3].map(|()| net.node(&[LDP, OSPF, STATIC, PIPE, &FORWARDER]));
        net.link(&[a, b]);
        net.link(&[b, c]);
        let text = |channel: &str| ldp(channel, "debug { packets };");
        net.configure(a, &usual());
        let forwarder = "protocol forwarder { mpls { table mtab; export all; }; }";
        net.configure(b, &format!("{} {more} {forwarder}", text(&format!("table {table};"))));
        net.configure(c, &usual());
        net.run_until("paths", secs(60), |net| has_path(net, a, c));
        net.run(secs(5));
        net.lab_mut(b).log();
        let statics: String = (1..=100).map(|i| format!("route 198.51.100.{i}/32 via \"l1\"; ")).collect();
        let statics = format!("protocol static s {{ ipv4; {statics} }}");
        net.configure(
            c,
            &format!("{} {statics}", usual().replacen("import all;", "import all; export all;", 1)),
        );
        let count = |net: &Net| net.lab(a).routes("lsp4").len();
        net.run_until("paths to all", secs(60), |net| count(net) == 102);
        let log = net.lab_mut(b).log();
        let mut announced = 0;
        for (i, line) in log.iter().enumerate() {
            let Some((_, text)) = line.split_once("Sending to 192.0.2.1: Label Mapping 198.51.100.") else {
                continue;
            };
            let label = text.split_whitespace().last().unwrap();
            let entry = format!("installed label {label}");
            assert!(log[..i].contains(&entry), "{table}: {line} comes before its entry");
            announced += 1;
        }
        assert!(announced >= 100, "{announced} labels");
    }
}

/// The text of a configuration with a protocol `kernel` which accepts labels below a limit
fn with_kernel(limit: u32, options: &str) -> String {
    format!(
        "{} protocol forwarder k {{ mpls {{ table mtab; export all; }}; limit {limit}; }}",
        ldp("table lsp4;", options)
    )
}
/// Three routers, the one in the middle with a protocol `kernel`
fn chain_with_kernel(limit: u32) -> Chain {
    let mut net = Net::new(6);
    let nodes = [(); 3].map(|()| net.node(&[LDP, OSPF, STATIC, PIPE, &FORWARDER])).to_vec();
    net.link(&nodes[..2]);
    net.link(&nodes[1..]);
    for (n, text) in nodes.iter().zip([usual(), with_kernel(limit, ""), usual()]) {
        net.configure(*n, &text);
    }
    Chain { net, nodes }
}
fn state_of(c: &Chain, i: usize) -> (&'static str, String) {
    (c.net.lab(c.nodes[i]).state("l"), sessions(&c.net, c.nodes[i]))
}
/// From which interfaces protocol `ldp` wants labels
fn used_ifaces(c: &Chain, i: usize) -> Vec<String> {
    let core = &c.net.lab(c.nodes[i]).core;
    let l = core.find_proto("l").unwrap();
    let used = core.mpls_used_ifaces().filter(|(_, users)| users.contains(&l));
    let mut names: Vec<_> = used.map(|(i, _)| i.name.to_string()).collect();
    names.sort();
    names
}
fn count_of(log: &[String], what: &str) -> usize {
    log.iter().filter(|l| l.contains(what)).count()
}

/// Nobody gets a label from a router whose kernel would drop packets with it.
#[test]
fn kernel_without_labels() {
    let mut c = chain_with_kernel(0);
    c.net.run(secs(20));
    let waiting = ("start", "Kernel has no MPLS".to_string());
    assert_eq!(state_of(&c, 1), waiting);
    let text = c.cli(0, "show ldp interfaces");
    assert!(!has_path(&c.net, 0, 1) && !text.contains("192.0.2.2"), "{text}");
    for what in ["neighbors", "interfaces", "bindings"] {
        let text = c.cli(1, &format!("show ldp {what}"));
        assert!(text.contains("l: Kernel has no MPLS") && text.lines().count() < 3, "{what}: {text}");
    }
    let text = c.cli(1, "show ldp bindings 192.0.2.1");
    assert!(text.contains("192.0.2.1/32: Kernel has no MPLS"), "{text}");
    // Its options may change meanwhile.
    c.configure(1, &with_kernel(0, "keepalive time 60;"));
    assert_eq!(state_of(&c, 1), waiting);
    assert_eq!(count_of(&c.log(1), "l: Kernel has no MPLS. Waiting"), 1);
    // Who starts it again wants to know why nothing happens.
    c.net.lab_mut(c.nodes[1]).command("restart l");
    assert_eq!(
        (state_of(&c, 1), count_of(&c.log(1), "l: Kernel has no MPLS. Waiting")),
        (waiting.clone(), 1)
    );

    c.configure(1, &with_kernel(5000, "keepalive time 60;"));
    c.wait_for_paths();
    // Another limit is no reason for anything.
    c.configure(1, &with_kernel(6000, "keepalive time 60;"));
    c.net.run(secs(5));
    let log = c.log(1);
    assert!(count_of(&log, "is down") == 0 && count_of(&log, "no protocol kernel") == 0, "{log:?}");
    c.log(0);
    // Two changes before the end
    c.configure(1, &with_kernel(1, "keepalive time 60;"));
    c.configure(1, &with_kernel(0, "keepalive time 60;"));
    c.net.run(secs(2));
    assert_eq!(state_of(&c, 1), waiting);
    assert!(count_of(&c.log(0), "is down: neighbor says: Shutdown") == 1, "the neighbor was not told");
    assert!(
        c.routes(0, "lsp4").is_empty() && c.routes(1, "lsp4").is_empty() && c.routes(1, "mtab").is_empty()
    );
    assert_eq!(count_of(&c.log(1), "Kernel does not accept our labels"), 1);
    c.configure(1, &with_kernel(5000, ""));
    c.wait_for_paths();
}

/// Without a protocol `kernel` for labels nothing is known about them. When it restarts, that is no news.
#[test]
fn end_of_the_kernel() {
    let mut c = chain_with_kernel(5000);
    c.wait_for_paths();
    let warning = "l: Packets with our labels are dropped, as no protocol kernel has the channel 'mpls'";
    let restart = |c: &mut Chain| c.net.lab_mut(c.nodes[1]).command("restart k");
    restart(&mut c);
    c.net.run(secs(5));
    let log = c.log(1);
    assert!(count_of(&log, warning) == 0 && count_of(&log, "is down") == 0, "{log:?}");
    // The same for one with another name, as that of unnamed protocols depends on their order
    for name in ["k2", "k"] {
        c.configure(1, &with_kernel(5000, "").replace("forwarder k ", &format!("forwarder {name} ")));
        c.net.run(secs(5));
        let log = c.log(1);
        assert!(log.contains(&format!("Adding protocol {name}")), "{log:?}");
        assert!(count_of(&log, warning) == 0 && count_of(&log, "is down") == 0, "{log:?}");
    }
    c.net.lab_mut(c.nodes[1]).command("disable k");
    c.net.run(secs(5));
    let log = c.log(1);
    assert!(count_of(&log, warning) == 1 && count_of(&log, "is down") == 0, "{log:?}");
    assert_eq!(state_of(&c, 1), ("up", "2 of 2 sessions".into()));
    c.net.lab_mut(c.nodes[1]).command("enable k");
    // Somebody who waits does not begin just because the protocol restarts.
    c.configure(1, &with_kernel(0, ""));
    c.net.run(secs(5));
    c.log(1);
    restart(&mut c);
    c.net.run(secs(5));
    assert_eq!((state_of(&c, 1).0, c.log(1)), ("start", vec!["Restarting protocol k".to_string()]));
    let waiting = with_kernel(0, "");
    for name in ["k2", "k"] {
        c.configure(1, &waiting.replace("forwarder k ", &format!("forwarder {name} ")));
        c.net.run(secs(5));
        assert_eq!((state_of(&c, 1).0, count_of(&c.log(1), "l: ")), ("start", 0));
    }
    // The same when something else changes in this moment.
    let lab = c.net.lab_mut(c.nodes[1]);
    lab.cli("restart k");
    let flags = lab.core.if_find_by_name("l0").unwrap().flags.get();
    lab.iface_flags("l0", 2, flags, &["10.0.0.2/24", "10.7.0.1/24"]);
    c.net.run(secs(5));
    assert_eq!((state_of(&c, 1).0, c.log(1)), ("start", vec!["Restarting protocol k".to_string()]));
    // Nobody can answer any more.
    c.configure(1, &ldp("table lsp4;", ""));
    c.wait_for_paths();
    assert_eq!(count_of(&c.log(1), warning), 1);
}

/// Labels which a router has heard from another one
fn labels_from(c: &mut Chain, i: usize, router: &str) -> Vec<u32> {
    let text = c.cli(i, "show ldp bindings");
    let of_router = text.lines().filter_map(|l| l.trim().strip_prefix(&format!("from {router}: label ")));
    let mut labels: Vec<_> = of_router.map(|l| l.parse().unwrap()).collect();
    labels.sort_unstable();
    labels
}

/// The kernel accepts just some labels of our range. Neighbors get none which it would drop.
#[test]
fn kernel_with_few_labels() {
    let mut c = chain_with_kernel(1001);
    let problem =
        "l: Kernel accepts only labels below 1001, some networks have none. Protocol kernel has logged";
    let wait = |c: &mut Chain, want: &[u32]| {
        for _ in 0..30 {
            c.net.run(secs(1));
            let found = labels_from(c, 0, "192.0.2.2");
            if found == want {
                return;
            }
        }
        panic!("labels {want:?}, not {:?}", labels_from(c, 0, "192.0.2.2"));
    };
    wait(&mut c, &[1000]);
    c.net.run(secs(20));
    let text = c.cli(1, "show ldp bindings");
    assert!(text.contains("no label, there is no free one"), "{text}");
    assert_eq!((labels_from(&mut c, 0, "192.0.2.2"), count_of(&c.log(1), problem)), (vec![1000], 1));

    // The administrator does what the log says.
    c.configure(1, &with_kernel(10000, ""));
    c.wait_for_paths();
    let labels = labels_from(&mut c, 0, "192.0.2.2");
    assert!(labels.len() == 2 && labels[1] > 1000, "{labels:?}");
    let log = c.log(1);
    assert!(count_of(&log, "is down") == 0 && count_of(&log, "labels") == 0, "{log:?}");
    // The next labels are higher, as those which were not used yet are given first.
    c.net.lab_mut(c.nodes[1]).command("restart l");
    c.wait_for_paths();
    let labels = labels_from(&mut c, 0, "192.0.2.2");
    c.log(0);
    c.log(1);
    // Labels which are still in use are fine.
    c.configure(1, &with_kernel(labels[1] + 1, ""));
    c.net.run(secs(5));
    assert_eq!(count_of(&c.log(1), "is down"), 0);
    // They are not any more, and there are lower ones.
    c.configure(1, &with_kernel(labels[1], ""));
    c.net.run(secs(2));
    let is_told = count_of(&c.log(0), "neighbor says: Shutdown") == 1;
    assert!(is_told && count_of(&c.log(1), "Kernel does not accept our labels") == 1);
    c.wait_for_paths();
    let lower = labels_from(&mut c, 0, "192.0.2.2");
    assert!(lower.len() == 2 && lower[1] < labels[1], "{lower:?}");
    // None of the range is accepted.
    c.configure(1, &with_kernel(500, ""));
    c.net.run(secs(20));
    assert_eq!((state_of(&c, 1).0, labels_from(&mut c, 0, "192.0.2.2")), ("up", vec![]));
    assert_eq!(count_of(&c.log(1), "l: Kernel accepts only labels below 500, some networks have none"), 1);
}

/// It turns out when we need labels that the kernel accepts none, although protocol `kernel` may change its settings. No
/// neighbor hears about any.
#[test]
fn settings_cannot_be_changed() {
    let mut c = chain_with_kernel(0);
    let debug = ldp("table lsp4;", "debug { packets };");
    c.configure(0, &debug);
    c.net.run(secs(20));
    c.log(0);
    c.configure(1, &with_kernel(5000, "").replace("limit 5000;", "limit 5000; read only;"));
    c.net.run(secs(20));
    assert_eq!(state_of(&c, 1), ("start", "Kernel has no MPLS".into()));
    let log = c.log(0);
    let heard: Vec<_> = log.iter().filter(|l| l.contains("Received") && l.contains("abel 1")).collect();
    assert!(count_of(&log, "Received") > 0 && heard.is_empty(), "{heard:?}");
    c.configure(1, &with_kernel(5000, ""));
    c.wait_for_paths();
    let log = c.log(0);
    assert!(log.iter().any(|l| l.contains("Received") && l.contains("abel 1")), "{log:?}");
}

/// Both the kernel and our address are missing.
#[test]
fn several_obstacles() {
    let mut c = chain_with_kernel(0);
    let options = "transport address 192.0.2.77;";
    c.configure(1, &with_kernel(0, options));
    c.net.run(secs(2));
    assert_eq!(state_of(&c, 1).1, "Kernel has no MPLS");
    c.configure(1, &with_kernel(5000, options));
    assert_eq!(state_of(&c, 1), ("start", "Waiting for address 192.0.2.77".into()));
    // An interface which is taken out meanwhile accepts no labels any more.
    assert_eq!(used_ifaces(&c, 1), ["l0", "l1"]);
    let one = |text: String| text.replace("interface \"l*\" { hello 1", "interface \"l0\" { hello 1");
    c.configure(1, &one(with_kernel(5000, options)));
    assert_eq!(used_ifaces(&c, 1), ["l0"]);
    let text = c.cli(1, "show ldp neighbors");
    assert!(text.contains("l: Waiting for address 192.0.2.77") && text.lines().count() < 3, "{text}");
    assert_eq!(count_of(&c.log(1), "192.0.2.77 is not an address of this router"), 1);
    c.configure(1, &with_kernel(5000, ""));
    c.wait_for_paths();
}

/// Somebody who waits looks at all interfaces once, not after each one which he hears of. With 3000 of them, the daemon did
/// nothing else for 8 s.
#[test]
fn many_interfaces_while_waiting() {
    let mut l = Lab::new(&[LDP, &FORWARDER]);
    for i in 0..3000 {
        l.iface(&format!("l{i}"), i + 1, &[&format!("10.{}.{}.1/24", i / 256, i % 256)]);
    }
    let began = std::time::Instant::now();
    l.configure(
        "ipv4 table lsp4; mpls domain labels; mpls table mtab;
        protocol ldp l { ipv4 { table lsp4; }; mpls { table mtab; }; interface \"l*\"; }
        protocol forwarder k { mpls { table mtab; export all; }; limit 0; }",
    );
    assert_eq!((l.state("l"), l.core.mpls_used_ifaces().count()), ("start", 3000));
    assert!(began.elapsed().as_secs() < 3, "{:?}", began.elapsed());
}

/// Labels are accepted from links with neighbors only, and from the loopback when explicit null is above others.
#[test]
fn interfaces_with_labels() {
    let mut c = chain_with_kernel(5000);
    let n = c.nodes[1];
    let used = |c: &Chain| used_ifaces(c, 1);
    c.net.run(secs(1));
    assert_eq!(used(&c), ["l0", "l1"]);
    let just_one = |options: &str| {
        with_kernel(5000, options).replace("interface \"l*\" { hello 1", "interface \"l0\" { hello 1")
    };
    c.configure(1, &just_one(""));
    c.net.run(secs(1));
    assert_eq!(used(&c), ["l0"]);
    c.configure(1, &just_one("explicit null;"));
    c.net.run(secs(1));
    assert_eq!(used(&c), ["l0", "lo"]);
    // While it is down, the neighbor keeps our labels.
    let flags = c.net.lab(n).core.if_find_by_name("l0").unwrap().flags.get();
    c.net.lab_mut(n).iface_flags("l0", 2, flags - IfFlags::LINK_UP, &["10.0.0.2/24"]);
    c.net.run(secs(1));
    assert_eq!(used(&c), ["l0", "lo"]);
    // It is removed from the configuration then.
    c.configure(
        1,
        &with_kernel(5000, "").replace("interface \"l*\" { hello 1", "interface \"l1\" { hello 1"),
    );
    c.net.run(secs(1));
    assert_eq!(used(&c), ["l1"]);
    c.net.lab_mut(n).iface_flags("l0", 2, flags, &["10.0.0.2/24"]);
    // The administrator hears about all settings, while we wait for one of them.
    c.configure(1, &with_kernel(0, ""));
    c.net.run(secs(1));
    assert_eq!((state_of(&c, 1).0, used(&c)), ("start", vec!["l0".to_string(), "l1".into()]));
    c.net.lab_mut(n).command("disable l");
    assert_eq!(used(&c), [""; 0]);
}

/// Few labels are reported in time, and the ones which come back are used.
#[test]
fn shortage_of_labels() {
    let text = |count: usize| {
        let routes: String = (0..count).map(|i| format!("route 198.51.100.{i}/32 via 10.0.0.2; ")).collect();
        format!(
            "ipv4 table lsp4; mpls domain labels {{ label range dynamic {{ start 1000; length 20; }}; }};
             mpls table mtab; {} protocol static s {{ ipv4; {routes} }}
             protocol forwarder k {{ mpls {{ table mtab; export all; }}; }}
             protocol ldp l {{ ipv4 {{ table lsp4; }}; mpls {{ table mtab; }}; interface \"l*\" {{ hello 1; hold 3; }}; }}",
            COMMON.split_once("mtab;").unwrap().1
        )
    };
    let mut c = Chain::new(2, &usual());
    let few = |c: &mut Chain, count| {
        c.configure(0, &text(count));
        c.net.run(secs(20));
        let log = c.log(0);
        let has = |what: &str| log.iter().any(|m| m.contains(what));
        (labels_in_use(&mut c.net, 0), has("of 20 labels are used"), has("No free labels"))
    };
    assert_eq!(few(&mut c, 10), (11, false, false));
    assert_eq!(few(&mut c, 17), (18, true, false));
    assert_eq!(few(&mut c, 18), (19, false, false));
    assert_eq!(few(&mut c, 25), (20, false, true));
    assert_eq!(few(&mut c, 5), (6, false, false));
    assert_eq!(few(&mut c, 19), (20, true, false));
    assert_eq!(c.net.check_paths("lsp4"), 2);
}

/// The protocol is started again. Neighbors may not know yet that its labels do not count any more, so these rest for 5 s (RFC 3478 3.3).
/// A range with twice as many labels is enough for paths at once, and nobody is told to make it longer.
#[test]
fn labels_rest_after_a_restart() {
    for length in [3, 6] {
        let mut c = Chain::new(4, &usual());
        let domain =
            format!("mpls domain labels {{ label range dynamic {{ start 1000; length {length}; }}; }}");
        let text = usual().replace("mpls domain labels;", &domain);
        assert_ne!(text, usual());
        c.configure(1, &text);
        c.net.run(secs(30));
        let labels = |c: &Chain| -> Vec<String> {
            c.routes(1, "mtab").iter().filter_map(|r| r.split(' ').next()).map(String::from).collect()
        };
        let before = labels(&c);
        assert_eq!(before.len(), 3, "{before:?}");
        c.log(1);
        c.net.lab_mut(1).command("restart l");
        for _ in 0..45 {
            c.net.run(Btime::millis(100));
            let now = labels(&c);
            assert!(now.iter().all(|l| !before.contains(l)), "{now:?}, before: {before:?}");
        }
        assert_eq!(labels(&c).len(), if length == 3 { 0 } else { 3 });
        c.net.run(secs(10));
        assert_eq!(labels(&c).len(), 3);
        check_all(&mut c.net, &[0, 1, 2, 3]);
        let has_warned = c.log(1).iter().any(|m| m.contains("labels are used"));
        assert_eq!(has_warned, length == 3);
    }
}

/// A router does not speak LDP, and never did. The one before it takes labels off for it, and does so again as soon as OSPF has found it
/// after a failure of the link, and after a restart of the protocol. One which has spoken it is waited for.
#[test]
fn known_router_without_ldp() {
    let text = usual().replace("{ hello 1; hold 3; }", "");
    let mut net = Net::new(1);
    let nodes: Vec<_> = (0..3).map(|_| net.node(&[LDP, OSPF])).collect();
    nodes.windows(2).for_each(|w| _ = net.link(w));
    nodes.iter().for_each(|n| net.configure(*n, if *n == 2 { COMMON } else { &text }));
    let to = net.addr(2);
    let works = |net: &Net| has_path(net, 0, 2) && net.walk_path(0, "lsp4", to).is_ok();
    let took = net.run_until("the first path", secs(60), works);
    assert!(took > secs(14), "{took}");
    let fail = |net: &mut Net| {
        net.cut(1, true);
        net.run(secs(20));
        assert!(!works(net));
        net.cut(1, false);
    };
    fail(&mut net);
    net.run_until("the path after a failure of the link", secs(10), works);
    net.lab_mut(1).command("restart l");
    net.run_until("the path after a restart", secs(3), works);

    net.configure(2, &text);
    net.run(secs(20));
    net.configure(2, COMMON);
    net.run(secs(40));
    assert!(works(&net));
    fail(&mut net);
    net.run(secs(12));
    assert!(net.cli(1, "show route table master4").contains("192.0.2.3/32") && !works(&net));
    net.run_until("the last path", secs(20), works);
}

/// Four routers in a ring, whose OSPF restarts gracefully. With a pipe, it has a table of its own.
fn graceful_ring(has_pipe: bool) -> (Net, Vec<NodeId>) {
    let usual = usual();
    let ospf = "ospf v2 o { graceful restart; ipv4 { import all; }";
    let mut text = usual.replace("ospf v2 o { ipv4 { import all; }", ospf);
    assert_ne!(text, usual);
    if has_pipe {
        let with_table = ospf.replace("ipv4 {", "ipv4 { table igp4;");
        let pipe = "protocol pipe p { table master4; peer table igp4; import all; export none; }";
        text = format!("ipv4 table igp4; {} {pipe}", text.replace(ospf, &with_table));
    }
    let mut net = Net::new(5);
    let nodes: Vec<_> = (0..4).map(|_| net.node(&[LDP, OSPF, PIPE])).collect();
    (0..4).for_each(|i| _ = net.link(&[nodes[i], nodes[(i + 1) % 4]]));
    nodes.iter().for_each(|n| net.configure(*n, &text));
    wait_for_all(&mut net, &nodes);
    net.run(secs(20));
    (net, nodes)
}
fn recovers(net: &mut Net) -> bool {
    net.cli(1, "show status").contains("Graceful restart recovery in progress")
}
const SILENT: Quality = Quality { loss: 100, delay: 10..11 };

/// The daemon is upgraded, and one neighbor is slower than the others. OSPF leaves out routes over it until it is back, as
/// routers on other ways still send these packets here (RFC 3623 2.1). So there is no path then, and others stay as they were. That
/// does not depend on where OSPF has its routes, nor on LDP, which may be started again meanwhile.
#[test]
fn slow_neighbor_in_a_recovery() {
    for (has_pipe, restarts) in [(false, false), (true, false), (false, true)] {
        let (mut net, nodes) = graceful_ring(has_pipe);
        let paths = |net: &Net| net.lab(1).routes("lsp4");
        let before = paths(&net);
        // The way to router 2 has one link, or three around the ring, and there are two equal ones to router 3.
        assert!(before.contains(&"192.0.2.3/32 unicast 10.0.1.3%l1 [l]".to_string()), "{before:?}");
        assert!(before[2].contains("10.0.0.1%l0") && before[2].contains("10.0.1.3%l1"), "{before:?}");
        net.restart_gracefully(1);
        net.set_quality(1, SILENT);
        let mut steps = 0;
        while recovers(&mut net) {
            steps += 1;
            assert!(steps < 1000, "the recovery does not end");
            if steps == 10 && restarts {
                net.lab_mut(1).command("restart l");
            }
            if steps == 60 {
                assert_eq!(paths(&net).len(), 2, "{:?}", paths(&net));
                net.set_quality(1, Quality::default());
            }
            net.run(Btime::millis(100));
            for (to, way) in paths(&net).iter().map(|r| r.split_once(" unicast ").unwrap()) {
                let usual = before.iter().find(|r| r.starts_with(to)).unwrap();
                let hops: Vec<_> = way.split(' ').filter(|w| w.contains('%')).collect();
                let is_known = hops.iter().all(|hop| usual.split(' ').any(|w| w == *hop));
                assert!(!hops.is_empty() && is_known, "{to} after {steps} steps: {way}, usual: {usual}");
            }
        }
        assert!(steps > 60, "{steps}");
        // Services have their paths before unknown routes are removed from the kernel. That a protocol which has started
        // again meanwhile is waited for cannot be expected.
        assert!(paths(&net).len() == 3 || restarts);
        net.run(secs(5));
        wait_for_all(&mut net, &nodes);
        check_all(&mut net, &nodes);
    }
}

/// A neighbor does not come back after an upgrade, and nobody notices: the link is up, but loses everything. OSPF waits until its
/// grace period is over, and others go on with what they know. Whoever has a path gets its packets to the right router all the time.
#[test]
fn lost_neighbor_in_a_recovery() {
    let (mut net, nodes) = graceful_ring(false);
    net.restart_gracefully(1);
    net.set_quality(1, SILENT);
    let others = || nodes.iter().flat_map(|a| nodes.iter().map(move |b| (*a, *b))).filter(|(a, b)| a != b);
    // After 120 s in all, link states change as after any failure.
    for steps in 0..1100 {
        net.run(Btime::millis(100));
        for (a, b) in others().filter(|(a, b)| has_path(&net, *a, *b)).collect::<Vec<_>>() {
            // Router 2 cannot know that the link is broken.
            let fault = net.walk_path(a, "lsp4", net.addr(b)).err().filter(|f| f.kind != FaultKind::LinkDown);
            assert!(
                fault.is_none(),
                "{a} to {b} after {steps} steps: {fault:?}\n{}",
                state(&mut net, &nodes)
            );
        }
        // Paths to all others do not wait for the lost one.
        assert!(steps < 50 || has_path(&net, 1, 0) && has_path(&net, 1, 3) && has_path(&net, 0, 1));
        assert!(recovers(&mut net) && !has_path(&net, 1, 2));
    }
    net.run(secs(20));
    wait_for_all(&mut net, &nodes);
}

/// Nothing is left of a protocol which is disabled, and its labels are the last ones to be used again.
#[test]
fn end_and_beginning() {
    let mut c = Chain::new(3, &usual());
    let labels = |c: &mut Chain| {
        let text = c.cli(1, "show mpls labels");
        let of = |l: &str| l.split_whitespace().next()?.trim_start_matches("1030-").parse::<u32>().ok();
        text.lines().filter(|l| l.contains(" l ")).filter_map(of).collect::<Vec<_>>()
    };
    let before = labels(&mut c);
    assert_eq!(before.len(), 2);
    let n = c.nodes[1];
    c.net.lab_mut(n).command("disable l");
    assert!(c.routes(1, "lsp4").is_empty() && c.routes(1, "mtab").is_empty() && labels(&mut c).is_empty());
    c.net.run(secs(1));
    // The neighbors were told.
    let log = c.log(0);
    assert!(log.iter().any(|m| m.contains("is down: neighbor says: Shutdown")), "{log:?}");
    assert!(!has_path(&c.net, 0, 2));
    let text = c.cli(1, "show protocols all l");
    assert!(text.contains("Transport address:  192.0.2.2") && !text.contains("eighbors"), "{text}");
    c.net.lab_mut(n).command("enable l");
    c.wait_for_paths();
    let after = labels(&mut c);
    assert!(after.len() == 2 && after.iter().all(|l| !before.contains(l)), "{before:?} {after:?}");
    c.net.lab_mut(n).command("restart l");
    c.wait_for_paths();
}

/// Properties of next hops go from the route to the path. A route which has no metric gives none to it.
#[test]
fn weights() {
    let mut net = Net::new(5);
    let [a, b] = [(); 2].map(|()| net.node(&[LDP, OSPF, STATIC]));
    net.link(&[a, b]);
    net.link(&[a, b]);
    let ways = "via 10.0.0.2 weight 2 via 10.0.1.2 dev \"l1\" onlink weight 3";
    net.configure(a, &format!("{} protocol static {{ ipv4; route 198.51.100.1/32 {ways}; }}", usual()));
    net.configure(b, &format!("{} protocol static {{ ipv4; route 198.51.100.1/32 via \"lo\"; }}", usual()));
    net.run_until("the path", secs(60), |net| net.lab(a).routes("lsp4").len() == 2);
    net.run(secs(5));
    let text = net.cli(a, "show route table lsp4 all 198.51.100.1/32");
    assert!(text.contains("via 10.0.0.2 on l0 weight 2\n"), "{text}");
    assert!(text.contains("via 10.0.1.2 on l1 onlink weight 3\n"), "{text}");
    assert!(!text.contains("igp_metric"), "{text}");
}

/// `show mpls path` asks the protocol for the reason of a missing path.
#[test]
fn reasons() {
    let mut c = Chain::new(3, &usual());
    let describe = |c: &Chain, to: IpAddr| {
        let core = &c.net.lab(c.nodes[0]).core;
        let p = core.protos[core.find_proto("l").unwrap()].inst.as_ref().unwrap();
        p.path_describe(core, to).unwrap()
    };
    let far = c.addr(2);
    let text = describe(&c, far);
    assert!(text.starts_with("192.0.2.3/32: via 10.0.0.2 on l0: label ") && text.ends_with(" of 192.0.2.2"));
    let steps = c.cli(0, "show mpls path 192.0.2.3 table lsp4, master4");
    let label = text.split_whitespace().nth(6).unwrap();
    let expected = format!(
        "1031-192.0.2.3: path in table lsp4
   lsp4: 192.0.2.3/32 [l], metric 20
 \tvia 10.0.0.2 on l0 mpls {label}
   l: {text}
0000 
"
    );
    assert_eq!(steps, expected);
    assert_eq!(describe(&c, c.addr(0)), "192.0.2.1/32: ends at this router");
    assert_eq!(describe(&c, c.net.addr_on(1, 0)), "10.0.0.2/32: no route in master4");
    // The neighbor has a label for a network which we do not know.
    let far_route = "protocol static s { ipv4; route 198.51.100.1/32 via 10.0.1.3; }";
    c.configure(1, &format!("{} {far_route}", usual()));
    c.net.run(secs(5));
    let text = c.cli(0, "show ldp bindings 198.51.100.1");
    assert!(
        text.contains("198.51.100.1/32: no label, no route in master4\n \tfrom 192.0.2.2: label "),
        "{text}"
    );
    assert_eq!(describe(&c, IpAddr::parse("198.51.100.1").unwrap()), "198.51.100.1/32: no route in master4");
    // The next router has no label for it.
    c.configure(1, &ldp("table lsp4; export none;", ""));
    c.net.run(secs(5));
    let text = describe(&c, far);
    assert!(text.contains("192.0.2.2 has not announced a label (session up 0:00:"), "{text}");
    // It does not speak LDP there any more.
    c.configure(1, COMMON);
    c.net.run(secs(10));
    let text = describe(&c, far);
    assert_eq!(text, "192.0.2.3/32: via 10.0.0.2 on l0: no Hellos from this router");
    // Services with a label need a path, others may go on without.
    let steps = c.cli(0, "show mpls path 192.0.2.3 table lsp4");
    let expected = format!("1031-192.0.2.3: no path\n   lsp4: no route\n   l: {text}\n0000 \n");
    assert_eq!(steps, expected);
    let steps = c.cli(0, "show mpls path 192.0.2.3 table lsp4, master4");
    assert!(
        steps.starts_with("1031-192.0.2.3: path without labels in table master4\n   lsp4: no route\n"),
        "{steps}"
    );
    // A protocol which waits says so.
    let waiting = ldp("table lsp4;", "transport address 192.0.2.77;");
    c.configure(0, &waiting);
    c.net.run(secs(5));
    assert_eq!(describe(&c, far), "Waiting for address 192.0.2.77");
}

/// An interface gets another address, and loses all of them.
#[test]
fn addresses_of_a_link() {
    // OSPF needs some time for a way over the new address.
    let mut c = Chain::new(2, &ldp("table lsp4;", "keepalive time 60;"));
    let flags = c.net.lab(0).core.if_find_by_name("l0").unwrap().flags.get();
    let set = |c: &mut Chain, addrs: &[&str]| {
        c.net.lab_mut(0).iface_flags("l0", 2, flags, addrs);
        c.net.run(secs(10));
    };
    c.log(1);
    set(&mut c, &["10.0.0.1/24", "10.0.0.77/24"]);
    set(&mut c, &["10.0.0.77/24"]);
    c.wait_for_paths();
    assert!(c.cli(1, "show ldp interfaces").contains("192.0.2.1 from 10.0.0.77"));
    assert!(c.routes(1, "lsp4")[0].contains(" 10.0.0.77%l0 "), "{:?}", c.routes(1, "lsp4"));
    // The session does not depend on the addresses of the link.
    let log = c.log(1);
    assert!(!log.iter().any(|m| m.contains("Session")), "{log:?}");
    set(&mut c, &[]);
    assert_eq!(sessions(&c.net, 0), "No neighbors");
    assert!(c.routes(0, "lsp4").is_empty() && c.routes(1, "lsp4").is_empty());
    set(&mut c, &["10.0.0.1/24"]);
    c.wait_for_paths();
}

/// The router ID of the daemon changes, and with it our end of connections. Nothing is left of the old one.
#[test]
fn another_router_id() {
    let mut c = Chain::new(2, &usual());
    let nodes = c.nodes.clone();
    let listening = |net: &Net| {
        let passive = |s: &bird_core::sock::Sock| s.par.ty == bird_core::sock::SkType::TcpPassive;
        let sockets = net.lab(nodes[0]).core.socks.iter();
        sockets.filter(|(_, s)| passive(s)).map(|(_, s)| s.par.saddr.to_string()).collect::<Vec<_>>()
    };
    let flags = c.net.lab(0).core.if_find_by_name("lo").unwrap().flags.get();
    // Both are lower than that of the neighbor, which connects to us.
    c.net.lab_mut(0).iface_flags("lo", 1, flags, &["192.0.2.1/32", "1.0.0.1/32"]);
    for id in ["1.0.0.1", "192.0.2.1", "1.0.0.1"] {
        c.net.lab_mut(0).run(|core| {
            let text = format!("router id {id}; {}", usual());
            let cf = core.config_parse_str("test.conf", &text).unwrap();
            core.config_commit(cf, bird_core::conf::Reconfig::Hard, Btime::ZERO);
        });
        c.net.run(secs(3));
        let has_session = |net: &Net| {
            let core = &net.lab(nodes[1]).core;
            let p = core.protos[core.find_proto("l").unwrap()].inst.as_ref().unwrap();
            p.path_describe(core, IpAddr::parse(id).unwrap()).is_some_and(|t| t.contains(&format!("of {id}")))
        };
        c.net.run_until("a session with the new address", secs(60), has_session);
        assert_eq!(listening(&c.net), [id]);
    }
}
