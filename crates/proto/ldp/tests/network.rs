//! Networks of daemons with OSPF and LDP in one process. After every event, the walker of the test network
//! follows labels from each router to each other one, as Linux would forward them.
//!
//! `SEED`, `COUNT` and `ROUNDS` are for longer runs of `random_networks`, `TRACE=1` prints events and logs.

use bird_core::lib::{Btime, IpAddr, NetAddr};
use bird_testkit::net::{Net, NodeId, Quality};

const LDP: &bird_core::proto::ProtoClass = &bird_proto_ldp::LDP;
const OSPF: &bird_core::proto::ProtoClass = &bird_proto_ospf::OSPF;
const STATIC: &bird_core::proto::ProtoClass = &bird_proto_static::STATIC;
const PIPE: &bird_core::proto::ProtoClass = &bird_proto_pipe::PIPE;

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
fn usual() -> String {
    ldp("table lsp4; import all;", "")
}

fn has_path(net: &Net, from: NodeId, to: NodeId) -> bool {
    net.lab(from).table("lsp4").find_valid(&NetAddr::host(net.addr(to))).is_some()
}
/// Every router has a path to all others.
fn all_have_paths(net: &Net, nodes: &[NodeId]) -> bool {
    nodes.iter().all(|a| nodes.iter().all(|b| a == b || has_path(net, *a, *b)))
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
        let nodes: Vec<_> = (0..count).map(|_| net.node(&[LDP, OSPF, STATIC, PIPE])).collect();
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
    fn wait_for_paths(&mut self) -> Btime {
        let time = self.net.run_until("all paths", secs(120), |net| all_have_paths(net, &self.nodes));
        let count = self.nodes.len();
        assert_eq!(self.net.check_paths("lsp4"), count * (count - 1));
        time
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
        net.link(&[count - 1, 1]);
        nodes.iter().for_each(|n| net.configure(*n, &usual()));
        for _ in 0..number("ROUNDS", 2) {
            for _ in 0..6 {
                net.random_event();
                net.run(secs(5));
            }
            net.repair();
            net.run_until("paths to all", secs(180), |net| all_have_paths(net, &nodes));
            // Everything gets to rest: no old labels and no missing next hops.
            net.run(secs(30));
            assert_eq!(net.check_paths("lsp4"), count * (count - 1));
            for n in &nodes {
                assert_eq!(labels_in_use(&mut net, *n), count - 1, "router {n}\n{}", net.events());
                let hops = |table: &str| net.lab(*n).routes(table).join("\n").matches("10.0.").count();
                // Each next hop of OSPF is one of the path.
                assert_eq!(hops("lsp4"), hops("mtab"), "router {n}\n{}", net.events());
            }
        }
    }
}

/// Packets are lost, repeated and overtaken.
#[test]
fn bad_links() {
    let mut c = Chain::new(3, &ldp("table lsp4; import all;", "interface \"x\";"));
    for l in 0..2 {
        c.net.set_quality(l, Quality { loss: 15, delay: 10..300 });
    }
    c.net.restart(1);
    c.wait_for_paths();
}
