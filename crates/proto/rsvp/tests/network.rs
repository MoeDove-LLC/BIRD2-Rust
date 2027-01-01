//! Networks of daemons with OSPF and RSVP in one process. After every event, the walker of the test network
//! follows labels from each ingress to the end of its tunnels, as Linux would forward them.
//!
//! `SEED`, `COUNT` and `ROUNDS` are for longer runs of `random_networks`, `TRACE=1` prints events, messages and logs.

use bird_core::log::Level;
use bird_core::prelude::*;
use bird_testkit::kernel::FORWARDER;
use bird_testkit::net::{FaultKind, LinkId, Net, NodeId};
use bird_testkit::Lab;

const RSVP: &ProtoClass = &bird_proto_rsvp::RSVP;
const OSPF: &ProtoClass = &bird_proto_ospf::OSPF;
const STATIC: &ProtoClass = &bird_proto_static::STATIC;
const PIPE: &ProtoClass = &bird_proto_pipe::PIPE;

fn secs(n: i64) -> Btime {
    Btime::secs(n)
}

/// OSPF on links between two routers, and tables for RSVP
const COMMON: &str = "ipv4 table lsp4; mpls domain labels; mpls table mtab;
    protocol ospf v2 o { ipv4 { import all; };
        area 0 { interface \"lo\" { stub; }; interface \"l*\" { type ptp; hello 2; dead 8; }; }; }";

fn rsvp(options: &str) -> String {
    let debug = if std::env::var_os("TRACE").is_some() { "debug { packets, events };" } else { "" };
    format!(
        "{COMMON} protocol rsvp r {{ {debug} ipv4 {{ table lsp4; }}; mpls {{ table mtab; }};
            interface \"l*\" {{ refresh 5; hello 1; }}; {options} }}"
    )
}

/// A protocol `kernel` which accepts labels below a limit
fn forwarder(limit: u32) -> String {
    format!("protocol forwarder k {{ mpls {{ table mtab; export all; }}; limit {limit}; }}")
}

/// Routers in a line. The first one has the given tunnels.
struct Chain {
    net: Net,
    nodes: Vec<NodeId>,
}
impl Chain {
    fn new(count: usize, tunnels: &str) -> Chain {
        let mut net = Net::new(1);
        let nodes: Vec<_> = (0..count).map(|_| net.node(&[RSVP, OSPF, STATIC, &FORWARDER])).collect();
        for w in nodes.windows(2) {
            net.link(w);
        }
        for n in &nodes {
            net.configure(*n, &rsvp(if *n == 0 { tunnels } else { "" }));
        }
        Chain { net, nodes }
    }
    fn wait_for_path(&mut self, to: usize) {
        wait_for_path(&mut self.net, 0, to);
    }
    fn cli(&mut self, i: usize, command: &str) -> String {
        self.net.cli(self.nodes[i], command)
    }
    fn routes(&self, i: usize, table: &str) -> Vec<String> {
        self.net.lab(self.nodes[i]).routes(table)
    }
    /// Those of the first router
    fn addresses_of_lo(&mut self, addrs: &[&str]) {
        let flags = self.net.lab(0).core.if_find_by_name("lo").unwrap().flags.get();
        self.net.lab_mut(0).iface_flags("lo", 1, flags, addrs);
    }
    fn log(&mut self, i: usize) -> Vec<String> {
        self.net.lab_mut(self.nodes[i]).log()
    }
    fn log_level(&mut self, i: usize, level: Level) -> Vec<String> {
        self.net.lab_mut(self.nodes[i]).log_level(level)
    }
}
fn has_path(net: &Net, from: NodeId, to: NodeId) -> bool {
    net.lab(from).table("lsp4").find_valid(&NetAddr::host(net.addr(to))).is_some()
}
fn wait_for_path(net: &mut Net, from: NodeId, to: NodeId) {
    for _ in 0..180 {
        if has_path(net, from, to) {
            return;
        }
        net.run(secs(1));
    }
    panic!("no path from {from} to {to}\n{}", state(net, &[from, to]));
}
/// What routers know, for messages of failed tests
fn state(net: &mut Net, nodes: &[NodeId]) -> String {
    let mut text = net.events();
    for n in nodes {
        for command in [
            "show ospf neighbors",
            "show route table master4",
            "show rsvp neighbors",
            "show rsvp interfaces",
            "show rsvp sessions",
            "show rsvp tunnels",
        ] {
            text += &format!("\nrouter {n}, {command}:\n{}", net.cli(*n, command));
        }
        text += &net.lab_mut(*n).log().join("\n");
    }
    text
}

/// Routers in a line, as `ldp` in their tests: the last but one takes the label off.
#[test]
fn chain() {
    let mut c = Chain::new(4, "tunnel \"one\" { to 192.0.2.4; record label; };");
    c.wait_for_path(3);
    assert_eq!(c.net.walk_path(0, "lsp4", c.net.addr(3)), Ok(4));
    let text = c.cli(0, "show route table lsp4 all");
    let path = text.split("192.0.2.4/32").nth(1).unwrap();
    assert!(path.contains("(180/30)") && path.contains("igp_metric: 30"), "{text}");
    // Our own label for the path leads to the same place.
    let own = path.lines().find_map(|l| l.trim().strip_prefix("mpls_label: ")).unwrap().to_string();
    let entries = c.routes(0, "mtab");
    let hop = |route: &str| route.split_once(' ').unwrap().1.to_string();
    assert_eq!((entries.len(), hop(&entries[0])), (1, hop(&c.routes(0, "lsp4")[0])), "{entries:?}");
    assert!(entries[0].starts_with(&own));
    assert_eq!(c.net.walk(0, &[own.parse().unwrap()], c.net.addr(3)), Ok(3));
    assert!(c.routes(2, "mtab")[0].ends_with(" unicast 10.0.2.4%l2 [r]"), "{:?}", c.routes(2, "mtab"));
    assert!(c.routes(3, "mtab").is_empty());

    let label = |c: &Chain, i: usize| c.routes(i, "mtab")[0].split_once(' ').unwrap().0.to_string();
    let (first, second) = (label(&c, 1), label(&c, 2));
    let text = c.cli(1, "show rsvp sessions");
    assert!(
        text.contains("1046-r: 1 LSPs\n LSP ")
            && text.contains(" of tunnel 1 from 192.0.2.1 to 192.0.2.4, \"one\"")
    );
    assert!(text.contains(&format!("from 10.0.0.1 on l0: label {first}\n")), "{text}");
    assert!(text.contains(&format!("to 10.0.1.3 on l1: label {second}\n")), "{text}");
    let text = c.cli(3, "show rsvp sessions r");
    assert!(text.contains("from 10.0.2.3 on l2: implicit null\n \tends here"), "{text}");
    let text = c.cli(0, "show rsvp sessions");
    assert!(text.contains("begins here\n \tto 10.0.0.2 on l0: label "), "{text}");
    let text = c.cli(0, "show rsvp tunnels");
    assert!(
        text.contains("one                 192.0.2.4       Up ") && text.contains(" 1  via 10.0.0.2 on l0\n"),
        "{text}"
    );
    let text = c.cli(0, "show rsvp tunnels \"one\"");
    assert!(
        text.contains("\"one\" to 192.0.2.4: up for 0:00:0") && text.contains("path 1: as the IGP says"),
        "{text}"
    );
    let way = format!("way: 10.0.0.2 (label {first}), 10.0.1.3 (label {second}), 10.0.2.4 (implicit null)");
    assert!(text.contains(&way), "{text}");
    assert!(c.cli(0, "show rsvp tunnels \"two\"").contains("9001 There is no tunnel \"two\""));
    c.net.run(secs(3));
    let text = c.cli(1, "show rsvp neighbors");
    assert!(text.contains("10.0.0.1        l0              Up            1  yes\n"), "{text}");
    let text = c.cli(1, "show rsvp interfaces");
    assert!(
        text.contains("l1              10.0.1.2            5.0     1.0  no           1       1\n"),
        "{text}"
    );
    let text = c.cli(1, "show mpls labels");
    assert!(text.contains(" r                LSP ") && !text.contains("no route"), "{text}");
    assert!(c.cli(0, "show mpls labels").contains("tunnels to 192.0.2.4\n"));
    let text = c.cli(1, "show protocols all r");
    assert!(text.contains(" 1 LSPs\n") && text.contains("Router address:     192.0.2.2"), "{text}");
    assert!(text.contains("1 of 9000 used") && text.contains("1, limit for others 10000"), "{text}");
    assert!(c.cli(0, "show protocols r").contains("1 of 1 tunnels, 1 LSPs"));
    assert_eq!(c.log_level(1, Level::Bug), [""; 0]);
}

/// Four routers in a ring, which are called a, b, c and d
struct Ring {
    net: Net,
    nodes: Vec<NodeId>,
    bc: LinkId,
    cd: LinkId,
}
impl Ring {
    fn new(tunnels: &str) -> Ring {
        let mut net = Net::new(2);
        let nodes: Vec<_> = (0..4).map(|_| net.node(&[RSVP, OSPF, STATIC, PIPE, &FORWARDER])).collect();
        let [_, bc, cd, _] = [[0, 1], [1, 2], [2, 3], [0, 3]].map(|m| net.link(&m));
        nodes.iter().for_each(|n| net.configure(*n, &rsvp(if *n == 0 { tunnels } else { "" })));
        Ring { net, nodes, bc, cd }
    }
    /// Routers on the path to c
    fn way(&self) -> Option<Vec<NodeId>> {
        let labels = self.net.lab(0).table("lsp4").find_valid(&NetAddr::host(self.net.addr(2)))?;
        let nh = &labels.best()?.attrs.nh[0];
        let second = (1..4).find(|n| (0..4).any(|l| self.net.addr_on(*n, l) == nh.gw))?;
        self.net.walk_path(0, "lsp4", self.net.addr(2)).ok()?;
        Some(if nh.labels.is_empty() { vec![0, second] } else { vec![0, second, 2] })
    }
    fn wait_for(&mut self, way: &[NodeId]) {
        for _ in 0..240 {
            if self.way().as_deref() == Some(way) {
                return;
            }
            self.net.run(Btime::millis(500));
        }
        let nodes = self.nodes.clone();
        panic!("the way is {:?} instead of {way:?}\n{}", self.way(), state(&mut self.net, &nodes));
    }
    fn log(&mut self, i: usize) -> Vec<String> {
        self.net.lab_mut(i).log()
    }
}

/// Paths of given hops are tried in their order: strict and loose steps, addresses of links and of loopbacks.
#[test]
fn given_hops() {
    let mut r = Ring::new("");
    // From a to c over d, although all ways are equal for the IGP
    let over_d = [
        "10.0.3.4; 10.0.2.3",
        "192.0.2.4; 192.0.2.3",
        "loose 192.0.2.4; loose 192.0.2.3",
        "10.0.3.0/24; 10.0.2.3; 192.0.2.3",
    ];
    for hops in over_d {
        r.net.configure(
            0,
            &rsvp(&format!("tunnel \"t\" {{ to 192.0.2.3; path {{ {hops}; }}; switch delay 1; }};")),
        );
        r.wait_for(&[0, 3, 2]);
        r.net.configure(
            0,
            &rsvp("tunnel \"t\" { to 192.0.2.3; path { 10.0.0.2; 192.0.2.3; }; switch delay 1; };"),
        );
        r.wait_for(&[0, 1, 2]);
    }
    let text = rsvp("tunnel \"t\" { to 192.0.2.3; path { 10.0.0.2; 10.0.1.3; }; path { 192.0.2.4; loose 192.0.2.3; }; path igp; switch delay 1; };");
    r.net.configure(0, &text);
    r.net.run(secs(5));
    r.wait_for(&[0, 1, 2]);
    r.log(0);
    // The second path is used while a link of the first one is cut far away.
    let (bc, cd) = (r.bc, r.cd);
    r.net.cut(bc, true);
    r.wait_for(&[0, 3, 2]);
    let log = r.log(0);
    assert!(has(&log, "Tunnel \"t\" is down: ") && has(&log, "Tunnel \"t\" is up, path 2"), "{log:?}");
    let text = r.net.cli(0, "show rsvp tunnels \"t\"");
    assert!(text.contains(
        "path 1: 10.0.0.2, 10.0.1.3\n \tpath 2: 192.0.2.4, loose 192.0.2.3\n \tpath 3: as the IGP says"
    ));
    assert!(
        text.contains("in use: LSP ") && text.contains(" on path 2 via 10.0.3.4 on l3, label "),
        "{text}"
    );
    assert!(text.contains("next attempt for a better path in "), "{text}");
    r.net.cut(bc, false);
    r.wait_for(&[0, 1, 2]);
    // Without any way, commands say why.
    r.net.cut(bc, true);
    r.net.cut(cd, true);
    r.log(0);
    r.net.run(secs(200));
    assert!(r.net.lab(0).routes("lsp4").is_empty() && r.net.lab(0).routes("mtab").is_empty());
    let text = r.net.cli(0, "show rsvp tunnels");
    assert!(text.contains(" Down "), "{text}");
    // Linux in the next router has no route for Path to the end, so nobody there sees it.
    let log = r.log(0);
    let count = |what: &str| log.iter().filter(|l| l.contains(what)).count();
    assert_eq!(count("cannot use path 1: No answer"), 1, "{log:?}");
    let why = "cannot use path 3: No route to the destination (from 192.0.2.1: no route in master4)";
    assert_eq!(count(why), 1, "{log:?}");
    r.net.repair();
    r.wait_for(&[0, 1, 2]);
}

/// The traffic goes over from one path to another one, and there is a right path at every moment. The label of the
/// router which stays on the path is another one.
#[test]
fn make_before_break() {
    let mut r = Ring::new("");
    let text =
        |hops: &str| rsvp(&format!("tunnel \"t\" {{ to 192.0.2.3; path {{ {hops}; }}; switch delay 3; }};"));
    r.net.configure(0, &text("10.0.0.2; 10.0.1.3"));
    r.wait_for(&[0, 1, 2]);
    r.log(0);
    for (hops, way) in
        [("10.0.3.4; 10.0.2.3", [0, 3, 2]), ("10.0.0.2; 10.0.1.3", [0, 1, 2])].iter().cycle().take(6)
    {
        r.net.configure(0, &text(hops));
        for _ in 0..100 {
            r.net.run(Btime::millis(100));
            assert_eq!(r.net.walk_path(0, "lsp4", r.net.addr(2)), Ok(3), "{hops}");
            // Our own label for the path stays the same.
            assert_eq!(r.net.lab(0).routes("mtab").len(), 1);
        }
        assert_eq!(r.way().as_deref(), Some(&way[..]));
        let names: Vec<_> = (0..4).map(|n| lsps(&mut r.net, n).len()).collect();
        assert_eq!(names.iter().sum::<usize>(), 3, "an old LSP is still there: {names:?}");
    }
    let log = r.log(0);
    assert!(!log.iter().any(|l| l.contains("is down")), "{log:?}");
}

/// Names of LSPs in a router
fn lsps(net: &mut Net, n: NodeId) -> Vec<String> {
    let text = net.cli(n, "show rsvp sessions");
    text.lines().filter_map(|l| l.trim().strip_prefix("LSP ")).map(Into::into).collect()
}

/// LSP IDs of our tunnels by their numbers
fn own_lsps(net: &mut Net, n: NodeId) -> Vec<(u16, u16)> {
    let own = format!(" from {} to ", net.addr(n));
    let numbers = |l: &String| {
        let mut words = l.split(' ');
        Some((words.nth(3)?.parse().ok()?, l.split(' ').next()?.parse().ok()?))
    };
    let mut all: Vec<_> = lsps(net, n).iter().filter(|l| l.contains(&own)).filter_map(numbers).collect();
    all.sort_unstable();
    all
}
fn has(log: &[String], what: &str) -> bool {
    log.iter().any(|l| l.contains(what))
}

/// Several tunnels to one router are one route. Each of them can fail.
#[test]
fn several_tunnels_to_one_router() {
    let mut r = Ring::new(
        "tunnel \"left\" { to 192.0.2.3; path { 10.0.0.2; 10.0.1.3; }; };
         tunnel \"right\" { to 192.0.2.3; path { 10.0.3.4; 10.0.2.3; }; };
         tunnel \"other\" { to 192.0.2.4; };",
    );
    let hops = |net: &Net| {
        let table = net.lab(0).table("lsp4");
        let best = table.find_valid(&NetAddr::host(net.addr(2))).and_then(|n| n.best());
        best.map_or(vec![], |r| {
            r.attrs.nh.iter().map(|nh| (nh.gw.to_string(), nh.weight)).collect::<Vec<_>>()
        })
    };
    let both = |net: &Net| hops(net) == [("10.0.0.2".to_string(), 0), ("10.0.3.4".to_string(), 0)];
    r.net.run_until("both tunnels", secs(60), both);
    r.net.run_until("the other one", secs(60), |net| has_path(net, 0, 3));
    assert_eq!(r.net.walk_path(0, "lsp4", r.net.addr(2)), Ok(4));
    // One label of ours is enough for them.
    assert_eq!(r.net.lab(0).routes("mtab").len(), 2);
    r.net.cut(r.bc, true);
    r.net.run_until("one tunnel", secs(5), |net| hops(net) == [("10.0.3.4".to_string(), 0)]);
    assert_eq!(r.net.walk_path(0, "lsp4", r.net.addr(2)), Ok(3));
    r.net.cut(r.bc, false);
    r.net.run_until("both tunnels again", secs(120), both);
}

/// OSPF has two equal ways, but only one of them has RSVP.
#[test]
fn equal_ways() {
    for (iface, way) in [("l0", [0, 1, 2]), ("l3", [0, 3, 2])] {
        let mut r = Ring::new("");
        let text = rsvp("tunnel \"t\" { to 192.0.2.3; };")
            .replace("\"l*\" { refresh", &format!("\"{iface}\" {{ refresh"));
        r.net.configure(0, &text);
        r.wait_for(&way);
    }
}

/// The first three routers are on one link, so a path may leave a router by the interface through which it came.
#[test]
fn link_of_several_routers() {
    let mut net = Net::new(3);
    let nodes: Vec<_> = (0..4).map(|_| net.node(&[RSVP, OSPF, STATIC])).collect();
    net.link(&nodes[..3]);
    net.link(&nodes[2..]);
    let tunnels = [
        "tunnel \"direct\" { to 192.0.2.3; };
         tunnel \"around\" { to 192.0.2.4; path { 10.0.0.2; 10.0.0.3; 10.0.1.4; }; };",
        "tunnel \"over a\" { to 192.0.2.4; path { loose 192.0.2.1; loose 192.0.2.4; }; };",
        "",
        "tunnel \"back\" { to 192.0.2.1; path { 10.0.1.3; 10.0.0.2; 10.0.0.1; }; };",
    ];
    for (n, tunnels) in nodes.iter().zip(tunnels) {
        net.configure(*n, &rsvp(tunnels).replace("type ptp; hello 2;", "hello 2; wait 4;"));
    }
    for (from, to, length) in [(0, 2, 2), (0, 3, 4), (1, 3, 4), (3, 0, 4)] {
        wait_for_path(&mut net, from, to);
        assert_eq!(net.walk_path(from, "lsp4", net.addr(to)), Ok(length), "from {from} to {to}");
    }
}

/// Tunnels keep their numbers and LSPs while others come and go, and with other options which do not concern them.
#[test]
fn reconfiguration() {
    let one = "tunnel \"one\" { to 192.0.2.3; };";
    let two = "tunnel \"two\" { to 192.0.2.3; };";
    let mut c = Chain::new(3, &format!("{two} {one}"));
    c.wait_for_path(2);
    c.net.run(secs(3));
    let before = own_lsps(&mut c.net, 0);
    assert_eq!(before.iter().map(|l| l.0).collect::<Vec<_>>(), [1, 2]);
    c.log(0);
    let text = rsvp(&format!("{one} {two}"));
    let kept = [
        format!("{} ", text.replace("refresh 5; hello 1;", "refresh 2; hello off;")),
        text.replace("refresh 5; hello 1;", "bfd;"),
        text.replace("table lsp4; };", "table lsp4; preference 170; };"),
        text.replace("table lsp4; };", "table lsp4; export where net.len = 32; };"),
        text.replace("protocol rsvp r {", "protocol rsvp r { igp o; limit 5;"),
        text.replace(
            "mpls domain labels;",
            "mpls domain labels { label range dynamic { start 1000; length 500; }; };",
        ),
        rsvp(&format!("{one} {two} tunnel \"a\" {{ to 192.0.2.2; }};")),
    ];
    for t in &kept {
        c.net.configure(0, t);
        c.net.run(secs(20));
        let own: Vec<_> = own_lsps(&mut c.net, 0).into_iter().filter(|l| l.0 < 3).collect();
        assert_eq!(own, before, "{t}");
        let log = c.log(0);
        assert!(!has(&log, "is down") && !has(&log, "Restarting"), "{log:?}");
        assert_eq!(c.net.walk_path(0, "lsp4", c.net.addr(2)), Ok(3));
    }
    // The first one is gone, and a new one gets its number.
    c.net.configure(0, &rsvp(&format!("{one} tunnel \"b\" {{ to 192.0.2.2; }};")));
    c.net.run(secs(20));
    let after = own_lsps(&mut c.net, 0);
    let number = |c: &mut Chain, name: &str| {
        let text = c.cli(0, &format!("show rsvp tunnels \"{name}\""));
        text.split("tunnel ").nth(1).unwrap().split(',').next().unwrap().parse::<u16>().unwrap()
    };
    let (first, new) = (number(&mut c, "one"), number(&mut c, "b"));
    assert!(before.contains(&after[usize::from(first) - 1]), "{before:?} {after:?}");
    assert_eq!((first.min(new), first.max(new), after.len()), (1, 2, 2));
    // Another end of a tunnel, and another option of all LSPs
    c.net.configure(0, &rsvp("tunnel \"one\" { to 192.0.2.2; };"));
    c.net.run_until("the other end", secs(60), |net| has_path(net, 0, 1) && !has_path(net, 0, 2));
    let label = |c: &Chain| c.routes(0, "lsp4")[0].clone();
    assert!(!label(&c).contains("mpls"), "{}", label(&c));
    let uses_lo = |c: &Chain| c.net.lab(1).core.mpls_used_ifaces().any(|(i, _)| *i.name == *"lo");
    assert!(!uses_lo(&c));
    c.net.configure(1, &rsvp("explicit null;"));
    c.net.run_until("explicit null", secs(60), |net| {
        net.lab(0).routes("lsp4").first().is_some_and(|r| r.contains("mpls 0 "))
    });
    assert_eq!(c.net.walk_path(0, "lsp4", c.net.addr(1)), Ok(2));
    // Linux drops what is below this label unless `lo` accepts labels. Protocol `kernel` cares for that.
    assert!(uses_lo(&c));
    // The loopback is there later than the protocol, as in a new network namespace.
    let flags = |c: &Chain, name: &str| c.net.lab(1).core.if_find_by_name(name).unwrap().flags.get();
    let (of_lo, of_link) = (flags(&c, "lo"), flags(&c, "l0"));
    let lab = c.net.lab_mut(1);
    lab.command("disable r");
    lab.iface_delete("lo");
    lab.iface_flags("l0", 2, of_link, &["10.0.0.2/24", "192.0.2.2/32"]);
    lab.command("enable r");
    assert_eq!((c.net.lab(1).state("r"), uses_lo(&c)), ("up", false));
    c.net.lab_mut(1).iface_flags("lo", 100, of_lo, &["127.0.0.1/8"]);
    c.net.run(secs(1));
    assert!(uses_lo(&c));
}

/// Tunnels of a template, and more blocks for one of them: each changes the options which it has.
#[test]
fn options_of_a_template() {
    let mut c = Chain::new(2, "");
    let common = "ipv4 { table lsp4; }; mpls { table mtab; };";
    let tunnel = "tunnel \"a\" { to 192.0.2.2; path { 10.0.0.2; }; path igp; priority 6 4; }; tunnel \"b\" { to 192.0.2.2; };";
    let own = "interface \"l*\"; tunnel \"a\" { priority 3; switch delay 200 ms; }; tunnel \"b\" { path { loose 192.0.2.2; }; };";
    let text = format!(
        "{COMMON} template rsvp t {{ explicit null; {common} {tunnel} }} protocol rsvp r from t {{ {own} }}"
    );
    c.net.configure(0, &text);
    c.wait_for_path(1);
    let details = |c: &mut Chain, name: &str| {
        let text = c.cli(0, &format!("show rsvp tunnels \"{name}\""));
        let lines =
            text.lines().map(str::trim).filter(|l| l.starts_with("path ") || l.starts_with("tunnel "));
        lines.map(Into::into).collect::<Vec<String>>()
    };
    let a = ["tunnel 1, priority 3 3, switch delay 0.2 s", "path 1: 10.0.0.2", "path 2: as the IGP says"];
    assert_eq!(details(&mut c, "a"), a);
    assert_eq!(
        details(&mut c, "b"),
        ["tunnel 2, priority 7 7, switch delay 5.0 s", "path 1: loose 192.0.2.2"]
    );
}

/// Tunnels which are gone give their numbers back, also when the protocol waits for something at that time.
#[test]
fn numbers_of_other_tunnels() {
    let text = |names: &str| -> String {
        let tunnel = |name| format!("tunnel \"{name}\" {{ to 192.0.2.2; }}; ");
        "router address 192.0.2.77; ".to_string() + &names.chars().map(tunnel).collect::<String>()
    };
    let mut c = Chain::new(2, &text("ab"));
    c.addresses_of_lo(&["192.0.2.1/32", "192.0.2.77/32"]);
    c.wait_for_path(1);
    c.addresses_of_lo(&["192.0.2.1/32"]);
    c.net.run_until("the end", secs(20), |net| status(net, 0) == "Waiting for address 192.0.2.77");
    c.net.configure(0, &rsvp(&text("c")));
    c.addresses_of_lo(&["192.0.2.1/32", "192.0.2.77/32"]);
    c.wait_for_path(1);
    let text = c.cli(0, "show rsvp tunnels \"c\"");
    assert!(text.contains("tunnel 1, "), "{text}");
}

/// Our address is there later than the protocol, is removed, and comes again.
#[test]
fn router_address() {
    let mut c = Chain::new(2, "router address 192.0.2.77; tunnel \"one\" { to 192.0.2.2; };");
    let status = |net: &Net| status(net, 0);
    assert_eq!(status(&c.net), "Waiting for address 192.0.2.77");
    let log = c.log(0);
    assert_eq!(log.iter().filter(|l| l.contains("192.0.2.77 is not an address of this router")).count(), 1);
    assert!(c.cli(0, "show protocols all r").contains("Router address:     192.0.2.77"));
    c.net.run(secs(5));
    for _ in 0..2 {
        c.addresses_of_lo(&["192.0.2.1/32", "192.0.2.77/32"]);
        c.wait_for_path(1);
        assert!(lsps(&mut c.net, 1)[0].contains("from 192.0.2.77 to 192.0.2.2"));
        c.addresses_of_lo(&["192.0.2.1/32"]);
        c.net.run_until("the end", secs(20), |net| status(net) == "Waiting for address 192.0.2.77");
        assert!(c.routes(0, "lsp4").is_empty() && c.routes(0, "mtab").is_empty());
        c.net.run(Btime::millis(100));
        assert!(lsps(&mut c.net, 1).is_empty(), "the neighbor was not told");
    }
}
fn status(net: &Net, n: NodeId) -> String {
    let pid = net.lab(n).core.find_proto("r").expect("no protocol r");
    net.lab(n).core.protos[pid].inst.as_ref().expect("it is running").get_status(&net.lab(n).core)
}

/// Nobody gets a label from a router whose kernel would drop packets with it.
#[test]
fn kernel_without_labels() {
    let mut c = Chain::new(3, "tunnel \"one\" { to 192.0.2.3; };");
    let text = |limit: u32| format!("{} {}", rsvp(""), forwarder(limit));
    c.wait_for_path(2);
    let log = c.log(1);
    assert!(has(&log, "no protocol kernel has the channel 'mpls'"), "{log:?}");
    // Linux would drop Path of others.
    assert!(has(
        &log,
        "No protocol kernel exports table master4, so LSPs of others cannot get through this router"
    ));
    for _ in 0..2 {
        c.net.configure(1, &text(0));
        c.net.run(secs(10));
        assert_eq!((c.net.lab(1).state("r"), status(&c.net, 1)), ("start", "Kernel has no MPLS".into()));
        assert!(c.routes(0, "lsp4").is_empty() && c.routes(1, "mtab").is_empty());
        // Empty tables would look as if nothing were configured.
        for what in ["neighbors", "interfaces", "sessions", "tunnels", "tunnels \"one\""] {
            let text = c.cli(1, &format!("show rsvp {what}"));
            assert!(text.contains("r: Kernel has no MPLS") && text.lines().count() < 3, "{what}: {text}");
        }
        c.net.configure(1, &text(5000));
        c.wait_for_path(2);
        assert_eq!(c.net.lab(1).state("r"), "up");
    }
    let log = c.log(1);
    assert!(
        has(&log, "Kernel does not accept our labels") && !has(&log, "has the channel 'mpls'"),
        "{log:?}"
    );
}

/// A restart of protocol `kernel`, or another name for it, is no news: who waits goes on waiting, and who is up says
/// nothing.
#[test]
fn restarts_of_the_kernel() {
    let mut c = Chain::new(3, "tunnel \"one\" { to 192.0.2.3; };");
    let text = |limit: u32, name: &str| {
        format!("{} {}", rsvp(""), forwarder(limit).replace("forwarder k ", &format!("forwarder {name} ")))
    };
    let of_rsvp = |log: Vec<String>| log.into_iter().filter(|l| l.starts_with("r: ")).collect::<Vec<_>>();
    for limit in [5000, 0] {
        c.net.configure(1, &text(limit, "k"));
        c.net.run(secs(20));
        let state = if limit > 0 { "up" } else { "start" };
        for change in ["restart", "k2", "k", "interface"] {
            let old = c.routes(1, "mtab");
            c.log(1);
            if change.starts_with('k') {
                c.net.configure(1, &text(limit, change));
            } else {
                c.net.lab_mut(1).command("restart k");
            }
            if change == "interface" {
                // Something else changes in this moment.
                let lab = c.net.lab_mut(1);
                lab.cli("restart k");
                let flags = lab.core.if_find_by_name("l0").unwrap().flags.get();
                lab.iface_flags("l0", 2, flags, &["10.0.0.2/24", "10.7.0.1/24"]);
            }
            c.net.run(secs(5));
            let found = (c.net.lab(1).state("r"), of_rsvp(c.log(1)));
            assert_eq!(found, (state, vec![]), "limit {limit}, {change}");
            assert_eq!(
                (c.routes(1, "mtab"), has_path(&c.net, 0, 2)),
                (old, limit > 0),
                "limit {limit}, {change}"
            );
        }
    }
    // Nobody can answer any more.
    c.net.configure(1, &rsvp(""));
    c.wait_for_path(2);
    assert!(has(&c.log(1), "no protocol kernel has the channel 'mpls'"));
}

/// The kernel accepts just some labels of our range. Neighbors get none which it would drop, and others when it does not
/// accept those any more which they have.
#[test]
fn kernel_with_few_labels() {
    let tunnel = |i: usize| format!("tunnel \"t{i}\" {{ to 192.0.2.3; }}; ");
    let mut c = Chain::new(3, &(0..3).map(tunnel).collect::<String>());
    let set = |c: &mut Chain, limit: u32| {
        c.log(1);
        c.net.configure(1, &format!("{} {}", rsvp(""), forwarder(limit)));
        // The first router tries again after longer and longer pauses.
        c.net.run(secs(120));
        let up = status(&c.net, 0).split(" of").next().unwrap().to_string();
        let labels: Vec<u32> = c.routes(1, "mtab").iter().map(|r| r[..4].parse().unwrap()).collect();
        assert!(labels.iter().all(|l| *l < limit), "{labels:?}, limit {limit}");
        (up, labels, c.log(1))
    };
    let (up, _, log) = set(&mut c, 1002);
    assert_eq!(up, "2");
    let why = "r: Kernel accepts only labels below 1002. Protocol kernel has logged the command";
    assert!(has(&log, why) && !has(&log, "No free labels"), "{log:?}");
    let (up, _, log) = set(&mut c, 5000);
    assert_eq!(up, "3");
    assert!(!has(&log, "r: "), "{log:?}");
    // The next labels are higher, as those which were not used yet are given first.
    c.net.lab_mut(1).command("restart r");
    let (up, labels, _) = set(&mut c, 5001);
    assert_eq!((up.as_str(), labels.len()), ("3", 3));
    let highest = *labels.iter().max().unwrap();
    // Labels which are in use are fine.
    assert!(!has(&set(&mut c, highest + 1).2, "r: "));
    let (up, labels, log) = set(&mut c, highest);
    assert_eq!((up.as_str(), labels.len()), ("3", 3));
    assert!(has(&log, "r: Kernel does not accept our labels"), "{log:?}");
}

/// It turns out when we need labels that the kernel accepts none, although protocol `kernel` may change its settings. No
/// neighbor hears about any.
#[test]
fn settings_cannot_be_changed() {
    let mut c = Chain::new(3, "");
    // Without Hellos, Path is sent to neighbors which do not answer.
    let silent = |options: &str| rsvp(options).replace("hello 1;", "hello off;");
    c.net.configure(0, &silent("debug { packets }; tunnel \"one\" { to 192.0.2.3; };"));
    let text = |options: &str| format!("{} {}", silent(""), forwarder(5000).replace("5000;", options));
    c.net.configure(1, &text("0;"));
    c.net.run(secs(20));
    c.log(0);
    c.net.configure(1, &text("5000; read only;"));
    c.net.run(secs(20));
    assert_eq!((c.net.lab(1).state("r"), status(&c.net, 1)), ("start", "Kernel has no MPLS".into()));
    let log = c.log(0);
    assert!(has(&log, "Path for") && !has(&log, "Resv for"), "{log:?}");
    c.net.configure(1, &text("5000;"));
    c.wait_for_path(2);
}

/// Our path has a label for others as soon as the kernel accepts one.
#[test]
fn late_label_of_a_path() {
    let mut c = Chain::new(2, "");
    let label = |c: &Chain| c.routes(0, "mtab").first().cloned();
    let text = |limit: u32| format!("{} {}", rsvp("tunnel \"one\" { to 192.0.2.2; };"), forwarder(limit));
    c.net.configure(0, &text(500));
    c.wait_for_path(1);
    assert_eq!(label(&c), None);
    c.net.configure(0, &text(5000));
    c.net.run(secs(1));
    assert_eq!(label(&c).as_deref(), Some("1000 unicast 10.0.0.2%l0 [r]"), "{:?}", c.routes(0, "mtab"));
    let route = c.cli(0, "show route all table lsp4");
    assert!(route.contains("mpls_label: 1000"), "{route}");
}

/// A neighbor uses a label as soon as it knows it. So the entry is in the kernel before.
#[test]
fn entries_come_before_labels() {
    let mut c = Chain::new(3, "");
    let middle = rsvp("debug { packets };") + &forwarder(100_000);
    c.net.configure(1, &middle);
    c.net.run(secs(20));
    c.log(1);
    let tunnels: String = (0..100).map(|i| format!("tunnel \"t{i}\" {{ to 192.0.2.3; }}; ")).collect();
    c.net.configure(0, &rsvp(&tunnels));
    c.wait_for_path(2);
    c.net.run(secs(5));
    let log = c.log(1);
    let mut announced = std::collections::BTreeSet::new();
    for (i, line) in log.iter().enumerate() {
        let Some((_, label)) =
            line.split_once("Sending to 10.0.0.1: Resv ").and_then(|l| l.1.split_once(", label "))
        else {
            continue;
        };
        assert!(log[..i].contains(&format!("installed label {label}")), "{line} comes before its entry");
        announced.insert(label);
    }
    assert_eq!(announced.len(), 100);
}

/// Few labels are reported in time. LSPs for which there is none get an error, and work when labels come back.
#[test]
fn shortage_of_labels() {
    let mut c = Chain::new(3, "");
    let range = |length: u32| {
        rsvp("").replace(
            "mpls domain labels;",
            &format!("mpls domain labels {{ label range dynamic {{ start 1000; length {length}; }}; }};"),
        )
    };
    let tunnels = |count: usize| -> String {
        (0..count).map(|i| format!("tunnel \"t{i}\" {{ to 192.0.2.3; }}; ")).collect()
    };
    c.net.configure(1, &range(20));
    c.net.run(secs(20));
    let up = |c: &Chain| status(&c.net, 0).split(" of").next().unwrap().to_string();
    for (count, expected, warning, error) in
        [(10, "10", false, false), (18, "18", true, false), (25, "20", false, true)]
    {
        c.log(1);
        c.net.configure(0, &rsvp(&tunnels(count)));
        c.net.run(secs(15));
        let log = c.log(1);
        assert_eq!(up(&c), expected);
        assert_eq!(
            (has(&log, "of 20 labels are used"), has(&log, "No free labels")),
            (warning, error),
            "{log:?}"
        );
    }
    assert!(
        c.cli(0, "show rsvp tunnels").contains("No free label (from 10.0.1.2)")
            || c.cli(0, "show rsvp tunnels").contains("No free label (from 10.0.0.2)")
    );
    c.net.configure(0, &rsvp(&tunnels(12)));
    c.net.run(secs(120));
    assert_eq!(up(&c), "12");
    // Labels of another range, which cannot be the present ones
    c.net.configure(1, &range(50).replace("1000", "5000"));
    c.net.run(secs(90));
    assert_eq!(up(&c), "12");
    let entries = c.routes(1, "mtab");
    assert!(entries.len() == 12 && entries.iter().all(|e| e.starts_with("50")), "{entries:?}");
}

/// More LSPs of others than allowed are refused.
#[test]
fn limit_of_lsps() {
    let tunnels: String = (0..5).map(|i| format!("tunnel \"t{i}\" {{ to 192.0.2.3; }}; ")).collect();
    let mut c = Chain::new(3, &tunnels);
    c.net.configure(1, &rsvp("limit 3;"));
    c.net.run(secs(30));
    assert!(status(&c.net, 0).starts_with("3 of 5 tunnels"), "{}", status(&c.net, 0));
    assert!(c.cli(0, "show rsvp tunnels").contains("More LSPs than a router allows (from 10.0.0.2)"));
    assert!(has(&c.log(1), "Too many LSPs, some are refused"));
    // Our own ones do not count.
    c.net.configure(1, &rsvp("limit 3; tunnel \"own\" { to 192.0.2.3; };"));
    c.net.run(secs(5));
    assert!(status(&c.net, 1).starts_with("1 of 1 tunnels, 4 LSPs"), "{}", status(&c.net, 1));
    c.net.configure(1, &rsvp("limit 5;"));
    c.net.run(secs(90));
    assert!(status(&c.net, 0).starts_with("5 of 5 tunnels"));
}

/// Neighbors hear the end of the protocol and of the daemon at once, and nothing is left of it. Its labels are the
/// last ones to be used again.
#[test]
fn end_and_beginning() {
    let mut c = Chain::new(3, "tunnel \"one\" { to 192.0.2.3; };");
    c.wait_for_path(2);
    let first = c.routes(1, "mtab");
    // Tables are not empty but unknown now.
    for command in ["restart r", "disable r"] {
        c.net.lab_mut(1).cli(command);
        assert_eq!(c.net.lab(1).state("r"), "stop");
        for what in ["neighbors", "interfaces", "sessions", "tunnels", "tunnels \"one\""] {
            let text = c.cli(1, &format!("show rsvp {what}"));
            assert!(text.contains("r: is not up\n") && text.lines().count() < 3, "{what}: {text}");
        }
        c.net.lab_mut(1).settle();
    }
    assert_eq!(c.net.lab(1).state("r"), "down");
    assert!(c.routes(1, "mtab").is_empty() && !c.cli(1, "show mpls labels").contains(" r "));
    c.net.run(Btime::millis(50));
    assert!(!has_path(&c.net, 0, 2) && lsps(&mut c.net, 2).is_empty());
    assert!(has(&c.log(0), "Tunnel \"one\" is down: "));
    c.net.lab_mut(1).command("enable r");
    c.wait_for_path(2);
    assert_ne!(c.routes(1, "mtab"), first);
    // The same when the daemon ends: in the middle, and at the beginning of the tunnel.
    for i in [1, 0] {
        c.net.lab_mut(i).run(|core| core.order_shutdown(false));
        c.net.lab_mut(i).settle();
        c.net.run(Btime::millis(50));
        assert!(lsps(&mut c.net, 2).is_empty(), "router {i}");
        assert!(i == 0 || !has_path(&c.net, 0, 2));
        c.net.restart(i);
        c.net.run(secs(5));
        c.wait_for_path(2);
        c.net.run(secs(5));
    }
}

/// Before a graceful restart, neighbors hear nothing: the kernel still has routes of services over tunnels, and entries of LSPs.
/// The next daemon is a new router for them.
#[test]
fn end_before_a_graceful_restart() {
    for i in [0, 1] {
        let mut c = Chain::new(3, "tunnel \"one\" { to 192.0.2.3; };");
        c.wait_for_path(2);
        let known = |c: &mut Chain| (lsps(&mut c.net, 2), c.routes(1 - i, "mtab"), c.routes(1 - i, "lsp4"));
        let before = known(&mut c);
        assert!(!before.0.is_empty());
        // Hellos have no answer any more, which neighbors notice after 3.5 s.
        c.net.lab_mut(i).command("graceful restart");
        assert!(c
            .net
            .lab(i)
            .core
            .find_proto("r")
            .is_none_or(|p| c.net.lab(i).core.protos[p].state == PState::Down));
        c.net.run(secs(2));
        assert_eq!(known(&mut c), before, "router {i}");

        let mut c = Chain::new(3, "tunnel \"one\" { to 192.0.2.3; };");
        c.wait_for_path(2);
        let old = lsps(&mut c.net, 2);
        c.net.restart_gracefully(i);
        c.net.run(secs(10));
        c.wait_for_path(2);
        let new = lsps(&mut c.net, 2);
        assert!(new.len() == 1 && new != old, "router {i}: {old:?}, {new:?}");
    }
}

/// The socket of one interface is full. Others go on, and what waits comes later, as the states are at that time.
#[test]
fn full_socket() {
    let tunnel = |name: &str, hops: &str| {
        format!("tunnel \"{name}\" {{ to 192.0.2.3; path {{ {hops}; }}; switch delay 0; }};")
    };
    let (left, right) = (tunnel("left", "10.0.0.2; 10.0.1.3"), tunnel("right", "10.0.3.4; 10.0.2.3"));
    let mut r = Ring::new("");
    r.net.run(secs(20));
    let set_full = |r: &mut Ring, is_full| r.net.set_full(0, 0, 46, is_full);
    let up = |net: &mut Net| {
        let text = net.cli(0, "show rsvp tunnels");
        let up = text.lines().filter(|l| l.contains(" Up ")).map(|l| l.trim().split(' ').next().unwrap());
        up.map(Into::into).collect::<Vec<String>>()
    };
    set_full(&mut r, true);
    r.net.configure(0, &rsvp(&(left.clone() + &right)));
    r.net.run(secs(2));
    assert_eq!(up(&mut r.net), ["right"]);
    // Other options of the interface change nothing about that.
    let slow = |tunnels: &str| rsvp(tunnels).replace("refresh 5", "refresh 6");
    r.net.configure(0, &slow(&(left.clone() + &right)));
    r.net.run(secs(2));
    set_full(&mut r, false);
    r.net.run(secs(1));
    assert_eq!(up(&mut r.net), ["left", "right"]);

    // The link is lost while it is full, and is empty when it comes back.
    set_full(&mut r, true);
    r.net.configure(0, &slow(&right));
    r.net.cut(0, true);
    r.net.run(secs(1));
    set_full(&mut r, false);
    r.net.cut(0, false);
    r.net.configure(0, &rsvp(&left));
    r.net.run_until("the path", secs(60), |net| has_path(net, 0, 2));

    // The protocol waits for the last messages, but not for ever.
    for has_space in [true, false] {
        set_full(&mut r, true);
        r.net.lab_mut(0).command("restart r");
        assert_eq!(r.net.lab(0).state("r"), "stop");
        set_full(&mut r, !has_space);
        r.net.run(secs(1));
        assert_eq!(r.net.lab(0).state("r"), if has_space { "up" } else { "stop" });
        r.net.run(secs(5));
        assert_eq!(r.net.lab(0).state("r"), "up");
        set_full(&mut r, false);
        r.net.run_until("the path again", secs(60), |net| has_path(net, 0, 2));
        // The neighbor has heard of the end, or sees it by a new number in Hellos.
        r.net.run(secs(5));
        assert_eq!(lsps(&mut r.net, 1).len(), 1);
    }
}

/// Without a simulated network, no socket can be opened on an interface which does not exist. It is tried again.
#[test]
fn sockets_which_fail() {
    let mut lab = Lab::new(&[RSVP]);
    lab.iface("nowhere0", 77_777, &["10.0.0.1/24"]);
    lab.configure(
        "ipv4 table lsp4; mpls domain labels; mpls table mtab;
         protocol rsvp r { ipv4 { table lsp4; }; mpls { table mtab; }; interface \"nowhere*\"; }",
    );
    for _ in 0..3 {
        let log = lab.log();
        assert_eq!(log.iter().filter(|l| l.contains("Cannot open socket for nowhere0: ")).count(), 1);
        let text = lab.cli("show rsvp interfaces");
        assert!(
            text.contains("nowhere0        10.0.0.1") && text.contains("no socket, see the log"),
            "{text}"
        );
        Lab::skip_time(secs(9));
        lab.wait(Btime::millis(20));
        assert!(!has(&lab.log(), "Cannot open"));
        Lab::skip_time(secs(1));
        lab.wait(Btime::millis(20));
    }
}

/// The metric of the path is that of OSPF, and its MTU the smallest one on the way.
#[test]
fn metric_and_mtu() {
    let mut c = Chain::new(3, "tunnel \"one\" { to 192.0.2.3; };");
    c.wait_for_path(2);
    let path = |c: &mut Chain| c.cli(0, "show route table lsp4 all");
    let text = path(&mut c);
    assert!(text.contains("igp_metric: 20") && !text.contains("mtu"), "{text}");
    let far = rsvp("").replace("type ptp;", "type ptp; cost 70;");
    c.net.configure(1, &far);
    c.net.run_until("the metric", secs(30), |net| {
        net.lab(0).core.now() > Btime::ZERO && metric(net) == Some(80)
    });
    // The link behind the next router is a tunnel of somebody.
    c.net.lab_mut(1).run(|core| {
        let i = core.if_find_by_name("l1").unwrap();
        core.if_update(IfaceUpdate {
            name: "l1".into(),
            index: i.index.get(),
            flags: i.flags.get(),
            mtu: 1400,
            master_index: 0,
            lladdr: MacAddr::default(),
            attrs: None,
        });
        core.if_end_partial_update(&i);
    });
    c.net.lab_mut(0).command("restart r");
    c.net.run(secs(20));
    c.wait_for_path(2);
    let core = &c.net.lab(0).core;
    let route =
        c.net.lab(0).table("lsp4").find_valid(&NetAddr::host(c.net.addr(2))).unwrap().best().unwrap().clone();
    assert_eq!(route.attrs.eattrs.get_int(EA_KRT_MTU, 0), 1400, "{}", core.now());
}
fn metric(net: &Net) -> Option<u32> {
    let route = net.lab(0).table("lsp4").find_valid(&NetAddr::host(net.addr(2)))?.best()?;
    Some(route.attrs.eattrs.get_int(EA_GEN_IGP_METRIC, 0))
}

/// A path in the table which RSVP follows is better than the route below it. When that is withdrawn, the path must not
/// stay, and the two must not go round in circles. Pipes bring paths back to that table, where nobody follows them.
#[test]
fn paths_in_the_main_table() {
    let pipe = "protocol pipe p { table lsp4; peer table master4; export all; import none; }";
    let tunnel = "tunnel \"t\" { to 192.0.2.3; switch delay 1; };";
    for (table, more) in [("master4", ""), ("lsp4", pipe)] {
        let mut r = Ring::new("");
        let text = rsvp(tunnel).replace("ipv4 { table lsp4; };", &format!("ipv4 {{ table {table}; }};"));
        r.net.configure(0, &format!("{text} {more}"));
        let routes = |net: &Net| {
            let all = net.lab(0).routes("master4");
            all.into_iter().filter(|l| l.starts_with("192.0.2.3/32 ")).collect::<Vec<_>>()
        };
        r.net.run_until("the path", secs(60), |net| routes(net).len() == 2);
        r.net.run(secs(5));
        assert!(
            routes(&r.net)[0].contains(" mpls ") && routes(&r.net)[0].ends_with("[r]"),
            "{:?}",
            routes(&r.net)
        );
        let changes = |net: &mut Net| {
            let text = net.cli(0, "show protocols all r");
            let updates = text.lines().filter(|l| l.contains("updates:"));
            updates.flat_map(|l| l.split_whitespace().nth(2)?.parse::<u32>().ok()).sum::<u32>()
        };
        let before = changes(&mut r.net);
        r.net.run(secs(60));
        assert_eq!(changes(&mut r.net), before, "{table}");
        r.net.cut(r.bc, true);
        r.net.cut(r.cd, true);
        r.net.run_until("no path", secs(60), |net| routes(net).is_empty());
        r.net.run(secs(60));
        assert!(routes(&r.net).is_empty());
        assert!(changes(&mut r.net) - before < 40, "{table}: {} changes", changes(&mut r.net) - before);
        r.net.repair();
        r.net.run_until("the path again", secs(120), |net| routes(net).len() == 2);
    }
}

/// Which routes are followed: those of one protocol, or those which the filter accepts, but never those of BGP or with
/// labels of others. An address on a link needs none.
#[test]
fn followed_routes() {
    let statics = "protocol static s { ipv4; route 198.51.100.0/24 via 10.0.0.2; route 198.51.100.7/32 via 10.0.0.2 mpls 77; }";
    let mut c = Chain::new(2, "");
    let asks = |c: &mut Chain, channel: &str, options: &str, to: &str| {
        let tunnel =
            format!("{options} tunnel \"t\" {{ to {to}; path {{ 10.0.0.2; loose {to}; }}; path igp; }};");
        let text =
            rsvp(&tunnel).replace("ipv4 { table lsp4; };", &format!("ipv4 {{ table lsp4; {channel} }};"));
        c.net.configure(
            0,
            &format!("{statics} {text}")
                .replacen(statics, "", 1)
                .replace("protocol rsvp", &format!("{statics} protocol rsvp")),
        );
        c.net.run(secs(30));
        let text = c.cli(0, "show rsvp tunnels");
        !text.contains("No route to the destination (from 192.0.2.1")
    };
    // Path gets to the neighbor, which has no route and is silent.
    assert!(asks(&mut c, "", "", "198.51.100.1"));
    assert!(asks(&mut c, "", "", "198.51.100.7"));
    assert!(asks(&mut c, "export where source = RTS_STATIC;", "", "198.51.100.1"));
    assert!(!asks(&mut c, "export where source = RTS_OSPF;", "", "198.51.100.1"));
    assert!(!asks(&mut c, "", "igp o;", "198.51.100.1"));
    assert!(asks(&mut c, "", "igp s;", "198.51.100.1"));
    // The neighbor answers, whatever routes say.
    let statics = "protocol static s { ipv4; route 10.0.0.2/32 via 10.0.0.77; }";
    let tunnel = rsvp("igp s; tunnel \"near\" { to 10.0.0.2; };");
    c.net.configure(0, &tunnel.replace("protocol rsvp", &format!("{statics} protocol rsvp")));
    c.net.run(secs(5));
    assert_eq!(c.routes(0, "lsp4"), ["10.0.0.2/32 unicast 10.0.0.2%l0 [r]"]);
}

/// When this router has no way itself, commands and the log say what the user has to change.
#[test]
fn why_there_is_no_way() {
    let statics = "protocol static s { ipv4; route 198.51.100.7/32 via 10.0.0.2 mpls 77; route 198.51.100.8/32 blackhole; }";
    let mut c = Chain::new(3, "");
    let usual = rsvp("tunnel \"t\" { to 192.0.2.3; };");
    let why = |c: &mut Chain, from: &str, to: &str| {
        assert!(usual.contains(from), "{from}");
        c.net.configure(0, COMMON);
        c.log(0);
        c.net.configure(0, &(statics.to_string() + &usual.replace(from, to)));
        c.net.run(secs(20));
        let text = c.cli(0, "show rsvp tunnels");
        let (_, why) = text.split_once("(from 192.0.2.1: ").unwrap_or_else(|| panic!("{text}"));
        let why = why.split_once(')').unwrap().0.to_string();
        let log = c.log(0);
        assert!(
            has(&log, &format!("cannot use path 1: No route to the destination (from 192.0.2.1: {why})")),
            "{log:?}"
        );
        assert!(c.cli(0, "show rsvp tunnels \"t\"").contains(&why));
        why
    };
    let (channel, tunnel) = ("{ table lsp4; }", "to 192.0.2.3;");
    assert_eq!(why(&mut c, tunnel, "to 198.51.100.1;"), "no route in master4");
    assert_eq!(why(&mut c, tunnel, "to 198.51.100.8;"), "packets are dropped by the route in master4");
    assert_eq!(
        why(&mut c, tunnel, "to 198.51.100.7;"),
        "only routes of BGP, with a recursive next hop or with labels of others are in master4"
    );
    assert_eq!(why(&mut c, tunnel, "to 192.0.2.1;"), "192.0.2.1 is an address of this router");
    let filter = "{ table lsp4; export none; }";
    assert_eq!(why(&mut c, channel, filter), "the export filter refuses its routes in master4");
    assert_eq!(why(&mut c, "protocol rsvp r {", "protocol rsvp r { igp s;"), "no route of s in master4");
    assert_eq!(why(&mut c, channel, "{ table lsp4; igp table lsp4; }"), "no route in lsp4");
    let way = "the way leads over l0, which is not an interface of r";
    assert_eq!(why(&mut c, "interface \"l*\" { refresh 5;", "interface \"eth*\" { refresh 5;"), way);
    // A router which refuses LSPs of others for such a reason can be asked, too.
    c.net.configure(0, &usual);
    c.net.configure(1, &rsvp("").replace("interface \"l*\" { refresh 5;", "interface \"l0\" { refresh 5;"));
    c.net.run(secs(20));
    let text = c.cli(0, "show rsvp tunnels");
    assert!(text.contains("No route to the destination (from 10.0.0.2),"), "{text}");
    let core = &c.net.lab(1).core;
    let p = core.protos[core.find_proto("r").unwrap()].inst.as_ref().unwrap();
    let describe = |to: &str| p.path_describe(core, IpAddr::parse(to).unwrap()).unwrap();
    assert_eq!(describe("192.0.2.2"), "192.0.2.2 is an address of this router");
    let text = describe("192.0.2.3");
    let why = "the way leads over l1, which is not an interface of r";
    assert_eq!(text, format!("no tunnel to 192.0.2.3, and LSPs of others cannot go there: {why}"));
}

/// Nobody has heard anything from a router without RSVP, which looks like a firewall or lost packets.
#[test]
fn silent_neighbor() {
    let mut c = Chain::new(3, "tunnel \"t\" { to 192.0.2.3; };");
    c.net.configure(1, COMMON);
    c.net.run(secs(20));
    let text = c.cli(0, "show rsvp neighbors");
    assert!(text.contains("10.0.0.2        l0              Silent        1  no"), "{text}");
    let text = c.cli(0, "show rsvp tunnels");
    assert!(
        text.contains(" Down     0:00:20  ") && text.contains("path 1 is being set up, last failure: "),
        "{text}"
    );
    c.net.configure(1, &rsvp(""));
    c.wait_for_path(2);
    assert!(c.cli(0, "show rsvp neighbors").contains("Up            1  yes"));
}

/// Filters of both channels change while LSPs are up. Routes go and come back without another LSP.
#[test]
fn routes_come_again() {
    let mut c = Chain::new(3, "tunnel \"one\" { to 192.0.2.3; };");
    c.wait_for_path(2);
    let tunnel = rsvp("tunnel \"one\" { to 192.0.2.3; };");
    let (path, entry) = (c.routes(0, "lsp4"), c.routes(1, "mtab"));
    assert_eq!((path.len(), entry.len()), (1, 1));
    for (filter, count) in [("import none;", 0), ("import all;", 1)] {
        c.net.configure(0, &tunnel.replace("{ table lsp4;", &format!("{{ table lsp4; {filter}")));
        c.net.configure(1, &rsvp("").replace("{ table mtab;", &format!("{{ table mtab; {filter}")));
        c.net.run(Btime::millis(100));
        assert_eq!((c.routes(0, "lsp4"), c.routes(1, "mtab")), (path[..count].into(), entry[..count].into()));
        let text = c.cli(0, "show rsvp tunnels");
        let why = ", but the import filter keeps its path out of table lsp4";
        assert_eq!((text.contains(" Up "), text.contains(why)), (true, count == 0), "{text}");
    }
    // The end of the tunnel gives its label back, too.
    assert!(c.cli(0, "show mpls labels").contains("tunnels to 192.0.2.3"));
    c.net.configure(0, &rsvp(""));
    assert!(!c.cli(0, "show mpls labels").contains("tunnels to"));
    let text = c.cli(0, "show protocols all r");
    assert!(text.contains("1 of 9000 used") && c.net.lab(0).state("r") == "up", "{text}");
    c.net.run(secs(31));
    assert!(c.cli(0, "show protocols all r").contains("0 of 9000 used"));
}

/// `show mpls path` asks the protocol for the reason of a missing path.
#[test]
fn reasons() {
    let mut c = Chain::new(3, "tunnel \"one\" { to 192.0.2.3; }; tunnel \"two\" { to 198.51.100.1; };");
    c.wait_for_path(2);
    let describe = |c: &Chain, to: &str| {
        let core = &c.net.lab(0).core;
        let p = core.protos[core.find_proto("r").unwrap()].inst.as_ref().unwrap();
        p.path_describe(core, IpAddr::parse(to).unwrap()).unwrap()
    };
    assert_eq!(describe(&c, "192.0.2.3"), "tunnel \"one\" is up: via 10.0.0.2 on l0");
    assert_eq!(describe(&c, "192.0.2.2"), "no tunnel to 192.0.2.2");
    let text = describe(&c, "198.51.100.1");
    let why = "tunnel \"two\" is down: No route to the destination (from 192.0.2.1: no route in master4), \
               next attempt in ";
    assert!(text.starts_with(why), "{text}");
    c.net.configure(0, &rsvp("router address 192.0.2.99;"));
    assert_eq!(describe(&c, "192.0.2.3"), "Waiting for address 192.0.2.99");
    // Only the router between knows that a strict hop is not the next router.
    c.net.configure(0, &rsvp("tunnel \"one\" { to 192.0.2.3; path { 192.0.2.3; }; };"));
    c.net.run(secs(5));
    let text = c.cli(0, "show rsvp tunnels");
    assert!(
        text.contains("The explicit route does not begin with this router (from 10.0.0.2), next"),
        "{text}"
    );
}

/// Failures at random; when all is repaired, all tunnels lead to the right routers, and nothing is left of others.
#[test]
fn random_networks() {
    let seed = number("SEED", 0);
    for seed in seed..seed + number("COUNT", 6) {
        let mut chance = Random(seed + 1);
        let mut net = Net::new(seed);
        let count = 3 + seed as usize % 5;
        let nodes: Vec<_> = (0..count).map(|_| net.node(&[RSVP, OSPF])).collect();
        // A tree and some more links, so there are several equal ways
        for n in 1..count {
            net.link(&[n, (n * 7 + seed as usize) % n]);
        }
        net.link(&[0, 1]);
        net.link(&[count - 1, 0]);
        let mut wanted = vec![];
        for n in &nodes {
            let mut tunnels = String::new();
            for t in 0..2 {
                let to = nodes[(n + 1 + chance.below(count - 1)) % count];
                let over = net.addr(nodes[chance.below(count)]);
                let end = net.addr(to);
                // A path over ourselves or over the end of the tunnel is as good as any other one.
                let first = chance.choose(&["", "path { loose OVER; loose END; };", "path { loose OVER; };"]);
                let first = first.replace("OVER", &over.to_string()).replace("END", &end.to_string());
                tunnels += &format!("tunnel \"t{t}\" {{ to {end}; {first} path igp; switch delay 1; }};");
                wanted.push((*n, to));
            }
            net.configure(*n, &rsvp(&tunnels));
        }
        for _ in 0..number("ROUNDS", 2) {
            for _ in 0..6 {
                net.random_event();
                net.set_full(chance.below(count), chance.below(count + 1), 46, chance.below(2) == 0);
                net.run(secs(5));
                check_ways(&mut net, &nodes);
            }
            net.repair();
            (0..count).for_each(|n| (0..=count).for_each(|l| net.set_full(n, l, 46, false)));
            for (from, to) in &wanted {
                wait_for_path(&mut net, *from, *to);
            }
            // Attempts for better paths come at most a minute apart.
            net.run(secs(100));
            let mut active = vec![];
            for n in &nodes {
                let text = net.cli(*n, "show rsvp tunnels");
                let up = text.lines().filter(|l| l.contains(" Up ")).count();
                assert_eq!(up, 2, "seed {seed}, router {n}\n{}", state(&mut net, &nodes));
                let own = format!("from {} to", net.addr(*n));
                active.extend(lsps(&mut net, *n).into_iter().filter(|l| l.contains(&own)));
            }
            assert_eq!(net.check_paths("lsp4"), pairs(&wanted), "seed {seed}");
            for n in &nodes {
                let old = |net: &mut Net| {
                    lsps(net, *n).into_iter().filter(|l| !active.contains(l)).collect::<Vec<_>>()
                };
                // The last attempt for a better path may have failed just now.
                for _ in 0..20 {
                    if !old(&mut net).is_empty() {
                        net.run(Btime::millis(20));
                    }
                }
                let old = old(&mut net);
                assert!(old.is_empty(), "seed {seed}, router {n}: {old:?}\n{}", state(&mut net, &nodes));
                let bugs = net.lab_mut(*n).log_level(Level::Bug);
                assert!(bugs.is_empty(), "seed {seed}, router {n}: {bugs:?}");
            }
        }
    }
}
/// Different pairs of routers
fn pairs(all: &[(NodeId, NodeId)]) -> usize {
    all.iter().collect::<std::collections::BTreeSet<_>>().len()
}
/// While routers do not know about a failure yet, a path may end where a link is dead or a router has started again. It
/// must not lead to another router or in circles. Only when a router starts again before a neighbor has got one of its
/// Hellos, as some were lost, the neighbor uses the old labels until they expire, and others may have them.
fn check_ways(net: &mut Net, nodes: &[NodeId]) {
    let events = net.events();
    let is_loss = |l: &str| l.contains("loss: ") && !l.contains("loss: 0,") || l.ends_with("full: true");
    let has_loss = events.lines().any(is_loss);
    let start = events.lines().rfind(|l| l.ends_with("is started again"));
    let started_at = start.and_then(|l| l.split(' ').next()?.parse::<f64>().ok());
    // 3.5 * 1.5 times the refresh time of 5 s (RFC 2205 3.7)
    let is_recent = |t: f64| net.now() < Btime::millis((t * 1000.0) as i64) + secs(27);
    let has_old_labels = has_loss && started_at.is_some_and(is_recent);
    for from in nodes {
        for to in nodes.iter().filter(|to| has_path(net, *from, **to)).collect::<Vec<_>>() {
            let Err(fault) = net.walk_path(*from, "lsp4", net.addr(*to)) else { continue };
            let is_harmless = matches!(
                fault.kind,
                FaultKind::LinkDown | FaultKind::UnknownLabel(_) | FaultKind::NoNeighbor(_)
            ) || has_old_labels;
            assert!(is_harmless, "path from {from} to {to}: {fault}\n{}", state(net, nodes));
        }
    }
}
fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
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
}

/// Other configurations and commands at random. Whatever was there before, nothing is left of it when all have the
/// usual configuration again.
#[test]
fn random_configurations() {
    let seed = number("SEED", 0);
    for seed in seed..seed + number("COUNT", 4) {
        let mut chance = Random(seed + 1);
        let mut r = Ring::new("");
        let usual = |n: usize| {
            let to = (n + 2) % 4 + 1;
            rsvp(&format!(
                "tunnel \"t\" {{ to 192.0.2.{to}; switch delay 1; }}; tunnel \"u\" {{ to 192.0.2.{to}; }};"
            ))
        };
        r.nodes.clone().into_iter().for_each(|n| r.net.configure(n, &usual(n)));
        for _ in 0..number("ROUNDS", 40) {
            let n = chance.below(4);
            match chance.below(8) {
                0 => r.net.random_event(),
                1 => {
                    let command =
                        chance.choose(&["disable r", "enable r", "restart r", "reload in r", "restart o"]);
                    r.net.lab_mut(n).command(command);
                }
                _ => {
                    let text = random_config(&mut chance);
                    r.net.configure(n, &text);
                }
            }
            r.net.run(Btime::millis(chance.choose(&[0, 200, 1500, 6000])));
        }
        r.net.repair();
        for n in 0..4 {
            r.net.configure(n, &usual(n));
            r.net.lab_mut(n).command("enable r");
        }
        for n in 0..4 {
            wait_for_path(&mut r.net, n, (n + 2) % 4);
        }
        // Where the end of an LSP was not heard, it is forgotten after 5.25 times 20 s.
        r.net.run(secs(110));
        assert_eq!(r.net.check_paths("lsp4"), 4, "seed {seed}");
        for n in 0..4 {
            assert_eq!(r.net.lab(n).routes("lsp4").len(), 1, "seed {seed}, router {n}");
            let own = r.net.lab(n).routes("lsp4")[0].matches("%l").count();
            assert!((1..=2).contains(&own), "seed {seed}, router {n}");
            let bugs = r.net.lab_mut(n).log_level(Level::Bug);
            assert!(bugs.is_empty(), "seed {seed}, router {n}: {bugs:?}");
        }
        // Two tunnels of each router over one router in the middle: 8 LSPs, each in three routers
        let all: usize = (0..4).map(|n| lsps(&mut r.net, n).len()).sum();
        let nodes = r.nodes.clone();
        assert_eq!(all, 24, "seed {seed}\n{}", state(&mut r.net, &nodes));
    }
}
fn random_config(chance: &mut Random) -> String {
    let table = chance.choose(&["lsp4", "lsp4", "master4"]);
    let filter = chance.choose(&["", "", "import none;", "export none;", "export all;", "preference 90;"]);
    let ifaces = chance.choose(&["l*", "l*", "l0", "l3", "none"]);
    let times = chance.choose(&["refresh 5; hello 1;", "refresh 1; hello off;", "refresh 20;"]);
    let options = [
        "",
        "explicit null;",
        "limit 2;",
        "igp o;",
        "igp s;",
        "router address 192.0.2.99;",
        "graceful restart off;",
    ];
    let options = chance.choose(&options).to_string() + chance.choose(&options);
    let mut tunnels = String::new();
    for name in ["t", "u", "v"] {
        let to = 1 + chance.below(5);
        let path = chance.choose(&[
            "",
            "path igp;",
            "path { 10.0.0.2; loose 192.0.2.4; };",
            "path { loose 192.0.2.4; };",
        ]);
        let more =
            chance.choose(&["", "priority 5 3;", "record route off;", "record label;", "switch delay 0;"]);
        if chance.below(3) > 0 {
            tunnels += &format!("tunnel \"{name}\" {{ to 192.0.2.{to}; {path} {more} }};");
        }
    }
    let range = chance.choose(&["", "", "label range dynamic { start 2000; length 2; };"]);
    let pipe = "protocol pipe p { table lsp4; peer table master4; export all; import none; }";
    let (no_labels, labels) = (forwarder(0), forwarder(5000));
    let more = chance.choose(&["", "", pipe, &no_labels, &labels]);
    let rsvp = format!(
        "protocol static s {{ ipv4; route 198.51.100.1/32 via 10.0.0.2; }}
         protocol rsvp r {{ ipv4 {{ table {table}; {filter} }}; mpls {{ table mtab; }};
             interface \"{ifaces}\" {{ {times} }}; {options} {tunnels} }}"
    );
    let rsvp = if chance.below(10) == 0 { "" } else { &rsvp };
    let common = COMMON.replace("mpls domain labels", &format!("mpls domain labels {{ {range} }}"));
    format!("{common} {rsvp} {more}")
}

/// Another configuration comes while the protocol still sends its last messages for a restart.
#[test]
fn configuration_during_a_restart() {
    let mut c = Chain::new(3, "tunnel \"one\" { to 192.0.2.3; };");
    c.wait_for_path(2);
    let text = rsvp("tunnel \"two\" { to 192.0.2.3; };");
    c.net.lab_mut(0).cli("restart r");
    assert_eq!(c.net.lab(0).state("r"), "stop");
    c.net.configure(0, &text);
    c.wait_for_path(2);
    c.net.run(secs(10));
    let text = c.cli(0, "show rsvp tunnels");
    assert!(text.contains("two ") && !text.contains("one "), "{text}");
    assert_eq!(c.net.lab(0).state("r"), "up");
    assert_eq!(lsps(&mut c.net, 2).len(), 1);
    let log = c.log_level(0, Level::Bug);
    assert!(log.is_empty(), "{log:?}");
}

/// Nobody is told about the end before a graceful restart, so neighbors without Hellos have to notice it by themselves, when the daemon does
/// not come back, or comes back without the protocol or without its interfaces.
#[test]
fn nobody_comes_back_after_a_graceful_end() {
    for (hello, comes_back) in [
        ("hello off;", 0),
        ("hello off;", 1),
        ("hello off;", 2),
        ("hello 1;", 0),
        ("hello 1;", 1),
        ("hello 1;", 2),
    ] {
        for i in [0, 1, 2] {
            let mut c = Chain::new(3, "");
            for n in 0..3 {
                let text = rsvp(if n == 0 { "tunnel \"one\" { to 192.0.2.3; };" } else { "" })
                    .replace("hello 1;", hello);
                c.net.configure(n, &text);
            }
            c.wait_for_path(2);
            let others: Vec<_> = (0..3).filter(|n| *n != i).collect();
            if comes_back == 0 {
                c.net.lab_mut(i).command("graceful restart");
            } else {
                c.net.restart_gracefully(i);
                let text = if comes_back == 1 {
                    COMMON.to_string()
                } else {
                    rsvp("")
                        .replace("\"l*\" {  refresh 5", "\"x\" { refresh 5")
                        .replace("interface \"l*\" { refresh 5", "interface \"x\" { refresh 5")
                };
                c.net.configure(i, &text);
            }
            c.net.run(secs(60));
            for n in others {
                // The first router tries again for ever, and the second one tells it every time that there is no answer.
                let left: Vec<_> = lsps(&mut c.net, n).into_iter().filter(|_| n == 2).collect();
                let paths = [c.routes(n, "lsp4"), c.routes(n, "mtab")].concat();
                assert!(
                    left.is_empty() && paths.is_empty(),
                    "{hello} {comes_back}, without {i}: router {n} has {left:?} {paths:?}"
                );
            }
        }
    }
}
