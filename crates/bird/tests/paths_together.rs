//! Protocols `ldp`, `rsvp`, `sr`, `indirect` and `static` with labels in one daemon, with one range of labels, one MPLS
//! table and one table of paths. Each of them has tests of its own; here are those of what they have in common.
//!
//! `SEED`, `COUNT` and `ROUNDS` are for longer runs of the random test, `TRACE=1` prints events and logs.

use bird_core::log::Level;
use bird_core::prelude::*;
use bird_testkit::kernel::FORWARDER;
use bird_testkit::net::{FaultKind, Net, NodeId, Quality, Random};
use std::collections::{BTreeMap, BTreeSet};

const CLASSES: &[&ProtoClass] = &[
    &bird_proto_ldp::LDP,
    &bird_proto_rsvp::RSVP,
    &bird_proto_sr::SR,
    &bird_proto_indirect::INDIRECT,
    &bird_proto_ospf::OSPF,
    &bird_proto_static::STATIC,
    &bird_proto_pipe::PIPE,
    &FORWARDER,
];
const NODES: usize = 4;

fn secs(n: i64) -> Btime {
    Btime::secs(n)
}
fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// Everything in the configuration of one router. Empty texts are protocols which it does not have.
#[derive(Clone)]
struct Config {
    ranges: String,
    /// Protocols in their order
    protos: Vec<String>,
}
impl Config {
    fn text(&self) -> String {
        let Config { ranges, protos } = self;
        format!(
            "ipv4 table lsp4; ipv4 table svc4; mpls domain labels {{ {ranges} }} mpls table mtab;
             protocol ospf v2 o {{ ipv4 {{ import all; }}; area 0 {{ interface \"lo\" {{ stub; }};
                 interface \"l*\" {{ type ptp; hello 2; dead 8; }}; }}; }} {}",
            protos.join("\n")
        )
    }
    fn usual(net: &Net, n: NodeId) -> Config {
        let (to, next) = ((n + 2) % NODES + 1, (n + 1) % NODES + 1);
        Config {
            ranges: srgb(n),
            protos: vec![
                ldp("table lsp4;", "", ""),
                rsvp(
                    "table lsp4;",
                    "",
                    &format!(
                        "tunnel \"t\" {{ to 192.0.2.{to}; switch delay 1; }}; tunnel \"u\" {{ to 192.0.2.{next}; }};"
                    ),
                ),
                sr("table lsp4;", "", &format!("prefix sid {}/32 index {};", net.addr(n), n + 1)),
                indirect(""),
                services(n, "gateway indirect;"),
            ],
        }
    }
}
fn srgb(n: NodeId) -> String {
    format!("label range srgb {{ start {}; length 1000; }};", 16000 + 1000 * (n as u32 + 1))
}
fn ldp(channel: &str, mpls: &str, options: &str) -> String {
    format!(
        "protocol ldp l {{ ipv4 {{ {channel} }}; mpls {{ table mtab; {mpls} }}; keepalive time 9;
             interface \"l*\" {{ hello 1; hold 3; }}; {options} }}"
    )
}
fn rsvp(channel: &str, mpls: &str, options: &str) -> String {
    format!(
        "protocol rsvp r {{ ipv4 {{ {channel} }}; mpls {{ table mtab; {mpls} }};
             interface \"l*\" {{ refresh 5; hello 1; }}; {options} }}"
    )
}
fn sr(channel: &str, mpls: &str, options: &str) -> String {
    format!("protocol sr s {{ ipv4 {{ {channel} }}; mpls {{ table mtab; {mpls} }}; {options} }}")
}
fn sid(n: NodeId) -> String {
    format!("prefix sid 192.0.2.{}/32 index {};", n + 1, n + 1)
}
fn indirect(mpls: &str) -> String {
    format!("protocol indirect x {{ mpls {{ table mtab; {mpls} }}; }}")
}
/// Services of all other routers, for which this one has labels, too
fn services(n: NodeId, options: &str) -> String {
    let routes = (0..NODES).filter(|k| *k != n).map(|k| k + 1);
    let routes: String = routes.map(|k| format!("route 192.0.2.{k}/32 recursive 192.0.2.{k};")).collect();
    format!(
        "protocol static v {{ ipv4 {{ table svc4; }}; mpls {{ table mtab; label policy prefix; }};
             igp table lsp4, master4; {options} {routes} }}"
    )
}
fn forwarder(name: &str, options: &str) -> String {
    format!("protocol forwarder {name} {{ mpls {{ table mtab; export all; }}; {options} }}")
}

/// What routers know, for messages of failed tests
fn state(net: &mut Net, nodes: &[NodeId]) -> String {
    let mut text = net.events();
    for n in nodes {
        for command in [
            "show protocols",
            "show route all",
            "show mpls labels",
            "show mpls ranges",
            "show ldp neighbors",
            "show rsvp tunnels",
            "show sr sids",
            "show indirect",
        ] {
            text += &format!("\nrouter {n}, {command}:\n{}", net.cli(*n, command));
        }
        text += &net.lab_mut(*n).log().join("\n");
    }
    text
}

/// A ring of routers
struct Ring {
    net: Net,
    nodes: Vec<NodeId>,
    /// Meanings of labels at the last look, and the time of it
    meanings: Vec<BTreeMap<u32, (String, Btime)>>,
}
impl Ring {
    fn new(seed: u64) -> Ring {
        let mut net = Net::new(seed);
        let nodes: Vec<_> = (0..NODES).map(|_| net.node(CLASSES)).collect();
        for n in 0..NODES {
            net.link(&[n, (n + 1) % NODES]);
        }
        for n in &nodes {
            let text = Config::usual(&net, *n).text();
            net.configure(*n, &text);
        }
        Ring { net, nodes, meanings: vec![BTreeMap::new(); NODES] }
    }
    fn routes(&self, n: NodeId, table: &str) -> Vec<String> {
        self.net.lab(n).routes(table)
    }
    /// Everybody has the usual routes: paths of each protocol, and services with labels.
    fn is_complete(&self) -> bool {
        self.nodes.iter().all(|n| {
            let paths = self.routes(*n, "lsp4");
            let count = |name: &str| paths.iter().filter(|r| r.ends_with(name)).count();
            let services = self.routes(*n, "svc4");
            let via_lo = services.iter().filter(|r| r.contains("%lo mpls ")).count();
            (count("[l]"), count("[r]"), count("[s]"), services.len(), via_lo) == (3, 2, 3, 3, 3)
        })
    }
    fn wait_for_all(&mut self, what: &str) {
        for _ in 0..240 {
            if self.is_complete() {
                return;
            }
            self.net.run(secs(1));
        }
        let nodes = self.nodes.clone();
        panic!("{what}: something is missing\n{}", state(&mut self.net, &nodes));
    }
    /// All routes lead to the right routers.
    fn check_ways(&mut self, what: &str) {
        for (a, b) in self.nodes.iter().flat_map(|a| self.nodes.iter().map(move |b| (*a, *b))) {
            let to = self.net.addr(b);
            for table in ["lsp4", "svc4"] {
                if a == b {
                    continue;
                }
                if let Err(fault) = self.net.walk_path(a, table, to) {
                    let nodes = self.nodes.clone();
                    panic!("{what}: {table} from {a} to {b}: {fault}\n{}", state(&mut self.net, &nodes));
                }
            }
        }
    }
    /// Rules which hold at any time, whatever has happened
    fn check_rules(&mut self, what: &str) {
        for n in self.nodes.clone() {
            let errors = self.broken_rules(n);
            if !errors.is_empty() {
                panic!("{what}, router {n}: {errors:#?}\n{}", state(&mut self.net, &[n]));
            }
        }
    }
    fn broken_rules(&mut self, n: NodeId) -> Vec<String> {
        let mut errors = vec![];
        let core = &self.net.lab(n).core;
        let Some((_, mtab)) = core.tables.iter().find(|(_, t)| t.name == "mtab") else { return errors };
        for net in mtab.fib.iter() {
            let NetAddr::Mpls { label } = net.addr else { continue };
            // One label has one meaning.
            let names: BTreeSet<_> =
                net.routes.iter().map(|r| r.src.proto_name.borrow().to_string()).collect();
            if names.len() > 1 {
                errors.push(format!("label {label} has routes of {names:?}"));
            }
            for r in net.routes.iter() {
                let ch = r.sender(core);
                let is_static = core.protos[r.sender_proto(core)].class.id == ProtoClassId::Static;
                let is_up = core.protos[r.sender_proto(core)].state == PState::Up;
                if !is_static && is_up && !core.mpls_has_label(ch, label) {
                    errors.push(format!("{names:?} has a route, but no lease of label {label}"));
                }
            }
        }
        // Interfaces are used by protocols which are there.
        for (i, users) in core.mpls_used_ifaces() {
            for pid in users {
                let state = core.protos.get(*pid).map(|p| p.state);
                if !matches!(state, Some(PState::Up | PState::Start | PState::Stop)) {
                    errors.push(format!("{} is used by a protocol in the state {state:?}", i.name));
                }
            }
        }
        errors
    }
    fn random_event(&mut self) {
        self.net.random_event();
        // The next daemon does not know what the labels of the last one were for.
        let events = self.net.events();
        let last = events.lines().last().unwrap_or("");
        for n in 0..NODES {
            if last.contains(&format!("router {} is started again", self.net.addr(n))) {
                self.meanings[n].clear();
            }
        }
    }
    /// A label which rests for 30 s does not get another meaning in this time.
    fn check_meanings(&mut self, n: NodeId, what: &str) {
        let now = self.net.now();
        let text = self.net.cli(n, "show mpls labels");
        let mut present = BTreeMap::new();
        for line in text.lines() {
            let mut words = line.trim_start_matches("1030-").split_whitespace();
            let (Some(label), Some(_)) = (words.next().and_then(|w| w.parse::<u32>().ok()), words.next())
            else {
                continue;
            };
            let name = line.trim_start_matches("1030-").split_whitespace().nth(1).unwrap_or("").to_string();
            let rest: String = line.split_whitespace().skip(2).collect::<Vec<_>>().join(" ");
            present.insert(label, format!("{name} {rest}"));
        }
        let of = |meaning: &str| meaning.split(' ').next().unwrap_or("").to_string();
        let old = &mut self.meanings[n];
        for (label, meaning) in &present {
            if let Some((before, at)) = old.get(label) {
                let rests = ["r", "x"].contains(&&*of(before));
                if before != meaning && rests && now - *at < secs(29) && !before.contains("no route") {
                    let (before, at) = (before.clone(), *at);
                    panic!(
                        "{what}, router {n}: label {label} was '{before}' at {at}, and is '{meaning}' at {now}\n{}",
                        state(&mut self.net, &[n])
                    );
                }
            }
            old.insert(*label, (meaning.clone(), now));
        }
    }
    /// While something changes, packets may be lost, but nobody else gets them.
    fn check_ends(&mut self, what: &str) {
        for (a, b) in self.nodes.iter().flat_map(|a| self.nodes.iter().map(move |b| (*a, *b))) {
            for table in ["lsp4", "svc4"] {
                let is_there = |net: &Net| {
                    let t = net.lab(a).core.tables.iter().find(|(_, t)| t.name == table);
                    t.is_some_and(|(_, t)| t.find_valid(&NetAddr::host(net.addr(b))).is_some())
                };
                if a == b || !is_there(&self.net) {
                    continue;
                }
                let fault = self.net.walk_path(a, table, self.net.addr(b)).err();
                if let Some(f) =
                    fault.filter(|f| matches!(f.kind, FaultKind::WrongEnd) && !self.is_end_of_ldp(&f.way))
                {
                    let nodes = self.nodes.clone();
                    panic!("{what}: {table} from {a} to {b}: {f}\n{}", state(&mut self.net, &nodes));
                }
            }
        }
    }
    /// The last router but one takes the label of LDP off when the last one does not speak it (RFC 3031 3.22).
    fn is_end_of_ldp(&self, way: &str) -> bool {
        let steps: Vec<_> = way.split(" -> ").collect();
        let node =
            |step: &str| step.split([' ', '.']).nth(3).and_then(|n| n.parse::<usize>().ok()).unwrap_or(1) - 1;
        let [.., before, last] = &steps[..] else { return false };
        let label = before.split(['[', ' ']).nth(2).unwrap_or("").to_string();
        let routes = self.routes(node(before), "mtab");
        let is_of_ldp = routes.iter().any(|r| r.starts_with(&format!("{label} ")) && r.ends_with("[l]"));
        let core = &self.net.lab(node(last)).core;
        let speaks = core.find_proto("l").map(|p| &core.protos[p]).is_some_and(|p| p.state == PState::Up);
        is_of_ldp && !speaks
    }
    /// Labels by protocols. Those of `rsvp` depend on ways of others.
    fn labels(&mut self, n: NodeId) -> BTreeMap<String, usize> {
        let text = self.net.cli(n, "show mpls labels");
        let mut count = BTreeMap::new();
        for line in text.lines() {
            let line = line.trim_start_matches("1030-");
            let mut words = line.split_whitespace();
            let is_label = words.next().is_some_and(|w| w.parse::<u32>().is_ok());
            if let Some(name) = words.next().filter(|_| is_label) {
                *count.entry(name.to_string()).or_default() += 1;
            }
        }
        count
    }
    fn no_bugs(&mut self, what: &str) {
        for n in self.nodes.clone() {
            let bugs = self.net.lab_mut(n).log_level(Level::Bug);
            assert!(bugs.is_empty(), "{what}, router {n}: {bugs:?}");
        }
    }
}

/// All protocols at once: who has which labels
#[test]
fn all_together() {
    let mut r = Ring::new(1);
    r.wait_for_all("start");
    r.net.run(secs(60));
    r.check_rules("start");
    r.check_ways("start");
    for n in 0..NODES {
        let labels = r.labels(n);
        let of = |name: &str| labels.get(name).copied().unwrap_or(0);
        // Own network and three others, and two adjacencies
        assert_eq!(
            (of("l"), of("s"), of("x"), of("v")),
            (3, 6, 3, 3),
            "{labels:?}\n{}",
            state(&mut r.net, &[n])
        );
    }
    r.no_bugs("start");
}

fn random_config(chance: &mut Random, net: &Net, n: NodeId) -> Config {
    let paths = chance.choose(&["table lsp4;", "table lsp4;", "table lsp4;", "table master4;"]);
    let filter = |chance: &mut Random| {
        chance.choose(&["", "", "", "import none;", "export none;", "export all;", "preference 90;"])
    };
    let range = |chance: &mut Random| chance.choose(&["", "", "", "label range more;"]);
    let of_ldp =
        chance.choose(&["", "", "explicit null;", "transport address 192.0.2.99;", "graceful restart off;"]);
    let of_rsvp = chance.choose(&["", "", "explicit null;", "router address 192.0.2.99;", "limit 2;"]);
    let (to, other) = (chance.below(NODES) + 1, chance.below(NODES) + 1);
    let tunnels = format!(
        "tunnel \"t\" {{ to 192.0.2.{to}; switch delay 1; }}; tunnel \"w\" {{ to 192.0.2.{other}; }};"
    );
    let index = chance.choose(&[n + 1, n + 1, n + 1, 77]);
    let flags = chance.choose(&["", "", "php off;", "explicit null;"]);
    let of_sr = format!("prefix sid {}/32 index {index} {{ {flags} }};", net.addr(n));
    let forwarders = [
        forwarder("f", ""),
        forwarder("f", ""),
        forwarder("g", ""),
        forwarder("f", "limit 0;"),
        forwarder("f", "limit 2003;"),
        forwarder("f", "limit 1010;"),
        forwarder("g", "limit 17500;"),
        forwarder("f", "read only;"),
        forwarder("g", "read only 1005;"),
        forwarder("f", "disabled;"),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
    ];
    let gateway = chance.choose(&["gateway indirect;", "gateway indirect;", "gateway recursive;"]);
    let pipe = "protocol pipe p { table lsp4; peer table master4; export all; import none; }";
    let mut protos = vec![
        ldp(&format!("{paths} {}", filter(chance)), range(chance), of_ldp),
        rsvp(&format!("{paths} {}", filter(chance)), range(chance), &format!("{of_rsvp} {tunnels}")),
        sr(&format!("{paths} {}", filter(chance)), range(chance), &of_sr),
        indirect(range(chance)),
        services(n, gateway),
        forwarders[chance.below(forwarders.len())].clone(),
        chance.choose(&["", "", "", pipe]).to_string(),
    ];
    // Some are not there, others come in another order.
    for p in &mut protos {
        match chance.below(8) {
            0 => p.clear(),
            1 => *p = p.replacen(" {", " { disabled;", 1),
            _ => {}
        }
    }
    for i in (1..protos.len()).rev() {
        protos.swap(i, chance.below(i + 1));
    }
    let dynamic = chance.choose(&[
        "",
        "",
        "",
        "label range dynamic { start 2000; length 6; };",
        "label range dynamic { start 2000; length 100; };",
        "label range dynamic { start 1002; length 2000; };",
        "label range dynamic { start 16000; length 900; };",
    ]);
    let block =
        chance.choose(&[16000 + 1000 * (n + 1), 16000 + 1000 * (n + 1), 1000, 17005 + 1000 * n, 30000]);
    let length = chance.choose(&[1000, 1000, 100]);
    let overlaps = match dynamic {
        "" => block < 10000,
        d if d.contains("start 16000") => false,
        _ => block < 4000,
    };
    let block = if overlaps { 30000 } else { block };
    let more = format!(
        "label range more {{ start {}; length {}; }};",
        chance.choose(&[40000, 40003]),
        chance.choose(&[5, 50])
    );
    Config {
        ranges: format!("label range srgb {{ start {block}; length {length}; }}; {dynamic} {more}"),
        protos,
    }
}

/// Other configurations, commands and failures at random. Whatever was there before, nothing is left of it when all have
/// the usual configuration again, and nothing at all when the protocols are gone.
#[test]
fn random_changes() {
    let first = number("SEED", 0);
    for seed in first..first + number("COUNT", 3) {
        let what = format!("seed {seed}");
        let mut chance = Random(seed + 1);
        let mut r = Ring::new(seed);
        for _ in 0..number("ROUNDS", 30) {
            let n = chance.below(NODES);
            match chance.below(8) {
                0 => r.random_event(),
                1 | 2 => {
                    let name = chance.choose(&["l", "r", "s", "x", "v", "f", "g", "o"]);
                    let command = chance.choose(&["disable", "enable", "restart", "reload in"]);
                    if r.net.lab(n).core.find_proto(name).is_some() {
                        r.net.lab_mut(n).cli(&format!("{command} {name}"));
                    }
                }
                _ => {
                    let text = random_config(&mut chance, &r.net, n).text();
                    r.net.configure(n, &text);
                }
            }
            let steps = chance.choose(&[0, 1, 3, 12, 60]);
            for _ in 0..steps {
                r.net.run(Btime::millis(500));
                r.check_rules(&what);
                (0..NODES).for_each(|n| r.check_meanings(n, &what));
            }
        }
        r.net.repair();
        for n in r.nodes.clone() {
            let text = Config::usual(&r.net, n).text();
            r.net.configure(n, &text);
            for name in ["l", "r", "s", "x", "v", "o"] {
                r.net.lab_mut(n).command(&format!("enable {name}"));
            }
        }
        r.wait_for_all(&what);
        r.net.run(secs(110));
        r.wait_for_all(&what);
        r.check_rules(&what);
        r.check_ways(&what);
        for n in 0..NODES {
            let labels = r.labels(n);
            let of = |name: &str| labels.get(name).copied().unwrap_or(0);
            let found = (of("l"), of("s"), of("x"), of("v"));
            assert_eq!(found, (3, 6, 3, 3), "{what}, router {n}: {labels:?}\n{}", state(&mut r.net, &[n]));
        }
        r.no_bugs(&what);
        // The end of everything
        for n in r.nodes.clone() {
            let text = "ipv4 table lsp4; ipv4 table svc4; mpls domain labels; mpls table mtab; protocol static { ipv4; }";
            r.net.configure(n, text);
        }
        r.net.run(secs(10));
        for n in r.nodes.clone() {
            for table in ["lsp4", "svc4", "mtab", "master4"] {
                assert_eq!(r.routes(n, table), [""; 0], "{what}, router {n}, {table}");
            }
            let core = &r.net.lab(n).core;
            assert_eq!(core.mpls_used_ifaces().count(), 0, "{what}, router {n}");
            assert!(core.mpls_kernel().is_none(), "{what}, router {n}");
            let ranges: Vec<_> =
                core.mpls_domains.iter().flat_map(|(_, d)| d.ranges()).map(|r| &r.name).collect();
            assert_eq!(ranges, ["static", "dynamic"], "{what}, router {n}");
            let used = core.mpls_domains.iter().flat_map(|(_, d)| d.ranges()).any(|r| r.has_labels());
            assert!(!used, "{what}, router {n}");
        }
        r.no_bugs(&what);
    }
}

/// Routes of a router without their labels, as these depend on what was before, and states of protocols
fn summary(r: &mut Ring, n: NodeId) -> BTreeSet<String> {
    let mut all = BTreeSet::new();
    for (table, t) in r.net.lab(n).core.tables.iter().map(|(_, t)| (t.name.clone(), t)) {
        for net in t.fib.iter() {
            for route in net.routes.iter() {
                let name = route.src.proto_name.borrow().to_string();
                let a = &route.attrs;
                let hop = |nh: &Nexthop| {
                    let i = nh.iface.as_ref().map_or("?", |i| &*i.name);
                    format!("{}%{i} {}", nh.gw, nh.labels.len())
                };
                // Which one of equal ways a tunnel takes is random.
                let hops: BTreeSet<_> = a.nh.iter().map(hop).collect();
                let is_via_lo = hops.iter().any(|h| h.contains("%lo"));
                let hops = match &*name {
                    "v" | "x" if !is_via_lo => "some way".into(),
                    // A label stays when its network becomes one of ours.
                    "l" if is_via_lo => continue,
                    _ => format!("{hops:?}"),
                };
                let what = if matches!(net.addr, NetAddr::Mpls { .. }) {
                    "label".into()
                } else {
                    net.addr.to_string()
                };
                if name == "r" {
                    continue;
                }
                let label = a.eattrs.find(EA_MPLS_LABEL).is_some();
                let metric = a.eattrs.find(EA_GEN_IGP_METRIC).map(|e| e.val.int());
                let flags = (route.is_filtered(), route.is_unresolved(), label, metric);
                all.insert(format!("{table}: {what} {} {hops} [{name}] {flags:?}", a.dest.name()));
            }
        }
    }
    let core = &r.net.lab(n).core;
    for p in core.protos_iter() {
        let status = p.inst.as_ref().map(|i| i.get_status(core)).unwrap_or_default();
        let status = if *p.name == *"r" && p.state == PState::Up { String::new() } else { status };
        all.insert(format!("{} {} {status}", p.name, p.state_name()));
    }
    let mut ifaces: Vec<_> =
        core.mpls_used_ifaces().map(|(i, _)| i.name.to_string()).filter(|n| n != "lo").collect();
    ifaces.sort();
    all.insert(format!("labels from {ifaces:?}, kernel {:?}", core.mpls_kernel().map(|k| k.limit)));
    for (_, d) in core.mpls_domains.iter() {
        all.extend(d.ranges().map(|r| format!("range {} {}-{} {}", r.name, r.lo, r.hi, r.has_labels())));
    }
    all
}

/// Where a network gets to does not depend on what was before.
#[test]
fn random_histories() {
    let first = number("SEED", 0);
    for seed in first..first + number("COUNT", 3) {
        let what = format!("seed {seed}");
        let mut chance = Random(seed + 1);
        let mut r = Ring::new(seed);
        let mut last: Vec<_> = (0..NODES).map(|n| Config::usual(&r.net, n).text()).collect();
        for _ in 0..number("ROUNDS", 8) {
            let n = chance.below(NODES);
            if chance.below(8) == 0 {
                r.net.random_event();
            }
            last[n] = loop {
                let text = random_config(&mut chance, &r.net, n).text();
                // Who has labels when there are not enough for all depends on the order.
                let is_short = [
                    "length 6;",
                    "length 5;",
                    "limit 2;",
                    "limit 2003;",
                    "limit 1010;",
                    "limit 17500;",
                    "read only",
                ];
                if !is_short.iter().any(|s| text.contains(s)) {
                    // The stand-in for the kernel has nothing for `indirect`.
                    let has_kernel = text.contains("protocol forwarder");
                    break if has_kernel {
                        text.replace("protocol indirect x {", "protocol indirect x { disabled;")
                    } else {
                        text
                    };
                }
            };
            if std::env::var_os("TRACE").is_some() {
                eprintln!("CONFIG {n} {}", last[n]);
            }
            r.net.configure(n, &last[n]);
            for _ in 0..chance.choose(&[0, 1, 3, 12, 60]) {
                r.net.run(Btime::millis(500));
                r.check_rules(&what);
            }
        }
        r.net.repair();
        r.net.run(secs(200));
        r.no_bugs(&what);
        let mut fresh = Ring::new(seed);
        for (n, text) in last.iter().enumerate() {
            fresh.net.configure(n, text);
        }
        (0..NODES).for_each(|n| fresh.net.restart(n));
        fresh.net.run(secs(200));
        for (n, text) in last.iter().enumerate() {
            let (old, new) = (summary(&mut r, n), summary(&mut fresh, n));
            if old != new {
                let only = |a: &BTreeSet<String>, b: &BTreeSet<String>| {
                    a.difference(b).cloned().collect::<Vec<_>>().join("\n  ")
                };
                panic!(
                    "{what}, router {n}: after all changes only\n  {}\nafter a start only\n  {}\n{}\n{}",
                    only(&old, &new),
                    only(&new, &old),
                    text,
                    state(&mut r.net, &[n])
                );
            }
        }
    }
}

/// Labels are accepted from the interfaces of the options, also without a carrier, as neighbors keep our labels then. They are
/// accepted from `lo` only as long as somebody needs that. It does not matter whether the protocol was waiting.
#[test]
fn interfaces_which_accept_labels() {
    for (kind, address) in [("ldp", "transport address"), ("rsvp", "router address")] {
        for waits in [false, true] {
            let what = format!("{kind} had to wait before: {waits}");
            let address = if waits { format!("{address} 192.0.2.99;") } else { String::new() };
            let mut r = Ring::new(1);
            let configure = |r: &mut Ring, ifaces: &str, options: &str| {
                let p = match kind {
                    "ldp" => ldp("table lsp4;", "", options),
                    _ => rsvp("table lsp4;", "", options),
                };
                let protos = vec![p.replace("l*", ifaces)];
                r.net.configure(0, &Config { ranges: srgb(0), protos }.text());
                r.net.run(secs(10));
            };
            let used = |r: &Ring| {
                let used = r.net.lab(0).core.mpls_used_ifaces();
                let mut list: Vec<_> = used.map(|(i, _)| i.name.to_string()).collect();
                list.sort();
                list.join(" ")
            };
            configure(&mut r, "l*", &format!("explicit null; {address}"));
            assert_eq!(used(&r), "l0 l3 lo", "{what}");
            configure(&mut r, "l*", "");
            assert_eq!(used(&r), "l0 l3", "{what}");
            let i = r.net.lab(0).core.if_find_by_name("l0").unwrap();
            let (index, flags) = (i.index.get(), i.flags.get() - IfFlags::LINK_UP);
            r.net.lab_mut(0).iface_flags("l0", index, flags, &["10.0.0.1/24"]);
            r.net.run(secs(40));
            assert_eq!(used(&r), "l0 l3", "{what}, l0 has no carrier");
            configure(&mut r, "l3", "");
            assert_eq!(used(&r), "l3", "{what}");
        }
    }
}

/// A route whose next hop is reached by a path is no way for that path: both would stay as they are, whatever the IGP says.
#[test]
fn recursive_routes() {
    let mut wrong = vec![];
    for kind in ["ldp", "rsvp", "sr"] {
        // Two links between two routers
        let mut net = Net::new(1);
        let (a, b) = (net.node(CLASSES), net.node(CLASSES));
        net.link(&[a, b]);
        net.link(&[a, b]);
        let text = |net: &Net, n: NodeId, more: &str, cost: u32| {
            let tunnel = if n == 0 { "tunnel \"t\" { to 192.0.2.2; switch delay 1; };" } else { "" };
            let p = match kind {
                "ldp" => ldp("table lsp4;", "", ""),
                "rsvp" => rsvp("table lsp4;", "", tunnel),
                _ => sr("table lsp4;", "", &format!("prefix sid {}/32 index {};", net.addr(n), n + 1)),
            };
            let first = format!("interface \"l0\" {{ type ptp; hello 2; dead 8; cost {cost}; }};");
            let text = Config { ranges: srgb(n), protos: vec![p, more.into()] }.text();
            text.replace(
                "interface \"l*\" { type ptp;",
                &format!("{first} interface \"l*\" {{ type ptp; cost 20;"),
            )
        };
        // Packets for b itself go the same way as those of services.
        let recursive = "protocol static t { ipv4; igp table lsp4; route 192.0.2.2/32 recursive 192.0.2.2; }";
        for more in ["", recursive] {
            for (cost, best) in [(100, "l1"), (10, "l0"), (100, "l1")] {
                net.configure(a, &text(&net, a, more, cost));
                let of_b = text(&net, b, "", cost);
                net.configure(b, &of_b);
                net.run(secs(100));
                let path = net.lab(a).routes("lsp4");
                if path.len() != 1 || !path[0].contains(&format!("%{best} ")) {
                    wrong.push(format!("{kind}, cost of l0 is {cost}, of l1 20, {more:?}: {path:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A block of segment routing moves, and labels for adjacencies come from where it was. The old labels of the block rest
/// beside the new ones, and a network which gets its route only now has one of them, too. No adjacency may have the same.
#[test]
fn adjacencies_in_a_former_block() {
    let mut net = Net::new(1);
    let (a, b) = (net.node(CLASSES), net.node(CLASSES));
    net.link(&[a, b]);
    let config = |ranges: &str, channel: &str, n: usize| {
        let p = sr(channel, "", &format!("prefix sid 192.0.2.{}/32 index {};", n + 1, n));
        Config { ranges: ranges.into(), protos: vec![p] }.text()
    };
    // Without routes, only our own network has a label of the block, which is not the first one.
    let of_a = |ranges: &str, channel: &str| config(ranges, channel, a).replace("index 0", "index 5");
    net.configure(
        a,
        &of_a(
            "label range srgb { start 1000; length 100; }; label range dynamic { start 20000; length 100; };",
            "table lsp4; export none;",
        ),
    );
    // The entry of its prefix differs from that of the adjacency: it puts explicit null on packets.
    let of_b = config(&srgb(b), "table lsp4;", b).replace("index 1;", "index 0 { explicit null; };");
    net.configure(b, &of_b);
    net.run(secs(60));
    net.configure(a, &of_a("label range srgb { start 17000; length 1000; };", "table lsp4; export none;"));
    net.run(secs(5));
    net.configure(a, &of_a("label range srgb { start 17000; length 1000; };", "table lsp4;"));
    net.run(secs(5));
    net.run(secs(100));
    let text = net.cli(a, "show sr sids");
    let label = text.split("adjacency to 192.0.2.2 via 10.0.0.2 on l0: label ").nth(1).expect("no adjacency");
    let label = label.split_whitespace().next().unwrap();
    let routes = net.lab(a).routes("mtab");
    assert!(
        routes.contains(&format!("{label} unicast 10.0.0.2%l0 [s]")),
        "label {label} of the adjacency\n{text}\n{routes:#?}\n{}",
        net.cli(a, "show mpls labels")
    );
}

/// The range of services gets the former place of a block. Its labels still belong to `sr`, until neighbors have heard of the new block,
/// or until its routes are gone. Services get labels then without any other reason, and the log says what they wait for.
#[test]
fn services_in_a_former_block() {
    let text = |block: u32, dynamic: u32, protos: &[&str]| {
        let ranges = format!(
            "label range srgb {{ start {block}; length 1000; }}; label range dynamic {{ start {dynamic}; length 1000; }};"
        );
        Config { ranges, protos: protos.iter().map(|p| p.to_string()).collect() }.text()
    };
    let sr = sr("table lsp4;", "", "prefix sid 192.0.2.1/32 index 1;");
    let services = "protocol static v { ipv4 { table svc4; }; mpls { table mtab; label policy prefix; };
        route 198.51.100.0/24 via 10.0.0.2; route 198.51.101.0/24 via 10.0.0.2; }";
    for (new, limit) in [
        (text(20000, 16000, &[&sr, services]), secs(32)),
        (text(20000, 16000, &[services]), Btime::millis(100)),
    ] {
        let mut net = Net::new(1);
        let (a, b) = (net.node(CLASSES), net.node(CLASSES));
        net.link(&[a, b]);
        net.configure(a, &text(16000, 100000, &[&sr, services]));
        net.configure(b, &text(16000, 100000, &[&sr.replace("2.1/32 index 1;", "2.2/32 index 2;")]));
        net.run(secs(60));
        let labels = |net: &Net| {
            let routes = net.lab(a).routes("mtab");
            let label = |r: &String| r.split(' ').next()?.parse::<u32>().ok().filter(|_| r.ends_with("[v]"));
            routes.iter().filter_map(label).collect::<Vec<_>>()
        };
        assert_eq!(labels(&net), [100000, 100001]);
        net.lab_mut(a).log();
        net.configure(a, &new);
        net.run(limit);
        let log = net.lab_mut(a).log();
        assert!(labels(&net).iter().all(|l| (16000..17000).contains(l)), "{:?}", labels(&net));
        assert_eq!((labels(&net).len(), net.lab(a).routes("svc4").len()), (2, 2), "{log:#?}");
        let refused = "Label allocation in range dynamic failed for 198.51.100.0/24 from v: Labels of range dynamic still belong to \
                       the block of s";
        assert!(log.iter().any(|m| m == refused), "{log:#?}");
    }
}

/// Routers with LDP, with segment routing, or with both, where those with just one of them have neighbors with the same or both.
/// Whoever has a path gets packets to the right router, in the usual state and after changes.
#[test]
fn mixed_networks() {
    let mut count = [0; 2];
    for seed in number("SEED", 0)..number("SEED", 0) + number("COUNT", 4) {
        let mut chance = Random(seed + 77);
        let mut net = Net::new(seed);
        let n = 5 + chance.below(2);
        let nodes: Vec<_> = (0..n).map(|_| net.node(CLASSES)).collect();
        let mut links: Vec<(usize, usize)> = (0..n - 1).map(|i| (i, i + 1)).collect();
        if chance.below(2) == 0 {
            links.push((n - 1, 0));
        }
        if chance.below(3) == 0 {
            links.push((0, 2));
        }
        links.iter().for_each(|(a, b)| _ = net.link(&[*a, *b]));
        // 1 for LDP, 2 for segment routing
        let draw = |chance: &mut Random| loop {
            let kinds: Vec<usize> = (0..n).map(|_| chance.choose(&[1, 2, 3, 3])).collect();
            if links.iter().all(|(a, b)| kinds[*a] & kinds[*b] > 0) {
                return kinds;
            }
        };
        let text = |n: NodeId, kind: usize| {
            let l = (kind & 1 > 0).then(|| ldp("table lsp4;", "", ""));
            let s = (kind & 2 > 0).then(|| sr("table lsp4;", "", &sid(n)));
            Config { ranges: srgb(n), protos: l.into_iter().chain(s).collect() }.text()
        };
        let mut kinds = vec![0; n];
        for round in 0..4 {
            let new = draw(&mut chance);
            for i in &nodes {
                if new[*i] != kinds[*i] {
                    net.configure(*i, &text(*i, new[*i]));
                    net.run(secs(chance.choose(&[0, 1, 20])));
                }
            }
            kinds = new;
            net.run(secs(120));
            for (a, b) in
                nodes.iter().flat_map(|a| nodes.iter().map(move |b| (*a, *b))).filter(|(a, b)| a != b)
            {
                // Without a mapping server, routers with segment routing alone do not know those with LDP alone.
                if kinds[b] & 2 == 0 {
                    continue;
                }
                let has_path = net.lab(a).table("lsp4").find_valid(&NetAddr::host(net.addr(b))).is_some();
                count[usize::from(has_path)] += 1;
                if let Some(e) = net.walk_path(a, "lsp4", net.addr(b)).err().filter(|_| has_path) {
                    panic!("seed {seed}, round {round}, {kinds:?}, links {links:?}: {a} to {b}: {e}");
                }
            }
        }
    }
    assert!(count[1] > 100, "without and with a path: {count:?}");
}

/// The IGP is disabled, started again or gets another name during its recovery. `ldp` and `sr` go on with what is there then, and the
/// recovery of the daemon ends.
#[test]
fn igp_changes_in_a_recovery() {
    let graceful = |text: String| text.replace("ospf v2 o {", "ospf v2 o { graceful restart;");
    let config = |n: NodeId| {
        let protos = vec![ldp("table lsp4;", "", ""), sr("table lsp4;", "", &sid(n))];
        graceful(Config { ranges: srgb(n), protos }.text())
    };
    for (i, change) in
        ["disable o", "restart o", "rename", "disable l", "restart s", "reconfigure"].iter().enumerate()
    {
        let mut net = Net::new(1 + i as u64);
        let nodes: Vec<_> = (0..4).map(|_| net.node(CLASSES)).collect();
        (0..4).for_each(|i| _ = net.link(&[nodes[i], nodes[(i + 1) % 4]]));
        nodes.iter().for_each(|n| net.configure(*n, &config(*n)));
        net.run(secs(100));
        let recovers =
            |net: &mut Net| net.cli(1, "show status").contains("Graceful restart recovery in progress");
        net.restart_gracefully(1);
        net.set_quality(1, Quality { loss: 100, delay: 10..11 });
        net.run(secs(3));
        assert!(recovers(&mut net), "{change}");
        match *change {
            "rename" => net.configure(1, &config(1).replace("ospf v2 o {", "ospf v2 other {")),
            "reconfigure" => net.configure(1, &config(1)),
            c => _ = net.cli(1, c),
        }
        net.run(secs(5));
        for name in ["o", "l"] {
            net.cli(1, &format!("enable {name}"));
        }
        net.set_quality(1, Quality::default());
        net.run(secs(60));
        let count = |name: &str| net.lab(1).routes("lsp4").iter().filter(|r| r.ends_with(name)).count();
        assert_eq!((count("[l]"), count("[s]")), (3, 3), "{change}: {:#?}", net.lab(1).routes("lsp4"));
        assert!(!recovers(&mut net), "{change}");
        for to in [0, 2, 3] {
            assert_eq!(net.walk_path(1, "lsp4", net.addr(to)).err(), None, "{change}");
            assert_eq!(net.walk_path(to, "lsp4", net.addr(1)).err(), None, "{change}");
        }
    }
}

/// Time of common events with many routes, for a look at how it grows
#[test]
#[ignore]
fn growth() {
    let mut table: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let sizes: Vec<usize> = std::env::var("SIZES")
        .map_or(vec![4000, 8000, 16000], |v| v.split(',').map(|n| n.parse().unwrap()).collect());
    for count in sizes.clone() {
        let mut net = Net::new(1);
        let (a, b) = (net.node(CLASSES), net.node(CLASSES));
        net.link(&[a, b]);
        net.link(&[a, b]);
        let host = |i: usize| format!("172.{}.{}.{}", 16 + i / 65536, i / 256 % 256, i % 256);
        let routes = |via: &str| -> String {
            (0..count).map(|i| format!("route {}/32 via {via};", host(i))).collect()
        };
        let local: String = (0..count).map(|i| format!("route {}/32 via \"l0\";", host(i))).collect();
        let over: String = (0..count / 4)
            .map(|i| {
                format!(
                    "route 198.{}.{}.{}/32 recursive {};",
                    18 + i / 65536,
                    i / 256 % 256,
                    i % 256,
                    host(i)
                )
            })
            .collect();
        let text = |n: usize, igp: &str, more: &str| {
            let to = 2 - n;
            let c = Config {
                ranges: format!("{} label range dynamic {{ start 20000; length 900000; }};", if n == 0 { "label range srgb { start 16000; length 1000; };" } else { "label range srgb { start 17000; length 1000; };" }),
                protos: vec![
                    format!("protocol static core {{ ipv4; {igp} }}"),
                    ldp("table lsp4; export all;", "", ""),
                    rsvp("table lsp4; export all;", "", &format!("tunnel \"t\" {{ to 192.0.2.{to}; switch delay 1; }};")),
                    sr("table lsp4; export all;", "", &format!("prefix sid 192.0.2.{}/32 index {};", n + 1, n + 1)),
                    indirect(""),
                    format!("protocol static v {{ ipv4 {{ table svc4; }}; mpls {{ table mtab; label policy prefix; }}; igp table lsp4, master4; gateway indirect; {} }}", if n == 0 { &over } else { "" }),
                    more.into(),
                ],
            };
            let skip = std::env::var("SKIP").unwrap_or_default();
            let c = Config {
                protos: c
                    .protos
                    .into_iter()
                    .filter(|p| !skip.split(',').any(|s| p.starts_with(&format!("protocol {s} "))))
                    .collect(),
                ..c
            };
            c.text()
        };
        let mut note = |name: &str, start: std::time::Instant| {
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            eprintln!("{count} {name}: {ms:.1}");
            table.entry(name.into()).or_default().push(ms);
        };
        let now = std::time::Instant::now;
        net.configure(b, &text(1, &local, ""));
        let t = now();
        net.configure(a, &text(0, &routes("10.0.0.2"), ""));
        note("01 routes", t);
        let t = now();
        net.run(secs(30));
        note("02 sessions", t);
        if std::env::var_os("SKIP").is_none() {
            assert!(net.lab(a).routes("svc4").iter().all(|r| r.contains("%lo mpls")));
            assert!(net.lab(a).routes("lsp4").len() > count, "{}", net.lab(a).routes("lsp4").len());
        }
        let t = now();
        net.run(secs(30));
        note("03 nothing for 30 s", t);
        let t = now();
        net.configure(a, &text(0, &routes("10.0.1.2"), ""));
        net.run(secs(1));
        note("04 other next hops", t);
        let t = now();
        net.configure(a, &text(0, &routes("10.0.0.2"), &forwarder("f", "")));
        net.run(secs(1));
        note("05 other next hops, kernel", t);
        for (i, limit) in [(6, 800000), (7, 700000), (8, 800000)] {
            let t = now();
            net.configure(a, &text(0, &routes("10.0.0.2"), &forwarder("f", &format!("limit {limit};"))));
            net.run(secs(1));
            note(&format!("{i:02} limit {limit}"), t);
        }
        for (i, name) in [(9, "x"), (10, "s"), (11, "r"), (12, "l"), (13, "v")] {
            let t = now();
            if net.lab(a).core.find_proto(name).is_none() {
                continue;
            }
            net.lab_mut(a).command(&format!("disable {name}"));
            net.run(secs(1));
            note(&format!("{i:02} disable {name}"), t);
            let t = now();
            net.lab_mut(a).command(&format!("enable {name}"));
            net.run(secs(20));
            note(&format!("{i:02} enable {name}"), t);
        }
        let t = now();
        net.cut(0, true);
        net.run(secs(2));
        note("20 link is cut", t);
        let t = now();
        net.cut(0, false);
        net.run(secs(20));
        note("21 link works", t);
        // Labels below the limit are used up, and returned ones above it are many.
        let t = now();
        net.configure(
            a,
            &text(0, &routes("10.0.0.2"), &forwarder("f", &format!("limit {};", 20000 + count / 2))),
        );
        net.run(secs(30));
        note("22 limit for half of them", t);
        let t = now();
        net.run(secs(30));
        note("23 30 s later", t);
    }
    println!("{:30} {sizes:?}", "ms for routes");
    for (name, times) in table {
        let list: Vec<_> = times.iter().map(|t| format!("{t:9.1}")).collect();
        println!(
            "{name:30} {}  last step x{:.1}",
            list.join(" "),
            times[times.len() - 1] / times[times.len() - 2].max(0.1)
        );
    }
}

/// While configurations change and links fail, packets may be lost, but nobody gets those for another router.
#[test]
fn random_ends() {
    let first = number("SEED", 0);
    for seed in first..first + number("COUNT", 3) {
        let what = format!("seed {seed}");
        let mut chance = Random(seed + 1);
        let mut r = Ring::new(seed);
        // Without a path, packets of services are lost and not sent like others.
        let only_paths = |text: String| text.replace("igp table lsp4, master4;", "igp table lsp4;");
        for n in 0..NODES {
            let text = only_paths(Config::usual(&r.net, n).text());
            r.net.configure(n, &text);
        }
        r.wait_for_all(&what);
        r.net.run(secs(chance.choose(&[1, 20, 60])));
        for _ in 0..number("ROUNDS", 10) {
            let n = chance.below(NODES);
            match chance.below(6) {
                0 => {
                    let l = chance.below(NODES);
                    let is_cut = chance.below(2) == 0;
                    r.net.cut(l, is_cut);
                }
                1 => {
                    let name = chance.choose(&["l", "r", "s", "x", "v", "f", "g"]);
                    let command = chance.choose(&["disable", "enable", "restart", "reload in"]);
                    if r.net.lab(n).core.find_proto(name).is_some() {
                        if std::env::var_os("TRACE").is_some() {
                            eprintln!("COMMAND {n} {command} {name}");
                        }
                        r.net.lab_mut(n).cli(&format!("{command} {name}"));
                    }
                }
                _ => {
                    let text = only_paths(random_config(&mut chance, &r.net, n).text())
                        .replace("index 77 ", &format!("index {} ", n + 1));
                    // In every other network, labels are short and would be used again before all neighbors have heard the
                    // end of a session.
                    let text = match seed % 2 {
                        0 => text
                            .replace("length 6;", "length 600;")
                            .replace("length 5;", "length 50;")
                            .replace("limit 1010;", "")
                            .replace("limit 2003;", ""),
                        _ => text,
                    };
                    if std::env::var_os("TRACE").is_some() {
                        eprintln!("CONFIG {n} {text}");
                    }
                    r.net.configure(n, &text);
                }
            }
            for _ in 0..chance.choose(&[0, 2, 10, 60, 200, 600]) {
                r.net.run(Btime::millis(50));
                r.check_ends(&what);
            }
        }
        r.no_bugs(&what);
    }
}

/// One router in the middle has segment routing only. The one before it puts its SID on packets in place of a label of LDP (RFC
/// 8661 3.1.1), so services get through, and nobody else gets their packets while the protocol ends and comes back. A tunnel has the
/// best path there, so those of the other protocols are not the best ones.
#[test]
fn middle_without_ldp() {
    // a - b - c - d
    let mut net = Net::new(1);
    let nodes: Vec<_> = (0..4).map(|_| net.node(CLASSES)).collect();
    nodes.windows(2).for_each(|w| _ = net.link(w));
    let text = |n: NodeId, block: NodeId, has_ldp: bool| {
        let ldp = if has_ldp { ldp("table lsp4;", "", "") } else { String::new() };
        let sr = sr("table lsp4;", "", &format!("prefix sid 192.0.2.{}/32 index {};", n + 1, n + 1));
        let tunnel = if n == 1 { "tunnel \"t\" { to 192.0.2.4; switch delay 1; };" } else { "" };
        Config { ranges: srgb(block), protos: vec![sr, ldp, rsvp("table lsp4;", "", tunnel)] }.text()
    };
    nodes.iter().for_each(|n| net.configure(*n, &text(*n, *n, true)));
    net.run(secs(60));
    let source = |net: &Net, n: NodeId| {
        let table = net.lab(n).table("lsp4");
        table.find_valid(&NetAddr::host(net.addr(3))).unwrap().best().unwrap().attrs.source
    };
    for (block, has_ldp) in [(2, false), (2, true), (2, false), (8, false)] {
        net.configure(2, &text(2, block, has_ldp));
        for step in 0..1000 {
            net.run(Btime::millis(50));
            for (a, b) in [(0, 3), (3, 0), (1, 3), (0, 2)] {
                let fault = net.walk_path(a, "lsp4", net.addr(b)).err();
                let is_early = step < 100 && fault.as_ref().is_some_and(|f| f.kind != FaultKind::WrongEnd);
                let what = || format!("LDP at c: {has_ldp}, block {block}, step {step}, {a} to {b}");
                assert!(fault.is_none() || is_early, "{}: {fault:?}\n{}", what(), state(&mut net, &nodes));
            }
        }
        assert_eq!((source(&net, 0), source(&net, 1)), (Rts::Ldp, Rts::Rsvp));
    }
    let text = net.cli(1, "show mpls path 192.0.2.4 table lsp4");
    let why = "via 10.0.1.3 on l1: label 25004 of segment routing, for packets with labels; no Hellos from this router";
    assert!(text.contains(why), "{text}");
}

/// A router whose LDP begins again has not heard all neighbors yet. Until it has, it must not take them for routers without
/// LDP and send them packets without a label: they would take the label of a service for one of their own.
#[test]
fn beginning_of_ldp() {
    // a - b - c - d
    let mut net = Net::new(1);
    let nodes: Vec<_> = (0..4).map(|_| net.node(CLASSES)).collect();
    nodes.windows(2).for_each(|w| _ = net.link(w));
    for n in &nodes {
        // Times of Hellos are those which the protocol has by itself.
        let p = ldp("table lsp4;", "", "").replace("hello 1; hold 3;", "");
        net.configure(*n, &Config { ranges: String::new(), protos: vec![p] }.text());
    }
    let to = net.addr(3);
    let (mut times, mut longest, mut way) = (0, Btime::ZERO, String::new());
    for _ in 0..20 {
        net.run(Btime::millis(20_170));
        assert_eq!(net.walk_path(0, "lsp4", to), Ok(4));
        // The first packets between b and c get lost.
        net.set_quality(1, Quality { loss: 100, ..Quality::default() });
        net.lab_mut(1).command("restart l");
        net.run(Btime::millis(50));
        net.set_quality(1, Quality::default());
        let mut wrong = Btime::ZERO;
        for _ in 0..1000 {
            net.run(Btime::millis(10));
            let is_there = net.lab(0).table("lsp4").find_valid(&NetAddr::host(to)).is_some();
            let fault = net.walk_path(0, "lsp4", to).err();
            if let Some(f) = fault.filter(|f| is_there && f.kind == FaultKind::WrongEnd) {
                wrong += Btime::millis(10);
                way = f.to_string();
            }
        }
        times += usize::from(wrong > Btime::ZERO);
        longest = longest.max(wrong);
    }
    assert!(times == 0, "after {times} of 20 restarts, for {longest} s at most: {way}");
}
