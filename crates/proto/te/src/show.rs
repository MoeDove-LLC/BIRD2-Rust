//! Commands `show te topology` and `show te path`.

use crate::config::{format_rate, parse_rate, PathOptions};
use crate::graph::Graph;
use crate::path::{Demand, Path};
use crate::segments::Segment;
use crate::tree::{Avoid, Metric};
use bird_core::lib::ip::RouterId;
use bird_core::lib::MAX_LABEL_STACK;
use bird_core::linkstate::*;
use bird_core::prelude::*;
use std::fmt::Write;

const CODE: i32 = 1035;
/// Routers shown without a pause for other work
const NODES_IN_STEP: usize = 256;

/// Commands for the daemon.
pub const COMMANDS: &[CliCommand] = &[
    CliCommand {
        path: "show te topology",
        args: "[<protocol>]",
        help: "Show routers and links known to traffic engineering and segment routing",
        parse: |p| {
            let igp = p.opt_proto_name()?;
            Ok(Box::new(move |core, cli| show_topology(core, cli, igp.as_deref())))
        },
    },
    CliCommand {
        path: "show te path",
        args: "from <ip> to <ip> [metric (igp|te|delay)] [bandwidth <n> (kbit|mbit|gbit)] [priority <n>] \
            [include (any|all) group <n>[, ...]] [exclude (group|srlg) <n>[, ...]] [exclude router <ip>] \
            [hop limit <n>] [<protocol>]",
        help: "Compute a path with constraints",
        parse: |p| {
            let query = Query::parse(p)?;
            Ok(Box::new(move |core, cli| query.show(core, cli)))
        },
    },
];

/// Areas of the given protocol or of all, with a message when there are none.
fn areas(core: &Core, cli: &CliRef, igp: Option<&str>) -> Vec<LsArea> {
    let name = |a: &LsArea| core.protos.get(a.proto).map(|p| &*p.name);
    let areas = core.ls_areas().map(|(a, _)| a).filter(|a| igp.is_none() || name(a) == igp);
    let list: Vec<_> = areas.collect();
    if list.is_empty() {
        cli_msg!(cli, 9001, "No link states are known. They are collected while some protocol needs them.");
    }
    list
}
fn title(core: &Core, a: LsArea) -> String {
    let name = core.protos.get(a.proto).map_or("", |p| &p.name);
    format!("{name}, area {}", RouterId(a.area))
}
fn node_name(key: LsKey) -> String {
    match key {
        LsKey::Router(id) => format!("router {}", RouterId(id)),
        LsKey::Network { dr, id } => format!("network [{}-{}]", RouterId(dr), RouterId(id)),
    }
}

// Topology

fn show_topology(core: &mut Core, cli: &CliRef, igp: Option<&str>) {
    let areas = areas(core, cli, igp);
    if areas.is_empty() {
        return;
    }
    let nodes =
        |a: LsArea| core.ls_area(a).into_iter().flat_map(LsTopology::nodes).map(move |n| (a, n.clone()));
    // Records stay as they are, whatever happens to the database meanwhile.
    let list: Vec<_> = areas.into_iter().flat_map(nodes).collect();
    let (mut pos, mut last) = (0, None);
    cli.set_cont(Box::new(move |core, cli| {
        for (area, node) in list.iter().skip(pos).take(NODES_IN_STEP) {
            if last.replace(*area) != Some(*area) {
                cli.separator();
                cli_msg!(cli, -CODE, "{}", title(core, *area));
            }
            show_node(cli, node);
        }
        pos += NODES_IN_STEP;
        let is_done = pos >= list.len();
        if is_done {
            cli.end();
        }
        is_done
    }));
}

fn show_node(cli: &CliRef, n: &LsNode) {
    cli_msg!(cli, -CODE, "");
    cli_msg!(cli, -CODE, "\t{}", node_name(n.key));
    if !n.reachable {
        cli_msg!(cli, -CODE, "\t\tunreachable");
    }
    if n.te_addr != IpAddr::NONE {
        cli_msg!(cli, -CODE, "\t\taddress {}", n.te_addr);
    }
    if let Some(sr) = &n.sr {
        cli_msg!(cli, -CODE, "\t\t{}", describe_blocks(sr));
    }
    for p in &n.prefixes {
        cli_msg!(cli, -CODE, "\t\tprefix {}", describe_prefix(p));
    }
    n.links.iter().for_each(|l| show_link(cli, l));
}

/// Labels of a router for segments, such as `global labels 16000-23999, local labels none`.
pub fn describe_blocks(sr: &SrCaps) -> String {
    let blocks = |b: &LabelBlocks| {
        let texts: Vec<_> = b.iter().map(|b| format!("{}-{}", b.start, b.start + (b.length - 1))).collect();
        if texts.is_empty() {
            "none".to_string()
        } else {
            texts.join(" ")
        }
    };
    let depth = sr.max_depth.map_or(String::new(), |d| format!(", stack limit {d}"));
    format!("global labels {}, local labels {}{depth}", blocks(&sr.global), blocks(&sr.local))
}
/// A prefix with its SIDs and flags, such as `192.0.2.1/32 index 1 node`.
pub fn describe_prefix(p: &LsPrefix) -> String {
    let mut s = p.net.to_string();
    for sid in &p.sids {
        let _ = match sid.sid {
            SidValue::Index(i) => write!(s, " index {i}"),
            SidValue::Label(l) => write!(s, " label {l}"),
        };
        if sid.algorithm != 0 {
            let _ = write!(s, " algorithm {}", sid.algorithm);
        }
        if sid.count > 1 {
            let _ = write!(s, " size {}", sid.count);
        }
        for (flag, text) in [(SidFlags::NO_PHP, "no php"), (SidFlags::EXPLICIT_NULL, "explicit null")] {
            if sid.flags.contains(flag) {
                let _ = write!(s, " {text}");
            }
        }
    }
    let flags = [
        (PrefixFlags::NODE, "node"),
        (PrefixFlags::ANYCAST, "anycast"),
        (PrefixFlags::INTER_AREA, "inter-area"),
        (PrefixFlags::MAPPED, "mapped"),
    ];
    flags.iter().filter(|f| p.flags.contains(f.0)).for_each(|f| s += &format!(" {}", f.1));
    s
}

fn show_link(cli: &CliRef, l: &LsLink) {
    let mut s = format!("{} metric {}", node_name(l.to), l.metric);
    for (what, a) in [("local", l.local), ("remote", l.remote)] {
        if a != IpAddr::NONE {
            let _ = write!(s, " {what} {a}");
        }
    }
    for (what, id) in [("interface", l.local_id), ("remote interface", l.remote_id)] {
        if id != 0 {
            let _ = write!(s, " {what} {id}");
        }
    }
    if let Some(d) = l.max_depth {
        let _ = write!(s, " stack limit {d}");
    }
    cli_msg!(cli, -CODE, "\t\t{s}");
    if let Some(te) = &l.te {
        let parts = describe_te(te);
        if !parts.is_empty() {
            cli_msg!(cli, -CODE, "\t\t\t{}", parts.join(", "));
        }
        cli_msg!(cli, -CODE, "\t\t\t{}", describe_bandwidth(&te.bandwidth));
    }
    for sid in &l.sids {
        cli_msg!(cli, -CODE, "\t\t\tadjacency {} label {}", RouterId(sid.neighbor), sid.label);
    }
}
/// Attributes of a link except for its bandwidth, such as `te metric 20` and `groups 1 3`.
pub fn describe_te(te: &TeAttrs) -> Vec<String> {
    let list = |what: &str, l: &mut dyn Iterator<Item = u32>| {
        let numbers: String = l.map(|n| format!(" {n}")).collect();
        (!numbers.is_empty()).then(|| format!("{what}{numbers}"))
    };
    let parts = [
        te.metric.map(|m| format!("te metric {m}")),
        te.delay.map(|d| format!("delay {d} us")),
        list("groups", &mut te.groups.iter()),
        list("srlg", &mut te.srlg.iter().copied()),
    ];
    parts.into_iter().flatten().collect()
}
pub fn describe_bandwidth(b: &Bandwidth) -> String {
    let (all, most) = (format_rate(b.maximum as f64), format_rate(b.reservable as f64));
    format!("bandwidth {all}, reservable {most}, free {}", free_text(&b.unreserved))
}
/// Free bandwidth by priorities; those with the same one are together.
fn free_text(free: &[f32; 8]) -> String {
    let groups = free.chunk_by(|a, b| a == b);
    let mut first = 0;
    let texts = groups.map(|g| {
        let last = first + g.len() - 1;
        let which = match g.len() {
            8 => String::new(),
            1 => format!(" (priority {last})"),
            _ => format!(" (priority {first}-{last})"),
        };
        first = last + 1;
        format_rate(g[0] as f64) + &which
    });
    texts.collect::<Vec<_>>().join(", ")
}

// Paths

/// Arguments of `show te path`.
struct Query {
    from: IpAddr,
    to: IpAddr,
    options: PathOptions,
    bandwidth: Option<f64>,
    priority: u8,
    without: Vec<IpAddr>,
    igp: Option<Rc<str>>,
}

impl Query {
    fn parse(p: &mut Parser<'_>) -> CfResult<Query> {
        p.expect_kw("from")?;
        let from = p.ipa()?;
        p.expect_kw("to")?;
        let to = p.ipa()?;
        // The worst priority sees all reservations.
        let options = PathOptions::default();
        let mut q = Query { from, to, options, bandwidth: None, priority: 7, without: vec![], igp: None };
        loop {
            if p.eat_kw("bandwidth")? {
                q.bandwidth = Some(parse_rate(p)?);
            } else if p.eat_kw("priority")? {
                q.priority = p.expr_range(0, 7, "Priority must be in range 0-7")? as u8;
            } else if p.eat_kws(&["exclude", "router"])? {
                q.without.push(p.ipa()?);
            } else if !q.options.parse_item(p)? {
                break;
            }
        }
        q.igp = p.opt_proto_name()?;
        Ok(q)
    }

    fn show(&self, core: &mut Core, cli: &CliRef) {
        let areas = areas(core, cli, self.igp.as_deref());
        for a in &areas {
            let Some(topology) = core.ls_area(*a) else { continue };
            let graph = Graph::new(topology);
            match self.find(&graph) {
                Ok(path) => self.show_path(cli, &graph, &path, &title(core, *a)),
                Err(reason) => cli_msg!(cli, -CODE, "{}: {reason}", title(core, *a)),
            }
        }
        if !areas.is_empty() {
            cli.end();
        }
    }
    fn find(&self, graph: &Graph) -> Result<Path, String> {
        let node = |a: IpAddr| graph.find_router(a).ok_or_else(|| format!("router {a} is not known"));
        let nodes = self.without.iter().map(|a| node(*a)).collect::<Result<_, _>>()?;
        let avoid = Avoid { nodes, srlg: self.options.srlg.clone(), links: vec![] };
        let demand = Demand {
            from: node(self.from)?,
            to: node(self.to)?,
            metric: self.options.metric,
            bandwidth: self.bandwidth,
            priority: self.priority,
            groups: &self.options.groups,
            avoid: &avoid,
            held: &|_| 0.0,
            max_hops: self.options.max_hops,
        };
        graph.path(&demand).map_err(|e| e.to_string())
    }
    fn show_path(&self, cli: &CliRef, graph: &Graph, path: &Path, title: &str) {
        let cost = match self.options.metric {
            Metric::Igp => format!("metric {}", path.cost),
            Metric::Te => format!("te metric {}", path.cost),
            Metric::Delay => format!("delay {} us", path.cost),
        };
        let hops: Vec<_> = graph.hops(path).collect();
        cli_msg!(cli, -CODE, "{title}: {cost}, hops {}", hops.len());
        let name = |n| graph.key(n).map_or(String::new(), node_name);
        for h in &hops {
            let via = if h.addr == IpAddr::NONE { String::new() } else { format!(" via {}", h.addr) };
            cli_msg!(cli, -CODE, "\t{}{via}", name(h.router));
        }
        let segment = |s: &Segment| match *s {
            Segment::Node(n) => {
                graph.node_sid(n).map_or(String::new(), |(a, index)| format!("node {a} index {index}"))
            }
            Segment::Adjacency(l, n) => {
                let label = graph.adjacency_sid(l, n).map_or(0, |s| s.label);
                format!("adjacency to {} label {label}", name(n))
            }
        };
        // No packet can have more labels.
        let list = graph.segments(path, MAX_LABEL_STACK).filter(|l| !l.is_empty());
        if let Some(list) = list {
            let texts: Vec<_> = list.iter().map(segment).collect();
            cli_msg!(cli, -CODE, "\tsegments: {}", texts.join(", "));
        }
    }
}
