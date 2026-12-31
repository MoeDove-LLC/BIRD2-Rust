//! Commands `show sr ...` and texts for others.

use crate::proto::Sr;
use crate::sids::Unused;
use crate::speaker::{ClassView, NodeView, SidView};
use bird_core::lib::ip::RouterId;
use bird_core::linkstate::{PrefixFlags, SidFlags, SidValue};
use bird_core::prelude::*;

// The original does not use these codes.
const CODE_NODE: i32 = 1050;
const CODE_SID: i32 = 1051;
const CODE_CONFLICT: i32 = 1052;
/// Lines, or networks, which are shown without a pause for other work
const TOGETHER: usize = 64;

pub(crate) const COMMANDS: &[CliCommand] = &[
    CliCommand {
        path: "show sr nodes",
        args: "[<protocol>]",
        help: "Show routers with their blocks of labels",
        parse: |p| {
            let name = p.opt_proto_name()?;
            Ok(Box::new(move |core, cli| show_rows(core, cli, name.as_deref(), Sr::node_rows)))
        },
    },
    CliCommand {
        path: "show sr sids",
        args: "[<prefix>] [<protocol>]",
        help: "Show SIDs of networks and adjacencies, our labels for them, and next hops",
        parse: |p| {
            let is_given = matches!(p.peek(), Tok::Ip4(_) | Tok::Ip6(_));
            let net = if is_given { Some(p.net_or_ipa()?) } else { None };
            let name = p.opt_proto_name()?;
            Ok(Box::new(move |core, cli| {
                let net = net.clone();
                show_rows(core, cli, name.as_deref(), move |p, core| p.sid_rows(core, net.as_ref()))
            }))
        },
    },
    CliCommand {
        path: "show sr conflicts",
        args: "[<protocol>]",
        help: "Show SIDs which are not used, and why",
        parse: |p| {
            let name = p.opt_proto_name()?;
            Ok(Box::new(move |core, cli| show_rows(core, cli, name.as_deref(), Sr::conflict_rows)))
        },
    },
];

/// A part of an answer. What takes many lines is made when it is shown, from the state at that time.
enum Row {
    Text(i32, String),
    /// A network with its SIDs
    Net(NetAddr, Vec<SidView>),
}

/// Show what a function makes for each protocol.
fn show_rows(core: &mut Core, cli: &CliRef, name: Option<&str>, rows: impl Fn(&Sr, &Core) -> Vec<Row>) {
    let protocols = core.proto_walk_named(cli, name, ProtoClassId::Sr);
    if protocols.is_empty() {
        return;
    }
    let mut list = vec![];
    for pid in protocols {
        let Some(p) = core.proto_ref::<Sr>(pid) else { continue };
        list.extend(rows(p, core).into_iter().enumerate().map(|(i, row)| (pid, i == 0, row)));
    }
    let mut list = list.into_iter();
    cli.set_cont(Box::new(move |core, cli| {
        for (pid, is_first, row) in list.by_ref().take(TOGETHER) {
            if is_first {
                cli.separator();
            }
            match row {
                Row::Text(code, text) => cli_msg!(cli, -code, "{text}"),
                Row::Net(net, sids) => {
                    let Some(p) = core.proto_ref::<Sr>(pid) else { continue };
                    p.net_lines(core, &net, &sids).iter().for_each(|l| cli_msg!(cli, -CODE_SID, "{l}"));
                }
            }
        }
        let is_done = list.len() == 0;
        if is_done {
            cli.end();
        }
        is_done
    }));
}

impl Sr {
    fn iface_name(&self, core: &Core, index: u32) -> String {
        core.if_find_by_index(index).map_or("?".into(), |i| i.name.to_string())
    }

    fn node_rows(&self, core: &Core) -> Vec<Row> {
        let line = |id: &str, global: &str, local: &str, sids: &str, details: &str| {
            let text = format!("{id:<16}{global:<14}{local:<14}{sids:>5}  {details}");
            Row::Text(CODE_NODE, text.trim_end().into())
        };
        let mut rows = vec![Row::Text(CODE_NODE, format!("{}:", self.name(core)))];
        rows.push(line("Router ID", "Global block", "Local block", "SIDs", "Details"));
        rows.extend(self.speaker.nodes().map(|n| {
            let blocks = n.caps.as_ref().map(|c| (c.global.to_string(), c.local.to_string()));
            let (global, local) = blocks.unwrap_or(("---".into(), "---".into()));
            let id = RouterId(n.router).to_string();
            line(&id, &global, &local, &n.sids.to_string(), &self.node_details(core, &n))
        }));
        rows
    }
    fn node_details(&self, core: &Core, n: &NodeView<'_>) -> String {
        if n.router == self.speaker.options().router_id {
            return "this router".into();
        }
        if !n.is_reachable {
            return "unreachable".into();
        }
        let mut parts = vec![];
        let links = self.neighbors.iter().filter(|(_, router)| **router == n.router);
        let mut links: Vec<_> = links.map(|((iface, _), _)| self.iface_name(core, *iface)).collect();
        links.dedup();
        if !links.is_empty() {
            parts.push(format!("neighbor on {}", links.join(", ")));
        }
        match &n.caps {
            None => parts.push("no segment routing".into()),
            Some(c) if !c.algorithms.contains(&0) => parts.push("no shortest paths".into()),
            Some(c) => parts.extend(c.max_depth.map(|d| format!("stack limit {d}"))),
        }
        parts.join(", ")
    }

    fn sid_rows(&self, core: &Core, only: Option<&NetAddr>) -> Vec<Row> {
        let mut sids: Vec<_> = self.speaker.sids().filter(|s| only.is_none_or(|n| s.net == *n)).collect();
        sids.sort_by(|a, b| (&a.net, a.router).cmp(&(&b.net, b.router)));
        let mut nets: Vec<_> = sids.chunk_by(|a, b| a.net == b.net).map(<[_]>::to_vec).collect();
        if let (Some(_), true) = (only, nets.is_empty()) {
            nets.push(vec![]);
        }
        let count = if only.is_none() { format!(" {} networks", nets.len()) } else { String::new() };
        let mut rows = vec![Row::Text(CODE_SID, format!("{}:{count}", self.name(core)))];
        for list in nets {
            let net = list.first().map(|s| s.net.clone()).or_else(|| only.cloned());
            rows.extend(net.map(|n| Row::Net(n, list)));
        }
        if only.is_none() {
            rows.extend(self.speaker.adjacencies().map(|(at, router, sid)| {
                let label = match sid {
                    Some(s) if s.flags.contains(SidFlags::PERSISTENT) => {
                        format!("label {}, configured", s.label)
                    }
                    Some(s) => format!("label {}", s.label),
                    None => "no label, there is no free one".into(),
                };
                let (router, iface) = (RouterId(router), self.iface_name(core, at.iface));
                let text = format!("adjacency to {router} via {} on {iface}: {label}", at.address);
                Row::Text(CODE_SID, text)
            }));
        }
        rows
    }
    /// Lines of `show sr sids` about one network.
    fn net_lines(&self, core: &Core, n: &NetAddr, sids: &[SidView]) -> Vec<String> {
        let class = self.speaker.class(n);
        let label = class.as_ref().and_then(|c| c.label);
        let mut lines = vec![match label {
            Some(l) => format!("{n}: label {l}"),
            None => format!("{n}: no label"),
        }];
        lines.extend(sids.iter().map(|s| format!("\t{}", self.sid_text(core, s))));
        match &class {
            _ if sids.is_empty() => lines.push("\tno router announces a SID".into()),
            Some(c) if c.is_local => lines.push("\tends at this router".into()),
            Some(c) if !c.next_hops.is_empty() => {
                lines.extend(self.hop_texts(core, c).iter().map(|t| format!("\t{t}")));
            }
            _ => lines.push(format!("\t{}", core.rt_why_not_exported(self.channels.igp, n))),
        }
        lines
    }
    /// A SID as its router announces it, and why it is not used.
    fn sid_text(&self, core: &Core, s: &SidView) -> String {
        let sid = match s.sid.sid {
            SidValue::Index(i) => format!("index {i}"),
            SidValue::Label(l) => format!("label {l}"),
        };
        let mut text = format!("{sid} from {}", RouterId(s.router));
        let has = |flag| s.sid.flags.contains(flag);
        let notes = [
            (s.sid.algorithm != 0, format!("algorithm {}", s.sid.algorithm)),
            (has(SidFlags::EXPLICIT_NULL), "explicit null".into()),
            (has(SidFlags::NO_PHP) && !has(SidFlags::EXPLICIT_NULL), "no php".into()),
            (s.flags.contains(PrefixFlags::ANYCAST), "anycast".into()),
            (s.flags.contains(PrefixFlags::MAPPED), "from a mapping server".into()),
        ];
        for (_, note) in notes.iter().filter(|n| n.0) {
            text += &format!(", {note}");
        }
        match &s.label {
            Err(why) => format!("{text} is not used: {why}"),
            Ok(_) if s.router == self.speaker.options().router_id && !self.is_announced(core, &s.net) => {
                format!("{text}, not announced: {}", self.not_announced())
            }
            Ok(_) => text,
        }
    }
    /// Next hops of a network, each with its label or the reason why there is none.
    fn hop_texts(&self, core: &Core, c: &ClassView) -> Vec<String> {
        let hops = c.next_hops.iter().map(|(to, state)| {
            let state = state.map_or(String::new(), |s| format!(": {s}"));
            format!("via {} on {}{state}", to.gateway, self.iface_name(core, to.iface))
        });
        hops.chain(self.is_refused(core, c).then(|| "the import filter refuses the path".into())).collect()
    }
    /// Our path is not in the table.
    fn is_refused(&self, core: &Core, c: &ClassView) -> bool {
        let ch = &core.channels[self.channels.paths];
        let mut routes = core.tables[ch.table].fib.find(&c.net).into_iter().flat_map(|n| n.valid());
        c.has_path && !routes.any(|r| r.sender_proto(core) == self.id)
    }

    fn conflict_rows(&self, core: &Core) -> Vec<Row> {
        let row = |text: String| Row::Text(CODE_CONFLICT, text);
        let mut rows = vec![row(format!("{}:", self.name(core)))];
        for c in self.speaker.conflicts() {
            rows.extend([row(c.to_string()), row(format!("\t{}", c.rule()))]);
        }
        // Those of lost routers and of servers which do not want to be used are in order.
        let is_other = |why: &Unused| {
            !matches!(
                why,
                Unused::OtherIndex { .. }
                    | Unused::Taken { .. }
                    | Unused::Unreachable
                    | Unused::UnwantedServer
            )
        };
        for s in self.speaker.sids().filter(|s| s.label.as_ref().is_err_and(is_other)) {
            rows.push(row(format!("{}: {}", s.net, self.sid_text(core, &s))));
        }
        if rows.len() == 1 {
            rows.push(row("No conflicts".into()));
        }
        rows
    }

    /// Why there is, or is not, a path to an address.
    pub(crate) fn describe_path(&self, core: &Core, a: IpAddr) -> Option<String> {
        if !a.is_ip4() {
            return None;
        }
        let net = NetAddr::host(a);
        match core.protos[self.id].state {
            PState::Up => {}
            PState::Start => {
                return self.waits_for.as_ref().map(|why| format!("{net}: not started yet, {why}"))
            }
            _ => return None,
        }
        let class = self.speaker.class(&net);
        let text = match class.as_ref().map(|c| (c, &c.sid)) {
            // There may be one which does not take part in any choice.
            None | Some((_, None)) => match self.speaker.sids().find(|s| s.net == net).map(|s| s.label) {
                Some(Err(why)) => format!("its SID is not used: {why}"),
                _ => "no router announces a SID".into(),
            },
            Some((_, Some(Err(why)))) => format!("its SID is not used: {why}"),
            Some((c, _)) if c.is_local => "ends at this router".into(),
            Some((c, _)) if c.next_hops.is_empty() => core.rt_why_not_exported(self.channels.igp, &net),
            Some((c, _)) => self.hop_texts(core, c).join("; "),
        };
        Some(format!("{net}: {text}"))
    }

    pub(crate) fn show_info(&self, core: &Core, cli: &CliRef) {
        let row = |name: &str, text: String| cli_msg!(cli, -1006, "  {name:<20}{text}");
        let area = self.area(core).map(|(a, _)| format!(", area {}", RouterId(a.area)));
        row("IGP:", format!("{}{}", self.igp_name(), area.unwrap_or_default()));
        row("Router ID:", RouterId(core.proto_router_id(self.conf().igp.get())).to_string());
        if core.protos[self.id].state != PState::Up {
            return;
        }
        let usage = self.ranges.usage(core);
        let used =
            |u: Option<(u32, u32)>| u.map_or(String::new(), |(used, size)| format!("{used} of {size} used"));
        let (blocks, names) = (self.ranges.blocks(), self.ranges.block_names());
        row("Global block:", format!("{} ({}), {}", blocks[0], names[0], used(usage[0])));
        row("Local block:", format!("{} ({}), {}", blocks[1], names[1], used(usage[1])));
        row("Other labels:", used(usage[2]));
        if let Some(t) = self.speaker.block_change() {
            row("Old blocks:", format!("labels stay for {:.0} s", (t - core.now()).max(Btime::ZERO)));
        }
        if let Some(why) = &self.waits_for {
            row("New blocks:", format!("waiting, {why}"));
        }
        let capable = self.speaker.nodes().filter(|n| n.caps.is_some()).count();
        row("Routers:", format!("{}, {capable} with segment routing", self.speaker.nodes().count()));
        let unused = self.speaker.sids().filter(|s| s.label.is_err()).count();
        row("Prefix SIDs:", format!("{}, {unused} not used", self.speaker.sids().count()));
        row("Adjacencies:", self.neighbors.len().to_string());
    }
}
