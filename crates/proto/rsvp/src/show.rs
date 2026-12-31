//! Commands `show rsvp ...` and texts for others.

use crate::follow::NextHop;
use crate::packet::{Prefix, Record, Step};
use crate::proto::Rsvp;
use crate::routes::LabelUse;
use crate::sockets::wrong_settings;
use crate::speaker::{LspView, TunnelView};
use crate::trace::{label_text, lsp_text};
use bird_core::prelude::*;
use std::fmt::Write;

// The original does not use these codes.
const CODE_NEIGHBOR: i32 = 1044;
const CODE_IFACE: i32 = 1045;
const CODE_SESSION: i32 = 1046;
const CODE_TUNNEL: i32 = 1047;
/// LSPs shown without a pause for other work
const TOGETHER: usize = 64;

pub(crate) const COMMANDS: &[CliCommand] = &[
    CliCommand {
        path: "show rsvp neighbors",
        args: "[<protocol>]",
        help: "Show routers with common LSPs",
        parse: |p| {
            let name = p.opt_proto_name()?;
            Ok(Box::new(move |core, cli| walk(core, cli, name.as_deref(), Rsvp::show_neighbors)))
        },
    },
    CliCommand {
        path: "show rsvp interfaces",
        args: "[<protocol>]",
        help: "Show interfaces where RSVP is spoken",
        parse: |p| {
            let name = p.opt_proto_name()?;
            Ok(Box::new(move |core, cli| walk(core, cli, name.as_deref(), Rsvp::show_interfaces)))
        },
    },
    CliCommand {
        path: "show rsvp sessions",
        args: "[<protocol>]",
        help: "Show LSPs which begin here, end here or go through this router",
        parse: |p| {
            let name = p.opt_proto_name()?;
            Ok(Box::new(move |core, cli| show_sessions(core, cli, name.as_deref())))
        },
    },
    CliCommand {
        path: "show rsvp tunnels",
        args: "[\"<tunnel>\"]",
        help: "Show tunnels which begin here, or everything about one of them",
        parse: |p| {
            let tunnel = p.opttext()?;
            Ok(Box::new(move |core, cli| match &tunnel {
                None => walk(core, cli, None, Rsvp::show_tunnels),
                Some(t) => show_tunnel(core, cli, t),
            }))
        },
    },
];

fn walk(core: &mut Core, cli: &CliRef, name: Option<&str>, show: fn(&Rsvp, &Core, &CliRef)) {
    core.proto_walk_cmd(cli, name, ProtoClassId::Rsvp, |core, pid| {
        if let Some(p) = core.proto_ref::<Rsvp>(pid) {
            show(p, core, cli);
        }
    });
}

/// Hours, minutes and seconds
fn age(core: &Core, since: Btime) -> String {
    let s = (core.now() - since).to_s().max(0);
    format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}
pub(crate) fn hop_text(core: &Core, h: &NextHop) -> String {
    let iface = core.if_find_by_index(h.iface).map_or("?".into(), |i| i.name.clone());
    format!("{} on {iface}", h.address)
}
/// A path of the configuration
fn path_text(steps: &[Step]) -> String {
    let step = |s: &Step| {
        // The parser makes no others.
        let Step::Node { to, loose } = s else { return "?".into() };
        let net = if *to == Prefix::host(to.address) { to.address.to_string() } else { to.to_string() };
        format!("{}{net}", if *loose { "loose " } else { "" })
    };
    match steps {
        [] => "as the IGP says".into(),
        _ => steps.iter().map(step).collect::<Vec<_>>().join(", "),
    }
}
/// A recorded route: addresses, each with its label
fn record_text(records: &[Record]) -> String {
    let mut text = String::new();
    for r in records {
        let _ = match r {
            Record::Address { address, .. } if text.is_empty() => write!(text, "{address}"),
            Record::Address { address, .. } => write!(text, ", {address}"),
            Record::Label { label, .. } => write!(text, " ({})", label_text(*label)),
            _ => Ok(()),
        };
    }
    text
}

impl Rsvp {
    /// The name of the protocol above its table. `false` when it is not up and has nothing to show.
    fn show_name(&self, core: &Core, cli: &CliRef, code: i32) -> bool {
        let why = self.why_not_up(core);
        match &why {
            Some(why) => cli_msg!(cli, -code, "{}: {why}", self.name(core)),
            None => cli_msg!(cli, -code, "{}:", self.name(core)),
        }
        why.is_none()
    }

    fn show_neighbors(&self, core: &Core, cli: &CliRef) {
        if !self.show_name(core, cli, CODE_NEIGHBOR) {
            return;
        }
        let heading = ["Address", "Interface", "State", "LSPs", "Hellos", "BFD"];
        let row = |[address, iface, state, states, hellos, bfd]: [&str; 6]| {
            let text = format!("{address:<16}{iface:<16}{state:<8}{states:>7}  {hellos:<8}{bfd}");
            cli_msg!(cli, -CODE_NEIGHBOR, "{}", text.trim_end());
        };
        row(heading);
        for n in self.speaker.neighbors() {
            let NextHop { iface, address } = n.address;
            let link = self.links.get(&iface);
            let name = link.map_or("?", |l| &l.iface.name);
            let hellos = match link.and_then(|l| l.cf.hello) {
                None => "off",
                Some(_) if n.answers_hellos => "yes",
                Some(_) => "no",
            };
            let request = self.neighbors.get(&n.address).copied().flatten();
            let request = request.and_then(|b| core.bfd.requests.get(b));
            let bfd = request.map_or(String::new(), |b| format!("{:?}", b.status.state));
            let state = match n {
                _ if n.is_down => "Down",
                _ if n.is_unknown => "Silent",
                _ => "Up",
            };
            row([&address.to_string(), name, state, &n.states.to_string(), hellos, &bfd]);
        }
    }

    fn show_interfaces(&self, core: &Core, cli: &CliRef) {
        if !self.show_name(core, cli, CODE_IFACE) {
            return;
        }
        let row = |[iface, address, refresh, hello, bfd, neighbors, states]: [&str; 7]| {
            cli_msg!(
                cli,
                -CODE_IFACE,
                "{iface:<16}{address:<16}{refresh:>7} {hello:>7}  {bfd:<5}{neighbors:>9} {states:>7}"
            );
        };
        row(["Interface", "Address", "Refresh", "Hello", "BFD", "Neighbors", "LSPs"]);
        let neighbors = self.speaker.neighbors();
        for (index, l) in &self.links {
            let here = || neighbors.iter().filter(|n| n.address.iface == *index);
            let time = |t: Btime| format!("{t:.1}");
            row([
                &l.iface.name,
                &l.local.to_string(),
                &time(l.cf.refresh),
                &l.cf.hello.map_or("off".into(), time),
                if l.cf.bfd { "yes" } else { "no" },
                &here().count().to_string(),
                &here().map(|n| n.states).sum::<usize>().to_string(),
            ]);
            if l.sk.is_none() {
                cli_msg!(cli, -CODE_IFACE, "\tno socket, see the log");
            }
        }
        for (command, why) in wrong_settings(self.links.values()) {
            cli_msg!(cli, -CODE_IFACE, "{why}, run: {command}");
        }
        if let Some(why) = self.lacks_kernel_routes(core) {
            cli_msg!(cli, -CODE_IFACE, "{why}, which LSPs of others need");
        }
    }

    /// One LSP: where it comes from and where it goes, with labels
    fn show_lsp(&self, core: &Core, cli: &CliRef, l: &LspView) {
        let row = |text: String| cli_msg!(cli, -CODE_SESSION, "{text}");
        let name = if l.name.is_empty() { String::new() } else { format!(", \"{}\"", l.name) };
        row(format!("{}{name}", lsp_text(&l.session, &l.sender)));
        let label = |label: Option<u32>| label.map_or("no reservation".into(), label_text);
        match &l.from[..] {
            [] => row("\tbegins here".into()),
            all => {
                all.iter().for_each(|(h, own)| row(format!("\tfrom {}: {}", hop_text(core, h), label(*own))))
            }
        }
        match &l.to {
            Some(h) => {
                let moving = if l.is_moving { ", the way before is still in use" } else { "" };
                row(format!("\tto {}: {}{moving}", hop_text(core, h), label(l.label)))
            }
            None => row("\tends here".into()),
        }
    }

    fn show_tunnels(&self, core: &Core, cli: &CliRef) {
        if !self.show_name(core, cli, CODE_TUNNEL) {
            return;
        }
        let row = |[name, to, state, time, path, details]: [&str; 6]| {
            let text = format!("{name:<20}{to:<16}{state:<7}{time:>9} {path:>5}  {details}");
            cli_msg!(cli, -CODE_TUNNEL, "{}", text.trim_end());
        };
        row(["Tunnel", "To", "State", "Time", "Path", "Details"]);
        let mut tunnels = self.speaker.tunnels();
        tunnels.sort_by(|a, b| a.options.name.cmp(&b.options.name));
        for t in &tunnels {
            let o = &t.options;
            let (state, since, path) = match &t.active {
                Some((path, since, _)) => ("Up", *since, (path + 1).to_string()),
                None => ("Down", t.down_since, String::new()),
            };
            let time = age(core, since);
            row([&o.name, &o.endpoint.to_string(), state, &time, &path, &self.tunnel_details(core, t)]);
        }
    }
    /// The way of a tunnel, or why there is none, and what will happen next.
    fn tunnel_details(&self, core: &Core, t: &TunnelView) -> String {
        let mut parts = vec![];
        let failure = t.last_failure.filter(|_| t.active.is_none());
        let failure = failure.map(|f| self.why_failed(core, t.id, f.path, &f.cause));
        if let Some((_, _, l)) = &t.active {
            parts.extend(l.to.map(|h| format!("via {}", hop_text(core, &h))));
            let table = &core.tables[core.channels[self.channels.paths].table];
            let net = table.fib.find(&NetAddr::host(t.options.endpoint.into()));
            if !net.into_iter().flat_map(|n| n.valid()).any(|r| r.src.proto == self.id) {
                parts.push(format!("but the import filter keeps its path out of table {}", table.name));
            }
        }
        if let Some((path, _)) = &t.next {
            parts.push(format!("path {} is being set up", path + 1));
            parts.extend(failure.map(|f| format!("last failure: {f}")));
            return parts.join(", ");
        }
        parts.extend(failure);
        if let Some(at) = t.attempt_at.filter(|_| t.active.is_none()) {
            parts.push(format!("next attempt in {:.0} s", (at - core.now()).max(Btime::ZERO)));
        } else if t.is_outdated {
            parts.push("not as configured, there was no other way".into());
        }
        parts.join(", ")
    }
    /// Everything about one tunnel
    fn show_tunnel(&self, core: &Core, cli: &CliRef, t: &TunnelView) {
        let row = |text: String| cli_msg!(cli, -CODE_TUNNEL, "{text}");
        let o = &t.options;
        let state = match &t.active {
            Some((path, since, _)) => format!("up for {}, path {}", age(core, *since), path + 1),
            None => format!("down for {}", age(core, t.down_since)),
        };
        row(format!("\"{}\" to {}: {state}", o.name, o.endpoint));
        row(format!(
            "\ttunnel {}, priority {} {}, switch delay {:.1} s",
            t.id, o.setup, o.hold, o.switch_delay
        ));
        for (i, p) in o.paths.iter().enumerate() {
            row(format!("\tpath {}: {}", i + 1, path_text(p)));
        }
        let lsps = t.active.iter().map(|(path, _, l)| ("in use", path, l));
        for (what, path, l) in lsps.chain(t.next.iter().map(|(path, l)| ("being set up", path, l))) {
            let label = l.label.map_or(String::new(), |l| format!(", {}", label_text(l)));
            let hop = l.to.map_or(String::new(), |h| format!(" via {}{label}", hop_text(core, &h)));
            row(format!("\t{what}: LSP {} on path {}{hop}", l.sender.lsp, path + 1));
            if !l.behind.is_empty() {
                row(format!("\t\tway: {}", record_text(&l.behind)));
            }
        }
        if t.is_outdated {
            row("\tthe options or the way have changed, and there was no other LSP since then".into());
        }
        if let Some(f) = &t.last_failure {
            let why = self.why_failed(core, t.id, f.path, &f.cause);
            row(format!("\tlast failure {} ago, path {}: {why}", age(core, f.at), f.path + 1));
        }
        if let Some(at) = t.attempt_at {
            let paths = if t.active.is_some() { " for a better path" } else { "" };
            row(format!("\tnext attempt{paths} in {:.0} s", (at - core.now()).max(Btime::ZERO)));
        }
    }

    /// For the list of protocols
    pub(crate) fn summary(&self) -> String {
        let lsps = self.speaker.number_of_lsps();
        match self.speaker.tunnels_up() {
            (_, 0) => format!("{lsps} LSPs"),
            (up, all) => format!("{up} of {all} tunnels, {lsps} LSPs"),
        }
    }
    pub(crate) fn show_info(&self, core: &Core, cli: &CliRef) {
        let row = |name: &str, text: String| cli_msg!(cli, -1006, "  {name:<20}{text}");
        row("Router address:", self.conf().router_address(core.proto_router_id(&self.cf)).to_string());
        if core.protos[self.id].state != PState::Up {
            return;
        }
        row("Interfaces:", self.links.len().to_string());
        row("Neighbors:", self.neighbors.len().to_string());
        let (up, all) = self.speaker.tunnels_up();
        row("Tunnels:", format!("{up} of {all} up"));
        row("LSPs:", format!("{}, limit for others {}", self.speaker.number_of_lsps(), self.conf().limit));
        if let Some((used, size)) = self.tables.label_usage(core) {
            row("Labels:", format!("{used} of {size} used"));
        }
    }

    /// What a label of ours is for
    pub(crate) fn describe_label(&self, label: u32) -> Option<String> {
        Some(match self.labels.get(&label)? {
            LabelUse::Lsp(session, sender) => lsp_text(session, sender),
            LabelUse::Path(to) => format!("tunnels to {to}"),
        })
    }
    /// Why there is, or is not, a path to an address.
    pub(crate) fn describe_path(&self, core: &Core, a: IpAddr) -> Option<String> {
        if !a.is_ip4() || !matches!(core.protos[self.id].state, PState::Up | PState::Start) {
            return None;
        }
        if let Some(why) = self.obstacle(core) {
            return Some(why);
        }
        let tunnels = self.speaker.tunnels();
        let to_it = tunnels.iter().filter(|t| t.options.endpoint == a.to_ip4());
        let text = |t: &TunnelView| {
            let state = if t.active.is_some() { "up" } else { "down" };
            format!("tunnel \"{}\" is {state}: {}", t.options.name, self.tunnel_details(core, t))
        };
        let texts: Vec<_> = to_it.map(text).collect();
        if !texts.is_empty() {
            return Some(texts.join("; "));
        }
        if self.own.all.contains(&a.to_ip4()) {
            return Some(format!("{a} is an address of this router"));
        }
        // Somebody may ask at a router which refuses LSPs of others.
        let why = self.why_no_way(core, Prefix::host(a.to_ip4()));
        let why = why.map_or(String::new(), |why| format!(", and LSPs of others cannot go there: {why}"));
        Some(format!("no tunnel to {a}{why}"))
    }
}

fn show_tunnel(core: &mut Core, cli: &CliRef, name: &str) {
    let protocols = core.proto_walk_named(cli, None, ProtoClassId::Rsvp);
    for pid in &protocols {
        let Some(p) = core.proto_ref::<Rsvp>(*pid) else { continue };
        if p.why_not_up(core).is_some() {
            p.show_name(core, cli, CODE_TUNNEL);
            return cli.end();
        }
        if let Some(t) = p.speaker.tunnels().iter().find(|t| t.options.name == name) {
            p.show_tunnel(core, cli, t);
            return cli.end();
        }
    }
    if !protocols.is_empty() {
        cli_msg!(cli, 9001, "There is no tunnel \"{name}\"");
    }
}

fn show_sessions(core: &mut Core, cli: &CliRef, name: Option<&str>) {
    let protocols = core.proto_walk_named(cli, name, ProtoClassId::Rsvp);
    if protocols.is_empty() {
        return;
    }
    // The list stays as it is, whatever happens until it was shown. `None` is the heading of a protocol.
    let mut rows = vec![];
    for pid in protocols {
        let Some(p) = core.proto_ref::<Rsvp>(pid) else { continue };
        rows.push((pid, None));
        rows.extend(p.speaker.names_of_lsps().into_iter().map(|l| (pid, Some(l))));
    }
    let mut rows = rows.into_iter();
    cli.set_cont(Box::new(move |core, cli| {
        for (pid, lsp) in rows.by_ref().take(TOGETHER) {
            let Some(p) = core.proto_ref::<Rsvp>(pid) else { continue };
            let Some((session, sender)) = lsp else {
                cli.separator();
                let lsps = || format!("{} LSPs", p.speaker.number_of_lsps());
                let state = p.why_not_up(core).unwrap_or_else(lsps);
                cli_msg!(cli, -CODE_SESSION, "{}: {state}", p.name(core));
                continue;
            };
            if let Some(l) = p.speaker.lsp(&session, &sender) {
                p.show_lsp(core, cli, &l);
            }
        }
        let is_done = rows.len() == 0;
        if is_done {
            cli.end();
        }
        is_done
    }));
}
