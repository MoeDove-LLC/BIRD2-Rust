//! Commands `show ldp ...` and texts for others.

use crate::discovery::Place;
use crate::packet::INFINITE_HOLD;
use crate::proto::Ldp;
use crate::session::{Cause, State};
use crate::speaker::{ClassView, HopState, NeighborView};
use bird_core::lib::ip::RouterId;
use bird_core::paths::path_preexport;
use bird_core::prelude::*;
use std::fmt::Write;

// The original does not use these codes.
const CODE_NEIGHBOR: i32 = 1036;
const CODE_IFACE: i32 = 1037;
const CODE_BINDING: i32 = 1038;
/// Networks shown without a pause for other work
const TOGETHER: usize = 64;

pub(crate) const COMMANDS: &[CliCommand] = &[
    CliCommand {
        path: "show ldp neighbors",
        args: "[<protocol>]",
        help: "Show LDP neighbors and their sessions",
        parse: |p| {
            let name = p.opt_proto_name()?;
            Ok(Box::new(move |core, cli| {
                walk(core, cli, name.as_deref(), CODE_NEIGHBOR, Ldp::show_neighbors)
            }))
        },
    },
    CliCommand {
        path: "show ldp interfaces",
        args: "[<protocol>]",
        help: "Show interfaces and addresses where LDP looks for neighbors",
        parse: |p| {
            let name = p.opt_proto_name()?;
            Ok(Box::new(move |core, cli| walk(core, cli, name.as_deref(), CODE_IFACE, Ldp::show_interfaces)))
        },
    },
    CliCommand {
        path: "show ldp bindings",
        args: "[<prefix>] [<protocol>]",
        help: "Show labels of networks: our own ones and those of neighbors",
        parse: |p| {
            let is_given = matches!(p.peek(), Tok::Ip4(_) | Tok::Ip6(_));
            let net = if is_given { Some(p.net_or_ipa()?) } else { None };
            let name = p.opt_proto_name()?;
            Ok(Box::new(move |core, cli| show_bindings(core, cli, net.as_ref(), name.as_deref())))
        },
    },
];

fn walk(core: &mut Core, cli: &CliRef, name: Option<&str>, code: i32, show: fn(&Ldp, &Core, &CliRef)) {
    core.proto_walk_cmd(cli, name, ProtoClassId::Ldp, |core, pid| {
        let Some(p) = core.proto_ref::<Ldp>(pid) else { return };
        match p.why_not_up(core) {
            // An empty list would look as if nothing were configured.
            Some(why) => cli_msg!(cli, -code, "{}: {why}", p.name(core)),
            None => {
                cli_msg!(cli, -code, "{}:", p.name(core));
                show(p, core, cli);
            }
        }
    });
}

/// Hours, minutes and seconds
fn age(core: &Core, since: Btime) -> String {
    let s = (core.now() - since).to_s().max(0);
    format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}
fn state_name(state: Option<State>) -> &'static str {
    match state {
        None => "Idle",
        Some(State::Connecting) => "Connect",
        Some(State::Initialized) => "Initialized",
        Some(State::OpenSent) => "OpenSent",
        Some(State::OpenRec) => "OpenRec",
        Some(State::Operational) => "Up",
    }
}

impl Ldp {
    fn show_neighbors(&self, core: &Core, cli: &CliRef) {
        cli_msg!(
            cli,
            -CODE_NEIGHBOR,
            "{:<16}{:<16}{:<12}{:>9} {:>7}  Details",
            "Router ID",
            "Address",
            "State",
            "Time",
            "Labels"
        );
        let mut neighbors: Vec<_> = self.speaker.neighbors().collect();
        neighbors.sort_by_key(|n| n.router);
        for n in &neighbors {
            let router = RouterId(n.router).to_string();
            let address = n.transport.to_string();
            let state = state_name(n.state);
            let time = age(core, n.since);
            let details = self.neighbor_details(core, n);
            let line = format!("{router:<16}{address:<16}{state:<12}{time:>9} {:>7}  {details}", n.labels);
            cli_msg!(cli, -CODE_NEIGHBOR, "{}", line.trim_end());
        }
    }
    /// Why there is no session, and what will happen next. A session in order needs no words.
    fn neighbor_details(&self, core: &Core, n: &NeighborView) -> String {
        let mut parts = vec![];
        if n.state != Some(State::Operational) {
            let has_way = n.state.is_some() || self.has_way(core, n.transport);
            match n.last_end {
                _ if !has_way => parts.push(no_route(n.transport)),
                Some(Cause::Lost) => parts.extend(self.peers.get(&n.router).and_then(|p| p.trouble.clone())),
                other => parts.extend(other.map(|c| c.to_string())),
            }
            if let Some(t) = n.connect_at {
                parts.push(format!("next attempt in {:.0} s", (t - core.now()).max(Btime::ZERO)));
            } else if n.state.is_none() && !n.is_active {
                parts.push("waiting for its connection".into());
            }
        } else if !n.is_complete {
            parts.push("receiving labels".into());
        }
        if let Some(t) = n.stale_until {
            parts.push(format!("restarts, labels are kept for {:.0} s", t - core.now()));
        }
        parts.join(", ")
    }

    fn show_interfaces(&self, core: &Core, cli: &CliRef) {
        let row = |place: &str, hello: Btime, hold: u16, bfd: &str| {
            let hold = if hold == INFINITE_HOLD { "never".into() } else { hold.to_string() };
            cli_msg!(cli, -CODE_IFACE, "{place:<16}{hello:>7.1} {hold:>7}  {bfd}");
        };
        cli_msg!(cli, -CODE_IFACE, "{:<16}{:>7} {:>7}  BFD", "Interface", "Hello", "Hold");
        for (index, l) in &self.links {
            row(&l.iface.name, l.cf.times.interval, l.cf.times.hold, if l.cf.bfd { "yes" } else { "no" });
            if l.sk.is_none() {
                cli_msg!(cli, -CODE_IFACE, "\tno socket, see the log");
            }
            self.show_adjacencies(core, cli, |p| p == Place::Link(*index));
        }
        for (a, t) in &self.conf().targets {
            row(&a.to_string(), t.times.interval, t.times.hold, "no");
            if !self.has_way(core, (*a).into()) {
                cli_msg!(cli, -CODE_IFACE, "\t{}", no_route((*a).into()));
            }
            self.show_adjacencies(core, cli, |p| p == Place::Target((*a).into()));
        }
        if !self.conf().accept_targeted.is_empty() {
            cli_msg!(cli, -CODE_IFACE, "Others which have sent targeted Hellos:");
            self.show_adjacencies(core, cli, |p| match p {
                Place::Target(a) => !self.conf().targets.contains_key(&a.to_ip4()),
                Place::Link(_) => false,
            });
        }
        let ignored: Vec<_> = self.ignored.iter().filter(|(_, i)| i.is_present(core.now())).collect();
        if !ignored.is_empty() {
            cli_msg!(cli, -CODE_IFACE, "Ignored Hellos:");
        }
        for (from, i) in ignored {
            cli_msg!(cli, -CODE_IFACE, "\tfrom {from}: {}", i.why);
        }
    }
    fn show_adjacencies(&self, core: &Core, cli: &CliRef, is_wanted: impl Fn(Place) -> bool) {
        for (place, router, a) in self.speaker.adjacencies().filter(|a| is_wanted(a.0)) {
            let mut text = format!("\t{} from {}", RouterId(router), a.from);
            if a.expires != Btime::INFINITY {
                let _ = write!(text, ", expires in {:.0} s", (a.expires - core.now()).max(Btime::ZERO));
            }
            let request = self.adjacencies.get(&(place, router)).and_then(|a| a.bfd);
            if let Some(b) = request.and_then(|b| core.bfd.requests.get(b)) {
                let _ = write!(text, ", BFD {:?}", b.status.state);
            }
            cli_msg!(cli, -CODE_IFACE, "{text}");
        }
    }

    /// Lines of `show ldp bindings` about one network.
    fn show_class(&self, core: &Core, cli: &CliRef, c: &ClassView) {
        let own = match c.label {
            Some(l) => label_text(l),
            None if c.next_hops.is_empty() => format!("no label, {}", self.why_no_class(core, &c.net)),
            None => "no label, there is no free one".into(),
        };
        cli_msg!(cli, -CODE_BINDING, "{}: {own}", c.net);
        for (router, label) in &c.labels {
            cli_msg!(cli, -CODE_BINDING, "\tfrom {}: {}", RouterId(*router), label_text(*label));
        }
        for h in self.hop_texts(core, c) {
            cli_msg!(cli, -CODE_BINDING, "\t{h}");
        }
    }
    /// Next hops of a class, each with its label or the reason why there is none.
    fn hop_texts(&self, core: &Core, c: &ClassView) -> Vec<String> {
        let text = |(to, state): &(crate::RouteHop, HopState)| {
            let iface = core.if_find_by_index(to.iface).map_or("?".into(), |i| i.name.clone());
            let why = match state {
                HopState::Labelled { router, label } => {
                    format!("{} of {}", label_text(*label), RouterId(*router))
                }
                HopState::NoLabel { router } => {
                    let since = self.peers.get(router).and_then(|p| p.up_since);
                    let time = since.map_or(String::new(), |t| format!(" (session up {})", age(core, t)));
                    format!("{} has not announced a label{time}", RouterId(*router))
                }
                HopState::NoSession => self.why_no_session(core, to.iface, to.gateway),
                HopState::NotNeighbor if !self.links.contains_key(&to.iface) => {
                    format!("{iface} is not an interface of {}", self.name(core))
                }
                HopState::NotNeighbor => "no Hellos from this router".into(),
            };
            format!("via {} on {iface}: {why}", to.gateway)
        };
        c.next_hops.iter().map(text).collect()
    }
    fn why_no_session(&self, core: &Core, iface: u32, gateway: IpAddr) -> String {
        let is_it = |(place, _): &(Place, u32), from: IpAddr| *place == Place::Link(iface) && from == gateway;
        let router = self.adjacencies.iter().find(|(key, a)| is_it(key, a.from)).map(|((_, r), _)| *r);
        let neighbor = router.and_then(|r| self.speaker.neighbor(r));
        let Some(n) = neighbor else { return "the neighbor sends no Hellos on this interface".into() };
        let details = self.neighbor_details(core, &n);
        let details = if details.is_empty() { details } else { format!(", {details}") };
        format!("session with {} is {}{details}", RouterId(n.router), state_name(n.state))
    }

    /// Why there is, or is not, a path to an address.
    pub(crate) fn describe_path(&self, core: &Core, a: IpAddr) -> Option<String> {
        if !a.is_ip4() {
            return None;
        }
        if core.protos[self.id].state != PState::Up {
            return self.why_not_up(core);
        }
        let net = NetAddr::host(a);
        let text = match self.speaker.class(&net) {
            Some(c) if !c.next_hops.is_empty() => self.hop_texts(core, &c).join("; "),
            Some(c) if c.label.is_some() => "ends at this router".into(),
            _ => self.why_no_class(core, &net),
        };
        Some(format!("{net}: {text}"))
    }
    /// Why a network has no label of ours.
    fn why_no_class(&self, core: &Core, n: &NetAddr) -> String {
        if n.net_type() != NetType::Ip4 {
            return "protocol ldp is for IPv4 only".into();
        }
        if let Some(why) = self.why_not_up(core) {
            return why;
        }
        let ch = &core.channels[self.channels.igp];
        let table = &core.tables[ch.table];
        if matches!(ch.out_filter, FilterRef::Undef) && n.pxlen() < n.prefix().max_pxlen() {
            return "only hosts have one without the option 'export'".into();
        }
        let is_foreign = |r: &Rte| r.sender_proto(core) != self.id;
        let routes = || table.fib.find(n).into_iter().flat_map(|n| n.valid()).filter(|r| is_foreign(r));
        let why = if routes().next().is_none() {
            "no route in"
        } else if core.rt_best_exported(self.channels.igp, n).is_some() {
            "packets are dropped by the route in"
        } else if routes().all(|r| path_preexport(r) == PreExport::Reject) {
            "only routes of BGP or with labels of others are in"
        } else {
            "the export filter refuses its routes in"
        };
        format!("{why} {}", table.name)
    }

    pub(crate) fn show_info(&self, core: &Core, cli: &CliRef) {
        let row = |name: &str, text: String| cli_msg!(cli, -1006, "  {name:<20}{text}");
        row("LDP identifier:", format!("{}:0", RouterId(core.proto_router_id(&self.cf))));
        row("Transport address:", self.conf().transport_address(core.proto_router_id(&self.cf)).to_string());
        if core.protos[self.id].state != PState::Up {
            return;
        }
        row("Interfaces:", self.links.len().to_string());
        let up = self.peers.values().filter(|p| p.up_since.is_some()).count();
        row("Neighbors:", format!("{}, sessions {up}", self.peers.len()));
        let chosen = match core.channels[self.channels.igp].out_filter {
            FilterRef::Undef => "all hosts except those of BGP",
            _ => "as the export filter says",
        };
        row("Networks:", format!("{}, {chosen}", self.speaker.nets().count()));
        if let Some((used, size)) = self.range.and_then(|r| core.mpls_range_usage(self.mpls, r)) {
            row("Labels:", format!("{used} of {size} used"));
        }
    }
}

/// Said by the log and by commands
pub(crate) fn no_route(to: IpAddr) -> String {
    format!("no route to {to}")
}
fn label_text(label: u32) -> String {
    use crate::packet::{EXPLICIT_NULL, IMPLICIT_NULL};
    match label {
        IMPLICIT_NULL => "implicit null".into(),
        EXPLICIT_NULL => "explicit null".into(),
        l => format!("label {l}"),
    }
}

fn show_bindings(core: &mut Core, cli: &CliRef, net: Option<&NetAddr>, name: Option<&str>) {
    let protocols = core.proto_walk_named(cli, name, ProtoClassId::Ldp);
    if protocols.is_empty() {
        return;
    }
    // The list stays as it is, whatever happens until it was shown. `None` is the heading of a protocol.
    let mut rows = vec![];
    for pid in protocols {
        let Some(p) = core.proto_ref::<Ldp>(pid) else { continue };
        let mut nets: Vec<_> = match net {
            Some(n) => vec![n.clone()],
            None => p.speaker.nets().cloned().collect(),
        };
        nets.sort_unstable();
        rows.push((pid, None));
        rows.extend(nets.into_iter().map(|n| (pid, Some(n))));
    }
    let mut rows = rows.into_iter();
    cli.set_cont(Box::new(move |core, cli| {
        for (pid, net) in rows.by_ref().take(TOGETHER) {
            let Some(p) = core.proto_ref::<Ldp>(pid) else { continue };
            let Some(n) = net else {
                cli.separator();
                let text = p.why_not_up(core).unwrap_or(format!("{} networks", p.speaker.nets().count()));
                cli_msg!(cli, -CODE_BINDING, "{}: {text}", p.name(core));
                continue;
            };
            match p.speaker.class(&n) {
                Some(c) => p.show_class(core, cli, &c),
                None => cli_msg!(cli, -CODE_BINDING, "{n}: {}", p.why_no_class(core, &n)),
            }
        }
        let is_done = rows.len() == 0;
        if is_done {
            cli.end();
        }
        is_done
    }));
}
