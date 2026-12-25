//! Commands `show babel` and dumps.

use crate::config::AuthType;
use crate::iface::BabelIface;
use crate::table::{Entry, Validity};
use crate::Babel;
use bird_core::lib::ip::RouterId64;
use bird_core::prelude::*;
use std::fmt::Write;

const NAME_AND_IFACE: &str = "[<name>] [\"<interface>\"]";

pub const COMMANDS: &[CliCommand] = &[
    CliCommand {
        path: "show babel interfaces",
        args: NAME_AND_IFACE,
        help: "Show information about Babel interfaces",
        parse: |p| parse(p, -1023, Babel::show_interfaces),
    },
    CliCommand {
        path: "show babel neighbors",
        args: NAME_AND_IFACE,
        help: "Show information about Babel neighbors",
        parse: |p| parse(p, -1024, Babel::show_neighbors),
    },
    CliCommand {
        path: "show babel entries",
        args: "[<name>]",
        help: "Show information about Babel prefix entries",
        parse: |p| parse(p, -1025, |p, core, cli, _| p.show_entries(core, cli)),
    },
    CliCommand {
        path: "show babel routes",
        args: "[<name>]",
        help: "Show information about Babel route entries",
        parse: |p| parse(p, -1025, |p, core, cli, _| p.show_routes(core, cli)),
    },
];

type Show = fn(&Babel, &Core, &CliRef, Option<&str>);

fn parse(p: &mut Parser<'_>, code: i32, show: Show) -> CfResult<CliAction> {
    let name = p.opt_proto_name()?;
    let iface = p.opttext()?;
    Ok(Box::new(move |core, cli| {
        core.proto_walk_cmd(cli, name.as_deref(), ProtoClassId::Babel, |core, pid| {
            let Some(p) = core.proto_ref::<Babel>(pid) else { return };
            let name = p.name(core);
            if core.protos[pid].state != PState::Up {
                return cli_msg!(cli, code, "{name}: is not up");
            }
            cli_msg!(cli, code, "{name}:");
            show(p, core, cli, iface.as_deref());
        });
    }))
}

/// Time to an event, zero when it should have happened.
fn remaining(core: &Core, t: Btime) -> Btime {
    if t == Btime::INFINITY {
        return Btime::ZERO;
    }
    (t - core.now()).max(Btime::ZERO)
}

impl Babel {
    fn chosen_ifaces<'a>(&'a self, pattern: Option<&'a str>) -> impl Iterator<Item = &'a BabelIface> {
        self.iface_order
            .iter()
            .filter_map(|id| self.ifaces.get(*id))
            .filter(move |i| pattern.is_none_or(|p| patmatch::patmatch(p, &i.iface.name)))
    }
    /// `babel_show_interfaces`
    fn show_interfaces(&self, core: &Core, cli: &CliRef, pattern: Option<&str>) {
        cli_msg!(
            cli,
            -1023,
            "{:<10} {:<6} {:<5} {:>7} {:>6} {:>7} {:<15} {}",
            "Interface",
            "State",
            "Auth",
            "RX cost",
            "Nbrs",
            "Timer",
            "Next hop (v4)",
            "Next hop (v6)"
        );
        for i in self.chosen_ifaces(pattern) {
            let auth = match i.cf.auth_type {
                AuthType::None => "No",
                AuthType::Mac => "Yes",
                AuthType::MacPermissive => "Perm",
            };
            cli_msg!(
                cli,
                -1023,
                "{:<10} {:<6} {:<5} {:>7} {:>6} {:>7} {:<15} {}",
                i.iface.name,
                if i.is_up { "Up" } else { "Down" },
                auth,
                i.cf.rxcost,
                i.neighbors.len(),
                remaining(core, i.next_regular.min(i.next_hello)),
                i.next_hop4,
                i.next_hop6
            );
        }
    }
    /// `babel_show_neighbors`
    fn show_neighbors(&self, core: &Core, cli: &CliRef, pattern: Option<&str>) {
        cli_msg!(
            cli,
            -1024,
            "{:<25} {:<10} {:>6} {:>6} {:>6} {:>7} {:>4} {:>9}",
            "IP address",
            "Interface",
            "Metric",
            "Routes",
            "Hellos",
            "Expires",
            "Auth",
            "RTT (ms)"
        );
        for i in self.chosen_ifaces(pattern) {
            for n in i.neighbors.iter().filter_map(|n| self.neighbors.get(*n)) {
                cli_msg!(
                    cli,
                    -1024,
                    "{:<25} {:<10} {:>6} {:>6} {:>6} {:>7} {:<4} {:>9}",
                    n.addr,
                    i.iface.name,
                    n.cost,
                    n.routes.len(),
                    n.hellos(),
                    remaining(core, n.next_expiry()),
                    if n.auth.has_passed { "Yes" } else { "No" },
                    n.srtt * 1000
                );
            }
        }
    }

    fn net_width(&self) -> usize {
        if self.is_sadr() {
            54
        } else {
            24
        }
    }
    /// `babel_show_entries`
    fn show_entries(&self, _: &Core, cli: &CliRef) {
        let width = self.net_width();
        cli_msg!(
            cli,
            -1025,
            "{:<width$} {:<23} {:>6} {:>5} {:>7} {:>7}",
            "Prefix",
            "Router ID",
            "Metric",
            "Seqno",
            "Routes",
            "Sources"
        );
        for en in self.tables.iter() {
            let (net, routes, sources) = (&en.addr, en.routes.len(), en.sources.len());
            let route = if en.valid != Validity::Dummy {
                Some((en.router_id, en.metric, en.seqno))
            } else {
                en.selected_route().map(|r| (r.router_id, r.metric, r.seqno))
            };
            match route {
                Some((id, metric, seqno)) => cli_msg!(
                    cli,
                    -1025,
                    "{net:<width$} {:<23} {metric:>6} {:>5} {routes:>7} {sources:>7}",
                    RouterId64(id),
                    seqno.0
                ),
                None => cli_msg!(
                    cli,
                    -1025,
                    "{net:<width$} {:<23} {:>6} {:>5} {routes:>7} {sources:>7}",
                    "<none>",
                    "-",
                    "-"
                ),
            }
        }
    }
    /// `babel_show_routes`
    fn show_routes(&self, core: &Core, cli: &CliRef) {
        let width = self.net_width();
        cli_msg!(
            cli,
            -1025,
            "{:<width$} {:<25} {:<9} {:>6} F {:>5} {:>7}",
            "Prefix",
            "Nexthop",
            "Interface",
            "Metric",
            "Seqno",
            "Expires"
        );
        for en in self.tables.iter() {
            for r in &en.routes {
                let mark = match en.is_still_feasible(r) {
                    _ if en.selected == Some(r.from) => '*',
                    true => '+',
                    false => ' ',
                };
                cli_msg!(
                    cli,
                    -1025,
                    "{:<width$} {:<25} {:<10} {:>5} {mark} {:>5} {:>7}",
                    en.addr,
                    r.next_hop,
                    self.iface_of(r.from),
                    r.metric,
                    r.seqno.0,
                    remaining(core, r.expires)
                );
            }
        }
    }
    /// Name of the interface of a neighbor.
    fn iface_of(&self, id: crate::neighbor::NeighborId) -> &str {
        let ifa = self.neighbors.get(id).and_then(|n| self.ifaces.get(n.iface));
        ifa.map_or("", |i| &i.iface.name)
    }

    /// `babel_dump`
    pub(crate) fn dump_all(&self, core: &Core, out: &mut Dump<'_>) {
        _ = writeln!(
            out,
            "Babel: router id {} update seqno {}",
            RouterId64(self.router_id),
            self.update_seqno.0
        );
        for i in self.chosen_ifaces(None) {
            _ = write!(
                out,
                "Babel: Interface {} addr {} rxcost {} type {} hello seqno {} intervals {} {}",
                i.iface.name,
                i.local,
                i.cf.rxcost,
                i.cf.ty as u8,
                i.hello_seqno.0,
                i.cf.hello_interval,
                i.cf.update_interval
            );
            _ = writeln!(out, " next hop v4 {} next hop v6 {}", i.next_hop4, i.next_hop6);
            for n in i.neighbors.iter().filter_map(|n| self.neighbors.get(*n)) {
                n.dump(core.now(), out);
            }
        }
        for en in self.tables.iter() {
            self.dump_entry(core, en, out);
        }
    }
    /// `babel_dump_entry`
    fn dump_entry(&self, core: &Core, en: &Entry, out: &mut Dump<'_>) {
        _ = writeln!(out, "Babel: Entry {}:", en.addr);
        for s in &en.sources {
            _ = writeln!(
                out,
                " Source router_id {} seqno {} metric {} expires {}",
                RouterId64(s.router_id),
                s.seqno.0,
                s.metric,
                s.expires - core.now()
            );
        }
        for r in &en.routes {
            _ = writeln!(
                out,
                " {}Route neigh {} if {} seqno {} metric {}/{} router_id {} expires {}",
                if en.selected == Some(r.from) { "*" } else { "" },
                self.neighbors.get(r.from).map_or(IpAddr::NONE, |n| n.addr),
                self.iface_of(r.from),
                r.seqno.0,
                r.advertised_metric,
                r.metric,
                RouterId64(r.router_id),
                r.expires - core.now()
            );
        }
    }
}
