//! Commands `show rip` and dumps.

use crate::iface::RipIface;
use crate::table::Advert;
use crate::Rip;
use bird_core::prelude::*;
use std::fmt::Write;

pub const COMMANDS: &[CliCommand] = &[
    CliCommand {
        path: "show rip interfaces",
        args: "[<name>] [\"<interface>\"]",
        help: "Show information about RIP interfaces",
        parse: |p| parse(p, Rip::show_interfaces),
    },
    CliCommand {
        path: "show rip neighbors",
        args: "[<name>] [\"<interface>\"]",
        help: "Show information about RIP neighbors",
        parse: |p| parse(p, Rip::show_neighbors),
    },
];

type Show = fn(&Rip, &Core, &CliRef, Option<&str>);

fn parse(p: &mut Parser<'_>, show: Show) -> CfResult<CliAction> {
    let name = p.opt_proto_name()?;
    let iface = p.opttext()?;
    Ok(Box::new(move |core, cli| {
        core.proto_walk_cmd(cli, name.as_deref(), ProtoClassId::Rip, |core, pid| {
            if let Some(p) = core.proto_ref::<Rip>(pid) {
                show(p, core, cli, iface.as_deref());
            }
        });
    }))
}

impl Rip {
    fn chosen_ifaces<'a>(&'a self, pattern: Option<&'a str>) -> impl Iterator<Item = &'a RipIface> {
        self.iface_order
            .iter()
            .filter_map(|id| self.ifaces.get(*id))
            .filter(move |i| pattern.is_none_or(|p| patmatch::patmatch(p, &i.iface.name)))
    }
    /// `rip_show_interfaces`
    fn show_interfaces(&self, core: &Core, cli: &CliRef, pattern: Option<&str>) {
        let name = self.name(core);
        if core.protos[self.id].state != PState::Up {
            return cli_msg!(cli, -1021, "{name}: is not up");
        }
        cli_msg!(cli, -1021, "{name}:");
        cli_msg!(
            cli,
            -1021,
            "{:<10} {:<6} {:>6} {:>6} {:>7}",
            "Interface",
            "State",
            "Metric",
            "Nbrs",
            "Timer"
        );
        for i in self.chosen_ifaces(pattern) {
            let is_regular = i.next_regular < Btime::INFINITY;
            let timer = if is_regular { (i.next_regular - core.now()).max(Btime::ZERO) } else { Btime::ZERO };
            cli_msg!(
                cli,
                -1021,
                "{:<10} {:<6} {:>6} {:>6} {:>7}",
                i.iface.name,
                if i.is_up { "Up" } else { "Down" },
                i.cf.metric,
                i.neighbors.len(),
                timer
            );
        }
    }
    /// `rip_show_neighbors`
    fn show_neighbors(&self, core: &Core, cli: &CliRef, pattern: Option<&str>) {
        let name = self.name(core);
        if core.protos[self.id].state != PState::Up {
            return cli_msg!(cli, -1022, "{name}: is not up");
        }
        cli_msg!(cli, -1022, "{name}:");
        cli_msg!(
            cli,
            -1022,
            "{:<25} {:<10} {:>6} {:>6} {:>7}",
            "IP address",
            "Interface",
            "Metric",
            "Routes",
            "Seen"
        );
        for i in self.chosen_ifaces(pattern) {
            for n in i.neighbors.iter().filter_map(|n| self.neighbors.get(*n)) {
                cli_msg!(
                    cli,
                    -1022,
                    "{:<25} {:<10} {:>6} {:>6} {:>7}",
                    n.addr,
                    i.iface.name,
                    i.cf.metric,
                    n.routes,
                    core.now() - n.last_seen
                );
            }
        }
    }

    /// `rip_dump`
    pub(crate) fn dump_all(&self, core: &Core, out: &mut Dump<'_>) {
        let now = core.now();
        let none = Advert::none(self.conf().infinity);
        for (i, en) in self.table.iter().enumerate() {
            let advert = en.out.as_deref().unwrap_or(&none);
            _ = writeln!(
                out,
                "RIP: entry #{i}: {} via {} dev {} valid {} metric {} age {}",
                en.addr,
                advert.next_hop,
                core.if_find_by_index(advert.ifindex).map_or("(null)".into(), |i| i.name.clone()),
                en.valid as u8,
                advert.metric,
                now - en.changed
            );
            for r in &en.routes {
                _ = writeln!(
                    out,
                    "RIP:   via {} metric {} expires {}",
                    r.next_hop,
                    r.metric,
                    r.expires - now
                );
            }
        }
        for (n, i) in self.chosen_ifaces(None).enumerate() {
            _ = writeln!(
                out,
                "RIP: interface #{n}: {}, {}, up = {}, busy = {}",
                i.iface.name,
                if i.sock.is_some() { i.addr } else { IpAddr::NONE },
                i.is_up as u8,
                i.session.is_some() as u8
            );
        }
    }
}
