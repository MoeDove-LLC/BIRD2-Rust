//! Command `show mpls path`: every step of the way from a next hop to its gateways and labels, or why
//! there is none.

use crate::attrs::{Rta, Rtd, IGP_METRIC_UNKNOWN};
use crate::cli::{CliCommand, CliRef};
use crate::conf::IgpTables;
use crate::hostcache::{HostEntry, NoWay, Via};
use crate::rtshow::show_nexthop;
use crate::table::{Rte, TableId};
use crate::{cli_msg, Core};
use bird_lib::{IpAddr, NetAddr, NetType};
use std::rc::Rc;

pub const SHOW_MPLS_PATH: CliCommand = CliCommand {
    path: "show mpls path",
    args: "<ip> [table <t>[, <t>]]",
    help: "Show how a next hop is resolved, or why it is not",
    parse: |p| {
        let a = p.ipa()?;
        let mut via = None;
        if p.eat_kw("table")? {
            let mut tables = IgpTables::default();
            tables.parse(p, "Next hops are looked for in tables of the types ipv4 and ipv6")?;
            let tables = tables.vias().of(a).clone();
            if tables.tables.is_empty() {
                return p.err("Address and table of different types");
            }
            via = Some(tables);
        }
        Ok(Box::new(move |core, cli| {
            match &via {
                Some(via) => core.mpls_show_path(cli, a, via, "", 0),
                None => core.mpls_show_used_paths(cli, a),
            }
            cli.end();
        }))
    },
};

// The original does not use this code.
const CODE_PATH: i32 = 1031;

/// What a table says about an address
struct Step {
    text: String,
    /// Summary, when the search ends in this table
    result: Option<String>,
    /// Attributes of the route which is used
    route: Option<Rc<Rta>>,
}

impl Core {
    /// The address in every list of tables where it is looked for now, otherwise in the usual table.
    fn mpls_show_used_paths(&self, cli: &CliRef, a: IpAddr) {
        // Lists of tables with those of the routes which have this next hop
        let mut lists: Vec<(Via, Vec<TableId>)> = vec![];
        for he in self.rt_used_hostentries(a) {
            let via = he.via();
            match lists.iter_mut().find(|l| l.0 == via) {
                Some((_, users)) if users.contains(&he.dep) => {}
                Some((_, users)) => users.push(he.dep),
                None => lists.push((via, vec![he.dep])),
            }
        }
        for (via, users) in &lists {
            let users = format!(" for routes in {}", self.rt_table_names(users.iter().copied()));
            self.mpls_show_path(cli, a, via, &users, 0);
        }
        if lists.is_empty() {
            let ty = if a.is_ip4() { NetType::Ip4 } else { NetType::Ip6 };
            let usual = self.config.as_ref().and_then(|c| c.def_tables[ty as usize].as_ref());
            self.mpls_show_path(
                cli,
                a,
                &Via { tables: usual.map(|t| t.table.get()).into_iter().collect() },
                "",
                0,
            );
        }
    }

    /// One address with everything on the way to it. When the route has a next hop which was looked for
    /// itself, that follows, further to the right.
    fn mpls_show_path(&self, cli: &CliRef, a: IpAddr, via: &Via, users: &str, depth: usize) {
        /// Pipes can make very long ways.
        const MAX_DEPTH: usize = 8;
        let indent = 4 * depth;
        let mut steps: Vec<Step> = vec![];
        let mut tables = via.tables.iter().filter(|t| self.tables.contains(**t));
        while steps.last().is_none_or(|s| s.result.is_none()) {
            let Some(t) = tables.next() else { break };
            steps.push(self.look_up_step(a, *t));
        }
        let result = steps.last().and_then(|s| s.result.as_deref()).unwrap_or("no path");
        cli_msg!(cli, -CODE_PATH, "{:indent$}{a}{users}: {result}", "");
        for s in &steps {
            cli_msg!(cli, -CODE_PATH, "{:indent$}  {}", "", s.text);
            let Some(r) = &s.route else { continue };
            r.nh.iter().for_each(|nh| show_nexthop(cli, -CODE_PATH, nh, r.nh.len() > 1));
            if let Some(he) = r.hostentry.as_ref().filter(|_| depth < MAX_DEPTH) {
                self.mpls_show_path(cli, he.addr, &he.via(), "", depth + 1);
            }
        }
        for p in self.protos_iter() {
            if let Some(text) = p.inst.as_ref().and_then(|inst| inst.path_describe(self, a)) {
                cli_msg!(cli, -CODE_PATH, "{:indent$}  {}: {text}", "", p.name);
            }
        }
    }
    fn look_up_step(&self, a: IpAddr, t: TableId) -> Step {
        let name = &self.tables[t].name;
        let place = HostEntry::new([a, a], t, TableId::NONE, None);
        let (text, result, route) = match self.look_up_host(&place, &NetAddr::host(a)).found {
            Ok((net, r)) if r.attrs.dest == Rtd::Unreachable => (self.describe_way(&net.addr, r), None, None),
            Ok((net, r)) => {
                let is_labelled = r.attrs.nh.iter().any(|nh| !nh.labels.is_empty());
                let result = match r.attrs.dest {
                    Rtd::Unicast if is_labelled => format!("path in table {name}"),
                    Rtd::Unicast => format!("path without labels in table {name}"),
                    dest => format!("{} in table {name}", dest.name()),
                };
                (self.describe_way(&net.addr, r), Some(result), Some(r.attrs.clone()))
            }
            Err(NoWay::NoRoute) => ("no route".into(), None, None),
            Err(NoWay::Recursive(n)) => {
                (format!("route to {n} needs another next hop and is not followed"), None, None)
            }
            Err(NoWay::Own(_, i)) => {
                (format!("own address on {}", i.name), Some("own address of this router".into()), None)
            }
        };
        Step { text: format!("{name}: {text}"), result, route }
    }
    fn describe_way(&self, n: &NetAddr, r: &Rte) -> String {
        let a = &r.attrs;
        let dest = if a.is_reachable() { String::new() } else { format!("{} ", a.dest.name()) };
        let next_hop = a.hostentry.as_ref().map_or(String::new(), |he| format!(", next hop {}", he.addr));
        let metric = match self.rt_get_igp_metric(n, r) {
            IGP_METRIC_UNKNOWN => String::new(),
            metric => format!(", metric {metric}"),
        };
        format!("{n} {dest}[{}]{next_hop}{metric}", r.src.proto_name.borrow())
    }
}
