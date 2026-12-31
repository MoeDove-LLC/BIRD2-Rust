//! Commands `show mpls ranges` and `show mpls labels`.

use super::{DomainId, MplsDomain, MPLS_FIRST_LABEL, MPLS_MAX_LABEL};
use crate::cli::{CliAction, CliCommand, CliRef};
use crate::conf::{CfResult, Parser, SymClass, Tok};
use crate::proto::ProtoId;
use crate::rtshow::{has_sync_error, show_nexthop};
use crate::{cli_msg, Core};
use bird_lib::{Btime, NetAddr};

pub const SHOW_MPLS_RANGES: CliCommand = CliCommand {
    path: "show mpls ranges",
    args: "[<MPLS domain> | <MPLS range>]",
    help: "Show MPLS ranges",
    parse,
};
pub const SHOW_MPLS_LABELS: CliCommand = CliCommand {
    path: "show mpls labels",
    args: "[<label>]",
    help: "Show MPLS labels, what they are for and where they lead",
    parse: |p| {
        if p.core.mpls_order.is_empty() {
            return p.err("No MPLS domain defined");
        }
        let msg = "MPLS label must be less than 2^20";
        let is_given = *p.peek() != Tok::End;
        let label = if is_given { Some(p.expr_range(0, MPLS_MAX_LABEL - 1, msg)?) } else { None };
        Ok(Box::new(move |core, cli| core.mpls_show_labels(cli, label)))
    },
};

// The original does not use these codes.
const CODE_LABEL: i32 = 1030;
const CODE_LABEL_HEADER: i32 = 2030;
/// Number of labels shown in one step
const LABELS_TOGETHER: usize = 64;

fn parse(p: &mut Parser<'_>) -> CfResult<CliAction> {
    let domains = p.core.config.as_ref().map(|c| c.mpls_domains.clone()).unwrap_or_default();
    let Some(default) = domains.first() else { return p.err("No MPLS domain defined") };
    let (mut domain, mut range) = (None, None);
    while *p.peek() != Tok::End {
        let predefined = p.one_of(&["static", "dynamic"])?.map(|i| ["static", "dynamic"][i]);
        let sym = if predefined.is_none() { Some(p.symbol_known()?) } else { None };
        let class = sym.map(|s| s.class.borrow().clone());
        match (predefined, class) {
            (None, Some(SymClass::MplsDomain(d))) => {
                if domain.is_some() {
                    return p.err("Only one MPLS domain expected");
                }
                domain = Some(d.name.clone());
            }
            (Some(_), _) | (_, Some(SymClass::MplsRange(_))) if range.is_some() => {
                return p.err("Only one MPLS label range expected");
            }
            (Some(name), _) => {
                domain.get_or_insert_with(|| default.name.clone());
                range = Some(name.to_string());
            }
            (_, Some(SymClass::MplsRange(r))) => {
                if domain.as_ref().is_some_and(|d| *d != r.domain) {
                    return p.err("MPLS label range from different MPLS domain");
                }
                domain = Some(r.domain.clone());
                range = Some(r.name.clone());
            }
            _ => return p.err("MPLS domain or label range expected"),
        }
    }
    Ok(Box::new(move |core, cli| core.mpls_show_ranges(cli, domain.as_deref(), range.as_deref())))
}

impl Core {
    /// Ranges of the given domain or of all, optionally just one
    /// (`mpls_show_ranges`).
    fn mpls_show_ranges(&self, cli: &CliRef, domain: Option<&str>, range: Option<&str>) {
        let mut first = true;
        for d in self.mpls_order.iter().map(|d| &self.mpls_domains[*d]) {
            if domain.is_some_and(|name| name != d.cf.name) {
                continue;
            }
            if !std::mem::take(&mut first) {
                cli_msg!(cli, -1026, "");
            }
            cli_msg!(cli, -1026, "MPLS domain {}:", d.cf.name);
            cli_msg!(
                cli,
                -1026,
                "{:<11} {:>7} {:>7} {:>7} {:>7} {:>7}",
                "Range",
                "Start",
                "Length",
                "End",
                "Labels",
                "Last"
            );
            for r in d.ranges().filter(|r| range.is_none_or(|name| name == r.name)) {
                cli_msg!(
                    cli,
                    -1026,
                    "{:<11} {:>7} {:>7} {:>7} {:>7} {:>7}",
                    r.name,
                    r.lo,
                    r.hi - r.lo,
                    r.hi,
                    r.label_count,
                    d.last_label(r)
                );
            }
        }
        cli.end();
    }

    /// Labels which are in use, or the state of one label.
    fn mpls_show_labels(&self, cli: &CliRef, label: Option<u32>) {
        let mut rows = vec![];
        for d in &self.mpls_order {
            match label {
                Some(l) => rows.push((*d, l, self.mpls_label_owner(*d, l))),
                None => self.mpls_labels_in_use(*d, &mut rows),
            }
        }
        cli_msg!(cli, -CODE_LABEL_HEADER, "{:<7} {:<16} Meaning", "Label", "Protocol");
        let (mut rows, mut domain) = (rows.into_iter(), None);
        cli.set_cont(Box::new(move |core, cli| {
            for (d, label, owner) in rows.by_ref().take(LABELS_TOGETHER) {
                // Anything may have changed since the command was entered.
                let Some(state) = core.mpls_domains.get(d) else { continue };
                if core.mpls_order.len() > 1 && domain.replace(d) != Some(d) {
                    cli_msg!(cli, -CODE_LABEL, "MPLS domain {}:", state.cf.name);
                }
                match owner {
                    Some(pid) => core.mpls_show_label(cli, d, label, pid),
                    None => row(cli, label, "---", &state.state_of_unused(label, core.now())),
                }
            }
            let done = rows.len() == 0;
            if done {
                cli.end();
            }
            done
        }));
    }
    fn mpls_labels_in_use(&self, d: DomainId, rows: &mut Vec<(DomainId, u32, Option<ProtoId>)>) {
        let start = rows.len();
        let held = self.mpls_domains[d].leases.held();
        rows.extend(held.map(|(l, ch)| (d, l, self.channels.get(ch).map(|c| c.proto))));
        for p in self.protos_iter() {
            let map = p.mpls_map.as_deref().filter(|m| m.domain == d);
            rows.extend(map.into_iter().flat_map(|m| m.labels()).map(|l| (d, l, Some(p.id))));
        }
        rows[start..].sort_unstable();
    }
    /// A label with its meaning and the route in the MPLS table of its protocol.
    fn mpls_show_label(&self, cli: &CliRef, d: DomainId, label: u32, pid: ProtoId) {
        let Some(p) = self.protos.get(pid) else { return };
        let (meaning, ch) = if let Some(ch) = self.mpls_domains[d].leases.holder(label) {
            (p.inst.as_ref().and_then(|p| p.label_describe(self, label)), ch)
        } else if let Some(m) = p.mpls_map.as_deref().filter(|m| m.has_label(label)) {
            (m.describe(label), m.channel)
        } else {
            return;
        };
        row(cli, label, &p.name, &meaning.unwrap_or_default());
        let Some(c) = self.channels.get(ch) else { return };
        let net = self.tables[c.table].fib.find(&NetAddr::Mpls { label });
        let route = net.and_then(|n| n.routes.iter().find(|r| r.src.proto == pid && r.is_valid()));
        let Some(r) = route else { return cli_msg!(cli, -CODE_LABEL, "\tno route") };
        if r.attrs.is_reachable() {
            r.attrs.nh.iter().for_each(|n| show_nexthop(cli, -CODE_LABEL, n, r.attrs.nh.len() > 1));
        } else {
            cli_msg!(cli, -CODE_LABEL, "\t{}", r.attrs.dest.name());
        }
        if has_sync_error(self, c.table, r) {
            cli_msg!(cli, -CODE_LABEL, "\tnot in the kernel");
        }
    }
}

fn row(cli: &CliRef, label: u32, protocol: &str, meaning: &str) {
    cli_msg!(cli, -CODE_LABEL, "{label:<7} {protocol:<16} {meaning}");
}

impl MplsDomain {
    /// Why nobody has the label
    fn state_of_unused(&self, label: u32, now: Btime) -> String {
        let reservation = self.platform.borrow().reservation(label, now);
        match (self.leases.returned_from(label), reservation) {
            _ if label < MPLS_FIRST_LABEL => "reserved".into(),
            _ if self.leases.is_found(label) => "in the kernel since before the restart".into(),
            (Some(from), _) if from > now => format!("returned, free in {:.0} s", from - now),
            (_, Some(reason)) => reason.into(),
            _ if self.ranges().any(|r| r.contains(label)) => "free".into(),
            _ => "in no range".into(),
        }
    }
}
