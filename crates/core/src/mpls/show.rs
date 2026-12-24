//! Command `show mpls ranges`.

use crate::cli::{CliAction, CliCommand, CliRef};
use crate::conf::{CfResult, Parser, SymClass, Tok};
use crate::{cli_msg, Core};

pub const SHOW_MPLS_RANGES: CliCommand = CliCommand {
    path: "show mpls ranges",
    args: "[<MPLS domain> | <MPLS range>]",
    help: "Show MPLS ranges",
    parse,
};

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
}
