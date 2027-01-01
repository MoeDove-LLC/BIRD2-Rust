//! Command `show indirect`.

use bird_core::egress::EgressView;
use bird_core::fib::FibWalk;
use bird_core::hostcache::HostEntry;
use bird_core::prelude::*;
use bird_core::rtshow::show_nexthop;
use std::collections::HashMap;

// The original does not use this code.
const CODE: i32 = 1040;
/// Networks looked at and routers shown in one step
const NETS_TOGETHER: usize = 65536;
const ROUTERS_TOGETHER: usize = 64;

pub(crate) const SHOW_INDIRECT: CliCommand = CliCommand {
    path: "show indirect",
    args: "",
    help: "Show egress routers of routes with 'gateway indirect', their labels and paths",
    parse: |_| Ok(Box::new(show)),
};

/// Routes are counted here, as nobody needs their numbers otherwise.
struct Count {
    /// Tables with routes, the last one first
    tables: Vec<TableId>,
    walk: FibWalk,
    /// By addresses of entries, which the list of routers keeps
    routes: HashMap<*const HostEntry, usize>,
}

impl Count {
    fn new(routers: &[EgressView]) -> Count {
        let hosts = || routers.iter().flat_map(|r| &r.hosts);
        let mut tables: Vec<TableId> = hosts().map(|he| he.dep).collect();
        tables.sort_unstable();
        tables.dedup();
        Count { tables, walk: FibWalk::default(), routes: hosts().map(|he| (Rc::as_ptr(he), 0)).collect() }
    }
    /// Look at the next networks. `true` when all tables are done.
    fn step(&mut self, core: &Core) -> bool {
        for _ in 0..NETS_TOGETHER {
            let Some(t) = self.tables.last() else { return true };
            let net = core.tables.get(*t).and_then(|t| t.fib.next_node(&mut self.walk));
            let Some((_, net)) = net else {
                self.walk = FibWalk::default();
                self.tables.pop();
                continue;
            };
            // Copies in other tables have entries of the original one.
            let entries =
                net.routes.iter().filter_map(|r| r.attrs.hostentry.as_ref()).filter(|he| he.dep == *t);
            for he in entries {
                if let Some(count) = self.routes.get_mut(&Rc::as_ptr(he)) {
                    *count += 1;
                }
            }
        }
        false
    }
}

fn show(core: &mut Core, cli: &CliRef) {
    // A second instance may be up but still waiting for the current owner to finish.
    let owner = core.egress_proto().and_then(|pid| core.protos.get(pid));
    let Some(p) = owner.or_else(|| {
        core.protos_iter()
            .filter(|p| p.class.id == ProtoClassId::Indirect)
            .min_by_key(|p| (p.state == PState::Down, p.disabled))
    }) else {
        return cli_msg!(
            cli,
            8003,
            "There is no protocol indirect, so 'gateway indirect' is the same as 'gateway recursive'"
        );
    };
    let status = match &p.inst {
        Some(i) if matches!(p.state, PState::Start | PState::Up) => i.get_status(core),
        _ if p.disabled && !p.active => "disabled".into(),
        _ => p.state_name().into(),
    };
    cli_msg!(cli, -CODE, "{}: {status}", p.name);
    let routers = core.egress_routers();
    let mut count = Count::new(&routers);
    let (mut next, mut is_counted) = (0, false);
    cli.set_cont(Box::new(move |core, cli| {
        if !is_counted {
            is_counted = count.step(core);
            if !is_counted {
                return false;
            }
            cli_msg!(
                cli,
                -CODE,
                "{:<24} {:>7} {:>10} {:>9}  Looked for in",
                "Router",
                "Label",
                "Metric",
                "Routes"
            );
        }
        for r in routers.iter().skip(next).take(ROUTERS_TOGETHER) {
            show_router(core, cli, r, &count.routes);
        }
        next += ROUTERS_TOGETHER;
        let done = next >= routers.len();
        if done {
            cli.end();
        }
        done
    }));
}

fn show_router(core: &Core, cli: &CliRef, r: &EgressView, routes: &HashMap<*const HostEntry, usize>) {
    let count: usize = r.hosts.iter().filter_map(|he| routes.get(&Rc::as_ptr(he))).sum();
    let tables = core.rt_table_names(r.tables.iter().copied());
    let label = r.label.map_or("---".into(), |l| l.to_string());
    let way = r.hosts.first().and_then(|he| he.next.as_ref()).map(|next| next.resolved());
    let src = way.and_then(|way| way.src.borrow().clone());
    let metric = match (way.map(|w| w.igp_metric.get()), &src) {
        (Some(metric), Some(_)) if metric != IGP_METRIC_UNKNOWN => metric.to_string(),
        _ => "---".into(),
    };
    cli_msg!(cli, -CODE, "{:<24} {label:>7} {metric:>10} {count:>9}  {tables}", r.addr.to_string());
    match &src {
        None => cli_msg!(cli, -CODE, "\tunreachable"),
        Some(a) if !a.is_reachable() => cli_msg!(cli, -CODE, "\t{}", a.dest.name()),
        Some(a) => a.nh.iter().for_each(|nh| show_nexthop(cli, -CODE, nh, a.nh.len() > 1)),
    }
    if r.is_missing {
        cli_msg!(cli, -CODE, "\tlabel is not used, as its route is not in the kernel");
    }
}
