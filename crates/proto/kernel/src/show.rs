//! Command `show mpls kernel`.

use bird_core::prelude::*;
use bird_core::sys::mpls::{self, LABEL_LIMIT};

// The original does not use this code.
const CODE: i32 = 1039;
/// Interfaces shown in one step
const IFACES_TOGETHER: usize = 64;

pub(crate) const SHOW_MPLS_KERNEL: CliCommand = CliCommand {
    path: "show mpls kernel",
    args: "",
    help: "Show what the kernel can do with MPLS labels, and which interfaces accept them",
    parse: |_| Ok(Box::new(show)),
};

/// Everything is read from the system, so it is right also without a protocol `kernel` for labels.
fn show(core: &mut Core, cli: &CliRef) {
    let line = |what: &str, value: &str| cli_msg!(cli, -CODE, "{:<16} {value}", format!("{what}:"));
    let labels = crate::kernel::labels(core);
    line("Protocol", labels.map_or("none", |(name, _)| name));
    let Some(limit) = mpls::get(LABEL_LIMIT) else {
        line("Module", "none, run: modprobe mpls_router");
        return cli.end();
    };
    let version = mpls::enhanced_version();
    line("Module", &version.map_or("mpls_router".into(), |v| format!("mpls-router-enhanced {v}")));
    line("Labels", &if limit == 0 { "none accepted".into() } else { format!("below {limit}") });
    if let Some((_, l)) = labels {
        let kernel = l.kernel();
        line("Weights", if kernel.weights { "yes" } else { "by repeated next hops, 16 at most" });
        line("MTU of routes", if kernel.mtu { "yes" } else { "no" });
        line("Settings by", if l.has_setup() { "BIRD" } else { "administrator" });
    }
    let ifaces = core.ifaces.list.iter().filter(|i| !i.has(IfFlags::SHUTDOWN)).cloned();
    let (mut ifaces, mut has_heading) = (ifaces.collect::<Vec<_>>().into_iter(), false);
    cli.set_cont(Box::new(move |core, cli| {
        for i in ifaces.by_ref().take(IFACES_TOGETHER) {
            let is_open = mpls::get(&mpls::input(&i.name)).is_some_and(|v| v != 0);
            let users = users(core, &i);
            if !is_open && users.is_empty() {
                continue;
            }
            if !std::mem::replace(&mut has_heading, true) {
                cli_msg!(cli, -CODE, "{:<16} {:<10} Used by", "Interface", "Labels");
            }
            let state = if is_open { "accepted" } else { "dropped" };
            let users = if users.is_empty() { "---" } else { &users };
            cli_msg!(cli, -CODE, "{:<16} {state:<10} {users}", i.name);
        }
        let done = ifaces.len() == 0;
        if done {
            cli.end();
        }
        done
    }));
}

/// Names of protocols which want labels from the interface
fn users(core: &Core, i: &Rc<Iface>) -> String {
    let users = core.mpls_used_ifaces().find(|(x, _)| Rc::ptr_eq(x, i)).map_or(&[][..], |(_, users)| users);
    let names: Vec<&str> = users.iter().filter_map(|p| Some(&*core.protos.get(*p)?.name)).collect();
    names.join(", ")
}
