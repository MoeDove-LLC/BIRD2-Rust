//! Command `show radv interfaces`.

use crate::Radv;
use bird_core::prelude::*;

pub const COMMANDS: &[CliCommand] = &[CliCommand {
    path: "show radv interfaces",
    args: "[<name>] [\"<interfaces>\"]",
    help: "Show information about RA interfaces",
    parse: |p| {
        let name = p.opt_proto_name()?;
        let pattern = p.opttext()?;
        Ok(Box::new(move |core, cli| {
            core.proto_walk_cmd(cli, name.as_deref(), ProtoClassId::Radv, |core, pid| {
                if let Some(p) = core.proto_ref::<Radv>(pid) {
                    p.show_interfaces(core, cli, pattern.as_deref());
                }
            });
        }))
    },
}];

impl Radv {
    /// `radv_show_interfaces`
    fn show_interfaces(&self, core: &Core, cli: &CliRef, pattern: Option<&str>) {
        let slot = &core.protos[self.id];
        if slot.state != PState::Up {
            return cli_msg!(cli, -1028, "{}: is not up", slot.name);
        }
        cli_msg!(cli, -1028, "{}:", slot.name);
        cli_msg!(cli, -1028, "{:<10} {:<8}  {:<12}  {:<8}", "Interface", "Lifetime", "Last RA", "RA timer");
        let format = cli.time_format().or_else(|| Some(core.config.as_ref()?.tf_proto.clone()));
        let text = |t| format.as_ref().map(|f| f.format(t, core.now(), core.now_real()));
        for i in self.iface_order.iter().filter_map(|id| self.ifaces.get(*id)) {
            if pattern.is_some_and(|p| !patmatch::patmatch(p, &i.iface.name)) {
                continue;
            }
            cli_msg!(
                cli,
                -1028,
                "{:<10} {:>8}  {:<12}  {:>8}",
                i.iface.name,
                i.router_lifetime,
                i.last.and_then(text).unwrap_or_else(|| "---".into()),
                core.timer_remains(i.timer).to_string()
            );
        }
    }
}
