//! Command `show ospf interface`.

use super::*;

impl OspfProto {
    /// `ospf_sh_iface`
    fn show_ifaces(&self, core: &Core, cli: &CliRef, patt: Option<&str>) {
        if core.protos[self.id].state != PState::Up {
            cli_msg!(cli, -1015, "{}: is not up", self.name);
            return;
        }
        cli_msg!(cli, -1015, "{}:", self.name);
        for ifa in &self.iface_list {
            let i = &self.ifaces[*ifa];
            if patt.is_none_or(|p| patmatch::patmatch(p, &i.name)) {
                self.show_iface(cli, i, core.now());
            }
        }
    }
    /// `ospf_iface_info`
    fn show_iface(&self, cli: &CliRef, i: &OspfIface, now: Btime) {
        let area = |oa: AreaId| (RouterId(self.areas[oa].id), self.areas[oa].id);
        if i.is_vlink() {
            let (rid, id) = area(i.voa);
            cli_msg!(cli, -1015, "Virtual link {} to {}", i.name, RouterId(i.vid));
            cli_msg!(cli, -1015, "\tPeer IP: {}", i.vip);
            cli_msg!(cli, -1015, "\tTransit area: {rid} ({id})");
        } else {
            let more = match i.ty {
                IfaceType::Nbma | IfaceType::Ptmp if i.strictnbma => " (strict)",
                IfaceType::Bcast | IfaceType::Ptp if i.cf.real_bcast => " (real)",
                _ => "",
            };
            let (rid, id) = area(i.oa);
            let what = i.addr.as_ref().map_or(i.name.clone(), |a| describe(self.ospf2, &i.name, i.instance_id, a));
            cli_msg!(cli, -1015, "Interface {what}");
            cli_msg!(cli, -1015, "\tType: {}{more}", i.ty.name());
            cli_msg!(cli, -1015, "\tArea: {rid} ({id})");
        }
        let stub = if i.sk_failure.is_some() {
            " (stub, cannot open socket)"
        } else if i.stub {
            " (stub)"
        } else {
            ""
        };
        cli_msg!(cli, -1015, "\tState: {}{stub}", i.state.name());
        cli_msg!(cli, -1015, "\tPriority: {}", i.priority);
        cli_msg!(cli, -1015, "\tCost: {}", i.cost);
        if self.ecmp > 0 {
            cli_msg!(cli, -1015, "\tECMP weight: {}", i.ecmp_weight as u32 + 1);
        }
        cli_msg!(cli, -1015, "\tHello timer: {}", i.helloint);
        if i.ty == IfaceType::Nbma {
            cli_msg!(cli, -1015, "\tPoll timer: {}", i.pollint);
        }
        cli_msg!(cli, -1015, "\tWait timer: {}", i.waitint);
        cli_msg!(cli, -1015, "\tDead timer: {}", i.deadint);
        cli_msg!(cli, -1015, "\tRetransmit timer: {}", i.rxmtint);
        if let Some((penalty, suppressed)) = i.link_damping(now) {
            let more = suppressed.map_or(String::new(), |t| format!(", suppressed for {t} s"));
            cli_msg!(cli, -1015, "\tLink damping: penalty {penalty:.0}{more}");
        }
        if i.is_multiaccess() {
            cli_msg!(cli, -1015, "\tDesignated router (ID): {}", RouterId(i.drid));
            cli_msg!(cli, -1015, "\tDesignated router (IP): {}", i.drip);
            cli_msg!(cli, -1015, "\tBackup designated router (ID): {}", RouterId(i.bdrid));
            cli_msg!(cli, -1015, "\tBackup designated router (IP): {}", i.bdrip);
        }
    }
}

pub const SHOW_INTERFACE: CliCommand = CliCommand {
    path: "show ospf interface",
    args: "[<name>] [\"<interface>\"]",
    help: "Show information about interface",
    parse: |p| {
        let (name, patt) = (p.opt_proto_name()?, p.opttext()?);
        Ok(Box::new(move |core, cli| {
            core.proto_walk_cmd(cli, name.as_deref(), ProtoClassId::Ospf, |core, pid| {
                if let Some(p) = core.proto_ref::<OspfProto>(pid) {
                    p.show_ifaces(core, cli, patt.as_deref());
                }
            });
        }))
    },
};
