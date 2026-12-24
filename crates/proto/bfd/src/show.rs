//! Command `show bfd sessions`.

use crate::engine::View;
use crate::packet::{diag_name, state_name, AuthType};
use crate::{Bfd, Group};
use bird_core::prelude::*;
use std::fmt::Display;

pub const COMMANDS: &[CliCommand] = &[CliCommand {
    path: "show bfd sessions",
    args: "[<name>] [address <ip|prefix>] [(interface|dev) \"<name>\"] [ipv4|ipv6] [direct|multihop] [all]",
    help: "Show information about BFD sessions",
    parse: |p| {
        let a = Args::parse(p)?;
        Ok(Box::new(move |core, cli| {
            core.proto_walk_cmd(cli, a.name.as_deref(), ProtoClassId::Bfd, |core, pid| {
                if let Some(p) = core.proto_ref::<Bfd>(pid) {
                    p.show_sessions(core, cli, &a);
                }
            });
        }))
    },
}];

/// Arguments of the command (`struct bfd_show_sessions_cmd`).
#[derive(Default)]
struct Args {
    name: Option<Rc<str>>,
    net: Option<NetAddr>,
    iface: Option<Rc<str>>,
    ipv4: Option<bool>,
    direct: Option<bool>,
    verbose: bool,
}

impl Args {
    fn parse(p: &mut Parser<'_>) -> CfResult<Args> {
        let mut a = Args::default();
        loop {
            if p.eat_kw("address")? {
                a.net = Some(p.net_or_ipa()?);
            } else if p.eat_kw("interface")? || p.eat_kw("dev")? {
                a.iface = Some(p.text()?);
            } else if p.eat_kw("all")? {
                a.verbose = true;
            } else if let Some(i) = p.one_of(&["ipv4", "ipv6"])? {
                if a.ipv4.replace(i == 0).is_some_and(|old| old != (i == 0)) {
                    return p.err("Options 'ipv4' and 'ipv6' are mutually exclusive");
                }
            } else if let Some(i) = p.one_of(&["direct", "multihop"])? {
                if a.direct.replace(i == 0).is_some_and(|old| old != (i == 0)) {
                    return p.err("Options 'direct' and 'multihop' are mutually exclusive");
                }
            } else if matches!(p.peek(), Tok::Ident(_)) {
                a.name = Some(p.proto_name_arg()?);
            } else {
                return Ok(a);
            }
        }
    }
    fn selects(&self, g: &Group) -> bool {
        self.net.as_ref().is_none_or(|n| n.contains(g.addr))
            && self.iface.as_ref().is_none_or(|n| g.iface.as_ref().is_some_and(|i| *i.name == **n))
            && self.ipv4.is_none_or(|x| x == g.addr.is_ip4())
            && self.direct.is_none_or(|x| x == g.iface.is_some())
    }
}

/// Line of details, with the name of the value.
fn line(cli: &CliRef, name: &str, val: impl Display) {
    cli_msg!(cli, -1020, "  {name:<21} {val}");
}
/// The same inside of a group of values.
fn item(cli: &CliRef, name: &str, val: impl Display) {
    cli_msg!(cli, -1020, "    {name:<19} {val}");
}
fn yes_no(x: bool) -> &'static str {
    if x {
        "Yes"
    } else {
        "No"
    }
}

impl Bfd {
    /// `bfd_show_sessions`
    fn show_sessions(&self, core: &Core, cli: &CliRef, a: &Args) {
        let slot = &core.protos[self.id];
        let thread = self.thread.as_ref().filter(|_| slot.state == PState::Up);
        let Some(thread) = thread else {
            cli_msg!(cli, -1020, "{}: is not up", slot.name);
            return;
        };
        cli_msg!(cli, -1020, "{}:", slot.name);
        if !a.verbose {
            let head = ("IP address", "Interface", "State", "Since", "Interval", "Timeout");
            cli_msg!(
                cli,
                -1020,
                "{:<25} {:<10} {:<10} {:<12}  {:>8} {:>8}",
                head.0,
                head.1,
                head.2,
                head.3,
                head.4,
                head.5
            );
        }
        let mut list: Vec<_> = self.groups.iter().filter(|(_, g)| a.selects(g)).collect();
        list.sort_by_key(|(n, g)| (g.addr, g.iface.as_ref().map(|i| i.name.clone()), g.key.local, **n));
        // Printing under the lock would delay packets.
        let views = thread.read(|e| list.iter().map(|(n, _)| e.view(**n)).collect::<Vec<_>>());
        for ((_, g), v) in list.iter().zip(&views) {
            let Some(v) = v else { continue };
            if a.verbose {
                self.show_details(core, cli, g, v);
            } else {
                self.show_line(core, cli, v);
            }
        }
    }
    fn since(core: &Core, cli: &CliRef, t: Btime) -> String {
        let format = cli.time_format().or_else(|| Some(core.config.as_ref()?.tf_proto.clone()));
        format.map_or_else(String::new, |f| f.format(t, core.now(), core.now_real()))
    }
    fn show_line(&self, core: &Core, cli: &CliRef, v: &View) {
        let s = &v.session;
        cli_msg!(
            cli,
            -1020,
            "{:<25} {:<10} {:<10} {:<12}  {:>7}  {:>7}",
            v.path.addr.to_string(),
            v.path.iface.as_ref().map_or("---", |i| &i.name),
            state_name(s.loc_state),
            Self::since(core, cli, s.last_state_change),
            s.tx_interval().to_string(),
            s.detection_time().to_string()
        );
    }
    /// `bfd_show_session`
    fn show_details(&self, core: &Core, cli: &CliRef, g: &Group, v: &View) {
        let (s, now) = (&v.session, Btime::now_mono());
        let remains = |t: Btime| (t - now).max(Btime::ZERO);
        let time = |us: u32| Btime(us as i64);
        line(cli, "Address:", v.path.addr);
        line(cli, "Interface:", v.path.iface.as_ref().map_or("---", |i| &i.name));
        line(cli, "Session type:", if v.path.iface.is_some() { "Direct" } else { "Multihop" });
        line(cli, "Session state:", state_name(s.loc_state));
        line(cli, "Remote state:", state_name(s.rem_state));
        line(cli, "Last state change:", Self::since(core, cli, s.last_state_change));
        line(cli, "Local diagnostic:", diag_name(s.loc_diag));
        line(cli, "Remote diagnostic:", diag_name(s.rem_diag));
        line(cli, "Local discriminator:", s.loc_id);
        line(cli, "Remote discriminator:", s.rem_id);
        if let Some(t) = s.tx_deadline() {
            line(cli, "Transmit timer:", format_args!("{} / {}", remains(t), s.tx_interval()));
        }
        if let Some(t) = s.hold_deadline() {
            line(cli, "Detect timer:", format_args!("{} / {}", remains(t), s.detection_time()));
        }
        if let Some(e) = &v.error {
            line(cli, "Socket error:", e);
        }
        if let Some(d) = g.dampening.as_ref().map(|d| d.status(core.now())) {
            let state = match d.remains {
                Some(t) => format!("penalty {:.0}, suppressed for {t}", d.penalty),
                None => format!("penalty {:.0}", d.penalty),
            };
            line(cli, "Dampening:", state);
        }
        cli_msg!(cli, -1020, "  Local parameters:");
        item(cli, "Min TX interval:", time(s.des_min_tx_int));
        item(cli, "Min RX interval:", time(s.req_min_rx_int));
        item(cli, "Demand mode:", yes_no(s.is_demand_active()));
        item(cli, "Multiplier:", s.opts.multiplier);
        cli_msg!(cli, -1020, "  Remote parameters:");
        item(cli, "Min TX interval:", time(s.rem_min_tx_int));
        item(cli, "Min RX interval:", time(s.rem_min_rx_int));
        item(cli, "Demand mode:", yes_no(s.rem_demand_mode));
        item(cli, "Multiplier:", s.rem_detect_mult);
        let auth = s.opts.auth_type;
        if auth != AuthType::None {
            cli_msg!(cli, -1020, "  Authentication:");
            item(cli, "Type:", auth.name());
            if let Some(csn) = s.rx_csn(now) {
                item(cli, "RX CSN:", csn);
            }
            if auth.hash().is_some() {
                item(cli, "TX CSN:", s.tx_csn);
            }
        }
        cli_msg!(cli, -1020, "");
    }
}
