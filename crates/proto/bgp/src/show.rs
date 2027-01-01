//! Output of `show protocols` and `show bgp statistics`.

use crate::af::Afi;
use crate::caps::{AfCaps, Caps, GRF_FORWARDING, GRF_RESTART, ROLE_UNDEFINED};
use crate::config::BGP_PORT;
use crate::error::LastError;
use crate::proto::*;
use bird_core::cli::CliCommand;
use bird_core::prelude::*;

/// Name of a role in messages (`bgp_format_role_name`).
pub(crate) fn role_name(role: u8) -> &'static str {
    match role {
        0 => "provider",
        1 => "rs_server",
        2 => "rs_client",
        3 => "customer",
        4 => "peer",
        ROLE_UNDEFINED => "undefined",
        _ => "?",
    }
}
pub(crate) fn family_name(afi: Afi) -> String {
    afi.desc().map_or_else(|| format!("<{}/{}>", afi.afi(), afi.safi()), |d| d.name.into())
}
/// Rest of the time of a timer and its period.
fn remains(core: &Core, timer: TimerId, period: impl std::fmt::Display) -> String {
    format!("{:.3}/{period}", core.timer_remains(timer))
}

impl BgpProto {
    /// The neighbor has to connect.
    fn is_waiting(&self) -> bool {
        self.passive || self.refusal.is_final()
    }
    /// `bgp_state_dsc`
    fn state_text(&self, core: &Core) -> &'static str {
        if core.protos[self.id].state == PState::Down {
            return "Down";
        }
        match self.conns.out.state.max(self.conns.inc.state) {
            ConnState::Idle if self.start_state == StartState::Connect && self.is_waiting() => "Passive",
            ConnState::Idle => "Idle",
            ConnState::Connect => "Connect",
            ConnState::Active => "Active",
            ConnState::OpenSent => "OpenSent",
            ConnState::OpenConfirm => "OpenConfirm",
            ConnState::Established => "Established",
            ConnState::Close => "Close",
        }
    }
    pub(crate) fn status_text(&self, core: &Core) -> String {
        match core.protos[self.id].state {
            PState::Down => self.last_error.to_string(),
            _ => format!("{:<14}{}", self.state_text(core), self.last_error),
        }
    }

    /// `bgp_show_proto_info`
    pub(crate) fn show_info(&self, core: &Core, cli: &CliRef) {
        let cf = &self.conf;
        let onlink = if cf.onlink { " onlink" } else { "" };
        cli_msg!(cli, -1006, "  BGP state:          {}", self.state_text(core));
        match &cf.remote_range {
            Some(range) if self.is_dynamic() => cli_msg!(cli, -1006, "    Neighbor range:   {range}{onlink}"),
            _ => {
                let iface = cf.iface.as_ref().map_or(String::new(), |i| format!("%{}", i.name));
                cli_msg!(cli, -1006, "    Neighbor address: {}{iface}{onlink}", self.remote_ip);
            }
        }
        if self.conn == Some(Side::Out) && cf.remote_port != BGP_PORT {
            cli_msg!(cli, -1006, "    Neighbor port:    {}", cf.remote_port);
        }
        cli_msg!(cli, -1006, "    Neighbor AS:      {}", self.remote_as);
        cli_msg!(cli, -1006, "    Local AS:         {}", cf.local_as);
        let is_restarting = self.is_restarting();
        if is_restarting {
            cli_msg!(cli, -1006, "    Neighbor graceful restart active");
        }
        match (core.protos[self.id].state, self.conn) {
            (PState::Start, _) => self.show_start(core, cli, is_restarting),
            (PState::Up, Some(side)) => self.show_session(core, cli, side),
            _ => {}
        }
        if !matches!(self.last_error, LastError::None | LastError::ManDown) {
            cli_msg!(cli, -1006, "    Last error:       {}", self.last_error);
        }
        for ch in &core.protos[self.id].channels {
            core.channel_show_info(cli, *ch);
            if let Some(i) = self.channel_by_id(*ch) {
                self.show_channel(core, cli, &self.channels[i], is_restarting);
            }
        }
    }
    fn show_start(&self, core: &Core, cli: &CliRef, is_restarting: bool) {
        let connect = self.conns.out.timers.connect;
        if self.start_state < StartState::Connect && core.timer_active(self.startup_timer) {
            let time = remains(core, self.startup_timer, self.startup_delay);
            cli_msg!(cli, -1006, "    Error wait:       {time}");
        }
        if self.conns.out.state == ConnState::Active && core.timer_active(connect) {
            let delay = match self.refusal.attempts {
                0 => self.conf.connect_delay_time,
                _ => self.refusal.delay,
            };
            let time = remains(core, connect, delay);
            cli_msg!(cli, -1006, "    Connect delay:    {time}");
        }
        if is_restarting && core.timer_active(self.gr_timer) {
            cli_msg!(cli, -1006, "    Restart timer:    {}", remains(core, self.gr_timer, "-"));
        }
    }
    fn show_session(&self, core: &Core, cli: &CliRef, side: Side) {
        let c = &self.conns[side];
        let opt = |f, text| if f { text } else { "" };
        cli_msg!(cli, -1006, "    Neighbor ID:      {}", Ip4(self.remote_id));
        cli_msg!(cli, -1006, "    Local capabilities");
        show_capabilities(cli, &c.local_caps);
        cli_msg!(cli, -1006, "    Neighbor capabilities");
        show_capabilities(cli, &c.remote_caps);
        cli_msg!(
            cli,
            -1006,
            "    Session:          {}{}{}{}{}",
            if self.is_internal { "internal" } else { "external" },
            opt(self.conf.multihop.is_some(), " multihop"),
            opt(self.rr_client, " route-reflector"),
            opt(self.rs_client, " route-server"),
            opt(self.as4_session, " AS4")
        );
        cli_msg!(cli, -1006, "    Source address:   {}", self.local_ip);
        let t = &c.timers;
        cli_msg!(cli, -1006, "    Hold timer:       {}", remains(core, t.hold, c.hold_time));
        cli_msg!(cli, -1006, "    Keepalive timer:  {}", remains(core, t.keepalive, c.keepalive_time));
        cli_msg!(cli, -1006, "    Send hold timer:  {}", remains(core, t.send_hold, c.send_hold_time));
        if !self.ao.is_empty() {
            self.show_keys(core, cli, side);
        }
    }
    fn show_keys(&self, core: &Core, cli: &CliRef, side: Side) {
        cli_msg!(cli, -1006, "    TCP-AO:");
        let Some(Ok(info)) = self.conns[side].sk.map(|sk| core.sk_get_ao_info(sk)) else {
            cli_msg!(cli, -1006, "      Not available");
            return;
        };
        let id = |key: Option<u8>| key.map_or(-1, i32::from);
        cli_msg!(cli, -1006, "      Current key:    {}", id(info.current_key));
        cli_msg!(cli, -1006, "      RNext key:      {}", id(info.rnext_key));
        cli_msg!(cli, -1006, "      Good packets:   {}", info.pkt_good);
        cli_msg!(cli, -1006, "      Bad packets:    {}", info.pkt_bad);
    }
    fn show_channel(&self, core: &Core, cli: &CliRef, c: &BgpChannel, is_restarting: bool) {
        if is_restarting {
            let state = match c.gr_active {
                GrActive::None => "None",
                GrActive::Regular => "Regular",
                GrActive::LongLived => "Long-lived",
            };
            cli_msg!(cli, -1006, "    Neighbor GR:    {state}");
        }
        if core.timer_active(c.stale_timer) {
            cli_msg!(cli, -1006, "    LL stale timer: {}", remains(core, c.stale_timer, "-"));
        }
        if c.gr_active != GrActive::None && core.timer_active(c.refresh_timer) {
            cli_msg!(cli, -1006, "    Stale timer:    {}", remains(core, c.refresh_timer, "-"));
        }
        let ch = &core.channels[c.id];
        if c.conf.import_table || ch.in_table.is_some() {
            let input = match ch.input_state {
                InputState::Retired => "Retired",
                InputState::Filling => "Filling",
                InputState::Refilling => "Filling (incomplete)",
                InputState::Complete => "Complete",
                InputState::Gap => "Incomplete",
                InputState::Limited => "Incomplete (receive limit)",
            };
            cli_msg!(cli, -1006, "    Import table:   {input}");
        }
        let state = ch.state;
        if state == ChState::Up {
            if !self.route_refresh && core.channel_has_input_gap(c.id) {
                cli_msg!(cli, -1006, "    Input refill:   Unavailable (no Route Refresh)");
            }
            let link = if c.link_addr.is_zero() { String::new() } else { format!(" {}", c.link_addr) };
            cli_msg!(cli, -1006, "    BGP Next hop:   {}{link}", c.next_hop_addr);
        }
        // Without the protocol, tables may be gone.
        if core.protos[self.id].reconfiguring && state == ChState::Down {
            return;
        }
        let tables = [
            ("IGP IPv4 table:", &c.igp.ip4.tables[..]),
            ("IGP IPv6 table:", &c.igp.ip6.tables),
            ("Base table:    ", c.base_table.as_slice()),
        ];
        for (what, tables) in tables {
            let names = core.rt_table_names(tables.iter().copied());
            if !names.is_empty() {
                cli_msg!(cli, -1006, "    {what} {names}");
            }
        }
    }

    fn show_statistics(&self, core: &Core, cli: &CliRef) {
        let s = &self.stats;
        cli_msg!(cli, -1006, "{}", core.protos[self.id].name);
        cli_msg!(cli, -1006, "  Established sessions: {}", s.established_transitions);
        let line = |dir: &str, total: u64, updates: u64, bytes: u64| {
            cli_msg!(cli, -1006, "  {dir} messages:    {total} total / {updates} updates / {bytes} bytes")
        };
        line("Received", s.rx_messages, s.rx_updates, s.rx_bytes);
        line("Sent    ", s.tx_messages, s.tx_updates, s.tx_bytes);
        if self.last_rx_update != Btime::ZERO {
            let elapsed = core.now() - self.last_rx_update;
            cli_msg!(cli, -1006, "  Last received update: {elapsed:.3} s ago");
        }
    }
}

/// Message counters. An addition, so the output of `show protocols all` stays as
/// it is.
pub(crate) const STATISTICS: CliCommand = CliCommand {
    path: "show bgp statistics",
    args: "[<name>]",
    help: "Show numbers of messages of BGP protocols",
    parse: |p| {
        let name = p.opt_proto_name()?;
        Ok(Box::new(move |core: &mut Core, cli: &CliRef| {
            core.proto_walk_cmd(cli, name.as_deref(), ProtoClassId::Bgp, |core, pid| {
                if let Some(p) = core.proto_ref::<BgpProto>(pid) {
                    p.show_statistics(core, cli);
                }
            });
        }))
    },
};

/// `bgp_show_capabilities`
fn show_capabilities(cli: &CliRef, caps: &Caps) {
    let line = |text: &str| cli_msg!(cli, -1006, "      {text}");
    // List of families with some property.
    let list = |title: &str, f: fn(&AfCaps) -> bool| {
        let names: String =
            caps.families.iter().filter(|c| f(c)).map(|c| format!(" {}", family_name(c.afi))).collect();
        cli_msg!(cli, -1006, "        {title}{names}");
    };
    let any = |f: fn(&AfCaps) -> bool| caps.families.iter().any(f);

    if any(|c| c.ready) {
        line("Multiprotocol");
        list("AF announced:", |c| c.ready);
    }
    if caps.route_refresh {
        line("Route refresh");
    }
    if any(|c| c.ext_next_hop) {
        line("Extended next hop");
        list("IPv6 nexthop:", |c| c.ext_next_hop);
    }
    if caps.ext_messages {
        line("Extended message");
    }
    if any(|c| c.labels > 0) {
        line("Multiple labels");
        let of = |c: &AfCaps| format!(" {} {}", family_name(c.afi), c.labels);
        let limits: String = caps.families.iter().filter(|c| c.labels > 0).map(of).collect();
        cli_msg!(cli, -1006, "        RX limits:{limits}");
    }
    if caps.gr_aware {
        line("Graceful restart");
    }
    if any(|c| c.gr_able) {
        cli_msg!(cli, -1006, "        Restart time: {}", caps.gr_time);
        if caps.gr_flags & GRF_RESTART != 0 {
            line("  Restart recovery");
        }
        list("AF supported:", |c| c.gr_able);
        list("AF preserved:", |c| c.gr_flags & GRF_FORWARDING != 0);
    }
    if caps.as4.is_some() {
        line("4-octet AS numbers");
    }
    if any(|c| c.add_path.is_some()) {
        line("ADD-PATH");
        list("RX:", |c| c.add_path.rx);
        list("TX:", |c| c.add_path.tx);
    }
    if caps.enhanced_refresh {
        line("Enhanced refresh");
    }
    if caps.llgr_aware {
        line("Long-lived graceful restart");
    }
    if any(|c| c.llgr_able) {
        let time = caps.families.iter().map(|c| c.llgr_time).max().unwrap_or(0);
        cli_msg!(cli, -1006, "        LL stale time: {time}");
        list("AF supported:", |c| c.llgr_able && c.llgr_time > 0);
        list("AF preserved:", |c| c.llgr_flags & GRF_FORWARDING != 0);
    }
    if let Some(host) = &caps.hostname {
        let domain = caps.domain.as_ref().map_or(String::new(), |d| format!(".{d}"));
        cli_msg!(cli, -1006, "      Hostname: {host}{domain}");
    }
    if let Some(role) = caps.role {
        cli_msg!(cli, -1006, "      Role: {}", role_name(role));
    }
}
