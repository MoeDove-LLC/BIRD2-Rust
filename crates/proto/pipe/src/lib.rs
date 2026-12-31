//! Protocol `pipe`: exchange of routes between two tables (`proto/pipe`).
//!
//! A pipe has two channels, `pri` connected to the primary table and `sec`
//! connected to the peer table. A route exported to one of them is imported from
//! the other one. The user sees a single channel from the point of view of the
//! primary table, whose filters are both applied during export: `export` in the
//! channel `pri` and `import` in the channel `sec`. Limits are applied during
//! import.
//!
//! Routes keep their source, so all copies of a route are known to be the same.
//! The core uses that to refuse routes which would return to some table they came
//! from.

use bird_core::prelude::*;

/// Class to be registered in the core.
pub static PIPE: ProtoClass = ProtoClass {
    name: "Pipe",
    template: "pipe",
    id: ProtoClassId::Pipe,
    preference: 0,
    // There are no blocks of channels.
    channel_mask: &[],
    start_keywords: &["pipe"],
    attrs: &[],
    parse_start,
    parse_item,
    postconfig,
    init: |core, pid, cf| Box::new(Pipe::new(core, pid, cf)),
    rte: RteHooks {
        better: None,
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
        route_info: None,
        attr_text: None,
    },
    commands: &[],
    parse_global: None,
    with_copy: Some(|core, id, f| {
        if let [pri, sec] = core.protos[id].channels[..] {
            f(&mut Pipe { id, pri, sec }, core)
        }
    }),
};

#[derive(Clone)]
struct PipeConfig {
    /// Options as seen by the user, whose network type has no meaning.
    channel: ChannelConfig,
    peer: Option<Rc<TableConfig>>,
}

fn parse_start(p: &mut Parser<'_>, cf: &mut ProtoConfig, _: &str) -> CfResult {
    let channel =
        ChannelConfig { out_filter: FilterRef::Accept, ..p.channel_basic(cf, "main", NetType::Ip4) };
    cf.spec = Box::new(PipeConfig { channel, peer: None });
    Ok(())
}

fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<PipeConfig>();
    if p.eat_kws(&["peer", "table"])? {
        c.peer = Some(p.rtable()?);
        return Ok(true);
    }
    let is_preference = p.at_kw("preference");
    // Common options go first, `debug` has the meaning of a protocol option here.
    if p.at_kw("debug") || !p.channel_item_basic(&mut c.channel, None)? {
        return Ok(false);
    }
    if is_preference {
        p.warn("Option 'preference' has no effect in the pipe protocol, routes keep their preference");
    }
    Ok(true)
}

fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    let PipeConfig { channel: c, peer } = cf.spec::<PipeConfig>().clone();
    let Some(primary) = c.table.clone() else { return p.err("Primary routing table not specified") };
    let Some(peer) = peer else { return p.err("Secondary routing table not specified") };
    if Rc::ptr_eq(&primary, &peer) {
        return p.err("Primary table and peer table must be different");
    }
    if primary.addr_type != peer.addr_type {
        return p.err("Primary table and peer table must have the same type");
    }
    if c.rx_limit.action != LimitAction::None {
        return p.err("Pipe protocol does not support receive limits");
    }
    if c.in_keep_filtered {
        return p.err("Pipe protocol prohibits keeping filtered routes");
    }

    let base = ChannelConfig {
        net_type: primary.addr_type,
        in_filter: FilterRef::Accept,
        out_limit: Limit::default(),
        ra_mode: RaMode::Any,
        preference: 0,
        debug: cf.debug,
        ..c.clone()
    };
    let pri = ChannelConfig { name: "pri".into(), ..base.clone() };
    let sec = ChannelConfig {
        name: "sec".into(),
        table: Some(peer),
        out_filter: c.in_filter,
        in_limit: c.out_limit,
        // Damping is an option of import to the primary table.
        damping: None,
        ..base
    };
    cf.channels = vec![Rc::new(pri), Rc::new(sec)];
    Ok(())
}

struct Pipe {
    id: ProtoId,
    pri: ChannelId,
    sec: ChannelId,
}

impl Pipe {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Pipe {
        let [pri, sec] = [0, 1].map(|i| {
            let ch = core.proto_add_channel(id, &cf.channels[i]);
            core.channels[ch].reloadable = true;
            ch
        });
        // Both channels are equal, even those of MPLS tables.
        core.protos[id].mpls_channel = None;
        core.protos[id].wants = Wants::ROUTES;
        Pipe { id, pri, sec }
    }
    fn other(&self, ch: ChannelId) -> ChannelId {
        if ch == self.pri {
            self.sec
        } else {
            self.pri
        }
    }

    /// The user knows import and export of a single channel. A route going through
    /// is exported to the pipe by one channel, where it is filtered, and imported
    /// by the other one. Irrelevant steps are left out.
    fn show_stats(&self, core: &Core, cli: &CliRef) {
        let [s1, s2] = [self.pri, self.sec].map(|ch| &core.channels[ch].stats);
        cli_msg!(cli, -1006, "  Routes:         {} imported, {} exported", s1.imp_routes, s2.imp_routes);
        cli_msg!(
            cli,
            -1006,
            "  Route change stats:     received   rejected   filtered    ignored   accepted"
        );
        for (name, from, to) in [("Import", s2, s1), ("Export", s1, s2)] {
            cli_msg!(
                cli,
                -1006,
                "    {:<20}{:>10} {:>10} {:>10} {:>10} {:>10}",
                format!("{name} updates:"),
                from.exp_updates_received,
                from.exp_updates_rejected + to.imp_updates_invalid,
                from.exp_updates_filtered,
                to.imp_updates_ignored,
                to.imp_updates_accepted
            );
            cli_msg!(
                cli,
                -1006,
                "    {:<20}{:>10} {:>10}        --- {:>10} {:>10}",
                format!("{name} withdraws:"),
                from.exp_withdraws_received,
                to.imp_withdraws_invalid,
                to.imp_withdraws_ignored,
                to.imp_withdraws_accepted
            );
        }
    }
}

fn feed_state(c: &Channel) -> &'static str {
    match c.export_state {
        ExportState::Down => "down",
        ExportState::Feeding => "feed",
        ExportState::Ready => "up",
    }
}

impl Proto for Pipe {
    proto_common!();

    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let (id, mut channels) = (self.id, [self.pri, self.sec].into_iter().zip(&new.channels));
        channels.all(|(c, cf)| core.proto_configure_channel(self, id, &mut Some(c), Some(cf)))
    }

    fn preexport(&mut self, core: &mut Core, _: ChannelId, _: &NetAddr, r: &Rte) -> PreExport {
        // Routes imported by this pipe do not return.
        if r.sender_proto(core) == self.id {
            PreExport::Reject
        } else {
            PreExport::Process
        }
    }
    fn rt_notify(
        &mut self,
        core: &mut Core,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
    ) {
        let Some(src) = new.or(old).map(|r| r.src.clone()) else { return };
        // Next hops are copied as resolved now. A change of the hostentry causes an update of the
        // original route. The copy keeps the entry, so that it does not resolve itself. A next hop
        // chosen by the filter of the pipe is known only there.
        let copy = new.map(|r| {
            let flags = r.flags & RteFlags::WATCHED;
            Rte { flags, ..Rte::new(r.attrs.clone(), &src) }
        });
        core.rte_update_later(self.other(ch), n.clone(), copy, src);
    }
    /// Routes come again after a change of the filter, which is a part of export
    /// here. The other channel must not take that for flaps.
    fn feed_begin(&mut self, core: &mut Core, ch: ChannelId, _initial: bool) {
        core.damping_refresh(self.other(ch));
    }
    /// The pipe has no routes of its own, the peer has to export them again.
    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {
        core.channel_request_feeding(self.other(ch));
    }

    fn get_status(&self, core: &Core) -> String {
        let [pri, sec] = [self.pri, self.sec].map(|ch| &core.tables[core.channels[ch].table].name);
        format!("{pri} <=> {sec}")
    }
    fn show_proto_info(&self, core: &Core, cli: &CliRef) {
        let (pri, sec) = (&core.channels[self.pri], &core.channels[self.sec]);
        cli_msg!(cli, -1006, "  Channel main");
        cli_msg!(cli, -1006, "    Table:          {}", core.tables[pri.table].name);
        cli_msg!(cli, -1006, "    Peer table:     {}", core.tables[sec.table].name);
        cli_msg!(cli, -1006, "    Import state:   {}", feed_state(sec));
        cli_msg!(cli, -1006, "    Export state:   {}", feed_state(pri));
        cli_msg!(cli, -1006, "    Import filter:  {}", sec.out_filter.name());
        cli_msg!(cli, -1006, "    Export filter:  {}", pri.out_filter.name());
        pri.in_limit.show(cli, "Import limit:");
        sec.in_limit.show(cli, "Export limit:");
        if core.protos[self.id].state != PState::Down {
            self.show_stats(core, cli);
        }
        core.damping_show_info(cli, self.pri);
    }
}
