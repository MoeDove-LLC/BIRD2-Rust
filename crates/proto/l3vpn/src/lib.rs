//! Protocol `l3vpn`: BGP/MPLS IP virtual private networks (RFC 4364,
//! `proto/l3vpn`).
//!
//! The protocol connects a table of a VRF with a table of VPN routes, which is
//! shared by all VRFs and distributed by BGP. A route of the VRF is *exported* to the
//! VPN table under the route distinguisher of the instance with its export targets.
//! Routes of the VPN table having some of the import targets are *imported* to the
//! VRF, whatever their distinguisher is; it identifies their source there.
//!
//! Labels are assigned by the MPLS channel when routes get to the VPN table.

mod config;
mod select;

use bird_core::mpls::LabelPolicy;
use bird_core::prelude::*;
use bird_core::sets;
use bird_proto_bgp::attrs::EA_PREFIX_SID;
use bird_proto_bgp::prefix_sid::is_srv6_service;
use bird_vpn::*;
use config::{is_origin, L3vpnConfig};

/// Class to be registered in the core.
pub static L3VPN: ProtoClass = ProtoClass {
    name: "L3VPN",
    template: "l3vpn",
    id: ProtoClassId::L3vpn,
    preference: 0,
    channel_mask: &[NetType::Ip4, NetType::Ip6, NetType::Vpn4, NetType::Vpn6, NetType::Mpls],
    start_keywords: &["l3vpn"],
    attrs: &[],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(L3vpnConfig::default());
        Ok(())
    },
    parse_item: config::parse_item,
    postconfig: config::postconfig,
    init: |core, pid, cf| Box::new(L3vpn::new(core, pid, cf)),
    rte: RteHooks {
        recalculate: Some(Recalculate::Order(select::order)),
        route_info: Some(|_, r, out| out.push_str(&format_metric(r))),
        ..RteHooks::EMPTY
    },
    commands: &[],
    parse_global: None,
    with_copy: None,
};

/// Order in which channels are created and shown, without the MPLS one.
const TYPES: [NetType; 4] = [NetType::Ip4, NetType::Ip6, NetType::Vpn4, NetType::Vpn6];

/// Position of the channel on the other side in [`TYPES`].
fn opposite(ty: NetType) -> Option<usize> {
    match ty {
        NetType::Ip4 => Some(2),
        NetType::Ip6 => Some(3),
        NetType::Vpn4 => Some(0),
        NetType::Vpn6 => Some(1),
        _ => None,
    }
}

struct L3vpn {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    /// Channels by [`TYPES`].
    channels: [Option<ChannelId>; 4],
    rd: Rd,
    /// Copy of the option. A VPN route is compared with those of all instances, of which there
    /// may be hundreds.
    import_target: Option<Targets>,
    /// Communities attached to exported routes.
    export_targets: Vec<u64>,
    /// The last conversion of attributes: the channel, what was converted and the result. Many
    /// routes in a row usually have the same attributes.
    recent: Option<(ChannelId, Rc<Rta>, Rc<Rta>)>,
}

impl L3vpn {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> L3vpn {
        let mut add = |c: &Rc<ChannelConfig>| {
            let ch = core.proto_add_channel(id, c);
            core.channels[ch].reloadable = true;
            core.channels[ch].rt.hears_unresolved = core.channels[ch].net_type.is_vpn();
            ch
        };
        let channels = TYPES.map(|ty| cf.channel(ty).map(&mut add));
        cf.mpls_channel().map(&mut add);
        core.protos[id].wants = Wants::ROUTES;
        core.protos[id].rejects_own = true;
        L3vpn {
            id,
            cf: cf.clone(),
            channels,
            rd: Rd::NONE,
            import_target: None,
            export_targets: vec![],
            recent: None,
        }
    }
    fn config(&self) -> &L3vpnConfig {
        self.cf.spec()
    }
    /// The opposite network and the RD identifying its source, if importing.
    fn peer_network(&self, n: &NetAddr) -> Option<(NetAddr, Option<Rd>)> {
        let rd = self.rd;
        Some(match *n {
            NetAddr::Ip4 { prefix, pxlen } => (NetAddr::Vpn4 { rd, prefix, pxlen }, None),
            NetAddr::Ip6 { prefix, pxlen } => (NetAddr::vpn6(rd, prefix, pxlen), None),
            NetAddr::Vpn4 { rd, prefix, pxlen } => (NetAddr::Ip4 { prefix, pxlen }, Some(rd)),
            NetAddr::Vpn6(ref n) => (NetAddr::ip6(n.prefix, n.pxlen), Some(n.rd)),
            _ => return None,
        })
    }
    fn translate(&self, core: &mut Core, n: &NetAddr) -> Option<(NetAddr, Rc<RteSrc>, Direction)> {
        let (n, from) = self.peer_network(n)?;
        Some(match from {
            Some(rd) => (n, core.rt_get_source(self.id, rd.0), Direction::Import),
            None => (n, core.protos[self.id].main_source.clone()?, Direction::Export),
        })
    }
    /// The same as [`L3vpn::convert`], interned.
    fn converted(&mut self, core: &mut Core, old: &Rc<Rta>, dst: ChannelId, dir: Direction) -> Rc<Rta> {
        if let Some((ch, from, new)) = &self.recent {
            if *ch == dst && Rc::ptr_eq(from, old) {
                return new.clone();
            }
        }
        let new = self.convert(core, old, dst, dir);
        let new = core.rta_lookup(new.into());
        // The result for next hops without an address depends on present flags of an interface.
        if old.nh.iter().all(|nh| !nh.gw.is_zero()) {
            self.recent = Some((dst, old.clone(), new.clone()));
        }
        new
    }
    /// Attributes of a route on the other side.
    fn convert(&self, core: &Core, old: &Rta, dst: ChannelId, dir: Direction) -> Rta {
        let mut a = Rta {
            eattrs: old.eattrs.clone(),
            pref: core.channels[dst].preference,
            nh: old.nh.clone(),
            hostentry: old.hostentry.clone(),
            resolution_failed: old.resolution_failed,
            ..Rta::new(Rts::L3vpn, Scope::Universe, old.dest)
        };
        // New labels may be assigned, and next hops of BGP are not valid in another
        // VRF. The same is true for SIDs.
        for id in [EA_MPLS_LABEL, EA_MPLS_POLICY, EA_BGP_NEXT_HOP, EA_PREFIX_SID, EA_BGP_MPLS_LABEL_STACK] {
            a.eattrs.remove(id);
        }
        match dir {
            Direction::Export => self.finish_export(core, &mut a),
            _ => {
                a.igp_metric = old.igp_metric;
                // The VPN table may also serve as a transparent reflector.
                if let Some(he) = &old.hostentry {
                    he.check_mpls_transport(&mut a);
                }
                if a.resolution_failed {
                    a.protect_vpn();
                }
            }
        }
        a
    }
    fn finish_export(&self, core: &Core, a: &mut Rta) {
        let slot = &core.protos[self.id];
        let mpls = slot.mpls_channel.and_then(|ch| core.channels[ch].mpls);
        let policy = mpls.map_or(LabelPolicy::None, |m| m.label_policy);
        a.eattrs.set_int(EA_MPLS_POLICY, 0, EaType::Int, policy as u32);

        let old = a.eattrs.get_data(EA_BGP_EXT_COMMUNITY).cloned();
        let old = old.as_deref().unwrap_or_default();
        let mut communities = replace_targets(old, &self.export_targets);
        if let Some(origin) = self.config().route_origin {
            // It belongs to the site which the route comes from.
            if !sets::iter(old).any(is_origin) {
                communities = sets::add(&communities, origin);
            }
        }
        let flags = BAF_OPTIONAL | BAF_TRANSITIVE;
        a.eattrs.set(Eattr::new(EA_BGP_EXT_COMMUNITY, flags, EaType::EcSet, EaVal::from(communities)));

        // Packets to destinations impossible in MPLS are routed by the VRF.
        if let Some(vrf) = slot.vrf.clone().filter(|_| !is_mpls_nexthop(a)) {
            a.clear_resolution();
            a.dest = Rtd::Unicast;
            a.nh.clear();
            a.nh.push(Nexthop { iface: Some(vrf), ..Nexthop::default() });
        }
    }

    fn refeed(&self, core: &mut Core, types: &[NetType]) {
        for ty in types {
            // Routes imported from one side are exported to the other one.
            if let Some(ch) = opposite(*ty).and_then(|i| self.channels[i]) {
                core.channel_request_feeding(ch);
            }
        }
    }
    /// Tell VPN tables which routes are imported. They are exported to us again.
    fn want_targets(&self, core: &mut Core) {
        for ch in self.channels[2..].iter().flatten() {
            core.channel_want_targets(*ch, Targets::wanted(self.import_target.as_ref()));
        }
    }
    fn setup_mpls(&self, core: &mut Core) {
        core.proto_setup_mpls_map(self.id, Rts::L3vpn);
        let slot = &mut core.protos[self.id];
        if let Some(m) = &mut slot.mpls_map {
            m.vrf_iface = slot.vrf.clone();
        }
    }
}

/// Can the last router forward a packet with a label to these next hops
/// (`mpls_valid_nexthop`)? It has no address to ask for by ARP.
fn is_mpls_nexthop(a: &Rta) -> bool {
    let is_direct =
        |nh: &Nexthop| nh.gw.is_zero() && nh.iface.as_ref().is_none_or(|i| i.has(IfFlags::MULTIACCESS));
    a.dest == Rtd::Unicast && !a.nh.iter().any(is_direct)
}

impl Proto for L3vpn {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        self.rd = core.proto_rd(&self.cf);
        if self.rd.is_zero() {
            log_err!("{}: No free route distinguisher", core.protos[self.id].name);
            return PState::Down;
        }
        self.import_target = self.config().import_target.clone();
        self.export_targets = self.config().export_target.as_ref().map_or(vec![], Targets::exported);
        self.want_targets(core);
        self.setup_mpls(core);
        let slot = &core.protos[self.id];
        let policy = slot.mpls_channel.and_then(|ch| core.channels[ch].mpls).map(|m| m.label_policy);
        if policy == Some(LabelPolicy::Vrf) && slot.vrf.is_none() {
            log_warn!("{}: Label policy vrf without a VRF, VPN routes have no label", slot.name);
        }
        PState::Up
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        core.proto_shutdown_mpls_map(self.id);
        self.recent = None;
        PState::Down
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        if self.config().rd != new.spec::<L3vpnConfig>().rd {
            return false;
        }
        let id = self.id;
        self.recent = None;
        for (i, ty) in TYPES.into_iter().enumerate() {
            let mut ch = self.channels[i];
            if !core.proto_configure_channel(self, id, &mut ch, new.channel(ty)) {
                return false;
            }
            self.channels[i] = ch;
        }
        if !core.proto_configure_channels(self, id, new) {
            return false;
        }
        let old = std::mem::replace(&mut self.cf, new.clone());
        let (old, new) = (old.spec::<L3vpnConfig>(), new.spec::<L3vpnConfig>());
        self.setup_mpls(core);
        if old.import_target != new.import_target {
            trace!(core, self.id, D_EVENTS, "Import target changed");
            self.import_target = new.import_target.clone();
            self.want_targets(core);
        }
        let export_changed = old.export_target != new.export_target;
        if export_changed {
            trace!(core, self.id, D_EVENTS, "Export target changed");
            self.export_targets = new.export_target.as_ref().map_or(vec![], Targets::exported);
        }
        if export_changed || old.route_origin != new.route_origin {
            self.refeed(core, &[NetType::Vpn4, NetType::Vpn6]);
        }
        true
    }

    fn is_unwanted(&self, ch: ChannelId, _: &NetAddr, r: &Rte) -> bool {
        let is_imported = || {
            // Old paths may still be draining after the VPN tables were split.
            if matches!(r.src.bgp_family(), Some((_, 129))) {
                return false;
            }
            let communities = r.attrs.eattrs.get_data(EA_BGP_EXT_COMMUNITY);
            self.import_target.as_ref().is_some_and(|t| t.matches(communities.map_or(&[], |c| c)))
                // Packets can be sent with labels only.
                && !is_srv6_service(&r.attrs.eattrs)
        };
        let is_accepted = match self.channels.iter().position(|c| *c == Some(ch)).map(|i| TYPES[i]) {
            Some(ty) if ty.is_ip() => true,
            Some(_) => is_imported(),
            None => false,
        };
        // Our own routes are not returned.
        !is_accepted || self.channels.iter().flatten().any(|ch| r.sender == *ch)
    }
    fn preexport(&mut self, _: &mut Core, ch: ChannelId, n: &NetAddr, r: &Rte) -> PreExport {
        if self.is_unwanted(ch, n, r) {
            PreExport::Reject
        } else {
            PreExport::Process
        }
    }
    fn postexport(&mut self, _: &Core, _: ChannelId, n: &NetAddr, r: &Rte, _: bool) -> bool {
        // A failed site lookup cannot supply a service label. The export
        // filter may have chosen another next hop. Failed VPN imports still
        // need local protection in the VRF.
        !n.net_type().is_ip() || !r.attrs.resolution_failed
    }
    fn feed_destination(&self, core: &Core, ch: ChannelId) -> Option<ChannelId> {
        self.channels[opposite(core.channels[ch].net_type)?]
    }
    fn imported_at(&self, core: &Core, dst: ChannelId, n: &NetAddr, _: &Rte) -> bool {
        let Some((n, from)) = self.peer_network(n) else { return false };
        let src = match from {
            Some(rd) => core.rt_find_source(self.id, rd.0),
            None => core.protos[self.id].main_source.clone(),
        };
        src.is_some_and(|src| core.channel_imported(dst, &n, &src))
    }
    fn rt_notify(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, new: Option<&Rte>, _: Option<&Rte>) {
        let Some(dst) = self.feed_destination(core, ch) else { return };
        let Some((n, src, dir)) = self.translate(core, n) else { return };
        let new = new.map(|r| {
            let mut route = Rte::new(self.converted(core, &r.attrs, dst, dir), &src);
            if dir == Direction::Import && r.is_unresolved() {
                route.protect_vpn();
            }
            route
        });
        core.rte_update_later(dst, n, new, src);
    }
    /// Routes imported by a channel are exported by the opposite one. They come
    /// again after changes of the configuration, which are not flaps.
    fn feed_begin(&mut self, core: &mut Core, ch: ChannelId, _initial: bool) {
        if let Some(dst) = self.feed_destination(core, ch) {
            core.damping_refresh(dst);
        }
    }
    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {
        match core.channels[ch].net_type {
            // Labels are assigned to all VPN routes again.
            NetType::Mpls => self.refeed(core, &[NetType::Vpn4, NetType::Vpn6]),
            ty => self.refeed(core, &[ty]),
        }
    }

    fn show_proto_info(&self, core: &Core, cli: &CliRef) {
        if self.config().rd == RdOption::Auto && !self.rd.is_zero() {
            cli_msg!(cli, -1006, "  Route distinguisher: {}", self.rd);
        }
        core.show_channels(cli, self.id);
    }
}
