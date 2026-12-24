//! Protocol `radv`: IPv6 router advertisements (`proto/radv`).
//!
//! On each configured interface, the protocol sends advertisements with prefixes
//! of the interface and with options from the configuration, both regularly and
//! as answers to solicitations. Routes exported to the protocol may be advertised
//! too. A chosen route, the trigger, may switch the router between active and
//! suppressed state.
//!
//! With `router discovery`, other routers which are heard on an interface are
//! imported to a table of neighbors.
//!
//! Supported standards: RFC 4861 (router advertisements), RFC 4191 (preferences
//! and routes), RFC 8106 (DNS options), RFC 9762 (preference of prefix
//! delegation).

mod config;
mod iface;
mod packet;
mod prefixes;
mod routers;
mod show;
#[cfg(test)]
mod tests;

use bird_core::arena::Arena;
use bird_core::log::{log_rl_msg, Level, RateLimit};
use bird_core::prelude::*;
use config::{Preference, RadvConfig};
use iface::{Event, IfaceId, RadvIface};
use routers::Router;
use std::collections::BTreeMap;

const EA_PREFERENCE: EaCode = ea_code(ProtoClassId::Radv, 0);
const EA_LIFETIME: EaCode = ea_code(ProtoClassId::Radv, 1);

/// Class to be registered in the core.
pub static RADV: ProtoClass = ProtoClass {
    name: "RAdv",
    template: "radv",
    id: ProtoClassId::Radv,
    preference: 0,
    channel_mask: &[NetType::Ip6, NetType::Neighbor],
    start_keywords: &["radv"],
    keywords: config::KEYWORDS,
    attrs: &[
        AttrDef::new("ra_preference", EaType::Int, Ty::EnumRaPreference, EA_PREFERENCE),
        AttrDef::new("ra_lifetime", EaType::Int, Ty::Int, EA_LIFETIME),
    ],
    parse_start: |_, cf, _| {
        cf.net_type = Some(NetType::Ip6);
        cf.spec = Box::new(RadvConfig::default());
        Ok(())
    },
    parse_item: config::parse_item,
    postconfig: config::postconfig,
    init: |core, pid, cf| Box::new(Radv::new(core, pid, cf)),
    rte: RteHooks {
        better: None,
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
        route_info: None,
        attr_text: Some(attr_text),
    },
    commands: show::COMMANDS,
    parse_global: None,
};

/// `radv_get_attr`
fn attr_text(_: &Core, a: &Eattr) -> AttrText {
    match a.id {
        EA_PREFERENCE => {
            let name = Preference::from_attr(a.val.int()).map_or("??", Preference::name);
            AttrText::Full(format!("preference: {name}"))
        }
        EA_LIFETIME => AttrText::Name("lifetime".into()),
        _ => AttrText::Unknown,
    }
}

/// More specific route to be advertised (`struct radv_route`). It has no next hop,
/// as it always leads to this router.
#[derive(Clone, Debug)]
struct Route {
    attrs: RouteAttrs,
    /// Withdrawn routes are advertised with zero lifetime for a while.
    valid: bool,
    /// Time of the last change.
    changed: Btime,
}
/// Values from attributes; options of the interface are used without them.
#[derive(Clone, Copy, PartialEq, Debug)]
struct RouteAttrs {
    preference: Option<Preference>,
    lifetime: Option<u32>,
}

/// `struct radv_proto`
struct Radv {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    ifaces: Arena<RadvIface>,
    /// Interfaces in the order of their creation.
    iface_order: Vec<IfaceId>,
    /// The trigger is present, or there is none.
    active: bool,
    routes: BTreeMap<NetAddr, Route>,
    /// Time when some withdrawn route may be forgotten.
    prune_time: Btime,
    /// Reports changes of many routes to interfaces at once.
    routes_event: EventId,

    /// Channel for discovered routers.
    neighbor_channel: Option<ChannelId>,
    routers: BTreeMap<NetAddr, Router>,
    routers_timer: TimerId,

    log_packets: RateLimit,
    log_options: RateLimit,
}

impl Radv {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Radv {
        if let Some(c) = cf.main_channel() {
            core.proto_add_channel(id, c);
        }
        let neighbor_channel = cf.channel(NetType::Neighbor).map(|c| core.proto_add_channel(id, c));
        if let Some(ch) = neighbor_channel {
            core.channels[ch].reloadable = true;
        }
        core.protos[id].wants = Wants::ROUTES | Wants::IFACES | Wants::ADDRS;
        Radv {
            id,
            cf: cf.clone(),
            ifaces: Arena::new(),
            iface_order: vec![],
            active: false,
            routes: BTreeMap::new(),
            prune_time: Btime::INFINITY,
            routes_event: EventId::NONE,
            neighbor_channel,
            routers: BTreeMap::new(),
            routers_timer: TimerId::NONE,
            log_packets: RateLimit::log_default(),
            log_options: RateLimit::log_default(),
        }
    }
    fn conf(&self) -> &RadvConfig {
        self.cf.spec()
    }
    fn name<'a>(&self, core: &'a Core) -> &'a Rc<str> {
        &core.protos[self.id].name
    }
    /// Message about a received packet.
    fn log_packet(&mut self, core: &Core, args: std::fmt::Arguments<'_>) {
        let name = &core.protos[self.id].name;
        log_rl_msg(&mut self.log_packets, Level::Remote, format_args!("{name}: {args}"));
    }

    // Exported routes

    fn is_trigger(&self, n: &NetAddr) -> bool {
        self.conf().trigger.as_ref() == Some(n)
    }
    fn set_active(&mut self, core: &mut Core, active: bool) {
        if std::mem::replace(&mut self.active, active) != active {
            trace!(core, self.id, D_EVENTS, "{}", if active { "Triggered" } else { "Suppressed" });
            self.notify_all(core, Event::Change);
        }
    }
    /// `radv_check_active`; the new configuration is set already.
    fn is_trigger_present(&mut self, core: &mut Core) -> bool {
        let cf = self.cf.clone();
        let Some(trigger) = &cf.spec::<RadvConfig>().trigger else { return true };
        let Some(ch) = core.protos[self.id].main_channel else { return false };
        let c = &core.channels[ch];
        let (table, filter) = (c.table, c.out_filter.clone());
        core.rt_examine(self, table, trigger, ch, &filter)
    }
    /// New or changed route.
    fn update_route(&mut self, core: &mut Core, n: &NetAddr, new: &Rte) {
        let attr = |id| new.attrs.eattrs.find(id).map(|a| a.val.int());
        let mut attrs = RouteAttrs {
            preference: attr(EA_PREFERENCE).and_then(Preference::from_attr),
            lifetime: attr(EA_LIFETIME),
        };
        if let Some(p) = attr(EA_PREFERENCE).filter(|_| attrs.preference.is_none()) {
            log_warn!("{}: Invalid ra_preference value {p} on route {n}", self.name(core));
            attrs = RouteAttrs { preference: Some(Preference::Medium), lifetime: Some(0) };
        }
        if self.routes.get(n).is_some_and(|r| r.valid && r.attrs == attrs) {
            return;
        }
        self.routes.insert(n.clone(), Route { attrs, valid: true, changed: core.now() });
        core.event_schedule(self.routes_event);
    }
    fn withdraw_route(&mut self, core: &mut Core, n: &NetAddr) {
        let now = core.now();
        let Some(r) = self.routes.get_mut(n).filter(|r| r.valid) else { return };
        (r.valid, r.changed) = (false, now);
        self.prune_time = self.prune_time.min(now + self.conf().max_route_linger());
        core.event_schedule(self.routes_event);
    }
    /// Remove routes which were advertised as withdrawn long enough
    /// (`radv_prune_routes`).
    fn prune_routes(&mut self, now: Btime) {
        if now < self.prune_time {
            return;
        }
        let linger = self.conf().max_route_linger();
        let mut next = Btime::INFINITY;
        self.routes.retain(|_, r| {
            let expires = r.changed + linger;
            if !r.valid && expires > now {
                next = next.min(expires);
            }
            r.valid || expires > now
        });
        self.prune_time = next;
    }
    /// Consequences of a new configuration for routes which were exported before.
    fn reconfigure_routes(&mut self, core: &mut Core, old: &RadvConfig) {
        let cf = self.cf.clone();
        let new = cf.spec::<RadvConfig>();
        if !new.propagate_routes {
            let list: Vec<_> = self.routes.iter().filter(|r| r.1.valid).map(|r| r.0.clone()).collect();
            list.iter().for_each(|n| self.withdraw_route(core, n));
        } else if let Some(t) = &new.trigger {
            self.withdraw_route(core, t);
        }
        // Routes refused before may be accepted now. That applies to a trigger too:
        // its removal would not be announced if the route was not exported.
        let has_started = new.propagate_routes && !old.propagate_routes;
        if has_started || old.trigger != new.trigger {
            if let Some(ch) = core.protos[self.id].main_channel {
                core.channel_request_feeding(ch);
            }
        }
        self.prune_time = Btime::ZERO;
    }
}

impl Proto for Radv {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        let (pid, owner) = (self.id, Owner::Proto(self.id));
        self.active = self.conf().trigger.is_none();
        self.prune_time = Btime::INFINITY;
        self.routes_event =
            core.event_new(owner, proto_hook(pid, |p: &mut Radv, core| p.notify_all(core, Event::Change)));
        self.routers_timer = core.timer_new(
            owner,
            Btime::ZERO,
            Btime::ZERO,
            proto_hook(pid, |p: &mut Radv, core| p.expire_routers(core)),
        );
        PState::Up
    }

    /// `radv_shutdown`
    fn shutdown(&mut self, core: &mut Core) -> PState {
        for id in self.iface_order.clone() {
            self.stop_advertising(core, id);
        }
        PState::Down
    }
    fn cleanup(&mut self, _: &mut Core) {
        self.ifaces = Arena::new();
        self.iface_order.clear();
        self.routes.clear();
        self.routers.clear();
    }

    /// `radv_reconfigure`
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let (id, mut neighbor_channel) = (self.id, self.neighbor_channel);
        if !core.proto_configure_channels(self, id, new)
            || !core.proto_configure_channel(self, id, &mut neighbor_channel, new.channel(NetType::Neighbor))
        {
            return false;
        }
        let old = std::mem::replace(&mut self.cf, new.clone());
        self.active = self.is_trigger_present(core);
        self.reconfigure_routes(core, old.spec());
        self.reconfigure_ifaces(core);
        true
    }

    fn if_notify(&mut self, core: &mut Core, change: IfChange, i: &Rc<Iface>) {
        self.iface_changed(core, change, i);
    }
    fn ifa_notify(&mut self, core: &mut Core, _: IfChange, a: &Rc<Ifa>) {
        if a.has(IfFlags::IA_SECONDARY) || a.scope <= Scope::Link || a.ip.is_ip4() {
            return;
        }
        if let Some(id) = a.iface.upgrade().and_then(|i| self.find_iface(&i)) {
            self.notify(core, id, Event::Change);
        }
    }

    /// `radv_preexport`
    fn preexport(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, _: &mut Rte) -> PreExport {
        let is_main = core.protos[self.id].main_channel == Some(ch);
        if is_main && (self.conf().propagate_routes || self.is_trigger(n)) {
            PreExport::Process
        } else {
            PreExport::Drop
        }
    }
    /// `radv_rt_notify`
    fn rt_notify(&mut self, core: &mut Core, _: ChannelId, n: &NetAddr, new: Option<&Rte>, _: Option<&Rte>) {
        if self.is_trigger(n) {
            return self.set_active(core, new.is_some());
        }
        match new {
            Some(new) if self.conf().propagate_routes => self.update_route(core, n, new),
            Some(_) => {}
            None => self.withdraw_route(core, n),
        }
    }
    fn reload_routes(&mut self, core: &mut Core, _: ChannelId) {
        self.announce_routers(core);
    }

    fn get_status(&self, core: &Core) -> String {
        let is_up = core.protos[self.id].state == PState::Up;
        if is_up && !self.active {
            "Suppressed".into()
        } else {
            String::new()
        }
    }
}
