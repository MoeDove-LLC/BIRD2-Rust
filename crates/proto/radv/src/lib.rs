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
    rte: RteHooks { attr_text: Some(attr_text), ..RteHooks::EMPTY },
    commands: show::COMMANDS,
    parse_global: None,
    with_copy: None,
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

/// Values from attributes; options of the interface are used without them.
#[derive(Clone, Copy, PartialEq, Debug)]
struct RouteAttrs {
    preference: Option<Preference>,
    lifetime: Option<u32>,
}

impl RouteAttrs {
    fn resolve(&self, c: &config::IfaceConfig) -> (Preference, u32) {
        (self.preference.unwrap_or(c.route_preference), self.lifetime.unwrap_or(c.route_lifetime.secs))
    }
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
    routes: BTreeMap<NetAddr, RouteAttrs>,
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
    /// Only an exported route has a matching withdrawal. A route passing
    /// the filter may still have been refused at the export limit.
    fn is_trigger_present(&self, core: &Core) -> bool {
        let Some(trigger) = &self.conf().trigger else { return true };
        let Some(ch) = core.protos[self.id].main_channel else { return false };
        let c = &core.channels[ch];
        core.tables[c.table]
            .find_valid(trigger)
            .and_then(|net| net.best())
            .is_some_and(|r| c.export_map.test(r.id))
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
        if self.routes.get(n) == Some(&attrs) {
            return;
        }
        self.routes.insert(n.clone(), attrs);
        core.event_schedule(self.routes_event);
    }
    fn withdraw_route(&mut self, core: &mut Core, n: &NetAddr) {
        let Some(attrs) = self.routes.remove(n) else { return };
        for (_, i) in self.ifaces.iter_mut() {
            if !i.cf.options.routes.contains_key(n) {
                i.withdraw(n, attrs.resolve(&i.cf), core.now());
            }
        }
        core.event_schedule(self.routes_event);
    }
    /// Consequences of a new configuration for routes which were exported before.
    fn reconfigure_routes(&mut self, core: &mut Core, old: &RadvConfig) {
        let cf = self.cf.clone();
        let new = cf.spec::<RadvConfig>();
        // The header takes over when the default route is no longer an
        // option. A lingering zero-lifetime RIO would override that header
        // on every Type C host (RFC 4191 section 3.1).
        if !new.propagate_routes || new.trigger.as_ref().is_some_and(|t| t.pxlen() == 0) {
            let default = NetAddr::ip6(Ip6::default(), 0);
            self.routes.remove(&default);
            for (_, i) in self.ifaces.iter_mut() {
                i.forget_default();
            }
        }
        if !new.propagate_routes {
            while let Some(n) = self.routes.keys().next().cloned() {
                self.withdraw_route(core, &n);
            }
        } else if let Some(t) = &new.trigger {
            self.withdraw_route(core, t);
        }
        // Both enabling and disabling propagation change which routes
        // occupy export slots. A new trigger may need to be exported too.
        if old.propagate_routes != new.propagate_routes || old.trigger != new.trigger {
            if let Some(ch) = core.protos[self.id].main_channel {
                core.channel_request_feeding(ch);
            }
        }
    }
}

impl Proto for Radv {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        let (pid, owner) = (self.id, Owner::Proto(self.id));
        self.active = self.conf().trigger.is_none();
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
        if self.iface_order.is_empty() {
            PState::Down
        } else {
            PState::Stop
        }
    }
    fn cleanup(&mut self, _: &mut Core) {
        self.ifaces = Arena::new();
        self.iface_order.clear();
        self.routes.clear();
        self.routers.clear();
    }

    /// `radv_reconfigure`
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        // Only a running router can cancel an interface withdrawal. During
        // shutdown the last closing interface must take this instance down.
        if core.protos[self.id].state == PState::Stop {
            return false;
        }
        let (id, mut neighbor_channel) = (self.id, self.neighbor_channel);
        if !core.proto_configure_channels(self, id, new)
            || !core.proto_configure_channel(self, id, &mut neighbor_channel, new.channel(NetType::Neighbor))
        {
            return false;
        }
        self.neighbor_channel = neighbor_channel;
        if let Some(ch) = neighbor_channel {
            core.channels[ch].reloadable = true;
        }
        let old = std::mem::replace(&mut self.cf, new.clone());
        let old = old.spec::<RadvConfig>();
        let active = self.is_trigger_present(core);
        let cf = self.conf();
        let changed = active != self.active
            || cf.trigger != old.trigger
            || cf.propagate_routes != old.propagate_routes
            || cf.options != old.options;
        self.active = active;
        self.reconfigure_ifaces(core, changed);
        self.reconfigure_routes(core, old);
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
    fn preexport(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, _: &Rte) -> PreExport {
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
    fn feed_end(&mut self, core: &mut Core, ch: ChannelId) {
        if core.protos[self.id].main_channel == Some(ch) {
            self.resume_advertising(core);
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
