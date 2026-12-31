//! Babel, a distance vector protocol for wired and wireless networks
//! (`proto/babel`).
//!
//! The table has an [`Entry`](table::Entry) for every network. It contains
//! routes received from neighbors, from which the best one is announced to the
//! core, and independently the route which the core exports, which is advertised
//! to neighbors. Loops are prevented by feasibility: a route can be used only if
//! it is better than every one advertised by us before, or if its source has
//! increased its sequence number since then. When there is no such route, sources
//! are asked to do so.
//!
//! Messages are collected in queues of interfaces and one packet has as many of
//! them as possible. Updates are sent regularly and also after important changes.
//! Retractions and changes of the source have to be acknowledged by neighbors. A route is
//! not advertised to the link from which it has come if all routers there hear each other.
//!
//! Supported standards:
//!  - RFC 8966: The Babel Routing Protocol
//!  - RFC 8967: MAC Authentication for Babel
//!  - RFC 9079: Source-Specific Routing in Babel
//!  - RFC 9229: IPv4 Routes with an IPv6 Next Hop in Babel
//!  - RFC 9616: Delay-Based Metric Extension for Babel
//!
//! The optional extension for diversity of radio channels is ignored, as is an
//! update for a network of link-local addresses.

mod auth;
mod config;
mod iface;
mod neighbor;
mod packet;
mod receive;
mod send;
mod show;
mod table;
#[cfg(test)]
mod simulation;
#[cfg(test)]
mod tests;

use bird_core::arena::Arena;
use bird_core::attrs::EaList;
use bird_core::lib::ip::RouterId64;
use bird_core::log::{log_rl_msg, Level, RateLimit};
use bird_core::prelude::*;
use bird_core::sys::random::random_u32;
use config::{channel4, channel6, BabelConfig};
use iface::{BabelIface, IfaceId};
use neighbor::BabelNeighbor;
use packet::{Seqno, INFINITY};
use send::Changes;
use std::fmt::{Arguments, Write};
use table::{RouteKey, Tables};

const EA_METRIC: EaCode = ea_code(ProtoClassId::Babel, 0);
const EA_ROUTER_ID: EaCode = ea_code(ProtoClassId::Babel, 1);
const EA_SEQNO: EaCode = ea_code(ProtoClassId::Babel, 2);

/// Delay of actions caused by events, which are thus done together.
const KICK: Btime = Btime::millis(100);
/// The shortest interval between two checks of the table.
const CHECK_INTERVAL: Btime = Btime::secs(1);

/// Class to be registered in the core.
pub static BABEL: ProtoClass = ProtoClass {
    name: "Babel",
    template: "babel",
    id: ProtoClassId::Babel,
    preference: DEF_PREF_BABEL,
    channel_mask: &[NetType::Ip4, NetType::Ip6, NetType::Ip6Sadr],
    start_keywords: &["babel"],
    attrs: &[AttrDef::new("babel_metric", EaType::Int, Ty::Int, EA_METRIC)],
    parse_start: config::parse_start,
    parse_item: config::parse_item,
    postconfig: config::postconfig,
    init: |core, pid, cf| Box::new(Babel::new(core, pid, cf)),
    rte: RteHooks {
        better: Some(|_, _, new, old| metric(new) < metric(old)),
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: Some(metric),
        route_info: Some(route_info),
        attr_text: Some(attr_text),
    },
    commands: show::COMMANDS,
    parse_global: None,
    with_copy: None,
};

fn metric(r: &Rte) -> u32 {
    r.attrs.eattrs.get_int(EA_METRIC, INFINITY.into())
}
/// `babel_get_route_info`
fn route_info(_: &Core, r: &Rte, out: &mut String) {
    let router_id = RouterId64(router_id(&r.attrs.eattrs).unwrap_or(0));
    let _ = write!(out, " ({}/{}) [{router_id}]", r.attrs.pref, metric(r));
}
fn attr_text(_: &Core, a: &Eattr) -> AttrText {
    match a.id {
        EA_METRIC => AttrText::Full(format!("metric: {}", a.val.int())),
        EA_ROUTER_ID => {
            let id = a.val.data()[..].try_into().map_or(0, u64::from_ne_bytes);
            AttrText::Full(format!("router_id: {}", RouterId64(id)))
        }
        EA_SEQNO => AttrText::Hidden,
        _ => AttrText::Unknown,
    }
}
/// Router which originated a route received by Babel. The attribute has the
/// native byte order.
fn router_id(ea: &EaList) -> Option<u64> {
    ea.get_data(EA_ROUTER_ID)?[..].try_into().ok().map(u64::from_ne_bytes)
}

struct Babel {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    ip4: Option<ChannelId>,
    /// IPv6 or IPv6 SADR channel.
    ip6: Option<ChannelId>,
    tables: Tables,
    ifaces: Arena<BabelIface>,
    /// Interfaces in the order of their creation.
    iface_order: Vec<IfaceId>,
    neighbors: Arena<BabelNeighbor>,

    router_id: u64,
    /// The configured part of the router ID.
    configured_id: u32,
    /// Sequence number of our own networks.
    update_seqno: Seqno,
    /// Somebody asked for a higher number.
    increase_seqno: bool,

    timer: TimerId,
    /// Time of the next check of the table and neighbors, and of the last one.
    next_check: Btime,
    last_check: Btime,

    changes: Changes,
    log_pkt: RateLimit,
    /// Buffer for packets being created.
    buf: Vec<u8>,
    /// Changes for the core made by the running hook.
    updates: LaterUpdates,
    /// The last of them which was not a loss of a route, and its attributes.
    last_update: Option<(RouteKey, Rc<Rta>)>,
}

impl Babel {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Babel {
        let mut add = |ch: Option<&Rc<ChannelConfig>>| {
            let ch = core.proto_add_channel(id, ch?);
            core.channels[ch].reloadable = true;
            Some(ch)
        };
        let (ip4, ip6) = (add(channel4(cf)), add(channel6(cf)));
        core.protos[id].wants = Wants::ROUTES | Wants::IFACES;
        Babel {
            id,
            cf: cf.clone(),
            ip4,
            ip6,
            tables: Tables::default(),
            ifaces: Arena::new(),
            iface_order: vec![],
            neighbors: Arena::new(),
            router_id: 0,
            configured_id: 0,
            update_seqno: Seqno(1),
            increase_seqno: false,
            timer: TimerId::NONE,
            next_check: Btime::INFINITY,
            last_check: Btime::ZERO,
            changes: Changes::default(),
            log_pkt: RateLimit::log_default(),
            buf: vec![],
            updates: vec![],
            last_update: None,
        }
    }
    fn conf(&self) -> &BabelConfig {
        self.cf.spec()
    }
    fn name<'a>(&self, core: &'a Core) -> &'a Rc<str> {
        &core.protos[self.id].name
    }
    /// Are IPv6 networks source-specific?
    fn is_sadr(&self) -> bool {
        channel6(&self.cf).is_some_and(|c| c.net_type == NetType::Ip6Sadr)
    }

    /// Message about a received packet.
    fn log_packet(&mut self, core: &Core, level: Level, text: Arguments<'_>) {
        log_rl_msg(&mut self.log_pkt, level, format_args!("{}: {text}", core.protos[self.id].name));
    }

    /// Something has to be checked at the time or a while later.
    fn check_at(&mut self, core: &mut Core, when: Btime) {
        if when < self.next_check {
            self.next_check = when;
            core.timer_set(self.timer, when.max(self.last_check + CHECK_INTERVAL));
        }
    }
    /// `babel_timer`
    fn main_timer(&mut self, core: &mut Core) {
        let now = core.now();
        (self.last_check, self.next_check) = (now, Btime::INFINITY);
        self.changes = Changes::default();
        let next = self.expire_entries(core, now);
        self.check_at(core, next);
        let next = self.expire_neighbors(core, now);
        self.check_at(core, next);
    }
}

impl Proto for Babel {
    proto_common!();

    /// `babel_start`
    fn start(&mut self, core: &mut Core) -> PState {
        let hook = proto_hook(self.id, |p: &mut Babel, core| p.main_timer(core));
        self.timer = core.timer_new(Owner::Proto(self.id), Btime::ZERO, Btime::ZERO, hook);
        (self.next_check, self.last_check) = (Btime::INFINITY, Btime::ZERO);
        (self.update_seqno, self.increase_seqno) = (Seqno(1), false);
        self.configured_id = core.proto_router_id(&self.cf);
        self.router_id = self.configured_id.into();
        if self.conf().randomize_router_id {
            self.router_id |= u64::from(random_u32()) << 32;
            let id = RouterId64(self.router_id);
            trace!(core, self.id, D_EVENTS, "Randomized router ID to {id}");
        }
        PState::Up
    }

    /// `babel_shutdown`
    fn shutdown(&mut self, core: &mut Core) -> PState {
        trace!(core, self.id, D_EVENTS, "Shutdown requested");
        for id in self.iface_order.clone() {
            self.say_goodbye(core, id);
        }
        PState::Down
    }

    fn cleanup(&mut self, core: &mut Core) {
        core.many_released(self.tables.len());
        self.tables = Tables::default();
        self.ifaces = Arena::new();
        self.iface_order.clear();
        self.neighbors = Arena::new();
    }

    /// `babel_reconfigure`
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        trace!(core, self.id, D_EVENTS, "Reconfiguring");
        let type6 = |cf| channel6(cf).map_or(NetType::Ip6, |c| c.net_type);
        let is_random = new.spec::<BabelConfig>().randomize_router_id;
        if type6(&self.cf) != type6(new)
            || self.configured_id != core.proto_router_id(new)
            || self.conf().randomize_router_id != is_random
        {
            return false;
        }
        let (id, mut ip4, mut ip6) = (self.id, self.ip4, self.ip6);
        let ok = core.proto_configure_channel(self, id, &mut ip4, channel4(new))
            && core.proto_configure_channel(self, id, &mut ip6, channel6(new));
        (self.ip4, self.ip6) = (ip4, ip6);
        for ch in [ip4, ip6].into_iter().flatten() {
            core.channels[ch].reloadable = true;
        }
        if !ok {
            return false;
        }
        self.cf = new.clone();
        self.reconfigure_ifaces(core);
        self.trigger_update(core, false);
        self.check_at(core, core.now() + KICK);
        true
    }

    fn if_notify(&mut self, core: &mut Core, change: IfChange, i: &Rc<Iface>) {
        self.iface_notify(core, change, i);
    }

    /// Unreachable routes are only for us (`babel_preexport`).
    fn preexport(&mut self, _: &mut Core, _: ChannelId, _: &NetAddr, r: &Rte) -> PreExport {
        if r.attrs.dest == Rtd::Unreachable && r.src.proto == self.id {
            PreExport::Reject
        } else {
            PreExport::of_igp(r)
        }
    }
    fn rt_notify(
        &mut self,
        core: &mut Core,
        _ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        _old: Option<&Rte>,
    ) {
        self.route_notify(core, n, new);
    }
    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {
        self.reannounce(core, ch);
    }
    fn dump(&self, core: &Core, out: &mut Dump<'_>) {
        self.dump_all(core, out);
    }
}
