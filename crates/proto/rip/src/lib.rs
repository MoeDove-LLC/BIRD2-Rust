//! Routing Information Protocol: RIPv1, RIPv2 and RIPng (`proto/rip`).
//!
//! The table has an [`Entry`](table::Entry) for every network. It contains
//! routes received from neighbors, from which the best ones are announced to the
//! core, and independently the route which the core exports, which is advertised
//! to neighbors.
//!
//! Changes are sent in triggered updates and everything is sent periodically. A
//! session of an interface goes through the table and sends packets as fast as
//! the socket takes them. On demand circuits (RFC 2091) there are no periodic
//! updates and neighbors have to acknowledge every packet.
//!
//! Supported standards: RFC 1058 (RIPv1), RFC 2453 (RIPv2), RFC 2080 (RIPng),
//! RFC 2091 (demand circuits), RFC 4822 (cryptographic authentication).

mod auth;
mod changes;
mod config;
mod iface;
mod neighbor;
mod packet;
mod receive;
mod send;
mod show;
mod table;
#[cfg(test)]
mod tests;

use bird_core::arena::Arena;
use bird_core::fib::Fib;
use bird_core::log::{log_rl_msg, Level, RateLimit};
use bird_core::prelude::*;
use changes::Changes;
use config::RipConfig;
use iface::{IfaceId, RipIface};
use neighbor::{RipNeighbor, Sequences};
use smallvec::SmallVec;
use std::fmt::{Arguments, Write};
use table::{Advert, Entry, RouteKey};

const EA_METRIC: EaCode = ea_code(ProtoClassId::Rip, 0);
const EA_TAG: EaCode = ea_code(ProtoClassId::Rip, 1);

/// Delay of actions caused by events, which are thus done together.
const KICK: Btime = Btime::millis(100);

/// Class to be registered in the core.
pub static RIP: ProtoClass = ProtoClass {
    name: "RIP",
    template: "rip",
    id: ProtoClassId::Rip,
    preference: DEF_PREF_RIP,
    channel_mask: &[NetType::Ip4, NetType::Ip6],
    start_keywords: &["rip"],
    attrs: &[
        AttrDef::new("rip_metric", EaType::Int, Ty::Int, EA_METRIC),
        AttrDef::new("rip_tag", EaType::Int, Ty::Int, EA_TAG),
    ],
    parse_start: config::parse_start,
    parse_item: config::parse_item,
    postconfig: config::postconfig,
    init: |core, pid, cf| Box::new(Rip::new(core, pid, cf)),
    rte: RteHooks {
        better: Some(|_, _, new, old| igp_metric(new) < igp_metric(old)),
        igp_metric: Some(igp_metric),
        route_info: Some(route_info),
        attr_text: Some(attr_text),
        ..RteHooks::EMPTY
    },
    commands: show::COMMANDS,
    parse_global: None,
    with_copy: None,
};

fn igp_metric(r: &Rte) -> u32 {
    r.attrs.eattrs.get_int(EA_METRIC, IGP_METRIC_UNKNOWN)
}
/// `rip_get_route_info`
fn route_info(_: &Core, r: &Rte, out: &mut String) {
    let infinity = r.src.info::<Published>().map_or(0, |p| p.infinity);
    let metric = r.attrs.eattrs.get_int(EA_METRIC, infinity);
    let _ = write!(out, " ({}/{metric})", r.attrs.pref);
    let tag = r.attrs.eattrs.get_int(EA_TAG, 0);
    if tag != 0 {
        let _ = write!(out, " [{tag:04x}]");
    }
}
fn attr_text(_: &Core, a: &Eattr) -> AttrText {
    match a.id {
        EA_METRIC => AttrText::Full(format!("metric: {}", a.val.int())),
        EA_TAG => AttrText::Full(format!("tag: {:04x}", a.val.int())),
        _ => AttrText::Unknown,
    }
}

/// Data for hooks which have no access to the instance.
struct Published {
    infinity: u32,
}

struct Rip {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    table: Fib<Entry>,
    ifaces: Arena<RipIface>,
    /// Interfaces in the order of their creation.
    iface_order: Vec<IfaceId>,
    neighbors: Arena<RipNeighbor>,
    sequences: Sequences,
    timer: TimerId,
    /// The main timer shall announce all routes.
    reload: Option<ChannelId>,
    /// Some neighbor was removed since the last run of the main timer.
    has_lost_neighbor: bool,
    log_pkt: RateLimit,
    log_rte: RateLimit,
    log_key: RateLimit,
    /// Limits responses to diagnostic requests.
    answers: RateLimit,
    /// Buffer for packets being created.
    buf: Vec<u8>,
    /// Changes for the core made by the running hook.
    updates: LaterUpdates,
    /// Routes of the last of them which was not a loss, and their common attributes.
    last_update: Option<(SmallVec<[RouteKey; 1]>, Rc<Rta>)>,
    /// Attributes of the last exported route and what is advertised for them. The next one is
    /// usually the same.
    last_export: Option<(Rc<Rta>, Rc<Advert>)>,
    /// What is advertised for a withdrawn route.
    unreachable: Option<Rc<Advert>>,
    /// Changes for triggered updates.
    changes: Changes,
    /// All active interfaces want a triggered update already.
    is_triggered: bool,
    /// Entry found by the last search. Others usually follow in the same order as
    /// before.
    last_slot: u32,
}

impl Rip {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Rip {
        if let Some(c) = cf.main_channel() {
            let ch = core.proto_add_channel(id, c);
            core.channels[ch].reloadable = true;
        }
        core.protos[id].wants = Wants::ROUTES | Wants::IFACES;
        Rip {
            id,
            cf: cf.clone(),
            table: Fib::default(),
            ifaces: Arena::new(),
            iface_order: vec![],
            neighbors: Arena::new(),
            sequences: Sequences::default(),
            timer: TimerId::NONE,
            reload: None,
            has_lost_neighbor: false,
            log_pkt: RateLimit::log_default(),
            log_rte: RateLimit::new(4, 20),
            log_key: RateLimit::log_default(),
            answers: RateLimit::new(5, 20),
            buf: vec![],
            updates: vec![],
            last_update: None,
            last_export: None,
            unreachable: None,
            changes: Changes::default(),
            is_triggered: false,
            last_slot: 0,
        }
    }
    fn conf(&self) -> &RipConfig {
        self.cf.spec()
    }
    fn is_ng(&self) -> bool {
        self.conf().ng
    }
    fn name<'a>(&self, core: &'a Core) -> &'a Rc<str> {
        &core.protos[self.id].name
    }

    /// Message about a received packet.
    fn log_packet(&mut self, core: &Core, level: Level, text: Arguments<'_>) {
        log_rl_msg(&mut self.log_pkt, level, format_args!("{}: {text}", core.protos[self.id].name));
    }

    /// `rip_kick_timer`
    fn kick_timer(&self, core: &mut Core) {
        core.timer_set_min(self.timer, core.now() + KICK);
    }
    /// Remove expired routes, announce changes and collect garbage. The time of
    /// the next run follows from the nearest expiration and from the shortest
    /// interval which can start meanwhile (`rip_timer`).
    fn main_timer(&mut self, core: &mut Core) {
        trace!(core, self.id, D_EVENTS, "Main timer fired");
        let now = core.now();
        let (min_timeout, max_garbage) = (self.conf().min_timeout, self.conf().max_garbage);
        let mut next = now + min_timeout.min(max_garbage);
        let reload = self.reload.take();
        if reload.is_some() {
            // A shorter neighbor timeout may invalidate routes before their own
            // deadlines. Drop those neighbors before rechecking import limits.
            // The final scan also sees changes in demand-circuit route counts.
            self.expire_neighbors(core, now);
        }

        // Usually, there is nothing to do with most entries, so they are looked at in the
        // order of memory first.
        let has_lost_neighbor = std::mem::take(&mut self.has_lost_neighbor);
        let mut due = vec![];
        for slot in self.table.slots() {
            let Some(en) = self.table.slot(slot) else { continue };
            let expires = en.deadline(max_garbage);
            if expires <= now || reload.is_some() || en.is_unused() || has_lost_neighbor {
                due.push(slot);
            } else {
                next = next.min(expires);
            }
        }
        self.table.sort_slots(&mut due);
        if let Some(ch) = reload.filter(|ch| core.recheck_imports_first(*ch, [])) {
            core.order_imports(ch, &mut due, |slot| self.table.slot(*slot).map(|en| (&en.addr, 0)));
        }
        for slot in due {
            let changed = self.expire_routes(slot, now);
            let has_route = self.table.slot(slot).is_some_and(|en| !en.routes.is_empty());
            if changed || reload.is_some() && has_route {
                self.announce(core, slot);
            }
            next = next.min(self.expire_entry(slot, now, max_garbage));
        }
        if let Some(ch) = reload {
            // Announcements use rte_update_after_hook. Check retained
            // occupancy after those changes have reached the core.
            core.defer_proto(self.id, move |_, core| core.channel_set_import_pending(ch, false));
        }
        if self.table.compact() {
            core.many_released(usize::MAX);
        }

        next = next.min(self.expire_neighbors(core, now)).min(self.check_keys(core));
        if self.has_lost_neighbor {
            next = now;
        }
        core.timer_start(self.timer, (next - now).max(KICK));
    }
}

impl Proto for Rip {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        self.timer = core.timer_new(
            Owner::Proto(self.id),
            Btime::ZERO,
            Btime::ZERO,
            proto_hook(self.id, |p: &mut Rip, core| p.main_timer(core)),
        );
        let c = self.conf();
        core.timer_start(self.timer, c.min_timeout.min(c.max_garbage));
        // The source of routes, which carries the published data, exists since the
        // change of the state.
        let infinity = c.infinity;
        core.proto_notify_state(self.id, PState::Up);
        core.rt_publish_info(self.id, Rc::new(Published { infinity }));
        PState::Up
    }

    fn shutdown(&mut self, core: &mut Core) -> PState {
        trace!(core, self.id, D_EVENTS, "Shutdown requested");
        for id in self.iface_order.clone() {
            self.stop_iface(core, id);
        }
        PState::Down
    }

    fn cleanup(&mut self, core: &mut Core) {
        core.many_released(self.table.len());
        self.table = Fib::default();
        self.last_export = None;
        self.changes = Changes::default();
        self.is_triggered = false;
        self.ifaces = Arena::new();
        self.iface_order.clear();
        self.neighbors = Arena::new();
        self.sequences = Sequences::default();
        self.reload = None;
    }

    /// `rip_reconfigure`
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let (o, n) = (self.conf(), new.spec::<RipConfig>());
        if o.ng != n.ng || o.infinity != n.infinity {
            return false;
        }
        let id = self.id;
        if !core.proto_configure_channels(self, id, new) {
            return false;
        }
        trace!(core, self.id, D_EVENTS, "Reconfiguring");
        self.cf = new.clone();
        self.reconfigure_ifaces(core);
        if let Some(ch) = core.protos[self.id].main_channel {
            self.reload_routes(core, ch);
        }
        true
    }

    fn if_notify(&mut self, core: &mut Core, change: IfChange, i: &Rc<Iface>) {
        self.iface_notify(core, change, i);
    }
    fn neigh_notify(&mut self, core: &mut Core, n: &Rc<Neighbor>) {
        self.neighbor_notify(core, n);
    }
    fn preexport(&mut self, _: &mut Core, _: ChannelId, _: &NetAddr, r: &Rte) -> PreExport {
        PreExport::of_igp(r)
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
        if self.reload.replace(ch).is_none() {
            core.channel_set_import_pending(ch, true);
            trace!(core, self.id, D_EVENTS, "Scheduling route reload");
            self.kick_timer(core);
        }
    }
    fn dump(&self, core: &Core, out: &mut Dump<'_>) {
        self.dump_all(core, out);
    }
}
