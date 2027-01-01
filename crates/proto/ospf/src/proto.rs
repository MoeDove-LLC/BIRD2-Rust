//! Instance of OSPF, its areas and dispatcher (`ospf.c`).

mod reconfigure;

use crate::config::{AreaConfig, AreaType, GrMode, OspfConfig};
use crate::gr::Goodbye;
use crate::iface::{IfaceId, IfaceState, OspfIface};
use crate::ls::LinkStates;
use crate::lsa::{LsaScope, LsaType};
use crate::lsdb::{LsaId, Lsdb};
use crate::neighbor::{NeighId, NeighState, OspfNeighbor};
use crate::rt::{AreaRt, RtTable};
use crate::spf_delay::SpfDelay;
use crate::*;
use bird_core::arena::{Arena, Id};
use bird_core::log::RateLimit;
use std::fmt::Write;

/// Request for a calculation of routes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub enum CalcRt {
    #[default]
    No,
    Normal,
    /// Announce all routes again.
    Reload,
}

/// Running instance (`struct ospf_proto`).
pub struct OspfProto {
    pub id: ProtoId,
    pub cf: Rc<ProtoConfig>,
    pub name: Rc<str>,
    pub router_id: u32,
    pub ospf2: bool,
    /// Address family of routes, `Ip4` or `Ip6`.
    pub af: NetType,
    pub af_ext: bool,
    pub af_mc: bool,
    pub rfc1583: bool,
    pub stub_router: bool,
    pub merge_external: bool,
    pub asbr: bool,
    pub vpn_pe: bool,
    /// Maximum number of next hops, zero turns ECMP off.
    pub ecmp: u32,
    pub gr_mode: GrMode,
    pub gr_time: u32,
    pub tick: u32,

    pub lsdb: Lsdb,
    pub areas: Arena<OspfArea>,
    /// In the order of configuration.
    pub area_list: Vec<AreaId>,
    pub ifaces: Arena<OspfIface>,
    /// All interfaces including virtual links in the order of creation.
    pub iface_list: Vec<IfaceId>,
    /// Those of them which have neighbors, so LSAs may be flooded there.
    pub flood_list: Vec<IfaceId>,
    pub neighbors: Arena<OspfNeighbor>,
    /// Routing table and other state of `rt.rs` and `topology.rs`.
    pub rt: RtTable,
    /// Link states for other protocols.
    pub ls: LinkStates,

    pub calcrt: CalcRt,
    pub spf_delay: SpfDelay,
    /// Number of neighbors in states Exchange and Loading.
    pub padj: u32,
    /// Number of neighbors in graceful restart.
    pub gr_count: u32,
    /// We are recovering from our graceful restart.
    pub gr_recovery: bool,
    pub gr_cleanup: bool,
    pub gr_timeout: Btime,
    /// We are about to restart gracefully or with another router ID.
    pub goodbye: Option<Goodbye>,
    /// The last cryptographic sequence number of OSPFv2, shared by interfaces.
    pub last_csn: u32,
    /// The same for OSPFv3.
    pub csn64: u64,

    pub disp_timer: TimerId,
    pub spf_timer: TimerId,
    pub flood_event: EventId,
    pub last_vlink_id: u32,
    pub log_pkt: RateLimit,
    pub log_lsa: RateLimit,
}

/// Area (`struct ospf_area`).
pub struct OspfArea {
    pub id: u32,
    pub cf: Rc<AreaConfig>,
    /// Options for packets and LSAs (`OPT_*`).
    pub options: u32,
    /// Own router-LSA.
    pub rt_lsa: Option<LsaId>,
    /// Origination of the router-LSA is wanted.
    pub update_rt_lsa: bool,
    /// We are actively attached to it, see [`OspfProto::update_attached_areas`].
    is_attached: bool,
    pub marked: bool,
    /// State of the calculation of routes.
    pub rt: AreaRt,
}
pub type AreaId = Id<OspfArea>;

impl OspfArea {
    pub fn is_stub(&self) -> bool {
        self.cf.ty == AreaType::Stub
    }
    /// External LSAs are flooded there.
    pub fn is_ext(&self) -> bool {
        self.cf.ty == AreaType::Normal
    }
    pub fn is_nssa(&self) -> bool {
        self.cf.ty == AreaType::Nssa
    }
}

impl OspfProto {
    /// Instance which is not running.
    fn new(id: ProtoId, cf: &Rc<ProtoConfig>) -> OspfProto {
        let c = cf.spec::<OspfConfig>();
        let af = cf.main_channel().map_or(NetType::Ip4, |ch| ch.net_type);
        let mut p = OspfProto {
            id,
            cf: cf.clone(),
            name: cf.name.clone(),
            router_id: 0,
            ospf2: c.ospf2,
            af,
            af_ext: c.af_ext,
            af_mc: c.af_mc,
            rfc1583: c.rfc1583,
            stub_router: false,
            merge_external: false,
            asbr: false,
            vpn_pe: c.vpn_pe,
            ecmp: 0,
            gr_mode: c.gr_mode,
            gr_time: 0,
            tick: 0,
            lsdb: Lsdb::new(c.ospf2),
            areas: Arena::new(),
            area_list: vec![],
            ifaces: Arena::new(),
            iface_list: vec![],
            flood_list: vec![],
            neighbors: Arena::new(),
            rt: RtTable::new(),
            ls: LinkStates::new(),
            calcrt: CalcRt::No,
            spf_delay: SpfDelay::default(),
            padj: 0,
            gr_count: 0,
            gr_recovery: false,
            gr_cleanup: false,
            gr_timeout: Btime::ZERO,
            goodbye: None,
            last_csn: 0,
            csn64: 0,
            disp_timer: TimerId::NONE,
            spf_timer: TimerId::NONE,
            flood_event: EventId::NONE,
            last_vlink_id: 0,
            log_pkt: RateLimit::log_default(),
            log_lsa: RateLimit::new(4, 20),
        };
        p.use_options(cf);
        p
    }
    /// Take over options which can be changed while the instance is running.
    fn use_options(&mut self, cf: &Rc<ProtoConfig>) {
        self.cf = cf.clone();
        let c = cf.spec::<OspfConfig>();
        self.stub_router = c.stub_router;
        self.merge_external = c.merge_external;
        self.asbr = c.asbr;
        self.ecmp = c.ecmp;
        self.gr_mode = c.gr_mode;
        self.gr_time = c.gr_time;
        self.tick = c.tick;
    }

    pub fn config(&self) -> &OspfConfig {
        self.cf.spec()
    }
    pub fn find_area(&self, id: u32) -> Option<AreaId> {
        self.area_list.iter().copied().find(|a| self.areas[*a].id == id)
    }
    pub fn backbone(&self) -> Option<AreaId> {
        self.find_area(0)
    }
    /// The only configured area or the backbone.
    pub fn first_area(&self) -> Option<AreaId> {
        match self.area_list[..] {
            [a] => Some(a),
            _ => self.backbone(),
        }
    }
    /// The area whose summary LSAs are used (RFC 2328 16.2): the backbone in a border router, the
    /// only attached one in others (`ospf_main_area`).
    pub fn main_area(&self) -> Option<AreaId> {
        let mut attached = self.attached_areas();
        match (attached.next(), attached.next()) {
            (Some(oa), None) => Some(oa),
            _ => self.first_area(),
        }
    }
    /// We are attached to more areas (RFC 2328 12.4.1), with or without the backbone.
    pub fn is_abr(&self) -> bool {
        self.attached_areas().nth(1).is_some()
    }
    fn attached_areas(&self) -> impl Iterator<Item = AreaId> + '_ {
        self.area_list.iter().copied().filter(|oa| self.areas[*oa].is_attached)
    }
    /// Find areas with a working interface or an announced host. The original counts all of them,
    /// so a border router which has lost the backbone uses no summaries at all.
    pub fn update_attached_areas(&mut self, core: &mut Core) {
        let role = |p: &OspfProto| (p.is_abr(), p.main_area());
        let old = role(self);
        let has_all = self.config().count_inactive_areas;
        for (_, area) in self.areas.iter_mut() {
            area.is_attached = has_all || area.cf.stubnets.iter().any(|sn| !sn.hidden);
        }
        for i in self.iface_list.iter().map(|ifa| &self.ifaces[*ifa]) {
            if i.state > IfaceState::Loop {
                self.areas[i.oa].is_attached = true;
            }
        }
        if role(self) != old {
            let role = if self.is_abr() { "an area border router" } else { "an internal router" };
            ptrace!(self, core, D_EVENTS, "This is {role} now");
            self.area_list.clone().into_iter().for_each(|oa| self.notify_rt_lsa(oa));
            self.schedule_rtcalc(core);
        }
    }

    /// `ospf_schedule_rtcalc`
    pub fn schedule_rtcalc(&mut self, core: &mut Core) {
        if self.calcrt == CalcRt::No {
            ptrace!(self, core, D_EVENTS, "Scheduling routing table calculation");
            self.calcrt = CalcRt::Normal;
        }
        self.delay_rtcalc(core);
    }
    /// Plan the calculation when its delays are configured. Otherwise, it is
    /// started by the dispatcher.
    fn delay_rtcalc(&mut self, core: &mut Core) {
        let now = core.now();
        let Some(cf) = &self.cf.spec::<OspfConfig>().spf_delay else { return };
        if let Some(due) = self.spf_delay.change(cf, now) {
            core.timer_set(self.spf_timer, due);
        }
    }
    pub fn notify_rt_lsa(&mut self, oa: AreaId) {
        self.areas[oa].update_rt_lsa = true;
    }
    pub fn notify_net_lsa(&mut self, ifa: IfaceId) {
        self.ifaces[ifa].update_net_lsa = true;
    }
    pub fn notify_link_lsa(&mut self, ifa: IfaceId) {
        self.ifaces[ifa].update_link_lsa = true;
    }

    /// Type and domain of an LSA received on an interface
    /// (`lsa_get_type_domain`).
    pub fn lsa_type_domain(&self, raw: u32, id: u32, ifa: IfaceId) -> (LsaType, u32) {
        let ty = LsaType::from_wire(raw, id, self.ospf2);
        (ty, self.lsa_domain(ty, ifa))
    }
}

/// Areas.
impl OspfProto {
    /// Options announced in packets and LSAs (`ospf_opts` and the type of the area).
    fn area_options(&self, cf: &AreaConfig) -> u32 {
        let options = if self.ospf2 {
            OPT_O
        } else {
            let flags = [
                (self.af == NetType::Ip6 && !self.af_mc, OPT_V6),
                (!self.stub_router, OPT_R),
                (self.af_ext, OPT_AF),
            ];
            flags.into_iter().filter(|(on, _)| *on).fold(0, |sum, (_, bit)| sum | bit)
        };
        cf.ty.options() | options
    }
    /// `ospf_area_add`
    fn area_add(&mut self, core: &Core, cf: &Rc<AreaConfig>) {
        ptrace!(self, core, D_EVENTS, "Adding area {}", RouterId(cf.id));
        let oa = self.areas.insert(OspfArea {
            id: cf.id,
            cf: cf.clone(),
            options: self.area_options(cf),
            rt_lsa: None,
            update_rt_lsa: true,
            is_attached: self.config().count_inactive_areas,
            marked: false,
            rt: AreaRt::new(cf),
        });
        self.area_list.push(oa);
    }
    /// `ospf_flush_area`
    fn flush_area(&mut self, core: &mut Core, id: u32) {
        for en in self.lsdb.area_lsas(id) {
            if self.lsdb.get(en).is_some_and(|e| e.ty.scope() == LsaScope::Area) {
                self.flush_lsa(core, en);
            }
        }
    }
    /// Remove an area, whose interfaces are removed already (`ospf_area_remove`).
    fn area_remove(&mut self, core: &mut Core, oa: AreaId) {
        let id = self.areas[oa].id;
        ptrace!(self, core, D_EVENTS, "Removing area {}", RouterId(id));
        self.flush_area(core, id);
        self.ls_remove_area(core, oa);
        self.area_remove_rt(core, oa);
        self.area_list.retain(|x| *x != oa);
        self.areas.remove(oa);
    }
}

/// Dispatcher.
impl OspfProto {
    /// Regular maintenance: aging and origination of LSAs, calculation of routes
    /// (`ospf_disp`).
    fn dispatch(&mut self, core: &mut Core) {
        // Check for end of graceful restart
        if self.gr_recovery {
            self.update_gr_recovery(core);
        }
        // Originate or flush local topology LSAs
        self.update_topology(core);
        // Process LSA DB
        self.update_lsadb(core);
        // Calculate routing table
        if self.config().spf_delay.is_none() && self.calcrt != CalcRt::No {
            self.rt_spf(core);
        }
        self.ls_forget_returning(core);
        // Cleanup after graceful restart
        if self.gr_cleanup {
            self.cleanup_gr_recovery(core);
        }
    }
    /// The delay after a change is over.
    fn spf_expired(&mut self, core: &mut Core) {
        if self.spf_delay.take_due(core.now()) && self.calcrt != CalcRt::No {
            self.rt_spf(core);
        }
    }
}

impl Proto for OspfProto {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        let cf = self.cf.clone();
        let c = cf.spec::<OspfConfig>();
        self.router_id = core.proto_router_id(&cf);
        // It has to grow even over restarts.
        self.csn64 = core.now_real().to_us().max(0) as u64;

        let owner = Owner::Proto(self.id);
        let zero = Btime::ZERO;
        let tick = Btime::secs(self.tick as i64);
        self.disp_timer = core.timer_new(owner, tick, zero, proto_hook(self.id, OspfProto::dispatch));
        self.spf_timer = core.timer_new(owner, zero, zero, proto_hook(self.id, OspfProto::spf_expired));
        self.flood_event = core.event_new(owner, proto_hook(self.id, OspfProto::flood_queued));
        core.timer_start(self.disp_timer, Btime::millis(100));

        // Lock the channel when in GR recovery mode
        if core.protos[self.id].gr_recovery && self.gr_mode == GrMode::Able {
            self.start_gr_recovery(core);
        }
        for area in &c.areas {
            self.area_add(core, area);
        }
        for vlink in &c.vlinks {
            self.vlink_new(core, vlink);
        }
        self.ls_start(core);
        PState::Up
    }

    /// RFC does not define any action that should be taken before router shutdown.
    /// To make my neighbors react as fast as possible, I send them hello packet with
    /// empty neighbor list. They should start their neighbor state machine with event
    /// `OneWayReceived`.
    fn shutdown(&mut self, core: &mut Core) -> PState {
        ptrace!(self, core, D_EVENTS, "Shutdown requested");
        core.timer_stop(self.disp_timer);
        core.timer_stop(self.spf_timer);
        if core.protos[self.id].down_code == DownCode::CmdGrDown && self.gr_mode == GrMode::Able {
            return self.gr_shutdown(core);
        }
        let new = core.protos[self.id].cf_new.clone();
        if new.is_some_and(|cf| core.proto_router_id(&cf) != self.router_id) {
            return self.flush_shutdown(core);
        }
        for ifa in self.iface_list.clone() {
            self.iface_shutdown(core, ifa);
        }
        PState::Down
    }
    fn cleanup(&mut self, core: &mut Core) {
        core.many_released(self.lsdb.len());
        let mut next = OspfProto::new(self.id, &self.cf);
        // A local restart retains the channel lock. The mode may have
        // changed since this recovery began, but its deadline has not.
        if self.gr_recovery && core.protos[self.id].gr_recovery {
            if next.gr_mode == GrMode::Able {
                next.gr_timeout = self.gr_timeout;
            } else if let Some(ch) = core.protos[self.id].main_channel {
                core.channel_graceful_restart_unlock(ch);
            }
        }
        *self = next;
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        self.apply_config(core, new)
    }

    fn get_status(&self, core: &Core) -> String {
        if core.protos[self.id].state == PState::Down {
            return String::new();
        }
        let is_full = |(_, n): (NeighId, &OspfNeighbor)| n.state == NeighState::Full;
        if self.neighbors.iter().any(is_full) { "Running" } else { "Alone" }.into()
    }
    fn dump(&self, _core: &Core, out: &mut Dump<'_>) {
        // Writing to a string does not fail.
        let _ = writeln!(out, "Area number: {}", self.areas.len());
        for ifa in &self.iface_list {
            let i = &self.ifaces[*ifa];
            let _ = writeln!(out, "Interface: {}", i.name);
            let _ = writeln!(out, "state: {}", i.state as u8);
            let _ = writeln!(out, "DR:  {}", RouterId(i.drid));
            let _ = writeln!(out, "BDR: {}", RouterId(i.bdrid));
            for n in self.neighbors_of(*ifa) {
                let _ = writeln!(out, "  neighbor {} in state {}", RouterId(n.rid), n.state as u8);
            }
        }
    }

    // The protocol device ends at once when the daemon does, but interfaces are needed
    // until our graceful restart is announced.
    fn if_notify(&mut self, core: &mut Core, change: IfChange, i: &Rc<Iface>) {
        if self.goodbye.is_none() {
            self.device_changed(core, change, i)
        }
    }
    fn ifa_notify(&mut self, core: &mut Core, change: IfChange, a: &Rc<Ifa>) {
        if self.goodbye.is_none() {
            self.addr_changed(core, change, a)
        }
    }

    /// Do not accept our own routes and leave the decision on others to filters.
    fn preexport(&mut self, _core: &mut Core, _ch: ChannelId, _n: &NetAddr, r: &Rte) -> PreExport {
        // Do not export routes to stub areas
        let is_wanted = r.src.proto != self.id && self.export_kind().is_some();
        if is_wanted { PreExport::of_igp(r) } else { PreExport::Reject }
    }
    fn rt_notify(
        &mut self,
        core: &mut Core,
        _ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        _old: Option<&Rte>,
    ) {
        self.ospf_rt_notify(core, n, new)
    }
    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {
        if self.calcrt == CalcRt::Reload {
            return;
        }
        ptrace!(self, core, D_EVENTS, "Scheduling routing table calculation with route reload");
        core.channel_set_import_pending(ch, true);
        self.calcrt = CalcRt::Reload;
        self.delay_rtcalc(core);
    }
    fn feed_begin(&mut self, core: &mut Core, _ch: ChannelId, _initial: bool) {
        self.ospf_feed_begin(core)
    }
    fn feed_end(&mut self, core: &mut Core, _ch: ChannelId) {
        self.ospf_feed_end(core)
    }
}

/// `ospf_init`
fn init(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Box<dyn Proto> {
    if let Some(c) = cf.main_channel() {
        let ch = core.proto_add_channel(id, c);
        core.channels[ch].reloadable = true;
    }
    core.protos[id].wants = Wants::ROUTES | Wants::IFACES | Wants::ADDRS;
    core.protos[id].rejects_own = true;
    Box::new(OspfProto::new(id, cf))
}

/// Class to be registered in the core.
pub static OSPF: ProtoClass = ProtoClass {
    name: "OSPF",
    template: "ospf",
    id: ProtoClassId::Ospf,
    preference: DEF_PREF_OSPF,
    channel_mask: &[NetType::Ip4, NetType::Ip6],
    start_keywords: &["ospf"],
    attrs: rt::ATTRS,
    parse_start: config::parse_start,
    parse_item: config::parse_item,
    postconfig: config::postconfig,
    init,
    rte: rt::RTE_HOOKS,
    commands: &[
        show::SHOW_OSPF,
        neighbor::SHOW_NEIGHBORS,
        iface::SHOW_INTERFACE,
        show::SHOW_OSPF_TOPOLOGY,
        show::SHOW_OSPF_TOPOLOGY_ALL,
        show::SHOW_OSPF_STATE,
        show::SHOW_OSPF_STATE_ALL,
        show::SHOW_OSPF_LSADB,
    ],
    parse_global: None,
    with_copy: None,
};
