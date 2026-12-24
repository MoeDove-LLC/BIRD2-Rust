//! Instance of OSPF, its areas and dispatcher (`ospf.c`).

use crate::config::{AreaConfig, AreaType, GrMode, OspfConfig};
use crate::iface::{IfaceId, OspfIface};
use crate::lsa::LsaType;
use crate::lsdb::{LsaId, Lsdb};
use crate::neighbor::{NeighId, OspfNeighbor};
use crate::rt::{AreaRt, RtTable};
use crate::*;
use bird_core::arena::{Arena, Id};
use bird_core::log::RateLimit;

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
    pub neighbors: Arena<OspfNeighbor>,
    /// Routing table and other state of `rt.rs` and `topology.rs`.
    pub rt: RtTable,

    pub calcrt: CalcRt,
    /// Number of neighbors in states Exchange and Loading.
    pub padj: u32,
    /// Number of neighbors in graceful restart.
    pub gr_count: u32,
    /// We are recovering from our graceful restart.
    pub gr_recovery: bool,
    pub gr_cleanup: bool,
    pub gr_timeout: Btime,
    pub csn64: u64,

    pub disp_timer: TimerId,
    pub flood_event: EventId,
    /// Socket for sending over virtual links.
    pub vlink_sk: Option<SockId>,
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
    /// Own prefix-LSA belonging to the router-LSA.
    pub pxr_lsa: Option<LsaId>,
    /// Origination of the router-LSA is wanted.
    pub update_rt_lsa: bool,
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
    pub fn config(&self) -> &OspfConfig {
        self.cf.spec()
    }
    pub fn find_area(&self, id: u32) -> Option<AreaId> {
        self.area_list.iter().copied().find(|a| self.areas[*a].id == id)
    }
    pub fn backbone(&self) -> Option<AreaId> {
        self.find_area(0)
    }
    /// The only area or the backbone (`ospf_main_area`).
    pub fn main_area(&self) -> Option<AreaId> {
        match self.area_list[..] {
            [a] => Some(a),
            _ => self.backbone(),
        }
    }
    pub fn is_abr(&self) -> bool {
        self.area_list.len() > 1
    }

    /// `ospf_schedule_rtcalc`
    pub fn schedule_rtcalc(&mut self, core: &Core) {
        if self.calcrt == CalcRt::No {
            ptrace!(self, core, D_EVENTS, "Scheduling routing table calculation");
            self.calcrt = CalcRt::Normal;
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

impl Proto for OspfProto {
    proto_common!();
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
    fn feed_begin(&mut self, core: &mut Core, _ch: ChannelId, _initial: bool) {
        self.ospf_feed_begin(core)
    }
    fn feed_end(&mut self, core: &mut Core, _ch: ChannelId) {
        self.ospf_feed_end(core)
    }
}

/// Class to be registered in the core.
pub static OSPF: ProtoClass = ProtoClass {
    name: "OSPF",
    template: "ospf",
    id: ProtoClassId::Ospf,
    preference: DEF_PREF_OSPF,
    channel_mask: &[NetType::Ip4, NetType::Ip6],
    start_keywords: &["ospf"],
    keywords: &["ospf"],
    attrs: rt::ATTRS,
    parse_start: |_, _, _| todo!("ospf-adj"),
    parse_item: |_, _| todo!("ospf-adj"),
    postconfig: |_, _| todo!("ospf-adj"),
    init: |_, _, _| todo!("ospf-adj"),
    rte: rt::RTE_HOOKS,
    commands: &[
        show::SHOW_OSPF,
        show::SHOW_OSPF_TOPOLOGY,
        show::SHOW_OSPF_TOPOLOGY_ALL,
        show::SHOW_OSPF_STATE,
        show::SHOW_OSPF_STATE_ALL,
        show::SHOW_OSPF_LSADB,
    ],
    parse_global: None,
};
