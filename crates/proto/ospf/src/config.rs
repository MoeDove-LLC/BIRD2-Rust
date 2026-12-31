//! Configuration of OSPF. Its grammar is in [`grammar`].

mod grammar;

use bird_core::damping::DampingConfig;
use bird_core::linkstate::Groups;
use bird_core::password::Password;
use bird_core::prelude::*;
use bird_core::lib::ip::IP_PREC_INTERNET_CONTROL;

pub use grammar::{parse_item, parse_start, postconfig};

pub const DEFAULT_ECMP_LIMIT: u32 = 16;
pub const MIN_PKT_SIZE: u32 = 256;
pub const MAX_PKT_SIZE: u32 = 65535;
/// Longest grace period (RFC 3623, B.1).
pub const MAX_GR_TIME: u32 = 1800;

/// `struct ospf_config`
#[derive(Clone, Debug)]
pub struct OspfConfig {
    pub ospf2: bool,
    /// The version was given explicitly.
    pub version_set: bool,
    pub tick: u32,
    /// Address families of RFC 5838.
    pub af_ext: bool,
    pub af_mc: bool,
    pub rfc1583: bool,
    pub stub_router: bool,
    pub merge_external: bool,
    /// Install discard routes for active ranges of areas (RFC 2328 11.1).
    pub discard_routes: bool,
    /// Areas without working interfaces make a border router, too.
    pub count_inactive_areas: bool,
    pub instance_id: Option<u8>,
    pub abr: bool,
    pub asbr: bool,
    pub vpn_pe: bool,
    pub gr_mode: GrMode,
    pub gr_time: u32,
    /// Longest time we help a neighbor to restart.
    pub gr_max_time: u32,
    /// Maximum number of next hops, zero turns ECMP off.
    pub ecmp: u32,
    /// Originate router information LSAs (RFC 7770).
    pub router_information: bool,
    /// Originate LSAs for traffic engineering (RFC 3630).
    pub traffic_engineering: bool,
    pub spf_delay: Option<SpfDelayConfig>,
    pub areas: Vec<Rc<AreaConfig>>,
    pub vlinks: Vec<Rc<OspfIfaceConfig>>,
}

impl OspfConfig {
    fn new(ospf2: bool) -> OspfConfig {
        OspfConfig {
            ospf2,
            version_set: false,
            tick: 1,
            af_ext: !ospf2,
            af_mc: false,
            // RFC 2328 C.1. All routers of a network need the same value. RFC 5340 4.8.5: there is
            // no such parameter in OSPFv3, which works as if it was disabled.
            rfc1583: ospf2,
            stub_router: false,
            merge_external: false,
            discard_routes: true,
            count_inactive_areas: false,
            instance_id: None,
            abr: false,
            asbr: false,
            vpn_pe: false,
            gr_mode: GrMode::Aware,
            gr_time: 120,
            gr_max_time: MAX_GR_TIME,
            ecmp: DEFAULT_ECMP_LIMIT,
            router_information: false,
            traffic_engineering: false,
            spf_delay: None,
            areas: vec![],
            vlinks: vec![],
        }
    }
}

/// Delays of the calculation of routes (RFC 8405), with the values recommended
/// there by default.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpfDelayConfig {
    pub initial: Btime,
    pub short: Btime,
    pub long: Btime,
    /// After this time, the network is not considered to learn a single event any
    /// more.
    pub learn: Btime,
    /// Time without events until the delay is the initial one again.
    pub holddown: Btime,
}
impl Default for SpfDelayConfig {
    fn default() -> Self {
        SpfDelayConfig {
            initial: Btime::millis(50),
            short: Btime::millis(200),
            long: Btime::secs(5),
            learn: Btime::millis(500),
            holddown: Btime::secs(10),
        }
    }
}

/// Role in graceful restarts (`OSPF_GR_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GrMode {
    Off,
    /// Restart gracefully and help others.
    Able,
    /// Just help others.
    Aware,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum AreaType {
    #[default]
    Normal,
    Stub,
    Nssa,
}
impl AreaType {
    /// Option bits `OPT_E` and `OPT_N`.
    pub fn options(self) -> u32 {
        match self {
            AreaType::Normal => crate::OPT_E,
            AreaType::Stub => 0,
            AreaType::Nssa => crate::OPT_N,
        }
    }
}

/// `struct ospf_area_config`
#[derive(Clone, Debug)]
pub struct AreaConfig {
    pub id: u32,
    pub ty: AreaType,
    /// The type was given explicitly, and not by a template.
    ty_set: bool,
    /// Cost of the default route, with [`crate::lsa::LSA_EXT3_EBIT`] for type 2.
    pub default_cost: u32,
    /// Import summaries to this stub or NSSA area.
    pub summary: bool,
    pub default_nssa: bool,
    /// Both options as they were given. Their default values depend on the type.
    summary_set: Option<bool>,
    default_nssa_set: Option<bool>,
    /// As a border router, announce exported routes with next hops in this NSSA there, too.
    pub import_external: bool,
    pub translator: bool,
    /// Translator stability interval in seconds.
    pub transint: u32,
    pub ifaces: Vec<Rc<OspfIfaceConfig>>,
    pub networks: Vec<AreaNetConfig>,
    pub external: Vec<AreaNetConfig>,
    /// Ranges of `external` are used also for a single network which is the same.
    pub aggregate_equal: bool,
    pub stubnets: Vec<StubnetConfig>,
}

impl AreaConfig {
    pub fn new(id: u32) -> AreaConfig {
        AreaConfig {
            id,
            ty: AreaType::Normal,
            ty_set: false,
            default_cost: 1000,
            summary: false,
            default_nssa: false,
            summary_set: None,
            default_nssa_set: None,
            import_external: true,
            translator: false,
            transint: 40,
            ifaces: vec![],
            networks: vec![],
            external: vec![],
            aggregate_equal: false,
            stubnets: vec![],
        }
    }
}

/// Aggregate of an area (`struct area_net_config`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AreaNetConfig {
    pub prefix: NetAddr,
    pub tag: u32,
    pub hidden: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StubnetConfig {
    pub prefix: NetAddr,
    pub cost: u32,
    pub hidden: bool,
    pub summary: bool,
}

/// `OSPF_IT_*`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IfaceType {
    Bcast,
    Nbma,
    Ptp,
    Ptmp,
    Vlink,
}
impl IfaceType {
    pub fn name(self) -> &'static str {
        ["broadcast", "nbma", "ptp", "ptmp", "virtual link"][self as usize]
    }
}

/// `OSPF_AUTH_*`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum AuthType {
    None = 0,
    Simple = 1,
    Crypt = 2,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TtlSecurity {
    Off,
    /// Send and require TTL 255.
    On,
    TxOnly,
}

/// Configured neighbor of an NBMA or PtMP interface.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NbmaConfig {
    pub ip: IpAddr,
    pub eligible: bool,
}

/// Options of interfaces matching a pattern, or of a virtual link
/// (`struct ospf_iface_patt`).
#[derive(Clone, Debug)]
pub struct OspfIfaceConfig {
    pub patt: IfacePatt,
    /// `None` to be found out.
    pub ty: Option<IfaceType>,
    pub stub: bool,
    pub cost: u32,
    pub helloint: u32,
    pub rxmtint: u32,
    pub pollint: u32,
    pub waitint: u32,
    pub deadc: u32,
    pub deadint: u32,
    pub inftransdelay: u32,
    pub nbma: Vec<NbmaConfig>,
    pub priority: u8,
    /// Transit area and router ID of a virtual link.
    pub voa: u32,
    pub vid: u32,
    pub tx_tos: u8,
    pub tx_priority: i32,
    /// Zero for the MTU of the interface.
    pub tx_length: u32,
    /// Zero for a size growing as needed.
    pub rx_buffer: u32,
    pub instance_id: Option<u8>,
    pub autype: AuthType,
    pub strictnbma: bool,
    pub check_link: bool,
    /// Weight minus one.
    pub ecmp_weight: u8,
    pub link_lsa_suppression: bool,
    pub real_bcast: bool,
    pub ptp_netmask: Option<bool>,
    pub ptp_address: Option<bool>,
    /// Announce the address of the other end.
    pub ptp_peer: bool,
    pub ttl_security: TtlSecurity,
    pub bfd: bool,
    /// Use also secondary addresses.
    pub secondary: bool,
    /// Suppression of a flapping link and of flapping neighbors.
    pub link_damping: Option<Rc<DampingConfig>>,
    pub neighbor_damping: Option<Rc<DampingConfig>>,
    /// Attributes of the link for traffic engineering. The metric is that of the interface unless there is
    /// another one.
    pub te_metric: Option<u32>,
    pub admin_groups: Groups,
    /// Shared risk link groups.
    pub srlg: Vec<u32>,
    pub passwords: Rc<Vec<Password>>,
    /// It comes from a template, or it is a part of a finished configuration. Own
    /// interfaces of a protocol precede those of its template.
    inherited: bool,
}

impl OspfIfaceConfig {
    pub fn new() -> OspfIfaceConfig {
        OspfIfaceConfig {
            patt: IfacePatt(vec![]),
            ty: None,
            stub: false,
            cost: 10,
            helloint: 10,
            rxmtint: 5,
            pollint: 20,
            waitint: 0,
            deadc: 4,
            deadint: 0,
            inftransdelay: 1,
            nbma: vec![],
            priority: 1,
            voa: 0,
            vid: 0,
            tx_tos: IP_PREC_INTERNET_CONTROL as u8,
            tx_priority: SK_PRIORITY_CONTROL,
            tx_length: 0,
            rx_buffer: 0,
            instance_id: None,
            autype: AuthType::None,
            strictnbma: false,
            check_link: true,
            ecmp_weight: 0,
            link_lsa_suppression: false,
            real_bcast: false,
            ptp_netmask: None,
            ptp_address: None,
            ptp_peer: true,
            ttl_security: TtlSecurity::Off,
            bfd: false,
            secondary: false,
            link_damping: None,
            neighbor_damping: None,
            te_metric: None,
            admin_groups: Groups::default(),
            srlg: vec![],
            passwords: Rc::new(vec![]),
            inherited: false,
        }
    }
    /// Virtual link to a router through an area.
    pub fn new_vlink(voa: u32, vid: u32) -> OspfIfaceConfig {
        OspfIfaceConfig { ty: Some(IfaceType::Vlink), voa, vid, check_link: false, ..Self::new() }
    }
    pub fn instance_id(&self) -> u8 {
        self.instance_id.unwrap_or(0)
    }
}
impl HasIfacePatt for OspfIfaceConfig {
    fn patt(&self) -> &IfacePatt {
        &self.patt
    }
}
