//! Configuration of OSPF and its grammar (`config.Y`).

use bird_core::password::Password;
use bird_core::prelude::*;

pub const DEFAULT_ECMP_LIMIT: u32 = 16;
pub const MIN_PKT_SIZE: u32 = 256;
pub const MAX_PKT_SIZE: u32 = 65535;

/// `struct ospf_config`
#[derive(Clone, Debug)]
pub struct OspfConfig {
    pub ospf2: bool,
    pub tick: u32,
    /// Address families of RFC 5838.
    pub af_ext: bool,
    pub af_mc: bool,
    pub rfc1583: bool,
    pub stub_router: bool,
    pub merge_external: bool,
    pub instance_id: Option<u8>,
    pub abr: bool,
    pub asbr: bool,
    pub vpn_pe: bool,
    pub gr_mode: GrMode,
    pub gr_time: u32,
    /// Maximum number of next hops, zero turns ECMP off.
    pub ecmp: u32,
    pub areas: Vec<Rc<AreaConfig>>,
    pub vlinks: Vec<Rc<OspfIfaceConfig>>,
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
#[derive(Clone, Debug, Default)]
pub struct AreaConfig {
    pub id: u32,
    pub ty: AreaType,
    /// Cost of the default route, with [`crate::lsa::LSA_EXT3_EBIT`] for type 2.
    pub default_cost: u32,
    /// Import summaries to this stub or NSSA area.
    pub summary: bool,
    pub default_nssa: bool,
    pub translator: bool,
    /// Translator stability interval in seconds.
    pub transint: u32,
    pub ifaces: Vec<Rc<OspfIfaceConfig>>,
    pub networks: Vec<AreaNetConfig>,
    pub external: Vec<AreaNetConfig>,
    pub stubnets: Vec<StubnetConfig>,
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
    pub ttl_security: TtlSecurity,
    pub bfd: bool,
    /// Use also secondary addresses.
    pub secondary: bool,
    pub passwords: Rc<Vec<Password>>,
}
impl HasIfacePatt for OspfIfaceConfig {
    fn patt(&self) -> &IfacePatt {
        &self.patt
    }
}
