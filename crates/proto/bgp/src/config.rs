//! Configuration of BGP sessions and channels, and its checks at the end of the
//! protocol block (`struct bgp_config`, `bgp_postconfig`).
//!
//! Both structures are kept in `Rc` inside of the generic configuration, so a
//! running protocol has direct access to its options.

mod parse;

pub use parse::{parse_item, parse_start};

use crate::af::{AfDesc, Afi};
use bird_core::bfd::BfdOptions;
use bird_core::conf::IgpTables;
use bird_core::hostcache::Vias;
use bird_core::prelude::*;

/// Well-known port.
pub const BGP_PORT: u16 = 179;
/// Hop limit of a session which is not direct, when it is not configured.
const DEFAULT_MULTIHOP: u8 = 64;
/// Lower bound of the send hold time recommended by RFC 9687, in seconds.
const SEND_HOLD_MIN: u32 = 480;

/// Kind of the session given by keywords `internal` and `external`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PeerType {
    Internal,
    External,
}

/// Mode of the graceful restart, both the regular and the long-lived one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GrMode {
    Off,
    /// The own restart is graceful too.
    Able,
    /// Only a restart of the neighbor is handled.
    Aware,
}
impl GrMode {
    pub fn is_on(self) -> bool {
        self != GrMode::Off
    }
}

/// Use of capabilities in OPEN, RFC 5492.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CapMode {
    Off,
    On,
    /// On until the neighbor refuses them.
    Auto,
}
impl CapMode {
    pub fn is_on(self) -> bool {
        self != CapMode::Off
    }
}

/// How long a message may wait for transmission, RFC 9687.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SendHold {
    /// Twice the hold time, which is the default of BIRD.
    Double,
    /// The default recommended by the standard: at least 8 minutes.
    Standard,
    /// In seconds, zero turns it off.
    Time(u32),
}
impl SendHold {
    /// Time for a session with the given hold time, which was reduced from the
    /// configured one.
    pub fn effective(self, hold_time: u32, configured: u32) -> u32 {
        match self {
            SendHold::Time(0) => 0,
            _ if hold_time == 0 => 0,
            SendHold::Double => hold_time.saturating_mul(2),
            SendHold::Standard => hold_time.saturating_mul(2).max(SEND_HOLD_MIN),
            // It has to be greater than the hold time, RFC 9687 4.4.
            SendHold::Time(t) => {
                ((t as u64 * hold_time as u64 / configured.max(1) as u64) as u32).max(hold_time + 1)
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthType {
    None,
    Md5,
    Ao,
}

/// Which well-known communities decide about the export of a route.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Interpret {
    None,
    /// Only LLGR_STALE, by which we have marked the route, when it is from another client of a
    /// route server. Others are for the clients, RFC 7947 2.2.4.
    Stale,
    All,
}

/// Role in the relation with the neighbor, RFC 9234.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Role {
    Provider = 0,
    RsServer = 1,
    RsClient = 2,
    Customer = 3,
    Peer = 4,
}
impl Role {
    /// May the neighbor have the given role?
    pub fn matches(self, neighbor: u8) -> bool {
        let expected = match self {
            Role::Provider => Role::Customer,
            Role::Customer => Role::Provider,
            Role::RsServer => Role::RsClient,
            Role::RsClient => Role::RsServer,
            Role::Peer => Role::Peer,
        };
        neighbor == expected as u8
    }
}

/// Condition for a change of the next hop, given by the origin of the route
/// (`NH_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NhMode {
    No,
    All,
    Ibgp,
    Ebgp,
    /// Implicit next hop preservation between route-server clients.
    RsClient,
}

/// Which address of a next hop with both global and link-local one is used
/// (`NHP_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NhPrefer {
    Global,
    Local,
}

/// Format of link-local next hops without a global address (`LLNH_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LlnhFormat {
    Native,
    Single,
    Double,
}

/// Largest number of labels of a network for the capability. Few more would fit, as the length of
/// a network has one octet.
const MAX_LABELS: usize = 8;
/// Stacks of labels of networks, RFC 8277.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MultipleLabels {
    Off,
    /// When the neighbor has the capability too. We can receive this number of them.
    Negotiated(u8),
    /// Any number without the capability, as BIRD 2.20 does.
    Always,
}
impl MultipleLabels {
    /// Value for the capability, zero to leave it out.
    pub fn count(self) -> u8 {
        match self {
            MultipleLabels::Off | MultipleLabels::Always => 0,
            MultipleLabels::Negotiated(n) => n,
        }
    }
}

/// How a gateway is computed from the next hop (`GW_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GwMode {
    Direct,
    Recursive,
    /// The same with a local label for the next hop, when protocol `indirect` has one.
    Indirect,
}
impl GwMode {
    /// Is the next hop looked for in a table?
    pub fn is_recursive(self) -> bool {
        self != GwMode::Direct
    }
}

/// Directions of ADD-PATH, RFC 7911. Values are those of the capability.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct AddPath {
    pub rx: bool,
    pub tx: bool,
}
impl AddPath {
    pub const NONE: AddPath = AddPath { rx: false, tx: false };
    pub const FULL: AddPath = AddPath { rx: true, tx: true };

    pub fn is_some(self) -> bool {
        self.rx || self.tx
    }
    pub fn code(self) -> u8 {
        self.rx as u8 | (self.tx as u8) << 1
    }
    /// `None` for an unknown code.
    pub fn from_code(code: u8) -> Option<AddPath> {
        (1..=3).contains(&code).then_some(AddPath { rx: code & 1 != 0, tx: code & 2 != 0 })
    }
}

bitflags::bitflags! {
    /// Received Cease notifications which disable the protocol; bit N is the
    /// subcode N and the first one stands for all others.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct CeaseMask: u32 {
        const OTHER = 1;
        const PREFIX_LIMIT = 1 << 1;
        const ADMIN_SHUTDOWN = 1 << 2;
        const DECONFIGURED = 1 << 3;
        const ADMIN_RESET = 1 << 4;
        const REJECTED = 1 << 5;
        const CONFIG_CHANGE = 1 << 6;
        const COLLISION = 1 << 7;
        const OUT_OF_RESOURCES = 1 << 8;
        const HARD_RESET = 1 << 9;
        const BFD_DOWN = 1 << 10;
    }
}
impl CeaseMask {
    pub fn has_subcode(self, subcode: u8) -> bool {
        // The newer ones belong to others too, as they do in the original.
        let own = 1u32.checked_shl(subcode as u32).unwrap_or(0);
        let mask = if subcode <= 8 { own } else { own | 1 };
        self.bits() & mask != 0
    }
}

/// Options of a session. Those which can be changed without a restart are
/// compared in [`BgpConfig::needs_restart`].
#[derive(Clone, Debug)]
pub struct BgpConfig {
    pub local_as: u32,
    /// Zero when only the type of the neighbor is known.
    pub remote_as: u32,
    pub local_ip: IpAddr,
    /// Zero for a dynamic BGP.
    pub remote_ip: IpAddr,
    pub iface: Option<Rc<Iface>>,
    pub local_port: u16,
    pub remote_port: u16,
    pub peer_type: Option<PeerType>,
    /// Number of hops, `None` for a direct session.
    pub multihop: Option<u8>,
    pub(crate) multihop_is_set: bool,
    pub strict_bind: bool,
    pub free_bind: bool,
    pub onlink: bool,
    pub ttl_security: bool,
    pub compare_path_lengths: bool,
    pub med_metric: bool,
    pub igp_metric: bool,
    pub prefer_older: bool,
    /// Not used in sorted tables.
    pub deterministic_med: bool,
    pub(crate) deterministic_med_is_set: bool,
    pub default_local_pref: u32,
    pub default_med: u32,
    pub capabilities: CapMode,
    pub enable_refresh: bool,
    pub enable_enhanced_refresh: bool,
    pub enable_as4: bool,
    pub enable_extended_messages: bool,
    pub enable_hostname: bool,
    /// Domain name sent together with the hostname.
    pub domain: Option<Rc<str>>,
    pub rr_cluster_id: u32,
    pub rr_client: bool,
    pub rs_client: bool,
    /// Sessions run over IPv4.
    pub ipv4: bool,
    pub confederation: u32,
    pub confederation_member: bool,
    pub passive: bool,
    /// What the user wants, see [`BgpConfig::interprets`].
    pub interpret_communities: Option<bool>,
    /// Number of occurrences of the local AS allowed in received paths.
    pub allow_local_as: u32,
    /// Accept routes with our cluster ID from neighbors which are not clients.
    pub allow_local_cluster: bool,
    pub allow_local_pref: bool,
    pub allow_med: bool,
    pub allow_as_sets: bool,
    pub enforce_first_as: bool,
    /// The neighbor may begin with UPDATE instead of KEEPALIVE after OPEN.
    pub allow_missing_keepalive: bool,
    pub gr_mode: GrMode,
    /// Notifications do not end a graceful restart, RFC 8538.
    pub gr_notification: bool,
    /// An expired hold timer begins a long-lived restart also without RFC 8538. No notification is
    /// sent then.
    pub hold_timer_graceful: bool,
    /// Longest time to wait for the end of a refresh of routes after a restart or
    /// begin of a route refresh, zero for no limit. The default is in `limit_stale`.
    pub stale_time: Option<u32>,
    pub llgr_mode: GrMode,
    pub(crate) llgr_mode_is_set: bool,
    pub auth_type: AuthType,
    /// Has no effect on Linux.
    pub setkey: bool,
    pub local_role: Option<Role>,
    pub require_roles: bool,
    pub send_hold_time: SendHold,
    /// Stop reading messages after the handshake, to simulate an error.
    pub disable_rx: bool,
    // Times in seconds.
    pub gr_time: u32,
    pub llgr_time: u32,
    pub min_gr_time: u32,
    pub max_gr_time: u32,
    pub min_llgr_time: u32,
    pub max_llgr_time: u32,
    pub connect_delay_time: u32,
    pub connect_retry_time: u32,
    pub hold_time: u32,
    pub min_hold_time: u32,
    pub initial_hold_time: u32,
    pub keepalive_time: u32,
    pub min_keepalive_time: u32,
    pub error_amnesia_time: u32,
    pub error_delay_time_min: u32,
    pub error_delay_time_max: u32,
    pub disable_after_error: bool,
    pub disable_after_cease: CeaseMask,
    /// A neighbor which has refused the session is not asked again and again.
    pub refusal_damping: bool,
    pub password: Option<Rc<str>>,
    pub ao_keys: Vec<Rc<AoKey>>,
    /// Neighbors of a dynamic BGP.
    pub remote_range: Option<NetAddr>,
    /// Interfaces of a dynamic strict bind.
    pub ipatt: Option<Rc<IfacePatt>>,
    pub dynamic_name: Rc<str>,
    pub dynamic_name_digits: u32,
    /// Limit of the number of spawned protocols, zero for none.
    pub dynamic_limit: u32,
    /// Spawned protocols without a session for this time are removed, zero for
    /// never.
    pub dynamic_idle_time: u32,
    /// Close sessions with neighbors withdrawn from the neighbor channel.
    pub dynamic_release: bool,
    pub check_link: bool,
    pub(crate) check_link_is_set: bool,
    pub require_refresh: bool,
    pub require_enhanced_refresh: bool,
    pub require_as4: bool,
    pub require_extended_messages: bool,
    pub require_hostname: bool,
    pub require_gr: bool,
    pub require_llgr: bool,
    pub bfd: Option<BfdOptions>,
}

impl Default for BgpConfig {
    fn default() -> BgpConfig {
        BgpConfig {
            local_as: 0,
            remote_as: 0,
            local_ip: IpAddr::NONE,
            remote_ip: IpAddr::NONE,
            iface: None,
            local_port: BGP_PORT,
            remote_port: BGP_PORT,
            peer_type: None,
            multihop: None,
            multihop_is_set: false,
            strict_bind: false,
            free_bind: false,
            onlink: false,
            ttl_security: false,
            compare_path_lengths: true,
            med_metric: false,
            igp_metric: true,
            prefer_older: false,
            deterministic_med: true,
            deterministic_med_is_set: false,
            default_local_pref: 100,
            default_med: 0,
            capabilities: CapMode::Auto,
            enable_refresh: true,
            enable_enhanced_refresh: true,
            enable_as4: true,
            enable_extended_messages: false,
            enable_hostname: false,
            domain: None,
            rr_cluster_id: 0,
            rr_client: false,
            rs_client: false,
            ipv4: false,
            confederation: 0,
            confederation_member: false,
            passive: false,
            interpret_communities: None,
            allow_local_as: 0,
            allow_local_cluster: false,
            allow_local_pref: false,
            allow_med: false,
            allow_as_sets: false,
            enforce_first_as: false,
            allow_missing_keepalive: false,
            gr_mode: GrMode::Aware,
            gr_notification: false,
            hold_timer_graceful: false,
            stale_time: None,
            llgr_mode: GrMode::Off,
            llgr_mode_is_set: false,
            auth_type: AuthType::None,
            setkey: true,
            local_role: None,
            require_roles: false,
            send_hold_time: SendHold::Standard,
            disable_rx: false,
            gr_time: 120,
            llgr_time: 3600,
            min_gr_time: 0,
            max_gr_time: u32::MAX,
            min_llgr_time: 0,
            max_llgr_time: u32::MAX,
            connect_delay_time: 5,
            connect_retry_time: 120,
            hold_time: 240,
            min_hold_time: 0,
            initial_hold_time: 240,
            keepalive_time: 0,
            min_keepalive_time: 0,
            error_amnesia_time: 300,
            error_delay_time_min: 60,
            error_delay_time_max: 300,
            disable_after_error: false,
            disable_after_cease: CeaseMask::empty(),
            refusal_damping: true,
            password: None,
            ao_keys: vec![],
            remote_range: None,
            ipatt: None,
            dynamic_name: "dynbgp".into(),
            dynamic_name_digits: 0,
            dynamic_limit: 0,
            dynamic_idle_time: 0,
            dynamic_release: false,
            check_link: false,
            check_link_is_set: false,
            require_refresh: false,
            require_enhanced_refresh: false,
            require_as4: false,
            require_extended_messages: false,
            require_hostname: false,
            require_gr: false,
            require_llgr: false,
            bfd: None,
        }
    }
}

impl BgpConfig {
    /// Sessions are created for neighbors which connect or are found by a
    /// neighbor channel.
    pub fn is_dynamic(&self) -> bool {
        self.remote_ip.is_zero()
    }
    pub fn is_internal(&self) -> bool {
        self.local_as == self.remote_as
    }
    /// Internal or within the confederation.
    pub fn is_interior(&self) -> bool {
        self.is_internal() || self.confederation_member
    }
    /// TTL of packets sent to a neighbor at the longest allowed distance.
    pub fn hops(&self) -> u8 {
        self.multihop.unwrap_or(1)
    }

    /// Has any option changed which cannot be changed in a running session?
    /// TCP-AO keys, interface ranges and options left out here are handled by the
    /// caller.
    pub fn needs_restart(&self, new: &BgpConfig) -> bool {
        // Everything is listed, so that a new option cannot be forgotten.
        let BgpConfig {
            local_as,
            remote_as,
            local_ip,
            remote_ip,
            iface,
            local_port,
            remote_port,
            peer_type,
            multihop,
            multihop_is_set: _,
            strict_bind,
            free_bind,
            onlink,
            ttl_security,
            compare_path_lengths,
            med_metric,
            igp_metric,
            prefer_older,
            deterministic_med,
            deterministic_med_is_set: _,
            default_local_pref,
            default_med,
            capabilities,
            enable_refresh,
            enable_enhanced_refresh,
            enable_as4,
            enable_extended_messages,
            enable_hostname,
            domain,
            rr_cluster_id,
            rr_client,
            rs_client,
            ipv4,
            confederation,
            confederation_member,
            passive,
            interpret_communities: _,
            allow_local_as,
            allow_local_cluster,
            allow_local_pref,
            allow_med,
            allow_as_sets,
            enforce_first_as,
            allow_missing_keepalive: _,
            gr_mode,
            gr_notification,
            hold_timer_graceful: _,
            stale_time: _,
            llgr_mode,
            llgr_mode_is_set: _,
            auth_type,
            setkey,
            local_role,
            require_roles,
            send_hold_time,
            disable_rx,
            gr_time,
            llgr_time,
            min_gr_time,
            max_gr_time,
            min_llgr_time,
            max_llgr_time,
            connect_delay_time,
            connect_retry_time,
            hold_time,
            min_hold_time,
            initial_hold_time,
            keepalive_time,
            min_keepalive_time,
            error_amnesia_time,
            error_delay_time_min,
            error_delay_time_max,
            disable_after_error,
            disable_after_cease,
            refusal_damping,
            password,
            ao_keys: _,
            remote_range,
            ipatt: _,
            dynamic_name,
            dynamic_name_digits,
            dynamic_limit: _,
            dynamic_idle_time: _,
            dynamic_release: _,
            check_link: _,
            check_link_is_set: _,
            require_refresh: _,
            require_enhanced_refresh: _,
            require_as4: _,
            require_extended_messages: _,
            require_hostname: _,
            require_gr: _,
            require_llgr: _,
            bfd: _,
        } = self;
        let same = *local_as == new.local_as
            && *remote_as == new.remote_as
            && *local_ip == new.local_ip
            && *remote_ip == new.remote_ip
            && same_iface(iface.as_ref(), new.iface.as_ref())
            && *local_port == new.local_port
            && *remote_port == new.remote_port
            && *peer_type == new.peer_type
            && *multihop == new.multihop
            && *strict_bind == new.strict_bind
            && *free_bind == new.free_bind
            && *onlink == new.onlink
            && *ttl_security == new.ttl_security
            && *compare_path_lengths == new.compare_path_lengths
            && *med_metric == new.med_metric
            && *igp_metric == new.igp_metric
            && *prefer_older == new.prefer_older
            && *deterministic_med == new.deterministic_med
            && *default_local_pref == new.default_local_pref
            && *default_med == new.default_med
            && *capabilities == new.capabilities
            && *enable_refresh == new.enable_refresh
            && *enable_enhanced_refresh == new.enable_enhanced_refresh
            && *enable_as4 == new.enable_as4
            && *enable_extended_messages == new.enable_extended_messages
            && *enable_hostname == new.enable_hostname
            && *domain == new.domain
            && *rr_cluster_id == new.rr_cluster_id
            && *rr_client == new.rr_client
            && *rs_client == new.rs_client
            && *ipv4 == new.ipv4
            && *confederation == new.confederation
            && *confederation_member == new.confederation_member
            && *passive == new.passive
            && self.interprets() == new.interprets()
            && *allow_local_as == new.allow_local_as
            && *allow_local_cluster == new.allow_local_cluster
            && *allow_local_pref == new.allow_local_pref
            && *allow_med == new.allow_med
            && *allow_as_sets == new.allow_as_sets
            && *enforce_first_as == new.enforce_first_as
            && *gr_mode == new.gr_mode
            && *gr_notification == new.gr_notification
            && *llgr_mode == new.llgr_mode
            && *auth_type == new.auth_type
            && *setkey == new.setkey
            && *local_role == new.local_role
            && *require_roles == new.require_roles
            && *send_hold_time == new.send_hold_time
            && *disable_rx == new.disable_rx
            && *gr_time == new.gr_time
            && *llgr_time == new.llgr_time
            && *min_gr_time == new.min_gr_time
            && *max_gr_time == new.max_gr_time
            && *min_llgr_time == new.min_llgr_time
            && *max_llgr_time == new.max_llgr_time
            && *connect_delay_time == new.connect_delay_time
            && *connect_retry_time == new.connect_retry_time
            && *hold_time == new.hold_time
            && *min_hold_time == new.min_hold_time
            && *initial_hold_time == new.initial_hold_time
            && *keepalive_time == new.keepalive_time
            && *min_keepalive_time == new.min_keepalive_time
            && *error_amnesia_time == new.error_amnesia_time
            && *error_delay_time_min == new.error_delay_time_min
            && *error_delay_time_max == new.error_delay_time_max
            && *disable_after_error == new.disable_after_error
            && *disable_after_cease == new.disable_after_cease
            && *refusal_damping == new.refusal_damping
            && *password == new.password
            && *remote_range == new.remote_range
            && *dynamic_name == new.dynamic_name
            && *dynamic_name_digits == new.dynamic_name_digits;
        !same
    }
}

/// Options of a channel (`struct bgp_channel_config`).
#[derive(Clone, Debug)]
pub struct BgpChannelConfig {
    pub afi: Afi,
    pub desc: &'static AfDesc,
    pub next_hop_addr: IpAddr,
    pub next_hop_self: NhMode,
    pub next_hop_keep: NhMode,
    pub next_hop_prefer: NhPrefer,
    pub llnh_format: LlnhFormat,
    pub mandatory: bool,
    pub gw_mode: GwMode,
    pub secondary: bool,
    pub validate: bool,
    pub gr_able: bool,
    pub llgr_able: bool,
    /// Routes may stay after a long-lived restart of the neighbor.
    pub llgr_aware: bool,
    pub llgr_time: u32,
    pub min_llgr_time: u32,
    pub max_llgr_time: u32,
    pub ext_next_hop: bool,
    pub require_ext_next_hop: bool,
    pub add_path: AddPath,
    pub require_add_path: bool,
    pub multiple_labels: MultipleLabels,
    pub ignore_otc: bool,
    pub aigp: bool,
    pub aigp_originate: bool,
    /// Accept and send the attribute Prefix-SID.
    pub prefix_sid: bool,
    pub cost: u32,
    /// Use routes whose next hop cannot be reached, as BIRD 2.20 does.
    pub allow_unresolved: bool,
    /// Announce routes which the kernel has refused.
    pub allow_uninstalled: bool,
    /// Minimum time between announcements, zero without a limit. Not in BIRD 2.20.
    pub adv_interval: Btime,
    /// Keep received routes, unless the user has decided when the import filter uses RPKI.
    pub import_table: bool,
    pub export_table: bool,
    pub igp_tables: IgpTables,
    pub base_table: Option<Rc<TableConfig>>,
    given: Given,
}

/// Options whose default depends on the others, as far as they are known. After
/// [`postconfig`] they all are, so a protocol which is used as a template passes
/// its values on.
#[derive(Clone, Debug, Default)]
struct Given {
    next_hop_keep: Option<NhMode>,
    next_hop_prefer: Option<NhPrefer>,
    gw_mode: Option<GwMode>,
    gr_able: Option<bool>,
    llgr_able: Option<bool>,
    /// The long-lived restart is wanted by the channel itself.
    llgr_aware: bool,
    llgr_time: Option<u32>,
    min_llgr_time: Option<u32>,
    max_llgr_time: Option<u32>,
    aigp: Option<bool>,
    prefix_sid: Option<bool>,
    validate: Option<bool>,
    import_table: Option<bool>,
}

impl BgpChannelConfig {
    /// Import tables are not a wish of the user, but a consequence of filters.
    pub(crate) fn has_automatic_import_table(&self) -> bool {
        self.given.import_table.is_none()
    }
    fn new(desc: &'static AfDesc) -> BgpChannelConfig {
        BgpChannelConfig {
            afi: desc.afi,
            desc,
            next_hop_addr: IpAddr::NONE,
            next_hop_self: NhMode::No,
            next_hop_keep: NhMode::No,
            next_hop_prefer: NhPrefer::Global,
            llnh_format: LlnhFormat::Native,
            mandatory: false,
            gw_mode: GwMode::Direct,
            secondary: false,
            validate: false,
            gr_able: false,
            llgr_able: false,
            llgr_aware: false,
            llgr_time: 0,
            min_llgr_time: 0,
            max_llgr_time: u32::MAX,
            ext_next_hop: false,
            require_ext_next_hop: false,
            add_path: AddPath::NONE,
            require_add_path: false,
            multiple_labels: match desc.is_labelled() {
                true => MultipleLabels::Negotiated(MAX_LABELS as u8),
                false => MultipleLabels::Off,
            },
            ignore_otc: false,
            aigp: false,
            aigp_originate: false,
            prefix_sid: false,
            cost: 0,
            allow_unresolved: false,
            allow_uninstalled: false,
            import_table: false,
            export_table: false,
            adv_interval: Btime::ZERO,
            igp_tables: IgpTables::default(),
            base_table: None,
            given: Given::default(),
        }
    }
}

/// Options of a BGP channel, `None` for MPLS and neighbor channels.
pub fn channel_conf(c: &ChannelConfig) -> Option<&Rc<BgpChannelConfig>> {
    c.spec_opt()
}
/// BGP channels of a protocol.
pub fn bgp_channels(cf: &ProtoConfig) -> impl Iterator<Item = (&Rc<ChannelConfig>, &Rc<BgpChannelConfig>)> {
    cf.channels.iter().filter_map(|c| Some((c, channel_conf(c)?)))
}

pub fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    if cf.is_template {
        return Ok(());
    }
    let has_llgr = bgp_channels(cf).any(|(_, c)| c.given.llgr_aware);
    let c = Rc::make_mut(cf.spec_mut::<Rc<BgpConfig>>());
    c.set_defaults(has_llgr);
    c.check(p)?;
    let c = cf.spec::<Rc<BgpConfig>>().clone();
    // Tables of paired channels are used too, so changes are visible only for the
    // following channels, as in the original.
    for i in 0..cf.channels.len() {
        if channel_conf(&cf.channels[i]).is_some() {
            finish_channel(p, &c, cf, i)?;
            check_channel_tables(p, cf, i);
        }
    }
    if cf.channel(NetType::Neighbor).is_some() && c.remote_range.is_none() {
        return p.err("Neighbor channel requires dynamic BGP (neighbor range option)");
    }
    Ok(())
}

impl BgpConfig {
    pub fn interprets(&self) -> Interpret {
        match self.interpret_communities {
            Some(false) => Interpret::None,
            None if self.rs_client => Interpret::Stale,
            _ => Interpret::All,
        }
    }
    /// Values which depend on other options. The long-lived restart may be configured for
    /// some channels only.
    fn set_defaults(&mut self, has_llgr: bool) {
        // Zero remote AS should mean unspecified external one.
        if self.remote_as == 0 && self.peer_type == Some(PeerType::Internal) {
            self.remote_as = self.local_as;
        }
        // EBGP is direct by default, IBGP is not.
        if !std::mem::replace(&mut self.multihop_is_set, true) {
            self.multihop = self.is_internal().then_some(DEFAULT_MULTIHOP);
        }
        // It must not be enabled by default, RFC 9494 5.
        if !self.llgr_mode_is_set {
            self.llgr_mode = if has_llgr && self.gr_mode.is_on() { GrMode::Aware } else { GrMode::Off };
        }
        if !std::mem::replace(&mut self.check_link_is_set, true) {
            self.check_link = self.multihop.is_none();
        }
        self.ipv4 = if self.remote_ip.is_zero() {
            self.remote_range.as_ref().is_some_and(|n| n.net_type() == NetType::Ip4)
        } else {
            self.remote_ip.is_ip4()
        };
    }

    fn check(&mut self, p: &Parser<'_>) -> CfResult {
        self.check_neighbor(p)?;
        self.check_features(p)?;
        self.check_multihop(p)?;
        self.check_times(p)?;
        self.check_auth(p)
    }

    fn check_neighbor(&self, p: &Parser<'_>) -> CfResult {
        let internal = self.is_internal();
        if self.local_as == 0 {
            return p.err("Local AS number must be set");
        }
        if self.remote_ip.is_zero() && self.remote_range.is_none() {
            return p.err("Neighbor must be configured");
        }
        if self.strict_bind && self.local_ip.is_zero() && self.ipatt.is_none() && self.iface.is_none() {
            return p.err("Local address or an interface must be configured for strict bind");
        }
        if self.remote_as == 0 && self.peer_type.is_none() {
            return p.err("Remote AS number (or peer type) must be set");
        }
        if self.peer_type == Some(PeerType::Internal) && !internal {
            return p.err("IBGP cannot have different ASNs");
        }
        if self.peer_type == Some(PeerType::External) && internal {
            return p.err("EBGP cannot have the same ASNs");
        }
        if self.iface.is_none() && self.has_link_local() {
            return p.err("Link-local addresses require defined interface");
        }
        if self.iface.is_some() && self.ipatt.is_some() {
            return p.err("Interface and interface range cannot be configured together");
        }
        if self.ipatt.is_some() && !self.strict_bind {
            return p.err("Interface range needs strict bind");
        }
        if !(self.capabilities.is_on() && self.enable_as4) && self.remote_as > 0xffff {
            return p.err("Neighbor AS number out of range (AS4 not available)");
        }
        Ok(())
    }
    fn has_link_local(&self) -> bool {
        self.local_ip.is_link_local() || self.remote_ip.is_link_local()
    }

    fn check_features(&self, p: &Parser<'_>) -> CfResult {
        let internal = self.is_internal();
        if !internal && self.rr_client {
            return p.err("Only internal neighbor can be RR client");
        }
        if internal && self.rs_client {
            return p.err("Only external neighbor can be RS client");
        }
        if internal && self.local_role.is_some() {
            return p.err("Local role cannot be set on IBGP sessions");
        }
        if self.is_interior() && self.local_role.is_some() {
            log_warn!("BGP roles are not recommended to be used within AS confederations");
        }
        let has_enhanced = self.enable_refresh && self.enable_enhanced_refresh;
        let useless = [
            (self.require_enhanced_refresh && !has_enhanced, "Enhanced refresh required but disabled"),
            (self.require_as4 && !self.enable_as4, "AS4 support required but disabled"),
            (
                self.require_extended_messages && !self.enable_extended_messages,
                "Extended messages required but not enabled",
            ),
            (self.require_gr && !self.gr_mode.is_on(), "Graceful restart required but not enabled"),
            (
                self.require_llgr && !self.llgr_mode.is_on(),
                "Long-lived graceful restart required but not enabled",
            ),
        ];
        useless.iter().filter(|w| w.0).for_each(|w| p.warn(w.1));
        if self.require_roles && self.local_role.is_none() {
            return p.err("Local role must be set if roles are required");
        }
        if self.confederation == 0 && self.confederation_member {
            return p.err("Confederation ID must be set for member sessions");
        }
        Ok(())
    }

    fn check_multihop(&self, p: &Parser<'_>) -> CfResult {
        if self.multihop.is_some() {
            if self.has_link_local() {
                return p.err("Multihop BGP cannot be used with link-local addresses");
            }
            if self.iface.is_some() || self.ipatt.is_some() {
                return p.err("Multihop BGP cannot be bound to interface");
            }
            if self.check_link {
                return p.err("Multihop BGP cannot depend on link state");
            }
            if self.bfd.is_some() && self.local_ip.is_zero() {
                return p.err("Multihop BGP with BFD requires specified local address");
            }
            if self.onlink {
                return p.err("Multihop BGP cannot be configured onlink");
            }
        }
        let has_iface = self.iface.is_some() || self.ipatt.is_some();
        if self.onlink && !has_iface && !self.passive && !self.remote_ip.is_zero() {
            return p.err("Active onlink BGP must have interface configured");
        }
        Ok(())
    }

    fn check_times(&self, p: &Parser<'_>) -> CfResult {
        if !self.gr_mode.is_on() && self.llgr_mode.is_on() {
            return p.err("Long-lived graceful restart requires basic graceful restart");
        }
        if self.is_internal() && self.enforce_first_as {
            return p.err("Enforce first AS check is requires EBGP sessions");
        }
        if self.keepalive_time > self.hold_time {
            return p.err("Keepalive time must be at most hold time");
        }
        if self.keepalive_time > self.hold_time / 2 {
            log_warn!("Keepalive time should be at most 1/2 of hold time");
        }
        if matches!(self.send_hold_time, SendHold::Time(t) if t != 0 && t < self.hold_time) {
            return p.err("Send hold time must be zero or at least hold time");
        }
        if self.min_hold_time > self.hold_time {
            let (min, max) = (self.min_hold_time, self.hold_time);
            return p.err(format!("Min hold time ({min}) exceeds hold time ({max})"));
        }
        let keepalive = if self.keepalive_time != 0 { self.keepalive_time } else { self.hold_time / 3 };
        if self.min_keepalive_time > keepalive {
            let min = self.min_keepalive_time;
            return p.err(format!("Min keepalive time ({min}) exceeds keepalive time ({keepalive})"));
        }
        if self.min_gr_time > self.max_gr_time {
            let (min, max) = (self.min_gr_time, self.max_gr_time);
            let msg = format!("Min graceful restart time ({min}) exceeds max graceful restart time ({max})");
            return p.err(msg);
        }
        check_llgr_range(p, self.min_llgr_time, self.max_llgr_time)
    }

    fn check_auth(&mut self, p: &Parser<'_>) -> CfResult {
        // The option `authentication` did not exist in old versions.
        if self.auth_type == AuthType::None && self.password.is_some() && self.ao_keys.is_empty() {
            p.warn("Missing authentication option, assuming MD5");
            self.auth_type = AuthType::Md5;
        }
        if (self.auth_type == AuthType::Md5) != self.password.is_some() {
            return p.err("MD5 authentication and password option should be used together");
        }
        if (self.auth_type == AuthType::Ao) == self.ao_keys.is_empty() {
            return p.err("AO authentication and keys option should be used together");
        }
        Ok(())
    }
}

fn check_llgr_range(p: &Parser<'_>, min: u32, max: u32) -> CfResult {
    if min > max {
        return p.err(format!("Min long-lived stale time ({min}) exceeds max long-lived stale time ({max})"));
    }
    Ok(())
}

/// Defaults and checks of the channel at the given position.
fn finish_channel(p: &Parser<'_>, c: &BgpConfig, cf: &mut ProtoConfig, index: usize) -> CfResult {
    let mut ch = (*cf.channels[index]).clone();
    let mut cc = (**ch.spec::<Rc<BgpChannelConfig>>()).clone();
    let interior = c.is_interior();

    if matches!(ch.in_filter, FilterRef::Undef) {
        if !interior {
            return p.err("EBGP requires explicit import policy");
        }
        ch.in_filter = FilterRef::Accept;
    }
    if matches!(ch.out_filter, FilterRef::Undef) {
        if !interior {
            return p.err("EBGP requires explicit export policy");
        }
        ch.out_filter = FilterRef::Reject;
    }
    if c.disable_after_error {
        // A restart would be an error, which has to disable the protocol.
        for l in [&mut ch.rx_limit, &mut ch.in_limit, &mut ch.out_limit] {
            if l.action == LimitAction::Restart {
                l.action = LimitAction::Disable;
            }
        }
    }
    if ch.damping.is_some() && interior {
        let place = if c.is_internal() { "on IBGP sessions" } else { "inside of a confederation" };
        p.warn(format!("{}.{}: Route flap damping is not used {place}", cf.name, ch.name));
        ch.damping = None;
    }

    cc.set_defaults(c);
    // The validation input is needed even if revalidation is manual
    // or rate-limited. Outbound validation does not require this table.
    let validates = !ch.in_filter.roa_tables().is_empty();
    if validates && cc.given.import_table == Some(false) {
        return p.err(format!(
            "{}.{}: import table off conflicts with inbound validation, remove import table off",
            cf.name, ch.name
        ));
    }
    cc.import_table = cc.given.import_table.unwrap_or(validates);
    cc.set_tables(p, cf, &ch)?;
    cc.check(p, c, &ch)?;
    *ch.spec_mut::<Rc<BgpChannelConfig>>() = Rc::new(cc);
    cf.channels[index] = Rc::new(ch);
    Ok(())
}

fn check_channel_tables(p: &mut Parser<'_>, cf: &ProtoConfig, index: usize) {
    let ch = &cf.channels[index];
    let Some(c) = channel_conf(ch) else { return };
    if matches!(c.desc.afi, Afi::VPN4_MC | Afi::VPN6_MC) && !matches!(ch.in_filter, FilterRef::Reject) {
        if let Some(t) = &ch.table {
            p.imports_vpn_multicast(t);
        }
    }
    // Routes with labels are of use only with a path to the next hop.
    if c.desc.is_labelled() && c.gw_mode.is_recursive() {
        p.channel_needs_paths(format!("{}.{}", cf.name, c.desc.name), &c.igp_tables);
    }
}

impl BgpChannelConfig {
    /// Where next hops are looked for
    pub(crate) fn vias(&self) -> Vias {
        self.igp_tables.vias(self.gw_mode == GwMode::Indirect)
    }
    fn set_defaults(&mut self, c: &BgpConfig) {
        let g = &mut self.given;
        self.next_hop_keep = g.next_hop_keep.unwrap_or(match (c.rr_client, c.rs_client) {
            (true, _) => NhMode::Ibgp,
            (_, true) => NhMode::RsClient,
            _ => NhMode::No,
        });
        let by_distance = if c.multihop.is_some() { GwMode::Recursive } else { GwMode::Direct };
        self.gw_mode = *g.gw_mode.get_or_insert(by_distance);
        self.next_hop_prefer = *g.next_hop_prefer.get_or_insert(match self.gw_mode {
            GwMode::Direct => NhPrefer::Global,
            GwMode::Recursive | GwMode::Indirect => NhPrefer::Local,
        });
        self.gr_able = *g.gr_able.get_or_insert(c.gr_mode == GrMode::Able);
        self.llgr_able = *g.llgr_able.get_or_insert(c.llgr_mode == GrMode::Able);
        self.llgr_aware = c.llgr_mode.is_on() && (c.llgr_mode_is_set || g.llgr_aware);
        self.llgr_time = *g.llgr_time.get_or_insert(c.llgr_time);
        self.min_llgr_time = *g.min_llgr_time.get_or_insert(c.min_llgr_time);
        self.max_llgr_time = *g.max_llgr_time.get_or_insert(c.max_llgr_time);
        self.aigp = *g.aigp.get_or_insert(c.is_interior());
        // RFC 8669 4, 5.1 and 8. A confederation is one AS with one administration.
        self.prefix_sid = *g.prefix_sid.get_or_insert(c.is_interior());
        // RFC 8955 6. It is not a part of the given ones, see `set_tables`.
        self.validate = self.afi.is_flow() && g.validate.unwrap_or(!c.is_interior());
    }

    fn set_tables(&mut self, p: &Parser<'_>, cf: &ProtoConfig, ch: &ChannelConfig) -> CfResult {
        if self.gw_mode.is_recursive() && !self.desc.no_igp {
            let (ip4, ip6) = (self.afi.is_ipv4(), self.afi.is_ipv6());
            // The last one by RFC 4659 3.2.1
            let both = self.ext_next_hop || !(ip4 || ip6) || self.afi == Afi::VPN6_MPLS;
            if self.igp_tables.ip4.is_empty() && (ip4 || both) {
                self.igp_tables.ip4 = self.default_igp_tables(p, cf, ch, NetType::Ip4)?;
            }
            if self.igp_tables.ip6.is_empty() && (ip6 || both) {
                self.igp_tables.ip6 = self.default_igp_tables(p, cf, ch, NetType::Ip6)?;
            }
            let has = |list: &[_]| !list.is_empty();
            let is_mismatched = (has(&self.igp_tables.ip4) && ip6) || (has(&self.igp_tables.ip6) && ip4);
            if is_mismatched && !both {
                return p.err("Mismatched IGP table type");
            }
        }
        if self.validate {
            if self.base_table.is_none() {
                self.base_table = Some(self.default_base_table(p, cf)?);
            }
            if self.given.validate.is_none() {
                self.validate_by_default(p, cf, ch);
            }
        }
        Ok(())
    }
    /// The user may not know about the validation, so the base table gets what is needed.
    fn validate_by_default(&self, p: &Parser<'_>, cf: &ProtoConfig, ch: &ChannelConfig) {
        let Some(t) = &self.base_table else { return };
        t.opts.borrow_mut().trie_needed = true;
        let unicast = if self.afi == Afi::FLOW4 { Afi::IPV4 } else { Afi::IPV6 };
        let is_receiving = !matches!(ch.in_filter, FilterRef::Reject);
        if is_receiving && !bgp_channels(cf).any(|c| c.1.afi == unicast) {
            p.warn(format!(
                "{}.{}: Flow specifications are valid only for networks of the neighbor in table {}, see option validate",
                cf.name, ch.name, t.name
            ));
        }
    }
    fn default_igp_tables(
        &self,
        p: &Parser<'_>,
        cf: &ProtoConfig,
        ch: &ChannelConfig,
        ty: NetType,
    ) -> CfResult<Vec<Rc<TableConfig>>> {
        if let Some(t) = ch.table.as_ref().filter(|t| t.addr_type == ty) {
            return Ok(vec![t.clone()]);
        }
        // Channel with the same SAFI and the other of IPv4 and IPv6.
        let paired = Afi(self.afi.0 ^ 0x30000);
        if let Some((ch2, cc2)) = bgp_channels(cf).find(|c| c.1.afi == paired) {
            let igp = if ty == NetType::Ip4 { &cc2.igp_tables.ip4 } else { &cc2.igp_tables.ip6 };
            if !igp.is_empty() {
                return Ok(igp.clone());
            }
            if let Some(t) = ch2.table.as_ref().filter(|t| t.addr_type == ty) {
                return Ok(vec![t.clone()]);
            }
        }
        match &p.cf.def_tables[ty as usize] {
            Some(t) => Ok(vec![t.clone()]),
            None => p.err("Undefined IGP table"),
        }
    }
    fn default_base_table(&self, p: &Parser<'_>, cf: &ProtoConfig) -> CfResult<Rc<TableConfig>> {
        let (ty, unicast) = match self.afi {
            Afi::FLOW4 => (NetType::Ip4, Afi::IPV4),
            _ => (NetType::Ip6, Afi::IPV6),
        };
        let paired = bgp_channels(cf).find(|c| c.1.afi == unicast).and_then(|c| c.0.table.clone());
        match paired.or_else(|| p.cf.def_tables[ty as usize].clone()) {
            Some(t) => Ok(t),
            None => p.err("Undefined base table"),
        }
    }

    fn check(&self, p: &Parser<'_>, c: &BgpConfig, ch: &ChannelConfig) -> CfResult {
        if self.ignore_otc && self.afi.is_role_applicable() && c.local_role.is_some() {
            return p.err("Cannot ignore OTC on a unicast channel with a BGP role");
        }
        let is_sorted = ch.table.as_ref().is_some_and(|t| t.opts.borrow().sorted);
        let has_trie = |t: &TableConfig| t.opts.borrow().trie_used || t.opts.borrow().trie_needed;
        if let Some(t) = self.base_table.as_ref().filter(|t| !has_trie(t)) {
            return p.err(format!("Flowspec validation requires base table ({}) with trie", t.name));
        }
        if c.multihop.is_some() && self.gw_mode == GwMode::Direct {
            return p.err("Multihop BGP cannot use direct gateway mode");
        }
        if self.gw_mode == GwMode::Indirect && (self.desc.no_igp || self.afi == Afi::EVPN) {
            return p.err("Indirect gateway mode limited to IP, VPN and labelled channels");
        }
        if self.gw_mode.is_recursive() && is_sorted {
            return p.err("BGP in recursive mode prohibits sorted table");
        }
        if c.deterministic_med && c.deterministic_med_is_set && is_sorted {
            return p.err("BGP with deterministic MED prohibits sorted table");
        }
        if self.secondary && !is_sorted {
            return p.err("BGP with secondary option requires sorted table");
        }
        if self.require_ext_next_hop && !self.ext_next_hop {
            p.warn("Extended next hop required but not enabled");
        }
        if self.require_add_path && !self.add_path.is_some() {
            p.warn("ADD-PATH required but not enabled");
        }
        check_llgr_range(p, self.min_llgr_time, self.max_llgr_time)
    }
}
