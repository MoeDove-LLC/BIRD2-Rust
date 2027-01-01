//! The instance of the protocol with its connections and channels, and hooks
//! called by the core (`struct bgp_proto`).

use crate::af::{AfDesc, Afi};
use crate::auth::AoKeys;
use crate::caps::Caps;
use crate::config::{bgp_channels, BgpChannelConfig, BgpConfig, MultipleLabels};
use crate::error::LastError;
use crate::export::Origins;
use crate::interval::Advertising;
use crate::listen::ListenRequest;
use crate::nexthop::{DirectCache, NextHopCache};
use crate::txqueue::TxQueue;
use bird_core::bfd::BfdRequestId;
use bird_core::hostcache::Vias;
use bird_core::log::{log_rl_msg, Level, RateLimit};
use bird_core::prelude::*;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Weak;

/// Length of the common header of messages.
pub const HEADER_LENGTH: usize = 19;
/// Longest message without and with the extended message capability.
pub const MAX_MESSAGE_LENGTH: usize = 4096;
pub const MAX_EXT_MESSAGE_LENGTH: usize = 65535;

/// States of a connection (`BS_*`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
#[repr(u8)]
pub enum ConnState {
    #[default]
    Idle = 0,
    /// Attempting to connect.
    Connect = 1,
    /// Waiting before the next attempt to connect.
    Active = 2,
    OpenSent = 3,
    OpenConfirm = 4,
    Established = 5,
    /// Used during transition to Idle, while a notification is being sent.
    Close = 6,
}

/// Which of the two connections.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side {
    /// Opened by us.
    Out,
    /// Accepted from the neighbor.
    In,
}
impl Side {
    pub const BOTH: [Side; 2] = [Side::Out, Side::In];
    pub fn other(self) -> Side {
        match self {
            Side::Out => Side::In,
            Side::In => Side::Out,
        }
    }
}

bitflags::bitflags! {
    /// Messages of a connection waiting for transmission.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct ConnPending: u8 {
        const OPEN = 1;
        const NOTIFICATION = 2;
        const KEEPALIVE = 4;
        /// Close the connection.
        const CLOSE = 8;
    }
    /// Messages of a channel waiting for transmission.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct ChanPending: u8 {
        const ROUTE_REFRESH = 1;
        const BEGIN_REFRESH = 2;
        /// Routes, and an end mark after them.
        const UPDATE = 4;
        /// Only while the original automatic reason still holds.
        const REFILL = 8;
    }
}

/// Contents of a NOTIFICATION, received or sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Notification {
    pub code: u8,
    pub subcode: u8,
    pub data: Vec<u8>,
}

/// One of the connections with the neighbor (`struct bgp_conn`).
#[derive(Default)]
pub struct BgpConn {
    pub state: ConnState,
    pub sk: Option<SockId>,
    /// Both sides support 4-octet AS numbers.
    pub as4_session: bool,
    pub ext_messages: bool,
    /// AS number of the neighbor from its OPEN.
    pub received_as: u32,
    /// Both OPEN messages with headers.
    pub local_open: Option<Rc<[u8]>>,
    pub remote_open: Option<Rc<[u8]>>,
    pub local_caps: Caps,
    pub remote_caps: Caps,
    pub pending: ConnPending,
    /// The channel used last for transmission and how many times in succession.
    pub last_channel: usize,
    pub last_channel_count: u32,
    pub notify: Option<Notification>,
    /// Negotiated times in seconds.
    pub hold_time: u32,
    pub keepalive_time: u32,
    pub send_hold_time: u32,
    pub(crate) timers: ConnTimers,
}
impl BgpConn {
    /// Longest message to be sent.
    pub fn max_message_length(&self) -> usize {
        if self.ext_messages {
            MAX_EXT_MESSAGE_LENGTH
        } else {
            MAX_MESSAGE_LENGTH
        }
    }
}

/// Timers and the transmission event of a connection. They exist as long as the
/// protocol runs.
#[derive(Clone, Copy, Default)]
pub(crate) struct ConnTimers {
    pub connect: TimerId,
    pub hold: TimerId,
    pub keepalive: TimerId,
    pub send_hold: TimerId,
    pub tx: EventId,
}

#[derive(Default)]
pub struct Conns {
    pub out: BgpConn,
    pub inc: BgpConn,
}
impl std::ops::Index<Side> for Conns {
    type Output = BgpConn;
    fn index(&self, side: Side) -> &BgpConn {
        match side {
            Side::Out => &self.out,
            Side::In => &self.inc,
        }
    }
}
impl std::ops::IndexMut<Side> for Conns {
    fn index_mut(&mut self, side: Side) -> &mut BgpConn {
        match side {
            Side::Out => &mut self.out,
            Side::In => &mut self.inc,
        }
    }
}

/// Phases of the start of the protocol (`BSS_*`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub enum StartState {
    /// Used before ready to send or receive anything.
    #[default]
    Prepare,
    /// Delayed after an error.
    Delay,
    /// Connections are made and accepted.
    Connect,
}
impl StartState {
    pub(crate) fn is_preparing(self) -> bool {
        self == StartState::Prepare
    }
}

/// Attempts to connect to a neighbor which has refused the session. They become rare and end at
/// last (RFC 4486 4). The neighbor may connect at any time.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Refusal {
    /// Their number, beginning with one. Zero for others, one more when the end was logged.
    pub attempts: u32,
    /// Delay of the last one in seconds. A session does not change it.
    pub delay: u32,
}
impl Refusal {
    /// With default options, it takes three days.
    pub const MAX_ATTEMPTS: u32 = 1000;

    pub fn is_final(self) -> bool {
        self.attempts >= Refusal::MAX_ATTEMPTS
    }
}

/// Restart of the neighbor (`BGP_GRS_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum GrActive {
    #[default]
    None,
    Regular,
    LongLived,
}

/// What happens to unconfirmed routes at the scheduled refresh deadline.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum StaleAction {
    Discard,
    LongLived,
}

/// Progress of the initial and repeated exchange of all routes in one direction
/// (`BFS_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum FeedState {
    #[default]
    None,
    /// The initial feed, which ends with End-of-RIB.
    Loading,
    /// The feed is finished, but not everything was sent.
    Loaded,
    /// Repeated one between BoRR and EoRR.
    Refreshing,
    Refreshed,
}

/// Labels of networks in messages of a session, RFC 8277 2.1.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LabelStacks {
    /// A stack ends with the bottom-of-stack bit. Otherwise it is one label.
    pub are_used: bool,
    /// The largest numbers of labels.
    pub rx: usize,
    pub tx: usize,
}
impl LabelStacks {
    pub const SINGLE: LabelStacks = LabelStacks { are_used: false, rx: 1, tx: 1 };
    pub const ANY: LabelStacks = LabelStacks { are_used: true, rx: usize::MAX, tx: usize::MAX };

    /// The result for numbers from the capabilities of both sides, zero without them.
    pub fn new(conf: MultipleLabels, local: u8, remote: u8) -> LabelStacks {
        // There may be always one label, and the highest value means no limit.
        let limit = |n: u8| if n == u8::MAX { usize::MAX } else { n.into() };
        match conf {
            _ if local > 0 && remote > 0 => {
                LabelStacks { are_used: true, rx: limit(local), tx: limit(remote) }
            }
            MultipleLabels::Always => LabelStacks::ANY,
            _ => LabelStacks::SINGLE,
        }
    }
}

/// BGP part of a channel (`struct bgp_channel`).
pub struct BgpChannel {
    pub id: ChannelId,
    pub afi: Afi,
    pub desc: &'static AfDesc,
    pub conf: Rc<BgpChannelConfig>,
    /// Negotiated with the neighbor in the current session or the last one.
    pub active: bool,
    /// Tables for recursive next hops and flowspec validation. They are locked
    /// while the channel is not down.
    pub igp: Vias,
    pub base_table: Option<TableId>,

    /// Routes to be sent.
    pub tx: TxQueue,
    pub(crate) origins: Origins,
    /// Confederations consulted for this channel, including rejected routes.
    pub(crate) otc_sources: RefCell<BTreeSet<u32>>,
    pub(crate) received_next_hop: NextHopCache,
    pub(crate) direct_next_hop: DirectCache,
    pub(crate) sent_next_hop: NextHopCache,
    pub(crate) advertising: Advertising,
    pub pending: ChanPending,
    /// Local address for the attribute NEXT_HOP.
    pub next_hop_addr: IpAddr,
    /// Link-local version of it.
    pub link_addr: IpAddr,
    /// The widest connected IPv6 subnet shared with the receiver.
    pub(crate) next_hop_ifa: Option<Rc<Ifa>>,
    /// Both IPv4 and IPv6 next hops are allowed.
    pub ext_next_hop: bool,
    pub add_path_rx: bool,
    pub add_path_tx: bool,
    pub labels: LabelStacks,
    pub feed_state: FeedState,
    pub load_state: FeedState,
    pub(crate) input_refresh: Option<bird_core::table::InputRefresh>,
    pub(crate) refill_after: bool,
    pub(crate) refill_warned: bool,

    /// The neighbor could do graceful restart.
    pub gr_ready: bool,
    pub gr_active: GrActive,
    /// First stale mark of a regular restart, including time disconnected.
    pub(crate) gr_started: Btime,
    /// The last established session listed this family for regular GR.
    pub(crate) gr_listed: bool,
    /// This recovery may still transition to LLGR when End-of-RIB is missing.
    pub(crate) llgr_pending: bool,
    /// Time of the long-lived restart in seconds, zero when it is not possible.
    pub llgr_time: u32,
    /// End of the long-lived restart.
    pub(crate) stale_timer: TimerId,
    /// Limit of the time without End-of-RIB or EoRR.
    pub(crate) refresh_timer: TimerId,
    pub(crate) refresh_action: StaleAction,
    /// That time has passed before the neighbor has announced everything again.
    pub(crate) is_overdue: bool,
    /// Tables are locked and flowspec routes linked.
    pub(crate) is_prepared: bool,
}

impl BgpChannel {
    /// Tables which are needed besides that of routes
    pub(crate) fn other_tables(&self) -> impl Iterator<Item = TableId> + '_ {
        self.igp.tables().chain(self.base_table)
    }
    pub(crate) fn new(id: ChannelId, conf: &Rc<BgpChannelConfig>) -> BgpChannel {
        BgpChannel {
            id,
            afi: conf.afi,
            desc: conf.desc,
            conf: conf.clone(),
            active: false,
            igp: conf.vias(),
            base_table: conf.base_table.as_ref().map(|t| t.table.get()),
            tx: TxQueue::new(conf.desc.net == NetType::Ip4),
            origins: Origins::default(),
            otc_sources: RefCell::default(),
            received_next_hop: NextHopCache::default(),
            direct_next_hop: DirectCache::default(),
            sent_next_hop: NextHopCache::default(),
            advertising: Advertising::default(),
            pending: ChanPending::empty(),
            next_hop_addr: IpAddr::NONE,
            link_addr: IpAddr::NONE,
            next_hop_ifa: None,
            ext_next_hop: false,
            add_path_rx: false,
            add_path_tx: false,
            labels: LabelStacks::SINGLE,
            feed_state: FeedState::None,
            load_state: FeedState::None,
            input_refresh: None,
            refill_after: false,
            refill_warned: false,
            gr_ready: false,
            gr_active: GrActive::None,
            gr_started: Btime::ZERO,
            gr_listed: false,
            llgr_pending: false,
            llgr_time: 0,
            stale_timer: TimerId::NONE,
            refresh_timer: TimerId::NONE,
            refresh_action: StaleAction::Discard,
            is_overdue: false,
            is_prepared: false,
        }
    }
}

/// Counters since the last start (`struct bgp_stats`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub rx_messages: u64,
    pub tx_messages: u64,
    pub rx_updates: u64,
    pub tx_updates: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Not reset by a restart.
    pub established_transitions: u64,
}

/// Member numbers known from any session in the configuration, including
/// those absent from the path of a particular route (RFC 9234 section 5).
#[derive(Default)]
struct Confederations {
    config: Weak<bird_core::conf::Config>,
    members: Rc<BTreeMap<u32, BTreeSet<u32>>>,
}

impl Confederations {
    fn members(core: &mut Core) -> Rc<BTreeMap<u32, BTreeSet<u32>>> {
        let Some(config) = core.config.clone() else { return Rc::default() };
        let index = core.shared_state::<Self>();
        if !std::ptr::eq(index.config.as_ptr(), &*config) {
            index.config = Rc::downgrade(&config);
            let mut map = BTreeMap::<u32, BTreeSet<u32>>::new();
            for cf in config.protos.iter().filter(|cf| cf.class.id == ProtoClassId::Bgp) {
                let c = cf.spec::<Rc<BgpConfig>>();
                if c.confederation == 0 {
                    continue;
                }
                let members = map.entry(c.confederation).or_default();
                members.insert(c.local_as);
                if c.confederation_member && c.remote_as != 0 {
                    members.insert(c.remote_as);
                }
            }
            index.members = Rc::new(map);
        }
        index.members.clone()
    }
}

/// What functions without access to the instance need to know about the session
/// which a route comes from; published in [`RteSrc::info`].
///
/// [`RteSrc::info`]: bird_core::attrs::RteSrc::info
#[derive(Clone)]
pub struct SessionInfo {
    pub name: Rc<str>,
    pub conf: Rc<BgpConfig>,
    pub local_ip: IpAddr,
    pub remote_ip: IpAddr,
    pub local_as: u32,
    pub remote_as: u32,
    pub public_as: u32,
    pub local_id: u32,
    pub remote_id: u32,
    pub rr_cluster_id: u32,
    /// Received routes which have been in these clusters are ignored.
    pub clusters: Rc<[u32]>,
    pub(crate) confed_members: Rc<BTreeMap<u32, BTreeSet<u32>>>,
    pub is_internal: bool,
    pub is_interior: bool,
    pub as4_session: bool,
    pub rr_client: bool,
    pub rs_client: bool,
    pub vrf: Option<Rc<Iface>>,
    pub vrf_set: bool,
    /// The neighbor when the session is direct.
    pub neigh: Option<Rc<Neighbor>>,
    /// Shared by all sessions of an instance.
    messages: Rc<RefCell<RateLimit>>,
}
impl SessionInfo {
    /// Route-server transparency applies only between two clients.
    pub fn transparent_to(&self, from: Option<&SessionInfo>) -> bool {
        self.rs_client && from.is_some_and(|s| s.rs_client)
    }

    /// Log something about data from the neighbor. There may be a message for each route or
    /// for a few octets, which should not fill the disk, so just the first 1000 are written
    /// without a limit.
    pub fn report(&self, level: Level, text: std::fmt::Arguments<'_>) {
        log_rl_msg(&mut self.messages.borrow_mut(), level, format_args!("{}: {text}", self.name));
    }
    /// Session from which routes of the source come. `None` for other protocols.
    pub fn of(src: &RteSrc) -> Option<Rc<SessionInfo>> {
        src.info::<SessionInfo>()
    }
    /// Origin for a path within this AS or confederation (RFC 6811 §2).
    pub fn validation_as(&self) -> u32 {
        if self.conf.confederation != 0 {
            self.conf.confederation
        } else {
            self.local_as
        }
    }

    /// What is known from the configuration.
    pub fn configured(slot: &ProtoSlot, conf: &Rc<BgpConfig>) -> SessionInfo {
        SessionInfo {
            name: slot.name.clone(),
            conf: conf.clone(),
            local_ip: conf.local_ip,
            remote_ip: conf.remote_ip,
            local_as: conf.local_as,
            remote_as: conf.remote_as,
            public_as: conf.local_as,
            local_id: 0,
            remote_id: 0,
            rr_cluster_id: 0,
            clusters: [].into(),
            confed_members: Rc::default(),
            is_internal: conf.is_internal(),
            is_interior: conf.is_interior(),
            as4_session: false,
            rr_client: conf.rr_client,
            rs_client: conf.rs_client,
            vrf: slot.vrf.clone(),
            vrf_set: slot.vrf_set,
            neigh: None,
            messages: Rc::new(RefCell::new(RateLimit::new(10, 1000))),
        }
    }
    /// Interface of a direct session.
    pub fn iface(&self) -> Option<Rc<Iface>> {
        self.neigh.as_ref().and_then(|n| n.iface())
    }
}

/// An instance of BGP (`struct bgp_proto`).
pub struct BgpProto {
    pub id: ProtoId,
    pub cf: Rc<ProtoConfig>,
    pub conf: Rc<BgpConfig>,
    pub(crate) iface: Option<Rc<Iface>>,
    pub local_ip: IpAddr,
    pub remote_ip: IpAddr,
    pub local_as: u32,
    pub remote_as: u32,
    /// AS number visible outside of the confederation.
    pub public_as: u32,
    pub local_id: u32,
    pub remote_id: u32,
    pub rr_cluster_id: u32,
    /// Both sides are in the same AS.
    pub is_internal: bool,
    /// Internal or in the same confederation.
    pub is_interior: bool,
    pub as4_session: bool,
    pub rr_client: bool,
    pub rs_client: bool,
    /// Sessions run over IPv4.
    pub ipv4: bool,
    pub passive: bool,
    /// The neighbor supports ROUTE-REFRESH.
    pub route_refresh: bool,
    pub enhanced_refresh: bool,
    pub gr_ready: bool,
    pub llgr_ready: bool,

    /// Channels in the order of the configuration.
    pub channels: Vec<BgpChannel>,
    pub conns: Conns,
    /// The established connection.
    pub conn: Option<Side>,
    pub start_state: StartState,
    /// The neighbor when the session is direct.
    pub neigh: Option<Rc<Neighbor>>,
    /// Link-local version of `local_ip`.
    pub link_addr: IpAddr,
    pub nbr_channel: Option<ChannelId>,

    pub stats: Stats,
    /// Last change to or from the established state.
    pub last_established: Btime,
    pub last_rx_update: Btime,
    pub last_error: LastError,
    pub hostname: String,
    /// Properties of the session as they are published for routes received from it,
    /// see [`BgpProto::publish_info`].
    pub info: Rc<SessionInfo>,
    /// Shared by received attribute blocks, including ones retained across a restart.
    pub(crate) input_peer: Adata,
    /// Projection of the candidate accepted for the next synchronous notification.
    pub(crate) prepared: Option<crate::export::Prepared>,

    pub(crate) listen: Vec<ListenRequest>,
    pub(crate) listen_timer: TimerId,
    /// Keys of TCP-AO.
    pub(crate) ao: AoKeys,
    pub(crate) bfd_req: Option<BfdRequestId>,
    /// Decides what to do when a connection has become idle.
    pub(crate) event: EventId,
    pub(crate) startup_timer: TimerId,
    /// Delay before the next start in seconds and the time of the last error, which
    /// has caused it. They survive restarts, as does `no_caps_since`.
    pub(crate) startup_delay: u32,
    pub(crate) last_proto_error: Option<Btime>,
    /// When the neighbor has refused capabilities, so they are not used.
    pub(crate) no_caps_since: Option<Btime>,
    /// The neighbor does not want a session. It survives restarts too.
    pub(crate) refusal: Refusal,
    /// Time for the neighbor to come back after its restart.
    pub(crate) gr_timer: TimerId,
    /// Others know about the established session.
    pub(crate) is_announced: bool,
    /// Limits of traces of received and sent UPDATE messages.
    pub(crate) update_traces: [RateLimit; 2],

    /// Dynamic instance: some neighbors came during a reconfiguration or above the limit.
    pub(crate) missed_neighbors: bool,
    pub(crate) limit_log: RateLimit,
    /// Spawned instance: accepted connection which waits for the start.
    pub(crate) postponed: Option<SockId>,
    /// The neighbor is in the table of the neighbor channel.
    pub(crate) claimed: bool,
    /// It was withdrawn during a session or its graceful restart, whose end removes the
    /// instance.
    pub(crate) is_released: bool,
    pub(crate) idle_timer: TimerId,
}

impl BgpProto {
    pub(crate) fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> BgpProto {
        let conf = cf.spec::<Rc<BgpConfig>>().clone();
        let mut channels = vec![];
        for (c, cc) in bgp_channels(cf) {
            channels.push(BgpChannel::new(core.proto_add_channel(id, c), cc));
        }
        // The list has place for four otherwise, and there may be thousands of protocols.
        channels.shrink_to_fit();
        if let Some(c) = cf.mpls_channel() {
            core.proto_add_channel(id, c);
        }
        let nbr_channel = cf.channel(NetType::Neighbor).map(|c| core.proto_add_channel(id, c));
        if let Some(ch) = nbr_channel {
            // It imports nothing, so a changed filter is no reason for a restart.
            core.channels[ch].reloadable = true;
        }
        core.protos[id].wants = Wants::ROUTES | BgpProto::iface_wants(&conf);
        let slot = &mut core.protos[id];
        (slot.rejects_own, slot.any_order, slot.just_listens) = (true, true, true);
        // Neighbors are compared with other instances, see `neighbor_changed`.
        core.protos[id].uses_others = conf.is_dynamic();
        BgpProto {
            info: Rc::new(SessionInfo::configured(&core.protos[id], &conf)),
            iface: conf.iface.as_ref().map(|i| i.published()),
            input_peer: [].into(),
            prepared: None,
            id,
            cf: cf.clone(),
            local_ip: conf.local_ip,
            remote_ip: conf.remote_ip,
            local_as: conf.local_as,
            remote_as: conf.remote_as,
            public_as: conf.local_as,
            local_id: 0,
            remote_id: 0,
            rr_cluster_id: 0,
            is_internal: conf.is_internal(),
            is_interior: conf.is_interior(),
            as4_session: false,
            rr_client: conf.rr_client,
            rs_client: conf.rs_client,
            ipv4: conf.ipv4,
            passive: conf.passive || conf.is_dynamic(),
            route_refresh: false,
            enhanced_refresh: false,
            gr_ready: false,
            llgr_ready: false,
            channels,
            conns: Conns::default(),
            conn: None,
            start_state: StartState::Prepare,
            neigh: None,
            link_addr: IpAddr::NONE,
            nbr_channel,
            stats: Stats::default(),
            last_established: core.now(),
            last_rx_update: Btime::ZERO,
            last_error: LastError::None,
            hostname: String::new(),
            listen: vec![],
            listen_timer: TimerId::NONE,
            ao: AoKeys::default(),
            bfd_req: None,
            event: EventId::NONE,
            startup_timer: TimerId::NONE,
            startup_delay: 0,
            last_proto_error: None,
            no_caps_since: None,
            refusal: Refusal::default(),
            gr_timer: TimerId::NONE,
            is_announced: false,
            update_traces: [RateLimit::log_default(), RateLimit::log_default()],
            missed_neighbors: false,
            limit_log: RateLimit::log_default(),
            postponed: None,
            claimed: false,
            is_released: false,
            idle_timer: TimerId::NONE,
            conf,
        }
    }

    /// Position of the channel of an address family.
    pub fn channel_index(&self, afi: Afi) -> Option<usize> {
        self.channels.iter().position(|c| c.afi == afi)
    }
    /// Active channel of an address family (`bgp_get_channel`).
    pub fn active_channel(&self, afi: Afi) -> Option<usize> {
        self.channels.iter().position(|c| c.afi == afi && c.active)
    }
    /// Position of a BGP channel, `None` for MPLS and neighbor channels.
    pub fn channel_by_id(&self, id: ChannelId) -> Option<usize> {
        self.channels.iter().position(|c| c.id == id)
    }
    /// The established connection.
    pub fn established(&self) -> Option<&BgpConn> {
        self.conn.map(|side| &self.conns[side])
    }
    /// Tell others about properties of the session. To be called whenever one of
    /// them is changed: before any route is imported or exported, after changes of
    /// the neighbor and after reconfiguration.
    pub(crate) fn publish_info(&mut self, core: &mut Core) {
        self.publish_session(core, self.ignored_clusters(core));
        // A change to the platform can invalidate a local label without
        // changing the IP route. Revisit both previous exports and refusals.
        if self.channels.iter().any(|c| c.desc.is_labelled()) {
            let refresh = proto_hook(self.id, |p: &mut BgpProto, core| {
                for c in p.channels.iter().filter(|c| c.active && c.desc.is_labelled()) {
                    core.channel_request_feeding(c.id);
                }
            });
            core.mpls_watch_kernel(self.id, refresh);
        }
    }

    pub(crate) fn publish_session(&mut self, core: &mut Core, clusters: Rc<[u32]>) {
        let confed_members = Confederations::members(core);
        let slot = &core.protos[self.id];
        self.info = Rc::new(SessionInfo {
            confed_members,
            local_ip: self.local_ip,
            remote_ip: self.remote_ip,
            local_as: self.local_as,
            remote_as: self.remote_as,
            public_as: self.public_as,
            local_id: self.local_id,
            remote_id: self.remote_id,
            rr_cluster_id: self.rr_cluster_id,
            clusters,
            is_internal: self.is_internal,
            is_interior: self.is_interior,
            as4_session: self.as4_session,
            rr_client: self.rr_client,
            rs_client: self.rs_client,
            neigh: self.neigh.clone(),
            messages: self.info.messages.clone(),
            ..SessionInfo::configured(slot, &self.conf)
        });
        core.protos[self.id].own_as = OwnAs { asn: self.info.validation_as(), is_interior: self.is_interior };
        // The option is not for sessions with `multihop`.
        core.proto_set_check_link(self.id, self.conf.check_link || self.conf.multihop.is_some());
        self.input_peer = self.peer_identity().into();
        core.rt_publish_info(self.id, self.info.clone());
    }
    /// Clusters from which the neighbor should not return routes, RFC 4456 8: that of a
    /// client, and all our clusters for other internal neighbors.
    pub(crate) fn ignored_clusters(&self, core: &Core) -> Rc<[u32]> {
        let (protos, id) = core.config.as_ref().map_or((&[][..], 0), |c| (&c.protos[..], c.router_id.get()));
        self.clusters_for(protos, id)
    }
    pub(crate) fn clusters_for(&self, protos: &[Rc<ProtoConfig>], router_id: u32) -> Rc<[u32]> {
        if self.rr_client {
            return [self.rr_cluster_id].into();
        }
        if !self.is_internal || self.conf.allow_local_cluster {
            return [].into();
        }
        let own_cluster = |cf: &Rc<ProtoConfig>| {
            let c = (cf.class.id == ProtoClassId::Bgp).then(|| cf.spec::<Rc<BgpConfig>>())?;
            // Sessions with another router ID belong to another reflector.
            let id = if cf.router_id == 0 { router_id } else { cf.router_id };
            let is_ours = c.rr_client && c.local_as == self.local_as && id == self.local_id;
            is_ours.then_some(if c.rr_cluster_id != 0 { c.rr_cluster_id } else { id })
        };
        let mut list: Vec<u32> = protos.iter().filter_map(own_cluster).collect();
        list.sort_unstable();
        list.dedup();
        list.into()
    }
    /// Send routes of a channel soon.
    pub fn schedule_update(&mut self, core: &mut Core, channel: usize) {
        self.schedule_channel(core, channel, ChanPending::UPDATE);
    }
}

impl Proto for BgpProto {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        self.do_start(core)
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        self.do_shutdown(core)
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        self.do_reconfigure(core, new)
    }

    fn get_status(&self, core: &Core) -> String {
        self.status_text(core)
    }
    fn show_proto_info(&self, core: &Core, cli: &CliRef) {
        self.show_info(core, cli)
    }

    fn visit_ifaces(&self, visit: &mut dyn FnMut(&Rc<IfaceRef>)) {
        self.conf.iface.iter().for_each(visit);
    }
    fn if_notify(&mut self, core: &mut Core, change: IfChange, i: &Rc<Iface>) {
        self.iface_changed(core, change, i)
    }
    fn ifa_notify(&mut self, core: &mut Core, change: IfChange, a: &Rc<Ifa>) {
        let iface = a.iface.upgrade().filter(|_| a.ip == self.conf.local_ip);
        if let Some(i) = iface {
            self.iface_changed(core, change, &i)
        }
    }
    fn neigh_notify(&mut self, core: &mut Core, n: &Rc<Neighbor>) {
        self.do_neigh_notify(core, n)
    }

    fn rt_notify(
        &mut self,
        core: &mut Core,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
    ) {
        match self.channel_by_id(ch) {
            Some(i) => self.export_route(core, i, n, new, old),
            None if self.nbr_channel == Some(ch) => self.neighbor_changed(core, n, new.is_some()),
            None => {}
        }
    }
    fn preexport(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, r: &Rte) -> PreExport {
        match self.channel_by_id(ch) {
            Some(i) => self.preexport_route(i, r, false),
            None if self.nbr_channel == Some(ch) && self.accepts_neighbor(core, n) => PreExport::Process,
            None => PreExport::Reject,
        }
    }

    fn preexport_update(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, r: &Rte) -> PreExport {
        match self.channel_by_id(ch) {
            Some(i) => self.preexport_route(i, r, true),
            None => self.preexport(core, ch, n, r),
        }
    }

    fn postexport(&mut self, core: &Core, ch: ChannelId, n: &NetAddr, r: &Rte, silent: bool) -> bool {
        let Some(i) = self.channel_by_id(ch) else { return self.nbr_channel == Some(ch) };
        self.prepare_export(core, i, n, r, silent)
    }

    fn export_table_attr(&self, ch: ChannelId, r: &Rte) -> Option<Eattr> {
        self.sent_next_hop(self.channel_by_id(ch)?, r)
    }

    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {
        match self.channel_by_id(ch) {
            Some(i) => self.reload_channel(core, i),
            None if core.protos[self.id].mpls_channel == Some(ch) => {
                // Labels are given to routes of channels which know them.
                for i in 0..self.channels.len() {
                    if self.channels[i].desc.mpls && self.channels[i].active {
                        self.reload_channel(core, i);
                    }
                }
            }
            None => {}
        }
    }
    fn refill_routes(&mut self, core: &mut Core, ch: ChannelId) {
        if let Some(i) = self.channel_by_id(ch) {
            self.request_refill(core, i);
        }
    }
    fn feed_begin(&mut self, core: &mut Core, ch: ChannelId, initial: bool) {
        if let Some(i) = self.channel_by_id(ch) {
            self.channels[i].otc_sources.get_mut().clear();
            self.begin_feed(core, i, initial);
        }
    }
    fn feed_end(&mut self, core: &mut Core, ch: ChannelId) {
        if let Some(i) = self.channel_by_id(ch) {
            self.end_feed(core, i);
        }
    }

    fn channel_reconfigure(
        &mut self,
        core: &mut Core,
        ch: ChannelId,
        new: &Rc<ChannelConfig>,
        import_changed: &mut bool,
        export_changed: &mut bool,
    ) -> bool {
        match self.channel_by_id(ch) {
            Some(i) => self.reconfigure_channel(core, i, new, import_changed, export_changed),
            None => true,
        }
    }
    fn channel_shutdown(&mut self, core: &mut Core, ch: ChannelId) {
        if let Some(i) = self.channel_by_id(ch) {
            self.close_channel(core, i);
        }
    }
    fn channel_cleanup(&mut self, core: &mut Core, ch: ChannelId) {
        if let Some(i) = self.channel_by_id(ch) {
            self.release_channel(core, i);
        }
    }
}
