//! Protocol `rpki`: ROA and ASPA records from a cache server by the
//! RPKI-to-Router protocol (`proto/rpki`).
//!
//! - [`packet`]: encoding and decoding of PDUs,
//! - [`session`]: states of the connection, timers and processing of PDUs,
//! - [`records`]: records waiting for the end of a synchronisation,
//! - [`transport`]: opening and closing of connections, name resolution,
//! - `ssh`, `tls`: secure connections, made in a thread of their own (`helper`).
//!
//! Received records get to tables at the end of a synchronisation, those which decide about the
//! same route together. The protocol is `Up` while it is connected. Routes are kept when the connection
//! is lost, until they expire or the next complete synchronisation replaces them. They are
//! removed at once when the cache works in another session than they are from.

mod config;
#[cfg(feature = "secure")]
mod helper;
mod packet;
mod records;
mod session;
#[cfg(feature = "ssh")]
mod ssh;
#[cfg(feature = "tls")]
mod tls;
mod transport;

use bird_core::conf::TcpAuth;
use bird_core::log::RateLimit;
use bird_core::prelude::*;
use config::{RpkiConfig, Server, Transport};
use hashbrown::HashMap;
use records::Records;
use session::{End, Query, State};
use smallvec::SmallVec;
use std::collections::VecDeque;
use transport::Connection;

/// Class to be registered in the core.
pub static RPKI: ProtoClass = ProtoClass {
    name: "RPKI",
    template: "rpki",
    id: ProtoClassId::Rpki,
    preference: DEF_PREF_RPKI,
    channel_mask: &[NetType::Roa4, NetType::Roa6, NetType::Aspa],
    start_keywords: &["rpki"],
    attrs: &[],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(RpkiConfig::default());
        Ok(())
    },
    parse_item: config::parse_item,
    postconfig: config::postconfig,
    init: |core, pid, cf| Box::new(Rpki::new(core, pid, cf)),
    rte: RteHooks {
        better: None,
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
        route_info: None,
        attr_text: None,
    },
    commands: &[],
    parse_global: None,
    with_copy: None,
};

/// `struct rpki_proto` with `struct rpki_cache`
pub struct Rpki {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    /// Channels for [`TYPES`].
    channels: [Option<ChannelId>; 3],

    state: State,
    /// Position of the current server in the list of servers.
    server: usize,
    /// Addresses of the server which were not tried yet.
    addrs: VecDeque<IpAddr>,
    conn: Connection,
    /// Limit for the current attempt to connect, in seconds.
    connect_time: u32,

    version: u8,
    /// The cache has accepted the version of this connection.
    is_negotiated: bool,
    /// Version for the next connection when the cache does not know the present one.
    next_version: Option<u8>,
    /// Version of the last query which the cache has answered by the end of the
    /// connection.
    unanswered: Option<u8>,
    /// The version was lowered because of that. The cache may know higher ones, so they are
    /// tried again with a refresh.
    is_lowered: bool,
    /// `None` when all data have to be requested.
    session: Option<u16>,
    serial: u32,
    /// The last query sent.
    query: Query,
    /// Serial number announced by the cache during a synchronisation.
    notified: Option<u32>,
    /// All data have to be requested once more after this synchronisation.
    reset_pending: bool,
    /// The cache has said that its session is not that of the routes any more.
    is_session_over: bool,
    /// When everything was begun again at once because of an error.
    last_restart: Option<Btime>,
    /// Time of the last PDU or query.
    last_activity: Btime,
    /// End of the last complete synchronisation.
    last_update: Option<Btime>,
    last_error: Option<String>,

    /// The table may contain routes of the protocol.
    has_routes: bool,
    /// The server from which they are, and whether it is that of the connection.
    origin: Option<Server>,
    is_origin: bool,
    /// A refresh cycle of the channels is in progress.
    is_refreshing: bool,
    /// Records of the present synchronisation, and whether they are all what the cache has.
    records: Records,
    is_complete: bool,
    /// The records are being used, and nothing is received meanwhile.
    is_using: bool,
    /// Some of them were used already.
    has_begun: bool,
    /// Number of records in complete data which did not make sense, now and since the start.
    wrong_records: u32,
    all_wrong_records: u64,
    /// What follows when all are used.
    end: Option<End>,
    /// Maximum lengths of ROAs which differ just in them, with the option `ignore
    /// max length`.
    lengths: HashMap<NetAddr, SmallVec<[u8; 8]>>,
    /// Number of them after the last cleanup.
    kept_lengths: usize,
    /// Attributes of the last announced ROA. Others may differ only in the preference.
    roa_attrs: Option<Rc<Rta>>,
    /// For messages which the cache may cause again and again by a few octets.
    limit_log: RateLimit,

    /// Current values, which may come from the cache.
    intervals: packet::Intervals,
    refresh_timer: TimerId,
    retry_timer: TimerId,
    expire_timer: TimerId,
}

/// Types of channels.
const TYPES: [NetType; 3] = [NetType::Roa4, NetType::Roa6, NetType::Aspa];

impl Rpki {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Rpki {
        core.protos[id].wants = Wants::empty();
        let channels = TYPES.map(|ty| {
            let ch = core.proto_add_channel(id, cf.channel(ty)?);
            core.channels[ch].reloadable = true;
            Some(ch)
        });
        Rpki::with_channels(id, cf.clone(), channels)
    }
    fn with_channels(id: ProtoId, cf: Rc<ProtoConfig>, channels: [Option<ChannelId>; 3]) -> Rpki {
        let c = cf.spec::<RpkiConfig>();
        Rpki {
            id,
            channels,
            state: State::Down,
            server: 0,
            addrs: VecDeque::new(),
            conn: Connection::None,
            connect_time: 0,
            version: c.max_version,
            is_negotiated: false,
            next_version: None,
            unanswered: None,
            is_lowered: false,
            session: None,
            serial: 0,
            query: Query::Reset,
            notified: None,
            reset_pending: false,
            is_session_over: false,
            last_restart: None,
            last_activity: Btime::ZERO,
            last_update: None,
            last_error: None,
            has_routes: false,
            origin: None,
            is_origin: false,
            is_refreshing: false,
            records: Records::default(),
            is_complete: false,
            is_using: false,
            has_begun: false,
            wrong_records: 0,
            all_wrong_records: 0,
            end: None,
            lengths: HashMap::new(),
            kept_lengths: 0,
            roa_attrs: None,
            limit_log: RateLimit::new(10, 1000),
            intervals: c.intervals,
            refresh_timer: TimerId::NONE,
            retry_timer: TimerId::NONE,
            expire_timer: TimerId::NONE,
            cf,
        }
    }
    fn config(&self) -> &RpkiConfig {
        self.cf.spec()
    }

    /// Compare configurations and use the new one. Only changes which need another
    /// connection or all data again have consequences for the session
    /// (`rpki_reconfigure_cache`).
    fn reconfigure_session(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) {
        let old = std::mem::replace(&mut self.cf, new.clone());
        if self.state == State::Down {
            return;
        }
        let (old, new) = (old.spec::<RpkiConfig>(), new.spec::<RpkiConfig>());
        let pid = self.id;
        let mut is_other = false;

        let same_server = new.servers().nth(self.server) == old.servers().nth(self.server);
        if old.remote != new.remote {
            trace!(core, pid, D_EVENTS, "Cache server address changed to {}", new.remote);
        }
        if old.port != new.port {
            trace!(core, pid, D_EVENTS, "Cache server port changed to {}", new.port);
        }
        is_other |= !same_server;
        if old.local_ip != new.local_ip {
            trace!(core, pid, D_EVENTS, "Local address changed to {}", new.local_ip);
            is_other = true;
        }
        if new.min_version > self.version {
            let (new, current) = (new.min_version, self.version);
            trace!(core, pid, D_EVENTS, "Protocol min version {new} higher than current version {current}");
            is_other = true;
        }
        if new.max_version < self.version {
            let (new, current) = (new.max_version, self.version);
            trace!(core, pid, D_EVENTS, "Protocol max version {new} lower than current version {current}");
            is_other = true;
        } else if new.max_version > old.max_version && self.version == old.max_version {
            trace!(core, pid, D_EVENTS, "Protocol max version changed to {}", new.max_version);
            is_other = true;
        }
        if let Some(what) = old.transport().change(new.transport()) {
            trace!(core, pid, D_EVENTS, "{what} changed");
            is_other = true;
        }
        self.reconfigure_intervals(core, old, new);
        if old.ignore_max_length != new.ignore_max_length {
            trace!(core, pid, D_EVENTS, "Ignore max length changed");
        }

        if is_other {
            self.server = 0;
            (self.next_version, self.unanswered) = (None, None);
            self.change_state(core, State::FastReconnect);
        } else if old.ignore_max_length != new.ignore_max_length {
            self.request_all(core);
        }
    }
    fn reconfigure_intervals(&mut self, core: &mut Core, old: &RpkiConfig, new: &RpkiConfig) {
        let (o, n) = (old.intervals, new.intervals);
        let changes = [
            ("Refresh", (o.refresh, old.keep.refresh), (n.refresh, new.keep.refresh)),
            ("Retry", (o.retry, old.keep.retry), (n.retry, new.keep.retry)),
            ("Expire", (o.expire, old.keep.expire), (n.expire, new.keep.expire)),
        ];
        for (name, _, (value, keep)) in changes.iter().filter(|c| c.1 != c.2) {
            match *name {
                "Refresh" => self.intervals.refresh = *value,
                "Retry" => self.intervals.retry = *value,
                _ => self.intervals.expire = *value,
            }
            let keep = if *keep { "and keep it" } else { "" };
            trace!(core, self.id, D_EVENTS, "{name} interval changed to {value} seconds {keep}");
        }
        if changes.iter().any(|c| c.1 != c.2) {
            self.reschedule_timers(core);
        }
    }

    fn show_timer(core: &Core, cli: &CliRef, name: &str, interval: u32, timer: TimerId) {
        if core.timer_active(timer) {
            cli_msg!(cli, -1006, "  {name:<16}: {}/{interval}", core.timer_remains(timer));
        } else {
            cli_msg!(cli, -1006, "  {name:<16}: ---");
        }
    }
}

impl Proto for Rpki {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        *self = Rpki::with_channels(self.id, self.cf.clone(), self.channels);
        let owner = Owner::Proto(self.id);
        let mut timer = |hook| core.timer_new(owner, Btime::ZERO, Btime::ZERO, hook);
        self.refresh_timer = timer(proto_hook(self.id, Rpki::refresh_hook));
        self.retry_timer = timer(proto_hook(self.id, Rpki::retry_hook));
        self.expire_timer = timer(proto_hook(self.id, Rpki::expire_hook));
        self.change_state(core, State::Connecting);
        PState::Start
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        self.close_socket(core);
        self.state = State::Down;
        PState::Down
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        for (i, ty) in TYPES.into_iter().enumerate() {
            let (pid, mut ch) = (self.id, self.channels[i]);
            let ok = core.proto_configure_channel(self, pid, &mut ch, new.channel(ty));
            self.channels[i] = ch;
            match ch {
                Some(ch) if ok => core.channels[ch].reloadable = true,
                _ if ok => {}
                _ => return false,
            }
        }
        self.reconfigure_session(core, new);
        true
    }
    fn reload_routes(&mut self, core: &mut Core, _: ChannelId) {
        self.request_all(core);
    }

    fn get_status(&self, core: &Core) -> String {
        if core.protos[self.id].state == PState::Down {
            return String::new();
        }
        self.state.name().into()
    }
    fn show_proto_info(&self, core: &Core, cli: &CliRef) {
        if core.protos[self.id].state == PState::Down {
            return;
        }
        let c = self.config();
        let server = self.current_server();
        let transport = match c.transport() {
            Transport::Ssh(_) => "SSHv2",
            Transport::Tls(_) => "TLS",
            Transport::Tcp(TcpAuth::Md5(_)) => "TCP-MD5",
            Transport::Tcp(TcpAuth::Ao(_)) => "TCP-AO",
            Transport::Tcp(TcpAuth::None) => "Unprotected over TCP",
        };
        cli_msg!(cli, -1006, "  Cache server:     {}", server.host);
        if server.port != c.default_port() {
            cli_msg!(cli, -1006, "  Cache port:       {}", server.port);
        }
        cli_msg!(cli, -1006, "  Status:           {}", self.state.name());
        if let Some(e) = &self.last_error {
            cli_msg!(cli, -1006, "  Last error:       {e}");
        }
        cli_msg!(cli, -1006, "  Transport:        {transport}");
        cli_msg!(cli, -1006, "  Protocol version: {}", self.version);
        match self.session {
            Some(s) => cli_msg!(cli, -1006, "  Session ID:       {s}"),
            None => cli_msg!(cli, -1006, "  Session ID:       ---"),
        }
        if let Some(t) = self.last_update {
            cli_msg!(cli, -1006, "  Serial number:    {}", self.serial);
            cli_msg!(cli, -1006, "  Last update:      before {} s", core.now() - t);
        } else {
            cli_msg!(cli, -1006, "  Serial number:    ---");
            cli_msg!(cli, -1006, "  Last update:      ---");
        }
        if self.all_wrong_records > 0 {
            cli_msg!(cli, -1006, "  Wrong records:    {}", self.all_wrong_records);
        }
        let i = &self.intervals;
        Rpki::show_timer(core, cli, "Refresh timer", i.refresh, self.refresh_timer);
        Rpki::show_timer(core, cli, "Retry timer", i.retry, self.retry_timer);
        Rpki::show_timer(core, cli, "Expire timer", i.expire, self.expire_timer);
        for (ch, ty) in self.channels.iter().zip(TYPES) {
            match ch {
                Some(ch) => core.channel_show_info(cli, *ch),
                None => cli_msg!(cli, -1006, "  No {} channel", ty.label()),
            }
        }
    }
}
