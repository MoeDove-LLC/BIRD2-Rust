//! BGP Monitoring Protocol (`proto/bmp`): RFC 7854, RFC 8671 (Adj-RIB-Out),
//! RFC 9069 (Loc-RIB) and RFC 9972 (statistics).
//!
//! | module | contents |
//! |---|---|
//! | [`config`] | options and their grammar |
//! | [`message`] | encoding of messages |
//! | [`queue`] | data waiting for transmission |
//! | [`session`] | connection with the monitoring station |
//! | [`monitor`] | monitored peers, export of their routes |
//! | [`local`] | instances of Loc-RIB |
//! | [`statistics`] | periodic reports |
//!
//! Peers are learned from the topic [`TOPIC_BGP`], see [`bird_core::bgpwatch`].
//! For every table to be monitored there is a channel created by the protocol
//! itself, so changes come by the hook `rt_notify`.
//!
//! [`TOPIC_BGP`]: bird_core::bgpwatch::TOPIC_BGP

pub mod config;
pub mod local;
pub mod message;
pub mod monitor;
pub mod queue;
pub mod session;
pub mod statistics;

use bird_core::prelude::*;
use config::BmpConfig;
use hashbrown::{HashMap, HashSet};
use local::Instance;
use monitor::{Monitor, Peer};
use queue::Queue;
use session::Connection;
use std::collections::VecDeque;

/// Class to be registered in the core.
pub static BMP: ProtoClass = ProtoClass {
    name: "BMP",
    template: "bmp",
    id: ProtoClassId::Bmp,
    preference: 0,
    channel_mask: &[],
    start_keywords: &["bmp"],
    keywords: &[
        "bmp",
        "local",
        "station",
        "address",
        "ip",
        "port",
        "system",
        "description",
        "name",
        "monitoring",
        "rib",
        "in",
        "pre_policy",
        "post_policy",
        "tx",
        "buffer",
        "limit",
    ],
    attrs: &[],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(BmpConfig::default());
        Ok(())
    },
    parse_item: |p, cf| Ok(config::parse_item(p, cf)? || p.proto_item(cf)?),
    postconfig: config::postconfig,
    init: |core, id, cf| {
        core.protos[id].wants = Wants::ROUTES;
        // Those which are monitored.
        core.protos[id].uses_others = true;
        Box::new(Bmp {
            id,
            cf: cf.clone(),
            conn: Connection::None,
            addrs: VecDeque::new(),
            last_error: None,
            retry_timer: TimerId::NONE,
            statistics_timer: TimerId::NONE,
            tx_event: EventId::NONE,
            queue: Queue::default(),
            message: vec![],
            is_stalled: false,
            is_paused: false,
            sent: 0,
            sent_total: 0,
            peers: HashMap::new(),
            monitors: HashMap::new(),
            received: HashMap::new(),
            instances: vec![],
            warned: HashSet::new(),
        })
    },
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

/// Instance of the protocol (`struct bmp_proto`).
pub struct Bmp {
    id: ProtoId,
    cf: Rc<ProtoConfig>,

    conn: Connection,
    /// Other addresses of the station which may be tried.
    addrs: VecDeque<IpAddr>,
    last_error: Option<String>,
    /// Next attempt to connect; limit of the time for closing.
    retry_timer: TimerId,
    statistics_timer: TimerId,
    /// Transmission of the queue, or the end of a stalled session.
    tx_event: EventId,
    queue: Queue,
    /// Buffer for the message being made.
    message: Vec<u8>,
    /// The queue was full. Nothing more is sent.
    is_stalled: bool,
    /// Feeds wait until the queue gets shorter.
    is_paused: bool,
    /// Octets sent in this session and in all of them.
    sent: u64,
    sent_total: u64,

    peers: HashMap<ProtoId, Peer>,
    monitors: HashMap<ChannelId, Monitor>,
    /// Monitors of received routes by their tables.
    received: HashMap<TableId, ChannelId>,
    instances: Vec<Instance>,
    /// Channels of BGP with a missing table, reported already.
    warned: HashSet<(Rc<str>, &'static str)>,
}

impl Bmp {
    fn config(&self) -> &BmpConfig {
        self.cf.spec()
    }
}

/// Size with a binary unit when it has more than four digits (`fmt_order`).
fn size_text(size: u64) -> String {
    let (mut value, mut unit) = (size, 0);
    while value > 10_000 {
        value = value / 1024 + u64::from(value % 1024 >= 512);
        unit += 1;
    }
    if unit == 0 {
        return format!("{size}  ");
    }
    let shift = 10 * unit as u32;
    // Rounded to one decimal place
    let tenths = (((u128::from(size) * 10) >> (shift - 1)) + 1) >> 1;
    format!("{}.{} {}", tenths / 10, tenths % 10, [' ', 'k', 'M', 'G', 'T', 'P', 'E'][unit])
}

impl Proto for Bmp {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        self.start_session(core);
        PState::Start
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        self.stop_session(core)
    }
    fn cleanup(&mut self, _: &mut Core) {
        (self.retry_timer, self.statistics_timer) = (TimerId::NONE, TimerId::NONE);
        self.tx_event = EventId::NONE;
    }
    fn reconfigure(&mut self, core: &mut Core, cf: &Rc<ProtoConfig>) -> bool {
        let new = cf.spec::<BmpConfig>();
        let old = self.config();
        if !old.is_same_session(new) || self.cf.router_id != cf.router_id {
            return false;
        }
        let has_other_peers = old.protocols != new.protocols;
        let has_other_interval = old.statistics_interval != new.statistics_interval;
        self.cf = cf.clone();
        if has_other_interval {
            self.start_statistics(core);
        }
        if has_other_peers {
            self.select_peers(core);
        }
        // Other protocols and tables are changed too.
        let pid = self.id;
        core.defer(move |core| {
            core.with_proto(pid, |p: &mut Bmp, core| p.update_instances(core));
        });
        true
    }

    fn get_status(&self, core: &Core) -> String {
        if core.protos[self.id].state == PState::Down {
            return "Down".into();
        }
        let state = self.conn.name();
        match &self.last_error {
            Some(e) => format!("{state:<14}Error: {e}"),
            None => state.into(),
        }
    }
    fn show_proto_info(&self, core: &Core, cli: &CliRef) {
        if core.protos[self.id].state == PState::Down {
            return;
        }
        let c = self.config();
        let line = |label: &str, value: &str| cli_msg!(cli, -1006, "  {label:<19} {value}");
        line("Station address:", &c.station);
        line("Station port:", &c.port.to_string());
        if !c.local_addr.is_zero() {
            line("Local address:", &c.local_addr.to_string());
        }
        if let Some(e) = &self.last_error {
            line("Last error:", e);
        }
        let (pending, limit) = (size_text(self.pending(core)), size_text(c.tx_limit));
        line("Pending TX:", &format!("{pending:>9}B (limit {limit}B)"));
        line("Session TX:", &format!("{:>9}B", size_text(self.sent)));
        line("Total TX:", &format!("{:>9}B", size_text(self.sent_total)));
        if self.conn.is_established() {
            line("Monitored peers:", &self.peers.len().to_string());
        }
    }

    fn rt_notify(
        &mut self,
        core: &mut Core,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
    ) {
        self.route_changed(core, ch, n, new, old);
    }
    fn preexport(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, r: &mut Rte) -> PreExport {
        if self.is_monitored(core, ch, n, r) {
            PreExport::Process
        } else {
            PreExport::Drop
        }
    }
    fn feed_begin(&mut self, _: &mut Core, ch: ChannelId, _: bool) {
        self.table_feed_begin(ch);
    }
    fn feed_end(&mut self, core: &mut Core, ch: ChannelId) {
        self.table_feed_end(core, ch);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        for (n, want) in [
            (0, "0  "),
            (10_000, "10000  "),
            (10_001, "9.8 k"),
            (1_048_575, "1024.0 k"),
            (1 << 30, "1024.0 M"),
            (1_234_567_890_123_456_789, "1096.5 P"),
            (u64::MAX, "16.0 E"),
        ] {
            assert_eq!(size_text(n), want);
        }
    }
}
