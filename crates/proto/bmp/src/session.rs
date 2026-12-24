//! Connection with the monitoring station.
//!
//! It is opened again and again until it works. Then the protocol is up, which
//! begins with the message Initiation and descriptions of all peers. When the
//! connection breaks, everything known about them is forgotten.

use crate::message;
use crate::{Bmp, Queue};
use bird_core::bgpwatch::{TOPIC_BGP, TOPIC_BGP_MESSAGES};
use bird_core::evloop::MailboxId;
use bird_core::prelude::*;
use bird_sys::strerror;
use std::any::Any;

/// Value of the TOS field: Internetwork Control.
const PRECEDENCE: u8 = 0xc0;
/// Time before the first attempt to connect.
const INITIAL_DELAY: Btime = Btime::millis(200);
/// Limit for sending of the rest of the queue before the connection is closed.
const CLOSING_TIME: Btime = Btime::secs(3);
/// Feeds are paused when more data are waiting, so that a slow station does not
/// break the session.
const MAX_FEED_AHEAD: u64 = 8 << 20;
/// The queue is flushed when it has so many octets, without waiting for the event.
const FLUSH_LENGTH: usize = 1 << 18;
/// Parts of the queue sent in one run.
const PARTS_PER_RUN: usize = 16;

#[derive(Default)]
pub enum Connection {
    #[default]
    None,
    /// Waiting for addresses of the station.
    Resolving(MailboxId),
    Connecting(SockId),
    Established(SockId),
    /// The rest of the queue is being sent.
    Closing(SockId),
}
impl Connection {
    pub fn name(&self) -> &'static str {
        match self {
            Connection::None => "Idle",
            Connection::Resolving(_) | Connection::Connecting(_) => "Connect",
            Connection::Established(_) => "Established",
            Connection::Closing(_) => "Closing",
        }
    }
    pub fn is_established(&self) -> bool {
        matches!(self, Connection::Established(_))
    }
    fn socket(&self) -> Option<SockId> {
        match self {
            Connection::None | Connection::Resolving(_) => None,
            Connection::Connecting(sk) | Connection::Established(sk) | Connection::Closing(sk) => Some(*sk),
        }
    }
}

impl Bmp {
    pub(crate) fn start_session(&mut self, core: &mut Core) {
        let owner = Owner::Proto(self.id);
        let mut timer = |hook| core.timer_new(owner, Btime::ZERO, Btime::ZERO, hook);
        self.retry_timer = timer(proto_hook(self.id, Bmp::retry));
        self.statistics_timer = timer(proto_hook(self.id, Bmp::report_statistics));
        self.tx_event = core.event_new(owner, proto_hook(self.id, Bmp::transmit));
        self.last_error = None;
        core.timer_start(self.retry_timer, INITIAL_DELAY);
    }
    /// Tell the station about the end, if it is possible soon enough.
    pub(crate) fn stop_session(&mut self, core: &mut Core) -> PState {
        self.last_error = None;
        let Connection::Established(sk) = self.conn else {
            self.close(core);
            return PState::Down;
        };
        self.forget_peers(core);
        if self.is_stalled {
            self.close(core);
            return PState::Down;
        }
        message::termination(&mut self.message);
        self.queue.push(&self.message);
        self.conn = Connection::Closing(sk);
        core.timer_start(self.retry_timer, CLOSING_TIME);
        core.event_schedule(self.tx_event);
        PState::Stop
    }
    fn finish_closing(&mut self, core: &mut Core) {
        self.close(core);
        core.proto_notify_state(self.id, PState::Down);
    }

    /// The time for connecting or closing is over (`bmp_connection_retry`).
    fn retry(&mut self, core: &mut Core) {
        match self.conn {
            Connection::Established(_) => {}
            Connection::Closing(_) => self.finish_closing(core),
            // The resolver has limits of its own, another attempt would not be quicker.
            Connection::Resolving(_) => self.wait(core),
            _ => {
                self.close(core);
                self.connect(core);
            }
        }
    }
    /// `bmp_connect`
    fn connect(&mut self, core: &mut Core) {
        self.wait(core);
        self.addrs.clear();
        if let Some(a) = self.config().station_addr() {
            self.addrs.push_back(a);
            return self.connect_next(core);
        }
        let pid = self.id;
        let request =
            core.resolve_hostname(Owner::Proto(pid), &self.config().station, false, move |core, r| {
                core.with_proto(pid, |p: &mut Bmp, core| p.resolved(core, r));
            });
        self.conn = Connection::Resolving(request);
    }
    fn wait(&self, core: &mut Core) {
        core.timer_start(self.retry_timer, Btime::secs(self.config().retry_time.into()));
    }
    fn resolved(&mut self, core: &mut Core, result: Result<Vec<IpAddr>, String>) {
        self.conn = Connection::None;
        let local = self.config().local_addr;
        let error = match result {
            Ok(mut addrs) => {
                addrs.retain(|a| local.is_zero() || a.is_ip4() == local.is_ip4());
                if !addrs.is_empty() {
                    self.addrs = addrs.into();
                    return self.connect_next(core);
                }
                "No address of the same family as the local address".into()
            }
            Err(e) => e,
        };
        let (name, host) = (&core.protos[self.id].name, &self.config().station);
        log_err!("{name}: Cannot resolve hostname '{host}': {error}");
        self.last_error = Some(format!("Cannot resolve hostname: {error}"));
    }
    /// Try the next address of the station. After the last one we wait.
    fn connect_next(&mut self, core: &mut Core) {
        while let Some(addr) = self.addrs.pop_front() {
            self.wait(core);
            match self.open_socket(core, addr) {
                Ok(sk) => {
                    self.conn = Connection::Connecting(sk);
                    return;
                }
                Err(e) => {
                    sk_log_error(&core.protos[self.id].name, &e);
                    self.last_error = Some(strerror(e.errno));
                }
            }
        }
    }
    fn open_socket(&self, core: &mut Core, addr: IpAddr) -> SkResult<SockId> {
        let c = self.config();
        let mut par = SockParams::new(SkType::TcpActive);
        par.saddr = c.local_addr;
        par.daddr = addr;
        par.dport = c.port;
        par.ttl = Some(255);
        par.tos = Some(PRECEDENCE);
        par.vrf = core.protos[self.id].vrf.clone();
        par.rbsize = 4096;
        c.auth.apply(&mut par);
        par.hooks = SockHooks {
            // Nothing is expected from the station.
            rx: proto_rx(self.id, |_: &mut Bmp, _, _, data, _| data.len()),
            tx: proto_tx(self.id, Bmp::socket_ready),
            err: proto_err(self.id, Bmp::socket_error),
            accept: None,
        };
        trace!(core, self.id, D_EVENTS, "Connecting to {addr} port {}", c.port);
        core.sk_open(Owner::Proto(self.id), par)
    }

    fn socket_ready(&mut self, core: &mut Core, sk: SockId) {
        match self.conn {
            Connection::Connecting(s) if s == sk => {
                trace!(core, self.id, D_EVENTS, "Connected");
                self.established(core, sk);
            }
            _ => self.transmit(core),
        }
    }
    /// `bmp_startup`
    fn established(&mut self, core: &mut Core, sk: SockId) {
        core.timer_stop(self.retry_timer);
        self.conn = Connection::Established(sk);
        self.last_error = None;
        self.sent = 0;
        trace!(core, self.id, D_EVENTS, "BMP session established");
        core.proto_notify_state(self.id, PState::Up);

        let cf = self.cf.clone();
        let c = cf.spec::<crate::BmpConfig>();
        message::initiation(&mut self.message, &c.system_description, &c.system_name);
        self.send(core);
        // Present sessions are announced to new subscribers.
        self.subscribe(core, TOPIC_BGP, Bmp::session_event);
        if c.mirroring {
            self.subscribe(core, TOPIC_BGP_MESSAGES, Bmp::mirror);
        }
        self.update_instances(core);
        self.start_statistics(core);
    }
    pub(crate) fn subscribe(&self, core: &mut Core, topic: &str, hook: fn(&mut Bmp, &mut Core, &dyn Any)) {
        let pid = self.id;
        let hook = move |core: &mut Core, item: &dyn Any| {
            core.with_proto(pid, |p: &mut Bmp, core| hook(p, core, item));
        };
        core.bus_subscribe(pid, topic, Rc::new(hook));
    }

    /// `bmp_sock_err`
    fn socket_error(&mut self, core: &mut Core, sk: SockId, errno: i32) {
        if self.conn.socket() != Some(sk) {
            return core.sk_close(sk);
        }
        let error = (errno != 0).then(|| strerror(errno));
        match &error {
            Some(e) => trace!(core, self.id, D_EVENTS, "Connection lost ({e})"),
            None => trace!(core, self.id, D_EVENTS, "Connection closed"),
        }
        self.last_error = error;
        match self.conn {
            Connection::Closing(_) => self.finish_closing(core),
            Connection::Established(_) => self.lost(core),
            _ => {
                self.close(core);
                self.connect_next(core);
            }
        }
    }
    /// The session has ended, but not the protocol.
    fn lost(&mut self, core: &mut Core) {
        self.forget_peers(core);
        self.close(core);
        self.wait(core);
        core.proto_notify_state(self.id, PState::Start);
    }
    /// `bmp_down`
    fn forget_peers(&mut self, core: &mut Core) {
        trace!(core, self.id, D_EVENTS, "BMP session closed");
        core.bus_leave(self.id, None);
        core.timer_stop(self.statistics_timer);
        self.peers.clear();
        self.instances.clear();
        self.received.clear();
        for ch in std::mem::take(&mut self.monitors).into_keys() {
            self.close_channel(core, ch);
        }
        self.is_paused = false;
    }
    /// `bmp_close_socket`
    fn close(&mut self, core: &mut Core) {
        match std::mem::take(&mut self.conn) {
            Connection::Resolving(m) => core.mailbox_free(m),
            c => c.socket().into_iter().for_each(|sk| core.sk_close(sk)),
        }
        self.queue = Queue::default();
        self.is_stalled = false;
    }
}

/// Transmission.
impl Bmp {
    /// Put the message from the buffer to the queue (`bmp_schedule_tx_packet`).
    pub(crate) fn send(&mut self, core: &mut Core) {
        if self.is_stalled || !self.conn.is_established() {
            return;
        }
        if self.queue.len() > FLUSH_LENGTH {
            self.flush(core);
        }
        // Only whole messages are there, so the stream never gets broken.
        let pending = self.pending(core);
        if pending + self.message.len() as u64 > self.config().tx_limit {
            self.is_stalled = true;
            return core.event_schedule(self.tx_event);
        }
        if self.queue.is_empty() {
            core.event_schedule(self.tx_event);
        }
        self.queue.push(&self.message);
        if !self.is_paused && pending > self.feed_limit() {
            self.pause_feeds(core, true);
        }
    }
    /// Octets which the system has not taken yet.
    pub(crate) fn pending(&self, core: &Core) -> u64 {
        let in_socket = self.conn.socket().map_or(0, |sk| core.sk_tx_pending(sk));
        (self.queue.len() + in_socket) as u64
    }
    fn feed_limit(&self) -> u64 {
        (self.config().tx_limit / 2).min(MAX_FEED_AHEAD)
    }
    fn pause_feeds(&mut self, core: &mut Core, pause: bool) {
        self.is_paused = pause;
        self.monitors.keys().for_each(|ch| core.channel_pause_feeding(*ch, pause));
    }

    /// `bmp_fire_tx`, `bmp_tx_overflow`
    fn transmit(&mut self, core: &mut Core) {
        let (Connection::Established(sk) | Connection::Closing(sk)) = self.conn else { return };
        if self.is_stalled {
            log_err!("{}: Connection stalled", core.protos[self.id].name);
            self.last_error = None;
            return self.lost(core);
        }
        self.flush(core);
        if !self.queue.is_empty() && core.sk_tx_buffer_empty(sk) {
            core.event_schedule(self.tx_event);
        }
        if self.is_paused && self.pending(core) < self.feed_limit() / 2 {
            self.pause_feeds(core, false);
        }
        let is_closing = matches!(self.conn, Connection::Closing(_));
        if is_closing && self.queue.is_empty() && core.sk_tx_buffer_empty(sk) {
            self.finish_closing(core);
        }
    }
    /// Pass a part of the queue to the system. When it does not take everything, the
    /// hook of the socket follows later, as it does after an error.
    fn flush(&mut self, core: &mut Core) {
        let (Connection::Established(sk) | Connection::Closing(sk)) = self.conn else { return };
        for _ in 0..PARTS_PER_RUN {
            if !core.sk_tx_buffer_empty(sk) {
                return;
            }
            let Some(part) = self.queue.pop() else { return };
            self.sent += part.len() as u64;
            self.sent_total += part.len() as u64;
            let result = core.sk_send(sk, &part);
            self.queue.recycle(part);
            if result != SkSend::Done {
                return;
            }
        }
    }
}
