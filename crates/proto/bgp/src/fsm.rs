//! State machine of connections (RFC 4271, section 8) and of the whole instance:
//! start, stop, delays after errors, and events which cause them.

use crate::auth::AoKeys;
use crate::caps::cut_text;
use crate::config::GrMode;
use crate::error::*;
use crate::proto::*;
use bird_core::bfd::{BfdRequest, BfdStatus, BFD_MODE_GRACEFUL};
use bird_core::bgpwatch::{BgpDownReason, BgpNotification, BgpState, TOPIC_BGP};
use bird_core::lib::text::encode;
use bird_core::locks::{LockSpec, LockType};
use bird_core::prelude::*;
use bird_core::sys::random::random_upto;

/// Numbers of events of the state machine, which are told to BMP when a session
/// ends without a NOTIFICATION. The last one comes from RFC 9687.
const FSM_MANUAL_STOP: u16 = 2;
const FSM_AUTOMATIC_STOP: u16 = 8;
const FSM_HOLD_TIMER_EXPIRES: u16 = 10;
pub(crate) const FSM_TCP_CONFIRMED: u16 = 17;
const FSM_SEND_HOLD_TIMER_EXPIRES: u16 = 29;

/// How long to wait for transmission of the last message, in seconds.
const CLOSE_TIME: u32 = 10;
/// Next expiration of the hold timer when there are received data, which were
/// just not processed in time.
const CONGESTED_HOLD_TIME: u32 = 10;

/// Start a timer in the given number of seconds, zero stops it.
pub(crate) fn start_exact(core: &mut Core, timer: TimerId, seconds: u32) {
    match seconds {
        0 => core.timer_stop(timer),
        s => core.timer_start(timer, Btime::secs(s.into())),
    }
}
/// The same, but up to a quarter sooner, as RFC 4271 asks in section 10 for
/// timers which cause traffic. Hold timers must not be shortened.
pub(crate) fn start_jittered(core: &mut Core, timer: TimerId, seconds: u32) {
    match seconds {
        0 => core.timer_stop(timer),
        s => {
            let time = Btime::secs(s.into());
            core.timer_start(timer, time - Btime(random_upto(time.0 as u64 / 4) as i64));
        }
    }
}

/// What to tell the neighbor when the protocol stops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cease {
    /// Subcode of the Cease notification; without one, connections are just
    /// closed.
    subcode: Option<u8>,
    data: Vec<u8>,
}
impl Cease {
    pub const PLAIN: Cease = Cease { subcode: Some(0), data: vec![] };
    const SILENT: Cease = Cease { subcode: None, data: vec![] };

    fn new(subcode: u8) -> Cease {
        Cease { subcode: Some(subcode), data: vec![] }
    }
    /// With a text for the operator on the other side, RFC 9003.
    fn with_message(subcode: u8, message: Option<&str>) -> Cease {
        let data = message.map_or(vec![], |m| {
            let m = encode(cut_text(m, 255));
            [&[m.len() as u8], &m[..]].concat()
        });
        Cease { subcode: Some(subcode), data }
    }
}

/// States of connections.
impl BgpProto {
    pub(crate) fn set_state(&mut self, core: &mut Core, side: Side, new: ConnState) {
        if core.bgp_watches_states(self.id) {
            let (peer, old) = (self.peer(core, side), self.conns[side].state);
            core.bgp_state_change(self.id, &peer, old.watch_state(), new.watch_state());
        }
        self.conns[side].state = new;
    }

    /// Free everything that belongs to a connection except for its timers, which
    /// are only stopped (`bgp_close_conn`).
    fn reset_conn(&mut self, core: &mut Core, side: Side) {
        let c = std::mem::take(&mut self.conns[side]);
        let t = c.timers;
        for timer in [t.connect, t.hold, t.keepalive, t.send_hold] {
            core.timer_stop(timer);
        }
        core.event_postpone(t.tx);
        if let Some(sk) = c.sk {
            core.sk_close(sk);
        }
        (self.conns[side].state, self.conns[side].timers) = (c.state, t);
    }
    /// Close a connection at once (`bgp_conn_enter_idle_state`).
    pub(crate) fn enter_idle(&mut self, core: &mut Core, side: Side) {
        let old = self.conns[side].state;
        self.reset_conn(core, side);
        self.set_state(core, side, ConnState::Idle);
        core.event_schedule(self.event);
        if old == ConnState::Established {
            self.leave_established(core, BgpDownReason::Lost);
        }
    }
    /// Close a connection when everything is sent (`bgp_conn_enter_close_state`).
    pub(crate) fn enter_close(&mut self, core: &mut Core, side: Side, reason: BgpDownReason) {
        let old = self.conns[side].state;
        self.set_state(core, side, ConnState::Close);
        self.set_receiving(core, side, false);
        core.timer_stop(self.conns[side].timers.keepalive);
        start_exact(core, self.conns[side].timers.hold, CLOSE_TIME);
        if old == ConnState::Established {
            self.leave_established(core, reason);
        }
    }
    fn leave_established(&mut self, core: &mut Core, reason: BgpDownReason) {
        self.end_session(core, reason);
        trace!(core, self.id, D_EVENTS, "BGP session closed");
        // After a short one, delays go on growing (RFC 4271 8.1.1, oscillation damping).
        if core.now() - self.last_established >= Btime::secs(self.conf.error_amnesia_time.into()) {
            self.refusal.delay = 0;
        }
        self.last_established = core.now();
        self.conn = None;
        self.start_idle_timer(core);
        if core.protos[self.id].state == PState::Up {
            self.stop(core, Cease::PLAIN);
        }
    }

    /// Wait before an outgoing connection (`bgp_active`).
    fn activate(&mut self, core: &mut Core) {
        let mut delay = self.conf.connect_delay_time.max(1);
        if self.refusal.is_final() {
            if self.refusal.attempts == Refusal::MAX_ATTEMPTS {
                self.refusal.attempts += 1;
                log_info!("{}: Not connecting any more, waiting for the neighbor", core.protos[self.id].name);
            }
            return;
        }
        if self.refusal.attempts > 0 {
            // The first one comes as usual, as the neighbor may just restart.
            delay = self.refusal.delay.saturating_mul(2).min(self.conf.error_delay_time_max).max(delay);
            self.refusal.delay = delay;
            self.refusal.attempts += 1;
        }
        trace!(core, self.id, D_EVENTS, "Connect delayed by {delay} seconds");
        self.set_state(core, Side::Out, ConnState::Active);
        start_jittered(core, self.conns.out.timers.connect, delay);
    }
    /// One of the sides does not want the session, so another attempt would fail, too. After a
    /// Cease, there are some at growing intervals (RFC 4486 4). When a required capability is
    /// missing, somebody has to change the configuration first (RFC 5492 3).
    pub(crate) fn refused(&mut self, side: Side, code: u8, subcode: u8) {
        let attempts = match (code, subcode) {
            (ERR_CEASE, CEASE_SHUTDOWN | CEASE_DECONFIGURED | CEASE_REJECTED | CEASE_RESOURCES) => 1,
            (ERR_OPEN, OPEN_CAPABILITY) => Refusal::MAX_ATTEMPTS,
            _ => return,
        };
        // Another connection beside the session does not matter.
        let is_ours = self.conn.is_none_or(|c| c == side);
        if self.conf.refusal_damping && is_ours && self.refusal.attempts < attempts {
            self.refusal.attempts = attempts;
        }
    }
    /// It is time to connect, or the last attempt takes too long.
    fn connect_timeout(&mut self, core: &mut Core) {
        if core.protos[self.id].state != PState::Start {
            return self.enter_idle(core, Side::Out);
        }
        if self.conns.out.state == ConnState::Connect {
            self.ao.connect_timeout();
        }
        self.reset_conn(core, Side::Out);
        self.connect(core);
    }
    /// The connection is ready for the first message (`bgp_send_open`).
    pub(crate) fn send_open(&mut self, core: &mut Core, side: Side) {
        self.set_receiving(core, side, true);
        core.timer_stop(self.conns[side].timers.connect);
        self.conns[side].local_caps = self.prepare_caps(core);
        self.schedule(core, side, ConnPending::OPEN);
        self.set_state(core, side, ConnState::OpenSent);
        start_exact(core, self.conns[side].timers.hold, self.conf.initial_hold_time);
    }

    /// The connection has failed, or was closed by the neighbor when there is no
    /// error (`bgp_sock_err`).
    pub(crate) fn connection_lost(&mut self, core: &mut Core, side: Side, errno: i32) {
        self.store_error(core, Some(side), LastError::Socket(errno));
        if errno == 0 {
            trace!(core, self.id, D_EVENTS, "Connection closed");
        } else {
            trace!(core, self.id, D_EVENTS, "Connection lost ({})", bird_core::sys::strerror(errno));
        }
        if self.conn == Some(side) && self.gr_ready {
            self.begin_restart(core, BgpDownReason::Lost);
        }
        self.enter_idle(core, side);
    }
    /// The established session is over and the neighbor will come back
    /// gracefully. The number tells why.
    pub(crate) fn restart_session(&mut self, core: &mut Core, event: u16) {
        if let Some(side) = self.conn {
            self.begin_restart(core, BgpDownReason::Closed(event));
            self.enter_idle(core, side);
        }
    }

    fn hold_timeout(&mut self, core: &mut Core, side: Side) {
        let c = &self.conns[side];
        if c.state == ConnState::Close {
            trace!(core, self.id, D_EVENTS, "Connection stalled");
            self.enter_idle(core, side);
        } else if c.sk.is_some_and(|sk| core.sk_rx_ready(sk)) {
            start_exact(core, c.timers.hold, CONGESTED_HOLD_TIME);
        } else if self.conf.hold_timer_graceful
            && self.conn == Some(side)
            && self.llgr_ready
            && !self.is_notification_graceful(side, ERR_HOLD_TIMER, 0)
        {
            // Without RFC 8538, a notification (RFC 4271 6.5) means that routes are removed
            // (RFC 4724 4), so there is just one of them: the notification or the routes.
            trace!(core, self.id, D_EVENTS, "Hold timer expired");
            self.restart_session(core, FSM_HOLD_TIMER_EXPIRES);
        } else {
            self.error(core, side, BgpError::new(ERR_HOLD_TIMER, 0));
        }
    }
    /// The neighbor does not read our messages, RFC 9687. It would not get a
    /// NOTIFICATION either.
    fn send_hold_timeout(&mut self, core: &mut Core, side: Side) {
        if self.conns[side].state == ConnState::Close {
            return;
        }
        let e = BgpError::new(ERR_SEND_HOLD_TIMER, 0);
        self.log_error(core, "Error", &e, false);
        self.store_error(core, Some(side), LastError::Sent(e.code, e.subcode));
        if self.conn == Some(side) {
            self.end_session(core, BgpDownReason::Closed(FSM_SEND_HOLD_TIMER_EXPIRES));
        }
        self.enter_idle(core, side);
        self.update_startup_delay(core);
        self.stop(core, Cease::PLAIN);
    }
}

impl ConnState {
    fn watch_state(self) -> BgpState {
        match self {
            // The last state of ours is not known to the standard.
            ConnState::Idle | ConnState::Close => BgpState::Idle,
            ConnState::Connect => BgpState::Connect,
            ConnState::Active => BgpState::Active,
            ConnState::OpenSent => BgpState::OpenSent,
            ConnState::OpenConfirm => BgpState::OpenConfirm,
            ConnState::Established => BgpState::Established,
        }
    }
}

/// Errors.
impl BgpProto {
    /// Tell the neighbor about its error and close the connection
    /// (`bgp_error`). All errors except for Cease stop the protocol, which starts
    /// again after a while.
    pub(crate) fn error(&mut self, core: &mut Core, side: Side, e: BgpError) {
        if matches!(self.conns[side].state, ConnState::Close | ConnState::Idle) {
            return;
        }
        self.log_error(core, "Error", &e, false);
        let (code, subcode) = (e.code, e.subcode);
        self.store_error(core, Some(side), LastError::Sent(code, subcode));
        if code != ERR_CEASE {
            self.refused(side, code, subcode);
        }
        let data = if e.is_local { vec![] } else { e.data };
        let reason = BgpDownReason::Sent(BgpNotification { code, subcode, data: data.as_slice().into() });
        let is_graceful = code != ERR_CEASE && self.is_notification_graceful(side, code, subcode);
        let keeps = self.conn == Some(side) && self.has_notification_restart(side);
        if is_graceful {
            self.begin_restart(core, reason.clone());
        }
        self.conns[side].notify = Some(match keeps && !is_graceful && code != ERR_CEASE {
            true => hard_reset(code, subcode, &data),
            false => Notification { code, subcode, data },
        });
        self.enter_close(core, side, reason);
        self.schedule(core, side, ConnPending::NOTIFICATION);
        if code != ERR_CEASE && !is_graceful {
            self.update_startup_delay(core);
            self.stop(core, Cease::PLAIN);
        }
    }

    /// Log an error with a description of its data (`bgp_log_error`).
    pub(crate) fn log_error(&mut self, core: &mut Core, what: &str, e: &BgpError, received: bool) {
        // Those generated by us have an obvious reason.
        if e.code == ERR_CEASE && !received {
            return;
        }
        let (code, subcode, data) = (e.code, e.subcode, &e.data[..]);
        let mut text = describe(code, subcode);
        let (code, subcode, data) = real_reason(code, subcode, data);
        if (code, subcode) != (e.code, e.subcode) {
            text += &format!(" ({})", describe(code, subcode));
        }
        let message = match (code, subcode) {
            (ERR_CEASE, CEASE_SHUTDOWN | CEASE_RESET) => {
                core.proto_set_message(self.id, None);
                shutdown_message(data)
            }
            _ => None,
        };
        if let Some(m) = message {
            if !m.is_empty() {
                text += &format!(": \"{m}\"");
                core.proto_set_message(self.id, Some(m));
            }
        } else {
            text += &describe_data(code, subcode, data);
        }
        log_remote!("{}: {what}: {text}", core.protos[self.id].name);
    }

    /// Remember the last error for `show protocols` (`bgp_store_error`).
    pub(crate) fn store_error(&mut self, core: &Core, side: Option<Side>, e: LastError) {
        let state = core.protos[self.id].state;
        // Errors of a secondary connection do not matter in an established
        // session, and those during shutdown are only its consequences.
        let is_secondary = state == PState::Up && side.is_some() && side != self.conn;
        if !is_secondary && state != PState::Stop {
            self.last_error = e;
        }
    }

    /// Choose the delay before the next start after an error, or disable the
    /// protocol (`bgp_update_startup_delay`).
    pub(crate) fn update_startup_delay(&mut self, core: &mut Core) {
        let (cf, now) = (&self.conf, core.now());
        let is_old = |t: Btime| now - t >= Btime::secs(cf.error_amnesia_time.into());
        if self.last_proto_error.is_some_and(is_old) {
            self.startup_delay = 0;
        }
        self.last_proto_error = Some(now);
        if cf.disable_after_error {
            // Whoever enables it again wants a session.
            (self.startup_delay, self.refusal) = (0, Refusal::default());
            core.protos[self.id].disabled = true;
            return;
        }
        self.startup_delay = match self.startup_delay {
            0 => cf.error_delay_time_min,
            d => d.saturating_mul(2).min(cf.error_delay_time_max),
        };
    }

    /// Does this notification mean a graceful restart, RFC 8538? One about a collision always does: the neighbor has given up
    /// this connection for the other one of two, and not its session.
    pub(crate) fn is_notification_graceful(&self, side: Side, code: u8, subcode: u8) -> bool {
        let is_off = match code {
            ERR_CEASE => subcode == CEASE_HARD_RESET || self.conf.disable_after_cease.has_subcode(subcode),
            _ => self.conf.disable_after_error,
        };
        let is_known = self.has_notification_restart(side) || (code, subcode) == (ERR_CEASE, CEASE_COLLISION);
        self.conn == Some(side) && self.gr_ready && is_known && !is_off
    }
    pub(crate) fn has_notification_restart(&self, side: Side) -> bool {
        let c = &self.conns[side];
        c.local_caps.gr_flags & c.remote_caps.gr_flags & crate::caps::GRF_NOTIFICATION != 0
    }
}

/// Notification for a neighbor which would keep our routes after another one,
/// although we have dropped its ones, RFC 8538. It contains the real reason.
fn hard_reset(code: u8, subcode: u8, data: &[u8]) -> Notification {
    Notification { code: ERR_CEASE, subcode: CEASE_HARD_RESET, data: [&[code, subcode], data].concat() }
}

/// Hard Reset contains the real reason, RFC 8538.
pub(crate) fn real_reason(code: u8, subcode: u8, data: &[u8]) -> (u8, u8, &[u8]) {
    match (code, subcode, data) {
        (ERR_CEASE, CEASE_HARD_RESET, [code, subcode, data @ ..]) => (*code, *subcode, data),
        _ => (code, subcode, data),
    }
}

/// Text from the data of a shutdown notification, RFC 9003. `None` for a wrong
/// length.
fn shutdown_message(data: &[u8]) -> Option<String> {
    let (&len, text) = data.split_first()?;
    text.get(..len as usize).map(crate::caps::clean_text)
}
/// Text appended to the description of an error.
fn describe_data(code: u8, subcode: u8, data: &[u8]) -> String {
    match (code, subcode, data) {
        (.., []) => String::new(),
        // The wrong AS number or hold time.
        (ERR_OPEN, 2 | 6, &[a, b]) => format!(": {}", u16::from_be_bytes([a, b])),
        (ERR_OPEN, 2 | 6, &[a, b, c, d]) => format!(": {}", u32::from_be_bytes([a, b, c, d])),
        (ERR_OPEN, 11, &[role]) => format!(" ({})", crate::show::role_name(role)),
        // Type of the message, RFC 6608.
        (ERR_FSM, 1..=3, &[ty @ 1..=5]) => {
            let names = ["OPEN", "UPDATE", "NOTIFICATION", "KEEPALIVE", "ROUTE-REFRESH"];
            format!(" ({})", names[usize::from(ty) - 1])
        }
        _ => {
            let is_list = (code, subcode) == (ERR_OPEN, OPEN_CAPABILITY);
            if let Some(names) = is_list.then(|| crate::caps::describe(data)).flatten() {
                return format!(": {names}");
            }
            let hex = data.iter().take(128).map(|b| format!("{b:02x}"));
            format!(": {}", hex.collect::<String>())
        }
    }
}

/// Life of the instance.
impl BgpProto {
    fn new_timer(&self, core: &mut Core, f: impl Fn(&mut BgpProto, &mut Core) + 'static) -> TimerId {
        core.timer_new(Owner::Proto(self.id), Btime::ZERO, Btime::ZERO, proto_hook(self.id, f))
    }
    fn new_event(&self, core: &mut Core, f: impl Fn(&mut BgpProto, &mut Core) + 'static) -> EventId {
        core.event_new(Owner::Proto(self.id), proto_hook(self.id, f))
    }
    fn new_conn(&self, core: &mut Core, side: Side) -> BgpConn {
        let timers = ConnTimers {
            connect: self.new_timer(core, BgpProto::connect_timeout),
            hold: self.new_timer(core, move |p, core| p.hold_timeout(core, side)),
            keepalive: self.new_timer(core, move |p, core| p.keepalive_timeout(core, side)),
            send_hold: self.new_timer(core, move |p, core| p.send_hold_timeout(core, side)),
            tx: self.new_event(core, move |p, core| p.transmit(core, side)),
        };
        BgpConn { timers, ..BgpConn::default() }
    }

    /// `bgp_start`
    pub(crate) fn do_start(&mut self, core: &mut Core) -> PState {
        let cf = self.conf.clone();
        self.local_ip = cf.local_ip;
        self.local_as = cf.local_as;
        self.remote_as = cf.remote_as;
        // The confederation is known only to those outside of it.
        let is_outside = cf.confederation != 0 && !self.is_interior;
        self.public_as = if is_outside { cf.confederation } else { cf.local_as };
        self.passive = cf.passive || self.is_dynamic();

        self.start_state = StartState::Prepare;
        self.conns = Conns { out: self.new_conn(core, Side::Out), inc: self.new_conn(core, Side::In) };
        (self.conn, self.neigh, self.bfd_req, self.postponed) = (None, None, None, None);
        (self.gr_ready, self.llgr_ready) = (false, false);
        self.stats = Stats { established_transitions: self.stats.established_transitions, ..Stats::default() };
        self.last_rx_update = Btime::ZERO;
        self.event = self.new_event(core, BgpProto::decide);
        self.startup_timer = self.new_timer(core, BgpProto::startup);
        self.gr_timer = self.new_timer(core, BgpProto::restart_timeout);
        self.listen_timer = self.new_timer(core, BgpProto::listen_retry);
        self.idle_timer = self.new_timer(core, BgpProto::idle_timeout);
        self.start_idle_timer(core);

        self.hostname = core.proto_hostname(&self.cf);
        self.local_id = core.proto_router_id(&self.cf);
        self.rr_cluster_id = match (self.rr_client, cf.rr_cluster_id) {
            (false, _) => 0,
            (true, 0) => self.local_id,
            (true, id) => id,
        };
        self.remote_id = 0;
        self.link_addr = IpAddr::NONE;
        self.ao = AoKeys::new(&cf);
        core.protos[self.id].wants = Wants::ROUTES | BgpProto::iface_wants(&cf);

        core.proto_setup_mpls_map(self.id, Rts::Bgp);
        if core.protos[self.id].gr_recovery && cf.gr_mode.is_on() {
            self.channels.iter().for_each(|c| core.channel_graceful_restart_lock(c.id));
            if self.is_dynamic() {
                // RFC 4724 4.1: routes of all neighbors have to be received before ours are
                // announced. We do not know who will come, but who has not come in this time
                // does not keep our routes any more.
                core.timer_start(self.gr_timer, Btime::secs(cf.gr_time.into()));
            }
        }
        let announce = proto_hook(self.id, |p: &mut BgpProto, core| p.announce_session(core, false));
        core.bus_attach(self.id, TOPIC_BGP, announce);

        // The port is locked, so only one instance talks with the neighbor.
        let vrf = core.protos[self.id].vrf.clone().filter(|_| cf.iface.is_none());
        let range = cf.remote_range.as_ref().filter(|_| self.is_dynamic());
        let lock = LockSpec {
            ty: LockType::Tcp,
            addr: range.map_or(self.remote_ip, |r| r.prefix()),
            addr_local: cf.local_ip,
            port: cf.remote_port,
            // Dynamic ones must not collide with others, nor with those which have
            // another range beginning with the same address or other interfaces.
            inst: match range {
                None => 0,
                Some(_) if cf.ipatt.is_some() => 1000 + self.id.index(),
                Some(r) => 1 + u32::from(r.pxlen()),
            },
            iface: cf.iface.clone(),
            vrf,
        };
        core.olock_acquire(Owner::Proto(self.id), lock, proto_hook(self.id, BgpProto::start_locked));
        PState::Start
    }
    fn start_locked(&mut self, core: &mut Core) {
        if core.protos[self.id].state != PState::Start {
            return;
        }
        let cf = self.conf.clone();
        if cf.multihop.is_some() || self.is_dynamic() {
            // The neighbor may be anywhere.
            return self.initiate(core);
        }
        let mut flags = NeighFlags::STICKY;
        flags.set(NeighFlags::ONLINK, cf.onlink);
        let iface = cf.iface.as_ref().map_or(String::new(), |i| format!("%{}", i.name));
        let Some(n) = core.neigh_find(self.id, self.remote_ip, cf.iface.as_ref(), flags) else {
            log_err!("{}: Invalid remote address {}{iface}", core.protos[self.id].name, self.remote_ip);
            return self.fail_start(core, MiscError::InvalidNextHop);
        };
        self.neigh = Some(n.clone());
        match self.neighbor_problem(&n) {
            Some(MiscError::LinkDown) => {
                let iface = n.iface().map_or(String::new(), |i| i.name.clone());
                trace!(core, self.id, D_EVENTS, "Waiting for link on {iface}");
            }
            Some(_) => {
                trace!(core, self.id, D_EVENTS, "Waiting for {}{iface} to become my neighbor", self.remote_ip)
            }
            None => self.start_neighbor(core, &n),
        }
    }
    /// The protocol cannot work with this configuration.
    fn fail_start(&mut self, core: &mut Core, e: MiscError) {
        core.protos[self.id].disabled = true;
        self.store_error(core, None, e.into());
        self.listen_close(core);
        self.neigh = None;
        core.proto_notify_state(self.id, PState::Down);
    }
    /// Is something wrong with the neighbor?
    fn neighbor_problem(&self, n: &Neighbor) -> Option<MiscError> {
        let is_remote = n.scope.get().is_some_and(|s| s != Scope::Host);
        match n.iface() {
            Some(i) if is_remote => {
                let link_down = self.conf.check_link && !i.has(IfFlags::LINK_UP);
                link_down.then_some(MiscError::LinkDown)
            }
            _ => Some(MiscError::NeighborLost),
        }
    }
    fn start_neighbor(&mut self, core: &mut Core, n: &Neighbor) {
        if self.local_ip.is_zero() {
            self.local_ip = n.ifa.borrow().as_ref().map_or(IpAddr::NONE, |a| a.ip);
        }
        if self.local_ip.is_link_local() {
            self.link_addr = self.local_ip;
        } else {
            self.update_link_addr();
        }
        self.initiate(core);
    }
    /// Address for the link-local part of next hops.
    pub(crate) fn update_link_addr(&mut self) {
        let iface = self.neigh.as_ref().and_then(|n| n.iface());
        if let Some(a) = iface.and_then(|i| i.llv6.borrow().clone()) {
            self.link_addr = a.ip;
        }
    }
    /// The last step of the start: open the listening socket and wait for the end
    /// of a delay caused by errors (`bgp_initiate`).
    fn initiate(&mut self, core: &mut Core) {
        if let Err(e) = self.listen_open(core) {
            return self.fail_start(core, e);
        }
        self.update_bfd(core);
        if self.startup_delay == 0 {
            return self.startup(core);
        }
        self.start_state = StartState::Delay;
        trace!(core, self.id, D_EVENTS, "Startup delayed by {} seconds due to errors", self.startup_delay);
        start_jittered(core, self.startup_timer, self.startup_delay);
    }
    fn startup(&mut self, core: &mut Core) {
        trace!(core, self.id, D_EVENTS, "Started");
        self.start_state = StartState::Connect;
        if self.is_dynamic() {
            if let Some(ch) = self.nbr_channel.filter(|ch| !core.channels[*ch].disabled) {
                core.channel_open(ch);
            }
        }
        if !self.passive {
            self.activate(core);
        }
        if let Some(sk) = self.postponed.take().filter(|sk| core.socks.contains(*sk)) {
            self.accept(core, sk);
        }
    }
    /// Look what to do when a connection has become idle (`bgp_decision`).
    fn decide(&mut self, core: &mut Core) {
        let (out, inc) = (self.conns.out.state, self.conns.inc.state);
        match core.protos[self.id].state {
            PState::Start
                if out == ConnState::Idle
                    && inc != ConnState::OpenConfirm
                    && self.start_state == StartState::Connect
                    && !self.passive =>
            {
                self.activate(core)
            }
            PState::Stop if out == ConnState::Idle && inc == ConnState::Idle => self.down(core),
            _ => {}
        }
    }

    /// Begin to stop: channels are flushed, the neighbor is told and the protocol
    /// goes down when both connections are closed (`bgp_stop`).
    pub(crate) fn stop(&mut self, core: &mut Core, cease: Cease) {
        if self.conn.is_some() {
            // Listeners have to know before channels are flushed.
            let reason = match self.cease_error(&cease) {
                Some(e) => {
                    BgpDownReason::Sent(BgpNotification { code: e.code, subcode: e.subcode, data: e.data.into() })
                }
                None => BgpDownReason::Closed(FSM_MANUAL_STOP),
            };
            self.end_session(core, reason);
        }
        core.proto_shutdown_mpls_map(self.id);
        // A channel which was not negotiated after a graceful restart is off, but it
        // still has to be flushed.
        for c in &self.channels {
            let ch = &mut core.channels[c.id];
            ch.disabled &= !matches!(ch.state, ChState::Start | ChState::Up);
        }
        core.proto_notify_state(self.id, PState::Stop);
        for side in Side::BOTH {
            match self.conns[side].state {
                // The reason is not there yet when an error ends the protocol.
                ConnState::Idle | ConnState::Close if !core.is_ending() => continue,
                ConnState::Idle | ConnState::Close => {}
                ConnState::Connect | ConnState::Active => self.enter_idle(core, side),
                _ => match self.cease_error(&cease) {
                    Some(e) => self.error(core, side, e),
                    None => {
                        self.enter_close(core, side, BgpDownReason::Closed(FSM_MANUAL_STOP));
                        self.schedule(core, side, ConnPending::CLOSE);
                    }
                },
            }
            // Protocol `kernel` may end after this hook, and the route to the neighbor with it.
            self.transmit(core, side);
        }
        core.event_schedule(self.event);
    }
    fn cease_error(&self, cease: &Cease) -> Option<BgpError> {
        let subcode = cease.subcode?;
        // A neighbor which would keep our routes has to know that we have dropped
        // its ones, RFC 8538. After a change of the configuration we come back at
        // once.
        let keeps = self.conn.is_some_and(|side| self.has_notification_restart(side));
        if keeps && subcode != CEASE_CONFIG_CHANGE {
            let n = hard_reset(ERR_CEASE, subcode, &cease.data);
            return Some(BgpError::with(n.code, n.subcode, &n.data));
        }
        Some(BgpError::with(ERR_CEASE, subcode, &cease.data))
    }
    fn down(&mut self, core: &mut Core) {
        self.listen_close(core);
        (self.neigh, self.bfd_req, self.postponed) = (None, None, None);
        trace!(core, self.id, D_EVENTS, "Down");
        core.proto_notify_state(self.id, PState::Down);
        if self.is_released {
            core.proto_unspawn(self.id);
        }
        self.free_place(core);
    }

    /// `bgp_shutdown`
    pub(crate) fn do_shutdown(&mut self, core: &mut Core) -> PState {
        trace!(core, self.id, D_EVENTS, "Shutdown requested");
        let p = &core.protos[self.id];
        let (code, restart, message) = (p.down_code, p.restart_scheduled(), p.message.clone());
        let is_able = self.conf.gr_mode == GrMode::Able || self.conf.llgr_mode == GrMode::Able;
        let cease = match code {
            DownCode::CfRemove | DownCode::CfDisable => Cease::new(CEASE_DECONFIGURED),
            DownCode::CfRestart => Cease::new(CEASE_CONFIG_CHANGE),
            DownCode::CmdGrDown if is_able => Cease::SILENT,
            DownCode::CmdDisable | DownCode::CmdShutdown | DownCode::CmdGrDown => {
                Cease::with_message(CEASE_SHUTDOWN, message.as_deref())
            }
            DownCode::CmdRestart => Cease::with_message(CEASE_RESET, message.as_deref()),
            DownCode::RxLimitHit | DownCode::InLimitHit => {
                log_warn!("{}: Route limit exceeded, shutting down", p.name);
                Cease::new(CEASE_PREFIX_LIMIT)
            }
            DownCode::OutLimitHit => Cease::new(if restart { CEASE_RESET } else { CEASE_SHUTDOWN }),
            DownCode::None => Cease::PLAIN,
        };
        if matches!(code, DownCode::RxLimitHit | DownCode::InLimitHit | DownCode::OutLimitHit) {
            self.store_error(core, None, LastError::AutoDown(AutoDown::RouteLimitExceeded));
            if restart {
                self.update_startup_delay(core);
            } else {
                self.startup_delay = 0;
            }
        } else {
            self.store_error(core, None, LastError::ManDown);
            self.startup_delay = 0;
            self.refusal = Refusal::default();
        }
        self.stop(core, cease);
        core.protos[self.id].state
    }
}

/// Events outside of connections.
impl BgpProto {
    pub(crate) fn do_neigh_notify(&mut self, core: &mut Core, n: &Rc<Neighbor>) {
        let state = core.protos[self.id].state;
        let is_ours = self.neigh.as_ref().is_some_and(|x| Rc::ptr_eq(x, n));
        if !is_ours || !matches!(state, PState::Start | PState::Up) {
            return;
        }
        let is_waiting = state == PState::Start && self.start_state.is_preparing();
        match (self.neighbor_problem(n), is_waiting) {
            (None, true) => {
                trace!(core, self.id, D_EVENTS, "Neighbor ready");
                self.start_neighbor(core, n);
            }
            (Some(e), false) => {
                let is_link = e == MiscError::LinkDown;
                trace!(core, self.id, D_EVENTS, "{}", if is_link { "Link down" } else { "Neighbor lost" });
                self.store_error(core, None, e.into());
                if is_link && state == PState::Up {
                    self.update_startup_delay(core);
                }
                self.stop(core, Cease::PLAIN);
            }
            _ => {}
        }
    }

    fn bfd_notify(&mut self, core: &mut Core, status: BfdStatus) {
        let state = core.protos[self.id].state;
        if !status.down || !matches!(state, PState::Start | PState::Up) {
            return;
        }
        trace!(core, self.id, D_EVENTS, "BFD session down");
        self.store_error(core, None, MiscError::BfdDown.into());
        if self.conf.bfd.as_ref().is_some_and(|b| b.mode == BFD_MODE_GRACEFUL) {
            if self.gr_ready {
                self.restart_session(core, FSM_AUTOMATIC_STOP);
            }
            for side in [Side::In, Side::Out] {
                if self.conns[side].state > ConnState::Idle {
                    self.enter_idle(core, side);
                }
            }
        } else {
            if state == PState::Up {
                self.update_startup_delay(core);
            }
            self.stop(core, Cease::new(CEASE_BFD_DOWN));
        }
    }
    /// Request, change or cancel a BFD session according to the configuration
    /// (`bgp_update_bfd`).
    pub(crate) fn update_bfd(&mut self, core: &mut Core) {
        match (self.conf.bfd.clone(), self.bfd_req) {
            (Some(opts), Some(req)) => core.bfd_update_request(req, opts),
            (Some(opts), None) if !self.is_dynamic() => {
                let iface = match self.conf.multihop {
                    Some(_) => None,
                    None => self.neigh.as_ref().and_then(|n| n.iface()),
                };
                let id = self.id;
                let hook = move |core: &mut Core, status| {
                    core.with_proto(id, |p: &mut BgpProto, core| p.bfd_notify(core, status));
                };
                self.bfd_req = Some(core.bfd_request(BfdRequest {
                    owner: Owner::Proto(id),
                    addr: self.remote_ip,
                    local: self.local_ip,
                    iface,
                    vrf: core.protos[id].vrf.clone(),
                    opts,
                    status: BfdStatus::default(),
                    session: None,
                    hook: Rc::new(hook),
                }));
            }
            (None, Some(req)) => {
                core.bfd_release(req);
                self.bfd_req = None;
            }
            _ => {}
        }
    }

    /// A socket is needed on an interface or not any more (`bgp_iface_update`).
    pub(crate) fn iface_changed(&mut self, core: &mut Core, change: IfChange, iface: &Rc<Iface>) {
        let is_running = matches!(core.protos[self.id].state, PState::Start | PState::Up);
        let is_ours = self.conf.ipatt.as_ref().is_some_and(|p| p.matches(iface, None));
        if !is_running || !is_ours {
            return;
        }
        if change.contains(IfChange::DOWN) {
            self.listen_iface(core, iface, false);
        }
        if change.contains(IfChange::UP) {
            self.listen_iface(core, iface, true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_communication() {
        let c = Cease::with_message(CEASE_SHUTDOWN, Some("bye"));
        assert_eq!((c.subcode, &c.data[..]), (Some(2), &b"\x03bye"[..]));
        assert!(Cease::with_message(CEASE_SHUTDOWN, None).data.is_empty());
        // Characters are not cut.
        let c = Cease::with_message(CEASE_RESET, Some(&"\u{10d}".repeat(200)));
        assert_eq!((c.data[0], c.data.len()), (254, 255));
        assert_eq!(shutdown_message(&c.data).unwrap().chars().count(), 127);
        assert_eq!(shutdown_message(b"\x05ab\ncd").as_deref(), Some("ab cd"));
        assert_eq!(shutdown_message(b"\x05abcd"), None);
        assert_eq!(shutdown_message(b"\x00"), Some(String::new()));
        assert_eq!(shutdown_message(b""), None);
    }

    #[test]
    fn data_of_errors() {
        assert_eq!(describe_data(2, 2, &[0, 1, 0, 0]), ": 65536");
        assert_eq!(describe_data(2, 6, &[0, 2]), ": 2");
        assert_eq!(describe_data(2, 11, &[3]), " (customer)");
        assert_eq!(describe_data(5, 2, &[2]), " (UPDATE)");
        assert_eq!(describe_data(5, 2, &[6]), ": 06");
        assert_eq!(describe_data(3, 1, &[0xab, 1]), ": ab01");
        assert_eq!(describe_data(3, 1, &[0; 200]).len(), 2 + 256);
        assert_eq!(describe_data(3, 1, &[]), "");
    }
}
