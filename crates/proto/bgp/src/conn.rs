//! Connections with the neighbor: sockets, framing of received messages and
//! scheduling of sent ones.

use crate::af::Afi;
use crate::config::AuthType;
use crate::error::{BgpError, CEASE_REJECTED, ERR_CEASE, ERR_FSM, ERR_HEADER, ERR_ROUTE_REFRESH};
use crate::fsm::start_jittered;
use crate::listen::scope_text;
use crate::proto::*;
use crate::update::find_family;
use crate::write::create_end_mark;
use bird_core::bgpwatch::{BgpDownReason, BgpNotification, BgpPeer};
use bird_core::log::{log_rl_msg, Level};
use bird_core::prelude::*;

/// Types of messages.
pub const MSG_OPEN: u8 = 1;
pub const MSG_UPDATE: u8 = 2;
pub const MSG_NOTIFICATION: u8 = 3;
pub const MSG_KEEPALIVE: u8 = 4;
pub const MSG_ROUTE_REFRESH: u8 = 5;

/// Subtypes of ROUTE-REFRESH, RFC 7313.
const RR_REQUEST: u8 = 0;
const RR_BEGIN: u8 = 1;
const RR_END: u8 = 2;

/// Type of service of all packets (`IP_PREC_INTERNET_CONTROL`).
pub(crate) const TOS_CONTROL: u8 = 0xc0;
/// Buffers of sockets. They hold several messages, so there are fewer system
/// calls while whole tables are exchanged.
pub(crate) const BUFFER: usize = 32768;
/// For sessions which may use extended messages. One and a half of the longest.
pub(crate) const EXT_BUFFER: usize = 98304;
/// Sent messages are collected up to this size.
const TX_BATCH: usize = 49152;
/// Limit for one run of the transmission event, other protocols have to be served
/// too.
const TX_MAX_MESSAGES: u32 = 1023;
/// A channel sends at most this number of messages before another one.
const TX_MAX_CHANNEL: u32 = 16;

/// Buffer where messages are written, one for all instances. There may be thousands of
/// them, and what cannot be sent at once is in the buffer of the socket.
#[derive(Default)]
struct TxBuffer(Vec<u8>);

/// Append the header of a message. Its length is filled in later.
fn put_header(buf: &mut Vec<u8>, ty: u8) {
    buf.extend([0xff; 16]);
    buf.extend([0, 0, ty]);
}
/// Close a connection which was accepted, but nobody wants it. RFC 4486 4 asks to say so.
pub(crate) fn reject(core: &mut Core, sk: SockId) {
    let mut buf = vec![];
    put_header(&mut buf, MSG_NOTIFICATION);
    buf.extend([ERR_CEASE, CEASE_REJECTED]);
    finish_message(&mut buf, 0);
    core.sk_send(sk, &buf);
    core.sk_close(sk);
}
fn finish_message(buf: &mut [u8], start: usize) {
    let len = (buf.len() - start) as u16;
    buf[start + 16..start + 18].copy_from_slice(&len.to_be_bytes());
}

/// Result of an attempt to send something.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fired {
    /// A message was appended to the buffer, without its length.
    Message(u8),
    /// The connection is to be closed when everything is sent.
    Close,
    Nothing,
}

/// Sockets.
impl BgpProto {
    pub(crate) fn side_of(&self, sk: SockId) -> Option<Side> {
        Side::BOTH.into_iter().find(|s| self.conns[*s].sk == Some(sk))
    }
    fn conn_hooks(&self, with_rx: bool) -> SockHooks {
        let id = self.id;
        SockHooks {
            rx: if with_rx {
                proto_rx(id, |p: &mut BgpProto, core, sk, data, _| p.rx(core, sk, data))
            } else {
                None
            },
            tx: proto_tx(id, BgpProto::tx_ready),
            err: proto_err(id, |p: &mut BgpProto, core, sk, errno| {
                if let Some(side) = p.side_of(sk) {
                    p.connection_lost(core, side, errno);
                }
            }),
            accept: None,
        }
    }
    /// Begin or stop receiving of messages.
    pub(crate) fn set_receiving(&mut self, core: &mut Core, side: Side, on: bool) {
        if let Some(sk) = self.conns[side].sk {
            core.sk_set_hooks(sk, self.conn_hooks(on));
        }
    }

    /// Use an accepted connection.
    pub(crate) fn accept(&mut self, core: &mut Core, sk: SockId) {
        core.sk_set_owner(sk, Owner::Proto(self.id));
        if let Some(s) = core.socks.get_mut(sk) {
            s.par.fast_rx = true;
        }
        self.conns.inc.sk = Some(sk);
        self.send_open(core, Side::In);
    }

    /// Start an outgoing connection (`bgp_connect`).
    pub(crate) fn connect(&mut self, core: &mut Core) {
        let cf = self.conf.clone();
        let buffer = if cf.enable_extended_messages { EXT_BUFFER } else { BUFFER };
        let mut par = SockParams::new(SkType::TcpActive);
        (par.saddr, par.daddr, par.dport) = (self.local_ip, self.remote_ip, cf.remote_port);
        par.iface = self.neigh.as_ref().and_then(|n| n.iface());
        par.vrf = core.protos[self.id].vrf.clone();
        par.ttl = Some(if cf.ttl_security { 255 } else { cf.hops() });
        par.tos = Some(TOS_CONTROL);
        (par.rbsize, par.tbsize, par.fast_rx) = (buffer, buffer, true);
        if cf.free_bind {
            par.flags |= SkFlags::FREEBIND;
        }
        par.hooks = self.conn_hooks(false);
        trace!(
            core,
            self.id,
            D_EVENTS,
            "Connecting to {}{} from local address {}{}",
            par.daddr,
            scope_text(par.daddr, self.iface.as_ref()),
            par.saddr,
            scope_text(par.saddr, par.iface.as_ref())
        );
        self.set_state(core, Side::Out, ConnState::Connect);
        match cf.auth_type {
            AuthType::None => {}
            AuthType::Md5 => par.password = cf.password.clone(),
            AuthType::Ao => match self.ao.for_connect(&core.protos[self.id].name) {
                Some(keys) => par.ao_keys = keys,
                None => return self.connection_lost(core, Side::Out, 0),
            },
        }
        let opened = core.sk_open(Owner::Proto(self.id), par).and_then(|sk| {
            self.conns.out.sk = Some(sk);
            match cf.ttl_security {
                true => core.sk_set_min_ttl(sk, (256 - u16::from(cf.hops())) as u8),
                false => Ok(()),
            }
        });
        match opened {
            Ok(()) => start_jittered(core, self.conns.out.timers.connect, cf.connect_retry_time),
            Err(e) => {
                sk_log_error(&core.protos[self.id].name, &e);
                self.connection_lost(core, Side::Out, 0);
            }
        }
    }
    /// The connection is established, or it can take more data again.
    fn tx_ready(&mut self, core: &mut Core, sk: SockId) {
        let Some(side) = self.side_of(sk) else { return };
        match self.conns[side].state {
            ConnState::Connect => {
                trace!(core, self.id, D_EVENTS, "Connected");
                self.use_best_key(core, sk);
                self.send_open(core, side);
            }
            ConnState::OpenConfirm | ConnState::Established => {
                // A waiting message was passed to the kernel.
                self.restart_send_hold(core, side);
                self.transmit(core, side);
            }
            _ => self.transmit(core, side),
        }
    }
    fn restart_send_hold(&self, core: &mut Core, side: Side) {
        let c = &self.conns[side];
        crate::fsm::start_exact(core, c.timers.send_hold, c.send_hold_time);
    }

    /// Ends of a connection for BMP and MRT.
    pub(crate) fn peer(&self, core: &Core, side: Side) -> BgpPeer {
        let c = &self.conns[side];
        let mut peer = BgpPeer {
            remote_as: self.remote_as,
            local_as: self.local_as,
            remote_id: self.remote_id,
            is_ip6: !self.ipv4,
            ifindex: self.neigh.as_ref().and_then(|n| n.iface()).map_or(0, |i| i.index.get()),
            as4: c.state >= ConnState::OpenConfirm && c.as4_session,
            ..BgpPeer::default()
        };
        if let Some(par) = c.sk.and_then(|sk| core.socks.get(sk)).map(|s| &s.par) {
            (peer.remote_ip, peer.remote_port) = (par.daddr, par.dport);
            (peer.local_ip, peer.local_port) = (par.saddr, par.sport);
        }
        peer
    }
}

/// Receiving.
impl BgpProto {
    /// Split received data to messages and process them (`bgp_rx`). Returns the
    /// number of processed octets.
    fn rx(&mut self, core: &mut Core, sk: SockId, data: &[u8]) -> usize {
        let count = self.rx_messages(core, sk, data);
        core.rte_updates_done();
        count
    }
    fn rx_messages(&mut self, core: &mut Core, sk: SockId, data: &[u8]) -> usize {
        /// So much is processed in any case.
        const TURN_SIZE: usize = 1024;
        let mut pos = 0;
        let mut turn_end = TURN_SIZE;
        loop {
            // The connection may be closed by any message.
            let side = self.side_of(sk).filter(|s| self.conns[*s].state != ConnState::Close);
            let Some(side) = side else { return data.len() };
            let rest = &data[pos..];
            if rest.len() < HEADER_LENGTH {
                return pos;
            }
            let len = u16::from_be_bytes([rest[16], rest[17]]) as usize;
            if rest[..16] != [0xff; 16] {
                self.error(core, side, BgpError::new(ERR_HEADER, 1));
                return data.len();
            }
            // RFC 8654 6: our capability alone says that we can receive long messages. OPEN and
            // KEEPALIVE are always short.
            let is_long_allowed =
                self.conns[side].local_caps.ext_messages && !matches!(rest[18], MSG_OPEN | MSG_KEEPALIVE);
            if len < HEADER_LENGTH || len > MAX_MESSAGE_LENGTH && !is_long_allowed {
                self.error(core, side, BgpError::with(ERR_HEADER, 2, &rest[16..18]));
                return data.len();
            }
            if rest.len() < len {
                return pos;
            }
            self.rx_message(core, side, &rest[..len]);
            pos += len;
            // Few messages may mean a lot of work, for example with thousands of paths of one
            // network, or an expensive filter.
            let is_over = is_demarcation(&rest[..len])
                || pos >= turn_end && {
                    turn_end = pos + TURN_SIZE;
                    core.is_turn_over()
                };
            if is_over && pos < data.len() {
                core.sk_rx_later(sk);
                return pos;
            }
        }
    }

    /// `bgp_rx_packet`
    fn rx_message(&mut self, core: &mut Core, side: Side, pkt: &[u8]) {
        self.stats.rx_messages += 1;
        self.stats.rx_bytes += pkt.len() as u64;
        if core.bgp_watches_messages(self.id, false) {
            let add_path = self.has_add_path(core, pkt);
            core.bgp_message(self.id, &self.peer(core, side), false, add_path, pkt);
        }
        // Only updates are processed together, others come after their effects.
        if pkt[18] != MSG_UPDATE {
            core.rte_updates_done();
        }
        let result = match pkt[18] {
            MSG_OPEN => self.rx_open(core, side, pkt),
            MSG_UPDATE => self.rx_update_message(core, side, pkt),
            MSG_NOTIFICATION => self.rx_notification(core, side, pkt),
            MSG_KEEPALIVE => self.rx_keepalive(core, side, pkt),
            MSG_ROUTE_REFRESH => self.rx_route_refresh(core, side, pkt),
            _ => Err(BgpError::with(ERR_HEADER, 3, &pkt[18..19])),
        };
        if let Err(e) = result {
            core.rte_updates_done();
            self.error(core, side, e);
        }
    }
    /// Do prefixes in a received message have path identifiers
    /// (`bgp_estimate_add_path`)?
    fn has_add_path(&self, core: &Core, pkt: &[u8]) -> bool {
        if pkt[18] != MSG_UPDATE {
            return false;
        }
        let active = || self.channels.iter().filter(|c| c.active);
        let with = active().filter(|c| c.add_path_rx).count();
        if with == 0 || with == active().count() {
            return with != 0;
        }
        match find_family(&pkt[HEADER_LENGTH..]).and_then(|afi| self.active_channel(afi)) {
            Some(i) => self.channels[i].add_path_rx,
            None => {
                // The error is reported later.
                trace!(core, self.id, D_PACKETS, "MRT processing noticed invalid packet");
                false
            }
        }
    }

    fn rx_update_message(&mut self, core: &mut Core, side: Side, pkt: &[u8]) -> Result<(), BgpError> {
        self.trace_update(core, false);
        self.last_rx_update = core.now();
        self.stats.rx_updates += 1;
        // Some implementations skip the first KEEPALIVE.
        if self.conns[side].state == ConnState::OpenConfirm && self.conf.allow_missing_keepalive {
            self.enter_established(core, side);
        }
        self.check_established(side, MSG_UPDATE)?;
        self.restart_hold(core, side);
        self.rx_update(core, pkt)
    }
    fn rx_keepalive(&mut self, core: &mut Core, side: Side, pkt: &[u8]) -> Result<(), BgpError> {
        if pkt.len() != HEADER_LENGTH {
            return Err(BgpError::with(ERR_HEADER, 2, &pkt[16..18]));
        }
        trace!(core, self.id, D_PACKETS, "Got KEEPALIVE");
        self.restart_hold(core, side);
        if self.conns[side].state == ConnState::OpenConfirm {
            self.enter_established(core, side);
            return Ok(());
        }
        self.check_established(side, MSG_KEEPALIVE)
    }
    fn restart_hold(&self, core: &mut Core, side: Side) {
        let c = &self.conns[side];
        crate::fsm::start_exact(core, c.timers.hold, c.hold_time);
    }
    /// Error for messages which are allowed only in an established session.
    fn check_established(&self, side: Side, ty: u8) -> Result<(), BgpError> {
        match self.conns[side].state {
            ConnState::Established => Ok(()),
            state => Err(state_error(state, ty)),
        }
    }

    fn rx_notification(&mut self, core: &mut Core, side: Side, pkt: &[u8]) -> Result<(), BgpError> {
        let Some((&[code, subcode], data)) = pkt[HEADER_LENGTH..].split_first_chunk() else {
            return Err(BgpError::with(ERR_HEADER, 2, &pkt[16..18]));
        };
        let e = BgpError::with(code, subcode, data);
        self.log_error(core, "Received", &e, true);
        self.store_error(core, Some(side), crate::error::LastError::Received(code, subcode));
        let reason = BgpDownReason::Received(BgpNotification { code, subcode, data: data.into() });

        let (real_code, real_subcode, _) = crate::fsm::real_reason(code, subcode, data);
        self.refused(side, real_code, real_subcode);

        // RFC 8538: the neighbor keeps our routes and expects the same.
        let is_graceful = self.is_notification_graceful(side, code, subcode);
        if is_graceful {
            self.begin_restart(core, reason.clone());
        }
        self.enter_close(core, side, reason);
        self.schedule(core, side, ConnPending::CLOSE);
        if is_graceful {
            return Ok(());
        }
        if self.falls_back(core, side, code, subcode) {
            self.stop(core, crate::fsm::Cease::PLAIN);
        } else if code != ERR_CEASE {
            self.update_startup_delay(core);
            self.stop(core, crate::fsm::Cease::PLAIN);
        } else if self.conf.disable_after_cease.has_subcode(subcode) {
            log_info!("{}: Disabled after Cease notification", core.protos[self.id].name);
            (self.startup_delay, self.refusal) = (0, Refusal::default());
            core.protos[self.id].disabled = true;
            // In another state than Established, nothing would stop the protocol.
            self.stop(core, crate::fsm::Cease::PLAIN);
        }
        Ok(())
    }

    fn rx_route_refresh(&mut self, core: &mut Core, side: Side, pkt: &[u8]) -> Result<(), BgpError> {
        self.check_established(side, MSG_ROUTE_REFRESH)?;
        if !self.conns[side].local_caps.route_refresh {
            return Err(BgpError::with(ERR_HEADER, 3, &pkt[18..19]));
        }
        let body = &pkt[HEADER_LENGTH..];
        let warn = |text: std::fmt::Arguments<'_>| self.info.report(Level::Warn, text);
        // Before RFC 7313 the third octet was reserved. Only the two
        // demarcation messages have the special length error and echo.
        let subtype = match body.get(2) {
            Some(&s) if self.enhanced_refresh => s,
            _ => RR_REQUEST,
        };
        match subtype {
            RR_BEGIN | RR_END if body.len() != 4 => return Err(BgpError::with(ERR_ROUTE_REFRESH, 1, pkt)),
            RR_BEGIN | RR_END | RR_REQUEST => {}
            _ => {
                warn(format_args!("Got ROUTE-REFRESH message with unknown subtype {subtype}, ignoring"));
                return Ok(());
            }
        }
        let &[a, b, _, d] = body else {
            return Err(BgpError::with(ERR_HEADER, 2, &pkt[16..18]));
        };
        let afi = Afi::from_bytes4([a, b, 0, d]);
        let Some(i) = self.active_channel(afi) else {
            let (afi, safi) = (afi.afi(), afi.safi());
            warn(format_args!("Got ROUTE-REFRESH subtype {subtype} for AF {afi}.{safi}, ignoring"));
            return Ok(());
        };
        match subtype {
            RR_REQUEST => {
                trace!(core, self.id, D_PACKETS, "Got ROUTE-REFRESH");
                core.channel_request_feeding(self.channels[i].id);
            }
            RR_BEGIN => {
                trace!(core, self.id, D_PACKETS, "Got BEGIN-OF-RR");
                self.refresh_begin(core, i);
            }
            RR_END => {
                trace!(core, self.id, D_PACKETS, "Got END-OF-RR");
                self.refresh_end(core, i);
            }
            _ => unreachable!(),
        }
        Ok(())
    }
}

/// Does the message begin or end a refresh? Each of them means a walk through the whole table,
/// and a neighbor may send more than a thousand of them at once, so others have their turn
/// after each one.
fn is_demarcation(pkt: &[u8]) -> bool {
    const SUBTYPE: usize = HEADER_LENGTH + 2;
    pkt[HEADER_LENGTH - 1] == MSG_ROUTE_REFRESH && pkt.get(SUBTYPE).is_some_and(|s| *s != RR_REQUEST)
}

/// Error for a message of a type which must not come in the given state, RFC 6608.
pub(crate) fn state_error(state: ConnState, ty: u8) -> BgpError {
    let subcode = match state {
        ConnState::OpenSent => 1,
        ConnState::OpenConfirm => 2,
        ConnState::Established => 3,
        _ => 0,
    };
    BgpError::with(ERR_FSM, subcode, &[ty])
}

/// Transmission.
impl BgpProto {
    /// Send a message as soon as possible (`bgp_schedule_packet`).
    pub(crate) fn schedule(&mut self, core: &mut Core, side: Side, what: ConnPending) {
        self.conns[side].pending |= what;
        self.kick_tx(core, side);
    }
    /// Send a message of a channel over the established connection.
    pub(crate) fn schedule_channel(&mut self, core: &mut Core, channel: usize, what: ChanPending) {
        let Some(side) = self.conn else { return };
        // It is scheduled already, for a whole table in most cases.
        if self.channels[channel].pending.contains(what) {
            return;
        }
        if self.channels.iter().all(|c| c.pending.is_empty()) {
            let c = &mut self.conns[side];
            (c.last_channel, c.last_channel_count) = (channel, 0);
        }
        self.channels[channel].pending |= what;
        self.kick_tx(core, side);
    }
    fn kick_tx(&self, core: &mut Core, side: Side) {
        let c = &self.conns[side];
        // When something is waiting already, the socket calls us itself.
        let is_free = c.sk.is_some_and(|sk| core.sk_tx_buffer_empty(sk));
        if is_free && !core.event_active(c.timers.tx) {
            core.event_schedule(c.timers.tx);
        }
    }
    /// Send a KEEPALIVE. Not later than other messages waiting for the event
    /// (`bgp_keepalive_timeout`).
    pub(crate) fn keepalive_timeout(&mut self, core: &mut Core, side: Side) {
        self.schedule(core, side, ConnPending::KEEPALIVE);
        let tx = self.conns[side].timers.tx;
        if core.event_active(tx) {
            core.event_postpone(tx);
            self.transmit(core, side);
        }
    }

    /// Send waiting messages until there are none or the socket is full
    /// (`bgp_kick_tx`).
    pub(crate) fn transmit(&mut self, core: &mut Core, side: Side) {
        let mut buf = std::mem::take(&mut core.shared_state::<TxBuffer>().0);
        let mut left = TX_MAX_MESSAGES;
        while let Some(sk) = self.conns[side].sk {
            if !core.sk_tx_buffer_empty(sk) {
                break;
            }
            buf.clear();
            let mut last = Fired::Nothing;
            while left > 0 && buf.len() < TX_BATCH {
                let start = buf.len();
                last = self.next_message(core, side, &mut buf);
                let Fired::Message(ty) = last else { break };
                left -= 1;
                finish_message(&mut buf, start);
                self.message_created(core, side, ty, &buf[start..]);
            }
            if buf.is_empty() {
                if last == Fired::Close {
                    self.enter_idle(core, side);
                }
                break;
            }
            if core.sk_send(sk, &buf) != SkSend::Done {
                break;
            }
            if self.conns[side].state >= ConnState::OpenConfirm && self.conns[side].state != ConnState::Close
            {
                self.restart_send_hold(core, side);
            }
            if left == 0 {
                self.kick_tx(core, side);
                break;
            }
        }
        core.shared_state::<TxBuffer>().0 = buf;
    }
    fn message_created(&mut self, core: &mut Core, side: Side, ty: u8, pkt: &[u8]) {
        self.stats.tx_messages += 1;
        self.stats.tx_bytes += pkt.len() as u64;
        if ty == MSG_OPEN {
            self.conns[side].local_open = Some(pkt.into());
        }
        if ty == MSG_UPDATE {
            self.stats.tx_updates += 1;
        }
        if core.bgp_watches_messages(self.id, true) {
            let last = self.conns[side].last_channel;
            let add_path = ty == MSG_UPDATE && self.channels.get(last).is_some_and(|c| c.add_path_tx);
            core.bgp_message(self.id, &self.peer(core, side), true, add_path, pkt);
        }
    }

    /// Append the most important waiting message to the buffer; the caller
    /// completes its header (`bgp_fire_tx`).
    fn next_message(&mut self, core: &mut Core, side: Side, buf: &mut Vec<u8>) -> Fired {
        let pending = self.conns[side].pending;
        if pending.contains(ConnPending::CLOSE) {
            Fired::Close
        } else if pending.contains(ConnPending::NOTIFICATION) {
            self.conns[side].pending = ConnPending::CLOSE;
            let n = self.conns[side].notify.take().unwrap_or_default();
            trace!(core, self.id, D_PACKETS, "Sending NOTIFICATION(code={}.{})", n.code, n.subcode);
            put_header(buf, MSG_NOTIFICATION);
            buf.extend([n.code, n.subcode]);
            // Not every neighbor can receive all of it, RFC 8654 5.
            let max = self.conns[side].max_message_length() - HEADER_LENGTH - 2;
            buf.extend(&n.data[..n.data.len().min(max)]);
            Fired::Message(MSG_NOTIFICATION)
        } else if pending.contains(ConnPending::OPEN) {
            self.conns[side].pending -= ConnPending::OPEN;
            put_header(buf, MSG_OPEN);
            self.create_open(core, side, buf);
            Fired::Message(MSG_OPEN)
        } else if pending.contains(ConnPending::KEEPALIVE) {
            self.conns[side].pending -= ConnPending::KEEPALIVE;
            trace!(core, self.id, D_PACKETS, "Sending KEEPALIVE");
            let c = &self.conns[side];
            start_jittered(core, c.timers.keepalive, c.keepalive_time);
            put_header(buf, MSG_KEEPALIVE);
            Fired::Message(MSG_KEEPALIVE)
        } else if self.conn == Some(side) {
            self.next_channel_message(core, side, buf)
        } else {
            Fired::Nothing
        }
    }
    fn next_channel_message(&mut self, core: &mut Core, side: Side, buf: &mut Vec<u8>) -> Fired {
        while let Some(i) = self.channel_to_send(side) {
            let pending = self.channels[i].pending;
            let requests = ChanPending::ROUTE_REFRESH | ChanPending::REFILL;
            if pending.intersects(requests) {
                self.channels[i].pending -= requests;
                if self.take_refresh_request(core, i, pending) {
                    return self.refresh_message(core, i, buf, RR_REQUEST);
                }
                continue;
            }
            if pending.contains(ChanPending::BEGIN_REFRESH) {
                self.channels[i].pending -= ChanPending::BEGIN_REFRESH;
                return self.refresh_message(core, i, buf, RR_BEGIN);
            }
            let start = buf.len();
            put_header(buf, MSG_UPDATE);
            let max = self.conns[side].max_message_length() - HEADER_LENGTH;
            if self.create_update(core, i, buf, max) {
                self.trace_update(core, true);
                return Fired::Message(MSG_UPDATE);
            }
            buf.truncate(start);
            // All routes are sent, perhaps there is an end mark after them.
            self.channels[i].pending = ChanPending::empty();
            match self.channels[i].feed_state {
                FeedState::Loaded => {
                    self.channels[i].feed_state = FeedState::None;
                    trace!(core, self.id, D_PACKETS, "Sending END-OF-RIB");
                    put_header(buf, MSG_UPDATE);
                    create_end_mark(self.channels[i].afi, buf);
                    return Fired::Message(MSG_UPDATE);
                }
                FeedState::Refreshed => {
                    self.channels[i].feed_state = FeedState::None;
                    return self.refresh_message(core, i, buf, RR_END);
                }
                _ => {}
            }
        }
        Fired::Nothing
    }
    fn refresh_message(&self, core: &Core, channel: usize, buf: &mut Vec<u8>, subtype: u8) -> Fired {
        let what = match subtype {
            RR_BEGIN => "BEGIN-OF-RR",
            RR_END => "END-OF-RR",
            _ => "ROUTE-REFRESH",
        };
        trace!(core, self.id, D_PACKETS, "Sending {what}");
        put_header(buf, MSG_ROUTE_REFRESH);
        buf.extend(self.channels[channel].afi.to_bytes4(subtype));
        Fired::Message(MSG_ROUTE_REFRESH)
    }
    /// There may be many of them, so the number of messages is limited.
    fn trace_update(&mut self, core: &Core, is_sent: bool) {
        let p = &core.protos[self.id];
        if p.debug & D_PACKETS != 0 {
            let what = if is_sent { "Sending" } else { "Got" };
            let args = format_args!("{}: {what} UPDATE", p.name);
            log_rl_msg(&mut self.update_traces[usize::from(is_sent)], Level::Trace, args);
        }
    }
    /// Channels take turns, but not after every message
    /// (`bgp_get_channel_to_send`).
    fn channel_to_send(&mut self, side: Side) -> Option<usize> {
        let waits = |i: &usize| self.channels.get(*i).is_some_and(|c| !c.pending.is_empty());
        let (last, count) = (self.conns[side].last_channel, self.conns[side].last_channel_count);
        if count < TX_MAX_CHANNEL && waits(&last) {
            self.conns[side].last_channel_count += 1;
            return Some(last);
        }
        let n = self.channels.len();
        let next = (last + 1..=last + n).map(|i| i % n).find(waits)?;
        (self.conns[side].last_channel, self.conns[side].last_channel_count) = (next, 1);
        Some(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(buf: &mut Vec<u8>, ty: u8, body: &[u8]) {
        let start = buf.len();
        put_header(buf, ty);
        buf.extend(body);
        finish_message(buf, start);
    }

    #[test]
    fn framing() {
        let mut buf = vec![7];
        message(&mut buf, MSG_NOTIFICATION, &[6, 2]);
        assert_eq!(buf.len(), 1 + 21);
        assert_eq!(buf[1..17], [0xff; 16]);
        assert_eq!(buf[17..], [0, 21, 3, 6, 2]);
    }

    #[test]
    fn errors_of_the_state_machine() {
        let subcode = |s| state_error(s, MSG_UPDATE).subcode;
        assert_eq!(subcode(ConnState::Active), 0);
        assert_eq!(subcode(ConnState::OpenSent), 1);
        assert_eq!(subcode(ConnState::OpenConfirm), 2);
        assert_eq!(subcode(ConnState::Established), 3);
    }
}
