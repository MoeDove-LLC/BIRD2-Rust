//! States of the connection to a cache, timers and processing of received PDUs.

use crate::config::{check_expire, check_refresh, check_retry, RpkiConfig};
use crate::packet::{self, code, error_name, ErrorReport, Fault, Header, Intervals, Pdu, Repair};
use crate::records::{Address, Aspa, Queue, Records, Roa};
use crate::transport::Connection;
use crate::{Rpki, TYPES};
use bird_core::log::{log_rl_msg, Level};
use bird_core::prelude::*;
use bird_lib::Btime;
use std::collections::{HashSet, VecDeque};

/// `enum rpki_cache_state`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Connecting,
    /// All data are known, waiting for changes.
    Established,
    /// All data are going to be requested again.
    Reset,
    /// A query was sent.
    SyncStart,
    /// The cache is sending data.
    SyncRunning,
    /// Close the connection and open another one.
    FastReconnect,
    /// The cache has answered by Cache Reset.
    NoIncrement,
    NoData,
    Fatal,
    Transport,
    Down,
}

impl State {
    /// `rpki_cache_state_to_str`
    pub fn name(self) -> &'static str {
        match self {
            State::Connecting => "Connecting",
            State::Established => "Established",
            State::Reset => "Resetting",
            State::SyncStart => "Sync-Start",
            State::SyncRunning => "Sync-Running",
            State::FastReconnect => "Fast-Reconnect",
            State::NoIncrement => "No-Increment-Update-Available",
            State::NoData => "Cache-Error-No-Data-Available",
            State::Fatal => "Fatal-Protocol-Error",
            State::Transport => "Transport-Error",
            State::Down => "Down",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Query {
    Serial,
    Reset,
}

/// Contents of End of Data
pub struct End {
    serial: u32,
    intervals: Option<Intervals>,
}

/// About so many records are used together, then others have their turn.
const RECORDS_PER_RUN: usize = 4096;
/// A cache which sends nothing for this time during a synchronisation does not
/// work.
const ACTIVITY_TIMEOUT: Btime = Btime::secs(10);
/// Octets waiting for a cache which does not read. More queries are not added to them:
/// a cache can ask for a query again and again by its notifications.
const UNREAD_MAX: usize = 1 << 16;
/// So many lengths of records are kept without a search for those which nobody needs.
const FEW_LENGTHS: usize = 4096;

impl Rpki {
    /// Change the state and do what belongs to the new one
    /// (`rpki_cache_change_state`).
    pub fn change_state(&mut self, core: &mut Core, new: State) {
        let old = std::mem::replace(&mut self.state, new);
        if old == new {
            return;
        }
        trace!(core, self.id, D_EVENTS, "Changing from {} to {} state", old.name(), new.name());
        match new {
            State::Connecting => self.open_connection(core),
            State::Established => {
                self.start_timer(core, self.refresh_timer, self.intervals.refresh);
                core.timer_stop(self.retry_timer);
            }
            State::Reset => {
                self.session = None;
                self.serial = 0;
                self.drop_records();
                self.change_state(core, State::SyncStart);
            }
            State::SyncStart if self.open_socket().is_some_and(|sk| core.sk_tx_pending(sk) > UNREAD_MAX) => {
                self.transport_failed(core, "Cache server does not read queries");
            }
            State::SyncStart => {
                self.start_timer(core, self.retry_timer, self.intervals.retry);
                self.last_activity = core.now();
                let (query, data) = match self.session {
                    Some(s) => (Query::Serial, packet::serial_query(self.version, s, self.serial)),
                    None => (Query::Reset, packet::reset_query(self.version)),
                };
                self.query = query;
                (self.notified, self.reset_pending) = (None, false);
                self.send(core, &data);
            }
            State::SyncRunning => {
                // The cache may have started on its own.
                if !core.timer_active(self.retry_timer) {
                    self.start_timer(core, self.retry_timer, self.intervals.retry);
                }
            }
            State::NoIncrement => {
                // A cache with this answer to Reset Query would be asked for ever.
                if self.query == Query::Serial && self.server != 0 {
                    // All data may come from a better server as well.
                    self.server = 0;
                    self.change_state(core, State::FastReconnect);
                } else if old == State::Established || self.query == Query::Serial {
                    self.change_state(core, State::Reset);
                } else {
                    self.flush_old_session(core);
                    self.start_timer(core, self.retry_timer, self.intervals.retry);
                }
            }
            State::NoData if self.config().servers().count() > 1 => self.leave_server(core),
            State::NoData => {
                self.flush_old_session(core);
                self.start_timer(core, self.retry_timer, self.intervals.retry);
            }
            State::Fatal | State::Transport => self.leave_server(core),
            State::FastReconnect => {
                self.close_connection(core);
                self.change_state(core, State::Connecting);
            }
            State::Down => {}
        }
    }
    /// The current server does not work. Try the next one at once, or the first one
    /// after some time.
    fn leave_server(&mut self, core: &mut Core) {
        self.close_connection(core);
        (self.next_version, self.unanswered) = (None, None);
        self.server += 1;
        if self.server < self.config().servers().count() {
            self.change_state(core, State::Connecting);
        } else {
            self.server = 0;
            self.start_timer(core, self.retry_timer, self.intervals.retry);
        }
    }
    /// Forget everything about the connection, but not received routes
    /// (`rpki_close_connection`).
    fn close_connection(&mut self, core: &mut Core) {
        trace!(core, self.id, D_EVENTS, "Closing a connection");
        self.close_socket(core);
        if self.end.is_some() {
            // All records are here, and some of them are used already.
            while !self.use_part(core) {}
            self.end_refresh(core);
            self.last_update = Some(core.now());
            self.schedule_expire(core);
        }
        self.drop_records();
        self.flush_old_session(core);
        self.session = None;
        self.reset_pending = false;
        core.timer_stop(self.refresh_timer);
        if core.protos[self.id].state == PState::Up {
            core.proto_notify_state(self.id, PState::Start);
        }
        // Routes from an unfinished first synchronisation must not stay for ever.
        if self.has_routes && !core.timer_active(self.expire_timer) {
            self.start_timer(core, self.expire_timer, self.intervals.expire);
        }
    }
    /// Remove all routes from the current server. Those of another one are used until there is
    /// something better (RFC 8210 10).
    fn flush(&mut self, core: &mut Core) {
        self.is_session_over = false;
        if !self.is_origin {
            return;
        }
        self.is_refreshing = false;
        if std::mem::take(&mut self.has_routes) {
            let name = &core.protos[self.id].name;
            let text = format_args!("{name}: Records of the last session of the cache are removed");
            log_rl_msg(&mut self.limit_log, Level::Warn, text);
            self.for_channels(core, Core::rt_refresh_begin);
            self.for_channels(core, Core::rt_refresh_end);
        }
        self.last_update = None;
        core.timer_stop(self.expire_timer);
    }
    /// Data of a session which is over are used just until the new ones come.
    fn flush_old_session(&mut self, core: &mut Core) {
        if self.is_session_over {
            self.flush(core);
        }
    }
    /// Connect again after an error which another connection can repair. When that happens too
    /// often, it has to wait for the retry interval.
    fn start_again(&mut self, core: &mut Core) {
        let (now, interval) = (core.now(), Btime::secs(self.intervals.retry.into()));
        let is_repeated = self.last_restart.replace(now).is_some_and(|t| now - t < interval);
        self.change_state(core, if is_repeated { State::Fatal } else { State::FastReconnect });
    }
    /// The transport is ready (`rpki_connected_hook`).
    pub fn connected(&mut self, core: &mut Core) {
        trace!(core, self.id, D_EVENTS, "Connected");
        core.proto_notify_state(self.id, PState::Up);
        let version = self.next_version.take();
        self.is_lowered &= version.is_some();
        self.version = version.unwrap_or(self.config().max_version);
        self.is_negotiated = false;
        self.change_state(core, State::SyncStart);
    }
    pub fn transport_failed(&mut self, core: &mut Core, reason: &str) {
        self.last_error = Some(reason.into());
        self.change_state(core, State::Transport);
    }
    /// The cache has closed an open connection. Some caches do just that when they do not
    /// know the version of the first query, or their Error Report gets lost in it. The
    /// cache could also have ended by chance, so a lower version is used only after
    /// the second time.
    pub fn connection_lost(&mut self, core: &mut Core, reason: &str) {
        let version = self.version;
        let is_unanswered = self.state == State::SyncStart && !self.is_negotiated;
        if !is_unanswered || version <= self.config().min_version {
            return self.transport_failed(core, reason);
        }
        let is_repeated = self.unanswered.replace(version) == Some(version);
        let next = version - u8::from(is_repeated);
        self.is_lowered |= is_repeated;
        trace!(core, self.id, D_EVENTS, "No answer to protocol version {version}, trying version {next}");
        self.last_error = Some(reason.into());
        self.next_version = Some(next);
        self.change_state(core, State::FastReconnect);
    }

    /// Get all data once more, because of changes in the configuration.
    pub fn request_all(&mut self, core: &mut Core) {
        match self.state {
            State::Established => self.change_state(core, State::Reset),
            State::SyncStart if self.query == Query::Reset => {}
            State::SyncStart | State::SyncRunning => self.reset_pending = true,
            // Everything will be requested when the connection works.
            _ => {}
        }
    }

    /// Would a higher version tell anything more? Version 1 adds intervals and version 2
    /// ASPA records.
    fn has_use_of_newer(&self) -> bool {
        self.version == 0 || self.channel(NetType::Aspa).is_some()
    }

    fn send(&mut self, core: &mut Core, data: &[u8]) {
        if core.protos[self.id].debug & D_PACKETS != 0 {
            if let Ok(p) = packet::decode(data) {
                trace!(core, self.id, D_PACKETS, "Sending {} packet {p}", p.name());
            }
        }
        // An error is reported by the hook of the socket.
        if let Some(sk) = self.open_socket() {
            core.sk_send(sk, data);
        }
    }

    // Timers

    fn start_timer(&self, core: &mut Core, timer: TimerId, seconds: u32) {
        core.timer_start(timer, Btime::secs(seconds.into()));
    }
    /// When data of the last synchronisation expire.
    fn schedule_expire(&self, core: &mut Core) {
        let Some(t) = self.last_update else { return };
        let when = t + Btime::secs(self.intervals.expire.into());
        core.timer_set(self.expire_timer, when.max(core.now() + Btime::secs(1)));
    }
    /// Use changed intervals for running timers.
    pub fn reschedule_timers(&mut self, core: &mut Core) {
        if core.timer_active(self.expire_timer) {
            self.schedule_expire(core);
        }
        let i = self.intervals;
        match self.state {
            State::Established => self.start_timer(core, self.refresh_timer, i.refresh),
            State::Connecting => {}
            _ => self.start_timer(core, self.retry_timer, i.retry),
        }
    }
    /// The cache is silent for too long (`rpki_sync_is_stuck`).
    fn is_stuck(&self, core: &Core, interval: u32) -> bool {
        let limit = ACTIVITY_TIMEOUT.min(Btime::secs(interval.into()));
        core.now() - self.last_activity >= limit && !self.open_socket().is_some_and(|sk| core.sk_rx_ready(sk))
    }

    pub fn refresh_hook(&mut self, core: &mut Core) {
        let interval = self.intervals.refresh;
        match self.state {
            State::Established if self.server != 0 => {
                trace!(core, self.id, D_EVENTS, "Trying the preferred cache server again");
                self.server = 0;
                self.change_state(core, State::FastReconnect);
            }
            State::Established if self.is_lowered && self.has_use_of_newer() => {
                trace!(core, self.id, D_EVENTS, "Trying a higher protocol version again");
                self.change_state(core, State::FastReconnect);
            }
            State::Established => {
                self.change_state(core, State::SyncStart);
                self.start_timer(core, self.refresh_timer, interval);
            }
            State::SyncStart | State::SyncRunning => {
                if self.is_stuck(core, interval) {
                    trace!(
                        core,
                        self.id,
                        D_EVENTS,
                        "Sync takes more time than refresh interval {interval}s, resetting connection"
                    );
                    self.transport_failed(core, "Cache server does not respond");
                } else {
                    self.start_timer(core, self.refresh_timer, interval);
                }
            }
            _ => {}
        }
    }

    pub fn retry_hook(&mut self, core: &mut Core) {
        let is_stuck = match self.state {
            // The resolver has limits of its own, another attempt would not be quicker.
            State::Connecting => !matches!(self.conn, Connection::Resolving(_)),
            State::SyncStart | State::SyncRunning => self.is_stuck(core, self.intervals.retry),
            // The connection was closed when there are other servers to be asked.
            State::NoIncrement | State::NoData if self.open_socket().is_some() => {
                return self.change_state(core, State::Reset);
            }
            State::NoIncrement | State::NoData | State::Fatal | State::Transport => {
                return self.change_state(core, State::Connecting);
            }
            State::Established | State::Reset | State::FastReconnect | State::Down => return,
        };
        if !is_stuck {
            return self.start_timer(core, self.retry_timer, self.intervals.retry);
        }
        let is_connecting = self.state == State::Connecting;
        let limit = if is_connecting { self.connect_time } else { self.intervals.retry };
        trace!(
            core,
            self.id,
            D_EVENTS,
            "Sync takes more time than retry interval {limit}s, resetting connection."
        );
        if is_connecting {
            self.close_socket(core);
            self.connect_next(core, "Connection timed out");
        } else {
            self.transport_failed(core, "Cache server does not respond");
        }
    }

    pub fn expire_hook(&mut self, core: &mut Core) {
        let is_valid = |t: Btime| core.now() - t < Btime::secs(self.intervals.expire.into());
        if self.last_update.is_some_and(is_valid) {
            return self.schedule_expire(core);
        }
        trace!(core, self.id, D_EVENTS, "All ROAs expired");
        // A restart removes all routes.
        self.close_socket(core);
        self.state = State::Down;
        core.proto_notify_state(self.id, PState::Down);
    }

    // Received data

    /// Process complete PDUs and return their length (`rpki_rx_hook`).
    pub fn received(&mut self, core: &mut Core, sk: SockId, data: &[u8]) -> usize {
        if self.is_using {
            let was_refreshing = self.is_refreshing;
            self.use_records(core);
            if self.is_using || was_refreshing {
                core.sk_rx_later(sk);
                return 0;
            }
        }
        let mut pos = 0;
        // Any PDU may close the connection.
        while self.open_socket() == Some(sk) {
            let rest = &data[pos..];
            let Some(head) = Header::read(rest) else { break };
            if !head.is_length_valid() {
                let len = head.len;
                let name = &core.protos[self.id].name;
                log_warn!("{name}: Received invalid packet length {len}, closing the connection");
                let fault = Fault::corrupt(format!("Received invalid packet length {len}"));
                self.report(core, &fault, &rest[..packet::HEADER_LEN]);
                break;
            }
            let Some(pdu) = rest.get(..head.len as usize) else { break };
            pos += pdu.len();
            if let Err(fault) = self.process(core, head, pdu) {
                self.report(core, &fault, pdu);
            }
            // The begin and the end of a new version of all data mean a walk through the table.
            // Others have their turn after each one, as a cache may send many of them at once,
            // and after each part of the records.
            if self.is_using {
                core.sk_rx_later(sk);
                break;
            }
        }
        pos
    }

    /// Tell the cache about an error and close the connection.
    fn report(&mut self, core: &mut Core, fault: &Fault, pdu: &[u8]) {
        let pdu = fault.pdu.as_deref().unwrap_or(pdu);
        // Errors in error reports are not reported.
        if !Header::read(pdu).is_some_and(|h| h.is_error()) {
            self.send(core, &packet::error_report(self.version, fault, pdu));
        }
        self.last_error = Some(format!("{}: {}", error_name(fault.code), fault.text));
        // Data are kept after most errors, until they expire.
        if fault.repair == Repair::Flush {
            self.flush(core);
        }
        match fault.repair {
            Repair::Wait => self.change_state(core, State::Fatal),
            Repair::Restart | Repair::Flush => self.start_again(core),
        }
    }

    /// Process one PDU (`rpki_rx_packet`).
    fn process(&mut self, core: &mut Core, head: Header, data: &[u8]) -> Result<(), Fault> {
        self.check_version(core, head)?;
        let pdu = packet::decode(data)?;
        if core.protos[self.id].debug & D_PACKETS != 0 {
            trace!(core, self.id, D_PACKETS, "Received {} packet {pdu}", pdu.name());
        }
        if !head.is_notify() {
            self.last_activity = core.now();
        }
        match pdu {
            Pdu::SerialQuery { .. } | Pdu::ResetQuery => {
                let (name, pdu) = (&core.protos[self.id].name, pdu.name());
                let text = format_args!("{name}: Received a {pdu} packet that is destined for cache server");
                log_rl_msg(&mut self.limit_log, Level::Warn, text);
            }
            Pdu::SerialNotify { session, serial } => self.serial_notify(core, session, serial),
            Pdu::CacheResponse { session } => self.cache_response(core, session)?,
            Pdu::Prefix { announce, net } => self.prefix(core, announce, net)?,
            Pdu::Aspa { announce, customer, providers } => self.aspa(core, announce, customer, providers)?,
            Pdu::EndOfData { session, serial, intervals } => {
                self.end_of_data(core, session, serial, intervals)?;
            }
            Pdu::CacheReset => self.change_state(core, State::NoIncrement),
            Pdu::Error(e) => self.error(core, head.version, &e),
            // There is no table for keys. They were checked at least.
            Pdu::RouterKey { .. } => {}
        }
        Ok(())
    }

    /// The first PDU of a connection may lower the version, all others have to use
    /// the same one.
    fn check_version(&mut self, core: &Core, head: Header) -> Result<(), Fault> {
        let (own, their) = (self.version, head.version);
        // An error report tells the version supported by the cache. Notifications
        // sent before the version is settled are ignored.
        if head.is_error() || (head.is_notify() && !self.is_negotiated) {
            return Ok(());
        }
        if own != their {
            if self.is_negotiated {
                let text = "PDU with unexpected Protocol version received";
                return Err(Fault::new(code::UNEXPECTED_VERSION, text));
            }
            if their > own || their < self.config().min_version {
                let text = "PDU with unsupported Protocol version received";
                return Err(Fault::new(code::UNSUPPORTED_VERSION, text));
            }
            let server = self.server_name();
            trace!(core, self.id, D_EVENTS, "Downgrade session to {server} from {own} to {their} version");
            self.version = their;
        }
        (self.is_negotiated, self.unanswered) = (true, None);
        Ok(())
    }

    fn serial_notify(&mut self, core: &mut Core, session: u16, serial: u32) {
        let Some(own) = self.session else {
            trace!(core, self.id, D_PACKETS, "Ignore a Serial Notify packet during initial start-up period");
            return;
        };
        if session != own {
            // The cache has started again with other data. Its session changes by the answer to
            // Reset Query (RFC 8210 5.5), so there is no time without any data.
            trace!(core, self.id, D_EVENTS, "Session of the cache changed from {own} to {session}");
            self.is_session_over = true;
            self.request_all(core);
        } else if self.state != State::Established {
            // The answer to the present query may be older.
            self.notified = Some(serial);
        } else if packet::is_newer(serial, self.serial) {
            self.change_state(core, State::SyncStart);
        }
    }

    fn cache_response(&mut self, core: &mut Core, session: u16) -> Result<(), Fault> {
        if self.session.is_some_and(|s| s != session) {
            return Err(Fault::other_session(format!("Wrong session_id {session} in Cache Response PDU")));
        }
        if self.session.is_none() {
            self.is_complete = true;
            self.session = Some(session);
        }
        self.change_state(core, State::SyncRunning);
        Ok(())
    }
    fn for_channels(&self, core: &mut Core, f: fn(&mut Core, TableId, ChannelId)) {
        for ch in self.channels.into_iter().flatten() {
            f(core, core.channels[ch].table, ch);
        }
    }

    fn end_of_data(
        &mut self,
        core: &mut Core,
        session: u16,
        serial: u32,
        intervals: Option<Intervals>,
    ) -> Result<(), Fault> {
        match self.session {
            Some(own) if own != session => {
                let text = format!("Received Session ID {session}, but expected {own}");
                return Err(Fault::other_session(text));
            }
            None => return Err(Fault::corrupt("Received End of Data packet without Cache Response")),
            _ => {}
        }
        self.end = Some(End { serial, intervals });
        self.begin_use(core);
        // It does not matter whether changes are right when all data are requested anyway.
        if self.is_complete || self.reset_pending {
            return Ok(());
        }
        self.check_changes(core).inspect_err(|_| self.drop_records())
    }
    /// All data are in the table.
    fn finish(&mut self, core: &mut Core, end: End) {
        let serial = end.serial;
        if let Some(i) = end.intervals {
            self.set_intervals(core, i);
        }
        self.end_refresh(core);
        self.is_session_over &= !self.is_complete || self.reset_pending;
        (self.is_complete, self.has_begun) = (false, false);
        self.log_wrong_records(core);
        self.last_update = Some(core.now());
        self.last_error = None;
        self.serial = serial;
        self.schedule_expire(core);
        self.change_state(core, State::Established);

        if std::mem::take(&mut self.reset_pending) {
            self.change_state(core, State::Reset);
        } else if self.notified.take().is_some_and(|n| packet::is_newer(n, serial)) {
            self.change_state(core, State::SyncStart);
        }
    }
    /// Accept intervals from the cache, except for those which have to be kept.
    fn set_intervals(&mut self, core: &Core, new: Intervals) {
        let keep = self.config().keep;
        let name = &core.protos[self.id].name;
        let limit = &mut self.limit_log;
        let mut set = |own: &mut u32, keep: bool, check: fn(u32) -> Result<u32, &'static str>, new: u32| {
            if !keep {
                match check(new) {
                    Ok(v) => *own = v,
                    Err(e) => {
                        log_rl_msg(limit, Level::Warn, format_args!("{name}: {e}, received {new} seconds"))
                    }
                }
            }
            if keep {
                "keeps "
            } else {
                ""
            }
        };
        let i = &mut self.intervals;
        let refresh = set(&mut i.refresh, keep.refresh, check_refresh, new.refresh);
        let retry = set(&mut i.retry, keep.retry, check_retry, new.retry);
        let expire = set(&mut i.expire, keep.expire, check_expire, new.expire);
        trace!(
            core,
            self.id,
            D_EVENTS,
            "New interval values: refresh: {refresh}{}s, retry: {retry}{}s, expire: {expire}{}s",
            i.refresh,
            i.retry,
            i.expire
        );
    }

    /// `rpki_handle_error_pdu`
    fn error(&mut self, core: &mut Core, version: u8, e: &ErrorReport<'_>) {
        const LAST_KNOWN: u16 = 11;
        self.last_error = Some(format!("Received {e}"));
        match e.code {
            code::NO_DATA => return self.change_state(core, State::NoData),
            // The only thing which can be wrong in our query is the session (RFC 8210 5.1).
            code::CORRUPT_DATA if self.state == State::SyncStart && self.query == Query::Serial => {
                self.flush(core);
                return self.start_again(core);
            }
            code::UNSUPPORTED_VERSION => {
                trace!(core, self.id, D_PACKETS, "Client uses unsupported protocol version");
                let own = self.version;
                if version < own && version >= self.config().min_version {
                    trace!(
                        core,
                        self.id,
                        D_EVENTS,
                        "Downgrading from protocol version {own} to version {version}"
                    );
                    self.next_version = Some(version);
                    return self.change_state(core, State::FastReconnect);
                }
                trace!(
                    core,
                    self.id,
                    D_PACKETS,
                    "Got UNSUPPORTED_PROTOCOL_VER error PDU with invalid values, current version: {own}, PDU version: {version}"
                );
            }
            c if c > LAST_KNOWN => {
                trace!(core, self.id, D_PACKETS, "Error unknown, server sent unsupported error code {c}");
            }
            _ => {}
        }
        self.change_state(core, State::Fatal);
    }

    // Routes

    /// `rpki_handle_prefix_pdu`
    fn prefix(&mut self, core: &mut Core, announce: bool, mut net: NetAddr) -> Result<(), Fault> {
        let (ty, NetAddr::Roa4 { pxlen, max_pxlen, .. } | NetAddr::Roa6 { pxlen, max_pxlen, .. }) =
            (net.net_type(), &mut net)
        else {
            return Ok(());
        };
        let limit = if ty == NetType::Roa4 { 32 } else { 128 };
        if *pxlen > *max_pxlen || *max_pxlen > limit {
            let name = &core.protos[self.id].name;
            log_warn!("{name}: Received corrupt packet from RPKI cache server: invalid pxlen or max_pxlen");
            return Err(Fault::corrupt("Corrupted PDU: invalid pxlen or max_pxlen"));
        }
        if self.channel(ty).is_none() {
            trace!(core, self.id, D_ROUTES, "Skip {net}, missing {} channel", ty.label());
            return Ok(());
        }
        self.records.add_roa(&net, announce);
        self.limit_records(core);
        Ok(())
    }
    /// Put a ROA to the table or remove it.
    fn use_roa(&mut self, core: &mut Core, mut net: NetAddr, announce: bool) {
        let Some(ch) = self.channel(net.net_type()) else { return };
        // One route may stand for several records then.
        if self.config().ignore_max_length {
            let own_length;
            (net, own_length) = without_length(net);
            if self.lengths.len() >= (2 * self.kept_lengths).max(FEW_LENGTHS) {
                self.forget_lengths(core, ch);
            }
            if !self.update_lengths(&net, own_length, announce) {
                return;
            }
        }
        let attrs = announce.then(|| self.roa_attrs(core, ch));
        self.update(core, ch, &net, attrs);
    }
    fn roa_attrs(&mut self, core: &mut Core, ch: ChannelId) -> Rc<Rta> {
        let preference = core.channels[ch].preference;
        match &self.roa_attrs {
            Some(a) if a.pref == preference => a.clone(),
            _ => {
                let a = core.rta_lookup(attributes(preference).into());
                self.roa_attrs = Some(a.clone());
                a
            }
        }
    }
    /// Account a ROA with an ignored maximum length. Returns whether the route has to
    /// be updated.
    fn update_lengths(&mut self, net: &NetAddr, length: u8, announce: bool) -> bool {
        if announce {
            let lengths = self.lengths.entry(net.clone()).or_default();
            if !lengths.contains(&length) {
                lengths.push(length);
            }
            return lengths.len() == 1;
        }
        let Some(lengths) = self.lengths.get_mut(net) else { return true };
        lengths.retain(|l| *l != length);
        let is_empty = lengths.is_empty();
        if is_empty {
            self.lengths.remove(net);
        }
        is_empty
    }

    /// For tests: number of networks with known lengths.
    pub fn count_lengths(&self) -> usize {
        self.lengths.len()
    }
    /// Forget lengths of records without a route. The import filter or a limit has refused it
    /// and protects the memory, however many records come. Doing so whenever their number has
    /// doubled costs little for each of them.
    fn forget_lengths(&mut self, core: &mut Core, ch: ChannelId) {
        core.rte_updates_done();
        let of_family = core.channels[ch].net_type;
        self.lengths.retain(|n, _| n.net_type() != of_family || has_route(core, ch, n));
        self.lengths.shrink_to(2 * self.lengths.len());
        self.kept_lengths = self.lengths.len();
    }

    /// `rpki_handle_aspa_pdu`
    fn aspa(
        &mut self,
        core: &mut Core,
        announce: bool,
        customer: u32,
        providers: &[u8],
    ) -> Result<(), Fault> {
        if announce && providers.is_empty() {
            return Err(Fault::new(code::ASPA_PROVIDERS, "Received ASPA packet without providers"));
        }
        // AS 0 says that there is no provider.
        if announce && providers.len() > 4 && providers.chunks_exact(4).any(|p| p == [0; 4]) {
            return Err(Fault::new(code::ASPA_PROVIDERS, "Received ASPA packet with AS 0 among providers"));
        }
        if self.channel(NetType::Aspa).is_none() {
            trace!(core, self.id, D_ROUTES, "Skip AS{customer}, missing aspa channel");
            return Ok(());
        }
        self.records.add_aspa(customer, if announce { providers } else { &[] });
        self.limit_records(core);
        Ok(())
    }
    fn use_aspa(&mut self, core: &mut Core, (customer, providers): Aspa) {
        let Some(ch) = self.channel(NetType::Aspa) else { return };
        let attrs = (!providers.is_empty()).then(|| {
            let mut a = attributes(core.channels[ch].preference);
            a.eattrs.set_data(EA_ASPA_PROVIDERS, 0, EaType::IntSet, &providers);
            a.into()
        });
        self.update(core, ch, &NetAddr::Aspa { asn: customer }, attrs);
    }

    // Records of a synchronisation

    /// Too many records do not wait for the end.
    fn limit_records(&mut self, core: &mut Core) {
        if self.records.is_full() {
            self.begin_use(core);
        }
    }
    fn begin_use(&mut self, core: &mut Core) {
        self.is_using = true;
        self.records.sort();
        if self.is_complete && !std::mem::replace(&mut self.has_begun, true) {
            (self.origin, self.is_origin) = (Some(self.current_server()), true);
            // What is not among all data has to be removed at the end.
            if self.has_routes {
                self.is_refreshing = true;
                self.for_channels(core, Core::rt_refresh_begin);
            }
            self.lengths.clear();
            self.kept_lengths = 0;
        }
    }
    /// Remove what is not among all data.
    fn end_refresh(&mut self, core: &mut Core) {
        if std::mem::take(&mut self.is_refreshing) {
            self.for_channels(core, Core::rt_refresh_end);
        }
    }
    /// Use some of the records. After all of them, finish the synchronisation.
    fn use_records(&mut self, core: &mut Core) {
        if !self.use_part(core) {
            return;
        }
        self.is_using = false;
        if let Some(end) = self.end.take() {
            self.finish(core, end);
        }
    }
    /// Returns whether all records are used.
    fn use_part(&mut self, core: &mut Core) -> bool {
        let mut r = std::mem::take(&mut self.records);
        let is_done = self.use_roas(core, &mut r.roa4)
            && self.use_roas(core, &mut r.roa6)
            && self.use_aspas(core, &mut r.aspa);
        if !is_done {
            self.records = r;
        }
        is_done
    }
    /// Returns whether there are no more of them.
    fn use_roas<A: Address>(&mut self, core: &mut Core, list: &mut Queue<A>) -> bool
    where
        NetAddr: From<Roa<A>>,
    {
        let mut count = 0;
        // Nobody sees a part of the records which decide about a route.
        while count < RECORDS_PER_RUN || list.is_joined() {
            let Some((net, same)) = list.take() else { return true };
            let mut last = None;
            for announce in same {
                // Every record is there just once, and none is withdrawn.
                if self.is_complete && last.unwrap_or(false) == announce {
                    self.wrong_records += 1;
                }
                last = Some(announce);
            }
            count += 1;
            self.use_roa(core, net, last.unwrap_or(false));
        }
        false
    }
    fn use_aspas(&mut self, core: &mut Core, list: &mut VecDeque<Aspa>) -> bool {
        for a in list.drain(..list.len().min(RECORDS_PER_RUN)) {
            self.use_aspa(core, a);
        }
        list.is_empty()
    }
    /// The present synchronisation has ended without End of Data.
    fn drop_records(&mut self) {
        self.records = Records::default();
        (self.is_complete, self.is_using, self.has_begun, self.end) = (false, false, false, None);
        self.wrong_records = 0;
    }

    /// Announcements of known records and withdrawals of unknown ones mean that the cache
    /// thinks of other data than ours. They have to be requested again then (RFC 8210 5.1, 12).
    fn check_changes(&self, core: &mut Core) -> Result<(), Fault> {
        core.rte_updates_done();
        self.check_roas(core, &self.records.roa4)?;
        self.check_roas(core, &self.records.roa6)?;
        let mut seen = HashSet::new();
        for (customer, providers) in &self.records.aspa {
            let net = NetAddr::Aspa { asn: *customer };
            // An announcement may replace the previous one.
            if seen.insert(*customer) && providers.is_empty() && self.is_known(core, &net) == Some(false) {
                return Err(Fault::record(self.version, &net, false));
            }
        }
        Ok(())
    }
    fn check_roas<A: Address>(&self, core: &Core, list: &Queue<A>) -> Result<(), Fault>
    where
        NetAddr: From<Roa<A>>,
    {
        for (net, same) in list.iter() {
            let mut is_known = self.is_known(core, &net);
            for announce in same {
                if is_known.replace(announce) == Some(announce) {
                    return Err(Fault::record(self.version, &net, announce));
                }
            }
        }
        Ok(())
    }
    /// `None` when nobody can tell, because the channel does not accept everything.
    fn is_known(&self, core: &Core, net: &NetAddr) -> Option<bool> {
        let ch = self.channel(net.net_type())?;
        let is_there = if self.config().ignore_max_length && net.net_type() != NetType::Aspa {
            let (key, length) = without_length(net.clone());
            self.lengths.get(&key).is_some_and(|l| l.contains(&length))
        } else {
            has_route(core, ch, net)
        };
        let c = &core.channels[ch];
        let accepts_all =
            c.stats.imp_updates_invalid == 0 && c.stats.imp_updates_filtered == 0 && !c.has_import_limit();
        (is_there || accepts_all).then_some(is_there)
    }
    /// The data are complete anyway, so nobody would be helped by a refusal of them.
    fn log_wrong_records(&mut self, core: &Core) {
        let count = std::mem::take(&mut self.wrong_records);
        if count > 0 {
            self.all_wrong_records += u64::from(count);
            let name = &core.protos[self.id].name;
            let what = "repeated or withdrawn records in a reply to Reset Query";
            let text = format_args!("{name}: Received {count} {what}");
            log_rl_msg(&mut self.limit_log, Level::Warn, text);
        }
    }

    fn channel(&self, ty: NetType) -> Option<ChannelId> {
        TYPES.iter().position(|t| *t == ty).and_then(|i| self.channels[i])
    }
    /// Announce a route with the given attributes or withdraw it.
    fn update(&mut self, core: &mut Core, ch: ChannelId, net: &NetAddr, attrs: Option<Rc<Rta>>) {
        let Some(src) = core.protos[self.id].main_source.clone() else { return };
        self.has_routes |= attrs.is_some();
        core.rte_update_later(ch, net.clone(), attrs.map(|a| Rte::new(a, &src)), src);
    }

    /// Description of the server in messages (`rpki_tr_ident`).
    fn server_name(&self) -> String {
        use crate::config::Transport;
        let c: &RpkiConfig = self.config();
        let s = self.current_server();
        match c.transport() {
            Transport::Ssh(ssh) => format!("{}@{}:{}", ssh.user, s.host, s.port),
            _ => format!("{}:{}", s.host, s.port),
        }
    }
}

/// Is a route from the channel in its table, except for one which is going to be removed?
fn has_route(core: &Core, ch: ChannelId, net: &NetAddr) -> bool {
    let routes = core.tables[core.channels[ch].table].fib.find(net).map(|n| &n.routes);
    let is_there = |r: &Rte| r.sender(core) == ch && !r.flags.contains(RteFlags::DISCARD);
    routes.is_some_and(|l| l.iter().any(is_there))
}
/// ROA with the greatest maximum length, and its own one
fn without_length(mut net: NetAddr) -> (NetAddr, u8) {
    let own = match &mut net {
        NetAddr::Roa4 { max_pxlen, .. } => std::mem::replace(max_pxlen, 32),
        NetAddr::Roa6 { max_pxlen, .. } => std::mem::replace(max_pxlen, 128),
        _ => 0,
    };
    (net, own)
}

/// Attributes of all routes, except for providers.
fn attributes(preference: u16) -> Rta {
    Rta { pref: preference, ..Rta::new(Rts::Rpki, Scope::Universe, Rtd::None) }
}
