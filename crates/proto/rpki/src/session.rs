//! States of the connection to a cache, timers and processing of received PDUs.

use crate::config::{check_expire, check_refresh, check_retry, RpkiConfig, Server};
use crate::packet::{self, code, error_name, ErrorReport, Fault, Header, Intervals, Pdu, Repair};
use crate::records::{Address, Aspa, Queue, Records, Roa};
use crate::transport::Connection;
use crate::{Rpki, TYPES};
use bird_core::log::{log_rl_msg, Level};
use bird_core::prelude::*;
use bird_lib::Btime;
use hashbrown::HashMap;
use std::collections::VecDeque;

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

pub(super) struct CacheTiming {
    pub(super) received: Btime,
    raw: Option<Intervals>,
    pub(super) effective: Intervals,
}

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
                self.schedule_refresh(core);
                core.timer_stop(self.retry_timer);
            }
            State::Reset => {
                self.session = None;
                self.serial = 0;
                self.drop_records(core);
                self.change_state(core, State::SyncStart);
            }
            State::SyncStart if self.open_socket().is_some_and(|sk| core.sk_tx_pending(sk) > UNREAD_MAX) => {
                self.transport_failed(core, "Cache server does not read queries");
            }
            State::SyncStart => {
                core.timer_stop(self.refresh_timer);
                // A retry can reuse the connection after No Data.
                self.failed.remove(&self.current_server());
                self.schedule_retry(core);
                self.last_activity = core.now();
                let (query, data) = match self.session {
                    Some(s) => (Query::Serial, packet::serial_query(self.version, s, self.serial)),
                    None => (Query::Reset, packet::reset_query(self.version)),
                };
                self.query = query;
                (self.notified, self.reset_pending) = (None, false);
                self.send(core, &data);
            }
            State::SyncRunning => {}
            State::NoIncrement => {
                self.drop_records(core);
                // A cache with this answer to Reset Query would be asked for ever.
                if self.query == Query::Serial && self.server != 0 {
                    // All data may come from a better server as well.
                    self.server = 0;
                    self.change_state(core, State::FastReconnect);
                } else if old == State::Established || self.query == Query::Serial {
                    self.change_state(core, State::Reset);
                } else {
                    self.query_failed(core);
                }
            }
            State::NoData if self.config().servers().count() > 1 => self.leave_server(core),
            State::NoData => {
                self.drop_records(core);
                self.query_failed(core);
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
        self.query_failed(core);
    }

    /// Closing the connection after a negative reply still belongs to the
    /// same attempt. Its Retry can outlive the published records.
    fn query_failed(&mut self, core: &mut Core) {
        core.timer_stop(self.retry_timer);
        self.prune_timing(core);
        let server = self.current_server();
        let failed = *self.failed.entry(server.clone()).or_insert(core.now());
        if self.open_socket().is_some() {
            core.timer_set(self.retry_timer, self.retry_at(&server, failed).0);
        } else {
            self.try_servers(core, self.server + 1);
        }
    }

    /// Try the next eligible server, or wait until the first retry is due.
    fn try_servers(&mut self, core: &mut Core, first: usize) {
        let ready =
            |s: &Server| self.failed.get(s).is_none_or(|&failed| self.retry_at(s, failed).0 <= core.now());
        let next = self.config().servers().enumerate().skip(first).find(|(_, s)| ready(s));
        if let Some((i, _)) = next {
            self.server = i;
            self.change_state(core, State::Connecting);
        } else {
            self.server = 0;
            if let Some((due, _)) = self.next_retry() {
                core.timer_set(self.retry_timer, due);
            } else {
                self.schedule_retry(core);
            }
        }
    }
    /// Forget everything about the connection, but not received routes
    /// (`rpki_close_connection`).
    fn close_connection(&mut self, core: &mut Core) {
        trace!(core, self.id, D_EVENTS, "Closing a connection");
        self.close_socket(core);
        if let Some(serial) = self.pending_serial.take() {
            // Already accepted, even if a new transport is configured during publication.
            while !self.use_part(core) {}
            self.finish(core, serial);
        }
        self.drop_records(core);
        self.session = None;
        self.reset_pending = false;
        core.timer_stop(self.refresh_timer);
        if core.protos[self.id].state == PState::Up {
            core.proto_notify_state(self.id, PState::Start);
        }
    }
    /// Preserve another server's snapshot until its replacement starts
    /// publication. Once mixed, a partial snapshot cannot be rolled back.
    fn flush(&mut self, core: &mut Core) {
        if self.is_origin || self.has_begun {
            self.withdraw_records(core);
        }
    }
    fn withdraw_records(&mut self, core: &mut Core) {
        self.is_refreshing = false;
        self.lengths.clear();
        self.kept_lengths = 0;
        if std::mem::take(&mut self.has_routes) {
            let name = &core.protos[self.id].name;
            let text = format_args!("{name}: Records of the last session of the cache are removed");
            log_rl_msg(&mut self.limit_log, Level::Warn, text);
            self.for_channels(core, withdraw_channel);
        }
        self.origin = None;
        self.is_origin = false;
        self.prune_timing(core);
        core.timer_stop(self.expire_timer);
    }
    /// Connect again after an error which another connection can repair. When that happens too
    /// often, it has to wait for the retry interval.
    fn start_again(&mut self, core: &mut Core) {
        let (now, interval) = (core.now(), Btime::secs(self.retry_interval().into()));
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

    pub(super) fn published(&self) -> Option<&CacheTiming> {
        self.timing.get(self.origin.as_ref()?)
    }

    /// Keep the published deadline even across a server address change.
    /// Inactive servers contribute only to retry scheduling.
    pub(super) fn prune_timing(&mut self, core: &Core) {
        let c = self.cf.spec::<RpkiConfig>();
        // Keep the interval of an outstanding query until it completes.
        let pending = (self.open_socket().is_some() && core.timer_active(self.retry_timer))
            .then(|| self.current_server());
        self.timing.retain(|server, t| {
            // A running retry uses the interval in force at failure.
            self.origin.as_ref() == Some(server)
                || pending.as_ref() == Some(server)
                || self.failed.contains_key(server)
                || (t.received + Btime::secs(t.effective.expire.into()) > core.now()
                    && c.servers().any(|s| s == *server))
        });
    }

    fn server_retry(&self, server: &Server, fallback: u32) -> u32 {
        self.timing.get(server).map_or(fallback, |t| t.effective.retry)
    }

    /// Each failed query starts its own countdown. In particular a backup
    /// that has never answered must not inherit the source's retry policy.
    fn retry_at(&self, server: &Server, failed: Btime) -> (Btime, u32) {
        let interval = self.server_retry(server, self.config().intervals.retry);
        (failed + Btime::secs(interval.into()), interval)
    }

    fn next_retry(&self) -> Option<(Btime, u32)> {
        if !matches!(self.state, State::NoData | State::Fatal | State::Transport)
            || self.open_socket().is_some()
        {
            return None;
        }
        self.failed.iter().map(|(s, &failed)| self.retry_at(s, failed)).min()
    }

    pub(super) fn retry_interval(&self) -> u32 {
        if let Some((_, interval)) = self.next_retry() {
            interval
        } else {
            self.server_retry(&self.current_server(), self.config().intervals.retry)
        }
    }

    fn schedule_retry(&mut self, core: &mut Core) {
        if !self.is_origin && !self.timing.is_empty() {
            // A new countdown cannot inherit an expired interval.
            core.timer_stop(self.retry_timer);
            self.prune_timing(core);
        }
        core.timer_start(self.retry_timer, Btime::secs(self.retry_interval().into()));
    }
    fn schedule_refresh(&self, core: &mut Core) {
        if let Some(t) = self.published() {
            core.timer_set(self.refresh_timer, t.received + Btime::secs(t.effective.refresh.into()));
        }
    }

    /// During the first large Reset from another cache, neither its early
    /// batches nor the previous snapshot can extend the other's lifetime.
    /// Return the deadline and the interval which determined it.
    pub(super) fn expiry(&self) -> (Btime, u32) {
        let deadline = |start: Btime, seconds: u32| (start + Btime::secs(seconds.into()), seconds);
        let provisional = deadline(self.response_started, self.config().intervals.expire);
        let Some(t) = self.published() else { return provisional };
        let current = deadline(t.received, t.effective.expire);
        if self.has_begun && !self.is_origin {
            current.min(provisional)
        } else {
            current
        }
    }

    /// Keep each active timer anchored to the same event. Retry has its own
    /// epoch (the query or failure), independent of the data's receipt time.
    pub(super) fn reconfigure_intervals(&mut self, core: &mut Core, old: &RpkiConfig, new: &RpkiConfig) {
        let (o, n) = (old.intervals, new.intervals);
        let previous_retry = self.server_retry(&self.current_server(), o.retry);
        let previous_refresh = self.published().map(|t| t.effective.refresh);
        self.prune_timing(core);
        let (a, b) = (old.keep, new.keep);
        // Removing a failed server can change the earliest deadline even
        // when the configured intervals are unchanged.
        if o == n && a == b && self.next_retry().is_none() {
            return;
        }
        let updated = |value, before: (u32, bool), after: (u32, bool), suggested: Option<u32>| {
            if before == after {
                value
            } else if before.1 && !after.1 {
                suggested.unwrap_or(after.0)
            } else {
                after.0
            }
        };
        for t in self.timing.values_mut() {
            let (previous, cache) = (t.effective, t.raw);
            let refresh = updated(
                previous.refresh,
                (o.refresh, a.refresh),
                (n.refresh, b.refresh),
                cache.and_then(|i| check_refresh(i.refresh).ok()),
            );
            let retry = updated(
                previous.retry,
                (o.retry, a.retry),
                (n.retry, b.retry),
                cache.and_then(|i| check_retry(i.retry).ok()),
            );
            let expire = updated(
                previous.expire,
                (o.expire, a.expire),
                (n.expire, b.expire),
                cache.and_then(|i| check_expire(i.expire).ok()),
            );
            let expire = cache.map_or(expire, |i| expire.min(i.expire));
            t.effective = Intervals { refresh, retry, expire };
        }
        self.prune_timing(core);
        if core.timer_active(self.expire_timer) {
            let deadline = core.timer_expires(self.expire_timer);
            let adjusted = self.expiry().0;
            if deadline.min(adjusted) <= core.now() {
                self.expire_hook(core);
                if self.state == State::Down {
                    return;
                }
            } else if adjusted != deadline {
                core.timer_set(self.expire_timer, adjusted);
            }
        }
        if self.state == State::Established
            && self.published().map(|t| t.effective.refresh) != previous_refresh
        {
            self.schedule_refresh(core);
        }
        if let Some((due, _)) = self.next_retry() {
            return core.timer_set(self.retry_timer, due);
        }
        if self.retry_interval() != previous_retry
            && self.state != State::Connecting
            && core.timer_active(self.retry_timer)
        {
            let delta = Btime::secs(i64::from(self.retry_interval()) - i64::from(previous_retry));
            core.timer_set(self.retry_timer, core.timer_expires(self.retry_timer) + delta);
        }
    }
    /// The cache is silent for too long (`rpki_sync_is_stuck`).
    fn is_stuck(&self, core: &Core, interval: u32) -> bool {
        let limit = ACTIVITY_TIMEOUT.min(Btime::secs(interval.into()));
        core.now() - self.last_activity >= limit && !self.open_socket().is_some_and(|sk| core.sk_rx_ready(sk))
    }

    pub fn refresh_hook(&mut self, core: &mut Core) {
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
            State::Established => self.change_state(core, State::SyncStart),
            _ => {}
        }
    }

    pub fn retry_hook(&mut self, core: &mut Core) {
        let is_stuck = match self.state {
            // The resolver has limits of its own, another attempt would not be quicker.
            State::Connecting => !matches!(self.conn, Connection::Resolving(_)),
            State::SyncStart | State::SyncRunning => self.is_stuck(core, self.retry_interval()),
            // The connection was closed when there are other servers to be asked.
            State::NoIncrement | State::NoData if self.open_socket().is_some() => {
                return self.change_state(core, State::Reset);
            }
            State::NoIncrement | State::NoData | State::Fatal | State::Transport => {
                return self.try_servers(core, 0);
            }
            State::Established | State::Reset | State::FastReconnect | State::Down => return,
        };
        if !is_stuck {
            return self.schedule_retry(core);
        }
        let is_connecting = self.state == State::Connecting;
        let limit = if is_connecting { self.connect_time } else { self.retry_interval() };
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
        trace!(core, self.id, D_EVENTS, "All ROAs expired");
        // Expiry invalidates the published data, even when the last attempt
        // was at another server. A failed query still has its own deadline.
        if matches!(self.state, State::NoIncrement | State::NoData | State::Fatal | State::Transport) {
            return self.withdraw_records(core);
        }
        // A restart also aborts any transfer or publication in progress.
        self.stop_session(core);
        core.proto_notify_state(self.id, PState::Down);
    }

    /// Both expiry and administrative shutdown retire this source before
    /// the channel flush removes its records in the background.
    pub(super) fn stop_session(&mut self, core: &mut Core) {
        self.close_socket(core);
        self.for_channels(core, Core::rt_expire_authorizations);
        self.state = State::Down;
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
                break;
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
        if fault.repair == Repair::Flush || (self.version == 2 && code::fatal_v2(fault.code)) {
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
        if let Pdu::Prefix { announce, .. } | Pdu::Aspa { announce, .. } | Pdu::RouterKey { announce, .. } =
            &pdu
        {
            if self.state != State::SyncRunning {
                return Err(Fault::corrupt("Received data without Cache Response"));
            }
            if self.is_complete && !announce {
                if self.version == 2 {
                    return Err(Fault::corrupt("Withdrawal in response to Reset Query"));
                }
                self.wrong_records = self.wrong_records.saturating_add(1);
                return Ok(());
            }
        }
        match pdu {
            Pdu::SerialQuery { .. } | Pdu::ResetQuery => {
                let (name, pdu) = (&core.protos[self.id].name, pdu.name());
                let text = format_args!("{name}: Received a {pdu} packet that is destined for cache server");
                log_rl_msg(&mut self.limit_log, Level::Warn, text);
            }
            Pdu::SerialNotify { session, serial } => self.serial_notify(core, session, serial)?,
            Pdu::CacheResponse { session } => self.cache_response(core, session)?,
            Pdu::Prefix { announce, net } => self.prefix(core, announce, net)?,
            Pdu::Aspa { customer, providers, .. } => self.aspa(core, customer, providers)?,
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
        if !self.is_negotiated && (head.is_error() || head.is_notify()) {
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

    fn serial_notify(&mut self, core: &mut Core, session: u16, serial: u32) -> Result<(), Fault> {
        let Some(own) = self.session else {
            trace!(core, self.id, D_PACKETS, "Ignore a Serial Notify packet during initial start-up period");
            return Ok(());
        };
        if session != own {
            return Err(Fault::other_session(format!("Received Session ID {session}, but expected {own}")));
        } else if self.state != State::Established {
            // The answer to the present query may be older.
            self.notified = Some(serial);
        } else if packet::is_newer(serial, self.serial) {
            self.change_state(core, State::SyncStart);
        }
        Ok(())
    }

    fn cache_response(&mut self, core: &mut Core, session: u16) -> Result<(), Fault> {
        if self.session.is_some_and(|s| s != session) {
            return Err(Fault::other_session(format!("Wrong session_id {session} in Cache Response PDU")));
        }
        if self.state != State::SyncStart {
            return Err(Fault::corrupt("Received Cache Response without an outstanding query"));
        }
        if self.session.is_none() {
            self.is_complete = true;
            self.session = Some(session);
        }
        self.response_started = core.now();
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
            Some(_) if self.state == State::SyncRunning => {}
            _ => return Err(Fault::corrupt("Received End of Data packet without Cache Response")),
        }
        if self.version == 2 && intervals.is_some_and(|i| i.expire <= i.refresh.max(i.retry)) {
            return Err(Fault::corrupt("Expire interval must exceed both Refresh and Retry"));
        }
        if intervals.is_some_and(|i| i.expire == 0) {
            return Err(Fault::corrupt("Zero Expire interval"));
        }
        let received = core.now();
        self.begin_use(core)?;
        let server = self.current_server();
        let effective = self.effective_intervals(core, intervals);
        self.timing.insert(server.clone(), CacheTiming { received, raw: intervals, effective });
        if !self.is_origin {
            self.origin = Some(server);
            self.is_origin = true;
            self.prune_timing(core);
        }
        self.pending_serial = Some(serial);
        self.failed.clear();
        // A valid response is no longer outstanding. Its lifetime starts now,
        // including the time spent applying it in subsequent event-loop turns.
        core.timer_stop(self.retry_timer);
        core.timer_set(self.expire_timer, self.expiry().0);
        Ok(())
    }
    /// All data are in the table.
    fn finish(&mut self, core: &mut Core, serial: u32) {
        self.end_refresh(core);
        (self.is_complete, self.has_begun) = (false, false);
        self.log_wrong_records(core);
        self.last_error = None;
        self.serial = serial;
    }

    fn effective_intervals(&mut self, core: &Core, new: Option<Intervals>) -> Intervals {
        let c = self.config();
        let (keep, mut i) = (c.keep, c.intervals);
        let Some(new) = new else { return i };
        let name = &core.protos[self.id].name;
        let mut set = |own: &mut u32, keep: bool, checked: Result<u32, &'static str>, raw: u32| match checked
        {
            Ok(v) if !keep => *own = v,
            Ok(_) => {}
            Err(e) => log_rl_msg(
                &mut self.limit_log,
                Level::Warn,
                format_args!("{name}: {e}, received {raw} seconds"),
            ),
        };
        set(&mut i.refresh, keep.refresh, check_refresh(new.refresh), new.refresh);
        set(&mut i.retry, keep.retry, check_retry(new.retry), new.retry);
        set(&mut i.expire, keep.expire, check_expire(new.expire), new.expire);
        // The advertised expiry is a ceiling, even if keep or a fallback is longer.
        i.expire = i.expire.min(new.expire);
        i
    }

    /// `rpki_handle_error_pdu`
    fn error(&mut self, core: &mut Core, version: u8, e: &ErrorReport<'_>) {
        self.last_error = Some(format!("Received {e}"));
        if self.version == 2 {
            let valid = e.content.is_ok_and(|(pdu, text)| {
                (pdu.is_empty() || pdu.len() >= 4) && std::str::from_utf8(text).is_ok()
            });
            if !valid {
                self.flush(core);
                return self.change_state(core, State::Fatal);
            }
            if code::fatal_v2(e.code) {
                self.flush(core);
            }
        }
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
            c if c > code::CACHE_SHUTDOWN => {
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
        if self.version == 2 && !net.validate() {
            return Err(Fault::corrupt("Non-zero prefix host bits"));
        }
        if self.channel(ty).is_none() {
            trace!(core, self.id, D_ROUTES, "Skip {net}, missing {} channel", ty.label());
            return Ok(());
        }
        self.records.add_roa(&net, announce);
        self.limit_records(core)
    }
    /// Put a ROA to the table or remove it.
    fn use_roa(&mut self, core: &mut Core, mut net: NetAddr, announce: bool) {
        let Some(ch) = self.channel(net.net_type()) else { return };
        // One route may stand for several records then.
        if self.ignore_max_length {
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
    fn aspa(&mut self, core: &mut Core, customer: u32, providers: &[u8]) -> Result<(), Fault> {
        if self.channel(NetType::Aspa).is_none() {
            trace!(core, self.id, D_ROUTES, "Skip AS{customer}, missing aspa channel");
            return Ok(());
        }
        self.records.add_aspa(customer, providers);
        self.limit_records(core)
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
    fn limit_records(&mut self, core: &mut Core) -> Result<(), Fault> {
        if self.records.is_full() {
            self.begin_use(core)?;
            core.timer_set(self.expire_timer, self.expiry().0);
        }
        Ok(())
    }

    fn begin_use(&mut self, core: &mut Core) -> Result<(), Fault> {
        self.records.sort();
        if !self.is_complete {
            self.check_changes(core)?;
        } else if self.has_begun {
            // Duplicates in this batch are counted in use_roas. Also count
            // keys already published in a preceding batch of this Reset.
            core.rte_updates_done();
            let earlier = self
                .records
                .roa4
                .iter()
                .map(|(net, _)| net)
                .chain(self.records.roa6.iter().map(|(net, _)| net))
                .filter(|net| self.is_known(core, net) == Some(true))
                .count();
            self.wrong_records = self.wrong_records.saturating_add(earlier as u32);
        } else {
            if self.ignore_max_length != self.config().ignore_max_length {
                // Never combine keys from different projections, even if the
                // next full transfer takes several turns through the loop.
                self.for_channels(core, |core, table, ch| {
                    if core.channels[ch].net_type != NetType::Aspa {
                        withdraw_channel(core, table, ch);
                    }
                });
                self.ignore_max_length = self.config().ignore_max_length;
            }
            // What is not among all data has to be removed at the end.
            if self.has_routes {
                self.is_refreshing = true;
                self.for_channels(core, Core::rt_refresh_begin);
            }
            self.lengths.clear();
            self.kept_lengths = 0;
        }
        self.has_begun = true;
        self.is_using = true;
        Ok(())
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
        if let Some(serial) = self.pending_serial.take() {
            self.finish(core, serial);
            self.change_state(core, State::Established);
            if std::mem::take(&mut self.reset_pending) {
                self.change_state(core, State::Reset);
            } else if self.notified.take().is_some_and(|n| packet::is_newer(n, serial)) {
                self.change_state(core, State::SyncStart);
            }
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
                    self.wrong_records = self.wrong_records.saturating_add(1);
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
    /// A batch published before End of Data cannot be undone from the
    /// remaining records. Never keep or extend such a partial snapshot.
    fn drop_records(&mut self, core: &mut Core) {
        if self.has_begun && self.pending_serial.is_none() {
            self.flush(core);
        }
        self.records = Records::default();
        (self.is_complete, self.is_using, self.has_begun, self.pending_serial) = (false, false, false, None);
        self.wrong_records = 0;
    }

    /// Announcements of known records and withdrawals of unknown ones mean that the cache
    /// thinks of other data than ours. They have to be requested again then (RFC 8210 5.1, 12).
    fn check_changes(&self, core: &mut Core) -> Result<(), Fault> {
        core.rte_updates_done();
        self.check_roas(core, &self.records.roa4)?;
        self.check_roas(core, &self.records.roa6)?;
        let mut present = HashMap::new();
        for (customer, providers) in &self.records.aspa {
            // An announcement replaces all providers for this customer.
            let old = present.insert(*customer, !providers.is_empty());
            if providers.is_empty() {
                let net = NetAddr::Aspa { asn: *customer };
                if old.or_else(|| self.is_known(core, &net)) == Some(false) {
                    return Err(Fault::record(self.version, &net, false));
                }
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
        let is_there = if self.ignore_max_length && net.net_type() != NetType::Aspa {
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

/// Withdraw this channel synchronously. A deferred prune would leave old
/// authorizations in use during the switch to another length policy.
fn withdraw_channel(core: &mut Core, table: TableId, ch: ChannelId) {
    // A disconnected channel cannot import withdrawals.
    if core.channels[ch].state == ChState::Start {
        core.rt_refresh_begin(table, ch);
        return core.rt_discard_stale(ch, |_, _| true);
    }
    let Some(source) = core.protos[core.channels[ch].proto].main_source.clone() else { return };
    core.rte_updates_done();
    let mut cursor = bird_core::fib::FibCursor::default();
    while let Some(slot) = core.tables[table].fib.next(&mut cursor) {
        let Some(net) = core.tables[table].fib.slot(slot) else { continue };
        if net.routes.iter().any(|r| r.sender(core) == ch) {
            core.rte_update_later(ch, net.addr.clone(), None, source.clone());
        }
    }
    core.rte_updates_done();
}

/// Is a route from the channel in its table, except for one which is going to be removed?
fn has_route(core: &Core, ch: ChannelId, net: &NetAddr) -> bool {
    let routes = core.tables[core.channels[ch].table].fib.find(net).map(|n| &n.routes);
    let is_there = |r: &Rte| r.sender(core) == ch && !r.flags.intersects(RteFlags::DISCARD | RteFlags::STALE);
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

#[cfg(test)]
mod tests {
    use super::*;
    use bird_core::aspath::{prepend, AS_PATH_SEQUENCE};
    use bird_core::conf::{CommitResult, Reconfig};
    use bird_core::table::{Aspa, Roa};
    use bird_testkit::Lab;

    #[test]
    fn expiry_before_prune() {
        // Open just the channels. Disabled instances never start a transport.
        let mut lab = Lab::new(&[&crate::RPKI]);
        let one = "roa4 table r4; aspa table att;
        protocol rpki a { disabled; roa4; aspa; remote 192.0.2.1; }";
        let both = format!("{one} protocol rpki b {{ disabled; roa4; aspa; remote 192.0.2.2; }}");
        assert_eq!(lab.commit(&both, Reconfig::Hard), CommitResult::Done);
        let (a, b) = (lab.proto("a").id, lab.proto("b").id);
        let (only_a, shared) = (Ip4(0xc000_0200), Ip4(0xc633_6400));
        let roa = |prefix| NetAddr::Roa4 { prefix, pxlen: 24, max_pxlen: 24, asn: 65001 };
        for (pid, provider) in [(a, 65002u32), (b, 65003u32)] {
            lab.core.proto_notify_state(pid, PState::Up);
            lab.core
                .with_proto(pid, |p: &mut Rpki, core| {
                    p.state = State::SyncRunning;
                    if pid == a {
                        p.use_roa(core, roa(only_a), true);
                    }
                    p.use_roa(core, roa(shared), true);
                    p.use_aspa(core, (65001, provider.to_be_bytes().into()));
                })
                .unwrap();
        }
        lab.core.run_deferred();
        let origins =
            |l: &Lab| [only_a, shared].map(|p| l.table("r4").roa_check(&NetAddr::ip4(p, 24), 65001));
        let providers = |l: &Lab| {
            let path = prepend(&[], AS_PATH_SEQUENCE, 65001);
            [65002, 65003].map(|p| l.table("att").aspa_check(&prepend(&path, AS_PATH_SEQUENCE, p), true))
        };
        assert_eq!(origins(&lab), [Roa::Valid, Roa::Valid]);
        assert_eq!(providers(&lab), [Aspa::Valid, Aspa::Valid]);
        lab.core.with_proto(a, Rpki::expire_hook).unwrap();
        lab.core.run_deferred();
        assert_eq!(lab.channel("a").state, ChState::Flushing);
        assert_eq!(lab.table("r4").rt_count, 3);
        assert_eq!(origins(&lab), [Roa::Unknown, Roa::Valid]);
        assert_eq!(providers(&lab), [Aspa::Invalid, Aspa::Valid]);

        // Removing the remaining source must invalidate it before its channels drain.
        assert_eq!(lab.commit(one, Reconfig::Hard), CommitResult::Progress);
        assert_eq!(lab.table("r4").rt_count, 3);
        assert_eq!(origins(&lab), [Roa::Unknown; 2]);
        assert_eq!(providers(&lab), [Aspa::Unknown; 2]);
    }

    #[test]
    fn undo_keeps_current_records_and_their_expiry_epoch() {
        let mut lab = Lab::new(&[&crate::RPKI]);
        let config =
            |options: &str| format!("roa4 table r4; protocol rpki a {{ roa4; remote 192.0.2.1; {options} }}");
        // Open channels without a transport, then commit the baseline on the running instance.
        assert_eq!(lab.commit(&config("disabled;"), Reconfig::Hard), CommitResult::Done);
        let pid = lab.proto("a").id;
        lab.core.proto_notify_state(pid, PState::Up);
        lab.core.protos[pid].disabled = false;
        assert_eq!(lab.commit(&config(""), Reconfig::Hard), CommitResult::Done);
        let timer = lab.core.timer_new(
            Owner::Proto(pid),
            Btime::ZERO,
            Btime::ZERO,
            proto_hook(pid, Rpki::expire_hook),
        );
        lab.core
            .with_proto(pid, |p: &mut Rpki, _| {
                p.expire_timer = timer;
                p.state = State::SyncStart;
            })
            .unwrap();

        let publish = |lab: &mut Lab, prefix, serial, expire| {
            lab.core
                .with_proto(pid, |p: &mut Rpki, core| {
                    p.cache_response(core, 7).unwrap();
                    let net = NetAddr::Roa4 { prefix, pxlen: 24, max_pxlen: 24, asn: 65001 };
                    p.records.add_roa(&net, true);
                    let intervals = Intervals { refresh: 300, retry: 60, expire };
                    p.end_of_data(core, 7, serial, Some(intervals)).unwrap();
                    p.use_records(core);
                })
                .unwrap();
            lab.core.run_deferred();
        };
        let (old, new) = (Ip4(0xc000_0200), Ip4(0xc633_6400));
        publish(&mut lab, old, 1, 1800);
        let temporary = config("ignore max length; expire keep 600;");
        assert_eq!(lab.commit(&temporary, Reconfig::Hard), CommitResult::Done);
        Lab::skip_time(Btime::secs(30));
        lab.core.update_time();
        let received = lab.core.now();
        publish(&mut lab, new, 2, 900);
        assert_eq!(lab.core.timer_expires(timer), received + Btime::secs(600));

        Lab::skip_time(Btime::secs(30));
        lab.core.update_time();
        assert_eq!(lab.core.config_undo(), CommitResult::Done);
        assert_eq!(lab.core.timer_expires(timer), received + Btime::secs(900));
        let check = |lab: &Lab, prefix, len| lab.table("r4").roa_check(&NetAddr::ip4(prefix, len), 65001);
        assert_eq!(check(&lab, old, 24), Roa::Unknown);
        // The current projection remains active until a full replacement.
        assert_eq!(check(&lab, new, 25), Roa::Valid);
        publish(&mut lab, new, 3, 900);
        assert_eq!(check(&lab, new, 24), Roa::Valid);
        assert_eq!(check(&lab, new, 25), Roa::Invalid);
    }
}
