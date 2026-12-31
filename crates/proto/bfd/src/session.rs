//! State machine and timers of a session, RFC 5880 section 6.8 (`proto/bfd/bfd.c`).
//!
//! It neither sends anything nor asks for the time. The caller passes the time,
//! calls [`Session::due`] when [`Session::deadline`] comes, and sends packets
//! made by [`Session::packet`].

use crate::packet::{diag, AuthError, AuthType, Flags, Header, PacketBuf, RxAuth, TxAuth};
use bird_core::bfd::BfdState;
use bird_core::lib::Btime;
use bird_core::password::{password_find, Password};
use bird_core::sys::random::{random_u32, random_upto};
use std::sync::Arc;

bitflags::bitflags! {
    /// Reasons for a poll sequence (`BFD_POLL_*`).
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    struct Polls: u8 {
        const TX = 1;
        const RX = 2;
        /// Verification of the path in demand mode.
        const VERIFY = 4;
    }
}

/// Properties of a session (`struct bfd_session_config`). Intervals are in
/// microseconds, as in packets.
#[derive(Clone, PartialEq, Debug)]
pub struct Options {
    pub min_rx_int: u32,
    pub min_tx_int: u32,
    pub idle_tx_int: u32,
    pub multiplier: u8,
    pub passive: bool,
    /// Ask the neighbor not to send periodic packets when the session is up.
    pub demand: bool,
    pub auth_type: AuthType,
    pub passwords: Arc<[Password]>,
}

impl Options {
    /// Interval for a session which is not up. The neighbor may not know BFD, so it must be a
    /// second at least (RFC 5880 6.8.3).
    fn slow_tx_int(&self) -> u32 {
        self.idle_tx_int.max(1_000_000)
    }
}

impl Default for Options {
    fn default() -> Options {
        Options {
            min_rx_int: 10_000,
            min_tx_int: 100_000,
            idle_tx_int: 1_000_000,
            multiplier: 5,
            passive: false,
            demand: false,
            auth_type: AuthType::None,
            passwords: [].into(),
        }
    }
}

/// Change of the state of a session.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Change {
    pub old: BfdState,
    pub new: BfdState,
}

/// What has to be done now, see [`Session::due`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Due {
    /// Send a packet.
    Transmit,
    /// Nothing was received for the detection time. This repeats until
    /// [`Session::expire`] or a packet.
    Expire,
}

/// Last accepted sequence number of the neighbor.
#[derive(Clone, Copy, Debug)]
struct RxCsn {
    csn: u32,
    /// It is forgotten after twice the detection time without a packet.
    until: Btime,
}

/// `struct bfd_session`. Names of variables follow RFC 5880, `loc` and `rem` are
/// the local and the remote system.
#[derive(Clone, Debug)]
pub struct Session {
    pub opts: Options,
    pub loc_state: BfdState,
    pub rem_state: BfdState,
    pub loc_diag: u8,
    pub rem_diag: u8,
    pub loc_id: u32,
    pub rem_id: u32,
    /// Used and announced interval. They differ during a poll sequence.
    pub des_min_tx_int: u32,
    des_min_tx_new: u32,
    pub req_min_rx_int: u32,
    req_min_rx_new: u32,
    pub rem_min_tx_int: u32,
    pub rem_min_rx_int: u32,
    pub rem_demand_mode: bool,
    pub rem_detect_mult: u8,
    pub last_state_change: Btime,

    poll_active: Polls,
    poll_scheduled: Polls,
    /// When the first packet of the poll sequence was sent, or requested before that
    poll_started: Btime,
    /// The same for the last one, `None` when there was none yet
    poll_last: Option<Btime>,
    /// A sequence may begin then. Answers which come before could belong to the last one.
    poll_after: Btime,
    /// Contents of the last packet, except for flags of polls
    last_sent: Option<(Header, AuthType)>,
    pub tx_csn: u32,
    tx_csn_time: i64,
    rx_csn: Option<RxCsn>,

    last_tx: Option<Btime>,
    last_rx: Option<Btime>,
    tx_timer: Option<Btime>,
    hold_timer: Option<Btime>,
    /// Next verification of the path in demand mode.
    verify_timer: Option<Btime>,
}

impl Session {
    /// New session with a nonzero discriminator.
    pub fn new(now: Btime, id: u32, opts: Options) -> Session {
        let mut s = Session {
            loc_state: BfdState::Down,
            rem_state: BfdState::Down,
            loc_diag: diag::NOTHING,
            rem_diag: diag::NOTHING,
            loc_id: id,
            rem_id: 0,
            des_min_tx_int: opts.slow_tx_int(),
            des_min_tx_new: opts.slow_tx_int(),
            req_min_rx_int: opts.min_rx_int,
            req_min_rx_new: opts.min_rx_int,
            rem_min_tx_int: 0,
            rem_min_rx_int: 1,
            rem_demand_mode: false,
            rem_detect_mult: 0,
            last_state_change: now,
            poll_active: Polls::empty(),
            poll_scheduled: Polls::empty(),
            poll_started: now,
            poll_last: None,
            poll_after: now,
            last_sent: None,
            tx_csn: random_u32(),
            tx_csn_time: 0,
            rx_csn: None,
            last_tx: None,
            last_rx: None,
            tx_timer: None,
            hold_timer: None,
            verify_timer: None,
            opts,
        };
        s.control_tx_timer(now);
        s
    }

    // Values for output

    /// Negotiated interval between packets, zero when none are sent.
    pub fn tx_interval(&self) -> Btime {
        if self.last_tx.is_some() {
            Btime(self.des_min_tx_int.max(self.rem_min_rx_int) as i64)
        } else {
            Btime::ZERO
        }
    }
    /// Time after which a silent neighbor is considered lost.
    pub fn detection_time(&self) -> Btime {
        Btime(self.req_min_rx_int.max(self.rem_min_tx_int) as i64) * self.rem_detect_mult as i64
    }
    /// The same for the neighbor, and for us in demand mode (RFC 5880 6.8.4).
    pub fn own_detection_time(&self) -> Btime {
        Btime(self.des_min_tx_int.max(self.rem_min_rx_int) as i64) * self.opts.multiplier as i64
    }
    pub fn tx_deadline(&self) -> Option<Btime> {
        self.tx_timer
    }
    pub fn hold_deadline(&self) -> Option<Btime> {
        self.hold_timer
    }
    pub fn rx_csn(&self, now: Btime) -> Option<u32> {
        self.rx_csn.filter(|c| now < c.until).map(|c| c.csn)
    }
    /// The neighbor should not send periodic packets now.
    pub fn is_demand_active(&self) -> bool {
        self.opts.demand && self.loc_state == BfdState::Up && self.rem_state == BfdState::Up
    }

    // Timers

    /// When [`Session::due`] has something to do.
    pub fn deadline(&self) -> Option<Btime> {
        let or_never = |t: Option<Btime>| t.unwrap_or(Btime::INFINITY);
        let first = or_never(self.tx_timer).min(or_never(self.hold_timer)).min(or_never(self.verify_timer));
        let first = first.min(or_never(self.postponed_poll()));
        (first < Btime::INFINITY).then_some(first)
    }
    /// Take the first timer which has expired. To be called repeatedly until
    /// there is none.
    pub fn due(&mut self, now: Btime) -> Option<Due> {
        let next = self.deadline().filter(|t| *t <= now)?;
        if self.hold_timer == Some(next) {
            return Some(Due::Expire);
        }
        let is_postponed = self.postponed_poll() == Some(next);
        if is_postponed || self.verify_timer == Some(next) {
            if is_postponed {
                self.start_poll(now);
            } else {
                self.verify_timer = None;
                self.request_poll(now, Polls::VERIFY);
            }
            self.control_tx_timer(now);
            return self.due(now);
        }
        self.last_tx = Some(now);
        let (min, max) = self.tx_jitter();
        // Delays do not add up, but missed packets are not sent later either.
        let first = if next + min > now { next + min } else { now + min };
        self.tx_timer = Some(random_time(first, max - min));
        Some(Due::Transmit)
    }
    /// Bounds of the time between packets: 75 % to 90 % of the interval.
    fn tx_jitter(&self) -> (Btime, Btime) {
        let int = self.des_min_tx_int.max(self.rem_min_rx_int);
        (Btime((int - int / 4) as i64), Btime((int - int / 10) as i64))
    }
    /// The interval has changed (`bfd_session_update_tx_interval`).
    fn update_tx_interval(&mut self) {
        if let Some(last) = self.last_tx {
            self.tx_timer = Some(last + self.tx_jitter().0);
        }
    }
    /// `bfd_session_update_detection_time`; `received` when there is a packet.
    fn update_detection_time(&mut self, now: Btime, received: bool) {
        if received {
            self.last_rx = Some(now);
        }
        if self.is_demand_active() {
            // The neighbor is silent except for answers to polls. Our own
            // parameters apply, RFC 5880 6.8.4. The time begins with the first packet.
            let start = self.poll_last.map_or(now, |_| self.poll_started);
            let limit = start + self.own_detection_time();
            self.hold_timer = (!self.poll_active.is_empty()).then_some(limit);
        } else {
            self.verify_timer = None;
            self.hold_timer = self.last_rx.map(|t| t + self.detection_time());
        }
    }
    /// Start or stop periodic transmission (`bfd_session_control_tx_timer`). To be called after
    /// every event. A packet which differs from the last one is sent at once (RFC 5880 6.8.7),
    /// and with a poll when one side does not listen all the time (6.6).
    fn control_tx_timer(&mut self, now: Btime) {
        let is_up = self.loc_state == BfdState::Up && self.rem_state == BfdState::Up;
        let new = self.contents();
        let is_changed = self.last_sent != Some(new);
        if is_changed {
            let is_demand = |h: &Header| h.flags.contains(Flags::DEMAND);
            let was_demand = self.last_sent.is_some_and(|(h, _)| is_demand(&h));
            if is_demand(&new.0) || was_demand || (is_up && self.rem_demand_mode) {
                self.request_poll(now, Polls::VERIFY);
            }
        }
        let waits_for_neighbor = self.opts.passive && self.rem_id == 0;
        let is_silenced = is_up && self.rem_demand_mode && self.poll_active.is_empty();
        if waits_for_neighbor || is_silenced || self.rem_min_rx_int == 0 {
            self.tx_timer = None;
            self.last_tx = None;
        } else if is_changed || self.tx_timer.is_none() {
            self.last_tx = None;
            self.tx_timer = Some(now);
        }
    }

    // Poll sequences

    /// Begin a poll sequence. The caller updates the timer of transmission
    /// (`bfd_session_request_poll`).
    fn request_poll(&mut self, now: Btime, request: Polls) {
        // There is nobody to answer.
        if self.rem_id == 0 {
            return;
        }
        if !self.poll_active.is_empty() && self.poll_last.is_none() {
            // One packet tells about all changes.
            self.poll_active |= request;
            return;
        }
        self.poll_scheduled |= request;
        if self.poll_active.is_empty() {
            self.start_poll(now);
        }
    }
    /// When a poll sequence begins which has to wait.
    fn postponed_poll(&self) -> Option<Btime> {
        (self.poll_active.is_empty() && !self.poll_scheduled.is_empty()).then_some(self.poll_after)
    }
    fn start_poll(&mut self, now: Btime) {
        if now < self.poll_after {
            return;
        }
        self.poll_active = std::mem::take(&mut self.poll_scheduled);
        (self.poll_started, self.poll_last) = (now, None);
        self.verify_timer = None;
        if self.is_demand_active() {
            self.update_detection_time(now, false);
        }
    }
    /// The neighbor has answered (`bfd_session_terminate_poll`). Timers are
    /// updated by the caller.
    ///
    /// When more packets were sent, there may be more answers, which must not be taken for those
    /// to the next sequence (RFC 5880 6.8.3). This answer belongs to one of the packets, which
    /// gives the greatest time which others may need.
    fn terminate_poll(&mut self, now: Btime) {
        let done = self.poll_active - self.poll_scheduled;
        if done.contains(Polls::TX) {
            self.des_min_tx_int = self.des_min_tx_new;
        }
        if done.contains(Polls::RX) {
            self.req_min_rx_int = self.req_min_rx_new;
        }
        let last = self.poll_last.unwrap_or(now);
        self.poll_after = if last > self.poll_started { last + (now - self.poll_started) } else { now };
        self.poll_active = Polls::empty();
        self.start_poll(now);
    }

    // Parameters

    /// `bfd_session_set_min_tx`
    fn set_min_tx(&mut self, now: Btime, val: u32) {
        if val == self.des_min_tx_new {
            return;
        }
        self.des_min_tx_new = val;
        // A longer interval of a session which is up has to be acknowledged.
        if self.loc_state != BfdState::Up || val < self.des_min_tx_int {
            self.des_min_tx_int = val;
            self.update_tx_interval();
        }
        self.request_poll(now, Polls::TX);
    }
    /// `bfd_session_set_min_rx`
    fn set_min_rx(&mut self, now: Btime, val: u32) {
        if val == self.req_min_rx_new {
            return;
        }
        self.req_min_rx_new = val;
        // The neighbor has to know before we expect packets more often.
        if self.loc_state != BfdState::Up || val > self.req_min_rx_int {
            self.req_min_rx_int = val;
            self.update_detection_time(now, false);
        }
        self.request_poll(now, Polls::RX);
    }
    /// Change options of a running session (`bfd_reconfigure_session`).
    pub fn configure(&mut self, now: Btime, opts: Options) {
        let demand_changed = self.opts.demand != opts.demand;
        self.opts = opts;
        let tx = if self.loc_state == BfdState::Up { self.opts.min_tx_int } else { self.opts.slow_tx_int() };
        self.set_min_tx(now, tx);
        self.set_min_rx(now, self.opts.min_rx_int);
        if demand_changed {
            // The neighbor may have been silent, so the detection time starts now.
            let is_up = self.loc_state == BfdState::Up;
            self.update_detection_time(now, is_up);
        }
        self.control_tx_timer(now);
    }

    // Events

    /// `bfd_session_update_state`
    fn update_state(&mut self, now: Btime, new: BfdState, diag: u8) -> Option<Change> {
        let old = self.loc_state;
        if new == old {
            return None;
        }
        self.loc_state = new;
        self.loc_diag = diag;
        self.last_state_change = now;
        if new == BfdState::Up {
            self.set_min_tx(now, self.opts.min_tx_int);
        }
        if old == BfdState::Up {
            // Nobody has to agree with new intervals now, they are used at once.
            self.des_min_tx_int = self.des_min_tx_new;
            self.req_min_rx_int = self.req_min_rx_new;
            self.set_min_tx(now, self.opts.slow_tx_int());
            self.update_detection_time(now, false);
        }
        Some(Change { old, new })
    }

    /// Process a packet which belongs to this session and has been authenticated.
    /// One with the flag `POLL` has to be answered by a packet with `FINAL`
    /// unless the session is in the state `AdminDown`
    /// (`bfd_session_process_ctl`).
    pub fn receive(&mut self, now: Btime, h: &Header) -> Option<Change> {
        let old_intervals = (self.des_min_tx_int, self.rem_min_rx_int);
        self.rem_id = h.my_disc;
        self.rem_state = h.state;
        self.rem_diag = h.diag;
        self.rem_demand_mode = h.flags.contains(Flags::DEMAND);
        self.rem_min_tx_int = h.des_min_tx_int;
        self.rem_min_rx_int = h.req_min_rx_int;
        self.rem_detect_mult = h.detect_mult;

        if self.poll_last.is_some() && !self.poll_active.is_empty() && h.flags.contains(Flags::FINAL) {
            self.terminate_poll(now);
        }
        if (self.des_min_tx_int, self.rem_min_rx_int) != old_intervals {
            self.update_tx_interval();
        }
        self.update_detection_time(now, true);
        if let Some(c) = &mut self.rx_csn {
            let keep = Btime(self.req_min_rx_int.max(h.des_min_tx_int) as i64) * h.detect_mult as i64;
            c.until = now + keep * 2;
        }
        if self.loc_state == BfdState::AdminDown {
            return None;
        }
        let change = next_state(self.loc_state, self.rem_state)
            .and_then(|(state, diag)| self.update_state(now, state, diag));
        self.control_demand(now);
        self.control_tx_timer(now);
        change
    }
    /// Plan the next verification when the neighbor is silent.
    fn control_demand(&mut self, now: Btime) {
        if self.is_demand_active() {
            self.update_detection_time(now, false);
            if self.poll_active.is_empty() && self.verify_timer.is_none() {
                self.verify_timer = Some(now + Btime(self.opts.idle_tx_int as i64));
            }
        }
    }
    /// The neighbor was not heard for the detection time (`bfd_session_timeout`).
    pub fn expire(&mut self, now: Btime) -> Option<Change> {
        self.rem_state = BfdState::Down;
        self.rem_id = 0;
        self.rem_min_tx_int = 0;
        self.rem_min_rx_int = 1;
        self.rem_demand_mode = false;
        self.rem_detect_mult = 0;
        self.poll_active = Polls::empty();
        self.poll_scheduled = Polls::empty();
        self.last_rx = None;
        self.hold_timer = None;
        self.verify_timer = None;
        let change = self.update_state(now, BfdState::Down, diag::TIMEOUT);
        self.control_tx_timer(now);
        change
    }
    /// The session is no longer wanted. Packets made from now on tell the neighbor.
    pub fn admin_down(&mut self, now: Btime) {
        self.poll_active = Polls::empty();
        self.poll_scheduled = Polls::empty();
        self.loc_state = BfdState::AdminDown;
        self.loc_diag = diag::ADMIN_DOWN;
        self.des_min_tx_new = self.opts.slow_tx_int();
        self.last_state_change = now;
        self.tx_timer = None;
        self.hold_timer = None;
        self.verify_timer = None;
    }

    // Packets

    /// Time for the validity of keys, zero when there are none.
    pub fn key_time(&self) -> Btime {
        if self.opts.auth_type == AuthType::None { Btime::ZERO } else { Btime::now_real() }
    }
    /// Check authentication of a packet for this session. To be followed by
    /// [`Session::receive`] when it is all right.
    pub fn authenticate(
        &mut self,
        now: Btime,
        now_real: Btime,
        h: &Header,
        pkt: &[u8],
    ) -> Result<(), AuthError> {
        let auth = RxAuth {
            ty: self.opts.auth_type,
            keys: &self.opts.passwords,
            last_csn: self.rx_csn(now),
            now_real,
        };
        self.rx_csn = auth.check(h, pkt)?.map(|csn| RxCsn { csn, until: now });
        Ok(())
    }
    /// What a packet says, except for flags of polls.
    fn contents(&self) -> (Header, AuthType) {
        let flags = if self.is_demand_active() { Flags::DEMAND } else { Flags::empty() };
        let h = Header {
            diag: self.loc_diag,
            state: self.loc_state,
            flags,
            detect_mult: self.opts.multiplier,
            my_disc: self.loc_id,
            your_disc: self.rem_id,
            des_min_tx_int: self.des_min_tx_new,
            req_min_rx_int: self.req_min_rx_new,
        };
        (h, self.opts.auth_type)
    }
    /// The next packet. `None` when it has to be authenticated and there is no valid key
    /// (`bfd_send_ctl`).
    pub fn packet(&mut self, now: Btime, now_real: Btime, is_final: bool) -> Option<(Flags, PacketBuf)> {
        let contents = self.contents();
        let last = self.last_sent.replace(contents);
        let (mut h, ty) = contents;
        if is_final {
            h.flags |= Flags::FINAL;
        } else if !self.poll_active.is_empty() {
            h.flags |= Flags::POLL;
            if self.poll_last.replace(now).is_none() {
                self.poll_started = now;
                if self.is_demand_active() {
                    self.update_detection_time(now, false);
                }
            }
        }
        if ty == AuthType::None {
            return Some((h.flags, h.build(None)));
        }
        let key = password_find(&self.opts.passwords, false, now_real)?;
        if ty.hash().is_some() {
            // With every change (RFC 5880 6.7.3), and about one time per second.
            let time = now.0 >> 20;
            if ty.is_meticulous() || last != Some(contents) || time != self.tx_csn_time {
                self.tx_csn = self.tx_csn.wrapping_add(1);
                self.tx_csn_time = time;
            }
        }
        h.flags |= Flags::AUTH;
        Some((h.flags, h.build(Some(&TxAuth { ty, key, csn: self.tx_csn }))))
    }
}

/// Random time which is later than `first` by `range` at most.
///
/// It is rounded, so packets of many sessions are sent together and the thread does not
/// have to wake up for each of them. There are at least three possible times.
pub(crate) fn random_time(first: Btime, range: Btime) -> Btime {
    let step = [1000, 500, 250, 100].into_iter().find(|s| s * 3 <= range.0).unwrap_or(1);
    let time = first.0 + random_upto(range.0 as u64) as i64;
    let rounded = time - time % step;
    Btime(if rounded < first.0 { rounded + step } else { rounded })
}

/// New state and diagnostic for a packet with the given state, `None` for no
/// change (RFC 5880 6.8.6).
fn next_state(loc: BfdState, rem: BfdState) -> Option<(BfdState, u8)> {
    use BfdState::*;
    match (loc, rem) {
        (Down, Down) => Some((Init, diag::NOTHING)),
        (Down, Init) => Some((Up, diag::NOTHING)),
        (Init, AdminDown) | (Up, AdminDown | Down) => Some((Down, diag::NEIGHBOR_DOWN)),
        (Init, Init | Up) => Some((Up, diag::NOTHING)),
        _ => None,
    }
}
